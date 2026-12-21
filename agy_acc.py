#!/usr/bin/env python3
"""Account manager for Antigravity CLI (agy) backed by OS keyring or file token store."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol, TextIO

__version__ = "0.1.2"

LIVE_SERVICE = "gemini"
LIVE_USER = "antigravity"
LIVE_LABEL = "Password for 'antigravity' on 'gemini'"
VAULT_SERVICE = "agy-accounts"
ALIAS_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")

PROC_KIND_GROUPS = {
    "agy": {"cli", "acp"},
    "cli": {"cli"},
    "acp": {"acp"},
    "all": {"cli", "acp", "desktop"},
}


class AppError(RuntimeError):
    """Expected user or environment error."""


class Keyring(Protocol):
    def get(self, service: str, username: str) -> bytes | None: ...
    def set(self, service: str, username: str, secret: bytes, label: str) -> None: ...
    def delete(self, service: str, username: str) -> None: ...
    def list_users(self, service: str) -> list[str]: ...


class SecretToolKeyring:
    """Linux Secret Service wrapper using raw bytes to preserve exact token payloads."""

    def __init__(self) -> None:
        self.bin = shutil.which("secret-tool")
        if not self.bin:
            raise AppError("secret-tool not found in PATH.")

    def describe(self) -> str:
        return f"SecretToolKeyring ({self.bin})"

    def _run(self, args: list[str], input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([self.bin, *args], check=False, input=input_bytes, capture_output=True)

    def get(self, service: str, username: str) -> bytes | None:
        p = self._run(["lookup", "service", service, "username", username])
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip()
            if err:
                raise AppError(f"secret-tool lookup failed: {err}")
            return None
        return p.stdout or None

    def set(self, service: str, username: str, secret: bytes, label: str) -> None:
        if not secret:
            raise AppError("Refusing to store an empty credential.")
        p = self._run(["store", f"--label={label}", "service", service, "username", username], input_bytes=secret)
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"secret-tool store failed: {err}")

    def delete(self, service: str, username: str) -> None:
        p = self._run(["clear", "service", service, "username", username])
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"secret-tool clear failed: {err}")

    def list_users(self, service: str) -> list[str]:
        p = self._run(["search", "--all", "service", service])
        if p.returncode != 0:
            err_lines = [
                ln for ln in p.stderr.decode("utf-8", errors="replace").splitlines()
                if not ln.lstrip().startswith("attribute.")
            ]
            err = "\n".join(err_lines).strip() or f"exit {p.returncode}"
            raise AppError(f"secret-tool search failed: {err}")
        # secret-tool prints attribute.* lines to stderr while stdout gets secret/metadata
        users = _parse_usernames(p.stderr) or _parse_usernames(p.stdout)
        return sorted(set(users))


def _parse_usernames(raw: bytes) -> list[str]:
    users: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        k, sep, v = line.partition("=")
        if not sep:
            continue
        key = k.strip()
        if key == "secret":
            continue
        if key == "attribute.username":
            name = v.strip()
            if name:
                users.append(name)
    return users


def _quote_mac_arg(val: str) -> str:
    cleaned = val.replace("\r", "").replace("\n", "")
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_mac_add_cmd(
    service: str,
    username: str,
    secret: bytes,
    label: str,
    *,
    exists: bool,
    allow_all: bool,
) -> str:
    """Build a `security -i` add-generic-password command without passing secrets in argv."""
    # Update existing items with -U so macOS preserves ACLs instead of re-prompting;
    # only grant -A when creating a fresh live agy item.
    mode_flag = "-U" if (exists or not allow_all) else "-A"
    if all(0x20 <= b < 0x7F and b not in (0x22, 0x5C) for b in secret):
        secret_arg = f'-w "{secret.decode("ascii")}"'
    else:
        secret_arg = f"-X {secret.hex()}"
    return (
        f"add-generic-password {mode_flag} "
        f"-l {_quote_mac_arg(label)} -s {_quote_mac_arg(service)} -a {_quote_mac_arg(username)} {secret_arg}"
    )


def _decode_kc_blob(raw_val: str) -> str | None:
    val = raw_val.strip()
    if not val or val == "<NULL>":
        return None
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith("0x"):
        m = re.match(r"^0x([0-9a-fA-F]+)", val)
        if m:
            try:
                return bytes.fromhex(m.group(1)).decode("utf-8", errors="replace").rstrip("\x00")
            except ValueError:
                return None
    return None


def parse_mac_dump_keychain(raw: bytes, service: str) -> list[str]:
    """Extract account names matching `service` from `security dump-keychain` metadata."""
    users: list[str] = []
    cur_svce: str | None = None
    cur_acct: str | None = None

    def flush() -> None:
        if cur_svce == service and cur_acct:
            users.append(cur_acct)

    for line in raw.decode("utf-8", errors="replace").splitlines():
        if line.startswith("keychain:"):
            flush()
            cur_svce = None
            cur_acct = None
            continue
        stripped = line.strip()
        if stripped.startswith('"svce"<blob>='):
            cur_svce = _decode_kc_blob(stripped.split("=", 1)[1])
        elif stripped.startswith('"acct"<blob>='):
            cur_acct = _decode_kc_blob(stripped.split("=", 1)[1])
    flush()
    return sorted(set(users))


class MacKeychainKeyring:
    """macOS Keychain wrapper backed by `/usr/bin/security`."""

    def __init__(self) -> None:
        self.bin = shutil.which("security") or ("/usr/bin/security" if os.path.exists("/usr/bin/security") else None)
        if not self.bin:
            raise AppError("macOS 'security' CLI not found.")

    def describe(self) -> str:
        return f"MacKeychainKeyring ({self.bin})"

    def get(self, service: str, username: str) -> bytes | None:
        p = subprocess.run([self.bin, "find-generic-password", "-a", username, "-s", service, "-w"], check=False, capture_output=True)
        if p.returncode == 44:
            return None
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"security find-generic-password failed: {err}")
        raw = p.stdout[:-1] if p.stdout.endswith(b"\n") else p.stdout
        return raw or None

    def set(self, service: str, username: str, secret: bytes, label: str) -> None:
        if not secret:
            raise AppError("Refusing to store an empty credential.")
        chk = subprocess.run([self.bin, "find-generic-password", "-a", username, "-s", service], check=False, capture_output=True)
        exists = chk.returncode == 0
        allow_all = service == LIVE_SERVICE and username == LIVE_USER
        cmd = build_mac_add_cmd(service, username, secret, label, exists=exists, allow_all=allow_all)
        p = subprocess.run([self.bin, "-i"], check=False, input=(cmd + "\n").encode("utf-8"), capture_output=True)
        if p.returncode != 0 or b"security:" in p.stderr.lower():
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"security store failed: {err}")

    def delete(self, service: str, username: str) -> None:
        p = subprocess.run([self.bin, "delete-generic-password", "-a", username, "-s", service], check=False, capture_output=True)
        if p.returncode == 44:
            return
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"security delete-generic-password failed: {err}")

    def list_users(self, service: str) -> list[str]:
        p = subprocess.run([self.bin, "dump-keychain"], check=False, capture_output=True)
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            raise AppError(f"security dump-keychain failed: {err}")
        return parse_mac_dump_keychain(p.stdout, service)


def default_state_dir() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(state_home) if state_home else (Path.home() / ".local" / "state")
    return base / "agy-acc"


def default_meta_path() -> Path:
    return default_state_dir() / "meta.json"


def default_live_token_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"


def default_mirror_token_path(home: Path | None = None) -> Path:
    return (home or Path.home()) / ".gemini" / "jetski-standalone-oauth-token"


def is_ssh_session(env: Mapping[str, str] | None = None) -> bool:
    e = os.environ if env is None else env
    return any(bool((e.get(k) or "").strip()) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))


def force_file_storage(env: Mapping[str, str] | None = None) -> bool:
    e = os.environ if env is None else env
    val = (e.get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE") or "").strip().lower()
    return bool(val) and val not in {"0", "false", "no"}


def has_keyring_unavailable_marker(home: Path | None = None) -> bool:
    h = home or Path.home()
    return any(
        p.exists()
        for p in (
            h / ".gemini" / "antigravity-cli" / "cache" / "antigravity-keyring-unavailable",
            h / ".gemini" / "cache" / "antigravity-keyring-unavailable",
        )
    )


def _atomic_write_bytes(path: Path, data: bytes, *, chmod_parent: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if chmod_parent:
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class FileTokenStore:
    """File-based credential store matching agy's SSH/headless token files."""

    def __init__(
        self,
        *,
        live_path: Path | None = None,
        mirror_path: Path | None = None,
        vault_dir: Path | None = None,
    ) -> None:
        self.legacy_path = live_path or default_live_token_path()
        self.unified_path = self.legacy_path.with_name(self.legacy_path.name + "-unified")
        self.mirror_path = mirror_path or default_mirror_token_path()
        self.vault_dir = vault_dir or (default_state_dir() / "tokens")

    @property
    def live_path(self) -> Path:
        # The login subprocess can create the unified file during add.
        if self.unified_path.is_file() and not self.unified_path.is_symlink():
            return self.unified_path
        return self.legacy_path

    def describe(self) -> str:
        return f"FileTokenStore ({self.live_path}, vault={self.vault_dir})"

    def _vault_path(self, alias: str) -> Path:
        validate_alias(alias)
        if alias in {".", ".."}:
            raise AppError(f"Invalid alias {alias!r}.")
        path = self.vault_dir / alias
        if path.parent != self.vault_dir:
            raise AppError(f"Invalid alias {alias!r}.")
        return path

    @staticmethod
    def _read_regular(path: Path) -> bytes | None:
        if path.is_symlink() or not path.is_file():
            return None
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise AppError(f"Failed to read token file {path}: {exc}") from exc
        return data or None

    def get(self, service: str, username: str) -> bytes | None:
        if (service, username) == (LIVE_SERVICE, LIVE_USER):
            return (self._read_regular(self.unified_path)
                    or self._read_regular(self.legacy_path)
                    or self._read_regular(self.mirror_path))
        if service == VAULT_SERVICE:
            return self._read_regular(self._vault_path(username))
        return None

    def set(self, service: str, username: str, secret: bytes, label: str) -> None:
        if not secret:
            raise AppError("Refusing to store an empty credential.")
        if (service, username) == (LIVE_SERVICE, LIVE_USER):
            try:
                data = json.loads(secret)
            except ValueError:
                data = None
            if isinstance(data, dict) and data.get("unified") is True:
                target, stale = self.unified_path, self.legacy_path
            else:
                target, stale = self.legacy_path, self.unified_path
            _atomic_write_bytes(target, secret)
            stale.unlink(missing_ok=True)
            if self.mirror_path.exists() and not self.mirror_path.is_symlink():
                _atomic_write_bytes(self.mirror_path, secret, chmod_parent=False)
            return
        if service == VAULT_SERVICE:
            _atomic_write_bytes(self._vault_path(username), secret, chmod_parent=True)
            return
        raise AppError(f"Unsupported credential service {service!r}.")

    def delete(self, service: str, username: str) -> None:
        if (service, username) == (LIVE_SERVICE, LIVE_USER):
            for path in (self.unified_path, self.legacy_path, self.mirror_path):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            return
        if service == VAULT_SERVICE:
            try:
                self._vault_path(username).unlink()
            except FileNotFoundError:
                pass

    def list_users(self, service: str) -> list[str]:
        if service != VAULT_SERVICE or not self.vault_dir.is_dir():
            return []
        users: list[str] = []
        for entry in self.vault_dir.iterdir():
            name = entry.name
            if name.startswith(".") or name in {".", ".."}:
                continue
            if entry.is_symlink() or not entry.is_file():
                continue
            if ALIAS_RE.fullmatch(name):
                users.append(name)
        return sorted(users)


def default_keyring(
    backend: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    home: Path | None = None,
    secret_tool_cls: Callable[[], Keyring] = SecretToolKeyring,
    mac_keychain_cls: Callable[[], Keyring] = MacKeychainKeyring,
    file_store_cls: Callable[[], Keyring] = FileTokenStore,
) -> Keyring:
    e = os.environ if env is None else env
    plat = sys.platform if platform is None else platform
    mode = (backend or e.get("AGY_ACC_BACKEND") or "auto").strip().lower()
    if mode not in {"auto", "keyring", "file"}:
        raise AppError(f"Invalid backend {mode!r}: expected 'auto', 'keyring', or 'file'.")

    if mode == "file":
        return file_store_cls()
    if mode == "keyring":
        if plat.startswith("linux"):
            return secret_tool_cls()
        if plat == "darwin":
            return mac_keychain_cls()
        raise AppError(f"Unsupported platform {plat!r}: requires Linux (secret-tool) or macOS (security).")

    if force_file_storage(e):
        return file_store_cls()

    live_file = FileTokenStore(live_path=default_live_token_path(home)).live_path
    if plat.startswith("linux"):
        if is_ssh_session(e) or has_keyring_unavailable_marker(home):
            return file_store_cls()
        try:
            kr = secret_tool_cls()
            active = kr.get(LIVE_SERVICE, LIVE_USER)
        except AppError:
            return file_store_cls()
        if active is None and live_file.is_file() and not kr.list_users(VAULT_SERVICE):
            return file_store_cls()
        return kr

    if plat == "darwin":
        try:
            kr = mac_keychain_cls()
            active = kr.get(LIVE_SERVICE, LIVE_USER)
        except AppError:
            return file_store_cls()
        if active is None and is_ssh_session(e) and live_file.is_file() and not kr.list_users(VAULT_SERVICE):
            return file_store_cls()
        return kr

    return file_store_cls()


class MetaStore:
    """Local non-sensitive metadata store (notes and cached official quotas)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_meta_path()

    def _load(self) -> dict[str, dict]:
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return {"accounts": {}}
        if not isinstance(data, dict) or not isinstance(data.get("accounts"), dict):
            return {"accounts": {}}
        accounts = {
            k: dict(v) for k, v in data["accounts"].items()
            if isinstance(k, str) and isinstance(v, dict)
        }
        return {"accounts": accounts}

    def _save(self, data: dict[str, dict]) -> None:
        raw = (json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        _atomic_write_bytes(self.path, raw, chmod_parent=True)

    def get(self, alias: str) -> dict:
        return dict(self._load()["accounts"].get(alias, {}))

    def all_accounts(self) -> dict[str, dict]:
        return self._load()["accounts"]

    def set_note(self, alias: str, note: str | None) -> None:
        data = self._load()
        accounts = data["accounts"]
        cleaned = note.strip() if note is not None else ""
        if cleaned:
            entry = dict(accounts.get(alias, {}))
            entry["note"] = cleaned
            accounts[alias] = entry
            self._save(data)
            return
        entry = dict(accounts.get(alias, {}))
        if "note" not in entry:
            return
        entry.pop("note", None)
        if entry:
            accounts[alias] = entry
        else:
            accounts.pop(alias, None)
        self._save(data)

    def set_quota(self, alias: str, quota: dict) -> None:
        data = self._load()
        entry = dict(data["accounts"].get(alias, {}))
        entry["quota"] = quota
        data["accounts"][alias] = entry
        self._save(data)

    def rename(self, old: str, new: str) -> None:
        data = self._load()
        accounts = data["accounts"]
        changed = False
        if old in accounts:
            accounts[new] = accounts.pop(old)
            changed = True
        elif new in accounts:
            accounts.pop(new)
            changed = True
        if changed:
            self._save(data)

    def remove(self, alias: str) -> None:
        data = self._load()
        if alias in data["accounts"]:
            data["accounts"].pop(alias, None)
            self._save(data)


def extract_email(raw: bytes) -> str | None:
    """Best-effort extraction of account email from a stored agy OAuth blob."""
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None

    if text.startswith("go-keyring-base64:"):
        b64 = text.removeprefix("go-keyring-base64:").strip().rstrip("=")
        if not b64:
            return None
        try:
            text = base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    objs = [data]
    if isinstance(data.get("token"), dict):
        objs.append(data["token"])

    for obj in objs:
        for key in ("id_token_email", "email"):
            val = obj.get(key)
            if isinstance(val, str) and "@" in val and val.strip():
                return val.strip().lower()

    for obj in objs:
        id_token = obj.get("id_token")
        if not isinstance(id_token, str) or id_token.count(".") < 2:
            continue
        seg = id_token.split(".")[1].rstrip("=")
        try:
            claims_raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
            claims = json.loads(claims_raw.decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(claims, dict):
            val = claims.get("email")
            if isinstance(val, str) and "@" in val and val.strip():
                return val.strip().lower()

    return None


def validate_alias(alias: str) -> str:
    if not ALIAS_RE.fullmatch(alias):
        raise AppError(f"Invalid alias {alias!r}: use 1-64 characters from [A-Za-z0-9._@-].")
    return alias


def load_saved(kr: Keyring) -> dict[str, bytes]:
    """Load saved account blobs keyed by alias."""
    # ponytail: sequential lookup per alias; fast enough for a handful of accounts
    saved: dict[str, bytes] = {}
    for alias in kr.list_users(VAULT_SERVICE):
        blob = kr.get(VAULT_SERVICE, alias)
        if blob is not None:
            saved[alias] = blob
    return saved


def match_active(active: bytes, saved: dict[str, bytes]) -> str | None:
    """Match active token bytes to a saved alias by exact bytes or unique email."""
    for alias, blob in saved.items():
        if blob == active:
            return alias
    email = extract_email(active)
    if not email:
        return None
    matches = [alias for alias, blob in saved.items() if extract_email(blob) == email]
    return matches[0] if len(matches) == 1 else None


def derive_alias(email: str | None, saved: dict[str, bytes]) -> str:
    """Choose a clean default alias from email, avoiding collisions with existing aliases."""
    if email:
        matches = [a for a, blob in saved.items() if extract_email(blob) == email]
        if len(matches) == 1:
            return matches[0]
        local = re.sub(r"[^A-Za-z0-9._-]", "-", email.split("@", 1)[0]).strip("-")[:48] or "account"
        if local not in saved and ALIAS_RE.fullmatch(local):
            return local
        if email not in saved and ALIAS_RE.fullmatch(email):
            return email
        base = local
    else:
        base = "account"

    idx = 2
    while True:
        cand = f"{base[:58]}-{idx}"
        if cand not in saved and ALIAS_RE.fullmatch(cand):
            return cand
        idx += 1


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_iso_utc(iso_str: str) -> datetime | None:
    s = (iso_str or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_reset(iso_str: str, now: datetime) -> str:
    dt = parse_iso_utc(iso_str)
    if dt is None or dt.year <= 1970 or dt.timestamp() <= 0:
        return "-"
    secs = int((dt - now).total_seconds())
    if secs <= 0:
        return "now"
    mins = secs // 60
    days, rem_m = divmod(mins, 1440)
    hours, rem_m = divmod(rem_m, 60)
    if days > 0:
        return f"{days}d {hours}h"
    if hours > 0:
        return f"{hours}h {rem_m}m"
    return f"{max(1, rem_m)}m"


def format_age(iso_str: str, now: datetime) -> str:
    dt = parse_iso_utc(iso_str)
    if dt is None:
        return "?"
    secs = max(0, int((now - dt).total_seconds()))
    if secs < 60:
        return "just now"
    mins = secs // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours}h ago"
    return f"{hours // 24}d ago"


def parse_usage_json(raw: bytes | str, now: datetime | None = None) -> dict:
    """Parse `agy usage --json` output into a compact quota snapshot."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AppError(f"Failed to parse 'agy usage --json' output: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("status") != "SUCCESS":
        msg = payload.get("error") or payload.get("response") if isinstance(payload, dict) else ""
        detail = f": {str(msg).strip()}" if msg else ""
        raise AppError(f"agy usage failed{detail}")

    groups = payload.get("command", {}).get("data", {}).get("groups", [])
    if not isinstance(groups, list):
        raise AppError("Unexpected usage payload: missing groups.")

    buckets: dict[str, dict] = {}
    for grp in groups:
        if not isinstance(grp, dict):
            continue
        gname = str(grp.get("name", "")).lower()
        if "gemini" in gname:
            gprefix = "gemini"
        elif "claude" in gname or "gpt" in gname or "3p" in gname:
            gprefix = "3p"
        else:
            gprefix = gname.split()[0] if gname else "unknown"
        for b in grp.get("buckets", []):
            if not isinstance(b, dict):
                continue
            bid = str(b.get("id") or "").strip()
            if not bid:
                bid = f"{gprefix}-{str(b.get('window') or 'unknown').strip()}"
            frac = b.get("remaining_fraction")
            if frac is None:
                continue
            pct = max(0, min(100, round(float(frac) * 100)))
            buckets[bid] = {"pct": pct, "reset_time": str(b.get("reset_time") or "")}

    if not buckets:
        raise AppError("Unexpected usage payload: no quota buckets found.")

    ts = (now or utc_now()).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"fetched_at": ts, "buckets": buckets}


def fetch_usage(now_fn: Callable[[], datetime] = utc_now) -> dict:
    if not shutil.which("agy"):
        raise AppError("agy not found in PATH.")
    try:
        p = subprocess.run(["agy", "usage", "--json"], check=False, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired as exc:
        raise AppError("Timed out running 'agy usage --json'.") from exc
    except OSError as exc:
        raise AppError(f"Failed to run 'agy usage --json': {exc}") from exc

    if p.returncode != 0:
        detail = (p.stderr or p.stdout).decode("utf-8", errors="replace").strip().splitlines()
        msg = detail[-1] if detail else f"exit {p.returncode}"
        raise AppError(f"agy usage failed: {msg}")
    return parse_usage_json(p.stdout, now=now_fn())


def _bucket_pair_pct(buckets: dict, k5: str, kw: str) -> str:
    p5 = f"{buckets[k5]['pct']}%" if k5 in buckets and "pct" in buckets[k5] else "?"
    pw = f"{buckets[kw]['pct']}%" if kw in buckets and "pct" in buckets[kw] else "?"
    return f"{p5}/{pw}"


def format_quota_inline(quota: dict | None, now: datetime) -> str:
    if not isinstance(quota, dict):
        return ""
    buckets = quota.get("buckets")
    if not isinstance(buckets, dict) or not buckets:
        return ""
    g = _bucket_pair_pct(buckets, "gemini-5h", "gemini-weekly")
    c = _bucket_pair_pct(buckets, "3p-5h", "3p-weekly")
    age = format_age(str(quota.get("fetched_at") or ""), now)
    return f"G:{g} C:{c} ({age})"


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    kind: str  # "cli" | "acp" | "desktop"
    cmd: str
    is_ancestor: bool


def ancestor_pids(pid: int | None = None) -> set[int]:
    """Return pid and all ancestor PIDs up to PID 1 by reading /proc/<pid>/stat."""
    cur = os.getpid() if pid is None else pid
    seen: set[int] = set()
    while cur > 0 and cur not in seen:
        seen.add(cur)
        try:
            with open(f"/proc/{cur}/stat", encoding="utf-8", errors="replace") as f:
                stat = f.read()
        except OSError:
            break
        rparen = stat.rfind(")")
        if rparen < 0:
            break
        fields = stat[rparen + 1 :].split()
        if len(fields) < 2:
            break
        try:
            ppid = int(fields[1])
        except ValueError:
            break
        if ppid <= 0 or ppid == cur:
            break
        cur = ppid
    return seen


def parse_ps_output(raw: str, self_pid: int) -> list[ProcInfo]:
    """Parse `ps -axo pid=,ppid=,comm=,args=` output into ProcInfo entries."""
    ppid_map: dict[int, int] = {}
    candidates: list[tuple[int, str, str]] = []

    for line in raw.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        ppid_map[pid] = ppid
        comm = parts[2]
        args = parts[3] if len(parts) > 3 else comm
        base = os.path.basename(comm).lower()
        if base in {"agy", "antigravity"} and pid != self_pid:
            candidates.append((pid, base, args))

    ancestors: set[int] = set()
    cur = self_pid
    while cur > 0 and cur not in ancestors:
        ancestors.add(cur)
        nxt = ppid_map.get(cur)
        if nxt is None or nxt <= 0 or nxt == cur:
            break
        cur = nxt

    procs: list[ProcInfo] = []
    for pid, base, args in candidates:
        tokens = args.split()
        kind = "desktop" if base == "antigravity" else ("acp" if "acp" in tokens else "cli")
        cmd = args[:77] + "..." if len(args) > 80 else args
        procs.append(ProcInfo(pid=pid, kind=kind, cmd=cmd, is_ancestor=(pid in ancestors)))
    procs.sort(key=lambda p: p.pid)
    return procs


def running_agy_procs() -> list[ProcInfo]:
    """Return running agy or antigravity processes with kind and ancestor status."""
    if os.path.isdir("/proc"):
        self_pid = os.getpid()
        ancestors = ancestor_pids(self_pid)
        procs: list[ProcInfo] = []
        try:
            entries = os.listdir("/proc")
        except OSError:
            return procs

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == self_pid:
                continue
            try:
                with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
                    comm = f.read().strip().lower()
                if comm not in {"agy", "antigravity"}:
                    continue
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw_cmd = f.read()
            except OSError:
                continue

            tokens = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
            kind = "desktop" if comm == "antigravity" else ("acp" if "acp" in tokens else "cli")
            cmd = " ".join(tokens) or comm
            if len(cmd) > 80:
                cmd = cmd[:77] + "..."
            procs.append(ProcInfo(pid=pid, kind=kind, cmd=cmd, is_ancestor=(pid in ancestors)))

        procs.sort(key=lambda p: p.pid)
        return procs

    if sys.platform == "darwin":
        try:
            p = subprocess.run(["ps", "-axo", "pid=,ppid=,comm=,args="], check=False, capture_output=True, text=True)
        except OSError:
            return []
        if p.returncode != 0:
            return []
        return parse_ps_output(p.stdout, os.getpid())

    return []


def _pid_exists_posix(pid: int) -> bool:
    if os.path.isdir("/proc"):
        return os.path.exists(f"/proc/{pid}")
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def kill_procs(
    procs: list[ProcInfo],
    *,
    kind: str = "agy",
    send_signal: Callable[[int, int], None] = os.kill,
    exists_fn: Callable[[int], bool] | None = None,
    wait_s: float = 1.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, list]:
    """Send SIGTERM to matching non-ancestor processes and wait briefly for exit."""
    wanted = PROC_KIND_GROUPS.get(kind)
    if wanted is None:
        raise AppError(f"Invalid process kind {kind!r}.")

    check_exists = exists_fn or _pid_exists_posix
    signaled: list[ProcInfo] = []
    terminated: list[ProcInfo] = []
    skipped: list[tuple[ProcInfo, str]] = []
    failed: list[tuple[ProcInfo, str]] = []

    for proc in procs:
        if proc.kind not in wanted:
            continue
        if proc.is_ancestor:
            skipped.append((proc, "current ancestor"))
            continue
        try:
            send_signal(proc.pid, signal.SIGTERM)
            signaled.append(proc)
        except ProcessLookupError:
            terminated.append(proc)
        except PermissionError as exc:
            failed.append((proc, str(exc)))

    deadline = time.monotonic() + max(0.0, wait_s)
    pending = list(signaled)
    while pending and time.monotonic() < deadline:
        still = []
        for proc in pending:
            if check_exists(proc.pid):
                still.append(proc)
            else:
                terminated.append(proc)
        pending = still
        if pending:
            sleep_fn(min(0.05, max(0.0, deadline - time.monotonic())))

    still_running: list[ProcInfo] = []
    for proc in pending:
        if check_exists(proc.pid):
            still_running.append(proc)
        else:
            terminated.append(proc)

    return {
        "terminated": terminated,
        "still_running": still_running,
        "skipped": skipped,
        "failed": failed,
    }


def warn_running_procs(err: TextIO | None = None, *, procs: list[ProcInfo] | None = None) -> None:
    err_s = sys.stderr if err is None else err
    items = running_agy_procs() if procs is None else procs
    if not items:
        return
    print(
        f"Warning: {len(items)} running agy/antigravity process(es) detected "
        "(existing processes keep cached tokens and may overwrite the keyring on refresh):",
        file=err_s,
    )
    for proc in items:
        anc = " (ancestor)" if proc.is_ancestor else ""
        print(f"  [{proc.kind}] pid {proc.pid}: {proc.cmd}{anc}", file=err_s)


def _apply_kill_old(out: TextIO, err: TextIO) -> None:
    procs = running_agy_procs()
    res = kill_procs(procs, kind="agy")
    killed_pids = {p.pid for p in res["terminated"]}
    if res["terminated"]:
        pids = ", ".join(str(p.pid) for p in res["terminated"])
        print(f"Stopped {len(res['terminated'])} old agy process(es): {pids}.", file=out)
    for proc, reason in res["skipped"]:
        print(f"Skipped [{proc.kind}] pid {proc.pid} ({reason}).", file=err)
    for proc, reason in res["failed"]:
        print(f"Failed to stop [{proc.kind}] pid {proc.pid}: {reason}", file=err)
    if res["still_running"]:
        pids = ", ".join(str(p.pid) for p in res["still_running"])
        print(f"Warning: process(es) did not exit after SIGTERM: {pids}", file=err)
    desktop_left = [p for p in procs if p.kind == "desktop" and p.pid not in killed_pids]
    if desktop_left:
        warn_running_procs(err=err, procs=desktop_left)


def cmd_ls(
    kr: Keyring,
    meta: MetaStore,
    *,
    as_json: bool = False,
    check_procs: bool = True,
    now_fn: Callable[[], datetime] = utc_now,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    now = now_fn()
    active = kr.get(LIVE_SERVICE, LIVE_USER)
    saved = load_saved(kr)
    matched = match_active(active, saved) if active is not None else None
    active_email = extract_email(active) if active is not None else None

    if as_json:
        active_quota = meta.get(matched).get("quota") if matched is not None else None
        payload = {
            "active": {
                "present": active is not None,
                "alias": matched,
                "email": active_email,
                "quota": active_quota,
            },
            "saved": [
                {
                    "alias": alias,
                    "email": extract_email(blob),
                    "active": alias == matched,
                    "note": info.get("note"),
                    "quota": info.get("quota"),
                }
                for alias, blob in saved.items()
                for info in [meta.get(alias)]
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=out_s)
        if check_procs:
            warn_running_procs(err=err_s)
        return 0

    if active is None:
        print("Active: (none)", file=out_s)
    else:
        label = matched if matched is not None else "[unsaved]"
        detail = f" ({active_email})" if active_email else " (present)"
        extra = ""
        if matched is not None:
            q_str = format_quota_inline(meta.get(matched).get("quota"), now)
            if q_str:
                extra = f"  {q_str}"
        print(f"Active: {label}{detail}{extra}", file=out_s)

    if not saved:
        print("Saved: (none)", file=out_s)
    else:
        rows: list[tuple[str, str, str, str, str]] = []
        for alias, blob in saved.items():
            mark = "*" if alias == matched else " "
            email = extract_email(blob) or "-"
            info = meta.get(alias)
            quota_str = format_quota_inline(info.get("quota"), now)
            note = str(info.get("note") or "").strip()
            rows.append((mark, alias, email, quota_str, note))

        has_quota = any(r[3] for r in rows)
        w_alias = max(len(r[1]) for r in rows)
        w_email = max(len(r[2]) for r in rows)
        w_quota = max((len(r[3] or "-") for r in rows), default=0) if has_quota else 0

        print("Saved:", file=out_s)
        for mark, alias, email, quota_str, note in rows:
            parts = [f"  {mark} {alias:<{w_alias}}", f"{email:<{w_email}}"]
            if has_quota:
                parts.append(f"{(quota_str or '-'):<{w_quota}}")
            if note:
                parts.append(f"# {note}")
            print("  ".join(parts).rstrip(), file=out_s)

    if check_procs:
        warn_running_procs(err=err_s)
    return 0


def cmd_save(
    kr: Keyring,
    meta: MetaStore,
    alias: str,
    *,
    force: bool = False,
    note: str | None = None,
    out: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    validate_alias(alias)
    active = kr.get(LIVE_SERVICE, LIVE_USER)
    if not active:
        raise AppError("No active agy login found in keyring; sign in with 'agy' first.")

    existing = kr.get(VAULT_SERVICE, alias)
    active_email = extract_email(active)
    if existing is not None:
        existing_email = extract_email(existing)
        if existing_email and active_email and existing_email != active_email and not force:
            raise AppError(
                f"Alias '{alias}' already holds '{existing_email}' "
                f"(active is '{active_email}'); pass --force to overwrite."
            )

    kr.set(VAULT_SERVICE, alias, active, f"agy-acc saved account: {alias}")
    if note is not None:
        meta.set_note(alias, note)
    action = "Updated" if existing is not None else "Saved"
    hint = f" ({active_email})" if active_email else ""
    print(f"{action} '{alias}'{hint}.", file=out_s)
    return 0


def cmd_use(
    kr: Keyring,
    alias: str,
    *,
    force: bool = False,
    kill_old: bool = False,
    check_procs: bool = True,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    target = kr.get(VAULT_SERVICE, alias)
    if not target:
        raise AppError(f"Saved account '{alias}' not found.")

    active = kr.get(LIVE_SERVICE, LIVE_USER)
    saved = load_saved(kr)
    refreshed_prev: str | None = None

    if active is not None:
        matched = match_active(active, saved)
        if matched == alias:
            if active != target:
                kr.set(VAULT_SERVICE, alias, active, f"agy-acc saved account: {alias}")
                print(f"Already on '{alias}' (refreshed saved token).", file=out_s)
            else:
                print(f"Already on '{alias}'.", file=out_s)
            if kill_old:
                _apply_kill_old(out_s, err_s)
            elif check_procs:
                warn_running_procs(err=err_s)
            return 0
        if matched is not None:
            if active != saved[matched]:
                kr.set(VAULT_SERVICE, matched, active, f"agy-acc saved account: {matched}")
                refreshed_prev = matched
        elif not force:
            raise AppError(
                "Active agy login is not saved; run 'agy-acc save <name>' first or pass --force."
            )

    kr.set(LIVE_SERVICE, LIVE_USER, target, LIVE_LABEL)
    email = extract_email(target)
    hint = f" ({email})" if email else ""
    note = f" (saved refreshed token for '{refreshed_prev}')" if refreshed_prev else ""
    print(f"Switched active agy login to '{alias}'{hint}{note}.", file=out_s)
    if kill_old:
        _apply_kill_old(out_s, err_s)
    elif check_procs:
        warn_running_procs(err=err_s)
    return 0


def launch_agy_login() -> None:
    """Launch interactive agy so the user can complete Google OAuth sign-in."""
    subprocess.run(["agy"], check=False)


def cmd_add(
    kr: Keyring,
    meta: MetaStore,
    alias: str | None = None,
    *,
    force: bool = False,
    note: str | None = None,
    launch_fn: Callable[[], None] | None = None,
    check_procs: bool = True,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    if alias is not None:
        validate_alias(alias)
        if kr.get(VAULT_SERVICE, alias) is not None and not force:
            raise AppError(f"Saved account '{alias}' already exists; choose another alias or pass --force.")

    if launch_fn is None:
        if not shutil.which("agy"):
            raise AppError("agy not found in PATH.")
        launch_fn = launch_agy_login

    orig_active = kr.get(LIVE_SERVICE, LIVE_USER)
    saved = load_saved(kr)
    if orig_active is not None:
        prev = match_active(orig_active, saved)
        if prev is not None:
            if orig_active != saved[prev]:
                kr.set(VAULT_SERVICE, prev, orig_active, f"agy-acc saved account: {prev}")
                saved[prev] = orig_active
        elif not force:
            raise AppError(
                "Active agy login is not saved; run 'agy-acc save <name>' first or pass --force."
            )
        kr.delete(LIVE_SERVICE, LIVE_USER)

    print(
        "Launching 'agy' for Google sign-in. Finish login in browser, then exit agy (Ctrl+D or /exit).",
        file=out_s,
        flush=True,
    )
    try:
        try:
            launch_fn()
        except KeyboardInterrupt:
            pass
    except Exception:
        if orig_active is not None and kr.get(LIVE_SERVICE, LIVE_USER) is None:
            kr.set(LIVE_SERVICE, LIVE_USER, orig_active, LIVE_LABEL)
        raise

    new_active = kr.get(LIVE_SERVICE, LIVE_USER)
    if new_active is None:
        if orig_active is not None:
            kr.set(LIVE_SERVICE, LIVE_USER, orig_active, LIVE_LABEL)
            raise AppError("No new login captured; restored previous active account.")
        raise AppError("No new login captured.")

    new_email = extract_email(new_active)
    if alias is not None:
        target_alias = alias
        existing = kr.get(VAULT_SERVICE, target_alias)
        if existing is not None:
            existing_email = extract_email(existing)
            if existing_email and new_email and existing_email != new_email and not force:
                raise AppError(
                    f"Login succeeded ({new_email}), but alias '{target_alias}' already holds "
                    f"'{existing_email}'; run 'agy-acc save <other-name>' to save it."
                )
    else:
        target_alias = derive_alias(new_email, saved)

    kr.set(VAULT_SERVICE, target_alias, new_active, f"agy-acc saved account: {target_alias}")
    if note is not None:
        meta.set_note(target_alias, note)
    hint = f" ({new_email})" if new_email else ""
    print(f"Saved and activated '{target_alias}'{hint}.", file=out_s)
    if check_procs:
        warn_running_procs(err=err_s)
    return 0


def cmd_clear(
    kr: Keyring,
    *,
    force: bool = False,
    kill_old: bool = False,
    check_procs: bool = True,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    active = kr.get(LIVE_SERVICE, LIVE_USER)
    if active is None:
        print("Active agy login is already empty.", file=out_s)
        return 0

    saved = load_saved(kr)
    matched = match_active(active, saved)
    refreshed: str | None = None

    if matched is not None:
        if active != saved[matched]:
            kr.set(VAULT_SERVICE, matched, active, f"agy-acc saved account: {matched}")
            refreshed = matched
    elif not force:
        raise AppError(
            "Active agy login is not saved; run 'agy-acc save <name>' first or pass --force."
        )

    kr.delete(LIVE_SERVICE, LIVE_USER)
    note = f" (saved refreshed token for '{refreshed}')" if refreshed else ""
    print(
        f"Cleared active agy login{note}. Saved accounts are untouched; run 'agy' to sign in to another account.",
        file=out_s,
    )
    if kill_old:
        _apply_kill_old(out_s, err_s)
    elif check_procs:
        warn_running_procs(err=err_s)
    return 0


def cmd_rename(
    kr: Keyring,
    meta: MetaStore,
    old: str,
    new: str,
    *,
    force: bool = False,
    out: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    validate_alias(new)
    if old == new:
        print("Alias unchanged.", file=out_s)
        return 0
    blob = kr.get(VAULT_SERVICE, old)
    if blob is None:
        raise AppError(f"Saved account '{old}' not found.")
    if kr.get(VAULT_SERVICE, new) is not None and not force:
        raise AppError(f"Saved account '{new}' already exists; pass --force to overwrite.")

    kr.set(VAULT_SERVICE, new, blob, f"agy-acc saved account: {new}")
    kr.delete(VAULT_SERVICE, old)
    meta.rename(old, new)
    print(f"Renamed '{old}' -> '{new}'.", file=out_s)
    return 0


def cmd_note(
    kr: Keyring,
    meta: MetaStore,
    alias: str,
    text: str | None = None,
    *,
    clear: bool = False,
    out: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    if kr.get(VAULT_SERVICE, alias) is None:
        raise AppError(f"Saved account '{alias}' not found.")
    if text is not None and clear:
        raise AppError("Cannot pass both note text and --clear.")
    if clear:
        meta.set_note(alias, None)
        print(f"Cleared note for '{alias}'.", file=out_s)
        return 0
    if text is not None:
        cleaned = text.strip()
        meta.set_note(alias, cleaned or None)
        if cleaned:
            print(f"Updated note for '{alias}'.", file=out_s)
        else:
            print(f"Cleared note for '{alias}'.", file=out_s)
        return 0
    cur = meta.get(alias).get("note")
    print(cur if cur else "(no note)", file=out_s)
    return 0


def cmd_rm(kr: Keyring, meta: MetaStore, alias: str, *, out: TextIO | None = None) -> int:
    out_s = sys.stdout if out is None else out
    if kr.get(VAULT_SERVICE, alias) is None:
        raise AppError(f"Saved account '{alias}' not found.")
    kr.delete(VAULT_SERVICE, alias)
    meta.remove(alias)
    print(f"Removed saved account '{alias}'.", file=out_s)
    return 0


def _fmt_bucket(buckets: dict, bid: str, now: datetime) -> str:
    b = buckets.get(bid)
    if not isinstance(b, dict) or "pct" not in b:
        return "   ? (reset -)"
    rst = format_reset(str(b.get("reset_time") or ""), now)
    return f"{b['pct']:>3d}% (reset {rst})"


def cmd_usage(
    kr: Keyring,
    meta: MetaStore,
    *,
    query_all: bool = False,
    as_json: bool = False,
    check_procs: bool = True,
    usage_fn: Callable[[], dict] = fetch_usage,
    now_fn: Callable[[], datetime] = utc_now,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    now = now_fn()
    if not query_all:
        active = kr.get(LIVE_SERVICE, LIVE_USER)
        if active is None:
            raise AppError("No active agy login found in keyring; sign in with 'agy' first.")
        saved = load_saved(kr)
        matched = match_active(active, saved)
        email = extract_email(active)
        quota = usage_fn()
        if matched is not None:
            meta.set_quota(matched, quota)
        if as_json:
            print(json.dumps({"alias": matched, "email": email, "quota": quota}, indent=2, ensure_ascii=False), file=out_s)
            return 0
        acct_str = matched if matched is not None else "[unsaved]"
        if email:
            acct_str += f" ({email})"
        b = quota["buckets"]
        print(f"Account: {acct_str}", file=out_s)
        print(f"Gemini  5h: {_fmt_bucket(b, 'gemini-5h', now):<18}  weekly: {_fmt_bucket(b, 'gemini-weekly', now)}", file=out_s)
        print(f"Claude  5h: {_fmt_bucket(b, '3p-5h', now):<18}  weekly: {_fmt_bucket(b, '3p-weekly', now)}", file=out_s)
        return 0

    saved = load_saved(kr)
    if not saved:
        raise AppError("No saved accounts to query.")

    orig_active = kr.get(LIVE_SERVICE, LIVE_USER)
    orig_matched = match_active(orig_active, saved) if orig_active is not None else None
    if orig_active is not None and orig_matched is not None and orig_active != saved[orig_matched]:
        kr.set(VAULT_SERVICE, orig_matched, orig_active, f"agy-acc saved account: {orig_matched}")
        saved[orig_matched] = orig_active

    if check_procs:
        warn_running_procs(err=err_s)

    results: list[dict] = []
    try:
        for alias, blob in saved.items():
            if kr.get(LIVE_SERVICE, LIVE_USER) != blob:
                kr.set(LIVE_SERVICE, LIVE_USER, blob, LIVE_LABEL)
            email = extract_email(blob)
            try:
                quota = usage_fn()
                meta.set_quota(alias, quota)
                results.append({"alias": alias, "email": email, "active": alias == orig_matched, "quota": quota})
            except AppError as exc:
                results.append({"alias": alias, "email": email, "active": alias == orig_matched, "error": str(exc)})
    finally:
        if orig_active is not None:
            if kr.get(LIVE_SERVICE, LIVE_USER) != orig_active:
                kr.set(LIVE_SERVICE, LIVE_USER, orig_active, LIVE_LABEL)
        elif kr.get(LIVE_SERVICE, LIVE_USER) is not None:
            kr.delete(LIVE_SERVICE, LIVE_USER)

    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False), file=out_s)
        return 0

    w_alias = max(len(r["alias"]) for r in results)
    w_email = max(len(r["email"] or "-") for r in results)
    for r in results:
        mark = "*" if r["active"] else " "
        email = r["email"] or "-"
        if "error" in r:
            status = f"error: {r['error']}"
        else:
            b = r["quota"]["buckets"]
            g = "G:" + _bucket_pair_pct(b, "gemini-5h", "gemini-weekly")
            c = "C:" + _bucket_pair_pct(b, "3p-5h", "3p-weekly")
            r5 = format_reset(str(b.get("gemini-5h", {}).get("reset_time") or ""), now)
            rw = format_reset(str(b.get("gemini-weekly", {}).get("reset_time") or ""), now)
            status = f"{g:<10}  {c:<10}  G-reset {r5} / {rw}"
        print(f"{mark} {r['alias']:<{w_alias}}  {email:<{w_email}}  {status}", file=out_s)
    return 0


def cmd_procs(
    *,
    kill: bool = False,
    kind: str | None = None,
    procs: list[ProcInfo] | None = None,
    kill_fn: Callable[..., dict[str, list]] = kill_procs,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    out_s = sys.stdout if out is None else out
    err_s = sys.stderr if err is None else err
    items = running_agy_procs() if procs is None else procs
    if not kill:
        wanted = PROC_KIND_GROUPS.get(kind or "all")
        if wanted is None:
            raise AppError(f"Invalid process kind {kind!r}.")
        shown = [p for p in items if p.kind in wanted]
        if not shown:
            print("No running agy/antigravity processes.", file=out_s)
            return 0
        for proc in shown:
            anc = " (ancestor)" if proc.is_ancestor else ""
            print(f"[{proc.kind}] pid {proc.pid}: {proc.cmd}{anc}", file=out_s)
        return 0

    target_kind = kind or "agy"
    res = kill_fn(items, kind=target_kind)
    if res["terminated"]:
        pids = ", ".join(str(p.pid) for p in res["terminated"])
        print(f"Stopped {len(res['terminated'])} process(es): {pids}.", file=out_s)
    else:
        print(f"No matching non-ancestor '{target_kind}' processes to stop.", file=out_s)
    for proc, reason in res["skipped"]:
        print(f"Skipped [{proc.kind}] pid {proc.pid} ({reason}).", file=err_s)
    for proc, reason in res["failed"]:
        print(f"Failed [{proc.kind}] pid {proc.pid}: {reason}", file=err_s)
    if res["still_running"]:
        pids = ", ".join(str(p.pid) for p in res["still_running"])
        print(f"Still running after SIGTERM: {pids}", file=err_s)
        return 1
    return 0


def probe_agy_version() -> str | None:
    """Return `agy --version` string if available, else None."""
    if not shutil.which("agy"):
        return None
    try:
        p = subprocess.run(["agy", "--version"], check=False, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr).strip() else "unknown"


def cmd_doctor(
    kr: Keyring,
    meta: MetaStore,
    *,
    agy_version_fn: Callable[[], str | None] = probe_agy_version,
    procs_fn: Callable[[], list[ProcInfo]] = running_agy_procs,
    live_file_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    out: TextIO | None = None,
) -> int:
    """Run read-only diagnostics on credential store, agy CLI, metadata store, and processes."""
    out_s = sys.stdout if out is None else out
    problems = 0
    plat_str = f"{sys.platform} (ssh)" if is_ssh_session(env) else sys.platform
    storage_desc = kr.describe() if hasattr(kr, "describe") else type(kr).__name__
    print(f"platform: {plat_str}", file=out_s)
    print(f"storage:  ok  {storage_desc}", file=out_s)

    agy_ver = agy_version_fn()
    if agy_ver is None:
        print("agy cli:  err not found in PATH", file=out_s)
        problems += 1
    else:
        print(f"agy cli:  ok  {agy_ver}", file=out_s)

    active = kr.get(LIVE_SERVICE, LIVE_USER)
    saved = load_saved(kr)
    if active is None:
        print("active:   none", file=out_s)
    else:
        matched = match_active(active, saved)
        email = extract_email(active)
        label = matched if matched is not None else "[unsaved]"
        detail = email or "present"
        print(f"active:   ok  {label} ({detail})", file=out_s)

    print(f"saved:    {len(saved)} account(s)", file=out_s)

    if isinstance(kr, FileTokenStore):
        if kr.live_path.exists():
            lmode = kr.live_path.stat().st_mode & 0o777
            if lmode & 0o077:
                print(f"livefile: err {kr.live_path} permissions {lmode:04o} (expected 0600)", file=out_s)
                problems += 1
            else:
                print(f"livefile: ok  {kr.live_path} ({lmode:04o})", file=out_s)
        if kr.vault_dir.exists():
            dmode = kr.vault_dir.stat().st_mode & 0o777
            bad_files = []
            for alias in saved:
                vp = kr._vault_path(alias)
                fmode = vp.stat().st_mode & 0o777
                if fmode & 0o077:
                    bad_files.append((vp, fmode))
            if dmode & 0o077:
                print(f"vault:    err {kr.vault_dir} permissions {dmode:04o} (expected 0700)", file=out_s)
                problems += 1
            elif bad_files:
                vp, fmode = bad_files[0]
                print(f"vault:    err {vp} permissions {fmode:04o} (expected 0600)", file=out_s)
                problems += 1
            else:
                print(f"vault:    ok  {kr.vault_dir} ({dmode:04o}, {len(saved)} file(s))", file=out_s)
    else:
        lf = default_live_token_path() if live_file_path is None else live_file_path
        if lf.is_file():
            print(f"notice:   warn {lf} also exists; agy may prefer it over SSH or when keyring is bypassed", file=out_s)

    if not meta.path.exists():
        print(f"metadata: ok  {meta.path} (not created yet)", file=out_s)
    else:
        try:
            mode = meta.path.stat().st_mode & 0o777
            raw = meta.path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"metadata: err {meta.path} unreadable ({exc})", file=out_s)
            problems += 1
        else:
            if not isinstance(parsed, dict) or not isinstance(parsed.get("accounts"), dict):
                print(f"metadata: err {meta.path} invalid schema", file=out_s)
                problems += 1
            elif mode & 0o077:
                print(f"metadata: err {meta.path} permissions {mode:04o} (expected 0600)", file=out_s)
                problems += 1
            else:
                orphans = sorted(set(parsed["accounts"]) - set(saved))
                if orphans:
                    print(f"metadata: warn {meta.path} ({mode:04o}, {len(orphans)} orphan entry: {', '.join(orphans)})", file=out_s)
                else:
                    print(f"metadata: ok  {meta.path} ({mode:04o})", file=out_s)

    procs = procs_fn()
    counts = {k: sum(1 for p in procs if p.kind == k) for k in ("cli", "acp", "desktop")}
    print(
        f"procs:    {len(procs)} running (cli={counts['cli']}, acp={counts['acp']}, desktop={counts['desktop']})",
        file=out_s,
    )
    return 1 if problems else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agy-acc",
        description="Manage Antigravity CLI (agy) accounts using OS keyring or SSH file storage.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--backend",
        choices=["auto", "keyring", "file"],
        help="Credential backend (auto, keyring, or file; overrides AGY_ACC_BACKEND).",
    )
    sub = parser.add_subparsers(dest="cmd")

    p_ls = sub.add_parser("ls", aliases=["status"], help="Show active login, saved accounts, cached quotas, and notes (default).")
    p_ls.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_save = sub.add_parser("save", help="Save the active agy login under an alias.")
    p_save.add_argument("name", help="Account alias ([A-Za-z0-9._@-]).")
    p_save.add_argument("-f", "--force", action="store_true", help="Overwrite alias even if email differs.")
    p_save.add_argument("--note", help="Optional note to attach to this alias.")

    p_use = sub.add_parser("use", help="Switch active agy login to a saved alias.")
    p_use.add_argument("name", help="Saved account alias.")
    p_use.add_argument("-f", "--force", action="store_true", help="Switch even if active login is unsaved.")
    p_use.add_argument("--kill-old", action="store_true", help="Stop non-ancestor agy CLI/ACP processes after switching.")

    p_add = sub.add_parser("add", help="Protect current login, sign in to a new account via agy, and save it.")
    p_add.add_argument("name", nargs="?", help="Optional alias (defaults to email prefix).")
    p_add.add_argument("-f", "--force", action="store_true", help="Proceed even if active login is unsaved or alias exists.")
    p_add.add_argument("--note", help="Optional note for the new alias.")

    p_clear = sub.add_parser("clear", help="Clear only the active local keyring slot to sign in to a new account.")
    p_clear.add_argument("-f", "--force", action="store_true", help="Clear even if active login is unsaved.")
    p_clear.add_argument("--kill-old", action="store_true", help="Stop non-ancestor agy CLI/ACP processes after clearing.")

    p_rename = sub.add_parser("rename", help="Rename a saved account alias and its metadata.")
    p_rename.add_argument("old", help="Existing alias.")
    p_rename.add_argument("new", help="New alias ([A-Za-z0-9._@-]).")
    p_rename.add_argument("-f", "--force", action="store_true", help="Overwrite new alias if it exists.")

    p_note = sub.add_parser("note", help="Show, set, or clear a note for a saved account.")
    p_note.add_argument("name", help="Saved account alias.")
    p_note.add_argument("text", nargs="?", help="Note text to store.")
    p_note.add_argument("--clear", action="store_true", help="Clear the stored note.")

    p_rm = sub.add_parser("rm", help="Remove a saved account alias and its local metadata.")
    p_rm.add_argument("name", help="Saved account alias.")

    p_usage = sub.add_parser("usage", help="Query official agy quota usage and cache it per account.")
    p_usage.add_argument("--all", action="store_true", help="Rotate through all saved accounts and restore original.")
    p_usage.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    p_procs = sub.add_parser("procs", help="Inspect or cleanly stop running agy/antigravity processes.")
    p_procs.add_argument("--kill", action="store_true", help="Send SIGTERM to matching non-ancestor processes.")
    p_procs.add_argument("--kind", choices=["agy", "cli", "acp", "all"], help="Process category filter.")

    sub.add_parser("doctor", help="Check keyring backend, agy CLI, metadata permissions, and running processes.")

    return parser


def main(argv: list[str] | None = None, *, keyring_factory: Callable[[], Keyring] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.cmd or "ls"

    if cmd == "procs":
        return cmd_procs(kill=args.kill, kind=args.kind)

    kr = default_keyring(args.backend) if keyring_factory is None else keyring_factory()
    meta = MetaStore()

    if cmd in {"ls", "status"}:
        return cmd_ls(kr, meta, as_json=getattr(args, "json", False))
    if cmd == "save":
        return cmd_save(kr, meta, args.name, force=args.force, note=args.note)
    if cmd == "use":
        return cmd_use(kr, args.name, force=args.force, kill_old=args.kill_old)
    if cmd == "add":
        return cmd_add(kr, meta, args.name, force=args.force, note=args.note)
    if cmd == "clear":
        return cmd_clear(kr, force=args.force, kill_old=args.kill_old)
    if cmd == "rename":
        return cmd_rename(kr, meta, args.old, args.new, force=args.force)
    if cmd == "note":
        return cmd_note(kr, meta, args.name, args.text, clear=args.clear)
    if cmd == "rm":
        return cmd_rm(kr, meta, args.name)
    if cmd == "usage":
        return cmd_usage(kr, meta, query_all=args.all, as_json=args.json)
    if cmd == "doctor":
        return cmd_doctor(kr, meta)
    parser.error(f"Unknown command: {cmd}")
    return 2


def cli() -> None:
    try:
        raise SystemExit(main())
    except AppError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    cli()

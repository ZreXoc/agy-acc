from __future__ import annotations

import base64
import io
import json
import os
import signal
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agy_acc


class FakeKeyring:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], bytes] = {}

    def get(self, service: str, username: str) -> bytes | None:
        return self.items.get((service, username))

    def set(self, service: str, username: str, secret: bytes, label: str) -> None:
        self.items[(service, username)] = secret

    def delete(self, service: str, username: str) -> None:
        self.items.pop((service, username), None)

    def list_users(self, service: str) -> list[str]:
        return sorted(u for s, u in self.items if s == service)


def make_jwt(email: str) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    pld = base64.urlsafe_b64encode(json.dumps({"email": email}).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pld}.sig"


def sample_usage_json(g5: float = 0.504, gw: float = 0.81, c5: float = 1.0, cw: float = 1.0) -> str:
    return json.dumps({
        "status": "SUCCESS",
        "command": {
            "name": "usage",
            "data": {
                "groups": [
                    {
                        "name": "Gemini Models",
                        "buckets": [
                            {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": gw, "reset_time": "2026-12-12T22:14:29Z"},
                            {"id": "gemini-5h", "window": "5h", "remaining_fraction": g5, "reset_time": "2026-12-06T13:14:29Z"},
                        ],
                    },
                    {
                        "name": "Claude and GPT models",
                        "buckets": [
                            {"id": "3p-weekly", "window": "weekly", "remaining_fraction": cw, "reset_time": "1970-01-01T00:00:00Z"},
                            {"id": "3p-5h", "window": "5h", "remaining_fraction": c5, "reset_time": "1970-01-01T00:00:00Z"},
                        ],
                    },
                ],
            },
        },
    })


class AgyAccTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.meta = agy_acc.MetaStore(Path(self.tmpdir.name) / "meta.json")
        self.kr = FakeKeyring()
        self.fixed_now = datetime(2026, 12, 6, 12, 49, 0, tzinfo=timezone.utc)

        payload_a = json.dumps({"token": {"access_token": "a1"}, "id_token_email": "Alice@Example.com"}).encode()
        self.blob_a1 = b"go-keyring-base64:" + base64.b64encode(payload_a) + b"\n"
        self.blob_a2 = b"go-keyring-base64:" + base64.b64encode(
            json.dumps({"token": {"access_token": "a2"}, "id_token_email": "alice@example.com"}).encode()
        )
        self.blob_b = json.dumps({"token": {"access_token": "b1", "id_token": make_jwt("Bob@Example.com")}}).encode() + b"\n\n"
        self.blob_c = json.dumps({"token": {"access_token": "c1", "id_token": make_jwt("alice+alt@example.com")}}).encode()
        self.opaque = b"not-json-at-all\n"

    def test_extract_email_and_usage_parsing(self) -> None:
        self.assertEqual(agy_acc.extract_email(self.blob_a1), "alice@example.com")
        self.assertEqual(agy_acc.extract_email(self.blob_b), "bob@example.com")
        self.assertIsNone(agy_acc.extract_email(self.opaque))

        parsed = agy_acc.parse_usage_json(sample_usage_json(), now=self.fixed_now)
        self.assertEqual(parsed["buckets"]["gemini-5h"]["pct"], 50)
        self.assertEqual(parsed["buckets"]["gemini-weekly"]["pct"], 81)
        self.assertEqual(agy_acc.format_reset("1970-01-01T00:00:00Z", self.fixed_now), "-")
        self.assertEqual(agy_acc.format_reset("2026-12-06T13:14:29Z", self.fixed_now), "25m")
        self.assertEqual(agy_acc.format_reset("2026-12-12T22:14:29Z", self.fixed_now), "6d 9h")
        self.assertEqual(agy_acc.format_reset("2026-12-06T12:00:00Z", self.fixed_now), "now")

    def test_save_validation_and_overwrite_guard(self) -> None:
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_save(self.kr, self.meta, "bad/alias")
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_save(self.kr, self.meta, "accA")

        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a1, agy_acc.LIVE_LABEL)
        out = io.StringIO()
        agy_acc.cmd_save(self.kr, self.meta, "accA", note="main work", out=out)
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "accA"), self.blob_a1)
        self.assertEqual(self.meta.get("accA")["note"], "main work")
        self.assertEqual(self.meta.path.stat().st_mode & 0o777, 0o600)

        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_b, agy_acc.LIVE_LABEL)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_save(self.kr, self.meta, "accA")
        agy_acc.cmd_save(self.kr, self.meta, "accA", force=True, out=out)
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "accA"), self.blob_b)

    def test_use_auto_refresh_and_unsaved_guard(self) -> None:
        out = io.StringIO()
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a1, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "accA", out=out)
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_b, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "accB", out=out)

        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a2, agy_acc.LIVE_LABEL)
        out = io.StringIO()
        agy_acc.cmd_use(self.kr, "accB", check_procs=False, out=out)
        self.assertEqual(self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER), self.blob_b)
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "accA"), self.blob_a2)
        self.assertIn("saved refreshed token for 'accA'", out.getvalue())

        # Already active refreshes saved copy if token rotated
        blob_b2 = json.dumps({"token": {"access_token": "b2", "id_token": make_jwt("bob@example.com")}}).encode()
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, blob_b2, agy_acc.LIVE_LABEL)
        out = io.StringIO()
        agy_acc.cmd_use(self.kr, "accB", check_procs=False, out=out)
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "accB"), blob_b2)
        self.assertIn("Already on 'accB'", out.getvalue())

        # Unsaved active blocks use/clear unless --force
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.opaque, agy_acc.LIVE_LABEL)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_use(self.kr, "accA", check_procs=False)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_clear(self.kr, check_procs=False)
        agy_acc.cmd_clear(self.kr, force=True, check_procs=False, out=out)
        self.assertIsNone(self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER))

    def test_usage_single_all_and_ls_json(self) -> None:
        out = io.StringIO()
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a1, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "accA", note="main work", out=out)
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_b, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "accB", out=out)

        # Single mode + JSON
        out = io.StringIO()
        agy_acc.cmd_usage(
            self.kr,
            self.meta,
            as_json=True,
            check_procs=False,
            usage_fn=lambda: agy_acc.parse_usage_json(sample_usage_json(0.75, 0.9), now=self.fixed_now),
            now_fn=lambda: self.fixed_now,
            out=out,
        )
        single = json.loads(out.getvalue())
        self.assertEqual(single["alias"], "accB")
        self.assertEqual(self.meta.get("accB")["quota"]["buckets"]["gemini-5h"]["pct"], 75)

        # --all tolerates single failure and restores original active
        def fake_usage() -> dict:
            if self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER) == self.blob_b:
                raise agy_acc.AppError("verify required")
            return agy_acc.parse_usage_json(sample_usage_json(0.42, 0.88), now=self.fixed_now)

        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a2, agy_acc.LIVE_LABEL)
        out = io.StringIO()
        agy_acc.cmd_usage(
            self.kr,
            self.meta,
            query_all=True,
            check_procs=False,
            usage_fn=fake_usage,
            now_fn=lambda: self.fixed_now,
            out=out,
        )
        self.assertEqual(self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER), self.blob_a2)
        self.assertEqual(self.meta.get("accA")["quota"]["buckets"]["gemini-5h"]["pct"], 42)
        self.assertIn("error: verify required", out.getvalue())

        # --all restores originally empty slot too
        self.kr.delete(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER)
        out = io.StringIO()
        agy_acc.cmd_usage(
            self.kr,
            self.meta,
            query_all=True,
            as_json=True,
            check_procs=False,
            usage_fn=lambda: agy_acc.parse_usage_json(sample_usage_json(0.6, 0.7), now=self.fixed_now),
            now_fn=lambda: self.fixed_now,
            out=out,
        )
        self.assertIsNone(self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER))

        # ls text and --json
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a2, agy_acc.LIVE_LABEL)
        out = io.StringIO()
        agy_acc.cmd_ls(self.kr, self.meta, check_procs=False, now_fn=lambda: self.fixed_now, out=out)
        self.assertIn("G:60%/70%", out.getvalue())
        self.assertIn("# main work", out.getvalue())

        out = io.StringIO()
        agy_acc.cmd_ls(self.kr, self.meta, as_json=True, check_procs=False, now_fn=lambda: self.fixed_now, out=out)
        ls_data = json.loads(out.getvalue())
        self.assertTrue(ls_data["active"]["present"])
        self.assertEqual(ls_data["active"]["alias"], "accA")
        self.assertEqual(len(ls_data["saved"]), 2)

        # status alias via main()
        buf = io.StringIO()
        with (
            patch.dict(os.environ, {"XDG_STATE_HOME": self.tmpdir.name}),
            patch("sys.stdout", buf),
            patch("agy_acc.running_agy_procs", return_value=[]),
        ):
            rc = agy_acc.main(["status", "--json"], keyring_factory=lambda: self.kr)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["active"]["alias"], "accA")

    def test_add_rename_note_rm(self) -> None:
        out = io.StringIO()
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a1, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "accA", out=out)

        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_add(self.kr, self.meta, "accA", check_procs=False, launch_fn=lambda: None, out=io.StringIO())

        # Unsaved active blocks add unless --force
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.opaque, agy_acc.LIVE_LABEL)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_add(self.kr, self.meta, "newacc", check_procs=False, launch_fn=lambda: None, out=io.StringIO())

        # Cancelled login restores previous active
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a2, agy_acc.LIVE_LABEL)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_add(self.kr, self.meta, "cancelled", check_procs=False, launch_fn=lambda: None, out=io.StringIO())
        self.assertEqual(self.kr.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER), self.blob_a2)

        # Explicit alias + note
        agy_acc.cmd_add(
            self.kr,
            self.meta,
            "alt",
            note="backup sub",
            check_procs=False,
            launch_fn=lambda: self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_c, agy_acc.LIVE_LABEL),
            out=out,
        )
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "alt"), self.blob_c)
        self.assertEqual(self.meta.get("alt")["note"], "backup sub")

        # Collision fallback + numeric suffix
        blob_c2 = json.dumps({"token": {"access_token": "c2", "id_token": make_jwt("alt@other.com")}}).encode()
        agy_acc.cmd_add(
            self.kr,
            self.meta,
            None,
            check_procs=False,
            launch_fn=lambda: self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, blob_c2, agy_acc.LIVE_LABEL),
            out=out,
        )
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "alt@other.com"), blob_c2)
        self.assertEqual(agy_acc.derive_alias("alt@other.com", {"alt": self.blob_c, "alt@other.com": self.blob_a1}), "alt-2")

        # rename, note, rm
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_rename(self.kr, self.meta, "alt", "accA")
        agy_acc.cmd_rename(self.kr, self.meta, "alt", "alt2", out=out)
        self.assertIsNone(self.kr.get(agy_acc.VAULT_SERVICE, "alt"))
        self.assertEqual(self.kr.get(agy_acc.VAULT_SERVICE, "alt2"), self.blob_c)
        self.assertEqual(self.meta.get("alt2")["note"], "backup sub")

        note_out = io.StringIO()
        agy_acc.cmd_note(self.kr, self.meta, "alt2", out=note_out)
        self.assertEqual(note_out.getvalue().strip(), "backup sub")
        agy_acc.cmd_note(self.kr, self.meta, "alt2", clear=True, out=note_out)
        self.assertIsNone(self.meta.get("alt2").get("note"))

        agy_acc.cmd_rm(self.kr, self.meta, "alt2", out=out)
        self.assertIsNone(self.kr.get(agy_acc.VAULT_SERVICE, "alt2"))
        self.assertEqual(self.meta.get("alt2"), {})

    def test_kill_procs_and_platform_parsers(self) -> None:
        sample_procs = [
            agy_acc.ProcInfo(pid=101, kind="cli", cmd="agy", is_ancestor=True),
            agy_acc.ProcInfo(pid=102, kind="acp", cmd="/usr/bin/agy acp", is_ancestor=False),
            agy_acc.ProcInfo(pid=103, kind="cli", cmd="agy -p hi", is_ancestor=False),
            agy_acc.ProcInfo(pid=104, kind="desktop", cmd="antigravity", is_ancestor=False),
        ]
        killed: list[int] = []

        def fake_kill(pid: int, sig: int) -> None:
            self.assertEqual(sig, signal.SIGTERM)
            killed.append(pid)

        res_agy = agy_acc.kill_procs(
            sample_procs,
            kind="agy",
            send_signal=fake_kill,
            exists_fn=lambda pid: pid not in killed,
            wait_s=0.1,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(killed, [102, 103])
        self.assertEqual([p.pid for p in res_agy["terminated"]], [102, 103])
        self.assertEqual([p.pid for p, _ in res_agy["skipped"]], [101])

        killed.clear()
        res_all = agy_acc.kill_procs(
            sample_procs,
            kind="all",
            send_signal=fake_kill,
            exists_fn=lambda pid: pid not in killed,
            wait_s=0.1,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(killed, [102, 103, 104])
        self.assertEqual([p.pid for p in res_all["terminated"]], [102, 103, 104])

        # secret-tool parsing ignores secret= lines
        self.assertEqual(
            agy_acc._parse_usernames(b"attribute.service = agy-accounts\nattribute.username = accA\n"),
            ["accA"],
        )
        self.assertEqual(
            agy_acc._parse_usernames(b"secret = should-never-be-parsed\nattribute.username = accB\n"),
            ["accB"],
        )

        # macOS security add-generic-password command generation
        cmd_new_live = agy_acc.build_mac_add_cmd(
            agy_acc.LIVE_SERVICE,
            agy_acc.LIVE_USER,
            b"go-keyring-base64:abc",
            agy_acc.LIVE_LABEL,
            exists=False,
            allow_all=True,
        )
        self.assertIn(" -A ", cmd_new_live)
        self.assertIn('-w "go-keyring-base64:abc"', cmd_new_live)

        raw_secret = b'line1\n"line2"'
        cmd_existing_live = agy_acc.build_mac_add_cmd(
            agy_acc.LIVE_SERVICE,
            agy_acc.LIVE_USER,
            raw_secret,
            agy_acc.LIVE_LABEL,
            exists=True,
            allow_all=True,
        )
        self.assertIn(" -U ", cmd_existing_live)
        self.assertIn(f"-X {raw_secret.hex()}", cmd_existing_live)

        cmd_vault = agy_acc.build_mac_add_cmd(
            agy_acc.VAULT_SERVICE,
            "main",
            b"token123",
            "agy-acc saved account: main",
            exists=False,
            allow_all=False,
        )
        self.assertIn(" -U ", cmd_vault)

        # macOS dump-keychain parsing
        dump = b"""keychain: "/Users/test/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="main"
    "svce"<blob>="agy-accounts"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>=0x6261636b7570  "backup"
    "svce"<blob>="agy-accounts"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="antigravity"
    "svce"<blob>="gemini"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>=<NULL>
    "svce"<blob>="agy-accounts"
"""
        self.assertEqual(agy_acc.parse_mac_dump_keychain(dump, "agy-accounts"), ["backup", "main"])

        # macOS ps parsing + ancestor tracking
        ps_out = """
   10     1 /opt/homebrew/bin/agy /opt/homebrew/bin/agy --continue
   20    10 /bin/zsh /bin/zsh -c agy-acc
   21    20 /usr/bin/python3 python3 agy_acc.py
   30     1 /usr/local/bin/agy /usr/local/bin/agy acp
   40     1 /Applications/Antigravity.app/Contents/MacOS/Antigravity /Applications/Antigravity.app/Contents/MacOS/Antigravity
"""
        parsed_procs = agy_acc.parse_ps_output(ps_out, self_pid=21)
        self.assertEqual([(p.pid, p.kind, p.is_ancestor) for p in parsed_procs], [
            (10, "cli", True),
            (30, "acp", False),
            (40, "desktop", False),
        ])

    def test_doctor_and_cli_error_handling(self) -> None:
        out = io.StringIO()
        self.kr.set(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER, self.blob_a1, agy_acc.LIVE_LABEL)
        agy_acc.cmd_save(self.kr, self.meta, "main", out=out)

        doc_out = io.StringIO()
        rc = agy_acc.cmd_doctor(
            self.kr,
            self.meta,
            agy_version_fn=lambda: "1.5.22",
            procs_fn=list,
            live_file_path=Path(self.tmpdir.name) / "missing-live",
            out=doc_out,
        )
        self.assertEqual(rc, 0)
        self.assertIn("agy cli:  ok  1.5.22", doc_out.getvalue())
        self.assertIn("active:   ok  main (alice@example.com)", doc_out.getvalue())

        # Orphan + loose permissions flagged
        self.meta.set_note("ghost", "stale")
        os.chmod(self.meta.path, 0o644)
        bad_out = io.StringIO()
        rc_bad = agy_acc.cmd_doctor(
            self.kr,
            self.meta,
            agy_version_fn=lambda: None,
            procs_fn=list,
            live_file_path=Path(self.tmpdir.name) / "missing-live",
            out=bad_out,
        )
        self.assertEqual(rc_bad, 1)
        self.assertIn("permissions 0644", bad_out.getvalue())

        os.chmod(self.meta.path, 0o600)
        warn_out = io.StringIO()
        rc_warn = agy_acc.cmd_doctor(
            self.kr,
            self.meta,
            agy_version_fn=lambda: "1.5.22",
            procs_fn=list,
            live_file_path=Path(self.tmpdir.name) / "missing-live",
            out=warn_out,
        )
        self.assertEqual(rc_warn, 0)
        self.assertIn("orphan entry: ghost", warn_out.getvalue())

        # cli() converts AppError into clean stderr + exit code 1
        err_buf = io.StringIO()
        with (
            patch("agy_acc.main", side_effect=agy_acc.AppError("boom")),
            redirect_stderr(err_buf),
            self.assertRaises(SystemExit) as ctx,
        ):
            agy_acc.cli()
        self.assertEqual(ctx.exception.code, 1)
        self.assertEqual(err_buf.getvalue().strip(), "error: boom")

    def test_unified_file_login_and_switch(self) -> None:
        base = Path(self.tmpdir.name)
        legacy = base / "antigravity-oauth-token"
        unified = base / "antigravity-oauth-token-unified"
        store = agy_acc.FileTokenStore(live_path=legacy, mirror_path=base / "mirror", vault_dir=base / "vault")
        blob = b'{"unified":true,"id_token_email":"new@example.com"}'
        opts = dict(check_procs=False, out=io.StringIO())
        agy_acc.cmd_add(store, self.meta, "new", launch_fn=lambda: unified.write_bytes(blob), **opts)
        self.assertEqual(store.get(agy_acc.VAULT_SERVICE, "new"), blob)
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_add(store, self.meta, "cancel", launch_fn=lambda: None, **opts)
        self.assertEqual(unified.read_bytes(), blob)
        store.set(agy_acc.VAULT_SERVICE, "old", self.blob_a1, "old")
        agy_acc.cmd_use(store, "old", **opts)
        self.assertFalse(unified.exists())
        self.assertEqual(legacy.read_bytes(), self.blob_a1)
        agy_acc.cmd_use(store, "new", **opts)
        self.assertFalse(legacy.exists())
        self.assertEqual(unified.read_bytes(), blob)
        agy_acc.cmd_clear(store, **opts)
        self.assertFalse(unified.exists())

    def test_file_token_store_round_trip_and_guards(self) -> None:
        base = Path(self.tmpdir.name) / "file_store"
        live = base / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        mirror = base / ".gemini" / "jetski-standalone-oauth-token"
        vault = base / "state" / "tokens"
        store = agy_acc.FileTokenStore(live_path=live, mirror_path=mirror, vault_dir=vault)

        # Save, add (with cancel rollback), use, clear, rename, rm
        agy_acc._atomic_write_bytes(live, self.blob_a1)
        out = io.StringIO()
        agy_acc.cmd_save(store, self.meta, "accA", note="ssh primary", out=out)
        self.assertEqual(vault.stat().st_mode & 0o777, 0o700)
        self.assertEqual((vault / "accA").stat().st_mode & 0o777, 0o600)
        self.assertEqual(store.get(agy_acc.VAULT_SERVICE, "accA"), self.blob_a1)
        self.assertFalse(mirror.exists())  # never created when absent

        # Cancelled add restores live file
        with self.assertRaises(agy_acc.AppError):
            agy_acc.cmd_add(store, self.meta, "cancelled", check_procs=False, launch_fn=lambda: None, out=io.StringIO())
        self.assertEqual(store.get(agy_acc.LIVE_SERVICE, agy_acc.LIVE_USER), self.blob_a1)

        # Successful add saves second account
        agy_acc.cmd_add(
            store,
            self.meta,
            "accB",
            check_procs=False,
            launch_fn=lambda: agy_acc._atomic_write_bytes(live, self.blob_b),
            out=out,
        )
        self.assertEqual(store.get(agy_acc.VAULT_SERVICE, "accB"), self.blob_b)

        # Mirror file updated & cleaned only if pre-existing
        agy_acc._atomic_write_bytes(mirror, b"stale")
        agy_acc.cmd_use(store, "accA", check_procs=False, out=out)
        self.assertEqual(live.read_bytes(), self.blob_a1)
        self.assertEqual(mirror.read_bytes(), self.blob_a1)

        agy_acc.cmd_rename(store, self.meta, "accB", "accB2", out=out)
        self.assertEqual(store.list_users(agy_acc.VAULT_SERVICE), ["accA", "accB2"])

        agy_acc.cmd_clear(store, check_procs=False, out=out)
        self.assertFalse(live.exists())
        self.assertFalse(mirror.exists())

        agy_acc.cmd_rm(store, self.meta, "accB2", out=out)
        self.assertEqual(store.list_users(agy_acc.VAULT_SERVICE), ["accA"])

        # Path traversal rejected
        with self.assertRaises(agy_acc.AppError):
            store.get(agy_acc.VAULT_SERVICE, "..")
        with self.assertRaises(agy_acc.AppError):
            store.get(agy_acc.VAULT_SERVICE, "../escape")

        # doctor validates FileTokenStore permissions
        agy_acc._atomic_write_bytes(live, self.blob_a1)
        doc_ok = io.StringIO()
        self.assertEqual(
            agy_acc.cmd_doctor(store, self.meta, agy_version_fn=lambda: "1.5.22", procs_fn=list, out=doc_ok),
            0,
        )
        self.assertIn("FileTokenStore", doc_ok.getvalue())
        self.assertIn("vault:    ok", doc_ok.getvalue())

        os.chmod(vault / "accA", 0o644)
        doc_bad = io.StringIO()
        self.assertEqual(
            agy_acc.cmd_doctor(store, self.meta, agy_version_fn=lambda: "1.5.22", procs_fn=list, out=doc_bad),
            1,
        )
        self.assertIn("permissions 0644", doc_bad.getvalue())

    def test_default_keyring_auto_selection(self) -> None:
        home = Path(self.tmpdir.name) / "home"
        live = agy_acc.default_live_token_path(home)

        class FakeSecretTool(FakeKeyring):
            pass

        class FailingSecretTool(FakeKeyring):
            def __init__(self) -> None:
                raise agy_acc.AppError("secret-tool missing")

        class LockedSecretTool(FakeKeyring):
            def get(self, service: str, username: str) -> bytes | None:
                raise agy_acc.AppError("dbus locked")

        class FakeMac(FakeKeyring):
            pass

        class LockedMac(FakeKeyring):
            def get(self, service: str, username: str) -> bytes | None:
                raise agy_acc.AppError("keychain locked")

        class StubFileStore(FakeKeyring):
            pass

        # 1. Forced file storage env var
        kr = agy_acc.default_keyring(
            env={"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "1"},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        # 2. Linux + SSH session selects FileTokenStore
        kr = agy_acc.default_keyring(
            env={"SSH_CONNECTION": "10.0.0.1 1234 10.0.0.2 22"},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        # 3. Linux desktop with missing or locked secret-tool falls back to FileTokenStore
        kr = agy_acc.default_keyring(
            env={},
            platform="linux",
            home=home,
            secret_tool_cls=FailingSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        kr = agy_acc.default_keyring(
            env={},
            platform="linux",
            home=home,
            secret_tool_cls=LockedSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        # 4. Linux desktop with working keyring picks SecretTool
        kr = agy_acc.default_keyring(
            env={},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, FakeSecretTool)

        # 5. Linux desktop with empty keyring + existing live token file + no saved vault falls back to FileTokenStore
        agy_acc._atomic_write_bytes(live, self.blob_a1)
        kr = agy_acc.default_keyring(
            env={},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        # 6. Explicit --backend overrides auto-detection
        kr = agy_acc.default_keyring(
            "keyring",
            env={"SSH_CONNECTION": "10.0.0.1 1234 10.0.0.2 22"},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, FakeSecretTool)

        kr = agy_acc.default_keyring(
            "file",
            env={},
            platform="linux",
            home=home,
            secret_tool_cls=FakeSecretTool,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        # 7. macOS locked keychain falls back to FileTokenStore; unlocked keeps MacKeychain
        kr = agy_acc.default_keyring(
            env={},
            platform="darwin",
            home=home,
            mac_keychain_cls=LockedMac,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, StubFileStore)

        kr = agy_acc.default_keyring(
            env={},
            platform="darwin",
            home=home,
            mac_keychain_cls=FakeMac,
            file_store_cls=StubFileStore,
        )
        self.assertIsInstance(kr, FakeMac)


if __name__ == "__main__":
    unittest.main()

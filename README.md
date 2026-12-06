# agy-acc

[中文](README.zh-CN.md)

Minimal OS-keyring account switcher for Google Antigravity CLI (`agy`), with official `agy usage --json` quota checks and no plaintext token files.

## Why agy-acc

| Capability | `agy-acc` | `agy-swap` | Manual `/logout` + `/login` |
| --- | --- | --- | --- |
| Token storage | OS keyring only | `vault.json` (`0600`) or OS keyring | OS keyring (single slot) |
| Quota source | Official `agy usage --json` | Polls Google quota endpoint | `agy usage` |
| Dependencies | Python 3.10+ stdlib | Go binary | None |
| Platforms | Linux, macOS | Linux, macOS, Windows | All |
| Scope | Manual switch, notes, process checks | TUI, auto-swap, directory bindings | Single active account |

## How It Works

- `agy` reads its active OAuth token from a single OS keyring entry (`service=gemini`, `username=antigravity`). `agy-acc` snapshots and restores that entry under `service=agy-accounts` via `secret-tool` (Linux Secret Service) or `security` (macOS Keychain), transferring raw bytes over `stdin`/`stdout` so tokens never hit disk or command arguments.
- Before switching away from a recognized account, `agy-acc` saves any refreshed token back to its vault slot. Unsaved active logins are protected unless `-f` is passed.
- `agy-acc add` protects the current account, clears only the local keyring slot (without running `/logout`, which revokes OAuth grants), launches `agy` for sign-in, and restores the previous account if you exit without completing login.
- Non-sensitive account notes and cached `agy usage --json` snapshots live in `${XDG_STATE_HOME:-~/.local/state}/agy-acc/meta.json` (`0600`).

**Caveats:**

- Running `agy` or `agy acp` processes cache credentials in memory and may write refreshed tokens back to the keyring. Restart existing processes after switching, or pass `--kill-old` (skips the current shell's ancestor processes).
- Antigravity desktop shares the same `gemini`/`antigravity` keyring entry; close the desktop app before switching CLI accounts.
- `agy-acc` only swaps local credentials; Google's own account eligibility, verification checks, and plan limits still apply.

## Requirements

- Python 3.10+
- `agy` (Antigravity CLI) in `PATH`
- Linux: `secret-tool` (`libsecret`) with an unlocked Secret Service keyring
- macOS: `/usr/bin/security` (built-in)

## Install

### Git + symlink

```bash
git clone https://github.com/ZreXoc/agy-acc.git
cd agy-acc
./install.sh
```

Options: `--copy`, `--bin-dir DIR`, `--uninstall`.

### Package install

```bash
uv tool install git+https://github.com/ZreXoc/agy-acc
# or
pipx install git+https://github.com/ZreXoc/agy-acc
```

## Quick Start

```bash
# 1. Save your currently signed-in account
agy-acc save main --note "primary"

# 2. Sign in to another Google account without revoking the first
agy-acc add work --note "secondary"

# 3. Inspect accounts and cached quotas
agy-acc ls
# Active: work (bob@example.com)
# Saved:
#     main  alice@example.com  # primary
#   * work  bob@example.com    # secondary

# 4. Query official quota for all saved accounts (restores active account afterwards)
agy-acc usage --all

# 5. Switch accounts and stop non-ancestor old agy processes
agy-acc use main --kill-old
```

## Commands

| Command | Purpose |
| --- | --- |
| `agy-acc [ls \| status] [--json]` | Show active login, saved accounts, cached quotas, and notes |
| `agy-acc save <alias> [-f] [--note TEXT]` | Save active login under `<alias>` |
| `agy-acc add [alias] [-f] [--note TEXT]` | Protect current login, sign in via `agy`, and save new account |
| `agy-acc use <alias> [-f] [--kill-old]` | Switch active login (auto-refreshes previous saved account) |
| `agy-acc clear [-f] [--kill-old]` | Clear only the local active slot without revoking OAuth |
| `agy-acc rename <old> <new> [-f]` | Rename an alias and migrate its metadata |
| `agy-acc note <alias> [text \| --clear]` | Show, set, or clear an account note |
| `agy-acc rm <alias>` | Remove a saved account and its local metadata |
| `agy-acc usage [--all] [--json]` | Fetch official `agy usage --json` quota and update cache |
| `agy-acc procs [--kill] [--kind agy\|cli\|acp\|all]` | List or `SIGTERM` non-ancestor `agy`/`antigravity` processes |
| `agy-acc doctor` | Check keyring backend, `agy` CLI, metadata permissions, and processes |

## License

[MIT](LICENSE)

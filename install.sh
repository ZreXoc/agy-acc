#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "$0")" && pwd -P)"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
MODE="symlink"
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --symlink       Symlink bin/agy-acc from this repo (default)
  --copy          Copy agy-acc instead of symlinking
  --bin-dir DIR   Target bin directory (default: ${XDG_BIN_HOME:-~/.local/bin})
  --uninstall     Remove installed agy-acc binary/symlink
  -h, --help      Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --symlink)
      MODE="symlink"
      shift
      ;;
    --copy)
      MODE="copy"
      shift
      ;;
    --bin-dir)
      [ $# -ge 2 ] || { echo "install.sh: --bin-dir requires an argument" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "install.sh: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

TARGET_BIN="$BIN_DIR/agy-acc"

if [ "$UNINSTALL" -eq 1 ]; then
  if [ -L "$TARGET_BIN" ] || [ -f "$TARGET_BIN" ]; then
    rm -f "$TARGET_BIN"
    echo "Removed $TARGET_BIN"
  fi
  exit 0
fi

mkdir -p "$BIN_DIR"
if [ -L "$TARGET_BIN" ] || [ -f "$TARGET_BIN" ]; then
  rm -f "$TARGET_BIN"
elif [ -d "$TARGET_BIN" ]; then
  echo "install.sh: refusing to overwrite directory at $TARGET_BIN" >&2
  exit 1
fi

if [ "$MODE" = "symlink" ]; then
  ln -s "$REPO_DIR/bin/agy-acc" "$TARGET_BIN"
else
  cp -L "$REPO_DIR/bin/agy-acc" "$TARGET_BIN"
  chmod 755 "$TARGET_BIN"
fi
echo "Installed ($MODE): $TARGET_BIN -> $REPO_DIR/bin/agy-acc"

case "$(uname -s)" in
  Linux)
    if ! command -v secret-tool >/dev/null 2>&1; then
      echo "Warning: 'secret-tool' not found in PATH. Install libsecret / secret-tool for Linux keyring access." >&2
    fi
    ;;
  Darwin)
    if ! command -v security >/dev/null 2>&1; then
      echo "Warning: 'security' CLI not found in PATH." >&2
    fi
    ;;
esac

if ! command -v agy >/dev/null 2>&1; then
  echo "Note: 'agy' was not found in PATH; install Antigravity CLI before switching accounts." >&2
fi

case ":${PATH:-}:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: add $BIN_DIR to your PATH to invoke 'agy-acc' directly." ;;
esac

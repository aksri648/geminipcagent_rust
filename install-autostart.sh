#!/usr/bin/env bash
# =============================================================================
#  Gemini PC Agent - Non-Destructive Linux Autostart Installer (systemd / XDG)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

ACTION=""
ENABLE_LINGER=0

usage() {
  cat <<'EOF'
Usage: ./install-autostart.sh [--enable | --disable | --status] [--linger]

Options:
  --enable    Install & enable user login autostart (does not kill or duplicate active services)
  --disable   Disable & remove login autostart unit/desktop entry (NEVER stops active services or deletes data)
  --status    Show read-only autostart status (backend, path, enabled, linger)
  --linger    Explicitly run `loginctl enable-linger "$USER"` (administrator opt-in for headless boot survival)
  -h, --help  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --enable) ACTION="enable"; shift ;;
    --disable) ACTION="disable"; shift ;;
    --status) ACTION="status"; shift ;;
    --linger) ENABLE_LINGER=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$ACTION" && "$ENABLE_LINGER" -eq 0 ]]; then
  ACTION="status"
fi

resolve_bin() {
  for cand in \
    "$ROOT/gemini-pc-agent" \
    "$ROOT/target/release/gemini-pc-agent" \
    "$ROOT/target/debug/gemini-pc-agent"; do
    if [[ -x "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  if command -v gemini-pc-agent >/dev/null 2>&1; then
    command -v gemini-pc-agent
    return 0
  fi
  return 1
}

if ! BIN="$(resolve_bin)"; then
  echo "ERROR: gemini-pc-agent binary not found. Run ./setup.sh first." >&2
  exit 1
fi

if [[ -n "$ACTION" ]]; then
  "$BIN" --base-dir "$ROOT" autostart "$ACTION"
  if [[ "$ACTION" == "enable" ]]; then
    echo "NOTE: User-level systemd linger is opt-in. Pass --linger if you want user services to start on boot before interactive login."
  fi
fi

if [[ "$ENABLE_LINGER" -eq 1 ]]; then
  if ! command -v loginctl >/dev/null 2>&1; then
    echo "ERROR: loginctl is not available on this host." >&2
    exit 1
  fi
  TARGET_USER="${USER:-$(id -un)}"
  echo "Enabling systemd linger for user: $TARGET_USER"
  loginctl enable-linger "$TARGET_USER"
fi

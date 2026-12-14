#!/usr/bin/env bash
# =============================================================================
#  Gemini PC Agent - Start / Restart / Status / Stop / Doctor (Linux, Rust)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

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

MODE=""
EXPOSE=""
PORT=""
HTTPS_PORT=""
ADMIN_PORT=""
ACTION="start"
DOCTOR_JSON=0
BUNDLE_OUTPUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode|-m) MODE="${2:-}"; shift 2 ;;
    --expose|-e) EXPOSE="${2:-}"; shift 2 ;;
    --port|-p) PORT="${2:-}"; shift 2 ;;
    --https-port) HTTPS_PORT="${2:-}"; shift 2 ;;
    --admin-port) ADMIN_PORT="${2:-}"; shift 2 ;;
    --status) ACTION="status"; shift ;;
    --doctor) ACTION="doctor"; shift ;;
    --bundle) ACTION="bundle"; shift ;;
    --output) BUNDLE_OUTPUT="${2:-}"; shift 2 ;;
    --json) DOCTOR_JSON=1; shift ;;
    --stop) ACTION="stop"; shift ;;
    --gui) ACTION="gui"; shift ;;
    -h|--help)
      echo "Usage: ./start.sh [--mode tailscale|cloudflare|none] [--expose public|private] [--port 8767] [--https-port 443|8443|10000] [--admin-port 8768] [--status] [--doctor [--json]] [--bundle [--output path]] [--gui] [--stop]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

case "$ACTION" in
  gui)
    exec "$BIN" --base-dir "$ROOT" gui
    ;;
  doctor)
    DOC_ARGS=(--base-dir "$ROOT" doctor)
    [[ "$DOCTOR_JSON" -eq 1 ]] && DOC_ARGS+=(--json)
    exec "$BIN" "${DOC_ARGS[@]}"
    ;;
  bundle)
    DOC_ARGS=(--base-dir "$ROOT" doctor --bundle)
    [[ -n "$BUNDLE_OUTPUT" ]] && DOC_ARGS+=(--output "$BUNDLE_OUTPUT")
    exec "$BIN" "${DOC_ARGS[@]}"
    ;;
  status)
    exec "$BIN" --base-dir "$ROOT" status
    ;;
  stop)
    "$BIN" --base-dir "$ROOT" stop
    if command -v tailscale >/dev/null 2>&1; then
      "$BIN" --base-dir "$ROOT" tailscale teardown >/dev/null 2>&1 || true
    fi
    exit 0
    ;;
esac

if [[ -n "$HTTPS_PORT" ]]; then
  case "$HTTPS_PORT" in
    443|8443|10000) ;;
    *)
      echo "ERROR: Invalid tunnel.https_port '$HTTPS_PORT' (must be 443, 8443, or 10000)." >&2
      exit 1
      ;;
  esac
  "$BIN" --base-dir "$ROOT" config set tunnel.https_port "$HTTPS_PORT"
fi
[[ -n "$MODE" ]] && "$BIN" --base-dir "$ROOT" config set tunnel.mode "$MODE"
[[ -n "$EXPOSE" ]] && "$BIN" --base-dir "$ROOT" config set tunnel.expose "$EXPOSE"
[[ -n "$PORT" ]] && "$BIN" --base-dir "$ROOT" config set server.port "$PORT"
[[ -n "$PORT" ]] && "$BIN" --base-dir "$ROOT" config set tunnel.target_port "$PORT"
[[ -n "$ADMIN_PORT" ]] && "$BIN" --base-dir "$ROOT" config set admin.port "$ADMIN_PORT"

EFFECTIVE_MODE="$("$BIN" --base-dir "$ROOT" config get tunnel.mode)"
EFFECTIVE_PORT="$("$BIN" --base-dir "$ROOT" config get server.port)"
EFFECTIVE_ADMIN_PORT="$("$BIN" --base-dir "$ROOT" config get admin.port)"

# Preflight Tailscale conflict check BEFORE stopping any running agent
if [[ "$EFFECTIVE_MODE" == "tailscale" ]] && command -v tailscale >/dev/null 2>&1; then
  if ! APPLY_OUT="$("$BIN" --base-dir "$ROOT" tailscale apply 2>&1)"; then
    echo "ERROR: Tailscale pre-flight conflict or apply failed:" >&2
    echo "$APPLY_OUT" >&2
    exit 1
  fi
fi

"$BIN" --base-dir "$ROOT" start

# Copy MCP URL to clipboard if available
copy_clipboard() {
  local text="$1"
  local disp="${DISPLAY:-}"
  local way="${WAYLAND_DISPLAY:-}"
  if [[ -z "$disp" && -z "$way" && -S "/tmp/.X11-unix/X0" ]]; then
    disp=":0"
  fi
  if [[ -n "$way" ]] && command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "$text" | WAYLAND_DISPLAY="$way" wl-copy 2>/dev/null && return 0
  fi
  if [[ -n "$disp" ]] && command -v xclip >/dev/null 2>&1; then
    printf '%s' "$text" | DISPLAY="$disp" xclip -selection clipboard 2>/dev/null && return 0
  fi
  if [[ -n "$disp" ]] && command -v xsel >/dev/null 2>&1; then
    printf '%s' "$text" | DISPLAY="$disp" xsel -b 2>/dev/null && return 0
  fi
  return 1
}

MCP_URL="http://127.0.0.1:${EFFECTIVE_PORT}/mcp"
if [[ -f "$ROOT/public-url.txt" ]]; then
  PUB_URL="$(tr -d '\r\n' < "$ROOT/public-url.txt" || true)"
  if [[ -n "$PUB_URL" ]]; then
    PUB_URL="${PUB_URL%/}"
    PUB_URL="${PUB_URL%/mcp}"
    MCP_URL="${PUB_URL}/mcp"
    copy_clipboard "$MCP_URL" || true
  fi
fi

echo "MCP_Endpoint: $MCP_URL"
echo "Admin_UI: http://127.0.0.1:${EFFECTIVE_ADMIN_PORT} (localhost only)"

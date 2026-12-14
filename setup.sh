#!/usr/bin/env bash
# =============================================================================
#  Gemini PC Agent - First-Time Setup (Linux, Rust + GPUI)
#
#  Run once after cloning/downloading:
#      chmod +x setup.sh start.sh new-token.sh install-autostart.sh && ./setup.sh
#  Pass --headless on servers without X11/Wayland/Vulkan build libraries.
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

HEADLESS=0
FORCE_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --headless) HEADLESS=1; shift ;;
    --rebuild) FORCE_BUILD=1; shift ;;
    -h|--help)
      echo "Usage: ./setup.sh [--headless] [--rebuild]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

echo "=== Gemini PC Agent Setup (Linux, Rust + GPUI) ==="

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

BIN=""
if [[ "$FORCE_BUILD" -eq 0 ]] && BIN="$(resolve_bin)"; then
  echo "[1/4] Using existing binary: $BIN"
else
  if ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: cargo not found and no prebuilt gemini-pc-agent binary exists." >&2
    echo "       Install Rust (https://rustup.rs); rust-toolchain.toml selects nightly for GPUI 0.3.0." >&2
    exit 1
  fi
  echo "[1/4] Rust toolchain: $(rustc --version 2>/dev/null || echo unknown)"
  if [[ "$HEADLESS" -eq 1 ]]; then
    echo "[2/4] Building headless Rust binary (--no-default-features)..."
    cargo build --release -p gemini-pc-agent --no-default-features
  else
    echo "[2/4] Building Rust + GPUI release binary..."
    cargo build --release -p gemini-pc-agent
  fi
  BIN="$ROOT/target/release/gemini-pc-agent"
fi

# Ensure conservative config.json exists (never overwrite existing config)
CREATED_FRESH_CONFIG=0
if [[ ! -f "$ROOT/config.json" ]]; then
  "$BIN" --base-dir "$ROOT" config init
  CREATED_FRESH_CONFIG=1
  echo "[3/4] Created conservative Linux-ready config.json (default_policy=deny, scope=project, tunnel.expose=private)."
else
  echo "[3/4] config.json already exists (kept intact)."
fi

# Explicit opt-in for public Tailscale Funnel (interactive fresh install only; default = private)
if [[ "$CREATED_FRESH_CONFIG" == "1" && -t 0 ]]; then
  echo ""
  echo "=== Optional Public Exposure (Tailscale Funnel) ==="
  echo "By default, tunnel.expose is set to 'private' (Tailscale Serve, tailnet-only)."
  echo "WARNING: Enabling public Funnel exposes MCP service (127.0.0.1:8767) on public HTTPS."
  echo "         Anyone outside your tailnet who reaches your Funnel URL can attempt requests (token-gated)."
  echo "         You can disable it anytime in Dashboard -> Settings (Tunnel Expose = private) or 'tailscale funnel --https=443 off'."
  read -r -p "Enable public Tailscale Funnel now? [y/N] " FUNNEL_ANS || FUNNEL_ANS=""
  if [[ "$FUNNEL_ANS" =~ ^[Yy]([Ee][Ss])?$ ]]; then
    "$BIN" --base-dir "$ROOT" config set tunnel.expose '"public"'
    echo "  -> Public Tailscale Funnel enabled (tunnel.expose=public)."
  else
    echo "  -> Kept private Tailscale mode (tunnel.expose=private)."
  fi
fi

# Ensure MCP & Admin tokens (0600) and mark scripts executable
echo "[4/4] Ensuring secret tokens exist (chmod 600)..."
chmod +x "$ROOT/setup.sh" "$ROOT/start.sh" "$ROOT/new-token.sh" "$ROOT/install-autostart.sh"
if [[ ! -f "$ROOT/secret-token.txt" ]]; then
  "$BIN" --base-dir "$ROOT" new-token
fi
if [[ ! -f "$ROOT/admin-token.txt" ]]; then
  "$BIN" --base-dir "$ROOT" new-token --admin
fi

echo ""
echo "--- Optional Linux Tools Check ---"
MISSING_GUI=()
for cmd in tailscale cloudflared wmctrl xdotool scrot grim xclip wl-copy notify-send; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf "  [OK]      %s (%s)\n" "$cmd" "$(command -v "$cmd")"
  else
    printf "  [missing] %s\n" "$cmd"
    if [[ "$cmd" == "wmctrl" || "$cmd" == "xdotool" || "$cmd" == "scrot" || "$cmd" == "xclip" ]]; then
      MISSING_GUI+=("$cmd")
    fi
  fi
done
if [[ ${#MISSING_GUI[@]} -gt 0 ]]; then
  echo ""
  echo "Tip (X11 Desktop GUI/Window/Screenshot tools):"
  echo "  sudo apt install -y wmctrl xdotool scrot xclip libnotify-bin"
  echo "(For Wayland desktops, also install: grim wl-clipboard)"
fi

echo ""
echo "=== Setup Complete! ==="
echo "Workspace Onboarding (Least-Privilege Default):"
echo "  - No workspace folders are approved yet (allowed_projects = [])."
echo "  - Project-scoped file, Git, and shell operations are restricted until you add folder(s)"
echo "    in Dashboard -> Security -> Profiles & Scope."
echo ""
echo "Next steps:"
echo "  1. Start the background agent:"
echo "       ./start.sh --mode tailscale"
echo "     (or --mode cloudflare for a quick URL, --mode none for local-only, or --gui for native GPUI)"
echo "  2. Open Local Admin Dashboard:"
echo "       http://127.0.0.1:8768  (login using token in admin-token.txt)"
echo "     or launch native desktop dashboard:"
echo "       $BIN gui"
echo "  3. Add your project folder(s) under Security -> Profiles & Scope."
echo "  4. Paste the MCP URL into Gemini Web -> Settings -> Connected Apps -> Add custom app."

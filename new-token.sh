#!/usr/bin/env bash
# Generate or rotate a secret for the MCP endpoint (secret-token.txt)
# or the local admin dashboard (--admin -> admin-token.txt).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORCE=0
ADMIN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force|-f) FORCE=1; shift ;;
    --admin|-a) ADMIN=1; shift ;;
    -h|--help)
      echo "Usage: ./new-token.sh [--force] [--admin]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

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

ARGS=(--base-dir "$ROOT" new-token)
[[ "$ADMIN" -eq 1 ]] && ARGS+=(--admin)
[[ "$FORCE" -eq 1 ]] && ARGS+=(--force)
"$BIN" "${ARGS[@]}"

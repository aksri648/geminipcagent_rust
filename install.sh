#!/usr/bin/env bash
# =============================================================================
#  Gemini PC Agent - Verified Linux Installer / Updater (Rust + GPUI)
#
#  Pins installation to a stable GitHub Release tag (or explicit --tag / GPA_TAG),
#  verifies SHA256SUMS.txt before extracting, preserves existing config/tokens,
#  and backs up user state with automatic recovery on failure.
# =============================================================================
set -euo pipefail

TAG="${GPA_TAG:-}"
TARGET_DIR="${GPA_DIR:-$HOME/gemini-pc-agent}"
API_BASE="${GPA_API_BASE:-https://api.github.com/repos/aksri648/geminipcagent_rust}"
DOWNLOAD_BASE="${GPA_DOWNLOAD_BASE:-https://github.com/aksri648/geminipcagent_rust/releases/download}"
SKIP_SETUP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag) TAG="${2:-}"; shift 2 ;;
    --dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --api-base) API_BASE="${2:-}"; shift 2 ;;
    --download-base) DOWNLOAD_BASE="${2:-}"; shift 2 ;;
    --skip-setup) SKIP_SETUP=1; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+(-(rc|alpha|beta)\.[0-9]+)?$'
STABLE_TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+$'

assert_safe_url() {
  local url="$1"
  local base="${2%/}"
  local scheme host rest
  scheme="${url%%://*}"
  rest="${url#*://}"
  host="${rest%%/*}"
  host="${host%%:*}"
  host="${host,,}"
  if [[ "$scheme" != "https" && "$host" != "127.0.0.1" && "$host" != "localhost" ]]; then
    echo "Refusing non-HTTPS download URL: $url" >&2
    exit 1
  fi
  if [[ "$url" != "$base"* ]]; then
    echo "URL $url does not match expected base $base" >&2
    exit 1
  fi
}

http_get() {
  local url="$1"
  local out="$2"
  local base="$3"
  assert_safe_url "$url" "$base"
  local part="${out}.part"
  rm -f "$part"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$part"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$part" "$url"
  else
    echo "ERROR: Neither curl nor wget is installed." >&2
    exit 1
  fi
  if [[ ! -s "$part" ]]; then
    echo "ERROR: Downloaded file is empty or incomplete: $url" >&2
    rm -f "$part"
    exit 1
  fi
  mv -f "$part" "$out"
}

compute_sha256() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$f" | awk '{print tolower($NF)}'
  else
    echo "ERROR: No SHA-256 tool found (need sha256sum, shasum, or openssl)." >&2
    exit 1
  fi
}

verify_sha256_manifest() {
  local manifest="$1"
  local filepath="$2"
  local expected_name="$3"
  if [[ "$expected_name" == */* || "$expected_name" == *\\* || "$expected_name" == *..* ]]; then
    echo "Unsafe filename rejected: $expected_name" >&2
    exit 1
  fi
  local actual_hash
  actual_hash="$(compute_sha256 "$filepath")"

  local found_hash=""
  declare -A seen=()
  local raw line digest fname
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="$(printf '%s' "$raw" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [[ -z "$line" ]] && continue
    if [[ "$line" =~ ^([0-9a-fA-F]{64})[[:space:]]+\*?([^[:space:]/\\]+)$ ]]; then
      digest="${BASH_REMATCH[1],,}"
      fname="${BASH_REMATCH[2]}"
    else
      echo "Malformed SHA256SUMS.txt entry: $line" >&2
      exit 1
    fi
    if [[ "$fname" == "SHA256SUMS.txt" ]]; then
      echo "Invalid manifest: SHA256SUMS.txt must not reference itself." >&2
      exit 1
    fi
    if [[ -n "${seen[$fname]+x}" ]]; then
      echo "Duplicate filename in SHA256SUMS.txt: $fname" >&2
      exit 1
    fi
    seen["$fname"]="$digest"
    if [[ "$fname" == "$expected_name" ]]; then
      found_hash="$digest"
    fi
  done < "$manifest"

  if [[ -z "$found_hash" ]]; then
    echo "Missing entry '$expected_name' in SHA256SUMS.txt" >&2
    exit 1
  fi
  if [[ "$actual_hash" != "$found_hash" ]]; then
    echo "SHA-256 mismatch for $expected_name: expected $found_hash, got $actual_hash" >&2
    exit 1
  fi
  printf '%s\n' "$actual_hash"
}

resolve_stable_tag() {
  local rel_json="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -r '
      (if type == "array" then . else [.] end)
      | map(select((.draft // false) == false and (.prerelease // false) == false))
      | map(.tag_name // "")
      | map(select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$")))
      | .[0] // empty
    ' "$rel_json"
  else
    awk '
      /"draft"[[:space:]]*:[[:space:]]*true/ { bad=1 }
      /"prerelease"[[:space:]]*:[[:space:]]*true/ { bad=1 }
      /"tag_name"[[:space:]]*:[[:space:]]*"v[0-9]+\.[0-9]+\.[0-9]+"/ {
        if (!bad) {
          s=$0
          sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "", s)
          sub(/".*/, "", s)
          if (s ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/) { print s; exit 0 }
        }
      }
      /^\}[[:space:]]*,?[[:space:]]*$/ { bad=0 }
    ' "$rel_json"
  fi
}

verify_release_tag_json() {
  local rel_json="$1"
  local req_tag="$2"
  if command -v jq >/dev/null 2>&1; then
    local is_draft actual_tag
    is_draft="$(jq -r '.draft // false' "$rel_json")"
    actual_tag="$(jq -r '.tag_name // ""' "$rel_json")"
    if [[ "$is_draft" == "true" ]]; then
      echo "Release $req_tag is a draft and cannot be installed." >&2
      exit 1
    fi
    if [[ "$actual_tag" != "$req_tag" ]]; then
      echo "Metadata tag_name mismatch: $actual_tag != $req_tag" >&2
      exit 1
    fi
  else
    if grep -Eq '"draft"[[:space:]]*:[[:space:]]*true' "$rel_json"; then
      echo "Release $req_tag is a draft and cannot be installed." >&2
      exit 1
    fi
    local actual_tag
    actual_tag="$(grep -Eo '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' "$rel_json" | head -n1 | sed -E 's/.*"([^"]+)"$/\1/' || true)"
    if [[ "$actual_tag" != "$req_tag" ]]; then
      echo "Metadata tag_name mismatch: $actual_tag != $req_tag" >&2
      exit 1
    fi
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -z "$TAG" ]]; then
  REL_JSON="$TMP_DIR/releases.json"
  http_get "${API_BASE%/}/releases" "$REL_JSON" "$API_BASE"
  TAG="$(resolve_stable_tag "$REL_JSON")"
  if [[ -z "$TAG" || ! "$TAG" =~ $STABLE_TAG_REGEX ]]; then
    echo "ERROR: No stable release found." >&2
    exit 1
  fi
else
  if [[ ! "$TAG" =~ $TAG_REGEX ]]; then
    echo "ERROR: Invalid release tag format '$TAG' (expected vX.Y.Z)." >&2
    exit 1
  fi
  REL_JSON="$TMP_DIR/release_tag.json"
  http_get "${API_BASE%/}/releases/tags/${TAG}" "$REL_JSON" "$API_BASE"
  verify_release_tag_json "$REL_JSON" "$TAG"
fi

ARCHIVE_NAME="gemini-pc-agent-${TAG}.tar.gz"
REL_DL_BASE="${DOWNLOAD_BASE%/}/${TAG}"

echo "=== Gemini PC Agent Verified Installer (Linux) ==="
echo "Target version : $TAG"
echo "Target folder  : $TARGET_DIR"

SUMS_PATH="$TMP_DIR/SHA256SUMS.txt"
TAR_PATH="$TMP_DIR/${ARCHIVE_NAME}"

echo "[1/4] Downloading SHA256SUMS.txt and ${ARCHIVE_NAME} from release ${TAG}..."
http_get "${REL_DL_BASE}/SHA256SUMS.txt" "$SUMS_PATH" "$REL_DL_BASE"
http_get "${REL_DL_BASE}/${ARCHIVE_NAME}" "$TAR_PATH" "$REL_DL_BASE"

echo "[2/4] Verifying SHA-256 checksum..."
VERIFIED_HASH="$(verify_sha256_manifest "$SUMS_PATH" "$TAR_PATH" "$ARCHIVE_NAME")"
echo "      Verified ${ARCHIVE_NAME} (${VERIFIED_HASH})"

echo "[3/4] Extracting verified release archive..."
EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$TAR_PATH" -C "$EXTRACT_DIR"
SRC_DIR="$(find "$EXTRACT_DIR" -mindepth 1 -maxdepth 1 -type d | head -n1)"
if [[ -z "$SRC_DIR" ]]; then
  echo "ERROR: Extracted archive did not contain a root directory." >&2
  exit 1
fi

USER_DATA_FILES=(
  config.json secret-token.txt admin-token.txt admin-totp.txt
  memory.md AGENT_RULES.md prompts.json tasks.json profiles.json mcp_servers.json
)

if [[ -d "$TARGET_DIR" ]]; then
  STAMP="$(date +%Y%m%d_%H%M%S)"
  BACKUP_DIR="$TARGET_DIR/.upgrade_backup_${STAMP}"
  mkdir -p "$BACKUP_DIR"
  for uf in "${USER_DATA_FILES[@]}"; do
    if [[ -f "$TARGET_DIR/$uf" ]]; then
      cp -p "$TARGET_DIR/$uf" "$BACKUP_DIR/$uf"
    fi
  done
  echo "      Backed up existing user config/tokens to $BACKUP_DIR"
  restore_backup() {
    echo "WARNING: Upgrade failed; restoring user files from $BACKUP_DIR..." >&2
    for uf in "${USER_DATA_FILES[@]}"; do
      if [[ -f "$BACKUP_DIR/$uf" ]]; then
        cp -p "$BACKUP_DIR/$uf" "$TARGET_DIR/$uf"
      fi
    done
  }
  trap 'restore_backup; rm -rf "$TMP_DIR"' ERR
  skip_list=()
  for uf in "${USER_DATA_FILES[@]}"; do
    if [[ -e "$TARGET_DIR/$uf" ]]; then
      skip_list+=("$uf")
    fi
  done
  (
    cd "$SRC_DIR"
    for item in * .[!.]* ..?*; do
      [[ -e "$item" ]] || continue
      skip=0
      for ex in "${skip_list[@]:-}"; do
        if [[ "$item" == "$ex" ]]; then
          skip=1
          break
        fi
      done
      if [[ "$skip" == "0" ]]; then
        cp -a "$item" "$TARGET_DIR/"
      fi
    done
  )
  trap 'rm -rf "$TMP_DIR"' EXIT
else
  mkdir -p "$(dirname "$TARGET_DIR")"
  mv "$SRC_DIR" "$TARGET_DIR"
fi

if [[ "$SKIP_SETUP" == "0" ]]; then
  echo "[4/4] Running setup.sh..."
  cd "$TARGET_DIR"
  chmod +x setup.sh start.sh new-token.sh install-autostart.sh
  ./setup.sh
else
  echo "[4/4] Setup skipped (--skip-setup)."
fi

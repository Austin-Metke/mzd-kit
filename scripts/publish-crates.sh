#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Idempotent topological crates.io publisher / dry-run verifier for mzd-kit SDK & boot crates (#16).
#
# Publishes crates in strict dependency tiers, skipping any crate@version already present in the
# crates.io sparse index and polling the sparse index per tier (bounded 2 s interval) instead of
# sleeping blindly after every crate.
#
# Usage:
#   ./scripts/publish-crates.sh --dry-run [--allow-dirty] [--include-vm]
#   ./scripts/publish-crates.sh --execute [--include-vm]   # requires CARGO_REGISTRY_TOKEN

set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
MODE="dry-run"
ALLOW_DIRTY=0
INCLUDE_VM=0
INDEX_POLL_TIMEOUT_SECS="${MZD_CRATES_WAIT_SECS:-90}"
INDEX_POLL_INTERVAL_SECS="${MZD_CRATES_POLL_INTERVAL_SECS:-2}"
CRATES_INDEX_BASE_URL="${MZD_CRATES_INDEX_BASE_URL:-https://index.crates.io}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--dry-run | --execute] [--allow-dirty] [--include-vm]

Options:
  --dry-run       Verify packaging & dependency resolution via \`cargo publish --dry-run\` (default).
  --execute       Publish missing versions to crates.io in topological tiers (requires CARGO_REGISTRY_TOKEN).
  --allow-dirty   Pass --allow-dirty to \`cargo publish --dry-run\` (forbidden with --execute).
  --include-vm    Explicitly include \`mzd-vm\` (also auto-included when \`mzd-vm\` pins a crates.io \`mzd-protocol\` version).
  -h, --help      Show this help message.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --execute) MODE="execute" ;;
    --allow-dirty) ALLOW_DIRTY=1 ;;
    --include-vm) INCLUDE_VM=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if ! [[ "$INDEX_POLL_TIMEOUT_SECS" =~ ^[0-9]+$ ]] || ! [[ "$INDEX_POLL_INTERVAL_SECS" =~ ^[0-9]+$ ]] || [ "$INDEX_POLL_INTERVAL_SECS" -lt 1 ]; then
  echo "ERROR: MZD_CRATES_WAIT_SECS (${INDEX_POLL_TIMEOUT_SECS}) must be >= 0 and MZD_CRATES_POLL_INTERVAL_SECS (${INDEX_POLL_INTERVAL_SECS}) must be >= 1" >&2
  exit 2
fi

if [ "$MODE" = "execute" ] && [ "$ALLOW_DIRTY" -eq 1 ]; then
  echo "ERROR: --allow-dirty is forbidden with --execute" >&2
  exit 2
fi

if [ "$MODE" = "execute" ] && [ -z "${CARGO_REGISTRY_TOKEN:-}" ]; then
  echo "ERROR: CARGO_REGISTRY_TOKEN must be set for --execute" >&2
  exit 2
fi

ADD_VM=0
if [ "$INCLUDE_VM" -eq 1 ]; then
  ADD_VM=1
elif grep -Eq 'mzd-protocol[[:space:]]*=[[:space:]]*\{[^}]*version[[:space:]]*=' "$REPO_DIR/sdk/crates/mzd-vm/Cargo.toml" 2>/dev/null; then
  ADD_VM=1
fi

# Strict topological dependency tiers (10 crates, or 11 with mzd-vm):
#   Tier 0: mzd-boot-layout, mzd-protocol
#   Tier 1: mzdd-core, mzd-boot-kexec, mzd-dmabuf-egl, mzd-display
#   Tier 2: mzd-boot-menu
#   Tier 3: mzd-option-a2-ffx00
#   Tier 4: mzd-pack
#   Tier 5: mzd-check [, mzd-vm]
TIER5="mzd-check"
if [ "$ADD_VM" -eq 1 ]; then
  TIER5="mzd-check mzd-vm"
fi
TIERS=(
  "mzd-boot-layout mzd-protocol"
  "mzdd-core mzd-boot-kexec mzd-dmabuf-egl mzd-display"
  "mzd-boot-menu"
  "mzd-option-a2-ffx00"
  "mzd-pack"
  "$TIER5"
)

CRATES=()
for tier in "${TIERS[@]}"; do
  read -r -a tier_items <<< "$tier"
  for c in "${tier_items[@]}"; do
    CRATES+=("$c")
  done
done

cd "$REPO_DIR"

# Resolve all workspace crate versions once (avoids 11 repeated cargo metadata calls).
METADATA_JSON="$(cargo metadata --no-deps --format-version 1)"
crate_version() {
  local pkg="$1"
  python3 -B -c 'import json, sys; pkg = sys.argv[1]; m = json.loads(sys.stdin.read()); print(next(p["version"] for p in m["packages"] if p["name"] == pkg))' "$pkg" <<< "$METADATA_JSON"
}

crate_exists_on_crates_io() {
  local pkg="$1" ver="$2"
  local low idx_path tmp_body http_code
  low="$(printf '%s' "$pkg" | tr '[:upper:]' '[:lower:]')"
  case "${#low}" in
    1) idx_path="1/${low}" ;;
    2) idx_path="2/${low}" ;;
    3) idx_path="3/${low%"${low#?}"}/${low}" ;;
    *) idx_path="${low:0:2}/${low:2:2}/${low}" ;;
  esac
  tmp_body="$(mktemp)"
  http_code="$(curl -sS --max-time 15 -H "Cache-Control: no-cache" -o "$tmp_body" -w '%{http_code}' "${CRATES_INDEX_BASE_URL%/}/${idx_path}")" || {
    rm -f "$tmp_body"
    echo "ERROR: failed querying crates.io sparse index for ${pkg}" >&2
    return 2
  }
  if [ "$http_code" = "404" ]; then
    rm -f "$tmp_body"
    return 1
  fi
  if [ "$http_code" != "200" ]; then
    rm -f "$tmp_body"
    echo "ERROR: crates.io sparse index returned HTTP ${http_code} for ${pkg}" >&2
    return 2
  fi
  local py_rc=0
  python3 -B -c '
import json, sys
target, path = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding="utf-8") as fh:
        lines = [ln for ln in fh if ln.strip()]
    if not lines:
        print(f"ERROR: empty crates.io sparse index response for version {target}", file=sys.stderr)
        sys.exit(2)
    found = False
    for ln in lines:
        rec = json.loads(ln)
        if not isinstance(rec, dict):
            print(f"ERROR: non-object crates.io sparse index entry for version {target}", file=sys.stderr)
            sys.exit(2)
        if rec.get("vers") == target:
            found = True
    sys.exit(0 if found else 1)
except (json.JSONDecodeError, UnicodeDecodeError, OSError, AttributeError) as exc:
    print(f"ERROR: malformed crates.io sparse index response: {exc}", file=sys.stderr)
    sys.exit(2)
' "$ver" "$tmp_body" || py_rc=$?
  rm -f "$tmp_body"
  if [ "$py_rc" -eq 0 ]; then
    return 0
  elif [ "$py_rc" -eq 1 ]; then
    return 1
  fi
  return 2
}

wait_for_crates_in_index() {
  local tier_idx="$1"
  shift
  local pending=("$@")
  [ "${#pending[@]}" -gt 0 ] || return 0
  [ "$INDEX_POLL_TIMEOUT_SECS" -gt 0 ] || return 0

  local started elapsed still_missing item pkg ver rc
  started="$(date +%s)"
  echo "  [WAIT] Polling crates.io sparse index for Tier ${tier_idx} (${pending[*]}, interval=${INDEX_POLL_INTERVAL_SECS}s, timeout=${INDEX_POLL_TIMEOUT_SECS}s)..."
  while true; do
    still_missing=()
    for item in "${pending[@]}"; do
      pkg="${item%@*}"
      ver="${item#*@}"
      rc=0
      crate_exists_on_crates_io "$pkg" "$ver" || rc=$?
      if [ "$rc" -eq 0 ]; then
        continue
      elif [ "$rc" -eq 1 ]; then
        still_missing+=("$item")
      else
        echo "  [WARN] transient crates.io sparse index error polling ${item}; retrying until timeout" >&2
        still_missing+=("$item")
      fi
    done

    elapsed="$(( $(date +%s) - started ))"
    if [ "${#still_missing[@]}" -eq 0 ]; then
      echo "  [READY] Tier ${tier_idx} indexed on crates.io in ${elapsed}s"
      return 0
    fi
    if [ "$elapsed" -ge "$INDEX_POLL_TIMEOUT_SECS" ]; then
      echo "ERROR: timed out after ${elapsed}s waiting for crates.io sparse index visibility: ${still_missing[*]}" >&2
      return 1
    fi
    pending=("${still_missing[@]}")
    sleep "$INDEX_POLL_INTERVAL_SECS"
  done
}

if [ "$MODE" = "dry-run" ]; then
  echo "=== Crates.io Multi-Crate Publish Dry-Run (${#CRATES[@]} crates) ==="
  CMD=(cargo publish --dry-run --locked)
  [ "$ALLOW_DIRTY" -eq 1 ] && CMD+=(--allow-dirty)
  for c in "${CRATES[@]}"; do
    CMD+=(-p "$c")
  done
  "${CMD[@]}"
  echo "PUBLISH_CRATES_DRY_RUN_OK: ${CRATES[*]}"
  exit 0
fi

echo "=== Publishing mzd-kit Crates to crates.io (${#CRATES[@]} crates across ${#TIERS[@]} tiers) ==="
PUBLISHED=0
SKIPPED=0
LAST_TIER_IDX="$(( ${#TIERS[@]} - 1 ))"

for tier_idx in "${!TIERS[@]}"; do
  tier_published=()
  read -r -a tier_crates <<< "${TIERS[$tier_idx]}"
  for c in "${tier_crates[@]}"; do
    ver="$(crate_version "$c")"
    rc=0
    crate_exists_on_crates_io "$c" "$ver" || rc=$?
    if [ "$rc" -eq 0 ]; then
      echo "  [SKIP] ${c}@${ver} already published on crates.io"
      SKIPPED=$((SKIPPED + 1))
      continue
    elif [ "$rc" -ne 1 ]; then
      echo "ERROR: aborting publish due to crates.io index lookup failure for ${c}@${ver}" >&2
      exit 1
    fi
    echo "  [PUBLISH] Tier ${tier_idx}: ${c}@${ver} ..."
    cargo publish --locked -p "$c"
    PUBLISHED=$((PUBLISHED + 1))
    tier_published+=("${c}@${ver}")
  done

  if [ "${#tier_published[@]}" -gt 0 ] && [ "$tier_idx" -lt "$LAST_TIER_IDX" ]; then
    wait_for_crates_in_index "$tier_idx" "${tier_published[@]}"
  fi
done

echo "PUBLISH_CRATES_OK: published=${PUBLISHED} skipped=${SKIPPED}"

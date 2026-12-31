#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Enforces structural LOC ceilings and monotonic Clippy suppression ratchets
# across the mzd-kit workspace (`scripts/structure-ratchet.json`) via pure-Rust `mzd-check structure`.
#
# Usage:
#   ./scripts/check-structure.sh [--ratchet <PATH>] [--dump-baseline]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# shellcheck source=bsp/scripts/lib/host-tools.sh
source "${REPO_DIR}/bsp/scripts/lib/host-tools.sh"

MZD_CHECK="$(resolve_mzd_check_bin "${REPO_DIR}")"
exec "${MZD_CHECK}" structure --repo-root "${REPO_DIR}" "$@"

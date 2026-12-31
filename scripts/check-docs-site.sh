#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Validate docs/site/ HTML structure, inline & external JS syntax (node --check),
# local relative asset/file links, and in-page anchors ahead of GitHub Pages deploy
# via pure-Rust `cargo xtask docs-site`.
#
# Usage:
#   ./scripts/check-docs-site.sh [--root <repo_dir>]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="${REPO_DIR}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "Error: --root requires a directory path" >&2
        exit 2
      fi
      ROOT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

# shellcheck source=bsp/scripts/lib/host-tools.sh
source "${REPO_DIR}/bsp/scripts/lib/host-tools.sh"

XTASK_BIN="$(resolve_xtask_bin "${REPO_DIR}")"
exec "${XTASK_BIN}" docs-site --root "${ROOT_DIR}"

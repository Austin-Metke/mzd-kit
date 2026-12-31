#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit: ARMv7 Vivante GC2000 (etnaviv + kmsro) Mesa GBM/EGL/GLES2 Userspace Stager
#
# Cross-compiles lean upstream Mesa 24.0.9 inside `mazda-linux6-builder:latest`
# against Debian Bookworm armhf (glibc 2.36, libdrm 2.4.114) with `etnaviv,kmsro`
# Gallium DRI (`dri/etnaviv_dri.so` + `dri/imx-drm_dri.so`), GLES2-only (`-Dopengl=false`),
# zero `xmlconfig`/`libexpat.so.1`, and on-disk `etnaviv` shader cache (`-Dshader-cache=enabled`,
# SHA-1 build-id).
#
# Usage:
#   ./bsp/scripts/build-etnaviv-userspace.sh [--out DIR] [--cpio PATH] [--image IMAGE]
#
# All builds run cleanly inside Docker; host OS is untouched.

set -euo pipefail

PROFILE="${GREENLIGHT_SYSROOT_PROFILE:-bookworm}"
MODE="lean"
OUT_DIR=""
CPIO_OUT=""
DOCKER_IMAGE="${DOCKER_IMAGE:-}"
MESA_VER="${MESA_VER:-}"
MESA_TARBALL_URL="${MESA_TARBALL_URL:-}"
MESA_TARBALL_SHA256="${MESA_TARBALL_SHA256:-}"
JOBS="${JOBS:-}"
PRINT_CONFIG_ONLY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --profile bookworm   Target sysroot profile (default: bookworm)
  --mode lean          Cross-compile minimal etnaviv+kmsro GBM/EGL/GLES2 runtime (default: lean)
  --mesa-ver VER       Override Mesa version (default: 24.0.9)
  --out DIR            Staging overlay root directory (default: ./build/etnaviv-overlay-lean)
  --cpio PATH          Output .cpio.gz archive path
  --image IMAGE        Docker builder image override (default: mazda-linux6-builder:latest)
  --jobs N             Parallel build jobs inside Docker (default: nproc)
  --print-config       Print resolved profile/version/image/paths and exit 0 (no Docker)
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE="${2:?--profile requires bookworm}"
      shift 2
      ;;
    --mode)
      MODE="${2:?--mode requires lean}"
      shift 2
      ;;
    --mesa-ver)
      MESA_VER="${2:?--mesa-ver requires a version string}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:?--out requires a directory path}"
      shift 2
      ;;
    --cpio)
      CPIO_OUT="${2:?--cpio requires a file path}"
      shift 2
      ;;
    --image)
      DOCKER_IMAGE="${2:?--image requires a Docker image name}"
      shift 2
      ;;
    --jobs)
      JOBS="${2:?--jobs requires an integer}"
      shift 2
      ;;
    --print-config)
      PRINT_CONFIG_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$PROFILE" != "bookworm" ]; then
  echo "ERROR: unsupported --profile '$PROFILE' (expected 'bookworm')" >&2
  exit 2
fi
if [ "$MODE" != "lean" ]; then
  echo "ERROR: unsupported --mode '$MODE' (expected 'lean')" >&2
  exit 2
fi

if [ -n "$JOBS" ]; then
  case "$JOBS" in
    *[!0-9]*)
      echo "ERROR: --jobs must be a positive integer (got '$JOBS')" >&2
      exit 2
      ;;
  esac
  if [ "$JOBS" -le 0 ]; then
    echo "ERROR: --jobs must be > 0" >&2
    exit 2
  fi
fi

: "${DOCKER_IMAGE:=mazda-linux6-builder:latest}"
: "${MESA_VER:=24.0.9}"
if [ -z "$MESA_TARBALL_URL" ]; then
  MESA_TARBALL_URL="https://archive.mesa3d.org/mesa-${MESA_VER}.tar.xz"
  if [ "$MESA_VER" = "24.0.9" ] && [ -z "$MESA_TARBALL_SHA256" ]; then
    MESA_TARBALL_SHA256="51aa686ca4060e38711a9e8f60c8f1efaa516baf411946ed7f2c265cd582ca4c"
  fi
fi

case "$MESA_VER" in
  ''|*[!A-Za-z0-9._+-]*)
    echo "ERROR: invalid MESA_VER '$MESA_VER'" >&2
    exit 2
    ;;
esac

check_safe_host_path() {
  local cand="$1" flag="$2" walk parent probe canon check
  case "$cand" in
    ".."|".."/*|*"/.."|*"/../"*)
      echo "ERROR: refusing parent traversal ('..') in ${flag}: $cand" >&2
      exit 1
      ;;
  esac
  while [ "$cand" != "/" ] && [ "${cand%/}" != "$cand" ]; do
    cand="${cand%/}"
  done
  if [ -L "$cand" ]; then
    echo "ERROR: refusing symlink ${flag}: $cand" >&2
    exit 1
  fi
  walk="$cand"
  while [ -n "$walk" ] && [ "$walk" != "/" ] && [ "$walk" != "." ]; do
    if [ "$walk" != "/tmp" ] && [ "$walk" != "/var" ] && [ -L "$walk" ]; then
      echo "ERROR: refusing symlink path component ($walk) for ${flag}: $cand" >&2
      exit 1
    fi
    parent="$(dirname "$walk")"
    [ "$parent" = "$walk" ] && break
    walk="$parent"
  done
  probe="$cand"
  while [ ! -e "$probe" ]; do
    parent="$(dirname "$probe")"
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  canon="$(cd -- "$probe" 2>/dev/null && pwd -P || echo "$probe")"
  for check in "$cand" "$canon"; do
    case "$check" in
      /|/bin|/bin/*|/sbin|/sbin/*|/usr|/usr/*|/etc|/etc/*|/private/etc|/private/etc/*|/System|/System/*|/jci|/jci/*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "ERROR: refusing protected system directory ${flag}: $cand (resolved: $canon)" >&2
        exit 1
        ;;
    esac
  done
}

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$REPO_DIR/build/etnaviv-overlay-${MODE}"
fi
while [ "$OUT_DIR" != "/" ] && [ "${OUT_DIR%/}" != "$OUT_DIR" ]; do
  OUT_DIR="${OUT_DIR%/}"
done
check_safe_host_path "$OUT_DIR" "--out"

if [ -z "$CPIO_OUT" ]; then
  CPIO_OUT="$(dirname "$OUT_DIR")/greenlight-etnaviv-overlay-${MODE}.cpio.gz"
fi
check_safe_host_path "$CPIO_OUT" "--cpio"
if [ -L "${CPIO_OUT%.gz}.xz" ]; then
  echo "ERROR: refusing pre-existing symlink at ${CPIO_OUT%.gz}.xz" >&2
  exit 1
fi

if [ "$PRINT_CONFIG_ONLY" -eq 1 ]; then
  echo "PROFILE=${PROFILE}"
  echo "MODE=${MODE}"
  echo "MESA_VER=${MESA_VER}"
  echo "MESA_TARBALL_URL=${MESA_TARBALL_URL}"
  echo "DOCKER_IMAGE=${DOCKER_IMAGE}"
  echo "OUT_DIR=${OUT_DIR}"
  echo "CPIO_OUT=${CPIO_OUT}"
  exit 0
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd -P)"
mkdir -p "$(dirname "$CPIO_OUT")"
CPIO_DIR="$(cd -- "$(dirname "$CPIO_OUT")" && pwd -P)"
CPIO_NAME="$(basename "$CPIO_OUT")"

echo "=== mzd-kit Etnaviv ARMv7 Userspace Stager ==="
echo "  profile   : ${PROFILE}"
echo "  mode      : ${MODE}"
echo "  mesa_ver  : ${MESA_VER}"
echo "  image     : ${DOCKER_IMAGE}"
echo "  overlay   : ${OUT_DIR}"
echo "  cpio.gz   : ${CPIO_DIR}/${CPIO_NAME}"

BASE_ROOTFS_LIBS="ld-linux-armhf.so.3 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1 libstdc++.so.6"
ETNAVIV_LIB_DIR="$(cd "$(dirname "$0")/lib" && pwd)"

docker run --rm \
  -v "${OUT_DIR}:/out" \
  -v "${CPIO_DIR}:/cpio_out" \
  -v "${ETNAVIV_LIB_DIR}:/etnaviv-lib:ro" \
  -e MESA_VER="${MESA_VER}" \
  -e MESA_TARBALL_URL="${MESA_TARBALL_URL}" \
  -e MESA_TARBALL_SHA256="${MESA_TARBALL_SHA256}" \
  -e CPIO_NAME="${CPIO_NAME}" \
  -e JOBS="${JOBS}" \
  -e BASE_ROOTFS_LIBS="${BASE_ROOTFS_LIBS}" \
  "${DOCKER_IMAGE}" bash /etnaviv-lib/etnaviv-bookworm-lean.sh

echo "=== DONE: staged overlay at ${OUT_DIR} and archive at ${CPIO_DIR}/${CPIO_NAME} ==="

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit — Reproducible Debian Bookworm (12) ARMv7 (`armhf`) Sysroot & Public Firmware Builder (#17)
#
# Builds a clean, zero-sudo Debian 12 Bookworm `armhf` userspace sysroot + BusyBox base initramfs
# + public Debian `non-free-firmware` / `wireless-regdb` runtime files consumed by
# `bsp/scripts/build-base-image.sh`:
#   - `<out>/arm-tools/rootfs/`  (glibc 2.36, libstdc++6, alsa-utils, v4l-utils, iw, dbus, bluez, hostapd)
#   - `<out>/initramfs.cpio.gz`  (deterministic `busybox-static:armhf` base CPIO)
#   - `<out>/wl128x-fw5/wl128x-fw-5-mr.bin`                (Debian `firmware-ti-connectivity`)
#   - `<out>/cmu-bins/lib/firmware/ti-connectivity/{wl1271,wl128x}-nvs.bin` (Debian test NVS)
#   - `<out>/sdma-imx6q.bin`                                (Debian `firmware-misc-nonfree`)
#   - `<out>/regulatory.db` + `<out>/regulatory.db.p7s`     (Debian `wireless-regdb`)
#
# Optional proprietary runtime blobs (`TI128x_INIT.bts` + `vpu_fw_imx6q_311.bin`) are NEVER committed
# to git; supply them via `--blobs-dir <DIR>` (or repo secrets in `.github/workflows/release.yml`).
#
# Usage:
#   ./bsp/scripts/build-bookworm-sysroot.sh --out ./work/sysroot [--blobs-dir /path/to/fw]

set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=bsp/scripts/lib/host-tools.sh
source "${REPO_DIR}/bsp/scripts/lib/host-tools.sh"
OUT_DIR="$REPO_DIR/work/sysroot"
DOCKER_IMAGE="${DOCKER_IMAGE:-debian:bookworm-slim}"
BLOBS_DIR=""
PRINT_CONFIG_ONLY=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --out DIR        Destination sysroot directory (default: ./work/sysroot)
  --image IMAGE    Debian Bookworm Docker image (default: debian:bookworm-slim)
  --blobs-dir DIR  Optional TI128x_INIT.bts and board-calibrated wl128x-nvs.bin
                   (otherwise use the generic Debian WL128x NVS for testing)
  --print-config   Print resolved configuration without running Docker
  -h, --help       Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      OUT_DIR="${2:?--out requires a directory path}"
      shift 2
      ;;
    --image)
      DOCKER_IMAGE="${2:?--image requires a Docker image name}"
      shift 2
      ;;
    --blobs-dir)
      BLOBS_DIR="${2:?--blobs-dir requires a directory path}"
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

while [ "$OUT_DIR" != "/" ] && [ "${OUT_DIR%/}" != "$OUT_DIR" ]; do
  OUT_DIR="${OUT_DIR%/}"
done
check_safe_host_path "$OUT_DIR" "--out"
for p in "$OUT_DIR/arm-tools" "$OUT_DIR/arm-tools/rootfs" "$OUT_DIR/arm-tools/rootfs.tmp"; do
  if [ -L "$p" ]; then
    echo "ERROR: refusing pre-existing symlink at $p" >&2
    exit 1
  fi
done

if [ "$PRINT_CONFIG_ONLY" -eq 1 ]; then
  echo "SUITE=bookworm"
  echo "ARCH=armhf"
  echo "DOCKER_IMAGE=${DOCKER_IMAGE}"
  echo "OUT_DIR=${OUT_DIR}"
  echo "ROOTFS_DIR=${OUT_DIR}/arm-tools/rootfs"
  exit 0
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd -P)"

echo "=== mzd-kit Debian Bookworm (12) ARMv7 Sysroot & Public Firmware Builder ==="
echo "  image  : ${DOCKER_IMAGE}"
echo "  out    : ${OUT_DIR}"

docker run --rm \
  -v "${OUT_DIR}:/out" \
  -e HOST_UID="$(id -u)" \
  -e HOST_GID="$(id -g)" \
  "${DOCKER_IMAGE}" bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
export TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH=0

# Enable Debian Bookworm non-free-firmware + armhf architecture for public runtime firmware & libs
if [ -f /etc/apt/sources.list.d/debian.sources ]; then
  sed -i "s/^Components: main$/Components: main non-free-firmware non-free/" /etc/apt/sources.list.d/debian.sources
elif [ -f /etc/apt/sources.list ]; then
  sed -i "s/ main$/ main non-free-firmware non-free/" /etc/apt/sources.list
fi
dpkg --add-architecture armhf
apt-get update -qq
apt-get install -y -qq --no-install-recommends binutils-arm-linux-gnueabihf cpio gzip >/dev/null

SEED_PKGS=(
  libc6:armhf
  libstdc++6:armhf
  libgcc-s1:armhf
  libdrm2:armhf
  libexpat1:armhf
  zlib1g:armhf
  bluez:armhf
  dbus-daemon:armhf
  dbus-system-bus-common
  dbus-session-bus-common
  hostapd:armhf
  wpasupplicant:armhf
  iw:armhf
  iptables:armhf
  ca-certificates
  libcrypt1:armhf
  alsa-utils:armhf
  libasound2-data
  v4l-utils:armhf
)

echo "[1/4] Resolving Debian Bookworm (12) armhf transitive runtime package closure..."
SKIP_PREFIXES=(
  debconf dpkg perl init-system-helpers sysvinit systemd
  udev kmod adduser passwd base-passwd media-types
  openssl sensible-utils whiptail dialog lsof
  procps psmisc netbase lsb-base
)
declare -A SEEN_PKGS=()
declare -A SEED_MAP=()
declare -A RESOLVED_PKGS=()
for s in "${SEED_PKGS[@]}"; do
  SEED_MAP["$s"]=1
done
QUEUE=("${SEED_PKGS[@]}")
q_idx=0
while [ "$q_idx" -lt "${#QUEUE[@]}" ]; do
  pkg="${QUEUE[$q_idx]}"
  q_idx=$((q_idx + 1))
  if [ -n "${SEEN_PKGS[$pkg]+x}" ]; then
    continue
  fi
  SEEN_PKGS["$pkg"]=1
  base="${pkg%%:*}"
  if [ -z "${SEED_MAP[$pkg]+x}" ]; then
    skip_it=0
    for sp in "${SKIP_PREFIXES[@]}"; do
      if [ "$base" = "$sp" ] || [[ "$base" == "${sp}-"* ]]; then
        skip_it=1
        break
      fi
    done
    [ "$skip_it" -eq 1 ] && continue
  fi
  cand="$(apt-cache policy "$pkg" 2>/dev/null || true)"
  if [[ "$cand" != *"Candidate:"* ]] || [[ "$cand" == *"Candidate: (none)"* ]]; then
    if [[ "$pkg" == *:armhf ]]; then
      alt="$base"
      cand2="$(apt-cache policy "$alt" 2>/dev/null || true)"
      if [[ "$cand2" == *"Candidate:"* ]] && [[ "$cand2" != *"Candidate: (none)"* ]]; then
        pkg="$alt"
      else
        continue
      fi
    else
      continue
    fi
  fi
  RESOLVED_PKGS["$pkg"]=1
  while IFS= read -r dline; do
    dline="${dline#"${dline%%[![:space:]]*}"}"
    case "$dline" in
      Depends:*|PreDepends:*)
        dep="${dline#*:}"
        dep="${dep#"${dep%%[![:space:]]*}"}"
        if [[ "$dep" == \<*\> ]]; then
          dep="${dep#<}"
          dep="${dep%>}"
          dep_name="${dep%% *}"
          dep_name="${dep_name%%:*}"
        else
          dep_name="${dep%% *}"
          if [[ -n "$dep_name" && "$dep_name" != *:* ]]; then
            dep_name="${dep_name}:armhf"
          fi
        fi
        if [ -n "$dep_name" ] && [ -z "${SEEN_PKGS[$dep_name]+x}" ]; then
          QUEUE+=("$dep_name")
        fi
        ;;
    esac
  done < <(apt-cache depends --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances "$pkg" 2>/dev/null || true)
done
printf "%s\n" "${!RESOLVED_PKGS[@]}" | LC_ALL=C sort > /tmp/pkg-list.txt

echo "[2/4] Downloading & extracting $(wc -l < /tmp/pkg-list.txt | tr -d " ") Bookworm armhf .deb packages..."
mkdir -p /tmp/debs /tmp/stage-root
cd /tmp/debs
xargs -r apt-get download < /tmp/pkg-list.txt >/dev/null
for deb in *.deb; do
  dpkg-deb -x "$deb" /tmp/stage-root
done

# Ensure /lib/arm-linux-gnueabihf exists (UsrMerge-safe mirror if needed)
if [ -d /tmp/stage-root/usr/lib/arm-linux-gnueabihf ] && [ ! -e /tmp/stage-root/lib/arm-linux-gnueabihf ]; then
  mkdir -p /tmp/stage-root/lib
  ln -s ../usr/lib/arm-linux-gnueabihf /tmp/stage-root/lib/arm-linux-gnueabihf
fi
# Normalize Debian Bookworm sbin/bin placement so build-base-image.sh finds usr/bin/iw consistently
if [ ! -e /tmp/stage-root/usr/bin/iw ]; then
  for iw_cand in /tmp/stage-root/sbin/iw /tmp/stage-root/usr/sbin/iw /tmp/stage-root/bin/iw; do
    if [ -f "$iw_cand" ]; then
      mkdir -p /tmp/stage-root/usr/bin
      cp -f "$iw_cand" /tmp/stage-root/usr/bin/iw
      chmod 755 /tmp/stage-root/usr/bin/iw
      break
    fi
  done
fi
if [ ! -e /tmp/stage-root/usr/sbin/wpa_supplicant ] && [ -f /tmp/stage-root/sbin/wpa_supplicant ]; then
  mkdir -p /tmp/stage-root/usr/sbin
  cp -f /tmp/stage-root/sbin/wpa_supplicant /tmp/stage-root/usr/sbin/wpa_supplicant
  chmod 755 /tmp/stage-root/usr/sbin/wpa_supplicant
fi
if [ ! -e /tmp/stage-root/usr/sbin/xtables-legacy-multi ] && [ -f /tmp/stage-root/sbin/xtables-legacy-multi ]; then
  mkdir -p /tmp/stage-root/usr/sbin
  cp -f /tmp/stage-root/sbin/xtables-legacy-multi /tmp/stage-root/usr/sbin/xtables-legacy-multi
  chmod 755 /tmp/stage-root/usr/sbin/xtables-legacy-multi
fi
# Assemble deterministic Mozilla root CA bundle without running postinst update-ca-certificates.
MOZ_DIR="/tmp/stage-root/usr/share/ca-certificates/mozilla"
if [ ! -d "$MOZ_DIR" ]; then
  echo "FAIL: missing ca-certificates mozilla dir: $MOZ_DIR" >&2
  exit 1
fi
mkdir -p /tmp/stage-root/etc/ssl/certs
CA_OUT="/tmp/stage-root/etc/ssl/certs/ca-certificates.crt"
rm -f "$CA_OUT"
: > "$CA_OUT"
CA_CNT=0
while IFS= read -r crt_file; do
  [ -f "$crt_file" ] && [ ! -L "$crt_file" ] || continue
  if ! grep -Fq "-----BEGIN CERTIFICATE-----" "$crt_file" || ! grep -Fq "-----END CERTIFICATE-----" "$crt_file"; then
    echo "FAIL: malformed PEM certificate in $crt_file" >&2
    exit 1
  fi
  tr -d "\r" < "$crt_file" | awk "NF { print }" >> "$CA_OUT"
  CA_CNT=$((CA_CNT + 1))
done < <(LC_ALL=C find "$MOZ_DIR" -maxdepth 1 -name "*.crt" | LC_ALL=C sort)
if [ "$CA_CNT" -lt 50 ]; then
  echo "FAIL: expected >= 50 Mozilla root CAs, found $CA_CNT" >&2
  exit 1
fi
chmod 644 "$CA_OUT"
echo "OK: assembled deterministic etc/ssl/certs/ca-certificates.crt (${CA_CNT} certs, $(wc -c < "$CA_OUT" | tr -d " ") bytes)"

echo "[3/4] Building deterministic BusyBox armhf initramfs.cpio.gz & staging public Debian firmware..."
mkdir -p /tmp/bb-debs /tmp/bb-extract /tmp/bb-stage/bin
cd /tmp/bb-debs
apt-get download -qq busybox-static:armhf >/dev/null
for deb in *.deb; do
  dpkg-deb -x "$deb" /tmp/bb-extract
done
BB_BIN=""
for bb_cand in /tmp/bb-extract/bin/busybox /tmp/bb-extract/usr/bin/busybox; do
  if [ -f "$bb_cand" ] && [ ! -L "$bb_cand" ]; then
    BB_BIN="$bb_cand"
    break
  fi
done
if [ -z "$BB_BIN" ]; then
  echo "FAIL: busybox binary missing from busybox-static:armhf (checked /bin/busybox and /usr/bin/busybox)" >&2
  exit 1
fi
cp -f "$BB_BIN" /tmp/bb-stage/bin/busybox
chmod 755 /tmp/bb-stage/bin/busybox
cp -f "$BB_BIN" /out/.verify-busybox
chmod 755 /out/.verify-busybox
(
  cd /tmp/bb-stage
  LC_ALL=C find . -print0 | LC_ALL=C sort -z | cpio --null --reproducible -R 0:0 -o -H newc 2>/dev/null \
    | gzip -n -9 -c > /out/initramfs.cpio.gz
)

mkdir -p /tmp/fw-debs /tmp/fw-extract /out/wl128x-fw5 /out/cmu-bins/lib/firmware/ti-connectivity
cd /tmp/fw-debs
apt-get download -qq firmware-ti-connectivity firmware-misc-nonfree wireless-regdb >/dev/null
for deb in *.deb; do
  dpkg-deb -x "$deb" /tmp/fw-extract
done
cp -f /tmp/fw-extract/lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin /out/wl128x-fw5/wl128x-fw-5-mr.bin
mr_sha=$(sha256sum /out/wl128x-fw5/wl128x-fw-5-mr.bin | cut -d " " -f1)
if [ "$mr_sha" != "13de44b53a9b1e74e789f48835c11a820780c5e2f5df869689288c0eb8beebe9" ]; then
  echo "ERROR: wl128x-fw-5-mr.bin SHA-256 mismatch: got $mr_sha (expected Rev 7.5.7.0.50)" >&2
  exit 1
fi
# Debian wl1271-nvs.bin resolves to the WL127x layout. WL1285 needs its own NVS.
for nvs in wl1271-nvs.bin wl128x-nvs.bin; do
  cp --remove-destination -L "/tmp/fw-extract/lib/firmware/ti-connectivity/$nvs" "/out/cmu-bins/lib/firmware/ti-connectivity/$nvs"
done
cp -f /tmp/fw-extract/lib/firmware/imx/sdma/sdma-imx6q.bin /out/sdma-imx6q.bin
if [ -f /tmp/fw-extract/lib/firmware/regulatory.db-upstream ]; then
  cp -f /tmp/fw-extract/lib/firmware/regulatory.db-upstream /out/regulatory.db
  cp -f /tmp/fw-extract/lib/firmware/regulatory.db.p7s-upstream /out/regulatory.db.p7s
else
  cp -f /tmp/fw-extract/lib/firmware/regulatory.db /out/regulatory.db
  cp -f /tmp/fw-extract/lib/firmware/regulatory.db.p7s /out/regulatory.db.p7s
fi

echo "[4/4] Verifying Bookworm xtables plugins and runtime configs..."
for xt_mod in libxt_standard.so libxt_conntrack.so libxt_state.so libxt_udp.so libxt_tcp.so; do
  if [ ! -f "/tmp/stage-root/usr/lib/arm-linux-gnueabihf/xtables/${xt_mod}" ] && \
     [ ! -f "/tmp/stage-root/lib/arm-linux-gnueabihf/xtables/${xt_mod}" ]; then
    echo "FAIL: required Bookworm xtables plugin missing: ${xt_mod}" >&2
    exit 1
  fi
done
if [ ! -f /tmp/stage-root/usr/share/dbus-1/system.conf ] && [ ! -f /tmp/stage-root/etc/dbus-1/system.conf ]; then
  echo "FAIL: required Bookworm D-Bus system.conf missing" >&2
  exit 1
fi
if [ ! -f /tmp/stage-root/etc/dbus-1/system.d/bluetooth.conf ] && [ ! -f /tmp/stage-root/usr/share/dbus-1/system.d/bluetooth.conf ]; then
  echo "FAIL: required Bookworm BlueZ bluetooth.conf missing" >&2
  exit 1
fi
if [ ! -f /tmp/stage-root/usr/share/alsa/alsa.conf ] || [ ! -s /tmp/stage-root/etc/ssl/certs/ca-certificates.crt ]; then
  echo "FAIL: required Bookworm alsa.conf or ca-certificates.crt missing" >&2
  exit 1
fi

mkdir -p /tmp/stage-root/etc
printf "suite=bookworm\narch=armhf\n" > /tmp/stage-root/etc/greenlight-sysroot-profile

mkdir -p /out/arm-tools
rm -rf /out/arm-tools/rootfs.tmp
mv /tmp/stage-root /out/arm-tools/rootfs.tmp
rm -rf /out/arm-tools/rootfs
mv /out/arm-tools/rootfs.tmp /out/arm-tools/rootfs

chown -R "${HOST_UID}:${HOST_GID}" \
  /out/arm-tools \
  /out/initramfs.cpio.gz \
  /out/.verify-busybox \
  /out/wl128x-fw5 \
  /out/cmu-bins \
  /out/sdma-imx6q.bin \
  /out/regulatory.db \
  /out/regulatory.db.p7s
'

trap 'rm -f "${OUT_DIR}/.verify-busybox"' EXIT
MZD_CHECK_BIN="$(resolve_mzd_check_bin "${REPO_DIR}")"
echo "[host-verify] Auditing static ARMv7 BusyBox ELF & Bookworm sysroot DT_NEEDED/VERNEED closure..."
"${MZD_CHECK_BIN}" elf "${OUT_DIR}/.verify-busybox" \
  --static-busybox --min-bytes 100000 --require-applets "ash,switch_root,sha256sum"
rm -f "${OUT_DIR}/.verify-busybox"
"${MZD_CHECK_BIN}" sysroot-closure \
  --stage "${OUT_DIR}/arm-tools/rootfs" \
  --verify-verneed \
  --root-bin usr/bin/amixer \
  --root-bin usr/bin/aplay \
  --root-bin usr/bin/media-ctl \
  --root-bin usr/bin/v4l2-ctl \
  --root-bin usr/bin/dbus-daemon \
  --root-bin usr/bin/iw \
  --root-bin usr/sbin/hostapd \
  --root-bin usr/sbin/wpa_supplicant \
  --root-bin usr/sbin/xtables-legacy-multi \
  --root-bin usr/libexec/bluetooth/bluetoothd

if [ -n "$BLOBS_DIR" ]; then
  nvs="$BLOBS_DIR/wl128x-nvs.bin"
  if [ -e "$nvs" ] || [ -L "$nvs" ]; then
    nvs_bytes=""
    if [ -f "$nvs" ] && [ ! -L "$nvs" ]; then
      nvs_bytes="$(wc -c < "$nvs" | tr -d '[:space:]')"
    fi
    if [ "$nvs_bytes" != "1113" ]; then
      echo "ERROR: expected a regular 1113-byte WL128x NVS at $nvs" >&2
      exit 1
    fi
    cp -f "$nvs" "$OUT_DIR/cmu-bins/lib/firmware/ti-connectivity/wl128x-nvs.bin"
    echo "Staged wl128x-nvs.bin from --blobs-dir"
  fi
  if [ -f "$BLOBS_DIR/TI128x_INIT.bts" ] && [ ! -L "$BLOBS_DIR/TI128x_INIT.bts" ]; then
    cp -f "$BLOBS_DIR/TI128x_INIT.bts" "$OUT_DIR/cmu-bins/lib/firmware/TI128x_INIT.bts"
    echo "Staged TI128x_INIT.bts from --blobs-dir"
  fi
fi

echo "BOOKWORM_SYSROOT_READY: ${OUT_DIR}"

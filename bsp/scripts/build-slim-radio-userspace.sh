#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Greenlight OS: ARMv7 Slim Radio & D-Bus Userspace Cross-Builder (#50)
#
# Cross-compiles minimal, stripped ARMv7 hard-float binaries from pinned upstream
# source tarballs inside Docker into a cached overlay directory:
#   1. `dbus-daemon` + `libdbus-1.so.3` (dbus 1.14.10, --disable-systemd/--disable-selinux/
#      --disable-apparmor/--disable-libaudit) -> eliminates libsystemd, libgcrypt,
#      libgpg-error, libzstd, liblz4, libcap, liblzma (~-2.2 MiB uncompressed!).
#   2. `bluetoothd` (bluez 5.66, --disable-systemd/--disable-udev/--disable-backtrace +
#      minimal GAP/SDP/RFCOMM/iAP2/GATT daemon, no a2dp/avrcp/hid/obex/mesh/tools) ->
#      eliminates libdw + libelf + unused profiles (~-1.0 MiB uncompressed!).
#   3. `hostapd` (wpa 2.11, CONFIG_TLS=internal + CONFIG_INTERNAL_LIBTOMMATH +
#      nl80211/WPA2-PSK/CCMP/802.11n, NO OpenSSL/D-Bus/EAP/RADIUS/VLAN/SAE/WPS) ->
#      keeps CarPlay SoftAP strictly lean with zero OpenSSL bloat.
#   4. `wpa_supplicant` (wpa 2.11, statically linked against lean OpenSSL 3.5.10 LTS
#      with no-shared/no-module/enable-legacy and -Wl,--gc-sections) -> full WPA2-PSK,
#      WPA3-SAE + 802.11w PMF, 802.1X EAP-TLS (TLS 1.2 + 1.3, modern PBES2 + legacy
#      PBES1 PKCS#12 .p12/.pfx, separate PEM chains + encrypted private keys,
#      domain_suffix_match), and EAP-PEAP + MSCHAPv2 with ZERO libcrypto.so/libssl.so
#      or external ossl-modules/legacy.so in the initramfs!
#   5. Standard modern OpenSSH (`sshd`, `sshd-session`, `sshd-auth`, `ssh-keygen`, `sftp-server`,
#      `scp`; openssh 10.7p2, statically linked against lean OpenSSL 3.5.10 LTS via
#      `--with-ssl-dir=/tmp/ossl-static --without-ssl-engine --without-zlib --without-pam
#      --without-selinux --without-kerberos5 --without-audit --with-sandbox=no`) -> full
#      Ed25519, ECDSA (P-256/P-384/P-521), RSA (`rsa-sha2-256`/`rsa-sha2-512`), User CA certs
#      (`TrustedUserCAKeys` / `cert-authority`), `mlkem768x25519-sha256`, AES-GCM, and
#      `chacha20-poly1305@openssh.com` with multi-binary privsep (`chroot(/run/sshd)` + UID/GID
#      `sshd`), zero `PR_SET_SECCOMP` calls (kernel has `# CONFIG_SECCOMP is not set`), and zero
#      shared `libcrypto.so`/`libssl.so`/PAM/zlib/systemd/libatomic bloat (never auto-started
#      at boot; opt-in Developer Mode only).
#
# Output layout mirrors target rootfs paths:
#   <OUT>/usr/bin/dbus-daemon
#   <OUT>/lib/arm-linux-gnueabihf/libdbus-1.so.3
#   <OUT>/usr/libexec/bluetooth/bluetoothd
#   <OUT>/usr/sbin/hostapd
#   <OUT>/usr/sbin/wpa_supplicant
#   <OUT>/usr/sbin/sshd
#   <OUT>/usr/libexec/openssh/sshd-session
#   <OUT>/usr/libexec/openssh/sshd-auth
#   <OUT>/usr/libexec/openssh/sftp-server
#   <OUT>/usr/bin/ssh-keygen
#   <OUT>/usr/bin/scp
#   <OUT>/usr/share/greenlight/slim-radio-profile.txt
#
# Usage:
#   ./scripts/build-slim-radio-userspace.sh --out ./build/slim-radio-overlay

set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_DIR/build/slim-radio-overlay}"
DOCKER_IMAGE="${DOCKER_IMAGE:-mazda-linux6-builder:latest}"
JOBS="${JOBS:-}"

DBUS_VER="${DBUS_VER:-1.14.10}"
BLUEZ_VER="${BLUEZ_VER:-5.66}"
OPENSSL_VER="${OPENSSL_VER:-3.5.10}"
WPA_VER="${WPA_VER:-2.11}"
OPENSSH_VER="${OPENSSH_VER:-10.7p2}"

DBUS_URL="${DBUS_URL:-https://deb.debian.org/debian/pool/main/d/dbus/dbus_${DBUS_VER}.orig.tar.xz}"
BLUEZ_URL="${BLUEZ_URL:-https://www.kernel.org/pub/linux/bluetooth/bluez-${BLUEZ_VER}.tar.xz}"
OPENSSL_URL="${OPENSSL_URL:-https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz}"
WPA_URL="${WPA_URL:-https://deb.debian.org/debian/pool/main/w/wpa/wpa_${WPA_VER}.orig.tar.xz}"
OPENSSH_URL="${OPENSSH_URL:-https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VER}.tar.gz}"
OPENSSH_FALLBACK_URL="${OPENSSH_FALLBACK_URL-https://ftp.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VER}.tar.gz}"

DBUS_SHA256="${DBUS_SHA256:-ba1f21d2bd9d339da2d4aa8780c09df32fea87998b73da24f49ab9df1e36a50f}"
BLUEZ_SHA256="${BLUEZ_SHA256:-39fea64b590c9492984a0c27a89fc203e1cdc74866086efb8f4698677ab2b574}"
OPENSSL_SHA256="${OPENSSL_SHA256:-809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03}"
WPA_SHA256="${WPA_SHA256:-4bc22d37533b53f0e9dfc4788cd7798457908dfb57e08ab5894a721061e66247}"
OPENSSH_SHA256="${OPENSSH_SHA256:-16f91007ae0b9730bafaa2d5f2ecf085e03e815d2c4283c325b4bfbb20d12460}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [--out DIR] [--image IMAGE] [--jobs N]

Cross-compiles slim ARMv7 dbus-daemon/libdbus-1, bluetoothd, CONFIG_TLS=internal hostapd,
802.1X/WPA3-SAE wpa_supplicant (static lean OpenSSL ${OPENSSL_VER} LTS), and static-OpenSSL
OpenSSH (sshd, sshd-session, sshd-auth, ssh-keygen, sftp-server, scp; Ed25519/ECDSA/RSA/User CA)
with zero shared systemd/gcrypt/zstd/lz4/dw/OpenSSL/PAM/zlib/libatomic bloat (#50).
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
    --jobs)
      JOBS="${2:?--jobs requires an integer}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "$OUT_DIR" in
  ""|"/"|"/tmp"|"/var"|"/etc"|"/usr"|*"/.."*|*"../"*)
    echo "ERROR: unsafe --out directory: '$OUT_DIR'" >&2
    exit 2
    ;;
esac

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd -P)"
case "$OUT_DIR" in
  ""|"/"|"/tmp"|"/var"|"/etc"|"/usr"|"/private/tmp"|"/private/var"|"/private/etc"|"$REPO_DIR"|"${HOME:-}")
    echo "ERROR: refusing to write overlay directly into '$OUT_DIR'" >&2
    exit 2
    ;;
esac

echo "=== Greenlight OS Slim Radio & D-Bus Cross-Build (#50) ==="
echo "  OUT_DIR      = $OUT_DIR"
echo "  DOCKER_IMAGE = $DOCKER_IMAGE"
echo "  VERSIONS     = dbus ${DBUS_VER}, bluez ${BLUEZ_VER}, openssl-static ${OPENSSL_VER}, wpa ${WPA_VER}, openssh ${OPENSSH_VER}"

docker run --rm \
  -v "${OUT_DIR}:/out" \
  -e JOBS="${JOBS}" \
  -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" \
  -e DBUS_VER="${DBUS_VER}" \
  -e BLUEZ_VER="${BLUEZ_VER}" \
  -e OPENSSL_VER="${OPENSSL_VER}" \
  -e WPA_VER="${WPA_VER}" \
  -e OPENSSH_VER="${OPENSSH_VER}" \
  -e DBUS_URL="${DBUS_URL}" \
  -e BLUEZ_URL="${BLUEZ_URL}" \
  -e OPENSSL_URL="${OPENSSL_URL}" \
  -e WPA_URL="${WPA_URL}" \
  -e OPENSSH_URL="${OPENSSH_URL}" \
  -e OPENSSH_FALLBACK_URL="${OPENSSH_FALLBACK_URL}" \
  -e DBUS_SHA256="${DBUS_SHA256}" \
  -e BLUEZ_SHA256="${BLUEZ_SHA256}" \
  -e OPENSSL_SHA256="${OPENSSL_SHA256}" \
  -e WPA_SHA256="${WPA_SHA256}" \
  -e OPENSSH_SHA256="${OPENSSH_SHA256}" \
  "${DOCKER_IMAGE}" bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
export TZ=UTC LC_ALL=C
NPROC="${JOBS:-$(nproc)}"

echo "[1/7] Installing Bookworm armhf cross-build prerequisites (expat, glib2, libnl3)..."
dpkg --add-architecture armhf
apt-get -o Acquire::ForceIPv4=true update -qq
apt-get -o Acquire::ForceIPv4=true install -y -qq --no-install-recommends \
  ca-certificates curl perl xz-utils pkg-config autoconf automake libtool \
  libexpat1-dev:armhf libglib2.0-dev:armhf libnl-3-dev:armhf libnl-genl-3-dev:armhf >/dev/null

mkdir -p /tmp/src /tmp/stage /tmp/prefix/usr/lib/arm-linux-gnueabihf/pkgconfig

cat > /usr/local/bin/armhf-pkg-config << "PKGEOF"
#!/bin/sh
export PKG_CONFIG_LIBDIR=/tmp/prefix/usr/lib/arm-linux-gnueabihf/pkgconfig:/usr/lib/arm-linux-gnueabihf/pkgconfig:/usr/share/pkgconfig
export PKG_CONFIG_PATH=
exec /usr/bin/pkg-config "$@"
PKGEOF
chmod +x /usr/local/bin/armhf-pkg-config

export CC=arm-linux-gnueabihf-gcc
export AR=arm-linux-gnueabihf-ar
export RANLIB=arm-linux-gnueabihf-ranlib
export STRIP=arm-linux-gnueabihf-strip
export PKG_CONFIG=/usr/local/bin/armhf-pkg-config
export COMMON_CFLAGS="-Os -mcpu=cortex-a9 -mfpu=neon -mfloat-abi=hard -ffunction-sections -fdata-sections"
export COMMON_LDFLAGS="-Wl,--gc-sections -Wl,--build-id=none"

fetch_verified_tarball() {
  local dest="$1"
  local sha256="$2"
  shift 2
  : "${sha256:?ERROR: SHA-256 pin for ${dest} must be non-empty for fail-closed tarball verification}"
  local url prev_url=""
  for url in "$@"; do
    [ -n "${url}" ] || continue
    [ "${url}" != "${prev_url}" ] || continue
    prev_url="${url}"
    rm -f "${dest}"
    if curl -fsSL --proto "=https" --proto-redir "=https" \
         --connect-timeout 15 --max-time 180 \
         --retry 2 --retry-delay 2 --retry-connrefused \
         "${url}" -o "${dest}"; then
      if printf "%s  %s\n" "${sha256}" "${dest}" | sha256sum -c - >/dev/null; then
        return 0
      fi
      echo "ERROR: SHA-256 mismatch for ${dest} from ${url}" >&2
      rm -f "${dest}"
      return 1
    fi
    echo "WARN: curl failed for ${dest} from ${url}; trying next mirror if configured..." >&2
  done
  echo "ERROR: failed to download verified tarball ${dest}" >&2
  return 1
}

echo "[2/7] Building slim dbus ${DBUS_VER} (--disable-systemd, zero libsystemd/libgcrypt/libzstd/liblz4)..."
fetch_verified_tarball /tmp/src/dbus.tar.xz "${DBUS_SHA256}" "${DBUS_URL}"
mkdir -p /tmp/src/dbus
tar -xf /tmp/src/dbus.tar.xz -C /tmp/src/dbus --strip-components=1
(
  cd /tmp/src/dbus
  CFLAGS="${COMMON_CFLAGS}" LDFLAGS="${COMMON_LDFLAGS}" \
  ./configure \
    --host=arm-linux-gnueabihf \
    --prefix=/usr \
    --sysconfdir=/etc \
    --localstatedir=/var \
    --runstatedir=/run \
    --libdir=/usr/lib/arm-linux-gnueabihf \
    --with-system-socket=/run/dbus/system_bus_socket \
    --with-system-pid-file=/run/dbus/pid \
    --with-dbus-user=messagebus \
    --disable-systemd \
    --disable-selinux \
    --disable-apparmor \
    --disable-libaudit \
    --disable-x11-autolaunch \
    --disable-xml-docs \
    --disable-doxygen-docs \
    --disable-ducktype-docs \
    --disable-tests \
    --disable-modular-tests \
    --disable-installed-tests \
    --disable-verbose-mode \
    --disable-asserts \
    --disable-static \
    --enable-shared \
    --without-x >/dev/null
  make -j"${NPROC}" >/dev/null
  make DESTDIR=/tmp/prefix install >/dev/null
)

# Rewrite dbus-1.pc prefix to /tmp/prefix/usr so BlueZ links strictly against our systemd-free libdbus-1!
sed -i "s|^prefix=/usr|prefix=/tmp/prefix/usr|g; s|^exec_prefix=/usr|exec_prefix=/tmp/prefix/usr|g; s|^libdir=/usr/|libdir=/tmp/prefix/usr/|g; s|^includedir=/usr/|includedir=/tmp/prefix/usr/|g" \
  /tmp/prefix/usr/lib/arm-linux-gnueabihf/pkgconfig/dbus-1.pc

echo "[3/7] Building slim bluez ${BLUEZ_VER} (bluetoothd GAP/SDP/RFCOMM/iAP2 only, zero libdw/libudev/libsystemd)..."
fetch_verified_tarball /tmp/src/bluez.tar.xz "${BLUEZ_SHA256}" "${BLUEZ_URL}"
mkdir -p /tmp/src/bluez
tar -xf /tmp/src/bluez.tar.xz -C /tmp/src/bluez --strip-components=1
(
  cd /tmp/src/bluez
  [ -x ./configure ] || autoreconf -fi >/dev/null
  DBUS_CFLAGS="-I/tmp/prefix/usr/include/dbus-1.0 -I/tmp/prefix/usr/lib/arm-linux-gnueabihf/dbus-1.0/include" \
  DBUS_LIBS="-L/tmp/prefix/usr/lib/arm-linux-gnueabihf -ldbus-1" \
  CFLAGS="${COMMON_CFLAGS} -I/tmp/prefix/usr/include/dbus-1.0 -I/tmp/prefix/usr/lib/arm-linux-gnueabihf/dbus-1.0/include" \
  LDFLAGS="${COMMON_LDFLAGS} -L/tmp/prefix/usr/lib/arm-linux-gnueabihf" \
  ./configure \
    --host=arm-linux-gnueabihf \
    --prefix=/usr \
    --sysconfdir=/etc \
    --localstatedir=/var \
    --libexecdir=/usr/libexec \
    --disable-systemd \
    --disable-udev \
    --disable-client \
    --disable-monitor \
    --disable-tools \
    --disable-cups \
    --disable-obex \
    --disable-a2dp \
    --disable-avrcp \
    --disable-hid \
    --disable-hog \
    --disable-health \
    --disable-network \
    --disable-mesh \
    --disable-midi \
    --disable-sap \
    --disable-sixaxis \
    --disable-bap \
    --disable-mcp \
    --disable-vcp \
    --disable-testing \
    --disable-manpages \
    --disable-datafiles \
    --disable-experimental \
    --disable-deprecated \
    --disable-nfc \
    --disable-backtrace >/dev/null
  make -j"${NPROC}" >/dev/null
)

echo "[4/7] Building static lean OpenSSL ${OPENSSL_VER} LTS (TLS 1.2/1.3, PKCS#12, built-in legacy MD4/DES/RC2, zero shared .so)..."
fetch_verified_tarball /tmp/src/openssl.tar.gz "${OPENSSL_SHA256}" "${OPENSSL_URL}"
mkdir -p /tmp/src/openssl
tar -xf /tmp/src/openssl.tar.gz -C /tmp/src/openssl --strip-components=1
(
  cd /tmp/src/openssl
  # OpenSSL Configure prepends --cross-compile-prefix onto CC/AR/RANLIB if set in env.
  unset CC AR RANLIB STRIP
  ./Configure linux-armv4 \
    --cross-compile-prefix=arm-linux-gnueabihf- \
    --prefix=/tmp/ossl-static \
    --openssldir=/etc/ssl \
    no-shared no-module no-dso no-engine no-dynamic-engine \
    no-apps no-docs no-tests \
    no-ssl3 no-ssl3-method no-tls1 no-tls1-method no-tls1_1 no-tls1_1-method \
    no-dtls no-dtls1 no-dtls1-method no-dtls1_2 no-dtls1_2-method no-quic \
    no-aria no-bf no-blake2 no-camellia no-cast no-dsa no-ec2m no-idea \
    no-mdc2 no-ocb no-rc4 no-rc5 no-rmd160 no-scrypt no-seed no-siphash \
    no-siv no-sm2 no-sm3 no-sm4 no-whirlpool no-gost \
    no-cms no-ts no-ct no-srp no-psk no-nextprotoneg no-srtp no-comp no-zlib \
    no-async no-ui-console no-cmp no-multiblock no-ssl-trace no-filenames \
    no-ml-dsa no-ml-kem no-slh-dsa no-argon2 \
    enable-legacy \
    ${COMMON_CFLAGS} >/dev/null
  make -j"${NPROC}" build_libs >/dev/null
  make install_dev >/dev/null
)

echo "[5/7] Building slim hostapd (CONFIG_TLS=internal) + 802.1X/WPA3-SAE wpa_supplicant ${WPA_VER} (static OpenSSL ${OPENSSL_VER})..."
fetch_verified_tarball /tmp/src/wpa.tar.xz "${WPA_SHA256}" "${WPA_URL}"
mkdir -p /tmp/src/wpa
tar -xf /tmp/src/wpa.tar.xz -C /tmp/src/wpa --strip-components=1
(
  cd /tmp/src/wpa/hostapd
  cat > .config << "HCFG"
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
CONFIG_IEEE80211N=y
CONFIG_INTERWORKING=y
CONFIG_TLS=internal
CONFIG_INTERNAL_LIBTOMMATH=y
CONFIG_INTERNAL_LIBTOMMATH_FAST=y
CONFIG_NO_RADIUS=y
CONFIG_NO_ACCOUNTING=y
CONFIG_NO_VLAN=y
CONFIG_NO_DUMP_STATE=y
CONFIG_NO_RANDOM_POOL=y
HCFG
  # Note: hostapd nl80211 needs libnl-3 + libnl-genl-3 ONLY (zero libnl-route-3, zero OpenSSL!)
  CFLAGS="${COMMON_CFLAGS} $(/usr/local/bin/armhf-pkg-config --cflags libnl-3.0 libnl-genl-3.0)" \
  LDFLAGS="${COMMON_LDFLAGS}" \
  LIBS="$(/usr/local/bin/armhf-pkg-config --libs libnl-3.0 libnl-genl-3.0) -lm -lpthread" \
  make -j"${NPROC}" CC=arm-linux-gnueabihf-gcc PKG_CONFIG=/usr/local/bin/armhf-pkg-config hostapd >/dev/null
)
(
  cd /tmp/src/wpa/wpa_supplicant
  cat > .config << "WCFG"
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
CONFIG_TLS=openssl
CONFIG_EAP_TLS=y
CONFIG_EAP_TLSV1_3=y
CONFIG_EAP_PEAP=y
CONFIG_EAP_MSCHAPV2=y
CONFIG_PKCS12=y
CONFIG_SAE=y
CONFIG_IEEE80211W=y
CONFIG_BACKEND=file
CONFIG_NO_RANDOM_POOL=y
CONFIG_NO_VLAN=y
CONFIG_NO_RADIUS=y
CONFIG_NO_ROAMING=y
WCFG
  # Statically link lean OpenSSL 3.5 LTS (built-in legacy provider for MSCHAPv2 MD4/DES + legacy
  # PKCS#12) so wpa_supplicant keeps DT_NEEDED strictly to libnl-3 + libnl-genl-3 + libc.
  CFLAGS="${COMMON_CFLAGS} -I/tmp/ossl-static/include $(/usr/local/bin/armhf-pkg-config --cflags libnl-3.0 libnl-genl-3.0)" \
  LDFLAGS="${COMMON_LDFLAGS} -L/tmp/ossl-static/lib" \
  LIBS="/tmp/ossl-static/lib/libssl.a /tmp/ossl-static/lib/libcrypto.a $(/usr/local/bin/armhf-pkg-config --libs libnl-3.0 libnl-genl-3.0) -lpthread -ldl" \
  make -j"${NPROC}" CC=arm-linux-gnueabihf-gcc PKG_CONFIG=/usr/local/bin/armhf-pkg-config wpa_supplicant >/dev/null
)

echo "[6/7] Building slim OpenSSH ${OPENSSH_VER} (static OpenSSL ${OPENSSL_VER}, --without-zlib --with-sandbox=no, Ed25519/ECDSA/RSA/User CA)..."
fetch_verified_tarball /tmp/src/openssh.tar.gz "${OPENSSH_SHA256}" "${OPENSSH_URL}" "${OPENSSH_FALLBACK_URL}"
mkdir -p /tmp/src/openssh
tar -xf /tmp/src/openssh.tar.gz -C /tmp/src/openssh --strip-components=1
(
  cd /tmp/src/openssh
  CFLAGS="${COMMON_CFLAGS}" LDFLAGS="${COMMON_LDFLAGS}" \
  LIBS="-lpthread -ldl" \
  ac_cv_have_decl_O_NONBLOCK=yes \
  ./configure \
    --host=arm-linux-gnueabihf \
    --prefix=/usr \
    --sysconfdir=/etc/ssh \
    --libexecdir=/usr/libexec/openssh \
    --with-ssl-dir=/tmp/ossl-static \
    --without-ssl-engine \
    --without-zlib \
    --without-pam \
    --without-selinux \
    --without-kerberos5 \
    --without-audit \
    --with-sandbox=no \
    --disable-utmp \
    --disable-utmpx \
    --disable-wtmp \
    --disable-wtmpx \
    --disable-lastlog \
    --disable-strip \
    --with-default-path=/usr/sbin:/usr/bin:/sbin:/bin \
    --with-superuser-path=/usr/sbin:/usr/bin:/sbin:/bin \
    --with-pid-dir=/run \
    --with-privsep-path=/run/sshd \
    --with-privsep-user=sshd >/dev/null
  make -j"${NPROC}" sshd sshd-session sshd-auth ssh-keygen sftp-server scp >/dev/null
)

echo "[7/7] Staging stripped overlay & verifying zero shared systemd/gcrypt/zstd/lz4/dw/OpenSSL/PAM/zlib/libatomic DT_NEEDED..."
rm -rf /out/usr/bin /out/usr/sbin /out/usr/libexec /out/lib/arm-linux-gnueabihf /out/usr/share/greenlight
mkdir -p /out/usr/bin /out/usr/sbin /out/usr/libexec/bluetooth /out/usr/libexec/openssh /out/lib/arm-linux-gnueabihf /out/usr/share/greenlight

cp -L /tmp/prefix/usr/bin/dbus-daemon /out/usr/bin/dbus-daemon
cp -L /tmp/prefix/usr/lib/arm-linux-gnueabihf/libdbus-1.so.3 /out/lib/arm-linux-gnueabihf/libdbus-1.so.3
cp -f /tmp/src/bluez/src/bluetoothd /out/usr/libexec/bluetooth/bluetoothd
cp -f /tmp/src/wpa/hostapd/hostapd /out/usr/sbin/hostapd
cp -f /tmp/src/wpa/wpa_supplicant/wpa_supplicant /out/usr/sbin/wpa_supplicant
cp -f /tmp/src/openssh/sshd /out/usr/sbin/sshd
cp -f /tmp/src/openssh/sshd-session /out/usr/libexec/openssh/sshd-session
cp -f /tmp/src/openssh/sshd-auth /out/usr/libexec/openssh/sshd-auth
cp -f /tmp/src/openssh/sftp-server /out/usr/libexec/openssh/sftp-server
cp -f /tmp/src/openssh/ssh-keygen /out/usr/bin/ssh-keygen
cp -f /tmp/src/openssh/scp /out/usr/bin/scp

for bin in \
  /out/usr/bin/dbus-daemon \
  /out/lib/arm-linux-gnueabihf/libdbus-1.so.3 \
  /out/usr/libexec/bluetooth/bluetoothd \
  /out/usr/sbin/hostapd \
  /out/usr/sbin/wpa_supplicant \
  /out/usr/sbin/sshd \
  /out/usr/libexec/openssh/sshd-session \
  /out/usr/libexec/openssh/sshd-auth \
  /out/usr/libexec/openssh/sftp-server \
  /out/usr/bin/ssh-keygen \
  /out/usr/bin/scp; do
  chmod 755 "$bin"
  arm-linux-gnueabihf-strip --strip-unneeded "$bin"
done

cat > /out/usr/share/greenlight/slim-radio-profile.txt << PROFEOF
schema=6
dbus=${DBUS_VER}
bluez=${BLUEZ_VER}
hostapd=${WPA_VER}
hostapd_tls=internal
wpa_supplicant=${WPA_VER}
wpa_supplicant_tls=openssl-${OPENSSL_VER}-static
wpa_supplicant_features=wpa2-psk,wpa3-sae,ieee80211w,eap-tls,eap-tlsv1.3,pkcs12,eap-peap,eap-mschapv2,domain-suffix-match
openssh=${OPENSSH_VER}
openssh_openssl=${OPENSSL_VER}
openssh_zlib=no
openssh_sandbox=no
PROFEOF
chmod 644 /out/usr/share/greenlight/slim-radio-profile.txt

python3 - << "VERIFY_PYEOF"
import os, re, subprocess

bins = [
    "/out/usr/bin/dbus-daemon",
    "/out/lib/arm-linux-gnueabihf/libdbus-1.so.3",
    "/out/usr/libexec/bluetooth/bluetoothd",
    "/out/usr/sbin/hostapd",
    "/out/usr/sbin/wpa_supplicant",
    "/out/usr/sbin/sshd",
    "/out/usr/libexec/openssh/sshd-session",
    "/out/usr/libexec/openssh/sshd-auth",
    "/out/usr/libexec/openssh/sftp-server",
    "/out/usr/bin/ssh-keygen",
    "/out/usr/bin/scp",
]
forbidden = (
    "libsystemd", "libgcrypt", "libgpg-error", "libzstd", "liblz4",
    "libdw", "libelf", "libcrypto", "libssl", "libpam", "libz.so", "libatomic",
    "libudev", "libnl-route", "libpcsclite", "libtomcrypt", "libtommath", "libgmp",
)

print("=== Slim Radio, STA & OpenSSH Footprint Verification ===")
total = 0
for b in bins:
    sz = os.path.getsize(b)
    total += sz
    out = subprocess.check_output(["arm-linux-gnueabihf-readelf", "-d", b], text=True)
    deps = [line.split("[")[1].split("]")[0] for line in out.splitlines() if "(NEEDED)" in line and "[" in line]
    bad = [d for d in deps if any(d.startswith(f) for f in forbidden)]
    vinfo = subprocess.check_output(["arm-linux-gnueabihf-readelf", "-W", "--version-info", b], text=True)
    glibcs = [tuple(int(x) for x in m.split(".")) for m in re.findall(r"Name:\s+GLIBC_([0-9]+\.[0-9]+)", vinfo)]
    max_g = max(glibcs) if glibcs else (0, 0)
    rel = os.path.relpath(b, "/out")
    print(f"  {rel:44s} {sz/1024:7.1f} KiB  max_glibc={max_g[0]}.{max_g[1]}  NEEDED={deps}")
    if bad:
        raise SystemExit(f"ERROR: forbidden dependency in {b}: {bad}")
    # OpenSSH 10.7p2 links Bookworm native arc4random@GLIBC_2.36; enforce <= 2.34 on wpa_supplicant/radio ELFs.
    glibc_cap = (2, 36) if "/openssh/" in b or os.path.basename(b) in ("sshd", "ssh-keygen", "scp") else (2, 34)
    if max_g > glibc_cap:
        raise SystemExit(f"ERROR: {b} requires GLIBC_{max_g[0]}.{max_g[1]} (> {glibc_cap[0]}.{glibc_cap[1]})")

# Verify LIBDBUS_1_3 symbol version definition exists so downstream binaries (e.g. carplay-rx) match VERNEED
vout = subprocess.check_output(["arm-linux-gnueabihf-readelf", "-W", "--version-info", "/out/lib/arm-linux-gnueabihf/libdbus-1.so.3"], text=True)
if "LIBDBUS_1_3" not in vout:
    raise SystemExit("ERROR: libdbus-1.so.3 missing LIBDBUS_1_3 VERDEF!")

# Verify required hostapd.conf directives are compiled into slim hostapd and OpenSSL stays excluded
hdata = open("/out/usr/sbin/hostapd", "rb").read()
for tok in (b"interworking", b"ieee80211n", b"vendor_elements", b"assocresp_elements", b"wpa_passphrase", b"ctrl_interface", b"beacon_int", b"basic_rates"):
    if tok not in hdata:
        raise SystemExit(f"ERROR: slim hostapd missing required config directive: {tok.decode()}")
for bad_h in (b"Failed to parse PKCS12", b"OpenSSL "):
    if bad_h in hdata:
        raise SystemExit(f"ERROR: slim hostapd unexpectedly linked OpenSSL token: {bad_h.decode()}")

# Verify required WPA2-PSK, WPA3-SAE/PMF, 802.1X EAP-TLS (PKCS#12 + PEM + TLS 1.3), EAP-PEAP/MSCHAPv2 & domain_suffix_match tokens
wdata = open("/out/usr/sbin/wpa_supplicant", "rb").read()
for tok in (
    b"ap_scan", b"scan_ssid", b"key_mgmt", b"proto", b"pairwise", b"group",
    b"country", b"update_config", b"WPA-PSK", b"WPA-EAP", b"SAE", b"RSN", b"CCMP",
    b"ieee80211w", b"sae_password", b"EAP-TLS", b"PEAP", b"MSCHAPV2",
    b"ca_cert", b"client_cert", b"private_key", b"private_key_passwd",
    b"domain_suffix_match", b"Failed to parse PKCS12", b"TLSv1.3",
):
    if tok not in wdata:
        raise SystemExit(f"ERROR: slim wpa_supplicant missing required feature token: {tok.decode()}")

# Verify modern OpenSSH User CA cert + Ed25519/ECDSA/RSA + ChaCha20/AES-GCM/ML-KEM support across sshd binaries
sshd_checks = [
    ("/out/usr/sbin/sshd", (b"TrustedUserCAKeys", b"PasswordAuthentication", b"PermitRootLogin")),
    ("/out/usr/libexec/openssh/sshd-session", (
        b"ssh-ed25519-cert-v01@openssh.com", b"ecdsa-sha2-nistp256-cert-v01@openssh.com",
        b"ecdsa-sha2-nistp384-cert-v01@openssh.com", b"ecdsa-sha2-nistp521-cert-v01@openssh.com",
        b"rsa-sha2-256-cert-v01@openssh.com", b"rsa-sha2-512-cert-v01@openssh.com",
        b"cert-authority", b"chacha20-poly1305@openssh.com",
    )),
    ("/out/usr/libexec/openssh/sshd-auth", (
        b"ssh-ed25519", b"ssh-ed25519-cert-v01@openssh.com",
        b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521",
        b"ecdsa-sha2-nistp256-cert-v01@openssh.com", b"ecdsa-sha2-nistp384-cert-v01@openssh.com",
        b"ecdsa-sha2-nistp521-cert-v01@openssh.com",
        b"rsa-sha2-256", b"rsa-sha2-512",
        b"rsa-sha2-256-cert-v01@openssh.com", b"rsa-sha2-512-cert-v01@openssh.com",
        b"chacha20-poly1305@openssh.com", b"aes128-gcm@openssh.com", b"aes256-gcm@openssh.com",
        b"curve25519-sha256", b"mlkem768x25519-sha256",
    )),
    ("/out/usr/bin/ssh-keygen", (
        b"ssh-ed25519", b"ssh-ed25519-cert-v01@openssh.com",
        b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521",
        b"rsa-sha2-256", b"rsa-sha2-512",
    )),
]
for path, toks in sshd_checks:
    sdata = open(path, "rb").read()
    for tok in toks:
        if tok not in sdata:
            raise SystemExit(f"ERROR: {path} missing required OpenSSH feature token: {tok.decode()}")

# Verify sshd-auth was built with --with-sandbox=no (kernel has # CONFIG_SECCOMP is not set, and
# Linux ppoll() returns EINVAL under RLIMIT_NOFILE=0); reject any seccomp_filter or prctl import.
auth_bin = "/out/usr/libexec/openssh/sshd-auth"
auth_data = open(auth_bin, "rb").read()
for bad_sb in (b"PR_SET_SECCOMP", b"SECCOMP_MODE_FILTER", b"sandbox-seccomp-filter", b"RLIMIT_NOFILE"):
    if bad_sb in auth_data:
        raise SystemExit(f"ERROR: {auth_bin} unexpectedly compiled forbidden preauth sandbox token: {bad_sb.decode()}")
auth_syms = subprocess.check_output(["arm-linux-gnueabihf-readelf", "-W", "--dyn-syms", auth_bin], text=True)
if re.search(r"\bprctl(?:@|\s|$)", auth_syms):
    raise SystemExit(f"ERROR: {auth_bin} unexpectedly imports prctl() (seccomp sandbox regression)")

# Verify required BlueZ D-Bus interfaces (GAP/SDP/RFCOMM/iAP2/Agent) are compiled into slim bluetoothd
bdata = open("/out/usr/libexec/bluetooth/bluetoothd", "rb").read()
for tok in (b"org.bluez.Adapter1", b"org.bluez.Device1", b"org.bluez.ProfileManager1", b"org.bluez.AgentManager1"):
    if tok not in bdata:
        raise SystemExit(f"ERROR: slim bluetoothd missing required D-Bus interface: {tok.decode()}")

print(f"TOTAL SLIM RADIO/STA/OPENSSH BINARIES: {total/1024:.1f} KiB ({total/1048576:.2f} MiB) (zero shared systemd/gcrypt/zstd/lz4/dw/libcrypto/libssl/PAM/zlib/libatomic/libnl-route)")
VERIFY_PYEOF
'

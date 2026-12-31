#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Step 2A (Container): Stage ARMv7 userspace overlay ($OVL) from sysroot & slim-radio.

# --- A. Intermediate ARMv7 userspace staging ($OVL -> copied into single-stage RAM initramfs) ---
HOST_MZD_CHECK="/preview/.host-mzd-check"
if [ ! -x "$HOST_MZD_CHECK" ]; then
  echo "ERROR: missing native container helper $HOST_MZD_CHECK (built in step [1/3])" >&2
  exit 1
fi
OVL=/tmp/ovl-stage
rm -rf "$OVL"
mkdir -p "$OVL"/{usr/bin,usr/sbin,usr/libexec/bluetooth,usr/share,usr/libexec/openssh,lib/arm-linux-gnueabihf,usr/lib/arm-linux-gnueabihf,etc/dbus-1/system.d}

for b in usr/bin/amixer usr/bin/aplay \
         usr/bin/media-ctl usr/bin/v4l2-ctl usr/bin/dbus-daemon usr/bin/iw \
         usr/sbin/hostapd usr/sbin/wpa_supplicant usr/libexec/bluetooth/bluetoothd; do
  [ -f "$ROOT/$b" ] && cp -L "$ROOT/$b" "$OVL/$b" && chmod 755 "$OVL/$b"
done

# Lean production Post-Drive STA + opt-in OpenSSH staging (default ON).
# Runs BEFORE the /slim-radio overlay so slim hostapd, wpa_supplicant, and OpenSSH
# binaries are never clobbered by Debian sysroot binaries!
# Uses jailed sysroot symlink resolution in pure-Rust `mzd-check` so absolute symlinks
# inside $ROOT NEVER escape to the host OS.
if [ "${GREENLIGHT_STAGE_POSTDRIVE_STA:-1}" = "1" ]; then
  "$HOST_MZD_CHECK" sysroot-closure --stage-sta --from "$ROOT" --to "$OVL" --slim-radio "${INCLUDE_SLIM_RADIO:-1}"

  mkdir -p "$OVL/usr/share/udhcpc"
  cat > "$OVL/usr/share/udhcpc/default.script" << "UDHCPC_SCRIPT_EOF"
#!/bin/sh
# Minimal hardened POSIX BusyBox udhcpc hook for post-drive STA.
# Writes DNS config atomically to /run/mzd-init/resolv.conf (writable tmpfs on read-only Path A rootfs).
set -u
[ -n "${1:-}" ] && [ -n "${interface:-}" ] || exit 0
case "$interface" in
  *[!A-Za-z0-9_.-]*) exit 1 ;;
esac

rc_path="${MZD_UDHCPC_RESOLV_CONF:-/run/mzd-init/resolv.conf}"
rc_dir="$(dirname "$rc_path")"

clear_resolv_conf() {
  if [ -e "$rc_path" ] && [ ! -L "$rc_path" ]; then
    rm -f "$rc_path" 2>/dev/null || true
  fi
}

case "$1" in
  deconfig)
    del_i=0
    while [ "$del_i" -lt 8 ] && ip -4 route del default dev "$interface" 2>/dev/null; do
      del_i=$((del_i + 1))
    done
    ip -4 addr flush dev "$interface" 2>/dev/null || true
    ip link set dev "$interface" up 2>/dev/null || true
    clear_resolv_conf
    ;;
  bound|renew)
    [ -n "${ip:-}" ] || exit 1
    case "$ip" in
      *[!0-9.]*) exit 1 ;;
    esac
    ip -4 addr flush dev "$interface" 2>/dev/null || true
    cidr="${mask:-}"
    case "$cidr" in
      *[!0-9]*) cidr="" ;;
    esac
    bcast_val="${broadcast:-}"
    case "$bcast_val" in
      *[!0-9.]*) bcast_val="" ;;
    esac
    if [ -n "$cidr" ]; then
      if [ -n "$bcast_val" ]; then
        ip -4 addr add "${ip}/${cidr}" broadcast "$bcast_val" dev "$interface"
      else
        ip -4 addr add "${ip}/${cidr}" dev "$interface"
      fi
    elif [ -n "${subnet:-}" ]; then
      case "$subnet" in
        *[!0-9.]*) exit 1 ;;
      esac
      if [ -n "$bcast_val" ]; then
        ifconfig "$interface" "$ip" netmask "$subnet" broadcast "$bcast_val" up
      else
        ifconfig "$interface" "$ip" netmask "$subnet" up
      fi
    else
      ip -4 addr add "${ip}/24" dev "$interface"
    fi
    if [ -n "${router:-}" ]; then
      del_i=0
      while [ "$del_i" -lt 8 ] && ip -4 route del default dev "$interface" 2>/dev/null; do
        del_i=$((del_i + 1))
      done
      for r in $router; do
        case "$r" in
          *[!0-9.]*) continue ;;
        esac
        if ip -4 route add default via "$r" dev "$interface" 2>/dev/null; then
          break
        fi
      done
    fi
    if [ -n "${dns:-}" ]; then
      mkdir -p "$rc_dir" 2>/dev/null || true
      if [ -d "$rc_dir" ] && [ ! -L "$rc_dir" ] && [ ! -L "$rc_path" ]; then
        tmp_rc="${rc_path}.udhcpc.$$"
        rm -f "$tmp_rc" 2>/dev/null || true
        : > "$tmp_rc"
        cnt=0
        for ns in $dns; do
          case "$ns" in
            *[!0-9.]*) continue ;;
          esac
          printf "nameserver %s\n" "$ns" >> "$tmp_rc"
          cnt=$((cnt + 1))
          [ "$cnt" -ge 3 ] && break
        done
        if [ "$cnt" -gt 0 ]; then
          chmod 644 "$tmp_rc" 2>/dev/null || true
          mv -f "$tmp_rc" "$rc_path"
        else
          rm -f "$tmp_rc"
          clear_resolv_conf
        fi
      fi
    else
      clear_resolv_conf
    fi
    ;;
esac
exit 0
UDHCPC_SCRIPT_EOF
  chmod 755 "$OVL/usr/share/udhcpc/default.script"
fi

# Overlay slim cross-built dbus-daemon, libdbus-1, bluetoothd, hostapd, wpa_supplicant, and OpenSSH (#50)
# AFTER sysroot staging so slim binaries are NEVER clobbered and initramfs pulls zero OpenSSL/PAM/systemd bloat!
if [ "${INCLUDE_SLIM_RADIO:-1}" = "1" ]; then
  slim_bins=(usr/bin/dbus-daemon usr/libexec/bluetooth/bluetoothd usr/sbin/hostapd lib/arm-linux-gnueabihf/libdbus-1.so.3)
  if [ "${GREENLIGHT_STAGE_POSTDRIVE_STA:-1}" = "1" ]; then
    slim_bins+=(
      usr/sbin/wpa_supplicant
      usr/sbin/sshd
      usr/libexec/openssh/sshd-session
      usr/libexec/openssh/sshd-auth
      usr/libexec/openssh/sftp-server
      usr/bin/ssh-keygen
      usr/bin/scp
    )
  fi
  for sb in "${slim_bins[@]}"; do
    if [ ! -f "/slim-radio/$sb" ] || [ -L "/slim-radio/$sb" ]; then
      echo "ERROR: INCLUDE_SLIM_RADIO=1 but /slim-radio/$sb is missing or symlinked!" >&2
      exit 1
    fi
    cp -f "/slim-radio/$sb" "$OVL/$sb"
    chmod 755 "$OVL/$sb"
  done
  echo "Applied slim radio/STA/OpenSSH overlay to sysroot stage (zero systemd/gcrypt/dw/OpenSSL/PAM/zlib)"
fi
ln -sf ../libexec/bluetooth/bluetoothd "$OVL/usr/sbin/bluetoothd"
LD_LINUX=""
for d in "$ROOT/lib/arm-linux-gnueabihf" "$ROOT/usr/lib/arm-linux-gnueabihf"; do
  if [ -e "$d/ld-linux-armhf.so.3" ]; then
    LD_LINUX="$d/ld-linux-armhf.so.3"
    break
  fi
done
if [ -z "$LD_LINUX" ]; then
  echo "ERROR: Missing ld-linux-armhf.so.3 in $ROOT" >&2
  exit 1
fi
cp -L "$LD_LINUX" "$OVL/lib/arm-linux-gnueabihf/ld-linux-armhf.so.3"
chmod 755 "$OVL/lib/arm-linux-gnueabihf/ld-linux-armhf.so.3"
ln -sf arm-linux-gnueabihf/ld-linux-armhf.so.3 "$OVL/lib/ld-linux-armhf.so.3"

ovl_libs=(libstdc++.so.6 libssl.so.3)
[ "${GREENLIGHT_ENABLE_OPENH264:-0}" = "1" ] && ovl_libs+=(libopenh264.so.7)
for lib in "${ovl_libs[@]}"; do
  [ -f "/preview/$lib" ] && cp -f "/preview/$lib" "$OVL/lib/arm-linux-gnueabihf/$lib" && chmod 755 "$OVL/lib/arm-linux-gnueabihf/$lib"
done
for tool in mzd-persist mzd-vpu mzd-cam mzdctl; do
  [ -f "/preview/$tool" ] && cp -f "/preview/$tool" "$OVL/usr/bin/$tool" && chmod 755 "$OVL/usr/bin/$tool"
done
if [ "${GREENLIGHT_BENCH_MODE:-0}" = "1" ] && [ -f "/preview/mzd-check" ]; then
  cp -f "/preview/mzd-check" "$OVL/usr/bin/mzd-check" && chmod 755 "$OVL/usr/bin/mzd-check"
fi
[ -f "$OVL/usr/bin/aplay" ] && ln -sf aplay "$OVL/usr/bin/arecord"
if [ -f /preview/mzd-carrier ]; then
  cp -f /preview/mzd-carrier "$OVL/usr/bin/mzd-carrier" && chmod 755 "$OVL/usr/bin/mzd-carrier"
fi

for extra in libnss_files.so.2 libnss_dns.so.2; do
  for d in "$ROOT/lib/arm-linux-gnueabihf" "$ROOT/usr/lib/arm-linux-gnueabihf"; do
    if [ -e "$d/$extra" ]; then
      cp -L "$d/$extra" "$OVL/lib/arm-linux-gnueabihf/$extra" && chmod 755 "$OVL/lib/arm-linux-gnueabihf/$extra"
      break
    fi
  done
done

"$HOST_MZD_CHECK" sysroot-closure --stage "$OVL" --sysroot "$ROOT" --copy-libs

cp -a "$ROOT/usr/share/alsa" "$OVL/usr/share/" 2>/dev/null || true
cp -a "$ROOT/usr/share/dbus-1" "$OVL/usr/share/" 2>/dev/null || true
cp -a "$ROOT/etc/dbus-1" "$OVL/etc/" 2>/dev/null || true
printf "schema=1\nimage_tag=%s\n" "$IMAGE_TAG" > "$OVL/etc/mzd-sysroot"
chmod -R a+rX "$OVL/usr/share" "$OVL/etc/dbus-1" "$OVL/etc/mzd-sysroot"


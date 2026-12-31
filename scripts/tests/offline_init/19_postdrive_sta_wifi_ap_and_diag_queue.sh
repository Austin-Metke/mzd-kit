#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Offline init verification module: Lean Post-Drive STA userspace, Path A DNS, diag-queue & mzd-wifi-ap.

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    echo "ERROR: run scripts/test-offline-init.sh directly (do not execute individual modules)" >&2
    exit 2
fi

echo "[19/19] Lean Post-Drive STA, OpenSSH 10.7p2, Path A DNS, diag-queue, mzd-wifi-ap & dev-diag-ram"

# 19a. Static contracts: lean STA + OpenSSH defaults ON, slim-radio gate stays unconditional, zero bloat/curl/dropbear
USR_SH="${REPO_DIR}/bsp/scripts/lib/base-image-container-userspace.sh"
IR_SH="${REPO_DIR}/bsp/scripts/lib/base-image-container-initramfs.sh"
PACK_SH="${REPO_DIR}/bsp/scripts/lib/base-image-container-pack.sh"
BASE_SH="${REPO_DIR}/bsp/scripts/build-base-image.sh"
SLIM_SH="${REPO_DIR}/bsp/scripts/build-slim-radio-userspace.sh"
DAEMONS_SH="${REPO_DIR}/bsp/scripts/lib/base-image-daemons.sh"
SYSROOT_RS="${REPO_DIR}/sdk/crates/mzd-check/src/sysroot.rs"
STAGE_RS="${REPO_DIR}/sdk/crates/mzd-check/src/sysroot_stage.rs"
SLIM_RS="${REPO_DIR}/sdk/crates/mzd-check/src/sysroot_slim.rs"

if grep -Fq 'GREENLIGHT_STAGE_POSTDRIVE_STA="${GREENLIGHT_STAGE_POSTDRIVE_STA:-1}"' "$BASE_SH" \
    && grep -Fq -- '--no-postdrive-sta)' "$BASE_SH" \
    && ! grep -Fq 'usr/bin/curl' "$USR_SH" \
    && ! grep -Fq 'xtables-nft-multi' "$USR_SH" \
    && ! grep -Fq 'greenlight-sync' "$USR_SH" \
    && ! grep -Fq 'greenlight-mazda-atod' "$USR_SH" \
    && ! grep -Fq 'dropbear' "$USR_SH" \
    && ! grep -Fq 'dropbear' "$IR_SH" \
    && ! grep -Fq 'dropbear' "$SLIM_SH" \
    && grep -Fq -- '--stage-sta' "$USR_SH" \
    && grep -Fq 'libxt_standard.so' "$STAGE_RS" \
    && grep -Fq 'libxt_conntrack.so' "$STAGE_RS" \
    && grep -Fq 'libxt_state.so' "$STAGE_RS" \
    && grep -Fq 'libxt_udp.so' "$STAGE_RS" \
    && grep -Fq 'libxt_tcp.so' "$STAGE_RS"; then
    pass "Post-Drive STA: default ON, lean iptables-legacy + 5 xtables plugins, zero curl/nftables/dropbear/stale binaries"
else
    fail "Post-Drive STA: unexpected bloat or missing lean STA contract in build-base-image scripts"
fi

# Slim-radio overlay MUST apply strictly AFTER sysroot STA staging so slim hostapd/wpa_supplicant/OpenSSH are never clobbered
sta_line=$(grep -n 'GREENLIGHT_STAGE_POSTDRIVE_STA:-1' "$USR_SH" | head -n 1 | cut -d: -f1)
slim_line=$(grep -n 'INCLUDE_SLIM_RADIO:-1' "$USR_SH" | head -n 1 | cut -d: -f1)
if [ -n "$sta_line" ] && [ -n "$slim_line" ] && [ "$sta_line" -lt "$slim_line" ] \
    && grep -Fq -- '--slim-radio-gate' "$PACK_SH" \
    && ! grep -Fq 'GREENLIGHT_STAGE_POSTDRIVE_STA", "0") != "1"' "$PACK_SH" \
    && grep -Fq '"libcrypto"' "$SYSROOT_RS" \
    && grep -Fq '"libssl"' "$SYSROOT_RS" \
    && grep -Fq '"libpam"' "$SYSROOT_RS" \
    && grep -Fq '"dropbear"' "$SYSROOT_RS" \
    && grep -Fq '"libtomcrypt"' "$SYSROOT_RS" \
    && grep -Fq '"libgmp"' "$SYSROOT_RS" \
    && grep -Fq 'usr/libexec/openssh/sshd-session' "$SLIM_SH" \
    && grep -Fq 'usr/libexec/openssh/sshd-auth' "$SLIM_SH" \
    && grep -Fq 'usr/libexec/openssh/sftp-server' "$SLIM_SH" \
    && grep -Fq 'usr/bin/ssh-keygen' "$SLIM_SH" \
    && grep -Fq 'usr/bin/scp' "$SLIM_SH" \
    && grep -Fq 'usr/libexec/openssh/sshd-auth' "$DAEMONS_SH" \
    && grep -Fq '"usr/libexec/openssh"' "$SYSROOT_RS" \
    && grep -Fq 'sshd:x:103:103:OpenSSH:/run/sshd:/bin/false' "$PACK_SH" \
    && grep -Fq 'sshd:x:103:' "$PACK_SH" \
    && grep -Fq 'run/sshd' "$IR_SH"; then
    pass "Post-Drive STA + OpenSSH: /slim-radio overlays after sysroot STA, OpenSSH privsep user/dir & libexec ELF closure wired, bloat gate blocks OpenSSL/PAM/dropbear"
else
    fail "Post-Drive STA + OpenSSH: slim-radio ordering (sta=$sta_line slim=$slim_line), OpenSSH staging, or unconditional bloat gate broken"
fi

# 19a-2. 802.1X EAP-TLS (PKCS#12 + PEM + TLS 1.3) / EAP-PEAP MSCHAPv2 / WPA3-SAE + 802.11w PMF in wpa_supplicant
# and ECDSA/RSA/StepCA User CA support in OpenSSH using pinned static lean OpenSSL (hostapd stays CONFIG_TLS=internal)
if grep -Fq 'OPENSSL_VER="${OPENSSL_VER:-3.5.10}"' "$SLIM_SH" \
    && grep -Fq 'OPENSSL_SHA256="${OPENSSL_SHA256:-809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03}"' "$SLIM_SH" \
    && grep -Fq 'no-shared no-module' "$SLIM_SH" \
    && grep -Fq 'enable-legacy' "$SLIM_SH" \
    && grep -Fq 'CONFIG_TLS=internal' "$SLIM_SH" \
    && grep -Fq 'hostapd_tls=internal' "$SLIM_SH" \
    && grep -Fq 'CONFIG_TLS=openssl' "$SLIM_SH" \
    && grep -Fq 'CONFIG_EAP_TLS=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_EAP_TLSV1_3=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_EAP_PEAP=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_EAP_MSCHAPV2=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_PKCS12=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_SAE=y' "$SLIM_SH" \
    && grep -Fq 'CONFIG_IEEE80211W=y' "$SLIM_SH" \
    && grep -Fq '/tmp/ossl-static/lib/libssl.a /tmp/ossl-static/lib/libcrypto.a' "$SLIM_SH" \
    && grep -Fq -- '--with-ssl-dir=/tmp/ossl-static' "$SLIM_SH" \
    && grep -Fq -- '--without-ssl-engine' "$SLIM_SH" \
    && ! grep -Fq -- '--without-openssl' "$SLIM_SH" \
    && grep -Fq -- '--with-sandbox=no' "$SLIM_SH" \
    && ! grep -Fq -- '--with-sandbox=seccomp' "$SLIM_SH" \
    && grep -Fq 'openssh_openssl=${OPENSSL_VER}' "$SLIM_SH" \
    && grep -Fq 'openssh_sandbox=no' "$SLIM_SH" \
    && grep -Fq -- '--verify-slim-radio' "$SLIM_SH" \
    && grep -Fq 'ecdsa-sha2-nistp256' "$SLIM_RS" \
    && grep -Fq 'ecdsa-sha2-nistp384' "$SLIM_RS" \
    && grep -Fq 'ecdsa-sha2-nistp521' "$SLIM_RS" \
    && grep -Fq 'rsa-sha2-256' "$SLIM_RS" \
    && grep -Fq 'rsa-sha2-512' "$SLIM_RS" \
    && grep -Fq '"libatomic"' "$SLIM_RS" \
    && grep -Fq 'PR_SET_SECCOMP' "$SLIM_RS" \
    && grep -Fq 'sandbox-seccomp-filter' "$SLIM_RS" \
    && grep -Fq 'dynsyms.contains("prctl")' "$SLIM_RS" \
    && grep -Fq 'schema=6' "$SLIM_SH" \
    && grep -Fq "grep -Fxq 'schema=6'" "$DAEMONS_SH" \
    && grep -Fq 'grep -Fxq "openssh_openssl=${OPENSSL_VER:-3.5.10}"' "$DAEMONS_SH" \
    && grep -Fq "grep -Fxq 'openssh_sandbox=no'" "$DAEMONS_SH"; then
    pass "Slim Radio wpa_supplicant 802.1X/WPA3-SAE & OpenSSH static OpenSSL 3.5.10 LTS (ECDSA/RSA/User CA, --with-sandbox=no, schema=6 cache guard)"
else
    fail "Slim Radio wpa_supplicant + OpenSSH static OpenSSL/sandbox contract failed in build-slim-radio-userspace.sh or base-image-daemons.sh"
fi

# Path A RO rootfs DNS symlink + udhcpc default script symlink + unconditional nsswitch dns + diag-queue + mzd-wifi-ap staging
if grep -Fq 'ln -sf ../run/mzd-init/resolv.conf "$STAGE/etc/resolv.conf"' "$IR_SH" \
    && grep -Fq 'cp -f "$OVL/usr/share/udhcpc/default.script" "$STAGE/usr/share/udhcpc/default.script"' "$IR_SH" \
    && grep -Fq 'ln -sf ../../usr/share/udhcpc/default.script "$STAGE/etc/udhcpc/default.script"' "$IR_SH" \
    && grep -Fq 'var/lib/mzd/diag-queue' "$IR_SH" \
    && grep -Fq 'hosts: files dns' "$PACK_SH" \
    && ! grep -Fq 'hosts: files$' "$PACK_SH" \
    && grep -Fq 'mzd-wifi-ap.sh' "$PACK_SH" \
    && grep -Fq 'ln -sf ../../etc/mzd/init/mzd-wifi-ap.sh "$STAGE/usr/sbin/mzd-wifi-ap"' "$PACK_SH"; then
    pass "Post-Drive STA: /etc/resolv.conf + /etc/udhcpc/default.script symlinks, nsswitch dns, diag-queue & /usr/sbin/mzd-wifi-ap staged"
else
    fail "Post-Drive STA: missing resolv.conf/udhcpc symlinks, nsswitch dns, diag-queue, or /usr/sbin/mzd-wifi-ap staging"
fi

# Security guard: sshd and dropbear MUST NEVER be auto-started anywhere in /init or bsp/mazda-gen1/init/*.sh
# (only `/run/sshd` directory creation/chmod is allowed in /init).
if grep -hEv '^[[:space:]]*#' "${INIT_DIR}/init" "${INIT_DIR}"/*.sh \
    | grep -Ev '/run/sshd' \
    | grep -Eq '(dropbear|sshd|ssh-keygen)'; then
    fail "Security violation: sshd or dropbear referenced in non-comment init script (must be opt-in Developer Mode only)"
else
    pass "Security guard: sshd and dropbear are never auto-started in /init or bsp/mazda-gen1/init/*.sh"
fi

# 19b. Behavioral udhcpc default.script test (extracted verbatim from base-image-container-userspace.sh)
UDH_DIR="${TMP_ROOT}/udhcpc-test"
mkdir -p "${UDH_DIR}/bin" "${UDH_DIR}/run"
UDH_SCRIPT="${UDH_DIR}/default.script"
sed -n '/<< "UDHCPC_SCRIPT_EOF"/,/^UDHCPC_SCRIPT_EOF$/p' "$USR_SH" | sed '1d;$d' > "$UDH_SCRIPT"
chmod 755 "$UDH_SCRIPT"
if sh -n "$UDH_SCRIPT" && ! grep -Fq '/etc/resolv.conf' "$UDH_SCRIPT"; then
    pass "udhcpc default.script passes sh -n and never writes directly to read-only /etc/resolv.conf"
else
    fail "udhcpc default.script failed sh -n or still writes to /etc/resolv.conf"
fi

UDH_IP_LOG="${UDH_DIR}/ip.log"
cat > "${UDH_DIR}/bin/ip" << EOF
#!/bin/sh
printf '%s\n' "\$*" >> "${UDH_IP_LOG}"
exit 0
EOF
chmod 755 "${UDH_DIR}/bin/ip"

UDH_RC="${UDH_DIR}/run/resolv.conf"
PATH="${UDH_DIR}/bin:${PATH}" MZD_UDHCPC_RESOLV_CONF="$UDH_RC" \
    interface="wlan0" ip="192.0.2.42" mask="24" router="192.0.2.1" \
    dns="192.0.2.53 bad;cmd 198.51.100.53 203.0.113.53 198.51.100.99" \
    sh "$UDH_SCRIPT" bound
udh_rc_got=$(cat "$UDH_RC" 2>/dev/null || echo missing)
udh_rc_exp=$(printf 'nameserver 192.0.2.53\nnameserver 198.51.100.53\nnameserver 203.0.113.53')
assert_eq "$udh_rc_got" "$udh_rc_exp" "udhcpc bound atomically writes up to 3 validated IPv4 nameservers to /run/mzd-init/resolv.conf"
if grep -Fq -- '-4 addr add 192.0.2.42/24 dev wlan0' "$UDH_IP_LOG" \
    && grep -Fq -- '-4 route add default via 192.0.2.1 dev wlan0' "$UDH_IP_LOG"; then
    pass "udhcpc bound configures IPv4 address and default route cleanly"
else
    fail "udhcpc bound did not configure IPv4 address/route ($(cat "$UDH_IP_LOG" 2>/dev/null))"
fi

PATH="${UDH_DIR}/bin:${PATH}" MZD_UDHCPC_RESOLV_CONF="$UDH_RC" \
    interface="wlan0" sh "$UDH_SCRIPT" deconfig
if [ ! -e "$UDH_RC" ]; then
    pass "udhcpc deconfig cleans stale resolv.conf"
else
    fail "udhcpc deconfig left stale resolv.conf behind"
fi

# Symlinked resolv.conf MUST NOT be followed/overwritten
printf 'KEEP_ME\n' > "${UDH_DIR}/outside-rc"
ln -s "${UDH_DIR}/outside-rc" "$UDH_RC"
PATH="${UDH_DIR}/bin:${PATH}" MZD_UDHCPC_RESOLV_CONF="$UDH_RC" \
    interface="wlan0" ip="192.0.2.42" mask="24" dns="192.0.2.53" \
    sh "$UDH_SCRIPT" bound
assert_eq "$(cat "${UDH_DIR}/outside-rc")" "KEEP_ME" "udhcpc bound refuses symlinked resolv.conf target"

# 19c. Path A p4 persistence provisions /mzd-boot/persist/mzd/diag-queue (0700, sibling to guest/) and rejects symlinks
DQ_DIR="${TMP_ROOT}/diag-queue-p4"
mkdir -p "${DQ_DIR}/p4/mzd-boot/os" "${DQ_DIR}/run-boot" "${DQ_DIR}/run-init" \
    "${DQ_DIR}/bt" "${DQ_DIR}/cp" "${DQ_DIR}/mzd" "${DQ_DIR}/sh"
printf 'schema = 1\nname = "TestOS"\n' > "${DQ_DIR}/p4/mzd-boot/os/meta.toml"
printf 'target=os\n' > "${DQ_DIR}/run-boot/p3-booted"
if MZD_P3_DIR_MODE=1 sh -c ". '${INIT_DIR}/lib-runtime.sh'; init_path_a_p3_persistence /dev/null '${DQ_DIR}/p4' '${DQ_DIR}/run-boot' '${DQ_DIR}/run-init' '${DQ_DIR}/bt' '${DQ_DIR}/cp' '${DQ_DIR}/mzd' '${DQ_DIR}/sh'" >/dev/null \
    && [ -d "${DQ_DIR}/p4/mzd-boot/persist/mzd/diag-queue" ] \
    && [ ! -L "${DQ_DIR}/p4/mzd-boot/persist/mzd/diag-queue" ] \
    && [ ! -e "${DQ_DIR}/p4/mzd-boot/persist/mzd/guest/diag-queue" ]; then
    pass "Path A p4 persistence provisions sibling mzd/diag-queue (never inside mzd/guest)"
else
    fail "Path A p4 persistence did not provision sibling mzd/diag-queue cleanly"
fi

rm -rf "${DQ_DIR}/p4/mzd-boot/persist/mzd/diag-queue"
mkdir -p "${DQ_DIR}/outside-dq"
ln -s "${DQ_DIR}/outside-dq" "${DQ_DIR}/p4/mzd-boot/persist/mzd/diag-queue"
if ! MZD_P3_DIR_MODE=1 sh -c ". '${INIT_DIR}/lib-runtime.sh'; init_path_a_p3_persistence /dev/null '${DQ_DIR}/p4' '${DQ_DIR}/run-boot' '${DQ_DIR}/run-init' '${DQ_DIR}/bt' '${DQ_DIR}/cp' '${DQ_DIR}/mzd' '${DQ_DIR}/sh'" >/dev/null 2>&1; then
    pass "Path A p4 persistence rejects symlinked mzd/diag-queue fail-closed"
else
    fail "Path A p4 persistence unexpectedly accepted symlinked mzd/diag-queue"
fi

# 19d. Behavioral mzd-wifi-ap.sh tests: dual-radio no-op, shared-radio pause/resume, SIGKILL fallback, recycled PID & symlink rejection
AP_DIR="${TMP_ROOT}/wifi-ap-test"
mkdir -p "${AP_DIR}/run" "${AP_DIR}/ctrl" "${AP_DIR}/proc/sys/net/ipv6/conf/wlan0" \
    "${AP_DIR}/sys/wlan0" "${AP_DIR}/debugfs/phy0/wlcore" "${AP_DIR}/bin" "${AP_DIR}/tmp" "${AP_DIR}/etc"
AP_LOG="${AP_DIR}/ops.log"
printf '0\n' > "${AP_DIR}/proc/sys/net/ipv6/conf/wlan0/disable_ipv6"
printf '1\n' > "${AP_DIR}/proc/sys/net/ipv6/conf/wlan0/accept_ra"
printf '2\n' > "${AP_DIR}/debugfs/phy0/wlcore/sleep_auth"
printf '1\n' > "${AP_DIR}/sys/wlan0/carrier"
printf 'interface=wlan0\n' > "${AP_DIR}/tmp/hostapd.conf"
printf 'interface wlan0\n' > "${AP_DIR}/tmp/udhcpd.conf"

cat > "${AP_DIR}/bin/ip" << EOF
#!/bin/sh
printf 'ip %s\n' "\$*" >> "${AP_LOG}"
exit 0
EOF
cat > "${AP_DIR}/bin/iw" << EOF
#!/bin/sh
printf 'iw %s\n' "\$*" >> "${AP_LOG}"
exit 0
EOF
cat > "${AP_DIR}/bin/hostapd" << EOF
#!/bin/sh
printf 'hostapd %s\n' "\$*" >> "${AP_LOG}"
sleep 30 >/dev/null 2>&1 &
printf '%s\n' "\$!" > "${AP_DIR}/run/hostapd.pid"
exit 0
EOF
# Real target rootfs stages /bin/udhcpd -> busybox as a BusyBox multi-call symlink; model that
# faithfully (verifying argv[0] applet dispatch) so resume can never silently skip udhcpd again.
cat > "${AP_DIR}/bin/fake-busybox" << EOF
#!/bin/sh
case "\${0##*/}" in
    udhcpd) ;;
    *) printf 'fake-busybox: unexpected applet %s\n' "\$0" >&2; exit 127 ;;
esac
if [ "\${1:-}" = "--help" ]; then
    printf 'Usage: udhcpd [-a N] CONFFILE\n'
    exit 0
fi
printf 'udhcpd %s\n' "\$*" >> "${AP_LOG}"
sleep 30 >/dev/null 2>&1 &
printf '%s\n' "\$!" > "${AP_DIR}/run/udhcpd.pid"
exit 0
EOF
chmod 755 "${AP_DIR}/bin/ip" "${AP_DIR}/bin/iw" "${AP_DIR}/bin/hostapd" "${AP_DIR}/bin/fake-busybox"
ln -s fake-busybox "${AP_DIR}/bin/udhcpd"

run_ap_helper() {
    MZD_WIFI_AP_RUN_DIR="${AP_DIR}/run" \
    MZD_WIFI_AP_CTRL_DIR="${AP_DIR}/ctrl" \
    MZD_WIFI_AP_PROC_DIR="${AP_DIR}/proc" \
    MZD_WIFI_AP_SYS_NET="${AP_DIR}/sys" \
    MZD_WIFI_AP_DEBUGFS="${AP_DIR}/debugfs" \
    MZD_WIFI_AP_HOSTAPD_BIN="${MZD_WIFI_AP_HOSTAPD_BIN:-${AP_DIR}/bin/hostapd}" \
    MZD_WIFI_AP_HOSTAPD_CONF="${AP_DIR}/tmp/hostapd.conf" \
    MZD_WIFI_AP_HOSTAPD_LOG="${AP_DIR}/tmp/hostapd.log" \
    MZD_WIFI_AP_UDHCPD_BIN="${MZD_WIFI_AP_UDHCPD_BIN:-${AP_DIR}/bin/udhcpd}" \
    MZD_WIFI_AP_UDHCPD_CONF_TMP="${AP_DIR}/tmp/udhcpd.conf" \
    MZD_WIFI_AP_UDHCPD_CONF_ETC="${AP_DIR}/etc/udhcpd.conf" \
    MZD_WIFI_AP_UDHCPD_LOG="${AP_DIR}/tmp/udhcpd.log" \
    MZD_WIFI_AP_IP_BIN="${AP_DIR}/bin/ip" \
    MZD_WIFI_AP_IW_BIN="${AP_DIR}/bin/iw" \
    MZD_WIFI_AP_POLL_US=0 \
    sh "${INIT_DIR}/mzd-wifi-ap.sh" "$@"
}

# Dual-radio no-op: sta_iface != ap_iface MUST NOT touch hostapd/udhcpd or stamp pause marker
noop_p=$(run_ap_helper pause --iface wlan0 --sta-iface wlan1)
noop_r=$(run_ap_helper resume --iface wlan0 --sta-iface wlan1)
if [ "$noop_p" = "MZD_WIFI_AP_NOOP: action=pause ap=wlan0 sta=wlan1 reason=separate_radios" ] \
    && [ "$noop_r" = "MZD_WIFI_AP_NOOP: action=resume ap=wlan0 sta=wlan1 reason=separate_radios" ] \
    && [ ! -e "${AP_DIR}/run/wifi-ap-sta-paused" ] \
    && [ ! -e "$AP_LOG" ]; then
    pass "mzd-wifi-ap: dual-radio (--sta-iface wlan1 != wlan0) is a clean zero-side-effect no-op"
else
    fail "mzd-wifi-ap: dual-radio no-op failed (p='$noop_p' r='$noop_r')"
fi

# Spawn stub hostapd (ignores SIGTERM to exercise SIGKILL fallback) and stub udhcpd
sh -c 'trap "" TERM; exec sleep 30' >/dev/null 2>&1 &
STUB_H_PID=$!
sleep 30 >/dev/null 2>&1 &
STUB_U_PID=$!
printf '%s\n' "$STUB_H_PID" > "${AP_DIR}/run/hostapd.pid"
printf '%s\n' "$STUB_U_PID" > "${AP_DIR}/run/udhcpd.pid"
mkdir -p "${AP_DIR}/proc/${STUB_H_PID}" "${AP_DIR}/proc/${STUB_U_PID}"
printf 'hostapd\n' > "${AP_DIR}/proc/${STUB_H_PID}/comm"
printf 'udhcpd\n' > "${AP_DIR}/proc/${STUB_U_PID}/comm"
: > "${AP_DIR}/ctrl/wlan0"

pause_out=$(run_ap_helper pause --iface wlan0 --sta-iface wlan0)
wait "$STUB_H_PID" 2>/dev/null || true
wait "$STUB_U_PID" 2>/dev/null || true
st_paused=$(run_ap_helper status --iface wlan0)
if [ "$pause_out" = "MZD_WIFI_AP_PAUSED: iface=wlan0" ] \
    && [ -f "${AP_DIR}/run/wifi-ap-sta-paused" ] \
    && [ ! -e "${AP_DIR}/run/hostapd.pid" ] \
    && [ ! -e "${AP_DIR}/run/udhcpd.pid" ] \
    && [ ! -e "${AP_DIR}/ctrl/wlan0" ] \
    && grep -Fq 'ip -4 addr flush dev wlan0' "$AP_LOG" \
    && [ "$st_paused" = "MZD_WIFI_AP_STATUS: iface=wlan0 paused=1 hostapd=down udhcpd=down carrier=1" ]; then
    pass "mzd-wifi-ap pause: stamps marker, stops hostapd (SIGKILL fallback) + udhcpd, cleans ctrl sock & flushes IPv4"
else
    fail "mzd-wifi-ap pause failed (out='$pause_out' status='$st_paused' log=$(cat "$AP_LOG" 2>/dev/null))"
fi

# Recycled PID guard: mismatched /proc/<pid>/comm MUST NOT be signaled
sleep 30 >/dev/null 2>&1 &
OTHER_PID=$!
printf '%s\n' "$OTHER_PID" > "${AP_DIR}/run/hostapd.pid"
mkdir -p "${AP_DIR}/proc/${OTHER_PID}"
printf 'mzdd\n' > "${AP_DIR}/proc/${OTHER_PID}/comm"
run_ap_helper pause --iface wlan0 >/dev/null
if kill -0 "$OTHER_PID" 2>/dev/null && [ ! -e "${AP_DIR}/run/hostapd.pid" ]; then
    pass "mzd-wifi-ap pause: refuses to kill recycled PID with mismatched /proc/<pid>/comm"
else
    fail "mzd-wifi-ap pause killed unrelated process or failed to clear stale pidfile"
fi
kill -KILL "$OTHER_PID" 2>/dev/null || true
wait "$OTHER_PID" 2>/dev/null || true

# Shared-radio resume: restores __ap, disable_ipv6=1, sleep_auth=0, hostapd, 192.168.100.1/24, power_save off, udhcpd & clears marker
: > "$AP_LOG"
resume_out=$(run_ap_helper resume --iface wlan0)
H_RESUMED_PID=$(cat "${AP_DIR}/run/hostapd.pid" 2>/dev/null || echo "")
U_RESUMED_PID=$(cat "${AP_DIR}/run/udhcpd.pid" 2>/dev/null || echo "")
[ -n "$H_RESUMED_PID" ] && mkdir -p "${AP_DIR}/proc/${H_RESUMED_PID}" && printf 'hostapd\n' > "${AP_DIR}/proc/${H_RESUMED_PID}/comm"
[ -n "$U_RESUMED_PID" ] && mkdir -p "${AP_DIR}/proc/${U_RESUMED_PID}" && printf 'udhcpd\n' > "${AP_DIR}/proc/${U_RESUMED_PID}/comm"
st_resumed=$(run_ap_helper status --iface wlan0)
[ -n "$H_RESUMED_PID" ] && kill -KILL "$H_RESUMED_PID" 2>/dev/null && wait "$H_RESUMED_PID" 2>/dev/null || true
[ -n "$U_RESUMED_PID" ] && kill -KILL "$U_RESUMED_PID" 2>/dev/null && wait "$U_RESUMED_PID" 2>/dev/null || true

flush_line=$(grep -nFx 'ip -4 addr flush dev wlan0' "$AP_LOG" | head -n 1 | cut -d: -f1)
route_del_line=$(grep -nFx 'ip -4 route del default dev wlan0' "$AP_LOG" | head -n 1 | cut -d: -f1)
replace_line=$(grep -nFx 'ip addr replace 192.168.100.1/24 dev wlan0' "$AP_LOG" | head -n 1 | cut -d: -f1)

if [ "$resume_out" = "MZD_WIFI_AP_RESUMED: iface=wlan0" ] \
    && [ ! -e "${AP_DIR}/run/wifi-ap-sta-paused" ] \
    && [ "$(cat "${AP_DIR}/proc/sys/net/ipv6/conf/wlan0/disable_ipv6")" = "1" ] \
    && [ "$(cat "${AP_DIR}/proc/sys/net/ipv6/conf/wlan0/accept_ra")" = "0" ] \
    && [ "$(cat "${AP_DIR}/debugfs/phy0/wlcore/sleep_auth")" = "0" ] \
    && [ -n "$route_del_line" ] && [ -n "$flush_line" ] && [ -n "$replace_line" ] \
    && [ "$route_del_line" -lt "$replace_line" ] && [ "$flush_line" -lt "$replace_line" ] \
    && grep -Fq 'ip link set wlan0 down' "$AP_LOG" \
    && grep -Fq 'iw dev wlan0 set type __ap' "$AP_LOG" \
    && grep -Fq "hostapd -B -P ${AP_DIR}/run/hostapd.pid ${AP_DIR}/tmp/hostapd.conf" "$AP_LOG" \
    && grep -Fq 'ip addr replace 192.168.100.1/24 dev wlan0' "$AP_LOG" \
    && grep -Fq 'iw dev wlan0 set power_save off' "$AP_LOG" \
    && grep -Fq "udhcpd -a 0 ${AP_DIR}/tmp/udhcpd.conf" "$AP_LOG" \
    && [ "$st_resumed" = "MZD_WIFI_AP_STATUS: iface=wlan0 paused=0 hostapd=up udhcpd=up carrier=1" ]; then
    pass "mzd-wifi-ap resume: restarts BusyBox-symlinked udhcpd -> fake-busybox with argv[0] intact, flushes stale STA routes/IPv4, restores __ap, IPv4-only, sleep_auth=0, hostapd, power_save off & clears marker"
else
    fail "mzd-wifi-ap resume failed (out='$resume_out' status='$st_resumed' rdel=$route_del_line flush=$flush_line rep=$replace_line log=$(cat "$AP_LOG" 2>/dev/null))"
fi

# Stale dead-PID lockdir recovery + invalid iface & symlink fail-closed checks
mkdir -p "${AP_DIR}/run/wifi-ap-ctl.lock"
printf '999999\n' > "${AP_DIR}/run/wifi-ap-ctl.lock/pid"
if run_ap_helper pause --iface wlan0 >/dev/null 2>&1 \
    && ! run_ap_helper pause --iface '../evil' >/dev/null 2>&1; then
    pass "mzd-wifi-ap: recovers stale dead-PID lockdir and rejects invalid interface names"
else
    fail "mzd-wifi-ap: stale lock recovery or invalid iface rejection failed"
fi

rm -f "${AP_DIR}/run/wifi-ap-sta-paused"
ln -s "${AP_DIR}/tmp/hostapd.conf" "${AP_DIR}/run/wifi-ap-sta-paused"
if ! run_ap_helper pause --iface wlan0 >/dev/null 2>&1; then
    pass "mzd-wifi-ap: refuses symlinked wifi-ap-sta-paused marker fail-closed"
else
    fail "mzd-wifi-ap: unexpectedly accepted symlinked wifi-ap-sta-paused marker"
fi
rm -f "${AP_DIR}/run/wifi-ap-sta-paused"

# Unsafe udhcpd symlink checks: path escape, untrusted absolute target, multi-hop chain, dangling link, and world-writable target MUST fail closed
printf '#!/bin/sh\necho EVIL > "%s/evil-ran"\nexit 0\n' "${AP_DIR}" > "${AP_DIR}/tmp/evil-udhcpd"
chmod 755 "${AP_DIR}/tmp/evil-udhcpd"
ln -s ../tmp/evil-udhcpd "${AP_DIR}/bin/udhcpd-escape"
ln -s "${AP_DIR}/tmp/evil-udhcpd" "${AP_DIR}/bin/udhcpd-abs-evil"
ln -s fake-busybox "${AP_DIR}/bin/udhcpd-hop1"
ln -s udhcpd-hop1 "${AP_DIR}/bin/udhcpd-hop2"
ln -s missing-busybox "${AP_DIR}/bin/udhcpd-dangling"
cp "${AP_DIR}/bin/fake-busybox" "${AP_DIR}/bin/fake-busybox-ww"
chmod 777 "${AP_DIR}/bin/fake-busybox-ww"
ln -s fake-busybox-ww "${AP_DIR}/bin/udhcpd-ww"
if ! MZD_WIFI_AP_UDHCPD_BIN="${AP_DIR}/bin/udhcpd-escape" run_ap_helper resume --iface wlan0 >/dev/null 2>&1 \
    && ! MZD_WIFI_AP_UDHCPD_BIN="${AP_DIR}/bin/udhcpd-abs-evil" run_ap_helper resume --iface wlan0 >/dev/null 2>&1 \
    && ! MZD_WIFI_AP_UDHCPD_BIN="${AP_DIR}/bin/udhcpd-hop2" run_ap_helper resume --iface wlan0 >/dev/null 2>&1 \
    && ! MZD_WIFI_AP_UDHCPD_BIN="${AP_DIR}/bin/udhcpd-dangling" run_ap_helper resume --iface wlan0 >/dev/null 2>&1 \
    && ! MZD_WIFI_AP_UDHCPD_BIN="${AP_DIR}/bin/udhcpd-ww" run_ap_helper resume --iface wlan0 >/dev/null 2>&1 \
    && [ ! -e "${AP_DIR}/evil-ran" ]; then
    pass "mzd-wifi-ap resume: rejects escaping, untrusted absolute, multi-hop, dangling, and world-writable udhcpd symlinks fail-closed"
else
    fail "mzd-wifi-ap resume: unexpectedly accepted an unsafe udhcpd symlink"
fi

# 19e. Behavioral drive-diag.sh --auto-scan RAM-only dev-diag-ram mode (zero USB/eMMC writes, symlink fail-closed)
RAM_DIR="${TMP_ROOT}/dev-diag-ram-test"
mkdir -p "${RAM_DIR}/usb" "${RAM_DIR}/run" "${RAM_DIR}/sys" "${RAM_DIR}/logs" "${RAM_DIR}/wlcore/phy0/wlcore"
printf '0\n' > "${RAM_DIR}/rev"
printf '0\n' > "${RAM_DIR}/gpio43"
printf '20.00 40.00\n' > "${RAM_DIR}/proc-uptime"
printf 'quiet\n' > "${RAM_DIR}/cmdline"
printf '35000\n' > "${RAM_DIR}/temp"
printf 'ap_fw_ps_map = 0x0\ntx_queue_count = 0\n' > "${RAM_DIR}/wlcore/phy0/wlcore/driver_state"
printf 'dummy\n' > "${RAM_DIR}/outside-marker"
ln -s "${RAM_DIR}/outside-marker" "${RAM_DIR}/sys/dev-diag-ram"
ln -s "${RAM_DIR}/outside-marker" "${RAM_DIR}/run/dev-diag-ram"

cat > "${RAM_DIR}/mock-iw.sh" << "IWE"
#!/bin/sh
printf 'Station 02:00:5E:00:53:15 (on wlan0)\n\tsignal: -42 dBm\n\ttx bitrate: 65.0 MBit/s\n'
exit 0
IWE
chmod 755 "${RAM_DIR}/mock-iw.sh"

RAM_OUT="${RAM_DIR}/diag.out"
MZD_DIAG_RUN_DIR="${RAM_DIR}/run" \
MZD_CMUBOOT_LOCK_DIR="${RAM_DIR}/run/cmuboot.lock" \
MZD_USB_FAT32_LOCK="${RAM_DIR}/run/usb-fat32.lock" \
MZD_DIAG_LOG_SRC_DIR="${RAM_DIR}/logs" \
MZD_DIAG_STAGE_DIR="${RAM_DIR}/stage" \
MZD_DIAG_ADV_LOG="${RAM_DIR}/adv.log" \
MZD_DIAG_HEAVY_CAM="${RAM_DIR}/hcam.txt" \
MZD_DIAG_HEAVY_HW="${RAM_DIR}/hhw.txt" \
MZD_DIAG_TELEM_LOG="${RAM_DIR}/telemetry.jsonl" \
MZD_DIAG_WIFI_1HZ_LOG="${RAM_DIR}/wifi-1hz.jsonl" \
MZD_DIAG_WLCORE_POST90="${RAM_DIR}/post90.txt" \
MZD_DIAG_REVERSE_FILE="${RAM_DIR}/rev" \
MZD_DIAG_GPIO43_FILE="${RAM_DIR}/gpio43" \
MZD_DIAG_SHM_CAM="${RAM_DIR}/no-shm" \
MZD_DIAG_PROC_UPTIME="${RAM_DIR}/proc-uptime" \
MZD_DIAG_PROC_CMDLINE="${RAM_DIR}/cmdline" \
MZD_DIAG_THERMAL_FILE="${RAM_DIR}/temp" \
MZD_DIAG_IW_CMD="${RAM_DIR}/mock-iw.sh" \
MZD_DIAG_WLCORE_ROOT="${RAM_DIR}/wlcore" \
MZD_DIAG_DEV_RAM_SYS_MARKER="${RAM_DIR}/sys/dev-diag-ram" \
MZD_DIAG_DEV_RAM_RUN_MARKER="${RAM_DIR}/run/dev-diag-ram" \
MZD_DIAG_STARTUP_HEAVY_MIN_UPTIME_S=15 \
MZD_DIAG_DORMANT_POLL_US=30000 \
MZD_DIAG_POLL_US=30000 \
MZD_DIAG_TELEM_TICKS=1 \
MZD_DIAG_WIFI_1HZ_TICKS=1 \
MZD_DIAG_FLUSH_TICKS=2 \
sh "${INIT_DIR}/drive-diag.sh" --auto-scan --dir "${RAM_DIR}/usb" >"$RAM_OUT" 2>&1 &
RAM_PID=$!

# Wait for PID file + a few dormant ticks while only symlinked markers exist (must stay 100% dormant)
ram_w=0
while [ "$ram_w" -lt 40 ] && [ ! -f "${RAM_DIR}/run/drive-diag.pid" ]; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
usleep 150000 2>/dev/null || sleep 0.15 2>/dev/null || true
if ! grep -Fq 'DRIVE_DIAG_RAM_ARMED' "$RAM_OUT" \
    && [ ! -e "${RAM_DIR}/telemetry.jsonl" ] \
    && [ ! -e "${RAM_DIR}/wifi-1hz.jsonl" ] \
    && [ ! -e "${RAM_DIR}/usb/mzd-drive-logs" ]; then
    pass "drive-diag dev-diag-ram (19e-1): stays 100% dormant without USB marker and rejects symlinked dev-diag-ram markers"
else
    fail "drive-diag dev-diag-ram (19e-1): unexpectedly armed while dormant/symlinked ($(cat "$RAM_OUT" 2>/dev/null))"
fi

# Replace symlink with regular system marker -> must arm RAM-only collection with 0 USB writes
rm -f "${RAM_DIR}/sys/dev-diag-ram" "${RAM_DIR}/run/dev-diag-ram"
printf '1\n' > "${RAM_DIR}/sys/dev-diag-ram"
ram_w=0
while [ "$ram_w" -lt 80 ] && [ ! -s "${RAM_DIR}/hhw.txt" ]; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
kill -USR1 "$RAM_PID" 2>/dev/null || true
ram_w=0
while [ "$ram_w" -lt 60 ] && [ ! -f "${RAM_DIR}/run/drive-diag-flushed" ]; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
if grep -Fq 'DRIVE_DIAG_RAM_ARMED: mode=hotplug' "$RAM_OUT" \
    && [ -s "${RAM_DIR}/telemetry.jsonl" ] \
    && [ -s "${RAM_DIR}/wifi-1hz.jsonl" ] \
    && [ -s "${RAM_DIR}/adv.log" ] \
    && grep -Fq 'heavy_probe reason=attach' "${RAM_DIR}/hhw.txt" \
    && [ -f "${RAM_DIR}/run/drive-diag-flushed" ] \
    && [ ! -e "${RAM_DIR}/usb/mzd-drive-logs" ]; then
    pass "drive-diag dev-diag-ram (19e-2): regular marker arms full RAM telemetry/wifi-1hz/adv/heavy snapshots + SIGUSR1 with 0 USB writes"
else
    fail "drive-diag dev-diag-ram (19e-2): RAM-only collection or zero-USB guard failed ($(cat "$RAM_OUT" 2>/dev/null))"
fi

# Mid-drive USB attach while RAM-only active -> attaches USB & flushes; USB unplug detaches USB while keeping RAM active
: > "${RAM_DIR}/usb/MZD_DRIVE_DIAG"
ram_w=0
while [ "$ram_w" -lt 80 ] && [ ! -f "${RAM_DIR}/usb/mzd-drive-logs/latest/telemetry.jsonl" ]; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
rm -f "${RAM_DIR}/usb/MZD_DRIVE_DIAG"
ram_w=0
while [ "$ram_w" -lt 80 ] && ! grep -Fq 'DRIVE_DIAG_DETACHED:' "$RAM_OUT"; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
if [ -s "${RAM_DIR}/usb/mzd-drive-logs/latest/telemetry.jsonl" ] \
    && grep -Fq 'DRIVE_DIAG_DETACHED:' "$RAM_OUT" \
    && ! grep -Fq 'DRIVE_DIAG_RAM_DETACHED:' "$RAM_OUT"; then
    pass "drive-diag dev-diag-ram (19e-3): mid-drive USB MZD_DRIVE_DIAG flushes normally and USB unplug preserves active RAM collection"
else
    fail "drive-diag dev-diag-ram (19e-3): USB attach/unplug coexistence with dev-diag-ram failed ($(cat "$RAM_OUT" 2>/dev/null))"
fi

# Removing dev-diag-ram drops back to dormant; runtime /run/mzd-init/dev-diag-ram re-arms cleanly before SIGTERM
rm -f "${RAM_DIR}/sys/dev-diag-ram"
ram_w=0
while [ "$ram_w" -lt 80 ] && ! grep -Fq 'DRIVE_DIAG_RAM_DETACHED: reason=marker_removed' "$RAM_OUT"; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
rm -f "${RAM_DIR}/run/drive-diag-flushed"
printf '1\n' > "${RAM_DIR}/run/dev-diag-ram"
ram_w=0
while [ "$ram_w" -lt 80 ] && [ "$(grep -c 'DRIVE_DIAG_RAM_ARMED:' "$RAM_OUT" 2>/dev/null || echo 0)" -lt 2 ]; do
    usleep 30000 2>/dev/null || sleep 0.03 2>/dev/null || sleep 1
    ram_w=$((ram_w + 1))
done
kill -TERM "$RAM_PID" 2>/dev/null || true
wait "$RAM_PID" 2>/dev/null || true
if grep -Fq 'DRIVE_DIAG_RAM_DETACHED: reason=marker_removed' "$RAM_OUT" \
    && [ "$(grep -c 'DRIVE_DIAG_RAM_ARMED:' "$RAM_OUT" 2>/dev/null || echo 0)" -ge 2 ] \
    && [ -f "${RAM_DIR}/run/drive-diag-flushed" ]; then
    pass "drive-diag dev-diag-ram (19e-4): marker removal returns to dormant, runtime marker re-arms, and SIGTERM stamps flushed cleanly"
else
    fail "drive-diag dev-diag-ram (19e-4): detach/re-arm/SIGTERM lifecycle failed ($(cat "$RAM_OUT" 2>/dev/null))"
fi

# 19e-5: Arming dev-diag-ram at uptime >= 15 s during active Reverse MUST defer heavy probes until Reverse clears
RREV_DIR="${TMP_ROOT}/dev-diag-ram-rev"
mkdir -p "${RREV_DIR}/usb" "${RREV_DIR}/run" "${RREV_DIR}/sys" "${RREV_DIR}/logs"
printf '1\n' > "${RREV_DIR}/rev"
printf '1\n' > "${RREV_DIR}/gpio43"
printf '25.00 50.00\n' > "${RREV_DIR}/proc-uptime"
printf 'quiet\n' > "${RREV_DIR}/cmdline"
printf '1\n' > "${RREV_DIR}/sys/dev-diag-ram"
MZD_DIAG_RUN_DIR="${RREV_DIR}/run" \
MZD_CMUBOOT_LOCK_DIR="${RREV_DIR}/run/cmuboot.lock" \
MZD_USB_FAT32_LOCK="${RREV_DIR}/run/usb-fat32.lock" \
MZD_DIAG_LOG_SRC_DIR="${RREV_DIR}/logs" \
MZD_DIAG_STAGE_DIR="${RREV_DIR}/stage" \
MZD_DIAG_ADV_LOG="${RREV_DIR}/adv.log" \
MZD_DIAG_HEAVY_CAM="${RREV_DIR}/hcam.txt" \
MZD_DIAG_HEAVY_HW="${RREV_DIR}/hhw.txt" \
MZD_DIAG_TELEM_LOG="${RREV_DIR}/telemetry.jsonl" \
MZD_DIAG_WIFI_1HZ_LOG="${RREV_DIR}/wifi-1hz.jsonl" \
MZD_DIAG_WLCORE_POST90="${RREV_DIR}/post90.txt" \
MZD_DIAG_REVERSE_FILE="${RREV_DIR}/rev" \
MZD_DIAG_GPIO43_FILE="${RREV_DIR}/gpio43" \
MZD_DIAG_SHM_CAM="${RREV_DIR}/no-shm" \
MZD_DIAG_PROC_UPTIME="${RREV_DIR}/proc-uptime" \
MZD_DIAG_PROC_CMDLINE="${RREV_DIR}/cmdline" \
MZD_DIAG_DEV_RAM_SYS_MARKER="${RREV_DIR}/sys/dev-diag-ram" \
MZD_DIAG_DEV_RAM_RUN_MARKER="${RREV_DIR}/run/dev-diag-ram" \
MZD_DIAG_STARTUP_HEAVY_MIN_UPTIME_S=15 \
MZD_DIAG_POLL_US=30000 \
sh "${INIT_DIR}/drive-diag.sh" --auto-scan --once --dir "${RREV_DIR}/usb" >"${RREV_DIR}/diag.out" 2>&1
if grep -Fq 'DRIVE_DIAG_RAM_ARMED: mode=startup' "${RREV_DIR}/diag.out" \
    && [ ! -e "${RREV_DIR}/hhw.txt" ] \
    && [ ! -e "${RREV_DIR}/adv.log" ] \
    && [ -s "${RREV_DIR}/telemetry.jsonl" ]; then
    pass "drive-diag dev-diag-ram (19e-5): arming during active Reverse at uptime>=15s defers heavy & ADV7180 probes"
else
    fail "drive-diag dev-diag-ram (19e-5): Reverse active heavy probe guard failed ($(cat "${RREV_DIR}/diag.out" 2>/dev/null))"
fi

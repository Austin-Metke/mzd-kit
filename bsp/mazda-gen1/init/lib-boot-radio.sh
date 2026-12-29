#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit: Early BT BD_ADDR Sync, CarPlay DHCP / IPv4-Only SoftAP & Steady-State Helpers.

# Deterministically program TI WL1285Q BD_ADDR via in-tree `mzd-carrier bt-addr` (#47/#50):
#   1. Resolve expected Mazda adapter BD_ADDR (/var/lib/bluetooth bonded dir or wlan0 MAC - 1).
#   2. Invoke pure-libc AF_BLUETOOTH MGMT helper `mzd-carrier bt-addr --index 0 --timeout-ms 8000 <MAC>`
#      (handles absent hci0 poll, HCI_UNCONFIGURED serdev, configured HCI_AUTO_OFF, and warm 0 ms no-op
#      with zero btmgmt/libreadline/libtinfo/mkfifo dependencies!).
sync_bt_public_addr() {
    s_bluez_dir="${1:-/var/lib/bluetooth}"
    s_wlan_addr="${2:-/sys/class/net/wlan0/address}"
    s_boot_bin="${MZD_BOOT_BIN:-/bin/mzd-carrier}"
    s_no_sleep="${MZD_BT_TEST_NO_SLEEP:-0}"
    s_bt_log="${TMPDIR:-/tmp}/bt-addr.log"

    [ -x "$s_boot_bin" ] || return 0

    s_target_bt=$(find_expected_bt_adapter_mac "$s_bluez_dir" "$s_wlan_addr" 2>/dev/null || true)
    if [ -z "$s_target_bt" ]; then
        s_j=0
        while [ "$s_j" -lt 75 ]; do
            [ -r "$s_wlan_addr" ] && break
            [ "$s_no_sleep" = "1" ] && break
            usleep 20000
            s_j=$((s_j + 1))
        done
        s_target_bt=$(find_expected_bt_adapter_mac "$s_bluez_dir" "$s_wlan_addr" 2>/dev/null || true)
    fi

    if [ -z "$s_target_bt" ] || ! validate_bt_mac "$s_target_bt"; then
        echo "BT_ADDR_SYNC_WARN: target MAC unavailable (bluez=${s_bluez_dir} wlan_addr=${s_wlan_addr})" >&2
        return 0
    fi

    s_bt_rc=0
    s_bt_out=$("$s_boot_bin" bt-addr --index 0 --timeout-ms 8000 "$s_target_bt" 2>"$s_bt_log") || s_bt_rc=$?
    if [ "$s_bt_rc" -eq 0 ]; then
        [ -n "$s_bt_out" ] && printf '%s\n' "$s_bt_out"
        case "$s_bt_out" in
            *changed=1*)
                echo "BT_BDADDR_PROGRAMMED: hci0 addr=${s_target_bt} target=${s_target_bt}"
                ;;
        esac
    else
        s_bt_err=$(head -n 2 "$s_bt_log" 2>/dev/null | tr '\r\n' '  ' || true)
        echo "BT_ADDR_SYNC_FAIL: target=${s_target_bt} rc=${s_bt_rc} detail=${s_bt_err:-<no stderr>}" >&2
    fi
    return 0
}

# Validate an IPv4 address strictly inside the CarPlay AP DHCP pool (192.168.100.100..200).
# Rejects gateway (.1), out-of-range octets, leading zeroes, and non-numeric strings.
validate_carplay_dhcp_ip() {
    dip="$1"
    case "$dip" in
        192.168.100.*) ;;
        *) return 1 ;;
    esac
    d_last="${dip#192.168.100.}"
    case "$d_last" in
        ""|0*|*[!0-9]*) return 1 ;;
    esac
    [ "$d_last" -ge 100 ] && [ "$d_last" -le 200 ] || return 1
    return 0
}

# Validate a unicast client MAC address for udhcpd static_lease (non-zero, non-broadcast,
# multicast bit 0 clear). Prints normalized lowercase aa:bb:cc:dd:ee:ff on success.
validate_unicast_client_mac() {
    umac="$1"
    validate_bt_mac "$umac" || return 1
    u_first="${umac%%:*}"
    [ $(( (0x$u_first) & 1 )) -eq 0 ] || return 1
    printf '%s\n' "$(printf '%s' "$umac" | tr 'A-F' 'a-f')"
    return 0
}

# Disable IPv6 strictly on the isolated local CarPlay SoftAP interface
# (default /proc/sys/net/ipv6/conf/wlan0) BEFORE bringing the link UP or launching hostapd.
# When wlan0 advertises IPv6 link-local (fe80::), iOS negotiates Wireless CarPlay over IPv6 and
# drops WMM AC_VO (0xC0) QoS tagging on UDP TimeSync replies, inflating idle TimeSync ~11x and
# Event RF latency ~2.8x. Keeping wlan0 IPv4-only guarantees IPv4 CarPlay transport (paired with
# ~30 ms static_lease DHCP ACK) while leaving eth0, loopback, and the rest of the system untouched.
# Usage: configure_wlan0_ipv4_only [proc_ipv6_conf_dir]
configure_wlan0_ipv4_only() {
    v4_dir="${1:-/proc/sys/net/ipv6/conf/wlan0}"
    [ -d "$v4_dir" ] && [ ! -L "$v4_dir" ] || return 0
    v4_file="${v4_dir}/disable_ipv6"
    if [ -f "$v4_file" ] && [ ! -L "$v4_file" ] && [ -w "$v4_file" ]; then
        printf '1\n' > "$v4_file" 2>/dev/null || true
    fi
    return 0
}

# Detect BusyBox udhcpd `-a MSEC` support: on our isolated 1-hop CarPlay AP, passing `-a 0`
# eliminates the default 2000 ms arpping() stall on cold DHCPDISCOVER -> DHCPOFFER (~7 ms!).
# Usage: udhcpd_fast_args [udhcpd_bin]
udhcpd_fast_args() {
    uf_bin="${1:-/bin/udhcpd}"
    [ -x "$uf_bin" ] || return 0
    uf_help=$("$uf_bin" --help 2>&1 || true)
    case "$uf_help" in
        *"-a "*) printf '%s\n' "-a 0" ;;
    esac
    return 0
}

# Pure-POSIX (0 forks) check: return 0 iff JSON text `$2` contains `"$1": "<valid-bt-mac>"`
# (rejecting `null`, `""`, `[]`, `{}`, zero MAC, and broadcast MAC via `validate_bt_mac`).
_homekit_json_line_has_mac_for_key() {
    _jm_key="$1"
    _jm_rem="$2"
    while :; do
        case "$_jm_rem" in
            *"\"${_jm_key}\""*)
                _jm_rem="${_jm_rem#*\"${_jm_key}\"}"
                _jm_val="${_jm_rem#"${_jm_rem%%[! 	]*}"}"
                case "$_jm_val" in
                    :*) _jm_val="${_jm_val#:}" ;;
                    *) continue ;;
                esac
                _jm_val="${_jm_val#"${_jm_val%%[! 	]*}"}"
                case "$_jm_val" in
                    \"*)
                        _jm_val="${_jm_val#\"}"
                        _jm_cand="${_jm_val%%\"*}"
                        if validate_bt_mac "$_jm_cand"; then
                            return 0
                        fi
                        ;;
                esac
                ;;
            *)
                return 1
                ;;
        esac
    done
}

# Return 0 iff unified JSON `homekit.bin` (`$1`, already confirmed via `mzd_homekit_is_json`)
# records at least one valid paired BT peer MAC in `"last_bt_mac"` or `"bt_peers"` (`"bt_mac"`).
# Bounded to 512 lines, 0 forks, strictly rejects empty `[]`/`{}`/`null`/`""` and invalid MACs.
_homekit_json_has_paired_peer() {
    _jp_f="$1"
    [ -f "$_jp_f" ] && [ ! -L "$_jp_f" ] && [ -s "$_jp_f" ] && [ -r "$_jp_f" ] || return 1
    _jp_n=0
    while [ "$_jp_n" -lt 512 ] && { IFS= read -r _jp_ln || [ -n "$_jp_ln" ]; }; do
        _jp_n=$((_jp_n + 1))
        if _homekit_json_line_has_mac_for_key "last_bt_mac" "$_jp_ln" \
            || _homekit_json_line_has_mac_for_key "bt_mac" "$_jp_ln"; then
            return 0
        fi
    done < "$_jp_f" 2>/dev/null || true
    return 1
}

# Return 0 iff this is a steady-state paired Path A boot safe for RO-first early direct-MGMT radio
# launch (ZERO forks, strictly fail-closed on symlinks):
#   - Not Live-USB Try (`MZD_LIVE_USB_BOOT != 1`)
#   - EITHER unified JSON `homekit.bin` (`cprxd v0.4.4+`, starts with `{`) containing at least one
#     valid paired BT peer MAC (`"last_bt_mac"` or `"bt_peers"[]."bt_mac"`), OR legacy binary
#     `homekit.bin` + non-empty regular non-symlink `bt-last.txt` under `$cp_dir`
#   - At least one non-symlink `<ADAPTER>/<PEER>/info` containing `[LinkKey]` under `$bt_dir`
# Unpaired Boot #1 (no `homekit.bin`, empty JSON store, or no bonded `[LinkKey]`) returns 1 and
# stays on the standard post-`p4-rw-ready` `dbus` -> `bluetoothd` -> `cprxd` bring-up path.
# Usage: is_steady_state_paired_boot [bluez_dir] [carplay_dir] [live_usb_flag]
is_steady_state_paired_boot() {
    _sp_bt="${1:-/var/lib/bluetooth}"
    _sp_cp="${2:-/var/lib/greenlight/carplay}"
    _sp_live="${3:-${MZD_LIVE_USB_BOOT:-0}}"
    [ "$_sp_live" != "1" ] || return 1
    [ -d "$_sp_cp" ] && [ ! -L "$_sp_cp" ] || return 1
    [ -f "${_sp_cp}/homekit.bin" ] && [ -s "${_sp_cp}/homekit.bin" ] && [ ! -L "${_sp_cp}/homekit.bin" ] || return 1
    if mzd_homekit_is_json "${_sp_cp}/homekit.bin"; then
        _homekit_json_has_paired_peer "${_sp_cp}/homekit.bin" || return 1
    else
        [ -f "${_sp_cp}/bt-last.txt" ] && [ -s "${_sp_cp}/bt-last.txt" ] && [ ! -L "${_sp_cp}/bt-last.txt" ] || return 1
    fi
    [ -d "$_sp_bt" ] && [ ! -L "$_sp_bt" ] || return 1

    for _sp_ad in "$_sp_bt"/*; do
        [ -d "$_sp_ad" ] && [ ! -L "$_sp_ad" ] || continue
        for _sp_peer in "$_sp_ad"/*; do
            [ -d "$_sp_peer" ] && [ ! -L "$_sp_peer" ] || continue
            _sp_info="${_sp_peer}/info"
            [ -f "$_sp_info" ] && [ ! -L "$_sp_info" ] && [ -r "$_sp_info" ] || continue
            while IFS= read -r _sp_ln || [ -n "$_sp_ln" ]; do
                case "$_sp_ln" in
                    "[LinkKey]"*) return 0 ;;
                esac
            done < "$_sp_info"
        done
    done
    return 1
}

# Build runtime udhcpd.conf atomically with validated persisted `static_lease <mac> <ip>` lines
# restored from /var/lib/greenlight/carplay/dhcp-leases.txt and an authoritative `notify_file`
# hook (`udhcpd-lease-sync.sh`) so BusyBox udhcpd persists new client leases automatically and
# replies DHCP ACK in ~30 ms on iOS INIT-REBOOT instead of DHCP NAK (+2.5 s backoff)!
# Usage: generate_udhcpd_conf <out_conf> [leases_txt] [base_conf] [max_entries] [notify_file]
generate_udhcpd_conf() {
    gu_out="$1"
    gu_leases="${2:-/var/lib/greenlight/carplay/dhcp-leases.txt}"
    gu_base="${3:-/etc/udhcpd.conf}"
    gu_max="${4:-8}"
    gu_notify="${5:-/etc/mzd/init/udhcpd-lease-sync.sh}"

    [ -n "$gu_out" ] || return 1
    case "$gu_max" in
        ""|0|*[!0-9]*) gu_max=8 ;;
    esac

    gu_dir=$(dirname "$gu_out")
    mkdir -p "$gu_dir" 2>/dev/null || return 1
    gu_tmp="${gu_out}.tmp.$$"
    rm -f "$gu_tmp" 2>/dev/null || true

    if ! (
        umask 022
        if [ -f "$gu_base" ] && [ ! -L "$gu_base" ] && [ -r "$gu_base" ]; then
            # Copy base config excluding stale static_lease/auto_time/pidfile/notify_file so runtime config is authoritative.
            grep -Ev '^[[:space:]]*(static_lease|auto_time|pidfile|notify_file)[[:space:]]+' "$gu_base" > "$gu_tmp" 2>/dev/null || true
            printf 'auto_time 15\npidfile /run/mzd-init/udhcpd.pid\n' >> "$gu_tmp"
        else
            cat > "$gu_tmp" << 'UEOF'
interface wlan0
start 192.168.100.100
end 192.168.100.200
opt subnet 255.255.255.0
opt lease 86400
auto_time 15
pidfile /run/mzd-init/udhcpd.pid
lease_file /var/lib/misc/udhcpd.leases
UEOF
        fi

        if [ -n "$gu_notify" ] && [ "$gu_notify" != "none" ]; then
            printf 'notify_file %s\n' "$gu_notify" >> "$gu_tmp"
        fi

        if [ -f "$gu_leases" ] && [ ! -L "$gu_leases" ] && [ -r "$gu_leases" ]; then
            gu_seen_macs=" "
            gu_seen_ips=" "
            gu_cnt=0
            while read -r gu_raw_mac gu_raw_ip gu_extra; do
                [ "$gu_cnt" -lt "$gu_max" ] || break
                case "$gu_raw_mac" in
                    ""|"#"*) continue ;;
                esac
                gu_mac=$(validate_unicast_client_mac "$gu_raw_mac" 2>/dev/null || true)
                [ -n "$gu_mac" ] || continue
                validate_carplay_dhcp_ip "$gu_raw_ip" || continue
                case "$gu_seen_macs" in
                    *" $gu_mac "*) continue ;;
                esac
                case "$gu_seen_ips" in
                    *" $gu_raw_ip "*) continue ;;
                esac
                printf 'static_lease %s %s\n' "$gu_mac" "$gu_raw_ip" >> "$gu_tmp"
                gu_seen_macs="${gu_seen_macs}${gu_mac} "
                gu_seen_ips="${gu_seen_ips}${gu_raw_ip} "
                gu_cnt=$((gu_cnt + 1))
            done < "$gu_leases"
        fi
    ); then
        rm -f "$gu_tmp" 2>/dev/null || true
        return 1
    fi

    mv -f "$gu_tmp" "$gu_out" 2>/dev/null || {
        rm -f "$gu_tmp" 2>/dev/null || true
        return 1
    }
    return 0
}

# Trigger immediate udhcpd lease flush (SIGUSR1 -> write_leases + notify_file) and direct
# belt-and-suspenders `udhcpd-lease-sync.sh` run after `p4-rw-ready` so leases granted while `p4`
# was RO persist cleanly to `/var/lib/greenlight/carplay/dhcp-leases.txt` (0 writes if unchanged!).
# Usage: trigger_udhcpd_lease_sync [pidfile] [lease_file] [sync_script] [dst_file]
trigger_udhcpd_lease_sync() {
    _tu_pidfile="${1:-/run/mzd-init/udhcpd.pid}"
    _tu_lease="${2:-/var/lib/misc/udhcpd.leases}"
    _tu_sync="${3:-/etc/mzd/init/udhcpd-lease-sync.sh}"
    _tu_dst="${4:-/var/lib/greenlight/carplay/dhcp-leases.txt}"

    if [ -f "$_tu_pidfile" ] && [ ! -L "$_tu_pidfile" ] && [ -r "$_tu_pidfile" ]; then
        IFS= read -r _tu_pid < "$_tu_pidfile" 2>/dev/null || _tu_pid=""
        _tu_pid="${_tu_pid%%[!0-9]*}"
        case "$_tu_pid" in
            ''|0|1|*[!0-9]*) ;;
            *)
                kill -USR1 "$_tu_pid" 2>/dev/null || true
                _sleep_us 50000
                ;;
        esac
    fi
    if [ -x "$_tu_sync" ] && [ ! -L "$_tu_sync" ]; then
        if ! "$_tu_sync" "$_tu_lease" "$_tu_dst" >/dev/null 2>&1; then
            echo "UDHCPD_LEASE_SYNC_WARN: $_tu_sync $_tu_lease -> $_tu_dst failed" >&2
        fi
    fi
    return 0
}

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# mzd-kit: Per-interface Wi-Fi AP pause/resume helper for post-drive STA transitions.
#
# Usage:
#   mzd-wifi-ap pause  [--iface <ap_iface>] [--sta-iface <sta_iface>]
#   mzd-wifi-ap resume [--iface <ap_iface>] [--sta-iface <sta_iface>]
#   mzd-wifi-ap status [--iface <ap_iface>] [--sta-iface <sta_iface>]
#
# Behavior:
# - When `--sta-iface` differs from `--iface` (dual-radio hardware), `pause` and `resume`
#   exit 0 as a clean no-op without disturbing the CarPlay AP radio.
# - When sharing the single-channel WL1285Q radio on `wlan0` (`--sta-iface` omitted or equal to `--iface`,
#   needed for cross-channel STA association under `.num_different_channels = 1`):
#   * `pause` atomically stamps `/run/mzd-init/wifi-ap-sta-paused` (coordinating with `mzdd`
#     so `mzd-ap-recover` never relaunches `hostapd` while STA owns `wlan0`), stops `hostapd`
#     and `udhcpd` cleanly via PID verification (`<= 500 ms` SIGTERM + SIGKILL fallback),
#     cleans stale `/var/run/hostapd/<iface>`, and flushes AP IPv4 addresses.
#   * `resume` restores `down` -> `type __ap` -> `disable_ipv6=1` -> `sleep_auth=0` ->
#     `hostapd` -> `192.168.100.1/24` -> `power_save off` -> `udhcpd` -> carrier wait,
#     and clears `/run/mzd-init/wifi-ap-sta-paused`.

set -u

_wap_usage() {
    echo "Usage: mzd-wifi-ap <pause|resume|status> [--iface <ap>] [--sta-iface <sta>]" >&2
}

_wap_valid_iface() {
    case "${1:-}" in
        ""|"."|".."|*[!A-Za-z0-9_.-]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

_wap_cmd="${1:-}"
case "$_wap_cmd" in
    pause|resume|status) shift ;;
    -h|--help)
        _wap_usage
        exit 0
        ;;
    *)
        _wap_usage
        exit 2
        ;;
esac

_wap_iface="wlan0"
_wap_sta_iface=""
while [ $# -gt 0 ]; do
    case "$1" in
        --iface)
            [ $# -ge 2 ] || { _wap_usage; exit 2; }
            _wap_iface="$2"
            shift 2
            ;;
        --sta-iface)
            [ $# -ge 2 ] || { _wap_usage; exit 2; }
            _wap_sta_iface="$2"
            shift 2
            ;;
        *)
            echo "MZD_WIFI_AP_ERR: unknown option: $1" >&2
            _wap_usage
            exit 2
            ;;
    esac
done

if ! _wap_valid_iface "$_wap_iface"; then
    echo "MZD_WIFI_AP_ERR: invalid --iface: $_wap_iface" >&2
    exit 2
fi
if [ -z "$_wap_sta_iface" ]; then
    _wap_sta_iface="$_wap_iface"
elif ! _wap_valid_iface "$_wap_sta_iface"; then
    echo "MZD_WIFI_AP_ERR: invalid --sta-iface: $_wap_sta_iface" >&2
    exit 2
fi

if [ "$_wap_cmd" != "status" ] && [ "$_wap_sta_iface" != "$_wap_iface" ]; then
    echo "MZD_WIFI_AP_NOOP: action=${_wap_cmd} ap=${_wap_iface} sta=${_wap_sta_iface} reason=separate_radios"
    exit 0
fi

_wap_run_dir="${MZD_WIFI_AP_RUN_DIR:-/run/mzd-init}"
_wap_ctrl_dir="${MZD_WIFI_AP_CTRL_DIR:-/var/run/hostapd}"
_wap_proc_dir="${MZD_WIFI_AP_PROC_DIR:-/proc}"
_wap_sys_net="${MZD_WIFI_AP_SYS_NET:-/sys/class/net}"
_wap_debugfs="${MZD_WIFI_AP_DEBUGFS:-/sys/kernel/debug/ieee80211}"
_wap_hostapd_bin="${MZD_WIFI_AP_HOSTAPD_BIN:-/usr/sbin/hostapd}"
_wap_hostapd_conf="${MZD_WIFI_AP_HOSTAPD_CONF:-/tmp/hostapd.conf}"
_wap_hostapd_log="${MZD_WIFI_AP_HOSTAPD_LOG:-/tmp/hostapd.log}"
_wap_udhcpd_bin="${MZD_WIFI_AP_UDHCPD_BIN:-/bin/udhcpd}"
_wap_udhcpd_conf_tmp="${MZD_WIFI_AP_UDHCPD_CONF_TMP:-/tmp/udhcpd.conf}"
_wap_udhcpd_conf_etc="${MZD_WIFI_AP_UDHCPD_CONF_ETC:-/etc/udhcpd.conf}"
_wap_udhcpd_log="${MZD_WIFI_AP_UDHCPD_LOG:-/tmp/udhcpd.log}"
_wap_ip_bin="${MZD_WIFI_AP_IP_BIN:-ip}"
_wap_iw_bin="${MZD_WIFI_AP_IW_BIN:-/usr/bin/iw}"
_wap_poll_us="${MZD_WIFI_AP_POLL_US:-10000}"

_wap_hostapd_pid="${_wap_run_dir}/hostapd.pid"
_wap_udhcpd_pid="${_wap_run_dir}/udhcpd.pid"
_wap_pause_marker="${_wap_run_dir}/wifi-ap-sta-paused"
_wap_lock_dir="${_wap_run_dir}/wifi-ap-ctl.lock"
_wap_lock_held=0

_wap_sleep_tick() {
    case "$_wap_poll_us" in
        ""|0|*[!0-9]*) return 0 ;;
    esac
    if command -v usleep >/dev/null 2>&1; then
        usleep "$_wap_poll_us" 2>/dev/null || true
    else
        sleep 1 2>/dev/null || true
    fi
}

_wap_unlock() {
    if [ "$_wap_lock_held" -eq 1 ]; then
        rm -f "${_wap_lock_dir}/pid" 2>/dev/null || true
        rmdir "$_wap_lock_dir" 2>/dev/null || true
        _wap_lock_held=0
    fi
}

_wap_acquire_lock() {
    if [ -L "$_wap_run_dir" ] || [ -L "$_wap_lock_dir" ]; then
        echo "MZD_WIFI_AP_ERR: refusing symlink lock/run path" >&2
        return 1
    fi
    if [ ! -d "$_wap_run_dir" ]; then
        mkdir -p "$_wap_run_dir" 2>/dev/null || return 1
        chmod 700 "$_wap_run_dir" 2>/dev/null || true
    fi
    _wap_try=0
    while [ "$_wap_try" -lt 200 ]; do
        if mkdir "$_wap_lock_dir" 2>/dev/null; then
            _wap_lock_held=1
            printf '%s\n' "$$" > "${_wap_lock_dir}/pid" 2>/dev/null || true
            return 0
        fi
        if [ -f "${_wap_lock_dir}/pid" ] && [ ! -L "${_wap_lock_dir}/pid" ]; then
            _wap_owner=$(head -n 1 "${_wap_lock_dir}/pid" 2>/dev/null | tr -cd '0-9')
            if [ -n "$_wap_owner" ] && [ "$_wap_owner" -gt 1 ] 2>/dev/null; then
                if ! kill -0 "$_wap_owner" 2>/dev/null; then
                    rm -f "${_wap_lock_dir}/pid" 2>/dev/null || true
                    rmdir "$_wap_lock_dir" 2>/dev/null || true
                    continue
                fi
            fi
        fi
        _wap_sleep_tick
        _wap_try=$((_wap_try + 1))
    done
    echo "MZD_WIFI_AP_ERR: timed out waiting for ${_wap_lock_dir}" >&2
    return 1
}

# Returns: 0 = alive & matches expected_comm; 1 = gone/zombie; 2 = alive but comm mismatch (recycled PID)
_wap_pid_state() {
    _ps_pid="$1"
    _ps_comm="${2:-}"
    case "$_ps_pid" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$_ps_pid" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$_ps_pid" 2>/dev/null || return 1
    if [ -r "${_wap_proc_dir}/${_ps_pid}/status" ] && [ ! -L "${_wap_proc_dir}/${_ps_pid}/status" ]; then
        if grep -Eq '^State:[[:space:]]*Z' "${_wap_proc_dir}/${_ps_pid}/status" 2>/dev/null; then
            return 1
        fi
    fi
    if [ -n "$_ps_comm" ] && [ -r "${_wap_proc_dir}/${_ps_pid}/comm" ] && [ ! -L "${_wap_proc_dir}/${_ps_pid}/comm" ]; then
        _ps_actual=$(head -n 1 "${_wap_proc_dir}/${_ps_pid}/comm" 2>/dev/null | tr -d '\r\n')
        case "$_ps_actual" in
            "$_ps_comm"*) ;;
            *) return 2 ;;
        esac
    fi
    return 0
}

_wap_read_pidfile() {
    _rp_path="$1"
    if [ -L "$_rp_path" ]; then
        echo "MZD_WIFI_AP_ERR: refusing symlink pidfile: $_rp_path" >&2
        return 2
    fi
    [ -f "$_rp_path" ] || return 1
    _rp_val=$(head -n 1 "$_rp_path" 2>/dev/null | tr -d ' \t\r\n')
    case "$_rp_val" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$_rp_val" -gt 1 ] 2>/dev/null || return 1
    printf '%s\n' "$_rp_val"
    return 0
}

_wap_stop_pidfile() {
    _sp_file="$1"
    _sp_comm="$2"
    if [ -L "$_sp_file" ]; then
        echo "MZD_WIFI_AP_ERR: refusing symlink pidfile: $_sp_file" >&2
        return 1
    fi
    if [ ! -f "$_sp_file" ]; then
        return 0
    fi
    _sp_pid=$(_wap_read_pidfile "$_sp_file" 2>/dev/null || true)
    if [ -n "$_sp_pid" ]; then
        _sp_st=0
        _wap_pid_state "$_sp_pid" "$_sp_comm" || _sp_st=$?
        if [ "$_sp_st" -eq 0 ]; then
            kill -TERM "$_sp_pid" 2>/dev/null || true
            _sp_w=0
            while [ "$_sp_w" -lt 50 ]; do
                _sp_st=0
                _wap_pid_state "$_sp_pid" "$_sp_comm" || _sp_st=$?
                [ "$_sp_st" -ne 0 ] && break
                _wap_sleep_tick
                _sp_w=$((_sp_w + 1))
            done
            if [ "$_sp_st" -eq 0 ]; then
                kill -KILL "$_sp_pid" 2>/dev/null || true
                _sp_w=0
                while [ "$_sp_w" -lt 10 ]; do
                    _sp_st=0
                    _wap_pid_state "$_sp_pid" "$_sp_comm" || _sp_st=$?
                    [ "$_sp_st" -ne 0 ] && break
                    _wap_sleep_tick
                    _sp_w=$((_sp_w + 1))
                done
            fi
        fi
    fi
    [ ! -L "$_sp_file" ] && rm -f "$_sp_file" 2>/dev/null || true
    return 0
}

_wap_remove_ctrl_sock() {
    _cs_path="${_wap_ctrl_dir}/${_wap_iface}"
    if [ -L "$_cs_path" ] || [ -d "$_cs_path" ]; then
        echo "MZD_WIFI_AP_ERR: refusing symlink or dir control path: $_cs_path" >&2
        return 1
    fi
    if [ -e "$_cs_path" ] || [ -S "$_cs_path" ]; then
        rm -f "$_cs_path" 2>/dev/null || true
    fi
    return 0
}

_wap_write_pause_marker() {
    if [ -L "$_wap_pause_marker" ] || [ -d "$_wap_pause_marker" ]; then
        echo "MZD_WIFI_AP_ERR: refusing non-regular pause marker: $_wap_pause_marker" >&2
        return 1
    fi
    _pm_tmp="${_wap_pause_marker}.tmp.$$"
    rm -f "$_pm_tmp" 2>/dev/null || true
    if ! (
        umask 022
        printf 'iface=%s\nsta_iface=%s\npid=%s\n' "$_wap_iface" "$_wap_sta_iface" "$$" > "$_pm_tmp"
    ) 2>/dev/null || ! mv -f "$_pm_tmp" "$_wap_pause_marker" 2>/dev/null; then
        rm -f "$_pm_tmp" 2>/dev/null || true
        echo "MZD_WIFI_AP_ERR: failed writing pause marker: $_wap_pause_marker" >&2
        return 1
    fi
    return 0
}

_wap_clear_pause_marker() {
    if [ -L "$_wap_pause_marker" ] || [ -d "$_wap_pause_marker" ]; then
        echo "MZD_WIFI_AP_ERR: refusing non-regular pause marker: $_wap_pause_marker" >&2
        return 1
    fi
    rm -f "$_wap_pause_marker" 2>/dev/null || true
    return 0
}

_wap_set_ipv4_only() {
    _v6_dir="${_wap_proc_dir}/sys/net/ipv6/conf/${_wap_iface}"
    _v6_dis="${_v6_dir}/disable_ipv6"
    _v6_ra="${_v6_dir}/accept_ra"
    if [ -f "$_v6_ra" ] && [ ! -L "$_v6_ra" ] && [ -w "$_v6_ra" ]; then
        printf '0\n' > "$_v6_ra" 2>/dev/null || true
    fi
    if [ -f "$_v6_dis" ] && [ ! -L "$_v6_dis" ] && [ -w "$_v6_dis" ]; then
        printf '1\n' > "$_v6_dis" 2>/dev/null || return 1
    fi
    return 0
}

_wap_set_sleep_auth_zero() {
    for _sa_p in "${_wap_debugfs}"/phy*/wlcore/sleep_auth; do
        if [ -f "$_sa_p" ] && [ ! -L "$_sa_p" ] && [ -w "$_sa_p" ]; then
            printf '0\n' > "$_sa_p" 2>/dev/null || true
        fi
    done
}

_wap_open_safe_log() {
    _sl_path="$1"
    if [ -L "$_sl_path" ] || [ -d "$_sl_path" ]; then
        printf '/dev/null\n'
    else
        printf '%s\n' "$_sl_path"
    fi
}

_wap_effective_uid() {
    for _eu_st in "${_wap_proc_dir}/self/status" "/proc/self/status"; do
        if [ -r "$_eu_st" ] && [ ! -L "$_eu_st" ]; then
            _eu_line=$(grep -E '^Uid:[[:space:]]' "$_eu_st" 2>/dev/null || true)
            if [ -n "$_eu_line" ]; then
                # Uid: <real> <effective> <saved> <fs>
                # shellcheck disable=SC2086
                set -- $_eu_line
                case "${3:-}" in
                    ''|*[!0-9]*) ;;
                    *) printf '%s\n' "$3"; return 0 ;;
                esac
            fi
        fi
    done
    if command -v id >/dev/null 2>&1; then
        id -u 2>/dev/null || echo ""
    fi
}

_wap_stat_uid_mode() {
    stat -c '%u %a' -- "$1" 2>/dev/null || stat -f '%u %Lp' -- "$1" 2>/dev/null || echo ""
}

_wap_uid_allowed() {
    _ua_uid="$1"
    _ua_euid="$2"
    case "$_ua_uid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$_ua_uid" -eq 0 ] && return 0
    case "$_ua_euid" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    [ "$_ua_uid" -eq "$_ua_euid" ]
}

# Validate an executable path while permitting single-hop BusyBox/multi-call applet symlinks
# (for example `/bin/udhcpd -> busybox` or `/usr/sbin/udhcpd -> /bin/busybox`). Callers still
# execute the original path (not the resolved target) so multi-call applets keep `argv[0]`.
_wap_is_safe_exec_bin() {
    _eb_path="$1"
    [ -n "$_eb_path" ] && [ -f "$_eb_path" ] && [ -x "$_eb_path" ] || return 1

    _eb_euid=$(_wap_effective_uid)
    _eb_real="$_eb_path"
    if [ -L "$_eb_path" ]; then
        command -v readlink >/dev/null 2>&1 || return 1
        _eb_link=$(readlink -- "$_eb_path" 2>/dev/null || true)
        case "$_eb_link" in
            ""|"."|"..") return 1 ;;
            /*)
                case "${_eb_link}/" in
                    */../*|*/./*) return 1 ;;
                esac
                case "$_eb_link" in
                    /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*) ;;
                    *) return 1 ;;
                esac
                _eb_real="$_eb_link"
                ;;
            */*)
                return 1
                ;;
            *)
                case "$_eb_path" in
                    */*) _eb_dir="${_eb_path%/*}"; [ -n "$_eb_dir" ] || _eb_dir="/" ;;
                    *) _eb_dir="." ;;
                esac
                if [ "$_eb_dir" = "/" ]; then
                    _eb_real="/${_eb_link}"
                else
                    _eb_real="${_eb_dir}/${_eb_link}"
                fi
                ;;
        esac
        [ -f "$_eb_real" ] && [ ! -L "$_eb_real" ] && [ -x "$_eb_real" ] || return 1
        _eb_lstat=$(_wap_stat_uid_mode "$_eb_path")
        # shellcheck disable=SC2086
        set -- $_eb_lstat
        _wap_uid_allowed "${1:-}" "$_eb_euid" || return 1
    fi

    _eb_rstat=$(_wap_stat_uid_mode "$_eb_real")
    # shellcheck disable=SC2086
    set -- $_eb_rstat
    _wap_uid_allowed "${1:-}" "$_eb_euid" || return 1
    case "${2:-}" in
        ''|*[!0-7]*) return 1 ;;
        *[2367]) return 1 ;;
    esac
    return 0
}

_wap_do_status() {
    _st_paused=0
    if [ -f "$_wap_pause_marker" ] && [ ! -L "$_wap_pause_marker" ]; then
        _st_paused=1
    fi
    _st_h="down"
    _st_hpid=$(_wap_read_pidfile "$_wap_hostapd_pid" 2>/dev/null || true)
    if [ -n "$_st_hpid" ] && _wap_pid_state "$_st_hpid" hostapd; then
        _st_h="up"
    fi
    _st_u="down"
    _st_upid=$(_wap_read_pidfile "$_wap_udhcpd_pid" 2>/dev/null || true)
    if [ -n "$_st_upid" ] && _wap_pid_state "$_st_upid" udhcpd; then
        _st_u="up"
    fi
    _st_c="unknown"
    _st_cpath="${_wap_sys_net}/${_wap_iface}/carrier"
    if [ -r "$_st_cpath" ] && [ ! -L "$_st_cpath" ]; then
        read -r _st_c < "$_st_cpath" 2>/dev/null || _st_c="unknown"
    fi
    echo "MZD_WIFI_AP_STATUS: iface=${_wap_iface} paused=${_st_paused} hostapd=${_st_h} udhcpd=${_st_u} carrier=${_st_c}"
}

_wap_flush_ipv4_state() {
    _fi_i=0
    while [ "$_fi_i" -lt 8 ] && "$_wap_ip_bin" -4 route del default dev "$_wap_iface" 2>/dev/null; do
        _fi_i=$((_fi_i + 1))
    done
    "$_wap_ip_bin" -4 addr flush dev "$_wap_iface" 2>/dev/null || true
}

_wap_do_pause() {
    _wap_write_pause_marker || return 1
    _wap_stop_pidfile "$_wap_hostapd_pid" hostapd || return 1
    _wap_stop_pidfile "$_wap_udhcpd_pid" udhcpd || return 1
    _wap_remove_ctrl_sock || return 1
    _wap_flush_ipv4_state
    echo "MZD_WIFI_AP_PAUSED: iface=${_wap_iface}"
    return 0
}

_wap_do_resume() {
    if ! _wap_is_safe_exec_bin "$_wap_hostapd_bin"; then
        echo "MZD_WIFI_AP_ERR: missing or unsafe executable hostapd: $_wap_hostapd_bin" >&2
        _wap_clear_pause_marker || true
        return 1
    fi
    if [ ! -f "$_wap_hostapd_conf" ] || [ -L "$_wap_hostapd_conf" ]; then
        echo "MZD_WIFI_AP_ERR: missing non-symlink hostapd.conf: $_wap_hostapd_conf" >&2
        _wap_clear_pause_marker || true
        return 1
    fi
    _u_conf=""
    if [ -f "$_wap_udhcpd_conf_tmp" ] && [ ! -L "$_wap_udhcpd_conf_tmp" ]; then
        _u_conf="$_wap_udhcpd_conf_tmp"
    elif [ -f "$_wap_udhcpd_conf_etc" ] && [ ! -L "$_wap_udhcpd_conf_etc" ]; then
        _u_conf="$_wap_udhcpd_conf_etc"
    fi
    if [ -n "$_u_conf" ] && ! _wap_is_safe_exec_bin "$_wap_udhcpd_bin"; then
        echo "MZD_WIFI_AP_ERR: missing or unsafe executable udhcpd: $_wap_udhcpd_bin" >&2
        _wap_clear_pause_marker || true
        return 1
    fi

    _wap_stop_pidfile "$_wap_hostapd_pid" hostapd || return 1
    _wap_stop_pidfile "$_wap_udhcpd_pid" udhcpd || return 1
    _wap_remove_ctrl_sock || return 1

    "$_wap_ip_bin" link set "$_wap_iface" down 2>/dev/null || true
    _wap_flush_ipv4_state
    if _wap_is_safe_exec_bin "$_wap_iw_bin"; then
        "$_wap_iw_bin" dev "$_wap_iface" set type __ap 2>/dev/null || true
    fi
    _wap_set_ipv4_only || true
    _wap_set_sleep_auth_zero
    "$_wap_ip_bin" addr replace 192.168.100.1/24 dev "$_wap_iface" 2>/dev/null \
        || "$_wap_ip_bin" addr add 192.168.100.1/24 dev "$_wap_iface" 2>/dev/null || true

    _h_log=$(_wap_open_safe_log "$_wap_hostapd_log")
    if ! "$_wap_hostapd_bin" -B -P "$_wap_hostapd_pid" "$_wap_hostapd_conf" >> "$_h_log" 2>&1; then
        _wap_rc=$?
        _wap_clear_pause_marker || true
        echo "MZD_WIFI_AP_ERR: hostapd failed to start (exit=${_wap_rc})" >&2
        return 1
    fi

    "$_wap_ip_bin" addr replace 192.168.100.1/24 dev "$_wap_iface" 2>/dev/null \
        || "$_wap_ip_bin" addr add 192.168.100.1/24 dev "$_wap_iface" 2>/dev/null || true
    if _wap_is_safe_exec_bin "$_wap_iw_bin"; then
        "$_wap_iw_bin" dev "$_wap_iface" set power_save off 2>/dev/null || true
    fi
    _wap_set_sleep_auth_zero

    if [ -n "$_u_conf" ]; then
        _u_log=$(_wap_open_safe_log "$_wap_udhcpd_log")
        _u_rc=0
        if "$_wap_udhcpd_bin" --help 2>&1 | grep -Fq -- '-a '; then
            "$_wap_udhcpd_bin" -a 0 "$_u_conf" >> "$_u_log" 2>&1 || _u_rc=$?
        else
            "$_wap_udhcpd_bin" "$_u_conf" >> "$_u_log" 2>&1 || _u_rc=$?
        fi
        if [ "$_u_rc" -ne 0 ]; then
            _wap_clear_pause_marker || true
            echo "MZD_WIFI_AP_ERR: udhcpd failed to start (exit=${_u_rc})" >&2
            return 1
        fi
    fi

    _wap_clear_pause_marker || true

    _c_path="${_wap_sys_net}/${_wap_iface}/carrier"
    if [ -r "$_c_path" ] && [ ! -L "$_c_path" ]; then
        _c_i=0
        _c_ok=0
        while [ "$_c_i" -lt 100 ]; do
            _c_val=""
            read -r _c_val < "$_c_path" 2>/dev/null || true
            if [ "$_c_val" = "1" ]; then
                _c_ok=1
                break
            fi
            _wap_sleep_tick
            _c_i=$((_c_i + 1))
        done
        if [ "$_c_ok" -ne 1 ]; then
            echo "MZD_WIFI_AP_ERR: no ${_wap_iface} carrier after hostapd resume" >&2
            return 1
        fi
    fi
    echo "MZD_WIFI_AP_RESUMED: iface=${_wap_iface}"
    return 0
}

if [ "$_wap_cmd" = "status" ]; then
    _wap_do_status
    exit 0
fi

trap _wap_unlock EXIT INT TERM
_wap_acquire_lock || exit 1
case "$_wap_cmd" in
    pause) _wap_do_pause ;;
    resume) _wap_do_resume ;;
esac

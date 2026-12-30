// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-fork `wlan0` `IFF_UP` ioctl control and symmetrical Wi-Fi AP recovery across ACC-OFF/ON.

use super::diag::{
    is_pid_gone_or_zombie, is_regular_non_symlink_file, remove_non_symlink_if_exists,
    stop_process_from_pidfile,
};
use super::spawn_and_wait_logged;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) const HOSTAPD_PID_PATH: &str = "/run/mzd-init/hostapd.pid";
pub(crate) const HOSTAPD_BIN_PATH: &str = "/usr/sbin/hostapd";
pub(crate) const HOSTAPD_CONF_PATH: &str = "/tmp/hostapd.conf";
pub(crate) const HOSTAPD_LOG_PATH: &str = "/tmp/hostapd.log";
pub(crate) const HOSTAPD_CTRL_SOCK_PATH: &str = "/var/run/hostapd/wlan0";
pub(crate) const BUSYBOX_BIN_PATH: &str = "/bin/busybox";
pub(crate) const IW_BIN_PATH: &str = "/usr/bin/iw";
pub(crate) const WIFI_AP_IP_CIDR: &str = "192.168.100.1/24";
pub(crate) const WLAN0_DISABLE_IPV6_PATH: &str = "/proc/sys/net/ipv6/conf/wlan0/disable_ipv6";
pub(crate) const WIFI_AP_STA_PAUSED_PATH: &str = "/run/mzd-init/wifi-ap-sta-paused";

/// Returns `true` when `/usr/sbin/mzd-wifi-ap pause` has stamped its regular non-symlink pause
/// marker, signaling that post-drive STA owns `wlan0` and `mzdd` must not relaunch `hostapd`.
pub(crate) fn is_wifi_ap_sta_paused_at(path: &Path) -> bool {
    is_regular_non_symlink_file(path)
}

/// Enforce IPv4-only mode strictly on `wlan0` by writing `1` to `disable_ipv6` (symlink-safe).
/// Keeping the isolated CarPlay SoftAP IPv4-only guarantees iOS preserves WMM AC_VO (`0xC0`)
/// tagging on UDP TimeSync replies while leaving `eth0`, loopback, and system IPv6 untouched.
pub(crate) fn enforce_wlan0_ipv4_only_at(path: &Path) -> bool {
    if is_regular_non_symlink_file(path) {
        std::fs::write(path, b"1\n").is_ok()
    } else {
        false
    }
}

/// Immediately signal `hostapd` (`SIGTERM` -> 802.11 Deauth to connected phones) on ACC-OFF.
pub(crate) fn stop_hostapd_for_acc_off() -> Option<libc::pid_t> {
    stop_process_from_pidfile(Path::new(HOSTAPD_PID_PATH))
}

/// Bring `wlan0` down directly via `SIOCSIFFLAGS` clearing `IFF_UP` (zero shell fork!).
/// Returns `Ok(true)` if `IFF_UP` was cleared, `Ok(false)` if already down or interface absent.
pub(crate) fn bring_wlan0_down_ioctl() -> Result<bool, String> {
    set_iface_up_ioctl("wlan0", false)
}

/// Bring `wlan0` up directly via `SIOCSIFFLAGS` setting `IFF_UP` (zero shell fork!).
/// Returns `Ok(true)` if `IFF_UP` was set, `Ok(false)` if already up or interface absent.
pub(crate) fn bring_wlan0_up_ioctl() -> Result<bool, String> {
    set_iface_up_ioctl("wlan0", true)
}

#[cfg(target_os = "linux")]
fn set_iface_up_ioctl(ifname: &str, up: bool) -> Result<bool, String> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ || ifname.contains('\0') {
        return Err(format!("invalid interface name: {ifname:?}"));
    }
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET, SOCK_DGRAM): {}",
            std::io::Error::last_os_error()
        ));
    }
    let guard = FdGuard(fd);
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(ifname.as_bytes().iter()) {
        *dst = src as libc::c_char;
    }
    let grc = unsafe { libc::ioctl(guard.0, libc::SIOCGIFFLAGS as _, &mut ifr) };
    if grc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENODEV) {
            return Ok(false);
        }
        return Err(format!("SIOCGIFFLAGS({ifname}): {err}"));
    }
    let cur_flags = unsafe { ifr.ifr_ifru.ifru_flags };
    let is_up = (cur_flags & (libc::IFF_UP as libc::c_short)) != 0;
    if is_up == up {
        return Ok(false);
    }
    ifr.ifr_ifru.ifru_flags = if up {
        cur_flags | (libc::IFF_UP as libc::c_short)
    } else {
        cur_flags & !(libc::IFF_UP as libc::c_short)
    };
    let src = unsafe { libc::ioctl(guard.0, libc::SIOCSIFFLAGS as _, &mut ifr) };
    if src != 0 {
        let label = if up { "IFF_UP" } else { "~IFF_UP" };
        return Err(format!(
            "SIOCSIFFLAGS({ifname}, {label}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn set_iface_up_ioctl(_ifname: &str, _up: bool) -> Result<bool, String> {
    Ok(false)
}

/// Symmetrical Wi-Fi AP recovery after a cancelled ACC-OFF (e.g. Mazda starter crank-sag > 3 s,
/// ignition OFF->ON within VIP hold window, or late ACC-ON after Stealth Pre-Wake).
///
/// Runs on a short-lived background thread (`mzd-ap-recover`) so `mzdd`'s main reactor loop never
/// stalls on `hostapd` firmware bring-up (~750 ms). Guards against double-bounce OFF->ON->OFF races
/// via `recover_gen`: if a newer ACC-OFF incremented `recover_gen` while `hostapd` was starting,
/// tears the AP back down immediately!
pub(crate) fn spawn_wifi_ap_recovery_after_cancelled_acc_off(
    prev_hostapd_pid: Option<libc::pid_t>,
    recover_gen: Arc<AtomicU64>,
    expected_gen: u64,
) -> bool {
    if is_wifi_ap_sta_paused_at(Path::new(WIFI_AP_STA_PAUSED_PATH)) {
        return false;
    }
    if !is_regular_non_symlink_file(Path::new(HOSTAPD_BIN_PATH))
        || !is_regular_non_symlink_file(Path::new(HOSTAPD_CONF_PATH))
    {
        return false;
    }
    match std::thread::Builder::new()
        .name("mzd-ap-recover".to_owned())
        .spawn(move || {
            recover_wifi_ap_blocking(prev_hostapd_pid, &recover_gen, expected_gen);
        }) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("mzdd: WARNING: failed to spawn mzd-ap-recover thread: {e}");
            false
        }
    }
}

fn recover_wifi_ap_blocking(
    prev_hostapd_pid: Option<libc::pid_t>,
    recover_gen: &AtomicU64,
    expected_gen: u64,
) {
    // 1. Wait briefly for prior `hostapd` SIGTERM exit so nl80211 AP interface & control socket
    //    are completely released before relaunching (bounded 500 ms + SIGKILL fallback).
    if let Some(pid) = prev_hostapd_pid {
        let deadline = Instant::now() + Duration::from_millis(500);
        while !is_pid_gone_or_zombie(pid) && Instant::now() < deadline {
            if recover_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if !is_pid_gone_or_zombie(pid) {
            let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
            let kill_deadline = Instant::now() + Duration::from_millis(100);
            while !is_pid_gone_or_zombie(pid) && Instant::now() < kill_deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    if recover_gen.load(Ordering::Acquire) != expected_gen
        || is_wifi_ap_sta_paused_at(Path::new(WIFI_AP_STA_PAUSED_PATH))
    {
        return;
    }
    if !is_regular_non_symlink_file(Path::new(HOSTAPD_BIN_PATH))
        || !is_regular_non_symlink_file(Path::new(HOSTAPD_CONF_PATH))
    {
        return;
    }

    // 2. Clean stale PID/control socket files (non-symlink only), restore `__ap` mode while
    //    down (in case STA exited abruptly), and re-assert IPv4-only wlan0 + IFF_UP.
    remove_non_symlink_if_exists(Path::new(HOSTAPD_PID_PATH));
    remove_non_symlink_if_exists(Path::new(HOSTAPD_CTRL_SOCK_PATH));
    let _ = bring_wlan0_down_ioctl();
    if is_regular_non_symlink_file(Path::new(IW_BIN_PATH)) {
        let ap_mode_args = [
            "dev".to_owned(),
            "wlan0".to_owned(),
            "set".to_owned(),
            "type".to_owned(),
            "__ap".to_owned(),
        ];
        let _ = spawn_and_wait_logged(IW_BIN_PATH, &ap_mode_args);
    }
    let _ = enforce_wlan0_ipv4_only_at(Path::new(WLAN0_DISABLE_IPV6_PATH));
    if let Err(e) = bring_wlan0_up_ioctl() {
        eprintln!("mzdd: WARNING: AP recovery failed to raise wlan0 IFF_UP: {e}");
    }

    // 3. Relaunch `hostapd -B` cleanly (reaped via `.status()`, stdout/stderr appended to
    //    non-symlink `/tmp/hostapd.log` or `/dev/null` so background daemon never holds a pipe).
    let open_log = || -> Stdio {
        let log_path = Path::new(HOSTAPD_LOG_PATH);
        let symlink_safe = std::fs::symlink_metadata(log_path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .unwrap_or(true);
        if symlink_safe {
            if let Ok(f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_path)
            {
                return Stdio::from(f);
            }
        }
        Stdio::null()
    };
    match Command::new(HOSTAPD_BIN_PATH)
        .args(["-B", "-P", HOSTAPD_PID_PATH, HOSTAPD_CONF_PATH])
        .stdin(Stdio::null())
        .stdout(open_log())
        .stderr(open_log())
        .status()
    {
        Ok(st) if st.success() => {
            // 4. Re-assert static AP IPv4 (`192.168.100.1/24`) & disable power_save on `wlan0`.
            if is_regular_non_symlink_file(Path::new(BUSYBOX_BIN_PATH)) {
                let ip_args = [
                    "ip".to_owned(),
                    "addr".to_owned(),
                    "replace".to_owned(),
                    WIFI_AP_IP_CIDR.to_owned(),
                    "dev".to_owned(),
                    "wlan0".to_owned(),
                ];
                if let Err(e) = spawn_and_wait_logged(BUSYBOX_BIN_PATH, &ip_args) {
                    eprintln!("mzdd: WARNING: AP recovery ip addr replace failed: {e}");
                }
            }
            if is_regular_non_symlink_file(Path::new(IW_BIN_PATH)) {
                let iw_args = [
                    "dev".to_owned(),
                    "wlan0".to_owned(),
                    "set".to_owned(),
                    "power_save".to_owned(),
                    "off".to_owned(),
                ];
                if let Err(e) = spawn_and_wait_logged(IW_BIN_PATH, &iw_args) {
                    eprintln!("mzdd: WARNING: AP recovery wlan0 power_save off failed: {e}");
                }
            }
            eprintln!("mzdd: Wi-Fi AP recovered after cancelled ACC-OFF");
        }
        Ok(st) => {
            eprintln!("mzdd: WARNING: AP recovery hostapd exited non-zero: {st}");
        }
        Err(e) => {
            eprintln!("mzdd: WARNING: AP recovery failed to launch hostapd: {e}");
        }
    }

    // 5. Double-bounce / STA-pause race guard: if ACC dropped OFF again or `mzd-wifi-ap pause`
    //    claimed `wlan0` while `hostapd -B` was starting, immediately tear the AP back down.
    if recover_gen.load(Ordering::Acquire) != expected_gen
        || is_wifi_ap_sta_paused_at(Path::new(WIFI_AP_STA_PAUSED_PATH))
    {
        let _ = stop_hostapd_for_acc_off();
        if let Err(e) = bring_wlan0_down_ioctl() {
            eprintln!("mzdd: WARNING: AP double-bounce teardown wlan0 down failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("mzd-wifi-ap-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn enforce_wlan0_ipv4_only_writes_one_and_rejects_symlinks() {
        assert_eq!(
            WLAN0_DISABLE_IPV6_PATH,
            "/proc/sys/net/ipv6/conf/wlan0/disable_ipv6"
        );
        let dir = unique_tmp_dir("ipv4-only");
        let regular = dir.join("disable_ipv6");
        std::fs::write(&regular, b"0\n").expect("seed disable_ipv6");
        assert!(enforce_wlan0_ipv4_only_at(&regular));
        assert_eq!(
            std::fs::read_to_string(&regular).expect("read disable_ipv6"),
            "1\n"
        );

        let target = dir.join("eth0_disable_ipv6");
        std::fs::write(&target, b"0\n").expect("seed symlink target");
        let link = dir.join("disable_ipv6_link");
        symlink(&target, &link).expect("create symlink");
        assert!(!enforce_wlan0_ipv4_only_at(&link));
        assert_eq!(
            std::fs::read_to_string(&target).expect("read target"),
            "0\n"
        );

        assert!(!enforce_wlan0_ipv4_only_at(&dir.join("missing")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wifi_ap_sta_paused_marker_requires_regular_non_symlink_file() {
        assert_eq!(WIFI_AP_STA_PAUSED_PATH, "/run/mzd-init/wifi-ap-sta-paused");
        let dir = unique_tmp_dir("sta-paused");
        let marker = dir.join("wifi-ap-sta-paused");
        assert!(!is_wifi_ap_sta_paused_at(&marker));

        std::fs::write(&marker, b"iface=wlan0\n").expect("write marker");
        assert!(is_wifi_ap_sta_paused_at(&marker));

        let sym = dir.join("wifi-ap-sta-paused-link");
        symlink(&marker, &sym).expect("symlink marker");
        assert!(!is_wifi_ap_sta_paused_at(&sym));

        let sub = dir.join("dir-marker");
        std::fs::create_dir(&sub).expect("create dir");
        assert!(!is_wifi_ap_sta_paused_at(&sub));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

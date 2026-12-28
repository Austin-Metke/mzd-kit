// SPDX-License-Identifier: GPL-3.0-or-later
//! Symmetrical ACC-OFF teardown & recovery controller for `hostapd`/`wlan0`,
//! non-exiting `drive-diag.sh` `SIGUSR1` fast USB flush, and `p3` ext4 RO quiesce.

use crate::path_a::{
    bring_wlan0_down_ioctl, dump_flight_recorder_to_tmp, quiesce_p3_persist_ro_for_powerdown,
    read_pid_file_safe, resume_p3_persist_rw_after_cancelled_powerdown,
    signal_drive_diag_for_quiesce, spawn_wifi_ap_recovery_after_cancelled_acc_off,
    stage_p4_shutdown_tail, stop_hostapd_for_acc_off, wait_drive_diag_flushed,
    DRIVE_DIAG_FLUSHED_PATH, DRIVE_DIAG_PID_PATH, FLIGHT_RECORDER_TMP_PATH,
};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// System side-effect seam for [`PowerTeardownController`] so ACC-OFF teardown, final powerdown,
/// and cancelled-ACC-OFF / starter-crank-sag recovery symmetry are exhaustively unit-tested.
pub(crate) trait PowerTeardownOps {
    fn stop_hostapd(&mut self) -> Option<libc::pid_t>;
    fn bring_wlan0_down(&mut self) -> Result<bool, String>;
    fn recover_wifi_ap_async(
        &mut self,
        prev_hostapd_pid: Option<libc::pid_t>,
        recover_gen: Arc<AtomicU64>,
        expected_gen: u64,
    ) -> bool;
    fn has_drive_diag_pid(&mut self) -> bool;
    fn dump_flight_recorder(&mut self, flight: &mzdd_core::flight::FlightRecorder) -> bool;
    fn signal_drive_diag_quiesce(&mut self) -> Option<libc::pid_t>;
    fn drive_diag_flushed(&mut self, pid: libc::pid_t) -> bool;
    fn stage_p4_shutdown_tail(
        &mut self,
        _flight: &mzdd_core::flight::FlightRecorder,
        _now_ms: u64,
    ) -> bool {
        false
    }
    fn quiesce_p3_persist_ro(&mut self) -> bool;
    fn resume_p3_persist_rw(&mut self) -> bool;
}

pub(crate) struct RealPowerTeardownOps;

impl PowerTeardownOps for RealPowerTeardownOps {
    fn stop_hostapd(&mut self) -> Option<libc::pid_t> {
        stop_hostapd_for_acc_off()
    }

    fn bring_wlan0_down(&mut self) -> Result<bool, String> {
        bring_wlan0_down_ioctl()
    }

    fn recover_wifi_ap_async(
        &mut self,
        prev_hostapd_pid: Option<libc::pid_t>,
        recover_gen: Arc<AtomicU64>,
        expected_gen: u64,
    ) -> bool {
        spawn_wifi_ap_recovery_after_cancelled_acc_off(prev_hostapd_pid, recover_gen, expected_gen)
    }

    fn has_drive_diag_pid(&mut self) -> bool {
        read_pid_file_safe(Path::new(DRIVE_DIAG_PID_PATH)).is_some()
    }

    fn dump_flight_recorder(&mut self, flight: &mzdd_core::flight::FlightRecorder) -> bool {
        dump_flight_recorder_to_tmp(flight, Path::new(FLIGHT_RECORDER_TMP_PATH))
    }

    fn signal_drive_diag_quiesce(&mut self) -> Option<libc::pid_t> {
        signal_drive_diag_for_quiesce(
            Path::new(DRIVE_DIAG_PID_PATH),
            Path::new(DRIVE_DIAG_FLUSHED_PATH),
        )
    }

    fn drive_diag_flushed(&mut self, pid: libc::pid_t) -> bool {
        // Strictly non-blocking check inside the reactor shutdown path; only explicit reboot
        // handoffs (`path_a/reboot.rs`) wait synchronously up to `DRIVE_DIAG_FLUSH_WAIT_MS`.
        wait_drive_diag_flushed(Some(pid), Path::new(DRIVE_DIAG_FLUSHED_PATH), 0)
    }

    fn stage_p4_shutdown_tail(
        &mut self,
        flight: &mzdd_core::flight::FlightRecorder,
        now_ms: u64,
    ) -> bool {
        stage_p4_shutdown_tail(flight, now_ms)
    }

    fn quiesce_p3_persist_ro(&mut self) -> bool {
        quiesce_p3_persist_ro_for_powerdown()
    }

    fn resume_p3_persist_rw(&mut self) -> bool {
        resume_p3_persist_rw_after_cancelled_powerdown()
    }
}

/// Coordinates all stateful ACC-OFF teardown & recovery resources (`hostapd`/`wlan0`, `drive-diag.sh`
/// non-exiting `SIGUSR1` fast USB flush, and `p3` ext4 RO quiesce) through explicit, symmetrical
/// transitions so cancelled ACC-OFF / starter crank-sag (> 3 s) can NEVER leave Wi-Fi AP,
/// road-trip USB logging, or `p3` persistence stranded!
pub(crate) struct PowerTeardownController<O: PowerTeardownOps = RealPowerTeardownOps> {
    pub(crate) ops: O,
    quiesced: bool,
    ap_torn_down: bool,
    stopped_hostapd_pid: Option<libc::pid_t>,
    pending_diag_pid: Option<libc::pid_t>,
    next_diag_probe_ms: Option<u64>,
    shutdown_tail_staged: bool,
    p3_quiesced_ro: bool,
    ap_recover_gen: Arc<AtomicU64>,
}

impl PowerTeardownController<RealPowerTeardownOps> {
    pub(crate) fn new() -> Self {
        Self::with_ops(RealPowerTeardownOps)
    }
}

impl<O: PowerTeardownOps> PowerTeardownController<O> {
    pub(crate) fn with_ops(ops: O) -> Self {
        Self {
            ops,
            quiesced: false,
            ap_torn_down: false,
            stopped_hostapd_pid: None,
            pending_diag_pid: None,
            next_diag_probe_ms: None,
            shutdown_tail_staged: false,
            p3_quiesced_ro: false,
            ap_recover_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Trigger immediate ACC-OFF AP teardown (`hostapd` SIGTERM + `wlan0` down) and non-exiting
    /// `drive-diag.sh` `SIGUSR1` fast flush (keeping `drive-diag.sh` alive for crank-sag recovery!).
    /// Returns `true` if quiesce freshly ran on this call (idempotent if already quiesced).
    pub(crate) fn enter_quiesce(
        &mut self,
        flight: &mut mzdd_core::flight::FlightRecorder,
        now_ms: u64,
    ) -> bool {
        if self.quiesced {
            return false;
        }
        self.quiesced = true;
        self.next_diag_probe_ms = None;
        // Invalidate any in-flight `mzd-ap-recover` thread from a prior OFF->ON bounce!
        self.ap_recover_gen.fetch_add(1, Ordering::AcqRel);

        let hostapd_pid = self.ops.stop_hostapd();
        flight.record(
            now_ms,
            "power",
            &format!("acc_off_hostapd_stop pid={hostapd_pid:?}"),
        );
        let wlan_res = self.ops.bring_wlan0_down();
        flight.record(
            now_ms,
            "power",
            &format!("acc_off_wlan0_down res={wlan_res:?}"),
        );
        self.stopped_hostapd_pid = hostapd_pid;
        self.ap_torn_down = hostapd_pid.is_some() || matches!(wlan_res, Ok(true));

        let has_diag_pid = self.ops.has_drive_diag_pid();
        flight.record(
            now_ms,
            "power",
            &format!("acc_off_diag_flush sigusr1 has_pid={has_diag_pid}"),
        );
        if has_diag_pid && !self.ops.dump_flight_recorder(flight) {
            eprintln!(
                "mzdd: WARNING: failed to dump flight recorder to {FLIGHT_RECORDER_TMP_PATH} on ACC-OFF quiesce"
            );
        }
        self.pending_diag_pid = if has_diag_pid {
            self.ops.signal_drive_diag_quiesce()
        } else {
            None
        };
        true
    }

    /// Symmetrically restore Wi-Fi AP (`hostapd` + `wlan0`) and `p3` ext4 RW whenever ACC-OFF
    /// shutdown is cancelled (starter crank-sag > 3 s, ignition OFF->ON, or late ACC-ON after
    /// Stealth Pre-Wake). `drive-diag.sh` received `SIGUSR1` (not `SIGTERM`), so it stays alive!
    pub(crate) fn recover_on_acc_on(
        &mut self,
        acc_active: bool,
        should_resume_p3: bool,
        flight: &mut mzdd_core::flight::FlightRecorder,
        now_ms: u64,
    ) {
        if acc_active && self.quiesced {
            self.quiesced = false;
            self.pending_diag_pid = None;
            self.next_diag_probe_ms = None;
            self.shutdown_tail_staged = false;
            let prev_pid = self.stopped_hostapd_pid.take();
            let need_ap = self.ap_torn_down;
            self.ap_torn_down = false;
            if need_ap {
                let expected_gen = self.ap_recover_gen.fetch_add(1, Ordering::AcqRel) + 1;
                let spawned = self.ops.recover_wifi_ap_async(
                    prev_pid,
                    Arc::clone(&self.ap_recover_gen),
                    expected_gen,
                );
                flight.record(
                    now_ms,
                    "power",
                    &format!("acc_off_ap_recover spawned={spawned} gen={expected_gen}"),
                );
            }
        }
        // Unconditionally resume `p3` RW whenever ACC is active and `p3` was quiesced RO (even
        // after a mid-barrier retraction where `power_hold_resumed` was false).
        if self.p3_quiesced_ro
            && (acc_active || should_resume_p3)
            && self.ops.resume_p3_persist_rw()
        {
            self.p3_quiesced_ro = false;
            flight.record(now_ms, "power", "acc_off_p3_rw_resumed");
        }
    }

    /// Non-blocking guest-acked `ShutdownReason::AccOff` diagnostic flush poller.
    ///
    /// Re-dumps the flight recorder and sends one fresh non-exiting `SIGUSR1` on the first poll
    /// after `CmdPowerdownReady` to capture late guest shutdown logs, then probes the flushed
    /// marker every `5 ms` inside the existing `250 ms` guest budget without ever blocking ACC or
    /// Reverse edges.
    pub(crate) fn poll_powerdown_diag(
        &mut self,
        flight: &mut mzdd_core::flight::FlightRecorder,
        now_ms: u64,
    ) -> bool {
        let just_quiesced = self.enter_quiesce(flight, now_ms);
        if self.next_diag_probe_ms.is_none() && !just_quiesced && self.ops.has_drive_diag_pid() {
            // Re-dump flight recorder & send fresh SIGUSR1 to capture final Guest/cprxd shutdown
            // logs emitted between quiesce start and `CmdPowerdownReady`.
            if !self.ops.dump_flight_recorder(flight) {
                eprintln!(
                    "mzdd: WARNING: failed to dump flight recorder to {FLIGHT_RECORDER_TMP_PATH} before powerdown"
                );
            }
            self.pending_diag_pid = self.ops.signal_drive_diag_quiesce();
        }
        let Some(pid) = self.pending_diag_pid else {
            return true;
        };
        if self.next_diag_probe_ms.is_some_and(|due| now_ms < due) {
            return false;
        }
        self.next_diag_probe_ms = Some(now_ms.saturating_add(5));
        if !self.ops.drive_diag_flushed(pid) {
            return false;
        }
        self.pending_diag_pid = None;
        true
    }

    /// Final pre-powerdown storage-barrier diagnostic flush check (strictly non-blocking).
    ///
    /// Ensures `enter_quiesce()` has run, NEVER sends a fresh unawaited `SIGUSR1` right before
    /// VIP 12 V / USB 5 V power cut (preventing mid-FAT32-write corruption on `!guest_acked`
    /// timeouts or `LowVoltage`), and bypasses the `5 ms` poll throttle so a flush completing
    /// right before the deadline is accurately observed.
    pub(crate) fn finish_powerdown_diag(
        &mut self,
        flight: &mut mzdd_core::flight::FlightRecorder,
        now_ms: u64,
    ) -> bool {
        let _ = self.enter_quiesce(flight, now_ms);
        let flushed = match self.pending_diag_pid {
            None => true,
            Some(pid) => {
                if self.ops.drive_diag_flushed(pid) {
                    self.pending_diag_pid = None;
                    true
                } else {
                    false
                }
            }
        };
        // Stage bounded (<= 256 KiB) post-ACC-OFF diagnostic tail onto internal `mmcblk0p4`
        // strictly BEFORE `quiesce_p3_for_powerdown()` remounts `/mnt/p3-persist` RO (because
        // the center-console USB hub cuts 5 V within ~0.2-0.4 s of ACC-OFF).
        if !self.shutdown_tail_staged {
            self.shutdown_tail_staged = true;
            let staged = self.ops.stage_p4_shutdown_tail(flight, now_ms);
            flight.record(
                now_ms,
                "power",
                &format!("acc_off_p4_diag_tail staged={staged}"),
            );
        }
        flushed
    }

    /// Step 2 of final pre-powerdown durability barrier (strictly after `flush_persistence()` and
    /// strictly before VIP `PowerdownReady` / `PowerHold(false)`): remounts `p3` ext4 RO.
    pub(crate) fn quiesce_p3_for_powerdown(&mut self, live_usb: bool) {
        if !live_usb && !self.p3_quiesced_ro && self.ops.quiesce_p3_persist_ro() {
            self.p3_quiesced_ro = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TailOrderMockOps {
        events: Vec<&'static str>,
    }

    impl PowerTeardownOps for TailOrderMockOps {
        fn stop_hostapd(&mut self) -> Option<libc::pid_t> {
            None
        }
        fn bring_wlan0_down(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn recover_wifi_ap_async(
            &mut self,
            _: Option<libc::pid_t>,
            _: Arc<AtomicU64>,
            _: u64,
        ) -> bool {
            false
        }
        fn has_drive_diag_pid(&mut self) -> bool {
            false
        }
        fn dump_flight_recorder(&mut self, _: &mzdd_core::flight::FlightRecorder) -> bool {
            true
        }
        fn signal_drive_diag_quiesce(&mut self) -> Option<libc::pid_t> {
            None
        }
        fn drive_diag_flushed(&mut self, _: libc::pid_t) -> bool {
            true
        }
        fn stage_p4_shutdown_tail(
            &mut self,
            _: &mzdd_core::flight::FlightRecorder,
            _: u64,
        ) -> bool {
            self.events.push("stage_p4_tail");
            true
        }
        fn quiesce_p3_persist_ro(&mut self) -> bool {
            self.events.push("p3_ro");
            true
        }
        fn resume_p3_persist_rw(&mut self) -> bool {
            self.events.push("p3_rw");
            true
        }
    }

    #[test]
    fn shutdown_tail_stages_strictly_before_p3_ro_and_resets_on_acc_recovery() {
        let mut ctrl = PowerTeardownController::with_ops(TailOrderMockOps::default());
        let mut flight = mzdd_core::flight::FlightRecorder::default();

        // Cancelled crank-sag (`enter_quiesce` only) must NOT write to p4.
        assert!(ctrl.enter_quiesce(&mut flight, 100));
        assert!(ctrl.ops.events.is_empty());

        // Real powerdown stages p4 shutdown tail strictly BEFORE `p3_ro`, and is idempotent.
        assert!(ctrl.finish_powerdown_diag(&mut flight, 300));
        assert!(ctrl.finish_powerdown_diag(&mut flight, 310));
        ctrl.quiesce_p3_for_powerdown(false);
        assert_eq!(ctrl.ops.events, vec!["stage_p4_tail", "p3_ro"]);

        // Cancelled powerdown -> ACC-ON recovery re-arms staging for the next real shutdown.
        ctrl.ops.events.clear();
        ctrl.recover_on_acc_on(true, true, &mut flight, 500);
        assert!(ctrl.finish_powerdown_diag(&mut flight, 900));
        ctrl.quiesce_p3_for_powerdown(false);
        assert_eq!(ctrl.ops.events, vec!["p3_rw", "stage_p4_tail", "p3_ro"]);
    }
}

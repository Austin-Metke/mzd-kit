// SPDX-License-Identifier: GPL-3.0-or-later
//! DRM-master failover policy and Guest connect/disconnect/eviction tracking.

use super::state::MzdCoreEngine;
use super::types::{DrmFailoverMode, EngineStepOutput};
use super::{BOOT_PROMPT_YIELD_TIMEOUT_MS, CRASH_LOOP_BANNER_THRESHOLD, DRM_YIELD_TIMEOUT_MS};
use mzd_protocol::{DrmYieldReason, HalEvent};

impl MzdCoreEngine {
    pub(super) fn is_authorized_primary_guest(
        &self,
        client_id: u64,
        peer_pid: Option<libc::pid_t>,
    ) -> bool {
        if let Some(primary_id) = self.guest.primary_guest_id {
            if client_id != primary_id {
                return false;
            }
        }
        if let (Some(primary_pid), Some(caller_pid)) = (self.guest.primary_guest_pid, peer_pid) {
            if caller_pid != primary_pid {
                return false;
            }
        }
        true
    }

    pub fn on_guest_count_changed(&mut self, count: usize, now_ms: u64) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.guest.connected_count = count;
        if count == 0 {
            if self.guest.guest_ready {
                self.guest.guest_ready = false;
                out.healthy_file_state = Some(false);
            }
            self.guest.primary_guest_id = None;
            self.guest.primary_guest_pid = None;
            self.guest.backlight_scale_owner_id = None;
            self.drm.guest_drm_yielded = false;
            self.drm.yield_deadline_ms = None;
            self.drm.boot_prompt_yield_deadline_ms = None;
            self.guest.last_heartbeat_ms = None;
            if self.backlight.reset_transient_scale() {
                let eff_pwm = self.effective_lvds_pwm();
                out.desired_pwm = Some(eff_pwm);
                self.flight.record(
                    now_ms,
                    "display",
                    &format!("scale=100% ramp=0ms pwm={eff_pwm} (guest disconnect)"),
                );
            }
            self.clear_hud_for_safety("guest_disconnect", now_ms, &mut out);
            if self.drm.boot_menu_yield_deadline_ms.take().is_some()
                && !self.dual_rev.is_effective_reverse()
            {
                self.activate_boot_menu_handover(now_ms, &mut out);
            }
        }
        let eco_step = self.eco.tick(now_ms);
        self.apply_eco_step(eco_step, now_ms, &mut out);

        self.evaluate_drm_failover(now_ms, &mut out);
        out
    }

    /// Track peer disconnect with crash-loop classification and Fork A `/run/mzd/healthy` cleanup.
    pub fn on_peer_disconnected(
        &mut self,
        client_id: u64,
        sent_guest_lifecycle: bool,
        sent_utility_cmd: bool,
        remaining_clients: usize,
        now_ms: u64,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.guest.connected_count = remaining_clients;

        let is_primary = self.guest.primary_guest_id == Some(client_id);
        let crashed_unready_guest = if is_primary {
            let was_ready = self.guest.guest_ready;
            self.guest.primary_guest_id = None;
            self.guest.primary_guest_pid = None;
            self.guest.guest_ready = false;
            self.drm.guest_drm_yielded = false;
            self.drm.yield_deadline_ms = None;
            self.drm.boot_prompt_yield_deadline_ms = None;
            self.guest.last_heartbeat_ms = None;
            if was_ready {
                out.healthy_file_state = Some(false);
                self.flight.record(
                    now_ms,
                    "guest",
                    "primary guest disconnected (cleared healthy)",
                );
                false
            } else {
                true
            }
        } else if self.guest.primary_guest_id.is_none()
            && remaining_clients == 0
            && (sent_guest_lifecycle || !sent_utility_cmd)
        {
            self.guest.last_heartbeat_ms = None;
            true
        } else {
            false
        };

        if crashed_unready_guest {
            self.drm.consec_crashes_without_ready =
                self.drm.consec_crashes_without_ready.saturating_add(1);
            self.flight.record(
                now_ms,
                "fault",
                &format!(
                    "guest exited before CmdGuestReady (consecutive={})",
                    self.drm.consec_crashes_without_ready
                ),
            );
        }

        if is_primary
            || remaining_clients == 0
            || self.guest.backlight_scale_owner_id == Some(client_id)
        {
            self.guest.backlight_scale_owner_id = None;
            if self.backlight.reset_transient_scale() {
                let eff_pwm = self.effective_lvds_pwm();
                out.desired_pwm = Some(eff_pwm);
                self.flight.record(
                    now_ms,
                    "display",
                    &format!("scale=100% ramp=0ms pwm={eff_pwm} (guest disconnect)"),
                );
            }
        }
        if is_primary || remaining_clients == 0 || self.hud.nav_owner_client_id == Some(client_id) {
            self.clear_hud_for_safety("guest_disconnect", now_ms, &mut out);
        }

        if self.drm.boot_menu_yield_deadline_ms.is_some()
            && self.guest.primary_guest_id.is_none()
            && remaining_clients == 0
            && !self.dual_rev.is_effective_reverse()
        {
            self.drm.boot_menu_yield_deadline_ms = None;
            self.activate_boot_menu_handover(now_ms, &mut out);
        }

        let eco_step = self.eco.tick(now_ms);
        self.apply_eco_step(eco_step, now_ms, &mut out);

        self.evaluate_drm_failover(now_ms, &mut out);
        out
    }

    pub(super) fn set_failover_mode(
        &mut self,
        mode: DrmFailoverMode,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if self.drm.mode == mode {
            return;
        }
        let was_active = self.is_drm_failover_active();
        self.drm.mode = mode;
        let now_active = self.is_drm_failover_active();
        if was_active != now_active {
            out.drm_failover_changed = Some(now_active);
        }
        if now_active {
            self.guest.backlight_scale_owner_id = None;
            let _ = self.backlight.reset_transient_scale();
        }
        out.drm_failover_mode = Some(mode);
        out.desired_pwm = Some(self.effective_lvds_pwm());
        out.hal_events.push(self.backlight.to_hal_event(now_active));
        self.flight.record(
            now_ms,
            "drm",
            &format!("failover_mode={mode:?} active={now_active}"),
        );
    }

    pub(super) fn evict_primary_guest(
        &mut self,
        reason: &str,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let own_pid = unsafe { libc::getpid() };
        if let Some(pid) = self.guest.primary_guest_pid {
            if pid > 1 && pid != own_pid {
                out.evict_guest_pid = Some(pid);
                self.flight.record(
                    now_ms,
                    "watchdog",
                    &format!("evicting guest pid={pid} reason={reason}"),
                );
            } else {
                self.flight.record(
                    now_ms,
                    "watchdog",
                    &format!("skip unsafe kill pid={pid} reason={reason}"),
                );
            }
        } else {
            self.flight.record(
                now_ms,
                "watchdog",
                &format!("evicting guest (no SO_PEERCRED pid) reason={reason}"),
            );
        }
        if self.guest.guest_ready {
            self.guest.guest_ready = false;
            out.healthy_file_state = Some(false);
        }
        self.guest.primary_guest_id = None;
        self.guest.primary_guest_pid = None;
        self.drm.guest_drm_yielded = false;
        self.drm.yield_deadline_ms = None;
        self.drm.boot_prompt_yield_deadline_ms = None;
    }

    fn evaluate_drm_non_reverse(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        self.drm.yield_deadline_ms = None;
        if self.drm.mode == DrmFailoverMode::ReverseCamera {
            self.drm.guest_drm_yielded = false;
            self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
        }
        if self.drm.boot_menu_drm_active || self.drm.boot_menu_yield_deadline_ms.is_some() {
            self.drm.boot_prompt_yield_deadline_ms = None;
            return;
        }
        if self.drm.consec_crashes_without_ready >= CRASH_LOOP_BANNER_THRESHOLD
            && self.guest.connected_count == 0
            && !self.guest.guest_ready
        {
            self.drm.boot_prompt_yield_deadline_ms = None;
            self.set_failover_mode(
                DrmFailoverMode::CrashLoopBanner {
                    crashes: self.drm.consec_crashes_without_ready,
                },
                now_ms,
                out,
            );
            return;
        }

        if !self.is_boot_prompt_eligible() {
            let was_prompting = self.drm.mode == DrmFailoverMode::BootPrompt
                || self.drm.boot_prompt_yield_deadline_ms.is_some();
            self.drm.boot_prompt_yield_deadline_ms = None;
            if was_prompting && self.guest.usb_bundle.is_some() && !self.guest.opt_out.boot_ui {
                // Preempted by motion or ACC-OFF: dismiss for this insertion so stopping at
                // a red light does not re-pop the prompt until re-inserted.
                self.guest.dismissed_bundle_key = self.current_bundle_key();
            }
            if self.drm.mode == DrmFailoverMode::BootPrompt {
                self.drm.guest_drm_yielded = false;
                self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
            }
            return;
        }

        if self.drm.mode == DrmFailoverMode::BootPrompt {
            return;
        }

        // No Guest connected: host `mzd-boot usb-prompt` directly.
        if self.guest.connected_count == 0 {
            self.drm.boot_prompt_yield_deadline_ms = None;
            self.set_failover_mode(DrmFailoverMode::BootPrompt, now_ms, out);
            return;
        }

        // Safe-by-default (`GUEST_CAP_BOOT_UI == 0`) with a ready Guest: request a
        // NON-LETHAL cooperative DRM yield (`500 ms`); NEVER SIGKILL an uncooperative Guest.
        if self.guest.guest_ready {
            if self.drm.guest_drm_yielded {
                self.drm.boot_prompt_yield_deadline_ms = None;
                self.set_failover_mode(DrmFailoverMode::BootPrompt, now_ms, out);
                return;
            }
            match self.drm.boot_prompt_yield_deadline_ms {
                None => {
                    self.drm.boot_prompt_yield_deadline_ms =
                        Some(now_ms.saturating_add(BOOT_PROMPT_YIELD_TIMEOUT_MS));
                    out.hal_events.push(HalEvent::YieldDrmMaster {
                        reason: DrmYieldReason::BootPrompt,
                        deadline_ms: BOOT_PROMPT_YIELD_TIMEOUT_MS as u16,
                    });
                    self.flight.record(
                        now_ms,
                        "drm",
                        "emitted EvtYieldDrmMaster(BootPrompt, 500ms, non-lethal)",
                    );
                }
                Some(deadline) if now_ms >= deadline => {
                    self.drm.boot_prompt_yield_deadline_ms = None;
                    self.guest.dismissed_bundle_key = self.current_bundle_key();
                    self.flight.record(
                        now_ms,
                        "drm",
                        "boot_prompt yield timeout (500ms) - non-lethal, keeping guest alive",
                    );
                }
                Some(_) => {}
            }
        }
    }

    fn evaluate_drm_reverse(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        // Reverse has absolute FMVSS 111 priority: preempt any pending/active BootPrompt or
        // pending early-boot menu yield immediately.
        let preempted_boot_prompt = self.drm.mode == DrmFailoverMode::BootPrompt
            || self.drm.boot_prompt_yield_deadline_ms.is_some();
        self.drm.boot_prompt_yield_deadline_ms = None;
        self.drm.boot_menu_yield_deadline_ms = None;
        if preempted_boot_prompt && self.guest.usb_bundle.is_some() {
            self.guest.dismissed_bundle_key = self.current_bundle_key();
        }

        // Explicit opt-out (`CAP_REVERSE_RENDER = 1`): true zero DRM interference even across
        // Guest crash/disconnect or Reverse toggles while disconnected. Only an explicit
        // `CmdGuestReady { caps }` with bit 0 clear re-enables automatic `mzdd` Reverse failover.
        if self.guest.opt_out.reverse_render {
            self.drm.yield_deadline_ms = None;
            if self.drm.mode != DrmFailoverMode::Off {
                self.drm.guest_drm_yielded = false;
                self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
            }
            return;
        }

        // No Guest connected during Reverse: Layer 1 owns DRM Reverse camera immediately.
        if self.guest.connected_count == 0 {
            self.drm.yield_deadline_ms = None;
            self.set_failover_mode(DrmFailoverMode::ReverseCamera, now_ms, out);
            return;
        }

        if self.guest.guest_ready {
            // Safe-by-default (`CAP_REVERSE_RENDER = 0`): request cooperative DRM yield (150 ms)
            // and render `/run/mzd/camera.shm` directly in Layer 1 without killing the Guest.
            if self.drm.mode == DrmFailoverMode::ReverseCamera {
                return;
            }
            // If Guest already yielded DRM master (e.g. for BootPrompt), upgrade immediately!
            if self.drm.mode == DrmFailoverMode::BootPrompt || self.drm.guest_drm_yielded {
                self.drm.yield_deadline_ms = None;
                self.drm.guest_drm_yielded = true;
                self.set_failover_mode(DrmFailoverMode::ReverseCamera, now_ms, out);
                return;
            }
            match self.drm.yield_deadline_ms {
                None => {
                    self.drm.yield_deadline_ms = Some(now_ms.saturating_add(DRM_YIELD_TIMEOUT_MS));
                    out.hal_events.push(HalEvent::YieldDrmMaster {
                        reason: DrmYieldReason::Reverse,
                        deadline_ms: DRM_YIELD_TIMEOUT_MS as u16,
                    });
                    self.flight
                        .record(now_ms, "drm", "emitted EvtYieldDrmMaster(Reverse, 150ms)");
                }
                Some(deadline) if now_ms >= deadline => {
                    self.evict_primary_guest("drm_yield_timeout_150ms", now_ms, out);
                    self.set_failover_mode(DrmFailoverMode::ReverseCamera, now_ms, out);
                }
                Some(_) => {}
            }
            return;
        }

        // Guest is connected but has NOT yet sent `CmdGuestReady`:
        // upgrade CrashLoopBanner / BootPrompt -> ReverseCamera if failover is already active.
        if self.drm.mode != DrmFailoverMode::Off {
            self.set_failover_mode(DrmFailoverMode::ReverseCamera, now_ms, out);
        }
    }

    pub(super) fn evaluate_drm_failover(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        if !self.dual_rev.is_effective_reverse() {
            self.evaluate_drm_non_reverse(now_ms, out);
        } else {
            self.evaluate_drm_reverse(now_ms, out);
        }
    }
}

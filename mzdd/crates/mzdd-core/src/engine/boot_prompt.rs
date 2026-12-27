// SPDX-License-Identifier: GPL-3.0-or-later
//! USB boot-prompt / early-boot menu handover, camera power policy, and reactor poll deadlines.

use super::state::MzdCoreEngine;
use super::types::{
    BootPromptOutcome, DrmFailoverMode, EngineStepOutput, LifecycleRequest, UsbUpdateRequest,
};
use super::DRM_YIELD_TIMEOUT_MS;
use crate::bus::HwBusCommand;
use crate::power::{evaluate_lifecycle_interlock, evaluate_usb_try_interlock};
use mzd_protocol::{
    CameraSignalState, DrmYieldReason, HalEvent, InterlockBlock, UsbBundleInfo, UsbUpdateMode,
};

impl MzdCoreEngine {
    /// Evaluate [`crate::power::CameraPowerPolicy`] with latched `is_camera_detected()` and emit
    /// `HwBusCommand::CameraPower` + a concise flight-recorder line strictly on transitions.
    pub(super) fn sync_camera_power(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let rev = self.dual_rev.is_effective_reverse();
        let detected = self.is_camera_detected();
        let camera_power_sleep = self.power.is_quiescing()
            || (self.power.is_safe_shutdown_seen() && !self.power.is_safe_shutdown_pending())
            || self.power.is_stealth_dark();
        if let Some(en) = self.cam_pwr.evaluate(
            now_ms,
            rev,
            camera_power_sleep,
            detected,
            self.telem.speed_kph_x10,
        ) {
            self.flight.record(
                now_ms,
                "camera",
                &format!(
                    "power_en={en} rev={rev} detected={detected} speed_x10={}",
                    self.telem.speed_kph_x10
                ),
            );
            out.bus_tx.push(HwBusCommand::CameraPower(en));
        }
    }

    /// Ingest live camera lock-state transitions observed from `/run/mzd/camera.shm` (`mzd-cam`).
    /// Latches `camera_ever_detected` (and persists `hw-prefs.cfg` once) on first `Locked` so
    /// `CameraPowerPolicy` keeps 6 V rear camera power warm `< 15 km/h` even after `IDLE_STREAMOFF`
    /// drops instantaneous `cam_signal` back to `Unknown`.
    pub fn on_camera_signal_state(
        &mut self,
        signal: CameraSignalState,
        now_ms: u64,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        let newly_detected = signal == CameraSignalState::Locked && !self.cam.ever_detected;
        if newly_detected {
            self.cam.ever_detected = true;
            out.persistence.hw_prefs = true;
            self.flight.record(
                now_ms,
                "camera",
                "camera_detected latched (persisting hw-prefs)",
            );
        }
        if self.cam.signal != signal {
            self.cam.signal = signal;
            out.hal_events.push(HalEvent::Camera {
                signal,
                standard: self.cam.standard,
                power_good: self.cam.power_good,
            });
        }
        if newly_detected {
            self.sync_camera_power(now_ms, &mut out);
        }
        out
    }

    /// Recommended reactor `epoll`/`poll` sleep timeout (ms): `<= 10 ms` (100 Hz) while ramping,
    /// `<= 20 ms` while a cooperative `EvtYieldDrmMaster` / post-ACC TAU wake / deadline is armed
    /// (clamped to the shorter of ramp cadence and earliest deadline), `100 ms` when idle.
    pub fn next_poll_timeout_ms(&self, now_ms: u64) -> i32 {
        let base: i32 = if self.backlight.has_active_ramp() {
            10
        } else {
            100
        };
        let audio_allowed = self.is_tau_audio_allowed();
        let mut earliest: Option<u64> = None;
        for cand in [
            self.drm.yield_deadline_ms,
            self.drm.boot_prompt_yield_deadline_ms,
            self.drm.boot_menu_yield_deadline_ms,
            self.bt.pairing_pending_deadline_ms,
            self.early_boot_back.hold_deadline_ms(),
            self.audio.tau_gate.next_deadline_ms(audio_allowed),
            self.vehicle_dynamics_flush_deadline_ms(),
        ]
        .into_iter()
        .flatten()
        {
            earliest = Some(earliest.map_or(cand, |cur| cur.min(cand)));
        }
        if let Some(dl) = earliest {
            return (dl.saturating_sub(now_ms).clamp(1, 20) as i32).min(base);
        }
        base
    }

    pub(super) fn activate_boot_menu_handover(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        self.drm.boot_prompt_yield_deadline_ms = None;
        if self.drm.mode != DrmFailoverMode::Off {
            self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
        }
        self.drm.boot_menu_drm_active = true;
        self.guest.backlight_scale_owner_id = None;
        let _ = self.backlight.reset_transient_scale();
        out.drm_failover_changed = Some(true);
        out.desired_pwm = Some(self.effective_lvds_pwm());
        out.hal_events.push(self.backlight.to_hal_event(true));
        LifecycleRequest::merge_into(&mut out.lifecycle_request, Some(LifecycleRequest::BootMenu));
        self.flight
            .record(now_ms, "boot", "drm free -> invoking mzd-boot menu");
    }

    pub(super) fn request_or_arm_boot_menu(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        self.drm.boot_prompt_yield_deadline_ms = None;
        if self.drm.mode == DrmFailoverMode::BootPrompt {
            self.drm.guest_drm_yielded = true;
            self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
        }
        if (self.guest.connected_count == 0 && self.guest.primary_guest_id.is_none())
            || self.drm.guest_drm_yielded
        {
            self.drm.boot_menu_yield_deadline_ms = None;
            self.activate_boot_menu_handover(now_ms, out);
            return;
        }
        self.drm.boot_menu_yield_deadline_ms = Some(now_ms.saturating_add(DRM_YIELD_TIMEOUT_MS));
        out.hal_events.push(HalEvent::YieldDrmMaster {
            reason: DrmYieldReason::Recovery,
            deadline_ms: DRM_YIELD_TIMEOUT_MS as u16,
        });
        self.flight.record(
            now_ms,
            "drm",
            "emitted EvtYieldDrmMaster(Recovery, 150ms) for early-boot menu",
        );
    }

    /// Release Layer-1 DRM handover state after `/bin/mzd-boot menu` exits back to the installed OS.
    pub fn finish_boot_menu_handover(&mut self, now_ms: u64) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.drm.boot_menu_yield_deadline_ms = None;
        if self.drm.boot_menu_drm_active {
            self.drm.boot_menu_drm_active = false;
            self.drm.guest_drm_yielded = false;
            let now_active = self.is_drm_failover_active();
            out.drm_failover_changed = Some(now_active);
            out.desired_pwm = Some(self.effective_lvds_pwm());
            out.hal_events.push(self.backlight.to_hal_event(now_active));
            self.flight.record(
                now_ms,
                "boot",
                "mzd-boot menu exited -> restored drm handover",
            );
        }
        let eco_step = self.eco.tick(now_ms);
        self.apply_eco_step(eco_step, now_ms, &mut out);

        self.evaluate_drm_failover(now_ms, &mut out);
        out
    }

    /// Update the active verified removable USB OS bundle (inserted or unplugged).
    pub fn on_usb_bundle_changed(
        &mut self,
        bundle: Option<UsbBundleInfo>,
        now_ms: u64,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.apply_usb_bundle_changed(bundle, now_ms, &mut out);
        out
    }

    pub(super) fn apply_usb_bundle_changed(
        &mut self,
        bundle: Option<UsbBundleInfo>,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if self.cfg.boot.live_usb {
            // Never emit EvtUsbBundleReady or launch hosted mzd-boot usb-prompt in Live-USB Try
            // mode — the car is already running from the inserted USB OS stick.
            return;
        }
        let next = bundle.filter(|b| b.present);
        if next == self.guest.usb_bundle {
            return;
        }
        self.guest.usb_bundle = next;
        match self.guest.usb_bundle.clone() {
            Some(info) => {
                let fp = Self::bundle_fingerprint(&info);
                if self.guest.dismissed_bundle_key.as_deref() != Some(fp.as_str()) {
                    self.guest.dismissed_bundle_key = None;
                }
                self.flight.record(
                    now_ms,
                    "usb",
                    &format!(
                        "bundle ready name='{}' dir='{}' can_install={}",
                        info.name, info.bundle_dir, info.can_install
                    ),
                );
                out.hal_events.push(HalEvent::UsbBundleReady(info));
            }
            None => {
                self.guest.dismissed_bundle_key = None;
                self.drm.boot_prompt_yield_deadline_ms = None;
                self.flight.record(now_ms, "usb", "bundle removed");
                out.hal_events
                    .push(HalEvent::UsbBundleReady(UsbBundleInfo::absent()));
                if self.drm.mode == DrmFailoverMode::BootPrompt {
                    self.drm.guest_drm_yielded = false;
                    self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
                }
            }
        }
        out.hal_events.push(self.lifecycle_event(now_ms));
        self.evaluate_drm_failover(now_ms, out);
    }

    /// Record completion of the hosted `/bin/mzd-boot usb-prompt` process.
    pub fn on_boot_prompt_finished(
        &mut self,
        outcome: BootPromptOutcome,
        now_ms: u64,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.drm.boot_prompt_yield_deadline_ms = None;
        self.guest.dismissed_bundle_key = self.current_bundle_key();
        self.flight.record(
            now_ms,
            "usb",
            &format!("boot_prompt finished outcome={outcome:?}"),
        );
        if self.drm.mode == DrmFailoverMode::BootPrompt {
            self.drm.guest_drm_yielded = false;
            self.set_failover_mode(DrmFailoverMode::Off, now_ms, &mut out);
        }
        match outcome {
            BootPromptOutcome::TryLive => {
                if let Some(bundle) = self.guest.usb_bundle.clone() {
                    let block = evaluate_usb_try_interlock(self.interlock_inputs(now_ms));
                    if block == InterlockBlock::None {
                        self.flight.record(now_ms, "usb", "boot_prompt -> TryLive");
                        LifecycleRequest::merge_into(
                            &mut out.lifecycle_request,
                            Some(LifecycleRequest::UsbUpdate(UsbUpdateRequest {
                                mode: UsbUpdateMode::Try,
                                bundle,
                            })),
                        );
                    } else {
                        self.flight.record(
                            now_ms,
                            "usb",
                            &format!("boot_prompt TryLive blocked by interlock={block:?}"),
                        );
                    }
                }
            }
            BootPromptOutcome::InstallFastBoot => {
                if let Some(bundle) = self.guest.usb_bundle.clone() {
                    let block = evaluate_lifecycle_interlock(self.interlock_inputs(now_ms), true);
                    if block == InterlockBlock::None {
                        self.flight
                            .record(now_ms, "usb", "boot_prompt -> InstallFastBoot");
                        LifecycleRequest::merge_into(
                            &mut out.lifecycle_request,
                            Some(LifecycleRequest::UsbUpdate(UsbUpdateRequest {
                                mode: UsbUpdateMode::Install,
                                bundle,
                            })),
                        );
                    } else {
                        self.flight.record(
                            now_ms,
                            "usb",
                            &format!("boot_prompt Install blocked by interlock={block:?}"),
                        );
                    }
                }
            }
            BootPromptOutcome::Dismissed
            | BootPromptOutcome::Preempted
            | BootPromptOutcome::Error => {}
        }
        let eco_step = self.eco.tick(now_ms);
        self.apply_eco_step(eco_step, now_ms, &mut out);

        self.evaluate_drm_failover(now_ms, &mut out);
        out
    }
}

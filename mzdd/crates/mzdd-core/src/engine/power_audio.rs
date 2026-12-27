// SPDX-License-Identifier: GPL-3.0-or-later
//! Power actions, ACC/GPIO transitions, Reverse coordination, and TAU/Amp audio routing.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use crate::audio::AmpTrimDecision;
use crate::bus::{AmpStatus1Snapshot, HwBusCommand};
use crate::power::{PowerAction, PowerPhase, ACC_OFF_DEBOUNCE_MS};
use mzd_protocol::HalEvent;

impl MzdCoreEngine {
    pub(super) fn format_bus_tx_suffix(&self, cmd: HwBusCommand) -> String {
        match self.cfg.bus_tx_wire_fmt {
            Some(fmt_fn) => format!(" tx={}", fmt_fn(cmd)),
            None => String::new(),
        }
    }

    pub(super) fn record_tau_stream_tx(&mut self, now_ms: u64, cmds: &[HwBusCommand]) {
        for &cmd in cmds {
            let tx_suffix = self.format_bus_tx_suffix(cmd);
            match cmd {
                HwBusCommand::TauNaviInterrupt(active) => {
                    self.flight.record(
                        now_ms,
                        "audio",
                        &format!("tau_stream nav_int={active}{tx_suffix}"),
                    );
                }
                HwBusCommand::TauSourceSelect { new_src, old_src } => {
                    self.flight.record(
                        now_ms,
                        "audio",
                        &format!("tau_stream src=0x{new_src:02x}<-0x{old_src:02x}{tx_suffix}"),
                    );
                }
                HwBusCommand::TauMute { muted, mute_type } => {
                    self.flight.record(
                        now_ms,
                        "audio",
                        &format!("tau_stream mute={muted} type=0x{mute_type:02x}{tx_suffix}"),
                    );
                }
                _ => {}
            }
        }
    }

    /// Returns `true` when external TAU/Bose audio routing and post-ACC profile expiry timers are
    /// permitted (ACC is ON, display/audio are not in stealth pre-wake, and shutdown quiesce /
    /// powerdown has not started).
    #[inline]
    pub(super) fn is_tau_audio_allowed(&self) -> bool {
        !self.power.is_stealth_dark()
            && self.power.acc_on()
            && !self.power.is_quiescing()
            && self.power.power_phase() != PowerPhase::PoweringDown
    }

    pub(super) fn record_power_diag(
        &mut self,
        now_ms: u64,
        msg: String,
        out: &mut EngineStepOutput,
    ) {
        self.flight.record(now_ms, "power", &msg);
        out.power_logs.push(msg);
    }

    pub(super) fn apply_power_actions(
        &mut self,
        actions: Vec<PowerAction>,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        for a in actions {
            match a {
                PowerAction::SetPowerHold(h) => out.bus_tx.push(HwBusCommand::PowerHold(h)),
                PowerAction::EmitShutdown {
                    reason,
                    deadline_ms,
                } => {
                    out.persistence.guest_storage_sync = true;
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    self.audio.tau_gate.on_acc_off();
                    self.clear_hud_for_safety("shutdown", now_ms, out);
                    self.hud_tx.on_power_sleep();
                    if !self.dual_rev.is_effective_reverse() {
                        self.audio.set_stealth_muted(true);
                        out.audio_hw = Some(self.audio.hw_target());
                        if self.audio.is_bose() {
                            out.bus_tx.push(HwBusCommand::TauMute {
                                muted: true,
                                mute_type: crate::audio::MUTE_TYPE_EVENT,
                            });
                        }
                    }
                    out.hal_events.push(HalEvent::ShutdownRequested {
                        reason,
                        deadline_ms,
                    });
                    self.record_power_diag(
                        now_ms,
                        format!(
                            "shutdown_requested reason={reason:?} deadline_ms={deadline_ms} acc={} batt_mv={:?}",
                            self.power.acc_on(),
                            self.power.battery_mv()
                        ),
                        out,
                    );
                    self.warnings.vwm_allow.on_shutdown_requested();
                    self.recompute_all_warning_gates(now_ms, out);
                }
                PowerAction::SignalPowerdownReady => {
                    out.persistence.guest_storage_sync = true;
                    out.bus_tx.push(HwBusCommand::PowerdownReady);
                    self.record_power_diag(
                        now_ms,
                        format!(
                            "powerdown_ready vip_tx=0x0051:1,0x0043:{} batt_mv={:?}",
                            u8::from(self.power.hw_power_hold()),
                            self.power.battery_mv()
                        ),
                        out,
                    );
                }
                PowerAction::SyncStealth {
                    stealth_dark,
                    stealth_muted,
                } => {
                    self.backlight.set_stealth_dark(stealth_dark);
                    self.audio.set_stealth_muted(stealth_muted);
                    if stealth_dark {
                        self.clear_hud_for_safety("stealth", now_ms, out);
                        self.hud_tx.on_power_sleep();
                    }
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    if !stealth_dark && self.is_display_modeset_ready() {
                        out.lvds_wake_requested = true;
                    }
                    out.audio_hw = Some(self.audio.hw_target());
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                }
            }
        }
    }

    pub(super) fn sync_reverse_change(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let rev_now = self.dual_rev.is_effective_reverse();
        if rev_now != self.guest.last_effective_reverse {
            self.guest.last_effective_reverse = rev_now;
            self.flight.record(
                now_ms,
                "reverse",
                &format!(
                    "engaged={rev_now} source={:?}",
                    self.dual_rev.primary_source()
                ),
            );
            let was_quiescing = self.power.is_quiescing();
            if self.backlight.set_reverse(rev_now, now_ms) {
                out.desired_pwm = Some(self.effective_lvds_pwm());
                if rev_now
                    && (self.power.is_stealth_dark() || was_quiescing)
                    && self.is_display_modeset_ready()
                {
                    out.lvds_wake_requested = true;
                }
                out.hal_events
                    .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
            }
            let p_acts = self.power.on_reverse_changed(rev_now, now_ms);
            if rev_now && was_quiescing {
                out.desired_pwm = Some(self.effective_lvds_pwm());
                if self.is_display_modeset_ready() {
                    out.lvds_wake_requested = true;
                }
            }
            if !p_acts.is_empty() {
                self.apply_power_actions(p_acts, now_ms, out);
                out.hal_events.push(self.power.to_hal_event(now_ms));
            }
            if rev_now {
                self.clear_hud_for_safety("reverse", now_ms, out);
            }
            out.hal_events.push(HalEvent::Reverse {
                engaged: rev_now,
                source: self.dual_rev.primary_source(),
            });
            out.hal_events.push(self.lifecycle_event(now_ms));
            if !rev_now {
                self.drm.guest_drm_yielded = false;
            }
            self.sync_camera_power(now_ms, out);
            self.evaluate_drm_failover(now_ms, out);
        }
    }

    pub(super) fn sync_prompt_volumes_to_bus(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let allowed =
            self.is_tau_audio_allowed() && !self.audio.tau_gate.has_pending_bose_transient();
        if let Some(cmd) = self.audio.take_prompt_volumes_persist_cmd(allowed) {
            if let HwBusCommand::TauSetPromptVolumes {
                bthf_vol,
                ringtone_vol,
                navi_vol,
            } = cmd
            {
                self.flight.record(
                    now_ms,
                    "audio",
                    &format!("vol_mgr_tx bthf={bthf_vol} ring={ringtone_vol} nav={navi_vol}"),
                );
            }
            out.bus_tx.push(cmd);
        }
    }

    fn merge_deferred_amp_status1(deferred: &mut AmpStatus1Snapshot, snap: &AmpStatus1Snapshot) {
        if snap.audiopilot.is_some() {
            deferred.audiopilot = snap.audiopilot;
        }
        if snap.centerpoint.is_some() {
            deferred.centerpoint = snap.centerpoint;
        }
        if snap.bass.is_some() {
            deferred.bass = snap.bass;
        }
        if snap.treble.is_some() {
            deferred.treble = snap.treble;
        }
        if snap.balance.is_some() {
            deferred.balance = snap.balance;
        }
        if snap.fade.is_some() {
            deferred.fade = snap.fade;
        }
        if snap.speed_volume.is_some() {
            deferred.speed_volume = snap.speed_volume;
        }
    }

    pub(super) fn record_amp_eq_rx_log(
        &mut self,
        now_ms: u64,
        bose: bool,
        snap: &AmpStatus1Snapshot,
    ) {
        self.flight.record(
            now_ms,
            "audio",
            &format!(
                "amp_eq_rx bose={bose} bass={:?} treble={:?} bal={:?} fade={:?} alc={:?} cp={:?} ap={:?}",
                snap.bass,
                snap.treble,
                snap.balance,
                snap.fade,
                snap.speed_volume,
                snap.centerpoint,
                snap.audiopilot,
            ),
        );
    }

    pub(super) fn handle_amp_status1(
        &mut self,
        snap: AmpStatus1Snapshot,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let audio_allowed = self.is_tau_audio_allowed();
        let prev_bose = self.audio.is_bose();
        if let Some(bose_amp) = snap.bose_amp {
            match self
                .audio
                .tau_gate
                .on_amp_trim(bose_amp, prev_bose, audio_allowed, now_ms)
            {
                AmpTrimDecision::DeferredPrewakeBoot { first_deferred } => {
                    self.audio_aux.deferred_amp_status1 = Some(snap);
                    if first_deferred {
                        self.flight.record(
                            now_ms,
                            "audio",
                            "amp_trim bose=false deferred_prewake_boot",
                        );
                    }
                }
                AmpTrimDecision::Apply => {
                    self.audio_aux.deferred_amp_status1 = None;
                    let prev_prefs = self.export_hw_prefs();
                    let prev_hw = self.audio.hw_target();
                    self.audio.set_bose_amp(bose_amp);
                    let eq_changed = self.audio.apply_amp_status1_eq(&snap, now_ms);
                    let new_hw = self.audio.hw_target();
                    if new_hw != prev_hw || prev_bose != bose_amp {
                        out.audio_hw = Some(new_hw);
                    }
                    if eq_changed && audio_allowed && self.export_hw_prefs() != prev_prefs {
                        out.persistence.hw_prefs = true;
                    }
                    if !self.audio_aux.amp_trim_logged || prev_bose != bose_amp {
                        self.audio_aux.amp_trim_logged = true;
                        self.flight
                            .record(now_ms, "audio", &format!("amp_trim bose={bose_amp}"));
                    }
                    if eq_changed {
                        self.record_amp_eq_rx_log(now_ms, bose_amp, &snap);
                    }
                    out.hal_events.push(self.audio.to_hal_event(now_ms));
                }
            }
            return;
        }

        if self.audio.tau_gate.has_pending_bose_transient() {
            if let Some(deferred) = self.audio_aux.deferred_amp_status1.as_mut() {
                Self::merge_deferred_amp_status1(deferred, &snap);
            }
            return;
        }
        let prev_prefs = self.export_hw_prefs();
        let eq_changed = self.audio.apply_amp_status1_eq(&snap, now_ms);
        if eq_changed {
            if audio_allowed && self.export_hw_prefs() != prev_prefs {
                out.persistence.hw_prefs = true;
            }
            let bose = self.audio.is_bose();
            self.record_amp_eq_rx_log(now_ms, bose, &snap);
            out.hal_events.push(self.audio.to_hal_event(now_ms));
        }
    }

    pub(super) fn sync_audio_and_display_on_acc_transition(
        &mut self,
        was_acc: bool,
        was_stealth_dark: bool,
        was_quiescing: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if self.power.acc_on() && (!was_acc || was_stealth_dark || was_quiescing) {
            if was_quiescing {
                self.audio.set_stealth_muted(false);
                out.audio_hw = Some(self.audio.hw_target());
                out.desired_pwm = Some(self.effective_lvds_pwm());
                if self.is_display_modeset_ready() {
                    out.lvds_wake_requested = true;
                }
            }
            // TAU & Bose external amp power down during Door-Open Stealth Pre-Wake,
            // ACC-OFF PowerHold, and Quiescing. Arm the post-ACC wake window instead of
            // firing CMUMEDIA at `T_acc + 0 ms` while the amp is still powered off.
            self.audio.on_acc_wake(now_ms);
            self.hud_tx.on_power_sleep();
            self.audio_aux.amp_trim_logged = false;
            self.audio_aux.deferred_amp_status1 = None;
            if self.is_tau_audio_allowed() {
                out.bus_tx.push(HwBusCommand::TauQueryStatus);
                out.bus_tx.push(HwBusCommand::TauGetPromptVolumes);
            }
            if !was_acc && self.backlight.on_acc_on(now_ms) {
                out.desired_pwm = Some(self.effective_lvds_pwm());
                out.hal_events
                    .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
            }
        } else if was_acc && !self.power.acc_on() {
            self.audio.tau_gate.on_acc_off();
            self.audio_aux.deferred_amp_status1 = None;
            self.clear_hud_for_safety("acc_off", now_ms, out);
            self.hud_tx.on_power_sleep();
        }
    }

    pub(super) fn apply_acc_changed(
        &mut self,
        on: bool,
        source: &str,
        from_gpio106: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let was_acc = self.power.acc_on();
        let prev_phase = self.power.power_phase();
        let prev_acc_off_since = self.power.acc_off_since_ms();
        let was_ss_pending = self.power.is_safe_shutdown_pending();
        let was_stealth_dark = self.power.is_stealth_dark();
        let was_quiescing = self.power.is_quiescing();
        let rev = self.dual_rev.is_effective_reverse();
        let acts = if from_gpio106 {
            self.power.on_gpio106_acc(on, now_ms, rev)
        } else {
            self.power.on_acc_changed_with_reverse(on, now_ms, rev)
        };
        let new_phase = self.power.power_phase();
        self.record_power_diag(
            now_ms,
            format!(
                "acc_changed={on} src={source} phase={new_phase:?} batt_mv={:?}",
                self.power.battery_mv()
            ),
            out,
        );
        if prev_phase != PowerPhase::AccOffDebounce && new_phase == PowerPhase::AccOffDebounce {
            self.record_power_diag(
                now_ms,
                format!(
                    "acc_off_debounce_start debounce_ms={ACC_OFF_DEBOUNCE_MS} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        } else if prev_phase == PowerPhase::AccOffDebounce && new_phase == PowerPhase::Running {
            let elapsed = prev_acc_off_since
                .map(|t0| now_ms.saturating_sub(t0))
                .unwrap_or(0);
            self.record_power_diag(
                now_ms,
                format!(
                    "acc_off_debounce_cancel src={source} elapsed_ms={elapsed} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        }
        if was_ss_pending
            && !self.power.is_safe_shutdown_pending()
            && !self.power.is_quiescing()
            && !self.power.has_deferred_shutdown()
        {
            self.record_power_diag(
                now_ms,
                format!(
                    "safe_shutdown_cancelled reason=acc_recovery src={source} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        }
        self.apply_power_actions(acts, now_ms, out);
        self.sync_audio_and_display_on_acc_transition(
            was_acc,
            was_stealth_dark,
            was_quiescing,
            now_ms,
            out,
        );
        self.sync_camera_power(now_ms, out);
        out.hal_events.push(self.power.to_hal_event(now_ms));
        self.evaluate_drm_failover(now_ms, out);
        if self
            .warnings
            .vwm_allow
            .on_acc_changed(self.power.acc_on(), now_ms)
        {
            self.recompute_all_warning_gates(now_ms, out);
        } else {
            self.record_warning_edges(now_ms);
        }
    }

    /// Apply a debounced edge from Mazda Gen-1 `GPIO106` (`DI_ACC_SENSE`, active-low).
    pub fn on_gpio106_acc(&mut self, acc_on: bool, now_ms: u64) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.apply_acc_changed(acc_on, "gpio106", true, now_ms, &mut out);
        out.hal_events.push(self.lifecycle_event(now_ms));
        out
    }

    pub fn on_gpio43_edge(&mut self, engaged: bool, now_ms: u64) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        self.dual_rev.set_gpio(engaged);
        self.sync_reverse_change(now_ms, &mut out);
        out
    }
}

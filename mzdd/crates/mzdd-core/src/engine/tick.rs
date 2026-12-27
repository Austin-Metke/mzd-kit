// SPDX-License-Identifier: GPL-3.0-or-later
//! Periodic engine `tick()` orchestration decomposed by subsystem.

use super::state::MzdCoreEngine;
use super::types::{BtHwCommand, EngineStepOutput};
use crate::audio::TauRouteReason;
use crate::power::{PowerAction, PowerPhase};
use mzd_protocol::ShutdownReason;

impl MzdCoreEngine {
    fn tick_bluetooth_pairing(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        if let Some(pending_dl) = self.bt.pairing_pending_deadline_ms {
            if now_ms >= pending_dl {
                self.bt.pairing_pending_deadline_ms = None;
                self.bt.discoverable = false;
                self.bt.pairable = false;
                self.bt.remaining_s = 0;
                self.bt.pairing_deadline_ms = None;
                self.bt.fault = Some("Bluetooth adapter unavailable".to_string());
                self.sync_radio_coex(now_ms, out);
                out.bt_commands.push(BtHwCommand::CancelPairing);
                out.hal_events.push(self.bluetooth_event());
                self.flight.record(
                    now_ms,
                    "bt",
                    "pairing confirm timed out (3s) — adapter not discoverable",
                );
            }
        }

        if let Some(deadline) = self.bt.pairing_deadline_ms {
            if now_ms >= deadline {
                self.bt.pairing_deadline_ms = None;
                self.bt.discoverable = false;
                self.bt.pairable = false;
                self.bt.remaining_s = 0;
                self.sync_radio_coex(now_ms, out);
                out.bt_commands.push(BtHwCommand::CancelPairing);
                out.hal_events.push(self.bluetooth_event());
            } else {
                let rem_s = (deadline.saturating_sub(now_ms) / 1_000) as u16;
                if rem_s != self.bt.remaining_s {
                    self.bt.remaining_s = rem_s;
                    out.hal_events.push(self.bluetooth_event());
                }
            }
        }
    }

    fn tick_power(&mut self, now_ms: u64, rev: bool, out: &mut EngineStepOutput) {
        let prev_phase = self.power.power_phase();
        let was_ss_pending = self.power.is_safe_shutdown_pending();
        let was_ss_seen = self.power.is_safe_shutdown_seen();
        let was_deferred = self.power.has_deferred_shutdown();
        let p_acts = self.power.tick(now_ms, rev);
        let new_phase = self.power.power_phase();
        let emit_shutdown_reason = p_acts.iter().find_map(|a| match a {
            PowerAction::EmitShutdown { reason, .. } => Some(*reason),
            _ => None,
        });
        if was_ss_pending && !self.power.is_safe_shutdown_pending() {
            if emit_shutdown_reason.is_some()
                || (!was_deferred && self.power.has_deferred_shutdown())
            {
                self.record_power_diag(
                    now_ms,
                    format!(
                        "safe_shutdown_fired immediate=false acc={} rev={rev} batt_mv={:?}",
                        self.power.acc_on(),
                        self.power.battery_mv()
                    ),
                    out,
                );
            } else {
                self.record_power_diag(
                    now_ms,
                    format!(
                        "safe_shutdown_cancelled reason=debounce_cleared acc={} batt_mv={:?}",
                        self.power.acc_on(),
                        self.power.battery_mv()
                    ),
                    out,
                );
            }
        }
        if prev_phase == PowerPhase::AccOffDebounce {
            if let Some(reason) = emit_shutdown_reason {
                self.record_power_diag(
                    now_ms,
                    format!(
                        "acc_off_debounce_expire reason={reason:?} batt_mv={:?}",
                        self.power.battery_mv()
                    ),
                    out,
                );
            }
        } else if !was_ss_pending && emit_shutdown_reason == Some(ShutdownReason::LowVoltage) {
            self.record_power_diag(
                now_ms,
                format!(
                    "low_voltage_trip phase={prev_phase:?}->{new_phase:?} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        }
        if !p_acts.is_empty() {
            self.apply_power_actions(p_acts, now_ms, out);
            out.hal_events.push(self.power.to_hal_event(now_ms));
        }
        if self.power.is_safe_shutdown_seen() != was_ss_seen {
            out.hal_events.push(self.lifecycle_event(now_ms));
        }
    }

    fn tick_tau_audio(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let audio_allowed = self.is_tau_audio_allowed();
        if self
            .audio
            .tau_gate
            .poll_bose_transient_expiry(now_ms, audio_allowed)
        {
            let prev_prefs = self.export_hw_prefs();
            let prev_bose = self.audio.is_bose();
            let prev_hw = self.audio.hw_target();
            self.audio.set_bose_amp(false);
            let deferred_snap = self.audio_aux.deferred_amp_status1.take();
            let eq_changed =
                deferred_snap.is_some_and(|snap| self.audio.apply_amp_status1_eq(&snap, now_ms));
            let new_hw = self.audio.hw_target();
            if new_hw != prev_hw || prev_bose {
                out.audio_hw = Some(new_hw);
            }
            if eq_changed && self.export_hw_prefs() != prev_prefs {
                out.persistence.hw_prefs = true;
            }
            if let Some(snap) = deferred_snap.filter(|_| eq_changed) {
                self.record_amp_eq_rx_log(now_ms, false, &snap);
            }
            self.audio_aux.amp_trim_logged = true;
            self.flight.record(
                now_ms,
                "audio",
                "amp_trim bose=false prewake_boot_window_expired",
            );
            out.hal_events.push(self.audio.to_hal_event(now_ms));
        }

        let had_last_mode = self.audio.tau_gate.has_last_mode();
        if let Some(em) = self
            .audio
            .tau_gate
            .poll_route_detailed(now_ms, audio_allowed)
        {
            let tx_suffix = match self.cfg.bus_tx_wire_fmt {
                Some(fmt_fn) if !em.cmds.is_empty() => {
                    let joined = em
                        .cmds
                        .iter()
                        .map(|&c| fmt_fn(c))
                        .collect::<Vec<_>>()
                        .join(",");
                    format!(" tx={joined}")
                }
                _ => String::new(),
            };
            if em.seq_started {
                let reason_suffix = match em.reason {
                    TauRouteReason::ColdBoot => String::new(),
                    TauRouteReason::PrewakeAccWake { bose_confirmed } => {
                        format!(" prewake_acc_wake=true bose_confirmed={bose_confirmed}")
                    }
                    TauRouteReason::LateBoseReroute => " reroute_on_bose_wake=true".to_string(),
                    TauRouteReason::ClosedLoopRetry { attempt } => {
                        format!(" retry=true attempt={attempt}")
                    }
                };
                self.flight.record(
                    now_ms,
                    "audio",
                    &format!(
                        "tau_routed cmumedia off_src=0x{:02x} timeout={} soft_unmute={}{reason_suffix}{tx_suffix}",
                        em.off_src, !had_last_mode, em.soft_unmute
                    ),
                );
            } else {
                self.flight.record(
                    now_ms,
                    "audio",
                    &format!(
                        "tau_route_step attempt={} done={}{tx_suffix}",
                        em.attempt, em.seq_completed
                    ),
                );
            }
            out.bus_tx.extend(em.cmds);
            if em.seq_completed {
                let force_resync = matches!(
                    em.reason,
                    TauRouteReason::LateBoseReroute | TauRouteReason::ClosedLoopRetry { .. }
                );
                let stream_tx = self.audio.sync_tau_router_after_route(now_ms, force_resync);
                if !stream_tx.is_empty() {
                    self.record_tau_stream_tx(now_ms, &stream_tx);
                    out.bus_tx.extend(stream_tx);
                }
            }
        }
    }

    pub fn tick(&mut self, now_ms: u64) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();

        if let Some(latched) = self.vip_debouncer.tick(now_ms) {
            self.dual_rev.set_vip(latched);
            self.sync_reverse_change(now_ms, &mut out);
        }

        let bl_tick = self.backlight.tick_detailed(now_ms);
        if bl_tick.pwm_changed {
            out.desired_pwm = Some(self.effective_lvds_pwm());
        }
        if bl_tick.display_event_changed {
            out.hal_events
                .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
        }

        self.tick_bluetooth_pairing(now_ms, &mut out);

        let rev = self.dual_rev.is_effective_reverse();
        self.tick_power(now_ms, rev, &mut out);
        self.tick_tau_audio(now_ms, &mut out);
        self.sync_camera_power(now_ms, &mut out);

        if self
            .early_boot_back
            .tick(now_ms, rev, self.telem.speed_kph_x10)
        {
            self.flight.record(
                now_ms,
                "boot",
                "early-boot BACK held (1.2s) -> mzd-boot menu",
            );
            self.request_or_arm_boot_menu(now_ms, &mut out);
        }

        if let Some(deadline) = self.drm.boot_menu_yield_deadline_ms {
            if rev || self.telem.speed_kph_x10 > 0 {
                self.drm.boot_menu_yield_deadline_ms = None;
            } else if now_ms >= deadline {
                self.drm.boot_menu_yield_deadline_ms = None;
                self.evict_primary_guest("boot_menu_drm_yield_timeout_150ms", now_ms, &mut out);
                self.activate_boot_menu_handover(now_ms, &mut out);
            }
        }

        let eco_step = self.eco.tick(now_ms);
        self.apply_eco_step(eco_step, now_ms, &mut out);
        self.flush_pending_vehicle_dynamics(now_ms, &mut out);
        let allow_changed = self.warnings.vwm_allow.poll_timers(now_ms);
        if allow_changed || self.warnings.vwm_debounce.has_pending_timers() {
            self.recompute_all_warning_gates(now_ms, &mut out);
        } else {
            self.record_warning_edges(now_ms);
        }

        self.evaluate_drm_failover(now_ms, &mut out);
        out
    }
}

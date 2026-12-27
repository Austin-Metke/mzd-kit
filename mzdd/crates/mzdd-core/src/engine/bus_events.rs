// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware bus event routing and power, ignition, battery, and HUD equipment handlers.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use crate::bus::HwBusEvent;
use crate::power::{PowerAction, PowerPhase, SAFE_SHUTDOWN_CRANK_DEBOUNCE_MS};
use mzd_protocol::{CapabilitySupport, HalEvent, IgnitionState, ShutdownReason};

struct HudEquipmentUpdate {
    equipped: Option<bool>,
    active: Option<bool>,
    hud_type: Option<u8>,
    version_status: Option<u8>,
    dist_unit_cfg: Option<u8>,
}

impl MzdCoreEngine {
    /// Record a live VIP link heartbeat/ACK frame so `StaleVip` clears immediately even when VIP
    /// only replies with `ACK` frames between data bursts.
    pub fn on_bus_alive(&mut self, now_ms: u64) -> EngineStepOutput {
        let was_alive = self.is_vip_alive(now_ms);
        self.telem.bus_last_rx_ms = Some(now_ms);
        let mut out = EngineStepOutput::default();
        if !was_alive {
            out.hal_events.push(self.lifecycle_event(now_ms));
        }
        out
    }

    fn handle_bus_ignition_changed(
        &mut self,
        ign: IgnitionState,
        now_ms: u64,
        out: &mut EngineStepOutput,
        need_lifecycle: &mut bool,
    ) {
        let prev_acc = self.power.acc_on();
        let prev_ign = self.power.ignition;
        let prev_phase = self.power.power_phase();
        let prev_acc_off_since = self.power.acc_off_since_ms();
        let was_stealth_dark = self.power.is_stealth_dark();
        let was_quiescing = self.power.is_quiescing();
        let acts = self.power.on_ignition(ign, now_ms);
        let had_actions = !acts.is_empty();
        let new_phase = self.power.power_phase();
        if prev_phase == PowerPhase::AccOffDebounce && new_phase == PowerPhase::Running {
            let elapsed = prev_acc_off_since
                .map(|t0| now_ms.saturating_sub(t0))
                .unwrap_or(0);
            self.record_power_diag(
                now_ms,
                format!(
                    "acc_off_debounce_cancel src=ign elapsed_ms={elapsed} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        }
        self.apply_power_actions(acts, now_ms, out);
        self.sync_audio_and_display_on_acc_transition(
            prev_acc,
            was_stealth_dark,
            was_quiescing,
            now_ms,
            out,
        );
        if self.power.ignition != prev_ign
            || self.power.acc_on() != prev_acc
            || self.power.power_phase() != prev_phase
            || had_actions
        {
            out.hal_events.push(self.power.to_hal_event(now_ms));
        }
        if self.power.acc_on() != prev_acc {
            self.sync_camera_power(now_ms, out);
            *need_lifecycle = true;
            self.evaluate_drm_failover(now_ms, out);
        }
        self.warnings
            .vwm_allow
            .on_acc_changed(self.power.acc_on(), now_ms);
        self.warnings.vwm_allow.on_ignition_state(ign);
        self.recompute_all_warning_gates(now_ms, out);
    }

    fn handle_bus_safe_shutdown(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let rev = self.dual_rev.is_effective_reverse();
        let prev_phase = self.power.power_phase();
        let was_pending = self.power.is_safe_shutdown_pending();
        let was_deferred = self.power.has_deferred_shutdown();
        let acts = self.power.on_safe_shutdown_with_reverse(now_ms, rev);
        let fired = acts
            .iter()
            .any(|a| matches!(a, PowerAction::EmitShutdown { .. }))
            || (!was_deferred && self.power.has_deferred_shutdown());
        if self.power.is_safe_shutdown_pending() && !was_pending {
            self.record_power_diag(
                now_ms,
                format!(
                    "safe_shutdown_armed debounce_ms={SAFE_SHUTDOWN_CRANK_DEBOUNCE_MS} phase={:?} acc={} batt_mv={:?}",
                    self.power.power_phase(),
                    self.power.acc_on(),
                    self.power.battery_mv()
                ),
                out,
            );
        } else if fired {
            self.record_power_diag(
                now_ms,
                format!(
                    "safe_shutdown_fired immediate=true phase={prev_phase:?} rev={rev} batt_mv={:?}",
                    self.power.battery_mv()
                ),
                out,
            );
        }
        self.apply_power_actions(acts, now_ms, out);
        out.hal_events.push(self.power.to_hal_event(now_ms));
        self.evaluate_drm_failover(now_ms, out);
    }

    fn handle_bus_battery_mv(
        &mut self,
        mv: u16,
        now_ms: u64,
        out: &mut EngineStepOutput,
        need_lifecycle: &mut bool,
    ) {
        let rev = self.dual_rev.is_effective_reverse();
        let prev_phase = self.power.power_phase();
        let was_deferred = self.power.has_deferred_shutdown();
        let (accepted, acts) = self.power.on_battery_sample(mv, now_ms, rev);
        if accepted.is_some() {
            let tripped = acts.iter().any(|a| {
                matches!(
                    a,
                    PowerAction::EmitShutdown {
                        reason: ShutdownReason::LowVoltage,
                        ..
                    } | PowerAction::SignalPowerdownReady
                )
            }) || (!was_deferred && self.power.has_deferred_shutdown());
            if tripped {
                self.record_power_diag(
                    now_ms,
                    format!(
                        "low_voltage_trip mv={mv} phase={prev_phase:?}->{:?} rev={rev}",
                        self.power.power_phase()
                    ),
                    out,
                );
            }
            self.apply_power_actions(acts, now_ms, out);
            out.hal_events.push(self.power.to_hal_event(now_ms));
            *need_lifecycle = true;
        }
    }

    fn handle_bus_hud_equipment(
        &mut self,
        upd: HudEquipmentUpdate,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let HudEquipmentUpdate {
            equipped,
            active,
            hud_type,
            version_status,
            dist_unit_cfg,
        } = upd;
        let prev_state = (
            self.hud.equipped,
            self.hud.active,
            self.hud.hud_type,
            self.hud.version_status,
            self.hud.dist_unit_cfg,
            self.oem.policy.hud_live_tx,
        );
        let prev_hud_caps = (
            self.has_hud_hello(),
            self.oem.policy.hud_support,
            self.oem.policy.hud_live_tx,
        );
        if let Some(a) = active {
            self.hud.active = Some(a);
        }
        if let Some(t) = hud_type {
            self.hud.hud_type = Some(t);
        }
        if equipped.is_some() || hud_type.is_some() {
            self.hud.type_sim_override = None;
        }
        if let Some(v) = version_status {
            self.hud.version_status = Some(v);
        }
        if let Some(u) = dist_unit_cfg {
            self.hud.dist_unit_cfg = Some(u);
        }
        let detected_hud = equipped == Some(true) || active == Some(true);
        let confirmed_no_hud =
            equipped == Some(false) && active != Some(true) && self.hud.active != Some(true);
        if detected_hud {
            self.oem.policy.hud_support = CapabilitySupport::Verified;
            self.oem.policy.hud_live_tx = true;
            if self.hud.equipped != Some(true) {
                self.hud.equipped = Some(true);
                out.persistence.hw_prefs = true;
            }
        } else if confirmed_no_hud && !self.cfg.hw.hud_live_tx_forced {
            self.oem.policy.hud_support = CapabilitySupport::Unsupported;
            self.oem.policy.hud_live_tx = false;
            self.oem.release_hud_owner();
            self.hud.nav_owner_client_id = None;
            self.hud_tx.reset();
            if self.hud.equipped != Some(false) {
                self.hud.equipped = Some(false);
                out.persistence.hw_prefs = true;
            }
        }
        let hud_effective = self.oem.policy.hud_support == CapabilitySupport::Verified;
        let vs_hud = self
            .oem
            .sync_hud_settings(hud_effective, self.hud.hud_type, now_ms);
        if vs_hud.hello_changed
            || (
                self.has_hud_hello(),
                self.oem.policy.hud_support,
                self.oem.policy.hud_live_tx,
            ) != prev_hud_caps
        {
            out.broadcast_hello = true;
        }
        out.hal_events.extend(vs_hud.events);
        let new_state = (
            self.hud.equipped,
            self.hud.active,
            self.hud.hud_type,
            self.hud.version_status,
            self.hud.dist_unit_cfg,
            self.oem.policy.hud_live_tx,
        );
        if !self.hud.hw_logged || new_state != prev_state {
            self.hud.hw_logged = true;
            self.flight.record(
                now_ms,
                "hud",
                &format!(
                    "hud_hw equipped={:?} active={:?} type={:?} ver={:?} dist_unit={:?} live_tx={}",
                    self.hud.equipped,
                    self.hud.active,
                    self.hud.hud_type,
                    self.hud.version_status,
                    self.hud.dist_unit_cfg,
                    self.oem.policy.hud_live_tx,
                ),
            );
        }
        self.sync_hud_status_from_hw(out);
    }

    fn handle_bus_core_and_power_event(
        &mut self,
        ev: &HwBusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
        need_lifecycle: &mut bool,
    ) {
        match ev {
            HwBusEvent::BusHello => {
                self.set_hal_ready(true);
                self.flight.record(
                    now_ms,
                    "vip",
                    "MSG_SYS_HELLO vbs_tau_probe_tx 0x0144+0x01d5+0x0241+0x0244",
                );
            }
            HwBusEvent::VbsReady => {
                self.audio.tau_gate.on_vbs_ready(now_ms);
                self.flight.record(now_ms, "vip", "MSG_VBS_READY");
            }
            HwBusEvent::HeartbeatRequest => {}
            HwBusEvent::Input(inp) => self.process_input(*inp, now_ms, out),
            HwBusEvent::VipSwitchRaw {
                msg_id,
                key,
                pressed,
            } => {
                self.flight.record(
                    now_ms,
                    "input",
                    &format!("vip_sw 0x{msg_id:04x} key={key:?} pressed={pressed}"),
                );
            }
            HwBusEvent::ReverseRaw(raw) => {
                if let Some(latched) = self.vip_debouncer.update(*raw, now_ms) {
                    self.dual_rev.set_vip(latched);
                    self.sync_reverse_change(now_ms, out);
                }
            }
            HwBusEvent::AccChanged(on) => {
                self.apply_acc_changed(*on, "vip", false, now_ms, out);
                *need_lifecycle = true;
            }
            HwBusEvent::IgnitionChanged(ign) => {
                self.handle_bus_ignition_changed(*ign, now_ms, out, need_lifecycle);
            }
            HwBusEvent::IgnitionCtrlRaw(raw) => {
                self.warnings.vwm_allow.on_ignition_ctrl_raw(*raw, now_ms);
                self.recompute_all_warning_gates(now_ms, out);
            }
            HwBusEvent::IgnitionTimer5SecRaw(raw) => {
                self.warnings.vwm_allow.on_ignition_timer_5sec(*raw, now_ms);
                self.recompute_all_warning_gates(now_ms, out);
            }
            HwBusEvent::WasherLevelEquipped(eq) => {
                if self.warnings.vwm_allow.washer_lvl_equipped != Some(*eq) {
                    self.warnings.vwm_allow.washer_lvl_equipped = Some(*eq);
                    self.recompute_all_warning_gates(now_ms, out);
                }
            }
            HwBusEvent::SafeShutdown => {
                self.handle_bus_safe_shutdown(now_ms, out);
                *need_lifecycle = true;
            }
            HwBusEvent::BatteryMv(mv) => {
                self.handle_bus_battery_mv(*mv, now_ms, out, need_lifecycle);
            }
            HwBusEvent::DoorUnlockWake => {
                let acts = self.power.on_door_unlock(now_ms);
                self.apply_power_actions(acts, now_ms, out);
                out.hal_events.push(HalEvent::DoorUnlockWake);
                out.hal_events.push(self.power.to_hal_event(now_ms));
            }
            HwBusEvent::HudEquipment {
                equipped,
                active,
                hud_type,
                version_status,
                dist_unit_cfg,
            } => self.handle_bus_hud_equipment(
                HudEquipmentUpdate {
                    equipped: *equipped,
                    active: *active,
                    hud_type: *hud_type,
                    version_status: *version_status,
                    dist_unit_cfg: *dist_unit_cfg,
                },
                now_ms,
                out,
            ),
            _ => unreachable!("HwBusEvent routed to mismatched core/power sub-handler"),
        }
    }

    fn dispatch_bus_event(
        &mut self,
        ev: &HwBusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
        need_lifecycle: &mut bool,
    ) {
        // Exhaustive top-level routing over every `HwBusEvent` variant (zero wildcards) so adding
        // a new variant in `bus.rs` fails to compile until explicitly wired into a handler.
        match ev {
            HwBusEvent::BusHello
            | HwBusEvent::VbsReady
            | HwBusEvent::HeartbeatRequest
            | HwBusEvent::Input(_)
            | HwBusEvent::VipSwitchRaw { .. }
            | HwBusEvent::ReverseRaw(_)
            | HwBusEvent::AccChanged(_)
            | HwBusEvent::IgnitionChanged(_)
            | HwBusEvent::IgnitionCtrlRaw(_)
            | HwBusEvent::IgnitionTimer5SecRaw(_)
            | HwBusEvent::WasherLevelEquipped(_)
            | HwBusEvent::SafeShutdown
            | HwBusEvent::BatteryMv(_)
            | HwBusEvent::DoorUnlockWake
            | HwBusEvent::HudEquipment { .. } => {
                self.handle_bus_core_and_power_event(ev, now_ms, out, need_lifecycle);
            }
            HwBusEvent::AmpStatus2(_)
            | HwBusEvent::AmpStatus1(_)
            | HwBusEvent::TauStatus(_)
            | HwBusEvent::SoundSelectStatus(_)
            | HwBusEvent::AmpTrim { .. }
            | HwBusEvent::EntertainmentMute(_)
            | HwBusEvent::LastMode { .. }
            | HwBusEvent::PromptVolumes { .. } => self.handle_bus_audio_event(ev, now_ms, out),
            HwBusEvent::KeylessDriverUpdate(_)
            | HwBusEvent::BodyLightingWipersUpdate(_)
            | HwBusEvent::SafetyAdasUpdate(_)
            | HwBusEvent::ScbsControlUpdate { .. }
            | HwBusEvent::ScbsOnOff(_)
            | HwBusEvent::IcaType(_)
            | HwBusEvent::VehicleClockUpdate(_)
            | HwBusEvent::VehicleCapabilitiesUpdate(_)
            | HwBusEvent::ParkingSensorsUpdate(_)
            | HwBusEvent::VehicleDynamicsUpdate { .. }
            | HwBusEvent::TsrStatus { .. }
            | HwBusEvent::VehicleWarningsUpdate(_)
            | HwBusEvent::VehicleSettingsRx(_) => self.handle_bus_vehicle_event(ev, now_ms, out),
            HwBusEvent::Illumination { .. }
            | HwBusEvent::WheelSpeed { .. }
            | HwBusEvent::GearChanged(_)
            | HwBusEvent::ParkingBrake(_)
            | HwBusEvent::DimmerLevel(_)
            | HwBusEvent::SteeringAngle(_)
            | HwBusEvent::Powertrain(_)
            | HwBusEvent::GlobalRealTimeDs(_)
            | HwBusEvent::TimeObservation(_)
            | HwBusEvent::EcoPulses { .. }
            | HwBusEvent::EcoUpdate(_)
            | HwBusEvent::MaintUpdate(_) => {
                self.handle_bus_motion_and_eco_event(ev, now_ms, out, need_lifecycle);
            }
        }
    }

    /// Process normalized hardware bus events emitted by a board HAL adapter.
    pub fn on_bus_events(&mut self, events: &[HwBusEvent], now_ms: u64) -> EngineStepOutput {
        let was_alive = self.is_vip_alive(now_ms);
        self.telem.bus_last_rx_ms = Some(now_ms);
        let mut out = EngineStepOutput::default();
        let mut need_lifecycle = !was_alive;
        let batch_has_ign_change = events.iter().any(|e| {
            matches!(
                e,
                HwBusEvent::IgnitionChanged(_)
                    | HwBusEvent::IgnitionCtrlRaw(_)
                    | HwBusEvent::IgnitionTimer5SecRaw(_)
                    | HwBusEvent::AccChanged(_)
            )
        });
        if !batch_has_ign_change && self.warnings.vwm_allow.poll_timers(now_ms) {
            self.recompute_all_warning_gates(now_ms, &mut out);
        }
        for ev in events {
            self.dispatch_bus_event(ev, now_ms, &mut out, &mut need_lifecycle);
        }
        if self.warnings.vwm_debounce.has_pending_timers() {
            self.recompute_all_warning_gates(now_ms, &mut out);
        }
        if need_lifecycle {
            out.hal_events.push(self.lifecycle_event(now_ms));
        }
        out
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator-only `HalCommand::SimInject` router (strictly gated on `cfg.allow_sim_inject`).

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use mzd_protocol::{
    CameraSignalState, HalEvent, IgnitionState, KeylessDriverEvent, ParkingSensorsEvent,
    PowertrainTelemetry, ReverseSource, SimInject, VehicleCapabilitiesEvent, VehicleDynamicsEvent,
    INPUT_FLAG_SIM, VEH_CAP_BLK_BF10, VEH_CAP_FEAT_BOSE,
};

impl MzdCoreEngine {
    fn sim_inject_acc(
        &mut self,
        on: bool,
        ignition: IgnitionState,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let was_acc = self.power.acc_on();
        let rev = self.dual_rev.is_effective_reverse();
        let acts = self.power.on_ignition(ignition, now_ms);
        self.apply_power_actions(acts, now_ms, out);
        let acts2 = self.power.on_acc_changed_with_reverse(on, now_ms, rev);
        self.apply_power_actions(acts2, now_ms, out);
        if was_acc && !self.power.acc_on() {
            self.clear_hud_for_safety("acc_off", now_ms, out);
            self.hud_tx.on_power_sleep();
        } else if !was_acc && self.power.acc_on() {
            self.hud_tx.on_power_sleep();
        }
        if !was_acc && self.power.acc_on() && self.backlight.on_acc_on(now_ms) {
            out.desired_pwm = Some(self.effective_lvds_pwm());
            out.hal_events
                .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
        }
        out.hal_events.push(self.power.to_hal_event(now_ms));
        out.hal_events.push(self.lifecycle_event(now_ms));
        self.evaluate_drm_failover(now_ms, out);
        self.warnings.vwm_allow.on_ignition_state(ignition);
        self.warnings
            .vwm_allow
            .on_acc_changed(self.power.acc_on(), now_ms);
        self.recompute_all_warning_gates(now_ms, out);
    }

    fn sim_inject_amp_profile(&mut self, bose_amp: bool, now_ms: u64, out: &mut EngineStepOutput) {
        self.audio.set_bose_amp(bose_amp);
        out.broadcast_hello = true;
        out.hal_events.push(self.audio.to_hal_event(now_ms));
        if self.telem.vehicle_capabilities.has_block(VEH_CAP_BLK_BF10) {
            let prev = self.telem.vehicle_capabilities;
            self.telem.vehicle_capabilities.amp_type = if bose_amp { 2 } else { 0 };
            if bose_amp {
                self.telem.vehicle_capabilities.feature_flags |= VEH_CAP_FEAT_BOSE;
            } else {
                self.telem.vehicle_capabilities.feature_flags &= !VEH_CAP_FEAT_BOSE;
            }
            if self.telem.vehicle_capabilities != prev {
                out.hal_events.push(HalEvent::VehicleCapabilities(
                    self.telem.vehicle_capabilities,
                ));
            }
        }
    }

    fn sim_inject_sensors_and_bt(
        &mut self,
        inj: SimInject,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        match inj {
            SimInject::VehicleCapabilities(ev) => {
                if ev.observed_blocks_mask == 0 {
                    self.telem.vehicle_capabilities = VehicleCapabilitiesEvent::default();
                } else {
                    let mut probe = VehicleCapabilitiesEvent::default();
                    probe.merge_from(&ev);
                    if !probe.is_empty() {
                        self.telem.vehicle_capabilities.merge_from(&ev);
                        out.hal_events.push(HalEvent::VehicleCapabilities(
                            self.telem.vehicle_capabilities,
                        ));
                    }
                }
            }
            SimInject::ParkingSensors(ev) => {
                if ev.valid_mask == 0 {
                    self.telem.parking_sensors = ParkingSensorsEvent::default();
                } else if !ev.is_empty() {
                    self.telem.parking_sensors.merge_from(&ev);
                    out.hal_events
                        .push(HalEvent::ParkingSensors(self.telem.parking_sensors));
                }
            }
            SimInject::VehicleDynamics(ev) => {
                if ev.valid_mask == 0 {
                    self.telem.vehicle_dynamics = VehicleDynamicsEvent::default();
                    self.telem.last_emitted_vehicle_dynamics = None;
                    self.telem.last_vehicle_dynamics_emit_ms = None;
                    self.telem.vehicle_dynamics_ever_valid_mask = 0;
                } else if ev.has_any_valid_sensor() {
                    self.telem.vehicle_dynamics.merge_from(&ev);
                    self.telem.vehicle_dynamics_ever_valid_mask |=
                        self.telem.vehicle_dynamics.valid_mask;
                    self.telem.last_emitted_vehicle_dynamics = Some(self.telem.vehicle_dynamics);
                    self.telem.last_vehicle_dynamics_emit_ms = Some(now_ms);
                    out.hal_events
                        .push(HalEvent::VehicleDynamics(self.telem.vehicle_dynamics));
                }
            }
            SimInject::HudStatus(ev) => self.sim_inject_hud_status(ev, now_ms, out),
            SimInject::VehicleWarnings(ev) => self.sim_inject_vehicle_warnings(ev, now_ms, out),
            SimInject::BtSsp {
                address,
                name,
                passkey,
                clear,
            } => {
                if clear {
                    out.hal_events.push(HalEvent::BtSspCleared);
                } else {
                    out.hal_events.push(HalEvent::BtSspRequest {
                        address,
                        name,
                        passkey,
                    });
                }
            }
            SimInject::BtDevices(devices) => {
                self.bt.devices = devices;
                out.hal_events.push(self.bluetooth_event());
            }
            _ => unreachable!("SimInject routed to mismatched sensors/bt sub-handler"),
        }
    }

    fn sim_inject_telemetry_and_misc(
        &mut self,
        inj: SimInject,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        match inj {
            SimInject::TimeObservation(mut obs) => {
                if obs.observed_mono_ms == 0 {
                    obs.observed_mono_ms = now_ms;
                }
                out.hal_events.push(self.time_sources.record(obs));
            }
            SimInject::UsbBundle(info) => {
                self.apply_usb_bundle_changed(info.present.then_some(info), now_ms, out);
            }
            SimInject::Powertrain(delta) => {
                if delta.is_empty() {
                    self.telem.powertrain = PowertrainTelemetry::default();
                } else {
                    self.telem.powertrain.merge_from(&delta);
                }
                out.hal_events
                    .push(HalEvent::Powertrain(self.telem.powertrain));
            }
            SimInject::GnssFix(mut fix) => {
                if fix.observed_mono_ms == 0 {
                    fix.observed_mono_ms = now_ms;
                }
                self.telem.last_gnss_fix = Some(fix.clone());
                out.hal_events.push(HalEvent::GnssFix(fix));
            }
            SimInject::EnergyEconomy(ev) => {
                let merged = self.eco.set_sim_eco(ev);
                if !merged.is_empty() {
                    out.hal_events.push(HalEvent::EnergyEconomy(merged));
                }
            }
            SimInject::Maintenance(ev) => {
                let merged = self.eco.set_sim_maint(ev);
                if !merged.is_empty() {
                    out.hal_events.push(HalEvent::Maintenance(merged));
                }
            }
            SimInject::KeylessAndDriver(ev) => {
                if ev.is_empty() {
                    self.telem.keyless_driver = KeylessDriverEvent::default();
                } else {
                    self.telem.keyless_driver.merge_from(&ev);
                    out.hal_events
                        .push(HalEvent::KeylessAndDriver(self.telem.keyless_driver));
                }
            }
            SimInject::BodyLightingWipers(ev) => self.sim_inject_body_lighting(ev, now_ms, out),
            SimInject::SafetyAndAdas(ev) => self.sim_inject_safety_adas(ev, now_ms, out),
            SimInject::VehicleClock(ev) => self.sim_inject_vehicle_clock(ev, now_ms, out),
            _ => unreachable!("SimInject routed to mismatched telemetry/misc sub-handler"),
        }
    }

    fn sim_inject_core_and_hw(&mut self, inj: SimInject, now_ms: u64, out: &mut EngineStepOutput) {
        match inj {
            SimInject::Reverse { engaged, source } => {
                match source {
                    ReverseSource::Gpio => {
                        self.dual_rev.set_gpio(engaged);
                    }
                    ReverseSource::Vip => {
                        self.dual_rev.set_vip(engaged);
                    }
                    ReverseSource::Sim => {
                        self.dual_rev.set_sim(engaged);
                    }
                }
                self.sync_reverse_change(now_ms, out);
            }
            SimInject::Acc { on, ignition } => self.sim_inject_acc(on, ignition, now_ms, out),
            SimInject::DoorUnlockWake => {
                let acts = self.power.on_door_unlock(now_ms);
                self.apply_power_actions(acts, now_ms, out);
                out.hal_events.push(HalEvent::DoorUnlockWake);
                out.hal_events.push(self.power.to_hal_event(now_ms));
            }
            SimInject::BatteryMv { mv } => {
                let rev = self.dual_rev.is_effective_reverse();
                let (accepted, acts) = self.power.on_battery_sample(mv, now_ms, rev);
                if accepted.is_some() {
                    self.apply_power_actions(acts, now_ms, out);
                }
                out.hal_events.push(self.power.to_hal_event(now_ms));
                out.hal_events.push(self.lifecycle_event(now_ms));
                self.evaluate_drm_failover(now_ms, out);
            }
            SimInject::Vehicle {
                speed_kph_x10,
                steering_deg_x10,
                gear,
                parking_brake,
            } => {
                self.telem.speed_kph_x10 = speed_kph_x10;
                self.telem.steering_deg_x10 = steering_deg_x10;
                self.telem.gear = gear;
                self.telem.parking_brake = parking_brake;
                out.hal_events.push(self.vehicle_event());
                out.hal_events.push(self.lifecycle_event(now_ms));
                self.evaluate_drm_failover(now_ms, out);
            }
            SimInject::Illumination {
                night_mode,
                dimmer_level,
            } => {
                if self
                    .backlight
                    .on_can_illumination(night_mode, dimmer_level, now_ms)
                {
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                }
                out.hal_events.push(self.vehicle_event());
            }
            SimInject::Input(mut ev) => {
                self.guest.sim_input_seq = self.guest.sim_input_seq.wrapping_add(1);
                ev.seq = self.guest.sim_input_seq;
                if ev.ts_ms == 0 {
                    ev.ts_ms = now_ms as u32;
                }
                ev.flags |= INPUT_FLAG_SIM;
                self.process_input(ev, now_ms, out);
            }
            SimInject::Tuner {
                band,
                freq_khz,
                signal,
                stereo,
                station,
                radio_text,
            } => {
                self.tuner.band = band;
                self.tuner.freq_khz = freq_khz;
                self.tuner.signal = signal;
                self.tuner.stereo = stereo;
                self.tuner.station = station;
                self.tuner.radio_text = radio_text;
                out.hal_events.push(self.tuner.to_hal_event());
            }
            SimInject::AmpProfile { bose_amp } => {
                self.sim_inject_amp_profile(bose_amp, now_ms, out);
            }
            SimInject::CameraSignal {
                signal,
                standard,
                power_good,
            } => {
                if signal == CameraSignalState::Locked && !self.cam.ever_detected {
                    self.cam.ever_detected = true;
                    out.persistence.hw_prefs = true;
                }
                self.cam.signal = signal;
                self.cam.standard = standard;
                self.cam.power_good = power_good;
                out.hal_events.push(HalEvent::Camera {
                    signal,
                    standard,
                    power_good,
                });
                self.sync_camera_power(now_ms, out);
            }
            _ => unreachable!("SimInject routed to mismatched core/hw sub-handler"),
        }
    }

    pub(super) fn apply_sim_inject(
        &mut self,
        inj: SimInject,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        // Exhaustive top-level routing over every `SimInject` variant (zero wildcards) so adding
        // a new variant in `mzd-protocol` fails to compile until explicitly wired into a handler.
        match inj {
            SimInject::Reverse { .. }
            | SimInject::Acc { .. }
            | SimInject::DoorUnlockWake
            | SimInject::BatteryMv { .. }
            | SimInject::Vehicle { .. }
            | SimInject::Illumination { .. }
            | SimInject::Input(_)
            | SimInject::Tuner { .. }
            | SimInject::AmpProfile { .. }
            | SimInject::CameraSignal { .. } => self.sim_inject_core_and_hw(inj, now_ms, out),
            SimInject::TimeObservation(_)
            | SimInject::UsbBundle(_)
            | SimInject::Powertrain(_)
            | SimInject::GnssFix(_)
            | SimInject::EnergyEconomy(_)
            | SimInject::Maintenance(_)
            | SimInject::KeylessAndDriver(_)
            | SimInject::BodyLightingWipers(_)
            | SimInject::SafetyAndAdas(_)
            | SimInject::VehicleClock(_) => self.sim_inject_telemetry_and_misc(inj, now_ms, out),
            SimInject::VehicleCapabilities(_)
            | SimInject::ParkingSensors(_)
            | SimInject::VehicleDynamics(_)
            | SimInject::HudStatus(_)
            | SimInject::VehicleWarnings(_)
            | SimInject::BtSsp { .. }
            | SimInject::BtDevices(_) => self.sim_inject_sensors_and_bt(inj, now_ms, out),
        }
    }
}

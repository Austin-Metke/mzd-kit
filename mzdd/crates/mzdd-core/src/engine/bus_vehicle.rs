// SPDX-License-Identifier: GPL-3.0-or-later
//! Vehicle telemetry, body/lighting, safety/ADAS, capabilities, warnings, ECO, and settings bus handlers.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use super::{SAFETY_CCM_FAULT_BITS, SAFETY_SCBS_FAULT_BITS, SAFETY_SMARTBRAKE_FAULT_BITS};
use crate::bus::HwBusEvent;
use mzd_protocol::{
    BodyLightingWipersEvent, HalEvent, SafetyAdasEvent, VehicleCapabilitiesEvent, VehicleGear,
    VehicleWarningsEvent, ADAS_FAULT_CAM_OVERTEMP, ADAS_FAULT_SCBS_BLOCKED,
    ADAS_FAULT_SCBS_UNAVAIL, BODY_VALID_DOORS, BODY_VALID_FBCM, BODY_VALID_LIGHTS_WIPERS,
    EXT_LAMP_HEADLIGHT_FAULT, EXT_LAMP_REAR_FOG, SAFETY_VALID_CCM, SAFETY_VALID_SCBS,
    SAFETY_VALID_SMARTBRAKE, SAFETY_VALID_TPMS, VEH_CAP_BLK_BF01, VEH_CAP_BLK_BF05,
    VEH_CAP_BLK_BF10, VEH_CAP_BLK_C103,
};

impl MzdCoreEngine {
    fn handle_bus_body_lighting_update(
        &mut self,
        delta: &BodyLightingWipersEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if delta.is_empty() {
            return;
        }
        let prev = self.body_safety.body_lighting_wipers;
        self.body_safety.body_sim_source_mask &= !delta.valid_mask;
        if (delta.valid_mask & BODY_VALID_DOORS) != 0 {
            self.body_safety.rear_fog.from_0122 =
                (delta.exterior_lamp_mask & EXT_LAMP_REAR_FOG) != 0;
        }
        if (delta.valid_mask & BODY_VALID_LIGHTS_WIPERS) != 0 {
            self.body_safety.rear_fog.from_0101 =
                (delta.exterior_lamp_mask & EXT_LAMP_REAR_FOG) != 0;
            self.body_safety.body_washer_fluid_raw = delta.washer_fluid_level;
            self.body_safety.body_brake_fluid_raw = delta.brake_fluid_level;
        }
        if (delta.valid_mask & BODY_VALID_FBCM) != 0 {
            self.body_safety.body_headlight_fault_raw =
                (delta.exterior_lamp_mask & EXT_LAMP_HEADLIGHT_FAULT) != 0;
            self.body_safety.body_oil_pressure_raw = delta.oil_pressure_warn;
        }
        self.body_safety.body_lighting_wipers.merge_from(delta);
        if (self.body_safety.body_lighting_wipers.valid_mask
            & (BODY_VALID_DOORS | BODY_VALID_LIGHTS_WIPERS))
            != 0
        {
            if self.body_safety.rear_fog.any() {
                self.body_safety.body_lighting_wipers.exterior_lamp_mask |= EXT_LAMP_REAR_FOG;
            } else {
                self.body_safety.body_lighting_wipers.exterior_lamp_mask &= !EXT_LAMP_REAR_FOG;
            }
        }
        self.recompute_body_faults_gated(now_ms);
        self.record_warning_edges(now_ms);
        if self.body_safety.body_lighting_wipers != prev {
            out.hal_events.push(HalEvent::BodyLightingWipers(
                self.body_safety.body_lighting_wipers,
            ));
        }
    }

    fn handle_bus_safety_adas_update(
        &mut self,
        delta: &SafetyAdasEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if delta.is_empty() {
            return;
        }
        let prev = self.body_safety.safety_adas;
        self.body_safety.safety_adas_sim_source_mask &= !delta.valid_mask;
        if (delta.valid_mask & SAFETY_VALID_SCBS) != 0 {
            self.body_safety.safety_adas_raw_faults = (self.body_safety.safety_adas_raw_faults
                & !SAFETY_SCBS_FAULT_BITS)
                | (delta.adas_fault_flags & SAFETY_SCBS_FAULT_BITS);
        }
        if (delta.valid_mask & SAFETY_VALID_SMARTBRAKE) != 0 {
            self.body_safety.safety_adas_raw_faults = (self.body_safety.safety_adas_raw_faults
                & !SAFETY_SMARTBRAKE_FAULT_BITS)
                | (delta.adas_fault_flags & SAFETY_SMARTBRAKE_FAULT_BITS);
        }
        if (delta.valid_mask & SAFETY_VALID_CCM) != 0 {
            self.body_safety.safety_adas_raw_faults = (self.body_safety.safety_adas_raw_faults
                & !SAFETY_CCM_FAULT_BITS)
                | (delta.adas_fault_flags & SAFETY_CCM_FAULT_BITS);
        }
        if (delta.valid_mask & SAFETY_VALID_TPMS) != 0 {
            self.body_safety.safety_tpms_display_raw = delta.tpms_display;
            self.body_safety.safety_tpms_lamp_raw = delta.tpms_lamp;
            self.body_safety.safety_tpms_buzzer_raw = delta.tpms_buzzer;
        }
        self.body_safety.safety_adas.merge_from(delta);
        self.recompute_safety_adas_gated(now_ms);
        self.record_warning_edges(now_ms);
        if self.body_safety.safety_adas != prev {
            out.hal_events
                .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
        }
    }

    fn handle_bus_vehicle_capabilities_update(
        &mut self,
        delta: &VehicleCapabilitiesEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if delta.is_empty() {
            return;
        }
        let prev = self.telem.vehicle_capabilities;
        self.telem.vehicle_capabilities.merge_from(delta);
        if self.telem.vehicle_capabilities != prev {
            let c = self.telem.vehicle_capabilities;
            self.flight.record(
                now_ms,
                "caps",
                &format!(
                    "blocks=0x{:04x} feat=0x{:04x} drive={} fuel={} regen={} pcs={} amp={} tire_mm={}",
                    c.observed_blocks_mask,
                    c.feature_flags,
                    c.drive_type,
                    c.fuel_capability,
                    c.regen_type,
                    c.pcs_mrcc_type,
                    c.amp_type,
                    c.tire_circumference_mm
                ),
            );
            out.hal_events.push(HalEvent::VehicleCapabilities(
                self.telem.vehicle_capabilities,
            ));
        }
        if delta.has_block(VEH_CAP_BLK_BF01) && delta.drive_type != 0xff {
            self.warnings.vwm_allow.drive_type = Some(delta.drive_type);
        }
        if delta.has_block(VEH_CAP_BLK_BF05) && delta.pcs_mrcc_type != 0xff {
            self.warnings.vwm_allow.pcs_mrcc_type = Some(delta.pcs_mrcc_type);
        }
        if delta.has_block(VEH_CAP_BLK_BF10)
            && delta.regen_type != 0xff
            && (self.telem.ieloop_equipped != Some(true) || delta.regen_type == 2)
        {
            self.warnings.vwm_allow.regen_type = Some(delta.regen_type);
        }
        if delta.has_block(VEH_CAP_BLK_C103)
            && delta.fuel_capability != 0
            && delta.fuel_capability != 0xff
        {
            self.warnings.vwm_allow.fuel_type_fallback = Some(delta.fuel_capability);
        }
        self.recompute_all_warning_gates(now_ms, out);
    }

    pub(super) fn handle_bus_motion_and_eco_event(
        &mut self,
        ev: &HwBusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
        need_lifecycle: &mut bool,
    ) {
        match ev {
            HwBusEvent::Illumination {
                night_mode,
                dimmer_level,
            } => {
                if self
                    .backlight
                    .on_can_illumination(*night_mode, *dimmer_level, now_ms)
                {
                    let eff_night = self.backlight.effective_night_mode();
                    self.flight.record(
                        now_ms,
                        "display",
                        &format!(
                            "illumination night={eff_night} can_night={night_mode} dimmer={dimmer_level}"
                        ),
                    );
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                    out.hal_events.push(self.vehicle_event());
                }
            }
            HwBusEvent::WheelSpeed {
                speed_kph_x10,
                gear,
            } => {
                let prev_moving = self.telem.speed_kph_x10 > 0;
                self.telem.speed_kph_x10 = *speed_kph_x10;
                if *gear != VehicleGear::Unknown {
                    self.telem.gear = *gear;
                }
                if (self.telem.speed_kph_x10 > 0) != prev_moving {
                    *need_lifecycle = true;
                    self.evaluate_drm_failover(now_ms, out);
                }
                out.hal_events.push(self.vehicle_event());
            }
            HwBusEvent::GearChanged(gear) => {
                if *gear != VehicleGear::Unknown && self.telem.gear != *gear {
                    self.telem.gear = *gear;
                    out.hal_events.push(self.vehicle_event());
                }
            }
            HwBusEvent::ParkingBrake(engaged) => {
                if self.telem.parking_brake != *engaged {
                    self.telem.parking_brake = *engaged;
                    out.hal_events.push(self.vehicle_event());
                }
            }
            HwBusEvent::DimmerLevel(level) => {
                if self.backlight.on_can_dimmer_level(*level) {
                    out.hal_events.push(self.vehicle_event());
                }
            }
            HwBusEvent::SteeringAngle(deg_x10) => {
                if self.telem.steering_deg_x10 != *deg_x10 {
                    self.telem.steering_deg_x10 = *deg_x10;
                    out.hal_events.push(self.vehicle_event());
                }
            }
            HwBusEvent::Powertrain(delta) => {
                if self.telem.powertrain.merge_from(delta) {
                    out.hal_events
                        .push(HalEvent::Powertrain(self.telem.powertrain));
                }
            }
            HwBusEvent::GlobalRealTimeDs(ds) => {
                if self.telem.last_global_real_time_ds.is_none() {
                    self.flight.record(now_ms, "time", &format!("grt_ds={ds}"));
                }
                self.telem.last_global_real_time_ds = Some((*ds, now_ms));
            }
            HwBusEvent::TimeObservation(obs) => {
                let mut normalized = *obs;
                if normalized.observed_mono_ms == 0 {
                    normalized.observed_mono_ms = now_ms;
                }
                out.hal_events.push(self.time_sources.record(normalized));
            }
            HwBusEvent::EcoPulses {
                odo_roll_count,
                fuel_pulse,
            } => {
                let eco_step = self.eco.on_pulses(*odo_roll_count, *fuel_pulse, now_ms);
                self.apply_eco_step(eco_step, now_ms, out);
            }
            HwBusEvent::EcoUpdate(delta) => {
                if let Some(v) = delta.fuel_type_primary.filter(|&v| v != 0 && v != 0xff) {
                    self.warnings.vwm_allow.fuel_type_primary = Some(v);
                }
                if let Some(v) = delta.fuel_type_fallback.filter(|&v| v != 0 && v != 0xff) {
                    self.warnings.vwm_allow.fuel_type_fallback = Some(v);
                }
                if let Some(v) = delta.regen_type.filter(|&v| v != 0xff) {
                    if self.telem.ieloop_equipped != Some(true) || v == 2 {
                        self.warnings.vwm_allow.regen_type = Some(v);
                    }
                }
                let eco_step = self.eco.on_eco_delta(delta, now_ms);
                self.apply_eco_step(eco_step, now_ms, out);
                self.recompute_all_warning_gates(now_ms, out);
            }
            HwBusEvent::MaintUpdate(delta) => {
                if let Some(v) = delta.fuel_type.filter(|&v| v != 0 && v != 0xff) {
                    self.warnings.vwm_allow.fuel_type_primary = Some(v);
                }
                let eco_step = self.eco.on_maint_delta(delta);
                self.apply_eco_step(eco_step, now_ms, out);
                self.recompute_all_warning_gates(now_ms, out);
            }
            _ => unreachable!("HwBusEvent routed to mismatched motion/eco sub-handler"),
        }
    }

    fn handle_bus_scbs_control_update(
        &mut self,
        safety: &SafetyAdasEvent,
        cam_overtemp_raw: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if safety.is_empty() {
            return;
        }
        let prev = self.body_safety.safety_adas;
        self.body_safety.safety_adas_sim_source_mask &= !SAFETY_VALID_SCBS;
        let mut scbs_raw =
            safety.adas_fault_flags & (ADAS_FAULT_SCBS_UNAVAIL | ADAS_FAULT_SCBS_BLOCKED);
        if cam_overtemp_raw {
            scbs_raw |= ADAS_FAULT_CAM_OVERTEMP;
        }
        self.body_safety.safety_adas_raw_faults =
            (self.body_safety.safety_adas_raw_faults & !SAFETY_SCBS_FAULT_BITS) | scbs_raw;
        self.body_safety.safety_adas.merge_from(safety);
        self.recompute_safety_adas_gated(now_ms);
        self.record_warning_edges(now_ms);
        if self.body_safety.safety_adas != prev {
            out.hal_events
                .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
        }
    }

    fn handle_bus_vehicle_warnings_update(
        &mut self,
        delta: &VehicleWarningsEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if delta.is_empty() {
            return;
        }
        let mut probe = VehicleWarningsEvent::default();
        probe.merge_from(delta);
        if probe.is_empty() {
            return;
        }
        self.warnings.vehicle_warnings_sim_override_mask &= !probe.valid_mask;
        self.warnings.vehicle_warnings_raw.merge_from(delta);
        let next = self.build_effective_vehicle_warnings(now_ms);
        if next != self.warnings.vehicle_warnings {
            self.warnings.vehicle_warnings = next;
            out.hal_events
                .push(HalEvent::VehicleWarnings(self.warnings.vehicle_warnings));
        }
        self.record_warning_edges(now_ms);
    }

    fn handle_bus_vehicle_settings_rx(
        &mut self,
        delta: &crate::bus::VehicleSettingsBusDelta,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let policy_changed = self
            .oem
            .settings
            .sync_policy(self.oem.policy.bcm_live_tx, self.oem.policy.hud_live_tx);
        let vs_step = self.oem.settings.on_rx(delta, now_ms);
        if policy_changed || vs_step.hello_changed {
            out.broadcast_hello = true;
        }
        if !vs_step.newly_discovered.is_empty() {
            let names: Vec<&str> = vs_step
                .newly_discovered
                .iter()
                .map(|k| k.as_str())
                .collect();
            self.flight.record(
                now_ms,
                "veh_setting",
                &format!(
                    "veh_settings_discovered count={} mask=0x{:08x} door_lock={:?} keys={}",
                    names.len(),
                    self.oem.verified_bcm_mask(),
                    self.oem.settings.door_lock_variant(),
                    names.join(","),
                ),
            );
        }
        out.hal_events.extend(vs_step.events);
    }

    pub(super) fn handle_bus_vehicle_event(
        &mut self,
        ev: &HwBusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        match ev {
            HwBusEvent::KeylessDriverUpdate(delta) => {
                if !delta.is_empty() {
                    let prev = self.telem.keyless_driver;
                    self.telem.keyless_driver.merge_from(delta);
                    if self.telem.keyless_driver != prev {
                        out.hal_events
                            .push(HalEvent::KeylessAndDriver(self.telem.keyless_driver));
                    }
                }
            }
            HwBusEvent::BodyLightingWipersUpdate(delta) => {
                self.handle_bus_body_lighting_update(delta, now_ms, out);
            }
            HwBusEvent::SafetyAdasUpdate(delta) => {
                self.handle_bus_safety_adas_update(delta, now_ms, out);
            }
            HwBusEvent::ScbsControlUpdate {
                safety,
                cam_overtemp_raw,
            } => self.handle_bus_scbs_control_update(safety, *cam_overtemp_raw, now_ms, out),
            HwBusEvent::ScbsOnOff(on) => {
                if self.body_safety.safety_scbs_on_off != Some(*on) {
                    self.body_safety.safety_scbs_on_off = Some(*on);
                    let prev = self.body_safety.safety_adas;
                    self.recompute_safety_adas_gated(now_ms);
                    self.record_warning_edges(now_ms);
                    if self.body_safety.safety_adas != prev {
                        out.hal_events
                            .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
                    }
                }
            }
            HwBusEvent::IcaType(ica) => {
                if self.body_safety.safety_ica_type != Some(*ica) {
                    self.body_safety.safety_ica_type = Some(*ica);
                    let prev = self.body_safety.safety_adas;
                    self.recompute_safety_adas_gated(now_ms);
                    self.record_warning_edges(now_ms);
                    if self.body_safety.safety_adas != prev {
                        out.hal_events
                            .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
                    }
                }
            }
            HwBusEvent::VehicleClockUpdate(delta) => {
                self.apply_vehicle_clock_update(delta, now_ms, out);
            }
            HwBusEvent::VehicleCapabilitiesUpdate(delta) => {
                self.handle_bus_vehicle_capabilities_update(delta, now_ms, out);
            }
            HwBusEvent::ParkingSensorsUpdate(delta) => {
                if !delta.is_empty() {
                    let prev = self.telem.parking_sensors;
                    self.telem.parking_sensors.merge_from(delta);
                    if self.telem.parking_sensors != prev {
                        out.hal_events
                            .push(HalEvent::ParkingSensors(self.telem.parking_sensors));
                    }
                }
            }
            HwBusEvent::VehicleDynamicsUpdate { delta, source_mask } => {
                self.apply_vehicle_dynamics_update(delta, *source_mask, now_ms, out);
            }
            HwBusEvent::TsrStatus {
                tsr_mode,
                tsr_status,
            } => {
                self.hud.tsr_mode = Some(*tsr_mode);
                self.hud.tsr_status = Some(*tsr_status);
                self.sync_hud_status_from_hw(out);
            }
            HwBusEvent::VehicleWarningsUpdate(delta) => {
                self.handle_bus_vehicle_warnings_update(delta, now_ms, out);
            }
            HwBusEvent::VehicleSettingsRx(delta) => {
                self.handle_bus_vehicle_settings_rx(delta, now_ms, out);
            }
            _ => unreachable!("HwBusEvent routed to mismatched vehicle sub-handler"),
        }
    }
}

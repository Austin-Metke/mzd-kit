// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator-only `SimInject` handlers for body/lighting, safety/ADAS, vehicle clock, HUD, and warnings.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use super::{SAFETY_CCM_FAULT_BITS, SAFETY_SCBS_FAULT_BITS, SAFETY_SMARTBRAKE_FAULT_BITS};
use mzd_protocol::{
    BodyLightingWipersEvent, CapabilitySupport, HalEvent, HudStatusEvent, SafetyAdasEvent,
    VehicleClockEvent, VehicleWarningsEvent, BODY_VALID_DOORS, BODY_VALID_FBCM,
    BODY_VALID_LIGHTS_WIPERS, EXT_LAMP_HEADLIGHT_FAULT, EXT_LAMP_REAR_FOG, HUD_OWNER_NONE,
    HUD_TYPE_COLOR_COMBINER, HUD_TYPE_J78_WINDSHIELD, HUD_TYPE_MONO_COMBINER, HUD_TYPE_NONE,
    HUD_VALID_ACTIVE, HUD_VALID_EQUIPPED, HUD_VALID_OWNER, HUD_VALID_TSR, HUD_VALID_TYPE,
    SAFETY_VALID_CCM, SAFETY_VALID_SCBS, SAFETY_VALID_SMARTBRAKE, SAFETY_VALID_TPMS,
};

impl MzdCoreEngine {
    pub(super) fn sim_inject_body_lighting(
        &mut self,
        ev: BodyLightingWipersEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if ev.is_empty() {
            self.body_safety.body_lighting_wipers = BodyLightingWipersEvent::default();
            self.body_safety.body_washer_fluid_raw = 0;
            self.body_safety.body_brake_fluid_raw = 0;
            self.body_safety.body_headlight_fault_raw = false;
            self.body_safety.body_oil_pressure_raw = 0;
            self.body_safety.body_washer_fluid_sim = 0;
            self.body_safety.body_brake_fluid_sim = 0;
            self.body_safety.body_headlight_fault_sim = false;
            self.body_safety.body_oil_pressure_sim = 0;
            self.body_safety.body_sim_source_mask = 0;
            self.warnings.vwm_debounce.clear_body_faults();
            self.body_safety.rear_fog.from_0101 = false;
            self.body_safety.rear_fog.from_0122 = false;
            return;
        }
        let rear_fog_in = (ev.exterior_lamp_mask & EXT_LAMP_REAR_FOG) != 0;
        if (ev.valid_mask & BODY_VALID_DOORS) != 0 {
            self.body_safety.rear_fog.from_0122 = rear_fog_in;
        }
        if (ev.valid_mask & BODY_VALID_LIGHTS_WIPERS) != 0 {
            self.body_safety.rear_fog.from_0101 = rear_fog_in;
            if (ev.valid_mask & BODY_VALID_DOORS) == 0 && !rear_fog_in {
                self.body_safety.rear_fog.from_0122 = false;
            }
            self.body_safety.body_washer_fluid_sim = ev.washer_fluid_level;
            self.body_safety.body_brake_fluid_sim = ev.brake_fluid_level;
        }
        if (ev.valid_mask & BODY_VALID_FBCM) != 0 {
            self.body_safety.body_headlight_fault_sim =
                (ev.exterior_lamp_mask & EXT_LAMP_HEADLIGHT_FAULT) != 0;
            self.body_safety.body_oil_pressure_sim = ev.oil_pressure_warn;
        }
        self.body_safety.body_sim_source_mask |= ev.valid_mask;
        self.body_safety.body_lighting_wipers.merge_from(&ev);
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
        out.hal_events.push(HalEvent::BodyLightingWipers(
            self.body_safety.body_lighting_wipers,
        ));
    }

    pub(super) fn sim_inject_safety_adas(
        &mut self,
        ev: SafetyAdasEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if ev.is_empty() {
            self.body_safety.safety_adas = SafetyAdasEvent::default();
            self.body_safety.safety_adas_raw_faults = 0;
            self.body_safety.safety_adas_sim_faults = 0;
            self.body_safety.safety_adas_sim_source_mask = 0;
            self.body_safety.safety_tpms_display_raw = 0;
            self.body_safety.safety_tpms_display_sim = 0;
            self.body_safety.safety_tpms_lamp_raw = 0;
            self.body_safety.safety_tpms_lamp_sim = 0;
            self.body_safety.safety_tpms_buzzer_raw = 0;
            self.body_safety.safety_tpms_buzzer_sim = 0;
            self.body_safety.safety_scbs_on_off = None;
            self.body_safety.safety_ica_type = None;
            self.warnings.vwm_debounce.clear_safety_adas();
            return;
        }
        self.body_safety.safety_adas_sim_source_mask |= ev.valid_mask;
        if (ev.valid_mask & SAFETY_VALID_SCBS) != 0 {
            self.body_safety.safety_adas_sim_faults = (self.body_safety.safety_adas_sim_faults
                & !SAFETY_SCBS_FAULT_BITS)
                | (ev.adas_fault_flags & SAFETY_SCBS_FAULT_BITS);
        }
        if (ev.valid_mask & SAFETY_VALID_SMARTBRAKE) != 0 {
            self.body_safety.safety_adas_sim_faults = (self.body_safety.safety_adas_sim_faults
                & !SAFETY_SMARTBRAKE_FAULT_BITS)
                | (ev.adas_fault_flags & SAFETY_SMARTBRAKE_FAULT_BITS);
        }
        if (ev.valid_mask & SAFETY_VALID_CCM) != 0 {
            self.body_safety.safety_adas_sim_faults = (self.body_safety.safety_adas_sim_faults
                & !SAFETY_CCM_FAULT_BITS)
                | (ev.adas_fault_flags & SAFETY_CCM_FAULT_BITS);
        }
        if (ev.valid_mask & SAFETY_VALID_TPMS) != 0 {
            self.body_safety.safety_tpms_display_sim = ev.tpms_display;
            self.body_safety.safety_tpms_lamp_sim = ev.tpms_lamp;
            self.body_safety.safety_tpms_buzzer_sim = ev.tpms_buzzer;
        }
        self.body_safety.safety_adas.merge_from(&ev);
        self.recompute_safety_adas_gated(now_ms);
        out.hal_events
            .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
    }

    pub(super) fn sim_inject_vehicle_clock(
        &mut self,
        mut ev: VehicleClockEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if ev.is_empty() {
            self.telem.vehicle_clock = VehicleClockEvent::default();
            self.telem.last_emitted_vehicle_clock = None;
            self.telem.last_vehicle_clock_emit_ms = None;
            self.telem.last_vehicle_clock_grt = None;
            self.telem.last_vehicle_clock_ig = None;
            self.telem.last_global_real_time_ds = None;
            return;
        }
        let new_grt = ev.global_real_time_ds();
        let new_ig = ev.ig_on_timer_s();
        let new_pm = ev.power_mode_raw();
        if new_grt.is_some() || new_ig.is_some() || new_pm.is_some() {
            if ev.observed_mono_ms == 0 {
                ev.observed_mono_ms = now_ms;
            }
            self.telem.vehicle_clock.merge_from(&ev);
            if let Some(grt) = new_grt {
                self.telem.last_global_real_time_ds = Some((grt, ev.observed_mono_ms));
                self.telem.last_vehicle_clock_grt = Some((grt, ev.observed_mono_ms));
            }
            if let Some(ig_s) = new_ig {
                self.telem.last_vehicle_clock_ig = Some((ig_s, now_ms));
            }
            self.telem.last_vehicle_clock_emit_ms = Some(now_ms);
            self.telem.last_emitted_vehicle_clock = Some(self.telem.vehicle_clock);
            out.hal_events
                .push(HalEvent::VehicleClock(self.telem.vehicle_clock));
        }
    }

    fn sim_sync_hud_hello_and_settings(
        &mut self,
        prev_hud_caps: (bool, CapabilitySupport, bool),
        hud_type: Option<u8>,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let hud_effective = self.oem.policy.hud_support == CapabilitySupport::Verified;
        let vs_hud = self.oem.sync_hud_settings(hud_effective, hud_type, now_ms);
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
    }

    fn sim_inject_hud_equipped(&mut self, probe: &HudStatusEvent) {
        let eq = probe.equipped != 0;
        self.hud.equipped = Some(eq);
        if eq {
            self.oem.policy.hud_support = CapabilitySupport::Verified;
            self.oem.policy.hud_live_tx = true;
            if (probe.valid_mask & HUD_VALID_TYPE) == 0
                && self.hud.status.hud_type() == Some(HUD_TYPE_NONE)
            {
                self.hud.type_sim_override = None;
                self.hud.status.valid_mask &= !HUD_VALID_TYPE;
            }
            return;
        }
        if (probe.valid_mask & HUD_VALID_TYPE) == 0 {
            self.hud.hud_type = None;
            self.hud.type_sim_override = Some(HUD_TYPE_NONE);
            self.oem.settings.reset_hud_type_for_sim();
            self.hud.status.valid_mask |= HUD_VALID_TYPE;
            self.hud.status.hud_type = HUD_TYPE_NONE;
        }
        if (probe.valid_mask & HUD_VALID_ACTIVE) == 0 && self.hud.active == Some(true) {
            self.hud.active = Some(false);
            if (self.hud.status.valid_mask & HUD_VALID_ACTIVE) != 0 {
                self.hud.status.active = 0;
            }
        }
        if !self.cfg.hw.hud_live_tx_forced {
            self.oem.policy.hud_support = CapabilitySupport::Unsupported;
            self.oem.policy.hud_live_tx = false;
            if (probe.valid_mask & HUD_VALID_OWNER) == 0 {
                self.oem.release_hud_owner();
                self.hud.nav_owner_client_id = None;
                if (self.hud.status.valid_mask & HUD_VALID_OWNER) != 0 {
                    self.hud.status.owner = HUD_OWNER_NONE;
                }
            }
        }
    }

    pub(super) fn sim_inject_hud_status(
        &mut self,
        ev: HudStatusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let prev_hud_caps = (
            self.has_hud_hello(),
            self.oem.policy.hud_support,
            self.oem.policy.hud_live_tx,
        );
        if ev.valid_mask == 0 {
            self.hud.status = HudStatusEvent::default();
            self.hud.equipped = None;
            self.hud.active = None;
            self.hud.hud_type = None;
            self.hud.type_sim_override = None;
            self.hud.tsr_mode = None;
            self.hud.tsr_status = None;
            self.oem.release_hud_owner();
            self.hud.nav_owner_client_id = None;
            self.oem.policy.hud_support = self.cfg.oem_policy.hud_support;
            self.oem.policy.hud_live_tx = self.cfg.oem_policy.hud_live_tx;
            self.oem.settings.reset_hud_type_for_sim();
            self.sim_sync_hud_hello_and_settings(prev_hud_caps, None, now_ms, out);
            return;
        }
        let mut probe = HudStatusEvent::default();
        probe.merge_from(&ev);
        if probe.is_empty() {
            return;
        }
        self.hud.status.merge_from(&ev);
        if (probe.valid_mask & HUD_VALID_ACTIVE) != 0 {
            self.hud.active = Some(probe.active != 0);
        }
        if (probe.valid_mask & HUD_VALID_TYPE) != 0 {
            self.hud.type_sim_override = Some(probe.hud_type);
            self.hud.hud_type = match probe.hud_type {
                HUD_TYPE_NONE => None,
                HUD_TYPE_MONO_COMBINER => Some(0),
                HUD_TYPE_COLOR_COMBINER => Some(1),
                HUD_TYPE_J78_WINDSHIELD => Some(2),
                _ => None,
            };
            if self.hud.hud_type.is_none() {
                self.oem.settings.reset_hud_type_for_sim();
            }
        }
        if (probe.valid_mask & HUD_VALID_EQUIPPED) != 0 {
            self.sim_inject_hud_equipped(&probe);
        }
        if (probe.valid_mask & HUD_VALID_TSR) != 0 {
            self.hud.tsr_mode = Some(probe.tsr_mode);
            self.hud.tsr_status = Some(probe.tsr_status);
        }
        if (probe.valid_mask & HUD_VALID_OWNER) != 0 {
            self.oem
                .set_hud_owner_for_sim(self.hud.status.guidance_owner());
            self.hud.nav_owner_client_id = None;
        }
        if (probe.valid_mask & (HUD_VALID_EQUIPPED | HUD_VALID_TYPE)) != 0 {
            let hud_type = self.hud.hud_type;
            self.sim_sync_hud_hello_and_settings(prev_hud_caps, hud_type, now_ms, out);
        }
        out.hal_events.push(HalEvent::HudStatus(self.hud.status));
    }

    pub(super) fn sim_inject_vehicle_warnings(
        &mut self,
        ev: VehicleWarningsEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if ev.valid_mask == 0 {
            self.warnings.vehicle_warnings = VehicleWarningsEvent::default();
            self.warnings.vehicle_warnings_raw = VehicleWarningsEvent::default();
            self.warnings.vehicle_warnings_sim = VehicleWarningsEvent::default();
            self.warnings.vehicle_warnings_sim_override_mask = 0;
            self.warnings.vwm_debounce.clear_vehicle_warnings();
            return;
        }
        let mut probe = VehicleWarningsEvent::default();
        probe.merge_from(&ev);
        if !probe.is_empty() {
            self.warnings.vehicle_warnings_sim_override_mask |= probe.valid_mask;
            self.warnings.vehicle_warnings_sim.merge_from(&ev);
            self.warnings.vehicle_warnings = self.build_effective_vehicle_warnings(now_ms);
            out.hal_events
                .push(HalEvent::VehicleWarnings(self.warnings.vehicle_warnings));
        }
    }
}

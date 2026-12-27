// SPDX-License-Identifier: GPL-3.0-or-later
//! Live-CAN warning gating, Set/Reset debounce timers, and edge-triggered warning flight logs.

use super::state::{MzdCoreEngine, WarningDebounceBank};
use super::types::EngineStepOutput;
use super::{
    SAFETY_CCM_FAULT_BITS, SAFETY_SCBS_FAULT_BITS, SAFETY_SMARTBRAKE_FAULT_BITS,
    WARNING_RESET_DEBOUNCE_DEFAULT_MS, WARNING_SET_DEBOUNCE_DEFAULT_MS,
};
use mzd_protocol::{
    HalEvent, VehicleWarningsEvent, ADAS_FAULT_ACC_FAIL, ADAS_FAULT_CAM_OVERTEMP,
    ADAS_FAULT_DRSS_FAIL, ADAS_FAULT_PCS_FAIL, ADAS_FAULT_RADAR_BLOCKED, ADAS_FAULT_SCBS_BLOCKED,
    ADAS_FAULT_SCBS_UNAVAIL, BODY_VALID_FBCM, BODY_VALID_LIGHTS_WIPERS, EXT_LAMP_HEADLIGHT_FAULT,
    SAFETY_VALID_CCM, SAFETY_VALID_SCBS, SAFETY_VALID_SMARTBRAKE, SAFETY_VALID_TPMS,
    WARN_BITS_MASK_0102, WARN_BITS_MASK_0106, WARN_BITS_MASK_0143, WARN_BITS_MASK_0157,
    WARN_BITS_MASK_0158, WARN_COOLANT_TEMP_HIGH, WARN_EPB_MALFUNCTION, WARN_SRC_0102,
    WARN_SRC_0106, WARN_SRC_0143, WARN_SRC_0157, WARN_SRC_0158, WARN_TPMS,
};

const WARNING_SOURCES: [(u32, u64); 5] = [
    (WARN_SRC_0157, WARN_BITS_MASK_0157),
    (WARN_SRC_0106, WARN_BITS_MASK_0106),
    (WARN_SRC_0143, WARN_BITS_MASK_0143),
    (WARN_SRC_0102, WARN_BITS_MASK_0102),
    (WARN_SRC_0158, WARN_BITS_MASK_0158),
];

impl MzdCoreEngine {
    fn update_vehicle_warning_source_debounce(
        &mut self,
        mask: u64,
        allowed_bits: u64,
        now_ms: u64,
    ) {
        let raw = &self.warnings.vehicle_warnings_raw;
        let mut rem = mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            let bit = 1u64 << idx;
            let raw_asserted = (raw.warning_bits_lo & bit) != 0;
            let raw_val = if bit == WARN_TPMS {
                raw.tpms_state_raw
            } else if bit == WARN_COOLANT_TEMP_HIGH {
                if matches!(raw.coolant_warn_raw, 1 | 2) {
                    raw.coolant_warn_raw
                } else {
                    0
                }
            } else if bit == WARN_EPB_MALFUNCTION {
                raw.epb_disp_raw
            } else {
                u8::from(raw_asserted)
            };
            let (set_ms, reset_ms) = WarningDebounceBank::vehicle_warning_durations(idx);
            self.warnings.vwm_debounce.vehicle_warnings[idx].update(
                raw_asserted,
                raw_val,
                (allowed_bits & bit) != 0,
                set_ms,
                reset_ms,
                now_ms,
            );
        }
    }

    fn apply_debounced_vehicle_warning_source(
        &self,
        src: u32,
        mask: u64,
        out: &mut VehicleWarningsEvent,
    ) {
        out.valid_mask |= src;
        let mut rem = mask;
        while rem != 0 {
            let idx = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            if self.warnings.vwm_debounce.vehicle_warnings[idx].active {
                out.warning_bits_lo |= 1u64 << idx;
            }
        }
        let raw = &self.warnings.vehicle_warnings_raw;
        if src == WARN_SRC_0143 {
            let tpms_idx = WARN_TPMS.trailing_zeros() as usize;
            out.tpms_state_raw = self.warnings.vwm_debounce.vehicle_warnings[tpms_idx]
                .effective_value((raw.warning_bits_lo & WARN_TPMS) != 0, raw.tpms_state_raw);
            let cool_idx = WARN_COOLANT_TEMP_HIGH.trailing_zeros() as usize;
            let cool_slot = self.warnings.vwm_debounce.vehicle_warnings[cool_idx];
            out.coolant_warn_raw = if cool_slot.active {
                cool_slot
                    .effective_value(matches!(raw.coolant_warn_raw, 1 | 2), raw.coolant_warn_raw)
            } else if raw.coolant_warn_raw == 3 {
                3
            } else {
                0
            };
        } else if src == WARN_SRC_0102 {
            let epb_idx = WARN_EPB_MALFUNCTION.trailing_zeros() as usize;
            out.epb_disp_raw = self.warnings.vwm_debounce.vehicle_warnings[epb_idx]
                .effective_value(
                    (raw.warning_bits_lo & WARN_EPB_MALFUNCTION) != 0,
                    raw.epb_disp_raw,
                );
        }
    }

    /// Build the effective `EvtVehicleWarnings` (`0x0022`) snapshot by merging any simulator
    /// overrides (ungated, 0 ms instant) with cached live-CAN hardware deltas gated by
    /// [`crate::warning_gate::WarningAllowableState`] and [`WarningDebounceBank`].
    pub(super) fn build_effective_vehicle_warnings(&mut self, now_ms: u64) -> VehicleWarningsEvent {
        let mut out = VehicleWarningsEvent::default();
        let allowed_bits = self.warnings.vwm_allow.allowed_vehicle_warning_bits();
        for (src, mask) in WARNING_SOURCES {
            if (self.warnings.vehicle_warnings_raw.valid_mask & src) != 0 {
                self.update_vehicle_warning_source_debounce(mask, allowed_bits, now_ms);
            }
            if (self.warnings.vehicle_warnings_sim_override_mask & src) != 0 {
                out.valid_mask |= src;
                out.warning_bits_lo |= self.warnings.vehicle_warnings_sim.warning_bits_lo & mask;
                if src == WARN_SRC_0143 {
                    out.tpms_state_raw = self.warnings.vehicle_warnings_sim.tpms_state_raw;
                    out.coolant_warn_raw = self.warnings.vehicle_warnings_sim.coolant_warn_raw;
                } else if src == WARN_SRC_0102 {
                    out.epb_disp_raw = self.warnings.vehicle_warnings_sim.epb_disp_raw;
                }
            } else if (self.warnings.vehicle_warnings_raw.valid_mask & src) != 0 {
                self.apply_debounced_vehicle_warning_source(src, mask, &mut out);
            }
        }
        out
    }

    fn update_safety_fault_group(
        &mut self,
        source_bit: u32,
        group_mask: u8,
        bits: &[u8],
        allowed_mask: u8,
        now_ms: u64,
        faults: &mut u8,
    ) {
        if (self.body_safety.safety_adas.valid_mask & source_bit) == 0 {
            return;
        }
        for &bit in bits {
            let idx = bit.trailing_zeros() as usize;
            let raw_asserted = (self.body_safety.safety_adas_raw_faults & bit) != 0;
            self.warnings.vwm_debounce.safety_adas_faults[idx].update(
                raw_asserted,
                u8::from(raw_asserted),
                (allowed_mask & bit) != 0,
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
                now_ms,
            );
        }
        *faults &= !group_mask;
        if (self.body_safety.safety_adas_sim_source_mask & source_bit) != 0 {
            *faults |= self.body_safety.safety_adas_sim_faults & group_mask;
        } else {
            for &bit in bits {
                if self.warnings.vwm_debounce.safety_adas_faults[bit.trailing_zeros() as usize]
                    .active
                {
                    *faults |= bit;
                }
            }
        }
    }

    fn recompute_safety_tpms_gated(&mut self, now_ms: u64) {
        if (self.body_safety.safety_adas.valid_mask & SAFETY_VALID_TPMS) == 0 {
            return;
        }
        let allow_tpms = self.warnings.vwm_allow.allows_tpms_0120();
        let raw_disp = self.body_safety.safety_tpms_display_raw;
        let raw_lamp = self.body_safety.safety_tpms_lamp_raw;
        let raw_buzz = self.body_safety.safety_tpms_buzzer_raw;
        self.warnings.vwm_debounce.safety_tpms_display.update(
            raw_disp != 0,
            raw_disp,
            allow_tpms,
            WARNING_SET_DEBOUNCE_DEFAULT_MS,
            WARNING_RESET_DEBOUNCE_DEFAULT_MS,
            now_ms,
        );
        self.warnings.vwm_debounce.safety_tpms_lamp.update(
            raw_lamp != 0,
            raw_lamp,
            allow_tpms,
            WARNING_SET_DEBOUNCE_DEFAULT_MS,
            WARNING_RESET_DEBOUNCE_DEFAULT_MS,
            now_ms,
        );
        self.warnings.vwm_debounce.safety_tpms_buzzer.update(
            raw_buzz != 0,
            raw_buzz,
            allow_tpms,
            WARNING_SET_DEBOUNCE_DEFAULT_MS,
            WARNING_RESET_DEBOUNCE_DEFAULT_MS,
            now_ms,
        );
        if (self.body_safety.safety_adas_sim_source_mask & SAFETY_VALID_TPMS) != 0 {
            self.body_safety.safety_adas.tpms_display = self.body_safety.safety_tpms_display_sim;
            self.body_safety.safety_adas.tpms_lamp = self.body_safety.safety_tpms_lamp_sim;
            self.body_safety.safety_adas.tpms_buzzer = self.body_safety.safety_tpms_buzzer_sim;
        } else {
            self.body_safety.safety_adas.tpms_display = self
                .warnings
                .vwm_debounce
                .safety_tpms_display
                .effective_value(raw_disp != 0, raw_disp);
            self.body_safety.safety_adas.tpms_lamp = self
                .warnings
                .vwm_debounce
                .safety_tpms_lamp
                .effective_value(raw_lamp != 0, raw_lamp);
            self.body_safety.safety_adas.tpms_buzzer = self
                .warnings
                .vwm_debounce
                .safety_tpms_buzzer
                .effective_value(raw_buzz != 0, raw_buzz);
        }
    }

    /// Recompute gated fault bits and TPMS display on `self.body_safety.safety_adas` from cached
    /// raw wire values, simulator overrides (0 ms instant), ignition-settle + trim allowable state,
    /// `1,000 ms` Set/Reset debounce timers, and `CAM_OVERTEMP` corroboration (`LDW==3`, `HBC==3`,
    /// or `SCBS_OnOff==1 && ICA_Types in {4, 5}`).
    pub(super) fn recompute_safety_adas_gated(&mut self, now_ms: u64) {
        let mut faults = self.body_safety.safety_adas.adas_fault_flags;

        let ldw_overtemp = (self.body_safety.safety_adas.valid_mask & SAFETY_VALID_SMARTBRAKE) != 0
            && self.body_safety.safety_adas.adas_lamps_acc_ldw_hbc[1] == 3;
        let hbc_overtemp = (self.body_safety.safety_adas.valid_mask & SAFETY_VALID_SMARTBRAKE) != 0
            && self.body_safety.safety_adas.adas_lamps_acc_ldw_hbc[2] == 3;
        let scbs_cam_overtemp = self.body_safety.safety_scbs_on_off == Some(true)
            && matches!(self.body_safety.safety_ica_type, Some(4 | 5));
        let cam_corroborated = ldw_overtemp || hbc_overtemp || scbs_cam_overtemp;
        let scbs_allowed = if !self.warnings.vwm_allow.is_ig_on_allowed() {
            0
        } else if cam_corroborated {
            SAFETY_SCBS_FAULT_BITS
        } else {
            ADAS_FAULT_SCBS_UNAVAIL | ADAS_FAULT_SCBS_BLOCKED
        };
        self.update_safety_fault_group(
            SAFETY_VALID_SCBS,
            SAFETY_SCBS_FAULT_BITS,
            &[
                ADAS_FAULT_SCBS_UNAVAIL,
                ADAS_FAULT_SCBS_BLOCKED,
                ADAS_FAULT_CAM_OVERTEMP,
            ],
            scbs_allowed,
            now_ms,
            &mut faults,
        );

        let allowed_sb = self.warnings.vwm_allow.allowed_smartbrake_fault_bits();
        self.update_safety_fault_group(
            SAFETY_VALID_SMARTBRAKE,
            SAFETY_SMARTBRAKE_FAULT_BITS,
            &[ADAS_FAULT_ACC_FAIL, ADAS_FAULT_PCS_FAIL],
            allowed_sb,
            now_ms,
            &mut faults,
        );

        let allowed_ccm = self.warnings.vwm_allow.allowed_ccm_fault_bits();
        self.update_safety_fault_group(
            SAFETY_VALID_CCM,
            SAFETY_CCM_FAULT_BITS,
            &[ADAS_FAULT_RADAR_BLOCKED, ADAS_FAULT_DRSS_FAIL],
            allowed_ccm,
            now_ms,
            &mut faults,
        );

        self.body_safety.safety_adas.adas_fault_flags = faults;
        self.recompute_safety_tpms_gated(now_ms);
    }

    /// Recompute gated warning/fluid fields on `self.body_safety.body_lighting_wipers`
    /// (`washer_fluid_level`, `brake_fluid_level`, `EXT_LAMP_HEADLIGHT_FAULT`, `oil_pressure_warn`)
    /// while keeping instant non-fault status fields (doors, turn signals, lamps, wipers) untouched.
    pub(super) fn recompute_body_faults_gated(&mut self, now_ms: u64) {
        if (self.body_safety.body_lighting_wipers.valid_mask & BODY_VALID_LIGHTS_WIPERS) != 0 {
            let raw_washer = self.body_safety.body_washer_fluid_raw;
            let raw_brake = self.body_safety.body_brake_fluid_raw;
            self.warnings.vwm_debounce.body_washer_fluid.update(
                raw_washer == 1,
                1,
                self.warnings.vwm_allow.allows_washer_fluid_warn(),
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
                now_ms,
            );
            self.warnings.vwm_debounce.body_brake_fluid.update(
                raw_brake == 1,
                1,
                self.warnings.vwm_allow.is_ig_on_allowed(),
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
                now_ms,
            );
            if (self.body_safety.body_sim_source_mask & BODY_VALID_LIGHTS_WIPERS) != 0 {
                self.body_safety.body_lighting_wipers.washer_fluid_level =
                    self.body_safety.body_washer_fluid_sim;
                self.body_safety.body_lighting_wipers.brake_fluid_level =
                    self.body_safety.body_brake_fluid_sim;
            } else {
                self.body_safety.body_lighting_wipers.washer_fluid_level = self
                    .warnings
                    .vwm_debounce
                    .body_washer_fluid
                    .effective_value(raw_washer == 1, 1);
                self.body_safety.body_lighting_wipers.brake_fluid_level = self
                    .warnings
                    .vwm_debounce
                    .body_brake_fluid
                    .effective_value(raw_brake == 1, 1);
            }
        }
        if (self.body_safety.body_lighting_wipers.valid_mask & BODY_VALID_FBCM) != 0 {
            let raw_hl = self.body_safety.body_headlight_fault_raw;
            let raw_oil = self.body_safety.body_oil_pressure_raw;
            self.warnings.vwm_debounce.body_headlight_fault.update(
                raw_hl,
                u8::from(raw_hl),
                self.warnings.vwm_allow.is_ig_on_allowed(),
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
                now_ms,
            );
            self.warnings.vwm_debounce.body_oil_pressure.update(
                raw_oil != 0,
                raw_oil,
                self.warnings.vwm_allow.allows_engine_run_non_hev(),
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
                now_ms,
            );
            let (hl_fault, oil_warn) =
                if (self.body_safety.body_sim_source_mask & BODY_VALID_FBCM) != 0 {
                    (
                        self.body_safety.body_headlight_fault_sim,
                        self.body_safety.body_oil_pressure_sim,
                    )
                } else {
                    (
                        self.warnings.vwm_debounce.body_headlight_fault.active,
                        self.warnings
                            .vwm_debounce
                            .body_oil_pressure
                            .effective_value(raw_oil != 0, raw_oil),
                    )
                };
            if hl_fault {
                self.body_safety.body_lighting_wipers.exterior_lamp_mask |=
                    EXT_LAMP_HEADLIGHT_FAULT;
            } else {
                self.body_safety.body_lighting_wipers.exterior_lamp_mask &=
                    !EXT_LAMP_HEADLIGHT_FAULT;
            }
            self.body_safety.body_lighting_wipers.oil_pressure_warn = oil_warn;
        }
    }

    pub(super) fn record_warning_edges(&mut self, now_ms: u64) {
        let allow_cur = (
            self.warnings.vwm_allow.ig_raw(),
            self.warnings.vwm_allow.is_ig_on_allowed(),
            self.warnings.vwm_allow.is_engine_run_allowed(),
        );
        if allow_cur != self.warnings.last_logged_vwm_allow {
            self.warnings.last_logged_vwm_allow = allow_cur;
            self.flight.record(
                now_ms,
                "warnings",
                &format!(
                    "allow ig_raw={:?} ig_on_5s={} eng_run_5s={}",
                    allow_cur.0, allow_cur.1, allow_cur.2
                ),
            );
        }

        let cool_fault = if matches!(self.warnings.vehicle_warnings.coolant_warn_raw, 1 | 2) {
            self.warnings.vehicle_warnings.coolant_warn_raw
        } else {
            0
        };
        let w22 = (
            self.warnings.vehicle_warnings.warning_bits_lo,
            cool_fault,
            self.warnings.vehicle_warnings.tpms_state_raw,
            self.warnings.vehicle_warnings.epb_disp_raw,
        );
        if w22 != self.warnings.last_logged_warn_0022 {
            self.warnings.last_logged_warn_0022 = w22;
            self.flight.record(
                now_ms,
                "warnings",
                &format!(
                    "0x0022 bits=0x{:08x} cool={} tpms={} epb={}",
                    w22.0, w22.1, w22.2, w22.3
                ),
            );
        }

        let w1b = (
            self.body_safety.safety_adas.adas_fault_flags,
            self.body_safety.safety_adas.tpms_display,
            self.body_safety.safety_adas.tpms_lamp,
            self.body_safety.safety_adas.tpms_buzzer,
        );
        if w1b != self.warnings.last_logged_warn_001b {
            self.warnings.last_logged_warn_001b = w1b;
            self.flight.record(
                now_ms,
                "warnings",
                &format!(
                    "0x001b adas=0x{:02x} tpms={}/{}/{}",
                    w1b.0, w1b.1, w1b.2, w1b.3
                ),
            );
        }

        let w1a = (
            (self.body_safety.body_lighting_wipers.exterior_lamp_mask & EXT_LAMP_HEADLIGHT_FAULT)
                != 0,
            self.body_safety.body_lighting_wipers.washer_fluid_level,
            self.body_safety.body_lighting_wipers.brake_fluid_level,
            self.body_safety.body_lighting_wipers.oil_pressure_warn,
        );
        if w1a != self.warnings.last_logged_warn_001a {
            self.warnings.last_logged_warn_001a = w1a;
            self.flight.record(
                now_ms,
                "warnings",
                &format!(
                    "0x001a hl_fault={} washer={} brake_fluid={} oil={}",
                    u8::from(w1a.0),
                    w1a.1,
                    w1a.2,
                    w1a.3
                ),
            );
        }
    }

    /// Re-evaluate all three warning channels (`0x0022`, `0x001B`, `0x001A`) after any ignition,
    /// 5-second timer, debounce tick, or trim/equipment transition and emit events strictly for
    /// changed channels.
    pub(super) fn recompute_all_warning_gates(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        let next_warn = self.build_effective_vehicle_warnings(now_ms);
        if next_warn != self.warnings.vehicle_warnings {
            self.warnings.vehicle_warnings = next_warn;
            out.hal_events
                .push(HalEvent::VehicleWarnings(self.warnings.vehicle_warnings));
        }

        let prev_safety = self.body_safety.safety_adas;
        self.recompute_safety_adas_gated(now_ms);
        if self.body_safety.safety_adas != prev_safety {
            out.hal_events
                .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
        }

        let prev_body = self.body_safety.body_lighting_wipers;
        self.recompute_body_faults_gated(now_ms);
        if self.body_safety.body_lighting_wipers != prev_body {
            out.hal_events.push(HalEvent::BodyLightingWipers(
                self.body_safety.body_lighting_wipers,
            ));
        }

        self.record_warning_edges(now_ms);
    }
}

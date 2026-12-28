// SPDX-License-Identifier: GPL-3.0-or-later
//! Executable `/run/mzd/*` Contract Conformance Suite (`mzd-kit#9`).
//!
//! Every shared scenario speaks strictly to the public `/run/mzd/*` endpoints
//! (`state.shm`, `input.sock`, `hal.sock`, `healthy`) via `mzd-protocol` clients and executes
//! identically against BOTH:
//! 1. **Real trace-driven `mzdd-core` (`MzdRuntimeServer` + `MzdCoreEngine`)** with
//!    `allow_sim_inject = false` driven by real 20-byte Mazda3 VIP SPI wire frames decoded via
//!    `mzd-hal-mazda-gen1::vip::{VipFrame, VipLinkState, VipMessage}` and GPIO43 edges.
//! 2. **`mzd-vm`'s pure API-level mock (`SimServerHandle`)** driven strictly by normalized
//!    `CmdSimInject` API stimuli (zero Mazda hardware quirks).
//!
//! If either implementation drifts from `PROTOCOL_V1`, CI fails immediately.

mod conformance_suite;

use conformance_suite::backend_mzdd::RealMzddBackend;
use conformance_suite::backend_vm::MzdVmBackend;
use conformance_suite::{
    scenarios_core, scenarios_display_power, scenarios_hw_quirks, scenarios_telemetry,
    scenarios_usb_boot, ConformanceBackend,
};

macro_rules! conformance_test {
    ($name:ident, $scenario:ident) => {
        mod $name {
            use super::*;

            #[test]
            fn against_real_mzdd_trace_driven() {
                let mut backend = RealMzddBackend::start();
                $scenario(&mut backend);
            }

            #[test]
            fn against_mzd_vm_virtual_cmu() {
                let mut backend = MzdVmBackend::start();
                $scenario(&mut backend);
            }
        }
    };
}

fn scenario_connect_burst_hello_capabilities_and_unknown_opcode(b: &mut dyn ConformanceBackend) {
    scenarios_core::scenario_connect_burst_hello_capabilities_and_unknown_opcode(b);
}
conformance_test!(
    connect_burst_hello_capabilities_and_unknown_opcode,
    scenario_connect_burst_hello_capabilities_and_unknown_opcode
);

fn scenario_volume_up_3_via_knob_updates_shm_and_volume_ui_without_raw_input(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_core::scenario_volume_up_3_via_knob_updates_shm_and_volume_ui_without_raw_input(b);
}
conformance_test!(
    volume_up_3_via_knob_updates_shm_and_volume_ui_without_raw_input,
    scenario_volume_up_3_via_knob_updates_shm_and_volume_ui_without_raw_input
);

fn scenario_swc_volume_and_music_only_mute_preserve_nav_latch_without_raw_input(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_core::scenario_swc_volume_and_music_only_mute_preserve_nav_latch_without_raw_input(b);
}
conformance_test!(
    swc_volume_and_music_only_mute_preserve_nav_latch_without_raw_input,
    scenario_swc_volume_and_music_only_mute_preserve_nav_latch_without_raw_input
);

fn scenario_audio_eq_canonical_ranges_bose_gating_and_reverse_inhibit(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_core::scenario_audio_eq_canonical_ranges_bose_gating_and_reverse_inhibit(b);
}
conformance_test!(
    audio_eq_canonical_ranges_bose_gating_and_reverse_inhibit,
    scenario_audio_eq_canonical_ranges_bose_gating_and_reverse_inhibit
);

fn scenario_display_brightness_steps_night_trim_auto_mode_and_unbounded_timeout(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_display_power::scenario_display_brightness_steps_night_trim_auto_mode_and_unbounded_timeout(b);
}
conformance_test!(
    display_brightness_steps_night_trim_auto_mode_and_unbounded_timeout,
    scenario_display_brightness_steps_night_trim_auto_mode_and_unbounded_timeout
);

fn scenario_reverse_drm_handover_default_guest_cooperative_yield_and_150ms_timeout(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_display_power::scenario_reverse_drm_handover_default_guest_cooperative_yield_and_150ms_timeout(b);
}
conformance_test!(
    reverse_drm_handover_default_guest_cooperative_yield_and_150ms_timeout,
    scenario_reverse_drm_handover_default_guest_cooperative_yield_and_150ms_timeout
);

fn scenario_reverse_drm_opt_out_zero_interference_across_crash_and_re_enable(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_display_power::scenario_reverse_drm_opt_out_zero_interference_across_crash_and_re_enable(b);
}
conformance_test!(
    reverse_drm_opt_out_zero_interference_across_crash_and_re_enable,
    scenario_reverse_drm_opt_out_zero_interference_across_crash_and_re_enable
);

fn scenario_acc_off_shutdown_request_powerdown_ready_and_reverse_power_inhibit(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_display_power::scenario_acc_off_shutdown_request_powerdown_ready_and_reverse_power_inhibit(b);
}
conformance_test!(
    acc_off_shutdown_request_powerdown_ready_and_reverse_power_inhibit,
    scenario_acc_off_shutdown_request_powerdown_ready_and_reverse_power_inhibit
);

fn scenario_tuner_na_bounds_and_seek(b: &mut dyn ConformanceBackend) {
    scenarios_core::scenario_tuner_na_bounds_and_seek(b);
}
conformance_test!(tuner_na_bounds_and_seek, scenario_tuner_na_bounds_and_seek);

fn scenario_bluetooth_pairing_coex_override_and_unicast_flight_recorder(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_core::scenario_bluetooth_pairing_coex_override_and_unicast_flight_recorder(b);
}
conformance_test!(
    bluetooth_pairing_coex_override_and_unicast_flight_recorder,
    scenario_bluetooth_pairing_coex_override_and_unicast_flight_recorder
);

fn scenario_time_observations_multi_source_replay_invalidation_and_1975_bounds(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_core::scenario_time_observations_multi_source_replay_invalidation_and_1975_bounds(b);
}
conformance_test!(
    time_observations_multi_source_replay_invalidation_and_1975_bounds,
    scenario_time_observations_multi_source_replay_invalidation_and_1975_bounds
);

fn scenario_usb_bundle_default_non_lethal_yield_cooperative_prompt_and_preemption(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_usb_boot::scenario_usb_bundle_default_non_lethal_yield_cooperative_prompt_and_preemption(b);
}
conformance_test!(
    usb_bundle_default_non_lethal_yield_cooperative_prompt_and_preemption,
    scenario_usb_bundle_default_non_lethal_yield_cooperative_prompt_and_preemption
);

fn scenario_usb_bundle_opt_out_guest_cap_boot_ui_zero_interference_and_update_modes(
    b: &mut dyn ConformanceBackend,
) {
    scenarios_usb_boot::scenario_usb_bundle_opt_out_guest_cap_boot_ui_zero_interference_and_update_modes(b);
}
conformance_test!(
    usb_bundle_opt_out_guest_cap_boot_ui_zero_interference_and_update_modes,
    scenario_usb_bundle_opt_out_guest_cap_boot_ui_zero_interference_and_update_modes
);

fn scenario_powertrain_telemetry_merge_replay_and_steering_angle<B: ConformanceBackend>(b: &mut B) {
    scenarios_telemetry::scenario_powertrain_telemetry_merge_replay_and_steering_angle(b);
}
conformance_test!(
    powertrain_telemetry_merge_replay_and_steering_angle,
    scenario_powertrain_telemetry_merge_replay_and_steering_angle
);

fn scenario_extended_keyless_body_safety_gating_and_latched_replay<B: ConformanceBackend>(
    b: &mut B,
) {
    scenarios_telemetry::scenario_extended_keyless_body_safety_gating_and_latched_replay(b);
}
conformance_test!(
    extended_keyless_body_safety_gating_and_latched_replay,
    scenario_extended_keyless_body_safety_gating_and_latched_replay
);

fn scenario_extended_capabilities_parking_dynamics_gating_and_replay<B: ConformanceBackend>(
    b: &mut B,
) {
    scenarios_telemetry::scenario_extended_capabilities_parking_dynamics_gating_and_replay(b);
}
conformance_test!(
    extended_capabilities_parking_dynamics_gating_and_replay,
    scenario_extended_capabilities_parking_dynamics_gating_and_replay
);

fn scenario_extended_hud_status_and_vehicle_warnings_gating_and_replay<B: ConformanceBackend>(
    b: &mut B,
) {
    scenarios_telemetry::scenario_extended_hud_status_and_vehicle_warnings_gating_and_replay(b);
}
conformance_test!(
    extended_hud_status_and_vehicle_warnings_gating_and_replay,
    scenario_extended_hud_status_and_vehicle_warnings_gating_and_replay
);

fn scenario_enter_boot_menu_interlock_and_parked_handover<B: ConformanceBackend>(b: &mut B) {
    scenarios_usb_boot::scenario_enter_boot_menu_interlock_and_parked_handover(b);
}
conformance_test!(
    enter_boot_menu_interlock_and_parked_handover,
    scenario_enter_boot_menu_interlock_and_parked_handover
);

fn scenario_gnss_fix_event_nmea_tlvs_and_connect_replay<B: ConformanceBackend>(b: &mut B) {
    scenarios_telemetry::scenario_gnss_fix_event_nmea_tlvs_and_connect_replay(b);
}
conformance_test!(
    gnss_fix_event_nmea_tlvs_and_connect_replay,
    scenario_gnss_fix_event_nmea_tlvs_and_connect_replay
);

#[test]
fn mzdd_absorbs_mazda_hardware_quirks_below_api() {
    scenarios_hw_quirks::run_mzdd_absorbs_mazda_hardware_quirks_below_api();
}

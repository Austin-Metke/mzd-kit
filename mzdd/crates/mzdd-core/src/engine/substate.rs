// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain sub-state structs owned by [`super::MzdCoreEngine`].

use super::types::{DrmFailoverMode, FirstCommanderRx, DEFAULT_BT_ADAPTER_NAME};
use super::{
    WARNING_RESET_DEBOUNCE_ACTIVE_BONNET_MS, WARNING_RESET_DEBOUNCE_DEFAULT_MS,
    WARNING_SET_DEBOUNCE_ACTIVE_BONNET_MS, WARNING_SET_DEBOUNCE_CHARGING_MS,
    WARNING_SET_DEBOUNCE_DEFAULT_MS,
};
use crate::bus::AmpStatus1Snapshot;
use crate::warning_gate::WarningAllowableState;
use mzd_protocol::{
    BluetoothDevice, BodyLightingWipersEvent, CameraSignalState, GnssFixObservation,
    HudStatusEvent, KeylessDriverEvent, ParkingSensorsEvent, PowertrainTelemetry, SafetyAdasEvent,
    UsbBundleInfo, VehicleCapabilitiesEvent, VehicleClockEvent, VehicleDynamicsEvent, VehicleGear,
    VehicleWarningsEvent, VideoStandard, HUD_OWNER_NONE, HUD_TYPE_NONE, HUD_VALID_EQUIPPED,
    HUD_VALID_OWNER, HUD_VALID_TYPE, WARN_ACTIVE_BONNET, WARN_BATTERY_CHARGING,
};

/// Per-warning live-CAN Set/Reset debounce timer slot.
///
/// While `allowable` is `true`, assertions must persist continuously for `set_ms` before setting
/// `active = true`, and live-CAN clears must persist continuously for `reset_ms` before clearing
/// `active = false`. Whenever `allowable` drops to `false` (ignition off/ACC, engine stall, or
/// trim mismatch), `active` clears immediately (`0 ms`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct WarningDebounceSlot {
    pub(super) active: bool,
    pub(super) pending_set_since_ms: Option<u64>,
    pub(super) pending_reset_since_ms: Option<u64>,
    pub(super) latched_value: u8,
}

impl WarningDebounceSlot {
    pub(super) fn update(
        &mut self,
        raw_asserted: bool,
        raw_value: u8,
        allowable: bool,
        set_ms: u64,
        reset_ms: u64,
        now_ms: u64,
    ) {
        if !allowable {
            self.active = false;
            self.pending_set_since_ms = None;
            self.pending_reset_since_ms = None;
            self.latched_value = 0;
            return;
        }
        if raw_asserted {
            self.pending_reset_since_ms = None;
            self.latched_value = raw_value;
            if !self.active {
                let since = *self.pending_set_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= set_ms {
                    self.active = true;
                    self.pending_set_since_ms = None;
                }
            }
        } else {
            self.pending_set_since_ms = None;
            if !self.active {
                self.pending_reset_since_ms = None;
                self.latched_value = 0;
            } else {
                let since = *self.pending_reset_since_ms.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= reset_ms {
                    self.active = false;
                    self.pending_reset_since_ms = None;
                    self.latched_value = 0;
                }
            }
        }
    }

    #[inline]
    pub(super) fn effective_value(&self, raw_asserted: bool, raw_value: u8) -> u8 {
        if !self.active {
            0
        } else if raw_asserted {
            raw_value
        } else {
            self.latched_value
        }
    }

    #[inline]
    pub(super) fn is_pending(&self) -> bool {
        self.pending_set_since_ms.is_some() || self.pending_reset_since_ms.is_some()
    }
}

/// Complete bank of per-warning Set/Reset debounce timers across `EvtVehicleWarnings` (`0x0022`),
/// `EvtSafetyAndAdas` (`0x001B`), and `EvtBodyLightingWipers` (`0x001A`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct WarningDebounceBank {
    pub(super) vehicle_warnings: [WarningDebounceSlot; 29],
    pub(super) safety_adas_faults: [WarningDebounceSlot; 7],
    pub(super) safety_tpms_display: WarningDebounceSlot,
    pub(super) safety_tpms_lamp: WarningDebounceSlot,
    pub(super) safety_tpms_buzzer: WarningDebounceSlot,
    pub(super) body_washer_fluid: WarningDebounceSlot,
    pub(super) body_brake_fluid: WarningDebounceSlot,
    pub(super) body_headlight_fault: WarningDebounceSlot,
    pub(super) body_oil_pressure: WarningDebounceSlot,
}

impl WarningDebounceBank {
    #[inline]
    pub(super) const fn vehicle_warning_durations(bit_idx: usize) -> (u64, u64) {
        let bit = 1u64 << bit_idx;
        if bit == WARN_BATTERY_CHARGING {
            (
                WARNING_SET_DEBOUNCE_CHARGING_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
            )
        } else if bit == WARN_ACTIVE_BONNET {
            (
                WARNING_SET_DEBOUNCE_ACTIVE_BONNET_MS,
                WARNING_RESET_DEBOUNCE_ACTIVE_BONNET_MS,
            )
        } else {
            (
                WARNING_SET_DEBOUNCE_DEFAULT_MS,
                WARNING_RESET_DEBOUNCE_DEFAULT_MS,
            )
        }
    }

    pub(super) fn has_pending_timers(&self) -> bool {
        self.vehicle_warnings
            .iter()
            .any(WarningDebounceSlot::is_pending)
            || self
                .safety_adas_faults
                .iter()
                .any(WarningDebounceSlot::is_pending)
            || self.safety_tpms_display.is_pending()
            || self.safety_tpms_lamp.is_pending()
            || self.safety_tpms_buzzer.is_pending()
            || self.body_washer_fluid.is_pending()
            || self.body_brake_fluid.is_pending()
            || self.body_headlight_fault.is_pending()
            || self.body_oil_pressure.is_pending()
    }

    pub(super) fn clear_vehicle_warnings(&mut self) {
        self.vehicle_warnings = [WarningDebounceSlot::default(); 29];
    }

    pub(super) fn clear_safety_adas(&mut self) {
        self.safety_adas_faults = [WarningDebounceSlot::default(); 7];
        self.safety_tpms_display = WarningDebounceSlot::default();
        self.safety_tpms_lamp = WarningDebounceSlot::default();
        self.safety_tpms_buzzer = WarningDebounceSlot::default();
    }

    pub(super) fn clear_body_faults(&mut self) {
        self.body_washer_fluid = WarningDebounceSlot::default();
        self.body_brake_fluid = WarningDebounceSlot::default();
        self.body_headlight_fault = WarningDebounceSlot::default();
        self.body_oil_pressure = WarningDebounceSlot::default();
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct RearFogSources {
    pub(super) from_0101: bool,
    pub(super) from_0122: bool,
}

impl RearFogSources {
    #[inline]
    pub(super) const fn any(self) -> bool {
        self.from_0101 || self.from_0122
    }
}

pub(super) struct VehicleTelemetryState {
    pub(super) bus_last_rx_ms: Option<u64>,
    pub(super) speed_kph_x10: u16,
    pub(super) steering_deg_x10: i16,
    pub(super) gear: VehicleGear,
    pub(super) parking_brake: bool,
    pub(super) powertrain: PowertrainTelemetry,
    pub(super) keyless_driver: KeylessDriverEvent,
    pub(super) vehicle_clock: VehicleClockEvent,
    pub(super) last_emitted_vehicle_clock: Option<VehicleClockEvent>,
    pub(super) last_vehicle_clock_emit_ms: Option<u64>,
    pub(super) last_vehicle_clock_grt: Option<(u32, u64)>,
    pub(super) last_vehicle_clock_ig: Option<(u16, u64)>,
    pub(super) last_global_real_time_ds: Option<(u32, u64)>,
    pub(super) vehicle_capabilities: VehicleCapabilitiesEvent,
    pub(super) parking_sensors: ParkingSensorsEvent,
    pub(super) vehicle_dynamics: VehicleDynamicsEvent,
    pub(super) last_emitted_vehicle_dynamics: Option<VehicleDynamicsEvent>,
    pub(super) last_vehicle_dynamics_emit_ms: Option<u64>,
    pub(super) vehicle_dynamics_ever_valid_mask: u32,
    pub(super) last_gnss_fix: Option<GnssFixObservation>,
    pub(super) ieloop_equipped: Option<bool>,
}

impl VehicleTelemetryState {
    pub(super) fn new(ieloop_equipped: Option<bool>) -> Self {
        Self {
            bus_last_rx_ms: None,
            speed_kph_x10: 0,
            steering_deg_x10: 0,
            gear: VehicleGear::Park,
            parking_brake: true,
            powertrain: PowertrainTelemetry::default(),
            keyless_driver: KeylessDriverEvent::default(),
            vehicle_clock: VehicleClockEvent::default(),
            last_emitted_vehicle_clock: None,
            last_vehicle_clock_emit_ms: None,
            last_vehicle_clock_grt: None,
            last_vehicle_clock_ig: None,
            last_global_real_time_ds: None,
            vehicle_capabilities: VehicleCapabilitiesEvent::default(),
            parking_sensors: ParkingSensorsEvent::default(),
            vehicle_dynamics: VehicleDynamicsEvent::default(),
            last_emitted_vehicle_dynamics: None,
            last_vehicle_dynamics_emit_ms: None,
            vehicle_dynamics_ever_valid_mask: 0,
            last_gnss_fix: None,
            ieloop_equipped,
        }
    }
}

#[derive(Default)]
pub(super) struct BodySafetyState {
    pub(super) body_lighting_wipers: BodyLightingWipersEvent,
    pub(super) body_washer_fluid_raw: u8,
    pub(super) body_brake_fluid_raw: u8,
    pub(super) body_headlight_fault_raw: bool,
    pub(super) body_oil_pressure_raw: u8,
    pub(super) body_washer_fluid_sim: u8,
    pub(super) body_brake_fluid_sim: u8,
    pub(super) body_headlight_fault_sim: bool,
    pub(super) body_oil_pressure_sim: u8,
    pub(super) body_sim_source_mask: u32,
    pub(super) rear_fog: RearFogSources,
    pub(super) safety_adas: SafetyAdasEvent,
    pub(super) safety_adas_raw_faults: u8,
    pub(super) safety_adas_sim_faults: u8,
    pub(super) safety_adas_sim_source_mask: u32,
    pub(super) safety_tpms_display_raw: u8,
    pub(super) safety_tpms_display_sim: u8,
    pub(super) safety_tpms_lamp_raw: u8,
    pub(super) safety_tpms_lamp_sim: u8,
    pub(super) safety_tpms_buzzer_raw: u8,
    pub(super) safety_tpms_buzzer_sim: u8,
    pub(super) safety_scbs_on_off: Option<bool>,
    pub(super) safety_ica_type: Option<u8>,
}

pub(super) struct WarningState {
    pub(super) vehicle_warnings: VehicleWarningsEvent,
    pub(super) vehicle_warnings_raw: VehicleWarningsEvent,
    pub(super) vehicle_warnings_sim: VehicleWarningsEvent,
    pub(super) vehicle_warnings_sim_override_mask: u32,
    pub(super) vwm_allow: WarningAllowableState,
    pub(super) vwm_debounce: WarningDebounceBank,
    pub(super) last_logged_vwm_allow: (Option<u8>, bool, bool),
    pub(super) last_logged_warn_0022: (u64, u8, u8, u8),
    pub(super) last_logged_warn_001b: (u8, u8, u8, u8),
    pub(super) last_logged_warn_001a: (bool, u8, u8, u8),
}

impl WarningState {
    pub(super) fn new(acc_on: bool, ieloop_equipped: Option<bool>) -> Self {
        let mut vwm_allow = WarningAllowableState::new(acc_on);
        if ieloop_equipped == Some(true) {
            vwm_allow.regen_type = Some(2);
        }
        Self {
            vehicle_warnings: VehicleWarningsEvent::default(),
            vehicle_warnings_raw: VehicleWarningsEvent::default(),
            vehicle_warnings_sim: VehicleWarningsEvent::default(),
            vehicle_warnings_sim_override_mask: 0,
            vwm_allow,
            vwm_debounce: WarningDebounceBank::default(),
            last_logged_vwm_allow: (None, false, false),
            last_logged_warn_0022: (0, 0, 0, 0),
            last_logged_warn_001b: (0, 0, 0, 0),
            last_logged_warn_001a: (false, 0, 0, 0),
        }
    }
}

pub(super) struct HudEngineState {
    pub(super) status: HudStatusEvent,
    pub(super) type_sim_override: Option<u8>,
    pub(super) tsr_mode: Option<u8>,
    pub(super) tsr_status: Option<u8>,
    pub(super) nav_owner_client_id: Option<u64>,
    pub(super) equipped: Option<bool>,
    pub(super) active: Option<bool>,
    pub(super) hud_type: Option<u8>,
    pub(super) version_status: Option<u8>,
    pub(super) dist_unit_cfg: Option<u8>,
    pub(super) hw_logged: bool,
}

impl HudEngineState {
    pub(super) fn new(equipped: Option<bool>) -> Self {
        let mut status = HudStatusEvent::default();
        if let Some(eq) = equipped {
            status.valid_mask |= HUD_VALID_EQUIPPED | HUD_VALID_OWNER;
            status.equipped = u8::from(eq);
            status.owner = HUD_OWNER_NONE;
            if !eq {
                status.valid_mask |= HUD_VALID_TYPE;
                status.hud_type = HUD_TYPE_NONE;
            }
        }
        Self {
            status,
            type_sim_override: None,
            tsr_mode: None,
            tsr_status: None,
            nav_owner_client_id: None,
            equipped,
            active: None,
            hud_type: None,
            version_status: None,
            dist_unit_cfg: None,
            hw_logged: false,
        }
    }
}

pub(super) struct CameraRuntimeState {
    pub(super) signal: CameraSignalState,
    /// Persisted & RAM-latched once `CameraSignalState::Locked` is ever observed so
    /// `CameraPowerPolicy` keeps the 6 V rear camera rail warm `< 15 km/h` across
    /// `IDLE_STREAMOFF` (`cam_signal: Locked -> Unknown`) and across reboots.
    pub(super) ever_detected: bool,
    pub(super) standard: VideoStandard,
    pub(super) power_good: bool,
}

impl CameraRuntimeState {
    pub(super) fn new(ever_detected: bool) -> Self {
        Self {
            signal: CameraSignalState::Unknown,
            ever_detected,
            standard: VideoStandard::Ntsc,
            power_good: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BtAvailability {
    Bootstrapping,
    Ready,
    WorkerUnavailable,
}

pub(super) struct BluetoothState {
    pub(super) adapter_name: String,
    pub(super) discoverable: bool,
    pub(super) pairable: bool,
    pub(super) availability: BtAvailability,
    pub(super) remaining_s: u16,
    pub(super) pairing_deadline_ms: Option<u64>,
    pub(super) pairing_pending_deadline_ms: Option<u64>,
    pub(super) devices: Vec<BluetoothDevice>,
    pub(super) fault: Option<String>,
    pub(super) ssp_active: Option<(String, String, u32)>,
}

impl BluetoothState {
    pub(super) fn new(raw_name: &str, sim_ready: bool) -> Self {
        let trimmed = raw_name.trim();
        let adapter_name = if trimmed.is_empty() {
            DEFAULT_BT_ADAPTER_NAME.to_string()
        } else {
            trimmed.to_string()
        };
        Self {
            adapter_name,
            discoverable: false,
            pairable: false,
            availability: if sim_ready {
                BtAvailability::Ready
            } else {
                BtAvailability::Bootstrapping
            },
            remaining_s: 0,
            pairing_deadline_ms: None,
            pairing_pending_deadline_ms: None,
            devices: Vec::new(),
            fault: None,
            ssp_active: None,
        }
    }
}

#[derive(Default)]
pub(super) struct RadioCoexState {
    pub(super) requested_wifi_priority: bool,
    pub(super) effective_wifi_priority: bool,
}

#[derive(Default)]
pub(super) struct GuestOptOutCaps {
    /// Persistent `CAP_REVERSE_RENDER = 1` opt-out: once set by `CmdGuestReady`, survives Guest
    /// crash/disconnect for true zero DRM interference until an explicit `CmdGuestReady` clears it.
    pub(super) reverse_render: bool,
    /// Persistent `GUEST_CAP_BOOT_UI = 1` opt-out: Guest renders its own USB OS bundle prompt
    /// from `EvtUsbBundleReady` with zero DRM interference from Layer 1.
    pub(super) boot_ui: bool,
}

#[derive(Default)]
pub(super) struct DrmRuntimeState {
    pub(super) guest_drm_yielded: bool,
    pub(super) yield_deadline_ms: Option<u64>,
    pub(super) boot_prompt_yield_deadline_ms: Option<u64>,
    pub(super) boot_menu_yield_deadline_ms: Option<u64>,
    pub(super) boot_menu_drm_active: bool,
    pub(super) consec_crashes_without_ready: u8,
    pub(super) mode: DrmFailoverMode,
}

pub(super) struct GuestSessionState {
    pub(super) boot_phase: u8,
    pub(super) hal_ready: bool,
    pub(super) wdi_seq: u32,
    pub(super) connected_count: usize,
    pub(super) input_client_count: usize,
    pub(super) first_commander_rx: Option<FirstCommanderRx>,
    pub(super) primary_guest_id: Option<u64>,
    pub(super) primary_guest_pid: Option<libc::pid_t>,
    pub(super) backlight_scale_owner_id: Option<u64>,
    pub(super) guest_ready: bool,
    pub(super) opt_out: GuestOptOutCaps,
    pub(super) last_heartbeat_ms: Option<u64>,
    pub(super) usb_bundle: Option<UsbBundleInfo>,
    pub(super) dismissed_bundle_key: Option<String>,
    pub(super) last_effective_reverse: bool,
    pub(super) sim_input_seq: u32,
}

impl GuestSessionState {
    pub(super) fn new(init_rev: bool) -> Self {
        Self {
            boot_phase: 0,
            hal_ready: false,
            wdi_seq: 0,
            connected_count: 0,
            input_client_count: 0,
            first_commander_rx: None,
            primary_guest_id: None,
            primary_guest_pid: None,
            backlight_scale_owner_id: None,
            guest_ready: false,
            opt_out: GuestOptOutCaps::default(),
            last_heartbeat_ms: None,
            usb_bundle: None,
            dismissed_bundle_key: None,
            last_effective_reverse: init_rev,
            sim_input_seq: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct AudioAuxState {
    pub(super) amp_trim_logged: bool,
    pub(super) deferred_amp_status1: Option<AmpStatus1Snapshot>,
}

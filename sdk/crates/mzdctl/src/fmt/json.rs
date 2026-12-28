// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC-8259 JSON formatters for `mzdctl` frames, ACKs, and input events.

use super::json_telemetry::{
    format_body_lighting_json, format_energy_economy_json, format_gnss_fix_json,
    format_hud_status_json, format_keyless_driver_json, format_maintenance_json,
    format_parking_sensors_json, format_powertrain_json, format_safety_adas_json,
    format_time_observation_json, format_usb_bundle_json, format_vehicle_capabilities_json,
    format_vehicle_clock_json, format_vehicle_dynamics_json, format_vehicle_warnings_json,
};
use super::{
    ack_status_name, band_name, camera_sig_name, car_key_name, display_power_mode_name,
    eq_param_name, format_bt_bonded_json, format_bt_pairing_ended_json, gear_name, ignition_name,
    interlock_name, json_escape, opt_json_str, opt_num, phase_name, power_phase_name, region_name,
    reverse_src_name, shutdown_reason_name, storage_name, stream_name, video_std_name,
    volume_origin_name, yield_reason_name,
};
use mzd_protocol::{
    AudioEqParam, AudioStream, BluetoothDevice, DisplayPowerMode, GuestStorageBacking, HalAck,
    HalEvent, HalFrame, IgnitionState, InputKind, InterlockBlock, MzdInputEvent, PowerPhase,
    RadioBand, RotaryId, VehicleGear, VehicleSettingValue, VolumeUiEvent,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub fn format_ack_json(id: u32, ack: &HalAck) -> String {
    format!(
        "{{\"source\":\"hal\",\"type\":\"ack\",\"id\":{id},\"status\":{},\"persisted\":{},\"detail\":{}}}",
        json_escape(ack_status_name(ack.status)),
        ack.persisted,
        json_escape(&ack.detail)
    )
}

pub fn format_input_event_json(ev: &MzdInputEvent) -> String {
    match InputKind::try_from(ev.kind) {
        Ok(InputKind::Rotary) => {
            let id = match RotaryId::try_from(ev.code) {
                Ok(RotaryId::Commander) => "commander",
                Ok(RotaryId::Volume) => "volume",
                Err(_) => "unknown",
            };
            format!(
                "{{\"source\":\"input\",\"kind\":\"rotary\",\"id\":{},\"delta\":{},\"ts_ms\":{},\"seq\":{},\"flags\":{}}}",
                json_escape(id),
                ev.x,
                ev.ts_ms,
                ev.seq,
                ev.flags
            )
        }
        Ok(InputKind::Button) => format!(
            "{{\"source\":\"input\",\"kind\":\"button\",\"key\":{},\"phase\":{},\"ts_ms\":{},\"seq\":{},\"flags\":{}}}",
            json_escape(car_key_name(ev.code)),
            json_escape(phase_name(ev.phase)),
            ev.ts_ms,
            ev.seq,
            ev.flags
        ),
        Ok(InputKind::Touch) => format!(
            "{{\"source\":\"input\",\"kind\":\"touch\",\"slot\":{},\"phase\":{},\"x\":{},\"y\":{},\"ts_ms\":{},\"seq\":{},\"flags\":{}}}",
            ev.code,
            json_escape(phase_name(ev.phase)),
            ev.x,
            ev.y,
            ev.ts_ms,
            ev.seq,
            ev.flags
        ),
        Err(k) => format!(
            "{{\"source\":\"input\",\"kind\":\"unknown\",\"kind_raw\":{},\"code\":{},\"phase\":{},\"x\":{},\"y\":{},\"ts_ms\":{},\"seq\":{},\"flags\":{}}}",
            k, ev.code, ev.phase, ev.x, ev.y, ev.ts_ms, ev.seq, ev.flags
        ),
    }
}

pub fn format_hal_frame_json(frame: &HalFrame) -> String {
    match frame {
        HalFrame::Hello(h) => format!(
            "{{\"source\":\"hal\",\"type\":\"hello\",\"board_id\":{},\"region\":{},\"display\":[{},{}],\"max_volume\":{},\"bose_amp\":{},\"has_hud\":{},\"has_backup_camera\":{},\"has_carplay\":{},\"has_tuner\":{},\"boot1_bytes\":{},\"verified_eq_mask\":{},\"verified_bcm_mask\":{},\"storage_backing\":{},\"storage_path\":{},\"storage_quota_bytes\":{}}}",
            json_escape(&h.board_id),
            json_escape(region_name(h.region)),
            h.display[0],
            h.display[1],
            h.max_volume,
            h.bose_amp,
            h.has_hud,
            h.has_backup_camera,
            h.has_carplay,
            h.has_tuner,
            h.boot1_bytes,
            h.verified_eq_mask,
            h.verified_bcm_mask,
            json_escape(storage_name(h.guest_storage.backing)),
            json_escape(&h.guest_storage.path),
            h.guest_storage.quota_bytes
        ),
        HalFrame::Ack { id, ack } => format_ack_json(*id, ack),
        HalFrame::Command { id, want_ack, cmd } => format!(
            "{{\"source\":\"hal\",\"type\":\"command\",\"id\":{id},\"want_ack\":{want_ack},\"detail\":{}}}",
            json_escape(&format!("{cmd:?}"))
        ),
        HalFrame::Event(ev) => format_hal_event_json(ev),
    }
}

fn format_audio_json(
    streams: (AudioStream, AudioStream),
    vols: (u8, u8, u8, u8, u8),
    flags: (bool, bool, bool, bool),
    eq: &BTreeMap<AudioEqParam, i8>,
) -> String {
    let (active_stream, latched_stream) = streams;
    let (volume, media_volume, nav_volume, call_volume, max_volume) = vols;
    let (muted, ducked, mic_enabled, bose_amp) = flags;
    let mut eq_json = String::from("{");
    for (idx, (k, v)) in eq.iter().enumerate() {
        if idx > 0 {
            eq_json.push(',');
        }
        let _ = write!(eq_json, "{}:{v}", json_escape(eq_param_name(*k)));
    }
    eq_json.push('}');
    format!(
        "{{\"source\":\"hal\",\"type\":\"audio\",\"active_stream\":{},\"latched_stream\":{},\"volume\":{volume},\"media_volume\":{media_volume},\"nav_volume\":{nav_volume},\"call_volume\":{call_volume},\"max_volume\":{max_volume},\"muted\":{muted},\"ducked\":{ducked},\"mic_enabled\":{mic_enabled},\"bose_amp\":{bose_amp},\"eq\":{eq_json}}}",
        json_escape(stream_name(active_stream as u8)),
        json_escape(stream_name(latched_stream as u8)),
    )
}

fn format_display_json(
    backlight_pct: u8,
    scrim_alpha: u8,
    flags: (bool, bool, bool, bool),
    last_wake: &Option<String>,
) -> String {
    let (night_mode, screen_off, drm_failover, reverse_override) = flags;
    format!(
        "{{\"source\":\"hal\",\"type\":\"display\",\"backlight_pct\":{backlight_pct},\"scrim_alpha\":{scrim_alpha},\"night_mode\":{night_mode},\"screen_off\":{screen_off},\"drm_failover\":{drm_failover},\"reverse_override\":{reverse_override},\"last_wake\":{}}}",
        opt_json_str(last_wake)
    )
}

fn format_power_json(
    acc_on: bool,
    ignition: IgnitionState,
    battery_mv: Option<u16>,
    flags: (bool, bool, bool, bool, bool),
    power_phase: PowerPhase,
    display_power_mode: DisplayPowerMode,
) -> String {
    let (prewake_active, stealth_dark, quiescing, power_hold_active, battery_fresh) = flags;
    format!(
        "{{\"source\":\"hal\",\"type\":\"power\",\"acc_on\":{acc_on},\"ignition\":{},\"battery_mv\":{},\"battery_fresh\":{battery_fresh},\"power_hold_active\":{power_hold_active},\"power_phase\":{},\"display_power_mode\":{},\"prewake_active\":{prewake_active},\"stealth_dark\":{stealth_dark},\"quiescing\":{quiescing}}}",
        json_escape(ignition_name(ignition as u8)),
        opt_num(battery_mv),
        json_escape(power_phase_name(power_phase)),
        json_escape(display_power_mode_name(display_power_mode))
    )
}

fn format_vehicle_json(
    speed_kph_x10: u16,
    gear: VehicleGear,
    parking_brake: bool,
    steering_deg_x10: i16,
    night_mode: bool,
    dimmer_level: u8,
) -> String {
    format!(
        "{{\"source\":\"hal\",\"type\":\"vehicle\",\"speed_kph_x10\":{speed_kph_x10},\"gear\":{},\"parking_brake\":{parking_brake},\"steering_deg_x10\":{steering_deg_x10},\"night_mode\":{night_mode},\"dimmer_level\":{dimmer_level}}}",
        json_escape(gear_name(gear as u8))
    )
}

fn format_tuner_json(
    band: RadioBand,
    freq_khz: u32,
    text_meta: (&Option<String>, &Option<String>, &Option<String>),
    stereo: bool,
    signal: u8,
    hd_subchannel: Option<u8>,
) -> String {
    let (station, radio_text, pty) = text_meta;
    format!(
        "{{\"source\":\"hal\",\"type\":\"tuner\",\"band\":{},\"freq_khz\":{freq_khz},\"station\":{},\"radio_text\":{},\"pty\":{},\"stereo\":{stereo},\"signal\":{signal},\"hd_subchannel\":{}}}",
        json_escape(band_name(band)),
        opt_json_str(station),
        opt_json_str(radio_text),
        opt_json_str(pty),
        opt_num(hd_subchannel)
    )
}

fn format_bluetooth_json(
    adapter_name: &str,
    flags: (bool, bool, bool),
    remaining_s: u16,
    devices: &[BluetoothDevice],
    fault: &Option<String>,
) -> String {
    let (discoverable, pairable, bt_ready) = flags;
    let mut devs = String::from("[");
    for (idx, d) in devices.iter().enumerate() {
        if idx > 0 {
            devs.push(',');
        }
        let _ = write!(
            devs,
            "{{\"address\":{},\"name\":{},\"connected\":{},\"connecting\":{}}}",
            json_escape(&d.address),
            json_escape(&d.name),
            d.connected,
            d.connecting
        );
    }
    devs.push(']');
    format!(
        "{{\"source\":\"hal\",\"type\":\"bluetooth\",\"adapter_name\":{},\"bt_ready\":{bt_ready},\"discoverable\":{discoverable},\"remaining_s\":{remaining_s},\"pairable\":{pairable},\"devices\":{devs},\"fault\":{}}}",
        json_escape(adapter_name),
        opt_json_str(fault)
    )
}

fn format_lifecycle_json(
    storage: GuestStorageBacking,
    flags: (bool, bool, bool, bool),
    interlock_block: InterlockBlock,
) -> String {
    let (can_reboot_stock, can_uninstall, usb_update_ready, first_boot_notice) = flags;
    format!(
        "{{\"source\":\"hal\",\"type\":\"lifecycle\",\"storage\":{},\"can_reboot_stock\":{can_reboot_stock},\"can_uninstall\":{can_uninstall},\"usb_update_ready\":{usb_update_ready},\"first_boot_notice\":{first_boot_notice},\"interlock_block\":{}}}",
        json_escape(storage_name(storage)),
        json_escape(interlock_name(interlock_block))
    )
}

fn format_volume_ui_json(ui: &VolumeUiEvent) -> String {
    format!(
        "{{\"source\":\"hal\",\"type\":\"volume_ui\",\"display_stream\":{},\"latched_stream\":{},\"level\":{},\"max_level\":{},\"music_muted\":{},\"user_initiated\":{},\"event_origin\":{}}}",
        json_escape(stream_name(ui.display_stream as u8)),
        json_escape(stream_name(ui.latched_stream as u8)),
        ui.level,
        ui.max_level,
        ui.music_muted,
        ui.user_initiated,
        json_escape(volume_origin_name(ui.event_origin))
    )
}

fn format_vehicle_setting_json(key_id: u16, key: &str, value: VehicleSettingValue) -> String {
    let v = match value {
        VehicleSettingValue::Bool(b) => b.to_string(),
        VehicleSettingValue::Int(i) => i.to_string(),
    };
    format!(
        "{{\"source\":\"hal\",\"type\":\"vehicle_setting\",\"key_id\":{key_id},\"key\":{},\"value\":{v}}}",
        json_escape(key)
    )
}

fn format_flight_recorder_json(
    chunk_index: u16,
    total_chunks: u16,
    total_entries: u32,
    dropped_entries: u32,
    text: &str,
) -> String {
    format!(
        "{{\"source\":\"hal\",\"type\":\"flight_recorder\",\"chunk_index\":{chunk_index},\"total_chunks\":{total_chunks},\"total_entries\":{total_entries},\"dropped_entries\":{dropped_entries},\"text\":{}}}",
        json_escape(text)
    )
}

fn format_core_event_json(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Reverse { engaged, source } => format!(
            "{{\"source\":\"hal\",\"type\":\"reverse\",\"engaged\":{engaged},\"reverse_source\":{}}}",
            json_escape(reverse_src_name(*source))
        ),
        HalEvent::Camera {
            signal,
            standard,
            power_good,
        } => format!(
            "{{\"source\":\"hal\",\"type\":\"camera\",\"signal\":{},\"standard\":{},\"power_good\":{power_good}}}",
            json_escape(camera_sig_name(*signal as u8)),
            json_escape(video_std_name(*standard))
        ),
        HalEvent::Audio {
            active_stream,
            latched_stream,
            volume,
            media_volume,
            nav_volume,
            call_volume,
            max_volume,
            muted,
            ducked,
            mic_enabled,
            bose_amp,
            eq,
        } => format_audio_json(
            (*active_stream, *latched_stream),
            (
                *volume,
                *media_volume,
                *nav_volume,
                *call_volume,
                *max_volume,
            ),
            (*muted, *ducked, *mic_enabled, *bose_amp),
            eq,
        ),
        HalEvent::Display {
            backlight_pct,
            scrim_alpha,
            night_mode,
            screen_off,
            drm_failover,
            reverse_override,
            last_wake,
        } => format_display_json(
            *backlight_pct,
            *scrim_alpha,
            (*night_mode, *screen_off, *drm_failover, *reverse_override),
            last_wake,
        ),
        HalEvent::Power {
            acc_on,
            ignition,
            battery_mv,
            prewake_active,
            stealth_dark,
            quiescing,
            power_hold_active,
            battery_fresh,
            power_phase,
            display_power_mode,
        } => format_power_json(
            *acc_on,
            *ignition,
            *battery_mv,
            (
                *prewake_active,
                *stealth_dark,
                *quiescing,
                *power_hold_active,
                *battery_fresh,
            ),
            *power_phase,
            *display_power_mode,
        ),
        HalEvent::DoorUnlockWake => "{\"source\":\"hal\",\"type\":\"door_unlock_wake\"}".into(),
        HalEvent::ShutdownRequested {
            reason,
            deadline_ms,
        } => format!(
            "{{\"source\":\"hal\",\"type\":\"shutdown_requested\",\"reason\":{},\"deadline_ms\":{deadline_ms}}}",
            json_escape(shutdown_reason_name(*reason))
        ),
        HalEvent::WatchdogHeartbeat { seq, uptime_ms } => format!(
            "{{\"source\":\"hal\",\"type\":\"watchdog_heartbeat\",\"seq\":{seq},\"uptime_ms\":{uptime_ms}}}"
        ),
        _ => unreachable!("non-core event passed to format_core_event_json"),
    }
}

fn format_media_bt_event_json(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Vehicle {
            speed_kph_x10,
            gear,
            parking_brake,
            steering_deg_x10,
            night_mode,
            dimmer_level,
        } => format_vehicle_json(
            *speed_kph_x10,
            *gear,
            *parking_brake,
            *steering_deg_x10,
            *night_mode,
            *dimmer_level,
        ),
        HalEvent::Tuner {
            band,
            freq_khz,
            station,
            radio_text,
            pty,
            stereo,
            signal,
            hd_subchannel,
        } => format_tuner_json(
            *band,
            *freq_khz,
            (station, radio_text, pty),
            *stereo,
            *signal,
            *hd_subchannel,
        ),
        HalEvent::Bluetooth {
            adapter_name,
            discoverable,
            remaining_s,
            pairable,
            bt_ready,
            devices,
            fault,
        } => format_bluetooth_json(
            adapter_name,
            (*discoverable, *pairable, *bt_ready),
            *remaining_s,
            devices,
            fault,
        ),
        HalEvent::BtSspRequest {
            address,
            name,
            passkey,
        } => format!(
            "{{\"source\":\"hal\",\"type\":\"bt_ssp_request\",\"address\":{},\"name\":{},\"passkey\":{passkey}}}",
            json_escape(address),
            json_escape(name)
        ),
        HalEvent::BtSspCleared => "{\"source\":\"hal\",\"type\":\"bt_ssp_cleared\"}".into(),
        HalEvent::BtDeviceBonded {
            mac,
            name,
            connected,
            repaired,
        } => format_bt_bonded_json(mac, name, *connected, *repaired),
        HalEvent::BtPairingEnded { reason } => format_bt_pairing_ended_json(*reason),
        HalEvent::VehicleSetting { key_id, key, value } => {
            format_vehicle_setting_json(*key_id as u16, key, *value)
        }
        _ => unreachable!("non-media/BT event passed to format_media_bt_event_json"),
    }
}

fn format_lifecycle_event_json(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Lifecycle {
            storage,
            can_reboot_stock,
            can_uninstall,
            usb_update_ready,
            first_boot_notice,
            interlock_block,
        } => format_lifecycle_json(
            *storage,
            (
                *can_reboot_stock,
                *can_uninstall,
                *usb_update_ready,
                *first_boot_notice,
            ),
            *interlock_block,
        ),
        HalEvent::VolumeUi(ui) => format_volume_ui_json(ui),
        HalEvent::YieldDrmMaster {
            reason,
            deadline_ms,
        } => format!(
            "{{\"source\":\"hal\",\"type\":\"yield_drm_master\",\"reason\":{},\"deadline_ms\":{deadline_ms}}}",
            json_escape(yield_reason_name(*reason))
        ),
        HalEvent::FlightRecorder {
            chunk_index,
            total_chunks,
            total_entries,
            dropped_entries,
            text,
        } => format_flight_recorder_json(
            *chunk_index,
            *total_chunks,
            *total_entries,
            *dropped_entries,
            text,
        ),
        _ => unreachable!("non-lifecycle event passed to format_lifecycle_event_json"),
    }
}

fn format_hal_event_json(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Reverse { .. }
        | HalEvent::Camera { .. }
        | HalEvent::Audio { .. }
        | HalEvent::Display { .. }
        | HalEvent::Power { .. }
        | HalEvent::DoorUnlockWake
        | HalEvent::ShutdownRequested { .. }
        | HalEvent::WatchdogHeartbeat { .. } => format_core_event_json(ev),
        HalEvent::Vehicle { .. }
        | HalEvent::Tuner { .. }
        | HalEvent::Bluetooth { .. }
        | HalEvent::BtSspRequest { .. }
        | HalEvent::BtSspCleared
        | HalEvent::BtDeviceBonded { .. }
        | HalEvent::BtPairingEnded { .. }
        | HalEvent::VehicleSetting { .. } => format_media_bt_event_json(ev),
        HalEvent::Lifecycle { .. }
        | HalEvent::VolumeUi(_)
        | HalEvent::YieldDrmMaster { .. }
        | HalEvent::FlightRecorder { .. } => format_lifecycle_event_json(ev),
        HalEvent::TimeObservation(obs) => format_time_observation_json(obs),
        HalEvent::UsbBundleReady(b) => format_usb_bundle_json(b),
        HalEvent::Powertrain(pt) => format_powertrain_json(pt),
        HalEvent::GnssFix(fix) => format_gnss_fix_json(fix),
        HalEvent::EnergyEconomy(eem) => format_energy_economy_json(eem),
        HalEvent::Maintenance(m) => format_maintenance_json(m),
        HalEvent::KeylessAndDriver(k) => format_keyless_driver_json(k),
        HalEvent::BodyLightingWipers(b) => format_body_lighting_json(b),
        HalEvent::SafetyAndAdas(s) => format_safety_adas_json(s),
        HalEvent::VehicleClock(vc) => format_vehicle_clock_json(vc),
        HalEvent::VehicleCapabilities(c) => format_vehicle_capabilities_json(c),
        HalEvent::ParkingSensors(p) => format_parking_sensors_json(p),
        HalEvent::VehicleDynamics(d) => format_vehicle_dynamics_json(d),
        HalEvent::HudStatus(h) => format_hud_status_json(h),
        HalEvent::VehicleWarnings(w) => format_vehicle_warnings_json(w),
    }
}

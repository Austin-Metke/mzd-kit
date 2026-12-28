// SPDX-License-Identifier: GPL-3.0-or-later
//! Human-readable text formatters for `mzdctl` frames, ACKs, and input events.

use super::text_telemetry::{
    format_body_lighting_text, format_energy_economy_text, format_gnss_fix_text,
    format_hud_status_text, format_keyless_driver_text, format_maintenance_text,
    format_parking_sensors_text, format_powertrain_text, format_safety_adas_text,
    format_time_observation_text, format_usb_bundle_text, format_vehicle_capabilities_text,
    format_vehicle_clock_text, format_vehicle_dynamics_text, format_vehicle_warnings_text,
};
use super::{
    ack_status_name, band_name, camera_sig_name, car_key_name, display_power_mode_name,
    eq_param_name, format_bt_bonded_text, format_bt_pairing_ended_text, gear_name, ignition_name,
    interlock_name, phase_name, power_phase_name, region_name, reverse_src_name,
    shutdown_reason_name, storage_name, stream_name, video_std_name, volume_origin_name,
    yield_reason_name,
};
use mzd_protocol::{
    AudioEqParam, AudioStream, BluetoothDevice, DisplayPowerMode, GuestStorageBacking, HalAck,
    HalEvent, HalFrame, HalHello, IgnitionState, InputKind, InterlockBlock, MzdInputEvent,
    PowerPhase, RadioBand, RotaryId, VehicleGear, VehicleSettingValue, VolumeUiEvent,
    INPUT_FLAG_REPEAT, INPUT_FLAG_REVERSE_ACTIVE, INPUT_FLAG_SIM, INPUT_FLAG_STEALTH_DARK,
    INPUT_FLAG_WAKE_CONSUMED,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub fn format_ack_text(id: u32, ack: &HalAck) -> String {
    let status = ack_status_name(ack.status);
    let persisted = if ack.persisted { " persisted" } else { "" };
    if ack.detail.is_empty() {
        format!("ack id={id} status={status}{persisted}")
    } else {
        format!(
            "ack id={id} status={status}{persisted} detail={}",
            ack.detail
        )
    }
}

pub fn format_input_event_text(ev: &MzdInputEvent) -> String {
    let mut flags = Vec::new();
    if (ev.flags & INPUT_FLAG_SIM) != 0 {
        flags.push("sim");
    }
    if (ev.flags & INPUT_FLAG_REPEAT) != 0 {
        flags.push("repeat");
    }
    if (ev.flags & INPUT_FLAG_WAKE_CONSUMED) != 0 {
        flags.push("wake");
    }
    if (ev.flags & INPUT_FLAG_REVERSE_ACTIVE) != 0 {
        flags.push("rev");
    }
    if (ev.flags & INPUT_FLAG_STEALTH_DARK) != 0 {
        flags.push("stealth");
    }
    let fstr = if flags.is_empty() {
        String::new()
    } else {
        format!(" flags=[{}]", flags.join(","))
    };

    match InputKind::try_from(ev.kind) {
        Ok(InputKind::Rotary) => {
            let id = match RotaryId::try_from(ev.code) {
                Ok(RotaryId::Commander) => "commander",
                Ok(RotaryId::Volume) => "volume",
                Err(_) => "unknown",
            };
            format!(
                "[input] seq={} ts={}ms rotary id={} delta={:+}{}",
                ev.seq, ev.ts_ms, id, ev.x, fstr
            )
        }
        Ok(InputKind::Button) => format!(
            "[input] seq={} ts={}ms button key={} phase={}{}",
            ev.seq,
            ev.ts_ms,
            car_key_name(ev.code),
            phase_name(ev.phase),
            fstr
        ),
        Ok(InputKind::Touch) => format!(
            "[input] seq={} ts={}ms touch slot={} phase={} x={} y={}{}",
            ev.seq,
            ev.ts_ms,
            ev.code,
            phase_name(ev.phase),
            ev.x,
            ev.y,
            fstr
        ),
        Err(k) => format!(
            "[input] seq={} ts={}ms unknown kind={} code={} phase={} x={} y={}{}",
            ev.seq, ev.ts_ms, k, ev.code, ev.phase, ev.x, ev.y, fstr
        ),
    }
}

pub fn format_hal_frame_text(frame: &HalFrame) -> String {
    match frame {
        HalFrame::Hello(h) => format_hello_text(h),
        HalFrame::Ack { id, ack } => format!("[hal]   {}", format_ack_text(*id, ack)),
        HalFrame::Event(ev) => format_hal_event_text(ev),
        HalFrame::Command { id, want_ack, cmd } => {
            format!("[hal]   cmd id={id} want_ack={want_ack} {cmd:?}")
        }
    }
}

fn format_hello_text(h: &HalHello) -> String {
    format!(
        "[hal]   hello board={} region={} display={}x{} max_vol={} bose={} hud={} cam={} carplay={} tuner={} boot1={}B eq_mask=0x{:X} bcm_mask=0x{:X} storage={}:{} ({}B)",
        h.board_id,
        region_name(h.region),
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
        storage_name(h.guest_storage.backing),
        h.guest_storage.path,
        h.guest_storage.quota_bytes
    )
}

fn format_audio_text(
    streams: (AudioStream, AudioStream),
    vols: (u8, u8, u8, u8, u8),
    flags: (bool, bool, bool, bool),
    eq: &BTreeMap<AudioEqParam, i8>,
) -> String {
    let (active_stream, latched_stream) = streams;
    let (volume, media_volume, nav_volume, call_volume, max_volume) = vols;
    let (muted, ducked, mic_enabled, bose_amp) = flags;
    let mut s = format!(
        "[hal]   audio vol={volume}/{max_volume} active={} latched={} media={media_volume} nav={nav_volume} call={call_volume} muted={muted} ducked={ducked} mic={mic_enabled} bose={bose_amp}",
        stream_name(active_stream as u8),
        stream_name(latched_stream as u8),
    );
    if !eq.is_empty() {
        s.push_str(" eq={");
        for (i, (k, v)) in eq.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(s, "{}={v}", eq_param_name(*k));
        }
        s.push('}');
    }
    s
}

fn format_display_text(
    backlight_pct: u8,
    scrim_alpha: u8,
    flags: (bool, bool, bool, bool),
    last_wake: Option<&str>,
) -> String {
    let (night_mode, screen_off, drm_failover, reverse_override) = flags;
    format!(
        "[hal]   display backlight={backlight_pct}% scrim={scrim_alpha} night={night_mode} screen_off={screen_off} drm_failover={drm_failover} rev_override={reverse_override} wake={}",
        last_wake.unwrap_or("-")
    )
}

fn format_power_text(
    acc_on: bool,
    ignition: IgnitionState,
    battery_mv: Option<u16>,
    flags: (bool, bool, bool, bool, bool),
    power_phase: PowerPhase,
    display_power_mode: DisplayPowerMode,
) -> String {
    let (prewake_active, stealth_dark, quiescing, power_hold_active, battery_fresh) = flags;
    format!(
        "[hal]   power acc={acc_on} ign={} batt_mv={} fresh={battery_fresh} hold={power_hold_active} phase={} display_mode={} prewake={prewake_active} stealth={stealth_dark} quiescing={quiescing}",
        ignition_name(ignition as u8),
        battery_mv
            .map(|m| m.to_string())
            .unwrap_or_else(|| "unknown".into()),
        power_phase_name(power_phase),
        display_power_mode_name(display_power_mode),
    )
}

fn format_vehicle_text(
    speed_kph_x10: u16,
    gear: VehicleGear,
    parking_brake: bool,
    steering_deg_x10: i16,
    night_mode: bool,
    dimmer_level: u8,
) -> String {
    format!(
        "[hal]   vehicle speed={:.1}kph gear={} brake={parking_brake} steer={:+.1}deg night={night_mode} dimmer={dimmer_level}",
        f32::from(speed_kph_x10) * 0.1,
        gear_name(gear as u8),
        f32::from(steering_deg_x10) * 0.1,
    )
}

fn format_tuner_text(
    band: RadioBand,
    freq_khz: u32,
    text_meta: (Option<&str>, Option<&str>, Option<&str>),
    stereo: bool,
    signal: u8,
    hd_subchannel: Option<u8>,
) -> String {
    let (station, radio_text, pty) = text_meta;
    format!(
        "[hal]   tuner band={} freq={freq_khz}kHz sig={signal} stereo={stereo} hd={} station={} text={} pty={}",
        band_name(band),
        hd_subchannel
            .map(|h| h.to_string())
            .unwrap_or_else(|| "-".into()),
        station.unwrap_or("-"),
        radio_text.unwrap_or("-"),
        pty.unwrap_or("-")
    )
}

fn format_bluetooth_text(
    adapter_name: &str,
    flags: (bool, bool, bool),
    remaining_s: u16,
    devices: &[BluetoothDevice],
    fault: Option<&str>,
) -> String {
    let (discoverable, pairable, bt_ready) = flags;
    format!(
        "[hal]   bluetooth adapter={adapter_name} ready={bt_ready} disc={discoverable}({remaining_s}s) pair={pairable} devices={} fault={}",
        devices.len(),
        fault.unwrap_or("-")
    )
}

fn format_lifecycle_text(
    storage: GuestStorageBacking,
    flags: (bool, bool, bool, bool),
    interlock_block: InterlockBlock,
) -> String {
    let (can_reboot_stock, can_uninstall, usb_update_ready, first_boot_notice) = flags;
    format!(
        "[hal]   lifecycle storage={} reboot_stock={can_reboot_stock} uninstall={can_uninstall} usb_upd={usb_update_ready} first_boot={first_boot_notice} interlock={}",
        storage_name(storage),
        interlock_name(interlock_block)
    )
}

fn format_volume_ui_text(ui: &VolumeUiEvent) -> String {
    format!(
        "[hal]   volume_ui display={} latched={} level={}/{} muted={} user_initiated={} origin={}",
        stream_name(ui.display_stream as u8),
        stream_name(ui.latched_stream as u8),
        ui.level,
        ui.max_level,
        ui.music_muted,
        ui.user_initiated,
        volume_origin_name(ui.event_origin)
    )
}

fn format_vehicle_setting_text(key_id: u16, key: &str, value: VehicleSettingValue) -> String {
    match value {
        VehicleSettingValue::Bool(b) => {
            format!("[hal]   vehicle_setting id={key_id} {key}={b}")
        }
        VehicleSettingValue::Int(v) => {
            format!("[hal]   vehicle_setting id={key_id} {key}={v}")
        }
    }
}

fn format_flight_recorder_text(
    chunk_index: u16,
    total_chunks: u16,
    total_entries: u32,
    dropped_entries: u32,
    text: &str,
) -> String {
    format!(
        "[hal]   flight_recorder chunk={}/{total_chunks} entries={total_entries} dropped={dropped_entries} bytes={}",
        chunk_index + 1,
        text.len()
    )
}

fn format_core_event_text(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Reverse { engaged, source } => format!(
            "[hal]   reverse engaged={engaged} source={}",
            reverse_src_name(*source)
        ),
        HalEvent::Camera {
            signal,
            standard,
            power_good,
        } => format!(
            "[hal]   camera signal={} std={} power_good={power_good}",
            camera_sig_name(*signal as u8),
            video_std_name(*standard),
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
        } => format_audio_text(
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
        } => format_display_text(
            *backlight_pct,
            *scrim_alpha,
            (*night_mode, *screen_off, *drm_failover, *reverse_override),
            last_wake.as_deref(),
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
        } => format_power_text(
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
        HalEvent::DoorUnlockWake => "[hal]   door_unlock_wake".to_string(),
        HalEvent::ShutdownRequested {
            reason,
            deadline_ms,
        } => format!(
            "[hal]   shutdown_requested reason={} deadline_ms={deadline_ms}",
            shutdown_reason_name(*reason),
        ),
        HalEvent::WatchdogHeartbeat { seq, uptime_ms } => {
            format!("[hal]   watchdog_heartbeat seq={seq} uptime_ms={uptime_ms}")
        }
        _ => unreachable!("non-core event passed to format_core_event_text"),
    }
}

fn format_media_bt_event_text(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Vehicle {
            speed_kph_x10,
            gear,
            parking_brake,
            steering_deg_x10,
            night_mode,
            dimmer_level,
        } => format_vehicle_text(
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
        } => format_tuner_text(
            *band,
            *freq_khz,
            (station.as_deref(), radio_text.as_deref(), pty.as_deref()),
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
        } => format_bluetooth_text(
            adapter_name,
            (*discoverable, *pairable, *bt_ready),
            *remaining_s,
            devices,
            fault.as_deref(),
        ),
        HalEvent::BtSspRequest {
            address,
            name,
            passkey,
        } => format!("[hal]   bt_ssp_request addr={address} name={name} passkey={passkey:06}"),
        HalEvent::BtSspCleared => "[hal]   bt_ssp_cleared".to_string(),
        HalEvent::BtDeviceBonded {
            mac,
            name,
            connected,
            repaired,
        } => format_bt_bonded_text(mac, name, *connected, *repaired),
        HalEvent::BtPairingEnded { reason } => format_bt_pairing_ended_text(*reason),
        HalEvent::VehicleSetting { key_id, key, value } => {
            format_vehicle_setting_text(*key_id as u16, key, *value)
        }
        _ => unreachable!("non-media/BT event passed to format_media_bt_event_text"),
    }
}

fn format_lifecycle_event_text(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Lifecycle {
            storage,
            can_reboot_stock,
            can_uninstall,
            usb_update_ready,
            first_boot_notice,
            interlock_block,
        } => format_lifecycle_text(
            *storage,
            (
                *can_reboot_stock,
                *can_uninstall,
                *usb_update_ready,
                *first_boot_notice,
            ),
            *interlock_block,
        ),
        HalEvent::VolumeUi(ui) => format_volume_ui_text(ui),
        HalEvent::YieldDrmMaster {
            reason,
            deadline_ms,
        } => format!(
            "[hal]   yield_drm_master reason={} deadline_ms={deadline_ms}",
            yield_reason_name(*reason)
        ),
        HalEvent::FlightRecorder {
            chunk_index,
            total_chunks,
            total_entries,
            dropped_entries,
            text,
        } => format_flight_recorder_text(
            *chunk_index,
            *total_chunks,
            *total_entries,
            *dropped_entries,
            text,
        ),
        _ => unreachable!("non-lifecycle event passed to format_lifecycle_event_text"),
    }
}

fn format_hal_event_text(ev: &HalEvent) -> String {
    match ev {
        HalEvent::Reverse { .. }
        | HalEvent::Camera { .. }
        | HalEvent::Audio { .. }
        | HalEvent::Display { .. }
        | HalEvent::Power { .. }
        | HalEvent::DoorUnlockWake
        | HalEvent::ShutdownRequested { .. }
        | HalEvent::WatchdogHeartbeat { .. } => format_core_event_text(ev),
        HalEvent::Vehicle { .. }
        | HalEvent::Tuner { .. }
        | HalEvent::Bluetooth { .. }
        | HalEvent::BtSspRequest { .. }
        | HalEvent::BtSspCleared
        | HalEvent::BtDeviceBonded { .. }
        | HalEvent::BtPairingEnded { .. }
        | HalEvent::VehicleSetting { .. } => format_media_bt_event_text(ev),
        HalEvent::Lifecycle { .. }
        | HalEvent::VolumeUi(_)
        | HalEvent::YieldDrmMaster { .. }
        | HalEvent::FlightRecorder { .. } => format_lifecycle_event_text(ev),
        HalEvent::TimeObservation(obs) => format_time_observation_text(obs),
        HalEvent::UsbBundleReady(b) => format_usb_bundle_text(b),
        HalEvent::Powertrain(pt) => format_powertrain_text(pt),
        HalEvent::GnssFix(fix) => format_gnss_fix_text(fix),
        HalEvent::EnergyEconomy(eem) => format_energy_economy_text(eem),
        HalEvent::Maintenance(m) => format_maintenance_text(m),
        HalEvent::KeylessAndDriver(k) => format_keyless_driver_text(k),
        HalEvent::BodyLightingWipers(b) => format_body_lighting_text(b),
        HalEvent::SafetyAndAdas(s) => format_safety_adas_text(s),
        HalEvent::VehicleClock(vc) => format_vehicle_clock_text(vc),
        HalEvent::VehicleCapabilities(c) => format_vehicle_capabilities_text(c),
        HalEvent::ParkingSensors(p) => format_parking_sensors_text(p),
        HalEvent::VehicleDynamics(d) => format_vehicle_dynamics_text(d),
        HalEvent::HudStatus(h) => format_hud_status_text(h),
        HalEvent::VehicleWarnings(w) => format_vehicle_warnings_text(w),
    }
}

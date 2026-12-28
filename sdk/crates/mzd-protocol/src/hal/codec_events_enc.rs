// SPDX-License-Identifier: GPL-3.0-or-later
//! `HalEvent` binary wire encoder.

use super::codec_extended::*;
use super::codec_fixed::*;
use super::*;
use crate::layer1_ext::{
    encode_bt_device_bonded, encode_bt_pairing_ended, DisplayPowerMode, POWER_FLAG_HAS_DISPLAY_MODE,
};
use crate::tlv::{push_tlv, push_tlv_str};
use std::collections::BTreeMap;

#[inline]
fn event_frame(op: HalOpcode, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    finish_frame(op, HalFlags::EVENT, 0, 0, payload)
}

#[inline]
fn pack_flags(bits: &[(bool, u8)]) -> u8 {
    let mut out = 0u8;
    for &(set, bit) in bits {
        if set {
            out |= bit;
        }
    }
    out
}

fn encode_audio_event(
    active_stream: AudioStream,
    latched_stream: AudioStream,
    levels: [u8; 5],
    flags: u8,
    eq: &BTreeMap<AudioEqParam, i8>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut p = Vec::with_capacity(12 + eq.len() * 8);
    p.extend_from_slice(&[
        active_stream as u8,
        latched_stream as u8,
        levels[0],
        levels[1],
        levels[2],
        levels[3],
        levels[4],
        flags,
        0,
        0,
        0,
        0,
    ]);
    for (&param, &val) in eq {
        push_tlv(&mut p, tlv_tags::EQ_ENTRY, &[param as u8, val as u8, 0, 0])?;
    }
    event_frame(HalOpcode::EvtAudio, &p)
}

fn encode_display_event(
    backlight_pct: u8,
    scrim_alpha: u8,
    flags: u8,
    last_wake: Option<&str>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut p = Vec::with_capacity(24);
    p.extend_from_slice(&[backlight_pct, scrim_alpha, flags, 0, 0, 0, 0, 0]);
    if let Some(wake) = last_wake {
        push_tlv_str(&mut p, tlv_tags::LAST_WAKE, wake)?;
    }
    event_frame(HalOpcode::EvtDisplay, &p)
}

fn encode_power_event(
    ignition: IgnitionState,
    flags: u8,
    battery_mv: Option<u16>,
    power_phase: PowerPhase,
    display_power_mode: DisplayPowerMode,
) -> Result<Vec<u8>, ProtocolError> {
    let batt = battery_mv.unwrap_or(0).to_le_bytes();
    let p = [
        ignition as u8,
        flags | POWER_FLAG_HAS_DISPLAY_MODE,
        batt[0],
        batt[1],
        power_phase as u8,
        display_power_mode as u8,
        0,
        0,
    ];
    event_frame(HalOpcode::EvtPower, &p)
}

fn encode_tuner_event(
    band: RadioBand,
    freq_khz: u32,
    signal: u8,
    hd_subchannel: Option<u8>,
    stereo: bool,
    texts: [Option<&str>; 3],
) -> Result<Vec<u8>, ProtocolError> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&freq_khz.to_le_bytes());
    p.push(band as u8);
    p.push(signal);
    p.push(hd_subchannel.unwrap_or(0xFF));
    p.push(u8::from(stereo));
    p.extend_from_slice(&[0, 0, 0, 0]);
    let tags = [
        tlv_tags::STATION_NAME,
        tlv_tags::RADIO_TEXT,
        tlv_tags::PTY_TEXT,
    ];
    for (tag, val) in tags.into_iter().zip(texts) {
        if let Some(s) = val {
            push_tlv_str(&mut p, tag, s)?;
        }
    }
    event_frame(HalOpcode::EvtTuner, &p)
}

fn encode_bluetooth_event(
    adapter_name: &str,
    remaining_s: u16,
    flags: u8,
    devices: &[BluetoothDevice],
    fault: Option<&str>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&remaining_s.to_le_bytes());
    p.push(flags);
    p.push(0);
    p.extend_from_slice(&[0, 0, 0, 0]);
    push_tlv_str(&mut p, tlv_tags::BT_ADAPTER_NAME, adapter_name)?;
    for dev in devices {
        push_bt_device_tlv(&mut p, dev)?;
    }
    if let Some(f) = fault {
        push_tlv_str(&mut p, tlv_tags::BT_FAULT, f)?;
    }
    event_frame(HalOpcode::EvtBluetooth, &p)
}

fn encode_flight_recorder_event(
    chunk_index: u16,
    total_chunks: u16,
    total_entries: u32,
    dropped_entries: u32,
    text: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let mut p = Vec::with_capacity(16 + text.len());
    p.extend_from_slice(&chunk_index.to_le_bytes());
    p.extend_from_slice(&total_chunks.to_le_bytes());
    p.extend_from_slice(&total_entries.to_le_bytes());
    p.extend_from_slice(&dropped_entries.to_le_bytes());
    if !text.is_empty() {
        push_tlv_str(&mut p, tlv_tags::FLIGHT_LOG, text)?;
    }
    event_frame(HalOpcode::EvtFlightRecorder, &p)
}

fn encode_core_event(ev: &HalEvent) -> Result<Vec<u8>, ProtocolError> {
    match ev {
        HalEvent::Reverse { engaged, source } => event_frame(
            HalOpcode::EvtReverse,
            &[u8::from(*engaged), *source as u8, 0, 0],
        ),
        HalEvent::Camera {
            signal,
            standard,
            power_good,
        } => event_frame(
            HalOpcode::EvtCamera,
            &[*signal as u8, *standard as u8, u8::from(*power_good), 0],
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
        } => encode_audio_event(
            *active_stream,
            *latched_stream,
            [
                *volume,
                *media_volume,
                *nav_volume,
                *call_volume,
                *max_volume,
            ],
            pack_flags(&[
                (*muted, 1 << 0),
                (*ducked, 1 << 1),
                (*mic_enabled, 1 << 2),
                (*bose_amp, 1 << 3),
            ]),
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
        } => encode_display_event(
            *backlight_pct,
            *scrim_alpha,
            pack_flags(&[
                (*night_mode, 1 << 0),
                (*screen_off, 1 << 1),
                (*drm_failover, 1 << 2),
                (*reverse_override, 1 << 3),
            ]),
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
        } => encode_power_event(
            *ignition,
            pack_flags(&[
                (*acc_on, 1 << 0),
                (*prewake_active, 1 << 1),
                (*stealth_dark, 1 << 2),
                (*quiescing, 1 << 3),
                (*power_hold_active, 1 << 4),
                (*battery_fresh, 1 << 5),
            ]),
            *battery_mv,
            *power_phase,
            *display_power_mode,
        ),
        HalEvent::DoorUnlockWake => event_frame(HalOpcode::EvtDoorUnlockWake, &[]),
        HalEvent::ShutdownRequested {
            reason,
            deadline_ms,
        } => {
            let mut p = [0u8; 8];
            p[0] = *reason as u8;
            p[4..8].copy_from_slice(&deadline_ms.to_le_bytes());
            event_frame(HalOpcode::EvtShutdownRequested, &p)
        }
        HalEvent::WatchdogHeartbeat { seq, uptime_ms } => {
            let mut p = [0u8; 16];
            p[0..4].copy_from_slice(&seq.to_le_bytes());
            p[8..16].copy_from_slice(&uptime_ms.to_le_bytes());
            event_frame(HalOpcode::EvtWatchdogHeartbeat, &p)
        }
        _ => unreachable!("non-core event passed to encode_core_event"),
    }
}

fn encode_media_bt_event(ev: &HalEvent) -> Result<Vec<u8>, ProtocolError> {
    match ev {
        HalEvent::Vehicle {
            speed_kph_x10,
            gear,
            parking_brake,
            steering_deg_x10,
            night_mode,
            dimmer_level,
        } => {
            let mut p = [0u8; 12];
            p[0..2].copy_from_slice(&speed_kph_x10.to_le_bytes());
            p[2..4].copy_from_slice(&steering_deg_x10.to_le_bytes());
            p[4] = *gear as u8;
            p[5] = *dimmer_level;
            p[6] = pack_flags(&[(*parking_brake, 1 << 0), (*night_mode, 1 << 1)]);
            event_frame(HalOpcode::EvtVehicle, &p)
        }
        HalEvent::Tuner {
            band,
            freq_khz,
            station,
            radio_text,
            pty,
            stereo,
            signal,
            hd_subchannel,
        } => encode_tuner_event(
            *band,
            *freq_khz,
            *signal,
            *hd_subchannel,
            *stereo,
            [station.as_deref(), radio_text.as_deref(), pty.as_deref()],
        ),
        HalEvent::Bluetooth {
            adapter_name,
            discoverable,
            remaining_s,
            pairable,
            bt_ready,
            devices,
            fault,
        } => encode_bluetooth_event(
            adapter_name,
            *remaining_s,
            pack_flags(&[
                (*discoverable, BT_FLAG_DISCOVERABLE),
                (*pairable, BT_FLAG_PAIRABLE),
                (*bt_ready, BT_FLAG_READY),
            ]),
            devices,
            fault.as_deref(),
        ),
        HalEvent::BtSspRequest {
            address,
            name,
            passkey,
        } => {
            let mut p = Vec::with_capacity(48);
            p.extend_from_slice(&passkey.to_le_bytes());
            push_tlv_str(&mut p, tlv_tags::BT_ADDRESS, address)?;
            push_tlv_str(&mut p, tlv_tags::BT_NAME, name)?;
            event_frame(HalOpcode::EvtBtSspRequest, &p)
        }
        HalEvent::BtSspCleared => event_frame(HalOpcode::EvtBtSspCleared, &[]),
        HalEvent::BtDeviceBonded {
            mac,
            name,
            connected,
            repaired,
        } => event_frame(
            HalOpcode::EvtBtDeviceBonded,
            &encode_bt_device_bonded(mac, name, *connected, *repaired)?,
        ),
        HalEvent::BtPairingEnded { reason } => event_frame(
            HalOpcode::EvtBtPairingEnded,
            &encode_bt_pairing_ended(*reason),
        ),
        HalEvent::VehicleSetting { key_id, key, value } => event_frame(
            HalOpcode::EvtVehicleSetting,
            &encode_setting_payload(*key_id, key, *value)?,
        ),
        _ => unreachable!("non-media/BT event passed to encode_media_bt_event"),
    }
}

fn encode_lifecycle_event(ev: &HalEvent) -> Result<Vec<u8>, ProtocolError> {
    match ev {
        HalEvent::Lifecycle {
            storage,
            can_reboot_stock,
            can_uninstall,
            usb_update_ready,
            first_boot_notice,
            interlock_block,
        } => {
            let flags = pack_flags(&[
                (*can_reboot_stock, 1 << 0),
                (*can_uninstall, 1 << 1),
                (*usb_update_ready, 1 << 2),
                (*first_boot_notice, 1 << 3),
            ]);
            event_frame(
                HalOpcode::EvtLifecycle,
                &[*storage as u8, *interlock_block as u8, flags, 0, 0, 0, 0, 0],
            )
        }
        HalEvent::VolumeUi(ui) => event_frame(
            HalOpcode::EvtVolumeUi,
            &[
                ui.display_stream as u8,
                ui.latched_stream as u8,
                ui.level,
                ui.max_level,
                u8::from(ui.music_muted),
                u8::from(ui.user_initiated),
                ui.event_origin as u8,
                0,
            ],
        ),
        HalEvent::YieldDrmMaster {
            reason,
            deadline_ms,
        } => {
            let dl = deadline_ms.to_le_bytes();
            event_frame(
                HalOpcode::EvtYieldDrmMaster,
                &[*reason as u8, 0, dl[0], dl[1]],
            )
        }
        HalEvent::FlightRecorder {
            chunk_index,
            total_chunks,
            total_entries,
            dropped_entries,
            text,
        } => encode_flight_recorder_event(
            *chunk_index,
            *total_chunks,
            *total_entries,
            *dropped_entries,
            text,
        ),
        _ => unreachable!("non-lifecycle event passed to encode_lifecycle_event"),
    }
}

pub(super) fn encode_event(ev: &HalEvent) -> Result<Vec<u8>, ProtocolError> {
    match ev {
        HalEvent::Reverse { .. }
        | HalEvent::Camera { .. }
        | HalEvent::Audio { .. }
        | HalEvent::Display { .. }
        | HalEvent::Power { .. }
        | HalEvent::DoorUnlockWake
        | HalEvent::ShutdownRequested { .. }
        | HalEvent::WatchdogHeartbeat { .. } => encode_core_event(ev),
        HalEvent::Vehicle { .. }
        | HalEvent::Tuner { .. }
        | HalEvent::Bluetooth { .. }
        | HalEvent::BtSspRequest { .. }
        | HalEvent::BtSspCleared
        | HalEvent::BtDeviceBonded { .. }
        | HalEvent::BtPairingEnded { .. }
        | HalEvent::VehicleSetting { .. } => encode_media_bt_event(ev),
        HalEvent::Lifecycle { .. }
        | HalEvent::VolumeUi(_)
        | HalEvent::YieldDrmMaster { .. }
        | HalEvent::FlightRecorder { .. } => encode_lifecycle_event(ev),
        HalEvent::TimeObservation(obs) => {
            event_frame(HalOpcode::EvtTimeObservation, &encode_time_observation(obs))
        }
        HalEvent::UsbBundleReady(info) => {
            event_frame(HalOpcode::EvtUsbBundleReady, &encode_usb_bundle_info(info)?)
        }
        HalEvent::Powertrain(pt) => {
            event_frame(HalOpcode::EvtPowertrain, &encode_powertrain_telemetry(pt))
        }
        HalEvent::GnssFix(fix) => event_frame(HalOpcode::EvtGnssFix, &encode_gnss_fix(fix)?),
        HalEvent::VehicleCapabilities(caps) => event_frame(
            HalOpcode::EvtVehicleCapabilities,
            &encode_vehicle_capabilities_event(caps),
        ),
        HalEvent::KeylessAndDriver(k) => event_frame(
            HalOpcode::EvtKeylessAndDriver,
            &encode_keyless_driver_event(k),
        ),
        HalEvent::BodyLightingWipers(b) => event_frame(
            HalOpcode::EvtBodyLightingWipers,
            &encode_body_lighting_wipers_event(b),
        ),
        HalEvent::SafetyAndAdas(s) => {
            event_frame(HalOpcode::EvtSafetyAndAdas, &encode_safety_adas_event(s))
        }
        HalEvent::ParkingSensors(ps) => event_frame(
            HalOpcode::EvtParkingSensors,
            &encode_parking_sensors_event(ps),
        ),
        HalEvent::VehicleDynamics(d) => event_frame(
            HalOpcode::EvtVehicleDynamics,
            &encode_vehicle_dynamics_event(d),
        ),
        HalEvent::EnergyEconomy(eem) => {
            event_frame(HalOpcode::EvtEnergyEconomy, &encode_energy_economy(eem))
        }
        HalEvent::HudStatus(hud) => {
            event_frame(HalOpcode::EvtHudStatus, &encode_hud_status_event(hud))
        }
        HalEvent::Maintenance(maint) => {
            event_frame(HalOpcode::EvtMaintenance, &encode_maintenance_event(maint))
        }
        HalEvent::VehicleWarnings(warn) => event_frame(
            HalOpcode::EvtVehicleWarnings,
            &encode_vehicle_warnings_event(warn),
        ),
        HalEvent::VehicleClock(vc) => {
            event_frame(HalOpcode::EvtVehicleClock, &encode_vehicle_clock_event(vc))
        }
    }
}

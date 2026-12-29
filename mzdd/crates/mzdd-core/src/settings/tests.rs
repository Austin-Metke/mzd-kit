// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `VehicleSettingsController` wire codecs, trim bounds, interlocks, and echo guard.

use super::*;
use crate::bus::{HwBusCommand, VehicleSettingsBusDelta};
use mzd_protocol::{
    AckStatus, HalEvent, VehicleSettingKey,
    VehicleSettingValue::{Bool, Int},
};

const fn parked_ctx(now_ms: u64) -> SettingWriteContext {
    SettingWriteContext {
        reverse_active: false,
        ignition_active: true,
        is_parked: true,
        now_ms,
    }
}

#[test]
fn non_monotonic_luts_and_door_lock_variants_round_trip_wire_encodings() {
    for (wire, val) in [(1u8, 15i32), (2, 7), (3, 30), (4, 60)] {
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::InteriorLightTimeoutSec, wire, None),
            Some(Int(val))
        );
        assert_eq!(
            encode_setting_tx(VehicleSettingKey::InteriorLightTimeoutSec, Int(val), None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_RBCM_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x11, 0x01, 0xdd, 0x13, wire, 0, 0],
            })
        );
    }
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::InteriorLightTimeoutSec, Int(10), None),
        None
    );

    for (wire, val) in [(1u8, 30i32), (2, 60), (3, 10)] {
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::InteriorLightDoorOpenMin, wire, None),
            Some(Int(val))
        );
        assert_eq!(
            encode_setting_tx(VehicleSettingKey::InteriorLightDoorOpenMin, Int(val), None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_RBCM_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x11, 0x01, 0xdd, 0x14, wire, 0, 0],
            })
        );
    }

    for (mode, wire) in [(0, 1u8), (1, 2), (2, 3), (3, 4), (4, 5), (5, 0x0a)] {
        assert_eq!(
            decode_door_lock_wire(DoorLockVariant::At6, wire),
            Some(mode)
        );
        assert_eq!(
            encode_setting_tx(
                VehicleSettingKey::DoorLockMode,
                Int(mode),
                Some(DoorLockVariant::At6)
            ),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_RBCM_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x11, 0x01, 0xda, 0x24, wire, 0, 0],
            })
        );
    }
    assert_eq!(decode_door_lock_wire(DoorLockVariant::At6, 6), None);
    assert_eq!(
        encode_setting_tx(
            VehicleSettingKey::DoorLockMode,
            Int(5),
            Some(DoorLockVariant::At5)
        ),
        None
    );
    assert_eq!(
        encode_setting_tx(
            VehicleSettingKey::DoorLockMode,
            Int(3),
            Some(DoorLockVariant::Mt)
        ),
        None
    );
    assert_eq!(
        encode_setting_tx(
            VehicleSettingKey::DoorLockMode,
            Int(2),
            Some(DoorLockVariant::Mt)
        ),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_RBCM_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x11, 0x01, 0xdd, 0x1a, 3, 0, 0],
        })
    );
}

#[test]
fn hud_units_and_bonus_keys_round_trip_wire_encodings() {
    for h in -13..=13 {
        let wire = (14 - h) as u8;
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::HudHeight, wire, None),
            Some(Int(h))
        );
        assert_eq!(
            encode_setting_tx(VehicleSettingKey::HudHeight, Int(h), None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_HUD_SETTINGS_TX,
                len: 3,
                payload: [0xdd, 0x5c, wire, 0, 0, 0, 0, 0],
            })
        );
    }
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::HudAutoBrightness, 0, None),
        Some(Bool(true))
    );
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::HudAutoBrightness, 1, None),
        Some(Bool(false))
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::HudAutoBrightness, Bool(true), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HUD_SETTINGS_TX,
            len: 3,
            payload: [0xdd, 0x5f, 0, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::HudAutoBrightness, Bool(false), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HUD_SETTINGS_TX,
            len: 3,
            payload: [0xdd, 0x5f, 1, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(hud_brightness_pct_to_step(0), Some((-20, 0)));
    assert_eq!(hud_brightness_pct_to_step(50), Some((0, 20)));
    assert_eq!(hud_brightness_pct_to_step(100), Some((20, 40)));
    assert_eq!(hud_brightness_pct_to_step(101), None);
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::HudCalibration, Int(-2), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HUD_SETTINGS_TX,
            len: 3,
            payload: [0xdd, 0x5e, 0, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::HudTilt, Int(3), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HUD_SETTINGS_TX,
            len: 3,
            payload: [0xd9, 0x1c, 6, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::DistanceUnitMiles, Bool(false), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_CMU_CONTROL_TX,
            len: 3,
            payload: [0xdd, 0x4c, 1, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::TempUnitFahrenheit, Bool(true), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_CMU_CONTROL_TX,
            len: 3,
            payload: [0xdd, 0x4e, 2, 0, 0, 0, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::DrlEnabled, Bool(true), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_RBCM_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x11, 0x01, 0xdd, 0x19, 2, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::ComingHomeLightSec, Int(90), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_RBCM_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x11, 0x01, 0xda, 0x22, 4, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::LeavingHomeLight, Bool(true), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_RBCM_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x11, 0x01, 0xda, 0x23, 2, 0, 0],
        })
    );
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::AfsEnabled, Bool(true), None),
        Some(HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HEC_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x76, 0x01, 0xdf, 0x51, 2, 0, 0],
        })
    );
    assert_eq!(VehicleSettingKey::AfsEnabled.mask_bit(), 1u32 << 31);
}

#[test]
fn echo_guard_450ms_suppresses_stale_rx_releases_early_on_match_and_reconciles_on_expiry() {
    let mut ctrl = VehicleSettingsController::new(true, false);
    let init = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(2),
            ..VehicleSettingsBusDelta::default()
        },
        1_000,
    );
    assert!(init.hello_changed);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::WalkAwayLock),
        Some(Bool(true))
    );

    let (k, _, cmd) = ctrl
        .try_write(
            VehicleSettingKey::WalkAwayLock,
            "",
            Bool(false),
            parked_ctx(2_000),
        )
        .unwrap();
    assert_eq!(k, VehicleSettingKey::WalkAwayLock);
    assert_eq!(
        cmd,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_SSU_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x83, 0x01, 0xdd, 0x84, 1, 0, 0],
        }
    );

    let stale1 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(2),
            ..VehicleSettingsBusDelta::default()
        },
        2_100,
    );
    assert!(stale1.events.is_empty());
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::WalkAwayLock),
        Some(Bool(false))
    );

    let stale2 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(2),
            ..VehicleSettingsBusDelta::default()
        },
        2_449,
    );
    assert!(stale2.events.is_empty());

    let expired = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(2),
            ..VehicleSettingsBusDelta::default()
        },
        2_450,
    );
    assert_eq!(expired.events.len(), 1);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::WalkAwayLock),
        Some(Bool(true))
    );

    let _ = ctrl
        .try_write(
            VehicleSettingKey::WalkAwayLock,
            "",
            Bool(false),
            parked_ctx(3_000),
        )
        .unwrap();
    let matched = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(1),
            ..VehicleSettingsBusDelta::default()
        },
        3_100,
    );
    assert!(matched.events.is_empty());
    let next_change = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            ssu_walk_away_lock: Some(2),
            ..VehicleSettingsBusDelta::default()
        },
        3_150,
    );
    assert_eq!(next_change.events.len(), 1);
}

#[test]
fn rapid_multi_step_and_hud_brightness_echo_guard_and_door_lock_trim_bounds() {
    let mut ctrl = VehicleSettingsController::new(true, true);
    ctrl.confirm_hud_live_equipped(true);
    let _ = ctrl.sync_hud_equipment(true, Some(0), true, 100);
    let _ = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_height_raw: Some(16),     // 14 - 16 = -2
            hud_brightness_raw: Some(10), // 10 - 20 = -10
            rbcm_mt_door_lock: Some(2),   // MT mode 1, bounds 0..=2
            ..VehicleSettingsBusDelta::default()
        },
        200,
    );

    // Exact per-trim DoorLockMode bounds advertised in descriptors (MT = 0..=2).
    let mt_desc = ctrl
        .descriptors()
        .into_iter()
        .find(|d| d.key_id == VehicleSettingKey::DoorLockMode)
        .expect("DoorLockMode descriptor");
    assert_eq!((mt_desc.min_value, mt_desc.max_value), (Some(0), Some(2)));

    // Discovering AT5 updates bounds (0..=4) and triggers hello_changed!
    let at5 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            rbcm_at5_door_lock: Some(3),
            ..VehicleSettingsBusDelta::default()
        },
        250,
    );
    assert!(at5.hello_changed);
    let at5_desc = ctrl
        .descriptors()
        .into_iter()
        .find(|d| d.key_id == VehicleSettingKey::DoorLockMode)
        .unwrap();
    assert_eq!((at5_desc.min_value, at5_desc.max_value), (Some(0), Some(4)));

    // Rapid multi-step HudHeight (-2 -> -1 -> 0 -> +1) suppresses stale -2 RX across extended guard.
    for (step, ts) in [(-1, 1_000u64), (0, 1_120), (1, 1_240)] {
        let _ = ctrl
            .try_write(VehicleSettingKey::HudHeight, "", Int(step), parked_ctx(ts))
            .unwrap();
        let stale = ctrl.on_rx(
            &VehicleSettingsBusDelta {
                hud_height_raw: Some(16), // stale -2
                ..VehicleSettingsBusDelta::default()
            },
            ts + 40,
        );
        assert!(stale.events.is_empty());
        assert_eq!(
            ctrl.cached_value(VehicleSettingKey::HudHeight),
            Some(Int(step))
        );
    }
    // Stale RX at 1_240 + 449 still suppressed; matching +1 (wire 13) releases early!
    assert!(ctrl
        .on_rx(
            &VehicleSettingsBusDelta {
                hud_height_raw: Some(16),
                ..VehicleSettingsBusDelta::default()
            },
            1_689,
        )
        .events
        .is_empty());
    assert!(ctrl
        .on_rx(
            &VehicleSettingsBusDelta {
                hud_height_raw: Some(13),
                ..VehicleSettingsBusDelta::default()
            },
            1_690,
        )
        .events
        .is_empty());

    // CmdSetHudBrightness 75% (+10, wire 30) sets 450 ms echo guard, cleared by clear_pending_tx().
    let (cmd, ev) = ctrl.record_hud_brightness_pct_tx(75, 2_000).unwrap();
    assert_eq!(
        cmd,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_HUD_SETTINGS_TX,
            len: 3,
            payload: [0xdd, 0x60, 30, 0, 0, 0, 0, 0],
        }
    );
    assert!(matches!(
        ev,
        Some(HalEvent::VehicleSetting {
            key_id: VehicleSettingKey::HudBrightness,
            value: Int(10),
            ..
        })
    ));
    assert!(ctrl
        .on_rx(
            &VehicleSettingsBusDelta {
                hud_brightness_raw: Some(10),
                ..VehicleSettingsBusDelta::default()
            },
            2_200,
        )
        .events
        .is_empty());
    ctrl.clear_pending_tx();
    let after_clear = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_brightness_raw: Some(10),
            ..VehicleSettingsBusDelta::default()
        },
        2_250,
    );
    assert_eq!(after_clear.events.len(), 1);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudBrightness),
        Some(Int(-10))
    );
}

#[test]
fn unit_inhibit_whud_tilt_gating_kill_switch_and_key_mismatch_fail_closed() {
    let mut ctrl = VehicleSettingsController::new(false, true);
    let s1 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            dist_unit_cfg: Some(2),
            dist_unit_actl: Some(0),
            temp_unit_cfg: Some(1),
            temp_unit_actl: Some(1),
            ..VehicleSettingsBusDelta::default()
        },
        100,
    );
    assert!(s1.hello_changed);
    assert_ne!(
        ctrl.verified_bcm_mask() & VehicleSettingKey::DistanceUnitMiles.mask_bit(),
        0
    );
    assert_eq!(
        ctrl.verified_bcm_mask() & VehicleSettingKey::TempUnitFahrenheit.mask_bit(),
        0
    );
    assert_eq!(
        ctrl.try_write(
            VehicleSettingKey::DistanceUnitMiles,
            "",
            Bool(false),
            SettingWriteContext {
                reverse_active: false,
                ignition_active: true,
                is_parked: false,
                now_ms: 110,
            }
        ),
        Err((
            AckStatus::DisabledByPolicy,
            "vehicle setting live TX disabled by policy"
        ))
    );
    let s2 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            dist_unit_actl: Some(1),
            ..VehicleSettingsBusDelta::default()
        },
        120,
    );
    assert!(s2.hello_changed);
    assert_eq!(
        ctrl.verified_bcm_mask() & VehicleSettingKey::DistanceUnitMiles.mask_bit(),
        0
    );

    ctrl.sync_policy(true, true);
    let h1 = ctrl.sync_hud_equipment(true, Some(0), true, 125);
    assert!(h1.hello_changed);
    assert_eq!(
        ctrl.verified_bcm_mask() & VehicleSettingKey::HudTilt.mask_bit(),
        0
    );
    let r0 = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_rotation_raw: Some(0),
            ..VehicleSettingsBusDelta::default()
        },
        130,
    );
    assert!(!r0.hello_changed);
    let r_whud = ctrl.sync_hud_equipment(true, Some(2), true, 135);
    assert!(r_whud.hello_changed);
    assert_ne!(
        ctrl.verified_bcm_mask() & VehicleSettingKey::HudTilt.mask_bit(),
        0
    );
    assert_eq!(ctrl.cached_value(VehicleSettingKey::HudTilt), Some(Int(-3)));
    assert_eq!(
        ctrl.try_write(
            VehicleSettingKey::HudHeight,
            "hud_tilt",
            Int(0),
            parked_ctx(140)
        ),
        Err((
            AckStatus::BadRequest,
            "vehicle setting key_id and key string mismatch"
        ))
    );
}

#[test]
fn pre_discovery_0134_and_1byte_hud_readbacks_hydrate_on_0124_equipped_and_ignore_when_unequipped()
{
    let mut ctrl = VehicleSettingsController::new(true, true);
    let pre = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_active: Some(false),
            hud_type: Some(0),
            hud_height_raw: Some(11),
            hud_brightness_raw: Some(25),
            hud_calibration_raw: Some(3),
            hud_auto_brightness_raw: Some(1),
            ..VehicleSettingsBusDelta::default()
        },
        200,
    );
    assert!(!pre.hello_changed);
    assert!(pre.events.is_empty());
    assert_eq!(ctrl.verified_bcm_mask(), 0);

    let prom = ctrl.sync_hud_equipment(true, None, true, 300);
    assert!(prom.hello_changed);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudActive),
        Some(Bool(false))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudHeight),
        Some(Int(3))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudBrightness),
        Some(Int(5))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudCalibration),
        Some(Int(1))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudAutoBrightness),
        Some(Bool(false))
    );
    assert_eq!(prom.events.len(), 5);

    let mut no_hud = VehicleSettingsController::new(true, false);
    let _ = no_hud.on_rx(
        &VehicleSettingsBusDelta {
            hud_active: Some(false),
            hud_type: Some(0),
            hud_height_raw: Some(14),
            ..VehicleSettingsBusDelta::default()
        },
        400,
    );
    let dem = no_hud.sync_hud_equipment(false, None, false, 500);
    assert!(!dem.hello_changed);
    assert!(dem.events.is_empty());
    assert_eq!(no_hud.verified_bcm_mask(), 0);
}

#[test]
fn safety_sbs_scbs_drss_ldws_wire_codecs() {
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::SbsEnabled, 1, None),
        Some(Bool(false))
    );
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::SbsEnabled, 2, None),
        Some(Bool(true))
    );
    let tx_cases = [
        (
            VehicleSettingKey::SbsEnabled,
            Bool(true),
            MSG_CCM_CUSTOMIZE_TX,
            6u8,
            [0xdd, 0x30, 0x01, 0xdd, 0x31, 2, 0, 0],
        ),
        (
            VehicleSettingKey::SbsWarningDistance,
            Int(1),
            MSG_CCM_CUSTOMIZE_TX,
            6,
            [0xdd, 0x30, 0x01, 0xdd, 0x32, 2, 0, 0],
        ),
        (
            VehicleSettingKey::DrssEnabled,
            Bool(false),
            MSG_CCM_CUSTOMIZE_TX,
            6,
            [0xdd, 0x30, 0x01, 0xdd, 0x33, 1, 0, 0],
        ),
        (
            VehicleSettingKey::DrssWarningDistance,
            Int(2),
            MSG_CCM_CUSTOMIZE_TX,
            6,
            [0xdd, 0x30, 0x01, 0xdd, 0x34, 3, 0, 0],
        ),
        (
            VehicleSettingKey::SbsVolume,
            Int(2),
            MSG_HEC_CUSTOMIZE_TX,
            6,
            [0xdd, 0x76, 0x01, 0xdd, 0x7b, 3, 0, 0],
        ),
        (
            VehicleSettingKey::ScbsEnabled,
            Bool(false),
            MSG_CMU_CONTROL_TX,
            3,
            [0xdd, 0x51, 0, 0, 0, 0, 0, 0],
        ),
        (
            VehicleSettingKey::ScbsEnabled,
            Bool(true),
            MSG_CMU_CONTROL_TX,
            3,
            [0xdd, 0x51, 1, 0, 0, 0, 0, 0],
        ),
    ];
    for (key, val, msg_id, len, payload) in tx_cases {
        assert_eq!(
            encode_setting_tx(key, val, None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id,
                len,
                payload,
            })
        );
    }
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::ScbsEnabled, 0, None),
        Some(Bool(false))
    );
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::ScbsEnabled, 1, None),
        Some(Bool(true))
    );
    assert_eq!(
        decode_setting_wire(VehicleSettingKey::ScbsEnabled, 2, None),
        None
    );
    for (val, wire) in [(0, 1u8), (1, 2), (2, 3), (3, 4)] {
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::LdwsTiming, wire, None),
            Some(Int(val))
        );
        assert_eq!(
            encode_setting_tx(VehicleSettingKey::LdwsTiming, Int(val), None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_FSC1_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x01, 0x01, 0xdd, 0x02, wire, 0, 0],
            })
        );
    }
    for (val, wire) in [(0, 1u8), (1, 3), (2, 4)] {
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::LdwsWarningSensitivity, wire, None),
            Some(Int(val))
        );
        assert_eq!(
            encode_setting_tx(VehicleSettingKey::LdwsWarningSensitivity, Int(val), None),
            Some(HwBusCommand::SetVehicleSetting {
                msg_id: MSG_FSC1_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x01, 0x01, 0xdd, 0x03, wire, 0, 0],
            })
        );
    }
    for bad in [0u8, 2, 5, 0xff] {
        assert_eq!(
            decode_setting_wire(VehicleSettingKey::LdwsWarningSensitivity, bad, None),
            None
        );
    }
    assert_eq!(
        encode_setting_tx(VehicleSettingKey::LdwsWarningSensitivity, Int(3), None),
        None
    );
}

#[test]
fn safety_missing_or_unseen_gcc_fails_closed_and_legacy_scbs_interlocks() {
    let mut ctrl = VehicleSettingsController::new(true, false);
    let step_un = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hec_scbs_enabled_raw: Some(0),
            fsc_ldws_timing: Some(2),
            fsc_ldws_warning_sensitivity: Some(4),
            ccm_sbs_enabled: Some(2),
            ccm_sbs_warning_distance: Some(1),
            ccm_drss_enabled: Some(2),
            ccm_drss_warning_distance: Some(2),
            hec_sbs_vol: Some(3),
            ..VehicleSettingsBusDelta::default()
        },
        100,
    );
    assert!(!step_un.hello_changed);
    assert!(ctrl.descriptors().is_empty());

    // Unseen out-of-table GCC codes (BF05=13, BF06=14, BF09=6) also fail closed completely.
    let step_unseen = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            safety_trim: crate::bus::SafetyTrimBusDelta {
                destination_region: Some(2),
                pcs_mrcc_type: Some(13),
                fsc_type: Some(14),
                ica_type: Some(6),
            },
            ..VehicleSettingsBusDelta::default()
        },
        120,
    );
    assert!(!step_unseen.hello_changed);
    assert!(ctrl.descriptors().is_empty());

    // Legacy laser SCBS-only trim (BF09=2) promotes ONLY ScbsEnabled=false even after p[6]=0.
    let mut scbs_only = VehicleSettingsController::new(true, false);
    let _ = scbs_only.on_rx(
        &VehicleSettingsBusDelta {
            hec_scbs_enabled_raw: Some(0),
            ..VehicleSettingsBusDelta::default()
        },
        130,
    );
    assert!(scbs_only.descriptors().is_empty());
    let step_scbs = scbs_only.on_ica_type(2, 150);
    assert!(step_scbs.hello_changed);
    assert_eq!(scbs_only.descriptors().len(), 1);
    assert_eq!(
        scbs_only.cached_value(VehicleSettingKey::ScbsEnabled),
        Some(Bool(false))
    );
    assert_eq!(
        scbs_only.try_write(
            VehicleSettingKey::ScbsEnabled,
            "",
            Bool(true),
            SettingWriteContext {
                reverse_active: false,
                ignition_active: true,
                is_parked: false,
                now_ms: 160,
            }
        ),
        Err((
            AckStatus::BlockedByInterlock,
            "vehicle setting requires parked vehicle"
        ))
    );
    let (_, _, scbs_cmd) = scbs_only
        .try_write(
            VehicleSettingKey::ScbsEnabled,
            "",
            Bool(true),
            parked_ctx(170),
        )
        .unwrap();
    assert_eq!(
        scbs_cmd,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_CMU_CONTROL_TX,
            len: 3,
            payload: [0xdd, 0x51, 1, 0, 0, 0, 0, 0],
        }
    );
}

fn full_safety_status_delta() -> VehicleSettingsBusDelta {
    VehicleSettingsBusDelta {
        ccm_sbs_enabled: Some(2),
        ccm_sbs_warning_distance: Some(1),
        ccm_drss_enabled: Some(2),
        ccm_drss_warning_distance: Some(2),
        hec_sbs_vol: Some(3),
        hec_scbs_enabled_raw: Some(1),
        fsc_ldws_timing: Some(3),
        fsc_ldws_warning_sensitivity: Some(4),
        fsc_scbs_camera_mode: Some(2),
        fsc_scbs_camera_distance: Some(2),
        ..VehicleSettingsBusDelta::default()
    }
}

fn controller_with_safety_trim(dest: u8, pcs: u8, fsc: u8, ica: u8) -> VehicleSettingsController {
    let mut ctrl = VehicleSettingsController::new(true, false);
    let _ = ctrl.on_rx(&full_safety_status_delta(), 10);
    let _ = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            safety_trim: crate::bus::SafetyTrimBusDelta {
                destination_region: Some(dest),
                pcs_mrcc_type: Some(pcs),
                fsc_type: Some(fsc),
                ica_type: Some(ica),
            },
            ..VehicleSettingsBusDelta::default()
        },
        20,
    );
    ctrl
}

#[test]
fn safety_base_and_fow_trims_never_expose_sbs() {
    // Base trim (BF05=0, BF06=0, BF09=0): ZERO safety descriptors despite live bytes!
    assert!(controller_with_safety_trim(2, 0, 0, 0)
        .descriptors()
        .is_empty());
    // FOW-only trim (BF05=5): NEVER expose SBS or SbsVolume!
    assert!(controller_with_safety_trim(2, 5, 0, 0)
        .descriptors()
        .is_empty());
    // DRSS + FOW + MRCC (BF05=8): exposes ONLY DRSS (never SBS or SbsVolume!).
    let drss_keys: Vec<_> = controller_with_safety_trim(2, 8, 0, 0)
        .descriptors()
        .iter()
        .map(|d| d.key_id)
        .collect();
    assert_eq!(
        drss_keys,
        vec![
            VehicleSettingKey::DrssEnabled,
            VehicleSettingKey::DrssWarningDistance,
        ]
    );
}

#[test]
fn safety_eu_and_facelift_camera_scbs_las_trim_matrix() {
    // Europe laser trim (BF01=3, BF05=7, BF06=2 LDW, BF09=2): hides radar SbsWarningDistance,
    // exposes full 4-step LdwsTiming (0..=3) and allows Medium (1) LdwsWarningSensitivity!
    let mut eu = controller_with_safety_trim(3, 7, 2, 2);
    assert!(!eu
        .descriptors()
        .iter()
        .any(|d| d.key_id == VehicleSettingKey::SbsWarningDistance));
    let eu_ldws = eu
        .descriptors()
        .into_iter()
        .find(|d| d.key_id == VehicleSettingKey::LdwsTiming)
        .unwrap();
    assert_eq!(eu_ldws.effective_bounds(), (0, 3));
    assert_eq!(
        eu.try_write(VehicleSettingKey::LdwsTiming, "", Int(0), parked_ctx(30))
            .unwrap()
            .2,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_FSC1_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x01, 0x01, 0xdd, 0x02, 1, 0, 0],
        }
    );
    assert_eq!(
        eu.try_write(
            VehicleSettingKey::LdwsWarningSensitivity,
            "",
            Int(1),
            parked_ctx(40),
        )
        .unwrap()
        .2,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_FSC1_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x01, 0x01, 0xdd, 0x03, 3, 0, 0],
        }
    );

    // Facelift camera SCBS + LAS (BF01=3 EU, BF05=7, BF06=11 LAS, BF09=4 camera SCBS):
    // ScbsEnabled -> 0x0125 DA 26, SbsWarningDistance -> 0x0125 DA 27 (0..=2, active in EU),
    // legacy SbsEnabled hidden, LDWS hidden on LAS!
    let mut facelift = controller_with_safety_trim(3, 7, 11, 4);
    let fl_keys: Vec<_> = facelift.descriptors().iter().map(|d| d.key_id).collect();
    assert_eq!(
        fl_keys,
        vec![
            VehicleSettingKey::SbsWarningDistance,
            VehicleSettingKey::DrssEnabled,
            VehicleSettingKey::DrssWarningDistance,
            VehicleSettingKey::SbsVolume,
            VehicleSettingKey::ScbsEnabled,
        ]
    );
    let fl_dist_desc = facelift
        .descriptors()
        .into_iter()
        .find(|d| d.key_id == VehicleSettingKey::SbsWarningDistance)
        .unwrap();
    assert_eq!(fl_dist_desc.effective_bounds(), (0, 2));
    assert_eq!(
        facelift.cached_value(VehicleSettingKey::SbsWarningDistance),
        Some(Int(1))
    );
    assert_eq!(
        facelift
            .try_write(
                VehicleSettingKey::ScbsEnabled,
                "",
                Bool(false),
                parked_ctx(50),
            )
            .unwrap()
            .2,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_FSC1_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x01, 0x01, 0xda, 0x26, 1, 0, 0],
        }
    );
    assert_eq!(
        facelift
            .try_write(
                VehicleSettingKey::SbsWarningDistance,
                "",
                Int(2),
                parked_ctx(60),
            )
            .unwrap()
            .2,
        HwBusCommand::SetVehicleSetting {
            msg_id: MSG_FSC1_CUSTOMIZE_TX,
            len: 6,
            payload: [0xdd, 0x01, 0x01, 0xda, 0x27, 3, 0, 0],
        }
    );
}

#[test]
fn persisted_hud_boot_sync_hydrates_suppresses_stale_rx_and_fires_once() {
    let mut ctrl = VehicleSettingsController::new(true, true);
    ctrl.hydrate_persisted_hud(PersistedHudPrefs {
        active: Some(true),
        auto_brightness: Some(false),
        brightness: Some(-10),
        calibration: Some(1),
        height: Some(3),
    });
    assert!(ctrl.has_pending_hud_boot_sync());
    let _ = ctrl.sync_hud_equipment(true, Some(0), true, 100);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudBrightness),
        Some(Int(-10))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudHeight),
        Some(Int(3))
    );
    // Before live 0x0124 confirmation, take_hud_boot_sync_tx MUST emit ZERO 0x0133 frames!
    assert!(ctrl.take_hud_boot_sync_tx(150).0.is_empty());
    assert!(ctrl.has_pending_hud_boot_sync());

    // Live CAN 0x0124 confirmation unlocks one-shot IG-ON boot sync.
    ctrl.confirm_hud_live_equipped(true);

    // Stale volatile cluster readback before IG-ON sync must NOT clobber hydrated values.
    let pre = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_height_raw: Some(14),     // volatile default 0
            hud_brightness_raw: Some(20), // volatile default 0
            ..VehicleSettingsBusDelta::default()
        },
        200,
    );
    assert!(pre.events.is_empty());
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudHeight),
        Some(Int(3))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudBrightness),
        Some(Int(-10))
    );

    // One-shot IG-ON boot sync emits all 5 0x0133 frames and arms 450 ms echo guards.
    let (tx, _evs) = ctrl.take_hud_boot_sync_tx(1_000);
    assert_eq!(tx.len(), 5);
    assert!(!ctrl.has_pending_hud_boot_sync());
    assert_eq!(
        tx.iter().map(|(k, _, _)| *k).collect::<Vec<_>>(),
        vec![
            VehicleSettingKey::HudActive,
            VehicleSettingKey::HudHeight,
            VehicleSettingKey::HudAutoBrightness,
            VehicleSettingKey::HudCalibration,
            VehicleSettingKey::HudBrightness,
        ]
    );
    // Second call is a strict no-op.
    assert!(ctrl.take_hud_boot_sync_tx(1_100).0.is_empty());

    // Non-HUD demotion clears any re-armed pending boot sync cleanly.
    ctrl.rearm_hud_boot_sync_after_sleep();
    assert!(ctrl.has_pending_hud_boot_sync());
    let _ = ctrl.sync_hud_equipment(false, None, false, 1_200);
    assert!(!ctrl.has_pending_hud_boot_sync());
    assert!(ctrl.take_hud_boot_sync_tx(1_300).0.is_empty());
}

#[test]
fn safety_camera_only_scbs_exposes_distance_and_volume_and_ignores_ica_sna() {
    // 1. Facelift camera-only SCBS (PCS_MRCC_Types=0, ICA_Types=4) in EU & NA exposes
    //    ScbsEnabled (0x0125 DA 26), SbsWarningDistance (0x0125 DA 27, 0..=2), and
    //    SbsVolume (0x012F DD 7B), while keeping legacy SbsEnabled & Drss* hidden.
    for dest in [2u8, 3u8, 4u8] {
        let mut cam_only = controller_with_safety_trim(dest, 0, 0, 4);
        let keys: Vec<_> = cam_only.descriptors().iter().map(|d| d.key_id).collect();
        assert_eq!(
            keys,
            vec![
                VehicleSettingKey::SbsWarningDistance,
                VehicleSettingKey::SbsVolume,
                VehicleSettingKey::ScbsEnabled,
            ],
            "dest={dest}"
        );
        let dist_desc = cam_only
            .descriptors()
            .into_iter()
            .find(|d| d.key_id == VehicleSettingKey::SbsWarningDistance)
            .unwrap();
        assert_eq!(dist_desc.effective_bounds(), (0, 2));
        assert_eq!(
            cam_only
                .try_write(
                    VehicleSettingKey::SbsWarningDistance,
                    "",
                    Int(2),
                    parked_ctx(40)
                )
                .unwrap()
                .2,
            HwBusCommand::SetVehicleSetting {
                msg_id: MSG_FSC1_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x01, 0x01, 0xda, 0x27, 3, 0, 0],
            }
        );
        assert_eq!(
            cam_only
                .try_write(VehicleSettingKey::SbsVolume, "", Int(1), parked_ctx(50))
                .unwrap()
                .2,
            HwBusCommand::SetVehicleSetting {
                msg_id: MSG_HEC_CUSTOMIZE_TX,
                len: 6,
                payload: [0xdd, 0x76, 0x01, 0xdd, 0x7b, 2, 0, 0],
            }
        );
    }

    // Direct on_ica_type(0xFF) SNA must never downgrade confirmed SCBS architecture.
    let mut sna_guard = controller_with_safety_trim(2, 0, 0, 4);
    assert_eq!(
        sna_guard.cached_value(VehicleSettingKey::ScbsEnabled),
        Some(Bool(true))
    );
    let sna_step = sna_guard.on_ica_type(0xff, 200);
    assert!(!sna_step.hello_changed);
    assert_eq!(
        sna_guard.cached_value(VehicleSettingKey::ScbsEnabled),
        Some(Bool(true))
    );
}

#[test]
fn safety_uk_market_unseen_dest_and_na_ldws_rx_bounds_guards() {
    // UK (Destination=4) classifies as Europe (radar SbsWarningDistance hidden, full 4-step
    // LdwsTiming 0..=3); unseen destinations (0, 13, 254, 255) fail closed on regional settings.
    let uk = controller_with_safety_trim(4, 7, 2, 2);
    assert!(!uk
        .descriptors()
        .iter()
        .any(|d| d.key_id == VehicleSettingKey::SbsWarningDistance));
    let uk_ldws = uk
        .descriptors()
        .into_iter()
        .find(|d| d.key_id == VehicleSettingKey::LdwsTiming)
        .unwrap();
    assert_eq!(uk_ldws.effective_bounds(), (0, 3));

    for bad_dest in [0u8, 13, 254, 255] {
        let unseen = controller_with_safety_trim(bad_dest, 7, 2, 2);
        assert!(
            !unseen.descriptors().iter().any(|d| matches!(
                d.key_id,
                VehicleSettingKey::SbsWarningDistance
                    | VehicleSettingKey::LdwsTiming
                    | VehicleSettingKey::LdwsWarningSensitivity
            )),
            "unseen destination {bad_dest} must fail closed"
        );
    }

    // North America filters out-of-region LdwsTiming (wire 1/4 -> Int 0/3) and
    // LdwsWarningSensitivity (wire 3 -> Int 1 Medium) on RX as well as TX.
    let mut na = VehicleSettingsController::new(true, false);
    let _ = na.on_rx(
        &VehicleSettingsBusDelta {
            safety_trim: crate::bus::SafetyTrimBusDelta {
                destination_region: Some(2),
                pcs_mrcc_type: Some(0),
                fsc_type: Some(2),
                ica_type: Some(2),
            },
            fsc_ldws_timing: Some(1), // Early (0) -> unsupported in NA
            fsc_ldws_warning_sensitivity: Some(3), // Medium (1) -> unsupported in NA
            ..VehicleSettingsBusDelta::default()
        },
        100,
    );
    assert_eq!(na.cached_value(VehicleSettingKey::LdwsTiming), None);
    assert_eq!(
        na.cached_value(VehicleSettingKey::LdwsWarningSensitivity),
        None
    );
    let _ = na.on_rx(
        &VehicleSettingsBusDelta {
            fsc_ldws_timing: Some(4), // Late (3) -> unsupported in NA
            ..VehicleSettingsBusDelta::default()
        },
        110,
    );
    assert_eq!(na.cached_value(VehicleSettingKey::LdwsTiming), None);
    let _ = na.on_rx(
        &VehicleSettingsBusDelta {
            fsc_ldws_timing: Some(2),              // BeforeLine (1) -> valid NA
            fsc_ldws_warning_sensitivity: Some(1), // Often (0) -> valid NA
            ..VehicleSettingsBusDelta::default()
        },
        120,
    );
    assert_eq!(na.cached_value(VehicleSettingKey::LdwsTiming), Some(Int(1)));
    assert_eq!(
        na.cached_value(VehicleSettingKey::LdwsWarningSensitivity),
        Some(Int(0))
    );
}

#[test]
fn hud_persist_rx_not_swallowed_when_tx_disabled_or_after_user_write() {
    // 1. Passive / TX-disabled mode (bcm_live_tx=false or hud_live_tx=false) MUST NOT
    //    permanently swallow live CAN HUD readbacks even when persisted HUD prefs are hydrated.
    for (bcm_tx, hud_tx) in [(false, true), (true, false)] {
        let mut passive = VehicleSettingsController::new(bcm_tx, hud_tx);
        passive.hydrate_persisted_hud(PersistedHudPrefs {
            height: Some(5),
            brightness: Some(-10),
            ..PersistedHudPrefs::default()
        });
        let _ = passive.sync_hud_equipment(true, Some(0), hud_tx, 100);
        let live = passive.on_rx(
            &VehicleSettingsBusDelta {
                hud_height_raw: Some(14),     // live CAN reports 0
                hud_brightness_raw: Some(25), // live CAN reports +5
                ..VehicleSettingsBusDelta::default()
            },
            200,
        );
        assert_eq!(live.events.len(), 2);
        assert_eq!(
            passive.cached_value(VehicleSettingKey::HudHeight),
            Some(Int(0))
        );
        assert_eq!(
            passive.cached_value(VehicleSettingKey::HudBrightness),
            Some(Int(5))
        );
    }

    // 2. PersistedOnly refuses early user 0x0133 writes with BlockedByInterlock until live
    //    0x0124 confirmation; once live-confirmed, a user write clears pre-sync RX suppression
    //    for that key (falling through to the 450 ms pending_tx echo guard) while other
    //    untouched persisted keys stay suppressed until boot sync executes.
    let mut ctrl = VehicleSettingsController::new(true, true);
    ctrl.hydrate_persisted_hud(PersistedHudPrefs {
        height: Some(3),
        brightness: Some(-10),
        ..PersistedHudPrefs::default()
    });
    let _ = ctrl.sync_hud_equipment(true, Some(0), true, 100);
    assert_eq!(
        ctrl.try_write(
            VehicleSettingKey::HudBrightness,
            "",
            Int(4),
            parked_ctx(150)
        ),
        Err((
            AckStatus::BlockedByInterlock,
            "hud hardware not yet confirmed on vehicle bus"
        ))
    );

    ctrl.confirm_hud_live_equipped(true);
    let _ = ctrl
        .try_write(
            VehicleSettingKey::HudBrightness,
            "",
            Int(4),
            parked_ctx(200),
        )
        .unwrap();
    // Inside 450 ms echo guard -> stale RX suppressed for HudBrightness; untouched HudHeight
    // also suppressed by pre-sync guard.
    let inside = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_brightness_raw: Some(22), // +2 (mismatch)
            hud_height_raw: Some(14),     // 0 (stale volatile)
            ..VehicleSettingsBusDelta::default()
        },
        400,
    );
    assert!(inside.events.is_empty());
    // After 450 ms echo guard expires (while boot_sync_pending is still true!), HudBrightness
    // accepts live CAN reconciliation while untouched HudHeight stays protected!
    let after = ctrl.on_rx(
        &VehicleSettingsBusDelta {
            hud_brightness_raw: Some(22), // +2
            hud_height_raw: Some(14),     // 0 (still suppressed until boot sync)
            ..VehicleSettingsBusDelta::default()
        },
        700,
    );
    assert_eq!(after.events.len(), 1);
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudBrightness),
        Some(Int(2))
    );
    assert_eq!(
        ctrl.cached_value(VehicleSettingKey::HudHeight),
        Some(Int(3))
    );
    // Boot sync emits ONLY untouched HudHeight (skipping user-written HudBrightness).
    let (tx, _) = ctrl.take_hud_boot_sync_tx(800);
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0, VehicleSettingKey::HudHeight);
}

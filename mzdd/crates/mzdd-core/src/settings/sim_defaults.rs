// SPDX-License-Identifier: GPL-3.0-or-later
//! Realistic parked US 2016 Mazda3 Grand Touring baseline defaults for `mzd-vm`.

use super::controller::{HudEquipMode, VehicleSettingsController};
use super::{DoorLockVariant, VehicleSettingsStep};
use mzd_protocol::{VehicleSettingKey, VehicleSettingValue};

const VIRTUAL_CMU_DEFAULTS: &[(VehicleSettingKey, VehicleSettingValue)] = &[
    (
        VehicleSettingKey::WalkAwayLock,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::ThreeBlinkTurnSignal,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::AutoHeadlightSensitivity,
        VehicleSettingValue::Int(2),
    ),
    (VehicleSettingKey::HudHeight, VehicleSettingValue::Int(0)),
    (
        VehicleSettingKey::InteriorLightTimeoutSec,
        VehicleSettingValue::Int(15),
    ),
    (
        VehicleSettingKey::AutoRelockTimeSec,
        VehicleSettingValue::Int(60),
    ),
    (
        VehicleSettingKey::RainSensingWipers,
        VehicleSettingValue::Bool(true),
    ),
    (VehicleSettingKey::DoorLockMode, VehicleSettingValue::Int(2)),
    (
        VehicleSettingKey::HudBrightness,
        VehicleSettingValue::Int(0),
    ),
    (
        VehicleSettingKey::InteriorLightDoorOpenMin,
        VehicleSettingValue::Int(30),
    ),
    (
        VehicleSettingKey::HeadlightOffTimerSec,
        VehicleSettingValue::Int(120),
    ),
    (
        VehicleSettingKey::KeylessUnlockMode,
        VehicleSettingValue::Int(0),
    ),
    (
        VehicleSettingKey::KeylessBeepVolume,
        VehicleSettingValue::Int(2),
    ),
    (
        VehicleSettingKey::TurnSignalVolume,
        VehicleSettingValue::Int(1),
    ),
    (
        VehicleSettingKey::HeadlightOnWarningVol,
        VehicleSettingValue::Int(2),
    ),
    (VehicleSettingKey::BsmVolume, VehicleSettingValue::Int(2)),
    (
        VehicleSettingKey::FuelTripASync,
        VehicleSettingValue::Bool(false),
    ),
    (
        VehicleSettingKey::HighBeamControl,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::LdwsAlertSound,
        VehicleSettingValue::Int(0),
    ),
    (VehicleSettingKey::LdwsVolume, VehicleSettingValue::Int(1)),
    (
        VehicleSettingKey::HudActive,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::HudAutoBrightness,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::HudCalibration,
        VehicleSettingValue::Int(0),
    ),
    (
        VehicleSettingKey::DistanceUnitMiles,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::TempUnitFahrenheit,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::SbsEnabled,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::SbsWarningDistance,
        VehicleSettingValue::Int(0),
    ),
    (
        VehicleSettingKey::DrssEnabled,
        VehicleSettingValue::Bool(true),
    ),
    (
        VehicleSettingKey::DrssWarningDistance,
        VehicleSettingValue::Int(0),
    ),
    (VehicleSettingKey::SbsVolume, VehicleSettingValue::Int(2)),
    (
        VehicleSettingKey::ScbsEnabled,
        VehicleSettingValue::Bool(true),
    ),
    (VehicleSettingKey::LdwsTiming, VehicleSettingValue::Int(2)),
    (
        VehicleSettingKey::LdwsWarningSensitivity,
        VehicleSettingValue::Int(2),
    ),
];

impl VehicleSettingsController {
    /// Seed the realistic parked US 2016 Mazda3 Grand Touring baseline (`33` verified settings:
    /// AT6 `DoorLockMode` `0..=5`, Mono ADD HUD base 5 keys, SBS/SCBS/DRSS/LDWS safety suite,
    /// North America units; `HudTilt` absent unless `--type j78` is injected). Used exclusively by
    /// `MzdCoreEngine::new_virtual_cmu`.
    pub fn seed_virtual_cmu_defaults(&mut self) {
        self.door_lock_variant = Some(DoorLockVariant::At6);
        self.safety_trim.seed_virtual_cmu_na_gt();
        self.hud_equip_mode = HudEquipMode::LiveConfirmed;
        self.hud_type = Some(0);
        // Seed raw HUD caches matching neutral defaults (`active=true`, height=0 -> raw 14,
        // brightness=0 -> raw 20, calibration=0 -> raw 2, auto_brightness=true -> raw 0,
        // rotation=0 -> raw 3) so `--equipped off -> --equipped on/--reset` re-hydrates all 5
        // base `Hud*` `HalEvent::VehicleSetting` events identically to live CAN RX.
        self.last_hud_active = Some(true);
        self.last_hud_height_raw = Some(14);
        self.last_hud_brightness_raw = Some(20);
        self.last_hud_calibration_raw = Some(2);
        self.last_hud_auto_brightness_raw = Some(0);
        self.last_hud_rotation_raw = Some(3);
        let mut step = VehicleSettingsStep::default();
        for &(key, val) in VIRTUAL_CMU_DEFAULTS {
            self.promote_key(key, &mut step);
            self.values.insert(key, val);
        }
    }
}

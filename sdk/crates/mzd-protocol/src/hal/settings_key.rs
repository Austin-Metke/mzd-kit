// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed `u16` vehicle/BCM setting key schema (`MZD_VEH_SETTING_*`) and `HalHello` descriptors.

use super::capabilities::CapabilitySupport;

/// Typed `u16` vehicle/BCM setting key IDs (`MZD_VEH_SETTING_*` in `sdk/include/mzd.h`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VehicleSettingKey {
    #[default]
    Custom = 0,
    WalkAwayLock = 1,
    ThreeBlinkTurnSignal = 2,
    AutoHeadlightSensitivity = 3,
    HudHeight = 4,
    InteriorLightTimeoutSec = 5,
    AutoRelockTimeSec = 6,
    RainSensingWipers = 7,
    DoorLockMode = 8,
    HudBrightness = 9,
    HudTilt = 10,
    InteriorLightDoorOpenMin = 11,
    HeadlightOffTimerSec = 12,
    KeylessUnlockMode = 13,
    KeylessBeepVolume = 14,
    TurnSignalVolume = 15,
    HeadlightOnWarningVol = 16,
    BsmVolume = 17,
    BsmEnabled = 18,
    FuelTripASync = 19,
    HighBeamControl = 20,
    LdwsAlertSound = 21,
    LdwsVolume = 22,
    HudActive = 23,
    HudAutoBrightness = 24,
    HudCalibration = 25,
    DistanceUnitMiles = 26,
    TempUnitFahrenheit = 27,
    DrlEnabled = 28,
    ComingHomeLightSec = 29,
    LeavingHomeLight = 30,
    AfsEnabled = 31,
    SbsEnabled = 32,
    SbsWarningDistance = 33,
    DrssEnabled = 34,
    DrssWarningDistance = 35,
    SbsVolume = 36,
    ScbsEnabled = 37,
    LdwsTiming = 38,
    LdwsWarningSensitivity = 39,
}

impl VehicleSettingKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "",
            Self::WalkAwayLock => "walk_away_lock",
            Self::ThreeBlinkTurnSignal => "three_blink_turn_signal",
            Self::AutoHeadlightSensitivity => "auto_headlight_sensitivity",
            Self::HudHeight => "hud_height",
            Self::InteriorLightTimeoutSec => "interior_light_timeout_sec",
            Self::AutoRelockTimeSec => "auto_relock_time_sec",
            Self::RainSensingWipers => "rain_sensing_wipers",
            Self::DoorLockMode => "door_lock_mode",
            Self::HudBrightness => "hud_brightness",
            Self::HudTilt => "hud_tilt",
            Self::InteriorLightDoorOpenMin => "interior_light_door_open_min",
            Self::HeadlightOffTimerSec => "headlight_off_timer_sec",
            Self::KeylessUnlockMode => "keyless_unlock_mode",
            Self::KeylessBeepVolume => "keyless_beep_volume",
            Self::TurnSignalVolume => "turn_signal_volume",
            Self::HeadlightOnWarningVol => "headlight_on_warning_vol",
            Self::BsmVolume => "bsm_volume",
            Self::BsmEnabled => "bsm_enabled",
            Self::FuelTripASync => "fuel_trip_a_sync",
            Self::HighBeamControl => "high_beam_control",
            Self::LdwsAlertSound => "ldws_alert_sound",
            Self::LdwsVolume => "ldws_volume",
            Self::HudActive => "hud_active",
            Self::HudAutoBrightness => "hud_auto_brightness",
            Self::HudCalibration => "hud_calibration",
            Self::DistanceUnitMiles => "distance_unit_miles",
            Self::TempUnitFahrenheit => "temp_unit_fahrenheit",
            Self::DrlEnabled => "drl_enabled",
            Self::ComingHomeLightSec => "coming_home_light_sec",
            Self::LeavingHomeLight => "leaving_home_light",
            Self::AfsEnabled => "afs_enabled",
            Self::SbsEnabled => "sbs_enabled",
            Self::SbsWarningDistance => "sbs_warning_distance",
            Self::DrssEnabled => "drss_enabled",
            Self::DrssWarningDistance => "drss_warning_distance",
            Self::SbsVolume => "sbs_volume",
            Self::ScbsEnabled => "scbs_enabled",
            Self::LdwsTiming => "ldws_timing",
            Self::LdwsWarningSensitivity => "ldws_warning_sensitivity",
        }
    }

    pub fn from_key_str(s: &str) -> Self {
        match s {
            "walk_away_lock" => Self::WalkAwayLock,
            "three_blink_turn_signal" => Self::ThreeBlinkTurnSignal,
            "auto_headlight_sensitivity" => Self::AutoHeadlightSensitivity,
            "hud_height" => Self::HudHeight,
            "interior_light_timeout_sec" => Self::InteriorLightTimeoutSec,
            "auto_relock_time_sec" | "auto_relock_s" => Self::AutoRelockTimeSec,
            "rain_sensing_wipers" => Self::RainSensingWipers,
            "door_lock_mode" => Self::DoorLockMode,
            "hud_brightness" => Self::HudBrightness,
            "hud_tilt" => Self::HudTilt,
            "interior_light_door_open_min" => Self::InteriorLightDoorOpenMin,
            "headlight_off_timer_sec" => Self::HeadlightOffTimerSec,
            "keyless_unlock_mode" => Self::KeylessUnlockMode,
            "keyless_beep_volume" => Self::KeylessBeepVolume,
            "turn_signal_volume" => Self::TurnSignalVolume,
            "headlight_on_warning_vol" => Self::HeadlightOnWarningVol,
            "bsm_volume" => Self::BsmVolume,
            "bsm_enabled" => Self::BsmEnabled,
            "fuel_trip_a_sync" => Self::FuelTripASync,
            "high_beam_control" => Self::HighBeamControl,
            "ldws_alert_sound" => Self::LdwsAlertSound,
            "ldws_volume" => Self::LdwsVolume,
            "hud_active" => Self::HudActive,
            "hud_auto_brightness" => Self::HudAutoBrightness,
            "hud_calibration" => Self::HudCalibration,
            "distance_unit_miles" => Self::DistanceUnitMiles,
            "temp_unit_fahrenheit" => Self::TempUnitFahrenheit,
            "drl_enabled" => Self::DrlEnabled,
            "coming_home_light_sec" => Self::ComingHomeLightSec,
            "leaving_home_light" => Self::LeavingHomeLight,
            "afs_enabled" => Self::AfsEnabled,
            "sbs_enabled" => Self::SbsEnabled,
            "sbs_warning_distance" => Self::SbsWarningDistance,
            "drss_enabled" => Self::DrssEnabled,
            "drss_warning_distance" => Self::DrssWarningDistance,
            "sbs_volume" => Self::SbsVolume,
            "scbs_enabled" => Self::ScbsEnabled,
            "ldws_timing" => Self::LdwsTiming,
            "ldws_warning_sensitivity" => Self::LdwsWarningSensitivity,
            _ => Self::Custom,
        }
    }

    /// True when this typed key carries a [`super::messages::VehicleSettingValue::Bool`] payload.
    #[inline]
    pub const fn is_bool(self) -> bool {
        matches!(
            self,
            Self::WalkAwayLock
                | Self::ThreeBlinkTurnSignal
                | Self::RainSensingWipers
                | Self::BsmEnabled
                | Self::FuelTripASync
                | Self::HighBeamControl
                | Self::HudActive
                | Self::HudAutoBrightness
                | Self::DistanceUnitMiles
                | Self::TempUnitFahrenheit
                | Self::DrlEnabled
                | Self::LeavingHomeLight
                | Self::AfsEnabled
                | Self::SbsEnabled
                | Self::DrssEnabled
                | Self::ScbsEnabled
        )
    }

    /// True when this key belongs to Mazda Active Driving Display (ADD HUD, VIP `0x0133`).
    #[inline]
    pub const fn is_hud(self) -> bool {
        matches!(
            self,
            Self::HudHeight
                | Self::HudBrightness
                | Self::HudTilt
                | Self::HudActive
                | Self::HudAutoBrightness
                | Self::HudCalibration
        )
    }

    /// True when this key belongs to cluster display units (VIP `0x0131`).
    #[inline]
    pub const fn is_unit(self) -> bool {
        matches!(self, Self::DistanceUnitMiles | Self::TempUnitFahrenheit)
    }

    /// True when writing this key requires the vehicle to be parked (`speed == 0`, not `D`/`L`/`R`).
    ///
    /// Chassis / door / lighting / turn / safety writes (`0x0125`, `0x0127`, `0x0129`, `0x012D`,
    /// `0x012F`, `0x0131 [DD 51]`, `0x0135`) require a parked vehicle, whereas HUD (`0x0133`) and
    /// cluster Units (`0x0131 [DD 4C/4E]`) are allowed whenever ignition is on and Reverse is inactive.
    #[inline]
    pub const fn requires_parked(self) -> bool {
        !(self.is_hud() || self.is_unit())
    }

    /// Legacy 32-bit `HalHello::verified_bcm_mask` bit for keys `1..=31` (`0` for `Custom` and
    /// extended keys `>= 32`, which are discovered via `HalHello::vehicle_settings` `u16` descriptors).
    #[inline]
    pub const fn mask_bit(self) -> u32 {
        let id = self as u16;
        if id == 0 || id >= 32 {
            0
        } else {
            1u32 << id
        }
    }
}

impl TryFrom<u16> for VehicleSettingKey {
    type Error = u16;
    fn try_from(v: u16) -> Result<Self, u16> {
        match v {
            0 => Ok(Self::Custom),
            1 => Ok(Self::WalkAwayLock),
            2 => Ok(Self::ThreeBlinkTurnSignal),
            3 => Ok(Self::AutoHeadlightSensitivity),
            4 => Ok(Self::HudHeight),
            5 => Ok(Self::InteriorLightTimeoutSec),
            6 => Ok(Self::AutoRelockTimeSec),
            7 => Ok(Self::RainSensingWipers),
            8 => Ok(Self::DoorLockMode),
            9 => Ok(Self::HudBrightness),
            10 => Ok(Self::HudTilt),
            11 => Ok(Self::InteriorLightDoorOpenMin),
            12 => Ok(Self::HeadlightOffTimerSec),
            13 => Ok(Self::KeylessUnlockMode),
            14 => Ok(Self::KeylessBeepVolume),
            15 => Ok(Self::TurnSignalVolume),
            16 => Ok(Self::HeadlightOnWarningVol),
            17 => Ok(Self::BsmVolume),
            18 => Ok(Self::BsmEnabled),
            19 => Ok(Self::FuelTripASync),
            20 => Ok(Self::HighBeamControl),
            21 => Ok(Self::LdwsAlertSound),
            22 => Ok(Self::LdwsVolume),
            23 => Ok(Self::HudActive),
            24 => Ok(Self::HudAutoBrightness),
            25 => Ok(Self::HudCalibration),
            26 => Ok(Self::DistanceUnitMiles),
            27 => Ok(Self::TempUnitFahrenheit),
            28 => Ok(Self::DrlEnabled),
            29 => Ok(Self::ComingHomeLightSec),
            30 => Ok(Self::LeavingHomeLight),
            31 => Ok(Self::AfsEnabled),
            32 => Ok(Self::SbsEnabled),
            33 => Ok(Self::SbsWarningDistance),
            34 => Ok(Self::DrssEnabled),
            35 => Ok(Self::DrssWarningDistance),
            36 => Ok(Self::SbsVolume),
            37 => Ok(Self::ScbsEnabled),
            38 => Ok(Self::LdwsTiming),
            39 => Ok(Self::LdwsWarningSensitivity),
            other => Err(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VehicleSettingDescriptor {
    pub key_id: VehicleSettingKey,
    pub key: String,
    pub support: CapabilitySupport,
    /// `0` = boolean (`VehicleSettingValue::Bool`), `1` = signed 32-bit int (`VehicleSettingValue::Int`).
    pub value_kind: u8,
    pub live_tx: bool,
    /// Optional authoritative trim-specific inclusive minimum (`Some` when advertised by Layer 1).
    pub min_value: Option<i8>,
    /// Optional authoritative trim-specific inclusive maximum (`Some` when advertised by Layer 1).
    pub max_value: Option<i8>,
}

impl VehicleSettingDescriptor {
    /// Effective `(min, max)` inclusive bounds, preferring Layer-1 trim-advertised bounds when
    /// present and falling back to [`VehicleSettingKey::default_bounds`] for legacy daemons.
    #[inline]
    pub const fn effective_bounds(&self) -> (i32, i32) {
        match (self.min_value, self.max_value) {
            (Some(lo), Some(hi)) => (lo as i32, hi as i32),
            _ => self.key_id.default_bounds(),
        }
    }
}

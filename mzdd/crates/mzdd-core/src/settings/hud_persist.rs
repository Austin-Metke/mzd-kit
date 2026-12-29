// SPDX-License-Identifier: GPL-3.0-or-later
//! Owning persistence & once-per-boot IG-ON VIP `0x0133` re-sync state for Mazda ADD HUD settings.
//!
//! Gen-1 ADD HUD (`0x0133`) parameters reset to cluster defaults across ACC-OFF power cycles, so
//! Layer 1 persists explicit user writes (`hud_active`, `hud_auto_brightness`, `hud_brightness`,
//! `hud_calibration`, `hud_height`) in `hw-prefs.cfg`, hydrates them immediately for connecting
//! guests, and replays only saved fields once on IG-ON boot (non-Reverse, active power, HUD live).

use super::codec::encode_setting_tx;
use super::controller::VehicleSettingsController;
use super::SETTING_TX_SETTLE_MS;
use crate::bus::HwBusCommand;
use mzd_protocol::{HalEvent, VehicleSettingKey, VehicleSettingValue};

const BIT_ACTIVE: u8 = 1 << 0;
const BIT_HEIGHT: u8 = 1 << 1;
const BIT_AUTO_BRIGHTNESS: u8 = 1 << 2;
const BIT_CALIBRATION: u8 = 1 << 3;
const BIT_BRIGHTNESS: u8 = 1 << 4;

const fn bit_for(key: VehicleSettingKey) -> u8 {
    match key {
        VehicleSettingKey::HudActive => BIT_ACTIVE,
        VehicleSettingKey::HudHeight => BIT_HEIGHT,
        VehicleSettingKey::HudAutoBrightness => BIT_AUTO_BRIGHTNESS,
        VehicleSettingKey::HudCalibration => BIT_CALIBRATION,
        VehicleSettingKey::HudBrightness => BIT_BRIGHTNESS,
        _ => 0,
    }
}

/// Persisted user ADD HUD preferences stored in `hw-prefs.cfg`.
///
/// Every field defaults to `None` so never-written settings remain untouched and legacy
/// `hw-prefs.cfg` files trigger zero speculative `0x0133` boot writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PersistedHudPrefs {
    pub active: Option<bool>,
    pub auto_brightness: Option<bool>,
    pub brightness: Option<i8>,
    pub calibration: Option<i8>,
    pub height: Option<i8>,
}

impl PersistedHudPrefs {
    pub const fn is_empty(&self) -> bool {
        self.active.is_none()
            && self.auto_brightness.is_none()
            && self.brightness.is_none()
            && self.calibration.is_none()
            && self.height.is_none()
    }

    pub fn sanitize(&mut self) {
        if let Some(v) = self.brightness {
            self.brightness = Some(v.clamp(-20, 20));
        }
        if let Some(v) = self.calibration {
            self.calibration = Some(v.clamp(-2, 2));
        }
        if let Some(v) = self.height {
            self.height = Some(v.clamp(-13, 13));
        }
    }

    pub const fn value_for(&self, key: VehicleSettingKey) -> Option<VehicleSettingValue> {
        match key {
            VehicleSettingKey::HudActive => match self.active {
                Some(b) => Some(VehicleSettingValue::Bool(b)),
                None => None,
            },
            VehicleSettingKey::HudAutoBrightness => match self.auto_brightness {
                Some(b) => Some(VehicleSettingValue::Bool(b)),
                None => None,
            },
            VehicleSettingKey::HudBrightness => match self.brightness {
                Some(v) => Some(VehicleSettingValue::Int(v as i32)),
                None => None,
            },
            VehicleSettingKey::HudCalibration => match self.calibration {
                Some(v) => Some(VehicleSettingValue::Int(v as i32)),
                None => None,
            },
            VehicleSettingKey::HudHeight => match self.height {
                Some(v) => Some(VehicleSettingValue::Int(v as i32)),
                None => None,
            },
            _ => None,
        }
    }
}

/// Owning boot-sync & user-write latch for the 5 persisted `0x0133` ADD HUD settings.
#[derive(Debug, Clone, Default)]
pub(super) struct HudPersistState {
    prefs: PersistedHudPrefs,
    boot_sync_pending: bool,
    user_written_mask: u8,
}

impl HudPersistState {
    pub(super) fn hydrate(&mut self, mut prefs: PersistedHudPrefs) {
        prefs.sanitize();
        self.prefs = prefs;
        self.boot_sync_pending = !self.prefs.is_empty();
        self.user_written_mask = 0;
    }

    #[inline]
    pub(super) const fn prefs(&self) -> PersistedHudPrefs {
        self.prefs
    }

    #[inline]
    pub(super) const fn has_pending_boot_sync(&self) -> bool {
        self.boot_sync_pending && !self.prefs.is_empty()
    }

    pub(super) fn clear_boot_sync(&mut self) {
        self.boot_sync_pending = false;
    }

    /// Re-arm once-per-power-cycle `0x0133` re-sync when returning from stealth dark or quiesce
    /// power sleep (when the cluster/HUD lost power and reset to volatile defaults).
    pub(super) fn rearm_after_power_sleep(&mut self) {
        if !self.prefs.is_empty() {
            self.boot_sync_pending = true;
            self.user_written_mask = 0;
        }
    }

    /// True when a stale pre-sync volatile CAN readback for `key` must not overwrite the
    /// persisted value before the IG-ON `0x0133` boot sync executes.
    #[inline]
    pub(super) fn suppresses_pre_sync_rx(&self, key: VehicleSettingKey) -> bool {
        self.boot_sync_pending
            && (self.user_written_mask & bit_for(key)) == 0
            && self.prefs.value_for(key).is_some()
    }

    /// Record an explicit user write for one of the 5 persisted HUD keys.
    /// Returns `true` when `hw-prefs.cfg` should be persisted.
    pub(super) fn record_user_write(
        &mut self,
        key: VehicleSettingKey,
        value: VehicleSettingValue,
    ) -> bool {
        match (key, value) {
            (VehicleSettingKey::HudActive, VehicleSettingValue::Bool(b)) => {
                self.prefs.active = Some(b);
                self.user_written_mask |= BIT_ACTIVE;
                true
            }
            (VehicleSettingKey::HudAutoBrightness, VehicleSettingValue::Bool(b)) => {
                self.prefs.auto_brightness = Some(b);
                self.user_written_mask |= BIT_AUTO_BRIGHTNESS;
                true
            }
            (VehicleSettingKey::HudBrightness, VehicleSettingValue::Int(v)) => {
                self.prefs.brightness = Some(v.clamp(-20, 20) as i8);
                self.user_written_mask |= BIT_BRIGHTNESS;
                true
            }
            (VehicleSettingKey::HudCalibration, VehicleSettingValue::Int(v)) => {
                self.prefs.calibration = Some(v.clamp(-2, 2) as i8);
                self.user_written_mask |= BIT_CALIBRATION;
                true
            }
            (VehicleSettingKey::HudHeight, VehicleSettingValue::Int(v)) => {
                self.prefs.height = Some(v.clamp(-13, 13) as i8);
                self.user_written_mask |= BIT_HEIGHT;
                true
            }
            _ => false,
        }
    }

    /// Return all persisted `(key, value)` pairs in deterministic order for hydration.
    pub(super) fn all_persisted_entries(&self) -> Vec<(VehicleSettingKey, VehicleSettingValue)> {
        let keys = [
            VehicleSettingKey::HudActive,
            VehicleSettingKey::HudHeight,
            VehicleSettingKey::HudAutoBrightness,
            VehicleSettingKey::HudCalibration,
            VehicleSettingKey::HudBrightness,
        ];
        keys.into_iter()
            .filter_map(|k| self.prefs.value_for(k).map(|v| (k, v)))
            .collect()
    }

    /// Consume the one-shot IG-ON boot sync latch and return all persisted `(key, value)` pairs
    /// not already explicitly written by the user in this boot.
    pub(super) fn take_boot_sync_entries(
        &mut self,
    ) -> Vec<(VehicleSettingKey, VehicleSettingValue)> {
        if !self.boot_sync_pending {
            return Vec::new();
        }
        self.boot_sync_pending = false;
        let ordered = [
            (VehicleSettingKey::HudActive, BIT_ACTIVE),
            (VehicleSettingKey::HudHeight, BIT_HEIGHT),
            (VehicleSettingKey::HudAutoBrightness, BIT_AUTO_BRIGHTNESS),
            (VehicleSettingKey::HudCalibration, BIT_CALIBRATION),
            (VehicleSettingKey::HudBrightness, BIT_BRIGHTNESS),
        ];
        ordered
            .into_iter()
            .filter(|&(_, bit)| (self.user_written_mask & bit) == 0)
            .filter_map(|(k, _)| self.prefs.value_for(k).map(|v| (k, v)))
            .collect()
    }
}

/// True when `key` is one of the 5 volatile Gen-1 ADD HUD `0x0133` settings persisted in
/// `hw-prefs.cfg` and replayed on IG-ON boot.
#[inline]
pub const fn is_persisted_hud_key(key: VehicleSettingKey) -> bool {
    matches!(
        key,
        VehicleSettingKey::HudActive
            | VehicleSettingKey::HudAutoBrightness
            | VehicleSettingKey::HudBrightness
            | VehicleSettingKey::HudCalibration
            | VehicleSettingKey::HudHeight
    )
}

impl VehicleSettingsController {
    /// Hydrate persisted `0x0133` ADD HUD settings loaded from `hw-prefs.cfg` on boot.
    pub fn hydrate_persisted_hud(&mut self, prefs: PersistedHudPrefs) {
        self.hud_persist.hydrate(prefs);
        if self.hud_equip_mode.is_equipped() {
            for (key, val) in self.hud_persist.all_persisted_entries() {
                self.values.insert(key, val);
            }
        }
    }

    /// Snapshot current persisted ADD HUD preferences for atomic `hw-prefs.cfg` serialization.
    #[inline]
    pub const fn persisted_hud_prefs(&self) -> PersistedHudPrefs {
        self.hud_persist.prefs()
    }

    /// True while persisted ADD HUD settings are awaiting their one-shot IG-ON `0x0133` replay.
    #[inline]
    pub const fn has_pending_hud_boot_sync(&self) -> bool {
        self.hud_persist.has_pending_boot_sync()
    }

    /// Re-arm one-shot `0x0133` HUD replay after ACC-OFF stealth/quiesce power sleep.
    pub fn rearm_hud_boot_sync_after_sleep(&mut self) {
        self.hud_persist.rearm_after_power_sleep();
    }

    /// Consume the one-shot IG-ON boot sync latch and emit `0x0133` TX commands + `450 ms` echo
    /// guards for all persisted ADD HUD preferences (excluding any key already written by the user).
    pub fn take_hud_boot_sync_tx(
        &mut self,
        now_ms: u64,
    ) -> (
        Vec<(VehicleSettingKey, VehicleSettingValue, HwBusCommand)>,
        Vec<HalEvent>,
    ) {
        if !self.hud_equip_mode.is_live_confirmed()
            || !self.bcm_live_tx
            || !self.hud_live_tx
            || !self.hud_persist.has_pending_boot_sync()
        {
            return (Vec::new(), Vec::new());
        }
        let entries = self.hud_persist.take_boot_sync_entries();
        let mut tx = Vec::with_capacity(entries.len());
        let mut events = Vec::new();
        for (key, val) in entries {
            let Some(cmd) = encode_setting_tx(key, val, None) else {
                continue;
            };
            self.pending_tx
                .insert(key, (val, now_ms.saturating_add(SETTING_TX_SETTLE_MS)));
            if self.values.get(&key) != Some(&val) {
                self.values.insert(key, val);
                if self.specs.contains_key(&key) {
                    events.push(HalEvent::VehicleSetting {
                        key_id: key,
                        key: key.as_str().to_owned(),
                        value: val,
                    });
                }
            }
            tx.push((key, val, cmd));
        }
        (tx, events)
    }
}

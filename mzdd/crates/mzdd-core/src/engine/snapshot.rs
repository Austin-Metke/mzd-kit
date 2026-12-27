// SPDX-License-Identifier: GPL-3.0-or-later
//! Snapshots, `HalHello`, initial event replay, lifecycle interlocks, and hardware prefs export.

use super::state::MzdCoreEngine;
use crate::power::{
    evaluate_lifecycle_interlock, BatteryFlashGate, InterlockInputs, StockBackupStatus,
    VIP_ALIVE_MAX_AGE_MS,
};
use crate::prefs::HwPrefs;
use mzd_protocol::{
    CameraSignalState, CapabilitySupport, GuestStorageInfo, HalEvent, HalHello, InterlockBlock,
    MzdFlags, StateSnapshot, UsbBundleInfo,
};

use super::types::DrmFailoverMode;

impl MzdCoreEngine {
    /// Snapshot current single-owner display & audio HW policies for atomic persistence.
    pub fn export_hw_prefs(&self) -> HwPrefs {
        let mut prefs = HwPrefs {
            night_mode: self.backlight.night_policy(),
            day_pct: self.backlight.day_percent(),
            night_pct: self.backlight.night_percent(),
            night_trim_step: self.backlight.night_trim_step(),
            screen_off_timeout_s: self.backlight.auto_off_timeout_s(),
            wake_for_nav: self.backlight.wake_for_nav(),
            media_vol: self.audio.media_volume(),
            nav_vol: self.audio.nav_volume(),
            call_vol: self.audio.call_volume(),
            music_muted: self.audio.is_music_muted(),
            camera_ever_detected: self.cam.ever_detected,
            hud_equipped: self.hud.equipped,
            ieloop_equipped: self.telem.ieloop_equipped,
            eq: self.audio.eq_values().clone(),
        };
        prefs.sanitize(self.audio.max_volume());
        prefs
    }

    pub(super) fn has_hud_hello(&self) -> bool {
        (self.cfg.hw.has_hud && self.hud.equipped != Some(false))
            || self.oem.policy.hud_support != CapabilitySupport::Unsupported
    }

    pub fn build_hello(&self) -> HalHello {
        HalHello {
            board_id: self.cfg.board_id.clone(),
            display: [800, 480],
            has_backup_camera: self.cfg.hw.has_backup_camera,
            has_carplay: true,
            has_tuner: true,
            has_hud: self.has_hud_hello(),
            hud_support: self.oem.policy.hud_support,
            hud_live_tx_enabled: self.oem.policy.hud_live_tx,
            bose_amp: self.audio.is_bose(),
            max_volume: self.audio.max_volume(),
            region: self.cfg.region,
            boot1_bytes: self.cfg.boot1_bytes,
            verified_eq_mask: self.audio.verified_eq_mask(),
            verified_bcm_mask: self.oem.verified_bcm_mask(),
            audio_eq: self.audio.eq_descriptors(),
            vehicle_settings: self.oem.setting_descriptors(),
            guest_storage: GuestStorageInfo {
                path: self.cfg.guest_storage_path.clone(),
                backing: self.cfg.guest_storage_backing,
                quota_bytes: self.cfg.guest_storage_quota_bytes,
            },
        }
    }

    pub fn initial_events(&self, now_ms: u64) -> Vec<HalEvent> {
        let mut events = vec![
            self.power.to_hal_event(now_ms),
            self.backlight.to_hal_event(self.is_drm_failover_active()),
            self.audio.to_hal_event(now_ms),
            HalEvent::Reverse {
                engaged: self.dual_rev.is_effective_reverse(),
                source: self.dual_rev.primary_source(),
            },
            HalEvent::Camera {
                signal: self.cam.signal,
                standard: self.cam.standard,
                power_good: self.cam.power_good,
            },
            self.vehicle_event(),
            self.tuner.to_hal_event(),
            self.bluetooth_event(),
            self.lifecycle_event(now_ms),
        ];
        events.extend(self.time_sources.replay_events());
        if let Some(ref bundle) = self.guest.usb_bundle {
            events.push(HalEvent::UsbBundleReady(bundle.clone()));
        }
        if !self.telem.powertrain.is_empty() {
            events.push(HalEvent::Powertrain(self.telem.powertrain));
        }
        if let Some(ref fix) = self.telem.last_gnss_fix {
            events.push(HalEvent::GnssFix(fix.clone()));
        }
        events.extend(self.oem.initial_setting_events());
        events
    }

    fn snapshot_flags(&self, now_ms: u64) -> u32 {
        let mut flags = 0u32;
        let bits = [
            (self.dual_rev.is_gpio_reverse(), MzdFlags::REVERSE_GPIO),
            (self.dual_rev.is_vip_reverse(), MzdFlags::REVERSE_VIP),
            (
                self.dual_rev.is_effective_reverse(),
                MzdFlags::REVERSE_ACTIVE,
            ),
            (self.power.acc_on(), MzdFlags::ACC_ON),
            (self.power.is_stealth_dark(), MzdFlags::STEALTH_DARK),
            (self.backlight.effective_night_mode(), MzdFlags::NIGHT_MODE),
            (self.backlight.is_screen_off(), MzdFlags::SCREEN_OFF),
            (self.audio.is_muted_for_state(), MzdFlags::MUTED),
            (self.audio.is_bose(), MzdFlags::BOSE_AMP),
            (self.is_drm_failover_active(), MzdFlags::DRM_FAILOVER),
            (self.power.is_prewake_active(), MzdFlags::PREWAKE_ACTIVE),
            (self.power.is_quiescing(), MzdFlags::QUIESCING),
            (self.guest.hal_ready, MzdFlags::HAL_READY),
            (self.telem.parking_brake, MzdFlags::PARKING_BRAKE),
            (self.audio.is_ducked(), MzdFlags::DUCKED),
            (
                self.cam.signal == CameraSignalState::Locked,
                MzdFlags::CAMERA_LOCKED,
            ),
            (self.guest.guest_ready, MzdFlags::GUEST_READY),
            (
                self.is_bt_pairing_active_or_pending(),
                MzdFlags::BT_PAIRING_ACTIVE,
            ),
            (
                matches!(self.drm.mode, DrmFailoverMode::CrashLoopBanner { .. }),
                MzdFlags::CRASH_RECOVERY,
            ),
            (
                self.power.is_power_hold_active(),
                MzdFlags::POWER_HOLD_ACTIVE,
            ),
            (self.power.is_battery_fresh(now_ms), MzdFlags::BATTERY_FRESH),
            (self.cfg.boot.live_usb, MzdFlags::LIVE_USB),
        ];
        for (active, bit) in bits {
            if active {
                flags |= bit;
            }
        }
        flags
    }

    pub fn snapshot(&self, now_ms: u64) -> StateSnapshot {
        let latched = self.audio.latched_stream(now_ms);
        StateSnapshot {
            magic: mzd_protocol::MZD_STATE_MAGIC,
            version: mzd_protocol::MZD_STATE_VERSION,
            size_bytes: mzd_protocol::MZD_STATE_SIZE,
            seq: 0,
            flags: self.snapshot_flags(now_ms),
            mono_ms: now_ms,
            battery_mv: self.power.battery_mv().unwrap_or(0),
            speed_kph_x10: self.telem.speed_kph_x10,
            steering_deg_x10: self.telem.steering_deg_x10,
            backlight_pct: self.backlight.backlight_pct(),
            scrim_alpha: self.backlight.scrim_alpha(),
            volume: self.audio.stream_volume(latched),
            max_volume: self.audio.max_volume(),
            active_stream: self.audio.active_stream() as u8,
            gear: self.telem.gear as u8,
            ignition: self.power.ignition as u8,
            camera_sig_state: self.cam.signal as u8,
            boot_phase: self.guest.boot_phase,
            power_phase: self.power.power_phase() as u8,
            _reserved: [0; 24],
        }
    }

    pub(super) fn vehicle_event(&self) -> HalEvent {
        HalEvent::Vehicle {
            speed_kph_x10: self.telem.speed_kph_x10,
            gear: self.telem.gear,
            parking_brake: self.telem.parking_brake,
            steering_deg_x10: self.telem.steering_deg_x10,
            night_mode: self.backlight.effective_night_mode(),
            dimmer_level: self.backlight.dimmer_level(),
        }
    }

    pub(super) fn bluetooth_event(&self) -> HalEvent {
        HalEvent::Bluetooth {
            adapter_name: self.bt.adapter_name.clone(),
            discoverable: self.bt.discoverable,
            remaining_s: self.bt.remaining_s,
            pairable: self.bt.pairable,
            bt_ready: self.bt_ready(),
            devices: self.bt.devices.clone(),
            fault: self.bt.fault.clone(),
        }
    }

    pub(super) fn is_vip_alive(&self, now_ms: u64) -> bool {
        self.cfg.allow_sim_inject
            || self
                .telem
                .bus_last_rx_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= VIP_ALIVE_MAX_AGE_MS)
    }

    pub(super) fn interlock_inputs(&self, now_ms: u64) -> InterlockInputs {
        let vip_alive = self.is_vip_alive(now_ms);
        let battery_safe = self.power.is_battery_fresh_and_safe(now_ms)
            || (self.cfg.allow_sim_inject
                && self
                    .power
                    .battery_mv()
                    .is_some_and(|mv| mv >= crate::power::MIN_SAFE_BATTERY_MV));
        InterlockInputs {
            reverse_active: self.dual_rev.is_effective_reverse(),
            acc_on: self.power.acc_on(),
            safe_shutdown: self.power.safe_shutdown(),
            vip_alive,
            speed_kph_x10: self.telem.speed_kph_x10,
            battery_gate: if battery_safe {
                BatteryFlashGate::Safe
            } else {
                BatteryFlashGate::Insufficient
            },
            stock_backup: if self.cfg.stock_backup_verified {
                StockBackupStatus::Verified
            } else {
                StockBackupStatus::Unverified
            },
        }
    }

    /// True when Two-Stage `/dev/mmcblk0p4` flash actions (`CmdUninstall`, `CmdUsbUpdate(Install)`)
    /// can actually execute on this boot (`!live_usb` and `two_stage_installed != Some(false)`).
    pub(super) fn can_two_stage_flash(&self) -> bool {
        !self.cfg.boot.live_usb && self.cfg.boot.two_stage_installed.unwrap_or(true)
    }

    /// True if `mzd-boot usb-prompt` may offer the Install Fast-Boot option for the active bundle.
    pub fn can_install_active_bundle(&self) -> bool {
        self.can_two_stage_flash()
            && self.cfg.stock_backup_verified
            && self
                .guest
                .usb_bundle
                .as_ref()
                .is_some_and(|b| b.can_install)
    }

    pub(super) fn bundle_fingerprint(info: &UsbBundleInfo) -> String {
        if !info.sha256.is_empty() {
            info.sha256.clone()
        } else {
            format!("{}::{}", info.name, info.bundle_dir)
        }
    }

    pub(super) fn current_bundle_key(&self) -> Option<String> {
        self.guest.usb_bundle.as_ref().map(Self::bundle_fingerprint)
    }

    pub(super) fn is_boot_prompt_eligible(&self) -> bool {
        if self.guest.opt_out.boot_ui
            || self.dual_rev.is_effective_reverse()
            || !self.power.acc_on()
            || self.power.is_quiescing()
            || self.power.is_safe_shutdown_seen()
            || self.power.is_stealth_dark()
            || self.telem.speed_kph_x10 > 0
        {
            return false;
        }
        let Some(ref info) = self.guest.usb_bundle else {
            return false;
        };
        if !info.present {
            return false;
        }
        let fp = Self::bundle_fingerprint(info);
        self.guest.dismissed_bundle_key.as_deref() != Some(fp.as_str())
    }

    pub(super) fn can_reboot_stock_available(&self) -> bool {
        self.cfg.boot.can_reboot_stock || self.cfg.stock_backup_verified || self.cfg.boot.live_usb
    }

    pub(super) fn reboot_stock_interlock(&self, now_ms: u64) -> InterlockBlock {
        let mut inp = self.interlock_inputs(now_ms);
        inp.stock_backup = if self.can_reboot_stock_available() {
            StockBackupStatus::Verified
        } else {
            StockBackupStatus::Unverified
        };
        evaluate_lifecycle_interlock(inp, false)
    }

    pub(super) fn lifecycle_event(&self, now_ms: u64) -> HalEvent {
        let inp = self.interlock_inputs(now_ms);
        let reboot_block = self.reboot_stock_interlock(now_ms);
        let flash_block = evaluate_lifecycle_interlock(inp, true);
        let block = if reboot_block != InterlockBlock::None {
            reboot_block
        } else {
            flash_block
        };
        HalEvent::Lifecycle {
            storage: self.cfg.guest_storage_backing,
            can_reboot_stock: self.can_reboot_stock_available()
                && reboot_block == InterlockBlock::None,
            can_uninstall: self.can_two_stage_flash() && flash_block == InterlockBlock::None,
            usb_update_ready: self.guest.usb_bundle.is_some(),
            first_boot_notice: false,
            interlock_block: block,
        }
    }
}

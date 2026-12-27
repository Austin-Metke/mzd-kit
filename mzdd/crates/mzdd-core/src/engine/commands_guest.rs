// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest session, DRM master, power-hold, storage sync, and OS lifecycle `HalCommand` handlers.

use super::state::MzdCoreEngine;
use super::types::{
    err_ack, ok_ack, DrmFailoverMode, EngineStepOutput, LifecycleRequest, UsbUpdateRequest,
};
use crate::bus::HwBusCommand;
use crate::power::{evaluate_lifecycle_interlock, evaluate_usb_try_interlock};
use mzd_protocol::{
    AckStatus, HalAck, HalCommand, HalEvent, InterlockBlock, UsbUpdateMode, GUEST_CAP_BOOT_UI,
    GUEST_CAP_EXTENDED_TELEMETRY, GUEST_CAP_REVERSE_RENDER,
};

impl MzdCoreEngine {
    fn replay_extended_telemetry(&self, out: &mut EngineStepOutput) {
        if let Some(eem) = self.eco.eco_snapshot() {
            out.unicast_events.push(HalEvent::EnergyEconomy(eem));
        }
        if let Some(maint) = self.eco.maint_snapshot() {
            out.unicast_events.push(HalEvent::Maintenance(maint));
        }
        if !self.telem.vehicle_capabilities.is_empty() {
            out.unicast_events.push(HalEvent::VehicleCapabilities(
                self.telem.vehicle_capabilities,
            ));
        }
        if !self.telem.keyless_driver.is_empty() {
            out.unicast_events
                .push(HalEvent::KeylessAndDriver(self.telem.keyless_driver));
        }
        if !self.body_safety.body_lighting_wipers.is_empty() {
            out.unicast_events.push(HalEvent::BodyLightingWipers(
                self.body_safety.body_lighting_wipers,
            ));
        }
        if !self.body_safety.safety_adas.is_empty() {
            out.unicast_events
                .push(HalEvent::SafetyAndAdas(self.body_safety.safety_adas));
        }
        if !self.telem.parking_sensors.is_empty() {
            out.unicast_events
                .push(HalEvent::ParkingSensors(self.telem.parking_sensors));
        }
        if !self.telem.vehicle_dynamics.is_empty() {
            out.unicast_events
                .push(HalEvent::VehicleDynamics(self.telem.vehicle_dynamics));
        }
        if !self.hud.status.is_empty() {
            out.unicast_events
                .push(HalEvent::HudStatus(self.hud.status));
        }
        if !self.warnings.vehicle_warnings.is_empty() {
            out.unicast_events
                .push(HalEvent::VehicleWarnings(self.warnings.vehicle_warnings));
        }
        if !self.telem.vehicle_clock.is_empty() {
            out.unicast_events
                .push(HalEvent::VehicleClock(self.telem.vehicle_clock));
        }
    }

    fn handle_guest_ready(
        &mut self,
        caps: u32,
        peer_pid: Option<libc::pid_t>,
        client_id: u64,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        if client_id != 0 {
            self.guest.primary_guest_id = Some(client_id);
        }
        if peer_pid.is_some() {
            self.guest.primary_guest_pid = peer_pid;
        }
        self.guest.boot_phase = 2;
        self.guest.guest_ready = true;
        self.guest.opt_out.reverse_render = (caps & GUEST_CAP_REVERSE_RENDER) != 0;
        self.guest.opt_out.boot_ui = (caps & GUEST_CAP_BOOT_UI) != 0;
        self.drm.guest_drm_yielded = false;
        self.drm.boot_prompt_yield_deadline_ms = None;
        self.drm.consec_crashes_without_ready = 0;
        if self.guest.last_heartbeat_ms.is_some() {
            self.guest.last_heartbeat_ms = Some(now_ms);
        }
        out.healthy_file_state = Some(true);
        out.bus_tx.push(HwBusCommand::NormalMode);
        if matches!(self.drm.mode, DrmFailoverMode::CrashLoopBanner { .. }) {
            self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
        }
        // Arm any pre-ready zero-flash transient scale ramp strictly at Frame 0 reveal,
        // then wake LVDS panel & apply PWM!
        self.backlight.on_display_modeset_ready(now_ms);
        out.lvds_wake_requested = true;
        out.desired_pwm = Some(self.effective_lvds_pwm());
        self.flight.record(
            now_ms,
            "guest",
            &format!(
                "CmdGuestReady caps=0x{caps:08X} pid={:?}",
                self.guest.primary_guest_pid
            ),
        );
        // Replay cached extended telemetry strictly to clients that opted in via
        // `GUEST_CAP_EXTENDED_TELEMETRY` (`1 << 2`), keeping older Guests 100% shielded.
        if (caps & GUEST_CAP_EXTENDED_TELEMETRY) != 0 {
            self.replay_extended_telemetry(out);
        }
        // If HW Reverse is already active, immediately enforce Fork C policy!
        self.evaluate_drm_failover(now_ms, out);
        ok_ack("normal mode signaled", false)
    }

    pub(super) fn handle_guest_session_command(
        &mut self,
        cmd: HalCommand,
        peer_pid: Option<libc::pid_t>,
        client_id: u64,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        match cmd {
            HalCommand::ClaimDrmMaster => {
                if client_id != 0 {
                    self.guest.primary_guest_id = Some(client_id);
                }
                if peer_pid.is_some() {
                    self.guest.primary_guest_pid = peer_pid;
                }
                if self.guest.last_heartbeat_ms.is_some() {
                    self.guest.last_heartbeat_ms = Some(now_ms);
                }
                self.drm.guest_drm_yielded = false;
                self.drm.yield_deadline_ms = None;
                self.drm.boot_prompt_yield_deadline_ms = None;
                if self.drm.mode == DrmFailoverMode::BootPrompt {
                    self.guest.dismissed_bundle_key = self.current_bundle_key();
                }
                if self.is_drm_failover_active() {
                    self.set_failover_mode(DrmFailoverMode::Off, now_ms, out);
                }
                self.flight
                    .record(now_ms, "drm", "guest claimed DRM master");
                ok_ack("drm master yielded to guest", false)
            }
            HalCommand::DrmYielded => {
                if !self.is_authorized_primary_guest(client_id, peer_pid) {
                    err_ack(AckStatus::BadRequest, "drm yield requires primary guest")
                } else {
                    if client_id != 0 && self.guest.primary_guest_id.is_none() {
                        self.guest.primary_guest_id = Some(client_id);
                    }
                    if peer_pid.is_some() && self.guest.primary_guest_pid.is_none() {
                        self.guest.primary_guest_pid = peer_pid;
                    }
                    self.drm.guest_drm_yielded = true;
                    self.drm.yield_deadline_ms = None;
                    self.drm.boot_prompt_yield_deadline_ms = None;
                    self.flight
                        .record(now_ms, "drm", "guest confirmed CmdDrmYielded");
                    if self.drm.boot_menu_yield_deadline_ms.take().is_some() && !rev {
                        self.activate_boot_menu_handover(now_ms, out);
                    } else {
                        self.evaluate_drm_failover(now_ms, out);
                    }
                    ok_ack("drm yield acknowledged", false)
                }
            }
            HalCommand::GuestReady { caps } => {
                self.handle_guest_ready(caps, peer_pid, client_id, now_ms, out)
            }
            HalCommand::PowerdownReady => match self.power.on_guest_powerdown_ready_checked(rev) {
                Ok(acts) => {
                    self.apply_power_actions(acts, now_ms, out);
                    out.hal_events.push(self.power.to_hal_event(now_ms));
                    self.flight.record(now_ms, "power", "guest PowerdownReady");
                    ok_ack("powerdown ready recorded", false)
                }
                Err(status) => err_ack(status, "powerdown inhibited in reverse"),
            },
            HalCommand::GuestHeartbeat { .. } => {
                if !self.is_authorized_primary_guest(client_id, peer_pid) {
                    err_ack(
                        AckStatus::BadRequest,
                        "guest heartbeat requires primary guest",
                    )
                } else {
                    if client_id != 0 && self.guest.primary_guest_id.is_none() {
                        self.guest.primary_guest_id = Some(client_id);
                    }
                    if peer_pid.is_some() && self.guest.primary_guest_pid.is_none() {
                        self.guest.primary_guest_pid = peer_pid;
                    }
                    self.guest.last_heartbeat_ms = Some(now_ms);
                    ok_ack("heartbeat ok", false)
                }
            }
            HalCommand::PowerHold { hold } => {
                match self.power.set_client_power_hold_checked(hold, now_ms, rev) {
                    Ok(acts) => {
                        self.apply_power_actions(acts, now_ms, out);
                        out.hal_events.push(self.power.to_hal_event(now_ms));
                        ok_ack("power hold updated", false)
                    }
                    Err(status) => err_ack(status, "power hold release inhibited in reverse"),
                }
            }
            HalCommand::SyncGuestStorage => {
                let durable = self.is_guest_storage_persistent();
                out.persistence.guest_storage_sync = durable;
                if durable {
                    ok_ack("guest storage synced", true)
                } else {
                    ok_ack("guest storage is volatile memory (not persisted)", false)
                }
            }
            _ => err_ack(AckStatus::BadRequest, "unexpected guest session command"),
        }
    }

    fn handle_usb_update_command(
        &mut self,
        mode: UsbUpdateMode,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        let Some(bundle) = self
            .guest
            .usb_bundle
            .clone()
            .filter(|b| b.present && !b.bundle_dir.is_empty())
        else {
            return err_ack(AckStatus::BadRequest, "no verified usb bundle present");
        };
        if mode == UsbUpdateMode::Install {
            if !self.can_two_stage_flash() {
                let detail = if self.cfg.boot.live_usb {
                    "usb install unavailable in Live-USB Try mode"
                } else {
                    "usb install unavailable: Two-Stage /dev/mmcblk0p4 not installed"
                };
                self.flight.record(
                    now_ms,
                    "lifecycle",
                    &format!("CmdUsbUpdate(Install) unsupported ({detail})"),
                );
                return err_ack(AckStatus::Unsupported, detail);
            }
            if !bundle.can_install {
                self.flight.record(
                    now_ms,
                    "lifecycle",
                    "CmdUsbUpdate(Install) unsupported (bundle can_install=false)",
                );
                return err_ack(
                    AckStatus::Unsupported,
                    "usb bundle does not support install (try-only)",
                );
            }
        }
        let block = match mode {
            UsbUpdateMode::Install => {
                evaluate_lifecycle_interlock(self.interlock_inputs(now_ms), true)
            }
            UsbUpdateMode::Try => evaluate_usb_try_interlock(self.interlock_inputs(now_ms)),
        };
        if block == InterlockBlock::None {
            self.flight
                .record(now_ms, "lifecycle", &format!("CmdUsbUpdate({mode:?}) ok"));
            LifecycleRequest::merge_into(
                &mut out.lifecycle_request,
                Some(LifecycleRequest::UsbUpdate(UsbUpdateRequest {
                    mode,
                    bundle,
                })),
            );
            ok_ack("usb_update scheduled", false)
        } else {
            err_ack(AckStatus::BlockedByInterlock, "usb_update blocked")
        }
    }

    pub(super) fn handle_lifecycle_command(
        &mut self,
        cmd: HalCommand,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        match cmd {
            HalCommand::RebootStock => {
                if !self.can_reboot_stock_available() {
                    self.flight.record(
                        now_ms,
                        "lifecycle",
                        "CmdRebootStock unsupported (no stock reboot path)",
                    );
                    return err_ack(
                        AckStatus::Unsupported,
                        "stock reboot unavailable: missing stock backup",
                    );
                }
                if self.reboot_stock_interlock(now_ms) == InterlockBlock::None {
                    self.flight.record(now_ms, "lifecycle", "CmdRebootStock ok");
                    LifecycleRequest::merge_into(
                        &mut out.lifecycle_request,
                        Some(LifecycleRequest::RebootStock),
                    );
                    ok_ack("rebooting to stock", false)
                } else {
                    err_ack(AckStatus::BlockedByInterlock, "reboot_stock blocked")
                }
            }
            HalCommand::EnterBootMenu => {
                if !self.can_reboot_stock_available() {
                    self.flight.record(
                        now_ms,
                        "lifecycle",
                        "CmdEnterBootMenu unsupported (no boot menu path)",
                    );
                    return err_ack(
                        AckStatus::Unsupported,
                        "boot menu unavailable: missing Path A boot-state or stock backup",
                    );
                }
                if self.reboot_stock_interlock(now_ms) == InterlockBlock::None {
                    self.flight
                        .record(now_ms, "lifecycle", "CmdEnterBootMenu ok");
                    out.persistence.guest_storage_sync = true;
                    self.request_or_arm_boot_menu(now_ms, out);
                    ok_ack("entering boot menu", false)
                } else {
                    err_ack(AckStatus::BlockedByInterlock, "enter_boot_menu blocked")
                }
            }
            HalCommand::Uninstall => {
                if !self.can_two_stage_flash() {
                    let detail = if self.cfg.boot.live_usb {
                        "uninstall unavailable in Live-USB Try mode"
                    } else {
                        "uninstall unavailable: Two-Stage /dev/mmcblk0p4 not installed"
                    };
                    self.flight.record(
                        now_ms,
                        "lifecycle",
                        &format!("CmdUninstall unsupported ({detail})"),
                    );
                    return err_ack(AckStatus::Unsupported, detail);
                }
                let block = evaluate_lifecycle_interlock(self.interlock_inputs(now_ms), true);
                if block == InterlockBlock::None {
                    self.flight.record(now_ms, "lifecycle", "CmdUninstall ok");
                    LifecycleRequest::merge_into(
                        &mut out.lifecycle_request,
                        Some(LifecycleRequest::Uninstall),
                    );
                    ok_ack("uninstall scheduled", false)
                } else {
                    err_ack(AckStatus::BlockedByInterlock, "uninstall blocked")
                }
            }
            HalCommand::UsbUpdate { mode } => self.handle_usb_update_command(mode, now_ms, out),
            _ => err_ack(AckStatus::BadRequest, "unexpected lifecycle command"),
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! OEM HUD, vehicle settings, and maintenance `HalCommand` handlers.

use super::state::MzdCoreEngine;
use super::types::{err_ack, ok_ack, EngineStepOutput};
use crate::bus::HwBusCommand;
use mzd_protocol::{
    AckStatus, CapabilitySupport, HalAck, HalCommand, HalEvent, HudGuidanceSource, IgnitionState,
    MaintenanceAction, MaintenanceActionKind, VehicleGear, VehicleSettingKey, VehicleSettingValue,
};

struct HudNavUpdate<'a> {
    source: HudGuidanceSource,
    maneuver: &'a str,
    distance_m: u32,
    road: Option<&'a str>,
    speed_limit_kph: Option<u16>,
}

impl MzdCoreEngine {
    fn handle_set_hud_nav(
        &mut self,
        nav: HudNavUpdate<'_>,
        client_id: u64,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        let HudNavUpdate {
            source,
            maneuver,
            distance_m,
            road,
            speed_limit_kph,
        } = nav;
        if self.backlight.on_nav_maneuver(now_ms) {
            out.desired_pwm = Some(self.effective_lvds_pwm());
            out.hal_events
                .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
        }
        match self.oem.set_hud_nav(source, rev) {
            Ok(()) => {
                if client_id != 0 {
                    self.hud.nav_owner_client_id = Some(client_id);
                }
                let hud_tx_allowed = self.oem.policy.hud_live_tx
                    && self.power.acc_on()
                    && !self.power.is_stealth_dark()
                    && !self.power.is_quiescing();
                if hud_tx_allowed {
                    let use_imperial = self.hud_use_imperial();
                    let em = self.hud_tx.update(
                        maneuver,
                        distance_m,
                        road,
                        speed_limit_kph,
                        use_imperial,
                    );
                    if !em.cmds.is_empty() {
                        out.bus_tx.extend(em.cmds);
                        if em.cleared {
                            self.flight
                                .record(now_ms, "hud", "hud_nav_clear reason=noturn");
                        } else {
                            let safe_street = em.street_display.replace('"', "'");
                            self.flight.record(
                                now_ms,
                                "hud",
                                &format!(
                                    "hud_nav_tx icon={} dist={}u{} spd={}u{} sync={} street=\"{}\"",
                                    em.dir_icon,
                                    em.dist_x10,
                                    em.dist_unit,
                                    em.speed_limit,
                                    em.speed_unit,
                                    em.sync_bit,
                                    safe_street,
                                ),
                            );
                        }
                    }
                }
                self.sync_hud_owner_in_status(out);
                ok_ack("hud guidance updated", false)
            }
            Err(status) => err_ack(status, "hud guidance rejected"),
        }
    }

    fn handle_set_hud_brightness(
        &mut self,
        percent: u8,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        if rev {
            return err_ack(
                AckStatus::InhibitedByReverse,
                "hud brightness inhibited in reverse",
            );
        }
        if self.oem.policy.hud_support == CapabilitySupport::Unsupported {
            return err_ack(AckStatus::Unsupported, "hud unsupported on this vehicle");
        }
        if !self.oem.policy.hud_live_tx {
            return err_ack(
                AckStatus::DisabledByPolicy,
                "hud live TX disabled by policy",
            );
        }
        if self.power.ignition != IgnitionState::Run
            || !self.power.acc_on()
            || self.power.is_stealth_dark()
            || self.power.is_quiescing()
        {
            return err_ack(
                AckStatus::BlockedByInterlock,
                "hud brightness requires ignition on",
            );
        }
        match self.oem.set_hud_brightness(percent, rev) {
            Ok(()) => {
                if let Some((bus_cmd, setting_ev)) = self
                    .oem
                    .settings
                    .record_hud_brightness_pct_tx(percent, now_ms)
                {
                    let tx_suffix = self.format_bus_tx_suffix(bus_cmd);
                    self.flight.record(
                        now_ms,
                        "hud",
                        &format!("hud_brightness_tx pct={percent}{tx_suffix}"),
                    );
                    out.bus_tx.push(bus_cmd);
                    if let Some(ev) = setting_ev {
                        out.hal_events.push(ev);
                    }
                }
                ok_ack("hud brightness updated", true)
            }
            Err(status) => err_ack(status, "hud brightness rejected"),
        }
    }

    fn handle_set_vehicle_setting(
        &mut self,
        key_id: VehicleSettingKey,
        key: &str,
        value: VehicleSettingValue,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        let ignition_active = self.power.ignition == IgnitionState::Run
            && self.power.acc_on()
            && !self.power.is_stealth_dark()
            && !self.power.is_quiescing();
        let is_parked = self.telem.speed_kph_x10 == 0
            && !matches!(
                self.telem.gear,
                VehicleGear::Drive | VehicleGear::Low | VehicleGear::Reverse
            );
        match self.oem.set_vehicle_setting(
            key_id,
            key,
            value,
            rev,
            ignition_active,
            is_parked,
            now_ms,
        ) {
            Ok((resolved_id, resolved_key, bus_cmd)) => {
                let tx_suffix = self.format_bus_tx_suffix(bus_cmd);
                self.flight.record(
                    now_ms,
                    "veh_setting",
                    &format!("veh_setting_tx key={resolved_key} val={value:?}{tx_suffix}"),
                );
                out.bus_tx.push(bus_cmd);
                out.hal_events.push(HalEvent::VehicleSetting {
                    key_id: resolved_id,
                    key: resolved_key,
                    value,
                });
                ok_ack("vehicle setting updated", true)
            }
            Err((status, reason)) => err_ack(status, reason),
        }
    }

    fn handle_maintenance_action(
        &mut self,
        act: MaintenanceAction,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        let Ok(kind) = act.kind() else {
            return err_ack(AckStatus::InvalidValue, "unknown maintenance action");
        };
        let is_write = kind != MaintenanceActionKind::PollEngineConf;
        if is_write && rev {
            return err_ack(
                AckStatus::InhibitedByReverse,
                "maintenance write inhibited in reverse",
            );
        }
        if is_write
            && (self.telem.speed_kph_x10 > 0
                || self.power.ignition != IgnitionState::Run
                || !self.power.acc_on()
                || self.power.is_stealth_dark()
                || self.power.is_quiescing())
        {
            return err_ack(
                AckStatus::BlockedByInterlock,
                "maintenance write requires parked IG-ON active state",
            );
        }
        if let Err(reason) = act.validate() {
            return err_ack(AckStatus::InvalidValue, reason);
        }
        let bus_cmd = HwBusCommand::MaintenanceAction(act);
        let wire = match self.cfg.bus_tx_wire_fmt {
            Some(fmt_fn) => fmt_fn(bus_cmd),
            None => format!(
                "action={} val={} dist={}",
                act.action, act.value_u8, act.distance_u32
            ),
        };
        self.flight.record(
            now_ms,
            "maint",
            &format!("maint_tx action={kind:?} wire={wire}"),
        );
        out.bus_tx.push(bus_cmd);
        ok_ack("maintenance action queued", false)
    }

    pub(super) fn handle_oem_command(
        &mut self,
        cmd: HalCommand,
        client_id: u64,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        match cmd {
            HalCommand::SetHudNav {
                source,
                maneuver,
                distance_m,
                road,
                speed_limit_kph,
            } => self.handle_set_hud_nav(
                HudNavUpdate {
                    source,
                    maneuver: &maneuver,
                    distance_m,
                    road: road.as_deref(),
                    speed_limit_kph,
                },
                client_id,
                rev,
                now_ms,
                out,
            ),
            HalCommand::SetHudBrightness { percent } => {
                self.handle_set_hud_brightness(percent, rev, now_ms, out)
            }
            HalCommand::ClearHud { source } => match self.oem.clear_hud(source) {
                Ok(()) => {
                    if self.oem.hud_owner().is_none() {
                        self.hud.nav_owner_client_id = None;
                        if self.oem.policy.hud_live_tx {
                            let cmds = self.hud_tx.clear();
                            if !cmds.is_empty() {
                                out.bus_tx.extend(cmds);
                                self.flight
                                    .record(now_ms, "hud", "hud_nav_clear reason=cmd");
                            }
                        }
                    }
                    self.sync_hud_owner_in_status(out);
                    ok_ack("hud cleared", false)
                }
                Err(status) => err_ack(status, "hud clear rejected"),
            },
            HalCommand::SetVehicleSetting { key_id, key, value } => {
                self.handle_set_vehicle_setting(key_id, &key, value, rev, now_ms, out)
            }
            HalCommand::MaintenanceAction(act) => {
                self.handle_maintenance_action(act, rev, now_ms, out)
            }
            _ => err_ack(AckStatus::BadRequest, "unexpected oem command"),
        }
    }
}

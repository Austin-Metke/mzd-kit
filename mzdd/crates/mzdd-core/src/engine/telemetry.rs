// SPDX-License-Identifier: GPL-3.0-or-later
//! HUD status, vehicle dynamics/clock cadence, ECO/maintenance, GNSS, and RDS helpers.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use super::{
    VEHICLE_CLOCK_GRT_JUMP_MS, VEHICLE_CLOCK_IG_JUMP_MS, VEHICLE_CLOCK_STEADY_CADENCE_MS,
    VEHICLE_DYNAMICS_MIN_CADENCE_MS,
};
use crate::eco::EcoStepOutput;
use mzd_protocol::{
    GnssFixObservation, HalEvent, HudStatusEvent, TimeObservation, TimeSource, VehicleClockEvent,
    VehicleDynamicsEvent, VehicleRegion, HUD_OWNER_NONE, HUD_TYPE_NONE, HUD_VALID_ACTIVE,
    HUD_VALID_EQUIPPED, HUD_VALID_OWNER, HUD_VALID_TSR, HUD_VALID_TYPE, VEHICLE_CLOCK_FLAG_HAS_GRT,
    VEHICLE_CLOCK_FLAG_HAS_IG_TIMER, VEHICLE_CLOCK_FLAG_HAS_POWER_MODE,
};

impl MzdCoreEngine {
    pub(super) fn build_hw_hud_status(&self) -> HudStatusEvent {
        let mut ev = HudStatusEvent::default();
        let mut has_any = false;
        if let Some(eq) = self.hud.equipped {
            ev.valid_mask |= HUD_VALID_EQUIPPED;
            ev.equipped = u8::from(eq);
            has_any = true;
        }
        if let Some(act) = self.hud.active {
            ev.valid_mask |= HUD_VALID_ACTIVE;
            ev.active = u8::from(act);
            has_any = true;
        }
        if let Some(sim_t) = self.hud.type_sim_override {
            ev.valid_mask |= HUD_VALID_TYPE;
            ev.hud_type = sim_t;
            has_any = true;
        } else if self.hud.equipped == Some(false) && self.hud.active != Some(true) {
            ev.valid_mask |= HUD_VALID_TYPE;
            ev.hud_type = HUD_TYPE_NONE;
            has_any = true;
        } else if let Some(raw_type) = self.hud.hud_type {
            // Wire raw `0` is ambiguous between unequipped (`0`) and Gen-1 Mono Combiner (`0`)
            // until `0x0124` (`hud_equipped`) or `0x0134` (`hud_active == true`) confirms
            // equipment; non-zero types (`1` Color Combiner, `2` Windshield Projection) are
            // unambiguously equipped HUD hardware.
            if raw_type > 0 || self.hud.equipped == Some(true) {
                if let Some(mapped) = HudStatusEvent::map_wire_hud_type(raw_type) {
                    ev.valid_mask |= HUD_VALID_TYPE;
                    ev.hud_type = mapped;
                    has_any = true;
                }
            }
        }
        if let (Some(mode), Some(status)) = (self.hud.tsr_mode, self.hud.tsr_status) {
            ev.valid_mask |= HUD_VALID_TSR;
            ev.tsr_mode = mode;
            ev.tsr_status = status;
            has_any = true;
        }
        if has_any || self.oem.hud_owner().is_some() {
            ev.valid_mask |= HUD_VALID_OWNER;
            ev.owner = self.oem.hud_owner().map_or(HUD_OWNER_NONE, |src| src as u8);
        }
        ev
    }

    pub(super) fn sync_hud_status_from_hw(&mut self, out: &mut EngineStepOutput) {
        let next = self.build_hw_hud_status();
        if !next.is_empty() && next != self.hud.status {
            self.hud.status = next;
            out.hal_events.push(HalEvent::HudStatus(self.hud.status));
        }
    }

    pub(super) fn sync_hud_owner_in_status(&mut self, out: &mut EngineStepOutput) {
        let owner_opt = self.oem.hud_owner();
        if self.hud.status.is_empty() && owner_opt.is_none() {
            return;
        }
        let mut next = self.hud.status;
        next.valid_mask |= HUD_VALID_OWNER;
        next.owner = owner_opt.map_or(HUD_OWNER_NONE, |src| src as u8);
        if next != self.hud.status {
            self.hud.status = next;
            out.hal_events.push(HalEvent::HudStatus(self.hud.status));
        }
    }

    pub(super) fn hud_use_imperial(&self) -> bool {
        match self.hud.dist_unit_cfg {
            Some(2) => true,
            Some(1) => false,
            _ => self.cfg.region == VehicleRegion::NorthAmerica,
        }
    }

    pub(super) fn clear_hud_for_safety(
        &mut self,
        reason: &str,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        self.oem.release_hud_owner();
        self.hud.nav_owner_client_id = None;
        self.sync_hud_owner_in_status(out);
        if !self.oem.policy.hud_live_tx {
            let _ = self.hud_tx.clear();
            return;
        }
        let cmds = self.hud_tx.clear();
        if !cmds.is_empty() {
            out.bus_tx.extend(cmds);
            self.flight
                .record(now_ms, "hud", &format!("hud_nav_clear reason={reason}"));
        }
    }

    pub(super) fn vehicle_dynamics_flush_deadline_ms(&self) -> Option<u64> {
        if self.telem.last_emitted_vehicle_dynamics.is_none()
            && self.telem.vehicle_dynamics.is_empty()
        {
            return None;
        }
        if self.telem.last_emitted_vehicle_dynamics == Some(self.telem.vehicle_dynamics) {
            return None;
        }
        self.telem
            .last_vehicle_dynamics_emit_ms
            .map(|t| t.saturating_add(VEHICLE_DYNAMICS_MIN_CADENCE_MS))
    }

    /// Apply a live IMU / hydraulic brake pressure update (`0x0116` / `0x0169`) and enforce
    /// `<= 20 Hz` (`>= 50 ms`) rate discipline while emitting first observations & newly-discovered
    /// sensors immediately.
    pub(super) fn apply_vehicle_dynamics_update(
        &mut self,
        delta: &VehicleDynamicsEvent,
        source_mask: u32,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        self.telem
            .vehicle_dynamics
            .apply_source_group(delta, source_mask);
        if self.telem.last_emitted_vehicle_dynamics.is_none()
            && self.telem.vehicle_dynamics.is_empty()
        {
            return;
        }
        let first_time_bit = (self.telem.vehicle_dynamics.valid_mask
            & !self.telem.vehicle_dynamics_ever_valid_mask)
            != 0;
        self.telem.vehicle_dynamics_ever_valid_mask |= self.telem.vehicle_dynamics.valid_mask;
        let immediate = self.telem.last_emitted_vehicle_dynamics.is_none() || first_time_bit;
        let changed_since_emit =
            self.telem.last_emitted_vehicle_dynamics != Some(self.telem.vehicle_dynamics);
        if !changed_since_emit {
            return;
        }
        let cadence_due = match self.telem.last_vehicle_dynamics_emit_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= VEHICLE_DYNAMICS_MIN_CADENCE_MS,
        };
        if immediate || cadence_due {
            self.telem.last_vehicle_dynamics_emit_ms = Some(now_ms);
            self.telem.last_emitted_vehicle_dynamics = Some(self.telem.vehicle_dynamics);
            out.hal_events
                .push(HalEvent::VehicleDynamics(self.telem.vehicle_dynamics));
        }
    }

    /// Flush any coalesced `EvtVehicleDynamics` change once the `50 ms` cadence window expires.
    pub(super) fn flush_pending_vehicle_dynamics(
        &mut self,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if self.telem.last_emitted_vehicle_dynamics.is_none()
            && self.telem.vehicle_dynamics.is_empty()
        {
            return;
        }
        if self.telem.last_emitted_vehicle_dynamics == Some(self.telem.vehicle_dynamics) {
            return;
        }
        let due = match self.telem.last_vehicle_dynamics_emit_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= VEHICLE_DYNAMICS_MIN_CADENCE_MS,
        };
        if due {
            self.telem.last_vehicle_dynamics_emit_ms = Some(now_ms);
            self.telem.last_emitted_vehicle_dynamics = Some(self.telem.vehicle_dynamics);
            out.hal_events
                .push(HalEvent::VehicleDynamics(self.telem.vehicle_dynamics));
        }
    }

    /// Merge a live `VehicleClockUpdate` (`0x0123 0xC000` / `0xBF00`) and emit `EvtVehicleClock`
    /// (`0x0025`) immediately on first observation, newly-valid flags, `power_mode_raw` change, or
    /// counter discontinuity, and rate-limited (`>= 10 s`) during steady monotonic ticking.
    pub(super) fn apply_vehicle_clock_update(
        &mut self,
        delta: &VehicleClockEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let mut normalized = *delta;
        if normalized.observed_mono_ms == 0 {
            normalized.observed_mono_ms = now_ms;
        }
        let new_grt = normalized.global_real_time_ds();
        let new_ig = normalized.ig_on_timer_s();
        let new_pm = normalized.power_mode_raw();
        let mut valid_delta_flags = 0u8;
        if new_grt.is_some() {
            valid_delta_flags |= VEHICLE_CLOCK_FLAG_HAS_GRT;
        }
        if new_ig.is_some() {
            valid_delta_flags |= VEHICLE_CLOCK_FLAG_HAS_IG_TIMER;
        }
        if new_pm.is_some() {
            valid_delta_flags |= VEHICLE_CLOCK_FLAG_HAS_POWER_MODE;
        }
        if valid_delta_flags == 0 {
            return;
        }

        let prev = self.telem.vehicle_clock;
        let mut immediate = self.telem.last_vehicle_clock_emit_ms.is_none()
            || (valid_delta_flags & !prev.flags) != 0;

        if let Some(pm) = new_pm {
            if prev.power_mode_raw() != Some(pm) {
                immediate = true;
            }
        }
        if let Some(grt_ds) = new_grt {
            if self.telem.last_global_real_time_ds.is_none() {
                self.flight
                    .record(now_ms, "time", &format!("grt_ds={grt_ds}"));
            }
            self.telem.last_global_real_time_ds = Some((grt_ds, normalized.observed_mono_ms));
            if let Some((old_ds, old_ms)) = self.telem.last_vehicle_clock_grt {
                if grt_ds < old_ds {
                    immediate = true;
                } else if grt_ds > old_ds {
                    let actual_ms = u64::from(grt_ds - old_ds).saturating_mul(100);
                    let expected_ms = normalized.observed_mono_ms.saturating_sub(old_ms);
                    if actual_ms.abs_diff(expected_ms) > VEHICLE_CLOCK_GRT_JUMP_MS {
                        immediate = true;
                    }
                }
            }
            self.telem.last_vehicle_clock_grt = Some((grt_ds, normalized.observed_mono_ms));
        }
        if let Some(ig_s) = new_ig {
            if let Some((old_s, old_ms)) = self.telem.last_vehicle_clock_ig {
                if ig_s < old_s {
                    immediate = true;
                } else if ig_s > old_s {
                    let actual_ms = u64::from(ig_s - old_s).saturating_mul(1_000);
                    let expected_ms = now_ms.saturating_sub(old_ms);
                    if actual_ms.abs_diff(expected_ms) > VEHICLE_CLOCK_IG_JUMP_MS {
                        immediate = true;
                    }
                }
            }
            self.telem.last_vehicle_clock_ig = Some((ig_s, now_ms));
        }

        self.telem.vehicle_clock.merge_from(&normalized);
        let cadence_due = match self.telem.last_vehicle_clock_emit_ms {
            None => true,
            Some(t) => now_ms.saturating_sub(t) >= VEHICLE_CLOCK_STEADY_CADENCE_MS,
        };
        let changed_since_emit =
            self.telem.last_emitted_vehicle_clock != Some(self.telem.vehicle_clock);
        if immediate || (cadence_due && changed_since_emit) {
            self.telem.last_vehicle_clock_emit_ms = Some(now_ms);
            self.telem.last_emitted_vehicle_clock = Some(self.telem.vehicle_clock);
            out.hal_events
                .push(HalEvent::VehicleClock(self.telem.vehicle_clock));
        }
    }

    pub(super) fn apply_eco_step(
        &mut self,
        eco_step: EcoStepOutput,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        if let Some(eq) = eco_step.persist_ieloop_equipped {
            if eq {
                self.warnings.vwm_allow.regen_type = Some(2);
            }
            if self.telem.ieloop_equipped != Some(eq) {
                self.telem.ieloop_equipped = Some(eq);
                out.persistence.hw_prefs = true;
                self.flight.record(
                    now_ms,
                    "eco",
                    &format!("eco_hw persisted ieloop_equipped={eq}"),
                );
            }
        }
        if let Some(ev) = eco_step.emit_eco {
            out.hal_events.push(HalEvent::EnergyEconomy(ev));
        }
        if let Some(ev) = eco_step.emit_maint {
            out.hal_events.push(HalEvent::Maintenance(ev));
        }
        if let Some(line) = eco_step.eco_flight_log {
            self.flight.record(now_ms, "eco", &line);
        }
        if let Some(line) = eco_step.maint_flight_log {
            self.flight.record(now_ms, "maint", &line);
        }
    }

    /// Record a completed onboard GNSS epoch (`EvtGnssFix` `0x0017` + optional `EvtTimeObservation`
    /// `0x0014` for `TimeSource::Gnss`) while keeping Layer 1 completely CarPlay- and OS-agnostic.
    ///
    /// Valid time observations are always emitted; repeated consecutive invalid time observations
    /// are suppressed once `TimeSource::Gnss` is already marked invalid so indoor void epochs do
    /// not spam redundant invalidations while still publishing 1 Hz `EvtGnssFix` diagnostics.
    pub fn on_gnss_epoch(
        &mut self,
        fix: GnssFixObservation,
        time_obs: Option<TimeObservation>,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        let prev_gnss = self
            .telem
            .last_gnss_fix
            .as_ref()
            .map(|prev| (prev.has_valid_fix(), prev.fix_quality));
        let cur_gnss = (fix.has_valid_fix(), fix.fix_quality);
        if prev_gnss != Some(cur_gnss) {
            self.flight.record(
                fix.observed_mono_ms,
                "gnss",
                &format!(
                    "locked={} quality={:?} sats={}",
                    cur_gnss.0, cur_gnss.1, fix.satellites
                ),
            );
        }
        self.telem.last_gnss_fix = Some(fix.clone());
        out.hal_events.push(HalEvent::GnssFix(fix));
        if let Some(obs) = time_obs {
            let prev_valid = self
                .time_sources
                .get(TimeSource::Gnss)
                .map(|prev| prev.valid);
            if obs.valid || prev_valid != Some(false) {
                out.hal_events.push(self.time_sources.record(obs));
            }
        }
        out
    }

    pub fn on_rds_groups(&mut self, groups: &[crate::rds::RdsRawGroup]) -> Option<HalEvent> {
        let mut changed = false;
        for &group in groups {
            if self.tuner.push_rds_group(group) {
                changed = true;
            }
        }
        changed.then(|| self.tuner.to_hal_event())
    }

    pub fn on_rds_update(&mut self, update: &crate::rds::RdsMetadataUpdate) -> Option<HalEvent> {
        self.tuner
            .apply_rds_update(update)
            .then(|| self.tuner.to_hal_event())
    }
}

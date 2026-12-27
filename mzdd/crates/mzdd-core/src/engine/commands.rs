// SPDX-License-Identifier: GPL-3.0-or-later
//! Peer `HalCommand` dispatcher: audio, display, tuner, radio coex, diagnostics, and camera.

use super::state::MzdCoreEngine;
use super::types::{err_ack, ok_ack, EngineStepOutput};
use crate::flight::FLIGHT_RECORDER_CHUNK_BYTES;
use mzd_protocol::{
    AckStatus, AudioStream, HalAck, HalCommand, HalEvent, VolumeEventOrigin, BRIGHTNESS_STEP_MAX,
    BRIGHTNESS_STEP_MIN,
};

impl MzdCoreEngine {
    pub fn handle_command(&mut self, cmd: HalCommand, now_ms: u64) -> (HalAck, EngineStepOutput) {
        self.handle_command_from_peer(cmd, None, 0, now_ms)
    }

    fn handle_audio_command(
        &mut self,
        cmd: HalCommand,
        rev: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        match cmd {
            HalCommand::SetVolume { level, stream } => {
                let target = stream.unwrap_or_else(|| self.audio.latched_stream(now_ms));
                out.bus_tx
                    .extend(self.audio.set_volume(level, stream, now_ms));
                self.sync_prompt_volumes_to_bus(now_ms, out);
                out.audio_hw = Some(self.audio.hw_target());
                out.persistence.hw_prefs = true;
                out.hal_events.push(self.audio.to_hal_event(now_ms));
                out.hal_events
                    .push(HalEvent::VolumeUi(self.audio.volume_ui_event(
                        target,
                        now_ms,
                        true,
                        VolumeEventOrigin::UserKnob,
                    )));
                ok_ack("volume updated", true)
            }
            HalCommand::AdjustVolume { delta } => {
                let target = self.audio.latched_stream(now_ms);
                out.bus_tx.extend(self.audio.adjust_volume(delta, now_ms));
                self.sync_prompt_volumes_to_bus(now_ms, out);
                out.audio_hw = Some(self.audio.hw_target());
                out.persistence.hw_prefs = true;
                out.hal_events.push(self.audio.to_hal_event(now_ms));
                out.hal_events
                    .push(HalEvent::VolumeUi(self.audio.volume_ui_event(
                        target,
                        now_ms,
                        true,
                        VolumeEventOrigin::UserKnob,
                    )));
                ok_ack("volume adjusted", true)
            }
            HalCommand::SetMute { muted } => {
                self.audio.touch_sticky_latch(now_ms);
                out.bus_tx.extend(self.audio.set_mute(muted));
                out.audio_hw = Some(self.audio.hw_target());
                out.persistence.hw_prefs = true;
                out.hal_events.push(self.audio.to_hal_event(now_ms));
                out.hal_events
                    .push(HalEvent::VolumeUi(self.audio.volume_ui_event(
                        AudioStream::Media,
                        now_ms,
                        true,
                        VolumeEventOrigin::UserMute,
                    )));
                ok_ack("mute updated", true)
            }
            HalCommand::SetAudioFocus { stream, active } => {
                let focus_tx = self.audio.set_focus(stream, active, now_ms);
                self.record_tau_stream_tx(now_ms, &focus_tx);
                out.bus_tx.extend(focus_tx);
                out.audio_hw = Some(self.audio.hw_target());
                out.hal_events.push(self.audio.to_hal_event(now_ms));
                ok_ack("focus updated", false)
            }
            HalCommand::SetVolumeHudHold { active } => {
                let hold_tx = self.audio.set_volume_hud_hold(active, now_ms);
                self.record_tau_stream_tx(now_ms, &hold_tx);
                out.bus_tx.extend(hold_tx);
                ok_ack("volume hud hold updated", false)
            }
            HalCommand::SetEq { param, value } => {
                match self.audio.set_eq(param, value, rev, now_ms) {
                    Ok(cmd_tx) => {
                        if let Some(m) = cmd_tx {
                            let tx_suffix = self.format_bus_tx_suffix(m);
                            self.flight.record(
                                now_ms,
                                "audio",
                                &format!("amp_eq_tx param={param:?} val={value}{tx_suffix}"),
                            );
                            out.bus_tx.push(m);
                        }
                        out.persistence.hw_prefs = true;
                        out.hal_events.push(self.audio.to_hal_event(now_ms));
                        ok_ack("eq updated", true)
                    }
                    Err(status) => err_ack(status, "eq rejected"),
                }
            }
            _ => err_ack(AckStatus::BadRequest, "unexpected audio command"),
        }
    }

    fn handle_display_command(
        &mut self,
        cmd: HalCommand,
        client_id: u64,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        match cmd {
            HalCommand::SetBrightness { percent } => {
                if percent > 100 {
                    err_ack(AckStatus::InvalidValue, "percent must be 0..=100")
                } else {
                    self.backlight.set_percent(percent, now_ms);
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    out.persistence.hw_prefs = true;
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                    ok_ack("brightness updated", true)
                }
            }
            HalCommand::SetBrightnessStep { step } => {
                if !(BRIGHTNESS_STEP_MIN..=BRIGHTNESS_STEP_MAX).contains(&step) {
                    err_ack(AckStatus::InvalidValue, "step must be -5..=5")
                } else {
                    self.backlight.set_stock_step(step, now_ms);
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    out.persistence.hw_prefs = true;
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                    ok_ack("brightness step updated", true)
                }
            }
            HalCommand::SetNightTrimStep { step } => {
                if !(BRIGHTNESS_STEP_MIN..=BRIGHTNESS_STEP_MAX).contains(&step) {
                    err_ack(AckStatus::InvalidValue, "night trim step must be -5..=5")
                } else {
                    self.backlight.set_night_trim_step(step, now_ms);
                    out.desired_pwm = Some(self.effective_lvds_pwm());
                    out.persistence.hw_prefs = true;
                    out.hal_events
                        .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                    self.flight.record(
                        now_ms,
                        "display",
                        &format!("night_trim_step={step} pwm={}", self.effective_lvds_pwm()),
                    );
                    ok_ack("night trim step updated", true)
                }
            }
            HalCommand::SetBacklightScale { scale_pct, ramp_ms } => {
                let clamped_pct = scale_pct.min(100);
                let clamped_ramp = ramp_ms.min(mzd_protocol::BACKLIGHT_SCALE_MAX_RAMP_MS);
                let modeset_ready = self.is_display_modeset_ready();
                // Scope transient-scale disconnect ownership strictly to the primary Guest (or
                // pre-`CmdGuestReady` sender while `primary_guest_id` is still `None`) so a
                // one-shot `mzdctl backlight-scale` CLI disconnecting <1 ms later neither cancels
                // its own ramp nor clobbers an active Guest scale while a primary Guest is running.
                if client_id != 0
                    && (self.guest.primary_guest_id.is_none()
                        || self.guest.primary_guest_id == Some(client_id))
                {
                    if clamped_pct < 100 || clamped_ramp > 0 {
                        self.guest.backlight_scale_owner_id = Some(client_id);
                    } else if self.guest.backlight_scale_owner_id == Some(client_id) {
                        self.guest.backlight_scale_owner_id = None;
                    }
                }
                self.backlight.set_transient_scale(
                    clamped_pct,
                    clamped_ramp,
                    now_ms,
                    modeset_ready,
                );
                let eff_pwm = self.effective_lvds_pwm();
                out.desired_pwm = Some(eff_pwm);
                self.flight.record(
                    now_ms,
                    "display",
                    &format!("scale={clamped_pct}% ramp={clamped_ramp}ms pwm={eff_pwm}"),
                );
                ok_ack("backlight scale updated", false)
            }
            HalCommand::SetNightMode { mode } => {
                self.backlight.set_night_policy(mode, now_ms);
                out.desired_pwm = Some(self.effective_lvds_pwm());
                out.persistence.hw_prefs = true;
                out.hal_events
                    .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                ok_ack("night mode updated", true)
            }
            HalCommand::SetScreenOff { off } => {
                self.backlight.set_screen_off(off, now_ms);
                out.desired_pwm = Some(self.effective_lvds_pwm());
                out.hal_events
                    .push(self.backlight.to_hal_event(self.is_drm_failover_active()));
                ok_ack("screen_off updated", false)
            }
            HalCommand::SetScreenOffTimeout {
                seconds,
                wake_for_nav,
            } => {
                self.backlight
                    .set_auto_screen_off(seconds, wake_for_nav, now_ms);
                out.persistence.hw_prefs = true;
                ok_ack("auto screen-off updated", true)
            }
            _ => err_ack(AckStatus::BadRequest, "unexpected display command"),
        }
    }

    pub fn handle_command_from_peer(
        &mut self,
        cmd: HalCommand,
        peer_pid: Option<libc::pid_t>,
        client_id: u64,
        now_ms: u64,
    ) -> (HalAck, EngineStepOutput) {
        let mut out = EngineStepOutput::default();
        let rev = self.dual_rev.is_effective_reverse();

        let ack = match cmd {
            HalCommand::SetVolume { .. }
            | HalCommand::AdjustVolume { .. }
            | HalCommand::SetMute { .. }
            | HalCommand::SetAudioFocus { .. }
            | HalCommand::SetVolumeHudHold { .. }
            | HalCommand::SetEq { .. } => self.handle_audio_command(cmd, rev, now_ms, &mut out),
            HalCommand::SetBrightness { .. }
            | HalCommand::SetBrightnessStep { .. }
            | HalCommand::SetNightTrimStep { .. }
            | HalCommand::SetBacklightScale { .. }
            | HalCommand::SetNightMode { .. }
            | HalCommand::SetScreenOff { .. }
            | HalCommand::SetScreenOffTimeout { .. } => {
                self.handle_display_command(cmd, client_id, now_ms, &mut out)
            }
            HalCommand::TuneRadio { band, freq_khz } => match self.tuner.tune(band, freq_khz) {
                Ok(cmd_tx) => {
                    if let Some(m) = cmd_tx {
                        out.bus_tx.push(m);
                    }
                    out.hal_events.push(self.tuner.to_hal_event());
                    ok_ack("tuned", true)
                }
                Err(status) => err_ack(status, "invalid radio frequency"),
            },
            HalCommand::SeekRadio { up } => {
                if let Some(m) = self.tuner.seek(up) {
                    out.bus_tx.push(m);
                }
                out.hal_events.push(self.tuner.to_hal_event());
                ok_ack("seek issued", false)
            }
            HalCommand::SetHudNav { .. }
            | HalCommand::SetHudBrightness { .. }
            | HalCommand::ClearHud { .. }
            | HalCommand::SetVehicleSetting { .. }
            | HalCommand::MaintenanceAction(_) => {
                self.handle_oem_command(cmd, client_id, rev, now_ms, &mut out)
            }
            HalCommand::BtStartPairing
            | HalCommand::BtCancelPairing
            | HalCommand::BtRespondSsp { .. }
            | HalCommand::BtConnect { .. }
            | HalCommand::BtDisconnect { .. }
            | HalCommand::BtForget { .. }
            | HalCommand::BtClearAll => self.handle_bt_command(cmd, now_ms, &mut out),
            HalCommand::SetRadioCoex { wifi_priority } => {
                self.coex.requested_wifi_priority = wifi_priority;
                self.sync_radio_coex(now_ms, &mut out);
                if wifi_priority && !self.coex.effective_wifi_priority {
                    ok_ack("radio coex deferred while bt pairing active", false)
                } else {
                    ok_ack("radio coex updated", false)
                }
            }
            HalCommand::ClaimDrmMaster
            | HalCommand::DrmYielded
            | HalCommand::GuestReady { .. }
            | HalCommand::PowerdownReady
            | HalCommand::GuestHeartbeat { .. }
            | HalCommand::PowerHold { .. }
            | HalCommand::SyncGuestStorage => {
                self.handle_guest_session_command(cmd, peer_pid, client_id, rev, now_ms, &mut out)
            }
            HalCommand::RebootStock
            | HalCommand::EnterBootMenu
            | HalCommand::Uninstall
            | HalCommand::UsbUpdate { .. } => self.handle_lifecycle_command(cmd, now_ms, &mut out),
            HalCommand::DumpFlightRecorder => {
                let chunks = self.flight.dump_chunks(FLIGHT_RECORDER_CHUNK_BYTES);
                let total_chunks = chunks.len().min(u16::MAX as usize) as u16;
                let total_entries = self.flight.total_entries();
                let dropped_entries = self.flight.dropped_entries();
                for (idx, text) in chunks.into_iter().take(u16::MAX as usize).enumerate() {
                    out.unicast_events.push(HalEvent::FlightRecorder {
                        chunk_index: idx as u16,
                        total_chunks,
                        total_entries,
                        dropped_entries,
                        text,
                    });
                }
                ok_ack("flight recorder dumped", false)
            }
            HalCommand::CameraTestPattern { .. } => {
                if rev {
                    err_ack(AckStatus::InhibitedByReverse, "blocked in reverse")
                } else if self.telem.speed_kph_x10 > 0 {
                    err_ack(AckStatus::BlockedByInterlock, "blocked while moving")
                } else if !self.cfg.allow_sim_inject {
                    err_ack(AckStatus::DisabledByPolicy, "bench diagnostic only")
                } else {
                    ok_ack("test pattern toggled", false)
                }
            }
            HalCommand::SimInject(inj) => {
                if !self.cfg.allow_sim_inject {
                    err_ack(AckStatus::Unsupported, "sim_inject disabled on hardware")
                } else {
                    self.apply_sim_inject(inj, now_ms, &mut out);
                    ok_ack("sim injected", false)
                }
            }
        };

        (ack, out)
    }
}

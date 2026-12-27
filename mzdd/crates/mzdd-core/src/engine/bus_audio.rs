// SPDX-License-Identifier: GPL-3.0-or-later
//! Audio/amp/TAU hardware bus event handlers.

use super::state::MzdCoreEngine;
use super::types::EngineStepOutput;
use crate::audio::CachedLastMode;
use crate::bus::{AmpStatus1Snapshot, AmpStatus2Snapshot, HwBusEvent, TauStatusSnapshot};
use mzd_protocol::{HalEvent, VolumeEventOrigin};

impl MzdCoreEngine {
    fn handle_bus_amp_status2(
        &mut self,
        st: AmpStatus2Snapshot,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let first_amp = !self.audio.has_seen_amp_status();
        let prev_hw = self.audio.hw_target();
        let prev_mute = self.audio.is_music_muted();
        if let Some(outcome) = self.audio.on_amp_status2(st, now_ms) {
            let new_hw = self.audio.hw_target();
            let cur_mute = self.audio.is_music_muted();
            if new_hw != prev_hw || cur_mute != prev_mute {
                out.audio_hw = Some(new_hw);
            }
            if !outcome.in_boot_burst && !self.audio.tau_gate.in_post_acc_settle(now_ms) {
                self.sync_prompt_volumes_to_bus(now_ms, out);
            }
            if self.audio.tau_gate.on_amp_status2_ack(st) {
                self.flight.record(
                    now_ms,
                    "audio",
                    &format!(
                        "tau_route_confirmed via=amp_vol stream={:?} vol={}",
                        outcome.resolved_stream, outcome.resolved_volume
                    ),
                );
            }
            if first_amp || outcome.vol_changed || outcome.mute_changed || outcome.stream_switched {
                let (nav_f, bthf_f, ring_f) = self.audio.amp_flags();
                let raw_suffix = if st.raw_len > 0 {
                    format!(" raw={}", crate::bus::format_hex_bytes(st.raw_slice()))
                } else {
                    String::new()
                };
                self.flight.record(
                    now_ms,
                    "audio",
                    &format!(
                        "amp_vol stream={:?} vol={} sw_mute={:?} flags=n{}/b{}/r{} ui={}{raw_suffix}",
                        outcome.resolved_stream,
                        outcome.resolved_volume,
                        st.sw_mute,
                        u8::from(nav_f),
                        u8::from(bthf_f),
                        u8::from(ring_f),
                        u8::from(outcome.ui_event.user_initiated),
                    ),
                );
            }
            out.hal_events.push(self.audio.to_hal_event(now_ms));
            out.hal_events.push(HalEvent::VolumeUi(outcome.ui_event));
        }
    }

    fn handle_bus_tau_status(&mut self, snap: TauStatusSnapshot, now_ms: u64) {
        if self.audio.tau_gate.on_tau_status(snap, now_ms) {
            let raw_suffix = if snap.raw_len > 0 {
                format!(" raw={}", crate::bus::format_hex_bytes(snap.raw_slice()))
            } else {
                String::new()
            };
            let state_name = match snap.connect_standby {
                Some(crate::bus::TAU_CONNECT_STANDBY) => "Standby",
                Some(crate::bus::TAU_CONNECT_CONNECTED) => "Connected",
                Some(crate::bus::TAU_CONNECT_DISCONNECTED) => "Disconnected",
                Some(_) => "Unknown",
                None => "None",
            };
            self.flight.record(
                now_ms,
                "audio",
                &format!(
                    "tau_status connect={:?}({state_name}) type={:?} dest={:?} xm={:?} rses={:?} aux={:?} dab={:?}{raw_suffix}",
                    snap.connect_standby,
                    snap.tau_type,
                    snap.dest_code,
                    snap.xm_config,
                    snap.rses_connect,
                    snap.aux_connect,
                    snap.dab_config,
                ),
            );
        }
    }

    fn handle_bus_prompt_volumes(
        &mut self,
        bthf_vol: u8,
        ringtone_vol: u8,
        navi_vol: u8,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let was_hydrated = self.audio.is_vol_mgr_hydrated();
        let prev_prefs = self.export_hw_prefs();
        let prev_hw = self.audio.hw_target();
        let changed = self
            .audio
            .on_prompt_volumes(bthf_vol, ringtone_vol, navi_vol);
        let new_hw = self.audio.hw_target();
        if new_hw != prev_hw {
            out.audio_hw = Some(new_hw);
        }
        if changed && self.is_tau_audio_allowed() && self.export_hw_prefs() != prev_prefs {
            out.persistence.hw_prefs = true;
        }
        if !was_hydrated || changed {
            self.flight.record(
                now_ms,
                "audio",
                &format!(
                    "vol_mgr_rx bthf={} ring={} nav={}",
                    self.audio.call_volume(),
                    self.audio.ringtone_volume(),
                    self.audio.nav_volume(),
                ),
            );
        }
        out.hal_events.push(self.audio.to_hal_event(now_ms));
        let disp = self.audio.latched_stream(now_ms);
        out.hal_events
            .push(HalEvent::VolumeUi(self.audio.volume_ui_event(
                disp,
                now_ms,
                false,
                VolumeEventOrigin::HardwareSync,
            )));
    }

    pub(super) fn handle_bus_audio_event(
        &mut self,
        ev: &HwBusEvent,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        match ev {
            HwBusEvent::AmpStatus2(st) => self.handle_bus_amp_status2(*st, now_ms, out),
            HwBusEvent::AmpStatus1(snap) => self.handle_amp_status1(*snap, now_ms, out),
            HwBusEvent::TauStatus(snap) => self.handle_bus_tau_status(*snap, now_ms),
            HwBusEvent::SoundSelectStatus(snap) => {
                let (changed, confirmed) = self.audio.tau_gate.on_sound_select_status(*snap);
                if changed || confirmed {
                    let raw_suffix = if snap.raw_len > 0 {
                        format!(" raw={}", crate::bus::format_hex_bytes(snap.raw_slice()))
                    } else {
                        String::new()
                    };
                    self.flight.record(
                        now_ms,
                        "audio",
                        &format!(
                            "sound_select active_src=0x{:02x} int={} duck={} confirmed={confirmed}{raw_suffix}",
                            snap.active_src, snap.interrupt_idx, snap.ducking_state,
                        ),
                    );
                }
            }
            HwBusEvent::AmpTrim { bose_amp } => {
                self.handle_amp_status1(
                    AmpStatus1Snapshot {
                        bose_amp: Some(*bose_amp),
                        ..AmpStatus1Snapshot::default()
                    },
                    now_ms,
                    out,
                );
            }
            HwBusEvent::EntertainmentMute(muted) => {
                let prev_hw = self.audio.hw_target();
                let (changed, ui) = self.audio.on_entertainment_mute(*muted, now_ms);
                let new_hw = self.audio.hw_target();
                if new_hw != prev_hw || changed {
                    out.audio_hw = Some(new_hw);
                }
                if changed {
                    self.flight
                        .record(now_ms, "audio", &format!("ent_mute muted={muted}"));
                }
                out.hal_events.push(self.audio.to_hal_event(now_ms));
                out.hal_events.push(HalEvent::VolumeUi(ui));
            }
            HwBusEvent::LastMode {
                ent_muted,
                active_src,
                prev_src,
                broadcast_src,
                current_src,
            } => {
                let lm = CachedLastMode {
                    ent_muted: *ent_muted,
                    active_src: *active_src,
                    prev_src: *prev_src,
                    broadcast_src: *broadcast_src,
                    current_src: *current_src,
                };
                if self.audio.tau_gate.cached_last_mode() != Some(lm) {
                    self.flight.record(
                        now_ms,
                        "audio",
                        &format!(
                            "last_mode ent_muted={ent_muted} active=0x{active_src:02x} prev=0x{prev_src:02x} current=0x{current_src:02x}"
                        ),
                    );
                }
                self.audio.tau_gate.on_last_mode(lm);
            }
            HwBusEvent::PromptVolumes {
                bthf_vol,
                ringtone_vol,
                navi_vol,
            } => self.handle_bus_prompt_volumes(*bthf_vol, *ringtone_vol, *navi_vol, now_ms, out),
            _ => unreachable!("HwBusEvent routed to mismatched audio sub-handler"),
        }
    }
}

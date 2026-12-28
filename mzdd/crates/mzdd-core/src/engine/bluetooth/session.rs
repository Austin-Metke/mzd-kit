// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed Bluetooth [`PairingSession`] state machine and Wi-Fi/BT [`RadioCoexController`] arbiter.

use super::super::types::{ok_ack, EngineStepOutput};
use crate::flight::FlightRecorder;
use mzd_protocol::HalAck;

#[derive(Debug, Default)]
pub(super) enum PairingSession {
    #[default]
    Idle,
    AwaitingConfirm {
        confirm_deadline_ms: u64,
        bonded_macs: Vec<String>,
        repaired_emitted: Vec<String>,
    },
    Active {
        deadline_ms: u64,
        remaining_s: u16,
        bonded_macs: Vec<String>,
        repaired_emitted: Vec<String>,
    },
}

impl PairingSession {
    #[inline]
    pub(super) fn is_open(&self) -> bool {
        !matches!(self, Self::Idle)
    }

    #[inline]
    pub(super) fn confirm_deadline_ms(&self) -> Option<u64> {
        match self {
            Self::AwaitingConfirm {
                confirm_deadline_ms,
                ..
            } => Some(*confirm_deadline_ms),
            Self::Idle | Self::Active { .. } => None,
        }
    }

    #[inline]
    pub(super) fn remaining_s(&self) -> u16 {
        match self {
            Self::Active { remaining_s, .. } => *remaining_s,
            Self::Idle | Self::AwaitingConfirm { .. } => 0,
        }
    }

    pub(super) fn record_bonded_mac(&mut self, norm_mac: &str) {
        let list = match self {
            Self::AwaitingConfirm { bonded_macs, .. } | Self::Active { bonded_macs, .. } => {
                bonded_macs
            }
            Self::Idle => return,
        };
        if !list.iter().any(|m| m == norm_mac) {
            list.push(norm_mac.to_string());
        }
    }

    /// Record a same-phone re-pair authorization once per MAC per open pairing session.
    /// Returns `true` strictly on the first authorization for `norm_mac` within this session.
    pub(super) fn record_repaired_once(&mut self, norm_mac: &str) -> bool {
        let (bonded_macs, repaired_emitted) = match self {
            Self::AwaitingConfirm {
                bonded_macs,
                repaired_emitted,
                ..
            }
            | Self::Active {
                bonded_macs,
                repaired_emitted,
                ..
            } => (bonded_macs, repaired_emitted),
            Self::Idle => return false,
        };
        if repaired_emitted.iter().any(|m| m == norm_mac) {
            return false;
        }
        repaired_emitted.push(norm_mac.to_string());
        if !bonded_macs.iter().any(|m| m == norm_mac) {
            bonded_macs.push(norm_mac.to_string());
        }
        true
    }
}

/// Owns requested vs effective Wi-Fi/BT radio coexistence priority (pairing overrides Wi-Fi priority).
#[derive(Default)]
pub(in super::super) struct RadioCoexController {
    requested_wifi_priority: bool,
    effective_wifi_priority: bool,
}

impl RadioCoexController {
    #[inline]
    pub(in super::super) const fn effective_wifi_priority(&self) -> bool {
        self.effective_wifi_priority
    }

    pub(in super::super) fn set_requested_wifi_priority(
        &mut self,
        wifi_priority: bool,
        pairing_active: bool,
        now_ms: u64,
        flight: &mut FlightRecorder,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        self.requested_wifi_priority = wifi_priority;
        self.sync(pairing_active, false, now_ms, flight, out);
        if wifi_priority && !self.effective_wifi_priority {
            ok_ack("radio coex deferred while bt pairing active", false)
        } else {
            ok_ack("radio coex updated", false)
        }
    }

    pub(super) fn sync(
        &mut self,
        pairing_active: bool,
        force: bool,
        now_ms: u64,
        flight: &mut FlightRecorder,
        out: &mut EngineStepOutput,
    ) {
        let want_wifi_prio = if pairing_active {
            false
        } else {
            self.requested_wifi_priority
        };
        if force || want_wifi_prio != self.effective_wifi_priority {
            self.effective_wifi_priority = want_wifi_prio;
            out.radio_coex_wifi_priority = Some(want_wifi_prio);
            flight.record(
                now_ms,
                "coex",
                &format!(
                    "wifi_priority={} (bt_coex_state={}, pairing_override={})",
                    u8::from(want_wifi_prio),
                    u8::from(!want_wifi_prio),
                    u8::from(pairing_active)
                ),
            );
        }
    }
}

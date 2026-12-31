// SPDX-License-Identifier: GPL-3.0-or-later
//! Deferred honest-ACK completion for `CmdUsbUpdate(ApplyStaged)` (`0x0167`, mode `2`).

use super::MzdRuntimeServer;
use crate::engine::EngineStepOutput;
use mzd_protocol::{AckStatus, HalAck, HalFrame};

impl MzdRuntimeServer {
    /// Defer `CmdUsbUpdate(ApplyStaged)` ACKs until the host supervisor verifies, promotes,
    /// and arms the staged bundle (returning honest non-OK `AckStatus` on pre-reboot failure).
    pub fn set_defer_apply_staged_ack(&mut self, defer: bool) {
        self.defer_apply_staged_ack = defer;
    }

    /// True when a `CmdUsbUpdate(ApplyStaged)` request is awaiting host-side verification ACK.
    pub fn has_pending_apply_staged_ack(&self) -> bool {
        self.pending_apply_staged_ack.is_some()
    }

    /// Deliver the deferred `CmdUsbUpdate(ApplyStaged)` ACK to the requesting client (if still
    /// connected and `want_ack` was set) and flush pending socket writes synchronously.
    pub fn complete_apply_staged_ack(&mut self, ack: HalAck) {
        let Some((cid, id, want_ack)) = self.pending_apply_staged_ack.take() else {
            return;
        };
        if !want_ack {
            return;
        }
        let now_ms = self.monotonic_ms();
        if let Some(idx) = self.clients.iter().position(|c| c.id == cid) {
            if !self.send_frame_to_slot(idx, &HalFrame::Ack { id, ack }, now_ms) {
                self.evict_clients(vec![idx], now_ms, None);
            } else {
                self.flush_pending_writes_at(now_ms, None);
            }
        }
    }

    pub(super) fn defer_apply_staged_ack_if_needed(
        &mut self,
        cid: u64,
        id: u32,
        want_ack: bool,
        ack: &mut HalAck,
        step: &mut EngineStepOutput,
    ) -> bool {
        if !self.defer_apply_staged_ack || ack.status != AckStatus::Ok {
            return false;
        }
        if self.pending_apply_staged_ack.is_some() {
            step.lifecycle_request = None;
            *ack = HalAck {
                status: AckStatus::BlockedByInterlock,
                detail: "staged update already pending".to_owned(),
                persisted: false,
            };
            return false;
        }
        self.pending_apply_staged_ack = Some((cid, id, want_ack));
        true
    }
}

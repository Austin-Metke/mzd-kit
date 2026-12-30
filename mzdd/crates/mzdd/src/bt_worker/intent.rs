// SPDX-License-Identifier: GPL-3.0-or-later
//! Pending Bluetooth pairing intent tracker shared across `DbusWorker` bootstrap and signal updates.

use std::time::Instant;

pub(super) struct PairingIntent {
    pub(super) discoverable: bool,
    pub(super) pairable: bool,
    pub(super) timeout_s: u16,
    pub(super) requested_at: Option<Instant>,
}

impl PairingIntent {
    pub(super) fn new() -> Self {
        Self {
            discoverable: false,
            pairable: false,
            timeout_s: 120,
            requested_at: None,
        }
    }

    pub(super) fn request(&mut self, timeout_s: u16, now: Instant) {
        self.discoverable = true;
        self.pairable = true;
        self.timeout_s = timeout_s;
        self.requested_at = Some(now);
    }

    pub(super) fn clear(&mut self) {
        self.requested_at = None;
        self.discoverable = false;
        self.pairable = false;
    }

    pub(super) fn on_adapter_state(&mut self, discoverable: bool, pairable: bool) {
        if discoverable && pairable {
            self.requested_at = None;
            self.discoverable = true;
            self.pairable = true;
        } else if self.requested_at.is_none() {
            // Preserve pending StartPairing intent if a stale pre-bootstrap `(false, false)`
            // signal arrives before bootstrap completes.
            self.discoverable = discoverable;
            self.pairable = pairable;
        }
    }
}

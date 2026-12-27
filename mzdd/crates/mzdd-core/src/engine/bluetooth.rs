// SPDX-License-Identifier: GPL-3.0-or-later
//! Bluetooth pairing/device state machine, BlueZ backend update handling, and radio coex arbitration.

use super::state::{BtAvailability, MzdCoreEngine};
use super::types::{err_ack, ok_ack, BtBackendUpdate, BtHwCommand, EngineStepOutput};
use super::BT_PAIRING_CONFIRM_TIMEOUT_MS;
use mzd_protocol::{AckStatus, BluetoothDevice, HalAck, HalCommand, HalEvent};

impl MzdCoreEngine {
    pub(super) fn is_bt_pairing_active_or_pending(&self) -> bool {
        self.bt.discoverable || self.bt.pairable || self.bt.pairing_pending_deadline_ms.is_some()
    }

    pub(super) fn sync_radio_coex(&mut self, now_ms: u64, out: &mut EngineStepOutput) {
        self.sync_radio_coex_with_force(now_ms, false, out);
    }

    pub(super) fn sync_radio_coex_with_force(
        &mut self,
        now_ms: u64,
        force: bool,
        out: &mut EngineStepOutput,
    ) {
        let pairing = self.is_bt_pairing_active_or_pending();
        let want_wifi_prio = if pairing {
            false
        } else {
            self.coex.requested_wifi_priority
        };
        if force || want_wifi_prio != self.coex.effective_wifi_priority {
            self.coex.effective_wifi_priority = want_wifi_prio;
            out.radio_coex_wifi_priority = Some(want_wifi_prio);
            self.flight.record(
                now_ms,
                "coex",
                &format!(
                    "wifi_priority={} (bt_coex_state={}, pairing_override={})",
                    u8::from(want_wifi_prio),
                    u8::from(!want_wifi_prio),
                    u8::from(pairing)
                ),
            );
        }
    }

    fn handle_bt_adapter_state(
        &mut self,
        discoverable: bool,
        pairable: bool,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        let mut changed = false;
        let was_pending = self.bt.pairing_pending_deadline_ms.is_some();
        let confirmed_on = discoverable && pairable;
        if confirmed_on {
            self.bt.pairing_pending_deadline_ms = None;
            if self.bt.fault.take().is_some() {
                changed = true;
            }
            if !self.bt.discoverable || was_pending || self.bt.pairing_deadline_ms.is_none() {
                self.bt.remaining_s = 120;
                self.bt.pairing_deadline_ms = Some(now_ms.saturating_add(120_000));
                changed = true;
                self.flight
                    .record(now_ms, "bt", "pairing confirmed discoverable (120s)");
            }
        } else if !discoverable && !was_pending {
            if self.bt.remaining_s != 0 {
                self.bt.remaining_s = 0;
                changed = true;
            }
            self.bt.pairing_deadline_ms = None;
        }
        // Ignore stale pre-command `(false, false)` adapter snapshots while `BtStartPairing`
        // is awaiting BlueZ confirmation; real failures deliver `BtBackendUpdate::Fault` or
        // hit the 3 s confirmation deadline cleanly.
        if !(was_pending && !discoverable && !pairable) {
            if self.bt.discoverable != discoverable {
                self.bt.discoverable = discoverable;
                changed = true;
            }
            if self.bt.pairable != pairable {
                self.bt.pairable = pairable;
                changed = true;
            }
        }
        self.sync_radio_coex_with_force(now_ms, confirmed_on && was_pending, out);
        if changed {
            out.hal_events.push(self.bluetooth_event());
        }
    }

    fn handle_bt_device_authorized(
        &mut self,
        address: &str,
        name: &str,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) {
        // Only update & emit for devices ALREADY in `bt.devices` (same-phone re-pairing
        // via `JustWorksRepairing`). Never push unbonded/unknown MACs on `Agent1` calls,
        // because `RequestConfirmation` fires mid-SSP BEFORE the user accepts on iPhone!
        let norm = address.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return;
        }
        if let Some(existing) = self
            .bt
            .devices
            .iter_mut()
            .find(|d| d.address.eq_ignore_ascii_case(&norm))
        {
            let trimmed = name.trim();
            if existing.name == "Bluetooth Device"
                && !trimmed.is_empty()
                && trimmed != "Bluetooth Device"
            {
                existing.name = trimmed.to_string();
            }
            existing.connected = true;
            existing.connecting = false;
            self.flight.record(
                now_ms,
                "bt",
                &format!("agent re-authorized paired addr={norm}"),
            );
            // Always emit a fresh HalEvent::Bluetooth (even when `norm` was already
            // listed) so Layer-2 Guests observe same-phone re-pairing immediately.
            out.hal_events.push(self.bluetooth_event());
        }
    }

    fn handle_bt_fault(&mut self, fault: Option<String>, now_ms: u64, out: &mut EngineStepOutput) {
        let mut changed = self.bt.fault != fault;
        let failed_pending = fault.is_some()
            && (self.bt.pairing_pending_deadline_ms.take().is_some()
                || self.bt.discoverable
                || self.bt.pairable);
        if failed_pending {
            self.bt.discoverable = false;
            self.bt.pairable = false;
            self.bt.remaining_s = 0;
            self.bt.pairing_deadline_ms = None;
            self.sync_radio_coex(now_ms, out);
            changed = true;
        }
        if let Some(ref reason) = fault {
            self.flight
                .record(now_ms, "bt", &format!("fault: {reason}"));
        }
        self.bt.fault = fault;
        if changed {
            out.hal_events.push(self.bluetooth_event());
        }
    }

    /// Apply an authoritative update from the host BlueZ 5 D-Bus worker and emit `HalEvent::Bluetooth`
    /// / `HalEvent::BtSspRequest` / `HalEvent::BtSspCleared` whenever observable state changes.
    pub fn on_bt_backend_update(
        &mut self,
        update: BtBackendUpdate,
        now_ms: u64,
    ) -> EngineStepOutput {
        let mut out = EngineStepOutput::default();
        match update {
            BtBackendUpdate::AdapterName(name) => {
                let trimmed = name.trim();
                if !trimmed.is_empty() && self.bt.adapter_name != trimmed {
                    self.bt.adapter_name = trimmed.to_string();
                    out.hal_events.push(self.bluetooth_event());
                }
            }
            BtBackendUpdate::AdapterState {
                discoverable,
                pairable,
            } => self.handle_bt_adapter_state(discoverable, pairable, now_ms, &mut out),
            BtBackendUpdate::Devices(mut devices) => {
                for d in &mut devices {
                    if !d.connected {
                        if let Some(prev) = self
                            .bt
                            .devices
                            .iter()
                            .find(|p| p.address.eq_ignore_ascii_case(&d.address))
                        {
                            d.connecting = prev.connecting;
                        }
                    } else {
                        d.connecting = false;
                    }
                }
                if self.bt.devices != devices {
                    self.bt.devices = devices;
                    out.hal_events.push(self.bluetooth_event());
                }
            }
            BtBackendUpdate::DeviceConnected { address, connected } => {
                let mut changed = false;
                for d in &mut self.bt.devices {
                    if d.address.eq_ignore_ascii_case(&address)
                        && (d.connected != connected || d.connecting)
                    {
                        d.connected = connected;
                        d.connecting = false;
                        changed = true;
                    }
                }
                if changed {
                    out.hal_events.push(self.bluetooth_event());
                }
            }
            BtBackendUpdate::DeviceAuthorized { address, name } => {
                self.handle_bt_device_authorized(&address, &name, now_ms, &mut out);
            }
            BtBackendUpdate::SspRequested {
                address,
                name,
                passkey,
            } => {
                self.bt.ssp_active = Some((address.clone(), name.clone(), passkey));
                out.hal_events.push(HalEvent::BtSspRequest {
                    address,
                    name,
                    passkey,
                });
            }
            BtBackendUpdate::SspCancelled => {
                if self.bt.ssp_active.take().is_some() {
                    out.hal_events.push(HalEvent::BtSspCleared);
                }
            }
            BtBackendUpdate::Fault(fault) => self.handle_bt_fault(fault, now_ms, &mut out),
            BtBackendUpdate::Ready(ready) => {
                let prev_effective = self.bt_ready();
                if self.bt.availability != BtAvailability::WorkerUnavailable {
                    self.bt.availability = if ready {
                        BtAvailability::Ready
                    } else {
                        BtAvailability::Bootstrapping
                    };
                }
                if self.bt_ready() != prev_effective {
                    self.flight.record(
                        now_ms,
                        "bt",
                        &format!("bluez ready={ready} effective_bt_ready={}", self.bt_ready()),
                    );
                    out.hal_events.push(self.bluetooth_event());
                }
            }
        }
        out
    }

    fn handle_bt_start_pairing(&mut self, now_ms: u64, out: &mut EngineStepOutput) -> HalAck {
        let had_fault = self.bt.fault.take().is_some();
        if self.cfg.allow_sim_inject {
            // Simulator mode (mzdd-sim / mzd-conformance) has no live BlueZ daemon.
            self.bt.pairing_pending_deadline_ms = None;
            self.bt.discoverable = true;
            self.bt.pairable = true;
            self.bt.remaining_s = 120;
            self.bt.pairing_deadline_ms = Some(now_ms.saturating_add(120_000));
            self.sync_radio_coex_with_force(now_ms, true, out);
            out.bt_commands
                .push(BtHwCommand::StartPairing { timeout_s: 120 });
            out.hal_events.push(self.bluetooth_event());
            self.flight
                .record(now_ms, "bt", "pairing started (120s, sim)");
        } else {
            // Hardware mode: NEVER fake a 120 s timer before BlueZ confirms
            // `Adapter1.Powered == true && Pairable == true && Discoverable == true`.
            self.bt.pairing_pending_deadline_ms =
                Some(now_ms.saturating_add(BT_PAIRING_CONFIRM_TIMEOUT_MS));
            self.sync_radio_coex_with_force(now_ms, true, out);
            out.bt_commands
                .push(BtHwCommand::StartPairing { timeout_s: 120 });
            if had_fault {
                out.hal_events.push(self.bluetooth_event());
            }
            self.flight
                .record(now_ms, "bt", "pairing requested (awaiting BlueZ confirm)");
        }
        ok_ack("bluetooth pairing started", false)
    }

    pub(super) fn handle_bt_command(
        &mut self,
        cmd: HalCommand,
        now_ms: u64,
        out: &mut EngineStepOutput,
    ) -> HalAck {
        if self.bt.availability == BtAvailability::WorkerUnavailable {
            if matches!(cmd, HalCommand::BtStartPairing) {
                self.flight.record(
                    now_ms,
                    "bt",
                    "CmdBtStartPairing rejected (bluetooth worker unavailable)",
                );
            }
            return err_ack(AckStatus::Unsupported, "bluetooth worker unavailable");
        }
        match cmd {
            HalCommand::BtStartPairing => self.handle_bt_start_pairing(now_ms, out),
            HalCommand::BtCancelPairing => {
                self.bt.pairing_pending_deadline_ms = None;
                self.bt.discoverable = false;
                self.bt.pairable = false;
                self.bt.remaining_s = 0;
                self.bt.pairing_deadline_ms = None;
                self.sync_radio_coex(now_ms, out);
                out.bt_commands.push(BtHwCommand::CancelPairing);
                out.hal_events.push(self.bluetooth_event());
                self.flight.record(now_ms, "bt", "pairing cancelled");
                ok_ack("bluetooth pairing cancelled", false)
            }
            HalCommand::BtRespondSsp { address, accepted } => {
                if address.trim().is_empty() {
                    return err_ack(AckStatus::BadRequest, "bluetooth address must not be empty");
                }
                out.bt_commands
                    .push(BtHwCommand::RespondSsp { address, accepted });
                if let Some((addr, name, _)) = self.bt.ssp_active.take() {
                    if self.cfg.allow_sim_inject
                        && accepted
                        && !self
                            .bt
                            .devices
                            .iter()
                            .any(|d| d.address.eq_ignore_ascii_case(&addr))
                    {
                        self.bt.devices.push(BluetoothDevice {
                            address: addr,
                            name,
                            connected: true,
                            connecting: false,
                        });
                    }
                    out.hal_events.push(HalEvent::BtSspCleared);
                    out.hal_events.push(self.bluetooth_event());
                }
                ok_ack("ssp response handled", false)
            }
            HalCommand::BtConnect { address } => {
                if address.trim().is_empty() {
                    return err_ack(AckStatus::BadRequest, "bluetooth address must not be empty");
                }
                out.bt_commands.push(BtHwCommand::Connect {
                    address: address.clone(),
                });
                if self.cfg.allow_sim_inject {
                    for d in &mut self.bt.devices {
                        d.connected = d.address.eq_ignore_ascii_case(&address);
                        d.connecting = false;
                    }
                } else {
                    for d in &mut self.bt.devices {
                        if d.address.eq_ignore_ascii_case(&address) && !d.connected {
                            d.connecting = true;
                        }
                    }
                }
                out.hal_events.push(self.bluetooth_event());
                ok_ack("bt connect requested", false)
            }
            HalCommand::BtDisconnect { address } => {
                if address.trim().is_empty() {
                    return err_ack(AckStatus::BadRequest, "bluetooth address must not be empty");
                }
                out.bt_commands.push(BtHwCommand::Disconnect {
                    address: address.clone(),
                });
                for d in &mut self.bt.devices {
                    if d.address.eq_ignore_ascii_case(&address) {
                        d.connected = false;
                        d.connecting = false;
                    }
                }
                out.hal_events.push(self.bluetooth_event());
                ok_ack("bt disconnect requested", false)
            }
            HalCommand::BtForget { address } => {
                if address.trim().is_empty() {
                    return err_ack(AckStatus::BadRequest, "bluetooth address must not be empty");
                }
                out.bt_commands.push(BtHwCommand::Forget {
                    address: address.clone(),
                });
                self.bt
                    .devices
                    .retain(|d| !d.address.eq_ignore_ascii_case(&address));
                out.hal_events.push(self.bluetooth_event());
                ok_ack("bt device forgotten", true)
            }
            HalCommand::BtClearAll => {
                self.bt.devices.clear();
                self.bt.pairing_pending_deadline_ms = None;
                self.bt.discoverable = false;
                self.bt.pairable = false;
                self.bt.remaining_s = 0;
                self.bt.pairing_deadline_ms = None;
                self.bt.fault = None;
                self.sync_radio_coex(now_ms, out);
                out.bt_commands.push(BtHwCommand::ClearAll);
                out.hal_events.push(self.bluetooth_event());
                ok_ack("all bt pairings cleared", true)
            }
            _ => err_ack(AckStatus::BadRequest, "unexpected bluetooth command"),
        }
    }
}

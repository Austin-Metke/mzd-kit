// SPDX-License-Identifier: GPL-3.0-or-later
//! Owning Bluetooth pairing & device controller for `mzd-vm` (`PROTOCOL_V1` parity with `mzdd-core`).

use mzd_protocol::{BluetoothDevice, BtPairingEndReason, HalEvent};

/// Owns `mzd-vm` simulator Bluetooth adapter state, paired device list, SSP prompt tracking,
/// and authoritative `EvtBtDeviceBonded` (`0x0023`) / `EvtBtPairingEnded` (`0x0024`) emission.
pub(crate) struct SimBtState {
    adapter_name: String,
    discoverable: bool,
    pairable: bool,
    remaining_s: u16,
    pairing_deadline_ms: Option<u64>,
    session_bonded_macs: Vec<String>,
    ssp_active: Option<(String, String)>,
    devices: Vec<BluetoothDevice>,
}

impl SimBtState {
    pub(crate) fn new(adapter_name: impl Into<String>) -> Self {
        Self {
            adapter_name: adapter_name.into(),
            discoverable: false,
            pairable: false,
            remaining_s: 0,
            pairing_deadline_ms: None,
            session_bonded_macs: Vec::new(),
            ssp_active: None,
            devices: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn is_pairing_active(&self) -> bool {
        self.discoverable || self.pairable
    }

    fn record_session_bond_once(&mut self, norm_mac: &str) -> bool {
        if !self.is_pairing_active() || self.session_bonded_macs.iter().any(|m| m == norm_mac) {
            return false;
        }
        self.session_bonded_macs.push(norm_mac.to_string());
        true
    }

    pub(crate) fn to_hal_event(&self) -> HalEvent {
        HalEvent::Bluetooth {
            adapter_name: self.adapter_name.clone(),
            discoverable: self.discoverable,
            remaining_s: self.remaining_s,
            pairable: self.pairable,
            bt_ready: true,
            devices: self.devices.clone(),
            fault: None,
        }
    }

    pub(crate) fn start_pairing(&mut self, now_ms: u64, out: &mut Vec<HalEvent>) {
        self.discoverable = true;
        self.pairable = true;
        self.remaining_s = 120;
        self.pairing_deadline_ms = Some(now_ms.saturating_add(120_000));
        self.session_bonded_macs.clear();
        out.push(self.to_hal_event());
    }

    pub(crate) fn cancel_pairing(&mut self, out: &mut Vec<HalEvent>) {
        let was_open = self.is_pairing_active() || self.pairing_deadline_ms.is_some();
        let had_bonded = !self.session_bonded_macs.is_empty();
        self.discoverable = false;
        self.pairable = false;
        self.remaining_s = 0;
        self.pairing_deadline_ms = None;
        self.session_bonded_macs.clear();
        out.push(self.to_hal_event());
        if was_open {
            out.push(HalEvent::BtPairingEnded {
                reason: if had_bonded {
                    BtPairingEndReason::Bonded
                } else {
                    BtPairingEndReason::Cancelled
                },
            });
        }
    }

    pub(crate) fn respond_ssp(&mut self, address: &str, accepted: bool, out: &mut Vec<HalEvent>) {
        let active_ssp = self.ssp_active.take();
        let mut bonded_ev = None;
        if accepted {
            let (addr, name) = active_ssp
                .unwrap_or_else(|| (address.trim().to_string(), "Bluetooth Device".to_string()));
            let norm = addr.trim().to_ascii_uppercase();
            if !norm.is_empty() {
                if let Some(existing) = self
                    .devices
                    .iter_mut()
                    .find(|d| d.address.eq_ignore_ascii_case(&norm))
                {
                    existing.connected = true;
                    existing.connecting = false;
                    let resolved = existing.name.clone();
                    if self.record_session_bond_once(&norm) {
                        bonded_ev = Some(HalEvent::BtDeviceBonded {
                            mac: norm,
                            name: resolved,
                            connected: true,
                            repaired: true,
                        });
                    }
                } else {
                    self.devices.push(BluetoothDevice {
                        address: norm.clone(),
                        name: name.clone(),
                        connected: true,
                        connecting: false,
                    });
                    if !self.is_pairing_active() || self.record_session_bond_once(&norm) {
                        bonded_ev = Some(HalEvent::BtDeviceBonded {
                            mac: norm,
                            name,
                            connected: true,
                            repaired: false,
                        });
                    }
                }
            }
        }
        out.push(HalEvent::BtSspCleared);
        out.push(self.to_hal_event());
        if let Some(ev) = bonded_ev {
            out.push(ev);
        }
    }

    pub(crate) fn connect(&mut self, address: &str, out: &mut Vec<HalEvent>) {
        for d in &mut self.devices {
            d.connected = d.address.eq_ignore_ascii_case(address);
            d.connecting = false;
        }
        out.push(self.to_hal_event());
    }

    pub(crate) fn disconnect(&mut self, address: &str, out: &mut Vec<HalEvent>) {
        for d in &mut self.devices {
            if d.address.eq_ignore_ascii_case(address) {
                d.connected = false;
                d.connecting = false;
            }
        }
        out.push(self.to_hal_event());
    }

    pub(crate) fn forget(&mut self, address: &str, out: &mut Vec<HalEvent>) {
        self.devices
            .retain(|d| !d.address.eq_ignore_ascii_case(address));
        out.push(self.to_hal_event());
    }

    pub(crate) fn clear_all(&mut self, out: &mut Vec<HalEvent>) {
        let was_open = self.is_pairing_active() || self.pairing_deadline_ms.is_some();
        self.devices.clear();
        self.discoverable = false;
        self.pairable = false;
        self.remaining_s = 0;
        self.pairing_deadline_ms = None;
        self.session_bonded_macs.clear();
        self.ssp_active = None;
        out.push(self.to_hal_event());
        if was_open {
            out.push(HalEvent::BtPairingEnded {
                reason: BtPairingEndReason::Cancelled,
            });
        }
    }

    pub(crate) fn sim_inject_ssp(
        &mut self,
        address: String,
        name: String,
        passkey: u32,
        clear: bool,
        out: &mut Vec<HalEvent>,
    ) {
        if clear {
            self.ssp_active = None;
            out.push(HalEvent::BtSspCleared);
        } else {
            self.ssp_active = Some((address.clone(), name.clone()));
            out.push(HalEvent::BtSspRequest {
                address,
                name,
                passkey,
            });
        }
    }

    pub(crate) fn sim_set_devices(
        &mut self,
        devices: Vec<BluetoothDevice>,
        out: &mut Vec<HalEvent>,
    ) {
        let mut newly_bonded = Vec::new();
        if self.is_pairing_active() {
            for d in &devices {
                let norm = d.address.trim().to_ascii_uppercase();
                if !norm.is_empty()
                    && !self
                        .devices
                        .iter()
                        .any(|p| p.address.eq_ignore_ascii_case(&norm))
                    && self.record_session_bond_once(&norm)
                {
                    newly_bonded.push((norm, d.name.clone(), d.connected));
                }
            }
        }
        self.devices = devices;
        out.push(self.to_hal_event());
        for (mac, name, connected) in newly_bonded {
            out.push(HalEvent::BtDeviceBonded {
                mac,
                name,
                connected,
                repaired: false,
            });
        }
    }

    /// Tick the 120 s pairing countdown. Returns `true` when pairing ended (coex should resync).
    pub(crate) fn tick(&mut self, now_ms: u64, out: &mut Vec<HalEvent>) -> bool {
        let Some(dl) = self.pairing_deadline_ms else {
            return false;
        };
        if now_ms >= dl {
            let had_bonded = !self.session_bonded_macs.is_empty();
            self.pairing_deadline_ms = None;
            self.discoverable = false;
            self.pairable = false;
            self.remaining_s = 0;
            self.session_bonded_macs.clear();
            out.push(self.to_hal_event());
            out.push(HalEvent::BtPairingEnded {
                reason: if had_bonded {
                    BtPairingEndReason::Bonded
                } else {
                    BtPairingEndReason::TimedOut
                },
            });
            return true;
        }
        let rem = (dl.saturating_sub(now_ms) / 1_000) as u16;
        if rem != self.remaining_s {
            self.remaining_s = rem;
            out.push(self.to_hal_event());
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_bt_new_bond_then_ssp_accept_never_emits_contradictory_repaired() {
        let mut bt = SimBtState::new("Mazda Sim");
        let mut out = Vec::new();
        bt.start_pairing(1_000, &mut out);
        out.clear();

        bt.sim_set_devices(
            vec![BluetoothDevice {
                address: "02:00:00:00:00:11".into(),
                name: "Driver Phone".into(),
                connected: true,
                connecting: false,
            }],
            &mut out,
        );
        assert!(out.iter().any(|e| matches!(
            e,
            HalEvent::BtDeviceBonded {
                mac,
                repaired: false,
                ..
            } if mac == "02:00:00:00:00:11"
        )));
        out.clear();

        // A follow-up SSP accept for the same newly bonded MAC in the same session must NOT
        // emit a second contradictory `repaired: true` event.
        bt.sim_inject_ssp(
            "02:00:00:00:00:11".into(),
            "Driver Phone".into(),
            123_456,
            false,
            &mut out,
        );
        out.clear();
        bt.respond_ssp("02:00:00:00:00:11", true, &mut out);
        assert!(
            !out.iter()
                .any(|e| matches!(e, HalEvent::BtDeviceBonded { .. })),
            "same-session follow-up must not emit contradictory repaired=true: {out:?}"
        );
    }
}

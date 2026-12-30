// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux-only unit tests for `bt_worker::linux::DbusWorker`.

use super::*;
use std::sync::Mutex;

#[test]
fn worker_emits_ready_false_on_owner_lost_adapter_removed_and_fatal_disconnect() {
    let (_tx, rx) = mpsc::sync_channel::<BtHwCommand>(8);
    let stop = Arc::new(AtomicBool::new(false));
    let updates: Arc<Mutex<Vec<BtBackendUpdate>>> = Arc::new(Mutex::new(Vec::new()));
    let updates_cb = Arc::clone(&updates);
    let mut worker: DbusWorker<_, UnixDbusTransport> =
        DbusWorker::new("Mazda Greenlight".to_string(), false, rx, stop, move |u| {
            updates_cb.lock().unwrap().push(u);
        });
    worker.apply_mgmt_cod = false;

    // Pre-bootstrap owner/adapter transitions must NOT spam redundant `Ready(false)`.
    worker.forward_events(vec![BluezDbusEvent::BluezOwnerChanged { online: false }]);
    worker.forward_events(vec![BluezDbusEvent::AdapterRemoved]);
    assert!(updates.lock().unwrap().is_empty());

    // Once bootstrapped, `BluezOwnerChanged { online: false }` MUST clear `bootstrapped`
    // and emit `Ready(false)`.
    worker.bootstrapped = true;
    worker.forward_events(vec![BluezDbusEvent::BluezOwnerChanged { online: false }]);
    assert!(!worker.bootstrapped);
    assert_eq!(
        *updates.lock().unwrap(),
        vec![BtBackendUpdate::Ready(false)]
    );
    updates.lock().unwrap().clear();

    // `AdapterRemoved` while bootstrapped MUST emit `Ready(false)`.
    worker.bootstrapped = true;
    worker.forward_events(vec![BluezDbusEvent::AdapterRemoved]);
    assert!(!worker.bootstrapped);
    assert_eq!(
        *updates.lock().unwrap(),
        vec![BtBackendUpdate::Ready(false)]
    );
    updates.lock().unwrap().clear();

    // Fatal transport error while bootstrapped MUST emit `Ready(false)`.
    worker.bootstrapped = true;
    worker.on_err("poll", DbusError::Disconnected);
    assert!(!worker.bootstrapped);
    assert_eq!(
        *updates.lock().unwrap(),
        vec![BtBackendUpdate::Ready(false)]
    );
}

#[test]
fn worker_bootstrap_delivers_paired_devices_strictly_before_ready_true() {
    let (_tx, rx) = mpsc::sync_channel::<BtHwCommand>(8);
    let stop = Arc::new(AtomicBool::new(false));
    let updates: Arc<Mutex<Vec<BtBackendUpdate>>> = Arc::new(Mutex::new(Vec::new()));
    let updates_cb = Arc::clone(&updates);
    let mut worker = DbusWorker::new("Mazda Greenlight".to_string(), false, rx, stop, move |u| {
        updates_cb.lock().unwrap().push(u);
    });
    worker.apply_mgmt_cod = false;
    worker.client = Some(crate::bluez_dbus::tests::mock_client_for_worker_test(
        &[("02:00:00:00:00:77", "Driver iPhone")],
        true,
    ));

    // While `org.bluez` has no owner (`bluetoothd` not up yet), bootstrap returns Ok(false)
    // and MUST NOT emit `Ready(true)`.
    let t0 = Instant::now();
    worker.try_bootstrap_connected(t0);
    assert!(!worker.bootstrapped);
    assert!(updates.lock().unwrap().is_empty());

    // Once `bluetoothd` claims `org.bluez`, bootstrap MUST emit `Devices([Driver iPhone])`
    // strictly BEFORE `Ready(true)` so `MzdCoreEngine` NEVER emits `bt_ready=true, devices=[]`!
    worker.client.as_mut().unwrap().transport_mut().bluez_absent = false;
    worker.next_bootstrap_at = t0;
    worker.try_bootstrap_connected(t0);
    assert!(worker.bootstrapped);

    let seq = updates.lock().unwrap().clone();
    let dev_idx = seq
        .iter()
        .position(|u| {
            matches!(
                u,
                BtBackendUpdate::Devices(devs)
                    if devs.len() == 1 && devs[0].address == "02:00:00:00:00:77"
            )
        })
        .expect("expected paired Devices snapshot during bootstrap");
    let ready_idx = seq
        .iter()
        .position(|u| matches!(u, BtBackendUpdate::Ready(true)))
        .expect("expected Ready(true) after bootstrap");
    assert!(
        dev_idx < ready_idx,
        "Devices must be emitted strictly before Ready(true): seq={seq:?}"
    );

    // Feed exact worker sequence into hardware-mode `MzdCoreEngine` and verify ZERO
    // intermediate `HalEvent::Bluetooth { bt_ready: true, devices: [] }` events!
    let mut eng = mzdd_core::engine::MzdCoreEngine::new(
        mzdd_core::engine::EngineConfig {
            bt_adapter_name: "Mazda Greenlight".to_string(),
            ..Default::default()
        },
        Arc::new(mzdd_core::reverse::DualSourceReverse::new()),
    );
    let mut saw_ready_with_phone = false;
    for (idx, upd) in seq.into_iter().enumerate() {
        let out = eng.on_bt_backend_update(upd, 1_000 + idx as u64);
        for ev in out.hal_events {
            if let mzd_protocol::HalEvent::Bluetooth {
                bt_ready, devices, ..
            } = ev
            {
                if bt_ready {
                    assert_eq!(
                        devices.len(),
                        1,
                        "NEVER emit bt_ready=true with empty devices while phone is paired!"
                    );
                    saw_ready_with_phone = true;
                }
            }
        }
    }
    assert!(saw_ready_with_phone);
}

#[test]
fn worker_cancel_mid_inflight_and_post_fault_cancel_clear_stale_fault_in_engine() {
    let (_tx, rx) = mpsc::sync_channel::<BtHwCommand>(8);
    let stop = Arc::new(AtomicBool::new(false));
    let updates: Arc<Mutex<Vec<BtBackendUpdate>>> = Arc::new(Mutex::new(Vec::new()));
    let updates_cb = Arc::clone(&updates);
    let mut worker = DbusWorker::new("Mazda Greenlight".to_string(), false, rx, stop, move |u| {
        updates_cb.lock().unwrap().push(u);
    });
    worker.apply_mgmt_cod = false;
    worker.client = Some(crate::bluez_dbus::tests::mock_client_for_worker_test(
        &[("02:00:00:00:00:77", "Driver iPhone")],
        false,
    ));

    worker.try_bootstrap_connected(Instant::now());
    assert!(worker.bootstrapped);
    updates.lock().unwrap().clear();

    // 1. Slow in-flight Discoverable=true interrupted by CancelPairing: zero Fault emitted!
    worker
        .client
        .as_mut()
        .unwrap()
        .transport_mut()
        .set_hold_discoverable_on_reply(true);
    worker.handle_cmd(BtHwCommand::StartPairing { timeout_s: 120 });
    assert_eq!(
        worker
            .client
            .as_mut()
            .unwrap()
            .transport_mut()
            .held_adapter_sets
            .len(),
        1
    );
    worker.handle_cmd(BtHwCommand::CancelPairing);
    assert_eq!(
        worker
            .client
            .as_mut()
            .unwrap()
            .transport_mut()
            .held_adapter_sets
            .len(),
        1
    );
    {
        let t = worker.client.as_mut().unwrap().transport_mut();
        t.set_hold_discoverable_on_reply(false);
        t.release_next_held_adapter_set(None);
    }
    worker.poll_bus();
    let cancel_updates = std::mem::take(&mut *updates.lock().unwrap());
    assert!(
        !cancel_updates
            .iter()
            .any(|u| matches!(u, BtBackendUpdate::Fault(Some(_)))),
        "mid-flight cancel must never emit Fault(Some): {cancel_updates:?}"
    );
    assert!(cancel_updates
        .iter()
        .any(|u| matches!(u, BtBackendUpdate::Fault(None))));

    // 2. Persistent DiscoverableFailed emits Fault(Some) and does NOT immediately wipe it;
    //    subsequent CancelPairing once BlueZ responds cleanly emits Fault(None).
    worker
        .client
        .as_mut()
        .unwrap()
        .transport_mut()
        .set_fail_discoverable_times(u32::from(crate::bluez_dbus::DISCOVERABLE_MAX_RETRIES) + 5);
    worker.handle_cmd(BtHwCommand::StartPairing { timeout_s: 120 });
    for _ in 0..=crate::bluez_dbus::DISCOVERABLE_MAX_RETRIES {
        worker
            .client
            .as_mut()
            .unwrap()
            .advance_mode_clock_for_test(Duration::from_millis(
                crate::bluez_dbus::DISCOVERABLE_RETRY_BACKOFF_MS,
            ));
        worker.poll_bus();
    }
    let fail_updates = std::mem::take(&mut *updates.lock().unwrap());
    assert!(
        fail_updates
            .iter()
            .any(|u| matches!(u, BtBackendUpdate::Fault(Some(_)))),
        "exhausted retries must emit Fault(Some): {fail_updates:?}"
    );
    assert!(
        !fail_updates
            .iter()
            .any(|u| matches!(u, BtBackendUpdate::Fault(None))),
        "failure cleanup must NOT wipe the genuine Fault(Some): {fail_updates:?}"
    );

    worker
        .client
        .as_mut()
        .unwrap()
        .transport_mut()
        .set_fail_discoverable_times(0);
    worker.handle_cmd(BtHwCommand::CancelPairing);
    let recover_updates = std::mem::take(&mut *updates.lock().unwrap());
    assert!(
        recover_updates
            .iter()
            .any(|u| matches!(u, BtBackendUpdate::Fault(None))),
        "clean CancelPairing on responsive BlueZ must emit Fault(None): {recover_updates:?}"
    );
}

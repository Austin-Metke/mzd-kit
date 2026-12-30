// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for pure-Rust BlueZ 5 D-Bus wire codec, pairing state machine, and Agent1 flows.

#[cfg(target_os = "linux")]
#[path = "live_dbus_tests.rs"]
mod live_dbus_tests;
#[path = "mock_transport.rs"]
mod mock_transport;

use super::*;
use mock_transport::{dev_info, dict_sv, obj_entry, pv, HoldAdapterSet, MockDbusTransport};
use mzd_protocol::BluetoothDevice;
use std::time::Duration;

#[test]
fn dbus_wire_codec_roundtrips_nested_object_manager_and_empty_containers() {
    let msg = DbusMessage::reply(
        7,
        3,
        Some(":1.4".into()),
        None,
        vec![DbusValue::Dict(
            "o".into(),
            "a{sa{sv}}".into(),
            vec![obj_entry(
                "/org/bluez/hci0",
                BLUEZ_IFACE_ADAPTER,
                vec![
                    pv("EmptyBytes", DbusValue::Array("y".into(), vec![])),
                    pv("EmptyDict", DbusValue::Dict("q".into(), "v".into(), vec![])),
                    pv("Powered", DbusValue::Bool(true)),
                    pv("Class", DbusValue::Uint32(0x2c0408)),
                ],
            )],
        )],
    );
    let decoded = decode_message(&encode_message(&msg).unwrap()).unwrap();
    assert_eq!(
        (decoded.serial, decoded.reply_serial, decoded.body),
        (7, Some(3), msg.body)
    );
    assert_eq!(
        device_object_path("/org/bluez/hci0", "02:aa:bb:cc:dd:ee").as_deref(),
        Some("/org/bluez/hci0/dev_02_AA_BB_CC_DD_EE")
    );
    assert_eq!(device_object_path("/org/bluez/hci0", "not-a-mac"), None);
    assert_eq!(
        mac_from_device_path("/org/bluez/hci0/dev_02_11_22_33_44_55").as_deref(),
        Some("02:11:22:33:44:55")
    );
}

#[test]
fn dbus_boot_power_on_agent_registration_paired_discovery_and_headless_authorize() {
    let mut client = BluezDbusClient::from_transport(
        MockDbusTransport::new(vec![
            dev_info("02:00:00:00:00:11", "Test Phone A", true, true),
            dev_info("02:00:00:00:00:99", "Unpaired Nearby", false, false),
        ]),
        0,
    )
    .unwrap();
    assert_eq!(client.unique_name(), ":1.42");
    // BlueZ 5.66 main.conf initializes hci0 with Pairable=true and default alias "BlueZ 5.66".
    assert!(client.transport.adapter.pairable);
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap() && client.agent_registered());
    assert!(
        client.transport.adapter.powered && client.transport.adapter.alias == "Mazda Greenlight"
    );
    assert!(
        !client.transport.adapter.pairable && !client.transport.adapter.discoverable,
        "bootstrap_bluez must clear Pairable=false and Discoverable=false when idle"
    );
    // Verify zero pre-override "BlueZ 5.66" alias flicker and clean idle adapter state.
    let boot_evs = client.poll().unwrap();
    assert!(!boot_evs
        .iter()
        .any(|e| matches!(e, BluezDbusEvent::AdapterAliasChanged(a) if a == "BlueZ 5.66")));
    assert!(boot_evs.contains(&BluezDbusEvent::AdapterAliasChanged(
        "Mazda Greenlight".into()
    )));
    assert!(boot_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: false,
    }));
    assert_eq!(
        client.transport.agent,
        Some((BLUEZ_AGENT_PATH.into(), BLUEZ_AGENT_CAPABILITY.into()))
    );
    assert_eq!(
        client.transport.default_agent.as_deref(),
        Some(BLUEZ_AGENT_PATH)
    );
    assert_eq!(
        client.paired_devices(),
        vec![BluetoothDevice {
            address: "02:00:00:00:00:11".into(),
            name: "Test Phone A".into(),
            connected: false,
            connecting: false,
        }]
    );

    let new_dev = dev_info("02:00:00:00:00:33", "Test Phone C", false, false);
    client
        .transport_mut()
        .devices
        .insert(new_dev.path.clone(), new_dev.clone());
    let auth_serial = client.transport_mut().invoke_agent(
        "AuthorizeService",
        vec![
            DbusValue::ObjectPath(new_dev.path.clone()),
            DbusValue::String("00000000-deca-fade-deca-deafdecacaff".into()),
        ],
    );
    assert!(client
        .poll()
        .unwrap()
        .contains(&BluezDbusEvent::AgentAuthorized {
            device_path: new_dev.path.clone(),
            uuid: Some("00000000-deca-fade-deca-deafdecacaff".into()),
        }));
    assert!(
        client.transport.agent_replies.contains(&auth_serial)
            && client.transport.devices[&new_dev.path].trusted
    );

    client.pair_device("02:00:00:00:00:33").unwrap();
    assert!(client.transport.devices[&new_dev.path].paired);
    client.start_discovery().unwrap();
    assert!(client.transport.session.discovering);
    client.stop_discovery().unwrap();
    assert!(!client.transport.session.discovering);
}

#[test]
fn dbus_multi_phone_switch_forget_connect_failure_and_discoverable_retry() {
    let mut mock = MockDbusTransport::new(vec![
        dev_info("02:00:00:00:00:11", "Test Phone A", true, true),
        dev_info("02:00:00:00:00:22", "Test Phone B", true, true),
    ]);
    mock.faults.fail_discoverable_times = 1;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Connect").unwrap());

    client.set_discoverable(true, 120).unwrap();
    assert!(!client.transport.adapter.discoverable);
    assert!(client.transport.adapter.pairable && client.transport.adapter.pairable_timeout == 120);
    client.mode.expire_retry_for_test();
    let _ = client.poll().unwrap();
    assert!(
        client.transport.adapter.discoverable
            && client.transport.adapter.discoverable_timeout == 120
    );
    // Advance past post-start stale-signal grace window before simulating BlueZ's
    // 120 s DiscoverableTimeout expiry while Pairable is still true:
    // poll() must clear Pairable=false and emit atomic (false, false) without leaking Pairable=true!
    client.mode.expire_grace_for_test();
    client.transport_mut().adapter.discoverable = false;
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Discoverable", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let exp_evs = client.poll().unwrap();
    assert!(
        !client.transport.adapter.pairable && !client.transport.adapter.discoverable,
        "BlueZ DiscoverableTimeout expiry must clear Pairable=false"
    );
    assert!(exp_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: false,
    }));
    assert!(!exp_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: true,
    }));
    client.set_discoverable(false, 0).unwrap();
    assert!(!client.transport.adapter.discoverable && !client.transport.adapter.pairable);

    client.connect_device("02:00:00:00:00:11").unwrap();
    let evs = client.poll().unwrap();
    assert!(evs.contains(&BluezDbusEvent::DeviceConnectedChanged {
        address: "02:00:00:00:00:11".into(),
        connected: true,
    }));
    client.disconnect_device("02:00:00:00:00:11").unwrap();
    client.connect_device("02:00:00:00:00:22").unwrap();
    assert!(client
        .poll()
        .unwrap()
        .contains(&BluezDbusEvent::DeviceConnectedChanged {
            address: "02:00:00:00:00:22".into(),
            connected: true,
        }));
    assert!(!client.transport.devices["/org/bluez/hci0/dev_02_00_00_00_00_11"].connected);
    assert!(client.transport.devices["/org/bluez/hci0/dev_02_00_00_00_00_22"].connected);

    // Async Connect failure emits DeviceConnectFailed so UI clears connecting spinner.
    client.transport_mut().faults.fail_connect = true;
    client.connect_device("02:00:00:00:00:11").unwrap();
    let fail_evs = client.poll().unwrap();
    assert!(fail_evs.iter().any(|e| matches!(
        e,
        BluezDbusEvent::DeviceConnectFailed { address, .. } if address == "02:00:00:00:00:11"
    )));

    client.forget_device("02:00:00:00:00:11").unwrap();
    assert_eq!(client.paired_devices().len(), 1);
    assert_eq!(client.paired_devices()[0].address, "02:00:00:00:00:22");
    assert!(!client
        .transport
        .devices
        .contains_key("/org/bluez/hci0/dev_02_00_00_00_00_11"));
    assert!(
        client.forget_device("02:00:00:00:00:11\nremove").is_err()
            && client.connect_device("not-a-mac").is_err()
    );
}

#[test]
fn dbus_disconnect_and_bluetoothd_restart_recovery() {
    let mut client = BluezDbusClient::from_transport(
        MockDbusTransport::new(vec![dev_info(
            "02:00:00:00:00:11",
            "Test Phone A",
            true,
            true,
        )]),
        0,
    )
    .unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());

    client.transport_mut().emit_signal(
        DBUS_PATH,
        DBUS_SERVICE,
        "NameOwnerChanged",
        vec![
            DbusValue::String(BLUEZ_SERVICE.into()),
            DbusValue::String(":1.2".into()),
            DbusValue::String(String::new()),
        ],
    );
    assert!(client
        .poll()
        .unwrap()
        .contains(&BluezDbusEvent::BluezOwnerChanged { online: false }));
    assert!(!client.agent_registered() && client.adapter().is_none());

    client.transport_mut().adapter.powered = false;
    client.transport_mut().agent = None;
    client.transport_mut().emit_signal(
        DBUS_PATH,
        DBUS_SERVICE,
        "NameOwnerChanged",
        vec![
            DbusValue::String(BLUEZ_SERVICE.into()),
            DbusValue::String(String::new()),
            DbusValue::String(":1.9".into()),
        ],
    );
    assert!(client
        .poll()
        .unwrap()
        .contains(&BluezDbusEvent::BluezOwnerChanged { online: true }));
    assert!(
        client.bootstrap_bluez("Mazda Greenlight").unwrap()
            && client.agent_registered()
            && client.transport.adapter.powered
            && client.transport.adapter.alias == "Mazda Greenlight"
    );
    assert_eq!(client.paired_devices().len(), 1);

    client.transport_mut().session.disconnected = true;
    assert!(client.poll().unwrap_err().is_transport_fatal());
}

pub(super) fn check_real_dbus_daemon_requirement(
    daemon_exists: bool,
    require_env: Option<&str>,
) -> Result<bool, &'static str> {
    if daemon_exists {
        return Ok(true);
    }
    if require_env.map(str::trim) == Some("1") {
        return Err(
            "MZD_REQUIRE_REAL_DBUS_TEST=1 is set, but /usr/bin/dbus-daemon is not installed",
        );
    }
    Ok(false)
}

#[test]
fn real_dbus_test_requirement_fails_loud_when_env_enforced() {
    assert_eq!(check_real_dbus_daemon_requirement(true, None), Ok(true));
    assert_eq!(
        check_real_dbus_daemon_requirement(true, Some("1")),
        Ok(true)
    );
    assert_eq!(check_real_dbus_daemon_requirement(false, None), Ok(false));
    assert_eq!(
        check_real_dbus_daemon_requirement(false, Some("0")),
        Ok(false)
    );
    assert!(check_real_dbus_daemon_requirement(false, Some("1")).is_err());
}

fn setup_open_pairing_with_existing_phone() -> (BluezDbusClient<MockDbusTransport>, BluezDeviceInfo)
{
    let existing = dev_info("02:00:00:00:00:11", "Test Phone A", true, true);
    let mut client =
        BluezDbusClient::from_transport(MockDbusTransport::new(vec![existing.clone()]), 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();
    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();
    assert!(client.transport.adapter.discoverable && client.transport.adapter.pairable);
    (client, existing)
}

fn emit_unbonded_phone_added(client: &mut BluezDbusClient<MockDbusTransport>, new_path: &str) {
    client.transport_mut().emit_signal(
        "/",
        DBUS_IFACE_OBJMGR,
        "InterfacesAdded",
        vec![
            DbusValue::ObjectPath(new_path.into()),
            DbusValue::Dict(
                "s".into(),
                "a{sv}".into(),
                vec![(
                    DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
                    dict_sv(vec![
                        pv("Address", DbusValue::String("02:00:00:00:00:17".into())),
                        pv("Name", DbusValue::String("Test Phone B".into())),
                        pv("Paired", DbusValue::Bool(false)),
                        pv("Bonded", DbusValue::Bool(false)),
                        pv("Trusted", DbusValue::Bool(false)),
                        pv("Connected", DbusValue::Bool(true)),
                    ]),
                )],
            ),
        ],
    );
}

#[test]
fn dbus_existing_device_reconnect_and_unbonded_interfaces_added_keep_pairing_open() {
    let (mut client, existing) = setup_open_pairing_with_existing_phone();

    // An already-paired phone reconnecting must NOT close the active pairing window.
    client.transport_mut().emit_signal(
        &existing.path,
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
            dict_sv(vec![pv("Connected", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let reconn_evs = client.poll().unwrap();
    assert!(
        reconn_evs.contains(&BluezDbusEvent::DeviceConnectedChanged {
            address: "02:00:00:00:00:11".into(),
            connected: true,
        })
    );
    assert!(
        client.transport.adapter.discoverable && client.transport.adapter.pairable,
        "existing paired device reconnecting must not close pairing window"
    );
    assert_eq!(client.transport.trust_set_calls, 0);

    // New phone arrives via InterfacesAdded (Paired=false, Bonded=false, Connected=true).
    let new_path = "/org/bluez/hci0/dev_02_00_00_00_00_17";
    emit_unbonded_phone_added(&mut client, new_path);
    let _ = client.poll().unwrap();
    assert!(client.transport.adapter.discoverable && client.transport.adapter.pairable);
    assert_eq!(client.paired_devices().len(), 1);
}

#[test]
fn dbus_inbound_bonded_trusts_immediately_and_ignores_late_paired_and_non_bluez() {
    let (mut client, _existing) = setup_open_pairing_with_existing_phone();
    let new_path = "/org/bluez/hci0/dev_02_00_00_00_00_17";
    emit_unbonded_phone_added(&mut client, new_path);
    let _ = client.poll().unwrap();

    // BlueZ 5.66 `new_link_key_callback()` emits PropertiesChanged("Bonded": true) immediately
    // while deferring "Paired" behind `dev->pending_paired = true` until reverse SDP resolves.
    client.transport_mut().emit_signal(
        new_path,
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
            dict_sv(vec![pv("Bonded", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let pair_evs = client.poll().unwrap();
    assert_eq!(client.transport.trust_set_calls, 1);
    assert!(
        client.transport.devices[new_path].trusted,
        "newly bonded phone must be trusted immediately"
    );
    assert!(
        client.transport.adapter.discoverable && client.transport.adapter.pairable,
        "bare Bonded=true must NOT prematurely slam Discoverable=false before iAP2/CarPlay connects"
    );
    assert!(
        pair_evs.iter().any(|e| {
            matches!(
                e,
                BluezDbusEvent::PairedDevicesChanged(devs)
                    if devs.iter().any(|d| d.address == "02:00:00:00:00:17")
            )
        }),
        "PairedDevicesChanged must be emitted immediately on Bonded=true: {pair_evs:?}"
    );
    assert!(
        !pair_evs.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: false,
            pairable: false,
        }),
        "must not emit closed AdapterStateChanged on bare Bonded=true: {pair_evs:?}"
    );
    // Explicit Guest cancel after handoff closes Discoverable/Pairable cleanly.
    client.set_discoverable(false, 0).unwrap();
    let close_evs = client.poll().unwrap();
    assert!(!client.transport.adapter.discoverable && !client.transport.adapter.pairable);
    assert!(close_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: false,
    }));

    // Late BlueZ reverse-SDP PropertiesChanged("Paired": true) must be a clean no-op
    // (zero duplicate Trusted=true RPCs and zero duplicate events).
    client.transport_mut().emit_signal(
        new_path,
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
            dict_sv(vec![pv("Paired", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let late_evs = client.poll().unwrap();
    assert!(
        late_evs.is_empty(),
        "late Paired=true must not duplicate: {late_evs:?}"
    );
    assert_eq!(client.transport.trust_set_calls, 1);

    // Non-BlueZ path signals are ignored cleanly even without `sender='org.bluez'` in AddMatch.
    client.transport_mut().emit_signal(
        "/org/other/service",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
            dict_sv(vec![pv("Bonded", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    assert!(client.poll().unwrap().is_empty());
    assert_eq!(client.paired_devices().len(), 2);
}

#[test]
fn dbus_bootstrap_retries_transient_busy_on_powered_cleanly() {
    let mut mock = MockDbusTransport::new(vec![]);
    mock.faults.fail_powered_busy_times = 2;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(
        client.bootstrap_bluez("Mazda Greenlight").unwrap(),
        "bootstrap must retry transient org.bluez.Error.Busy on Powered=true cleanly"
    );
    assert!(client.transport.adapter.powered);
    assert_eq!(client.transport.adapter.alias, "Mazda Greenlight");
    assert!(!client.transport.adapter.discoverable && !client.transport.adapter.pairable);
}

#[test]
fn dbus_set_discoverable_asserts_powered_and_ignores_stale_discoverable_false_during_grace() {
    let mut client = BluezDbusClient::from_transport(MockDbusTransport::new(vec![]), 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    // Simulate adapter powered off externally before StartPairing.
    client.transport_mut().adapter.powered = false;
    if let Some(ref mut a) = client.adapter {
        a.powered = false;
    }
    let gen_before = client.pairing_cmd_gen();
    client.set_discoverable(true, 120).unwrap();
    assert_eq!(client.pairing_cmd_gen(), gen_before + 1);
    assert!(
        client.transport.adapter.powered
            && client.transport.adapter.pairable
            && client.transport.adapter.discoverable,
        "set_discoverable(true) must assert Powered=true -> Pairable=true -> Discoverable=true"
    );
    let confirm_evs = client.poll().unwrap();
    assert!(confirm_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: true,
        pairable: true,
    }));

    // Inject a stale pre-command PropertiesChanged(Discoverable=false) (e.g. from ClearAll)
    // immediately after StartPairing: MUST NOT trip pending_clear_pairable or kill pairing!
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Discoverable", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let stale_evs = client.poll().unwrap();
    assert!(
        client.transport.adapter.discoverable && client.transport.adapter.pairable,
        "stale Discoverable=false during grace must NOT clear Pairable or kill pairing"
    );
    assert!(
        !stale_evs.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: false,
            pairable: false,
        }),
        "stale signal must not emit closed adapter state: {stale_evs:?}"
    );
}

#[test]
fn dbus_set_discoverable_exhausted_retries_and_missing_adapter_emit_fault() {
    // Case A: Discoverable=true fails persistently -> retries bounded then emits DiscoverableFailed.
    let mut mock = MockDbusTransport::new(vec![]);
    mock.faults.fail_discoverable_times = u32::from(DISCOVERABLE_MAX_RETRIES) + 5;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    client.set_discoverable(true, 120).unwrap();
    let mut all_evs = client.poll().unwrap();
    for _ in 0..=DISCOVERABLE_MAX_RETRIES {
        client.mode.expire_retry_for_test();
        all_evs.extend(client.poll().unwrap());
    }
    assert!(
        !all_evs.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: true,
            pairable: true,
        }),
        "must NEVER emit confirmed discoverable=true when BlueZ fails"
    );
    assert!(
        all_evs
            .iter()
            .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
        "must emit DiscoverableFailed after bounded retries: {all_evs:?}"
    );
    assert!(
        !all_evs.contains(&BluezDbusEvent::PairingCleared),
        "failure cleanup must NEVER emit PairingCleared and erase the fault: {all_evs:?}"
    );
    assert!(!client.transport.adapter.pairable && !client.transport.adapter.discoverable);

    // Case B: Missing adapter (`hci0` never appeared) -> emits DiscoverableFailed.
    let mut no_hci = MockDbusTransport::new(vec![]);
    no_hci.faults.no_adapter = true;
    let mut client2 = BluezDbusClient::from_transport(no_hci, 0).unwrap();
    assert!(!client2.bootstrap_bluez("Mazda Greenlight").unwrap());
    client2.set_discoverable(true, 120).unwrap();
    let mut no_hci_evs = client2.poll().unwrap();
    for _ in 0..=DISCOVERABLE_MAX_RETRIES {
        client2.mode.expire_retry_for_test();
        no_hci_evs.extend(client2.poll().unwrap());
    }
    assert!(
        no_hci_evs.iter().any(
            |e| matches!(e, BluezDbusEvent::DiscoverableFailed(r) if r.contains("no bluez adapter"))
        ),
        "missing hci0 must emit DiscoverableFailed: {no_hci_evs:?}"
    );
}

#[test]
fn dbus_same_phone_repair_agent_authorized_and_already_connected_handling() {
    let existing = dev_info("02:00:00:00:00:55", "Test Phone", true, false);
    let mut client =
        BluezDbusClient::from_transport(MockDbusTransport::new(vec![existing.clone()]), 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();

    // Same-phone re-pairing via JustWorksRepairing invokes Agent1.RequestConfirmation on an
    // ALREADY-known MAC -> emits AgentAuthorized, trusts device, keeps pairing open.
    let auth_serial = client.transport_mut().invoke_agent(
        "RequestConfirmation",
        vec![
            DbusValue::ObjectPath(existing.path.clone()),
            DbusValue::Uint32(123456),
        ],
    );
    let auth_evs = client.poll().unwrap();
    assert!(client.transport.agent_replies.contains(&auth_serial));
    assert!(client.transport.devices[&existing.path].trusted);
    assert!(auth_evs.contains(&BluezDbusEvent::AgentAuthorized {
        device_path: existing.path.clone(),
        uuid: None,
    }));
    assert!(
        client.transport.adapter.discoverable && client.transport.adapter.pairable,
        "same-phone re-pair auth must keep Discoverable/Pairable open until Guest closes"
    );
    assert_eq!(
        client.device_name_for_path(&existing.path),
        Some("Test Phone")
    );
    assert!(client.is_device_paired_or_bonded(&existing.path));

    // Unbonded device path must report is_device_paired_or_bonded == false so bt_worker
    // never emits DeviceAuthorized mid-SSP before the user accepts pairing on their phone.
    let unbonded = dev_info("02:00:00:00:00:66", "Brand New Phone", false, false);
    client
        .devices
        .insert(unbonded.path.clone(), unbonded.clone());
    assert!(!client.is_device_paired_or_bonded(&unbonded.path));

    // Async Connect returning org.bluez.Error.AlreadyConnected must report connected=true
    // (NEVER DeviceConnectFailed -> connected=false!).
    client.transport_mut().faults.connect_already_connected = true;
    client.connect_device("02:00:00:00:00:55").unwrap();
    let already_evs = client.poll().unwrap();
    assert!(
        already_evs.contains(&BluezDbusEvent::DeviceConnectedChanged {
            address: "02:00:00:00:00:55".into(),
            connected: true,
        }),
        "AlreadyConnected must emit DeviceConnectedChanged(true): {already_evs:?}"
    );
    assert!(
        !already_evs
            .iter()
            .any(|e| matches!(e, BluezDbusEvent::DeviceConnectFailed { .. })),
        "AlreadyConnected must NEVER emit DeviceConnectFailed: {already_evs:?}"
    );
}

#[test]
fn dbus_pre_bootstrap_pairing_intent_and_simultaneous_expiry_behave_cleanly() {
    let mut client = BluezDbusClient::from_transport(MockDbusTransport::new(vec![]), 0).unwrap();
    // Simulate StartPairing arriving BEFORE bootstrap completes, followed by stale Adapter1
    // PropertiesChanged(Discoverable=false, Pairable=true) while bluetoothd AutoEnable settles.
    client.set_initial_pairing_intent(true, 120);
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![
                pv("Powered", DbusValue::Bool(true)),
                pv("Discoverable", DbusValue::Bool(false)),
                pv("Pairable", DbusValue::Bool(true)),
            ]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let pre_evs = client.poll().unwrap();
    assert!(
        client.mode.pairing_active_intent() && !client.mode.pending_clear_pairable_for_test(),
        "pre-bootstrap stale Discoverable=false must preserve pairing intent and not trip pending_clear_pairable"
    );
    assert!(
        !pre_evs.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: false,
            pairable: false,
        }),
        "must not emit premature (false, false) while pairing intent is active: {pre_evs:?}"
    );

    // Now bootstrap completes and pairing activates cleanly.
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();
    assert!(client.transport.adapter.discoverable && client.transport.adapter.pairable);

    // Expire grace window and deliver simultaneous Discoverable=false + Pairable=false
    // expiry -> must clear pairing intent so a later idle Powered=false does NOT
    // emit a spurious DiscoverableFailed("Bluetooth adapter powered off").
    client.mode.expire_grace_for_test();
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![
                pv("Discoverable", DbusValue::Bool(false)),
                pv("Pairable", DbusValue::Bool(false)),
            ]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let exp_evs = client.poll().unwrap();
    assert!(!client.mode.pairing_active_intent());
    assert!(exp_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: false,
    }));

    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Powered", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let idle_off_evs = client.poll().unwrap();
    assert!(
        !idle_off_evs
            .iter()
            .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
        "idle Powered=false after expiry must not emit spurious DiscoverableFailed: {idle_off_evs:?}"
    );
}

#[test]
fn dbus_bootstrap_skips_get_managed_objects_when_bluez_has_no_owner() {
    let mut mock = MockDbusTransport::new(vec![]);
    mock.bluez_absent = true;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();

    // While `bluetoothd` has not claimed `org.bluez`, `bootstrap_bluez()` MUST return `Ok(false)`
    // without calling `GetManagedObjects` (preventing dbus-daemon activation errors in dbus.log!).
    assert!(!client.bootstrap_bluez("Mazda Greenlight").unwrap());
    assert_eq!(client.transport_mut().get_managed_objects_calls, 0);
    assert!(!client.agent_registered());

    // Once `bluetoothd` claims `org.bluez`, bootstrap completes cleanly on the next call.
    client.transport_mut().bluez_absent = false;
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    assert_eq!(client.transport_mut().get_managed_objects_calls, 1);
    assert!(client.agent_registered());
}

#[test]
fn dbus_adapter_removed_and_owner_offline_do_not_emit_bogus_empty_devices_and_resync_on_return() {
    let phone = dev_info("02:00:00:00:00:99", "Driver Phone", true, true);
    let mock = MockDbusTransport::new(vec![phone]);
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let boot_evs = client.poll().unwrap();
    assert!(boot_evs.iter().any(|e| matches!(
        e,
        BluezDbusEvent::PairedDevicesChanged(devs)
            if devs.len() == 1 && devs[0].address == "02:00:00:00:00:99"
    )));

    // Removing `org.bluez.Adapter1` emits `AdapterRemoved` and MUST NOT emit a bogus empty
    // `PairedDevicesChanged([])` that could wipe guest paired-phone caches!
    client.transport_mut().emit_signal(
        "/",
        DBUS_IFACE_OBJMGR,
        "InterfacesRemoved",
        vec![
            DbusValue::ObjectPath("/org/bluez/hci0".into()),
            DbusValue::Array(
                "s".into(),
                vec![DbusValue::String(BLUEZ_IFACE_ADAPTER.into())],
            ),
        ],
    );
    let rem_evs = client.poll().unwrap();
    assert!(rem_evs.contains(&BluezDbusEvent::AdapterRemoved));
    assert!(
        !rem_evs
            .iter()
            .any(|e| matches!(e, BluezDbusEvent::PairedDevicesChanged(_))),
        "AdapterRemoved must not emit bogus PairedDevicesChanged([]): {rem_evs:?}"
    );
    assert!(client.adapter().is_none());

    // Re-bootstrapping after adapter return MUST re-emit `PairedDevicesChanged` even though the
    // paired device list matches what was emitted prior to removal.
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let re_evs = client.poll().unwrap();
    assert!(re_evs.iter().any(|e| matches!(
        e,
        BluezDbusEvent::PairedDevicesChanged(devs)
            if devs.len() == 1 && devs[0].address == "02:00:00:00:00:99"
    )));

    // Same guarantee across `BluezOwnerChanged { online: false -> true }`:
    client.transport_mut().emit_signal(
        DBUS_PATH,
        DBUS_SERVICE,
        "NameOwnerChanged",
        vec![
            DbusValue::String(BLUEZ_SERVICE.into()),
            DbusValue::String(":1.9".into()),
            DbusValue::String(String::new()),
        ],
    );
    let off_evs = client.poll().unwrap();
    assert!(off_evs.contains(&BluezDbusEvent::BluezOwnerChanged { online: false }));
    assert!(!off_evs
        .iter()
        .any(|e| matches!(e, BluezDbusEvent::PairedDevicesChanged(_))));

    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let re2_evs = client.poll().unwrap();
    assert!(re2_evs.iter().any(|e| matches!(
        e,
        BluezDbusEvent::PairedDevicesChanged(devs)
            if devs.len() == 1 && devs[0].address == "02:00:00:00:00:99"
    )));
}

#[test]
fn dbus_slow_discoverable_set_waits_past_5s_without_duplicates_or_blocking_agent_and_signals() {
    let existing = dev_info("02:00:00:00:00:55", "Driver iPhone", true, true);
    let mut mock = MockDbusTransport::new(vec![existing.clone()]);
    mock.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();
    client.transport_mut().adapter_set_log.clear();

    // BlueZ blocks Discoverable=true behind a 5.12 s BR/EDR HCI page in kernel hci_sync.
    client.set_discoverable(true, 120).unwrap();
    assert!(client.has_active_mode_op());
    assert_eq!(client.transport.held_adapter_sets.len(), 1);
    assert_eq!(client.transport.held_adapter_sets[0].1, "Discoverable");

    // Advance past the old 1.5 s SYNC_CALL_TIMEOUT and 3.0 s confirm window (total 5.0 s):
    // must NOT time out, must NOT emit DiscoverableFailed, and must NOT send duplicate Set calls!
    for step_ms in [1_600u64, 900, 1_500, 1_000] {
        client.advance_mode_clock_for_test(Duration::from_millis(step_ms));
        let evs = client.poll().unwrap();
        assert!(
            !evs.iter()
                .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
            "slow 5s BlueZ reply must not fault prematurely: {evs:?}"
        );
        assert!(
            !evs.contains(&BluezDbusEvent::AdapterStateChanged {
                discoverable: true,
                pairable: true,
            }),
            "must not confirm discoverable before BlueZ replies: {evs:?}"
        );
    }

    // While Discoverable=true is still blocked in flight (even past 1.5 s grace!), Agent1 calls
    // and Device1 signals must be processed immediately AND stale Discoverable=false must be
    // suppressed without cancelling the pending enable!
    let auth_serial = client.transport_mut().invoke_agent(
        "RequestConfirmation",
        vec![
            DbusValue::ObjectPath(existing.path.clone()),
            DbusValue::Uint32(424_242),
        ],
    );
    client.transport_mut().emit_signal(
        &existing.path,
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_DEVICE.into()),
            dict_sv(vec![pv("Connected", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Discoverable", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let mid_evs = client.poll().unwrap();
    assert!(client.transport.agent_replies.contains(&auth_serial));
    assert!(mid_evs.contains(&BluezDbusEvent::AgentAuthorized {
        device_path: existing.path,
        uuid: None,
    }));
    assert!(mid_evs.contains(&BluezDbusEvent::DeviceConnectedChanged {
        address: "02:00:00:00:00:55".into(),
        connected: true,
    }));

    // Verify strictly ONE Discoverable=true Set call was sent over the entire 5.0 s wait.
    let disc_on_count = client
        .transport
        .adapter_set_log
        .iter()
        .filter(|(p, v)| p == "Discoverable" && v.as_bool() == Some(true))
        .count();
    assert_eq!(
        disc_on_count, 1,
        "must never stack duplicate Discoverable=true calls"
    );

    // BlueZ finishes the 5.12 s HCI page and replies Ok(()) -> pairing confirms cleanly!
    client.transport_mut().release_next_held_adapter_set(None);
    let done_evs = client.poll().unwrap();
    assert!(done_evs.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: true,
        pairable: true,
    }));
    assert!(client.transport.adapter.discoverable && client.transport.adapter.pairable);
    assert!(!client.has_active_mode_op());
}

#[test]
fn dbus_cancel_pairing_mid_inflight_queues_disable_without_busy_collision() {
    for late_err in [None, Some(("org.bluez.Error.Busy", ""))] {
        let mut mock = MockDbusTransport::new(vec![]);
        mock.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
        let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
        assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
        let _ = client.poll().unwrap();
        client.transport_mut().adapter_set_log.clear();

        client.set_discoverable(true, 120).unwrap();
        assert_eq!(client.transport.held_adapter_sets.len(), 1);

        // User cancels pairing (even twice!) while Discoverable=true is still blocked in bluetoothd.
        client.advance_mode_clock_for_test(Duration::from_millis(2_000));
        client.set_discoverable(false, 0).unwrap();
        client.set_discoverable(false, 0).unwrap();
        let wait_evs = client.poll().unwrap();
        assert!(wait_evs.is_empty());
        assert_eq!(
            client.transport.held_adapter_sets.len(),
            1,
            "CancelPairing must NOT stack Pairable=false or Discoverable=false while Set is in flight"
        );
        assert!(
            !client
                .transport
                .adapter_set_log
                .iter()
                .any(
                    |(p, v)| (p == "Pairable" || p == "Discoverable") && v.as_bool() == Some(false)
                ),
            "disable Set calls must wait until in-flight reply arrives: {:?}",
            client.transport.adapter_set_log
        );

        // In-flight Discoverable=true reply finally arrives -> immediately disables cleanly.
        client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;
        client
            .transport_mut()
            .release_next_held_adapter_set(late_err);
        let close_evs = client.poll().unwrap();
        assert!(
            !close_evs.contains(&BluezDbusEvent::AdapterStateChanged {
                discoverable: true,
                pairable: true,
            }),
            "superseded EnablePairing must never emit (true, true): {close_evs:?}"
        );
        assert!(
            !close_evs
                .iter()
                .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
            "superseded EnablePairing error must never emit DiscoverableFailed: {close_evs:?}"
        );
        assert!(close_evs.contains(&BluezDbusEvent::PairingCleared));
        assert!(!client.transport.adapter.discoverable && !client.transport.adapter.pairable);
        let disable_seq: Vec<_> = client
            .transport
            .adapter_set_log
            .iter()
            .filter(|(p, v)| (p == "Pairable" || p == "Discoverable") && v.as_bool() == Some(false))
            .map(|(p, _)| p.as_str())
            .collect();
        assert_eq!(disable_seq, vec!["Pairable", "Discoverable"]);
    }
}

#[test]
fn dbus_repeated_busy_in_progress_and_kernel_busy_spanning_5_5s_succeeds() {
    let mut mock = MockDbusTransport::new(vec![]);
    // 6 Busy + 4 InProgress + 4 Failed("Busy") = 14 consecutive errors spanning 14 * 400 ms = 5.6 s
    // (past Linux's 5.12 s BR/EDR page timeout and well inside mzdd-core's 8.0 s confirm timeout).
    mock.faults.fail_discoverable_busy_times = 6;
    mock.faults.fail_discoverable_in_progress_times = 4;
    mock.faults.fail_discoverable_kernel_busy_times = 4;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    client.set_discoverable(true, 120).unwrap();
    let mut confirmed = false;
    for step in 1u64..=15 {
        client.advance_mode_clock_for_test(Duration::from_millis(DISCOVERABLE_RETRY_BACKOFF_MS));
        let evs = client.poll().unwrap();
        assert!(
            !evs.iter()
                .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
            "transient Busy storm at retry {step} ({} ms) must not abort before 6.8 s window: {evs:?}",
            step * DISCOVERABLE_RETRY_BACKOFF_MS
        );
        if evs.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: true,
            pairable: true,
        }) {
            confirmed = true;
            break;
        }
    }
    assert!(
        confirmed && client.transport.adapter.discoverable && client.transport.adapter.pairable,
        "Discoverable=true must succeed cleanly once the 5.6 s Busy storm clears"
    );
}

#[test]
fn dbus_hung_inflight_discoverable_times_out_at_7s_and_cleans_up_pairable() {
    let mut mock = MockDbusTransport::new(vec![]);
    mock.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();
    client.transport_mut().adapter_set_log.clear();

    client.set_discoverable(true, 120).unwrap();
    client.advance_mode_clock_for_test(Duration::from_millis(ADAPTER_MODE_CALL_TIMEOUT_MS - 100));
    assert!(client.poll().unwrap().is_empty());
    assert!(client.has_active_mode_op());

    // Crossing the 7.0 s per-call deadline times out cleanly, emits DiscoverableFailed, and
    // clears both Pairable=false and Discoverable=false without emitting PairingCleared.
    client.advance_mode_clock_for_test(Duration::from_millis(200));
    let evs = client.poll().unwrap();
    assert!(
        evs.iter()
            .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(r) if r.contains("timeout"))),
        "hung in-flight Set must emit DiscoverableFailed(timeout): {evs:?}"
    );
    assert!(!evs.contains(&BluezDbusEvent::PairingCleared));
    assert!(!client.transport.adapter.pairable && !client.transport.adapter.discoverable);
    let cleanup_seq: Vec<_> = client
        .transport
        .adapter_set_log
        .iter()
        .filter(|(p, v)| (p == "Pairable" || p == "Discoverable") && v.as_bool() == Some(false))
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(cleanup_seq, vec!["Pairable", "Discoverable"]);
}

#[test]
fn dbus_unrelated_adapter_signals_do_not_arm_clear_pairable_or_break_disable_and_set_pairable() {
    // Part A: Cold boot with async DisablePairing in flight receives Alias/Class/UUIDs signals
    // (as triggered by MGMT_OP_ADD_UUID). Must NOT arm pending_clear_pairable, suppress
    // AdapterStateChanged(false, false), or issue a duplicate Pairable=false.
    let mut mock = MockDbusTransport::new(vec![]);
    mock.faults.hold_adapter_set = HoldAdapterSet::PairableOff;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    assert_eq!(client.transport.held_adapter_sets.len(), 1);
    assert_eq!(client.transport.held_adapter_sets[0].1, "Pairable");
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![
                pv("Alias", DbusValue::String("Mazda Greenlight".into())),
                pv("Class", DbusValue::Uint32(0x0020_0408)),
                pv("UUIDs", DbusValue::Array("s".into(), vec![])),
            ]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let _ = client.poll().unwrap();
    assert!(!client.mode.pending_clear_pairable_for_test());
    client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;
    client.transport_mut().release_next_held_adapter_set(None);
    let boot_done = client.poll().unwrap();
    assert!(
        boot_done.contains(&BluezDbusEvent::AdapterStateChanged {
            discoverable: false,
            pairable: false,
        }),
        "boot DisablePairing must emit AdapterStateChanged(false, false): {boot_done:?}"
    );
    assert!(!client.mode.pending_clear_pairable_for_test());
    let pair_off_cnt = client
        .transport
        .adapter_set_log
        .iter()
        .filter(|(p, v)| p == "Pairable" && v.as_bool() == Some(false))
        .count();
    assert_eq!(pair_off_cnt, 1, "must not send duplicate Pairable=false");

    // Part B: CancelPairing racing with BlueZ 120 s DiscoverableTimeout expiry emits cleanly once.
    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();
    client.transport_mut().adapter_set_log.clear();
    client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::PairableOff;
    client.set_discoverable(false, 0).unwrap();
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Discoverable", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let _ = client.poll().unwrap();
    assert!(!client.mode.pending_clear_pairable_for_test());
    client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;
    client.transport_mut().release_next_held_adapter_set(None);
    let cancel_done = client.poll().unwrap();
    assert!(cancel_done.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: false,
        pairable: false,
    }));
    assert!(cancel_done.contains(&BluezDbusEvent::PairingCleared));
    let cancel_pair_off = client
        .transport
        .adapter_set_log
        .iter()
        .filter(|(p, v)| p == "Pairable" && v.as_bool() == Some(false))
        .count();
    assert_eq!(cancel_pair_off, 1);

    // Part C: Explicit set_pairable(true) followed by PropertiesChanged(Pairable=true) stays on.
    client.set_pairable(true).unwrap();
    let _ = client.poll().unwrap();
    assert!(client.transport.adapter.pairable && !client.transport.adapter.discoverable);
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Pairable", DbusValue::Bool(true))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let _ = client.poll().unwrap();
    assert!(
        client.transport.adapter.pairable && !client.mode.pending_clear_pairable_for_test(),
        "PropertiesChanged(Pairable=true) must not undo explicit set_pairable(true)"
    );

    // Part D: Genuine external Discoverable=false expiry while Idle with Pairable=true STILL
    // arms pending_clear_pairable and clears Pairable=false cleanly.
    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();
    client.mode.expire_grace_for_test();
    client.transport_mut().adapter.discoverable = false;
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Discoverable", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let _ = client.poll().unwrap();
    assert!(
        !client.transport.adapter.pairable && !client.transport.adapter.discoverable,
        "genuine external Discoverable=false expiry while Idle must clear Pairable=false"
    );
}

#[test]
fn dbus_hung_pairable_on_timeout_cleans_up_pairable_without_clearing_fault() {
    let mut client = BluezDbusClient::from_transport(MockDbusTransport::new(vec![]), 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();
    client.transport_mut().adapter_set_log.clear();
    client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::PairableOn;

    client.set_discoverable(true, 120).unwrap();
    assert_eq!(client.transport.held_adapter_sets.len(), 1);
    assert_eq!(client.transport.held_adapter_sets[0].1, "Pairable");
    client.advance_mode_clock_for_test(Duration::from_millis(ADAPTER_MODE_CALL_TIMEOUT_MS + 100));
    let hung_pair_evs = client.poll().unwrap();
    assert!(hung_pair_evs
        .iter()
        .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(r) if r.contains("timeout"))));
    assert!(!hung_pair_evs.contains(&BluezDbusEvent::PairingCleared));
    assert!(
        client
            .transport
            .adapter_set_log
            .iter()
            .any(|(p, v)| p == "Pairable" && v.as_bool() == Some(false)),
        "hung Pairable=true timeout must clean up Pairable=false"
    );
}

#[test]
fn dbus_disable_pairing_queued_behind_slow_superseded_enable_keeps_full_retry_budget() {
    let mut mock = MockDbusTransport::new(vec![]);
    mock.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
    let mut client = BluezDbusClient::from_transport(mock, 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    // StartPairing blocks Discoverable=true in flight; CancelPairing queues at t=0.5 s.
    client.set_discoverable(true, 120).unwrap();
    client.advance_mode_clock_for_test(Duration::from_millis(500));
    client.set_discoverable(false, 0).unwrap();

    // Superseded Discoverable=true stays stuck for 6.0 s (> DISABLE_RETRY_WINDOW_MS = 5.5 s!)
    // before finally replying; DisablePairing then hits 3 transient Busy replies on Pairable=false.
    client.advance_mode_clock_for_test(Duration::from_millis(6_000));
    client.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;
    client.transport_mut().faults.fail_pairable_off_busy_times = 3;
    client.transport_mut().release_next_held_adapter_set(None);
    let _ = client.poll().unwrap();

    let mut cleared = false;
    for _ in 0..4 {
        client.advance_mode_clock_for_test(Duration::from_millis(DISCOVERABLE_RETRY_BACKOFF_MS));
        let evs = client.poll().unwrap();
        if evs.contains(&BluezDbusEvent::PairingCleared) {
            cleared = true;
            break;
        }
    }
    assert!(
        cleared && !client.transport.adapter.pairable && !client.transport.adapter.discoverable,
        "DisablePairing must retain its full 5.5 s retry budget after waiting on a superseded call"
    );
}

#[test]
fn dbus_powered_off_disable_pairing_does_not_emit_pairing_cleared() {
    let mut client = BluezDbusClient::from_transport(MockDbusTransport::new(vec![]), 0).unwrap();
    assert!(client.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client.poll().unwrap();

    client.set_discoverable(true, 120).unwrap();
    let _ = client.poll().unwrap();
    client.mode.expire_grace_for_test();

    // External Powered=false emits DiscoverableFailed("Bluetooth adapter powered off").
    client.transport_mut().adapter.powered = false;
    client.transport_mut().emit_signal(
        "/org/bluez/hci0",
        DBUS_IFACE_PROPS,
        "PropertiesChanged",
        vec![
            DbusValue::String(BLUEZ_IFACE_ADAPTER.into()),
            dict_sv(vec![pv("Powered", DbusValue::Bool(false))]),
            DbusValue::Array("s".into(), vec![]),
        ],
    );
    let off_evs = client.poll().unwrap();
    assert!(off_evs
        .iter()
        .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(r) if r.contains("powered off"))));

    // CancelPairing while Powered == false succeeds as a BlueZ no-op, so it MUST NOT emit
    // PairingCleared and mask the powered-off adapter fault.
    client.set_discoverable(false, 0).unwrap();
    let cancel_evs = client.poll().unwrap();
    assert!(
        !cancel_evs.contains(&BluezDbusEvent::PairingCleared),
        "DisablePairing on Powered=false adapter must not emit PairingCleared: {cancel_evs:?}"
    );
}

#[test]
fn dbus_aba_start_cancel_start_uses_generation_and_never_aborts_or_short_circuits_fresh_enable() {
    // Subcase A: Stale StartPairing #1 times out 500 ms into StartPairing #2 -> must be ignored
    // as superseded and #2 must run cleanly to confirmation without DiscoverableFailed.
    let mut mock_a = MockDbusTransport::new(vec![]);
    mock_a.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
    let mut client_a = BluezDbusClient::from_transport(mock_a, 0).unwrap();
    assert!(client_a.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client_a.poll().unwrap();

    client_a.set_discoverable(true, 120).unwrap();
    client_a.advance_mode_clock_for_test(Duration::from_millis(ADAPTER_MODE_CALL_TIMEOUT_MS - 500));
    client_a.set_discoverable(false, 0).unwrap();
    client_a.set_discoverable(true, 120).unwrap();
    client_a.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;

    client_a.advance_mode_clock_for_test(Duration::from_millis(600));
    let evs_a = client_a.poll().unwrap();
    assert!(
        !evs_a
            .iter()
            .any(|e| matches!(e, BluezDbusEvent::DiscoverableFailed(_))),
        "stale ABA timeout must never abort fresh StartPairing: {evs_a:?}"
    );
    assert!(evs_a.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: true,
        pairable: true,
    }));

    // Subcase B: Stale StartPairing #1 replies Ok(()) after Cancel + StartPairing #2 -> must be
    // ignored as superseded and #2 must still execute its full Powered -> Pairable -> Discoverable.
    let mut mock_b = MockDbusTransport::new(vec![]);
    mock_b.faults.hold_adapter_set = HoldAdapterSet::DiscoverableOn;
    let mut client_b = BluezDbusClient::from_transport(mock_b, 0).unwrap();
    assert!(client_b.bootstrap_bluez("Mazda Greenlight").unwrap());
    let _ = client_b.poll().unwrap();

    client_b.set_discoverable(true, 120).unwrap();
    client_b.set_discoverable(false, 0).unwrap();
    client_b.set_discoverable(true, 120).unwrap();
    client_b.transport_mut().adapter_set_log.clear();
    client_b.transport_mut().faults.hold_adapter_set = HoldAdapterSet::None;
    client_b.transport_mut().release_next_held_adapter_set(None);

    let evs_b = client_b.poll().unwrap();
    assert!(evs_b.contains(&BluezDbusEvent::AdapterStateChanged {
        discoverable: true,
        pairable: true,
    }));
    let fresh_props: Vec<_> = client_b
        .transport
        .adapter_set_log
        .iter()
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(
        fresh_props,
        vec![
            "Powered",
            "PairableTimeout",
            "Pairable",
            "DiscoverableTimeout",
            "Discoverable"
        ],
        "ABA StartPairing #2 must run full fresh sequence rather than short-circuiting on #1 reply"
    );
}

#[cfg(target_os = "linux")]
pub(crate) fn mock_client_for_worker_test(
    paired: &[(&str, &str)],
    bluez_absent: bool,
) -> BluezDbusClient<MockDbusTransport> {
    let initial = paired
        .iter()
        .map(|(mac, name)| dev_info(mac, name, true, true))
        .collect();
    let mut mock = MockDbusTransport::new(initial);
    mock.bluez_absent = bluez_absent;
    BluezDbusClient::from_transport(mock, 0).unwrap()
}

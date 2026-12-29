#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Offline init verification module: 1 Hz Wi-Fi spike telemetry, incremental USB append & atomic driver_state validation.

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    echo "ERROR: run scripts/test-offline-init.sh directly (do not execute individual modules)" >&2
    exit 2
fi

# 21v-4: High-res 1 Hz `wifi-1hz.jsonl` (all rows <=120s, spike + clean-exit + 30s heartbeat >120s,
#        exact 1 s deltas, Reverse pause/reset, incremental USB append) AND `telemetry.jsonl` `tx_bitrate` + `tx_q`!
W26_1HZ="${W26_DIR}/wifi1hz"
mkdir -p "${W26_1HZ}/wlcore/phy0/wlcore"
cat > "${W26_1HZ}/mock-iw.sh" << 'W26_IW1_EOF'
#!/bin/sh
if [ "$3" = "station" ]; then
    cat "${W26_IW_STA_FILE}" 2>/dev/null || true
fi
W26_IW1_EOF
chmod +x "${W26_1HZ}/mock-iw.sh"

# Extract pure telemetry & wifi-1hz helpers from drive-diag.sh for deterministic scripted timeline proof
awk '
    /^read_uptime\(\)/ { p = 1 }
    p && /^capture_adv7180\(\)/ { p = 0 }
    /^_sample_wifi_sta_and_wlcore\(\)/ { p = 1 }
    p && /^append_telemetry_sample\(\)/ { exit }
    p { print }
' "${INIT_DIR}/lib-diag-probes.sh" "${INIT_DIR}/lib-diag-telemetry.sh" > "${W26_1HZ}/wifi1hz-fns.sh"

W26_1HZ_RC=0
sh -c '
    set -eu
    CR=$(printf "\r")
    PROC_UPTIME_FILE="'"${W26_1HZ}/uptime"'"
    IW_CMD="'"${W26_1HZ}/mock-iw.sh"'"
    WLCORE_DEBUG_ROOT="'"${W26_1HZ}/wlcore"'"
    WIFI_1HZ_LOG="'"${W26_1HZ}/wifi-1hz.jsonl"'"
    WIFI_1HZ_WINDOW_S=120
    WIFI_1HZ_HB_S=30
    WIFI_1HZ_LOG_MAX_BYTES=4194304
    WIFI_1HZ_LOG_TRIM_KEEP_BYTES=3145728
    export W26_IW_STA_FILE="'"${W26_1HZ}/sta"'"
    . "'"${W26_1HZ}/wifi1hz-fns.sh"'"

    set_sample() {
        printf "%s %s\n" "$1" "$1" > "$PROC_UPTIME_FILE"
        printf "Station 02:00:5e:00:53:71 (on wlan0)\n  inactive time: %s ms\n  rx packets: %s\n  tx packets: %s\n  tx retries: %s\n  tx failed: %s\n  rx drop misc: 0\n  signal avg: -48 dBm\n  rx bitrate: 65.0 MBit/s MCS 7\n  tx bitrate: 52.0 MBit/s MCS 5\n" \
            "$6" "$5" "$2" "$3" "$4" > "$W26_IW_STA_FILE"
        printf "%s\n" "$7" > "'"${W26_1HZ}/wlcore/phy0/wlcore/retry_count"'"
        printf "%s\n" "$8" > "'"${W26_1HZ}/wlcore/phy0/wlcore/excessive_retries"'"
        printf "ap_fw_ps_map = %s\nsg_enabled = %s\ntx_blocks_available = 36\ntx_queue_count[0] = %s\ntx_queue_count[1] = 0\ntx_queue_count[2] = %s\ntx_queue_count[3] = 0\n" \
            "$9" "${10}" "${11}" "${12}" > "'"${W26_1HZ}/wlcore/phy0/wlcore/driver_state"'"
    }

    # u=10 (<=120s): initial baseline -> emit (all deltas 0)
    set_sample 10.00 1000 10 0 500 12 20 0 0x0 0 1 2
    append_wifi_1hz_sample
    # u=11 (<=120s): normal growth -> emit (dtx=100, dret=5)
    set_sample 11.00 1100 15 0 550 15 25 0 0x0 0 0 1
    append_wifi_1hz_sample
    # u=125 (>120s, quiet, 125-11>=30): quiet heartbeat -> emit
    set_sample 125.00 1200 16 0 600 10 26 0 0x0 0 0 0
    append_wifi_1hz_sample
    # u=126 (>120s, quiet with wide zero hex `0x0000`, 126-125<30): MUST BE SUPPRESSED (but updates prev counters!)
    set_sample 126.00 1300 17 0 650 10 27 0 0x0000 0 0 0
    append_wifi_1hz_sample
    # u=127 (>120s, SPIKE: dret=20 >= 15, ps=0xc, txq[2]=5): MUST EMIT with exact 1s dret=20!
    set_sample 127.00 1400 37 0 700 40 47 1 0xc 0 0 5
    append_wifi_1hz_sample
    # u=128 (>120s, clean recovery right after spike): MUST EMIT spike->clean boundary!
    set_sample 128.00 1500 38 0 750 10 48 1 0x0 0 0 0
    append_wifi_1hz_sample
    # u=129 (>120s, quiet again): MUST BE SUPPRESSED!
    set_sample 129.00 1600 39 0 800 10 49 1 0x0 0 0 0
    append_wifi_1hz_sample
    # u=159 (>120s, quiet, 159-128=31>=30): 30s quiet heartbeat -> MUST EMIT!
    set_sample 159.00 1700 40 0 850 10 50 1 0x0 0 0 0
    append_wifi_1hz_sample
    # Reverse reset test: clear prev then resume at u=160 -> dtx=0, dret=0 (no fake spike after Reverse!)
    _reset_wifi_1hz_prev
    set_sample 160.00 2500 90 0 1200 10 100 1 0x0 0 0 0
    append_wifi_1hz_sample
' || W26_1HZ_RC=$?

# Verify incremental USB append on wifi-1hz.jsonl preserves inode across two flushes!
W26_INC="${W26_DIR}/inc"
mkdir -p "${W26_INC}/usb" "${W26_INC}/logs" "${W26_INC}/run" "${W26_INC}/stage" "${W26_INC}/offsets"
: > "${W26_INC}/usb/MZD_DRIVE_DIAG"
printf '0\n' > "${W26_INC}/rev"
printf '0\n' > "${W26_INC}/gpio43"
printf '20.00 40.00\n' > "${W26_INC}/proc-uptime"
_w26_inc_flush() {
    MZD_CMUBOOT_LOCK_DIR="${W26_INC}/lock" \
    MZD_USB_FAT32_LOCK="${W26_INC}/usb.lock" \
    MZD_DIAG_STAGE_DIR="${W26_INC}/stage" \
    MZD_DIAG_RUN_DIR="${W26_INC}/run" \
    MZD_DIAG_SESSION_FILE="${W26_INC}/run/diag-boot-id" \
    MZD_DIAG_OFFSETS_DIR="${W26_INC}/offsets" \
    MZD_DIAG_LOG_SRC_DIR="${W26_INC}/logs" \
    MZD_DIAG_ADV_LOG="${W26_INC}/adv.log" \
    MZD_DIAG_HEAVY_CAM="${W26_INC}/hcam.txt" \
    MZD_DIAG_HEAVY_HW="${W26_INC}/hhw.txt" \
    MZD_DIAG_TELEM_LOG="${W26_INC}/telem.jsonl" \
    MZD_DIAG_WIFI_1HZ_LOG="${W26_INC}/wifi-1hz.jsonl" \
    MZD_DIAG_WLCORE_POST90="${W26_INC}/post90.txt" \
    MZD_DIAG_REVERSE_FILE="${W26_INC}/rev" \
    MZD_DIAG_GPIO43_FILE="${W26_INC}/gpio43" \
    MZD_DIAG_SHM_CAM="${W26_INC}/no-shm" \
    MZD_DIAG_PROC_UPTIME="${W26_INC}/proc-uptime" \
    MZD_DIAG_IW_CMD="${W26_BT}/mock-iw.sh" \
    MZD_DIAG_WLCORE_ROOT="${W26_BT}/wlcore" \
    sh "${INIT_DIR}/drive-diag.sh" --dir "${W26_INC}/usb" --once >/dev/null 2>&1
}
_w26_inc_flush
W26_INC_FILE="${W26_INC}/usb/mzd-drive-logs/boot-001/wifi-1hz.jsonl"
W26_INC_INO1=$(stat -c '%i' "$W26_INC_FILE" 2>/dev/null || stat -f '%i' "$W26_INC_FILE")
W26_INC_L1=$(wc -l < "$W26_INC_FILE" 2>/dev/null | tr -d ' \t\r\n' || echo 0)
_w26_inc_flush
W26_INC_INO2=$(stat -c '%i' "$W26_INC_FILE" 2>/dev/null || stat -f '%i' "$W26_INC_FILE")
W26_INC_L2=$(wc -l < "$W26_INC_FILE" 2>/dev/null | tr -d ' \t\r\n' || echo 0)

W26_JSON_OK=0
if python3 - "${W26_1HZ}/wifi-1hz.jsonl" "${W26_BT}/usb/mzd-drive-logs/latest/telemetry.jsonl" << 'PYEOF'
import json, sys

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
req_keys = {
    "u", "rssi", "rx_br", "tx_br", "tx", "ret", "fail", "rx", "rdrop", "inact",
    "wl_ret", "wl_exc", "ps", "sg", "txblk", "txq", "dtx", "dret", "dfail",
    "drx", "dwl_ret", "dwl_exc",
}
for r in rows:
    assert req_keys == set(r.keys()), f"key mismatch: {set(r.keys()) ^ req_keys}"

ups = [r["u"] for r in rows]
# Expected emitted uptimes: 10, 11, 125 (hb), 127 (spike), 128 (spike->clean), 159 (hb); 126, 129, 160 suppressed!
assert ups == [10.0, 11.0, 125.0, 127.0, 128.0, 159.0], f"unexpected emitted uptimes: {ups}"
assert rows[0]["dtx"] == 0 and rows[0]["dret"] == 0 and rows[0]["txq"] == [1, 0, 2, 0]
assert rows[0]["tx_br"] == "52.0 MBit/s MCS 5"
assert rows[1]["dtx"] == 100 and rows[1]["dret"] == 5
assert rows[3]["dret"] == 20 and rows[3]["dwl_exc"] == 1 and rows[3]["ps"] == "0xc" and rows[3]["txq"] == [0, 0, 5, 0]
assert rows[4]["dret"] == 1 and rows[4]["ps"] == "0x0"

telem_rows = [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
t = telem_rows[-1]
assert t["tx_bitrate"] == "52.0 MBit/s MCS 5", t.get("tx_bitrate")
assert t["tx_q"] == [1, 2, 3, 4], t.get("tx_q")
PYEOF
then
    W26_JSON_OK=1
fi

if [ "$W26_1HZ_RC" -eq 0 ] && [ "$W26_JSON_OK" -eq 1 ] \
    && [ -n "$W26_INC_INO1" ] && [ "$W26_INC_INO1" = "$W26_INC_INO2" ] \
    && [ "$W26_INC_L1" -eq 1 ] && [ "$W26_INC_L2" -eq 2 ]; then
    pass "Wave 26 1Hz Wi-Fi spike telemetry & telemetry.jsonl upgrades (21v-4): <=120s full + >120s spike/recovery/30s-hb + Reverse delta reset + incremental USB append + tx_bitrate/tx_q verified"
else
    fail "Wave 26 1Hz Wi-Fi spike telemetry & telemetry.jsonl upgrades (21v-4): failed (rc=${W26_1HZ_RC} json=${W26_JSON_OK} ino=${W26_INC_INO1}/${W26_INC_INO2} lines=${W26_INC_L1}/${W26_INC_L2})"
fi

# 21v-5: Wave 27 atomic `driver_state` validation: rejects torn `ap_fw_ps_map=00x`/`0x` and
#        malformed/missing `tx_queue_count[0..3]` (`None`, `-1`, missing) -> strict JSON `null`
#        (zero false spikes >120s), while valid `0x0`/`0xc` + `tx_queue_count[0..3]` parse cleanly!
W27_DS="${W26_DIR}/w27-driver-state"
mkdir -p "${W27_DS}/wlcore/phy0/wlcore"
W27_DS_RC=0
sh -c '
    set -eu
    CR=$(printf "\r")
    PROC_UPTIME_FILE="'"${W27_DS}/uptime"'"
    IW_CMD="'"${W26_1HZ}/mock-iw.sh"'"
    WLCORE_DEBUG_ROOT="'"${W27_DS}/wlcore"'"
    WIFI_1HZ_LOG="'"${W27_DS}/wifi-1hz.jsonl"'"
    WIFI_1HZ_WINDOW_S=120
    WIFI_1HZ_HB_S=30
    WIFI_1HZ_LOG_MAX_BYTES=4194304
    WIFI_1HZ_LOG_TRIM_KEEP_BYTES=3145728
    export W26_IW_STA_FILE="'"${W27_DS}/sta"'"
    . "'"${W26_1HZ}/wifi1hz-fns.sh"'"

    printf "Station 02:00:5e:00:53:71 (on wlan0)\n  inactive time: 10 ms\n  rx packets: 100\n  tx packets: 200\n  tx retries: 0\n  tx failed: 0\n  rx drop misc: 0\n  signal avg: -45 dBm\n  rx bitrate: 65.0 MBit/s MCS 7\n  tx bitrate: 65.0 MBit/s MCS 7\n" > "$W26_IW_STA_FILE"
    printf "0\n" > "'"${W27_DS}/wlcore/phy0/wlcore/retry_count"'"
    printf "0\n" > "'"${W27_DS}/wlcore/phy0/wlcore/excessive_retries"'"

    # Sample 1 (u=10s <= 120s): torn ap_fw_ps_map=00x, tx_queue_count[0]=None, [1]=-3, [2] missing, [3]=05
    printf "10.00 10.00\n" > "$PROC_UPTIME_FILE"
    cat > "'"${W27_DS}/wlcore/phy0/wlcore/driver_state"'" << '\''DS1'\''
ap_fw_ps_map = 00x
sg_enabled = 0
recovery_count = 0
tx_blocks_available = 33
tx_queue_count[0] = None
tx_queue_count[1] = -3
tx_queue_count[3] = 05
DS1
    append_wifi_1hz_sample

    # Sample 2 (u=11s <= 120s): truncated ap_fw_ps_map=0x and torn sg_enabled=abc -> both null!
    printf "11.00 11.00\n" > "$PROC_UPTIME_FILE"
    cat > "'"${W27_DS}/wlcore/phy0/wlcore/driver_state"'" << '\''DS2'\''
ap_fw_ps_map = 0x
sg_enabled = abc
recovery_count = -1
tx_blocks_available = 0x10
tx_queue_count[0] = 0
tx_queue_count[1] = 1
tx_queue_count[2] = 2
tx_queue_count[3] = 3
DS2
    append_wifi_1hz_sample

    # Sample 3 (u=125s > 120s, first heartbeat): valid ap_fw_ps_map=0x0 -> emits clean row
    printf "125.00 125.00\n" > "$PROC_UPTIME_FILE"
    cat > "'"${W27_DS}/wlcore/phy0/wlcore/driver_state"'" << '\''DS3'\''
ap_fw_ps_map = 0x0
sg_enabled = 0
recovery_count = 0
tx_blocks_available = 33
tx_queue_count[0] = 0
tx_queue_count[1] = 0
tx_queue_count[2] = 0
tx_queue_count[3] = 0
DS3
    append_wifi_1hz_sample

    # Sample 4 (u=126s > 120s, torn ap_fw_ps_map=00x): MUST NOT false-trigger spike!
    printf "126.00 126.00\n" > "$PROC_UPTIME_FILE"
    cat > "'"${W27_DS}/wlcore/phy0/wlcore/driver_state"'" << '\''DS4'\''
ap_fw_ps_map = 00x
sg_enabled = 0
recovery_count = 0
tx_blocks_available = 33
tx_queue_count[0] = 0
tx_queue_count[1] = 0
tx_queue_count[2] = 0
tx_queue_count[3] = 0
DS4
    append_wifi_1hz_sample

    # Sample 5 (u=127s > 120s, valid ap_fw_ps_map=0xc): MUST trigger spike with ps="0xc"!
    printf "127.00 127.00\n" > "$PROC_UPTIME_FILE"
    cat > "'"${W27_DS}/wlcore/phy0/wlcore/driver_state"'" << '\''DS5'\''
ap_fw_ps_map = 0xc
sg_enabled = 0
recovery_count = 1
tx_blocks_available = 28
tx_queue_count[0] = 0
tx_queue_count[1] = 2
tx_queue_count[2] = 4
tx_queue_count[3] = 0
DS5
    append_wifi_1hz_sample
' || W27_DS_RC=$?

W27_DS_JSON_OK=0
if python3 - "${W27_DS}/wifi-1hz.jsonl" << 'PYEOF'
import json, sys

rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ups = [r["u"] for r in rows]
# u=126 with torn 00x MUST be suppressed (no false spike)!
assert ups == [10.0, 11.0, 125.0, 127.0], f"unexpected uptimes: {ups}"
assert rows[0]["ps"] is None, rows[0]
assert rows[0]["txq"] == [None, None, None, 5], rows[0]
assert rows[1]["ps"] is None and rows[1]["sg"] is None and rows[1]["txblk"] is None, rows[1]
assert rows[1]["txq"] == [0, 1, 2, 3], rows[1]
assert rows[2]["ps"] == "0x0" and rows[2]["txq"] == [0, 0, 0, 0], rows[2]
assert rows[3]["ps"] == "0xc" and rows[3]["txblk"] == 28 and rows[3]["txq"] == [0, 2, 4, 0], rows[3]
PYEOF
then
    W27_DS_JSON_OK=1
fi

if [ "$W27_DS_RC" -eq 0 ] && [ "$W27_DS_JSON_OK" -eq 1 ]; then
    pass "Wave 27 atomic driver_state validation (21v-5): rejects torn ap_fw_ps_map=00x/0x and bad/missing tx_queue_count to strict JSON null (0 false spikes), parses valid 0x0/0xc + txq[0..3]"
else
    fail "Wave 27 atomic driver_state validation (21v-5): failed (rc=${W27_DS_RC} json=${W27_DS_JSON_OK})"
fi

# 21ab: Per-unit Wi-Fi SoftAP MAC suffix (`-XXXX`), 32-byte truncation, explicit override verbatim,
#       invalid/zero/symlink MAC fail-safe fallback, BT alias stability, zero-fork lowercase hex,
#       and end-to-end parity between `lib-init-radio.sh` (`hostapd.conf` + `/tmp/mzd-wifi-ssid`)
#       and `cprxd.sh` (`CPRX_SSID`) even when `/tmp/mzd-wifi-ssid` is absent.
SSID_MAC_DIR="${TMP_ROOT}/ssid-mac-suffix"
mkdir -p "${SSID_MAC_DIR}/etc-gl" "${SSID_MAC_DIR}/etc-ovr" "${SSID_MAC_DIR}/etc-ovr32" \
    "${SSID_MAC_DIR}/etc-ovr-sym" "${SSID_MAC_DIR}/etc-long" "${SSID_MAC_DIR}/etc-space27" \
    "${SSID_MAC_DIR}/etc-exact27" "${SSID_MAC_DIR}/etc-empty" "${SSID_MAC_DIR}/macs" \
    "${SSID_MAC_DIR}/real-sysfs/net/wlan0" "${SSID_MAC_DIR}/sys-class-net"

printf '[guest]\nname = "Greenlight 2.0.0"\n' > "${SSID_MAC_DIR}/etc-gl/guest.toml"
printf '  Custom Bench AP\r\nIgnored\n' > "${SSID_MAC_DIR}/etc-ovr/wifi-ssid"
printf '[guest]\nname = "Greenlight 2.0.0"\n' > "${SSID_MAC_DIR}/etc-ovr/guest.toml"
printf '12345678901234567890123456789012\n' > "${SSID_MAC_DIR}/etc-ovr32/wifi-ssid"
printf '[guest]\nname = "Greenlight 2.0.0"\n' > "${SSID_MAC_DIR}/etc-ovr32/guest.toml"
printf 'Symlink-Override-SSID\n' > "${SSID_MAC_DIR}/ovr-sym-target"
ln -s "${SSID_MAC_DIR}/ovr-sym-target" "${SSID_MAC_DIR}/etc-ovr-sym/wifi-ssid"
printf '[guest]\nname = "Greenlight 2.0.0"\n' > "${SSID_MAC_DIR}/etc-ovr-sym/guest.toml"
printf '[guest]\nname = "Supercalifragilisticexpialidocious Dashboard"\n' > "${SSID_MAC_DIR}/etc-long/guest.toml"
printf '[guest]\nname = "Alpha Beta Gamma Tes One"\n' > "${SSID_MAC_DIR}/etc-space27/guest.toml"
printf '[guest]\nname = "123456789012345678901"\n' > "${SSID_MAC_DIR}/etc-exact27/guest.toml"

printf '7c:ec:79:7b:8b:77\n' > "${SSID_MAC_DIR}/macs/unit1"
printf '7c:66:9d:b1:08:c9\n' > "${SSID_MAC_DIR}/macs/unit2"
printf '7C:66:9D:B1:0A:0F' > "${SSID_MAC_DIR}/macs/upper-nonl"
printf '00:00:00:00:00:00\n' > "${SSID_MAC_DIR}/macs/zero"
printf 'ff:ff:ff:ff:ff:ff\n' > "${SSID_MAC_DIR}/macs/bcast"
printf 'not-a-valid-mac\n' > "${SSID_MAC_DIR}/macs/invalid"
: > "${SSID_MAC_DIR}/macs/empty"
ln -s "${SSID_MAC_DIR}/macs/unit1" "${SSID_MAC_DIR}/macs/symlink"

# Real-Linux sysfs layout: `/sys/class/net/wlan0` is a symlink to device dir, `address` is regular.
printf '7c:ec:79:7b:8b:77\n' > "${SSID_MAC_DIR}/real-sysfs/net/wlan0/address"
ln -s "${SSID_MAC_DIR}/real-sysfs/net/wlan0" "${SSID_MAC_DIR}/sys-class-net/wlan0"

assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${SSID_MAC_DIR}/macs/unit1'")" \
    "Mazda Greenlight-8B77" "Wi-Fi SSID MAC suffix (21ab-1): unit1 7c:ec:79:7b:8b:77 -> Mazda Greenlight-8B77"
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${SSID_MAC_DIR}/macs/unit2'")" \
    "Mazda Greenlight-08C9" "Wi-Fi SSID MAC suffix (21ab-1): unit2 7c:66:9d:b1:08:c9 -> Mazda Greenlight-08C9 (leading zero + uppercase)"
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-empty' '${SSID_MAC_DIR}/macs/upper-nonl'")" \
    "Mazda Connect-0A0F" "Wi-Fi SSID MAC suffix (21ab-1): default fallback + no-newline MAC -> Mazda Connect-0A0F"
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${SSID_MAC_DIR}/sys-class-net/wlan0/address'")" \
    "Mazda Greenlight-8B77" "Wi-Fi SSID MAC suffix (21ab-1): sysfs symlinked wlan0 dir with regular address file resolves cleanly"
assert_eq "$(MZD_BT_NAME="" MZD_INSTALLED_OS_NAME="" sh -c ". '${INIT_DIR}/lib-identity.sh'; mzd_resolve_bt_alias '${SSID_MAC_DIR}/no-run' '${SSID_MAC_DIR}/etc-gl'")" \
    "Mazda Greenlight" "Wi-Fi SSID MAC suffix (21ab-1): Bluetooth friendly name stays unsuffixed Mazda Greenlight"

# Explicit override honored verbatim without MAC suffix; symlinked override rejected fail-closed.
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-ovr' '${SSID_MAC_DIR}/macs/unit1'")" \
    "Custom Bench AP" "Wi-Fi SSID MAC suffix (21ab-2): explicit /etc/mzd/wifi-ssid override honored verbatim without suffix"
assert_eq "$(CPRXD_SOURCE_ONLY=1 MZD_INIT_DIR="$INIT_DIR" sh -c ". '$CPRXD_HOOK'; _cprx_resolve_wifi_ssid '${SSID_MAC_DIR}/no-tmp' '${SSID_MAC_DIR}/etc-ovr' '${SSID_MAC_DIR}/macs/unit1'")" \
    "Custom Bench AP" "Wi-Fi SSID MAC suffix (21ab-2): cprxd.sh honors explicit /etc/mzd/wifi-ssid override verbatim without suffix"
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-ovr32' '${SSID_MAC_DIR}/macs/unit1'")" \
    "12345678901234567890123456789012" "Wi-Fi SSID MAC suffix (21ab-2): 32-byte explicit /etc/mzd/wifi-ssid preserved verbatim"
assert_eq "$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-ovr-sym' '${SSID_MAC_DIR}/macs/unit1'")" \
    "Mazda Greenlight-8B77" "Wi-Fi SSID MAC suffix (21ab-2): symlinked /etc/mzd/wifi-ssid rejected, falls through to guest.toml + suffix"

# IEEE 802.11 32-byte cap: long base trimmed to <= 27 bytes (trailing space stripped) + '-XXXX'.
SSID_LONG_VAL=$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-long' '${SSID_MAC_DIR}/macs/unit1'")
SSID_LONG_CP=$(CPRXD_SOURCE_ONLY=1 MZD_INIT_DIR="$INIT_DIR" sh -c ". '$CPRXD_HOOK'; _cprx_resolve_wifi_ssid '${SSID_MAC_DIR}/no-tmp' '${SSID_MAC_DIR}/etc-long' '${SSID_MAC_DIR}/macs/unit1'")
SSID_SP27_VAL=$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-space27' '${SSID_MAC_DIR}/macs/unit1'")
SSID_SP27_CP=$(CPRXD_SOURCE_ONLY=1 MZD_INIT_DIR="$INIT_DIR" sh -c ". '$CPRXD_HOOK'; _cprx_resolve_wifi_ssid '${SSID_MAC_DIR}/no-tmp' '${SSID_MAC_DIR}/etc-space27' '${SSID_MAC_DIR}/macs/unit1'")
SSID_EX27_VAL=$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-exact27' '${SSID_MAC_DIR}/macs/unit2'")
if [ "$SSID_LONG_VAL" = "Mazda Supercalifragilistice-8B77" ] && [ "${#SSID_LONG_VAL}" -eq 32 ] && [ "$SSID_LONG_CP" = "$SSID_LONG_VAL" ] \
    && [ "$SSID_SP27_VAL" = "Mazda Alpha Beta Gamma Tes-8B77" ] && [ "${#SSID_SP27_VAL}" -le 32 ] && [ "$SSID_SP27_CP" = "$SSID_SP27_VAL" ] \
    && [ "$SSID_EX27_VAL" = "Mazda 123456789012345678901-08C9" ] && [ "${#SSID_EX27_VAL}" -eq 32 ]; then
    pass "Wi-Fi SSID MAC suffix (21ab-3): >27B truncation, trailing-space strip before '-', exact 27B+5B=32B boundary, and cprxd.sh parity verified"
else
    fail "Wi-Fi SSID MAC suffix (21ab-3): length/trim mismatch (long='${SSID_LONG_VAL}/${SSID_LONG_CP}' sp27='${SSID_SP27_VAL}/${SSID_SP27_CP}' ex27='${SSID_EX27_VAL}')"
fi

# Missing / invalid / zero / broadcast / empty / symlink wlan0 address -> clean unsuffixed fallback (never '-0000' or garbage).
SSID_BAD_OK=1
for _bad_mac in "${SSID_MAC_DIR}/macs/missing" "${SSID_MAC_DIR}/macs/zero" "${SSID_MAC_DIR}/macs/bcast" \
    "${SSID_MAC_DIR}/macs/invalid" "${SSID_MAC_DIR}/macs/empty" "${SSID_MAC_DIR}/macs/symlink" ""; do
    _got_gl=$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${_bad_mac}'")
    _got_df=$(sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-empty' '${_bad_mac}'")
    if [ "$_got_gl" != "Mazda Greenlight" ] || [ "$_got_df" != "Mazda Connect" ]; then
        SSID_BAD_OK=0
    fi
    if [ -n "$_bad_mac" ] && sh -c ". '${INIT_DIR}/lib-identity.sh'; mzd_wifi_ssid_mac_suffix '${_bad_mac}'" >/dev/null 2>&1; then
        SSID_BAD_OK=0
    fi
done
if [ "$SSID_BAD_OK" -eq 1 ]; then
    pass "Wi-Fi SSID MAC suffix (21ab-4): missing/zero/broadcast/invalid/empty/symlink wlan0 MAC falls back cleanly without garbage or -0000"
else
    fail "Wi-Fi SSID MAC suffix (21ab-4): bad wlan0 MAC fallback check failed"
fi

# Zero-fork proof on lowercase hex MACs (`8b:77`, `08:c9`): 0 calls to `tr` or `awk`!
: > "$W25C_SPY_LOG"
SSID_ZF_1=$(PATH="${W25C_SPY_BIN}:${PATH}" sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${SSID_MAC_DIR}/macs/unit1'")
SSID_ZF_2=$(PATH="${W25C_SPY_BIN}:${PATH}" sh -c ". '${INIT_DIR}/lib-identity.sh'; resolve_wifi_ssid '${SSID_MAC_DIR}/etc-gl' '${SSID_MAC_DIR}/macs/unit2'")
if [ "$SSID_ZF_1" = "Mazda Greenlight-8B77" ] && [ "$SSID_ZF_2" = "Mazda Greenlight-08C9" ] \
    && [ ! -s "$W25C_SPY_LOG" ]; then
    pass "Wi-Fi SSID MAC suffix (21ab-5): 0 external tr/awk forks when uppercasing lowercase hex octets (8b:77 -> 8B77, 08:c9 -> 08C9)"
else
    fail "Wi-Fi SSID MAC suffix (21ab-5): zero-fork check failed (zf1='${SSID_ZF_1}' zf2='${SSID_ZF_2}' spy='$(cat "$W25C_SPY_LOG" 2>/dev/null)')"
fi

# End-to-end parity: sandboxed `start_wifi_ap_stack` (`lib-init-radio.sh`) writes `/tmp/mzd-wifi-ssid` +
# `/tmp/hostapd.conf`, and `cprxd.sh` exports exact matching `CPRX_SSID` BOTH without AND with `/tmp/mzd-wifi-ssid`!
SSID_E2E="${SSID_MAC_DIR}/e2e"
SSID_E2E_INIT="${SSID_MAC_DIR}/e2e-init"
SSID_E2E_BIN="${SSID_MAC_DIR}/e2e-bin"
mkdir -p "${SSID_E2E}/etc/mzd/services.d" "${SSID_E2E}/run/mzd-init" "${SSID_E2E}/tmp" \
    "${SSID_E2E}/usr/sbin" "${SSID_E2E}/usr/bin" "${SSID_E2E}/bin" \
    "${SSID_E2E}/proc/sys/net/ipv6/conf/wlan0" "${SSID_E2E}/sys/class/net/wlan0" \
    "${SSID_E2E}/var/lib/bluetooth/7E:EC:79:7B:8B:76/E4:53:41:B8:C2:05" \
    "${SSID_E2E}/var/lib/greenlight/carplay" "$SSID_E2E_INIT" "$SSID_E2E_BIN"

printf '[guest]\nname = "Greenlight 2.0.0"\n' > "${SSID_E2E}/etc/mzd/guest.toml"
printf '1\n' > "${SSID_E2E}/sys/class/net/wlan0/carrier"
printf '0\n' > "${SSID_E2E}/proc/sys/net/ipv6/conf/wlan0/disable_ipv6"
: > "${SSID_E2E}/run/mzd-init/persist-ready"
printf 'StableCarPsk12345678\n' > "${SSID_E2E}/run/mzd-init/wifi-psk"
printf '11\n' > "${SSID_E2E}/run/mzd-init/wifi-channel"
printf '[LinkKey]\nKey=00112233445566778899AABBCCDDEEFF\n' > "${SSID_E2E}/var/lib/bluetooth/7E:EC:79:7B:8B:76/E4:53:41:B8:C2:05/info"
printf 'HOMEKIT_PAIRED_BLOB_151B' > "${SSID_E2E}/var/lib/greenlight/carplay/homekit.bin"
printf 'E4:53:41:B8:C2:05\n' > "${SSID_E2E}/var/lib/greenlight/carplay/bt-last.txt"
chmod 700 "${SSID_E2E}/var/lib/greenlight/carplay"
printf '#!/bin/sh\nexit 0\n' > "${SSID_E2E}/usr/sbin/hostapd"
printf '#!/bin/sh\nexit 0\n' > "${SSID_E2E}/usr/bin/cprxd"
printf '#!/bin/sh\nexit 0\n' > "${SSID_E2E}/bin/udhcpd"
printf '#!/bin/sh\nexit 0\n' > "${SSID_E2E_BIN}/ip"
printf '#!/bin/sh\nexit 0\n' > "${SSID_E2E_BIN}/usleep"
chmod +x "${SSID_E2E}/usr/sbin/hostapd" "${SSID_E2E}/usr/bin/cprxd" "${SSID_E2E}/bin/udhcpd" \
    "${SSID_E2E_BIN}/ip" "${SSID_E2E_BIN}/usleep"
cp -f "${INIT_DIR}/lib-identity.sh" "${SSID_E2E_INIT}/lib-identity.sh"
cat > "${SSID_E2E_INIT}/supervise.sh" << 'SSID_SUP_EOF'
#!/bin/sh
printf 'CPRX_SSID=%s\nCPRX_NAME=%s\n' "${CPRX_SSID:-}" "${CPRX_NAME:-}" > "${CPRX_ROOT}/captured.env"
exit 0
SSID_SUP_EOF
chmod +x "${SSID_E2E_INIT}/supervise.sh"

# Start with invalid 00:00:00:00:00:00 MAC, then populate real unit1 MAC on tick 2 to verify wait loop!
printf '00:00:00:00:00:00\n' > "${SSID_E2E}/sys/class/net/wlan0/address"
SSID_TICK_FILE="${SSID_E2E}/usleep.ticks"
printf '0\n' > "$SSID_TICK_FILE"
cat > "${SSID_E2E_BIN}/usleep" << SSID_USL_EOF
#!/bin/sh
n=\$(cat "${SSID_TICK_FILE}" 2>/dev/null || echo 0)
n=\$((n + 1))
printf '%s\n' "\$n" > "${SSID_TICK_FILE}"
if [ "\$n" -ge 2 ]; then
    printf '7c:ec:79:7b:8b:77\n' > "${SSID_E2E}/sys/class/net/wlan0/address"
fi
exit 0
SSID_USL_EOF
chmod +x "${SSID_E2E_BIN}/usleep"

# Rewrite root-anchored paths in a temp copy of lib-init-radio.sh to exercise start_wifi_ap_stack live.
sed \
    -e "s|/run/mzd-init|${SSID_E2E}/run/mzd-init|g" \
    -e "s|/tmp/mzd-wifi-ssid|${SSID_E2E}/tmp/mzd-wifi-ssid|g" \
    -e "s|/tmp/hostapd|${SSID_E2E}/tmp/hostapd|g" \
    -e "s|/tmp/udhcpd|${SSID_E2E}/tmp/udhcpd|g" \
    -e "s|/sys/class/net/wlan0|${SSID_E2E}/sys/class/net/wlan0|g" \
    -e "s|/proc/sys/net/ipv6/conf/wlan0|${SSID_E2E}/proc/sys/net/ipv6/conf/wlan0|g" \
    -e "s|/etc/mzd|${SSID_E2E}/etc/mzd|g" \
    -e "s|/usr/sbin/hostapd|${SSID_E2E}/usr/sbin/hostapd|g" \
    -e "s|/bin/udhcpd|${SSID_E2E}/bin/udhcpd|g" \
    -e "s|/var/lib/bluetooth|${SSID_E2E}/var/lib/bluetooth|g" \
    "${INIT_DIR}/lib-init-radio.sh" > "${SSID_E2E}/lib-init-radio.sandbox.sh"

SSID_WAP_RC=0
PATH="${SSID_E2E_BIN}:${PATH}" sh -c "
    MZD_WIFI_CHANNEL=11
    MZD_WIFI_AUTO_CHANNEL=0
    MZD_VAULT_PRESTAGED=1
    MZD_VERBOSE=0
    INIT_DIR='${SSID_E2E_INIT}'
    . '${INIT_DIR}/lib-identity.sh'
    . '${INIT_DIR}/lib-boot-radio.sh'
    init_log() { :; }
    boot_stage() { :; }
    ensure_shared_wifi_psk() { printf '%s\n' 'StableCarPsk12345678'; }
    generate_udhcpd_conf() { return 1; }
    udhcpd_fast_args() { return 1; }
    run_at_nice() { shift; \"\$@\"; }
    write_sysctl() { :; }
    apply_irq_affinity() { :; }
    . '${SSID_E2E}/lib-init-radio.sandbox.sh'
    start_wifi_ap_stack 0
" >/dev/null 2>&1 || SSID_WAP_RC=$?

SSID_TMP_PUB=$(cat "${SSID_E2E}/tmp/mzd-wifi-ssid" 2>/dev/null || true)
SSID_HAP_LINE=$(grep '^ssid=' "${SSID_E2E}/tmp/hostapd.conf" 2>/dev/null | head -n 1 || true)
SSID_WAIT_TICKS=$(cat "$SSID_TICK_FILE" 2>/dev/null || echo 0)

# Run cprxd.sh WITH /tmp/mzd-wifi-ssid ABSENT (race-before-publish simulation) AND PRESENT!
rm -f "${SSID_E2E}/tmp/mzd-wifi-ssid" "${SSID_E2E}/captured.env"
SSID_CP_NOTMP_RC=0
MZD_INIT_DIR="$SSID_E2E_INIT" CPRX_ROOT="$SSID_E2E" MZD_BT_NAME="" MZD_INSTALLED_OS_NAME="" \
    sh "$CPRXD_HOOK" >/dev/null 2>&1 || SSID_CP_NOTMP_RC=$?
SSID_CP_NOTMP_ENV=$(cat "${SSID_E2E}/captured.env" 2>/dev/null || true)

printf '%s\n' "$SSID_TMP_PUB" > "${SSID_E2E}/tmp/mzd-wifi-ssid"
rm -f "${SSID_E2E}/captured.env"
SSID_CP_WITHTMP_RC=0
MZD_INIT_DIR="$SSID_E2E_INIT" CPRX_ROOT="$SSID_E2E" MZD_BT_NAME="" MZD_INSTALLED_OS_NAME="" \
    sh "$CPRXD_HOOK" >/dev/null 2>&1 || SSID_CP_WITHTMP_RC=$?
SSID_CP_WITHTMP_ENV=$(cat "${SSID_E2E}/captured.env" 2>/dev/null || true)

if [ "$SSID_WAP_RC" -eq 0 ] \
    && [ "$SSID_WAIT_TICKS" -ge 2 ] \
    && [ "$SSID_TMP_PUB" = "Mazda Greenlight-8B77" ] \
    && [ "$SSID_HAP_LINE" = "ssid=Mazda Greenlight-8B77" ] \
    && [ "$SSID_CP_NOTMP_RC" -eq 0 ] \
    && printf '%s\n' "$SSID_CP_NOTMP_ENV" | grep -Fxq 'CPRX_SSID=Mazda Greenlight-8B77' \
    && printf '%s\n' "$SSID_CP_NOTMP_ENV" | grep -Fxq 'CPRX_NAME=Mazda Greenlight' \
    && [ "$SSID_CP_WITHTMP_RC" -eq 0 ] \
    && printf '%s\n' "$SSID_CP_WITHTMP_ENV" | grep -Fxq 'CPRX_SSID=Mazda Greenlight-8B77' \
    && printf '%s\n' "$SSID_CP_WITHTMP_ENV" | grep -Fxq 'CPRX_NAME=Mazda Greenlight'; then
    pass "Wi-Fi SSID MAC suffix end-to-end parity (21ab-6): start_wifi_ap_stack waits for valid wlan0 MAC before publishing /tmp/mzd-wifi-ssid + hostapd.conf (Mazda Greenlight-8B77), matching cprxd.sh both with and without /tmp/mzd-wifi-ssid"
else
    fail "Wi-Fi SSID MAC suffix end-to-end parity (21ab-6): failed (wap_rc=${SSID_WAP_RC} ticks=${SSID_WAIT_TICKS} tmp='${SSID_TMP_PUB}' hap='${SSID_HAP_LINE}' notmp_rc=${SSID_CP_NOTMP_RC} notmp='${SSID_CP_NOTMP_ENV}' withtmp_rc=${SSID_CP_WITHTMP_RC} withtmp='${SSID_CP_WITHTMP_ENV}')"
fi


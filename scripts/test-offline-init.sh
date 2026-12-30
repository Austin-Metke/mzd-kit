#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Greenlight OS: Offline Live-USB / mzd-boot Init, Settle, Supervisor & Fast-Connect Test Suite (#26)
#
# Runs 100% unprivileged on macOS and Linux (zero root, zero loop devices, zero bench hardware).
# Executes registered modules in parallel with isolated per-worker TMP_ROOT directories and replays
# deterministic ordered logs + fail-closed pass/fail aggregation (set MZD_OFFLINE_INIT_JOBS=1 for serial).

set -euo pipefail

_self="${BASH_SOURCE[0]}"
while [ -L "$_self" ]; do
    _dir="$(cd -P "$(dirname "$_self")" && pwd)"
    _target="$(readlink "$_self")"
    case "$_target" in
        /*) _self="$_target" ;;
        *) _self="${_dir}/${_target}" ;;
    esac
done
SCRIPT_DIR="$(cd -P "$(dirname "$_self")" && pwd)"
unset _self _dir _target

REPO_DIR="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
INIT_DIR="${REPO_DIR}/bsp/mazda-gen1/init"
export INIT_DIR
INIT_ALL=("${INIT_DIR}/init" "${INIT_DIR}"/lib-init-*.sh)
FAST_ALL=("${INIT_DIR}/lib-identity.sh" "${INIT_DIR}"/lib-boot-*.sh)
RT_ALL=("${INIT_DIR}"/lib-runtime*.sh)
DIAG_ALL=("${INIT_DIR}/drive-diag.sh" "${INIT_DIR}"/lib-diag-*.sh)
BUILD_ALL=("${REPO_DIR}/bsp/scripts/build-base-image.sh" "${REPO_DIR}"/bsp/scripts/lib/base-image-*.sh)
for _src in "${INIT_ALL[@]}" "${FAST_ALL[@]}" "${RT_ALL[@]}" "${DIAG_ALL[@]}" "${BUILD_ALL[@]}"; do
    if [ ! -f "$_src" ]; then
        echo "ERROR: expected bsp source file not found: ${_src}" >&2
        exit 1
    fi
done
unset _src

OFFLINE_INIT_TESTS_DIR="${SCRIPT_DIR}/tests/offline_init"
OFFLINE_INIT_MODULES=(
    "01_static_syntax_and_parsing.sh"
    "02_carrier_settle_supervise_and_bt.sh"
    "03_drive2_and_drive3_camera_diag.sh"
    "04_drive4_to_drive6_camera_audio.sh"
    "05_drive7_wifi_channel_and_diag.sh"
    "06_fat32_persist_and_vdic_camera.sh"
    "07_dual_mode_init_and_base_bundle.sh"
    "08_path_a_mzb1_and_reboot_intents.sh"
    "09_driver_polish_and_cprxd_vault.sh"
    "10_path_a_p4_persist_and_stage1.sh"
    "11_slot_init_and_mesa_overlay.sh"
    "12_mesa_cache_and_cold_boot_probes.sh"
    "13_fast_boot_udhcpd_and_cprxd.sh"
    "14_pre_reveal_and_rolling_logs.sh"
    "15_mclk_ro_mounts_and_boot_timing.sh"
    "16_reveal_stall_and_wifi_telemetry.sh"
    "17_wifi_1hz_and_driver_state.sh"
    "18_busybox_lint_gnss_diag_and_ipc.sh"
    "19_postdrive_sta_wifi_ap_and_diag_queue.sh"
)

if [ ! -d "${OFFLINE_INIT_TESTS_DIR}" ] || [ -L "${OFFLINE_INIT_TESTS_DIR}" ]; then
    echo "ERROR: test modules directory missing or symlinked: ${OFFLINE_INIT_TESTS_DIR}" >&2
    exit 1
fi
for _mod_name in "${OFFLINE_INIT_MODULES[@]}"; do
    _mod_path="${OFFLINE_INIT_TESTS_DIR}/${_mod_name}"
    if [ ! -f "${_mod_path}" ] || [ -L "${_mod_path}" ]; then
        echo "ERROR: required test module missing or symlinked: ${_mod_path}" >&2
        exit 1
    fi
done
for _disk_mod in "${OFFLINE_INIT_TESTS_DIR}"/*.sh; do
    if [ ! -f "${_disk_mod}" ] || [ -L "${_disk_mod}" ]; then
        echo "ERROR: unexpected non-regular or symlinked module entry: ${_disk_mod}" >&2
        exit 1
    fi
    _disk_base="$(basename "${_disk_mod}")"
    _registered=0
    for _mod_name in "${OFFLINE_INIT_MODULES[@]}"; do
        if [ "${_disk_base}" = "${_mod_name}" ]; then
            _registered=1
            break
        fi
    done
    if [ "${_registered}" -ne 1 ]; then
        echo "ERROR: unregistered test module in ${OFFLINE_INIT_TESTS_DIR}: ${_disk_base}" >&2
        exit 1
    fi
done
unset _mod_name _mod_path _disk_mod _disk_base _registered

# Shared read-only repo paths & init line anchors evaluated once before worker fan-out.
export CAM_SRC="${REPO_DIR}/bsp/daemons/mzd-cam/mzd_cam.c"
export ADV_PATCH="${REPO_DIR}/bsp/mazda-gen1/patches/0012-media-adv7180-adv7182-bt656-4-diff-cvbs.patch"
export CPRXD_HOOK="${REPO_DIR}/bsp/mazda-gen1/layers/cprxd/etc/mzd/services.d/cprxd.sh"
export W8B_VPU_CPP="${REPO_DIR}/bsp/daemons/mzd-vpu/mzd_vpu.cpp"
export INIT_GUEST_LN
INIT_GUEST_LN=$(grep -n 'boot_stage "mzd_guest_spawned"' "${INIT_DIR}/init" | head -n 1 | cut -d: -f1)
export INIT_FRAME1_GATE_LN
INIT_FRAME1_GATE_LN=$(grep -n '^[[:space:]]*wait_for_guest_first_frame ' "${INIT_DIR}/init" | head -n 1 | cut -d: -f1)
export INIT_VPU_LN
INIT_VPU_LN=$(grep -n '^launch_vpu$' "${INIT_DIR}/init" | head -n 1 | cut -d: -f1)
export W12_MZDD_LN
W12_MZDD_LN=$(grep -n 'boot_stage "mzdd_spawned"' "${INIT_DIR}/init" | head -n 1 | cut -d: -f1)
export W12_MESA_LN
W12_MESA_LN=$(grep -n 'stage_mesa_shader_cache_tmpfs /mnt/p3-persist/mzd-boot/persist/shaders /tmp/mesa-shader-cache' "${INIT_DIR}/init" | head -n 1 | cut -d: -f1)
export W12_GUEST_LN="${INIT_GUEST_LN}"
export W25_GUEST_GATE_LN="${INIT_FRAME1_GATE_LN}"

PASS_COUNT=0
FAIL_COUNT=0

pass() { printf '  [PASS] %s\n' "$1"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { printf '  [FAIL] %s\n' "$1" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

assert_eq() {
    local actual="$1" expected="$2" label="$3"
    if [ "$actual" = "$expected" ]; then
        pass "$label"
    else
        fail "$label (expected='$expected', actual='$actual')"
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# Seed lightweight isolated mock fixtures inside each worker's private TMP_ROOT so
# modules run independently without cross-worker filesystem races.
init_worker_fixtures() {
    local r="$1"

    BLUEZ_MOCK="${r}/bluez"
    mkdir -p "${BLUEZ_MOCK}/11:22:33:44:55:66/AA:BB:CC:11:22:33" "${BLUEZ_MOCK}/11:22:33:44:55:66/DE:AD:BE:EF:00:01"
    printf '[General]\nPaired=false\n' > "${BLUEZ_MOCK}/11:22:33:44:55:66/AA:BB:CC:11:22:33/info"
    printf '[General]\nPaired=true\n[LinkKey]\nKey=0123456789ABCDEF\n' > "${BLUEZ_MOCK}/11:22:33:44:55:66/DE:AD:BE:EF:00:01/info"
    WLAN_ADDR_MOCK="${r}/wlan0_address"
    printf '00:00:5e:00:53:38\n' > "$WLAN_ADDR_MOCK"

    RESCUE_MOCK_BOOT="${r}/mock-rescue-boot"
    RESCUE_BOOT_LOG="${r}/mock-rescue-boot.args"
    cat > "$RESCUE_MOCK_BOOT" << EOF
#!/bin/sh
printf '%s\n' "\$*" > "$RESCUE_BOOT_LOG"
exit 0
EOF
    chmod 755 "$RESCUE_MOCK_BOOT"

    cat > "${r}/mock-cmuboot-probe-neg.sh" << 'EOF'
#!/bin/sh
exit 1
EOF
    chmod +x "${r}/mock-cmuboot-probe-neg.sh"

    cat > "${r}/mock-i2cdump.sh" << 'EOF'
#!/bin/sh
echo "     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f"
echo "00: 00 c8 04 0c 57 00 02 7f 80 80 00 00 36 7c c0 00"
echo "10: 0d 2c 00 6d 12 00 00 01 93 f1 00 00 00 40 00 00"
EOF
    chmod +x "${r}/mock-i2cdump.sh"

    mkdir -p "${r}/d7-bin"
    cat > "${r}/d7-bin/usleep" << 'EOF'
#!/bin/sh
sleep 0.05
EOF
    chmod +x "${r}/d7-bin/usleep"

    DP_DIR="${r}/init-drive-polish"
    mkdir -p "$DP_DIR"
    : > "${DP_DIR}/healthy-ready"

    CP_MOCK_INIT="${r}/cprxd-hook-test/mock-init"
    mkdir -p "$CP_MOCK_INIT"
    cat > "${CP_MOCK_INIT}/supervise.sh" << 'SUP_EOF'
#!/bin/sh
env_out="${CPRX_ROOT}/captured.env"
argv_out="${CPRX_ROOT}/captured.argv"
{
    printf 'CPRX_RUN_DIR=%s\n' "${CPRX_RUN_DIR:-}"
    printf 'CPRX_HOMEKIT=%s\n' "${CPRX_HOMEKIT:-}"
    printf 'CPRX_BT_CACHE=%s\n' "${CPRX_BT_CACHE:-}"
    printf 'CPRX_NAME=%s\n' "${CPRX_NAME:-}"
    printf 'CPRX_BT_ALIAS=%s\n' "${CPRX_BT_ALIAS:-}"
    printf 'CPRX_BOSE_SPLIT=%s\n' "${CPRX_BOSE_SPLIT:-<unset>}"
} > "$env_out"
: > "$argv_out"
for a in "$@"; do
    printf '%s\n' "$a" >> "$argv_out"
done
exit 0
SUP_EOF
    chmod +x "${CP_MOCK_INIT}/supervise.sh"

    W21_DIR="${r}/w21a"
    mkdir -p "$W21_DIR"
    cat > "${W21_DIR}/proc-mounts" << 'W21_PM_EOF'
/dev/root / ext4 ro,noatime 0 0
/dev/sda1 /run/mzd/usb-bundle/sda1 vfat ro,nosuid,nodev,noexec,relatime 0 0
/dev/sdb1 /mnt/other ext4 rw,errors=remount-ro,noatime 0 0
W21_PM_EOF

    # Isolate default writable drive-diag.sh paths per worker shard so parallel shards
    # never collide on /tmp/drive-diag-* or /tmp/telemetry.jsonl when a test omits overrides.
    export MZD_DIAG_MNT_DIR="${r}/default-diag-mnt"
    export MZD_DIAG_STAGE_DIR="${r}/default-diag-stage"
    export MZD_DIAG_ADV_LOG="${r}/default-diag-adv7180.log"
    export MZD_DIAG_HEAVY_CAM="${r}/default-diag-heavy-cam.txt"
    export MZD_DIAG_HEAVY_HW="${r}/default-diag-heavy-hw.txt"
    export MZD_DIAG_TELEM_LOG="${r}/default-diag-telem.jsonl"
    export MZD_DIAG_WIFI_1HZ_LOG="${r}/default-diag-wifi-1hz.jsonl"
    export MZD_DIAG_WLCORE_POST90="${r}/default-diag-wlcore-post90.txt"
    export MZD_DIAG_RUN_DIR="${r}/default-diag-run"
    mkdir -p "$MZD_DIAG_RUN_DIR"

    # shellcheck disable=SC1091
    . "${INIT_DIR}/lib-runtime.sh"
}

detect_default_jobs() {
    local cpus=4
    if command -v nproc >/dev/null 2>&1; then
        cpus="$(nproc)"
    elif command -v sysctl >/dev/null 2>&1; then
        cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
    fi
    if ! [[ "$cpus" =~ ^[0-9]+$ ]] || [ "$cpus" -lt 1 ]; then
        cpus=4
    fi
    if [ "$cpus" -gt 8 ]; then
        cpus=8
    fi
    printf '%s\n' "$cpus"
}

MAX_JOBS="${MZD_OFFLINE_INIT_JOBS:-$(detect_default_jobs)}"
if ! [[ "$MAX_JOBS" =~ ^[0-9]+$ ]] || [ "$MAX_JOBS" -lt 1 ]; then
    echo "ERROR: MZD_OFFLINE_INIT_JOBS must be a positive integer (got: '${MAX_JOBS}')" >&2
    exit 2
fi

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gl-offline-test.XXXXXX")"
WORKER_PIDS=()
cleanup_work_root() {
    local rc=$?
    local pid=""
    for pid in ${WORKER_PIDS[@]+"${WORKER_PIDS[@]}"}; do
        kill "$pid" 2>/dev/null || true
    done
    rm -rf "$WORK_ROOT"
    exit "$rc"
}
trap cleanup_work_root EXIT

# Shard 16 + 17 together because 17 validates the live telemetry.jsonl generated by 16.
# Every other module runs in its own isolated shard.
SHARDS=(
    "01_static_syntax_and_parsing.sh"
    "02_carrier_settle_supervise_and_bt.sh"
    "03_drive2_and_drive3_camera_diag.sh"
    "04_drive4_to_drive6_camera_audio.sh"
    "05_drive7_wifi_channel_and_diag.sh"
    "06_fat32_persist_and_vdic_camera.sh"
    "07_dual_mode_init_and_base_bundle.sh"
    "08_path_a_mzb1_and_reboot_intents.sh"
    "09_driver_polish_and_cprxd_vault.sh"
    "10_path_a_p4_persist_and_stage1.sh"
    "11_slot_init_and_mesa_overlay.sh"
    "12_mesa_cache_and_cold_boot_probes.sh"
    "13_fast_boot_udhcpd_and_cprxd.sh"
    "14_pre_reveal_and_rolling_logs.sh"
    "15_mclk_ro_mounts_and_boot_timing.sh"
    "16_reveal_stall_and_wifi_telemetry.sh 17_wifi_1hz_and_driver_state.sh"
    "18_busybox_lint_gnss_diag_and_ipc.sh"
    "19_postdrive_sta_wifi_ap_and_diag_queue.sh"
)

# Fail-closed check: every registered OFFLINE_INIT_MODULES entry appears in SHARDS exactly once.
SHARD_FLAT=()
for _shard in "${SHARDS[@]}"; do
    read -r -a _shard_items <<< "$_shard"
    for _m in "${_shard_items[@]}"; do
        SHARD_FLAT+=("$_m")
    done
done
if [ "${#SHARD_FLAT[@]}" -ne "${#OFFLINE_INIT_MODULES[@]}" ]; then
    echo "ERROR: shard module count (${#SHARD_FLAT[@]}) != registered count (${#OFFLINE_INIT_MODULES[@]})" >&2
    exit 1
fi
for _idx in "${!OFFLINE_INIT_MODULES[@]}"; do
    if [ "${SHARD_FLAT[$_idx]}" != "${OFFLINE_INIT_MODULES[$_idx]}" ]; then
        echo "ERROR: shard order mismatch at index ${_idx}: '${SHARD_FLAT[$_idx]}' != '${OFFLINE_INIT_MODULES[$_idx]}'" >&2
        exit 1
    fi
done
unset _shard _shard_items _m _idx SHARD_FLAT

run_shard() {
    local shard_idx="$1"
    local shard_mods="$2"
    local mod_root="${WORK_ROOT}/shard_${shard_idx}"
    local out_log="${WORK_ROOT}/out_${shard_idx}.log"
    local err_log="${WORK_ROOT}/err_${shard_idx}.log"
    local rc_file="${WORK_ROOT}/rc_${shard_idx}.env"
    mkdir -p "$mod_root"

    local shard_rc=0
    (
        set -euo pipefail
        TMP_ROOT="$mod_root"
        PASS_COUNT=0
        FAIL_COUNT=0
        init_worker_fixtures "$TMP_ROOT"
        local -a mod_arr=()
        local mod_name=""
        read -r -a mod_arr <<< "$shard_mods"
        for mod_name in "${mod_arr[@]}"; do
            # shellcheck disable=SC1090
            source "${OFFLINE_INIT_TESTS_DIR}/${mod_name}"
        done
        printf 'SHARD_PASS=%d\nSHARD_FAIL=%d\n' "$PASS_COUNT" "$FAIL_COUNT" > "$rc_file"
    ) >"$out_log" 2>"$err_log" || shard_rc=$?

    if [ ! -f "$rc_file" ]; then
        printf 'SHARD_PASS=0\nSHARD_FAIL=1\n' > "$rc_file"
    fi
    printf 'SHARD_RC=%d\n' "$shard_rc" >> "$rc_file"
}

echo "=== Greenlight OS Offline Runtime Verification (#26, jobs=${MAX_JOBS}) ==="

if [ "$MAX_JOBS" -eq 1 ]; then
    for idx in "${!SHARDS[@]}"; do
        run_shard "$idx" "${SHARDS[$idx]}"
    done
else
    active_pids=()
    for idx in "${!SHARDS[@]}"; do
        run_shard "$idx" "${SHARDS[$idx]}" &
        pid=$!
        WORKER_PIDS+=("$pid")
        active_pids+=("$pid")
        while [ "${#active_pids[@]}" -ge "$MAX_JOBS" ]; do
            next_pids=()
            for p in "${active_pids[@]}"; do
                if kill -0 "$p" 2>/dev/null; then
                    next_pids+=("$p")
                fi
            done
            active_pids=(${next_pids[@]+"${next_pids[@]}"})
            if [ "${#active_pids[@]}" -ge "$MAX_JOBS" ]; then
                sleep 0.05
            fi
        done
    done
    for pid in ${WORKER_PIDS[@]+"${WORKER_PIDS[@]}"}; do
        wait "$pid" || true
    done
    WORKER_PIDS=()
fi

SHARD_ERRORS=0
for idx in "${!SHARDS[@]}"; do
    out_log="${WORK_ROOT}/out_${idx}.log"
    err_log="${WORK_ROOT}/err_${idx}.log"
    rc_file="${WORK_ROOT}/rc_${idx}.env"
    [ -s "$out_log" ] && cat "$out_log"
    [ -s "$err_log" ] && cat "$err_log" >&2
    if [ ! -f "$rc_file" ]; then
        echo "  [FAIL] offline_init shard ${idx} (${SHARDS[$idx]}) produced no status file" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
        SHARD_ERRORS=$((SHARD_ERRORS + 1))
        continue
    fi
    SHARD_PASS=0
    SHARD_FAIL=0
    SHARD_RC=1
    # shellcheck disable=SC1090
    source "$rc_file"
    PASS_COUNT=$((PASS_COUNT + SHARD_PASS))
    FAIL_COUNT=$((FAIL_COUNT + SHARD_FAIL))
    if [ "$SHARD_RC" -ne 0 ]; then
        echo "  [FAIL] offline_init shard ${idx} (${SHARDS[$idx]}) exited rc=${SHARD_RC}" >&2
        if [ "$SHARD_FAIL" -eq 0 ]; then
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
        SHARD_ERRORS=$((SHARD_ERRORS + 1))
    fi
done

echo ""
echo "=== Summary: ${PASS_COUNT} passed, ${FAIL_COUNT} failed ==="
if [ "$FAIL_COUNT" -ne 0 ] || [ "$SHARD_ERRORS" -ne 0 ]; then
    exit 1
fi

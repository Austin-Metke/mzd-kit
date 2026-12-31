// SPDX-License-Identifier: GPL-3.0-or-later
//! Gate [15/20] helper: cross-repo vault, runtime socket & `CPRX_*` seam parity.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const VAULT_CONSTS: &[(&str, &str)] = &[
    ("DEFAULT_BLUEZ_RUNTIME_DIR", "/var/lib/bluetooth"),
    ("DEFAULT_CARPLAY_RUNTIME_DIR", "/var/lib/greenlight/carplay"),
    ("DEFAULT_GUEST_RUNTIME_ROOT", "/var/lib/mzd/guest"),
];

const PROTO_CONSTS: &[(&str, &str)] = &[
    ("DEFAULT_RUN_DIR", "/run/mzd"),
    ("STATE_SHM_FILE", "state.shm"),
    ("CAM_SHM_FILE", "camera.shm"),
    ("INPUT_SOCK_FILE", "input.sock"),
    ("HAL_SOCK_FILE", "hal.sock"),
    ("CAMERA_SOCK_FILE", "camera.sock"),
    ("VIDEO_SOCK_FILE", "video.sock"),
    ("VPU_STREAM_SOCK_FILE", "vpu-stream.sock"),
    ("HEALTHY_FILE", "healthy"),
];

const REQUIRED_CPRX: &[&str] = &[
    "CPRX_RUN_DIR",
    "CPRX_CONTROL_SOCK",
    "CPRX_HID_SOCK",
    "CPRX_VPU_SOCK",
    "CPRX_HOMEKIT",
    "CPRX_BT_CACHE",
    "CPRX_NAME",
    "CPRX_BSSID",
    "CPRX_BT_MAC",
    "CPRX_CHANNEL",
    "CPRX_IFACE",
    "CPRX_SSID",
    "CPRX_PASS",
    "CPRX_PRIMARY_INPUT",
    "CPRX_OEM_RETURN_TAKE_SCREEN",
];

const EXTRA_ALLOWED_CPRX: &[&str] = &[
    "CPRX_BT_ALIAS",
    "CPRX_AC_HOME_MODE",
    "CPRX_ADVERTISE_AAC_LC",
    "CPRX_ALSA_DEV",
    "CPRX_BOSE_SPLIT",
    "CPRX_BT_COEX_PATH",
    "CPRX_BT_DISABLE_ON_IAP2",
    "CPRX_BT_LIB_DIR",
    "CPRX_BT_MANAGE_AGENT",
    "CPRX_BT_MANAGE_DISCOVERABLE",
    "CPRX_DISPLAY_FEATURES",
    "CPRX_EV_AC_VO",
    "CPRX_EV_STOP_WAIT",
    "CPRX_GPS_SOCK",
    "CPRX_HCI",
    "CPRX_HEIGHT",
    "CPRX_HID_MT",
    "CPRX_IAP2_CALL_STATE",
    "CPRX_IAP2_ROUTE_GUIDANCE",
    "CPRX_KNOB_MODE",
    "CPRX_MAX_FPS",
    "CPRX_MFI_BUS",
    "CPRX_MFI_CERT_CACHE",
    "CPRX_MFI_SAP_BIT26",
    "CPRX_MIC_TX_SNDBUF",
    "CPRX_OEM_ICON_DIR",
    "CPRX_OEM_ICON_LABEL",
    "CPRX_RIGHT_HAND_DRIVE",
    "CPRX_RTSP_PORT",
    "CPRX_SCREEN_RCVBUF",
    "CPRX_SOFT_HOME_XY",
    "CPRX_START_AUDIO_OUTPUT_UNREADY",
    "CPRX_TELEPHONY_AEC",
    "CPRX_TIMESYNC_BOOST_MS",
    "CPRX_TIMESYNC_STARTUP_MS",
    "CPRX_TIMESYNC_STEADY_MS",
    "CPRX_TOUCH_COALESCE",
    "CPRX_TOUCH_RESAMPLE",
    "CPRX_TOUCH_RS_LATENCY_US",
    "CPRX_TOUCH_RS_MAX_PRED_US",
    "CPRX_TOUCH_RS_PHASE_US",
    "CPRX_VERBOSE",
    "CPRX_WIDTH",
    "CPRX_WIFI_IAP2",
];

fn is_ident_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_cprx_env_name(s: &str) -> bool {
    s.starts_with("CPRX_")
        && s.len() > 5
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

enum ShellTok {
    Word(String),
    Op(char),
}

fn tokenize_posix_shell(src: &str) -> Vec<ShellTok> {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut cur = String::new();
    let mut in_word = false;

    let flush = |out: &mut Vec<ShellTok>, cur: &mut String, in_word: &mut bool| {
        if *in_word {
            out.push(ShellTok::Word(std::mem::take(cur)));
            *in_word = false;
        }
    };

    while i < n {
        let ch = b[i];
        if ch == b'#' && !in_word {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if matches!(ch, b' ' | b'\t' | b'\r') {
            flush(&mut out, &mut cur, &mut in_word);
            i += 1;
            continue;
        }
        if matches!(ch, b';' | b'&' | b'|' | b'(' | b')' | b'\n') {
            flush(&mut out, &mut cur, &mut in_word);
            out.push(ShellTok::Op(ch as char));
            i += 1;
            continue;
        }
        if ch == b'\\' && i + 1 < n {
            in_word = true;
            cur.push(b[i + 1] as char);
            i += 2;
            continue;
        }
        if ch == b'\'' {
            in_word = true;
            i += 1;
            while i < n && b[i] != b'\'' {
                cur.push(b[i] as char);
                i += 1;
            }
            if i < n {
                i += 1;
            }
            continue;
        }
        if ch == b'"' {
            in_word = true;
            i += 1;
            while i < n && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < n {
                    cur.push(b[i + 1] as char);
                    i += 2;
                } else {
                    cur.push(b[i] as char);
                    i += 1;
                }
            }
            if i < n {
                i += 1;
            }
            continue;
        }
        in_word = true;
        cur.push(ch as char);
        i += 1;
    }
    flush(&mut out, &mut cur, &mut in_word);
    out
}

/// Parse POSIX `export` statements and inline per-command env prefixes (`CPRX_FOO=1 exec ...`).
pub(crate) fn parse_exported_cprx(cprxd_sh: &str) -> BTreeSet<String> {
    let mut exported = BTreeSet::new();
    let prefix_words = ["then", "else", "do", "!", "{", "elif"];
    let mut in_export = false;
    let mut cmd_start = true;
    let mut pending_env: Vec<String> = Vec::new();
    let mut stack: Vec<(bool, bool, Vec<String>)> = Vec::new();

    for tok in tokenize_posix_shell(cprxd_sh) {
        match tok {
            ShellTok::Op('(') => {
                stack.push((in_export, cmd_start, std::mem::take(&mut pending_env)));
                in_export = false;
                cmd_start = true;
            }
            ShellTok::Op(')') => {
                if let Some((e, c, p)) = stack.pop() {
                    in_export = e;
                    cmd_start = c;
                    pending_env = p;
                } else {
                    in_export = false;
                    cmd_start = true;
                    pending_env.clear();
                }
            }
            ShellTok::Op(_) => {
                in_export = false;
                cmd_start = true;
                pending_env.clear();
            }
            ShellTok::Word(word) => {
                if word.is_empty() {
                    cmd_start = false;
                    continue;
                }
                if cmd_start {
                    if prefix_words.contains(&word.as_str()) {
                        continue;
                    }
                    if let Some((lhs, _)) = word.split_once('=') {
                        if is_ident_name(lhs) {
                            pending_env.push(lhs.to_string());
                            continue;
                        }
                    }
                    for pname in pending_env.drain(..) {
                        if is_cprx_env_name(&pname) {
                            exported.insert(pname);
                        }
                    }
                    if word == "export" {
                        in_export = true;
                        cmd_start = false;
                        continue;
                    }
                    cmd_start = false;
                    continue;
                }
                if in_export {
                    if word.starts_with('-') {
                        continue;
                    }
                    let name = word.split('=').next().unwrap_or("");
                    if is_cprx_env_name(name) {
                        exported.insert(name.to_string());
                    }
                } else if word == "{" {
                    cmd_start = true;
                }
            }
        }
    }
    exported
}

fn read_glob_or_file(root: &Path, rel: &str, errs: &mut Vec<String>) -> String {
    if let Some((dir_rel, pat)) = rel.rsplit_once('/') {
        if pat.contains('*') {
            let (prefix, suffix) = pat.split_once('*').unwrap_or(("", ""));
            let dir = root.join(dir_rel);
            let mut matched = Vec::new();
            if let Ok(entries) = fs::read_dir(&dir) {
                for ent in entries.filter_map(Result::ok) {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    if name.starts_with(prefix) && name.ends_with(suffix) && ent.path().is_file() {
                        matched.push(ent.path());
                    }
                }
            }
            matched.sort();
            if matched.is_empty() {
                errs.push(format!("missing required seam contract file: {rel}"));
                return String::new();
            }
            return matched
                .into_iter()
                .filter_map(|p| fs::read_to_string(p).ok())
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    let full = root.join(rel);
    match fs::read_to_string(&full) {
        Ok(s) => s,
        Err(_) => {
            errs.push(format!("missing required seam contract file: {rel}"));
            String::new()
        }
    }
}

fn extract_pub_const_str<'a>(src: &'a str, cname: &str) -> Option<&'a str> {
    for line in src.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("pub const ") else {
            continue;
        };
        let Some(after_name) = rest.strip_prefix(cname) else {
            continue;
        };
        if after_name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let eq = after_name.find('=')?;
        let val = after_name[eq + 1..].trim();
        let start = val.find('"')? + 1;
        let end = start + val[start..].find('"')?;
        return Some(&val[start..end]);
    }
    None
}

fn check_vault_and_cprxd_paths(root: &Path, errs: &mut Vec<String>) -> (String, String, String) {
    let vault_rs = read_glob_or_file(root, "bsp/daemons/mzd-persist/src/vault.rs", errs);
    let init_sh = format!(
        "{}\n{}",
        read_glob_or_file(root, "bsp/mazda-gen1/init/init", errs),
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-init-*.sh", errs)
    );
    let lib_fast = format!(
        "{}\n{}\n{}",
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-boot-fast.sh", errs),
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-identity.sh", errs),
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-boot-*.sh", errs)
    );
    let lib_rt = format!(
        "{}\n{}",
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-runtime.sh", errs),
        read_glob_or_file(root, "bsp/mazda-gen1/init/lib-runtime-*.sh", errs)
    );
    let cprxd_sh = read_glob_or_file(
        root,
        "bsp/mazda-gen1/layers/cprxd/etc/mzd/services.d/cprxd.sh",
        errs,
    );
    let verifier_rs = format!(
        "{}\n{}",
        read_glob_or_file(root, "sdk/crates/mzd-pack/src/verify/paths.rs", errs),
        read_glob_or_file(
            root,
            "sdk/crates/mzd-pack/src/verify/archive_audit.rs",
            errs
        )
    );

    for &(cname, expected) in VAULT_CONSTS {
        let got = extract_pub_const_str(&vault_rs, cname);
        if got != Some(expected) {
            errs.push(format!(
                "vault.rs {cname} mismatch (expected {expected:?}, got {got:?})"
            ));
        }
    }
    for vpath in [
        "/var/lib/bluetooth",
        "/var/lib/greenlight/carplay",
        "/var/lib/mzd/guest",
    ] {
        if !init_sh.contains(vpath) {
            errs.push(format!(
                "bsp/mazda-gen1/init/init missing canonical vault path {vpath}"
            ));
        }
    }
    for (label, text) in [("lib-boot-fast.sh", &lib_fast), ("lib-runtime.sh", &lib_rt)] {
        for vpath in ["/var/lib/bluetooth", "/var/lib/greenlight/carplay"] {
            if !text.contains(vpath) {
                errs.push(format!(
                    "bsp/mazda-gen1/init/{label} missing canonical vault path {vpath}"
                ));
            }
        }
        if text.contains("/var/lib/mzd/cprxd") {
            errs.push(format!(
                "bsp/mazda-gen1/init/{label} references retired unpersisted /var/lib/mzd/cprxd"
            ));
        }
    }
    if init_sh.contains("/var/lib/mzd/cprxd") {
        errs.push(
            "bsp/mazda-gen1/init/init references retired unpersisted /var/lib/mzd/cprxd"
                .to_string(),
        );
    }
    if !cprxd_sh.contains("STATE_DIR=\"${CPRX_ROOT}/var/lib/greenlight/carplay\"") {
        errs.push(
            "cprxd.sh STATE_DIR must point to canonical ${CPRX_ROOT}/var/lib/greenlight/carplay"
                .to_string(),
        );
    }
    if !cprxd_sh.contains("BLUEZ_DIR=\"${CPRX_ROOT}/var/lib/bluetooth\"") {
        errs.push(
            "cprxd.sh BLUEZ_DIR must point to canonical ${CPRX_ROOT}/var/lib/bluetooth".to_string(),
        );
    }
    let cprxd_active: String = cprxd_sh
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if cprxd_active.lines().any(|l| {
        if !l.contains("/var/lib/mzd/cprxd") {
            return false;
        }
        l.split(';').any(|stmt| {
            let s = stmt.trim();
            let s = s.strip_prefix("export ").map_or(s, str::trim);
            s.starts_with("STATE_DIR=")
                || s.starts_with("CPRX_HOMEKIT=")
                || s.starts_with("CPRX_BT_CACHE=")
                || s.starts_with("mkdir ")
        })
    }) {
        errs.push(
            "cprxd.sh assigns STATE_DIR/CPRX_HOMEKIT/CPRX_BT_CACHE or mkdir into unpersisted /var/lib/mzd/cprxd"
                .to_string(),
        );
    }
    if !verifier_rs.contains("/var/lib/greenlight/carplay")
        || !verifier_rs.contains("/var/lib/mzd/cprxd")
    {
        errs.push(
            "sdk/crates/mzd-pack/src/verify missing canonical CarPlay vault enforcement"
                .to_string(),
        );
    }
    (init_sh, cprxd_sh, cprxd_active)
}

pub(crate) fn audit_seam_contract(root: &Path) -> (u8, Vec<String>) {
    let mut errs = Vec::new();
    let (init_sh, cprxd_sh, cprxd_active) = check_vault_and_cprxd_paths(root, &mut errs);

    let proto_rs = read_glob_or_file(root, "sdk/crates/mzd-protocol/src/lib.rs", &mut errs);
    let mzdd_main = read_glob_or_file(root, "mzdd/crates/mzdd/src/main.rs", &mut errs);
    let mzdd_srv = read_glob_or_file(root, "mzdd/crates/mzdd-core/src/server.rs", &mut errs);

    for &(cname, expected) in PROTO_CONSTS {
        let got = extract_pub_const_str(&proto_rs, cname);
        if got != Some(expected) {
            errs.push(format!(
                "mzd-protocol {cname} mismatch (expected {expected:?}, got {got:?})"
            ));
        }
    }
    for req_path in [
        "/run/mzd",
        "/run/mzd/video.sock",
        "/run/mzd/vpu-stream.sock",
        "/run/mzd/camera.sock",
        "/run/mzd/healthy",
    ] {
        if !init_sh.contains(req_path) {
            errs.push(format!(
                "bsp/mazda-gen1/init/init missing canonical runtime endpoint {req_path}"
            ));
        }
    }
    for sym in [
        "STATE_SHM_FILE",
        "INPUT_SOCK_FILE",
        "HAL_SOCK_FILE",
        "HEALTHY_FILE",
    ] {
        if !mzdd_srv.contains(sym) {
            errs.push(format!(
                "mzdd-core/src/server.rs missing mzd_protocol::{sym} endpoint constant"
            ));
        }
    }
    if !mzdd_main.contains("CAM_SHM_FILE") {
        errs.push(
            "mzdd/src/main.rs missing mzd_protocol::CAM_SHM_FILE endpoint constant".to_string(),
        );
    }
    for req_cprx in [
        "export CPRX_RUN_DIR=/run/cprxd",
        "export CPRX_CONTROL_SOCK=/run/cprxd/control.sock",
        "export CPRX_HID_SOCK=/run/cprxd/hid.sock",
        "export CPRX_VPU_SOCK=/run/mzd/vpu-stream.sock",
    ] {
        if !cprxd_sh.contains(req_cprx) {
            errs.push(format!(
                "cprxd.sh missing canonical socket contract line: {req_cprx}"
            ));
        }
    }
    if cprxd_active.lines().any(|l| {
        (l.contains("CPRX_RUN_DIR=")
            || l.contains("CPRX_CONTROL_SOCK=")
            || l.contains("CPRX_HID_SOCK="))
            && l.contains("/run/mzd")
    }) {
        errs.push(
            "cprxd.sh violates sidecar quarantine by placing CPRX_RUN_DIR/CONTROL_SOCK/HID_SOCK under /run/mzd"
                .to_string(),
        );
    }

    let exported = parse_exported_cprx(&cprxd_sh);
    let allowed: BTreeSet<&str> = REQUIRED_CPRX
        .iter()
        .chain(EXTRA_ALLOWED_CPRX.iter())
        .copied()
        .collect();
    let missing: Vec<&str> = REQUIRED_CPRX
        .iter()
        .copied()
        .filter(|k| !exported.contains(*k))
        .collect();
    let unknown: Vec<&String> = exported
        .iter()
        .filter(|k| !allowed.contains(k.as_str()))
        .collect();
    if !missing.is_empty() {
        errs.push(format!(
            "cprxd.sh missing required cprxd exports: {}",
            missing.join(", ")
        ));
    }
    if !unknown.is_empty() {
        let joined: Vec<&str> = unknown.iter().map(|s| s.as_str()).collect();
        errs.push(format!(
            "cprxd.sh exports unknown/non-allowlisted CPRX_* env var(s): {}",
            joined.join(", ")
        ));
    }

    if errs.is_empty() {
        (
            0,
            vec![format!(
                "SEAM_OK:vaults=3,sockets=9,cprx_exports={}",
                exported.len()
            )],
        )
    } else {
        (
            1,
            errs.into_iter().map(|e| format!("SEAM_ERR:{e}")).collect(),
        )
    }
}

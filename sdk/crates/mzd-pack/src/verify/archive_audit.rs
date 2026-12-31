// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage 5 verifier: deep pure-Rust audit of `rootfs.tar` & initramfs archives
//! (cprxd BlueZ-DBus & EIR UUID, cprxd.sh vault hook, Mesa shader-cache & 1-inode DRI hardlinks,
//! WL128x 1,113 B NVS, zero CPIO duplicates, and `--receipt-json` embedded SHA-256 receipts).

#![forbid(unsafe_code)]

use super::paths::{AuditReport, MAX_DECOMPRESSED_BYTES, sha256_hex};
use super::two_stage::{resolve_archive_link_target, verify_radio_nvs};
use crate::cpio_merge::{normalize_cpio_path, parse_newc_cpio_stream};
use crate::elf::{GlibcVersion, check_elf_bytes, contains_bytes, inspect_elf_bytes};
use crate::lz4_legacy::decompress_initramfs_bounded;
use crate::read_regular_no_symlink;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_INITRAMFS_READ_BYTES: usize = 128 * 1024 * 1024;

const CPRXD_REQUIRED_UUID: &[u8] = b"ec884348-cd41-40a2-9727-575d50bf1fd3";
const CPRXD_REQUIRED_STAGE: &[u8] = b"bluez_profiles_ready";
const CPRXD_REQUIRED_NEEDED: &str = "libdbus-1.so.3";
const CPRXD_HOOK_PATH: &str = "etc/mzd/services.d/cprxd.sh";

const CPRXD_CANONICAL_PATHS: &[&str] = &[
    "usr/bin/cprxd",
    "bin/cprxd",
    "usr/local/bin/cprxd",
    "usr/sbin/cprxd",
    "sbin/cprxd",
];

pub(crate) const MESA_PROFILE_PATHS: &[&str] = &[
    "usr/share/mzd/mesa-profile.txt",
    "usr/share/greenlight/mesa-profile.txt",
];

pub(crate) const DRI_PAIR: [&str; 2] = [
    "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so",
    "usr/lib/arm-linux-gnueabihf/dri/imx-drm_dri.so",
];

const RECEIPT_MEMBER_PATHS: &[&str] = &[
    "bin/mzdd",
    "usr/bin/mzdctl",
    "etc/mzd/init/drive-diag.sh",
    "usr/bin/cprxd",
    "etc/mzd/services.d/cprxd.sh",
    "bin/mzd-guest",
    "usr/bin/greenlightd",
];

pub(crate) fn is_mesa_driver_path(norm: &str) -> bool {
    let base = norm.rsplit('/').next().unwrap_or(norm);
    base == "etnaviv_dri.so" || (base.starts_with("libgallium-") && base.ends_with(".so"))
}

fn is_cprxd_path(norm: &str, data: &[u8]) -> bool {
    if CPRXD_CANONICAL_PATHS.contains(&norm) {
        return true;
    }
    let base = norm.rsplit('/').next().unwrap_or(norm);
    base == "cprxd" && data.starts_with(b"\x7fELF")
}

pub(crate) fn validate_cprxd_binary(report: &mut AuditReport, data: &[u8], source_desc: &str) {
    let Some(meta) = inspect_elf_bytes(data) else {
        report.fail(format!("{source_desc}: invalid ARMv7 ELF (not ELF32 LE)"));
        return;
    };
    if !meta.is_elf32_arm {
        report.fail(format!(
            "{source_desc}: invalid ARMv7 ELF (machine != EM_ARM)"
        ));
        return;
    }
    let mut errs = Vec::new();
    if !meta.needed.iter().any(|n| n == CPRXD_REQUIRED_NEEDED) {
        errs.push(format!(
            "missing DT_NEEDED `{CPRXD_REQUIRED_NEEDED}` (found: {:?})",
            meta.needed
        ));
    }
    if !contains_bytes(data, CPRXD_REQUIRED_UUID) {
        errs.push(
            "missing Wireless CarPlay EIR UUID `ec884348-cd41-40a2-9727-575d50bf1fd3`".to_string(),
        );
    }
    if !contains_bytes(data, CPRXD_REQUIRED_STAGE) {
        errs.push("missing `bluez_profiles_ready` stage marker".to_string());
    }
    if errs.is_empty() {
        report.ok(format!(
            "{source_desc}: verified BlueZ-DBus CarPlay cprxd (ARMv7 LE ELF, DT_NEEDED {CPRXD_REQUIRED_NEEDED}, EIR UUID + bluez_profiles_ready)"
        ));
    } else {
        report.fail(format!(
            "{source_desc}: lobotomized cprxd rejected (rebuild with `--features bluez-dbus`): {}",
            errs.join("; ")
        ));
    }
}

fn has_vault_assignment(active: &str, var: &str, vault_path: &str, exact_end: bool) -> bool {
    for raw_line in active.lines() {
        for stmt in raw_line.split(';') {
            let trimmed = stmt.trim();
            let rest = trimmed
                .strip_prefix("export ")
                .map(str::trim)
                .unwrap_or(trimmed);
            let Some((lhs, rhs)) = rest.split_once('=') else {
                continue;
            };
            if lhs.trim() != var {
                continue;
            }
            let val = rhs.trim().trim_matches(|c| c == '"' || c == '\'');
            let val_no_root = val
                .strip_prefix("${CPRX_ROOT}")
                .or_else(|| val.strip_prefix("$CPRX_ROOT"))
                .unwrap_or(val);
            if exact_end {
                if val_no_root == vault_path {
                    return true;
                }
            } else if val_no_root.starts_with(vault_path)
                && val_no_root[vault_path.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn validate_cprxd_hook_script(
    report: &mut AuditReport,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    archive_label: &str,
    canonical_vault: &str,
    retired_vault: &str,
) {
    if symlinks.contains_key(CPRXD_HOOK_PATH) {
        report.fail(format!(
            "{archive_label}:/{CPRXD_HOOK_PATH} must be a regular file, not a symlink (init skips symlinked hooks)"
        ));
        return;
    }
    let Some(bytes) = files.get(CPRXD_HOOK_PATH) else {
        return;
    };
    let src = format!("{archive_label}:/{CPRXD_HOOK_PATH}");
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            report.fail(format!("{src}: invalid UTF-8 ({e})"));
            return;
        }
    };
    let active_lines: Vec<&str> = text
        .lines()
        .filter(|ln| !ln.trim_start().starts_with('#'))
        .collect();
    let active = active_lines.join("\n");
    let mut errs = Vec::new();

    if has_vault_assignment(&active, "STATE_DIR", retired_vault, false) {
        errs.push(format!(
            "assigns STATE_DIR to unpersisted {retired_vault} (wipes CarPlay HAP pairings on cold reboot)"
        ));
    }
    if active_lines.iter().any(|ln| {
        (ln.contains("CPRX_HOMEKIT=") || ln.contains("CPRX_BT_CACHE="))
            && ln.contains(retired_vault)
    }) {
        errs.push(format!(
            "points CPRX_HOMEKIT or CPRX_BT_CACHE into unpersisted {retired_vault}"
        ));
    }
    if active_lines
        .iter()
        .any(|ln| ln.contains("mkdir") && ln.contains(retired_vault))
    {
        errs.push(format!("creates unpersisted {retired_vault} directory"));
    }

    let direct_vault_hk = has_vault_assignment(
        &active,
        "CPRX_HOMEKIT",
        &format!("{canonical_vault}/homekit.bin"),
        true,
    );
    let state_dir_vault = has_vault_assignment(&active, "STATE_DIR", canonical_vault, true);
    let state_dir_hk = active_lines.iter().any(|ln| {
        ln.contains("export")
            && ln.contains("CPRX_HOMEKIT=")
            && (ln.contains("${STATE_DIR}/homekit.bin") || ln.contains("$STATE_DIR/homekit.bin"))
    });
    if !(direct_vault_hk || (state_dir_vault && state_dir_hk)) {
        errs.push(format!(
            "CPRX_HOMEKIT must point inside vaulted {canonical_vault} (matching init and mzd-persist)"
        ));
    }

    if !active_lines
        .iter()
        .any(|ln| ln.contains("export") && ln.contains("CPRX_NAME="))
    {
        errs.push(
            "missing `export CPRX_NAME=...` to sync AirPlay /info & BlueZ alias with mzdd"
                .to_string(),
        );
    }

    let mut saw_else = false;
    for ln in &active_lines {
        let t = ln.trim();
        if saw_else && t == "exit 0" {
            errs.push(
                "silently exits 0 on missing/symlinked cprxd binary (must fail loudly)".to_string(),
            );
            break;
        }
        saw_else = t == "else";
    }

    if errs.is_empty() {
        report.ok(format!(
            "{src}: verified vaulted CarPlay state dir ({canonical_vault}), CPRX_NAME sync & fail-loudly binary check"
        ));
    } else {
        report.fail(format!(
            "{src}: invalid cprxd service hook: {}",
            errs.join("; ")
        ));
    }
}

pub(crate) fn validate_mesa_shader_cache(
    report: &mut AuditReport,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    mesa_drivers: &BTreeSet<String>,
    archive_label: &str,
) {
    if mesa_drivers.is_empty() {
        return;
    }
    let drv_desc = mesa_drivers.iter().cloned().collect::<Vec<_>>().join(", ");
    let symlink_hits: Vec<String> = MESA_PROFILE_PATHS
        .iter()
        .filter(|&&p| symlinks.contains_key(p))
        .map(|p| format!("/{p}"))
        .collect();
    if !symlink_hits.is_empty() {
        report.fail(format!(
            "{archive_label}: Mesa profile {} must be a regular file, not a symlink (drivers: {drv_desc})",
            symlink_hits.join(", ")
        ));
        return;
    }
    let present: Vec<&str> = MESA_PROFILE_PATHS
        .iter()
        .copied()
        .filter(|p| files.contains_key(*p))
        .collect();
    if present.is_empty() {
        report.fail(format!(
            "{archive_label}: Mesa driver(s) present ({drv_desc}) but /usr/share/{{mzd,greenlight}}/mesa-profile.txt is missing (refuses stale/unverified Mesa without shader_cache=enabled)"
        ));
        return;
    }
    for prof_path in present {
        let src = format!("{archive_label}:/{prof_path}");
        let text = match std::str::from_utf8(&files[prof_path]) {
            Ok(t) => t,
            Err(e) => {
                report.fail(format!("{src}: invalid UTF-8 in mesa-profile.txt ({e})"));
                continue;
            }
        };
        let mut sc_vals = Vec::new();
        let mut ver_vals = Vec::new();
        for raw_ln in text.lines() {
            let ln = raw_ln.trim_end_matches('\r');
            if let Some(v) = ln.strip_prefix("shader_cache=") {
                sc_vals.push(v);
            } else if let Some(v) = ln.strip_prefix("mesa_ver=") {
                ver_vals.push(v);
            }
        }
        let mut errs = Vec::new();
        if sc_vals.len() != 1 || sc_vals[0] != "enabled" {
            let got = if sc_vals.len() == 1 {
                sc_vals[0].to_string()
            } else if sc_vals.is_empty() {
                "<missing>".to_string()
            } else {
                format!("{sc_vals:?}")
            };
            errs.push(format!("shader_cache={got} (must be exactly 'enabled')"));
        }
        let ver_str = ver_vals.last().copied().unwrap_or("unknown");
        for v in ver_vals {
            if v == "22.3" || v.starts_with("22.3.") {
                errs.push(format!(
                    "stale mesa_ver={v} (Mesa 22.3.x lacks verified etnaviv disk shader cache; require 24.0.9+)"
                ));
            }
        }
        if errs.is_empty() {
            report.ok(format!(
                "{src}: verified Mesa {ver_str} shader_cache=enabled (drivers: {drv_desc})"
            ));
        } else {
            report.fail(format!(
                "{src}: failed Mesa shader-cache gate ({}; drivers: {drv_desc})",
                errs.join("; ")
            ));
        }
    }
}

pub(crate) fn resolve_cprxd_candidates(
    report: &mut AuditReport,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    archive_label: &str,
) -> Vec<(String, Vec<u8>)> {
    let mut resolved = Vec::new();
    let mut seen = BTreeSet::new();
    for &cpath in CPRXD_CANONICAL_PATHS {
        if let Some(blob) = files.get(cpath) {
            resolved.push((format!("{archive_label}:/{cpath}"), blob.clone()));
            seen.insert(cpath.to_string());
        } else if symlinks.contains_key(cpath) {
            let mut cur = cpath.to_string();
            let mut hops = 0usize;
            while let Some(tgt) = symlinks.get(&cur) {
                if hops >= 8 {
                    break;
                }
                let Some(next) = resolve_archive_link_target(&cur, tgt) else {
                    break;
                };
                cur = next;
                hops += 1;
            }
            if let Some(blob) = files.get(&cur) {
                resolved.push((format!("{archive_label}:/{cpath} -> /{cur}"), blob.clone()));
                seen.insert(cur);
            } else {
                report.fail(format!(
                    "{archive_label}:/{cpath} is a dangling symlink -> `{}`",
                    symlinks[cpath]
                ));
            }
        }
    }
    for (path, blob) in files {
        if !seen.contains(path) && is_cprxd_path(path, blob) {
            resolved.push((format!("{archive_label}:/{path}"), blob.clone()));
        }
    }
    resolved
}

pub(crate) fn record_member_receipts(
    report: &mut AuditReport,
    files: &BTreeMap<String, Vec<u8>>,
    strict_consumer: bool,
) {
    for &member in RECEIPT_MEMBER_PATHS {
        if let Some(blob) = files.get(member) {
            report
                .receipts
                .entry(member.to_string())
                .or_insert_with(|| sha256_hex(blob));
        }
    }
    if strict_consumer {
        for guest_bin in ["bin/mzd-guest", "usr/bin/greenlightd"] {
            if let Some(blob) = files.get(guest_bin)
                && blob.starts_with(b"\x7fELF")
            {
                let rep = check_elf_bytes(blob, GlibcVersion(2, 34, 0));
                if !rep.is_ok() {
                    report.fail(format!(
                        "{guest_bin}: failed ARMv7 guest ELF ABI check: {}",
                        rep.violations.join("; ")
                    ));
                }
            }
        }
    }
}

type DriMeta = (usize, u32, u32, u32, u32, u32, usize);

/// Inspect an initramfs archive (single-frame or multi-frame Zstd, gzip, LZ4-legacy, or raw CPIO).
pub(crate) fn inspect_initramfs_file(
    report: &mut AuditReport,
    ir_path: &Path,
    rel_label: &str,
    canonical_vault: &str,
    retired_vault: &str,
    is_slot: bool,
    strict_consumer: bool,
) -> usize {
    let raw = match read_regular_no_symlink(ir_path, MAX_INITRAMFS_READ_BYTES) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("{rel_label}: unreadable initramfs: {e}"));
            return 0;
        }
    };
    let (_, cpio_bytes) = match decompress_initramfs_bounded(&raw, MAX_DECOMPRESSED_BYTES) {
        Ok(v) => v,
        Err(e) => {
            report.fail(format!("{rel_label}: {e}"));
            return 0;
        }
    };
    let entries = match parse_newc_cpio_stream(&cpio_bytes) {
        Ok(e) => e,
        Err(e) => {
            report.fail(format!("{rel_label}: {e}"));
            return 0;
        }
    };

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut mesa_drivers: BTreeSet<String> = BTreeSet::new();
    let mut seen_per_stream: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut inode_payloads: BTreeMap<(usize, u32, u32, u32), Vec<usize>> = BTreeMap::new();
    let mut inode_blobs: BTreeMap<(usize, u32, u32, u32), Vec<u8>> = BTreeMap::new();
    let mut file_hkey: BTreeMap<String, (usize, u32, u32, u32)> = BTreeMap::new();
    let mut dri_entries: BTreeMap<String, DriMeta> = BTreeMap::new();

    for (stream_idx, entry) in entries {
        let norm = normalize_cpio_path(&entry.raw_name);
        if norm.is_empty() || norm == "." {
            continue;
        }
        if !seen_per_stream
            .entry(stream_idx)
            .or_default()
            .insert(norm.clone())
        {
            report.fail(format!(
                "{rel_label}: duplicate CPIO entry `{norm}` inside stream {stream_idx}"
            ));
        }
        let ftype = entry.mode & 0o170000;
        let hkey = (stream_idx, entry.devmajor, entry.devminor, entry.ino);
        if ftype == 0o100000 && entry.nlink >= 2 {
            inode_payloads
                .entry(hkey)
                .or_default()
                .push(entry.data.len());
            if !entry.data.is_empty() {
                inode_blobs.insert(hkey, entry.data.clone());
            }
            file_hkey.insert(norm.clone(), hkey);
        } else {
            file_hkey.remove(&norm);
        }
        if DRI_PAIR.contains(&norm.as_str()) {
            dri_entries.insert(
                norm.clone(),
                (
                    stream_idx,
                    ftype,
                    entry.devmajor,
                    entry.devminor,
                    entry.ino,
                    entry.nlink,
                    entry.data.len(),
                ),
            );
        }
        if matches!(ftype, 0o100000 | 0o120000) && is_mesa_driver_path(&norm) {
            mesa_drivers.insert(norm.clone());
        }
        if ftype == 0o100000 {
            files.insert(norm.clone(), entry.data);
            symlinks.remove(&norm);
        } else if ftype == 0o120000 {
            symlinks.insert(
                norm.clone(),
                String::from_utf8_lossy(&entry.data).into_owned(),
            );
            files.remove(&norm);
        }
    }

    // Propagate shared payload to earlier 0-byte siblings of GNU cpio hardlink groups.
    for (norm, hkey) in &file_hkey {
        if let Some(cur) = files.get_mut(norm)
            && cur.is_empty()
            && let Some(blob) = inode_blobs.get(hkey)
        {
            *cur = blob.clone();
        }
    }

    verify_cpio_dri_hardlink(report, rel_label, &dri_entries, &inode_payloads);
    if !is_slot {
        verify_radio_nvs(report, &files, &symlinks, rel_label);
    }
    validate_cprxd_hook_script(
        report,
        &files,
        &symlinks,
        rel_label,
        canonical_vault,
        retired_vault,
    );
    validate_mesa_shader_cache(report, &files, &symlinks, &mesa_drivers, rel_label);
    if !is_slot {
        record_member_receipts(report, &files, strict_consumer);
    }
    let candidates = resolve_cprxd_candidates(report, &files, &symlinks, rel_label);
    for (desc, blob) in &candidates {
        validate_cprxd_binary(report, blob, desc);
    }
    candidates.len()
}

fn verify_cpio_dri_hardlink(
    report: &mut AuditReport,
    rel_label: &str,
    dri: &BTreeMap<String, DriMeta>,
    inode_payloads: &BTreeMap<(usize, u32, u32, u32), Vec<usize>>,
) {
    let (Some(&e0), Some(&e1)) = (dri.get(DRI_PAIR[0]), dri.get(DRI_PAIR[1])) else {
        return;
    };
    let (s0, ft0, maj0, min0, ino0, nlink0, sz0) = e0;
    let (s1, ft1, maj1, min1, ino1, nlink1, sz1) = e1;
    if ft0 == 0o100000 && ft1 == 0o100000 {
        let hkey = (s0, maj0, min0, ino0);
        if hkey != (s1, maj1, min1, ino1) || nlink0 < 2 || nlink1 < 2 {
            report.fail(format!(
                "{rel_label}: Mesa DRI hardlink broken in initramfs (distinct inodes/nlink)"
            ));
            return;
        }
        let group_sizes = inode_payloads
            .get(&hkey)
            .cloned()
            .unwrap_or_else(|| vec![sz0, sz1]);
        let non_empty = group_sizes.iter().filter(|&&sz| sz > 0).count();
        if non_empty != 1 {
            report.fail(format!(
                "{rel_label}: Mesa DRI hardlink payload invalid in initramfs (expected 1 non-empty copy across {} members, got {:?})",
                group_sizes.len(),
                group_sizes
            ));
            return;
        }
        let payload_sz = group_sizes.iter().copied().max().unwrap_or(0);
        report.ok(format!(
            "{rel_label}: Mesa DRI 1-inode hardlink preserved (stream={s0} ino={ino0} nlink={nlink0} members={} payload={payload_sz}B)",
            group_sizes.len()
        ));
    } else if (ft0 == 0o100000 && ft1 == 0o120000) || (ft0 == 0o120000 && ft1 == 0o100000) {
        let reg_sz = if ft0 == 0o100000 { sz0 } else { sz1 };
        if reg_sz == 0 {
            report.fail(format!(
                "{rel_label}: Mesa DRI symlink pair has empty regular target"
            ));
        } else {
            report.ok(format!(
                "{rel_label}: Mesa DRI symlink dedup preserved ({reg_sz}B)"
            ));
        }
    } else {
        report.fail(format!(
            "{rel_label}: unexpected Mesa DRI entry types (0o{ft0:o}, 0o{ft1:o})"
        ));
    }
}

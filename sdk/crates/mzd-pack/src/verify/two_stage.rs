// SPDX-License-Identifier: GPL-3.0-or-later
//! Two-Stage Stage 1 (`MZD1`), Stage 2 overlay, `slot_initramfs`, and WL128x NVS verifiers.

#![forbid(unsafe_code)]

use super::paths::{
    AuditReport, MAX_DECOMPRESSED_BYTES, MZD1_MIN_ABI_VER, SLOT_INITRAMFS_REQUIRED_FIRMWARE,
    WL128X_FW_MR, WL128X_FW_SR, WL128X_NVS, WL128X_NVS_BYTES,
};
use crate::cpio_merge::{normalize_cpio_path, parse_newc_cpio_stream};
use crate::elf::check_static_musl_elf_bytes;
use crate::lz4_legacy::{LZ4_LEGACY_MAGIC, decompress_initramfs_bounded};
use crate::{MAX_SLOT_INITRAMFS_BYTES, MAX_STAGE2_OVERLAY_BYTES};
use mzd_boot_layout::mzd1::{MZD1_MAX_BYTES, parse_and_verify_mzd1};
use option_a2_ffx00::gzip::decompress_gzip_bounded;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub(crate) fn resolve_archive_link_target(src_path: &str, raw_target: &str) -> Option<String> {
    let combined = if raw_target.starts_with('/') {
        raw_target.to_string()
    } else {
        let dir = src_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if dir.is_empty() {
            raw_target.to_string()
        } else {
            format!("{dir}/{raw_target}")
        }
    };
    let norm = normalize_cpio_path(&combined);
    if norm.is_empty() || norm == "." {
        None
    } else {
        Some(norm)
    }
}

pub(crate) fn verify_mzd1_stage1_file(report: &mut AuditReport, path: &Path, label: &str) {
    let data = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("{label}: unreadable MZD1 image: {e}"));
            return;
        }
    };
    if data.len() > MZD1_MAX_BYTES {
        report.fail(format!(
            "{label}: MZD1 size {} B exceeds {MZD1_MAX_BYTES}",
            data.len()
        ));
        return;
    }
    match parse_and_verify_mzd1(&data) {
        Err(e) => report.fail(format!("{label}: {e}")),
        Ok(hdr) => {
            if hdr.abi_ver < MZD1_MIN_ABI_VER {
                report.fail(format!(
                    "{label}: MZD1 abi_ver={} < {MZD1_MIN_ABI_VER} (Single-Slot MZB1 v2 Stage 1 required)",
                    hdr.abi_ver
                ));
                return;
            }
            report.ok(format!(
                "{label}: valid MZD1 Stage 1 v{} (abi={}, {} B, header+payload CRC-32 verified)",
                hdr.semver_string(),
                hdr.abi_ver,
                data.len()
            ));
        }
    }
}

pub(crate) fn verify_stage2_overlay_file(report: &mut AuditReport, path: &Path, label: &str) {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("{label}: unreadable stage2_overlay: {e}"));
            return;
        }
    };
    let sz = raw.len();
    if !(16..=MAX_STAGE2_OVERLAY_BYTES).contains(&sz) {
        report.fail(format!(
            "{label}: stage2_overlay size {sz} B outside [16, {MAX_STAGE2_OVERLAY_BYTES}]"
        ));
        return;
    }
    let cpio_bytes = if raw.starts_with(&[0x1F, 0x8B]) {
        match decompress_gzip_bounded(&raw, MAX_DECOMPRESSED_BYTES) {
            Ok(b) => b,
            Err(e) => {
                report.fail(format!(
                    "{label}: stage2_overlay gzip decompression failed: {e}"
                ));
                return;
            }
        }
    } else if raw.starts_with(b"070701") || raw.starts_with(b"070702") {
        raw
    } else {
        report.fail(format!(
            "{label}: stage2_overlay must be gzip or SVR4 newc CPIO"
        ));
        return;
    };

    let entries = match parse_newc_cpio_stream(&cpio_bytes) {
        Ok(e) => e,
        Err(e) => {
            report.fail(format!("{label}: {e}"));
            return;
        }
    };

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    for (_, entry) in entries {
        let norm = normalize_cpio_path(&entry.raw_name);
        if norm != "mzd-boot" && norm != "bin/mzd-carrier" {
            continue;
        }
        let ftype = entry.mode & 0o170000;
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

    if symlinks.contains_key("mzd-boot") {
        report.fail(format!(
            "{label}:/mzd-boot must be a regular static ARMv7 musl ELF, not a symlink"
        ));
        return;
    }
    let Some(mzd_boot_bytes) = files.get("mzd-boot") else {
        report.fail(format!(
            "{label}: stage2_overlay missing required `/mzd-boot` PID-1 binary"
        ));
        return;
    };
    let rep = check_static_musl_elf_bytes(mzd_boot_bytes, &format!("{label}:/mzd-boot"));
    if !rep.is_ok() {
        report.fail(format!(
            "{label}:/mzd-boot failed stripped static ARMv7 musl ELF check: {}",
            rep.violations.join("; ")
        ));
        return;
    }
    if symlinks.contains_key("bin/mzd-carrier") {
        report.fail(format!(
            "{label}:/bin/mzd-carrier must be a regular static ARMv7 musl ELF, not a symlink"
        ));
        return;
    }
    if let Some(car_bytes) = files.get("bin/mzd-carrier") {
        let crep = check_static_musl_elf_bytes(car_bytes, &format!("{label}:/bin/mzd-carrier"));
        if !crep.is_ok() {
            report.fail(format!(
                "{label}:/bin/mzd-carrier failed stripped static ARMv7 musl ELF check: {}",
                crep.violations.join("; ")
            ));
            return;
        }
    }
    report.ok(format!(
        "{label}: verified Stage 2 overlay ({sz} B <= 12 MiB, /mzd-boot static musl verified)"
    ));
}

pub(crate) fn verify_slot_initramfs_file(report: &mut AuditReport, path: &Path, label: &str) {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("{label}: unreadable slot_initramfs: {e}"));
            return;
        }
    };
    let sz = raw.len();
    if !(16..=MAX_SLOT_INITRAMFS_BYTES).contains(&sz) {
        report.fail(format!(
            "{label}: slot_initramfs size {sz} B outside [16, {MAX_SLOT_INITRAMFS_BYTES}]"
        ));
        return;
    }
    let valid_magic = raw.starts_with(&LZ4_LEGACY_MAGIC)
        || raw.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || raw.starts_with(&[0x1F, 0x8B])
        || raw.starts_with(b"070701")
        || raw.starts_with(b"070702");
    if !valid_magic {
        report.fail(format!(
            "{label}: slot_initramfs bad archive magic (expected lz4-legacy, zstd, gzip, or uncompressed newc CPIO; xz is unsupported by Stage 1)"
        ));
        return;
    }

    let (_, cpio_bytes) = match decompress_initramfs_bounded(&raw, MAX_DECOMPRESSED_BYTES) {
        Ok(v) => v,
        Err(e) => {
            report.fail(format!("{label}: {e}"));
            return;
        }
    };
    let entries = match parse_newc_cpio_stream(&cpio_bytes) {
        Ok(e) => e,
        Err(e) => {
            report.fail(format!("{label}: {e}"));
            return;
        }
    };

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    for (_, entry) in entries {
        let norm = normalize_cpio_path(&entry.raw_name);
        if norm != "init" && !norm.starts_with("lib/firmware/") {
            continue;
        }
        let ftype = entry.mode & 0o170000;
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

    if symlinks.contains_key("init") {
        report.fail(format!("{label}:/init must not be a symlink"));
        return;
    }
    let Some(init_bytes) = files.get("init").filter(|b| !b.is_empty()) else {
        report.fail(format!(
            "{label}: missing or empty /init inside slot_initramfs"
        ));
        return;
    };
    if init_bytes.starts_with(b"\x7fELF") {
        let rep = check_static_musl_elf_bytes(init_bytes, &format!("{label}:/init"));
        if !rep.is_ok() {
            report.fail(format!(
                "{label}:/init failed stripped static ARMv7 musl ELF check: {}",
                rep.violations.join("; ")
            ));
            return;
        }
    }

    let missing_or_bad = firmware_errors(&files, &symlinks, SLOT_INITRAMFS_REQUIRED_FIRMWARE);
    if !missing_or_bad.is_empty() {
        report.fail(format!(
            "{label}: slot_initramfs missing/invalid required early-probe firmware {}",
            missing_or_bad.join(", ")
        ));
        return;
    }
    report.ok(format!(
        "{label}: verified Stage 1 slot_initramfs ({sz} B, valid archive + {}/{} required early-probe /lib/firmware/ blobs)",
        SLOT_INITRAMFS_REQUIRED_FIRMWARE.len(),
        SLOT_INITRAMFS_REQUIRED_FIRMWARE.len()
    ));
}

pub(crate) fn verify_radio_nvs(
    report: &mut AuditReport,
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    label: &str,
) {
    if [WL128X_NVS, WL128X_FW_SR, WL128X_FW_MR]
        .iter()
        .any(|&p| files.contains_key(p) || symlinks.contains_key(p))
    {
        for err in firmware_errors(files, symlinks, &[WL128X_NVS]) {
            report.fail(format!("{label}: {err}"));
        }
    }
}

pub(crate) fn firmware_errors(
    files: &BTreeMap<String, Vec<u8>>,
    symlinks: &BTreeMap<String, String>,
    required: &[&str],
) -> Vec<String> {
    let mut errs = Vec::new();
    for &req in required {
        let mut cur = req.to_string();
        let mut hops = 0usize;
        let mut seen = BTreeSet::new();
        let mut broken = false;
        while symlinks.contains_key(&cur) && hops < 8 {
            if !seen.insert(cur.clone()) {
                errs.push(format!("/{req} (symlink cycle)"));
                broken = true;
                break;
            }
            let tgt = &symlinks[&cur];
            let next = resolve_archive_link_target(&cur, tgt);
            if !next
                .as_deref()
                .is_some_and(|p| p.starts_with("lib/firmware/"))
            {
                errs.push(format!("/{req} (symlink escapes /lib/firmware/: `{tgt}`)"));
                broken = true;
                break;
            }
            cur = next.unwrap();
            hops += 1;
        }
        if broken {
            continue;
        }
        if symlinks.contains_key(&cur) {
            errs.push(format!("/{req} (symlink chain > 8 hops)"));
        } else if let Some(blob) = files.get(&cur) {
            if blob.is_empty() {
                errs.push(format!("/{req} (empty 0-byte firmware blob)"));
            } else if req == WL128X_NVS && blob.len() != WL128X_NVS_BYTES {
                errs.push(format!(
                    "/{req} resolves to /{cur} ({} bytes, expected {WL128X_NVS_BYTES})",
                    blob.len()
                ));
            }
        } else if let Some(tgt) = symlinks.get(req) {
            errs.push(format!("/{req} (dangling symlink -> `{tgt}`)"));
        } else {
            errs.push(format!("/{req} (missing)"));
        }
    }
    errs
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! USTAR/PAX `rootfs.tar` scanner for Stage 5 consumer USB stick verification.

#![forbid(unsafe_code)]

use super::archive_audit::{
    DRI_PAIR, MESA_PROFILE_PATHS, is_mesa_driver_path, record_member_receipts,
    resolve_cprxd_candidates, validate_cprxd_binary, validate_cprxd_hook_script,
    validate_mesa_shader_cache,
};
use super::paths::{
    AuditReport, MAX_ARCHIVE_MEMBER_BYTES, MAX_DECOMPRESSED_BYTES, MAX_MESA_PROFILE_BYTES,
};
use super::two_stage::verify_radio_nvs;
use crate::cpio_merge::normalize_cpio_path;
use crate::read_regular_no_symlink;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn parse_tar_octal(field: &[u8]) -> Result<usize, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "invalid UTF-8 in tar octal field")?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8).map_err(|_| format!("invalid tar octal `{s}`"))
}

fn parse_tar_str(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_pax_kv(data: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let needle = format!("{key}=");
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ')
            && let Some(val) = kv.strip_prefix(&needle)
        {
            return Some(val.to_string());
        }
    }
    None
}

fn walk_ustar_archive(
    raw: &[u8],
    files: &mut BTreeMap<String, Vec<u8>>,
    symlinks: &mut BTreeMap<String, String>,
    hardlinks: &mut BTreeMap<String, String>,
    mesa_drivers: &mut BTreeSet<String>,
    dri_kinds: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;
    while pos + 512 <= raw.len() {
        let hdr = &raw[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = parse_tar_str(&hdr[0..100]);
        let size = parse_tar_octal(&hdr[124..136])?;
        let typeflag = hdr[156];
        let linkname = parse_tar_str(&hdr[157..257]);
        let prefix = parse_tar_str(&hdr[345..500]);

        let padded = (size + 511) & !511;
        let payload_end = pos.checked_add(size).ok_or("tar payload overflow")?;
        let next_pos = pos.checked_add(padded).ok_or("tar next_pos overflow")?;
        if next_pos > raw.len() {
            return Err("truncated tar entry payload".to_string());
        }
        let payload = &raw[pos..payload_end];
        pos = next_pos;

        if typeflag == b'x' {
            pax_path = parse_pax_kv(payload, "path");
            pax_link = parse_pax_kv(payload, "linkpath");
            continue;
        }
        if typeflag == b'L' {
            gnu_long_name = Some(
                String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string(),
            );
            continue;
        }
        if typeflag == b'K' {
            gnu_long_link = Some(
                String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string(),
            );
            continue;
        }
        if typeflag == b'g' || typeflag == b'5' {
            pax_path = None;
            pax_link = None;
            gnu_long_name = None;
            gnu_long_link = None;
            continue;
        }
        let full = pax_path
            .take()
            .or_else(|| gnu_long_name.take())
            .unwrap_or_else(|| {
                if !prefix.is_empty() {
                    format!("{prefix}/{name}")
                } else {
                    name
                }
            });
        let eff_link = pax_link
            .take()
            .or_else(|| gnu_long_link.take())
            .unwrap_or(linkname);
        let norm = normalize_cpio_path(&full);
        if norm.is_empty() || norm == "." {
            continue;
        }
        if is_mesa_driver_path(&norm) && matches!(typeflag, 0 | b'0' | b'1' | b'2') {
            mesa_drivers.insert(norm.clone());
        }
        match typeflag {
            0 | b'0' => {
                if DRI_PAIR.contains(&norm.as_str()) {
                    dri_kinds.insert(norm.clone(), "reg".to_string());
                }
                let cap = if MESA_PROFILE_PATHS.contains(&norm.as_str()) {
                    MAX_MESA_PROFILE_BYTES
                } else {
                    MAX_ARCHIVE_MEMBER_BYTES
                };
                if size > cap {
                    return Err(format!("/{norm} exceeds max archive member size cap"));
                }
                files.insert(norm.clone(), payload.to_vec());
                symlinks.remove(&norm);
            }
            b'2' => {
                if DRI_PAIR.contains(&norm.as_str()) {
                    dri_kinds.insert(norm.clone(), format!("sym->{eff_link}"));
                }
                symlinks.insert(norm.clone(), eff_link);
                files.remove(&norm);
            }
            b'1' => {
                let tgt = normalize_cpio_path(&eff_link);
                if DRI_PAIR.contains(&norm.as_str()) {
                    dri_kinds.insert(norm.clone(), format!("lnk->{tgt}"));
                }
                hardlinks.insert(norm, tgt);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Inspect a `rootfs.tar` / `boot/rootfs.tar` archive (regular files, symlinks, hardlinks).
pub(crate) fn inspect_rootfs_tar(
    report: &mut AuditReport,
    tar_path: &Path,
    rel_label: &str,
    canonical_vault: &str,
    retired_vault: &str,
    strict_consumer: bool,
) -> usize {
    let raw = match read_regular_no_symlink(tar_path, MAX_DECOMPRESSED_BYTES) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("{rel_label}: unreadable tar archive: {e}"));
            return 0;
        }
    };
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut hardlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut mesa_drivers: BTreeSet<String> = BTreeSet::new();
    let mut dri_kinds: BTreeMap<String, String> = BTreeMap::new();

    if let Err(e) = walk_ustar_archive(
        &raw,
        &mut files,
        &mut symlinks,
        &mut hardlinks,
        &mut mesa_drivers,
        &mut dri_kinds,
    ) {
        report.fail(format!("{rel_label}: failed to parse tar archive: {e}"));
        return 0;
    }

    for (hpath, tgt) in &hardlinks {
        if let Some(data) = files.get(tgt).cloned() {
            files.insert(hpath.clone(), data);
        } else {
            report.fail(format!(
                "{rel_label}:/{hpath} hardlink target `/{tgt}` missing in archive"
            ));
        }
    }

    if dri_kinds.contains_key(DRI_PAIR[0])
        && dri_kinds.contains_key(DRI_PAIR[1])
        && dri_kinds[DRI_PAIR[0]] == "reg"
        && dri_kinds[DRI_PAIR[1]] == "reg"
    {
        report.fail(format!(
            "{rel_label}: Mesa DRI hardlink broken in rootfs.tar (both emitted as full regular files)"
        ));
    }

    verify_radio_nvs(report, &files, &symlinks, rel_label);
    validate_cprxd_hook_script(
        report,
        &files,
        &symlinks,
        rel_label,
        canonical_vault,
        retired_vault,
    );
    validate_mesa_shader_cache(report, &files, &symlinks, &mesa_drivers, rel_label);
    record_member_receipts(report, &files, strict_consumer);
    let candidates = resolve_cprxd_candidates(report, &files, &symlinks, rel_label);
    for (desc, blob) in &candidates {
        validate_cprxd_binary(report, blob, desc);
    }
    candidates.len()
}

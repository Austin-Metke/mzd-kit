// SPDX-License-Identifier: GPL-3.0-or-later
//! Base archive loader for `mzd-pack slot-initramfs`: extracts `/bin/busybox`, applet symlinks,
//! and `/lib/firmware/**` from CPIO (`lz4-legacy`/`zstd`/`gzip`/raw) or USTAR/PAX/GNU tarballs
//! (including symlinks and hardlinks, detected by both extension and magic).

#![forbid(unsafe_code)]

use crate::cpio_merge::{normalize_cpio_path, parse_newc_cpio_stream};
use crate::lz4_legacy::{
    LZ4_LEGACY_MAGIC, decompress_gzip_with_trailing_cpio_bounded, decompress_initramfs_bounded,
    decompress_zstd_bounded,
};
use crate::{PackError, read_regular_no_symlink};
use std::collections::BTreeMap;
use std::path::Path;

const MAX_DECOMP_BYTES: usize = 512 * 1024 * 1024;

pub(crate) fn want_slot_rel(rel: &str) -> bool {
    rel == "bin/busybox"
        || (rel.starts_with("bin/") && !rel[4..].contains('/'))
        || rel.starts_with("lib/firmware/")
}

fn parse_tar_octal_slot(field: &[u8]) -> Result<usize, PackError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| PackError::Integrity("invalid UTF-8 in tar octal field".to_string()))?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s, 8)
        .map_err(|_| PackError::Integrity(format!("invalid tar octal `{s}`")))
}

fn parse_tar_str_slot(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn parse_pax_kv_slot(data: &[u8], key: &str) -> Option<String> {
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

fn load_base_tar_slot_entries(
    tar_bytes: &[u8],
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &mut BTreeMap<String, String>,
) -> Result<(), PackError> {
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_link: Option<String> = None;
    let mut gnu_long_name: Option<String> = None;
    let mut gnu_long_link: Option<String> = None;
    let mut reg_by_path: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut hardlinks: Vec<(String, String)> = Vec::new();

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = parse_tar_str_slot(&hdr[0..100]);
        let mode = (parse_tar_octal_slot(&hdr[100..108])? as u32) & 0o777;
        let size = parse_tar_octal_slot(&hdr[124..136])?;
        let typeflag = hdr[156];
        let linkname = parse_tar_str_slot(&hdr[157..257]);
        let prefix = parse_tar_str_slot(&hdr[345..500]);

        let padded = size
            .checked_add(511)
            .ok_or_else(|| PackError::Integrity("tar entry size overflow".to_string()))?
            & !511;
        let payload_end = pos
            .checked_add(size)
            .ok_or_else(|| PackError::Integrity("tar payload offset overflow".to_string()))?;
        let next_pos = pos
            .checked_add(padded)
            .ok_or_else(|| PackError::Integrity("tar padded offset overflow".to_string()))?;
        if next_pos > tar_bytes.len() {
            return Err(PackError::Integrity(
                "truncated tar entry payload".to_string(),
            ));
        }
        let payload = &tar_bytes[pos..payload_end];
        pos = next_pos;

        match typeflag {
            b'x' => {
                pax_path = parse_pax_kv_slot(payload, "path");
                pax_link = parse_pax_kv_slot(payload, "linkpath");
                continue;
            }
            b'L' => {
                gnu_long_name = Some(
                    String::from_utf8_lossy(payload)
                        .trim_end_matches('\0')
                        .to_string(),
                );
                continue;
            }
            b'K' => {
                gnu_long_link = Some(
                    String::from_utf8_lossy(payload)
                        .trim_end_matches('\0')
                        .to_string(),
                );
                continue;
            }
            b'g' | b'5' => {
                pax_path = None;
                pax_link = None;
                gnu_long_name = None;
                gnu_long_link = None;
                continue;
            }
            _ => {}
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
        let rel = normalize_cpio_path(&full);
        if !want_slot_rel(&rel) && rel != "usr/bin/busybox" {
            continue;
        }
        match typeflag {
            0 | b'0' => {
                let perm = if mode != 0 { mode } else { 0o644 };
                reg_by_path.insert(rel.clone(), (perm, payload.to_vec()));
                if rel == "bin/busybox" || rel.starts_with("lib/firmware/") {
                    files.insert(rel.clone(), (perm, payload.to_vec()));
                    symlinks.remove(&rel);
                }
            }
            b'2' => {
                if (rel.starts_with("bin/") && eff_link == "busybox")
                    || rel.starts_with("lib/firmware/")
                {
                    symlinks.insert(rel.clone(), eff_link);
                    files.remove(&rel);
                }
            }
            b'1' => hardlinks.push((rel, normalize_cpio_path(&eff_link))),
            _ => {}
        }
    }

    apply_slot_tar_hardlinks(hardlinks, &reg_by_path, files, symlinks);
    Ok(())
}

fn apply_slot_tar_hardlinks(
    hardlinks: Vec<(String, String)>,
    reg_by_path: &BTreeMap<String, (u32, Vec<u8>)>,
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &mut BTreeMap<String, String>,
) {
    for (rel, tgt) in hardlinks {
        if rel.starts_with("bin/") && tgt == "bin/busybox" && rel != "bin/busybox" {
            symlinks.insert(rel.clone(), "busybox".to_string());
            files.remove(&rel);
        } else if (rel == "bin/busybox" || rel.starts_with("lib/firmware/"))
            && let Some(entry) = reg_by_path.get(&tgt).cloned()
        {
            files.insert(rel.clone(), entry);
            symlinks.remove(&rel);
        }
    }
}

fn looks_like_ustar(bytes: &[u8]) -> bool {
    bytes.len() >= 263 && &bytes[257..262] == b"ustar"
}

pub(crate) fn load_base_slot_entries(
    base_src: &Path,
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &mut BTreeMap<String, String>,
) -> Result<(), PackError> {
    let raw_src = read_regular_no_symlink(base_src, 128 * 1024 * 1024)?;
    let fname = base_src.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext_is_tar = fname.ends_with(".tar")
        || fname.ends_with(".tar.gz")
        || fname.ends_with(".tgz")
        || fname.ends_with(".tar.zst");

    let decomp_buf;
    let payload: &[u8] = if raw_src.starts_with(&LZ4_LEGACY_MAGIC) {
        decomp_buf = decompress_initramfs_bounded(&raw_src, MAX_DECOMP_BYTES)
            .map_err(PackError::Integrity)?
            .1;
        &decomp_buf
    } else if raw_src.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        decomp_buf =
            decompress_zstd_bounded(&raw_src, MAX_DECOMP_BYTES).map_err(PackError::Integrity)?;
        &decomp_buf
    } else if raw_src.starts_with(&[0x1F, 0x8B]) {
        decomp_buf = decompress_gzip_with_trailing_cpio_bounded(&raw_src, MAX_DECOMP_BYTES)
            .map_err(PackError::Integrity)?;
        &decomp_buf
    } else {
        &raw_src
    };

    if payload.starts_with(b"070701") || payload.starts_with(b"070702") {
        for (_, entry) in parse_newc_cpio_stream(payload)? {
            let rel = normalize_cpio_path(&entry.raw_name);
            if !want_slot_rel(&rel) {
                continue;
            }
            let ftype = entry.mode & 0o170000;
            if ftype == 0o100000 && (rel == "bin/busybox" || rel.starts_with("lib/firmware/")) {
                let perm = if (entry.mode & 0o777) != 0 {
                    entry.mode & 0o777
                } else {
                    0o644
                };
                files.insert(rel.clone(), (perm, entry.data));
                symlinks.remove(&rel);
            } else if ftype == 0o120000 {
                let tgt = std::str::from_utf8(&entry.data)
                    .map_err(|_| {
                        PackError::Integrity("non-UTF-8 symlink in base initramfs".to_string())
                    })?
                    .to_string();
                if (rel.starts_with("bin/") && tgt == "busybox") || rel.starts_with("lib/firmware/")
                {
                    symlinks.insert(rel.clone(), tgt);
                    files.remove(&rel);
                }
            }
        }
        return Ok(());
    }

    if ext_is_tar || looks_like_ustar(payload) {
        return load_base_tar_slot_entries(payload, files, symlinks);
    }

    Err(PackError::Integrity(format!(
        "unrecognized base-initramfs format (expected CPIO or USTAR tarball): {}",
        base_src.display()
    )))
}

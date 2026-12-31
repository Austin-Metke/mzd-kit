// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-pass byte-preserving SVR4 `070701` `newc` CPIO parser, deduplicating merge table,
//! Layer-1 / init override resolver, and deterministic single-frame Zstd/Gzip compressor.

#![forbid(unsafe_code)]

pub use crate::layer1_override::{
    ResolvedLayer1Overrides, patch_stage2_overlay_bytes, resolve_layer1_overrides,
};

use crate::PackError;
use crate::lz4_legacy::decompress_initramfs_bounded;
use crate::tar::{compress_gzip_deterministic, compress_zstd_level};
use std::collections::{BTreeMap, BTreeSet};

const CPIO_HEADER_LEN: usize = 110;
const CPIO_TRAILER: &str = "TRAILER!!!";
const MAX_DECOMPRESSED_CPIO_BYTES: usize = 512 * 1024 * 1024;

pub(crate) const RETIRED_INITRAMFS_PATHS: &[&str] = &["bin/option-a2-ffx00"];

/// Single SVR4 `newc` (`070701`/`070702`) CPIO archive entry preserving inode, device, and link metadata.
#[derive(Debug, Clone)]
pub struct RawCpioEntry {
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub check: u32,
    pub raw_name: String,
    pub data: Vec<u8>,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Normalize a CPIO member path (`./foo/bar` / `/foo/bar` -> `foo/bar`; root `.` -> `.`).
pub fn normalize_cpio_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    let s = s.trim_start_matches('/');
    if s.is_empty() || s == "." {
        return ".".to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn parse_hex8(slice: &[u8], off: usize) -> Result<u32, PackError> {
    let raw = slice
        .get(off..off + 8)
        .ok_or_else(|| PackError::Integrity(format!("truncated CPIO hex field at offset {off}")))?;
    let s = std::str::from_utf8(raw)
        .map_err(|_| PackError::Integrity(format!("non-ASCII CPIO header at offset {off}")))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| PackError::Integrity(format!("invalid CPIO hex `{s}` at offset {off}")))
}

/// Parse one or more concatenated SVR4 `070701`/`070702` CPIO streams into `(stream_idx, entry)` records.
pub fn parse_newc_cpio_stream(blob: &[u8]) -> Result<Vec<(usize, RawCpioEntry)>, PackError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let total = blob.len();
    let mut stream_idx = 0usize;
    let mut saw_any_trailer = false;

    while pos < total {
        while pos < total && blob[pos] == 0 {
            pos += 1;
        }
        if pos >= total {
            break;
        }
        let mut saw_trailer = false;
        while pos < total {
            if pos + CPIO_HEADER_LEN > total {
                return Err(PackError::Integrity(format!(
                    "truncated CPIO header at offset {pos}"
                )));
            }
            let magic = &blob[pos..pos + 6];
            if magic != b"070701" && magic != b"070702" {
                return Err(PackError::Integrity(format!(
                    "unsupported CPIO magic at offset {pos} (expected 070701/070702)"
                )));
            }
            let ino = parse_hex8(blob, pos + 6)?;
            let mode = parse_hex8(blob, pos + 14)?;
            let uid = parse_hex8(blob, pos + 22)?;
            let gid = parse_hex8(blob, pos + 30)?;
            let nlink = parse_hex8(blob, pos + 38)?;
            let mtime = parse_hex8(blob, pos + 46)?;
            let filesize = parse_hex8(blob, pos + 54)? as usize;
            let devmajor = parse_hex8(blob, pos + 62)?;
            let devminor = parse_hex8(blob, pos + 70)?;
            let rdevmajor = parse_hex8(blob, pos + 78)?;
            let rdevminor = parse_hex8(blob, pos + 86)?;
            let namesize = parse_hex8(blob, pos + 94)? as usize;
            let check = parse_hex8(blob, pos + 102)?;

            if namesize == 0 || namesize > 4096 {
                return Err(PackError::Integrity(format!(
                    "invalid CPIO namesize {namesize} at offset {pos}"
                )));
            }
            let name_start = pos + CPIO_HEADER_LEN;
            let name_end = name_start
                .checked_add(namesize)
                .ok_or_else(|| PackError::Integrity("CPIO name overflow".to_string()))?;
            if name_end > total {
                return Err(PackError::Integrity(format!(
                    "truncated CPIO filename at offset {pos}"
                )));
            }
            let name_bytes = &blob[name_start..name_end];
            if name_bytes.last() != Some(&0) {
                return Err(PackError::Integrity(format!(
                    "non-NUL-terminated CPIO filename at offset {pos}"
                )));
            }
            let raw_name =
                String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned();
            let data_start = pos + align4(CPIO_HEADER_LEN + namesize);
            let data_end = data_start
                .checked_add(filesize)
                .ok_or_else(|| PackError::Integrity("CPIO payload overflow".to_string()))?;
            if data_end > total {
                return Err(PackError::Integrity(format!(
                    "truncated CPIO payload for `{raw_name}` at offset {pos}"
                )));
            }
            let data = blob[data_start..data_end].to_vec();
            pos = data_start + align4(filesize);

            if raw_name == CPIO_TRAILER {
                saw_trailer = true;
                saw_any_trailer = true;
                stream_idx += 1;
                break;
            }
            out.push((
                stream_idx,
                RawCpioEntry {
                    ino,
                    mode,
                    uid,
                    gid,
                    nlink,
                    mtime,
                    devmajor,
                    devminor,
                    rdevmajor,
                    rdevminor,
                    check,
                    raw_name,
                    data,
                },
            ));
        }
        if !saw_trailer {
            return Err(PackError::Integrity(
                "CPIO stream missing TRAILER!!! record".to_string(),
            ));
        }
    }

    if !saw_any_trailer {
        return Err(PackError::Integrity(
            "empty CPIO stream missing TRAILER!!! record".to_string(),
        ));
    }
    Ok(out)
}

fn push_serialized_entry(out: &mut Vec<u8>, e: &RawCpioEntry) -> Result<(), PackError> {
    let name_bytes = e.raw_name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        e.ino,
        e.mode,
        e.uid,
        e.gid,
        e.nlink,
        e.mtime,
        e.data.len(),
        e.devmajor,
        e.devminor,
        e.rdevmajor,
        e.rdevminor,
        namesize,
        e.check
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);
    let pad_n = align4(out.len()) - out.len();
    out.resize(out.len() + pad_n, 0);
    out.extend_from_slice(&e.data);
    let pad_d = align4(e.data.len()) - e.data.len();
    out.resize(out.len() + pad_d, 0);
    Ok(())
}

/// Ordered, deduplicated CPIO archive builder that preserves base inodes, hardlinks, `/dev/*`
/// device nodes, and symlinks while supporting surgical in-place replacement and clean appends.
#[derive(Debug, Clone)]
pub struct CpioMergeTable {
    entries: Vec<RawCpioEntry>,
    index: BTreeMap<String, usize>,
    max_ino: u32,
    uses_dot_slash: bool,
}

fn detach_overridden_hardlink(
    entries: &mut [RawCpioEntry],
    replaced_idx: usize,
    old: RawCpioEntry,
) {
    if (old.mode & 0o170000) != 0o100000 || old.nlink < 2 {
        return;
    }
    let siblings: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|&(idx, e)| {
            idx != replaced_idx
                && (e.mode & 0o170000) == 0o100000
                && e.devmajor == old.devmajor
                && e.devminor == old.devminor
                && e.ino == old.ino
        })
        .map(|(idx, _)| idx)
        .collect();
    if siblings.is_empty() {
        return;
    }
    let any_has_data = siblings.iter().any(|&idx| !entries[idx].data.is_empty());
    if !old.data.is_empty()
        && !any_has_data
        && let Some(&last_idx) = siblings.last()
    {
        entries[last_idx].data = old.data;
    }
    let new_nlink = siblings.len() as u32;
    for idx in siblings {
        entries[idx].nlink = new_nlink;
    }
}

impl CpioMergeTable {
    /// Construct from a raw (possibly multi-member) SVR4 `newc` CPIO stream.
    /// Later members override earlier entries cleanly (matching Linux kernel initramfs unpack),
    /// remapping per-stream `(devmajor, devminor, ino)` into globally unique output inodes so
    /// distinct streams cannot collide and partial hardlink overrides preserve surviving siblings.
    pub fn from_raw_cpio(raw: &[u8]) -> Result<Self, PackError> {
        let parsed = parse_newc_cpio_stream(raw)?;
        let uses_dot_slash = parsed.iter().any(|(_, e)| e.raw_name.starts_with("./"));
        let mut table = Self {
            entries: Vec::with_capacity(parsed.len()),
            index: BTreeMap::new(),
            max_ino: 1,
            uses_dot_slash,
        };
        let mut next_ino: u32 = 1;
        let mut hardlink_ino_map: BTreeMap<(usize, u32, u32, u32), u32> = BTreeMap::new();
        let mut seen_in_stream: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for (stream_idx, mut entry) in parsed {
            let norm = normalize_cpio_path(&entry.raw_name);
            if !seen_in_stream
                .entry(stream_idx)
                .or_default()
                .insert(norm.clone())
            {
                return Err(PackError::Integrity(format!(
                    "input CPIO member {stream_idx} already contains duplicate entry `{norm}`"
                )));
            }
            let ftype = entry.mode & 0o170000;
            let mapped_ino = if ftype != 0o040000 && entry.nlink >= 2 {
                *hardlink_ino_map
                    .entry((stream_idx, entry.devmajor, entry.devminor, entry.ino))
                    .or_insert_with(|| {
                        let id = next_ino;
                        next_ino = next_ino.saturating_add(1);
                        id
                    })
            } else {
                let id = next_ino;
                next_ino = next_ino.saturating_add(1);
                id
            };
            entry.devmajor = 0;
            entry.devminor = 0;
            entry.ino = mapped_ino;
            table.max_ino = table.max_ino.max(mapped_ino);

            if let Some(&existing_idx) = table.index.get(&norm) {
                // Multi-member base: later member replaces earlier path cleanly while
                // preserving payload/nlink integrity on any surviving hardlink siblings.
                let old = std::mem::replace(&mut table.entries[existing_idx], entry);
                detach_overridden_hardlink(&mut table.entries, existing_idx, old);
            } else {
                let idx = table.entries.len();
                table.index.insert(norm, idx);
                table.entries.push(entry);
            }
        }
        Ok(table)
    }

    pub fn contains(&self, norm: &str) -> bool {
        self.index.contains_key(norm)
    }

    fn ensure_parent_dirs(&mut self, norm_path: &str) {
        let mut parts: Vec<&str> = norm_path.split('/').collect();
        parts.pop();
        let mut cur = String::new();
        for part in parts {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(part);
            if !self.index.contains_key(&cur) {
                self.max_ino = self.max_ino.saturating_add(1);
                let raw = if self.uses_dot_slash {
                    format!("./{cur}")
                } else {
                    cur.clone()
                };
                let idx = self.entries.len();
                self.index.insert(cur.clone(), idx);
                self.entries.push(RawCpioEntry {
                    ino: self.max_ino,
                    mode: 0o040755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    check: 0,
                    raw_name: raw,
                    data: Vec::new(),
                });
            }
        }
    }

    /// Remove retired entries (fail-closed if multi-link).
    pub fn prune_paths(&mut self, paths: &[&str]) -> Result<Vec<String>, PackError> {
        let targets: BTreeSet<&str> = paths.iter().copied().collect();
        let mut pruned = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for entry in std::mem::take(&mut self.entries) {
            let norm = normalize_cpio_path(&entry.raw_name);
            if targets.contains(norm.as_str()) {
                if entry.nlink > 1 {
                    return Err(PackError::Safety(format!(
                        "refusing to prune multi-link retired CPIO entry `{norm}` (nlink={})",
                        entry.nlink
                    )));
                }
                pruned.push(norm);
                continue;
            }
            kept.push(entry);
        }
        self.entries = kept;
        self.index.clear();
        for (idx, e) in self.entries.iter().enumerate() {
            self.index.insert(normalize_cpio_path(&e.raw_name), idx);
        }
        Ok(pruned)
    }

    /// Insert or replace a regular file cleanly (`mode` should include `0o100000` or just perm bits).
    pub fn upsert_regular(
        &mut self,
        rel_path: &str,
        mode: u32,
        data: Vec<u8>,
    ) -> Result<(), PackError> {
        let norm = normalize_cpio_path(rel_path);
        if norm == "." || norm.is_empty() {
            return Err(PackError::Safety(format!(
                "invalid CPIO target path `{rel_path}`"
            )));
        }
        let full_mode = if (mode & 0o170000) == 0 {
            0o100000 | (mode & 0o7777)
        } else {
            mode
        };
        if let Some(&idx) = self.index.get(&norm) {
            let existing = &mut self.entries[idx];
            if (existing.mode & 0o170000) != 0o100000 {
                return Err(PackError::Safety(format!(
                    "refusing to overwrite non-regular CPIO entry `{norm}` (mode={:o})",
                    existing.mode
                )));
            }
            if existing.nlink > 1 {
                return Err(PackError::Safety(format!(
                    "refusing to overwrite multi-link CPIO entry `{norm}` (nlink={})",
                    existing.nlink
                )));
            }
            existing.mode = full_mode;
            existing.mtime = 0;
            existing.data = data;
        } else {
            self.ensure_parent_dirs(&norm);
            self.max_ino = self.max_ino.saturating_add(1);
            let raw = if self.uses_dot_slash {
                format!("./{norm}")
            } else {
                norm.clone()
            };
            let idx = self.entries.len();
            self.index.insert(norm, idx);
            self.entries.push(RawCpioEntry {
                ino: self.max_ino,
                mode: full_mode,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                check: 0,
                raw_name: raw,
                data,
            });
        }
        Ok(())
    }

    /// Serialize into ONE clean SVR4 `070701` CPIO stream (`TRAILER!!!`, 512-byte tail pad) with
    /// fail-closed zero-duplicate enforcement.
    pub fn serialize_newc(&self) -> Result<Vec<u8>, PackError> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for e in &self.entries {
            let norm = normalize_cpio_path(&e.raw_name);
            if !seen.insert(norm.clone()) {
                return Err(PackError::Safety(format!(
                    "duplicate CPIO entry detected: `{norm}`"
                )));
            }
            push_serialized_entry(&mut out, e)?;
        }
        let trailer = RawCpioEntry {
            ino: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            check: 0,
            raw_name: CPIO_TRAILER.to_string(),
            data: Vec::new(),
        };
        push_serialized_entry(&mut out, &trailer)?;
        let rem = out.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        Ok(out)
    }
}

/// Hard-reject `--fast` (non-reproducible multi-threaded zstd `-3 -T0`) in CI or reproducible builds.
pub fn enforce_fast_mode_policy(fast: bool) -> Result<(), PackError> {
    if !fast {
        return Ok(());
    }
    let ci_set = std::env::var("CI").ok().as_deref() == Some("1")
        || std::env::var("CI").ok().as_deref() == Some("true");
    let gha_set = std::env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true");
    let sde_set = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .is_some_and(|v| !v.trim().is_empty());
    if ci_set || gha_set || sde_set {
        return Err(PackError::Safety(
            "--fast (non-deterministic zstd -3 -T0) is forbidden when CI, GITHUB_ACTIONS, or SOURCE_DATE_EPOCH is set"
                .to_string(),
        ));
    }
    Ok(())
}

/// Compress a merged single-pass CPIO stream into ONE clean frame matching the base initramfs format.
pub fn compress_initramfs_matching_base(
    base_raw: &[u8],
    merged_cpio: &[u8],
    fast: bool,
) -> Result<Vec<u8>, PackError> {
    enforce_fast_mode_policy(fast)?;
    if base_raw.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Ok(compress_zstd_level(merged_cpio, fast, true)?)
    } else if base_raw.starts_with(&[0x1F, 0x8B]) {
        Ok(compress_gzip_deterministic(merged_cpio)?)
    } else {
        Ok(merged_cpio.to_vec())
    }
}

/// Decompress `base_initramfs` in pure Rust and parse into a [`CpioMergeTable`].
pub fn load_base_cpio_table(base_initramfs: &[u8]) -> Result<CpioMergeTable, PackError> {
    let (_, raw_cpio) = decompress_initramfs_bounded(base_initramfs, MAX_DECOMPRESSED_CPIO_BYTES)
        .map_err(PackError::Integrity)?;
    CpioMergeTable::from_raw_cpio(&raw_cpio)
}

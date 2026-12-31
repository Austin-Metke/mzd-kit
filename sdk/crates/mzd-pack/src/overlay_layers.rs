// SPDX-License-Identifier: GPL-3.0-or-later
//! Composable `[[layers]]` sidecar extraction (`--layer` tarballs and `--layer-dir` directories).

#![forbid(unsafe_code)]

use crate::manifest::{GuestManifest, KitLock};
use crate::overlay::{collect_rootfs_files, validate_overlay_target_path};
use crate::tar::{self, TarFile, parse_tarball_files_bytes};
use crate::{
    MAX_GUEST_OVERLAY_BYTES, PackError, PackOptions, is_valid_arm32_elf, read_regular_no_symlink,
    sha256_bytes,
};
use option_a2_ffx00::cpio::{CPIO_MODE_REG_EXEC, CPIO_MODE_REG_RO, CpioEntry, build_newc_archive};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

fn is_fhs_root_segment(seg: &str) -> bool {
    matches!(
        seg,
        "bin" | "sbin" | "usr" | "etc" | "lib" | "var" | "opt" | "run"
    )
}

fn normalize_layer_entries(
    raw: BTreeMap<String, TarFile>,
) -> Result<BTreeMap<String, TarFile>, PackError> {
    let mut single_prefix: Option<String> = None;
    let mut can_strip = !raw.is_empty();
    for k in raw.keys() {
        match k.split_once('/') {
            Some((first, rest)) if !rest.is_empty() && !is_fhs_root_segment(first) => {
                if let Some(ref existing) = single_prefix {
                    if existing != first {
                        can_strip = false;
                        break;
                    }
                } else {
                    single_prefix = Some(first.to_string());
                }
            }
            _ => {
                can_strip = false;
                break;
            }
        }
    }

    let mut out = BTreeMap::new();
    for (k, tf) in raw {
        let target = if can_strip {
            k.split_once('/')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or(k)
        } else {
            k
        };
        if target == "SHA256SUMS" || target == "layer.toml" || target == "manifest.json" {
            continue;
        }
        validate_overlay_target_path(&target)?;
        if out.insert(target.clone(), tf).is_some() {
            return Err(PackError::Integrity(format!(
                "duplicate normalized layer entry `{target}`"
            )));
        }
    }
    Ok(out)
}

fn merge_layer_dir(
    id: &str,
    dir_path: &Path,
    allow_host_binary: bool,
    merged: &mut BTreeMap<String, (u32, Vec<u8>)>,
    total_bytes: &mut usize,
) -> Result<(), PackError> {
    let meta = fs::symlink_metadata(dir_path)
        .map_err(|e| PackError::Io(format!("stat --layer-dir {}: {e}", dir_path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PackError::Safety(format!(
            "--layer-dir `{id}` must be a real non-symlink directory: {}",
            dir_path.display()
        )));
    }
    let mut dir_files: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    collect_rootfs_files(dir_path, Path::new(""), &mut dir_files, total_bytes)?;
    for (target, (mode, data)) in dir_files {
        if !allow_host_binary && data.starts_with(b"\x7fELF") && !is_valid_arm32_elf(&data) {
            return Err(PackError::Safety(format!(
                "layer-dir `{id}` binary `{target}` is not a 32-bit little-endian ARM ELF"
            )));
        }
        merged.insert(target, (mode, data));
    }
    Ok(())
}

pub(crate) type LayerOverlayEntries = BTreeMap<String, (u32, Vec<u8>)>;

/// Extract, SHA-256-verify (or read from `--layer-dir`), and merge all declared `[[layers]]`
/// sidecars into a deterministic `path -> (mode, bytes)` map.
pub(crate) fn collect_layers_entries(
    opts: &PackOptions,
    guest: &GuestManifest,
    lock: &KitLock,
) -> Result<(Vec<String>, LayerOverlayEntries), PackError> {
    if guest.layers.is_empty() && opts.layer_dir_overrides.is_empty() {
        return Ok((Vec::new(), BTreeMap::new()));
    }

    let lock_dir = opts.lock_path.parent().unwrap_or_else(|| Path::new("."));
    let mut merged: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut applied = Vec::new();
    let mut handled_dirs: HashSet<String> = HashSet::new();

    for spec in &guest.layers {
        if let Some(dir_path) = opts.layer_dir_overrides.get(&spec.id) {
            merge_layer_dir(
                &spec.id,
                dir_path,
                opts.allow_host_binary,
                &mut merged,
                &mut total_bytes,
            )?;
            handled_dirs.insert(spec.id.clone());
            applied.push(spec.id.clone());
            continue;
        }

        let locked = lock.layers.iter().find(|l| l.id == spec.id);
        let Some(locked) = locked else {
            if spec.optional && !opts.layer_overrides.contains_key(&spec.id) {
                continue;
            }
            return Err(PackError::Integrity(format!(
                "layer `{}` declared in mzd-guest.toml is missing from mzd-kit.lock",
                spec.id
            )));
        };

        let archive_path = if let Some(ov) = opts.layer_overrides.get(&spec.id) {
            ov.clone()
        } else if let Some(ref p) = spec.path {
            opts.guest_dir.join(p)
        } else {
            lock_dir.join(&locked.bundle)
        };

        let raw = read_regular_no_symlink(&archive_path, tar::MAX_BASE_TAR_BYTES).map_err(|e| {
            if matches!(
                fs::symlink_metadata(&archive_path),
                Err(ref io_err) if io_err.kind() == std::io::ErrorKind::NotFound
            ) {
                PackError::Io(format!(
                    "layer `{}` archive not found at {}: pass `--layer {}=<PATH>` (or place `{}` beside `mzd-kit.lock`)",
                    spec.id,
                    archive_path.display(),
                    spec.id,
                    locked.bundle.display()
                ))
            } else {
                e
            }
        })?;
        let actual_sha = sha256_bytes(&raw);
        if actual_sha != locked.sha256 {
            return Err(PackError::Integrity(format!(
                "layer `{}` SHA-256 mismatch for {}: expected {}, got {}",
                spec.id,
                archive_path.display(),
                locked.sha256.to_hex(),
                actual_sha.to_hex()
            )));
        }

        let files = normalize_layer_entries(parse_tarball_files_bytes(&raw)?)?;
        if files.is_empty() {
            return Err(PackError::Integrity(format!(
                "layer `{}` archive {} contains zero installable files",
                spec.id,
                archive_path.display()
            )));
        }

        for (target, tf) in files {
            if !opts.allow_host_binary
                && tf.data.starts_with(b"\x7fELF")
                && !is_valid_arm32_elf(&tf.data)
            {
                return Err(PackError::Safety(format!(
                    "layer `{}` binary `{target}` is not a 32-bit little-endian ARM ELF",
                    spec.id
                )));
            }
            total_bytes = total_bytes.saturating_add(tf.data.len());
            if total_bytes > MAX_GUEST_OVERLAY_BYTES {
                return Err(PackError::Safety(format!(
                    "composed layers exceed {} bytes cap",
                    MAX_GUEST_OVERLAY_BYTES
                )));
            }
            let mode = if (tf.mode & 0o111) != 0
                || target.starts_with("etc/mzd/services.d/")
                || target.starts_with("usr/bin/")
                || target.starts_with("bin/")
            {
                CPIO_MODE_REG_EXEC
            } else {
                CPIO_MODE_REG_RO
            };
            merged.insert(target, (mode, tf.data));
        }
        applied.push(spec.id.clone());
    }

    for (id, dir_path) in &opts.layer_dir_overrides {
        if handled_dirs.contains(id) {
            continue;
        }
        merge_layer_dir(
            id,
            dir_path,
            opts.allow_host_binary,
            &mut merged,
            &mut total_bytes,
        )?;
        applied.push(id.clone());
    }

    Ok((applied, merged))
}

/// Extract, SHA-256-verify, and pack all declared `[[layers]]` sidecars into one deterministic CPIO.
pub fn build_layers_overlay_cpio(
    opts: &PackOptions,
    guest: &GuestManifest,
    lock: &KitLock,
) -> Result<(Vec<String>, Vec<u8>), PackError> {
    let (applied, merged) = collect_layers_entries(opts, guest, lock)?;
    if merged.is_empty() {
        return Ok((applied, Vec::new()));
    }
    let entries: Vec<CpioEntry<'_>> = merged
        .iter()
        .map(|(path, (mode, data))| CpioEntry {
            name: path.as_str(),
            mode: *mode,
            data: data.as_slice(),
        })
        .collect();
    let cpio = build_newc_archive(&entries)
        .map_err(|e| PackError::Safety(format!("layer CPIO build failed: {e}")))?;
    Ok((applied, cpio))
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Layer-1 binary & `/init` script override validation and Stage 2 overlay in-memory patching.

#![forbid(unsafe_code)]

use crate::PackError;
use crate::cpio_merge::load_base_cpio_table;
use crate::elf::check_static_musl_elf_bytes;
use crate::tar::compress_gzip_deterministic;
use crate::{is_valid_arm32_elf, read_regular_no_symlink};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_OVERRIDE_BIN_BYTES: usize = 32 * 1024 * 1024;
const MAX_INIT_SCRIPT_BYTES: usize = 512 * 1024;

/// Resolved Layer-1 binary and `/init` script overrides split by runtime initramfs vs Stage 2 overlay.
#[derive(Debug, Default)]
pub struct ResolvedLayer1Overrides {
    pub initramfs_files: BTreeMap<String, (u32, Vec<u8>)>,
    pub stage2_files: BTreeMap<String, (u32, Vec<u8>)>,
}

fn layer1_initramfs_dest(name: &str) -> Option<&'static str> {
    match name {
        "mzdd" => Some("bin/mzdd"),
        "mzdctl" => Some("usr/bin/mzdctl"),
        "mzd-check" => Some("usr/bin/mzd-check"),
        "mzd-persist" => Some("usr/bin/mzd-persist"),
        "mzd-vpu" => Some("usr/bin/mzd-vpu"),
        "mzd-cam" => Some("usr/bin/mzd-cam"),
        "mzd-boot" => Some("bin/mzd-boot"),
        "mzd-carrier" => Some("bin/mzd-carrier"),
        _ => None,
    }
}

fn layer1_stage2_dest(name: &str) -> Option<&'static str> {
    match name {
        "option-a2-ffx00" => Some("mzd-boot"),
        "mzd-carrier" => Some("bin/mzd-carrier"),
        _ => None,
    }
}

fn is_valid_init_sh_name(name: &str) -> bool {
    name.ends_with(".sh")
        && name.len() > 3
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate and load `--override-layer1-bin` and `--override-init-dir` payloads fail-closed.
pub fn resolve_layer1_overrides(
    bin_overrides: &BTreeMap<String, PathBuf>,
    init_dir: Option<&Path>,
    allow_host_binary: bool,
) -> Result<ResolvedLayer1Overrides, PackError> {
    let mut out = ResolvedLayer1Overrides::default();

    if bin_overrides.contains_key("mzdd") && !bin_overrides.contains_key("mzdctl") {
        return Err(PackError::Safety(
            "ANTI-SKEW GUARDRAIL: refusing --override-layer1-bin mzdd without matched mzdctl"
                .to_string(),
        ));
    }

    for (name, path) in bin_overrides {
        let ir_dst = layer1_initramfs_dest(name);
        let s2_dst = layer1_stage2_dest(name);
        if ir_dst.is_none() && s2_dst.is_none() {
            return Err(PackError::Safety(format!(
                "unsupported --override-layer1-bin target `{name}`"
            )));
        }
        let data = read_regular_no_symlink(path, MAX_OVERRIDE_BIN_BYTES)?;
        if !allow_host_binary {
            if matches!(
                name.as_str(),
                "mzd-boot" | "mzd-carrier" | "option-a2-ffx00"
            ) {
                let rep = check_static_musl_elf_bytes(&data, name);
                if !rep.is_ok() {
                    return Err(PackError::Safety(format!(
                        "override `{name}` failed static ARMv7 musl ELF check: {}",
                        rep.violations.join("; ")
                    )));
                }
            } else if !is_valid_arm32_elf(&data) {
                return Err(PackError::Safety(format!(
                    "override `{name}` ({}) is not a 32-bit little-endian ARM ELF",
                    path.display()
                )));
            }
        }
        if let Some(dst) = ir_dst {
            out.initramfs_files
                .insert(dst.to_string(), (0o100755, data.clone()));
        }
        if let Some(dst) = s2_dst {
            out.stage2_files.insert(dst.to_string(), (0o100755, data));
        }
    }

    if let Some(dir) = init_dir {
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            PackError::Io(format!("stat --override-init-dir {}: {e}", dir.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PackError::Safety(format!(
                "--override-init-dir must be a real non-symlink directory: {}",
                dir.display()
            )));
        }
        let init_entry = dir.join("init");
        if fs::symlink_metadata(&init_entry).is_ok() {
            let bytes = read_regular_no_symlink(&init_entry, MAX_INIT_SCRIPT_BYTES)?;
            out.initramfs_files
                .insert("init".to_string(), (0o100755, bytes));
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| PackError::Io(format!("read_dir {}: {e}", dir.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PackError::Io(format!("read_dir entry: {e}")))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".sh") {
                continue;
            }
            if !is_valid_init_sh_name(&fname) {
                return Err(PackError::Safety(format!(
                    "unsafe init script filename in --override-init-dir: `{fname}`"
                )));
            }
            let bytes = read_regular_no_symlink(&entry.path(), MAX_INIT_SCRIPT_BYTES)?;
            out.initramfs_files
                .insert(format!("etc/mzd/init/{fname}"), (0o100755, bytes));
        }
    }

    Ok(out)
}

/// Patch a `stage2-overlay.cpio[.gz]` byte buffer in-memory with updated `/mzd-boot` or
/// `/bin/mzd-carrier` payloads, preserving compression format cleanly.
pub fn patch_stage2_overlay_bytes(
    raw_overlay: &[u8],
    replacements: &BTreeMap<String, (u32, Vec<u8>)>,
) -> Result<Vec<u8>, PackError> {
    if replacements.is_empty() {
        return Ok(raw_overlay.to_vec());
    }
    let mut table = load_base_cpio_table(raw_overlay)?;
    let mut changed = false;
    for (dest, (mode, data)) in replacements {
        if table.contains(dest) {
            table.upsert_regular(dest, *mode, data.clone())?;
            changed = true;
        }
    }
    if !changed {
        return Ok(raw_overlay.to_vec());
    }
    let new_cpio = table.serialize_newc()?;
    if raw_overlay.starts_with(&[0x1F, 0x8B]) {
        Ok(compress_gzip_deterministic(&new_cpio)?)
    } else {
        Ok(new_cpio)
    }
}

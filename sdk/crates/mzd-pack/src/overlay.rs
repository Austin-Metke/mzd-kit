// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic SVR4 `newc` CPIO builders for composable `[[layers]]` sidecars and Guest overlays.

pub use crate::overlay_layers::build_layers_overlay_cpio;
pub(crate) use crate::overlay_layers::collect_layers_entries;

use crate::manifest::GuestManifest;
use crate::tar;
use crate::{
    MAX_GUEST_ASSET_FILES, MAX_GUEST_OVERLAY_BYTES, PackError, is_valid_arm32_elf,
    read_regular_no_symlink,
};
use option_a2_ffx00::cpio::{
    CPIO_MODE_REG_EXEC, CPIO_MODE_REG_RO, CpioEntry, build_newc_archive, concat_pad_len,
};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn collect_asset_files(
    guest_root: &Path,
    rel: &Path,
    guest_id: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
    total_bytes: &mut usize,
) -> Result<(), PackError> {
    let full = guest_root.join(rel);
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| PackError::Io(format!("stat asset {}: {e}", full.display())))?;
    if meta.file_type().is_symlink() {
        return Err(PackError::Safety(format!(
            "refusing symlink in guest assets: {}",
            full.display()
        )));
    }
    if meta.is_file() {
        if out.len() >= MAX_GUEST_ASSET_FILES {
            return Err(PackError::Safety(format!(
                "guest assets exceed cap of {MAX_GUEST_ASSET_FILES} files"
            )));
        }
        let data = read_regular_no_symlink(&full, MAX_GUEST_OVERLAY_BYTES)?;
        *total_bytes = total_bytes.saturating_add(data.len());
        if *total_bytes > MAX_GUEST_OVERLAY_BYTES {
            return Err(PackError::Safety(format!(
                "guest overlay exceeds {} bytes cap",
                MAX_GUEST_OVERLAY_BYTES
            )));
        }
        let rel_str = rel
            .to_str()
            .ok_or_else(|| PackError::Safety("non-UTF-8 asset path".to_string()))?;
        let cpio_path = format!("usr/share/mzd/guest/{guest_id}/{rel_str}");
        out.insert(cpio_path, data);
        return Ok(());
    }
    if meta.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(&full)
            .map_err(|e| PackError::Io(format!("read_dir {}: {e}", full.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PackError::Io(format!("read_dir entry {}: {e}", full.display())))?
            .into_iter()
            .map(|e| e.file_name().into())
            .collect();
        children.sort();
        for name in children {
            let child_rel = rel.join(&name);
            collect_asset_files(guest_root, &child_rel, guest_id, out, total_bytes)?;
        }
        return Ok(());
    }
    Err(PackError::Safety(format!(
        "unsupported special file in guest assets: {}",
        full.display()
    )))
}

/// Enforce Layer-1 zero-brick / init integrity: neither `[[layers]]` sidecars nor Guest `rootfs/`
/// overlays may overwrite Layer-1 core binaries, `/init`, init helpers, or hardware allowlists.
pub fn validate_overlay_target_path(cpio_path: &str) -> Result<(), PackError> {
    if cpio_path.is_empty()
        || cpio_path.starts_with('/')
        || cpio_path.contains('\\')
        || cpio_path.contains('\0')
        || cpio_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(PackError::Safety(format!(
            "unsafe overlay target path rejected fail-closed: `{cpio_path}`"
        )));
    }
    let protected_exact = matches!(
        cpio_path,
        "init"
            | "bin/busybox"
            | "bin/sh"
            | "bin/ash"
            | "bin/["
            | "bin/mzdd"
            | "bin/mzd-boot"
            | "bin/mzd-carrier"
            | "bin/option-a2-ffx00"
            | "usr/bin/mzd-cam"
            | "usr/bin/mzd-vpu"
            | "usr/bin/mzd-persist"
            | "usr/bin/mzdctl"
            | "usr/bin/mzd-check"
            | "usr/bin/arecord"
            | "usr/sbin/bluetoothd"
            | "etc/mzd-sysroot"
            | "etc/mzd/atod-calibration.json"
            | "etc/mzd/mtd-allowlist.json"
            | "etc/mzd/guest-start.sh"
            | "etc/mzd/guest.toml"
            | "etc/mzd/mzdd-disabled"
    );
    if protected_exact || cpio_path == "etc/mzd/init" || cpio_path.starts_with("etc/mzd/init/") {
        return Err(PackError::Safety(format!(
            "overlay/layer may not overwrite protected Layer-1 core path `{cpio_path}`"
        )));
    }
    Ok(())
}

fn file_cpio_mode(meta: &fs::Metadata, cpio_path: &str) -> u32 {
    #[cfg(unix)]
    let host_exec = (meta.permissions().mode() & 0o111) != 0;
    #[cfg(not(unix))]
    let host_exec = false;

    if host_exec
        || cpio_path.starts_with("bin/")
        || cpio_path.starts_with("sbin/")
        || cpio_path.starts_with("usr/bin/")
        || cpio_path.starts_with("usr/sbin/")
        || cpio_path.starts_with("etc/mzd/services.d/")
    {
        CPIO_MODE_REG_EXEC
    } else {
        CPIO_MODE_REG_RO
    }
}

pub(crate) fn collect_rootfs_files(
    rootfs_root: &Path,
    rel: &Path,
    out: &mut BTreeMap<String, (u32, Vec<u8>)>,
    total_bytes: &mut usize,
) -> Result<(), PackError> {
    let full = if rel.as_os_str().is_empty() {
        rootfs_root.to_path_buf()
    } else {
        rootfs_root.join(rel)
    };
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| PackError::Io(format!("stat rootfs {}: {e}", full.display())))?;
    if meta.file_type().is_symlink() {
        return Err(PackError::Safety(format!(
            "refusing symlink in guest rootfs: {}",
            full.display()
        )));
    }
    if meta.is_file() {
        if out.len() >= MAX_GUEST_ASSET_FILES {
            return Err(PackError::Safety(format!(
                "guest rootfs exceeds cap of {MAX_GUEST_ASSET_FILES} files"
            )));
        }
        let rel_str = rel
            .to_str()
            .ok_or_else(|| PackError::Safety("non-UTF-8 rootfs path".to_string()))?;
        validate_overlay_target_path(rel_str)?;
        let data = read_regular_no_symlink(&full, MAX_GUEST_OVERLAY_BYTES)?;
        *total_bytes = total_bytes.saturating_add(data.len());
        if *total_bytes > MAX_GUEST_OVERLAY_BYTES {
            return Err(PackError::Safety(format!(
                "guest overlay exceeds {} bytes cap",
                MAX_GUEST_OVERLAY_BYTES
            )));
        }
        let mode = file_cpio_mode(&meta, rel_str);
        out.insert(rel_str.to_string(), (mode, data));
        return Ok(());
    }
    if meta.is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(&full)
            .map_err(|e| PackError::Io(format!("read_dir {}: {e}", full.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PackError::Io(format!("read_dir entry {}: {e}", full.display())))?
            .into_iter()
            .map(|e| e.file_name().into())
            .collect();
        children.sort();
        for name in children {
            let child_rel = if rel.as_os_str().is_empty() {
                name
            } else {
                rel.join(&name)
            };
            collect_rootfs_files(rootfs_root, &child_rel, out, total_bytes)?;
        }
        return Ok(());
    }
    Err(PackError::Safety(format!(
        "unsupported special file in guest rootfs: {}",
        full.display()
    )))
}

fn build_guest_launcher_script(guest: &GuestManifest, exec_target: &str) -> Vec<u8> {
    let mut quoted_cmd = format!("'{exec_target}'");
    for arg in &guest.args {
        quoted_cmd.push_str(" '");
        quoted_cmd.push_str(arg);
        quoted_cmd.push('\'');
    }

    let script = format!(
        "#!/bin/sh\n# Auto-generated by mzd-pack for guest `{}`\nexport MZD_GUEST_ID='{}'\nexport MZD_GUEST_DIR='/var/lib/mzd/guest/{}'\nexport MZD_GUEST_LOG_DIR=\"${{MZD_GUEST_LOG_DIR:-/tmp/mzd-guest-logs}}\"\nexport MZD_RUN_DIR='/run/mzd'\nmkdir -p \"$MZD_GUEST_DIR\" 2>/dev/null || true\n[ ! -L \"$MZD_GUEST_LOG_DIR\" ] && mkdir -p \"$MZD_GUEST_LOG_DIR\" 2>/dev/null || true\nexec {quoted_cmd}\n",
        guest.id, guest.id, guest.id
    );
    script.into_bytes()
}

fn collect_validated_guest_rootfs(
    guest_root: &Path,
    guest: &GuestManifest,
    entry_path: &Path,
    rootfs_exec_target: Option<&str>,
    allow_host_binary: bool,
    total_bytes: &mut usize,
) -> Result<BTreeMap<String, (u32, Vec<u8>)>, PackError> {
    let mut rootfs_files: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let Some(ref rf_rel) = guest.rootfs else {
        return Ok(rootfs_files);
    };
    let rf_dir = guest_root.join(rf_rel);
    let rf_meta = fs::symlink_metadata(&rf_dir)
        .map_err(|e| PackError::Io(format!("stat guest rootfs {}: {e}", rf_dir.display())))?;
    if rf_meta.file_type().is_symlink() || !rf_meta.is_dir() {
        return Err(PackError::Safety(format!(
            "guest rootfs must be a non-symlink directory: {}",
            rf_dir.display()
        )));
    }
    collect_rootfs_files(&rf_dir, Path::new(""), &mut rootfs_files, total_bytes)?;
    if rootfs_exec_target.is_none() {
        let ep_rel = guest
            .entrypoint
            .strip_prefix("/")
            .unwrap_or(&guest.entrypoint)
            .to_string_lossy();
        if rootfs_files.contains_key(ep_rel.as_ref()) {
            return Err(PackError::Safety(format!(
                "guest rootfs already provides `{ep_rel}` which conflicts with explicit binary `{}`; remove the duplicate binary from `[guest] rootfs` or omit `[guest] binary` / `--binary`",
                entry_path.display()
            )));
        }
    }
    if !allow_host_binary {
        for (target, (_, data)) in &rootfs_files {
            if data.starts_with(b"\x7fELF") && !is_valid_arm32_elf(data) {
                return Err(PackError::Safety(format!(
                    "guest rootfs binary `{target}` is not a 32-bit little-endian ARM ELF"
                )));
            }
        }
    }
    Ok(rootfs_files)
}

/// Build the deterministic SVR4 `newc` CPIO overlay for a guest binary, optional `rootfs/`
/// overlay directory, manifest, launcher, and assets.
pub fn build_guest_overlay_cpio(
    guest_root: &Path,
    guest: &GuestManifest,
    guest_toml_raw: &[u8],
    allow_host_binary: bool,
) -> Result<Vec<u8>, PackError> {
    build_guest_overlay_cpio_with_binary(guest_root, guest, guest_toml_raw, None, allow_host_binary)
}

/// Collect all guest overlay entries (entrypoint binary, launcher, manifest, optional
/// `mzdd-disabled` marker, `rootfs/`, and `assets`) into a deterministic `path -> (mode, bytes)` map.
pub(crate) fn collect_guest_overlay_entries(
    guest_root: &Path,
    guest: &GuestManifest,
    guest_toml_raw: &[u8],
    binary_override: Option<&Path>,
    allow_host_binary: bool,
) -> Result<BTreeMap<String, (u32, Vec<u8>)>, PackError> {
    let guest_root = if guest_root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        guest_root
    };
    let resolved = guest
        .resolve_binary(guest_root, binary_override)
        .map_err(|e| PackError::Io(e.to_string()))?;
    let entry_path = resolved.host_path;
    let rootfs_exec_target = resolved.rootfs_exec_target;
    let bin_bytes = read_regular_no_symlink(&entry_path, MAX_GUEST_OVERLAY_BYTES)?;
    if bin_bytes.is_empty() {
        return Err(PackError::Safety(format!(
            "guest entrypoint binary is empty: {}",
            entry_path.display()
        )));
    }
    if !allow_host_binary && !is_valid_arm32_elf(&bin_bytes) {
        return Err(PackError::Safety(format!(
            "guest entrypoint {} is not a 32-bit little-endian ARM ELF (pass --allow-host-binary only for host tests)",
            entry_path.display()
        )));
    }

    const MZDD_DISABLED_MARKER: &[u8] = b"# [runtime] mzdd = false in mzd-guest.toml\n";
    let mut total_bytes = guest_toml_raw.len();
    if !guest.mzdd_enabled {
        total_bytes = total_bytes.saturating_add(MZDD_DISABLED_MARKER.len());
    }
    if rootfs_exec_target.is_none() {
        total_bytes = total_bytes.saturating_add(bin_bytes.len());
    }

    let rootfs_files = collect_validated_guest_rootfs(
        guest_root,
        guest,
        &entry_path,
        rootfs_exec_target.as_deref(),
        allow_host_binary,
        &mut total_bytes,
    )?;

    let mut assets: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for rel in &guest.assets {
        collect_asset_files(guest_root, rel, &guest.id, &mut assets, &mut total_bytes)?;
    }

    let exec_target = rootfs_exec_target.as_deref().unwrap_or("/bin/mzd-guest");
    let launcher_bytes = build_guest_launcher_script(guest, exec_target);

    let mut out: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut insert_unique = |name: String, mode: u32, data: Vec<u8>| -> Result<(), PackError> {
        if out.insert(name.clone(), (mode, data)).is_some() {
            return Err(PackError::Safety(format!(
                "duplicate CPIO entry path `{name}` in guest overlay"
            )));
        }
        Ok(())
    };

    if rootfs_exec_target.is_none() {
        insert_unique("bin/mzd-guest".to_string(), CPIO_MODE_REG_EXEC, bin_bytes)?;
    }
    insert_unique(
        "etc/mzd/guest-start.sh".to_string(),
        CPIO_MODE_REG_EXEC,
        launcher_bytes,
    )?;
    insert_unique(
        "etc/mzd/guest.toml".to_string(),
        CPIO_MODE_REG_RO,
        guest_toml_raw.to_vec(),
    )?;
    if !guest.mzdd_enabled {
        insert_unique(
            "etc/mzd/mzdd-disabled".to_string(),
            CPIO_MODE_REG_RO,
            MZDD_DISABLED_MARKER.to_vec(),
        )?;
    }
    for (cpio_path, (mode, data)) in rootfs_files {
        insert_unique(cpio_path, mode, data)?;
    }
    for (cpio_path, data) in assets {
        insert_unique(cpio_path, CPIO_MODE_REG_RO, data)?;
    }
    Ok(out)
}

/// Build the deterministic SVR4 `newc` CPIO overlay with an optional explicit `--binary <PATH>`
/// override taking precedence over `[guest] binary`, `[guest] rootfs`, and default staging.
pub fn build_guest_overlay_cpio_with_binary(
    guest_root: &Path,
    guest: &GuestManifest,
    guest_toml_raw: &[u8],
    binary_override: Option<&Path>,
    allow_host_binary: bool,
) -> Result<Vec<u8>, PackError> {
    let map = collect_guest_overlay_entries(
        guest_root,
        guest,
        guest_toml_raw,
        binary_override,
        allow_host_binary,
    )?;
    let entries: Vec<CpioEntry<'_>> = map
        .iter()
        .map(|(path, (mode, data))| CpioEntry {
            name: path.as_str(),
            mode: *mode,
            data: data.as_slice(),
        })
        .collect();
    build_newc_archive(&entries).map_err(|e| PackError::Safety(format!("CPIO build failed: {e}")))
}

/// Concatenate a 4-byte-aligned Linux `newc` CPIO guest overlay directly behind `base_initramfs`.
pub fn append_overlay_to_initramfs(base_initramfs: &[u8], overlay_cpio: &[u8]) -> Vec<u8> {
    let pad = concat_pad_len(base_initramfs.len());
    let mut combined = Vec::with_capacity(base_initramfs.len() + pad + overlay_cpio.len());
    combined.extend_from_slice(base_initramfs);
    combined.resize(base_initramfs.len() + pad, 0u8);
    combined.extend_from_slice(overlay_cpio);
    combined
}

/// Append a Linux `newc` CPIO overlay behind `base_initramfs`: when `base_initramfs` is Zstandard
/// (`28 b5 2f fd`), compresses `overlay_cpio` deterministically (`zstd -19 -T1 --zstd=wlog=21`)
/// and concatenates with zero gap (standard RFC 8878 multi-frame Zstd); otherwise falls back to
/// 4-byte-aligned raw CPIO concatenation.
pub fn append_compressed_overlay_to_initramfs(
    base_initramfs: &[u8],
    overlay_cpio: &[u8],
) -> Result<Vec<u8>, PackError> {
    if base_initramfs.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        let compressed = tar::compress_zstd_wlog21(overlay_cpio)?;
        let mut combined = Vec::with_capacity(base_initramfs.len() + compressed.len());
        combined.extend_from_slice(base_initramfs);
        combined.extend_from_slice(&compressed);
        Ok(combined)
    } else {
        Ok(append_overlay_to_initramfs(base_initramfs, overlay_cpio))
    }
}

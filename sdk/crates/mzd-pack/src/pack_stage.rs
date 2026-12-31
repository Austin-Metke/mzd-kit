// SPDX-License-Identifier: GPL-3.0-or-later
//! Two-Stage payload staging, optional `rootfs.tar`, `install-tips.txt`, and archive emission
//! helpers for `pack_guest`.

#![forbid(unsafe_code)]

use crate::base::ExtractedBase;
use crate::cpio_merge::patch_stage2_overlay_bytes;
use crate::tar_writer::{TarBuilder, encode_tar_for_path};
use crate::zip_writer::ZipBuilder;
use crate::{
    INSTALL_TIPS_REL_PATH, MAX_SLOT_INITRAMFS_BYTES, MAX_STAGE2_OVERLAY_BYTES, PackError,
    PackOptions, read_regular_no_symlink, sha256_bytes, stream_copy_regular_hashed,
    write_file_strict,
};
use mzd_boot_kexec::sha256::Digest;
use mzd_boot_layout::mzd1::{MZD1_MAX_BYTES, parse_and_verify_mzd1};
use option_a2_ffx00::tar_stream::{
    TarTreePolicy, archive_dir_to_tar_with_policy, validate_tar_file_header,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub(crate) struct ResolvedTwoStageRaw {
    pub(crate) stage1: Option<(String, Vec<u8>)>,
    pub(crate) stage2_overlay: Option<(String, Vec<u8>)>,
}

pub(crate) struct StagedTwoStage {
    pub(crate) stage1: Option<(String, Digest)>,
    pub(crate) stage1_bin_bytes: Option<usize>,
    pub(crate) stage1_version: Option<String>,
    pub(crate) stage2_overlay: Option<(String, Digest)>,
    pub(crate) stage2_overlay_bytes: Option<usize>,
    pub(crate) slot_initramfs: Option<(String, Digest)>,
    pub(crate) slot_initramfs_bytes: Option<usize>,
}

fn is_unified_installable_initramfs(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || bytes.starts_with(b"070701")
        || bytes.starts_with(b"070702")
}

pub(crate) fn resolve_two_stage_raw(
    opts: &PackOptions,
    base: &ExtractedBase,
    stage2_patches: &BTreeMap<String, (u32, Vec<u8>)>,
) -> Result<ResolvedTwoStageRaw, PackError> {
    if opts.stage1_bin.is_some() != opts.stage2_overlay.is_some()
        && (base.stage1_bin.is_none() || base.stage2_overlay.is_none())
    {
        return Err(PackError::Safety(
            "--stage1-bin and --stage2-overlay must be supplied together".to_string(),
        ));
    }

    let stage1: Option<(String, Vec<u8>)> = if let Some(ref s1_path) = opts.stage1_bin {
        let bytes = read_regular_no_symlink(s1_path, MZD1_MAX_BYTES)?;
        Some(("mzd-stage1.bin".to_string(), bytes))
    } else {
        base.stage1_bin.clone()
    };
    let mut stage2_overlay: Option<(String, Vec<u8>)> =
        if let Some(ref ov_path) = opts.stage2_overlay {
            let bytes = read_regular_no_symlink(ov_path, MAX_STAGE2_OVERLAY_BYTES)?;
            let out_name = if bytes.starts_with(&[0x1f, 0x8b]) {
                "stage2-overlay.cpio.gz".to_string()
            } else {
                "stage2-overlay.cpio".to_string()
            };
            Some((out_name, bytes))
        } else {
            base.stage2_overlay.clone()
        };
    if let Some((_, ref mut ov_bytes)) = stage2_overlay
        && !stage2_patches.is_empty()
    {
        *ov_bytes = patch_stage2_overlay_bytes(ov_bytes, stage2_patches)?;
    }

    if stage1.is_some() != stage2_overlay.is_some() {
        return Err(PackError::Safety(
            "stage1_bin and stage2_overlay must be supplied together (cannot pack only one half of Two-Stage mzd-boot)".to_string(),
        ));
    }
    if (stage1.is_some() || stage2_overlay.is_some())
        && opts.rootfs_dir.is_none()
        && opts.rootfs_tar.is_none()
        && !opts.allow_live_only_no_rootfs
        && !is_unified_installable_initramfs(&base.initramfs)
    {
        return Err(PackError::Safety(
            "Two-Stage bundle with non-zstd/non-newc base initramfs requires --rootfs-dir or --rootfs-tar so Mazda Boot install/update can extract rootfs.tar (pass --live-only-no-rootfs to opt out for live-only bundles)".to_string(),
        ));
    }

    Ok(ResolvedTwoStageRaw {
        stage1,
        stage2_overlay,
    })
}

pub(crate) fn stage_two_stage_and_slot_files(
    usb_dir: &Path,
    opts: &PackOptions,
    base: &ExtractedBase,
    raw: ResolvedTwoStageRaw,
) -> Result<StagedTwoStage, PackError> {
    let mut stage1_bin_bytes = None;
    let mut stage1_version = None;
    let stage1 = if let Some((name, bytes)) = raw.stage1 {
        let hdr = parse_and_verify_mzd1(&bytes).map_err(|e| {
            PackError::Integrity(format!("stage1_bin failed MZD1 verification: {e}"))
        })?;
        let digest = sha256_bytes(&bytes);
        write_file_strict(&usb_dir.join(&name), &bytes)?;
        stage1_bin_bytes = Some(bytes.len());
        stage1_version = Some(hdr.semver_string());
        Some((name, digest))
    } else {
        None
    };

    let mut stage2_overlay_bytes = None;
    let stage2_overlay = if let Some((name, bytes)) = raw.stage2_overlay {
        if bytes.len() < 16 || bytes.len() > MAX_STAGE2_OVERLAY_BYTES {
            return Err(PackError::Safety(format!(
                "stage2_overlay size {} outside [16, {MAX_STAGE2_OVERLAY_BYTES}]",
                bytes.len()
            )));
        }
        let valid_magic = bytes.starts_with(&[0x1f, 0x8b])
            || bytes.starts_with(b"070701")
            || bytes.starts_with(b"070702");
        if !valid_magic {
            return Err(PackError::Safety(
                "stage2_overlay must be a gzipped or uncompressed SVR4 newc CPIO archive"
                    .to_string(),
            ));
        }
        let digest = sha256_bytes(&bytes);
        write_file_strict(&usb_dir.join(&name), &bytes)?;
        stage2_overlay_bytes = Some(bytes.len());
        Some((name, digest))
    } else {
        None
    };

    let slot_ir_raw: Option<(String, Vec<u8>)> = if let Some(ref si_path) = opts.slot_initramfs {
        let bytes = read_regular_no_symlink(si_path, MAX_SLOT_INITRAMFS_BYTES)?;
        let out_name = mzd_boot_layout::SlotInitramfsFormat::classify_magic(&bytes)
            .map(mzd_boot_layout::SlotInitramfsFormat::usb_stick_filename)
            .unwrap_or("slot-initramfs.cpio")
            .to_string();
        Some((out_name, bytes))
    } else {
        base.slot_initramfs.clone()
    };

    let mut slot_initramfs_bytes = None;
    let slot_initramfs = if let Some((name, bytes)) = slot_ir_raw {
        if bytes.len() < 16 || bytes.len() > MAX_SLOT_INITRAMFS_BYTES {
            return Err(PackError::Safety(format!(
                "slot_initramfs size {} outside [16, {MAX_SLOT_INITRAMFS_BYTES}]",
                bytes.len()
            )));
        }
        if mzd_boot_layout::SlotInitramfsFormat::classify_magic(&bytes).is_none() {
            return Err(PackError::Safety(
                "slot_initramfs must be an lz4-legacy/zstd/gzip compressed or uncompressed SVR4 newc CPIO archive (xz is unsupported by Stage 1)"
                    .to_string(),
            ));
        }
        let digest = sha256_bytes(&bytes);
        write_file_strict(&usb_dir.join(&name), &bytes)?;
        slot_initramfs_bytes = Some(bytes.len());
        Some((name, digest))
    } else {
        None
    };

    Ok(StagedTwoStage {
        stage1,
        stage1_bin_bytes,
        stage1_version,
        stage2_overlay,
        stage2_overlay_bytes,
        slot_initramfs,
        slot_initramfs_bytes,
    })
}

pub(crate) fn stage_rootfs_tar(
    usb_dir: &Path,
    opts: &PackOptions,
) -> Result<(Option<u64>, Option<Digest>), PackError> {
    if let Some(ref rf_dir) = opts.rootfs_dir {
        let meta = fs::symlink_metadata(rf_dir)
            .map_err(|e| PackError::Io(format!("stat {}: {e}", rf_dir.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(PackError::Safety(format!(
                "--rootfs-dir {} must be a real non-symlink directory",
                rf_dir.display()
            )));
        }
        let dst_tar = usb_dir.join("rootfs.tar");
        let rep =
            archive_dir_to_tar_with_policy(rf_dir, &dst_tar, TarTreePolicy::OsRootfs, |_, _| {})
                .map_err(|e| PackError::Safety(format!("archive rootfs.tar failed: {e}")))?;
        if rep.file_count == 0 {
            let _ = fs::remove_file(&dst_tar);
            return Err(PackError::Safety(format!(
                "--rootfs-dir {} contains zero regular files",
                rf_dir.display()
            )));
        }
        Ok((Some(rep.tar_bytes), Some(Digest(rep.tar_sha256.0))))
    } else if let Some(ref rf_tar) = opts.rootfs_tar {
        validate_tar_file_header(rf_tar)
            .map_err(|e| PackError::Safety(format!("invalid --rootfs-tar: {e}")))?;
        let dst_tar = usb_dir.join("rootfs.tar");
        let (sz, rf_sha) = stream_copy_regular_hashed(rf_tar, &dst_tar)?;
        Ok((Some(sz), Some(rf_sha)))
    } else {
        Ok((None, None))
    }
}

pub(crate) fn stage_install_tips(
    usb_dir: &Path,
    tips: &[String],
) -> Result<Option<Digest>, PackError> {
    if tips.is_empty() {
        return Ok(None);
    }
    let boot_sub = usb_dir.join("boot");
    if let Ok(m) = fs::symlink_metadata(&boot_sub) {
        if m.file_type().is_symlink() || !m.file_type().is_dir() {
            return Err(PackError::Safety(format!(
                "{} must be a real non-symlink directory",
                boot_sub.display()
            )));
        }
    } else {
        fs::create_dir_all(&boot_sub)
            .map_err(|e| PackError::Io(format!("mkdir {}: {e}", boot_sub.display())))?;
    }
    let mut tips_body = String::new();
    for tip in tips {
        tips_body.push_str(tip);
        tips_body.push('\n');
    }
    let tips_sha = sha256_bytes(tips_body.as_bytes());
    write_file_strict(&usb_dir.join(INSTALL_TIPS_REL_PATH), tips_body.as_bytes())?;
    Ok(Some(tips_sha))
}

fn collect_usb_dir_files(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), PackError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| PackError::Io(format!("read_dir {}: {e}", cur.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PackError::Io(format!("read_dir entry: {e}")))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| PackError::Io(format!("stat {}: {e}", p.display())))?;
        if meta.file_type().is_symlink() {
            return Err(PackError::Safety(format!(
                "refusing symlink in Live-USB output dir: {}",
                p.display()
            )));
        }
        if meta.is_dir() {
            collect_usb_dir_files(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| PackError::Io(format!("strip_prefix: {e}")))?
                .to_string_lossy()
                .replace('\\', "/");
            let data =
                fs::read(&p).map_err(|e| PackError::Io(format!("read {}: {e}", p.display())))?;
            out.insert(rel, data);
        }
    }
    Ok(())
}

pub(crate) fn emit_optional_archives(usb_dir: &Path, opts: &PackOptions) -> Result<(), PackError> {
    if opts.out_tar_zst.is_none() && opts.out_zip.is_none() {
        return Ok(());
    }
    let mut staged_files = BTreeMap::new();
    collect_usb_dir_files(usb_dir, usb_dir, &mut staged_files)?;

    if let Some(ref tar_out) = opts.out_tar_zst {
        let mut tb = TarBuilder::new();
        for (rel, data) in &staged_files {
            tb.add_file(rel, 0o644, data.clone())?;
        }
        let tar_raw = tb.finish()?;
        let encoded = encode_tar_for_path(tar_out, &tar_raw, opts.compression.is_fast())?;
        write_file_strict(tar_out, &encoded)?;
    }

    if let Some(ref zip_out) = opts.out_zip {
        let mut zb = ZipBuilder::new();
        for (rel, data) in &staged_files {
            zb.add_file(rel, 0o644, data.clone())?;
        }
        let zip_bytes = zb.finish()?;
        write_file_strict(zip_out, &zip_bytes)?;
    }
    Ok(())
}

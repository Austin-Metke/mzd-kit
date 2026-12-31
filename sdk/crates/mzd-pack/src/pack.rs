// SPDX-License-Identifier: GPL-3.0-or-later
//! Live-USB & Two-Stage single-pass deduplicated guest packing pipeline (`pack_guest`).

#![forbid(unsafe_code)]

use crate::base::{ExtractedBase, extract_and_verify_base};
use crate::compat::{CompatCheckInput, check_compatibility, discover_cargo_sdk_deps, tool_semver};
use crate::cpio_merge::{
    RETIRED_INITRAMFS_PATHS, compress_initramfs_matching_base, enforce_fast_mode_policy,
    load_base_cpio_table, resolve_layer1_overrides,
};
use crate::manifest::{GuestManifest, KitLock, parse_guest_manifest_with_options, parse_kit_lock};
use crate::overlay::{collect_guest_overlay_entries, collect_layers_entries};
use crate::pack_stage::{
    StagedTwoStage, emit_optional_archives, resolve_two_stage_raw, stage_install_tips,
    stage_rootfs_tar, stage_two_stage_and_slot_files,
};
use crate::{
    INSTALL_TIPS_REL_PATH, PackError, PackOptions, PackReport, read_regular_no_symlink,
    sha256_bytes, write_file_strict, write_sha256sums,
};
use mzd_boot_kexec::manifest::{MAX_VERSION_BYTES, parse_manifest};
use mzd_boot_kexec::sha256::Digest;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn validate_version_override(raw: &str) -> Result<String, PackError> {
    let v = raw.trim();
    if v.is_empty()
        || v.len() > MAX_VERSION_BYTES
        || !v.is_ascii()
        || v.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || v.contains('"')
        || v.contains('\\')
    {
        return Err(PackError::Safety(format!(
            "invalid --version value `{raw}` (expected 1..={MAX_VERSION_BYTES} printable ASCII non-whitespace chars)"
        )));
    }
    Ok(v.to_string())
}

fn stamp_guest_toml_version(raw_toml: &str, version: &str) -> Vec<u8> {
    let mut out = String::with_capacity(raw_toml.len() + version.len() + 24);
    let mut in_guest = true;
    let mut replaced = false;
    let mut inserted_after_header = false;
    for line in raw_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed.trim_start_matches('[').trim_end_matches(']').trim();
            if in_guest && !replaced && !inserted_after_header && sec != "guest" {
                out.push_str(&format!("version = \"{version}\"\n"));
                replaced = true;
            }
            in_guest = sec == "guest";
            out.push_str(line);
            out.push('\n');
            if in_guest
                && !replaced
                && !raw_toml
                    .lines()
                    .any(|l| l.trim_start().starts_with("version"))
            {
                out.push_str(&format!("version = \"{version}\"\n"));
                replaced = true;
                inserted_after_header = true;
            }
            continue;
        }
        if in_guest
            && !replaced
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            out.push_str(&format!("version = \"{version}\"\n"));
            replaced = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !replaced {
        out.push_str(&format!("version = \"{version}\"\n"));
    }
    out.into_bytes()
}

struct CmuBootTomlInputs<'a> {
    guest: &'a GuestManifest,
    dtb_name: &'a str,
    initramfs_out_name: &'a str,
    zimage_sha: Digest,
    dtb_sha: Digest,
    initramfs_sha: Digest,
    kexec_staged: Option<(&'a str, Digest)>,
    two_stage: &'a StagedTwoStage,
    rootfs_tar_sha256: Option<Digest>,
}

fn render_cmu_boot_toml(inp: &CmuBootTomlInputs<'_>) -> String {
    let cmu_board = if inp.guest.board == "mazda-gen1" {
        "mazda-gen1-imx6q"
    } else {
        inp.guest.board.as_str()
    };
    let mut toml = format!(
        "schema = 1\nid = \"{}\"\nname = \"{}\"\n",
        inp.guest.id, inp.guest.name
    );
    if let Some(ref ver) = inp.guest.version {
        let v = ver.trim();
        if !v.is_empty() && v.is_ascii() && v.len() <= MAX_VERSION_BYTES {
            toml.push_str(&format!("version = \"{v}\"\n"));
        }
    }
    toml.push_str(&format!("board = \"{cmu_board}\"\n"));
    if let Some((ko_name, _)) = inp.kexec_staged {
        toml.push_str(&format!("kexec_module = \"{ko_name}\"\n"));
    }
    toml.push_str(&format!(
        "kernel = \"zImage\"\ndtb = \"{}\"\ninitramfs = \"{}\"\n",
        inp.dtb_name, inp.initramfs_out_name
    ));
    if let Some((ref s1_name, _)) = inp.two_stage.stage1 {
        toml.push_str(&format!("stage1_bin = \"{s1_name}\"\n"));
    }
    if let Some((ref ov_name, _)) = inp.two_stage.stage2_overlay {
        toml.push_str(&format!("stage2_overlay = \"{ov_name}\"\n"));
    }
    if let Some((ref si_name, _)) = inp.two_stage.slot_initramfs {
        toml.push_str(&format!("slot_initramfs = \"{si_name}\"\n"));
    }
    if let Some(ref s1_ver) = inp.two_stage.stage1_version {
        toml.push_str(&format!("mzd_boot_version = \"{s1_ver}\"\n"));
    }
    if let Some(ref extra) = inp.guest.cmdline_extra {
        toml.push_str(&format!("cmdline = \"{extra}\"\n"));
    }
    toml.push_str("\n[sha256]\n");
    if let Some((_, ko_sha)) = inp.kexec_staged {
        toml.push_str(&format!("kexec_module = \"{}\"\n", ko_sha.to_hex()));
    }
    toml.push_str(&format!(
        "kernel = \"{}\"\ndtb = \"{}\"\ninitramfs = \"{}\"\n",
        inp.zimage_sha.to_hex(),
        inp.dtb_sha.to_hex(),
        inp.initramfs_sha.to_hex()
    ));
    if let Some((_, s1_sha)) = inp.two_stage.stage1 {
        toml.push_str(&format!("stage1_bin = \"{}\"\n", s1_sha.to_hex()));
    }
    if let Some((_, ov_sha)) = inp.two_stage.stage2_overlay {
        toml.push_str(&format!("stage2_overlay = \"{}\"\n", ov_sha.to_hex()));
    }
    if let Some((_, si_sha)) = inp.two_stage.slot_initramfs {
        toml.push_str(&format!("slot_initramfs = \"{}\"\n", si_sha.to_hex()));
    }
    if let Some(rf_sha) = inp.rootfs_tar_sha256 {
        toml.push_str(&format!("rootfs_tar = \"{}\"\n", rf_sha.to_hex()));
    }
    toml.push_str(
        "\n[safety]\nmax_unsettled_boots = 2\ndefer_on_reverse = true\nescape_hatch = \"hold-back\"\n",
    );
    toml
}

fn write_manifest_and_sums(
    usb_dir: &Path,
    inp: &CmuBootTomlInputs<'_>,
) -> Result<mzd_boot_kexec::manifest::LiveUsbManifest, PackError> {
    let toml = render_cmu_boot_toml(inp);
    let parsed = parse_manifest(&toml).map_err(|e| {
        PackError::Integrity(format!(
            "generated cmu-boot.toml failed mzd-boot-kexec manifest verification: {e}"
        ))
    })?;
    let toml_sha = sha256_bytes(toml.as_bytes());
    write_file_strict(&usb_dir.join("cmu-boot.toml"), toml.as_bytes())?;

    let mut sum_entries = vec![
        ("zImage", inp.zimage_sha),
        (inp.dtb_name, inp.dtb_sha),
        (inp.initramfs_out_name, inp.initramfs_sha),
        ("cmu-boot.toml", toml_sha),
    ];
    if let Some((ref s1_name, s1_sha)) = inp.two_stage.stage1 {
        sum_entries.push((s1_name.as_str(), s1_sha));
    }
    if let Some((ref ov_name, ov_sha)) = inp.two_stage.stage2_overlay {
        sum_entries.push((ov_name.as_str(), ov_sha));
    }
    if let Some((ref si_name, si_sha)) = inp.two_stage.slot_initramfs {
        sum_entries.push((si_name.as_str(), si_sha));
    }
    if let Some((ko_name, ko_sha)) = inp.kexec_staged {
        sum_entries.push((ko_name, ko_sha));
    }
    if let Some(rf_sha) = inp.rootfs_tar_sha256 {
        sum_entries.push(("rootfs.tar", rf_sha));
    }
    if let Some(tips_sha) = stage_install_tips(usb_dir, &inp.guest.install_tips)? {
        sum_entries.push((INSTALL_TIPS_REL_PATH, tips_sha));
    }
    write_sha256sums(usb_dir, &sum_entries)?;
    Ok(parsed)
}

fn merge_and_compress_initramfs(
    base_initramfs: &[u8],
    layer1_files: std::collections::BTreeMap<String, (u32, Vec<u8>)>,
    layer_entries: std::collections::BTreeMap<String, (u32, Vec<u8>)>,
    guest_entries: std::collections::BTreeMap<String, (u32, Vec<u8>)>,
    fast_zstd: bool,
) -> Result<Vec<u8>, PackError> {
    let mut table = load_base_cpio_table(base_initramfs)?;
    let _ = table.prune_paths(RETIRED_INITRAMFS_PATHS)?;
    for (rel, (mode, data)) in layer1_files {
        table.upsert_regular(&rel, mode, data)?;
    }
    for (rel, (mode, data)) in layer_entries {
        table.upsert_regular(&rel, mode, data)?;
    }
    for (rel, (mode, data)) in guest_entries {
        table.upsert_regular(&rel, mode, data)?;
    }
    let merged_cpio = table.serialize_newc()?;
    compress_initramfs_matching_base(base_initramfs, &merged_cpio, fast_zstd)
}

fn load_guest_lock_and_base(
    opts: &PackOptions,
) -> Result<(GuestManifest, Vec<u8>, KitLock, ExtractedBase), PackError> {
    let guest_raw = read_regular_no_symlink(&opts.guest_manifest_path, 64 * 1024)?;
    let guest_text = std::str::from_utf8(&guest_raw)
        .map_err(|_| PackError::Integrity("mzd-guest.toml is not valid UTF-8".to_string()))?;
    let mut guest = parse_guest_manifest_with_options(guest_text, opts.allow_bench_cmdline)?;
    let effective_guest_toml = if let Some(ref ver_raw) = opts.version_override {
        let v = validate_version_override(ver_raw)?;
        guest.version = Some(v.clone());
        stamp_guest_toml_version(guest_text, &v)
    } else {
        guest_raw
    };

    let lock_raw = read_regular_no_symlink(&opts.lock_path, 64 * 1024)?;
    let lock_text = std::str::from_utf8(&lock_raw)
        .map_err(|_| PackError::Integrity("mzd-kit.lock is not valid UTF-8".to_string()))?;
    let lock = parse_kit_lock(lock_text)?;

    let bundle_path = match &opts.base_bundle_override {
        Some(p) => p.clone(),
        None => opts
            .lock_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&lock.base_bundle),
    };
    let mut base = extract_and_verify_base(&bundle_path, &lock)?;
    if let Some(ref k_ov) = opts.override_kernel {
        base.zimage = read_regular_no_symlink(k_ov, 16 * 1024 * 1024)?;
    }
    if let Some(ref d_ov) = opts.override_dtb {
        base.dtb = read_regular_no_symlink(d_ov, 2 * 1024 * 1024)?;
    }
    Ok((guest, effective_guest_toml, lock, base))
}

/// Execute the full single-pass zero-kernel-compile guest pack pipeline.
pub fn pack_guest(opts: &PackOptions) -> Result<PackReport, PackError> {
    let t0 = Instant::now();
    let fast_zstd = opts.compression.is_fast();
    enforce_fast_mode_policy(fast_zstd)?;
    if opts.rootfs_dir.is_some() && opts.rootfs_tar.is_some() {
        return Err(PackError::Safety(
            "--rootfs-dir and --rootfs-tar are mutually exclusive".to_string(),
        ));
    }
    let (guest, effective_guest_toml, lock, base) = load_guest_lock_and_base(opts)?;

    let cargo_deps = discover_cargo_sdk_deps(&opts.guest_dir);
    let compat_warnings = check_compatibility(&CompatCheckInput {
        tool_version: tool_semver(),
        guest: Some(&guest),
        lock: Some(&lock),
        base_meta: Some(&base.base_meta),
        cargo_deps: (!cargo_deps.is_empty()).then_some(&cargo_deps),
    });

    let layer1_ov = resolve_layer1_overrides(
        &opts.override_layer1_bins,
        opts.override_init_dir.as_deref(),
        opts.allow_host_binary,
    )?;
    let (layers_applied, layer_entries) = collect_layers_entries(opts, &guest, &lock)?;
    let guest_entries = collect_guest_overlay_entries(
        &opts.guest_dir,
        &guest,
        &effective_guest_toml,
        opts.binary_override.as_deref(),
        opts.allow_host_binary,
    )?;
    let layer_overlay_cpio_bytes: usize = layer_entries.values().map(|(_, d)| d.len()).sum();
    let guest_overlay_cpio_bytes: usize = guest_entries.values().map(|(_, d)| d.len()).sum();

    let two_stage_raw = resolve_two_stage_raw(opts, &base, &layer1_ov.stage2_files)?;
    let final_initramfs = merge_and_compress_initramfs(
        &base.initramfs,
        layer1_ov.initramfs_files,
        layer_entries,
        guest_entries,
        fast_zstd,
    )?;

    let usb_dir = opts.out_dir.clone();
    fs::create_dir_all(&usb_dir)
        .map_err(|e| PackError::Io(format!("mkdir {}: {e}", usb_dir.display())))?;

    let zimage_sha = sha256_bytes(&base.zimage);
    let dtb_sha = sha256_bytes(&base.dtb);
    let initramfs_sha = sha256_bytes(&final_initramfs);
    let initramfs_out_name = format!("guest-{}", base.initramfs_name);
    write_file_strict(&usb_dir.join("zImage"), &base.zimage)?;
    write_file_strict(&usb_dir.join(&base.dtb_name), &base.dtb)?;
    write_file_strict(&usb_dir.join(&initramfs_out_name), &final_initramfs)?;

    let kexec_staged = if let Some((ref ko_name, ref ko_bytes)) = base.kexec_ko {
        write_file_strict(&usb_dir.join(ko_name), ko_bytes)?;
        Some((ko_name.as_str(), sha256_bytes(ko_bytes)))
    } else {
        None
    };

    let two_stage = stage_two_stage_and_slot_files(&usb_dir, opts, &base, two_stage_raw)?;
    let (rootfs_tar_bytes, rootfs_tar_sha256) = stage_rootfs_tar(&usb_dir, opts)?;
    let parsed = write_manifest_and_sums(
        &usb_dir,
        &CmuBootTomlInputs {
            guest: &guest,
            dtb_name: &base.dtb_name,
            initramfs_out_name: &initramfs_out_name,
            zimage_sha,
            dtb_sha,
            initramfs_sha,
            kexec_staged,
            two_stage: &two_stage,
            rootfs_tar_sha256,
        },
    )?;

    if opts.diag_marker {
        write_file_strict(&usb_dir.join("MZD_DRIVE_DIAG"), &[])?;
    }
    emit_optional_archives(&usb_dir, opts)?;

    Ok(PackReport {
        guest_id: guest.id,
        kit_version: lock.kit_version,
        profile: lock.profile,
        format: opts.format,
        layers_applied,
        layer_overlay_cpio_bytes,
        guest_overlay_cpio_bytes,
        final_initramfs_bytes: final_initramfs.len(),
        stage1_bin_bytes: two_stage.stage1_bin_bytes,
        stage1_version: two_stage.stage1_version,
        stage2_overlay_bytes: two_stage.stage2_overlay_bytes,
        slot_initramfs_bytes: two_stage.slot_initramfs_bytes,
        zimage_bytes: base.zimage.len(),
        dtb_bytes: base.dtb.len(),
        rootfs_tar_bytes,
        rootfs_tar_sha256,
        elapsed: t0.elapsed(),
        live_usb_dir: Some(usb_dir),
        verified_manifest: Some(parsed),
        compat_warnings,
    })
}

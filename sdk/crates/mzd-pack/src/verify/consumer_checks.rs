// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage 2, 3, 5, and 6 consumer USB stick checks (bench flags, static boot ELFs, archives, caps).

#![forbid(unsafe_code)]

use super::VerifyOptions;
use super::archive_audit::inspect_initramfs_file;
use super::paths::{
    AuditReport, MAX_LIVE_INITRAMFS_BYTES, MAX_LIVE_KERNEL_BYTES,
    find_forbidden_bench_tokens_in_bytes, find_forbidden_bench_tokens_in_text,
    parse_fdt_chosen_bootargs, resolve_no_symlink, sha256_file_stream,
};
use super::tar_scan::inspect_rootfs_tar;
use crate::MAX_STAGE2_OVERLAY_BYTES;
use crate::elf::check_static_musl_elf_file;
use mzd_boot_kexec::manifest::LiveUsbManifest;
use mzd_boot_layout::mzd1::MZD1_MAX_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn check_bench_flags(
    report: &mut AuditReport,
    manifest: Option<&LiveUsbManifest>,
    dtb_full: Option<&(String, PathBuf)>,
    allow_bench: bool,
) {
    let cmdline = manifest.and_then(|m| m.cmdline.as_deref()).unwrap_or("");
    let toml_hits = find_forbidden_bench_tokens_in_text(cmdline);
    if !toml_hits.is_empty() {
        if allow_bench {
            report.warn(format!(
                "--allow-bench: permitting cmu-boot.toml cmdline bench token(s): {toml_hits:?}"
            ));
        } else {
            report.fail(format!(
                "cmu-boot.toml cmdline contains forbidden bench/telnet token(s): {toml_hits:?} (repack without bench flags or pass --allow-bench)"
            ));
        }
    } else {
        report.ok("cmu-boot.toml cmdline: zero bench/telnet tokens");
    }

    let Some((dtb_rel, dtb_path)) = dtb_full else {
        report.fail(
            "DTB bench-flag audit skipped because DTB payload is missing or failed verification",
        );
        return;
    };
    let dtb_bytes = match fs::read(dtb_path) {
        Ok(b) => b,
        Err(e) => {
            report.fail(format!("DTB ({dtb_rel}): read failed: {e}"));
            return;
        }
    };
    match parse_fdt_chosen_bootargs(&dtb_bytes) {
        Err(e) => report.fail(format!("DTB ({dtb_rel}): {e}")),
        Ok(bootargs) => {
            let mut hits = Vec::new();
            if let Some(ba) = bootargs {
                for tok in find_forbidden_bench_tokens_in_text(&ba) {
                    if !hits.contains(&tok) {
                        hits.push(tok);
                    }
                }
            }
            for tok in find_forbidden_bench_tokens_in_bytes(&dtb_bytes) {
                if !hits.contains(&tok) {
                    hits.push(tok);
                }
            }
            if !hits.is_empty() {
                if allow_bench {
                    report.warn(format!(
                        "--allow-bench: permitting raw DTB ({dtb_rel}) bench token(s): {hits:?}"
                    ));
                } else {
                    report.fail(format!(
                        "raw DTB ({dtb_rel}) contains forbidden bench/telnet token(s): {hits:?} (rebuild consumer DTB without --bench or pass --allow-bench)"
                    ));
                }
            } else {
                report.ok(format!(
                    "raw DTB ({dtb_rel}): valid FDT, zero bench/telnet tokens in /chosen/bootargs or strings"
                ));
            }
        }
    }
}

pub(crate) fn check_static_boot_elfs(report: &mut AuditReport, usb_dir: &Path) {
    let candidates = [
        "mzd-carrier",
        "boot/mzd-carrier",
        "option-a2-ffx00",
        "boot/option-a2-ffx00",
    ];
    let mut checked = 0usize;
    for rel in candidates {
        if fs::symlink_metadata(usb_dir.join(rel)).is_err() {
            continue;
        }
        match resolve_no_symlink(usb_dir, rel, false) {
            Err(e) => report.fail(format!("{rel}: {e}")),
            Ok((full, _)) => match check_static_musl_elf_file(&full) {
                Err(e) => report.fail(format!("{rel}: {e}")),
                Ok(rep) if rep.is_ok() => {
                    report.ok(format!(
                        "{rel}: stripped static ARMv7 musl ELF ({} B)",
                        rep.size_bytes
                    ));
                    checked += 1;
                }
                Ok(rep) => {
                    report.fail(format!(
                        "{rel}: failed stripped static ARMv7 musl ELF check: {}",
                        rep.violations.join("; ")
                    ));
                    checked += 1;
                }
            },
        }
    }
    if checked == 0 {
        report.ok("No mzd-carrier or option-a2-ffx00 binaries present on stick");
    }
}

pub(crate) fn check_archives(
    report: &mut AuditReport,
    usb_dir: &Path,
    manifest: Option<&LiveUsbManifest>,
    reported_rootfs_errors: &mut BTreeSet<String>,
    opts: &VerifyOptions,
) {
    let mut cprxd_checked = 0usize;
    for rf_rel in ["rootfs.tar", "boot/rootfs.tar"] {
        if fs::symlink_metadata(usb_dir.join(rf_rel)).is_ok() {
            match resolve_no_symlink(usb_dir, rf_rel, false) {
                Ok((rf_path, _)) => {
                    cprxd_checked += inspect_rootfs_tar(
                        report,
                        &rf_path,
                        rf_rel,
                        &opts.canonical_carplay_vault,
                        &opts.retired_carplay_vault,
                        opts.strict_consumer,
                    );
                }
                Err(e) => {
                    if reported_rootfs_errors.insert(rf_rel.to_string()) {
                        report.fail(format!("{rf_rel}: {e}"));
                    }
                }
            }
        }
    }

    let mut ir_rels: Vec<String> = Vec::new();
    let slot_rel = manifest
        .and_then(|m| m.slot_initramfs.as_ref())
        .map(|p| p.to_string_lossy().into_owned());
    if let Some(ir) = manifest.and_then(|m| m.initramfs.as_ref()) {
        ir_rels.push(ir.to_string_lossy().into_owned());
    }
    if let Some(ref sr) = slot_rel
        && !ir_rels.contains(sr)
    {
        ir_rels.push(sr.clone());
    }
    for sub in ["", "boot"] {
        let scan_dir = if sub.is_empty() {
            usb_dir.to_path_buf()
        } else {
            usb_dir.join(sub)
        };
        if let Ok(meta) = fs::symlink_metadata(&scan_dir)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
            && let Ok(entries) = fs::read_dir(&scan_dir)
        {
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                if name.starts_with("guest-initramfs") && name.contains(".cpio") {
                    let rel = if sub.is_empty() {
                        name
                    } else {
                        format!("{sub}/{name}")
                    };
                    if !ir_rels.contains(&rel) {
                        ir_rels.push(rel);
                    }
                }
            }
        }
    }

    for ir_rel in ir_rels {
        match resolve_no_symlink(usb_dir, &ir_rel, false) {
            Err(e) => report.fail(format!("initramfs `{ir_rel}`: {e}")),
            Ok((ir_path, _)) => {
                cprxd_checked += inspect_initramfs_file(
                    report,
                    &ir_path,
                    &ir_rel,
                    &opts.canonical_carplay_vault,
                    &opts.retired_carplay_vault,
                    slot_rel.as_deref() == Some(ir_rel.as_str()),
                    opts.strict_consumer,
                );
            }
        }
    }

    if cprxd_checked == 0 {
        report.ok(
            "No cprxd binary present in rootfs.tar or initramfs archives (non-CarPlay OS; N/A)",
        );
    }
}

pub(crate) fn check_payload_caps_and_diag(
    report: &mut AuditReport,
    usb_dir: &Path,
    payload_sizes: &BTreeMap<&'static str, u64>,
    opts: &VerifyOptions,
) {
    for sub in ["", "boot"] {
        let scan_dir = if sub.is_empty() {
            usb_dir.to_path_buf()
        } else {
            usb_dir.join(sub)
        };
        if let Ok(meta) = fs::symlink_metadata(&scan_dir)
            && !meta.file_type().is_symlink()
            && meta.is_dir()
            && let Ok(entries) = fs::read_dir(&scan_dir)
        {
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                if name.starts_with("mzd-boot-") && name.contains(".cpio") {
                    let rel = if sub.is_empty() {
                        name
                    } else {
                        format!("{sub}/{name}")
                    };
                    report.fail(format!(
                        "retired legacy mzd-boot initramfs file found on stick: `{rel}` (Two-Stage uses stage1_bin + stage2_overlay)"
                    ));
                }
            }
        }
    }

    if let (Some(&s1_sz), Some(&ov_sz)) = (
        payload_sizes.get("stage1_bin"),
        payload_sizes.get("stage2_overlay"),
    ) {
        report.ok(format!(
            "Two-Stage #37/#38 active: Stage 1 ({s1_sz} B <= {MZD1_MAX_BYTES} B in /dev/ffx00) + Stage 2 overlay ({ov_sz} B <= {MAX_STAGE2_OVERLAY_BYTES} B on 16 MiB p3)"
        ));
    } else if let (Some(&k_sz), Some(&d_sz)) =
        (payload_sizes.get("kernel"), payload_sizes.get("dtb"))
    {
        let k_plus_dtb = k_sz.saturating_add(d_sz);
        let ir_bytes = payload_sizes.get("initramfs").copied().unwrap_or(0);
        let mut cap_ok = true;
        if k_plus_dtb > MAX_LIVE_KERNEL_BYTES {
            report.fail(format!(
                "Live-USB zImage+DTB ({k_plus_dtb} B) exceeds Live-USB carrier ceiling ({MAX_LIVE_KERNEL_BYTES} B = 16 MiB)"
            ));
            cap_ok = false;
        }
        if ir_bytes > MAX_LIVE_INITRAMFS_BYTES {
            report.fail(format!(
                "Live-USB initramfs ({ir_bytes} B) exceeds Live-USB carrier ceiling ({MAX_LIVE_INITRAMFS_BYTES} B = 64 MiB)"
            ));
            cap_ok = false;
        }
        if cap_ok {
            report.ok(format!(
                "Live-USB payload caps verified (zImage+DTB = {k_plus_dtb} B <= 16 MiB, initramfs = {ir_bytes} B <= 64 MiB)"
            ));
        }
    } else {
        report.fail("Payload size check skipped because kernel or dtb payload is missing");
    }

    let diag_probe = usb_dir.join("MZD_DRIVE_DIAG");
    if opts.expect_diag {
        match resolve_no_symlink(usb_dir, "MZD_DRIVE_DIAG", false) {
            Err(e) => report.fail(format!("MZD_DRIVE_DIAG expected by --expect-diag: {e}")),
            Ok((_, st)) if st.len() != 0 => {
                report.fail(format!(
                    "expected 0-byte MZD_DRIVE_DIAG, got {} bytes",
                    st.len()
                ));
            }
            Ok((p, _)) => {
                if let Ok((_, sha)) = sha256_file_stream(&p) {
                    report.receipts.insert("MZD_DRIVE_DIAG".to_string(), sha);
                }
                report.ok("Live-USB diag sentinel armed: MZD_DRIVE_DIAG (0 B)");
            }
        }
    } else if opts.strict_consumer && fs::symlink_metadata(&diag_probe).is_ok() {
        report.fail(
            "unexpected MZD_DRIVE_DIAG sentinel in non-diag Live-USB directory (pass --expect-diag if intentional)",
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage 1..6 consumer USB stick verifier orchestrator (`mzd-pack verify --strict-consumer`).

#![forbid(unsafe_code)]

use super::VerifyOptions;
use super::bootstrap::check_bootstrapper;
use super::consumer_checks::{
    check_archives, check_bench_flags, check_payload_caps_and_diag, check_static_boot_elfs,
};
use super::paths::{
    AuditReport, MAX_MANIFEST_BYTES, parse_sha256sums_file, resolve_no_symlink, sha256_file_stream,
};
use super::two_stage::{
    verify_mzd1_stage1_file, verify_slot_initramfs_file, verify_stage2_overlay_file,
};
use crate::json::{JsonValue, to_pretty_json};
use crate::write_file_strict;
use mzd_boot_kexec::manifest::{LiveUsbManifest, parse_manifest};
use option_a2_ffx00::sha256::Digest as A2Digest;
use option_a2_ffx00::tar_stream::{validate_tar_file_header, verify_cpio_zst_file};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

fn read_magic6(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let mut buf = Vec::with_capacity(6);
    f.by_ref().take(6).read_to_end(&mut buf)?;
    Ok(buf)
}

fn manifest_payload_pairs(m: &LiveUsbManifest) -> Vec<(&'static str, String, String)> {
    let mut pairs = vec![
        (
            "kernel",
            m.kernel.to_string_lossy().into_owned(),
            m.kernel_sha256.to_hex(),
        ),
        (
            "dtb",
            m.dtb.to_string_lossy().into_owned(),
            m.dtb_sha256.to_hex(),
        ),
    ];
    if let (Some(p), Some(s)) = (&m.kexec_module, m.kexec_module_sha256) {
        pairs.push(("kexec_module", p.to_string_lossy().into_owned(), s.to_hex()));
    }
    if let (Some(p), Some(s)) = (&m.initramfs, m.initramfs_sha256) {
        pairs.push(("initramfs", p.to_string_lossy().into_owned(), s.to_hex()));
    }
    if let (Some(p), Some(s)) = (&m.stage1_bin, m.stage1_bin_sha256) {
        pairs.push(("stage1_bin", p.to_string_lossy().into_owned(), s.to_hex()));
    }
    if let (Some(p), Some(s)) = (&m.stage2_overlay, m.stage2_overlay_sha256) {
        pairs.push((
            "stage2_overlay",
            p.to_string_lossy().into_owned(),
            s.to_hex(),
        ));
    }
    if let (Some(p), Some(s)) = (&m.slot_initramfs, m.slot_initramfs_sha256) {
        pairs.push((
            "slot_initramfs",
            p.to_string_lossy().into_owned(),
            s.to_hex(),
        ));
    }
    pairs
}

fn check_duplicate_rootfs_sha_keys(toml_text: &str) -> Result<(), String> {
    let mut in_sha = false;
    let mut count = 0usize;
    for raw in toml_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_sha = line[1..line.len() - 1].trim() == "sha256";
            continue;
        }
        if in_sha
            && let Some((k, _)) = line.split_once('=')
            && matches!(k.trim(), "rootfs_tar" | "rootfs_tar_sha256")
        {
            count += 1;
        }
    }
    if count > 1 {
        return Err("duplicate [sha256] rootfs_tar / rootfs_tar_sha256 key".to_string());
    }
    Ok(())
}

fn verify_manifest_stage(
    report: &mut AuditReport,
    usb_dir: &std::path::Path,
    payload_sizes: &mut BTreeMap<&'static str, u64>,
    dtb_full: &mut Option<(String, PathBuf)>,
) -> Option<LiveUsbManifest> {
    let toml_path = match resolve_no_symlink(usb_dir, "cmu-boot.toml", false) {
        Err(e) => {
            report.fail(format!("cmu-boot.toml: {e}"));
            return None;
        }
        Ok((_, st)) if st.len() == 0 || st.len() > MAX_MANIFEST_BYTES => {
            report.fail(format!("cmu-boot.toml invalid size ({} bytes)", st.len()));
            return None;
        }
        Ok((p, _)) => p,
    };
    let toml_text = match fs::read_to_string(&toml_path) {
        Err(e) => {
            report.fail(format!("cmu-boot.toml read failed: {e}"));
            return None;
        }
        Ok(s) => s,
    };
    if let Err(e) = check_duplicate_rootfs_sha_keys(&toml_text) {
        report.fail(format!("cmu-boot.toml parse failed: {e}"));
        return None;
    }
    let m = match parse_manifest(&toml_text) {
        Err(e) => {
            report.fail(format!("cmu-boot.toml parse failed: {e}"));
            return None;
        }
        Ok(m) => m,
    };
    if !m.safety.defer_on_reverse {
        report.fail("cmu-boot.toml: [safety].defer_on_reverse = false violates FMVSS 111 default");
    }
    if m.stage1_bin.is_some() != m.stage2_overlay.is_some() {
        report.fail("cmu-boot.toml must declare `stage1_bin` and `stage2_overlay` together");
    }
    report.ok(format!(
        "cmu-boot.toml schema=1 valid (name={:?}, board={:?})",
        m.name, m.board
    ));
    for (pkey, prel, expected_hex) in manifest_payload_pairs(&m) {
        let Ok((pfull, _)) = resolve_no_symlink(usb_dir, &prel, false).inspect_err(|e| {
            report.fail(format!("cmu-boot.toml `{pkey}` ({prel}): {e}"));
        }) else {
            continue;
        };
        match sha256_file_stream(&pfull) {
            Err(e) => report.fail(format!("cmu-boot.toml `{pkey}` ({prel}): {e}")),
            Ok((_, actual)) if actual != expected_hex => {
                report.fail(format!(
                    "cmu-boot.toml `{pkey}` ({prel}) SHA-256 mismatch: expected {expected_hex}, got {actual}"
                ));
            }
            Ok((psz, actual)) => {
                payload_sizes.insert(pkey, psz);
                report.receipts.insert(prel.clone(), actual);
                if pkey == "dtb" {
                    *dtb_full = Some((prel.clone(), pfull.clone()));
                }
                report.ok(format!(
                    "manifest `{pkey}` ({prel}): {psz} B, SHA-256 verified"
                ));
                match pkey {
                    "stage1_bin" => verify_mzd1_stage1_file(report, &pfull, &prel),
                    "stage2_overlay" => verify_stage2_overlay_file(report, &pfull, &prel),
                    "slot_initramfs" => verify_slot_initramfs_file(report, &pfull, &prel),
                    _ => {}
                }
            }
        }
    }
    Some(m)
}

fn verify_manifest_cross_sums(
    report: &mut AuditReport,
    usb_dir: &std::path::Path,
    m: &LiveUsbManifest,
    root_sums: &BTreeMap<String, String>,
    reported_rootfs_errors: &mut BTreeSet<String>,
    allow_no_rootfs: bool,
) {
    for (pkey, prel, expected) in manifest_payload_pairs(m) {
        match root_sums.get(&prel) {
            None => report.fail(format!(
                "SHA256SUMS missing manifest `{pkey}` entry `{prel}`"
            )),
            Some(got) if got != &expected => report.fail(format!(
                "SHA256SUMS digest for `{prel}` disagrees with cmu-boot.toml [sha256].{pkey}"
            )),
            Some(_) => {}
        }
    }

    let is_two_stage = m.stage1_bin.is_some() || m.stage2_overlay.is_some();
    let require_rootfs = is_two_stage && !allow_no_rootfs;

    let mut found_rootfs = Vec::new();
    let manifest_rf_hex = m.rootfs_tar_sha256.map(|d| d.to_hex());
    for rf_rel in ["rootfs.tar", "boot/rootfs.tar"] {
        if fs::symlink_metadata(usb_dir.join(rf_rel)).is_err() {
            continue;
        }
        found_rootfs.push(rf_rel);
        match resolve_no_symlink(usb_dir, rf_rel, false) {
            Err(e) => {
                report.fail(format!("{rf_rel}: {e}"));
                reported_rootfs_errors.insert(rf_rel.to_string());
            }
            Ok((rf_full, st)) => {
                if st.len() == 0 {
                    report.fail(format!("{rf_rel} is empty"));
                    reported_rootfs_errors.insert(rf_rel.to_string());
                } else if let Err(e) = validate_tar_file_header(&rf_full) {
                    report.fail(format!("invalid {rf_rel}: {e}"));
                    reported_rootfs_errors.insert(rf_rel.to_string());
                }
                match root_sums.get(rf_rel) {
                    None => report.fail(format!(
                        "{rf_rel} is present on stick but missing from root SHA256SUMS"
                    )),
                    Some(sum_hex) => {
                        report.receipts.insert(rf_rel.to_string(), sum_hex.clone());
                        if let Some(ref exp) = manifest_rf_hex
                            && sum_hex != exp
                        {
                            report.fail(format!(
                                "cmu-boot.toml [sha256].rootfs_tar ({exp}) disagrees with {rf_rel} in SHA256SUMS ({sum_hex})"
                            ));
                        }
                    }
                }
            }
        }
    }
    if manifest_rf_hex.is_some() && found_rootfs.is_empty() {
        report.fail(
            "cmu-boot.toml declares [sha256].rootfs_tar but neither rootfs.tar nor boot/rootfs.tar exists on stick",
        );
    }
    if require_rootfs && !found_rootfs.is_empty() && manifest_rf_hex.is_none() {
        report.fail(
            "Two-Stage bundle includes rootfs.tar but cmu-boot.toml is missing [sha256].rootfs_tar",
        );
    }
    if require_rootfs && found_rootfs.is_empty() {
        match (&m.initramfs, m.initramfs_sha256) {
            (Some(ir_rel), Some(ir_sha)) => {
                let ir_full = usb_dir.join(ir_rel);
                if ir_full.is_file() {
                    let head = read_magic6(&ir_full).unwrap_or_default();
                    if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
                        || head.starts_with(b"070701")
                        || head.starts_with(b"070702")
                    {
                        if let Err(e) = verify_cpio_zst_file(&ir_full, Some(A2Digest(ir_sha.0))) {
                            report.fail(format!(
                                "Two-Stage unified initramfs {} failed Stage-2 extraction verification: {e}",
                                ir_rel.display()
                            ));
                        } else {
                            report.ok(format!(
                                "Two-Stage unified initramfs {} verified via Stage-2 cpio_zst extractor",
                                ir_rel.display()
                            ));
                        }
                    } else {
                        report.fail(format!(
                            "Two-Stage unified initramfs {} uses non-Zstd/non-CPIO compression unsupported by Stage-2 extractor (supply rootfs.tar or pass --allow-no-rootfs for legacy live-only bundles)",
                            ir_rel.display()
                        ));
                    }
                }
            }
            _ => {
                report.fail(
                    "Two-Stage bundle is missing both rootfs.tar ([sha256].rootfs_tar) and unified initramfs (pass --allow-no-rootfs for legacy live-only bundles)",
                );
            }
        }
    }
}

fn verify_sha256sums_stage(
    report: &mut AuditReport,
    usb_dir: &std::path::Path,
    parsed_manifest: Option<&LiveUsbManifest>,
    reported_rootfs_errors: &mut BTreeSet<String>,
    allow_no_rootfs: bool,
) {
    let sums_path = match resolve_no_symlink(usb_dir, "SHA256SUMS", false) {
        Err(e) => {
            report.fail(format!("SHA256SUMS: {e}"));
            return;
        }
        Ok((p, _)) => p,
    };
    let root_sums = match parse_sha256sums_file(&sums_path, "SHA256SUMS") {
        Err(e) => {
            report.fail(e);
            return;
        }
        Ok(m) => m,
    };
    let mut verified = 0usize;
    for (rel, expected) in &root_sums {
        match resolve_no_symlink(usb_dir, rel, false) {
            Err(e) => report.fail(format!("SHA256SUMS entry `{rel}`: {e}")),
            Ok((fpath, _)) => match sha256_file_stream(&fpath) {
                Err(e) => report.fail(format!("SHA256SUMS entry `{rel}`: {e}")),
                Ok((_, actual)) if actual != *expected => {
                    report.fail(format!(
                        "SHA256SUMS mismatch for `{rel}`: expected {expected}, got {actual}"
                    ));
                }
                Ok(_) => verified += 1,
            },
        }
    }
    if verified == root_sums.len() {
        report.ok(format!(
            "SHA256SUMS: all {verified}/{} entries verified",
            root_sums.len()
        ));
    }
    if let Some(m) = parsed_manifest {
        verify_manifest_cross_sums(
            report,
            usb_dir,
            m,
            &root_sums,
            reported_rootfs_errors,
            allow_no_rootfs,
        );
    }
}

/// Run the full Stage 1..6 read-only consumer USB stick audit.
pub(crate) fn run_consumer_stick_audit(opts: &VerifyOptions) -> AuditReport {
    let mut report = AuditReport::default();
    let usb_dir = &opts.dir;

    match fs::symlink_metadata(usb_dir) {
        Err(e) => {
            report.fail(format!(
                "cannot access <USB_DIR> `{}`: {e}",
                usb_dir.display()
            ));
            return report;
        }
        Ok(st) if st.file_type().is_symlink() => {
            report.fail(format!(
                "<USB_DIR> must not be a symlink: `{}`",
                usb_dir.display()
            ));
            return report;
        }
        Ok(st) if !st.is_dir() => {
            report.fail(format!(
                "<USB_DIR> is not a directory: `{}`",
                usb_dir.display()
            ));
            return report;
        }
        Ok(_) => {}
    }

    // [1/6] cmu-boot.toml & SHA256SUMS integrity
    let mut payload_sizes: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut dtb_full: Option<(String, PathBuf)> = None;
    let parsed_manifest =
        verify_manifest_stage(&mut report, usb_dir, &mut payload_sizes, &mut dtb_full);
    let mut reported_rootfs_errors: BTreeSet<String> = BTreeSet::new();
    verify_sha256sums_stage(
        &mut report,
        usb_dir,
        parsed_manifest.as_ref(),
        &mut reported_rootfs_errors,
        opts.allow_no_rootfs,
    );

    // [2/6] Bench/telnet cmdline flag guard (cmu-boot.toml + raw DTB)
    check_bench_flags(
        &mut report,
        parsed_manifest.as_ref(),
        dtb_full.as_ref(),
        opts.allow_bench,
    );

    // [3/6] Static stripped ARMv7 musl ELF audit (mzd-carrier / option-a2-ffx00)
    check_static_boot_elfs(&mut report, usb_dir);

    // [4/6] Stock USB bootstrapper & Kenatia .up trigger audit
    check_bootstrapper(&mut report, usb_dir);

    // [5/6] cprxd BlueZ-DBus & Mesa shader-cache & WL128x NVS archive inspection
    check_archives(
        &mut report,
        usb_dir,
        parsed_manifest.as_ref(),
        &mut reported_rootfs_errors,
        opts,
    );

    // [6/6] Payload size caps, Two-Stage contract, install-tips & diag sentinel check
    check_payload_caps_and_diag(&mut report, usb_dir, &payload_sizes, opts);
    if let Err(e) = super::verify_install_tips_in_live_usb(usb_dir) {
        report.fail(format!("install-tips: {e}"));
    }

    if report.is_ok()
        && let Some(ref receipt_path) = opts.receipt_json
    {
        let obj: BTreeMap<String, JsonValue> = report
            .receipts
            .iter()
            .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
            .collect();
        let body = format!("{}\n", to_pretty_json(&JsonValue::Object(obj)));
        if let Err(e) = write_file_strict(receipt_path, body.as_bytes()) {
            report.fail(format!("failed writing --receipt-json: {e}"));
        }
    }

    report
}

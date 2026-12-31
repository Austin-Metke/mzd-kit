// SPDX-License-Identifier: GPL-3.0-or-later
//! Stage 4 verifier: Stock USB bootstrapper (`mzd-bootstrap/`) & exact 178-char Kenatia `.up` trigger.

#![forbid(unsafe_code)]

use super::paths::{AuditReport, parse_sha256sums_file, resolve_no_symlink, sha256_file_stream};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Exact 178-char Kenatia zero-serial 74.00.324A+ `jci-autoupdate` trigger filename.
pub(crate) const V74_UP_TRIGGER: &str = concat!(
    "$(S=${HOME%root}; N=0; for D in sda1 sdb1 sdc1 sdd1; do ",
    "P=${S}tmp${S}mnt${S}$D; I=$P${S}mzd-bootstrap${S}run.sh; ",
    "[ -f $I ] && { N=$((N+1)); F=$I; }; done; [ $N = 1 ] && sh $F).up"
);

pub(crate) const REQUIRED_BOOTSTRAP_FILES: &[&str] = &[
    "mzd-bootstrap.sh",
    "mzd-bootstrap-lib.sh",
    "mzd-bootstrap-hook.sh",
    "mzd-bootstrap-hook-lib.sh",
    "mzd-oem-prompt.sh",
    "mzd-oem-prompt-http.sh",
    "mzd-oem-prompt-bundle.sh",
    "mzd-oem-prompt-opera.sh",
    "mzd-oem-prompt-actions.sh",
    "mzd-oem-prompt.js",
];

fn verify_bootstrap_dir_and_sums(report: &mut AuditReport, usb_dir: &Path) {
    if let Err(e) = resolve_no_symlink(usb_dir, "mzd-bootstrap", true) {
        report.fail(format!("mzd-bootstrap: {e}"));
        return;
    }
    match resolve_no_symlink(usb_dir, "mzd-bootstrap/run.sh", false) {
        Err(e) => report.fail(format!("mzd-bootstrap/run.sh: {e}")),
        Ok((_, st)) if st.len() == 0 => {
            report.fail("mzd-bootstrap/run.sh is empty (0 bytes)");
        }
        Ok((_, st)) => {
            report.ok(format!("mzd-bootstrap/run.sh present ({} B)", st.len()));
        }
    }

    let sums_path = match resolve_no_symlink(usb_dir, "mzd-bootstrap/SHA256SUMS", false) {
        Err(e) => {
            report.fail(format!("mzd-bootstrap/SHA256SUMS: {e}"));
            return;
        }
        Ok((p, _)) => p,
    };
    let bsums = match parse_sha256sums_file(&sums_path, "mzd-bootstrap/SHA256SUMS") {
        Err(e) => {
            report.fail(e);
            return;
        }
        Ok(m) => m,
    };
    let req_set: BTreeSet<&str> = REQUIRED_BOOTSTRAP_FILES.iter().copied().collect();
    for &req_script in REQUIRED_BOOTSTRAP_FILES {
        if !bsums.contains_key(req_script) {
            report.fail(format!(
                "mzd-bootstrap/SHA256SUMS missing required entry `{req_script}`"
            ));
        }
    }
    let unexpected: Vec<&String> = bsums
        .keys()
        .filter(|k| !req_set.contains(k.as_str()))
        .collect();
    if !unexpected.is_empty() {
        report.fail(format!(
            "mzd-bootstrap/SHA256SUMS contains unexpected entry/entries (Stock run.sh rejects unknown entries): {unexpected:?}"
        ));
    }
    let mut b_ok = 0usize;
    for (brel, bhex) in &bsums {
        let rel_full = format!("mzd-bootstrap/{brel}");
        match resolve_no_symlink(usb_dir, &rel_full, false) {
            Err(e) => report.fail(format!("{rel_full}: {e}")),
            Ok((bfull, _)) => match sha256_file_stream(&bfull) {
                Err(e) => report.fail(format!("{rel_full}: {e}")),
                Ok((_, bactual)) if bactual != *bhex => {
                    report.fail(format!(
                        "{rel_full} SHA-256 mismatch: expected {bhex}, got {bactual}"
                    ));
                }
                Ok(_) => b_ok += 1,
            },
        }
    }
    if b_ok == bsums.len()
        && unexpected.is_empty()
        && REQUIRED_BOOTSTRAP_FILES
            .iter()
            .all(|r| bsums.contains_key(*r))
    {
        report.ok(format!(
            "mzd-bootstrap/SHA256SUMS: all {b_ok}/{} entries verified",
            bsums.len()
        ));
    }
}

pub(crate) fn check_bootstrapper(report: &mut AuditReport, usb_dir: &Path) {
    let has_bootstrap_dir = fs::symlink_metadata(usb_dir.join("mzd-bootstrap")).is_ok();
    let has_jci_marker = fs::symlink_metadata(usb_dir.join("jci-autoupdate")).is_ok();
    let mut root_up_files: Vec<String> = fs::read_dir(usb_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let s = e.file_name().to_string_lossy().into_owned();
            s.ends_with(".up").then_some(s)
        })
        .collect();
    root_up_files.sort();

    if !has_bootstrap_dir && !has_jci_marker && root_up_files.is_empty() {
        report.ok("No mzd-bootstrap/ directory present on stick (bootstrapper checks N/A)");
        return;
    }

    verify_bootstrap_dir_and_sums(report, usb_dir);

    match resolve_no_symlink(usb_dir, "jci-autoupdate", false) {
        Err(e) => report.fail(format!("jci-autoupdate: {e}")),
        Ok((_, st)) if st.len() != 0 => {
            report.fail(format!(
                "jci-autoupdate must be a 0-byte marker file (got {} B)",
                st.len()
            ));
        }
        Ok(_) => report.ok("jci-autoupdate 0-byte marker verified"),
    }

    match resolve_no_symlink(usb_dir, V74_UP_TRIGGER, false) {
        Err(e) => report.fail(format!(
            "missing exact {}-char Kenatia .up trigger file ({e})",
            V74_UP_TRIGGER.len()
        )),
        Ok((_, st)) if st.len() != 0 => {
            report.fail(format!(
                "Kenatia .up trigger must be 0 bytes (got {} B)",
                st.len()
            ));
        }
        Ok(_) => report.ok(format!(
            "exact {}-char Kenatia .up trigger verified (0 B)",
            V74_UP_TRIGGER.len()
        )),
    }

    let stray_ups: Vec<&String> = root_up_files
        .iter()
        .filter(|u| u.as_str() != V74_UP_TRIGGER)
        .collect();
    if !stray_ups.is_empty() {
        report.fail(format!(
            "unexpected stray *.up file(s) at USB root: {stray_ups:?}"
        ));
    }

    if fs::symlink_metadata(usb_dir.join("UNINSTALL_MZD_BOOTSTRAP")).is_ok() {
        report.fail("UNINSTALL_MZD_BOOTSTRAP marker found on consumer OS stick");
    }

    if fs::symlink_metadata(usb_dir.join("mzd-carrier")).is_err() {
        report.fail(
            "mzd-bootstrap/ is present alongside cmu-boot.toml, but root `mzd-carrier` is missing",
        );
    }
}

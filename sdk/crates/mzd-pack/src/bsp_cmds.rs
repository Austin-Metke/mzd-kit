// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust BSP artifact builders (`mzd-pack stage2-overlay` and `mzd-pack base-bundle`).

#![forbid(unsafe_code)]

pub use crate::slot_initramfs::{SlotInitramfsOptions, build_slot_initramfs};

use crate::elf::{check_static_musl_elf_bytes, contains_bytes};
use crate::json::{JsonValue, to_pretty_json};
use crate::tar::compress_gzip_deterministic;
use crate::tar_writer::{TarBuilder, encode_tar_for_path};
use crate::{
    MAX_STAGE2_OVERLAY_BYTES, PackError, read_regular_no_symlink, sha256_bytes, write_file_strict,
};
use mzd_boot_layout::mzd1::{MZD1_MAX_BYTES, parse_and_verify_mzd1};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(crate) fn push_cpio_entry(
    buf: &mut Vec<u8>,
    ino: &mut u32,
    name: &str,
    mode: u32,
    nlink: u32,
    data: &[u8],
) {
    let nb = name.as_bytes();
    let hdr = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        *ino,
        mode,
        0u32,
        0u32,
        nlink,
        0u32,
        data.len(),
        0u32,
        0u32,
        0u32,
        0u32,
        nb.len() + 1,
        0u32
    );
    *ino = ino.saturating_add(1);
    buf.extend_from_slice(hdr.as_bytes());
    buf.extend_from_slice(nb);
    buf.push(0);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
    buf.extend_from_slice(data);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// Build deterministic Pure-Stock-3.0.35 Stage 2 overlay (`stage2-overlay.cpio.gz` or `.cpio`).
pub fn build_stage2_overlay(
    option_a2_path: &Path,
    carrier_path: &Path,
    kexec_ko_path: &Path,
    out_path: &Path,
) -> Result<(usize, usize, String), PackError> {
    let opt_a2 = read_regular_no_symlink(option_a2_path, MAX_STAGE2_OVERLAY_BYTES)?;
    let carrier = read_regular_no_symlink(carrier_path, MAX_STAGE2_OVERLAY_BYTES)?;
    let kexec_ko = read_regular_no_symlink(kexec_ko_path, MAX_STAGE2_OVERLAY_BYTES)?;
    if opt_a2.is_empty() || carrier.is_empty() || kexec_ko.is_empty() {
        return Err(PackError::Safety(
            "stage2-overlay inputs must be non-empty regular files".to_string(),
        ));
    }

    let rep_a2 = check_static_musl_elf_bytes(&opt_a2, "option-a2-ffx00 (/mzd-boot)");
    if !rep_a2.is_ok() {
        return Err(PackError::Safety(rep_a2.violations.join("; ")));
    }
    let rep_car = check_static_musl_elf_bytes(&carrier, "mzd-carrier (/bin/mzd-carrier)");
    if !rep_car.is_ok() {
        return Err(PackError::Safety(rep_car.violations.join("; ")));
    }
    if kexec_ko.len() < 52 || &kexec_ko[0..4] != b"\x7fELF" {
        return Err(PackError::Safety(
            "oc_kexec_jump.ko is not an ELF object".to_string(),
        ));
    }
    if !contains_bytes(&kexec_ko, b"glkx_abi=v2_cached")
        || !contains_bytes(&kexec_ko, b"glkx_stock_pid1=1")
    {
        return Err(PackError::Safety(
            "oc_kexec_jump.ko missing required glkx_abi=v2_cached / glkx_stock_pid1=1 ABI markers"
                .to_string(),
        ));
    }

    let mut raw = Vec::new();
    let mut ino = 1u32;
    push_cpio_entry(&mut raw, &mut ino, "bin", 0o040755, 2, &[]);
    push_cpio_entry(&mut raw, &mut ino, "bin/mzd-carrier", 0o100755, 1, &carrier);
    push_cpio_entry(&mut raw, &mut ino, "lib", 0o040755, 2, &[]);
    push_cpio_entry(&mut raw, &mut ino, "lib/mzd-boot", 0o040755, 2, &[]);
    push_cpio_entry(
        &mut raw,
        &mut ino,
        "lib/mzd-boot/oc_kexec_jump.ko",
        0o100644,
        1,
        &kexec_ko,
    );
    push_cpio_entry(&mut raw, &mut ino, "mzd-boot", 0o100755, 1, &opt_a2);
    let mut zero_ino = 0u32;
    push_cpio_entry(&mut raw, &mut zero_ino, "TRAILER!!!", 0, 1, &[]);

    let fname = out_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let final_bytes = if fname.ends_with(".cpio") {
        raw.clone()
    } else {
        compress_gzip_deterministic(&raw)?
    };
    if final_bytes.len() > MAX_STAGE2_OVERLAY_BYTES {
        return Err(PackError::Safety(format!(
            "stage2-overlay ({} B) exceeds 12 MiB cap",
            final_bytes.len()
        )));
    }
    write_file_strict(out_path, &final_bytes)?;
    let sha = sha256_bytes(&final_bytes).to_hex();
    Ok((final_bytes.len(), raw.len(), sha))
}

/// Options for [`pack_base_bundle`].
#[derive(Debug, Clone)]
pub struct BaseBundleOptions {
    pub kit_version: String,
    pub profile: String,
    pub zimage: PathBuf,
    pub dtb: PathBuf,
    pub initramfs: PathBuf,
    pub kexec_ko: Option<PathBuf>,
    pub stage1_bin: Option<PathBuf>,
    pub stage2_overlay: Option<PathBuf>,
    pub slot_initramfs: Option<PathBuf>,
    pub proprietary_firmware_included: bool,
    pub out_bundle: PathBuf,
}

fn basename_str(p: &Path) -> Result<String, PackError> {
    p.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| PackError::Safety(format!("invalid filename: {}", p.display())))
}

fn add_base_component(
    entries: &mut BTreeMap<String, Vec<u8>>,
    components: &mut BTreeMap<String, JsonValue>,
    key: &str,
    rel: String,
    src: &Path,
    verify_mzd1: bool,
) -> Result<(), PackError> {
    let data = read_regular_no_symlink(src, 128 * 1024 * 1024)?;
    if data.is_empty() {
        return Err(PackError::Safety(format!(
            "base bundle component `{key}` is empty: {}",
            src.display()
        )));
    }
    if verify_mzd1 {
        if data.len() > MZD1_MAX_BYTES {
            return Err(PackError::Safety(format!(
                "stage1_bin exceeds {MZD1_MAX_BYTES} bytes"
            )));
        }
        parse_and_verify_mzd1(&data)
            .map_err(|e| PackError::Integrity(format!("stage1_bin MZD1 check failed: {e}")))?;
    }
    let digest = sha256_bytes(&data).to_hex();
    let mut obj = BTreeMap::new();
    obj.insert("path".to_string(), JsonValue::Str(rel.clone()));
    obj.insert("bytes".to_string(), JsonValue::Int(data.len() as i64));
    obj.insert("sha256".to_string(), JsonValue::Str(digest));
    components.insert(key.to_string(), JsonValue::Object(obj));
    entries.insert(rel, data);
    Ok(())
}

fn build_base_manifest(
    opts: &BaseBundleOptions,
    components: BTreeMap<String, JsonValue>,
) -> Vec<u8> {
    let mut manifest = BTreeMap::new();
    manifest.insert("schema_version".to_string(), JsonValue::Int(1));
    manifest.insert(
        "kit_version".to_string(),
        JsonValue::Str(opts.kit_version.clone()),
    );
    manifest.insert(
        "board".to_string(),
        JsonValue::Str("mazda-gen1".to_string()),
    );
    manifest.insert(
        "arch".to_string(),
        JsonValue::Str("armv7-unknown-linux-gnueabihf".to_string()),
    );
    manifest.insert("profile".to_string(), JsonValue::Str(opts.profile.clone()));
    manifest.insert(
        "proprietary_firmware_included".to_string(),
        JsonValue::Bool(opts.proprietary_firmware_included),
    );
    manifest.insert(
        "kexec_initrd_addr".to_string(),
        JsonValue::Str("0x1C000000".to_string()),
    );
    manifest.insert(
        "runtime_dir".to_string(),
        JsonValue::Str("/run/mzd".to_string()),
    );
    manifest.insert(
        "guest_persist_root".to_string(),
        JsonValue::Str("/var/lib/mzd/guest".to_string()),
    );
    manifest.insert("components".to_string(), JsonValue::Object(components));
    format!("{}\n", to_pretty_json(&JsonValue::Object(manifest))).into_bytes()
}

/// Pack deterministic `mzd-kit-base-<ver>.tar.{zst,gz,}` with `manifest.json` and `SHA256SUMS`.
pub fn pack_base_bundle(opts: &BaseBundleOptions) -> Result<String, PackError> {
    if opts.kit_version.is_empty()
        || !opts
            .kit_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(PackError::Safety(format!(
            "invalid --kit-version `{}`",
            opts.kit_version
        )));
    }
    if opts.profile != "sd-only" && opts.profile != "fastboot-emmc-boot1" {
        return Err(PackError::Safety(format!(
            "invalid --profile `{}` (expected sd-only or fastboot-emmc-boot1)",
            opts.profile
        )));
    }
    if opts.stage1_bin.is_some() != opts.stage2_overlay.is_some() {
        return Err(PackError::Safety(
            "--stage1-bin and --stage2-overlay must be supplied together".to_string(),
        ));
    }

    let prefix = format!("mzd-kit-base-{}", opts.kit_version);
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut components: BTreeMap<String, JsonValue> = BTreeMap::new();

    add_base_component(
        &mut entries,
        &mut components,
        "zimage",
        "zImage".to_string(),
        &opts.zimage,
        false,
    )?;
    add_base_component(
        &mut entries,
        &mut components,
        "dtb",
        format!("dtb/{}", basename_str(&opts.dtb)?),
        &opts.dtb,
        false,
    )?;
    add_base_component(
        &mut entries,
        &mut components,
        "initramfs",
        format!("initramfs/{}", basename_str(&opts.initramfs)?),
        &opts.initramfs,
        false,
    )?;
    if let Some(ref ko) = opts.kexec_ko {
        add_base_component(
            &mut entries,
            &mut components,
            "kexec_ko",
            format!("kexec/{}", basename_str(ko)?),
            ko,
            false,
        )?;
    }
    if let Some(ref s1) = opts.stage1_bin {
        add_base_component(
            &mut entries,
            &mut components,
            "stage1_bin",
            "stage1/mzd-stage1.bin".to_string(),
            s1,
            true,
        )?;
    }
    if let Some(ref s2) = opts.stage2_overlay {
        let ov_name = if basename_str(s2)?.ends_with(".gz") {
            "stage2-overlay.cpio.gz"
        } else {
            "stage2-overlay.cpio"
        };
        add_base_component(
            &mut entries,
            &mut components,
            "stage2_overlay",
            format!("stage2/{ov_name}"),
            s2,
            false,
        )?;
    }
    if let Some(ref si) = opts.slot_initramfs {
        add_base_component(
            &mut entries,
            &mut components,
            "slot_initramfs",
            format!("stage2/{}", basename_str(si)?),
            si,
            false,
        )?;
    }

    entries.insert(
        "manifest.json".to_string(),
        build_base_manifest(opts, components),
    );

    let mut sums = String::new();
    for (rel, data) in &entries {
        sums.push_str(&format!("{}  {rel}\n", sha256_bytes(data).to_hex()));
    }
    entries.insert("SHA256SUMS".to_string(), sums.into_bytes());

    let mut tb = TarBuilder::new();
    for (rel, data) in entries {
        tb.add_file(&format!("{prefix}/{rel}"), 0o644, data)?;
    }
    let tar_bytes = tb.finish()?;
    let final_bytes = encode_tar_for_path(&opts.out_bundle, &tar_bytes, false)?;
    write_file_strict(&opts.out_bundle, &final_bytes)?;
    Ok(sha256_bytes(&final_bytes).to_hex())
}

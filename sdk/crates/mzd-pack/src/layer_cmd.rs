// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust sidecar layer packer (`mzd-pack layer`) and lockfile inspector (`mzd-pack lock-info`).

#![forbid(unsafe_code)]

use crate::elf::{GlibcVersion, check_elf_bytes};
use crate::json::{JsonValue, to_pretty_json};
use crate::manifest::{KitLock, MAX_TOML_BYTES, parse_kit_lock};
use crate::overlay::validate_overlay_target_path;
use crate::tar::parse_tarball_files_bytes;
use crate::tar_writer::{TarBuilder, encode_tar_for_path};
use crate::{PackError, read_regular_no_symlink, sha256_bytes, write_file_strict};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Extra file specification for [`pack_sidecar_layer`].
#[derive(Debug, Clone)]
pub struct LayerExtraFile {
    pub dest_rel: String,
    pub mode: u32,
    pub src_path: PathBuf,
}

/// Options for [`pack_sidecar_layer`].
#[derive(Debug, Clone)]
pub struct LayerPackOptions {
    pub bin_path: Option<PathBuf>,
    pub bin_dest: String,
    pub extras: Vec<LayerExtraFile>,
    pub max_glibc: GlibcVersion,
    pub skip_abi_check: bool,
    pub fast_zstd: bool,
    pub out_path: PathBuf,
}

/// Pack a deterministic, post-verified sidecar layer archive (e.g. `cprxd-layer-<ver>.tar.zst`).
pub fn pack_sidecar_layer(opts: &LayerPackOptions) -> Result<(usize, String), PackError> {
    crate::cpio_merge::enforce_fast_mode_policy(opts.fast_zstd)?;
    if opts.bin_path.is_none() && opts.extras.is_empty() {
        return Err(PackError::Safety(
            "mzd-pack layer requires at least --bin or one --extra file".to_string(),
        ));
    }

    let mut staged: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut add_checked = |dest: &str, mode: u32, src: &Path| -> Result<(), PackError> {
        let norm = dest.trim_start_matches("./").trim_start_matches('/');
        validate_overlay_target_path(norm)?;
        let data = read_regular_no_symlink(src, 64 * 1024 * 1024)?;
        if data.is_empty() {
            return Err(PackError::Safety(format!(
                "layer file `{norm}` is empty: {}",
                src.display()
            )));
        }
        if !opts.skip_abi_check && data.starts_with(b"\x7fELF") {
            let rep = check_elf_bytes(&data, opts.max_glibc);
            if !rep.is_ok() {
                return Err(PackError::Safety(format!(
                    "layer ELF `{norm}` failed ARMv7 ABI check: {}",
                    rep.violations.join("; ")
                )));
            }
        }
        if staged
            .insert(norm.to_string(), (mode & 0o7777, data))
            .is_some()
        {
            return Err(PackError::Safety(format!(
                "duplicate layer target path `{norm}`"
            )));
        }
        Ok(())
    };

    if let Some(ref bp) = opts.bin_path {
        add_checked(&opts.bin_dest, 0o755, bp)?;
    }
    for ex in &opts.extras {
        add_checked(&ex.dest_rel, ex.mode, &ex.src_path)?;
    }

    let mut tb = TarBuilder::new();
    for (dest, (mode, data)) in &staged {
        tb.add_file(dest, *mode, data.clone())?;
    }
    let tar_bytes = tb.finish()?;
    let final_bytes = encode_tar_for_path(&opts.out_path, &tar_bytes, opts.fast_zstd)?;

    // Post-pack round-trip verification via mzd-pack's exact tarball reader.
    let roundtrip = parse_tarball_files_bytes(&final_bytes)?;
    if roundtrip.len() != staged.len() {
        return Err(PackError::Integrity(format!(
            "layer post-pack verification entry count mismatch: expected {}, got {}",
            staged.len(),
            roundtrip.len()
        )));
    }
    for (dest, (_, expected_data)) in &staged {
        let Some(got) = roundtrip.get(dest) else {
            return Err(PackError::Integrity(format!(
                "layer post-pack verification missing `{dest}`"
            )));
        };
        if got.data != *expected_data {
            return Err(PackError::Integrity(format!(
                "layer post-pack verification byte mismatch for `{dest}`"
            )));
        }
    }

    write_file_strict(&opts.out_path, &final_bytes)?;
    Ok((final_bytes.len(), sha256_bytes(&final_bytes).to_hex()))
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn infer_layer_version(id: &str, bundle_name: &str) -> Option<String> {
    let prefix = format!("{id}-layer-");
    let stem = bundle_name
        .strip_prefix(&prefix)?
        .strip_suffix(".tar.zst")
        .or_else(|| bundle_name.strip_prefix(&prefix)?.strip_suffix(".tar.gz"))
        .or_else(|| bundle_name.strip_prefix(&prefix)?.strip_suffix(".tar"))?;
    if !stem.is_empty()
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        Some(stem.to_string())
    } else {
        None
    }
}

/// Output format for [`format_lock_info`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockInfoFormat {
    Env,
    Json,
}

/// Read and validate `mzd-kit.lock` and render shell-escaped env assignments or deterministic JSON.
pub fn format_lock_info(lock_path: &Path, fmt: LockInfoFormat) -> Result<String, PackError> {
    let raw = read_regular_no_symlink(lock_path, MAX_TOML_BYTES as usize)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| PackError::Integrity("mzd-kit.lock is not valid UTF-8".to_string()))?;
    let lock = parse_kit_lock(text)?;
    Ok(render_lock_info(&lock, fmt))
}

/// Render an already-parsed [`KitLock`] as shell-safe `KEY=VALUE` lines or JSON.
pub fn render_lock_info(lock: &KitLock, fmt: LockInfoFormat) -> String {
    let base_bundle = lock.base_bundle.display().to_string();
    let base_sha = lock.base_sha256.to_hex();
    let cprxd = lock.layers.iter().find(|l| l.id == "cprxd");

    match fmt {
        LockInfoFormat::Env => {
            let mut out = String::new();
            out.push_str(&format!("KIT_VERSION={}\n", shell_quote(&lock.kit_version)));
            out.push_str(&format!("LOCK_PROFILE={}\n", shell_quote(&lock.profile)));
            out.push_str(&format!("BASE_BUNDLE={}\n", shell_quote(&base_bundle)));
            out.push_str(&format!("BASE_SHA256={}\n", shell_quote(&base_sha)));
            if let Some(layer) = cprxd {
                let bname = layer.bundle.display().to_string();
                let ver = infer_layer_version("cprxd", &bname).unwrap_or_default();
                out.push_str(&format!("CPRXD_VERSION={}\n", shell_quote(&ver)));
                out.push_str(&format!("CPRXD_BUNDLE={}\n", shell_quote(&bname)));
                out.push_str(&format!(
                    "CPRXD_SHA256={}\n",
                    shell_quote(&layer.sha256.to_hex())
                ));
            }
            out
        }
        LockInfoFormat::Json => {
            let mut root = BTreeMap::new();
            root.insert("schema".to_string(), JsonValue::Int(i64::from(lock.schema)));
            root.insert(
                "kit_version".to_string(),
                JsonValue::Str(lock.kit_version.clone()),
            );
            root.insert("profile".to_string(), JsonValue::Str(lock.profile.clone()));
            root.insert("base_bundle".to_string(), JsonValue::Str(base_bundle));
            root.insert("base_sha256".to_string(), JsonValue::Str(base_sha));
            let layers_arr: Vec<JsonValue> = lock
                .layers
                .iter()
                .map(|l| {
                    let bname = l.bundle.display().to_string();
                    let mut m = BTreeMap::new();
                    m.insert("id".to_string(), JsonValue::Str(l.id.clone()));
                    m.insert("bundle".to_string(), JsonValue::Str(bname.clone()));
                    m.insert("sha256".to_string(), JsonValue::Str(l.sha256.to_hex()));
                    if let Some(ver) = infer_layer_version(&l.id, &bname) {
                        m.insert("version".to_string(), JsonValue::Str(ver));
                    }
                    JsonValue::Object(m)
                })
                .collect();
            root.insert("layers".to_string(), JsonValue::Array(layers_arr));
            format!("{}\n", to_pretty_json(&JsonValue::Object(root)))
        }
    }
}

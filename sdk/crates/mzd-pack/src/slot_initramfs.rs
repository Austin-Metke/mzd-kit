// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust Stage 1 minimal `slot-initramfs` builder (`mzd-pack slot-initramfs`).

#![forbid(unsafe_code)]

use crate::bsp_cmds::push_cpio_entry;
use crate::cpio_merge::normalize_cpio_path;
use crate::elf::check_static_musl_elf_bytes;
use crate::slot_base::load_base_slot_entries;
use crate::tar::{compress_gzip_deterministic, compress_lz4_legacy, compress_zstd_wlog21};
use crate::{PackError, read_regular_no_symlink, sha256_bytes, write_file_strict};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SLOT_RAW_BYTES: usize = 16 * 1024 * 1024;
const WL128X_NVS: &str = "lib/firmware/ti-connectivity/wl128x-nvs.bin";
const WL128X_NVS_BYTES: usize = 1113;

const DEFAULT_BB_APPLETS: &[&str] = &[
    "[",
    "ash",
    "cat",
    "chmod",
    "cp",
    "dd",
    "dmesg",
    "echo",
    "head",
    "ln",
    "ls",
    "mkdir",
    "mknod",
    "mount",
    "mv",
    "printf",
    "reboot",
    "rm",
    "rmdir",
    "sh",
    "sleep",
    "switch_root",
    "sync",
    "test",
    "tr",
    "umount",
    "usleep",
];

fn resolve_slot_link_target(cur: &str, tgt: &str) -> Option<String> {
    let combined = if tgt.starts_with('/') {
        tgt.to_string()
    } else {
        let dir = cur.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if dir.is_empty() {
            tgt.to_string()
        } else {
            format!("{dir}/{tgt}")
        }
    };
    let norm = normalize_cpio_path(&combined);
    if norm == "." || norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

fn collect_fw_dir_recursive(
    root: &Path,
    cur: &Path,
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &mut BTreeMap<String, String>,
) -> Result<(), PackError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| PackError::Io(format!("read_dir {}: {e}", cur.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PackError::Io(format!("read_dir entry: {e}")))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let full = entry.path();
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| PackError::Io(format!("stat {}: {e}", full.display())))?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            collect_fw_dir_recursive(root, &full, files, symlinks)?;
            continue;
        }
        let rel_sub = full
            .strip_prefix(root)
            .map_err(|e| PackError::Io(format!("strip_prefix: {e}")))?
            .to_string_lossy()
            .replace('\\', "/");
        let rel = normalize_cpio_path(&format!("lib/firmware/{rel_sub}"));
        if rel == "." || rel.is_empty() {
            continue;
        }
        if meta.file_type().is_symlink() {
            let tgt = fs::read_link(&full)
                .map_err(|e| PackError::Io(format!("readlink {}: {e}", full.display())))?
                .to_string_lossy()
                .into_owned();
            symlinks.insert(rel.clone(), tgt);
            files.remove(&rel);
        } else if meta.is_file() {
            let data = fs::read(&full)
                .map_err(|e| PackError::Io(format!("read {}: {e}", full.display())))?;
            files.insert(rel.clone(), (0o644, data));
            symlinks.remove(&rel);
        }
    }
    Ok(())
}

/// Options for [`build_slot_initramfs`].
#[derive(Debug, Clone)]
pub struct SlotInitramfsOptions {
    pub base_initramfs: Option<PathBuf>,
    pub busybox_bin: Option<PathBuf>,
    pub firmware_dir: Option<PathBuf>,
    pub slot_init: PathBuf,
    pub out_path: PathBuf,
}

/// Build deterministic Stage 1 minimal `slot-initramfs.cpio.{lz4,zst,gz,}` archive.
pub fn build_slot_initramfs(
    opts: &SlotInitramfsOptions,
) -> Result<(usize, usize, String), PackError> {
    let init_bytes = read_regular_no_symlink(&opts.slot_init, MAX_SLOT_RAW_BYTES)?;
    if init_bytes.is_empty() {
        return Err(PackError::Safety("slot-init is empty".to_string()));
    }
    let init_is_elf = init_bytes.starts_with(b"\x7fELF");

    let mut files: BTreeMap<String, (u32, Vec<u8>)> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();

    if let Some(ref base_src) = opts.base_initramfs {
        load_base_slot_entries(base_src, &mut files, &mut symlinks)?;
    }
    if let Some(ref bb_path) = opts.busybox_bin {
        let bb = read_regular_no_symlink(bb_path, MAX_SLOT_RAW_BYTES)?;
        files.insert("bin/busybox".to_string(), (0o755, bb));
        symlinks.remove("bin/busybox");
    }
    if let Some(ref fw_dir) = opts.firmware_dir {
        let meta = fs::symlink_metadata(fw_dir)
            .map_err(|e| PackError::Io(format!("stat {}: {e}", fw_dir.display())))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PackError::Safety(format!(
                "non-symlink --firmware-dir missing at {}",
                fw_dir.display()
            )));
        }
        collect_fw_dir_recursive(fw_dir, fw_dir, &mut files, &mut symlinks)?;
    }

    if init_is_elf {
        let rep = check_static_musl_elf_bytes(&init_bytes, "init");
        if !rep.is_ok() {
            return Err(PackError::Safety(rep.violations.join("; ")));
        }
        files.retain(|k, _| k != "bin/busybox" && !k.starts_with("bin/"));
        symlinks.retain(|k, _| !k.starts_with("bin/"));
        for wl_fw in [
            "lib/firmware/ti-connectivity/wl128x-fw-5-sr.bin",
            "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin",
        ] {
            files.remove(wl_fw);
            symlinks.remove(wl_fw);
        }
    } else {
        let Some((_, bb_bytes)) = files.get("bin/busybox") else {
            return Err(PackError::Safety(
                "slot-initramfs missing static /bin/busybox".to_string(),
            ));
        };
        if bb_bytes.is_empty() {
            return Err(PackError::Safety(
                "slot-initramfs /bin/busybox is empty".to_string(),
            ));
        }
        let rep = check_static_musl_elf_bytes(bb_bytes, "bin/busybox");
        let fatal: Vec<String> = rep
            .violations
            .into_iter()
            .filter(|v| !v.contains("unstripped ELF"))
            .collect();
        if !fatal.is_empty() {
            return Err(PackError::Safety(fatal.join("; ")));
        }
        if let Some((mode, _)) = files.get_mut("bin/busybox") {
            *mode = 0o755;
        }
        for app in DEFAULT_BB_APPLETS {
            symlinks
                .entry(format!("bin/{app}"))
                .or_insert_with(|| "busybox".to_string());
        }
    }

    files.insert("init".to_string(), (0o755, init_bytes));
    add_firmware_alias_symlinks(&mut files, &mut symlinks);
    validate_slot_firmware(&files, &symlinks, init_is_elf)?;

    let raw = serialize_slot_cpio(&files, &symlinks)?;
    let fname = opts
        .out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let final_bytes = if fname.ends_with(".cpio.lz4") {
        compress_lz4_legacy(&raw)?
    } else if fname.ends_with(".cpio.zst") {
        compress_zstd_wlog21(&raw)?
    } else if fname.ends_with(".cpio.gz") {
        compress_gzip_deterministic(&raw)?
    } else if fname.ends_with(".cpio") {
        raw.clone()
    } else {
        compress_zstd_wlog21(&raw).or_else(|_| compress_gzip_deterministic(&raw))?
    };

    write_file_strict(&opts.out_path, &final_bytes)?;
    let sha = sha256_bytes(&final_bytes).to_hex();
    Ok((final_bytes.len(), raw.len(), sha))
}

fn add_firmware_alias_symlinks(
    files: &mut BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &mut BTreeMap<String, String>,
) {
    let has = |k: &str, f: &BTreeMap<String, (u32, Vec<u8>)>, s: &BTreeMap<String, String>| {
        f.contains_key(k) || s.contains_key(k)
    };
    if has("lib/firmware/vpu_fw_imx6q.bin", files, symlinks)
        && !has("lib/firmware/v4l-coda960-imx6q.bin", files, symlinks)
    {
        symlinks.insert(
            "lib/firmware/v4l-coda960-imx6q.bin".to_string(),
            "vpu_fw_imx6q.bin".to_string(),
        );
    } else if has("lib/firmware/v4l-coda960-imx6q.bin", files, symlinks)
        && !has("lib/firmware/vpu_fw_imx6q.bin", files, symlinks)
    {
        symlinks.insert(
            "lib/firmware/vpu_fw_imx6q.bin".to_string(),
            "v4l-coda960-imx6q.bin".to_string(),
        );
    }
    if has("lib/firmware/vpu_fw_imx6q.bin", files, symlinks)
        && !has("lib/firmware/vpu/vpu_fw_imx6q.bin", files, symlinks)
    {
        symlinks.insert(
            "lib/firmware/vpu/vpu_fw_imx6q.bin".to_string(),
            "../vpu_fw_imx6q.bin".to_string(),
        );
    }
    if has(
        "lib/firmware/ti-connectivity/TI128x_INIT.bts",
        files,
        symlinks,
    ) && !has(
        "lib/firmware/ti-connectivity/TIInit_10.6.15.bts",
        files,
        symlinks,
    ) {
        symlinks.insert(
            "lib/firmware/ti-connectivity/TIInit_10.6.15.bts".to_string(),
            "TI128x_INIT.bts".to_string(),
        );
    }
}

fn validate_slot_firmware(
    files: &BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &BTreeMap<String, String>,
    init_is_elf: bool,
) -> Result<(), PackError> {
    for (sym_rel, sym_tgt) in symlinks {
        if !sym_rel.starts_with("lib/firmware/") {
            continue;
        }
        let next = resolve_slot_link_target(sym_rel, sym_tgt);
        if !next
            .as_deref()
            .is_some_and(|p| p.starts_with("lib/firmware/"))
        {
            return Err(PackError::Safety(format!(
                "slot-initramfs firmware symlink escapes lib/firmware/: {sym_rel} -> {sym_tgt}"
            )));
        }
    }

    let mut required_fw = vec![
        WL128X_NVS,
        "lib/firmware/ti-connectivity/TIInit_10.6.15.bts",
        "lib/firmware/v4l-coda960-imx6q.bin",
        "lib/firmware/regulatory.db",
    ];
    if !init_is_elf {
        required_fw.push("lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin");
    }
    let mut missing = Vec::new();
    for req in required_fw {
        let mut cur = req.to_string();
        let mut resolved = None;
        for _ in 0..8 {
            if !cur.starts_with("lib/firmware/") {
                break;
            }
            if let Some((_, blob)) = files.get(&cur) {
                resolved = Some((cur.clone(), blob.as_slice()));
                break;
            }
            let Some(tgt) = symlinks.get(&cur) else {
                break;
            };
            let Some(next) = resolve_slot_link_target(&cur, tgt) else {
                break;
            };
            cur = next;
        }
        match resolved {
            None => missing.push(req),
            Some((_, [])) => missing.push(req),
            Some((tgt, blob)) if req == WL128X_NVS && blob.len() != WL128X_NVS_BYTES => {
                return Err(PackError::Integrity(format!(
                    "slot-initramfs {req} resolves to {tgt} ({} bytes, expected {WL128X_NVS_BYTES})",
                    blob.len()
                )));
            }
            Some(_) => {}
        }
    }
    if !missing.is_empty() {
        return Err(PackError::Integrity(format!(
            "slot-initramfs missing required early-probe firmware blob(s): {}",
            missing.join(", ")
        )));
    }
    Ok(())
}

fn serialize_slot_cpio(
    files: &BTreeMap<String, (u32, Vec<u8>)>,
    symlinks: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PackError> {
    let mut dirs: BTreeSet<String> = [
        "bin",
        "dev",
        "lib",
        "lib/firmware",
        "mnt",
        "newroot",
        "proc",
        "run",
        "sbin",
        "sys",
        "tmp",
        "var",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    for rel in files.keys().chain(symlinks.keys()) {
        let mut cur = rel.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            dirs.insert(parent.to_string());
            cur = parent;
        }
    }
    let mut raw = Vec::new();
    let mut ino = 1u32;
    for d in &dirs {
        push_cpio_entry(&mut raw, &mut ino, d, 0o040755, 2, &[]);
    }
    let all_paths: BTreeSet<&String> = files.keys().chain(symlinks.keys()).collect();
    for rel in all_paths {
        if let Some((perm, blob)) = files.get(rel) {
            push_cpio_entry(&mut raw, &mut ino, rel, 0o100000 | (*perm & 0o777), 1, blob);
        } else if let Some(tgt) = symlinks.get(rel) {
            push_cpio_entry(&mut raw, &mut ino, rel, 0o120777, 1, tgt.as_bytes());
        }
    }
    let mut zero_ino = 0u32;
    push_cpio_entry(&mut raw, &mut zero_ino, "TRAILER!!!", 0, 1, &[]);
    if raw.len() > MAX_SLOT_RAW_BYTES {
        return Err(PackError::Safety(format!(
            "raw slot-initramfs ({} B) exceeds {MAX_SLOT_RAW_BYTES} B cap",
            raw.len()
        )));
    }
    Ok(raw)
}

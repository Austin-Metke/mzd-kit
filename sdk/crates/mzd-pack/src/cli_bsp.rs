// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI handlers for `mzd-pack stage1`, `stage2-overlay`, `slot-initramfs`, `base-bundle`,
//! `layer`, and `lock-info`.

#![forbid(unsafe_code)]

use crate::{next_non_empty_path, next_val};
use mzd_pack::bsp_cmds::{
    BaseBundleOptions, SlotInitramfsOptions, build_slot_initramfs, build_stage2_overlay,
    pack_base_bundle,
};
use mzd_pack::elf::{GlibcVersion, parse_glibc_str};
use mzd_pack::layer_cmd::{
    LayerExtraFile, LayerPackOptions, LockInfoFormat, format_lock_info, pack_sidecar_layer,
};
use mzd_pack::stage1_cmd::{
    MZD1_CAPS_DEFAULT, MZD1_DEFAULT_PACK_MAX_BYTES, pack_stage1_image, verify_stage1_file,
};
use std::path::PathBuf;

fn parse_u32_radix(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer `{raw}`"))
    } else {
        raw.parse::<u32>()
            .map_err(|_| format!("invalid integer `{raw}`"))
    }
}

pub(crate) fn cmd_stage1(args: &[String]) -> i32 {
    let mut verify_bin: Option<PathBuf> = None;
    let mut semver = "2.0.0".to_string();
    let mut abi_ver: u16 = 2;
    let mut caps: u32 = MZD1_CAPS_DEFAULT;
    let mut max_bytes: usize = MZD1_DEFAULT_PACK_MAX_BYTES;
    let mut stub: Option<PathBuf> = None;
    let mut uboot: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut positional: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let res: Result<(), String> = match args[i].as_str() {
            "--verify" => {
                next_non_empty_path(args, &mut i, "--verify").map(|p| verify_bin = Some(p))
            }
            "--semver" => next_val(args, &mut i, "--semver").map(|v| semver = v),
            "--abi" => next_val(args, &mut i, "--abi")
                .and_then(|v| v.parse::<u16>().map_err(|_| format!("invalid --abi `{v}`")))
                .map(|v| abi_ver = v),
            "--caps" => next_val(args, &mut i, "--caps")
                .and_then(|v| parse_u32_radix(&v))
                .map(|v| caps = v),
            "--max-bytes" => next_val(args, &mut i, "--max-bytes")
                .and_then(|v| {
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid --max-bytes `{v}`"))
                })
                .map(|v| max_bytes = v),
            "--stub" => next_non_empty_path(args, &mut i, "--stub").map(|p| stub = Some(p)),
            "--uboot" => next_non_empty_path(args, &mut i, "--uboot").map(|p| uboot = Some(p)),
            "--out" => next_non_empty_path(args, &mut i, "--out").map(|p| out = Some(p)),
            p if !p.starts_with('-') => {
                positional.push(PathBuf::from(p));
                Ok(())
            }
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }

    if let Some(vpath) = verify_bin {
        return match verify_stage1_file(&vpath, max_bytes) {
            Ok(info) => {
                println!(
                    "MZD1_VERIFY_OK: bytes={} semver={} abi={} caps=0x{:x} hdr_crc=0x{:08x} pay_crc=0x{:08x} sha256={}",
                    info.total_bytes,
                    info.header.semver_string(),
                    info.header.abi_ver,
                    info.header.caps_bitmap,
                    info.header.hdr_crc32,
                    info.header.payload_crc32,
                    info.sha256_hex
                );
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        };
    }

    if stub.is_none() && uboot.is_none() && out.is_none() && positional.len() == 3 {
        stub = Some(positional[0].clone());
        uboot = Some(positional[1].clone());
        out = Some(positional[2].clone());
    }
    let (Some(stub), Some(uboot), Some(out)) = (stub, uboot, out) else {
        eprintln!("error: mzd-pack stage1 requires <stub> <uboot> <out> (or --verify <BIN>)");
        return 2;
    };
    match pack_stage1_image(&stub, &uboot, &out, &semver, abi_ver, caps, max_bytes) {
        Ok(info) => {
            println!("MZD1_PACKED_OK: {}", out.display());
            println!(
                "  total_bytes   = {} ({:.2} KiB)",
                info.total_bytes,
                info.total_bytes as f64 / 1024.0
            );
            println!(
                "  semver / abi  = {} / abi={} caps=0x{:x}",
                info.header.semver_string(),
                info.header.abi_ver,
                info.header.caps_bitmap
            );
            println!("  payload_crc32 = 0x{:08x}", info.header.payload_crc32);
            println!("  hdr_crc32     = 0x{:08x}", info.header.hdr_crc32);
            println!("  sha256        = {}", info.sha256_hex);
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

pub(crate) fn cmd_stage2_overlay(args: &[String]) -> i32 {
    let mut opt_a2: Option<PathBuf> = None;
    let mut carrier: Option<PathBuf> = None;
    let mut kexec_ko: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--option-a2" => {
                next_non_empty_path(args, &mut i, "--option-a2").map(|p| opt_a2 = Some(p))
            }
            "--carrier" => {
                next_non_empty_path(args, &mut i, "--carrier").map(|p| carrier = Some(p))
            }
            "--kexec-ko" => {
                next_non_empty_path(args, &mut i, "--kexec-ko").map(|p| kexec_ko = Some(p))
            }
            "--out" => next_non_empty_path(args, &mut i, "--out").map(|p| out = Some(p)),
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }
    let (Some(a2), Some(car), Some(ko), Some(out)) = (opt_a2, carrier, kexec_ko, out) else {
        eprintln!("error: stage2-overlay requires --option-a2, --carrier, --kexec-ko, --out");
        return 2;
    };
    match build_stage2_overlay(&a2, &car, &ko, &out) {
        Ok((bytes, raw_cpio, sha)) => {
            println!("MZD_STAGE2_OVERLAY_OK: bytes={bytes} raw_cpio={raw_cpio} sha256={sha}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

pub(crate) fn cmd_slot_initramfs(args: &[String]) -> i32 {
    let mut base_ir: Option<PathBuf> = None;
    let mut busybox: Option<PathBuf> = None;
    let mut fw_dir: Option<PathBuf> = None;
    let mut slot_init: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--base-initramfs" => {
                next_non_empty_path(args, &mut i, "--base-initramfs").map(|p| base_ir = Some(p))
            }
            "--busybox-bin" => {
                next_non_empty_path(args, &mut i, "--busybox-bin").map(|p| busybox = Some(p))
            }
            "--firmware-dir" => {
                next_non_empty_path(args, &mut i, "--firmware-dir").map(|p| fw_dir = Some(p))
            }
            "--slot-init" => {
                next_non_empty_path(args, &mut i, "--slot-init").map(|p| slot_init = Some(p))
            }
            "--out" => next_non_empty_path(args, &mut i, "--out").map(|p| out = Some(p)),
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }
    let (Some(slot_init), Some(out)) = (slot_init, out) else {
        eprintln!("error: slot-initramfs requires --slot-init and --out");
        return 2;
    };
    let opts = SlotInitramfsOptions {
        base_initramfs: base_ir,
        busybox_bin: busybox,
        firmware_dir: fw_dir,
        slot_init,
        out_path: out.clone(),
    };
    match build_slot_initramfs(&opts) {
        Ok((bytes, raw_cpio, sha)) => {
            println!(
                "MZD_SLOT_INITRAMFS_OK: out={} bytes={bytes} raw_cpio={raw_cpio} sha256={sha}",
                out.display()
            );
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

pub(crate) fn cmd_base_bundle(args: &[String]) -> i32 {
    let mut kit_version: Option<String> = None;
    let mut profile = "fastboot-emmc-boot1".to_string();
    let mut zimage: Option<PathBuf> = None;
    let mut dtb: Option<PathBuf> = None;
    let mut initramfs: Option<PathBuf> = None;
    let mut kexec_ko: Option<PathBuf> = None;
    let mut stage1_bin: Option<PathBuf> = None;
    let mut stage2_overlay: Option<PathBuf> = None;
    let mut slot_initramfs: Option<PathBuf> = None;
    let mut prop_fw = true;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--kit-version" => {
                next_val(args, &mut i, "--kit-version").map(|v| kit_version = Some(v))
            }
            "--profile" => next_val(args, &mut i, "--profile").map(|v| profile = v),
            "--zimage" => next_non_empty_path(args, &mut i, "--zimage").map(|p| zimage = Some(p)),
            "--dtb" => next_non_empty_path(args, &mut i, "--dtb").map(|p| dtb = Some(p)),
            "--initramfs" => {
                next_non_empty_path(args, &mut i, "--initramfs").map(|p| initramfs = Some(p))
            }
            "--kexec-ko" => {
                next_non_empty_path(args, &mut i, "--kexec-ko").map(|p| kexec_ko = Some(p))
            }
            "--stage1-bin" => {
                next_non_empty_path(args, &mut i, "--stage1-bin").map(|p| stage1_bin = Some(p))
            }
            "--stage2-overlay" => next_non_empty_path(args, &mut i, "--stage2-overlay")
                .map(|p| stage2_overlay = Some(p)),
            "--slot-initramfs" => next_non_empty_path(args, &mut i, "--slot-initramfs")
                .map(|p| slot_initramfs = Some(p)),
            "--no-proprietary-firmware" => {
                prop_fw = false;
                Ok(())
            }
            "--out" => next_non_empty_path(args, &mut i, "--out").map(|p| out = Some(p)),
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }
    let (Some(kv), Some(zi), Some(dtb), Some(ir), Some(out)) =
        (kit_version, zimage, dtb, initramfs, out)
    else {
        eprintln!("error: base-bundle requires --kit-version, --zimage, --dtb, --initramfs, --out");
        return 2;
    };
    let opts = BaseBundleOptions {
        kit_version: kv.clone(),
        profile: profile.clone(),
        zimage: zi,
        dtb,
        initramfs: ir,
        kexec_ko,
        stage1_bin,
        stage2_overlay,
        slot_initramfs,
        proprietary_firmware_included: prop_fw,
        out_bundle: out.clone(),
    };
    match pack_base_bundle(&opts) {
        Ok(sha) => {
            println!(
                "MZD_KIT_BASE_BUNDLE_OK: out={} ver={kv} profile={profile} sha256={sha}",
                out.display()
            );
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn parse_extra_spec(raw: &str) -> Result<LayerExtraFile, String> {
    let Some((lhs, src)) = raw.split_once('=') else {
        return Err(format!(
            "invalid --extra `{raw}` (expected `<dest>:<octal_mode>=<src>` or `<dest>=<src>`)"
        ));
    };
    if src.is_empty() {
        return Err(format!("empty source path in --extra `{raw}`"));
    }
    let (dest, mode) = if let Some((d, m)) = lhs.rsplit_once(':') {
        let parsed = u32::from_str_radix(m, 8)
            .map_err(|_| format!("invalid octal mode `{m}` in --extra `{raw}`"))?;
        (d, parsed)
    } else {
        (lhs, 0o644)
    };
    if dest.is_empty() {
        return Err(format!("empty destination path in --extra `{raw}`"));
    }
    Ok(LayerExtraFile {
        dest_rel: dest.to_string(),
        mode,
        src_path: PathBuf::from(src),
    })
}

pub(crate) fn cmd_layer(args: &[String]) -> i32 {
    let mut bin_path: Option<PathBuf> = None;
    let mut bin_dest = "usr/bin/cprxd".to_string();
    let mut extras: Vec<LayerExtraFile> = Vec::new();
    let mut max_glibc = GlibcVersion(2, 34, 0);
    let mut skip_abi = false;
    let mut fast_zstd = false;
    let mut out: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--bin" => next_non_empty_path(args, &mut i, "--bin").map(|p| bin_path = Some(p)),
            "--dest" => next_val(args, &mut i, "--dest").map(|v| bin_dest = v),
            "--extra" => next_val(args, &mut i, "--extra")
                .and_then(|v| parse_extra_spec(&v))
                .map(|ex| extras.push(ex)),
            "--max-glibc" => next_val(args, &mut i, "--max-glibc")
                .and_then(|v| parse_glibc_str(&v))
                .map(|g| max_glibc = g),
            "--skip-abi-check" => {
                skip_abi = true;
                Ok(())
            }
            "--fast" => {
                fast_zstd = true;
                Ok(())
            }
            "--out" => next_non_empty_path(args, &mut i, "--out").map(|p| out = Some(p)),
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }
    let Some(out) = out else {
        eprintln!("error: mzd-pack layer requires --out <FILE>");
        return 2;
    };
    let opts = LayerPackOptions {
        bin_path,
        bin_dest,
        extras,
        max_glibc,
        skip_abi_check: skip_abi,
        fast_zstd,
        out_path: out.clone(),
    };
    match pack_sidecar_layer(&opts) {
        Ok((bytes, sha)) => {
            println!(
                "MZD_LAYER_OK: out={} bytes={bytes} sha256={sha}",
                out.display()
            );
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

pub(crate) fn cmd_lock_info(args: &[String]) -> i32 {
    let mut lock_path = PathBuf::from("mzd-kit.lock");
    let mut fmt = LockInfoFormat::Env;
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--lock" => next_non_empty_path(args, &mut i, "--lock").map(|p| lock_path = p),
            "--format" => next_val(args, &mut i, "--format").and_then(|v| match v.as_str() {
                "env" => {
                    fmt = LockInfoFormat::Env;
                    Ok(())
                }
                "json" => {
                    fmt = LockInfoFormat::Json;
                    Ok(())
                }
                other => Err(format!("invalid --format `{other}` (expected env or json)")),
            }),
            p if !p.starts_with('-') => {
                lock_path = PathBuf::from(p);
                Ok(())
            }
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }
    match format_lock_info(&lock_path, fmt) {
        Ok(text) => {
            print!("{text}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

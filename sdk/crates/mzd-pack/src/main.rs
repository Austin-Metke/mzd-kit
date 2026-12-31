// SPDX-License-Identifier: GPL-3.0-or-later
//! `mzd-pack` CLI: single-pass guest overlay packer, consumer stick verifier, and BSP packager.

#![forbid(unsafe_code)]

mod cli_bsp;

use cli_bsp::{
    cmd_base_bundle, cmd_layer, cmd_lock_info, cmd_slot_initramfs, cmd_stage1, cmd_stage2_overlay,
};
use mzd_pack::{
    OutputFormat, PackOptions, VerifyOptions, check_lock_bundle_compatibility, pack_guest,
    verify_consumer_stick, verify_live_usb_dir_with_options, write_lock_for_bundle_and_layers,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    println!(
        "\
mzd-pack {} - Pure-Rust Single-Pass Guest Packer, Consumer Stick Verifier & BSP Packager

USAGE:
  mzd-pack pack           --guest <mzd-guest.toml> --lock <mzd-kit.lock> --out <DIR>
                          [--binary <PATH>] [--base <mzd-kit-base.tar.zst>]
                          [--layer <id>=<TAR>]... [--layer-dir <id>=<DIR>]...
                          [--override-layer1-bin <name>=<BIN>]... [--override-init-dir <DIR>]
                          [--override-kernel <zImage>] [--override-dtb <DTB>]
                          [--version <VER>] [--diag] [--fast]
                          [--out-tar-zst <FILE>] [--out-zip <FILE>]
                          [--rootfs-dir <DIR> | --rootfs-tar <FILE>]
                          [--stage1-bin <FILE> --stage2-overlay <FILE> [--slot-initramfs <FILE>]]
                          [--allow-host-binary] [--allow-bench-cmdline] [--live-only-no-rootfs]
  mzd-pack lock           --base <mzd-kit-base.tar.zst> --kit-version <VER>
                          [--profile sd-only|fastboot-emmc-boot1]
                          [--layer <id>=<PATH>]... --out <mzd-kit.lock>
  mzd-pack lock-info      [--lock <mzd-kit.lock>] [--format env|json]
  mzd-pack verify         --dir <LIVE_USB_DIR> [--allow-no-rootfs]
                          [--strict-consumer] [--allow-bench] [--expect-diag]
                          [--receipt-json <FILE>]
  mzd-pack stage1         [<stub> <uboot> <out> | --verify <BIN>] [--semver 2.0.0] [--abi 2] [--caps 0x3f] [--max-bytes 98304]
  mzd-pack stage2-overlay --option-a2 <BIN> --carrier <BIN> --kexec-ko <KO> --out <FILE>
  mzd-pack slot-initramfs [--base-initramfs <FILE>] [--busybox-bin <BIN>] [--firmware-dir <DIR>] --slot-init <FILE> --out <FILE>
  mzd-pack base-bundle    --kit-version <VER> --profile <PROF> --zimage <F> --dtb <F> --initramfs <F> [OPTIONS...] --out <FILE>
  mzd-pack layer          [--bin <BIN> [--dest usr/bin/cprxd]] [--extra <dest>:<mode>=<src>]... --out <FILE>
",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_kv(raw: &str, flag: &str) -> Result<(String, PathBuf), String> {
    let Some((id, path)) = raw.split_once('=') else {
        return Err(format!("invalid {flag} `{raw}` (expected `<key>=<path>`)"));
    };
    if id.is_empty() || path.is_empty() {
        return Err(format!(
            "invalid {flag} `{raw}` (expected non-empty `<key>=<path>`)"
        ));
    }
    Ok((id.to_string(), PathBuf::from(path)))
}

pub(crate) fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

pub(crate) fn next_non_empty_path(
    args: &[String],
    i: &mut usize,
    flag: &str,
) -> Result<PathBuf, String> {
    let v = next_val(args, i, flag)?;
    if v.is_empty() {
        return Err(format!("{flag} requires a non-empty path"));
    }
    Ok(PathBuf::from(v))
}

fn parse_pack_args(args: &[String]) -> Result<PackOptions, String> {
    let mut opts = PackOptions::default();
    let mut has_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--guest" => {
                opts.guest_manifest_path = PathBuf::from(next_val(args, &mut i, "--guest")?)
            }
            "--lock" => opts.lock_path = PathBuf::from(next_val(args, &mut i, "--lock")?),
            "--binary" => {
                opts.binary_override = Some(next_non_empty_path(args, &mut i, "--binary")?)
            }
            "--base" => {
                opts.base_bundle_override = Some(PathBuf::from(next_val(args, &mut i, "--base")?))
            }
            "--layer" => {
                let (id, path) = parse_kv(&next_val(args, &mut i, "--layer")?, "--layer")?;
                opts.layer_overrides.insert(id, path);
            }
            "--layer-dir" => {
                let (id, path) = parse_kv(&next_val(args, &mut i, "--layer-dir")?, "--layer-dir")?;
                opts.layer_dir_overrides.insert(id, path);
            }
            "--override-layer1-bin" => {
                let (name, path) = parse_kv(
                    &next_val(args, &mut i, "--override-layer1-bin")?,
                    "--override-layer1-bin",
                )?;
                opts.override_layer1_bins.insert(name, path);
            }
            "--override-init-dir" => {
                opts.override_init_dir =
                    Some(next_non_empty_path(args, &mut i, "--override-init-dir")?);
            }
            "--override-kernel" => {
                opts.override_kernel =
                    Some(next_non_empty_path(args, &mut i, "--override-kernel")?);
            }
            "--override-dtb" => {
                opts.override_dtb = Some(next_non_empty_path(args, &mut i, "--override-dtb")?);
            }
            "--version" => opts.version_override = Some(next_val(args, &mut i, "--version")?),
            "--diag" => opts.diag_marker = true,
            "--fast" => opts.compression = mzd_pack::CompressionProfile::Fast,
            "--out-tar-zst" => {
                opts.out_tar_zst = Some(next_non_empty_path(args, &mut i, "--out-tar-zst")?);
            }
            "--out-zip" => opts.out_zip = Some(next_non_empty_path(args, &mut i, "--out-zip")?),
            "--out" => {
                opts.out_dir = PathBuf::from(next_val(args, &mut i, "--out")?);
                has_out = true;
            }
            "--format" => {
                let v = next_val(args, &mut i, "--format")?;
                match v.as_str() {
                    "live-usb" => opts.format = OutputFormat::LiveUsb,
                    "split-toob" | "both" => {
                        return Err(format!(
                            "--format `{v}` was retired with Split-TOOB; use `--format live-usb`"
                        ));
                    }
                    other => {
                        return Err(format!("invalid --format `{other}` (expected `live-usb`)"));
                    }
                }
            }
            "--rootfs-dir" => {
                opts.rootfs_dir = Some(next_non_empty_path(args, &mut i, "--rootfs-dir")?);
            }
            "--rootfs-tar" => {
                opts.rootfs_tar = Some(next_non_empty_path(args, &mut i, "--rootfs-tar")?);
            }
            "--mzd-boot-initramfs" => {
                return Err(
                    "--mzd-boot-initramfs was retired (Two-Stage mzd-boot uses --stage1-bin + --stage2-overlay)"
                        .to_string(),
                );
            }
            "--stage1-bin" => {
                opts.stage1_bin = Some(next_non_empty_path(args, &mut i, "--stage1-bin")?);
            }
            "--stage2-overlay" => {
                opts.stage2_overlay = Some(next_non_empty_path(args, &mut i, "--stage2-overlay")?);
            }
            "--slot-initramfs" => {
                opts.slot_initramfs = Some(next_non_empty_path(args, &mut i, "--slot-initramfs")?);
            }
            "--allow-host-binary" => opts.allow_host_binary = true,
            "--allow-bench-cmdline" => opts.allow_bench_cmdline = true,
            "--live-only-no-rootfs" => opts.allow_live_only_no_rootfs = true,
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }

    if !has_out {
        return Err("--out <DIR> is required".to_string());
    }
    opts.guest_dir = opts
        .guest_manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();
    Ok(opts)
}

fn cmd_pack(args: &[String]) -> i32 {
    let opts = match parse_pack_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    match pack_guest(&opts) {
        Ok(rep) => {
            for w in &rep.compat_warnings {
                eprintln!("MZD_COMPAT_WARN: {w}");
            }
            let rf_part = match rep.rootfs_tar_bytes {
                Some(b) => format!(" rootfs_tar={b}B"),
                None => String::new(),
            };
            let s1_part = match (rep.stage1_bin_bytes, rep.stage1_version.as_deref()) {
                (Some(b), Some(v)) => format!(" stage1={b}B({v})"),
                _ => String::new(),
            };
            let ov_part = match rep.stage2_overlay_bytes {
                Some(b) => format!(" stage2_overlay={b}B"),
                None => String::new(),
            };
            let si_part = match rep.slot_initramfs_bytes {
                Some(b) => format!(" slot_initramfs={b}B"),
                None => String::new(),
            };
            println!(
                "MZD_PACK_OK: guest={} kit={} profile={} format={:?} layers={} layer_cpio={}B overlay_cpio={}B initramfs={}B{}{}{}{} elapsed_ms={}",
                rep.guest_id,
                rep.kit_version,
                rep.profile,
                rep.format,
                rep.layers_applied.len(),
                rep.layer_overlay_cpio_bytes,
                rep.guest_overlay_cpio_bytes,
                rep.final_initramfs_bytes,
                rf_part,
                s1_part,
                ov_part,
                si_part,
                rep.elapsed.as_millis()
            );
            0
        }
        Err(e) => {
            eprintln!("MZD_PACK_FAIL: {e}");
            1
        }
    }
}

fn cmd_lock(args: &[String]) -> i32 {
    let mut base: Option<PathBuf> = None;
    let mut kit_version = "0.2.0".to_string();
    let mut profile = "fastboot-emmc-boot1".to_string();
    let mut layer_specs: Vec<(String, PathBuf)> = Vec::new();
    let mut out = PathBuf::from("mzd-kit.lock");

    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--base" => next_val(args, &mut i, "--base").map(|v| base = Some(PathBuf::from(v))),
            "--kit-version" => next_val(args, &mut i, "--kit-version").map(|v| kit_version = v),
            "--profile" => next_val(args, &mut i, "--profile").map(|v| profile = v),
            "--layer" => next_val(args, &mut i, "--layer")
                .and_then(|v| parse_kv(&v, "--layer"))
                .map(|pair| layer_specs.push(pair)),
            "--out" => next_val(args, &mut i, "--out").map(|v| out = PathBuf::from(v)),
            other => Err(format!("unknown argument `{other}`")),
        };
        if let Err(e) = res {
            eprintln!("error: {e}");
            return 2;
        }
        i += 1;
    }

    let Some(base) = base else {
        eprintln!("error: --base <BUNDLE> is required");
        return 2;
    };
    match write_lock_for_bundle_and_layers(&base, &kit_version, &profile, &layer_specs, &out) {
        Ok(lock) => {
            for w in check_lock_bundle_compatibility(&base, &lock) {
                eprintln!("MZD_COMPAT_WARN: {w}");
            }
            println!(
                "MZD_LOCK_OK: out={} sha256={} layers={}",
                out.display(),
                lock.base_sha256.to_hex(),
                lock.layers.len()
            );
            0
        }
        Err(e) => {
            eprintln!("MZD_LOCK_FAIL: {e}");
            1
        }
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut dir: Option<PathBuf> = None;
    let mut opts = VerifyOptions::for_dir(PathBuf::new());
    let mut i = 0;
    while i < args.len() {
        let res = match args[i].as_str() {
            "--dir" => next_val(args, &mut i, "--dir").map(|v| dir = Some(PathBuf::from(v))),
            "--allow-no-rootfs" => {
                opts.allow_no_rootfs = true;
                Ok(())
            }
            "--strict-consumer" => {
                opts.strict_consumer = true;
                Ok(())
            }
            "--allow-bench" => {
                opts.allow_bench = true;
                Ok(())
            }
            "--expect-diag" => {
                opts.expect_diag = true;
                Ok(())
            }
            "--receipt-json" => next_non_empty_path(args, &mut i, "--receipt-json")
                .map(|p| opts.receipt_json = Some(p)),
            p if !p.starts_with('-') && dir.is_none() => {
                dir = Some(PathBuf::from(p));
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
    let Some(dir) = dir else {
        eprintln!("error: --dir <LIVE_USB_DIR> is required");
        return 2;
    };
    opts.dir = dir.clone();

    if opts.strict_consumer || opts.receipt_json.is_some() || opts.expect_diag || opts.allow_bench {
        let rep = verify_consumer_stick(&opts);
        for p in &rep.passes {
            println!("  [PASS] {p}");
        }
        for w in &rep.warnings {
            println!("  [WARN] {w}");
        }
        for f in &rep.failures {
            eprintln!("  [FAIL] {f}");
        }
        if rep.is_ok() {
            println!(
                "MZD_VERIFY_OK: strict-consumer passed={} warnings={}",
                rep.passes.len(),
                rep.warnings.len()
            );
            0
        } else {
            eprintln!(
                "MZD_VERIFY_FAIL: {} failure(s), {} warning(s), {} passed",
                rep.failures.len(),
                rep.warnings.len(),
                rep.passes.len()
            );
            1
        }
    } else {
        match verify_live_usb_dir_with_options(&dir, opts.allow_no_rootfs) {
            Ok(m) => {
                println!(
                    "MZD_VERIFY_OK: name={} board={} kernel={} dtb={} initramfs={}",
                    m.name,
                    m.board,
                    m.kernel.display(),
                    m.dtb.display(),
                    m.initramfs
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<none>".to_string())
                );
                println!(
                    "Next step: copy {}/* to the root of a FAT32 USB drive.",
                    dir.display()
                );
                0
            }
            Err(e) => {
                eprintln!("MZD_VERIFY_FAIL: {e}");
                1
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!("mzd-pack {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let code = match args[0].as_str() {
        "pack" => cmd_pack(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "lock-info" => cmd_lock_info(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "stage1" => cmd_stage1(&args[1..]),
        "stage2-overlay" => cmd_stage2_overlay(&args[1..]),
        "slot-initramfs" => cmd_slot_initramfs(&args[1..]),
        "base-bundle" => cmd_base_bundle(&args[1..]),
        "layer" => cmd_layer(&args[1..]),
        other => {
            eprintln!("error: unknown subcommand `{other}`");
            print_usage();
            2
        }
    };
    ExitCode::from(code as u8)
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI handlers for `mzd-check structure`, `mzd-check sysroot-closure`, and static ELF modes.

#![forbid(unsafe_code)]

use crate::{has_help_flag, parse_glibc_arg};
use mzd_check::elf::{
    check_freestanding_slot_init_file, check_static_busybox_file, check_static_musl_elf_file,
};
use mzd_check::structure::{StructureCheckOptions, dump_structure_baseline, run_structure_check};
use mzd_check::sysroot::{SysrootClosureOptions, run_sysroot_closure};
use mzd_check::sysroot_slim::verify_slim_radio_dir;
use mzd_check::sysroot_stage::{render_footprint_treemap, stage_postdrive_sta};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

pub(crate) fn print_structure_usage() {
    println!(
        "\
mzd-check structure - Structural LOC & Clippy suppression monotonic ratchet checker

USAGE:
  mzd-check structure --repo-root <DIR> [--ratchet <FILE>] [--dump-baseline]
                      [--max-rs-prod-loc N] [--max-rs-inline-test-loc N]
                      [--max-sh-loc N] [--allow-empty-sh]"
    );
}

pub(crate) fn print_sysroot_usage() {
    println!(
        "\
mzd-check sysroot-closure - Pure-Rust ARMv7 ELF DT_NEEDED/VERNEED/strip/STA/slim-radio checker

USAGE:
  mzd-check sysroot-closure --stage <DIR> [--overlay-lib-dir <DIR>]... [--sysroot <ROOT>]
                            [--root-bin <REL>]... [--copy-libs] [--strip-cmd <CMD>]
                            [--verify-verneed] [--slim-radio-gate] [--retired-gate]
                            [--production-gate] [--forbid-prefixes <CSV>] [--max-glibc <VER>]
  mzd-check sysroot-closure --stage-sta --from <SYSROOT> --to <OVL> [--slim-radio 0|1]
  mzd-check sysroot-closure --verify-slim-radio <OUT_DIR>
  mzd-check sysroot-closure --footprint --stage <DIR> --image <IMG>
                            --initramfs-obj <OBJ> --zimage-dtb <ZIMG> [--fastboot]"
    );
}

pub(crate) fn run_static_musl_cli(bin: &Path) -> i32 {
    match check_static_musl_elf_file(bin) {
        Ok(rep) if rep.is_ok() => {
            println!(
                "MZD_CHECK_ELF_OK: {} static-musl ARMv7 size={}B",
                bin.display(),
                rep.size_bytes
            );
            0
        }
        Ok(rep) => {
            for v in rep.violations {
                eprintln!("MZD_CHECK_ELF_FAIL: {v}");
            }
            1
        }
        Err(e) => {
            eprintln!("MZD_CHECK_ELF_FAIL: {e}");
            1
        }
    }
}

pub(crate) fn run_freestanding_slot_init_cli(bin: &Path, max_bytes: usize) -> i32 {
    match check_freestanding_slot_init_file(bin, max_bytes) {
        Ok(rep) if rep.is_ok() => {
            println!(
                "MZD_CHECK_ELF_OK: {} freestanding-slot-init ARMv7 ET_EXEC size={}B",
                bin.display(),
                rep.size_bytes
            );
            0
        }
        Ok(rep) => {
            for v in rep.violations {
                eprintln!("MZD_CHECK_ELF_FAIL: {v}");
            }
            1
        }
        Err(e) => {
            eprintln!("MZD_CHECK_ELF_FAIL: {e}");
            1
        }
    }
}

pub(crate) fn run_static_busybox_cli(
    bin: &Path,
    min_bytes: usize,
    req_applets: &[String],
    link_nice_dir: Option<&Path>,
) -> i32 {
    let refs: Vec<&str> = req_applets.iter().map(String::as_str).collect();
    match check_static_busybox_file(bin, min_bytes, &refs) {
        Ok(rep) if rep.is_ok() => {
            if let Some(dir) = link_nice_dir {
                if rep.applets_found.is_empty() {
                    eprintln!("MZD_CHECK_ELF_FAIL: unable to locate BusyBox applet_names table");
                    return 1;
                }
                let has_nice = rep.applets_found.contains("nice");
                let has_renice = rep.applets_found.contains("renice");
                if !has_nice && !has_renice {
                    eprintln!(
                        "MZD_CHECK_ELF_FAIL: initramfs busybox compiles neither nice nor renice applet for run_low_prio"
                    );
                    return 1;
                }
                #[cfg(unix)]
                {
                    if has_nice {
                        let link_path = dir.join("nice");
                        if fs::symlink_metadata(&link_path).is_ok()
                            && let Err(e) = fs::remove_file(&link_path)
                        {
                            eprintln!("MZD_CHECK_ELF_FAIL: unlink nice failed: {e}");
                            return 1;
                        }
                        if let Err(e) = symlink("busybox", &link_path) {
                            eprintln!("MZD_CHECK_ELF_FAIL: symlink nice failed: {e}");
                            return 1;
                        }
                    }
                    if !has_renice {
                        let renice_path = dir.join("renice");
                        if fs::symlink_metadata(&renice_path).is_ok()
                            && let Err(e) = fs::remove_file(&renice_path)
                        {
                            eprintln!("MZD_CHECK_ELF_FAIL: unlink renice failed: {e}");
                            return 1;
                        }
                    }
                }
                let _ = dir;
            }
            println!(
                "MZD_CHECK_ELF_OK: {} static-busybox ARMv7 size={}B applets={}",
                bin.display(),
                rep.size_bytes,
                rep.applets_found.len()
            );
            0
        }
        Ok(rep) => {
            for v in rep.violations {
                eprintln!("MZD_CHECK_ELF_FAIL: {v}");
            }
            1
        }
        Err(e) => {
            eprintln!("MZD_CHECK_ELF_FAIL: {e}");
            1
        }
    }
}

fn parse_structure_opts(args: &[String]) -> Result<(StructureCheckOptions, bool), String> {
    let mut repo_root: Option<PathBuf> = None;
    let mut ratchet_override: Option<PathBuf> = None;
    let mut dump_baseline = false;
    let mut max_prod: Option<usize> = None;
    let mut max_test: Option<usize> = None;
    let mut max_sh: Option<usize> = None;
    let mut allow_empty_sh = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" => {
                i += 1;
                repo_root = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --repo-root")?,
                ));
            }
            "--ratchet" => {
                i += 1;
                ratchet_override = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --ratchet")?,
                ));
            }
            "--dump-baseline" => dump_baseline = true,
            "--allow-empty-sh" => allow_empty_sh = true,
            "--max-rs-prod-loc" => {
                i += 1;
                max_prod = Some(
                    args.get(i)
                        .and_then(|s| s.parse::<usize>().ok())
                        .ok_or("invalid --max-rs-prod-loc")?,
                );
            }
            "--max-rs-inline-test-loc" => {
                i += 1;
                max_test = Some(
                    args.get(i)
                        .and_then(|s| s.parse::<usize>().ok())
                        .ok_or("invalid --max-rs-inline-test-loc")?,
                );
            }
            "--max-sh-loc" => {
                i += 1;
                max_sh = Some(
                    args.get(i)
                        .and_then(|s| s.parse::<usize>().ok())
                        .ok_or("invalid --max-sh-loc")?,
                );
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }

    let root = repo_root
        .unwrap_or_else(|| PathBuf::from("."))
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from("."));
    let mut opts = StructureCheckOptions::for_repo(root);
    if let Some(r) = ratchet_override {
        opts.ratchet_path = r;
    }
    if let Some(v) = max_prod {
        opts.max_rs_prod_loc = v;
    }
    if let Some(v) = max_test {
        opts.max_rs_inline_test_loc = v;
    }
    if let Some(v) = max_sh {
        opts.max_sh_loc = v;
    }
    opts.allow_empty_sh = allow_empty_sh;
    Ok((opts, dump_baseline))
}

pub(crate) fn cmd_structure(args: &[String]) -> i32 {
    if has_help_flag(args) {
        print_structure_usage();
        return 0;
    }
    let (opts, dump_baseline) = match parse_structure_opts(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    if dump_baseline {
        return match dump_structure_baseline(&opts) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                1
            }
        };
    }

    match run_structure_check(&opts) {
        Ok(rep) if rep.is_ok() => {
            println!(
                "STRUCTURE_RATCHET_OK: {} .rs + {} shell files verified (rs_ratchet={}, sh_ratchet={}, exemptions={}, structural_allows={})",
                rep.rs_scanned,
                rep.sh_scanned,
                rep.rs_ratchet_count,
                rep.sh_ratchet_count,
                rep.exemption_count,
                rep.total_structural_allows
            );
            for tip in rep.tips.iter().take(10) {
                println!("  [TIP] {tip}");
            }
            0
        }
        Ok(rep) => {
            eprintln!("STRUCTURE_RATCHET_FAIL:");
            for item in &rep.failures {
                eprintln!("  [FAIL] {item}");
            }
            eprintln!(
                "Summary: {} structural violation(s) across {} .rs and {} shell files.",
                rep.failures.len(),
                rep.rs_scanned,
                rep.sh_scanned
            );
            1
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            1
        }
    }
}

fn parse_sysroot_closure_opts(args: &[String]) -> Result<SysrootClosureOptions, String> {
    let mut opts = SysrootClosureOptions::default();
    let mut has_stage = false;
    let mut i = 0;
    while i < args.len() {
        let next = |i: &mut usize, flag: &str| -> Result<&String, String> {
            *i += 1;
            args.get(*i)
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--stage" => {
                opts.stage_dir = PathBuf::from(next(&mut i, "--stage")?);
                has_stage = true;
            }
            "--overlay-lib-dir" => {
                opts.overlay_lib_dirs
                    .push(PathBuf::from(next(&mut i, "--overlay-lib-dir")?));
            }
            "--sysroot" => {
                opts.sysroot_dir = Some(PathBuf::from(next(&mut i, "--sysroot")?));
            }
            "--root-bin" => {
                opts.root_bins.push(next(&mut i, "--root-bin")?.clone());
            }
            "--copy-libs" => opts.copy_libs = true,
            "--strip-cmd" => {
                opts.strip_cmd = Some(next(&mut i, "--strip-cmd")?.clone());
            }
            "--verify-verneed" => opts.verify_verneed = true,
            "--slim-radio-gate" => opts.gates.slim_radio = true,
            "--retired-gate" => opts.gates.retired = true,
            "--production-gate" => opts.gates.production = true,
            "--forbid-prefixes" => {
                let v = next(&mut i, "--forbid-prefixes")?;
                for part in v.split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        opts.forbid_prefixes.push(t.to_string());
                    }
                }
            }
            "--max-glibc" => {
                let v = next(&mut i, "--max-glibc")?;
                opts.max_glibc = Some(parse_glibc_arg(v)?);
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }
    if !has_stage {
        return Err("--stage <DIR> is required".to_string());
    }
    Ok(opts)
}

pub(crate) fn cmd_sysroot_closure(args: &[String]) -> i32 {
    if has_help_flag(args) {
        print_sysroot_usage();
        return 0;
    }
    if args.iter().any(|a| a == "--stage-sta") {
        return cmd_stage_sta(args);
    }
    if args.iter().any(|a| a == "--verify-slim-radio") {
        return cmd_verify_slim_radio(args);
    }
    if args.iter().any(|a| a == "--footprint") {
        return cmd_footprint(args);
    }

    let opts = match parse_sysroot_closure_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    match run_sysroot_closure(&opts) {
        Ok(rep) if rep.is_ok() => {
            println!(
                "SYSROOT_CLOSURE_OK: {} ELFs, +{} transitive libs, stripped={}, saved={} KiB, 0 missing DT_NEEDED, 0 VERNEED mismatches",
                rep.elfs_checked,
                rep.copied_libs,
                rep.stripped_count,
                rep.saved_bytes / 1024
            );
            0
        }
        Ok(rep) => {
            for v in rep.violations {
                eprintln!("ERROR: {v}");
            }
            1
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn cmd_stage_sta(args: &[String]) -> i32 {
    let mut from: Option<PathBuf> = None;
    let mut to: Option<PathBuf> = None;
    let mut slim_radio = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stage-sta" => {}
            "--from" => {
                i += 1;
                from = args.get(i).map(PathBuf::from);
            }
            "--to" => {
                i += 1;
                to = args.get(i).map(PathBuf::from);
            }
            "--slim-radio" => {
                i += 1;
                slim_radio = args.get(i).map(String::as_str) == Some("1");
            }
            other => {
                eprintln!("error: unknown argument `{other}`");
                return 2;
            }
        }
        i += 1;
    }
    let (Some(from), Some(to)) = (from, to) else {
        eprintln!("error: --stage-sta requires --from <SYSROOT> and --to <OVL>");
        return 2;
    };
    match stage_postdrive_sta(&to, &from, slim_radio) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn cmd_verify_slim_radio(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--verify-slim-radio" => {
                i += 1;
                out_dir = args.get(i).map(PathBuf::from);
            }
            other => {
                eprintln!("error: unknown argument `{other}`");
                return 2;
            }
        }
        i += 1;
    }
    let Some(dir) = out_dir else {
        eprintln!("error: --verify-slim-radio <OUT_DIR> is required");
        return 2;
    };
    match verify_slim_radio_dir(&dir) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

fn cmd_footprint(args: &[String]) -> i32 {
    let mut stage: Option<PathBuf> = None;
    let mut image: Option<PathBuf> = None;
    let mut ir_obj: Option<PathBuf> = None;
    let mut zimg: Option<PathBuf> = None;
    let mut fastboot = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--footprint" => {}
            "--stage" => {
                i += 1;
                stage = args.get(i).map(PathBuf::from);
            }
            "--image" => {
                i += 1;
                image = args.get(i).map(PathBuf::from);
            }
            "--initramfs-obj" => {
                i += 1;
                ir_obj = args.get(i).map(PathBuf::from);
            }
            "--zimage-dtb" => {
                i += 1;
                zimg = args.get(i).map(PathBuf::from);
            }
            "--fastboot" => fastboot = true,
            other => {
                eprintln!("error: unknown argument `{other}`");
                return 2;
            }
        }
        i += 1;
    }
    let (Some(stage), Some(image), Some(ir_obj), Some(zimg)) = (stage, image, ir_obj, zimg) else {
        eprintln!("error: --footprint requires --stage, --image, --initramfs-obj, --zimage-dtb");
        return 2;
    };
    match render_footprint_treemap(&stage, &image, &ir_obj, &zimg, fastboot) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    }
}

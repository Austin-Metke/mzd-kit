// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust ELF `DT_NEEDED` transitive closure, strip, `VERNEED` / `VERDEF`, and forbidden-lib
//! verifier (`mzd-check sysroot-closure`).

#![forbid(unsafe_code)]

use crate::sysroot_stage::{copy_regular_with_mode, resolve_jailed};
use mzd_pack::elf::{GlibcVersion, inspect_elf_file};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SLIM_RADIO_FORBIDDEN: &[&str] = &[
    "libsystemd",
    "libgcrypt",
    "libgpg-error",
    "libzstd",
    "liblz4",
    "libdw",
    "libelf",
    "libnl-route",
    "libcrypto",
    "libssl",
    "libcurl",
    "libgnutls",
    "libkrb5",
    "libunistring",
    "libtomcrypt",
    "libtommath",
    "libgmp",
    "libpam",
    "libnftnl",
    "libmnl",
    "xtables-nft-multi",
    "curl",
    "dropbear",
];

const ALWAYS_FORBIDDEN_RUNTIME: &[&str] =
    &["bluetoothctl", "libreadline", "libtinfo", "option-a2-ffx00"];

/// Gate flags enforced during [`run_sysroot_closure`].
#[derive(Debug, Clone, Default)]
pub struct SysrootGates {
    pub slim_radio: bool,
    pub retired: bool,
    pub production: bool,
}

/// Options for [`run_sysroot_closure`].
#[derive(Debug, Clone, Default)]
pub struct SysrootClosureOptions {
    pub stage_dir: PathBuf,
    pub overlay_lib_dirs: Vec<PathBuf>,
    pub sysroot_dir: Option<PathBuf>,
    pub root_bins: Vec<String>,
    pub copy_libs: bool,
    pub strip_cmd: Option<String>,
    pub verify_verneed: bool,
    pub gates: SysrootGates,
    pub forbid_prefixes: Vec<String>,
    pub max_glibc: Option<GlibcVersion>,
}

/// Summary report from [`run_sysroot_closure`].
#[derive(Debug, Clone)]
pub struct SysrootClosureReport {
    pub elfs_checked: usize,
    pub copied_libs: usize,
    pub stripped_count: usize,
    pub saved_bytes: u64,
    pub violations: Vec<String>,
}

impl SysrootClosureReport {
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

fn is_elf_file(path: &Path) -> bool {
    let Ok(mut f) = fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    use std::io::Read;
    f.read_exact(&mut magic).is_ok() && &magic == b"\x7fELF"
}

fn collect_so_elfs_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_so_elfs_recursive(&p, out);
        } else if meta.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(".so") && is_elf_file(&p) {
                out.push(p);
            }
        }
    }
}

fn collect_stage_elfs(stage_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for rel_dir in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/libexec/bluetooth",
        "usr/libexec/openssh",
        "usr/lib/arm-linux-gnueabihf/xtables",
    ] {
        let d = stage_dir.join(rel_dir);
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_symlink() && meta.is_file() && is_elf_file(&p) {
                found.push(p);
            }
        }
    }
    for rel_lib in ["lib/arm-linux-gnueabihf", "usr/lib/arm-linux-gnueabihf"] {
        let d = stage_dir.join(rel_lib);
        if d.is_dir() {
            collect_so_elfs_recursive(&d, &mut found);
        }
    }
    let mut seen = BTreeSet::new();
    found.retain(|p| seen.insert(p.clone()));
    found
}

fn find_staged_lib(stage_real: &Path, soname: &str) -> Option<PathBuf> {
    for rel in ["lib/arm-linux-gnueabihf", "usr/lib/arm-linux-gnueabihf"] {
        let rel_path = Path::new(rel).join(soname);
        if let Some(resolved) = resolve_jailed(stage_real, &rel_path) {
            return Some(resolved);
        }
    }
    None
}

fn collect_root_bin_closure(
    stage_real: &Path,
    root_bins: &[String],
) -> Result<Vec<PathBuf>, String> {
    let mut queue = Vec::new();
    for rel in root_bins {
        let found = resolve_jailed(stage_real, Path::new(rel)).or_else(|| {
            rel.strip_prefix("usr/")
                .and_then(|stripped| resolve_jailed(stage_real, Path::new(stripped)))
        });
        let Some(path) = found else {
            return Err(format!(
                "required sysroot binary missing under {}: {rel}",
                stage_real.display()
            ));
        };
        queue.push(path);
    }
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    while let Some(cur) = queue.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        out.push(cur.clone());
        for soname in read_needed_or_empty(&cur) {
            if soname.starts_with("ld-linux") {
                continue;
            }
            if let Some(lp) = find_staged_lib(stage_real, &soname)
                && !visited.contains(&lp)
            {
                queue.push(lp);
            }
        }
    }
    Ok(out)
}

fn resolve_src_lib(
    soname: &str,
    overlay_lib_dirs: &[PathBuf],
    sysroot_real: Option<&Path>,
) -> Option<PathBuf> {
    for dir in overlay_lib_dirs {
        let cand = dir.join(soname);
        if fs::symlink_metadata(&cand).is_ok()
            && let Ok(real) = fs::canonicalize(&cand)
            && real.is_file()
        {
            return Some(real);
        }
    }
    if let Some(root_real) = sysroot_real {
        for rel in ["lib/arm-linux-gnueabihf", "usr/lib/arm-linux-gnueabihf"] {
            let rel_path = Path::new(rel).join(soname);
            if let Some(found) = resolve_jailed(root_real, &rel_path) {
                return Some(found);
            }
        }
    }
    None
}

fn read_needed_or_empty(path: &Path) -> Vec<String> {
    inspect_elf_file(path)
        .ok()
        .flatten()
        .map(|m| m.needed)
        .unwrap_or_default()
}

fn copy_transitive_libs(
    opts: &SysrootClosureOptions,
    stage_real: &Path,
    sysroot_real: Option<&Path>,
) -> Result<usize, String> {
    let stage_lib_dir = opts.stage_dir.join("lib/arm-linux-gnueabihf");
    fs::create_dir_all(&stage_lib_dir)
        .map_err(|e| format!("mkdir {}: {e}", stage_lib_dir.display()))?;
    let mut copied_libs = 0usize;
    let mut queue = collect_stage_elfs(&opts.stage_dir);
    let mut seen: BTreeSet<PathBuf> = queue.iter().cloned().collect();
    while let Some(cur) = queue.pop() {
        for soname in read_needed_or_empty(&cur) {
            if soname.starts_with("ld-linux") || find_staged_lib(stage_real, &soname).is_some() {
                continue;
            }
            if let Some(src) = resolve_src_lib(&soname, &opts.overlay_lib_dirs, sysroot_real) {
                let dst = stage_lib_dir.join(&soname);
                copy_regular_with_mode(&src, &dst, 0o755)?;
                copied_libs += 1;
                if seen.insert(dst.clone()) {
                    queue.push(dst);
                }
            }
        }
    }
    Ok(copied_libs)
}

fn strip_staged_elfs(elfs: &[PathBuf], strip_bin: &str) -> Result<(usize, u64), String> {
    let mut stripped_count = 0usize;
    let mut saved_bytes = 0u64;
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    for elf in elfs {
        let base = elf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if base == "busybox" || base.starts_with("ld-linux") {
            continue;
        }
        let Ok(meta) = fs::metadata(elf) else {
            continue;
        };
        #[cfg(unix)]
        if !seen_inodes.insert((meta.dev(), meta.ino())) {
            continue;
        }
        let before = meta.len();
        let status = Command::new(strip_bin)
            .arg("--strip-unneeded")
            .arg(elf)
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("failed to execute `{strip_bin}`: {e}"))?;
        if status.success() {
            stripped_count += 1;
            let after = fs::metadata(elf).map(|m| m.len()).unwrap_or(before);
            saved_bytes = saved_bytes.saturating_add(before.saturating_sub(after));
        }
    }
    Ok((stripped_count, saved_bytes))
}

fn audit_single_staged_elf(
    opts: &SysrootClosureOptions,
    stage_real: &Path,
    elf: &Path,
    verdef_cache: &mut BTreeMap<String, BTreeSet<String>>,
    missing_libs: &mut BTreeSet<String>,
    missing_vers: &mut BTreeSet<String>,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let base = elf.file_name().and_then(|s| s.to_str()).unwrap_or("?");
    let Some(meta) = inspect_elf_file(elf)? else {
        return Ok(());
    };
    if let Some(cap) = opts.max_glibc
        && let Some(found) = meta.max_glibc
        && found > cap
    {
        violations.push(format!(
            "{base}: requires GLIBC_{found} (> max GLIBC_{cap})"
        ));
    }
    if opts.verify_verneed {
        for need in &meta.needed {
            if find_staged_lib(stage_real, need).is_none() {
                missing_libs.insert(format!("{need}(by {base})"));
            }
        }
        for (file, ver) in &meta.verneed {
            if let Some(lp) = find_staged_lib(stage_real, file) {
                let defs = verdef_cache.entry(file.clone()).or_insert_with(|| {
                    inspect_elf_file(&lp)
                        .ok()
                        .flatten()
                        .map(|m| m.verdef)
                        .unwrap_or_default()
                });
                if !defs.contains(ver) {
                    missing_vers.insert(format!("{file}:{ver}(by {base})"));
                }
            }
        }
    }
    if opts.gates.slim_radio && SLIM_RADIO_FORBIDDEN.iter().any(|pfx| base.starts_with(pfx)) {
        violations.push(format!(
            "slim radio gate violated: bloated tool/lib `{base}` leaked into stage"
        ));
    }
    if opts.gates.retired
        && ALWAYS_FORBIDDEN_RUNTIME
            .iter()
            .any(|pfx| base.starts_with(pfx))
    {
        violations.push(format!(
            "retired/Stage-2-only binary or lib `{base}` leaked into runtime stage"
        ));
    }
    if opts.gates.production && base == "mzd-check" {
        violations.push(
            "production initramfs gate violated: bench-only binary `mzd-check` leaked".to_string(),
        );
    }
    for pfx in &opts.forbid_prefixes {
        if !pfx.is_empty() && base.starts_with(pfx.as_str()) {
            violations.push(format!("forbidden binary/lib `{base}` matches `{pfx}`"));
        }
    }
    Ok(())
}

/// Run transitive `DT_NEEDED` copy, optional strip (preserving hardlink inodes), `VERNEED`/`VERDEF`
/// validation, and forbidden-library gates on a staged ARMv7 rootfs/overlay tree.
pub fn run_sysroot_closure(opts: &SysrootClosureOptions) -> Result<SysrootClosureReport, String> {
    let stage_real = fs::canonicalize(&opts.stage_dir)
        .map_err(|e| format!("canonicalize stage {}: {e}", opts.stage_dir.display()))?;
    let sysroot_real = match &opts.sysroot_dir {
        Some(dir) => Some(
            fs::canonicalize(dir)
                .map_err(|e| format!("canonicalize sysroot {}: {e}", dir.display()))?,
        ),
        None => None,
    };

    let copied_libs = if opts.copy_libs {
        copy_transitive_libs(opts, &stage_real, sysroot_real.as_deref())?
    } else {
        0
    };
    let elfs = if opts.root_bins.is_empty() {
        collect_stage_elfs(&opts.stage_dir)
    } else {
        collect_root_bin_closure(&stage_real, &opts.root_bins)?
    };
    let (stripped_count, saved_bytes) = if let Some(ref strip_bin) = opts.strip_cmd {
        strip_staged_elfs(&elfs, strip_bin)?
    } else {
        (0, 0)
    };

    let mut violations = Vec::new();
    let mut verdef_cache: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut missing_libs: BTreeSet<String> = BTreeSet::new();
    let mut missing_vers: BTreeSet<String> = BTreeSet::new();
    for elf in &elfs {
        audit_single_staged_elf(
            opts,
            &stage_real,
            elf,
            &mut verdef_cache,
            &mut missing_libs,
            &mut missing_vers,
            &mut violations,
        )?;
    }

    if !missing_libs.is_empty() {
        violations.push(format!(
            "unresolved DT_NEEDED: {}",
            missing_libs.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }
    if !missing_vers.is_empty() {
        violations.push(format!(
            "unresolved ELF VERNEED symbol versions: {}",
            missing_vers.into_iter().collect::<Vec<_>>().join(" ")
        ));
    }

    Ok(SysrootClosureReport {
        elfs_checked: elfs.len(),
        copied_libs,
        stripped_count,
        saved_bytes,
        violations,
    })
}

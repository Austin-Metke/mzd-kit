// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust structural LOC and Clippy suppression monotonic ratchet checker (`mzd-check structure`).
//!
//! Reusable across `mzd-kit`, `greenlight`, and `cprxd` with zero Python dependencies.

#![forbid(unsafe_code)]

use crate::structure_ratchet::parse_ratchet_file;
use crate::structure_scan::{
    STRUCTURAL_LINTS, count_lines, measure_rs_file, scan_lint_suppressions,
};
use mzd_pack::json::{JsonValue, parse_json, to_pretty_json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_RS_PROD_LOC: usize = 600;
pub const DEFAULT_MAX_RS_INLINE_TEST_LOC: usize = 200;
pub const DEFAULT_MAX_SH_LOC: usize = 600;

const SCAN_ROOTS: &[&str] = &["boot", "bsp", "crates", "mzdd", "sdk", "scripts", "xtask"];
const PRUNE_DIRS: &[&str] = &[".git", "target", "dist", "build", "work", "__pycache__"];
const EXCLUDED_PREFIXES: &[&str] = &["boot/stage1/"];

/// Configuration for [`run_structure_check`] and [`dump_structure_baseline`].
#[derive(Debug, Clone)]
pub struct StructureCheckOptions {
    pub repo_root: PathBuf,
    pub ratchet_path: PathBuf,
    pub max_rs_prod_loc: usize,
    pub max_rs_inline_test_loc: usize,
    pub max_sh_loc: usize,
    pub allow_empty_sh: bool,
}

impl StructureCheckOptions {
    pub fn for_repo(repo_root: PathBuf) -> Self {
        let ratchet_path = repo_root.join("scripts/structure-ratchet.json");
        Self {
            repo_root,
            ratchet_path,
            max_rs_prod_loc: DEFAULT_MAX_RS_PROD_LOC,
            max_rs_inline_test_loc: DEFAULT_MAX_RS_INLINE_TEST_LOC,
            max_sh_loc: DEFAULT_MAX_SH_LOC,
            allow_empty_sh: false,
        }
    }
}

/// Summary of a structure ratchet verification run.
#[derive(Debug, Clone)]
pub struct StructureCheckReport {
    pub rs_scanned: usize,
    pub sh_scanned: usize,
    pub rs_ratchet_count: usize,
    pub sh_ratchet_count: usize,
    pub exemption_count: usize,
    pub total_structural_allows: usize,
    pub failures: Vec<String>,
    pub tips: Vec<String>,
}

impl StructureCheckReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

fn is_external_test_rs(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() > 1 && parts[..parts.len() - 1].contains(&"tests") {
        return true;
    }
    let base = parts.last().copied().unwrap_or("");
    base == "tests.rs" || base.starts_with("test_")
}

fn walk_tree(
    repo_root: &Path,
    cur: &Path,
    rs_files: &mut Vec<String>,
    sh_files: &mut Vec<String>,
) -> Result<(), String> {
    let rel_dir = cur
        .strip_prefix(repo_root)
        .map_err(|e| format!("strip_prefix {}: {e}", cur.display()))?
        .to_string_lossy()
        .replace('\\', "/");
    let rel_dir_slash = format!("{rel_dir}/");
    if EXCLUDED_PREFIXES
        .iter()
        .any(|pfx| rel_dir_slash.starts_with(pfx))
    {
        return Ok(());
    }

    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| format!("read_dir {}: {e}", cur.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir entry {}: {e}", cur.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if meta.is_dir() {
            if PRUNE_DIRS.contains(&fname.as_str()) {
                continue;
            }
            walk_tree(repo_root, &path, rs_files, sh_files)?;
        } else if meta.is_file() {
            let rel = format!("{rel_dir}/{fname}");
            if EXCLUDED_PREFIXES.iter().any(|pfx| rel.starts_with(pfx)) {
                continue;
            }
            if fname.ends_with(".rs") {
                rs_files.push(rel);
            } else if fname.ends_with(".sh")
                || rel == "bsp/mazda-gen1/init/init"
                || rel == "bsp/mazda-gen1/init/slot-init"
            {
                sh_files.push(rel);
            }
        }
    }
    Ok(())
}

fn iter_repo_files(repo_root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let mut rs_files = Vec::new();
    let mut sh_files = Vec::new();
    for top in SCAN_ROOTS {
        let top_dir = repo_root.join(top);
        let Ok(meta) = fs::symlink_metadata(&top_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        walk_tree(repo_root, &top_dir, &mut rs_files, &mut sh_files)?;
    }
    rs_files.sort();
    sh_files.sort();
    Ok((rs_files, sh_files))
}

fn check_rs_files(
    opts: &StructureCheckOptions,
    ratchet: &crate::structure_ratchet::ParsedRatchet,
    rs_files: &[String],
    failures: &mut Vec<String>,
    tips: &mut Vec<String>,
    global_lint_counts: &mut BTreeMap<String, usize>,
) -> Result<(), String> {
    for rel in rs_files {
        let text =
            fs::read_to_string(opts.repo_root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let (blankets, lint_map) = scan_lint_suppressions(&text);
        for (line_no, desc) in blankets {
            failures.push(format!("{rel}:{line_no}: {desc}"));
        }

        let allowed_map = ratchet.max_file_lints.get(rel);
        for (lint, count) in &lint_map {
            *global_lint_counts.entry(lint.clone()).or_insert(0) += *count;
            let cap = allowed_map.and_then(|m| m.get(lint)).copied().unwrap_or(0);
            if *count > cap {
                failures.push(format!(
                    "{rel}: structural lint suppression `{lint}` grew ({count} > ratcheted max {cap}; refactor instead of adding #[allow({lint})])"
                ));
            }
        }
        if let Some(amap) = allowed_map {
            for (lint, cap) in amap {
                let actual = lint_map.get(lint).copied().unwrap_or(0);
                if actual < *cap {
                    tips.push(format!(
                        "{rel}: `{lint}` suppressions dropped {cap} -> {actual} (ratchet can be tightened)"
                    ));
                }
            }
        }

        if is_external_test_rs(rel) {
            continue;
        }
        let metrics = measure_rs_file(&text);
        let prod_exempt = ratchet.exemptions.contains_key(rel);
        if let Some(&(cap_prod, cap_test)) = ratchet.rs_caps.get(rel) {
            if !prod_exempt && metrics.prod_loc > cap_prod {
                failures.push(format!(
                    "{rel}: prod LOC grew ({} > ratcheted max {cap_prod}; +0 growth allowed)",
                    metrics.prod_loc
                ));
            }
            if metrics.inline_test_loc > cap_test {
                failures.push(format!(
                    "{rel}: inline #[cfg(test)] LOC grew ({} > ratcheted max {cap_test}; move tests to external tests/)",
                    metrics.inline_test_loc
                ));
            }
            if (prod_exempt || metrics.prod_loc <= opts.max_rs_prod_loc)
                && metrics.inline_test_loc <= opts.max_rs_inline_test_loc
            {
                tips.push(format!(
                    "{rel}: now within hard ceilings ({} prod / {} test); graduate out of ratchet",
                    metrics.prod_loc, metrics.inline_test_loc
                ));
            }
        } else {
            if !prod_exempt && metrics.prod_loc > opts.max_rs_prod_loc {
                failures.push(format!(
                    "{rel}: new/unratcheted Rust file exceeds {} prod LOC ({} prod LOC)",
                    opts.max_rs_prod_loc, metrics.prod_loc
                ));
            }
            if metrics.inline_test_loc > opts.max_rs_inline_test_loc {
                failures.push(format!(
                    "{rel}: new/unratcheted Rust file exceeds {} inline #[cfg(test)] LOC ({} test LOC; put large test suites in tests/)",
                    opts.max_rs_inline_test_loc, metrics.inline_test_loc
                ));
            }
        }
    }
    Ok(())
}

/// Run the fail-closed structural LOC and Clippy suppression ratchet check.
pub fn run_structure_check(opts: &StructureCheckOptions) -> Result<StructureCheckReport, String> {
    let ratchet = match parse_ratchet_file(opts) {
        Ok(r) => r,
        Err(errs) => {
            return Ok(StructureCheckReport {
                rs_scanned: 0,
                sh_scanned: 0,
                rs_ratchet_count: 0,
                sh_ratchet_count: 0,
                exemption_count: 0,
                total_structural_allows: 0,
                failures: errs,
                tips: Vec::new(),
            });
        }
    };

    let (rs_files, sh_files) = iter_repo_files(&opts.repo_root)?;
    if rs_files.is_empty() || (!opts.allow_empty_sh && sh_files.is_empty()) {
        return Err("fail-closed: scanned 0 .rs or .sh files".to_string());
    }

    let mut failures = Vec::new();
    let mut tips = Vec::new();
    let mut global_lint_counts: BTreeMap<String, usize> = STRUCTURAL_LINTS
        .iter()
        .map(|l| ((*l).to_string(), 0))
        .collect();

    for ex_rel in ratchet.exemptions.keys() {
        if !opts.repo_root.join(ex_rel).is_file() {
            tips.push(format!(
                "data-table exemption {ex_rel} no longer exists (can be removed)"
            ));
        }
    }

    check_rs_files(
        opts,
        &ratchet,
        &rs_files,
        &mut failures,
        &mut tips,
        &mut global_lint_counts,
    )?;

    for rel in &sh_files {
        let text =
            fs::read_to_string(opts.repo_root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let loc = count_lines(&text);
        if let Some(&cap) = ratchet.sh_caps.get(rel) {
            if loc > cap {
                failures.push(format!(
                    "{rel}: shell script LOC grew ({loc} > ratcheted max {cap}; +0 growth allowed)"
                ));
            }
            if loc <= opts.max_sh_loc {
                tips.push(format!(
                    "{rel}: shell script now <= {} LOC ({loc}); graduate out of ratchet",
                    opts.max_sh_loc
                ));
            }
        } else if loc > opts.max_sh_loc {
            failures.push(format!(
                "{rel}: new/unratcheted shell script exceeds {} LOC ({loc} LOC; extract helpers to scripts/lib/)",
                opts.max_sh_loc
            ));
        }
    }

    for lint in STRUCTURAL_LINTS {
        let Some(&cap) = ratchet.max_global_lints.get(*lint) else {
            failures.push(format!(
                "structure-ratchet.json missing max_lint_suppressions[{lint:?}]"
            ));
            continue;
        };
        let actual = global_lint_counts.get(*lint).copied().unwrap_or(0);
        if actual > cap {
            failures.push(format!(
                "global `{lint}` suppressions grew ({actual} > ratcheted max {cap})"
            ));
        }
    }

    Ok(StructureCheckReport {
        rs_scanned: rs_files.len(),
        sh_scanned: sh_files.len(),
        rs_ratchet_count: ratchet.rs_caps.len(),
        sh_ratchet_count: ratchet.sh_caps.len(),
        exemption_count: ratchet.exemptions.len(),
        total_structural_allows: global_lint_counts.values().sum(),
        failures,
        tips,
    })
}

/// Generate a freshly computed deterministic JSON baseline for `structure-ratchet.json`.
pub fn dump_structure_baseline(opts: &StructureCheckOptions) -> Result<String, String> {
    let mut exemptions = BTreeMap::new();
    if opts.ratchet_path.is_file()
        && let Ok(raw) = fs::read_to_string(&opts.ratchet_path)
        && let Ok(doc) = parse_json(&raw)
        && let Some(ex) = doc
            .get("data_table_exemptions")
            .and_then(JsonValue::as_object)
    {
        for (k, v) in ex {
            if let Some(s) = v.as_str() {
                exemptions.insert(k.clone(), s.to_string());
            }
        }
    }

    let (rs_files, sh_files) = iter_repo_files(&opts.repo_root)?;
    let mut rs_monoliths = BTreeMap::new();
    let mut sh_monoliths = BTreeMap::new();
    let mut file_lints = BTreeMap::new();
    let mut global_lints: BTreeMap<String, usize> = STRUCTURAL_LINTS
        .iter()
        .map(|l| ((*l).to_string(), 0))
        .collect();

    for rel in &rs_files {
        let text =
            fs::read_to_string(opts.repo_root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let (blankets, lint_map) = scan_lint_suppressions(&text);
        if let Some((line_no, desc)) = blankets.first() {
            return Err(format!("{rel}:{line_no}: {desc}"));
        }
        if !lint_map.is_empty() {
            let mut inner = BTreeMap::new();
            for (k, v) in lint_map {
                *global_lints.entry(k.clone()).or_insert(0) += v;
                inner.insert(k, JsonValue::Int(v as i64));
            }
            file_lints.insert(rel.clone(), JsonValue::Object(inner));
        }
        if is_external_test_rs(rel) {
            continue;
        }
        let metrics = measure_rs_file(&text);
        let exempt = exemptions.contains_key(rel);
        if (!exempt && metrics.prod_loc > opts.max_rs_prod_loc)
            || metrics.inline_test_loc > opts.max_rs_inline_test_loc
        {
            let mut entry = BTreeMap::new();
            entry.insert(
                "max_prod_loc".to_string(),
                JsonValue::Int(metrics.prod_loc.max(opts.max_rs_prod_loc) as i64),
            );
            entry.insert(
                "max_inline_test_loc".to_string(),
                JsonValue::Int(metrics.inline_test_loc.max(opts.max_rs_inline_test_loc) as i64),
            );
            rs_monoliths.insert(rel.clone(), JsonValue::Object(entry));
        }
    }

    for rel in &sh_files {
        let text =
            fs::read_to_string(opts.repo_root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let loc = count_lines(&text);
        if loc > opts.max_sh_loc {
            let mut entry = BTreeMap::new();
            entry.insert("max_loc".to_string(), JsonValue::Int(loc as i64));
            sh_monoliths.insert(rel.clone(), JsonValue::Object(entry));
        }
    }

    let mut ceilings = BTreeMap::new();
    ceilings.insert(
        "rs_prod_loc".to_string(),
        JsonValue::Int(opts.max_rs_prod_loc as i64),
    );
    ceilings.insert(
        "rs_inline_test_loc".to_string(),
        JsonValue::Int(opts.max_rs_inline_test_loc as i64),
    );
    ceilings.insert("sh_loc".to_string(), JsonValue::Int(opts.max_sh_loc as i64));

    let mut root = BTreeMap::new();
    root.insert("schema_version".to_string(), JsonValue::Int(1));
    root.insert("ceilings".to_string(), JsonValue::Object(ceilings));
    root.insert(
        "data_table_exemptions".to_string(),
        JsonValue::Object(
            exemptions
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Str(v)))
                .collect(),
        ),
    );
    root.insert("rs_files".to_string(), JsonValue::Object(rs_monoliths));
    root.insert("sh_files".to_string(), JsonValue::Object(sh_monoliths));
    root.insert(
        "max_lint_suppressions".to_string(),
        JsonValue::Object(
            global_lints
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Int(v as i64)))
                .collect(),
        ),
    );
    root.insert(
        "max_file_lint_suppressions".to_string(),
        JsonValue::Object(file_lints),
    );
    Ok(to_pretty_json(&JsonValue::Object(root)))
}

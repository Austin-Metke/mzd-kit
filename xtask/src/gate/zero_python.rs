// SPDX-License-Identifier: GPL-3.0-or-later
//! Fail-closed Zero-Python guardrail gate (`cargo xtask gate zero-python <REPO_ROOT>`).
//!
//! Enforces that:
//! 1. Zero `*.py` files exist under `scripts/lib/`, `bsp/`, or `boot/stage1/`.
//! 2. Zero active `python3` invocations exist in `bsp/scripts/**`, `scripts/check-*.sh`,
//!    `scripts/lib/**`, `scripts/build-armhf-bins.sh`, `scripts/publish-crates.sh`, or
//!    `bsp/docker/Dockerfile.rust-armhf`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

const NO_PY_FILE_DIRS: &[&str] = &["scripts/lib", "bsp", "boot/stage1"];

const NO_PYTHON_INVOCATION_PATHS: &[&str] = &[
    "bsp/scripts",
    "scripts/lib",
    "scripts/build-armhf-bins.sh",
    "scripts/publish-crates.sh",
    "scripts/test-slot-init-c.sh",
    "bsp/docker/Dockerfile.rust-armhf",
];

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for ent in items {
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = ent.file_name();
            if name == ".git" || name == "target" || name == "dist" || name == "work" {
                continue;
            }
            walk_files(&p, out);
        } else if meta.is_file() {
            out.push(p);
        }
    }
}

fn contains_python3_token(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find("python3") {
        let start = pos + rel;
        let end = start + 7;
        let prev_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'-');
        let next_ok = end == bytes.len()
            || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-');
        if prev_ok && next_ok {
            return true;
        }
        pos = end;
    }
    false
}

fn collect_checked_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for rel in NO_PYTHON_INVOCATION_PATHS {
        let p = root.join(rel);
        if p.is_dir() {
            walk_files(&p, &mut files);
        } else if p.is_file() {
            files.push(p);
        }
    }
    let scripts_dir = root.join("scripts");
    if let Ok(entries) = fs::read_dir(&scripts_dir) {
        let mut checks: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("check-") && n.ends_with(".sh"))
            })
            .collect();
        checks.sort();
        files.extend(checks);
    }
    files.sort();
    files.dedup();
    files
}

pub(crate) fn audit_zero_python(root: &Path) -> (u8, Vec<String>) {
    let mut violations = Vec::new();

    for rel_dir in NO_PY_FILE_DIRS {
        let dir = root.join(rel_dir);
        if !dir.is_dir() {
            continue;
        }
        let mut all = Vec::new();
        walk_files(&dir, &mut all);
        for p in all {
            if p.extension().and_then(|e| e.to_str()) == Some("py") {
                let rel = p.strip_prefix(root).unwrap_or(&p).display();
                violations.push(format!("ZERO_PYTHON_ERR: forbidden Python file `{rel}`"));
            }
        }
    }

    let checked = collect_checked_files(root);
    for path in &checked {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let rel = path.strip_prefix(root).unwrap_or(path).display();
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            if contains_python3_token(trimmed) {
                violations.push(format!(
                    "ZERO_PYTHON_ERR: `{rel}:{}` invokes/installs python3: {}",
                    idx + 1,
                    trimmed
                ));
            }
        }
    }

    if violations.is_empty() {
        (
            0,
            vec![format!(
                "ZERO_PYTHON_OK: 0 .py files in build/pack/verify/stage1, {} scripts/Dockerfiles clean",
                checked.len()
            )],
        )
    } else {
        (1, violations)
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Gates [12/20] & [20/20] helper: Cargo.lock transitive dependency closure audits.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const BOOT_CRATES: &[&str] = &[
    "mzd-boot-layout",
    "mzd-boot-kexec",
    "mzd-boot-menu",
    "mzd-boot-cli",
    "mzd-carrier",
    "mzd-option-a2-ffx00",
];

const ZERO_EXT_BOOT_CRATES: &[&str] = &[
    "mzd-boot-layout",
    "mzd-boot-kexec",
    "mzd-boot-menu",
    "mzd-boot-cli",
];

const BOOT_BANNED: &[&str] = &[
    "mzdd",
    "mzdd-core",
    "mzd-hal-mazda-gen1",
    "mzd-protocol",
    "mzd-display",
    "mzd-dmabuf-egl",
    "mzd-pack",
    "mzd-check",
    "mzd-vm",
    "mzdctl",
    "mzd-persist",
    "libmzd",
    "serde",
    "serde_json",
    "serde_core",
    "serde_derive",
];

const L1_CRATES: &[&str] = &[
    "mzd-protocol",
    "mzdd-core",
    "mzd-hal-mazda-gen1",
    "mzdd",
    "mzdctl",
];

const SERDE_BANNED: &[&str] = &["serde", "serde_json", "serde_core", "serde_derive"];

fn parse_quoted_str(s: &str) -> Option<&str> {
    let start = s.find('"')? + 1;
    let end = start + s[start..].find('"')?;
    Some(&s[start..end])
}

fn parse_cargo_lock(lock_path: &Path) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let text =
        fs::read_to_string(lock_path).map_err(|e| format!("read {}: {e}", lock_path.display()))?;
    let mut pkgs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for block in text.split("[[package]]").skip(1) {
        let mut name: Option<String> = None;
        let mut in_deps = false;
        let mut deps = BTreeSet::new();

        for raw_line in block.lines() {
            let line = raw_line.trim();
            if name.is_none() && line.starts_with("name = ") {
                if let Some(n) = parse_quoted_str(&line["name = ".len()..]) {
                    name = Some(n.to_string());
                    continue;
                }
            }
            if let Some(rest) = line.strip_prefix("dependencies = [") {
                in_deps = true;
                let inner = if let Some(before) = rest.strip_suffix(']') {
                    in_deps = false;
                    before
                } else {
                    rest
                };
                for part in inner.split(',') {
                    if let Some(dep) =
                        parse_quoted_str(part).and_then(|q| q.split_whitespace().next())
                    {
                        deps.insert(dep.to_string());
                    }
                }
                continue;
            }
            if in_deps {
                if line.starts_with(']') {
                    in_deps = false;
                    continue;
                }
                if let Some(dep) = parse_quoted_str(line).and_then(|q| q.split_whitespace().next())
                {
                    deps.insert(dep.to_string());
                }
                if line.ends_with(']') {
                    in_deps = false;
                }
            }
        }
        if let Some(n) = name {
            pkgs.entry(n).or_default().extend(deps);
        }
    }
    Ok(pkgs)
}

fn transitive_closure(pkgs: &BTreeMap<String, BTreeSet<String>>, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        if let Some(deps) = pkgs.get(&cur) {
            for dep in deps {
                stack.push(dep.clone());
            }
        }
    }
    seen
}

pub(crate) fn audit_boot_closure(lock_path: &Path) -> (u8, String) {
    let pkgs = match parse_cargo_lock(lock_path) {
        Ok(p) => p,
        Err(e) => return (1, format!("BAD:{e}")),
    };
    let mut bad_hits = Vec::new();
    for &root in BOOT_CRATES {
        if !pkgs.contains_key(root) {
            bad_hits.push(format!("{root}:missing_from_cargo_lock"));
            continue;
        }
        let seen = transitive_closure(&pkgs, root);
        let banned: Vec<String> = seen
            .iter()
            .filter(|c| BOOT_BANNED.contains(&c.as_str()) || c.starts_with("mzd-hal-"))
            .cloned()
            .collect();
        if !banned.is_empty() {
            bad_hits.push(format!("{root}:banned({})", banned.join(",")));
        }
        if ZERO_EXT_BOOT_CRATES.contains(&root) {
            let ext: Vec<String> = seen
                .iter()
                .filter(|c| !ZERO_EXT_BOOT_CRATES.contains(&c.as_str()))
                .cloned()
                .collect();
            if !ext.is_empty() {
                bad_hits.push(format!("{root}:external_deps({})", ext.join(",")));
            }
        }
    }
    if bad_hits.is_empty() {
        (0, format!("OK:{}", BOOT_CRATES.len()))
    } else {
        (1, format!("BAD:{}", bad_hits.join(" ")))
    }
}

pub(crate) fn audit_layer1_zero_serde(lock_path: &Path) -> (u8, String) {
    let pkgs = match parse_cargo_lock(lock_path) {
        Ok(p) => p,
        Err(e) => return (1, format!("BAD:{e}")),
    };
    let mut bad_hits = Vec::new();
    for &root in L1_CRATES {
        if !pkgs.contains_key(root) {
            bad_hits.push(format!("{root}:missing_from_cargo_lock"));
            continue;
        }
        let seen = transitive_closure(&pkgs, root);
        let found: Vec<String> = seen
            .iter()
            .filter(|c| SERDE_BANNED.contains(&c.as_str()))
            .cloned()
            .collect();
        if !found.is_empty() {
            bad_hits.push(format!("{root}:{}", found.join(",")));
        }
    }
    if bad_hits.is_empty() {
        (0, format!("OK:{}", L1_CRATES.len()))
    } else {
        (1, format!("BAD:{}", bad_hits.join(" ")))
    }
}

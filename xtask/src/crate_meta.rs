// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-Python JSON helpers for `scripts/publish-crates.sh` (`cargo xtask crate-meta ...`).

#![forbid(unsafe_code)]

use mzd_pack::json::{parse_json, JsonValue};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

pub(crate) fn lookup_pkg_version_from_metadata(
    metadata_json: &str,
    pkg: &str,
) -> Result<String, String> {
    let doc = parse_json(metadata_json).map_err(|e| format!("invalid cargo metadata JSON: {e}"))?;
    let pkgs = doc
        .get("packages")
        .and_then(|v| match v {
            JsonValue::Array(arr) => Some(arr),
            _ => None,
        })
        .ok_or_else(|| "cargo metadata JSON missing `packages` array".to_string())?;
    for item in pkgs {
        if item.get("name").and_then(JsonValue::as_str) == Some(pkg) {
            if let Some(ver) = item.get("version").and_then(JsonValue::as_str) {
                return Ok(ver.to_string());
            }
        }
    }
    Err(format!("package `{pkg}` not found in cargo metadata"))
}

/// Check a crates.io sparse index NDJSON body for `target_ver`.
/// Returns `0` if found, `1` if absent, `2` if empty or malformed.
pub(crate) fn check_crates_index_file(target_ver: &str, index_path: &Path) -> Result<bool, String> {
    let body = fs::read_to_string(index_path)
        .map_err(|e| format!("malformed crates.io sparse index response: {e}"))?;
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(format!(
            "empty crates.io sparse index response for version {target_ver}"
        ));
    }
    let mut found = false;
    for ln in lines {
        let rec = parse_json(ln)
            .map_err(|e| format!("malformed crates.io sparse index response: {e}"))?;
        let Some(obj) = rec.as_object() else {
            return Err(format!(
                "non-object crates.io sparse index entry for version {target_ver}"
            ));
        };
        if obj.get("vers").and_then(JsonValue::as_str) == Some(target_ver) {
            found = true;
        }
    }
    Ok(found)
}

pub(crate) fn run_crate_meta_cli(args: &[String]) -> ExitCode {
    match args {
        [sub, pkg] if sub == "version" && !pkg.is_empty() => {
            let mut stdin_buf = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut stdin_buf) {
                eprintln!("ERROR: failed reading stdin: {e}");
                return ExitCode::from(2);
            }
            match lookup_pkg_version_from_metadata(&stdin_buf, pkg) {
                Ok(ver) => {
                    println!("{ver}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::from(2)
                }
            }
        }
        [sub, ver, path] if sub == "check-index" && !ver.is_empty() && !path.is_empty() => {
            match check_crates_index_file(ver, Path::new(path)) {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::from(1),
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!(
                "Usage:\n  \
                 cargo xtask crate-meta version <PKG> < metadata.json\n  \
                 cargo xtask crate-meta check-index <VER> <INDEX_FILE>"
            );
            ExitCode::from(2)
        }
    }
}

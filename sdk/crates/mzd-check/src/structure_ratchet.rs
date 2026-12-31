// SPDX-License-Identifier: GPL-3.0-or-later
//! Ratchet JSON schema parser and validator for `mzd-check structure`.

#![forbid(unsafe_code)]

use crate::structure::StructureCheckOptions;
use crate::structure_scan::{STRUCTURAL_LINTS, is_structural_lint};
use mzd_pack::json::{JsonValue, parse_json};
use std::collections::BTreeMap;
use std::fs;

pub(crate) struct ParsedRatchet {
    pub(crate) exemptions: BTreeMap<String, String>,
    pub(crate) rs_caps: BTreeMap<String, (usize, usize)>,
    pub(crate) sh_caps: BTreeMap<String, usize>,
    pub(crate) max_global_lints: BTreeMap<String, usize>,
    pub(crate) max_file_lints: BTreeMap<String, BTreeMap<String, usize>>,
}

fn expect_non_neg_int(val: Option<&JsonValue>, min: usize, ctx: &str) -> Result<usize, String> {
    match val.and_then(JsonValue::as_i64) {
        Some(n) if n >= 0 && (n as usize) >= min => Ok(n as usize),
        _ => Err(format!("{ctx} invalid")),
    }
}

fn parse_lint_caps(
    gl_obj: &BTreeMap<String, JsonValue>,
    fl_obj: &BTreeMap<String, JsonValue>,
    errors: &mut Vec<String>,
) -> (
    BTreeMap<String, usize>,
    BTreeMap<String, BTreeMap<String, usize>>,
) {
    let mut max_global_lints = BTreeMap::new();
    for (lint, val) in gl_obj {
        if !is_structural_lint(lint) {
            errors.push(format!(
                "max_lint_suppressions contains unknown lint {lint:?}"
            ));
        } else {
            match expect_non_neg_int(Some(val), 0, &format!("max_lint_suppressions[{lint:?}]")) {
                Ok(n) => {
                    max_global_lints.insert(lint.clone(), n);
                }
                Err(e) => errors.push(e),
            }
        }
    }

    let mut per_file_sums: BTreeMap<String, usize> = STRUCTURAL_LINTS
        .iter()
        .map(|l| ((*l).to_string(), 0))
        .collect();
    let mut max_file_lints = BTreeMap::new();
    for (rel, lmap) in fl_obj {
        let Some(obj) = lmap.as_object() else {
            errors.push(format!(
                "max_file_lint_suppressions[{rel:?}] must be an object"
            ));
            continue;
        };
        let mut inner = BTreeMap::new();
        for (lint, val) in obj {
            if !is_structural_lint(lint) {
                errors.push(format!(
                    "max_file_lint_suppressions[{rel:?}] unknown lint {lint:?}"
                ));
            } else {
                match expect_non_neg_int(
                    Some(val),
                    0,
                    &format!("max_file_lint_suppressions[{rel:?}][{lint:?}]"),
                ) {
                    Ok(n) => {
                        *per_file_sums.entry(lint.clone()).or_insert(0) += n;
                        inner.insert(lint.clone(), n);
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        max_file_lints.insert(rel.clone(), inner);
    }

    for lint in STRUCTURAL_LINTS {
        if let Some(&global_cap) = max_global_lints.get(*lint) {
            let sum = per_file_sums.get(*lint).copied().unwrap_or(0);
            if sum != global_cap {
                errors.push(format!(
                    "max_lint_suppressions[{lint:?}]={global_cap} != sum(max_file_lint_suppressions)={sum}"
                ));
            }
        }
    }
    (max_global_lints, max_file_lints)
}

fn parse_rs_and_sh_caps(
    opts: &StructureCheckOptions,
    rs_obj: &BTreeMap<String, JsonValue>,
    sh_obj: &BTreeMap<String, JsonValue>,
    errors: &mut Vec<String>,
) -> (BTreeMap<String, (usize, usize)>, BTreeMap<String, usize>) {
    let mut rs_caps = BTreeMap::new();
    for (rel, entry) in rs_obj {
        let Some(obj) = entry.as_object() else {
            errors.push(format!("rs_files[{rel:?}] must be an object"));
            continue;
        };
        let mp = expect_non_neg_int(
            obj.get("max_prod_loc"),
            opts.max_rs_prod_loc,
            &format!("rs_files[{rel:?}].max_prod_loc"),
        );
        let mt = expect_non_neg_int(
            obj.get("max_inline_test_loc"),
            opts.max_rs_inline_test_loc,
            &format!("rs_files[{rel:?}].max_inline_test_loc"),
        );
        match (mp, mt) {
            (Ok(p), Ok(t)) => {
                rs_caps.insert(rel.clone(), (p, t));
            }
            (r1, r2) => {
                if let Err(e) = r1 {
                    errors.push(e);
                }
                if let Err(e) = r2 {
                    errors.push(e);
                }
            }
        }
    }

    let mut sh_caps = BTreeMap::new();
    for (rel, entry) in sh_obj {
        let Some(obj) = entry.as_object() else {
            errors.push(format!("sh_files[{rel:?}] must be an object"));
            continue;
        };
        match expect_non_neg_int(
            obj.get("max_loc"),
            opts.max_sh_loc,
            &format!("sh_files[{rel:?}].max_loc"),
        ) {
            Ok(ml) => {
                sh_caps.insert(rel.clone(), ml);
            }
            Err(e) => errors.push(e),
        }
    }
    (rs_caps, sh_caps)
}

pub(crate) fn parse_ratchet_file(
    opts: &StructureCheckOptions,
) -> Result<ParsedRatchet, Vec<String>> {
    let meta = fs::symlink_metadata(&opts.ratchet_path).map_err(|_| {
        vec![format!(
            "missing structural ratchet manifest: {}",
            opts.ratchet_path.display()
        )]
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(vec![format!(
            "structural ratchet manifest must be a regular non-symlink file: {}",
            opts.ratchet_path.display()
        )]);
    }
    let raw = fs::read_to_string(&opts.ratchet_path)
        .map_err(|e| vec![format!("read {}: {e}", opts.ratchet_path.display())])?;
    let doc = parse_json(&raw).map_err(|e| vec![format!("invalid JSON in ratchet: {e}")])?;
    if doc.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        return Err(vec![
            "unsupported structure-ratchet.json schema_version".to_string(),
        ]);
    }
    let Some(ceilings) = doc.get("ceilings").and_then(JsonValue::as_object) else {
        return Err(vec![
            "structure-ratchet.json missing ceilings object".to_string(),
        ]);
    };
    if ceilings.get("rs_prod_loc").and_then(JsonValue::as_i64) != Some(opts.max_rs_prod_loc as i64)
        || ceilings
            .get("rs_inline_test_loc")
            .and_then(JsonValue::as_i64)
            != Some(opts.max_rs_inline_test_loc as i64)
        || ceilings.get("sh_loc").and_then(JsonValue::as_i64) != Some(opts.max_sh_loc as i64)
    {
        return Err(vec![format!(
            "structure-ratchet.json ceilings drifted from hard policy ({}/{}/{})",
            opts.max_rs_prod_loc, opts.max_rs_inline_test_loc, opts.max_sh_loc
        )]);
    }

    let (Some(ex_obj), Some(rs_obj), Some(sh_obj), Some(gl_obj), Some(fl_obj)) = (
        doc.get("data_table_exemptions")
            .and_then(JsonValue::as_object),
        doc.get("rs_files").and_then(JsonValue::as_object),
        doc.get("sh_files").and_then(JsonValue::as_object),
        doc.get("max_lint_suppressions")
            .and_then(JsonValue::as_object),
        doc.get("max_file_lint_suppressions")
            .and_then(JsonValue::as_object),
    ) else {
        return Err(vec![
            "structure-ratchet.json missing required top-level object sections".to_string(),
        ]);
    };

    let mut errors = Vec::new();
    let mut exemptions = BTreeMap::new();
    for (k, v) in ex_obj {
        match v.as_str() {
            Some(s) if !s.is_empty() => {
                exemptions.insert(k.clone(), s.to_string());
            }
            _ => errors.push(format!(
                "data_table_exemptions[{k:?}] missing non-empty reason"
            )),
        }
    }

    let (rs_caps, sh_caps) = parse_rs_and_sh_caps(opts, rs_obj, sh_obj, &mut errors);
    let (max_global_lints, max_file_lints) = parse_lint_caps(gl_obj, fl_obj, &mut errors);

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ParsedRatchet {
        exemptions,
        rs_caps,
        sh_caps,
        max_global_lints,
        max_file_lints,
    })
}

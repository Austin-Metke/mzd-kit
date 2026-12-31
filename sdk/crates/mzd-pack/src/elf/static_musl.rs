// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust static ARMv7 musl ELF & static BusyBox binary auditors.

use super::closure::inspect_elf_bytes;
use super::parse::{
    ELF_MAGIC, ELFCLASS32, ELFDATA2LSB, EM_ARM, ET_DYN, ET_EXEC, PT_DYNAMIC, PT_GNU_STACK,
    PT_INTERP, SHT_SYMTAB, contains_subslice, count_pt_interp, parse_program_headers,
    parse_sections, read_cstr, read_u16, read_u32, shstrtab,
};
use super::read_regular_elf_bytes;
use std::collections::BTreeSet;
use std::path::Path;

/// Audit result for a stripped static ARMv7 musl binary (`mzd-carrier`, `option-a2-ffx00`, ELF `/init`).
#[derive(Debug, Clone)]
pub struct StaticMuslReport {
    pub label: String,
    pub size_bytes: usize,
    pub violations: Vec<String>,
}

impl StaticMuslReport {
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

fn find_raw_atomic8_symbol(bytes: &[u8]) -> Option<String> {
    let prefix = b"__atomic_";
    let mut pos = 0usize;
    while pos + prefix.len() < bytes.len() {
        let Some(rel) = bytes[pos..].windows(prefix.len()).position(|w| w == prefix) else {
            break;
        };
        let start = pos + rel;
        let mut end = start + prefix.len();
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        let tok = &bytes[start..end];
        if tok.ends_with(b"_8")
            && tok.len() > prefix.len() + 2
            && let Ok(s) = std::str::from_utf8(tok)
        {
            return Some(s.to_string());
        }
        pos = end.max(start + 1);
    }
    None
}

/// Verify that `bytes` is a stripped, static 32-bit little-endian ARMv7 ELF binary with zero
/// `PT_INTERP`, zero `DT_NEEDED`, zero `.symtab`, zero `.debug_*`/`.zdebug_*`, and zero
/// 64-bit `__atomic_*_8` symbols.
pub fn check_static_musl_elf_bytes(bytes: &[u8], label: &str) -> StaticMuslReport {
    let mut violations = Vec::new();
    let size_bytes = bytes.len();

    if bytes.len() < 52 || &bytes[0..4] != ELF_MAGIC {
        violations.push(format!("{label}: not an ELF binary (size={size_bytes})"));
        return StaticMuslReport {
            label: label.to_string(),
            size_bytes,
            violations,
        };
    }
    if bytes[4] != ELFCLASS32 || bytes[5] != ELFDATA2LSB {
        violations.push(format!(
            "{label}: ELF must be 32-bit little-endian (class={}, data={})",
            bytes[4], bytes[5]
        ));
        return StaticMuslReport {
            label: label.to_string(),
            size_bytes,
            violations,
        };
    }
    let e_type = read_u16(bytes, 16).unwrap_or(0);
    let e_machine = read_u16(bytes, 18).unwrap_or(0);
    if e_type != ET_EXEC && e_type != ET_DYN {
        violations.push(format!(
            "{label}: unexpected ELF type {e_type} (expected ET_EXEC=2 or ET_DYN=3)"
        ));
    }
    if e_machine != EM_ARM {
        violations.push(format!("{label}: ELF machine {e_machine} != EM_ARM (40)"));
    }

    let interp = count_pt_interp(bytes);
    if interp > 0 {
        violations.push(format!(
            "{label}: must be statically linked (found {interp} PT_INTERP header(s))"
        ));
    }

    let sections = parse_sections(bytes);
    let shstrs = shstrtab(bytes, &sections);
    for sec in &sections {
        let name = shstrs.and_then(|t| read_cstr(t, sec.sh_name)).unwrap_or("");
        if sec.sh_type == SHT_SYMTAB || name == ".symtab" {
            violations.push(format!(
                "{label}: unstripped ELF (found .symtab / SHT_SYMTAB)"
            ));
        }
        if name.starts_with(".debug_") || name.starts_with(".zdebug_") {
            violations.push(format!(
                "{label}: unstripped ELF (found debug section `{name}`)"
            ));
        }
        if sec.sh_type == SHT_SYMTAB
            && let Some(sec_bytes) =
                bytes.get(sec.sh_offset..sec.sh_offset.saturating_add(sec.sh_size))
            && let Some(strtab) = sections
                .get(sec.sh_link)
                .and_then(|s| bytes.get(s.sh_offset..s.sh_offset.saturating_add(s.sh_size)))
        {
            let step = if sec.sh_entsize >= 16 {
                sec.sh_entsize
            } else {
                16
            };
            let mut pos = 0usize;
            while pos + 16 <= sec_bytes.len() {
                let st_name = read_u32(sec_bytes, pos).unwrap_or(0) as usize;
                if let Some(sym) = read_cstr(strtab, st_name)
                    && sym.starts_with("__atomic_")
                    && sym.ends_with("_8")
                {
                    violations.push(format!(
                        "{label}: forbidden 64-bit libatomic symbol `{sym}` in .symtab"
                    ));
                    break;
                }
                pos += step;
            }
        }
    }

    if let Some(meta) = inspect_elf_bytes(bytes)
        && !meta.needed.is_empty()
    {
        violations.push(format!(
            "{label}: must be statically linked (found DT_NEEDED: {:?})",
            meta.needed
        ));
    }

    if let Some(sym) = find_raw_atomic8_symbol(bytes) {
        violations.push(format!(
            "{label}: forbidden 64-bit libatomic symbol reference `{sym}`"
        ));
    }

    StaticMuslReport {
        label: label.to_string(),
        size_bytes,
        violations,
    }
}

/// Audit a static ARMv7 musl ELF file on disk (rejects symlinks fail-closed).
pub fn check_static_musl_elf_file(path: &Path) -> Result<StaticMuslReport, String> {
    let bytes = read_regular_elf_bytes(path)?;
    let label = path.display().to_string();
    Ok(check_static_musl_elf_bytes(&bytes, &label))
}

/// Verify a freestanding ARMv7 static `slot-init.elf` binary:
/// size in `(0, max_bytes]`, ELF32 LE `ET_EXEC` + `EM_ARM`, zero `PT_INTERP`,
/// zero `PT_DYNAMIC`, and a non-executable `PT_GNU_STACK` (`PF_R | PF_W == 6`).
pub fn check_freestanding_slot_init_bytes(
    bytes: &[u8],
    max_bytes: usize,
    label: &str,
) -> StaticMuslReport {
    let mut violations = Vec::new();
    let size_bytes = bytes.len();

    if size_bytes == 0 || size_bytes > max_bytes {
        violations.push(format!(
            "{label}: size {size_bytes} outside (0, {max_bytes}]"
        ));
    }
    if bytes.len() < 52 || &bytes[0..4] != ELF_MAGIC {
        violations.push(format!("{label}: not an ELF binary (size={size_bytes})"));
        return StaticMuslReport {
            label: label.to_string(),
            size_bytes,
            violations,
        };
    }
    if bytes[4] != ELFCLASS32 || bytes[5] != ELFDATA2LSB {
        violations.push(format!(
            "{label}: not 32-bit little-endian ELF (class={}, data={})",
            bytes[4], bytes[5]
        ));
        return StaticMuslReport {
            label: label.to_string(),
            size_bytes,
            violations,
        };
    }
    let e_type = read_u16(bytes, 16).unwrap_or(0);
    let e_machine = read_u16(bytes, 18).unwrap_or(0);
    if e_type != ET_EXEC || e_machine != EM_ARM {
        violations.push(format!(
            "{label}: expected ARM ET_EXEC (e_type=2, e_machine=40), got ({e_type}, {e_machine})"
        ));
    }

    match parse_program_headers(bytes) {
        Err(e) => violations.push(format!("{label}: {e}")),
        Ok(phdrs) => {
            let mut saw_gnu_stack = false;
            for (p_type, p_flags) in phdrs {
                if p_type == PT_INTERP {
                    violations.push(format!(
                        "{label}: unexpected PT_INTERP in static slot-init ELF"
                    ));
                } else if p_type == PT_DYNAMIC {
                    violations.push(format!(
                        "{label}: unexpected PT_DYNAMIC in static slot-init ELF"
                    ));
                } else if p_type == PT_GNU_STACK {
                    saw_gnu_stack = true;
                    if p_flags != 6 {
                        violations.push(format!(
                            "{label}: expected PT_GNU_STACK RW (6), got {p_flags}"
                        ));
                    }
                }
            }
            if !saw_gnu_stack {
                violations.push(format!(
                    "{label}: missing non-executable PT_GNU_STACK header"
                ));
            }
        }
    }

    StaticMuslReport {
        label: label.to_string(),
        size_bytes,
        violations,
    }
}

/// Audit a freestanding ARMv7 static `slot-init.elf` file on disk (rejects symlinks fail-closed).
pub fn check_freestanding_slot_init_file(
    path: &Path,
    max_bytes: usize,
) -> Result<StaticMuslReport, String> {
    let bytes = read_regular_elf_bytes(path)?;
    let label = path.display().to_string();
    Ok(check_freestanding_slot_init_bytes(
        &bytes, max_bytes, &label,
    ))
}

/// Audit result for a static ARMv7 BusyBox binary.
#[derive(Debug, Clone)]
pub struct BusyboxCheckReport {
    pub size_bytes: usize,
    pub applets_found: BTreeSet<String>,
    pub violations: Vec<String>,
}

impl BusyboxCheckReport {
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Extract the compiled-in BusyBox applet name table (`\0[\0[[\0...\0\0`).
pub fn extract_busybox_applet_names(bytes: &[u8]) -> BTreeSet<String> {
    let mut applets = BTreeSet::new();
    // Standard BusyBox builds store the alphabetically sorted applet_names table starting with
    // `\0[\0[[\0` (or `[\0[[\0`) and ending with `\0\0`.
    let anchor = b"\0[\0[[\0";
    let Some(pos) = bytes.windows(anchor.len()).position(|w| w == anchor) else {
        return applets;
    };
    let table_start = pos + 1;
    let tail = &bytes[table_start..];
    let end = tail
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(tail.len().min(65536));
    for raw in tail[..end].split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(raw)
            && !s.is_empty()
            && s.len() <= 64
        {
            applets.insert(s.to_string());
        }
    }
    applets
}

/// Verify a static ARMv7 BusyBox ELF binary (ELF32 LE ARM, zero `PT_INTERP`, zero `DT_NEEDED`,
/// size >= `min_bytes`, `BusyBox v` banner, and every required applet present in `applet_names`).
pub fn check_static_busybox_bytes(
    bytes: &[u8],
    min_bytes: usize,
    required_applets: &[&str],
) -> BusyboxCheckReport {
    let mut violations = Vec::new();
    let size_bytes = bytes.len();
    let mut applets_found = BTreeSet::new();

    if bytes.len() < 52 || &bytes[0..4] != ELF_MAGIC {
        violations.push("not an ELF binary".to_string());
        return BusyboxCheckReport {
            size_bytes,
            applets_found,
            violations,
        };
    }
    if bytes[4] != ELFCLASS32 || bytes[5] != ELFDATA2LSB {
        violations.push("BusyBox ELF must be 32-bit little-endian".to_string());
    }
    let e_machine = read_u16(bytes, 18).unwrap_or(0);
    if e_machine != EM_ARM {
        violations.push(format!("BusyBox ELF machine {e_machine} != EM_ARM (40)"));
    }
    let interp = count_pt_interp(bytes);
    if interp > 0 {
        violations.push(format!(
            "BusyBox must be statically linked (found {interp} PT_INTERP header(s))"
        ));
    }
    if let Some(meta) = inspect_elf_bytes(bytes)
        && !meta.needed.is_empty()
    {
        violations.push(format!(
            "BusyBox must be statically linked (found DT_NEEDED: {:?})",
            meta.needed
        ));
    }
    if size_bytes < min_bytes {
        violations.push(format!(
            "BusyBox binary unexpectedly small ({size_bytes} bytes < {min_bytes})"
        ));
    }
    if !contains_subslice(bytes, b"BusyBox v") {
        violations.push("BusyBox binary missing `BusyBox v` signature".to_string());
    }

    applets_found = extract_busybox_applet_names(bytes);
    if !required_applets.is_empty() {
        if applets_found.is_empty() {
            // Fallback check for null-delimited tokens if a custom BusyBox build omitted `[` / `[[`.
            let missing: Vec<&str> = required_applets
                .iter()
                .copied()
                .filter(|app| {
                    let mut pat = Vec::with_capacity(app.len() + 2);
                    pat.push(0);
                    pat.extend_from_slice(app.as_bytes());
                    pat.push(0);
                    !contains_subslice(bytes, &pat)
                })
                .collect();
            if !missing.is_empty() {
                violations.push(format!(
                    "BusyBox missing required applets: {}",
                    missing.join(", ")
                ));
            }
        } else {
            let missing: Vec<&str> = required_applets
                .iter()
                .copied()
                .filter(|app| !applets_found.contains(*app))
                .collect();
            if !missing.is_empty() {
                violations.push(format!(
                    "BusyBox missing required applets: {}",
                    missing.join(", ")
                ));
            }
        }
    }

    BusyboxCheckReport {
        size_bytes,
        applets_found,
        violations,
    }
}

/// Audit a static ARMv7 BusyBox file on disk (rejects symlinks fail-closed).
pub fn check_static_busybox_file(
    path: &Path,
    min_bytes: usize,
    required_applets: &[&str],
) -> Result<BusyboxCheckReport, String> {
    let bytes = read_regular_elf_bytes(path)?;
    Ok(check_static_busybox_bytes(
        &bytes,
        min_bytes,
        required_applets,
    ))
}

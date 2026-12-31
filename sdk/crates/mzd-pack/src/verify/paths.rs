// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared verification constants, audit accumulator, symlink-safe traversal, `SHA256SUMS`,
//! bench-token scanner, and FDT `/chosen/bootargs` parser.

#![forbid(unsafe_code)]

use crate::sha256_bytes;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) const MAX_LIVE_KERNEL_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_LIVE_INITRAMFS_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub(crate) const MAX_SUMS_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;
pub(crate) const MAX_ARCHIVE_MEMBER_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_MESA_PROFILE_BYTES: usize = 64 * 1024;
pub(crate) const MZD1_MIN_ABI_VER: u16 = 2;

pub(crate) const DEFAULT_CANONICAL_CARPLAY_VAULT: &str = "/var/lib/greenlight/carplay";
pub(crate) const DEFAULT_RETIRED_CARPLAY_VAULT: &str = "/var/lib/mzd/cprxd";

pub(crate) const WL128X_NVS: &str = "lib/firmware/ti-connectivity/wl128x-nvs.bin";
pub(crate) const WL128X_FW_SR: &str = "lib/firmware/ti-connectivity/wl128x-fw-5-sr.bin";
pub(crate) const WL128X_FW_MR: &str = "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin";
pub(crate) const WL128X_NVS_BYTES: usize = 1113;

pub(crate) const SLOT_INITRAMFS_REQUIRED_FIRMWARE: &[&str] = &[
    WL128X_NVS,
    "lib/firmware/ti-connectivity/TIInit_10.6.15.bts",
    "lib/firmware/v4l-coda960-imx6q.bin",
    "lib/firmware/regulatory.db",
];

const FORBIDDEN_BENCH_EXACT: &[&str] = &[
    "mzd.bench=1",
    "mzd.telnet=1",
    "greenlight.bench=1",
    "greenlight.bench_overlay=1",
    "greenlight.telnet=1",
    "greenlight.bench_gps=1",
];

const FORBIDDEN_BENCH_PREFIXES: &[&str] = &[
    "mzd.bench_ip=",
    "mzd.bench_gw=",
    "greenlight.bench_ip=",
    "greenlight.bench_gw=",
];

/// Accumulates pass / warn / fail messages and verified SHA-256 receipts during verification.
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub passes: Vec<String>,
    pub warnings: Vec<String>,
    pub failures: Vec<String>,
    pub receipts: BTreeMap<String, String>,
}

impl AuditReport {
    pub fn ok(&mut self, msg: impl Into<String>) {
        self.passes.push(msg.into());
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }

    pub fn fail(&mut self, msg: impl Into<String>) {
        self.failures.push(msg.into());
    }

    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Validate a safe relative path (exact parity with `mzd-carrier` `SafeRelPath::parse`).
pub(crate) fn validate_rel_path(rel: &str) -> Result<(), String> {
    if rel.is_empty() {
        return Err("empty relative path".to_string());
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(format!("absolute path forbidden: `{rel}`"));
    }
    if rel.ends_with('/') || rel.ends_with('\\') {
        return Err(format!("trailing slash forbidden: `{rel}`"));
    }
    if rel.contains('\\') {
        return Err(format!("backslash forbidden: `{rel}`"));
    }
    if rel.contains(':') {
        return Err(format!("colon / drive prefix forbidden: `{rel}`"));
    }
    if rel.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("control character forbidden in path: `{rel}`"));
    }
    for seg in rel.split('/') {
        if seg.is_empty() {
            return Err(format!("empty path segment ('//') forbidden: `{rel}`"));
        }
        if seg == "." || seg == ".." {
            return Err(format!(
                "path traversal segment (`{seg}`) forbidden: `{rel}`"
            ));
        }
    }
    Ok(())
}

/// Walk `rel` under `root_dir` component-by-component with `symlink_metadata`, refusing symlinks.
pub(crate) fn resolve_no_symlink(
    root_dir: &Path,
    rel: &str,
    expect_dir: bool,
) -> Result<(PathBuf, fs::Metadata), String> {
    validate_rel_path(rel)?;
    let mut cur = root_dir.to_path_buf();
    let segs: Vec<&str> = rel.split('/').collect();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("missing path: {rel}")
            } else {
                format!("cannot stat {rel}: {e}")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("symlink forbidden: {}", segs[..=idx].join("/")));
        }
        let is_last = idx + 1 == segs.len();
        if !is_last {
            if !meta.is_dir() {
                return Err(format!(
                    "non-directory parent component: {}",
                    segs[..=idx].join("/")
                ));
            }
        } else if expect_dir {
            if !meta.is_dir() {
                return Err(format!("expected directory, got non-directory: {rel}"));
            }
            return Ok((cur, meta));
        } else {
            if !meta.is_file() {
                return Err(format!(
                    "expected regular file, got non-regular file: {rel}"
                ));
            }
            return Ok((cur, meta));
        }
    }
    Err(format!("empty path: {rel}"))
}

pub(crate) fn sha256_file_stream(path: &Path) -> Result<(u64, String), String> {
    let mut fh = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = mzd_boot_kexec::sha256::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = fh
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().to_hex()))
}

pub(crate) fn parse_sha256sums_file(
    path: &Path,
    label: &str,
) -> Result<BTreeMap<String, String>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{label}: stat failed: {e}"))?;
    if meta.len() == 0 || meta.len() > MAX_SUMS_BYTES {
        return Err(format!("{label} invalid size ({} bytes)", meta.len()));
    }
    let raw = fs::read(path).map_err(|e| format!("{label}: read failed: {e}"))?;
    let text = std::str::from_utf8(&raw).map_err(|e| format!("{label} is not valid UTF-8: {e}"))?;
    let mut entries = BTreeMap::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(ws) = line.find([' ', '\t']) else {
            return Err(format!("{label}:{line_no}: malformed SHA256SUMS entry"));
        };
        let hex = &line[..ws];
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{label}:{line_no}: malformed SHA256SUMS entry"));
        }
        let rest = line[ws..].trim_start_matches([' ', '\t']);
        let rel_raw = rest.strip_prefix('*').unwrap_or(rest);
        let rel = rel_raw.strip_prefix("./").unwrap_or(rel_raw);
        validate_rel_path(rel)
            .map_err(|e| format!("{label}:{line_no}: invalid path `{rel}` ({e})"))?;
        if entries
            .insert(rel.to_string(), hex.to_ascii_lowercase())
            .is_some()
        {
            return Err(format!("{label}:{line_no}: duplicate entry `{rel}`"));
        }
    }
    if entries.is_empty() {
        return Err(format!("{label} contains zero entries"));
    }
    Ok(entries)
}

pub(crate) fn find_forbidden_bench_tokens_in_text(cmdline: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for tok in cmdline.split_whitespace() {
        if (FORBIDDEN_BENCH_EXACT.contains(&tok)
            || FORBIDDEN_BENCH_PREFIXES.iter().any(|p| tok.starts_with(p)))
            && !hits.iter().any(|h| h == tok)
        {
            hits.push(tok.to_string());
        }
    }
    hits
}

fn is_tok_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

pub(crate) fn find_forbidden_bench_tokens_in_bytes(data: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    for &exact in FORBIDDEN_BENCH_EXACT {
        let needle = exact.as_bytes();
        let mut pos = 0usize;
        while pos + needle.len() <= data.len() {
            let Some(rel) = data[pos..].windows(needle.len()).position(|w| w == needle) else {
                break;
            };
            let abs = pos + rel;
            let before_ok = abs == 0 || !is_tok_char(data[abs - 1]);
            let after_ok =
                abs + needle.len() == data.len() || !is_tok_char(data[abs + needle.len()]);
            if before_ok && after_ok && !hits.iter().any(|h| h == exact) {
                hits.push(exact.to_string());
                break;
            }
            pos = abs + 1;
        }
    }
    for &pfx in FORBIDDEN_BENCH_PREFIXES {
        let needle = pfx.as_bytes();
        let mut pos = 0usize;
        while pos + needle.len() <= data.len() {
            let Some(rel) = data[pos..].windows(needle.len()).position(|w| w == needle) else {
                break;
            };
            let abs = pos + rel;
            let before_ok = abs == 0 || !is_tok_char(data[abs - 1]);
            if before_ok && !hits.iter().any(|h| h == pfx) {
                hits.push(pfx.to_string());
                break;
            }
            pos = abs + 1;
        }
    }
    hits
}

fn read_be_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| format!("DTB truncated at offset {off}"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Strictly parse an FDT v16/v17 DTB blob and extract `/chosen/bootargs` (fail-closed on bad FDT).
pub(crate) fn parse_fdt_chosen_bootargs(data: &[u8]) -> Result<Option<String>, String> {
    if data.len() < 40 {
        return Err(format!("DTB truncated ({} bytes < 40)", data.len()));
    }
    let magic = read_be_u32(data, 0)?;
    let totalsize = read_be_u32(data, 4)? as usize;
    let off_dt_struct = read_be_u32(data, 8)? as usize;
    let off_dt_strings = read_be_u32(data, 12)? as usize;
    let version = read_be_u32(data, 20)?;
    let last_comp = read_be_u32(data, 24)?;
    let size_dt_strings = read_be_u32(data, 32)? as usize;
    let size_dt_struct = read_be_u32(data, 36)? as usize;

    if magic != 0xD00D_FEED {
        return Err(format!(
            "invalid DTB magic 0x{magic:08x} (expected 0xd00dfeed)"
        ));
    }
    if totalsize > data.len() || totalsize < 40 {
        return Err(format!(
            "invalid DTB totalsize {totalsize} (file len {})",
            data.len()
        ));
    }
    if version < 16 || last_comp > 17 {
        return Err(format!(
            "unsupported FDT version {version} (last_comp {last_comp})"
        ));
    }
    let struct_end = off_dt_struct
        .checked_add(size_dt_struct)
        .filter(|&e| e <= totalsize)
        .ok_or_else(|| "DTB struct block exceeds totalsize".to_string())?;
    let strings_end = off_dt_strings
        .checked_add(size_dt_strings)
        .filter(|&e| e <= totalsize)
        .ok_or_else(|| "DTB strings block exceeds totalsize".to_string())?;

    let mut off = off_dt_struct;
    let mut stack: Vec<String> = Vec::new();
    let mut bootargs = None;
    let mut saw_end = false;

    while off + 4 <= struct_end {
        let token = read_be_u32(data, off)?;
        off += 4;
        match token {
            1 => {
                // FDT_BEGIN_NODE
                let nul = data[off..struct_end]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| "unterminated FDT_BEGIN_NODE name".to_string())?;
                let name = String::from_utf8_lossy(&data[off..off + nul]).into_owned();
                off = (off + nul + 1 + 3) & !3;
                stack.push(name);
            }
            2 => {
                // FDT_END_NODE
                if stack.pop().is_none() {
                    return Err("unbalanced FDT_END_NODE".to_string());
                }
            }
            3 => {
                // FDT_PROP
                if off + 8 > struct_end {
                    return Err("truncated FDT_PROP header".to_string());
                }
                let prop_len = read_be_u32(data, off)? as usize;
                let nameoff = read_be_u32(data, off + 4)? as usize;
                off += 8;
                let prop_end = off
                    .checked_add(prop_len)
                    .filter(|&e| e <= struct_end)
                    .ok_or_else(|| "truncated FDT_PROP payload".to_string())?;
                let prop_val = &data[off..prop_end];
                off = (prop_end + 3) & !3;

                let s_start = off_dt_strings
                    .checked_add(nameoff)
                    .filter(|&s| s < strings_end)
                    .ok_or_else(|| "FDT_PROP nameoff out of bounds".to_string())?;
                let snul = data[s_start..strings_end]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or_else(|| "unterminated FDT property name".to_string())?;
                let prop_name = std::str::from_utf8(&data[s_start..s_start + snul]).unwrap_or("");
                if stack.len() == 2
                    && stack[0].is_empty()
                    && stack[1] == "chosen"
                    && prop_name == "bootargs"
                {
                    let nul_end = prop_val
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(prop_val.len());
                    bootargs = Some(String::from_utf8_lossy(&prop_val[..nul_end]).into_owned());
                }
            }
            4 => {} // FDT_NOP
            9 => {
                saw_end = true;
                break;
            }
            other => {
                return Err(format!(
                    "unknown FDT token 0x{other:08x} at offset {}",
                    off - 4
                ));
            }
        }
    }
    if !saw_end {
        return Err("missing FDT_END token".to_string());
    }
    Ok(bootargs)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    sha256_bytes(bytes).to_hex()
}

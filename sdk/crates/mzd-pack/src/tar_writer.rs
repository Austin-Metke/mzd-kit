// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust deterministic POSIX USTAR/PAX tarball writer (`uid=0`, `gid=0`, `mtime=0`, sorted).

#![forbid(unsafe_code)]

use crate::PackError;
use crate::tar::{compress_gzip_deterministic, compress_zstd_level};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone)]
enum TarEntryKind {
    Dir { mode: u32 },
    File { mode: u32, data: Vec<u8> },
    Symlink { target: String },
}

/// Deterministic POSIX USTAR/PAX tarball builder.
#[derive(Debug, Default)]
pub struct TarBuilder {
    entries: BTreeMap<String, TarEntryKind>,
}

impl TarBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a directory entry (`path` normalized without leading `/` or `./`).
    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<(), PackError> {
        let norm = normalize_rel_path(path)?;
        self.entries.entry(norm).or_insert(TarEntryKind::Dir {
            mode: mode & 0o7777,
        });
        Ok(())
    }

    /// Add a regular file entry (also synthesizes missing parent directory entries automatically).
    pub fn add_file(&mut self, path: &str, mode: u32, data: Vec<u8>) -> Result<(), PackError> {
        let norm = normalize_rel_path(path)?;
        let parts: Vec<&str> = norm.split('/').collect();
        for depth in 1..parts.len() {
            let parent = parts[..depth].join("/");
            self.entries
                .entry(parent)
                .or_insert(TarEntryKind::Dir { mode: 0o755 });
        }
        if self
            .entries
            .insert(
                norm.clone(),
                TarEntryKind::File {
                    mode: mode & 0o7777,
                    data,
                },
            )
            .is_some()
        {
            return Err(PackError::Integrity(format!(
                "duplicate tar entry `{norm}`"
            )));
        }
        Ok(())
    }

    /// Add a symlink entry (also synthesizes missing parent directory entries automatically).
    pub fn add_symlink(&mut self, path: &str, target: &str) -> Result<(), PackError> {
        let norm = normalize_rel_path(path)?;
        let parts: Vec<&str> = norm.split('/').collect();
        for depth in 1..parts.len() {
            let parent = parts[..depth].join("/");
            self.entries
                .entry(parent)
                .or_insert(TarEntryKind::Dir { mode: 0o755 });
        }
        if target.len() > 100 || target.contains('\0') {
            return Err(PackError::Safety(format!(
                "invalid tar symlink target `{target}`"
            )));
        }
        if self
            .entries
            .insert(
                norm.clone(),
                TarEntryKind::Symlink {
                    target: target.to_string(),
                },
            )
            .is_some()
        {
            return Err(PackError::Integrity(format!(
                "duplicate tar entry `{norm}`"
            )));
        }
        Ok(())
    }

    /// Serialize into a deterministic USTAR/PAX uncompressed `.tar` byte vector.
    pub fn finish(&self) -> Result<Vec<u8>, PackError> {
        let mut out = Vec::new();
        for (path, kind) in &self.entries {
            match kind {
                TarEntryKind::Dir { mode } => {
                    let dir_name = format!("{path}/");
                    write_ustar_entry(&mut out, &dir_name, *mode, b'5', "", &[])?;
                }
                TarEntryKind::File { mode, data } => {
                    write_ustar_entry(&mut out, path, *mode, b'0', "", data)?;
                }
                TarEntryKind::Symlink { target } => {
                    write_ustar_entry(&mut out, path, 0o777, b'2', target, &[])?;
                }
            }
        }
        // Standard two 512-byte zero blocks terminating the tar stream.
        out.resize(out.len() + 1024, 0);
        Ok(out)
    }
}

fn normalize_rel_path(raw: &str) -> Result<String, PackError> {
    let trimmed = raw.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(PackError::Safety(format!(
            "unsafe tar entry path `{raw}` rejected fail-closed"
        )));
    }
    Ok(trimmed.to_string())
}

fn write_octal(dst: &mut [u8], val: u64) -> Result<(), PackError> {
    let width = dst.len().saturating_sub(1);
    let formatted = format!("{val:0width$o}");
    if formatted.len() > width {
        return Err(PackError::Safety(format!(
            "tar octal field overflow for value {val}"
        )));
    }
    dst[..width].copy_from_slice(formatted.as_bytes());
    dst[width] = 0;
    Ok(())
}

fn split_ustar_name(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    for (idx, ch) in path.char_indices() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if !prefix.is_empty() && !name.is_empty() && prefix.len() <= 155 && name.len() <= 100 {
                return Some((prefix, name));
            }
        }
    }
    None
}

fn build_pax_path_record(path: &str) -> Vec<u8> {
    let body = format!(" path={path}\n");
    let mut len = body.len() + 1;
    loop {
        let s = format!("{len}{body}");
        if s.len() == len {
            return s.into_bytes();
        }
        len = s.len();
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn write_raw_header(
    out: &mut Vec<u8>,
    prefix: &str,
    name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<(), PackError> {
    if name.len() > 100 || prefix.len() > 155 || linkname.len() > 100 {
        return Err(PackError::Safety(format!(
            "USTAR header field overflow (name={}B, prefix={}B, link={}B)",
            name.len(),
            prefix.len(),
            linkname.len()
        )));
    }
    let mut hdr = [0u8; 512];
    hdr[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut hdr[100..108], u64::from(mode))?;
    write_octal(&mut hdr[108..116], 0)?; // uid=0
    write_octal(&mut hdr[116..124], 0)?; // gid=0
    write_octal(&mut hdr[124..136], size)?;
    write_octal(&mut hdr[136..148], 0)?; // mtime=0
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    if !linkname.is_empty() {
        hdr[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[265..269].copy_from_slice(b"root");
    hdr[297..301].copy_from_slice(b"root");
    write_octal(&mut hdr[329..337], 0)?;
    write_octal(&mut hdr[337..345], 0)?;
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let chksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let cs = format!("{chksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cs.as_bytes());
    out.extend_from_slice(&hdr);
    Ok(())
}

fn write_ustar_entry(
    out: &mut Vec<u8>,
    path: &str,
    mode: u32,
    typeflag: u8,
    linkname: &str,
    data: &[u8],
) -> Result<(), PackError> {
    if let Some((prefix, name)) = split_ustar_name(path) {
        write_raw_header(
            out,
            prefix,
            name,
            mode,
            data.len() as u64,
            typeflag,
            linkname,
        )?;
    } else {
        let pax = build_pax_path_record(path);
        write_raw_header(out, "", "PaxHeader", 0o644, pax.len() as u64, b'x', "")?;
        out.extend_from_slice(&pax);
        let pad = (512 - (pax.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        let fallback = truncate_utf8_bytes(path, 100);
        write_raw_header(
            out,
            "",
            fallback,
            mode,
            data.len() as u64,
            typeflag,
            linkname,
        )?;
    }
    if !data.is_empty() {
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    Ok(())
}

/// Compress `tar_bytes` according to the extension of `out_path` (`.tar.zst`, `.tar.gz`, `.tar`).
pub fn encode_tar_for_path(
    out_path: &Path,
    tar_bytes: &[u8],
    fast_zstd: bool,
) -> Result<Vec<u8>, PackError> {
    let fname = out_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if fname.ends_with(".tar.zst") || fname.ends_with(".zst") {
        Ok(compress_zstd_level(tar_bytes, fast_zstd, false)?)
    } else if fname.ends_with(".tar.gz") || fname.ends_with(".tgz") {
        Ok(compress_gzip_deterministic(tar_bytes)?)
    } else {
        Ok(tar_bytes.to_vec())
    }
}

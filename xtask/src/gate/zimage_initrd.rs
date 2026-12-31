// SPDX-License-Identifier: GPL-3.0-or-later
//! Gate [16/20] helper: zImage single-stage compression & external initrd validator.

#![forbid(unsafe_code)]

use mzd_pack::lz4_legacy::{
    decompress_gzip_piggy, decompress_gzip_with_trailing_cpio_bounded, decompress_lz4_legacy_piggy,
    decompress_lz4_legacy_prefix, decompress_zstd_bounded, decompress_zstd_prefix,
    LZ4_LEGACY_MAGIC,
};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const GZIP_MAGIC: &[u8] = &[0x1F, 0x8B, 0x08];
const XZ_MAGIC: &[u8] = b"\xFD7zXZ\x00";
const ZSTD_MAGIC: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD];
pub(crate) const MAX_KERNEL_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_INITRD_BYTES: usize = 64 * 1024 * 1024;
const MAX_PIGGY_DECOMPRESSED: usize = 64 * 1024 * 1024;

fn is_cpio(buf: &[u8], off: usize) -> bool {
    let Some(hdr) = buf.get(off..off + 110) else {
        return false;
    };
    (&hdr[..6] == b"070701" || &hdr[..6] == b"070702")
        && hdr[6..110].iter().all(u8::is_ascii_hexdigit)
}

fn find_all_positions(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() {
        let Some(rel) = haystack[pos..]
            .windows(needle.len())
            .position(|w| w == needle)
        else {
            break;
        };
        let hit = pos + rel;
        out.push(hit);
        pos = hit + 1;
    }
    out
}

fn zstd_frame_end(blob: &[u8], start: usize) -> Option<usize> {
    let n = blob.len();
    let mut pos = start;
    if pos + 5 > n || blob.get(pos..pos + 4) != Some(ZSTD_MAGIC) {
        return None;
    }
    pos += 4;
    let fhd = blob[pos];
    pos += 1;
    let fcs = (fhd >> 6) & 3;
    let ss = (fhd >> 5) & 1;
    let ck = (fhd >> 2) & 1;
    let df = fhd & 3;
    if ss == 0 {
        pos += 1;
    }
    pos += [0usize, 1, 2, 4][df as usize];
    pos += if fcs == 0 {
        usize::from(ss)
    } else {
        [0usize, 2, 4, 8][fcs as usize]
    };
    if pos > n {
        return None;
    }
    loop {
        if pos + 3 > n {
            return None;
        }
        let bh = u32::from(blob[pos])
            | (u32::from(blob[pos + 1]) << 8)
            | (u32::from(blob[pos + 2]) << 16);
        pos += 3;
        let btype = (bh >> 1) & 3;
        if btype == 3 {
            return None;
        }
        pos += if btype == 1 { 1 } else { (bh >> 3) as usize };
        if pos > n {
            return None;
        }
        if (bh & 1) != 0 {
            break;
        }
    }
    if ck != 0 {
        pos += 4;
        if pos > n {
            return None;
        }
    }
    Some(pos)
}

fn decompress_cli_bounded(
    bin: &str,
    args: &[&str],
    slice: &[u8],
    max_out: usize,
    prefix_mode: bool,
) -> Option<Vec<u8>> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let mut stdout = child.stdout.take()?;
    let input = slice.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
        drop(stdin);
    });

    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let limit = if prefix_mode { max_out } else { max_out + 1 };
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        match stdout.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if prefix_mode && out.len() >= 64 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    drop(stdout);

    if prefix_mode {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        return if out.len() >= 6 { Some(out) } else { None };
    }
    if out.len() > max_out {
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        return None;
    }
    let status = child.wait().ok()?;
    let _ = writer.join();
    if !status.success() || out.is_empty() {
        return None;
    }
    Some(out)
}

fn try_decompress_piggy(kind: &str, data: &[u8], pos: usize) -> Option<(usize, Vec<u8>)> {
    let slice = &data[pos..];
    match kind {
        "lz4" => decompress_lz4_legacy_piggy(slice, MAX_PIGGY_DECOMPRESSED)
            .ok()
            .map(|(used, v)| (pos + used, v)),
        "gzip" => decompress_gzip_piggy(slice, MAX_PIGGY_DECOMPRESSED)
            .ok()
            .map(|(used, v)| (pos + used, v)),
        "zstd" => {
            let mut end = pos;
            while end < data.len() && data[end..].starts_with(ZSTD_MAGIC) {
                let Some(nxt) = zstd_frame_end(data, end) else {
                    break;
                };
                end = nxt;
            }
            if end == pos {
                return None;
            }
            decompress_zstd_bounded(&data[pos..end], MAX_PIGGY_DECOMPRESSED)
                .ok()
                .map(|v| (end, v))
        }
        "xz" => decompress_cli_bounded(
            "xz",
            &["-dc", "--single-stream"],
            slice,
            MAX_PIGGY_DECOMPRESSED,
            false,
        )
        .map(|v| (data.len(), v)),
        _ => None,
    }
}

fn probe_nested_head(kind: &str, slice: &[u8]) -> Option<Vec<u8>> {
    let bounded = &slice[..slice.len().min(262_144)];
    match kind {
        "lz4" => decompress_lz4_legacy_prefix(bounded, 4096).ok(),
        "zstd" => decompress_zstd_prefix(bounded, 4096).ok(),
        "gzip" => decompress_gzip_piggy(bounded, 65_536)
            .ok()
            .map(|(_, v)| v)
            .or_else(|| decompress_cli_bounded("gzip", &["-dc"], bounded, 4096, true)),
        "xz" => decompress_cli_bounded("xz", &["-dc", "--single-stream"], bounded, 4096, true),
        _ => None,
    }
}

pub(crate) fn audit_zimage(zimage_path: &Path) -> (u8, String) {
    let Ok(data) = fs::read(zimage_path) else {
        return (1, "ERR:unreadable_zimage".to_string());
    };
    let magics: &[(&[u8], &str)] = &[
        (&LZ4_LEGACY_MAGIC, "lz4"),
        (GZIP_MAGIC, "gzip"),
        (XZ_MAGIC, "xz"),
        (ZSTD_MAGIC, "zstd"),
    ];

    let mut cands: Vec<(&str, usize, usize, Vec<u8>)> = Vec::new();
    for &(magic, kind) in magics {
        for pos in find_all_positions(&data, magic) {
            if let Some((end_pos, out)) = try_decompress_piggy(kind, &data, pos) {
                if out.len() >= 64 && end_pos > pos {
                    cands.push((kind, pos, end_pos, out));
                }
            }
        }
    }
    let best = cands
        .iter()
        .filter(|c| !cands.iter().any(|o| o.1 < c.1 && c.1 < o.2))
        .max_by_key(|c| c.3.len());
    let Some((kind, off, _, image)) = best else {
        return (1, "ERR:no_recognized_compressed_piggy_payload".to_string());
    };

    for &(magic, nkind) in magics {
        for pos in find_all_positions(image, magic) {
            if let Some(head) = probe_nested_head(nkind, &image[pos..]) {
                if head.starts_with(b"070701") || head.starts_with(b"070702") {
                    return (
                        2,
                        format!(
                            "DOUBLE_COMPRESSED:piggy={kind}@{off},nested_initramfs={nkind}@{pos}"
                        ),
                    );
                }
            }
        }
    }

    let has_raw_cpio = image.windows(6).any(|w| w == b"070701" || w == b"070702");
    (
        0,
        format!(
            "OK:piggy={kind}@{off},image_bytes={},raw_cpio={}",
            image.len(),
            if has_raw_cpio { "True" } else { "False" }
        ),
    )
}

pub(crate) fn audit_initrd(initrd_path: &Path, zimg_path: Option<&Path>) -> (u8, String) {
    let Ok(data) = fs::read(initrd_path) else {
        return (1, "ERR:unreadable_initrd".to_string());
    };
    let mut trailer = 0usize;
    let (kind, raw) = if data.starts_with(ZSTD_MAGIC) {
        let mut ze = 0usize;
        while ze < data.len() && data[ze..].starts_with(ZSTD_MAGIC) {
            let Some(nxt) = zstd_frame_end(&data, ze) else {
                return (1, format!("ERR:malformed_zstd_frame_at_{ze}"));
            };
            ze = nxt;
        }
        let Ok(dec) = decompress_zstd_bounded(&data[..ze], 256 * 1024 * 1024) else {
            return (1, "ERR:zstd_decompress_failed".to_string());
        };
        if dec.is_empty() {
            return (1, "ERR:zstd_decompress_failed".to_string());
        }
        let mut k = "zstd";
        if ze < data.len() {
            let mut t = ze;
            while t < data.len() && data[t] == 0 {
                t += 1;
            }
            if t < data.len() {
                if (t & 3) != 0 || !is_cpio(&data, t) {
                    return (2, format!("ERR:invalid_trailer_at_{t}"));
                }
                trailer = data.len() - t;
                k = "zstd+raw_cpio";
            }
        }
        (k, dec)
    } else if data.starts_with(GZIP_MAGIC) {
        match decompress_gzip_with_trailing_cpio_bounded(&data, 256 * 1024 * 1024) {
            Ok(v) => ("gzip", v),
            Err(_) => return (1, "ERR:gzip_decompress_failed".to_string()),
        }
    } else if is_cpio(&data, 0) {
        ("raw", data.clone())
    } else {
        return (1, "ERR:unrecognized_initrd_magic".to_string());
    };

    if !is_cpio(&raw, 0) {
        return (2, "ERR:initrd_payload_not_newc_cpio".to_string());
    }
    let mut extra = if trailer > 0 {
        format!(",trailer_cpio_bytes={trailer}")
    } else {
        String::new()
    };
    if data.len() > MAX_INITRD_BYTES {
        return (
            3,
            format!("ERR:initrd_exceeds_cap({}>{MAX_INITRD_BYTES})", data.len()),
        );
    }
    if let Some(zp) = zimg_path {
        if zp.is_file() {
            if let Ok(meta) = fs::metadata(zp) {
                let zsz = meta.len() as usize;
                extra.push_str(&format!(
                    ",zimage={zsz}/{MAX_KERNEL_BYTES},initrd={}/{MAX_INITRD_BYTES}",
                    data.len()
                ));
                if zsz > MAX_KERNEL_BYTES {
                    return (
                        3,
                        format!("ERR:zimage_exceeds_cap({zsz}>{MAX_KERNEL_BYTES})"),
                    );
                }
            }
        }
    }
    (
        0,
        format!(
            "OK:initrd={kind},comp_bytes={},raw_cpio_bytes={}{extra}",
            data.len(),
            raw.len()
        ),
    )
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust bounded decompressors for Linux initramfs archives:
//! multi-frame RFC 8878 Zstd (`ruzstd`), multi-member RFC 1952 Gzip (`option_a2_ffx00::gzip`),
//! Linux kernel LZ4-legacy (`0x184C2102`), and raw SVR4 `newc` CPIO.

#![forbid(unsafe_code)]

use option_a2_ffx00::gzip::decompress_gzip_bounded;
use ruzstd::decoding::StreamingDecoder;
use std::io::Read;

/// Linux kernel LZ4-legacy frame magic (`0x184C2102` little-endian).
pub const LZ4_LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4C, 0x18];
const LZ4_LEGACY_BLOCK_MAX: usize = 8 * 1024 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];

fn write_lz4_ext_len(out: &mut Vec<u8>, mut extra: usize) {
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

fn emit_lz4_literals(out: &mut Vec<u8>, lit: &[u8], match_nib: u8) {
    let lit_len = lit.len();
    let lit_nib = lit_len.min(15) as u8;
    out.push((lit_nib << 4) | (match_nib & 0x0F));
    if lit_len >= 15 {
        write_lz4_ext_len(out, lit_len - 15);
    }
    out.extend_from_slice(lit);
}

fn encode_lz4_block(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(src.len() + src.len() / 255 + 16);
    if src.len() < 13 {
        emit_lz4_literals(&mut out, src, 0);
        return out;
    }
    let mut table = vec![u32::MAX; 4096];
    let mflimit = src.len() - 12;
    let matchlimit = src.len() - 5;
    let mut anchor = 0usize;
    let mut ip = 0usize;

    while ip <= mflimit {
        let v = u32::from_le_bytes([src[ip], src[ip + 1], src[ip + 2], src[ip + 3]]);
        let h = ((v.wrapping_mul(2_654_435_761)) >> 20) as usize & 4095;
        let prev = table[h];
        table[h] = ip as u32;

        if prev != u32::MAX {
            let ref_idx = prev as usize;
            let dist = ip.saturating_sub(ref_idx);
            if dist > 0 && dist <= 65_535 && src[ref_idx..ref_idx + 4] == src[ip..ip + 4] {
                let mut mlen = 4usize;
                while ip + mlen < matchlimit && src[ref_idx + mlen] == src[ip + mlen] {
                    mlen += 1;
                }
                let match_extra = mlen - 4;
                emit_lz4_literals(&mut out, &src[anchor..ip], match_extra.min(15) as u8);
                out.extend_from_slice(&(dist as u16).to_le_bytes());
                if match_extra >= 15 {
                    write_lz4_ext_len(&mut out, match_extra - 15);
                }
                ip += mlen;
                anchor = ip;
                continue;
            }
        }
        ip += 1;
    }

    emit_lz4_literals(&mut out, &src[anchor..], 0);
    out
}

/// Deterministically compress `input` into a Linux kernel LZ4-legacy (`0x184C2102`, 8 MiB block
/// chunks) stream in pure `#![forbid(unsafe_code)]` Rust.
pub fn encode_lz4_legacy(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 64);
    out.extend_from_slice(&LZ4_LEGACY_MAGIC);
    for chunk in input.chunks(LZ4_LEGACY_BLOCK_MAX) {
        let block = encode_lz4_block(chunk);
        out.extend_from_slice(&(block.len() as u32).to_le_bytes());
        out.extend_from_slice(&block);
    }
    out
}

fn decode_lz4_block_inner(
    src: &[u8],
    out: &mut Vec<u8>,
    max_out: usize,
    stop_at_cap: bool,
) -> Result<(), String> {
    let mut pos = 0usize;
    let block_start = out.len();
    while pos < src.len() {
        let token = src[pos];
        pos += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src
                    .get(pos)
                    .ok_or_else(|| "truncated LZ4 literal length".to_string())?;
                pos += 1;
                lit_len = lit_len.saturating_add(usize::from(b));
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = pos
            .checked_add(lit_len)
            .ok_or_else(|| "LZ4 literal length overflow".to_string())?;
        if lit_end > src.len() {
            if stop_at_cap {
                let avail = (src.len() - pos).min(max_out.saturating_sub(out.len()));
                out.extend_from_slice(&src[pos..pos + avail]);
                return Ok(());
            }
            return Err("truncated LZ4 literal bytes".to_string());
        }
        if out.len().saturating_add(lit_len) > max_out {
            if stop_at_cap {
                let take = max_out.saturating_sub(out.len());
                out.extend_from_slice(&src[pos..pos + take]);
                return Ok(());
            }
            return Err(format!("LZ4 output exceeds {max_out} byte cap"));
        }
        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;

        if stop_at_cap && out.len() >= max_out {
            return Ok(());
        }
        if pos == src.len() {
            break;
        }
        if pos + 2 > src.len() {
            return Err("truncated LZ4 match offset".to_string());
        }
        let offset = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
        pos += 2;
        if offset == 0 || offset > out.len().saturating_sub(block_start) {
            return Err(format!("invalid LZ4 match offset {offset}"));
        }

        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src
                    .get(pos)
                    .ok_or_else(|| "truncated LZ4 match length".to_string())?;
                pos += 1;
                match_len = match_len.saturating_add(usize::from(b));
                if b != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > max_out {
            if stop_at_cap {
                let take = max_out.saturating_sub(out.len());
                for _ in 0..take {
                    let idx = out.len() - offset;
                    let b = out[idx];
                    out.push(b);
                }
                return Ok(());
            }
            return Err(format!("LZ4 match exceeds {max_out} byte cap"));
        }
        for _ in 0..match_len {
            let idx = out.len() - offset;
            let b = out[idx];
            out.push(b);
        }
        if stop_at_cap && out.len() >= max_out {
            return Ok(());
        }
    }
    Ok(())
}

fn decode_lz4_block(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), String> {
    decode_lz4_block_inner(src, out, max_out, false)
}

/// Decompress a Linux kernel LZ4-legacy (`lz4 -l`, magic `02 21 4c 18`) stream strictly within
/// `max_out` bytes.
pub fn decompress_lz4_legacy_bounded(bytes: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        return Err("missing LZ4-legacy magic 02 21 4c 18".to_string());
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    let mut blocks = 0usize;
    while pos < bytes.len() {
        // Optional trailing zero padding or concatenated LZ4-legacy frame.
        if bytes[pos..].iter().all(|&b| b == 0) {
            break;
        }
        if bytes[pos..].starts_with(&LZ4_LEGACY_MAGIC) {
            pos += 4;
            continue;
        }
        if pos + 4 > bytes.len() {
            return Err("truncated LZ4-legacy block header".to_string());
        }
        let csize = u32::from_le_bytes(
            bytes[pos..pos + 4]
                .try_into()
                .map_err(|_| "LZ4 block size slice error")?,
        ) as usize;
        pos += 4;
        if csize == 0 {
            continue;
        }
        if csize > LZ4_LEGACY_BLOCK_MAX || pos.saturating_add(csize) > bytes.len() {
            return Err(format!(
                "invalid/truncated LZ4-legacy block size {csize} at offset {pos}"
            ));
        }
        decode_lz4_block(&bytes[pos..pos + csize], &mut out, max_out)?;
        pos += csize;
        blocks += 1;
    }
    if blocks == 0 {
        return Err("LZ4-legacy stream contained zero data blocks".to_string());
    }
    Ok(out)
}

/// Decompress an embedded ARM `zImage` LZ4-legacy piggy stream, stopping cleanly at trailing
/// non-LZ4 bytes (such as the 4-byte LE uncompressed size footer, ARM decompressor epilogue,
/// or appended DTB) once at least one valid block has been decoded.
pub fn decompress_lz4_legacy_piggy(
    bytes: &[u8],
    max_out: usize,
) -> Result<(usize, Vec<u8>), String> {
    if !bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        return Err("missing LZ4-legacy magic 02 21 4c 18".to_string());
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    let mut blocks = 0usize;
    while pos < bytes.len() {
        if bytes[pos..].starts_with(&LZ4_LEGACY_MAGIC) && pos + 4 < bytes.len() {
            pos += 4;
            continue;
        }
        if pos + 4 > bytes.len() {
            if blocks > 0 {
                break;
            }
            return Err("truncated LZ4-legacy block header".to_string());
        }
        let csize = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        if csize == 0 || csize > LZ4_LEGACY_BLOCK_MAX || pos.saturating_add(4 + csize) > bytes.len()
        {
            if blocks > 0 {
                break;
            }
            return Err(format!(
                "invalid/truncated LZ4-legacy block size {csize} at offset {pos}"
            ));
        }
        let prev_len = out.len();
        match decode_lz4_block(&bytes[pos + 4..pos + 4 + csize], &mut out, max_out) {
            Ok(()) => {
                pos += 4 + csize;
                blocks += 1;
            }
            Err(_) if blocks > 0 => {
                out.truncate(prev_len);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if blocks == 0 {
        return Err("LZ4-legacy piggy stream contained zero data blocks".to_string());
    }
    Ok((pos, out))
}

/// Decompress up to `want_bytes` of prefix output from an LZ4-legacy stream, stopping cleanly
/// mid-block or on a truncated input slice once enough prefix bytes have been decoded.
pub fn decompress_lz4_legacy_prefix(bytes: &[u8], want_bytes: usize) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        return Err("missing LZ4-legacy magic 02 21 4c 18".to_string());
    }
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(want_bytes.min(4096));
    while pos < bytes.len() && out.len() < want_bytes {
        if bytes[pos..].starts_with(&LZ4_LEGACY_MAGIC) {
            pos += 4;
            continue;
        }
        if pos + 4 > bytes.len() {
            break;
        }
        let csize = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        if csize == 0 || csize > LZ4_LEGACY_BLOCK_MAX {
            break;
        }
        pos += 4;
        let end = pos.saturating_add(csize).min(bytes.len());
        let res = decode_lz4_block_inner(&bytes[pos..end], &mut out, want_bytes, true);
        pos = end;
        if res.is_err() {
            break;
        }
    }
    if out.len() < 6 {
        return Err("LZ4-legacy prefix produced fewer than 6 bytes".to_string());
    }
    Ok(out)
}

/// Decompress up to `want_bytes` of prefix output from a Zstandard frame, stopping early without
/// requiring EOF (safe for truncated slices or multi-megabyte embedded initramfs streams).
pub fn decompress_zstd_prefix(bytes: &[u8], want_bytes: usize) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(&ZSTD_MAGIC) {
        return Err("missing Zstandard magic 28 b5 2f fd".to_string());
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let mut dec =
        StreamingDecoder::new(&mut cursor).map_err(|e| format!("zstd prefix init failed: {e}"))?;
    let mut out = Vec::with_capacity(want_bytes.min(4096));
    let mut buf = [0u8; 4096];
    while out.len() < want_bytes {
        let need = (want_bytes - out.len()).min(buf.len());
        match dec.read(&mut buf[..need]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) if out.len() >= 64 => break,
            Err(e) => return Err(format!("zstd prefix decode failed: {e}")),
        }
    }
    if out.len() < 6 {
        return Err("zstd prefix produced fewer than 6 bytes".to_string());
    }
    Ok(out)
}

fn parse_invalid_gzip_magic_offset(msg: &str) -> Option<usize> {
    msg.split("invalid gzip magic at offset ")
        .nth(1)
        .and_then(|s| s.split(':').next())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

/// Decompress an embedded ARM `zImage` gzip piggy stream, stopping cleanly at trailing non-gzip
/// bytes (such as ARM decompressor epilogue / appended DTB) while still verifying CRC-32 & ISIZE.
pub fn decompress_gzip_piggy(bytes: &[u8], max_out: usize) -> Result<(usize, Vec<u8>), String> {
    match decompress_gzip_bounded(bytes, max_out) {
        Ok(out) => Ok((bytes.len(), out)),
        Err(first_err) => {
            let msg = first_err.to_string();
            let boundary = if let Some(off) = parse_invalid_gzip_magic_offset(&msg) {
                Some(off)
            } else if msg.contains("truncated gzip member header") && bytes.len() >= 18 {
                let mut padded = Vec::with_capacity(bytes.len() + 10);
                padded.extend_from_slice(bytes);
                padded.extend_from_slice(&[0xFF; 10]);
                decompress_gzip_bounded(&padded, max_out)
                    .err()
                    .and_then(|e| parse_invalid_gzip_magic_offset(&e.to_string()))
            } else {
                None
            };
            let Some(off) = boundary.filter(|&o| o > 0 && o <= bytes.len()) else {
                return Err(format!("gzip piggy decompression failed: {msg}"));
            };
            let out = decompress_gzip_bounded(&bytes[..off], max_out)
                .map_err(|e| format!("gzip piggy decompression failed: {e}"))?;
            Ok((off, out))
        }
    }
}

/// Decompress single- or multi-frame RFC 8878 Zstandard bytes in pure Rust via `ruzstd`.
pub fn decompress_zstd_bounded(bytes: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(&ZSTD_MAGIC) {
        return Err("missing Zstandard magic 28 b5 2f fd".to_string());
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let mut out = Vec::new();
    let mut frames = 0usize;
    let mut buf = [0u8; 32 * 1024];

    while (cursor.position() as usize) < bytes.len() {
        let rem = &bytes[cursor.position() as usize..];
        if rem.starts_with(&ZSTD_MAGIC) {
            let mut dec = StreamingDecoder::new(&mut cursor)
                .map_err(|e| format!("zstd frame {frames} init failed: {e}"))?;
            loop {
                let n = dec
                    .read(&mut buf)
                    .map_err(|e| format!("zstd frame {frames} decode failed: {e}"))?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > max_out {
                    return Err(format!("zstd output exceeds {max_out} byte cap"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            frames += 1;
        } else if rem.len() >= 8
            && rem[0] >= 0x50
            && rem[0] <= 0x5F
            && rem[1..4] == [0x2A, 0x4D, 0x18]
        {
            // RFC 8878 skippable frame.
            let skip_len = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]) as usize;
            let next_pos = (cursor.position() as usize)
                .checked_add(8)
                .and_then(|v| v.checked_add(skip_len))
                .ok_or_else(|| "zstd skippable frame overflow".to_string())?;
            if next_pos > bytes.len() {
                return Err("truncated zstd skippable frame".to_string());
            }
            cursor.set_position(next_pos as u64);
        } else if rem.iter().all(|&b| b == 0) {
            // Trailing zero padding (e.g. legacy 4-byte padded archives).
            break;
        } else {
            // Skip NUL alignment padding (up to 4-byte boundary) before a concatenated raw CPIO
            // overlay or next Zstd frame, matching Linux kernel init/initramfs.c.
            let nul_prefix = rem.iter().take_while(|&&b| b == 0).count();
            let after_nul = &rem[nul_prefix..];
            if nul_prefix > 0
                && (cursor.position() as usize + nul_prefix).is_multiple_of(4)
                && (after_nul.starts_with(b"070701")
                    || after_nul.starts_with(b"070702")
                    || after_nul.starts_with(&ZSTD_MAGIC))
            {
                cursor.set_position(cursor.position() + nul_prefix as u64);
                continue;
            }
            if rem.starts_with(b"070701") || rem.starts_with(b"070702") {
                // Legacy concatenated raw CPIO overlay appended behind a compressed frame.
                if out.len().saturating_add(rem.len()) > max_out {
                    return Err(format!("initramfs output exceeds {max_out} byte cap"));
                }
                out.extend_from_slice(rem);
                break;
            }
            return Err(format!(
                "unexpected trailing bytes after zstd frame {frames} at offset {}",
                cursor.position()
            ));
        }
    }

    if frames == 0 {
        return Err("zstd stream contained zero frames".to_string());
    }
    Ok(out)
}

/// Decompress one or more gzip members, tolerating legacy 4-byte-padded trailing raw SVR4 `newc`
/// CPIO overlays appended after the final gzip member.
pub fn decompress_gzip_with_trailing_cpio_bounded(
    bytes: &[u8],
    max_out: usize,
) -> Result<Vec<u8>, String> {
    match decompress_gzip_bounded(bytes, max_out) {
        Ok(out) => Ok(out),
        Err(first_err) => {
            let msg = first_err.to_string();
            let Some(off_str) = msg
                .split("invalid gzip magic at offset ")
                .nth(1)
                .and_then(|s| s.split(':').next())
            else {
                return Err(format!("gzip decompression failed: {msg}"));
            };
            let Ok(off) = off_str.trim().parse::<usize>() else {
                return Err(format!("gzip decompression failed: {msg}"));
            };
            if off == 0 || off >= bytes.len() {
                return Err(format!("gzip decompression failed: {msg}"));
            }
            let mut rem = &bytes[off..];
            while rem.first() == Some(&0) {
                rem = &rem[1..];
            }
            if !rem.is_empty() && !rem.starts_with(b"070701") && !rem.starts_with(b"070702") {
                return Err(format!("gzip decompression failed: {msg}"));
            }
            let mut out = decompress_gzip_bounded(&bytes[..off], max_out)
                .map_err(|e| format!("gzip decompression failed: {e}"))?;
            if out.len().saturating_add(rem.len()) > max_out {
                return Err(format!("initramfs output exceeds {max_out} byte cap"));
            }
            out.extend_from_slice(rem);
            Ok(out)
        }
    }
}

/// Decompress any supported Linux initramfs format (`zstd`, `gzip`, `lz4-legacy`, or raw `newc`)
/// strictly in pure Rust within `max_out` bytes, returning `(format_label, raw_cpio_bytes)`.
pub fn decompress_initramfs_bounded(
    bytes: &[u8],
    max_out: usize,
) -> Result<(&'static str, Vec<u8>), String> {
    if bytes.starts_with(&ZSTD_MAGIC) {
        let out = decompress_zstd_bounded(bytes, max_out)?;
        Ok(("zstd", out))
    } else if bytes.starts_with(&GZIP_MAGIC) {
        let out = decompress_gzip_with_trailing_cpio_bounded(bytes, max_out)?;
        Ok(("gzip", out))
    } else if bytes.starts_with(&LZ4_LEGACY_MAGIC) {
        let out = decompress_lz4_legacy_bounded(bytes, max_out)?;
        Ok(("lz4-legacy", out))
    } else if bytes.starts_with(b"070701") || bytes.starts_with(b"070702") {
        if bytes.len() > max_out {
            return Err(format!("raw CPIO exceeds {max_out} byte cap"));
        }
        Ok(("cpio", bytes.to_vec()))
    } else {
        Err("unsupported or unrecognized archive magic (expected zstd, gzip, lz4-legacy, or newc CPIO)".to_string())
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust `#![forbid(unsafe_code)]` deterministic flat ZIP writer with RFC 1951 DEFLATE.
//!
//! Already-compressed files (`.zst`, `.gz`, `.lz4`, `.xz`, `.zip`) use `STORED` (method 0);
//! compressible files use deterministic fixed-Huffman LZ77 `DEFLATE` (method 8), falling back
//! to `STORED` if deflated output is not strictly smaller. Timestamps follow `SOURCE_DATE_EPOCH`.

#![forbid(unsafe_code)]

use crate::PackError;
use crate::crc32::{crc32_ieee, dos_time_date, source_date_epoch};
use std::collections::BTreeMap;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Deterministic flat ZIP archive builder.
#[derive(Debug, Default)]
pub struct ZipBuilder {
    entries: BTreeMap<String, (u32, Vec<u8>)>,
}

impl ZipBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a file entry (`name` relative path inside the ZIP archive).
    pub fn add_file(&mut self, name: &str, mode: u32, data: Vec<u8>) -> Result<(), PackError> {
        let norm = name.trim_start_matches("./");
        if norm.is_empty()
            || norm.starts_with('/')
            || norm.contains('\\')
            || norm.contains('\0')
            || norm
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(PackError::Safety(format!(
                "unsafe ZIP entry name `{name}` rejected fail-closed"
            )));
        }
        self.entries.insert(norm.to_string(), (mode & 0o7777, data));
        Ok(())
    }

    /// Serialize into a deterministic ZIP archive.
    pub fn finish(&self) -> Result<Vec<u8>, PackError> {
        let (dos_time, dos_date) = dos_time_date(source_date_epoch());
        let mut out = Vec::new();
        let mut central = Vec::new();

        for (name, (mode, raw)) in &self.entries {
            if raw.len() > u32::MAX as usize {
                return Err(PackError::Safety(format!(
                    "ZIP entry `{name}` exceeds 4 GiB ZIP32 limit"
                )));
            }
            let crc = crc32_ieee(raw);
            let (method, body) = if is_precompressed_name(name) || raw.len() < 32 {
                (METHOD_STORED, raw.clone())
            } else {
                let deflated = deflate_fixed_lz77(raw);
                if deflated.len() < raw.len() {
                    (METHOD_DEFLATE, deflated)
                } else {
                    (METHOD_STORED, raw.clone())
                }
            };

            let local_offset = u32::try_from(out.len())
                .map_err(|_| PackError::Safety("ZIP archive exceeds 4 GiB".to_string()))?;
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len())
                .map_err(|_| PackError::Safety("ZIP entry name too long".to_string()))?;
            let comp_len = u32::try_from(body.len())
                .map_err(|_| PackError::Safety("ZIP compressed payload too large".to_string()))?;
            let raw_len = raw.len() as u32;
            let flags: u16 = if name.is_ascii() { 0 } else { 1 << 11 };

            // Local file header (30 bytes + name)
            out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed 2.0
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&dos_time.to_le_bytes());
            out.extend_from_slice(&dos_date.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&raw_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&body);

            // Central directory entry (46 bytes + name)
            let ext_attrs: u32 = (0o100_000u32 | (*mode & 0o7777)) << 16;
            central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
            central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // UNIX / 2.0
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&dos_time.to_le_bytes());
            central.extend_from_slice(&dos_date.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&raw_len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk number
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&ext_attrs.to_le_bytes());
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = u32::try_from(out.len())
            .map_err(|_| PackError::Safety("ZIP central directory offset overflow".to_string()))?;
        let cd_size = u32::try_from(central.len())
            .map_err(|_| PackError::Safety("ZIP central directory size overflow".to_string()))?;
        let entry_count = u16::try_from(self.entries.len())
            .map_err(|_| PackError::Safety("ZIP entry count exceeds 65535".to_string()))?;

        out.extend_from_slice(&central);
        // End of central directory record (22 bytes)
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        Ok(out)
    }
}

fn is_precompressed_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        ".zst", ".gz", ".tgz", ".lz4", ".xz", ".zip", ".bz2", ".png", ".jpg",
    ]
    .iter()
    .any(|ext| low.ends_with(ext))
}

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    bits: u32,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }

    fn push_bits(&mut self, val: u32, n: u32) {
        self.acc |= (val & ((1u32 << n) - 1)) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    fn push_huff_msb(&mut self, code: u32, n: u32) {
        let mut rev = 0u32;
        for i in 0..n {
            if (code & (1 << (n - 1 - i))) != 0 {
                rev |= 1 << i;
            }
        }
        self.push_bits(rev, n);
    }

    fn push_lit_len(&mut self, sym: u32) {
        if sym <= 143 {
            self.push_huff_msb(0b0011_0000 + sym, 8);
        } else if sym <= 255 {
            self.push_huff_msb(0b1_1001_0000 + (sym - 144), 9);
        } else if sym <= 279 {
            self.push_huff_msb(sym - 256, 7);
        } else {
            self.push_huff_msb(0b1100_0000 + (sym - 280), 8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
        }
        self.out
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn encode_len(len: usize) -> (u32, u32, u32) {
    for i in (0..LEN_BASE.len()).rev() {
        let base = usize::from(LEN_BASE[i]);
        if len >= base {
            return (257 + i as u32, (len - base) as u32, u32::from(LEN_EXTRA[i]));
        }
    }
    (257, 0, 0)
}

fn encode_dist(dist: usize) -> (u32, u32, u32) {
    for i in (0..DIST_BASE.len()).rev() {
        let base = usize::from(DIST_BASE[i]);
        if dist >= base {
            return (i as u32, (dist - base) as u32, u32::from(DIST_EXTRA[i]));
        }
    }
    (0, 0, 0)
}

fn hash3(b: &[u8], i: usize) -> usize {
    let v = (u32::from(b[i]) << 16) | (u32::from(b[i + 1]) << 8) | u32::from(b[i + 2]);
    ((v.wrapping_mul(2_654_435_761)) >> 18) as usize & 0x3FFF
}

/// Deterministic RFC 1951 single-block fixed-Huffman LZ77 DEFLATE encoder.
fn deflate_fixed_lz77(src: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new(src.len() / 2 + 16);
    bw.push_bits(1, 1); // BFINAL = 1
    bw.push_bits(1, 2); // BTYPE = 01 (fixed Huffman)

    let mut head = vec![u32::MAX; 16384];
    let mut prev = vec![u32::MAX; src.len()];
    let mut pos = 0usize;

    while pos < src.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= src.len() {
            let h = hash3(src, pos);
            let old_head = head[h];
            prev[pos] = old_head;
            head[h] = pos as u32;
            let mut cand = old_head;
            let mut steps = 0usize;
            while cand != u32::MAX && steps < 16 {
                let c = cand as usize;
                let dist = pos - c;
                if dist == 0 || dist > 32_768 {
                    break;
                }
                let max_l = (src.len() - pos).min(258);
                let mut l = 0usize;
                while l < max_l && src[c + l] == src[pos + l] {
                    l += 1;
                }
                if l >= 3 && l > best_len {
                    best_len = l;
                    best_dist = dist;
                    if l == 258 {
                        break;
                    }
                }
                cand = prev[c];
                steps += 1;
            }
        }
        if best_len >= 3 {
            let (lsym, lextra, lbits) = encode_len(best_len);
            bw.push_lit_len(lsym);
            if lbits > 0 {
                bw.push_bits(lextra, lbits);
            }
            let (dsym, dextra, dbits) = encode_dist(best_dist);
            bw.push_huff_msb(dsym, 5);
            if dbits > 0 {
                bw.push_bits(dextra, dbits);
            }
            for step in 1..best_len {
                let idx = pos + step;
                if idx + 3 <= src.len() {
                    let h = hash3(src, idx);
                    prev[idx] = head[h];
                    head[h] = idx as u32;
                }
            }
            pos += best_len;
        } else {
            bw.push_lit_len(u32::from(src[pos]));
            pos += 1;
        }
    }

    bw.push_lit_len(256); // end-of-block
    bw.finish()
}

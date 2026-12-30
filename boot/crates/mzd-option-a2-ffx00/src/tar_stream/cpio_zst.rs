// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust (`#![forbid(unsafe_code)]`) streaming multi-frame RFC 8878 Zstandard + SVR4
//! `newc`/`crc` CPIO frame decoder for unified OS initramfs bundles.

#![forbid(unsafe_code)]

use super::cpio_sink::{CpioSink, DiskExtractor, VerifySink};
use super::pipeline::PipelinedSha256;
use super::writeback::{OsWritebackBackend, WritebackBackend, WritebackPacer};
use super::{BUF_IO_CAPACITY, MAX_LONG_NAME_BYTES, SHA256_POOL_SLOTS, TarWritebackMode};
use crate::OptionA2Error;
use crate::sha256::Digest;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::Path;

/// Hard uncompressed decompression-bomb ceiling for unified OS initramfs extraction (`128 MiB`).
pub const MAX_CPIO_ZST_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Hard compressed initramfs file ceiling (`64 MiB`, matching `MAX_LINUX_INITRD_BYTES`).
pub const MAX_CPIO_ZST_COMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum permitted Zstandard window size per frame (`16 MiB`; packed frames use `wlog=21` = 2 MiB).
pub const MAX_ZSTD_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
/// Hard ceiling on concatenated top-level initramfs frames/segments.
pub const MAX_INITRAMFS_FRAMES: usize = 32;

const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const CPIO_NEWC_MAGIC: [u8; 6] = *b"070701";
const CPIO_CRC_MAGIC: [u8; 6] = *b"070702";
const CPIO_HDR_LEN: usize = 110;
const CPIO_TRAILER: &str = "TRAILER!!!";

/// Summary produced when extracting or verifying a unified `.cpio.zst` / `.cpio` OS initramfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioZstExtractReport {
    pub archive_sha256: Digest,
    pub archive_bytes: u64,
    pub uncompressed_bytes: u64,
    pub frame_count: usize,
    pub extracted_files: u64,
    pub extracted_bytes: u64,
    pub hardlinks_linked: u64,
}

/// Extract a unified OS initramfs (multi-frame RFC 8878 Zstandard and/or raw SVR4 `newc`/`crc`
/// CPIO) directly into `dst_dir` with single-pass SHA-256 verification, hardlink 1-inode
/// preservation, strict path/device validation, and optional incremental eMMC writeback pacing.
pub fn extract_cpio_zst_to_dir_with_writeback<F>(
    archive_path: &Path,
    dst_dir: &Path,
    expected_sha256: Option<Digest>,
    writeback: TarWritebackMode,
    on_progress: F,
) -> Result<CpioZstExtractReport, OptionA2Error>
where
    F: FnMut(u64, u64),
{
    let total_bytes = validate_archive_regular_file(archive_path)?;
    fs::create_dir_all(dst_dir)
        .map_err(|e| OptionA2Error::Io(format!("create_dir_all {}: {e}", dst_dir.display())))?;
    let mut pacer = match writeback {
        TarWritebackMode::Disabled => None,
        TarWritebackMode::Incremental => Some(WritebackPacer::new(OsWritebackBackend, total_bytes)),
    };
    let mut sink = CpioSink::Disk(DiskExtractor::new(dst_dir, total_bytes, &mut pacer));
    run_cpio_zst_stream(
        archive_path,
        total_bytes,
        expected_sha256,
        MAX_CPIO_ZST_UNCOMPRESSED_BYTES,
        MAX_ZSTD_WINDOW_BYTES,
        &mut sink,
        on_progress,
    )
}

/// Stream-verify a unified OS initramfs (`.cpio.zst` / `.cpio`) end-to-end without writing to disk,
/// enforcing the exact same Zstd window/checksum/bomb ceilings, CPIO structure, path safety,
/// symlink policy, and benign `/dev` allowlist as Stage 2 extraction.
pub fn verify_cpio_zst_file(
    archive_path: &Path,
    expected_sha256: Option<Digest>,
) -> Result<CpioZstExtractReport, OptionA2Error> {
    let total_bytes = validate_archive_regular_file(archive_path)?;
    let mut sink = CpioSink::<OsWritebackBackend>::VerifyOnly(VerifySink::default());
    let rep = run_cpio_zst_stream(
        archive_path,
        total_bytes,
        expected_sha256,
        MAX_CPIO_ZST_UNCOMPRESSED_BYTES,
        MAX_ZSTD_WINDOW_BYTES,
        &mut sink,
        |_, _| {},
    )?;
    if rep.extracted_files == 0 {
        return Err(OptionA2Error::InvalidInput(format!(
            "initramfs archive {} contains zero regular files",
            archive_path.display()
        )));
    }
    Ok(rep)
}

#[cfg(test)]
pub(super) fn extract_cpio_zst_with_limits<F>(
    archive_path: &Path,
    dst_dir: &Path,
    expected_sha256: Option<Digest>,
    max_uncompressed: u64,
    max_window: u64,
    on_progress: F,
) -> Result<CpioZstExtractReport, OptionA2Error>
where
    F: FnMut(u64, u64),
{
    let total_bytes = validate_archive_regular_file(archive_path)?;
    fs::create_dir_all(dst_dir)
        .map_err(|e| OptionA2Error::Io(format!("create_dir_all {}: {e}", dst_dir.display())))?;
    let mut pacer: Option<WritebackPacer<OsWritebackBackend>> = None;
    let mut sink = CpioSink::Disk(DiskExtractor::new(dst_dir, total_bytes, &mut pacer));
    run_cpio_zst_stream(
        archive_path,
        total_bytes,
        expected_sha256,
        max_uncompressed,
        max_window,
        &mut sink,
        on_progress,
    )
}

fn validate_archive_regular_file(archive_path: &Path) -> Result<u64, OptionA2Error> {
    let meta = fs::symlink_metadata(archive_path)
        .map_err(|e| OptionA2Error::Io(format!("lstat {}: {e}", archive_path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(OptionA2Error::InvalidInput(format!(
            "initramfs archive {} must be a regular non-symlink file",
            archive_path.display()
        )));
    }
    let len = meta.len();
    if len == 0 || len > MAX_CPIO_ZST_COMPRESSED_BYTES {
        return Err(OptionA2Error::InvalidInput(format!(
            "initramfs archive {} size {len} outside 1..={MAX_CPIO_ZST_COMPRESSED_BYTES}",
            archive_path.display()
        )));
    }
    Ok(len)
}

struct HashingRawReader<R: Read> {
    inner: R,
    hasher: PipelinedSha256,
    hashed_bytes: u64,
}

impl<R: Read> HashingRawReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: PipelinedSha256::new(SHA256_POOL_SLOTS),
            hashed_bytes: 0,
        }
    }

    fn finalize(self) -> Result<(Digest, u64), OptionA2Error> {
        let total = self.hashed_bytes;
        let digest = self.hasher.finalize()?;
        Ok((digest, total))
    }
}

impl<R: Read> Read for HashingRawReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher
                .update(&buf[..n])
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.hashed_bytes = self.hashed_bytes.saturating_add(n as u64);
        }
        Ok(n)
    }
}

struct PeekSource<R: Read> {
    inner: BufReader<HashingRawReader<R>>,
    stash: [u8; 8],
    stash_pos: usize,
    stash_len: usize,
    consumed_bytes: u64,
}

impl<R: Read> PeekSource<R> {
    fn new(reader: R) -> Self {
        Self {
            inner: BufReader::with_capacity(BUF_IO_CAPACITY, HashingRawReader::new(reader)),
            stash: [0u8; 8],
            stash_pos: 0,
            stash_len: 0,
            consumed_bytes: 0,
        }
    }

    fn compact_stash(&mut self) {
        if self.stash_pos > 0 {
            let rem = self.stash_len - self.stash_pos;
            self.stash.copy_within(self.stash_pos..self.stash_len, 0);
            self.stash_pos = 0;
            self.stash_len = rem;
        }
    }

    fn peek_up_to(&mut self, want: usize) -> Result<&[u8], OptionA2Error> {
        let target = want.min(self.stash.len());
        self.compact_stash();
        while self.stash_len < target {
            let n = self
                .inner
                .read(&mut self.stash[self.stash_len..target])
                .map_err(|e| OptionA2Error::Io(format!("initramfs read failed: {e}")))?;
            if n == 0 {
                break;
            }
            self.stash_len += n;
        }
        Ok(&self.stash[self.stash_pos..self.stash_len])
    }

    fn skip_nul_bytes(&mut self) -> Result<u64, OptionA2Error> {
        let mut skipped = 0u64;
        loop {
            while self.stash_pos < self.stash_len && self.stash[self.stash_pos] == 0 {
                self.stash_pos += 1;
                self.consumed_bytes = self.consumed_bytes.saturating_add(1);
                skipped = skipped.saturating_add(1);
            }
            if self.stash_pos < self.stash_len {
                return Ok(skipped);
            }
            self.stash_pos = 0;
            self.stash_len = 0;
            let n = self
                .inner
                .read(&mut self.stash)
                .map_err(|e| OptionA2Error::Io(format!("initramfs pad read failed: {e}")))?;
            if n == 0 {
                return Ok(skipped);
            }
            self.stash_len = n;
        }
    }

    fn consumed_bytes(&self) -> u64 {
        self.consumed_bytes
    }

    fn finalize(self) -> Result<(Digest, u64), OptionA2Error> {
        self.inner.into_inner().finalize()
    }
}

impl<R: Read> Read for PeekSource<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.stash_pos < self.stash_len {
            let avail = self.stash_len - self.stash_pos;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.stash[self.stash_pos..self.stash_pos + take]);
            self.stash_pos += take;
            if self.stash_pos == self.stash_len {
                self.stash_pos = 0;
                self.stash_len = 0;
            }
            self.consumed_bytes = self.consumed_bytes.saturating_add(take as u64);
            return Ok(take);
        }
        let n = self.inner.read(buf)?;
        self.consumed_bytes = self.consumed_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

pub(super) struct BoundedCpioReader<'a, R: Read> {
    inner: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    budget_used: &'a mut u64,
    budget_max: u64,
}

impl<'a, R: Read> BoundedCpioReader<'a, R> {
    fn new(inner: &'a mut R, budget_used: &'a mut u64, budget_max: u64, buf_len: usize) -> Self {
        Self {
            inner,
            buf: vec![0u8; buf_len],
            pos: 0,
            len: 0,
            budget_used,
            budget_max,
        }
    }

    fn charge_bytes(&mut self, n: usize) -> Result<(), OptionA2Error> {
        let next = self
            .budget_used
            .checked_add(n as u64)
            .ok_or_else(|| OptionA2Error::IntegrityMismatch("uncompressed size overflow".into()))?;
        if next > self.budget_max {
            return Err(OptionA2Error::IntegrityMismatch(format!(
                "initramfs uncompressed payload exceeds {} byte safety cap",
                self.budget_max
            )));
        }
        *self.budget_used = next;
        Ok(())
    }

    fn refill(&mut self) -> Result<usize, OptionA2Error> {
        self.pos = 0;
        let n = self.inner.read(&mut self.buf).map_err(|e| {
            OptionA2Error::IntegrityMismatch(format!("initramfs decode failed: {e}"))
        })?;
        self.len = n;
        if n > 0 {
            self.charge_bytes(n)?;
        }
        Ok(n)
    }

    fn read_chunk(&mut self, out: &mut [u8]) -> Result<usize, OptionA2Error> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.len {
            let avail = self.len - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(take);
        }
        let n = self.inner.read(out).map_err(|e| {
            OptionA2Error::IntegrityMismatch(format!("initramfs decode failed: {e}"))
        })?;
        if n > 0 {
            self.charge_bytes(n)?;
        }
        Ok(n)
    }

    pub(super) fn read_exact_required(
        &mut self,
        out: &mut [u8],
        ctx: &str,
    ) -> Result<(), OptionA2Error> {
        let mut off = 0usize;
        while off < out.len() {
            let n = self.read_chunk(&mut out[off..])?;
            if n == 0 {
                return Err(OptionA2Error::IntegrityMismatch(format!(
                    "truncated CPIO stream while reading {ctx}"
                )));
            }
            off += n;
        }
        Ok(())
    }

    pub(super) fn skip_align4(&mut self, unaligned: usize) -> Result<(), OptionA2Error> {
        let rem = unaligned & 3;
        if rem != 0 {
            let mut pad = [0u8; 4];
            self.read_exact_required(&mut pad[..4 - rem], "4-byte alignment pad")?;
        }
        Ok(())
    }

    fn skip_nuls_until_data_or_eof(&mut self) -> Result<bool, OptionA2Error> {
        loop {
            while self.pos < self.len && self.buf[self.pos] == 0 {
                self.pos += 1;
            }
            if self.pos < self.len {
                return Ok(true);
            }
            if self.refill()? == 0 {
                return Ok(false);
            }
        }
    }

    fn assert_no_buffered_bytes(&self) -> Result<(), OptionA2Error> {
        if self.pos < self.len {
            return Err(OptionA2Error::IntegrityMismatch(
                "unexpected buffered lookahead bytes in raw CPIO member".to_string(),
            ));
        }
        Ok(())
    }
}

pub(super) struct CpioHeader {
    pub(super) ino: u32,
    pub(super) mode: u32,
    pub(super) nlink: u32,
    pub(super) filesize: u64,
    pub(super) devmajor: u32,
    pub(super) devminor: u32,
    pub(super) rdevmajor: u32,
    pub(super) rdevminor: u32,
}

fn parse_hex_u32(field: &[u8], label: &str) -> Result<u32, OptionA2Error> {
    let s = std::str::from_utf8(field)
        .map_err(|_| OptionA2Error::InvalidInput(format!("non-ASCII CPIO {label} field")))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| OptionA2Error::InvalidInput(format!("invalid hex CPIO {label} `{s}`")))
}

fn read_cpio_header<R: Read>(
    reader: &mut BoundedCpioReader<'_, R>,
) -> Result<(CpioHeader, String), OptionA2Error> {
    let mut raw = [0u8; CPIO_HDR_LEN];
    reader.read_exact_required(&mut raw, "header")?;
    let magic = &raw[0..6];
    if magic != CPIO_NEWC_MAGIC && magic != CPIO_CRC_MAGIC {
        return Err(OptionA2Error::InvalidInput(format!(
            "unsupported CPIO magic {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
            magic[0], magic[1], magic[2], magic[3], magic[4], magic[5]
        )));
    }
    let namesize = parse_hex_u32(&raw[94..102], "namesize")? as usize;
    if namesize == 0 || namesize > MAX_LONG_NAME_BYTES {
        return Err(OptionA2Error::InvalidInput(format!(
            "invalid CPIO namesize {namesize}"
        )));
    }
    let hdr = CpioHeader {
        ino: parse_hex_u32(&raw[6..14], "ino")?,
        mode: parse_hex_u32(&raw[14..22], "mode")?,
        nlink: parse_hex_u32(&raw[38..46], "nlink")?,
        filesize: u64::from(parse_hex_u32(&raw[54..62], "filesize")?),
        devmajor: parse_hex_u32(&raw[62..70], "devmajor")?,
        devminor: parse_hex_u32(&raw[70..78], "devminor")?,
        rdevmajor: parse_hex_u32(&raw[78..86], "rdevmajor")?,
        rdevminor: parse_hex_u32(&raw[86..94], "rdevminor")?,
    };

    let mut name_buf = vec![0u8; namesize];
    reader.read_exact_required(&mut name_buf, "filename")?;
    if name_buf.last() != Some(&0) {
        return Err(OptionA2Error::InvalidInput(
            "CPIO filename missing trailing NUL".to_string(),
        ));
    }
    reader.skip_align4(CPIO_HDR_LEN + namesize)?;
    let name = std::str::from_utf8(&name_buf[..namesize - 1])
        .map_err(|_| OptionA2Error::InvalidInput("non-UTF-8 CPIO entry filename".to_string()))?
        .to_string();
    Ok((hdr, name))
}

fn read_one_cpio_archive<R: Read, B: WritebackBackend>(
    reader: &mut BoundedCpioReader<'_, R>,
    sink: &mut CpioSink<'_, B>,
) -> Result<(), OptionA2Error> {
    loop {
        let (hdr, raw_name) = read_cpio_header(reader)?;
        if raw_name == CPIO_TRAILER {
            if hdr.filesize != 0 {
                return Err(OptionA2Error::InvalidInput(format!(
                    "CPIO TRAILER!!! has non-zero payload size {}",
                    hdr.filesize
                )));
            }
            sink.on_trailer();
            return Ok(());
        }
        sink.apply_entry(reader, &hdr, &raw_name)?;
    }
}

fn decode_zstd_frame<R: Read, B: WritebackBackend>(
    source: &mut PeekSource<R>,
    max_window: u64,
    uncompressed_bytes: &mut u64,
    max_uncompressed: u64,
    sink: &mut CpioSink<'_, B>,
) -> Result<(), OptionA2Error> {
    let mut frame_dec = FrameDecoder::new();
    frame_dec.set_max_window_size(max_window);
    {
        let mut dec = StreamingDecoder::new_with_decoder(source, &mut frame_dec).map_err(|e| {
            OptionA2Error::IntegrityMismatch(format!("zstd frame header decode failed: {e}"))
        })?;
        let declared_size = dec.decoder.content_size();
        if declared_size > max_uncompressed.saturating_sub(*uncompressed_bytes) {
            return Err(OptionA2Error::IntegrityMismatch(format!(
                "zstd frame content size {declared_size} exceeds remaining uncompressed safety cap"
            )));
        }

        let mut cpio_reader =
            BoundedCpioReader::new(&mut dec, uncompressed_bytes, max_uncompressed, 4096);
        let mut archives_in_frame = 0usize;
        while cpio_reader.skip_nuls_until_data_or_eof()? {
            read_one_cpio_archive(&mut cpio_reader, sink)?;
            archives_in_frame += 1;
        }
        if archives_in_frame == 0 {
            return Err(OptionA2Error::InvalidInput(
                "zstd initramfs frame contains zero CPIO archives".to_string(),
            ));
        }
    }

    if !frame_dec.is_finished() {
        return Err(OptionA2Error::IntegrityMismatch(
            "truncated zstd initramfs frame".to_string(),
        ));
    }
    if let Some(expected_cksum) = frame_dec.get_checksum_from_data() {
        let actual_cksum = frame_dec.get_calculated_checksum().ok_or_else(|| {
            OptionA2Error::IntegrityMismatch("missing calculated zstd content checksum".to_string())
        })?;
        if actual_cksum != expected_cksum {
            return Err(OptionA2Error::IntegrityMismatch(format!(
                "zstd frame content checksum mismatch (expected 0x{expected_cksum:08x}, got 0x{actual_cksum:08x})"
            )));
        }
    }
    Ok(())
}

fn run_cpio_zst_stream<B, F>(
    archive_path: &Path,
    total_archive_bytes: u64,
    expected_sha256: Option<Digest>,
    max_uncompressed: u64,
    max_window: u64,
    sink: &mut CpioSink<'_, B>,
    mut on_progress: F,
) -> Result<CpioZstExtractReport, OptionA2Error>
where
    B: WritebackBackend,
    F: FnMut(u64, u64),
{
    let file = File::open(archive_path)
        .map_err(|e| OptionA2Error::Io(format!("open {}: {e}", archive_path.display())))?;
    let mut source = PeekSource::new(file);
    let mut uncompressed_bytes = 0u64;
    let mut frame_count = 0usize;

    on_progress(0, total_archive_bytes);

    loop {
        source.skip_nul_bytes()?;
        let magic = source.peek_up_to(6)?.to_vec();
        if magic.is_empty() {
            break;
        }
        frame_count += 1;
        if frame_count > MAX_INITRAMFS_FRAMES {
            return Err(OptionA2Error::InvalidInput(format!(
                "initramfs exceeds maximum {MAX_INITRAMFS_FRAMES} concatenated frames"
            )));
        }
        if magic.starts_with(&ZSTD_FRAME_MAGIC) {
            decode_zstd_frame(
                &mut source,
                max_window,
                &mut uncompressed_bytes,
                max_uncompressed,
                sink,
            )?;
        } else if magic.len() >= 6
            && (magic[..6] == CPIO_NEWC_MAGIC || magic[..6] == CPIO_CRC_MAGIC)
        {
            let mut raw_reader =
                BoundedCpioReader::new(&mut source, &mut uncompressed_bytes, max_uncompressed, 0);
            read_one_cpio_archive(&mut raw_reader, sink)?;
            raw_reader.assert_no_buffered_bytes()?;
        } else {
            return Err(OptionA2Error::InvalidInput(format!(
                "unsupported initramfs segment magic at byte {} (expected zstd or SVR4 newc/crc CPIO)",
                source.consumed_bytes()
            )));
        }
        let prog = source
            .consumed_bytes()
            .min(total_archive_bytes.saturating_sub(1));
        on_progress(prog, total_archive_bytes);
    }

    if frame_count == 0 {
        return Err(OptionA2Error::InvalidInput(format!(
            "initramfs archive {} contains zero frames",
            archive_path.display()
        )));
    }

    let consumed = source.consumed_bytes();
    let (extracted_files, extracted_bytes, hardlinks_linked) =
        sink.finish(consumed, &mut on_progress);
    let (archive_sha256, archive_bytes) = source.finalize()?;
    if let Some(exp) = expected_sha256.filter(|exp| archive_sha256 != *exp) {
        return Err(OptionA2Error::IntegrityMismatch(format!(
            "initramfs archive {} SHA-256 mismatch during extract (expected {exp}, got {archive_sha256})",
            archive_path.display()
        )));
    }
    on_progress(total_archive_bytes, total_archive_bytes);

    Ok(CpioZstExtractReport {
        archive_sha256,
        archive_bytes,
        uncompressed_bytes,
        frame_count,
        extracted_files,
        extracted_bytes,
        hardlinks_linked,
    })
}

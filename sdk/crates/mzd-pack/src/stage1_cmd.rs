// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust Stage 1 (`mzd-stage1.bin`) ARM32 zImage + `MZD1` header packer & verifier.
//!
//! Reuses `mzd_boot_layout::mzd1` as the single source of truth for header layout and CRC-32.

#![forbid(unsafe_code)]

use crate::crc32::crc32_ieee;
use crate::{PackError, read_regular_no_symlink, sha256_bytes, write_file_strict};
use mzd_boot_layout::mzd1::{
    MZD1_HDR_LEN, MZD1_HDR_OFF, MZD1_MAGIC, MZD1_MAX_BYTES, MZD1_STUB_OFF, Mzd1Header,
    parse_and_verify_mzd1_with_max,
};
use std::path::Path;

const PREAMBLE_LEN: usize = 0x200;
const ZIMAGE_START_OFF: usize = 0x28;
const MZD1_BACKEND_UBOOT: u16 = 0x0001;

/// Default Stage 1 capability bitmap matching `MZD_STAGE1_CAPS` in `cmu_gen1.c`.
pub const MZD1_CAPS_DEFAULT: u32 = 0x0000_003F;
/// Default Stage 1 size ceiling (`96 KiB`).
pub const MZD1_DEFAULT_PACK_MAX_BYTES: usize = 98_304;

/// Summary returned by [`pack_stage1_image`] and [`verify_stage1_file`].
#[derive(Debug, Clone)]
pub struct Stage1Info {
    pub total_bytes: usize,
    pub header: Mzd1Header,
    pub sha256_hex: String,
}

fn parse_semver(raw: &str) -> Result<(u16, u16, u16), PackError> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(PackError::Integrity(format!(
            "invalid semver `{raw}`; expected MAJOR.MINOR.PATCH"
        )));
    }
    let maj = parts[0]
        .parse::<u16>()
        .map_err(|_| PackError::Integrity(format!("invalid semver major in `{raw}`")))?;
    let min = parts[1]
        .parse::<u16>()
        .map_err(|_| PackError::Integrity(format!("invalid semver minor in `{raw}`")))?;
    let pat = parts[2]
        .parse::<u16>()
        .map_err(|_| PackError::Integrity(format!("invalid semver patch in `{raw}`")))?;
    Ok((maj, min, pat))
}

/// Verify an existing `mzd-stage1.bin` file against `mzd_boot_layout::mzd1` and `max_bytes`.
pub fn verify_stage1_file(path: &Path, max_bytes: usize) -> Result<Stage1Info, PackError> {
    let cap = max_bytes.min(MZD1_MAX_BYTES);
    let image = read_regular_no_symlink(path, MZD1_MAX_BYTES)?;
    let header = parse_and_verify_mzd1_with_max(&image, cap)
        .map_err(|e| PackError::Integrity(format!("MZD1 verification failed: {e}")))?;
    Ok(Stage1Info {
        total_bytes: image.len(),
        header,
        sha256_hex: sha256_bytes(&image).to_hex(),
    })
}

/// Pack a 512-byte ARM32 `stage1_stub.bin` preamble and `u-boot.bin` into a verified `mzd-stage1.bin`.
pub fn pack_stage1_image(
    stub_path: &Path,
    uboot_path: &Path,
    out_path: &Path,
    semver: &str,
    abi_ver: u16,
    caps_bitmap: u32,
    max_bytes: usize,
) -> Result<Stage1Info, PackError> {
    let (ver_maj, ver_min, ver_pat) = parse_semver(semver)?;
    let mut stub = read_regular_no_symlink(stub_path, PREAMBLE_LEN)?;
    if stub.len() != PREAMBLE_LEN {
        return Err(PackError::Integrity(format!(
            "preamble must be exactly {PREAMBLE_LEN} bytes, got {}",
            stub.len()
        )));
    }
    let mut uboot = read_regular_no_symlink(uboot_path, MZD1_MAX_BYTES)?;
    let pad = (4 - (uboot.len() % 4)) % 4;
    uboot.resize(uboot.len() + pad, 0);

    let total_len = PREAMBLE_LEN
        .checked_add(uboot.len())
        .ok_or_else(|| PackError::Integrity("Stage 1 image length overflow".to_string()))?;
    let total_len_u32 = u32::try_from(total_len)
        .map_err(|_| PackError::Integrity("Stage 1 image exceeds u32".to_string()))?;
    stub[ZIMAGE_START_OFF..ZIMAGE_START_OFF + 4].copy_from_slice(&0u32.to_le_bytes());
    stub[ZIMAGE_START_OFF + 4..ZIMAGE_START_OFF + 8].copy_from_slice(&total_len_u32.to_le_bytes());

    let mut image = Vec::with_capacity(total_len);
    image.extend_from_slice(&stub);
    image.extend_from_slice(&uboot);

    let payload_crc = crc32_ieee(&image[MZD1_STUB_OFF..]);
    let uboot_sha = sha256_bytes(&uboot);
    let epoch_s = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let mut hdr = [0u8; MZD1_HDR_LEN];
    hdr[0..4].copy_from_slice(&MZD1_MAGIC);
    hdr[4..6].copy_from_slice(&abi_ver.to_le_bytes());
    hdr[6..8].copy_from_slice(&(MZD1_HDR_LEN as u16).to_le_bytes());
    hdr[8..10].copy_from_slice(&ver_maj.to_le_bytes());
    hdr[10..12].copy_from_slice(&ver_min.to_le_bytes());
    hdr[12..14].copy_from_slice(&ver_pat.to_le_bytes());
    hdr[14..16].copy_from_slice(&MZD1_BACKEND_UBOOT.to_le_bytes());
    hdr[16..20].copy_from_slice(&caps_bitmap.to_le_bytes());
    hdr[20..24].copy_from_slice(&total_len_u32.to_le_bytes());
    hdr[24..28].copy_from_slice(&payload_crc.to_le_bytes());
    hdr[28..44].copy_from_slice(&uboot_sha.0[..16]);
    hdr[44..52].copy_from_slice(&epoch_s.to_le_bytes());
    // bytes 52..60 reserved = 0
    let hdr_crc = crc32_ieee(&hdr[..60]);
    hdr[60..64].copy_from_slice(&hdr_crc.to_le_bytes());
    image[MZD1_HDR_OFF..MZD1_HDR_OFF + MZD1_HDR_LEN].copy_from_slice(&hdr);

    let cap = max_bytes.min(MZD1_MAX_BYTES);
    let verified = parse_and_verify_mzd1_with_max(&image, cap)
        .map_err(|e| PackError::Integrity(format!("packed MZD1 failed self-check: {e}")))?;

    write_file_strict(out_path, &image)?;
    Ok(Stage1Info {
        total_bytes: image.len(),
        header: verified,
        sha256_hex: sha256_bytes(&image).to_hex(),
    })
}

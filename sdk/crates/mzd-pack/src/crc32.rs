// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust IEEE 802.3 CRC-32 and deterministic `SOURCE_DATE_EPOCH` / DOS timestamp helpers.

#![forbid(unsafe_code)]

/// Compute standard IEEE 802.3 CRC-32 (matching `zlib.crc32` and ZIP / MZD1 checksums).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Return `SOURCE_DATE_EPOCH` if set and valid unsigned integer, otherwise `1_700_000_000`.
pub fn source_date_epoch() -> u64 {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(1_700_000_000)
}

/// Convert a UNIX epoch timestamp (clamped to ZIP DOS bounds `1980-01-01..=2107-12-31`) to
/// `(dos_time, dos_date)` in UTC.
pub fn dos_time_date(epoch: u64) -> (u16, u16) {
    let clamped = epoch.clamp(315_532_800, 4_354_819_198);
    let secs_of_day = (clamped % 86_400) as u32;
    let hour = (secs_of_day / 3600) as u16;
    let min = ((secs_of_day % 3600) / 60) as u16;
    let sec = (secs_of_day % 60) as u16;

    // Howard Hinnant's civil-from-days algorithm (UTC, zero external deps).
    let days = (clamped / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u16;
    let year = (if month <= 2 { y + 1 } else { y }) as u16;

    let dos_time = (hour << 11) | (min << 5) | (sec / 2);
    let dos_date = (year.saturating_sub(1980) << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

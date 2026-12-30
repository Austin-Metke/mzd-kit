// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;

fn tmp_shm_dir(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("mzd-shm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.shm");
    (dir, path)
}

#[test]
fn seqlock_roundtrip_and_concurrent_tear_free_reads() {
    let (dir, path) = tmp_shm_dir("rt");
    let init = StateSnapshot {
        flags: MzdFlags::ACC_ON | MzdFlags::HAL_READY | MzdFlags::BOSE_AMP,
        mono_ms: 1234,
        battery_mv: 13_920,
        speed_kph_x10: 540,
        steering_deg_x10: -125,
        backlight_pct: 70,
        scrim_alpha: 16,
        volume: 24,
        max_volume: 63,
        gear: 4,
        ignition: 2,
        camera_sig_state: 2,
        boot_phase: 2,
        ..Default::default()
    };
    let mut writer = StateShmWriter::create(&path, &init).unwrap();
    let reader = StateShmReader::open(&path).unwrap();

    let s = reader.try_read().expect("valid initial snapshot");
    assert_eq!((s.magic, s.version, s.size_bytes), (*b"MZDS", 1, 64));
    assert_eq!((s.mono_ms, s.battery_mv_opt()), (1234, Some(13_920)));
    assert_eq!((s.backlight_pct, s.scrim_alpha, s.volume), (70, 16, 24));
    assert_eq!(s.max_volume, 63);
    assert!((s.speed_kph() - 54.0).abs() < 0.01 && (s.steering_deg() - (-12.5)).abs() < 0.01);
    assert!(s.is_acc_on() && s.is_hal_ready() && !s.is_reverse());

    // Seed invariant-satisfying (0, 0, 0, reverse=true) before spawning reader thread.
    writer.publish(&StateSnapshot {
        flags: MzdFlags::ACC_ON | MzdFlags::REVERSE_ACTIVE,
        max_volume: 63,
        ..Default::default()
    });
    let started = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (started_r, done_r) = (Arc::clone(&started), Arc::clone(&done));
    let reader_thread = thread::spawn(move || {
        started_r.store(true, Ordering::Release);
        let (mut ok, mut misses, mut last_seq) = (0u64, 0u64, 0u32);
        while !done_r.load(Ordering::Relaxed) || ok == 0 {
            match reader.try_read() {
                Some(snap) => {
                    assert!(snap.seq >= last_seq);
                    last_seq = snap.seq;
                    assert_eq!(u64::from(snap.speed_kph_x10), snap.mono_ms % 1000);
                    assert_eq!(u64::from(snap.volume), snap.mono_ms % 64);
                    assert_eq!(snap.is_reverse(), snap.mono_ms % 2 == 0);
                    ok += 1;
                }
                None => misses += 1,
            }
        }
        (ok, misses)
    });
    while !started.load(Ordering::Acquire) {
        thread::yield_now();
    }
    for i in 1u64..=10_000 {
        let rev = u32::from(i % 2 == 0) * MzdFlags::REVERSE_ACTIVE;
        writer.publish(&StateSnapshot {
            flags: MzdFlags::ACC_ON | rev,
            mono_ms: i,
            speed_kph_x10: (i % 1000) as u16,
            volume: (i % 64) as u8,
            max_volume: 63,
            ..Default::default()
        });
        // Yield periodically so an unpaced debug writer does not starve the reader window.
        if i % 16 == 0 {
            thread::yield_now();
        }
    }
    done.store(true, Ordering::Relaxed);
    let (total_reads, misses) = reader_thread.join().unwrap();
    assert!(
        total_reads > 0 && misses * 4 <= total_reads,
        "ok={total_reads} misses={misses}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn try_read_bounds_stuck_odd_seq_and_recovers_after_writer_yield() {
    let (dir, path) = tmp_shm_dir("yield");
    let seed = StateSnapshot {
        flags: MzdFlags::ACC_ON | MzdFlags::REVERSE_ACTIVE,
        mono_ms: 1,
        speed_kph_x10: 1,
        ..Default::default()
    };
    let mut writer = StateShmWriter::create(&path, &seed).unwrap();
    let reader = StateShmReader::open(&path).unwrap();

    // Permanently stuck odd seq (crashed writer) terminates cleanly with None, then recovers.
    let words: &[AtomicU32; 16] = unsafe { &*(writer.ptr as *const [AtomicU32; 16]) };
    words[2].store(words[2].load(Ordering::Acquire) | 1, Ordering::Release);
    assert!(reader.try_read().is_none());
    writer.publish(&StateSnapshot {
        mono_ms: 42,
        ..seed
    });
    let snap = reader.try_read().expect("recovered after writer release");
    assert_eq!(snap.mono_ms, 42);
    assert!(snap.is_reverse());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn writer_restart_is_sigbus_free_preserves_monotonic_seq_sets_0640_and_rejects_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let (dir, path) = tmp_shm_dir("restart");
    let init1 = StateSnapshot {
        flags: MzdFlags::ACC_ON | MzdFlags::HAL_READY,
        mono_ms: 100,
        volume: 15,
        max_volume: 63,
        ..Default::default()
    };
    let writer1 = StateShmWriter::create(&path, &init1).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
    let reader = StateShmReader::open(&path).unwrap();
    let snap1 = reader.try_read().expect("initial read");
    assert_eq!((snap1.mono_ms, snap1.volume), (100, 15));
    drop(writer1);

    let init2 = StateSnapshot {
        flags: MzdFlags::ACC_ON | MzdFlags::REVERSE_ACTIVE | MzdFlags::HAL_READY,
        mono_ms: 250,
        volume: 42,
        max_volume: 63,
        ..Default::default()
    };
    let _writer2 = StateShmWriter::create(&path, &init2).unwrap();
    let snap2 = reader.try_read().expect("live read after writer restart");
    assert_eq!((snap2.mono_ms, snap2.volume), (250, 42));
    assert!(snap2.is_reverse() && snap2.seq > snap1.seq);

    let link_path = dir.join("state-link.shm");
    symlink(&path, &link_path).unwrap();
    assert!(StateShmReader::open(&link_path).is_err());
    assert!(StateShmWriter::create(&link_path, &init2).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn words_roundtrip_matches_exact_c_abi_byte_offsets() {
    let mut snap = StateSnapshot {
        seq: 0x0102_0304,
        flags: 0xAABB_CCDD,
        mono_ms: 0x1122_3344_5566_7788,
        battery_mv: 13_796,
        speed_kph_x10: 650,
        steering_deg_x10: -450,
        backlight_pct: 80,
        scrim_alpha: 12,
        volume: 33,
        max_volume: 63,
        active_stream: 2,
        gear: 4,
        ignition: 2,
        camera_sig_state: 2,
        boot_phase: 3,
        power_phase: 2,
        display_power_mode: crate::DisplayPowerMode::StealthDark as u8,
        ..Default::default()
    };
    snap._reserved[0] = 0x5A;
    snap._reserved[22] = 0xA5;
    let words = snap.to_words();
    assert_eq!(words[0].to_ne_bytes(), *b"MZDS");
    assert_eq!(words[1].to_ne_bytes(), [1, 0, 64, 0]);
    assert_eq!(words[2].to_ne_bytes(), 0x0102_0304u32.to_le_bytes());
    assert_eq!(words[3].to_ne_bytes(), 0xAABB_CCDDu32.to_le_bytes());
    assert_eq!(MzdStateShm::from_words(&words), snap);
}

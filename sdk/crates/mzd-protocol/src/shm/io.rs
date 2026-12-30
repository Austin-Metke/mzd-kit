// SPDX-License-Identifier: GPL-3.0-or-later
//! Lock-free `mmap` seqlock reader and single-writer publisher for `/run/mzd/state.shm`.

use super::{MzdStateShm, StateSnapshot, MZD_STATE_MAGIC, MZD_STATE_SIZE, MZD_STATE_VERSION};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{fence, AtomicU32, Ordering};

/// Lock-free read-only seqlock reader for `/run/mzd/state.shm` (`< 50 ns` per read).
pub struct StateShmReader {
    ptr: *const AtomicU32,
    _file: File,
}

unsafe impl Send for StateShmReader {}
unsafe impl Sync for StateShmReader {}

impl StateShmReader {
    /// Open `$MZD_RUN_DIR/state.shm` (default `/run/mzd/state.shm`) read-only.
    pub fn open_default() -> io::Result<Self> {
        Self::open(&crate::default_state_shm_path())
    }

    /// Open a specific `state.shm` path read-only (`O_NOFOLLOW`) and map the 64-byte seqlock page.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let len = file.metadata()?.len();
        if len < usize::from(MZD_STATE_SIZE) as u64 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("state.shm too small ({len} < {MZD_STATE_SIZE})"),
            ));
        }
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                usize::from(MZD_STATE_SIZE),
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: mapped as *const AtomicU32,
            _file: file,
        })
    }

    #[inline(always)]
    fn try_read_once(&self) -> SeqlockAttempt {
        const EXPECTED_W0: u32 = u32::from_ne_bytes(MZD_STATE_MAGIC);
        const EXPECTED_W1: u32 = u32::from_ne_bytes([
            MZD_STATE_VERSION as u8,
            (MZD_STATE_VERSION >> 8) as u8,
            MZD_STATE_SIZE as u8,
            (MZD_STATE_SIZE >> 8) as u8,
        ]);

        let words: &[AtomicU32; 16] = unsafe { &*(self.ptr as *const [AtomicU32; 16]) };
        let s1 = words[2].load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            return SeqlockAttempt::Contended;
        }
        // Explicit unrolled word loads avoid loop + intermediate `[u8; 64]` stack-copy
        // overhead under workspace `opt-level = "z"` (critical on 1 GHz ARMv7 Cortex-A9).
        let w0 = words[0].load(Ordering::Relaxed);
        let w1 = words[1].load(Ordering::Relaxed);
        let w3 = words[3].load(Ordering::Relaxed);
        let w4 = words[4].load(Ordering::Relaxed);
        let w5 = words[5].load(Ordering::Relaxed);
        let w6 = words[6].load(Ordering::Relaxed);
        let w7 = words[7].load(Ordering::Relaxed);
        let w8 = words[8].load(Ordering::Relaxed);
        let w9 = words[9].load(Ordering::Relaxed);
        let w10 = words[10].load(Ordering::Relaxed);
        let w11 = words[11].load(Ordering::Relaxed);
        let w12 = words[12].load(Ordering::Relaxed);
        let w13 = words[13].load(Ordering::Relaxed);
        let w14 = words[14].load(Ordering::Relaxed);
        let w15 = words[15].load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        let s2 = words[2].load(Ordering::Relaxed);
        if s1 != s2 {
            return SeqlockAttempt::Contended;
        }
        if w0 != EXPECTED_W0 || w1 != EXPECTED_W1 {
            return SeqlockAttempt::InvalidHeader;
        }
        SeqlockAttempt::Ready(MzdStateShm::from_words(&[
            w0, w1, s1, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15,
        ]))
    }

    /// Read a consistent 64-byte snapshot with zero syscalls in the uncontended fast path
    /// (`< 50 ns` host / `< 200 ns` ARMv7).
    ///
    /// Spins up to `64` times with [`std::hint::spin_loop()`], then performs up to `16` bounded
    /// [`std::thread::yield_now()`] retries so a higher-priority reader (e.g. a `nice -5` Guest)
    /// lets a preempted writer finish its 16-word seqlock publish instead of failing into `None`.
    /// Returns `None` only if the header is invalid or the writer remained contended throughout.
    #[inline]
    pub fn try_read(&self) -> Option<StateSnapshot> {
        const FAST_SPINS: usize = 64;
        const YIELD_RETRIES: usize = 16;

        for _ in 0..FAST_SPINS {
            match self.try_read_once() {
                SeqlockAttempt::Ready(snap) => return Some(snap),
                SeqlockAttempt::InvalidHeader => return None,
                SeqlockAttempt::Contended => std::hint::spin_loop(),
            }
        }
        for _ in 0..YIELD_RETRIES {
            std::thread::yield_now();
            match self.try_read_once() {
                SeqlockAttempt::Ready(snap) => return Some(snap),
                SeqlockAttempt::InvalidHeader => return None,
                SeqlockAttempt::Contended => {}
            }
        }
        None
    }

    /// Read a consistent snapshot, falling back to `MzdStateShm::default()` if uninitialized
    /// or contended across all retries.
    ///
    /// Prefer [`Self::try_read`] in render/control loops and preserve the last-known-good
    /// [`StateSnapshot`] on `None`: falling back to all-zeros `MzdStateShm::default()` transiently
    /// clears `REVERSE_ACTIVE`, `ACC_ON`, and `HAL_READY`.
    #[inline]
    pub fn read(&self) -> StateSnapshot {
        self.try_read().unwrap_or_default()
    }
}

enum SeqlockAttempt {
    Ready(StateSnapshot),
    InvalidHeader,
    Contended,
}

impl Drop for StateShmReader {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr as *mut libc::c_void, usize::from(MZD_STATE_SIZE));
        }
    }
}

/// Single-writer seqlock publisher used by `mzdd` and `mzd-vm`.
pub struct StateShmWriter {
    pub(super) ptr: *const AtomicU32,
    seq: u32,
    _file: File,
}

unsafe impl Send for StateShmWriter {}

impl StateShmWriter {
    /// Create or reuse `path` (64 bytes, `O_NOFOLLOW`, `0640`, never `O_TRUNC`), initialize the
    /// `MZDS` header, and map RW.
    ///
    /// Reusing an existing file without `O_TRUNC` prevents `SIGBUS` in live `mmap`ed Guests when
    /// `mzdd` restarts, and advances `seq` past the previous writer's counter so readers observe
    /// updates seamlessly.
    pub fn create(path: &Path, initial: &StateSnapshot) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o640)
            .open(path)?;
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o640) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let existing_len = file.metadata()?.len();
        if existing_len < u64::from(MZD_STATE_SIZE) {
            file.set_len(u64::from(MZD_STATE_SIZE))?;
        }
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                usize::from(MZD_STATE_SIZE),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let seed_seq = if existing_len >= u64::from(MZD_STATE_SIZE) {
            let words: &[AtomicU32; 16] = unsafe { &*(mapped as *const [AtomicU32; 16]) };
            let existing_seq = words[2].load(Ordering::Acquire);
            (existing_seq & !1).wrapping_add(2)
        } else {
            0
        };
        let mut writer = Self {
            ptr: mapped as *const AtomicU32,
            seq: seed_seq,
            _file: file,
        };
        writer.publish(initial);
        Ok(writer)
    }

    /// Atomically publish a new 64-byte snapshot via the seqlock protocol.
    pub fn publish(&mut self, state: &StateSnapshot) {
        let mut normalized = *state;
        normalized.magic = MZD_STATE_MAGIC;
        normalized.version = MZD_STATE_VERSION;
        normalized.size_bytes = MZD_STATE_SIZE;

        let words: &[AtomicU32; 16] = unsafe { &*(self.ptr as *const [AtomicU32; 16]) };
        let odd_seq = self.seq.wrapping_add(1) | 1;
        let even_seq = odd_seq.wrapping_add(1);
        normalized.seq = even_seq;
        let payload = normalized.to_words();

        // 1. Mark writer active (odd seq) with Release fence before mutating payload words.
        words[2].store(odd_seq, Ordering::Relaxed);
        fence(Ordering::Release);

        // 2. Store all non-seq payload words.
        for (i, &w) in payload.iter().enumerate() {
            if i != 2 {
                words[i].store(w, Ordering::Relaxed);
            }
        }

        // 3. Publish consistent even seq with Release ordering.
        words[2].store(even_seq, Ordering::Release);
        self.seq = even_seq;
    }
}

impl Drop for StateShmWriter {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr as *mut libc::c_void, usize::from(MZD_STATE_SIZE));
        }
    }
}

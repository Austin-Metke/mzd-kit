// SPDX-License-Identifier: GPL-3.0-or-later
//! Layer-1 staged OTA `p4` quarantine, atomic promotion, `next-action` / `MZB1` commit,
//! and complete pre-reboot rollback for `CmdUsbUpdate(ApplyStaged)` (`0x0167`, mode `2`).

#[cfg(any(target_os = "linux", test))]
use super::next_action::write_path_a_next_action_atomic;
#[cfg(target_os = "linux")]
use super::persist_mount::{
    is_p3_persist_mounted, is_p3_persist_mounted_rw, path_a_p4_root_has_os_meta,
    remount_p3_persist_rw, syncfs_dir, PATH_A_PERSIST_MNT,
};
#[cfg(target_os = "linux")]
use super::{spawn_and_wait_logged, MZD_BOOT_BIN};
use crate::usb_probe::VerifiedUsbBundle;
use mzd_protocol::{AckStatus, HalAck};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) const STAGED_UPDATE_SRC_REL: &str = "mzd-boot/persist/mzd/staged-update";
#[cfg(any(target_os = "linux", test))]
pub(crate) const STAGED_UPDATE_VERIFYING_REL: &str = "mzd-boot/staged-update.verifying";
#[cfg(any(target_os = "linux", test))]
pub(crate) const STAGED_UPDATE_DST_REL: &str = "mzd-boot/staged-update";
#[cfg(any(target_os = "linux", test))]
const STAGED_UPDATE_OLD_REL: &str = "mzd-boot/staged-update.old";

const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const CPIO_NEWC_MAGIC: [u8; 6] = *b"070701";
const CPIO_CRC_MAGIC: [u8; 6] = *b"070702";
const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];
const LZ4_LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4C, 0x18];

/// Typed pre-reboot error returned when `ApplyStaged` fails validation, preemption, or handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StagedUpdateError {
    pub status: AckStatus,
    pub detail: String,
}

impl StagedUpdateError {
    pub(crate) fn bad_request(detail: impl Into<String>) -> Self {
        Self {
            status: AckStatus::BadRequest,
            detail: detail.into(),
        }
    }

    pub(crate) fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            status: AckStatus::Unsupported,
            detail: detail.into(),
        }
    }

    pub(crate) fn blocked(detail: impl Into<String>) -> Self {
        Self {
            status: AckStatus::BlockedByInterlock,
            detail: detail.into(),
        }
    }

    pub(crate) fn into_ack(self) -> HalAck {
        HalAck {
            status: self.status,
            detail: self.detail,
            persisted: false,
        }
    }
}

impl std::fmt::Display for StagedUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// Root-only quarantined staged bundle moved out of Guest-writable `/var/lib/mzd` before hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuarantinedStagedUpdate {
    pub p4_root: PathBuf,
    pub verifying_dir: PathBuf,
    pub bundle_dir: PathBuf,
}

/// Validate that the staged initramfs header uses an extractable Stage 2 format
/// (RFC 8878 Zstandard or raw SVR4 `newc`/`crc` CPIO), failing closed on gzip, LZ4, or garbage.
pub(crate) fn validate_extractable_initramfs_magic(prefix: &[u8]) -> Result<&'static str, String> {
    if prefix.len() >= 4 && prefix[..4] == ZSTD_FRAME_MAGIC {
        return Ok("zstd");
    }
    if prefix.len() >= 6 && (prefix[..6] == CPIO_NEWC_MAGIC || prefix[..6] == CPIO_CRC_MAGIC) {
        return Ok("newc-cpio");
    }
    if prefix.len() >= 2 && prefix[..2] == GZIP_MAGIC {
        return Err(
            "staged initramfs uses gzip compression (Stage 2 requires zstd or raw newc CPIO)"
                .to_owned(),
        );
    }
    if prefix.len() >= 4 && prefix[..4] == LZ4_LEGACY_MAGIC {
        return Err(
            "staged initramfs uses legacy LZ4 compression (Stage 2 requires zstd or raw newc CPIO)"
                .to_owned(),
        );
    }
    Err(format!(
        "staged initramfs has unsupported magic {:02x?} (Stage 2 requires zstd or raw newc CPIO)",
        &prefix[..prefix.len().min(6)]
    ))
}

pub(super) fn require_non_symlink_dir(path: &Path, label: &str) -> Result<(), StagedUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        StagedUpdateError::bad_request(format!("{label} {} unavailable: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(StagedUpdateError::bad_request(format!(
            "refusing symlink or non-directory {label} {}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn require_non_symlink_file(
    path: &Path,
    label: &str,
    status: AckStatus,
) -> Result<(), StagedUpdateError> {
    let meta = fs::symlink_metadata(path).map_err(|e| StagedUpdateError {
        status,
        detail: format!("{label} {} unavailable: {e}", path.display()),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(StagedUpdateError {
            status,
            detail: format!("refusing symlink or non-regular {label} {}", path.display()),
        });
    }
    Ok(())
}

fn fsync_dir_nofollow(path: &Path) -> Result<(), StagedUpdateError> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            StagedUpdateError::unsupported(format!("open dir {} for fsync: {e}", path.display()))
        })?;
    #[cfg(target_os = "linux")]
    dir.sync_all().map_err(|e| {
        StagedUpdateError::unsupported(format!("fsync dir {}: {e}", path.display()))
    })?;
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn unlink_regular_nofollow(path: &Path) {
    if fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
    {
        let _ = fs::remove_file(path);
    }
}

/// Locate the non-symlink manifest subpath inside `src_dir` (`""` for `<src>/cmu-boot.toml` or
/// `"boot"` for `<src>/boot/cmu-boot.toml`), matching Stage 2's staged-update layout contract.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn resolve_staged_bundle_manifest_subpath(
    src_dir: &Path,
) -> Result<&'static str, StagedUpdateError> {
    require_non_symlink_dir(src_dir, "staged update root")?;

    let root_manifest = src_dir.join("cmu-boot.toml");
    if let Ok(m) = fs::symlink_metadata(&root_manifest) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(StagedUpdateError::bad_request(format!(
                "refusing symlink or non-regular {}",
                root_manifest.display()
            )));
        }
        return Ok("");
    }

    let boot_dir = src_dir.join("boot");
    if let Ok(bm) = fs::symlink_metadata(&boot_dir) {
        if bm.file_type().is_symlink() || !bm.file_type().is_dir() {
            return Err(StagedUpdateError::bad_request(format!(
                "refusing symlink or non-directory {}",
                boot_dir.display()
            )));
        }
        let boot_manifest = boot_dir.join("cmu-boot.toml");
        if let Ok(m) = fs::symlink_metadata(&boot_manifest) {
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return Err(StagedUpdateError::bad_request(format!(
                    "refusing symlink or non-regular {}",
                    boot_manifest.display()
                )));
            }
            return Ok("boot");
        }
    }

    Err(StagedUpdateError::bad_request(format!(
        "staged update {} is missing cmu-boot.toml",
        src_dir.display()
    )))
}

/// Validate all `p4` ancestors (`mzd-boot`, `persist`, `persist/mzd`, `staged-update`) as
/// non-symlink directories, clean any stale non-symlink `.verifying` dir, and atomically move
/// `p4:/mzd-boot/persist/mzd/staged-update` -> root-only `p4:/mzd-boot/staged-update.verifying`
/// BEFORE running SHA-256 verification (eliminating Guest-to-Layer-1 TOCTOU).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn quarantine_staged_update_atomic(
    p4_root: &Path,
) -> Result<QuarantinedStagedUpdate, StagedUpdateError> {
    let mzd_boot_dir = p4_root.join("mzd-boot");
    let persist_dir = mzd_boot_dir.join("persist");
    let persist_mzd_dir = persist_dir.join("mzd");
    let src = p4_root.join(STAGED_UPDATE_SRC_REL);
    let verifying_dir = p4_root.join(STAGED_UPDATE_VERIFYING_REL);

    require_non_symlink_dir(&mzd_boot_dir, "p4 mzd-boot dir")?;
    require_non_symlink_dir(&persist_dir, "p4 persist dir")?;
    require_non_symlink_dir(&persist_mzd_dir, "p4 persist/mzd dir")?;
    let manifest_subpath = resolve_staged_bundle_manifest_subpath(&src)?;

    if let Ok(vm) = fs::symlink_metadata(&verifying_dir) {
        if vm.file_type().is_symlink() || !vm.file_type().is_dir() {
            return Err(StagedUpdateError::bad_request(format!(
                "refusing symlink or non-directory quarantine path {}",
                verifying_dir.display()
            )));
        }
        fs::remove_dir_all(&verifying_dir).map_err(|e| {
            StagedUpdateError::unsupported(format!(
                "remove stale quarantine {}: {e}",
                verifying_dir.display()
            ))
        })?;
    }

    fs::rename(&src, &verifying_dir).map_err(|e| {
        StagedUpdateError::unsupported(format!(
            "quarantine {} -> {} failed: {e}",
            src.display(),
            verifying_dir.display()
        ))
    })?;
    fsync_dir_nofollow(&mzd_boot_dir)?;
    let _ = fsync_dir_nofollow(&persist_mzd_dir);

    let bundle_dir = if manifest_subpath.is_empty() {
        verifying_dir.clone()
    } else {
        verifying_dir.join(manifest_subpath)
    };
    Ok(QuarantinedStagedUpdate {
        p4_root: p4_root.to_path_buf(),
        verifying_dir,
        bundle_dir,
    })
}

/// Restore a quarantined or promoted staged-update directory back to
/// `p4:/mzd-boot/persist/mzd/staged-update` when `src` does not already exist (or safely remove
/// `from_dir` if Guest has already staged a newer directory), preventing stranded 30-64 MiB trees.
pub(crate) fn restore_staged_update_dir_to_src(p4_root: &Path, from_dir: &Path) {
    let Ok(fm) = fs::symlink_metadata(from_dir) else {
        return;
    };
    if fm.file_type().is_symlink() || !fm.file_type().is_dir() {
        return;
    }
    let mzd_boot_dir = p4_root.join("mzd-boot");
    let persist_dir = mzd_boot_dir.join("persist");
    let persist_mzd_dir = persist_dir.join("mzd");
    let src = p4_root.join(STAGED_UPDATE_SRC_REL);

    let parents_ok = require_non_symlink_dir(&mzd_boot_dir, "p4 mzd-boot dir").is_ok()
        && require_non_symlink_dir(&persist_dir, "p4 persist dir").is_ok()
        && require_non_symlink_dir(&persist_mzd_dir, "p4 persist/mzd dir").is_ok();
    let src_absent = matches!(
        fs::symlink_metadata(&src),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    );

    if parents_ok && src_absent && fs::rename(from_dir, &src).is_ok() {
        let _ = fsync_dir_nofollow(&mzd_boot_dir);
        let _ = fsync_dir_nofollow(&persist_mzd_dir);
        return;
    }
    let _ = fs::remove_dir_all(from_dir);
    let _ = fsync_dir_nofollow(&mzd_boot_dir);
}

/// Atomically promote verified root-only quarantine `verifying_dir` -> `p4:/mzd-boot/staged-update`
/// on the same filesystem (`rename(2)` + parent dir `fsync`), refusing any symlink destination and
/// cleanly replacing any stale non-symlink destination directory.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn promote_quarantined_staged_update_atomic(
    p4_root: &Path,
    verifying_dir: &Path,
) -> Result<PathBuf, StagedUpdateError> {
    let mzd_boot_dir = p4_root.join("mzd-boot");
    let dst = p4_root.join(STAGED_UPDATE_DST_REL);
    let old_dst = p4_root.join(STAGED_UPDATE_OLD_REL);

    require_non_symlink_dir(&mzd_boot_dir, "p4 mzd-boot dir")?;
    let _ = resolve_staged_bundle_manifest_subpath(verifying_dir)?;

    let mut dst_exists = false;
    if let Ok(dm) = fs::symlink_metadata(&dst) {
        if dm.file_type().is_symlink() || !dm.file_type().is_dir() {
            return Err(StagedUpdateError::bad_request(format!(
                "refusing symlink or non-directory staged destination {}",
                dst.display()
            )));
        }
        dst_exists = true;
    }

    if let Ok(om) = fs::symlink_metadata(&old_dst) {
        if om.file_type().is_symlink() || !om.file_type().is_dir() {
            return Err(StagedUpdateError::bad_request(format!(
                "refusing symlink or non-directory stale cleanup path {}",
                old_dst.display()
            )));
        }
        fs::remove_dir_all(&old_dst).map_err(|e| {
            StagedUpdateError::unsupported(format!("remove stale {}: {e}", old_dst.display()))
        })?;
    }

    let mut moved_old = false;
    if dst_exists {
        fs::rename(&dst, &old_dst).map_err(|e| {
            StagedUpdateError::unsupported(format!("move stale {} aside: {e}", dst.display()))
        })?;
        moved_old = true;
    }

    if let Err(e) = fs::rename(verifying_dir, &dst) {
        if moved_old {
            let _ = fs::rename(&old_dst, &dst);
        }
        return Err(StagedUpdateError::unsupported(format!(
            "atomic promote {} -> {} failed: {e}",
            verifying_dir.display(),
            dst.display()
        )));
    }

    fsync_dir_nofollow(&mzd_boot_dir)?;
    if moved_old {
        let _ = fs::remove_dir_all(&old_dst);
        fsync_dir_nofollow(&mzd_boot_dir)?;
    }
    Ok(dst)
}

/// Promote verified quarantine -> `p4:/mzd-boot/staged-update`, write `next-action =
/// apply-staged-update`, syncfs, and arm `MZB1 = boot-menu`, performing full atomic rollback of
/// `next-action` and directory restoration back to `STAGED_UPDATE_SRC_REL` on ANY failure.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn commit_verified_staged_update_with<FSync, FArm>(
    p4_root: &Path,
    verifying_dir: &Path,
    mut syncfs_fn: FSync,
    mut arm_mzb1_fn: FArm,
) -> Result<PathBuf, StagedUpdateError>
where
    FSync: FnMut(&Path) -> std::io::Result<()>,
    FArm: FnMut() -> Result<(), String>,
{
    let promoted = match promote_quarantined_staged_update_atomic(p4_root, verifying_dir) {
        Ok(dst) => dst,
        Err(err) => {
            restore_staged_update_dir_to_src(p4_root, verifying_dir);
            let _ = syncfs_fn(p4_root);
            return Err(err);
        }
    };

    let next_action_path = match write_path_a_next_action_atomic(p4_root, "apply-staged-update") {
        Ok(p) => p,
        Err(e) => {
            restore_staged_update_dir_to_src(p4_root, &promoted);
            let _ = syncfs_fn(p4_root);
            return Err(StagedUpdateError::unsupported(e));
        }
    };

    if let Err(e) = syncfs_fn(p4_root) {
        unlink_regular_nofollow(&next_action_path);
        restore_staged_update_dir_to_src(p4_root, &promoted);
        let _ = syncfs_fn(p4_root);
        return Err(StagedUpdateError::unsupported(format!(
            "syncfs {} after next-action=apply-staged-update failed: {e}",
            p4_root.display()
        )));
    }

    if let Err(e) = arm_mzb1_fn() {
        unlink_regular_nofollow(&next_action_path);
        restore_staged_update_dir_to_src(p4_root, &promoted);
        let _ = syncfs_fn(p4_root);
        return Err(StagedUpdateError::unsupported(format!(
            "failed to arm MZB1 boot-menu for staged update: {e}"
        )));
    }

    Ok(promoted)
}

/// Complete rollback if an emergency interlock (e.g. Reverse) fires strictly after MZB1 arming
/// and strictly before hardware reboot.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn rollback_committed_staged_update_with<FDisarm, FSync>(
    p4_root: &Path,
    promoted: &Path,
    mut disarm_mzb1_fn: FDisarm,
    mut syncfs_fn: FSync,
) where
    FDisarm: FnMut() -> Result<(), String>,
    FSync: FnMut(&Path) -> std::io::Result<()>,
{
    let _ = disarm_mzb1_fn();
    unlink_regular_nofollow(&p4_root.join("mzd-boot/next-action"));
    restore_staged_update_dir_to_src(p4_root, promoted);
    let _ = syncfs_fn(p4_root);
}

/// Fast (`< 2 ms`, zero SHA-256, zero subprocess) Linux pre-check + atomic quarantine into
/// root-only `p4:/mzd-boot/staged-update.verifying` so background verification has zero TOCTOU.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_and_quarantine_staged_update(
) -> Result<QuarantinedStagedUpdate, StagedUpdateError> {
    if !is_p3_persist_mounted() {
        return Err(StagedUpdateError::unsupported(format!(
            "Two-Stage {PATH_A_PERSIST_MNT} ext4 mount is not active"
        )));
    }
    if !is_p3_persist_mounted_rw() {
        remount_p3_persist_rw().map_err(StagedUpdateError::unsupported)?;
    }
    let p4_root = Path::new(PATH_A_PERSIST_MNT);
    if !path_a_p4_root_has_os_meta(p4_root) {
        return Err(StagedUpdateError::unsupported(format!(
            "live persist mount {PATH_A_PERSIST_MNT} is missing /mzd-boot/os/meta.toml"
        )));
    }
    quarantine_staged_update_atomic(p4_root)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn prepare_and_quarantine_staged_update(
) -> Result<QuarantinedStagedUpdate, StagedUpdateError> {
    Err(StagedUpdateError::unsupported(
        "staged update handoff requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn commit_verified_staged_update(
    p4_root: &Path,
    verifying_dir: &Path,
    verified: &VerifiedUsbBundle,
    flight: &mut mzdd_core::flight::FlightRecorder,
    now_ms: u64,
) -> Result<PathBuf, StagedUpdateError> {
    let args = vec![
        "mzb1".to_owned(),
        "set-next-action".to_owned(),
        "--action".to_owned(),
        "boot-menu".to_owned(),
    ];
    let promoted = commit_verified_staged_update_with(p4_root, verifying_dir, syncfs_dir, || {
        spawn_and_wait_logged(MZD_BOOT_BIN, &args)
    })?;
    eprintln!(
        "mzdd: staged update verified ({}), promoted to {}, and armed MZB1=boot-menu next-action=apply-staged-update",
        verified.info.display_label(),
        promoted.display()
    );
    flight.record(
        now_ms,
        "lifecycle",
        "staged_update verified, promoted, and armed mzb1=boot-menu next-action=apply-staged-update",
    );
    Ok(promoted)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn commit_verified_staged_update(
    p4_root: &Path,
    verifying_dir: &Path,
    _verified: &VerifiedUsbBundle,
    _flight: &mut mzdd_core::flight::FlightRecorder,
    _now_ms: u64,
) -> Result<PathBuf, StagedUpdateError> {
    restore_staged_update_dir_to_src(p4_root, verifying_dir);
    Err(StagedUpdateError::unsupported(
        "staged update handoff requires Linux",
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn rollback_committed_staged_update(p4_root: &Path, promoted: &Path) {
    let args = vec![
        "mzb1".to_owned(),
        "set-next-action".to_owned(),
        "--action".to_owned(),
        "none".to_owned(),
    ];
    rollback_committed_staged_update_with(
        p4_root,
        promoted,
        || spawn_and_wait_logged(MZD_BOOT_BIN, &args),
        syncfs_dir,
    );
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn rollback_committed_staged_update(p4_root: &Path, promoted: &Path) {
    restore_staged_update_dir_to_src(p4_root, promoted);
}

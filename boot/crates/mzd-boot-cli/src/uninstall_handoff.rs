// SPDX-License-Identifier: GPL-3.0-or-later
//! Two-Stage `UninstallStock` ("Restore Factory") handoff for `mzd-boot menu`.
//!
//! Routes Two-Stage restores strictly through Stage 2 (`p3:/mzd-boot/factory/stage2-overlay.cpio.gz`
//! or explicit `--stage2-overlay <PATH>`), eliminating any duplicate `/bin/option-a2-ffx00` binary
//! from the runtime OS rootfs:
//! 1. When a verified Stock `TOOB` snapshot (`--stock-toob`) is present on disk, stages
//!    `stage2-overlay.{cpio.gz,cpio}` into RAM from read-only `/dev/mmcblk0p3` (or uses the
//!    explicit `--stage2-overlay` override), cleanly unmounts `p3`, and invokes
//!    `mzd-carrier kexec-stock --stage2-overlay <PATH> --stage2-action path-a-uninstall`.
//! 2. When no Stock `TOOB` snapshot is present on a Two-Stage car, arms atomic
//!    `p4:/mzd-boot/next-action = confirm-restore` + `MZB1.next_action = boot-menu` and reboots
//!    into Stage 1 -> Stage 2 (`p3:/mzd-boot/factory/stage2-overlay.cpio.gz`).

#![forbid(unsafe_code)]

use crate::CmdResult;
use mzd_boot_layout::mzb1::Mzb1NextAction;
use mzd_boot_layout::mzb1_io::{read_mzb1_from_boot1, update_mzb1_atomic_on_boot1};
use mzd_boot_menu::hw_linux::sync_filesystems;
#[cfg(target_os = "linux")]
use mzd_boot_menu::hw_linux::{mount_ext4_ro, umount2_rcu_safe, MNT_DETACH};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(all(unix, any(target_os = "linux", test)))]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) const STAGE2_OVERLAY_MIN_BYTES: u64 = 16;
pub(crate) const STAGE2_OVERLAY_MAX_BYTES: u64 = 12 * 1024 * 1024;
#[cfg(target_os = "linux")]
const P3_STAGE2_DEV: &str = "/dev/mmcblk0p3";
#[cfg(target_os = "linux")]
const P3_FACTORY_MOUNT_DIR: &str = "/run/mzd-boot/p3-factory";
#[cfg(target_os = "linux")]
const STAGE2_UNINSTALL_RAM_OVERLAY: &str = "/run/mzd-boot/stage2-overlay-uninstall.bin";
const DEFAULT_P4_PERSIST_MZD_BOOT_DIR: &str = "/mnt/p3-persist/mzd-boot";

/// Build `mzd-carrier kexec-stock` arguments routing Two-Stage Restore Factory strictly through
/// `--stage2-overlay <PATH> --stage2-action path-a-uninstall` (zero runtime `/bin/option-a2-ffx00`).
pub(crate) fn build_uninstall_carrier_args(
    stock_toob: &Path,
    stage2_overlay: &Path,
    installed_name: &str,
    scratch_dev: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "kexec-stock".to_string(),
        "--ffx00-image".to_string(),
        stock_toob.to_string_lossy().into_owned(),
        "--stage2-overlay".to_string(),
        stage2_overlay.to_string_lossy().into_owned(),
        "--stage2-action".to_string(),
        "path-a-uninstall".to_string(),
        "--os-name".to_string(),
        installed_name.to_string(),
    ];
    if let Some(dev) = scratch_dev {
        args.push("--scratch-dev".to_string());
        args.push(dev.to_string_lossy().into_owned());
    }
    args
}

/// Fail-closed validation proving `path` is a regular non-symlink Stage 2 overlay (`16 B..=12 MiB`)
/// beginning with gzip (`1f 8b`) or SVR4 `newc`/`crc` CPIO (`070701`/`070702`) magic.
pub(crate) fn validate_stage2_overlay_file(path: &Path) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat stage2-overlay {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular or symlink stage2-overlay {}",
            path.display()
        ));
    }
    let len = meta.len();
    if !(STAGE2_OVERLAY_MIN_BYTES..=STAGE2_OVERLAY_MAX_BYTES).contains(&len) {
        return Err(format!(
            "stage2-overlay {} size {len} outside [{STAGE2_OVERLAY_MIN_BYTES}, {STAGE2_OVERLAY_MAX_BYTES}]",
            path.display()
        ));
    }
    let mut f =
        File::open(path).map_err(|e| format!("open stage2-overlay {}: {e}", path.display()))?;
    let mut head = [0u8; 6];
    f.read_exact(&mut head)
        .map_err(|e| format!("read header of stage2-overlay {}: {e}", path.display()))?;
    let is_gzip = head[0] == 0x1f && head[1] == 0x8b;
    let is_newc = &head == b"070701" || &head == b"070702";
    if !is_gzip && !is_newc {
        return Err(format!(
            "stage2-overlay {} has unsupported magic (expected gzip or SVR4 newc/crc CPIO)",
            path.display()
        ));
    }
    Ok(len)
}

/// Locate a verified non-symlink `mzd-boot/factory/stage2-overlay.{cpio.gz,cpio}` under `p3_root`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn find_stage2_overlay_in_dir(p3_root: &Path) -> Result<PathBuf, String> {
    let mb_dir = p3_root.join("mzd-boot");
    let mb_meta =
        fs::symlink_metadata(&mb_dir).map_err(|e| format!("lstat {}: {e}", mb_dir.display()))?;
    if mb_meta.file_type().is_symlink() || !mb_meta.file_type().is_dir() {
        return Err(format!(
            "refusing non-directory or symlink {}",
            mb_dir.display()
        ));
    }
    let factory_dir = mb_dir.join("factory");
    let fac_meta = fs::symlink_metadata(&factory_dir)
        .map_err(|e| format!("lstat {}: {e}", factory_dir.display()))?;
    if fac_meta.file_type().is_symlink() || !fac_meta.file_type().is_dir() {
        return Err(format!(
            "refusing non-directory or symlink {}",
            factory_dir.display()
        ));
    }
    for name in ["stage2-overlay.cpio.gz", "stage2-overlay.cpio"] {
        let cand = factory_dir.join(name);
        if fs::symlink_metadata(&cand).is_ok() {
            validate_stage2_overlay_file(&cand)?;
            return Ok(cand);
        }
    }
    Err(format!(
        "missing verified stage2-overlay.cpio.gz or stage2-overlay.cpio under {}",
        factory_dir.display()
    ))
}

/// Copy a validated Stage 2 overlay into a RAM destination (`0600`) without following symlinks so
/// read-only `/dev/mmcblk0p3` can be cleanly unmounted before `mzd-carrier kexec-stock`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn stage_stage2_overlay_to_ram(src: &Path, dst: &Path) -> Result<PathBuf, String> {
    let expected_len = validate_stage2_overlay_file(src)?;
    let parent = dst
        .parent()
        .ok_or_else(|| format!("stage2-overlay RAM target {} missing parent", dst.display()))?;
    if let Ok(pm) = fs::symlink_metadata(parent) {
        if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
            return Err(format!(
                "refusing non-directory or symlink parent {}",
                parent.display()
            ));
        }
    } else {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
    }
    if let Ok(dm) = fs::symlink_metadata(dst) {
        if dm.file_type().is_symlink() || !dm.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular target {}",
                dst.display()
            ));
        }
        fs::remove_file(dst).map_err(|e| format!("remove stale {}: {e}", dst.display()))?;
    }

    let mut bytes = Vec::with_capacity(expected_len as usize);
    File::open(src)
        .map_err(|e| format!("open {}: {e}", src.display()))?
        .take(STAGE2_OVERLAY_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", src.display()))?;
    if bytes.len() as u64 != expected_len {
        return Err(format!(
            "stage2-overlay {} length changed during read ({} != {expected_len})",
            src.display(),
            bytes.len()
        ));
    }
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    open.mode(0o600);
    let mut out = open
        .open(dst)
        .map_err(|e| format!("create {}: {e}", dst.display()))?;
    if let Err(e) = out.write_all(&bytes) {
        let _ = fs::remove_file(dst);
        return Err(format!("write {}: {e}", dst.display()));
    }
    Ok(dst.to_path_buf())
}

#[cfg(target_os = "linux")]
struct RoExt4MountGuard {
    mnt: PathBuf,
}

#[cfg(target_os = "linux")]
impl RoExt4MountGuard {
    fn mount(dev: &Path, mnt: &Path) -> Result<Self, String> {
        if let Ok(m) = fs::symlink_metadata(mnt) {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Err(format!(
                    "refusing non-directory or symlink mountpoint {}",
                    mnt.display()
                ));
            }
        } else {
            fs::create_dir_all(mnt)
                .map_err(|e| format!("create_dir_all {}: {e}", mnt.display()))?;
        }
        mount_ext4_ro(dev, mnt)?;
        Ok(Self {
            mnt: mnt.to_path_buf(),
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for RoExt4MountGuard {
    fn drop(&mut self) {
        if umount2_rcu_safe(&self.mnt, 0).is_err() {
            let _ = umount2_rcu_safe(&self.mnt, MNT_DETACH);
        }
    }
}

/// Atomically write `confirm-restore\n` into `<p4_mzd_boot_dir>/next-action` and set
/// `MZB1.next_action = BootMenu` on `boot1_path` so Stage 1 boots Stage 2 directly on the
/// Restore Factory confirmation screen.
pub(crate) fn arm_stage2_restore_handoff(
    boot1_path: &Path,
    allow_regular_boot1: bool,
    p4_mzd_boot_dir: &Path,
) -> Result<(), String> {
    // Verify valid MZB1 exists on boot1 BEFORE writing `p4:/mzd-boot/next-action` so an unarmed
    // or unreadable boot1 leaves zero orphan intent file on `p4`.
    if read_mzb1_from_boot1(boot1_path, allow_regular_boot1)?.is_none() {
        return Err(format!(
            "no valid MZB1 v2 control block found on {}",
            boot1_path.display()
        ));
    }
    let dir_meta = fs::symlink_metadata(p4_mzd_boot_dir)
        .map_err(|e| format!("stat {}: {e}", p4_mzd_boot_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(format!(
            "refusing non-directory or symlink {}",
            p4_mzd_boot_dir.display()
        ));
    }
    let dst = p4_mzd_boot_dir.join("next-action");
    if let Ok(m) = fs::symlink_metadata(&dst) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular target {}",
                dst.display()
            ));
        }
    }
    let tmp = p4_mzd_boot_dir.join(format!("next-action.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(b"confirm-restore\n")
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    }
    if let Err(e) = fs::rename(&tmp, &dst) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            dst.display()
        ));
    }
    if let Ok(dir_f) = File::open(p4_mzd_boot_dir) {
        let _ = dir_f.sync_all();
    }
    if let Err(e) = update_mzb1_atomic_on_boot1(boot1_path, allow_regular_boot1, |cur| {
        let mut next = cur.clone();
        next.next_action = Mzb1NextAction::BootMenu;
        next.last_stage1_rc = 0;
        Ok(next)
    }) {
        let _ = fs::remove_file(&dst);
        return Err(e);
    }
    sync_filesystems();
    Ok(())
}

pub(crate) fn resolve_p4_mzd_boot_dir(os_meta_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(mb_dir) = os_meta_path
        .and_then(Path::parent)
        .and_then(Path::parent)
        .filter(|d| {
            fs::symlink_metadata(d)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        })
    {
        return Some(mb_dir.to_path_buf());
    }
    let fallback = PathBuf::from(DEFAULT_P4_PERSIST_MZD_BOOT_DIR);
    fs::symlink_metadata(&fallback)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        .then_some(fallback)
}

pub(crate) struct TwoStageUninstallRequest<'a> {
    pub(crate) installed_name: &'a str,
    pub(crate) stock_toob: &'a Path,
    pub(crate) carrier_bin: &'a Path,
    pub(crate) stage2_overlay_override: Option<&'a Path>,
    pub(crate) os_meta_path: Option<&'a Path>,
    pub(crate) boot1_path: &'a Path,
    pub(crate) allow_regular_boot1: bool,
    pub(crate) scratch_dev: Option<&'a Path>,
}

fn stage_overlay_from_p3_or_override(
    override_path: Option<&Path>,
) -> Result<(PathBuf, bool), String> {
    if let Some(ov) = override_path {
        validate_stage2_overlay_file(ov)?;
        return Ok((ov.to_path_buf(), false));
    }
    #[cfg(target_os = "linux")]
    {
        let p3_dev = Path::new(P3_STAGE2_DEV);
        let mnt_dir = Path::new(P3_FACTORY_MOUNT_DIR);
        let ram_dst = Path::new(STAGE2_UNINSTALL_RAM_OVERLAY);
        let staged = {
            let _guard = RoExt4MountGuard::mount(p3_dev, mnt_dir)?;
            let src = find_stage2_overlay_in_dir(mnt_dir)?;
            stage_stage2_overlay_to_ram(&src, ram_dst)?
        };
        Ok((staged, true))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(
            "mounting /dev/mmcblk0p3 for stage2-overlay requires Linux (or pass --stage2-overlay <PATH>)"
                .to_string(),
        )
    }
}

pub(crate) fn execute_two_stage_uninstall(
    req: &TwoStageUninstallRequest<'_>,
    try_force_reboot: impl FnOnce() -> bool,
) -> Result<CmdResult, String> {
    if !Path::new("/dev/mmcblk0p4").exists() {
        return Err(
            "Refusing restore: Two-Stage /dev/mmcblk0p4 not present (legacy Split-TOOB retired)"
                .to_string(),
        );
    }
    if req.stock_toob.is_file() {
        let (overlay_path, cleanup_ram_file) =
            stage_overlay_from_p3_or_override(req.stage2_overlay_override)?;
        let args = build_uninstall_carrier_args(
            req.stock_toob,
            &overlay_path,
            req.installed_name,
            req.scratch_dev,
        );
        let spawn_res = Command::new(req.carrier_bin)
            .args(&args)
            .status()
            .map_err(|e| format!("spawn {}: {e}", req.carrier_bin.display()));
        if cleanup_ram_file {
            let _ = fs::remove_file(&overlay_path);
        }
        let status = spawn_res?;
        if !status.success() {
            return Err(format!(
                "carrier Stage 2 uninstall kexec failed with status {status}"
            ));
        }
        return Ok(CmdResult::ok("MENU_ACTION: uninstall_stock".to_string()));
    }

    let p4_mb_dir = resolve_p4_mzd_boot_dir(req.os_meta_path).ok_or_else(|| {
        "Refusing restore: no Stock TOOB snapshot for direct Stage 2 kexec and no mounted p4:/mzd-boot directory for Stage 1 MZB1 handoff"
            .to_string()
    })?;
    arm_stage2_restore_handoff(req.boot1_path, req.allow_regular_boot1, &p4_mb_dir)?;
    if try_force_reboot() {
        Ok(CmdResult::ok(
            "MENU_ACTION: uninstall_stock_stage2_reboot".to_string(),
        ))
    } else {
        Err("armed Stage 2 confirm-restore handoff but reboot command failed".to_string())
    }
}

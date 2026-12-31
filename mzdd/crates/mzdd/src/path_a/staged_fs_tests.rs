// SPDX-License-Identifier: GPL-3.0-or-later
//! Filesystem quarantine, magic, verification, promotion, and rollback unit tests for `ApplyStaged`.

use super::*;
use mzd_protocol::AckStatus;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) fn unique_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!("/tmp/mzd-s-{tag}-{}-{n}", std::process::id()))
}

pub(super) fn write_mock_ok_helper(path: &Path) {
    let sha = "a".repeat(64);
    let json_ok = format!(
        "{{\"status\":\"BUNDLE_VERIFY_OK\",\"schema\":1,\"board\":\"mazda-gen1\",\"name\":\"DemoOS\",\"version\":\"2.0.0\",\
         \"kernel\":{{\"path\":\"zImage\",\"bytes\":1024,\"sha256\":\"{sha}\"}},\
         \"dtb\":{{\"path\":\"board.dtb\",\"bytes\":512,\"sha256\":\"{sha}\"}},\
         \"initramfs\":{{\"path\":\"initramfs.cpio.zst\",\"bytes\":6,\"sha256\":\"{sha}\"}}}}"
    );
    std::fs::write(
        path,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"mzb1\" ]; then exit 0; fi\nprintf '%s\\n' '{json_ok}'\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

pub(super) fn setup_p4_src(p4: &Path, marker: &str) -> PathBuf {
    let src = p4.join(STAGED_UPDATE_SRC_REL);
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("cmu-boot.toml"), b"schema = 1\n").unwrap();
    std::fs::write(
        src.join("initramfs.cpio.zst"),
        [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00],
    )
    .unwrap();
    std::fs::write(src.join("marker.txt"), marker.as_bytes()).unwrap();
    src
}

#[test]
fn staged_update_initramfs_magic_validation() {
    assert_eq!(
        validate_extractable_initramfs_magic(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]).unwrap(),
        "zstd"
    );
    assert_eq!(
        validate_extractable_initramfs_magic(b"070701").unwrap(),
        "newc-cpio"
    );
    assert_eq!(
        validate_extractable_initramfs_magic(b"070702").unwrap(),
        "newc-cpio"
    );
    assert!(validate_extractable_initramfs_magic(&[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00]).is_err());
    assert!(validate_extractable_initramfs_magic(&[0x02, 0x21, 0x4C, 0x18, 0x00, 0x00]).is_err());
    assert!(validate_extractable_initramfs_magic(b"").is_err());
    assert!(validate_extractable_initramfs_magic(b"07070").is_err());
    assert!(validate_extractable_initramfs_magic(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]).is_err());
}

#[test]
fn staged_update_quarantine_rejects_missing_and_symlink_ancestors() {
    let base = unique_dir("quarantine-symlinks");
    let p4 = base.join("p4");
    let persist_mzd = p4.join("mzd-boot/persist/mzd");
    let src = p4.join(STAGED_UPDATE_SRC_REL);
    let verifying = p4.join(STAGED_UPDATE_VERIFYING_REL);
    std::fs::create_dir_all(&persist_mzd).unwrap();

    // Missing source & missing cmu-boot.toml fail closed.
    assert_eq!(
        quarantine_staged_update_atomic(&p4).unwrap_err().status,
        AckStatus::BadRequest
    );
    std::fs::create_dir_all(&src).unwrap();
    let no_manifest = quarantine_staged_update_atomic(&p4).unwrap_err();
    assert_eq!(no_manifest.status, AckStatus::BadRequest);
    assert!(no_manifest.detail.contains("cmu-boot.toml"));

    // Symlink source rejected fail-closed.
    let outside = base.join("outside-src");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("cmu-boot.toml"), b"schema = 1\n").unwrap();
    std::fs::remove_dir_all(&src).unwrap();
    std::os::unix::fs::symlink(&outside, &src).unwrap();
    assert_eq!(
        quarantine_staged_update_atomic(&p4).unwrap_err().status,
        AckStatus::BadRequest
    );
    std::fs::remove_file(&src).unwrap();

    // Symlink ancestor (`persist/mzd`) rejected fail-closed before touching anything.
    std::fs::remove_dir_all(&persist_mzd).unwrap();
    std::os::unix::fs::symlink(&outside, &persist_mzd).unwrap();
    assert_eq!(
        quarantine_staged_update_atomic(&p4).unwrap_err().status,
        AckStatus::BadRequest
    );
    std::fs::remove_file(&persist_mzd).unwrap();
    std::fs::create_dir_all(&persist_mzd).unwrap();

    // Symlink stale `.verifying` rejected fail-closed.
    setup_p4_src(&p4, "v2");
    std::os::unix::fs::symlink(&outside, &verifying).unwrap();
    assert_eq!(
        quarantine_staged_update_atomic(&p4).unwrap_err().status,
        AckStatus::BadRequest
    );
    assert!(src.join("marker.txt").is_file());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn staged_update_quarantine_and_promote_replace_stale_dirs_and_reject_symlink_dst() {
    let base = unique_dir("quarantine-promote");
    let p4 = base.join("p4");
    let src = setup_p4_src(&p4, "v2");
    let verifying = p4.join(STAGED_UPDATE_VERIFYING_REL);
    let dst = p4.join(STAGED_UPDATE_DST_REL);

    // Stale non-symlink `.verifying` is cleaned and `src` is moved out of Guest space atomically.
    std::fs::create_dir_all(&verifying).unwrap();
    std::fs::write(verifying.join("leftover.txt"), b"junk").unwrap();
    let q = quarantine_staged_update_atomic(&p4).unwrap();
    assert_eq!(q.verifying_dir, verifying);
    assert_eq!(q.bundle_dir, verifying);
    assert!(
        !src.exists(),
        "quarantine must move tree out of Guest space"
    );
    assert!(!verifying.join("leftover.txt").exists());
    assert_eq!(
        std::fs::read_to_string(verifying.join("marker.txt")).unwrap(),
        "v2"
    );

    // Symlink destination rejected fail-closed without touching outside target.
    let outside_dst = base.join("outside-dst");
    std::fs::create_dir_all(&outside_dst).unwrap();
    std::fs::write(outside_dst.join("precious.txt"), b"keep").unwrap();
    std::os::unix::fs::symlink(&outside_dst, &dst).unwrap();
    assert_eq!(
        promote_quarantined_staged_update_atomic(&p4, &q.verifying_dir)
            .unwrap_err()
            .status,
        AckStatus::BadRequest
    );
    assert!(outside_dst.join("precious.txt").is_file());
    std::fs::remove_file(&dst).unwrap();

    // Stale non-symlink destination replaced cleanly; `<src>/boot/cmu-boot.toml` supported too.
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(dst.join("stale.txt"), b"old").unwrap();
    assert_eq!(
        promote_quarantined_staged_update_atomic(&p4, &q.verifying_dir).unwrap(),
        dst
    );
    assert!(!verifying.exists());
    assert!(!dst.join("stale.txt").exists());
    assert_eq!(
        std::fs::read_to_string(dst.join("marker.txt")).unwrap(),
        "v2"
    );

    let src_boot = src.join("boot");
    std::fs::create_dir_all(&src_boot).unwrap();
    std::fs::write(src_boot.join("cmu-boot.toml"), b"schema = 1\n").unwrap();
    let q_boot = quarantine_staged_update_atomic(&p4).unwrap();
    assert_eq!(q_boot.bundle_dir, verifying.join("boot"));
    assert_eq!(
        promote_quarantined_staged_update_atomic(&p4, &q_boot.verifying_dir).unwrap(),
        dst
    );
    assert!(dst.join("boot/cmu-boot.toml").is_file());

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn staged_update_verify_bundle_and_initramfs_guards() {
    let base = unique_dir("verify-guards");
    let vdir = base.join("verify-bundle");
    std::fs::create_dir_all(&vdir).unwrap();
    std::fs::write(vdir.join("cmu-boot.toml"), b"schema = 1\n").unwrap();
    std::fs::write(
        vdir.join("initramfs.cpio.zst"),
        [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00],
    )
    .unwrap();
    let mock_ok = base.join("mock-mzd-boot-ok");
    write_mock_ok_helper(&mock_ok);
    let cancel = StagedCancelControl::new();
    let timeout = Duration::from_secs(5);

    let verified = verify_staged_bundle_dir_cancellable(&mock_ok, &vdir, &cancel, timeout).unwrap();
    assert_eq!(verified.info.name, "DemoOS");
    assert_eq!(
        verified.initramfs_rel_path.as_deref(),
        Some("initramfs.cpio.zst")
    );

    // Raw SVR4 newc CPIO accepted; gzip rejected; symlink rejected; non-zero exit surfaces stderr.
    std::fs::write(vdir.join("initramfs.cpio.zst"), b"070701").unwrap();
    assert!(verify_staged_bundle_dir_cancellable(&mock_ok, &vdir, &cancel, timeout).is_ok());

    std::fs::write(
        vdir.join("initramfs.cpio.zst"),
        [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00],
    )
    .unwrap();
    let err_gz =
        verify_staged_bundle_dir_cancellable(&mock_ok, &vdir, &cancel, timeout).unwrap_err();
    assert_eq!(err_gz.status, AckStatus::BadRequest);
    assert!(err_gz.detail.contains("gzip"));

    let ext_initrd = base.join("ext-initrd.zst");
    std::fs::write(&ext_initrd, [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00]).unwrap();
    std::fs::remove_file(vdir.join("initramfs.cpio.zst")).unwrap();
    std::os::unix::fs::symlink(&ext_initrd, vdir.join("initramfs.cpio.zst")).unwrap();
    assert_eq!(
        verify_staged_bundle_dir_cancellable(&mock_ok, &vdir, &cancel, timeout)
            .unwrap_err()
            .status,
        AckStatus::BadRequest
    );

    let mock_fail = base.join("mock-mzd-boot-fail");
    std::fs::write(
        &mock_fail,
        "#!/bin/sh\necho 'sha256 mismatch on zImage' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&mock_fail, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err_fail =
        verify_staged_bundle_dir_cancellable(&mock_fail, &vdir, &cancel, timeout).unwrap_err();
    assert_eq!(err_fail.status, AckStatus::BadRequest);
    assert!(err_fail.detail.contains("sha256 mismatch on zImage"));

    assert_eq!(
        verify_staged_bundle_dir_cancellable(&base.join("no-such-bin"), &vdir, &cancel, timeout)
            .unwrap_err()
            .status,
        AckStatus::Unsupported
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn staged_update_commit_rolls_back_next_action_and_dir_on_syncfs_mzb1_and_preemption() {
    let base = unique_dir("rollback");
    let p4 = base.join("p4");
    let src = p4.join(STAGED_UPDATE_SRC_REL);
    let dst = p4.join(STAGED_UPDATE_DST_REL);
    let next_action = p4.join("mzd-boot/next-action");

    // 1. syncfs failure unlinks next-action AND restores staged-update back to src for retry.
    setup_p4_src(&p4, "syncfs-retry");
    let q1 = quarantine_staged_update_atomic(&p4).unwrap();
    let mut arm_called = false;
    let err_sync = commit_verified_staged_update_with(
        &p4,
        &q1.verifying_dir,
        |_| Err(std::io::Error::other("simulated syncfs EIO")),
        || {
            arm_called = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(err_sync.status, AckStatus::Unsupported);
    assert!(!arm_called, "MZB1 must never arm after syncfs failure");
    assert!(!next_action.exists(), "next-action must be unlinked");
    assert!(!dst.exists(), "staged-update must not remain stranded");
    assert_eq!(
        std::fs::read_to_string(src.join("marker.txt")).unwrap(),
        "syncfs-retry"
    );

    // 2. MZB1 arming failure unlinks next-action AND restores staged-update back to src.
    let q2 = quarantine_staged_update_atomic(&p4).unwrap();
    let err_mzb1 = commit_verified_staged_update_with(
        &p4,
        &q2.verifying_dir,
        |_| Ok(()),
        || Err("boot1 write error".to_owned()),
    )
    .unwrap_err();
    assert_eq!(err_mzb1.status, AckStatus::Unsupported);
    assert!(!next_action.exists(), "next-action must be unlinked");
    assert!(!dst.exists(), "staged-update must be restored to src");
    assert_eq!(
        std::fs::read_to_string(src.join("marker.txt")).unwrap(),
        "syncfs-retry"
    );

    // 3. Post-commit preemption rollback disarms MZB1, unlinks next-action, and restores src.
    let q3 = quarantine_staged_update_atomic(&p4).unwrap();
    let promoted =
        commit_verified_staged_update_with(&p4, &q3.verifying_dir, |_| Ok(()), || Ok(()))
            .expect("commit succeeds");
    assert!(next_action.is_file());
    assert!(promoted.is_dir());
    let mut disarmed = false;
    rollback_committed_staged_update_with(
        &p4,
        &promoted,
        || {
            disarmed = true;
            Ok(())
        },
        |_| Ok(()),
    );
    assert!(disarmed, "MZB1 disarm must execute on post-commit rollback");
    assert!(!next_action.exists());
    assert!(!dst.exists());
    assert_eq!(
        std::fs::read_to_string(src.join("marker.txt")).unwrap(),
        "syncfs-retry"
    );

    // 4. If Guest already wrote a fresh src during rollback, do NOT clobber it.
    let q4 = quarantine_staged_update_atomic(&p4).unwrap();
    setup_p4_src(&p4, "fresh-upload");
    restore_staged_update_dir_to_src(&p4, &q4.verifying_dir);
    assert!(!q4.verifying_dir.exists());
    assert_eq!(
        std::fs::read_to_string(src.join("marker.txt")).unwrap(),
        "fresh-upload"
    );

    let _ = std::fs::remove_dir_all(&base);
}

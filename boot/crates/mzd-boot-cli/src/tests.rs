// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `mzd-boot` CLI subcommands.

#![forbid(unsafe_code)]

use crate::bundle_kexec::run_verify_bundle;
use crate::menu_args::parse_menu_args;
use crate::menu_cmd::{
    build_live_menu_state_with_env, resolve_menu_context_with_p4,
    resolve_usb_stock_toob_fallback_dst, should_cancel_exit_to_stock,
};
use crate::mzb1_cmd::persist_default_os_to_mzb1;
use crate::uninstall_handoff::{
    arm_stage2_restore_handoff, build_uninstall_carrier_args, find_stage2_overlay_in_dir,
    plan_p4_remount_from_proc_mounts, resolve_p4_mzd_boot_dir, stage_stage2_overlay_to_ram,
    validate_stage2_overlay_file, P4RemountPlan,
};
use crate::{run, EXIT_DEFERRED_ON_REVERSE, POST_SWITCH_ROOT_STOCK_TOOB_PATH};
use mzd_boot_kexec::fdt::FDT_MAGIC;
use mzd_boot_kexec::sha256::Sha256;
use mzd_boot_kexec::toob::{TOOB_MAGIC, TOOB_SECTOR_SIZE};
use mzd_boot_kexec::zimage::ARM_ZIMAGE_MAGIC_LE;
use mzd_boot_layout::mzb1::{Mzb1ControlBlock, Mzb1NextAction};
use mzd_boot_layout::mzb1_io::{read_mzb1_from_boot1, write_mzb1_atomic_to_boot1};
use mzd_boot_layout::os_meta::{save_os_meta_atomic, DefaultOs, OsMeta};
use mzd_boot_menu::state::{DefaultOsChoice, InitialScreen, Screen};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn s(items: &[&str]) -> Vec<String> {
    items.iter().map(|v| (*v).to_string()).collect()
}

fn mktemp(tag: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("mzd-boot-cli-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn minimal_zimage(fill: u8) -> Vec<u8> {
    let mut z = vec![fill; 4096];
    z[0x24..0x28].copy_from_slice(&ARM_ZIMAGE_MAGIC_LE);
    z[0x28..0x2c].copy_from_slice(&0u32.to_le_bytes());
    let zlen = z.len() as u32;
    z[0x2c..0x30].copy_from_slice(&zlen.to_le_bytes());
    z
}

fn minimal_dtb() -> Vec<u8> {
    let strings = b"bootargs\0";
    let mut st = Vec::new();
    st.extend_from_slice(&1u32.to_be_bytes());
    st.extend_from_slice(&[0u8; 4]);
    st.extend_from_slice(&1u32.to_be_bytes());
    st.extend_from_slice(b"chosen\0\0");
    let ba = b"console=ttymxc1,115200\0";
    st.extend_from_slice(&3u32.to_be_bytes());
    st.extend_from_slice(&(ba.len() as u32).to_be_bytes());
    st.extend_from_slice(&0u32.to_be_bytes());
    st.extend_from_slice(ba);
    st.resize(st.len() + (4 - (ba.len() % 4)) % 4, 0);
    st.extend_from_slice(&2u32.to_be_bytes());
    st.extend_from_slice(&2u32.to_be_bytes());
    st.extend_from_slice(&9u32.to_be_bytes());
    let off_rsv = 48usize;
    let off_struct = off_rsv + 16;
    let off_strings = off_struct + st.len();
    let totalsize = (off_strings + strings.len() + 3) & !3;
    let mut out = Vec::with_capacity(totalsize);
    out.extend_from_slice(&FDT_MAGIC);
    out.extend_from_slice(&(totalsize as u32).to_be_bytes());
    out.extend_from_slice(&(off_struct as u32).to_be_bytes());
    out.extend_from_slice(&(off_strings as u32).to_be_bytes());
    out.extend_from_slice(&(off_rsv as u32).to_be_bytes());
    out.extend_from_slice(&17u32.to_be_bytes());
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_be_bytes());
    out.extend_from_slice(&(st.len() as u32).to_be_bytes());
    out.resize(off_rsv, 0);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&st);
    out.extend_from_slice(strings);
    out.resize(totalsize, 0);
    out
}

#[test]
fn cli_plan_succeeds_for_na_4a_eu_and_json() {
    for region in ["na", "4a", "eu"] {
        let res = run(&s(&["mzd-boot", "plan", "--region", region])).expect("plan ok");
        assert!(res.output.contains("DRY-RUN PLAN"));
        assert!(res.output.contains("BIT-IDENTICAL"));

        let jres = run(&s(&["mzd-boot", "plan", "--region", region, "--json"])).expect("json ok");
        assert!(jres.output.contains("\"mode\": \"dry_run\""));
        assert!(jres.output.contains("\"untouched\": true"));
    }
}

#[test]
fn cli_verify_revert_succeeds_and_overflow_fails_closed() {
    let res = run(&s(&["mzd-boot", "verify-revert", "--region", "eu"])).expect("revert ok");
    assert!(res.output.contains("REVERT_VERIFY_OK"));

    let err = run(&s(&["mzd-boot", "plan", "--used-mib", "2800"]))
        .err()
        .unwrap();
    assert!(err.contains("insufficient eMMC slack"));
}

#[test]
fn cli_live_usb_dry_run_and_reverse_exit_13() {
    let dir = mktemp("liveusb");
    fs::create_dir_all(dir.join("boot")).unwrap();
    let z = minimal_zimage(0x42);
    let d = minimal_dtb();
    let k_sha = Sha256::hash_bytes(&z);
    let d_sha = Sha256::hash_bytes(&d);
    fs::write(dir.join("boot/zImage"), &z).unwrap();
    fs::write(dir.join("boot/cmu.dtb"), &d).unwrap();
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Greenlight Dev\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n\
             [safety]\ndefer_on_reverse = true\nescape_hatch = \"hold-back\"\n"
        ),
    )
    .unwrap();
    let cmdline = dir.join("cmdline");
    fs::write(&cmdline, "console=ttymxc1,115200\n").unwrap();
    let rev = dir.join("rev");
    fs::write(&rev, "0\n").unwrap();

    let res = run(&s(&[
        "mzd-boot",
        "live-usb-boot",
        "--usb-dir",
        dir.to_str().unwrap(),
        "--cmdline-file",
        cmdline.to_str().unwrap(),
        "--reverse-gpio",
        rev.to_str().unwrap(),
        "--reverse-active-high",
        "--no-evdev",
        "--dry-run",
        "--json",
    ]))
    .expect("dry-run ok");
    assert_eq!(res.code, ExitCode::SUCCESS);
    assert!(res.output.contains("LIVE_USB_DRY_RUN_OK"));

    // Reverse = 1 (active-HIGH) => exit code 13!
    fs::write(&rev, "1\n").unwrap();
    let rev_res = run(&s(&[
        "mzd-boot",
        "live-usb-boot",
        "--usb-dir",
        dir.to_str().unwrap(),
        "--cmdline-file",
        cmdline.to_str().unwrap(),
        "--reverse-gpio",
        rev.to_str().unwrap(),
        "--reverse-active-high",
        "--no-evdev",
        "--dry-run",
    ]))
    .expect("reverse defer ok");
    assert_eq!(rev_res.code, ExitCode::from(EXIT_DEFERRED_ON_REVERSE));
    assert!(rev_res.output.contains("LIVE_USB_DEFERRED_ON_REVERSE"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_reboot_stock_dry_run_and_preflight_fail_closed() {
    let dir = mktemp("stock");
    let mut toob = vec![0u8; 2 * TOOB_SECTOR_SIZE];
    toob[0..4].copy_from_slice(&TOOB_MAGIC.to_le_bytes());
    toob[4..8].copy_from_slice(&1u32.to_le_bytes());
    let mut z = vec![0u8; 64];
    z[0x24..0x28].copy_from_slice(&ARM_ZIMAGE_MAGIC_LE);
    toob[0x40..0x44].copy_from_slice(&0u32.to_le_bytes());
    toob[0x44..0x48].copy_from_slice(&20u32.to_le_bytes());
    toob[0x48..0x4c].copy_from_slice(&64u32.to_le_bytes());
    toob[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes());
    toob[0x50..0x54].copy_from_slice(&1u32.to_le_bytes());
    toob[512..512 + 64].copy_from_slice(&z);
    let toob_path = dir.join("ffx00-stock.bin");
    fs::write(&toob_path, &toob).unwrap();

    let res = run(&s(&[
        "mzd-boot",
        "reboot-stock",
        "--stock-toob",
        toob_path.to_str().unwrap(),
        "--dry-run",
    ]))
    .expect("reboot-stock dry-run ok");
    assert!(res.output.contains("REBOOT_STOCK_DRY_RUN_OK"));

    // Unrecognized SPI-NOR dumps must fail closed!
    let m0 = dir.join("m0");
    let m2 = dir.join("m2");
    let m3 = dir.join("m3");
    fs::write(&m0, [0xAAu8; 1024]).unwrap();
    fs::write(&m2, [0xBBu8; 1024]).unwrap();
    fs::write(&m3, [0xCCu8; 1024]).unwrap();
    let err = run(&s(&[
        "mzd-boot",
        "preflight",
        "--mtd0",
        m0.to_str().unwrap(),
        "--mtd2",
        m2.to_str().unwrap(),
        "--mtd3",
        m3.to_str().unwrap(),
    ]))
    .err()
    .unwrap();
    assert!(err.contains("unrecognized SPI-NOR hash"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_verify_bundle_valid_optional_initramfs_and_kexec_module() {
    let dir = mktemp("verify-bundle-ok");
    fs::create_dir_all(dir.join("boot")).unwrap();

    let z = minimal_zimage(0x5A);
    let d = minimal_dtb();
    let initrd = b"070701minimal-custom-os-initramfsTRAILER!!!\0";
    let k_sha = Sha256::hash_bytes(&z);
    let d_sha = Sha256::hash_bytes(&d);
    let i_sha = Sha256::hash_bytes(initrd);
    fs::write(dir.join("boot/zImage"), &z).unwrap();
    fs::write(dir.join("boot/cmu.dtb"), &d).unwrap();
    fs::write(dir.join("boot/initramfs.cpio"), initrd).unwrap();

    // 1. OS-agnostic bundle WITH initramfs passes human + JSON
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Custom Minimal Linux\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\ninitramfs = \"boot/initramfs.cpio\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\ninitramfs = \"{i_sha}\"\n\
             [safety]\nmax_unsettled_boots = 2\ndefer_on_reverse = true\nescape_hatch = \"hold-back\"\n"
        ),
    )
    .unwrap();
    let dir_s = dir.to_str().unwrap();

    let res = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s])).expect("human ok");
    assert!(res.output.contains("BUNDLE_VERIFY_OK"));
    assert!(res.output.contains("Custom Minimal Linux"));
    assert!(res.output.contains("boot/initramfs.cpio"));

    let jres = run(&s(&[
        "mzd-boot",
        "verify-bundle",
        "--boot-dir",
        dir_s,
        "--json",
    ]))
    .expect("json ok");
    assert!(jres.output.contains("\"status\": \"BUNDLE_VERIFY_OK\""));
    assert!(jres.output.contains(&format!("\"sha256\": \"{i_sha}\"")));

    // 2. Kernel-only bundle (omitted initramfs) passes cleanly
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Kernel-Only OS\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let k_only = run(&s(&[
        "mzd-boot",
        "verify-bundle",
        "--boot-dir",
        dir_s,
        "--json",
    ]))
    .expect("kernel-only ok");
    assert!(k_only.output.contains("\"initramfs\": null"));

    // 3. Optional kexec_module verified when present and rejected on tamper/unpaired
    let kmod = b"\x7fELFmock-kexec-module";
    let km_sha = Sha256::hash_bytes(kmod);
    fs::write(dir.join("boot/oc_kexec_jump.ko"), kmod).unwrap();
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Carrier Bundle\"\nboard = \"mazda-gen1-imx6q\"\n\
             kexec_module = \"boot/oc_kexec_jump.ko\"\nkernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkexec_module = \"{km_sha}\"\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let km_ok = run(&s(&[
        "mzd-boot",
        "verify-bundle",
        "--boot-dir",
        dir_s,
        "--json",
    ]))
    .expect("kexec_module ok");
    assert!(km_ok.output.contains(&format!("\"sha256\": \"{km_sha}\"")));

    fs::write(dir.join("boot/oc_kexec_jump.ko"), b"\x7fELFtampered").unwrap();
    let km_err = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s]))
        .err()
        .expect("tampered kexec_module must fail");
    assert!(km_err.contains("kexec_module SHA-256 mismatch"));

    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Unpaired Module\"\nboard = \"mazda-gen1-imx6q\"\n\
             kexec_module = \"boot/oc_kexec_jump.ko\"\nkernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let km_unpaired = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s]))
        .err()
        .expect("unpaired kexec_module must fail");
    assert!(km_unpaired.contains("kexec_module"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_verify_bundle_fail_closed_on_tamper_bad_magic_and_symlink() {
    let dir = mktemp("verify-bundle-err");
    fs::create_dir_all(dir.join("boot")).unwrap();
    let z = minimal_zimage(0x5A);
    let d = minimal_dtb();
    let k_sha = Sha256::hash_bytes(&z);
    let d_sha = Sha256::hash_bytes(&d);
    fs::write(dir.join("boot/cmu.dtb"), &d).unwrap();
    let dir_s = dir.to_str().unwrap();

    // 1. Tampered kernel fails closed on SHA-256 mismatch
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Kernel-Only OS\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let mut bad_z = z.clone();
    bad_z[128] ^= 0xFF;
    fs::write(dir.join("boot/zImage"), &bad_z).unwrap();
    let err = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s]))
        .err()
        .expect("tampered kernel must fail");
    assert!(err.contains("SHA-256 mismatch"));

    // 2. Bad ARM zImage magic (even with matching SHA-256!) fails closed
    let mut bad_magic = vec![0x00u8; 4096];
    bad_magic[0] = 0xAA;
    let bad_m_sha = Sha256::hash_bytes(&bad_magic);
    fs::write(dir.join("boot/zImage"), &bad_magic).unwrap();
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Bad Magic\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{bad_m_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let err_magic = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s]))
        .err()
        .expect("bad zImage magic must fail");
    assert!(err_magic.contains("zImage"));

    // 3. Symlinked payload rejected fail-closed
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        fs::write(dir.join("real-zImage"), &z).unwrap();
        fs::remove_file(dir.join("boot/zImage")).unwrap();
        symlink(dir.join("real-zImage"), dir.join("boot/zImage")).unwrap();
        fs::write(
            dir.join("cmu-boot.toml"),
            format!(
                "schema = 1\nname = \"Symlink Test\"\nboard = \"mazda-gen1-imx6q\"\n\
                 kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
                 [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
            ),
        )
        .unwrap();
        let err_sym = run(&s(&["mzd-boot", "verify-bundle", "--boot-dir", dir_s]))
            .err()
            .expect("symlinked kernel must fail");
        assert!(err_sym.contains("symlink"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_menu_dump_png_all_screens_and_usb_prompt_contract() {
    let dir = mktemp("menu-cli");
    fs::create_dir_all(dir.join("boot")).unwrap();
    let z = minimal_zimage(0x00);
    let dtb = minimal_dtb();
    let k_sha = Sha256::hash_bytes(&z);
    let d_sha = Sha256::hash_bytes(&dtb);
    fs::write(dir.join("boot/zImage"), &z).unwrap();
    fs::write(dir.join("boot/cmu.dtb"), &dtb).unwrap();
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();

    let dir_s = dir.to_str().unwrap();
    let vb = run(&s(&[
        "mzd-boot",
        "verify-bundle",
        "--boot-dir",
        dir_s,
        "--json",
    ]))
    .expect("verify-bundle with omitted name");
    assert!(vb.output.contains("\"name\": \"<unnamed>\""));
    assert!(vb.output.contains("\"version\": null"));
    assert!(vb.output.contains("\"display_name\": \"<unnamed>\""));

    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Greenlight\"\nversion = \"0.5.0\"\nboard = \"mazda-gen1-imx6q\"\n\
             kernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\n\
             [sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\n"
        ),
    )
    .unwrap();
    let vb2 = run(&s(&[
        "mzd-boot",
        "verify-bundle",
        "--boot-dir",
        dir_s,
        "--json",
    ]))
    .expect("verify-bundle with name + version");
    assert!(vb2.output.contains("\"name\": \"Greenlight\""));
    assert!(vb2.output.contains("\"version\": \"0.5.0\""));
    assert!(vb2
        .output
        .contains("\"display_name\": \"Greenlight 0.5.0\""));

    for screen in [
        "main",
        "recovery",
        "usb",
        "confirm-uninstall",
        "confirm-install",
        "popup",
        "first-install",
        "installing",
        "uninstalling",
    ] {
        let png = dir.join(format!("{screen}.png"));
        let res = run(&s(&[
            "mzd-boot",
            "menu",
            "--dump-png",
            png.to_str().unwrap(),
            "--screen",
            screen,
            "--installed-name",
            "Greenlight",
            "--usb-name",
            "MyOS",
        ]))
        .expect("dump-png");
        assert_eq!(res.code, ExitCode::SUCCESS);
        let raw = fs::read(&png).unwrap();
        assert!(raw.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));
        assert_eq!(&raw[16..20], &800u32.to_be_bytes());
        assert_eq!(&raw[20..24], &480u32.to_be_bytes());
    }

    let pop_png = dir.join("usb-prompt.png");
    let pop_res = run(&s(&[
        "mzd-boot",
        "usb-prompt",
        "--bundle-dir",
        dir_s,
        "--dump-png",
        pop_png.to_str().unwrap(),
        "--installed-name",
        "Greenlight",
        "--allow-install",
    ]))
    .expect("usb-prompt dump-png");
    assert_eq!(pop_res.code, ExitCode::SUCCESS);
    assert!(fs::read(&pop_png).unwrap().len() > 1000);

    assert!(run(&s(&["mzd-boot", "usb-prompt", "--bundle-dir", dir_s])).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_os_meta_menu_rendering_and_retired_boot_state_fail_closed() {
    let dir = mktemp("os-meta-cli");
    let meta_path = dir.join("meta.toml");
    let meta = OsMeta {
        id: Some("greenlight".to_string()),
        name: "Greenlight".to_string(),
        version: Some("0.4.0".to_string()),
        rootfs_tar_sha256: Some("c".repeat(64)),
        mzd_boot_version: Some("0.5.0".to_string()),
    };
    save_os_meta_atomic(&meta_path, &meta).unwrap();
    let meta_s = meta_path.to_str().unwrap();

    let bs_err = run(&s(&["mzd-boot", "boot-state", "show", "--state", meta_s]))
        .err()
        .expect("retired boot-state subcommand must fail");
    assert!(bs_err.contains("retired"));

    let flag_err = run(&s(&["mzd-boot", "menu", "--boot-state", meta_s]))
        .err()
        .expect("retired --boot-state flag must fail");
    assert!(flag_err.contains("retired"));

    let png = dir.join("from-os-meta.png");
    let png_res = run(&s(&[
        "mzd-boot",
        "menu",
        "--os-meta",
        meta_s,
        "--scratch-ready",
        "usb",
        "--dump-png",
        png.to_str().unwrap(),
        "--screen",
        "confirm-uninstall",
    ]))
    .expect("menu dump-png from os-meta");
    assert_eq!(png_res.code, ExitCode::SUCCESS);
    assert!(fs::read(&png).unwrap().len() > 1000);

    let png_diff = dir.join("confirm-install-diff.png");
    let diff_res = run(&s(&[
        "mzd-boot",
        "menu",
        "--os-meta",
        meta_s,
        "--usb-name",
        "MyOS",
        "--usb-version",
        "1.0",
        "--installed-boot-sha256",
        &"a".repeat(64),
        "--usb-boot-sha256",
        &"b".repeat(64),
        "--usb-boot-version",
        "0.5.0",
        "--dump-png",
        png_diff.to_str().unwrap(),
        "--screen",
        "confirm-install",
        "--focus",
        "1",
    ]))
    .expect("menu dump-png confirm-install diff");
    assert_eq!(diff_res.code, ExitCode::SUCCESS);
    let diff_bytes = fs::read(&png_diff).unwrap();
    assert!(diff_bytes.len() > 1000);

    let png_first = dir.join("confirm-install-first.png");
    let first_res = run(&s(&[
        "mzd-boot",
        "menu",
        "--first-install",
        "--usb-name",
        "Greenlight",
        "--usb-version",
        "0.5.0",
        "--dump-png",
        png_first.to_str().unwrap(),
        "--screen",
        "confirm-install",
    ]))
    .expect("menu dump-png confirm-install first");
    assert_eq!(first_res.code, ExitCode::SUCCESS);
    let first_bytes = fs::read(&png_first).unwrap();
    assert!(first_bytes.len() > 1000);
    assert_ne!(diff_bytes, first_bytes);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uninstall_carrier_args_always_route_two_stage_path_a_uninstall() {
    let stock = Path::new("/run/mzd-boot/ffx00-stock.bin");
    let ov = Path::new("/run/mzd-boot/stage2-overlay-uninstall.bin");
    let scratch = Path::new("/dev/sda1");

    let pa = build_uninstall_carrier_args(stock, ov, "Greenlight 0.5.0", Some(scratch));
    assert!(pa.windows(2).any(|w| w
        == [
            "--stage2-overlay",
            "/run/mzd-boot/stage2-overlay-uninstall.bin"
        ]));
    assert!(pa
        .windows(2)
        .any(|w| w == ["--stage2-action", "path-a-uninstall"]));
    assert!(pa.windows(2).any(|w| w == ["--scratch-dev", "/dev/sda1"]));
    assert!(!pa.iter().any(|a| a == "--option-a2-bin"));
    assert!(!pa.iter().any(|a| a == "--flash-helper-action"));
    assert!(!pa.iter().any(|a| a == "--restore-erased-fill"));
}

#[test]
fn menu_args_retires_option_a2_bin_and_accepts_stage2_overlay() {
    let err = parse_menu_args(&s(&["--option-a2-bin", "/bin/option-a2-ffx00"]))
        .err()
        .expect("--option-a2-bin must fail closed");
    assert!(err.contains("retired"), "got: {err}");
    assert!(err.contains("--stage2-overlay"), "got: {err}");

    let parsed = parse_menu_args(&s(&[
        "--stage2-overlay",
        "/mnt/p3/mzd-boot/factory/stage2-overlay.cpio.gz",
    ]))
    .expect("--stage2-overlay must parse cleanly");
    assert_eq!(
        parsed.storage.stage2_overlay.as_deref(),
        Some(Path::new("/mnt/p3/mzd-boot/factory/stage2-overlay.cpio.gz"))
    );
}

#[test]
fn stage2_overlay_discovery_ram_staging_and_mzb1_restore_handoff() {
    let dir = mktemp("stage2-uninstall-handoff");
    let factory_dir = dir.join("p3/mzd-boot/factory");
    fs::create_dir_all(&factory_dir).unwrap();

    // 1. Missing overlay fails closed.
    assert!(find_stage2_overlay_in_dir(&dir.join("p3")).is_err());

    // 2. Bad magic or undersized overlay fails closed.
    let gz_ov = factory_dir.join("stage2-overlay.cpio.gz");
    fs::write(&gz_ov, b"NOT_GZIP_OR_CPIO_123456").unwrap();
    assert!(validate_stage2_overlay_file(&gz_ov).is_err());
    assert!(find_stage2_overlay_in_dir(&dir.join("p3")).is_err());

    // 3. Valid gzipped overlay is discovered and staged to RAM without following symlinks.
    let mut valid_gz = vec![0x1f, 0x8b, 0x08, 0x00];
    valid_gz.extend_from_slice(&[0x5Au8; 64]);
    fs::write(&gz_ov, &valid_gz).unwrap();
    assert_eq!(find_stage2_overlay_in_dir(&dir.join("p3")).unwrap(), gz_ov);

    let ram_dst = dir.join("run/stage2-overlay-uninstall.bin");
    let staged = stage_stage2_overlay_to_ram(&gz_ov, &ram_dst).unwrap();
    assert_eq!(staged, ram_dst);
    assert_eq!(fs::read(&ram_dst).unwrap(), valid_gz);

    // Symlink at RAM destination or source MUST fail closed.
    let decoy = dir.join("outside.bin");
    fs::write(&decoy, b"keep-me").unwrap();
    let sym_dst = dir.join("run/sym-dst.bin");
    std::os::unix::fs::symlink(&decoy, &sym_dst).unwrap();
    assert!(stage_stage2_overlay_to_ram(&gz_ov, &sym_dst).is_err());
    assert_eq!(fs::read(&decoy).unwrap(), b"keep-me");

    // 4. Uncompressed SVR4 newc `.cpio` fallback works when `.cpio.gz` is absent.
    fs::remove_file(&gz_ov).unwrap();
    let raw_ov = factory_dir.join("stage2-overlay.cpio");
    let mut valid_newc = b"070701".to_vec();
    valid_newc.extend_from_slice(&[b'0'; 64]);
    fs::write(&raw_ov, &valid_newc).unwrap();
    assert_eq!(find_stage2_overlay_in_dir(&dir.join("p3")).unwrap(), raw_ov);

    // 5. Fallback MZB1 + p4:/mzd-boot/next-action = confirm-restore handoff (zero Stock TOOB).
    let p4_mb = dir.join("p4/mzd-boot");
    let p4_os = p4_mb.join("os");
    fs::create_dir_all(&p4_os).unwrap();
    let meta_path = p4_os.join("meta.toml");
    fs::write(&meta_path, "schema = 1\nname = \"Greenlight\"\n").unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&meta_path)),
        Some(p4_mb.clone())
    );

    let boot1 = dir.join("boot1.img");
    fs::write(&boot1, vec![0u8; 4 * 1024 * 1024]).unwrap();
    // Blank boot1 (no MZB1) MUST fail closed BEFORE writing `next-action`.
    assert!(arm_stage2_restore_handoff(&boot1, true, &p4_mb).is_err());
    assert!(!p4_mb.join("next-action").exists());

    let init_blk = Mzb1ControlBlock {
        seq: 5,
        next_action: Mzb1NextAction::None,
        ..Mzb1ControlBlock::default()
    };
    write_mzb1_atomic_to_boot1(&boot1, &init_blk, true).unwrap();

    arm_stage2_restore_handoff(&boot1, true, &p4_mb).expect("arm confirm-restore handoff");
    assert_eq!(
        fs::read_to_string(p4_mb.join("next-action")).unwrap(),
        "confirm-restore\n"
    );
    let after = read_mzb1_from_boot1(&boot1, true).unwrap().unwrap();
    assert_eq!(after.block.next_action, Mzb1NextAction::BootMenu);
    assert_eq!(after.block.seq, 6);

    // Symlinked `next-action` target MUST fail closed without clobbering outside file.
    fs::remove_file(p4_mb.join("next-action")).unwrap();
    std::os::unix::fs::symlink(&decoy, p4_mb.join("next-action")).unwrap();
    assert!(arm_stage2_restore_handoff(&boot1, true, &p4_mb).is_err());
    assert_eq!(fs::read(&decoy).unwrap(), b"keep-me");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_p4_mzd_boot_dir_enforces_canonical_shape_and_rejects_symlinks() {
    let dir = mktemp("resolve-p4-mb-guards");
    let p4_mb = dir.join("p4/mzd-boot");
    let p4_os = p4_mb.join("os");
    fs::create_dir_all(&p4_os).unwrap();
    let canonical_meta = p4_os.join("meta.toml");
    fs::write(&canonical_meta, "schema = 1\nname = \"Greenlight\"\n").unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&canonical_meta)),
        Some(p4_mb.clone())
    );

    // Non-canonical directory/file names must fail closed.
    let bad_custom = dir.join("run/custom");
    fs::create_dir_all(&bad_custom).unwrap();
    let bad_custom_meta = bad_custom.join("meta.toml");
    fs::write(&bad_custom_meta, "schema = 1\nname = \"X\"\n").unwrap();
    assert_eq!(resolve_p4_mzd_boot_dir(Some(&bad_custom_meta)), None);

    let flat_meta = dir.join("meta.toml");
    fs::write(&flat_meta, "schema = 1\nname = \"X\"\n").unwrap();
    assert_eq!(resolve_p4_mzd_boot_dir(Some(&flat_meta)), None);

    let wrong_name_meta = p4_os.join("other.toml");
    fs::write(&wrong_name_meta, "schema = 1\nname = \"X\"\n").unwrap();
    assert_eq!(resolve_p4_mzd_boot_dir(Some(&wrong_name_meta)), None);

    let bad_parent_os = dir.join("p4/other/os");
    fs::create_dir_all(&bad_parent_os).unwrap();
    let bad_parent_meta = bad_parent_os.join("meta.toml");
    fs::write(&bad_parent_meta, "schema = 1\nname = \"X\"\n").unwrap();
    assert_eq!(resolve_p4_mzd_boot_dir(Some(&bad_parent_meta)), None);

    // Traversal `..` and root-level `/mzd-boot/os/meta.toml` must fail closed.
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&dir.join("p4/a/../mzd-boot/os/meta.toml"))),
        None
    );
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(Path::new("/mzd-boot/os/meta.toml"))),
        None
    );

    // Symlinked `meta.toml`, `os/`, `mzd-boot/`, or mount root MUST fail closed.
    let sym_meta_os = dir.join("sym-meta-root/mzd-boot/os");
    fs::create_dir_all(&sym_meta_os).unwrap();
    std::os::unix::fs::symlink(&canonical_meta, sym_meta_os.join("meta.toml")).unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&sym_meta_os.join("meta.toml"))),
        None
    );

    let sym_os_mb = dir.join("sym-os-root/mzd-boot");
    fs::create_dir_all(&sym_os_mb).unwrap();
    std::os::unix::fs::symlink(&p4_os, sym_os_mb.join("os")).unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&sym_os_mb.join("os/meta.toml"))),
        None
    );

    let sym_mb_root = dir.join("sym-mb-root");
    fs::create_dir_all(&sym_mb_root).unwrap();
    std::os::unix::fs::symlink(&p4_mb, sym_mb_root.join("mzd-boot")).unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&sym_mb_root.join("mzd-boot/os/meta.toml"))),
        None
    );

    let sym_mnt = dir.join("sym-mnt");
    std::os::unix::fs::symlink(dir.join("p4"), &sym_mnt).unwrap();
    assert_eq!(
        resolve_p4_mzd_boot_dir(Some(&sym_mnt.join("mzd-boot/os/meta.toml"))),
        None
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn menu_allow_uninstall_enables_two_stage_mzb1_without_stock_toob_and_blocks_bone_stock() {
    let dir = mktemp("menu-allow-uninstall-no-toob");
    let p4_os = dir.join("p4/mzd-boot/os");
    fs::create_dir_all(&p4_os).unwrap();
    let meta_path = p4_os.join("meta.toml");
    save_os_meta_atomic(
        &meta_path,
        &OsMeta {
            id: Some("greenlight".to_string()),
            name: "Greenlight".to_string(),
            version: Some("2.0.0".to_string()),
            rootfs_tar_sha256: None,
            mzd_boot_version: None,
        },
    )
    .unwrap();
    let boot1 = dir.join("boot1.img");
    seed_boot1_image(&boot1);
    let missing_stock = dir.join("no-stock-toob.bin");

    let meta_s = meta_path.to_str().unwrap();
    let boot1_s = boot1.to_str().unwrap();
    let stock_s = missing_stock.to_str().unwrap();

    // 1. Two-Stage p4 + valid MZB1 + canonical os/meta.toml with NO Stock TOOB -> allow_uninstall=true.
    let parsed = parse_menu_args(&s(&[
        "--os-meta",
        meta_s,
        "--boot1",
        boot1_s,
        "--allow-regular-boot1",
        "--stock-toob",
        stock_s,
        "--initial-screen",
        "confirm-restore",
    ]))
    .unwrap();
    let ctx = resolve_menu_context_with_p4(&parsed, true);
    assert!(!ctx.has_stock);
    assert!(ctx.allow_uninstall);
    let (mut state, cfg) = build_live_menu_state_with_env(&parsed, &ctx, true, "");
    assert!(state.allow_uninstall);
    assert_eq!(state.row_count(), 3);
    state.apply_initial_screen(cfg.initial_screen);
    assert!(matches!(state.screen, Screen::ConfirmUninstall { .. }));

    // 2. Explicit --no-uninstall still overrides and disables Restore Factory.
    let parsed_no = parse_menu_args(&s(&[
        "--os-meta",
        meta_s,
        "--boot1",
        boot1_s,
        "--allow-regular-boot1",
        "--stock-toob",
        stock_s,
        "--no-uninstall",
    ]))
    .unwrap();
    let ctx_no = resolve_menu_context_with_p4(&parsed_no, true);
    let (state_no, _) = build_live_menu_state_with_env(&parsed_no, &ctx_no, true, "");
    assert!(!state_no.allow_uninstall);

    // 3. Explicit --first-install keeps Restore Factory disabled even if p4 + MZB1 exist.
    let parsed_first = parse_menu_args(&s(&[
        "--os-meta",
        meta_s,
        "--boot1",
        boot1_s,
        "--allow-regular-boot1",
        "--stock-toob",
        stock_s,
        "--first-install",
    ]))
    .unwrap();
    let ctx_first = resolve_menu_context_with_p4(&parsed_first, true);
    let (state_first, _) = build_live_menu_state_with_env(&parsed_first, &ctx_first, true, "");
    assert!(!state_first.allow_uninstall);

    // 4. Bone-Stock / first-time install (p4 absent, no Stock TOOB) -> allow_uninstall=false.
    let ctx_bone = resolve_menu_context_with_p4(&parsed, false);
    assert!(!ctx_bone.allow_uninstall);
    let (mut state_bone, cfg_bone) =
        build_live_menu_state_with_env(&parsed, &ctx_bone, false, "mzd_boot.live_usb=1");
    assert!(!state_bone.allow_uninstall);
    state_bone.apply_initial_screen(cfg_bone.initial_screen);
    assert!(matches!(state_bone.screen, Screen::Main { .. }));

    // 5. Two-Stage p4 with blank boot1 (no MZB1) and no Stock TOOB -> fails closed false.
    let blank_boot1 = dir.join("blank-boot1.img");
    fs::write(&blank_boot1, vec![0u8; 1024 * 1024]).unwrap();
    let parsed_blank = parse_menu_args(&s(&[
        "--os-meta",
        meta_s,
        "--boot1",
        blank_boot1.to_str().unwrap(),
        "--allow-regular-boot1",
        "--stock-toob",
        stock_s,
    ]))
    .unwrap();
    let ctx_blank = resolve_menu_context_with_p4(&parsed_blank, true);
    assert!(!ctx_blank.allow_uninstall);

    // 6. Non-canonical --os-meta with valid MZB1 and no Stock TOOB -> fails closed false.
    let bad_meta = dir.join("custom/meta.toml");
    fs::create_dir_all(bad_meta.parent().unwrap()).unwrap();
    fs::write(&bad_meta, "schema = 1\nname = \"X\"\n").unwrap();
    let parsed_bad = parse_menu_args(&s(&[
        "--os-meta",
        bad_meta.to_str().unwrap(),
        "--boot1",
        boot1_s,
        "--allow-regular-boot1",
        "--stock-toob",
        stock_s,
    ]))
    .unwrap();
    let ctx_bad = resolve_menu_context_with_p4(&parsed_bad, true);
    assert!(!ctx_bad.allow_uninstall);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p4_remount_plan_handles_isolated_ro_shared_persist_and_boundaries() {
    // 1. Early-boot /init isolated RO mount at /mnt/p3 -> promote RW+sync and restore RO on drop.
    let early_boot = "\
rootfs / rootfs rw 0 0
/dev/mmcblk0p4 /mnt/p3 ext4 ro,nosuid,nodev,noatime,nodiratime 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(early_boot, Path::new("/mnt/p3/mzd-boot")),
        P4RemountPlan::PromoteAndRestoreRo {
            mount_root: PathBuf::from("/mnt/p3")
        }
    );

    // 2. Early async boot /mnt/p3-persist RO (with shared / and /var bind mounts) -> NEVER restore RO.
    let shared_persist = "\
/dev/mmcblk0p4 / ext4 ro,relatime 0 0
/dev/mmcblk0p4 /mnt/p3-persist ext4 ro,nosuid,nodev,noexec,noatime,nodiratime 0 0
/dev/mmcblk0p4 /var/lib/mzd ext4 ro,nosuid,nodev,noexec,noatime,nodiratime 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(shared_persist, Path::new("/mnt/p3-persist/mzd-boot")),
        P4RemountPlan::PromoteKeepRw {
            mount_root: PathBuf::from("/mnt/p3-persist")
        }
    );

    // 3. Even if /mnt/p3-persist appears alone in /proc/mounts, NEVER remount /mnt/p3-persist back RO.
    let persist_solo = "\
/dev/mmcblk0p4 /mnt/p3-persist ext4 ro,nosuid,nodev,noexec 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(persist_solo, Path::new("/mnt/p3-persist/mzd-boot")),
        P4RemountPlan::PromoteKeepRw {
            mount_root: PathBuf::from("/mnt/p3-persist")
        }
    );

    // 4. Already RW /mnt/p3-persist -> zero remount.
    let persist_rw = "\
/dev/mmcblk0p4 / ext4 ro,relatime 0 0
/dev/mmcblk0p4 /mnt/p3-persist ext4 rw,nosuid,nodev,noexec,noatime,nodiratime 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(persist_rw, Path::new("/mnt/p3-persist/mzd-boot")),
        P4RemountPlan::AlreadyRw
    );

    // 5. Custom RO mount sharing /dev/mmcblk0p4 with / -> shared superblock, NEVER flip SB_RDONLY back RO.
    let custom_shared = "\
/dev/mmcblk0p4 / ext4 ro,relatime 0 0
/dev/mmcblk0p4 /mnt/custom ext4 ro,nosuid,nodev 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(custom_shared, Path::new("/mnt/custom/mzd-boot")),
        P4RemountPlan::PromoteKeepRw {
            mount_root: PathBuf::from("/mnt/custom")
        }
    );

    // 6. Never attempt to remount root `/`.
    let root_ro = "/dev/mmcblk0p4 / ext4 ro,relatime 0 0\n";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(root_ro, Path::new("/mnt/p3/mzd-boot")),
        P4RemountPlan::AlreadyRw
    );

    // 7. Mount prefix boundary safety (/mnt/p3 must NOT match /mnt/p3-persist or /mnt/p30).
    let boundary = "\
rootfs / rootfs rw 0 0
/dev/mmcblk0p4 /mnt/p3 ext4 ro,nosuid,nodev 0 0
/dev/sda1 /mnt/p30 ext4 rw,nosuid,nodev 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(boundary, Path::new("/mnt/p30/mzd-boot")),
        P4RemountPlan::AlreadyRw
    );
    assert_eq!(
        plan_p4_remount_from_proc_mounts(boundary, Path::new("/mnt/p3-persist/mzd-boot")),
        P4RemountPlan::AlreadyRw
    );

    // 8. Stacked mounts at the same path: last entry wins.
    let stacked_rw = "\
/dev/mmcblk0p4 /mnt/p3 ext4 ro,nosuid,nodev 0 0
/dev/mmcblk0p4 /mnt/p3 ext4 rw,nosuid,nodev 0 0
";
    assert_eq!(
        plan_p4_remount_from_proc_mounts(stacked_rw, Path::new("/mnt/p3/mzd-boot")),
        P4RemountPlan::AlreadyRw
    );
}

#[test]
fn cli_verify_bundle_rejects_retired_mzd_boot_initramfs() {
    let dir = mktemp("retired-mb-ir");
    fs::create_dir_all(dir.join("boot")).unwrap();

    let z = minimal_zimage(0x5a);
    let dtb = minimal_dtb();
    let guest_ir = b"guest-live-usb-try-initramfs";
    let mb_ir = b"retired-mzd-boot-initramfs";
    fs::write(dir.join("boot/zImage"), &z).unwrap();
    fs::write(dir.join("boot/cmu.dtb"), &dtb).unwrap();
    fs::write(dir.join("boot/guest-initramfs.cpio.zst"), guest_ir).unwrap();
    fs::write(dir.join("boot/mzd-boot-initramfs.cpio.zst"), mb_ir).unwrap();

    let k_sha = Sha256::hash_bytes(&z).to_hex();
    let d_sha = Sha256::hash_bytes(&dtb).to_hex();
    let g_sha = Sha256::hash_bytes(guest_ir).to_hex();
    let mb_sha = Sha256::hash_bytes(mb_ir).to_hex();
    let dir_s = dir.to_string_lossy().into_owned();

    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nname = \"Greenlight\"\nversion = \"0.5.0\"\nboard = \"mazda-gen1-imx6q\"\nkernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\ninitramfs = \"boot/guest-initramfs.cpio.zst\"\nmzd_boot_initramfs = \"boot/mzd-boot-initramfs.cpio.zst\"\n\n[sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\ninitramfs = \"{g_sha}\"\nmzd_boot_initramfs = \"{mb_sha}\"\n"
        ),
    )
    .unwrap();
    let retired_err = run_verify_bundle(&[
        "--boot-dir".to_string(),
        dir_s.clone(),
        "--json".to_string(),
    ])
    .err()
    .expect("retired mzd_boot_initramfs must fail closed");
    assert!(retired_err.contains("mzd_boot_initramfs"));

    let rf_sha = "5".repeat(64);
    fs::write(
        dir.join("cmu-boot.toml"),
        format!(
            "schema = 1\nid = \"greenlight\"\nname = \"Greenlight\"\nversion = \"0.5.0\"\nboard = \"mazda-gen1-imx6q\"\nkernel = \"boot/zImage\"\ndtb = \"boot/cmu.dtb\"\ninitramfs = \"boot/guest-initramfs.cpio.zst\"\n\n[sha256]\nkernel = \"{k_sha}\"\ndtb = \"{d_sha}\"\ninitramfs = \"{g_sha}\"\nrootfs_tar = \"{rf_sha}\"\n"
        ),
    )
    .unwrap();
    let verify_id = run_verify_bundle(&["--boot-dir".to_string(), dir_s, "--json".to_string()])
        .expect("verify-bundle --json with id + rootfs_tar_sha256");
    assert!(verify_id.output.contains("\"id\": \"greenlight\""));
    assert!(verify_id
        .output
        .contains(&format!("\"rootfs_tar_sha256\": \"{rf_sha}\"")));
    assert!(!verify_id.output.contains("\"mzd_boot_initramfs\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_menu_guards_bench_stdin_mzb1_default_and_extra_dump_screens() {
    let dir = mktemp("menu-guards");

    assert!(run(&s(&[
        "mzd-boot",
        "menu",
        "--initial-screen",
        "bogus-screen"
    ]))
    .is_err());

    assert!(resolve_usb_stock_toob_fallback_dst(false, false).is_none());
    assert!(resolve_usb_stock_toob_fallback_dst(true, true).is_none());
    assert!(resolve_usb_stock_toob_fallback_dst(true, false).is_none());
    assert_eq!(
        resolve_usb_stock_toob_fallback_dst(false, true),
        Some(PathBuf::from(POST_SWITCH_ROOT_STOCK_TOOB_PATH))
    );

    assert!(should_cancel_exit_to_stock(true, false));
    assert!(should_cancel_exit_to_stock(true, true));
    assert!(should_cancel_exit_to_stock(false, true));
    assert!(!should_cancel_exit_to_stock(false, false));

    let default_menu = parse_menu_args(&[]).expect("default menu args");
    assert!(!default_menu.bench_stdin);
    assert_eq!(default_menu.initial_screen, InitialScreen::Menu);

    let bench_menu = parse_menu_args(&s(&[
        "--initial-screen",
        "confirm-install",
        "--bench-stdin",
    ]))
    .expect("bench menu args");
    assert!(bench_menu.bench_stdin);
    assert_eq!(bench_menu.initial_screen, InitialScreen::ConfirmInstall);
    assert!(parse_menu_args(&s(&["--bench-stdin=1"])).is_err());

    let boot1_img = dir.join("boot1-default.img");
    fs::write(&boot1_img, vec![0u8; 1024 * 1024]).unwrap();
    let blk = Mzb1ControlBlock {
        seq: 1,
        p3_start_lba: 2_500_000,
        p3_sectors: 32_768,
        p4_start_lba: 2_532_768,
        p4_sectors: 4_000_000,
        ..Mzb1ControlBlock::default()
    };
    write_mzb1_atomic_to_boot1(&boot1_img, &blk, true).unwrap();
    persist_default_os_to_mzb1(&boot1_img, true, DefaultOsChoice::Stock)
        .expect("persist default=stock");
    assert_eq!(
        read_mzb1_from_boot1(&boot1_img, true)
            .unwrap()
            .unwrap()
            .block
            .default_os,
        DefaultOs::Stock
    );
    assert!(
        persist_default_os_to_mzb1(&dir.join("missing.img"), true, DefaultOsChoice::Custom)
            .is_err()
    );

    for (scr, extra) in [
        ("complete-install", vec![]),
        ("complete-restore", vec!["--media-removed"]),
        ("error-install", vec![]),
        ("error-recovery", vec![]),
        (
            "confirm-uninstall",
            vec!["--scratch-issue", "unformatted-sd"],
        ),
    ] {
        let png = dir.join(format!("{scr}.png"));
        let mut argv = vec![
            "mzd-boot".to_string(),
            "menu".to_string(),
            "--dump-png".to_string(),
            png.to_string_lossy().into_owned(),
            "--screen".to_string(),
            scr.to_string(),
        ];
        for e in extra {
            argv.push(e.to_string());
        }
        let r = run(&argv).expect("dump-png new screen");
        assert_eq!(r.code, ExitCode::SUCCESS);
        assert!(fs::read(&png).unwrap().len() > 1000);
    }

    let _ = fs::remove_dir_all(&dir);
}

fn seed_boot1_image(boot1: &Path) {
    fs::write(boot1, vec![0u8; 1024 * 1024]).unwrap();
    let init_blk = Mzb1ControlBlock {
        seq: 1,
        trial_pending: true,
        default_os: DefaultOs::Custom,
        next_action: Mzb1NextAction::None,
        boot_attempts: 2,
        max_attempts: 3,
        stage2_part_num: 3,
        os_part_num: 4,
        p3_start_lba: 2_500_000,
        p3_sectors: 32_768,
        p4_start_lba: 2_532_768,
        p4_sectors: 4_000_000,
        ..Mzb1ControlBlock::default()
    };
    write_mzb1_atomic_to_boot1(boot1, &init_blk, true).unwrap();
}

#[test]
fn cli_mzb1_read_settle_and_self_heal_fail_closed_on_blank() {
    let dir = mktemp("cli-mzb1-settle");
    let boot1 = dir.join("boot1.img");
    fs::write(&boot1, vec![0u8; 1024 * 1024]).unwrap();
    let b1_s = boot1.to_string_lossy().into_owned();

    assert!(run(&s(&[
        "mzd-boot",
        "mzb1",
        "read",
        "--boot1",
        &b1_s,
        "--allow-regular-file"
    ]))
    .is_err());
    assert!(run(&s(&[
        "mzd-boot",
        "mzb1",
        "settle",
        "--boot1",
        &b1_s,
        "--allow-regular-file"
    ]))
    .is_err());

    seed_boot1_image(&boot1);

    let rd = run(&s(&[
        "mzd-boot",
        "mzb1",
        "read",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
        "--json",
    ]))
    .expect("mzb1 read");
    assert!(rd.output.contains("\"status\": \"MZB1_READ_OK\""));
    assert!(rd.output.contains("\"schema_ver\": 2"));
    assert!(rd.output.contains("\"trial_pending\": true"));
    assert!(rd.output.contains("\"boot_attempts\": 2"));

    let st = run(&s(&[
        "mzd-boot",
        "mzb1",
        "settle",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
    ]))
    .expect("mzb1 settle");
    assert!(st.output.contains("TRIAL_PENDING=false"));
    assert!(st.output.contains("BOOT_ATTEMPTS=0"));
    assert!(st.output.contains("SEQ=2"));

    let st_noop = run(&s(&[
        "mzd-boot",
        "mzb1",
        "settle",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
    ]))
    .expect("idempotent zero-write mzb1 settle");
    assert!(st_noop.output.contains("MZB1_SETTLED_OK"));
    assert!(st_noop.output.contains("SEQ=2"));

    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = fs::OpenOptions::new().write(true).open(&b1_s).unwrap();
        f.seek(SeekFrom::Start(512)).unwrap();
        f.write_all(&[0u8; 512]).unwrap();
    }
    let st_heal = run(&s(&[
        "mzd-boot",
        "mzb1",
        "settle",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
    ]))
    .expect("torn-sibling self-heal mzb1 settle");
    assert!(st_heal.output.contains("MZB1_SETTLED_OK"));
    assert!(st_heal.output.contains("SEQ=3"));

    // Hardware mode rejects non-/dev/mmcblk0boot1 path fail-closed!
    assert!(run(&s(&["mzd-boot", "mzb1", "read", "--boot1", &b1_s])).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_mzb1_set_next_action_and_set_default_alternate_sectors() {
    let dir = mktemp("cli-mzb1-actions");
    let boot1 = dir.join("boot1.img");
    seed_boot1_image(&boot1);
    let b1_s = boot1.to_string_lossy().into_owned();

    let act1 = run(&s(&[
        "mzd-boot",
        "mzb1",
        "set-next-action",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
        "--action",
        "boot-menu",
    ]))
    .expect("set-next-action boot-menu");
    assert!(act1.output.contains("NEXT_ACTION=boot-menu"));
    assert!(act1.output.contains("SEQ=2"));

    let act2 = run(&s(&[
        "mzd-boot",
        "mzb1",
        "set-next-action",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
        "--action",
        "boot-stock",
        "--json",
    ]))
    .expect("set-next-action boot-stock");
    assert!(act2.output.contains("\"next_action\": \"boot-stock\""));
    assert!(act2.output.contains("\"seq\": 3"));

    let def1 = run(&s(&[
        "mzd-boot",
        "mzb1",
        "set-default",
        "--boot1",
        &b1_s,
        "--allow-regular-file",
        "--default",
        "stock",
        "--json",
    ]))
    .expect("set-default stock");
    assert!(def1.output.contains("\"default_os\": \"stock\""));
    assert!(def1.output.contains("\"seq\": 4"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_menu_dump_png_supports_upgrading_and_sha_transition_flags() {
    let dir = mktemp("dump-upgrade-sha");
    let sha_old = format!("fe329cde{}", "0".repeat(56));
    let sha_new = format!("aab38211{}", "1".repeat(56));
    let p_confirm = dir.join("confirm-upgrade-sha.png");
    let p_progress = dir.join("upgrading-sha.png");
    let p_confirm_s = p_confirm.to_string_lossy().to_string();
    let p_progress_s = p_progress.to_string_lossy().to_string();

    let r1 = run(&s(&[
        "mzd-boot",
        "menu",
        "--dump-png",
        &p_confirm_s,
        "--screen",
        "confirm-install",
        "--focus",
        "1",
        "--installed-id",
        "greenlight",
        "--installed-name",
        "Greenlight",
        "--installed-version",
        "2.0.0",
        "--installed-rootfs-sha256",
        &sha_old,
        "--usb-id",
        "greenlight",
        "--usb-name",
        "Greenlight",
        "--usb-version",
        "2.0.0",
        "--usb-rootfs-sha256",
        &sha_new,
    ]))
    .expect("dump confirm-install SHA PNG");
    assert!(r1.output.contains("DUMP_PNG_OK"));
    assert!(p_confirm.is_file());

    let r2 = run(&s(&[
        "mzd-boot",
        "menu",
        "--dump-png",
        &p_progress_s,
        "--screen",
        "upgrading",
        "--pct",
        "42",
        "--installed-id",
        "greenlight",
        "--installed-name",
        "Greenlight",
        "--installed-version",
        "2.0.0",
        "--installed-rootfs-sha256",
        &sha_old,
        "--usb-id",
        "greenlight",
        "--usb-name",
        "Greenlight",
        "--usb-version",
        "2.0.0",
        "--usb-rootfs-sha256",
        &sha_new,
    ]))
    .expect("dump upgrading SHA PNG");
    assert!(r2.output.contains("DUMP_PNG_OK"));
    assert!(p_progress.is_file());

    let _ = fs::remove_dir_all(&dir);
}

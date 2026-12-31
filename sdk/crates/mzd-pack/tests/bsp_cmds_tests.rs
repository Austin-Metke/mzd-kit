// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for pure-Rust `mzd-pack` BSP subcommands and unified packing flags:
//! `stage1`, `stage2-overlay`, `slot-initramfs`, `base-bundle`, `layer`, `lock-info`,
//! `--override-layer1-bin`, `--override-init-dir`, `--version`, `--diag`, `--out-tar-zst`,
//! `--out-zip`, and `--fast` CI/repro hard-refusal.

#![forbid(unsafe_code)]

use mzd_pack::bsp_cmds::{
    BaseBundleOptions, SlotInitramfsOptions, build_slot_initramfs, build_stage2_overlay,
    pack_base_bundle,
};
use mzd_pack::cpio_merge::{CpioMergeTable, normalize_cpio_path, parse_newc_cpio_stream};
use mzd_pack::layer_cmd::{
    LayerExtraFile, LayerPackOptions, LockInfoFormat, format_lock_info, pack_sidecar_layer,
};
use mzd_pack::lz4_legacy::{
    decompress_initramfs_bounded, decompress_lz4_legacy_bounded, encode_lz4_legacy,
};
use mzd_pack::stage1_cmd::{
    MZD1_CAPS_DEFAULT, MZD1_DEFAULT_PACK_MAX_BYTES, pack_stage1_image, verify_stage1_file,
};
use mzd_pack::tar::{compress_zstd_level, parse_tarball_files_bytes};
use mzd_pack::tar_writer::TarBuilder;
use mzd_pack::{PackOptions, pack_guest, verify_live_usb_dir_with_options, write_lock_for_bundle};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("mzd-bsp-cmds-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn minimal_static_arm_elf(tag: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 0x1000];
    img[0..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    img[16..18].copy_from_slice(&2u16.to_le_bytes());
    img[18..20].copy_from_slice(&40u16.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..28].copy_from_slice(&0x0001_0600u32.to_le_bytes());
    img[28..32].copy_from_slice(&0x40u32.to_le_bytes());
    img[36..40].copy_from_slice(&0x0500_0400u32.to_le_bytes());
    img[40..42].copy_from_slice(&52u16.to_le_bytes());
    img[42..44].copy_from_slice(&32u16.to_le_bytes());
    img[44..46].copy_from_slice(&1u16.to_le_bytes());
    let ph: [u32; 8] = [1, 0, 0x0001_0000, 0x0001_0000, 0x1000, 0x1000, 5, 0x1000];
    for (i, w) in ph.iter().enumerate() {
        img[0x40 + i * 4..0x44 + i * 4].copy_from_slice(&w.to_le_bytes());
    }
    img[0x600..0x600 + tag.len()].copy_from_slice(tag);
    img
}

fn append_newc(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
    let namesize = name.len() + 1;
    let hdr = format!(
        "070701{ino:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{namesize:08x}{:08x}",
        0,
        0,
        1,
        0,
        data.len(),
        0,
        0,
        0,
        0,
        0
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn minimal_cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, &(path, mode, data)) in entries.iter().enumerate() {
        append_newc(&mut out, (idx + 1) as u32, mode, path, data);
    }
    append_newc(&mut out, 0, 0, "TRAILER!!!", &[]);
    out
}

fn minimal_fdt() -> Vec<u8> {
    let mut buf = Vec::new();
    let struct_buf = [
        1u32.to_be_bytes().as_slice(),
        &[0u8; 4],
        2u32.to_be_bytes().as_slice(),
        9u32.to_be_bytes().as_slice(),
    ]
    .concat();
    let off_rsv = 40u32;
    let off_struct = 56u32;
    let off_strings = off_struct + struct_buf.len() as u32;
    for w in [
        0xD00D_FEEDu32,
        off_strings,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        0,
        struct_buf.len() as u32,
    ] {
        buf.extend_from_slice(&w.to_be_bytes());
    }
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&struct_buf);
    buf
}

fn build_test_stage1_and_stage2(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let mut stub = vec![0u8; 0x200];
    stub[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    let stub_p = root.join("stage1_stub.bin");
    let uboot_p = root.join("u-boot-nodtb.bin");
    let stage1_p = root.join("mzd-stage1.bin");
    fs::write(&stub_p, &stub).unwrap();
    fs::write(&uboot_p, vec![0x55u8; 128]).unwrap();

    let info = pack_stage1_image(
        &stub_p,
        &uboot_p,
        &stage1_p,
        "2.1.0",
        2,
        MZD1_CAPS_DEFAULT,
        MZD1_DEFAULT_PACK_MAX_BYTES,
    )
    .unwrap();
    assert_eq!(info.header.semver_string(), "2.1.0");
    assert_eq!(info.header.abi_ver, 2);
    let verified = verify_stage1_file(&stage1_p, MZD1_DEFAULT_PACK_MAX_BYTES).unwrap();
    assert_eq!(verified.sha256_hex, info.sha256_hex);

    let mut bad = fs::read(&stage1_p).unwrap();
    bad[0x204] ^= 0x55;
    let bad_p = root.join("bad-stage1.bin");
    fs::write(&bad_p, &bad).unwrap();
    assert!(verify_stage1_file(&bad_p, MZD1_DEFAULT_PACK_MAX_BYTES).is_err());

    let a2_p = root.join("option-a2-ffx00");
    let car_p = root.join("mzd-carrier");
    let ko_p = root.join("kexec_mod.ko");
    let s2_p = root.join("stage2-overlay.cpio.gz");
    fs::write(&a2_p, minimal_static_arm_elf(b"a2-v1")).unwrap();
    fs::write(&car_p, minimal_static_arm_elf(b"car-v1")).unwrap();
    fs::write(
        &ko_p,
        minimal_static_arm_elf(b"glkx_abi=v2_cached\0glkx_stock_pid1=1\0"),
    )
    .unwrap();
    let (s2_bytes, _, _) = build_stage2_overlay(&a2_p, &car_p, &ko_p, &s2_p).unwrap();
    assert!(s2_bytes > 32);
    (stage1_p, s2_p, ko_p)
}

#[test]
fn stage1_stage2_slot_base_bundle_and_lock_info_roundtrip() {
    let root = temp_dir("bsp-rt");
    let (stage1_p, s2_p, ko_p) = build_test_stage1_and_stage2(&root);

    // slot-initramfs (pruning wl128x-fw-5-mr.bin for ELF slot-init)
    let fw_dir = root.join("fw");
    fs::create_dir_all(fw_dir.join("ti-connectivity")).unwrap();
    fs::write(
        fw_dir.join("ti-connectivity/wl128x-nvs.bin"),
        vec![0xAA; 1113],
    )
    .unwrap();
    fs::write(
        fw_dir.join("ti-connectivity/TIInit_10.6.15.bts"),
        vec![0x42; 32],
    )
    .unwrap();
    fs::write(
        fw_dir.join("ti-connectivity/wl128x-fw-5-mr.bin"),
        vec![0x99; 128],
    )
    .unwrap();
    fs::write(fw_dir.join("v4l-coda960-imx6q.bin"), vec![0x56; 64]).unwrap();
    fs::write(fw_dir.join("regulatory.db"), b"RGDB01").unwrap();
    let slot_init = root.join("slot-init");
    fs::write(&slot_init, minimal_static_arm_elf(b"slot-init-elf")).unwrap();
    let slot_out = root.join("slot-initramfs.cpio.lz4");
    let (slot_sz, _, _) = build_slot_initramfs(&SlotInitramfsOptions {
        base_initramfs: None,
        busybox_bin: None,
        firmware_dir: Some(fw_dir),
        slot_init,
        out_path: slot_out.clone(),
    })
    .unwrap();
    assert!(slot_sz > 64);
    let (_, slot_raw) =
        decompress_initramfs_bounded(&fs::read(&slot_out).unwrap(), 16 * 1024 * 1024).unwrap();
    let slot_entries: Vec<String> = parse_newc_cpio_stream(&slot_raw)
        .unwrap()
        .into_iter()
        .map(|(_, e)| normalize_cpio_path(&e.raw_name))
        .collect();
    assert!(slot_entries.iter().any(|p| p == "init"));
    assert!(
        slot_entries
            .iter()
            .any(|p| p == "lib/firmware/ti-connectivity/wl128x-nvs.bin")
    );
    assert!(
        !slot_entries
            .iter()
            .any(|p| p.contains("wl128x-fw-5-mr.bin"))
    );

    // base-bundle + lock-info
    let zimg_p = root.join("zImage");
    let dtb_p = root.join("imx6q-mazda-cmu.dtb");
    let ir_p = root.join("initramfs.cpio.zst");
    let mut zimg = vec![0u8; 4096];
    zimg[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    fs::write(&zimg_p, &zimg).unwrap();
    fs::write(&dtb_p, minimal_fdt()).unwrap();
    let base_cpio = minimal_cpio(&[
        ("init", 0o100755, b"#!/bin/sh\necho base\n"),
        ("bin/mzdd", 0o100755, b"OLD_MZDD"),
        ("usr/bin/mzdctl", 0o100755, b"OLD_MZDCTL"),
        ("bin/option-a2-ffx00", 0o100755, b"RETIRED_DUPLICATE"),
    ]);
    fs::write(&ir_p, compress_zstd_level(&base_cpio, true, true).unwrap()).unwrap();

    let bundle_p = root.join("mzd-kit-base-0.4.9.tar.zst");
    let bundle_sha = pack_base_bundle(&BaseBundleOptions {
        kit_version: "0.4.9".to_string(),
        profile: "fastboot-emmc-boot1".to_string(),
        zimage: zimg_p,
        dtb: dtb_p,
        initramfs: ir_p,
        kexec_ko: Some(ko_p),
        stage1_bin: Some(stage1_p),
        stage2_overlay: Some(s2_p),
        slot_initramfs: Some(slot_out),
        proprietary_firmware_included: true,
        out_bundle: bundle_p.clone(),
    })
    .unwrap();
    assert_eq!(bundle_sha.len(), 64);

    let lock_p = root.join("mzd-kit.lock");
    write_lock_for_bundle(&bundle_p, "0.4.9", "fastboot-emmc-boot1", &lock_p).unwrap();
    let env_txt = format_lock_info(&lock_p, LockInfoFormat::Env).unwrap();
    assert!(env_txt.contains("KIT_VERSION=0.4.9"), "env: {env_txt}");
    assert!(
        env_txt.contains(&format!("BASE_SHA256={bundle_sha}")),
        "env: {env_txt}"
    );
    let json_txt = format_lock_info(&lock_p, LockInfoFormat::Json).unwrap();
    assert!(
        json_txt.contains("\"kit_version\": \"0.4.9\""),
        "json: {json_txt}"
    );

    let _ = fs::remove_dir_all(&root);
}

fn build_test_base_bundle(root: &Path) -> (PathBuf, PathBuf) {
    let mut stub = vec![0u8; 0x200];
    stub[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    let stub_p = root.join("stage1_stub.bin");
    let uboot_p = root.join("u-boot-nodtb.bin");
    let stage1_p = root.join("mzd-stage1.bin");
    fs::write(&stub_p, &stub).unwrap();
    fs::write(&uboot_p, vec![0x55u8; 128]).unwrap();
    pack_stage1_image(
        &stub_p,
        &uboot_p,
        &stage1_p,
        "2.1.0",
        2,
        MZD1_CAPS_DEFAULT,
        MZD1_DEFAULT_PACK_MAX_BYTES,
    )
    .unwrap();

    let a2_p = root.join("option-a2-ffx00");
    let car_p = root.join("mzd-carrier");
    let ko_p = root.join("kexec_mod.ko");
    let s2_p = root.join("stage2-overlay.cpio.gz");
    fs::write(&a2_p, minimal_static_arm_elf(b"a2-v1")).unwrap();
    fs::write(&car_p, minimal_static_arm_elf(b"car-v1")).unwrap();
    fs::write(
        &ko_p,
        minimal_static_arm_elf(b"glkx_abi=v2_cached\0glkx_stock_pid1=1\0"),
    )
    .unwrap();
    build_stage2_overlay(&a2_p, &car_p, &ko_p, &s2_p).unwrap();

    let zimg_p = root.join("zImage");
    let dtb_p = root.join("imx6q-mazda-cmu.dtb");
    let ir_p = root.join("initramfs.cpio.zst");
    let mut zimg = vec![0u8; 4096];
    zimg[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    fs::write(&zimg_p, &zimg).unwrap();
    fs::write(&dtb_p, minimal_fdt()).unwrap();
    let base_cpio = minimal_cpio(&[
        ("init", 0o100755, b"#!/bin/sh\necho base\n"),
        ("bin/mzdd", 0o100755, b"OLD_MZDD"),
        ("usr/bin/mzdctl", 0o100755, b"OLD_MZDCTL"),
        ("bin/option-a2-ffx00", 0o100755, b"RETIRED_DUPLICATE"),
    ]);
    fs::write(&ir_p, compress_zstd_level(&base_cpio, true, true).unwrap()).unwrap();
    let bundle_p = root.join("mzd-kit-base-0.4.9.tar.zst");
    pack_base_bundle(&BaseBundleOptions {
        kit_version: "0.4.9".to_string(),
        profile: "fastboot-emmc-boot1".to_string(),
        zimage: zimg_p,
        dtb: dtb_p,
        initramfs: ir_p,
        kexec_ko: Some(ko_p),
        stage1_bin: Some(stage1_p),
        stage2_overlay: Some(s2_p),
        slot_initramfs: None,
        proprietary_firmware_included: true,
        out_bundle: bundle_p.clone(),
    })
    .unwrap();
    let lock_p = root.join("mzd-kit.lock");
    write_lock_for_bundle(&bundle_p, "0.4.9", "fastboot-emmc-boot1", &lock_p).unwrap();
    (bundle_p, lock_p)
}

fn assert_packed_overrides(
    out_dir: &Path,
    report: &mzd_pack::PackReport,
    tar_zst_out: &Path,
    zip_out: &Path,
) {
    assert_eq!(
        report
            .verified_manifest
            .as_ref()
            .unwrap()
            .version
            .as_deref(),
        Some("9.8.7")
    );
    verify_live_usb_dir_with_options(out_dir, false).unwrap();
    assert_eq!(
        fs::metadata(out_dir.join("MZD_DRIVE_DIAG")).unwrap().len(),
        0
    );

    let ir_rel = report
        .verified_manifest
        .as_ref()
        .unwrap()
        .initramfs
        .as_ref()
        .unwrap();
    let ir_raw_zst = fs::read(out_dir.join(ir_rel)).unwrap();
    let (_, ir_cpio) = decompress_initramfs_bounded(&ir_raw_zst, 32 * 1024 * 1024).unwrap();
    let ir_map: BTreeMap<String, Vec<u8>> = parse_newc_cpio_stream(&ir_cpio)
        .unwrap()
        .into_iter()
        .map(|(_, e)| (normalize_cpio_path(&e.raw_name), e.data))
        .collect();
    assert!(ir_map["bin/mzdd"].windows(8).any(|w| w == b"NEW_MZDD"));
    assert!(
        ir_map["usr/bin/mzdctl"]
            .windows(10)
            .any(|w| w == b"NEW_MZDCTL")
    );
    assert!(
        !ir_map.contains_key("bin/option-a2-ffx00"),
        "retired runtime option-a2-ffx00 must be pruned"
    );
    assert!(String::from_utf8_lossy(&ir_map["init"]).contains("overridden-init"));
    assert!(ir_map.contains_key("etc/mzd/init/lib-test.sh"));
    assert!(String::from_utf8_lossy(&ir_map["etc/mzd/guest.toml"]).contains("version = \"9.8.7\""));

    let s2_rel = report
        .verified_manifest
        .as_ref()
        .unwrap()
        .stage2_overlay
        .as_ref()
        .unwrap();
    let (_, s2_cpio) =
        decompress_initramfs_bounded(&fs::read(out_dir.join(s2_rel)).unwrap(), 16 * 1024 * 1024)
            .unwrap();
    let s2_map: BTreeMap<String, Vec<u8>> = parse_newc_cpio_stream(&s2_cpio)
        .unwrap()
        .into_iter()
        .map(|(_, e)| (normalize_cpio_path(&e.raw_name), e.data))
        .collect();
    assert!(
        s2_map["mzd-boot"]
            .windows(13)
            .any(|w| w == b"NEW_A2_STAGE2")
    );

    let tar_files = parse_tarball_files_bytes(&fs::read(tar_zst_out).unwrap()).unwrap();
    assert!(tar_files.contains_key("cmu-boot.toml"));
    assert!(tar_files.contains_key("MZD_DRIVE_DIAG"));
    let zip_bytes = fs::read(zip_out).unwrap();
    assert!(
        zip_bytes.starts_with(b"PK\x03\x04"),
        "zip local header magic"
    );
    assert!(
        zip_bytes.windows(4).any(|w| w == b"PK\x05\x06"),
        "zip EOCD magic"
    );
}

#[test]
fn pack_guest_overrides_version_diag_and_archives() {
    let root = temp_dir("pack-ov");
    let (bundle_p, lock_p) = build_test_base_bundle(&root);

    let guest_dir = root.join("guest");
    fs::create_dir_all(&guest_dir).unwrap();
    let guest_bin = guest_dir.join("demo-guest");
    fs::write(&guest_bin, minimal_static_arm_elf(b"demo-guest")).unwrap();
    fs::write(
        guest_dir.join("mzd-guest.toml"),
        "[guest]\nid = \"demo-os\"\nname = \"Demo OS\"\nversion = \"0.1.0\"\nentrypoint = \"/bin/mzd-guest\"\n\n[runtime]\nprotocol_version = 1\n",
    )
    .unwrap();

    let new_mzdd = root.join("new-mzdd");
    let new_mzdctl = root.join("new-mzdctl");
    let new_a2 = root.join("new-a2");
    fs::write(&new_mzdd, minimal_static_arm_elf(b"NEW_MZDD")).unwrap();
    fs::write(&new_mzdctl, minimal_static_arm_elf(b"NEW_MZDCTL")).unwrap();
    fs::write(&new_a2, minimal_static_arm_elf(b"NEW_A2_STAGE2")).unwrap();

    let mut skew_opts = PackOptions {
        guest_dir: guest_dir.clone(),
        guest_manifest_path: guest_dir.join("mzd-guest.toml"),
        lock_path: lock_p.clone(),
        binary_override: Some(guest_bin.clone()),
        base_bundle_override: Some(bundle_p.clone()),
        out_dir: root.join("out-skew"),
        ..PackOptions::default()
    };
    skew_opts
        .override_layer1_bins
        .insert("mzdd".to_string(), new_mzdd.clone());
    let skew_err = pack_guest(&skew_opts).unwrap_err().to_string();
    assert!(
        skew_err.contains("mzdctl"),
        "expected anti-skew error, got: {skew_err}"
    );

    let init_dir = root.join("custom-init");
    fs::create_dir_all(&init_dir).unwrap();
    fs::write(init_dir.join("init"), b"#!/bin/sh\necho overridden-init\n").unwrap();
    fs::write(init_dir.join("lib-test.sh"), b"#!/bin/sh\necho lib\n").unwrap();

    let out_dir = root.join("out-full");
    let tar_zst_out = root.join("demo-live-usb.tar.zst");
    let zip_out = root.join("demo-live-usb.zip");
    let mut ov_bins = BTreeMap::new();
    ov_bins.insert("mzdd".to_string(), new_mzdd);
    ov_bins.insert("mzdctl".to_string(), new_mzdctl);
    ov_bins.insert("option-a2-ffx00".to_string(), new_a2);

    let full_opts = PackOptions {
        guest_dir: guest_dir.clone(),
        guest_manifest_path: guest_dir.join("mzd-guest.toml"),
        lock_path: lock_p,
        binary_override: Some(guest_bin),
        base_bundle_override: Some(bundle_p),
        override_layer1_bins: ov_bins,
        override_init_dir: Some(init_dir),
        version_override: Some("9.8.7".to_string()),
        diag_marker: true,
        out_tar_zst: Some(tar_zst_out.clone()),
        out_zip: Some(zip_out.clone()),
        out_dir: out_dir.clone(),
        ..PackOptions::default()
    };
    let report = pack_guest(&full_opts).unwrap();
    assert_packed_overrides(&out_dir, &report, &tar_zst_out, &zip_out);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sidecar_layer_pack_and_roundtrip() {
    let root = temp_dir("sidecar-rt");
    let layer_bin = root.join("sidecar-bin");
    let layer_hook = root.join("sidecar.sh");
    let layer_out = root.join("sidecar-layer.tar.zst");
    fs::write(&layer_bin, minimal_static_arm_elf(b"sidecar")).unwrap();
    fs::write(&layer_hook, b"#!/bin/sh\necho sidecar\n").unwrap();
    let (lbytes, lsha) = pack_sidecar_layer(&LayerPackOptions {
        bin_path: Some(layer_bin),
        bin_dest: "usr/bin/sidecar".to_string(),
        extras: vec![LayerExtraFile {
            dest_rel: "etc/mzd/services.d/sidecar.sh".to_string(),
            mode: 0o755,
            src_path: layer_hook,
        }],
        max_glibc: mzd_pack::elf::GlibcVersion(2, 34, 0),
        skip_abi_check: true,
        fast_zstd: false,
        out_path: layer_out.clone(),
    })
    .unwrap();
    assert!(lbytes > 32 && lsha.len() == 64);
    let lfiles = parse_tarball_files_bytes(&fs::read(&layer_out).unwrap()).unwrap();
    assert!(lfiles.contains_key("usr/bin/sidecar"));
    assert!(lfiles.contains_key("etc/mzd/services.d/sidecar.sh"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_fast_flag_hard_refuses_under_ci_and_source_date_epoch() {
    let bin = env!("CARGO_BIN_EXE_mzd-pack");
    let root = temp_dir("fast-ci");
    let hook = root.join("h.sh");
    let out = root.join("layer.tar.zst");
    fs::write(&hook, b"#!/bin/sh\n").unwrap();

    for (env_k, env_v) in [
        ("CI", "1"),
        ("GITHUB_ACTIONS", "true"),
        ("SOURCE_DATE_EPOCH", "0"),
    ] {
        let res = Command::new(bin)
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("SOURCE_DATE_EPOCH")
            .env(env_k, env_v)
            .args([
                "layer",
                "--extra",
                &format!("etc/mzd/h.sh:755={}", hook.display()),
                "--fast",
                "--out",
                out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !res.status.success(),
            "--fast must refuse when {env_k}={env_v}"
        );
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("--fast"),
            "stderr for {env_k}={env_v}: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&root);
}

fn push_raw_cpio_entry(out: &mut Vec<u8>, ino: u32, nlink: u32, name: &str, data: &[u8]) {
    let nb = name.as_bytes();
    let hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        ino,
        0o100644u32,
        0u32,
        0u32,
        nlink,
        0u32,
        data.len(),
        0u32,
        0u32,
        0u32,
        0u32,
        nb.len() + 1,
        0u32
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(nb);
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn push_raw_cpio_trailer(out: &mut Vec<u8>) {
    let hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        0u32, 0u32, 0u32, 0u32, 1u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 11u32, 0u32
    );
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(b"TRAILER!!!\0");
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[test]
fn pure_rust_lz4_legacy_and_cpio_merge_hardlink_safety() {
    // 1. Pure-Rust LZ4-legacy encoder roundtrips cleanly (repetitive + short payloads)
    let mut sample = b"MazdaConnect-WL1285Q-LZ4-Test-Pattern-0123456789\n".repeat(400);
    sample.extend_from_slice(b"tail-unique");
    let enc = encode_lz4_legacy(&sample);
    let dec = decompress_lz4_legacy_bounded(&enc, sample.len() + 1024).unwrap();
    assert_eq!(dec, sample);
    let short_enc = encode_lz4_legacy(b"tiny");
    assert_eq!(
        decompress_lz4_legacy_bounded(&short_enc, 64).unwrap(),
        b"tiny"
    );

    // 2. Cross-stream inode collision + partial hardlink override in CpioMergeTable
    let mut multi = Vec::new();
    // Stream 0: hardlink group (a, b) with ino=7 (payload on last: b)
    push_raw_cpio_entry(&mut multi, 7, 2, "dir/a.so", &[]);
    push_raw_cpio_entry(&mut multi, 7, 2, "dir/b.so", b"PAYLOAD_STREAM0");
    push_raw_cpio_trailer(&mut multi);
    // Stream 1: independent hardlink group (c, d) ALSO with ino=7, plus overrides dir/b.so!
    push_raw_cpio_entry(&mut multi, 7, 2, "dir/c.so", &[]);
    push_raw_cpio_entry(&mut multi, 7, 2, "dir/d.so", b"PAYLOAD_STREAM1");
    push_raw_cpio_entry(&mut multi, 99, 1, "dir/b.so", b"OVERRIDE_B");
    push_raw_cpio_trailer(&mut multi);

    let table = CpioMergeTable::from_raw_cpio(&multi).unwrap();
    let flat = table.serialize_newc().unwrap();
    let parsed: BTreeMap<String, _> = parse_newc_cpio_stream(&flat)
        .unwrap()
        .into_iter()
        .map(|(_, e)| (normalize_cpio_path(&e.raw_name), e))
        .collect();

    assert_eq!(parsed["dir/a.so"].nlink, 1);
    assert_eq!(parsed["dir/a.so"].data, b"PAYLOAD_STREAM0");
    assert_eq!(parsed["dir/b.so"].nlink, 1);
    assert_eq!(parsed["dir/b.so"].data, b"OVERRIDE_B");
    assert_ne!(parsed["dir/a.so"].ino, parsed["dir/b.so"].ino);
    assert_eq!(parsed["dir/c.so"].ino, parsed["dir/d.so"].ino);
    assert_ne!(parsed["dir/c.so"].ino, parsed["dir/a.so"].ino);
    assert_eq!(parsed["dir/c.so"].nlink, 2);
    assert_eq!(parsed["dir/d.so"].data, b"PAYLOAD_STREAM1");
}

#[test]
fn slot_initramfs_tar_with_symlinks_and_tar_writer_utf8_and_version_cap() {
    let root = temp_dir("slot-tar-utf8");

    // 1. slot-initramfs --base-initramfs accepts real rootfs .tar.zst containing symlinks
    let mut tb = TarBuilder::new();
    let mut bb = minimal_static_arm_elf(b"BusyBox v1.35.0\0[\0[[\0sh\0switch_root\0\0");
    bb.resize(4096, 0);
    tb.add_file("bin/busybox", 0o755, bb).unwrap();
    tb.add_symlink("bin/sh", "busybox").unwrap();
    tb.add_file(
        "lib/firmware/ti-connectivity/wl128x-nvs.bin",
        0o644,
        vec![0xAB; 1113],
    )
    .unwrap();
    tb.add_file(
        "lib/firmware/ti-connectivity/TI128x_INIT.bts",
        0o644,
        b"BTS_DATA".to_vec(),
    )
    .unwrap();
    tb.add_symlink(
        "lib/firmware/ti-connectivity/TIInit_10.6.15.bts",
        "TI128x_INIT.bts",
    )
    .unwrap();
    tb.add_file(
        "lib/firmware/v4l-coda960-imx6q.bin",
        0o644,
        b"VPU_FW".to_vec(),
    )
    .unwrap();
    tb.add_file("lib/firmware/regulatory.db", 0o644, b"REGDB".to_vec())
        .unwrap();
    tb.add_file(
        "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin",
        0o644,
        b"MR_FW".to_vec(),
    )
    .unwrap();
    let tar_zst = compress_zstd_level(&tb.finish().unwrap(), true, false).unwrap();
    let base_tar_p = root.join("rootfs-no-ext-probe");
    fs::write(&base_tar_p, &tar_zst).unwrap();
    let slot_init = root.join("slot-init.sh");
    fs::write(&slot_init, b"#!/bin/sh\nexec /sbin/init\n").unwrap();
    let slot_out = root.join("slot-initramfs.cpio.lz4");

    let (sz, _, _) = build_slot_initramfs(&SlotInitramfsOptions {
        base_initramfs: Some(base_tar_p),
        busybox_bin: None,
        firmware_dir: None,
        slot_init,
        out_path: slot_out,
    })
    .unwrap();
    assert!(sz > 64);

    // 2. TarBuilder does not panic on non-ASCII UTF-8 paths > 100 bytes (PAX fallback boundary)
    let mut utf8_tb = TarBuilder::new();
    let long_utf8 = format!("dir/{}", "\u{00E9}".repeat(60));
    utf8_tb
        .add_file(&long_utf8, 0o644, b"utf8-ok".to_vec())
        .unwrap();
    let utf8_tar = utf8_tb.finish().unwrap();
    let parsed_utf8 = parse_tarball_files_bytes(&utf8_tar).unwrap();
    assert_eq!(parsed_utf8[&long_utf8].data, b"utf8-ok");

    // 3. --version override > 24 bytes (MAX_VERSION_BYTES) fails closed instead of silently dropping
    let (bundle_p, lock_p) = build_test_base_bundle(&root);
    let guest_dir = root.join("guest-ver");
    fs::create_dir_all(&guest_dir).unwrap();
    let guest_bin = guest_dir.join("guest-bin");
    fs::write(&guest_bin, minimal_static_arm_elf(b"guest")).unwrap();
    let guest_toml = guest_dir.join("mzd-guest.toml");
    fs::write(
        &guest_toml,
        "[guest]\nid = \"demo\"\nname = \"Demo\"\nversion = \"0.1.0\"\nentrypoint = \"/bin/mzd-guest\"\n\n[runtime]\nprotocol_version = 1\n",
    )
    .unwrap();
    let err = pack_guest(&PackOptions {
        guest_dir,
        guest_manifest_path: guest_toml,
        lock_path: lock_p,
        binary_override: Some(guest_bin),
        base_bundle_override: Some(bundle_p),
        version_override: Some("1234567890123456789012345".to_string()),
        out_dir: root.join("out-ver-fail"),
        ..PackOptions::default()
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("invalid --version"),
        "unexpected err: {err}"
    );

    let _ = fs::remove_dir_all(&root);
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline regression tests for `xtask` safety gates (`pid1-audit`, `cargo-lock`,
//! `seam-contract`, `zimage-initrd`, `zero-python`), `docs-site`, and `crate-meta`.

#![forbid(unsafe_code)]

use crate::crate_meta::{check_crates_index_file, lookup_pkg_version_from_metadata};
use crate::docs_site::{verify_docs_site, verify_docs_site_html};
use crate::gate::{cargo_lock, pid1_audit, seam_contract, zero_python, zimage_initrd};
use crate::repo_root;
use mzd_pack::tar::{compress_gzip_deterministic, compress_zstd_level};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("mzd-xtask-gate-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write_text(path: &Path, content: &str) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn make_cpio_trailer() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"070701");
    b.extend_from_slice(&[b'0'; 104]);
    b.extend_from_slice(b"TRAILER!!!\0");
    b.extend_from_slice(&[0u8; 64]);
    b
}

#[test]
fn pid1_audit_catches_lifetime_bypasses_and_allows_test_only_paths() {
    let d = temp_dir("pid1");

    // Case A: lifetime in #[cfg(test)] fn must not eat prod /dev/mtd0
    let case_a = d.join("a");
    write_text(
        &case_a.join("mod.rs"),
        "#[cfg(test)]\nfn helper<'a>() { let x: &'a str = \"ok\" }\nfn prod_erases_spi_nor() {\n    let _ = \"/dev/mtd0\";\n}\n",
    );
    let (rc_a, lines_a) = pid1_audit::audit_pid1_helper(&case_a);
    assert_eq!(rc_a, 1);
    assert!(
        lines_a
            .iter()
            .any(|l| l.contains("mod.rs:4:") && l.contains("/dev/mtd0")),
        "{lines_a:?}"
    );

    // Case B: prod fn opens on same line after #[cfg(test)] closes
    let case_b = d.join("b");
    write_text(
        &case_b.join("mod.rs"),
        "#[cfg(test)]\nfn helper() {\n    let a: &'static str = \"a\"; } fn prod_erases_spi_nor<'a>() {\n    let _ = \"/dev/mtd0\";\n}\n",
    );
    let (rc_b, lines_b) = pid1_audit::audit_pid1_helper(&case_b);
    assert_eq!(rc_b, 1);
    assert!(
        lines_b
            .iter()
            .any(|l| l.contains("mod.rs:4:") && l.contains("/dev/mtd0")),
        "{lines_b:?}"
    );

    // Case C: char literals + test-only spidev0 allowed; prod VIP spidev1.0 allowed
    let spi_nor = format!("{}{}", "/dev/spi", "dev0.0");
    let case_c = d.join("c");
    write_text(
        &case_c.join("vip.rs"),
        &format!(
            "#[cfg(test)]\nmod tests {{\n    fn t() {{\n        let _ = ('}}', '{{', '\\'', '\\x7d', '\\u{{7d}}');\n        let _ = \"{spi_nor}\";\n    }}\n}}\npub fn vip_only() -> &'static str {{ \"/dev/spidev1.0\" }}\n"
        ),
    );
    assert_eq!(
        pid1_audit::audit_pid1_helper(&case_c),
        (0, vec!["OK:1".to_string()])
    );

    // Case D: empty dir fails closed; prod spidev0 detected
    let case_d = d.join("d");
    fs::create_dir_all(&case_d).unwrap();
    assert_eq!(
        pid1_audit::audit_pid1_helper(&case_d),
        (1, vec!["MISSING_FILES".to_string()])
    );
    write_text(
        &case_d.join("bad.rs"),
        &format!("pub fn f() {{ let _ = \"{spi_nor}\"; }}\n"),
    );
    let (rc_d, lines_d) = pid1_audit::audit_pid1_helper(&case_d);
    assert_eq!(rc_d, 1);
    assert!(
        lines_d.iter().any(|l| l.contains("bad.rs:1:")),
        "{lines_d:?}"
    );

    let _ = fs::remove_dir_all(&d);
}

fn minimal_lock(extra_boot_dep: &str, extra_l1_dep: &str) -> String {
    [
        format!("[[package]]\nname = \"mzd-boot-layout\"\ndependencies = [{extra_boot_dep}]\n"),
        "[[package]]\nname = \"mzd-boot-kexec\"\ndependencies = [\"mzd-boot-layout\"]\n".to_string(),
        "[[package]]\nname = \"mzd-boot-menu\"\ndependencies = [\"mzd-boot-layout\"]\n".to_string(),
        "[[package]]\nname = \"mzd-boot-cli\"\ndependencies = [\"mzd-boot-layout\", \"mzd-boot-kexec\", \"mzd-boot-menu\"]\n".to_string(),
        "[[package]]\nname = \"mzd-carrier\"\ndependencies = [\"mzd-boot-layout\"]\n".to_string(),
        "[[package]]\nname = \"mzd-option-a2-ffx00\"\ndependencies = [\"mzd-boot-layout\"]\n".to_string(),
        format!("[[package]]\nname = \"mzd-protocol\"\ndependencies = [{extra_l1_dep}]\n"),
        "[[package]]\nname = \"mzdd-core\"\ndependencies = [\"mzd-protocol\"]\n".to_string(),
        "[[package]]\nname = \"mzd-hal-mazda-gen1\"\ndependencies = [\"mzd-protocol\"]\n".to_string(),
        "[[package]]\nname = \"mzdd\"\ndependencies = [\"mzdd-core\", \"mzd-hal-mazda-gen1\"]\n".to_string(),
        "[[package]]\nname = \"mzdctl\"\ndependencies = [\"mzd-protocol\"]\n".to_string(),
        "[[package]]\nname = \"helper-dep\"\ndependencies = [\"serde_json\"]\n".to_string(),
        "[[package]]\nname = \"serde_json\"\n".to_string(),
    ]
    .join("\n")
}

#[test]
fn cargo_lock_audits_boot_and_layer1_closures() {
    let d = temp_dir("lock");
    let clean = d.join("clean.lock");
    write_text(&clean, &minimal_lock("", ""));
    assert_eq!(
        cargo_lock::audit_boot_closure(&clean),
        (0, "OK:6".to_string())
    );
    assert_eq!(
        cargo_lock::audit_layer1_zero_serde(&clean),
        (0, "OK:5".to_string())
    );

    let bad_boot = d.join("boot.lock");
    write_text(&bad_boot, &minimal_lock("\"helper-dep\"", ""));
    let (rc, msg) = cargo_lock::audit_boot_closure(&bad_boot);
    assert_eq!(rc, 1);
    assert!(msg.contains("banned(serde_json)"), "{msg}");
    assert!(
        msg.contains("external_deps(helper-dep,serde_json)"),
        "{msg}"
    );

    let bad_l1 = d.join("l1.lock");
    write_text(&bad_l1, &minimal_lock("", "\"helper-dep\""));
    let (rc2, msg2) = cargo_lock::audit_layer1_zero_serde(&bad_l1);
    assert_eq!(rc2, 1);
    assert!(msg2.contains("mzd-protocol:serde_json"), "{msg2}");
    assert!(msg2.contains("mzdd:serde_json"), "{msg2}");

    let empty = d.join("empty.lock");
    write_text(&empty, "[[package]]\nname = \"other\"\n");
    let (rc3, msg3) = cargo_lock::audit_layer1_zero_serde(&empty);
    assert_eq!(rc3, 1);
    assert!(
        msg3.contains("mzd-protocol:missing_from_cargo_lock"),
        "{msg3}"
    );

    // Real workspace Cargo.lock passes both audits
    let real_lock = repo_root().join("Cargo.lock");
    assert_eq!(
        cargo_lock::audit_boot_closure(&real_lock),
        (0, "OK:6".to_string())
    );
    assert_eq!(
        cargo_lock::audit_layer1_zero_serde(&real_lock),
        (0, "OK:5".to_string())
    );

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn seam_contract_parser_and_real_repo_pass() {
    let script = "\
# export CPRX_COMMENTED=1
CPRX_ROOT=\"/mnt/root\"
STATE_DIR=\"${CPRX_ROOT}/var/lib/greenlight/carplay\"
export CPRX_INLINE=1
CPRX_TWO_STEP=2; export CPRX_TWO_STEP
export -p CPRX_BARE
export A=$(echo 1) CPRX_MULTI=3
if true; then
  CPRX_PREFIX=1 exec /usr/bin/cprxd
fi
(export CPRX_SUBSHELL=1)
echo \"export CPRX_QUOTED=1\"
";
    let expected: BTreeSet<String> = [
        "CPRX_INLINE",
        "CPRX_TWO_STEP",
        "CPRX_BARE",
        "CPRX_MULTI",
        "CPRX_PREFIX",
        "CPRX_SUBSHELL",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(seam_contract::parse_exported_cprx(script), expected);

    let (rc, lines) = seam_contract::audit_seam_contract(&repo_root());
    assert_eq!(rc, 0, "{lines:?}");
    assert!(lines[0].starts_with("SEAM_OK:"), "{lines:?}");

    let d = temp_dir("seam-empty");
    let (rc_bad, lines_bad) = seam_contract::audit_seam_contract(&d);
    assert_eq!(rc_bad, 1);
    assert!(
        lines_bad.iter().any(|l| l.starts_with("SEAM_ERR:")),
        "{lines_bad:?}"
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zimage_initrd_double_compression_and_caps() {
    let d = temp_dir("zimg");
    let cpio = make_cpio_trailer();

    // Single-stage gzip piggy with raw CPIO passes
    let mut inner_ok = b"KERNEL".repeat(20);
    inner_ok.extend_from_slice(&cpio);
    let mut good_z = vec![0u8; 32];
    good_z.extend_from_slice(&compress_gzip_deterministic(&inner_ok).unwrap());
    let good_z_p = d.join("good.zimg");
    fs::write(&good_z_p, &good_z).unwrap();
    let (rc, msg) = zimage_initrd::audit_zimage(&good_z_p);
    assert_eq!(rc, 0, "{msg}");
    assert!(
        msg.starts_with("OK:piggy=gzip@32,") && msg.contains("raw_cpio=True"),
        "{msg}"
    );

    // Double-compressed nested gzip CPIO rejected with rc=2
    let mut inner_bad = b"KERNEL".repeat(20);
    inner_bad.extend_from_slice(&compress_gzip_deterministic(&cpio).unwrap());
    let mut bad_z = vec![0u8; 16];
    bad_z.extend_from_slice(&compress_gzip_deterministic(&inner_bad).unwrap());
    let bad_z_p = d.join("bad.zimg");
    fs::write(&bad_z_p, &bad_z).unwrap();
    let (rc2, msg2) = zimage_initrd::audit_zimage(&bad_z_p);
    assert_eq!(rc2, 2, "{msg2}");
    assert!(
        msg2.starts_with("DOUBLE_COMPRESSED:piggy=gzip@16,nested_initramfs=gzip@"),
        "{msg2}"
    );

    // Gzip initrd + Two-Stage 16 MiB / 64 MiB caps
    let good_ird = d.join("good.cpio.gz");
    fs::write(&good_ird, compress_gzip_deterministic(&cpio).unwrap()).unwrap();
    let (rc3, msg3) = zimage_initrd::audit_initrd(&good_ird, None);
    assert_eq!(rc3, 0, "{msg3}");
    assert!(msg3.starts_with("OK:initrd=gzip,"), "{msg3}");

    let bad_ird = d.join("bad.cpio.gz");
    fs::write(
        &bad_ird,
        compress_gzip_deterministic(&b"NOT_CPIO".repeat(32)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        zimage_initrd::audit_initrd(&bad_ird, None),
        (2, "ERR:initrd_payload_not_newc_cpio".to_string())
    );

    // Zstd + aligned CPIO trailer passes; bad trailer fails
    let zf = compress_zstd_level(&cpio, true, true).unwrap();
    let pad = (4 - (zf.len() % 4)) % 4;
    let mut good_zst = zf.clone();
    good_zst.resize(good_zst.len() + pad, 0);
    good_zst.extend_from_slice(&cpio);
    let good_zst_p = d.join("good.cpio.zst");
    fs::write(&good_zst_p, &good_zst).unwrap();
    let (rc4, msg4) = zimage_initrd::audit_initrd(&good_zst_p, None);
    assert_eq!(rc4, 0, "{msg4}");
    assert!(msg4.starts_with("OK:initrd=zstd+raw_cpio,"), "{msg4}");

    let mut bad_zst = zf;
    bad_zst.extend_from_slice(b"\0\0\0\0BAD_TRAILER_12345678");
    let bad_zst_p = d.join("bad.cpio.zst");
    fs::write(&bad_zst_p, &bad_zst).unwrap();
    let (rc5, msg5) = zimage_initrd::audit_initrd(&bad_zst_p, None);
    assert_eq!(rc5, 2, "{msg5}");
    assert!(msg5.starts_with("ERR:invalid_trailer_at_"), "{msg5}");

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zimage_piggy_with_arm_dtb_trailer_and_large_nested_double_compression() {
    let d = temp_dir("zimg-real");
    let mut big_cpio = make_cpio_trailer();
    // Build a >8 KiB newc CPIO entry so nested uncompressed output exceeds 4096 bytes.
    let mut large_cpio = Vec::new();
    let payload = vec![b'A'; 12 * 1024];
    let name = b"init\0";
    let hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        1u32,
        0o100755u32,
        0u32,
        0u32,
        1u32,
        0u32,
        payload.len(),
        0u32,
        0u32,
        0u32,
        0u32,
        name.len(),
        0u32
    );
    large_cpio.extend_from_slice(hdr.as_bytes());
    large_cpio.extend_from_slice(name);
    while !large_cpio.len().is_multiple_of(4) {
        large_cpio.push(0);
    }
    large_cpio.extend_from_slice(&payload);
    while !large_cpio.len().is_multiple_of(4) {
        large_cpio.push(0);
    }
    large_cpio.extend_from_slice(&big_cpio);
    big_cpio = large_cpio;

    // Realistic appended ARM DTB trailer (non-zero epilogue + FDT 0xD00DFEED magic)
    let mut dtb_trailer = vec![0xEF, 0xBE, 0xAD, 0xDE, 0x11, 0x22, 0x33, 0x44];
    dtb_trailer.extend_from_slice(&0xD00D_FEEDu32.to_be_bytes());
    dtb_trailer.extend_from_slice(&vec![0x5Au8; 1024]);

    let mut clean_image = b"ARM_KERNEL_IMAGE_TEXT_".repeat(512);
    clean_image.extend_from_slice(&big_cpio);

    // 1. Realistic gzip piggy + trailing non-zero ARM epilogue & DTB passes
    let mut gz_zimg = vec![0xEAu8; 128];
    gz_zimg.extend_from_slice(&compress_gzip_deterministic(&clean_image).unwrap());
    gz_zimg.extend_from_slice(&dtb_trailer);
    let gz_p = d.join("real-gzip-dtb.zImage");
    fs::write(&gz_p, &gz_zimg).unwrap();
    let (rc_gz, msg_gz) = zimage_initrd::audit_zimage(&gz_p);
    assert_eq!(rc_gz, 0, "{msg_gz}");
    assert!(msg_gz.starts_with("OK:piggy=gzip@128,"), "{msg_gz}");

    // 2. Realistic LZ4-legacy piggy + 4-byte LE uncompressed size footer + DTB passes
    let mut lz4_zimg = vec![0xEAu8; 128];
    lz4_zimg.extend_from_slice(&mzd_pack::lz4_legacy::encode_lz4_legacy(&clean_image));
    lz4_zimg.extend_from_slice(&(clean_image.len() as u32).to_le_bytes());
    lz4_zimg.extend_from_slice(&dtb_trailer);
    let lz4_p = d.join("real-lz4-dtb.zImage");
    fs::write(&lz4_p, &lz4_zimg).unwrap();
    let (rc_lz4, msg_lz4) = zimage_initrd::audit_zimage(&lz4_p);
    assert_eq!(rc_lz4, 0, "{msg_lz4}");
    assert!(msg_lz4.starts_with("OK:piggy=lz4@128,"), "{msg_lz4}");

    // 3. >12 KiB nested gzip, LZ4-legacy, and Zstd initramfs inside Image + trailing kernel sections -> RC=2
    let nested_cases: [(&str, Vec<u8>); 3] = [
        ("gzip", compress_gzip_deterministic(&big_cpio).unwrap()),
        ("lz4", mzd_pack::lz4_legacy::encode_lz4_legacy(&big_cpio)),
        ("zstd", compress_zstd_level(&big_cpio, true, true).unwrap()),
    ];
    for (nkind, nested_blob) in nested_cases {
        let mut bad_img = b"KERNEL_TEXT_".repeat(256);
        bad_img.extend_from_slice(&nested_blob);
        bad_img.extend_from_slice(&vec![0x77u8; 4096]);
        let mut bad_z = vec![0xEAu8; 64];
        bad_z.extend_from_slice(&compress_gzip_deterministic(&bad_img).unwrap());
        bad_z.extend_from_slice(&dtb_trailer);
        let p = d.join(format!("double-{nkind}.zImage"));
        fs::write(&p, &bad_z).unwrap();
        let (rc, msg) = zimage_initrd::audit_zimage(&p);
        assert_eq!(
            rc, 2,
            "expected DOUBLE_COMPRESSED for nested {nkind}: {msg}"
        );
        assert!(
            msg.contains(&format!("nested_initramfs={nkind}@")),
            "unexpected message for nested {nkind}: {msg}"
        );
    }

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zero_python_docs_site_and_crate_meta_helpers() {
    let d = temp_dir("zpy");
    write_text(
        &d.join("scripts/check-foo.sh"),
        "#!/usr/bin/env bash\necho ok\n",
    );
    assert_eq!(zero_python::audit_zero_python(&d).0, 0);

    write_text(&d.join("scripts/lib/sneaky.py"), "print('hi')\n");
    let (rc, lines) = zero_python::audit_zero_python(&d);
    assert_eq!(rc, 1);
    assert!(lines.iter().any(|l| l.contains("sneaky.py")), "{lines:?}");
    fs::remove_file(d.join("scripts/lib/sneaky.py")).unwrap();

    write_text(
        &d.join("bsp/scripts/mesa.sh"),
        "#!/usr/bin/env bash\napt-get install -y meson python3-mako python3-yaml\n",
    );
    assert_eq!(zero_python::audit_zero_python(&d).0, 0);

    write_text(
        &d.join("bsp/scripts/bad.sh"),
        "#!/usr/bin/env bash\npython3 -c 'pass'\n",
    );
    let (rc2, lines2) = zero_python::audit_zero_python(&d);
    assert_eq!(rc2, 1);
    assert!(
        lines2.iter().any(|l| l.contains("bsp/scripts/bad.sh:2")),
        "{lines2:?}"
    );

    // Real docs/site passes pure-Rust HTML/anchor/link verifier unconditionally;
    // exercise full `node --check` integration whenever `node` is installed on PATH.
    let html_rep = verify_docs_site_html(&repo_root()).unwrap();
    assert!(
        html_rep.summary.starts_with("PASS: HTML balance,"),
        "{}",
        html_rep.summary
    );
    assert!(!html_rep.inline_scripts.is_empty());
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let (html_msg, js_msg) = verify_docs_site(&repo_root()).unwrap();
        assert!(html_msg.starts_with("PASS: HTML balance,"), "{html_msg}");
        assert!(
            js_msg.starts_with("PASS: node --check validated"),
            "{js_msg}"
        );
    }

    // crate-meta helpers
    let meta = r#"{"packages":[{"name":"mzd-pack","version":"0.4.9"}]}"#;
    assert_eq!(
        lookup_pkg_version_from_metadata(meta, "mzd-pack").unwrap(),
        "0.4.9"
    );
    assert!(lookup_pkg_version_from_metadata(meta, "nope").is_err());

    let idx = d.join("idx");
    write_text(
        &idx,
        "{\"name\":\"mzd-pack\",\"vers\":\"0.4.8\"}\n{\"name\":\"mzd-pack\",\"vers\":\"0.4.9\"}\n",
    );
    assert!(check_crates_index_file("0.4.9", &idx).unwrap());
    assert!(!check_crates_index_file("0.5.0", &idx).unwrap());

    let _ = fs::remove_dir_all(&d);
}

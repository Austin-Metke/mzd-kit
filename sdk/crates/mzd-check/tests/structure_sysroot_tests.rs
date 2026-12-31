// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for `mzd-check elf --static-musl/--static-busybox`,
//! `mzd-check structure`, and `mzd-check sysroot-closure`.

#![forbid(unsafe_code)]

use mzd_check::elf::{check_static_busybox_bytes, check_static_musl_elf_bytes};
use mzd_check::structure::{StructureCheckOptions, dump_structure_baseline, run_structure_check};
use mzd_check::sysroot::{SysrootClosureOptions, run_sysroot_closure};
use mzd_check::sysroot_slim::verify_slim_radio_dir;
use mzd_check::sysroot_stage::stage_postdrive_sta;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("mzd-check-new-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn append_elf_sections(
    img: &mut Vec<u8>,
    extra_sections: &[(&str, u32, &[u8])],
) -> (u32, u16, u16) {
    if extra_sections.is_empty() {
        return (0, 0, 0);
    }
    let mut shstr = vec![0u8];
    let mut sec_defs = Vec::new();
    for &(sname, stype, scontent) in extra_sections {
        let name_off = shstr.len() as u32;
        shstr.extend_from_slice(sname.as_bytes());
        shstr.push(0);
        let data_off = img.len() as u32;
        img.extend_from_slice(scontent);
        sec_defs.push((name_off, stype, data_off, scontent.len() as u32));
    }
    let shstr_name_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    let shstr_off = img.len() as u32;
    img.extend_from_slice(&shstr);
    while !img.len().is_multiple_of(4) {
        img.push(0);
    }
    let shoff = img.len() as u32;
    img.extend_from_slice(&[0u8; 40]);
    for (name_off, stype, data_off, dlen) in sec_defs {
        for w in [name_off, stype, 0, 0, data_off, dlen, 0, 0, 1, 0] {
            img.extend_from_slice(&w.to_le_bytes());
        }
    }
    for w in [
        shstr_name_off,
        3,
        0,
        0,
        shstr_off,
        shstr.len() as u32,
        0,
        0,
        1,
        0,
    ] {
        img.extend_from_slice(&w.to_le_bytes());
    }
    let shnum = (2 + extra_sections.len()) as u16;
    (shoff, shnum, shnum - 1)
}

fn build_arm_elf(
    pt_interp: bool,
    dt_needed: &[&str],
    extra_sections: &[(&str, u32, &[u8])],
    payload: &[u8],
) -> Vec<u8> {
    let base_vaddr = 0x0001_0000u32;
    let mut img = vec![0u8; 0x1000];
    let dynstr_off = 0x0240usize;
    let dyn_off = 0x0400usize;

    let mut dynstr = vec![0u8];
    let mut offs = Vec::new();
    for lib in dt_needed {
        offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(lib.as_bytes());
        dynstr.push(0);
    }
    let mut dyn_ents = Vec::new();
    if !dt_needed.is_empty() {
        for noff in offs {
            dyn_ents.extend_from_slice(&1u32.to_le_bytes());
            dyn_ents.extend_from_slice(&noff.to_le_bytes());
        }
        dyn_ents.extend_from_slice(&5u32.to_le_bytes());
        dyn_ents.extend_from_slice(&(base_vaddr + dynstr_off as u32).to_le_bytes());
        dyn_ents.extend_from_slice(&10u32.to_le_bytes());
        dyn_ents.extend_from_slice(&(dynstr.len() as u32).to_le_bytes());
        dyn_ents.extend_from_slice(&[0u8; 8]);
        img[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
        img[dyn_off..dyn_off + dyn_ents.len()].copy_from_slice(&dyn_ents);
    }
    if pt_interp {
        let interp = b"/lib/ld-linux-armhf.so.3\0";
        img[0x0200..0x0200 + interp.len()].copy_from_slice(interp);
    }
    let payload_off = 0x0600usize;
    if payload_off + payload.len() > img.len() {
        img.resize(payload_off + payload.len(), 0);
    }
    img[payload_off..payload_off + payload.len()].copy_from_slice(payload);

    let load_sz = img.len() as u32;
    let mut phdrs: Vec<[u32; 8]> =
        vec![[1, 0, base_vaddr, base_vaddr, load_sz, load_sz, 5, 0x1000]];
    if pt_interp {
        phdrs.push([
            3,
            0x0200,
            base_vaddr + 0x0200,
            base_vaddr + 0x0200,
            25,
            25,
            4,
            1,
        ]);
    }
    if !dt_needed.is_empty() {
        let dlen = dyn_ents.len() as u32;
        let dv = base_vaddr + dyn_off as u32;
        phdrs.push([2, dyn_off as u32, dv, dv, dlen, dlen, 6, 4]);
    }
    for (idx, ph) in phdrs.iter().enumerate() {
        for (wi, w) in ph.iter().enumerate() {
            let off = 0x40 + idx * 32 + wi * 4;
            img[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
    let (shoff, shnum, shstrndx) = append_elf_sections(&mut img, extra_sections);

    let mut ehdr = [0u8; 52];
    ehdr[0..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    ehdr[16..18].copy_from_slice(&2u16.to_le_bytes());
    ehdr[18..20].copy_from_slice(&40u16.to_le_bytes());
    ehdr[20..24].copy_from_slice(&1u32.to_le_bytes());
    ehdr[24..28].copy_from_slice(&(base_vaddr + 0x0600).to_le_bytes());
    ehdr[28..32].copy_from_slice(&0x40u32.to_le_bytes());
    ehdr[32..36].copy_from_slice(&shoff.to_le_bytes());
    ehdr[36..40].copy_from_slice(&0x0500_0400u32.to_le_bytes());
    ehdr[40..42].copy_from_slice(&52u16.to_le_bytes());
    ehdr[42..44].copy_from_slice(&32u16.to_le_bytes());
    ehdr[44..46].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    ehdr[46..48].copy_from_slice(&40u16.to_le_bytes());
    ehdr[48..50].copy_from_slice(&shnum.to_le_bytes());
    ehdr[50..52].copy_from_slice(&shstrndx.to_le_bytes());
    img[0..52].copy_from_slice(&ehdr);
    img
}

#[test]
fn static_musl_and_busybox_elf_checks() {
    let ok_musl = build_arm_elf(false, &[], &[], b"clean-musl\0");
    assert!(check_static_musl_elf_bytes(&ok_musl, "ok").is_ok());

    let bad_dyn = build_arm_elf(true, &["libc.so.6"], &[], b"dyn\0");
    let rep_dyn = check_static_musl_elf_bytes(&bad_dyn, "dyn");
    assert!(!rep_dyn.is_ok());
    assert!(rep_dyn.violations.iter().any(|v| v.contains("PT_INTERP")));
    assert!(rep_dyn.violations.iter().any(|v| v.contains("DT_NEEDED")));

    let bb_table =
        b"BusyBox v1.36.1\0[\0[[\0ash\0cat\0chmod\0dd\0grep\0mount\0nice\0sh\0sync\0udhcpd\0\0";
    let mut bb_payload = vec![0u8; 4096];
    bb_payload[..bb_table.len()].copy_from_slice(bb_table);
    let ok_bb = build_arm_elf(false, &[], &[], &bb_payload);
    let rep_bb = check_static_busybox_bytes(&ok_bb, 1024, &["sh", "mount", "udhcpd"]);
    assert!(rep_bb.is_ok(), "violations: {:?}", rep_bb.violations);
    assert!(rep_bb.applets_found.contains("nice"));

    let rep_miss = check_static_busybox_bytes(&ok_bb, 1024, &["sh", "missing_applet"]);
    assert!(!rep_miss.is_ok());
    assert!(
        rep_miss
            .violations
            .iter()
            .any(|v| v.contains("missing_applet"))
    );
}

#[test]
fn structure_checker_enforces_loc_blanket_allows_and_baseline_dump() {
    let root = temp_dir("struct");
    fs::create_dir_all(root.join("crates/demo/src")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();

    fs::write(
        root.join("crates/demo/src/lib.rs"),
        "pub fn ok() -> u32 {\n    42\n}\n",
    )
    .unwrap();
    fs::write(
        root.join("scripts/hello.sh"),
        "#!/usr/bin/env bash\necho ok\n",
    )
    .unwrap();

    let opts = StructureCheckOptions::for_repo(root.clone());
    let baseline = dump_structure_baseline(&opts).unwrap();
    fs::write(root.join("scripts/structure-ratchet.json"), &baseline).unwrap();

    let ok_rep = run_structure_check(&opts).unwrap();
    assert!(ok_rep.is_ok(), "unexpected failures: {:?}", ok_rep.failures);
    assert_eq!(ok_rep.rs_scanned, 1);
    assert_eq!(ok_rep.sh_scanned, 1);

    // Add a blanket #[allow(clippy::all)] -> must fail
    fs::write(
        root.join("crates/demo/src/bad.rs"),
        "#[allow(clippy::all)]\npub fn bad() {}\n",
    )
    .unwrap();
    let bad_rep = run_structure_check(&opts).unwrap();
    assert!(!bad_rep.is_ok());
    assert!(
        bad_rep
            .failures
            .iter()
            .any(|f| f.contains("forbidden blanket")),
        "got: {:?}",
        bad_rep.failures
    );

    // Replace with >600 prod LOC -> must fail
    let big: String = (0..605)
        .map(|i| format!("pub const C{i}: u32 = {i};\n"))
        .collect();
    fs::write(root.join("crates/demo/src/bad.rs"), big).unwrap();
    let big_rep = run_structure_check(&opts).unwrap();
    assert!(!big_rep.is_ok());
    assert!(
        big_rep.failures.iter().any(|f| f.contains("prod LOC")),
        "got: {:?}",
        big_rep.failures
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sysroot_closure_stage_sta_and_slim_radio_gates() {
    let root = temp_dir("sysroot");
    let stage = root.join("stage");
    let sysroot = root.join("sysroot");
    fs::create_dir_all(stage.join("usr/bin")).unwrap();
    fs::create_dir_all(stage.join("usr/lib/arm-linux-gnueabihf")).unwrap();
    fs::create_dir_all(sysroot.join("usr/lib/arm-linux-gnueabihf")).unwrap();

    // App needs libfoo.so.1, which needs libbar.so.1 (copied transitively from sysroot!)
    fs::write(
        stage.join("usr/bin/app"),
        build_arm_elf(true, &["libfoo.so.1"], &[], b"app\0"),
    )
    .unwrap();
    fs::write(
        sysroot.join("usr/lib/arm-linux-gnueabihf/libfoo.so.1"),
        build_arm_elf(false, &["libbar.so.1"], &[], b"foo\0"),
    )
    .unwrap();
    fs::write(
        sysroot.join("usr/lib/arm-linux-gnueabihf/libbar.so.1"),
        build_arm_elf(false, &[], &[], b"bar\0"),
    )
    .unwrap();

    let opts = SysrootClosureOptions {
        stage_dir: stage.clone(),
        sysroot_dir: Some(sysroot.clone()),
        copy_libs: true,
        gates: mzd_check::sysroot::SysrootGates {
            production: true,
            retired: true,
            slim_radio: true,
        },
        ..Default::default()
    };

    let rep = run_sysroot_closure(&opts).unwrap();
    assert!(rep.is_ok(), "violations: {:?}", rep.violations);
    assert_eq!(rep.copied_libs, 2);
    assert!(
        stage.join("lib/arm-linux-gnueabihf/libfoo.so.1").is_file()
            || stage
                .join("usr/lib/arm-linux-gnueabihf/libfoo.so.1")
                .is_file()
    );
    assert!(
        stage.join("lib/arm-linux-gnueabihf/libbar.so.1").is_file()
            || stage
                .join("usr/lib/arm-linux-gnueabihf/libbar.so.1")
                .is_file()
    );

    // Dropping a forbidden lib (libnl-route-3.so.200) must trip --slim-radio-gate
    fs::write(
        stage.join("usr/lib/arm-linux-gnueabihf/libnl-route-3.so.200"),
        build_arm_elf(false, &[], &[], b"nl\0"),
    )
    .unwrap();
    let bad_rep = run_sysroot_closure(&opts).unwrap();
    assert!(!bad_rep.is_ok());
    assert!(
        bad_rep
            .violations
            .iter()
            .any(|v| v.contains("libnl-route-3.so.200"))
    );

    // Test jailed --stage-sta
    let sta_from = root.join("sta-sysroot");
    let sta_ovl = root.join("sta-ovl");
    fs::create_dir_all(sta_from.join("usr/sbin")).unwrap();
    fs::create_dir_all(sta_from.join("usr/bin")).unwrap();
    fs::create_dir_all(sta_from.join("usr/lib/arm-linux-gnueabihf/xtables")).unwrap();
    fs::create_dir_all(sta_from.join("etc/ssl/certs")).unwrap();
    fs::write(sta_from.join("usr/bin/iw"), b"IW").unwrap();
    fs::write(sta_from.join("usr/sbin/xtables-legacy-multi"), b"XTABLES").unwrap();
    for xt in [
        "libxt_standard.so",
        "libxt_conntrack.so",
        "libxt_state.so",
        "libxt_udp.so",
        "libxt_tcp.so",
    ] {
        fs::write(
            sta_from
                .join("usr/lib/arm-linux-gnueabihf/xtables")
                .join(xt),
            b"XT",
        )
        .unwrap();
    }
    fs::write(sta_from.join("etc/ssl/certs/ca-certificates.crt"), b"CERTS").unwrap();
    fs::write(
        sta_from.join("usr/lib/arm-linux-gnueabihf/libiw.so.1"),
        b"SO",
    )
    .unwrap();
    symlink(
        "libiw.so.1",
        sta_from.join("usr/lib/arm-linux-gnueabihf/libiw.so"),
    )
    .unwrap();

    let msg = stage_postdrive_sta(&sta_ovl, &sta_from, true).unwrap();
    assert!(msg.contains("Post-Drive STA"), "msg: {msg}");
    assert!(sta_ovl.join("usr/bin/iw").is_file());
    assert!(sta_ovl.join("usr/sbin/xtables-legacy-multi").is_file());
    assert!(sta_ovl.join("usr/sbin/iptables").is_symlink());
    assert!(sta_ovl.join("etc/ssl/certs/ca-certificates.crt").is_file());

    // Test --verify-slim-radio fail-closed on missing files
    let slim_dir = root.join("slim-empty");
    fs::create_dir_all(&slim_dir).unwrap();
    assert!(verify_slim_radio_dir(&slim_dir).is_err());

    // Verify CLI help works for new subcommands
    let bin = env!("CARGO_BIN_EXE_mzd-check");
    for sub in ["structure", "sysroot-closure"] {
        let out = Command::new(bin).args([sub, "--help"]).output().unwrap();
        assert!(out.status.success(), "`mzd-check {sub} --help` failed");
    }

    let _ = fs::remove_dir_all(&root);
}

fn make_slot_init_elf(phdrs: &[(u32, u32)], total_size: usize) -> Vec<u8> {
    let phoff = 52usize;
    let phentsize = 32usize;
    let mut img = vec![0u8; total_size.max(phoff + phdrs.len() * phentsize)];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 1; // ELFCLASS32
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1;
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
    img[40..42].copy_from_slice(&52u16.to_le_bytes());
    img[42..44].copy_from_slice(&(phentsize as u16).to_le_bytes());
    img[44..46].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (idx, &(p_type, p_flags)) in phdrs.iter().enumerate() {
        let off = phoff + idx * phentsize;
        img[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        img[off + 24..off + 28].copy_from_slice(&p_flags.to_le_bytes());
    }
    img
}

#[test]
fn freestanding_slot_init_elf_gate_checks_headers_and_size() {
    use mzd_check::elf::check_freestanding_slot_init_bytes;

    let good = make_slot_init_elf(&[(1, 5), (0x6474_E551, 6)], 4096);
    assert!(check_freestanding_slot_init_bytes(&good, 16384, "slot-init.elf").is_ok());

    let too_big = make_slot_init_elf(&[(1, 5), (0x6474_E551, 6)], 16385);
    assert!(!check_freestanding_slot_init_bytes(&too_big, 16384, "slot-init.elf").is_ok());

    let with_interp = make_slot_init_elf(&[(3, 4), (0x6474_E551, 6)], 4096);
    assert!(!check_freestanding_slot_init_bytes(&with_interp, 16384, "slot-init.elf").is_ok());

    let with_dyn = make_slot_init_elf(&[(2, 6), (0x6474_E551, 6)], 4096);
    assert!(!check_freestanding_slot_init_bytes(&with_dyn, 16384, "slot-init.elf").is_ok());

    let exec_stack = make_slot_init_elf(&[(1, 5), (0x6474_E551, 7)], 4096);
    assert!(!check_freestanding_slot_init_bytes(&exec_stack, 16384, "slot-init.elf").is_ok());

    let no_stack = make_slot_init_elf(&[(1, 5)], 4096);
    assert!(!check_freestanding_slot_init_bytes(&no_stack, 16384, "slot-init.elf").is_ok());
}

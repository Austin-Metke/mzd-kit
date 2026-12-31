// SPDX-License-Identifier: GPL-3.0-or-later
//! Complete pure-Rust consumer USB stick verification test suite (36+ cases).
//!
//! Covers all Stage 1..6 fail-closed guarantees of `mzd-pack verify --strict-consumer`:
//! read-only guarantee, manifest + SHA256SUMS, raw DTB & cmdline bench/telnet guards,
//! BlueZ-DBus `cprxd` ELF + `cprxd.sh` vaulted state checks, static musl `mzd-carrier` /
//! `option-a2-ffx00`, Kenatia 178-char `.up` trigger + `mzd-bootstrap/`, Two-Stage `MZD1` +
//! `stage2-overlay` + `slot_initramfs` (zstd/gzip/LZ4-legacy + reject xz + static ELF `/init`
//! and 4 required early-probe firmware blobs), Mesa 24/25 shader-cache + 2-way/3-way 1-inode
//! DRI hardlinks, `boot/install-tips.txt`, WL128x 1,113 B NVS, `--expect-diag`, and
//! `--receipt-json`.

#![forbid(unsafe_code)]

use mzd_boot_kexec::sha256::Sha256;
use mzd_pack::crc32::crc32_ieee;
use mzd_pack::tar::{compress_gzip_deterministic, compress_lz4_legacy, compress_zstd_level};
use mzd_pack::tar_writer::TarBuilder;
use mzd_pack::{VerifyOptions, verify_consumer_stick};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

const V74_UP_TRIGGER: &str = concat!(
    "$(S=${HOME%root}; N=0; for D in sda1 sdb1 sdc1 sdd1; do ",
    "P=${S}tmp${S}mnt${S}$D; I=$P${S}mzd-bootstrap${S}run.sh; ",
    "[ -f $I ] && { N=$((N+1)); F=$I; }; done; [ $N = 1 ] && sh $F).up"
);
const EIR_UUID: &[u8] = b"ec884348-cd41-40a2-9727-575d50bf1fd3";
const STAGE_MARKER: &[u8] = b"bluez_profiles_ready";

const BOOTSTRAP_FILES: &[&str] = &[
    "mzd-bootstrap.sh",
    "mzd-bootstrap-lib.sh",
    "mzd-bootstrap-hook.sh",
    "mzd-bootstrap-hook-lib.sh",
    "mzd-oem-prompt.sh",
    "mzd-oem-prompt-http.sh",
    "mzd-oem-prompt-bundle.sh",
    "mzd-oem-prompt-opera.sh",
    "mzd-oem-prompt-actions.sh",
    "mzd-oem-prompt.js",
];

fn temp_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!(
        "mzd-consumer-verify-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn sha256_hex(b: &[u8]) -> String {
    Sha256::hash_bytes(b).to_hex()
}

fn snapshot_tree_sha256(root: &Path) -> String {
    let mut files = Vec::new();
    fn walk(cur: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(cur).unwrap().filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let ft = fs::symlink_metadata(&p).unwrap().file_type();
            if ft.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    walk(root, &mut files);
    let mut h = Sha256::new();
    for p in files {
        let rel = p.strip_prefix(root).unwrap().to_string_lossy();
        h.update(rel.as_bytes());
        h.update(&[0]);
        h.update(&fs::read(&p).unwrap());
    }
    h.finalize().to_hex()
}

fn build_fdt(bootargs: Option<&str>) -> Vec<u8> {
    let strings = b"bootargs\0";
    let mut struct_buf = Vec::new();
    struct_buf.extend_from_slice(&1u32.to_be_bytes());
    struct_buf.extend_from_slice(&[0u8; 4]);
    struct_buf.extend_from_slice(&1u32.to_be_bytes());
    struct_buf.extend_from_slice(b"chosen\0\0");
    if let Some(ba) = bootargs {
        let mut val = ba.as_bytes().to_vec();
        val.push(0);
        struct_buf.extend_from_slice(&3u32.to_be_bytes());
        struct_buf.extend_from_slice(&(val.len() as u32).to_be_bytes());
        struct_buf.extend_from_slice(&0u32.to_be_bytes());
        struct_buf.extend_from_slice(&val);
        while !struct_buf.len().is_multiple_of(4) {
            struct_buf.push(0);
        }
    }
    struct_buf.extend_from_slice(&2u32.to_be_bytes());
    struct_buf.extend_from_slice(&2u32.to_be_bytes());
    struct_buf.extend_from_slice(&9u32.to_be_bytes());

    let rsvmap = [0u8; 16];
    let off_mem_rsvmap = 40u32;
    let off_dt_struct = off_mem_rsvmap + rsvmap.len() as u32;
    let off_dt_strings = off_dt_struct + struct_buf.len() as u32;
    let totalsize = off_dt_strings + strings.len() as u32;

    let mut out = Vec::with_capacity(totalsize as usize);
    for w in [
        0xD00D_FEEDu32,
        totalsize,
        off_dt_struct,
        off_dt_strings,
        off_mem_rsvmap,
        17,
        16,
        0,
        strings.len() as u32,
        struct_buf.len() as u32,
    ] {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out.extend_from_slice(&rsvmap);
    out.extend_from_slice(&struct_buf);
    out.extend_from_slice(strings);
    out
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

fn build_arm32_elf(
    pt_interp: bool,
    dt_needed: &[&str],
    extra_sections: &[(&str, u32, &[u8])],
    trailing_payload: &[u8],
) -> Vec<u8> {
    let base_vaddr = 0x0001_0000u32;
    let mut img = vec![0u8; 0x1000];
    let dynstr_off = 0x0240usize;
    let dyn_off = 0x0400usize;

    let mut dynstr = vec![0u8];
    let mut needed_offs = Vec::new();
    for lib in dt_needed {
        needed_offs.push(dynstr.len() as u32);
        dynstr.extend_from_slice(lib.as_bytes());
        dynstr.push(0);
    }

    let mut dyn_entries = Vec::new();
    if !dt_needed.is_empty() {
        for noff in needed_offs {
            dyn_entries.extend_from_slice(&1u32.to_le_bytes());
            dyn_entries.extend_from_slice(&noff.to_le_bytes());
        }
        dyn_entries.extend_from_slice(&5u32.to_le_bytes());
        dyn_entries.extend_from_slice(&(base_vaddr + dynstr_off as u32).to_le_bytes());
        dyn_entries.extend_from_slice(&10u32.to_le_bytes());
        dyn_entries.extend_from_slice(&(dynstr.len() as u32).to_le_bytes());
        dyn_entries.extend_from_slice(&[0u8; 8]);
        img[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
        img[dyn_off..dyn_off + dyn_entries.len()].copy_from_slice(&dyn_entries);
    }

    if pt_interp {
        let interp = b"/lib/ld-linux-armhf.so.3\0";
        img[0x0200..0x0200 + interp.len()].copy_from_slice(interp);
    }

    let payload_off = 0x0600usize;
    if payload_off + trailing_payload.len() > img.len() {
        img.resize(payload_off + trailing_payload.len(), 0);
    }
    img[payload_off..payload_off + trailing_payload.len()].copy_from_slice(trailing_payload);

    let load_size = img.len() as u32;
    let mut phdrs: Vec<[u32; 8]> = vec![[
        1, 0, base_vaddr, base_vaddr, load_size, load_size, 5, 0x1000,
    ]];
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
        let dlen = dyn_entries.len() as u32;
        let dv = base_vaddr + dyn_off as u32;
        phdrs.push([2, dyn_off as u32, dv, dv, dlen, dlen, 6, 4]);
    }
    let phoff = 0x0040usize;
    for (idx, ph) in phdrs.iter().enumerate() {
        for (wi, w) in ph.iter().enumerate() {
            let off = phoff + idx * 32 + wi * 4;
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
    ehdr[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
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

fn good_static_elf() -> Vec<u8> {
    build_arm32_elf(false, &[], &[], b"mzd-static-ok\0")
}

fn good_cprxd_elf() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(0);
    payload.extend_from_slice(EIR_UUID);
    payload.push(0);
    payload.extend_from_slice(STAGE_MARKER);
    payload.push(0);
    build_arm32_elf(true, &["libdbus-1.so.3", "libc.so.6"], &[], &payload)
}

fn build_zimage(size: usize) -> Vec<u8> {
    let mut b = vec![0u8; size];
    b[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    b
}

fn build_synthetic_mzd1(abi_ver: u16, payload: &[u8]) -> Vec<u8> {
    let total = (0x200 + payload.len().max(64)).div_ceil(4) * 4;
    let mut img = vec![0u8; total];
    img[0x24..0x28].copy_from_slice(&0x016F_2818u32.to_le_bytes());
    img[0x28..0x2C].copy_from_slice(&0u32.to_le_bytes());
    img[0x2C..0x30].copy_from_slice(&(total as u32).to_le_bytes());
    img[0x200..0x200 + payload.len()].copy_from_slice(payload);
    let payload_crc = crc32_ieee(&img[0x80..]);
    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"MZD1");
    hdr[4..6].copy_from_slice(&abi_ver.to_le_bytes());
    hdr[6..8].copy_from_slice(&64u16.to_le_bytes());
    hdr[8..10].copy_from_slice(&2u16.to_le_bytes());
    hdr[10..12].copy_from_slice(&0u16.to_le_bytes());
    hdr[12..14].copy_from_slice(&0u16.to_le_bytes());
    hdr[14..16].copy_from_slice(&1u16.to_le_bytes());
    hdr[16..20].copy_from_slice(&0x3Fu32.to_le_bytes());
    hdr[20..24].copy_from_slice(&(total as u32).to_le_bytes());
    hdr[24..28].copy_from_slice(&payload_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[..60]);
    hdr[60..64].copy_from_slice(&hdr_crc.to_le_bytes());
    img[0x40..0x80].copy_from_slice(&hdr);
    img
}

fn append_newc_entry(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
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

fn build_newc_cpio(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, &(path, mode, data)) in entries.iter().enumerate() {
        append_newc_entry(&mut out, (idx + 1) as u32, mode, path, data);
    }
    append_newc_entry(&mut out, 0, 0, "TRAILER!!!", &[]);
    out
}

fn build_tar_bytes(entries: &[(&str, &[u8])], symlinks: &[(&str, &str)]) -> Vec<u8> {
    let mut tb = TarBuilder::new();
    for &(path, data) in entries {
        tb.add_file(path, 0o755, data.to_vec()).unwrap();
    }
    for &(path, target) in symlinks {
        tb.add_symlink(path, target).unwrap();
    }
    tb.finish().unwrap()
}

#[derive(Clone, Copy)]
enum IrEncoding {
    GzipConcat,
    ZstdConcat,
    ZstdMultiFrame,
}

struct StickSpec<'a> {
    dtb_bootargs: &'a str,
    toml_cmdline: Option<&'a str>,
    cprxd_tar: Vec<u8>,
    cprxd_ir: Vec<u8>,
    cprxd_hook_tar: Option<Vec<u8>>,
    cprxd_hook_ir: Option<Vec<u8>>,
    carrier_elf: Option<Vec<u8>>,
    option_a2_elf: Option<Vec<u8>>,
    include_bootstrap: bool,
    omit_rootfs_tar: bool,
    omit_cprxd: bool,
    ir_encoding: IrEncoding,
    extra_tar_files: Vec<(String, Vec<u8>)>,
    extra_tar_symlinks: Vec<(String, String)>,
    extra_ir_entries: Vec<(String, u32, Vec<u8>)>,
}

impl Default for StickSpec<'_> {
    fn default() -> Self {
        Self {
            dtb_bootargs: "console=ttymxc1,115200 rootwait",
            toml_cmdline: Some("greenlight.direct_ibc=1"),
            cprxd_tar: good_cprxd_elf(),
            cprxd_ir: good_cprxd_elf(),
            cprxd_hook_tar: None,
            cprxd_hook_ir: None,
            carrier_elf: Some(good_static_elf()),
            option_a2_elf: Some(good_static_elf()),
            include_bootstrap: true,
            omit_rootfs_tar: false,
            omit_cprxd: false,
            ir_encoding: IrEncoding::GzipConcat,
            extra_tar_files: Vec::new(),
            extra_tar_symlinks: Vec::new(),
            extra_ir_entries: Vec::new(),
        }
    }
}

fn write_stick(dst: &Path, spec: &StickSpec<'_>) {
    fs::create_dir_all(dst.join("boot")).unwrap();
    let zimg = build_zimage(8192);
    let dtb = build_fdt(Some(spec.dtb_bootargs));

    let base_cpio = build_newc_cpio(&[("init", 0o100755, b"#!/bin/sh\nexec /bin/mzdd\n")]);
    let mut ov_entries: Vec<(&str, u32, &[u8])> = Vec::new();
    if spec.omit_cprxd {
        ov_entries.push(("usr/bin/demo", 0o100755, b"#!/bin/sh\n"));
    } else {
        ov_entries.push(("usr/bin/cprxd", 0o100755, &spec.cprxd_ir));
    }
    if let Some(ref h) = spec.cprxd_hook_ir {
        ov_entries.push(("etc/mzd/services.d/cprxd.sh", 0o100755, h));
    }
    for (p, m, d) in &spec.extra_ir_entries {
        ov_entries.push((p.as_str(), *m, d.as_slice()));
    }
    let ov_cpio = build_newc_cpio(&ov_entries);

    let (guest_ir_rel, guest_ir) = match spec.ir_encoding {
        IrEncoding::ZstdMultiFrame => {
            let mut f = compress_zstd_level(&base_cpio, true, true).unwrap();
            f.extend_from_slice(&compress_zstd_level(&ov_cpio, true, true).unwrap());
            ("boot/guest-initramfs.cpio.zst", f)
        }
        IrEncoding::ZstdConcat => {
            let mut z = compress_zstd_level(&base_cpio, true, true).unwrap();
            while !z.len().is_multiple_of(4) {
                z.push(0);
            }
            z.extend_from_slice(&ov_cpio);
            ("boot/guest-initramfs.cpio.zst", z)
        }
        IrEncoding::GzipConcat => {
            let mut g = compress_gzip_deterministic(&base_cpio).unwrap();
            g.extend_from_slice(&ov_cpio);
            ("boot/guest-initramfs.cpio.gz", g)
        }
    };

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    files.insert("boot/zImage".to_string(), zimg.clone());
    files.insert("boot/imx6q-mazda-cmu.dtb".to_string(), dtb.clone());
    files.insert(guest_ir_rel.to_string(), guest_ir.clone());

    if !spec.omit_rootfs_tar {
        let mut tar_entries: Vec<(&str, &[u8])> = vec![("etc/os-release", b"NAME=Greenlight\n")];
        if !spec.omit_cprxd {
            tar_entries.push(("usr/bin/cprxd", &spec.cprxd_tar));
        }
        if let Some(ref h) = spec.cprxd_hook_tar {
            tar_entries.push(("etc/mzd/services.d/cprxd.sh", h));
        }
        for (p, d) in &spec.extra_tar_files {
            tar_entries.push((p.as_str(), d.as_slice()));
        }
        let tar_syms: Vec<(&str, &str)> = spec
            .extra_tar_symlinks
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        files.insert(
            "rootfs.tar".to_string(),
            build_tar_bytes(&tar_entries, &tar_syms),
        );
    }
    if let Some(ref c) = spec.carrier_elf {
        files.insert("mzd-carrier".to_string(), c.clone());
    }
    if let Some(ref a) = spec.option_a2_elf {
        files.insert("option-a2-ffx00".to_string(), a.clone());
    }

    for (rel, blob) in &files {
        let full = dst.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, blob).unwrap();
    }

    let mut toml = format!(
        "schema = 1\nname = \"Greenlight\"\nversion = \"0.5.0\"\nmzd_boot_version = \"0.5.0\"\nboard = \"mazda-gen1-imx6q\"\nkernel = \"boot/zImage\"\ndtb = \"boot/imx6q-mazda-cmu.dtb\"\ninitramfs = \"{guest_ir_rel}\"\n"
    );
    if let Some(cl) = spec.toml_cmdline {
        toml.push_str(&format!("cmdline = \"{cl}\"\n"));
    }
    toml.push_str(&format!(
        "\n[sha256]\nkernel = \"{}\"\ndtb = \"{}\"\ninitramfs = \"{}\"\n\n[safety]\nmax_unsettled_boots = 2\ndefer_on_reverse = true\nescape_hatch = \"hold-back\"\n",
        sha256_hex(&zimg),
        sha256_hex(&dtb),
        sha256_hex(&guest_ir),
    ));
    fs::write(dst.join("cmu-boot.toml"), &toml).unwrap();

    let mut sums: Vec<(String, String)> =
        vec![("cmu-boot.toml".to_string(), sha256_hex(toml.as_bytes()))];
    for (rel, blob) in &files {
        sums.push((rel.clone(), sha256_hex(blob)));
    }
    sums.sort();
    let sums_txt: String = sums.iter().map(|(r, h)| format!("{h}  {r}\n")).collect();
    fs::write(dst.join("SHA256SUMS"), sums_txt).unwrap();

    if spec.include_bootstrap {
        let bdir = dst.join("mzd-bootstrap");
        fs::create_dir_all(&bdir).unwrap();
        fs::write(bdir.join("run.sh"), b"#!/bin/sh\necho bootstrap\n").unwrap();
        let mut bsums = String::new();
        let mut sorted = BOOTSTRAP_FILES.to_vec();
        sorted.sort();
        for name in sorted {
            let body = format!("#!/bin/sh\necho {name}\n");
            fs::write(bdir.join(name), body.as_bytes()).unwrap();
            bsums.push_str(&format!("{}  {name}\n", sha256_hex(body.as_bytes())));
        }
        fs::write(bdir.join("SHA256SUMS"), bsums).unwrap();
        fs::write(dst.join("jci-autoupdate"), b"").unwrap();
        fs::write(dst.join(V74_UP_TRIGGER), b"").unwrap();
    }
}

fn rewrite_toml_and_sums(stick: &Path, mutate: impl FnOnce(String) -> String) {
    let toml_p = stick.join("cmu-boot.toml");
    let updated = mutate(fs::read_to_string(&toml_p).unwrap());
    fs::write(&toml_p, &updated).unwrap();
    let new_sha = sha256_hex(updated.as_bytes());
    let sums_p = stick.join("SHA256SUMS");
    let lines: Vec<String> = fs::read_to_string(&sums_p)
        .unwrap()
        .lines()
        .map(|ln| {
            if ln.ends_with("  cmu-boot.toml") {
                format!("{new_sha}  cmu-boot.toml")
            } else {
                ln.to_string()
            }
        })
        .collect();
    fs::write(&sums_p, format!("{}\n", lines.join("\n"))).unwrap();
}

fn attach_two_stage(
    stick: &Path,
    stage1: &[u8],
    stage2_ov: &[u8],
    slot_ir: Option<&[u8]>,
    omit_stage2_in_toml: bool,
    omit_sums_entry: bool,
) {
    let s1_rel = "boot/mzd-stage1.bin";
    let ov_rel = "boot/stage2-overlay.cpio.gz";
    let si_rel = "boot/slot-initramfs.cpio.gz";
    fs::write(stick.join(s1_rel), stage1).unwrap();
    fs::write(stick.join(ov_rel), stage2_ov).unwrap();
    let mut extra_root = format!("stage1_bin = \"{s1_rel}\"\n");
    let mut extra_sha = format!("stage1_bin = \"{}\"\n", sha256_hex(stage1));
    if !omit_stage2_in_toml {
        extra_root.push_str(&format!("stage2_overlay = \"{ov_rel}\"\n"));
        extra_sha.push_str(&format!("stage2_overlay = \"{}\"\n", sha256_hex(stage2_ov)));
    }
    if let Some(si) = slot_ir {
        fs::write(stick.join(si_rel), si).unwrap();
        extra_root.push_str(&format!("slot_initramfs = \"{si_rel}\"\n"));
        extra_sha.push_str(&format!("slot_initramfs = \"{}\"\n", sha256_hex(si)));
    }
    let rf_p = stick.join("rootfs.tar");
    if rf_p.is_file() {
        extra_sha.push_str(&format!(
            "rootfs_tar = \"{}\"\n",
            sha256_hex(&fs::read(&rf_p).unwrap())
        ));
    }
    rewrite_toml_and_sums(stick, |txt| {
        txt.replacen("\n[sha256]\n", &format!("\n{extra_root}\n[sha256]\n"), 1)
            .replacen("\n[safety]\n", &format!("\n{extra_sha}\n[safety]\n"), 1)
    });
    if !omit_sums_entry {
        let mut sums = fs::read_to_string(stick.join("SHA256SUMS")).unwrap();
        sums.push_str(&format!("{}  {s1_rel}\n", sha256_hex(stage1)));
        sums.push_str(&format!("{}  {ov_rel}\n", sha256_hex(stage2_ov)));
        if let Some(si) = slot_ir {
            sums.push_str(&format!("{}  {si_rel}\n", sha256_hex(si)));
        }
        fs::write(stick.join("SHA256SUMS"), sums).unwrap();
    }
}

fn assert_pass(dir: &Path, label: &str) {
    let mut opts = VerifyOptions::for_dir(dir.to_path_buf());
    opts.strict_consumer = true;
    let rep = verify_consumer_stick(&opts);
    assert!(
        rep.is_ok(),
        "{label}: unexpected failures: {:?}",
        rep.failures
    );
}

fn assert_fail(dir: &Path, needle: &str, label: &str) {
    let mut opts = VerifyOptions::for_dir(dir.to_path_buf());
    opts.strict_consumer = true;
    let rep = verify_consumer_stick(&opts);
    assert!(!rep.is_ok(), "{label}: expected FAIL CLOSED, got PASS");
    let joined = rep.failures.join("\n");
    assert!(
        joined.contains(needle),
        "{label}: missing `{needle}` in failures:\n{joined}"
    );
}

fn good_slot_fw_entries() -> Vec<(&'static str, u32, Vec<u8>)> {
    vec![
        (
            "init",
            0o100755,
            b"#!/bin/sh\nexec switch_root /newroot /init\n".to_vec(),
        ),
        (
            "lib/firmware/ti-connectivity/wl128x-nvs.bin",
            0o100644,
            vec![0xAA; 1113],
        ),
        (
            "lib/firmware/ti-connectivity/TIInit_10.6.15.bts",
            0o100644,
            vec![0x42; 32],
        ),
        (
            "lib/firmware/v4l-coda960-imx6q.bin",
            0o100644,
            vec![0x56; 64],
        ),
        (
            "lib/firmware/regulatory.db",
            0o100644,
            b"RGDB\x00\x01".to_vec(),
        ),
    ]
}

fn build_cpio_owned(entries: &[(&str, u32, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(&str, u32, &[u8])> = entries
        .iter()
        .map(|(p, m, d)| (*p, *m, d.as_slice()))
        .collect();
    build_newc_cpio(&refs)
}

#[test]
fn cases_01_to_14_core_bench_cprxd_and_static_elfs() {
    let root = temp_dir("core");

    // 1 + 1b: valid consumer stick + strictly read-only guarantee
    let valid = root.join("valid-consumer");
    write_stick(&valid, &StickSpec::default());
    let snap_before = snapshot_tree_sha256(&valid);
    assert_pass(&valid, "1. valid consumer stick");
    assert_eq!(
        snap_before,
        snapshot_tree_sha256(&valid),
        "1b. read-only guarantee"
    );

    // 2: valid non-CarPlay stick
    let non_cp = root.join("valid-non-carplay");
    write_stick(
        &non_cp,
        &StickSpec {
            omit_cprxd: true,
            include_bootstrap: false,
            carrier_elf: None,
            option_a2_elf: None,
            ..StickSpec::default()
        },
    );
    assert_pass(&non_cp, "2. valid non-CarPlay stick");

    // 3a/3b: DTB bench flag + --allow-bench
    let dtb_bench = root.join("bad-dtb-bench");
    write_stick(
        &dtb_bench,
        &StickSpec {
            dtb_bootargs: "console=ttymxc1,115200 mzd.bench=1",
            ..StickSpec::default()
        },
    );
    assert_fail(&dtb_bench, "raw DTB", "3a. DTB mzd.bench=1");
    let mut allow_opts = VerifyOptions::for_dir(dtb_bench.clone());
    allow_opts.strict_consumer = true;
    allow_opts.allow_bench = true;
    assert!(
        verify_consumer_stick(&allow_opts).is_ok(),
        "3b. --allow-bench DTB"
    );

    // 4a/4b: cmu-boot.toml cmdline bench flag + --allow-bench
    let toml_bench = root.join("bad-toml-bench");
    write_stick(
        &toml_bench,
        &StickSpec {
            toml_cmdline: Some("greenlight.direct_ibc=1 mzd.bench=1"),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &toml_bench,
        "cmu-boot.toml cmdline contains forbidden bench/telnet",
        "4a. toml bench",
    );
    let mut allow_toml = VerifyOptions::for_dir(toml_bench.clone());
    allow_toml.strict_consumer = true;
    allow_toml.allow_bench = true;
    assert!(
        verify_consumer_stick(&allow_toml).is_ok(),
        "4b. --allow-bench toml"
    );

    // 5: DTB greenlight.telnet=1
    let dtb_telnet = root.join("bad-dtb-telnet");
    write_stick(
        &dtb_telnet,
        &StickSpec {
            dtb_bootargs: "console=ttymxc1,115200 greenlight.telnet=1",
            ..StickSpec::default()
        },
    );
    assert_fail(&dtb_telnet, "greenlight.telnet=1", "5. DTB telnet");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_06_to_14_cprxd_and_static_elfs() {
    let root = temp_dir("cprxd-static");
    // 6-9: lobotomized cprxd in rootfs.tar & initramfs
    let no_uuid = build_arm32_elf(true, &["libdbus-1.so.3", "libc.so.6"], &[], STAGE_MARKER);
    let d6 = root.join("bad-cprxd-no-uuid");
    write_stick(
        &d6,
        &StickSpec {
            cprxd_tar: no_uuid,
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d6,
        "ec884348-cd41-40a2-9727-575d50bf1fd3",
        "6. cprxd missing UUID",
    );

    let no_stage = build_arm32_elf(true, &["libdbus-1.so.3", "libc.so.6"], &[], EIR_UUID);
    let d7 = root.join("bad-cprxd-no-stage");
    write_stick(
        &d7,
        &StickSpec {
            cprxd_tar: no_stage,
            ..StickSpec::default()
        },
    );
    assert_fail(&d7, "bluez_profiles_ready", "7. cprxd missing stage");

    let mut spoof_rodata = Vec::new();
    spoof_rodata.extend_from_slice(b"libdbus-1.so.3\0");
    spoof_rodata.extend_from_slice(EIR_UUID);
    spoof_rodata.push(0);
    spoof_rodata.extend_from_slice(STAGE_MARKER);
    let no_dbus = build_arm32_elf(true, &["libc.so.6"], &[], &spoof_rodata);
    let d8 = root.join("bad-cprxd-no-dbus");
    write_stick(
        &d8,
        &StickSpec {
            cprxd_tar: no_dbus.clone(),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d8,
        "missing DT_NEEDED `libdbus-1.so.3`",
        "8. cprxd missing DT_NEEDED",
    );

    let d9 = root.join("bad-cprxd-ir");
    write_stick(
        &d9,
        &StickSpec {
            cprxd_ir: no_dbus,
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d9,
        "boot/guest-initramfs.cpio.gz:/usr/bin/cprxd",
        "9. cprxd bad in initramfs",
    );

    // 10-14: static boot ELFs (option-a2-ffx00 & mzd-carrier)
    let symtab_elf = build_arm32_elf(false, &[], &[(".symtab", 2, &[0u8; 16])], b"a2");
    let d10 = root.join("bad-a2-symtab");
    write_stick(
        &d10,
        &StickSpec {
            option_a2_elf: Some(symtab_elf),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d10,
        "unstripped ELF (found .symtab",
        "10. option-a2 .symtab",
    );

    let dbg_elf = build_arm32_elf(false, &[], &[(".debug_info", 1, &[1u8; 8])], b"a2");
    let d11 = root.join("bad-a2-debug");
    write_stick(
        &d11,
        &StickSpec {
            option_a2_elf: Some(dbg_elf),
            ..StickSpec::default()
        },
    );
    assert_fail(&d11, ".debug_info", "11. option-a2 .debug_info");

    let interp_elf = build_arm32_elf(true, &[], &[], b"car");
    let d12 = root.join("bad-car-interp");
    write_stick(
        &d12,
        &StickSpec {
            carrier_elf: Some(interp_elf),
            ..StickSpec::default()
        },
    );
    assert_fail(&d12, "PT_INTERP", "12. mzd-carrier PT_INTERP");

    let needed_elf = build_arm32_elf(false, &["libc.so.6"], &[], b"car");
    let d13 = root.join("bad-car-needed");
    write_stick(
        &d13,
        &StickSpec {
            carrier_elf: Some(needed_elf),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d13,
        "DT_NEEDED: [\"libc.so.6\"]",
        "13. mzd-carrier DT_NEEDED",
    );

    let atomic_elf = build_arm32_elf(false, &[], &[], b"__atomic_load_8\0");
    let d14 = root.join("bad-a2-atomic8");
    write_stick(
        &d14,
        &StickSpec {
            option_a2_elf: Some(atomic_elf),
            ..StickSpec::default()
        },
    );
    assert_fail(&d14, "__atomic_load_8", "14. option-a2 __atomic_load_8");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_15_to_31_sums_symlinks_bootstrapper_zstd_hooks_and_manifest() {
    let root = temp_dir("sums-bs");

    // 15: corrupted SHA256SUMS
    let d15 = root.join("bad-sums");
    write_stick(&d15, &StickSpec::default());
    let sums15 = fs::read_to_string(d15.join("SHA256SUMS")).unwrap();
    let bad15 = sums15
        .lines()
        .map(|l| {
            if l.ends_with("  rootfs.tar") {
                format!("{}  rootfs.tar", "0".repeat(64))
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(d15.join("SHA256SUMS"), format!("{bad15}\n")).unwrap();
    assert_fail(
        &d15,
        "SHA256SUMS mismatch for `rootfs.tar`",
        "15. bad SHA256SUMS",
    );

    // 16: rootfs.tar missing from SHA256SUMS
    let d16 = root.join("missing-rf-sum");
    write_stick(&d16, &StickSpec::default());
    let sums16: String = fs::read_to_string(d16.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .filter(|l| !l.ends_with("  rootfs.tar"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(d16.join("SHA256SUMS"), sums16).unwrap();
    assert_fail(
        &d16,
        "rootfs.tar is present on stick but missing from root SHA256SUMS",
        "16. missing rootfs.tar sum",
    );

    // 17: symlinked payload boot/zImage
    let d17 = root.join("bad-sym");
    write_stick(&d17, &StickSpec::default());
    fs::rename(d17.join("boot/zImage"), d17.join("boot/zImage.real")).unwrap();
    symlink("zImage.real", d17.join("boot/zImage")).unwrap();
    assert_fail(
        &d17,
        "symlink forbidden: boot/zImage",
        "17. symlinked zImage",
    );

    // 18-21: bootstrapper checks
    let d18 = root.join("missing-up");
    write_stick(&d18, &StickSpec::default());
    fs::remove_file(d18.join(V74_UP_TRIGGER)).unwrap();
    assert_fail(
        &d18,
        "missing exact 178-char Kenatia .up trigger",
        "18. missing .up",
    );

    let d19 = root.join("stray-up");
    write_stick(&d19, &StickSpec::default());
    fs::write(d19.join("stray.up"), b"").unwrap();
    assert_fail(&d19, "unexpected stray *.up", "19. stray .up");

    let d20 = root.join("tampered-bs");
    write_stick(&d20, &StickSpec::default());
    fs::write(
        d20.join("mzd-bootstrap/mzd-oem-prompt.sh"),
        b"#!/bin/sh\necho tampered\n",
    )
    .unwrap();
    assert_fail(
        &d20,
        "mzd-bootstrap/mzd-oem-prompt.sh SHA-256 mismatch",
        "20. tampered bootstrap",
    );

    let d21 = root.join("uninstall-marker");
    write_stick(&d21, &StickSpec::default());
    fs::write(d21.join("UNINSTALL_MZD_BOOTSTRAP"), b"").unwrap();
    assert_fail(
        &d21,
        "UNINSTALL_MZD_BOOTSTRAP",
        "21. UNINSTALL_MZD_BOOTSTRAP",
    );

    // 22-23: retired legacy mzd_boot_initramfs
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_22_to_26_retired_zstd_multiframe_and_symlink_root() {
    let root = temp_dir("zstd-mf");
    let d22 = root.join("retired-key");
    write_stick(&d22, &StickSpec::default());
    rewrite_toml_and_sums(&d22, |t| {
        t.replace(
            "board = \"mazda-gen1-imx6q\"\n",
            "board = \"mazda-gen1-imx6q\"\nmzd_boot_initramfs = \"boot/old.cpio\"\n",
        )
    });
    assert_fail(
        &d22,
        "unknown key `mzd_boot_initramfs`",
        "22. retired mzd_boot_initramfs key",
    );

    let d23 = root.join("retired-file");
    write_stick(&d23, &StickSpec::default());
    fs::write(d23.join("boot/mzd-boot-initramfs.cpio.zst"), b"bloat").unwrap();
    assert_fail(
        &d23,
        "retired legacy mzd-boot initramfs file found on stick",
        "23. retired mzd-boot file",
    );

    // 24a-24c4: zstd concat & zero-gap multi-frame zstd (100% pure Rust via ruzstd!)
    let d24a = root.join("valid-zstd-concat");
    write_stick(
        &d24a,
        &StickSpec {
            ir_encoding: IrEncoding::ZstdConcat,
            ..StickSpec::default()
        },
    );
    assert_pass(&d24a, "24a. zstd+overlay concat");

    let d24b = root.join("bad-zstd-concat-cprxd");
    let bad_cp = build_arm32_elf(true, &["libc.so.6"], &[], EIR_UUID);
    write_stick(
        &d24b,
        &StickSpec {
            ir_encoding: IrEncoding::ZstdConcat,
            cprxd_ir: bad_cp,
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d24b,
        "boot/guest-initramfs.cpio.zst:/usr/bin/cprxd",
        "24b. bad cprxd in zstd overlay",
    );

    let d24c3 = root.join("valid-zstd-mf-no-rf");
    write_stick(
        &d24c3,
        &StickSpec {
            ir_encoding: IrEncoding::ZstdMultiFrame,
            omit_rootfs_tar: true,
            ..StickSpec::default()
        },
    );
    assert_pass(&d24c3, "24c3. zero-gap 2-frame zstd no rootfs.tar");

    let d24c4 = root.join("bad-zstd-mf-frame2");
    let no_uuid = build_arm32_elf(true, &["libdbus-1.so.3", "libc.so.6"], &[], STAGE_MARKER);
    write_stick(
        &d24c4,
        &StickSpec {
            ir_encoding: IrEncoding::ZstdMultiFrame,
            omit_rootfs_tar: true,
            cprxd_ir: no_uuid,
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d24c4,
        "ec884348-cd41-40a2-9727-575d50bf1fd3",
        "24c4. bad cprxd in frame 2",
    );

    // 26: symlinked <USB_DIR> itself
    let sym_root = root.join("sym-root");
    symlink(&d24a, &sym_root).unwrap();
    assert_fail(
        &sym_root,
        "<USB_DIR> must not be a symlink",
        "26. symlinked USB_DIR",
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_27_to_31_bootstrapper_live_gzip_hooks_and_manifest() {
    let root = temp_dir("hooks-manifest");

    // 27: live integration with real boot/usb-bootstrapper/build-usb-bootstrapper.sh
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bs_builder = repo_root.join("boot/usb-bootstrapper/build-usb-bootstrapper.sh");
    if bs_builder.is_file() {
        let d27 = root.join("real-bs");
        write_stick(
            &d27,
            &StickSpec {
                include_bootstrap: false,
                omit_cprxd: true,
                option_a2_elf: None,
                ..StickSpec::default()
            },
        );
        let st = Command::new(&bs_builder)
            .args(["--out-dir", d27.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(st.success(), "build-usb-bootstrapper.sh failed");
        assert_pass(&d27, "27. real build-usb-bootstrapper.sh output");
    }

    // 28: truncated gzip member fails closed
    let d28 = root.join("bad-trunc-gzip");
    write_stick(&d28, &StickSpec::default());
    let ir_p = d28.join("boot/guest-initramfs.cpio.gz");
    let raw_gz =
        compress_gzip_deterministic(&build_newc_cpio(&[("init", 0o100755, b"#!/bin/sh\n")]))
            .unwrap();
    let trunc = raw_gz[..raw_gz.len() - 4].to_vec();
    fs::write(&ir_p, &trunc).unwrap();
    let t_sha = sha256_hex(&trunc);
    rewrite_toml_and_sums(&d28, |t| {
        let mut out = String::new();
        for l in t.lines() {
            if l.starts_with("initramfs = \"") && l.len() > 40 {
                out.push_str(&format!("initramfs = \"{t_sha}\"\n"));
            } else {
                out.push_str(l);
                out.push('\n');
            }
        }
        out
    });
    let s28 = fs::read_to_string(d28.join("SHA256SUMS")).unwrap();
    let s28_fixed: String = s28
        .lines()
        .map(|l| {
            if l.ends_with("  boot/guest-initramfs.cpio.gz") {
                format!("{t_sha}  boot/guest-initramfs.cpio.gz\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    fs::write(d28.join("SHA256SUMS"), s28_fixed).unwrap();
    assert_fail(&d28, "gzip", "28. truncated gzip member");

    // 29: symlinked rootfs.tar reported visibly even when SHA256SUMS is missing
    let d29 = root.join("sym-rf-nosums");
    write_stick(&d29, &StickSpec::default());
    fs::remove_file(d29.join("SHA256SUMS")).unwrap();
    fs::rename(d29.join("rootfs.tar"), d29.join("rootfs.real.tar")).unwrap();
    symlink("rootfs.real.tar", d29.join("rootfs.tar")).unwrap();
    assert_fail(
        &d29,
        "rootfs.tar: symlink forbidden: rootfs.tar",
        "29. symlinked rootfs.tar without SHA256SUMS",
    );

    // 30a-30e: cprxd.sh hook checks (including real repo cprxd.sh!)
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_30_to_31_cprxd_hooks_and_manifest_id_rootfs_sha() {
    let root = temp_dir("hooks-id");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let real_hook =
        fs::read(repo_root.join("bsp/mazda-gen1/layers/cprxd/etc/mzd/services.d/cprxd.sh"))
            .unwrap();
    let d30a = root.join("valid-hook");
    write_stick(
        &d30a,
        &StickSpec {
            cprxd_hook_tar: Some(real_hook.clone()),
            cprxd_hook_ir: Some(real_hook.clone()),
            ..StickSpec::default()
        },
    );
    assert_pass(&d30a, "30a. real repo cprxd.sh");

    let stale_hook = String::from_utf8_lossy(&real_hook)
        .replace("/var/lib/greenlight/carplay", "/var/lib/mzd/cprxd")
        .into_bytes();
    let d30b = root.join("bad-hook-tar");
    write_stick(
        &d30b,
        &StickSpec {
            cprxd_hook_tar: Some(stale_hook.clone()),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d30b,
        "unpersisted /var/lib/mzd/cprxd",
        "30b. stale hook in tar",
    );

    let d30c = root.join("bad-hook-ir");
    write_stick(
        &d30c,
        &StickSpec {
            cprxd_hook_ir: Some(stale_hook),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d30c,
        "boot/guest-initramfs.cpio.gz:/etc/mzd/services.d/cprxd.sh",
        "30c. stale hook in ir",
    );

    let no_name = String::from_utf8_lossy(&real_hook)
        .replace("export CPRX_NAME=", "# removed CPRX_NAME=")
        .into_bytes();
    let d30d = root.join("bad-hook-noname");
    write_stick(
        &d30d,
        &StickSpec {
            cprxd_hook_tar: Some(no_name),
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d30d,
        "missing `export CPRX_NAME=...`",
        "30d. hook missing CPRX_NAME",
    );

    let silent_exit0 = b"#!/bin/sh\nSTATE_DIR=\"${CPRX_ROOT}/var/lib/greenlight/carplay\"\nexport CPRX_HOMEKIT=\"${STATE_DIR}/homekit.bin\"\nexport CPRX_NAME=\"Test\"\nif [ -x /usr/bin/cprxd ]; then\n  exec /usr/bin/cprxd\nelse\n  exit 0\nfi\n".to_vec();
    let d30e = root.join("bad-hook-exit0");
    write_stick(
        &d30e,
        &StickSpec {
            cprxd_hook_tar: Some(silent_exit0),
            ..StickSpec::default()
        },
    );
    assert_fail(&d30e, "silently exits 0", "30e. hook silent exit 0");

    // 31a-31d: id + [sha256].rootfs_tar
    let d31a = root.join("valid-id-rf");
    write_stick(&d31a, &StickSpec::default());
    let rf_sha = sha256_hex(&fs::read(d31a.join("rootfs.tar")).unwrap());
    rewrite_toml_and_sums(&d31a, |t| {
        t.replacen("name = ", "id = \"greenlight\"\nname = ", 1)
            .replacen(
                "\n[safety]\n",
                &format!("rootfs_tar = \"{rf_sha}\"\n\n[safety]\n"),
                1,
            )
    });
    assert_pass(&d31a, "31a. valid id + rootfs_tar sha");

    let d31b = root.join("bad-id");
    write_stick(&d31b, &StickSpec::default());
    rewrite_toml_and_sums(&d31b, |t| {
        t.replacen("name = ", "id = \"Bad Slug!\"\nname = ", 1)
    });
    assert_fail(&d31b, "cmu-boot.toml parse failed", "31b. invalid id");

    let d31c = root.join("bad-rf-sha");
    write_stick(&d31c, &StickSpec::default());
    rewrite_toml_and_sums(&d31c, |t| {
        t.replacen(
            "\n[safety]\n",
            &format!("rootfs_tar = \"{}\"\n\n[safety]\n", "f".repeat(64)),
            1,
        )
    });
    assert_fail(
        &d31c,
        "disagrees with rootfs.tar",
        "31c. rootfs_tar sha disagree",
    );

    let d31d = root.join("dup-rf-sha");
    write_stick(&d31d, &StickSpec::default());
    rewrite_toml_and_sums(&d31d, |t| {
        t.replacen(
            "\n[safety]\n",
            &format!("rootfs_tar = \"{rf_sha}\"\nrootfs_tar_sha256 = \"{rf_sha}\"\n\n[safety]\n"),
            1,
        )
    });
    assert_fail(
        &d31d,
        "duplicate [sha256] rootfs_tar",
        "31d. duplicate rootfs_tar key",
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_32_to_36_two_stage_mesa_tips_nvs_diag_and_receipt() {
    let root = temp_dir("ts-mesa-nvs");

    let good_s1 = build_synthetic_mzd1(2, b"STAGE1_OK");
    let good_ov = compress_gzip_deterministic(&build_newc_cpio(&[
        ("mzd-boot", 0o100755, &good_static_elf()),
        ("bin/mzd-carrier", 0o100755, &good_static_elf()),
    ]))
    .unwrap();
    let good_slot =
        compress_gzip_deterministic(&build_cpio_owned(&good_slot_fw_entries())).unwrap();

    // 32a: valid Two-Stage
    let d32a = root.join("valid-ts");
    write_stick(&d32a, &StickSpec::default());
    attach_two_stage(&d32a, &good_s1, &good_ov, Some(&good_slot), false, false);
    assert_pass(&d32a, "32a. valid Two-Stage");

    // 32b: tampered MZD1 CRC
    let d32b = root.join("bad-mzd1-crc");
    write_stick(&d32b, &StickSpec::default());
    let mut bad_s1 = good_s1.clone();
    bad_s1[0x200] ^= 0xFF;
    attach_two_stage(&d32b, &bad_s1, &good_ov, Some(&good_slot), false, false);
    assert_fail(
        &d32b,
        "MZD1 payload_crc32 mismatch",
        "32b. MZD1 CRC mismatch",
    );

    // 32c: unpaired stage1_bin without stage2_overlay
    let d32c = root.join("bad-unpaired");
    write_stick(&d32c, &StickSpec::default());
    attach_two_stage(&d32c, &good_s1, &good_ov, None, true, false);
    assert_fail(
        &d32c,
        "`stage1_bin` and `stage2_overlay` must either both be set or both omitted",
        "32c. unpaired",
    );

    // 32d: dynamic /mzd-boot in stage2_overlay
    let d32d = root.join("bad-s2-dyn");
    write_stick(&d32d, &StickSpec::default());
    let bad_ov_dyn = compress_gzip_deterministic(&build_newc_cpio(&[(
        "mzd-boot",
        0o100755,
        &build_arm32_elf(true, &["libc.so.6"], &[], b"dyn"),
    )]))
    .unwrap();
    attach_two_stage(&d32d, &good_s1, &bad_ov_dyn, None, false, false);
    assert_fail(
        &d32d,
        "failed stripped static ARMv7 musl ELF check",
        "32d. dynamic mzd-boot",
    );

    // 32e: stage2_overlay missing /mzd-boot
    let d32e = root.join("bad-s2-missing");
    write_stick(&d32e, &StickSpec::default());
    let empty_ov =
        compress_gzip_deterministic(&build_newc_cpio(&[("bin/other", 0o100755, b"x")])).unwrap();
    attach_two_stage(&d32e, &good_s1, &empty_ov, None, false, false);
    assert_fail(
        &d32e,
        "missing required `/mzd-boot` PID-1 binary",
        "32e. missing /mzd-boot",
    );

    // 32f: stage1_bin missing from SHA256SUMS
    let d32f = root.join("bad-s1-nosums");
    write_stick(&d32f, &StickSpec::default());
    attach_two_stage(&d32f, &good_s1, &good_ov, None, false, true);
    assert_fail(
        &d32f,
        "SHA256SUMS missing manifest `stage1_bin` entry",
        "32f. missing stage1_bin sum",
    );

    // 32g: xz-compressed slot_initramfs rejected
    let d32g = root.join("bad-xz-slot");
    write_stick(&d32g, &StickSpec::default());
    let fake_xz = b"\xfd7zXZ\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d";
    attach_two_stage(&d32g, &good_s1, &good_ov, Some(fake_xz), false, false);
    assert_fail(
        &d32g,
        "xz is unsupported by Stage 1",
        "32g. xz slot_initramfs",
    );

    // 32h-32l: missing each required firmware blob + dangling symlink
    for (idx, drop_path) in [
        ("32h", "lib/firmware/ti-connectivity/wl128x-nvs.bin"),
        ("32i", "lib/firmware/ti-connectivity/TIInit_10.6.15.bts"),
        ("32j", "lib/firmware/v4l-coda960-imx6q.bin"),
        ("32k", "lib/firmware/regulatory.db"),
    ] {
        let d = root.join(format!("slot-miss-{idx}"));
        write_stick(&d, &StickSpec::default());
        let ents: Vec<_> = good_slot_fw_entries()
            .into_iter()
            .filter(|(p, _, _)| *p != drop_path)
            .collect();
        let slot = compress_gzip_deterministic(&build_cpio_owned(&ents)).unwrap();
        attach_two_stage(&d, &good_s1, &good_ov, Some(&slot), false, false);
        assert_fail(&d, &format!("/{drop_path} (missing)"), idx);
    }

    let d32l = root.join("slot-dangling-nvs");
    write_stick(&d32l, &StickSpec::default());
    let mut ents_l: Vec<_> = good_slot_fw_entries()
        .into_iter()
        .filter(|(p, _, _)| *p != "lib/firmware/ti-connectivity/wl128x-nvs.bin")
        .collect();
    ents_l.push((
        "lib/firmware/ti-connectivity/wl128x-nvs.bin",
        0o120777,
        b"nonexistent.bin".to_vec(),
    ));
    let slot_l = compress_gzip_deterministic(&build_cpio_owned(&ents_l)).unwrap();
    attach_two_stage(&d32l, &good_s1, &good_ov, Some(&slot_l), false, false);
    assert_fail(
        &d32l,
        "/lib/firmware/ti-connectivity/wl128x-nvs.bin (dangling symlink",
        "32l. dangling nvs",
    );

    // 32m: legacy abi_ver=1 Stage 1 MZD1 rejected
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_32m_to_32r_abi1_and_lz4_slot_initramfs() {
    let root = temp_dir("ts-lz4");
    let good_s1 = build_synthetic_mzd1(2, b"STAGE1_OK");
    let good_ov = compress_gzip_deterministic(&build_newc_cpio(&[
        ("mzd-boot", 0o100755, &good_static_elf()),
        ("bin/mzd-carrier", 0o100755, &good_static_elf()),
    ]))
    .unwrap();
    let d32m = root.join("bad-abi1");
    write_stick(&d32m, &StickSpec::default());
    let abi1_s1 = build_synthetic_mzd1(1, b"OLD_ABI");
    attach_two_stage(&d32m, &abi1_s1, &good_ov, None, false, false);
    assert_fail(&d32m, "MZD1 abi_ver=1 < 2", "32m. abi_ver=1");

    // 32n-32r: LZ4-legacy slot_initramfs with static ELF /init, dynamic /init, missing bts, empty /init, missing /init
    let mut lz4_ents = good_slot_fw_entries();
    lz4_ents[0].2 = good_static_elf();
    let lz4_ok = compress_lz4_legacy(&build_cpio_owned(&lz4_ents)).unwrap();
    let d32n = root.join("valid-lz4-slot");
    write_stick(&d32n, &StickSpec::default());
    attach_two_stage(&d32n, &good_s1, &good_ov, Some(&lz4_ok), false, false);
    assert_pass(&d32n, "32n. LZ4-legacy static ELF /init");

    let mut lz4_dyn = good_slot_fw_entries();
    lz4_dyn[0].2 = build_arm32_elf(true, &["libc.so.6"], &[], b"dyn-init");
    let d32o = root.join("bad-lz4-dyn");
    write_stick(&d32o, &StickSpec::default());
    let lz4_dyn_bytes = compress_lz4_legacy(&build_cpio_owned(&lz4_dyn)).unwrap();
    attach_two_stage(
        &d32o,
        &good_s1,
        &good_ov,
        Some(&lz4_dyn_bytes),
        false,
        false,
    );
    assert_fail(
        &d32o,
        "failed stripped static ARMv7 musl ELF check",
        "32o. dynamic ELF /init",
    );

    let mut lz4_empty = good_slot_fw_entries();
    lz4_empty[0].2 = Vec::new();
    let d32q = root.join("bad-lz4-empty");
    write_stick(&d32q, &StickSpec::default());
    let lz4_empty_bytes = compress_lz4_legacy(&build_cpio_owned(&lz4_empty)).unwrap();
    attach_two_stage(
        &d32q,
        &good_s1,
        &good_ov,
        Some(&lz4_empty_bytes),
        false,
        false,
    );
    assert_fail(
        &d32q,
        "missing or empty /init inside slot_initramfs",
        "32q. empty /init",
    );

    let lz4_no_init: Vec<_> = good_slot_fw_entries()
        .into_iter()
        .filter(|(p, _, _)| *p != "init")
        .collect();
    let d32r = root.join("bad-lz4-noinit");
    write_stick(&d32r, &StickSpec::default());
    let lz4_no_init_bytes = compress_lz4_legacy(&build_cpio_owned(&lz4_no_init)).unwrap();
    attach_two_stage(
        &d32r,
        &good_s1,
        &good_ov,
        Some(&lz4_no_init_bytes),
        false,
        false,
    );
    assert_fail(
        &d32r,
        "missing or empty /init inside slot_initramfs",
        "32r. missing /init",
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_33_to_34_mesa_shader_cache_and_install_tips() {
    let root = temp_dir("mesa-tips");

    // 33a-33g: Mesa shader-cache checks + 3-way hardlink check
    let d33a = root.join("valid-mesa24");
    write_stick(
        &d33a,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                    b"ELF_DRI".to_vec(),
                ),
                (
                    "usr/share/mzd/mesa-profile.txt".into(),
                    b"mesa_ver=24.0.9\nshader_cache=enabled\n".to_vec(),
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_pass(&d33a, "33a. Mesa 24.0.9 shader_cache=enabled");

    let d33b = root.join("valid-mesa25");
    write_stick(
        &d33b,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "usr/lib/arm-linux-gnueabihf/libgallium-25.0.0.so".into(),
                    b"ELF_GAL".to_vec(),
                ),
                (
                    "usr/share/greenlight/mesa-profile.txt".into(),
                    b"mesa_ver=25.0.0\nshader_cache=enabled\n".to_vec(),
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_pass(&d33b, "33b. Mesa 25.0.0 libgallium");

    let d33c = root.join("bad-mesa-noprofile");
    write_stick(
        &d33c,
        &StickSpec {
            extra_tar_files: vec![(
                "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                b"ELF".to_vec(),
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d33c,
        "mesa-profile.txt is missing",
        "33c. missing mesa-profile.txt in tar",
    );

    let d33d = root.join("bad-mesa-ir");
    write_stick(
        &d33d,
        &StickSpec {
            extra_ir_entries: vec![(
                "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                0o100755,
                b"ELF".to_vec(),
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d33d,
        "boot/guest-initramfs.cpio.gz: Mesa driver(s) present",
        "33d. missing mesa-profile in ir",
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_33e_to_34_mesa_disabled_stale_symlink_and_install_tips() {
    let root = temp_dir("mesa-tips-2");
    let d33e = root.join("bad-mesa-disabled");
    write_stick(
        &d33e,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                    b"ELF".to_vec(),
                ),
                (
                    "usr/share/mzd/mesa-profile.txt".into(),
                    b"mesa_ver=24.0.9\nshader_cache=disabled\n".to_vec(),
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d33e,
        "shader_cache=disabled (must be exactly 'enabled')",
        "33e. shader_cache=disabled",
    );

    let d33f = root.join("bad-mesa-stale");
    write_stick(
        &d33f,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                    b"ELF".to_vec(),
                ),
                (
                    "usr/share/mzd/mesa-profile.txt".into(),
                    b"mesa_ver=22.3.6\nshader_cache=enabled\n".to_vec(),
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_fail(&d33f, "stale mesa_ver=22.3.6", "33f. stale Mesa 22.3.6");

    let d33g = root.join("bad-mesa-sym");
    write_stick(
        &d33g,
        &StickSpec {
            extra_tar_files: vec![(
                "usr/lib/arm-linux-gnueabihf/dri/etnaviv_dri.so".into(),
                b"ELF".to_vec(),
            )],
            extra_tar_symlinks: vec![("usr/share/mzd/mesa-profile.txt".into(), "other.txt".into())],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d33g,
        "must be a regular file, not a symlink",
        "33g. symlinked mesa-profile.txt",
    );

    // 34a-34b: boot/install-tips.txt
    let d34 = root.join("install-tips");
    write_stick(&d34, &StickSpec::default());
    let tips = b"Hold BACK for 5 seconds if needed\n";
    fs::write(d34.join("boot/install-tips.txt"), tips).unwrap();
    let mut s34 = fs::read_to_string(d34.join("SHA256SUMS")).unwrap();
    s34.push_str(&format!("{}  boot/install-tips.txt\n", sha256_hex(tips)));
    fs::write(d34.join("SHA256SUMS"), s34).unwrap();
    assert_pass(&d34, "34a. valid install-tips.txt");
    fs::write(d34.join("boot/install-tips.txt"), b"tampered\n").unwrap();
    assert_fail(
        &d34,
        "SHA256SUMS mismatch for `boot/install-tips.txt`",
        "34b. tampered install-tips.txt",
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_36_nvs_diag_and_receipt_json() {
    let root = temp_dir("nvs-diag");
    let good_s1 = build_synthetic_mzd1(2, b"STAGE1_OK");
    let good_ov = compress_gzip_deterministic(&build_newc_cpio(&[
        ("mzd-boot", 0o100755, &good_static_elf()),
        ("bin/mzd-carrier", 0o100755, &good_static_elf()),
    ]))
    .unwrap();

    // 36a-36g: WL128x 1,113 B NVS checks
    let d36a = root.join("valid-nvs");
    write_stick(
        &d36a,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin".into(),
                    vec![1u8; 64],
                ),
                (
                    "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                    vec![0xAA; 1113],
                ),
            ],
            extra_ir_entries: vec![
                (
                    "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin".into(),
                    0o100644,
                    vec![1u8; 64],
                ),
                (
                    "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                    0o100644,
                    vec![0xAA; 1113],
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_pass(&d36a, "36a. 1113-byte WL128x NVS");

    let d36b = root.join("bad-slot-912");
    write_stick(&d36b, &StickSpec::default());
    let mut ents_912 = good_slot_fw_entries();
    ents_912[1].2 = vec![0xBB; 912];
    attach_two_stage(
        &d36b,
        &good_s1,
        &good_ov,
        Some(&compress_gzip_deterministic(&build_cpio_owned(&ents_912)).unwrap()),
        false,
        false,
    );
    assert_fail(&d36b, "912 bytes, expected 1113", "36b. slot 912 B NVS");

    let d36c = root.join("bad-tar-912");
    write_stick(
        &d36c,
        &StickSpec {
            extra_tar_files: vec![(
                "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                vec![0xBB; 912],
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(&d36c, "912 bytes, expected 1113", "36c. tar 912 B NVS");

    let d36d = root.join("bad-tar-912-sym");
    write_stick(
        &d36d,
        &StickSpec {
            extra_tar_files: vec![(
                "lib/firmware/ti-connectivity/wl1271-nvs.bin".into(),
                vec![0xBB; 912],
            )],
            extra_tar_symlinks: vec![(
                "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                "wl1271-nvs.bin".into(),
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d36d,
        "912 bytes, expected 1113",
        "36d. tar symlink to 912 B NVS",
    );

    let d36e = root.join("bad-ir-912-sym");
    write_stick(
        &d36e,
        &StickSpec {
            extra_ir_entries: vec![
                (
                    "lib/firmware/ti-connectivity/wl1271-nvs.bin".into(),
                    0o100644,
                    vec![0xBB; 912],
                ),
                (
                    "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                    0o120777,
                    b"wl1271-nvs.bin".to_vec(),
                ),
            ],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d36e,
        "912 bytes, expected 1113",
        "36e. ir symlink to 912 B NVS",
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cases_36f_to_36g_missing_nvs_diag_and_receipt_json() {
    let root = temp_dir("nvs-receipt");
    let d36a = root.join("valid-nvs");
    write_stick(
        &d36a,
        &StickSpec {
            extra_tar_files: vec![
                (
                    "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin".into(),
                    vec![1u8; 64],
                ),
                (
                    "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                    vec![0xAA; 1113],
                ),
            ],
            extra_ir_entries: vec![
                (
                    "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin".into(),
                    0o100644,
                    vec![1u8; 64],
                ),
                (
                    "lib/firmware/ti-connectivity/wl128x-nvs.bin".into(),
                    0o100644,
                    vec![0xAA; 1113],
                ),
            ],
            ..StickSpec::default()
        },
    );
    let d36f = root.join("bad-fw-no-nvs");
    write_stick(
        &d36f,
        &StickSpec {
            extra_tar_files: vec![(
                "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin".into(),
                vec![1u8; 64],
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d36f,
        "/lib/firmware/ti-connectivity/wl128x-nvs.bin (missing)",
        "36f. MR fw without NVS",
    );

    let d36g = root.join("bad-sr-no-nvs");
    write_stick(
        &d36g,
        &StickSpec {
            extra_tar_files: vec![(
                "lib/firmware/ti-connectivity/wl128x-fw-5-sr.bin".into(),
                vec![1u8; 64],
            )],
            ..StickSpec::default()
        },
    );
    assert_fail(
        &d36g,
        "/lib/firmware/ti-connectivity/wl128x-nvs.bin (missing)",
        "36g. legacy SR fw without NVS",
    );

    // --expect-diag & --receipt-json
    let receipt_path = root.join("receipt.json");
    let mut diag_opts = VerifyOptions::for_dir(d36a.clone());
    diag_opts.strict_consumer = true;
    diag_opts.expect_diag = true;
    assert!(
        !verify_consumer_stick(&diag_opts).is_ok(),
        "missing MZD_DRIVE_DIAG must fail with --expect-diag"
    );

    fs::write(d36a.join("MZD_DRIVE_DIAG"), b"").unwrap();
    assert_fail(
        &d36a,
        "unexpected MZD_DRIVE_DIAG",
        "stray MZD_DRIVE_DIAG rejected without --expect-diag",
    );

    diag_opts.receipt_json = Some(receipt_path.clone());
    let rep = verify_consumer_stick(&diag_opts);
    assert!(
        rep.is_ok(),
        "expect-diag + receipt-json failed: {:?}",
        rep.failures
    );
    let receipt_text = fs::read_to_string(&receipt_path).unwrap();
    assert!(
        receipt_text.contains("\"boot/zImage\""),
        "receipt: {receipt_text}"
    );
    assert!(
        receipt_text.contains("\"MZD_DRIVE_DIAG\""),
        "receipt: {receipt_text}"
    );
    assert!(
        receipt_text.contains("\"usr/bin/cprxd\""),
        "receipt: {receipt_text}"
    );

    let _ = fs::remove_dir_all(&root);
}

fn push_ustar_header(out: &mut Vec<u8>, name: &str, size: usize, typeflag: u8, payload: &[u8]) {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let sz_s = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(sz_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cs: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let cs_s = format!("{cs:06o}\0 ");
    hdr[148..156].copy_from_slice(cs_s.as_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad, 0);
}

fn push_cpio_hardlink_entry(out: &mut Vec<u8>, ino: u32, nlink: u32, name: &str, data: &[u8]) {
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

#[test]
fn strict_consumer_enforces_two_stage_rootfs_and_install_tips_invariants() {
    let root = temp_dir("strict-p1");
    let good_s1 = build_synthetic_mzd1(2, b"STAGE1_OK");
    let good_ov = compress_gzip_deterministic(&build_newc_cpio(&[
        ("mzd-boot", 0o100755, &good_static_elf()),
        ("bin/mzd-carrier", 0o100755, &good_static_elf()),
    ]))
    .unwrap();

    // 1. Two-Stage bundle with rootfs.tar on disk but [sha256].rootfs_tar omitted fails closed
    let d_missing_sha = root.join("ts-missing-rootfs-sha");
    write_stick(&d_missing_sha, &StickSpec::default());
    attach_two_stage(&d_missing_sha, &good_s1, &good_ov, None, false, false);
    rewrite_toml_and_sums(&d_missing_sha, |txt| {
        txt.lines()
            .filter(|l| !l.trim_start().starts_with("rootfs_tar"))
            .map(|l| format!("{l}\n"))
            .collect()
    });
    assert_fail(
        &d_missing_sha,
        "missing [sha256].rootfs_tar",
        "Two-Stage rootfs.tar without [sha256].rootfs_tar",
    );

    // 2. Two-Stage bundle without rootfs.tar and with gzip initramfs fails closed
    let d_gzip_ir = root.join("ts-gzip-ir");
    write_stick(
        &d_gzip_ir,
        &StickSpec {
            omit_rootfs_tar: true,
            ..StickSpec::default()
        },
    );
    attach_two_stage(&d_gzip_ir, &good_s1, &good_ov, None, false, false);
    assert_fail(
        &d_gzip_ir,
        "non-Zstd/non-CPIO compression unsupported",
        "Two-Stage unified gzip initramfs rejected",
    );

    // 3. Two-Stage bundle missing BOTH rootfs.tar and initramfs fails closed
    let d_no_ir = root.join("ts-no-rootfs-no-ir");
    write_stick(
        &d_no_ir,
        &StickSpec {
            omit_rootfs_tar: true,
            ..StickSpec::default()
        },
    );
    attach_two_stage(&d_no_ir, &good_s1, &good_ov, None, false, false);
    rewrite_toml_and_sums(&d_no_ir, |txt| {
        txt.lines()
            .filter(|l| !l.trim_start().starts_with("initramfs ="))
            .map(|l| format!("{l}\n"))
            .collect()
    });
    assert_fail(
        &d_no_ir,
        "missing both rootfs.tar ([sha256].rootfs_tar) and unified initramfs",
        "Two-Stage missing both rootfs.tar and initramfs",
    );

    // 4. Invalid boot/install-tips.txt fails closed under --strict-consumer
    let d_bad_tips = root.join("bad-tips");
    write_stick(&d_bad_tips, &StickSpec::default());
    fs::write(d_bad_tips.join("boot/install-tips.txt"), b"bad\x01tip\n").unwrap();
    assert_fail(
        &d_bad_tips,
        "install-tips:",
        "invalid boot/install-tips.txt rejected under --strict-consumer",
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn strict_consumer_propagates_cpio_hardlink_payloads_and_parses_gnu_longlink() {
    let root = temp_dir("strict-p2");

    // 1. Earlier 0-byte CPIO hardlink sibling of wl128x-nvs.bin gets payload propagated
    let mut hard_cpio = Vec::new();
    push_cpio_hardlink_entry(
        &mut hard_cpio,
        55,
        2,
        "lib/firmware/ti-connectivity/wl128x-nvs.bin",
        &[],
    );
    push_cpio_hardlink_entry(
        &mut hard_cpio,
        55,
        2,
        "lib/firmware/ti-connectivity/wl128x-nvs.copy",
        &vec![0xBB; 1113],
    );
    push_cpio_hardlink_entry(
        &mut hard_cpio,
        56,
        1,
        "lib/firmware/ti-connectivity/wl128x-fw-5-mr.bin",
        b"MRFW",
    );
    let tr_hdr = format!(
        "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
        0u32, 0u32, 0u32, 0u32, 1u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 11u32, 0u32
    );
    hard_cpio.extend_from_slice(tr_hdr.as_bytes());
    hard_cpio.extend_from_slice(b"TRAILER!!!\0");
    while !hard_cpio.len().is_multiple_of(4) {
        hard_cpio.push(0);
    }

    let d_hl_nvs = root.join("hl-nvs");
    write_stick(&d_hl_nvs, &StickSpec::default());
    let ir_zst = compress_zstd_level(&hard_cpio, true, true).unwrap();
    fs::write(d_hl_nvs.join("boot/guest-initramfs.cpio.gz"), &ir_zst).unwrap();
    let new_ir_sha = sha256_hex(&ir_zst);
    rewrite_toml_and_sums(&d_hl_nvs, |txt| {
        txt.lines()
            .map(|l| {
                if l.trim_start().starts_with("initramfs = \"") && l.len() > 70 {
                    format!("initramfs = \"{new_ir_sha}\"\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect()
    });
    let sums_txt: String = fs::read_to_string(d_hl_nvs.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .map(|l| {
            if l.ends_with("  boot/guest-initramfs.cpio.gz") {
                format!("{new_ir_sha}  boot/guest-initramfs.cpio.gz\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    fs::write(d_hl_nvs.join("SHA256SUMS"), sums_txt).unwrap();
    assert_pass(&d_hl_nvs, "hardlinked 0-byte earlier NVS sibling resolved");

    // 2. GNU LongLink ('L') entry >100 bytes in rootfs.tar resolves full path properly
    let d_gnu_l = root.join("gnu-longlink");
    write_stick(&d_gnu_l, &StickSpec::default());
    let mut gnu_tar = Vec::new();
    let long_drv = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/0123456789/0123456789/0123456789/etnaviv_dri.so";
    let mut long_name_bytes = long_drv.as_bytes().to_vec();
    long_name_bytes.push(0);
    push_ustar_header(
        &mut gnu_tar,
        "././@LongLink",
        long_name_bytes.len(),
        b'L',
        &long_name_bytes,
    );
    push_ustar_header(&mut gnu_tar, "truncated", 7, b'0', b"ELF_DRI");
    gnu_tar.resize(gnu_tar.len() + 1024, 0);
    fs::write(d_gnu_l.join("rootfs.tar"), &gnu_tar).unwrap();
    let tar_sha = sha256_hex(&gnu_tar);
    rewrite_toml_and_sums(&d_gnu_l, |txt| {
        txt.lines()
            .map(|l| {
                if l.trim_start().starts_with("rootfs_tar = ") {
                    format!("rootfs_tar = \"{tar_sha}\"\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect()
    });
    let sums_l: String = fs::read_to_string(d_gnu_l.join("SHA256SUMS"))
        .unwrap()
        .lines()
        .map(|l| {
            if l.ends_with("  rootfs.tar") {
                format!("{tar_sha}  rootfs.tar\n")
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    fs::write(d_gnu_l.join("SHA256SUMS"), sums_l).unwrap();
    assert_fail(
        &d_gnu_l,
        "mesa-profile.txt is missing",
        "GNU LongLink Mesa driver detected in rootfs.tar",
    );

    let _ = fs::remove_dir_all(&root);
}

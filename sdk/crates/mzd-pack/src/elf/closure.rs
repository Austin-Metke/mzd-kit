// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure-Rust ELF32 metadata extractor (`DT_NEEDED`, `SHT_GNU_VERDEF`, `SHT_GNU_VERNEED`, `.dynsym`).
//!
//! Used by `mzd-check sysroot-closure` and `mzd-pack verify` without invoking `readelf`.

use super::GlibcVersion;
use super::parse::{
    DT_NEEDED, ELF_MAGIC, ELFCLASS32, ELFDATA2LSB, EM_ARM, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_VERDEF,
    SHT_GNU_VERNEED, SHT_SYMTAB, contains_subslice, count_pt_interp, parse_glibc_version,
    parse_sections, read_cstr, read_u16, read_u32, shstrtab,
};
use super::read_regular_elf_bytes;
use std::collections::BTreeSet;
use std::path::Path;

/// Extracted ELF32 metadata for sysroot dependency closure and consumer binary audits.
#[derive(Debug, Clone, Default)]
pub struct ElfMeta {
    pub is_elf32_arm: bool,
    pub pt_interp_count: usize,
    pub has_symtab: bool,
    pub debug_sections: Vec<String>,
    pub needed: Vec<String>,
    pub verdef: BTreeSet<String>,
    pub verneed: Vec<(String, String)>,
    pub dynsyms: BTreeSet<String>,
    pub max_glibc: Option<GlibcVersion>,
}

/// Subslice byte search helper exposed for binary token audits.
pub fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    contains_subslice(haystack, needle)
}

fn parse_dynamic_needed(sec_bytes: &[u8], strtab: &[u8], out: &mut Vec<String>) {
    let mut pos = 0usize;
    while pos + 8 <= sec_bytes.len() {
        let d_tag = read_u32(sec_bytes, pos).unwrap_or(0);
        let d_val = read_u32(sec_bytes, pos + 4).unwrap_or(0) as usize;
        pos += 8;
        if d_tag == 0 {
            break;
        }
        if d_tag == DT_NEEDED
            && let Some(lib) = read_cstr(strtab, d_val)
            && !out.iter().any(|existing| existing == lib)
        {
            out.push(lib.to_string());
        }
    }
}

fn parse_verdef(sec_bytes: &[u8], strtab: &[u8], out: &mut BTreeSet<String>) {
    let mut vd_pos = 0usize;
    while vd_pos + 20 <= sec_bytes.len() {
        let vd_cnt = read_u16(sec_bytes, vd_pos + 6).unwrap_or(0) as usize;
        let vd_aux = read_u32(sec_bytes, vd_pos + 12).unwrap_or(0) as usize;
        let vd_next = read_u32(sec_bytes, vd_pos + 16).unwrap_or(0) as usize;
        let mut aux_pos = vd_pos.saturating_add(vd_aux);
        for _ in 0..vd_cnt {
            if aux_pos + 8 > sec_bytes.len() {
                break;
            }
            let vda_name = read_u32(sec_bytes, aux_pos).unwrap_or(0) as usize;
            let vda_next = read_u32(sec_bytes, aux_pos + 4).unwrap_or(0) as usize;
            if let Some(name) = read_cstr(strtab, vda_name)
                && !name.is_empty()
            {
                out.insert(name.to_string());
            }
            if vda_next == 0 {
                break;
            }
            aux_pos = aux_pos.saturating_add(vda_next);
        }
        if vd_next == 0 {
            break;
        }
        vd_pos = vd_pos.saturating_add(vd_next);
    }
}

fn parse_verneed(
    sec_bytes: &[u8],
    strtab: &[u8],
    out: &mut Vec<(String, String)>,
    max_glibc: &mut Option<GlibcVersion>,
) {
    let mut vn_pos = 0usize;
    while vn_pos + 16 <= sec_bytes.len() {
        let vn_cnt = read_u16(sec_bytes, vn_pos + 2).unwrap_or(0) as usize;
        let vn_file = read_u32(sec_bytes, vn_pos + 4).unwrap_or(0) as usize;
        let vn_aux = read_u32(sec_bytes, vn_pos + 8).unwrap_or(0) as usize;
        let vn_next = read_u32(sec_bytes, vn_pos + 12).unwrap_or(0) as usize;
        let file_name = read_cstr(strtab, vn_file).unwrap_or("").to_string();
        let mut aux_pos = vn_pos.saturating_add(vn_aux);
        for _ in 0..vn_cnt {
            if aux_pos + 16 > sec_bytes.len() {
                break;
            }
            let vna_name = read_u32(sec_bytes, aux_pos + 8).unwrap_or(0) as usize;
            let vna_next = read_u32(sec_bytes, aux_pos + 12).unwrap_or(0) as usize;
            if let Some(ver_name) = read_cstr(strtab, vna_name)
                && !ver_name.is_empty()
            {
                if let Some(gv) = parse_glibc_version(ver_name)
                    && max_glibc.is_none_or(|cur| gv > cur)
                {
                    *max_glibc = Some(gv);
                }
                if !file_name.is_empty() {
                    out.push((file_name.clone(), ver_name.to_string()));
                }
            }
            if vna_next == 0 {
                break;
            }
            aux_pos = aux_pos.saturating_add(vna_next);
        }
        if vn_next == 0 {
            break;
        }
        vn_pos = vn_pos.saturating_add(vn_next);
    }
}

fn parse_dynsyms(sec_bytes: &[u8], strtab: &[u8], entsize: usize, out: &mut BTreeSet<String>) {
    let step = if entsize >= 16 { entsize } else { 16 };
    let mut pos = 0usize;
    while pos + 16 <= sec_bytes.len() {
        let st_name = read_u32(sec_bytes, pos).unwrap_or(0) as usize;
        if let Some(sym) = read_cstr(strtab, st_name)
            && !sym.is_empty()
        {
            out.insert(sym.to_string());
        }
        pos += step;
    }
}

fn parse_pt_dynamic_needed(bytes: &[u8], out: &mut Vec<String>) {
    let phoff = read_u32(bytes, 28).unwrap_or(0) as usize;
    let phentsize = read_u16(bytes, 42).unwrap_or(0) as usize;
    let phnum = read_u16(bytes, 44).unwrap_or(0) as usize;
    if phoff == 0 || phentsize < 32 || phnum == 0 {
        return;
    }
    let mut loads: Vec<(u32, u32, u32)> = Vec::new();
    let mut dyn_segs: Vec<(usize, usize)> = Vec::new();
    for idx in 0..phnum {
        let Some(off) = idx
            .checked_mul(phentsize)
            .and_then(|d| phoff.checked_add(d))
        else {
            break;
        };
        if off.saturating_add(32) > bytes.len() {
            break;
        }
        let p_type = read_u32(bytes, off).unwrap_or(0);
        let p_offset = read_u32(bytes, off + 4).unwrap_or(0);
        let p_vaddr = read_u32(bytes, off + 8).unwrap_or(0);
        let p_filesz = read_u32(bytes, off + 16).unwrap_or(0);
        if p_type == 1 && p_filesz > 0 {
            loads.push((p_vaddr, p_offset, p_filesz));
        } else if p_type == 2 && p_filesz >= 8 {
            dyn_segs.push((p_offset as usize, p_filesz as usize));
        }
    }
    let vaddr_to_off = |va: u32| -> Option<usize> {
        for &(lv, lo, lsz) in &loads {
            if va >= lv && (va - lv) < lsz {
                return Some((lo + (va - lv)) as usize);
            }
        }
        None
    };
    for (doff, dsz) in dyn_segs {
        let Some(seg) = bytes.get(doff..doff.saturating_add(dsz)) else {
            continue;
        };
        let mut strtab_va: Option<u32> = None;
        let mut strsz: Option<usize> = None;
        let mut needed_offs: Vec<usize> = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= seg.len() {
            let d_tag = read_u32(seg, pos).unwrap_or(0);
            let d_val = read_u32(seg, pos + 4).unwrap_or(0);
            pos += 8;
            if d_tag == 0 {
                break;
            }
            match d_tag {
                1 => needed_offs.push(d_val as usize),
                5 => strtab_va = Some(d_val),
                10 => strsz = Some(d_val as usize),
                _ => {}
            }
        }
        if let Some(va) = strtab_va
            && let Some(str_off) = vaddr_to_off(va)
            && str_off < bytes.len()
        {
            let max_len = bytes.len() - str_off;
            let len = strsz.map_or(max_len, |s| s.min(max_len));
            let strtab = &bytes[str_off..str_off + len];
            for noff in needed_offs {
                if let Some(lib) = read_cstr(strtab, noff)
                    && !lib.is_empty()
                    && !out.iter().any(|existing| existing == lib)
                {
                    out.push(lib.to_string());
                }
            }
        }
    }
}

/// Inspect an ELF32 little-endian binary buffer. Returns `None` if `bytes` is not an ELF32 LE file.
pub fn inspect_elf_bytes(bytes: &[u8]) -> Option<ElfMeta> {
    if bytes.len() < 52 || &bytes[0..4] != ELF_MAGIC {
        return None;
    }
    if bytes[4] != ELFCLASS32 || bytes[5] != ELFDATA2LSB {
        return None;
    }
    let e_machine = read_u16(bytes, 18).unwrap_or(0);
    let mut meta = ElfMeta {
        is_elf32_arm: e_machine == EM_ARM,
        pt_interp_count: count_pt_interp(bytes),
        ..ElfMeta::default()
    };

    let sections = parse_sections(bytes);
    let shstrs = shstrtab(bytes, &sections);
    for sec in &sections {
        let sec_name = shstrs.and_then(|t| read_cstr(t, sec.sh_name)).unwrap_or("");
        if sec.sh_type == SHT_SYMTAB || sec_name == ".symtab" {
            meta.has_symtab = true;
        }
        if sec_name.starts_with(".debug_") || sec_name.starts_with(".zdebug_") {
            meta.debug_sections.push(sec_name.to_string());
        }

        let Some(sec_bytes) = bytes.get(sec.sh_offset..sec.sh_offset.saturating_add(sec.sh_size))
        else {
            continue;
        };
        let Some(strtab) = sections
            .get(sec.sh_link)
            .and_then(|s| bytes.get(s.sh_offset..s.sh_offset.saturating_add(s.sh_size)))
        else {
            continue;
        };

        match sec.sh_type {
            SHT_DYNAMIC => parse_dynamic_needed(sec_bytes, strtab, &mut meta.needed),
            SHT_GNU_VERDEF => parse_verdef(sec_bytes, strtab, &mut meta.verdef),
            SHT_GNU_VERNEED => {
                parse_verneed(sec_bytes, strtab, &mut meta.verneed, &mut meta.max_glibc);
            }
            SHT_DYNSYM => parse_dynsyms(sec_bytes, strtab, sec.sh_entsize, &mut meta.dynsyms),
            _ => {}
        }
    }
    parse_pt_dynamic_needed(bytes, &mut meta.needed);

    Some(meta)
}

/// Inspect an ELF32 little-endian file on disk (rejects symlinks fail-closed).
pub fn inspect_elf_file(path: &Path) -> Result<Option<ElfMeta>, String> {
    let bytes = read_regular_elf_bytes(path)?;
    Ok(inspect_elf_bytes(&bytes))
}

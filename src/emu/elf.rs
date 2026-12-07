use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::Path;

use crate::emu::unicorn::{Unicorn, UC_PROT_ALL};

const EI_MAG: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_STRSZ: i64 = 10;
const DT_INIT: i64 = 12;
const DT_SONAME: i64 = 14;
const DT_JMPREL: i64 = 23;
const DT_INIT_ARRAY: i64 = 25;
const DT_INIT_ARRAYSZ: i64 = 27;
const DT_GNU_HASH: i64 = 0x6ffffef5;

const STB_WEAK: u8 = 2;
const SHN_UNDEF: u16 = 0;

const R_AARCH64_NONE: u32 = 0;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LoadedModule {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub phdr_addr: u64,
    pub phnum: u16,
    pub phent: u16,
    pub init_fn: Option<u64>,
    pub init_array: Vec<u64>,
    pub exports: HashMap<String, u64>,
    /// Sorted list of (addr, name) for dladdr lookups
    pub sym_by_addr: Vec<(u64, String)>,
}

#[derive(Debug)]
struct ElfSym {
    name: String,
    bind: u8,
    shndx: u16,
    value: u64,
}

#[derive(Debug)]
struct ElfRela {
    offset: u64,
    r_type: u32,
    sym_idx: usize,
    addend: i64,
}

#[derive(Debug)]
pub struct ParsedElf {
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub phoff: u64,
    pub phent: u16,
    pub phnum: u16,
    pub loads: Vec<ProgramHeader>,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub init_vaddr: Option<u64>,
    pub init_array_vaddr: Option<u64>,
    pub init_array_sz: u64,
    syms: Vec<ElfSym>,
    relas: Vec<ElfRela>,
    plt_relas: Vec<ElfRela>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ProgramHeader {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
}

#[inline]
fn u16_le(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([d[off], d[off + 1]])
}
#[inline]
fn u32_le(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
}
#[inline]
fn u64_le(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        d[off],
        d[off + 1],
        d[off + 2],
        d[off + 3],
        d[off + 4],
        d[off + 5],
        d[off + 6],
        d[off + 7],
    ])
}
#[inline]
fn i64_le(d: &[u8], off: usize) -> i64 {
    u64_le(d, off) as i64
}

fn read_cstr(data: &[u8], off: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let slice = &data[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn vaddr_to_offset(loads: &[ProgramHeader], vaddr: u64) -> Option<usize> {
    for ph in loads {
        if vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz {
            return Some((ph.offset + (vaddr - ph.vaddr)) as usize);
        }
    }
    None
}

pub fn parse_elf64_aarch64(bytes: &[u8]) -> Result<ParsedElf> {
    if bytes.len() < 64 || bytes[0..4] != EI_MAG {
        bail!("Not a valid ELF file");
    }
    if bytes[4] != ELFCLASS64 {
        bail!("Only ELF64 is supported (got class {})", bytes[4]);
    }
    let e_machine = u16_le(bytes, 18);
    if e_machine != EM_AARCH64 {
        bail!("Expected EM_AARCH64 (183), got {}", e_machine);
    }

    let phoff = u64_le(bytes, 32);
    let phent = u16_le(bytes, 54);
    let phnum = u16_le(bytes, 56);

    let mut loads = Vec::new();
    let mut dyn_off: Option<usize> = None;
    let mut dyn_sz: usize = 0;

    for i in 0..phnum as usize {
        let off = phoff as usize + i * (phent as usize);
        let p_type = u32_le(bytes, off);
        let p_flags = u32_le(bytes, off + 4);
        let p_offset = u64_le(bytes, off + 8);
        let p_vaddr = u64_le(bytes, off + 16);
        let p_filesz = u64_le(bytes, off + 32);
        let p_memsz = u64_le(bytes, off + 40);

        match p_type {
            PT_LOAD => loads.push(ProgramHeader {
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
                flags: p_flags,
            }),
            PT_DYNAMIC => {
                dyn_off = Some(p_offset as usize);
                dyn_sz = p_filesz as usize;
            }
            _ => {}
        }
    }

    if loads.is_empty() {
        bail!("ELF has no PT_LOAD segments");
    }

    let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap() & !0xFFF;
    let max_vaddr = loads
        .iter()
        .map(|p| (p.vaddr + p.memsz + 0xFFF) & !0xFFF)
        .max()
        .unwrap();

    let mut needed_offs = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut strtab_va: Option<u64> = None;
    let mut symtab_va: Option<u64> = None;
    let mut hash_va: Option<u64> = None;
    let mut gnu_hash_va: Option<u64> = None;
    let mut rela_va: Option<u64> = None;
    let mut relasz: u64 = 0;
    let mut jmprel_va: Option<u64> = None;
    let mut pltrelsz: u64 = 0;
    let mut init_vaddr: Option<u64> = None;
    let mut init_array_vaddr: Option<u64> = None;
    let mut init_array_sz: u64 = 0;
    let mut strsz: u64 = 0;

    if let Some(doff) = dyn_off {
        let mut cur = doff;
        while cur + 16 <= doff + dyn_sz && cur + 16 <= bytes.len() {
            let tag = i64_le(bytes, cur);
            let val = u64_le(bytes, cur + 8);
            cur += 16;
            if tag == DT_NULL {
                break;
            }
            match tag {
                DT_NEEDED => needed_offs.push(val),
                DT_SONAME => soname_off = Some(val),
                DT_STRTAB => strtab_va = Some(val),
                DT_STRSZ => strsz = val,
                DT_SYMTAB => symtab_va = Some(val),
                DT_HASH => hash_va = Some(val),
                DT_GNU_HASH => gnu_hash_va = Some(val),
                DT_RELA => rela_va = Some(val),
                DT_RELASZ => relasz = val,
                DT_JMPREL => jmprel_va = Some(val),
                DT_PLTRELSZ => pltrelsz = val,
                DT_INIT => init_vaddr = Some(val),
                DT_INIT_ARRAY => init_array_vaddr = Some(val),
                DT_INIT_ARRAYSZ => init_array_sz = val,
                _ => {}
            }
        }
    }

    let strtab_off = strtab_va.and_then(|va| vaddr_to_offset(&loads, va));
    let strtab_slice: &[u8] = if let Some(off) = strtab_off {
        let end = if strsz > 0 {
            (off + strsz as usize).min(bytes.len())
        } else {
            bytes.len()
        };
        &bytes[off..end]
    } else {
        &[]
    };

    let needed: Vec<String> = needed_offs
        .into_iter()
        .map(|o| read_cstr(strtab_slice, o as usize))
        .collect();
    let soname = soname_off.map(|o| read_cstr(strtab_slice, o as usize));

    // Determine dynamic symbol count
    let mut sym_count = 0usize;
    if let Some(hva) = hash_va {
        if let Some(hoff) = vaddr_to_offset(&loads, hva) {
            if hoff + 8 <= bytes.len() {
                sym_count = u32_le(bytes, hoff + 4) as usize;
            }
        }
    }
    if sym_count == 0 {
        if let Some(ghva) = gnu_hash_va {
            if let Some(ghoff) = vaddr_to_offset(&loads, ghva) {
                sym_count = gnu_hash_sym_count(bytes, ghoff);
            }
        }
    }
    // Also check max sym_idx referenced by relocations
    let relas = parse_relas(bytes, &loads, rela_va, relasz);
    let plt_relas = parse_relas(bytes, &loads, jmprel_va, pltrelsz);
    for r in relas.iter().chain(plt_relas.iter()) {
        if r.sym_idx + 1 > sym_count {
            sym_count = r.sym_idx + 1;
        }
    }

    let mut syms = Vec::with_capacity(sym_count);
    if let Some(sva) = symtab_va {
        if let Some(soff) = vaddr_to_offset(&loads, sva) {
            for i in 0..sym_count {
                let off = soff + i * 24;
                if off + 24 > bytes.len() {
                    break;
                }
                let st_name = u32_le(bytes, off) as usize;
                let st_info = bytes[off + 4];
                let st_shndx = u16_le(bytes, off + 6);
                let st_value = u64_le(bytes, off + 8);
                syms.push(ElfSym {
                    name: read_cstr(strtab_slice, st_name),
                    bind: st_info >> 4,
                    shndx: st_shndx,
                    value: st_value,
                });
            }
        }
    }

    Ok(ParsedElf {
        soname,
        needed,
        phoff,
        phent,
        phnum,
        loads,
        min_vaddr,
        max_vaddr,
        init_vaddr,
        init_array_vaddr,
        init_array_sz,
        syms,
        relas,
        plt_relas,
    })
}

fn gnu_hash_sym_count(bytes: &[u8], off: usize) -> usize {
    if off + 16 > bytes.len() {
        return 0;
    }
    let nbuckets = u32_le(bytes, off) as usize;
    let symoffset = u32_le(bytes, off + 4) as usize;
    let bloom_size = u32_le(bytes, off + 8) as usize;
    let buckets_off = off + 16 + bloom_size * 8;
    let chains_off = buckets_off + nbuckets * 4;
    if chains_off > bytes.len() {
        return symoffset;
    }
    let mut max_sym = symoffset;
    for i in 0..nbuckets {
        let b = u32_le(bytes, buckets_off + i * 4) as usize;
        if b >= symoffset {
            let mut idx = b;
            loop {
                let coff = chains_off + (idx - symoffset) * 4;
                if coff + 4 > bytes.len() {
                    break;
                }
                let entry = u32_le(bytes, coff);
                if idx + 1 > max_sym {
                    max_sym = idx + 1;
                }
                if (entry & 1) != 0 {
                    break;
                }
                idx += 1;
            }
        }
    }
    max_sym
}

fn parse_relas(bytes: &[u8], loads: &[ProgramHeader], va: Option<u64>, sz: u64) -> Vec<ElfRela> {
    let mut out = Vec::new();
    let Some(va) = va else { return out };
    let Some(off) = vaddr_to_offset(loads, va) else {
        return out;
    };
    let count = (sz as usize) / 24;
    out.reserve(count);
    for i in 0..count {
        let cur = off + i * 24;
        if cur + 24 > bytes.len() {
            break;
        }
        let r_offset = u64_le(bytes, cur);
        let r_info = u64_le(bytes, cur + 8);
        let r_addend = i64_le(bytes, cur + 16);
        out.push(ElfRela {
            offset: r_offset,
            r_type: (r_info & 0xFFFF_FFFF) as u32,
            sym_idx: (r_info >> 32) as usize,
            addend: r_addend,
        });
    }
    out
}

/// Maps a parsed ELF into Unicorn memory at `load_base` (which is page-aligned),
/// applies all relocations via `resolve_sym`, and returns the `LoadedModule`.
pub fn map_and_relocate<F>(
    uc: &Unicorn,
    path: &Path,
    bytes: &[u8],
    parsed: &ParsedElf,
    load_base: u64,
    mut resolve_sym: F,
) -> Result<LoadedModule>
where
    F: FnMut(&str, bool) -> u64,
{
    let total_size = parsed.max_vaddr - parsed.min_vaddr;
    // Map full span RWX for simplicity & speed (avoids RELRO/plt write faults during reloc)
    uc.mem_map(load_base, total_size as usize, UC_PROT_ALL)
        .with_context(|| format!("Failed to map ELF {}", path.display()))?;

    let bias = load_base.wrapping_sub(parsed.min_vaddr);
    for ph in &parsed.loads {
        let dst = bias.wrapping_add(ph.vaddr);
        let foff = ph.offset as usize;
        let fsz = ph.filesz as usize;
        if fsz > 0 {
            if foff + fsz > bytes.len() {
                bail!("ELF segment out of file bounds in {}", path.display());
            }
            uc.mem_write(dst, &bytes[foff..foff + fsz])?;
        }
        // Zero-fill BSS (memsz > filesz) — uc_mem_map already zero-initializes, but be explicit if needed
    }

    // Collect exports
    let mut exports = HashMap::new();
    let mut sym_by_addr = Vec::new();
    for sym in &parsed.syms {
        if sym.shndx != SHN_UNDEF && !sym.name.is_empty() && sym.value != 0 {
            let addr = bias.wrapping_add(sym.value);
            exports.insert(sym.name.clone(), addr);
            sym_by_addr.push((addr, sym.name.clone()));
        }
    }
    sym_by_addr.sort_by_key(|(a, _)| *a);
    sym_by_addr.dedup_by_key(|(a, _)| *a);

    // Apply RELA & JMPREL relocations
    for rela in parsed.relas.iter().chain(parsed.plt_relas.iter()) {
        let target = bias.wrapping_add(rela.offset);
        match rela.r_type {
            R_AARCH64_NONE => {}
            R_AARCH64_RELATIVE => {
                let val = (bias as i64).wrapping_add(rela.addend) as u64;
                uc.write_u64(target, val)?;
            }
            R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                let sym = parsed.syms.get(rela.sym_idx);
                let sym_addr = if let Some(s) = sym {
                    if s.shndx != SHN_UNDEF && s.value != 0 {
                        // Prefer local definition unless overridden by global hook
                        let overridden = resolve_sym(&s.name, true);
                        if overridden != 0 {
                            overridden
                        } else {
                            bias.wrapping_add(s.value)
                        }
                    } else if s.name.is_empty() {
                        0
                    } else {
                        let is_weak = s.bind == STB_WEAK;
                        resolve_sym(&s.name, is_weak)
                    }
                } else {
                    0
                };
                let val = (sym_addr as i64).wrapping_add(rela.addend) as u64;
                uc.write_u64(target, val)?;
            }
            other => {
                log::warn!(
                    "Unhandled relocation type {} at 0x{:x} in {}",
                    other,
                    rela.offset,
                    path.display()
                );
            }
        }
    }

    // Read relocated init_array pointers from mapped memory
    let mut init_array = Vec::new();
    if let Some(ia_va) = parsed.init_array_vaddr {
        let count = (parsed.init_array_sz / 8) as usize;
        let ia_addr = bias.wrapping_add(ia_va);
        for i in 0..count {
            let fn_ptr = uc.read_u64(ia_addr + (i as u64) * 8)?;
            if fn_ptr != 0 && fn_ptr != u64::MAX {
                init_array.push(fn_ptr);
            }
        }
    }

    let name = parsed.soname.clone().unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown.so".to_string())
    });

    // Program header virtual address (assuming phoff is inside first PT_LOAD at offset 0)
    let phdr_addr = bias.wrapping_add(parsed.min_vaddr).wrapping_add(parsed.phoff);

    Ok(LoadedModule {
        name,
        path: path.to_string_lossy().into_owned(),
        base: load_base,
        size: total_size,
        phdr_addr,
        phnum: parsed.phnum,
        phent: parsed.phent,
        init_fn: parsed.init_vaddr.map(|v| bias.wrapping_add(v)),
        init_array,
        exports,
        sym_by_addr,
    })
}

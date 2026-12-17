use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::path::Path;

use crate::emu::dynarmic::{Dynarmic, PROT_ALL};

const EI_MAG: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const EM_ARM: u16 = 40;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_INIT: u64 = 12;
const DT_SONAME: u64 = 14;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_INIT_ARRAY: u64 = 25;
const DT_INIT_ARRAYSZ: u64 = 27;
const DT_GNU_HASH: u64 = 0x6ffffef5;

const STB_WEAK: u8 = 2;
const SHN_UNDEF: u16 = 0;

const R_AARCH64_NONE: u32 = 0;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const R_ARM_NONE: u32 = 0;
const R_ARM_ABS32: u32 = 2;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_ARM_RELATIVE: u32 = 23;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ArmAbi {
    Arm32,
    Arm64,
}

impl ArmAbi {
    pub(crate) fn from_elf(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() >= 20 && bytes[..4] == EI_MAG,
            "Invalid ELF header"
        );
        ensure!(bytes[5] == 1, "Expected a little-endian ELF");
        match (bytes[4], u16_le(bytes, 18)) {
            (ELFCLASS32, EM_ARM) => Ok(Self::Arm32),
            (ELFCLASS64, EM_AARCH64) => Ok(Self::Arm64),
            (class, machine) => bail!("Unsupported ELF class {class} and machine {machine}"),
        }
    }

    pub(crate) const fn word_size(self) -> u64 {
        match self {
            Self::Arm32 => 4,
            Self::Arm64 => 8,
        }
    }

    fn read_word(self, bytes: &[u8], offset: usize) -> u64 {
        match self {
            Self::Arm32 => u64::from(u32_le(bytes, offset)),
            Self::Arm64 => u64_le(bytes, offset),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedModule {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub phdr_addr: u64,
    pub phnum: u16,
    pub init_fn: Option<u64>,
    pub init_array: Vec<u64>,
    pub exports: HashMap<String, u64>,
    /// Sorted list of (addr, name) for dladdr lookups
    pub sym_by_addr: Vec<(u64, String)>,
    /// Patched ARM64 instructions replaced by `SVC_EMU_SIMD` (pc -> original insn)
    pub patched_simd_insns: Vec<(u64, u32)>,
}

#[derive(Debug)]
struct ElfSym {
    name: String,
    bind: u8,
    shndx: u16,
    value: u64,
}

#[derive(Debug)]
struct ElfRelocation {
    offset: u64,
    r_type: u32,
    sym_idx: usize,
    addend: Option<u64>,
}

#[derive(Debug)]
pub struct ParsedElf {
    abi: ArmAbi,
    pub soname: Option<String>,
    pub needed: Vec<String>,
    pub phoff: u64,
    pub phnum: u16,
    pub loads: Vec<ProgramHeader>,
    /// Virtual address ranges `(start, end)` of `SHF_EXECINSTR` sections (when section headers exist).
    pub exec_ranges: Vec<(u64, u64)>,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub init_vaddr: Option<u64>,
    pub init_array_vaddr: Option<u64>,
    pub init_array_sz: u64,
    syms: Vec<ElfSym>,
    relocations: Vec<ElfRelocation>,
}

#[derive(Debug, Clone)]
pub struct ProgramHeader {
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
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

pub fn parse_elf(bytes: &[u8], abi: ArmAbi) -> Result<ParsedElf> {
    ensure!(
        ArmAbi::from_elf(bytes)? == abi,
        "ELF ABI does not match the runtime"
    );
    let (header_size, phoff_field, phent_field, segment_size) = match abi {
        ArmAbi::Arm32 => (52, 28, 42, 32),
        ArmAbi::Arm64 => (64, 32, 54, 56),
    };
    ensure!(bytes.len() >= header_size, "Truncated ELF header");
    let phoff = abi.read_word(bytes, phoff_field);
    let phent = usize::from(u16_le(bytes, phent_field));
    let phnum = u16_le(bytes, phent_field + 2);
    ensure!(phent >= segment_size, "Invalid ELF program header size");
    let headers = bytes
        .get(usize::try_from(phoff)?..)
        .and_then(|tail| tail.get(..phent * usize::from(phnum)))
        .context("Truncated ELF program headers")?;

    let mut loads = Vec::new();
    let mut dyn_off: Option<usize> = None;
    let mut dyn_sz: usize = 0;

    for entry in headers.chunks_exact(phent) {
        let p_type = u32_le(entry, 0);
        let (flags_off, offset, vaddr, filesz, memsz) = match abi {
            ArmAbi::Arm32 => (24, 4, 8, 16, 20),
            ArmAbi::Arm64 => (4, 8, 16, 32, 40),
        };
        let p_flags = u32_le(entry, flags_off);
        let p_offset = abi.read_word(entry, offset);
        let p_vaddr = abi.read_word(entry, vaddr);
        let p_filesz = abi.read_word(entry, filesz);
        let p_memsz = abi.read_word(entry, memsz);
        if matches!(p_type, PT_LOAD | PT_DYNAMIC) {
            ensure!(
                p_offset <= bytes.len() as u64 && p_filesz <= bytes.len() as u64 - p_offset,
                "ELF segment exceeds file size"
            );
            ensure!(
                p_filesz <= p_memsz
                    && p_vaddr
                        .checked_add(p_memsz)
                        .and_then(|end| end.checked_add(0xfff))
                        .is_some(),
                "Invalid ELF segment memory size"
            );
        }

        match p_type {
            PT_LOAD => loads.push(ProgramHeader {
                flags: p_flags,
                offset: p_offset,
                vaddr: p_vaddr,
                filesz: p_filesz,
                memsz: p_memsz,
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
    let mut rel_va = None;
    let mut relsz = 0;
    let mut jmprel_va: Option<u64> = None;
    let mut pltrelsz: u64 = 0;
    let mut pltrel = None;
    let mut init_vaddr: Option<u64> = None;
    let mut init_array_vaddr: Option<u64> = None;
    let mut init_array_sz: u64 = 0;
    let mut strsz: u64 = 0;

    let word = abi.word_size() as usize;
    if let Some(doff) = dyn_off {
        for entry in bytes[doff..doff + dyn_sz].chunks_exact(2 * word) {
            let tag = abi.read_word(entry, 0);
            let val = abi.read_word(entry, word);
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
                DT_REL => rel_va = Some(val),
                DT_RELSZ => relsz = val,
                DT_JMPREL => jmprel_va = Some(val),
                DT_PLTRELSZ => pltrelsz = val,
                DT_PLTREL => pltrel = Some(val),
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
            off.saturating_add(strsz as usize).min(bytes.len())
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
    if let Some(hva) = hash_va
        && let Some(hoff) = vaddr_to_offset(&loads, hva)
        && hoff + 8 <= bytes.len()
    {
        sym_count = u32_le(bytes, hoff + 4) as usize;
    }
    if sym_count == 0
        && let Some(ghva) = gnu_hash_va
        && let Some(ghoff) = vaddr_to_offset(&loads, ghva)
    {
        sym_count = gnu_hash_sym_count(bytes, ghoff, word);
    }
    // Also check max sym_idx referenced by relocations
    let mut relocations = parse_relocations(bytes, &loads, abi, rela_va, relasz, true)?;
    relocations.extend(parse_relocations(bytes, &loads, abi, rel_va, relsz, false)?);
    let plt_has_addend = match pltrel {
        Some(DT_RELA) => true,
        Some(DT_REL) => false,
        None => abi == ArmAbi::Arm64,
        Some(tag) => bail!("Unsupported DT_PLTREL value {tag}"),
    };
    relocations.extend(parse_relocations(
        bytes,
        &loads,
        abi,
        jmprel_va,
        pltrelsz,
        plt_has_addend,
    )?);
    for r in &relocations {
        if r.sym_idx + 1 > sym_count {
            sym_count = r.sym_idx + 1;
        }
    }

    let mut syms = Vec::new();
    if let Some(sva) = symtab_va
        && let Some(soff) = vaddr_to_offset(&loads, sva)
    {
        let (entry_size, value, info, shndx) = match abi {
            ArmAbi::Arm32 => (16, 4, 12, 14),
            ArmAbi::Arm64 => (24, 8, 4, 6),
        };
        for entry in bytes[soff..].chunks_exact(entry_size).take(sym_count) {
            let st_name = u32_le(entry, 0) as usize;
            let st_info = entry[info];
            let st_shndx = u16_le(entry, shndx);
            let st_value = abi.read_word(entry, value);
            syms.push(ElfSym {
                name: read_cstr(strtab_slice, st_name),
                bind: st_info >> 4,
                shndx: st_shndx,
                value: st_value,
            });
        }
    }

    let mut exec_ranges = Vec::new();
    if abi == ArmAbi::Arm64 && bytes.len() >= 64 {
        let shoff = u64_le(bytes, 40) as usize;
        let shentsize = u16_le(bytes, 58) as usize;
        let shnum = u16_le(bytes, 60) as usize;
        if shoff > 0 && shentsize >= 64 && shoff + shnum.saturating_mul(shentsize) <= bytes.len() {
            const SHF_EXECINSTR: u64 = 0x4;
            for i in 0..shnum {
                let off = shoff + i * shentsize;
                let sh_flags = u64_le(bytes, off + 8);
                let sh_addr = u64_le(bytes, off + 16);
                let sh_size = u64_le(bytes, off + 32);
                if (sh_flags & SHF_EXECINSTR) != 0 && sh_size > 0 {
                    exec_ranges.push((sh_addr, sh_addr.saturating_add(sh_size)));
                }
            }
        }
    }

    Ok(ParsedElf {
        abi,
        soname,
        needed,
        phoff,
        phnum,
        loads,
        exec_ranges,
        min_vaddr,
        max_vaddr,
        init_vaddr,
        init_array_vaddr,
        init_array_sz,
        syms,
        relocations,
    })
}

fn gnu_hash_sym_count(bytes: &[u8], off: usize, word_size: usize) -> usize {
    if off + 16 > bytes.len() {
        return 0;
    }
    let nbuckets = u32_le(bytes, off) as usize;
    let symoffset = u32_le(bytes, off + 4) as usize;
    let bloom_size = u32_le(bytes, off + 8) as usize;
    let Some(buckets_off) = bloom_size
        .checked_mul(word_size)
        .and_then(|n| off.checked_add(16 + n))
    else {
        return symoffset;
    };
    let Some(chains_off) = nbuckets
        .checked_mul(4)
        .and_then(|n| buckets_off.checked_add(n))
    else {
        return symoffset;
    };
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

fn parse_relocations(
    bytes: &[u8],
    loads: &[ProgramHeader],
    abi: ArmAbi,
    address: Option<u64>,
    size: u64,
    explicit_addend: bool,
) -> Result<Vec<ElfRelocation>> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let begin = address
        .and_then(|address| vaddr_to_offset(loads, address))
        .context("Missing ELF relocation table")?;
    let table = bytes[begin..]
        .get(..usize::try_from(size)?)
        .context("Truncated ELF relocation table")?;
    let word = abi.word_size() as usize;
    let entry_size = (2 + usize::from(explicit_addend)) * word;
    ensure!(
        table.len().is_multiple_of(entry_size),
        "Invalid ELF relocation table size"
    );
    Ok(table
        .chunks_exact(entry_size)
        .map(|entry| {
            let info = abi.read_word(entry, word);
            let (r_type, sym_idx) = match abi {
                ArmAbi::Arm32 => (info & 0xff, info >> 8),
                ArmAbi::Arm64 => (info & 0xffff_ffff, info >> 32),
            };
            ElfRelocation {
                offset: abi.read_word(entry, 0),
                r_type: r_type as u32,
                sym_idx: sym_idx as usize,
                addend: explicit_addend.then(|| abi.read_word(entry, 2 * word)),
            }
        })
        .collect())
}

/// Maps a parsed ELF into Dynarmic memory at `load_base` (which is page-aligned),
/// applies all relocations via `resolve_sym`, and returns the `LoadedModule`.
pub fn map_and_relocate<F>(
    uc: &Dynarmic,
    path: &Path,
    bytes: &[u8],
    parsed: &ParsedElf,
    load_base: u64,
    debug: bool,
    mut resolve_sym: F,
) -> Result<LoadedModule>
where
    F: FnMut(&str, bool) -> u64,
{
    let total_size = parsed.max_vaddr - parsed.min_vaddr;
    // Map full span RWX for simplicity & speed (avoids RELRO/plt write faults during reloc)
    uc.mem_map(load_base, total_size as usize, PROT_ALL)
        .with_context(|| format!("Failed to map ELF {}", path.display()))?;

    let bias = load_base.wrapping_sub(parsed.min_vaddr);
    let mut patched_simd_insns = Vec::new();
    for ph in &parsed.loads {
        let dst = bias.wrapping_add(ph.vaddr);
        let foff = ph.offset as usize;
        let fsz = ph.filesz as usize;
        if fsz > 0 {
            if foff + fsz > bytes.len() {
                bail!("ELF segment out of file bounds in {}", path.display());
            }
            uc.mem_write(dst, &bytes[foff..foff + fsz])?;
            // Dynarmic's A64 MRS decoder supports CNTPCT_EL0 (0xD53B_E020 | Rt) but not
            // CNTVCT_EL0 (0xD53B_E040 | Rt); in Linux EL0 both read the same monotonic counter.
            // Also, Dynarmic's ARM64 backend does not implement VectorMaxU64 (emitted by A64
            // 64-bit CMHS/CMHI `.2d` and scalar `d`), so trap those to SVC_EMU_SIMD.
            if parsed.abi == ArmAbi::Arm64 && (ph.flags & PF_X) != 0 {
                let seg = &bytes[foff..foff + fsz];
                for (i, chunk) in seg.as_chunks::<4>().0.iter().enumerate() {
                    let vaddr = ph.vaddr + (i as u64) * 4;
                    if !parsed.exec_ranges.is_empty()
                        && !parsed
                            .exec_ranges
                            .iter()
                            .any(|&(start, end)| vaddr >= start && vaddr < end)
                    {
                        continue;
                    }
                    let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let pc = dst + (i as u64) * 4;
                    if (insn & 0xFFFF_FFE0) == 0xD53B_E040 {
                        let patched = 0xD53B_E020 | (insn & 0x1F);
                        uc.write_u32(pc, patched)?;
                    } else if matches!(
                        insn & 0xFFE0_FC00,
                        0x6EE0_3C00 | 0x6EE0_3400 | 0x7EE0_3C00 | 0x7EE0_3400
                    ) {
                        patched_simd_insns.push((pc, insn));
                        uc.write_u32(pc, super::arm64_svc(super::SVC_EMU_SIMD))?;
                    }
                }
            }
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

    use ArmAbi::{Arm32, Arm64};
    for relocation in &parsed.relocations {
        let target = bias.wrapping_add(relocation.offset);
        let (base, in_place_addend) = match (parsed.abi, relocation.r_type) {
            (Arm64, R_AARCH64_NONE) | (Arm32, R_ARM_NONE) => continue,
            (Arm64, R_AARCH64_RELATIVE) | (Arm32, R_ARM_RELATIVE) => (bias, true),
            (Arm64, R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT)
            | (Arm32, R_ARM_ABS32 | R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT) => {
                let symbol = parsed.syms.get(relocation.sym_idx);
                let address = match symbol {
                    Some(symbol) if symbol.shndx != SHN_UNDEF && symbol.value != 0 => {
                        match resolve_sym(&symbol.name, true) {
                            0 => bias.wrapping_add(symbol.value),
                            address => address,
                        }
                    }
                    Some(symbol) if !symbol.name.is_empty() => {
                        resolve_sym(&symbol.name, symbol.bind == STB_WEAK)
                    }
                    _ => 0,
                };
                (
                    address,
                    !matches!(
                        (parsed.abi, relocation.r_type),
                        (Arm32, R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT)
                    ),
                )
            }
            (_, other) => {
                if debug {
                    log::debug!(target: "emu::elf", "Unhandled relocation type {other} at {:#x} in {}",
                        relocation.offset,
                        path.display()
                    );
                }
                continue;
            }
        };
        let addend = match relocation.addend {
            Some(addend) => addend,
            None if in_place_addend => uc.read_word(target)?,
            None => 0,
        };
        uc.write_word(target, base.wrapping_add(addend))?;
    }

    // Read relocated init_array pointers from mapped memory
    let mut init_array = Vec::new();
    if let Some(ia_va) = parsed.init_array_vaddr {
        let word = parsed.abi.word_size();
        let count = parsed.init_array_sz / word;
        let ia_addr = bias.wrapping_add(ia_va);
        for i in 0..count {
            let fn_ptr = uc.read_word(ia_addr + i * word)?;
            let invalid_pointer = match parsed.abi {
                Arm32 => u64::from(u32::MAX),
                Arm64 => u64::MAX,
            };
            if fn_ptr != 0 && fn_ptr != invalid_pointer {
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
    let phdr_addr = bias
        .wrapping_add(parsed.min_vaddr)
        .wrapping_add(parsed.phoff);

    uc.invalidate_cache_range(load_base, total_size as usize);

    Ok(LoadedModule {
        name,
        path: path.to_string_lossy().into_owned(),
        base: load_base,
        size: total_size,
        phdr_addr,
        phnum: parsed.phnum,
        init_fn: parsed.init_vaddr.map(|v| bias.wrapping_add(v)),
        init_array,
        exports,
        sym_by_addr,
        patched_simd_insns,
    })
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
unsafe fn clear_arm64_icache(start: usize, len: usize) {
    if len == 0 {
        return;
    }
    let ctr: u64;
    unsafe {
        std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
    }
    let dline = 4usize << ((ctr >> 16) & 0xf);
    let iline = 4usize << (ctr & 0xf);
    let end = start.saturating_add(len);

    let mut addr = start & !(dline - 1);
    while addr < end {
        unsafe {
            std::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
        }
        addr += dline;
    }
    unsafe {
        std::arch::asm!("dsb ish", options(nostack, preserves_flags));
    }
    let mut addr = start & !(iline - 1);
    while addr < end {
        unsafe {
            std::arch::asm!("ic ivau, {}", in(reg) addr, options(nostack, preserves_flags));
        }
        addr += iline;
    }
    unsafe {
        std::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}

/// Maps an ARM64 Android ELF directly into the current Linux ARM64 process via `mmap`,
/// applies all relocations via `resolve_sym`, flushes the instruction cache, and returns
/// the `LoadedModule` ready for native execution (no `libhybris` or external Bionic `.so`).
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) fn map_native_arm64<F>(
    path: &Path,
    bytes: &[u8],
    parsed: &ParsedElf,
    debug: bool,
    mut resolve_sym: F,
) -> Result<(LoadedModule, u64)>
where
    F: FnMut(&str, bool) -> u64,
{
    ensure!(
        parsed.abi == ArmAbi::Arm64,
        "Native loader requires an ARM64 ELF ({})",
        path.display()
    );
    let total_size = usize::try_from(parsed.max_vaddr - parsed.min_vaddr)
        .context("ELF memory span overflows usize")?;
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            total_size,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        bail!(
            "mmap(0x{:x}) failed for {}: {}",
            total_size,
            path.display(),
            std::io::Error::last_os_error()
        );
    }

    let load_base = mapped as usize as u64;
    let bias = load_base.wrapping_sub(parsed.min_vaddr);

    for ph in &parsed.loads {
        let dst = bias.wrapping_add(ph.vaddr) as usize as *mut u8;
        let foff = ph.offset as usize;
        let fsz = ph.filesz as usize;
        if fsz > 0 {
            ensure!(
                foff + fsz <= bytes.len(),
                "ELF segment out of file bounds in {}",
                path.display()
            );
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr().add(foff), dst, fsz);
            }
        }
    }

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

    for relocation in &parsed.relocations {
        let target = bias.wrapping_add(relocation.offset) as usize as *mut u64;
        let base = match relocation.r_type {
            R_AARCH64_NONE => continue,
            R_AARCH64_RELATIVE => bias,
            R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                let symbol = parsed.syms.get(relocation.sym_idx);
                match symbol {
                    Some(symbol) if symbol.shndx != SHN_UNDEF && symbol.value != 0 => {
                        match resolve_sym(&symbol.name, true) {
                            0 => bias.wrapping_add(symbol.value),
                            address => address,
                        }
                    }
                    Some(symbol) if !symbol.name.is_empty() => {
                        resolve_sym(&symbol.name, symbol.bind == STB_WEAK)
                    }
                    _ => 0,
                }
            }
            other => {
                if debug {
                    log::debug!(target: "native::elf", "Unhandled relocation type {other} at {:#x} in {}",
                        relocation.offset,
                        path.display()
                    );
                }
                continue;
            }
        };
        let addend = relocation
            .addend
            .unwrap_or_else(|| unsafe { target.read_unaligned() });
        unsafe {
            target.write_unaligned(base.wrapping_add(addend));
        }
    }

    let mut init_array = Vec::new();
    if let Some(ia_va) = parsed.init_array_vaddr {
        let count = (parsed.init_array_sz / 8) as usize;
        let ia_ptr = bias.wrapping_add(ia_va) as usize as *const u64;
        for i in 0..count {
            let fn_ptr = unsafe { ia_ptr.add(i).read_unaligned() };
            if fn_ptr != 0 && fn_ptr != u64::MAX {
                init_array.push(fn_ptr);
            }
        }
    }

    unsafe { clear_arm64_icache(load_base as usize, total_size) };

    let name = parsed.soname.clone().unwrap_or_else(|| {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown.so".to_string())
    });
    let phdr_addr = bias
        .wrapping_add(parsed.min_vaddr)
        .wrapping_add(parsed.phoff);

    Ok((
        LoadedModule {
            name,
            path: path.to_string_lossy().into_owned(),
            base: load_base,
            size: total_size as u64,
            phdr_addr,
            phnum: parsed.phnum,
            init_fn: parsed.init_vaddr.map(|v| bias.wrapping_add(v)),
            init_array,
            exports,
            sym_by_addr,
            patched_simd_insns: Vec::new(),
        },
        bias,
    ))
}

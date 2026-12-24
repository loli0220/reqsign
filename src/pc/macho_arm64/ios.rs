use crate::pc::x86_emu::{GuestHeap, HostMmap, align_up, align_up_u64, le_u32, le_u64};
use crate::qsec::jni_impl::SsoPacket;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use unicorn_engine::unicorn_const::Prot;

use super::darwin::{mac_intr_hook, mac_mem_invalid_hook};
use super::{
    ARM64_NOP, Arm64StubTable, CPU_TYPE_ARM64, DarwinProfile, HEAP_BASE, HEAP_SIZE, IMAGE_BASE,
    IosBundleInfo, IosDeviceFamily, IosSignOutput, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_SEGMENT_64,
    MH_MAGIC_64, MacEmuCtx, MachoSegment, OBJC_CLASS_BASE, OBJC_OBJ_BASE, ObjcClassInfo, RET_ADDR,
    SCRATCH_BASE, SCRATCH_SIZE, STACK_BASE, STACK_SIZE, STACK_TOP, STUB_BASE, STUB_SIZE,
    SyntheticObj, TLS_BASE, TLS_SIZE, UcArm64, read_sleb, read_uleb, reg64,
};

struct MappedSeg {
    vm_start: u64,
    vm_end: u64,
    prot: u32,
    mem: HostMmap,
}

impl MappedSeg {
    fn slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.mem.as_ptr().cast::<u8>(), self.mem.len()) }
    }

    fn write_u64(&mut self, va: u64, val: u64) -> bool {
        if va < self.vm_start || va + 8 > self.vm_end {
            return false;
        }
        let off = (va - self.vm_start) as usize;
        let s = self.mem.as_mut_slice();
        if off + 8 <= s.len() {
            s[off..off + 8].copy_from_slice(&val.to_le_bytes());
            return true;
        }
        false
    }
}

fn segs_read_u64(segs: &[MappedSeg], va: u64) -> Option<u64> {
    for seg in segs {
        if va >= seg.vm_start && va + 8 <= seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            return s
                .get(off..off + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        }
    }
    None
}

fn segs_read_u32(segs: &[MappedSeg], va: u64) -> Option<u32> {
    for seg in segs {
        if va >= seg.vm_start && va + 4 <= seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            return s
                .get(off..off + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        }
    }
    None
}

fn segs_read_i32(segs: &[MappedSeg], va: u64) -> Option<i32> {
    segs_read_u32(segs, va).map(|v| v as i32)
}

fn segs_read_cstr(segs: &[MappedSeg], va: u64) -> String {
    for seg in segs {
        if va >= seg.vm_start && va < seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            if off >= s.len() {
                return String::new();
            }
            let max_end = (off + 512).min(s.len());
            let end = s[off..max_end]
                .iter()
                .position(|&b| b == 0)
                .map(|p| off + p)
                .unwrap_or(max_end);
            return String::from_utf8_lossy(&s[off..end]).into_owned();
        }
    }
    String::new()
}

fn segs_write_u64(segs: &mut [MappedSeg], va: u64, val: u64) {
    for seg in segs {
        if seg.write_u64(va, val) {
            return;
        }
    }
}

fn parse_ios_method_list(segs: &[MappedSeg], ml_va: u64, out: &mut HashMap<String, u64>) {
    if ml_va == 0 {
        return;
    }
    let Some(entsize_flags) = segs_read_u32(segs, ml_va) else {
        return;
    };
    let Some(count) = segs_read_u32(segs, ml_va + 4) else {
        return;
    };
    let is_small = (entsize_flags & 0x8000_0000) != 0;
    let is_direct = (entsize_flags & 0x4000_0000) != 0;
    let entsize = (entsize_flags & 0xffff) as u64;
    if entsize == 0 {
        return;
    }
    for i in 0..(count as u64).min(2048) {
        let e_va = ml_va + 8 + i * entsize;
        if is_small {
            let Some(name_rel) = segs_read_i32(segs, e_va) else {
                break;
            };
            let Some(imp_rel) = segs_read_i32(segs, e_va + 8) else {
                break;
            };
            let sel_va = (e_va as i64 + name_rel as i64) as u64;
            let sel_name = if is_direct {
                segs_read_cstr(segs, sel_va)
            } else if let Some(ptr) = segs_read_u64(segs, sel_va) {
                segs_read_cstr(segs, ptr)
            } else {
                segs_read_cstr(segs, sel_va)
            };
            let imp_va = ((e_va as i64) + 8 + imp_rel as i64) as u64;
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        } else {
            let Some(name_va) = segs_read_u64(segs, e_va) else {
                break;
            };
            let Some(imp_va) = segs_read_u64(segs, e_va + 16) else {
                break;
            };
            let sel_name = segs_read_cstr(segs, name_va);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        }
    }
}

fn parse_ios_objc_classes(
    segs: &[MappedSeg],
    cl_va: u64,
    cl_sz: u64,
    out: &mut HashMap<u64, ObjcClassInfo>,
    by_name: &mut HashMap<String, u64>,
) {
    let count = (cl_sz / 8) as usize;
    for i in 0..count {
        let Some(cls_va) = segs_read_u64(segs, cl_va + (i as u64) * 8) else {
            continue;
        };
        let Some(isa_va) = segs_read_u64(segs, cls_va) else {
            continue;
        };
        let Some(super_va) = segs_read_u64(segs, cls_va + 8) else {
            continue;
        };
        let Some(bits) = segs_read_u64(segs, cls_va + 32) else {
            continue;
        };
        let ro_va = bits & !7;
        let Some(name_va) = segs_read_u64(segs, ro_va + 24) else {
            continue;
        };
        let name = segs_read_cstr(segs, name_va);
        if !(name.starts_with("FGE")
            || name.starts_with("O3")
            || name.starts_with("QQSec")
            || name.starts_with("Est"))
        {
            continue;
        }
        let instance_size = segs_read_u32(segs, ro_va + 8).unwrap_or(64) as usize;
        let inst_ml_va = segs_read_u64(segs, ro_va + 32).unwrap_or(0);
        let mut instance_methods = HashMap::new();
        parse_ios_method_list(segs, inst_ml_va, &mut instance_methods);

        let mut class_methods = HashMap::new();
        if let Some(m_bits) = segs_read_u64(segs, isa_va + 32) {
            let m_ro_va = m_bits & !7;
            if let Some(cls_ml_va) = segs_read_u64(segs, m_ro_va + 32) {
                parse_ios_method_list(segs, cls_ml_va, &mut class_methods);
            }
        }
        by_name.insert(name.clone(), cls_va);
        out.insert(
            cls_va,
            ObjcClassInfo {
                name,
                superclass: super_va,
                instance_size,
                instance_methods,
                class_methods,
            },
        );
    }
}

fn apply_ios_dyld_bind<F>(
    stream: &[u8],
    seg_vms: &[u64],
    mapped: &mut [MappedSeg],
    skip_ranges: &[(u64, u64)],
    resolve: &mut F,
) -> Result<()>
where
    F: FnMut(&str, u64) -> Result<Option<u64>>,
{
    let mut p = 0usize;
    let end = stream.len();
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut addend = 0i64;
    let mut sym = String::new();

    let mut do_bind = |mapped: &mut [MappedSeg],
                       seg_idx: usize,
                       seg_off: u64,
                       sym: &str,
                       addend: i64|
     -> Result<()> {
        if sym.is_empty() {
            return Ok(());
        }
        let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
        let va = base.wrapping_add(seg_off);
        for &(s, e) in skip_ranges {
            if va >= s && va < e {
                return Ok(());
            }
        }
        if let Some(val) = resolve(sym, va)? {
            segs_write_u64(mapped, va, val.wrapping_add(addend as u64));
        }
        Ok(())
    };

    while p < end {
        let byte = stream[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => {}
            0x10 | 0x30 | 0x50 => {}
            0x20 => {
                let _ = read_uleb(stream, &mut p);
            }
            0x40 => {
                let nul = stream[p..end]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| p + i)
                    .unwrap_or(end);
                sym = String::from_utf8_lossy(&stream[p..nul]).into_owned();
                p = (nul + 1).min(end);
            }
            0x60 => addend = read_sleb(stream, &mut p),
            0x70 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(stream, &mut p);
            }
            0x80 => seg_off = seg_off.wrapping_add(read_uleb(stream, &mut p)),
            0x90 => {
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off += 8;
            }
            0xa0 => {
                let skip = read_uleb(stream, &mut p);
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0xb0 => {
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + (imm as u64) * 8);
            }
            0xc0 => {
                let count = read_uleb(stream, &mut p);
                let skip = read_uleb(stream, &mut p);
                for _ in 0..count {
                    do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Local Unicorn ARM64 signer for iOS (iPhone / iPad) QQ Mach-O executables (`Payload/QQ.app/QQ`).
pub struct IosSigner {
    uc: Box<UcArm64>,
    ctx: Box<MacEmuCtx>,
    bundle: IosBundleInfo,
    fgesdk_cls: u64,
    fgesdk_ctx_cls: u64,
    delegate_handle: u64,
    initialized: bool,
    last_ctx_key: Option<(String, String, String, String)>,
}

unsafe impl Send for IosSigner {}

impl IosSigner {
    pub fn load(
        binary_path: &Path,
        device_family: IosDeviceFamily,
        bundle: IosBundleInfo,
        debug: bool,
    ) -> Result<Self> {
        use std::io::{Read, Seek, SeekFrom};

        let mut file = std::fs::File::open(binary_path)
            .with_context(|| format!("Open iOS QQ binary {}", binary_path.display()))?;
        let file_len = file.metadata()?.len();
        ensure!(file_len >= 4096, "iOS QQ binary too small");

        // Read Mach-O header + load commands (up to 64 KB)
        let hdr_len = (file_len as usize).min(64 * 1024);
        let mut hdr = vec![0u8; hdr_len];
        file.read_exact(&mut hdr)?;
        ensure!(
            le_u32(&hdr, 0)? == MH_MAGIC_64 && le_u32(&hdr, 4)? == CPU_TYPE_ARM64,
            "Expected an arm64 iOS Mach-O executable at {}",
            binary_path.display()
        );
        let ncmds = le_u32(&hdr, 16)? as usize;
        let sizeofcmds = le_u32(&hdr, 20)? as usize;
        if 32 + sizeofcmds > hdr.len() {
            hdr.resize(32 + sizeofcmds, 0);
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr)?;
        }

        let mut segments: Vec<(MachoSegment, u32)> = Vec::new();
        let mut dyld_info: Option<[u32; 10]> = None;
        let mut mod_init_sect: Option<(u64, u64)> = None;
        let mut objc_classlist_sect: Option<(u64, u64)> = None;
        let mut cfstring_range = (0u64, 0u64);
        let mut intobj_range = (0u64, 0u64);
        let mut arrayobj_range = (0u64, 0u64);
        let mut dictobj_range = (0u64, 0u64);
        let mut objc_data_range = (0u64, 0u64);
        let mut doubleobj_range = (0u64, 0u64);
        let mut floatobj_range = (0u64, 0u64);
        let mut tlv_start: Option<u64> = None;
        let mut tlv_end: Option<u64> = None;
        let mut tlv_data_sects: Vec<(u64, u64)> = Vec::new();
        let mut max_va = IMAGE_BASE;

        let mut pos = 32usize;
        for _ in 0..ncmds {
            let cmd = le_u32(&hdr, pos)?;
            let cmdsize = le_u32(&hdr, pos + 4)? as usize;
            if cmd == LC_SEGMENT_64 {
                let name = String::from_utf8_lossy(&hdr[pos + 8..pos + 24])
                    .trim_end_matches('\0')
                    .to_string();
                let vmaddr = le_u64(&hdr, pos + 24)?;
                let vmsize = le_u64(&hdr, pos + 32)?;
                let fileoff = le_u64(&hdr, pos + 40)?;
                let filesize = le_u64(&hdr, pos + 48)?;
                let initprot = le_u32(&hdr, pos + 60)?;
                let nsects = le_u32(&hdr, pos + 64)? as usize;
                if name != "__PAGEZERO" && name != "__LINKEDIT" {
                    max_va = max_va.max(align_up_u64(vmaddr + vmsize, 0x4000));
                }
                for si in 0..nsects {
                    let so = pos + 72 + si * 80;
                    let sname = String::from_utf8_lossy(&hdr[so..so + 16])
                        .trim_end_matches('\0')
                        .to_string();
                    let saddr = le_u64(&hdr, so + 32)?;
                    let ssize = le_u64(&hdr, so + 40)?;
                    let sflags = le_u32(&hdr, so + 64)?;
                    let stype = sflags & 0xff;
                    if (stype == 0x11 || stype == 0x12) && ssize > 0 {
                        tlv_start = Some(tlv_start.map_or(saddr, |v| v.min(saddr)));
                        tlv_end = Some(tlv_end.map_or(saddr + ssize, |v| v.max(saddr + ssize)));
                        if stype == 0x11 {
                            tlv_data_sects.push((saddr, ssize));
                        }
                    }
                    match sname.as_str() {
                        "__mod_init_func" => mod_init_sect = Some((saddr, ssize)),
                        "__objc_classlist" => objc_classlist_sect = Some((saddr, ssize)),
                        "__cfstring" => cfstring_range = (saddr, saddr + ssize),
                        "__objc_intobj" => intobj_range = (saddr, saddr + ssize),
                        "__objc_doubleobj" => doubleobj_range = (saddr, saddr + ssize),
                        "__objc_floatobj" => floatobj_range = (saddr, saddr + ssize),
                        "__objc_arrayobj" => arrayobj_range = (saddr, saddr + ssize),
                        "__objc_dictobj" => dictobj_range = (saddr, saddr + ssize),
                        "__objc_data" => objc_data_range = (saddr, saddr + ssize),
                        _ => {}
                    }
                }
                segments.push((
                    MachoSegment {
                        name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                    },
                    initprot,
                ));
            } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
                let mut vals = [0u32; 10];
                for (i, v) in vals.iter_mut().enumerate() {
                    *v = le_u32(&hdr, pos + 8 + i * 4)?;
                }
                dyld_info = Some(vals);
            }
            pos += cmdsize;
        }

        ensure!(
            max_va < HEAP_BASE,
            "iOS binary image end {max_va:#x} overlaps HEAP_BASE {HEAP_BASE:#x}"
        );

        // Zero-copy mmap every loadable segment (excluding __PAGEZERO and __LINKEDIT)
        let mut mapped: Vec<MappedSeg> = Vec::new();
        for (seg, initprot) in &segments {
            if seg.name == "__PAGEZERO" || seg.name == "__LINKEDIT" || seg.vmsize == 0 {
                continue;
            }
            let prot = if (*initprot & 4) != 0 {
                Prot::ALL.0
            } else {
                Prot::READ.0 | Prot::WRITE.0
            };
            if seg.filesize > 0 {
                let file_aligned = align_up_u64(seg.filesize, 0x1000);
                let mem = HostMmap::from_file_range(&file, seg.fileoff, file_aligned as usize)?;
                mapped.push(MappedSeg {
                    vm_start: seg.vmaddr,
                    vm_end: seg.vmaddr + file_aligned,
                    prot,
                    mem,
                });
                let vm_aligned = align_up_u64(seg.vmsize, 0x1000);
                if vm_aligned > file_aligned {
                    let bss_len = (vm_aligned - file_aligned) as usize;
                    let bss = HostMmap::new(bss_len)?;
                    mapped.push(MappedSeg {
                        vm_start: seg.vmaddr + file_aligned,
                        vm_end: seg.vmaddr + vm_aligned,
                        prot: Prot::READ.0 | Prot::WRITE.0,
                        mem: bss,
                    });
                }
            } else {
                let vm_aligned = align_up_u64(seg.vmsize, 0x1000);
                let bss = HostMmap::new(vm_aligned as usize)?;
                mapped.push(MappedSeg {
                    vm_start: seg.vmaddr,
                    vm_end: seg.vmaddr + vm_aligned,
                    prot: Prot::READ.0 | Prot::WRITE.0,
                    mem: bss,
                });
            }
        }

        let mut uc = Box::new(UcArm64::new()?);
        let prot_rw = Prot::READ.0 | Prot::WRITE.0;
        let prot_all = Prot::ALL.0;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, prot_rw)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, prot_rw)?;
        uc.mem_map(STUB_BASE, STUB_SIZE, prot_all)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, prot_rw)?;
        uc.mem_map(RET_ADDR, 0x4000, prot_all)?;
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE, prot_rw)?;
        uc.write_u32(RET_ADDR, ARM64_NOP)?;
        uc.reg_write(reg64::TPIDR_EL0, TLS_BASE)?;

        let profile = DarwinProfile::ios(device_family, &bundle);
        let stack_guard_addr = SCRATCH_BASE + 0x100;
        uc.write_u64(stack_guard_addr, 0x59a3_7c1d_4e8b_0200)?;
        let errno_addr = SCRATCH_BASE + 0x110;
        uc.write_u32(errno_addr, 0)?;
        let environ_addr = SCRATCH_BASE + 0x120;
        uc.write_u64(environ_addr, SCRATCH_BASE + 0x128)?;
        uc.write_u64(SCRATCH_BASE + 0x128, 0)?;
        let exec_path_addr = SCRATCH_BASE + 0x180;
        uc.mem_write(exec_path_addr, profile.exec_path.as_bytes())?;
        uc.mem_write(exec_path_addr + profile.exec_path.len() as u64, &[0])?;
        let dummy_data_base = SCRATCH_BASE + 0x300;
        let mut next_dummy_data = dummy_data_base;

        let mut stubs = Arm64StubTable::new();
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;
        let ios_log_cb = stubs.intern(&uc, "__reqsign_ios_log_handler")?;
        let ios_cmd_whitelist_cb = stubs.intern(&uc, "__reqsign_ios_cmd_whitelist_update")?;
        let ios_update_guid_cb = stubs.intern(&uc, "__reqsign_ios_update_guid")?;
        let ios_update_q36_cb = stubs.intern(&uc, "__reqsign_ios_update_q36")?;
        let ffi_ret_stub = stubs.intern(&uc, "__reqsign_ffi_ret")?;

        let mut ext_classes: HashMap<u64, String> = HashMap::new();
        let mut ext_class_by_name: HashMap<String, u64> = HashMap::new();
        let mut next_ext_class = OBJC_CLASS_BASE;
        let mut intern_ext = |name: &str| -> u64 {
            if let Some(&h) = ext_class_by_name.get(name) {
                return h;
            }
            let h = next_ext_class;
            next_ext_class += 16;
            ext_classes.insert(h, name.to_string());
            ext_class_by_name.insert(name.to_string(), h);
            h
        };
        let cfstring_class_addr = intern_ext("NSConstantString");
        let global_block_addr = next_dummy_data;
        next_dummy_data += 16;
        let stack_block_addr = next_dummy_data;
        next_dummy_data += 16;
        let mut synth_objs: HashMap<u64, SyntheticObj> = HashMap::new();
        let mut next_synth_obj = OBJC_OBJ_BASE;
        let mut ext_const_slots: HashMap<String, u64> = HashMap::new();

        // Apply dyld bind / weak_bind / lazy_bind (slide == 0 so rebase is a no-op!)
        let seg_vms: Vec<u64> = segments.iter().map(|(s, _)| s.vmaddr).collect();
        let skip_ranges = [
            cfstring_range,
            intobj_range,
            doubleobj_range,
            floatobj_range,
            arrayobj_range,
            dictobj_range,
            objc_data_range,
        ];
        if let Some(info) = dyld_info {
            let [
                _,
                _,
                bind_off,
                bind_sz,
                weak_off,
                weak_sz,
                lazy_off,
                lazy_sz,
                _,
                _,
            ] = info;
            let mut resolve_bind = |sym: &str, _va: u64| -> Result<Option<u64>> {
                if matches!(
                    sym,
                    "___CFConstantStringClassReference"
                        | "__objc_empty_cache"
                        | "_swift_deletedMethodError"
                ) || sym.starts_with("_OBJC_METACLASS_$_")
                {
                    return Ok(None);
                }
                if let Some(cls) = sym.strip_prefix("_OBJC_CLASS_$_") {
                    return Ok(Some(intern_ext(cls)));
                }
                match sym {
                    "___stack_chk_guard" => Ok(Some(stack_guard_addr)),
                    "__NSConcreteGlobalBlock" => Ok(Some(global_block_addr)),
                    "__NSConcreteStackBlock" => Ok(Some(stack_block_addr)),
                    "___stderrp"
                    | "___stdoutp"
                    | "___stdinp"
                    | "_kCFAllocatorDefault"
                    | "_kCFBooleanTrue"
                    | "_kCFBooleanFalse"
                    | "_kCFTypeDictionaryKeyCallBacks"
                    | "_kCFTypeDictionaryValueCallBacks" => {
                        let a = next_dummy_data;
                        next_dummy_data += 16;
                        Ok(Some(a))
                    }
                    _ if sym.starts_with("_kSec")
                        || sym.starts_with("_kCF")
                        || (sym.starts_with("_NS") && sym.ends_with("Notification"))
                        || (sym.starts_with("_UI") && sym.ends_with("Notification")) =>
                    {
                        if let Some(&slot) = ext_const_slots.get(sym) {
                            return Ok(Some(slot));
                        }
                        let h = next_synth_obj;
                        next_synth_obj += 16;
                        let clean = sym.strip_prefix('_').unwrap_or(sym).to_string();
                        synth_objs.insert(h, SyntheticObj::String(clean));
                        let slot = next_dummy_data;
                        next_dummy_data += 16;
                        uc.write_u64(slot, h)?;
                        ext_const_slots.insert(sym.to_string(), slot);
                        Ok(Some(slot))
                    }
                    _ => Ok(Some(stubs.intern(&uc, sym)?)),
                }
            };

            for (off, sz) in [
                (bind_off, bind_sz),
                (weak_off, weak_sz),
                (lazy_off, lazy_sz),
            ] {
                if sz == 0 {
                    continue;
                }
                let mut stream = vec![0u8; sz as usize];
                file.seek(SeekFrom::Start(off as u64))?;
                file.read_exact(&mut stream)?;
                apply_ios_dyld_bind(
                    &stream,
                    &seg_vms,
                    &mut mapped,
                    &skip_ranges,
                    &mut resolve_bind,
                )?;
            }
        }

        // Parse FGE* / O3* / QQSec* ObjC classes directly from mapped segments
        let mut int_classes: HashMap<u64, ObjcClassInfo> = HashMap::new();
        let mut int_class_by_name: HashMap<String, u64> = HashMap::new();
        if let Some((cl_va, cl_sz)) = objc_classlist_sect {
            parse_ios_objc_classes(
                &mapped,
                cl_va,
                cl_sz,
                &mut int_classes,
                &mut int_class_by_name,
            );
        }
        let fgesdk_cls = *int_class_by_name
            .get("FGESDK")
            .context("Could not find FGESDK ObjC class in iOS QQ binary")?;
        let fgesdk_ctx_cls = *int_class_by_name
            .get("FGESDKContext")
            .context("Could not find FGESDKContext ObjC class in iOS QQ binary")?;

        let fgesdk_anchor = int_classes[&fgesdk_cls]
            .class_methods
            .get("getSecurityInfoWithModuleId:data:uin:seq:")
            .copied()
            .context("FGESDK missing getSecurityInfoWithModuleId:data:uin:seq:")?;

        // Collect FEKit/FGE __mod_init_func static initializers (within +/- 0x200000 of FGESDK)
        let mut fekit_inits = Vec::new();
        if let Some((mi_va, mi_sz)) = mod_init_sect {
            let count = (mi_sz / 8) as usize;
            for i in 0..count {
                if let Some(fn_ptr) = segs_read_u64(&mapped, mi_va + (i as u64) * 8)
                    && fn_ptr.abs_diff(fgesdk_anchor) < 0x20_0000
                {
                    fekit_inits.push(fn_ptr);
                }
            }
        }
        if debug {
            log::debug!(
                target: "ios",
                "Loaded device={} FGE/O3 classes={} __mod_init_func entries={} FGESDK={:#x} sign={:#x}",
                device_family.as_str(),
                int_classes.len(),
                fekit_inits.len(),
                fgesdk_cls,
                fgesdk_anchor
            );
        }

        // Map all segments into Unicorn zero-copy
        for seg in mapped {
            uc.mem_map_host(seg.vm_start, seg.mem, seg.prot)?;
        }

        let mut ios_heap = GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64);
        let (tlv_base, tlv_size) = if let (Some(ts), Some(te)) = (tlv_start, tlv_end)
            && te > ts
        {
            let size = (te - ts) as usize;
            let base = ios_heap
                .alloc(size.max(64), 16)
                .context("Out of guest heap for iOS TLV block")?;
            uc.mem_write(base, &vec![0u8; size])?;
            for (saddr, ssize) in &tlv_data_sects {
                if let Ok(data) = uc.mem_read_vec(*saddr, *ssize as usize) {
                    let _ = uc.mem_write(base + (*saddr - ts), &data);
                }
            }
            (base, size as u64)
        } else {
            (0, 0)
        };

        let uc_ptr: *const UcArm64 = &*uc;
        let mut ctx = Box::new(MacEmuCtx {
            uc: uc_ptr,
            heap: ios_heap,
            stubs,
            image_base: IMAGE_BASE,
            image_end: max_va,
            cfstring_class_addr,
            cfstring_range,
            intobj_range,
            arrayobj_range,
            dictobj_range,
            profile,
            errno_addr,
            environ_addr,
            exec_path_addr,
            ext_classes,
            ext_class_by_name,
            next_ext_class,
            int_classes,
            int_class_by_name,
            synth_objs,
            next_synth_obj,
            singletons: HashMap::new(),
            obj_rc: HashMap::new(),
            autorelease_pools: Vec::new(),
            pending_deallocs: Vec::new(),
            cstr_cache: HashMap::new(),
            data_cache: HashMap::new(),
            ffi_types: HashMap::new(),
            ffi_cifs: HashMap::new(),
            ffi_ret_stub,
            kv_store: HashMap::new(),
            delegate_kv_str: HashMap::new(),
            delegate_kv_bytes: HashMap::new(),
            delegate_kv_dict: HashMap::new(),
            user_defaults: HashMap::new(),
            keychain: HashMap::new(),
            cmd_whitelist: Vec::new(),
            pending_callbacks: Vec::new(),
            current_uin: String::new(),
            current_guid: String::new(),
            current_q36: String::new(),
            guid_cstr_ptr: 0,
            q36_cstr_ptr: 0,
            storage_set_cb,
            storage_get_cb,
            storage_free_cb,
            channel_cb,
            cmd_list_cb,
            ios_log_cb,
            ios_cmd_whitelist_cb,
            ios_update_guid_cb,
            ios_update_q36_cb,
            tls_keys: HashMap::new(),
            next_tls_key: 1,
            tlv_base,
            tlv_size,
            tlv_overflow: HashMap::new(),
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: fastrand::u64(1..=u64::MAX),
        });
        let delegate_handle = ctx.alloc_synth(SyntheticObj::IosDelegate);

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut MacEmuCtx).cast();
        uc.add_intr_hook(mac_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(mac_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            bundle,
            fgesdk_cls,
            fgesdk_ctx_cls,
            delegate_handle,
            initialized: false,
            last_ctx_key: None,
        };

        for fn_ptr in fekit_inits {
            let r = signer.call_arm64_stack(fn_ptr, &[], &[]);
            if debug && let Err(e) = r {
                log::debug!(target: "ios", "mod_init {fn_ptr:#x} err: {e}");
            }
        }

        Ok(signer)
    }

    fn call_arm64_stack(&mut self, target: u64, args: &[u64], stack_args: &[u64]) -> Result<u64> {
        self.ctx.last_fault = None;
        let arg_regs = [
            reg64::X0,
            reg64::X1,
            reg64::X2,
            reg64::X3,
            reg64::X4,
            reg64::X5,
            reg64::X6,
            reg64::X7,
        ];
        for (i, &r) in arg_regs.iter().enumerate() {
            self.uc.reg_write(r, args.get(i).copied().unwrap_or(0))?;
        }
        let sp = if stack_args.is_empty() {
            STACK_TOP
        } else {
            let bytes = align_up(stack_args.len() * 8, 16) as u64;
            let sp = STACK_TOP - bytes;
            for (i, &v) in stack_args.iter().enumerate() {
                self.uc.write_u64(sp + (i as u64) * 8, v)?;
            }
            sp
        };
        self.uc.reg_write(reg64::SP, sp)?;
        self.uc.reg_write(reg64::FP, 0)?;
        self.uc.reg_write(reg64::LR, RET_ADDR)?;

        let res = self.uc.emu_start(target, RET_ADDR, 120_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "iOS ARM64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let pc = self.uc.reg_read(reg64::PC)?;
        if pc != RET_ADDR {
            bail!(
                "iOS ARM64 emu did not reach RET_ADDR (stopped at pc={pc:#x}, off={:#x}) | {}",
                pc.saturating_sub(IMAGE_BASE),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg64::X0)
    }

    fn make_fge_context(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<u64> {
        let info = self
            .ctx
            .int_classes
            .get(&self.fgesdk_ctx_cls)
            .cloned()
            .context("Missing FGESDKContext class")?;
        let sz = info.instance_size.max(256);
        let obj = self
            .ctx
            .heap
            .alloc(sz, 16)
            .context("Out of guest heap for FGESDKContext")?;
        self.uc.mem_write(obj, &vec![0u8; sz])?;
        self.uc.write_u64(obj, self.fgesdk_ctx_cls)?;

        let s_qua = self.ctx.alloc_synth(SyntheticObj::String(qua.to_string()));
        let s_uin = self.ctx.alloc_synth(SyntheticObj::String(uin.to_string()));
        let s_guid = self.ctx.alloc_synth(SyntheticObj::String(guid.to_string()));
        let s_q36 = self.ctx.alloc_synth(SyntheticObj::String(q36.to_string()));

        for (sel, val) in [
            ("setQua:", s_qua),
            ("setUin:", s_uin),
            ("setGuid:", s_guid),
            ("setQ36:", s_q36),
        ] {
            if let Some(imp) = self
                .ctx
                .lookup_internal_imp(self.fgesdk_ctx_cls, sel, false)
            {
                self.call_arm64_stack(imp, &[obj, 0, val], &[])?;
            }
        }
        Ok(obj)
    }

    pub fn apply_device_override(&mut self, dev: &crate::config::DeviceOverride) {
        if let Some(model) = dev.model.as_deref().filter(|s| !s.is_empty()) {
            self.ctx.profile.machine = model.to_string();
        }
        if let Some(hw) = dev.hw_model.as_deref().filter(|s| !s.is_empty()) {
            self.ctx.profile.hw_model = hw.to_string();
        }
        if let Some(ver) = dev.android_os.as_deref().filter(|s| !s.is_empty()) {
            self.ctx.profile.system_version = ver.to_string();
        }
    }

    pub fn ensure_init(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<()> {
        let key = (
            qua.to_string(),
            uin.to_string(),
            guid.to_string(),
            q36.to_string(),
        );
        if self.initialized && self.last_ctx_key.as_ref() == Some(&key) {
            return Ok(());
        }
        self.last_ctx_key = None;
        self.ctx.current_uin = uin.to_string();
        self.ctx.current_guid = guid.to_string();
        self.ctx.current_q36 = q36.to_string();
        let ctx_obj = self.make_fge_context(qua, uin, guid, q36)?;

        if !self.initialized {
            let init_imp = self
                .ctx
                .lookup_internal_imp(
                    self.fgesdk_cls,
                    "initSDKWithContext:channelDelegate:loggerDelegate:persistentDelegate:crashDataDelegate:notifyHostDelegate:networkAvailable:",
                    true,
                )
                .context("FGESDK missing initSDKWithContext:...")?;
            let del = self.delegate_handle;
            if self.ctx.debug {
                log::debug!(target: "ios", "calling initSDKWithContext:...");
            }
            self.call_arm64_stack(
                init_imp,
                &[self.fgesdk_cls, 0, ctx_obj, del, del, del, del, del],
                &[1], // networkAvailable = YES
            )?;
            if self.ctx.debug {
                log::debug!(target: "ios", "initSDKWithContext finished!");
            }
            if let Some(net_imp) =
                self.ctx
                    .lookup_internal_imp(self.fgesdk_cls, "onMSFNetworkChange:", true)
            {
                let _ = self.call_arm64_stack(net_imp, &[self.fgesdk_cls, 0, 1], &[]);
            }
            self.initialized = true;
        } else {
            let upd_imp = self
                .ctx
                .lookup_internal_imp(self.fgesdk_cls, "updateInfoWithContext:", true)
                .context("FGESDK missing updateInfoWithContext:")?;
            self.call_arm64_stack(upd_imp, &[self.fgesdk_cls, 0, ctx_obj], &[])?;
        }
        if let Some(login_imp) =
            self.ctx
                .lookup_internal_imp(self.fgesdk_cls, "setIsLogin:uin:", true)
        {
            let logged_in = !uin.is_empty() && uin != "0";
            let s_uin = self.ctx.alloc_synth(SyntheticObj::String(if logged_in {
                uin.to_string()
            } else {
                String::new()
            }));
            self.call_arm64_stack(
                login_imp,
                &[self.fgesdk_cls, 0, u64::from(logged_in), s_uin],
                &[],
            )?;
        }
        self.last_ctx_key = Some(key);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Callers already have the packet and session fields separately"
    )]
    pub fn sign(
        &mut self,
        cmd: &str,
        body: &[u8],
        seq: i32,
        qua: &str,
        uin: &str,
        guid: &str,
        q36: &str,
    ) -> Result<IosSignOutput> {
        let effective_qua = if qua.is_empty() {
            self.bundle.qua.clone()
        } else {
            qua.to_string()
        };
        self.ensure_init(&effective_qua, uin, guid, q36)?;

        let sign_imp = self
            .ctx
            .lookup_internal_imp(
                self.fgesdk_cls,
                "getSecurityInfoWithModuleId:data:uin:seq:",
                true,
            )
            .context("FGESDK missing getSecurityInfoWithModuleId:data:uin:seq:")?;

        let (sign, extra, token) = self.with_autorelease_pool(|signer| {
            let s_cmd = signer
                .ctx
                .alloc_synth(SyntheticObj::String(cmd.to_string()));
            let d_body = signer.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
            let s_uin = signer
                .ctx
                .alloc_synth(SyntheticObj::String(uin.to_string()));
            let info_obj = signer.call_arm64_stack(
                sign_imp,
                &[
                    signer.fgesdk_cls,
                    0,
                    s_cmd,
                    d_body,
                    s_uin,
                    seq as u32 as u64,
                ],
                &[],
            )?;
            ensure!(
                info_obj != 0,
                "FGESDK getSecurityInfoWithModuleId returned nil"
            );
            let info_cls = signer.uc.read_u64(info_obj)?;
            let read_data_prop = |signer: &mut Self, sel: &str| -> Result<Vec<u8>> {
                let Some(imp) = signer.ctx.lookup_internal_imp(info_cls, sel, false) else {
                    ensure!(sel != "sign", "FGESDK result is missing the sign accessor");
                    return Ok(Vec::new());
                };
                let data = signer.call_arm64_stack(imp, &[info_obj, 0], &[])?;
                if data == 0 {
                    return Ok(Vec::new());
                }
                signer
                    .ctx
                    .read_objc_data(&signer.uc, data)
                    .with_context(|| format!("FGESDK returned invalid data for {sel}"))
            };
            Ok((
                read_data_prop(signer, "sign")?,
                read_data_prop(signer, "extra")?,
                read_data_prop(signer, "deviceToken")?,
            ))
        })?;
        let callbacks = std::mem::take(&mut self.ctx.pending_callbacks);
        if self.ctx.debug {
            log::debug!(
                target: "ios",
                "heap after sign({cmd}): live={} ({}B) cursor={}B free_blocks={} synth={} cstr_cache={} data_cache={}",
                self.ctx.heap.live_allocs(),
                self.ctx.heap.live_bytes(),
                self.ctx.heap.used_cursor(),
                self.ctx.heap.free_blocks(),
                self.ctx.synth_objs.len(),
                self.ctx.cstr_cache.len(),
                self.ctx.data_cache.len(),
            );
        }

        Ok(IosSignOutput {
            sign,
            extra,
            token,
            callbacks,
        })
    }

    fn with_autorelease_pool<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let pool = self.ctx.push_autorelease_pool();
        let result = operation(self);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        result
    }

    fn drain_pending_deallocs(&mut self) {
        let mut budget = 4096usize;
        while budget > 0
            && let Some(inst) = self.ctx.pending_deallocs.pop()
        {
            budget -= 1;
            if let Ok(isa) = self.uc.read_u64(inst)
                && self.ctx.int_classes.contains_key(&isa)
            {
                if let Some(imp) = self.ctx.lookup_internal_imp(isa, "dealloc", false) {
                    let _ = self.call_arm64_stack(imp, &[inst, 0], &[]);
                }
                let mut cur = isa;
                for _ in 0..16 {
                    let Some((dtor, sup)) = self.ctx.int_classes.get(&cur).map(|info| {
                        (
                            info.instance_methods.get(".cxx_destruct").copied(),
                            info.superclass,
                        )
                    }) else {
                        break;
                    };
                    if let Some(imp) = dtor {
                        let _ = self.call_arm64_stack(imp, &[inst, 0], &[]);
                    }
                    if sup == 0 || sup == cur {
                        break;
                    }
                    cur = sup;
                }
            }
            self.ctx.heap.free(inst);
        }
    }

    pub fn submit(&mut self, cmd: &str, body: &[u8], callback_id: i64) -> Result<Vec<SsoPacket>> {
        let imp = self
            .ctx
            .lookup_internal_imp(
                self.fgesdk_cls,
                "responseData:cmd:success:failReason:callbackId:",
                true,
            )
            .context("FGESDK missing responseData:cmd:success:failReason:callbackId:")?;
        let pool = self.ctx.push_autorelease_pool();
        let d_body = self.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
        let s_cmd = self.ctx.alloc_synth(SyntheticObj::String(cmd.to_string()));
        let res = self.call_arm64_stack(
            imp,
            &[self.fgesdk_cls, 0, d_body, s_cmd, 1, 0, callback_id as u64],
            &[],
        );
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        res?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn request_token(&mut self) -> Result<Vec<SsoPacket>> {
        self.with_autorelease_pool(|signer| {
            if let Some(imp) =
                signer
                    .ctx
                    .lookup_internal_imp(signer.fgesdk_cls, "refreshDeviceToken:", true)
            {
                signer.call_arm64_stack(imp, &[signer.fgesdk_cls, 0, 1], &[])
            } else {
                let imp = signer
                    .ctx
                    .lookup_internal_imp(signer.fgesdk_cls, "refreshDeviceToken", true)
                    .context("FGESDK missing refreshDeviceToken")?;
                signer.call_arm64_stack(imp, &[signer.fgesdk_cls, 0], &[])
            }
        })?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn cmd_whitelist(&mut self) -> Result<Vec<String>> {
        if !self.ctx.cmd_whitelist.is_empty() {
            return Ok(self.ctx.cmd_whitelist.clone());
        }
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "getLogInfos", true)
            .context("FGESDK missing getLogInfos")?;
        let pool = self.ctx.push_autorelease_pool();
        let h_res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0], &[]);
        let mut out = Vec::new();
        if let Ok(h) = h_res
            && let Some(SyntheticObj::Array(items)) = self.ctx.synth_objs.get(&h).cloned()
        {
            for item in items {
                if let Some(s) = self.ctx.read_objc_string(&self.uc, item) {
                    out.push(s);
                }
            }
        }
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        h_res?;
        if !out.is_empty() {
            self.ctx.cmd_whitelist = out.clone();
        }
        Ok(out)
    }

    /// Trigger iOS `+[FGESDK estCollect:(int)scene]` (returns `void`; drains any queued SSO reports).
    #[cfg(test)]
    pub fn est_collect(&mut self, scene: i32) -> Result<Vec<SsoPacket>> {
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "estCollect:", true)
            .context("FGESDK missing estCollect:")?;
        let pool = self.ctx.push_autorelease_pool();
        let res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0, scene as u32 as u64], &[]);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        res?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn lite_sign(&mut self, uin: &str, cmd: &str, body: &[u8]) -> Result<Vec<u8>> {
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "signWithUserId:moduleId:data:", true)
            .context("FGESDK missing signWithUserId:moduleId:data:")?;
        let pool = self.ctx.push_autorelease_pool();
        let s_uin = self.ctx.alloc_synth(SyntheticObj::String(uin.to_string()));
        let s_cmd = self.ctx.alloc_synth(SyntheticObj::String(cmd.to_string()));
        let d_body = self.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
        let h_res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0, s_uin, s_cmd, d_body], &[]);
        let out = h_res
            .as_ref()
            .ok()
            .and_then(|&h| self.ctx.read_objc_data(&self.uc, h))
            .unwrap_or_default();
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        h_res?;
        Ok(out)
    }
}

#[cfg(test)]
mod ios_tests {
    use super::*;
    use crate::crypto::hex;
    use std::time::Instant;

    #[test]
    #[ignore = "requires extracted iOS QQ 9.3.95 Mach-O at target/apple-research/ios-9.3.95/QQ"]
    fn test_ios_iphone_and_ipad_local_sign() {
        let bin = Path::new("target/apple-research/ios-9.3.95/QQ");
        for family in [IosDeviceFamily::IPhone, IosDeviceFamily::IPad] {
            let qua = match family {
                IosDeviceFamily::IPhone => "V1_IPH_SQ_9.3.95_1_APP_A",
                IosDeviceFamily::IPad => "V1_IPD_SQ_9.3.95_1_APP_A",
            };
            let t0 = Instant::now();
            let mut signer = IosSigner::load(bin, family, IosBundleInfo::default(), true)
                .expect("load iOS QQ binary");
            let load_dt = t0.elapsed();

            let t1 = Instant::now();
            let out1 = signer
                .sign(
                    "wtlogin.login",
                    &[0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
                    1234,
                    qua,
                    "114514",
                    "0123456789abcdef0123456789abcdef",
                    "0123456789abcdef0123456789abcdef1234",
                )
                .expect("cold iOS sign");
            let cold_dt = t1.elapsed();

            let t2 = Instant::now();
            let out2 = signer
                .sign(
                    "MessageSvc.PbSendMsg",
                    &[0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef],
                    1235,
                    qua,
                    "114514",
                    "0123456789abcdef0123456789abcdef",
                    "0123456789abcdef0123456789abcdef1234",
                )
                .expect("warm iOS sign");
            let warm_dt = t2.elapsed();

            let wl = signer.cmd_whitelist().unwrap_or_default();
            let tok_cbs = signer.request_token().unwrap_or_default();
            let est_cbs = signer
                .est_collect(0)
                .expect("estCollect:(int) should succeed");
            let lite = signer
                .lite_sign("114514", "wtlogin.login", &[0x02, 0x03, 0x48])
                .unwrap_or_default();

            eprintln!(
                "[ios-{}] load={load_dt:?} cold={cold_dt:?} warm={warm_dt:?} | sign1={}B extra1={}B tok1={}B cbs1={} tok_cbs={} est_cbs={} | sign2={}B | wl={} lite={}B",
                family.as_str(),
                out1.sign.len(),
                out1.extra.len(),
                out1.token.len(),
                out1.callbacks.len(),
                tok_cbs.len(),
                est_cbs.len(),
                out2.sign.len(),
                wl.len(),
                lite.len()
            );
            for cb in &tok_cbs {
                eprintln!(
                    "  tok_cb: cmd={} id={} body={}B",
                    cb.cmd,
                    cb.callback_id,
                    cb.body.len() / 2
                );
            }
            eprintln!("  sign1:  {}", hex::encode_lower(&out1.sign));
            eprintln!("  extra1: {}", hex::encode_lower(&out1.extra));
            eprintln!("  tok1:   {}", hex::encode_lower(&out1.token));
            eprintln!("  sign2:  {}", hex::encode_lower(&out2.sign));
            if !wl.is_empty() {
                eprintln!("  wl[..5]: {:?}", &wl[..wl.len().min(5)]);
            }
            assert!(out1.sign.len() >= 20, "sign1 too short (fallback MD5?)");
            assert!(out2.sign.len() >= 20, "sign2 too short");
            assert!(wl.len() > 100, "iOS cmd whitelist too short");
            assert!(lite.len() >= 32, "iOS lite_sign too short");
            assert!(
                out1.extra.windows(qua.len()).any(|w| w == qua.as_bytes()),
                "extra1 should embed {qua}"
            );
            assert_ne!(
                out1.sign, out2.sign,
                "signatures must differ for different inputs"
            );
        }
    }
}

use crate::pc::x86_emu::{
    GuestHeap, HostMmap, align_up, align_up_u64, le_i32, le_u32, le_u64, with_guest_buffers,
};
use crate::pc::{PcSignOutput, PcSignRequest};
use crate::qsec::jni_impl::SsoPacket;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use unicorn_engine::unicorn_const::Prot;

use super::darwin::{mac_intr_hook, mac_mem_invalid_hook};
use super::{
    ARM64_NOP, Arm64StubTable, DarwinProfile, FfiTypeDesc, HEAP_BASE, HEAP_SIZE, IMAGE_BASE,
    LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_SEGMENT_64, MH_MAGIC_64, MacEmuCtx, MacSignTargets,
    MachoSegment, OBJC_CLASS_BASE, OBJC_OBJ_BASE, ObjcClassInfo, RET_ADDR, SCRATCH_BASE,
    SCRATCH_SIZE, STACK_BASE, STACK_SIZE, STACK_TOP, STUB_BASE, STUB_SIZE, TLS_BASE, TLS_SIZE,
    UcArm64, extract_arm64_macho_slice, read_o3_cmd_list_arm64, read_sleb, read_uleb, reg64,
};

pub struct MacPcSigner {
    uc: Box<UcArm64>,
    ctx: Box<MacEmuCtx>,
    targets: MacSignTargets,
    initialized_for: Option<(String, String, String, String)>,
    sdk_initialized: bool,
}

unsafe impl Send for MacPcSigner {}

impl MacPcSigner {
    pub fn load(wrapper_path: &Path, debug: bool) -> Result<Self> {
        let file_bytes = std::fs::read(wrapper_path)
            .with_context(|| format!("Read macOS wrapper.node {}", wrapper_path.display()))?;
        let slice = extract_arm64_macho_slice(&file_bytes)?;
        ensure!(
            slice.len() >= 32 && le_u32(slice, 0)? == MH_MAGIC_64,
            "Invalid Mach-O 64 ARM64 slice"
        );
        let ncmds = le_u32(slice, 16)? as usize;

        let mut segments: Vec<MachoSegment> = Vec::new();
        let mut dyld_info: Option<[u32; 10]> = None;
        let mut symtab_cmd: Option<(u32, u32, u32, u32)> = None;
        let mut text_sect: Option<(u64, u64)> = None;
        let mut mod_init_sect: Option<(u64, u64)> = None;
        let mut objc_classlist_sect: Option<(u64, u64)> = None;
        let mut tlv_start: Option<u64> = None;
        let mut tlv_end: Option<u64> = None;
        let mut tlv_data_sects: Vec<(u64, u64)> = Vec::new();
        let mut max_va = 0u64;

        let mut pos = 32usize;
        for _ in 0..ncmds {
            let cmd = le_u32(slice, pos)?;
            let cmdsize = le_u32(slice, pos + 4)? as usize;
            if cmd == LC_SEGMENT_64 {
                let name = String::from_utf8_lossy(&slice[pos + 8..pos + 24])
                    .trim_end_matches('\0')
                    .to_string();
                let vmaddr = le_u64(slice, pos + 24)?;
                let vmsize = le_u64(slice, pos + 32)?;
                let fileoff = le_u64(slice, pos + 40)?;
                let filesize = le_u64(slice, pos + 48)?;
                let nsects = le_u32(slice, pos + 64)? as usize;
                if name != "__PAGEZERO" {
                    max_va = max_va.max(align_up_u64(vmaddr + vmsize, 0x4000));
                }
                for si in 0..nsects {
                    let so = pos + 72 + si * 80;
                    let sname = String::from_utf8_lossy(&slice[so..so + 16])
                        .trim_end_matches('\0')
                        .to_string();
                    let saddr = le_u64(slice, so + 32)?;
                    let ssize = le_u64(slice, so + 40)?;
                    let sflags = le_u32(slice, so + 64)?;
                    let stype = sflags & 0xff;
                    if (stype == 0x11 || stype == 0x12) && ssize > 0 {
                        tlv_start = Some(tlv_start.map_or(saddr, |v| v.min(saddr)));
                        tlv_end = Some(tlv_end.map_or(saddr + ssize, |v| v.max(saddr + ssize)));
                        if stype == 0x11 {
                            tlv_data_sects.push((saddr, ssize));
                        }
                    }
                    match sname.as_str() {
                        "__text" => text_sect = Some((saddr, ssize)),
                        "__mod_init_func" => mod_init_sect = Some((saddr, ssize)),
                        "__objc_classlist" => objc_classlist_sect = Some((saddr, ssize)),
                        _ => {}
                    }
                }
                segments.push(MachoSegment {
                    name,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                });
            } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
                let mut vals = [0u32; 10];
                for (i, v) in vals.iter_mut().enumerate() {
                    *v = le_u32(slice, pos + 8 + i * 4)?;
                }
                dyld_info = Some(vals);
            } else if cmd == 0x2 {
                // LC_SYMTAB
                symtab_cmd = Some((
                    le_u32(slice, pos + 8)?,
                    le_u32(slice, pos + 12)?,
                    le_u32(slice, pos + 16)?,
                    le_u32(slice, pos + 20)?,
                ));
            }
            pos += cmdsize;
        }

        let image_size = align_up(max_va as usize, 0x4000);
        let mut image_mem = HostMmap::new(image_size)?;
        let img = image_mem.as_mut_slice();
        for seg in &segments {
            if seg.filesize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let src = seg.fileoff as usize;
            let len = (seg.filesize as usize)
                .min(slice.len().saturating_sub(src))
                .min(img.len().saturating_sub(seg.vmaddr as usize));
            let dst = seg.vmaddr as usize;
            img[dst..dst + len].copy_from_slice(&slice[src..src + len]);
        }

        let (t_va, t_sz) = text_sect.context("Missing __TEXT.__text in macOS wrapper.node")?;
        let mut targets = discover_macos_arm64_targets(img, t_va, t_sz)?;
        if let Some((symoff, nsyms, stroff, strsize)) = symtab_cmd {
            let sym_map = extract_libseco3_macho_symbols(slice, symoff, nsyms, stroff, strsize);
            if let Some(&va) = sym_map.get("_libsecO3Sign") {
                targets.sign_va = va;
            }
            if let Some(&va) = sym_map.get("_libsecO3SetPersistentProxy") {
                targets.reg_storage_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3Init") {
                targets.fekit_init_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3UpdateInfo") {
                targets.update_info_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3UpdateSecurityCmdList") {
                targets.update_cmd_list_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3SetChannelProxy") {
                targets.set_channel_proxy_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3IsLogin") {
                targets.is_login_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3GetSecurityCmdList") {
                targets.get_cmd_list_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3OnReceive") {
                targets.on_receive_va = Some(va);
            }
        }
        if debug {
            log::debug!(
                target: "pc::macos",
                "discovered targets: sign={:#x} init={:?} reg_storage={:?} update_cmd={:?} set_chan={:?} is_login={:?} get_cmd={:?} on_recv={:?}",
                targets.sign_va,
                targets.fekit_init_va,
                targets.reg_storage_va,
                targets.update_cmd_list_va,
                targets.set_channel_proxy_va,
                targets.is_login_va,
                targets.get_cmd_list_va,
                targets.on_receive_va
            );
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

        let stack_guard_addr = SCRATCH_BASE + 0x100;
        uc.write_u64(stack_guard_addr, 0x59a3_7c1d_4e8b_0200)?;
        let errno_addr = SCRATCH_BASE + 0x110;
        uc.write_u32(errno_addr, 0)?;
        let environ_addr = SCRATCH_BASE + 0x120;
        uc.write_u64(environ_addr, SCRATCH_BASE + 0x128)?;
        uc.write_u64(SCRATCH_BASE + 0x128, 0)?;
        let exec_path_addr = SCRATCH_BASE + 0x180;
        let _ = uc.mem_write(exec_path_addr, b"./wrapper.node\0");
        let dummy_data_base = SCRATCH_BASE + 0x200;
        let mut next_dummy_data = dummy_data_base;

        let mut stubs = Arm64StubTable::new();
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;
        let ffi_ret_stub = stubs.intern(&uc, "__reqsign_ffi_ret")?;

        // Populate libffi ffi_type_* structs in SCRATCH_BASE
        let mut ffi_types: HashMap<u64, FfiTypeDesc> = HashMap::new();
        let mut ffi_type_addrs: HashMap<&'static str, u64> = HashMap::new();
        let ffi_specs: &[(&'static str, usize, u16, u16, bool, bool)] = &[
            ("_ffi_type_void", 0, 1, 0, false, false),
            ("_ffi_type_uint8", 1, 1, 5, false, false),
            ("_ffi_type_sint8", 1, 1, 6, false, true),
            ("_ffi_type_uint16", 2, 2, 7, false, false),
            ("_ffi_type_sint16", 2, 2, 8, false, true),
            ("_ffi_type_uint32", 4, 4, 9, false, false),
            ("_ffi_type_sint32", 4, 4, 10, false, true),
            ("_ffi_type_uint64", 8, 8, 11, false, false),
            ("_ffi_type_sint64", 8, 8, 12, false, true),
            ("_ffi_type_float", 4, 4, 2, true, false),
            ("_ffi_type_double", 8, 8, 3, true, false),
            ("_ffi_type_pointer", 8, 8, 14, false, false),
        ];
        for &(name, sz, align, ty, is_float, is_signed) in ffi_specs {
            let addr = next_dummy_data;
            next_dummy_data += 32;
            let mut raw = [0u8; 24];
            raw[0..8].copy_from_slice(&(sz as u64).to_le_bytes());
            raw[8..10].copy_from_slice(&align.to_le_bytes());
            raw[10..12].copy_from_slice(&ty.to_le_bytes());
            uc.mem_write(addr, &raw)?;
            ffi_type_addrs.insert(name, addr);
            ffi_types.insert(
                addr,
                FfiTypeDesc {
                    size: sz,
                    is_float,
                    is_signed,
                },
            );
        }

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

        // Apply Mach-O dyld rebase + bind + weak_bind + lazy_bind directly into `img`
        let seg_vms: Vec<u64> = segments.iter().map(|s| s.vmaddr).collect();
        if let Some(info) = dyld_info {
            let [
                rebase_off,
                rebase_sz,
                bind_off,
                bind_sz,
                weak_off,
                weak_sz,
                lazy_off,
                lazy_sz,
                _,
                _,
            ] = info;
            apply_dyld_rebase(
                slice,
                rebase_off as usize,
                rebase_sz as usize,
                &seg_vms,
                img,
            )?;

            let mut resolve_bind = |sym: &str| -> Result<u64> {
                if let Some(&addr) = ffi_type_addrs.get(sym) {
                    return Ok(addr);
                }
                if let Some(cls) = sym
                    .strip_prefix("_OBJC_CLASS_$_")
                    .or_else(|| sym.strip_prefix("_OBJC_METACLASS_$_"))
                {
                    return Ok(intern_ext(cls));
                }
                match sym {
                    "___CFConstantStringClassReference" => Ok(cfstring_class_addr),
                    "___stack_chk_guard" => Ok(stack_guard_addr),
                    "__NSConcreteGlobalBlock" | "__NSConcreteStackBlock" => {
                        let a = next_dummy_data;
                        next_dummy_data += 16;
                        Ok(a)
                    }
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
                        Ok(a)
                    }
                    _ if sym.starts_with("_kSec")
                        || sym.starts_with("_NS") && sym.ends_with("Notification") =>
                    {
                        Ok(intern_ext(sym))
                    }
                    _ => stubs.intern(&uc, sym),
                }
            };

            apply_dyld_bind(
                slice,
                bind_off as usize,
                bind_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
            apply_dyld_bind(
                slice,
                weak_off as usize,
                weak_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
            apply_dyld_bind(
                slice,
                lazy_off as usize,
                lazy_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
        }

        // Parse internal __objc_classlist AFTER rebase & bind so pointers & selectors are relocated!
        let mut int_classes: HashMap<u64, ObjcClassInfo> = HashMap::new();
        let mut int_class_by_name: HashMap<String, u64> = HashMap::new();
        if let Some((cl_va, cl_sz)) = objc_classlist_sect {
            parse_internal_objc_classes(
                img,
                cl_va as usize,
                cl_sz as usize,
                IMAGE_BASE,
                &mut int_classes,
                &mut int_class_by_name,
            )?;
        }
        if debug {
            log::debug!(target: "pc::macos", "parsed {} internal ObjC classes",
                int_classes.len()
            );
        }

        // Collect FEKit-range __mod_init_func entries (within +/- 0x400000 of sign_va)
        let mut fekit_inits = Vec::new();
        if let Some((mi_va, mi_sz)) = mod_init_sect {
            let start = mi_va as usize;
            let count = (mi_sz as usize) / 8;
            for i in 0..count {
                let fn_ptr = le_u64(img, start + i * 8)?;
                let rel = fn_ptr.saturating_sub(IMAGE_BASE);
                if rel.abs_diff(targets.sign_va) < 0x40_0000 {
                    fekit_inits.push(fn_ptr);
                }
            }
        }
        if debug {
            log::debug!(target: "pc::macos", "found {} FEKit __mod_init_func initializers",
                fekit_inits.len()
            );
        }

        uc.mem_map_host(IMAGE_BASE, image_mem, prot_all)?;

        let mut heap = GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64);
        let (tlv_base, tlv_size) = if let (Some(ts), Some(te)) = (tlv_start, tlv_end)
            && te > ts
        {
            let size = (te - ts) as usize;
            let base = heap
                .alloc(size.max(64), 16)
                .context("Out of guest heap for Mac TLV block")?;
            uc.mem_write(base, &vec![0u8; size])?;
            for (saddr, ssize) in &tlv_data_sects {
                let data = uc.mem_read_vec(IMAGE_BASE + *saddr, *ssize as usize)?;
                uc.mem_write(base + (*saddr - ts), &data)?;
            }
            (base, size as u64)
        } else {
            (0, 0)
        };

        let uc_ptr: *const UcArm64 = &*uc;
        let mut ctx = Box::new(MacEmuCtx {
            uc: uc_ptr,
            heap,
            stubs,
            image_base: IMAGE_BASE,
            image_end: IMAGE_BASE + image_size as u64,
            cfstring_class_addr,
            cfstring_range: (0, 0),
            intobj_range: (0, 0),
            arrayobj_range: (0, 0),
            dictobj_range: (0, 0),
            profile: DarwinProfile::macos_near_wrapper(wrapper_path),
            errno_addr,
            environ_addr,
            exec_path_addr,
            ext_classes,
            ext_class_by_name,
            next_ext_class,
            int_classes,
            int_class_by_name,
            synth_objs: HashMap::new(),
            next_synth_obj: OBJC_OBJ_BASE,
            singletons: HashMap::new(),
            obj_rc: HashMap::new(),
            autorelease_pools: Vec::new(),
            pending_deallocs: Vec::new(),
            cstr_cache: HashMap::new(),
            data_cache: HashMap::new(),
            ffi_types,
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
            ios_log_cb: 0,
            ios_cmd_whitelist_cb: 0,
            ios_update_guid_cb: 0,
            ios_update_q36_cb: 0,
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

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut MacEmuCtx).cast();
        uc.add_intr_hook(mac_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(mac_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            targets,
            initialized_for: None,
            sdk_initialized: false,
        };

        // Run FEKit __mod_init_func C++ static constructors
        for fn_ptr in fekit_inits {
            let _ = signer.call_arm64(fn_ptr, &[]);
        }

        Ok(signer)
    }

    pub fn ensure_init(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<()> {
        let key = (
            qua.to_string(),
            uin.to_string(),
            guid.to_string(),
            q36.to_string(),
        );
        if self.initialized_for.as_ref() == Some(&key) {
            return Ok(());
        }
        self.initialized_for = None;
        self.ctx.profile.apply_macos_qua(qua);
        self.ctx.current_uin = uin.to_string();
        self.ctx.current_guid = guid.to_string();
        self.ctx.current_q36 = q36.to_string();

        let first_init = !self.sdk_initialized;
        if first_init {
            if let Some(reg_storage) = self.targets.reg_storage_va {
                let s = self.ctx.storage_set_cb;
                let g = self.ctx.storage_get_cb;
                let f = self.ctx.storage_free_cb;
                self.call_arm64(IMAGE_BASE + reg_storage, &[s, g, f])?;
            }
            if let Some(set_chan) = self.targets.set_channel_proxy_va {
                let cb = self.ctx.channel_cb;
                self.call_arm64(IMAGE_BASE + set_chan, &[cb])?;
            }
        }
        let ctx_fn = if first_init {
            self.targets.fekit_init_va
        } else {
            self.targets.update_info_va.or(self.targets.fekit_init_va)
        };
        if let Some(fn_va) = ctx_fn {
            let args = ["", q36, qua, uin, guid];
            let sizes = [
                40,
                1,
                q36.len() + 1,
                qua.len() + 1,
                uin.len() + 1,
                guid.len() + 1,
            ];
            let init_res = self.with_guest_buffers(sizes, |signer, [arg_struct, strings @ ..]| {
                for (index, (value, addr)) in args.into_iter().zip(strings).enumerate() {
                    signer.write_cstr(addr, value)?;
                    signer.uc.write_u64(arg_struct + index as u64 * 8, addr)?;
                }
                signer.call_arm64(IMAGE_BASE + fn_va, &[arg_struct])
            });
            if self.ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "{} -> {init_res:?}",
                    if first_init { "fekit_init" } else { "fekit_update_info" }
                );
            }
            init_res?;
        }
        self.sdk_initialized = true;
        if first_init && let Some(update_cmd) = self.targets.update_cmd_list_va {
            let cb = self.ctx.cmd_list_cb;
            let _ = self.call_arm64(IMAGE_BASE + update_cmd, &[cb]);
        }
        if let Some(is_login) = self.targets.is_login_va {
            let logged_in = !uin.is_empty() && uin != "0";
            let login_uin = if logged_in { uin } else { "" };
            self.with_guest_buffers([login_uin.len() + 1], |signer, [s_uin]| {
                signer.write_cstr(s_uin, login_uin)?;
                signer.call_arm64(IMAGE_BASE + is_login, &[u64::from(logged_in), s_uin])
            })?;
        }
        self.initialized_for = Some(key);
        Ok(())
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
                    let _ = self.call_arm64(imp, &[inst, 0]);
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
                        let _ = self.call_arm64(imp, &[inst, 0]);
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

    pub fn sign(&mut self, req: &PcSignRequest<'_>) -> Result<PcSignOutput> {
        self.ensure_init(req.qua, req.uin, req.guid, req.q36)?;

        let (rc, raw) = self.with_guest_buffers(
            [req.cmd.len() + 1, req.body.len().max(16), 0x300],
            |signer, [cmd_ptr, src_ptr, out_ptr]| {
                signer.write_cstr(cmd_ptr, req.cmd)?;
                signer.uc.mem_write(src_ptr, req.body)?;
                signer.uc.mem_write(out_ptr, &[0u8; 0x300])?;
                let rc = signer.call_with_autorelease_pool(
                    IMAGE_BASE + signer.targets.sign_va,
                    &[
                        cmd_ptr,
                        src_ptr,
                        req.body.len() as u64,
                        req.seq as u32 as u64,
                        out_ptr,
                    ],
                )?;
                Ok((rc, signer.uc.mem_read_vec(out_ptr, 0x300)?))
            },
        )?;
        if self.ctx.debug {
            log::debug!(
                target: "pc::macos",
                "heap after sign({}): live={} ({}B) cursor={}B free_blocks={} synth={} cstr_cache={} data_cache={}",
                req.cmd,
                self.ctx.heap.live_allocs(),
                self.ctx.heap.live_bytes(),
                self.ctx.heap.used_cursor(),
                self.ctx.heap.free_blocks(),
                self.ctx.synth_objs.len(),
                self.ctx.cstr_cache.len(),
                self.ctx.data_cache.len(),
            );
        }

        if (rc as u32) != 0 {
            bail!(
                "macOS wrapper.node sign returned error {} (tok={}B extra={}B sign={}B)",
                rc as i32,
                raw[0x0ff],
                raw[0x1ff],
                raw[0x2ff]
            );
        }

        let token_len = raw[0x0ff] as usize;
        let extra_len = raw[0x1ff] as usize;
        let sign_len = raw[0x2ff] as usize;
        Ok(PcSignOutput {
            sec_token: raw[0x000..token_len.min(0xff)].to_vec(),
            sec_extra: raw[0x100..0x100 + extra_len.min(0xff)].to_vec(),
            sec_sign: raw[0x200..0x200 + sign_len.min(0xff)].to_vec(),
        })
    }

    pub fn drain_packets(&mut self) -> Vec<SsoPacket> {
        std::mem::take(&mut self.ctx.pending_callbacks)
    }

    pub fn submit(&mut self, cmd: &str, data: &[u8], callback_id: i64) -> Result<()> {
        let Some(on_recv) = self.targets.on_receive_va else {
            bail!("macOS wrapper.node does not expose libsecO3OnReceive");
        };
        self.with_guest_buffers(
            [cmd.len() + 1, data.len()],
            |signer, [cmd_ptr, data_ptr]| {
                signer.write_cstr(cmd_ptr, cmd)?;
                signer.uc.mem_write(data_ptr, data)?;
                signer.call_with_autorelease_pool(
                    IMAGE_BASE + on_recv,
                    &[cmd_ptr, data_ptr, data.len() as u64, 1, callback_id as u64],
                )
            },
        )?;
        Ok(())
    }

    pub fn cmd_whitelist(&mut self) -> Vec<String> {
        if !self.ctx.cmd_whitelist.is_empty() {
            return self.ctx.cmd_whitelist.clone();
        }
        if let Some(get_cmd) = self.targets.get_cmd_list_va
            && let Some(buf) = self.ctx.heap.alloc(0xfa8, 16)
        {
            let _ = self.uc.mem_write(buf, &[0u8; 0xfa8]);
            if self.call_arm64(IMAGE_BASE + get_cmd, &[buf]).is_ok() {
                let list = read_o3_cmd_list_arm64(&self.uc, buf);
                if !list.is_empty() {
                    self.ctx.cmd_whitelist = list;
                }
            }
            self.ctx.heap.free(buf);
        }
        self.ctx.cmd_whitelist.clone()
    }

    fn write_cstr(&self, addr: u64, value: &str) -> Result<()> {
        ensure!(
            !value.as_bytes().contains(&0),
            "Embedded NUL in Mac wrapper argument"
        );
        self.uc.mem_write(addr, value.as_bytes())?;
        self.uc.mem_write(addr + value.len() as u64, &[0])
    }

    fn with_guest_buffers<const N: usize, T>(
        &mut self,
        sizes: [usize; N],
        operation: impl FnOnce(&mut Self, [u64; N]) -> Result<T>,
    ) -> Result<T> {
        with_guest_buffers(self, |signer| &mut signer.ctx.heap, sizes, operation)
    }

    fn call_with_autorelease_pool(&mut self, target: u64, args: &[u64]) -> Result<u64> {
        let pool = self.ctx.push_autorelease_pool();
        let result = self.call_arm64(target, args);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        result
    }

    fn call_arm64(&mut self, target: u64, args: &[u64]) -> Result<u64> {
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
        self.uc.reg_write(reg64::SP, STACK_TOP)?;
        self.uc.reg_write(reg64::FP, 0)?;
        self.uc.reg_write(reg64::LR, RET_ADDR)?;

        let res = self.uc.emu_start(target, RET_ADDR, 30_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "macOS ARM64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let pc = self.uc.reg_read(reg64::PC)?;
        if pc != RET_ADDR {
            bail!(
                "macOS ARM64 emu did not reach RET_ADDR (stopped at pc={pc:#x}, off={:#x}) | {}",
                pc.saturating_sub(IMAGE_BASE),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg64::X0)
    }
}

fn apply_dyld_rebase(
    slice: &[u8],
    off: usize,
    sz: usize,
    seg_vms: &[u64],
    img: &mut [u8],
) -> Result<()> {
    let mut p = off;
    let end = (off + sz).min(slice.len());
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut rtype = 0u8;

    let rebase_at = |img: &mut [u8], addr: u64, rtype: u8| {
        if rtype == 1 {
            let a = addr as usize;
            if a + 8 <= img.len() {
                let old = u64::from_le_bytes(img[a..a + 8].try_into().unwrap());
                let new = old.wrapping_add(IMAGE_BASE);
                img[a..a + 8].copy_from_slice(&new.to_le_bytes());
            }
        }
    };

    while p < end {
        let byte = slice[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => break, // REBASE_OPCODE_DONE
            0x10 => rtype = imm,
            0x20 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(slice, &mut p);
            }
            0x30 => seg_off = seg_off.wrapping_add(read_uleb(slice, &mut p)),
            0x40 => seg_off = seg_off.wrapping_add((imm as u64) * 8),
            0x50 => {
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..imm {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off += 8;
                }
            }
            0x60 => {
                let count = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..count {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off += 8;
                }
            }
            0x70 => {
                let skip = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                rebase_at(img, base + seg_off, rtype);
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0x80 => {
                let count = read_uleb(slice, &mut p);
                let skip = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..count {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply_dyld_bind<F>(
    slice: &[u8],
    off: usize,
    sz: usize,
    seg_vms: &[u64],
    img: &mut [u8],
    resolve: &mut F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<u64>,
{
    let mut p = off;
    let end = (off + sz).min(slice.len());
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut addend = 0i64;
    let mut sym = String::new();

    let mut do_bind =
        |img: &mut [u8], seg_idx: usize, seg_off: u64, sym: &str, addend: i64| -> Result<()> {
            let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
            let addr = (base + seg_off) as usize;
            if addr + 8 <= img.len() && !sym.is_empty() {
                let val = resolve(sym)?.wrapping_add(addend as u64);
                img[addr..addr + 8].copy_from_slice(&val.to_le_bytes());
            }
            Ok(())
        };

    while p < end {
        let byte = slice[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => {}               // DONE (in lazy_bind there are multiple DONE markers)
            0x10 | 0x30 | 0x50 => {} // dylib ordinal / special / type
            0x20 => {
                let _ = read_uleb(slice, &mut p);
            }
            0x40 => {
                let nul = slice[p..end]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| p + i)
                    .unwrap_or(end);
                sym = String::from_utf8_lossy(&slice[p..nul]).into_owned();
                p = (nul + 1).min(end);
            }
            0x60 => addend = read_sleb(slice, &mut p),
            0x70 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(slice, &mut p);
            }
            0x80 => seg_off = seg_off.wrapping_add(read_uleb(slice, &mut p)),
            0x90 => {
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off += 8;
            }
            0xa0 => {
                let skip = read_uleb(slice, &mut p);
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0xb0 => {
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + (imm as u64) * 8);
            }
            0xc0 => {
                let count = read_uleb(slice, &mut p);
                let skip = read_uleb(slice, &mut p);
                for _ in 0..count {
                    do_bind(img, seg_idx, seg_off, &sym, addend)?;
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_img_cstr_rel(img: &[u8], va: u64, base: u64) -> String {
    let Some(off) = va.checked_sub(base) else {
        return String::new();
    };
    let off = off as usize;
    if off >= img.len() {
        return String::new();
    }
    let end = img[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(img.len());
    String::from_utf8_lossy(&img[off..end]).into_owned()
}

fn parse_method_list(
    img: &[u8],
    ml_va: u64,
    base: u64,
    out: &mut HashMap<String, u64>,
) -> Result<()> {
    if ml_va == 0 {
        return Ok(());
    }
    let Some(ml_off) = ml_va.checked_sub(base) else {
        return Ok(());
    };
    let ml_off = ml_off as usize;
    if ml_off + 8 > img.len() {
        return Ok(());
    }
    let entsize_flags = le_u32(img, ml_off)?;
    let count = le_u32(img, ml_off + 4)? as usize;
    let is_small = (entsize_flags & 0x8000_0000) != 0;
    let entsize = (entsize_flags & 0xffff) as usize;
    for i in 0..count {
        let e = ml_off + 8 + i * entsize;
        if e + entsize > img.len() {
            break;
        }
        if is_small {
            let name_rel = le_i32(img, e)? as i64;
            let imp_rel = le_i32(img, e + 8)? as i64;
            let sel_ref_off = (e as i64 + name_rel) as usize;
            let sel_va = if sel_ref_off + 8 <= img.len() {
                le_u64(img, sel_ref_off)?
            } else {
                0
            };
            let sel_name = read_img_cstr_rel(img, sel_va, base);
            let imp_va = base.wrapping_add(((e as i64) + 8 + imp_rel) as u64);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        } else {
            let name_va = le_u64(img, e)?;
            let imp_va = le_u64(img, e + 16)?;
            let sel_name = read_img_cstr_rel(img, name_va, base);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        }
    }
    Ok(())
}

fn parse_internal_objc_classes(
    img: &[u8],
    cl_off: usize,
    cl_sz: usize,
    base: u64,
    out: &mut HashMap<u64, ObjcClassInfo>,
    by_name: &mut HashMap<String, u64>,
) -> Result<()> {
    let count = cl_sz / 8;
    for i in 0..count {
        let cls_va = le_u64(img, cl_off + i * 8)?;
        let Some(cls_off) = cls_va.checked_sub(base) else {
            continue;
        };
        let cls_off = cls_off as usize;
        if cls_off + 40 > img.len() {
            continue;
        }
        let isa_va = le_u64(img, cls_off)?;
        let super_va = le_u64(img, cls_off + 8)?;
        let bits = le_u64(img, cls_off + 32)?;
        let ro_va = bits & !7;
        let Some(ro_off) = ro_va.checked_sub(base) else {
            continue;
        };
        let ro_off = ro_off as usize;
        if ro_off + 40 > img.len() {
            continue;
        }
        let instance_size = le_u32(img, ro_off + 8)? as usize;
        let name_va = le_u64(img, ro_off + 24)?;
        let inst_ml_va = le_u64(img, ro_off + 32)?;
        let name = read_img_cstr_rel(img, name_va, base);

        let mut instance_methods = HashMap::new();
        parse_method_list(img, inst_ml_va, base, &mut instance_methods)?;

        let mut class_methods = HashMap::new();
        if let Some(meta_off) = isa_va.checked_sub(base) {
            let meta_off = meta_off as usize;
            if meta_off + 40 <= img.len() {
                let m_ro_va = le_u64(img, meta_off + 32)? & !7;
                if let Some(m_ro_off) = m_ro_va.checked_sub(base) {
                    let m_ro_off = m_ro_off as usize;
                    if m_ro_off + 40 <= img.len() {
                        let cls_ml_va = le_u64(img, m_ro_off + 32)?;
                        parse_method_list(img, cls_ml_va, base, &mut class_methods)?;
                    }
                }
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
    Ok(())
}

fn discover_macos_arm64_targets(img: &[u8], text_va: u64, text_sz: u64) -> Result<MacSignTargets> {
    let needle = b"MSFSign failed";
    let str_va = img
        .windows(needle.len())
        .position(|w| w == needle)
        .context("Could not find 'MSFSign failed' in macOS wrapper.node")? as u64;
    let str_page = str_va & !0xfff;
    let str_off = (str_va & 0xfff) as u32;

    let t_start = text_va as usize;
    let t_end = ((text_va + text_sz) as usize).min(img.len());
    let mut xref_va = None;
    for pos in (t_start..t_end.saturating_sub(8)).step_by(4) {
        let insn = le_u32(img, pos)?;
        if (insn & 0x9f00_0000) == 0x9000_0000 {
            let immlo = ((insn >> 29) & 0x3) as i64;
            let immhi = ((insn >> 5) & 0x7_ffff) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            let pc_page = (pos as u64) & !0xfff;
            if pc_page.wrapping_add((imm << 12) as u64) == str_page {
                let rd = insn & 0x1f;
                for k in 1..5 {
                    let ni = le_u32(img, pos + k * 4)?;
                    if (ni & 0xffc0_0000) == 0x9100_0000 {
                        let rn = (ni >> 5) & 0x1f;
                        let imm12 = (ni >> 10) & 0xfff;
                        if rn == rd && imm12 == str_off {
                            xref_va = Some(pos as u64);
                            break;
                        }
                    }
                }
                if xref_va.is_some() {
                    break;
                }
            }
        }
    }
    let xref = xref_va.context("Could not find ARM64 XREF to 'MSFSign failed'")?;

    // Look backwards from xref for `sub w2, w8, w1` (0x4b010102) followed by `bl sign_va`
    let scan_start = xref.saturating_sub(0x80) as usize;
    let mut sign_va = None;
    let mut sign_call_site = None;
    for pos in (scan_start..xref as usize).step_by(4) {
        if le_u32(img, pos)? == 0x4b01_0102 {
            for k in 1..6 {
                let p = pos + k * 4;
                let insn = le_u32(img, p)?;
                if (insn & 0xfc00_0000) == 0x9400_0000 {
                    let mut imm26 = (insn & 0x03ff_ffff) as i64;
                    if (imm26 & (1 << 25)) != 0 {
                        imm26 -= 1 << 26;
                    }
                    sign_va = Some((p as u64).wrapping_add((imm26 << 2) as u64));
                    sign_call_site = Some(p as u64);
                    break;
                }
            }
            if sign_va.is_some() {
                break;
            }
        }
    }
    let sign_va = sign_va.context("Could not locate macOS ARM64 sign() call site")?;
    let sign_call_site = sign_call_site.unwrap();

    // Scan backwards from sign_call_site for the 3 init BLs in the same FEKit region
    let init_scan_start = sign_call_site.saturating_sub(0x80) as usize;
    let mut fekit_bls = Vec::new();
    for pos in (init_scan_start..sign_call_site as usize).step_by(4) {
        let insn = le_u32(img, pos)?;
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            let mut imm26 = (insn & 0x03ff_ffff) as i64;
            if (imm26 & (1 << 25)) != 0 {
                imm26 -= 1 << 26;
            }
            let tgt = (pos as u64).wrapping_add((imm26 << 2) as u64);
            if tgt.abs_diff(sign_va) < 0x40000 && tgt != sign_va {
                fekit_bls.push(tgt);
            }
        }
    }
    let (reg_storage_va, fekit_init_va, update_cmd_list_va) = if fekit_bls.len() >= 3 {
        let n = fekit_bls.len();
        (
            Some(fekit_bls[n - 3]),
            Some(fekit_bls[n - 2]),
            Some(fekit_bls[n - 1]),
        )
    } else {
        (None, None, None)
    };

    Ok(MacSignTargets {
        sign_va,
        reg_storage_va,
        fekit_init_va,
        update_info_va: None,
        update_cmd_list_va,
        set_channel_proxy_va: None,
        is_login_va: None,
        get_cmd_list_va: None,
        on_receive_va: None,
    })
}

fn extract_libseco3_macho_symbols(
    slice: &[u8],
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let sym_base = symoff as usize;
    let str_base = stroff as usize;
    let str_end = str_base.saturating_add(strsize as usize).min(slice.len());
    for i in 0..nsyms as usize {
        let off = sym_base + i * 16;
        if off + 16 > slice.len() {
            break;
        }
        let Ok(n_strx) = le_u32(slice, off) else {
            break;
        };
        let n_type = slice[off + 4];
        let Ok(n_value) = le_u64(slice, off + 8) else {
            break;
        };
        // N_SECT (0x0e) defined symbol with non-zero address
        if (n_type & 0x0e) != 0x0e || n_value == 0 {
            continue;
        }
        let s_start = str_base.saturating_add(n_strx as usize);
        if s_start >= str_end {
            continue;
        }
        let tail = &slice[s_start..str_end];
        if !tail.starts_with(b"_libsecO3") {
            continue;
        }
        let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        if let Ok(name) = std::str::from_utf8(&tail[..len]) {
            out.insert(name.to_string(), n_value);
        }
    }
    out
}

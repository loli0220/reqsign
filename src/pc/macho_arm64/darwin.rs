use crate::pc::x86_emu::align_up;
use crate::qsec::jni_impl::SsoPacket;
use md5::{Digest, Md5};
use std::ffi::c_void;
use std::os::raw::c_int;
use std::time::{SystemTime, UNIX_EPOCH};
use unicorn_engine::RegisterARM64;

use super::c_runtime::{
    libcpp_darwin_string_assign, libcpp_darwin_string_init, libcpp_darwin_string_read,
    libcpp_darwin_string_replace, parse_c_int, parse_c_int_with_len, parse_c_uint_with_len,
    simple_format_c,
};
use super::objc::{alloc_synthetic_for_class, dispatch_objc_msg_send};
use super::{
    FfiCif, FfiTypeDesc, HEAP_BASE, HEAP_SIZE, MacEmuCtx, RET_ADDR, STACK_TOP, SyntheticObj,
    UcArm64, UcHandle, random_uuid_v4_upper, read_o3_cmd_list_arm64, reg64,
};

fn keychain_query_key(ctx: &MacEmuCtx, uc: &UcArm64, dict_handle: u64) -> String {
    let Some(SyntheticObj::Dict(map)) = ctx.synth_objs.get(&dict_handle) else {
        return "default".to_string();
    };
    let pick = |names: &[&str]| -> String {
        for &n in names {
            if let Some(&vh) = map.get(n)
                && let Some(s) = ctx.read_objc_string(uc, vh)
                && !s.is_empty()
            {
                return s;
            }
        }
        String::new()
    };
    let cls = pick(&["_kSecClass", "class"]);
    let svc = pick(&["_kSecAttrService", "svce"]);
    let acct = pick(&["_kSecAttrAccount", "acct"]);
    let generic = pick(&["_kSecAttrGeneric", "gena"]);
    format!("{cls}|{svc}|{acct}|{generic}")
}

fn keychain_extract_data(ctx: &MacEmuCtx, uc: &UcArm64, dict_handle: u64) -> Option<Vec<u8>> {
    let SyntheticObj::Dict(map) = ctx.synth_objs.get(&dict_handle)? else {
        return None;
    };
    for &k in &["_kSecValueData", "v_Data"] {
        if let Some(&vh) = map.get(k) {
            if let Some(bytes) = ctx.read_objc_data(uc, vh) {
                return Some(bytes);
            }
            if let Some(s) = ctx.read_objc_string(uc, vh) {
                return Some(s.into_bytes());
            }
        }
    }
    None
}

pub(super) extern "C" fn mac_mem_invalid_hook(
    _uc: UcHandle,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool {
    let ctx = unsafe { &mut *(user_data as *mut MacEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    let pc = uc.reg_read(reg64::PC).unwrap_or(0);
    let lr = uc.reg_read(reg64::LR).unwrap_or(0);
    let msg = format!(
        "MEM_INVALID access={access} addr={address:#x} size={size} val={value:#x} pc={pc:#x} (off={:#x}) lr={lr:#x} (off={:#x})",
        pc.saturating_sub(ctx.image_base),
        lr.saturating_sub(ctx.image_base)
    );
    if ctx.debug {
        log::debug!(target: "pc::macos", "{msg}");
    }
    ctx.last_fault = Some(msg);
    false
}

pub(super) extern "C" fn mac_intr_hook(_uc: UcHandle, _intno: u32, user_data: *mut c_void) {
    let ctx = unsafe { &mut *(user_data as *mut MacEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    // In Unicorn ARM64, PC after SVC points to the instruction AFTER svc (i.e. stub + 4 = `ret`)
    let pc = uc.reg_read(reg64::PC).unwrap_or(0);
    let Some(name_str) = ctx.stubs.name_for_pc(pc) else {
        ctx.last_fault = Some(format!("SVC outside stub table at pc={pc:#x}"));
        uc.emu_stop();
        return;
    };
    let name = name_str.to_string();

    let a = [
        uc.reg_read(reg64::X0).unwrap_or(0),
        uc.reg_read(reg64::X1).unwrap_or(0),
        uc.reg_read(reg64::X2).unwrap_or(0),
        uc.reg_read(reg64::X3).unwrap_or(0),
        uc.reg_read(reg64::X4).unwrap_or(0),
        uc.reg_read(reg64::X5).unwrap_or(0),
        uc.reg_read(reg64::X6).unwrap_or(0),
        uc.reg_read(reg64::X7).unwrap_or(0),
    ];

    if name == "___chkstk_darwin" {
        // Apple stack probe helper MUST preserve all argument registers (including X0)!
        return;
    }

    let mut tail_call: Option<u64> = None;
    let ret = dispatch_mac_stub(ctx, uc, &name, a, &mut tail_call);
    if let Some(target) = tail_call {
        let _ = uc.reg_write(reg64::PC, target);
    } else {
        let _ = uc.reg_write(reg64::X0, ret);
    }
}

fn dispatch_mac_stub(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    name: &str,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    match name {
        // --- Our FEKit bridge callbacks (libsecO3 official ABI) ---
        "__reqsign_storage_set" => {
            // void SecurityPersistentSetValue(const char* key, const char* value)
            if a[0] != 0 && a[1] != 0 {
                let key = uc.read_cstr(a[0], 512).unwrap_or_default();
                let val = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
                if ctx.debug {
                    log::debug!(target: "pc::macos", "storage_set({key:?}, {}B)", val.len());
                }
                if !key.is_empty() {
                    ctx.kv_store.insert(key, val.into_bytes());
                }
            }
            0
        }
        "__reqsign_storage_get" => {
            // char* SecurityPersistentGetValue(const char* key) -> heap C-string or NULL
            if a[0] == 0 {
                return 0;
            }
            let key = uc.read_cstr(a[0], 512).unwrap_or_default();
            let hit = ctx.kv_store.get(&key).cloned();
            if ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "storage_get({key:?}) -> {}B",
                    hit.as_ref().map_or(0, Vec::len)
                );
            }
            if let Some(val) = hit
                && let Some(buf) = ctx.heap.alloc(val.len() + 1, 8)
            {
                let _ = uc.mem_write(buf, &val);
                let _ = uc.mem_write(buf + val.len() as u64, &[0]);
                return buf;
            }
            0
        }
        "__reqsign_storage_free" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "__reqsign_channel_send" => {
            // void SecurityChannelProxy(const char* cmd, const uint8_t* data, uint32_t len, uint64_t callback_id)
            let cmd = uc.read_cstr(a[0], 256).unwrap_or_default();
            let len = (a[2] as u32 as usize).min(1024 * 1024);
            let data = if a[1] != 0 && len > 0 {
                uc.mem_read_vec(a[1], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            let callback_id = a[3] as i64;
            if ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "channel_send(cmd={cmd:?}, len={}, cb={callback_id})",
                    data.len()
                );
            }
            if !cmd.is_empty() {
                ctx.pending_callbacks.push(SsoPacket {
                    cmd,
                    body: crate::crypto::hex::encode_lower(&data),
                    callback_id,
                });
            }
            0
        }
        "__reqsign_cmd_list_notify" => {
            let list = read_o3_cmd_list_arm64(uc, a[0]);
            if ctx.debug {
                log::debug!(target: "pc::macos", "cmd_list_notify(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }
        "__reqsign_ios_log_handler" => {
            // void logHandler(const char* msg, const char* tag, int level)
            if ctx.debug {
                let msg = uc.read_cstr(a[0], 1024).unwrap_or_default();
                let tag = uc.read_cstr(a[1], 256).unwrap_or_default();
                let level = a[2] as i32;
                log::debug!(target: "ios", "{tag}[L{level}] {msg}");
            }
            0
        }
        "__reqsign_ios_cmd_whitelist_update" => {
            // void onCMDWhiteListUpdate(const char** cmds, size_t count)
            let count = (a[1] as usize).min(2048);
            let mut list = Vec::with_capacity(count);
            if a[0] != 0 && count > 0 {
                for i in 0..count {
                    let s_ptr = uc.read_u64(a[0] + (i as u64) * 8).unwrap_or(0);
                    if s_ptr != 0
                        && let Ok(s) = uc.read_cstr(s_ptr, 256)
                        && !s.is_empty()
                    {
                        list.push(s);
                    }
                }
            }
            if ctx.debug {
                log::debug!(target: "ios", "onCMDWhiteListUpdate(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }
        "__reqsign_ios_update_guid" => {
            // const char* updateGuid(void)
            if ctx.guid_cstr_ptr != 0 {
                ctx.heap.free(ctx.guid_cstr_ptr);
                ctx.guid_cstr_ptr = 0;
            }
            let bytes = ctx.current_guid.as_bytes();
            if let Some(p) = ctx.heap.alloc(bytes.len() + 1, 8) {
                let _ = uc.mem_write(p, bytes);
                let _ = uc.mem_write(p + bytes.len() as u64, &[0]);
                ctx.guid_cstr_ptr = p;
                p
            } else {
                0
            }
        }
        "__reqsign_ios_update_q36" => {
            // const char* updateQ36(void)
            if ctx.q36_cstr_ptr != 0 {
                ctx.heap.free(ctx.q36_cstr_ptr);
                ctx.q36_cstr_ptr = 0;
            }
            let bytes = ctx.current_q36.as_bytes();
            if let Some(p) = ctx.heap.alloc(bytes.len() + 1, 8) {
                let _ = uc.mem_write(p, bytes);
                let _ = uc.mem_write(p + bytes.len() as u64, &[0]);
                ctx.q36_cstr_ptr = p;
                p
            } else {
                0
            }
        }

        // --- libffi ---
        "_ffi_prep_cif" | "_ffi_prep_cif_var" => {
            // ffi_prep_cif(cif, abi, nargs, rtype, atypes)
            // ffi_prep_cif_var(cif, abi, nfixedargs, ntotalargs, rtype, atypes)
            let (cif, nfixed, nargs, rtype, atypes_ptr) = if name == "_ffi_prep_cif_var" {
                (a[0], a[2] as usize, a[3] as usize, a[4], a[5])
            } else {
                (a[0], a[2] as usize, a[2] as usize, a[3], a[4])
            };
            let mut atypes = Vec::with_capacity(nargs.min(32));
            for i in 0..nargs.min(32) {
                atypes.push(uc.read_u64(atypes_ptr + (i as u64) * 8).unwrap_or(0));
            }
            ctx.ffi_cifs.insert(
                cif,
                FfiCif {
                    nfixed: nfixed.min(32),
                    nargs: nargs.min(32),
                    rtype_addr: rtype,
                    atypes,
                },
            );
            0 // FFI_OK
        }
        "_ffi_call" => {
            // void ffi_call(ffi_cif *cif, void (*fn)(void), void *rvalue, void **avalue)
            let cif_addr = a[0];
            let target_fn = a[1];
            let rvalue = a[2];
            let avalue = a[3];
            let Some(cif) = ctx.ffi_cifs.get(&cif_addr).cloned() else {
                return 0;
            };
            if target_fn == 0 {
                return 0;
            }
            let rdesc = ctx
                .ffi_types
                .get(&cif.rtype_addr)
                .copied()
                .unwrap_or(FfiTypeDesc {
                    size: 8,
                    is_float: false,
                    is_signed: false,
                });
            let caller_lr = uc.reg_read(reg64::LR).unwrap_or(RET_ADDR);
            let orig_sp = uc.reg_read(reg64::SP).unwrap_or(STACK_TOP);

            // Collect integer & float args
            let mut int_args: Vec<u64> = Vec::new();
            let mut fp_args: Vec<u64> = Vec::new();
            let mut stack_args: Vec<u64> = Vec::new();
            for i in 0..cif.nargs {
                let p = uc.read_u64(avalue + (i as u64) * 8).unwrap_or(0);
                let desc = ctx
                    .ffi_types
                    .get(&cif.atypes[i])
                    .copied()
                    .unwrap_or(FfiTypeDesc {
                        size: 8,
                        is_float: false,
                        is_signed: false,
                    });
                let val: u64 = if p == 0 {
                    0
                } else {
                    match desc.size {
                        1 => {
                            let v = uc.read_u8(p).unwrap_or(0);
                            if desc.is_signed {
                                v as i8 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        2 => {
                            let mut b = [0u8; 2];
                            let _ = uc.mem_read(p, &mut b);
                            let v = u16::from_le_bytes(b);
                            if desc.is_signed {
                                v as i16 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        4 => {
                            let v = uc.read_u32(p).unwrap_or(0);
                            if desc.is_signed {
                                v as i32 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        _ => uc.read_u64(p).unwrap_or(0),
                    }
                };
                if i >= cif.nfixed {
                    // Darwin ARM64 ABI: variadic arguments are passed on the stack!
                    stack_args.push(val);
                } else if desc.is_float {
                    if fp_args.len() < 8 {
                        fp_args.push(val);
                    } else {
                        stack_args.push(val);
                    }
                } else if int_args.len() < 8 {
                    int_args.push(val);
                } else {
                    stack_args.push(val);
                }
            }

            // Push save frame (32 bytes) + stack args (16-byte aligned) onto guest stack
            let stack_arg_bytes = align_up(stack_args.len() * 8, 16) as u64;
            let frame_sp = orig_sp - 32 - stack_arg_bytes;
            // Save [caller_lr, orig_sp, rvalue, rdesc_encoded] at orig_sp - 32
            let save_base = orig_sp - 32;
            let _ = uc.write_u64(save_base, caller_lr);
            let _ = uc.write_u64(save_base + 8, orig_sp);
            let _ = uc.write_u64(save_base + 16, rvalue);
            let rdesc_enc = (rdesc.size as u64) | (u64::from(rdesc.is_float) << 16);
            let _ = uc.write_u64(save_base + 24, rdesc_enc);
            for (i, &sv) in stack_args.iter().enumerate() {
                let _ = uc.write_u64(frame_sp + (i as u64) * 8, sv);
            }
            let _ = uc.reg_write(reg64::SP, frame_sp);

            let int_regs = [
                reg64::X0,
                reg64::X1,
                reg64::X2,
                reg64::X3,
                reg64::X4,
                reg64::X5,
                reg64::X6,
                reg64::X7,
            ];
            for (i, &r) in int_regs.iter().enumerate() {
                if let Some(&v) = int_args.get(i) {
                    let _ = uc.reg_write(r, v);
                }
            }
            let fp_regs = [
                RegisterARM64::D0 as c_int,
                RegisterARM64::D1 as c_int,
                RegisterARM64::D2 as c_int,
                RegisterARM64::D3 as c_int,
                RegisterARM64::D4 as c_int,
                RegisterARM64::D5 as c_int,
                RegisterARM64::D6 as c_int,
                RegisterARM64::D7 as c_int,
            ];
            for (i, &r) in fp_regs.iter().enumerate() {
                if let Some(&v) = fp_args.get(i) {
                    let _ = uc.reg_write(r, v);
                }
            }
            // Note: we save `save_base` in a small rust stack via SP delta (actually use X16? No, callee may clobber X16!
            // Instead we just store `stack_arg_bytes`? Wait: `frame_sp + stack_arg_bytes == save_base`?
            // Let's push `stack_arg_bytes`? No, stack_args are AT `frame_sp`, so on return SP is `frame_sp`!
            // Store `save_base` in a Vec on ctx! Cleanest possible!)
            let _ = uc.reg_write(reg64::LR, ctx.ffi_ret_stub);
            // Actually record save_base in a small field? Even simpler: SP on return is `frame_sp`,
            // and if we put save_frame at `frame_sp + stack_arg_bytes`, we need to know `stack_arg_bytes` ->
            // let's put `save_base` directly into `ctx.tls_keys`? Better: put `save_base` right below? No, use a Vec!
            // Wait: if `stack_args.is_empty()` (99.9% of calls), `frame_sp == save_base`!
            // Let's handle general case cleanly via `ctx.kv_store`? No, let's just allocate a tiny stack slot at save_base and push save_base into a stack?
            // Wait: we don't have a field yet, let's check stack_arg_bytes: if stack_args is empty, save_base == frame_sp!
            // To handle stack_args > 0 cleanly, write `save_base` at a known key in tls_keys (key 0xffff_ff00 + depth)!
            let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
            ctx.tls_keys.insert(0xffff_ff01 + depth, save_base);
            ctx.tls_keys.insert(0xffff_ff00, depth + 1);

            *tail_call = Some(target_fn);
            0
        }
        "__reqsign_ffi_ret" => {
            let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
            if depth == 0 {
                return 0;
            }
            let new_depth = depth - 1;
            ctx.tls_keys.insert(0xffff_ff00, new_depth);
            let save_base = ctx.tls_keys.remove(&(0xffff_ff01 + new_depth)).unwrap_or(0);
            let caller_lr = uc.read_u64(save_base).unwrap_or(RET_ADDR);
            let orig_sp = uc.read_u64(save_base + 8).unwrap_or(STACK_TOP);
            let rvalue = uc.read_u64(save_base + 16).unwrap_or(0);
            let rdesc_enc = uc.read_u64(save_base + 24).unwrap_or(0);
            let rsize = (rdesc_enc & 0xffff) as usize;
            let is_float = (rdesc_enc >> 16) != 0;

            if rvalue != 0 && rsize > 0 {
                let raw_val = if is_float {
                    uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0)
                } else {
                    a[0]
                };
                match rsize {
                    1 => {
                        let _ = uc.mem_write(rvalue, &[raw_val as u8]);
                    }
                    2 => {
                        let _ = uc.mem_write(rvalue, &(raw_val as u16).to_le_bytes());
                    }
                    4 => {
                        let _ = uc.write_u32(rvalue, raw_val as u32);
                    }
                    _ => {
                        let _ = uc.write_u64(rvalue, raw_val);
                    }
                }
            }
            let _ = uc.reg_write(reg64::SP, orig_sp);
            let _ = uc.reg_write(reg64::LR, caller_lr);
            0
        }

        // --- Objective-C runtime ---
        "_objc_msgSend" => dispatch_objc_msg_send(ctx, uc, a, tail_call),
        "_objc_msgSendSuper2" => {
            // struct objc_super { id receiver; Class super_class; }
            let receiver = uc.read_u64(a[0]).unwrap_or(0);
            let cls = uc.read_u64(a[0] + 8).unwrap_or(0);
            let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
            if let Some(info) = ctx.int_classes.get(&cls).cloned()
                && let Some(imp) = ctx.lookup_internal_imp(info.superclass, &sel, false)
            {
                let _ = uc.reg_write(reg64::X0, receiver);
                *tail_call = Some(imp);
                return 0;
            }
            // Default [super init] returns receiver
            if sel == "init" { receiver } else { 0 }
        }
        "_objc_alloc" | "_objc_alloc_init" => {
            let cls = a[0];
            if let Some(cls_name) = ctx.ext_classes.get(&cls).cloned() {
                return alloc_synthetic_for_class(ctx, &cls_name);
            }
            if let Some(info) = ctx.int_classes.get(&cls).cloned() {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, cls);
                    ctx.track_internal_objc(inst);
                    if name == "_objc_alloc_init"
                        && let Some(imp) = ctx.lookup_internal_imp(cls, "init", false)
                    {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
            }
            0
        }
        "_objc_opt_new" => {
            let cls = a[0];
            if let Some(cls_name) = ctx.ext_classes.get(&cls).cloned() {
                return alloc_synthetic_for_class(ctx, &cls_name);
            }
            if let Some(info) = ctx.int_classes.get(&cls).cloned() {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, cls);
                    ctx.track_internal_objc(inst);
                    if let Some(imp) = ctx.lookup_internal_imp(cls, "init", false) {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
            }
            0
        }
        "_objc_opt_class" => {
            let obj = a[0];
            if obj == 0 {
                return 0;
            }
            if ctx.ext_classes.contains_key(&obj) || ctx.int_classes.contains_key(&obj) {
                return obj;
            }
            if obj >= HEAP_BASE && obj < HEAP_BASE + HEAP_SIZE as u64 {
                return uc.read_u64(obj).unwrap_or(0);
            }
            0
        }
        "_objc_opt_respondsToSelector" => {
            let obj = a[0];
            let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
            if obj == 0 {
                return 0;
            }
            if let Some(SyntheticObj::IosDelegate) = ctx.synth_objs.get(&obj) {
                return u64::from(matches!(
                    sel.as_str(),
                    "sendMessageWithCmd:data:callbackId:"
                        | "getIsLogin"
                        | "setStringValue:forKey:"
                        | "getStringValueForKey:"
                        | "setBytesValue:forKey:"
                        | "getBytesValueForKey:"
                        | "setDictValueForKey:forKey:"
                        | "getDictValueForKey:"
                        | "logHandler"
                        | "onCMDWhiteListUpdate"
                        | "updateGuid"
                        | "asyncGetGuid:"
                        | "updateQ36"
                        | "continuousCrashCount"
                        | "isNetworkReachable"
                        | "networkStatus"
                        | "getSelfUin"
                ));
            }
            if ctx.int_classes.contains_key(&obj) {
                return u64::from(ctx.lookup_internal_imp(obj, &sel, true).is_some());
            }
            if obj >= HEAP_BASE
                && obj < HEAP_BASE + HEAP_SIZE as u64
                && let Ok(isa) = uc.read_u64(obj)
                && ctx.int_classes.contains_key(&isa)
            {
                return u64::from(ctx.lookup_internal_imp(isa, &sel, false).is_some());
            }
            0
        }
        "_objc_opt_isKindOfClass" => {
            let obj = a[0];
            let cls = a[1];
            if obj == 0 || cls == 0 {
                return 0;
            }
            if let Some(cls_name) = ctx.ext_classes.get(&cls) {
                if let Some(so) = ctx.synth_objs.get(&obj) {
                    return u64::from(match (so, cls_name.as_str()) {
                        (SyntheticObj::String(_), "NSString" | "NSMutableString" | "NSObject") => {
                            true
                        }
                        (SyntheticObj::Data(_), "NSData" | "NSMutableData" | "NSObject") => true,
                        (
                            SyntheticObj::Array(_),
                            "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" | "NSObject",
                        ) => true,
                        (
                            SyntheticObj::Dict(_),
                            "NSDictionary" | "NSMutableDictionary" | "NSObject",
                        ) => true,
                        (SyntheticObj::Number(_), "NSNumber" | "NSValue" | "NSObject") => true,
                        _ => cls_name == "NSObject",
                    });
                }
                if (obj >= ctx.cfstring_range.0 && obj < ctx.cfstring_range.1)
                    || (obj >= ctx.image_base
                        && obj < ctx.image_end
                        && uc.read_u64(obj).unwrap_or(0) == ctx.cfstring_class_addr)
                {
                    return u64::from(matches!(cls_name.as_str(), "NSString" | "NSObject"));
                }
                if obj >= ctx.intobj_range.0 && obj < ctx.intobj_range.1 {
                    return u64::from(matches!(
                        cls_name.as_str(),
                        "NSNumber" | "NSValue" | "NSObject"
                    ));
                }
                if obj >= ctx.arrayobj_range.0 && obj < ctx.arrayobj_range.1 {
                    return u64::from(matches!(cls_name.as_str(), "NSArray" | "NSObject"));
                }
                if obj >= ctx.dictobj_range.0 && obj < ctx.dictobj_range.1 {
                    return u64::from(matches!(cls_name.as_str(), "NSDictionary" | "NSObject"));
                }
            }
            0
        }
        "_objc_retain"
        | "_objc_retainAutoreleasedReturnValue"
        | "_objc_unsafeClaimAutoreleasedReturnValue"
        | "_objc_retainBlock" => {
            ctx.objc_retain(a[0]);
            a[0]
        }
        "_objc_autorelease" | "_objc_autoreleaseReturnValue" => {
            ctx.objc_autorelease(a[0]);
            a[0]
        }
        "_objc_retainAutorelease" | "_objc_retainAutoreleaseReturnValue" => {
            ctx.objc_retain(a[0]);
            ctx.objc_autorelease(a[0]);
            a[0]
        }
        "_objc_getClass" | "_objc_lookUpClass" => {
            let name = uc.read_cstr(a[0], 256).unwrap_or_default();
            if let Some(&va) = ctx.int_class_by_name.get(&name) {
                va
            } else {
                ctx.intern_ext_class(&name)
            }
        }
        "_objc_release" => {
            ctx.objc_release(a[0]);
            0
        }
        "_objc_autoreleasePoolPush" => ctx.push_autorelease_pool(),
        "_objc_autoreleasePoolPop" => {
            ctx.pop_autorelease_pool(a[0]);
            0
        }
        "_objc_destroyWeak" => 0,
        "_objc_storeStrong" => {
            // void objc_storeStrong(id *location, id obj)
            if a[0] != 0 {
                let old = uc.read_u64(a[0]).unwrap_or(0);
                let new_val = a[1];
                if new_val != old {
                    ctx.objc_retain(new_val);
                    let _ = uc.write_u64(a[0], new_val);
                    ctx.objc_release(old);
                }
            }
            0
        }
        "_objc_storeWeak" | "_objc_initWeak" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], a[1]);
            }
            a[1]
        }
        "_objc_loadWeakRetained" => {
            let v = uc.read_u64(a[0]).unwrap_or(0);
            ctx.objc_retain(v);
            v
        }
        "_objc_copyWeak" => {
            let v = uc.read_u64(a[1]).unwrap_or(0);
            let _ = uc.write_u64(a[0], v);
            0
        }
        "_objc_getProperty" => {
            // id objc_getProperty(id self, SEL _cmd, ptrdiff_t offset, BOOL atomic)
            uc.read_u64(a[0].wrapping_add(a[2])).unwrap_or(0)
        }
        "_objc_setProperty_nonatomic_copy"
        | "_objc_setProperty_atomic_copy"
        | "_objc_setProperty_nonatomic"
        | "_objc_setProperty_atomic" => {
            // void objc_setProperty_*(id self, SEL _cmd, id newValue, ptrdiff_t offset)
            if a[0] != 0 {
                let loc = a[0].wrapping_add(a[3]);
                let old = uc.read_u64(loc).unwrap_or(0);
                let new_val = a[2];
                if new_val != old {
                    ctx.objc_retain(new_val);
                    let _ = uc.write_u64(loc, new_val);
                    ctx.objc_release(old);
                }
            }
            0
        }
        "_objc_sync_enter" | "_objc_sync_exit" => 0,
        "_objc_enumerationMutation" => 0,
        "_NSClassFromString" => {
            if let Some(name) = ctx.read_objc_string(uc, a[0]) {
                if let Some(&va) = ctx.int_class_by_name.get(&name) {
                    return va;
                }
                return ctx.intern_ext_class(&name);
            }
            0
        }
        "_sel_registerName" => {
            // In our ObjC runtime, SEL is a C-string pointer. Duplicate onto heap so it stays valid.
            let s = uc.read_cstr(a[0], 256).unwrap_or_default();
            if let Some(p) = ctx.heap.alloc(s.len() + 1, 8) {
                let _ = uc.mem_write(p, s.as_bytes());
                let _ = uc.mem_write(p + s.len() as u64, &[0]);
                p
            } else {
                a[0]
            }
        }
        "_NSSelectorFromString" => {
            if let Some(s) = ctx.read_objc_string(uc, a[0])
                && let Some(p) = ctx.heap.alloc(s.len() + 1, 8)
            {
                let _ = uc.mem_write(p, s.as_bytes());
                let _ = uc.mem_write(p + s.len() as u64, &[0]);
                p
            } else {
                0
            }
        }
        "_NSSearchPathForDirectoriesInDomains" => {
            let tmp = ctx.alloc_synth(SyntheticObj::String("/tmp".into()));
            ctx.alloc_synth(SyntheticObj::Array(vec![tmp]))
        }
        "_NSLog" => 0,

        // --- libdispatch ---
        "_dispatch_once" => {
            // void dispatch_once(dispatch_once_t *predicate, dispatch_block_t block)
            let pred = uc.read_u64(a[0]).unwrap_or(0);
            if pred == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                let block = a[1];
                let invoke = uc.read_u64(block + 16).unwrap_or(0);
                if invoke != 0 {
                    let _ = uc.reg_write(reg64::X0, block);
                    *tail_call = Some(invoke);
                }
            }
            0
        }
        "_dispatch_once_f" => {
            // void dispatch_once_f(dispatch_once_t *predicate, void *context, dispatch_function_t function)
            let pred = uc.read_u64(a[0]).unwrap_or(0);
            if pred == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                if a[2] != 0 {
                    let _ = uc.reg_write(reg64::X0, a[1]);
                    *tail_call = Some(a[2]);
                }
            }
            0
        }
        "_CFAbsoluteTimeGetCurrent" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0)
                - 978_307_200.0;
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, secs.to_bits());
            0
        }
        "_dispatch_semaphore_create" => 0x1000_0001,
        "_dispatch_semaphore_wait" | "_dispatch_semaphore_signal" => 0,
        "_dispatch_queue_create" | "_dispatch_get_global_queue" => 0x1000_0002,
        "_dispatch_sync" => {
            let block = a[1];
            let invoke = uc.read_u64(block + 16).unwrap_or(0);
            if invoke != 0 {
                let _ = uc.reg_write(reg64::X0, block);
                *tail_call = Some(invoke);
            }
            0
        }
        "_dispatch_async" | "_dispatch_after" | "_dispatch_barrier_async" => 0,
        "_dispatch_time" => a[1],

        // --- CommonCrypto ---
        "_CC_MD5" => {
            let data = uc.mem_read_vec(a[0], a[1] as usize).unwrap_or_default();
            let digest = Md5::digest(&data);
            if a[2] != 0 {
                let _ = uc.mem_write(a[2], &digest);
            }
            a[2]
        }
        "_CC_SHA256" => {
            let data = uc.mem_read_vec(a[0], a[1] as usize).unwrap_or_default();
            let digest = sha256_bytes(&data);
            if a[2] != 0 {
                let _ = uc.mem_write(a[2], &digest);
            }
            a[2]
        }
        "_SecItemCopyMatching" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = ctx.keychain.get(&key).cloned() {
                if a[1] != 0 {
                    let h = ctx.alloc_synth_owned(SyntheticObj::Data(bytes));
                    let _ = uc.write_u64(a[1], h);
                }
                0
            } else {
                (-25300i64) as u64 // errSecItemNotFound
            }
        }
        "_SecItemAdd" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = keychain_extract_data(ctx, uc, a[0]) {
                ctx.keychain.insert(key, bytes);
            }
            0
        }
        "_SecItemUpdate" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = keychain_extract_data(ctx, uc, a[1]) {
                ctx.keychain.insert(key, bytes);
                0
            } else {
                (-25300i64) as u64
            }
        }
        "_SecItemDelete" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            ctx.keychain.remove(&key);
            0
        }
        "_CFUUIDCreate" => ctx.alloc_synth_owned(SyntheticObj::Uuid(random_uuid_v4_upper())),
        "_CFUUIDCreateString" => {
            let s = match ctx.synth_objs.get(&a[1]) {
                Some(SyntheticObj::Uuid(u)) => u.clone(),
                _ => random_uuid_v4_upper(),
            };
            ctx.alloc_synth_owned(SyntheticObj::String(s))
        }
        "_CFStringCreateCopy" => {
            let s = ctx.read_objc_string(uc, a[1]).unwrap_or_default();
            ctx.alloc_synth_owned(SyntheticObj::String(s))
        }
        "_CFRetain" => {
            ctx.objc_retain(a[0]);
            a[0]
        }
        "_CFRelease" => {
            ctx.objc_release(a[0]);
            0
        }
        "_clock_gettime_nsec_np" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000_000),
        "_pthread_threadid_np" => {
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], 1);
            }
            0
        }

        // --- Heap / C++ ---
        "_malloc" | "__Znwm" | "__Znam" | "__ZnwmRKSt9nothrow_t" => {
            ctx.heap.alloc(a[0] as usize, 16).unwrap_or(0)
        }
        "__ZnwmSt11align_val_t"
        | "__ZnamSt11align_val_t"
        | "__ZnwmSt11align_val_tRKSt9nothrow_t" => {
            ctx.heap.alloc(a[0] as usize, a[1] as usize).unwrap_or(0)
        }
        "_calloc" => {
            let total = (a[0] as usize).saturating_mul(a[1] as usize);
            if let Some(p) = ctx.heap.alloc(total, 16) {
                let zeros = vec![0u8; total.min(4 * 1024 * 1024)];
                let _ = uc.mem_write(p, &zeros);
                p
            } else {
                0
            }
        }
        "_realloc" => {
            let old = a[0];
            let new_sz = a[1] as usize;
            if old == 0 {
                return ctx.heap.alloc(new_sz, 16).unwrap_or(0);
            }
            if new_sz == 0 {
                ctx.heap.free(old);
                return 0;
            }
            let old_sz = ctx.heap.size_of(old).unwrap_or(0);
            let Some(new_ptr) = ctx.heap.alloc(new_sz, 16) else {
                return 0;
            };
            if old_sz > 0
                && let Ok(data) = uc.mem_read_vec(old, old_sz.min(new_sz))
            {
                let _ = uc.mem_write(new_ptr, &data);
            }
            ctx.heap.free(old);
            new_ptr
        }
        "_free"
        | "__ZdlPv"
        | "__ZdaPv"
        | "__ZdlPvm"
        | "__ZdaPvm"
        | "__ZdlPvSt11align_val_t"
        | "__ZdaPvSt11align_val_t"
        | "__ZdlPvmSt11align_val_t"
        | "__ZdaPvmSt11align_val_t" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }

        // --- libc++ std::__1::basic_string (Darwin libc++ SSO layout: 24 bytes, byte[23] high bit = long) ---
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm" => {
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], a[2] as usize, false);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm" => {
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], a[2] as usize, true);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKc" => {
            let s = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], s.len(), false);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc" => {
            let s = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], s.len(), true);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEmc" => {
            let data = vec![a[2] as u8; (a[1] as usize).min(1024 * 1024)];
            libcpp_darwin_string_init(ctx, uc, a[0], &data);
            a[0]
        }
        "__ZNSt3__112__next_primeEm" => next_prime(a[0]),
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let add = uc.mem_read_vec(a[1], a[2] as usize).unwrap_or_default();
            cur.extend_from_slice(&add);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let add = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            cur.extend_from_slice(add.as_bytes());
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_mm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let other = libcpp_darwin_string_read(uc, a[1]);
            let pos = (a[2] as usize).min(other.len());
            let n = (a[3] as usize).min(other.len() - pos);
            cur.extend_from_slice(&other[pos..pos + n]);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let other = libcpp_darwin_string_read(uc, a[1]);
            cur.extend_from_slice(&other);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEmc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let n = (a[1] as usize).min(1024 * 1024);
            let ch = a[2] as u8;
            cur.resize(cur.len() + n, ch);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKcm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let add = uc
                .mem_read_vec(a[2], (a[3] as usize).min(1024 * 1024))
                .unwrap_or_default();
            cur.splice(pos..pos, add);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let add = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            cur.splice(pos..pos, add.bytes());
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5eraseEmm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let n = (a[2] as usize).min(cur.len() - pos);
            cur.drain(pos..pos + n);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_" =>
        {
            // std::string operator+(const char* lhs, const std::string& rhs) -> sret in X8
            let mut out = uc
                .read_cstr(a[0], 1024 * 1024)
                .unwrap_or_default()
                .into_bytes();
            let rhs = libcpp_darwin_string_read(uc, a[1]);
            out.extend_from_slice(&rhs);
            let out_ptr = uc.reg_read(reg64::X8).unwrap_or(0);
            if out_ptr != 0 {
                libcpp_darwin_string_init(ctx, uc, out_ptr, &out);
            }
            out_ptr
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            cur.push(a[1] as u8);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            0
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            cur.resize(a[1] as usize, a[2] as u8);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            0
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm" => 0,
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_"
        | "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_" => {
            let _ = uc.mem_write(a[0], &[0u8; 24]);
            let cur = libcpp_darwin_string_read(uc, a[1]);
            libcpp_darwin_string_init(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_" => {
            if a[0] != a[1] {
                let cur = libcpp_darwin_string_read(uc, a[1]);
                libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            }
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev"
        | "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev" => {
            if let Ok(b23) = uc.read_u8(a[0] + 23)
                && (b23 & 0x80) != 0
                && let Ok(p) = uc.read_u64(a[0])
            {
                ctx.heap.free(p);
            }
            let _ = uc.mem_write(a[0], &[0u8; 24]);
            a[0]
        }
        "__ZNSt3__15mutex4lockEv"
        | "__ZNSt3__15mutex6unlockEv"
        | "__ZNSt3__15mutexD1Ev"
        | "__ZNSt3__115recursive_mutex4lockEv"
        | "__ZNSt3__115recursive_mutex6unlockEv"
        | "__ZNSt3__115recursive_mutexC1Ev"
        | "__ZNSt3__115recursive_mutexD1Ev"
        | "__ZNSt3__119__shared_weak_count14__release_weakEv"
        | "__ZNSt3__119__shared_weak_countD2Ev" => 0,
        "__ZNSt3__16chrono12system_clock3nowEv" | "__ZNSt3__16chrono12steady_clock3nowEv" => {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(1_700_000_000_000_000)
        }
        "__ZNSt3__111__call_onceERVmPvPFvS2_E" => {
            // void __call_once(volatile unsigned long& flag, void* arg, void (*func)(void*))
            let flag = uc.read_u64(a[0]).unwrap_or(0);
            if flag == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                if a[2] != 0 {
                    let _ = uc.reg_write(reg64::X0, a[1]);
                    *tail_call = Some(a[2]);
                }
            }
            0
        }
        "__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm" => {
            // int compare(size_t pos1, size_t n1, const char* s, size_t n2) const
            let cur = libcpp_darwin_string_read(uc, a[0]);
            let pos1 = (a[1] as usize).min(cur.len());
            let n1 = (a[2] as usize).min(cur.len() - pos1);
            let lhs = &cur[pos1..pos1 + n1];
            let rhs = if a[3] != 0 && a[4] > 0 {
                uc.mem_read_vec(a[3], (a[4] as usize).min(1024 * 1024))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            match lhs.cmp(&rhs) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "__ZNSt3__19to_stringEx"
        | "__ZNSt3__19to_stringEi"
        | "__ZNSt3__19to_stringEl"
        | "__ZNSt3__19to_stringEy"
        | "__ZNSt3__19to_stringEj"
        | "__ZNSt3__19to_stringEm" => {
            let s = match name {
                "__ZNSt3__19to_stringEi" => (a[0] as i32).to_string(),
                "__ZNSt3__19to_stringEx" | "__ZNSt3__19to_stringEl" => (a[0] as i64).to_string(),
                "__ZNSt3__19to_stringEj" => (a[0] as u32).to_string(),
                _ => a[0].to_string(),
            };
            let out_ptr = uc.reg_read(reg64::X8).unwrap_or(0);
            if out_ptr != 0 {
                libcpp_darwin_string_init(ctx, uc, out_ptr, s.as_bytes());
            }
            out_ptr
        }
        "__ZNSt3__113random_deviceC1ERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE"
        | "__ZNSt3__113random_deviceD1Ev"
        | "__Block_object_dispose"
        | "_perror" => 0,
        "__ZNSt3__113random_deviceclEv" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ctx.rand_state >> 32
        }
        "_mach_timebase_info" => {
            if a[0] != 0 {
                let _ = uc.write_u32(a[0], 1);
                let _ = uc.write_u32(a[0] + 4, 1);
            }
            0
        }
        "_mach_absolute_time" | "_mach_continuous_time" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000_000),
        "_clock_gettime" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], dur.as_secs());
                let _ = uc.write_u64(a[1] + 8, dur.subsec_nanos() as u64);
            }
            0
        }
        "_open" => {
            let path = uc.read_cstr(a[0], 512).unwrap_or_default();
            if path == "/dev/urandom" || path == "/dev/random" {
                100
            } else {
                (-1i64) as u64
            }
        }
        "_read" => {
            if a[0] == 100 && a[1] != 0 {
                let n = (a[2] as usize).min(4096);
                let mut buf = vec![0u8; n];
                for b in &mut buf {
                    ctx.rand_state = ctx
                        .rand_state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    *b = (ctx.rand_state >> 33) as u8;
                }
                let _ = uc.mem_write(a[1], &buf);
                n as u64
            } else {
                (-1i64) as u64
            }
        }
        "_close" => 0,

        // --- Memory / String ---
        "_memcpy" | "___memcpy_chk" | "_memmove" | "___memmove_chk" => {
            let n = a[2] as usize;
            if n > 0
                && a[0] != 0
                && a[1] != 0
                && let Ok(buf) = uc.mem_read_vec(a[1], n)
            {
                let _ = uc.mem_write(a[0], &buf);
            }
            a[0]
        }
        "_memset" | "___memset_chk" => {
            let n = a[2] as usize;
            if n > 0 && a[0] != 0 {
                let buf = vec![a[1] as u8; n];
                let _ = uc.mem_write(a[0], &buf);
            }
            a[0]
        }
        "_bzero" => {
            let n = a[1] as usize;
            if n > 0 && a[0] != 0 {
                let buf = vec![0u8; n];
                let _ = uc.mem_write(a[0], &buf);
            }
            0
        }
        "_memcmp" => {
            let n = a[2] as usize;
            let b1 = uc.mem_read_vec(a[0], n).unwrap_or_default();
            let b2 = uc.mem_read_vec(a[1], n).unwrap_or_default();
            match b1.cmp(&b2) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strlen" => uc
            .read_cstr(a[0], 1024 * 1024)
            .map(|s| s.len() as u64)
            .unwrap_or(0),
        "_strcmp" => {
            let s1 = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], 65536).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strncmp" => {
            let n = a[2] as usize;
            let s1 = uc.read_cstr(a[0], n).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], n).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strcpy" | "___strcpy_chk" => {
            let s = uc.read_cstr(a[1], 65536).unwrap_or_default();
            let _ = uc.mem_write(a[0], s.as_bytes());
            let _ = uc.mem_write(a[0] + s.len() as u64, &[0]);
            a[0]
        }
        "_strncpy" | "___strncpy_chk" => {
            let n = a[2] as usize;
            let s = uc.read_cstr(a[1], n).unwrap_or_default();
            let mut buf = vec![0u8; n];
            let copy_len = s.len().min(n);
            buf[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
            let _ = uc.mem_write(a[0], &buf);
            a[0]
        }

        // --- Time / Random / POSIX ---
        "_time" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], now);
            }
            now
        }
        "_gettimeofday" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], dur.as_secs());
                let _ = uc.write_u32(a[0] + 8, dur.subsec_micros());
            }
            0
        }
        "_arc4random" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ctx.rand_state >> 32
        }
        "_arc4random_uniform" => {
            let bound = a[0] as u32;
            if bound == 0 {
                return 0;
            }
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((ctx.rand_state >> 32) as u32 % bound) as u64
        }
        "_arc4random_buf" => {
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            let _ = uc.mem_write(a[0], &buf);
            0
        }
        "_SecRandomCopyBytes" => {
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            let _ = uc.mem_write(a[2], &buf);
            0
        }
        "___error" => ctx.errno_addr,
        "___cxa_atexit" | "___cxa_guard_abort" => 0,
        "___cxa_guard_acquire" => u64::from(uc.read_u8(a[0]).unwrap_or(0) == 0),
        "___cxa_guard_release" => {
            let _ = uc.mem_write(a[0], &[1]);
            0
        }
        "_pthread_mutex_init"
        | "_pthread_mutex_lock"
        | "_pthread_mutex_unlock"
        | "_pthread_mutex_destroy"
        | "_pthread_mutexattr_init"
        | "_pthread_mutexattr_settype"
        | "_pthread_mutexattr_destroy"
        | "_pthread_rwlock_init"
        | "_pthread_rwlock_rdlock"
        | "_pthread_rwlock_wrlock"
        | "_pthread_rwlock_unlock"
        | "_os_unfair_lock_lock"
        | "_os_unfair_lock_unlock" => 0,
        "_pthread_self" => 1,
        "_pthread_create" => 0,
        "__ZNSt3__115__thread_structC1Ev"
        | "__ZNSt3__115__thread_structD1Ev"
        | "__ZNSt3__118condition_variable10notify_oneEv"
        | "__ZNSt3__118condition_variable10notify_allEv"
        | "__ZNSt3__118condition_variableD1Ev" => 0,
        "_snprintf" | "___snprintf_chk" => {
            // Darwin ARM64: snprintf(buf, size, fmt, ...); variadic args are on [sp+0], [sp+8], ...
            // ___snprintf_chk(buf, size, flag, objsize, fmt, ...)
            let (buf, size, fmt_addr) = if name == "___snprintf_chk" {
                (a[0], a[1] as usize, a[4])
            } else {
                (a[0], a[1] as usize, a[2])
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let sp = uc.reg_read(reg64::SP).unwrap_or(STACK_TOP);
            // If called via non-var ffi_prep_cif, arg3 might be in X3 instead of [sp] — check!
            // Actually Darwin always uses [sp] for variadics; if ffi_prep_cif (non-var) was used
            // for snprintf(buf, sz, fmt, val), val is in a[3]. Detect if [sp] looks valid vs a[3]:
            // Wait: we fixed ffi_prep_cif_var to push onto [sp], AND for non-var ffi_prep_cif of snprintf
            // let's handle both by preferring [sp] unless it's zero and a[3] is nonzero? Better:
            // check if target is called from ffi_ret_stub with nfixed==nargs -> no, if caller called
            // ffi_prep_cif(nargs=4), it put val in a[3]. On Darwin direct call to snprintf, caller
            // stores args at [sp], leaving x3 untouched. Let's read from [sp] if LR != ffi_ret_stub
            // OR if ffi_prep_cif_var pushed stack args; otherwise read from a[3..8]!
            let lr = uc.reg_read(reg64::LR).unwrap_or(0);
            let mut vargs = Vec::new();
            if lr == ctx.ffi_ret_stub
                && a[3] != 0
                && uc.read_u64(sp).unwrap_or(0)
                    == ctx.tls_keys.get(&0xffff_ff01).copied().unwrap_or(u64::MAX)
            {
                for &v in &a[3..] {
                    vargs.push(v);
                }
            } else {
                // Check if save_base == sp (no stack args were pushed by ffi_call)
                let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
                let top_save = if depth > 0 {
                    ctx.tls_keys
                        .get(&(0xffff_ff01 + depth - 1))
                        .copied()
                        .unwrap_or(0)
                } else {
                    0
                };
                if lr == ctx.ffi_ret_stub && top_save == sp {
                    for &v in &a[3..] {
                        vargs.push(v);
                    }
                } else {
                    for i in 0..8u64 {
                        vargs.push(uc.read_u64(sp + i * 8).unwrap_or(0));
                    }
                }
            }
            let rendered = simple_format_c(uc, &fmt, &vargs);
            let bytes = rendered.as_bytes();
            if buf != 0 && size > 0 {
                let copy_len = bytes.len().min(size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "_vsnprintf" | "___vsnprintf_chk" => {
            let (buf, size, fmt_addr, va_ptr) = if name == "___vsnprintf_chk" {
                (a[0], a[1] as usize, a[4], a[5])
            } else {
                (a[0], a[1] as usize, a[2], a[3])
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let mut vargs = Vec::new();
            if va_ptr != 0 {
                for i in 0..8u64 {
                    vargs.push(uc.read_u64(va_ptr + i * 8).unwrap_or(0));
                }
            }
            let rendered = simple_format_c(uc, &fmt, &vargs);
            let bytes = rendered.as_bytes();
            if buf != 0 && size > 0 {
                let copy_len = bytes.len().min(size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "_srand" => {
            ctx.rand_state = a[0] ^ 0x5deece66d;
            0
        }
        "_rand" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (ctx.rand_state >> 33) & 0x7fff_ffff
        }
        "_pthread_key_create" => {
            let k = ctx.next_tls_key;
            ctx.next_tls_key += 1;
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], k);
            }
            0
        }
        "_pthread_setspecific" => {
            ctx.tls_keys.insert(a[0], a[1]);
            0
        }
        "_pthread_getspecific" => ctx.tls_keys.get(&a[0]).copied().unwrap_or(0),
        "_dladdr" => {
            if a[1] != 0 {
                let fname = ctx.exec_path_addr;
                let _ = uc.write_u64(a[1], fname);
                let _ = uc.write_u64(a[1] + 8, ctx.image_base);
                let _ = uc.write_u64(a[1] + 16, fname);
                let _ = uc.write_u64(a[1] + 24, a[0]);
            }
            1
        }
        "__dyld_image_count" => 1,
        "__dyld_get_image_name" => {
            if a[0] == 0 {
                ctx.exec_path_addr
            } else {
                0
            }
        }
        "__NSGetEnviron" => ctx.environ_addr,
        "_NSHomeDirectory" => {
            let p = ctx.profile.data_path.clone();
            ctx.alloc_synth(SyntheticObj::String(p))
        }
        "_getpid" | "_getuid" | "_geteuid" => 1000,
        "_getppid" => 1,
        "_times" => {
            if a[0] != 0 {
                let _ = uc.mem_write(a[0], &[0u8; 32]);
            }
            100
        }
        "_getrusage" => {
            if a[1] != 0 {
                let _ = uc.mem_write(a[1], &[0u8; 144]);
            }
            0
        }
        "_uname" => {
            // Darwin struct utsname: 5 fields of 256 bytes each (sysname, nodename, release, version, machine)
            if a[0] != 0 {
                let mut buf = [0u8; 256 * 5];
                let write_field = |buf: &mut [u8], idx: usize, s: &str| {
                    let b = s.as_bytes();
                    let n = b.len().min(255);
                    buf[idx * 256..idx * 256 + n].copy_from_slice(&b[..n]);
                };
                write_field(&mut buf, 0, "Darwin");
                write_field(&mut buf, 1, &ctx.profile.model);
                write_field(&mut buf, 2, "23.5.0");
                write_field(&mut buf, 3, "Darwin Kernel Version 23.5.0: arm64");
                write_field(&mut buf, 4, &ctx.profile.machine);
                let _ = uc.mem_write(a[0], &buf);
            }
            0
        }
        "_stat" | "_lstat" | "_statfs" | "_access" => (-1i64) as u64,
        "_getifaddrs" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], 0);
            }
            (-1i64) as u64
        }
        "_freeifaddrs" => 0,
        "_mach_host_self" => 1,
        "_host_info"
        | "_CFNetworkCopySystemProxySettings"
        | "_SCNetworkReachabilityCreateWithName" => 0,
        "_sysctl" => (-1i64) as u64,
        "_sysctlbyname" => {
            let key = uc.read_cstr(a[0], 256).unwrap_or_default();
            let oldp = a[1];
            let oldlenp = a[2];
            let str_val: Option<&str> = match key.as_str() {
                "hw.machine" => Some(ctx.profile.machine.as_str()),
                "hw.model" => Some(ctx.profile.hw_model.as_str()),
                "kern.osversion" => Some("21F79"),
                "kern.osrelease" => Some("23.5.0"),
                _ => None,
            };
            if let Some(val) = str_val {
                let bytes = val.as_bytes();
                let need = (bytes.len() + 1) as u64;
                if oldp != 0 && oldlenp != 0 {
                    let cap = uc.read_u64(oldlenp).unwrap_or(0) as usize;
                    let copy_len = bytes.len().min(cap.saturating_sub(1));
                    let _ = uc.mem_write(oldp, &bytes[..copy_len]);
                    if cap > 0 {
                        let _ = uc.mem_write(oldp + copy_len as u64, &[0]);
                    }
                    let _ = uc.write_u64(oldlenp, (copy_len + 1) as u64);
                } else if oldlenp != 0 {
                    let _ = uc.write_u64(oldlenp, need);
                }
                0
            } else if key == "kern.boottime" {
                let boot = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs().saturating_sub(86400))
                    .unwrap_or(1_700_000_000);
                if oldp != 0 && oldlenp != 0 {
                    let _ = uc.write_u64(oldp, boot);
                    let _ = uc.write_u64(oldp + 8, 0);
                    let _ = uc.write_u64(oldlenp, 16);
                } else if oldlenp != 0 {
                    let _ = uc.write_u64(oldlenp, 16);
                }
                0
            } else {
                (-1i64) as u64
            }
        }
        "_madvise" => 0,
        "_atoi" | "_atol" | "_atoll" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let parsed = parse_c_int(&s, 10);
            if name == "_atoi" {
                (parsed as i32) as i64 as u64
            } else {
                parsed as u64
            }
        }
        "_strtol" | "_strtoll" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let base = a[2] as u32;
            let (val, consumed) = parse_c_int_with_len(&s, base);
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], a[0] + consumed as u64);
            }
            val as u64
        }
        "_strtoul" | "_strtoull" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let base = a[2] as u32;
            let (val, consumed) = parse_c_uint_with_len(&s, base);
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], a[0] + consumed as u64);
            }
            val
        }
        "__tlv_bootstrap" => {
            // Apple Mach-O thread_local thunk:
            // struct tlv_descriptor { void *thunk; uint64_t key; uint64_t offset; };
            // X0 = &tlv_descriptor; returns address of this thread's TLV variable.
            let offset = uc.read_u64(a[0] + 16).unwrap_or(0);
            if ctx.tlv_base != 0 && offset < ctx.tlv_size {
                ctx.tlv_base + offset
            } else {
                *ctx.tlv_overflow.entry(a[0]).or_insert_with(|| {
                    if let Some(p) = ctx.heap.alloc(256, 16) {
                        let _ = uc.mem_write(p, &[0u8; 256]);
                        p
                    } else {
                        0
                    }
                })
            }
        }
        "__tlv_atexit" => 0,

        "___stack_chk_fail" => {
            ctx.last_fault = Some("macOS stack_chk_fail triggered".into());
            uc.emu_stop();
            0
        }

        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(name.to_string()) {
                log::debug!(target: "pc::macos", "UNIMPL stub: {name} (x0={:#x} x1={:#x} x2={:#x} x3={:#x})",
                    a[0], a[1], a[2], a[3]
                );
            }
            0
        }
    }
}

fn next_prime(n: u64) -> u64 {
    if n <= 2 {
        return 2;
    }
    let mut cand = if n.is_multiple_of(2) { n + 1 } else { n };
    loop {
        let mut is_p = true;
        let mut d = 3u64;
        while d * d <= cand {
            if cand % d == 0 {
                is_p = false;
                break;
            }
            d += 2;
        }
        if is_p {
            return cand;
        }
        cand += 2;
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

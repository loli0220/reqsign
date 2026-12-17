pub mod dynarmic;
pub mod elf;
pub mod jni;
pub mod libc;
pub mod syscall;
mod thread;
pub mod vfs;

use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashMap;
use std::os::raw::c_void;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::emu::dynarmic::{Dynarmic, PROT_ALL, reg};
use crate::emu::elf::{ArmAbi, LoadedModule, map_and_relocate, parse_elf};
use crate::emu::jni::{JniBridge, JniContext, JniState};
use crate::emu::libc::{LibcState, SVC_LIBC_BASE, SVC_LIBC_END, dispatch_libc_svc};
use crate::emu::syscall::SyscallState;
use crate::emu::thread::GuestThreads;
use crate::emu::vfs::VirtualFs;

const MODULE_LOAD_BASE: u64 = 0x0400_0000;
const JNI_HEAP_BASE: u64 = 0x5000_0000;
const JNI_HEAP_SIZE: u64 = 16 * 1024 * 1024;
const STACK_BASE: u64 = 0x7000_0000;
const STACK_SIZE: u64 = 8 * 1024 * 1024;
const STACK_TOP: u64 = STACK_BASE + STACK_SIZE - 0x1000;

pub(crate) const SYS_DATA_BASE: u64 = 0x7E00_0000;
const SYS_DATA_SIZE: u64 = 256 * 1024;

const HOOK_STUB_BASE: u64 = 0x7F00_0000;
const HOOK_STUB_SIZE: u64 = 256 * 1024;

const CALL_RETURN_ADDR: u64 = 0x7FFF_0000;
const CALL_RETURN_PAGE_SIZE: usize = 0x1000;

const JAVAVM_SVC_BASE: u16 = 1; // 1..=8
const JNIENV_SVC_BASE: u16 = 16; // 16..=260
const JNIENV_ENTRIES: usize = 235;

const SVC_DLOPEN: u16 = 300;
const SVC_DLSYM: u16 = 301;
const SVC_DLCLOSE: u16 = 302;
const SVC_DLERROR: u16 = 303;
const SVC_DLADDR: u16 = 304;
const SVC_LOG_PRINT: u16 = 306;
const SVC_LOG_VPRINT: u16 = 307;
const SVC_LOG_WRITE: u16 = 308;
const SVC_LOG_ASSERT: u16 = 309;
const SVC_SET_ABORT_MSG: u16 = 310;
const SVC_PROP_GET: u16 = 311;
const SVC_PROP_FIND: u16 = 312;
const SVC_PROP_READ: u16 = 313;
const SVC_PTHREAD_CREATE: u16 = 314;
const SVC_PTHREAD_JOIN: u16 = 315;
const SVC_PTHREAD_DETACH: u16 = 316;
const SVC_POPEN: u16 = 317;
const SVC_PCLOSE: u16 = 318;
const SVC_GETPWUID: u16 = 319;
const SVC_NOOP_ZERO: u16 = 320;
const SVC_DL_ITERATE_PHDR_PREP: u16 = 321;
const SVC_MEMSET: u16 = 322;
pub(crate) const SVC_EMU_SIMD: u16 = 323;
const SVC_DYNAMIC_UNIMPL_BASE: u16 = 1000;
const SVC_CALL_RETURN: u16 = 0x7FFF;

pub(crate) const ARM64_RET: u32 = 0xD65F_03C0;
pub(crate) const ARM32_RET: u32 = 0xE12F_FF1E; // bx lr

#[inline]
pub(crate) const fn arm64_svc(imm16: u16) -> u32 {
    0xD400_0001 | ((imm16 as u32) << 5)
}

#[inline]
pub(crate) const fn stub_addr(svc_id: u16) -> u64 {
    HOOK_STUB_BASE + (svc_id as u64) * 8
}

/// Inner state referenced by Dynarmic callbacks (pinned in a Box).
pub struct EmuContext<B: JniBridge> {
    pub uc_ptr: *const Dynarmic,
    pub syscall: SyscallState,
    pub libc: LibcState,
    pub(crate) jni_context: JniContext<B>,
    pub modules: Vec<LoadedModule>,
    pub symbol_overrides: HashMap<String, u64>,
    pub patched_simd_insns: HashMap<u64, u32>,
    pub unimpl_symbols: HashMap<u16, String>,
    pub next_unimpl_svc: u16,
    pub sys_props: HashMap<String, String>,
    pub prop_handles: HashMap<u64, (String, String)>,
    pub next_prop_handle: u64,
    pub dl_scratch_addr: u64,
    pub passwd_struct_addr: u64,
    threads: GuestThreads,
    pub debug: bool,
    pub last_mem_fault: Option<String>,
}

pub struct AndroidEmulator<B: JniBridge> {
    uc: Box<Dynarmic>,
    ctx: Box<EmuContext<B>>,
    next_module_base: u64,
    dl_iterate_phdr_addr: u64,
}

unsafe impl<B: JniBridge + Send> Send for AndroidEmulator<B> {}

impl<B: JniBridge> AndroidEmulator<B> {
    pub fn new(
        abi: ArmAbi,
        apk_path: PathBuf,
        package_name: String,
        fekit_bytes: Arc<Vec<u8>>,
        sys_props: HashMap<String, String>,
        bridge: B,
        debug: bool,
    ) -> Result<Self> {
        let mut uc = Box::new(Dynarmic::new(abi)?);
        let word = abi.word_size();

        // Map core regions
        uc.mem_map(STACK_BASE, STACK_SIZE as usize, PROT_ALL)?;
        uc.mem_map(SYS_DATA_BASE, SYS_DATA_SIZE as usize, PROT_ALL)?;
        uc.mem_map(HOOK_STUB_BASE, HOOK_STUB_SIZE as usize, PROT_ALL)?;
        uc.mem_map(JNI_HEAP_BASE, JNI_HEAP_SIZE as usize, PROT_ALL)?;
        uc.mem_map(CALL_RETURN_ADDR, CALL_RETURN_PAGE_SIZE, PROT_ALL)?;
        uc.write_u32(
            CALL_RETURN_ADDR,
            match abi {
                ArmAbi::Arm32 => 0xEF00_0000 | u32::from(SVC_CALL_RETURN),
                ArmAbi::Arm64 => arm64_svc(SVC_CALL_RETURN),
            },
        )?;

        // Layout inside SYS_DATA_BASE:
        // +0x0000: TLS array (128 * 8 = 0x400)
        // +0x0400: pthread_internal_t (0x400)
        // +0x0800: KernelArgumentBlock + argv/envp/auxv/random (0x800)
        // +0x1000: JavaVM ptr (8 bytes -> +0x1010) & JNIInvokeInterface vtable (8 * 8)
        // +0x1100: JNIEnv ptr (8 bytes -> +0x1110) & JNINativeInterface vtable (235 * 8)
        // +0x2000: dl_iterate_phdr ARM64 code stub (0x100)
        // +0x2100: struct passwd + strings (0x200)
        // +0x3000: dl_iterate_phdr scratch array (0x10000)
        let tls_addr = SYS_DATA_BASE;
        let pthread_addr = SYS_DATA_BASE + 0x0400;
        let kab_addr = SYS_DATA_BASE + 0x0800;
        let javavm_ptr = SYS_DATA_BASE + 0x1000;
        let javavm_vtable = SYS_DATA_BASE + 0x1010;
        let jnienv_ptr = SYS_DATA_BASE + 0x1100;
        let jnienv_vtable = SYS_DATA_BASE + 0x1110;
        let dl_iterate_phdr_addr = SYS_DATA_BASE + 0x2000;
        let passwd_struct_addr = SYS_DATA_BASE + 0x2100;
        let dl_scratch_addr = SYS_DATA_BASE + 0x3000;

        let pid = 12345u32;

        // Setup TLS & Android Bionic KernelArgumentBlock
        setup_bionic_tls(&uc, tls_addr, pthread_addr, kab_addr, pid, &package_name)?;
        uc.reg_write_u64(reg::TPIDR_EL0, tls_addr)?;
        uc.reg_write_u64(reg::SP, STACK_TOP)?;
        if abi == ArmAbi::Arm32 {
            setup_arm_kernel_helpers(&uc)?;
        }

        // Setup JavaVM & JNIEnv vtables + SVC stubs
        uc.write_word(javavm_ptr, javavm_vtable)?;
        for i in 0..8u16 {
            let sid = JAVAVM_SVC_BASE + i;
            write_svc_stub(&uc, sid)?;
            uc.write_word(javavm_vtable + u64::from(i) * word, stub_addr(sid))?;
        }

        uc.write_word(jnienv_ptr, jnienv_vtable)?;
        for i in 0..JNIENV_ENTRIES as u16 {
            let sid = JNIENV_SVC_BASE + i;
            write_svc_stub(&uc, sid)?;
            uc.write_word(jnienv_vtable + u64::from(i) * word, stub_addr(sid))?;
        }

        // Write built-in virtual native function stubs
        for &sid in &[
            SVC_DLOPEN,
            SVC_DLSYM,
            SVC_DLCLOSE,
            SVC_DLERROR,
            SVC_DLADDR,
            SVC_LOG_PRINT,
            SVC_LOG_VPRINT,
            SVC_LOG_WRITE,
            SVC_LOG_ASSERT,
            SVC_SET_ABORT_MSG,
            SVC_PROP_GET,
            SVC_PROP_FIND,
            SVC_PROP_READ,
            SVC_PTHREAD_CREATE,
            SVC_PTHREAD_JOIN,
            SVC_PTHREAD_DETACH,
            SVC_POPEN,
            SVC_PCLOSE,
            SVC_GETPWUID,
            SVC_NOOP_ZERO,
            SVC_MEMSET,
        ] {
            write_svc_stub(&uc, sid)?;
        }

        // Write a guest trampoline for dl_iterate_phdr callbacks.
        write_dl_iterate_phdr_stub(&uc, dl_iterate_phdr_addr)?;

        // Populate struct passwd for getpwuid
        setup_passwd(&uc, passwd_struct_addr)?;

        // Register symbol overrides (virtual libdl, liblog, properties, anti-shell, threads)
        let mut symbol_overrides = HashMap::new();
        symbol_overrides.insert("dlopen".into(), stub_addr(SVC_DLOPEN));
        symbol_overrides.insert("dlsym".into(), stub_addr(SVC_DLSYM));
        symbol_overrides.insert("dlclose".into(), stub_addr(SVC_DLCLOSE));
        symbol_overrides.insert("dlerror".into(), stub_addr(SVC_DLERROR));
        symbol_overrides.insert("dladdr".into(), stub_addr(SVC_DLADDR));
        symbol_overrides.insert("dl_iterate_phdr".into(), dl_iterate_phdr_addr);
        symbol_overrides.insert("__android_log_print".into(), stub_addr(SVC_LOG_PRINT));
        symbol_overrides.insert("__android_log_vprint".into(), stub_addr(SVC_LOG_VPRINT));
        symbol_overrides.insert("__android_log_write".into(), stub_addr(SVC_LOG_WRITE));
        symbol_overrides.insert("__android_log_assert".into(), stub_addr(SVC_LOG_ASSERT));
        symbol_overrides.insert(
            "android_set_abort_message".into(),
            stub_addr(SVC_SET_ABORT_MSG),
        );
        symbol_overrides.insert("__system_property_get".into(), stub_addr(SVC_PROP_GET));
        symbol_overrides.insert("__system_property_find".into(), stub_addr(SVC_PROP_FIND));
        symbol_overrides.insert("__system_property_read".into(), stub_addr(SVC_PROP_READ));
        symbol_overrides.insert("pthread_create".into(), stub_addr(SVC_PTHREAD_CREATE));
        symbol_overrides.insert("pthread_join".into(), stub_addr(SVC_PTHREAD_JOIN));
        symbol_overrides.insert("pthread_detach".into(), stub_addr(SVC_PTHREAD_DETACH));
        symbol_overrides.insert("popen".into(), stub_addr(SVC_POPEN));
        symbol_overrides.insert("pclose".into(), stub_addr(SVC_PCLOSE));
        symbol_overrides.insert("getpwuid".into(), stub_addr(SVC_GETPWUID));
        symbol_overrides.insert("openlog".into(), stub_addr(SVC_NOOP_ZERO));
        symbol_overrides.insert("closelog".into(), stub_addr(SVC_NOOP_ZERO));
        symbol_overrides.insert("syslog".into(), stub_addr(SVC_NOOP_ZERO));
        symbol_overrides.insert("memset".into(), stub_addr(SVC_MEMSET));

        // Install pure-Rust Android Bionic libc / libm / pthread / AEABI stubs
        // (zero external runtime .so files required for Dynarmic ARM32 & ARM64).
        let mut libc = LibcState::default();
        libc.install(&uc, &mut symbol_overrides)?;

        let vfs = VirtualFs::new(apk_path, package_name, pid, fekit_bytes);
        let syscall = SyscallState::new(vfs, abi, debug);
        let jni = JniState::new(javavm_ptr, jnienv_ptr, JNI_HEAP_BASE, JNI_HEAP_SIZE, debug);

        let uc_ptr: *const Dynarmic = &*uc;
        let mut ctx = Box::new(EmuContext {
            uc_ptr,
            syscall,
            libc,
            jni_context: JniContext { jni, bridge },
            modules: Vec::new(),
            symbol_overrides,
            patched_simd_insns: HashMap::new(),
            unimpl_symbols: HashMap::new(),
            next_unimpl_svc: SVC_DYNAMIC_UNIMPL_BASE,
            sys_props,
            prop_handles: HashMap::new(),
            next_prop_handle: 0x6000_0000,
            dl_scratch_addr,
            passwd_struct_addr,
            threads: GuestThreads::new(pid),
            debug,
            last_mem_fault: None,
        });

        let ctx_ptr: *const c_void = (&mut *ctx) as *mut EmuContext<B> as *const c_void;
        unsafe {
            uc.set_svc_callback(svc_callback_trampoline::<B>, ctx_ptr);
            uc.set_unmapped_mem_callback(unmapped_mem_callback_trampoline::<B>, ctx_ptr);
        }

        let emu = Self {
            uc,
            ctx,
            next_module_base: MODULE_LOAD_BASE,
            dl_iterate_phdr_addr,
        };

        Ok(emu)
    }

    pub fn ctx(&self) -> &EmuContext<B> {
        &self.ctx
    }

    pub fn ctx_mut(&mut self) -> &mut EmuContext<B> {
        &mut self.ctx
    }

    pub fn load_library_bytes(
        &mut self,
        path: &Path,
        bytes: &[u8],
        run_init: bool,
    ) -> Result<usize> {
        self.load_elf_bytes(path, bytes, run_init)
    }

    fn load_elf_bytes(&mut self, path: &Path, bytes: &[u8], run_init: bool) -> Result<usize> {
        let parsed = parse_elf(bytes, self.uc.abi())
            .with_context(|| format!("Failed to parse ELF {}", path.display()))?;

        // Recursively load non-system sibling dependencies first (system libs are pure-Rust stubs)
        for dep in &parsed.needed {
            if matches!(
                dep.as_str(),
                "libc.so"
                    | "libm.so"
                    | "libdl.so"
                    | "liblog.so"
                    | "libstdc++.so"
                    | "libc++.so"
                    | "libz.so"
            ) {
                continue;
            }
            if !self.ctx.modules.iter().any(|m| m.name == *dep)
                && let Some(parent) = path.parent()
            {
                let sibling = parent.join(dep);
                if sibling.exists()
                    && let Ok(b) = std::fs::read(&sibling)
                {
                    let _ = self.load_elf_bytes(&sibling, &b, true);
                }
            }
        }

        let load_base = self.next_module_base;
        let span = parsed.max_vaddr - parsed.min_vaddr;
        self.next_module_base = (load_base + span + 0x1_FFFF) & !0xFFFF;

        // Resolve symbols during relocation
        let uc_ref = &*self.uc;
        let ctx = &mut *self.ctx;
        let debug = ctx.debug;
        let resolve_symbol = |sym_name: &str, is_weak| {
            if let Some(&addr) = ctx.symbol_overrides.get(sym_name) {
                return addr;
            }
            for m in &ctx.modules {
                if let Some(&addr) = m.exports.get(sym_name) {
                    return addr;
                }
            }
            if is_weak {
                return 0;
            }
            // Wire unresolved non-weak symbols to a dynamic trap stub that logs if ever called
            let sid = ctx.next_unimpl_svc;
            ctx.next_unimpl_svc = ctx.next_unimpl_svc.saturating_add(1);
            let _ = write_svc_stub(uc_ref, sid);
            ctx.unimpl_symbols.insert(sid, sym_name.to_string());
            let addr = stub_addr(sid);
            ctx.symbol_overrides.insert(sym_name.to_string(), addr);
            if debug {
                log::debug!(target: "emu::elf", "Unresolved symbol '{}' -> stub 0x{:x} (svc #{})",
                    sym_name, addr, sid
                );
            }
            addr
        };
        let mut module = map_and_relocate(
            uc_ref,
            path,
            bytes,
            &parsed,
            load_base,
            debug,
            resolve_symbol,
        )?;
        // Match native linker reports without exposing the host asset directory.
        module.path = format!("./{}", module.name);

        let init_fn = module.init_fn;
        let init_array = module.init_array.clone();
        let mod_name = module.name.clone();
        for &(pc, insn) in &module.patched_simd_insns {
            self.ctx.patched_simd_insns.insert(pc, insn);
        }
        let mod_idx = self.ctx.modules.len();
        self.ctx.modules.push(module);

        if run_init {
            if let Some(f) = init_fn {
                if self.ctx.debug {
                    log::debug!(target: "emu::elf", "Running DT_INIT for {} at 0x{:x}", mod_name, f);
                }
                self.call_function(f, &[])?;
            }
            for f in init_array {
                if self.ctx.debug {
                    log::debug!(target: "emu::elf", "Running init_array for {} at 0x{:x}", mod_name, f);
                }
                self.call_function(f, &[])?;
            }
        }

        Ok(mod_idx)
    }

    pub fn call_jni_onload(&mut self, mod_idx: usize) -> Result<i64> {
        let onload_addr = self.ctx.modules[mod_idx]
            .exports
            .get("JNI_OnLoad")
            .copied()
            .ok_or_else(|| anyhow!("JNI_OnLoad not exported by module"))?;
        let vm_ptr = self.ctx.jni_context.jni.javavm_ptr;
        let version = self
            .call_function(onload_addr, &[vm_ptr, 0])
            .with_context(|| format!("{} JNI_OnLoad failed", self.ctx.modules[mod_idx].name))?
            as i32;
        if version <= 0 {
            bail!(
                "{} JNI_OnLoad returned invalid JNI version {:#x}",
                self.ctx.modules[mod_idx].name,
                version
            );
        }
        Ok(i64::from(version))
    }

    /// Invoke a guest function with pointer-sized integer arguments.
    pub fn call_function(&mut self, addr: u64, args: &[u64]) -> Result<u64> {
        self.ctx.last_mem_fault = None;
        self.ctx.syscall.stop_reason = None;
        let saved_sp = self.uc.reg_read_u64(reg::SP)?;
        let word = self.uc.abi().word_size();
        let (register_args, stack_alignment) = match self.uc.abi() {
            ArmAbi::Arm32 => (4, 8),
            ArmAbi::Arm64 => (8, 16),
        };
        let mut sp = saved_sp & !(stack_alignment - 1);

        if args.len() > register_args {
            let stack_args = &args[register_args..];
            let frame_bytes = (stack_args.len() as u64 * word).next_multiple_of(stack_alignment);
            sp -= frame_bytes;
            for (i, &val) in stack_args.iter().enumerate() {
                self.uc.write_word(sp + i as u64 * word, val)?;
            }
        }

        self.uc.reg_write_u64(reg::SP, sp)?;
        for (i, &val) in args.iter().take(register_args).enumerate() {
            self.uc.reg_write_u64(reg::x(i), val)?;
        }
        self.uc.reg_write_u64(reg::LR, CALL_RETURN_ADDR)?;

        let res = self.execute_guest_call(addr);
        let ret_x0 = self.uc.reg_read_u64(reg::X0).unwrap_or(0);
        let pc_after = self.uc.reg_read_u64(reg::PC).unwrap_or(0);
        let lr_after = self.uc.reg_read_u64(reg::LR).unwrap_or(0);
        let _ = self.uc.reg_write_u64(reg::SP, saved_sp);

        if let Err(e) = res {
            let extra = self
                .ctx
                .last_mem_fault
                .clone()
                .unwrap_or_else(|| "none".to_string());
            let loc = self.format_addr(pc_after);
            let lr_loc = self.format_addr(lr_after);
            bail!(
                "Guest call to 0x{:x} failed: {} | PC=0x{:x} ({}) LR=0x{:x} ({}) fault={}",
                addr,
                e,
                pc_after,
                loc,
                lr_after,
                lr_loc,
                extra
            );
        }

        if pc_after != CALL_RETURN_ADDR {
            let reason = self
                .ctx
                .syscall
                .stop_reason
                .as_deref()
                .unwrap_or("execution stopped before return");
            bail!(
                "Guest call to {} stopped at {} (LR={}): {}",
                self.format_addr(addr),
                self.format_addr(pc_after),
                self.format_addr(lr_after),
                reason
            );
        }

        self.run_threads()?;
        Ok(ret_x0)
    }

    pub fn format_addr(&self, addr: u64) -> String {
        for m in &self.ctx.modules {
            if addr >= m.base && addr < m.base + m.size {
                return format!("{}+0x{:x}", m.name, addr - m.base);
            }
        }
        if (HOOK_STUB_BASE..HOOK_STUB_BASE + HOOK_STUB_SIZE).contains(&addr) {
            return format!("hook_stub#{}", (addr - HOOK_STUB_BASE) / 8);
        }
        if addr == self.dl_iterate_phdr_addr {
            return "dl_iterate_phdr".to_string();
        }
        "unknown".to_string()
    }
}

pub(crate) fn write_svc_stub(uc: &Dynarmic, svc_id: u16) -> Result<()> {
    let addr = stub_addr(svc_id);
    let (svc, ret) = match uc.abi() {
        ArmAbi::Arm32 => (0xEF00_0000 | u32::from(svc_id), ARM32_RET),
        ArmAbi::Arm64 => (arm64_svc(svc_id), ARM64_RET),
    };
    uc.write_u32(addr, svc)?;
    uc.write_u32(addr + 4, ret)?;
    uc.invalidate_cache_range(addr, 8);
    Ok(())
}

/// Writes a 19-instruction native AArch64 implementation of dl_iterate_phdr(cb, data)
fn write_dl_iterate_phdr_stub(uc: &Dynarmic, base: u64) -> Result<()> {
    if uc.abi() == ArmAbi::Arm32 {
        let code = [
            0xE92D_41F0, // push {r4-r8, lr}
            0xE1A0_4000, // mov r4, r0 (callback)
            0xE1A0_5001, // mov r5, r1 (data)
            0xEF00_0000 | u32::from(SVC_DL_ITERATE_PHDR_PREP),
            0xE1A0_6000, // mov r6, r0 (info array)
            0xE1A0_7001, // mov r7, r1 (remaining count)
            0xE357_0000, // loop: cmp r7, #0
            0x0A00_0008, // beq done
            0xE1A0_0006, // mov r0, r6
            0xE3A0_1020, // mov r1, #32 (size of dl_phdr_info)
            0xE1A0_2005, // mov r2, r5
            0xE12F_FF34, // blx r4
            0xE350_0000, // cmp r0, #0
            0x1A00_0003, // bne finish
            0xE286_6040, // add r6, r6, #64 (entry stride)
            0xE247_7001, // sub r7, r7, #1
            0xEAFF_FFF4, // b loop
            0xE3A0_0000, // done: mov r0, #0
            0xE8BD_81F0, // finish: pop {r4-r8, pc}
        ];
        for (index, instruction) in code.into_iter().enumerate() {
            uc.write_u32(base + 4 * index as u64, instruction)?;
        }
        return Ok(());
    }

    // Exact instruction indices:
    //  0: stp x29, x30, [sp, #-48]!
    //  1: stp x19, x20, [sp, #16]
    //  2: stp x21, x22, [sp, #32]
    //  3: mov x19, x0
    //  4: mov x20, x1
    //  5: svc #321
    //  6: mov x21, x0
    //  7: mov x22, x1
    //  8: cbz x22, +9 (target = 17: done_zero)
    //  9: mov x0, x21
    // 10: mov x1, #64
    // 11: mov x2, x20
    // 12: blr x19
    // 13: cbnz x0, +5 (target = 18: done)
    // 14: add x21, x21, #64
    // 15: sub x22, x22, #1
    // 16: b -8 (target = 8: loop)
    // 17: mov x0, #0        (done_zero)
    // 18: ldp x21, x22, [sp, #32] (done)
    // 19: ldp x19, x20, [sp, #16]
    // 20: ldp x29, x30, [sp], #48
    // 21: ret
    let code: [u32; 22] = [
        0xA9BD_7BFD,
        0xA901_53F3,
        0xA902_5BF5,
        0xAA00_03F3,
        0xAA01_03F4,
        arm64_svc(SVC_DL_ITERATE_PHDR_PREP),
        0xAA00_03F5,
        0xAA01_03F6,
        0xB400_0136, // cbz x22, +9 (9 << 5 = 0x120, | 22 = 0x136) -> idx 17
        0xAA15_03E0,
        0xD280_0801, // mov x1, #64
        0xAA14_03E2,
        0xD63F_0260,
        0xB500_00A0, // cbnz x0, +5 (5 << 5 = 0xA0) -> idx 18
        0x9101_02B5,
        0xD100_06D6,
        0x17FF_FFF8, // b -8 -> idx 8
        0xD280_0000, // mov x0, #0
        0xA942_5BF5,
        0xA941_53F3,
        0xA8C3_7BFD,
        ARM64_RET,
    ];
    for (i, &w) in code.iter().enumerate() {
        uc.write_u32(base + (i as u64) * 4, w)?;
    }
    Ok(())
}

fn setup_arm_kernel_helpers(uc: &Dynarmic) -> Result<()> {
    uc.mem_map(0xffff_0000, 0x10000, PROT_ALL)?;
    uc.write_u32(0xffff_0fa0, ARM32_RET)?; // __kuser_memory_barrier
    uc.write_u32(0xffff_0fe0, 0xEE1D_0F70)?; // __kuser_get_tls: mrc p15, 0, r0, c13, c0, 3
    uc.write_u32(0xffff_0fe4, ARM32_RET)?;
    uc.write_u32(0xffff_0ffc, 3)?; // __kuser_helper_version
    Ok(())
}

fn setup_bionic_tls(
    uc: &Dynarmic,
    tls_addr: u64,
    pthread_addr: u64,
    kab_addr: u64,
    pid: u32,
    package_name: &str,
) -> Result<()> {
    let word = uc.abi().word_size();
    // TLS slots in the Android API 23 runtime:
    // 0: TLS_SLOT_SELF -> tls_addr
    // 1: TLS_SLOT_THREAD_ID -> pthread_addr
    // 2: TLS_SLOT_ERRNO -> pthread_addr + 0x100 (or inline)
    // 3: TLS_SLOT_BIONIC_PREINIT -> kab_addr
    // 5: TLS_SLOT_STACK_GUARD -> random stack canary
    uc.write_word(tls_addr, tls_addr)?;
    uc.write_word(tls_addr + word, pthread_addr)?;
    uc.write_word(tls_addr + 2 * word, pthread_addr + 0x100)?;
    uc.write_word(tls_addr + 3 * word, kab_addr)?;
    uc.write_word(tls_addr + 5 * word, 0x0000_0A0D_5A3C_9E1F)?;

    // Minimal Android SDK23 pthread_internal_t:
    // +0x00: next (0), +0x08: prev (0), +0x10: tid (i32), +0x14: cached_pid_ (i32)
    uc.write_u32(pthread_addr + 2 * word, pid)?;
    uc.write_u32(pthread_addr + 2 * word + 4, pid)?;

    // KernelArgumentBlock at kab_addr:
    // Bionic's KernelArgumentBlock struct (arm64):
    //   int argc;          // +0x00 (8-byte aligned in argv layout on stack!)
    //   char** argv;       // Wait: Bionic's KernelArgumentBlock constructor reads raw_args:
    // In libc_init_dynamic.cpp:
    //   KernelArgumentBlock* args = reinterpret_cast<KernelArgumentBlock*>(__get_tls()[TLS_SLOT_BIONIC_PREINIT]);
    //   where KernelArgumentBlock fields are:
    //     +0x00: int argc (padded to 8 bytes -> +0x08)
    //     +0x08: char** argv
    //     +0x10: char** envp
    //     +0x18: Elf64_auxv_t* auxv
    let argv0_str = kab_addr + 0x200;
    let env0_str = kab_addr + 0x280;
    let rand_bytes_addr = kab_addr + 0x300;
    let argv_arr = kab_addr + 0x080;
    let envp_arr = kab_addr + 0x0A0;
    let auxv_arr = kab_addr + 0x0E0;

    uc.write_c_string(argv0_str, package_name)?;
    uc.write_c_string(env0_str, "ANDROID_DATA=/data")?;
    let rand_bytes: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01,
        0x02,
    ];
    uc.mem_write(rand_bytes_addr, &rand_bytes)?;

    // argv = [argv0_str, NULL]
    uc.write_word(argv_arr, argv0_str)?;
    uc.write_word(argv_arr + word, 0)?;

    // envp = [env0_str, NULL]
    uc.write_word(envp_arr, env0_str)?;
    uc.write_word(envp_arr + word, 0)?;

    // auxv = [(AT_PAGESZ=6, 4096), (AT_RANDOM=25, rand_bytes_addr), (AT_NULL=0, 0)]
    for (index, field) in [6, 4096, 25, rand_bytes_addr, 0, 0].into_iter().enumerate() {
        uc.write_word(auxv_arr + index as u64 * word, field)?;
    }

    // KernelArgumentBlock struct fields
    uc.write_word(kab_addr, 1)?;
    uc.write_word(kab_addr + word, argv_arr)?;
    uc.write_word(kab_addr + 2 * word, envp_arr)?;
    uc.write_word(kab_addr + 3 * word, auxv_arr)?;

    Ok(())
}

fn setup_passwd(uc: &Dynarmic, base: u64) -> Result<()> {
    let word = uc.abi().word_size();
    let name_addr = base + 0x80;
    let dir_addr = base + 0xA0;
    let shell_addr = base + 0xC0;
    uc.write_c_string(name_addr, "u0_a281")?;
    uc.write_c_string(dir_addr, "/data")?;
    uc.write_c_string(shell_addr, "/system/bin/sh")?;
    uc.write_word(base, name_addr)?;
    uc.write_word(base + word, name_addr)?;
    uc.write_u32(base + 2 * word, 10281)?;
    uc.write_u32(base + 2 * word + 4, 10281)?;
    uc.write_word(base + 2 * word + 8, name_addr)?;
    uc.write_word(base + 3 * word + 8, dir_addr)?;
    uc.write_word(base + 4 * word + 8, shell_addr)?;
    Ok(())
}

extern "C" fn svc_callback_trampoline<B: JniBridge>(swi: u32, user_data: *const c_void) {
    let ctx = unsafe { &mut *(user_data as *mut EmuContext<B>) };
    let uc = unsafe { &*ctx.uc_ptr };

    if swi == u32::from(SVC_CALL_RETURN) {
        let _ = uc.reg_write_u64(reg::PC, CALL_RETURN_ADDR);
        let _ = uc.emu_stop();
        return;
    }

    let Ok(imm16) = u16::try_from(swi) else {
        ctx.syscall.stop_reason = Some(format!("Unsupported SVC immediate {swi:#x}"));
        let _ = uc.emu_stop();
        return;
    };

    if imm16 == 0 {
        if ctx.syscall.is_futex(uc) {
            let result = ctx.threads.futex(&ctx.syscall, uc);
            let _ = uc.reg_write_u64(reg::X0, result as u64);
        } else {
            ctx.syscall.handle_syscall(uc);
        }
        return;
    }

    if (JAVAVM_SVC_BASE..JAVAVM_SVC_BASE + 8).contains(&imm16) {
        ctx.jni_context
            .jni
            .handle_javavm_call(uc, imm16 - JAVAVM_SVC_BASE);
        return;
    }

    if (JNIENV_SVC_BASE..JNIENV_SVC_BASE + JNIENV_ENTRIES as u16).contains(&imm16) {
        let JniContext { jni, bridge } = &mut ctx.jni_context;
        jni.handle_jnienv_call(uc, imm16 - JNIENV_SVC_BASE, bridge);
        return;
    }

    if (SVC_LIBC_BASE..=SVC_LIBC_END).contains(&imm16) && ctx.libc.contains_svc(imm16) {
        dispatch_libc_svc(ctx, uc, imm16);
        return;
    }

    if imm16 == SVC_EMU_SIMD {
        let pc = uc.reg_read_u64(reg::PC).unwrap_or(0);
        let insn = ctx
            .patched_simd_insns
            .get(&pc.wrapping_sub(4))
            .or_else(|| ctx.patched_simd_insns.get(&pc))
            .copied();
        if let Some(insn) = insn {
            let _ = uc.emulate_a64_cmhs_cmhi_64(insn);
        }
        return;
    }

    handle_builtin_svc(ctx, uc, imm16);
}

fn handle_builtin_svc<B: JniBridge>(ctx: &mut EmuContext<B>, uc: &Dynarmic, svc_id: u16) {
    let a0 = uc.reg_read_u64(reg::X0).unwrap_or(0);
    let a1 = uc.reg_read_u64(reg::X1).unwrap_or(0);
    let a2 = uc.reg_read_u64(reg::X2).unwrap_or(0);

    match svc_id {
        SVC_DLOPEN => {
            let name = if a0 == 0 {
                String::new()
            } else {
                uc.read_c_string(a0).unwrap_or_default()
            };
            if ctx.debug {
                log::debug!(target: "emu::dl", "dlopen({:?}, 0x{:x})", name, a1);
            }
            let mut handle = 0u64;
            if name.is_empty() {
                handle = 0x1000;
            } else {
                let base_name = Path::new(&name)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| name.clone());
                for (i, m) in ctx.modules.iter().enumerate() {
                    if m.name == base_name || m.path == name {
                        handle = (i as u64) + 1;
                        break;
                    }
                }
            }
            let _ = uc.reg_write_u64(reg::X0, handle);
        }
        SVC_DLSYM => {
            let sym = uc.read_c_string(a1).unwrap_or_default();
            let mut addr = ctx.symbol_overrides.get(&sym).copied().unwrap_or(0);
            if addr == 0 {
                if a0 > 0 && (a0 as usize) <= ctx.modules.len() {
                    addr = ctx.modules[(a0 as usize) - 1]
                        .exports
                        .get(&sym)
                        .copied()
                        .unwrap_or(0);
                } else {
                    for m in &ctx.modules {
                        if let Some(&a) = m.exports.get(&sym) {
                            addr = a;
                            break;
                        }
                    }
                }
            }
            if ctx.debug {
                log::debug!(target: "emu::dl", "dlsym(0x{:x}, {:?}) = 0x{:x}", a0, sym, addr);
            }
            let _ = uc.reg_write_u64(reg::X0, addr);
        }
        SVC_DLCLOSE | SVC_DLERROR | SVC_SET_ABORT_MSG | SVC_POPEN | SVC_PCLOSE | SVC_NOOP_ZERO => {
            let _ = uc.reg_write_u64(reg::X0, 0);
        }
        SVC_DLADDR => {
            // int dladdr(const void *addr, Dl_info *info)
            // Dl_info: { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; }
            let mut found = 0u64;
            for m in &ctx.modules {
                if a0 >= m.base && a0 < m.base + m.size {
                    let fname_ptr = ctx.jni_context.jni.alloc_jni_mem(m.path.len() + 1);
                    let _ = uc.write_c_string(fname_ptr, &m.path);
                    let mut sname_ptr = 0u64;
                    let mut saddr = 0u64;
                    // Binary search closest symbol <= a0
                    let pos = m.sym_by_addr.partition_point(|(sa, _)| *sa <= a0);
                    if pos > 0 {
                        let (sa, ref sn) = m.sym_by_addr[pos - 1];
                        saddr = sa;
                        sname_ptr = ctx.jni_context.jni.alloc_jni_mem(sn.len() + 1);
                        let _ = uc.write_c_string(sname_ptr, sn);
                    }
                    let word = uc.abi().word_size();
                    let _ = uc.write_word(a1, fname_ptr);
                    let _ = uc.write_word(a1 + word, m.base);
                    let _ = uc.write_word(a1 + 2 * word, sname_ptr);
                    let _ = uc.write_word(a1 + 3 * word, saddr);
                    found = 1;
                    break;
                }
            }
            let _ = uc.reg_write_u64(reg::X0, found);
        }
        SVC_DL_ITERATE_PHDR_PREP => {
            // Fill dl_phdr_info entries (stride 64 bytes each) at ctx.dl_scratch_addr
            let base = ctx.dl_scratch_addr;
            let count = ctx.modules.len();
            let word = uc.abi().word_size();
            let mut str_cursor = base + (count as u64) * 64 + 64;
            for (i, m) in ctx.modules.iter().enumerate() {
                let entry = base + (i as u64) * 64;
                let name_ptr = str_cursor;
                let _ = uc.write_c_string(name_ptr, &m.name);
                str_cursor += (m.name.len() as u64 + 16) & !7;
                // struct dl_phdr_info (64-bit):
                // +0x00: dlpi_addr (u64) = load bias (m.base)
                // +0x08: dlpi_name (const char*)
                // +0x10: dlpi_phdr (const Elf64_Phdr*)
                // +0x18: dlpi_phnum (u16)
                let _ = uc.write_word(entry, m.base);
                let _ = uc.write_word(entry + word, name_ptr);
                let _ = uc.write_word(entry + 2 * word, m.phdr_addr);
                let _ = uc.write_u32(entry + 3 * word, m.phnum as u32);
            }
            let _ = uc.reg_write_u64(reg::X0, base);
            let _ = uc.reg_write_u64(reg::X1, count as u64);
        }
        SVC_LOG_PRINT | SVC_LOG_VPRINT | SVC_LOG_WRITE | SVC_LOG_ASSERT => {
            if ctx.debug {
                let tag = uc.read_c_string(a1).unwrap_or_default();
                let msg = uc.read_c_string(a2).unwrap_or_default();
                log::debug!(target: "guest", "[{}] {}", tag, msg);
            }
            let _ = uc.reg_write_u64(reg::X0, 0);
        }
        SVC_PROP_GET => {
            // int __system_property_get(const char *name, char *value)
            let name = uc.read_c_string(a0).unwrap_or_default();
            let val = ctx.sys_props.get(&name).cloned().unwrap_or_default();
            if a1 != 0 {
                let _ = uc.write_c_string(a1, &val);
            }
            if ctx.debug {
                log::debug!(target: "emu::property", "__system_property_get({:?}) = {:?}", name, val);
            }
            let _ = uc.reg_write_u64(reg::X0, val.len() as u64);
        }
        SVC_PROP_FIND => {
            let name = uc.read_c_string(a0).unwrap_or_default();
            if let Some(val) = ctx.sys_props.get(&name).cloned() {
                let h = ctx.next_prop_handle;
                ctx.next_prop_handle += 8;
                ctx.prop_handles.insert(h, (name, val));
                let _ = uc.reg_write_u64(reg::X0, h);
            } else {
                let _ = uc.reg_write_u64(reg::X0, 0);
            }
        }
        SVC_PROP_READ => {
            // int __system_property_read(const prop_info *pi, char *name, char *value)
            if let Some((n, v)) = ctx.prop_handles.get(&a0).cloned() {
                if a1 != 0 {
                    let _ = uc.write_c_string(a1, &n);
                }
                if a2 != 0 {
                    let _ = uc.write_c_string(a2, &v);
                }
                let _ = uc.reg_write_u64(reg::X0, v.len() as u64);
            } else {
                let _ = uc.reg_write_u64(reg::X0, 0);
            }
        }
        SVC_PTHREAD_CREATE | SVC_PTHREAD_JOIN | SVC_PTHREAD_DETACH => {
            let status = match svc_id {
                SVC_PTHREAD_CREATE => ctx.threads.create(uc, &ctx.syscall, a0, a2),
                SVC_PTHREAD_JOIN => ctx.threads.join(uc, a0, a1),
                _ => ctx.threads.detach(uc, a0),
            };
            let _ = uc.reg_write_u64(reg::X0, status as u64);
        }
        SVC_GETPWUID => {
            let _ = uc.reg_write_u64(reg::X0, ctx.passwd_struct_addr);
        }
        SVC_MEMSET => {
            // Native-speed memset(dst=a0, byte=a1, len=a2) -> returns dst
            let dst = a0;
            let byte = (a1 & 0xFF) as u8;
            let len = a2 as usize;
            if len > 0 && !ctx.syscall.host_memset(dst, byte, len) {
                let chunk = [byte; 4096];
                let mut rem = len;
                let mut cur = dst;
                while rem > 0 {
                    let n = rem.min(chunk.len());
                    if uc.mem_write(cur, &chunk[..n]).is_err() {
                        break;
                    }
                    cur += n as u64;
                    rem -= n;
                }
            }
            let _ = uc.reg_write_u64(reg::X0, dst);
        }
        other => {
            if let Some(name) = ctx.unimpl_symbols.get(&other) {
                if ctx.debug {
                    log::debug!(target: "emu::elf", "Called unresolved symbol stub: {} (svc #{})",
                        name, other
                    );
                }
            } else if ctx.debug {
                log::debug!(target: "emu", "Unknown SVC #{}", other);
            }
            let _ = uc.reg_write_u64(reg::X0, 0);
        }
    }
}

extern "C" fn unmapped_mem_callback_trampoline<B: JniBridge>(
    address: u64,
    size: usize,
    value: u64,
    user_data: *const c_void,
) -> bool {
    let ctx = unsafe { &mut *(user_data as *mut EmuContext<B>) };
    let uc = unsafe { &*ctx.uc_ptr };
    let x0 = uc.reg_read_u64(reg::X0).unwrap_or(0);
    let x1 = uc.reg_read_u64(reg::X1).unwrap_or(0);
    let x2 = uc.reg_read_u64(reg::X2).unwrap_or(0);
    let msg = format!(
        "addr=0x{:x} size={} val=0x{:x} x0=0x{:x} x1=0x{:x} x2=0x{:x}",
        address, size, value, x0, x1, x2
    );
    if ctx.debug {
        log::debug!(target: "emu", "{}", msg);
    }
    ctx.last_mem_fault = Some(msg);
    false
}

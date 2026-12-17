use anyhow::{Result, anyhow, bail};
use std::cell::Cell;
use std::os::raw::{c_char, c_int, c_void};
use std::sync::{Mutex, OnceLock};

use super::elf::ArmAbi;

pub type DynarmicEngine = c_void;
pub type SvcCallback = extern "C" fn(swi: u32, user_data: *const c_void);
pub type UnmappedMemCallback =
    extern "C" fn(addr: u64, size: usize, value: u64, user_data: *const c_void) -> bool;

pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const PROT_ALL: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

const DEFAULT_JIT_MB: u64 = 64;
const MONITOR_PROCESSORS: usize = 64;

pub mod reg {
    use std::os::raw::c_int;

    pub const X0: c_int = 0;
    pub const X1: c_int = 1;
    pub const X2: c_int = 2;
    pub const X3: c_int = 3;
    pub const X5: c_int = 5;
    pub const X8: c_int = 8;
    pub const LR: c_int = 30;
    pub const SP: c_int = 31;
    pub const PC: c_int = 32;
    pub const TPIDR_EL0: c_int = 33;
    pub const CPACR_EL1: c_int = 34;
    pub const D0: c_int = 64;

    #[inline]
    pub const fn x(n: usize) -> c_int {
        assert!(n <= 30, "invalid ARM64 X register index");
        n as c_int
    }

    #[inline]
    pub const fn d(n: usize) -> c_int {
        assert!(n <= 7, "invalid ARM64 D register index");
        D0 + n as c_int
    }
}

#[repr(C)]
struct RawContext64 {
    sp: u64,
    pc: u64,
    registers: [u64; 31],
    vectors: [[u64; 2]; 32],
    fpcr: u32,
    fpsr: u32,
    pstate: u32,
    tpidr_el0: u64,
    tpidrro_el0: u64,
}

#[repr(C)]
struct RawContext32 {
    registers: [u32; 16],
    cpsr: u32,
    ext_regs: [u32; 64],
    fpscr: u32,
    tpidrurw: u32,
    tpidruro: u32,
}

// Statically linked against Dynarmic compiled by `dynarmic-sys-mythrax`.
unsafe extern "C" {
    fn dynarmic_init_memory() -> *mut c_void;
    fn dynarmic_init_monitor(processor_count: u32) -> *mut c_void;
    fn dynarmic_init_page_table() -> *mut *mut c_void;
    fn dynarmic_free_page_table(page_table: *mut *mut c_void);

    fn dynarmic_new(
        process_id: u32,
        memory: *mut c_void,
        monitor: *mut c_void,
        page_table: *mut *mut c_void,
        jit_size: u64,
        unsafe_optimizations: bool,
    ) -> *mut c_void;
    fn dynarmic_new_a32(
        process_id: u32,
        memory: *mut c_void,
        monitor: *mut c_void,
        page_table: *mut *mut c_void,
        jit_size: u64,
        unsafe_optimizations: bool,
        coprocessors: *const c_void,
    ) -> *mut c_void;
    fn dynarmic_destroy(dynarmic: *mut c_void);

    fn dynarmic_invalidate_cache_range(dynarmic: *mut c_void, address: u64, size: u64);

    fn dynarmic_set_svc_callback(dynarmic: *mut c_void, cb: SvcCallback, user_data: *const c_void);
    fn dynarmic_set_unmapped_mem_callback(
        dynarmic: *mut c_void,
        cb: UnmappedMemCallback,
        user_data: *const c_void,
    );

    fn dynarmic_mmap(dynarmic: *mut c_void, address: u64, size: u64, perms: c_int) -> c_int;
    fn dynarmic_mem_map_ptr(
        dynarmic: *mut c_void,
        address: u64,
        size: u64,
        perms: c_int,
        ptr: *mut c_void,
    ) -> c_int;
    fn dynarmic_munmap(dynarmic: *mut c_void, address: u64, size: u64) -> c_int;
    fn dynarmic_mem_write(
        dynarmic: *mut c_void,
        address: u64,
        data: *const c_char,
        size: usize,
    ) -> c_int;
    fn dynarmic_mem_read(
        dynarmic: *mut c_void,
        address: u64,
        bytes: *mut c_char,
        size: usize,
    ) -> c_int;

    fn reg_read(dynarmic: *mut c_void, index: u64) -> u64;
    fn reg_write(dynarmic: *mut c_void, index: u64, value: u64) -> c_int;
    fn reg_read_pc(dynarmic: *mut c_void) -> u64;
    fn reg_write_pc(dynarmic: *mut c_void, value: u64) -> c_int;
    fn reg_read_sp(dynarmic: *mut c_void) -> u64;
    fn reg_write_sp(dynarmic: *mut c_void, value: u64) -> c_int;
    fn reg_read_tpidr_el0(dynarmic: *mut c_void) -> u64;
    fn reg_write_tpidr_el0(dynarmic: *mut c_void, value: u64) -> c_int;

    fn reg_read_r(dynarmic: *mut c_void, index: u32) -> u32;
    fn reg_write_r(dynarmic: *mut c_void, index: u32, value: u32) -> c_int;
    fn reg_write_cpsr(dynarmic: *mut c_void, value: u32) -> c_int;
    fn reg_read_c13_c0_3(dynarmic: *mut c_void) -> u32;
    fn reg_write_c13_c0_3(dynarmic: *mut c_void, value: u32) -> c_int;

    fn dynarmic_emu_start_bounded(dynarmic: *mut c_void, pc: u64, ticks: u64) -> c_int;
    fn dynarmic_emu_ticks_remaining(dynarmic: *mut c_void) -> u64;
    fn dynarmic_emu_stop(dynarmic: *mut c_void) -> c_int;
    fn dynarmic_take_exception(dynarmic: *mut c_void, out_pc: *mut u32) -> u32;

    fn dynarmic_context_alloc() -> *mut c_void;
    fn dynarmic_context_free(context: *mut c_void);
    fn dynarmic_context_save(dynarmic: *mut c_void, context: *mut c_void) -> c_int;
    fn dynarmic_context_restore(dynarmic: *mut c_void, context: *mut c_void) -> c_int;

    fn dynarmic_context32_alloc() -> *mut c_void;
    fn dynarmic_context32_free(context: *mut c_void);
    fn dynarmic_context32_save(dynarmic: *mut c_void, context: *mut c_void) -> c_int;
    fn dynarmic_context32_restore(dynarmic: *mut c_void, context: *mut c_void) -> c_int;
}

fn shared_monitor() -> *mut c_void {
    static MONITOR: OnceLock<usize> = OnceLock::new();
    let ptr = *MONITOR.get_or_init(|| {
        let _ = dynarmic_sys::dynarmic_version();
        let monitor = unsafe { dynarmic_init_monitor(MONITOR_PROCESSORS as u32) };
        assert!(!monitor.is_null(), "dynarmic_init_monitor returned NULL");
        monitor as usize
    });
    ptr as *mut c_void
}

struct ProcessorPool {
    in_use: [bool; MONITOR_PROCESSORS],
    next: usize,
}

impl ProcessorPool {
    fn new() -> Self {
        Self {
            in_use: [false; MONITOR_PROCESSORS],
            next: 0,
        }
    }

    fn acquire(&mut self) -> u32 {
        for offset in 0..MONITOR_PROCESSORS {
            let slot = (self.next + offset) % MONITOR_PROCESSORS;
            if !self.in_use[slot] {
                self.in_use[slot] = true;
                self.next = (slot + 1) % MONITOR_PROCESSORS;
                return slot as u32;
            }
        }
        let slot = self.next;
        self.next = (slot + 1) % MONITOR_PROCESSORS;
        slot as u32
    }

    fn release(&mut self, slot: u32) {
        if let Some(entry) = self.in_use.get_mut(slot as usize) {
            *entry = false;
        }
    }
}

fn processor_pool() -> &'static Mutex<ProcessorPool> {
    static POOL: OnceLock<Mutex<ProcessorPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(ProcessorPool::new()))
}

extern "C" fn empty_svc_callback(_: u32, _: *const c_void) {}
extern "C" fn empty_unmapped_callback(_: u64, _: usize, _: u64, _: *const c_void) -> bool {
    false
}

/// Send-safe wrapper around a statically linked Dynarmic JIT instance (ARM32 & ARM64).
pub struct Dynarmic {
    uc: *mut DynarmicEngine,
    page_table: *mut *mut c_void,
    processor_id: u32,
    abi: ArmAbi,
    stopped: Cell<bool>,
}

pub(super) struct CpuContext {
    abi: ArmAbi,
    ptr: *mut c_void,
}

impl Drop for CpuContext {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                match self.abi {
                    ArmAbi::Arm32 => dynarmic_context32_free(self.ptr),
                    ArmAbi::Arm64 => dynarmic_context_free(self.ptr),
                }
            }
        }
    }
}

// Each Dynarmic instance is owned exclusively by one session/worker at a time.
unsafe impl Send for Dynarmic {}

impl Dynarmic {
    pub fn new(abi: ArmAbi) -> Result<Self> {
        let memory = unsafe { dynarmic_init_memory() };
        if memory.is_null() {
            bail!("dynarmic_init_memory returned NULL");
        }
        let page_table = unsafe { dynarmic_init_page_table() };
        if page_table.is_null() {
            bail!("dynarmic_init_page_table returned NULL");
        }
        let monitor = shared_monitor();
        let processor_id = processor_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .acquire();

        let jit_mb = std::env::var("DYNARMIC_JIT_SIZE")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_JIT_MB)
            .clamp(8, 512);
        let jit_bytes = jit_mb * 1024 * 1024;

        let uc = unsafe {
            match abi {
                ArmAbi::Arm32 => dynarmic_new_a32(
                    processor_id,
                    memory,
                    monitor,
                    page_table,
                    jit_bytes,
                    true,
                    std::ptr::null(),
                ),
                ArmAbi::Arm64 => {
                    dynarmic_new(processor_id, memory, monitor, page_table, jit_bytes, true)
                }
            }
        };
        if uc.is_null() {
            unsafe { dynarmic_free_page_table(page_table) };
            processor_pool()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .release(processor_id);
            bail!("dynarmic_new({abi:?}) returned NULL");
        }

        if abi == ArmAbi::Arm32 {
            // User mode, ARM state
            unsafe { reg_write_cpsr(uc, 0x0000_0010) };
        }

        Ok(Self {
            uc,
            page_table,
            processor_id,
            abi,
            stopped: Cell::new(false),
        })
    }

    pub(crate) fn abi(&self) -> ArmAbi {
        self.abi
    }

    pub(crate) fn read_word(&self, address: u64) -> Result<u64> {
        match self.abi {
            ArmAbi::Arm32 => self.read_u32(address).map(u64::from),
            ArmAbi::Arm64 => self.read_u64(address),
        }
    }

    pub(crate) fn write_word(&self, address: u64, value: u64) -> Result<()> {
        match self.abi {
            ArmAbi::Arm32 => self.write_u32(address, value as u32),
            ArmAbi::Arm64 => self.write_u64(address, value),
        }
    }

    pub(super) fn resume_address(&self) -> Result<u64> {
        // dynarmic's reg_read_pc already sets bit 0 when ARM32 CPSR.T is set.
        Ok(unsafe { reg_read_pc(self.uc) })
    }

    pub fn invalidate_cache_range(&self, address: u64, size: usize) {
        if size > 0 {
            unsafe { dynarmic_invalidate_cache_range(self.uc, address, size as u64) };
        }
    }

    pub fn mem_map(&self, address: u64, size: usize, perms: u32) -> Result<()> {
        let rc = unsafe { dynarmic_mmap(self.uc, address, size as u64, perms as c_int) };
        if rc != 0 {
            bail!(
                "dynarmic_mmap(0x{:x}, 0x{:x}, {}) failed: code {}",
                address,
                size,
                perms,
                rc
            );
        }
        Ok(())
    }

    pub unsafe fn mem_map_ptr(
        &self,
        address: u64,
        size: usize,
        perms: u32,
        ptr: *mut c_void,
    ) -> Result<()> {
        let rc =
            unsafe { dynarmic_mem_map_ptr(self.uc, address, size as u64, perms as c_int, ptr) };
        if rc != 0 {
            bail!(
                "dynarmic_mem_map_ptr(0x{:x}, 0x{:x}) failed: code {}",
                address,
                size,
                rc
            );
        }
        Ok(())
    }

    pub fn mem_unmap(&self, address: u64, size: usize) -> Result<()> {
        let rc = unsafe { dynarmic_munmap(self.uc, address, size as u64) };
        if rc != 0 {
            bail!(
                "dynarmic_munmap(0x{:x}, 0x{:x}) failed: code {}",
                address,
                size,
                rc
            );
        }
        Ok(())
    }

    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let rc = unsafe { dynarmic_mem_read(self.uc, address, buf.as_mut_ptr().cast(), buf.len()) };
        if rc != 0 {
            bail!(
                "dynarmic_mem_read(0x{:x}, {}) failed: code {}",
                address,
                buf.len(),
                rc
            );
        }
        Ok(())
    }

    pub fn mem_read_vec(&self, address: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        self.mem_read(address, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_write(&self, address: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let rc = unsafe { dynarmic_mem_write(self.uc, address, data.as_ptr().cast(), data.len()) };
        if rc != 0 {
            bail!(
                "dynarmic_mem_write(0x{:x}, {}) failed: code {}",
                address,
                data.len(),
                rc
            );
        }
        Ok(())
    }

    #[inline]
    pub fn read_u32(&self, address: u64) -> Result<u32> {
        let mut b = [0u8; 4];
        self.mem_read(address, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    #[inline]
    pub fn write_u32(&self, address: u64, val: u32) -> Result<()> {
        self.mem_write(address, &val.to_le_bytes())
    }

    #[inline]
    pub fn read_u64(&self, address: u64) -> Result<u64> {
        let mut b = [0u8; 8];
        self.mem_read(address, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    #[inline]
    pub fn write_u64(&self, address: u64, val: u64) -> Result<()> {
        self.mem_write(address, &val.to_le_bytes())
    }

    pub fn read_c_string(&self, address: u64) -> Result<String> {
        if address == 0 {
            return Ok(String::new());
        }
        let mut out = Vec::with_capacity(64);
        let mut addr = address;
        let mut chunk = [0u8; 64];
        loop {
            let to_page_end = (0x1000 - (addr & 0xFFF)) as usize;
            let n = to_page_end.min(chunk.len());
            self.mem_read(addr, &mut chunk[..n])?;
            if let Some(pos) = chunk[..n].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..pos]);
                break;
            }
            out.extend_from_slice(&chunk[..n]);
            addr += n as u64;
            if out.len() > 1024 * 1024 {
                bail!("C string at 0x{:x} exceeded 1MB without NUL", address);
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub fn write_c_string(&self, address: u64, s: &str) -> Result<()> {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        self.mem_write(address, &bytes)
    }

    #[inline]
    pub fn reg_read_u64(&self, regid: c_int) -> Result<u64> {
        unsafe {
            match self.abi {
                ArmAbi::Arm64 => match regid {
                    0..=30 => Ok(reg_read(self.uc, regid as u64)),
                    reg::SP => Ok(reg_read_sp(self.uc)),
                    reg::PC => Ok(reg_read_pc(self.uc)),
                    reg::TPIDR_EL0 => Ok(reg_read_tpidr_el0(self.uc)),
                    reg::CPACR_EL1 => Ok(0x3 << 20),
                    id if (reg::D0..=reg::d(7)).contains(&id) => {
                        let idx = (id - reg::D0) as usize;
                        let mut ctx = std::mem::zeroed::<RawContext64>();
                        if dynarmic_context_save(self.uc, (&mut ctx as *mut RawContext64).cast())
                            != 0
                        {
                            bail!("dynarmic_context_save failed reading D{idx}");
                        }
                        Ok(ctx.vectors[idx][0])
                    }
                    _ => bail!("Unsupported ARM64 register {regid}"),
                },
                ArmAbi::Arm32 => match regid {
                    0..=12 => Ok(u64::from(reg_read_r(self.uc, regid as u32))),
                    reg::LR => Ok(u64::from(reg_read_r(self.uc, 14))),
                    reg::SP => Ok(u64::from(reg_read_r(self.uc, 13))),
                    reg::PC => Ok(reg_read_pc(self.uc) & !1),
                    reg::TPIDR_EL0 => Ok(u64::from(reg_read_c13_c0_3(self.uc))),
                    id if (reg::D0..=reg::d(7)).contains(&id) => {
                        let idx = (id - reg::D0) as usize;
                        let mut ctx = std::mem::zeroed::<RawContext32>();
                        if dynarmic_context32_save(self.uc, (&mut ctx as *mut RawContext32).cast())
                            != 0
                        {
                            bail!("dynarmic_context32_save failed reading D{idx}");
                        }
                        let lo = u64::from(ctx.ext_regs[idx * 2]);
                        let hi = u64::from(ctx.ext_regs[idx * 2 + 1]);
                        Ok(lo | (hi << 32))
                    }
                    _ => bail!("Register {regid} has no ARM32 equivalent"),
                },
            }
        }
    }

    /// Emulate AArch64 64-bit unsigned SIMD comparisons (`CMHS`/`CMHI` `.2d` and scalar `d`),
    /// which translate to `IR::Opcode::VectorMaxU64` (unimplemented in Dynarmic's ARM64 backend).
    pub fn emulate_a64_cmhs_cmhi_64(&self, insn: u32) -> Result<()> {
        if self.abi != ArmAbi::Arm64 {
            bail!("emulate_a64_cmhs_cmhi_64 called on non-ARM64 instance");
        }
        let rd = (insn & 0x1f) as usize;
        let rn = ((insn >> 5) & 0x1f) as usize;
        let rm = ((insn >> 16) & 0x1f) as usize;
        let is_hi = (insn & 0x0800) == 0;
        let is_scalar = (insn & 0x1000_0000) != 0;

        unsafe {
            let mut ctx = std::mem::zeroed::<RawContext64>();
            if dynarmic_context_save(self.uc, (&mut ctx as *mut RawContext64).cast()) != 0 {
                bail!("dynarmic_context_save failed in emulate_a64_cmhs_cmhi_64");
            }
            let a = ctx.vectors[rn];
            let b = ctx.vectors[rm];
            let cmp = |x: u64, y: u64| {
                let cond = if is_hi { x > y } else { x >= y };
                if cond { u64::MAX } else { 0 }
            };
            let lo = cmp(a[0], b[0]);
            let hi = if is_scalar { 0 } else { cmp(a[1], b[1]) };
            ctx.vectors[rd] = [lo, hi];
            if dynarmic_context_restore(self.uc, (&mut ctx as *mut RawContext64).cast()) != 0 {
                bail!("dynarmic_context_restore failed in emulate_a64_cmhs_cmhi_64");
            }
        }
        Ok(())
    }

    #[inline]
    pub fn reg_write_u64(&self, regid: c_int, val: u64) -> Result<()> {
        unsafe {
            match self.abi {
                ArmAbi::Arm64 => match regid {
                    0..=30 => {
                        reg_write(self.uc, regid as u64, val);
                        Ok(())
                    }
                    reg::SP => {
                        reg_write_sp(self.uc, val);
                        Ok(())
                    }
                    reg::PC => {
                        reg_write_pc(self.uc, val);
                        Ok(())
                    }
                    reg::TPIDR_EL0 => {
                        reg_write_tpidr_el0(self.uc, val);
                        Ok(())
                    }
                    reg::CPACR_EL1 => Ok(()),
                    id if (reg::D0..=reg::d(7)).contains(&id) => {
                        let idx = (id - reg::D0) as usize;
                        let mut ctx = std::mem::zeroed::<RawContext64>();
                        if dynarmic_context_save(self.uc, (&mut ctx as *mut RawContext64).cast())
                            != 0
                        {
                            bail!("dynarmic_context_save failed writing D{idx}");
                        }
                        ctx.vectors[idx][0] = val;
                        ctx.vectors[idx][1] = 0;
                        if dynarmic_context_restore(self.uc, (&mut ctx as *mut RawContext64).cast())
                            != 0
                        {
                            bail!("dynarmic_context_restore failed writing D{idx}");
                        }
                        Ok(())
                    }
                    _ => bail!("Unsupported ARM64 register {regid}"),
                },
                ArmAbi::Arm32 => match regid {
                    0..=12 => {
                        reg_write_r(self.uc, regid as u32, val as u32);
                        Ok(())
                    }
                    reg::LR => {
                        reg_write_r(self.uc, 14, val as u32);
                        Ok(())
                    }
                    reg::SP => {
                        reg_write_r(self.uc, 13, val as u32);
                        Ok(())
                    }
                    reg::PC => {
                        reg_write_pc(self.uc, val);
                        Ok(())
                    }
                    reg::TPIDR_EL0 => {
                        reg_write_c13_c0_3(self.uc, val as u32);
                        Ok(())
                    }
                    id if (reg::D0..=reg::d(7)).contains(&id) => {
                        let idx = (id - reg::D0) as usize;
                        let mut ctx = std::mem::zeroed::<RawContext32>();
                        if dynarmic_context32_save(self.uc, (&mut ctx as *mut RawContext32).cast())
                            != 0
                        {
                            bail!("dynarmic_context32_save failed writing D{idx}");
                        }
                        ctx.ext_regs[idx * 2] = val as u32;
                        ctx.ext_regs[idx * 2 + 1] = (val >> 32) as u32;
                        if dynarmic_context32_restore(
                            self.uc,
                            (&mut ctx as *mut RawContext32).cast(),
                        ) != 0
                        {
                            bail!("dynarmic_context32_restore failed writing D{idx}");
                        }
                        Ok(())
                    }
                    _ => bail!("Register {regid} has no ARM32 equivalent"),
                },
            }
        }
    }

    pub fn emu_start(&self, begin: u64, _until: u64, _timeout: u64, count: usize) -> Result<()> {
        const UNBOUNDED_TICKS: u64 = 0x100_0000_0000;
        let bounded = count > 0;
        let mut remaining = if bounded {
            count as u64
        } else {
            UNBOUNDED_TICKS
        };
        let mut cur_pc = begin;
        loop {
            self.stopped.set(false);
            let before = remaining;
            let rc = unsafe { dynarmic_emu_start_bounded(self.uc, cur_pc, remaining.max(1)) };
            if rc != 0 {
                return Err(anyhow!(
                    "dynarmic_emu_start(0x{:x}) failed: code {}",
                    cur_pc,
                    rc
                ));
            }
            if self.abi == ArmAbi::Arm32 {
                let mut exc_pc: u32 = 0;
                let exc = unsafe { dynarmic_take_exception(self.uc, &mut exc_pc) };
                if exc != 0 {
                    return Err(anyhow!(
                        "ARM32 guest exception code={} at PC=0x{:x}",
                        exc,
                        exc_pc
                    ));
                }
            }
            if self.stopped.get() {
                return Ok(());
            }
            let after = unsafe { dynarmic_emu_ticks_remaining(self.uc) };
            if bounded && after == 0 {
                return Ok(());
            }
            let next_pc = unsafe { reg_read_pc(self.uc) };
            // Dynarmic halts with CacheInvalidation when guest code executes `IC IVAU` / `IC IALLU`
            // (e.g., libQSec.so self-unpacking stub). Resume cleanly while instructions are making progress.
            let is_ic_after = self.abi == ArmAbi::Arm64
                && next_pc >= 4
                && self
                    .read_u32(next_pc - 4)
                    .is_ok_and(|insn| (insn & 0xFFF8_F800) == 0xD508_7000);
            if after < before && (next_pc != cur_pc || is_ic_after) {
                cur_pc = next_pc;
                remaining = if bounded { after } else { UNBOUNDED_TICKS };
                continue;
            }
            return Ok(());
        }
    }

    pub fn emu_stop(&self) -> Result<()> {
        self.stopped.set(true);
        let rc = unsafe { dynarmic_emu_stop(self.uc) };
        if rc != 0 {
            bail!("dynarmic_emu_stop failed: code {}", rc);
        }
        Ok(())
    }

    pub unsafe fn set_svc_callback(&mut self, callback: SvcCallback, user_data: *const c_void) {
        unsafe { dynarmic_set_svc_callback(self.uc, callback, user_data) };
    }

    pub unsafe fn set_unmapped_mem_callback(
        &mut self,
        callback: UnmappedMemCallback,
        user_data: *const c_void,
    ) {
        unsafe { dynarmic_set_unmapped_mem_callback(self.uc, callback, user_data) };
    }

    pub(super) fn save_context(&self) -> Result<CpuContext> {
        let ptr = unsafe {
            match self.abi {
                ArmAbi::Arm32 => dynarmic_context32_alloc(),
                ArmAbi::Arm64 => dynarmic_context_alloc(),
            }
        };
        if ptr.is_null() {
            bail!("dynarmic context alloc returned NULL");
        }
        let ctx = CpuContext { abi: self.abi, ptr };
        self.context_save(&ctx)?;
        Ok(ctx)
    }

    pub(super) fn context_save(&self, ctx: &CpuContext) -> Result<()> {
        let rc = unsafe {
            match self.abi {
                ArmAbi::Arm32 => dynarmic_context32_save(self.uc, ctx.ptr),
                ArmAbi::Arm64 => dynarmic_context_save(self.uc, ctx.ptr),
            }
        };
        if rc != 0 {
            bail!("dynarmic context save failed: code {}", rc);
        }
        Ok(())
    }

    pub(super) fn context_restore(&self, ctx: &CpuContext) -> Result<()> {
        let rc = unsafe {
            match self.abi {
                ArmAbi::Arm32 => dynarmic_context32_restore(self.uc, ctx.ptr),
                ArmAbi::Arm64 => dynarmic_context_restore(self.uc, ctx.ptr),
            }
        };
        if rc != 0 {
            bail!("dynarmic context restore failed: code {}", rc);
        }
        Ok(())
    }
}

impl Drop for Dynarmic {
    fn drop(&mut self) {
        unsafe {
            if !self.uc.is_null() {
                dynarmic_set_svc_callback(self.uc, empty_svc_callback, std::ptr::null());
                dynarmic_set_unmapped_mem_callback(
                    self.uc,
                    empty_unmapped_callback,
                    std::ptr::null(),
                );
                dynarmic_destroy(self.uc);
                self.uc = std::ptr::null_mut();
            }
            if !self.page_table.is_null() {
                dynarmic_free_page_table(self.page_table);
                self.page_table = std::ptr::null_mut();
            }
        }
        processor_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(self.processor_id);
    }
}

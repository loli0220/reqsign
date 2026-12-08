#![allow(dead_code, non_camel_case_types)]

use anyhow::{anyhow, bail, Result};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_uint, c_void};
use unicorn_engine::unicorn_const::{Arch, HookType, Mode, Prot, uc_error};
use unicorn_engine::RegisterARM64;

pub type uc_engine = c_void;
pub type uc_context = c_void;
pub type uc_hook = usize;

pub const UC_PROT_NONE: u32 = Prot::NONE.0;
pub const UC_PROT_READ: u32 = Prot::READ.0;
pub const UC_PROT_WRITE: u32 = Prot::WRITE.0;
pub const UC_PROT_EXEC: u32 = Prot::EXEC.0;
pub const UC_PROT_ALL: u32 = Prot::ALL.0;

pub const UC_HOOK_INTR: c_int = HookType::INTR.0 as c_int;
pub const UC_HOOK_CODE: c_int = HookType::CODE.0 as c_int;
pub const UC_HOOK_MEM_INVALID: c_int = HookType::MEM_INVALID.0 as c_int;

pub mod reg {
    use std::os::raw::c_int;
    use unicorn_engine::RegisterARM64;

    pub const X29: c_int = RegisterARM64::X29 as c_int;
    pub const FP: c_int = RegisterARM64::FP as c_int;
    pub const X30: c_int = RegisterARM64::X30 as c_int;
    pub const LR: c_int = RegisterARM64::LR as c_int;
    pub const NZCV: c_int = RegisterARM64::NZCV as c_int;
    pub const SP: c_int = RegisterARM64::SP as c_int;
    pub const D0: c_int = RegisterARM64::D0 as c_int;
    pub const X0: c_int = RegisterARM64::X0 as c_int;
    pub const X1: c_int = RegisterARM64::X1 as c_int;
    pub const X2: c_int = RegisterARM64::X2 as c_int;
    pub const X3: c_int = RegisterARM64::X3 as c_int;
    pub const X4: c_int = RegisterARM64::X4 as c_int;
    pub const X5: c_int = RegisterARM64::X5 as c_int;
    pub const X6: c_int = RegisterARM64::X6 as c_int;
    pub const X7: c_int = RegisterARM64::X7 as c_int;
    pub const X8: c_int = RegisterARM64::X8 as c_int;
    pub const PC: c_int = RegisterARM64::PC as c_int;
    pub const CPACR_EL1: c_int = RegisterARM64::CPACR_EL1 as c_int;
    pub const TPIDR_EL0: c_int = RegisterARM64::TPIDR_EL0 as c_int;

    #[inline]
    pub const fn x(n: usize) -> c_int {
        match n {
            0 => RegisterARM64::X0 as c_int,
            1 => RegisterARM64::X1 as c_int,
            2 => RegisterARM64::X2 as c_int,
            3 => RegisterARM64::X3 as c_int,
            4 => RegisterARM64::X4 as c_int,
            5 => RegisterARM64::X5 as c_int,
            6 => RegisterARM64::X6 as c_int,
            7 => RegisterARM64::X7 as c_int,
            8 => RegisterARM64::X8 as c_int,
            9 => RegisterARM64::X9 as c_int,
            10 => RegisterARM64::X10 as c_int,
            11 => RegisterARM64::X11 as c_int,
            12 => RegisterARM64::X12 as c_int,
            13 => RegisterARM64::X13 as c_int,
            14 => RegisterARM64::X14 as c_int,
            15 => RegisterARM64::X15 as c_int,
            16 => RegisterARM64::X16 as c_int,
            17 => RegisterARM64::X17 as c_int,
            18 => RegisterARM64::X18 as c_int,
            19 => RegisterARM64::X19 as c_int,
            20 => RegisterARM64::X20 as c_int,
            21 => RegisterARM64::X21 as c_int,
            22 => RegisterARM64::X22 as c_int,
            23 => RegisterARM64::X23 as c_int,
            24 => RegisterARM64::X24 as c_int,
            25 => RegisterARM64::X25 as c_int,
            26 => RegisterARM64::X26 as c_int,
            27 => RegisterARM64::X27 as c_int,
            28 => RegisterARM64::X28 as c_int,
            29 => RegisterARM64::X29 as c_int,
            30 => RegisterARM64::X30 as c_int,
            _ => panic!("invalid ARM64 X register index"),
        }
    }

    #[inline]
    pub const fn d(n: usize) -> c_int {
        match n {
            0 => RegisterARM64::D0 as c_int,
            1 => RegisterARM64::D1 as c_int,
            2 => RegisterARM64::D2 as c_int,
            3 => RegisterARM64::D3 as c_int,
            4 => RegisterARM64::D4 as c_int,
            5 => RegisterARM64::D5 as c_int,
            6 => RegisterARM64::D6 as c_int,
            7 => RegisterARM64::D7 as c_int,
            _ => panic!("invalid ARM64 D register index"),
        }
    }
}

// Statically linked against Unicorn 2 compiled by the `unicorn-engine` crate
unsafe extern "C" {
    fn uc_version(major: *mut c_uint, minor: *mut c_uint) -> c_uint;
    fn uc_strerror(err: uc_error) -> *const c_char;
    fn uc_open(arch: Arch, mode: Mode, uc: *mut *mut uc_engine) -> uc_error;
    fn uc_close(uc: *mut uc_engine) -> uc_error;
    fn uc_emu_start(
        uc: *mut uc_engine,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
    ) -> uc_error;
    fn uc_emu_stop(uc: *mut uc_engine) -> uc_error;
    fn uc_mem_map(uc: *mut uc_engine, address: u64, size: usize, perms: u32) -> uc_error;
    fn uc_mem_map_ptr(
        uc: *mut uc_engine,
        address: u64,
        size: usize,
        perms: u32,
        ptr: *mut c_void,
    ) -> uc_error;
    fn uc_mem_unmap(uc: *mut uc_engine, address: u64, size: usize) -> uc_error;
    fn uc_mem_protect(uc: *mut uc_engine, address: u64, size: usize, perms: u32) -> uc_error;
    fn uc_mem_read(uc: *mut uc_engine, address: u64, bytes: *mut c_void, size: usize) -> uc_error;
    fn uc_mem_write(
        uc: *mut uc_engine,
        address: u64,
        bytes: *const c_void,
        size: usize,
    ) -> uc_error;
    fn uc_reg_read(uc: *mut uc_engine, regid: c_int, value: *mut c_void) -> uc_error;
    fn uc_reg_write(uc: *mut uc_engine, regid: c_int, value: *const c_void) -> uc_error;
    fn uc_hook_add(
        uc: *mut uc_engine,
        hh: *mut uc_hook,
        hook_type: c_int,
        callback: *mut c_void,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
        ...
    ) -> uc_error;
    fn uc_hook_del(uc: *mut uc_engine, hh: uc_hook) -> uc_error;
    fn uc_context_alloc(uc: *mut uc_engine, ctx: *mut *mut uc_context) -> uc_error;
    fn uc_context_save(uc: *mut uc_engine, ctx: *mut uc_context) -> uc_error;
    fn uc_context_restore(uc: *mut uc_engine, ctx: *mut uc_context) -> uc_error;
    fn uc_context_free(ctx: *mut uc_context) -> uc_error;
}

/// Send-safe wrapper around a statically linked Unicorn 2 ARM64 engine instance.
pub struct Unicorn {
    uc: *mut uc_engine,
    hooks: Vec<uc_hook>,
}

pub(super) struct CpuContext(*mut uc_context);

impl Drop for CpuContext {
    fn drop(&mut self) {
        unsafe { uc_context_free(self.0) };
    }
}

// Each Unicorn instance is owned exclusively by one session/worker at a time.
unsafe impl Send for Unicorn {}

impl Unicorn {
    pub fn new_arm64() -> Result<Self> {
        // Ensure unicorn-engine crate linkage is preserved
        let _ = RegisterARM64::PC;
        let mut uc: *mut uc_engine = std::ptr::null_mut();
        let err = unsafe { uc_open(Arch::ARM64, Mode::LITTLE_ENDIAN, &mut uc) };
        if err != uc_error::OK || uc.is_null() {
            bail!("uc_open(ARM64) failed: {}", strerror(err));
        }
        let instance = Self {
            uc,
            hooks: Vec::new(),
        };
        // Enable FP/SIMD (NEON) in CPACR_EL1: FPEN = 0b11 (bits 20..21)
        let mut cpacr = instance.reg_read_u64(reg::CPACR_EL1).unwrap_or(0);
        cpacr |= 0x3 << 20;
        instance.reg_write_u64(reg::CPACR_EL1, cpacr)?;
        Ok(instance)
    }

    pub fn raw(&self) -> *mut uc_engine {
        self.uc
    }

    pub fn version(&self) -> (u32, u32) {
        let mut major = 0u32;
        let mut minor = 0u32;
        unsafe {
            uc_version(&mut major, &mut minor);
        }
        (major, minor)
    }

    fn check(&self, err: uc_error, op: &str) -> Result<()> {
        if err == uc_error::OK {
            Ok(())
        } else {
            Err(anyhow!("{} failed: {} ({:?})", op, strerror(err), err))
        }
    }

    pub fn mem_map(&self, address: u64, size: usize, perms: u32) -> Result<()> {
        let err = unsafe { uc_mem_map(self.uc, address, size, perms) };
        self.check(err, &format!("uc_mem_map(0x{:x}, 0x{:x})", address, size))
    }

    pub unsafe fn mem_map_ptr(
        &self,
        address: u64,
        size: usize,
        perms: u32,
        ptr: *mut c_void,
    ) -> Result<()> {
        let err = unsafe { uc_mem_map_ptr(self.uc, address, size, perms, ptr) };
        self.check(
            err,
            &format!("uc_mem_map_ptr(0x{:x}, 0x{:x})", address, size),
        )
    }

    pub fn mem_unmap(&self, address: u64, size: usize) -> Result<()> {
        let err = unsafe { uc_mem_unmap(self.uc, address, size) };
        self.check(err, &format!("uc_mem_unmap(0x{:x}, 0x{:x})", address, size))
    }

    pub fn mem_protect(&self, address: u64, size: usize, perms: u32) -> Result<()> {
        let err = unsafe { uc_mem_protect(self.uc, address, size, perms) };
        self.check(
            err,
            &format!("uc_mem_protect(0x{:x}, 0x{:x})", address, size),
        )
    }

    pub fn mem_read(&self, address: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let err = unsafe { uc_mem_read(self.uc, address, buf.as_mut_ptr().cast(), buf.len()) };
        self.check(err, &format!("uc_mem_read(0x{:x}, {})", address, buf.len()))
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
        let err = unsafe { uc_mem_write(self.uc, address, data.as_ptr().cast(), data.len()) };
        self.check(
            err,
            &format!("uc_mem_write(0x{:x}, {})", address, data.len()),
        )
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
        let mut val: u64 = 0;
        let err = unsafe { uc_reg_read(self.uc, regid, (&mut val as *mut u64).cast()) };
        self.check(err, &format!("uc_reg_read({})", regid))?;
        Ok(val)
    }

    #[inline]
    pub fn reg_write_u64(&self, regid: c_int, val: u64) -> Result<()> {
        let err = unsafe { uc_reg_write(self.uc, regid, (&val as *const u64).cast()) };
        self.check(err, &format!("uc_reg_write({})", regid))
    }

    #[inline]
    pub fn reg_read_u128(&self, regid: c_int) -> Result<u128> {
        let mut val: u128 = 0;
        let err = unsafe { uc_reg_read(self.uc, regid, (&mut val as *mut u128).cast()) };
        self.check(err, &format!("uc_reg_read_u128({})", regid))?;
        Ok(val)
    }

    #[inline]
    pub fn reg_write_u128(&self, regid: c_int, val: u128) -> Result<()> {
        let err = unsafe { uc_reg_write(self.uc, regid, (&val as *const u128).cast()) };
        self.check(err, &format!("uc_reg_write_u128({})", regid))
    }

    pub fn emu_start(&self, begin: u64, until: u64, timeout: u64, count: usize) -> Result<()> {
        let err = unsafe { uc_emu_start(self.uc, begin, until, timeout, count) };
        self.check(err, &format!("uc_emu_start(0x{:x}..0x{:x})", begin, until))
    }

    pub fn emu_stop(&self) -> Result<()> {
        let err = unsafe { uc_emu_stop(self.uc) };
        self.check(err, "uc_emu_stop")
    }

    pub unsafe fn add_hook(
        &mut self,
        hook_type: c_int,
        callback: *mut c_void,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<uc_hook> {
        let mut hh: uc_hook = 0;
        let err = unsafe { uc_hook_add(self.uc, &mut hh, hook_type, callback, user_data, begin, end) };
        self.check(err, "uc_hook_add")?;
        self.hooks.push(hh);
        Ok(hh)
    }

    pub(super) fn save_context(&self) -> Result<CpuContext> {
        let mut ctx: *mut uc_context = std::ptr::null_mut();
        let err = unsafe { uc_context_alloc(self.uc, &mut ctx) };
        self.check(err, "uc_context_alloc")?;
        let ctx = CpuContext(ctx);
        self.context_save(&ctx)?;
        Ok(ctx)
    }

    pub(super) fn context_save(&self, ctx: &CpuContext) -> Result<()> {
        let err = unsafe { uc_context_save(self.uc, ctx.0) };
        self.check(err, "uc_context_save")
    }

    pub(super) fn context_restore(&self, ctx: &CpuContext) -> Result<()> {
        let err = unsafe { uc_context_restore(self.uc, ctx.0) };
        self.check(err, "uc_context_restore")
    }

}

impl Drop for Unicorn {
    fn drop(&mut self) {
        unsafe {
            for hh in self.hooks.drain(..) {
                let _ = uc_hook_del(self.uc, hh);
            }
            if !self.uc.is_null() {
                let _ = uc_close(self.uc);
                self.uc = std::ptr::null_mut();
            }
        }
    }
}

fn strerror(err: uc_error) -> String {
    unsafe {
        let p = uc_strerror(err);
        if p.is_null() {
            format!("{:?}", err)
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

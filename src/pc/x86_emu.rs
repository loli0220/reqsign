use anyhow::{Result, anyhow, bail};
use std::collections::HashMap;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use unicorn_engine::RegisterX86;
use unicorn_engine::unicorn_const::{Arch, HookType, Mode, Prot, uc_error};

pub type UcHandle = *mut c_void;
pub type UcHook = usize;

#[allow(dead_code)]
pub const UC_PROT_READ: u32 = Prot::READ.0;
#[allow(dead_code)]
pub const UC_PROT_WRITE: u32 = Prot::WRITE.0;
#[allow(dead_code)]
pub const UC_PROT_EXEC: u32 = Prot::EXEC.0;
#[allow(dead_code)]
pub const UC_PROT_ALL: u32 = Prot::ALL.0;

pub const UC_HOOK_INTR: c_int = HookType::INTR.0 as c_int;
pub const UC_HOOK_MEM_INVALID: c_int = HookType::MEM_INVALID.0 as c_int;

#[allow(dead_code)]
pub mod reg {
    use std::os::raw::c_int;
    use unicorn_engine::RegisterX86;

    pub const RAX: c_int = RegisterX86::RAX as c_int;
    pub const RBX: c_int = RegisterX86::RBX as c_int;
    pub const RCX: c_int = RegisterX86::RCX as c_int;
    pub const RDX: c_int = RegisterX86::RDX as c_int;
    pub const RSI: c_int = RegisterX86::RSI as c_int;
    pub const RDI: c_int = RegisterX86::RDI as c_int;
    pub const RBP: c_int = RegisterX86::RBP as c_int;
    pub const RSP: c_int = RegisterX86::RSP as c_int;
    pub const R8: c_int = RegisterX86::R8 as c_int;
    pub const R9: c_int = RegisterX86::R9 as c_int;
    pub const R10: c_int = RegisterX86::R10 as c_int;
    pub const R11: c_int = RegisterX86::R11 as c_int;
    pub const R12: c_int = RegisterX86::R12 as c_int;
    pub const R13: c_int = RegisterX86::R13 as c_int;
    pub const R14: c_int = RegisterX86::R14 as c_int;
    pub const R15: c_int = RegisterX86::R15 as c_int;
    pub const RIP: c_int = RegisterX86::RIP as c_int;
    pub const EFLAGS: c_int = RegisterX86::EFLAGS as c_int;
    pub const FS_BASE: c_int = RegisterX86::FS_BASE as c_int;
    pub const GS_BASE: c_int = RegisterX86::GS_BASE as c_int;
    pub const XMM0: c_int = RegisterX86::XMM0 as c_int;
}

unsafe extern "C" {
    fn uc_strerror(err: uc_error) -> *const c_char;
    fn uc_open(arch: Arch, mode: Mode, uc: *mut UcHandle) -> uc_error;
    fn uc_close(uc: UcHandle) -> uc_error;
    fn uc_emu_start(
        uc: UcHandle,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
    ) -> uc_error;
    fn uc_emu_stop(uc: UcHandle) -> uc_error;
    fn uc_mem_map(uc: UcHandle, address: u64, size: usize, perms: u32) -> uc_error;
    fn uc_mem_map_ptr(
        uc: UcHandle,
        address: u64,
        size: usize,
        perms: u32,
        ptr: *mut c_void,
    ) -> uc_error;
    fn uc_mem_read(uc: UcHandle, address: u64, bytes: *mut c_void, size: usize) -> uc_error;
    fn uc_mem_write(uc: UcHandle, address: u64, bytes: *const c_void, size: usize) -> uc_error;
    fn uc_reg_read(uc: UcHandle, regid: c_int, value: *mut c_void) -> uc_error;
    fn uc_reg_write(uc: UcHandle, regid: c_int, value: *const c_void) -> uc_error;
    fn uc_hook_add(
        uc: UcHandle,
        hh: *mut UcHook,
        hook_type: c_int,
        callback: *mut c_void,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
        ...
    ) -> uc_error;
    fn uc_hook_del(uc: UcHandle, hh: UcHook) -> uc_error;
}

fn check_uc(err: uc_error, ctx: &str) -> Result<()> {
    if err == uc_error::OK {
        Ok(())
    } else {
        let msg = unsafe {
            let p = uc_strerror(err);
            if p.is_null() {
                format!("{err:?}")
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        bail!("Unicorn x86_64 error in {ctx}: {msg} ({err:?})")
    }
}

/// Page-aligned host memory allocation backed by anonymous mmap so we can populate
/// large binaries directly in Rust and zero-copy map them into Unicorn.
pub struct HostMmap {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for HostMmap {}

impl HostMmap {
    pub fn new(len: usize) -> Result<Self> {
        let aligned = align_up(len.max(0x1000), 0x1000);
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                aligned,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            bail!("mmap({aligned}) failed: {}", std::io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len: aligned,
        })
    }

    /// Map a page-aligned range of a file with copy-on-write (`MAP_PRIVATE`) so large
    /// binaries (e.g. 650 MB iOS Mach-O executables) are demand-paged without copying into RAM.
    pub fn from_file_range(file: &std::fs::File, offset: u64, len: usize) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let aligned = align_up(len.max(0x1000), 0x1000);
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                aligned,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            bail!(
                "mmap(file off={offset:#x} len={aligned:#x}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Self {
            ptr: ptr.cast(),
            len: aligned,
        })
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.cast()
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

impl Drop for HostMmap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast(), self.len);
            }
        }
    }
}

pub fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

pub fn align_up_u64(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

pub struct UcX86 {
    handle: UcHandle,
    hooks: Vec<UcHook>,
    _mmaps: Vec<HostMmap>,
}

unsafe impl Send for UcX86 {}

impl UcX86 {
    pub fn new() -> Result<Self> {
        let mut handle: UcHandle = std::ptr::null_mut();
        let err = unsafe { uc_open(Arch::X86, Mode::MODE_64, &mut handle) };
        check_uc(err, "uc_open(X86_64)")?;
        Ok(Self {
            handle,
            hooks: Vec::new(),
            _mmaps: Vec::new(),
        })
    }

    #[allow(dead_code)]
    pub fn raw(&self) -> UcHandle {
        self.handle
    }

    pub fn mem_map(&self, addr: u64, size: usize, perms: u32) -> Result<()> {
        let err = unsafe { uc_mem_map(self.handle, addr, size, perms) };
        check_uc(err, &format!("mem_map({addr:#x}, {size:#x})"))
    }

    pub fn mem_map_host(&mut self, addr: u64, buf: HostMmap, perms: u32) -> Result<()> {
        let err = unsafe { uc_mem_map_ptr(self.handle, addr, buf.len(), perms, buf.as_ptr()) };
        check_uc(err, &format!("mem_map_ptr({addr:#x}, {:#x})", buf.len()))?;
        self._mmaps.push(buf);
        Ok(())
    }

    pub fn mem_read(&self, addr: u64, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        let err = unsafe { uc_mem_read(self.handle, addr, dst.as_mut_ptr().cast(), dst.len()) };
        check_uc(err, &format!("mem_read({addr:#x}, {})", dst.len()))
    }

    pub fn mem_read_vec(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; size];
        self.mem_read(addr, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_write(&self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let err = unsafe { uc_mem_write(self.handle, addr, data.as_ptr().cast(), data.len()) };
        check_uc(err, &format!("mem_write({addr:#x}, {})", data.len()))
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64> {
        let mut b = [0u8; 8];
        self.mem_read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32> {
        let mut b = [0u8; 4];
        self.mem_read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn read_u8(&self, addr: u64) -> Result<u8> {
        let mut b = [0u8; 1];
        self.mem_read(addr, &mut b)?;
        Ok(b[0])
    }

    pub fn write_u64(&self, addr: u64, val: u64) -> Result<()> {
        self.mem_write(addr, &val.to_le_bytes())
    }

    pub fn write_u32(&self, addr: u64, val: u32) -> Result<()> {
        self.mem_write(addr, &val.to_le_bytes())
    }

    pub fn read_cstr(&self, addr: u64, max_len: usize) -> Result<String> {
        if addr == 0 {
            return Ok(String::new());
        }
        let mut out = Vec::new();
        let mut cur = addr;
        let mut chunk = [0u8; 64];
        while out.len() < max_len {
            let to_read = chunk.len().min(max_len - out.len());
            if self.mem_read(cur, &mut chunk[..to_read]).is_err() {
                // Fall back to byte-by-byte near page boundaries
                for i in 0..to_read {
                    let b = self.read_u8(cur + i as u64)?;
                    if b == 0 {
                        return Ok(String::from_utf8_lossy(&out).into_owned());
                    }
                    out.push(b);
                }
                break;
            }
            if let Some(pos) = chunk[..to_read].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..pos]);
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            out.extend_from_slice(&chunk[..to_read]);
            cur += to_read as u64;
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    pub fn reg_read(&self, regid: c_int) -> Result<u64> {
        let mut val: u64 = 0;
        let err = unsafe { uc_reg_read(self.handle, regid, (&mut val as *mut u64).cast()) };
        check_uc(err, "reg_read")?;
        Ok(val)
    }

    pub fn reg_write(&self, regid: c_int, val: u64) -> Result<()> {
        let err = unsafe { uc_reg_write(self.handle, regid, (&val as *const u64).cast()) };
        check_uc(err, "reg_write")
    }

    pub fn emu_start(&self, begin: u64, until: u64, timeout: u64, count: usize) -> Result<()> {
        let err = unsafe { uc_emu_start(self.handle, begin, until, timeout, count) };
        check_uc(err, &format!("emu_start({begin:#x}..{until:#x})"))
    }

    pub fn emu_stop(&self) {
        unsafe {
            let _ = uc_emu_stop(self.handle);
        }
    }

    pub fn add_intr_hook(
        &mut self,
        cb: extern "C" fn(UcHandle, u32, *mut c_void),
        user_data: *mut c_void,
    ) -> Result<()> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            uc_hook_add(
                self.handle,
                &mut hh,
                UC_HOOK_INTR,
                cb as *mut c_void,
                user_data,
                1,
                0,
            )
        };
        check_uc(err, "add_intr_hook")?;
        self.hooks.push(hh);
        Ok(())
    }

    pub fn add_mem_invalid_hook(
        &mut self,
        cb: extern "C" fn(UcHandle, c_int, u64, c_int, i64, *mut c_void) -> bool,
        user_data: *mut c_void,
    ) -> Result<()> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            uc_hook_add(
                self.handle,
                &mut hh,
                UC_HOOK_MEM_INVALID,
                cb as *mut c_void,
                user_data,
                1,
                0,
            )
        };
        check_uc(err, "add_mem_invalid_hook")?;
        self.hooks.push(hh);
        Ok(())
    }

    pub fn dump_regs(&self) -> String {
        let regs = [
            ("rip", reg::RIP),
            ("rsp", reg::RSP),
            ("rbp", reg::RBP),
            ("rax", reg::RAX),
            ("rbx", reg::RBX),
            ("rcx", reg::RCX),
            ("rdx", reg::RDX),
            ("rsi", reg::RSI),
            ("rdi", reg::RDI),
            ("r8", reg::R8),
            ("r9", reg::R9),
        ];
        regs.iter()
            .map(|(n, id)| format!("{n}={:#x}", self.reg_read(*id).unwrap_or(0)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl Drop for UcX86 {
    fn drop(&mut self) {
        for hh in self.hooks.drain(..) {
            unsafe {
                let _ = uc_hook_del(self.handle, hh);
            }
        }
        if !self.handle.is_null() {
            unsafe {
                let _ = uc_close(self.handle);
            }
        }
    }
}

/// Simple bump+reuse heap allocator inside guest address space.
pub struct GuestHeap {
    base: u64,
    size: u64,
    cursor: u64,
    allocs: HashMap<u64, usize>,
    free_list: Vec<(u64, usize)>,
}

impl GuestHeap {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            cursor: base,
            allocs: HashMap::new(),
            free_list: Vec::new(),
        }
    }

    pub fn alloc(&mut self, size: usize, align: usize) -> Option<u64> {
        let align = align.max(16) as u64;
        let sz = align_up(size.max(16), 16);
        // Check free list for exact/close fit
        if let Some(pos) = self
            .free_list
            .iter()
            .position(|&(addr, cap)| cap >= sz && cap <= sz * 2 && (addr & (align - 1)) == 0)
        {
            let (addr, cap) = self.free_list.swap_remove(pos);
            self.allocs.insert(addr, cap);
            return Some(addr);
        }
        let addr = align_up_u64(self.cursor, align);
        let end = addr.checked_add(sz as u64)?;
        if end > self.base + self.size {
            return None;
        }
        self.cursor = end;
        self.allocs.insert(addr, sz);
        Some(addr)
    }

    pub fn free(&mut self, addr: u64) {
        if let Some(cap) = self.allocs.remove(&addr) {
            if self.free_list.len() < 4096 {
                self.free_list.push((addr, cap));
            }
        }
    }

    pub fn size_of(&self, addr: u64) -> Option<usize> {
        self.allocs.get(&addr).copied()
    }
}

/// Maps stub IDs to addresses in the stub page (`int3; ret; nop; nop`).
pub struct StubTable {
    base: u64,
    max_slots: usize,
    by_name: HashMap<String, u64>,
    names: Vec<String>,
}

impl StubTable {
    pub const SLOT_SIZE: u64 = 4;

    pub fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            max_slots: size / (Self::SLOT_SIZE as usize),
            by_name: HashMap::new(),
            names: Vec::new(),
        }
    }

    pub fn intern(&mut self, uc: &UcX86, name: &str) -> Result<u64> {
        if let Some(&addr) = self.by_name.get(name) {
            return Ok(addr);
        }
        let id = self.names.len();
        if id >= self.max_slots {
            bail!("StubTable full ({} slots)", self.max_slots);
        }
        let addr = self.base + (id as u64) * Self::SLOT_SIZE;
        // int3 (0xCC), ret (0xC3), nop (0x90), nop (0x90)
        uc.mem_write(addr, &[0xCC, 0xC3, 0x90, 0x90])?;
        self.names.push(name.to_string());
        self.by_name.insert(name.to_string(), addr);
        Ok(addr)
    }

    pub fn lookup_by_rip(&self, rip: u64) -> Option<(usize, &str)> {
        // After executing int3 at `slot`, RIP points to `slot + 1` (the `ret` instruction).
        // Handle both `slot` and `slot + 1` defensively.
        if rip < self.base {
            return None;
        }
        let off = rip - self.base;
        let id = (off / Self::SLOT_SIZE) as usize;
        self.names.get(id).map(|s| (id, s.as_str()))
    }
}

/// Ensure Unicorn x86_64 register helpers can also write XMM/SSE if needed.
pub fn write_return_stub(uc: &UcX86, addr: u64) -> Result<()> {
    // nop; nop; nop; nop
    uc.mem_write(addr, &[0x90, 0x90, 0x90, 0x90])
}

#[allow(dead_code)]
pub fn check_x86_alive() -> Result<()> {
    let uc = UcX86::new()?;
    let _ = uc.reg_read(RegisterX86::RIP as c_int)?;
    Ok(())
}

/// Helper to read a little-endian u64 from a byte slice.
pub fn le_u64(b: &[u8], off: usize) -> Result<u64> {
    let slice = b
        .get(off..off + 8)
        .ok_or_else(|| anyhow!("Out-of-bounds u64 read at {off:#x}"))?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

pub fn le_u32(b: &[u8], off: usize) -> Result<u32> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| anyhow!("Out-of-bounds u32 read at {off:#x}"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

pub fn le_u16(b: &[u8], off: usize) -> Result<u16> {
    let slice = b
        .get(off..off + 2)
        .ok_or_else(|| anyhow!("Out-of-bounds u16 read at {off:#x}"))?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

pub fn le_i32(b: &[u8], off: usize) -> Result<i32> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| anyhow!("Out-of-bounds i32 read at {off:#x}"))?;
    Ok(i32::from_le_bytes(slice.try_into().unwrap()))
}

pub fn le_i64(b: &[u8], off: usize) -> Result<i64> {
    let slice = b
        .get(off..off + 8)
        .ok_or_else(|| anyhow!("Out-of-bounds i64 read at {off:#x}"))?;
    Ok(i64::from_le_bytes(slice.try_into().unwrap()))
}

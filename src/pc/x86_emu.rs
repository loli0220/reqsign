use anyhow::{Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use unicorn_engine::unicorn_const::{Arch, HookType, Mode, Prot, uc_error};

pub type UcHandle = *mut c_void;
pub type UcHook = usize;

pub const UC_PROT_READ: u32 = Prot::READ.0;
pub const UC_PROT_WRITE: u32 = Prot::WRITE.0;
pub const UC_PROT_ALL: u32 = Prot::ALL.0;

pub const UC_HOOK_INTR: c_int = HookType::INTR.0 as c_int;
pub const UC_HOOK_MEM_INVALID: c_int = HookType::MEM_INVALID.0 as c_int;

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
    pub const RIP: c_int = RegisterX86::RIP as c_int;
    pub const FS_BASE: c_int = RegisterX86::FS_BASE as c_int;
    pub const GS_BASE: c_int = RegisterX86::GS_BASE as c_int;
}

unsafe extern "C" {
    fn uc_strerror(err: uc_error) -> *const c_char;
    fn uc_open(arch: Arch, mode: Mode, uc: *mut UcHandle) -> uc_error;
    fn uc_close(uc: UcHandle) -> uc_error;
    fn uc_emu_start(uc: UcHandle, begin: u64, until: u64, timeout: u64, count: usize) -> uc_error;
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
            bail!(
                "mmap({aligned}) failed: {}",
                std::io::Error::last_os_error()
            );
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

    pub fn read_u16(&self, addr: u64) -> Result<u16> {
        let mut b = [0u8; 2];
        self.mem_read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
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

/// Coalescing best-fit heap allocator inside guest address space.
///
/// Maintains non-overlapping, non-adjacent free blocks in `free_by_addr` (keyed by start address)
/// mirrored in `free_by_size` (`(len, addr)`) for O(log N) best-fit allocation, splitting,
/// immediate coalescing on free, and top-of-heap cursor shrinking.
pub struct GuestHeap {
    base: u64,
    size: u64,
    cursor: u64,
    allocs: HashMap<u64, usize>,
    live_bytes: usize,
    free_by_addr: BTreeMap<u64, usize>,
    free_by_size: BTreeSet<(usize, u64)>,
}

impl GuestHeap {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            cursor: base,
            allocs: HashMap::new(),
            live_bytes: 0,
            free_by_addr: BTreeMap::new(),
            free_by_size: BTreeSet::new(),
        }
    }

    fn insert_free(&mut self, mut start: u64, mut len: usize) {
        if len == 0 {
            return;
        }
        // Coalesce with immediately preceding free block.
        if let Some((&prev_addr, &prev_len)) = self.free_by_addr.range(..start).next_back()
            && prev_addr + prev_len as u64 == start
        {
            self.free_by_addr.remove(&prev_addr);
            self.free_by_size.remove(&(prev_len, prev_addr));
            start = prev_addr;
            len += prev_len;
        }
        // Coalesce with immediately following free block.
        let end = start + len as u64;
        if let Some(next_len) = self.free_by_addr.remove(&end) {
            self.free_by_size.remove(&(next_len, end));
            len += next_len;
        }
        // If this block reaches the bump cursor, shrink the cursor instead of keeping a tail hole.
        if start + len as u64 == self.cursor {
            self.cursor = start;
        } else {
            self.free_by_addr.insert(start, len);
            self.free_by_size.insert((len, start));
        }
    }

    pub fn alloc(&mut self, size: usize, align: usize) -> Option<u64> {
        if size as u64 > self.size {
            return None;
        }
        let align = align.clamp(16, 65536).next_power_of_two() as u64;
        let sz = align_up(size.max(16), 16);
        if sz as u64 > self.size {
            return None;
        }

        // Best-fit search in free_by_size. When align == 16 (the common case), every free block is
        // already 16-byte aligned, so the very first entry >= sz succeeds in O(log N).
        let candidate = self
            .free_by_size
            .range((sz, 0)..)
            .find_map(|&(cap, block_addr)| {
                let aligned_addr = align_up_u64(block_addr, align);
                let prefix = (aligned_addr - block_addr) as usize;
                (cap >= prefix.saturating_add(sz)).then_some((
                    cap,
                    block_addr,
                    aligned_addr,
                    prefix,
                ))
            });

        if let Some((cap, block_addr, aligned_addr, prefix)) = candidate {
            self.free_by_size.remove(&(cap, block_addr));
            self.free_by_addr.remove(&block_addr);
            if prefix > 0 {
                self.insert_free(block_addr, prefix);
            }
            let suffix = cap - prefix - sz;
            if suffix > 0 {
                self.insert_free(aligned_addr + sz as u64, suffix);
            }
            self.allocs.insert(aligned_addr, sz);
            self.live_bytes += sz;
            return Some(aligned_addr);
        }

        let old_cursor = self.cursor;
        let addr = align_up_u64(old_cursor, align);
        let end = addr.checked_add(sz as u64)?;
        if end > self.base.checked_add(self.size)? {
            return None;
        }
        self.cursor = end;
        if addr > old_cursor {
            self.insert_free(old_cursor, (addr - old_cursor) as usize);
        }
        self.allocs.insert(addr, sz);
        self.live_bytes += sz;
        Some(addr)
    }

    pub fn free(&mut self, addr: u64) {
        if let Some(cap) = self.allocs.remove(&addr) {
            self.live_bytes = self.live_bytes.saturating_sub(cap);
            self.insert_free(addr, cap);
        }
    }

    pub fn size_of(&self, addr: u64) -> Option<usize> {
        self.allocs.get(&addr).copied()
    }

    pub fn live_allocs(&self) -> usize {
        self.allocs.len()
    }

    pub fn live_bytes(&self) -> usize {
        self.live_bytes
    }

    pub fn used_cursor(&self) -> u64 {
        self.cursor - self.base
    }

    pub fn free_blocks(&self) -> usize {
        self.free_by_addr.len()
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

pub(super) fn with_guest_buffers<S, T, const N: usize>(
    signer: &mut S,
    heap: impl Fn(&mut S) -> &mut GuestHeap,
    sizes: [usize; N],
    operation: impl FnOnce(&mut S, [u64; N]) -> Result<T>,
) -> Result<T> {
    let mut addresses = [0; N];
    let result = (|| {
        let heap = heap(signer);
        for (addr, size) in addresses.iter_mut().zip(sizes) {
            if size != 0 {
                *addr = heap
                    .alloc(size, 16)
                    .ok_or_else(|| anyhow!("Out of guest heap"))?;
            }
        }
        operation(signer, addresses)
    })();
    let heap = heap(signer);
    for addr in addresses {
        heap.free(addr);
    }
    result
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

#[cfg(test)]
mod tests {
    use super::GuestHeap;

    #[test]
    fn guest_heap_coalesces_splits_and_shrinks_cursor() {
        let mut heap = GuestHeap::new(0x1000_0000, 1024 * 1024);

        // Cycle 5,000 varying-size allocations (> 10 MiB total) through a 1 MiB heap,
        // proving coalescing & reuse far beyond both heap size and old 4096-entry free_list cap.
        let mut ptrs = Vec::new();
        for i in 0..5000usize {
            let sz = 16 + (i % 257) * 16;
            let p = heap.alloc(sz, 16).expect("alloc should succeed");
            assert_eq!(p & 15, 0);
            ptrs.push(p);
            if ptrs.len() >= 64 {
                for old in ptrs.drain(..32) {
                    heap.free(old);
                }
            }
        }
        for p in ptrs.drain(..) {
            heap.free(p);
        }
        assert_eq!(heap.live_allocs(), 0);
        assert_eq!(heap.live_bytes(), 0);
        assert_eq!(heap.free_blocks(), 0);
        assert_eq!(heap.used_cursor(), 0);

        // Coalesce interior blocks and split a large freed block.
        let a = heap.alloc(256, 16).unwrap();
        let b = heap.alloc(512, 16).unwrap();
        let c = heap.alloc(256, 16).unwrap();
        let guard = heap.alloc(64, 16).unwrap();
        heap.free(a);
        heap.free(c);
        assert_eq!(heap.free_blocks(), 2);
        heap.free(b);
        // a + b + c merged into one 1024-byte free block.
        assert_eq!(heap.free_blocks(), 1);
        let big = heap.alloc(768, 16).unwrap();
        assert_eq!(big, a);
        assert_eq!(heap.free_blocks(), 1); // 256-byte suffix remains
        let small = heap.alloc(256, 16).unwrap();
        assert_eq!(small, a + 768);
        assert_eq!(heap.free_blocks(), 0);

        // Alignment gap becomes reusable and freeing guard shrinks cursor.
        let page = heap.alloc(128, 4096).unwrap();
        assert_eq!(page & 4095, 0);
        heap.free(page);
        heap.free(big);
        heap.free(small);
        heap.free(guard);
        assert_eq!(heap.live_allocs(), 0);
        assert_eq!(heap.free_blocks(), 0);
        assert_eq!(heap.used_cursor(), 0);
    }

    #[test]
    fn guest_heap_rejects_oversize_and_double_free_is_noop() {
        let mut heap = GuestHeap::new(0x1000_0000, 4096);
        assert_eq!(heap.alloc(usize::MAX, 16), None);
        assert_eq!(heap.alloc(8192, 16), None);
        let p = heap.alloc(1024, 16).unwrap();
        heap.free(p);
        heap.free(p);
        assert_eq!(heap.live_allocs(), 0);
        assert_eq!(heap.used_cursor(), 0);
    }
}

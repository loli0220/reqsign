use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::raw::c_void;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::emu::unicorn::{reg, Unicorn, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_NONE, UC_PROT_READ, UC_PROT_WRITE};
use crate::emu::vfs::{OpenFileKind, VirtualFs, EBADF, EINVAL, EIO, ENOENT};

const EAFNOSUPPORT: i64 = 97;
const ENOSYS: i64 = 38;
const ENOTTY: i64 = 25;
const EFAULT: i64 = 14;
#[cfg(target_os = "linux")]
const RNDGETENTCNT: u64 = 0x8004_5200;

pub struct MappedHostRegion {
    pub guest_addr: u64,
    pub size: usize,
    pub host_ptr: *mut c_void,
}

unsafe impl Send for MappedHostRegion {}

pub struct SyscallState {
    pub vfs: VirtualFs,
    pub brk_start: u64,
    pub brk_cur: u64,
    pub brk_mapped_end: u64,
    pub mmap_next: u64,
    pub mapped_regions: Vec<MappedHostRegion>,
    pub debug: bool,
    pub stop_reason: Option<String>,
    pub current_tid: u32,
    monotonic_start: Instant,
    pub uid: u32,
    pub gid: u32,
}

impl Drop for SyscallState {
    fn drop(&mut self) {
        for r in self.mapped_regions.drain(..) {
            if !r.host_ptr.is_null() {
                unsafe {
                    libc::munmap(r.host_ptr, r.size);
                }
            }
        }
    }
}

impl SyscallState {
    pub fn new(vfs: VirtualFs, debug: bool) -> Self {
        let current_tid = vfs.pid;
        Self {
            vfs,
            brk_start: 0x2000_0000,
            brk_cur: 0x2000_0000,
            brk_mapped_end: 0x2000_0000,
            mmap_next: 0x1_0000_0000,
            mapped_regions: Vec::new(),
            debug,
            stop_reason: None,
            current_tid,
            monotonic_start: Instant::now(),
            uid: 10281,
            gid: 10281,
        }
    }

    pub(super) fn clock_time(&self, clock: u64) -> Duration {
        match clock {
            1 | 4 | 6 | 7 => self.monotonic_start.elapsed(),
            _ => SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default(),
        }
    }

    pub fn alloc_mmap(&mut self, uc: &Unicorn, len: usize, prot: u32) -> Result<u64, i64> {
        let aligned = (len + 0xFFF) & !0xFFF;
        let size = aligned.max(0x1000);
        // Align large allocations (>= 2MB) to 4MB boundary for Android Bionic jemalloc chunks
        let align: u64 = if size >= 0x20_0000 { 0x40_0000 } else { 0x1_0000 };
        let addr = (self.mmap_next + align - 1) & !(align - 1);
        self.mmap_next = (addr + size as u64 + 0xFFFF) & !0xFFFF;
        let uc_prot = linux_prot_to_uc(prot);
        let effective = if uc_prot == UC_PROT_NONE {
            UC_PROT_ALL
        } else {
            uc_prot | UC_PROT_READ | UC_PROT_WRITE
        };
        let host_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if host_ptr == libc::MAP_FAILED {
            return Err(12); // ENOMEM
        }
        if unsafe { uc.mem_map_ptr(addr, size, effective, host_ptr) }.is_err() {
            unsafe {
                libc::munmap(host_ptr, size);
            }
            return Err(12);
        }
        self.mapped_regions.push(MappedHostRegion {
            guest_addr: addr,
            size,
            host_ptr,
        });
        Ok(addr)
    }

    pub fn host_memset(&self, guest_addr: u64, byte: u8, len: usize) -> bool {
        let Some(end) = guest_addr.checked_add(len as u64) else {
            return false;
        };
        for r in &self.mapped_regions {
            let r_end = r.guest_addr + r.size as u64;
            if guest_addr >= r.guest_addr && end <= r_end {
                let off = (guest_addr - r.guest_addr) as usize;
                unsafe {
                    std::ptr::write_bytes(r.host_ptr.add(off) as *mut u8, byte, len);
                }
                return true;
            }
        }
        false
    }

    fn host_madvise_dontneed(&self, guest_addr: u64, len: usize) {
        let req_start = guest_addr & !0xFFF;
        let req_end = req_start.saturating_add(((len + 0xFFF) & !0xFFF) as u64);
        for r in &self.mapped_regions {
            let r_start = r.guest_addr;
            let r_end = r_start + r.size as u64;
            let ov_start = req_start.max(r_start);
            let ov_end = req_end.min(r_end);
            if ov_start < ov_end {
                let off = (ov_start - r_start) as usize;
                let ov_len = (ov_end - ov_start) as usize;
                unsafe {
                    libc::madvise(r.host_ptr.add(off), ov_len, libc::MADV_DONTNEED);
                }
            }
        }
    }

    pub fn handle_syscall(&mut self, uc: &Unicorn) {
        let nr = uc.reg_read_u64(reg::X8).unwrap_or(0);
        let a0 = uc.reg_read_u64(reg::X0).unwrap_or(0);
        let a1 = uc.reg_read_u64(reg::X1).unwrap_or(0);
        let a2 = uc.reg_read_u64(reg::X2).unwrap_or(0);
        let a3 = uc.reg_read_u64(reg::X3).unwrap_or(0);
        let a4 = uc.reg_read_u64(reg::X4).unwrap_or(0);
        let a5 = uc.reg_read_u64(reg::X5).unwrap_or(0);

        let ret: i64 = match nr {
            // getcwd(buf, size)
            17 => {
                let cwd = b"/\0";
                if (a1 as usize) >= cwd.len() && uc.mem_write(a0, cwd).is_ok() {
                    a0 as i64
                } else {
                    -EINVAL
                }
            }
            // dup / dup3
            23 | 24 => {
                let fd = a0 as i32;
                if let Some(kind) = self.vfs.fds.get(&fd).cloned() {
                    let new_fd = if nr == 24 { a1 as i32 } else { fd + 100 };
                    self.vfs.fds.insert(new_fd, kind);
                    new_fd as i64
                } else {
                    -EBADF
                }
            }
            // fcntl
            25 => 0,
            // ioctl
            #[cfg(target_os = "linux")]
            29 if a1 == RNDGETENTCNT => match self.vfs.fds.get(&(a0 as i32)) {
                Some(OpenFileKind::Random(file)) => {
                    let mut count: libc::c_int = 0;
                    // The guest can query the entropy count, using a host buffer for the ioctl.
                    let result = unsafe {
                        libc::ioctl(file.as_raw_fd(), RNDGETENTCNT as _, &mut count)
                    };
                    if result < 0 {
                        -std::io::Error::last_os_error()
                            .raw_os_error()
                            .map_or(EIO, i64::from)
                    } else if uc.write_u32(a2, count as u32).is_err() {
                        -EFAULT
                    } else {
                        0
                    }
                }
                Some(_) => -ENOTTY,
                None => -EBADF,
            },
            29 => -ENOTTY,
            // mkdirat
            34 => 0,
            // unlinkat
            35 => {
                if let Ok(path) = uc.read_c_string(a1) {
                    self.vfs.mem_files.remove(&path);
                }
                0
            }
            // statfs / fstatfs
            43 | 44 => {
                let buf_addr = a1;
                let mut statfs = [0u8; 120];
                // f_type = EXT4_SUPER_MAGIC (0xEF53), f_bsize = 4096, f_blocks, f_bfree, f_bavail
                statfs[0..8].copy_from_slice(&0xEF53u64.to_le_bytes());
                statfs[8..16].copy_from_slice(&4096u64.to_le_bytes());
                statfs[16..24].copy_from_slice(&(32 * 1024 * 1024u64).to_le_bytes());
                statfs[24..32].copy_from_slice(&(16 * 1024 * 1024u64).to_le_bytes());
                statfs[32..40].copy_from_slice(&(16 * 1024 * 1024u64).to_le_bytes());
                let _ = uc.mem_write(buf_addr, &statfs);
                0
            }
            // ftruncate
            46 => {
                let fd = a0 as i32;
                let new_len = a1 as usize;
                if let Some(OpenFileKind::Memory { data, .. }) = self.vfs.fds.get_mut(&fd) {
                    data.resize(new_len, 0);
                    0
                } else {
                    0
                }
            }
            // faccessat(dirfd, pathname, mode, flags)
            48 => match uc.read_c_string(a1) {
                Ok(path) => {
                    let r = self.vfs.access_path(&path);
                    if self.debug {
                        eprintln!("[syscall] faccessat({:?}) = {}", path, r);
                    }
                    r
                }
                Err(_) => -ENOENT,
            },
            // chdir
            49 => 0,
            // openat(dirfd, pathname, flags, mode)
            56 => match uc.read_c_string(a1) {
                Ok(path) => match self.vfs.open(&path, a2 as u32) {
                    Ok(fd) => {
                        if self.debug {
                            eprintln!("[syscall] openat({:?}, 0x{:x}) = {}", path, a2, fd);
                        }
                        fd as i64
                    }
                    Err(e) => {
                        if self.debug {
                            eprintln!("[syscall] openat({:?}, 0x{:x}) = -{}", path, a2, e);
                        }
                        -e
                    }
                },
                Err(_) => -ENOENT,
            },
            // close(fd)
            57 => self.vfs.close(a0 as i32),
            // getdents64(fd, dirp, count)
            61 => self.sys_getdents64(uc, a0 as i32, a1, a2 as usize),
            // lseek(fd, offset, whence)
            62 => self.sys_lseek(a0 as i32, a1 as i64, a2 as i32),
            // read(fd, buf, count)
            63 => self.sys_read(uc, a0 as i32, a1, a2 as usize),
            // write(fd, buf, count)
            64 => self.sys_write(uc, a0 as i32, a1, a2 as usize),
            // writev(fd, iov, iovcnt)
            66 => self.sys_writev(uc, a0 as i32, a1, a2 as usize),
            // pread64(fd, buf, count, offset)
            67 => self.sys_pread64(uc, a0 as i32, a1, a2 as usize, a3 as usize),
            // readlinkat(dirfd, pathname, buf, bufsiz)
            78 => {
                let path = uc.read_c_string(a1).unwrap_or_default();
                if path == "/proc/self/exe" {
                    let target = b"/system/bin/app_process64";
                    let n = target.len().min(a3 as usize);
                    let _ = uc.mem_write(a2, &target[..n]);
                    n as i64
                } else {
                    -ENOENT
                }
            }
            // newfstatat(dirfd, pathname, statbuf, flags)
            79 => match uc.read_c_string(a1) {
                Ok(path) => match self.vfs.stat_path(&path) {
                    Ok((mode, size)) => {
                        write_stat(uc, a2, mode, size);
                        0
                    }
                    Err(e) => -e,
                },
                Err(_) => -ENOENT,
            },
            // fstat(fd, statbuf)
            80 => {
                let fd = a0 as i32;
                if let Some(f) = self.vfs.fds.get(&fd) {
                    write_stat(uc, a1, f.mode(), f.size());
                    0
                } else {
                    -EBADF
                }
            }
            // exit / exit_group
            93 | 94 => {
                self.stop_reason =
                    Some(format!("guest requested exit with status {}", a0 as i32));
                if self.debug {
                    eprintln!("[syscall] exit({})", a0);
                }
                let _ = uc.emu_stop();
                0
            }
            // set_tid_address
            96 => i64::from(self.current_tid),
            // set_robust_list
            99 => 0,
            // nanosleep(req, rem)
            101 => 0,
            // clock_gettime(clk_id, tp)
            113 => {
                let now = self.clock_time(a0);
                let secs = now.as_secs() as i64;
                let nsecs = now.subsec_nanos() as i64;
                let mut buf = [0u8; 16];
                buf[0..8].copy_from_slice(&secs.to_le_bytes());
                buf[8..16].copy_from_slice(&nsecs.to_le_bytes());
                let _ = uc.mem_write(a1, &buf);
                0
            }
            // clock_getres
            114 => {
                let mut buf = [0u8; 16];
                buf[8..16].copy_from_slice(&1i64.to_le_bytes());
                let _ = uc.mem_write(a1, &buf);
                0
            }
            // sched_yield
            124 => 0,
            // kill / tkill / tgkill
            129 | 130 | 131 => {
                let (name, signal) = match nr {
                    129 => ("kill", a1),
                    130 => ("tkill", a1),
                    _ => ("tgkill", a2),
                };
                self.stop_reason =
                    Some(format!("guest called {name} with signal {}", signal as i32));
                if self.debug {
                    eprintln!("[syscall] {name}({a0}, {a1}, {a2})");
                }
                let _ = uc.emu_stop();
                0
            }
            // sigaltstack / rt_sigaction / rt_sigprocmask
            132 | 134 | 135 => 0,
            // uname(buf)
            160 => {
                write_uname(uc, a0);
                0
            }
            // prctl
            167 => 0,
            // gettimeofday(tv, tz)
            169 => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                if a0 != 0 {
                    let mut buf = [0u8; 16];
                    buf[0..8].copy_from_slice(&(now.as_secs() as i64).to_le_bytes());
                    buf[8..16].copy_from_slice(&(now.subsec_micros() as i64).to_le_bytes());
                    let _ = uc.mem_write(a0, &buf);
                }
                0
            }
            // getpid / gettid
            172 => self.vfs.pid as i64,
            178 => i64::from(self.current_tid),
            // getppid
            173 => 1180,
            // getuid / geteuid
            174 | 175 => self.uid as i64,
            // getgid / getegid
            176 | 177 => self.gid as i64,
            // sysinfo(info)
            179 => {
                let mut buf = [0u8; 112];
                buf[0..8].copy_from_slice(&123456i64.to_le_bytes()); // uptime
                buf[32..40].copy_from_slice(&(12u64 * 1024 * 1024 * 1024).to_le_bytes()); // totalram
                buf[40..48].copy_from_slice(&(4u64 * 1024 * 1024 * 1024).to_le_bytes()); // freeram
                buf[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
                let _ = uc.mem_write(a0, &buf);
                0
            }
            // socket -> return -EAFNOSUPPORT (no network needed from inside .so)
            198 => -EAFNOSUPPORT,
            // brk(addr)
            214 => {
                if a0 == 0 {
                    self.brk_cur as i64
                } else if a0 >= self.brk_start && a0 < 0x2F00_0000 {
                    let new_end = (a0 + 0x1_0000) & !0xFFFF;
                    if new_end > self.brk_mapped_end {
                        let map_sz = (new_end - self.brk_mapped_end) as usize;
                        if uc.mem_map(self.brk_mapped_end, map_sz, UC_PROT_ALL).is_ok() {
                            self.brk_mapped_end = new_end;
                            self.brk_cur = a0;
                        }
                    } else {
                        self.brk_cur = a0;
                    }
                    self.brk_cur as i64
                } else {
                    // Linux brk returns the current (unchanged) break on failure!
                    self.brk_cur as i64
                }
            }
            // munmap(addr, length)
            215 => {
                let start = a0 & !0xFFF;
                let aligned = ((a1 as usize) + 0xFFF) & !0xFFF;
                if start != 0 && aligned > 0 {
                    // Always release physical RAM immediately even for partial unmaps
                    self.host_madvise_dontneed(start, aligned);
                    let _ = uc.mem_unmap(start, aligned);
                    if let Some(pos) = self
                        .mapped_regions
                        .iter()
                        .position(|r| r.guest_addr == start && r.size == aligned)
                    {
                        let r = self.mapped_regions.swap_remove(pos);
                        unsafe {
                            libc::munmap(r.host_ptr, r.size);
                        }
                        let end = (start + aligned as u64 + 0xFFFF) & !0xFFFF;
                        if end == self.mmap_next {
                            self.mmap_next = start;
                        }
                    }
                }
                0
            }
            // mmap(addr, length, prot, flags, fd, offset)
            222 => {
                let len = a1 as usize;
                let prot = a2 as u32;
                let fd = a4 as i32;
                let offset = a5 as usize;
                match self.alloc_mmap(uc, len, prot) {
                    Ok(addr) => {
                        if fd >= 0 {
                            if let Some(file) = self.vfs.fds.get(&fd) {
                                let slice_opt: Option<&[u8]> = match file {
                                    OpenFileKind::Memory { data, .. } => Some(data.as_slice()),
                                    OpenFileKind::SharedBytes { data, .. } => Some(data.as_slice()),
                                    _ => None,
                                };
                                if let Some(data) = slice_opt {
                                    if offset < data.len() {
                                        let end = (offset + len).min(data.len());
                                        let _ = uc.mem_write(addr, &data[offset..end]);
                                    }
                                }
                            }
                        }
                        if self.debug {
                            eprintln!("[syscall] mmap(len=0x{:x}, fd={}) = 0x{:x}", len, fd, addr);
                        }
                        addr as i64
                    }
                    Err(e) => -e,
                }
            }
            // mprotect(addr, len, prot)
            226 => {
                let _ = (a0, a1, a2);
                0
            }
            // madvise(addr, length, advice)
            233 => {
                // MADV_DONTNEED (4) or MADV_FREE (8): immediately return physical pages to OS!
                if a2 == 4 || a2 == 8 {
                    self.host_madvise_dontneed(a0, a1 as usize);
                }
                0
            }
            // prlimit64
            261 => {
                if a3 != 0 {
                    let mut buf = [0u8; 16];
                    buf[0..8].copy_from_slice(&(8u64 * 1024 * 1024).to_le_bytes());
                    buf[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
                    let _ = uc.mem_write(a3, &buf);
                }
                0
            }
            // getrandom(buf, buflen, flags)
            278 => {
                let len = (a1 as usize).min(65536);
                let mut buf = vec![0u8; len];
                for b in &mut buf {
                    *b = fastrand::u8(..);
                }
                if uc.mem_write(a0, &buf).is_ok() {
                    len as i64
                } else {
                    -EINVAL
                }
            }
            // statx(dirfd, pathname, flags, mask, statxbuf)
            291 => {
                if let Ok(path) = uc.read_c_string(a1) {
                    match self.vfs.stat_path(&path) {
                        Ok((mode, size)) => {
                            let mut buf = [0u8; 256];
                            // stx_mask = 0x7ff, stx_blksize = 4096, stx_mode at +28 (u16), stx_size at +40 (u64)
                            buf[0..4].copy_from_slice(&0x7FFu32.to_le_bytes());
                            buf[4..8].copy_from_slice(&4096u32.to_le_bytes());
                            buf[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
                            buf[40..48].copy_from_slice(&size.to_le_bytes());
                            let _ = uc.mem_write(a4, &buf);
                            0
                        }
                        Err(e) => -e,
                    }
                } else {
                    -ENOENT
                }
            }
            // clone -> return -EPERM or log (pthread_create is hooked at libc level too if needed)
            220 => {
                if self.debug {
                    eprintln!("[syscall] clone(flags=0x{:x}, stack=0x{:x}) -> EPERM", a0, a1);
                }
                -1
            }
            _ => {
                if self.debug {
                    eprintln!(
                        "[syscall] UNHANDLED nr={} (a0=0x{:x}, a1=0x{:x}, a2=0x{:x})",
                        nr, a0, a1, a2
                    );
                }
                -ENOSYS
            }
        };

        let _ = uc.reg_write_u64(reg::X0, ret as u64);
    }

    fn sys_read(&mut self, uc: &Unicorn, fd: i32, buf_addr: u64, count: usize) -> i64 {
        let Some(file) = self.vfs.fds.get_mut(&fd) else {
            return -EBADF;
        };
        match file {
            OpenFileKind::Memory { data, pos, .. } => {
                if *pos >= data.len() {
                    return 0;
                }
                let n = count.min(data.len() - *pos);
                if uc.mem_write(buf_addr, &data[*pos..*pos + n]).is_err() {
                    return -EINVAL;
                }
                *pos += n;
                n as i64
            }
            OpenFileKind::SharedBytes { data, pos, .. } => {
                if *pos >= data.len() {
                    return 0;
                }
                let n = count.min(data.len() - *pos);
                if uc.mem_write(buf_addr, &data[*pos..*pos + n]).is_err() {
                    return -EINVAL;
                }
                *pos += n;
                n as i64
            }
            OpenFileKind::Random(file) => {
                let mut bytes = vec![0; count.min(65536)];
                match (&**file).read(&mut bytes) {
                    Ok(n) if uc.mem_write(buf_addr, &bytes[..n]).is_ok() => n as i64,
                    Ok(_) => -EFAULT,
                    Err(error) => -error.raw_os_error().map_or(EIO, i64::from),
                }
            }
            OpenFileKind::DevNull { .. } => 0,
            OpenFileKind::Directory { .. } => -21, // EISDIR
        }
    }

    fn sys_pread64(
        &mut self,
        uc: &Unicorn,
        fd: i32,
        buf_addr: u64,
        count: usize,
        offset: usize,
    ) -> i64 {
        let Some(file) = self.vfs.fds.get(&fd) else {
            return -EBADF;
        };
        let slice = match file {
            OpenFileKind::Memory { data, .. } => data.as_slice(),
            OpenFileKind::SharedBytes { data, .. } => data.as_slice(),
            _ => return 0,
        };
        if offset >= slice.len() {
            return 0;
        }
        let n = count.min(slice.len() - offset);
        if uc.mem_write(buf_addr, &slice[offset..offset + n]).is_err() {
            return -EINVAL;
        }
        n as i64
    }

    fn sys_write(&mut self, uc: &Unicorn, fd: i32, buf_addr: u64, count: usize) -> i64 {
        let Some(file) = self.vfs.fds.get_mut(&fd) else {
            return -EBADF;
        };
        let bytes = match uc.mem_read_vec(buf_addr, count.min(1024 * 1024)) {
            Ok(b) => b,
            Err(_) => return -EINVAL,
        };
        match file {
            OpenFileKind::Memory {
                data,
                pos,
                persist_key,
                ..
            } => {
                let end = *pos + bytes.len();
                if end > data.len() {
                    data.resize(end, 0);
                }
                data[*pos..end].copy_from_slice(&bytes);
                *pos = end;
                if let Some(key) = persist_key.clone() {
                    let cloned = data.clone();
                    self.vfs.mem_files.insert(key, cloned);
                }
                bytes.len() as i64
            }
            OpenFileKind::DevNull { is_stdio } => {
                if *is_stdio && self.debug && !bytes.is_empty() {
                    eprint!("[guest stdout] {}", String::from_utf8_lossy(&bytes));
                }
                bytes.len() as i64
            }
            _ => bytes.len() as i64,
        }
    }

    fn sys_writev(&mut self, uc: &Unicorn, fd: i32, iov_addr: u64, iovcnt: usize) -> i64 {
        let mut total = 0i64;
        for i in 0..iovcnt.min(64) {
            let base = uc.read_u64(iov_addr + (i as u64) * 16).unwrap_or(0);
            let len = uc.read_u64(iov_addr + (i as u64) * 16 + 8).unwrap_or(0) as usize;
            if len > 0 {
                let r = self.sys_write(uc, fd, base, len);
                if r < 0 {
                    return r;
                }
                total += r;
            }
        }
        total
    }

    fn sys_lseek(&mut self, fd: i32, offset: i64, whence: i32) -> i64 {
        let Some(file) = self.vfs.fds.get_mut(&fd) else {
            return -EBADF;
        };
        let (len, pos) = match file {
            OpenFileKind::Memory { data, pos, .. } => (data.len() as i64, pos),
            OpenFileKind::SharedBytes { data, pos, .. } => (data.len() as i64, pos),
            _ => return 0,
        };
        let new_pos = match whence {
            0 => offset,               // SEEK_SET
            1 => *pos as i64 + offset, // SEEK_CUR
            2 => len + offset,         // SEEK_END
            _ => return -EINVAL,
        };
        if new_pos < 0 {
            return -EINVAL;
        }
        *pos = new_pos as usize;
        new_pos
    }

    fn sys_getdents64(&mut self, uc: &Unicorn, fd: i32, dirp: u64, count: usize) -> i64 {
        let Some(OpenFileKind::Directory { entries, idx, .. }) = self.vfs.fds.get_mut(&fd) else {
            return -EBADF;
        };
        let mut written = 0usize;
        while *idx < entries.len() {
            let e = &entries[*idx];
            let name_bytes = e.name.as_bytes();
            let raw_len = 19 + name_bytes.len() + 1;
            let reclen = (raw_len + 7) & !7;
            if written + reclen > count {
                break;
            }
            let mut rec = vec![0u8; reclen];
            let ino = (*idx as u64) + 100;
            let off = (*idx as i64) + 1;
            rec[0..8].copy_from_slice(&ino.to_le_bytes());
            rec[8..16].copy_from_slice(&off.to_le_bytes());
            rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            rec[18] = if e.is_file { 8 } else { 4 }; // DT_REG / DT_DIR
            rec[19..19 + name_bytes.len()].copy_from_slice(name_bytes);
            if uc.mem_write(dirp + written as u64, &rec).is_err() {
                return -EINVAL;
            }
            written += reclen;
            *idx += 1;
        }
        written as i64
    }
}

fn linux_prot_to_uc(prot: u32) -> u32 {
    let mut p = UC_PROT_NONE;
    if (prot & 1) != 0 {
        p |= UC_PROT_READ;
    }
    if (prot & 2) != 0 {
        p |= UC_PROT_WRITE;
    }
    if (prot & 4) != 0 {
        p |= UC_PROT_EXEC;
    }
    p
}

fn write_stat(uc: &Unicorn, addr: u64, mode: u32, size: u64) {
    let mut buf = [0u8; 128];
    buf[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    buf[8..16].copy_from_slice(&1000u64.to_le_bytes()); // st_ino
    buf[16..20].copy_from_slice(&mode.to_le_bytes()); // st_mode
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
    buf[24..28].copy_from_slice(&10281u32.to_le_bytes()); // st_uid
    buf[28..32].copy_from_slice(&10281u32.to_le_bytes()); // st_gid
    buf[48..56].copy_from_slice(&(size as i64).to_le_bytes()); // st_size
    buf[56..60].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
    buf[64..72].copy_from_slice(&((size.div_ceil(512)) as i64).to_le_bytes()); // st_blocks
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    buf[72..80].copy_from_slice(&now.to_le_bytes());
    buf[88..96].copy_from_slice(&now.to_le_bytes());
    buf[104..112].copy_from_slice(&now.to_le_bytes());
    let _ = uc.mem_write(addr, &buf);
}

fn write_uname(uc: &Unicorn, addr: u64) {
    let mut buf = [0u8; 390];
    let fields = [
        "Linux",
        "localhost",
        "5.10.168-android12-9-00010-g8e9c4a",
        "#1 SMP PREEMPT Thu Jun 15 10:21:14 UTC 2023",
        "aarch64",
        "",
    ];
    for (i, f) in fields.iter().enumerate() {
        let bytes = f.as_bytes();
        let n = bytes.len().min(64);
        buf[i * 65..i * 65 + n].copy_from_slice(&bytes[..n]);
    }
    let _ = uc.mem_write(addr, &buf);
}

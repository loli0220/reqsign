use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::raw::c_void;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::emu::dynarmic::{Dynarmic, PROT_ALL, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE, reg};
use crate::emu::elf::ArmAbi;
use crate::emu::vfs::{EBADF, EINVAL, EIO, ENOENT, OpenFileKind, VirtualFs};

const EAFNOSUPPORT: i64 = 97;
const ENOSYS: i64 = 38;
const ENOTTY: i64 = 25;
const EFAULT: i64 = 14;
pub(crate) const ANDROID_UID: u32 = 10281;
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
    pub fn new(vfs: VirtualFs, abi: ArmAbi, debug: bool) -> Self {
        let current_tid = vfs.pid;
        Self {
            vfs,
            brk_start: 0x2000_0000,
            brk_cur: 0x2000_0000,
            brk_mapped_end: 0x2000_0000,
            mmap_next: match abi {
                ArmAbi::Arm32 => 0x2800_0000,
                ArmAbi::Arm64 => 0x1_0000_0000,
            },
            mapped_regions: Vec::new(),
            debug,
            stop_reason: None,
            current_tid,
            monotonic_start: Instant::now(),
            uid: ANDROID_UID,
            gid: ANDROID_UID,
        }
    }

    pub(super) fn clock_time(&self, clock: u64) -> Duration {
        match clock {
            1 | 4 | 6 | 7 => self.monotonic_start.elapsed(),
            _ => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        }
    }

    pub fn alloc_mmap(&mut self, uc: &Dynarmic, len: usize, prot: u32) -> Result<u64, i64> {
        self.alloc_mmap_aligned(uc, len, prot, 1)
    }

    pub(super) fn alloc_mmap_aligned(
        &mut self,
        uc: &Dynarmic,
        len: usize,
        prot: u32,
        requested_alignment: u64,
    ) -> Result<u64, i64> {
        let aligned = len.checked_add(0xFFF).ok_or(12_i64)? & !0xFFF;
        let size = aligned.max(0x1000);
        // Align large allocations (>= 2MB) to 4MB boundary for Android Bionic jemalloc chunks
        let default_alignment: u64 = if size >= 0x20_0000 {
            0x40_0000
        } else {
            0x1_0000
        };
        let align = requested_alignment.max(default_alignment);
        let addr = self.mmap_next.checked_add(align - 1).ok_or(12_i64)? & !(align - 1);
        let end = addr
            .checked_add(size as u64)
            .and_then(|end| end.checked_add(0xFFFF))
            .ok_or(12_i64)?
            & !0xFFFF;
        if uc.abi() == ArmAbi::Arm32 && end > 0x5000_0000 {
            return Err(12); // ENOMEM
        }
        let uc_prot = linux_prot_to_uc(prot);
        let effective = if uc_prot == PROT_NONE {
            PROT_ALL
        } else {
            uc_prot | PROT_READ | PROT_WRITE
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
        self.mmap_next = end;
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

    pub(super) fn host_madvise_dontneed(&self, guest_addr: u64, len: usize) {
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

    pub(super) fn is_futex(&self, uc: &Dynarmic) -> bool {
        match uc.abi() {
            ArmAbi::Arm32 => uc.reg_read_u64(reg::x(7)).ok() == Some(240),
            ArmAbi::Arm64 => uc.reg_read_u64(reg::X8).ok() == Some(98),
        }
    }

    pub fn handle_syscall(&mut self, uc: &Dynarmic) {
        let arm32 = uc.abi() == ArmAbi::Arm32;
        let syscall_register = if arm32 { reg::x(7) } else { reg::X8 };
        let original_nr = uc.reg_read_u64(syscall_register).unwrap_or(0);
        let args = std::array::from_fn(|index| uc.reg_read_u64(reg::x(index)).unwrap_or(0));
        let (nr, [a0, a1, a2, a3, a4, a5]) = if arm32 {
            translate_arm_syscall(original_nr, args)
        } else {
            (original_nr, args)
        };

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
                    let result =
                        unsafe { libc::ioctl(file.as_raw_fd(), RNDGETENTCNT as _, &mut count) };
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
            // renameat
            38 => match (uc.read_c_string(a1), uc.read_c_string(a3)) {
                (Ok(from), Ok(to))
                    if (from.starts_with('/') || a0 as i32 == -100)
                        && (to.starts_with('/') || a2 as i32 == -100) =>
                {
                    self.vfs.rename(&from, &to)
                }
                (Ok(_), Ok(_)) => -EBADF,
                _ => -EFAULT,
            },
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
                        log::debug!(target: "emu::syscall", "faccessat({:?}) = {}", path, r);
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
                            log::debug!(target: "emu::syscall", "openat({:?}, 0x{:x}) = {}", path, a2, fd);
                        }
                        fd as i64
                    }
                    Err(e) => {
                        if self.debug {
                            log::debug!(target: "emu::syscall", "openat({:?}, 0x{:x}) = -{}", path, a2, e);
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
                    let target = if arm32 {
                        "/system/bin/app_process32"
                    } else {
                        "/system/bin/app_process64"
                    };
                    let n = target.len().min(a3 as usize);
                    let _ = uc.mem_write(a2, &target.as_bytes()[..n]);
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
                self.stop_reason = Some(format!("guest requested exit with status {}", a0 as i32));
                if self.debug {
                    log::debug!(target: "emu::syscall", "exit({})", a0);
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
                write_guest_time(
                    uc,
                    a1,
                    now.as_secs(),
                    now.subsec_nanos(),
                    original_nr == 403,
                );
                0
            }
            // clock_getres
            114 => {
                if a1 != 0 {
                    write_guest_time(uc, a1, 0, 1, original_nr == 406);
                }
                0
            }
            // sched_yield
            124 => 0,
            // kill / tkill / tgkill
            129..=131 => {
                let (name, signal) = match nr {
                    129 => ("kill", a1),
                    130 => ("tkill", a1),
                    _ => ("tgkill", a2),
                };
                self.stop_reason =
                    Some(format!("guest called {name} with signal {}", signal as i32));
                if self.debug {
                    log::debug!(target: "emu::syscall", "{name}({a0}, {a1}, {a2})");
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
                    write_guest_time(uc, a0, now.as_secs(), now.subsec_micros(), false);
                }
                0
            }
            // getpid / gettid
            172 => self.vfs.pid as i64,
            178 => i64::from(self.current_tid),
            // getppid
            173 => 1180,
            // getresuid(ruid, euid, suid) / getresgid(rgid, egid, sgid)
            148 => {
                for ptr in [a0, a1, a2] {
                    if ptr != 0 {
                        let _ = uc.write_u32(ptr, self.uid);
                    }
                }
                0
            }
            150 => {
                for ptr in [a0, a1, a2] {
                    if ptr != 0 {
                        let _ = uc.write_u32(ptr, self.gid);
                    }
                }
                0
            }
            // getuid / geteuid
            174 | 175 => self.uid as i64,
            // getgid / getegid
            176 | 177 => self.gid as i64,
            ARM_SET_TLS if arm32 => uc.reg_write_u64(reg::TPIDR_EL0, a0).map_or(-EINVAL, |_| 0),
            ARM_LLSEEK if arm32 => {
                let offset = (a1 << 32) | a2;
                let position = self.sys_lseek(a0 as i32, offset as i64, a4 as i32);
                if position < 0 {
                    position
                } else {
                    uc.write_u64(a3, position as u64).map_or(-EFAULT, |_| 0)
                }
            }
            ARM_UGETRLIMIT if arm32 => {
                let _ = uc.write_u32(a1, 8 * 1024 * 1024);
                let _ = uc.write_u32(a1 + 4, u32::MAX);
                0
            }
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
                        if uc.mem_map(self.brk_mapped_end, map_sz, PROT_ALL).is_ok() {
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
                        if fd >= 0
                            && let Some(file) = self.vfs.fds.get(&fd)
                        {
                            let slice_opt: Option<&[u8]> = match file {
                                OpenFileKind::Memory { data, .. } => Some(data.as_slice()),
                                OpenFileKind::SharedBytes { data, .. } => Some(data.as_slice()),
                                _ => None,
                            };
                            if let Some(data) = slice_opt
                                && offset < data.len()
                            {
                                let end = (offset + len).min(data.len());
                                let _ = uc.mem_write(addr, &data[offset..end]);
                            }
                        }
                        if self.debug {
                            log::debug!(target: "emu::syscall", "mmap(len=0x{:x}, fd={}) = 0x{:x}", len, fd, addr);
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
                    log::debug!(target: "emu::syscall", "clone(flags=0x{:x}, stack=0x{:x}) -> EPERM",
                        a0, a1
                    );
                }
                -1
            }
            _ => {
                if self.debug {
                    log::debug!(target: "emu::syscall", "UNHANDLED nr={} (a0=0x{:x}, a1=0x{:x}, a2=0x{:x})",
                        original_nr, a0, a1, a2
                    );
                }
                -ENOSYS
            }
        };

        let _ = uc.reg_write_u64(reg::X0, ret as u64);
    }

    fn sys_read(&mut self, uc: &Dynarmic, fd: i32, buf_addr: u64, count: usize) -> i64 {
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
            OpenFileKind::SharedBytes { data, pos } => {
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
        uc: &Dynarmic,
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

    fn sys_write(&mut self, uc: &Dynarmic, fd: i32, buf_addr: u64, count: usize) -> i64 {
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
                if *is_stdio
                    && self.debug
                    && !bytes.is_empty()
                    && log::log_enabled!(target: "guest::stdout", log::Level::Debug)
                {
                    let text = String::from_utf8_lossy(&bytes);
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() {
                        log::debug!(target: "guest::stdout", "{trimmed:?}");
                    }
                }
                bytes.len() as i64
            }
            _ => bytes.len() as i64,
        }
    }

    fn sys_writev(&mut self, uc: &Dynarmic, fd: i32, iov_addr: u64, iovcnt: usize) -> i64 {
        let mut total = 0i64;
        let word = uc.abi().word_size();
        for i in 0..iovcnt.min(64) {
            let entry = iov_addr + i as u64 * 2 * word;
            let base = uc.read_word(entry).unwrap_or(0);
            let len = uc.read_word(entry + word).unwrap_or(0) as usize;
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
            OpenFileKind::SharedBytes { data, pos } => (data.len() as i64, pos),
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

    fn sys_getdents64(&mut self, uc: &Dynarmic, fd: i32, dirp: u64, count: usize) -> i64 {
        let Some(OpenFileKind::Directory { entries, idx }) = self.vfs.fds.get_mut(&fd) else {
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

const ARM_UGETRLIMIT: u64 = 191;
const ARM_LLSEEK: u64 = 140;
const ARM_SET_TLS: u64 = 0xF0005;

// Translate ARM EABI syscall numbers and argument layouts to the shared implementation.
fn translate_arm_syscall(number: u64, args: [u64; 6]) -> (u64, [u64; 6]) {
    let [a0, a1, a2, a3, a4, a5] = args;
    let at_fdcwd = (-100i64) as u64;
    let translated = match number {
        1 => 93,                                                       // exit
        3 => 63,                                                       // read
        4 => 64,                                                       // write
        5 => return (56, [at_fdcwd, a0, a1, a2, 0, 0]),                // open
        6 => 57,                                                       // close
        10 => return (35, [at_fdcwd, a0, 0, 0, 0, 0]),                 // unlink
        19 => return (62, [a0, a1 as i32 as i64 as u64, a2, 0, 0, 0]), // lseek
        20 => 172,                                                     // getpid
        24 | 199 => 174,                                               // getuid / getuid32
        33 => return (48, [at_fdcwd, a0, a1, 0, 0, 0]),                // access
        37 => 129,                                                     // kill
        38 => return (38, [at_fdcwd, a0, at_fdcwd, a1, 0, 0]),         // rename
        41 => 23,                                                      // dup
        45 => 214,                                                     // brk
        47 | 200 => 176,                                               // getgid / getgid32
        49 | 201 => 175,                                               // geteuid / geteuid32
        50 | 202 => 177,                                               // getegid / getegid32
        54 => 29,                                                      // ioctl
        55 | 221 => 25,                                                // fcntl / fcntl64
        64 => 173,                                                     // getppid
        78 => 169,                                                     // gettimeofday
        85 => return (78, [at_fdcwd, a0, a1, a2, 0, 0]),               // readlink
        91 => 215,                                                     // munmap
        93 => 46,                                                      // ftruncate
        120 => 220,                                                    // clone
        122 => 160,                                                    // uname
        125 => 226,                                                    // mprotect
        146 => 66,                                                     // writev
        158 => 124,                                                    // sched_yield
        162 => 101,                                                    // nanosleep
        172 => 167,                                                    // prctl
        174 => 134,                                                    // rt_sigaction
        175 => 135,                                                    // rt_sigprocmask
        180 => return (67, [a0, a1, a2, (a5 << 32) | a4, 0, 0]),       // pread64
        183 => 17,                                                     // getcwd
        186 => 132,                                                    // sigaltstack
        192 => return (222, [a0, a1, a2, a3, a4, a5 << 12]),           // mmap2
        195 | 196 => return (79, [at_fdcwd, a0, a1, 0, 0, 0]),         // stat64 / lstat64
        197 => 80,                                                     // fstat64
        217 => 61,                                                     // getdents64
        220 => 233,                                                    // madvise
        224 => 178,                                                    // gettid
        238 => 130,                                                    // tkill
        248 => 94,                                                     // exit_group
        256 => 96,                                                     // set_tid_address
        263 | 403 => 113, // clock_gettime / clock_gettime64
        264 | 406 => 114, // clock_getres / clock_getres_time64
        268 => 131,       // tgkill
        281 => 198,       // socket
        322 => 56,        // openat
        323 => 34,        // mkdirat
        327 => 79,        // fstatat64
        328 => 35,        // unlinkat
        329 => 38,        // renameat
        332 => 78,        // readlinkat
        334 => 48,        // faccessat
        338 => 99,        // set_robust_list
        358 => 24,        // dup3
        369 => 261,       // prlimit64
        384 => 278,       // getrandom
        397 => 291,       // statx
        ARM_UGETRLIMIT | ARM_LLSEEK | ARM_SET_TLS => number,
        _ => u64::MAX,
    };
    (translated, args)
}

fn write_guest_time(uc: &Dynarmic, address: u64, seconds: u64, fraction: u32, time64: bool) {
    if time64 || uc.abi() == ArmAbi::Arm64 {
        let _ = uc.write_u64(address, seconds);
        let _ = uc.write_u64(address + 8, u64::from(fraction));
    } else {
        let _ = uc.write_u32(address, seconds as u32);
        let _ = uc.write_u32(address + 4, fraction);
    }
}

fn linux_prot_to_uc(prot: u32) -> u32 {
    let mut p = PROT_NONE;
    if (prot & 1) != 0 {
        p |= PROT_READ;
    }
    if (prot & 2) != 0 {
        p |= PROT_WRITE;
    }
    if (prot & 4) != 0 {
        p |= PROT_EXEC;
    }
    p
}

pub(crate) fn write_stat(uc: &Dynarmic, addr: u64, mode: u32, size: u64) {
    if uc.abi() == ArmAbi::Arm32 {
        let mut buf = [0u8; 104];
        buf[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
        buf[12..16].copy_from_slice(&1000u32.to_le_bytes()); // __st_ino
        buf[16..20].copy_from_slice(&mode.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
        buf[24..28].copy_from_slice(&10281u32.to_le_bytes()); // st_uid
        buf[28..32].copy_from_slice(&10281u32.to_le_bytes()); // st_gid
        buf[48..56].copy_from_slice(&size.to_le_bytes());
        buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
        buf[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes());
        buf[96..104].copy_from_slice(&1000u64.to_le_bytes()); // st_ino
        let _ = uc.mem_write(addr, &buf);
        return;
    }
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

fn write_uname(uc: &Dynarmic, addr: u64) {
    let mut buf = [0u8; 390];
    let fields = [
        "Linux",
        "localhost",
        "5.10.168-android12-9-00010-g8e9c4a",
        "#1 SMP PREEMPT Thu Jun 15 10:21:14 UTC 2023",
        if uc.abi() == ArmAbi::Arm32 {
            "armv7l"
        } else {
            "aarch64"
        },
        "",
    ];
    for (i, f) in fields.iter().enumerate() {
        let bytes = f.as_bytes();
        let n = bytes.len().min(64);
        buf[i * 65..i * 65 + n].copy_from_slice(&bytes[..n]);
    }
    let _ = uc.mem_write(addr, &buf);
}

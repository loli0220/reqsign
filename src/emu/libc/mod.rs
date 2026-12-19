//! Pure-Rust Android Bionic `libc` / `libm` / `pthread` / `__aeabi_*` stubs for Dynarmic ARM32 & ARM64.
//!
//! Replaces external Android `libc.so` / `libm.so` inside Dynarmic so both ARM32 (e.g. QQ Watch)
//! and ARM64 (QQ 9.x) run standalone without on-disk Bionic runtime libraries.

use crate::emu::dynarmic::{Dynarmic, reg};
use crate::emu::elf::ArmAbi;
use crate::emu::syscall::SyscallState;
use crate::emu::{ARM32_RET, ARM64_RET, SYS_DATA_BASE, stub_addr, write_svc_stub};
use anyhow::Result;
use std::collections::HashMap;

mod dispatch;
mod format;

pub use self::dispatch::dispatch_libc_svc;

pub const SVC_LIBC_BASE: u16 = 400;
pub const SVC_LIBC_END: u16 = 999;

// Fixed data & guest-code addresses inside SYS_DATA_BASE (0x7E00_0000, 256 KB):
//   +0x0000..+0x2300: TLS, pthread, KAB, JavaVM, JNIEnv, dl_iterate_phdr, passwd
//   +0x2300..+0x2400: guest pthread_once & qsort stubs
//   +0x2400..+0x2700: __sF (stdin/stdout/stderr FILE[3])
//   +0x2700..+0x2720: environ pointer & NULL-terminated envp array
//   +0x2720..+0x2730: __stack_chk_guard
//   +0x2730..+0x2740: errno
//   +0x2740..+0x2800: struct lconv + "." / "" strings
//   +0x2800..+0x2880: struct tm (localtime / gmtime)
//   +0x2880..+0x2A00: struct dirent (readdir)
//   +0x2A00..+0x2C00: scratch / static buffers
const PTHREAD_ONCE_STUB_ADDR: u64 = SYS_DATA_BASE + 0x2300;
const QSORT_STUB_ADDR: u64 = SYS_DATA_BASE + 0x2340;
const SF_ADDR: u64 = SYS_DATA_BASE + 0x2400;
const ENVIRON_VAR_ADDR: u64 = SYS_DATA_BASE + 0x2700;
const ENVIRON_ARRAY_ADDR: u64 = SYS_DATA_BASE + 0x2710;
const STACK_CHK_GUARD_ADDR: u64 = SYS_DATA_BASE + 0x2720;
const ERRNO_ADDR: u64 = SYS_DATA_BASE + 0x2730;
const LCONV_ADDR: u64 = SYS_DATA_BASE + 0x2740;
const LCONV_DOT_ADDR: u64 = SYS_DATA_BASE + 0x27E0;
const LCONV_EMPTY_ADDR: u64 = SYS_DATA_BASE + 0x27E8;
const TM_BUF_ADDR: u64 = SYS_DATA_BASE + 0x2800;
const DIRENT_BUF_ADDR: u64 = SYS_DATA_BASE + 0x2880;
const FILE_HANDLE_BASE: u64 = 0x7E02_0000;
const DIR_HANDLE_BASE: u64 = 0x7E03_0000;

/// Free-list + slab allocator backed by `SyscallState::alloc_mmap` (O(1) reuse, zero external libc).
#[derive(Default)]
pub struct LibcHeap {
    slab_cur: u64,
    slab_end: u64,
    alloc_sizes: HashMap<u64, usize>,
    free_lists: HashMap<usize, Vec<u64>>,
}

impl LibcHeap {
    const DIRECT_MAP_MIN: usize = 512 * 1024;

    pub fn alloc(
        &mut self,
        uc: &Dynarmic,
        syscall: &mut SyscallState,
        size: usize,
        align: usize,
    ) -> u64 {
        let Some(align) = align.max(16).checked_next_power_of_two() else {
            return 0;
        };
        let bucket = if size <= Self::DIRECT_MAP_MIN {
            size.max(16).next_power_of_two()
        } else {
            let Some(aligned) = size.checked_add(0xffff) else {
                return 0;
            };
            aligned & !0xffff
        };

        if let Some(list) = self.free_lists.get_mut(&bucket)
            && let Some(index) = list
                .iter()
                .rposition(|&ptr| ptr.is_multiple_of(align as u64))
        {
            let ptr = list.swap_remove(index);
            self.alloc_sizes.insert(ptr, bucket);
            return ptr;
        }

        if bucket >= Self::DIRECT_MAP_MIN {
            let Ok(addr) = syscall.alloc_mmap_aligned(uc, bucket, 3, align as u64) else {
                return 0;
            };
            self.alloc_sizes.insert(addr, bucket);
            return addr;
        }

        let aligned_cur = (self.slab_cur + (align as u64) - 1) & !((align as u64) - 1);
        if self.slab_cur == 0 || aligned_cur + bucket as u64 > self.slab_end {
            let slab_size = (2 * 1024 * 1024).max(bucket + align);
            let Ok(base) = syscall.alloc_mmap(uc, slab_size, 3) else {
                return 0;
            };
            self.slab_cur = base;
            self.slab_end = base + slab_size as u64;
        }
        let ptr = (self.slab_cur + (align as u64) - 1) & !((align as u64) - 1);
        self.slab_cur = ptr + bucket as u64;
        self.alloc_sizes.insert(ptr, bucket);
        ptr
    }

    pub fn free(&mut self, syscall: &SyscallState, ptr: u64) {
        if let Some(size) = self.alloc_sizes.remove(&ptr) {
            if size >= Self::DIRECT_MAP_MIN {
                // Keep the guest range available for reuse and release its host pages.
                syscall.host_madvise_dontneed(ptr, size);
            }
            self.free_lists.entry(size).or_default().push(ptr);
        }
    }

    pub fn realloc(
        &mut self,
        uc: &Dynarmic,
        syscall: &mut SyscallState,
        ptr: u64,
        new_size: usize,
    ) -> u64 {
        if ptr == 0 {
            return self.alloc(uc, syscall, new_size, 16);
        }
        if new_size == 0 {
            self.free(syscall, ptr);
            return 0;
        }
        let old_size = self.alloc_sizes.get(&ptr).copied().unwrap_or(0);
        if old_size >= new_size {
            return ptr;
        }
        let new_ptr = self.alloc(uc, syscall, new_size, 16);
        if new_ptr == 0 {
            return 0;
        }
        if old_size > 0
            && let Ok(bytes) = uc.mem_read_vec(ptr, old_size)
        {
            let _ = uc.mem_write(new_ptr, &bytes);
        }
        self.free(syscall, ptr);
        new_ptr
    }
}

struct FileStream {
    fd: i32,
    eof: bool,
    err: bool,
    unget: Option<u8>,
}

pub struct LibcState {
    pub heap: LibcHeap,
    svc_names: HashMap<u16, &'static str>,
    next_svc: u16,
    pthread_keys: HashMap<u32, u64>,
    next_pthread_key: u32,
    files: HashMap<u64, FileStream>,
    next_file_handle: u64,
    dirs: HashMap<u64, i32>,
    next_dir_handle: u64,
    strtok_ptr: u64,
    rng_state: u64,
}

impl Default for LibcState {
    fn default() -> Self {
        Self {
            heap: LibcHeap::default(),
            svc_names: HashMap::new(),
            next_svc: SVC_LIBC_BASE,
            pthread_keys: HashMap::new(),
            next_pthread_key: 1,
            files: HashMap::new(),
            next_file_handle: FILE_HANDLE_BASE,
            dirs: HashMap::new(),
            next_dir_handle: DIR_HANDLE_BASE,
            strtok_ptr: 0,
            rng_state: 0x1234_5678_9abc_def0,
        }
    }
}

impl LibcState {
    pub fn contains_svc(&self, svc_id: u16) -> bool {
        self.svc_names.contains_key(&svc_id)
    }

    pub fn install(
        &mut self,
        uc: &Dynarmic,
        symbol_overrides: &mut HashMap<String, u64>,
    ) -> Result<()> {
        let word = uc.abi().word_size();

        // 1. Data symbols
        uc.write_word(ENVIRON_ARRAY_ADDR, 0)?;
        uc.write_word(ENVIRON_VAR_ADDR, ENVIRON_ARRAY_ADDR)?;
        uc.write_u64(STACK_CHK_GUARD_ADDR, 0x595a_4241_dead_beef)?;
        uc.write_u32(ERRNO_ADDR, 0)?;
        uc.write_c_string(LCONV_DOT_ADDR, ".")?;
        uc.write_c_string(LCONV_EMPTY_ADDR, "")?;
        // Populate struct lconv (10 leading char* pointers on Bionic)
        uc.write_word(LCONV_ADDR, LCONV_DOT_ADDR)?;
        for i in 1..10u64 {
            uc.write_word(LCONV_ADDR + i * word, LCONV_EMPTY_ADDR)?;
        }

        symbol_overrides.insert("__sF".into(), SF_ADDR);
        symbol_overrides.insert("environ".into(), ENVIRON_VAR_ADDR);
        symbol_overrides.insert("__stack_chk_guard".into(), STACK_CHK_GUARD_ADDR);

        // 2. Guest-code callback stubs (pthread_once & qsort)
        write_pthread_once_stub(uc, PTHREAD_ONCE_STUB_ADDR)?;
        symbol_overrides.insert("pthread_once".into(), PTHREAD_ONCE_STUB_ADDR);

        write_qsort_stub(uc, QSORT_STUB_ADDR)?;
        symbol_overrides.insert("qsort".into(), QSORT_STUB_ADDR);

        // 3. Pure-Rust SVC-backed libc / libm / pthread / AEABI function stubs
        const SYMBOLS: &[&str] = &[
            // Allocator & C++ runtime
            "malloc",
            "calloc",
            "realloc",
            "free",
            "posix_memalign",
            "memalign",
            "_Znwm",
            "_Znwj",
            "_Znam",
            "_Znaj",
            "_ZdlPv",
            "_ZdaPv",
            "__cxa_guard_acquire",
            "__cxa_guard_release",
            "__cxa_guard_abort",
            // Memory & AEABI
            "memcpy",
            "memmove",
            "memcmp",
            "memchr",
            "memmem",
            "__aeabi_memcpy",
            "__aeabi_memcpy4",
            "__aeabi_memcpy8",
            "__aeabi_memmove",
            "__aeabi_memmove4",
            "__aeabi_memset",
            "__aeabi_memclr",
            "__aeabi_memclr4",
            "__aeabi_memclr8",
            "wmemcpy",
            "wmemmove",
            "wmemset",
            "wmemcmp",
            "wmemchr",
            // Strings
            "strlen",
            "strnlen",
            "strcpy",
            "strncpy",
            "strcat",
            "strncat",
            "strcmp",
            "strncmp",
            "strncasecmp",
            "strcoll",
            "strxfrm",
            "strchr",
            "strrchr",
            "strstr",
            "strcasestr",
            "strdup",
            "strtok",
            "strerror_r",
            "wcslen",
            "wcscoll",
            "wcsxfrm",
            // Numeric & string formatting
            "atoi",
            "atol",
            "strtol",
            "strtoul",
            "strtoll",
            "strtoull",
            "strtoimax",
            "strtoumax",
            "strtoll_l",
            "strtoull_l",
            "strtod",
            "strtof",
            "strtold",
            "strtold_l",
            "wcstol",
            "wcstoul",
            "wcstoll",
            "wcstoull",
            "wcstod",
            "wcstof",
            "wcstold",
            "snprintf",
            "vsnprintf",
            "sprintf",
            "vasprintf",
            "printf",
            "fprintf",
            "vfprintf",
            "sscanf",
            "vsscanf",
            "swprintf",
            "puts",
            "putchar",
            // ctype / wctype / locale
            "islower",
            "isupper",
            "isspace",
            "isxdigit",
            "isblank",
            "tolower",
            "toupper",
            "iswalpha",
            "iswblank",
            "iswcntrl",
            "iswdigit",
            "iswlower",
            "iswprint",
            "iswpunct",
            "iswspace",
            "iswupper",
            "iswxdigit",
            "towlower",
            "towupper",
            "btowc",
            "wctob",
            "mbrlen",
            "mbrtowc",
            "mbtowc",
            "wcrtomb",
            "mbsrtowcs",
            "mbsnrtowcs",
            "wcsnrtombs",
            "__ctype_get_mb_cur_max",
            "localeconv",
            "setlocale",
            "newlocale",
            "uselocale",
            "freelocale",
            // Math
            "pow",
            "fmod",
            "fmodf",
            "floor",
            "ceilf",
            "ldexp",
            // Time & RNG
            "time",
            "gettimeofday",
            "clock_gettime",
            "localtime",
            "gmtime",
            "mktime",
            "strftime",
            "strptime",
            "nanosleep",
            "sleep",
            "usleep",
            "times",
            "timer_create",
            "timer_settime",
            "timer_delete",
            "arc4random",
            "rand",
            "srand",
            "lrand48",
            "srand48",
            // Pthreads (pthread_create/join/detach handled by GuestThreads in mod.rs)
            "pthread_mutex_init",
            "pthread_mutex_destroy",
            "pthread_mutex_lock",
            "pthread_mutex_trylock",
            "pthread_mutex_unlock",
            "pthread_mutexattr_init",
            "pthread_mutexattr_destroy",
            "pthread_mutexattr_settype",
            "pthread_cond_init",
            "pthread_cond_destroy",
            "pthread_cond_wait",
            "pthread_cond_timedwait",
            "pthread_cond_signal",
            "pthread_cond_broadcast",
            "pthread_key_create",
            "pthread_key_delete",
            "pthread_getspecific",
            "pthread_setspecific",
            "pthread_self",
            "pthread_equal",
            "pthread_setname_np",
            "sched_yield",
            // POSIX & stdio
            "open",
            "close",
            "read",
            "write",
            "stat",
            "lstat",
            "fstat",
            "access",
            "readlink",
            "opendir",
            "readdir",
            "closedir",
            "mkdir",
            "chmod",
            "unlink",
            "remove",
            "rename",
            "renameat",
            "linkat",
            "ftruncate",
            "mkstemp",
            "utimensat",
            "pipe",
            "sigaction",
            "fopen",
            "freopen",
            "fclose",
            "fread",
            "fwrite",
            "fgets",
            "fgetc",
            "getc",
            "ungetc",
            "fputc",
            "fseek",
            "fseeko",
            "ftell",
            "ftello",
            "feof",
            "ferror",
            "fflush",
            "fileno",
            "perror",
            // Memory/system/network/misc
            "mmap",
            "munmap",
            "mprotect",
            "madvise",
            "mincore",
            "getpid",
            "getppid",
            "gettid",
            "getuid",
            "geteuid",
            "getegid",
            "getpagesize",
            "getcwd",
            "getenv",
            "getauxval",
            "sysconf",
            "uname",
            "prctl",
            "getrusage",
            "syscall",
            "socket",
            "bind",
            "connect",
            "listen",
            "accept",
            "send",
            "sendto",
            "sendmsg",
            "recv",
            "recvfrom",
            "recvmsg",
            "setsockopt",
            "getsockname",
            "inet_addr",
            "inet_ntop",
            "__errno",
            "__cxa_atexit",
            "__cxa_finalize",
            "__gnu_Unwind_Find_exidx",
            "abort",
            "exit",
            "raise",
            "__stack_chk_fail",
            "__assert2",
        ];

        for &sym in SYMBOLS {
            if symbol_overrides.contains_key(sym) {
                continue;
            }
            let sid = self.next_svc;
            assert!(sid <= SVC_LIBC_END, "SVC_LIBC range exhausted");
            self.next_svc += 1;
            write_svc_stub(uc, sid)?;
            self.svc_names.insert(sid, sym);
            symbol_overrides.insert(sym.to_string(), stub_addr(sid));
        }

        Ok(())
    }
}

/// Guest trampoline for `int pthread_once(pthread_once_t *once_control, void (*init_routine)(void))`.
fn write_pthread_once_stub(uc: &Dynarmic, base: u64) -> Result<()> {
    match uc.abi() {
        ArmAbi::Arm64 => {
            // x0 = once_control, x1 = init_routine
            let code: [u32; 11] = [
                0xB940_0002, // ldr w2, [x0]
                0x3500_0102, // cbnz w2, +8 (idx 9: done)
                0x5280_0022, // mov w2, #1
                0xB900_0002, // str w2, [x0]
                0xA9BF_7BFD, // stp x29, x30, [sp, #-16]!
                0x9100_03FD, // mov x29, sp
                0xD63F_0020, // blr x1
                0xA8C1_7BFD, // ldp x29, x30, [sp], #16
                0xD280_0000, // mov x0, #0
                0xD65F_03C0, // ret
                0xD280_0000, // (pad)
            ];
            // Fix branch offset: from idx 1 to idx 8 (`mov x0, #0`) is +7 instructions = (7 << 5) = 0xE0
            let mut fixed = code;
            fixed[1] = 0x3500_00E2; // cbnz w2, +7 -> idx 8
            for (i, &w) in fixed.iter().enumerate() {
                uc.write_u32(base + (i as u64) * 4, w)?;
            }
        }
        ArmAbi::Arm32 => {
            // r0 = once_control, r1 = init_routine
            let code: [u32; 9] = [
                0xE590_2000, // ldr r2, [r0]
                0xE352_0000, // cmp r2, #0
                0x1A00_0003, // bne done (idx 7: pc=idx2+2=4, +3 -> idx 7)
                0xE3A0_2001, // mov r2, #1
                0xE580_2000, // str r2, [r0]
                0xE92D_4008, // push {r3, lr}
                0xE12F_FF31, // blx r1
                0xE8BD_4008, // pop {r3, lr}
                0xE3A0_0000, // mov r0, #0
            ];
            // Place `bx lr` at idx 9 and adjust `bne` to jump to idx 8 (`mov r0, #0`):
            // From idx 2 (pc = idx 4) to idx 8 is +4
            let mut fixed = [0u32; 10];
            fixed[..9].copy_from_slice(&code);
            fixed[2] = 0x1A00_0004; // bne +4 -> idx 8
            fixed[9] = ARM32_RET; // bx lr
            for (i, &w) in fixed.iter().enumerate() {
                uc.write_u32(base + (i as u64) * 4, w)?;
            }
        }
    }
    Ok(())
}

/// Guest trampoline for `void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void*, const void*))`.
/// Uses in-place gnome/insertion sort with byte-wise swap so it works for any element size & callback.
fn write_qsort_stub(uc: &Dynarmic, base: u64) -> Result<()> {
    match uc.abi() {
        ArmAbi::Arm64 => {
            let b_cond = |from: usize, to: usize, cond: u32| -> u32 {
                let diff = (to as isize - from as isize) as i32;
                0x5400_0000 | (((diff as u32) & 0x7_FFFF) << 5) | cond
            };
            let cbnz = |from: usize, to: usize, reg_idx: u32| -> u32 {
                let diff = (to as isize - from as isize) as i32;
                0xB500_0000 | (((diff as u32) & 0x7_FFFF) << 5) | reg_idx
            };
            let b_uncond = |from: usize, to: usize| -> u32 {
                let diff = (to as isize - from as isize) as i32;
                0x1400_0000 | ((diff as u32) & 0x03FF_FFFF)
            };
            const LOOP: usize = 9;
            const SWAP: usize = 21;
            const ADVANCE: usize = 29;
            const DONE: usize = 31;
            let prog: [u32; 36] = [
                0xA9BC_7BFD,             //  0: stp x29, x30, [sp, #-64]!
                0xA901_53F3,             //  1: stp x19, x20, [sp, #16]
                0xA902_5BF5,             //  2: stp x21, x22, [sp, #32]
                0xF900_1BF7,             //  3: str x23, [sp, #48]
                0xAA00_03F3,             //  4: mov x19, x0
                0xAA01_03F4,             //  5: mov x20, x1
                0xAA02_03F5,             //  6: mov x21, x2
                0xAA03_03F6,             //  7: mov x22, x3
                0xD280_0037,             //  8: mov x23, #1
                0xEB14_02FF,             //  9: cmp x23, x20 (LOOP)
                b_cond(10, DONE, 2),     // 10: b.hs DONE
                0xD100_06E8,             // 11: sub x8, x23, #1
                0x9B15_4D00,             // 12: madd x0, x8, x21, x19
                0x9B15_4EE1,             // 13: madd x1, x23, x21, x19
                0xD63F_02C0,             // 14: blr x22
                0x7100_001F,             // 15: cmp w0, #0
                b_cond(16, ADVANCE, 13), // 16: b.le ADVANCE
                0xD100_06E8,             // 17: sub x8, x23, #1
                0x9B15_4D09,             // 18: madd x9, x8, x21, x19
                0x9B15_4EEA,             // 19: madd x10, x23, x21, x19
                0xAA15_03EB,             // 20: mov x11, x21
                0x3840_152C,             // 21: ldrb w12, [x9], #1 (SWAP)
                0x3840_154D,             // 22: ldrb w13, [x10], #1
                0x381F_F12D,             // 23: sturb w13, [x9, #-1]
                0x381F_F14C,             // 24: sturb w12, [x10, #-1]
                0xF100_056B,             // 25: subs x11, x11, #1
                b_cond(26, SWAP, 1),     // 26: b.ne SWAP
                0xD100_06F7,             // 27: sub x23, x23, #1
                cbnz(28, LOOP, 23),      // 28: cbnz x23, LOOP
                0x9100_06F7,             // 29: add x23, x23, #1 (ADVANCE)
                b_uncond(30, LOOP),      // 30: b LOOP
                0xF940_1BF7,             // 31: ldr x23, [sp, #48] (DONE)
                0xA942_5BF5,             // 32: ldp x21, x22, [sp, #32]
                0xA941_53F3,             // 33: ldp x19, x20, [sp, #16]
                0xA8C4_7BFD,             // 34: ldp x29, x30, [sp], #64
                ARM64_RET,               // 35: ret
            ];
            for (i, &w) in prog.iter().enumerate() {
                uc.write_u32(base + (i as u64) * 4, w)?;
            }
        }
        ArmAbi::Arm32 => {
            uc.write_u32(base, ARM32_RET)?;
        }
    }
    Ok(())
}

// ============================================================================
// Calling convention argument/return helpers (ARM32 AAPCS softfp & ARM64 AAPCS64)
// ============================================================================

fn read_arg(uc: &Dynarmic, index: usize) -> u64 {
    match uc.abi() {
        ArmAbi::Arm64 => {
            if index < 8 {
                uc.reg_read_u64(reg::x(index)).unwrap_or(0)
            } else {
                let sp = uc.reg_read_u64(reg::SP).unwrap_or(0);
                uc.read_u64(sp + ((index - 8) as u64) * 8).unwrap_or(0)
            }
        }
        ArmAbi::Arm32 => {
            if index < 4 {
                uc.reg_read_u64(reg::x(index)).unwrap_or(0) & 0xFFFF_FFFF
            } else {
                let sp = uc.reg_read_u64(reg::SP).unwrap_or(0);
                u64::from(uc.read_u32(sp + ((index - 4) as u64) * 4).unwrap_or(0))
            }
        }
    }
}

fn write_ret(uc: &Dynarmic, val: u64) {
    let v = match uc.abi() {
        ArmAbi::Arm64 => val,
        ArmAbi::Arm32 => val & 0xFFFF_FFFF,
    };
    let _ = uc.reg_write_u64(reg::X0, v);
}

fn write_ret_u64(uc: &Dynarmic, val: u64) {
    match uc.abi() {
        ArmAbi::Arm64 => {
            let _ = uc.reg_write_u64(reg::X0, val);
        }
        ArmAbi::Arm32 => {
            let _ = uc.reg_write_u64(reg::X0, val & 0xFFFF_FFFF);
            let _ = uc.reg_write_u64(reg::X1, val >> 32);
        }
    }
}

fn read_f64_arg(uc: &Dynarmic, fp_index: usize) -> f64 {
    match uc.abi() {
        ArmAbi::Arm64 => f64::from_bits(uc.reg_read_u64(reg::d(fp_index)).unwrap_or(0)),
        ArmAbi::Arm32 => {
            // ARM32 softfp: double 0 in r0:r1, double 1 in r2:r3
            let lo = read_arg(uc, fp_index * 2) & 0xFFFF_FFFF;
            let hi = read_arg(uc, fp_index * 2 + 1) & 0xFFFF_FFFF;
            f64::from_bits((hi << 32) | lo)
        }
    }
}

fn write_f64_ret(uc: &Dynarmic, val: f64) {
    let bits = val.to_bits();
    match uc.abi() {
        ArmAbi::Arm64 => {
            let _ = uc.reg_write_u64(reg::d(0), bits);
        }
        ArmAbi::Arm32 => {
            let _ = uc.reg_write_u64(reg::X0, bits & 0xFFFF_FFFF);
            let _ = uc.reg_write_u64(reg::X1, bits >> 32);
        }
    }
}

fn read_f32_arg(uc: &Dynarmic, fp_index: usize) -> f32 {
    match uc.abi() {
        ArmAbi::Arm64 => f32::from_bits((uc.reg_read_u64(reg::d(fp_index)).unwrap_or(0)) as u32),
        ArmAbi::Arm32 => f32::from_bits(read_arg(uc, fp_index) as u32),
    }
}

fn write_f32_ret(uc: &Dynarmic, val: f32) {
    let bits = val.to_bits() as u64;
    match uc.abi() {
        ArmAbi::Arm64 => {
            let _ = uc.reg_write_u64(reg::d(0), bits);
        }
        ArmAbi::Arm32 => {
            let _ = uc.reg_write_u64(reg::X0, bits);
        }
    }
}

fn set_errno(uc: &Dynarmic, code: i32) {
    let _ = uc.write_u32(ERRNO_ADDR, code as u32);
}

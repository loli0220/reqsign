//! Pure-Rust Android Bionic `libc` / `libm` / `pthread` / `__aeabi_*` stubs for Dynarmic ARM32 & ARM64.
//!
//! Replaces external Android `libc.so` / `libm.so` inside Dynarmic so both ARM32 (e.g. QQ Watch)
//! and ARM64 (QQ 9.x) run standalone without on-disk Bionic runtime libraries.

use anyhow::Result;
use std::collections::HashMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::emu::dynarmic::{Dynarmic, reg};
use crate::emu::elf::ArmAbi;
use crate::emu::jni::JniBridge;
use crate::emu::syscall::{SyscallState, write_stat};
use crate::emu::vfs::{O_CREAT, O_DIRECTORY, O_TRUNC, OpenFileKind};
use crate::emu::{ARM32_RET, ARM64_RET, EmuContext, SYS_DATA_BASE, stub_addr, write_svc_stub};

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

// ============================================================================
// Variadic argument reader for printf / snprintf / vsnprintf / sscanf
// ============================================================================

struct VaReader<'a> {
    uc: &'a Dynarmic,
    mode: VaMode,
}

enum VaMode {
    Direct {
        next_idx: usize,
    },
    Arm32VaList {
        ptr: u64,
    },
    Arm64VaList {
        stack: u64,
        gr_top: u64,
        vr_top: u64,
        gr_offs: i32,
        vr_offs: i32,
    },
}

impl<'a> VaReader<'a> {
    fn direct(uc: &'a Dynarmic, first_va_idx: usize) -> Self {
        Self {
            uc,
            mode: VaMode::Direct {
                next_idx: first_va_idx,
            },
        }
    }

    fn from_va_list(uc: &'a Dynarmic, va_arg: u64) -> Self {
        match uc.abi() {
            ArmAbi::Arm32 => Self {
                uc,
                mode: VaMode::Arm32VaList { ptr: va_arg },
            },
            ArmAbi::Arm64 => {
                // On AArch64 AAPCS64, `va_list` is a 32-byte struct passed by value (in a register
                // if <=16B? No, 32B > 16B so AAPCS64 passes a pointer to the 32-byte `va_list` struct!).
                let stack = uc.read_u64(va_arg).unwrap_or(0);
                let gr_top = uc.read_u64(va_arg + 8).unwrap_or(0);
                let vr_top = uc.read_u64(va_arg + 16).unwrap_or(0);
                let gr_offs = uc.read_u32(va_arg + 24).unwrap_or(0) as i32;
                let vr_offs = uc.read_u32(va_arg + 28).unwrap_or(0) as i32;
                Self {
                    uc,
                    mode: VaMode::Arm64VaList {
                        stack,
                        gr_top,
                        vr_top,
                        gr_offs,
                        vr_offs,
                    },
                }
            }
        }
    }

    fn next_word(&mut self) -> u64 {
        match &mut self.mode {
            VaMode::Direct { next_idx } => {
                let v = read_arg(self.uc, *next_idx);
                *next_idx += 1;
                v
            }
            VaMode::Arm32VaList { ptr } => {
                let v = u64::from(self.uc.read_u32(*ptr).unwrap_or(0));
                *ptr += 4;
                v
            }
            VaMode::Arm64VaList {
                stack,
                gr_top,
                gr_offs,
                ..
            } => {
                if *gr_offs < 0 {
                    let addr = gr_top.wrapping_add(*gr_offs as i64 as u64);
                    *gr_offs += 8;
                    self.uc.read_u64(addr).unwrap_or(0)
                } else {
                    let v = self.uc.read_u64(*stack).unwrap_or(0);
                    *stack += 8;
                    v
                }
            }
        }
    }

    fn next_u64(&mut self) -> u64 {
        match self.uc.abi() {
            ArmAbi::Arm64 => self.next_word(),
            ArmAbi::Arm32 => match &mut self.mode {
                VaMode::Direct { next_idx } => {
                    if *next_idx % 2 == 1 {
                        *next_idx += 1;
                    }
                    let lo = read_arg(self.uc, *next_idx) & 0xFFFF_FFFF;
                    let hi = read_arg(self.uc, *next_idx + 1) & 0xFFFF_FFFF;
                    *next_idx += 2;
                    (hi << 32) | lo
                }
                VaMode::Arm32VaList { ptr } => {
                    if (*ptr & 7) != 0 {
                        *ptr = (*ptr + 7) & !7;
                    }
                    let v = self.uc.read_u64(*ptr).unwrap_or(0);
                    *ptr += 8;
                    v
                }
                VaMode::Arm64VaList { .. } => unreachable!(),
            },
        }
    }

    fn next_f64(&mut self) -> f64 {
        match &mut self.mode {
            VaMode::Arm64VaList {
                stack,
                vr_top,
                vr_offs,
                ..
            } => {
                if *vr_offs < 0 {
                    let addr = vr_top.wrapping_add(*vr_offs as i64 as u64);
                    *vr_offs += 16;
                    f64::from_bits(self.uc.read_u64(addr).unwrap_or(0))
                } else {
                    let v = self.uc.read_u64(*stack).unwrap_or(0);
                    *stack += 8;
                    f64::from_bits(v)
                }
            }
            _ => f64::from_bits(self.next_u64()),
        }
    }
}

fn format_printf(uc: &Dynarmic, fmt: &str, va: &mut VaReader<'_>) -> String {
    let mut out = String::with_capacity(fmt.len() + 32);
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut zero_pad = false;
        let mut left_align = false;
        let mut alt = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0' => zero_pad = true,
                b'-' => left_align = true,
                b'#' => alt = true,
                b'+' | b' ' => {}
                _ => break,
            }
            i += 1;
        }
        let mut width: usize = 0;
        if i < bytes.len() && bytes[i] == b'*' {
            width = va.next_word() as usize;
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                width = width * 10 + (bytes[i] - b'0') as usize;
                i += 1;
            }
        }
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                precision = Some(va.next_word() as usize);
                i += 1;
            } else {
                let mut p = 0usize;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    p = p * 10 + (bytes[i] - b'0') as usize;
                    i += 1;
                }
                precision = Some(p);
            }
        }
        let mut is_long = 0u8;
        let mut is_short = 0u8;
        while i < bytes.len() {
            match bytes[i] {
                b'l' => is_long = is_long.saturating_add(1),
                b'z' | b't' | b'j' => is_long = 2,
                b'h' => is_short = is_short.saturating_add(1),
                _ => break,
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let read_int = |va: &mut VaReader<'_>| -> u64 {
            if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                va.next_u64()
            } else {
                va.next_word()
            }
        };
        let is_int_spec = matches!(spec, b'd' | b'i' | b'u' | b'x' | b'X' | b'o');
        let apply_int_prec = |prefix: &str, digits: String, is_zero: bool| -> String {
            if let Some(p) = precision {
                if p == 0 && is_zero {
                    return prefix.to_string();
                }
                if digits.len() < p {
                    let mut s = String::with_capacity(prefix.len() + p);
                    s.push_str(prefix);
                    for _ in 0..(p - digits.len()) {
                        s.push('0');
                    }
                    s.push_str(&digits);
                    return s;
                }
            }
            if prefix.is_empty() {
                digits
            } else {
                format!("{prefix}{digits}")
            }
        };
        let piece = match spec {
            b's' => {
                let ptr = va.next_word();
                let mut s = if ptr == 0 {
                    "(null)".to_string()
                } else {
                    uc.read_c_string(ptr).unwrap_or_default()
                };
                if let Some(p) = precision
                    && s.len() > p
                {
                    s.truncate(p);
                }
                s
            }
            b'd' | b'i' => {
                let v = read_int(va);
                let signed = if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                    v as i64
                } else if is_short >= 2 {
                    v as i8 as i64
                } else if is_short == 1 {
                    v as i16 as i64
                } else {
                    v as i32 as i64
                };
                let (prefix, mag) = if signed < 0 {
                    ("-", signed.unsigned_abs())
                } else {
                    ("", signed as u64)
                };
                apply_int_prec(prefix, format!("{mag}"), mag == 0)
            }
            b'u' | b'x' | b'X' | b'o' => {
                let v = read_int(va);
                let val = if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                    v
                } else if is_short >= 2 {
                    v as u8 as u64
                } else if is_short == 1 {
                    v as u16 as u64
                } else {
                    v as u32 as u64
                };
                let (prefix, digits) = match spec {
                    b'u' => ("", format!("{val}")),
                    b'x' => (if alt && val != 0 { "0x" } else { "" }, format!("{val:x}")),
                    b'X' => (if alt && val != 0 { "0X" } else { "" }, format!("{val:X}")),
                    _ => (if alt && val != 0 { "0" } else { "" }, format!("{val:o}")),
                };
                apply_int_prec(prefix, digits, val == 0)
            }
            b'p' => format!("0x{:x}", va.next_word()),
            b'c' => ((va.next_word() & 0xFF) as u8 as char).to_string(),
            b'f' | b'F' | b'g' | b'G' | b'e' | b'E' => {
                let v = va.next_f64();
                let p = precision.unwrap_or(6);
                format!("{v:.p$}")
            }
            other => format!("%{}", other as char),
        };
        if piece.len() < width {
            let pad = width - piece.len();
            let effective_zero = zero_pad && !left_align && !(is_int_spec && precision.is_some());
            if left_align {
                out.push_str(&piece);
                for _ in 0..pad {
                    out.push(' ');
                }
            } else if effective_zero {
                let prefix_len = if piece.starts_with("0x") || piece.starts_with("0X") {
                    2
                } else if piece.starts_with('-') {
                    1
                } else {
                    0
                };
                out.push_str(&piece[..prefix_len]);
                for _ in 0..pad {
                    out.push('0');
                }
                out.push_str(&piece[prefix_len..]);
            } else {
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(&piece);
            }
        } else {
            out.push_str(&piece);
        }
    }
    out
}

fn write_snprintf_buf(uc: &Dynarmic, dst: u64, cap: usize, formatted: &str) -> u64 {
    let bytes = formatted.as_bytes();
    if dst != 0 && cap > 0 {
        let n = bytes.len().min(cap - 1);
        let _ = uc.mem_write(dst, &bytes[..n]);
        let _ = uc.mem_write(dst + n as u64, &[0]);
    }
    bytes.len() as u64
}

fn parse_str_int(s: &str, mut base: i32, signed: bool) -> (u64, usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            neg = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    if base == 0 {
        if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            base = 16;
            i += 2;
        } else if i < bytes.len() && bytes[i] == b'0' {
            base = 8;
        } else {
            base = 10;
        }
    } else if base == 16
        && i + 1 < bytes.len()
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
    {
        i += 2;
    }
    let start = i;
    let mut acc: u64 = 0;
    let radix = base.clamp(2, 36) as u32;
    while i < bytes.len() {
        let Some(d) = (bytes[i] as char).to_digit(radix) else {
            break;
        };
        acc = acc.wrapping_mul(radix as u64).wrapping_add(d as u64);
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    let out = if neg {
        if signed {
            (acc as i64).wrapping_neg() as u64
        } else {
            acc.wrapping_neg()
        }
    } else {
        acc
    };
    (out, i)
}

fn vfs_read_bytes(syscall: &mut SyscallState, fd: i32, max_len: usize) -> Result<Vec<u8>, i64> {
    let Some(file) = syscall.vfs.fds.get_mut(&fd) else {
        return Err(9);
    };
    match file {
        OpenFileKind::Memory { data, pos, .. } => {
            let avail = data.len().saturating_sub(*pos);
            let n = avail.min(max_len);
            let out = data[*pos..*pos + n].to_vec();
            *pos += n;
            Ok(out)
        }
        OpenFileKind::SharedBytes { data, pos } => {
            let avail = data.len().saturating_sub(*pos);
            let n = avail.min(max_len);
            let out = data[*pos..*pos + n].to_vec();
            *pos += n;
            Ok(out)
        }
        OpenFileKind::Random(f) => {
            let mut buf = vec![0u8; max_len];
            let mut f_ref = f.as_ref();
            let n = f_ref.read(&mut buf).unwrap_or(0);
            buf.truncate(n);
            Ok(buf)
        }
        OpenFileKind::DevNull { .. } => Ok(Vec::new()),
        OpenFileKind::Directory { .. } => Err(21),
    }
}

fn vfs_write_bytes(syscall: &mut SyscallState, fd: i32, src: &[u8]) -> Result<usize, i64> {
    if fd <= 2 {
        return Ok(src.len());
    }
    let Some(file) = syscall.vfs.fds.get_mut(&fd) else {
        return Err(9);
    };
    match file {
        OpenFileKind::Memory { data, pos, .. } => {
            let end = *pos + src.len();
            if end > data.len() {
                data.resize(end, 0);
            }
            data[*pos..end].copy_from_slice(src);
            *pos = end;
            Ok(src.len())
        }
        OpenFileKind::DevNull { .. } => Ok(src.len()),
        _ => Err(9),
    }
}

fn vfs_seek(syscall: &mut SyscallState, fd: i32, offset: i64, whence: i32) -> Result<i64, i64> {
    let Some(file) = syscall.vfs.fds.get_mut(&fd) else {
        return Err(9);
    };
    let (pos, len) = match file {
        OpenFileKind::Memory { data, pos, .. } => (pos, data.len() as i64),
        OpenFileKind::SharedBytes { data, pos } => (pos, data.len() as i64),
        _ => return Ok(0),
    };
    let base = match whence {
        0 => 0i64,        // SEEK_SET
        1 => *pos as i64, // SEEK_CUR
        2 => len,         // SEEK_END
        _ => return Err(22),
    };
    let next = base + offset;
    if next < 0 {
        return Err(22);
    }
    *pos = next as usize;
    Ok(next)
}

fn parse_fopen_flags(mode: &str) -> u32 {
    let mut flags = 0u32;
    if mode.contains('w') {
        flags |= O_CREAT | O_TRUNC;
    } else if mode.contains('a') {
        flags |= O_CREAT;
    }
    flags
}

fn write_tm(uc: &Dynarmic, secs: i64) {
    // Civil date conversion (UTC)
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3_600) as i32;
    let min = ((rem % 3_600) / 60) as i32;
    let sec = (rem % 60) as i32;
    let wday = ((days + 4).rem_euclid(7)) as i32;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as i32;
    let month = (mp + if mp < 10 { 3 } else { -9 }) as i32;
    let year = (y + i64::from(month <= 2)) as i32;

    let fields = [
        sec,
        min,
        hour,
        day,
        month - 1,
        year - 1900,
        wday,
        doy as i32,
        0, // tm_isdst
    ];
    for (i, &val) in fields.iter().enumerate() {
        let _ = uc.write_u32(TM_BUF_ADDR + (i as u64) * 4, val as u32);
    }
}

/// Dispatch a pure-Rust Android libc/libm SVC call.
pub fn dispatch_libc_svc<B: JniBridge>(
    ctx: &mut EmuContext<B>,
    uc: &Dynarmic,
    svc_id: u16,
) -> bool {
    let Some(&sym) = ctx.libc.svc_names.get(&svc_id) else {
        return false;
    };
    let a0 = read_arg(uc, 0);
    let a1 = read_arg(uc, 1);
    let a2 = read_arg(uc, 2);
    let a3 = read_arg(uc, 3);
    let word = uc.abi().word_size();

    match sym {
        // ---- Allocator & C++ runtime ----
        "malloc" | "_Znwm" | "_Znwj" | "_Znam" | "_Znaj" => {
            let ptr = ctx.libc.heap.alloc(uc, &mut ctx.syscall, a0 as usize, 16);
            write_ret(uc, ptr);
        }
        "free" | "_ZdlPv" | "_ZdaPv" => {
            ctx.libc.heap.free(&ctx.syscall, a0);
            write_ret(uc, 0);
        }
        "__cxa_guard_acquire" => {
            let initialized = uc
                .mem_read_vec(a0, 1)
                .ok()
                .and_then(|v| v.first().copied())
                .unwrap_or(0);
            write_ret(uc, u64::from((initialized & 1) == 0));
        }
        "__cxa_guard_release" => {
            let _ = uc.mem_write(a0, &[1]);
            write_ret(uc, 0);
        }
        "__cxa_guard_abort" => {
            write_ret(uc, 0);
        }
        "calloc" => {
            let total = (a0 as usize).saturating_mul(a1 as usize);
            let ptr = ctx.libc.heap.alloc(uc, &mut ctx.syscall, total, 16);
            if ptr != 0 && total > 0 && !ctx.syscall.host_memset(ptr, 0, total) {
                let zeros = vec![0u8; total.min(65536)];
                let mut cur = ptr;
                let mut rem = total;
                while rem > 0 {
                    let n = rem.min(zeros.len());
                    let _ = uc.mem_write(cur, &zeros[..n]);
                    cur += n as u64;
                    rem -= n;
                }
            }
            write_ret(uc, ptr);
        }
        "realloc" => {
            let ptr = ctx.libc.heap.realloc(uc, &mut ctx.syscall, a0, a1 as usize);
            write_ret(uc, ptr);
        }
        "posix_memalign" => {
            let ptr = ctx
                .libc
                .heap
                .alloc(uc, &mut ctx.syscall, a2 as usize, a1 as usize);
            if ptr != 0 && a0 != 0 {
                let _ = uc.write_word(a0, ptr);
                write_ret(uc, 0);
            } else {
                write_ret(uc, 12); // ENOMEM
            }
        }
        "memalign" => {
            let ptr = ctx
                .libc
                .heap
                .alloc(uc, &mut ctx.syscall, a1 as usize, a0 as usize);
            write_ret(uc, ptr);
        }

        // ---- Memory & AEABI ----
        "memcpy" | "memmove" | "__aeabi_memcpy" | "__aeabi_memcpy4" | "__aeabi_memcpy8"
        | "__aeabi_memmove" | "__aeabi_memmove4" => {
            let len = a2 as usize;
            if len > 0
                && a0 != a1
                && let Ok(buf) = uc.mem_read_vec(a1, len)
            {
                let _ = uc.mem_write(a0, &buf);
            }
            write_ret(uc, a0);
        }
        "__aeabi_memset" => {
            // NOTE: ARM EABI reversed arg order: (dest=r0, n=r1, c=r2)!
            let len = a1 as usize;
            let byte = (a2 & 0xFF) as u8;
            if len > 0 && !ctx.syscall.host_memset(a0, byte, len) {
                let chunk = [byte; 4096];
                let mut cur = a0;
                let mut rem = len;
                while rem > 0 {
                    let n = rem.min(chunk.len());
                    let _ = uc.mem_write(cur, &chunk[..n]);
                    cur += n as u64;
                    rem -= n;
                }
            }
            write_ret(uc, a0);
        }
        "__aeabi_memclr" | "__aeabi_memclr4" | "__aeabi_memclr8" => {
            let len = a1 as usize;
            if len > 0 && !ctx.syscall.host_memset(a0, 0, len) {
                let chunk = [0u8; 4096];
                let mut cur = a0;
                let mut rem = len;
                while rem > 0 {
                    let n = rem.min(chunk.len());
                    let _ = uc.mem_write(cur, &chunk[..n]);
                    cur += n as u64;
                    rem -= n;
                }
            }
            write_ret(uc, a0);
        }
        "memcmp" => {
            let len = a2 as usize;
            let b1 = uc.mem_read_vec(a0, len).unwrap_or_default();
            let b2 = uc.mem_read_vec(a1, len).unwrap_or_default();
            let cmp = match b1.cmp(&b2) {
                std::cmp::Ordering::Less => -1i64 as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            write_ret(uc, cmp);
        }
        "memchr" => {
            let needle = (a1 & 0xFF) as u8;
            let len = a2 as usize;
            let buf = uc.mem_read_vec(a0, len).unwrap_or_default();
            let res = buf
                .iter()
                .position(|&b| b == needle)
                .map(|p| a0 + p as u64)
                .unwrap_or(0);
            write_ret(uc, res);
        }
        "memmem" => {
            let hay = uc.mem_read_vec(a0, a1 as usize).unwrap_or_default();
            let ndl = uc.mem_read_vec(a2, a3 as usize).unwrap_or_default();
            let res = if ndl.is_empty() {
                a0
            } else {
                hay.windows(ndl.len())
                    .position(|w| w == ndl.as_slice())
                    .map(|p| a0 + p as u64)
                    .unwrap_or(0)
            };
            write_ret(uc, res);
        }
        "wmemcpy" | "wmemmove" => {
            let len = (a2 as usize).saturating_mul(4);
            if len > 0
                && let Ok(buf) = uc.mem_read_vec(a1, len)
            {
                let _ = uc.mem_write(a0, &buf);
            }
            write_ret(uc, a0);
        }
        "wmemset" => {
            let count = a2 as usize;
            let w = (a1 as u32).to_le_bytes();
            let mut buf = Vec::with_capacity(count.saturating_mul(4));
            for _ in 0..count {
                buf.extend_from_slice(&w);
            }
            let _ = uc.mem_write(a0, &buf);
            write_ret(uc, a0);
        }
        "wmemcmp" => {
            let len = (a2 as usize).saturating_mul(4);
            let b1 = uc.mem_read_vec(a0, len).unwrap_or_default();
            let b2 = uc.mem_read_vec(a1, len).unwrap_or_default();
            let mut res = 0i64;
            for (c1, c2) in b1
                .as_chunks::<4>()
                .0
                .iter()
                .zip(b2.as_chunks::<4>().0.iter())
            {
                let v1 = u32::from_le_bytes(*c1);
                let v2 = u32::from_le_bytes(*c2);
                if v1 != v2 {
                    res = if v1 < v2 { -1 } else { 1 };
                    break;
                }
            }
            write_ret(uc, res as u64);
        }
        "wmemchr" => {
            let needle = a1 as u32;
            let len = (a2 as usize).saturating_mul(4);
            let buf = uc.mem_read_vec(a0, len).unwrap_or_default();
            let res = buf
                .as_chunks::<4>()
                .0
                .iter()
                .position(|c| u32::from_le_bytes(*c) == needle)
                .map(|p| a0 + (p as u64) * 4)
                .unwrap_or(0);
            write_ret(uc, res);
        }

        // ---- Strings ----
        "strlen" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            write_ret(uc, s.len() as u64);
        }
        "strnlen" => {
            let max = a1 as usize;
            let mut len = 0usize;
            while len < max {
                let mut b = [0u8; 64];
                let n = (max - len).min(b.len());
                if uc.mem_read(a0 + len as u64, &mut b[..n]).is_err() {
                    break;
                }
                if let Some(pos) = b[..n].iter().position(|&c| c == 0) {
                    len += pos;
                    break;
                }
                len += n;
            }
            write_ret(uc, len as u64);
        }
        "strcpy" => {
            let s = uc.read_c_string(a1).unwrap_or_default();
            let _ = uc.write_c_string(a0, &s);
            write_ret(uc, a0);
        }
        "strncpy" => {
            let max = a2 as usize;
            let s = uc.read_c_string(a1).unwrap_or_default();
            let bytes = s.as_bytes();
            let copy = bytes.len().min(max);
            let mut buf = vec![0u8; max];
            buf[..copy].copy_from_slice(&bytes[..copy]);
            let _ = uc.mem_write(a0, &buf);
            write_ret(uc, a0);
        }
        "strcat" => {
            let mut d = uc.read_c_string(a0).unwrap_or_default();
            let s = uc.read_c_string(a1).unwrap_or_default();
            d.push_str(&s);
            let _ = uc.write_c_string(a0, &d);
            write_ret(uc, a0);
        }
        "strncat" => {
            let d = uc.read_c_string(a0).unwrap_or_default();
            let s = uc.read_c_string(a1).unwrap_or_default();
            let n = (a2 as usize).min(s.len());
            let mut out = d.into_bytes();
            out.extend_from_slice(&s.as_bytes()[..n]);
            out.push(0);
            let _ = uc.mem_write(a0, &out);
            write_ret(uc, a0);
        }
        "strcmp" | "strcoll" => {
            let s1 = uc.read_c_string(a0).unwrap_or_default();
            let s2 = uc.read_c_string(a1).unwrap_or_default();
            let cmp = match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => -1i64 as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            write_ret(uc, cmp);
        }
        "strncmp" => {
            let n = a2 as usize;
            let s1 = uc.read_c_string(a0).unwrap_or_default();
            let s2 = uc.read_c_string(a1).unwrap_or_default();
            let b1 = &s1.as_bytes()[..s1.len().min(n)];
            let b2 = &s2.as_bytes()[..s2.len().min(n)];
            let cmp = match b1.cmp(b2) {
                std::cmp::Ordering::Less => -1i64 as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            write_ret(uc, cmp);
        }
        "strncasecmp" => {
            let n = a2 as usize;
            let s1 = uc.read_c_string(a0).unwrap_or_default();
            let s2 = uc.read_c_string(a1).unwrap_or_default();
            let b1: Vec<u8> = s1.bytes().take(n).map(|b| b.to_ascii_lowercase()).collect();
            let b2: Vec<u8> = s2.bytes().take(n).map(|b| b.to_ascii_lowercase()).collect();
            let cmp = match b1.cmp(&b2) {
                std::cmp::Ordering::Less => -1i64 as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            write_ret(uc, cmp);
        }
        "strxfrm" => {
            let s = uc.read_c_string(a1).unwrap_or_default();
            let cap = a2 as usize;
            if a0 != 0 && cap > 0 {
                let n = s.len().min(cap - 1);
                let _ = uc.mem_write(a0, &s.as_bytes()[..n]);
                let _ = uc.mem_write(a0 + n as u64, &[0]);
            }
            write_ret(uc, s.len() as u64);
        }
        "strchr" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let needle = (a1 & 0xFF) as u8;
            let res = if needle == 0 {
                a0 + s.len() as u64
            } else {
                s.as_bytes()
                    .iter()
                    .position(|&b| b == needle)
                    .map(|p| a0 + p as u64)
                    .unwrap_or(0)
            };
            write_ret(uc, res);
        }
        "strrchr" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let needle = (a1 & 0xFF) as u8;
            let res = if needle == 0 {
                a0 + s.len() as u64
            } else {
                s.as_bytes()
                    .iter()
                    .rposition(|&b| b == needle)
                    .map(|p| a0 + p as u64)
                    .unwrap_or(0)
            };
            write_ret(uc, res);
        }
        "strstr" => {
            let hay = uc.read_c_string(a0).unwrap_or_default();
            let ndl = uc.read_c_string(a1).unwrap_or_default();
            let res = hay.find(&ndl).map(|p| a0 + p as u64).unwrap_or(0);
            write_ret(uc, res);
        }
        "strcasestr" => {
            let hay = uc
                .read_c_string(a0)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let ndl = uc
                .read_c_string(a1)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let res = hay.find(&ndl).map(|p| a0 + p as u64).unwrap_or(0);
            write_ret(uc, res);
        }
        "strdup" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let ptr = ctx.libc.heap.alloc(uc, &mut ctx.syscall, s.len() + 1, 8);
            if ptr != 0 {
                let _ = uc.write_c_string(ptr, &s);
            }
            write_ret(uc, ptr);
        }
        "strtok" => {
            let delims = uc.read_c_string(a1).unwrap_or_default();
            let cur = if a0 != 0 { a0 } else { ctx.libc.strtok_ptr };
            if cur == 0 {
                write_ret(uc, 0);
            } else {
                let s = uc.read_c_string(cur).unwrap_or_default();
                let bytes = s.as_bytes();
                let mut i = 0;
                while i < bytes.len() && delims.as_bytes().contains(&bytes[i]) {
                    i += 1;
                }
                if i >= bytes.len() {
                    ctx.libc.strtok_ptr = 0;
                    write_ret(uc, 0);
                } else {
                    let start = cur + i as u64;
                    while i < bytes.len() && !delims.as_bytes().contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        let _ = uc.mem_write(cur + i as u64, &[0]);
                        ctx.libc.strtok_ptr = cur + i as u64 + 1;
                    } else {
                        ctx.libc.strtok_ptr = 0;
                    }
                    write_ret(uc, start);
                }
            }
        }
        "strerror_r" => {
            let msg = format!("errno {}", a0 as i32);
            let _ = write_snprintf_buf(uc, a1, a2 as usize, &msg);
            write_ret(uc, 0);
        }
        "wcslen" => {
            let mut n = 0u64;
            while uc.read_u32(a0 + n * 4).unwrap_or(0) != 0 && n < 65536 {
                n += 1;
            }
            write_ret(uc, n);
        }
        "wcscoll" => {
            let mut i = 0u64;
            let mut cmp = 0i64;
            while i < 65536 {
                let c1 = uc.read_u32(a0 + i * 4).unwrap_or(0);
                let c2 = uc.read_u32(a1 + i * 4).unwrap_or(0);
                if c1 != c2 {
                    cmp = if c1 < c2 { -1 } else { 1 };
                    break;
                }
                if c1 == 0 {
                    break;
                }
                i += 1;
            }
            write_ret(uc, cmp as u64);
        }
        "wcsxfrm" => {
            let mut n = 0u64;
            while uc.read_u32(a1 + n * 4).unwrap_or(0) != 0 && n < 65536 {
                n += 1;
            }
            if a0 != 0 && a2 > 0 {
                let copy = n.min(a2 - 1);
                for i in 0..copy {
                    let c = uc.read_u32(a1 + i * 4).unwrap_or(0);
                    let _ = uc.write_u32(a0 + i * 4, c);
                }
                let _ = uc.write_u32(a0 + copy * 4, 0);
            }
            write_ret(uc, n);
        }

        // ---- Numbers & Formatting ----
        "atoi" | "atol" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let (v, _) = parse_str_int(&s, 10, true);
            write_ret(uc, v);
        }
        "strtol" | "strtoul" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let (v, consumed) = parse_str_int(&s, a2 as i32, sym == "strtol");
            if a1 != 0 {
                let _ = uc.write_word(a1, a0 + consumed as u64);
            }
            write_ret(uc, v);
        }
        "strtoll" | "strtoull" | "strtoimax" | "strtoumax" | "strtoll_l" | "strtoull_l" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let signed = matches!(sym, "strtoll" | "strtoimax" | "strtoll_l");
            let (v, consumed) = parse_str_int(&s, a2 as i32, signed);
            if a1 != 0 {
                let _ = uc.write_word(a1, a0 + consumed as u64);
            }
            write_ret_u64(uc, v);
        }
        "strtod" | "strtold" | "strtold_l" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let trimmed = s.trim_start();
            let val: f64 = trimmed.parse().unwrap_or(0.0);
            if a1 != 0 {
                let _ = uc.write_word(a1, a0 + s.len() as u64);
            }
            write_f64_ret(uc, val);
        }
        "strtof" => {
            let s = uc.read_c_string(a0).unwrap_or_default();
            let val: f32 = s.trim_start().parse().unwrap_or(0.0);
            if a1 != 0 {
                let _ = uc.write_word(a1, a0 + s.len() as u64);
            }
            write_f32_ret(uc, val);
        }
        "wcstol" | "wcstoul" | "wcstoll" | "wcstoull" => {
            let mut s = String::new();
            let mut i = 0u64;
            while i < 128 {
                let c = uc.read_u32(a0 + i * 4).unwrap_or(0);
                if c == 0 {
                    break;
                }
                if let Some(ch) = char::from_u32(c) {
                    s.push(ch);
                }
                i += 1;
            }
            let signed = matches!(sym, "wcstol" | "wcstoll");
            let (v, consumed) = parse_str_int(&s, a2 as i32, signed);
            if a1 != 0 {
                let _ = uc.write_word(a1, a0 + (consumed as u64) * 4);
            }
            if matches!(sym, "wcstoll" | "wcstoull") {
                write_ret_u64(uc, v);
            } else {
                write_ret(uc, v);
            }
        }
        "wcstod" | "wcstold" => {
            write_f64_ret(uc, 0.0);
        }
        "wcstof" => {
            write_f32_ret(uc, 0.0);
        }
        "snprintf" => {
            let fmt = uc.read_c_string(a2).unwrap_or_default();
            let mut va = VaReader::direct(uc, 3);
            let out = format_printf(uc, &fmt, &mut va);
            write_ret(uc, write_snprintf_buf(uc, a0, a1 as usize, &out));
        }
        "vsnprintf" => {
            let fmt = uc.read_c_string(a2).unwrap_or_default();
            let mut va = VaReader::from_va_list(uc, a3);
            let out = format_printf(uc, &fmt, &mut va);
            write_ret(uc, write_snprintf_buf(uc, a0, a1 as usize, &out));
        }
        "sprintf" => {
            let fmt = uc.read_c_string(a1).unwrap_or_default();
            let mut va = VaReader::direct(uc, 2);
            let out = format_printf(uc, &fmt, &mut va);
            write_ret(uc, write_snprintf_buf(uc, a0, usize::MAX / 2, &out));
        }
        "vasprintf" => {
            let fmt = uc.read_c_string(a1).unwrap_or_default();
            let mut va = VaReader::from_va_list(uc, a2);
            let out = format_printf(uc, &fmt, &mut va);
            let ptr = ctx.libc.heap.alloc(uc, &mut ctx.syscall, out.len() + 1, 8);
            if ptr != 0 {
                let _ = uc.write_c_string(ptr, &out);
                let _ = uc.write_word(a0, ptr);
                write_ret(uc, out.len() as u64);
            } else {
                write_ret(uc, (-1i64) as u64);
            }
        }
        "printf" | "fprintf" | "vfprintf" | "puts" | "putchar" => {
            write_ret(uc, 0);
        }
        "swprintf" => {
            if a0 != 0 && a1 > 0 {
                let _ = uc.write_u32(a0, 0);
            }
            write_ret(uc, 0);
        }
        "sscanf" | "vsscanf" => {
            let src = uc.read_c_string(a0).unwrap_or_default();
            let fmt = uc.read_c_string(a1).unwrap_or_default();
            let mut va = if sym == "sscanf" {
                VaReader::direct(uc, 2)
            } else {
                VaReader::from_va_list(uc, a2)
            };
            let matched = simple_sscanf(uc, &src, &fmt, &mut va);
            write_ret(uc, matched as u64);
        }

        // ---- ctype / wctype / locale ----
        "islower" => write_ret(uc, u64::from((a0 as u8).is_ascii_lowercase())),
        "isupper" => write_ret(uc, u64::from((a0 as u8).is_ascii_uppercase())),
        "isspace" => write_ret(uc, u64::from((a0 as u8).is_ascii_whitespace())),
        "isxdigit" => write_ret(uc, u64::from((a0 as u8).is_ascii_hexdigit())),
        "isblank" => write_ret(uc, u64::from(matches!(a0 as u8, b' ' | b'\t'))),
        "tolower" => write_ret(uc, (a0 as u8).to_ascii_lowercase() as u64),
        "toupper" => write_ret(uc, (a0 as u8).to_ascii_uppercase() as u64),
        "iswalpha" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(char::is_alphabetic)),
        ),
        "iswblank" => write_ret(uc, u64::from(matches!(a0 as u32, 0x20 | 0x09))),
        "iswcntrl" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(char::is_control)),
        ),
        "iswdigit" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(|c| c.is_ascii_digit())),
        ),
        "iswlower" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(char::is_lowercase)),
        ),
        "iswprint" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(|c| !c.is_control())),
        ),
        "iswpunct" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(|c| c.is_ascii_punctuation())),
        ),
        "iswspace" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(char::is_whitespace)),
        ),
        "iswupper" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(char::is_uppercase)),
        ),
        "iswxdigit" => write_ret(
            uc,
            u64::from(char::from_u32(a0 as u32).is_some_and(|c| c.is_ascii_hexdigit())),
        ),
        "towlower" => {
            let c = char::from_u32(a0 as u32)
                .map(|c| c.to_ascii_lowercase() as u32)
                .unwrap_or(a0 as u32);
            write_ret(uc, c as u64);
        }
        "towupper" => {
            let c = char::from_u32(a0 as u32)
                .map(|c| c.to_ascii_uppercase() as u32)
                .unwrap_or(a0 as u32);
            write_ret(uc, c as u64);
        }
        "btowc" => write_ret(uc, if a0 <= 0x7F { a0 } else { (-1i64) as u64 }),
        "wctob" => write_ret(uc, if a0 <= 0x7F { a0 } else { (-1i64) as u64 }),
        "mbrlen" | "mbrtowc" | "mbtowc" | "wcrtomb" | "mbsrtowcs" | "mbsnrtowcs" | "wcsnrtombs" => {
            write_ret(uc, 0);
        }
        "__ctype_get_mb_cur_max" => write_ret(uc, 1),
        "localeconv" => write_ret(uc, LCONV_ADDR),
        "setlocale" => write_ret(uc, LCONV_EMPTY_ADDR),
        "newlocale" | "uselocale" => write_ret(uc, 1),
        "freelocale" => write_ret(uc, 0),

        // ---- Math (libm) ----
        "pow" => write_f64_ret(uc, read_f64_arg(uc, 0).powf(read_f64_arg(uc, 1))),
        "fmod" => write_f64_ret(uc, read_f64_arg(uc, 0) % read_f64_arg(uc, 1)),
        "fmodf" => write_f32_ret(uc, read_f32_arg(uc, 0) % read_f32_arg(uc, 1)),
        "floor" => write_f64_ret(uc, read_f64_arg(uc, 0).floor()),
        "ceilf" => write_f32_ret(uc, read_f32_arg(uc, 0).ceil()),
        "ldexp" => {
            let x = read_f64_arg(uc, 0);
            let exp = match uc.abi() {
                ArmAbi::Arm64 => a0 as i32,
                ArmAbi::Arm32 => a2 as i32,
            };
            write_f64_ret(uc, x * (2.0f64).powi(exp));
        }

        // ---- Time & RNG ----
        "time" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if a0 != 0 {
                let _ = uc.write_word(a0, secs);
            }
            write_ret(uc, secs);
        }
        "gettimeofday" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a0 != 0 {
                let _ = uc.write_word(a0, dur.as_secs());
                let _ = uc.write_word(a0 + word, u64::from(dur.subsec_micros()));
            }
            if a1 != 0 {
                let _ = uc.write_u32(a1, (-480i32) as u32);
                let _ = uc.write_u32(a1 + 4, 0);
            }
            write_ret(uc, 0);
        }
        "clock_gettime" => {
            let dur = ctx.syscall.clock_time(a0);
            if a1 != 0 {
                let _ = uc.write_word(a1, dur.as_secs());
                let _ = uc.write_word(a1 + word, u64::from(dur.subsec_nanos()));
            }
            write_ret(uc, 0);
        }
        "localtime" | "gmtime" => {
            let secs = if a0 != 0 {
                uc.read_word(a0).unwrap_or(0) as i64
            } else {
                0
            };
            let adj = if sym == "localtime" {
                secs + 8 * 3600
            } else {
                secs
            };
            write_tm(uc, adj);
            write_ret(uc, TM_BUF_ADDR);
        }
        "mktime" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            write_ret(uc, secs);
        }
        "strftime" => {
            let fmt = uc.read_c_string(a2).unwrap_or_default();
            let _ = write_snprintf_buf(uc, a0, a1 as usize, &fmt);
            write_ret(uc, fmt.len().min((a1 as usize).saturating_sub(1)) as u64);
        }
        "strptime" | "nanosleep" | "sleep" | "usleep" | "times" | "timer_create"
        | "timer_settime" | "timer_delete" | "sigaction" => write_ret(uc, 0),
        "arc4random" => write_ret(uc, fastrand::u32(..) as u64),
        "rand" | "lrand48" => {
            ctx.libc.rng_state = ctx
                .libc
                .rng_state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            write_ret(uc, (ctx.libc.rng_state >> 33) & 0x7FFF_FFFF);
        }
        "srand" | "srand48" => {
            ctx.libc.rng_state = a0;
            write_ret(uc, 0);
        }

        // ---- Pthreads ----
        "pthread_mutex_init"
        | "pthread_mutex_destroy"
        | "pthread_mutex_lock"
        | "pthread_mutex_trylock"
        | "pthread_mutex_unlock"
        | "pthread_mutexattr_init"
        | "pthread_mutexattr_destroy"
        | "pthread_mutexattr_settype"
        | "pthread_cond_init"
        | "pthread_cond_destroy"
        | "pthread_setname_np"
        | "sched_yield" => write_ret(uc, 0),
        "pthread_cond_wait" => {
            let r = ctx.threads.cond_wait(uc, a0);
            write_ret(uc, r as u64);
        }
        "pthread_cond_timedwait" => {
            let r = ctx.threads.cond_timedwait(&ctx.syscall, uc, a0, a2);
            write_ret(uc, r as u64);
        }
        "pthread_cond_signal" => {
            let r = ctx.threads.cond_wake(uc, a0, false);
            write_ret(uc, r as u64);
        }
        "pthread_cond_broadcast" => {
            let r = ctx.threads.cond_wake(uc, a0, true);
            write_ret(uc, r as u64);
        }
        "pthread_key_create" => {
            let key = ctx.libc.next_pthread_key;
            ctx.libc.next_pthread_key += 1;
            ctx.libc.pthread_keys.insert(key, 0);
            if a0 != 0 {
                let _ = uc.write_u32(a0, key);
            }
            write_ret(uc, 0);
        }
        "pthread_key_delete" => {
            ctx.libc.pthread_keys.remove(&(a0 as u32));
            write_ret(uc, 0);
        }
        "pthread_getspecific" => {
            let v = ctx
                .libc
                .pthread_keys
                .get(&(a0 as u32))
                .copied()
                .unwrap_or(0);
            write_ret(uc, v);
        }
        "pthread_setspecific" => {
            ctx.libc.pthread_keys.insert(a0 as u32, a1);
            write_ret(uc, 0);
        }
        "pthread_self" => write_ret(uc, u64::from(ctx.syscall.current_tid)),
        "pthread_equal" => write_ret(uc, u64::from(a0 == a1)),

        // ---- POSIX file & dir ----
        "open" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            match ctx.syscall.vfs.open(&path, a1 as u32) {
                Ok(fd) => write_ret(uc, fd as u64),
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, (-1i64) as u64);
                }
            }
        }
        "close" => {
            let r = ctx.syscall.vfs.close(a0 as i32);
            if r < 0 {
                set_errno(uc, (-r) as i32);
                write_ret(uc, (-1i64) as u64);
            } else {
                write_ret(uc, 0);
            }
        }
        "read" => match vfs_read_bytes(&mut ctx.syscall, a0 as i32, a2 as usize) {
            Ok(bytes) => {
                if !bytes.is_empty() {
                    let _ = uc.mem_write(a1, &bytes);
                }
                write_ret(uc, bytes.len() as u64);
            }
            Err(e) => {
                set_errno(uc, e as i32);
                write_ret(uc, (-1i64) as u64);
            }
        },
        "write" => {
            let buf = uc.mem_read_vec(a1, a2 as usize).unwrap_or_default();
            match vfs_write_bytes(&mut ctx.syscall, a0 as i32, &buf) {
                Ok(n) => write_ret(uc, n as u64),
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, (-1i64) as u64);
                }
            }
        }
        "stat" | "lstat" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            match ctx.syscall.vfs.stat_path(&path) {
                Ok((mode, size)) => {
                    write_stat(uc, a1, mode, size);
                    write_ret(uc, 0);
                }
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, (-1i64) as u64);
                }
            }
        }
        "fstat" => {
            if let Some(f) = ctx.syscall.vfs.fds.get(&(a0 as i32)) {
                let (mode, size) = (f.mode(), f.size());
                write_stat(uc, a1, mode, size);
                write_ret(uc, 0);
            } else {
                set_errno(uc, 9);
                write_ret(uc, (-1i64) as u64);
            }
        }
        "access" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            let r = ctx.syscall.vfs.access_path(&path);
            if r < 0 {
                set_errno(uc, (-r) as i32);
                write_ret(uc, (-1i64) as u64);
            } else {
                write_ret(uc, 0);
            }
        }
        "readlink" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            if path == "/proc/self/exe" {
                let target = "/system/bin/app_process64";
                let n = target.len().min(a2 as usize);
                let _ = uc.mem_write(a1, &target.as_bytes()[..n]);
                write_ret(uc, n as u64);
            } else {
                set_errno(uc, 2);
                write_ret(uc, (-1i64) as u64);
            }
        }
        "opendir" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            match ctx.syscall.vfs.open(&path, O_DIRECTORY) {
                Ok(fd) => {
                    let handle = ctx.libc.next_dir_handle;
                    ctx.libc.next_dir_handle += 8;
                    ctx.libc.dirs.insert(handle, fd);
                    write_ret(uc, handle);
                }
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, 0);
                }
            }
        }
        "readdir" => {
            let entry = ctx.libc.dirs.get(&a0).copied().and_then(|fd| {
                if let Some(OpenFileKind::Directory { entries, idx }) =
                    ctx.syscall.vfs.fds.get_mut(&fd)
                    && *idx < entries.len()
                {
                    let e = entries[*idx].clone();
                    *idx += 1;
                    return Some(((*idx) as u64, e));
                }
                None
            });
            if let Some((ino, e)) = entry {
                // struct dirent (Bionic ARM32 & ARM64 both use 64-bit d_ino/d_off):
                // +0: d_ino (u64), +8: d_off (u64), +16: d_reclen (u16), +18: d_type (u8), +19: d_name[]
                let _ = uc.write_u64(DIRENT_BUF_ADDR, ino);
                let _ = uc.write_u64(DIRENT_BUF_ADDR + 8, ino);
                let _ = uc.mem_write(
                    DIRENT_BUF_ADDR + 16,
                    &((20 + e.name.len()) as u16).to_le_bytes(),
                );
                let dtype = if e.is_file { 8u8 } else { 4u8 };
                let _ = uc.mem_write(DIRENT_BUF_ADDR + 18, &[dtype]);
                let _ = uc.write_c_string(DIRENT_BUF_ADDR + 19, &e.name);
                write_ret(uc, DIRENT_BUF_ADDR);
            } else {
                write_ret(uc, 0);
            }
        }
        "closedir" => {
            if let Some(fd) = ctx.libc.dirs.remove(&a0) {
                ctx.syscall.vfs.close(fd);
            }
            write_ret(uc, 0);
        }
        "mkdir" | "chmod" | "unlink" | "remove" | "rename" | "renameat" | "linkat"
        | "ftruncate" | "utimensat" | "perror" => write_ret(uc, 0),
        "mkstemp" | "pipe" => {
            set_errno(uc, 38);
            write_ret(uc, (-1i64) as u64);
        }

        // ---- stdio FILE* ----
        "fopen" | "freopen" => {
            let path = uc.read_c_string(a0).unwrap_or_default();
            let mode = uc.read_c_string(a1).unwrap_or_default();
            match ctx.syscall.vfs.open(&path, parse_fopen_flags(&mode)) {
                Ok(fd) => {
                    let handle = ctx.libc.next_file_handle;
                    ctx.libc.next_file_handle += 8;
                    ctx.libc.files.insert(
                        handle,
                        FileStream {
                            fd,
                            eof: false,
                            err: false,
                            unget: None,
                        },
                    );
                    write_ret(uc, handle);
                }
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, 0);
                }
            }
        }
        "fclose" => {
            if let Some(st) = ctx.libc.files.remove(&a0) {
                ctx.syscall.vfs.close(st.fd);
            }
            write_ret(uc, 0);
        }
        "fread" => {
            let item_size = a1 as usize;
            let count = a2 as usize;
            let total = item_size.saturating_mul(count);
            if total == 0 {
                write_ret(uc, 0);
            } else if let Some(st) = ctx.libc.files.get_mut(&a3) {
                let mut out = Vec::with_capacity(total);
                if let Some(b) = st.unget.take() {
                    out.push(b);
                }
                let rem = total - out.len();
                let fd = st.fd;
                match vfs_read_bytes(&mut ctx.syscall, fd, rem) {
                    Ok(more) => {
                        if more.len() < rem
                            && let Some(s) = ctx.libc.files.get_mut(&a3)
                        {
                            s.eof = true;
                        }
                        out.extend_from_slice(&more);
                        if !out.is_empty() {
                            let _ = uc.mem_write(a0, &out);
                        }
                        write_ret(uc, (out.len() / item_size) as u64);
                    }
                    Err(_) => {
                        if let Some(s) = ctx.libc.files.get_mut(&a3) {
                            s.err = true;
                        }
                        write_ret(uc, 0);
                    }
                }
            } else {
                write_ret(uc, 0);
            }
        }
        "fwrite" => {
            let item_size = a1 as usize;
            let count = a2 as usize;
            let total = item_size.saturating_mul(count);
            if total == 0 {
                write_ret(uc, 0);
            } else if let Some(fd) = ctx.libc.files.get(&a3).map(|s| s.fd) {
                let buf = uc.mem_read_vec(a0, total).unwrap_or_default();
                let written = vfs_write_bytes(&mut ctx.syscall, fd, &buf).unwrap_or(0);
                write_ret(uc, (written / item_size) as u64);
            } else {
                // stdout/stderr in __sF
                write_ret(uc, count as u64);
            }
        }
        "fgets" => {
            let cap = a1 as usize;
            if cap <= 1 {
                write_ret(uc, 0);
            } else if let Some(st) = ctx.libc.files.get_mut(&a2) {
                let fd = st.fd;
                let mut line = Vec::new();
                while line.len() + 1 < cap {
                    let b =
                        if let Some(u) = ctx.libc.files.get_mut(&a2).and_then(|s| s.unget.take()) {
                            Some(u)
                        } else {
                            vfs_read_bytes(&mut ctx.syscall, fd, 1)
                                .ok()
                                .and_then(|v| v.into_iter().next())
                        };
                    let Some(byte) = b else {
                        if let Some(s) = ctx.libc.files.get_mut(&a2) {
                            s.eof = true;
                        }
                        break;
                    };
                    line.push(byte);
                    if byte == b'\n' {
                        break;
                    }
                }
                if line.is_empty() {
                    write_ret(uc, 0);
                } else {
                    line.push(0);
                    let _ = uc.mem_write(a0, &line);
                    write_ret(uc, a0);
                }
            } else {
                write_ret(uc, 0);
            }
        }
        "fgetc" | "getc" => {
            if let Some(st) = ctx.libc.files.get_mut(&a0) {
                if let Some(u) = st.unget.take() {
                    write_ret(uc, u as u64);
                } else {
                    let fd = st.fd;
                    match vfs_read_bytes(&mut ctx.syscall, fd, 1) {
                        Ok(v) if !v.is_empty() => write_ret(uc, v[0] as u64),
                        _ => {
                            if let Some(s) = ctx.libc.files.get_mut(&a0) {
                                s.eof = true;
                            }
                            write_ret(uc, (-1i64) as u64);
                        }
                    }
                }
            } else {
                write_ret(uc, (-1i64) as u64);
            }
        }
        "ungetc" => {
            if let Some(st) = ctx.libc.files.get_mut(&a1) {
                st.unget = Some((a0 & 0xFF) as u8);
                st.eof = false;
                write_ret(uc, a0 & 0xFF);
            } else {
                write_ret(uc, (-1i64) as u64);
            }
        }
        "fputc" => {
            if let Some(fd) = ctx.libc.files.get(&a1).map(|s| s.fd) {
                let _ = vfs_write_bytes(&mut ctx.syscall, fd, &[(a0 & 0xFF) as u8]);
            }
            write_ret(uc, a0 & 0xFF);
        }
        "fseek" | "fseeko" => {
            if let Some(st) = ctx.libc.files.get_mut(&a0) {
                st.unget = None;
                st.eof = false;
                let fd = st.fd;
                let (off, whence) = match (sym, uc.abi()) {
                    ("fseeko", ArmAbi::Arm32) => {
                        let lo = a2 & 0xFFFF_FFFF;
                        let hi = a3 & 0xFFFF_FFFF;
                        (((hi << 32) | lo) as i64, read_arg(uc, 4) as i32)
                    }
                    _ => (a1 as i64, a2 as i32),
                };
                match vfs_seek(&mut ctx.syscall, fd, off, whence) {
                    Ok(_) => write_ret(uc, 0),
                    Err(e) => {
                        set_errno(uc, e as i32);
                        write_ret(uc, (-1i64) as u64);
                    }
                }
            } else {
                write_ret(uc, (-1i64) as u64);
            }
        }
        "ftell" | "ftello" => {
            if let Some(fd) = ctx.libc.files.get(&a0).map(|s| s.fd) {
                let pos = vfs_seek(&mut ctx.syscall, fd, 0, 1).unwrap_or(-1) as u64;
                if sym == "ftello" {
                    write_ret_u64(uc, pos);
                } else {
                    write_ret(uc, pos);
                }
            } else {
                write_ret(uc, (-1i64) as u64);
            }
        }
        "feof" => {
            let eof = ctx.libc.files.get(&a0).map(|s| s.eof).unwrap_or(true);
            write_ret(uc, u64::from(eof));
        }
        "ferror" => {
            let err = ctx.libc.files.get(&a0).map(|s| s.err).unwrap_or(false);
            write_ret(uc, u64::from(err));
        }
        "fflush" => write_ret(uc, 0),
        "fileno" => {
            let fd = ctx.libc.files.get(&a0).map(|s| s.fd as u64).unwrap_or(1);
            write_ret(uc, fd);
        }

        // ---- Memory / System / Network ----
        "mmap" => {
            let len = a1 as usize;
            let prot = a2 as u32;
            match ctx.syscall.alloc_mmap(uc, len, prot) {
                Ok(addr) => write_ret(uc, addr),
                Err(e) => {
                    set_errno(uc, e as i32);
                    write_ret(uc, (-1i64) as u64);
                }
            }
        }
        "munmap" => {
            ctx.syscall.munmap(uc, a0, a1 as usize);
            write_ret(uc, 0);
        }
        "mprotect" | "madvise" | "mincore" | "prctl" | "getrusage" => write_ret(uc, 0),
        "getpid" => write_ret(uc, u64::from(ctx.syscall.vfs.pid)),
        "getppid" => write_ret(uc, 1),
        "gettid" => write_ret(uc, u64::from(ctx.syscall.current_tid)),
        "getuid" | "geteuid" => write_ret(uc, u64::from(ctx.syscall.uid)),
        "getegid" => write_ret(uc, u64::from(ctx.syscall.gid)),
        "getpagesize" => write_ret(uc, 4096),
        "getcwd" => {
            let cwd = format!("/data/user/0/{}", ctx.syscall.vfs.package_name);
            let _ = write_snprintf_buf(uc, a0, a1 as usize, &cwd);
            write_ret(uc, a0);
        }
        "getenv" => write_ret(uc, 0),
        "getauxval" => {
            let v = match a0 {
                6 => 4096, // AT_PAGESZ
                16 => match uc.abi() {
                    ArmAbi::Arm64 => 0x00FF,
                    ArmAbi::Arm32 => 0x1040,
                },
                _ => 0,
            };
            write_ret(uc, v);
        }
        "sysconf" => {
            let v = match a0 as i32 {
                30 | 39 | 40 => 4096, // _SC_PAGESIZE
                97 | 98 => 8,         // _SC_NPROCESSORS_CONF / ONLN
                _ => 0,
            };
            write_ret(uc, v);
        }
        "uname" => {
            if a0 != 0 {
                let fields: [&str; 5] = match uc.abi() {
                    ArmAbi::Arm64 => [
                        "Linux",
                        "localhost",
                        "5.10.168-android12",
                        "#1 SMP PREEMPT",
                        "aarch64",
                    ],
                    ArmAbi::Arm32 => [
                        "Linux",
                        "localhost",
                        "4.4.153-android",
                        "#1 SMP PREEMPT",
                        "armv7l",
                    ],
                };
                for (idx, text) in fields.iter().enumerate() {
                    let _ = uc.write_c_string(a0 + (idx as u64) * 65, text);
                }
            }
            write_ret(uc, 0);
        }
        "syscall" => {
            // Forward indirect syscall(nr=a0, ...) via SyscallState
            let nr = a0;
            let s0 = a1;
            let s1 = a2;
            let s2 = a3;
            let s3 = read_arg(uc, 4);
            let s4 = read_arg(uc, 5);
            let s5 = read_arg(uc, 6);
            match uc.abi() {
                ArmAbi::Arm64 => {
                    let _ = uc.reg_write_u64(reg::X8, nr);
                    let _ = uc.reg_write_u64(reg::X0, s0);
                    let _ = uc.reg_write_u64(reg::X1, s1);
                    let _ = uc.reg_write_u64(reg::X2, s2);
                    let _ = uc.reg_write_u64(reg::X3, s3);
                    let _ = uc.reg_write_u64(reg::x(4), s4);
                    let _ = uc.reg_write_u64(reg::x(5), s5);
                }
                ArmAbi::Arm32 => {
                    let _ = uc.reg_write_u64(reg::x(7), nr);
                    let _ = uc.reg_write_u64(reg::X0, s0);
                    let _ = uc.reg_write_u64(reg::X1, s1);
                    let _ = uc.reg_write_u64(reg::X2, s2);
                    let _ = uc.reg_write_u64(reg::X3, s3);
                    let _ = uc.reg_write_u64(reg::x(4), s4);
                    let _ = uc.reg_write_u64(reg::x(5), s5);
                }
            }
            ctx.syscall.handle_syscall(uc);
        }
        "socket" | "bind" | "connect" | "listen" | "accept" | "send" | "sendto" | "sendmsg"
        | "recv" | "recvfrom" | "recvmsg" | "setsockopt" | "getsockname" => {
            set_errno(uc, 13); // EACCES
            write_ret(uc, (-1i64) as u64);
        }
        "inet_addr" => write_ret(uc, (-1i64) as u64),
        "inet_ntop" => write_ret(uc, 0),
        "__errno" => write_ret(uc, ERRNO_ADDR),
        "__cxa_atexit" | "__cxa_finalize" | "__gnu_Unwind_Find_exidx" => write_ret(uc, 0),
        "__assert2" => {
            let file = uc.read_c_string(a0).unwrap_or_default();
            let func = uc.read_c_string(a2).unwrap_or_default();
            let expr = uc.read_c_string(a3).unwrap_or_default();
            ctx.syscall.stop_reason = Some(format!("__assert2({file}:{a1} in {func}: {expr})"));
            let _ = uc.emu_stop();
        }
        "abort" | "exit" | "raise" | "__stack_chk_fail" => {
            ctx.syscall.stop_reason = Some(format!("Guest called {sym}"));
            let _ = uc.emu_stop();
        }
        _ => {
            write_ret(uc, 0);
        }
    }
    true
}

fn simple_sscanf(uc: &Dynarmic, src: &str, fmt: &str, va: &mut VaReader<'_>) -> usize {
    let mut si = 0usize;
    let mut fi = 0usize;
    let sb = src.as_bytes();
    let fb = fmt.as_bytes();
    let mut matched = 0usize;

    while fi < fb.len() && si < sb.len() {
        if fb[fi].is_ascii_whitespace() {
            while fi < fb.len() && fb[fi].is_ascii_whitespace() {
                fi += 1;
            }
            while si < sb.len() && sb[si].is_ascii_whitespace() {
                si += 1;
            }
            continue;
        }
        if fb[fi] != b'%' {
            if sb[si] != fb[fi] {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if fi >= fb.len() {
            break;
        }
        let mut is_long = 0u8;
        while fi < fb.len() && matches!(fb[fi], b'l' | b'h') {
            if fb[fi] == b'l' {
                is_long += 1;
            }
            fi += 1;
        }
        if fi >= fb.len() {
            break;
        }
        let spec = fb[fi];
        fi += 1;
        while si < sb.len() && sb[si].is_ascii_whitespace() {
            si += 1;
        }
        let dst = va.next_word();
        match spec {
            b'd' | b'i' | b'u' | b'x' | b'X' => {
                let base = match spec {
                    b'x' | b'X' => 16,
                    b'i' => 0,
                    _ => 10,
                };
                let (val, n) = parse_str_int(&src[si..], base, matches!(spec, b'd' | b'i'));
                if n == 0 {
                    break;
                }
                si += n;
                if dst != 0 {
                    if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                        let _ = uc.write_u64(dst, val);
                    } else {
                        let _ = uc.write_u32(dst, val as u32);
                    }
                }
                matched += 1;
            }
            b's' => {
                let start = si;
                while si < sb.len() && !sb[si].is_ascii_whitespace() {
                    si += 1;
                }
                if si == start {
                    break;
                }
                if dst != 0 {
                    let _ = uc.write_c_string(dst, &src[start..si]);
                }
                matched += 1;
            }
            _ => break,
        }
    }
    matched
}

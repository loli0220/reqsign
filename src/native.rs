use anyhow::{Context, Result, bail};
use std::arch::global_asm;
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::config::EnvData;
use crate::emu::dynarmic::reg;
use crate::emu::elf::{ArmAbi, LoadedModule, map_native_arm64, parse_elf};
use crate::emu::jni::{JniCallFrame, JniContext, JniState};
use crate::qsec::SharedVmAssets;
use crate::qsec::jni_impl::{QSecJni, build_system_props};

const ENV_SLOTS: usize = 235;
const VM_SLOTS: usize = 8;
const STUB_BYTES: usize = 12;
const SCRATCH_BYTES: usize = 4 * 1024 * 1024;

// Save AAPCS64 arguments so the existing JNI dispatcher can read direct variadic calls.
global_asm!(
    "
    .p2align 2
    .global reqsign_jni_stubs
reqsign_jni_stubs:
    .set reqsign_jni_index, 0
    .rept {slots}
        hint #34
        mov x16, #reqsign_jni_index
        b 1f
        .set reqsign_jni_index, reqsign_jni_index + 1
    .endr
1:
    sub sp, sp, #160
    stp x0, x1, [sp]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp d0, d1, [sp, #64]
    stp d2, d3, [sp, #80]
    stp d4, d5, [sp, #96]
    stp d6, d7, [sp, #112]
    add x9, sp, #160
    str x9, [sp, #128]
    str x30, [sp, #144]
    mov x0, sp
    mov x1, x16
    bl {dispatch}
    ldr x0, [sp]
    ldr d0, [sp, #64]
    ldr x30, [sp, #144]
    add sp, sp, #160
    ret

    .p2align 2
    .global reqsign_call_arm64
    .type reqsign_call_arm64, %function
reqsign_call_arm64:
    hint #34
    sub sp, sp, #80
    str x30, [sp, #64]
    mov x16, x0
    mov x9, x1
    ldp x10, x11, [x9, #64]
    stp x10, x11, [sp]
    ldp x10, x11, [x9, #80]
    stp x10, x11, [sp, #16]
    ldp x10, x11, [x9, #96]
    stp x10, x11, [sp, #32]
    ldp x10, x11, [x9, #112]
    stp x10, x11, [sp, #48]
    ldp x0, x1, [x9]
    ldp x2, x3, [x9, #16]
    ldp x4, x5, [x9, #32]
    ldp x6, x7, [x9, #48]
    blr x16
    ldr x30, [sp, #64]
    add sp, sp, #80
    ret
    .size reqsign_call_arm64, . - reqsign_call_arm64
    ",
    slots = const ENV_SLOTS + VM_SLOTS,
    dispatch = sym dispatch_jni,
);

unsafe extern "C" {
    static reqsign_jni_stubs: u8;
    fn reqsign_call_arm64(address: u64, arguments: *const u64) -> u64;

    static stdin: *mut libc::FILE;
    static stdout: *mut libc::FILE;
    static stderr: *mut libc::FILE;

    #[link_name = "vfprintf"]
    fn host_vfprintf(stream: *mut libc::FILE, fmt: *const c_char, ap: *mut c_void) -> c_int;
    #[link_name = "fseeko"]
    fn host_fseeko(stream: *mut libc::FILE, offset: libc::off_t, whence: c_int) -> c_int;
    #[link_name = "ftello"]
    fn host_ftello(stream: *mut libc::FILE) -> libc::off_t;
    #[link_name = "getpwuid"]
    fn host_getpwuid(uid: libc::uid_t) -> *mut libc::passwd;
}

#[repr(C)]
struct Registers {
    gpr: [u64; 8],
    fpr: [u64; 8],
    stack: u64,
}

struct NativeFrame<'a> {
    input: &'a Registers,
    integer_return: Cell<u64>,
    float_return: Cell<u64>,
}

impl JniCallFrame for NativeFrame<'_> {
    fn reg_read_u64(&self, register: c_int) -> Result<u64> {
        if register == reg::SP {
            return Ok(self.input.stack);
        }
        for index in 0..8 {
            if register == reg::x(index) {
                return Ok(self.input.gpr[index]);
            }
            if register == reg::d(index) {
                return Ok(self.input.fpr[index]);
            }
        }
        bail!("Unsupported JNI register {register}")
    }

    fn reg_write_u64(&self, register: c_int, value: u64) -> Result<()> {
        match register {
            reg::X0 => self.integer_return.set(value),
            reg::D0 => self.float_return.set(value),
            _ => bail!("Unsupported JNI return register {register}"),
        }
        Ok(())
    }

    fn mem_read(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        let local = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let remote = libc::iovec {
            iov_base: address as *mut c_void,
            iov_len: bytes.len(),
        };
        let count = unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) };
        if count == bytes.len() as isize {
            return Ok(());
        }
        bail!("Cannot read native JNI memory at {address:#x}")
    }

    fn mem_write(&self, address: u64, bytes: &[u8]) -> Result<()> {
        let local = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let remote = libc::iovec {
            iov_base: address as *mut c_void,
            iov_len: bytes.len(),
        };
        let count = unsafe { libc::process_vm_writev(libc::getpid(), &local, 1, &remote, 1, 0) };
        if count == bytes.len() as isize {
            return Ok(());
        }
        bail!("Cannot write native JNI memory at {address:#x}")
    }

    fn read_c_string(&self, mut address: u64) -> Result<String> {
        if address == 0 {
            return Ok(String::new());
        }
        let mut output = Vec::new();
        let mut chunk = [0; 64];
        while output.len() < 1024 * 1024 {
            let length = chunk.len().min((4096 - address % 4096) as usize);
            self.mem_read(address, &mut chunk[..length])?;
            if let Some(end) = chunk[..length].iter().position(|&byte| byte == 0) {
                output.extend_from_slice(&chunk[..end]);
                return Ok(String::from_utf8_lossy(&output).into_owned());
            }
            output.extend_from_slice(&chunk[..length]);
            address += length as u64;
        }
        bail!("Native JNI string exceeded 1 MiB")
    }

    fn emu_stop(&self) -> Result<()> {
        std::process::abort();
    }
}

pub(crate) struct NativeState {
    pub context: JniContext<QSecJni>,
    main_tid: u32,
    track_device_cache: bool,
    device_cache_writer: Option<u32>,
    _scratch: Vec<u8>,
}

#[repr(C)]
struct Interface {
    functions: *const usize,
    state: *const Mutex<NativeState>,
}

unsafe extern "C" fn dispatch_jni(registers: &mut Registers, slot: usize) {
    let interface = unsafe { &*(registers.gpr[0] as *const Interface) };
    let state = unsafe { &*interface.state };
    let mut state = state.lock().unwrap();
    let tid = unsafe { libc::gettid() } as u32;
    let thread = if tid == state.main_tid { 0 } else { tid };
    let JniContext { jni, bridge } = &mut state.context;
    jni.select_thread(thread);
    let frame = NativeFrame {
        input: registers,
        integer_return: Cell::new(0),
        float_return: Cell::new(0),
    };
    if slot < ENV_SLOTS {
        jni.handle_jnienv_call(&frame, slot as u16, bridge);
    } else {
        jni.handle_javavm_call(&frame, (slot - ENV_SLOTS) as u16);
    }
    jni.select_thread(0);
    let integer_return = frame.integer_return.get();
    let float_return = frame.float_return.get();
    if state.track_device_cache && state.context.bridge.has_device_id_cache() {
        state.device_cache_writer = Some(tid);
        state.track_device_cache = false;
    }
    registers.gpr[0] = integer_return;
    registers.fpr[0] = float_return;
}

// ============================================================================
// Pure-Rust Android Bionic ABI shim (replaces libhybris & external runtime .so)
// ============================================================================

type InitFn = unsafe extern "C" fn();
type JniOnLoad = unsafe extern "C" fn(*mut Interface, *mut c_void) -> i32;
type DlIterateCb =
    unsafe extern "C" fn(*mut libc::dl_phdr_info, libc::size_t, *mut c_void) -> c_int;

struct NativeModule {
    module: LoadedModule,
    bias: u64,
    guest_name: CString,
    sym_names: Vec<(u64, CString)>,
}

struct NativeLoaderState {
    modules: Vec<NativeModule>,
    host_paths: HashMap<Vec<u8>, CString>,
    sys_props: HashMap<String, String>,
}

static LOADER_STATE: OnceLock<Mutex<NativeLoaderState>> = OnceLock::new();
static MUTEX_TABLE: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
static COND_TABLE: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
static GUARD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

// Android ARM64 Bionic `__sF` is `FILE __sF[3]` with `sizeof(sFILE) == 152`.
const BIONIC_SF_STRIDE: usize = 152;
#[repr(C, align(16))]
struct BionicStdioArray([u8; BIONIC_SF_STRIDE * 3]);
static mut BIONIC_SF: BionicStdioArray = BionicStdioArray([0; BIONIC_SF_STRIDE * 3]);

#[inline]
fn bionic_stdio_address() -> usize {
    // SAFETY: Forming this raw pointer does not read or borrow the storage.
    unsafe { ptr::addr_of_mut!(BIONIC_SF.0) as usize }
}

#[inline]
unsafe fn resolve_file(stream: *mut libc::FILE) -> *mut libc::FILE {
    let base = bionic_stdio_address();
    let addr = stream as usize;
    if addr == base {
        unsafe { stdin }
    } else if addr == base + BIONIC_SF_STRIDE {
        unsafe { stdout }
    } else if addr == base + BIONIC_SF_STRIDE * 2 {
        unsafe { stderr }
    } else {
        stream
    }
}

unsafe fn map_guest_path(path: *const c_char) -> *const c_char {
    if path.is_null() {
        return path;
    }
    let Some(lock) = LOADER_STATE.get() else {
        return path;
    };
    let state = lock.lock().unwrap_or_else(|e| e.into_inner());
    let key = unsafe { CStr::from_ptr(path) }.to_bytes();
    state.host_paths.get(key).map_or(path, |host| host.as_ptr())
}

// --- Bionic stdio & path wrappers ---

unsafe extern "C" fn bionic_fopen(path: *const c_char, mode: *const c_char) -> *mut libc::FILE {
    unsafe { libc::fopen(map_guest_path(path), mode) }
}

unsafe extern "C" fn bionic_freopen(
    path: *const c_char,
    mode: *const c_char,
    stream: *mut libc::FILE,
) -> *mut libc::FILE {
    unsafe { libc::freopen(map_guest_path(path), mode, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_access(path: *const c_char, mode: c_int) -> c_int {
    unsafe { libc::access(map_guest_path(path), mode) }
}

unsafe extern "C" fn bionic_open(path: *const c_char, flags: c_int, mode: libc::mode_t) -> c_int {
    unsafe { libc::open(map_guest_path(path), flags, mode) }
}

unsafe extern "C" fn bionic_stat(path: *const c_char, buf: *mut libc::stat) -> c_int {
    unsafe { libc::stat(map_guest_path(path), buf) }
}

unsafe extern "C" fn bionic_lstat(path: *const c_char, buf: *mut libc::stat) -> c_int {
    unsafe { libc::lstat(map_guest_path(path), buf) }
}

unsafe extern "C" fn bionic_fclose(stream: *mut libc::FILE) -> c_int {
    unsafe { libc::fclose(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fflush(stream: *mut libc::FILE) -> c_int {
    if stream.is_null() {
        return unsafe { libc::fflush(ptr::null_mut()) };
    }
    unsafe { libc::fflush(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fread(
    ptr: *mut c_void,
    size: libc::size_t,
    nmemb: libc::size_t,
    stream: *mut libc::FILE,
) -> libc::size_t {
    unsafe { libc::fread(ptr, size, nmemb, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fwrite(
    ptr: *const c_void,
    size: libc::size_t,
    nmemb: libc::size_t,
    stream: *mut libc::FILE,
) -> libc::size_t {
    unsafe { libc::fwrite(ptr, size, nmemb, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fgetc(stream: *mut libc::FILE) -> c_int {
    unsafe { libc::fgetc(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fgets(
    s: *mut c_char,
    size: c_int,
    stream: *mut libc::FILE,
) -> *mut c_char {
    unsafe { libc::fgets(s, size, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fputc(c: c_int, stream: *mut libc::FILE) -> c_int {
    unsafe { libc::fputc(c, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_ungetc(c: c_int, stream: *mut libc::FILE) -> c_int {
    unsafe { libc::ungetc(c, resolve_file(stream)) }
}

unsafe extern "C" fn bionic_feof(stream: *mut libc::FILE) -> c_int {
    unsafe { libc::feof(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_ferror(stream: *mut libc::FILE) -> c_int {
    unsafe { libc::ferror(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fileno(stream: *mut libc::FILE) -> c_int {
    unsafe { libc::fileno(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fseek(
    stream: *mut libc::FILE,
    offset: libc::c_long,
    whence: c_int,
) -> c_int {
    unsafe { libc::fseek(resolve_file(stream), offset, whence) }
}

unsafe extern "C" fn bionic_ftell(stream: *mut libc::FILE) -> libc::c_long {
    unsafe { libc::ftell(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_fseeko(
    stream: *mut libc::FILE,
    offset: libc::off_t,
    whence: c_int,
) -> c_int {
    unsafe { host_fseeko(resolve_file(stream), offset, whence) }
}

unsafe extern "C" fn bionic_ftello(stream: *mut libc::FILE) -> libc::off_t {
    unsafe { host_ftello(resolve_file(stream)) }
}

unsafe extern "C" fn bionic_vfprintf(
    stream: *mut libc::FILE,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { host_vfprintf(resolve_file(stream), fmt, ap) }
}

unsafe extern "C" fn bionic_popen(_cmd: *const c_char, _mode: *const c_char) -> *mut libc::FILE {
    ptr::null_mut()
}

unsafe extern "C" fn bionic_pclose(_stream: *mut libc::FILE) -> c_int {
    -1
}

// --- Bionic pthread_mutex / pthread_cond ABI bridge (40B Bionic vs 48B glibc) ---

fn mutex_table() -> &'static Mutex<HashMap<usize, usize>> {
    MUTEX_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cond_table() -> &'static Mutex<HashMap<usize, usize>> {
    COND_TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

unsafe fn alloc_host_mutex(kind: c_int) -> *mut libc::pthread_mutex_t {
    let mut boxed = Box::new(unsafe { std::mem::zeroed::<libc::pthread_mutex_t>() });
    unsafe {
        let mut attr = std::mem::zeroed::<libc::pthread_mutexattr_t>();
        libc::pthread_mutexattr_init(&mut attr);
        let glibc_kind = match kind {
            1 => libc::PTHREAD_MUTEX_RECURSIVE,
            2 => libc::PTHREAD_MUTEX_ERRORCHECK,
            _ => libc::PTHREAD_MUTEX_NORMAL,
        };
        libc::pthread_mutexattr_settype(&mut attr, glibc_kind);
        libc::pthread_mutex_init(&mut *boxed, &attr);
        libc::pthread_mutexattr_destroy(&mut attr);
    }
    Box::into_raw(boxed)
}

unsafe fn get_or_init_mutex(raw: *mut c_void) -> *mut libc::pthread_mutex_t {
    let key = raw as usize;
    let mut table = mutex_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&ptr) = table.get(&key) {
        return ptr as *mut libc::pthread_mutex_t;
    }
    // Bionic static initializers encode mutex type in the first 32-bit word:
    // 0x4000 = RECURSIVE, 0x8000 = ERRORCHECK, 0 = NORMAL.
    let init_word = unsafe { (raw as *const u32).read_unaligned() };
    let kind = match init_word {
        0x4000 => 1,
        0x8000 => 2,
        _ => 0,
    };
    let ptr = unsafe { alloc_host_mutex(kind) };
    table.insert(key, ptr as usize);
    ptr
}

unsafe fn get_or_init_cond(raw: *mut c_void) -> *mut libc::pthread_cond_t {
    let key = raw as usize;
    let mut table = cond_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&ptr) = table.get(&key) {
        return ptr as *mut libc::pthread_cond_t;
    }
    let mut boxed = Box::new(unsafe { std::mem::zeroed::<libc::pthread_cond_t>() });
    unsafe { libc::pthread_cond_init(&mut *boxed, ptr::null()) };
    let ptr = Box::into_raw(boxed);
    table.insert(key, ptr as usize);
    ptr
}

unsafe extern "C" fn bionic_pthread_mutexattr_init(attr: *mut c_int) -> c_int {
    if !attr.is_null() {
        unsafe { attr.write_unaligned(0) };
    }
    0
}

unsafe extern "C" fn bionic_pthread_mutexattr_destroy(_attr: *mut c_int) -> c_int {
    0
}

unsafe extern "C" fn bionic_pthread_mutexattr_settype(attr: *mut c_int, kind: c_int) -> c_int {
    if !attr.is_null() {
        unsafe { attr.write_unaligned(kind) };
    }
    0
}

unsafe extern "C" fn bionic_pthread_mutex_init(raw: *mut c_void, attr: *const c_int) -> c_int {
    if raw.is_null() {
        return libc::EINVAL;
    }
    let kind = if attr.is_null() {
        0
    } else {
        unsafe { attr.read_unaligned() }
    };
    let key = raw as usize;
    let new_ptr = unsafe { alloc_host_mutex(kind) };
    let old = {
        let mut table = mutex_table().lock().unwrap_or_else(|e| e.into_inner());
        table.insert(key, new_ptr as usize)
    };
    if let Some(old_ptr) = old {
        unsafe {
            let p = old_ptr as *mut libc::pthread_mutex_t;
            libc::pthread_mutex_destroy(p);
            drop(Box::from_raw(p));
        }
    }
    0
}

unsafe extern "C" fn bionic_pthread_mutex_destroy(raw: *mut c_void) -> c_int {
    if raw.is_null() {
        return 0;
    }
    let old = {
        let mut table = mutex_table().lock().unwrap_or_else(|e| e.into_inner());
        table.remove(&(raw as usize))
    };
    if let Some(ptr) = old {
        unsafe {
            let p = ptr as *mut libc::pthread_mutex_t;
            libc::pthread_mutex_destroy(p);
            drop(Box::from_raw(p));
        }
    }
    0
}

unsafe extern "C" fn bionic_pthread_mutex_lock(raw: *mut c_void) -> c_int {
    if raw.is_null() {
        return libc::EINVAL;
    }
    let ptr = unsafe { get_or_init_mutex(raw) };
    unsafe { libc::pthread_mutex_lock(ptr) }
}

unsafe extern "C" fn bionic_pthread_mutex_trylock(raw: *mut c_void) -> c_int {
    if raw.is_null() {
        return libc::EINVAL;
    }
    let ptr = unsafe { get_or_init_mutex(raw) };
    unsafe { libc::pthread_mutex_trylock(ptr) }
}

unsafe extern "C" fn bionic_pthread_mutex_unlock(raw: *mut c_void) -> c_int {
    if raw.is_null() {
        return libc::EINVAL;
    }
    let ptr = unsafe { get_or_init_mutex(raw) };
    unsafe { libc::pthread_mutex_unlock(ptr) }
}

unsafe extern "C" fn bionic_pthread_cond_init(raw: *mut c_void, _attr: *const c_void) -> c_int {
    if raw.is_null() {
        return libc::EINVAL;
    }
    let mut boxed = Box::new(unsafe { std::mem::zeroed::<libc::pthread_cond_t>() });
    unsafe { libc::pthread_cond_init(&mut *boxed, ptr::null()) };
    let new_ptr = Box::into_raw(boxed);
    let old = {
        let mut table = cond_table().lock().unwrap_or_else(|e| e.into_inner());
        table.insert(raw as usize, new_ptr as usize)
    };
    if let Some(old_ptr) = old {
        unsafe {
            let p = old_ptr as *mut libc::pthread_cond_t;
            libc::pthread_cond_destroy(p);
            drop(Box::from_raw(p));
        }
    }
    0
}

unsafe extern "C" fn bionic_pthread_cond_destroy(raw: *mut c_void) -> c_int {
    if raw.is_null() {
        return 0;
    }
    let old = {
        let mut table = cond_table().lock().unwrap_or_else(|e| e.into_inner());
        table.remove(&(raw as usize))
    };
    if let Some(ptr) = old {
        unsafe {
            let p = ptr as *mut libc::pthread_cond_t;
            libc::pthread_cond_destroy(p);
            drop(Box::from_raw(p));
        }
    }
    0
}

unsafe extern "C" fn bionic_pthread_cond_wait(cond: *mut c_void, mutex: *mut c_void) -> c_int {
    let c = unsafe { get_or_init_cond(cond) };
    let m = unsafe { get_or_init_mutex(mutex) };
    unsafe { libc::pthread_cond_wait(c, m) }
}

unsafe extern "C" fn bionic_pthread_cond_timedwait(
    cond: *mut c_void,
    mutex: *mut c_void,
    abstime: *const libc::timespec,
) -> c_int {
    let c = unsafe { get_or_init_cond(cond) };
    let m = unsafe { get_or_init_mutex(mutex) };
    unsafe { libc::pthread_cond_timedwait(c, m, abstime) }
}

unsafe extern "C" fn bionic_pthread_cond_signal(cond: *mut c_void) -> c_int {
    let c = unsafe { get_or_init_cond(cond) };
    unsafe { libc::pthread_cond_signal(c) }
}

unsafe extern "C" fn bionic_pthread_cond_broadcast(cond: *mut c_void) -> c_int {
    let c = unsafe { get_or_init_cond(cond) };
    unsafe { libc::pthread_cond_broadcast(c) }
}

// --- Bionic logging, system properties, C++ runtime & misc ---

unsafe extern "C" fn bionic_android_log_print(
    _prio: c_int,
    _tag: *const c_char,
    _fmt: *const c_char,
) -> c_int {
    0
}

unsafe extern "C" fn bionic_android_log_vprint(
    _prio: c_int,
    _tag: *const c_char,
    _fmt: *const c_char,
    _ap: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn bionic_android_log_write(
    _prio: c_int,
    _tag: *const c_char,
    _text: *const c_char,
) -> c_int {
    0
}

unsafe extern "C" fn bionic_set_abort_message(_msg: *const c_char) {}

unsafe extern "C" fn bionic_system_property_get(name: *const c_char, value: *mut c_char) -> c_int {
    if name.is_null() || value.is_null() {
        return 0;
    }
    let key = unsafe { CStr::from_ptr(name) }.to_string_lossy();
    let val = LOADER_STATE
        .get()
        .and_then(|s| s.lock().ok())
        .and_then(|s| s.sys_props.get(key.as_ref()).cloned())
        .unwrap_or_default();
    let bytes = val.as_bytes();
    let len = bytes.len().min(91); // PROP_VALUE_MAX - 1
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), value.cast::<u8>(), len);
        *value.add(len) = 0;
    }
    len as c_int
}

unsafe extern "C" fn bionic_cxa_atexit(
    _func: *mut c_void,
    _arg: *mut c_void,
    _dso: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn bionic_cxa_finalize(_dso: *mut c_void) {}

unsafe extern "C" fn bionic_gettid() -> c_int {
    unsafe { libc::syscall(libc::SYS_gettid) as c_int }
}

unsafe extern "C" fn bionic_arc4random() -> u32 {
    fastrand::u32(..)
}

unsafe extern "C" fn bionic_ctype_get_mb_cur_max() -> libc::size_t {
    1
}

unsafe extern "C" fn bionic_getpwuid(uid: libc::uid_t) -> *mut libc::passwd {
    let pw = unsafe { host_getpwuid(uid) };
    if !pw.is_null() {
        return pw;
    }
    unsafe { host_getpwuid(libc::getuid()) }
}

unsafe extern "C" fn bionic_operator_new(size: libc::size_t) -> *mut c_void {
    unsafe { libc::malloc(size.max(1)) }
}

unsafe extern "C" fn bionic_cxa_guard_acquire(guard: *mut u64) -> c_int {
    if guard.is_null() {
        return 0;
    }
    let atom = unsafe { &*(guard as *const AtomicU64) };
    if (atom.load(Ordering::Acquire) & 0xff) != 0 {
        return 0;
    }
    let _g = GUARD_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if (atom.load(Ordering::Acquire) & 0xff) != 0 {
        return 0;
    }
    1
}

unsafe extern "C" fn bionic_cxa_guard_release(guard: *mut u64) {
    if !guard.is_null() {
        let atom = unsafe { &*(guard as *const AtomicU64) };
        atom.store(1, Ordering::Release);
    }
}

unsafe extern "C" fn bionic_cxa_guard_abort(_guard: *mut u64) {}

// --- Pure-Rust dynamic linker (dlopen / dlsym / dladdr / dl_iterate_phdr) ---

unsafe extern "C" fn bionic_dlopen(filename: *const c_char, flag: c_int) -> *mut c_void {
    if filename.is_null() {
        return 0x1000usize as *mut c_void;
    }
    let name = unsafe { CStr::from_ptr(filename) }.to_string_lossy();
    if name.is_empty() {
        return 0x1000usize as *mut c_void;
    }
    let base_name = Path::new(name.as_ref())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string());
    if let Some(lock) = LOADER_STATE.get() {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        for (idx, m) in state.modules.iter().enumerate() {
            if m.module.name == base_name || m.module.path == name.as_ref() {
                return (idx + 1) as *mut c_void;
            }
        }
    }
    unsafe { libc::dlopen(map_guest_path(filename), flag) }
}

unsafe extern "C" fn bionic_dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
    if symbol.is_null() {
        return ptr::null_mut();
    }
    let sym = unsafe { CStr::from_ptr(symbol) }.to_string_lossy();
    let h = handle as usize;
    if let Some(lock) = LOADER_STATE.get() {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if h >= 1 && h <= state.modules.len() {
            if let Some(&addr) = state.modules[h - 1].module.exports.get(sym.as_ref()) {
                return addr as usize as *mut c_void;
            }
        } else if h == 0 || h == 0x1000 {
            for m in &state.modules {
                if let Some(&addr) = m.module.exports.get(sym.as_ref()) {
                    return addr as usize as *mut c_void;
                }
            }
        }
    }
    if let Some(shim) = resolve_bionic_shim(sym.as_ref()) {
        return shim as usize as *mut c_void;
    }
    if (1..=0x1000).contains(&h) {
        unsafe { libc::dlsym(libc::RTLD_DEFAULT, symbol) }
    } else {
        unsafe { libc::dlsym(handle, symbol) }
    }
}

unsafe extern "C" fn bionic_dlclose(handle: *mut c_void) -> c_int {
    let h = handle as usize;
    if h <= 0x1000 {
        return 0;
    }
    unsafe { libc::dlclose(handle) }
}

unsafe extern "C" fn bionic_dlerror() -> *const c_char {
    ptr::null()
}

unsafe extern "C" fn bionic_dladdr(address: *const c_void, info: *mut libc::Dl_info) -> c_int {
    if info.is_null() {
        return 0;
    }
    let addr = address as usize as u64;
    if let Some(lock) = LOADER_STATE.get() {
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        for m in &state.modules {
            if addr >= m.module.base && addr < m.module.base + m.module.size {
                let out = unsafe { &mut *info };
                out.dli_fname = m.guest_name.as_ptr();
                out.dli_fbase = m.module.base as usize as *mut c_void;
                let idx = m.sym_names.partition_point(|(a, _)| *a <= addr);
                if idx > 0 {
                    let (sym_addr, ref cname) = m.sym_names[idx - 1];
                    out.dli_sname = cname.as_ptr();
                    out.dli_saddr = sym_addr as usize as *mut c_void;
                } else {
                    out.dli_sname = ptr::null();
                    out.dli_saddr = ptr::null_mut();
                }
                return 1;
            }
        }
    }
    unsafe { libc::dladdr(address, info) }
}

unsafe extern "C" fn bionic_dl_iterate_phdr(cb: DlIterateCb, data: *mut c_void) -> c_int {
    let entries: Vec<(u64, *const c_char, u64, u16)> = LOADER_STATE
        .get()
        .map(|lock| {
            let state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state
                .modules
                .iter()
                .map(|m| {
                    (
                        m.bias,
                        m.guest_name.as_ptr(),
                        m.module.phdr_addr,
                        m.module.phnum,
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    for (bias, name_ptr, phdr_addr, phnum) in entries {
        let mut info: libc::dl_phdr_info = unsafe { std::mem::zeroed() };
        info.dlpi_addr = bias;
        info.dlpi_name = name_ptr;
        info.dlpi_phdr = phdr_addr as usize as *const libc::Elf64_Phdr;
        info.dlpi_phnum = phnum;
        let rc = unsafe { cb(&mut info, std::mem::size_of::<libc::dl_phdr_info>(), data) };
        if rc != 0 {
            return rc;
        }
    }
    unsafe { libc::dl_iterate_phdr(Some(cb), data) }
}

unsafe extern "C" fn bionic_unresolved_stub() -> u64 {
    0
}

fn resolve_bionic_shim(name: &str) -> Option<u64> {
    let ptr: usize = match name {
        "__errno" => libc::__errno_location as *const () as usize,
        "__sF" => bionic_stdio_address(),
        "__android_log_print" => bionic_android_log_print as *const () as usize,
        "__android_log_vprint" => bionic_android_log_vprint as *const () as usize,
        "__android_log_write" => bionic_android_log_write as *const () as usize,
        "android_set_abort_message" => bionic_set_abort_message as *const () as usize,
        "__system_property_get" => bionic_system_property_get as *const () as usize,
        "__cxa_atexit" => bionic_cxa_atexit as *const () as usize,
        "__cxa_finalize" => bionic_cxa_finalize as *const () as usize,
        "__ctype_get_mb_cur_max" => bionic_ctype_get_mb_cur_max as *const () as usize,
        "gettid" => bionic_gettid as *const () as usize,
        "arc4random" => bionic_arc4random as *const () as usize,
        "getpwuid" => bionic_getpwuid as *const () as usize,
        "dlopen" => bionic_dlopen as *const () as usize,
        "dlsym" => bionic_dlsym as *const () as usize,
        "dlclose" => bionic_dlclose as *const () as usize,
        "dlerror" => bionic_dlerror as *const () as usize,
        "dladdr" => bionic_dladdr as *const () as usize,
        "dl_iterate_phdr" => bionic_dl_iterate_phdr as *const () as usize,
        "fopen" | "fopen64" => bionic_fopen as *const () as usize,
        "freopen" | "freopen64" => bionic_freopen as *const () as usize,
        "access" => bionic_access as *const () as usize,
        "open" | "open64" => bionic_open as *const () as usize,
        "stat" | "stat64" => bionic_stat as *const () as usize,
        "lstat" | "lstat64" => bionic_lstat as *const () as usize,
        "fclose" => bionic_fclose as *const () as usize,
        "fflush" => bionic_fflush as *const () as usize,
        "fread" => bionic_fread as *const () as usize,
        "fwrite" => bionic_fwrite as *const () as usize,
        "fgetc" | "getc" => bionic_fgetc as *const () as usize,
        "fgets" => bionic_fgets as *const () as usize,
        "fputc" => bionic_fputc as *const () as usize,
        "ungetc" => bionic_ungetc as *const () as usize,
        "feof" => bionic_feof as *const () as usize,
        "ferror" => bionic_ferror as *const () as usize,
        "fileno" => bionic_fileno as *const () as usize,
        "fseek" => bionic_fseek as *const () as usize,
        "ftell" => bionic_ftell as *const () as usize,
        "fseeko" | "fseeko64" => bionic_fseeko as *const () as usize,
        "ftello" | "ftello64" => bionic_ftello as *const () as usize,
        "vfprintf" => bionic_vfprintf as *const () as usize,
        "popen" => bionic_popen as *const () as usize,
        "pclose" => bionic_pclose as *const () as usize,
        "pthread_mutexattr_init" => bionic_pthread_mutexattr_init as *const () as usize,
        "pthread_mutexattr_destroy" => bionic_pthread_mutexattr_destroy as *const () as usize,
        "pthread_mutexattr_settype" => bionic_pthread_mutexattr_settype as *const () as usize,
        "pthread_mutex_init" => bionic_pthread_mutex_init as *const () as usize,
        "pthread_mutex_destroy" => bionic_pthread_mutex_destroy as *const () as usize,
        "pthread_mutex_lock" => bionic_pthread_mutex_lock as *const () as usize,
        "pthread_mutex_trylock" => bionic_pthread_mutex_trylock as *const () as usize,
        "pthread_mutex_unlock" => bionic_pthread_mutex_unlock as *const () as usize,
        "pthread_cond_init" => bionic_pthread_cond_init as *const () as usize,
        "pthread_cond_destroy" => bionic_pthread_cond_destroy as *const () as usize,
        "pthread_cond_wait" => bionic_pthread_cond_wait as *const () as usize,
        "pthread_cond_timedwait" => bionic_pthread_cond_timedwait as *const () as usize,
        "pthread_cond_signal" => bionic_pthread_cond_signal as *const () as usize,
        "pthread_cond_broadcast" => bionic_pthread_cond_broadcast as *const () as usize,
        "_Znwm" | "_Znam" => bionic_operator_new as *const () as usize,
        "_ZdlPv" | "_ZdaPv" => libc::free as *const () as usize,
        "__cxa_guard_acquire" => bionic_cxa_guard_acquire as *const () as usize,
        "__cxa_guard_release" => bionic_cxa_guard_release as *const () as usize,
        "__cxa_guard_abort" => bionic_cxa_guard_abort as *const () as usize,
        _ => return None,
    };
    Some(ptr as u64)
}

fn ensure_host_libm() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| unsafe {
        let _ = libc::dlopen(c"libm.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
    });
}

fn load_native_module(path: &Path, bytes: &[u8], debug: bool) -> Result<usize> {
    let parsed = parse_elf(bytes, ArmAbi::Arm64)
        .with_context(|| format!("Parse ARM64 ELF {}", path.display()))?;
    let (module, bias) = map_native_arm64(path, bytes, &parsed, debug, |name, is_weak| {
        if let Some(addr) = resolve_bionic_shim(name) {
            return addr;
        }
        if let Some(lock) = LOADER_STATE.get() {
            let state = lock.lock().unwrap_or_else(|e| e.into_inner());
            for m in &state.modules {
                if let Some(&addr) = m.module.exports.get(name) {
                    return addr;
                }
            }
        }
        if let Ok(cname) = CString::new(name) {
            let ptr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, cname.as_ptr()) };
            if !ptr.is_null() {
                return ptr as usize as u64;
            }
        }
        if is_weak {
            return 0;
        }
        if debug {
            eprintln!(
                "[native-elf] Unresolved symbol {name} in {}",
                path.display()
            );
        }
        bionic_unresolved_stub as *const () as usize as u64
    })?;

    let init_fn = module.init_fn;
    let init_array = module.init_array.clone();

    let fname = path
        .file_name()
        .map(|n| n.as_bytes())
        .unwrap_or(module.name.as_bytes());
    let mut guest_vec = b"./".to_vec();
    guest_vec.extend_from_slice(fname);
    let guest_name = CString::new(guest_vec)?;
    let sym_names = module
        .sym_by_addr
        .iter()
        .filter_map(|(addr, s)| CString::new(s.as_str()).ok().map(|c| (*addr, c)))
        .collect();

    let idx = {
        let mut state = LOADER_STATE
            .get()
            .expect("LOADER_STATE initialized")
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.modules.push(NativeModule {
            module,
            bias,
            guest_name,
            sym_names,
        });
        state.modules.len() - 1
    };

    if let Some(init) = init_fn {
        if debug {
            eprintln!(
                "[native-elf] Running DT_INIT for {} at {init:#x}",
                path.display()
            );
        }
        let f: InitFn = unsafe { std::mem::transmute(init as usize) };
        unsafe { f() };
    }
    for ctor in init_array {
        let f: InitFn = unsafe { std::mem::transmute(ctor as usize) };
        unsafe { f() };
    }
    Ok(idx)
}

fn version_at_least(version: &str, min: (u32, u32, u32)) -> bool {
    let mut parts = version.split('.').map(|part| part.parse::<u32>().ok());
    let Some(Some(major)) = parts.next() else {
        return false;
    };
    let minor = parts.next().flatten().unwrap_or(0);
    let patch = parts.next().flatten().unwrap_or(0);
    (major, minor, patch) >= min
}

pub(crate) struct NativeRuntime {
    state: &'static Mutex<NativeState>,
    wait_for_device_cache: bool,
}

impl NativeRuntime {
    pub(crate) fn lock(&self) -> MutexGuard<'_, NativeState> {
        self.state.lock().unwrap()
    }

    pub(crate) fn wait_for_device_cache(&self) {
        if !self.wait_for_device_cache {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let writer = {
                let state = self.lock();
                state.device_cache_writer.map(|tid| (tid, state.main_tid))
            };
            if let Some((tid, main_tid)) = writer {
                if tid == main_tid {
                    return;
                }
                match std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")) {
                    Ok(stat)
                        if stat.rsplit_once(") ").is_some_and(|(_, state)| {
                            state.starts_with("S ") || state.starts_with("Z ")
                        }) =>
                    {
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if self.lock().context.jni.debug {
            eprintln!(
                "The native FEKit device cache did not finish initializing before the wait expired"
            );
        }
    }

    pub(crate) fn call_function(&mut self, address: u64, arguments: &[u64]) -> Result<u64> {
        let mut frame = [0; 16];
        if arguments.len() > frame.len() {
            bail!("Too many arguments for a native JNI call");
        }
        frame[..arguments.len()].copy_from_slice(arguments);
        Ok(unsafe { reqsign_call_arm64(address, frame.as_ptr()) })
    }

    pub(crate) fn load(assets: &SharedVmAssets, env: EnvData) -> Result<Self> {
        ensure_host_libm();
        let fekit = assets.base_path.join("libfekit.so");
        let mut host_paths = HashMap::new();
        for path in
            std::iter::once(&fekit).chain(assets.companion_libs.iter().map(|(path, _)| path))
        {
            let canonical = path
                .canonicalize()
                .with_context(|| format!("Resolve {}", path.display()))?;
            let key = canonical.into_os_string().into_encoded_bytes();
            let mut guest = b"./".to_vec();
            guest.extend_from_slice(path.file_name().unwrap().as_bytes());
            host_paths.insert(guest, CString::new(key)?);
        }
        let sys_props = build_system_props(&env.device);
        LOADER_STATE
            .set(Mutex::new(NativeLoaderState {
                modules: Vec::new(),
                host_paths,
                sys_props,
            }))
            .map_err(|_| {
                anyhow::anyhow!("The native runtime can only load one FEKit instance per process")
            })?;

        let wait_for_device_cache = version_at_least(&assets.qq_version, (9, 3, 85));

        let base = ptr::addr_of!(reqsign_jni_stubs) as usize;
        let env_table = Box::leak(Box::new(std::array::from_fn::<_, ENV_SLOTS, _>(|slot| {
            base + slot * STUB_BYTES
        })));
        let vm_table = Box::leak(Box::new(std::array::from_fn::<_, VM_SLOTS, _>(|slot| {
            base + (ENV_SLOTS + slot) * STUB_BYTES
        })));
        let vm = Box::leak(Box::new(Interface {
            functions: vm_table.as_ptr(),
            state: ptr::null(),
        }));
        let jni = Box::leak(Box::new(Interface {
            functions: env_table.as_ptr(),
            state: ptr::null(),
        }));
        let mut scratch = vec![0; SCRATCH_BYTES];
        let state: &'static Mutex<NativeState> = Box::leak(Box::new(Mutex::new(NativeState {
            context: JniContext {
                jni: JniState::new(
                    vm as *mut Interface as u64,
                    jni as *mut Interface as u64,
                    scratch.as_mut_ptr() as u64,
                    SCRATCH_BYTES as u64,
                    assets.debug,
                ),
                bridge: QSecJni::new(
                    env,
                    Arc::clone(&assets.febound),
                    assets.white_mode,
                    assets.debug,
                    assets.default_cmd_whitelist.clone(),
                ),
            },
            main_tid: unsafe { libc::gettid() } as u32,
            track_device_cache: wait_for_device_cache,
            device_cache_writer: None,
            _scratch: scratch,
        })));
        vm.state = state;
        jni.state = state;
        let vm = std::ptr::from_mut(vm);

        for (path, bytes) in &assets.companion_libs {
            let idx = load_native_module(path, bytes, assets.debug)?;
            let entry = LOADER_STATE.get().unwrap().lock().unwrap().modules[idx]
                .module
                .exports
                .get("JNI_OnLoad")
                .copied();
            if let Some(addr) = entry {
                let on_load: JniOnLoad = unsafe { std::mem::transmute(addr as usize) };
                let version = unsafe { on_load(vm, ptr::null_mut()) };
                if assets.debug {
                    eprintln!("Native {} JNI_OnLoad returned {version:#x}", path.display());
                }
            }
        }

        let fekit_idx = load_native_module(&fekit, &assets.fekit_bytes, assets.debug)?;
        let entry = LOADER_STATE.get().unwrap().lock().unwrap().modules[fekit_idx]
            .module
            .exports
            .get("JNI_OnLoad")
            .copied()
            .with_context(|| format!("JNI_OnLoad was not exported by {}", fekit.display()))?;

        println!("Loaded {} on native ARM64", fekit.display());
        let on_load: JniOnLoad = unsafe { std::mem::transmute(entry as usize) };
        let version = unsafe { on_load(vm, ptr::null_mut()) };
        if version <= 0 {
            bail!("Native JNI_OnLoad returned {version:#x}");
        }
        let methods = state.lock().unwrap().context.jni.natives.len();
        if methods == 0 {
            bail!("Native JNI_OnLoad returned {version:#x} without registering methods");
        }
        println!("Native JNI_OnLoad returned {version:#x} and registered {methods} methods");
        Ok(Self {
            state,
            wait_for_device_cache,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::version_at_least;

    #[test]
    fn version_at_least_handles_9_3_85_through_9_5_and_older() {
        assert!(!version_at_least("9.0.7", (9, 3, 85)));
        assert!(!version_at_least("9.3.80", (9, 3, 85)));
        assert!(version_at_least("9.3.85", (9, 3, 85)));
        assert!(version_at_least("9.3.90", (9, 3, 85)));
        assert!(version_at_least("9.5.0", (9, 3, 85)));
        assert!(version_at_least("9.5.12", (9, 3, 85)));
        assert!(!version_at_least("", (9, 3, 85)));
    }
}

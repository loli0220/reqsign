use anyhow::{Context, Result, bail};
use std::arch::global_asm;
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::config::{EnvData, QSignConfig};
use crate::emu::jni::{JniCallFrame, JniContext, JniState};
use crate::emu::unicorn::reg;
use crate::qsec::SharedVmAssets;
use crate::qsec::jni_impl::QSecJni;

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

type AndroidDlopen = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
type AndroidDlsym = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type AndroidDlerror = unsafe extern "C" fn() -> *const c_char;
type AndroidDladdr = unsafe extern "C" fn(*const c_void, *mut libc::Dl_info) -> c_int;
type HybrisHook = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_void;
type SetHybrisHook = unsafe extern "C" fn(HybrisHook);
type JniOnLoad = unsafe extern "C" fn(*mut Interface, *mut c_void) -> i32;

struct NativeLibraryNames {
    dladdr: AndroidDladdr,
    guest_paths: HashMap<Vec<u8>, CString>,
    host_paths: HashMap<Vec<u8>, CString>,
}

static NATIVE_LIBRARY_NAMES: OnceLock<NativeLibraryNames> = OnceLock::new();

unsafe extern "C" fn guest_dladdr(address: *const c_void, info: *mut libc::Dl_info) -> c_int {
    let names = NATIVE_LIBRARY_NAMES.get().unwrap();
    let found = unsafe { (names.dladdr)(address, info) };
    if found != 0 {
        let info = unsafe { &mut *info };
        if !info.dli_fname.is_null() {
            let actual = unsafe { CStr::from_ptr(info.dli_fname) };
            if let Some(guest) = names.guest_paths.get(actual.to_bytes()) {
                info.dli_fname = guest.as_ptr();
            }
        }
    }
    found
}

unsafe extern "C" fn linker_hook(symbol: *const c_char, _requester: *const c_char) -> *mut c_void {
    match unsafe { CStr::from_ptr(symbol) }.to_bytes() {
        b"dladdr" => guest_dladdr as *mut c_void,
        b"fopen" | b"fopen64" => guest_fopen as *mut c_void,
        b"access" => guest_access as *mut c_void,
        _ => ptr::null_mut(),
    }
}

unsafe fn map_guest_path(path: *const c_char) -> *const c_char {
    if path.is_null() {
        return path;
    }
    NATIVE_LIBRARY_NAMES
        .get()
        .unwrap()
        .host_paths
        .get(unsafe { CStr::from_ptr(path) }.to_bytes())
        .map_or(path, |host| host.as_ptr())
}

unsafe extern "C" fn guest_fopen(path: *const c_char, mode: *const c_char) -> *mut libc::FILE {
    unsafe { libc::fopen(map_guest_path(path), mode) }
}

unsafe extern "C" fn guest_access(path: *const c_char, mode: c_int) -> c_int {
    unsafe { libc::access(map_guest_path(path), mode) }
}

pub(crate) fn find_loader(
    assets: &SharedVmAssets,
    config: &QSignConfig,
    required: bool,
) -> Result<Option<PathBuf>> {
    const NAMES: [&str; 2] = ["libhybris-common.so.1", "libhybris-common.so"];
    let executable = std::env::current_exe()?;
    let local = executable.parent().unwrap();
    let candidates = NAMES
        .iter()
        .map(|name| local.join(name))
        .filter(|path| path.is_file())
        .chain(NAMES.map(PathBuf::from));

    for path in candidates {
        // libhybris can exit the process when its Android linker plugin fails to load.
        let mut probe = Command::new(&executable)
            .arg("--native-probe")
            .arg("--native-loader")
            .arg(&path)
            .arg("--basePath")
            .arg(&assets.base_path)
            .arg("--apk-source")
            .arg(&assets.apk_path)
            .arg("--runtime-dir")
            .arg(&assets.runtime_lib_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let sent = serde_json::to_writer(probe.stdin.take().context("Open native probe input")?, config);
        let output = probe.wait_with_output()?;
        if output.status.success() {
            sent?;
            return Ok(Some(path));
        }
        if config.service.debug || required {
            eprintln!(
                "Native loader {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    if required {
        bail!(
            "No usable libhybris loader found. Install its Android API 23 linker plugin or set --native-loader."
        );
    }
    Ok(None)
}

pub(crate) fn configure_loader(loader: &Path, runtime_dir: &Path) -> Result<()> {
    // Called at process startup before loading any library or starting any threads.
    unsafe {
        if std::env::var_os("HYBRIS_ANDROID_SDK_VERSION").is_none() {
            std::env::set_var("HYBRIS_ANDROID_SDK_VERSION", "23");
        }
        if std::env::var_os("HYBRIS_LD_LIBRARY_PATH").is_none() {
            std::env::set_var("HYBRIS_LD_LIBRARY_PATH", runtime_dir.canonicalize()?);
        }
        if std::env::var_os("HYBRIS_LINKER_DIR").is_none() {
            if let Some(dir) = loader.parent().filter(|dir| dir.is_absolute()) {
                if dir.join("mm.so").is_file() {
                    std::env::set_var("HYBRIS_LINKER_DIR", dir);
                }
            }
        }
    }
    Ok(())
}

fn dynamic_error(message: *const c_char) -> String {
    if message.is_null() {
        return "the linker supplied no error details".to_string();
    }
    unsafe { CStr::from_ptr(message) }
        .to_string_lossy()
        .into_owned()
}

struct AndroidLinker {
    dlopen: AndroidDlopen,
    dlsym: AndroidDlsym,
    dlerror: AndroidDlerror,
    dladdr: AndroidDladdr,
    set_hook: SetHybrisHook,
}

impl AndroidLinker {
    fn open(loader: &Path) -> Result<Self> {
        let loader_path = CString::new(loader.as_os_str().as_bytes())?;
        let hybris =
            unsafe { libc::dlopen(loader_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if hybris.is_null() {
            bail!(
                "Cannot load {}: {}",
                loader.display(),
                dynamic_error(unsafe { libc::dlerror() })
            );
        }
        let load = unsafe { libc::dlsym(hybris, c"hybris_dlopen".as_ptr()) };
        let symbol = unsafe { libc::dlsym(hybris, c"hybris_dlsym".as_ptr()) };
        let error = unsafe { libc::dlsym(hybris, c"hybris_dlerror".as_ptr()) };
        let address = unsafe { libc::dlsym(hybris, c"hybris_dladdr".as_ptr()) };
        let hook = unsafe { libc::dlsym(hybris, c"hybris_set_hook_callback".as_ptr()) };
        if load.is_null()
            || symbol.is_null()
            || error.is_null()
            || address.is_null()
            || hook.is_null()
        {
            bail!(
                "{} is missing the libhybris loader exports",
                loader.display()
            );
        }
        Ok(Self {
            dlopen: unsafe { std::mem::transmute::<_, AndroidDlopen>(load) },
            dlsym: unsafe { std::mem::transmute::<_, AndroidDlsym>(symbol) },
            dlerror: unsafe { std::mem::transmute::<_, AndroidDlerror>(error) },
            dladdr: unsafe { std::mem::transmute::<_, AndroidDladdr>(address) },
            set_hook: unsafe { std::mem::transmute::<_, SetHybrisHook>(hook) },
        })
    }

    fn load(&self, path: &Path) -> Result<*mut c_void> {
        let absolute = path
            .canonicalize()
            .with_context(|| format!("Resolve {}", path.display()))?;
        let name = CString::new(absolute.as_os_str().as_bytes())?;
        let library = unsafe { (self.dlopen)(name.as_ptr(), libc::RTLD_NOW) };
        if library.is_null() {
            bail!(
                "Cannot load {}: {}",
                path.display(),
                dynamic_error(unsafe { (self.dlerror)() })
            );
        }
        Ok(library)
    }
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
                // These builds write the L2 cache before publishing the device token in memory.
                // Let the account's background worker finish handling that task before signing.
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

    pub(crate) fn load(loader: &Path, assets: &SharedVmAssets, env: EnvData) -> Result<Self> {
        let linker = AndroidLinker::open(loader)?;
        let fekit = assets.base_path.join("libfekit.so");
        let mut guest_paths = HashMap::new();
        let mut host_paths = HashMap::new();
        for path in
            std::iter::once(&fekit).chain(assets.companion_libs.iter().map(|(path, _)| path))
        {
            let key = path.canonicalize()?.into_os_string().into_encoded_bytes();
            let mut guest = b"./".to_vec();
            guest.extend_from_slice(path.file_name().unwrap().as_bytes());
            guest_paths.insert(key.clone(), CString::new(guest.clone())?);
            host_paths.insert(guest, CString::new(key)?);
        }
        NATIVE_LIBRARY_NAMES
            .set(NativeLibraryNames {
                dladdr: linker.dladdr,
                guest_paths,
                host_paths,
            })
            .map_err(|_| {
                anyhow::anyhow!("The native runtime can only load one FEKit instance per process")
            })?;
        unsafe { (linker.set_hook)(linker_hook) };
        let wait_for_device_cache = version_at_least(&assets.qq_version, (9, 3, 85));

        let base = ptr::addr_of!(reqsign_jni_stubs) as usize;
        let env_table = Box::leak(Box::new(std::array::from_fn::<_, ENV_SLOTS, _>(|slot| {
            base + slot * STUB_BYTES
        })));
        let vm_table = Box::leak(Box::new(std::array::from_fn::<_, VM_SLOTS, _>(|slot| {
            base + (ENV_SLOTS + slot) * STUB_BYTES
        })));
        // Native libraries can keep JNI interface pointers and start threads in JNI_OnLoad.
        // The dedicated worker keeps JNI tables and state alive until the process exits.
        let vm = Box::leak(Box::new(Interface {
            functions: vm_table.as_ptr(),
            state: ptr::null(),
        }));
        let jni = Box::leak(Box::new(Interface {
            functions: env_table.as_ptr(),
            state: ptr::null(),
        }));
        let mut scratch = vec![0; SCRATCH_BYTES];
        let state = Box::leak(Box::new(Mutex::new(NativeState {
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

        if !assets.companion_libs.is_empty() {
            // The bundled file uses an alternate filename for the libstdc++.so SONAME.
            let cpp_runtime = assets.runtime_lib_dir.join("libstdcpp.so");
            if cpp_runtime.is_file() {
                linker.load(&cpp_runtime)?;
            }
        }
        for (path, _) in &assets.companion_libs {
            let companion = linker.load(path)?;
            let entry = unsafe { (linker.dlsym)(companion, c"JNI_OnLoad".as_ptr()) };
            if !entry.is_null() {
                let on_load: JniOnLoad = unsafe { std::mem::transmute(entry) };
                let version = unsafe { on_load(vm, ptr::null_mut()) };
                if assets.debug {
                    eprintln!("Native {} JNI_OnLoad returned {version:#x}", path.display());
                }
            }
        }
        let library = linker.load(&fekit)?;
        let entry = unsafe { (linker.dlsym)(library, c"JNI_OnLoad".as_ptr()) };
        if entry.is_null() {
            bail!("JNI_OnLoad was not exported by {}", fekit.display());
        }
        println!("Loaded {} on native ARM64", fekit.display());
        let on_load: JniOnLoad = unsafe { std::mem::transmute(entry) };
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
        assert!(version_at_least("10.0.0", (9, 3, 85)));
        assert!(!version_at_least("", (9, 3, 85)));
    }
}

use crate::pc::x86_emu::{GuestHeap, HostMmap, le_u32};
use crate::qsec::jni_impl::SsoPacket;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_void};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use unicorn_engine::unicorn_const::{Arch, ControlType, HookType, Mode, uc_error};

mod c_runtime;
mod darwin;
mod ios;
mod macos;
mod objc;

pub use self::ios::IosSigner;
pub use self::macos::MacPcSigner;

const IMAGE_BASE: u64 = 0x0000_0001_0000_0000;
const HEAP_BASE: u64 = 0x0000_0002_0000_0000;
const HEAP_SIZE: usize = 32 * 1024 * 1024;
const STACK_BASE: u64 = 0x0000_0003_0000_0000;
const STACK_SIZE: usize = 4 * 1024 * 1024;
const STACK_TOP: u64 = STACK_BASE + STACK_SIZE as u64 - 0x1000;
const STUB_BASE: u64 = 0x0000_0004_0000_0000;
const STUB_SIZE: usize = 256 * 1024;
const TLS_BASE: u64 = 0x0000_0005_0000_0000;
const TLS_SIZE: usize = 64 * 1024;
const RET_ADDR: u64 = 0x0000_0006_0000_0000;
const SCRATCH_BASE: u64 = 0x0000_0006_0010_0000;
const SCRATCH_SIZE: usize = 1024 * 1024;
const OBJC_CLASS_BASE: u64 = 0x0000_0007_0000_0000;
const OBJC_OBJ_BASE: u64 = 0x0000_0008_0000_0000;

const FAT_MAGIC_BE: u32 = 0xcafe_babe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_SEGMENT_64: u32 = 0x19;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;

const ARM64_RET: u32 = 0xd65f_03c0;
const ARM64_NOP: u32 = 0xd503_201f;

#[inline]
const fn arm64_svc(imm16: u16) -> u32 {
    0xd400_0001 | ((imm16 as u32) << 5)
}

type UcHandle = *mut c_void;
type UcHook = usize;

unsafe extern "C" {
    fn uc_strerror(err: uc_error) -> *const c_char;
    fn uc_open(arch: Arch, mode: Mode, uc: *mut UcHandle) -> uc_error;
    fn uc_ctl(uc: UcHandle, control: ControlType, ...) -> uc_error;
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

mod reg64 {
    use std::os::raw::c_int;
    use unicorn_engine::RegisterARM64;

    pub const X0: c_int = RegisterARM64::X0 as c_int;
    pub const X1: c_int = RegisterARM64::X1 as c_int;
    pub const X2: c_int = RegisterARM64::X2 as c_int;
    pub const X3: c_int = RegisterARM64::X3 as c_int;
    pub const X4: c_int = RegisterARM64::X4 as c_int;
    pub const X5: c_int = RegisterARM64::X5 as c_int;
    pub const X6: c_int = RegisterARM64::X6 as c_int;
    pub const X7: c_int = RegisterARM64::X7 as c_int;
    pub const X8: c_int = RegisterARM64::X8 as c_int;
    pub const FP: c_int = RegisterARM64::X29 as c_int;
    pub const LR: c_int = RegisterARM64::LR as c_int;
    pub const SP: c_int = RegisterARM64::SP as c_int;
    pub const PC: c_int = RegisterARM64::PC as c_int;
    pub const TPIDR_EL0: c_int = RegisterARM64::TPIDR_EL0 as c_int;
    pub const CPACR_EL1: c_int = RegisterARM64::CPACR_EL1 as c_int;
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
        bail!("Unicorn ARM64 error in {ctx}: {msg} ({err:?})")
    }
}

struct UcArm64 {
    handle: UcHandle,
    hooks: Vec<UcHook>,
    _mmaps: Vec<HostMmap>,
}

unsafe impl Send for UcArm64 {}

impl UcArm64 {
    fn new() -> Result<Self> {
        let mut handle: UcHandle = std::ptr::null_mut();
        check_uc(
            unsafe { uc_open(Arch::ARM64, Mode::ARM, &mut handle) },
            "uc_open(ARM64)",
        )?;
        // Select UC_CPU_ARM64_MAX (3) so ARMv8.3-A instructions like LDAPRB (Apple Silicon) work!
        let ctl_write_cpu = ControlType(ControlType::CPU_MODEL.0 | ControlType::IO_WRITE.0);
        check_uc(
            unsafe { uc_ctl(handle, ctl_write_cpu, 3i32) },
            "uc_ctl(CPU_MODEL=MAX)",
        )?;
        let uc = Self {
            handle,
            hooks: Vec::new(),
            _mmaps: Vec::new(),
        };
        // Enable FP/NEON (CPACR_EL1.FPEN = 0b11 << 20)
        let _ = uc.reg_write(reg64::CPACR_EL1, 0x3 << 20);
        Ok(uc)
    }

    fn mem_map(&self, addr: u64, size: usize, perms: u32) -> Result<()> {
        check_uc(
            unsafe { uc_mem_map(self.handle, addr, size, perms) },
            &format!("mem_map({addr:#x}, {size:#x})"),
        )
    }

    fn mem_map_host(&mut self, addr: u64, buf: HostMmap, perms: u32) -> Result<()> {
        check_uc(
            unsafe { uc_mem_map_ptr(self.handle, addr, buf.len(), perms, buf.as_ptr()) },
            &format!("mem_map_ptr({addr:#x}, {:#x})", buf.len()),
        )?;
        self._mmaps.push(buf);
        Ok(())
    }

    fn mem_read(&self, addr: u64, dst: &mut [u8]) -> Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        check_uc(
            unsafe { uc_mem_read(self.handle, addr, dst.as_mut_ptr().cast(), dst.len()) },
            &format!("mem_read({addr:#x}, {})", dst.len()),
        )
    }

    fn mem_read_vec(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; size];
        self.mem_read(addr, &mut buf)?;
        Ok(buf)
    }

    fn mem_write(&self, addr: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        check_uc(
            unsafe { uc_mem_write(self.handle, addr, data.as_ptr().cast(), data.len()) },
            &format!("mem_write({addr:#x}, {})", data.len()),
        )
    }

    fn read_u64(&self, addr: u64) -> Result<u64> {
        let mut b = [0u8; 8];
        self.mem_read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_u32(&self, addr: u64) -> Result<u32> {
        let mut b = [0u8; 4];
        self.mem_read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u16(&self, addr: u64) -> Result<u16> {
        let mut b = [0u8; 2];
        self.mem_read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u8(&self, addr: u64) -> Result<u8> {
        let mut b = [0u8; 1];
        self.mem_read(addr, &mut b)?;
        Ok(b[0])
    }

    fn write_u64(&self, addr: u64, val: u64) -> Result<()> {
        self.mem_write(addr, &val.to_le_bytes())
    }

    fn write_u32(&self, addr: u64, val: u32) -> Result<()> {
        self.mem_write(addr, &val.to_le_bytes())
    }

    fn read_cstr(&self, addr: u64, max_len: usize) -> Result<String> {
        if addr == 0 {
            return Ok(String::new());
        }
        let mut out = Vec::new();
        let mut cur = addr;
        let mut chunk = [0u8; 64];
        while out.len() < max_len {
            let to_read = chunk.len().min(max_len - out.len());
            if self.mem_read(cur, &mut chunk[..to_read]).is_err() {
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

    fn reg_read(&self, regid: c_int) -> Result<u64> {
        let mut val: u64 = 0;
        check_uc(
            unsafe { uc_reg_read(self.handle, regid, (&mut val as *mut u64).cast()) },
            "reg_read",
        )?;
        Ok(val)
    }

    fn reg_write(&self, regid: c_int, val: u64) -> Result<()> {
        check_uc(
            unsafe { uc_reg_write(self.handle, regid, (&val as *const u64).cast()) },
            "reg_write",
        )
    }

    fn emu_start(&self, begin: u64, until: u64, timeout: u64, count: usize) -> Result<()> {
        check_uc(
            unsafe { uc_emu_start(self.handle, begin, until, timeout, count) },
            &format!("emu_start({begin:#x}..{until:#x})"),
        )
    }

    fn emu_stop(&self) {
        unsafe {
            let _ = uc_emu_stop(self.handle);
        }
    }

    fn add_intr_hook(
        &mut self,
        cb: extern "C" fn(UcHandle, u32, *mut c_void),
        user_data: *mut c_void,
    ) -> Result<()> {
        let mut hh: UcHook = 0;
        check_uc(
            unsafe {
                uc_hook_add(
                    self.handle,
                    &mut hh,
                    HookType::INTR.0 as c_int,
                    cb as *mut c_void,
                    user_data,
                    1,
                    0,
                )
            },
            "add_intr_hook",
        )?;
        self.hooks.push(hh);
        Ok(())
    }

    fn add_mem_invalid_hook(
        &mut self,
        cb: extern "C" fn(UcHandle, c_int, u64, c_int, i64, *mut c_void) -> bool,
        user_data: *mut c_void,
    ) -> Result<()> {
        let mut hh: UcHook = 0;
        check_uc(
            unsafe {
                uc_hook_add(
                    self.handle,
                    &mut hh,
                    HookType::MEM_INVALID.0 as c_int,
                    cb as *mut c_void,
                    user_data,
                    1,
                    0,
                )
            },
            "add_mem_invalid_hook",
        )?;
        self.hooks.push(hh);
        Ok(())
    }

    fn dump_regs(&self) -> String {
        let regs = [
            ("pc", reg64::PC),
            ("sp", reg64::SP),
            ("lr", reg64::LR),
            ("x0", reg64::X0),
            ("x1", reg64::X1),
            ("x2", reg64::X2),
            ("x3", reg64::X3),
            ("x4", reg64::X4),
            ("x8", reg64::X8),
        ];
        regs.iter()
            .map(|(n, id)| format!("{n}={:#x}", self.reg_read(*id).unwrap_or(0)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl Drop for UcArm64 {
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

struct Arm64StubTable {
    by_name: HashMap<String, u64>,
    names: Vec<String>,
}

impl Arm64StubTable {
    fn new() -> Self {
        Self {
            by_name: HashMap::new(),
            names: Vec::new(),
        }
    }

    fn intern(&mut self, uc: &UcArm64, name: &str) -> Result<u64> {
        if let Some(&addr) = self.by_name.get(name) {
            return Ok(addr);
        }
        let id = self.names.len() + 1;
        ensure!(id < 32760, "ARM64 stub table overflow");
        let addr = STUB_BASE + (id as u64) * 8;
        uc.write_u32(addr, arm64_svc(id as u16))?;
        uc.write_u32(addr + 4, ARM64_RET)?;
        self.names.push(name.to_string());
        self.by_name.insert(name.to_string(), addr);
        Ok(addr)
    }

    fn name_for_pc(&self, pc: u64) -> Option<&str> {
        if pc < STUB_BASE {
            return None;
        }
        let id = ((pc - STUB_BASE) / 8) as usize;
        if id == 0 {
            return None;
        }
        self.names.get(id - 1).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone)]
struct ObjcClassInfo {
    name: String,
    superclass: u64,
    instance_size: usize,
    instance_methods: HashMap<String, u64>,
    class_methods: HashMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IosDeviceFamily {
    IPhone,
    IPad,
}

impl IosDeviceFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IPhone => "iPhone",
            Self::IPad => "iPad",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "iphone" | "ios" | "iph" => Some(Self::IPhone),
            "ipad" | "ipados" | "ipd" => Some(Self::IPad),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IosBundleInfo {
    pub bundle_id: String,
    pub short_version: String,
    pub bundle_version: String,
    pub qua: String,
}

impl Default for IosBundleInfo {
    fn default() -> Self {
        Self {
            bundle_id: "com.tencent.mqq".into(),
            short_version: "9.3.95".into(),
            bundle_version: "9.3.95.616".into(),
            qua: "V1_IPH_SQ_9.3.95_1_APP_A".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IosSignOutput {
    pub sign: Vec<u8>,
    pub extra: Vec<u8>,
    pub token: Vec<u8>,
    pub callbacks: Vec<SsoPacket>,
}

fn random_uuid_v4_upper() -> String {
    let mut b = fastrand::u128(..).to_le_bytes();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

#[derive(Debug, Clone)]
struct DarwinProfile {
    bundle_id: String,
    bundle_path: String,
    data_path: String,
    exec_path: String,
    idfv_uuid: String,
    short_version: String,
    bundle_version: String,
    machine: String,
    hw_model: String,
    model: String,
    system_name: String,
    system_version: String,
    idiom: u64,
    is_ios: bool,
}

impl DarwinProfile {
    fn macos() -> Self {
        Self {
            bundle_id: "com.tencent.qq".into(),
            bundle_path: "/Applications/QQ.app".into(),
            data_path: "/Users/user/Library/Containers/com.tencent.qq/Data".into(),
            exec_path: "./wrapper.node".into(),
            idfv_uuid: random_uuid_v4_upper(),
            short_version: "7.0.1".into(),
            bundle_version: "52892".into(),
            machine: "arm64".into(),
            hw_model: "MacBookPro18,1".into(),
            model: "Mac".into(),
            system_name: "macOS".into(),
            system_version: "14.5".into(),
            idiom: 0,
            is_ios: false,
        }
    }

    fn macos_near_wrapper(wrapper_path: &Path) -> Self {
        let mut profile = Self::macos();
        if let Some(qua) = super::detect_qua_near_wrapper(wrapper_path, super::PcPlatform::Mac) {
            profile.apply_macos_qua(&qua);
        }
        profile
    }

    fn apply_macos_qua(&mut self, qua: &str) {
        if let Some((super::PcPlatform::Mac, version_raw)) = super::PcPlatform::parse_qua(qua)
            && let Some((release, build)) = version_raw.rsplit_once('_')
            && !release.is_empty()
            && !build.is_empty()
        {
            self.short_version = release.to_string();
            self.bundle_version = build.to_string();
        }
    }

    fn ios(family: IosDeviceFamily, bundle: &IosBundleInfo) -> Self {
        let (machine, hw_model, model, system_name, idiom) = match family {
            IosDeviceFamily::IPhone => ("iPhone15,2", "D73AP", "iPhone", "iOS", 0),
            IosDeviceFamily::IPad => ("iPad14,3", "J617AP", "iPad", "iPadOS", 1),
        };
        let bundle_uuid = random_uuid_v4_upper();
        let data_uuid = random_uuid_v4_upper();
        Self {
            bundle_id: bundle.bundle_id.clone(),
            bundle_path: format!("/var/containers/Bundle/Application/{bundle_uuid}/QQ.app"),
            data_path: format!("/var/mobile/Containers/Data/Application/{data_uuid}"),
            exec_path: format!("/var/containers/Bundle/Application/{bundle_uuid}/QQ.app/QQ"),
            idfv_uuid: random_uuid_v4_upper(),
            short_version: bundle.short_version.clone(),
            bundle_version: bundle.bundle_version.clone(),
            machine: machine.into(),
            hw_model: hw_model.into(),
            model: model.into(),
            system_name: system_name.into(),
            system_version: "17.6.1".into(),
            idiom,
            is_ios: true,
        }
    }
}

#[derive(Debug, Clone)]
enum SyntheticObj {
    String(String),
    Data(Vec<u8>),
    Array(Vec<u64>),
    Dict(HashMap<String, u64>),
    Number(i64),
    Date(f64),
    Uuid(String),
    Null,
    Singleton(String), // NSBundle, NSFileManager, NSProcessInfo, NSUserDefaults, UIDevice, etc.
    IosDelegate,       // Implements FGESDKChannelDelegate / PersistentDelegate / NotifyHostDelegate
}

#[derive(Debug, Clone, Copy)]
pub struct MacSignTargets {
    pub sign_va: u64,
    pub reg_storage_va: Option<u64>,
    pub fekit_init_va: Option<u64>,
    pub update_info_va: Option<u64>,
    pub update_cmd_list_va: Option<u64>,
    pub set_channel_proxy_va: Option<u64>,
    pub is_login_va: Option<u64>,
    pub get_cmd_list_va: Option<u64>,
    pub on_receive_va: Option<u64>,
}

#[derive(Debug, Clone)]
struct FfiCif {
    nfixed: usize,
    nargs: usize,
    rtype_addr: u64,
    atypes: Vec<u64>,
}

#[derive(Debug, Clone, Copy)]
struct FfiTypeDesc {
    size: usize,
    is_float: bool,
    is_signed: bool,
}

struct MacEmuCtx {
    uc: *const UcArm64,
    heap: GuestHeap,
    stubs: Arm64StubTable,
    image_base: u64,
    image_end: u64,
    cfstring_class_addr: u64,
    cfstring_range: (u64, u64),
    intobj_range: (u64, u64),
    arrayobj_range: (u64, u64),
    dictobj_range: (u64, u64),
    profile: DarwinProfile,
    errno_addr: u64,
    environ_addr: u64,
    exec_path_addr: u64,
    // External (Foundation/Cocoa/UIKit) class handles: handle -> class name
    ext_classes: HashMap<u64, String>,
    ext_class_by_name: HashMap<String, u64>,
    next_ext_class: u64,
    // Internal Mach-O ObjC classes: class_va -> info
    int_classes: HashMap<u64, ObjcClassInfo>,
    int_class_by_name: HashMap<String, u64>,
    // Synthetic Foundation object handles: handle -> SyntheticObj
    synth_objs: HashMap<u64, SyntheticObj>,
    next_synth_obj: u64,
    // Interned permanent singleton handles: class_name -> handle
    singletons: HashMap<String, u64>,
    // ObjC ARC reference counts for dynamic objects (synth_objs + heap internal ObjC instances)
    obj_rc: HashMap<u64, u32>,
    // Nested ObjC autorelease pools
    autorelease_pools: Vec<Vec<u64>>,
    // Internal ObjC heap instances whose rc reached 0 and await dealloc/.cxx_destruct + free
    pending_deallocs: Vec<u64>,
    // Cached guest buffers for NSString::UTF8String / NSData::bytes
    cstr_cache: HashMap<u64, u64>,
    data_cache: HashMap<u64, u64>,
    // libffi state
    ffi_types: HashMap<u64, FfiTypeDesc>,
    ffi_cifs: HashMap<u64, FfiCif>,
    ffi_ret_stub: u64,
    // KV store + callbacks
    kv_store: HashMap<String, Vec<u8>>,
    delegate_kv_str: HashMap<String, String>,
    delegate_kv_bytes: HashMap<String, Vec<u8>>,
    delegate_kv_dict: HashMap<String, u64>,
    user_defaults: HashMap<String, u64>,
    keychain: HashMap<String, Vec<u8>>,
    cmd_whitelist: Vec<String>,
    pending_callbacks: Vec<SsoPacket>,
    current_uin: String,
    current_guid: String,
    current_q36: String,
    guid_cstr_ptr: u64,
    q36_cstr_ptr: u64,
    storage_set_cb: u64,
    storage_get_cb: u64,
    storage_free_cb: u64,
    channel_cb: u64,
    cmd_list_cb: u64,
    ios_log_cb: u64,
    ios_cmd_whitelist_cb: u64,
    ios_update_guid_cb: u64,
    ios_update_q36_cb: u64,
    tls_keys: HashMap<u64, u64>,
    next_tls_key: u64,
    tlv_base: u64,
    tlv_size: u64,
    tlv_overflow: HashMap<u64, u64>,
    unimpl_logged: HashSet<String>,
    debug: bool,
    last_fault: Option<String>,
    rand_state: u64,
}

impl MacEmuCtx {
    fn intern_ext_class(&mut self, name: &str) -> u64 {
        if let Some(&h) = self.ext_class_by_name.get(name) {
            return h;
        }
        let h = self.next_ext_class;
        self.next_ext_class += 16;
        self.ext_classes.insert(h, name.to_string());
        self.ext_class_by_name.insert(name.to_string(), h);
        h
    }

    fn intern_singleton(&mut self, name: &str) -> u64 {
        if let Some(&h) = self.singletons.get(name) {
            return h;
        }
        let h = self.next_synth_obj;
        self.next_synth_obj += 16;
        self.synth_objs
            .insert(h, SyntheticObj::Singleton(name.to_string()));
        self.singletons.insert(name.to_string(), h);
        h
    }

    fn alloc_synth_owned(&mut self, obj: SyntheticObj) -> u64 {
        if let SyntheticObj::Singleton(ref name) = obj {
            return self.intern_singleton(name);
        }
        let permanent = matches!(obj, SyntheticObj::IosDelegate | SyntheticObj::Null);
        match &obj {
            SyntheticObj::Array(items) => {
                for &item in items {
                    self.objc_retain(item);
                }
            }
            SyntheticObj::Dict(map) => {
                for &val in map.values() {
                    self.objc_retain(val);
                }
            }
            _ => {}
        }
        let h = self.next_synth_obj;
        self.next_synth_obj += 16;
        self.synth_objs.insert(h, obj);
        if !permanent {
            self.obj_rc.insert(h, 1);
        }
        h
    }

    fn alloc_synth(&mut self, obj: SyntheticObj) -> u64 {
        let h = self.alloc_synth_owned(obj);
        self.objc_autorelease(h);
        h
    }

    fn track_internal_objc(&mut self, inst: u64) {
        if inst != 0 {
            self.obj_rc.insert(inst, 1);
        }
    }

    fn push_autorelease_pool(&mut self) -> u64 {
        self.autorelease_pools.push(Vec::new());
        self.autorelease_pools.len() as u64
    }

    fn pop_autorelease_pool(&mut self, token: u64) {
        if token == 0 {
            return;
        }
        let target_len = (token as usize).saturating_sub(1);
        while self.autorelease_pools.len() > target_len {
            if let Some(pool) = self.autorelease_pools.pop() {
                for h in pool.into_iter().rev() {
                    self.objc_release(h);
                }
            }
        }
    }

    fn objc_retain(&mut self, h: u64) {
        if h != 0
            && let Some(rc) = self.obj_rc.get_mut(&h)
        {
            *rc = rc.saturating_add(1);
        }
    }

    fn objc_autorelease(&mut self, h: u64) {
        if h != 0
            && self.obj_rc.contains_key(&h)
            && let Some(top) = self.autorelease_pools.last_mut()
        {
            top.push(h);
        }
    }

    fn objc_release(&mut self, h: u64) {
        if h == 0 {
            return;
        }
        let mut stack = vec![h];
        while let Some(cur) = stack.pop() {
            if cur == 0 {
                continue;
            }
            let Some(rc) = self.obj_rc.get_mut(&cur) else {
                continue;
            };
            if *rc > 1 {
                *rc -= 1;
                continue;
            }
            self.obj_rc.remove(&cur);
            if let Some(so) = self.synth_objs.remove(&cur) {
                self.invalidate_cstr_cache(cur);
                self.invalidate_data_cache(cur);
                match so {
                    SyntheticObj::Array(items) => stack.extend(items),
                    SyntheticObj::Dict(map) => stack.extend(map.into_values()),
                    _ => {}
                }
            } else if self.heap.size_of(cur).is_some() {
                self.pending_deallocs.push(cur);
            }
        }
    }

    fn invalidate_cstr_cache(&mut self, handle: u64) {
        if let Some(old_ptr) = self.cstr_cache.remove(&handle) {
            self.heap.free(old_ptr);
        }
    }

    fn invalidate_data_cache(&mut self, handle: u64) {
        if let Some(old_ptr) = self.data_cache.remove(&handle) {
            self.heap.free(old_ptr);
        }
    }

    fn read_objc_string(&self, uc: &UcArm64, handle: u64) -> Option<String> {
        if handle == 0 {
            return None;
        }
        if let Some(SyntheticObj::String(s)) = self.synth_objs.get(&handle) {
            return Some(s.clone());
        }
        if let Some(name) = self.ext_classes.get(&handle) {
            return Some(name.clone());
        }
        // Check if it's a Mach-O __cfstring constant NSString literal:
        // struct CFConstantString { void* isa; uint64_t flags; const char* data; uint64_t len; }
        let in_cfstring_sect = handle >= self.cfstring_range.0 && handle < self.cfstring_range.1;
        if (in_cfstring_sect || (handle >= self.image_base && handle < self.image_end))
            && (in_cfstring_sect || uc.read_u64(handle).ok() == Some(self.cfstring_class_addr))
        {
            let data_ptr = uc.read_u64(handle + 16).unwrap_or(0);
            let len = uc.read_u64(handle + 24).unwrap_or(0) as usize;
            if data_ptr != 0
                && len < 65536
                && let Ok(bytes) = uc.mem_read_vec(data_ptr, len)
            {
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            return Some(String::new());
        }
        None
    }

    fn read_objc_data(&self, _uc: &UcArm64, handle: u64) -> Option<Vec<u8>> {
        if handle == 0 {
            return None;
        }
        if let Some(SyntheticObj::Data(d)) = self.synth_objs.get(&handle) {
            return Some(d.clone());
        }
        None
    }

    fn lookup_internal_imp(&self, cls_va: u64, sel: &str, is_class_method: bool) -> Option<u64> {
        let mut cur = cls_va;
        for _ in 0..16 {
            let info = self.int_classes.get(&cur)?;
            let table = if is_class_method {
                &info.class_methods
            } else {
                &info.instance_methods
            };
            if let Some(&imp) = table.get(sel) {
                return Some(imp);
            }
            if info.superclass == 0 || info.superclass == cur {
                break;
            }
            cur = info.superclass;
        }
        None
    }
}

struct MachoSegment {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

fn extract_arm64_macho_slice(data: &[u8]) -> Result<&[u8]> {
    ensure!(data.len() >= 32, "Mach-O file too small");
    let magic_be = u32::from_be_bytes(data[0..4].try_into().unwrap());
    if magic_be == FAT_MAGIC_BE {
        let nfat = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
        for i in 0..nfat {
            let off = 8 + i * 20;
            let cputype = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
            let slice_off =
                u32::from_be_bytes(data[off + 8..off + 12].try_into().unwrap()) as usize;
            let slice_sz =
                u32::from_be_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
            if cputype == CPU_TYPE_ARM64 {
                return data
                    .get(slice_off..slice_off + slice_sz)
                    .context("ARM64 slice out of bounds");
            }
        }
        bail!("Universal Mach-O does not contain an arm64 slice");
    }
    if le_u32(data, 0)? == MH_MAGIC_64 && le_u32(data, 4)? == CPU_TYPE_ARM64 {
        return Ok(data);
    }
    bail!("Expected a macOS ARM64 (or Universal) Mach-O wrapper.node")
}

fn read_uleb(buf: &[u8], pos: &mut usize) -> u64 {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    val
}

fn read_sleb(buf: &[u8], pos: &mut usize) -> i64 {
    let mut val = 0i64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as i64) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if (b & 0x40) != 0 && shift < 64 {
                val |= -(1i64 << shift);
            }
            break;
        }
    }
    val
}

fn read_o3_cmd_list_arm64(uc: &UcArm64, ptr: u64) -> Vec<String> {
    if ptr == 0 {
        return Vec::new();
    }
    let count = uc.read_u16(ptr).unwrap_or(0) as usize;
    let mut out = Vec::with_capacity(count.min(500));
    for i in 0..count.min(500) {
        let s_ptr = uc.read_u64(ptr + 8 + (i as u64) * 8).unwrap_or(0);
        if s_ptr != 0
            && let Ok(s) = uc.read_cstr(s_ptr, 256)
            && !s.is_empty()
        {
            out.push(s);
        }
    }
    out
}

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_void};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use unicorn_engine::RegisterARM64;
use unicorn_engine::unicorn_const::{Arch, ControlType, HookType, Mode, Prot, uc_error};

use crate::pc::PcSignOutput;
use crate::pc::x86_emu::{
    GuestHeap, HostMmap, align_up, align_up_u64, le_i32, le_u32, le_u64, with_guest_buffers,
};
use crate::qsec::jni_impl::SsoPacket;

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

pub struct MacPcSigner {
    uc: Box<UcArm64>,
    ctx: Box<MacEmuCtx>,
    targets: MacSignTargets,
    initialized_for: Option<(String, String, String, String)>,
    sdk_initialized: bool,
}

unsafe impl Send for MacPcSigner {}

struct MachoSegment {
    name: String,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

impl MacPcSigner {
    pub fn load(wrapper_path: &Path, debug: bool) -> Result<Self> {
        let file_bytes = std::fs::read(wrapper_path)
            .with_context(|| format!("Read macOS wrapper.node {}", wrapper_path.display()))?;
        let slice = extract_arm64_macho_slice(&file_bytes)?;
        ensure!(
            slice.len() >= 32 && le_u32(slice, 0)? == MH_MAGIC_64,
            "Invalid Mach-O 64 ARM64 slice"
        );
        let ncmds = le_u32(slice, 16)? as usize;

        let mut segments: Vec<MachoSegment> = Vec::new();
        let mut dyld_info: Option<[u32; 10]> = None;
        let mut symtab_cmd: Option<(u32, u32, u32, u32)> = None;
        let mut text_sect: Option<(u64, u64)> = None;
        let mut mod_init_sect: Option<(u64, u64)> = None;
        let mut objc_classlist_sect: Option<(u64, u64)> = None;
        let mut tlv_start: Option<u64> = None;
        let mut tlv_end: Option<u64> = None;
        let mut tlv_data_sects: Vec<(u64, u64)> = Vec::new();
        let mut max_va = 0u64;

        let mut pos = 32usize;
        for _ in 0..ncmds {
            let cmd = le_u32(slice, pos)?;
            let cmdsize = le_u32(slice, pos + 4)? as usize;
            if cmd == LC_SEGMENT_64 {
                let name = String::from_utf8_lossy(&slice[pos + 8..pos + 24])
                    .trim_end_matches('\0')
                    .to_string();
                let vmaddr = le_u64(slice, pos + 24)?;
                let vmsize = le_u64(slice, pos + 32)?;
                let fileoff = le_u64(slice, pos + 40)?;
                let filesize = le_u64(slice, pos + 48)?;
                let nsects = le_u32(slice, pos + 64)? as usize;
                if name != "__PAGEZERO" {
                    max_va = max_va.max(align_up_u64(vmaddr + vmsize, 0x4000));
                }
                for si in 0..nsects {
                    let so = pos + 72 + si * 80;
                    let sname = String::from_utf8_lossy(&slice[so..so + 16])
                        .trim_end_matches('\0')
                        .to_string();
                    let saddr = le_u64(slice, so + 32)?;
                    let ssize = le_u64(slice, so + 40)?;
                    let sflags = le_u32(slice, so + 64)?;
                    let stype = sflags & 0xff;
                    if (stype == 0x11 || stype == 0x12) && ssize > 0 {
                        tlv_start = Some(tlv_start.map_or(saddr, |v| v.min(saddr)));
                        tlv_end = Some(tlv_end.map_or(saddr + ssize, |v| v.max(saddr + ssize)));
                        if stype == 0x11 {
                            tlv_data_sects.push((saddr, ssize));
                        }
                    }
                    match sname.as_str() {
                        "__text" => text_sect = Some((saddr, ssize)),
                        "__mod_init_func" => mod_init_sect = Some((saddr, ssize)),
                        "__objc_classlist" => objc_classlist_sect = Some((saddr, ssize)),
                        _ => {}
                    }
                }
                segments.push(MachoSegment {
                    name,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                });
            } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
                let mut vals = [0u32; 10];
                for (i, v) in vals.iter_mut().enumerate() {
                    *v = le_u32(slice, pos + 8 + i * 4)?;
                }
                dyld_info = Some(vals);
            } else if cmd == 0x2 {
                // LC_SYMTAB
                symtab_cmd = Some((
                    le_u32(slice, pos + 8)?,
                    le_u32(slice, pos + 12)?,
                    le_u32(slice, pos + 16)?,
                    le_u32(slice, pos + 20)?,
                ));
            }
            pos += cmdsize;
        }

        let image_size = align_up(max_va as usize, 0x4000);
        let mut image_mem = HostMmap::new(image_size)?;
        let img = image_mem.as_mut_slice();
        for seg in &segments {
            if seg.filesize == 0 || seg.name == "__PAGEZERO" {
                continue;
            }
            let src = seg.fileoff as usize;
            let len = (seg.filesize as usize)
                .min(slice.len().saturating_sub(src))
                .min(img.len().saturating_sub(seg.vmaddr as usize));
            let dst = seg.vmaddr as usize;
            img[dst..dst + len].copy_from_slice(&slice[src..src + len]);
        }

        let (t_va, t_sz) = text_sect.context("Missing __TEXT.__text in macOS wrapper.node")?;
        let mut targets = discover_macos_arm64_targets(img, t_va, t_sz)?;
        if let Some((symoff, nsyms, stroff, strsize)) = symtab_cmd {
            let sym_map = extract_libseco3_macho_symbols(slice, symoff, nsyms, stroff, strsize);
            if let Some(&va) = sym_map.get("_libsecO3Sign") {
                targets.sign_va = va;
            }
            if let Some(&va) = sym_map.get("_libsecO3SetPersistentProxy") {
                targets.reg_storage_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3Init") {
                targets.fekit_init_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3UpdateInfo") {
                targets.update_info_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3UpdateSecurityCmdList") {
                targets.update_cmd_list_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3SetChannelProxy") {
                targets.set_channel_proxy_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3IsLogin") {
                targets.is_login_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3GetSecurityCmdList") {
                targets.get_cmd_list_va = Some(va);
            }
            if let Some(&va) = sym_map.get("_libsecO3OnReceive") {
                targets.on_receive_va = Some(va);
            }
        }
        if debug {
            log::debug!(
                target: "pc::macos",
                "discovered targets: sign={:#x} init={:?} reg_storage={:?} update_cmd={:?} set_chan={:?} is_login={:?} get_cmd={:?} on_recv={:?}",
                targets.sign_va,
                targets.fekit_init_va,
                targets.reg_storage_va,
                targets.update_cmd_list_va,
                targets.set_channel_proxy_va,
                targets.is_login_va,
                targets.get_cmd_list_va,
                targets.on_receive_va
            );
        }

        let mut uc = Box::new(UcArm64::new()?);
        let prot_rw = Prot::READ.0 | Prot::WRITE.0;
        let prot_all = Prot::ALL.0;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, prot_rw)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, prot_rw)?;
        uc.mem_map(STUB_BASE, STUB_SIZE, prot_all)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, prot_rw)?;
        uc.mem_map(RET_ADDR, 0x4000, prot_all)?;
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE, prot_rw)?;
        uc.write_u32(RET_ADDR, ARM64_NOP)?;
        uc.reg_write(reg64::TPIDR_EL0, TLS_BASE)?;

        let stack_guard_addr = SCRATCH_BASE + 0x100;
        uc.write_u64(stack_guard_addr, 0x59a3_7c1d_4e8b_0200)?;
        let errno_addr = SCRATCH_BASE + 0x110;
        uc.write_u32(errno_addr, 0)?;
        let environ_addr = SCRATCH_BASE + 0x120;
        uc.write_u64(environ_addr, SCRATCH_BASE + 0x128)?;
        uc.write_u64(SCRATCH_BASE + 0x128, 0)?;
        let exec_path_addr = SCRATCH_BASE + 0x180;
        let _ = uc.mem_write(exec_path_addr, b"./wrapper.node\0");
        let dummy_data_base = SCRATCH_BASE + 0x200;
        let mut next_dummy_data = dummy_data_base;

        let mut stubs = Arm64StubTable::new();
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;
        let ffi_ret_stub = stubs.intern(&uc, "__reqsign_ffi_ret")?;

        // Populate libffi ffi_type_* structs in SCRATCH_BASE
        let mut ffi_types: HashMap<u64, FfiTypeDesc> = HashMap::new();
        let mut ffi_type_addrs: HashMap<&'static str, u64> = HashMap::new();
        let ffi_specs: &[(&'static str, usize, u16, u16, bool, bool)] = &[
            ("_ffi_type_void", 0, 1, 0, false, false),
            ("_ffi_type_uint8", 1, 1, 5, false, false),
            ("_ffi_type_sint8", 1, 1, 6, false, true),
            ("_ffi_type_uint16", 2, 2, 7, false, false),
            ("_ffi_type_sint16", 2, 2, 8, false, true),
            ("_ffi_type_uint32", 4, 4, 9, false, false),
            ("_ffi_type_sint32", 4, 4, 10, false, true),
            ("_ffi_type_uint64", 8, 8, 11, false, false),
            ("_ffi_type_sint64", 8, 8, 12, false, true),
            ("_ffi_type_float", 4, 4, 2, true, false),
            ("_ffi_type_double", 8, 8, 3, true, false),
            ("_ffi_type_pointer", 8, 8, 14, false, false),
        ];
        for &(name, sz, align, ty, is_float, is_signed) in ffi_specs {
            let addr = next_dummy_data;
            next_dummy_data += 32;
            let mut raw = [0u8; 24];
            raw[0..8].copy_from_slice(&(sz as u64).to_le_bytes());
            raw[8..10].copy_from_slice(&align.to_le_bytes());
            raw[10..12].copy_from_slice(&ty.to_le_bytes());
            uc.mem_write(addr, &raw)?;
            ffi_type_addrs.insert(name, addr);
            ffi_types.insert(
                addr,
                FfiTypeDesc {
                    size: sz,
                    is_float,
                    is_signed,
                },
            );
        }

        let mut ext_classes: HashMap<u64, String> = HashMap::new();
        let mut ext_class_by_name: HashMap<String, u64> = HashMap::new();
        let mut next_ext_class = OBJC_CLASS_BASE;
        let mut intern_ext = |name: &str| -> u64 {
            if let Some(&h) = ext_class_by_name.get(name) {
                return h;
            }
            let h = next_ext_class;
            next_ext_class += 16;
            ext_classes.insert(h, name.to_string());
            ext_class_by_name.insert(name.to_string(), h);
            h
        };
        let cfstring_class_addr = intern_ext("NSConstantString");

        // Apply Mach-O dyld rebase + bind + weak_bind + lazy_bind directly into `img`
        let seg_vms: Vec<u64> = segments.iter().map(|s| s.vmaddr).collect();
        if let Some(info) = dyld_info {
            let [
                rebase_off,
                rebase_sz,
                bind_off,
                bind_sz,
                weak_off,
                weak_sz,
                lazy_off,
                lazy_sz,
                _,
                _,
            ] = info;
            apply_dyld_rebase(
                slice,
                rebase_off as usize,
                rebase_sz as usize,
                &seg_vms,
                img,
            )?;

            let mut resolve_bind = |sym: &str| -> Result<u64> {
                if let Some(&addr) = ffi_type_addrs.get(sym) {
                    return Ok(addr);
                }
                if let Some(cls) = sym
                    .strip_prefix("_OBJC_CLASS_$_")
                    .or_else(|| sym.strip_prefix("_OBJC_METACLASS_$_"))
                {
                    return Ok(intern_ext(cls));
                }
                match sym {
                    "___CFConstantStringClassReference" => Ok(cfstring_class_addr),
                    "___stack_chk_guard" => Ok(stack_guard_addr),
                    "__NSConcreteGlobalBlock" | "__NSConcreteStackBlock" => {
                        let a = next_dummy_data;
                        next_dummy_data += 16;
                        Ok(a)
                    }
                    "___stderrp"
                    | "___stdoutp"
                    | "___stdinp"
                    | "_kCFAllocatorDefault"
                    | "_kCFBooleanTrue"
                    | "_kCFBooleanFalse"
                    | "_kCFTypeDictionaryKeyCallBacks"
                    | "_kCFTypeDictionaryValueCallBacks" => {
                        let a = next_dummy_data;
                        next_dummy_data += 16;
                        Ok(a)
                    }
                    _ if sym.starts_with("_kSec")
                        || sym.starts_with("_NS") && sym.ends_with("Notification") =>
                    {
                        Ok(intern_ext(sym))
                    }
                    _ => stubs.intern(&uc, sym),
                }
            };

            apply_dyld_bind(
                slice,
                bind_off as usize,
                bind_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
            apply_dyld_bind(
                slice,
                weak_off as usize,
                weak_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
            apply_dyld_bind(
                slice,
                lazy_off as usize,
                lazy_sz as usize,
                &seg_vms,
                img,
                &mut resolve_bind,
            )?;
        }

        // Parse internal __objc_classlist AFTER rebase & bind so pointers & selectors are relocated!
        let mut int_classes: HashMap<u64, ObjcClassInfo> = HashMap::new();
        let mut int_class_by_name: HashMap<String, u64> = HashMap::new();
        if let Some((cl_va, cl_sz)) = objc_classlist_sect {
            parse_internal_objc_classes(
                img,
                cl_va as usize,
                cl_sz as usize,
                IMAGE_BASE,
                &mut int_classes,
                &mut int_class_by_name,
            )?;
        }
        if debug {
            log::debug!(target: "pc::macos", "parsed {} internal ObjC classes",
                int_classes.len()
            );
        }

        // Collect FEKit-range __mod_init_func entries (within +/- 0x400000 of sign_va)
        let mut fekit_inits = Vec::new();
        if let Some((mi_va, mi_sz)) = mod_init_sect {
            let start = mi_va as usize;
            let count = (mi_sz as usize) / 8;
            for i in 0..count {
                let fn_ptr = le_u64(img, start + i * 8)?;
                let rel = fn_ptr.saturating_sub(IMAGE_BASE);
                if rel.abs_diff(targets.sign_va) < 0x40_0000 {
                    fekit_inits.push(fn_ptr);
                }
            }
        }
        if debug {
            log::debug!(target: "pc::macos", "found {} FEKit __mod_init_func initializers",
                fekit_inits.len()
            );
        }

        uc.mem_map_host(IMAGE_BASE, image_mem, prot_all)?;

        let mut heap = GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64);
        let (tlv_base, tlv_size) = if let (Some(ts), Some(te)) = (tlv_start, tlv_end)
            && te > ts
        {
            let size = (te - ts) as usize;
            let base = heap
                .alloc(size.max(64), 16)
                .context("Out of guest heap for Mac TLV block")?;
            uc.mem_write(base, &vec![0u8; size])?;
            for (saddr, ssize) in &tlv_data_sects {
                let data = uc.mem_read_vec(IMAGE_BASE + *saddr, *ssize as usize)?;
                uc.mem_write(base + (*saddr - ts), &data)?;
            }
            (base, size as u64)
        } else {
            (0, 0)
        };

        let uc_ptr: *const UcArm64 = &*uc;
        let mut ctx = Box::new(MacEmuCtx {
            uc: uc_ptr,
            heap,
            stubs,
            image_base: IMAGE_BASE,
            image_end: IMAGE_BASE + image_size as u64,
            cfstring_class_addr,
            cfstring_range: (0, 0),
            intobj_range: (0, 0),
            arrayobj_range: (0, 0),
            dictobj_range: (0, 0),
            profile: DarwinProfile::macos_near_wrapper(wrapper_path),
            errno_addr,
            environ_addr,
            exec_path_addr,
            ext_classes,
            ext_class_by_name,
            next_ext_class,
            int_classes,
            int_class_by_name,
            synth_objs: HashMap::new(),
            next_synth_obj: OBJC_OBJ_BASE,
            singletons: HashMap::new(),
            obj_rc: HashMap::new(),
            autorelease_pools: Vec::new(),
            pending_deallocs: Vec::new(),
            cstr_cache: HashMap::new(),
            data_cache: HashMap::new(),
            ffi_types,
            ffi_cifs: HashMap::new(),
            ffi_ret_stub,
            kv_store: HashMap::new(),
            delegate_kv_str: HashMap::new(),
            delegate_kv_bytes: HashMap::new(),
            delegate_kv_dict: HashMap::new(),
            user_defaults: HashMap::new(),
            keychain: HashMap::new(),
            cmd_whitelist: Vec::new(),
            pending_callbacks: Vec::new(),
            current_uin: String::new(),
            current_guid: String::new(),
            current_q36: String::new(),
            guid_cstr_ptr: 0,
            q36_cstr_ptr: 0,
            storage_set_cb,
            storage_get_cb,
            storage_free_cb,
            channel_cb,
            cmd_list_cb,
            ios_log_cb: 0,
            ios_cmd_whitelist_cb: 0,
            ios_update_guid_cb: 0,
            ios_update_q36_cb: 0,
            tls_keys: HashMap::new(),
            next_tls_key: 1,
            tlv_base,
            tlv_size,
            tlv_overflow: HashMap::new(),
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: fastrand::u64(1..=u64::MAX),
        });

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut MacEmuCtx).cast();
        uc.add_intr_hook(mac_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(mac_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            targets,
            initialized_for: None,
            sdk_initialized: false,
        };

        // Run FEKit __mod_init_func C++ static constructors
        for fn_ptr in fekit_inits {
            let _ = signer.call_arm64(fn_ptr, &[]);
        }

        Ok(signer)
    }

    pub fn ensure_init(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<()> {
        let key = (
            qua.to_string(),
            uin.to_string(),
            guid.to_string(),
            q36.to_string(),
        );
        if self.initialized_for.as_ref() == Some(&key) {
            return Ok(());
        }
        self.initialized_for = None;
        self.ctx.profile.apply_macos_qua(qua);
        self.ctx.current_uin = uin.to_string();
        self.ctx.current_guid = guid.to_string();
        self.ctx.current_q36 = q36.to_string();

        let first_init = !self.sdk_initialized;
        if first_init {
            if let Some(reg_storage) = self.targets.reg_storage_va {
                let s = self.ctx.storage_set_cb;
                let g = self.ctx.storage_get_cb;
                let f = self.ctx.storage_free_cb;
                self.call_arm64(IMAGE_BASE + reg_storage, &[s, g, f])?;
            }
            if let Some(set_chan) = self.targets.set_channel_proxy_va {
                let cb = self.ctx.channel_cb;
                self.call_arm64(IMAGE_BASE + set_chan, &[cb])?;
            }
        }
        let ctx_fn = if first_init {
            self.targets.fekit_init_va
        } else {
            self.targets.update_info_va.or(self.targets.fekit_init_va)
        };
        if let Some(fn_va) = ctx_fn {
            let args = ["", q36, qua, uin, guid];
            let sizes = [
                40,
                1,
                q36.len() + 1,
                qua.len() + 1,
                uin.len() + 1,
                guid.len() + 1,
            ];
            let init_res = self.with_guest_buffers(sizes, |signer, [arg_struct, strings @ ..]| {
                for (index, (value, addr)) in args.into_iter().zip(strings).enumerate() {
                    signer.write_cstr(addr, value)?;
                    signer.uc.write_u64(arg_struct + index as u64 * 8, addr)?;
                }
                signer.call_arm64(IMAGE_BASE + fn_va, &[arg_struct])
            });
            if self.ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "{} -> {init_res:?}",
                    if first_init { "fekit_init" } else { "fekit_update_info" }
                );
            }
            init_res?;
        }
        self.sdk_initialized = true;
        if first_init && let Some(update_cmd) = self.targets.update_cmd_list_va {
            let cb = self.ctx.cmd_list_cb;
            let _ = self.call_arm64(IMAGE_BASE + update_cmd, &[cb]);
        }
        if let Some(is_login) = self.targets.is_login_va {
            let logged_in = !uin.is_empty() && uin != "0";
            let login_uin = if logged_in { uin } else { "" };
            self.with_guest_buffers([login_uin.len() + 1], |signer, [s_uin]| {
                signer.write_cstr(s_uin, login_uin)?;
                signer.call_arm64(IMAGE_BASE + is_login, &[u64::from(logged_in), s_uin])
            })?;
        }
        self.initialized_for = Some(key);
        Ok(())
    }

    fn drain_pending_deallocs(&mut self) {
        let mut budget = 4096usize;
        while budget > 0
            && let Some(inst) = self.ctx.pending_deallocs.pop()
        {
            budget -= 1;
            if let Ok(isa) = self.uc.read_u64(inst)
                && self.ctx.int_classes.contains_key(&isa)
            {
                if let Some(imp) = self.ctx.lookup_internal_imp(isa, "dealloc", false) {
                    let _ = self.call_arm64(imp, &[inst, 0]);
                }
                let mut cur = isa;
                for _ in 0..16 {
                    let Some((dtor, sup)) = self.ctx.int_classes.get(&cur).map(|info| {
                        (
                            info.instance_methods.get(".cxx_destruct").copied(),
                            info.superclass,
                        )
                    }) else {
                        break;
                    };
                    if let Some(imp) = dtor {
                        let _ = self.call_arm64(imp, &[inst, 0]);
                    }
                    if sup == 0 || sup == cur {
                        break;
                    }
                    cur = sup;
                }
            }
            self.ctx.heap.free(inst);
        }
    }

    pub fn sign(&mut self, req: &super::PcSignRequest<'_>) -> Result<PcSignOutput> {
        self.ensure_init(req.qua, req.uin, req.guid, req.q36)?;

        let (rc, raw) = self.with_guest_buffers(
            [req.cmd.len() + 1, req.body.len().max(16), 0x300],
            |signer, [cmd_ptr, src_ptr, out_ptr]| {
                signer.write_cstr(cmd_ptr, req.cmd)?;
                signer.uc.mem_write(src_ptr, req.body)?;
                signer.uc.mem_write(out_ptr, &[0u8; 0x300])?;
                let rc = signer.call_with_autorelease_pool(
                    IMAGE_BASE + signer.targets.sign_va,
                    &[
                        cmd_ptr,
                        src_ptr,
                        req.body.len() as u64,
                        req.seq as u32 as u64,
                        out_ptr,
                    ],
                )?;
                Ok((rc, signer.uc.mem_read_vec(out_ptr, 0x300)?))
            },
        )?;
        if self.ctx.debug {
            log::debug!(
                target: "pc::macos",
                "heap after sign({}): live={} ({}B) cursor={}B free_blocks={} synth={} cstr_cache={} data_cache={}",
                req.cmd,
                self.ctx.heap.live_allocs(),
                self.ctx.heap.live_bytes(),
                self.ctx.heap.used_cursor(),
                self.ctx.heap.free_blocks(),
                self.ctx.synth_objs.len(),
                self.ctx.cstr_cache.len(),
                self.ctx.data_cache.len(),
            );
        }

        if (rc as u32) != 0 {
            bail!(
                "macOS wrapper.node sign returned error {} (tok={}B extra={}B sign={}B)",
                rc as i32,
                raw[0x0ff],
                raw[0x1ff],
                raw[0x2ff]
            );
        }

        let token_len = raw[0x0ff] as usize;
        let extra_len = raw[0x1ff] as usize;
        let sign_len = raw[0x2ff] as usize;
        Ok(PcSignOutput {
            sec_token: raw[0x000..token_len.min(0xff)].to_vec(),
            sec_extra: raw[0x100..0x100 + extra_len.min(0xff)].to_vec(),
            sec_sign: raw[0x200..0x200 + sign_len.min(0xff)].to_vec(),
        })
    }

    pub fn drain_packets(&mut self) -> Vec<SsoPacket> {
        std::mem::take(&mut self.ctx.pending_callbacks)
    }

    pub fn submit(&mut self, cmd: &str, data: &[u8], callback_id: i64) -> Result<()> {
        let Some(on_recv) = self.targets.on_receive_va else {
            bail!("macOS wrapper.node does not expose libsecO3OnReceive");
        };
        self.with_guest_buffers(
            [cmd.len() + 1, data.len()],
            |signer, [cmd_ptr, data_ptr]| {
                signer.write_cstr(cmd_ptr, cmd)?;
                signer.uc.mem_write(data_ptr, data)?;
                signer.call_with_autorelease_pool(
                    IMAGE_BASE + on_recv,
                    &[cmd_ptr, data_ptr, data.len() as u64, 1, callback_id as u64],
                )
            },
        )?;
        Ok(())
    }

    pub fn cmd_whitelist(&mut self) -> Vec<String> {
        if !self.ctx.cmd_whitelist.is_empty() {
            return self.ctx.cmd_whitelist.clone();
        }
        if let Some(get_cmd) = self.targets.get_cmd_list_va
            && let Some(buf) = self.ctx.heap.alloc(0xfa8, 16)
        {
            let _ = self.uc.mem_write(buf, &[0u8; 0xfa8]);
            if self.call_arm64(IMAGE_BASE + get_cmd, &[buf]).is_ok() {
                let list = read_o3_cmd_list_arm64(&self.uc, buf);
                if !list.is_empty() {
                    self.ctx.cmd_whitelist = list;
                }
            }
            self.ctx.heap.free(buf);
        }
        self.ctx.cmd_whitelist.clone()
    }

    fn write_cstr(&self, addr: u64, value: &str) -> Result<()> {
        ensure!(
            !value.as_bytes().contains(&0),
            "Embedded NUL in Mac wrapper argument"
        );
        self.uc.mem_write(addr, value.as_bytes())?;
        self.uc.mem_write(addr + value.len() as u64, &[0])
    }

    fn with_guest_buffers<const N: usize, T>(
        &mut self,
        sizes: [usize; N],
        operation: impl FnOnce(&mut Self, [u64; N]) -> Result<T>,
    ) -> Result<T> {
        with_guest_buffers(self, |signer| &mut signer.ctx.heap, sizes, operation)
    }

    fn call_with_autorelease_pool(&mut self, target: u64, args: &[u64]) -> Result<u64> {
        let pool = self.ctx.push_autorelease_pool();
        let result = self.call_arm64(target, args);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        result
    }

    fn call_arm64(&mut self, target: u64, args: &[u64]) -> Result<u64> {
        self.ctx.last_fault = None;
        let arg_regs = [
            reg64::X0,
            reg64::X1,
            reg64::X2,
            reg64::X3,
            reg64::X4,
            reg64::X5,
            reg64::X6,
            reg64::X7,
        ];
        for (i, &r) in arg_regs.iter().enumerate() {
            self.uc.reg_write(r, args.get(i).copied().unwrap_or(0))?;
        }
        self.uc.reg_write(reg64::SP, STACK_TOP)?;
        self.uc.reg_write(reg64::FP, 0)?;
        self.uc.reg_write(reg64::LR, RET_ADDR)?;

        let res = self.uc.emu_start(target, RET_ADDR, 30_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "macOS ARM64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let pc = self.uc.reg_read(reg64::PC)?;
        if pc != RET_ADDR {
            bail!(
                "macOS ARM64 emu did not reach RET_ADDR (stopped at pc={pc:#x}, off={:#x}) | {}",
                pc.saturating_sub(IMAGE_BASE),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg64::X0)
    }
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

fn apply_dyld_rebase(
    slice: &[u8],
    off: usize,
    sz: usize,
    seg_vms: &[u64],
    img: &mut [u8],
) -> Result<()> {
    let mut p = off;
    let end = (off + sz).min(slice.len());
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut rtype = 0u8;

    let rebase_at = |img: &mut [u8], addr: u64, rtype: u8| {
        if rtype == 1 {
            let a = addr as usize;
            if a + 8 <= img.len() {
                let old = u64::from_le_bytes(img[a..a + 8].try_into().unwrap());
                let new = old.wrapping_add(IMAGE_BASE);
                img[a..a + 8].copy_from_slice(&new.to_le_bytes());
            }
        }
    };

    while p < end {
        let byte = slice[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => break, // REBASE_OPCODE_DONE
            0x10 => rtype = imm,
            0x20 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(slice, &mut p);
            }
            0x30 => seg_off = seg_off.wrapping_add(read_uleb(slice, &mut p)),
            0x40 => seg_off = seg_off.wrapping_add((imm as u64) * 8),
            0x50 => {
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..imm {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off += 8;
                }
            }
            0x60 => {
                let count = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..count {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off += 8;
                }
            }
            0x70 => {
                let skip = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                rebase_at(img, base + seg_off, rtype);
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0x80 => {
                let count = read_uleb(slice, &mut p);
                let skip = read_uleb(slice, &mut p);
                let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
                for _ in 0..count {
                    rebase_at(img, base + seg_off, rtype);
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn apply_dyld_bind<F>(
    slice: &[u8],
    off: usize,
    sz: usize,
    seg_vms: &[u64],
    img: &mut [u8],
    resolve: &mut F,
) -> Result<()>
where
    F: FnMut(&str) -> Result<u64>,
{
    let mut p = off;
    let end = (off + sz).min(slice.len());
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut addend = 0i64;
    let mut sym = String::new();

    let mut do_bind =
        |img: &mut [u8], seg_idx: usize, seg_off: u64, sym: &str, addend: i64| -> Result<()> {
            let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
            let addr = (base + seg_off) as usize;
            if addr + 8 <= img.len() && !sym.is_empty() {
                let val = resolve(sym)?.wrapping_add(addend as u64);
                img[addr..addr + 8].copy_from_slice(&val.to_le_bytes());
            }
            Ok(())
        };

    while p < end {
        let byte = slice[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => {}               // DONE (in lazy_bind there are multiple DONE markers)
            0x10 | 0x30 | 0x50 => {} // dylib ordinal / special / type
            0x20 => {
                let _ = read_uleb(slice, &mut p);
            }
            0x40 => {
                let nul = slice[p..end]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| p + i)
                    .unwrap_or(end);
                sym = String::from_utf8_lossy(&slice[p..nul]).into_owned();
                p = (nul + 1).min(end);
            }
            0x60 => addend = read_sleb(slice, &mut p),
            0x70 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(slice, &mut p);
            }
            0x80 => seg_off = seg_off.wrapping_add(read_uleb(slice, &mut p)),
            0x90 => {
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off += 8;
            }
            0xa0 => {
                let skip = read_uleb(slice, &mut p);
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0xb0 => {
                do_bind(img, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + (imm as u64) * 8);
            }
            0xc0 => {
                let count = read_uleb(slice, &mut p);
                let skip = read_uleb(slice, &mut p);
                for _ in 0..count {
                    do_bind(img, seg_idx, seg_off, &sym, addend)?;
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_img_cstr_rel(img: &[u8], va: u64, base: u64) -> String {
    let Some(off) = va.checked_sub(base) else {
        return String::new();
    };
    let off = off as usize;
    if off >= img.len() {
        return String::new();
    }
    let end = img[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(img.len());
    String::from_utf8_lossy(&img[off..end]).into_owned()
}

fn parse_method_list(
    img: &[u8],
    ml_va: u64,
    base: u64,
    out: &mut HashMap<String, u64>,
) -> Result<()> {
    if ml_va == 0 {
        return Ok(());
    }
    let Some(ml_off) = ml_va.checked_sub(base) else {
        return Ok(());
    };
    let ml_off = ml_off as usize;
    if ml_off + 8 > img.len() {
        return Ok(());
    }
    let entsize_flags = le_u32(img, ml_off)?;
    let count = le_u32(img, ml_off + 4)? as usize;
    let is_small = (entsize_flags & 0x8000_0000) != 0;
    let entsize = (entsize_flags & 0xffff) as usize;
    for i in 0..count {
        let e = ml_off + 8 + i * entsize;
        if e + entsize > img.len() {
            break;
        }
        if is_small {
            let name_rel = le_i32(img, e)? as i64;
            let imp_rel = le_i32(img, e + 8)? as i64;
            let sel_ref_off = (e as i64 + name_rel) as usize;
            let sel_va = if sel_ref_off + 8 <= img.len() {
                le_u64(img, sel_ref_off)?
            } else {
                0
            };
            let sel_name = read_img_cstr_rel(img, sel_va, base);
            let imp_va = base.wrapping_add(((e as i64) + 8 + imp_rel) as u64);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        } else {
            let name_va = le_u64(img, e)?;
            let imp_va = le_u64(img, e + 16)?;
            let sel_name = read_img_cstr_rel(img, name_va, base);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        }
    }
    Ok(())
}

fn parse_internal_objc_classes(
    img: &[u8],
    cl_off: usize,
    cl_sz: usize,
    base: u64,
    out: &mut HashMap<u64, ObjcClassInfo>,
    by_name: &mut HashMap<String, u64>,
) -> Result<()> {
    let count = cl_sz / 8;
    for i in 0..count {
        let cls_va = le_u64(img, cl_off + i * 8)?;
        let Some(cls_off) = cls_va.checked_sub(base) else {
            continue;
        };
        let cls_off = cls_off as usize;
        if cls_off + 40 > img.len() {
            continue;
        }
        let isa_va = le_u64(img, cls_off)?;
        let super_va = le_u64(img, cls_off + 8)?;
        let bits = le_u64(img, cls_off + 32)?;
        let ro_va = bits & !7;
        let Some(ro_off) = ro_va.checked_sub(base) else {
            continue;
        };
        let ro_off = ro_off as usize;
        if ro_off + 40 > img.len() {
            continue;
        }
        let instance_size = le_u32(img, ro_off + 8)? as usize;
        let name_va = le_u64(img, ro_off + 24)?;
        let inst_ml_va = le_u64(img, ro_off + 32)?;
        let name = read_img_cstr_rel(img, name_va, base);

        let mut instance_methods = HashMap::new();
        parse_method_list(img, inst_ml_va, base, &mut instance_methods)?;

        let mut class_methods = HashMap::new();
        if let Some(meta_off) = isa_va.checked_sub(base) {
            let meta_off = meta_off as usize;
            if meta_off + 40 <= img.len() {
                let m_ro_va = le_u64(img, meta_off + 32)? & !7;
                if let Some(m_ro_off) = m_ro_va.checked_sub(base) {
                    let m_ro_off = m_ro_off as usize;
                    if m_ro_off + 40 <= img.len() {
                        let cls_ml_va = le_u64(img, m_ro_off + 32)?;
                        parse_method_list(img, cls_ml_va, base, &mut class_methods)?;
                    }
                }
            }
        }

        by_name.insert(name.clone(), cls_va);
        out.insert(
            cls_va,
            ObjcClassInfo {
                name,
                superclass: super_va,
                instance_size,
                instance_methods,
                class_methods,
            },
        );
    }
    Ok(())
}

fn discover_macos_arm64_targets(img: &[u8], text_va: u64, text_sz: u64) -> Result<MacSignTargets> {
    let needle = b"MSFSign failed";
    let str_va = img
        .windows(needle.len())
        .position(|w| w == needle)
        .context("Could not find 'MSFSign failed' in macOS wrapper.node")? as u64;
    let str_page = str_va & !0xfff;
    let str_off = (str_va & 0xfff) as u32;

    let t_start = text_va as usize;
    let t_end = ((text_va + text_sz) as usize).min(img.len());
    let mut xref_va = None;
    for pos in (t_start..t_end.saturating_sub(8)).step_by(4) {
        let insn = le_u32(img, pos)?;
        if (insn & 0x9f00_0000) == 0x9000_0000 {
            let immlo = ((insn >> 29) & 0x3) as i64;
            let immhi = ((insn >> 5) & 0x7_ffff) as i64;
            let mut imm = (immhi << 2) | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            let pc_page = (pos as u64) & !0xfff;
            if pc_page.wrapping_add((imm << 12) as u64) == str_page {
                let rd = insn & 0x1f;
                for k in 1..5 {
                    let ni = le_u32(img, pos + k * 4)?;
                    if (ni & 0xffc0_0000) == 0x9100_0000 {
                        let rn = (ni >> 5) & 0x1f;
                        let imm12 = (ni >> 10) & 0xfff;
                        if rn == rd && imm12 == str_off {
                            xref_va = Some(pos as u64);
                            break;
                        }
                    }
                }
                if xref_va.is_some() {
                    break;
                }
            }
        }
    }
    let xref = xref_va.context("Could not find ARM64 XREF to 'MSFSign failed'")?;

    // Look backwards from xref for `sub w2, w8, w1` (0x4b010102) followed by `bl sign_va`
    let scan_start = xref.saturating_sub(0x80) as usize;
    let mut sign_va = None;
    let mut sign_call_site = None;
    for pos in (scan_start..xref as usize).step_by(4) {
        if le_u32(img, pos)? == 0x4b01_0102 {
            for k in 1..6 {
                let p = pos + k * 4;
                let insn = le_u32(img, p)?;
                if (insn & 0xfc00_0000) == 0x9400_0000 {
                    let mut imm26 = (insn & 0x03ff_ffff) as i64;
                    if (imm26 & (1 << 25)) != 0 {
                        imm26 -= 1 << 26;
                    }
                    sign_va = Some((p as u64).wrapping_add((imm26 << 2) as u64));
                    sign_call_site = Some(p as u64);
                    break;
                }
            }
            if sign_va.is_some() {
                break;
            }
        }
    }
    let sign_va = sign_va.context("Could not locate macOS ARM64 sign() call site")?;
    let sign_call_site = sign_call_site.unwrap();

    // Scan backwards from sign_call_site for the 3 init BLs in the same FEKit region
    let init_scan_start = sign_call_site.saturating_sub(0x80) as usize;
    let mut fekit_bls = Vec::new();
    for pos in (init_scan_start..sign_call_site as usize).step_by(4) {
        let insn = le_u32(img, pos)?;
        if (insn & 0xfc00_0000) == 0x9400_0000 {
            let mut imm26 = (insn & 0x03ff_ffff) as i64;
            if (imm26 & (1 << 25)) != 0 {
                imm26 -= 1 << 26;
            }
            let tgt = (pos as u64).wrapping_add((imm26 << 2) as u64);
            if tgt.abs_diff(sign_va) < 0x40000 && tgt != sign_va {
                fekit_bls.push(tgt);
            }
        }
    }
    let (reg_storage_va, fekit_init_va, update_cmd_list_va) = if fekit_bls.len() >= 3 {
        let n = fekit_bls.len();
        (
            Some(fekit_bls[n - 3]),
            Some(fekit_bls[n - 2]),
            Some(fekit_bls[n - 1]),
        )
    } else {
        (None, None, None)
    };

    Ok(MacSignTargets {
        sign_va,
        reg_storage_va,
        fekit_init_va,
        update_info_va: None,
        update_cmd_list_va,
        set_channel_proxy_va: None,
        is_login_va: None,
        get_cmd_list_va: None,
        on_receive_va: None,
    })
}

fn extract_libseco3_macho_symbols(
    slice: &[u8],
    symoff: u32,
    nsyms: u32,
    stroff: u32,
    strsize: u32,
) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let sym_base = symoff as usize;
    let str_base = stroff as usize;
    let str_end = str_base.saturating_add(strsize as usize).min(slice.len());
    for i in 0..nsyms as usize {
        let off = sym_base + i * 16;
        if off + 16 > slice.len() {
            break;
        }
        let Ok(n_strx) = le_u32(slice, off) else {
            break;
        };
        let n_type = slice[off + 4];
        let Ok(n_value) = le_u64(slice, off + 8) else {
            break;
        };
        // N_SECT (0x0e) defined symbol with non-zero address
        if (n_type & 0x0e) != 0x0e || n_value == 0 {
            continue;
        }
        let s_start = str_base.saturating_add(n_strx as usize);
        if s_start >= str_end {
            continue;
        }
        let tail = &slice[s_start..str_end];
        if !tail.starts_with(b"_libsecO3") {
            continue;
        }
        let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        if let Ok(name) = std::str::from_utf8(&tail[..len]) {
            out.insert(name.to_string(), n_value);
        }
    }
    out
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

fn keychain_query_key(ctx: &MacEmuCtx, uc: &UcArm64, dict_handle: u64) -> String {
    let Some(SyntheticObj::Dict(map)) = ctx.synth_objs.get(&dict_handle) else {
        return "default".to_string();
    };
    let pick = |names: &[&str]| -> String {
        for &n in names {
            if let Some(&vh) = map.get(n)
                && let Some(s) = ctx.read_objc_string(uc, vh)
                && !s.is_empty()
            {
                return s;
            }
        }
        String::new()
    };
    let cls = pick(&["_kSecClass", "class"]);
    let svc = pick(&["_kSecAttrService", "svce"]);
    let acct = pick(&["_kSecAttrAccount", "acct"]);
    let generic = pick(&["_kSecAttrGeneric", "gena"]);
    format!("{cls}|{svc}|{acct}|{generic}")
}

fn keychain_extract_data(ctx: &MacEmuCtx, uc: &UcArm64, dict_handle: u64) -> Option<Vec<u8>> {
    let SyntheticObj::Dict(map) = ctx.synth_objs.get(&dict_handle)? else {
        return None;
    };
    for &k in &["_kSecValueData", "v_Data"] {
        if let Some(&vh) = map.get(k) {
            if let Some(bytes) = ctx.read_objc_data(uc, vh) {
                return Some(bytes);
            }
            if let Some(s) = ctx.read_objc_string(uc, vh) {
                return Some(s.into_bytes());
            }
        }
    }
    None
}

extern "C" fn mac_mem_invalid_hook(
    _uc: UcHandle,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool {
    let ctx = unsafe { &mut *(user_data as *mut MacEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    let pc = uc.reg_read(reg64::PC).unwrap_or(0);
    let lr = uc.reg_read(reg64::LR).unwrap_or(0);
    let msg = format!(
        "MEM_INVALID access={access} addr={address:#x} size={size} val={value:#x} pc={pc:#x} (off={:#x}) lr={lr:#x} (off={:#x})",
        pc.saturating_sub(ctx.image_base),
        lr.saturating_sub(ctx.image_base)
    );
    if ctx.debug {
        log::debug!(target: "pc::macos", "{msg}");
    }
    ctx.last_fault = Some(msg);
    false
}

extern "C" fn mac_intr_hook(_uc: UcHandle, _intno: u32, user_data: *mut c_void) {
    let ctx = unsafe { &mut *(user_data as *mut MacEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    // In Unicorn ARM64, PC after SVC points to the instruction AFTER svc (i.e. stub + 4 = `ret`)
    let pc = uc.reg_read(reg64::PC).unwrap_or(0);
    let Some(name_str) = ctx.stubs.name_for_pc(pc) else {
        ctx.last_fault = Some(format!("SVC outside stub table at pc={pc:#x}"));
        uc.emu_stop();
        return;
    };
    let name = name_str.to_string();

    let a = [
        uc.reg_read(reg64::X0).unwrap_or(0),
        uc.reg_read(reg64::X1).unwrap_or(0),
        uc.reg_read(reg64::X2).unwrap_or(0),
        uc.reg_read(reg64::X3).unwrap_or(0),
        uc.reg_read(reg64::X4).unwrap_or(0),
        uc.reg_read(reg64::X5).unwrap_or(0),
        uc.reg_read(reg64::X6).unwrap_or(0),
        uc.reg_read(reg64::X7).unwrap_or(0),
    ];

    if name == "___chkstk_darwin" {
        // Apple stack probe helper MUST preserve all argument registers (including X0)!
        return;
    }

    let mut tail_call: Option<u64> = None;
    let ret = dispatch_mac_stub(ctx, uc, &name, a, &mut tail_call);
    if let Some(target) = tail_call {
        let _ = uc.reg_write(reg64::PC, target);
    } else {
        let _ = uc.reg_write(reg64::X0, ret);
    }
}

fn dispatch_mac_stub(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    name: &str,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    match name {
        // --- Our FEKit bridge callbacks (libsecO3 official ABI) ---
        "__reqsign_storage_set" => {
            // void SecurityPersistentSetValue(const char* key, const char* value)
            if a[0] != 0 && a[1] != 0 {
                let key = uc.read_cstr(a[0], 512).unwrap_or_default();
                let val = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
                if ctx.debug {
                    log::debug!(target: "pc::macos", "storage_set({key:?}, {}B)", val.len());
                }
                if !key.is_empty() {
                    ctx.kv_store.insert(key, val.into_bytes());
                }
            }
            0
        }
        "__reqsign_storage_get" => {
            // char* SecurityPersistentGetValue(const char* key) -> heap C-string or NULL
            if a[0] == 0 {
                return 0;
            }
            let key = uc.read_cstr(a[0], 512).unwrap_or_default();
            let hit = ctx.kv_store.get(&key).cloned();
            if ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "storage_get({key:?}) -> {}B",
                    hit.as_ref().map_or(0, Vec::len)
                );
            }
            if let Some(val) = hit
                && let Some(buf) = ctx.heap.alloc(val.len() + 1, 8)
            {
                let _ = uc.mem_write(buf, &val);
                let _ = uc.mem_write(buf + val.len() as u64, &[0]);
                return buf;
            }
            0
        }
        "__reqsign_storage_free" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "__reqsign_channel_send" => {
            // void SecurityChannelProxy(const char* cmd, const uint8_t* data, uint32_t len, uint64_t callback_id)
            let cmd = uc.read_cstr(a[0], 256).unwrap_or_default();
            let len = (a[2] as u32 as usize).min(1024 * 1024);
            let data = if a[1] != 0 && len > 0 {
                uc.mem_read_vec(a[1], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            let callback_id = a[3] as i64;
            if ctx.debug {
                log::debug!(
                    target: "pc::macos",
                    "channel_send(cmd={cmd:?}, len={}, cb={callback_id})",
                    data.len()
                );
            }
            if !cmd.is_empty() {
                ctx.pending_callbacks.push(SsoPacket {
                    cmd,
                    body: crate::crypto::hex::encode_lower(&data),
                    callback_id,
                });
            }
            0
        }
        "__reqsign_cmd_list_notify" => {
            let list = read_o3_cmd_list_arm64(uc, a[0]);
            if ctx.debug {
                log::debug!(target: "pc::macos", "cmd_list_notify(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }
        "__reqsign_ios_log_handler" => {
            // void logHandler(const char* msg, const char* tag, int level)
            if ctx.debug {
                let msg = uc.read_cstr(a[0], 1024).unwrap_or_default();
                let tag = uc.read_cstr(a[1], 256).unwrap_or_default();
                let level = a[2] as i32;
                log::debug!(target: "ios", "{tag}[L{level}] {msg}");
            }
            0
        }
        "__reqsign_ios_cmd_whitelist_update" => {
            // void onCMDWhiteListUpdate(const char** cmds, size_t count)
            let count = (a[1] as usize).min(2048);
            let mut list = Vec::with_capacity(count);
            if a[0] != 0 && count > 0 {
                for i in 0..count {
                    let s_ptr = uc.read_u64(a[0] + (i as u64) * 8).unwrap_or(0);
                    if s_ptr != 0
                        && let Ok(s) = uc.read_cstr(s_ptr, 256)
                        && !s.is_empty()
                    {
                        list.push(s);
                    }
                }
            }
            if ctx.debug {
                log::debug!(target: "ios", "onCMDWhiteListUpdate(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }
        "__reqsign_ios_update_guid" => {
            // const char* updateGuid(void)
            if ctx.guid_cstr_ptr != 0 {
                ctx.heap.free(ctx.guid_cstr_ptr);
                ctx.guid_cstr_ptr = 0;
            }
            let bytes = ctx.current_guid.as_bytes();
            if let Some(p) = ctx.heap.alloc(bytes.len() + 1, 8) {
                let _ = uc.mem_write(p, bytes);
                let _ = uc.mem_write(p + bytes.len() as u64, &[0]);
                ctx.guid_cstr_ptr = p;
                p
            } else {
                0
            }
        }
        "__reqsign_ios_update_q36" => {
            // const char* updateQ36(void)
            if ctx.q36_cstr_ptr != 0 {
                ctx.heap.free(ctx.q36_cstr_ptr);
                ctx.q36_cstr_ptr = 0;
            }
            let bytes = ctx.current_q36.as_bytes();
            if let Some(p) = ctx.heap.alloc(bytes.len() + 1, 8) {
                let _ = uc.mem_write(p, bytes);
                let _ = uc.mem_write(p + bytes.len() as u64, &[0]);
                ctx.q36_cstr_ptr = p;
                p
            } else {
                0
            }
        }

        // --- libffi ---
        "_ffi_prep_cif" | "_ffi_prep_cif_var" => {
            // ffi_prep_cif(cif, abi, nargs, rtype, atypes)
            // ffi_prep_cif_var(cif, abi, nfixedargs, ntotalargs, rtype, atypes)
            let (cif, nfixed, nargs, rtype, atypes_ptr) = if name == "_ffi_prep_cif_var" {
                (a[0], a[2] as usize, a[3] as usize, a[4], a[5])
            } else {
                (a[0], a[2] as usize, a[2] as usize, a[3], a[4])
            };
            let mut atypes = Vec::with_capacity(nargs.min(32));
            for i in 0..nargs.min(32) {
                atypes.push(uc.read_u64(atypes_ptr + (i as u64) * 8).unwrap_or(0));
            }
            ctx.ffi_cifs.insert(
                cif,
                FfiCif {
                    nfixed: nfixed.min(32),
                    nargs: nargs.min(32),
                    rtype_addr: rtype,
                    atypes,
                },
            );
            0 // FFI_OK
        }
        "_ffi_call" => {
            // void ffi_call(ffi_cif *cif, void (*fn)(void), void *rvalue, void **avalue)
            let cif_addr = a[0];
            let target_fn = a[1];
            let rvalue = a[2];
            let avalue = a[3];
            let Some(cif) = ctx.ffi_cifs.get(&cif_addr).cloned() else {
                return 0;
            };
            if target_fn == 0 {
                return 0;
            }
            let rdesc = ctx
                .ffi_types
                .get(&cif.rtype_addr)
                .copied()
                .unwrap_or(FfiTypeDesc {
                    size: 8,
                    is_float: false,
                    is_signed: false,
                });
            let caller_lr = uc.reg_read(reg64::LR).unwrap_or(RET_ADDR);
            let orig_sp = uc.reg_read(reg64::SP).unwrap_or(STACK_TOP);

            // Collect integer & float args
            let mut int_args: Vec<u64> = Vec::new();
            let mut fp_args: Vec<u64> = Vec::new();
            let mut stack_args: Vec<u64> = Vec::new();
            for i in 0..cif.nargs {
                let p = uc.read_u64(avalue + (i as u64) * 8).unwrap_or(0);
                let desc = ctx
                    .ffi_types
                    .get(&cif.atypes[i])
                    .copied()
                    .unwrap_or(FfiTypeDesc {
                        size: 8,
                        is_float: false,
                        is_signed: false,
                    });
                let val: u64 = if p == 0 {
                    0
                } else {
                    match desc.size {
                        1 => {
                            let v = uc.read_u8(p).unwrap_or(0);
                            if desc.is_signed {
                                v as i8 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        2 => {
                            let mut b = [0u8; 2];
                            let _ = uc.mem_read(p, &mut b);
                            let v = u16::from_le_bytes(b);
                            if desc.is_signed {
                                v as i16 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        4 => {
                            let v = uc.read_u32(p).unwrap_or(0);
                            if desc.is_signed {
                                v as i32 as i64 as u64
                            } else {
                                v as u64
                            }
                        }
                        _ => uc.read_u64(p).unwrap_or(0),
                    }
                };
                if i >= cif.nfixed {
                    // Darwin ARM64 ABI: variadic arguments are passed on the stack!
                    stack_args.push(val);
                } else if desc.is_float {
                    if fp_args.len() < 8 {
                        fp_args.push(val);
                    } else {
                        stack_args.push(val);
                    }
                } else if int_args.len() < 8 {
                    int_args.push(val);
                } else {
                    stack_args.push(val);
                }
            }

            // Push save frame (32 bytes) + stack args (16-byte aligned) onto guest stack
            let stack_arg_bytes = align_up(stack_args.len() * 8, 16) as u64;
            let frame_sp = orig_sp - 32 - stack_arg_bytes;
            // Save [caller_lr, orig_sp, rvalue, rdesc_encoded] at orig_sp - 32
            let save_base = orig_sp - 32;
            let _ = uc.write_u64(save_base, caller_lr);
            let _ = uc.write_u64(save_base + 8, orig_sp);
            let _ = uc.write_u64(save_base + 16, rvalue);
            let rdesc_enc = (rdesc.size as u64) | (u64::from(rdesc.is_float) << 16);
            let _ = uc.write_u64(save_base + 24, rdesc_enc);
            for (i, &sv) in stack_args.iter().enumerate() {
                let _ = uc.write_u64(frame_sp + (i as u64) * 8, sv);
            }
            let _ = uc.reg_write(reg64::SP, frame_sp);

            let int_regs = [
                reg64::X0,
                reg64::X1,
                reg64::X2,
                reg64::X3,
                reg64::X4,
                reg64::X5,
                reg64::X6,
                reg64::X7,
            ];
            for (i, &r) in int_regs.iter().enumerate() {
                if let Some(&v) = int_args.get(i) {
                    let _ = uc.reg_write(r, v);
                }
            }
            let fp_regs = [
                RegisterARM64::D0 as c_int,
                RegisterARM64::D1 as c_int,
                RegisterARM64::D2 as c_int,
                RegisterARM64::D3 as c_int,
                RegisterARM64::D4 as c_int,
                RegisterARM64::D5 as c_int,
                RegisterARM64::D6 as c_int,
                RegisterARM64::D7 as c_int,
            ];
            for (i, &r) in fp_regs.iter().enumerate() {
                if let Some(&v) = fp_args.get(i) {
                    let _ = uc.reg_write(r, v);
                }
            }
            // Note: we save `save_base` in a small rust stack via SP delta (actually use X16? No, callee may clobber X16!
            // Instead we just store `stack_arg_bytes`? Wait: `frame_sp + stack_arg_bytes == save_base`?
            // Let's push `stack_arg_bytes`? No, stack_args are AT `frame_sp`, so on return SP is `frame_sp`!
            // Store `save_base` in a Vec on ctx! Cleanest possible!)
            let _ = uc.reg_write(reg64::LR, ctx.ffi_ret_stub);
            // Actually record save_base in a small field? Even simpler: SP on return is `frame_sp`,
            // and if we put save_frame at `frame_sp + stack_arg_bytes`, we need to know `stack_arg_bytes` ->
            // let's put `save_base` directly into `ctx.tls_keys`? Better: put `save_base` right below? No, use a Vec!
            // Wait: if `stack_args.is_empty()` (99.9% of calls), `frame_sp == save_base`!
            // Let's handle general case cleanly via `ctx.kv_store`? No, let's just allocate a tiny stack slot at save_base and push save_base into a stack?
            // Wait: we don't have a field yet, let's check stack_arg_bytes: if stack_args is empty, save_base == frame_sp!
            // To handle stack_args > 0 cleanly, write `save_base` at a known key in tls_keys (key 0xffff_ff00 + depth)!
            let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
            ctx.tls_keys.insert(0xffff_ff01 + depth, save_base);
            ctx.tls_keys.insert(0xffff_ff00, depth + 1);

            *tail_call = Some(target_fn);
            0
        }
        "__reqsign_ffi_ret" => {
            let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
            if depth == 0 {
                return 0;
            }
            let new_depth = depth - 1;
            ctx.tls_keys.insert(0xffff_ff00, new_depth);
            let save_base = ctx.tls_keys.remove(&(0xffff_ff01 + new_depth)).unwrap_or(0);
            let caller_lr = uc.read_u64(save_base).unwrap_or(RET_ADDR);
            let orig_sp = uc.read_u64(save_base + 8).unwrap_or(STACK_TOP);
            let rvalue = uc.read_u64(save_base + 16).unwrap_or(0);
            let rdesc_enc = uc.read_u64(save_base + 24).unwrap_or(0);
            let rsize = (rdesc_enc & 0xffff) as usize;
            let is_float = (rdesc_enc >> 16) != 0;

            if rvalue != 0 && rsize > 0 {
                let raw_val = if is_float {
                    uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0)
                } else {
                    a[0]
                };
                match rsize {
                    1 => {
                        let _ = uc.mem_write(rvalue, &[raw_val as u8]);
                    }
                    2 => {
                        let _ = uc.mem_write(rvalue, &(raw_val as u16).to_le_bytes());
                    }
                    4 => {
                        let _ = uc.write_u32(rvalue, raw_val as u32);
                    }
                    _ => {
                        let _ = uc.write_u64(rvalue, raw_val);
                    }
                }
            }
            let _ = uc.reg_write(reg64::SP, orig_sp);
            let _ = uc.reg_write(reg64::LR, caller_lr);
            0
        }

        // --- Objective-C runtime ---
        "_objc_msgSend" => dispatch_objc_msg_send(ctx, uc, a, tail_call),
        "_objc_msgSendSuper2" => {
            // struct objc_super { id receiver; Class super_class; }
            let receiver = uc.read_u64(a[0]).unwrap_or(0);
            let cls = uc.read_u64(a[0] + 8).unwrap_or(0);
            let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
            if let Some(info) = ctx.int_classes.get(&cls).cloned()
                && let Some(imp) = ctx.lookup_internal_imp(info.superclass, &sel, false)
            {
                let _ = uc.reg_write(reg64::X0, receiver);
                *tail_call = Some(imp);
                return 0;
            }
            // Default [super init] returns receiver
            if sel == "init" { receiver } else { 0 }
        }
        "_objc_alloc" | "_objc_alloc_init" => {
            let cls = a[0];
            if let Some(cls_name) = ctx.ext_classes.get(&cls).cloned() {
                return alloc_synthetic_for_class(ctx, &cls_name);
            }
            if let Some(info) = ctx.int_classes.get(&cls).cloned() {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, cls);
                    ctx.track_internal_objc(inst);
                    if name == "_objc_alloc_init"
                        && let Some(imp) = ctx.lookup_internal_imp(cls, "init", false)
                    {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
            }
            0
        }
        "_objc_opt_new" => {
            let cls = a[0];
            if let Some(cls_name) = ctx.ext_classes.get(&cls).cloned() {
                return alloc_synthetic_for_class(ctx, &cls_name);
            }
            if let Some(info) = ctx.int_classes.get(&cls).cloned() {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, cls);
                    ctx.track_internal_objc(inst);
                    if let Some(imp) = ctx.lookup_internal_imp(cls, "init", false) {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
            }
            0
        }
        "_objc_opt_class" => {
            let obj = a[0];
            if obj == 0 {
                return 0;
            }
            if ctx.ext_classes.contains_key(&obj) || ctx.int_classes.contains_key(&obj) {
                return obj;
            }
            if obj >= HEAP_BASE && obj < HEAP_BASE + HEAP_SIZE as u64 {
                return uc.read_u64(obj).unwrap_or(0);
            }
            0
        }
        "_objc_opt_respondsToSelector" => {
            let obj = a[0];
            let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
            if obj == 0 {
                return 0;
            }
            if let Some(SyntheticObj::IosDelegate) = ctx.synth_objs.get(&obj) {
                return u64::from(matches!(
                    sel.as_str(),
                    "sendMessageWithCmd:data:callbackId:"
                        | "getIsLogin"
                        | "setStringValue:forKey:"
                        | "getStringValueForKey:"
                        | "setBytesValue:forKey:"
                        | "getBytesValueForKey:"
                        | "setDictValueForKey:forKey:"
                        | "getDictValueForKey:"
                        | "logHandler"
                        | "onCMDWhiteListUpdate"
                        | "updateGuid"
                        | "asyncGetGuid:"
                        | "updateQ36"
                        | "continuousCrashCount"
                        | "isNetworkReachable"
                        | "networkStatus"
                        | "getSelfUin"
                ));
            }
            if ctx.int_classes.contains_key(&obj) {
                return u64::from(ctx.lookup_internal_imp(obj, &sel, true).is_some());
            }
            if obj >= HEAP_BASE
                && obj < HEAP_BASE + HEAP_SIZE as u64
                && let Ok(isa) = uc.read_u64(obj)
                && ctx.int_classes.contains_key(&isa)
            {
                return u64::from(ctx.lookup_internal_imp(isa, &sel, false).is_some());
            }
            0
        }
        "_objc_opt_isKindOfClass" => {
            let obj = a[0];
            let cls = a[1];
            if obj == 0 || cls == 0 {
                return 0;
            }
            if let Some(cls_name) = ctx.ext_classes.get(&cls) {
                if let Some(so) = ctx.synth_objs.get(&obj) {
                    return u64::from(match (so, cls_name.as_str()) {
                        (SyntheticObj::String(_), "NSString" | "NSMutableString" | "NSObject") => {
                            true
                        }
                        (SyntheticObj::Data(_), "NSData" | "NSMutableData" | "NSObject") => true,
                        (
                            SyntheticObj::Array(_),
                            "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" | "NSObject",
                        ) => true,
                        (
                            SyntheticObj::Dict(_),
                            "NSDictionary" | "NSMutableDictionary" | "NSObject",
                        ) => true,
                        (SyntheticObj::Number(_), "NSNumber" | "NSValue" | "NSObject") => true,
                        _ => cls_name == "NSObject",
                    });
                }
                if (obj >= ctx.cfstring_range.0 && obj < ctx.cfstring_range.1)
                    || (obj >= ctx.image_base
                        && obj < ctx.image_end
                        && uc.read_u64(obj).unwrap_or(0) == ctx.cfstring_class_addr)
                {
                    return u64::from(matches!(cls_name.as_str(), "NSString" | "NSObject"));
                }
                if obj >= ctx.intobj_range.0 && obj < ctx.intobj_range.1 {
                    return u64::from(matches!(
                        cls_name.as_str(),
                        "NSNumber" | "NSValue" | "NSObject"
                    ));
                }
                if obj >= ctx.arrayobj_range.0 && obj < ctx.arrayobj_range.1 {
                    return u64::from(matches!(cls_name.as_str(), "NSArray" | "NSObject"));
                }
                if obj >= ctx.dictobj_range.0 && obj < ctx.dictobj_range.1 {
                    return u64::from(matches!(cls_name.as_str(), "NSDictionary" | "NSObject"));
                }
            }
            0
        }
        "_objc_retain"
        | "_objc_retainAutoreleasedReturnValue"
        | "_objc_unsafeClaimAutoreleasedReturnValue"
        | "_objc_retainBlock" => {
            ctx.objc_retain(a[0]);
            a[0]
        }
        "_objc_autorelease" | "_objc_autoreleaseReturnValue" => {
            ctx.objc_autorelease(a[0]);
            a[0]
        }
        "_objc_retainAutorelease" | "_objc_retainAutoreleaseReturnValue" => {
            ctx.objc_retain(a[0]);
            ctx.objc_autorelease(a[0]);
            a[0]
        }
        "_objc_getClass" | "_objc_lookUpClass" => {
            let name = uc.read_cstr(a[0], 256).unwrap_or_default();
            if let Some(&va) = ctx.int_class_by_name.get(&name) {
                va
            } else {
                ctx.intern_ext_class(&name)
            }
        }
        "_objc_release" => {
            ctx.objc_release(a[0]);
            0
        }
        "_objc_autoreleasePoolPush" => ctx.push_autorelease_pool(),
        "_objc_autoreleasePoolPop" => {
            ctx.pop_autorelease_pool(a[0]);
            0
        }
        "_objc_destroyWeak" => 0,
        "_objc_storeStrong" => {
            // void objc_storeStrong(id *location, id obj)
            if a[0] != 0 {
                let old = uc.read_u64(a[0]).unwrap_or(0);
                let new_val = a[1];
                if new_val != old {
                    ctx.objc_retain(new_val);
                    let _ = uc.write_u64(a[0], new_val);
                    ctx.objc_release(old);
                }
            }
            0
        }
        "_objc_storeWeak" | "_objc_initWeak" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], a[1]);
            }
            a[1]
        }
        "_objc_loadWeakRetained" => {
            let v = uc.read_u64(a[0]).unwrap_or(0);
            ctx.objc_retain(v);
            v
        }
        "_objc_copyWeak" => {
            let v = uc.read_u64(a[1]).unwrap_or(0);
            let _ = uc.write_u64(a[0], v);
            0
        }
        "_objc_getProperty" => {
            // id objc_getProperty(id self, SEL _cmd, ptrdiff_t offset, BOOL atomic)
            uc.read_u64(a[0].wrapping_add(a[2])).unwrap_or(0)
        }
        "_objc_setProperty_nonatomic_copy"
        | "_objc_setProperty_atomic_copy"
        | "_objc_setProperty_nonatomic"
        | "_objc_setProperty_atomic" => {
            // void objc_setProperty_*(id self, SEL _cmd, id newValue, ptrdiff_t offset)
            if a[0] != 0 {
                let loc = a[0].wrapping_add(a[3]);
                let old = uc.read_u64(loc).unwrap_or(0);
                let new_val = a[2];
                if new_val != old {
                    ctx.objc_retain(new_val);
                    let _ = uc.write_u64(loc, new_val);
                    ctx.objc_release(old);
                }
            }
            0
        }
        "_objc_sync_enter" | "_objc_sync_exit" => 0,
        "_objc_enumerationMutation" => 0,
        "_NSClassFromString" => {
            if let Some(name) = ctx.read_objc_string(uc, a[0]) {
                if let Some(&va) = ctx.int_class_by_name.get(&name) {
                    return va;
                }
                return ctx.intern_ext_class(&name);
            }
            0
        }
        "_sel_registerName" => {
            // In our ObjC runtime, SEL is a C-string pointer. Duplicate onto heap so it stays valid.
            let s = uc.read_cstr(a[0], 256).unwrap_or_default();
            if let Some(p) = ctx.heap.alloc(s.len() + 1, 8) {
                let _ = uc.mem_write(p, s.as_bytes());
                let _ = uc.mem_write(p + s.len() as u64, &[0]);
                p
            } else {
                a[0]
            }
        }
        "_NSSelectorFromString" => {
            if let Some(s) = ctx.read_objc_string(uc, a[0])
                && let Some(p) = ctx.heap.alloc(s.len() + 1, 8)
            {
                let _ = uc.mem_write(p, s.as_bytes());
                let _ = uc.mem_write(p + s.len() as u64, &[0]);
                p
            } else {
                0
            }
        }
        "_NSSearchPathForDirectoriesInDomains" => {
            let tmp = ctx.alloc_synth(SyntheticObj::String("/tmp".into()));
            ctx.alloc_synth(SyntheticObj::Array(vec![tmp]))
        }
        "_NSLog" => 0,

        // --- libdispatch ---
        "_dispatch_once" => {
            // void dispatch_once(dispatch_once_t *predicate, dispatch_block_t block)
            let pred = uc.read_u64(a[0]).unwrap_or(0);
            if pred == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                let block = a[1];
                let invoke = uc.read_u64(block + 16).unwrap_or(0);
                if invoke != 0 {
                    let _ = uc.reg_write(reg64::X0, block);
                    *tail_call = Some(invoke);
                }
            }
            0
        }
        "_dispatch_once_f" => {
            // void dispatch_once_f(dispatch_once_t *predicate, void *context, dispatch_function_t function)
            let pred = uc.read_u64(a[0]).unwrap_or(0);
            if pred == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                if a[2] != 0 {
                    let _ = uc.reg_write(reg64::X0, a[1]);
                    *tail_call = Some(a[2]);
                }
            }
            0
        }
        "_CFAbsoluteTimeGetCurrent" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0)
                - 978_307_200.0;
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, secs.to_bits());
            0
        }
        "_dispatch_semaphore_create" => 0x1000_0001,
        "_dispatch_semaphore_wait" | "_dispatch_semaphore_signal" => 0,
        "_dispatch_queue_create" | "_dispatch_get_global_queue" => 0x1000_0002,
        "_dispatch_sync" => {
            let block = a[1];
            let invoke = uc.read_u64(block + 16).unwrap_or(0);
            if invoke != 0 {
                let _ = uc.reg_write(reg64::X0, block);
                *tail_call = Some(invoke);
            }
            0
        }
        "_dispatch_async" | "_dispatch_after" | "_dispatch_barrier_async" => 0,
        "_dispatch_time" => a[1],

        // --- CommonCrypto ---
        "_CC_MD5" => {
            let data = uc.mem_read_vec(a[0], a[1] as usize).unwrap_or_default();
            let digest = Md5::digest(&data);
            if a[2] != 0 {
                let _ = uc.mem_write(a[2], &digest);
            }
            a[2]
        }
        "_CC_SHA256" => {
            let data = uc.mem_read_vec(a[0], a[1] as usize).unwrap_or_default();
            let digest = sha256_bytes(&data);
            if a[2] != 0 {
                let _ = uc.mem_write(a[2], &digest);
            }
            a[2]
        }
        "_SecItemCopyMatching" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = ctx.keychain.get(&key).cloned() {
                if a[1] != 0 {
                    let h = ctx.alloc_synth_owned(SyntheticObj::Data(bytes));
                    let _ = uc.write_u64(a[1], h);
                }
                0
            } else {
                (-25300i64) as u64 // errSecItemNotFound
            }
        }
        "_SecItemAdd" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = keychain_extract_data(ctx, uc, a[0]) {
                ctx.keychain.insert(key, bytes);
            }
            0
        }
        "_SecItemUpdate" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            if let Some(bytes) = keychain_extract_data(ctx, uc, a[1]) {
                ctx.keychain.insert(key, bytes);
                0
            } else {
                (-25300i64) as u64
            }
        }
        "_SecItemDelete" => {
            let key = keychain_query_key(ctx, uc, a[0]);
            ctx.keychain.remove(&key);
            0
        }
        "_CFUUIDCreate" => ctx.alloc_synth_owned(SyntheticObj::Uuid(random_uuid_v4_upper())),
        "_CFUUIDCreateString" => {
            let s = match ctx.synth_objs.get(&a[1]) {
                Some(SyntheticObj::Uuid(u)) => u.clone(),
                _ => random_uuid_v4_upper(),
            };
            ctx.alloc_synth_owned(SyntheticObj::String(s))
        }
        "_CFStringCreateCopy" => {
            let s = ctx.read_objc_string(uc, a[1]).unwrap_or_default();
            ctx.alloc_synth_owned(SyntheticObj::String(s))
        }
        "_CFRetain" => {
            ctx.objc_retain(a[0]);
            a[0]
        }
        "_CFRelease" => {
            ctx.objc_release(a[0]);
            0
        }
        "_clock_gettime_nsec_np" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000_000),
        "_pthread_threadid_np" => {
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], 1);
            }
            0
        }

        // --- Heap / C++ ---
        "_malloc" | "__Znwm" | "__Znam" | "__ZnwmRKSt9nothrow_t" => {
            ctx.heap.alloc(a[0] as usize, 16).unwrap_or(0)
        }
        "__ZnwmSt11align_val_t"
        | "__ZnamSt11align_val_t"
        | "__ZnwmSt11align_val_tRKSt9nothrow_t" => {
            ctx.heap.alloc(a[0] as usize, a[1] as usize).unwrap_or(0)
        }
        "_calloc" => {
            let total = (a[0] as usize).saturating_mul(a[1] as usize);
            if let Some(p) = ctx.heap.alloc(total, 16) {
                let zeros = vec![0u8; total.min(4 * 1024 * 1024)];
                let _ = uc.mem_write(p, &zeros);
                p
            } else {
                0
            }
        }
        "_realloc" => {
            let old = a[0];
            let new_sz = a[1] as usize;
            if old == 0 {
                return ctx.heap.alloc(new_sz, 16).unwrap_or(0);
            }
            if new_sz == 0 {
                ctx.heap.free(old);
                return 0;
            }
            let old_sz = ctx.heap.size_of(old).unwrap_or(0);
            let Some(new_ptr) = ctx.heap.alloc(new_sz, 16) else {
                return 0;
            };
            if old_sz > 0
                && let Ok(data) = uc.mem_read_vec(old, old_sz.min(new_sz))
            {
                let _ = uc.mem_write(new_ptr, &data);
            }
            ctx.heap.free(old);
            new_ptr
        }
        "_free"
        | "__ZdlPv"
        | "__ZdaPv"
        | "__ZdlPvm"
        | "__ZdaPvm"
        | "__ZdlPvSt11align_val_t"
        | "__ZdaPvSt11align_val_t"
        | "__ZdlPvmSt11align_val_t"
        | "__ZdaPvmSt11align_val_t" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }

        // --- libc++ std::__1::basic_string (Darwin libc++ SSO layout: 24 bytes, byte[23] high bit = long) ---
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm" => {
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], a[2] as usize, false);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm" => {
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], a[2] as usize, true);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKc" => {
            let s = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], s.len(), false);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc" => {
            let s = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            libcpp_darwin_string_assign(ctx, uc, a[0], a[1], s.len(), true);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEmc" => {
            let data = vec![a[2] as u8; (a[1] as usize).min(1024 * 1024)];
            libcpp_darwin_string_init(ctx, uc, a[0], &data);
            a[0]
        }
        "__ZNSt3__112__next_primeEm" => next_prime(a[0]),
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let add = uc.mem_read_vec(a[1], a[2] as usize).unwrap_or_default();
            cur.extend_from_slice(&add);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let add = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
            cur.extend_from_slice(add.as_bytes());
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_mm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let other = libcpp_darwin_string_read(uc, a[1]);
            let pos = (a[2] as usize).min(other.len());
            let n = (a[3] as usize).min(other.len() - pos);
            cur.extend_from_slice(&other[pos..pos + n]);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendERKS5_" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let other = libcpp_darwin_string_read(uc, a[1]);
            cur.extend_from_slice(&other);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEmc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let n = (a[1] as usize).min(1024 * 1024);
            let ch = a[2] as u8;
            cur.resize(cur.len() + n, ch);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKcm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let add = uc
                .mem_read_vec(a[2], (a[3] as usize).min(1024 * 1024))
                .unwrap_or_default();
            cur.splice(pos..pos, add);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let add = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            cur.splice(pos..pos, add.bytes());
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE5eraseEmm" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            let pos = (a[1] as usize).min(cur.len());
            let n = (a[2] as usize).min(cur.len() - pos);
            cur.drain(pos..pos + n);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_" =>
        {
            // std::string operator+(const char* lhs, const std::string& rhs) -> sret in X8
            let mut out = uc
                .read_cstr(a[0], 1024 * 1024)
                .unwrap_or_default()
                .into_bytes();
            let rhs = libcpp_darwin_string_read(uc, a[1]);
            out.extend_from_slice(&rhs);
            let out_ptr = uc.reg_read(reg64::X8).unwrap_or(0);
            if out_ptr != 0 {
                libcpp_darwin_string_init(ctx, uc, out_ptr, &out);
            }
            out_ptr
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            cur.push(a[1] as u8);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            0
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc" => {
            let mut cur = libcpp_darwin_string_read(uc, a[0]);
            cur.resize(a[1] as usize, a[2] as u8);
            libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            0
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm" => 0,
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_"
        | "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_" => {
            let _ = uc.mem_write(a[0], &[0u8; 24]);
            let cur = libcpp_darwin_string_read(uc, a[1]);
            libcpp_darwin_string_init(ctx, uc, a[0], &cur);
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_" => {
            if a[0] != a[1] {
                let cur = libcpp_darwin_string_read(uc, a[1]);
                libcpp_darwin_string_replace(ctx, uc, a[0], &cur);
            }
            a[0]
        }
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev"
        | "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev" => {
            if let Ok(b23) = uc.read_u8(a[0] + 23)
                && (b23 & 0x80) != 0
                && let Ok(p) = uc.read_u64(a[0])
            {
                ctx.heap.free(p);
            }
            let _ = uc.mem_write(a[0], &[0u8; 24]);
            a[0]
        }
        "__ZNSt3__15mutex4lockEv"
        | "__ZNSt3__15mutex6unlockEv"
        | "__ZNSt3__15mutexD1Ev"
        | "__ZNSt3__115recursive_mutex4lockEv"
        | "__ZNSt3__115recursive_mutex6unlockEv"
        | "__ZNSt3__115recursive_mutexC1Ev"
        | "__ZNSt3__115recursive_mutexD1Ev"
        | "__ZNSt3__119__shared_weak_count14__release_weakEv"
        | "__ZNSt3__119__shared_weak_countD2Ev" => 0,
        "__ZNSt3__16chrono12system_clock3nowEv" | "__ZNSt3__16chrono12steady_clock3nowEv" => {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(1_700_000_000_000_000)
        }
        "__ZNSt3__111__call_onceERVmPvPFvS2_E" => {
            // void __call_once(volatile unsigned long& flag, void* arg, void (*func)(void*))
            let flag = uc.read_u64(a[0]).unwrap_or(0);
            if flag == 0 {
                let _ = uc.write_u64(a[0], u64::MAX);
                if a[2] != 0 {
                    let _ = uc.reg_write(reg64::X0, a[1]);
                    *tail_call = Some(a[2]);
                }
            }
            0
        }
        "__ZNKSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7compareEmmPKcm" => {
            // int compare(size_t pos1, size_t n1, const char* s, size_t n2) const
            let cur = libcpp_darwin_string_read(uc, a[0]);
            let pos1 = (a[1] as usize).min(cur.len());
            let n1 = (a[2] as usize).min(cur.len() - pos1);
            let lhs = &cur[pos1..pos1 + n1];
            let rhs = if a[3] != 0 && a[4] > 0 {
                uc.mem_read_vec(a[3], (a[4] as usize).min(1024 * 1024))
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            match lhs.cmp(&rhs) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "__ZNSt3__19to_stringEx"
        | "__ZNSt3__19to_stringEi"
        | "__ZNSt3__19to_stringEl"
        | "__ZNSt3__19to_stringEy"
        | "__ZNSt3__19to_stringEj"
        | "__ZNSt3__19to_stringEm" => {
            let s = match name {
                "__ZNSt3__19to_stringEi" => (a[0] as i32).to_string(),
                "__ZNSt3__19to_stringEx" | "__ZNSt3__19to_stringEl" => (a[0] as i64).to_string(),
                "__ZNSt3__19to_stringEj" => (a[0] as u32).to_string(),
                _ => a[0].to_string(),
            };
            let out_ptr = uc.reg_read(reg64::X8).unwrap_or(0);
            if out_ptr != 0 {
                libcpp_darwin_string_init(ctx, uc, out_ptr, s.as_bytes());
            }
            out_ptr
        }
        "__ZNSt3__113random_deviceC1ERKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE"
        | "__ZNSt3__113random_deviceD1Ev"
        | "__Block_object_dispose"
        | "_perror" => 0,
        "__ZNSt3__113random_deviceclEv" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ctx.rand_state >> 32
        }
        "_mach_timebase_info" => {
            if a[0] != 0 {
                let _ = uc.write_u32(a[0], 1);
                let _ = uc.write_u32(a[0] + 4, 1);
            }
            0
        }
        "_mach_absolute_time" | "_mach_continuous_time" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1_700_000_000_000_000_000),
        "_clock_gettime" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], dur.as_secs());
                let _ = uc.write_u64(a[1] + 8, dur.subsec_nanos() as u64);
            }
            0
        }
        "_open" => {
            let path = uc.read_cstr(a[0], 512).unwrap_or_default();
            if path == "/dev/urandom" || path == "/dev/random" {
                100
            } else {
                (-1i64) as u64
            }
        }
        "_read" => {
            if a[0] == 100 && a[1] != 0 {
                let n = (a[2] as usize).min(4096);
                let mut buf = vec![0u8; n];
                for b in &mut buf {
                    ctx.rand_state = ctx
                        .rand_state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    *b = (ctx.rand_state >> 33) as u8;
                }
                let _ = uc.mem_write(a[1], &buf);
                n as u64
            } else {
                (-1i64) as u64
            }
        }
        "_close" => 0,

        // --- Memory / String ---
        "_memcpy" | "___memcpy_chk" | "_memmove" | "___memmove_chk" => {
            let n = a[2] as usize;
            if n > 0
                && a[0] != 0
                && a[1] != 0
                && let Ok(buf) = uc.mem_read_vec(a[1], n)
            {
                let _ = uc.mem_write(a[0], &buf);
            }
            a[0]
        }
        "_memset" | "___memset_chk" => {
            let n = a[2] as usize;
            if n > 0 && a[0] != 0 {
                let buf = vec![a[1] as u8; n];
                let _ = uc.mem_write(a[0], &buf);
            }
            a[0]
        }
        "_bzero" => {
            let n = a[1] as usize;
            if n > 0 && a[0] != 0 {
                let buf = vec![0u8; n];
                let _ = uc.mem_write(a[0], &buf);
            }
            0
        }
        "_memcmp" => {
            let n = a[2] as usize;
            let b1 = uc.mem_read_vec(a[0], n).unwrap_or_default();
            let b2 = uc.mem_read_vec(a[1], n).unwrap_or_default();
            match b1.cmp(&b2) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strlen" => uc
            .read_cstr(a[0], 1024 * 1024)
            .map(|s| s.len() as u64)
            .unwrap_or(0),
        "_strcmp" => {
            let s1 = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], 65536).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strncmp" => {
            let n = a[2] as usize;
            let s1 = uc.read_cstr(a[0], n).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], n).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "_strcpy" | "___strcpy_chk" => {
            let s = uc.read_cstr(a[1], 65536).unwrap_or_default();
            let _ = uc.mem_write(a[0], s.as_bytes());
            let _ = uc.mem_write(a[0] + s.len() as u64, &[0]);
            a[0]
        }
        "_strncpy" | "___strncpy_chk" => {
            let n = a[2] as usize;
            let s = uc.read_cstr(a[1], n).unwrap_or_default();
            let mut buf = vec![0u8; n];
            let copy_len = s.len().min(n);
            buf[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
            let _ = uc.mem_write(a[0], &buf);
            a[0]
        }

        // --- Time / Random / POSIX ---
        "_time" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], now);
            }
            now
        }
        "_gettimeofday" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], dur.as_secs());
                let _ = uc.write_u32(a[0] + 8, dur.subsec_micros());
            }
            0
        }
        "_arc4random" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ctx.rand_state >> 32
        }
        "_arc4random_uniform" => {
            let bound = a[0] as u32;
            if bound == 0 {
                return 0;
            }
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((ctx.rand_state >> 32) as u32 % bound) as u64
        }
        "_arc4random_buf" => {
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            let _ = uc.mem_write(a[0], &buf);
            0
        }
        "_SecRandomCopyBytes" => {
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            let _ = uc.mem_write(a[2], &buf);
            0
        }
        "___error" => ctx.errno_addr,
        "___cxa_atexit" | "___cxa_guard_abort" => 0,
        "___cxa_guard_acquire" => u64::from(uc.read_u8(a[0]).unwrap_or(0) == 0),
        "___cxa_guard_release" => {
            let _ = uc.mem_write(a[0], &[1]);
            0
        }
        "_pthread_mutex_init"
        | "_pthread_mutex_lock"
        | "_pthread_mutex_unlock"
        | "_pthread_mutex_destroy"
        | "_pthread_mutexattr_init"
        | "_pthread_mutexattr_settype"
        | "_pthread_mutexattr_destroy"
        | "_pthread_rwlock_init"
        | "_pthread_rwlock_rdlock"
        | "_pthread_rwlock_wrlock"
        | "_pthread_rwlock_unlock"
        | "_os_unfair_lock_lock"
        | "_os_unfair_lock_unlock" => 0,
        "_pthread_self" => 1,
        "_pthread_create" => 0,
        "__ZNSt3__115__thread_structC1Ev"
        | "__ZNSt3__115__thread_structD1Ev"
        | "__ZNSt3__118condition_variable10notify_oneEv"
        | "__ZNSt3__118condition_variable10notify_allEv"
        | "__ZNSt3__118condition_variableD1Ev" => 0,
        "_snprintf" | "___snprintf_chk" => {
            // Darwin ARM64: snprintf(buf, size, fmt, ...); variadic args are on [sp+0], [sp+8], ...
            // ___snprintf_chk(buf, size, flag, objsize, fmt, ...)
            let (buf, size, fmt_addr) = if name == "___snprintf_chk" {
                (a[0], a[1] as usize, a[4])
            } else {
                (a[0], a[1] as usize, a[2])
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let sp = uc.reg_read(reg64::SP).unwrap_or(STACK_TOP);
            // If called via non-var ffi_prep_cif, arg3 might be in X3 instead of [sp] — check!
            // Actually Darwin always uses [sp] for variadics; if ffi_prep_cif (non-var) was used
            // for snprintf(buf, sz, fmt, val), val is in a[3]. Detect if [sp] looks valid vs a[3]:
            // Wait: we fixed ffi_prep_cif_var to push onto [sp], AND for non-var ffi_prep_cif of snprintf
            // let's handle both by preferring [sp] unless it's zero and a[3] is nonzero? Better:
            // check if target is called from ffi_ret_stub with nfixed==nargs -> no, if caller called
            // ffi_prep_cif(nargs=4), it put val in a[3]. On Darwin direct call to snprintf, caller
            // stores args at [sp], leaving x3 untouched. Let's read from [sp] if LR != ffi_ret_stub
            // OR if ffi_prep_cif_var pushed stack args; otherwise read from a[3..8]!
            let lr = uc.reg_read(reg64::LR).unwrap_or(0);
            let mut vargs = Vec::new();
            if lr == ctx.ffi_ret_stub
                && a[3] != 0
                && uc.read_u64(sp).unwrap_or(0)
                    == ctx.tls_keys.get(&0xffff_ff01).copied().unwrap_or(u64::MAX)
            {
                for &v in &a[3..] {
                    vargs.push(v);
                }
            } else {
                // Check if save_base == sp (no stack args were pushed by ffi_call)
                let depth = ctx.tls_keys.get(&0xffff_ff00).copied().unwrap_or(0);
                let top_save = if depth > 0 {
                    ctx.tls_keys
                        .get(&(0xffff_ff01 + depth - 1))
                        .copied()
                        .unwrap_or(0)
                } else {
                    0
                };
                if lr == ctx.ffi_ret_stub && top_save == sp {
                    for &v in &a[3..] {
                        vargs.push(v);
                    }
                } else {
                    for i in 0..8u64 {
                        vargs.push(uc.read_u64(sp + i * 8).unwrap_or(0));
                    }
                }
            }
            let rendered = simple_format_c(uc, &fmt, &vargs);
            let bytes = rendered.as_bytes();
            if buf != 0 && size > 0 {
                let copy_len = bytes.len().min(size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "_vsnprintf" | "___vsnprintf_chk" => {
            let (buf, size, fmt_addr, va_ptr) = if name == "___vsnprintf_chk" {
                (a[0], a[1] as usize, a[4], a[5])
            } else {
                (a[0], a[1] as usize, a[2], a[3])
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let mut vargs = Vec::new();
            if va_ptr != 0 {
                for i in 0..8u64 {
                    vargs.push(uc.read_u64(va_ptr + i * 8).unwrap_or(0));
                }
            }
            let rendered = simple_format_c(uc, &fmt, &vargs);
            let bytes = rendered.as_bytes();
            if buf != 0 && size > 0 {
                let copy_len = bytes.len().min(size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "_srand" => {
            ctx.rand_state = a[0] ^ 0x5deece66d;
            0
        }
        "_rand" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (ctx.rand_state >> 33) & 0x7fff_ffff
        }
        "_pthread_key_create" => {
            let k = ctx.next_tls_key;
            ctx.next_tls_key += 1;
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], k);
            }
            0
        }
        "_pthread_setspecific" => {
            ctx.tls_keys.insert(a[0], a[1]);
            0
        }
        "_pthread_getspecific" => ctx.tls_keys.get(&a[0]).copied().unwrap_or(0),
        "_dladdr" => {
            if a[1] != 0 {
                let fname = ctx.exec_path_addr;
                let _ = uc.write_u64(a[1], fname);
                let _ = uc.write_u64(a[1] + 8, ctx.image_base);
                let _ = uc.write_u64(a[1] + 16, fname);
                let _ = uc.write_u64(a[1] + 24, a[0]);
            }
            1
        }
        "__dyld_image_count" => 1,
        "__dyld_get_image_name" => {
            if a[0] == 0 {
                ctx.exec_path_addr
            } else {
                0
            }
        }
        "__NSGetEnviron" => ctx.environ_addr,
        "_NSHomeDirectory" => {
            let p = ctx.profile.data_path.clone();
            ctx.alloc_synth(SyntheticObj::String(p))
        }
        "_getpid" | "_getuid" | "_geteuid" => 1000,
        "_getppid" => 1,
        "_times" => {
            if a[0] != 0 {
                let _ = uc.mem_write(a[0], &[0u8; 32]);
            }
            100
        }
        "_getrusage" => {
            if a[1] != 0 {
                let _ = uc.mem_write(a[1], &[0u8; 144]);
            }
            0
        }
        "_uname" => {
            // Darwin struct utsname: 5 fields of 256 bytes each (sysname, nodename, release, version, machine)
            if a[0] != 0 {
                let mut buf = [0u8; 256 * 5];
                let write_field = |buf: &mut [u8], idx: usize, s: &str| {
                    let b = s.as_bytes();
                    let n = b.len().min(255);
                    buf[idx * 256..idx * 256 + n].copy_from_slice(&b[..n]);
                };
                write_field(&mut buf, 0, "Darwin");
                write_field(&mut buf, 1, &ctx.profile.model);
                write_field(&mut buf, 2, "23.5.0");
                write_field(&mut buf, 3, "Darwin Kernel Version 23.5.0: arm64");
                write_field(&mut buf, 4, &ctx.profile.machine);
                let _ = uc.mem_write(a[0], &buf);
            }
            0
        }
        "_stat" | "_lstat" | "_statfs" | "_access" => (-1i64) as u64,
        "_getifaddrs" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], 0);
            }
            (-1i64) as u64
        }
        "_freeifaddrs" => 0,
        "_mach_host_self" => 1,
        "_host_info"
        | "_CFNetworkCopySystemProxySettings"
        | "_SCNetworkReachabilityCreateWithName" => 0,
        "_sysctl" => (-1i64) as u64,
        "_sysctlbyname" => {
            let key = uc.read_cstr(a[0], 256).unwrap_or_default();
            let oldp = a[1];
            let oldlenp = a[2];
            let str_val: Option<&str> = match key.as_str() {
                "hw.machine" => Some(ctx.profile.machine.as_str()),
                "hw.model" => Some(ctx.profile.hw_model.as_str()),
                "kern.osversion" => Some("21F79"),
                "kern.osrelease" => Some("23.5.0"),
                _ => None,
            };
            if let Some(val) = str_val {
                let bytes = val.as_bytes();
                let need = (bytes.len() + 1) as u64;
                if oldp != 0 && oldlenp != 0 {
                    let cap = uc.read_u64(oldlenp).unwrap_or(0) as usize;
                    let copy_len = bytes.len().min(cap.saturating_sub(1));
                    let _ = uc.mem_write(oldp, &bytes[..copy_len]);
                    if cap > 0 {
                        let _ = uc.mem_write(oldp + copy_len as u64, &[0]);
                    }
                    let _ = uc.write_u64(oldlenp, (copy_len + 1) as u64);
                } else if oldlenp != 0 {
                    let _ = uc.write_u64(oldlenp, need);
                }
                0
            } else if key == "kern.boottime" {
                let boot = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs().saturating_sub(86400))
                    .unwrap_or(1_700_000_000);
                if oldp != 0 && oldlenp != 0 {
                    let _ = uc.write_u64(oldp, boot);
                    let _ = uc.write_u64(oldp + 8, 0);
                    let _ = uc.write_u64(oldlenp, 16);
                } else if oldlenp != 0 {
                    let _ = uc.write_u64(oldlenp, 16);
                }
                0
            } else {
                (-1i64) as u64
            }
        }
        "_madvise" => 0,
        "_atoi" | "_atol" | "_atoll" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let parsed = parse_c_int(&s, 10);
            if name == "_atoi" {
                (parsed as i32) as i64 as u64
            } else {
                parsed as u64
            }
        }
        "_strtol" | "_strtoll" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let base = a[2] as u32;
            let (val, consumed) = parse_c_int_with_len(&s, base);
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], a[0] + consumed as u64);
            }
            val as u64
        }
        "_strtoul" | "_strtoull" => {
            let s = uc.read_cstr(a[0], 128).unwrap_or_default();
            let base = a[2] as u32;
            let (val, consumed) = parse_c_uint_with_len(&s, base);
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], a[0] + consumed as u64);
            }
            val
        }
        "__tlv_bootstrap" => {
            // Apple Mach-O thread_local thunk:
            // struct tlv_descriptor { void *thunk; uint64_t key; uint64_t offset; };
            // X0 = &tlv_descriptor; returns address of this thread's TLV variable.
            let offset = uc.read_u64(a[0] + 16).unwrap_or(0);
            if ctx.tlv_base != 0 && offset < ctx.tlv_size {
                ctx.tlv_base + offset
            } else {
                *ctx.tlv_overflow.entry(a[0]).or_insert_with(|| {
                    if let Some(p) = ctx.heap.alloc(256, 16) {
                        let _ = uc.mem_write(p, &[0u8; 256]);
                        p
                    } else {
                        0
                    }
                })
            }
        }
        "__tlv_atexit" => 0,

        "___stack_chk_fail" => {
            ctx.last_fault = Some("macOS stack_chk_fail triggered".into());
            uc.emu_stop();
            0
        }

        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(name.to_string()) {
                log::debug!(target: "pc::macos", "UNIMPL stub: {name} (x0={:#x} x1={:#x} x2={:#x} x3={:#x})",
                    a[0], a[1], a[2], a[3]
                );
            }
            0
        }
    }
}

fn alloc_synthetic_for_class(ctx: &mut MacEmuCtx, cls_name: &str) -> u64 {
    match cls_name {
        "NSString" | "NSMutableString" => ctx.alloc_synth_owned(SyntheticObj::String(String::new())),
        "NSData" | "NSMutableData" => ctx.alloc_synth_owned(SyntheticObj::Data(Vec::new())),
        "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" => {
            ctx.alloc_synth_owned(SyntheticObj::Array(Vec::new()))
        }
        "NSDictionary" | "NSMutableDictionary" => {
            ctx.alloc_synth_owned(SyntheticObj::Dict(HashMap::new()))
        }
        "NSNumber" => ctx.alloc_synth_owned(SyntheticObj::Number(0)),
        "NSDate" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0);
            ctx.alloc_synth_owned(SyntheticObj::Date(secs))
        }
        "NSUUID" => ctx.alloc_synth_owned(SyntheticObj::Uuid(random_uuid_v4_upper())),
        "NSNull" => ctx.alloc_synth_owned(SyntheticObj::Null),
        other => ctx.intern_singleton(other),
    }
}

fn dispatch_objc_msg_send(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    let receiver = a[0];
    let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
    if receiver == 0 {
        return 0;
    }

    // 1. Internal Mach-O ObjC class object (class method call)
    if let Some(info) = ctx.int_classes.get(&receiver).cloned() {
        match sel.as_str() {
            "alloc" | "allocWithZone:" => {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, receiver);
                    ctx.track_internal_objc(inst);
                    return inst;
                }
                return 0;
            }
            "new" => {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, receiver);
                    ctx.track_internal_objc(inst);
                    if let Some(imp) = ctx.lookup_internal_imp(receiver, "init", false) {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
                return 0;
            }
            "class" | "self" => return receiver,
            _ => {
                if let Some(imp) = ctx.lookup_internal_imp(receiver, &sel, true) {
                    *tail_call = Some(imp);
                    return 0;
                }
                if ctx
                    .unimpl_logged
                    .insert(format!("+[{}.{}]", info.name, sel))
                {
                    log::debug!(target: "pc::macos", "UNIMPL class method +[{} {}]", info.name, sel);
                }
                return 0;
            }
        }
    }

    // 2. Internal Mach-O ObjC instance (heap-allocated with isa pointing to int_classes)
    if receiver >= HEAP_BASE
        && receiver < HEAP_BASE + HEAP_SIZE as u64
        && let Ok(isa) = uc.read_u64(receiver)
        && let Some(info) = ctx.int_classes.get(&isa).cloned()
    {
        if let Some(imp) = ctx.lookup_internal_imp(isa, &sel, false) {
            *tail_call = Some(imp);
            return 0;
        }
        return match sel.as_str() {
            "init" | "self" => receiver,
            "retain" | "copy" => {
                ctx.objc_retain(receiver);
                receiver
            }
            "autorelease" => {
                ctx.objc_autorelease(receiver);
                receiver
            }
            "release" => {
                ctx.objc_release(receiver);
                0
            }
            "dealloc" => 0,
            "class" => isa,
            "respondsToSelector:" => {
                let q = uc.read_cstr(a[2], 256).unwrap_or_default();
                u64::from(ctx.lookup_internal_imp(isa, &q, false).is_some())
            }
            "performSelector:"
            | "performSelector:withObject:"
            | "performSelector:withObject:withObject:" => {
                let q = uc.read_cstr(a[2], 256).unwrap_or_default();
                if let Some(imp) = ctx.lookup_internal_imp(isa, &q, false) {
                    let _ = uc.reg_write(reg64::X0, receiver);
                    let _ = uc.reg_write(reg64::X1, a[2]);
                    let _ = uc.reg_write(reg64::X2, a[3]);
                    let _ = uc.reg_write(reg64::X3, a[4]);
                    *tail_call = Some(imp);
                }
                0
            }
            _ => {
                if ctx
                    .unimpl_logged
                    .insert(format!("-[{}.{}]", info.name, sel))
                {
                    log::debug!(target: "pc::macos", "UNIMPL instance method -[{} {}]", info.name, sel);
                }
                0
            }
        };
    }

    // 3. External Foundation/Cocoa class object
    if let Some(cls_name) = ctx.ext_classes.get(&receiver).cloned() {
        return dispatch_ext_class_method(ctx, uc, &cls_name, &sel, a);
    }

    // 4. Mach-O constant ObjC literals (__cfstring, __objc_intobj, __objc_arrayobj, __objc_dictobj)
    if receiver >= ctx.image_base && receiver < ctx.image_end {
        if let Some(s) = ctx.read_objc_string(uc, receiver) {
            return dispatch_nsstring_method(ctx, uc, receiver, &s, &sel, a);
        }
        if receiver >= ctx.intobj_range.0 && receiver < ctx.intobj_range.1 {
            let n = uc.read_u64(receiver + 16).unwrap_or(0) as i64;
            return match sel.as_str() {
                "intValue"
                | "integerValue"
                | "longLongValue"
                | "unsignedIntegerValue"
                | "unsignedIntValue"
                | "unsignedLongLongValue" => n as u64,
                "boolValue" => u64::from(n != 0),
                "stringValue" => ctx.alloc_synth(SyntheticObj::String(n.to_string())),
                "copy" | "retain" | "autorelease" => receiver,
                _ => 0,
            };
        }
        if receiver >= ctx.arrayobj_range.0 && receiver < ctx.arrayobj_range.1 {
            let count = uc.read_u64(receiver + 8).unwrap_or(0).min(4096) as usize;
            let objs_ptr = uc.read_u64(receiver + 16).unwrap_or(0);
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                items.push(uc.read_u64(objs_ptr + (i as u64) * 8).unwrap_or(0));
            }
            return dispatch_nsarray_method(ctx, uc, receiver, &items, &sel, a);
        }
        if receiver >= ctx.dictobj_range.0 && receiver < ctx.dictobj_range.1 {
            let count = uc.read_u64(receiver + 16).unwrap_or(0).min(4096) as usize;
            let keys_ptr = uc.read_u64(receiver + 24).unwrap_or(0);
            let vals_ptr = uc.read_u64(receiver + 32).unwrap_or(0);
            let mut map = HashMap::new();
            for i in 0..count {
                let k = uc.read_u64(keys_ptr + (i as u64) * 8).unwrap_or(0);
                let v = uc.read_u64(vals_ptr + (i as u64) * 8).unwrap_or(0);
                if let Some(ks) = ctx.read_objc_string(uc, k) {
                    map.insert(ks, v);
                }
            }
            return dispatch_nsdict_method(ctx, uc, receiver, &map, &sel, a);
        }
    }

    // 5. Synthetic Foundation object
    if let Some(obj) = ctx.synth_objs.get(&receiver).cloned() {
        return match obj {
            SyntheticObj::String(s) => dispatch_nsstring_method(ctx, uc, receiver, &s, &sel, a),
            SyntheticObj::Data(d) => dispatch_nsdata_method(ctx, uc, receiver, &d, &sel, a),
            SyntheticObj::Array(arr) => dispatch_nsarray_method(ctx, uc, receiver, &arr, &sel, a),
            SyntheticObj::Dict(map) => dispatch_nsdict_method(ctx, uc, receiver, &map, &sel, a),
            SyntheticObj::Number(n) => match sel.as_str() {
                "intValue"
                | "integerValue"
                | "longLongValue"
                | "unsignedIntegerValue"
                | "unsignedIntValue"
                | "unsignedLongLongValue" => n as u64,
                "boolValue" => u64::from(n != 0),
                "stringValue" => ctx.alloc_synth(SyntheticObj::String(n.to_string())),
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                "self" => receiver,
                _ => 0,
            },
            SyntheticObj::Date(secs) => match sel.as_str() {
                "timeIntervalSince1970" => {
                    // Return in D0!
                    let _ = uc.reg_write(RegisterARM64::D0 as c_int, secs.to_bits());
                    0
                }
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                "self" => receiver,
                _ => 0,
            },
            SyntheticObj::Uuid(u) => match sel.as_str() {
                "UUIDString" => ctx.alloc_synth(SyntheticObj::String(u)),
                "init" | "self" => receiver,
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                _ => 0,
            },
            SyntheticObj::Null => 0,
            SyntheticObj::Singleton(name) => {
                dispatch_singleton_method(ctx, uc, &name, &sel, a)
            }
            SyntheticObj::IosDelegate => dispatch_ios_delegate_method(ctx, uc, &sel, a, tail_call),
        };
    }

    if ctx.unimpl_logged.insert(format!("OBJ:{receiver:#x}:{sel}")) {
        log::debug!(target: "pc::macos", "UNIMPL objc_msgSend({receiver:#x}, {sel:?})");
    }
    0
}

fn dispatch_ext_class_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    cls: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match (cls, sel) {
        (_, "class" | "self") => a[0],
        (_, "alloc" | "allocWithZone:" | "new") => alloc_synthetic_for_class(ctx, cls),
        ("NSData" | "NSMutableData", "dataWithContentsOfFile:" | "dataWithContentsOfURL:") => 0,
        ("NSString" | "NSMutableString", "string" | "stringWithCapacity:") => {
            ctx.alloc_synth(SyntheticObj::String(String::new()))
        }
        ("NSString" | "NSMutableString", "defaultCStringEncoding") => 4, // NSUTF8StringEncoding
        (
            "NSString" | "NSMutableString",
            "stringWithUTF8String:" | "stringWithCString:encoding:",
        ) => {
            let s = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSString" | "NSMutableString", "stringWithString:") => {
            let s = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSString" | "NSMutableString", "stringWithFormat:") => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let formatted = format_nsstring(ctx, uc, &fmt, a[3]);
            ctx.alloc_synth(SyntheticObj::String(formatted))
        }
        ("NSData" | "NSMutableData", "data") => ctx.alloc_synth(SyntheticObj::Data(Vec::new())),
        ("NSData" | "NSMutableData", "dataWithBytes:length:" | "dataWithBytesNoCopy:length:") => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let bytes = if a[2] != 0 && len > 0 {
                uc.mem_read_vec(a[2], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            ctx.alloc_synth(SyntheticObj::Data(bytes))
        }
        ("NSData" | "NSMutableData", "dataWithData:") => {
            let bytes = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::Data(bytes))
        }
        ("NSMutableData", "dataWithCapacity:" | "dataWithLength:") => {
            let len = if sel == "dataWithLength:" {
                (a[2] as usize).min(4 * 1024 * 1024)
            } else {
                0
            };
            ctx.alloc_synth(SyntheticObj::Data(vec![0u8; len]))
        }
        ("NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet", "array" | "set") => {
            ctx.alloc_synth(SyntheticObj::Array(Vec::new()))
        }
        (
            "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet",
            "arrayWithObjects:count:" | "setWithObjects:count:",
        ) => {
            let count = (a[3] as usize).min(4096);
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                items.push(uc.read_u64(a[2] + (i as u64) * 8).unwrap_or(0));
            }
            ctx.alloc_synth(SyntheticObj::Array(items))
        }
        ("NSSet" | "NSMutableSet", "setWithArray:") => {
            if let Some(SyntheticObj::Array(items)) = ctx.synth_objs.get(&a[2]).cloned() {
                ctx.alloc_synth(SyntheticObj::Array(items))
            } else {
                ctx.alloc_synth(SyntheticObj::Array(Vec::new()))
            }
        }
        (
            "NSDictionary" | "NSMutableDictionary",
            "dictionary" | "dictionaryWithCapacity:" | "dictionaryWithObjectsAndKeys:",
        ) => ctx.alloc_synth(SyntheticObj::Dict(HashMap::new())),
        ("NSDictionary" | "NSMutableDictionary", "dictionaryWithObjects:forKeys:count:") => {
            let count = (a[4] as usize).min(4096);
            let mut map = HashMap::new();
            for i in 0..count {
                let v = uc.read_u64(a[2] + (i as u64) * 8).unwrap_or(0);
                let k = uc.read_u64(a[3] + (i as u64) * 8).unwrap_or(0);
                if let Some(ks) = ctx.read_objc_string(uc, k) {
                    map.insert(ks, v);
                }
            }
            ctx.alloc_synth(SyntheticObj::Dict(map))
        }
        (
            "NSNumber",
            "numberWithInt:"
            | "numberWithInteger:"
            | "numberWithLongLong:"
            | "numberWithUnsignedInt:"
            | "numberWithUnsignedInteger:"
            | "numberWithUnsignedLongLong:"
            | "numberWithBool:",
        ) => ctx.alloc_synth(SyntheticObj::Number(a[2] as i64)),
        ("NSNumber", "numberWithDouble:" | "numberWithFloat:") => {
            let bits = uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0);
            let f = f64::from_bits(bits);
            ctx.alloc_synth(SyntheticObj::Number(f as i64))
        }
        ("NSDate", "date") => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0);
            ctx.alloc_synth(SyntheticObj::Date(secs))
        }
        ("NSDate", "dateWithTimeIntervalSince1970:") => {
            let bits = uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0);
            ctx.alloc_synth(SyntheticObj::Date(f64::from_bits(bits)))
        }
        ("NSCharacterSet", "whitespaceCharacterSet" | "whitespaceAndNewlineCharacterSet") => {
            ctx.intern_singleton("NSCharacterSet")
        }
        ("ASIdentifierManager", "sharedManager") => ctx.intern_singleton("ASIdentifierManager"),
        ("NSTimeZone", "resetSystemTimeZone") => 0,
        ("NSLocale", "preferredLanguages") => {
            let lang = ctx.alloc_synth(SyntheticObj::String("zh-Hans-CN".into()));
            ctx.alloc_synth(SyntheticObj::Array(vec![lang]))
        }
        ("NSJSONSerialization", "isValidJSONObject:") => 1,
        ("NSJSONSerialization", "dataWithJSONObject:options:error:") => {
            ctx.alloc_synth(SyntheticObj::Data(b"{}".to_vec()))
        }
        (
            "NSKeyedArchiver",
            "archivedDataWithRootObject:"
            | "archivedDataWithRootObject:requiringSecureCoding:error:",
        ) => ctx.alloc_synth(SyntheticObj::Data(Vec::new())),
        ("NSBundle", "mainBundle") => ctx.intern_singleton("NSBundle"),
        ("UIDevice", "currentDevice") => ctx.intern_singleton("UIDevice"),
        ("UIScreen", "mainScreen") => ctx.intern_singleton("UIScreen"),
        ("UIApplication", "sharedApplication") => ctx.intern_singleton("UIApplication"),
        ("NSProcessInfo", "processInfo") => ctx.intern_singleton("NSProcessInfo"),
        ("NSFileManager", "defaultManager") => ctx.intern_singleton("NSFileManager"),
        ("NSUserDefaults", "standardUserDefaults") => ctx.intern_singleton("NSUserDefaults"),
        ("NSLocale", "currentLocale" | "autoupdatingCurrentLocale") => {
            ctx.intern_singleton("NSLocale")
        }
        ("NSTimeZone", "localTimeZone" | "systemTimeZone") => ctx.intern_singleton("NSTimeZone"),
        ("NSUUID", "UUID") => ctx.alloc_synth(SyntheticObj::Uuid(random_uuid_v4_upper())),
        ("NSNotificationCenter", "defaultCenter") => ctx.intern_singleton("NSNotificationCenter"),
        ("NSError", "errorWithDomain:code:userInfo:") => ctx.intern_singleton("NSError"),
        ("NSNull", "null") => ctx.alloc_synth_owned(SyntheticObj::Null),
        _ => {
            if ctx.unimpl_logged.insert(format!("+[{cls} {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL ext class method +[{cls} {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsstring_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    s: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "length" => s.len() as u64,
        "lengthOfBytesUsingEncoding:" => s.len() as u64,
        "characterAtIndex:" => s.as_bytes().get(a[2] as usize).copied().unwrap_or(0) as u64,
        "stringByTrimmingCharactersInSet:" => {
            ctx.alloc_synth(SyntheticObj::String(s.trim().to_string()))
        }
        "UTF8String" | "cStringUsingEncoding:" => {
            if let Some(&ptr) = ctx.cstr_cache.get(&handle) {
                return ptr;
            }
            if let Some(ptr) = ctx.heap.alloc(s.len() + 1, 8) {
                let _ = uc.mem_write(ptr, s.as_bytes());
                let _ = uc.mem_write(ptr + s.len() as u64, &[0]);
                ctx.cstr_cache.insert(handle, ptr);
                ptr
            } else {
                0
            }
        }
        "dataUsingEncoding:" => ctx.alloc_synth(SyntheticObj::Data(s.as_bytes().to_vec())),
        "isEqualToString:" | "isEqual:" => {
            let other = ctx.read_objc_string(uc, a[2]);
            u64::from(other.as_deref() == Some(s))
        }
        "initWithUTF8String:" | "initWithCString:encoding:" => {
            let v = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithBytes:length:encoding:" => {
            let bytes = uc
                .mem_read_vec(a[2], (a[3] as usize).min(1024 * 1024))
                .unwrap_or_default();
            let v = String::from_utf8_lossy(&bytes).into_owned();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithData:encoding:" => {
            let bytes = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            let v = String::from_utf8_lossy(&bytes).into_owned();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithFormat:arguments:" => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.synth_objs.insert(handle, SyntheticObj::String(fmt));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "stringByAppendingString:" => {
            let other = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(format!("{s}{other}")))
        }
        "appendString:" => {
            let other = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.synth_objs
                .insert(handle, SyntheticObj::String(format!("{s}{other}")));
            ctx.invalidate_cstr_cache(handle);
            0
        }
        "appendFormat:" => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let rendered = format_nsstring(ctx, uc, &fmt, a[3]);
            ctx.synth_objs
                .insert(handle, SyntheticObj::String(format!("{s}{rendered}")));
            ctx.invalidate_cstr_cache(handle);
            0
        }
        "stringByReplacingOccurrencesOfString:withString:" => {
            let from = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let to = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let replaced = if from.is_empty() {
                s.to_string()
            } else {
                s.replace(&from, &to)
            };
            ctx.alloc_synth(SyntheticObj::String(replaced))
        }
        "lowercaseString" => ctx.alloc_synth(SyntheticObj::String(s.to_ascii_lowercase())),
        "uppercaseString" => ctx.alloc_synth(SyntheticObj::String(s.to_ascii_uppercase())),
        "hasPrefix:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.starts_with(&p))
        }
        "hasSuffix:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.ends_with(&p))
        }
        "containsString:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.contains(&p))
        }
        "intValue" | "integerValue" | "longLongValue" => {
            s.trim().parse::<i64>().unwrap_or(0) as u64
        }
        "componentsSeparatedByString:" => {
            let sep = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let parts: Vec<u64> = if sep.is_empty() {
                vec![ctx.alloc_synth(SyntheticObj::String(s.to_string()))]
            } else {
                s.split(&sep)
                    .map(|p| ctx.alloc_synth(SyntheticObj::String(p.to_string())))
                    .collect()
            };
            ctx.alloc_synth(SyntheticObj::Array(parts))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "description" => ctx.alloc_synth(SyntheticObj::String(s.to_string())),
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::String(s.to_string()))
        }
        "isKindOfClass:" => {
            if let Some(cls_name) = ctx.ext_classes.get(&a[2]) {
                u64::from(matches!(
                    cls_name.as_str(),
                    "NSString" | "NSMutableString" | "NSObject"
                ))
            } else {
                0
            }
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSString {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSString {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsdata_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    d: &[u8],
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "length" => d.len() as u64,
        "bytes" | "mutableBytes" => {
            if let Some(&ptr) = ctx.data_cache.get(&handle) {
                return ptr;
            }
            if let Some(ptr) = ctx.heap.alloc(d.len().max(16), 16) {
                if !d.is_empty() {
                    let _ = uc.mem_write(ptr, d);
                }
                ctx.data_cache.insert(handle, ptr);
                ptr
            } else {
                0
            }
        }
        "getBytes:length:" => {
            let n = (a[3] as usize).min(d.len());
            if a[2] != 0 && n > 0 {
                let _ = uc.mem_write(a[2], &d[..n]);
            }
            0
        }
        "appendBytes:length:" => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let mut next = d.to_vec();
            if a[2] != 0
                && len > 0
                && let Ok(extra) = uc.mem_read_vec(a[2], len)
            {
                next.extend_from_slice(&extra);
            }
            ctx.synth_objs.insert(handle, SyntheticObj::Data(next));
            ctx.invalidate_data_cache(handle);
            0
        }
        "appendData:" => {
            let mut next = d.to_vec();
            if let Some(extra) = ctx.read_objc_data(uc, a[2]) {
                next.extend_from_slice(&extra);
            }
            ctx.synth_objs.insert(handle, SyntheticObj::Data(next));
            ctx.invalidate_data_cache(handle);
            0
        }
        "subdataWithRange:" => {
            let loc = a[2] as usize;
            let len = a[3] as usize;
            let end = loc.saturating_add(len).min(d.len());
            let sub = if loc < d.len() {
                d[loc..end].to_vec()
            } else {
                Vec::new()
            };
            ctx.alloc_synth(SyntheticObj::Data(sub))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Data(d.to_vec()))
        }
        "initWithBytes:length:" => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let bytes = if a[2] != 0 && len > 0 {
                uc.mem_read_vec(a[2], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            ctx.synth_objs.insert(handle, SyntheticObj::Data(bytes));
            ctx.invalidate_data_cache(handle);
            handle
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSData {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSData {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsarray_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    arr: &[u64],
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "count" => arr.len() as u64,
        "objectAtIndex:" | "objectAtIndexedSubscript:" => {
            arr.get(a[2] as usize).copied().unwrap_or(0)
        }
        "firstObject" | "anyObject" => arr.first().copied().unwrap_or(0),
        "lastObject" => arr.last().copied().unwrap_or(0),
        "allObjects" => ctx.alloc_synth(SyntheticObj::Array(arr.to_vec())),
        "addObject:" => {
            ctx.objc_retain(a[2]);
            let mut next = arr.to_vec();
            next.push(a[2]);
            ctx.synth_objs.insert(handle, SyntheticObj::Array(next));
            0
        }
        "addObjectsFromArray:" => {
            if let Some(SyntheticObj::Array(extra)) = ctx.synth_objs.get(&a[2]).cloned() {
                for &item in &extra {
                    ctx.objc_retain(item);
                }
                let mut next = arr.to_vec();
                next.extend_from_slice(&extra);
                ctx.synth_objs.insert(handle, SyntheticObj::Array(next));
            }
            0
        }
        "containsObject:" => {
            if let Some(needle) = ctx.read_objc_string(uc, a[2]) {
                return u64::from(
                    arr.iter()
                        .any(|&h| ctx.read_objc_string(uc, h).as_deref() == Some(needle.as_str())),
                );
            }
            u64::from(arr.contains(&a[2]))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Array(arr.to_vec()))
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSArray {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSArray {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsdict_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    map: &HashMap<String, u64>,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "count" => map.len() as u64,
        "objectForKey:" | "objectForKeyedSubscript:" | "valueForKey:" => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            map.get(&k).copied().unwrap_or(0)
        }
        "setObject:forKey:" | "setValue:forKey:" => {
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let mut next = map.clone();
            let prev = if a[2] == 0 {
                next.remove(&k)
            } else {
                ctx.objc_retain(a[2]);
                next.insert(k, a[2])
            };
            ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
            if let Some(old) = prev {
                ctx.objc_release(old);
            }
            0
        }
        "setObject:forKeyedSubscript:" => {
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let mut next = map.clone();
            ctx.objc_retain(a[2]);
            let prev = next.insert(k, a[2]);
            ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
            if let Some(old) = prev {
                ctx.objc_release(old);
            }
            0
        }
        "addEntriesFromDictionary:" => {
            if let Some(SyntheticObj::Dict(other)) = ctx.synth_objs.get(&a[2]).cloned() {
                let mut next = map.clone();
                let mut replaced = Vec::new();
                for (k, v) in other {
                    ctx.objc_retain(v);
                    if let Some(old) = next.insert(k, v) {
                        replaced.push(old);
                    }
                }
                ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
                for old in replaced {
                    ctx.objc_release(old);
                }
            }
            0
        }
        "allKeys" => {
            let keys: Vec<u64> = map
                .keys()
                .map(|k| ctx.alloc_synth(SyntheticObj::String(k.clone())))
                .collect();
            ctx.alloc_synth(SyntheticObj::Array(keys))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Dict(map.clone()))
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSDictionary {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSDictionary {sel}]");
            }
            0
        }
    }
}

fn dispatch_singleton_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    name: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match (name, sel) {
        ("NSBundle", "bundleIdentifier") => {
            let bid = ctx.profile.bundle_id.clone();
            ctx.alloc_synth(SyntheticObj::String(bid))
        }
        ("NSBundle", "bundlePath" | "resourcePath") => {
            let bp = ctx.profile.bundle_path.clone();
            ctx.alloc_synth(SyntheticObj::String(bp))
        }
        ("NSBundle", "executablePath") => {
            let ep = ctx.profile.exec_path.clone();
            ctx.alloc_synth(SyntheticObj::String(ep))
        }
        ("NSBundle", "pathForResource:ofType:") => 0,
        ("NSBundle", "infoDictionary") => {
            let bid = ctx.profile.bundle_id.clone();
            let sv = ctx.profile.short_version.clone();
            let bv = ctx.profile.bundle_version.clone();
            let mut m = HashMap::new();
            m.insert(
                "CFBundleIdentifier".into(),
                ctx.alloc_synth(SyntheticObj::String(bid)),
            );
            m.insert(
                "CFBundleShortVersionString".into(),
                ctx.alloc_synth(SyntheticObj::String(sv)),
            );
            m.insert(
                "CFBundleVersion".into(),
                ctx.alloc_synth(SyntheticObj::String(bv)),
            );
            ctx.alloc_synth(SyntheticObj::Dict(m))
        }
        ("UIDevice", "systemVersion") => {
            let sv = ctx.profile.system_version.clone();
            ctx.alloc_synth(SyntheticObj::String(sv))
        }
        ("UIDevice", "systemName") => {
            let sn = ctx.profile.system_name.clone();
            ctx.alloc_synth(SyntheticObj::String(sn))
        }
        ("UIDevice", "model" | "localizedModel" | "name") => {
            let m = ctx.profile.model.clone();
            ctx.alloc_synth(SyntheticObj::String(m))
        }
        ("UIDevice", "userInterfaceIdiom") => ctx.profile.idiom,
        ("UIDevice", "identifierForVendor") => {
            let idfv = ctx.profile.idfv_uuid.clone();
            ctx.alloc_synth(SyntheticObj::Uuid(idfv))
        }
        ("UIDevice", "batteryLevel") => {
            let _ = uc.reg_write(RegisterARM64::S0 as c_int, 0.85f32.to_bits() as u64);
            0
        }
        ("UIDevice", "batteryState") => 1,
        ("UIDevice", "setBatteryMonitoringEnabled:") => 0,
        ("UIScreen", "bounds") => {
            // CGRect { origin: (0,0), size: (w, h) } returned in D0..D3 on ARM64
            let (w, h) = if ctx.profile.idiom == 1 {
                (1024.0f64, 1366.0f64)
            } else {
                (393.0f64, 852.0f64)
            };
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 0.0f64.to_bits());
            let _ = uc.reg_write(RegisterARM64::D1 as c_int, 0.0f64.to_bits());
            let _ = uc.reg_write(RegisterARM64::D2 as c_int, w.to_bits());
            let _ = uc.reg_write(RegisterARM64::D3 as c_int, h.to_bits());
            0
        }
        ("UIScreen", "scale") => {
            let s = if ctx.profile.idiom == 1 {
                2.0f64
            } else {
                3.0f64
            };
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, s.to_bits());
            0
        }
        ("UIScreen", "brightness") => {
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 0.5f64.to_bits());
            0
        }
        ("ASIdentifierManager", "advertisingIdentifier") => {
            // Official iOS returns all-zero IDFA when tracking is disabled.
            ctx.alloc_synth(SyntheticObj::Uuid(
                "00000000-0000-0000-0000-000000000000".into(),
            ))
        }
        ("ASIdentifierManager", "isAdvertisingTrackingEnabled") => 0,
        ("NSProcessInfo", "physicalMemory") => 6u64 * 1024 * 1024 * 1024,
        ("NSLocale", "objectForKey:") => ctx.alloc_synth(SyntheticObj::String("CN".into())),
        ("NSNumberFormatter", "stringFromNumber:") => {
            if let Some(SyntheticObj::Number(n)) = ctx.synth_objs.get(&a[2]).cloned() {
                ctx.alloc_synth(SyntheticObj::String(n.to_string()))
            } else {
                ctx.alloc_synth(SyntheticObj::String("0".into()))
            }
        }
        ("NSFileManager", "attributesOfFileSystemForPath:error:") => {
            let total = ctx.alloc_synth(SyntheticObj::Number(256i64 * 1024 * 1024 * 1024));
            let free = ctx.alloc_synth(SyntheticObj::Number(120i64 * 1024 * 1024 * 1024));
            let nodes = ctx.alloc_synth(SyntheticObj::Number(4_000_000_000));
            let free_nodes = ctx.alloc_synth(SyntheticObj::Number(3_990_000_000));
            let mut map = HashMap::new();
            map.insert("NSFileSystemSize".into(), total);
            map.insert("NSFileSystemFreeSize".into(), free);
            map.insert("NSFileSystemNodes".into(), nodes);
            map.insert("NSFileSystemFreeNodes".into(), free_nodes);
            ctx.alloc_synth(SyntheticObj::Dict(map))
        }
        ("NSProcessInfo", "operatingSystemVersionString") => {
            let s = if ctx.profile.is_ios {
                format!("Version {} (Build 21G93)", ctx.profile.system_version)
            } else {
                "Version 14.5 (Build 23F79)".into()
            };
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSProcessInfo", "processName") => ctx.alloc_synth(SyntheticObj::String("QQ".into())),
        ("NSProcessInfo", "hostName") => {
            let h = if ctx.profile.is_ios {
                format!("{}.local", ctx.profile.model)
            } else {
                "MacBook-Pro.local".into()
            };
            ctx.alloc_synth(SyntheticObj::String(h))
        }
        ("NSProcessInfo", "systemUptime") => {
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 86400.0f64.to_bits());
            0
        }
        ("NSUUID", "UUIDString") => {
            ctx.alloc_synth(SyntheticObj::String(random_uuid_v4_upper()))
        }
        ("NSTimeZone", "name") => ctx.alloc_synth(SyntheticObj::String("Asia/Shanghai".into())),
        ("NSTimeZone", "secondsFromGMT") => 28800,
        ("NSLocale", "localeIdentifier") => ctx.alloc_synth(SyntheticObj::String("zh_CN".into())),
        (
            "NSNotificationCenter",
            "addObserver:selector:name:object:" | "addObserverForName:object:queue:usingBlock:",
        ) => 0,
        (
            "NSUserDefaults",
            "dataForKey:" | "objectForKey:" | "stringForKey:" | "dictionaryForKey:",
        ) => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.user_defaults.get(&k).copied().unwrap_or(0)
        }
        ("NSUserDefaults", "boolForKey:" | "integerForKey:") => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            match ctx
                .user_defaults
                .get(&k)
                .and_then(|h| ctx.synth_objs.get(h))
            {
                Some(SyntheticObj::Number(n)) => *n as u64,
                Some(SyntheticObj::String(s)) => s.parse::<i64>().unwrap_or(0) as u64,
                _ => 0,
            }
        }
        ("NSUserDefaults", "initWithSuiteName:") => ctx.intern_singleton("NSUserDefaults"),
        ("NSUserDefaults", "setObject:forKey:") => {
            let val = a[2];
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            if !k.is_empty() {
                let prev = if val == 0 {
                    ctx.user_defaults.remove(&k)
                } else {
                    ctx.objc_retain(val);
                    ctx.user_defaults.insert(k, val)
                };
                if let Some(old) = prev {
                    ctx.objc_release(old);
                }
            }
            1
        }
        ("NSUserDefaults", "setBool:forKey:" | "setInteger:forKey:") => {
            let val = a[2] as i64;
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            if !k.is_empty() {
                let h = ctx.alloc_synth_owned(SyntheticObj::Number(val));
                if let Some(old) = ctx.user_defaults.insert(k, h) {
                    ctx.objc_release(old);
                }
            }
            1
        }
        ("NSUserDefaults", "removeObjectForKey:") => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(old) = ctx.user_defaults.remove(&k) {
                ctx.objc_release(old);
            }
            1
        }
        ("NSUserDefaults", "synchronize") => 1,
        ("NSError", "description" | "localizedDescription") => {
            ctx.alloc_synth(SyntheticObj::String("Error".into()))
        }
        ("NSFileManager", "fileExistsAtPath:" | "fileExistsAtPath:isDirectory:") => 0,
        ("UIApplication", "applicationState") => 0, // UIApplicationStateActive
        _ => {
            if ctx.unimpl_logged.insert(format!("-[{name} {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL singleton -[{name} {sel}]");
            }
            0
        }
    }
}

fn dispatch_ios_delegate_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    sel: &str,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    match sel {
        "sendMessageWithCmd:data:callbackId:" => {
            let cmd = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let body = ctx.read_objc_data(uc, a[3]).unwrap_or_default();
            let callback_id = a[4] as i64;
            if ctx.debug {
                log::debug!(target: "ios", "channel sendMessage cmd={cmd:?} body={}B callback_id={callback_id}",
                    body.len()
                );
            }
            ctx.pending_callbacks.push(SsoPacket {
                cmd,
                body: crate::crypto::hex::encode_lower(&body),
                callback_id,
            });
            1
        }
        "getIsLogin" => u64::from(!ctx.current_uin.is_empty() && ctx.current_uin != "0"),
        "setStringValue:forKey:" => {
            let val = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.delegate_kv_str.insert(key, val);
            1
        }
        "getStringValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(val) = ctx.delegate_kv_str.get(&key).cloned() {
                ctx.alloc_synth(SyntheticObj::String(val))
            } else {
                0
            }
        }
        "setBytesValue:forKey:" => {
            let val = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.delegate_kv_bytes.insert(key, val);
            1
        }
        "getBytesValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(val) = ctx.delegate_kv_bytes.get(&key).cloned() {
                ctx.alloc_synth(SyntheticObj::Data(val))
            } else {
                0
            }
        }
        "setDictValueForKey:forKey:" => {
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.objc_retain(a[2]);
            if let Some(old) = ctx.delegate_kv_dict.insert(key, a[2]) {
                ctx.objc_release(old);
            }
            1
        }
        "getDictValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.delegate_kv_dict.get(&key).copied().unwrap_or(0)
        }
        "logHandler" => ctx.ios_log_cb,
        "onCMDWhiteListUpdate" => ctx.ios_cmd_whitelist_cb,
        "updateGuid" => ctx.ios_update_guid_cb,
        "updateQ36" => ctx.ios_update_q36_cb,
        "asyncGetGuid:" => {
            let block = a[2];
            if block != 0 {
                let invoke = uc.read_u64(block + 16).unwrap_or(0);
                if invoke != 0 {
                    let guid_str = ctx.alloc_synth(SyntheticObj::String(ctx.current_guid.clone()));
                    let _ = uc.reg_write(reg64::X0, block);
                    let _ = uc.reg_write(reg64::X1, guid_str);
                    *tail_call = Some(invoke);
                }
            }
            0
        }
        "isNetworkReachable" => 1,
        "networkStatus" => 1,
        "getSelfUin" => ctx.alloc_synth(SyntheticObj::String(ctx.current_uin.clone())),
        "continuousCrashCount" => 0,
        "respondsToSelector:" => {
            let q = uc.read_cstr(a[2], 256).unwrap_or_default();
            u64::from(matches!(
                q.as_str(),
                "sendMessageWithCmd:data:callbackId:"
                    | "getIsLogin"
                    | "setStringValue:forKey:"
                    | "getStringValueForKey:"
                    | "setBytesValue:forKey:"
                    | "getBytesValueForKey:"
                    | "setDictValueForKey:forKey:"
                    | "getDictValueForKey:"
                    | "logHandler"
                    | "onCMDWhiteListUpdate"
                    | "updateGuid"
                    | "asyncGetGuid:"
                    | "updateQ36"
                    | "continuousCrashCount"
                    | "isNetworkReachable"
                    | "networkStatus"
                    | "getSelfUin"
            ))
        }
        "retain" | "autorelease" | "self" => a[0],
        "release" => 0,
        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(format!("-[IosDelegate {sel}]")) {
                log::debug!(target: "ios", "UNIMPL delegate method {sel}");
            }
            0
        }
    }
}

fn format_nsstring(ctx: &MacEmuCtx, uc: &UcArm64, fmt: &str, arg0: u64) -> String {
    if fmt == "%@" {
        return ctx.read_objc_string(uc, arg0).unwrap_or_default();
    }
    if fmt.contains("%@") {
        let s = ctx.read_objc_string(uc, arg0).unwrap_or_default();
        return fmt.replacen("%@", &s, 1);
    }
    fmt.to_string()
}

// Darwin libc++ std::__1::basic_string<char> (64-bit little-endian, normal layout):
// Short string: byte[23] & 0x80 == 0, len = byte[23], data at bytes[0..len]
// Long string:  byte[23] & 0x80 != 0, ptr at [0..8], size at [8..16], cap|(1<<63) at [16..24]
fn libcpp_darwin_string_read(uc: &UcArm64, addr: u64) -> Vec<u8> {
    if addr == 0 {
        return Vec::new();
    }
    let Ok(raw) = uc.mem_read_vec(addr, 24) else {
        return Vec::new();
    };
    if (raw[23] & 0x80) == 0 {
        let len = (raw[23] as usize).min(22);
        raw[..len].to_vec()
    } else {
        let ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..16].try_into().unwrap()) as usize;
        if ptr != 0 && len < 16 * 1024 * 1024 {
            uc.mem_read_vec(ptr, len).unwrap_or_default()
        } else {
            Vec::new()
        }
    }
}

fn libcpp_darwin_string_init(ctx: &mut MacEmuCtx, uc: &UcArm64, addr: u64, data: &[u8]) {
    if addr == 0 {
        return;
    }
    if data.len() <= 22 {
        let mut raw = [0u8; 24];
        raw[..data.len()].copy_from_slice(data);
        raw[23] = data.len() as u8;
        let _ = uc.mem_write(addr, &raw);
    } else {
        let cap = align_up(data.len() + 1, 16);
        if let Some(ptr) = ctx.heap.alloc(cap, 16) {
            let _ = uc.mem_write(ptr, data);
            let _ = uc.mem_write(ptr + data.len() as u64, &[0]);
            let mut raw = [0u8; 24];
            raw[0..8].copy_from_slice(&ptr.to_le_bytes());
            raw[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
            let cap_tagged = (cap as u64) | (1u64 << 63);
            raw[16..24].copy_from_slice(&cap_tagged.to_le_bytes());
            let _ = uc.mem_write(addr, &raw);
        }
    }
}

fn libcpp_darwin_string_replace(ctx: &mut MacEmuCtx, uc: &UcArm64, addr: u64, data: &[u8]) {
    if addr == 0 {
        return;
    }
    if let Ok(raw) = uc.mem_read_vec(addr, 24)
        && (raw[23] & 0x80) != 0
    {
        let old_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let old_cap = (u64::from_le_bytes(raw[16..24].try_into().unwrap()) & !(1u64 << 63)) as usize;
        if let Some(alloc_cap) = ctx.heap.size_of(old_ptr) {
            let usable = old_cap.min(alloc_cap);
            if data.len() > 22 && data.len() < usable {
                let _ = uc.mem_write(old_ptr, data);
                let _ = uc.mem_write(old_ptr + data.len() as u64, &[0]);
                let _ = uc.write_u64(addr + 8, data.len() as u64);
                return;
            }
            ctx.heap.free(old_ptr);
        }
    }
    libcpp_darwin_string_init(ctx, uc, addr, data);
}

fn libcpp_darwin_string_assign(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    this: u64,
    src: u64,
    len: usize,
    replace: bool,
) {
    let data = if src != 0 && len > 0 {
        uc.mem_read_vec(src, len.min(16 * 1024 * 1024))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if replace {
        libcpp_darwin_string_replace(ctx, uc, this, &data);
    } else {
        libcpp_darwin_string_init(ctx, uc, this, &data);
    }
}

fn simple_format_c(uc: &UcArm64, fmt: &str, args: &[u64]) -> String {
    let mut out = String::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut arg_idx = 0;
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
        // Parse flags/width/precision/length
        let mut zero_pad = false;
        let mut left_align = false;
        let mut width: usize = 0;
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            if bytes[i] == b'0' {
                zero_pad = true;
            } else if bytes[i] == b'-' {
                left_align = true;
            }
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'*' {
            width = args.get(arg_idx).copied().unwrap_or(0) as usize;
            arg_idx += 1;
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                width = width.saturating_mul(10) + (bytes[i] - b'0') as usize;
                i += 1;
            }
        }
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                precision = Some(args.get(arg_idx).copied().unwrap_or(0) as usize);
                arg_idx += 1;
                i += 1;
            } else {
                let mut p = 0usize;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    p = p.saturating_mul(10) + (bytes[i] - b'0') as usize;
                    i += 1;
                }
                precision = Some(p);
            }
        }
        let mut is_long = false;
        let mut is_short = 0u8;
        while i < bytes.len() && matches!(bytes[i], b'l' | b'h' | b'z' | b'j' | b't') {
            if matches!(bytes[i], b'l' | b'z' | b'j' | b't') {
                is_long = true;
            } else if bytes[i] == b'h' {
                is_short = is_short.saturating_add(1);
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let v = args.get(arg_idx).copied().unwrap_or(0);
        arg_idx += 1;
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
            b'd' | b'i' => {
                let signed = if is_long {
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
                let val = if is_long {
                    v
                } else if is_short >= 2 {
                    v as u8 as u64
                } else if is_short == 1 {
                    v as u16 as u64
                } else {
                    v as u32 as u64
                };
                let digits = match spec {
                    b'u' => format!("{val}"),
                    b'x' => format!("{val:x}"),
                    b'X' => format!("{val:X}"),
                    _ => format!("{val:o}"),
                };
                apply_int_prec("", digits, val == 0)
            }
            b'p' => format!("{v:#x}"),
            b'c' => ((v as u8) as char).to_string(),
            b's' => {
                let s = uc.read_cstr(v, 4096).unwrap_or_default();
                if let Some(p) = precision {
                    s.chars().take(p).collect()
                } else {
                    s
                }
            }
            _ => String::new(),
        };
        if width > piece.len() {
            let effective_zero = zero_pad && !left_align && !(is_int_spec && precision.is_some());
            let pad_ch = if effective_zero { '0' } else { ' ' };
            if left_align {
                out.push_str(&piece);
                for _ in 0..(width - piece.len()) {
                    out.push(' ');
                }
            } else if effective_zero && piece.starts_with('-') {
                out.push('-');
                for _ in 0..(width - piece.len()) {
                    out.push('0');
                }
                out.push_str(&piece[1..]);
            } else {
                for _ in 0..(width - piece.len()) {
                    out.push(pad_ch);
                }
                out.push_str(&piece);
            }
        } else {
            out.push_str(&piece);
        }
    }
    out
}

fn parse_c_int(s: &str, base: u32) -> i64 {
    parse_c_int_with_len(s, base).0
}

fn parse_c_int_with_len(s: &str, base: u32) -> (i64, usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let (val, end) = parse_c_digits(bytes, i, base);
    let signed = if neg {
        (val as i64).wrapping_neg()
    } else {
        val as i64
    };
    (signed, end)
}

fn parse_c_uint_with_len(s: &str, base: u32) -> (u64, usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'+' {
        i += 1;
    }
    parse_c_digits(bytes, i, base)
}

fn parse_c_digits(bytes: &[u8], mut i: usize, mut base: u32) -> (u64, usize) {
    if base == 0 {
        if i + 1 < bytes.len() && bytes[i] == b'0' && matches!(bytes[i + 1], b'x' | b'X') {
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
        && matches!(bytes[i + 1], b'x' | b'X')
    {
        i += 2;
    }
    let mut acc = 0u64;
    while i < bytes.len() {
        let Some(d) = (bytes[i] as char).to_digit(base) else {
            break;
        };
        acc = acc.wrapping_mul(base as u64).wrapping_add(d as u64);
        i += 1;
    }
    (acc, i)
}

fn next_prime(n: u64) -> u64 {
    if n <= 2 {
        return 2;
    }
    let mut cand = if n.is_multiple_of(2) { n + 1 } else { n };
    loop {
        let mut is_p = true;
        let mut d = 3u64;
        while d * d <= cand {
            if cand % d == 0 {
                is_p = false;
                break;
            }
            d += 2;
        }
        if is_p {
            return cand;
        }
        cand += 2;
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

struct MappedSeg {
    vm_start: u64,
    vm_end: u64,
    prot: u32,
    mem: HostMmap,
}

impl MappedSeg {
    fn slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.mem.as_ptr().cast::<u8>(), self.mem.len()) }
    }

    fn write_u64(&mut self, va: u64, val: u64) -> bool {
        if va < self.vm_start || va + 8 > self.vm_end {
            return false;
        }
        let off = (va - self.vm_start) as usize;
        let s = self.mem.as_mut_slice();
        if off + 8 <= s.len() {
            s[off..off + 8].copy_from_slice(&val.to_le_bytes());
            return true;
        }
        false
    }
}

fn segs_read_u64(segs: &[MappedSeg], va: u64) -> Option<u64> {
    for seg in segs {
        if va >= seg.vm_start && va + 8 <= seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            return s
                .get(off..off + 8)
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        }
    }
    None
}

fn segs_read_u32(segs: &[MappedSeg], va: u64) -> Option<u32> {
    for seg in segs {
        if va >= seg.vm_start && va + 4 <= seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            return s
                .get(off..off + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        }
    }
    None
}

fn segs_read_i32(segs: &[MappedSeg], va: u64) -> Option<i32> {
    segs_read_u32(segs, va).map(|v| v as i32)
}

fn segs_read_cstr(segs: &[MappedSeg], va: u64) -> String {
    for seg in segs {
        if va >= seg.vm_start && va < seg.vm_end {
            let off = (va - seg.vm_start) as usize;
            let s = seg.slice();
            if off >= s.len() {
                return String::new();
            }
            let max_end = (off + 512).min(s.len());
            let end = s[off..max_end]
                .iter()
                .position(|&b| b == 0)
                .map(|p| off + p)
                .unwrap_or(max_end);
            return String::from_utf8_lossy(&s[off..end]).into_owned();
        }
    }
    String::new()
}

fn segs_write_u64(segs: &mut [MappedSeg], va: u64, val: u64) {
    for seg in segs {
        if seg.write_u64(va, val) {
            return;
        }
    }
}

fn parse_ios_method_list(segs: &[MappedSeg], ml_va: u64, out: &mut HashMap<String, u64>) {
    if ml_va == 0 {
        return;
    }
    let Some(entsize_flags) = segs_read_u32(segs, ml_va) else {
        return;
    };
    let Some(count) = segs_read_u32(segs, ml_va + 4) else {
        return;
    };
    let is_small = (entsize_flags & 0x8000_0000) != 0;
    let is_direct = (entsize_flags & 0x4000_0000) != 0;
    let entsize = (entsize_flags & 0xffff) as u64;
    if entsize == 0 {
        return;
    }
    for i in 0..(count as u64).min(2048) {
        let e_va = ml_va + 8 + i * entsize;
        if is_small {
            let Some(name_rel) = segs_read_i32(segs, e_va) else {
                break;
            };
            let Some(imp_rel) = segs_read_i32(segs, e_va + 8) else {
                break;
            };
            let sel_va = (e_va as i64 + name_rel as i64) as u64;
            let sel_name = if is_direct {
                segs_read_cstr(segs, sel_va)
            } else if let Some(ptr) = segs_read_u64(segs, sel_va) {
                segs_read_cstr(segs, ptr)
            } else {
                segs_read_cstr(segs, sel_va)
            };
            let imp_va = ((e_va as i64) + 8 + imp_rel as i64) as u64;
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        } else {
            let Some(name_va) = segs_read_u64(segs, e_va) else {
                break;
            };
            let Some(imp_va) = segs_read_u64(segs, e_va + 16) else {
                break;
            };
            let sel_name = segs_read_cstr(segs, name_va);
            if !sel_name.is_empty() {
                out.insert(sel_name, imp_va);
            }
        }
    }
}

fn parse_ios_objc_classes(
    segs: &[MappedSeg],
    cl_va: u64,
    cl_sz: u64,
    out: &mut HashMap<u64, ObjcClassInfo>,
    by_name: &mut HashMap<String, u64>,
) {
    let count = (cl_sz / 8) as usize;
    for i in 0..count {
        let Some(cls_va) = segs_read_u64(segs, cl_va + (i as u64) * 8) else {
            continue;
        };
        let Some(isa_va) = segs_read_u64(segs, cls_va) else {
            continue;
        };
        let Some(super_va) = segs_read_u64(segs, cls_va + 8) else {
            continue;
        };
        let Some(bits) = segs_read_u64(segs, cls_va + 32) else {
            continue;
        };
        let ro_va = bits & !7;
        let Some(name_va) = segs_read_u64(segs, ro_va + 24) else {
            continue;
        };
        let name = segs_read_cstr(segs, name_va);
        if !(name.starts_with("FGE")
            || name.starts_with("O3")
            || name.starts_with("QQSec")
            || name.starts_with("Est"))
        {
            continue;
        }
        let instance_size = segs_read_u32(segs, ro_va + 8).unwrap_or(64) as usize;
        let inst_ml_va = segs_read_u64(segs, ro_va + 32).unwrap_or(0);
        let mut instance_methods = HashMap::new();
        parse_ios_method_list(segs, inst_ml_va, &mut instance_methods);

        let mut class_methods = HashMap::new();
        if let Some(m_bits) = segs_read_u64(segs, isa_va + 32) {
            let m_ro_va = m_bits & !7;
            if let Some(cls_ml_va) = segs_read_u64(segs, m_ro_va + 32) {
                parse_ios_method_list(segs, cls_ml_va, &mut class_methods);
            }
        }
        by_name.insert(name.clone(), cls_va);
        out.insert(
            cls_va,
            ObjcClassInfo {
                name,
                superclass: super_va,
                instance_size,
                instance_methods,
                class_methods,
            },
        );
    }
}

fn apply_ios_dyld_bind<F>(
    stream: &[u8],
    seg_vms: &[u64],
    mapped: &mut [MappedSeg],
    skip_ranges: &[(u64, u64)],
    resolve: &mut F,
) -> Result<()>
where
    F: FnMut(&str, u64) -> Result<Option<u64>>,
{
    let mut p = 0usize;
    let end = stream.len();
    let mut seg_idx = 0usize;
    let mut seg_off = 0u64;
    let mut addend = 0i64;
    let mut sym = String::new();

    let mut do_bind = |mapped: &mut [MappedSeg],
                       seg_idx: usize,
                       seg_off: u64,
                       sym: &str,
                       addend: i64|
     -> Result<()> {
        if sym.is_empty() {
            return Ok(());
        }
        let base = seg_vms.get(seg_idx).copied().unwrap_or(0);
        let va = base.wrapping_add(seg_off);
        for &(s, e) in skip_ranges {
            if va >= s && va < e {
                return Ok(());
            }
        }
        if let Some(val) = resolve(sym, va)? {
            segs_write_u64(mapped, va, val.wrapping_add(addend as u64));
        }
        Ok(())
    };

    while p < end {
        let byte = stream[p];
        p += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 => {}
            0x10 | 0x30 | 0x50 => {}
            0x20 => {
                let _ = read_uleb(stream, &mut p);
            }
            0x40 => {
                let nul = stream[p..end]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|i| p + i)
                    .unwrap_or(end);
                sym = String::from_utf8_lossy(&stream[p..nul]).into_owned();
                p = (nul + 1).min(end);
            }
            0x60 => addend = read_sleb(stream, &mut p),
            0x70 => {
                seg_idx = imm as usize;
                seg_off = read_uleb(stream, &mut p);
            }
            0x80 => seg_off = seg_off.wrapping_add(read_uleb(stream, &mut p)),
            0x90 => {
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off += 8;
            }
            0xa0 => {
                let skip = read_uleb(stream, &mut p);
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + skip);
            }
            0xb0 => {
                do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                seg_off = seg_off.wrapping_add(8 + (imm as u64) * 8);
            }
            0xc0 => {
                let count = read_uleb(stream, &mut p);
                let skip = read_uleb(stream, &mut p);
                for _ in 0..count {
                    do_bind(mapped, seg_idx, seg_off, &sym, addend)?;
                    seg_off = seg_off.wrapping_add(8 + skip);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Local Unicorn ARM64 signer for iOS (iPhone / iPad) QQ Mach-O executables (`Payload/QQ.app/QQ`).
pub struct IosSigner {
    uc: Box<UcArm64>,
    ctx: Box<MacEmuCtx>,
    bundle: IosBundleInfo,
    fgesdk_cls: u64,
    fgesdk_ctx_cls: u64,
    delegate_handle: u64,
    initialized: bool,
    last_ctx_key: Option<(String, String, String, String)>,
}

unsafe impl Send for IosSigner {}

impl IosSigner {
    pub fn load(
        binary_path: &Path,
        device_family: IosDeviceFamily,
        bundle: IosBundleInfo,
        debug: bool,
    ) -> Result<Self> {
        use std::io::{Read, Seek, SeekFrom};

        let mut file = std::fs::File::open(binary_path)
            .with_context(|| format!("Open iOS QQ binary {}", binary_path.display()))?;
        let file_len = file.metadata()?.len();
        ensure!(file_len >= 4096, "iOS QQ binary too small");

        // Read Mach-O header + load commands (up to 64 KB)
        let hdr_len = (file_len as usize).min(64 * 1024);
        let mut hdr = vec![0u8; hdr_len];
        file.read_exact(&mut hdr)?;
        ensure!(
            le_u32(&hdr, 0)? == MH_MAGIC_64 && le_u32(&hdr, 4)? == CPU_TYPE_ARM64,
            "Expected an arm64 iOS Mach-O executable at {}",
            binary_path.display()
        );
        let ncmds = le_u32(&hdr, 16)? as usize;
        let sizeofcmds = le_u32(&hdr, 20)? as usize;
        if 32 + sizeofcmds > hdr.len() {
            hdr.resize(32 + sizeofcmds, 0);
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut hdr)?;
        }

        let mut segments: Vec<(MachoSegment, u32)> = Vec::new();
        let mut dyld_info: Option<[u32; 10]> = None;
        let mut mod_init_sect: Option<(u64, u64)> = None;
        let mut objc_classlist_sect: Option<(u64, u64)> = None;
        let mut cfstring_range = (0u64, 0u64);
        let mut intobj_range = (0u64, 0u64);
        let mut arrayobj_range = (0u64, 0u64);
        let mut dictobj_range = (0u64, 0u64);
        let mut objc_data_range = (0u64, 0u64);
        let mut doubleobj_range = (0u64, 0u64);
        let mut floatobj_range = (0u64, 0u64);
        let mut tlv_start: Option<u64> = None;
        let mut tlv_end: Option<u64> = None;
        let mut tlv_data_sects: Vec<(u64, u64)> = Vec::new();
        let mut max_va = IMAGE_BASE;

        let mut pos = 32usize;
        for _ in 0..ncmds {
            let cmd = le_u32(&hdr, pos)?;
            let cmdsize = le_u32(&hdr, pos + 4)? as usize;
            if cmd == LC_SEGMENT_64 {
                let name = String::from_utf8_lossy(&hdr[pos + 8..pos + 24])
                    .trim_end_matches('\0')
                    .to_string();
                let vmaddr = le_u64(&hdr, pos + 24)?;
                let vmsize = le_u64(&hdr, pos + 32)?;
                let fileoff = le_u64(&hdr, pos + 40)?;
                let filesize = le_u64(&hdr, pos + 48)?;
                let initprot = le_u32(&hdr, pos + 60)?;
                let nsects = le_u32(&hdr, pos + 64)? as usize;
                if name != "__PAGEZERO" && name != "__LINKEDIT" {
                    max_va = max_va.max(align_up_u64(vmaddr + vmsize, 0x4000));
                }
                for si in 0..nsects {
                    let so = pos + 72 + si * 80;
                    let sname = String::from_utf8_lossy(&hdr[so..so + 16])
                        .trim_end_matches('\0')
                        .to_string();
                    let saddr = le_u64(&hdr, so + 32)?;
                    let ssize = le_u64(&hdr, so + 40)?;
                    let sflags = le_u32(&hdr, so + 64)?;
                    let stype = sflags & 0xff;
                    if (stype == 0x11 || stype == 0x12) && ssize > 0 {
                        tlv_start = Some(tlv_start.map_or(saddr, |v| v.min(saddr)));
                        tlv_end = Some(tlv_end.map_or(saddr + ssize, |v| v.max(saddr + ssize)));
                        if stype == 0x11 {
                            tlv_data_sects.push((saddr, ssize));
                        }
                    }
                    match sname.as_str() {
                        "__mod_init_func" => mod_init_sect = Some((saddr, ssize)),
                        "__objc_classlist" => objc_classlist_sect = Some((saddr, ssize)),
                        "__cfstring" => cfstring_range = (saddr, saddr + ssize),
                        "__objc_intobj" => intobj_range = (saddr, saddr + ssize),
                        "__objc_doubleobj" => doubleobj_range = (saddr, saddr + ssize),
                        "__objc_floatobj" => floatobj_range = (saddr, saddr + ssize),
                        "__objc_arrayobj" => arrayobj_range = (saddr, saddr + ssize),
                        "__objc_dictobj" => dictobj_range = (saddr, saddr + ssize),
                        "__objc_data" => objc_data_range = (saddr, saddr + ssize),
                        _ => {}
                    }
                }
                segments.push((
                    MachoSegment {
                        name,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                    },
                    initprot,
                ));
            } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
                let mut vals = [0u32; 10];
                for (i, v) in vals.iter_mut().enumerate() {
                    *v = le_u32(&hdr, pos + 8 + i * 4)?;
                }
                dyld_info = Some(vals);
            }
            pos += cmdsize;
        }

        ensure!(
            max_va < HEAP_BASE,
            "iOS binary image end {max_va:#x} overlaps HEAP_BASE {HEAP_BASE:#x}"
        );

        // Zero-copy mmap every loadable segment (excluding __PAGEZERO and __LINKEDIT)
        let mut mapped: Vec<MappedSeg> = Vec::new();
        for (seg, initprot) in &segments {
            if seg.name == "__PAGEZERO" || seg.name == "__LINKEDIT" || seg.vmsize == 0 {
                continue;
            }
            let prot = if (*initprot & 4) != 0 {
                Prot::ALL.0
            } else {
                Prot::READ.0 | Prot::WRITE.0
            };
            if seg.filesize > 0 {
                let file_aligned = align_up_u64(seg.filesize, 0x1000);
                let mem = HostMmap::from_file_range(&file, seg.fileoff, file_aligned as usize)?;
                mapped.push(MappedSeg {
                    vm_start: seg.vmaddr,
                    vm_end: seg.vmaddr + file_aligned,
                    prot,
                    mem,
                });
                let vm_aligned = align_up_u64(seg.vmsize, 0x1000);
                if vm_aligned > file_aligned {
                    let bss_len = (vm_aligned - file_aligned) as usize;
                    let bss = HostMmap::new(bss_len)?;
                    mapped.push(MappedSeg {
                        vm_start: seg.vmaddr + file_aligned,
                        vm_end: seg.vmaddr + vm_aligned,
                        prot: Prot::READ.0 | Prot::WRITE.0,
                        mem: bss,
                    });
                }
            } else {
                let vm_aligned = align_up_u64(seg.vmsize, 0x1000);
                let bss = HostMmap::new(vm_aligned as usize)?;
                mapped.push(MappedSeg {
                    vm_start: seg.vmaddr,
                    vm_end: seg.vmaddr + vm_aligned,
                    prot: Prot::READ.0 | Prot::WRITE.0,
                    mem: bss,
                });
            }
        }

        let mut uc = Box::new(UcArm64::new()?);
        let prot_rw = Prot::READ.0 | Prot::WRITE.0;
        let prot_all = Prot::ALL.0;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, prot_rw)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, prot_rw)?;
        uc.mem_map(STUB_BASE, STUB_SIZE, prot_all)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, prot_rw)?;
        uc.mem_map(RET_ADDR, 0x4000, prot_all)?;
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE, prot_rw)?;
        uc.write_u32(RET_ADDR, ARM64_NOP)?;
        uc.reg_write(reg64::TPIDR_EL0, TLS_BASE)?;

        let profile = DarwinProfile::ios(device_family, &bundle);
        let stack_guard_addr = SCRATCH_BASE + 0x100;
        uc.write_u64(stack_guard_addr, 0x59a3_7c1d_4e8b_0200)?;
        let errno_addr = SCRATCH_BASE + 0x110;
        uc.write_u32(errno_addr, 0)?;
        let environ_addr = SCRATCH_BASE + 0x120;
        uc.write_u64(environ_addr, SCRATCH_BASE + 0x128)?;
        uc.write_u64(SCRATCH_BASE + 0x128, 0)?;
        let exec_path_addr = SCRATCH_BASE + 0x180;
        uc.mem_write(exec_path_addr, profile.exec_path.as_bytes())?;
        uc.mem_write(exec_path_addr + profile.exec_path.len() as u64, &[0])?;
        let dummy_data_base = SCRATCH_BASE + 0x300;
        let mut next_dummy_data = dummy_data_base;

        let mut stubs = Arm64StubTable::new();
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;
        let ios_log_cb = stubs.intern(&uc, "__reqsign_ios_log_handler")?;
        let ios_cmd_whitelist_cb = stubs.intern(&uc, "__reqsign_ios_cmd_whitelist_update")?;
        let ios_update_guid_cb = stubs.intern(&uc, "__reqsign_ios_update_guid")?;
        let ios_update_q36_cb = stubs.intern(&uc, "__reqsign_ios_update_q36")?;
        let ffi_ret_stub = stubs.intern(&uc, "__reqsign_ffi_ret")?;

        let mut ext_classes: HashMap<u64, String> = HashMap::new();
        let mut ext_class_by_name: HashMap<String, u64> = HashMap::new();
        let mut next_ext_class = OBJC_CLASS_BASE;
        let mut intern_ext = |name: &str| -> u64 {
            if let Some(&h) = ext_class_by_name.get(name) {
                return h;
            }
            let h = next_ext_class;
            next_ext_class += 16;
            ext_classes.insert(h, name.to_string());
            ext_class_by_name.insert(name.to_string(), h);
            h
        };
        let cfstring_class_addr = intern_ext("NSConstantString");
        let global_block_addr = next_dummy_data;
        next_dummy_data += 16;
        let stack_block_addr = next_dummy_data;
        next_dummy_data += 16;
        let mut synth_objs: HashMap<u64, SyntheticObj> = HashMap::new();
        let mut next_synth_obj = OBJC_OBJ_BASE;
        let mut ext_const_slots: HashMap<String, u64> = HashMap::new();

        // Apply dyld bind / weak_bind / lazy_bind (slide == 0 so rebase is a no-op!)
        let seg_vms: Vec<u64> = segments.iter().map(|(s, _)| s.vmaddr).collect();
        let skip_ranges = [
            cfstring_range,
            intobj_range,
            doubleobj_range,
            floatobj_range,
            arrayobj_range,
            dictobj_range,
            objc_data_range,
        ];
        if let Some(info) = dyld_info {
            let [
                _,
                _,
                bind_off,
                bind_sz,
                weak_off,
                weak_sz,
                lazy_off,
                lazy_sz,
                _,
                _,
            ] = info;
            let mut resolve_bind = |sym: &str, _va: u64| -> Result<Option<u64>> {
                if matches!(
                    sym,
                    "___CFConstantStringClassReference"
                        | "__objc_empty_cache"
                        | "_swift_deletedMethodError"
                ) || sym.starts_with("_OBJC_METACLASS_$_")
                {
                    return Ok(None);
                }
                if let Some(cls) = sym.strip_prefix("_OBJC_CLASS_$_") {
                    return Ok(Some(intern_ext(cls)));
                }
                match sym {
                    "___stack_chk_guard" => Ok(Some(stack_guard_addr)),
                    "__NSConcreteGlobalBlock" => Ok(Some(global_block_addr)),
                    "__NSConcreteStackBlock" => Ok(Some(stack_block_addr)),
                    "___stderrp"
                    | "___stdoutp"
                    | "___stdinp"
                    | "_kCFAllocatorDefault"
                    | "_kCFBooleanTrue"
                    | "_kCFBooleanFalse"
                    | "_kCFTypeDictionaryKeyCallBacks"
                    | "_kCFTypeDictionaryValueCallBacks" => {
                        let a = next_dummy_data;
                        next_dummy_data += 16;
                        Ok(Some(a))
                    }
                    _ if sym.starts_with("_kSec")
                        || sym.starts_with("_kCF")
                        || (sym.starts_with("_NS") && sym.ends_with("Notification"))
                        || (sym.starts_with("_UI") && sym.ends_with("Notification")) =>
                    {
                        if let Some(&slot) = ext_const_slots.get(sym) {
                            return Ok(Some(slot));
                        }
                        let h = next_synth_obj;
                        next_synth_obj += 16;
                        let clean = sym.strip_prefix('_').unwrap_or(sym).to_string();
                        synth_objs.insert(h, SyntheticObj::String(clean));
                        let slot = next_dummy_data;
                        next_dummy_data += 16;
                        uc.write_u64(slot, h)?;
                        ext_const_slots.insert(sym.to_string(), slot);
                        Ok(Some(slot))
                    }
                    _ => Ok(Some(stubs.intern(&uc, sym)?)),
                }
            };

            for (off, sz) in [
                (bind_off, bind_sz),
                (weak_off, weak_sz),
                (lazy_off, lazy_sz),
            ] {
                if sz == 0 {
                    continue;
                }
                let mut stream = vec![0u8; sz as usize];
                file.seek(SeekFrom::Start(off as u64))?;
                file.read_exact(&mut stream)?;
                apply_ios_dyld_bind(
                    &stream,
                    &seg_vms,
                    &mut mapped,
                    &skip_ranges,
                    &mut resolve_bind,
                )?;
            }
        }

        // Parse FGE* / O3* / QQSec* ObjC classes directly from mapped segments
        let mut int_classes: HashMap<u64, ObjcClassInfo> = HashMap::new();
        let mut int_class_by_name: HashMap<String, u64> = HashMap::new();
        if let Some((cl_va, cl_sz)) = objc_classlist_sect {
            parse_ios_objc_classes(
                &mapped,
                cl_va,
                cl_sz,
                &mut int_classes,
                &mut int_class_by_name,
            );
        }
        let fgesdk_cls = *int_class_by_name
            .get("FGESDK")
            .context("Could not find FGESDK ObjC class in iOS QQ binary")?;
        let fgesdk_ctx_cls = *int_class_by_name
            .get("FGESDKContext")
            .context("Could not find FGESDKContext ObjC class in iOS QQ binary")?;

        let fgesdk_anchor = int_classes[&fgesdk_cls]
            .class_methods
            .get("getSecurityInfoWithModuleId:data:uin:seq:")
            .copied()
            .context("FGESDK missing getSecurityInfoWithModuleId:data:uin:seq:")?;

        // Collect FEKit/FGE __mod_init_func static initializers (within +/- 0x200000 of FGESDK)
        let mut fekit_inits = Vec::new();
        if let Some((mi_va, mi_sz)) = mod_init_sect {
            let count = (mi_sz / 8) as usize;
            for i in 0..count {
                if let Some(fn_ptr) = segs_read_u64(&mapped, mi_va + (i as u64) * 8)
                    && fn_ptr.abs_diff(fgesdk_anchor) < 0x20_0000
                {
                    fekit_inits.push(fn_ptr);
                }
            }
        }
        if debug {
            log::debug!(
                target: "ios",
                "Loaded device={} FGE/O3 classes={} __mod_init_func entries={} FGESDK={:#x} sign={:#x}",
                device_family.as_str(),
                int_classes.len(),
                fekit_inits.len(),
                fgesdk_cls,
                fgesdk_anchor
            );
        }

        // Map all segments into Unicorn zero-copy
        for seg in mapped {
            uc.mem_map_host(seg.vm_start, seg.mem, seg.prot)?;
        }

        let mut ios_heap = GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64);
        let (tlv_base, tlv_size) = if let (Some(ts), Some(te)) = (tlv_start, tlv_end)
            && te > ts
        {
            let size = (te - ts) as usize;
            let base = ios_heap
                .alloc(size.max(64), 16)
                .context("Out of guest heap for iOS TLV block")?;
            uc.mem_write(base, &vec![0u8; size])?;
            for (saddr, ssize) in &tlv_data_sects {
                if let Ok(data) = uc.mem_read_vec(*saddr, *ssize as usize) {
                    let _ = uc.mem_write(base + (*saddr - ts), &data);
                }
            }
            (base, size as u64)
        } else {
            (0, 0)
        };

        let uc_ptr: *const UcArm64 = &*uc;
        let mut ctx = Box::new(MacEmuCtx {
            uc: uc_ptr,
            heap: ios_heap,
            stubs,
            image_base: IMAGE_BASE,
            image_end: max_va,
            cfstring_class_addr,
            cfstring_range,
            intobj_range,
            arrayobj_range,
            dictobj_range,
            profile,
            errno_addr,
            environ_addr,
            exec_path_addr,
            ext_classes,
            ext_class_by_name,
            next_ext_class,
            int_classes,
            int_class_by_name,
            synth_objs,
            next_synth_obj,
            singletons: HashMap::new(),
            obj_rc: HashMap::new(),
            autorelease_pools: Vec::new(),
            pending_deallocs: Vec::new(),
            cstr_cache: HashMap::new(),
            data_cache: HashMap::new(),
            ffi_types: HashMap::new(),
            ffi_cifs: HashMap::new(),
            ffi_ret_stub,
            kv_store: HashMap::new(),
            delegate_kv_str: HashMap::new(),
            delegate_kv_bytes: HashMap::new(),
            delegate_kv_dict: HashMap::new(),
            user_defaults: HashMap::new(),
            keychain: HashMap::new(),
            cmd_whitelist: Vec::new(),
            pending_callbacks: Vec::new(),
            current_uin: String::new(),
            current_guid: String::new(),
            current_q36: String::new(),
            guid_cstr_ptr: 0,
            q36_cstr_ptr: 0,
            storage_set_cb,
            storage_get_cb,
            storage_free_cb,
            channel_cb,
            cmd_list_cb,
            ios_log_cb,
            ios_cmd_whitelist_cb,
            ios_update_guid_cb,
            ios_update_q36_cb,
            tls_keys: HashMap::new(),
            next_tls_key: 1,
            tlv_base,
            tlv_size,
            tlv_overflow: HashMap::new(),
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: fastrand::u64(1..=u64::MAX),
        });
        let delegate_handle = ctx.alloc_synth(SyntheticObj::IosDelegate);

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut MacEmuCtx).cast();
        uc.add_intr_hook(mac_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(mac_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            bundle,
            fgesdk_cls,
            fgesdk_ctx_cls,
            delegate_handle,
            initialized: false,
            last_ctx_key: None,
        };

        for fn_ptr in fekit_inits {
            let r = signer.call_arm64_stack(fn_ptr, &[], &[]);
            if debug && let Err(e) = r {
                log::debug!(target: "ios", "mod_init {fn_ptr:#x} err: {e}");
            }
        }

        Ok(signer)
    }

    fn call_arm64_stack(&mut self, target: u64, args: &[u64], stack_args: &[u64]) -> Result<u64> {
        self.ctx.last_fault = None;
        let arg_regs = [
            reg64::X0,
            reg64::X1,
            reg64::X2,
            reg64::X3,
            reg64::X4,
            reg64::X5,
            reg64::X6,
            reg64::X7,
        ];
        for (i, &r) in arg_regs.iter().enumerate() {
            self.uc.reg_write(r, args.get(i).copied().unwrap_or(0))?;
        }
        let sp = if stack_args.is_empty() {
            STACK_TOP
        } else {
            let bytes = align_up(stack_args.len() * 8, 16) as u64;
            let sp = STACK_TOP - bytes;
            for (i, &v) in stack_args.iter().enumerate() {
                self.uc.write_u64(sp + (i as u64) * 8, v)?;
            }
            sp
        };
        self.uc.reg_write(reg64::SP, sp)?;
        self.uc.reg_write(reg64::FP, 0)?;
        self.uc.reg_write(reg64::LR, RET_ADDR)?;

        let res = self.uc.emu_start(target, RET_ADDR, 120_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "iOS ARM64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let pc = self.uc.reg_read(reg64::PC)?;
        if pc != RET_ADDR {
            bail!(
                "iOS ARM64 emu did not reach RET_ADDR (stopped at pc={pc:#x}, off={:#x}) | {}",
                pc.saturating_sub(IMAGE_BASE),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg64::X0)
    }

    fn make_fge_context(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<u64> {
        let info = self
            .ctx
            .int_classes
            .get(&self.fgesdk_ctx_cls)
            .cloned()
            .context("Missing FGESDKContext class")?;
        let sz = info.instance_size.max(256);
        let obj = self
            .ctx
            .heap
            .alloc(sz, 16)
            .context("Out of guest heap for FGESDKContext")?;
        self.uc.mem_write(obj, &vec![0u8; sz])?;
        self.uc.write_u64(obj, self.fgesdk_ctx_cls)?;

        let s_qua = self.ctx.alloc_synth(SyntheticObj::String(qua.to_string()));
        let s_uin = self.ctx.alloc_synth(SyntheticObj::String(uin.to_string()));
        let s_guid = self.ctx.alloc_synth(SyntheticObj::String(guid.to_string()));
        let s_q36 = self.ctx.alloc_synth(SyntheticObj::String(q36.to_string()));

        for (sel, val) in [
            ("setQua:", s_qua),
            ("setUin:", s_uin),
            ("setGuid:", s_guid),
            ("setQ36:", s_q36),
        ] {
            if let Some(imp) = self
                .ctx
                .lookup_internal_imp(self.fgesdk_ctx_cls, sel, false)
            {
                self.call_arm64_stack(imp, &[obj, 0, val], &[])?;
            }
        }
        Ok(obj)
    }

    pub fn ensure_init(&mut self, qua: &str, uin: &str, guid: &str, q36: &str) -> Result<()> {
        let key = (
            qua.to_string(),
            uin.to_string(),
            guid.to_string(),
            q36.to_string(),
        );
        if self.initialized && self.last_ctx_key.as_ref() == Some(&key) {
            return Ok(());
        }
        self.last_ctx_key = None;
        self.ctx.current_uin = uin.to_string();
        self.ctx.current_guid = guid.to_string();
        self.ctx.current_q36 = q36.to_string();
        let ctx_obj = self.make_fge_context(qua, uin, guid, q36)?;

        if !self.initialized {
            let init_imp = self
                .ctx
                .lookup_internal_imp(
                    self.fgesdk_cls,
                    "initSDKWithContext:channelDelegate:loggerDelegate:persistentDelegate:crashDataDelegate:notifyHostDelegate:networkAvailable:",
                    true,
                )
                .context("FGESDK missing initSDKWithContext:...")?;
            let del = self.delegate_handle;
            if self.ctx.debug {
                log::debug!(target: "ios", "calling initSDKWithContext:...");
            }
            self.call_arm64_stack(
                init_imp,
                &[self.fgesdk_cls, 0, ctx_obj, del, del, del, del, del],
                &[1], // networkAvailable = YES
            )?;
            if self.ctx.debug {
                log::debug!(target: "ios", "initSDKWithContext finished!");
            }
            if let Some(net_imp) =
                self.ctx
                    .lookup_internal_imp(self.fgesdk_cls, "onMSFNetworkChange:", true)
            {
                let _ = self.call_arm64_stack(net_imp, &[self.fgesdk_cls, 0, 1], &[]);
            }
            self.initialized = true;
        } else {
            let upd_imp = self
                .ctx
                .lookup_internal_imp(self.fgesdk_cls, "updateInfoWithContext:", true)
                .context("FGESDK missing updateInfoWithContext:")?;
            self.call_arm64_stack(upd_imp, &[self.fgesdk_cls, 0, ctx_obj], &[])?;
        }
        if let Some(login_imp) =
            self.ctx
                .lookup_internal_imp(self.fgesdk_cls, "setIsLogin:uin:", true)
        {
            let logged_in = !uin.is_empty() && uin != "0";
            let s_uin = self.ctx.alloc_synth(SyntheticObj::String(if logged_in {
                uin.to_string()
            } else {
                String::new()
            }));
            self.call_arm64_stack(
                login_imp,
                &[self.fgesdk_cls, 0, u64::from(logged_in), s_uin],
                &[],
            )?;
        }
        self.last_ctx_key = Some(key);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Callers already have the packet and session fields separately"
    )]
    pub fn sign(
        &mut self,
        cmd: &str,
        body: &[u8],
        seq: i32,
        qua: &str,
        uin: &str,
        guid: &str,
        q36: &str,
    ) -> Result<IosSignOutput> {
        let effective_qua = if qua.is_empty() {
            self.bundle.qua.clone()
        } else {
            qua.to_string()
        };
        self.ensure_init(&effective_qua, uin, guid, q36)?;

        let sign_imp = self
            .ctx
            .lookup_internal_imp(
                self.fgesdk_cls,
                "getSecurityInfoWithModuleId:data:uin:seq:",
                true,
            )
            .context("FGESDK missing getSecurityInfoWithModuleId:data:uin:seq:")?;

        let (sign, extra, token) = self.with_autorelease_pool(|signer| {
            let s_cmd = signer
                .ctx
                .alloc_synth(SyntheticObj::String(cmd.to_string()));
            let d_body = signer.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
            let s_uin = signer
                .ctx
                .alloc_synth(SyntheticObj::String(uin.to_string()));
            let info_obj = signer.call_arm64_stack(
                sign_imp,
                &[
                    signer.fgesdk_cls,
                    0,
                    s_cmd,
                    d_body,
                    s_uin,
                    seq as u32 as u64,
                ],
                &[],
            )?;
            ensure!(
                info_obj != 0,
                "FGESDK getSecurityInfoWithModuleId returned nil"
            );
            let info_cls = signer.uc.read_u64(info_obj)?;
            let read_data_prop = |signer: &mut Self, sel: &str| -> Result<Vec<u8>> {
                let Some(imp) = signer.ctx.lookup_internal_imp(info_cls, sel, false) else {
                    ensure!(sel != "sign", "FGESDK result is missing the sign accessor");
                    return Ok(Vec::new());
                };
                let data = signer.call_arm64_stack(imp, &[info_obj, 0], &[])?;
                if data == 0 {
                    return Ok(Vec::new());
                }
                signer
                    .ctx
                    .read_objc_data(&signer.uc, data)
                    .with_context(|| format!("FGESDK returned invalid data for {sel}"))
            };
            Ok((
                read_data_prop(signer, "sign")?,
                read_data_prop(signer, "extra")?,
                read_data_prop(signer, "deviceToken")?,
            ))
        })?;
        let callbacks = std::mem::take(&mut self.ctx.pending_callbacks);
        if self.ctx.debug {
            log::debug!(
                target: "ios",
                "heap after sign({cmd}): live={} ({}B) cursor={}B free_blocks={} synth={} cstr_cache={} data_cache={}",
                self.ctx.heap.live_allocs(),
                self.ctx.heap.live_bytes(),
                self.ctx.heap.used_cursor(),
                self.ctx.heap.free_blocks(),
                self.ctx.synth_objs.len(),
                self.ctx.cstr_cache.len(),
                self.ctx.data_cache.len(),
            );
        }

        Ok(IosSignOutput {
            sign,
            extra,
            token,
            callbacks,
        })
    }

    fn with_autorelease_pool<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let pool = self.ctx.push_autorelease_pool();
        let result = operation(self);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        result
    }

    fn drain_pending_deallocs(&mut self) {
        let mut budget = 4096usize;
        while budget > 0
            && let Some(inst) = self.ctx.pending_deallocs.pop()
        {
            budget -= 1;
            if let Ok(isa) = self.uc.read_u64(inst)
                && self.ctx.int_classes.contains_key(&isa)
            {
                if let Some(imp) = self.ctx.lookup_internal_imp(isa, "dealloc", false) {
                    let _ = self.call_arm64_stack(imp, &[inst, 0], &[]);
                }
                let mut cur = isa;
                for _ in 0..16 {
                    let Some((dtor, sup)) = self.ctx.int_classes.get(&cur).map(|info| {
                        (
                            info.instance_methods.get(".cxx_destruct").copied(),
                            info.superclass,
                        )
                    }) else {
                        break;
                    };
                    if let Some(imp) = dtor {
                        let _ = self.call_arm64_stack(imp, &[inst, 0], &[]);
                    }
                    if sup == 0 || sup == cur {
                        break;
                    }
                    cur = sup;
                }
            }
            self.ctx.heap.free(inst);
        }
    }

    pub fn submit(&mut self, cmd: &str, body: &[u8], callback_id: i64) -> Result<Vec<SsoPacket>> {
        let imp = self
            .ctx
            .lookup_internal_imp(
                self.fgesdk_cls,
                "responseData:cmd:success:failReason:callbackId:",
                true,
            )
            .context("FGESDK missing responseData:cmd:success:failReason:callbackId:")?;
        let pool = self.ctx.push_autorelease_pool();
        let d_body = self.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
        let s_cmd = self.ctx.alloc_synth(SyntheticObj::String(cmd.to_string()));
        let res = self.call_arm64_stack(
            imp,
            &[self.fgesdk_cls, 0, d_body, s_cmd, 1, 0, callback_id as u64],
            &[],
        );
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        res?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn request_token(&mut self) -> Result<Vec<SsoPacket>> {
        self.with_autorelease_pool(|signer| {
            if let Some(imp) =
                signer
                    .ctx
                    .lookup_internal_imp(signer.fgesdk_cls, "refreshDeviceToken:", true)
            {
                signer.call_arm64_stack(imp, &[signer.fgesdk_cls, 0, 1], &[])
            } else {
                let imp = signer
                    .ctx
                    .lookup_internal_imp(signer.fgesdk_cls, "refreshDeviceToken", true)
                    .context("FGESDK missing refreshDeviceToken")?;
                signer.call_arm64_stack(imp, &[signer.fgesdk_cls, 0], &[])
            }
        })?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn cmd_whitelist(&mut self) -> Result<Vec<String>> {
        if !self.ctx.cmd_whitelist.is_empty() {
            return Ok(self.ctx.cmd_whitelist.clone());
        }
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "getLogInfos", true)
            .context("FGESDK missing getLogInfos")?;
        let pool = self.ctx.push_autorelease_pool();
        let h_res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0], &[]);
        let mut out = Vec::new();
        if let Ok(h) = h_res
            && let Some(SyntheticObj::Array(items)) = self.ctx.synth_objs.get(&h).cloned()
        {
            for item in items {
                if let Some(s) = self.ctx.read_objc_string(&self.uc, item) {
                    out.push(s);
                }
            }
        }
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        h_res?;
        if !out.is_empty() {
            self.ctx.cmd_whitelist = out.clone();
        }
        Ok(out)
    }

    /// Trigger iOS `+[FGESDK estCollect:(int)scene]` (returns `void`; drains any queued SSO reports).
    #[allow(dead_code)]
    pub fn est_collect(&mut self, scene: i32) -> Result<Vec<SsoPacket>> {
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "estCollect:", true)
            .context("FGESDK missing estCollect:")?;
        let pool = self.ctx.push_autorelease_pool();
        let res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0, scene as u32 as u64], &[]);
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        res?;
        Ok(std::mem::take(&mut self.ctx.pending_callbacks))
    }

    pub fn lite_sign(&mut self, uin: &str, cmd: &str, body: &[u8]) -> Result<Vec<u8>> {
        let imp = self
            .ctx
            .lookup_internal_imp(self.fgesdk_cls, "signWithUserId:moduleId:data:", true)
            .context("FGESDK missing signWithUserId:moduleId:data:")?;
        let pool = self.ctx.push_autorelease_pool();
        let s_uin = self.ctx.alloc_synth(SyntheticObj::String(uin.to_string()));
        let s_cmd = self.ctx.alloc_synth(SyntheticObj::String(cmd.to_string()));
        let d_body = self.ctx.alloc_synth(SyntheticObj::Data(body.to_vec()));
        let h_res = self.call_arm64_stack(imp, &[self.fgesdk_cls, 0, s_uin, s_cmd, d_body], &[]);
        let out = h_res
            .as_ref()
            .ok()
            .and_then(|&h| self.ctx.read_objc_data(&self.uc, h))
            .unwrap_or_default();
        self.ctx.pop_autorelease_pool(pool);
        self.drain_pending_deallocs();
        h_res?;
        Ok(out)
    }
}

#[cfg(test)]
mod ios_tests {
    use super::*;
    use crate::crypto::hex;
    use std::time::Instant;

    #[test]
    #[ignore = "requires extracted iOS QQ 9.3.95 Mach-O at target/apple-research/ios-9.3.95/QQ"]
    fn test_ios_iphone_and_ipad_local_sign() {
        let bin = Path::new("target/apple-research/ios-9.3.95/QQ");
        for family in [IosDeviceFamily::IPhone, IosDeviceFamily::IPad] {
            let qua = match family {
                IosDeviceFamily::IPhone => "V1_IPH_SQ_9.3.95_1_APP_A",
                IosDeviceFamily::IPad => "V1_IPD_SQ_9.3.95_1_APP_A",
            };
            let t0 = Instant::now();
            let mut signer = IosSigner::load(bin, family, IosBundleInfo::default(), true)
                .expect("load iOS QQ binary");
            let load_dt = t0.elapsed();

            let t1 = Instant::now();
            let out1 = signer
                .sign(
                    "wtlogin.login",
                    &[0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
                    1234,
                    qua,
                    "114514",
                    "0123456789abcdef0123456789abcdef",
                    "0123456789abcdef0123456789abcdef1234",
                )
                .expect("cold iOS sign");
            let cold_dt = t1.elapsed();

            let t2 = Instant::now();
            let out2 = signer
                .sign(
                    "MessageSvc.PbSendMsg",
                    &[0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef],
                    1235,
                    qua,
                    "114514",
                    "0123456789abcdef0123456789abcdef",
                    "0123456789abcdef0123456789abcdef1234",
                )
                .expect("warm iOS sign");
            let warm_dt = t2.elapsed();

            let wl = signer.cmd_whitelist().unwrap_or_default();
            let tok_cbs = signer.request_token().unwrap_or_default();
            let est_cbs = signer.est_collect(0).expect("estCollect:(int) should succeed");
            let lite = signer
                .lite_sign("114514", "wtlogin.login", &[0x02, 0x03, 0x48])
                .unwrap_or_default();

            eprintln!(
                "[ios-{}] load={load_dt:?} cold={cold_dt:?} warm={warm_dt:?} | sign1={}B extra1={}B tok1={}B cbs1={} tok_cbs={} est_cbs={} | sign2={}B | wl={} lite={}B",
                family.as_str(),
                out1.sign.len(),
                out1.extra.len(),
                out1.token.len(),
                out1.callbacks.len(),
                tok_cbs.len(),
                est_cbs.len(),
                out2.sign.len(),
                wl.len(),
                lite.len()
            );
            for cb in &tok_cbs {
                eprintln!(
                    "  tok_cb: cmd={} id={} body={}B",
                    cb.cmd,
                    cb.callback_id,
                    cb.body.len() / 2
                );
            }
            eprintln!("  sign1:  {}", hex::encode_lower(&out1.sign));
            eprintln!("  extra1: {}", hex::encode_lower(&out1.extra));
            eprintln!("  tok1:   {}", hex::encode_lower(&out1.token));
            eprintln!("  sign2:  {}", hex::encode_lower(&out2.sign));
            if !wl.is_empty() {
                eprintln!("  wl[..5]: {:?}", &wl[..wl.len().min(5)]);
            }
            assert!(out1.sign.len() >= 20, "sign1 too short (fallback MD5?)");
            assert!(out2.sign.len() >= 20, "sign2 too short");
            assert!(wl.len() > 100, "iOS cmd whitelist too short");
            assert!(lite.len() >= 32, "iOS lite_sign too short");
            assert!(
                out1.extra.windows(qua.len()).any(|w| w == qua.as_bytes()),
                "extra1 should embed {qua}"
            );
            assert_ne!(
                out1.sign, out2.sign,
                "signatures must differ for different inputs"
            );
        }
    }
}

use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;

use crate::crypto::hex;

pub const ENOENT: i64 = 2;
pub const EIO: i64 = 5;
pub const EBADF: i64 = 9;
pub const EACCES: i64 = 13;
pub const ENOTDIR: i64 = 20;
pub const EINVAL: i64 = 22;

pub const O_CREAT: u32 = 0o100;
pub const O_TRUNC: u32 = 0o1000;
pub const O_DIRECTORY: u32 = 0o200000;

pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFCHR: u32 = 0o020000;

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub is_file: bool,
    pub name: String,
}

#[derive(Debug, Clone)]
pub enum OpenFileKind {
    /// Static or dynamic read-only/read-write byte buffer
    Memory {
        data: Vec<u8>,
        pos: usize,
        persist_key: Option<String>,
    },
    /// Shared immutable bytes (e.g. libfekit.so, zero-copy across VMs!)
    SharedBytes { data: Arc<Vec<u8>>, pos: usize },
    /// Directory listing for getdents64
    Directory { entries: Vec<DirEntry>, idx: usize },
    /// /dev/urandom or /dev/random
    Random(Arc<File>),
    /// /dev/null or stdin/stdout/stderr
    DevNull { is_stdio: bool },
}

impl OpenFileKind {
    pub fn size(&self) -> u64 {
        match self {
            OpenFileKind::Memory { data, .. } => data.len() as u64,
            OpenFileKind::SharedBytes { data, .. } => data.len() as u64,
            OpenFileKind::Directory { .. } => 4096,
            OpenFileKind::Random(_) | OpenFileKind::DevNull { .. } => 0,
        }
    }

    pub fn mode(&self) -> u32 {
        match self {
            OpenFileKind::Directory { .. } => S_IFDIR | 0o755,
            OpenFileKind::Random(_) | OpenFileKind::DevNull { .. } => S_IFCHR | 0o666,
            _ => S_IFREG | 0o644,
        }
    }
}

pub struct VirtualFs {
    apk_path: PathBuf,
    pub package_name: String,
    pub pid: u32,
    pub boot_id: String,
    pub fekit_bytes: Arc<Vec<u8>>,
    pub fds: HashMap<i32, OpenFileKind>,
    next_fd: i32,
    /// In-memory writable files (e.g. .system_android_l2, fekit cache files)
    pub mem_files: HashMap<String, Vec<u8>>,
}

impl VirtualFs {
    pub fn new(
        apk_path: PathBuf,
        package_name: String,
        pid: u32,
        fekit_bytes: Arc<Vec<u8>>,
    ) -> Self {
        let mut fds = HashMap::new();
        fds.insert(0, OpenFileKind::DevNull { is_stdio: true });
        fds.insert(1, OpenFileKind::DevNull { is_stdio: true });
        fds.insert(2, OpenFileKind::DevNull { is_stdio: true });

        let boot_id = format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            fastrand::u32(..),
            fastrand::u16(..),
            fastrand::u16(..) & 0x0FFF,
            (fastrand::u16(..) & 0x3FFF) | 0x8000,
            fastrand::u64(..) & 0xFFFF_FFFF_FFFF
        );

        let mut mem_files = HashMap::new();
        let default_l2 = hex::decode(
            "619F9042CA821CF91DFAF172D464FFC7A6CB8E024CC053F7438429FA38E86854471D6B0A9DE4C39BF02DC18C0CC54A715C9210E8A32B284366849CBB7F88C634AA",
        )
        .unwrap_or_default();
        mem_files.insert(".system_android_l2".to_string(), default_l2);

        Self {
            apk_path,
            package_name,
            pid,
            boot_id,
            fekit_bytes,
            fds,
            next_fd: 10,
            mem_files,
        }
    }

    fn alloc_fd(&mut self, kind: OpenFileKind) -> i32 {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.fds.insert(fd, kind);
        fd
    }

    pub fn open(&mut self, raw_path: &str, flags: u32) -> Result<i32, i64> {
        let path = normalize_path(raw_path);
        let kind = self.resolve(&path, flags)?;
        if (flags & O_DIRECTORY) != 0 && !matches!(kind, OpenFileKind::Directory { .. }) {
            return Err(ENOTDIR);
        }
        Ok(self.alloc_fd(kind))
    }

    pub fn close(&mut self, fd: i32) -> i64 {
        if fd <= 2 {
            return 0;
        }
        if let Some(OpenFileKind::Memory {
            data,
            persist_key: Some(key),
            ..
        }) = self.fds.remove(&fd)
        {
            self.mem_files.insert(key, data);
        }
        0
    }

    pub fn stat_path(&mut self, raw_path: &str) -> Result<(u32, u64), i64> {
        let path = normalize_path(raw_path);
        let kind = self.resolve(&path, 0)?;
        Ok((kind.mode(), kind.size()))
    }

    pub fn access_path(&mut self, raw_path: &str) -> i64 {
        match self.stat_path(raw_path) {
            Ok(_) => 0,
            Err(e) => -e,
        }
    }

    pub(super) fn rename(&mut self, from: &str, to: &str) -> i64 {
        let from = normalize_path(from);
        let to = normalize_path(to);
        if from == to {
            return if self.mem_files.contains_key(&from) {
                0
            } else {
                -ENOENT
            };
        }
        let Some(data) = self.mem_files.remove(&from) else {
            return -ENOENT;
        };
        for file in self.fds.values_mut() {
            if let OpenFileKind::Memory { persist_key, .. } = file {
                match persist_key.as_deref() {
                    Some(path) if path == from => *persist_key = Some(to.clone()),
                    Some(path) if path == to => *persist_key = None,
                    _ => {}
                }
            }
        }
        self.mem_files.insert(to, data);
        0
    }

    fn resolve(&mut self, path: &str, flags: u32) -> Result<OpenFileKind, i64> {
        // Anti-root / anti-emulator probes -> ENOENT
        if path.contains("busybox")
            || path.contains("magisk")
            || path.contains("qemu")
            || path.contains("goldfish")
            || path.contains("libhoudini")
            || path.ends_with("/su")
            || path == "/data/local/su"
            || path == "/sbin/su"
        {
            return Err(ENOENT);
        }

        if path == "/dev/urandom" || path == "/dev/random" {
            let file =
                File::open(path).map_err(|error| error.raw_os_error().map_or(EIO, i64::from))?;
            return Ok(OpenFileKind::Random(Arc::new(file)));
        }
        if path == "/dev/null" {
            return Ok(OpenFileKind::DevNull { is_stdio: false });
        }

        if path == "/proc/sys/kernel/random/boot_id" {
            return Ok(OpenFileKind::Memory {
                data: self.boot_id.as_bytes().to_vec(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/self/status" || path == format!("/proc/{}/status", self.pid) {
            return Ok(OpenFileKind::Memory {
                data: fetch_status(self.pid).into_bytes(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/stat" {
            return Ok(OpenFileKind::Memory {
                data: fetch_stat().into_bytes(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/meminfo" {
            return Ok(OpenFileKind::Memory {
                data: fetch_meminfo().into_bytes(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/cpuinfo" {
            return Ok(OpenFileKind::Memory {
                data: fetch_cpuinfo().into_bytes(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/self/maps" || path == format!("/proc/{}/maps", self.pid) {
            return Ok(OpenFileKind::Memory {
                data: Vec::new(),
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc/self/cmdline"
            || path == format!("/proc/{}/cmdline", self.pid)
            || path == "/proc/stat/cmdline"
        {
            let mut cmdline = format!("{}:MSF", self.package_name).into_bytes();
            cmdline.push(0);
            return Ok(OpenFileKind::Memory {
                data: cmdline,
                pos: 0,
                persist_key: None,
            });
        }

        if path == "/proc" {
            return Ok(OpenFileKind::Directory {
                entries: vec![DirEntry {
                    is_file: false,
                    name: self.pid.to_string(),
                }],
                idx: 0,
            });
        }

        if path == "/dev/__properties__" {
            return Ok(OpenFileKind::Directory {
                entries: vec![DirEntry {
                    is_file: true,
                    name: "properties_serial".into(),
                }],
                idx: 0,
            });
        }

        if path == "/system/lib" || path == "/system/lib64" {
            return Ok(OpenFileKind::Directory {
                entries: vec![DirEntry {
                    is_file: true,
                    name: "libhwui.so".into(),
                }],
                idx: 0,
            });
        }

        if path == format!("/data/data/{}", self.package_name) {
            return Ok(OpenFileKind::Directory {
                entries: vec![
                    DirEntry {
                        is_file: false,
                        name: "files".into(),
                    },
                    DirEntry {
                        is_file: false,
                        name: "shared_prefs".into(),
                    },
                    DirEntry {
                        is_file: false,
                        name: "cache".into(),
                    },
                    DirEntry {
                        is_file: false,
                        name: "code_cache".into(),
                    },
                ],
                idx: 0,
            });
        }

        if path == "/sdcard/Android" || path == "/sdcard/Android/" {
            return Ok(OpenFileKind::Directory {
                entries: vec![
                    DirEntry {
                        is_file: false,
                        name: "data".into(),
                    },
                    DirEntry {
                        is_file: false,
                        name: "obb".into(),
                    },
                ],
                idx: 0,
            });
        }

        if path == "/data/data" {
            return Err(EACCES);
        }

        if path.contains("star_est.xml") {
            let xml = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"id\">NS23gm77vjYiyYK554L4aY0SYG5Xgjje</string>\n</map>\n";
            return Ok(OpenFileKind::Memory {
                data: xml.as_bytes().to_vec(),
                pos: 0,
                persist_key: None,
            });
        }

        if path.contains("system_android_l2") || path.contains("android_lq") {
            let mut data = self
                .mem_files
                .get(".system_android_l2")
                .cloned()
                .unwrap_or_default();
            if (flags & O_TRUNC) != 0 {
                data.clear();
            }
            return Ok(OpenFileKind::Memory {
                data,
                pos: 0,
                persist_key: Some(".system_android_l2".to_string()),
            });
        }

        if path.ends_with("/cpufreq/cpuinfo_max_freq") {
            return Ok(OpenFileKind::Memory {
                data: b"1804800\n".to_vec(),
                pos: 0,
                persist_key: None,
            });
        }
        if path.ends_with("/cpufreq/cpuinfo_min_freq") {
            return Ok(OpenFileKind::Memory {
                data: b"300000\n".to_vec(),
                pos: 0,
                persist_key: None,
            });
        }
        if path.ends_with("/cpufreq/scaling_cur_freq") {
            return Ok(OpenFileKind::Memory {
                data: b"1670400\n".to_vec(),
                pos: 0,
                persist_key: None,
            });
        }
        if path == "/sys/devices/soc0/serial_number" {
            return Ok(OpenFileKind::Memory {
                data: b"0x0000043be8571339".to_vec(),
                pos: 0,
                persist_key: None,
            });
        }

        if path.ends_with("/lib/arm64/libfekit.so") || path.ends_with("/libfekit.so") {
            return Ok(OpenFileKind::SharedBytes {
                data: Arc::clone(&self.fekit_bytes),
                pos: 0,
            });
        }

        if path.ends_with("/base.apk") {
            if let Ok(bytes) = std::fs::read(&self.apk_path) {
                return Ok(OpenFileKind::Memory {
                    data: bytes,
                    pos: 0,
                    persist_key: None,
                });
            }
            return Err(ENOENT);
        }

        if path == "/system/bin/sh"
            || path == "/system/bin/ls"
            || path == "/system/lib/libc.so"
            || path == "/system/lib64/libc.so"
        {
            return Ok(OpenFileKind::Memory {
                data: vec![0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00],
                pos: 0,
                persist_key: None,
            });
        }

        // Check in-memory created files (e.g., FEKit cache / token storage under /data/user/0/<pkg>/files/...)
        if let Some(existing) = self.mem_files.get(path) {
            let mut data = existing.clone();
            if (flags & O_TRUNC) != 0 {
                data.clear();
            }
            return Ok(OpenFileKind::Memory {
                data,
                pos: 0,
                persist_key: Some(path.to_string()),
            });
        }

        if (flags & O_CREAT) != 0
            && (path.starts_with(&format!("/data/user/0/{}/", self.package_name))
                || path.starts_with(&format!("/data/data/{}/", self.package_name))
                || path.starts_with("/mnt/sdcard/"))
        {
            self.mem_files.insert(path.to_string(), Vec::new());
            return Ok(OpenFileKind::Memory {
                data: Vec::new(),
                pos: 0,
                persist_key: Some(path.to_string()),
            });
        }

        if path.starts_with("/data/user/") {
            if path == "/data/user/0" || path == "/data/user/999" {
                return Err(EACCES);
            }
            return Err(ENOENT);
        }

        if path == "/data/app" {
            return Err(EACCES);
        }

        Err(ENOENT)
    }
}

fn normalize_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let is_abs = raw.starts_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn fetch_status(pid: u32) -> String {
    format!(
        "Name:\ttencent.mobileqq\n\
Umask:\t0077\n\
State:\tS (sleeping)\n\
Tgid:\t{pid}\n\
Ngid:\t0\n\
Pid:\t{pid}\n\
PPid:\t1180\n\
TracerPid:\t0\n\
Uid:\t10281\t10281\t10281\t10281\n\
Gid:\t10281\t10281\t10281\t10281\n\
FDSize:\t1024\n\
Groups:\t1079 3001 3002 3003 9997 20281 50281 99909997 \n\
VmPeak:\t76966256 kB\n\
VmSize:\t74489196 kB\n\
VmLck:\t       0 kB\n\
VmPin:\t       0 kB\n\
VmHWM:\t 1332896 kB\n\
VmRSS:\t  653604 kB\n\
RssAnon:\t  481564 kB\n\
RssFile:\t  156120 kB\n\
RssShmem:\t   15920 kB\n\
VmData:\t 7587328 kB\n\
VmStk:\t    8192 kB\n\
VmExe:\t       8 kB\n\
VmLib:\t  432720 kB\n\
VmPTE:\t    7252 kB\n\
VmSwap:\t       0 kB\n\
CoreDumping:\t0\n\
THP_enabled:\t1\n\
Threads:\t373\n\
SigQ:\t0/42559\n\
SigPnd:\t0000000000000000\n\
ShdPnd:\t0000000000000000\n\
SigBlk:\t0000000080001200\n\
SigIgn:\t0000000000001001\n\
SigCgt:\t0000006e400086fc\n\
CapInh:\t0000000000000000\n\
CapPrm:\t0000000000000000\n\
CapEff:\t0000000000000000\n\
CapBnd:\t0000000000000000\n\
CapAmb:\t0000000000000000\n\
NoNewPrivs:\t0\n\
Seccomp:\t2\n\
Seccomp_filters:\t1\n\
Speculation_Store_Bypass:\tthread vulnerable\n\
Cpus_allowed:\t07\n\
Cpus_allowed_list:\t0-2\n\
Mems_allowed:\t1\n\
Mems_allowed_list:\t0\n\
voluntary_ctxt_switches:\t819637\n\
nonvoluntary_ctxt_switches:\t82707\n"
    )
}

fn fetch_cpuinfo() -> String {
    let mut s = String::with_capacity(2048);
    for cpu in 0..8 {
        let (variant, part, rev) = match cpu {
            0..=3 => ("0x0", "0xd46", "3"),
            4..=6 => ("0x2", "0xd47", "0"),
            _ => ("0x2", "0xd48", "0"),
        };
        s.push_str(&format!(
            "processor\t: {cpu}\n\
BogoMIPS\t: 38.40\n\
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm jscvt fcma lrcpc dcpop sha3 sm3 sm4 asimddp sha512 asimdfhm dit uscat ilrcpc flagm ssbs sb paca pacg dcpodp flagm2 frint i8mm bti\n\
CPU implementer\t: 0x41\n\
CPU architecture: 8\n\
CPU variant\t: {variant}\n\
CPU part\t: {part}\n\
CPU revision\t: {rev}\n\n"
        ));
    }
    s
}

fn fetch_meminfo() -> String {
    "\
MemTotal:       11444400 kB
MemFree:          444328 kB
MemAvailable:    3060808 kB
Buffers:            2292 kB
Cached:          2735080 kB
SwapCached:            0 kB
Active:          1430388 kB
Inactive:        6251000 kB
Active(anon):      28972 kB
Inactive(anon):  5323536 kB
Active(file):    1401416 kB
Inactive(file):   927464 kB
Unevictable:      192884 kB
Mlocked:          191652 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Dirty:              2540 kB
Writeback:             0 kB
AnonPages:       5136980 kB
Mapped:          1164384 kB
Shmem:            221712 kB
KReclaimable:     871112 kB
Slab:             673940 kB
SReclaimable:     180828 kB
SUnreclaim:       493112 kB
KernelStack:      108816 kB
ShadowCallStack:   27232 kB
PageTables:       186052 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:     5722200 kB
Committed_AS:   192359556 kB
VmallocTotal:   262930368 kB
VmallocUsed:      303412 kB
VmallocChunk:          0 kB
Percpu:            13888 kB
AnonHugePages:         0 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:      4096 kB
FilePmdMapped:      4096 kB
CmaTotal:         499712 kB
CmaFree:               0 kB
"
    .to_string()
}

fn fetch_stat() -> String {
    "\
cpu  70908543 2318391 57682285 205626547 265784 11502233 1505790 0 0 0
cpu0 7302248 343336 11528431 26247442 27384 2556821 401344 0 0 0
cpu1 9124285 580758 11024217 24904821 29376 2635234 311959 0 0 0
cpu2 8461182 354844 10910391 3640938 4786 2546246 249470 0 0 0
cpu3 7376835 227391 10245171 4156813 4695 2394473 281332 0 0 0
cpu4 10388918 244107 4595589 34689258 56474 439396 62430 0 0 0
cpu5 9161975 185637 3753596 36858345 42296 357412 122333 0 0 0
cpu6 9141509 191244 3678030 37028283 42926 347915 55033 0 0 0
cpu7 9951587 191070 1946857 38100643 57843 224732 21887 0 0 0
ctxt 9964111933
btime 1686854207
processes 27829795
procs_running 3
procs_blocked 0
softirq 646165898 227595 128247124 464901 50364798 35293690 0 9753380 65978203 58578 355777629
"
    .to_string()
}

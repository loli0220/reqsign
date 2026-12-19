use crate::crypto::hex;
use crate::pc::PcSignOutput;
use crate::pc::x86_emu::{
    GuestHeap, HostMmap, StubTable, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UcHandle, UcX86,
    le_i32, le_i64, le_u16, le_u32, le_u64, reg, with_guest_buffers, write_return_stub,
};
use crate::qsec::jni_impl::SsoPacket;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ops::Range;
use std::os::raw::c_int;
use std::path::Path;

use self::libc::dispatch_linux_stub;

mod format;
mod libc;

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
const SCRATCH_SIZE: usize = 256 * 1024;
const STREAM_BASE: u64 = 0x7000_0000;
const MAX_GUEST_READ: usize = 1024 * 1024;
const LIBC_ERROR: u64 = u64::MAX;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_TLS: u32 = 7;

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_JMPREL: u64 = 23;
const DT_INIT_ARRAY: u64 = 25;
const DT_INIT_ARRAYSZ: u64 = 27;

const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_DTPMOD64: u32 = 16;
const R_X86_64_DTPOFF64: u32 = 17;

fn elf_range(offset: u64, size: u64, limit: usize) -> Result<Range<usize>> {
    let end = offset.checked_add(size).context("ELF range overflow")?;
    ensure!(end <= limit as u64, "ELF range exceeds bounds");
    Ok(offset as usize..end as usize)
}

#[derive(Debug, Clone, Copy)]
pub struct LinuxSignTargets {
    pub sign_va: u64,
    pub reg_storage_va: Option<u64>,
    pub fekit_init_va: Option<u64>,
    pub update_cmd_list_va: Option<u64>,
    pub set_channel_proxy_va: Option<u64>,
    pub is_login_va: Option<u64>,
    pub get_cmd_list_va: Option<u64>,
    pub on_receive_va: Option<u64>,
}

struct Elf64Load {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    flags: u32,
}

enum LinuxVirtualFile {
    Random,
    Bytes { data: Vec<u8>, pos: usize },
}

struct LinuxEmuCtx {
    uc: *const UcX86,
    heap: GuestHeap,
    stubs: StubTable,
    image_base: u64,
    wrapper_name_addr: u64,
    errno_addr: u64,
    ctype_b_addr: u64,
    ctype_tolower_addr: u64,
    ctype_toupper_addr: u64,
    sstream_vptr_addr: u64,
    sstreams: HashMap<u64, (String, usize)>,
    tls_slots: HashMap<u64, u64>,
    next_tls_slot: u64,
    pt_tls_base: u64,
    pt_tls_size: u64,
    once_call_got_addr: u64,
    tls_keys: HashMap<u32, u64>,
    next_tls_key: u32,
    vfiles: HashMap<u64, LinuxVirtualFile>,
    next_vfd: u64,
    machine_id: String,
    boot_id: String,
    kv_store: HashMap<String, Vec<u8>>,
    packets: Vec<SsoPacket>,
    cmd_whitelist: Vec<String>,
    storage_set_cb: u64,
    storage_get_cb: u64,
    storage_free_cb: u64,
    channel_cb: u64,
    cmd_list_cb: u64,
    unimpl_logged: HashSet<String>,
    debug: bool,
    last_fault: Option<String>,
    rand_state: u64,
}

fn linux_random_uuid_bytes() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| anyhow::anyhow!("Get Linux guest random bytes: {e}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(bytes)
}

fn linux_random_uuid_v4() -> Result<String> {
    let b = linux_random_uuid_bytes()?;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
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
    ))
}

impl LinuxEmuCtx {
    fn open_virtual_file(&mut self, path: &str) -> Option<u64> {
        let vf = match path {
            "/dev/urandom" | "/dev/random" => LinuxVirtualFile::Random,
            "/proc/sys/kernel/random/uuid" => LinuxVirtualFile::Bytes {
                data: format!("{}\n", linux_random_uuid_v4().ok()?).into_bytes(),
                pos: 0,
            },
            "/etc/machine-id" | "/var/lib/dbus/machine-id" => LinuxVirtualFile::Bytes {
                data: format!("{}\n", self.machine_id).into_bytes(),
                pos: 0,
            },
            "/proc/sys/kernel/random/boot_id" => LinuxVirtualFile::Bytes {
                data: format!("{}\n", self.boot_id).into_bytes(),
                pos: 0,
            },
            "/proc/uptime" => LinuxVirtualFile::Bytes {
                data: b"86400.12 345600.45\n".to_vec(),
                pos: 0,
            },
            "/proc/meminfo" => LinuxVirtualFile::Bytes {
                data: b"MemTotal:       16384000 kB\nMemFree:         8192000 kB\nMemAvailable:   12288000 kB\n".to_vec(),
                pos: 0,
            },
            "/proc/cpuinfo" => LinuxVirtualFile::Bytes {
                data: b"processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7-12700H\ncpu cores\t: 4\n\n".to_vec(),
                pos: 0,
            },
            "/proc/version" => LinuxVirtualFile::Bytes {
                data: b"Linux version 6.6.12-generic (gcc 12.3.0) #1 SMP PREEMPT_DYNAMIC\n".to_vec(),
                pos: 0,
            },
            "/proc/sys/kernel/version" => LinuxVirtualFile::Bytes {
                data: b"#1 SMP PREEMPT_DYNAMIC\n".to_vec(),
                pos: 0,
            },
            "/proc/1000/comm" | "/proc/self/comm" => LinuxVirtualFile::Bytes {
                data: b"qq\n".to_vec(),
                pos: 0,
            },
            "/sys/class/dmi/id/sys_vendor" | "/sys/class/dmi/id/bios_vendor" => {
                LinuxVirtualFile::Bytes {
                    data: b"LENOVO\n".to_vec(),
                    pos: 0,
                }
            }
            "/sys/class/dmi/id/product_name" => LinuxVirtualFile::Bytes {
                data: b"21CBCTO1WW\n".to_vec(),
                pos: 0,
            },
            "/sys/class/dmi/id/bios_version" => LinuxVirtualFile::Bytes {
                data: b"N3AET79W (1.44 )\n".to_vec(),
                pos: 0,
            },
            "/sys/class/dmi/id/bios_date" => LinuxVirtualFile::Bytes {
                data: b"10/27/2023\n".to_vec(),
                pos: 0,
            },
            "/sys/class/dmi/id/modalias" => LinuxVirtualFile::Bytes {
                data: b"dmi:bvnLENOVO:bvrN3AET79W:bd10/27/2023:svnLENOVO:pn21CBCTO1WW:\n".to_vec(),
                pos: 0,
            },
            _ => return None,
        };
        let handle = self.next_vfd;
        self.next_vfd += 1;
        self.vfiles.insert(handle, vf);
        Some(handle)
    }

    fn read_virtual_file(
        &mut self,
        handle: u64,
        max_len: usize,
        copy: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Option<usize> {
        let max_len = max_len.min(MAX_GUEST_READ);
        match self.vfiles.get_mut(&handle)? {
            LinuxVirtualFile::Random => {
                let mut buf = vec![0; max_len];
                getrandom::fill(&mut buf).ok()?;
                copy(&buf).ok()?;
                Some(buf.len())
            }
            LinuxVirtualFile::Bytes { data, pos } => {
                let start = (*pos).min(data.len());
                let len = (data.len() - start).min(max_len);
                copy(&data[start..start + len]).ok()?;
                *pos += len;
                Some(len)
            }
        }
    }
}

fn linux_getrandom(uc: &UcX86, errno_addr: u64, dst: u64, len: u64) -> u64 {
    let mut buf = vec![0; (len as usize).min(MAX_GUEST_READ)];
    let errno = if getrandom::fill(&mut buf).is_err() {
        5 // EIO
    } else if uc.mem_write(dst, &buf).is_err() {
        14 // EFAULT
    } else {
        return buf.len() as u64;
    };
    let _ = uc.write_u32(errno_addr, errno);
    LIBC_ERROR
}

pub struct LinuxPcSigner {
    uc: Box<UcX86>,
    ctx: Box<LinuxEmuCtx>,
    targets: LinuxSignTargets,
    initialized_for: Option<(String, String, String, String)>,
}

unsafe impl Send for LinuxPcSigner {}

impl LinuxPcSigner {
    pub fn load(wrapper_path: &Path, debug: bool) -> Result<Self> {
        let file_bytes = std::fs::read(wrapper_path)
            .with_context(|| format!("Read Linux wrapper.node {}", wrapper_path.display()))?;
        ensure!(
            file_bytes.len() >= 64
                && &file_bytes[0..4] == b"\x7fELF"
                && file_bytes[4] == 2
                && le_u16(&file_bytes, 18)? == 62, // EM_X86_64
            "Expected an ELF64 x86_64 wrapper.node"
        );

        let e_phoff = le_u64(&file_bytes, 0x20)?;
        let e_phentsize = le_u16(&file_bytes, 0x36)? as usize;
        let e_phnum = le_u16(&file_bytes, 0x38)? as usize;
        ensure!(e_phentsize >= 56, "Invalid ELF64 program header size");
        let headers = elf_range(e_phoff, (e_phentsize * e_phnum) as u64, file_bytes.len())
            .context("Invalid ELF64 program header table")?;

        let mut loads = Vec::new();
        let mut dynamic = None;
        let mut pt_tls: Option<(u64, u64, u64)> = None;
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;

        for header in file_bytes[headers].chunks_exact(e_phentsize) {
            let p_type = le_u32(header, 0)?;
            let p_flags = le_u32(header, 4)?;
            let p_offset = le_u64(header, 8)?;
            let p_vaddr = le_u64(header, 16)?;
            let p_filesz = le_u64(header, 32)?;
            let p_memsz = le_u64(header, 40)?;
            if p_type == PT_LOAD {
                ensure!(p_filesz <= p_memsz, "Invalid PT_LOAD segment sizes");
                elf_range(p_offset, p_filesz, file_bytes.len())
                    .context("Invalid PT_LOAD file range")?;
                let end = p_vaddr
                    .checked_add(p_memsz)
                    .context("Invalid PT_LOAD virtual range")?;
                min_va = min_va.min(p_vaddr & !0xfff);
                max_va = max_va.max(end);
                loads.push(Elf64Load {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                    flags: p_flags,
                });
            } else if p_type == PT_DYNAMIC {
                dynamic = Some(
                    elf_range(p_offset, p_filesz, file_bytes.len())
                        .context("Invalid PT_DYNAMIC range")?,
                );
            } else if p_type == PT_TLS && p_memsz > 0 {
                ensure!(
                    p_filesz <= p_memsz && p_memsz <= HEAP_SIZE as u64,
                    "Invalid PT_TLS segment sizes"
                );
                pt_tls = Some((p_vaddr, p_filesz, p_memsz));
            }
        }
        ensure!(
            !loads.is_empty() && min_va == 0 && (1..=HEAP_BASE - IMAGE_BASE).contains(&max_va),
            "Invalid ELF64 PT_LOAD layout"
        );

        let image_size = usize::try_from(max_va)?
            .checked_next_multiple_of(0x1000)
            .context("ELF image size overflow")?;
        let mut image_mem = HostMmap::new(image_size)?;
        let img = image_mem.as_mut_slice();

        for seg in &loads {
            let src_start = seg.offset as usize;
            let src_end = src_start + seg.filesz as usize;
            let dst_start = seg.vaddr as usize;
            let dst_end = dst_start + seg.filesz as usize;
            ensure!(
                src_end <= file_bytes.len() && dst_end <= img.len(),
                "PT_LOAD out of bounds"
            );
            img[dst_start..dst_end].copy_from_slice(&file_bytes[src_start..src_end]);
        }

        // Auto-discover sign and fekit_init addresses from the mapped image
        let targets = discover_linux_targets(img, &loads)?;
        if debug {
            log::debug!(
                target: "pc::linux",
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

        // Parse PT_DYNAMIC
        let mut dyn_tags: HashMap<u64, u64> = HashMap::new();
        let dynamic = &file_bytes[dynamic.context("Missing PT_DYNAMIC segment")?];
        let (entries, remainder) = dynamic.as_chunks::<16>();
        ensure!(remainder.is_empty(), "Invalid PT_DYNAMIC entry size");
        for entry in entries {
            let tag = le_u64(entry, 0)?;
            let val = le_u64(entry, 8)?;
            if tag == DT_NULL {
                break;
            }
            dyn_tags.insert(tag, val);
        }

        let strtab_va = *dyn_tags.get(&DT_STRTAB).context("Missing DT_STRTAB")?;
        let strsz = *dyn_tags.get(&DT_STRSZ).context("Missing DT_STRSZ")?;
        let strtab = elf_range(strtab_va, strsz, img.len()).context("Invalid ELF string table")?;
        let symtab_va = *dyn_tags.get(&DT_SYMTAB).context("Missing DT_SYMTAB")?;

        let mut uc = Box::new(UcX86::new()?);
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(STUB_BASE, STUB_SIZE, UC_PROT_ALL)?;
        uc.mem_map(TLS_BASE, TLS_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(RET_ADDR, 0x1000, UC_PROT_ALL)?;
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        write_return_stub(&uc, RET_ADDR)?;

        // Setup FS_BASE for Linux x86_64 TLS & stack canary (%fs:0x28)
        let tcb_addr = TLS_BASE + 0x2000;
        uc.write_u64(tcb_addr, tcb_addr)?; // %fs:0x0 self pointer
        uc.write_u64(tcb_addr + 0x28, 0x59a3_7c1d_4e8b_0200)?; // stack guard canary
        uc.reg_write(reg::FS_BASE, tcb_addr)?;

        // Prepare scratch data: wrapper filename, errno, ctype tables
        let wrapper_name_addr = SCRATCH_BASE;
        uc.mem_write(wrapper_name_addr, b"./wrapper.node\0")?;
        let errno_addr = SCRATCH_BASE + 0x100;
        uc.write_u32(errno_addr, 0)?;

        // Build POSIX ctype tables for __ctype_b_loc / __ctype_tolower_loc / __ctype_toupper_loc
        let ctype_b_table = SCRATCH_BASE + 0x1000; // 384 * u16, pointer returned is +128*2
        let mut b_bytes = vec![0u8; 384 * 2];
        for ch in 0u16..256 {
            let mut flags: u16 = 0;
            let c = ch as u8;
            if c.is_ascii_uppercase() {
                flags |= 0x0100;
            } // _ISupper
            if c.is_ascii_lowercase() {
                flags |= 0x0200;
            } // _ISlower
            if c.is_ascii_alphabetic() {
                flags |= 0x0400;
            } // _ISalpha
            if c.is_ascii_digit() {
                flags |= 0x0800;
            } // _ISdigit
            if c.is_ascii_hexdigit() {
                flags |= 0x1000;
            } // _ISxdigit
            if matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
                flags |= 0x2000;
            } // _ISspace
            if (0x20..=0x7e).contains(&c) {
                flags |= 0x4000;
            } // _ISprint
            if (0x21..=0x7e).contains(&c) {
                flags |= 0x8000;
            } // _ISgraph
            if c == b' ' || c == b'\t' {
                flags |= 0x0001;
            } // _ISblank
            if c < 0x20 || c == 0x7f {
                flags |= 0x0002;
            } // _IScntrl
            if c.is_ascii_punctuation() {
                flags |= 0x0004;
            } // _ISpunct
            if c.is_ascii_alphanumeric() {
                flags |= 0x0008;
            } // _ISalnum
            let idx = (128 + ch as usize) * 2;
            b_bytes[idx..idx + 2].copy_from_slice(&flags.to_le_bytes());
        }
        uc.mem_write(ctype_b_table, &b_bytes)?;
        let ctype_b_ptr_addr = SCRATCH_BASE + 0x200;
        uc.write_u64(ctype_b_ptr_addr, ctype_b_table + 128 * 2)?;

        let tolower_table = SCRATCH_BASE + 0x2000;
        let toupper_table = SCRATCH_BASE + 0x3000;
        let mut lo_bytes = vec![0u8; 384 * 4];
        let mut up_bytes = vec![0u8; 384 * 4];
        for i in -128i32..256 {
            let idx = ((i + 128) as usize) * 4;
            let lo = if (b'A' as i32..=b'Z' as i32).contains(&i) {
                i + 32
            } else {
                i
            };
            let up = if (b'a' as i32..=b'z' as i32).contains(&i) {
                i - 32
            } else {
                i
            };
            lo_bytes[idx..idx + 4].copy_from_slice(&lo.to_le_bytes());
            up_bytes[idx..idx + 4].copy_from_slice(&up.to_le_bytes());
        }
        uc.mem_write(tolower_table, &lo_bytes)?;
        uc.mem_write(toupper_table, &up_bytes)?;
        let ctype_tolower_ptr_addr = SCRATCH_BASE + 0x208;
        let ctype_toupper_ptr_addr = SCRATCH_BASE + 0x210;
        uc.write_u64(ctype_tolower_ptr_addr, tolower_table + 128 * 4)?;
        uc.write_u64(ctype_toupper_ptr_addr, toupper_table + 128 * 4)?;

        // Resolve relocations directly in host buffer before uc_mem_map_ptr!
        let mut stubs = StubTable::new(STUB_BASE, STUB_SIZE);
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;

        // Fake vtable for std::basic_stringstream so `while (std::getline(ss, tok, delim))`
        // can read vbase_offset = *(vptr - 0x18) = 0x10 and check ios_base::_M_streambuf_state at this+0x10+0x20.
        let sstream_vtable_base = SCRATCH_BASE + 0x500;
        uc.write_u64(sstream_vtable_base, 0x10)?; // vbase_offset at vptr - 0x18
        let sstream_vptr_addr = sstream_vtable_base + 0x18;

        // Special data symbols (like stderr/stdout/stdin)
        let dummy_file_addr = SCRATCH_BASE + 0x400;
        uc.write_u64(dummy_file_addr, 0)?;
        let dummy_vtable_base = SCRATCH_BASE + 0x600;
        // Fill a safe dummy vtable/VTT area with zero pointers + valid vbase offset at +0x18
        uc.mem_write(dummy_vtable_base, &[0u8; 0x200])?;
        uc.write_u64(dummy_vtable_base + 0x10, dummy_vtable_base + 0x40)?;
        uc.write_u64(dummy_vtable_base + 0x28, 0x10)?;
        let login_name_addr = SCRATCH_BASE + 0x800;
        uc.mem_write(login_name_addr, b"user\0")?;
        // The imported environment pointer refers to an empty, null-terminated vector.
        let environ_addr = SCRATCH_BASE + 0x810;
        let empty_envp_addr = environ_addr + 8;
        uc.write_u64(environ_addr, empty_envp_addr)?;
        uc.write_u64(empty_envp_addr, 0)?;

        let read_sym = |buf: &[u8], sym_idx: usize| -> Result<(String, u16, u64)> {
            let off = symtab_va
                .checked_add(sym_idx as u64 * 24)
                .context("ELF symbol offset overflow")?;
            let sym = &buf[elf_range(off, 24, buf.len())?];
            let st_name = le_u32(sym, 0)? as usize;
            let st_shndx = le_u16(sym, 6)?;
            let st_value = le_u64(sym, 8)?;
            let name = if let Some(rest) = buf[strtab.clone()].get(st_name..) {
                let end = rest.iter().position(|&b| b == 0).unwrap_or(0);
                String::from_utf8_lossy(&rest[..end]).into_owned()
            } else {
                String::new()
            };
            Ok((name, st_shndx, st_value))
        };

        let mut once_call_got_addr = 0u64;
        let mut apply_rela_table = |va: u64, sz: u64| -> Result<()> {
            ensure!(sz.is_multiple_of(24), "Invalid ELF RELA table entry size");
            let entries = elf_range(va, sz, img.len()).context("Invalid ELF RELA table")?;
            for pos in entries.step_by(24) {
                let r_offset = le_u64(img, pos)?;
                let r_info = le_u64(img, pos + 8)?;
                let r_addend = le_i64(img, pos + 16)?;
                let r_type = (r_info & 0xffff_ffff) as u32;
                let r_sym = (r_info >> 32) as usize;

                let val: Option<u64> = match r_type {
                    R_X86_64_NONE => None,
                    R_X86_64_RELATIVE => Some(IMAGE_BASE.wrapping_add(r_addend as u64)),
                    R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => {
                        let (name, shndx, st_val) = read_sym(img, r_sym)?;
                        let sym_addr = if shndx != 0 && st_val != 0 {
                            IMAGE_BASE
                                .checked_add(st_val)
                                .context("ELF symbol address overflow")?
                        } else if name.is_empty() {
                            0
                        } else if matches!(name.as_str(), "stdout" | "stderr" | "stdin") {
                            dummy_file_addr
                        } else if matches!(name.as_str(), "environ" | "__environ" | "_environ") {
                            environ_addr
                        } else if name.starts_with("_ZTV")
                            || name.starts_with("_ZTT")
                            || name.starts_with("_ZTI")
                        {
                            dummy_vtable_base + 0x40
                        } else {
                            stubs.intern(&uc, &name)?
                        };
                        let resolved = if r_type == R_X86_64_64 {
                            sym_addr.wrapping_add(r_addend as u64)
                        } else {
                            sym_addr
                        };
                        Some(resolved)
                    }
                    R_X86_64_DTPMOD64 => {
                        let (name, _, _) = read_sym(img, r_sym)?;
                        if name.contains("__once_call") && !name.contains("__once_callable") {
                            elf_range(r_offset, 8, img.len())?;
                            once_call_got_addr = IMAGE_BASE + r_offset;
                        }
                        // Module 1 = image's own PT_TLS; module 2 = external TLS symbols
                        Some(if r_sym == 0 { 1 } else { 2 })
                    }
                    R_X86_64_DTPOFF64 => {
                        let (_, _, st_val) = read_sym(img, r_sym)?;
                        Some(st_val.wrapping_add(r_addend as u64))
                    }
                    _ => None,
                };
                if let Some(v) = val {
                    let slot = elf_range(r_offset, 8, img.len())
                        .context("Invalid ELF relocation destination")?;
                    img[slot].copy_from_slice(&v.to_le_bytes());
                }
            }
            Ok(())
        };

        if let (Some(&va), Some(&sz)) = (dyn_tags.get(&DT_RELA), dyn_tags.get(&DT_RELASZ)) {
            apply_rela_table(va, sz)?;
        }
        if let (Some(&va), Some(&sz)) = (dyn_tags.get(&DT_JMPREL), dyn_tags.get(&DT_PLTRELSZ)) {
            apply_rela_table(va, sz)?;
        }

        // Collect FEKit-range .init_array C++ static constructors after relocations are applied.
        let mut fekit_inits: Vec<u64> = Vec::new();
        if let (Some(&va), Some(&sz)) =
            (dyn_tags.get(&DT_INIT_ARRAY), dyn_tags.get(&DT_INIT_ARRAYSZ))
        {
            let entries = elf_range(va, sz, img.len()).context("Invalid ELF init array range")?;
            ensure!(
                entries.len().is_multiple_of(8),
                "Invalid ELF init array entry size"
            );
            // FEKit (libfekit.a) spans ~7MB starting just before sign_va (e.g. sign_va=0x677ad71,
            // constructors from 0x682ff86 through 0x6ddb0a1). Exclude unrelated wrapper.node
            // constructors well before FEKit while capturing all FEKit static initializers.
            let min_rva = targets.sign_va.saturating_sub(0x100_000);
            let max_rva = targets.sign_va.saturating_add(0x800_000);
            for off in entries.step_by(8) {
                let fn_ptr = le_u64(img, off)?;
                if let Some(rva) = fn_ptr.checked_sub(IMAGE_BASE)
                    && (min_rva..=max_rva).contains(&rva)
                {
                    fekit_inits.push(fn_ptr);
                }
            }
            if debug {
                log::debug!(
                    target: "pc::linux",
                    "found {} FEKit .init_array initializers",
                    fekit_inits.len()
                );
            }
        }

        if let Some((tls_va, tls_filesz, _)) = pt_tls {
            elf_range(tls_va, tls_filesz, img.len()).context("Invalid PT_TLS data range")?;
        }
        uc.mem_map_host(IMAGE_BASE, image_mem, UC_PROT_ALL)?;

        let mut heap = GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64);
        let (pt_tls_base, pt_tls_size) = if let Some((tls_va, tls_filesz, tls_memsz)) = pt_tls {
            let memsz = tls_memsz as usize;
            let base = heap
                .alloc(memsz.max(64), 16)
                .context("Out of guest heap for Linux PT_TLS block")?;
            uc.mem_write(base, &vec![0u8; memsz])?;
            if tls_filesz > 0 {
                let init_bytes = uc.mem_read_vec(IMAGE_BASE + tls_va, tls_filesz as usize)?;
                uc.mem_write(base, &init_bytes)?;
            }
            (base, tls_memsz)
        } else {
            (0, 0)
        };

        let uc_ptr: *const UcX86 = &*uc;
        let mut ctx = Box::new(LinuxEmuCtx {
            uc: uc_ptr,
            heap,
            stubs,
            image_base: IMAGE_BASE,
            wrapper_name_addr,
            errno_addr,
            ctype_b_addr: ctype_b_ptr_addr,
            ctype_tolower_addr: ctype_tolower_ptr_addr,
            ctype_toupper_addr: ctype_toupper_ptr_addr,
            sstream_vptr_addr,
            sstreams: HashMap::new(),
            tls_slots: HashMap::new(),
            next_tls_slot: TLS_BASE + 0x4000,
            pt_tls_base,
            pt_tls_size,
            once_call_got_addr,
            tls_keys: HashMap::new(),
            next_tls_key: 1,
            vfiles: HashMap::new(),
            next_vfd: 100,
            machine_id: hex::encode_lower(&linux_random_uuid_bytes()?),
            boot_id: linux_random_uuid_v4()?,
            kv_store: HashMap::new(),
            packets: Vec::new(),
            cmd_whitelist: Vec::new(),
            storage_set_cb,
            storage_get_cb,
            storage_free_cb,
            channel_cb,
            cmd_list_cb,
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: fastrand::u64(1..=u64::MAX),
        });

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut LinuxEmuCtx).cast();
        uc.add_intr_hook(linux_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(linux_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            targets,
            initialized_for: None,
        };
        for fn_ptr in fekit_inits {
            if let Err(e) = signer.call_sysv(fn_ptr, &[])
                && debug
            {
                log::debug!(target: "pc::linux", "init_array {fn_ptr:#x} err: {e}");
            }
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
        if let Some(reg_storage) = self.targets.reg_storage_va {
            let s = self.ctx.storage_set_cb;
            let g = self.ctx.storage_get_cb;
            let f = self.ctx.storage_free_cb;
            self.call_sysv(IMAGE_BASE + reg_storage, &[s, g, f])?;
        }
        if let Some(set_chan) = self.targets.set_channel_proxy_va {
            let cb = self.ctx.channel_cb;
            self.call_sysv(IMAGE_BASE + set_chan, &[cb])?;
        }
        if let Some(init_va) = self.targets.fekit_init_va {
            let args = ["", q36, qua, uin, guid];
            let sizes = [
                40,
                1,
                q36.len() + 1,
                qua.len() + 1,
                uin.len() + 1,
                guid.len() + 1,
            ];
            self.with_guest_buffers(sizes, |signer, [arg_struct, strings @ ..]| {
                for (index, (value, addr)) in args.into_iter().zip(strings).enumerate() {
                    signer.write_cstr(addr, value)?;
                    signer.uc.write_u64(arg_struct + index as u64 * 8, addr)?;
                }
                signer.call_sysv(IMAGE_BASE + init_va, &[arg_struct])
            })?;
        }
        if let Some(update_cmd) = self.targets.update_cmd_list_va {
            let cb = self.ctx.cmd_list_cb;
            let _ = self.call_sysv(IMAGE_BASE + update_cmd, &[cb]);
        }
        if let Some(is_login) = self.targets.is_login_va {
            let logged_in = !uin.is_empty() && uin != "0";
            let login_uin = if logged_in { uin } else { "" };
            self.with_guest_buffers([login_uin.len() + 1], |signer, [s_uin]| {
                signer.write_cstr(s_uin, login_uin)?;
                signer.call_sysv(IMAGE_BASE + is_login, &[u64::from(logged_in), s_uin])
            })?;
        }
        self.initialized_for = Some(key);
        Ok(())
    }

    pub fn sign(&mut self, req: &super::PcSignRequest<'_>) -> Result<PcSignOutput> {
        self.ensure_init(req.qua, req.uin, req.guid, req.q36)?;
        let raw = self.with_guest_buffers(
            [req.cmd.len() + 1, req.body.len().max(16), 0x300],
            |signer, [cmd_ptr, src_ptr, out_ptr]| {
                signer.write_cstr(cmd_ptr, req.cmd)?;
                signer.uc.mem_write(src_ptr, req.body)?;
                signer.uc.mem_write(out_ptr, &[0u8; 0x300])?;
                let rc = signer.call_sysv(
                    IMAGE_BASE + signer.targets.sign_va,
                    &[
                        cmd_ptr,
                        src_ptr,
                        req.body.len() as u64,
                        req.seq as u32 as u64,
                        out_ptr,
                    ],
                )?;
                ensure!(rc == 0, "Linux wrapper.node sign returned error {rc}");
                signer.uc.mem_read_vec(out_ptr, 0x300)
            },
        )?;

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
        std::mem::take(&mut self.ctx.packets)
    }

    pub fn submit(&mut self, cmd: &str, data: &[u8], callback_id: i64) -> Result<()> {
        let Some(on_recv) = self.targets.on_receive_va else {
            bail!("Linux wrapper.node does not expose libsecO3OnReceive");
        };
        self.with_guest_buffers(
            [cmd.len() + 1, data.len()],
            |signer, [cmd_ptr, data_ptr]| {
                signer.write_cstr(cmd_ptr, cmd)?;
                signer.uc.mem_write(data_ptr, data)?;
                signer.call_sysv(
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
            if self.call_sysv(IMAGE_BASE + get_cmd, &[buf]).is_ok() {
                let list = read_o3_cmd_list_x86(&self.uc, buf);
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
            "Embedded NUL in Linux wrapper argument"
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

    fn call_sysv(&mut self, target: u64, args: &[u64]) -> Result<u64> {
        self.ctx.last_fault = None;
        let arg_regs = [reg::RDI, reg::RSI, reg::RDX, reg::RCX, reg::R8, reg::R9];
        for (i, &r) in arg_regs.iter().enumerate() {
            self.uc.reg_write(r, args.get(i).copied().unwrap_or(0))?;
        }
        // Align stack to 16 bytes before pushing return address (so RSP % 16 == 8 on entry)
        let sp = STACK_TOP - 8;
        self.uc.write_u64(sp, RET_ADDR)?;
        self.uc.reg_write(reg::RSP, sp)?;
        self.uc.reg_write(reg::RBP, 0)?;

        let res = self.uc.emu_start(target, RET_ADDR, 30_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "Linux x86_64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let end_rip = self.uc.reg_read(reg::RIP)?;
        if end_rip != RET_ADDR {
            bail!(
                "Linux x86_64 emu did not reach RET_ADDR (stopped at rip={end_rip:#x}, off={:#x}) | {}",
                end_rip.saturating_sub(self.ctx.image_base),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg::RAX)
    }
}

fn discover_linux_targets(img: &[u8], loads: &[Elf64Load]) -> Result<LinuxSignTargets> {
    let text_seg = loads
        .iter()
        .find(|s| (s.flags & 1) != 0)
        .context("No executable PT_LOAD segment in Linux wrapper.node")?;
    let t_start = text_seg.vaddr as usize;
    let t_end = (text_seg.vaddr + text_seg.filesz) as usize;

    // 1. Locate "MSFSign failed" string in rodata
    let needle = b"MSFSign failed";
    let str_va = img
        .windows(needle.len())
        .position(|w| w == needle)
        .context("Could not find 'MSFSign failed' anchor string in Linux wrapper.node")?
        as u64;

    // 2. Find RIP-relative LEA in .text referencing str_va
    let mut xref_va = None;
    for i in t_start..t_end.saturating_sub(7) {
        if matches!(img[i], 0x48 | 0x4c) && img[i + 1] == 0x8d && (img[i + 2] & 0xc7) == 0x05 {
            let disp = le_i32(img, i + 3)?;
            let target = (i as u64).wrapping_add(7).wrapping_add(disp as i64 as u64);
            if target == str_va {
                xref_va = Some(i as u64);
                break;
            }
        }
    }
    let xref = xref_va.context("Could not find XREF to 'MSFSign failed' in Linux .text")?;

    // 3. Scan backwards [xref - 0x100 .. xref] for `29 f2 4c 8d 44 24` + `call rel32`
    let search_start = xref.saturating_sub(0x100) as usize;
    let search_end = xref as usize;
    let mut sign_va = None;
    let mut sign_call_site = None;
    let pat = [0x29u8, 0xf2, 0x4c, 0x8d, 0x44, 0x24];
    if let Some(rel_pos) = img[search_start..search_end]
        .windows(pat.len())
        .position(|w| w == pat)
    {
        let idx = search_start + rel_pos + 7;
        for pos in idx..(idx + 12).min(search_end.saturating_sub(4)) {
            if img[pos] == 0xe8 {
                let disp = le_i32(img, pos + 1)?;
                let call_site = pos as u64;
                let tgt = call_site.wrapping_add(5).wrapping_add(disp as i64 as u64);
                if !(t_start as u64..t_end as u64).contains(&tgt) {
                    continue;
                }
                sign_va = Some(tgt);
                sign_call_site = Some(call_site);
                break;
            }
        }
    }
    let sign_va = sign_va.context("Could not locate Linux sign() call site near MSFSign failed")?;
    let sign_call_site = sign_call_site.unwrap();

    // 4. Find the 3 init calls (reg_storage, fekit_init, reg_channel) right before sign_call_site!
    // In msf_security_sign_callback.cc, they target the same FEKit code region (within 0x20000 of sign_va).
    let init_scan_start = sign_call_site.saturating_sub(0xc0) as usize;
    let init_scan_end = sign_call_site as usize;
    let mut fekit_calls = Vec::new();
    for pos in init_scan_start..init_scan_end.saturating_sub(5) {
        if img[pos] == 0xe8 {
            let disp = le_i32(img, pos + 1)?;
            let tgt = (pos as u64)
                .wrapping_add(5)
                .wrapping_add(disp as i64 as u64);
            let dist = tgt.abs_diff(sign_va);
            if dist < 0x40000 && tgt != sign_va {
                fekit_calls.push(tgt);
            }
        }
    }
    let (reg_storage_va, fekit_init_va, update_cmd_list_va) = if fekit_calls.len() >= 3 {
        let n = fekit_calls.len();
        (
            Some(fekit_calls[n - 3]),
            Some(fekit_calls[n - 2]),
            Some(fekit_calls[n - 1]),
        )
    } else {
        (None, None, None)
    };

    // 5. Discover additional libsecO3 endpoints in the same msf_security_sign_callback.cc region.
    let region_start = sign_call_site.saturating_sub(0x2000).max(t_start as u64) as usize;
    let region_end = (sign_call_site + 0x1000).min(t_end as u64) as usize;

    // 5a. _libsecO3GetSecurityCmdList: `mov $0xfa8, %edx` (ba a8 0f 00 00) followed by `call rel32` into FEKit.
    let mut get_cmd_list_va = None;
    let fa8_pat = [0xbau8, 0xa8, 0x0f, 0x00, 0x00];
    for rel in img[region_start..region_end]
        .windows(fa8_pat.len())
        .enumerate()
        .filter_map(|(i, w)| (w == fa8_pat).then_some(region_start + i))
    {
        for pos in rel + 5..(rel + 40).min(region_end.saturating_sub(5)) {
            if img[pos] == 0xe8 {
                let d = le_i32(img, pos + 1)?;
                let tgt = (pos as u64).wrapping_add(5).wrapping_add(d as i64 as u64);
                if tgt.abs_diff(sign_va) < 0x40000 && tgt != sign_va {
                    get_cmd_list_va = Some(tgt);
                    break;
                }
            }
        }
        if get_cmd_list_va.is_some() {
            break;
        }
    }

    // 5b. _libsecO3SetChannelProxy & _libsecO3IsLogin:
    // Find `leaq fn(%rip), %rdi` (48 8d 3d rel32) + `call/jmp rel32` into FEKit (excluding update_cmd_list_va)
    // where `call` is followed shortly by `mov $1, %edi; call is_login` (bf 01 00 00 00 e8 rel32).
    let mut set_channel_proxy_va = None;
    let mut is_login_va = None;
    for pos in region_start..region_end.saturating_sub(16) {
        if img[pos] == 0x48 && img[pos + 1] == 0x8d && img[pos + 2] == 0x3d {
            for k in 7..=16usize {
                let cpos = pos + k;
                if cpos + 5 <= region_end && matches!(img[cpos], 0xe8 | 0xe9) {
                    let d = le_i32(img, cpos + 1)?;
                    let tgt = (cpos as u64).wrapping_add(5).wrapping_add(d as i64 as u64);
                    if tgt.abs_diff(sign_va) < 0x40000
                        && tgt != sign_va
                        && Some(tgt) != update_cmd_list_va
                        && Some(tgt) != reg_storage_va
                        && Some(tgt) != fekit_init_va
                    {
                        set_channel_proxy_va = Some(tgt);
                        // Check for `mov $1, %edi; call is_login` shortly after this call site
                        for j in cpos + 5..(cpos + 0x60).min(region_end.saturating_sub(10)) {
                            if img[j..j + 6] == [0xbf, 0x01, 0x00, 0x00, 0x00, 0xe8] {
                                let ld = le_i32(img, j + 6)?;
                                let ltgt = (j as u64 + 5)
                                    .wrapping_add(5)
                                    .wrapping_add(ld as i64 as u64);
                                if ltgt.abs_diff(sign_va) < 0x40000 && ltgt != sign_va {
                                    is_login_va = Some(ltgt);
                                    break;
                                }
                            }
                        }
                        break;
                    }
                }
            }
            if set_channel_proxy_va.is_some() && is_login_va.is_some() {
                break;
            }
        }
    }

    // 5c. _libsecO3OnReceive: `mov $1, %ecx` (b9 01 00 00 00) followed by `call/jmp rel32` into FEKit.
    let mut on_receive_va = None;
    let on_recv_pat = [0xb9u8, 0x01, 0x00, 0x00, 0x00];
    for pos in (sign_call_site as usize)..region_end.saturating_sub(10) {
        if img[pos..pos + 5] == on_recv_pat && matches!(img[pos + 5], 0xe8 | 0xe9) {
            let d = le_i32(img, pos + 6)?;
            let tgt = (pos as u64 + 5)
                .wrapping_add(5)
                .wrapping_add(d as i64 as u64);
            if tgt.abs_diff(sign_va) < 0x40000 && tgt != sign_va {
                on_receive_va = Some(tgt);
                break;
            }
        }
    }

    Ok(LinuxSignTargets {
        sign_va,
        reg_storage_va,
        fekit_init_va,
        update_cmd_list_va,
        set_channel_proxy_va,
        is_login_va,
        get_cmd_list_va,
        on_receive_va,
    })
}

fn read_o3_cmd_list_x86(uc: &UcX86, ptr: u64) -> Vec<String> {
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

extern "C" fn linux_mem_invalid_hook(
    _uc: UcHandle,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool {
    let ctx = unsafe { &mut *(user_data as *mut LinuxEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    let rip = uc.reg_read(reg::RIP).unwrap_or(0);
    let msg = format!(
        "MEM_INVALID access={access} addr={address:#x} size={size} val={value:#x} rip={rip:#x} (off={:#x})",
        rip.saturating_sub(ctx.image_base)
    );
    if ctx.debug {
        log::debug!(target: "pc::linux", "{msg}");
    }
    ctx.last_fault = Some(msg);
    false
}

extern "C" fn linux_intr_hook(_uc: UcHandle, intno: u32, user_data: *mut c_void) {
    let ctx = unsafe { &mut *(user_data as *mut LinuxEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    let rip = uc.reg_read(reg::RIP).unwrap_or(0);

    if intno != 3 {
        ctx.last_fault = Some(format!("Unexpected interrupt {intno} at rip={rip:#x}"));
        uc.emu_stop();
        return;
    }

    let Some((_id, name_str)) = ctx.stubs.lookup_by_rip(rip) else {
        ctx.last_fault = Some(format!("INT3 outside stub table at rip={rip:#x}"));
        uc.emu_stop();
        return;
    };
    let name = name_str.to_string();

    let a0 = uc.reg_read(reg::RDI).unwrap_or(0);
    let a1 = uc.reg_read(reg::RSI).unwrap_or(0);
    let a2 = uc.reg_read(reg::RDX).unwrap_or(0);
    let a3 = uc.reg_read(reg::RCX).unwrap_or(0);
    let a4 = uc.reg_read(reg::R8).unwrap_or(0);
    let a5 = uc.reg_read(reg::R9).unwrap_or(0);

    let mut tail_call: Option<u64> = None;
    let ret = dispatch_linux_stub(ctx, uc, &name, [a0, a1, a2, a3, a4, a5], &mut tail_call);
    let _ = uc.reg_write(reg::RAX, ret);
    if let Some(target) = tail_call {
        let _ = uc.reg_write(reg::RIP, target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_elf_rejects_overflowing_program_header_offset() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut header = [0u8; 64];
        header[..5].copy_from_slice(b"\x7fELF\x02");
        header[18..20].copy_from_slice(&62u16.to_le_bytes());
        header[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        header[54..56].copy_from_slice(&56u16.to_le_bytes());
        header[56..58].copy_from_slice(&1u16.to_le_bytes());
        std::io::Write::write_all(&mut file, &header).unwrap();
        let err = LinuxPcSigner::load(file.path(), false).err().unwrap();
        assert!(err.to_string().contains("program header table"));
    }

    #[test]
    #[ignore = "requires local Linux 3.2.33-52892 wrapper.node fixture"]
    fn linux_wrapper_login_bootstrap_preserves_uuid_and_named_callback() {
        let mut signer = LinuxPcSigner::load(
            Path::new("target/apple-research/desktop-52892/linux/wrapper.node"),
            false,
        )
        .unwrap();
        let req = crate::pc::PcSignRequest {
            cmd: "MessageSvc.PbSendMsg",
            body: &[0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef],
            seq: 1234,
            qua: "V1_LNX_NQ_3.2.33_52892_GW_B",
            uin: "114514",
            guid: "0123456789abcdef0123456789abcdef",
            q36: "",
        };
        assert_eq!(signer.sign(&req).unwrap().sec_sign.len(), 32);
        let uuid = signer.ctx.kv_store["app_uuid_20240606"].clone();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid[14], b'4');
        let packets = signer.drain_packets();
        assert!(packets.iter().any(|packet| {
            packet.callback_id == 0
                && packet.cmd == "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
                && !packet.body.is_empty()
        }));

        let live = signer.ctx.heap.live_bytes();
        assert!(
            signer
                .with_guest_buffers([16, HEAP_SIZE], |_, _| Ok(()))
                .is_err()
        );
        assert_eq!(signer.ctx.heap.live_bytes(), live);
        let failed: Result<()> =
            signer.with_guest_buffers([16], |_, _| anyhow::bail!("test error"));
        assert!(failed.is_err());
        assert_eq!(signer.ctx.heap.live_bytes(), live);

        assert_eq!(
            signer
                .sign(&crate::pc::PcSignRequest { seq: 1235, ..req })
                .unwrap()
                .sec_sign
                .len(),
            32
        );
        assert_eq!(signer.ctx.kv_store["app_uuid_20240606"], uuid);
    }
}

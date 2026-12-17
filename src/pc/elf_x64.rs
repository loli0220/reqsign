use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::raw::c_int;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pc::PcSignOutput;
use crate::pc::x86_emu::{
    GuestHeap, HostMmap, StubTable, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UcHandle, UcX86,
    align_up, align_up_u64, le_i32, le_i64, le_u16, le_u32, le_u64, reg, write_return_stub,
};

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

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_STRSZ: u64 = 10;
const DT_JMPREL: u64 = 23;

const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_DTPMOD64: u32 = 16;
const R_X86_64_DTPOFF64: u32 = 17;

#[derive(Debug, Clone, Copy)]
pub struct LinuxSignTargets {
    pub sign_va: u64,
    pub reg_storage_va: Option<u64>,
    pub fekit_init_va: Option<u64>,
    pub reg_channel_va: Option<u64>,
}

struct Elf64Load {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    flags: u32,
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
    once_call_got_addr: u64,
    tls_keys: HashMap<u32, u64>,
    next_tls_key: u32,
    kv_store: HashMap<String, Vec<u8>>,
    storage_read_cb: u64,
    storage_write_cb: u64,
    storage_free_cb: u64,
    channel_cb: u64,
    unimpl_logged: HashSet<String>,
    debug: bool,
    last_fault: Option<String>,
    rand_state: u64,
}

pub struct LinuxPcSigner {
    uc: Box<UcX86>,
    ctx: Box<LinuxEmuCtx>,
    targets: LinuxSignTargets,
    initialized_for: Option<(String, String, String)>,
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

        let e_phoff = le_u64(&file_bytes, 0x20)? as usize;
        let e_phentsize = le_u16(&file_bytes, 0x36)? as usize;
        let e_phnum = le_u16(&file_bytes, 0x38)? as usize;

        let mut loads = Vec::new();
        let mut dyn_off = 0usize;
        let mut dyn_sz = 0usize;
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;

        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            let p_type = le_u32(&file_bytes, off)?;
            let p_flags = le_u32(&file_bytes, off + 4)?;
            let p_offset = le_u64(&file_bytes, off + 8)?;
            let p_vaddr = le_u64(&file_bytes, off + 16)?;
            let p_filesz = le_u64(&file_bytes, off + 32)?;
            let p_memsz = le_u64(&file_bytes, off + 40)?;
            if p_type == PT_LOAD {
                min_va = min_va.min(p_vaddr & !0xfff);
                max_va = max_va.max(align_up_u64(p_vaddr + p_memsz, 0x1000));
                loads.push(Elf64Load {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                    flags: p_flags,
                });
            } else if p_type == PT_DYNAMIC {
                dyn_off = p_offset as usize;
                dyn_sz = p_filesz as usize;
            }
        }
        ensure!(
            !loads.is_empty() && min_va == 0,
            "Invalid ELF64 PT_LOAD layout"
        );

        let image_size = align_up(max_va as usize, 0x1000);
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
            log::debug!(target: "pc::linux", "discovered targets: sign={:#x} init={:?} reg_storage={:?} reg_chan={:?}",
                targets.sign_va,
                targets.fekit_init_va,
                targets.reg_storage_va,
                targets.reg_channel_va
            );
        }

        // Parse PT_DYNAMIC
        let mut dyn_tags: HashMap<u64, u64> = HashMap::new();
        for i in (0..dyn_sz).step_by(16) {
            let tag = le_u64(&file_bytes, dyn_off + i)?;
            let val = le_u64(&file_bytes, dyn_off + i + 8)?;
            if tag == DT_NULL {
                break;
            }
            dyn_tags.insert(tag, val);
        }

        let strtab_va = *dyn_tags.get(&DT_STRTAB).context("Missing DT_STRTAB")? as usize;
        let strsz = *dyn_tags.get(&DT_STRSZ).context("Missing DT_STRSZ")? as usize;
        let symtab_va = *dyn_tags.get(&DT_SYMTAB).context("Missing DT_SYMTAB")? as usize;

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
        let storage_read_cb = stubs.intern(&uc, "__reqsign_storage_read")?;
        let storage_write_cb = stubs.intern(&uc, "__reqsign_storage_write")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;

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
            let off = symtab_va + sym_idx * 24;
            let st_name = le_u32(buf, off)? as usize;
            let st_shndx = le_u16(buf, off + 6)?;
            let st_value = le_u64(buf, off + 8)?;
            let name = if st_name < strsz {
                let start = strtab_va + st_name;
                let end = buf[start..strtab_va + strsz]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| start + p)
                    .unwrap_or(start);
                String::from_utf8_lossy(&buf[start..end]).into_owned()
            } else {
                String::new()
            };
            Ok((name, st_shndx, st_value))
        };

        let mut once_call_got_addr = 0u64;
        let mut apply_rela_table = |va: u64, sz: u64| -> Result<()> {
            let start = va as usize;
            let end = start + sz as usize;
            for pos in (start..end).step_by(24) {
                let r_offset = le_u64(img, pos)? as usize;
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
                            IMAGE_BASE + st_val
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
                            once_call_got_addr = IMAGE_BASE + r_offset as u64;
                        }
                        Some(1)
                    }
                    R_X86_64_DTPOFF64 => {
                        let (_, _, st_val) = read_sym(img, r_sym)?;
                        Some(st_val.wrapping_add(r_addend as u64))
                    }
                    _ => None,
                };
                if let Some(v) = val
                    && r_offset + 8 <= img.len()
                {
                    img[r_offset..r_offset + 8].copy_from_slice(&v.to_le_bytes());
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

        uc.mem_map_host(IMAGE_BASE, image_mem, UC_PROT_ALL)?;

        let uc_ptr: *const UcX86 = &*uc;
        let mut ctx = Box::new(LinuxEmuCtx {
            uc: uc_ptr,
            heap: GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64),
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
            once_call_got_addr,
            tls_keys: HashMap::new(),
            next_tls_key: 1,
            kv_store: HashMap::new(),
            storage_read_cb,
            storage_write_cb,
            storage_free_cb,
            channel_cb,
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: 0x9e37_79b9_7f4a_7c15,
        });

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut LinuxEmuCtx).cast();
        uc.add_intr_hook(linux_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(linux_mem_invalid_hook, ctx_ptr)?;

        Ok(Self {
            uc,
            ctx,
            targets,
            initialized_for: None,
        })
    }

    pub fn ensure_init(&mut self, qua: &str, uin: &str, guid: &str) -> Result<()> {
        let key = (qua.to_string(), uin.to_string(), guid.to_string());
        if self.initialized_for.as_ref() == Some(&key) {
            return Ok(());
        }
        if let Some(reg_storage) = self.targets.reg_storage_va {
            let r = self.ctx.storage_read_cb;
            let w = self.ctx.storage_write_cb;
            let f = self.ctx.storage_free_cb;
            self.call_sysv(IMAGE_BASE + reg_storage, &[r, w, f])?;
        }
        if let Some(init_va) = self.targets.fekit_init_va {
            let s_empty = self.alloc_cstr("")?;
            let s_qua = self.alloc_cstr(qua)?;
            let s_uin = self.alloc_cstr(uin)?;
            let s_guid = self.alloc_cstr(guid)?;
            let arg_struct = self
                .ctx
                .heap
                .alloc(40, 8)
                .context("Out of guest heap for InitArgs")?;
            self.uc.write_u64(arg_struct, s_empty)?;
            self.uc.write_u64(arg_struct + 8, s_empty)?;
            self.uc.write_u64(arg_struct + 16, s_qua)?;
            self.uc.write_u64(arg_struct + 24, s_uin)?;
            self.uc.write_u64(arg_struct + 32, s_guid)?;
            let _ = self.call_sysv(IMAGE_BASE + init_va, &[arg_struct])?;
            self.ctx.heap.free(arg_struct);
            self.ctx.heap.free(s_empty);
            self.ctx.heap.free(s_qua);
            self.ctx.heap.free(s_uin);
            self.ctx.heap.free(s_guid);
        }
        if let Some(reg_chan) = self.targets.reg_channel_va {
            let cb = self.ctx.channel_cb;
            self.call_sysv(IMAGE_BASE + reg_chan, &[cb])?;
        }
        self.initialized_for = Some(key);
        Ok(())
    }

    pub fn sign(
        &mut self,
        cmd: &str,
        body: &[u8],
        seq: i32,
        qua: &str,
        uin: &str,
        guid: &str,
    ) -> Result<PcSignOutput> {
        self.ensure_init(qua, uin, guid)?;

        let cmd_ptr = self.alloc_cstr(cmd)?;
        let src_ptr = self
            .ctx
            .heap
            .alloc(body.len().max(16), 16)
            .context("Out of guest heap for sign src")?;
        if !body.is_empty() {
            self.uc.mem_write(src_ptr, body)?;
        }
        let out_ptr = self
            .ctx
            .heap
            .alloc(0x300, 16)
            .context("Out of guest heap for sign out")?;
        self.uc.mem_write(out_ptr, &[0u8; 0x300])?;

        // Push a return address inside wrapper.node? Wait: dladdr checks the return address!
        // Look at Linux 0x677adb5: mov rdi, [rsp+0x168] -> that's the caller's return address!
        // Our dladdr stub handles ANY address (including RET_ADDR) by reporting wrapper.node!
        let rc = self.call_sysv(
            IMAGE_BASE + self.targets.sign_va,
            &[
                cmd_ptr,
                src_ptr,
                body.len() as u64,
                seq as u32 as u64,
                out_ptr,
            ],
        )?;

        let raw = self.uc.mem_read_vec(out_ptr, 0x300)?;
        self.ctx.heap.free(cmd_ptr);
        self.ctx.heap.free(src_ptr);
        self.ctx.heap.free(out_ptr);

        if rc != 0 {
            bail!("Linux wrapper.node sign returned error {rc}");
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

    fn alloc_cstr(&mut self, s: &str) -> Result<u64> {
        let bytes = s.as_bytes();
        let addr = self
            .ctx
            .heap
            .alloc(bytes.len() + 1, 8)
            .context("Out of guest heap for cstr")?;
        self.uc.mem_write(addr, bytes)?;
        self.uc.mem_write(addr + bytes.len() as u64, &[0])?;
        Ok(addr)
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

        let res = self.uc.emu_start(target, RET_ADDR, 10_000_000, 0);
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
        for j in 0..12 {
            if img[idx + j] == 0xe8 {
                let disp = le_i32(img, idx + j + 1)?;
                let call_site = (idx + j) as u64;
                let tgt = call_site.wrapping_add(5).wrapping_add(disp as i64 as u64);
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
    let (reg_storage_va, fekit_init_va, reg_channel_va) = if fekit_calls.len() >= 3 {
        let n = fekit_calls.len();
        (
            Some(fekit_calls[n - 3]),
            Some(fekit_calls[n - 2]),
            Some(fekit_calls[n - 1]),
        )
    } else {
        (None, None, None)
    };

    Ok(LinuxSignTargets {
        sign_va,
        reg_storage_va,
        fekit_init_va,
        reg_channel_va,
    })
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

fn dispatch_linux_stub(
    ctx: &mut LinuxEmuCtx,
    uc: &UcX86,
    name: &str,
    a: [u64; 6],
    tail_call: &mut Option<u64>,
) -> u64 {
    // Strip symbol version suffix like "@@GLIBC_2.2.5" if present
    let base = name.split('@').next().unwrap_or(name);

    match base {
        // --- Our FEKit bridge callbacks ---
        "__reqsign_storage_read" => {
            // int read(const char* key, char** out_buf, size_t* out_len) or (key, out_val)
            let key = uc.read_cstr(a[0], 512).unwrap_or_default();
            if ctx.debug {
                log::debug!(target: "pc::linux", "storage_read({key:?}) a1={:#x} a2={:#x}",
                    a[1], a[2]
                );
            }
            if let Some(val) = ctx.kv_store.get(&key).cloned()
                && let Some(buf) = ctx.heap.alloc(val.len() + 1, 8)
            {
                let _ = uc.mem_write(buf, &val);
                let _ = uc.mem_write(buf + val.len() as u64, &[0]);
                if a[1] != 0 {
                    let _ = uc.write_u64(a[1], buf);
                }
                if a[2] != 0 {
                    let _ = uc.write_u64(a[2], val.len() as u64);
                }
                return 0;
            }
            1
        }
        "__reqsign_storage_write" => {
            let key = uc.read_cstr(a[0], 512).unwrap_or_default();
            let val = if a[1] != 0 && a[2] > 0 && a[2] < 1024 * 1024 {
                uc.mem_read_vec(a[1], a[2] as usize).unwrap_or_default()
            } else if a[1] != 0 {
                uc.read_cstr(a[1], 4096).unwrap_or_default().into_bytes()
            } else {
                Vec::new()
            };
            if ctx.debug {
                log::debug!(target: "pc::linux", "storage_write({key:?}, {}B)", val.len());
            }
            ctx.kv_store.insert(key, val);
            0
        }
        "__reqsign_storage_free" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "__reqsign_channel_send" => {
            let cmd = uc.read_cstr(a[0], 256).unwrap_or_default();
            if ctx.debug {
                log::debug!(target: "pc::linux", "channel_send({cmd:?}, len={})", a[2]);
            }
            0
        }

        // --- Heap allocation ---
        "malloc" | "_Znwm" | "_Znam" | "_ZnwmRKSt9nothrow_t" | "_ZnamRKSt9nothrow_t" => {
            ctx.heap.alloc(a[0] as usize, 16).unwrap_or(0)
        }
        "calloc" => {
            let total = (a[0] as usize).saturating_mul(a[1] as usize);
            if let Some(ptr) = ctx.heap.alloc(total, 16) {
                let zeros = vec![0u8; total.min(4 * 1024 * 1024)];
                let _ = uc.mem_write(ptr, &zeros);
                ptr
            } else {
                0
            }
        }
        "realloc" => {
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
            let copy_len = old_sz.min(new_sz);
            if copy_len > 0
                && let Ok(data) = uc.mem_read_vec(old, copy_len)
            {
                let _ = uc.mem_write(new_ptr, &data);
            }
            ctx.heap.free(old);
            new_ptr
        }
        "free" | "_ZdlPv" | "_ZdaPv" | "_ZdlPvm" | "_ZdaPvm" | "_ZdlPvSt11align_val_t" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "posix_memalign" => {
            let align = (a[1] as usize).max(16);
            let sz = a[2] as usize;
            if let Some(ptr) = ctx.heap.alloc(sz, align) {
                let _ = uc.write_u64(a[0], ptr);
                0
            } else {
                12 // ENOMEM
            }
        }
        "aligned_alloc" | "memalign" => ctx.heap.alloc(a[1] as usize, a[0] as usize).unwrap_or(0),

        // --- Memory / String ---
        "memcpy" | "__memcpy_chk" | "memmove" | "__memmove_chk" => {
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
        "memset" | "__memset_chk" => {
            let n = a[2] as usize;
            if n > 0 && a[0] != 0 {
                let buf = vec![a[1] as u8; n];
                let _ = uc.mem_write(a[0], &buf);
            }
            a[0]
        }
        "memcmp" | "bcmp" => {
            let n = a[2] as usize;
            let b1 = uc.mem_read_vec(a[0], n).unwrap_or_default();
            let b2 = uc.mem_read_vec(a[1], n).unwrap_or_default();
            match b1.cmp(&b2) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "memchr" => {
            let n = a[2] as usize;
            let needle = a[1] as u8;
            if let Ok(buf) = uc.mem_read_vec(a[0], n)
                && let Some(pos) = buf.iter().position(|&b| b == needle)
            {
                return a[0] + pos as u64;
            }
            0
        }
        "strlen" => uc
            .read_cstr(a[0], 1024 * 1024)
            .map(|s| s.len() as u64)
            .unwrap_or(0),
        "strnlen" => uc
            .read_cstr(a[0], (a[1] as usize).min(1024 * 1024))
            .map(|s| s.len() as u64)
            .unwrap_or(0),
        "strcmp" => {
            let s1 = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], 65536).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "strncmp" => {
            let n = a[2] as usize;
            let s1 = uc.read_cstr(a[0], n).unwrap_or_default();
            let s2 = uc.read_cstr(a[1], n).unwrap_or_default();
            match s1.as_bytes().cmp(s2.as_bytes()) {
                std::cmp::Ordering::Less => (-1i64) as u64,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        "strcpy" | "__strcpy_chk" => {
            let s = uc.read_cstr(a[1], 65536).unwrap_or_default();
            let _ = uc.mem_write(a[0], s.as_bytes());
            let _ = uc.mem_write(a[0] + s.len() as u64, &[0]);
            a[0]
        }
        "strncpy" | "__strncpy_chk" => {
            let n = a[2] as usize;
            let s = uc.read_cstr(a[1], n).unwrap_or_default();
            let mut buf = vec![0u8; n];
            let copy_len = s.len().min(n);
            buf[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
            let _ = uc.mem_write(a[0], &buf);
            a[0]
        }
        "strchr" => {
            let s = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let ch = a[1] as u8;
            if ch == 0 {
                a[0] + s.len() as u64
            } else if let Some(pos) = s.as_bytes().iter().position(|&b| b == ch) {
                a[0] + pos as u64
            } else {
                0
            }
        }
        "strrchr" => {
            let s = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let ch = a[1] as u8;
            if ch == 0 {
                a[0] + s.len() as u64
            } else if let Some(pos) = s.as_bytes().iter().rposition(|&b| b == ch) {
                a[0] + pos as u64
            } else {
                0
            }
        }
        "strstr" => {
            let hay = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let ndl = uc.read_cstr(a[1], 65536).unwrap_or_default();
            if let Some(pos) = hay.find(&ndl) {
                a[0] + pos as u64
            } else {
                0
            }
        }
        "strdup" => {
            let s = uc.read_cstr(a[0], 65536).unwrap_or_default();
            if let Some(ptr) = ctx.heap.alloc(s.len() + 1, 8) {
                let _ = uc.mem_write(ptr, s.as_bytes());
                let _ = uc.mem_write(ptr + s.len() as u64, &[0]);
                ptr
            } else {
                0
            }
        }

        // --- Dynamic linker / Anti-tamper / TLS ---
        "__tls_get_addr" => *ctx.tls_slots.entry(a[0]).or_insert_with(|| {
            let s = ctx.next_tls_slot;
            ctx.next_tls_slot += 64;
            s
        }),
        "__once_proxy" => {
            if let Some(&slot) = ctx.tls_slots.get(&ctx.once_call_got_addr) {
                let func = uc.read_u64(slot).unwrap_or(0);
                if func != 0 {
                    *tail_call = Some(func);
                }
            }
            0
        }
        "dladdr" => {
            // int dladdr(const void *addr, Dl_info *info)
            // struct Dl_info { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; }
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], ctx.wrapper_name_addr);
                let _ = uc.write_u64(a[1] + 8, ctx.image_base);
                let _ = uc.write_u64(a[1] + 16, ctx.wrapper_name_addr);
                let _ = uc.write_u64(a[1] + 24, a[0]);
            }
            1
        }
        "dl_iterate_phdr" => 0,

        // --- Time / Random / Chrono ---
        "_ZNSt6chrono3_V212system_clock3nowEv" | "_ZNSt6chrono3_V212steady_clock3nowEv" => {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1_700_000_000_000_000_000)
        }
        "syscall" => match a[0] {
            186 => 1001, // SYS_gettid on x86_64
            318 => {
                // SYS_getrandom(buf, buflen, flags)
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
            }
            _ => 0,
        },
        "madvise" => 0,
        "setmntent" => 0,
        "statfs" | "statfs64" => (-1i64) as u64,
        "vsnprintf"
        | "__vsnprintf_chk"
        | "pthread_create"
        | "pthread_detach"
        | "pthread_join"
        | "_ZNSt13__future_base12_Result_baseC2Ev"
        | "_ZNSt13__future_base12_Result_baseD2Ev"
        | "_ZNSt6thread15_M_start_threadESt10unique_ptrINS_6_StateESt14default_deleteIS1_EEPFvvE"
        | "_ZNSt6thread6_StateD2Ev" => 0,
        "_ZNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEEC1ERKNS_12basic_stringIcS2_S3_EESt13_Ios_Openmode" =>
        {
            // libstdc++ __cxx11::basic_string layout: ptr @+0, len @+8
            let str_ptr = uc.read_u64(a[1]).unwrap_or(0);
            let str_len = uc.read_u64(a[1] + 8).unwrap_or(0) as usize;
            let content = if str_ptr != 0 && str_len < 1024 * 1024 {
                uc.mem_read_vec(str_ptr, str_len)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let _ = uc.write_u64(a[0], ctx.sstream_vptr_addr);
            let _ = uc.write_u32(a[0] + 0x30, 0); // ios_base::_M_streambuf_state = goodbit
            ctx.sstreams.insert(a[0], (content, 0));
            a[0]
        }
        "_ZNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEED1Ev"
        | "_ZNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEED2Ev" => {
            ctx.sstreams.remove(&a[0]);
            a[0]
        }
        "_ZNSt8ios_baseD2Ev" => a[0],
        "getlogin" => SCRATCH_BASE + 0x800,
        "_ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EES4_" =>
        {
            // getline(istream& is, std::__cxx11::string& out, char delim) -> istream&
            let delim = a[2] as u8 as char;
            let next_tok = if let Some((content, pos)) = ctx.sstreams.get_mut(&a[0]) {
                if *pos >= content.len() {
                    None
                } else {
                    let rest = &content[*pos..];
                    if let Some(idx) = rest.find(delim) {
                        let tok = rest[..idx].to_string();
                        *pos += idx + 1;
                        Some(tok)
                    } else {
                        let tok = rest.to_string();
                        *pos = content.len();
                        Some(tok)
                    }
                }
            } else {
                None
            };
            if let Some(tok) = next_tok {
                let bytes = tok.as_bytes();
                let dst_buf = if bytes.len() <= 15 {
                    a[1] + 16
                } else {
                    let p = ctx.heap.alloc(bytes.len() + 1, 8).unwrap_or(a[1] + 16);
                    let _ = uc.write_u64(a[1] + 16, bytes.len() as u64);
                    p
                };
                let _ = uc.write_u64(a[1], dst_buf);
                let _ = uc.write_u64(a[1] + 8, bytes.len() as u64);
                let _ = uc.mem_write(dst_buf, bytes);
                let _ = uc.mem_write(dst_buf + bytes.len() as u64, &[0]);
                let _ = uc.write_u32(a[0] + 0x30, 0); // goodbit
            } else {
                let _ = uc.write_u32(a[0] + 0x30, 6); // eofbit | failbit
            }
            a[0]
        }
        "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_" => {
            rb_tree_insert_and_rebalance(uc, a[0] != 0, a[1], a[2], a[3]);
            0
        }
        "_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base"
        | "_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base" => rb_tree_increment(uc, a[0]),
        "_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base"
        | "_ZSt18_Rb_tree_decrementPKSt18_Rb_tree_node_base" => rb_tree_decrement(uc, a[0]),
        "time" => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], now);
            }
            now
        }
        "gettimeofday" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], dur.as_secs());
                let _ = uc.write_u64(a[0] + 8, dur.subsec_micros() as u64);
            }
            0
        }
        "clock_gettime" => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if a[1] != 0 {
                let _ = uc.write_u64(a[1], dur.as_secs());
                let _ = uc.write_u64(a[1] + 8, dur.subsec_nanos() as u64);
            }
            0
        }
        "getrandom" => {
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
            n as u64
        }
        "rand" | "random" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (ctx.rand_state >> 33) & 0x7fff_ffff
        }
        "srand" | "srandom" => {
            ctx.rand_state = a[0] ^ 0x5deece66d;
            0
        }
        "uuid_generate" | "uuid_generate_random" | "uuid_generate_time" => {
            let mut buf = [0u8; 16];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            buf[6] = (buf[6] & 0x0f) | 0x40;
            buf[8] = (buf[8] & 0x3f) | 0x80;
            let _ = uc.mem_write(a[0], &buf);
            0
        }

        // --- Threading / C++ ABI ---
        "pthread_mutex_init"
        | "pthread_mutex_destroy"
        | "pthread_mutex_lock"
        | "pthread_mutex_trylock"
        | "pthread_mutex_unlock"
        | "pthread_mutexattr_init"
        | "pthread_mutexattr_settype"
        | "pthread_mutexattr_destroy"
        | "pthread_rwlock_init"
        | "pthread_rwlock_destroy"
        | "pthread_rwlock_rdlock"
        | "pthread_rwlock_wrlock"
        | "pthread_rwlock_unlock"
        | "pthread_cond_init"
        | "pthread_cond_destroy"
        | "pthread_cond_signal"
        | "pthread_cond_broadcast"
        | "__cxa_atexit"
        | "__cxa_finalize"
        | "atexit" => 0,
        "pthread_self" => 1,
        "pthread_key_create" => {
            let key = ctx.next_tls_key;
            ctx.next_tls_key += 1;
            if a[0] != 0 {
                let _ = uc.write_u32(a[0], key);
            }
            0
        }
        "pthread_key_delete" => {
            ctx.tls_keys.remove(&(a[0] as u32));
            0
        }
        "pthread_setspecific" => {
            ctx.tls_keys.insert(a[0] as u32, a[1]);
            0
        }
        "pthread_getspecific" => ctx.tls_keys.get(&(a[0] as u32)).copied().unwrap_or(0),
        "pthread_once" => {
            let state = uc.read_u32(a[0]).unwrap_or(0);
            if state == 0 {
                let _ = uc.write_u32(a[0], 2);
                if a[1] != 0 {
                    *tail_call = Some(a[1]);
                }
            }
            0
        }
        "__cxa_guard_acquire" => {
            let val = uc.read_u8(a[0]).unwrap_or(0);
            if val == 0 { 1 } else { 0 }
        }
        "__cxa_guard_release" => {
            let _ = uc.mem_write(a[0], &[1]);
            0
        }
        "__cxa_guard_abort" => 0,

        // --- Misc libc ---
        "__errno_location" => ctx.errno_addr,
        "__ctype_b_loc" => ctx.ctype_b_addr,
        "__ctype_tolower_loc" => ctx.ctype_tolower_addr,
        "__ctype_toupper_loc" => ctx.ctype_toupper_addr,
        "getpid" | "getppid" => 1000,
        "getuid" | "geteuid" | "getgid" | "getegid" => 1000,
        "getenv" => 0,
        "sysconf" => match a[0] {
            30 => 4096, // _SC_PAGESIZE
            84 => 4,    // _SC_NPROCESSORS_ONLN
            _ => 0,
        },
        "fopen" | "fopen64" | "opendir" => 0,
        "open" | "open64" | "stat" | "lstat" | "access" | "__xstat" | "__lxstat" => (-1i64) as u64,
        "close" | "fclose" => 0,
        "snprintf" | "__snprintf_chk" | "sprintf" | "printf" | "fprintf" => 0,
        "__stack_chk_fail" => {
            ctx.last_fault = Some("stack_chk_fail triggered".into());
            uc.emu_stop();
            0
        }

        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(base.to_string()) {
                log::debug!(target: "pc::linux", "UNIMPL stub: {base} (a0={:#x} a1={:#x} a2={:#x} a3={:#x})",
                    a[0], a[1], a[2], a[3]
                );
            }
            0
        }
    }
}

// Minimal libstdc++ _Rb_tree_node_base helpers:
// struct _Rb_tree_node_base { int _M_color (0=red,1=black) @+0; _Base_ptr _M_parent @+8; _M_left @+16; _M_right @+24; }
fn rb_tree_insert_and_rebalance(uc: &UcX86, insert_left: bool, x: u64, p: u64, header: u64) {
    let _ = uc.write_u32(x, 0); // red
    let _ = uc.write_u64(x + 8, p);
    let _ = uc.write_u64(x + 16, 0);
    let _ = uc.write_u64(x + 24, 0);
    if insert_left {
        let _ = uc.write_u64(p + 16, x);
        if p == header {
            let _ = uc.write_u64(header + 8, x); // root
            let _ = uc.write_u64(header + 24, x); // rightmost
        } else if p == uc.read_u64(header + 16).unwrap_or(0) {
            let _ = uc.write_u64(header + 16, x); // leftmost
        }
    } else {
        let _ = uc.write_u64(p + 24, x);
        if p == uc.read_u64(header + 24).unwrap_or(0) {
            let _ = uc.write_u64(header + 24, x); // rightmost
        }
    }
    let root = uc.read_u64(header + 8).unwrap_or(0);
    if root != 0 {
        let _ = uc.write_u32(root, 1); // root black
    }
}

fn rb_tree_increment(uc: &UcX86, mut x: u64) -> u64 {
    let right = uc.read_u64(x + 24).unwrap_or(0);
    if right != 0 {
        x = right;
        while let Ok(left) = uc.read_u64(x + 16) {
            if left == 0 {
                break;
            }
            x = left;
        }
    } else {
        let mut y = uc.read_u64(x + 8).unwrap_or(0);
        while y != 0 && x == uc.read_u64(y + 24).unwrap_or(0) {
            x = y;
            y = uc.read_u64(y + 8).unwrap_or(0);
        }
        if uc.read_u64(x + 24).unwrap_or(0) != y {
            x = y;
        }
    }
    x
}

fn rb_tree_decrement(uc: &UcX86, mut x: u64) -> u64 {
    let color = uc.read_u32(x).unwrap_or(1);
    let parent = uc.read_u64(x + 8).unwrap_or(0);
    if color == 0 && parent != 0 && uc.read_u64(parent + 8).unwrap_or(0) == x {
        return uc.read_u64(x + 24).unwrap_or(0);
    }
    let left = uc.read_u64(x + 16).unwrap_or(0);
    if left != 0 {
        let mut y = left;
        while let Ok(r) = uc.read_u64(y + 24) {
            if r == 0 {
                break;
            }
            y = r;
        }
        y
    } else {
        let mut y = parent;
        while y != 0 && x == uc.read_u64(y + 16).unwrap_or(0) {
            x = y;
            y = uc.read_u64(y + 8).unwrap_or(0);
        }
        y
    }
}

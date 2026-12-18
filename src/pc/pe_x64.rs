use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::os::raw::c_int;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::hex;
use crate::pc::PcSignOutput;
use crate::pc::x86_emu::{
    GuestHeap, HostMmap, StubTable, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, UcHandle, UcX86,
    align_up, le_i32, le_u16, le_u32, le_u64, reg, write_return_stub,
};
use crate::qsec::jni_impl::SsoPacket;

const HEAP_BASE: u64 = 0x0000_0002_0000_0000;
const HEAP_SIZE: usize = 32 * 1024 * 1024;
const STACK_BASE: u64 = 0x0000_0003_0000_0000;
const STACK_SIZE: usize = 4 * 1024 * 1024;
const STACK_TOP: u64 = STACK_BASE + STACK_SIZE as u64 - 0x1000;
const STUB_BASE: u64 = 0x0000_0004_0000_0000;
const STUB_SIZE: usize = 256 * 1024;
const TEB_BASE: u64 = 0x0000_0005_0000_0000;
const TEB_SIZE: usize = 64 * 1024;
const RET_ADDR: u64 = 0x0000_0006_0000_0000;
const SCRATCH_BASE: u64 = 0x0000_0006_0010_0000;
const SCRATCH_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct WinSignTargets {
    pub sign_rva: u64,
    pub reg_storage_rva: Option<u64>,
    pub fekit_init_rva: Option<u64>,
    pub update_cmd_list_rva: Option<u64>,
    pub set_channel_proxy_rva: Option<u64>,
    pub is_login_rva: Option<u64>,
    pub get_cmd_list_rva: Option<u64>,
    pub on_receive_rva: Option<u64>,
}

struct PeSection {
    name: String,
    rva: u64,
    vsize: u64,
    raw_off: u64,
    raw_sz: u64,
    chars: u32,
}

struct WinEmuCtx {
    uc: *const UcX86,
    heap: GuestHeap,
    stubs: StubTable,
    image_base: u64,
    image_end: u64,
    tls_slots: HashMap<u32, u64>,
    next_tls_slot: u32,
    fls_slots: HashMap<u32, u64>,
    next_fls_slot: u32,
    kv_store: HashMap<String, Vec<u8>>,
    packets: Vec<SsoPacket>,
    cmd_whitelist: Vec<String>,
    storage_set_cb: u64,
    storage_get_cb: u64,
    storage_free_cb: u64,
    channel_cb: u64,
    cmd_list_cb: u64,
    last_error: u32,
    unimpl_logged: HashSet<String>,
    debug: bool,
    last_fault: Option<String>,
    rand_state: u64,
}

pub struct WindowsPcSigner {
    uc: Box<UcX86>,
    ctx: Box<WinEmuCtx>,
    image_base: u64,
    targets: WinSignTargets,
    initialized_for: Option<(String, String, String, String)>,
}

unsafe impl Send for WindowsPcSigner {}

impl WindowsPcSigner {
    pub fn load(wrapper_path: &Path, debug: bool) -> Result<Self> {
        let file_bytes = std::fs::read(wrapper_path)
            .with_context(|| format!("Read Windows wrapper.node {}", wrapper_path.display()))?;
        ensure!(
            file_bytes.len() >= 0x100 && &file_bytes[0..2] == b"MZ",
            "Expected a PE64 x86_64 wrapper.node"
        );
        let pe_off = le_u32(&file_bytes, 0x3c)? as usize;
        ensure!(
            file_bytes.get(pe_off..pe_off + 4) == Some(b"PE\0\0"),
            "Invalid PE signature"
        );
        let machine = le_u16(&file_bytes, pe_off + 4)?;
        ensure!(
            machine == 0x8664,
            "Expected PE x86_64 (0x8664), got {machine:#x}"
        );
        let num_sec = le_u16(&file_bytes, pe_off + 6)? as usize;
        let opt_sz = le_u16(&file_bytes, pe_off + 20)? as usize;
        let opt_off = pe_off + 24;
        let opt_magic = le_u16(&file_bytes, opt_off)?;
        ensure!(opt_magic == 0x20b, "Expected PE32+ optional header");

        let image_base = le_u64(&file_bytes, opt_off + 24)?;
        let entry_point_rva = le_u32(&file_bytes, opt_off + 16)? as u64;
        let size_of_image = align_up(le_u32(&file_bytes, opt_off + 56)? as usize, 0x1000);
        let size_of_headers = le_u32(&file_bytes, opt_off + 60)? as usize;
        let imp_rva = le_u32(&file_bytes, opt_off + 112 + 8)? as usize;

        let sec_off = opt_off + opt_sz;
        let mut sections = Vec::with_capacity(num_sec);
        for i in 0..num_sec {
            let s = sec_off + i * 40;
            let name = String::from_utf8_lossy(&file_bytes[s..s + 8])
                .trim_end_matches('\0')
                .to_string();
            let vsize = le_u32(&file_bytes, s + 8)? as u64;
            let rva = le_u32(&file_bytes, s + 12)? as u64;
            let raw_sz = le_u32(&file_bytes, s + 16)? as u64;
            let raw_off = le_u32(&file_bytes, s + 20)? as u64;
            let chars = le_u32(&file_bytes, s + 36)?;
            sections.push(PeSection {
                name,
                rva,
                vsize,
                raw_off,
                raw_sz,
                chars,
            });
        }

        let mut image_mem = HostMmap::new(size_of_image)?;
        let img = image_mem.as_mut_slice();
        let hdr_copy = size_of_headers.min(file_bytes.len()).min(img.len());
        img[..hdr_copy].copy_from_slice(&file_bytes[..hdr_copy]);
        for sec in &sections {
            if sec.raw_sz == 0 {
                continue;
            }
            let src_start = sec.raw_off as usize;
            let copy_len = (sec.raw_sz as usize)
                .min(file_bytes.len().saturating_sub(src_start))
                .min(img.len().saturating_sub(sec.rva as usize));
            let dst_start = sec.rva as usize;
            img[dst_start..dst_start + copy_len]
                .copy_from_slice(&file_bytes[src_start..src_start + copy_len]);
        }

        let targets = discover_windows_targets(img, &sections)?;
        if debug {
            log::debug!(
                target: "pc::windows",
                "discovered targets: sign_rva={:#x} init_rva={:?} reg_storage_rva={:?} update_cmd={:?} set_chan={:?} is_login={:?} get_cmd={:?} on_recv={:?}",
                targets.sign_rva,
                targets.fekit_init_rva,
                targets.reg_storage_rva,
                targets.update_cmd_list_rva,
                targets.set_channel_proxy_rva,
                targets.is_login_rva,
                targets.get_cmd_list_rva,
                targets.on_receive_rva
            );
        }

        let mut uc = Box::new(UcX86::new()?);
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(STUB_BASE, STUB_SIZE, UC_PROT_ALL)?;
        uc.mem_map(TEB_BASE, TEB_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        uc.mem_map(RET_ADDR, 0x1000, UC_PROT_ALL)?;
        uc.mem_map(SCRATCH_BASE, SCRATCH_SIZE, UC_PROT_READ | UC_PROT_WRITE)?;
        write_return_stub(&uc, RET_ADDR)?;

        // Setup Windows x64 TEB & PEB at GS_BASE
        let teb_addr = TEB_BASE;
        let peb_addr = TEB_BASE + 0x2000;
        let tls_arr_addr = TEB_BASE + 0x3000;
        uc.write_u64(teb_addr + 0x08, STACK_TOP)?; // StackBase
        uc.write_u64(teb_addr + 0x10, STACK_BASE)?; // StackLimit
        uc.write_u64(teb_addr + 0x30, teb_addr)?; // NtTib.Self
        uc.write_u32(teb_addr + 0x40, 1000)?; // ClientId.UniqueProcess
        uc.write_u32(teb_addr + 0x48, 1001)?; // ClientId.UniqueThread
        uc.write_u64(teb_addr + 0x58, tls_arr_addr)?; // ThreadLocalStoragePointer
        uc.write_u64(teb_addr + 0x60, peb_addr)?; // ProcessEnvironmentBlock
        // Point TLS slot 0 to a page initialized with the PE .tls section template!
        // MSVC thread-safe magic statics (_Init_thread_epoch) live in .tls and default to INT_MIN (0x80000000).
        let tls_block0 = TEB_BASE + 0x4000;
        uc.write_u64(tls_arr_addr, tls_block0)?;
        if let Some(tls_sec) = sections.iter().find(|s| s.name == ".tls") {
            let copy_len = (tls_sec.raw_sz as usize)
                .min(0x8000)
                .min(img.len().saturating_sub(tls_sec.rva as usize));
            uc.mem_write(
                tls_block0,
                &img[tls_sec.rva as usize..tls_sec.rva as usize + copy_len],
            )?;
        }
        uc.reg_write(reg::GS_BASE, teb_addr)?;

        // Resolve IAT directly in host buffer before mapping into Unicorn!
        let mut stubs = StubTable::new(STUB_BASE, STUB_SIZE);
        let storage_set_cb = stubs.intern(&uc, "__reqsign_storage_set")?;
        let storage_get_cb = stubs.intern(&uc, "__reqsign_storage_get")?;
        let storage_free_cb = stubs.intern(&uc, "__reqsign_storage_free")?;
        let channel_cb = stubs.intern(&uc, "__reqsign_channel_send")?;
        let cmd_list_cb = stubs.intern(&uc, "__reqsign_cmd_list_notify")?;

        if imp_rva != 0 && imp_rva < img.len() {
            let mut desc = imp_rva;
            while desc + 20 <= img.len() {
                let orig_ft = le_u32(img, desc)? as usize;
                let name_rva = le_u32(img, desc + 12)? as usize;
                let first_thunk = le_u32(img, desc + 16)? as usize;
                if name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let dll_name = read_img_cstr(img, name_rva);
                let mut ilt = if orig_ft != 0 { orig_ft } else { first_thunk };
                let mut iat = first_thunk;
                while ilt + 8 <= img.len() && iat + 8 <= img.len() {
                    let entry = le_u64(img, ilt)?;
                    if entry == 0 {
                        break;
                    }
                    let sym_name = if (entry & (1u64 << 63)) != 0 {
                        format!("{dll_name}#{}", entry & 0xffff)
                    } else {
                        let hint_name_rva = (entry & 0x7fff_ffff) as usize;
                        read_img_cstr(img, hint_name_rva + 2)
                    };
                    let stub_addr = stubs.intern(&uc, &sym_name)?;
                    img[iat..iat + 8].copy_from_slice(&stub_addr.to_le_bytes());
                    ilt += 8;
                    iat += 8;
                }
                desc += 20;
            }
        }

        uc.mem_map_host(image_base, image_mem, UC_PROT_ALL)?;

        let uc_ptr: *const UcX86 = &*uc;
        let mut ctx = Box::new(WinEmuCtx {
            uc: uc_ptr,
            heap: GuestHeap::new(HEAP_BASE, HEAP_SIZE as u64),
            stubs,
            image_base,
            image_end: image_base + size_of_image as u64,
            tls_slots: HashMap::new(),
            next_tls_slot: 1,
            fls_slots: HashMap::new(),
            next_fls_slot: 1,
            kv_store: HashMap::new(),
            packets: Vec::new(),
            cmd_whitelist: Vec::new(),
            storage_set_cb,
            storage_get_cb,
            storage_free_cb,
            channel_cb,
            cmd_list_cb,
            last_error: 0,
            unimpl_logged: HashSet::new(),
            debug,
            last_fault: None,
            rand_state: fastrand::u64(1..=u64::MAX),
        });

        let ctx_ptr: *mut c_void = (&mut *ctx as *mut WinEmuCtx).cast();
        uc.add_intr_hook(win_intr_hook, ctx_ptr)?;
        uc.add_mem_invalid_hook(win_mem_invalid_hook, ctx_ptr)?;

        let mut signer = Self {
            uc,
            ctx,
            image_base,
            targets,
            initialized_for: None,
        };
        if entry_point_rva != 0 {
            let dllmain_res = signer.call_win64(image_base + entry_point_rva, &[image_base, 1, 0]);
            if debug {
                log::debug!(target: "pc::windows", "DllMain(DLL_PROCESS_ATTACH) -> {dllmain_res:?}");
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
        if let Some(reg_storage) = self.targets.reg_storage_rva {
            let s = self.ctx.storage_set_cb;
            let g = self.ctx.storage_get_cb;
            let f = self.ctx.storage_free_cb;
            let _ = self.call_win64(self.image_base + reg_storage, &[s, g, f])?;
        }
        if let Some(set_chan) = self.targets.set_channel_proxy_rva {
            let cb = self.ctx.channel_cb;
            let _ = self.call_win64(self.image_base + set_chan, &[cb]);
        }
        if let Some(init_rva) = self.targets.fekit_init_rva {
            let s_turing = self.alloc_cstr("")?;
            let s_q36 = self.alloc_cstr(q36)?;
            let s_qua = self.alloc_cstr(qua)?;
            let s_uin = self.alloc_cstr(uin)?;
            let s_guid = self.alloc_cstr(guid)?;
            let arg_struct = self
                .ctx
                .heap
                .alloc(40, 8)
                .context("Out of guest heap for Win InitArgs")?;
            self.uc.write_u64(arg_struct, s_turing)?;
            self.uc.write_u64(arg_struct + 8, s_q36)?;
            self.uc.write_u64(arg_struct + 16, s_qua)?;
            self.uc.write_u64(arg_struct + 24, s_uin)?;
            self.uc.write_u64(arg_struct + 32, s_guid)?;
            let _ = self.call_win64(self.image_base + init_rva, &[arg_struct])?;
            self.ctx.heap.free(arg_struct);
            self.ctx.heap.free(s_turing);
            self.ctx.heap.free(s_q36);
            self.ctx.heap.free(s_qua);
            self.ctx.heap.free(s_uin);
            self.ctx.heap.free(s_guid);
        }
        if let Some(update_cmd) = self.targets.update_cmd_list_rva {
            let cb = self.ctx.cmd_list_cb;
            let _ = self.call_win64(self.image_base + update_cmd, &[cb]);
        }
        if let Some(is_login) = self.targets.is_login_rva {
            let logged_in = !uin.is_empty() && uin != "0";
            let s_uin = self.alloc_cstr(if logged_in { uin } else { "" })?;
            let _ = self.call_win64(self.image_base + is_login, &[u64::from(logged_in), s_uin]);
            self.ctx.heap.free(s_uin);
        }
        self.initialized_for = Some(key);
        Ok(())
    }

    pub fn sign(&mut self, req: &super::PcSignRequest<'_>) -> Result<PcSignOutput> {
        self.ensure_init(req.qua, req.uin, req.guid, req.q36)?;

        let cmd_ptr = self.alloc_cstr(req.cmd)?;
        let src_ptr = self
            .ctx
            .heap
            .alloc(req.body.len().max(16), 16)
            .context("Out of guest heap for sign src")?;
        if !req.body.is_empty() {
            self.uc.mem_write(src_ptr, req.body)?;
        }
        let out_ptr = self
            .ctx
            .heap
            .alloc(0x300, 16)
            .context("Out of guest heap for sign out")?;
        self.uc.mem_write(out_ptr, &[0u8; 0x300])?;

        let rc = self.call_win64(
            self.image_base + self.targets.sign_rva,
            &[
                cmd_ptr,
                src_ptr,
                req.body.len() as u64,
                req.seq as u32 as u64,
                out_ptr,
            ],
        )?;

        let raw = self.uc.mem_read_vec(out_ptr, 0x300)?;
        self.ctx.heap.free(cmd_ptr);
        self.ctx.heap.free(src_ptr);
        self.ctx.heap.free(out_ptr);

        if (rc as u32) != 0 {
            bail!(
                "Windows wrapper.node sign returned error {} (raw rax={rc:#x}, tok={}B extra={}B sign={}B)",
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
        std::mem::take(&mut self.ctx.packets)
    }

    pub fn submit(&mut self, cmd: &str, data: &[u8], callback_id: i64) -> Result<()> {
        let Some(on_recv) = self.targets.on_receive_rva else {
            bail!("Windows wrapper.node does not expose libsecO3OnReceive");
        };
        let cmd_ptr = self.alloc_cstr(cmd)?;
        let data_ptr = if data.is_empty() {
            0
        } else {
            let p = self
                .ctx
                .heap
                .alloc(data.len(), 16)
                .context("Out of guest heap for Win onReceive data")?;
            self.uc.mem_write(p, data)?;
            p
        };
        let res = self.call_win64(
            self.image_base + on_recv,
            &[cmd_ptr, data_ptr, data.len() as u64, 1, callback_id as u64],
        );
        self.ctx.heap.free(cmd_ptr);
        if data_ptr != 0 {
            self.ctx.heap.free(data_ptr);
        }
        res?;
        Ok(())
    }

    pub fn cmd_whitelist(&mut self) -> Vec<String> {
        if !self.ctx.cmd_whitelist.is_empty() {
            return self.ctx.cmd_whitelist.clone();
        }
        if let Some(get_cmd) = self.targets.get_cmd_list_rva
            && let Some(buf) = self.ctx.heap.alloc(0xfa8, 16)
        {
            let _ = self.uc.mem_write(buf, &[0u8; 0xfa8]);
            if self.call_win64(self.image_base + get_cmd, &[buf]).is_ok() {
                let list = read_o3_cmd_list_win(&self.uc, buf);
                if !list.is_empty() {
                    self.ctx.cmd_whitelist = list;
                }
            }
            self.ctx.heap.free(buf);
        }
        self.ctx.cmd_whitelist.clone()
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

    fn call_win64(&mut self, target: u64, args: &[u64]) -> Result<u64> {
        self.ctx.last_fault = None;
        let arg_regs = [reg::RCX, reg::RDX, reg::R8, reg::R9];
        for (i, &r) in arg_regs.iter().enumerate() {
            self.uc.reg_write(r, args.get(i).copied().unwrap_or(0))?;
        }
        // Windows x64 ABI: 16-byte aligned RSP before CALL, 32 bytes shadow space + stack args,
        // then CALL pushes 8-byte return address (so callee sees RSP % 16 == 8, shadow at [RSP+8..+0x28], arg5 at [RSP+0x28]).
        let frame_base = STACK_TOP - 0x80; // 16-byte aligned
        for (i, &val) in args.iter().skip(4).enumerate() {
            self.uc.write_u64(frame_base + 0x20 + (i as u64) * 8, val)?;
        }
        let sp = frame_base - 8;
        self.uc.write_u64(sp, RET_ADDR)?;
        self.uc.reg_write(reg::RSP, sp)?;
        self.uc.reg_write(reg::RBP, 0)?;

        let res = self.uc.emu_start(target, RET_ADDR, 30_000_000, 0);
        if let Err(e) = res {
            let fault = self.ctx.last_fault.take().unwrap_or_default();
            bail!(
                "Windows x86_64 emu failed calling {target:#x}: {e} | {fault} | {}",
                self.uc.dump_regs()
            );
        }
        let end_rip = self.uc.reg_read(reg::RIP)?;
        if end_rip != RET_ADDR {
            bail!(
                "Windows x86_64 emu did not reach RET_ADDR (stopped at rip={end_rip:#x}, rva={:#x}) | {}",
                end_rip.saturating_sub(self.image_base),
                self.uc.dump_regs()
            );
        }
        self.uc.reg_read(reg::RAX)
    }
}

fn read_img_cstr(img: &[u8], off: usize) -> String {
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

fn discover_windows_targets(img: &[u8], sections: &[PeSection]) -> Result<WinSignTargets> {
    let text = sections
        .iter()
        .find(|s| s.name == ".text" || (s.chars & 0x2000_0000) != 0)
        .context("No .text section in Windows wrapper.node")?;
    let t_start = text.rva as usize;
    let t_end = ((text.rva + text.vsize.max(text.raw_sz)) as usize).min(img.len());

    let needle = b"MSFSign failed";
    let str_rva =
        img.windows(needle.len())
            .position(|w| w == needle)
            .context("Could not find 'MSFSign failed' in Windows wrapper.node")? as u64;

    let mut xref_rva = None;
    for i in t_start..t_end.saturating_sub(7) {
        if matches!(img[i], 0x48 | 0x4c) && img[i + 1] == 0x8d && (img[i + 2] & 0xc7) == 0x05 {
            let disp = le_i32(img, i + 3)?;
            let target = (i as u64).wrapping_add(7).wrapping_add(disp as i64 as u64);
            if target == str_rva {
                xref_rva = Some(i as u64);
                break;
            }
        }
    }
    let xref = xref_rva.context("Could not find XREF to 'MSFSign failed' in Windows .text")?;

    // Look backwards from xref for `mov [rsp+0x20], rax` (`48 89 44 24 20`) + `call rel32` (`e8`)
    let search_start = xref.saturating_sub(0x100) as usize;
    let search_end = xref as usize;
    let pat = [0x48u8, 0x89, 0x44, 0x24, 0x20, 0xe8];
    let rel_pos = img[search_start..search_end]
        .windows(pat.len())
        .rposition(|w| w == pat)
        .context("Could not locate Windows sign() call site near MSFSign failed")?;
    let call_site = (search_start + rel_pos + 5) as u64;
    let disp = le_i32(img, call_site as usize + 1)?;
    let sign_rva = call_site.wrapping_add(5).wrapping_add(disp as i64 as u64);

    // Find reg_storage and fekit_init calls in the 0x80 bytes before call_site (same FEKit region)
    let init_scan_start = call_site.saturating_sub(0x80) as usize;
    let mut fekit_calls = Vec::new();
    for pos in init_scan_start..(call_site as usize).saturating_sub(5) {
        if img[pos] == 0xe8 {
            let d = le_i32(img, pos + 1)?;
            let tgt = (pos as u64).wrapping_add(5).wrapping_add(d as i64 as u64);
            if tgt.abs_diff(sign_rva) < 0x40000 && tgt != sign_rva {
                fekit_calls.push((pos as u64, tgt));
            }
        }
    }
    let (reg_storage_rva, fekit_init_rva, init_call_pos) = if fekit_calls.len() >= 2 {
        let n = fekit_calls.len();
        (
            Some(fekit_calls[n - 2].1),
            Some(fekit_calls[n - 1].1),
            Some(fekit_calls[n - 1].0),
        )
    } else {
        (None, None, None)
    };

    // Immediately after fekit_init call: `call thunk` where thunk is `leaq O3CmdListNotify(%rip), %rcx; jmp update_cmd_list`
    let mut update_cmd_list_rva = None;
    if let Some(init_pos) = init_call_pos {
        let after = (init_pos + 5) as usize;
        if after + 5 <= img.len() && img[after] == 0xe8 {
            let d = le_i32(img, after + 1)?;
            let thunk = (after as u64).wrapping_add(5).wrapping_add(d as i64 as u64);
            let t = thunk as usize;
            if t + 12 <= img.len()
                && img[t] == 0x48
                && img[t + 1] == 0x8d
                && img[t + 2] == 0x0d
                && img[t + 7] == 0xe9
            {
                let jd = le_i32(img, t + 8)?;
                let tgt = (t as u64 + 7).wrapping_add(5).wrapping_add(jd as i64 as u64);
                if tgt.abs_diff(sign_rva) < 0x40000 && tgt != sign_rva {
                    update_cmd_list_rva = Some(tgt);
                }
            }
        }
    }

    // Discover GetSecurityCmdList, SetChannelProxy, IsLogin, and OnReceive in msf_security_sign_callback region
    let region_start = call_site.saturating_sub(0x3000).max(t_start as u64) as usize;
    let region_end = (call_site + 0x1000).min(t_end as u64) as usize;

    let mut get_cmd_list_rva = None;
    let fa8_pat = [0x41u8, 0xb8, 0xa8, 0x0f, 0x00, 0x00];
    for rel in img[region_start..(call_site as usize)]
        .windows(fa8_pat.len())
        .enumerate()
        .filter_map(|(i, w)| (w == fa8_pat).then_some(region_start + i))
    {
        for pos in (rel + 6)..(rel + 40).min(call_site as usize).saturating_sub(5) {
            if img[pos] == 0xe8 {
                let d = le_i32(img, pos + 1)?;
                let tgt = (pos as u64).wrapping_add(5).wrapping_add(d as i64 as u64);
                if tgt.abs_diff(sign_rva) < 0x40000 && tgt != sign_rva {
                    get_cmd_list_rva = Some(tgt);
                    break;
                }
            }
        }
        if get_cmd_list_rva.is_some() {
            break;
        }
    }

    let mut set_channel_proxy_rva = None;
    let mut is_login_rva = None;
    for pos in region_start..(call_site as usize).saturating_sub(12) {
        if img[pos] == 0x48 && img[pos + 1] == 0x8d && img[pos + 2] == 0x0d && img[pos + 7] == 0xe8
        {
            let d = le_i32(img, pos + 8)?;
            let tgt = (pos as u64 + 7)
                .wrapping_add(5)
                .wrapping_add(d as i64 as u64);
            if tgt.abs_diff(sign_rva) < 0x40000
                && tgt != sign_rva
                && Some(tgt) != reg_storage_rva
                && Some(tgt) != fekit_init_rva
                && Some(tgt) != update_cmd_list_rva
            {
                // Check for `movb $1, %cl; movq %rax, %rdx; call is_login` shortly after
                for j in (pos + 12)..(pos + 0x40).min(region_end.saturating_sub(10)) {
                    if img[j] == 0xb1
                        && img[j + 1] == 0x01
                        && img[j + 2] == 0x48
                        && img[j + 3] == 0x89
                        && img[j + 4] == 0xc2
                        && img[j + 5] == 0xe8
                    {
                        let ld = le_i32(img, j + 6)?;
                        let ltgt =
                            (j as u64 + 5).wrapping_add(5).wrapping_add(ld as i64 as u64);
                        if ltgt.abs_diff(sign_rva) < 0x40000 && ltgt != sign_rva {
                            set_channel_proxy_rva = Some(tgt);
                            is_login_rva = Some(ltgt);
                            break;
                        }
                    }
                }
                if set_channel_proxy_rva.is_some() {
                    break;
                }
            }
        }
    }

    let mut on_receive_rva = None;
    for pos in (call_site as usize)..region_end.saturating_sub(8) {
        if img[pos] == 0x41 && img[pos + 1] == 0xb1 && img[pos + 2] == 0x01 && img[pos + 3] == 0xe8
        {
            let d = le_i32(img, pos + 4)?;
            let tgt = (pos as u64 + 3).wrapping_add(5).wrapping_add(d as i64 as u64);
            if tgt.abs_diff(sign_rva) < 0x40000 && tgt != sign_rva {
                on_receive_rva = Some(tgt);
                break;
            }
        }
    }

    Ok(WinSignTargets {
        sign_rva,
        reg_storage_rva,
        fekit_init_rva,
        update_cmd_list_rva,
        set_channel_proxy_rva,
        is_login_rva,
        get_cmd_list_rva,
        on_receive_rva,
    })
}

fn read_o3_cmd_list_win(uc: &UcX86, ptr: u64) -> Vec<String> {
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

extern "C" fn win_mem_invalid_hook(
    _uc: UcHandle,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool {
    let ctx = unsafe { &mut *(user_data as *mut WinEmuCtx) };
    let uc = unsafe { &*ctx.uc };
    let rip = uc.reg_read(reg::RIP).unwrap_or(0);
    let rsp = uc.reg_read(reg::RSP).unwrap_or(0);
    let ret0 = uc.read_u64(rsp).unwrap_or(0);
    let ret1 = uc.read_u64(rsp + 8).unwrap_or(0);
    let mut frames = Vec::new();
    for off in (0..0x800u64).step_by(8) {
        if let Ok(v) = uc.read_u64(rsp + off)
            && v >= ctx.image_base
            && v < ctx.image_end
            && frames.len() < 12
        {
            frames.push(format!("{:#x}", v - ctx.image_base));
        }
    }
    let msg = format!(
        "MEM_INVALID access={access} addr={address:#x} size={size} val={value:#x} rip={rip:#x} (rva={:#x}) [rsp]={ret0:#x} [rsp+8]={ret1:#x} stack_rvas=[{}]",
        rip.saturating_sub(ctx.image_base),
        frames.join(", "),
    );
    if ctx.debug {
        log::debug!(target: "pc::windows", "{msg}");
    }
    ctx.last_fault = Some(msg);
    false
}

extern "C" fn win_intr_hook(_uc: UcHandle, intno: u32, user_data: *mut c_void) {
    let ctx = unsafe { &mut *(user_data as *mut WinEmuCtx) };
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

    let a0 = uc.reg_read(reg::RCX).unwrap_or(0);
    let a1 = uc.reg_read(reg::RDX).unwrap_or(0);
    let a2 = uc.reg_read(reg::R8).unwrap_or(0);
    let a3 = uc.reg_read(reg::R9).unwrap_or(0);
    let rsp = uc.reg_read(reg::RSP).unwrap_or(0);
    let a4 = uc.read_u64(rsp + 0x28).unwrap_or(0);
    let a5 = uc.read_u64(rsp + 0x30).unwrap_or(0);

    let ret = dispatch_win_stub(ctx, uc, &name, [a0, a1, a2, a3, a4, a5]);
    let _ = uc.reg_write(reg::RAX, ret);
}

fn dispatch_win_stub(ctx: &mut WinEmuCtx, uc: &UcX86, name: &str, a: [u64; 6]) -> u64 {
    match name {
        "__reqsign_storage_set" => {
            // void SecurityPersistentSetValue(const char* key, const char* value)
            if a[0] != 0 && a[1] != 0 {
                let key = uc.read_cstr(a[0], 512).unwrap_or_default();
                let val = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
                if ctx.debug {
                    log::debug!(target: "pc::windows", "storage_set({key:?}, {}B)", val.len());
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
                    target: "pc::windows",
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
                    target: "pc::windows",
                    "channel_send(cmd={cmd:?}, len={}, cb={callback_id})",
                    data.len()
                );
            }
            if !cmd.is_empty() {
                ctx.packets.push(SsoPacket {
                    cmd,
                    body: hex::encode_lower(&data),
                    callback_id,
                });
            }
            0
        }
        "__reqsign_cmd_list_notify" => {
            let list = read_o3_cmd_list_win(uc, a[0]);
            if ctx.debug {
                log::debug!(target: "pc::windows", "cmd_list_notify(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }

        // --- Heap / Memory ---
        "GetProcessHeap" => 0x1000_0001,
        "HeapAlloc" => {
            let flags = a[1] as u32;
            let sz = a[2] as usize;
            let Some(ptr) = ctx.heap.alloc(sz, 16) else {
                return 0;
            };
            if (flags & 8) != 0 {
                let zeros = vec![0u8; sz.min(4 * 1024 * 1024)];
                let _ = uc.mem_write(ptr, &zeros);
            }
            ptr
        }
        "HeapReAlloc" => {
            let flags = a[1] as u32;
            let old = a[2];
            let new_sz = a[3] as usize;
            let old_sz = ctx.heap.size_of(old).unwrap_or(0);
            let Some(ptr) = ctx.heap.alloc(new_sz, 16) else {
                return 0;
            };
            if (flags & 8) != 0 {
                let zeros = vec![0u8; new_sz.min(4 * 1024 * 1024)];
                let _ = uc.mem_write(ptr, &zeros);
            }
            if old != 0 && old_sz > 0 {
                if let Ok(data) = uc.mem_read_vec(old, old_sz.min(new_sz)) {
                    let _ = uc.mem_write(ptr, &data);
                }
                ctx.heap.free(old);
            }
            ptr
        }
        "HeapFree" => {
            if a[2] != 0 {
                ctx.heap.free(a[2]);
            }
            1
        }
        "HeapSize" => ctx.heap.size_of(a[2]).unwrap_or(0) as u64,
        "LocalAlloc" | "GlobalAlloc" => {
            let sz = a[1] as usize;
            let Some(ptr) = ctx.heap.alloc(sz, 16) else {
                return 0;
            };
            let zeros = vec![0u8; sz.min(4 * 1024 * 1024)];
            let _ = uc.mem_write(ptr, &zeros);
            ptr
        }
        "LocalFree" | "GlobalFree" => {
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "VirtualAlloc" => ctx.heap.alloc(a[1] as usize, 4096).unwrap_or(0),
        "VirtualFree" => {
            if a[0] != 0 && (a[2] & 0x8000) != 0 {
                ctx.heap.free(a[0]);
            }
            1
        }
        "VirtualQuery" => {
            // SIZE_T VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
            // MEMORY_BASIC_INFORMATION (x64, 48 bytes):
            // +0x00 BaseAddress (u64)
            // +0x08 AllocationBase (u64)
            // +0x10 AllocationProtect (u32)
            // +0x14 PartitionId (u16) + pad
            // +0x18 RegionSize (u64)
            // +0x20 State (u32) (MEM_COMMIT=0x1000, MEM_FREE=0x10000)
            // +0x24 Protect (u32) (PAGE_READWRITE=0x04, PAGE_EXECUTE_READ=0x20, PAGE_NOACCESS=0x01)
            // +0x28 Type (u32) (MEM_PRIVATE=0x20000, MEM_IMAGE=0x1000000)
            let addr = a[0];
            let buf = a[1];
            let len = a[2] as usize;
            if buf == 0 || len < 48 {
                return 0;
            }
            let page = addr & !0xfff;
            let (alloc_base, region_sz, state, prot, mem_type) =
                if addr >= ctx.image_base && addr < ctx.image_end {
                    (
                        ctx.image_base,
                        ctx.image_end - page,
                        0x1000u32,
                        0x20u32,
                        0x100_0000u32,
                    )
                } else if addr >= HEAP_BASE && addr < HEAP_BASE + HEAP_SIZE as u64 {
                    (
                        HEAP_BASE,
                        HEAP_BASE + HEAP_SIZE as u64 - page,
                        0x1000,
                        0x04,
                        0x20000,
                    )
                } else if addr >= STACK_BASE && addr < STACK_BASE + STACK_SIZE as u64 {
                    (
                        STACK_BASE,
                        STACK_BASE + STACK_SIZE as u64 - page,
                        0x1000,
                        0x04,
                        0x20000,
                    )
                } else {
                    (page, 0x1000_0000, 0x10000, 0x01, 0)
                };
            let mut mbi = [0u8; 48];
            mbi[0..8].copy_from_slice(&page.to_le_bytes());
            mbi[8..16].copy_from_slice(&alloc_base.to_le_bytes());
            mbi[16..20].copy_from_slice(&prot.to_le_bytes());
            mbi[24..32].copy_from_slice(&region_sz.to_le_bytes());
            mbi[32..36].copy_from_slice(&state.to_le_bytes());
            mbi[36..40].copy_from_slice(&prot.to_le_bytes());
            mbi[40..44].copy_from_slice(&mem_type.to_le_bytes());
            let _ = uc.mem_write(buf, &mbi);
            48
        }
        "VirtualProtect" => {
            if a[3] != 0 {
                let _ = uc.write_u32(a[3], 0x40);
            }
            1
        }

        // --- Sync / TLS ---
        "InitializeCriticalSection"
        | "InitializeCriticalSectionAndSpinCount"
        | "InitializeCriticalSectionEx"
        | "EnterCriticalSection"
        | "LeaveCriticalSection"
        | "DeleteCriticalSection"
        | "InitializeSRWLock"
        | "AcquireSRWLockExclusive"
        | "ReleaseSRWLockExclusive"
        | "AcquireSRWLockShared"
        | "ReleaseSRWLockShared" => 1,
        "TryEnterCriticalSection" => 1,
        "TlsAlloc" => {
            let k = ctx.next_tls_slot;
            ctx.next_tls_slot += 1;
            k as u64
        }
        "TlsSetValue" => {
            ctx.tls_slots.insert(a[0] as u32, a[1]);
            1
        }
        "TlsGetValue" => ctx.tls_slots.get(&(a[0] as u32)).copied().unwrap_or(0),
        "TlsFree" => {
            ctx.tls_slots.remove(&(a[0] as u32));
            1
        }
        "FlsAlloc" => {
            let k = ctx.next_fls_slot;
            ctx.next_fls_slot += 1;
            k as u64
        }
        "FlsSetValue" => {
            ctx.fls_slots.insert(a[0] as u32, a[1]);
            1
        }
        "FlsGetValue" => ctx.fls_slots.get(&(a[0] as u32)).copied().unwrap_or(0),
        "FlsFree" => {
            ctx.fls_slots.remove(&(a[0] as u32));
            1
        }

        // --- Process / Time / Random ---
        "GetCurrentProcessId" => 1000,
        "GetCurrentThreadId" => 1001,
        "GetCurrentProcess" => (-1i64) as u64,
        "GetLastError" => ctx.last_error as u64,
        "SetLastError" => {
            ctx.last_error = a[0] as u32;
            0
        }
        "GetTickCount" | "GetTickCount64" => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1_000_000),
        "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            // Windows FILETIME: 100-ns intervals since 1601-01-01
            let ft = (secs + 11_644_473_600) * 10_000_000;
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], ft);
            }
            0
        }
        "QueryPerformanceCounter" => {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1_000_000);
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], ns / 100);
            }
            1
        }
        "QueryPerformanceFrequency" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], 10_000_000);
            }
            1
        }
        "BCryptGenRandom" => {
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
            0 // STATUS_SUCCESS
        }
        "IsBadReadPtr" | "IsBadWritePtr" | "IsBadStringPtrA" | "IsBadStringPtrW" => {
            if a[0] == 0 {
                1
            } else {
                0
            }
        }
        "GetModuleHandleA" | "GetModuleHandleW" => ctx.image_base,
        "GetModuleHandleExA" | "GetModuleHandleExW" => {
            if a[2] != 0 {
                let _ = uc.write_u64(a[2], ctx.image_base);
            }
            1
        }
        "GetProcAddress" => {
            let sym = if a[1] > 0xffff {
                uc.read_cstr(a[1], 256).unwrap_or_default()
            } else {
                format!("#{}", a[1])
            };
            if ctx.debug {
                log::debug!(target: "pc::windows", "GetProcAddress({:#x}, {sym:?})", a[0]);
            }
            // Return stubs for standard Win32 APIs probed dynamically by MSVC CRT / libc++
            match sym.as_str() {
                "GetSystemTimePreciseAsFileTime"
                | "GetSystemTimeAsFileTime"
                | "InitializeCriticalSectionEx"
                | "InitializeSListHead"
                | "FlsAlloc"
                | "FlsGetValue"
                | "FlsSetValue"
                | "FlsFree"
                | "GetTickCount64"
                | "InitializeSRWLock"
                | "AcquireSRWLockExclusive"
                | "ReleaseSRWLockExclusive"
                | "AcquireSRWLockShared"
                | "ReleaseSRWLockShared"
                | "WakeConditionVariable"
                | "WakeAllConditionVariable"
                | "SleepConditionVariableSRW"
                | "SleepConditionVariableCS"
                | "InitOnceExecuteOnce"
                | "GetCurrentProcessorNumber"
                | "LCMapStringEx"
                | "LocaleNameToLCID"
                | "CompareStringEx"
                | "GetLocaleInfoEx"
                | "IsValidLocaleName"
                | "EnumSystemLocalesEx"
                | "GetUserDefaultLocaleName"
                | "AreFileApisANSI"
                | "AppPolicyGetProcessTerminationMethod"
                | "AppPolicyGetThreadInitializationType"
                | "RoInitialize"
                | "RoUninitialize"
                | "SystemFunction036"
                | "IsWow64Process" => ctx.stubs.intern(uc, &sym).unwrap_or(0),
                _ => 0,
            }
        }
        "SystemFunction036" => {
            // BOOLEAN RtlGenRandom(PVOID RandomBuffer, ULONG RandomBufferLength)
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            if a[0] != 0 && n > 0 {
                let _ = uc.mem_write(a[0], &buf);
            }
            1
        }
        "IsWow64Process" => {
            if a[1] != 0 {
                let _ = uc.write_u32(a[1], 0);
            }
            1
        }
        "LoadLibraryExW" | "LoadLibraryExA" | "LoadLibraryW" | "LoadLibraryA" => ctx.image_base,
        "FreeLibrary" => 1,
        "WakeConditionVariable" | "WakeAllConditionVariable" | "Sleep" => 0,
        "InitializeSListHead" => {
            if a[0] != 0 {
                let _ = uc.mem_write(a[0], &[0u8; 16]);
            }
            0
        }
        "IsProcessorFeaturePresent" => match a[0] {
            6 | 10 | 12 | 13 | 17 | 18 => 1, // SSE/SSE2/CMPXCHG16B/XSAVE
            _ => 0,
        },
        "GetModuleFileNameA" => {
            let s = b"C:\\Program Files\\Tencent\\QQNT\\wrapper.node\0";
            let n = (a[2] as usize).min(s.len());
            if a[1] != 0 && n > 0 {
                let _ = uc.mem_write(a[1], &s[..n]);
            }
            (s.len() - 1).min(n.saturating_sub(1)) as u64
        }
        "GetModuleFileNameW" => {
            let wide: Vec<u16> = "C:\\Program Files\\Tencent\\QQNT\\wrapper.node\0"
                .encode_utf16()
                .collect();
            let n = (a[2] as usize).min(wide.len());
            if a[1] != 0 && n > 0 {
                let bytes: Vec<u8> = wide[..n].iter().flat_map(|c| c.to_le_bytes()).collect();
                let _ = uc.mem_write(a[1], &bytes);
            }
            (wide.len() - 1).min(n.saturating_sub(1)) as u64
        }
        "GetStdHandle" => 0x100,
        "GetFileType" => 2, // FILE_TYPE_CHAR
        "GetACP" => 65001,  // UTF-8
        "GetCPInfo" => {
            if a[1] != 0 {
                let _ = uc.write_u32(a[1], 4);
            }
            1
        }
        "GetStartupInfoW" => {
            if a[0] != 0 {
                let _ = uc.mem_write(a[0], &[0u8; 104]);
                let _ = uc.write_u32(a[0], 104);
            }
            0
        }
        "GetEnvironmentStringsW" => {
            let addr = SCRATCH_BASE + 0x700;
            let _ = uc.mem_write(addr, &[0u8; 4]);
            addr
        }
        "FreeEnvironmentStringsW" => 1,
        "SetUnhandledExceptionFilter"
        | "UnhandledExceptionFilter"
        | "RtlUnwindEx"
        | "RtlCaptureContext"
        | "RtlLookupFunctionEntry"
        | "RtlPcToFileHeader"
        | "IsDebuggerPresent"
        | "FindWindowA"
        | "FindWindowW"
        | "GetForegroundWindow"
        | "Process32First"
        | "Process32FirstW"
        | "Process32Next"
        | "Process32NextW"
        | "CreateThread"
        | "GetThreadId"
        | "VerSetConditionMask"
        | "VerifyVersionInfoW"
        | "SleepConditionVariableSRW"
        | "SleepConditionVariableCS" => 0,
        "CreateToolhelp32Snapshot" => (-1i64) as u64, // INVALID_HANDLE_VALUE
        "CloseHandle" | "AreFileApisANSI" | "IsValidCodePage" | "CreateDirectoryA" => 1,
        "GetFileAttributesA" | "GetFileAttributesW" => 0xffff_ffff, // INVALID_FILE_ATTRIBUTES
        "qq_magic_napi_register" => 0,
        "WideCharToMultiByte" => {
            // (CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, ...)
            let src_ptr = a[2];
            let src_len = a[3] as i32;
            let dst_ptr = a[4];
            let dst_cap = a[5] as usize;
            let mut units = Vec::new();
            if src_ptr != 0 {
                if src_len < 0 {
                    for i in 0..4096u64 {
                        let mut b = [0u8; 2];
                        if uc.mem_read(src_ptr + i * 2, &mut b).is_err() {
                            break;
                        }
                        let u = u16::from_le_bytes(b);
                        units.push(u);
                        if u == 0 {
                            break;
                        }
                    }
                } else {
                    for i in 0..(src_len as u64).min(4096) {
                        let mut b = [0u8; 2];
                        if uc.mem_read(src_ptr + i * 2, &mut b).is_err() {
                            break;
                        }
                        units.push(u16::from_le_bytes(b));
                    }
                }
            }
            let s = String::from_utf16_lossy(&units);
            let bytes = s.as_bytes();
            if dst_ptr != 0 && dst_cap > 0 {
                let n = bytes.len().min(dst_cap);
                let _ = uc.mem_write(dst_ptr, &bytes[..n]);
                n as u64
            } else {
                bytes.len() as u64
            }
        }
        "MultiByteToWideChar" => {
            // (CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar)
            let src_ptr = a[2];
            let src_len = a[3] as i32;
            let dst_ptr = a[4];
            let dst_cap = a[5] as usize;
            let text = if src_ptr == 0 {
                String::new()
            } else if src_len < 0 {
                let mut s = uc.read_cstr(src_ptr, 4096).unwrap_or_default();
                s.push('\0');
                s
            } else {
                let b = uc
                    .mem_read_vec(src_ptr, (src_len as usize).min(4096))
                    .unwrap_or_default();
                String::from_utf8_lossy(&b).into_owned()
            };
            let wide: Vec<u16> = text.encode_utf16().collect();
            if dst_ptr != 0 && dst_cap > 0 {
                let n = wide.len().min(dst_cap);
                let raw: Vec<u8> = wide[..n].iter().flat_map(|c| c.to_le_bytes()).collect();
                let _ = uc.mem_write(dst_ptr, &raw);
                n as u64
            } else {
                wide.len() as u64
            }
        }
        "GetVersionExW" => {
            // OSVERSIONINFOW: dwOSVersionInfoSize(+0), Major(+4)=10, Minor(+8)=0, Build(+12)=22621, PlatformId(+16)=2
            if a[0] != 0 {
                let _ = uc.write_u32(a[0] + 4, 10);
                let _ = uc.write_u32(a[0] + 8, 0);
                let _ = uc.write_u32(a[0] + 12, 22621);
                let _ = uc.write_u32(a[0] + 16, 2);
            }
            1
        }
        "SHGetSpecialFolderPathA" | "SHGetSpecialFolderPathW" => 0,
        "CryptAcquireContextA" | "CryptAcquireContextW" => {
            if a[0] != 0 {
                let _ = uc.write_u64(a[0], 0x2000_0001);
            }
            1
        }
        "CryptReleaseContext" => 1,
        "CryptGenRandom" => {
            let n = (a[1] as usize).min(4096);
            let mut buf = vec![0u8; n];
            for b in &mut buf {
                ctx.rand_state = ctx
                    .rand_state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ctx.rand_state >> 33) as u8;
            }
            if a[2] != 0 && n > 0 {
                let _ = uc.mem_write(a[2], &buf);
            }
            1
        }
        "EncodePointer" | "DecodePointer" => a[0],
        "GetCommandLineA" => {
            let addr = SCRATCH_BASE + 0x500;
            let _ = uc.mem_write(addr, b"\"C:\\Program Files\\Tencent\\QQNT\\QQ.exe\"\0");
            addr
        }
        "GetCommandLineW" => {
            let addr = SCRATCH_BASE + 0x600;
            let wide: Vec<u8> = "QQ.exe\0"
                .encode_utf16()
                .flat_map(|c| c.to_le_bytes())
                .collect();
            let _ = uc.mem_write(addr, &wide);
            addr
        }
        "GetEnvironmentVariableA" => 0,
        "GetEnvironmentVariableW" => 0,
        "GetSystemInfo" | "GetNativeSystemInfo" => {
            if a[0] != 0 {
                let mut si = [0u8; 48];
                si[0..2].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
                si[4..8].copy_from_slice(&4096u32.to_le_bytes()); // dwPageSize
                si[32..36].copy_from_slice(&4u32.to_le_bytes()); // dwNumberOfProcessors
                si[40..44].copy_from_slice(&65536u32.to_le_bytes()); // dwAllocationGranularity
                let _ = uc.mem_write(a[0], &si);
            }
            0
        }
        "StrStrIA" => {
            let hay = uc.read_cstr(a[0], 65536).unwrap_or_default();
            let ndl = uc.read_cstr(a[1], 65536).unwrap_or_default();
            if ndl.is_empty() {
                a[0]
            } else if let Some(pos) = hay.to_ascii_lowercase().find(&ndl.to_ascii_lowercase()) {
                a[0] + pos as u64
            } else {
                0
            }
        }

        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(name.to_string()) {
                log::debug!(target: "pc::windows", "UNIMPL stub: {name} (rcx={:#x} rdx={:#x} r8={:#x} r9={:#x})",
                    a[0], a[1], a[2], a[3]
                );
            }
            0
        }
    }
}

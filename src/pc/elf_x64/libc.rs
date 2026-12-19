use crate::crypto::hex;
use crate::pc::x86_emu::{UcX86, reg};
use crate::qsec::jni_impl::SsoPacket;
use std::time::{SystemTime, UNIX_EPOCH};

use super::format::{format_c_x64, parse_linux_int, read_sysv_va_list};
use super::{
    LIBC_ERROR, LinuxEmuCtx, LinuxVirtualFile, MAX_GUEST_READ, SCRATCH_BASE, STACK_TOP,
    STREAM_BASE, linux_getrandom, read_o3_cmd_list_x86,
};

pub(super) fn dispatch_linux_stub(
    ctx: &mut LinuxEmuCtx,
    uc: &UcX86,
    name: &str,
    a: [u64; 6],
    tail_call: &mut Option<u64>,
) -> u64 {
    // Strip symbol version suffix like "@@GLIBC_2.2.5" if present
    let base = name.split('@').next().unwrap_or(name);

    match base {
        // --- Our FEKit bridge callbacks (libsecO3 official ABI) ---
        "__reqsign_storage_set" => {
            // void SecurityPersistentSetValue(const char* key, const char* value)
            if a[0] != 0 && a[1] != 0 {
                let key = uc.read_cstr(a[0], 512).unwrap_or_default();
                let val = uc.read_cstr(a[1], 1024 * 1024).unwrap_or_default();
                if ctx.debug {
                    log::debug!(target: "pc::linux", "storage_set({key:?}, {}B)", val.len());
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
                    target: "pc::linux",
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
            // void SecurityPersistentFreeValue(char* ptr)
            if a[0] != 0 {
                ctx.heap.free(a[0]);
            }
            0
        }
        "__reqsign_channel_send" => {
            // void SecurityChannelProxy(const char* cmd, const uint8_t* data, uint32_t len, uint64_t callback_id)
            let cmd = uc.read_cstr(a[0], 256);
            let len = a[2] as u32 as usize;
            let callback_id = a[3] as i64;
            if let Ok(cmd) = cmd
                && !cmd.is_empty()
                && cmd.len() < 256
                && len <= MAX_GUEST_READ
                && let Ok(data) = uc.mem_read_vec(a[1], len)
            {
                if ctx.debug {
                    log::debug!(target: "pc::linux", "channel_send(cmd={cmd:?}, len={len}, cb={callback_id})");
                }
                ctx.packets.push(SsoPacket {
                    cmd,
                    body: hex::encode_lower(&data),
                    callback_id,
                });
            } else {
                log::debug!(target: "pc::linux", "Dropping malformed SDK channel packet (len={len}, cb={callback_id})");
            }
            0
        }
        "__reqsign_cmd_list_notify" => {
            // void O3CmdListNotify(const O3CmdList* list)
            let list = read_o3_cmd_list_x86(uc, a[0]);
            if ctx.debug {
                log::debug!(target: "pc::linux", "cmd_list_notify(count={})", list.len());
            }
            if !list.is_empty() {
                ctx.cmd_whitelist = list;
            }
            0
        }

        // --- C++ std::random_device & hostname ---
        "_ZNSt13random_device7_M_initERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE"
        | "_ZNSt13random_device7_M_finiEv" => 0,
        "_ZNSt13random_device9_M_getvalEv" => {
            ctx.rand_state = ctx
                .rand_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (ctx.rand_state >> 32) & 0xffff_ffff
        }
        "gethostname" => {
            let max_len = a[1] as usize;
            if a[0] != 0 && max_len > 0 {
                let host = b"ubuntu-desktop";
                let n = host.len().min(max_len - 1);
                let _ = uc.mem_write(a[0], &host[..n]);
                let _ = uc.mem_write(a[0] + n as u64, &[0]);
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
        "strtol" | "strtoll" | "strtoul" | "strtoull" | "atoi" | "atol" | "atoll" => {
            let s = uc.read_cstr(a[0], 256).unwrap_or_default();
            let is_simple = matches!(base, "atoi" | "atol" | "atoll");
            let radix = if is_simple { 10 } else { a[2] as i32 };
            let signed = matches!(base, "strtol" | "strtoll" | "atoi" | "atol" | "atoll");
            let (val, consumed, errno) = parse_linux_int(&s, radix, signed);
            if !is_simple && a[1] != 0 && errno != 22 {
                let _ = uc.write_u64(a[1], a[0].wrapping_add(consumed as u64));
            }
            if errno != 0 {
                let _ = uc.write_u32(ctx.errno_addr, errno);
            }
            val
        }

        // --- Dynamic linker / Anti-tamper / TLS ---
        "__tls_get_addr" => {
            let ti_mod = uc.read_u64(a[0]).unwrap_or(0);
            let ti_off = uc.read_u64(a[0] + 8).unwrap_or(0);
            if ti_mod == 1 && ctx.pt_tls_base != 0 && ti_off < ctx.pt_tls_size {
                ctx.pt_tls_base + ti_off
            } else {
                *ctx.tls_slots.entry(a[0]).or_insert_with(|| {
                    let s = ctx.next_tls_slot;
                    ctx.next_tls_slot += 64;
                    s
                })
            }
        }
        // --- libstdc++ unordered_map / unordered_set hash & rehash policy ---
        "_ZSt11_Hash_bytesPKvmm" => {
            let bytes = uc
                .mem_read_vec(a[0], (a[1] as usize).min(1024 * 1024))
                .unwrap_or_default();
            libstdcpp_murmur_hash2_64(&bytes, a[2])
        }
        "_ZNKSt8__detail20_Prime_rehash_policy11_M_next_bktEm" => {
            let max_load = f32::from_bits(uc.read_u32(a[0]).unwrap_or(1.0f32.to_bits())).max(0.1);
            let bkt = libstdcpp_next_prime(a[1].max(11));
            let next_resize = ((bkt as f64) * (max_load as f64)).floor().max(1.0) as u64;
            let _ = uc.write_u64(a[0] + 8, next_resize);
            bkt
        }
        "_ZNKSt8__detail20_Prime_rehash_policy14_M_need_rehashEmmm" => {
            // std::pair<bool, size_t> _M_need_rehash(size_t n_bkt, size_t n_elt, size_t n_ins)
            // Returned in (RAX = bool, RDX = size_t) per x86-64 SysV ABI.
            let max_load = f32::from_bits(uc.read_u32(a[0]).unwrap_or(1.0f32.to_bits())).max(0.1);
            let next_resize = uc.read_u64(a[0] + 8).unwrap_or(0);
            let (n_bkt, n_elt, n_ins) = (a[1], a[2], a[3]);
            let total = n_elt.saturating_add(n_ins);
            if total >= next_resize || n_bkt == 0 {
                let min_bkts = ((total as f64) / (max_load as f64))
                    .ceil()
                    .max((n_bkt.saturating_mul(2)) as f64)
                    .max(11.0) as u64;
                let new_bkt = libstdcpp_next_prime(min_bkts);
                let new_resize = ((new_bkt as f64) * (max_load as f64)).floor().max(1.0) as u64;
                let _ = uc.write_u64(a[0] + 8, new_resize);
                let _ = uc.reg_write(reg::RDX, new_bkt);
                1
            } else {
                let _ = uc.reg_write(reg::RDX, 0);
                0
            }
        }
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
            318 => linux_getrandom(uc, ctx.errno_addr, a[1], a[2]),
            _ => {
                let _ = uc.write_u32(ctx.errno_addr, 38); // ENOSYS on Linux x86_64
                LIBC_ERROR
            }
        },
        "madvise" => 0,
        "setmntent" => 0,
        "statfs" | "statfs64" => (-1i64) as u64,
        "pthread_create"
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
        "_ZNSt8ios_base4InitC1Ev" | "_ZNSt8ios_base4InitD1Ev" => 0,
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
                let sso_buf = a[1] + 16;
                let old_ptr = uc.read_u64(a[1]).unwrap_or(0);
                if old_ptr != 0 && old_ptr != sso_buf && ctx.heap.size_of(old_ptr).is_some() {
                    ctx.heap.free(old_ptr);
                }
                let dst_buf = if bytes.len() <= 15 {
                    sso_buf
                } else {
                    let p = ctx.heap.alloc(bytes.len() + 1, 8).unwrap_or(sso_buf);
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
        "getrandom" => linux_getrandom(uc, ctx.errno_addr, a[0], a[1]),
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
        "fopen" | "fopen64" => {
            let path = uc.read_cstr(a[0], 512).unwrap_or_default();
            if let Some(h) = ctx.open_virtual_file(&path) {
                // Return a synthetic non-zero FILE* pointer distinguishable from small fds.
                STREAM_BASE + h
            } else {
                0
            }
        }
        "opendir" | "popen" => 0,
        "open" | "open64" | "__open_2" | "__open64_2" => {
            let path = uc.read_cstr(a[0], 512).unwrap_or_default();
            ctx.open_virtual_file(&path).unwrap_or((-1i64) as u64)
        }
        "read" | "__read_chk" => {
            if base == "__read_chk" && a[2] > a[3] {
                return LIBC_ERROR;
            }
            ctx.read_virtual_file(a[0], a[2] as usize, |bytes| uc.mem_write(a[1], bytes))
                .map_or(LIBC_ERROR, |n| n as u64)
        }
        "fread" => {
            // size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream)
            let dst = a[0];
            let elem_sz = a[1] as usize;
            let count = a[2] as usize;
            let stream = a[3];
            let total = elem_sz.saturating_mul(count);
            if total > 0
                && let Some(handle) = stream.checked_sub(STREAM_BASE)
            {
                ctx.read_virtual_file(handle, total, |bytes| uc.mem_write(dst, bytes))
                    .map_or(0, |n| (n / elem_sz) as u64)
            } else {
                0
            }
        }
        "fgets" => {
            // char* fgets(char* s, int size, FILE* stream)
            let dst = a[0];
            let max_sz = (a[1] as i32).max(0) as usize;
            let stream = a[2];
            if dst == 0 || max_sz == 0 || stream < STREAM_BASE {
                return 0;
            }
            let handle = stream - STREAM_BASE;
            match ctx.vfiles.get_mut(&handle) {
                Some(LinuxVirtualFile::Bytes { data, pos }) => {
                    if *pos >= data.len() {
                        0
                    } else {
                        let avail = &data[*pos..];
                        let limit = avail.len().min(max_sz - 1);
                        let take = avail[..limit]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|idx| idx + 1)
                            .unwrap_or(limit);
                        let mut line = Vec::with_capacity(take + 1);
                        line.extend_from_slice(&avail[..take]);
                        line.push(0);
                        if uc.mem_write(dst, &line).is_ok() {
                            *pos += take;
                            dst
                        } else {
                            0
                        }
                    }
                }
                _ => 0,
            }
        }
        "fgetc" | "getc" => {
            let mut byte = LIBC_ERROR;
            if let Some(handle) = a[0].checked_sub(STREAM_BASE) {
                ctx.read_virtual_file(handle, 1, |bytes| {
                    if let Some(&value) = bytes.first() {
                        byte = value as u64;
                    }
                    Ok(())
                });
            }
            byte
        }
        "fseek" => {
            let stream = a[0];
            let offset = a[1] as i64;
            let whence = a[2] as i32;
            if stream >= STREAM_BASE
                && let Some(LinuxVirtualFile::Bytes { data, pos }) =
                    ctx.vfiles.get_mut(&(stream - STREAM_BASE))
            {
                let base = match whence {
                    0 => 0i64,
                    1 => *pos as i64,
                    2 => data.len() as i64,
                    _ => return (-1i64) as u64,
                };
                let Some(next) = base
                    .checked_add(offset)
                    .and_then(|n| usize::try_from(n).ok())
                else {
                    return LIBC_ERROR;
                };
                *pos = next;
                0
            } else {
                (-1i64) as u64
            }
        }
        "ftell" => {
            let stream = a[0];
            if stream >= STREAM_BASE
                && let Some(LinuxVirtualFile::Bytes { pos, .. }) =
                    ctx.vfiles.get(&(stream - STREAM_BASE))
            {
                *pos as u64
            } else {
                (-1i64) as u64
            }
        }
        "feof" => {
            let stream = a[0];
            if stream >= STREAM_BASE
                && let Some(LinuxVirtualFile::Bytes { data, pos }) =
                    ctx.vfiles.get(&(stream - STREAM_BASE))
            {
                u64::from(*pos >= data.len())
            } else {
                1
            }
        }
        "ferror" => 0,
        "stat" | "lstat" | "access" | "__xstat" | "__lxstat" => (-1i64) as u64,
        "close" => {
            ctx.vfiles.remove(&a[0]);
            0
        }
        "fclose" => {
            if let Some(handle) = a[0].checked_sub(STREAM_BASE) {
                ctx.vfiles.remove(&handle);
            }
            0
        }
        "pclose" => 0,
        "snprintf" | "__snprintf_chk" | "sprintf" | "__sprintf_chk" => {
            let (buf, max_size, fmt_addr, first_reg_idx) = match base {
                "__snprintf_chk" => (a[0], a[1] as usize, a[4], 5usize),
                "snprintf" => (a[0], a[1] as usize, a[2], 3usize),
                "__sprintf_chk" => (a[0], (a[2] as usize).min(65536), a[3], 4usize),
                _ => (a[0], 65536usize, a[1], 2usize),
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let rsp = uc.reg_read(reg::RSP).unwrap_or(STACK_TOP);
            let mut vargs = Vec::with_capacity(16);
            for &v in &a[first_reg_idx..] {
                vargs.push(v);
            }
            for i in 0..16u64 {
                vargs.push(uc.read_u64(rsp + 8 + i * 8).unwrap_or(0));
            }
            let Some(rendered) = format_c_x64(uc, &fmt, &vargs) else {
                return LIBC_ERROR;
            };
            let bytes = rendered.as_bytes();
            if buf != 0 && max_size > 0 {
                let copy_len = bytes.len().min(max_size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "vsnprintf" | "__vsnprintf_chk" => {
            let (buf, max_size, fmt_addr, va_ptr) = if base == "__vsnprintf_chk" {
                (a[0], a[1] as usize, a[4], a[5])
            } else {
                (a[0], a[1] as usize, a[2], a[3])
            };
            let fmt = uc.read_cstr(fmt_addr, 4096).unwrap_or_default();
            let vargs = read_sysv_va_list(uc, va_ptr, 16);
            let Some(rendered) = format_c_x64(uc, &fmt, &vargs) else {
                return LIBC_ERROR;
            };
            let bytes = rendered.as_bytes();
            if buf != 0 && max_size > 0 {
                let copy_len = bytes.len().min(max_size - 1);
                let _ = uc.mem_write(buf, &bytes[..copy_len]);
                let _ = uc.mem_write(buf + copy_len as u64, &[0]);
            }
            bytes.len() as u64
        }
        "printf" | "fprintf" => 0,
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

/// 64-bit MurmurHash2 matching GCC libstdc++ `std::_Hash_bytes(ptr, len, seed)`.
fn libstdcpp_murmur_hash2_64(bytes: &[u8], seed: u64) -> u64 {
    const MUL: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;
    let mut hash = seed ^ ((bytes.len() as u64).wrapping_mul(MUL));
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let mut k = u64::from_le_bytes(chunk);
        k = k.wrapping_mul(MUL);
        k ^= k >> R;
        k = k.wrapping_mul(MUL);
        hash ^= k;
        hash = hash.wrapping_mul(MUL);
    }
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= (b as u64) << (i * 8);
        }
        hash ^= tail;
        hash = hash.wrapping_mul(MUL);
    }
    hash ^= hash >> R;
    hash = hash.wrapping_mul(MUL);
    hash ^= hash >> R;
    hash
}

fn libstdcpp_next_prime(n: u64) -> u64 {
    let mut cand = n.max(2);
    if cand > 2 && cand.is_multiple_of(2) {
        cand += 1;
    }
    while !is_prime_u64(cand) {
        cand += 2;
    }
    cand
}

fn is_prime_u64(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 {
        return true;
    }
    if n.is_multiple_of(2) || n.is_multiple_of(3) {
        return false;
    }
    let mut i = 5u64;
    while i.saturating_mul(i) <= n {
        if n.is_multiple_of(i) || n.is_multiple_of(i + 2) {
            return false;
        }
        i += 6;
    }
    true
}

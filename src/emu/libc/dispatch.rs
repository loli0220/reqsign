use crate::emu::EmuContext;
use crate::emu::dynarmic::{Dynarmic, reg};
use crate::emu::elf::ArmAbi;
use crate::emu::jni::JniBridge;
use crate::emu::syscall::{SyscallState, write_stat};
use crate::emu::vfs::{O_CREAT, O_DIRECTORY, O_TRUNC, OpenFileKind};
use anyhow::Result;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use super::format::{VaReader, format_printf, parse_str_int, simple_sscanf, write_snprintf_buf};
use super::{
    DIRENT_BUF_ADDR, ERRNO_ADDR, FileStream, LCONV_ADDR, LCONV_EMPTY_ADDR, TM_BUF_ADDR, read_arg,
    read_f32_arg, read_f64_arg, set_errno, write_f32_ret, write_f64_ret, write_ret, write_ret_u64,
};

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

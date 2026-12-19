use crate::pc::x86_emu::align_up;

use super::{MacEmuCtx, UcArm64};

// Darwin libc++ std::__1::basic_string<char> (64-bit little-endian, normal layout):
// Short string: byte[23] & 0x80 == 0, len = byte[23], data at bytes[0..len]
// Long string:  byte[23] & 0x80 != 0, ptr at [0..8], size at [8..16], cap|(1<<63) at [16..24]
pub(super) fn libcpp_darwin_string_read(uc: &UcArm64, addr: u64) -> Vec<u8> {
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

pub(super) fn libcpp_darwin_string_init(ctx: &mut MacEmuCtx, uc: &UcArm64, addr: u64, data: &[u8]) {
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

pub(super) fn libcpp_darwin_string_replace(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    addr: u64,
    data: &[u8],
) {
    if addr == 0 {
        return;
    }
    if let Ok(raw) = uc.mem_read_vec(addr, 24)
        && (raw[23] & 0x80) != 0
    {
        let old_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let old_cap =
            (u64::from_le_bytes(raw[16..24].try_into().unwrap()) & !(1u64 << 63)) as usize;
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

pub(super) fn libcpp_darwin_string_assign(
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

pub(super) fn simple_format_c(uc: &UcArm64, fmt: &str, args: &[u64]) -> String {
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

pub(super) fn parse_c_int(s: &str, base: u32) -> i64 {
    parse_c_int_with_len(s, base).0
}

pub(super) fn parse_c_int_with_len(s: &str, base: u32) -> (i64, usize) {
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

pub(super) fn parse_c_uint_with_len(s: &str, base: u32) -> (u64, usize) {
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

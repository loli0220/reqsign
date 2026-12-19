use crate::emu::dynarmic::Dynarmic;
use crate::emu::elf::ArmAbi;

use super::read_arg;

// ============================================================================
// Variadic argument reader for printf / snprintf / vsnprintf / sscanf
// ============================================================================

pub(super) struct VaReader<'a> {
    uc: &'a Dynarmic,
    mode: VaMode,
}

enum VaMode {
    Direct {
        next_idx: usize,
    },
    Arm32VaList {
        ptr: u64,
    },
    Arm64VaList {
        stack: u64,
        gr_top: u64,
        vr_top: u64,
        gr_offs: i32,
        vr_offs: i32,
    },
}

impl<'a> VaReader<'a> {
    pub(super) fn direct(uc: &'a Dynarmic, first_va_idx: usize) -> Self {
        Self {
            uc,
            mode: VaMode::Direct {
                next_idx: first_va_idx,
            },
        }
    }

    pub(super) fn from_va_list(uc: &'a Dynarmic, va_arg: u64) -> Self {
        match uc.abi() {
            ArmAbi::Arm32 => Self {
                uc,
                mode: VaMode::Arm32VaList { ptr: va_arg },
            },
            ArmAbi::Arm64 => {
                // On AArch64 AAPCS64, `va_list` is a 32-byte struct passed by value (in a register
                // if <=16B? No, 32B > 16B so AAPCS64 passes a pointer to the 32-byte `va_list` struct!).
                let stack = uc.read_u64(va_arg).unwrap_or(0);
                let gr_top = uc.read_u64(va_arg + 8).unwrap_or(0);
                let vr_top = uc.read_u64(va_arg + 16).unwrap_or(0);
                let gr_offs = uc.read_u32(va_arg + 24).unwrap_or(0) as i32;
                let vr_offs = uc.read_u32(va_arg + 28).unwrap_or(0) as i32;
                Self {
                    uc,
                    mode: VaMode::Arm64VaList {
                        stack,
                        gr_top,
                        vr_top,
                        gr_offs,
                        vr_offs,
                    },
                }
            }
        }
    }

    fn next_word(&mut self) -> u64 {
        match &mut self.mode {
            VaMode::Direct { next_idx } => {
                let v = read_arg(self.uc, *next_idx);
                *next_idx += 1;
                v
            }
            VaMode::Arm32VaList { ptr } => {
                let v = u64::from(self.uc.read_u32(*ptr).unwrap_or(0));
                *ptr += 4;
                v
            }
            VaMode::Arm64VaList {
                stack,
                gr_top,
                gr_offs,
                ..
            } => {
                if *gr_offs < 0 {
                    let addr = gr_top.wrapping_add(*gr_offs as i64 as u64);
                    *gr_offs += 8;
                    self.uc.read_u64(addr).unwrap_or(0)
                } else {
                    let v = self.uc.read_u64(*stack).unwrap_or(0);
                    *stack += 8;
                    v
                }
            }
        }
    }

    fn next_u64(&mut self) -> u64 {
        match self.uc.abi() {
            ArmAbi::Arm64 => self.next_word(),
            ArmAbi::Arm32 => match &mut self.mode {
                VaMode::Direct { next_idx } => {
                    if *next_idx % 2 == 1 {
                        *next_idx += 1;
                    }
                    let lo = read_arg(self.uc, *next_idx) & 0xFFFF_FFFF;
                    let hi = read_arg(self.uc, *next_idx + 1) & 0xFFFF_FFFF;
                    *next_idx += 2;
                    (hi << 32) | lo
                }
                VaMode::Arm32VaList { ptr } => {
                    if (*ptr & 7) != 0 {
                        *ptr = (*ptr + 7) & !7;
                    }
                    let v = self.uc.read_u64(*ptr).unwrap_or(0);
                    *ptr += 8;
                    v
                }
                VaMode::Arm64VaList { .. } => unreachable!(),
            },
        }
    }

    fn next_f64(&mut self) -> f64 {
        match &mut self.mode {
            VaMode::Arm64VaList {
                stack,
                vr_top,
                vr_offs,
                ..
            } => {
                if *vr_offs < 0 {
                    let addr = vr_top.wrapping_add(*vr_offs as i64 as u64);
                    *vr_offs += 16;
                    f64::from_bits(self.uc.read_u64(addr).unwrap_or(0))
                } else {
                    let v = self.uc.read_u64(*stack).unwrap_or(0);
                    *stack += 8;
                    f64::from_bits(v)
                }
            }
            _ => f64::from_bits(self.next_u64()),
        }
    }
}

pub(super) fn format_printf(uc: &Dynarmic, fmt: &str, va: &mut VaReader<'_>) -> String {
    let mut out = String::with_capacity(fmt.len() + 32);
    let bytes = fmt.as_bytes();
    let mut i = 0;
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
        let mut zero_pad = false;
        let mut left_align = false;
        let mut alt = false;
        while i < bytes.len() {
            match bytes[i] {
                b'0' => zero_pad = true,
                b'-' => left_align = true,
                b'#' => alt = true,
                b'+' | b' ' => {}
                _ => break,
            }
            i += 1;
        }
        let mut width: usize = 0;
        if i < bytes.len() && bytes[i] == b'*' {
            width = va.next_word() as usize;
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                width = width * 10 + (bytes[i] - b'0') as usize;
                i += 1;
            }
        }
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                precision = Some(va.next_word() as usize);
                i += 1;
            } else {
                let mut p = 0usize;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    p = p * 10 + (bytes[i] - b'0') as usize;
                    i += 1;
                }
                precision = Some(p);
            }
        }
        let mut is_long = 0u8;
        let mut is_short = 0u8;
        while i < bytes.len() {
            match bytes[i] {
                b'l' => is_long = is_long.saturating_add(1),
                b'z' | b't' | b'j' => is_long = 2,
                b'h' => is_short = is_short.saturating_add(1),
                _ => break,
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let spec = bytes[i];
        i += 1;
        let read_int = |va: &mut VaReader<'_>| -> u64 {
            if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                va.next_u64()
            } else {
                va.next_word()
            }
        };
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
            b's' => {
                let ptr = va.next_word();
                let mut s = if ptr == 0 {
                    "(null)".to_string()
                } else {
                    uc.read_c_string(ptr).unwrap_or_default()
                };
                if let Some(p) = precision
                    && s.len() > p
                {
                    s.truncate(p);
                }
                s
            }
            b'd' | b'i' => {
                let v = read_int(va);
                let signed = if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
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
                let v = read_int(va);
                let val = if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                    v
                } else if is_short >= 2 {
                    v as u8 as u64
                } else if is_short == 1 {
                    v as u16 as u64
                } else {
                    v as u32 as u64
                };
                let (prefix, digits) = match spec {
                    b'u' => ("", format!("{val}")),
                    b'x' => (if alt && val != 0 { "0x" } else { "" }, format!("{val:x}")),
                    b'X' => (if alt && val != 0 { "0X" } else { "" }, format!("{val:X}")),
                    _ => (if alt && val != 0 { "0" } else { "" }, format!("{val:o}")),
                };
                apply_int_prec(prefix, digits, val == 0)
            }
            b'p' => format!("0x{:x}", va.next_word()),
            b'c' => ((va.next_word() & 0xFF) as u8 as char).to_string(),
            b'f' | b'F' | b'g' | b'G' | b'e' | b'E' => {
                let v = va.next_f64();
                let p = precision.unwrap_or(6);
                format!("{v:.p$}")
            }
            other => format!("%{}", other as char),
        };
        if piece.len() < width {
            let pad = width - piece.len();
            let effective_zero = zero_pad && !left_align && !(is_int_spec && precision.is_some());
            if left_align {
                out.push_str(&piece);
                for _ in 0..pad {
                    out.push(' ');
                }
            } else if effective_zero {
                let prefix_len = if piece.starts_with("0x") || piece.starts_with("0X") {
                    2
                } else if piece.starts_with('-') {
                    1
                } else {
                    0
                };
                out.push_str(&piece[..prefix_len]);
                for _ in 0..pad {
                    out.push('0');
                }
                out.push_str(&piece[prefix_len..]);
            } else {
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(&piece);
            }
        } else {
            out.push_str(&piece);
        }
    }
    out
}

pub(super) fn write_snprintf_buf(uc: &Dynarmic, dst: u64, cap: usize, formatted: &str) -> u64 {
    let bytes = formatted.as_bytes();
    if dst != 0 && cap > 0 {
        let n = bytes.len().min(cap - 1);
        let _ = uc.mem_write(dst, &bytes[..n]);
        let _ = uc.mem_write(dst + n as u64, &[0]);
    }
    bytes.len() as u64
}

pub(super) fn parse_str_int(s: &str, mut base: i32, signed: bool) -> (u64, usize) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() {
        if bytes[i] == b'-' {
            neg = true;
            i += 1;
        } else if bytes[i] == b'+' {
            i += 1;
        }
    }
    if base == 0 {
        if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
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
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
    {
        i += 2;
    }
    let start = i;
    let mut acc: u64 = 0;
    let radix = base.clamp(2, 36) as u32;
    while i < bytes.len() {
        let Some(d) = (bytes[i] as char).to_digit(radix) else {
            break;
        };
        acc = acc.wrapping_mul(radix as u64).wrapping_add(d as u64);
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    let out = if neg {
        if signed {
            (acc as i64).wrapping_neg() as u64
        } else {
            acc.wrapping_neg()
        }
    } else {
        acc
    };
    (out, i)
}

pub(super) fn simple_sscanf(uc: &Dynarmic, src: &str, fmt: &str, va: &mut VaReader<'_>) -> usize {
    let mut si = 0usize;
    let mut fi = 0usize;
    let sb = src.as_bytes();
    let fb = fmt.as_bytes();
    let mut matched = 0usize;

    while fi < fb.len() && si < sb.len() {
        if fb[fi].is_ascii_whitespace() {
            while fi < fb.len() && fb[fi].is_ascii_whitespace() {
                fi += 1;
            }
            while si < sb.len() && sb[si].is_ascii_whitespace() {
                si += 1;
            }
            continue;
        }
        if fb[fi] != b'%' {
            if sb[si] != fb[fi] {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if fi >= fb.len() {
            break;
        }
        let mut is_long = 0u8;
        while fi < fb.len() && matches!(fb[fi], b'l' | b'h') {
            if fb[fi] == b'l' {
                is_long += 1;
            }
            fi += 1;
        }
        if fi >= fb.len() {
            break;
        }
        let spec = fb[fi];
        fi += 1;
        while si < sb.len() && sb[si].is_ascii_whitespace() {
            si += 1;
        }
        let dst = va.next_word();
        match spec {
            b'd' | b'i' | b'u' | b'x' | b'X' => {
                let base = match spec {
                    b'x' | b'X' => 16,
                    b'i' => 0,
                    _ => 10,
                };
                let (val, n) = parse_str_int(&src[si..], base, matches!(spec, b'd' | b'i'));
                if n == 0 {
                    break;
                }
                si += n;
                if dst != 0 {
                    if is_long >= 2 || (is_long == 1 && uc.abi() == ArmAbi::Arm64) {
                        let _ = uc.write_u64(dst, val);
                    } else {
                        let _ = uc.write_u32(dst, val as u32);
                    }
                }
                matched += 1;
            }
            b's' => {
                let start = si;
                while si < sb.len() && !sb[si].is_ascii_whitespace() {
                    si += 1;
                }
                if si == start {
                    break;
                }
                if dst != 0 {
                    let _ = uc.write_c_string(dst, &src[start..si]);
                }
                matched += 1;
            }
            _ => break,
        }
    }
    matched
}

use crate::pc::x86_emu::UcX86;

use super::MAX_GUEST_READ;

pub(super) fn read_sysv_va_list(uc: &UcX86, va_ptr: u64, count: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(count);
    if va_ptr == 0 {
        return out;
    }
    let mut gp_offset = uc.read_u32(va_ptr).unwrap_or(48);
    let mut overflow = uc.read_u64(va_ptr + 8).unwrap_or(0);
    let reg_save = uc.read_u64(va_ptr + 16).unwrap_or(0);
    for _ in 0..count {
        if gp_offset < 48 && reg_save != 0 {
            out.push(uc.read_u64(reg_save + gp_offset as u64).unwrap_or(0));
            gp_offset += 8;
        } else if overflow != 0 {
            out.push(uc.read_u64(overflow).unwrap_or(0));
            overflow += 8;
        } else {
            break;
        }
    }
    out
}

pub(super) fn format_c_x64(uc: &UcX86, fmt: &str, args: &[u64]) -> Option<String> {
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
        let mut zero_pad = false;
        let mut left_align = false;
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            if bytes[i] == b'0' {
                zero_pad = true;
            } else if bytes[i] == b'-' {
                left_align = true;
            }
            i += 1;
        }
        let mut width: usize = 0;
        if i < bytes.len() && bytes[i] == b'*' {
            let arg = args.get(arg_idx).copied().unwrap_or(0) as i32;
            left_align |= arg < 0;
            width = arg.unsigned_abs() as usize;
            arg_idx += 1;
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add((bytes[i] - b'0') as usize);
                i += 1;
            }
        }
        let mut precision: Option<usize> = None;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                let arg = args.get(arg_idx).copied().unwrap_or(0) as i32;
                precision = usize::try_from(arg).ok();
                arg_idx += 1;
                i += 1;
            } else {
                let mut p = 0usize;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    p = p
                        .saturating_mul(10)
                        .saturating_add((bytes[i] - b'0') as usize);
                    i += 1;
                }
                precision = Some(p);
            }
        }
        if width > MAX_GUEST_READ || precision.is_some_and(|p| p > MAX_GUEST_READ) {
            return None;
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
        let mut piece = match spec {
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
            let pad = std::iter::repeat_n(pad_ch, width - piece.len()).collect::<String>();
            if left_align {
                piece.push_str(&pad);
            } else if effective_zero && piece.starts_with('-') {
                piece = format!("-{pad}{}", &piece[1..]);
            } else {
                piece = format!("{pad}{piece}");
            }
        }
        if out.len() + piece.len() > MAX_GUEST_READ {
            return None;
        }
        out.push_str(&piece);
    }
    Some(out)
}

pub(super) fn parse_linux_int(s: &str, mut base: i32, signed: bool) -> (u64, usize, u32) {
    if base != 0 && !(2..=36).contains(&base) {
        return (0, 0, 22); // EINVAL
    }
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
    if matches!(base, 0 | 16)
        && matches!(&bytes[i..], [b'0', b'x' | b'X', next, ..] if next.is_ascii_hexdigit())
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if bytes.get(i) == Some(&b'0') { 8 } else { 10 };
    }
    let start = i;
    let radix = base as u32;
    let limit = if signed {
        i64::MAX as u64 + u64::from(neg)
    } else {
        u64::MAX
    };
    let mut acc = Some(0u64);
    while i < bytes.len() {
        let Some(d) = (bytes[i] as char).to_digit(radix) else {
            break;
        };
        acc = acc
            .and_then(|value| value.checked_mul(radix as u64))
            .and_then(|value| value.checked_add(d as u64))
            .filter(|&value| value <= limit);
        i += 1;
    }
    if i == start {
        return (0, 0, 0);
    }
    match acc {
        Some(value) if neg => (value.wrapping_neg(), i, 0),
        Some(value) => (value, i, 0),
        None if signed && neg => (limit.wrapping_neg(), i, 34), // ERANGE
        None => (limit, i, 34),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_libc_integer_and_format_arguments() {
        assert_eq!(parse_linux_int("0x", 0, true), (0, 1, 0));
        assert_eq!(parse_linux_int("42", 1, true), (0, 0, 22));
        assert_eq!(
            parse_linux_int("-9223372036854775809", 10, true),
            (i64::MIN as u64, 20, 34)
        );
        assert_eq!(
            parse_linux_int("-18446744073709551616", 10, false),
            (u64::MAX, 21, 34)
        );

        let uc = UcX86::new().unwrap();
        let negative = (-5i32 as u32) as u64;
        assert_eq!(
            format_c_x64(&uc, "%*.*d", &[negative, negative, 12]).as_deref(),
            Some("12   ")
        );
        assert!(format_c_x64(&uc, "%999999999999999999999999999d", &[1]).is_none());
    }
}

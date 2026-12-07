/// Tencent QsecEst custom-alphabet Base64 encoder (exact port of SelfBase64.java)
const ALPHABET: &[u8; 64] = b"EBnuvwxCD+FGHIopqrstJKLRSTUlmyz012VWXYZaMNOPQbcdefghijk3456789A/";

pub fn encode_to_string(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3) * 4;
    let mut out = Vec::with_capacity(out_len);

    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16)
            | ((input[i + 1] as u32) << 8)
            | (input[i + 2] as u32);
        out.push(ALPHABET[((n >> 18) & 63) as usize]);
        out.push(ALPHABET[((n >> 12) & 63) as usize]);
        out.push(ALPHABET[((n >> 6) & 63) as usize]);
        out.push(ALPHABET[(n & 63) as usize]);
        i += 3;
    }

    let rem = input.len() - i;
    if rem == 1 {
        let b0 = input[i] as u32;
        out.push(ALPHABET[(b0 >> 2) as usize]);
        out.push(ALPHABET[((b0 << 4) & 63) as usize]);
        out.push(b'=');
        out.push(b'=');
    } else if rem == 2 {
        let b0 = input[i] as u32;
        let b1 = input[i + 1] as u32;
        out.push(ALPHABET[(b0 >> 2) as usize]);
        out.push(ALPHABET[(((b0 << 4) & 63) | (b1 >> 4)) as usize]);
        out.push(ALPHABET[((b1 << 2) & 63) as usize]);
        out.push(b'=');
    }

    // Safety: ALPHABET and '=' are pure ASCII
    unsafe { String::from_utf8_unchecked(out) }
}

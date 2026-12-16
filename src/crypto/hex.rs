use anyhow::{Result, bail};
use md5::{Digest, Md5};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[inline]
pub fn encode_lower(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize]);
        out.push(HEX_LOWER[(b & 0x0F) as usize]);
    }
    unsafe { String::from_utf8_unchecked(out) }
}

pub fn decode(s: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        bail!("Invalid hex string length: {}", clean.len());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_chunks::<2>().0 {
        let hi = from_hex_nibble(chunk[0])?;
        let lo = from_hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("Invalid hex character: {:?}", b as char),
    }
}

pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}

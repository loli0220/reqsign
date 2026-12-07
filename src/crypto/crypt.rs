/// Tencent QQ TEA (16-round CBC-like block cipher), exact port of com.tencent.crypt.Crypt
pub fn encrypt(input: &[u8], key: &[u8]) -> Vec<u8> {
    if key.len() < 16 {
        return input.to_vec();
    }
    let k = [
        u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_be_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_be_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_be_bytes([key[12], key[13], key[14], key[15]]),
    ];

    let len = input.len();
    let mut pos = (len + 10) % 8;
    if pos != 0 {
        pos = 8 - pos;
    }

    let out_len = len + pos + 10;
    let mut out = vec![0u8; out_len];
    let mut plain = [0u8; 8];
    let mut pre_plain = [0u8; 8];

    plain[0] = (fastrand::u8(..) & 0xF8) | (pos as u8);
    for b in plain.iter_mut().take(pos + 1).skip(1) {
        *b = fastrand::u8(..);
    }
    pos += 1;

    let mut crypt_pos = 0usize;
    let mut pre_crypt = 0usize;
    let mut header = true;

    let encrypt_8bytes = |plain: &mut [u8; 8],
                          pre_plain: &mut [u8; 8],
                          out: &mut [u8],
                          crypt_pos: &mut usize,
                          pre_crypt: &mut usize,
                          pos: &mut usize,
                          header: &mut bool| {
        for i in 0..8 {
            if *header {
                plain[i] ^= pre_plain[i];
            } else {
                plain[i] ^= out[*pre_crypt + i];
            }
        }
        let crypted = encipher(plain, &k);
        out[*crypt_pos..*crypt_pos + 8].copy_from_slice(&crypted);
        for i in 0..8 {
            out[*crypt_pos + i] ^= pre_plain[i];
        }
        pre_plain.copy_from_slice(plain);
        *pre_crypt = *crypt_pos;
        *crypt_pos += 8;
        *pos = 0;
        *header = false;
    };

    let mut padding = 1;
    while padding <= 2 {
        if pos < 8 {
            plain[pos] = fastrand::u8(..);
            pos += 1;
            padding += 1;
        }
        if pos == 8 {
            encrypt_8bytes(
                &mut plain,
                &mut pre_plain,
                &mut out,
                &mut crypt_pos,
                &mut pre_crypt,
                &mut pos,
                &mut header,
            );
        }
    }

    let mut idx = 0;
    while idx < input.len() {
        if pos < 8 {
            plain[pos] = input[idx];
            pos += 1;
            idx += 1;
        }
        if pos == 8 {
            encrypt_8bytes(
                &mut plain,
                &mut pre_plain,
                &mut out,
                &mut crypt_pos,
                &mut pre_crypt,
                &mut pos,
                &mut header,
            );
        }
    }

    padding = 1;
    while padding <= 7 {
        if pos < 8 {
            plain[pos] = 0;
            pos += 1;
            padding += 1;
        }
        if pos == 8 {
            encrypt_8bytes(
                &mut plain,
                &mut pre_plain,
                &mut out,
                &mut crypt_pos,
                &mut pre_crypt,
                &mut pos,
                &mut header,
            );
        }
    }

    out
}

#[allow(dead_code)]
pub fn decrypt(input: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.len() < 16 || input.len() < 16 || !input.len().is_multiple_of(8) {
        return None;
    }
    let k = [
        u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_be_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_be_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_be_bytes([key[12], key[13], key[14], key[15]]),
    ];

    let len = input.len();
    let mut pre_plain = decipher(&input[0..8], &k);
    let mut pos = (pre_plain[0] & 0x07) as usize;
    let count_signed = len as isize - pos as isize - 10;
    if count_signed < 0 {
        return None;
    }
    let mut count = count_signed as usize;
    let mut out = vec![0u8; count];

    let zero_buf = [0u8; 8];
    let mut use_input = false;
    let mut pre_crypt = 0usize;
    let mut crypt_pos = 8usize;
    let mut context_start = 8usize;
    pos += 1;

    let decrypt_8bytes = |pre_plain: &mut [u8; 8],
                          crypt_pos: &mut usize,
                          context_start: &mut usize,
                          pos: &mut usize| {
        for i in 0..8 {
            if *context_start + i >= len {
                return;
            }
            pre_plain[i] ^= input[*crypt_pos + i];
        }
        *pre_plain = decipher(pre_plain, &k);
        *context_start += 8;
        *crypt_pos += 8;
        *pos = 0;
    };

    let mut padding = 1;
    while padding <= 2 {
        if pos < 8 {
            pos += 1;
            padding += 1;
        }
        if pos == 8 {
            use_input = true;
            decrypt_8bytes(&mut pre_plain, &mut crypt_pos, &mut context_start, &mut pos);
        }
    }

    let mut out_idx = 0;
    while count != 0 {
        if pos < 8 {
            let m_byte = if use_input {
                input[pre_crypt + pos]
            } else {
                zero_buf[pos]
            };
            out[out_idx] = m_byte ^ pre_plain[pos];
            out_idx += 1;
            count -= 1;
            pos += 1;
        }
        if pos == 8 {
            use_input = true;
            pre_crypt = crypt_pos - 8;
            decrypt_8bytes(&mut pre_plain, &mut crypt_pos, &mut context_start, &mut pos);
        }
    }

    for _ in 1..8 {
        if pos < 8 {
            let m_byte = if use_input {
                input[pre_crypt + pos]
            } else {
                zero_buf[pos]
            };
            if (m_byte ^ pre_plain[pos]) != 0 {
                return None;
            }
            pos += 1;
        }
        if pos == 8 {
            use_input = true;
            pre_crypt = crypt_pos;
            decrypt_8bytes(&mut pre_plain, &mut crypt_pos, &mut context_start, &mut pos);
        }
    }

    Some(out)
}

#[inline]
fn encipher(block: &[u8; 8], k: &[u32; 4]) -> [u8; 8] {
    let mut y = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let mut z = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
    let mut sum = 0u32;
    const DELTA: u32 = 0x9E37_79B9;

    for _ in 0..16 {
        sum = sum.wrapping_add(DELTA);
        y = y.wrapping_add(
            ((z << 4).wrapping_add(k[0]))
                ^ (z.wrapping_add(sum))
                ^ ((z >> 5).wrapping_add(k[1])),
        );
        z = z.wrapping_add(
            ((y << 4).wrapping_add(k[2]))
                ^ (y.wrapping_add(sum))
                ^ ((y >> 5).wrapping_add(k[3])),
        );
    }

    let mut res = [0u8; 8];
    res[0..4].copy_from_slice(&y.to_be_bytes());
    res[4..8].copy_from_slice(&z.to_be_bytes());
    res
}

#[allow(dead_code)]
#[inline]
fn decipher(block: &[u8], k: &[u32; 4]) -> [u8; 8] {
    let mut y = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let mut z = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);
    let mut sum: u32 = 0xE377_9B90;
    const DELTA: u32 = 0x9E37_79B9;

    for _ in 0..16 {
        z = z.wrapping_sub(
            ((y << 4).wrapping_add(k[2]))
                ^ (y.wrapping_add(sum))
                ^ ((y >> 5).wrapping_add(k[3])),
        );
        y = y.wrapping_sub(
            ((z << 4).wrapping_add(k[0]))
                ^ (z.wrapping_add(sum))
                ^ ((z >> 5).wrapping_add(k[1])),
        );
        sum = sum.wrapping_sub(DELTA);
    }

    let mut res = [0u8; 8];
    res[0..4].copy_from_slice(&y.to_be_bytes());
    res[4..8].copy_from_slice(&z.to_be_bytes());
    res
}

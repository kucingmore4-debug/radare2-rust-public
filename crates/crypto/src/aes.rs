//! AES-128/192/256, block and CBC/ECB modes with PKCS#7 padding.
//! S-boxes are generated at runtime from the GF(2^8) inverse, so no
//! lookup tables need to be transcribed.

use crate::CryptoError;

const BLOCK: usize = 16;

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80 != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut a: u8, mut e: u16) -> u8 {
    let mut r = 1u8;
    while e > 0 {
        if e & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        e >>= 1;
    }
    r
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 { 0 } else { gf_pow(a, 254) }
}

fn rotl8(x: u8, n: u32) -> u8 {
    x.rotate_left(n)
}

fn sbox(x: u8) -> u8 {
    let inv = gf_inv(x);
    inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63
}

fn inv_sbox(x: u8) -> u8 {
    // Brute-force inverse: 256 candidates, called once per byte.
    for c in 0..=255u8 {
        if sbox(c) == x {
            return c;
        }
    }
    0
}

fn sub_bytes(s: &mut [u8; BLOCK]) {
    for b in s.iter_mut() {
        *b = sbox(*b);
    }
}

fn inv_sub_bytes(s: &mut [u8; BLOCK]) {
    for b in s.iter_mut() {
        *b = inv_sbox(*b);
    }
}

fn shift_rows(s: &mut [u8; BLOCK]) {
    let o = *s;
    // State is column-major: s[4*col + row].
    for row in 1..4 {
        for col in 0..4 {
            s[4 * col + row] = o[4 * ((col + row) % 4) + row];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; BLOCK]) {
    let o = *s;
    for row in 1..4 {
        for col in 0..4 {
            s[4 * col + row] = o[4 * ((col + 4 - row) % 4) + row];
        }
    }
}

fn mix_columns(s: &mut [u8; BLOCK]) {
    for col in 0..4 {
        let i = 4 * col;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
    }
}

fn inv_mix_columns(s: &mut [u8; BLOCK]) {
    for col in 0..4 {
        let i = 4 * col;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

fn add_round_key(s: &mut [u8; BLOCK], rk: &[u8]) {
    for i in 0..BLOCK {
        s[i] ^= rk[i];
    }
}

fn rcon(i: usize) -> u8 {
    let mut r = 1u8;
    for _ in 1..i {
        r = gf_mul(r, 2);
    }
    r
}

/// Expanded key schedule; `rounds` is 10/12/14 for 128/192/256-bit keys.
pub struct Aes {
    round_keys: Vec<[u8; BLOCK]>,
    rounds: usize,
}

impl Aes {
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            n => return Err(CryptoError::BadKeyLength(n)),
        };
        let rounds = nk + 6;
        let total_words = 4 * (rounds + 1);
        let mut w = vec![0u32; total_words];
        for i in 0..nk {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        for i in nk..total_words {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = u32::from_be_bytes([
                    sbox((t >> 16) as u8) ^ rcon(i / nk),
                    sbox((t >> 8) as u8),
                    sbox(t as u8),
                    sbox((t >> 24) as u8),
                ]);
            } else if nk > 6 && i % nk == 4 {
                t = u32::from_be_bytes([
                    sbox((t >> 24) as u8),
                    sbox((t >> 16) as u8),
                    sbox((t >> 8) as u8),
                    sbox(t as u8),
                ]);
            }
            w[i] = w[i - nk] ^ t;
        }
        let mut round_keys = Vec::with_capacity(rounds + 1);
        for r in 0..=rounds {
            let mut rk = [0u8; BLOCK];
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c].to_be_bytes());
            }
            round_keys.push(rk);
        }
        Ok(Self { round_keys, rounds })
    }

    pub fn encrypt_block(&self, block: &[u8; BLOCK]) -> [u8; BLOCK] {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rk);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys[self.rounds]);
        s
    }

    pub fn decrypt_block(&self, block: &[u8; BLOCK]) -> [u8; BLOCK] {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[self.rounds]);
        for rk in self.round_keys[1..self.rounds].iter().rev() {
            inv_shift_rows(&mut s);
            inv_sub_bytes(&mut s);
            add_round_key(&mut s, rk);
            inv_mix_columns(&mut s);
        }
        inv_shift_rows(&mut s);
        inv_sub_bytes(&mut s);
        add_round_key(&mut s, &self.round_keys[0]);
        s
    }

    pub fn encrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !data.len().is_multiple_of(BLOCK) {
            return Err(CryptoError::BadLength(data.len()));
        }
        let mut out = Vec::with_capacity(data.len());
        let (chunks, _) = data.as_chunks::<BLOCK>();
        for chunk in chunks {
            out.extend_from_slice(&self.encrypt_block(chunk));
        }
        Ok(out)
    }

    pub fn decrypt_ecb(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !data.len().is_multiple_of(BLOCK) {
            return Err(CryptoError::BadLength(data.len()));
        }
        let mut out = Vec::with_capacity(data.len());
        let (chunks, _) = data.as_chunks::<BLOCK>();
        for chunk in chunks {
            out.extend_from_slice(&self.decrypt_block(chunk));
        }
        Ok(out)
    }

    pub fn encrypt_cbc(&self, data: &[u8], iv: &[u8; BLOCK]) -> Vec<u8> {
        let padded = pkcs7_pad(data);
        let mut out = Vec::with_capacity(padded.len());
        let mut prev = *iv;
        let (chunks, _) = padded.as_chunks::<BLOCK>();
        for chunk in chunks {
            let mut block = [0u8; BLOCK];
            for i in 0..BLOCK {
                block[i] = chunk[i] ^ prev[i];
            }
            let enc = self.encrypt_block(&block);
            out.extend_from_slice(&enc);
            prev = enc;
        }
        out
    }

    pub fn decrypt_cbc(&self, data: &[u8], iv: &[u8; BLOCK]) -> Result<Vec<u8>, CryptoError> {
        if !data.len().is_multiple_of(BLOCK) || data.is_empty() {
            return Err(CryptoError::BadLength(data.len()));
        }
        let mut out = Vec::with_capacity(data.len());
        let mut prev = *iv;
        let (chunks, _) = data.as_chunks::<BLOCK>();
        for chunk in chunks {
            let block: [u8; BLOCK] = *chunk;
            let dec = self.decrypt_block(&block);
            for i in 0..BLOCK {
                out.push(dec[i] ^ prev[i]);
            }
            prev = block;
        }
        pkcs7_unpad(out)
    }
}

pub fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = BLOCK - (data.len() % BLOCK);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

pub fn pkcs7_unpad(mut data: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let Some(&last) = data.last() else {
        return Err(CryptoError::BadPadding);
    };
    if last == 0 || last as usize > BLOCK || last as usize > data.len() {
        return Err(CryptoError::BadPadding);
    }
    let n = last as usize;
    if !data[data.len() - n..].iter().all(|&b| b == last) {
        return Err(CryptoError::BadPadding);
    }
    data.truncate(data.len() - n);
    Ok(data)
}

/// AES key wrap (RFC 3394), as in the reference `muta_aes_wrap`
/// plugin: `plaintext` must be a multiple of 8 bytes and at least
/// 16 bytes; the output is 8 bytes longer. The default IV is eight
/// 0xa6 bytes when `iv` is None, as the plugin fills in. The key
/// must be 16, 24, or 32 bytes.
pub fn aes_key_wrap(
    key: &[u8],
    plaintext: &[u8],
    iv: Option<&[u8; 8]>,
) -> Result<Vec<u8>, CryptoError> {
    if !plaintext.len().is_multiple_of(8) || plaintext.len() < 16 {
        return Err(CryptoError::BadLength(plaintext.len()));
    }
    let aes = Aes::new(key)?;
    let default_iv = [0xa6u8; 8];
    let iv = iv.unwrap_or(&default_iv);
    let blocks = plaintext.len() / 8;
    let mut a = *iv;
    let mut out = vec![0u8; plaintext.len() + 8];
    out[8..].copy_from_slice(plaintext);
    let mut tmp = [0u8; BLOCK];
    for j in 0..6 {
        for i in 0..blocks {
            // B = AES(K, A | R[i])
            tmp[..8].copy_from_slice(&a);
            tmp[8..].copy_from_slice(&out[(i + 1) * 8..(i + 2) * 8]);
            let enc = aes.encrypt_block(&tmp);
            tmp.copy_from_slice(&enc);
            // A = MSB(64, B) ^ t; R[i] = LSB(64, B)
            a.copy_from_slice(&tmp[..8]);
            xor_t(&mut a, (blocks * j + i + 1) as u64);
            out[(i + 1) * 8..(i + 2) * 8].copy_from_slice(&tmp[8..]);
        }
    }
    out[..8].copy_from_slice(&a);
    Ok(out)
}

/// AES key unwrap (RFC 3394), as in the reference `muta_aes_wrap`
/// plugin: `ciphertext` must be a multiple of 8 bytes and at least
/// 24 bytes; the output is 8 bytes shorter. Returns an error when
/// the integrity check (the IV) fails, as the reference does —
///
/// note the plugin itself swallows that failure and emits no output,
/// while this function reports it.
pub fn aes_key_unwrap(
    key: &[u8],
    ciphertext: &[u8],
    iv: Option<&[u8; 8]>,
) -> Result<Vec<u8>, CryptoError> {
    if !ciphertext.len().is_multiple_of(8) || ciphertext.len() < 24 {
        return Err(CryptoError::BadLength(ciphertext.len()));
    }
    let aes = Aes::new(key)?;
    let default_iv = [0xa6u8; 8];
    let iv = iv.unwrap_or(&default_iv);
    let blocks = ciphertext.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&ciphertext[..8]);
    let mut out = ciphertext[8..].to_vec();
    let mut tmp = [0u8; BLOCK];
    for j in (0..6).rev() {
        for i in (0..blocks).rev() {
            // B = AES^-1((A ^ t) | R[i])
            tmp[..8].copy_from_slice(&a);
            xor_t(&mut tmp[..8], (blocks * j + i + 1) as u64);
            tmp[8..].copy_from_slice(&out[i * 8..(i + 1) * 8]);
            let dec = aes.decrypt_block(&tmp);
            tmp.copy_from_slice(&dec);
            // A = MSB(64, B); R[i] = LSB(64, B)
            a.copy_from_slice(&tmp[..8]);
            out[i * 8..(i + 1) * 8].copy_from_slice(&tmp[8..]);
        }
    }
    if a != *iv {
        return Err(CryptoError::BadEncoding(
            "AES key unwrap integrity check failed".to_string(),
        ));
    }
    Ok(out)
}

/// XOR the big-endian counter `t` into the low bytes of `a`, as in
/// the reference's `aes_wrap_xor_t`.
fn xor_t(a: &mut [u8], mut t: u64) {
    let mut i = a.len();
    while i > 0 && t > 0 {
        i -= 1;
        a[i] ^= (t & 0xff) as u8;
        t >>= 8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_known_vector() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ct: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let aes = Aes::new(&key).unwrap();
        assert_eq!(aes.encrypt_block(&pt), ct);
        assert_eq!(aes.decrypt_block(&ct), pt);
    }

    #[test]
    fn aes256_roundtrip_cbc() {
        let aes = Aes::new(&[0x2bu8; 32]).unwrap();
        let iv = [0u8; 16];
        let data = b"hello, decompiler world!";
        let enc = aes.encrypt_cbc(data, &iv);
        assert_eq!(aes.decrypt_cbc(&enc, &iv).unwrap(), data);
    }

    #[test]
    fn aes_bad_key() {
        assert!(Aes::new(&[0u8; 10]).is_err());
    }

    #[test]
    fn aes_key_wrap_rfc3394_vectors() {
        // RFC 3394 section 4.1, confirmed against the reference
        // `rahash2 -E aes-wrap -S 000102...0F`.
        let kek: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ct: [u8; 24] = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        assert_eq!(aes_key_wrap(&kek, &pt, None).unwrap(), ct);
        assert_eq!(aes_key_unwrap(&kek, &ct, None).unwrap(), pt);
        // A bad integrity check fails instead of unwrapping.
        let mut bad = ct;
        bad[0] ^= 1;
        assert!(aes_key_unwrap(&kek, &bad, None).is_err());
        // Roundtrips for all three key sizes and several lengths.
        for key in [&[0x2bu8; 16][..], &[0x2bu8; 24][..], &[0x2bu8; 32][..]] {
            for len in [16, 24, 40, 64] {
                let data: Vec<u8> = (0..len as u8).collect();
                let wrapped = aes_key_wrap(key, &data, None).unwrap();
                assert_eq!(wrapped.len(), len + 8);
                assert_eq!(aes_key_unwrap(key, &wrapped, None).unwrap(), data);
            }
        }
        assert!(aes_key_wrap(&kek, &[0u8; 15], None).is_err());
        assert!(aes_key_wrap(&kek, &[0u8; 8], None).is_err());
        assert!(aes_key_unwrap(&kek, &[0u8; 16], None).is_err());
    }
}

//! SM4 (ShangMi 4) block cipher, ECB mode, as in the reference's
//! `muta_sm4` plugin (`libr/muta/p/muta_sm4.c`, `libr/muta/p/algo/sm4.c`):
//! 128-bit key and block, 32 rounds. Encryption zero-pads a final
//! partial block; decryption requires a whole number of blocks.

use crate::CryptoError;

pub const BLOCK: usize = 16;
pub const KEY_SIZE: usize = 16;

const FK: [u32; 4] = [0xa3b1_bac6, 0x56aa_3350, 0x677d_9197, 0xb270_22dc];

const CK: [u32; 32] = [
    0x0007_0e15,
    0x1c23_2a31,
    0x383f_464d,
    0x545b_6269,
    0x7077_7e85,
    0x8c93_9aa1,
    0xa8af_b6bd,
    0xc4cb_d2d9,
    0xe0e7_eef5,
    0xfc03_0a11,
    0x181f_262d,
    0x343b_4249,
    0x5057_5e65,
    0x6c73_7a81,
    0x888f_969d,
    0xa4ab_b2b9,
    0xc0c7_ced5,
    0xdce3_eaf1,
    0xf8ff_060d,
    0x141b_2229,
    0x3037_3e45,
    0x4c53_5a61,
    0x686f_767d,
    0x848b_9299,
    0xa0a7_aeb5,
    0xbcc3_cad1,
    0xd8df_e6ed,
    0xf4fb_0209,
    0x1017_1e25,
    0x2c33_3a41,
    0x484f_565d,
    0x646b_7279,
];

const SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

fn tau(x: u32) -> u32 {
    u32::from_be_bytes([
        SBOX[(x >> 24) as u8 as usize],
        SBOX[((x >> 16) & 0xff) as usize],
        SBOX[((x >> 8) & 0xff) as usize],
        SBOX[(x & 0xff) as usize],
    ])
}

/// Linear transform L of the round function.
fn t(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

/// Linear transform L' of the key schedule.
fn t_prime(x: u32) -> u32 {
    let b = tau(x);
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

/// SM4 with a 128-bit key.
pub struct Sm4 {
    round_keys: [u32; 32],
}

impl Sm4 {
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != KEY_SIZE {
            return Err(CryptoError::BadKeyLength(key.len()));
        }
        let mut k = [0u32; 36];
        for i in 0..4 {
            k[i] = u32::from_be_bytes(key[4 * i..4 * i + 4].try_into().unwrap()) ^ FK[i];
        }
        for i in 0..32 {
            k[i + 4] = k[i] ^ t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]);
        }
        let mut round_keys = [0u32; 32];
        round_keys.copy_from_slice(&k[4..]);
        Ok(Self { round_keys })
    }

    fn crypt(&self, block: &[u8; BLOCK], keys: &[u32; 32]) -> [u8; BLOCK] {
        let mut x = [0u32; 36];
        for i in 0..4 {
            x[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 0..32 {
            x[i + 4] = x[i] ^ t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ keys[i]);
        }
        let mut out = [0u8; BLOCK];
        for (i, w) in [x[35], x[34], x[33], x[32]].iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn encrypt_block(&self, block: &[u8; BLOCK]) -> [u8; BLOCK] {
        self.crypt(block, &self.round_keys)
    }

    pub fn decrypt_block(&self, block: &[u8; BLOCK]) -> [u8; BLOCK] {
        let mut rev = [0u32; 32];
        for i in 0..32 {
            rev[i] = self.round_keys[31 - i];
        }
        self.crypt(block, &rev)
    }

    /// ECB encryption; a final partial block is zero-padded, as in
    /// the reference plugin.
    pub fn encrypt_ecb(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().div_ceil(BLOCK) * BLOCK);
        let (chunks, tail) = data.as_chunks::<BLOCK>();
        for chunk in chunks {
            out.extend_from_slice(&self.encrypt_block(chunk));
        }
        if !tail.is_empty() {
            let mut last = [0u8; BLOCK];
            last[..tail.len()].copy_from_slice(tail);
            out.extend_from_slice(&self.encrypt_block(&last));
        }
        out
    }

    /// ECB decryption; the input must be a whole number of blocks.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn standard_vector() {
        // Verified against the reference's own sm4.o (oracle harness)
        // and an independent Python implementation of the SM4 spec.
        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let sm4 = Sm4::new(&key).unwrap();
        assert_eq!(
            hex(&sm4.encrypt_block(&key)),
            "681edf34d206965e86b3e94f536e4246"
        );
        assert_eq!(
            hex(&sm4.decrypt_block(&sm4.encrypt_block(&key))),
            "0123456789abcdeffedcba9876543210"
        );
        // Zero key, zero plaintext.
        let zero = Sm4::new(&[0u8; 16]).unwrap();
        assert_eq!(
            hex(&zero.encrypt_block(&[0u8; 16])),
            "9f1f7bff6f5511384d9430531e538fd3"
        );
    }

    #[test]
    fn roundtrip_and_padding() {
        let sm4 = Sm4::new(b"0123456789abcdef").unwrap();
        let ct = sm4.encrypt_ecb(b"hello world");
        assert_eq!(ct.len(), 16);
        let pt = sm4.decrypt_ecb(&ct).unwrap();
        assert_eq!(&pt[..11], b"hello world");
        assert_eq!(&pt[11..], &[0u8; 5]);
        // Two blocks round-trip exactly.
        let data = b"0123456789abcdef0123456789abcdef";
        assert_eq!(sm4.decrypt_ecb(&sm4.encrypt_ecb(data)).unwrap(), data);
        assert!(sm4.decrypt_ecb(b"short").is_err());
        assert!(Sm4::new(b"short").is_err());
        assert_eq!(sm4.encrypt_ecb(b""), Vec::<u8>::new());
    }
}

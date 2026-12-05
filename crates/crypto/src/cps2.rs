//! CPS2 (Capcom Play System 2) encryption/decryption, mirroring
//! `libr/muta/p/muta_cps2.c` — the MAME CPS-2 Feistel cipher
//! (two 4-round Feistel networks, 64-bit master key).
//!
//! The S-box and key-expansion tables live in `cps2_tables.rs`
//! (generated from the reference source by
//! `scripts/gen_cps2_tables.py`); this file ports the logic:
//! `fn`, `expand_1st_key` / `expand_2nd_key` / `expand_subkey`,
//! `feistel`, `optimise_sboxes` and `cps2_crypt`, plus the plugin
//! `set_key` key handling (8-byte big-endian key, or the 20-byte
//! bit-permuted form).
//!
//! Fidelity notes, all probed against the live reference 6.2.7
//! `rahash2`:
//! - The reference prints `Crypting N%\r` progress to stderr from
//!   inside `cps2_crypt` (256 prints, 0..99%); this port does the
//!   same, so `rahash2 -E/-D cps2` stderr matches.
//! - Only whole 16-bit words are transformed; a trailing odd byte
//!   is output as `0x00` (the reference's `calloc`'d output
//!   buffer is never written there).
//! - Words past `UPPER_LIMIT` (0x400000 bytes) are not decrypted:
//!   they are copied with their bytes swapped (BE read, LE write).

use crate::CryptoError;
use crate::cps2_tables::*;

/// The reference only decrypts the first 0x400000 bytes of ROM.
const UPPER_LIMIT: usize = 0x400000;

/// Number of address seeds: the outer loop runs over all 16-bit addresses.
const SEED_COUNT: usize = 0x10000;

fn bit(x: u32, n: u32) -> u32 {
    (x >> n) & 1
}

/// An S-box after `optimise_sboxes`: a precomputed input lookup
/// (256 entries, one per input byte) and output masks (64 entries).
#[derive(Debug, Clone, Copy)]
struct OptSbox {
    input_lookup: [u8; 256],
    output: [u8; 64],
}

impl Default for OptSbox {
    fn default() -> Self {
        Self {
            input_lookup: [0; 256],
            output: [0; 64],
        }
    }
}

fn extract_inputs(val: u32, inputs: &[i8; 6]) -> u8 {
    let mut res = 0u8;
    for (i, &inp) in inputs.iter().enumerate() {
        if inp != -1 {
            res |= (bit(val, inp as u32) as u8) << i;
        }
    }
    res
}

fn optimise_sboxes(out: &mut [OptSbox; 4], sboxes: &[Sbox; 4]) {
    for b in 0..4 {
        for (i, slot) in out[b].input_lookup.iter_mut().enumerate() {
            *slot = extract_inputs(i as u32, &sboxes[b].inputs);
        }
        for i in 0..64 {
            let o = sboxes[b].table[i];
            let mut v = 0u8;
            if o & 1 != 0 {
                v |= 1 << sboxes[b].outputs[0];
            }
            if o & 2 != 0 {
                v |= 1 << sboxes[b].outputs[1];
            }
            out[b].output[i] = v;
        }
    }
}

/// One Feistel round function: four S-boxes over the input byte,
/// each XORed with 6 bits of the 24-bit round key.
fn feistel_f(input: u8, sboxes: &[OptSbox; 4], key: u32) -> u8 {
    let idx = |sbox: &OptSbox, shift: u32| -> usize {
        (sbox.input_lookup[input as usize] ^ ((key >> shift) & 0x3f) as u8) as usize
    };
    sboxes[0].output[idx(&sboxes[0], 0)]
        | sboxes[1].output[idx(&sboxes[1], 6)]
        | sboxes[2].output[idx(&sboxes[2], 12)]
        | sboxes[3].output[idx(&sboxes[3], 18)]
}

/// Bit-swap a 16-bit value through a bit-group permutation:
/// output bit `i` is input bit `bits[i]`.
fn bitswap8(val: u16, bits: &[u8; 8]) -> u8 {
    let mut out = 0u8;
    for (i, &b) in bits.iter().enumerate() {
        out |= (bit(val as u32, b as u32) as u8) << i;
    }
    out
}

/// The 4-round Feistel network shared by FN1 and FN2.
#[allow(clippy::too_many_arguments)]
fn feistel(
    val: u16,
    bits_a: &[u8; 8],
    bits_b: &[u8; 8],
    boxes1: &[OptSbox; 4],
    boxes2: &[OptSbox; 4],
    boxes3: &[OptSbox; 4],
    boxes4: &[OptSbox; 4],
    key1: u32,
    key2: u32,
    key3: u32,
    key4: u32,
) -> u16 {
    let mut l = bitswap8(val, bits_b);
    let mut r = bitswap8(val, bits_a);
    l ^= feistel_f(r, boxes1, key1);
    r ^= feistel_f(l, boxes2, key2);
    l ^= feistel_f(r, boxes3, key3);
    r ^= feistel_f(l, boxes4, key4);
    let mut out = 0u16;
    for i in 0..8usize {
        out |= (bit(l as u32, i as u32) as u16) << bits_a[i];
        out |= (bit(r as u32, i as u32) as u16) << bits_b[i];
    }
    out
}

/// Expand a 64-bit master key to a 96-bit Feistel-network key
/// (4 x 24 bits) through a bit permutation table.
fn expand_key(dst: &mut [u32; 4], src: &[u32; 2], bits: &[u8; 96]) {
    *dst = [0; 4];
    for i in 0..96 {
        dst[i / 24] |= bit(src[bits[i] as usize / 32], bits[i] as u32 % 32) << (i % 24);
    }
}

/// Expand a 16-bit FN1 seed to the 64-bit subkey XORed with the
/// master key for the second Feistel network.
fn expand_subkey(subkey: &mut [u32; 2], seed: u16) {
    *subkey = [0; 2];
    for i in 0..64 {
        subkey[i / 32] |= bit(seed as u32, EXPAND_SUBKEY_BITS[i] as u32) << (i % 32);
    }
}

/// Encrypt/decrypt direction, matching `R_MUTA_OP_ENCRYPT` /
/// `R_MUTA_OP_DECRYPT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cps2Direction {
    Encrypt,
    Decrypt,
}

/// Run the CPS2 transform over `rom` with a 64-bit master key.
/// The output has the same length as the input; see the module docs
/// for the odd-byte and upper-limit behaviour.
pub fn cps2_crypt(dir: Cps2Direction, rom: &[u8], master_key: &[u32; 2]) -> Vec<u8> {
    let mut sboxes1: [[OptSbox; 4]; 4] = Default::default();
    let mut sboxes2: [[OptSbox; 4]; 4] = Default::default();
    optimise_sboxes(&mut sboxes1[0], &FN1_R1_BOXES);
    optimise_sboxes(&mut sboxes1[1], &FN1_R2_BOXES);
    optimise_sboxes(&mut sboxes1[2], &FN1_R3_BOXES);
    optimise_sboxes(&mut sboxes1[3], &FN1_R4_BOXES);
    optimise_sboxes(&mut sboxes2[0], &FN2_R1_BOXES);
    optimise_sboxes(&mut sboxes2[1], &FN2_R2_BOXES);
    optimise_sboxes(&mut sboxes2[2], &FN2_R3_BOXES);
    optimise_sboxes(&mut sboxes2[3], &FN2_R4_BOXES);

    // Expand the master key to the 1st FN 96-bit key, then add the
    // extra bits for S-boxes with fewer than 6 inputs.
    let mut key1 = [0u32; 4];
    expand_key(&mut key1, master_key, &EXPAND_1ST_KEY_BITS);
    key1[0] ^= bit(key1[0], 1) << 4;
    key1[0] ^= bit(key1[0], 2) << 5;
    key1[0] ^= bit(key1[0], 8) << 11;
    key1[1] ^= bit(key1[1], 0) << 5;
    key1[1] ^= bit(key1[1], 8) << 11;
    key1[2] ^= bit(key1[2], 1) << 5;
    key1[2] ^= bit(key1[2], 8) << 11;

    let nwords = rom.len() / 2;
    let mut dec = vec![0u8; rom.len()];
    for i in 0..SEED_COUNT {
        if i & 0xff == 0 {
            // The reference prints this progress line from inside
            // `cps2_crypt`, 256 times per run, no trailing newline.
            eprint!("Crypting {}%\r", i * 100 / SEED_COUNT);
        }
        // Pass the address through FN1.
        let seed = feistel(
            i as u16,
            &FN1_GROUP_A,
            &FN1_GROUP_B,
            &sboxes1[0],
            &sboxes1[1],
            &sboxes1[2],
            &sboxes1[3],
            key1[0],
            key1[1],
            key1[2],
            key1[3],
        );
        // Expand the result to 64 bits and XOR with the master key.
        let mut subkey = [0u32; 2];
        expand_subkey(&mut subkey, seed);
        subkey[0] ^= master_key[0];
        subkey[1] ^= master_key[1];
        // Expand to the 2nd FN 96-bit key, with its extra bits.
        let mut key2 = [0u32; 4];
        expand_key(&mut key2, &subkey, &EXPAND_2ND_KEY_BITS);
        key2[0] ^= bit(key2[0], 0) << 5;
        key2[0] ^= bit(key2[0], 6) << 11;
        key2[1] ^= bit(key2[1], 0) << 5;
        key2[1] ^= bit(key2[1], 1) << 4;
        key2[2] ^= bit(key2[2], 2) << 5;
        key2[2] ^= bit(key2[2], 3) << 4;
        key2[2] ^= bit(key2[2], 7) << 11;
        key2[3] ^= bit(key2[3], 1) << 5;

        // De/en-crypt the opcodes at this address stride.
        let mut a = i;
        while a < nwords && a < UPPER_LIMIT / 2 {
            let offset = a * 2;
            match dir {
                Cps2Direction::Decrypt => {
                    let word = u16::from_le_bytes([rom[offset], rom[offset + 1]]);
                    let word = feistel(
                        word,
                        &FN2_GROUP_A,
                        &FN2_GROUP_B,
                        &sboxes2[0],
                        &sboxes2[1],
                        &sboxes2[2],
                        &sboxes2[3],
                        key2[0],
                        key2[1],
                        key2[2],
                        key2[3],
                    );
                    dec[offset..offset + 2].copy_from_slice(&word.to_be_bytes());
                }
                Cps2Direction::Encrypt => {
                    let word = u16::from_be_bytes([rom[offset], rom[offset + 1]]);
                    let word = feistel(
                        word,
                        &FN2_GROUP_A,
                        &FN2_GROUP_B,
                        &sboxes2[3],
                        &sboxes2[2],
                        &sboxes2[1],
                        &sboxes2[0],
                        key2[3],
                        key2[2],
                        key2[1],
                        key2[0],
                    );
                    dec[offset..offset + 2].copy_from_slice(&word.to_le_bytes());
                }
            }
            a += SEED_COUNT;
        }
        // Copy the unencrypted part (past the upper limit), with
        // bytes swapped (BE read, LE write).
        while a < nwords {
            let offset = a * 2;
            dec[offset] = rom[offset + 1];
            dec[offset + 1] = rom[offset];
            a += SEED_COUNT;
        }
    }
    dec
}

/// CPS2 cipher state: a 64-bit master key, from the plugin's
/// `set_key` (8-byte big-endian key, or the 20-byte bit-permuted
/// form used by some MAME key dumps).
pub struct Cps2 {
    key: [u32; 2],
}

impl Cps2 {
    /// Accept an 8-byte key (two big-endian u32s) or a 20-byte
    /// bit-permuted key; anything else is rejected, like the
    /// reference's `set_key` returning false.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() == 8 {
            Ok(Self {
                key: [
                    u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
                    u32::from_be_bytes([key[4], key[5], key[6], key[7]]),
                ],
            })
        } else if key.len() == 20 {
            let mut decoded = [0u16; 10];
            for b in 0..10 * 16 {
                let bit_idx = (317 - b) % 160;
                if (key[bit_idx / 8] >> ((bit_idx ^ 7) % 8)) & 1 == 1 {
                    decoded[b / 16] |= 0x8000 >> (b % 16);
                }
            }
            Ok(Self {
                key: [
                    ((decoded[0] as u32) << 16) | decoded[1] as u32,
                    ((decoded[2] as u32) << 16) | decoded[3] as u32,
                ],
            })
        } else {
            Err(CryptoError::BadKeyLength(key.len()))
        }
    }

    /// Encrypt `data` (the reference's `R_MUTA_OP_ENCRYPT` direction).
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        cps2_crypt(Cps2Direction::Encrypt, data, &self.key)
    }

    /// Decrypt `data` (the reference's `R_MUTA_OP_DECRYPT` direction).
    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        cps2_crypt(Cps2Direction::Decrypt, data, &self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference vectors, probed live against `rahash2 -E/-D cps2`:
    // `rahash2 -E cps2 -S 0011223344556677 -X` on the 32 ASCII bytes
    // "0123456789abcdef0123456789abcdef" gives the ciphertext below,
    // and `-D` on it gives the plaintext back.
    const KEY: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
    const PLAINTEXT: &[u8] = b"0123456789abcdef0123456789abcdef";
    const CIPHERTEXT: [u8; 32] = [
        0x68, 0xfe, 0x4c, 0x56, 0x32, 0x9a, 0xc6, 0x7f, 0xb4, 0x4a, 0x41, 0xbd, 0x02, 0x01, 0x2c,
        0x51, 0xa5, 0xe9, 0x8f, 0x23, 0x27, 0x80, 0x7e, 0xd1, 0x4f, 0xac, 0xd4, 0x7f, 0xdc, 0x3e,
        0xa5, 0x6f,
    ];

    #[test]
    fn encrypt_matches_reference() {
        let cps2 = Cps2::new(&KEY).unwrap();
        assert_eq!(cps2.encrypt(PLAINTEXT), CIPHERTEXT);
    }

    #[test]
    fn decrypt_matches_reference() {
        let cps2 = Cps2::new(&KEY).unwrap();
        assert_eq!(cps2.decrypt(&CIPHERTEXT), PLAINTEXT);
    }

    #[test]
    fn roundtrip_and_odd_and_empty() {
        let cps2 = Cps2::new(&KEY).unwrap();
        let data: Vec<u8> = (0..256).map(|i| i as u8).collect();
        assert_eq!(cps2.decrypt(&cps2.encrypt(&data)), data);
        // Odd trailing byte: the reference outputs 0x00 there.
        assert_eq!(cps2.encrypt(b"ABCDE"), [0xf6, 0x44, 0x80, 0xd7, 0x00]);
        assert_eq!(cps2.encrypt(b""), b"");
        assert_eq!(cps2.decrypt(b""), b"");
    }

    #[test]
    fn twenty_byte_key_matches_reference() {
        // `rahash2 -E cps2 -S 00112233445566778899aabbccddeeff00112233`
        // on the same 32-byte plaintext.
        let key = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x11, 0x22, 0x33,
        ];
        let cps2 = Cps2::new(&key).unwrap();
        assert_eq!(
            cps2.encrypt(PLAINTEXT),
            [
                0x68, 0xdb, 0x01, 0xd1, 0x02, 0xb1, 0x53, 0xdb, 0xd1, 0xa3, 0xa3, 0xfc, 0x97, 0x9b,
                0x37, 0x5b, 0xa0, 0x9e, 0x91, 0x37, 0xb8, 0x8c, 0xc8, 0xfa, 0x81, 0x80, 0x1f, 0xfd,
                0x82, 0x83, 0x88, 0xc4,
            ]
        );
        assert!(Cps2::new(&[0u8; 4]).is_err());
        assert!(Cps2::new(&[0u8; 7]).is_err());
        assert!(Cps2::new(&[0u8; 9]).is_err());
    }
}

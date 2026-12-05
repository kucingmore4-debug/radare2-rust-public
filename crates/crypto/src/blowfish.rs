//! Blowfish block cipher in ECB mode, mirroring
//! `libr/muta/p/muta_blowfish.c`.
//!
//! The key schedule (P-array and four S-boxes) is the standard
//! Blowfish one; the reference keeps the tables in the plugin
//! source, this implementation uses the `blowfish` crate (big
//! endian word order, as the reference's `r_read_be32` reads).
//! Encryption and decryption work block by block over 8-byte
//! blocks with no padding: the reference logs
//! "Invalid input length %d. Expected length is multiple of 8
//! bytes" and emits zeroes when the input is not a multiple of 8
//! (the CLI replicates that; here it is an error).

use blowfish::Blowfish as BlowfishImpl;
use blowfish::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use byteorder::BE;

use crate::CryptoError;

/// Blowfish (ECB, 8-byte blocks).
pub struct Blowfish {
    inner: BlowfishImpl<BE>,
}

impl Blowfish {
    /// Key of 1..=56 bytes; anything else is rejected, like the
    /// reference's `blowfish_init` (`keylen > 56` fails).
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if key.is_empty() || key.len() > 56 {
            return Err(CryptoError::BadKeyLength(key.len()));
        }
        let inner = BlowfishImpl::<BE>::new_from_slice(key)
            .map_err(|_| CryptoError::BadKeyLength(key.len()))?;
        Ok(Self { inner })
    }

    /// Encrypt `data`, which must be a multiple of 8 bytes.
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !data.len().is_multiple_of(8) {
            return Err(CryptoError::BadLength(data.len()));
        }
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.as_chunks::<8>().0 {
            let mut block = GenericArray::clone_from_slice(chunk);
            self.inner.encrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        Ok(out)
    }

    /// Decrypt `data`, which must be a multiple of 8 bytes.
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if !data.len().is_multiple_of(8) {
            return Err(CryptoError::BadLength(data.len()));
        }
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.as_chunks::<8>().0 {
            let mut block = GenericArray::clone_from_slice(chunk);
            self.inner.decrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blowfish_roundtrip_matches_reference() {
        // Reference: `rahash2 -E blowfish -S s:secretkey` on
        // "12345678" gives 51ec4fef729b2c08.
        let bf = Blowfish::new(b"secretkey").unwrap();
        let ct = bf.encrypt(b"12345678").unwrap();
        assert_eq!(ct, [0x51, 0xec, 0x4f, 0xef, 0x72, 0x9b, 0x2c, 0x08]);
        assert_eq!(bf.decrypt(&ct).unwrap(), b"12345678");
        assert!(bf.encrypt(b"1234567").is_err());
        assert!(bf.decrypt(b"1234567").is_err());
        assert!(Blowfish::new(&[b'k'; 57]).is_err());
        assert!(Blowfish::new(b"").is_err());
    }
}

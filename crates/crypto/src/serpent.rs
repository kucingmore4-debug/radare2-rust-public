//! Serpent block cipher in ECB mode, mirroring
//! `libr/muta/p/muta_serpent.c`.
//!
//! The reference's plugin pads the input with zero bytes up to a
//! multiple of the 16-byte block size (no dummy block when already
//! aligned), in both directions, and accepts keys of 16, 24 or 32
//! bytes only. The `serpent` crate (0.2, old `block-cipher` API)
//! implements the same key schedule, including the key-size
//! padding for 192/256-bit keys.

use serpent::Serpent as SerpentImpl;
use serpent::block_cipher::{BlockCipher, NewBlockCipher, generic_array::GenericArray};

use crate::CryptoError;

/// Serpent (ECB, 16-byte blocks, zero padding).
pub struct Serpent {
    inner: SerpentImpl,
}

impl Serpent {
    /// Key of 16, 24 or 32 bytes; anything else is an invalid key,
    /// like the reference's `serpent_set_key`.
    pub fn new(key: &[u8]) -> Result<Self, CryptoError> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(CryptoError::BadKeyLength(key.len()));
        }
        let inner =
            SerpentImpl::new_varkey(key).map_err(|_| CryptoError::BadKeyLength(key.len()))?;
        Ok(Self { inner })
    }

    /// Encrypt, zero-padding the input up to a multiple of 16.
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        self.crypt(data, true)
    }

    /// Decrypt; the input is zero-padded the same way first, and
    /// the padding is *not* stripped from the output (like the
    /// reference, which appends the padded size).
    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        self.crypt(data, false)
    }

    fn crypt(&self, data: &[u8], encrypt: bool) -> Vec<u8> {
        let diff = (16 - (data.len() % 16)) % 16;
        let size = data.len() + diff;
        let mut padded = Vec::with_capacity(size);
        padded.extend_from_slice(data);
        padded.resize(size, 0);
        let mut out = Vec::with_capacity(size);
        for chunk in padded.as_chunks::<16>().0 {
            let mut block = GenericArray::clone_from_slice(chunk);
            if encrypt {
                self.inner.encrypt_block(&mut block);
            } else {
                self.inner.decrypt_block(&mut block);
            }
            out.extend_from_slice(&block);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serpent_roundtrip_matches_reference() {
        // Reference: `rahash2 -E serpent-ecb -S
        // s:0123456789abcdef0123456789abcdef` on "hello world 1234"
        // gives a7c49ad6ca289853504bd61583532503; "hello" (5 bytes)
        // gives 25185cbbe6a59ccd4e02e9592375ee0a.
        let key = b"0123456789abcdef0123456789abcdef";
        let s = Serpent::new(key).unwrap();
        let ct = s.encrypt(b"hello world 1234");
        assert_eq!(
            ct,
            [
                0xa7, 0xc4, 0x9a, 0xd6, 0xca, 0x28, 0x98, 0x53, 0x50, 0x4b, 0xd6, 0x15, 0x83, 0x53,
                0x25, 0x03
            ]
        );
        assert_eq!(s.decrypt(&ct), b"hello world 1234");
        assert_eq!(
            s.encrypt(b"hello"),
            [
                0x25, 0x18, 0x5c, 0xbb, 0xe6, 0xa5, 0x9c, 0xcd, 0x4e, 0x02, 0xe9, 0x59, 0x23, 0x75,
                0xee, 0x0a
            ]
        );
        assert!(Serpent::new(b"shortkey").is_err());
        assert!(Serpent::new(&[b'k'; 16]).is_ok());
        assert!(Serpent::new(&[b'k'; 24]).is_ok());
    }
}

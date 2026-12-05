//! Ed25519 signing (RFC 8032), mirroring
//! `libr/muta/p/muta_ed25519.c`.
//!
//! The reference signs in the encrypt direction and refuses the
//! decrypt direction. The key is a 32-byte seed (expanded with
//! SHA-512, clamped, like `r_muta_ed25519_keypair`) or a 64-byte
//! expanded private key (scalar + prefix, clamped in place);
//! anything else is an invalid key.

use ed25519_dalek::Signer;
use ed25519_dalek::SigningKey;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
// ed25519-dalek 3's hazmat::raw_sign needs a digest-0.11 hasher.
use sha2_011::Sha512 as Sha512_011;

use crate::CryptoError;

/// Sign `msg`, returning the 64-byte signature.
///
/// * 32-byte key: the seed; the keypair is derived from it.
/// * 64-byte key: the expanded private key (scalar + prefix).
pub fn ed25519_sign(key: &[u8], msg: &[u8]) -> Result<[u8; 64], CryptoError> {
    match key.len() {
        32 => {
            let seed: &[u8; 32] = key.try_into().unwrap();
            let sk = SigningKey::from_bytes(seed);
            Ok(sk.sign(msg).to_bytes())
        }
        64 => {
            let bytes: &[u8; 64] = key.try_into().unwrap();
            let esk = ExpandedSecretKey::from_bytes(bytes);
            let vk = VerifyingKey::from(&esk);
            Ok(raw_sign::<Sha512_011>(&esk, msg, &vk).to_bytes())
        }
        n => Err(CryptoError::BadKeyLength(n)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha512;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn ed25519_sign_matches_reference() {
        // Reference: `rahash2 -E ed25519 -S
        // 9d61b19deffebc3a642d3c8b0b6b0e5b0f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8`
        // on empty input and on "hello".
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfe, 0xbc, 0x3a, 0x64, 0x2d, 0x3c, 0x8b, 0x0b, 0x6b,
            0x0e, 0x5b, 0x0f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f, 0x8f,
            0x8f, 0x8f, 0x8f, 0x8f,
        ];
        assert_eq!(
            hex(&ed25519_sign(&seed, b"").unwrap()),
            "7c7852fefd4159502011636471513ac82f5099da3465c01802d61073436e1d2894d\
             fb657c54fb19a1dabc1523e33b3aed41d286589b27ceb09ae2cc47f831801"
        );
        assert_eq!(
            hex(&ed25519_sign(&seed, b"hello").unwrap()),
            "6538b5cc18e9f3d8a4b69748e30a497aa553a0ea18718bf0623c4369f163c730f\
             4cbd23d23c4ca6fb7b5e2718ba9485283dc44ba1887e4f0f63deb5deed96804"
        );
        assert!(ed25519_sign(b"short", b"hello").is_err());
        // 64-byte expanded key (seed + public key is NOT this: the
        // reference expects scalar + prefix). The seed's expansion
        // is SHA-512(seed); sign with it and compare with the seed
        // path.
        let mut expanded = [0u8; 64];
        {
            use sha2::Digest;
            let digest = Sha512::digest(seed);
            expanded.copy_from_slice(&digest);
        }
        assert_eq!(
            ed25519_sign(&expanded, b"hello").unwrap(),
            ed25519_sign(&seed, b"hello").unwrap()
        );
    }
}

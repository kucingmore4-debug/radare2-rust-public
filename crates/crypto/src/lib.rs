//! Symmetric ciphers, codecs and entropy.

pub mod aes;
pub mod blowfish;
pub mod charset;
pub mod charset_tables;
pub mod codec;
pub mod cps2;
pub mod cps2_tables;
pub mod des;
pub mod ed25519;
pub mod entropy;
pub mod rc4;
pub mod serpent;
pub mod sm4;

pub use aes::{Aes, aes_key_unwrap, aes_key_wrap};
pub use blowfish::Blowfish;
pub use charset::{
    CHARSET_LIST_NAMES, CHARSET_NAMES, charset_crypt, charset_decode, charset_encode,
    charset_encode_strict, is_charset_name, is_charset_plugin,
};
pub use codec::{
    base64_decode, base64_decode_url, base64_encode, base64_encode_url, base91_decode,
    base91_encode, bech32_decode, bech32_encode, hex_decode, hex_encode, null_transform,
    punycode_decode, punycode_encode, rol, ror, rot_n, rot13,
};
pub use cps2::Cps2;
pub use des::{Des, TripleDes};
pub use ed25519::ed25519_sign;
pub use entropy::{
    chi_squared_uniform, histogram, looks_packed_or_encrypted, printable_ratio, shannon_entropy,
};
pub use rc4::{Rc4, rc4, xor_repeating, xor_single, xor_single_score};
pub use serpent::Serpent;
pub use sm4::Sm4;

/// Errors from cipher/codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    BadKeyLength(usize),
    BadLength(usize),
    BadPadding,
    BadEncoding(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadKeyLength(n) => write!(f, "bad key length: {n}"),
            Self::BadLength(n) => write!(f, "bad data length: {n}"),
            Self::BadPadding => write!(f, "bad padding"),
            Self::BadEncoding(m) => write!(f, "bad encoding: {m}"),
        }
    }
}

impl std::error::Error for CryptoError {}

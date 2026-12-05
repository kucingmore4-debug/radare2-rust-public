//! Hashing: md5, sha1, sha256, sha512, crc32, crc16, adler32, xxhash64, entropy.

pub mod crc;
pub mod entropy;
pub mod error;
pub mod fletcher;
pub mod hash;
pub mod md4;
pub mod simple;
pub mod sip;
pub mod ssdeep;
pub mod strhash;
pub mod xxhash;

pub use crc::{adler32, crc16_ccitt, crc16_modbus, crc32};
pub use entropy::entropy;
pub use error::{Error, Result};
pub use fletcher::{fletcher8, fletcher16, fletcher32, fletcher64};
pub use hash::{HashKind, StreamingHash, hash_bytes, hash_hex, hash_string, new_hasher};
pub use md4::md4;
pub use simple::{add_sum, elf_hash, hamdist, luhn, mod255, parity, pcprint, xorpair};
pub use sip::{SipHash, siphash};
pub use ssdeep::ssdeep;
pub use strhash::{str_hash, str_hash64};
pub use xxhash::xxhash64;

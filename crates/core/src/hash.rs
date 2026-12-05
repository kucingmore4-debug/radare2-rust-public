use r2hash::{HashKind, hash_string};

use crate::error::{Error, Result};

pub const ALGORITHMS: &[&str] = &[
    "md5",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "crc32",
    "adler32",
    "xxhash64",
    "md4",
    "fletcher8",
    "fletcher16",
    "fletcher32",
    "fletcher64",
    "xorpair",
    "parity",
    "hamdist",
    "pcprint",
    "mod255",
    "luhn",
    "elf",
    "sip",
    "strhash",
    "ssdeep",
    "add",
];

/// Hash `data` with a named algorithm.
pub fn hash(algo: &str, data: &[u8]) -> Result<String> {
    let kind = HashKind::from_name(algo).map_err(|_| Error::UnknownHash(algo.into()))?;
    Ok(hash_string(kind, data))
}

/// Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    r2hash::adler32(data)
}

/// Shannon entropy in bits per byte.
pub fn entropy(data: &[u8]) -> f64 {
    r2hash::entropy(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_hashes() {
        assert_eq!(
            hash("md5", b"").unwrap(),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hash("sha1", b"abc").unwrap(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash("sha256", b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(hash("crc32", b"123456789").unwrap(), "cbf43926");
        assert_eq!(hash("adler32", b"Wikipedia").unwrap(), "9803e611");
        assert!(hash("nope", b"x").is_err());
        assert!((entropy(b"aaaa") - 0.0).abs() < 1e-9);
        assert!((entropy(&[0u8, 1]) - 1.0).abs() < 1e-9);
    }
}

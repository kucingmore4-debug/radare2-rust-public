use std::io::Read;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::error::{Error, Result};
use crate::fletcher;
use crate::md4;
use crate::simple;
use crate::sip::SipHash;
use crate::ssdeep::ssdeep;
use crate::strhash;
use crate::xxhash::xxhash64;

/// Streaming hash interface shared by every algorithm.
pub trait StreamingHash: Send {
    fn update(&mut self, data: &[u8]);
    fn finish_bytes(&self) -> Vec<u8>;
    fn reset(&mut self);

    fn finish_hex(&self) -> String {
        r2util::hex::encode(&self.finish_bytes())
    }

    /// Display form: hex for digest hashes, the raw fuzzy-hash
    /// string for ssdeep.
    fn finish_text(&self) -> String {
        self.finish_hex()
    }
}

/// Digest-crate wrapper (md5, sha1, sha256, sha512).
struct DigestHash<D: Digest + Clone> {
    inner: D,
}

impl<D: Digest + Clone + Send> StreamingHash for DigestHash<D> {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        self.inner.clone().finalize().to_vec()
    }

    fn reset(&mut self) {
        self.inner = D::new();
    }
}

struct Crc32Hash {
    state: crc32fast::Hasher,
}

impl StreamingHash for Crc32Hash {
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        self.state.clone().finalize().to_be_bytes().to_vec()
    }

    fn reset(&mut self) {
        self.state = crc32fast::Hasher::new();
    }
}

struct Adler32Hash {
    a: u32,
    b: u32,
}

impl StreamingHash for Adler32Hash {
    fn update(&mut self, data: &[u8]) {
        const MOD: u32 = 65521;
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                self.a += byte as u32;
                self.b += self.a;
            }
            self.a %= MOD;
            self.b %= MOD;
        }
    }

    fn finish_bytes(&self) -> Vec<u8> {
        ((self.b << 16) | self.a).to_le_bytes().to_vec()
    }

    fn reset(&mut self) {
        self.a = 1;
        self.b = 0;
    }
}

struct XxHash64 {
    state: Vec<u8>,
    seed: u64,
}

impl StreamingHash for XxHash64 {
    fn update(&mut self, data: &[u8]) {
        self.state.extend_from_slice(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        xxhash64(&self.state, self.seed).to_be_bytes().to_vec()
    }

    fn reset(&mut self) {
        self.state.clear();
    }
}

struct SipHashWrap {
    state: SipHash,
}

impl StreamingHash for SipHashWrap {
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        self.state.finish().to_le_bytes().to_vec()
    }

    fn reset(&mut self) {
        self.state = SipHash::new();
    }
}

struct SsdeepHash {
    state: Vec<u8>,
}

impl StreamingHash for SsdeepHash {
    fn update(&mut self, data: &[u8]) {
        self.state.extend_from_slice(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        ssdeep(&self.state).into_bytes()
    }

    fn finish_text(&self) -> String {
        ssdeep(&self.state)
    }

    fn reset(&mut self) {
        self.state.clear();
    }
}

/// One-shot hash over a buffered input, for algorithms with no
/// incremental state in this crate (MD4, Fletcher, simple hashes).
struct BufferedHash {
    state: Vec<u8>,
    compute: fn(&[u8]) -> Vec<u8>,
}

impl StreamingHash for BufferedHash {
    fn update(&mut self, data: &[u8]) {
        self.state.extend_from_slice(data);
    }

    fn finish_bytes(&self) -> Vec<u8> {
        (self.compute)(&self.state)
    }

    fn reset(&mut self) {
        self.state.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashKind {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
    Crc32,
    Adler32,
    XxHash64,
    Md4,
    Fletcher8,
    Fletcher16,
    Fletcher32,
    Fletcher64,
    XorPair,
    Parity,
    HamDist,
    PcPrint,
    Mod255,
    Luhn,
    ElfHash,
    Sip,
    StrHash,
    Ssdeep,
    Add,
}

impl HashKind {
    pub fn name(&self) -> &'static str {
        match self {
            HashKind::Md5 => "md5",
            HashKind::Sha1 => "sha1",
            HashKind::Sha256 => "sha256",
            HashKind::Sha384 => "sha384",
            HashKind::Sha512 => "sha512",
            HashKind::Crc32 => "crc32",
            HashKind::Adler32 => "adler32",
            HashKind::XxHash64 => "xxhash64",
            HashKind::Md4 => "md4",
            HashKind::Fletcher8 => "fletcher8",
            HashKind::Fletcher16 => "fletcher16",
            HashKind::Fletcher32 => "fletcher32",
            HashKind::Fletcher64 => "fletcher64",
            HashKind::XorPair => "xorpair",
            HashKind::Parity => "parity",
            HashKind::HamDist => "hamdist",
            HashKind::PcPrint => "pcprint",
            HashKind::Mod255 => "mod255",
            HashKind::Luhn => "luhn",
            HashKind::ElfHash => "elf",
            HashKind::Sip => "sip",
            HashKind::StrHash => "strhash",
            HashKind::Ssdeep => "ssdeep",
            HashKind::Add => "add",
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "md5" => Ok(HashKind::Md5),
            "sha1" => Ok(HashKind::Sha1),
            "sha256" => Ok(HashKind::Sha256),
            "sha384" => Ok(HashKind::Sha384),
            "sha512" => Ok(HashKind::Sha512),
            "crc32" => Ok(HashKind::Crc32),
            "adler32" => Ok(HashKind::Adler32),
            "xxhash64" | "xxh64" => Ok(HashKind::XxHash64),
            "md4" => Ok(HashKind::Md4),
            "fletcher8" => Ok(HashKind::Fletcher8),
            "fletcher16" => Ok(HashKind::Fletcher16),
            "fletcher32" => Ok(HashKind::Fletcher32),
            "fletcher64" => Ok(HashKind::Fletcher64),
            "xorpair" => Ok(HashKind::XorPair),
            "parity" => Ok(HashKind::Parity),
            "hamdist" => Ok(HashKind::HamDist),
            "pcprint" => Ok(HashKind::PcPrint),
            "mod255" => Ok(HashKind::Mod255),
            "luhn" => Ok(HashKind::Luhn),
            "elf" => Ok(HashKind::ElfHash),
            "sip" => Ok(HashKind::Sip),
            "strhash" => Ok(HashKind::StrHash),
            "ssdeep" => Ok(HashKind::Ssdeep),
            "add" => Ok(HashKind::Add),
            other => Err(Error::UnknownAlgorithm(other.to_string())),
        }
    }

    /// Digest length in bytes.
    pub fn digest_len(&self) -> usize {
        match self {
            HashKind::Md5 => 16,
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
            HashKind::Sha384 => 48,
            HashKind::Sha512 => 64,
            HashKind::Crc32 | HashKind::Adler32 => 4,
            HashKind::XxHash64 => 8,
            HashKind::Md4 => 16,
            HashKind::Fletcher8
            | HashKind::Parity
            | HashKind::HamDist
            | HashKind::PcPrint
            | HashKind::Mod255
            | HashKind::Luhn => 1,
            HashKind::Fletcher16 | HashKind::XorPair => 2,
            HashKind::Fletcher32 | HashKind::ElfHash | HashKind::StrHash | HashKind::Add => 4,
            HashKind::Fletcher64 => 8,
            HashKind::Sip => 8,
            // Variable-length `blocksize:hash1:hash2` text.
            HashKind::Ssdeep => 0,
        }
    }
}

pub fn new_hasher(kind: HashKind) -> Box<dyn StreamingHash> {
    match kind {
        HashKind::Md5 => Box::new(DigestHash { inner: Md5::new() }),
        HashKind::Sha1 => Box::new(DigestHash { inner: Sha1::new() }),
        HashKind::Sha256 => Box::new(DigestHash {
            inner: Sha256::new(),
        }),
        HashKind::Sha384 => Box::new(DigestHash {
            inner: Sha384::new(),
        }),
        HashKind::Sha512 => Box::new(DigestHash {
            inner: Sha512::new(),
        }),
        HashKind::Crc32 => Box::new(Crc32Hash {
            state: crc32fast::Hasher::new(),
        }),
        HashKind::Adler32 => Box::new(Adler32Hash { a: 1, b: 0 }),
        HashKind::XxHash64 => Box::new(XxHash64 {
            state: Vec::new(),
            seed: 0,
        }),
        HashKind::Md4 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| md4::md4(d).to_vec(),
        }),
        HashKind::Fletcher8 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![fletcher::fletcher8(d)],
        }),
        HashKind::Fletcher16 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| fletcher::fletcher16(d).to_vec(),
        }),
        HashKind::Fletcher32 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| fletcher::fletcher32(d).to_vec(),
        }),
        HashKind::Fletcher64 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| fletcher::fletcher64(d).to_vec(),
        }),
        HashKind::XorPair => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| simple::xorpair(d).to_le_bytes().to_vec(),
        }),
        HashKind::Parity => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![simple::parity(d)],
        }),
        HashKind::HamDist => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![simple::hamdist(d)],
        }),
        HashKind::PcPrint => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![simple::pcprint(d)],
        }),
        HashKind::Mod255 => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![simple::mod255(d)],
        }),
        HashKind::Luhn => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| vec![simple::luhn(d)],
        }),
        HashKind::ElfHash => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| simple::elf_hash(d).to_le_bytes().to_vec(),
        }),
        HashKind::Sip => Box::new(SipHashWrap {
            state: SipHash::new(),
        }),
        HashKind::StrHash => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| strhash::str_hash(d).to_le_bytes().to_vec(),
        }),
        HashKind::Add => Box::new(BufferedHash {
            state: Vec::new(),
            compute: |d| simple::add_sum(d).to_le_bytes().to_vec(),
        }),
        HashKind::Ssdeep => Box::new(SsdeepHash { state: Vec::new() }),
    }
}

pub fn hash_bytes(kind: HashKind, data: &[u8]) -> Vec<u8> {
    let mut h = new_hasher(kind);
    h.update(data);
    h.finish_bytes()
}

pub fn hash_hex(kind: HashKind, data: &[u8]) -> String {
    let mut h = new_hasher(kind);
    h.update(data);
    h.finish_hex()
}

/// Display form of a hash: hex for digest hashes, the raw fuzzy-hash
/// string for ssdeep.
pub fn hash_string(kind: HashKind, data: &[u8]) -> String {
    let mut h = new_hasher(kind);
    h.update(data);
    h.finish_text()
}

/// Hash a reader in 64 KiB chunks.
pub fn hash_reader(kind: HashKind, mut reader: impl Read) -> Result<Vec<u8>> {
    let mut h = new_hasher(kind);
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digests() {
        assert_eq!(
            hash_hex(HashKind::Md5, b""),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            hash_hex(HashKind::Md5, b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash_hex(HashKind::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash_hex(HashKind::Sha256, b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_hex(HashKind::Sha512, b"abc"),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hash_hex(HashKind::Sha384, b"abc"),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(hash_hex(HashKind::Crc32, b"123456789"), "cbf43926");
        assert_eq!(hash_hex(HashKind::Adler32, b"123456789"), "de011e09");
        assert_eq!(hash_hex(HashKind::XxHash64, b""), "ef46db3751d8e999");
        // Reference `rahash2 -a <algo>` vectors.
        assert_eq!(
            hash_hex(HashKind::Md4, b"abc"),
            "a448017aaf21d8525fc10ae87aa6729d"
        );
        assert_eq!(hash_hex(HashKind::Fletcher8, b"abc"), "27");
        assert_eq!(hash_hex(HashKind::Fletcher16, b"abc"), "274c");
        assert_eq!(hash_hex(HashKind::Fletcher32, b"abc"), "c46225c5");
        assert_eq!(hash_hex(HashKind::Fletcher64, b"hello"), "d7656c6c3fcbd8d8");
        assert_eq!(hash_hex(HashKind::XorPair, b"hello"), "0409");
        assert_eq!(hash_hex(HashKind::Parity, b"hello"), "01");
        assert_eq!(hash_hex(HashKind::HamDist, b"hello"), "04");
        assert_eq!(hash_hex(HashKind::PcPrint, b"hello"), "64");
        assert_eq!(hash_hex(HashKind::Mod255, b"hello"), "16");
        assert_eq!(hash_hex(HashKind::Luhn, b"hello"), "00");
        assert_eq!(hash_hex(HashKind::ElfHash, b"hello"), "2fc36e00");
        // Reference vectors: sip and strhash from a harness calling
        // the reference's own `r_hash_sip` / `r_str_hash` (little-
        // endian digest bytes, as the muta plugins write them);
        // ssdeep from the reference `rahash2 -a ssdeep`.
        assert_eq!(hash_hex(HashKind::Sip, b"abc"), "2ca24e7ad730d6f8");
        assert_eq!(hash_hex(HashKind::Sip, b""), "f1c02a0abb69bbb2");
        assert_eq!(hash_hex(HashKind::StrHash, b"abc"), "c04428dc");
        assert_eq!(hash_hex(HashKind::StrHash, b"hello"), "d247e561");
        assert_eq!(hash_hex(HashKind::StrHash, b""), "00000000");
        assert_eq!(hash_string(HashKind::Ssdeep, b"abc"), "3:uG:uG");
        assert_eq!(hash_string(HashKind::Ssdeep, b"hello"), "3:iKn:p");
        assert_eq!(hash_string(HashKind::Ssdeep, b""), "3::");
    }

    #[test]
    fn streaming_matches_oneshot() {
        for kind in [
            HashKind::Md5,
            HashKind::Sha256,
            HashKind::Crc32,
            HashKind::Adler32,
            HashKind::XxHash64,
        ] {
            let mut h = new_hasher(kind);
            h.update(b"hello ");
            h.update(b"world");
            assert_eq!(h.finish_hex(), hash_hex(kind, b"hello world"));
            h.reset();
            h.update(b"hello world");
            assert_eq!(h.finish_hex(), hash_hex(kind, b"hello world"));
        }
    }

    #[test]
    fn reader_hashing() {
        let data = b"abc".as_slice();
        assert_eq!(
            hash_reader(HashKind::Sha1, data).unwrap(),
            hash_bytes(HashKind::Sha1, b"abc")
        );
        assert!(HashKind::from_name("SHA256").is_ok());
        assert!(HashKind::from_name("nope").is_err());
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failed"))
        }
    }

    #[test]
    fn reader_error_propagates() {
        assert!(hash_reader(HashKind::Sha256, FailingReader).is_err());
        assert!(hash_reader(HashKind::Sha256, &[][..]).is_ok());
    }
}

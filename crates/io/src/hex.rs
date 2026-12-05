//! Intel HEX and Motorola S-record backends (the `ihex` and `srec`
//! IO plugins). Both keep a sparse image filled with 0xff, like the
//! reference, which builds its sparse buffer with `io->Oxff`.
//! Later records overwrite earlier ones; checksums are verified
//! unless `R2_IHEX_IGNCSUM` / `R2_SREC_IGNCSUM` is set, as in the
//! reference.

use std::path::{Path, PathBuf};

use crate::IoBackend;
use crate::backend::SparseBackend;
use crate::error::{Error, Result};

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Two hex digits at byte offset `pos`, or None when out of range or
/// not hex.
fn hex_byte(s: &[u8], pos: usize) -> Option<u8> {
    let hi = hex_val(*s.get(pos)?)?;
    let lo = hex_val(*s.get(pos + 1)?)?;
    Some((hi << 4) | lo)
}

fn is_all_ff(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0xff)
}

/// Whether an ignore-checksum environment variable is set to a
/// truthy value, as `r_sys_getenv_asbool` reads it.
fn ignore_checksum(var: &str) -> bool {
    std::env::var(var)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// A sparse 0xff-filled image with the reference's bounds tracking:
/// `min`/`max` cover written data that is not all 0xff, and only
/// ever grow.
struct SparseImage {
    sparse: SparseBackend,
    min: u64,
    max: u64,
}

impl SparseImage {
    fn new() -> Self {
        Self {
            sparse: SparseBackend::with_fill(0xff),
            min: u64::MAX,
            max: 0,
        }
    }

    fn write(&mut self, at: u64, data: &[u8]) {
        if !data.is_empty() {
            self.note(at, data);
            let _ = self.sparse.write_at(at, data);
        }
    }

    fn note(&mut self, at: u64, data: &[u8]) {
        if !is_all_ff(data) {
            self.min = self.min.min(at);
            self.max = self.max.max(at + data.len() as u64);
        }
    }

    /// Lowest written address with non-0xff data, if any.
    fn min_addr(&self) -> Option<u64> {
        if self.min == u64::MAX {
            None
        } else {
            Some(self.min)
        }
    }

    /// One past the highest written address with non-0xff data.
    fn max_addr(&self) -> Option<u64> {
        if self.max == 0 { None } else { Some(self.max) }
    }
}

/// Intel HEX backend (the `ihex` IO plugin). Reads parse the records
/// into a sparse image; writes update the image and rewrite the whole
/// file as ihex text, as the reference does on every write.
pub struct IhexBackend {
    path: PathBuf,
    image: SparseImage,
}

impl IhexBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path.as_ref())?;
        let mut backend = Self::parse(&text)?;
        backend.path = path.as_ref().to_path_buf();
        Ok(backend)
    }

    pub fn parse(text: &str) -> Result<Self> {
        if !text.starts_with(':') {
            return Err(Error::InvalidInput(
                "ihex file must start with ':'".to_string(),
            ));
        }
        let ignore_cksum = ignore_checksum("R2_IHEX_IGNCSUM");
        let bytes = text.as_bytes();
        let mut image = SparseImage::new();
        let mut base: u64 = 0;
        let mut pos = 0usize;
        while pos < bytes.len() {
            let Some(rel) = bytes[pos..].iter().position(|&b| b == b':') else {
                break;
            };
            let start = pos + rel;
            let rest = &bytes[start + 1..];
            let len = hex_byte(rest, 0).ok_or_else(|| invalid("record length"))? as usize;
            let addr = ((hex_byte(rest, 2).ok_or_else(|| invalid("record address"))? as u16) << 8)
                | hex_byte(rest, 4).ok_or_else(|| invalid("record address"))? as u16;
            let ty = hex_byte(rest, 6).ok_or_else(|| invalid("record type"))?;
            let mut data = Vec::with_capacity(len);
            let mut cksum: u8 = (len as u8)
                .wrapping_add((addr >> 8) as u8)
                .wrapping_add(addr as u8)
                .wrapping_add(ty);
            for i in 0..len {
                let b = hex_byte(rest, 8 + 2 * i).ok_or_else(|| invalid("record data"))?;
                data.push(b);
                cksum = cksum.wrapping_add(b);
            }
            let cks = hex_byte(rest, 8 + 2 * len).ok_or_else(|| invalid("record checksum"))?;
            cksum = cksum.wrapping_add(cks);
            // Empty records carry nothing; some files end with a
            // broken one instead of the EOF record.
            if cksum != 0 && len > 0 && !ignore_cksum {
                return Err(Error::InvalidInput(
                    "ihex record checksum failed".to_string(),
                ));
            }
            match ty {
                0 => image.write(base + addr as u64, &data),
                1 => break,
                2 | 4 => {
                    if len != 2 {
                        return Err(Error::InvalidInput(
                            "ihex extended address record must be 2 bytes".to_string(),
                        ));
                    }
                    base =
                        (((data[0] as u64) << 8) | data[1] as u64) << if ty == 2 { 4 } else { 16 };
                }
                3 | 5 => {}
                _ => {
                    return Err(Error::InvalidInput(format!(
                        "unknown ihex record type {ty:#04x}"
                    )));
                }
            }
            pos = start + 1;
        }
        Ok(Self {
            path: PathBuf::new(),
            image,
        })
    }

    /// Lowest written address with non-0xff data, if any.
    pub fn min_addr(&self) -> Option<u64> {
        self.image.min_addr()
    }

    /// One past the highest written address with non-0xff data.
    pub fn max_addr(&self) -> Option<u64> {
        self.image.max_addr()
    }

    /// The current image as ihex text: 16-byte data records, an `04`
    /// record when the upper address changes, and the EOF record.
    pub fn dump(&self) -> String {
        let mut out = String::new();
        let mut upper: u64 = 0;
        for (&from, chunk) in self.image.sparse.chunks() {
            let mut off = 0usize;
            while off < chunk.len() {
                let at = from + off as u64;
                if at >> 16 != upper {
                    upper = at >> 16;
                    record(&mut out, 4, 0, &[(upper >> 8) as u8, upper as u8]);
                }
                let n = 16usize
                    .min(chunk.len() - off)
                    .min(0x10000 - (at & 0xffff) as usize);
                record(&mut out, 0, (at & 0xffff) as u16, &chunk[off..off + n]);
                off += n;
            }
        }
        out.push_str(":00000001FF\n");
        out
    }

    fn write_file(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::write(&self.path, self.dump())?;
        Ok(())
    }
}

fn invalid(what: &str) -> Error {
    Error::InvalidInput(format!("invalid ihex {what}"))
}

/// One `:LLAAAATT<data>CC` record, uppercase hex, `\n`-terminated.
fn record(out: &mut String, ty: u8, addr: u16, data: &[u8]) {
    use std::fmt::Write as _;
    let mut cksum = (data.len() as u8)
        .wrapping_add((addr >> 8) as u8)
        .wrapping_add(addr as u8)
        .wrapping_add(ty);
    let _ = write!(out, ":{:02X}{:04X}{:02X}", data.len(), addr, ty);
    for &b in data {
        cksum = cksum.wrapping_add(b);
        let _ = write!(out, "{b:02X}");
    }
    let _ = writeln!(out, "{:02X}", (0u8).wrapping_sub(cksum));
}

impl IoBackend for IhexBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.image.sparse.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let n = self.image.sparse.write_at(offset, data)?;
        self.image.note(offset, &data[..n]);
        self.write_file()?;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.image.sparse.size()
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn flush(&mut self) -> Result<()> {
        self.write_file()
    }
}

/// Motorola S-record backend (the `srec` IO plugin). Read-only: the
/// reference has no `__write` for it.
pub struct SrecBackend {
    image: SparseImage,
}

impl SrecBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path.as_ref())?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let ignore_cksum = ignore_checksum("R2_SREC_IGNCSUM");
        let mut image = SparseImage::new();
        for line in text.lines() {
            let line = line.trim_start();
            if line.is_empty() {
                continue;
            }
            let b = line.as_bytes();
            if b.len() < 2 || b[0] != b'S' {
                return Err(Error::InvalidInput(format!(
                    "invalid srec record: {line:.80}"
                )));
            }
            let ty = b[1] as char;
            let addr_len = match ty {
                '0' | '1' | '5' | '9' => 2,
                '2' | '6' | '8' => 3,
                '3' | '7' => 4,
                _ => {
                    return Err(Error::InvalidInput(format!(
                        "unknown srec record type '{ty}'"
                    )));
                }
            };
            let count = hex_byte(b, 2)
                .ok_or_else(|| Error::InvalidInput("invalid srec count".to_string()))?
                as usize;
            let mut pos = 4;
            let mut addr: u64 = 0;
            let mut cksum: u8 = count as u8;
            for _ in 0..addr_len {
                let byte = hex_byte(b, pos)
                    .ok_or_else(|| Error::InvalidInput("invalid srec address".to_string()))?;
                addr = (addr << 8) | byte as u64;
                cksum = cksum.wrapping_add(byte);
                pos += 2;
            }
            let data_len = count as i64 - addr_len as i64 - 1;
            if !(0..=255).contains(&data_len) {
                return Err(Error::InvalidInput("invalid srec data length".to_string()));
            }
            let data_len = data_len as usize;
            let mut data = Vec::with_capacity(data_len);
            for _ in 0..data_len {
                let byte = hex_byte(b, pos)
                    .ok_or_else(|| Error::InvalidInput("invalid srec data".to_string()))?;
                data.push(byte);
                cksum = cksum.wrapping_add(byte);
                pos += 2;
            }
            let cks = hex_byte(b, pos)
                .ok_or_else(|| Error::InvalidInput("invalid srec checksum".to_string()))?;
            cksum = cksum.wrapping_add(cks);
            if cksum != 0xff && !ignore_cksum {
                return Err(Error::InvalidInput(format!(
                    "srec checksum failed: got {cks:02X}"
                )));
            }
            if matches!(ty, '1' | '2' | '3') && data_len > 0 {
                image.write(addr, &data);
            }
        }
        Ok(Self { image })
    }

    /// Lowest written address with non-0xff data, if any.
    pub fn min_addr(&self) -> Option<u64> {
        self.image.min_addr()
    }

    /// One past the highest written address with non-0xff data.
    pub fn max_addr(&self) -> Option<u64> {
        self.image.max_addr()
    }
}

impl IoBackend for SrecBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.image.sparse.read_at(offset, buf)
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<usize> {
        Err(Error::NotWritable)
    }

    fn size(&self) -> u64 {
        self.image.sparse.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::IoBackend;

    const IHEX: &str = concat!(
        ":10010000214601360121470136007EFE09D2190140\n",
        ":020000040003F7\n",
        ":100000000102030405060708090A0B0C0D0E0F1068\n",
        ":00000001FF\n",
    );

    const SREC: &str = concat!(
        "S0030000FC\n",
        "S1071000AABBCCDDDA\n",
        "S20712345601020356\n",
        "S308DEADBEEFFF007F41\n",
        "S5030003F9\n",
        "S9030000FC\n",
    );

    fn read(b: &impl IoBackend, at: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let n = b.read_at(at, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn ihex_parses_records_and_ela() {
        let b = IhexBackend::parse(IHEX).unwrap();
        assert_eq!(
            read(&b, 0x100, 16),
            [
                0x21, 0x46, 0x01, 0x36, 0x01, 0x21, 0x47, 0x01, 0x36, 0x00, 0x7e, 0xfe, 0x09, 0xd2,
                0x19, 0x01
            ]
        );
        assert_eq!(read(&b, 0x30000, 16), (1..=16).collect::<Vec<u8>>());
        // Gaps read as 0xff, and reads past the image are short.
        assert_eq!(read(&b, 0x110, 4), [0xff; 4]);
        assert_eq!(read(&b, 0x30010, 4), Vec::<u8>::new());
        assert_eq!(b.min_addr(), Some(0x100));
        assert_eq!(b.max_addr(), Some(0x30010));
        assert_eq!(b.size(), 0x30010);
        // The fixture is already in canonical form, so it dumps back
        // to itself byte for byte.
        assert_eq!(b.dump(), IHEX);
    }

    #[test]
    fn ihex_later_records_overwrite() {
        let text = concat!(
            ":04000000DEADBEEFC4\n",
            ":02000000BEEF51\n",
            ":00000001FF\n",
        );
        let b = IhexBackend::parse(text).unwrap();
        // The second record overwrites the first two bytes.
        assert_eq!(read(&b, 0, 4), [0xbe, 0xef, 0xbe, 0xef]);
        assert_eq!(read(&b, 2, 2), [0xbe, 0xef]);
    }

    #[test]
    fn ihex_all_ff_data_does_not_extend_bounds() {
        let b = IhexBackend::parse(":04FF0000FFFFFFFF01\n:00000001FF\n").unwrap();
        assert_eq!(b.min_addr(), None);
        assert_eq!(b.max_addr(), None);
        // ...but the bytes are still stored and read back.
        assert_eq!(read(&b, 0xFF00, 4), [0xff; 4]);
    }

    #[test]
    fn ihex_rejects_bad_input() {
        // Bad checksum (last byte changed 40 -> 41).
        assert!(IhexBackend::parse(":10010000214601360121470136007EFE09D2190141\n").is_err());
        // Unknown record type 6.
        assert!(IhexBackend::parse(":00000006FA\n").is_err());
        // First char is not ':'.
        assert!(IhexBackend::parse("10010000214601360121470136007EFE09D2190140\n").is_err());
        // Extended address record with the wrong length.
        assert!(IhexBackend::parse(":0100000400F9\n").is_err());
        // Truncated record.
        assert!(IhexBackend::parse(":10010000214601\n").is_err());
    }

    #[test]
    fn ihex_dump_splits_at_64k() {
        let mut b = IhexBackend::parse(":00000001FF\n").unwrap();
        let data: Vec<u8> = (0..32).collect();
        b.write_at(0xfff0, &data).unwrap();
        assert_eq!(
            b.dump(),
            concat!(
                ":10FFF000000102030405060708090A0B0C0D0E0F89\n",
                ":020000040001F9\n",
                ":10000000101112131415161718191A1B1C1D1E1F78\n",
                ":00000001FF\n",
            )
        );
    }

    #[test]
    fn ihex_write_rewrites_the_file() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch-parity");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r2io_test_ihex.hex");
        std::fs::write(&path, IHEX).unwrap();
        let mut b = IhexBackend::open(&path).unwrap();
        b.write_at(0x100, &[0x99]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(":10010000994601360121470136007EFE09D21901"));
        // Re-opening the rewritten file reads the new byte back.
        let b = IhexBackend::open(&path).unwrap();
        assert_eq!(read(&b, 0x100, 1), [0x99]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn srec_parses_all_record_types() {
        let b = SrecBackend::parse(SREC).unwrap();
        assert_eq!(read(&b, 0x1000, 4), [0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(read(&b, 0x123456, 3), [0x01, 0x02, 0x03]);
        assert_eq!(read(&b, 0xdeadbeef, 3), [0xff, 0x00, 0x7f]);
        assert_eq!(read(&b, 0x1004, 4), [0xff; 4]);
        assert_eq!(b.min_addr(), Some(0x1000));
        assert_eq!(b.max_addr(), Some(0xdeadbef2));
        assert_eq!(b.size(), 0xdeadbef2);
        // Read-only, like the reference.
        assert!(!b.is_writable());
    }

    #[test]
    fn srec_write_is_rejected() {
        let mut b = SrecBackend::parse(SREC).unwrap();
        assert!(b.write_at(0x1000, &[0]).is_err());
    }

    #[test]
    fn srec_tolerates_blank_lines_and_crlf() {
        let text = "\r\n  \nS1071000AABBCCDDDA\r\n\r\nS9030000FC\r\n";
        let b = SrecBackend::parse(text).unwrap();
        assert_eq!(read(&b, 0x1000, 4), [0xaa, 0xbb, 0xcc, 0xdd]);
    }

    #[test]
    fn srec_rejects_bad_input() {
        // Bad checksum.
        assert!(SrecBackend::parse("S1071000AABBCCDDDB\n").is_err());
        // Unknown type S4.
        assert!(SrecBackend::parse("S4071000AABBCCDDDA\n").is_err());
        // Not an S-record.
        assert!(SrecBackend::parse("X1071000AABBCCDDDA\n").is_err());
        // Truncated data.
        assert!(SrecBackend::parse("S1071000AABB\n").is_err());
    }
}

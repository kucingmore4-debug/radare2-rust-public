//! N-bit unpacking backend (the `bits` IO plugin): a packed file is
//! read as a stream of `bits`-wide units, each expanded into an
//! integer container of 1, 2, 4 or 8 bytes, like the reference.
//! `bits://12/path` reads 12-bit little-endian units; `bits://12be/`
//! big-endian ones. Writes pack the containers back into the file
//! on flush, as the reference writes the packed buffer back on
//! close. Unit values wider than `bits` are truncated, as the
//! reference warns and truncates.

use std::path::PathBuf;

use crate::IoBackend;
use crate::error::{Error, Result};

/// Bytes of the smallest integer container holding a `bits`-wide unit.
fn bits_unit(bits: u32) -> usize {
    if bits <= 8 {
        1
    } else if bits <= 16 {
        2
    } else if bits <= 32 {
        4
    } else {
        8
    }
}

/// Read `bits` bits starting at bit offset `bitoff`: big-endian
/// streams start at the MSB of the first byte, little-endian ones at
/// its LSB. Out-of-range bits read as zero, as the reference reads
/// past the end of its slurped buffer.
fn get_bits(packed: &[u8], bitoff: u64, bits: u32, be: bool) -> u64 {
    let mut value: u64 = 0;
    for i in 0..bits {
        let pos = bitoff + u64::from(i);
        let byte = packed.get((pos >> 3) as usize).copied().unwrap_or(0);
        if be {
            value = (value << 1) | u64::from((byte >> (7 - (pos & 7))) & 1);
        } else {
            value |= u64::from((byte >> (pos & 7)) & 1) << i;
        }
    }
    value
}

/// Write `bits` bits starting at bit offset `bitoff`. Bits past the
/// end of the buffer extend it with zeros first.
fn set_bits(packed: &mut Vec<u8>, bitoff: u64, bits: u32, value: u64, be: bool) {
    let end_byte = (bitoff + u64::from(bits)).div_ceil(8) as usize;
    if packed.len() < end_byte {
        packed.resize(end_byte, 0);
    }
    for i in 0..bits {
        let pos = bitoff + u64::from(i);
        let bit = if be {
            (value >> (bits - 1 - i)) & 1
        } else {
            (value >> i) & 1
        };
        let byte = &mut packed[(pos >> 3) as usize];
        let mask: u8 = 1 << if be { 7 - (pos & 7) } else { pos & 7 };
        if bit == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// The `bits` unit value at `index`, written into `word` as
/// `unit`-byte big- or little-endian, like `r_write_ble`.
fn unit_bytes(packed: &[u8], index: u64, bits: u32, unit: usize, be: bool) -> [u8; 8] {
    let value = get_bits(packed, index * u64::from(bits), bits, be);
    let mut word = [0u8; 8];
    if be {
        word[..unit].copy_from_slice(&value.to_be_bytes()[8 - unit..]);
    } else {
        word[..unit].copy_from_slice(&value.to_le_bytes()[..unit]);
    }
    word
}

fn read_ble(word: &[u8], be: bool) -> u64 {
    let mut value: u64 = 0;
    if be {
        for &b in word {
            value = (value << 8) | u64::from(b);
        }
    } else {
        for (i, &b) in word.iter().enumerate() {
            value |= u64::from(b) << (8 * i);
        }
    }
    value
}

pub struct BitsBackend {
    path: Option<PathBuf>,
    packed: Vec<u8>,
    packed_size: usize,
    size: u64,
    bits: u32,
    unit: usize,
    be: bool,
    changed: bool,
}

impl BitsBackend {
    /// Open `bits://<bits>[le|be]/<path>`; `bits` is 1..=64.
    pub fn open(uri: &str) -> Result<Self> {
        let spec = uri
            .strip_prefix("bits://")
            .ok_or_else(|| Error::InvalidInput(format!("not a bits:// URI: {uri}")))?;
        let Some(slash) = spec.find('/') else {
            return Err(Error::InvalidInput(format!(
                "usage: bits://<bits>[le|be]/<path>, got {uri}"
            )));
        };
        let (head, path) = (&spec[..slash], &spec[slash + 1..]);
        if path.is_empty() {
            return Err(Error::InvalidInput(format!(
                "usage: bits://<bits>[le|be]/<path>, got {uri}"
            )));
        }
        let digits: usize = head.bytes().take_while(|b| b.is_ascii_digit()).count();
        let bits: u32 = head[..digits].parse().map_err(|_| {
            Error::InvalidInput(format!("invalid unit size in {uri}, expected 1 to 64 bits"))
        })?;
        let rest = &head[digits..];
        let be = match rest {
            "" | "le" => false,
            "be" => true,
            _ => {
                return Err(Error::InvalidInput(format!(
                    "invalid unit size in {uri}, expected 1 to 64 bits"
                )));
            }
        };
        if !(1..=64).contains(&bits) {
            return Err(Error::InvalidInput(format!(
                "invalid unit size in {uri}, expected 1 to 64 bits"
            )));
        }
        let packed = std::fs::read(path)?;
        Self::from_packed(packed, bits, be, Some(PathBuf::from(path)))
    }

    /// A backend over already-read packed bytes, without write-back.
    pub fn from_packed(
        packed: Vec<u8>,
        bits: u32,
        be: bool,
        path: Option<PathBuf>,
    ) -> Result<Self> {
        if !(1..=64).contains(&bits) {
            return Err(Error::InvalidInput(format!(
                "invalid unit size {bits}, expected 1 to 64 bits"
            )));
        }
        let unit = bits_unit(bits);
        let size = (packed.len() as u64 * 8 / u64::from(bits)) * unit as u64;
        Ok(Self {
            packed_size: packed.len(),
            path,
            packed,
            size,
            bits,
            unit,
            be,
            changed: false,
        })
    }

    /// The unpacked size in bytes.
    pub fn unpacked_size(&self) -> u64 {
        self.size
    }

    /// The packed size in bytes.
    pub fn packed_size(&self) -> usize {
        self.packed_size
    }
}

impl IoBackend for BitsBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let len = (self.size - offset).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let skip = (pos % self.unit as u64) as usize;
            let chunk = (self.unit - skip).min(len - done);
            let word = unit_bytes(
                &self.packed,
                pos / self.unit as u64,
                self.bits,
                self.unit,
                self.be,
            );
            buf[done..done + chunk].copy_from_slice(&word[skip..skip + chunk]);
            done += chunk;
        }
        Ok(len)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        if offset >= self.size || data.is_empty() {
            return Ok(0);
        }
        let len = (self.size - offset).min(data.len() as u64) as usize;
        let mask: u64 = if self.bits == 64 {
            u64::MAX
        } else {
            (1u64 << self.bits) - 1
        };
        let mut done = 0;
        while done < len {
            let pos = offset + done as u64;
            let index = pos / self.unit as u64;
            let skip = (pos % self.unit as u64) as usize;
            let chunk = (self.unit - skip).min(len - done);
            let mut word = unit_bytes(&self.packed, index, self.bits, self.unit, self.be);
            word[skip..skip + chunk].copy_from_slice(&data[done..done + chunk]);
            let value = read_ble(&word[..self.unit], self.be);
            // Values wider than `bits` are truncated, as the
            // reference warns and truncates.
            set_bits(
                &mut self.packed,
                index * u64::from(self.bits),
                self.bits,
                value & mask,
                self.be,
            );
            done += chunk;
        }
        if len > 0 {
            self.changed = true;
        }
        Ok(len)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn flush(&mut self) -> Result<()> {
        if self.changed
            && let Some(path) = &self.path
        {
            std::fs::write(path, &self.packed)?;
            self.changed = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The first 8 bytes of an ELF header, as in the reference's
    // test/db/io/bits cases.
    const ELF_HEAD: [u8; 8] = [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00];

    fn read_all(bits: u32, be: bool, n: usize) -> Vec<u8> {
        let b = BitsBackend::from_packed(ELF_HEAD.to_vec(), bits, be, None).unwrap();
        let mut buf = vec![0u8; n];
        let read = b.read_at(0, &mut buf).unwrap();
        buf.truncate(read);
        buf
    }

    #[test]
    fn bits_12_le_and_be() {
        // Reference `r2 -n -c 'px 8' bits://12/bits.bin` and
        // `bits://12be/bits.bin` on the same bytes.
        assert_eq!(
            read_all(12, false, 8),
            [0x7f, 0x05, 0xc4, 0x04, 0x46, 0x02, 0x10, 0x00]
        );
        assert_eq!(
            read_all(12, true, 8),
            [0x07, 0xf4, 0x05, 0x4c, 0x04, 0x60, 0x02, 0x01]
        );
        let b = BitsBackend::from_packed(ELF_HEAD.to_vec(), 12, false, None).unwrap();
        assert_eq!(b.size(), 10);
        assert_eq!(b.packed_size(), 8);
    }

    #[test]
    fn bits_9_le() {
        // Reference `r2 -n -c 'px 8' bits://9le/bits.bin`.
        assert_eq!(
            read_all(9, false, 8),
            [0x7f, 0x01, 0x22, 0x00, 0x93, 0x01, 0x48, 0x00]
        );
    }

    #[test]
    fn bits_roundtrip_and_truncation() {
        let mut b = BitsBackend::from_packed(vec![0u8; 4], 12, false, None).unwrap();
        assert_eq!(b.size(), 4);
        // Write 0xfff (fits) then 0x1fff (truncated to 0xfff).
        b.write_at(0, &[0xff, 0x0f]).unwrap();
        b.write_at(2, &[0xff, 0x1f]).unwrap();
        let mut buf = [0u8; 4];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x0f, 0xff, 0x0f]);
        // A mid-unit read.
        let mut buf = [0u8; 3];
        b.read_at(1, &mut buf).unwrap();
        assert_eq!(buf, [0x0f, 0xff, 0x0f]);
        // Reads past the end stop at the size.
        assert_eq!(b.read_at(4, &mut buf).unwrap(), 0);
    }

    #[test]
    fn bits_uri_parsing() {
        assert!(BitsBackend::open("bits://12/nonexistent.bin").is_err());
        assert!(BitsBackend::open("bits://0/path").is_err());
        assert!(BitsBackend::open("bits://65/path").is_err());
        assert!(BitsBackend::open("bits://12xx/path").is_err());
        assert!(BitsBackend::open("bits://12").is_err());
        assert!(BitsBackend::open("bits://12/").is_err());
        assert!(BitsBackend::open("plain.bin").is_err());
    }
}

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Endian {
    #[default]
    Little,
    Big,
}

impl Endian {
    pub fn read_u16(self, buf: &[u8]) -> Option<u16> {
        let b = buf.get(..2)?;
        Some(match self {
            Endian::Little => u16::from_le_bytes([b[0], b[1]]),
            Endian::Big => u16::from_be_bytes([b[0], b[1]]),
        })
    }

    pub fn read_u32(self, buf: &[u8]) -> Option<u32> {
        let b = buf.get(..4)?;
        Some(match self {
            Endian::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            Endian::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        })
    }

    pub fn read_u64(self, buf: &[u8]) -> Option<u64> {
        let b = buf.get(..8)?;
        Some(match self {
            Endian::Little => u64::from_le_bytes(b.try_into().ok()?),
            Endian::Big => u64::from_be_bytes(b.try_into().ok()?),
        })
    }

    pub fn read_i32(self, buf: &[u8]) -> Option<i32> {
        self.read_u32(buf).map(|v| v as i32)
    }

    pub fn write_u16(self, buf: &mut [u8], value: u16) -> bool {
        let Some(b) = buf.get_mut(..2) else {
            return false;
        };
        b.copy_from_slice(&match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        });
        true
    }

    pub fn write_u32(self, buf: &mut [u8], value: u32) -> bool {
        let Some(b) = buf.get_mut(..4) else {
            return false;
        };
        b.copy_from_slice(&match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        });
        true
    }

    pub fn write_u64(self, buf: &mut [u8], value: u64) -> bool {
        let Some(b) = buf.get_mut(..8) else {
            return false;
        };
        b.copy_from_slice(&match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endian_roundtrip() {
        let mut buf = [0u8; 8];
        Endian::Little.write_u32(&mut buf, 0xdeadbeef);
        assert_eq!(Endian::Little.read_u32(&buf), Some(0xdeadbeef));
        assert_eq!(Endian::Big.read_u32(&buf), Some(0xefbeadde));
        Endian::Big.write_u64(&mut buf, 0x0102030405060708);
        assert_eq!(Endian::Big.read_u64(&buf), Some(0x0102030405060708));
        assert_eq!(Endian::Little.read_u16(&[0x01]), None);
        let mut short = [0u8; 1];
        assert!(!Endian::Little.write_u16(&mut short, 1));
    }
}

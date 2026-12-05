/// CRC-32 (IEEE, as used by zlib) via crc32fast.
pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// CRC-16/CCITT-FALSE: poly 0x1021, init 0xffff, no reflection.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    crc16(data, 0x1021, 0xffff, false)
}

/// CRC-16/Modbus: poly 0x8005 reflected, init 0xffff.
pub fn crc16_modbus(data: &[u8]) -> u16 {
    crc16(data, 0x8005, 0xffff, true)
}

fn crc16(data: &[u8], poly: u16, init: u16, reflect: bool) -> u16 {
    let mut crc = init;
    for &b in data {
        if reflect {
            crc ^= b as u16;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xa001
                } else {
                    crc >> 1
                };
            }
        } else {
            crc ^= (b as u16) << 8;
            for _ in 0..8 {
                crc = if crc & 0x8000 != 0 {
                    (crc << 1) ^ poly
                } else {
                    crc << 1
                };
            }
        }
    }
    crc
}

/// Adler-32 (as used by zlib).
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc16_ccitt(b"123456789"), 0x29b1);
        assert_eq!(crc16_modbus(b"123456789"), 0x4b37);
        assert_eq!(adler32(b"123456789"), 0x091e01de);
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e60398);
    }
}

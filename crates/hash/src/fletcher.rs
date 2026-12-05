//! Fletcher checksums (8/16/32/64), as in the reference
//! `muta_fletcher` plugin. The sums follow the reference's
//! `r_hash_fletcher*` algorithms (little-endian words, mod 255 /
//! 65535 / 2^32-1); the digest is emitted little-endian, which is
//! what the installed reference binary prints — e.g. fletcher32 of
//! "abc" is `c46225c5`, fletcher16 of "abc" is `274c`.

pub fn fletcher8(data: &[u8]) -> u8 {
    let mut a: u16 = 0;
    let mut b: u16 = 0;
    for &byte in data {
        a += byte as u16;
        a = (a & 0xff) + (a >> 8);
        b += a;
        b = (b & 0xff) + (b >> 8);
    }
    (a & 0xff) as u8
}

fn fletcher16_value(data: &[u8]) -> u16 {
    let (mut c0, mut c1) = (0u32, 0u32);
    for chunk in data.chunks(5802) {
        for &byte in chunk {
            c0 += byte as u32;
            c1 += c0;
        }
        c0 %= 0xff;
        c1 %= 0xff;
    }
    ((c1 << 8) | c0) as u16
}

/// Digest bytes (little-endian) of the Fletcher-16 sum.
pub fn fletcher16(data: &[u8]) -> [u8; 2] {
    fletcher16_value(data).to_le_bytes()
}

fn fletcher32_value(data: &[u8]) -> u32 {
    let (mut c0, mut c1) = (0u32, 0u32);
    for chunk in data.chunks(720) {
        for pair in chunk.chunks(2) {
            let word = if pair.len() == 2 {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                pair[0] as u16
            } as u32;
            c0 += word;
            c1 += c0;
        }
        c0 %= 0xffff;
        c1 %= 0xffff;
    }
    (c1 << 16) | c0
}

/// Digest bytes (little-endian) of the Fletcher-32 sum.
pub fn fletcher32(data: &[u8]) -> [u8; 4] {
    fletcher32_value(data).to_le_bytes()
}

fn fletcher64_value(data: &[u8]) -> u64 {
    let (mut lo, mut hi) = (0u64, 0u64);
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        let w = u32::from_le_bytes(word) as u64;
        lo = (lo + w) % 0xffff_ffff;
        hi = (hi + lo) % 0xffff_ffff;
    }
    (hi << 32) | lo
}

/// Digest bytes (little-endian) of the Fletcher-64 sum.
pub fn fletcher64(data: &[u8]) -> [u8; 8] {
    fletcher64_value(data).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_reference_rahash2() {
        // `echo -n <s> | rahash2 -a fletcher<N> -`, reference binary.
        assert_eq!(hex(&[fletcher8(b"abc")]), "27");
        assert_eq!(hex(&[fletcher8(b"hello")]), "16");
        assert_eq!(hex(&fletcher16(b"abc")), "274c");
        assert_eq!(hex(&fletcher16(b"")), "0000");
        assert_eq!(hex(&fletcher32(b"abc")), "c46225c5");
        assert_eq!(hex(&fletcher32(b"hello")), "43d28109");
        assert_eq!(hex(&fletcher32(b"hello world")), "91cefc27");
        assert_eq!(hex(&fletcher32(b"")), "00000000");
        assert_eq!(hex(&fletcher64(b"abc")), "6162630061626300");
        assert_eq!(hex(&fletcher64(b"hello")), "d7656c6c3fcbd8d8");
        assert_eq!(hex(&fletcher64(b"hello world")), "49f247dc8add9724");
    }
}

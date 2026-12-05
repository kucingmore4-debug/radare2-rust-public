//! The small hashes of the reference `muta_simplehash` plugin:
//! xorpair, parity, hamdist, pcprint, mod255, luhn and elf. Digests
//! are emitted little-endian, matching what the installed reference
//! binary prints (`rahash2 -a <algo> -`).

/// XOR of the data as little-endian 16-bit words; a trailing odd
/// byte is ignored, as in `r_hash_xorpair`.
pub fn xorpair(data: &[u8]) -> u16 {
    let mut result = 0u16;
    for pair in data.as_chunks::<2>().0 {
        result ^= u16::from_le_bytes([pair[0], pair[1]]);
    }
    result
}

/// Parity of the total popcount: 1 when the number of set bits is odd.
pub fn parity(data: &[u8]) -> u8 {
    let ones: u32 = data.iter().map(|b| b.count_ones()).sum();
    (ones % 2) as u8
}

/// Hamming-distance chain: each byte is folded in with the popcount
/// of its xor against the running value, as in `r_hash_hamdist`.
pub fn hamdist(data: &[u8]) -> u8 {
    let mut x = 0u8;
    for &byte in data {
        x = (x ^ byte).count_ones() as u8;
    }
    x
}

/// Percentage of printable bytes (0x20..=0x7e, the reference's
/// `IS_PRINTABLE`); 0 for empty input.
pub fn pcprint(data: &[u8]) -> u8 {
    if data.is_empty() {
        return 0;
    }
    let n = data.iter().filter(|b| (0x20..=0x7eu8).contains(b)).count();
    (100 * n / data.len()) as u8
}

/// Sum of the bytes modulo 255, as in `r_hash_mod255`.
pub fn mod255(data: &[u8]) -> u8 {
    let sum: u32 = data.iter().map(|&b| b as u32).sum();
    (sum % 255) as u8
}

/// Luhn check digit over the bytes, as in `r_hash_luhn` (non-digit
/// bytes count as 0).
pub fn luhn(data: &[u8]) -> u8 {
    let len = data.len() as u64;
    let parity = len.wrapping_sub(1) % 2;
    let mut sum: u64 = 0;
    for i in (0..len).rev() {
        let mut digit = (data[i as usize] as char).to_digit(10).unwrap_or(0) as u64;
        if parity == (i + 1) % 2 {
            digit *= 2;
        }
        sum += digit / 10 + digit % 10;
    }
    (sum % 10) as u8
}

/// The ELF hash, as in the reference `elf_hash` (`h = (h << 4) + c`,
/// folding the top nibble back in).
pub fn elf_hash(data: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &byte in data {
        h = (h << 4).wrapping_add(byte as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// The tar checksum of the reference `muta_add` plugin: the sum of
/// all bytes into a `u32` (wrapping), emitted little-endian.
pub fn add_sum(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |sum, &b| sum.wrapping_add(b as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn matches_reference_rahash2() {
        // `echo -n hello | rahash2 -a <algo> -`, reference binary.
        assert_eq!(hex(&xorpair(b"hello").to_le_bytes()), "0409");
        assert_eq!(hex(&[parity(b"hello")]), "01");
        assert_eq!(hex(&[hamdist(b"hello")]), "04");
        assert_eq!(hex(&[pcprint(b"hello")]), "64");
        assert_eq!(hex(&[mod255(b"hello")]), "16");
        assert_eq!(hex(&[luhn(b"hello")]), "00");
        assert_eq!(hex(&elf_hash(b"hello").to_le_bytes()), "2fc36e00");
        // `add` is the tar checksum (sum of bytes, u32, LE). The
        // reference lists it in `rahash2 -L` but `-a add` is rejected
        // by the installed reference binary, so these vectors follow
        // the plugin source (`libr/muta/p/muta_add.c`) directly:
        // "abc" sums to 294 = 0x126, "123456789" to 477 = 0x1dd.
        assert_eq!(hex(&add_sum(b"abc").to_le_bytes()), "26010000");
        assert_eq!(hex(&add_sum(b"123456789").to_le_bytes()), "dd010000");
        assert_eq!(hex(&add_sum(b"").to_le_bytes()), "00000000");
    }

    #[test]
    fn edges() {
        assert_eq!(xorpair(b""), 0);
        assert_eq!(xorpair(b"a"), 0);
        assert_eq!(parity(b""), 0);
        assert_eq!(hamdist(b""), 0);
        assert_eq!(pcprint(b""), 0);
        assert_eq!(pcprint(b"a\x01b"), 66);
        assert_eq!(mod255(b""), 0);
        assert_eq!(luhn(b"79927398713"), 0);
        assert_eq!(elf_hash(b""), 0);
        assert_eq!(add_sum(b""), 0);
        assert_eq!(add_sum(&[255u8; 20]), 255 * 20);
    }
}

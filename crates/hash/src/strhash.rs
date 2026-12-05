//! String hash: the reference's `r_str_hash` (`libr/util/str.c`),
//! a wyhash-style mix over the bytes up to the first NUL (the muta
//! plugin hashes the input as a C string, so embedded NULs end it).

fn hash_tail(s: &[u8]) -> u64 {
    let len = s.len();
    if len >= 4 {
        let lo = u32::from_le_bytes(s[..4].try_into().unwrap()) as u64;
        let hi = u32::from_le_bytes(s[len - 4..].try_into().unwrap()) as u64;
        lo | (hi << ((len - 4) * 8))
    } else if len >= 2 {
        let lo = u16::from_le_bytes(s[..2].try_into().unwrap()) as u64;
        lo | ((s[len - 1] as u64) << ((len - 1) * 8))
    } else if len == 1 {
        s[0] as u64
    } else {
        0
    }
}

fn hash64_seed(s: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ ((s.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut rest = s;
    while rest.len() >= 8 {
        let w = u64::from_le_bytes(rest[..8].try_into().unwrap());
        h = (h ^ w).wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 32;
        rest = &rest[8..];
    }
    h = (h ^ hash_tail(rest)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 29;
    h
}

/// `r_str_hash64`: 0 for the empty string, else the mix above.
pub fn str_hash64(data: &[u8]) -> u64 {
    let s = cstr_prefix(data);
    if s.is_empty() { 0 } else { hash64_seed(s, 0) }
}

/// `r_str_hash`: the low 32 bits of [`str_hash64`].
pub fn str_hash(data: &[u8]) -> u32 {
    str_hash64(data) as u32
}

/// Bytes up to the first NUL, as the C string functions see them.
fn cstr_prefix(data: &[u8]) -> &[u8] {
    match data.iter().position(|&b| b == 0) {
        Some(i) => &data[..i],
        None => data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors() {
        // From a harness calling the reference's own `r_str_hash`.
        assert_eq!(str_hash(b""), 0x0000_0000);
        assert_eq!(str_hash(b"a"), 0xad5e_86c7);
        assert_eq!(str_hash(b"abc"), 0xdc28_44c0);
        assert_eq!(str_hash(b"hello"), 0x61e5_47d2);
        assert_eq!(str_hash(b"hello world"), 0x1e09_61ed);
        assert_eq!(str_hash(b"123456789"), 0xe047_eeab);
        assert_eq!(str_hash(&b"hello world ".repeat(100)), 0x3ca6_9a52);
        assert_eq!(str_hash64(b"hello"), 0x48cf_3212_61e5_47d2);
        assert_eq!(str_hash64(b"abc"), 0x31e8_f596_dc28_44c0);
    }

    #[test]
    fn nul_terminates() {
        assert_eq!(str_hash(b"hello\0world"), str_hash(b"hello"));
        assert_eq!(str_hash(b"\0abc"), 0);
    }
}

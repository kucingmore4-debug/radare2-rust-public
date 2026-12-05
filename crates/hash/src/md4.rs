//! MD4 (RFC 1320), as in the reference `muta_md4` plugin.

/// One-shot MD4 digest.
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut padded = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bitlen.to_le_bytes());
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in padded.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for i in 0..16 {
            x[i] = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        md4_block(&mut state, &x);
    }
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn md4_block(state: &mut [u32; 4], x: &[u32; 16]) {
    // The updated word cycles a, d, c, b; F's arguments are the next
    // three words in that cycle.
    const ORDER: [usize; 4] = [0, 3, 2, 1];
    let mut v = *state;
    let round =
        |v: &mut [u32; 4], f: fn(u32, u32, u32) -> u32, k: u32, msg: &[usize; 16], s: &[u32; 4]| {
            for i in 0..16 {
                let idx = ORDER[i % 4];
                let (a, b, c) = (v[(idx + 1) % 4], v[(idx + 2) % 4], v[(idx + 3) % 4]);
                v[idx] = v[idx]
                    .wrapping_add(f(a, b, c))
                    .wrapping_add(x[msg[i]])
                    .wrapping_add(k)
                    .rotate_left(s[i % 4]);
            }
        };
    const S1: [u32; 4] = [3, 7, 11, 19];
    const M1: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    round(&mut v, |x, y, z| (x & y) | (!x & z), 0, &M1, &S1);
    const S2: [u32; 4] = [3, 5, 9, 13];
    const M2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    round(
        &mut v,
        |x, y, z| (x & y) | (x & z) | (y & z),
        0x5a827999,
        &M2,
        &S2,
    );
    const S3: [u32; 4] = [3, 9, 11, 15];
    const M3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    round(&mut v, |x, y, z| x ^ y ^ z, 0x6ed9eba1, &M3, &S3);
    for i in 0..4 {
        state[i] = state[i].wrapping_add(v[i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rfc1320_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"a")), "bde52cb31de33e46245e05fbdbd6fb24");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&md4(b"message digest")),
            "d9130a8164549fe818874806e1c7014b"
        );
        assert_eq!(
            hex(&md4(b"abcdefghijklmnopqrstuvwxyz")),
            "d79e1c308aa5bbcdeea8ed63df412da9"
        );
        assert_eq!(
            hex(&md4(
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
            )),
            "043f8582f241db351ce627e153e7f0e4"
        );
        assert_eq!(
            hex(&md4(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
    }

    #[test]
    fn matches_reference_rahash2() {
        // `echo -n abc | rahash2 -a md4 -` prints a448017aaf21d8525fc10ae87aa6729d.
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(&md4(b"hello")), "866437cb7a794bce2b727acc0362ee27");
        assert_eq!(
            hex(&md4(b"The quick brown fox jumps over the lazy dog")),
            "1bee69a46ba811185c194762abaeae90"
        );
    }
}

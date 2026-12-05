//! Hex and Base64 codecs.

use crate::CryptoError;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) {
        return Err(CryptoError::BadEncoding("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, CryptoError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CryptoError::BadEncoding(format!("bad hex digit {b}"))),
    }
}

fn b64_val(b: u8, url: bool) -> Result<u8, CryptoError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' if !url => Ok(62),
        b'/' if !url => Ok(63),
        b'-' if url => Ok(62),
        b'_' if url => Ok(63),
        _ => Err(CryptoError::BadEncoding(format!("bad base64 char {b}"))),
    }
}

pub fn base64_encode(data: &[u8]) -> String {
    base64_encode_with(data, false)
}

pub fn base64_encode_url(data: &[u8]) -> String {
    base64_encode_with(data, true)
}

fn base64_encode_with(data: &[u8], url: bool) -> String {
    let table = if url { B64_URL } else { B64 };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(table[((n >> 18) & 63) as usize] as char);
        out.push(table[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            table[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            table[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    base64_decode_with(s, false)
}

pub fn base64_decode_url(s: &str) -> Result<Vec<u8>, CryptoError> {
    base64_decode_with(s, true)
}

fn base64_decode_with(s: &str, url: bool) -> Result<Vec<u8>, CryptoError> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(CryptoError::BadEncoding(
            "base64 length not a multiple of 4".into(),
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for chunk in chunks {
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 {
            return Err(CryptoError::BadEncoding("too much base64 padding".into()));
        }
        let mut vals = [0u8; 4];
        for i in 0..4 - pad {
            vals[i] = b64_val(chunk[i], url)?;
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// ROT-N letter rotation, as in the reference `muta_rot` plugin:
/// letters rotate within their case, everything else is unchanged.
/// ROT-13 is `rot_n(data, 13)`; decryption is `rot_n(data, 26 - shift)`.
pub fn rot_n(data: &[u8], shift: u8) -> Vec<u8> {
    let shift = shift % 26;
    data.iter()
        .map(|&b| match b {
            b'a'..=b'z' => b'a' + (b - b'a' + shift) % 26,
            b'A'..=b'Z' => b'A' + (b - b'A' + shift) % 26,
            _ => b,
        })
        .collect()
}

/// ROT-13.
pub fn rot13(data: &[u8]) -> Vec<u8> {
    rot_n(data, 13)
}

/// Rotate each byte left by `key[i % key.len()] & 7` bits, as in the
/// reference `rol` transform. Empty key returns the input unchanged.
pub fn rol(data: &[u8], key: &[u8]) -> Vec<u8> {
    rotate_bits(data, key, true)
}

/// Rotate each byte right by `key[i % key.len()] & 7` bits, as in the
/// reference `ror` transform. Empty key returns the input unchanged.
pub fn ror(data: &[u8], key: &[u8]) -> Vec<u8> {
    rotate_bits(data, key, false)
}

fn rotate_bits(data: &[u8], key: &[u8], left: bool) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, &b)| {
            let count = key[i % key.len()] & 7;
            if left {
                (b << count) | (b >> ((8 - count) & 7))
            } else {
                (b >> count) | (b << ((8 - count) & 7))
            }
        })
        .collect()
}

/// The `muta_null` plugin: mutate nothing, output equals input.
pub fn null_transform(data: &[u8]) -> Vec<u8> {
    data.to_vec()
}

/// Base91 encode, as in the reference `muta_base91` plugin
/// (`r_base91_encode`): the 91 printable ASCII characters, 13/14
/// bits per output pair. Verified against `rahash2 -E base91`.
pub fn base91_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    let mut b: i32 = 0;
    let mut n: i32 = 0;
    for &byte in data {
        b |= (i32::from(byte)) << n;
        n += 8;
        if n > 13 {
            let mut v = b & 8191;
            if v > 88 {
                b >>= 13;
                n -= 13;
            } else {
                v = b & 16383;
                b >>= 14;
                n -= 14;
            }
            out.push(B91[(v % 91) as usize] as char);
            out.push(B91[(v / 91) as usize] as char);
        }
    }
    if n > 0 {
        out.push(B91[(b % 91) as usize] as char);
        if n > 7 || b > 90 {
            out.push(B91[(b / 91) as usize] as char);
        }
    }
    out
}

const B91: &[u8; 91] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\"";

fn b91_index(c: u8) -> Option<i32> {
    B91.iter().position(|&b| b == c).map(|i| i as i32)
}

/// Base91 decode, as in the reference `r_base91_decode`: characters
/// outside the alphabet are skipped, matching the reference. Uses
/// wrapping 32-bit arithmetic like the reference's C `int`s.
pub fn base91_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut v: i32 = -1;
    let mut b: i32 = 0;
    let mut n: i32 = 0;
    for &byte in s.as_bytes() {
        let Some(c) = b91_index(byte) else {
            continue;
        };
        if v < 0 {
            v = c;
        } else {
            v = v.wrapping_add(c.wrapping_mul(91));
            b |= v.wrapping_shl(n as u32);
            if (v & 8191) > 88 {
                n += 13;
            } else {
                n += 14;
            }
            loop {
                out.push((b & 255) as u8);
                b >>= 8;
                n -= 8;
                if n <= 7 {
                    break;
                }
            }
            v = -1;
        }
    }
    if v >= 0 {
        out.push((b | v.wrapping_shl(n as u32)) as u8);
    }
    out
}

/// Punycode encode (RFC 3492 bootstring), as in the reference
/// `muta_punycode` plugin (`r_punycode_encode`): UTF-8 input is
/// decoded to code points, ASCII bytes are copied verbatim, and a
/// `-` delimiter is appended whenever any ASCII byte was copied —
/// even for all-ASCII input, which the reference encodes with a
/// trailing `-` (e.g. `"abc"` -> `"abc-"`). Invalid UTF-8 input
/// returns None (the reference's hand-rolled decoder accepts some
/// overlong forms; those are rejected here).
pub fn punycode_encode(input: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(input).ok()?;
    let cps: Vec<u32> = text.chars().map(|c| c as u32).collect();
    let len = cps.len() as u32;
    let mut out = String::new();
    for &cp in &cps {
        if cp < 128 {
            out.push(char::from_u32(cp).unwrap_or('\0'));
        }
    }
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        // The '-' delimiter is appended whenever any basic code
        // point was copied; `b` keeps counting basic code points.
        out.push('-');
    }
    let mut n: u32 = 128;
    let mut bias: u32 = 72;
    let mut delta: u32 = 0;
    while h < len {
        let mut m = u32::MAX;
        for &cp in &cps {
            if cp >= n && cp < m {
                m = cp;
            }
        }
        if m - n > (u32::MAX - delta) / (h + 1) {
            return None;
        }
        delta += (m - n).wrapping_mul(h + 1);
        n = m;
        for &cp in &cps {
            if cp < n {
                delta = delta.wrapping_add(1);
                if delta == 0 {
                    return None;
                }
            } else if cp == n {
                punycode_encode_varint(bias, delta, &mut out);
                bias = punycode_adapt_bias(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        // The reference's `for (; h < len; n++, delta++)` increments
        // both after each full pass over the code points.
        n = n.wrapping_add(1);
        delta = delta.wrapping_add(1);
    }
    Some(out)
}

fn punycode_encode_digit(c: u32) -> char {
    if c > 25 {
        if c <= 35 {
            char::from_u32(c + 22).unwrap_or('?')
        } else {
            '?'
        }
    } else {
        char::from_u32(c + b'a' as u32).unwrap_or('?')
    }
}

fn punycode_encode_varint(bias: u32, delta: u32, out: &mut String) {
    let mut k: u32 = 36;
    let mut q = delta;
    loop {
        let t = if k <= bias {
            1
        } else if k >= bias + 26 {
            26
        } else {
            k - bias
        };
        if q < t {
            break;
        }
        out.push(punycode_encode_digit(t + (q - t) % (36 - t)));
        q = (q - t) / (36 - t);
        k += 36;
    }
    out.push(punycode_encode_digit(q));
}

fn punycode_adapt_bias(delta: u32, n_points: u32, is_first: bool) -> u32 {
    let mut delta = delta / if is_first { 700 } else { 2 };
    delta += delta / n_points;
    let mut k: u32 = 0;
    while delta > (35 * 26) / 2 {
        delta /= 35;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

/// Punycode decode (RFC 3492 bootstring), as in the reference
/// `r_punycode_decode`: ASCII input, `-` separates the basic code
/// points; returns the UTF-8 bytes. Returns None on malformed input
/// (non-ASCII bytes, bad digits, overflow). The byte encoding of
/// code points follows the reference's `utf32toutf8` exactly,
/// including its 4-byte form for code points below 0x200000.
pub fn punycode_decode(input: &str) -> Option<Vec<u8>> {
    let src = input.as_bytes();
    if src.is_empty() || src.iter().any(|&b| b & 0x80 != 0) {
        return None;
    }
    // Last '-' in the input; none means the whole input is encoded.
    let mut b = 0usize;
    for (i, &ch) in src.iter().enumerate() {
        if ch == b'-' {
            b = i;
        }
    }
    // When the only '-' is at position 0, b stays 0 either way.
    let mut dst: Vec<u32> = src[..b].iter().map(|&c| u32::from(c)).collect();
    let mut i: u32 = 0;
    let mut n: u32 = 128;
    let mut bias: u32 = 72;
    let mut si = b + usize::from(b > 0);
    let mut di = b;
    while si < src.len() {
        let org_i = i;
        let mut w: u32 = 1;
        let mut k: u32 = 36;
        loop {
            if si >= src.len() {
                return None;
            }
            let digit = punycode_decode_digit(src[si]);
            si += 1;
            if digit == u32::MAX {
                return None;
            }
            if digit > (u32::MAX - i) / w {
                return None;
            }
            i += digit * w;
            let t = if k <= bias {
                1
            } else if k >= bias + 26 {
                26
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            if w > u32::MAX / (36 - t) {
                return None;
            }
            w *= 36 - t;
            k += 36;
        }
        bias = punycode_adapt_bias(i - org_i, (di + 1) as u32, org_i == 0);
        if i / (di as u32 + 1) > u32::MAX - n {
            return None;
        }
        n += i / (di as u32 + 1);
        i %= di as u32 + 1;
        dst.insert(i as usize, n);
        i += 1;
        di += 1;
    }
    let mut out = Vec::new();
    for cp in dst {
        if cp < 0x80 {
            out.push(cp as u8);
        } else if cp < 0x800 {
            out.push(0xc0 | ((cp >> 6) & 0x1f) as u8);
            out.push(0x80 | (cp & 0x3f) as u8);
        } else if cp < 0x10000 {
            out.push(0xe0 | ((cp >> 12) & 0xf) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3f) as u8);
            out.push(0x80 | (cp & 0x3f) as u8);
        } else if cp < 0x200000 {
            out.push(0xf0 | ((cp >> 18) & 0x7) as u8);
            out.push(0x80 | ((cp >> 12) & 0x3f) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3f) as u8);
            out.push(0x80 | (cp & 0x3f) as u8);
        } else {
            return None;
        }
    }
    Some(out)
}

fn punycode_decode_digit(v: u8) -> u32 {
    if v.is_ascii_digit() {
        u32::from(v) - 22
    } else if v.is_ascii_lowercase() {
        u32::from(v) - b'a' as u32
    } else if v.is_ascii_uppercase() {
        u32::from(v) - b'A' as u32
    } else {
        u32::MAX
    }
}

/// Bech32 encode (BIP-173), as in the reference `muta_bech32`
/// plugin: `hrp` is the human-readable part (the session key in the
/// plugin), `data` the 5-bit values to encode (each must be < 32).
/// The total string is capped at 90 characters, as in BIP-173.
/// Note the reference's `bech32_final_constant` returns 1 for both
/// bech32 and bech32m, so only the bech32 checksum (constant 1) is
/// ever produced — reproduced here.
pub fn bech32_encode(hrp: &str, data: &[u8]) -> Option<String> {
    let hrp_bytes = hrp.as_bytes();
    let mut chk: u32 = 1;
    for &ch in hrp_bytes {
        if !(33..=126).contains(&ch) || ch.is_ascii_uppercase() {
            return None;
        }
        chk = bech32_polymod_step(chk) ^ u32::from(ch >> 5);
    }
    if hrp_bytes.len() + 7 + data.len() > 90 {
        return None;
    }
    chk = bech32_polymod_step(chk);
    let mut out = String::with_capacity(hrp_bytes.len() + 1 + data.len() + 6);
    for &ch in hrp_bytes {
        chk = bech32_polymod_step(chk) ^ u32::from(ch & 0x1f);
        out.push(ch as char);
    }
    out.push('1');
    for &v in data {
        if v >> 5 != 0 {
            return None;
        }
        chk = bech32_polymod_step(chk) ^ u32::from(v);
        out.push(BECH32_CHARSET[v as usize] as char);
    }
    for _ in 0..6 {
        chk = bech32_polymod_step(chk);
    }
    chk ^= 1;
    for i in 0..6 {
        out.push(BECH32_CHARSET[((chk >> ((5 - i) * 5)) & 0x1f) as usize] as char);
    }
    Some(out)
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_char_value(c: u8) -> Option<u8> {
    match c {
        b'0' => Some(15),
        b'2' => Some(10),
        b'3' => Some(17),
        b'4' => Some(21),
        b'5' => Some(20),
        b'6' => Some(26),
        b'7' => Some(30),
        b'8' => Some(7),
        b'9' => Some(5),
        b'A' | b'a' => Some(29),
        b'C' | b'c' => Some(24),
        b'D' | b'd' => Some(13),
        b'E' | b'e' => Some(25),
        b'F' | b'f' => Some(9),
        b'G' | b'g' => Some(8),
        b'H' | b'h' => Some(23),
        b'J' | b'j' => Some(18),
        b'K' | b'k' => Some(22),
        b'L' | b'l' => Some(31),
        b'M' | b'm' => Some(27),
        b'N' | b'n' => Some(19),
        b'P' | b'p' => Some(1),
        b'Q' | b'q' => Some(0),
        b'R' | b'r' => Some(3),
        b'S' | b's' => Some(16),
        b'T' | b't' => Some(11),
        b'U' | b'u' => Some(28),
        b'V' | b'v' => Some(12),
        b'W' | b'w' => Some(14),
        b'X' | b'x' => Some(6),
        b'Y' | b'y' => Some(4),
        b'Z' | b'z' => Some(2),
        _ => None,
    }
}

fn bech32_polymod_step(pre: u32) -> u32 {
    let b = pre >> 25;
    let mut chk = (pre & 0x1ff_ffff) << 5;
    for (i, g) in [
        0x3b6a_57b2u32,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ]
    .iter()
    .enumerate()
    {
        chk ^= 0u32.wrapping_sub((b >> i) & 1) & g;
    }
    chk
}

/// Bech32 decode (BIP-173), as in the reference `r_muta_plugin_bech32`:
/// returns the lowercased human-readable part and the 5-bit data
/// values without the 6 checksum characters. Mixed case, a bad
/// checksum, or a string shorter than 8 or longer than 90 characters
/// returns None. Because the reference's checksum constant is 1 for
/// both variants, only checksum-1 strings validate — a bech32m
/// string is rejected, like the reference rejects it.
pub fn bech32_decode(input: &str) -> Option<(String, Vec<u8>)> {
    let bytes = input.as_bytes();
    let input_len = bytes.len();
    if !(8..=90).contains(&input_len) {
        return None;
    }
    // Characters after the last '1' are the data + checksum.
    let mut data_len = 0usize;
    while data_len < input_len && bytes[input_len - 1 - data_len] != b'1' {
        data_len += 1;
    }
    let hrp_len = input_len - (1 + data_len);
    if 1 + data_len >= input_len || data_len < 6 {
        return None;
    }
    let data_len = data_len - 6;
    let mut chk: u32 = 1;
    let mut have_lower = false;
    let mut have_upper = false;
    let mut hrp = String::with_capacity(hrp_len);
    for &ch in &bytes[..hrp_len] {
        if !(33..=126).contains(&ch) {
            return None;
        }
        let mut lower = ch;
        if ch.is_ascii_lowercase() {
            have_lower = true;
        } else if ch.is_ascii_uppercase() {
            have_upper = true;
            lower = ch - b'A' + b'a';
        }
        hrp.push(lower as char);
        chk = bech32_polymod_step(chk) ^ u32::from(lower >> 5);
    }
    chk = bech32_polymod_step(chk);
    for &ch in &bytes[..hrp_len] {
        chk = bech32_polymod_step(chk) ^ u32::from(ch & 0x1f);
    }
    let mut data = Vec::with_capacity(data_len);
    let mut i = hrp_len + 1;
    while i < input_len {
        let ch = bytes[i];
        let v = bech32_char_value(ch)?;
        if ch.is_ascii_lowercase() {
            have_lower = true;
        }
        if ch.is_ascii_uppercase() {
            have_upper = true;
        }
        chk = bech32_polymod_step(chk) ^ u32::from(v);
        if i + 6 < input_len {
            data.push(v);
        }
        i += 1;
    }
    if have_lower && have_upper {
        return None;
    }
    if chk != 1 {
        return None;
    }
    Some((hrp, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32_vectors() {
        // BIP-173 test vector, confirmed against the reference
        // `rahash2 -E bech32 -S s:bc` / `-D bech32`: witness version
        // 0 + the 5-bit form of 751e76e8199196d454941c45d1b3a323f1433bd6.
        let data: Vec<u8> = vec![
            0, 14, 20, 15, 7, 13, 26, 0, 25, 18, 6, 11, 13, 8, 21, 4, 20, 3, 17, 2, 29, 3, 12, 29,
            3, 4, 15, 24, 20, 6, 14, 30, 22,
        ];
        assert_eq!(
            bech32_encode("bc", &data).as_deref(),
            Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        );
        assert_eq!(
            bech32_decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap(),
            ("bc".to_string(), data.clone())
        );
        // Uppercase input decodes to the same lowercase hrp + data.
        assert_eq!(
            bech32_decode("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").unwrap(),
            ("bc".to_string(), data.clone())
        );
        // Mixed case, bad checksum, bad data values, and bad hrp.
        assert_eq!(
            bech32_decode("bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            None
        );
        assert_eq!(
            bech32_decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
            None
        );
        assert_eq!(bech32_encode("bc", &[32]), None);
        assert_eq!(bech32_encode("BC", &data), None);
        // A 7-character encoding (empty hrp, no data) cannot decode:
        // the reference also requires at least 8 characters.
        assert_eq!(bech32_decode(&bech32_encode("", &[]).unwrap()), None);
        let roundtrip: Vec<u8> = (0..32).collect();
        assert_eq!(
            bech32_decode(&bech32_encode("test", &roundtrip).unwrap()).unwrap(),
            ("test".to_string(), roundtrip)
        );
    }

    #[test]
    fn base91_vectors() {
        // Reference `rahash2 -E base91` outputs; "hello" is also the
        // canonical base91 example.
        assert_eq!(base91_encode(b"hello"), "TPwJh>A");
        assert_eq!(base91_encode(b"a"), "GB");
        assert_eq!(base91_encode(b""), "");
        assert_eq!(base91_decode("TPwJh>A"), b"hello");
        assert_eq!(base91_decode("GB"), b"a");
        assert_eq!(base91_decode(""), b"");
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(base91_decode(&base91_encode(&data)), data);
        let long = b"May your trails be crooked, winding, lonesome, dangerous, leading to the most amazing view. May your mountains rise into and above the clouds.";
        assert_eq!(base91_decode(&base91_encode(long)), long);
    }

    #[test]
    fn punycode_vectors() {
        // RFC 3492 section 7 vectors, all confirmed against the
        // reference `rahash2 -E punycode`.
        assert_eq!(punycode_encode("München".as_bytes()).unwrap(), "Mnchen-3ya");
        assert_eq!(punycode_encode("bücher".as_bytes()).unwrap(), "bcher-kva");
        assert_eq!(punycode_encode("naïve".as_bytes()).unwrap(), "nave-6pa");
        assert_eq!(punycode_encode("café".as_bytes()).unwrap(), "caf-dma");
        assert_eq!(punycode_encode("abc".as_bytes()).unwrap(), "abc-");
        assert_eq!(
            punycode_encode("-> $1.00 <-".as_bytes()).unwrap(),
            "-> $1.00 <--"
        );
        assert_eq!(
            punycode_encode("3年B組金八先生".as_bytes()).unwrap(),
            "3B-ww4c5e180e575a65lsy2b"
        );
        assert_eq!(punycode_decode("Mnchen-3ya").unwrap(), "München".as_bytes());
        assert_eq!(
            punycode_decode("3B-ww4c5e180e575a65lsy2b").unwrap(),
            "3年B組金八先生".as_bytes()
        );
        assert_eq!(punycode_decode("abc-").unwrap(), b"abc");
        assert_eq!(punycode_decode(""), None);
        assert!(punycode_encode(&[0xff, 0xfe]).is_none());
        let data = "naïve café München bücher";
        assert_eq!(
            punycode_decode(&punycode_encode(data.as_bytes()).unwrap()).unwrap(),
            data.as_bytes()
        );
    }

    #[test]
    fn codecs_roundtrip() {
        assert_eq!(hex_encode(b"\xde\xad\xbe\xef"), "deadbeef");
        assert_eq!(hex_decode("deadbeef").unwrap(), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(hex_decode("0x00ff").unwrap(), [0x00, 0xff]);
        assert!(hex_decode("zz").is_err());
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("aGVsbG8").is_err());
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
        assert_eq!(base64_decode_url(&base64_encode_url(&data)).unwrap(), data);
    }

    #[test]
    fn rot_transforms() {
        assert_eq!(rot13(b"hello"), b"uryyb");
        assert_eq!(rot13(b"Hello, World! 123"), b"Uryyb, Jbeyq! 123");
        assert_eq!(rot13(&rot13(b"hello")), b"hello");
        assert_eq!(rot_n(b"abc", 1), b"bcd");
        assert_eq!(rot_n(b"abc", 0), b"abc");
        assert_eq!(rot_n(b"xyz", 3), b"abc");
        // Decryption is rotation by 26 - shift.
        assert_eq!(rot_n(&rot_n(b"hello", 7), 26 - 7), b"hello");
    }

    #[test]
    fn rol_ror_transforms() {
        // Key byte 1 rotates every byte left/right by 1 bit.
        assert_eq!(rol(&[0x41], &[1]), [0x82]);
        assert_eq!(ror(&[0x82], &[1]), [0x41]);
        assert_eq!(ror(&rol(b"hello", b"key"), b"key"), b"hello");
        assert_eq!(rol(b"hello", b""), b"hello");
        // Key byte 0 rotates by 0.
        assert_eq!(rol(&[0x41], &[0]), [0x41]);
        // Key cycles: [1, 2] alternates 1-bit and 2-bit rotations.
        assert_eq!(rol(&[0x01, 0x01], &[1, 2]), [0x02, 0x04]);
    }

    #[test]
    fn null_transform_is_identity() {
        assert_eq!(null_transform(b"hello"), b"hello");
        assert_eq!(null_transform(b""), b"");
    }
}

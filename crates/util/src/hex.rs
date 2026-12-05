use crate::error::{Error, Result};

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub fn encode(data: &[u8]) -> String {
    encode_with(data, LOWER)
}

pub fn encode_upper(data: &[u8]) -> String {
    encode_with(data, UPPER)
}

fn encode_with(data: &[u8], table: &[u8; 16]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0xf) as usize] as char);
    }
    out
}

fn nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::InvalidHex(format!("bad hex digit '{c}'"))),
    }
}

/// Decode a hex string. Whitespace is ignored; `0x` prefix is allowed.
pub fn decode(s: &str) -> Result<Vec<u8>> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err(Error::InvalidHex("odd number of hex digits".into()));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// Decode into a fixed-size buffer; errors if the input length differs.
pub fn decode_into<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = decode(s)?;
    if v.len() != N {
        return Err(Error::InvalidHex(format!(
            "expected {N} bytes, got {}",
            v.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = [0x00u8, 0xde, 0xad, 0xbe, 0xef, 0xff];
        assert_eq!(encode(&data), "00deadbeefff");
        assert_eq!(encode_upper(&data), "00DEADBEEFFF");
        assert_eq!(decode("00deadBEEFFF").unwrap(), data);
        assert_eq!(decode("0x dead beef ").unwrap(), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn bad_input() {
        assert!(decode("0").is_err());
        assert!(decode("zz").is_err());
        assert!(decode("0x1g").is_err());
        assert!(decode_into::<4>("aabbcc").is_err());
    }
}

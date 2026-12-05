use crate::error::{Error, Result};

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode(data: &[u8]) -> String {
    encode_with(data, STD, true)
}

pub fn encode_urlsafe(data: &[u8]) -> String {
    encode_with(data, URL, true)
}

pub fn encode_nopad(data: &[u8]) -> String {
    encode_with(data, STD, false)
}

fn encode_with(data: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(table[(n >> 18) as usize & 63] as char);
        out.push(table[(n >> 12) as usize & 63] as char);
        match chunk.len() {
            1 => {
                if pad {
                    out.push('=');
                    out.push('=');
                }
            }
            2 => {
                out.push(table[(n >> 6) as usize & 63] as char);
                if pad {
                    out.push('=');
                }
            }
            _ => {
                out.push(table[(n >> 6) as usize & 63] as char);
                out.push(table[n as usize & 63] as char);
            }
        }
    }
    out
}

fn value(c: u8) -> Result<u8> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        _ => Err(Error::InvalidBase64(format!("bad base64 character '{c}'"))),
    }
}

/// Decode standard or URL-safe base64. Whitespace is ignored; padding optional.
pub fn decode(s: &str) -> Result<Vec<u8>> {
    let chars: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(chars.len() * 3 / 4);
    let mut i = 0;
    let mut padded = false;
    while i < chars.len() {
        let mut vals = [0u8; 4];
        let mut n = 0;
        let mut pad = 0;
        while n + pad < 4 && i < chars.len() {
            let c = chars[i];
            i += 1;
            if c == b'=' {
                pad += 1;
                padded = true;
            } else {
                if padded {
                    return Err(Error::InvalidBase64("data after padding".into()));
                }
                vals[n] = value(c)?;
                n += 1;
            }
        }
        if n == 0 {
            return Err(Error::InvalidBase64("padding with no data".into()));
        }
        if n == 1 {
            return Err(Error::InvalidBase64("truncated base64 group".into()));
        }
        let acc = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((acc >> 16) as u8);
        if n > 2 {
            out.push((acc >> 8) as u8);
        }
        if n > 3 {
            out.push(acc as u8);
        }
        if padded {
            if pad > 2 {
                return Err(Error::InvalidBase64("too much padding".into()));
            }
            if chars[i..].iter().any(|&c| c != b'=') {
                return Err(Error::InvalidBase64("data after padding".into()));
            }
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = encode(data);
            assert_eq!(decode(&enc).unwrap(), data);
            assert_eq!(decode(&encode_urlsafe(data)).unwrap(), data);
            assert_eq!(decode(&encode_nopad(data)).unwrap(), data);
        }
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode(b"\xfb\xff"), "+/8=");
        assert_eq!(encode_urlsafe(b"\xfb\xff"), "-_8=");
        assert_eq!(decode(" Zm9v YmFy ").unwrap(), b"foobar");
    }

    #[test]
    fn bad_input() {
        assert!(decode("Z").is_err());
        assert!(decode("Z===").is_err());
        assert!(decode("Zm9v!").is_err());
        assert_eq!(decode("Zm9vYmFyZA==").unwrap(), b"foobard");
        assert!(decode("Zm9v=Zg==").is_err());
    }
}

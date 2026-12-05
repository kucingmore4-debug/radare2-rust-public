use crate::error::{Error, Result};

pub fn is_printable_byte(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// True when every byte is printable ASCII (tab allowed).
pub fn is_printable(data: &[u8]) -> bool {
    data.iter().all(|&b| is_printable_byte(b))
}

/// Escape non-printable bytes; printable bytes pass through.
pub fn escape_bytes(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        match b {
            0x07 => out.push_str("\\a"),
            0x08 => out.push_str("\\b"),
            b'\n' => out.push_str("\\n"),
            0x0b => out.push_str("\\v"),
            0x0c => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x1b => out.push_str("\\e"),
            0x20..0x7f => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// Escape a string for display: C escapes for control characters, other
/// characters (including multi-byte ones) pass through.
/// First `max` characters of `s`, for display.
pub fn truncate(s: &str, max: usize) -> &str {
    if s.chars().count() <= max {
        return s;
    }
    let end = s.char_indices().nth(max).map(|(i, _)| i).unwrap_or(s.len());
    &s[..end]
}

/// Escape control characters for plain-text display. A doubled
/// backslash prints as one; other escape pairs print as they are.
pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'\\') {
            chars.next();
            out.push('\\');
            continue;
        }
        match c {
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1b' => out.push_str("\\e"),
            _ => out.push(c),
        }
    }
    out
}

/// Parse an integer with `0x`/`0b`/`0o` prefixes and `k`/`m`/`g` suffixes.
pub fn parse_int(s: &str) -> Result<u64> {
    let s = s.trim();
    let (s, mult) = match s.strip_suffix(['k', 'K']) {
        Some(rest) => (rest, 1024u64),
        None => match s.strip_suffix(['m', 'M']) {
            Some(rest) => (rest, 1024 * 1024),
            None => match s.strip_suffix(['g', 'G']) {
                Some(rest) => (rest, 1024 * 1024 * 1024),
                None => (s, 1),
            },
        },
    };
    let (digits, radix) = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
    {
        (rest, 16)
    } else if let Some(rest) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (rest, 2)
    } else if let Some(rest) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (rest, 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() {
        return Err(Error::InvalidNumber(format!("empty number in '{s}'")));
    }
    let value = u64::from_str_radix(digits, radix)
        .map_err(|_| Error::InvalidNumber(format!("bad number '{s}'")))?;
    value
        .checked_mul(mult)
        .ok_or_else(|| Error::InvalidNumber(format!("number '{s}' overflows")))
}

/// Split on ASCII whitespace, keeping quoted runs together.
pub fn split_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                in_word = true;
            }
            (None, c) if c.is_ascii_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_utils() {
        assert!(is_printable(b"hello world"));
        assert!(!is_printable(b"hi\x00"));
        assert_eq!(escape_bytes(b"a\n\x01\\"), "a\\n\\x01\\");
        assert_eq!(parse_int("0x10").unwrap(), 16);
        assert_eq!(parse_int("0b101").unwrap(), 5);
        assert_eq!(parse_int("0o17").unwrap(), 15);
        assert_eq!(parse_int("2k").unwrap(), 2048);
        assert_eq!(parse_int("1M").unwrap(), 1024 * 1024);
        assert!(parse_int("").is_err());
        assert!(parse_int("0xzz").is_err());
        assert_eq!(split_words("a \"b c\" 'd e' f"), ["a", "b c", "d e", "f"]);
    }
}

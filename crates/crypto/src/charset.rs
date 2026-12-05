//! Character-set transcoders: faithful ports of the reference
//! `libr/muta/p/muta_charset_*.c` plugins and the shared helpers in
//! `libr/muta/charset.c`.
//!
//! Two directions are exposed, matching how the reference core uses
//! them: [`charset_decode`] (bytes to text, the `ps`/`izz` path: the
//! plugin `decode` callback when it has one, else the one-byte
//! decrypt-update fallback from `r_core_charset_decode_cb`) and
//! [`charset_encode`] (text to bytes, the `w`/`pa .charset` path: the
//! plugin `update` with direction encrypt, from
//! `r_core_charset_encode_cb`). [`charset_crypt`] reproduces the
//! `rahash2 -E`/`-D` session, in which the reference never sets the
//! session direction (it stays `R_MUTA_OP_HASH`), so table/ascii
//! plugins emit nothing while the stub plugins echo the input.
//!
//! The plugin `encode` callbacks (`ebcdic37`, `pokered`) are ported
//! as [`charset_encode_strict`]: they are the `pa .charset` path,
//! and the assembler rejects every other charset for lack of one.

use crate::charset_tables::CharsetEntry;
use crate::charset_tables::{
    ASCII_TO_EBCDIC37, CP1251_TABLE, CP1253_TABLE, EBCDIC37_TO_ASCII, ISO8859_1_TABLE,
    MACROMAN_TABLE, POKEMON_TABLE, POKERED_TABLE, UNICODE_TO_EBCDIC37,
};

/// The 22 `muta_charset_*` plugin names, in the reference
/// `rahash2 -L` order.
pub const CHARSET_NAMES: &[&str] = &[
    "arabic.iso",
    "arabic.win",
    "ascii",
    "ascii.ansi",
    "ascii.oem",
    "big5",
    "cyrillic.iso",
    "cyrillic.win",
    "ebcdic37",
    "greek.iso",
    "greek.win",
    "hebrew.iso",
    "hebrew.win",
    "hiragana",
    "iso8859_1",
    "iso_646",
    "jis7",
    "katakana",
    "macintosh",
    "pokemon",
    "pokered",
    "seven",
];

/// Names accepted by `e cfg.charset` / `e bin.charset`, in the
/// reference `e cfg.charset=?` order: the 22 charsets plus
/// `punycode`, which the reference lists as a charset option even
/// though it is a separate plugin (its `ps` decode is broken in the
/// reference, so this module does not transcode it).
pub const CHARSET_LIST_NAMES: &[&str] = &[
    "arabic.iso",
    "arabic.win",
    "ascii",
    "ascii.ansi",
    "ascii.oem",
    "big5",
    "cyrillic.iso",
    "cyrillic.win",
    "ebcdic37",
    "greek.iso",
    "greek.win",
    "hebrew.iso",
    "hebrew.win",
    "hiragana",
    "iso8859_1",
    "iso_646",
    "jis7",
    "katakana",
    "macintosh",
    "pokemon",
    "pokered",
    "seven",
    "punycode",
];

/// Whether `name` is an accepted `cfg.charset` / `bin.charset` value.
pub fn is_charset_name(name: &str) -> bool {
    CHARSET_LIST_NAMES.contains(&name)
}

/// Whether `name` is one of the 22 charset plugins (not `punycode`).
pub fn is_charset_plugin(name: &str) -> bool {
    CHARSET_NAMES.contains(&name)
}

/// Session direction, mirroring `R_MUTA_OP_*` (`HASH = 0` is the
/// value a fresh session carries in the reference).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Hash,
    Decrypt,
    Encrypt,
}

fn is_visible(b: u8) -> bool {
    b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b)
}

fn is_printable(b: u8) -> bool {
    (b' '..=b'~').contains(&b)
}

/// One bracketed token (`<...>` or `[...]`) at the front of
/// `input`, if it closes within `token_max` bytes.
fn bracket_token(input: &[u8], open: u8, close: u8, token_max: usize) -> Option<(Vec<u8>, usize)> {
    if input[0] != open {
        return None;
    }
    let pos = input[1..].iter().position(|&b| b == close)?;
    let tlen = pos + 2;
    if tlen < token_max {
        Some((input[..tlen].to_vec(), tlen))
    } else {
        None
    }
}

/// Port of `r_muta_charset_parse_default`: split one token off the
/// front of `input` (at most `token_max` bytes). Returns the token
/// and how many input bytes it consumed.
fn parse_default(input: &[u8], token_max: usize) -> (Vec<u8>, usize) {
    if input.is_empty() {
        return (Vec::new(), 0);
    }
    if let Some(tok) = bracket_token(input, b'<', b'>', token_max)
        .or_else(|| bracket_token(input, b'[', b']', token_max))
    {
        return tok;
    }
    let left = input.len();
    if left > 1 && input[0] == b'\\' {
        let (tok, consumed) = match input[1] {
            b's' => (vec![b' '], 2),
            b't' => (vec![b'\t'], 2),
            b'n' => (vec![b'\n'], 2),
            b'r' => (vec![b'\r'], 2),
            b'\\' => (vec![b'\\'], 2),
            _ => (vec![b'\\'], 1),
        };
        return (tok, consumed);
    }
    if left > 1
        && input[0] == b'\''
        && matches!(input[1], b'r' | b'd' | b'l' | b's')
        && token_max > 2
    {
        return (vec![b'\'', input[1]], 2);
    }
    let mut ulen = 1usize;
    while ulen < left && ulen < 5 && (input[ulen] & 0xc0) == 0x80 {
        ulen += 1;
    }
    if ulen > 4 {
        ulen = 1;
    }
    if ulen >= token_max {
        ulen = token_max - 1;
    }
    (input[..ulen].to_vec(), ulen)
}

/// First table entry whose UTF-8 text is `token`, like
/// `r_muta_charset_lookup_encode`.
fn table_lookup_encode(table: &[CharsetEntry], token: &[u8]) -> Option<&'static [u8]> {
    table
        .iter()
        .find(|(text, _)| text.as_bytes() == token)
        .map(|(_, bytes)| *bytes)
}

/// Longest table entry whose bytes are a prefix of `input`, like
/// `r_muta_charset_lookup_decode` (first entry wins ties).
fn table_lookup_decode(table: &[CharsetEntry], input: &[u8]) -> Option<(&'static str, usize)> {
    let mut best: Option<(&'static str, usize)> = None;
    for (text, bytes) in table {
        let n = bytes.len();
        if n >= 1
            && n <= input.len()
            && input[..n] == **bytes
            && best.is_none_or(|(_, blen)| n > blen)
        {
            best = Some((text, n));
        }
    }
    best
}

/// How an unmapped byte is rendered when table-decoding.
#[derive(Clone, Copy)]
enum UnknownFmt {
    /// A literal `.` (the reference passes `"."` as the format).
    Dot,
    /// `\xNN` (the reference passes `"\\x%02x"` as the format).
    HexEscape,
}

/// Port of `r_muta_charset_decode`: map `input` bytes through
/// `table`, rendering unmapped bytes per `unknown`.
fn table_decode(table: &[CharsetEntry], input: &[u8], unknown: UnknownFmt) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ptr = 0;
    while ptr < input.len() {
        match table_lookup_decode(table, &input[ptr..]) {
            Some((text, consumed)) => {
                out.extend_from_slice(text.as_bytes());
                ptr += consumed;
            }
            None => {
                match unknown {
                    UnknownFmt::Dot => out.push(b'.'),
                    UnknownFmt::HexEscape => {
                        out.extend_from_slice(format!("\\x{:02x}", input[ptr]).as_bytes());
                    }
                }
                ptr += 1;
            }
        }
    }
    out
}

/// Port of `r_muta_charset_encode_ex` with unknown byte `?`.
fn table_encode(table: &[CharsetEntry], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        if input[pos] == 0 {
            break;
        }
        let (token, consumed) = parse_default(&input[pos..], 128);
        if consumed < 1 {
            break;
        }
        match table_lookup_encode(table, &token) {
            Some(bytes) => out.extend_from_slice(bytes),
            None => out.push(b'?'),
        }
        pos += consumed;
    }
    out
}

/// The table behind a table-driven plugin, and its decode fallback
/// for unmapped bytes.
fn table_plugin(name: &str) -> Option<(&'static [CharsetEntry], UnknownFmt)> {
    match name {
        "iso8859_1" => Some((ISO8859_1_TABLE, UnknownFmt::Dot)),
        "cyrillic.win" => Some((CP1251_TABLE, UnknownFmt::Dot)),
        "greek.win" => Some((CP1253_TABLE, UnknownFmt::Dot)),
        "macintosh" => Some((MACROMAN_TABLE, UnknownFmt::Dot)),
        "pokemon" => Some((POKEMON_TABLE, UnknownFmt::HexEscape)),
        "pokered" => Some((POKERED_TABLE, UnknownFmt::HexEscape)),
        _ => None,
    }
}

fn is_stub(name: &str) -> bool {
    matches!(
        name,
        "arabic.iso"
            | "arabic.win"
            | "ascii.ansi"
            | "ascii.oem"
            | "big5"
            | "cyrillic.iso"
            | "greek.iso"
            | "hebrew.iso"
            | "hebrew.win"
            | "hiragana"
    )
}

/// The two-entry JIS X 0201 table from `muta_charset_jis7.c`.
static JIS7_TABLE: &[CharsetEntry] = &[("ァ", &[0x21, 0x21]), ("ア", &[0x21, 0x22])];

/// The katakana digraph table from `muta_charset_katakana.c`.
static KATAKANA_TABLE: &[CharsetEntry] = &[
    ("ラ", b"ra"),
    ("ラ", b"rA"),
    ("ラ", b"Ra"),
    ("ラ", b"RA"),
    ("ダ", b"da"),
    ("ダ", b"dA"),
    ("ダ", b"Da"),
    ("ダ", b"DA"),
    ("レ", b"re"),
    ("レ", b"rE"),
    ("レ", b"Re"),
    ("レ", b"RE"),
];

/// C `strtol(buf, NULL, 16)` on a two-byte buffer: skip leading
/// whitespace, an optional sign, then hex digits (value truncated
/// to a byte, as the reference stores it in a `ut8`).
fn strtol_hex2(a: u8, b: u8) -> u8 {
    let buf = [a, b];
    let mut i = 0;
    while i < 2 && matches!(buf[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < 2 && (buf[i] == b'+' || buf[i] == b'-') {
        neg = buf[i] == b'-';
        i += 1;
    }
    let mut val: i32 = 0;
    let mut any = false;
    while i < 2 {
        let d = match buf[i] {
            b'0'..=b'9' => (buf[i] - b'0') as i32,
            b'a'..=b'f' => (buf[i] - b'a' + 10) as i32,
            b'A'..=b'F' => (buf[i] - b'A' + 10) as i32,
            _ => break,
        };
        val = val * 16 + d;
        any = true;
        i += 1;
    }
    if !any {
        return 0;
    }
    if neg {
        val = -val;
    }
    val as u8
}

/// The `seven` plugin's `decode`: hex pairs unpacked to 7-bit
/// bytes. Returns the decoded bytes and how many input bytes were
/// consumed.
fn seven_decode(input: &[u8]) -> (Vec<u8>, usize) {
    if input.len() < 2 {
        return (Vec::new(), 0);
    }
    let mut dest = Vec::new();
    let mut shift: u32 = 0;
    let mut ch2: u8 = 0;
    let mut processed = 0;
    let mut i = 0;
    while i + 1 < input.len() {
        let ch1 = strtol_hex2(input[i], input[i + 1]);
        dest.push(((ch1 & (0x7f >> shift)).wrapping_shl(shift)) | ch2);
        ch2 = ch1 >> (7 - shift);
        shift += 1;
        if shift == 7 {
            dest.push(ch2);
            ch2 = 0;
            shift = 0;
        }
        processed += 2;
        i += 2;
    }
    (dest, processed)
}

/// The `seven` plugin's `encode`: 7-bit packing to lowercase hex.
fn seven_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut shift: u32 = 0;
    let mut i = 0;
    while i < input.len() {
        let mut ch1 = (input[i] & 0x7f) >> shift;
        if i + 1 < input.len() {
            let ch2 = (input[i + 1] & 0x7f).wrapping_shl(7 - shift);
            ch1 |= ch2;
        }
        out.push(hex_digit(ch1 >> 4));
        out.push(hex_digit(ch1 & 0x0f));
        shift += 1;
        if shift == 7 {
            shift = 0;
            i += 1;
        }
        i += 1;
    }
    out
}

fn hex_digit(n: u8) -> u8 {
    match n & 0x0f {
        0..=9 => b'0' + (n & 0x0f),
        d => b'a' + (d - 10),
    }
}

/// The `ebcdic37` encrypt path: parse tokens, map single bytes
/// through `ascii_to_ebcdic37`, anything else to `0x6f`.
fn ebcdic37_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let (token, mut consumed) = parse_default(&input[pos..], 32);
        if consumed < 1 {
            consumed = 1;
        }
        let byte = if token.len() <= 1 {
            ASCII_TO_EBCDIC37[token.first().copied().unwrap_or(0) as usize]
        } else {
            0x6f
        };
        out.push(byte);
        pos += consumed;
    }
    out
}

/// One step of a plugin's `decode` callback. Returns the decoded
/// bytes for the unit starting at `input` and how many input bytes
/// it consumed. `None` means the plugin has no decode callback, so
/// the caller uses the one-byte decrypt-update fallback.
fn decode_one(name: &str, input: &[u8]) -> Option<(Vec<u8>, usize)> {
    if input.is_empty() {
        return Some((Vec::new(), 0));
    }
    match name {
        "ascii" => {
            if is_visible(input[0]) {
                Some((vec![input[0]], 1))
            } else {
                Some((Vec::new(), 1))
            }
        }
        "ebcdic37" => Some((vec![EBCDIC37_TO_ASCII[input[0] as usize]], 1)),
        "jis7" => {
            if let Some((text, consumed)) = table_lookup_decode(JIS7_TABLE, input) {
                Some((text.as_bytes().to_vec(), consumed))
            } else if is_printable(input[0]) {
                Some((vec![input[0]], 1))
            } else {
                Some((vec![b'?'], 1))
            }
        }
        "katakana" => {
            if let Some((text, consumed)) = table_lookup_decode(KATAKANA_TABLE, input) {
                Some((text.as_bytes().to_vec(), consumed))
            } else if is_printable(input[0]) {
                Some((vec![input[0]], 1))
            } else {
                Some((Vec::new(), 1))
            }
        }
        "seven" => Some(seven_decode(input)),
        _ => None,
    }
}

/// A plugin's `update` for `dir`, ported from each
/// `muta_charset_*.c`. The `rahash2` session never sets a direction,
/// so [`Dir::Hash`] is what the reference CLI exercises.
fn update(name: &str, dir: Dir, input: &[u8]) -> Vec<u8> {
    if is_stub(name) {
        return input.to_vec();
    }
    match name {
        "ascii" => match dir {
            Dir::Encrypt => input
                .iter()
                .map(|&b| if is_visible(b) { b } else { b'?' })
                .collect(),
            Dir::Decrypt => {
                let mut out = Vec::new();
                for &b in input {
                    if is_visible(b) {
                        out.push(b);
                    } else {
                        out.extend_from_slice(format!("\\x{b:02x}").as_bytes());
                    }
                }
                out
            }
            Dir::Hash => Vec::new(),
        },
        "iso_646" => match dir {
            Dir::Decrypt => input
                .iter()
                .map(|&b| if is_visible(b) { b } else { b'.' })
                .collect(),
            Dir::Encrypt => input
                .iter()
                .map(|&b| {
                    if b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                        b
                    } else {
                        b'?'
                    }
                })
                .collect(),
            Dir::Hash => Vec::new(),
        },
        "ebcdic37" => match dir {
            Dir::Decrypt => input
                .iter()
                .map(|&b| EBCDIC37_TO_ASCII[b as usize])
                .collect(),
            Dir::Encrypt => ebcdic37_encode(input),
            Dir::Hash => Vec::new(),
        },
        "jis7" => {
            if dir == Dir::Decrypt {
                let mut out = Vec::new();
                let mut i = 0;
                while i < input.len() {
                    let (bytes, consumed) =
                        decode_one("jis7", &input[i..]).unwrap_or((Vec::new(), 0));
                    if !bytes.is_empty() {
                        out.extend_from_slice(&bytes);
                    } else {
                        out.push(b'?');
                    }
                    i += if consumed < 1 { 1 } else { consumed };
                }
                out
            } else {
                input.to_vec()
            }
        }
        "katakana" => {
            if dir == Dir::Decrypt {
                let mut out = Vec::new();
                let mut i = 0;
                while i < input.len() {
                    let (bytes, consumed) =
                        decode_one("katakana", &input[i..]).unwrap_or((Vec::new(), 0));
                    if !bytes.is_empty() {
                        out.extend_from_slice(&bytes);
                    }
                    i += if consumed < 1 { 1 } else { consumed };
                }
                out
            } else {
                input.to_vec()
            }
        }
        "seven" => match dir {
            Dir::Encrypt => seven_encode(input),
            Dir::Decrypt => seven_decode(input).0,
            Dir::Hash => Vec::new(),
        },
        _ => {
            if let Some((table, unknown)) = table_plugin(name) {
                match dir {
                    Dir::Decrypt => table_decode(table, input, unknown),
                    Dir::Encrypt => table_encode(table, input),
                    Dir::Hash => Vec::new(),
                }
            } else {
                Vec::new()
            }
        }
    }
}

/// Decode `input` bytes to text, the `ps` path: a port of
/// `r_muta_session_decode_string` over the plugin's `decode`
/// callback, with the one-byte decrypt-update fallback from
/// `r_core_charset_decode_cb` for plugins without one. Returns
/// `None` for an unknown charset name (including `punycode`, whose
/// reference `ps` decode is broken: its update switches on a flag
/// the decode path never sets).
pub fn charset_decode(name: &str, input: &[u8]) -> Option<Vec<u8>> {
    if !is_charset_plugin(name) {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let (bytes, consumed) = match decode_one(name, &input[pos..]) {
            Some(pair) => pair,
            None => (update(name, Dir::Decrypt, &input[pos..pos + 1]), 1),
        };
        out.extend_from_slice(&bytes);
        pos += if consumed < 1 { 1 } else { consumed };
    }
    Some(out)
}

/// Encode `input` text to bytes, the `w` / `pa .charset` path: the
/// plugin `update` with direction encrypt, from
/// `r_core_charset_encode_cb`. Returns `None` for an unknown name.
pub fn charset_encode(name: &str, input: &[u8]) -> Option<Vec<u8>> {
    if !is_charset_plugin(name) {
        return None;
    }
    Some(update(name, Dir::Encrypt, input))
}

/// What `rahash2 -E` / `-D` does with a charset: the plugin
/// `update` with the direction a fresh session carries (`Hash`),
/// since the reference CLI never sets it. Stub, `jis7` and
/// `katakana` echo the input; every other charset emits nothing.
/// Returns `None` for an unknown name.
pub fn charset_crypt(name: &str, input: &[u8]) -> Option<Vec<u8>> {
    if !is_charset_plugin(name) {
        return None;
    }
    Some(update(name, Dir::Hash, input))
}

/// Decode one UTF-8 rune, like `r_utf8_decode`: rejects overlong
/// forms, surrogates, values above U+10FFFF and truncated input.
fn utf8_decode_one(input: &[u8]) -> Option<(char, usize)> {
    let b0 = *input.first()?;
    if b0 < 0x80 {
        return Some((b0 as char, 1));
    }
    let (len, min): (usize, u32) = match b0 {
        0xc2..=0xdf => (2, 0x80),
        0xe0..=0xef => (3, 0x800),
        0xf0..=0xf4 => (4, 0x10000),
        _ => return None,
    };
    if input.len() < len {
        return None;
    }
    let mut cp: u32 = (b0 as u32)
        & match len {
            2 => 0x1f,
            3 => 0x0f,
            _ => 0x07,
        };
    for &b in &input[1..len] {
        if b & 0xc0 != 0x80 {
            return None;
        }
        cp = (cp << 6) | (b as u32 & 0x3f);
    }
    if cp < min || cp > 0x10ffff || (0xd800..0xe000).contains(&cp) {
        return None;
    }
    char::from_u32(cp).map(|c| (c, len))
}

/// Port of `r_muta_charset_encode_strict`: encode `input` through
/// `table`, matching the longest table key at each position; the
/// whole input fails if any character is unmapped or is not valid
/// UTF-8.
fn encode_strict_table(table: &[CharsetEntry], input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut consumed = 0;
    while consumed < input.len() {
        utf8_decode_one(&input[consumed..])?;
        let mut best: Option<&'static [u8]> = None;
        let mut best_len = 0;
        for (text, bytes) in table {
            let n = text.len();
            if n > best_len
                && n <= input.len() - consumed
                && input[consumed..consumed + n] == *text.as_bytes()
            {
                best = Some(bytes);
                best_len = n;
            }
        }
        let bytes = best?;
        if bytes.is_empty() || bytes.len() > 8 {
            return None;
        }
        out.extend_from_slice(bytes);
        consumed += best_len;
    }
    Some(out)
}

/// The `ebcdic37` plugin's `encode` callback: one byte per UTF-8
/// rune via the Unicode table; any rune above U+00FF fails the
/// whole input.
fn ebcdic37_encode_strict(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut consumed = 0;
    while consumed < input.len() {
        let (ch, n) = utf8_decode_one(&input[consumed..])?;
        let rune = ch as u32;
        if rune > 0xff {
            return None;
        }
        out.push(UNICODE_TO_EBCDIC37[rune as usize]);
        consumed += n;
    }
    Some(out)
}

/// Strict encoding, the `pa .charset` path: the plugin `encode`
/// callback. Only `ebcdic37` and `pokered` define one (the
/// assembler rejects every other charset); returns `None` for
/// unknown names, for plugins without an `encode` callback, and
/// when any character cannot be encoded (the whole input fails).
pub fn charset_encode_strict(name: &str, input: &[u8]) -> Option<Vec<u8>> {
    match name {
        "ebcdic37" => ebcdic37_encode_strict(input),
        "pokered" => encode_strict_table(POKERED_TABLE, input),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn charset_names_match_reference_list() {
        assert_eq!(CHARSET_NAMES.len(), 22);
        assert_eq!(CHARSET_LIST_NAMES.len(), 23);
        assert_eq!(CHARSET_LIST_NAMES[22], "punycode");
        let mut sorted = CHARSET_NAMES.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, CHARSET_NAMES);
    }

    #[test]
    fn ebcdic37_decode_and_encode_match_reference() {
        // Reference `r2` test vector: `izzj` with
        // `bin.charset=ebcdic37` on these bytes finds "HELLO?WORLD".
        let raw = [
            0xc8, 0xc5, 0xd3, 0xd3, 0xd6, 0x6f, 0xe6, 0xd6, 0xd9, 0xd3, 0xc4, 0x00,
        ];
        assert_eq!(
            charset_decode("ebcdic37", &raw).unwrap(),
            b"HELLO?WORLD\x00".to_vec()
        );
        // Reference `r2` test vector: `ps` with
        // `cfg.charset=ebcdic37` on these bytes prints "Hola mundo".
        let hola = [0xc8, 0x96, 0x93, 0x81, 0x40, 0x94, 0xa4, 0x95, 0x84, 0x96];
        assert_eq!(charset_decode("ebcdic37", &hola).unwrap(), b"Hola mundo");
        assert_eq!(charset_encode("ebcdic37", b"Hola mundo").unwrap(), hola);
        assert_eq!(charset_encode("ebcdic37", b"AB").unwrap(), [0xc1, 0xc2]);
        // The `w` path encodes through `update`: a multi-byte
        // character is not a single-byte token, so it maps to 0x6f.
        // Probed: reference `w ABé` with `cfg.charset=ebcdic37`
        // writes `c1 c2 6f`.
        assert_eq!(
            charset_encode("ebcdic37", "ABé".as_bytes()).unwrap(),
            [0xc1, 0xc2, 0x6f]
        );
        assert_eq!(
            charset_decode("ebcdic37", &charset_encode("ebcdic37", b"HELLO").unwrap()).unwrap(),
            b"HELLO"
        );
    }

    #[test]
    fn iso8859_1_decode_and_encode_match_reference() {
        // Reference `r2` test vector: `ps 16` with
        // `cfg.charset=iso8859_1` on these bytes prints
        // `AAA[nul]AAA[stx]`.
        let raw = [0x41, 0x41, 0x41, 0x00, 0x41, 0x41, 0x41, 0x01];
        assert_eq!(
            charset_decode("iso8859_1", &raw).unwrap(),
            b"AAA[nul]AAA[stx]"
        );
        assert_eq!(charset_encode("iso8859_1", "À".as_bytes()).unwrap(), [0xc0]);
        assert_eq!(charset_encode("iso8859_1", "ÿ".as_bytes()).unwrap(), [0xff]);
        assert_eq!(charset_encode("iso8859_1", "€".as_bytes()).unwrap(), [b'?']);
        // The table covers every byte value exactly once.
        let all: Vec<u8> = (0..=255u8).collect();
        let decoded = charset_decode("iso8859_1", &all).unwrap();
        assert!(decoded.starts_with(b"[nul]"));
        assert!(decoded.ends_with("ÿ".as_bytes()));
    }

    #[test]
    fn ascii_decode_and_encode_match_reference() {
        // Reference `r2` test vector: `ps` with `cfg.charset=ascii`
        // on `41424301` prints `ABC`.
        assert_eq!(
            charset_decode("ascii", &[0x41, 0x42, 0x43, 0x01]).unwrap(),
            b"ABC"
        );
        assert_eq!(charset_encode("ascii", b"AB\x01").unwrap(), b"AB?");
        assert_eq!(charset_decode("ascii", b"A\nB\tC").unwrap(), b"A\nB\tC");
    }

    #[test]
    fn iso_646_decode_and_encode() {
        assert_eq!(charset_decode("iso_646", b"AB\x01").unwrap(), b"AB.");
        assert_eq!(charset_encode("iso_646", b"AB\x01").unwrap(), b"AB?");
    }

    #[test]
    fn katakana_decode_matches_reference() {
        // Reference `r2` test vector: `ps` with
        // `cfg.charset=katakana` on `radare` prints `ラダレ`.
        assert_eq!(
            charset_decode("katakana", b"radare").unwrap(),
            "ラダレ".as_bytes()
        );
        assert_eq!(charset_decode("katakana", b"RA").unwrap(), "ラ".as_bytes());
        assert_eq!(charset_decode("katakana", &[0x00]).unwrap(), b"");
        assert_eq!(charset_decode("katakana", b"AB").unwrap(), b"AB");
    }

    #[test]
    fn jis7_decode_matches_reference() {
        assert_eq!(
            charset_decode("jis7", &[0x21, 0x21]).unwrap(),
            "ァ".as_bytes()
        );
        assert_eq!(
            charset_decode("jis7", &[0x21, 0x22]).unwrap(),
            "ア".as_bytes()
        );
        assert_eq!(charset_decode("jis7", b"A").unwrap(), b"A");
        assert_eq!(charset_decode("jis7", &[0x01]).unwrap(), b"?");
    }

    #[test]
    fn seven_encode_and_decode_match_reference() {
        // Reference `r2`: `w hello` with `cfg.charset=seven` writes
        // `e8329bfd06`; decoding those hex bytes prints `hdllo`.
        assert_eq!(charset_encode("seven", b"hello").unwrap(), b"e8329bfd06");
        assert_eq!(charset_encode("seven", b"A").unwrap(), b"41");
        assert_eq!(charset_encode("seven", b"AB").unwrap(), b"4121");
        assert_eq!(charset_decode("seven", b"68329bfd06").unwrap(), b"hdllo");
        // The real round-trip: encoding `hello` gives `e8329bfd06`,
        // and decoding that gives `hello` back.
        assert_eq!(
            charset_decode("seven", &charset_encode("seven", b"hello").unwrap()).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn pokered_and_pokemon_match_reference() {
        // Reference `r2` test vector: `pa .charset "pokered";
        // .ascii "A<LINE>B"; .byte 0x50` gives `804f8150` — the
        // `0x50` is the explicit `.byte`, the encoding is `804f81`.
        assert_eq!(
            hex(&charset_encode("pokered", b"A<LINE>B").unwrap()),
            "804f81"
        );
        assert_eq!(charset_encode("pokered", b"<RIVAL>").unwrap(), [0x53]);
        assert_eq!(
            charset_decode("pokered", &[0x80, 0x4f, 0x81]).unwrap(),
            b"A<LINE>B"
        );
        assert_eq!(charset_decode("pokered", &[0x50]).unwrap(), b"@");
        assert_eq!(charset_decode("pokered", &[0x53]).unwrap(), b"<RIVAL>");
        assert_eq!(charset_encode("pokemon", b"A").unwrap(), [0x80]);
        assert_eq!(charset_decode("pokemon", &[0x80]).unwrap(), b"A");
        // Unmapped bytes decode to `\xNN`; byte 0 maps to `<NULL>`.
        assert_eq!(charset_decode("pokered", &[0x00]).unwrap(), b"<NULL>");
        assert_eq!(charset_decode("pokemon", &[0x00]).unwrap(), b"<NULL>");
        assert_eq!(charset_decode("pokered", &[0x02]).unwrap(), b"\\x02");
        assert_eq!(charset_decode("pokemon", &[0x02]).unwrap(), b"\\x02");
    }

    #[test]
    fn table_charsets_encode_decode() {
        // Cyrillic capitals map through Windows-1251; unmapped
        // bytes decode to `.`, unmapped text encodes to `?`.
        assert_eq!(
            charset_encode("cyrillic.win", "АБ".as_bytes()).unwrap(),
            [0xc0, 0xc1]
        );
        assert_eq!(
            charset_decode("cyrillic.win", &[0xc0, 0xc1]).unwrap(),
            "АБ".as_bytes()
        );
        assert_eq!(charset_decode("cyrillic.win", &[0x80]).unwrap(), b".");
        assert_eq!(
            charset_decode("greek.win", &[0xc1, 0xe1]).unwrap(),
            "Αα".as_bytes()
        );
        assert_eq!(charset_encode("macintosh", "Ä".as_bytes()).unwrap(), [0x80]);
        assert_eq!(
            charset_decode("macintosh", &[0x80]).unwrap(),
            "Ä".as_bytes()
        );
    }

    #[test]
    fn encode_strict_matches_reference_pa() {
        // Reference `r2` test vector: `pa .charset "ebcdic37";
        // .string "ABé"` gives `c1c25100` — the `00` is the
        // `.string` terminator, the encoding is `c1c251`.
        assert_eq!(
            charset_encode_strict("ebcdic37", "ABé".as_bytes()).unwrap(),
            [0xc1, 0xc2, 0x51]
        );
        // Reference `pa` rejects what cannot be encoded: `A☃`
        // with `pokered` errors at byte 1.
        assert_eq!(charset_encode_strict("ebcdic37", "A☃".as_bytes()), None);
        assert_eq!(
            charset_encode_strict("pokered", b"A<LINE>B").unwrap(),
            [0x80, 0x4f, 0x81]
        );
        assert_eq!(charset_encode_strict("pokered", "A☃".as_bytes()), None);
        // The assembler rejects charsets with no `encode` callback.
        assert_eq!(charset_encode_strict("pokemon", b"A"), None);
        assert_eq!(charset_encode_strict("ascii", b"A"), None);
        assert_eq!(charset_encode_strict("seven", b"A"), None);
    }

    #[test]
    fn crypt_matches_reference_rahash2() {
        // Probed against reference `rahash2 -E`/`-D -S s:x -s hello
        // -X`: stubs, jis7 and katakana echo the input; every other
        // charset emits nothing (the CLI never sets the direction).
        for &name in CHARSET_NAMES {
            let out = charset_crypt(name, b"hello").unwrap();
            if is_stub(name) || matches!(name, "jis7" | "katakana") {
                assert_eq!(out, b"hello", "{name} should echo");
            } else {
                assert!(out.is_empty(), "{name} should emit nothing");
            }
        }
        assert_eq!(charset_crypt("nope", b"hello"), None);
        assert_eq!(charset_decode("nope", b"hello"), None);
        assert_eq!(charset_encode("nope", b"hello"), None);
        assert_eq!(charset_decode("punycode", b"hello"), None);
    }
}

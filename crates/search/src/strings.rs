use crate::unicode_tables::{NONPRINTABLE_RANGES, UTF_BLOCKS};

/// Longest emitted string, in bytes of output text.
const MAX_STR: usize = 4096;

/// A string spanning more than this many Unicode blocks is discarded.
const MAX_BLOCKS: usize = 4;

/// Rune classes the scanner distinguishes while reading a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrType {
    Ascii,
    Utf8,
    Wide,
    Wide32,
}

/// Scan options for one byte range.
pub struct ScanConfig {
    /// Minimum run length, in runes.
    pub min_len: usize,
    /// Absolute file offset of `data[0]`; drives alignment checks.
    pub base: u64,
    /// Inclusive virtual-address ranges a value may point into.
    /// Empty disables the pointer check (32-bit files have none).
    pub pointer_ranges: Vec<(u64, u64)>,
    /// Pointer values are read big-endian when true.
    pub big_endian: bool,
}

impl ScanConfig {
    pub fn new(min_len: usize) -> Self {
        Self {
            min_len,
            base: 0,
            pointer_ranges: Vec::new(),
            big_endian: false,
        }
    }
}

/// Inclusive virtual-address ranges of the file's sections, for the
/// pointer check. Only used for 64-bit files.
pub fn pointer_ranges(sections: &[(u64, u64)], bits: u32) -> Vec<(u64, u64)> {
    if bits != 64 {
        return Vec::new();
    }
    sections
        .iter()
        .filter(|(_, vsize)| *vsize > 0)
        .map(|(vaddr, vsize)| (*vaddr, vaddr.saturating_add(*vsize - 1)))
        .collect()
}

fn is_printable(r: u32) -> bool {
    if r < 0x34f {
        return r > 0x1f && !(0x7f..=0x9f).contains(&r);
    }
    let idx = NONPRINTABLE_RANGES.partition_point(|&(lo, _)| lo <= r);
    if idx == 0 {
        return true;
    }
    let (lo, hi) = NONPRINTABLE_RANGES[idx - 1];
    !(r >= lo && r <= hi)
}

fn block_idx(ch: u32) -> usize {
    let last = UTF_BLOCKS.len() - 1;
    let idx = UTF_BLOCKS.partition_point(|&(lo, _)| lo <= ch);
    if idx == 0 {
        return last;
    }
    let (lo, hi) = UTF_BLOCKS[idx - 1];
    if ch >= lo && ch <= hi { idx - 1 } else { last }
}

/// Length in bytes of the valid UTF-8 sequence starting at `data[i]`,
/// with the decoded rune. Overlong forms, surrogates and code points
/// above U+10FFFF are rejected.
fn utf8_decode(data: &[u8], i: usize) -> Option<(u32, usize)> {
    let avail = data.len() - i;
    if avail < 1 {
        return None;
    }
    let p0 = data[i];
    if p0 < 0x80 {
        return Some((u32::from(p0), 1));
    }
    if p0 < 0xc2 {
        return None;
    }
    if avail < 2 {
        return None;
    }
    let p1 = data[i + 1];
    if p0 & 0xe0 == 0xc0 && p1 & 0xc0 == 0x80 {
        return Some((((u32::from(p0 & 0x1f)) << 6) | u32::from(p1 & 0x3f), 2));
    }
    if avail < 3 {
        return None;
    }
    let p2 = data[i + 2];
    if p0 & 0xf0 == 0xe0 && p1 & 0xc0 == 0x80 && p2 & 0xc0 == 0x80 {
        if p0 == 0xe0 && p1 < 0xa0 {
            return None;
        }
        if p0 == 0xed && p1 >= 0xa0 {
            return None;
        }
        return Some((
            ((u32::from(p0 & 0xf)) << 12) | ((u32::from(p1 & 0x3f)) << 6) | u32::from(p2 & 0x3f),
            3,
        ));
    }
    if avail < 4 {
        return None;
    }
    let p3 = data[i + 3];
    if p0 & 0xf8 == 0xf0 && p1 & 0xc0 == 0x80 && p2 & 0xc0 == 0x80 && p3 & 0xc0 == 0x80 {
        if p0 > 0xf4 || (p0 == 0xf0 && p1 < 0x90) || (p0 == 0xf4 && p1 > 0x8f) {
            return None;
        }
        let r = ((u32::from(p0 & 7)) << 18)
            | ((u32::from(p1 & 0x3f)) << 12)
            | ((u32::from(p2 & 0x3f)) << 6)
            | u32::from(p3 & 0x3f);
        if r > 0x10ffff {
            return None;
        }
        return Some((r, 4));
    }
    None
}

/// Decoded UTF-16LE unit at `data[i]`: (rune, bytes consumed, 1 or 2
/// for a plain unit, 4 for a surrogate pair). A unit with a zero high
/// byte reports 1; the caller counts it as 2.
fn utf16_decode(data: &[u8], i: usize) -> Option<(u32, usize)> {
    let avail = data.len() - i;
    if avail < 1 {
        return None;
    }
    if avail > 3 && (data[i + 1] & 0xfc) == 0xd8 && (data[i + 3] & 0xfc) == 0xdc {
        let r = (((u32::from(data[i + 1] & 3)) << 18)
            | ((u32::from(data[i])) << 10)
            | ((u32::from(data[i + 3] & 3)) << 8)
            | u32::from(data[i + 2]))
            + 0x10000;
        return Some((r, 4));
    }
    if avail > 1 && data[i + 1] != 0 {
        return Some((((u32::from(data[i + 1])) << 8) | u32::from(data[i]), 2));
    }
    if avail > 1 {
        return Some((u32::from(data[i]), 1));
    }
    None
}

/// Decoded UTF-32LE unit at `data[i]`, with the raw byte count (1, 2
/// or 4). The caller always consumes 4 bytes per unit.
fn utf32_decode(data: &[u8], i: usize) -> Option<(u32, usize)> {
    let avail = data.len() - i;
    if avail < 1 {
        return None;
    }
    if avail > 3 {
        let r = u32::from(data[i])
            | ((u32::from(data[i + 1])) << 8)
            | ((u32::from(data[i + 2])) << 16)
            | ((u32::from(data[i + 3])) << 24);
        if data[i + 3] != 0 || data[i + 2] != 0 {
            return Some((r, 4));
        }
        if data[i + 1] != 0 {
            return Some((r, 2));
        }
        return Some((r, 1));
    }
    None
}

/// UTF-8 bytes for a rune, following the reference encoder: nothing
/// for runes at or above U+200000.
fn utf8_encode(r: u32, out: &mut Vec<u8>) -> usize {
    if r < 0x80 {
        out.push(r as u8);
        1
    } else if r < 0x800 {
        out.push(0xc0 | (r >> 6) as u8);
        out.push(0x80 | (r & 0x3f) as u8);
        2
    } else if r < 0x10000 {
        out.push(0xe0 | (r >> 12) as u8);
        out.push(0x80 | ((r >> 6) & 0x3f) as u8);
        out.push(0x80 | (r & 0x3f) as u8);
        3
    } else if r < 0x200000 {
        out.push(0xf0 | (r >> 18) as u8);
        out.push(0x80 | ((r >> 12) & 0x3f) as u8);
        out.push(0x80 | ((r >> 6) & 0x3f) as u8);
        out.push(0x80 | (r & 0x3f) as u8);
        4
    } else {
        0
    }
}

/// Escape letter for a control rune, or 0 when it has none.
fn escape_letter(r: u32) -> u8 {
    match r {
        0x07 => b'a',
        0x08 => b'b',
        0x09 => b't',
        0x0a => b'n',
        0x0b => b'v',
        0x0c => b'f',
        0x0d => b'r',
        0x1b => b'e',
        0x5c => b'\\',
        _ => 0,
    }
}

/// Unicode blocks of the emitted text, in order of first appearance,
/// plus per-block rune counts for wide strings.
fn block_list(text: &[u8], with_freq: bool) -> (Vec<usize>, Option<Vec<usize>>) {
    let mut blocks: Vec<usize> = Vec::new();
    let mut freq: Vec<usize> = Vec::new();
    let mut counts = vec![0usize; UTF_BLOCKS.len()];
    let mut i = 0usize;
    while i < text.len() {
        let (idx, size) = match utf8_decode(text, i) {
            Some((ch, n)) => (block_idx(ch), n),
            None => (UTF_BLOCKS.len() - 1, 1),
        };
        if counts[idx] == 0 {
            blocks.push(idx);
        }
        counts[idx] += 1;
        i += size;
    }
    if with_freq {
        for b in &blocks {
            freq.push(counts[*b]);
        }
        (blocks, Some(freq))
    } else {
        (blocks, None)
    }
}

fn is_pointer(data: &[u8], cfg: &ScanConfig, str_start: usize, size: usize) -> bool {
    if cfg.pointer_ranges.is_empty() || size == 0 {
        return false;
    }
    let to = cfg.base + data.len() as u64;
    let start = cfg.base + str_start as u64;
    let slot = start & !7;
    let offset = start - slot;
    if (!cfg.big_endian && offset != 0)
        || slot < cfg.base
        || slot > to
        || to - slot < 8
        || size > 8 - offset as usize + usize::from(cfg.big_endian)
    {
        return false;
    }
    let rel = (slot - cfg.base) as usize;
    let raw = &data[rel..rel + 8];
    let ptr = if cfg.big_endian {
        u64::from_be_bytes(raw.try_into().unwrap())
    } else {
        u64::from_le_bytes(raw.try_into().unwrap())
    };
    ptr > u32::MAX as u64
        && cfg
            .pointer_ranges
            .iter()
            .any(|&(s, e)| ptr >= s && ptr <= e)
}

/// Scan one byte range for printable strings of at least
/// `cfg.min_len` runes, in ASCII, UTF-8, UTF-16LE and UTF-32LE form.
/// Returns (offset relative to `data`, emitted text) in scan order.
/// The emitted text escapes control runes (`\n`, `\t`, `\e`, `\\`)
/// and is UTF-8 encoded; trailing spaces are trimmed.
pub fn scan_strings(data: &[u8], cfg: &ScanConfig) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let to = data.len();
    let mut needle = 0usize;
    let mut ascii_only = false;
    while needle < to {
        if to > 4 && needle < to - 4 {
            let n1 = u32::from_le_bytes(data[needle..needle + 4].try_into().unwrap());
            if n1 == 0 {
                needle += 4;
                continue;
            }
        }
        let Some((_, rc0)) = utf8_decode(data, needle) else {
            needle += 1;
            continue;
        };
        let addr_aligned = (cfg.base + needle as u64).is_multiple_of(4);
        let mut str_type = if to - needle > 8 + rc0 {
            let w = |k: usize| data[needle + rc0 + k];
            let mut is_wide32 = needle + rc0 + 2 < to
                && w(0) == 0
                && w(1) == 0
                && w(2) == 0
                && w(3) != 0
                && w(4) == 0;
            if is_wide32 && w(5) == 0 && w(6) == 0 && w(7) != 0 && w(8) != 0 {
                is_wide32 = false;
            }
            if !addr_aligned {
                is_wide32 = false;
            }
            if is_wide32 {
                StrType::Wide32
            } else {
                let is_wide = needle + rc0 + 4 < to
                    && w(0) == 0
                    && w(1) != 0
                    && w(2) == 0
                    && w(3) != 0
                    && w(4) == 0;
                if is_wide {
                    StrType::Wide
                } else {
                    StrType::Ascii
                }
            }
        } else if rc0 > 1 {
            StrType::Utf8
        } else {
            StrType::Ascii
        };
        let str_start = needle;
        let mut emitted: Vec<u8> = Vec::new();
        let mut runes = 0usize;
        let mut i = 0usize;
        while i < MAX_STR && needle < to {
            let (r, mut rc) = match str_type {
                StrType::Wide32 => match utf32_decode(data, needle) {
                    Some((r, _)) => (r, 4),
                    None => (0, 0),
                },
                StrType::Wide => match utf16_decode(data, needle) {
                    Some((r, n)) => (r, if n == 1 { 2 } else { n }),
                    None => (0, 0),
                },
                _ => match utf8_decode(data, needle) {
                    Some((r, n)) => {
                        if n > 1 {
                            str_type = StrType::Utf8;
                        }
                        (r, n)
                    }
                    None => (0, 0),
                },
            };
            if rc == 0 || (ascii_only && r > 0x7f) {
                needle += 1;
                break;
            }
            needle += rc;
            if is_printable(r) && r != 0x5c {
                let mut r = r;
                if str_type == StrType::Wide32 && r == 0xff {
                    r = 0;
                }
                rc = if r == 0 {
                    1
                } else {
                    utf8_encode(r, &mut emitted)
                };
                runes += 1;
            } else if r != 0 && r < 0x100 && escape_letter(r) != 0 {
                emitted.push(b'\\');
                emitted.push(escape_letter(r));
                rc = 2;
                runes += 1;
            } else {
                break;
            }
            i += rc;
        }
        if runes < cfg.min_len && runes >= 2 && str_type == StrType::Ascii && needle < to {
            needle -= 2;
        }
        if runes >= cfg.min_len {
            if matches!(str_type, StrType::Utf8 | StrType::Wide | StrType::Wide32) {
                let (blocks, freq) = block_list(&emitted, str_type == StrType::Wide);
                if let Some(freq) = freq {
                    let num_chars: usize = freq.iter().sum();
                    let actual_ascii = blocks
                        .iter()
                        .zip(freq.iter())
                        .find(|(b, _)| **b == 0)
                        .map(|(_, f)| *f)
                        .unwrap_or(0);
                    let expected = if blocks.is_empty() {
                        0
                    } else {
                        num_chars / blocks.len()
                    };
                    if actual_ascii > expected {
                        ascii_only = true;
                        needle = str_start;
                        continue;
                    }
                }
                if blocks.len() > MAX_BLOCKS {
                    continue;
                }
            }
            if is_pointer(data, cfg, str_start, needle - str_start) {
                continue;
            }
            let mut start = str_start;
            if str_type == StrType::Wide
                && str_start > 1
                && data[str_start - 2] == 0xff
                && data[str_start - 1] == 0xfe
            {
                start -= 2;
            } else if str_type == StrType::Wide32
                && str_start > 3
                && data[str_start - 4] == 0xff
                && data[str_start - 3] == 0xfe
            {
                start -= 4;
            }
            let mut text = emitted;
            while text.last() == Some(&b' ') {
                text.pop();
            }
            out.push((start as u64, String::from_utf8_lossy(&text).into_owned()));
        }
        ascii_only = false;
    }
    out
}

/// Printable strings of at least `min_len` runes in `data`, as
/// (offset, text). Convenience wrapper over [`scan_strings`].
pub fn find_strings(data: &[u8], min_len: usize) -> Vec<(u64, String)> {
    scan_strings(data, &ScanConfig::new(min_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_strings() {
        let data = b"\x00hello\x00hi\x00world!\x01";
        assert_eq!(
            find_strings(data, 4),
            vec![(1, "hello".to_string()), (10, "world!".to_string())]
        );
        assert_eq!(
            find_strings(data, 2),
            vec![
                (1, "hello".to_string()),
                (7, "hi".to_string()),
                (10, "world!".to_string())
            ]
        );
        assert!(find_strings(b"", 4).is_empty());
    }

    #[test]
    fn utf16_strings() {
        let mut data = vec![0u8; 4];
        data.extend("test".encode_utf16().flat_map(|u| u.to_le_bytes()));
        data.extend([0, 0, 0, 0]);
        assert_eq!(find_strings(&data, 4), vec![(4, "test".to_string())]);
        assert!(find_strings(&data, 5).is_empty());
    }

    #[test]
    fn utf32_strings() {
        let mut data = vec![0u8; 4];
        data.extend("test".chars().flat_map(|c| (c as u32).to_le_bytes()));
        data.extend([0, 0, 0, 0]);
        assert_eq!(find_strings(&data, 4), vec![(4, "test".to_string())]);
        assert!(find_strings(&data, 5).is_empty());
    }

    #[test]
    fn escapes_and_tail_trim() {
        let data = b"\x00  padded \x00a\nbc\x00\x07\x08\x0b\x0c\x1b\x00";
        assert_eq!(
            find_strings(data, 4),
            vec![
                (1, "  padded".to_string()),
                (11, "a\\nbc".to_string()),
                (16, "\\a\\b\\v\\f\\e".to_string()),
            ]
        );
    }

    #[test]
    fn utf8_strings() {
        let data = b"F\xc3\x9fG\x00HHHH\xe2\x82\xac\x00TTTT\xc3\xa9\xc3\xa8\x00UUUU\xf0\x9f\x98\x80\x00VVVV\xc0\xaf\x00WWWW\xed\xa0\x80\x00XXXX\xe2\x82\x00";
        assert_eq!(
            find_strings(data, 4),
            vec![
                (5, "HHHH\u{20ac}".to_string()),
                (13, "TTTT\u{e9}\u{e8}".to_string()),
                (22, "UUUU\u{1f600}".to_string()),
                (31, "VVVV".to_string()),
                (38, "WWWW".to_string()),
                (46, "XXXX".to_string()),
            ]
        );
    }

    #[test]
    fn min_length_applies_to_raw_run() {
        let data = b"\x00@\"\xc6\x84 \x00abc \x00";
        assert_eq!(
            find_strings(data, 4),
            vec![(1, "@\"\u{184}".to_string()), (7, "abc".to_string())]
        );
    }

    #[test]
    fn utf16_with_escape_and_trim() {
        let mut data = Vec::new();
        data.extend("  hi\nthere ".encode_utf16().flat_map(|u| u.to_le_bytes()));
        data.extend([0, 0]);
        assert_eq!(
            find_strings(&data, 4),
            vec![(0, "  hi\\nthere".to_string())]
        );
    }

    #[test]
    fn wide_run_with_non_ascii_tail() {
        let mut data = b"\x1d\xfa\x02\x00".to_vec();
        data.extend("AZaz".encode_utf16().flat_map(|u| u.to_le_bytes()));
        data.extend([0xaa, 0x00, 0xaa, 0x00, 0xb5, 0x00]);
        assert_eq!(find_strings(&data, 4), vec![(4, "AZaz".to_string())]);
        data.extend([0xb5, 0x00]);
        assert_eq!(find_strings(&data, 4), vec![(4, "AZazªªµµ".to_string())]);
    }

    #[test]
    fn long_runs_split_at_cap() {
        let mut data = vec![0u8];
        data.extend(b"A".repeat(5000));
        data.push(0);
        let found = find_strings(&data, 4);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].1.len(), 4096);
        assert_eq!(found[1], (4097, "A".repeat(904)));
        let mut wide = vec![0u8];
        wide.extend(
            "A".encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<_>>()
                .repeat(5000),
        );
        wide.extend([0, 0]);
        let found = find_strings(&wide, 4);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].1.len(), 4096);
        assert_eq!(found[1].0, 8193);
    }

    #[test]
    fn all_spaces_emit_empty() {
        assert_eq!(
            find_strings(b"\x00      \x00", 4),
            vec![(1, "".to_string())]
        );
    }

    #[test]
    fn ascii_backup_finds_wide() {
        let mut data = b"\x00ab".to_vec();
        data.extend("test".encode_utf16().flat_map(|u| u.to_le_bytes()));
        data.extend([0, 0]);
        assert_eq!(find_strings(&data, 4), vec![(3, "test".to_string())]);
    }
    #[test]
    fn backslash_rune() {
        assert_eq!(
            find_strings(b"\x00a\\bcd\x00", 4),
            vec![(1, "a\\\\bcd".to_string())]
        );
        assert_eq!(
            find_strings(b"\x00+\\l0\x00", 4),
            vec![(1, "+\\\\l0".to_string())]
        );
    }
}

use rayon::prelude::*;

use crate::error::{Error, Result};

/// A byte pattern where each byte is either exact or a wildcard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    bytes: Vec<u8>,
    mask: Vec<bool>, // true = exact byte, false = wildcard
}

impl Pattern {
    pub fn new(bytes: Vec<u8>, mask: Vec<bool>) -> Result<Self> {
        if bytes.len() != mask.len() {
            return Err(Error::InvalidPattern(
                "bytes and mask lengths differ".into(),
            ));
        }
        if bytes.is_empty() {
            return Err(Error::InvalidPattern("empty pattern".into()));
        }
        Ok(Self { bytes, mask })
    }

    pub fn exact(bytes: &[u8]) -> Result<Self> {
        Self::new(bytes.to_vec(), vec![true; bytes.len()])
    }

    /// Parse hex with `??` wildcards, e.g. `"48 ?? 89 e5"`.
    pub fn from_hex(s: &str) -> Result<Self> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();
        for tok in s.split_whitespace() {
            if tok == "??" || tok == "?" {
                bytes.push(0);
                mask.push(false);
            } else if tok.len() == 2 {
                let hi = hex_nibble(tok.as_bytes()[0])?;
                let lo = hex_nibble(tok.as_bytes()[1])?;
                bytes.push((hi << 4) | lo);
                mask.push(true);
            } else {
                return Err(Error::InvalidPattern(format!("bad token '{tok}'")));
            }
        }
        Self::new(bytes, mask)
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn matches_at(&self, data: &[u8], at: usize) -> bool {
        if at + self.bytes.len() > data.len() {
            return false;
        }
        self.bytes
            .iter()
            .zip(&self.mask)
            .enumerate()
            .all(|(i, (&b, &exact))| !exact || data[at + i] == b)
    }

    /// First exact byte in the pattern, for skipping ahead.
    fn first_exact(&self) -> Option<(usize, u8)> {
        self.bytes
            .iter()
            .zip(&self.mask)
            .enumerate()
            .find(|(_, (_, exact))| **exact)
            .map(|(i, (&b, _))| (i, b))
    }

    /// All match offsets, in order.
    pub fn find_all(&self, data: &[u8]) -> Vec<u64> {
        let mut out = Vec::new();
        if data.len() < self.bytes.len() {
            return out;
        }
        let limit = data.len() - self.bytes.len();
        match self.first_exact() {
            Some((skip, first)) => {
                // The exact byte sits at pattern index `skip`, so it may
                // appear as far as `limit + skip` in the data.
                let max_cand = limit + skip;
                let mut at = 0usize;
                while at <= max_cand {
                    match memchr(&data[at..=max_cand], first) {
                        Some(rel) => {
                            let cand = at + rel;
                            if cand < skip {
                                at = cand + 1;
                                continue;
                            }
                            let pos = cand - skip;
                            if pos <= limit && self.matches_at(data, pos) {
                                out.push(pos as u64);
                            }
                            at = cand + 1;
                        }
                        None => break,
                    }
                }
            }
            None => {
                for pos in 0..=limit {
                    if self.matches_at(data, pos) {
                        out.push(pos as u64);
                    }
                }
            }
        }
        out
    }

    /// Parallel search; results are in the same order as `find_all`.
    pub fn find_all_par(&self, data: &[u8]) -> Vec<u64> {
        if data.len() < 1 << 20 || data.len() < self.bytes.len() {
            return self.find_all(data);
        }
        let chunk = 1 << 20;
        let overlap = self.bytes.len() - 1;
        let n_chunks = data.len().div_ceil(chunk);
        let results: Vec<Vec<u64>> = (0..n_chunks)
            .into_par_iter()
            .map(|i| {
                let start = i * chunk;
                let end = ((i + 1) * chunk + overlap).min(data.len());
                let base = start as u64;
                self.find_all(&data[start..end])
                    .into_iter()
                    .map(|o| o + base)
                    .collect()
            })
            .collect();
        results.into_iter().flatten().collect()
    }

    pub fn find_first(&self, data: &[u8]) -> Option<u64> {
        self.find_all(data).into_iter().next()
    }
}

fn memchr(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

fn hex_nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::InvalidPattern(format!("bad hex digit '{c}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_search() {
        let p = Pattern::exact(b"hello").unwrap();
        let data = b"say hello hello world";
        assert_eq!(p.find_all(data), vec![4, 10]);
        assert_eq!(p.find_first(data), Some(4));
        let w = Pattern::from_hex("68 65 ?? 6c 6f").unwrap();
        assert_eq!(w.find_all(data), vec![4, 10]);
        let all_wild = Pattern::from_hex("?? ??").unwrap();
        assert_eq!(all_wild.find_all(b"abc"), vec![0, 1]);
        assert_eq!(all_wild.find_all_par(b"abc"), vec![0, 1]);
        assert!(Pattern::from_hex("").is_err());
        assert!(Pattern::from_hex("6").is_err());
        assert!(Pattern::from_hex("zz").is_err());
        assert!(Pattern::exact(b"").is_err());
    }

    #[test]
    fn parallel_matches_serial() {
        let mut data = vec![0u8; 3_000_000];
        let p = Pattern::exact(b"needle").unwrap();
        for pos in [0usize, 1_048_570, 2_097_152, 2_999_994] {
            data[pos..pos + 6].copy_from_slice(b"needle");
        }
        assert_eq!(p.find_all(&data), p.find_all_par(&data));
        assert_eq!(p.find_all(&data), vec![0, 1_048_570, 2_097_152, 2_999_994]);
    }
}

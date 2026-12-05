//! RC4 stream cipher and XOR transforms.

/// RC4 with optional key-scheduling drop.
pub struct Rc4 {
    s: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty(), "RC4 key must not be empty");
        let mut s = [0u8; 256];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + usize::from(s[i]) + usize::from(key[i % key.len()])) % 256;
            s.swap(i, j);
        }
        Self { s, i: 0, j: 0 }
    }

    /// Drop the first `n` keystream bytes (RC4-drop).
    pub fn drop(&mut self, n: usize) {
        for _ in 0..n {
            self.next_byte();
        }
    }

    fn next_byte(&mut self) -> u8 {
        self.i = (self.i + 1) % 256;
        self.j = (self.j + usize::from(self.s[self.i])) % 256;
        self.s.swap(self.i, self.j);
        self.s[(usize::from(self.s[self.i]) + usize::from(self.s[self.j])) % 256]
    }

    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter().map(|&b| b ^ self.next_byte()).collect()
    }
}

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    Rc4::new(key).apply(data)
}

/// XOR every byte with a single key byte.
pub fn xor_single(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|&b| b ^ key).collect()
}

/// XOR with a repeating multi-byte key.
pub fn xor_repeating(data: &[u8], key: &[u8]) -> Vec<u8> {
    assert!(!key.is_empty(), "XOR key must not be empty");
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

/// Score a single-byte XOR decode as English-like text (higher is better).
pub fn xor_single_score(data: &[u8]) -> (u8, f64) {
    let mut best = (0u8, f64::NEG_INFINITY);
    for key in 0..=255u8 {
        let decoded = xor_single(data, key);
        let score = english_score(&decoded);
        if score > best.1 {
            best = (key, score);
        }
    }
    best
}

fn english_score(data: &[u8]) -> f64 {
    data.iter()
        .map(|&b| {
            if b == b' ' {
                3.0
            } else if matches!(b, b'e' | b'E' | b't' | b'T' | b'a' | b'A' | b'o' | b'O') {
                2.0
            } else if b.is_ascii_alphabetic() || matches!(b, b'.' | b',' | b'\'' | b'\n') {
                1.0
            } else if (0x20..=0x7e).contains(&b) {
                0.0
            } else {
                -5.0
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_vector() {
        // RFC 6229 vector: key "Key", plaintext "Plaintext".
        let out = rc4(b"Key", b"Plaintext");
        assert_eq!(out, [0xbb, 0xf3, 0x16, 0xe8, 0xd9, 0x40, 0xaf, 0x0a, 0xd3]);
    }

    #[test]
    fn rc4_roundtrip() {
        let data = b"some secret bytes";
        assert_eq!(rc4(b"pass", &rc4(b"pass", data)), data);
    }

    #[test]
    fn xor_roundtrip_and_break() {
        let data = b"hello world, this is a test";
        let enc = xor_single(data, 0x42);
        let (key, _) = xor_single_score(&enc);
        assert_eq!(key, 0x42);
        assert_eq!(xor_repeating(&xor_repeating(data, b"key"), b"key"), data);
    }
}

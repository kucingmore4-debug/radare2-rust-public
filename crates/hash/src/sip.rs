//! SipHash-2-4 with the reference's fixed key
//! (`libr/muta/hash/sip.c`, key `b5d4c9eb79104a796fec8b1b428781d4`
//! big-endian), streaming over arbitrary input.

const fn rotl(x: u64, b: u32) -> u64 {
    x.rotate_left(b)
}

/// SipHash-2-4 state; `update`/`finish` mirror the reference's
/// `r_hash_sip` exactly, including its key.
pub struct SipHash {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    buf: [u8; 8],
    buf_len: usize,
    total_len: u64,
}

macro_rules! sipround {
    ($s:ident) => {
        $s.v0 = $s.v0.wrapping_add($s.v1);
        $s.v1 = rotl($s.v1, 13) ^ $s.v0;
        $s.v0 = rotl($s.v0, 32);
        $s.v2 = $s.v2.wrapping_add($s.v3);
        $s.v3 = rotl($s.v3, 16) ^ $s.v2;
        $s.v0 = $s.v0.wrapping_add($s.v3);
        $s.v3 = rotl($s.v3, 21) ^ $s.v0;
        $s.v2 = $s.v2.wrapping_add($s.v1);
        $s.v1 = rotl($s.v1, 17) ^ $s.v2;
        $s.v2 = rotl($s.v2, 32);
    };
}

impl SipHash {
    pub fn new() -> Self {
        // k0 = 0x794a1079ebc9d4b5, k1 = 0xd48187421b8bec6f, folded
        // into the SipHash initial constants, as in the reference.
        Self {
            v0: 0x0a25_7d1c_9bba_b1c0,
            v1: 0xb0ee_f523_75ef_8302,
            v2: 0x1533_771c_85ac_a6d4,
            v3: 0xa0e4_e320_62ff_891c,
            buf: [0; 8],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        sipround!(self);
        sipround!(self);
        self.v0 ^= m;
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 8 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 8 {
                let m = u64::from_le_bytes(self.buf);
                self.buf_len = 0;
                self.compress(m);
            }
        }
        while data.len() >= 8 {
            let (block, rest) = data.split_at(8);
            self.compress(u64::from_le_bytes(block.try_into().unwrap()));
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finish(&self) -> u64 {
        let mut s = Self {
            v0: self.v0,
            v1: self.v1,
            v2: self.v2,
            v3: self.v3,
            buf: self.buf,
            buf_len: self.buf_len,
            total_len: self.total_len,
        };
        let mut b = s.total_len << 56;
        for (i, &byte) in s.buf[..s.buf_len].iter().enumerate() {
            b |= (byte as u64) << (8 * i);
        }
        s.v3 ^= b;
        sipround!(s);
        sipround!(s);
        s.v0 ^= b;
        s.v2 ^= 0xff;
        sipround!(s);
        sipround!(s);
        sipround!(s);
        sipround!(s);
        s.v0 ^ s.v1 ^ s.v2 ^ s.v3
    }
}

impl Default for SipHash {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot SipHash-2-4 with the reference key.
pub fn siphash(data: &[u8]) -> u64 {
    let mut h = SipHash::new();
    h.update(data);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors() {
        // From a harness calling the reference's own `r_hash_sip`.
        assert_eq!(siphash(b""), 0xb2bb_69bb_0a2a_c0f1);
        assert_eq!(siphash(b"a"), 0x68d3_131d_3c07_6e28);
        assert_eq!(siphash(b"abc"), 0xf8d6_30d7_7a4e_a22c);
        assert_eq!(siphash(b"hello"), 0xed59_15c0_290f_09b0);
        assert_eq!(siphash(b"hello world"), 0x3749_826a_3809_87e1);
        assert_eq!(siphash(b"123456789"), 0xff43_54b4_ef06_bff8);
        assert_eq!(siphash(&b"hello world ".repeat(100)), 0x7391_dc63_4208_1947);
    }

    #[test]
    fn streaming_matches_oneshot() {
        let mut h = SipHash::new();
        h.update(b"hello ");
        h.update(b"world");
        assert_eq!(h.finish(), siphash(b"hello world"));
        let mut h = SipHash::new();
        for chunk in b"hello world".chunks(3) {
            h.update(chunk);
        }
        assert_eq!(h.finish(), siphash(b"hello world"));
    }
}

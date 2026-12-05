//! ssdeep fuzzy hashing, as in the reference's `r_hash_ssdeep`
//! (`libr/muta/hash/ssdeep.c`): a rolling hash splits the input into
//! blocks, each block contributes one base64 character to one of two
//! hashes, and the result is `blocksize:hash1:hash2`.

const BLOCK_MIN: usize = 3;
const ROLLING_WINDOW: usize = 7;
const HASH_PRIME: u32 = 0x0100_0193;
const HASH_INIT: u32 = 0x2802_1967;
const SPAM_SUM_LENGTH: usize = 64;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Clone)]
struct State {
    window: [u8; ROLLING_WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    bh1: u32,
    bh2: u32,
    n: usize,
    bs: usize,
    hs1: [u8; SPAM_SUM_LENGTH + 1],
    hs1_len: usize,
    hs2: [u8; SPAM_SUM_LENGTH / 2 + 1],
    hs2_len: usize,
}

impl State {
    fn new(bs: usize) -> Self {
        Self {
            window: [0; ROLLING_WINDOW],
            h1: 0,
            h2: 0,
            h3: 0,
            bh1: HASH_INIT,
            bh2: HASH_INIT,
            n: 0,
            bs,
            hs1: [0; SPAM_SUM_LENGTH + 1],
            hs1_len: 0,
            hs2: [0; SPAM_SUM_LENGTH / 2 + 1],
            hs2_len: 0,
        }
    }

    fn roll_sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }

    fn process_byte(&mut self, b: u8) {
        self.bh1 = self.bh1.wrapping_mul(HASH_PRIME) ^ u32::from(b);
        self.bh2 = self.bh2.wrapping_mul(HASH_PRIME) ^ u32::from(b);
        // Rolling hash over the last ROLLING_WINDOW bytes.
        self.h2 = self.h2.wrapping_sub(self.h1);
        self.h2 = self.h2.wrapping_add(ROLLING_WINDOW as u32 * u32::from(b));
        self.h1 = self.h1.wrapping_add(u32::from(b));
        self.h1 = self.h1.wrapping_sub(u32::from(self.window[self.n]));
        self.window[self.n] = b;
        self.n += 1;
        if self.n == ROLLING_WINDOW {
            self.n = 0;
        }
        self.h3 = self.h3.wrapping_shl(5) ^ u32::from(b);

        let rh = self.roll_sum();
        if rh as usize % self.bs == self.bs - 1 {
            // When full, the slot after the end keeps the last piece hash.
            self.hs1[self.hs1_len] = B64[(self.bh1 % 64) as usize];
            if self.hs1_len < SPAM_SUM_LENGTH - 1 {
                self.hs1_len += 1;
                self.bh1 = HASH_INIT;
            }
            let bs2 = self.bs * 2;
            if rh as usize % bs2 == bs2 - 1 {
                self.hs2[self.hs2_len] = B64[(self.bh2 % 64) as usize];
                if self.hs2_len < SPAM_SUM_LENGTH / 2 - 1 {
                    self.hs2_len += 1;
                    self.bh2 = HASH_INIT;
                }
            }
        }
    }
}

fn block_size(n: usize) -> usize {
    let mut bs = BLOCK_MIN;
    while bs * SPAM_SUM_LENGTH < n {
        bs *= 2;
    }
    bs
}

/// Fuzzy hash of `data`, e.g. `3:uG:uG` for `b"abc"`.
pub fn ssdeep(data: &[u8]) -> String {
    let mut state = State::new(block_size(data.len()));
    loop {
        for &b in data {
            state.process_byte(b);
        }
        if state.bs > BLOCK_MIN && state.hs1_len < SPAM_SUM_LENGTH / 2 {
            // Retry with half the block size from a clean state.
            state = State::new(state.bs / 2);
        } else {
            if state.roll_sum() != 0 {
                // Finalize the hash string with the remaining data.
                state.hs1[state.hs1_len] = B64[(state.bh1 % 64) as usize];
                state.hs1_len += 1;
                state.hs2[state.hs2_len] = B64[(state.bh2 % 64) as usize];
                state.hs2_len += 1;
            } else {
                if state.hs1[state.hs1_len] != 0 {
                    state.hs1_len += 1;
                }
                if state.hs2[state.hs2_len] != 0 {
                    state.hs2_len += 1;
                }
            }
            break;
        }
    }
    format!(
        "{}:{}:{}",
        state.bs,
        String::from_utf8_lossy(&state.hs1[..state.hs1_len]),
        String::from_utf8_lossy(&state.hs2[..state.hs2_len]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors() {
        // From the reference `rahash2 -a ssdeep`.
        assert_eq!(ssdeep(b"abc"), "3:uG:uG");
        assert_eq!(ssdeep(b"hello"), "3:iKn:p");
        assert_eq!(ssdeep(b""), "3::");
        assert_eq!(
            ssdeep(&b"hello world ".repeat(100)),
            "6:rJPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHPHP9:n"
        );
    }

    #[test]
    fn similar_inputs_share_a_prefix() {
        let a = ssdeep(b"hello world, this is a test of the fuzzy hash");
        let b = ssdeep(b"hello world, this is a test of the fuzzy hasX");
        let ha = a.split(':').nth(1).unwrap();
        let hb = b.split(':').nth(1).unwrap();
        // Only the final block differs, so the hashes share a long prefix.
        let common = ha
            .chars()
            .zip(hb.chars())
            .take_while(|(x, y)| x == y)
            .count();
        assert!(common >= 12, "{a} vs {b}");
    }
}

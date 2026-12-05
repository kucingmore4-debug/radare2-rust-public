//! Shannon entropy and byte-distribution statistics.

/// Shannon entropy in bits per byte, 0.0..=8.0.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Byte value histogram (256 counts).
pub fn histogram(data: &[u8]) -> [u64; 256] {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    counts
}

/// Chi-squared statistic against a uniform distribution; large values
/// mean the data is far from uniform.
pub fn chi_squared_uniform(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let expected = data.len() as f64 / 256.0;
    histogram(data)
        .iter()
        .map(|&c| {
            let d = c as f64 - expected;
            d * d / expected
        })
        .sum()
}

/// Fraction of bytes that are printable ASCII.
pub fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let printable = data
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\t')
        .count();
    printable as f64 / data.len() as f64
}

/// Rough packed/encrypted verdict: high entropy + low printability.
pub fn looks_packed_or_encrypted(data: &[u8]) -> bool {
    shannon_entropy(data) > 7.5 && printable_ratio(data) < 0.5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_basics() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert!((shannon_entropy(&[0u8; 100]) - 0.0).abs() < 1e-9);
        let uniform: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-9);
        assert!(looks_packed_or_encrypted(&uniform));
        assert!(!looks_packed_or_encrypted(b"plain english text here"));
    }
}

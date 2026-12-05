/// Extract `width` bits starting at bit `offset` (LSB = 0).
pub fn bitfield(value: u64, offset: u32, width: u32) -> u64 {
    if width == 0 || offset >= 64 {
        return 0;
    }
    let width = width.min(64 - offset);
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    (value >> offset) & mask
}

/// Sign-extend the low `width` bits of `value` to a full i64.
pub fn sign_extend(value: u64, width: u32) -> i64 {
    if width == 0 || width >= 64 {
        return value as i64;
    }
    let shift = 64 - width;
    ((value << shift) as i64) >> shift
}

pub fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    value
        .checked_add(align - 1)
        .map_or(u64::MAX, |v| v & align.wrapping_neg())
}

pub fn align_down(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    value & align.wrapping_neg()
}

pub fn is_power_of_two(value: u64) -> bool {
    value != 0 && value & (value - 1) == 0
}

pub fn popcount(value: u64) -> u32 {
    value.count_ones()
}

pub fn rotate_left(value: u64, bits: u32) -> u64 {
    value.rotate_left(bits)
}

pub fn rotate_right(value: u64, bits: u32) -> u64 {
    value.rotate_right(bits)
}

/// Byte-swap a value of `width` bytes (1, 2, 4 or 8).
pub fn bswap(value: u64, width: u32) -> u64 {
    match width {
        1 => value & 0xff,
        2 => (value as u16).swap_bytes() as u64,
        4 => (value as u32).swap_bytes() as u64,
        _ => value.swap_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_ops() {
        assert_eq!(bitfield(0b1011_0110, 1, 4), 0b1011);
        assert_eq!(bitfield(0xff, 0, 64), 0xff);
        assert_eq!(bitfield(0xff, 0, 0), 0);
        assert_eq!(sign_extend(0b1111, 4), -1);
        assert_eq!(sign_extend(0b0111, 4), 7);
        assert_eq!(align_up(13, 8), 16);
        assert_eq!(align_up(16, 8), 16);
        assert_eq!(align_down(13, 8), 8);
        assert!(is_power_of_two(8));
        assert!(!is_power_of_two(0));
        assert!(!is_power_of_two(12));
        assert_eq!(popcount(0b1011), 3);
        assert_eq!(rotate_left(1, 1), 2);
        assert_eq!(bswap(0x1234, 2), 0x3412);
        assert_eq!(bswap(0x12345678, 4), 0x78563412);
    }
}

use r2util::Endian;

/// A scalar value to search for, in either endianness.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SearchValue {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl SearchValue {
    fn to_bytes(self, endian: Endian) -> Vec<u8> {
        match (self, endian) {
            (SearchValue::U8(v), _) => vec![v],
            (SearchValue::U16(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::U16(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::U32(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::U32(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::U64(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::U64(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::I16(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::I16(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::I32(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::I32(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::I64(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::I64(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::F32(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::F32(v), Endian::Big) => v.to_be_bytes().to_vec(),
            (SearchValue::F64(v), Endian::Little) => v.to_le_bytes().to_vec(),
            (SearchValue::F64(v), Endian::Big) => v.to_be_bytes().to_vec(),
        }
    }
}

/// All offsets where the value's byte encoding appears.
pub fn search_value(data: &[u8], value: SearchValue, endian: Endian) -> Vec<u64> {
    let needle = value.to_bytes(endian);
    let mut out = Vec::new();
    if needle.is_empty() || data.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let mut at = 0usize;
    let limit = data.len() - needle.len();
    while at <= limit {
        match data[at..=limit].iter().position(|&b| b == first) {
            Some(rel) => {
                let pos = at + rel;
                if pos <= limit && data[pos..pos + needle.len()] == needle[..] {
                    out.push(pos as u64);
                }
                at = pos + 1;
            }
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_search() {
        let data = [0x78u8, 0x56, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12];
        assert_eq!(
            search_value(&data, SearchValue::U32(0x12345678), Endian::Little),
            vec![0, 4]
        );
        assert_eq!(
            search_value(&data, SearchValue::U32(0x12345678), Endian::Big),
            Vec::<u64>::new()
        );
        assert_eq!(
            search_value(&data, SearchValue::U16(0x5678), Endian::Little),
            vec![0, 4]
        );
        assert_eq!(
            search_value(&data, SearchValue::U8(0x12), Endian::Little),
            vec![3, 7]
        );
        let f = 1.5f32.to_le_bytes();
        let mut d = vec![0u8; 8];
        d[2..6].copy_from_slice(&f);
        assert_eq!(
            search_value(&d, SearchValue::F32(1.5), Endian::Little),
            vec![2]
        );
    }

    #[test]
    fn value_search_empty_and_short() {
        assert_eq!(
            search_value(&[], SearchValue::U32(1), Endian::Little),
            Vec::<u64>::new()
        );
        assert_eq!(
            search_value(&[0x01, 0x00], SearchValue::U32(1), Endian::Little),
            Vec::<u64>::new()
        );
    }
}

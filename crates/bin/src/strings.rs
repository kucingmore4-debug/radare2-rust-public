use r2search::{ScanConfig, pointer_ranges, scan_strings};

use crate::types::{BinString, Section};

fn is_data_section(s: &Section) -> bool {
    s.is_data
        || (s.name.contains("data") && !s.name.contains("rel") && !s.name.contains("pydata"))
        || s.name == "C"
        || s.name.contains("_const")
}

/// Extract printable strings, mapping file offsets to virtual
/// addresses through the scanned section.
///
/// Only data sections are scanned. Files with no sections at all are
/// scanned end to end; files whose sections hold no data section
/// yield no strings.
pub fn extract_strings(
    data: &[u8],
    sections: &[Section],
    min_len: usize,
    bits: u32,
    big_endian: bool,
) -> Vec<BinString> {
    let mut out: Vec<BinString> = Vec::new();
    if sections.is_empty() {
        for (off, value) in scan_strings(data, &ScanConfig::new(min_len)) {
            out.push(BinString { addr: off, value });
        }
        return out;
    }
    let pranges = pointer_ranges(
        &sections
            .iter()
            .map(|s| (s.vaddr, s.vsize))
            .collect::<Vec<_>>(),
        bits,
    );
    let mut budget = data.len() as u64;
    for s in sections.iter().filter(|s| is_data_section(s)) {
        let start = s.paddr;
        if start > data.len() as u64 || s.size > data.len() as u64 - start {
            continue;
        }
        if s.size > budget {
            break;
        }
        budget -= s.size;
        let start = start as usize;
        let end = start + s.size as usize;
        let cfg = ScanConfig {
            min_len,
            base: start as u64,
            pointer_ranges: pranges.clone(),
            big_endian,
        };
        for (off, value) in scan_strings(&data[start..end], &cfg) {
            out.push(BinString {
                addr: s.vaddr.saturating_add(off),
                value,
            });
        }
    }
    out.sort_by_key(|s| s.addr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2io::Perm;

    fn section(name: &str, vaddr: u64, paddr: u64, size: u64) -> Section {
        Section {
            name: name.into(),
            vaddr,
            paddr,
            size,
            vsize: size,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        }
    }

    #[test]
    fn string_vaddr_mapping() {
        let sections = vec![section(".rodata", 0x1000, 0x100, 0x100)];
        let mut data = vec![0u8; 0x200];
        data[0x110..0x115].copy_from_slice(b"hello");
        let found = extract_strings(&data, &sections, 4, 64, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].addr, 0x1010);
        assert_eq!(found[0].value, "hello");
    }

    #[test]
    fn only_data_sections_scanned() {
        let sections = vec![
            section(".text", 0x1000, 0x100, 0x10),
            section(".rodata", 0x2000, 0x200, 0x10),
            section(".data.rel.ro", 0x3000, 0x300, 0x10),
        ];
        let mut data = vec![0u8; 0x400];
        data[0x100..0x108].copy_from_slice(b"in_text\x00");
        data[0x200..0x208].copy_from_slice(b"in_roda\x00");
        data[0x300..0x308].copy_from_slice(b"in_relr\x00");
        let found = extract_strings(&data, &sections, 4, 64, false);
        assert_eq!(
            found.iter().map(|s| s.value.as_str()).collect::<Vec<_>>(),
            vec!["in_roda"]
        );
    }

    #[test]
    fn no_sections_scans_all() {
        let mut data = vec![0u8; 0x200];
        data[0x100..0x108].copy_from_slice(b"in_text\x00");
        let found = extract_strings(&data, &[], 4, 64, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value, "in_text");
    }

    #[test]
    fn sections_without_data_yield_nothing() {
        let sections = vec![section(".text", 0x1000, 0x100, 0x10)];
        let mut data = vec![0u8; 0x200];
        data[0x100..0x108].copy_from_slice(b"in_text\x00");
        let found = extract_strings(&data, &sections, 4, 64, false);
        assert!(found.is_empty());
    }
}

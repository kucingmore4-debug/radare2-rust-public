//! Compiled XTA cache parsing (the `xtac` bin plugin).
//!
//! Faithful port of `libr/bin/p/bin_xtac.c` and
//! `libr/bin/format/xtac/xtac.h` (Windows/ARM JIT translation
//! cache): the 56-byte header, x86->arm64 address pairs, UTF-16
//! module and NT path names, the BLCK stub chain (at most 20
//! stubs, stops on a null or self-looping next pointer) and the
//! XTAC linked list (stops when the meta/offset word is outside
//! 1..=0xfff, steps by the full word times 4). The header
//! validation bounds are the reference's: at most 0xfffff address
//! pairs, names at most 0xfff UTF-16 units, and every table and
//! list pointer inside the file.
//!
//! Sections are the header plus one `blck_code_N` / `trans_code_N`
//! pair per stub. Symbols are `x86.%08x` names of `x86_rva + baddr`
//! at the arm64 RVAs (skipping the `0xffffffff` sums); with no base
//! address set the reference's `baddr` is `UT64_MAX`, so the u32 sum
//! wraps to `x86_rva - 1`. The reference's `fields` and `header`
//! text callbacks have no equivalent in this crate's `BinFile`, so
//! they are not carried.

use crate::parse::BinFile;
use crate::types::{Arch, BinFormat, BinInfo, Section, Symbol, SymbolBind, SymbolKind};
use r2io::Perm;
use r2util::Endian;

const HEADER_SIZE: usize = 56;

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(
        data.get(off..off + 4)
            .unwrap_or(&[0, 0, 0, 0])
            .try_into()
            .unwrap(),
    )
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
struct XtacHeader {
    version: u32,
    is_updated: u32,
    ptr_to_addr_pairs: u32,
    num_of_addr_pairs: u32,
    ptr_to_mod_name: u32,
    size_of_mod_name: u32,
    ptr_to_nt_pname: u32,
    size_of_nt_pname: u32,
    ptr_to_head_blck_stub: u32,
    ptr_to_tail_blck_stub: u32,
    size_of_blck_stub_code: u32,
    ptr_to_xtac_linked_list_head: u32,
    ptr_to_xtac_linked_list_tail: u32,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct BlckStub {
    ptr_to_entry: u32,
    magic: u32,
    offset_to_next_entry: u32,
    ptr_to_next_entry: u32,
    #[allow(dead_code)]
    padding: u32,
}

#[derive(Debug, Default)]
struct Xtac {
    header: XtacHeader,
    address_pairs: Vec<(u32, u32)>,
    #[allow(dead_code)]
    mod_name: String,
    #[allow(dead_code)]
    nt_path_name: String,
    blck_stubs: Vec<BlckStub>,
}

fn utf16_to_string(data: &[u8], off: usize, size: usize) -> Option<String> {
    if size == 0 {
        return Some(String::new());
    }
    let bytes = data.get(off..off + size)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn read_header(data: &[u8]) -> Option<XtacHeader> {
    if data.len() < HEADER_SIZE {
        return None;
    }
    Some(XtacHeader {
        version: le32(data, 4),
        is_updated: le32(data, 8),
        ptr_to_addr_pairs: le32(data, 12),
        num_of_addr_pairs: le32(data, 16),
        ptr_to_mod_name: le32(data, 20),
        size_of_mod_name: le32(data, 24),
        ptr_to_nt_pname: le32(data, 28),
        size_of_nt_pname: le32(data, 32),
        ptr_to_head_blck_stub: le32(data, 36),
        ptr_to_tail_blck_stub: le32(data, 40),
        size_of_blck_stub_code: le32(data, 44),
        ptr_to_xtac_linked_list_head: le32(data, 48),
        ptr_to_xtac_linked_list_tail: le32(data, 52),
    })
}

fn validate_header(data: &[u8], hdr: &XtacHeader) -> bool {
    if hdr.num_of_addr_pairs > 0xfffff
        || hdr.size_of_mod_name > 0xfff * 2
        || hdr.size_of_nt_pname > 0xfff * 2
    {
        return false;
    }
    let size = data.len() as u64;
    let pairs_end = hdr.ptr_to_addr_pairs as u64 + hdr.num_of_addr_pairs as u64 * 8;
    let mod_end = hdr.ptr_to_mod_name as u64 + hdr.size_of_mod_name as u64;
    let nt_end = hdr.ptr_to_nt_pname as u64 + hdr.size_of_nt_pname as u64;
    if pairs_end > size || mod_end > size || nt_end > size {
        return false;
    }
    if hdr.ptr_to_head_blck_stub as u64 > size
        || hdr.ptr_to_tail_blck_stub as u64 > size
        || hdr.ptr_to_xtac_linked_list_head as u64 > size
        || hdr.ptr_to_xtac_linked_list_tail as u64 > size
    {
        return false;
    }
    true
}

fn read_blck_stubs(data: &[u8], hdr: &XtacHeader) -> Option<Vec<BlckStub>> {
    let mut stubs = Vec::new();
    let mut p = hdr.ptr_to_head_blck_stub;
    let mut i = 0u32;
    loop {
        if p == 0 {
            break;
        }
        // A stub header is 16 bytes on disk; the struct's last
        // field is the in-memory entry pointer.
        let buf = data.get(p as usize..p as usize + 16)?;
        let stub = BlckStub {
            magic: le32(buf, 0),
            offset_to_next_entry: le32(buf, 4),
            ptr_to_next_entry: le32(buf, 8),
            padding: le32(buf, 12),
            ptr_to_entry: p,
        };
        stubs.push(stub.clone());
        if p == stub.ptr_to_next_entry {
            break;
        }
        p = stub.ptr_to_next_entry;
        i += 1;
        if i >= 20 {
            break;
        }
    }
    Some(stubs)
}

/// The linked list is only validated (its entries feed the
/// reference's `fields`/`header` text, which this crate does not
/// carry); a malformed list still fails the load, like the
/// reference `r_bin_xtac_init`.
fn read_xtac_linked_list(data: &[u8], hdr: &XtacHeader) -> bool {
    let mut p = hdr.ptr_to_xtac_linked_list_head;
    if p as usize > data.len() {
        return false;
    }
    loop {
        if p == 0 {
            break;
        }
        if data.get(p as usize..p as usize + 4).is_none() {
            return false;
        }
        let meta_and_offset = le32(data, p as usize);
        let meta = (meta_and_offset & 0xF0000000) >> 28;
        let mut p_buffer = p + 4;
        if meta & 0x1 != 0 {
            if data.get(p_buffer as usize..p_buffer as usize + 4).is_none() {
                return false;
            }
            p_buffer += 4;
        }
        if meta & 0x2 != 0 && data.get(p_buffer as usize..p_buffer as usize + 4).is_none() {
            return false;
        }
        let a = meta_and_offset as i32;
        if !(1..=0xfff).contains(&a) {
            break;
        }
        // The reference steps by the full word times 4, metadata
        // bits included.
        p = p.wrapping_add(meta_and_offset.wrapping_mul(4));
        if !(p < data.len() as u32 && p < hdr.ptr_to_addr_pairs) {
            break;
        }
    }
    true
}

fn parse_xtac_obj(data: &[u8]) -> Option<Xtac> {
    if data.len() <= HEADER_SIZE || &data[..4] != b"XTAC" {
        return None;
    }
    let header = read_header(data)?;
    if !validate_header(data, &header) {
        return None;
    }
    let mut address_pairs = Vec::new();
    for i in 0..header.num_of_addr_pairs {
        let off = header.ptr_to_addr_pairs as usize + i as usize * 8;
        let buf = data.get(off..off + 8)?;
        address_pairs.push((le32(buf, 0), le32(buf, 4)));
    }
    let mod_name = utf16_to_string(
        data,
        header.ptr_to_mod_name as usize,
        header.size_of_mod_name as usize,
    )?;
    let nt_path_name = utf16_to_string(
        data,
        header.ptr_to_nt_pname as usize,
        header.size_of_nt_pname as usize,
    )?;
    let blck_stubs = read_blck_stubs(data, &header)?;
    if !read_xtac_linked_list(data, &header) {
        return None;
    }
    Some(Xtac {
        header,
        address_pairs,
        mod_name,
        nt_path_name,
        blck_stubs,
    })
}

pub fn parse_xtac(data: &[u8], extract: bool) -> Option<BinFile> {
    let xtac = parse_xtac_obj(data)?;
    let hdr = &xtac.header;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Xtac,
            arch: Arch::Arm,
            bits: 64,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0x0100000c,
            name: None,
        }),
        ..Default::default()
    };

    out.sections.push(Section {
        name: "header".to_string(),
        vaddr: 0,
        paddr: 0,
        size: 0,
        vsize: hdr.ptr_to_head_blck_stub as u64,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });

    let blck_stub_code_size = hdr.size_of_blck_stub_code + 8;
    // The first code block starts after the first stub header
    // (20 bytes less the 4-byte entry pointer, like the reference).
    let mut ptr_addr = hdr.ptr_to_head_blck_stub + 20 - 4;
    for (i, stub) in xtac.blck_stubs.iter().enumerate() {
        let Some(next_addr) = ptr_addr.checked_add(blck_stub_code_size) else {
            continue;
        };
        out.sections.push(Section {
            name: format!("blck_code_{i}"),
            vaddr: ptr_addr as u64,
            paddr: ptr_addr as u64,
            size: 0,
            vsize: blck_stub_code_size as u64,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        ptr_addr = next_addr;
        if stub.offset_to_next_entry < blck_stub_code_size {
            continue;
        }
        let size_of_trans_code = stub.offset_to_next_entry - blck_stub_code_size;
        let Some(next_addr) = ptr_addr.checked_add(size_of_trans_code) else {
            continue;
        };
        out.sections.push(Section {
            name: format!("trans_code_{i}"),
            vaddr: ptr_addr as u64,
            paddr: ptr_addr as u64,
            size: 0,
            vsize: size_of_trans_code as u64,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        ptr_addr = next_addr;
        let Some(next) = ptr_addr.checked_add(20 - 4) else {
            break;
        };
        ptr_addr = next;
    }

    for (x86_rva, arm64_rva) in xtac.address_pairs.iter() {
        // The reference names the symbol `x86.%08x` of
        // `x86_rva + baddr` (`bin_xtac.c` symbols_vec), where `baddr`
        // is the object's base address — unset (`UT64_MAX`) on a
        // plain open, so the u32 sum wraps to `x86_rva - 1`; with
        // `rabin2 -B 0x1000` the names shift by 0x1000. The
        // `0xffffffff` skip is on the summed value, so an `x86_rva`
        // of 0 is skipped and one of `0xffffffff` is not.
        let x86_vaddr = x86_rva.wrapping_add(u32::MAX);
        let arm_vaddr = *arm64_rva;
        if arm_vaddr == u32::MAX || x86_vaddr == u32::MAX {
            continue;
        }
        out.symbols.push(Symbol {
            name: format!("x86.{x86_vaddr:08x}"),
            addr: arm_vaddr as u64,
            size: 0,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }

    if extract {
        out.strings = crate::strings::extract_strings(data, &out.sections, 4, 64, false);
    }
    Some(out)
}

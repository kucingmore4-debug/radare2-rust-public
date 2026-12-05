//! Apple dyld symbols file parsing (the `symbols` bin plugin).
//!
//! Faithful port of `libr/bin/p/bin_symbols.c` and
//! `libr/bin/format/mach0/coresymbolication.c`: the 0x40-byte
//! header (magic `02 ff 01 ff`), the metadata at 0x40 (cputype
//! -> arch/bits, segment count, name length, the dragons-magic
//! size hack), the `1a2bb2a1` dragons area, and the
//! CoreSymbolication element (segments, sections, symbols, lined
//! symbols, line info, strings). Sections are segments first then
//! sections, perm RX when the name contains `TEXT` else R;
//! symbols are lined symbols first (deduped by paddr) then plain
//! symbols (checked against the seen set but not added to it);
//! a symbol's name is its mangled name when present, else its
//! plain name; `vaddr = pa2va(paddr)`.
//!
//! The reference's `header` JSON (`cs_version`, `size`, `name`,
//! `version`, `uuid`, counts) and its line info have no surface in
//! this crate's `BinFile`, so they are not carried; the `size`
//! callback returning `UT64_MAX` likewise has no equivalent here
//! (the same known divergence as the pdp11 `binsz` note).

use crate::parse::{BinFile, dedupe_section_names};
use crate::types::{Arch, BinFormat, BinInfo, Section, Symbol, SymbolBind, SymbolKind};
use r2io::Perm;
use r2util::Endian;

/// Element header size; segments start at this offset inside the
/// element (`R_CS_EL_OFF_SEGS`).
const EL_OFF_SEGS: usize = 0x58;
/// On-disk record sizes (`R_CS_EL_SIZE_*`).
const EL_SIZE_SEG: usize = 0x20;
const EL_SIZE_SYM: usize = 0x18;
const EL_SIZE_LSYM: usize = 0x24;

fn le_bytes(data: &[u8], off: usize, n: usize) -> Option<u64> {
    let b = data.get(off..off + n)?;
    let mut v = 0u64;
    for (i, &byte) in b.iter().enumerate() {
        v |= (byte as u64) << (8 * i);
    }
    Some(v)
}

fn le32(data: &[u8], off: usize) -> Option<u32> {
    le_bytes(data, off, 4).map(|v| v as u32)
}

/// A NUL-terminated string at `origin + offset` inside `b`
/// (`str_dup_safe`): the origin must be inside the element and the
/// offset inside the remaining bytes, and the string must have
/// length > 0. Returns `None` for an empty or out-of-bounds
/// string.
fn str_dup_safe(b: &[u8], origin: usize, offset: usize) -> Option<String> {
    if origin >= b.len() {
        return None;
    }
    let avail = b.len() - origin;
    if offset >= avail {
        return None;
    }
    let s = &b[origin + offset..];
    let end = s.iter().position(|&c| c == 0)?;
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&s[..end]).into_owned())
}

/// `typeString` in `bin_symbols.c`: cputype -> (arch, bits).
fn arch_bits(cputype: u32) -> (Arch, u32) {
    match cputype {
        12 | 0x0100_000c | 0x0200_000c => (Arch::Arm, if cputype == 12 { 32 } else { 64 }),
        _ => (Arch::X86, 32),
    }
}

/// One parsed CoreSymbolication element.
struct Element {
    segments: Vec<ElementSegment>,
    sections: Vec<ElementSection>,
    /// (paddr, size, name, mangled_name), in file order.
    symbols: Vec<(u32, u32, Option<String>, Option<String>)>,
    /// Lined symbols that survived the parse gates (name, mangled
    /// name and file all present).
    lined_symbols: Vec<(u32, u32, Option<String>, Option<String>)>,
}

struct ElementSegment {
    paddr: u64,
    vaddr: u64,
    size: u64,
    name: Option<String>,
}

struct ElementSection {
    paddr: u64,
    vaddr: u64,
    size: u64,
    name: String,
}

/// `r_coresym_cache_element_pa2va`: the first segment containing
/// `pa`, else `pa` itself.
fn pa2va(segments: &[ElementSegment], pa: u64) -> u64 {
    for seg in segments {
        if pa >= seg.paddr && pa - seg.paddr < seg.size {
            return seg.vaddr + (pa - seg.paddr);
        }
    }
    pa
}

/// Parse the CoreSymbolication element at `off` in `data`
/// (`r_coresym_cache_element_new`). `bits` comes from the
/// metadata cputype.
fn parse_element(data: &[u8], off: usize, bits: u32) -> Option<Element> {
    if bits != 32 && bits != 64 {
        return None;
    }
    let hdr = data.get(off..off + 88)?;
    let version = le32(hdr, 0)?;
    if version != 1 && version != 7 {
        return None;
    }
    let size = le32(hdr, 4)? as usize;
    if size == 0 || size > data.len().saturating_sub(off) {
        return None;
    }
    let n_segments = le32(hdr, 8)? as usize;
    let n_sections = le32(hdr, 12)? as usize;
    let n_symbols = le32(hdr, 16)? as usize;
    let n_lined = le32(hdr, 20)? as usize;
    let n_line_info = le32(hdr, 24)? as usize;
    let p = le32(hdr, 84)?;

    let word_size = (bits / 8) as usize;
    let sect_size = if bits == 32 { 0x10 } else { 0x18 };
    let start_of_sections = n_segments
        .checked_mul(EL_SIZE_SEG)?
        .checked_add(EL_OFF_SEGS)?
        .checked_add(if p != 0 { 8 } else { 0 })?;
    let start_of_symbols = start_of_sections.checked_add(n_sections.checked_mul(sect_size)?)?;
    let start_of_lined = start_of_symbols.checked_add(n_symbols.checked_mul(EL_SIZE_SYM)?)?;
    let start_of_line_info = start_of_lined.checked_add(n_lined.checked_mul(EL_SIZE_LSYM)?)?;
    let start_of_unknown = start_of_line_info.checked_add(n_line_info.checked_mul(0x14)?)?;
    let start_of_strings = start_of_unknown.checked_add(n_symbols.checked_mul(8)?)?;
    if start_of_strings > size {
        return None;
    }
    // Overflow guards, mirroring the reference's `r_mul_overflow`
    // checks on the in-memory record sizes.
    for (n, sz) in [
        (n_segments, 32usize),
        (n_sections, 24),
        (n_symbols, 24),
        (n_lined, 40),
        (n_line_info, 20),
    ] {
        n.checked_mul(sz)?;
    }
    let b = data.get(off..off + size)?;

    // Segments.
    let mut segments = Vec::new();
    let mut page_zero_size = 0u64;
    let mut page_zero_idx = usize::MAX;
    let mut cursor = EL_OFF_SEGS + if p != 0 { 8 } else { 0 };
    for i in 0..n_segments {
        let rec = b.get(cursor..cursor + EL_SIZE_SEG);
        cursor += EL_SIZE_SEG;
        let Some(rec) = rec else {
            segments.push(ElementSegment {
                paddr: 0,
                vaddr: 0,
                size: 0,
                name: None,
            });
            continue;
        };
        let mut paddr = le_bytes(rec, 0, 8).unwrap_or(0);
        let mut vaddr = paddr;
        let mut sz = le_bytes(rec, 8, 8).unwrap_or(0);
        let name_bytes = &rec[16..32];
        let end = name_bytes.iter().position(|&c| c == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
        if name == "__PAGEZERO" {
            page_zero_size = sz;
            page_zero_idx = i;
            paddr = 0;
            vaddr = 0;
            sz = 0;
        }
        segments.push(ElementSegment {
            paddr,
            vaddr,
            size: sz,
            name: Some(name),
        });
    }
    if page_zero_size > 0 {
        for (i, seg) in segments.iter_mut().enumerate() {
            if i != page_zero_idx && seg.vaddr < page_zero_size {
                seg.vaddr += page_zero_size;
            }
        }
    }

    // Sections.
    let mut sections = Vec::new();
    let mut relative_tostrings = false;
    cursor = start_of_sections;
    for i in 0..n_sections {
        let rec = b.get(cursor..cursor + sect_size);
        cursor += sect_size;
        let Some(rec) = rec else {
            sections.push(ElementSection {
                paddr: 0,
                vaddr: 0,
                size: 0,
                name: String::new(),
            });
            continue;
        };
        let paddr = le_bytes(rec, 0, word_size).unwrap_or(0);
        let mut vaddr = paddr;
        if vaddr < page_zero_size {
            vaddr += page_zero_size;
        }
        let size = le_bytes(rec, word_size, word_size).unwrap_or(0);
        let name_off = le_bytes(rec, word_size * 2, word_size).unwrap_or(0) as usize;
        if i == 0 && name_off == 0 {
            relative_tostrings = true;
        }
        let origin = if relative_tostrings {
            start_of_strings
        } else {
            // Relative to the record start: the record's offset
            // inside the element buffer.
            cursor - sect_size
        };
        let name = str_dup_safe(b, origin, name_off).unwrap_or_default();
        sections.push(ElementSection {
            paddr,
            vaddr,
            size,
            name,
        });
    }

    // Plain symbols.
    let mut symbols = Vec::new();
    cursor = start_of_symbols;
    for _ in 0..n_symbols {
        let rec = b.get(cursor..cursor + EL_SIZE_SYM);
        let rec_start = cursor;
        cursor += EL_SIZE_SYM;
        let Some(rec) = rec else {
            symbols.push((0, 0, None, None));
            continue;
        };
        let paddr = le32(rec, 0).unwrap_or(0);
        let size = le32(rec, 4).unwrap_or(0);
        let name_off = le32(rec, 0xc).unwrap_or(0) as usize;
        let mangled_off = le32(rec, 0x10).unwrap_or(0) as usize;
        let origin = if relative_tostrings {
            start_of_strings
        } else {
            rec_start
        };
        let name = str_dup_safe(b, origin, name_off);
        if name.is_none() {
            // The reference leaves the symbol zeroed; it is
            // skipped by `bin_symbol_from_symbol` later.
            symbols.push((0, 0, None, None));
            continue;
        }
        let mangled = str_dup_safe(b, origin, mangled_off);
        symbols.push((paddr, size, name, mangled));
    }

    // Lined symbols: name, mangled name and file must all be
    // present, else the entry stays zeroed (and is skipped later).
    let mut lined_symbols = Vec::new();
    cursor = start_of_lined;
    for _ in 0..n_lined {
        let rec = b.get(cursor..cursor + EL_SIZE_LSYM);
        let rec_start = cursor;
        cursor += EL_SIZE_LSYM;
        let Some(rec) = rec else {
            lined_symbols.push((0, 0, None, None));
            continue;
        };
        let paddr = le32(rec, 0).unwrap_or(0);
        let size = le32(rec, 4).unwrap_or(0);
        let name_off = le32(rec, 0xc).unwrap_or(0) as usize;
        let mangled_off = le32(rec, 0x10).unwrap_or(0) as usize;
        let file_off = le32(rec, 0x18).unwrap_or(0) as usize;
        let origin = if relative_tostrings {
            start_of_strings
        } else {
            rec_start
        };
        let name = str_dup_safe(b, origin, name_off);
        let mangled = str_dup_safe(b, origin, mangled_off);
        let file = str_dup_safe(b, origin, file_off);
        if name.is_none() || mangled.is_none() || file.is_none() {
            lined_symbols.push((0, 0, None, None));
            continue;
        }
        lined_symbols.push((paddr, size, name, mangled));
    }
    // Line info has no CLI surface here; its records only feed the
    // reference's addrline table, so they are not walked.

    Some(Element {
        segments,
        sections,
        symbols,
        lined_symbols,
    })
}

/// `parse_dragons` in `bin_symbols.c`: the dragons area at `off`
/// must have `32..=0xfffff` bytes left, magic `1a2bb2a1` at +0 and
/// +8 (else retry at `off - 8`, still proceeding on a second
/// mismatch), and the element starts at `off + 16`.
fn parse_dragons(data: &[u8], mut off: usize, bits: u32) -> Option<Element> {
    if off >= data.len() {
        return None;
    }
    let remaining = data.len() - off;
    if !(32..=0xfffff).contains(&remaining) {
        return None;
    }
    let magic = [0x1a, 0x2b, 0xb2, 0xa1];
    let mut combo = 0;
    if data.get(off..off + 4) == Some(&magic) {
        combo += 1;
    }
    if data.get(off + 8..off + 12) == Some(&magic) {
        combo += 1;
    }
    if combo != 2 {
        // Hack for C22F7494: retry 8 bytes earlier.
        if off < 8 || data.len() - (off - 8) < remaining {
            return None;
        }
        if data.get(off - 8..off - 4) == Some(&magic) {
            off -= 8;
        }
        // On a second mismatch the reference logs an error but
        // still proceeds with the original offset.
    }
    parse_element(data, off + 16, bits)
}

pub fn parse_symbols(data: &[u8]) -> Option<BinFile> {
    if data.len() < 4 || &data[0..4] != b"\x02\xff\x01\xff" {
        return None;
    }
    // Metadata at 0x40 (`parseMetadata`): cputype, subtype,
    // n_segments, namelen; size = n_segments * 32 + namelen + 16,
    // minus 8 unless the u32 at off + size + 8 is the dragons
    // magic 0xa1b22b1a.
    let md = |o: usize| -> u32 { le32(data, 0x40 + o).unwrap_or(0) };
    let cputype = md(0);
    let n_segments = md(8) as usize;
    let namelen = md(12) as usize;
    let mut md_size = n_segments
        .checked_mul(32)?
        .checked_add(namelen)?
        .checked_add(16)?;
    let check_off = 0x40usize.checked_add(md_size)?.checked_add(8)?;
    if le32(data, check_off).unwrap_or(0) != 0xa1b2_2b1a {
        md_size = md_size.checked_sub(8)?;
    }
    let (arch, bits) = arch_bits(cputype);
    let dragons_off = 0x40usize.checked_add(md_size)?;
    let element = parse_dragons(data, dragons_off, bits)?;

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Symbols,
            arch,
            bits,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: cputype,
            name: None,
        }),
        ..Default::default()
    };

    // Sections: segments first, then sections, in plugin order;
    // the reference's section-name filter runs over the combined
    // vector, so dedupe after concatenating.
    let perm = |name: &str| {
        if name.contains("TEXT") {
            Perm::RX
        } else {
            Perm::R
        }
    };
    let mut combined: Vec<Section> = Vec::new();
    for seg in &element.segments {
        let Some(name) = &seg.name else {
            continue;
        };
        combined.push(Section {
            name: name.clone(),
            vaddr: seg.vaddr,
            paddr: seg.paddr,
            size: seg.size,
            vsize: seg.size,
            perm: perm(name),
            flags: 0,
            is_segment: true,
            is_data: false,
        });
    }
    for sect in &element.sections {
        combined.push(Section {
            name: sect.name.clone(),
            vaddr: sect.vaddr,
            paddr: sect.paddr,
            size: sect.size,
            vsize: sect.size,
            perm: perm(&sect.name),
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    dedupe_section_names(&mut combined);
    for s in combined {
        if s.is_segment {
            out.segments.push(s);
        } else {
            out.sections.push(s);
        }
    }

    // Symbols: lined first (deduped by paddr), then plain
    // (checked against the seen set but not added to it).
    let mut seen: Vec<u64> = Vec::new();
    let push_sym = |out: &mut BinFile,
                    paddr: u32,
                    size: u32,
                    name: Option<String>,
                    mangled: Option<String>| {
        let Some(display) = mangled.or(name) else {
            return;
        };
        out.symbols.push(Symbol {
            name: display,
            addr: pa2va(&element.segments, paddr as u64),
            size: size as u64,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    };
    for (paddr, size, name, mangled) in &element.lined_symbols {
        if seen.contains(&(*paddr as u64)) {
            continue;
        }
        let before = out.symbols.len();
        push_sym(&mut out, *paddr, *size, name.clone(), mangled.clone());
        if out.symbols.len() > before {
            seen.push(*paddr as u64);
        }
    }
    for (paddr, size, name, mangled) in &element.symbols {
        if seen.contains(&(*paddr as u64)) {
            continue;
        }
        push_sym(&mut out, *paddr, *size, name.clone(), mangled.clone());
    }
    Some(out)
}

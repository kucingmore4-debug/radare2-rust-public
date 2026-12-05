//! Microsoft Program Database parsing (the `pdb` bin plugin).
//!
//! Faithful port of `libr/bin/p/bin_pdb.c` and
//! `libr/bin/format/pdb/{pdb,dbi,tpi,stream_pe,omap,gdata.inc}.c`:
//! the MSF 7.00 superblock, the root-stream directory, stream
//! materialization, the info/TPI/DBI streams, the GSYM global
//! stream, the PE section-header streams and the OMAP-from-src
//! remap. Symbols follow `symbols_vec` in `bin_pdb.c`: the name
//! is the MSVC-demangled name when it demangles, else the raw
//! name; `vaddr = baddr + omap_remap(offset + section VA)`,
//! `paddr = offset`, type FUNC iff `symtype == 2` else OBJ, bind
//! GLOBAL, size 0.
//!
//! Two upstream bugs in the installed 6.2.7 build are documented
//! here rather than reproduced, because reproducing them would
//! make the plugin useless and contradict the reference's own
//! parser output (`idp` / `print_gvars`, which is how PDB symbols
//! are actually consumed in r2):
//!
//! * `bin_pdb.c` defines its own `SStreamParseFunc` without the
//!   leading `RBinPdb *pdb` field that `pdb.c`'s version has, so
//!   `symbols_vec` reads `type` at offset 24 — the real `stream`
//!   pointer — and never matches GSYM/SECT_HDR/OMAP. Live
//!   reference `rabin2 -s` therefore shows no PDB symbols for any
//!   file, while a harness calling `r_bin_pdb_parser_with_buf` +
//!   `print_gvars` on the same file finds them all. This port
//!   follows the intended layout (and `print_gvars`).
//! * `r_list_get_nth` stops at the first NULL-data node, so
//!   `types()` (which does `r_list_get_n(pdb_streams, TPI)`)
//!   returns NULL whenever stream 0 is empty/absent — the usual
//!   case, since stream 0 is the old directory. `idp` reports
//!   "There is no tpi stream in current pdb" for such files. The
//!   TPI type records are validated for shape here, but
//!   struct/union/enum `types` extraction is not ported: it has no
//!   CLI surface in this crate.

use crate::msvc::demangle_msvc;
use crate::parse::BinFile;
use crate::types::{Arch, BinFormat, BinInfo, Symbol, SymbolBind, SymbolKind};
use r2util::Endian;

/// The 32-byte MSF 7.00 signature, `bin_pdb.c` `PDB7_SIGNATURE`.
const PDB7_SIGNATURE: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

fn le16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn le32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn count_pages(length: i32, page_size: i32) -> i32 {
    if page_size <= 0 {
        return 0;
    }
    let mut n = length / page_size;
    if length % page_size != 0 {
        n += 1;
    }
    n
}

/// One global symbol from the GSYM stream (`SGlobal` in
/// `format/pdb/types.h`).
#[derive(Debug, Clone)]
struct Global {
    symtype: u32,
    offset: u32,
    segment: u16,
    name: String,
}

/// The DBI stream's debug header (`SDbiDbgHeader`): stream indices,
/// -1 when absent.
#[derive(Debug, Clone, Default)]
struct DbiDbgHeader {
    omap_from_src: i16,
    section_hdr: i16,
    section_hdr_orig: i16,
}

/// The parsed DBI stream: the symbol-record stream index and the
/// debug header.
#[derive(Debug, Clone, Default)]
struct Dbi {
    symrec_stream: i16,
    machine: u16,
    dbg: DbiDbgHeader,
}

/// Parse the 64-byte DBI header, skip the module records and the
/// unparsed sections, then read the 22-byte debug header
/// (`parse_dbi_stream` in `dbi.c`). Returns `None` when the stream
/// is too short or a size field overruns it.
fn parse_dbi(data: &[u8]) -> Option<Dbi> {
    if data.len() < 64 {
        return None;
    }
    let module_size = le32(data, 24)? as usize;
    let seccon_size = le32(data, 28)? as usize;
    let secmap_size = le32(data, 32)? as usize;
    let filinf_size = le32(data, 36)? as usize;
    let tsmap_size = le32(data, 40)? as usize;
    let ecinfo_size = le32(data, 52)? as usize;
    // Module records start at 64 (`sizeof (SDBIHeader) - 2`: the
    // on-disk machine field is 2 bytes, the in-memory enum 4).
    let mut pos = 64usize;
    let skip = module_size
        .checked_add(seccon_size)?
        .checked_add(secmap_size)?
        .checked_add(filinf_size)?
        .checked_add(tsmap_size)?
        .checked_add(ecinfo_size)?;
    pos = pos.checked_add(skip)?;
    let dbg = data.get(pos..pos + 22)?;
    let i16_at =
        |o: usize| -> Option<i16> { dbg.get(o..o + 2).map(|b| i16::from_le_bytes([b[0], b[1]])) };
    Some(Dbi {
        symrec_stream: le16(data, 20)? as i16,
        machine: le16(data, 58)?,
        dbg: DbiDbgHeader {
            // dbg header field order: fpo, exception, fixup,
            // omap_to_src, omap_from_src, section_hdr, token_rid_map,
            // xdata, pdata, new_fpo, section_hdr_orig.
            omap_from_src: i16_at(8)?,
            section_hdr: i16_at(10)?,
            section_hdr_orig: i16_at(20)?,
        },
    })
}

/// Validate the 56-byte TPI header (`parse_tpi_stream` in `tpi.c`):
/// the index range must be sane for the remaining stream size.
/// The type records themselves are walked for shape only (each
/// record is a u16 length plus that many bytes); a malformed
/// record ends the walk without failing the load, like the
/// reference, which only breaks out of its loop on stream error.
fn validate_tpi(data: &[u8]) -> bool {
    if data.len() < 56 {
        return false;
    }
    let idx_begin = le32(data, 8).unwrap_or(0);
    let idx_end = le32(data, 12).unwrap_or(0);
    if idx_end < idx_begin {
        return false;
    }
    let remaining = (data.len() - 56) as u32;
    if idx_end - idx_begin > remaining / 4 {
        return false;
    }
    let mut pos = 56usize;
    for _ in idx_begin..idx_end {
        let Some(len) = le16(data, pos).map(|v| v as usize) else {
            break;
        };
        if len < 2 {
            break;
        }
        pos += 2;
        if len - 2 > data.len().saturating_sub(pos) {
            break;
        }
        pos += len - 2;
    }
    true
}

/// Parse one GSYM record body (`parse_global` in `gdata.inc.c`):
/// `symtype`/`offset`/`segment`, then the name — NUL-terminated
/// for leaf 0x110E (`S_PUB32`), length-prefixed otherwise.
/// Returns `None` when the record is too short or the name has no
/// NUL terminator (0x110E) within the record.
fn parse_global(body: &[u8], leaf: u16) -> Option<Global> {
    if body.len() < 10 {
        return None;
    }
    let symtype = le32(body, 0)?;
    let offset = le32(body, 4)?;
    let segment = le16(body, 8)?;
    let name = if leaf == 0x110E {
        // NUL-terminated (`parse_sctring`): no NUL within the
        // record fails the global.
        let end = body[10..].iter().position(|&b| b == 0)?;
        String::from_utf8_lossy(&body[10..10 + end]).into_owned()
    } else {
        if body.len() < 11 {
            return None;
        }
        let size = (body[10] as usize).min(body.len() - 11);
        String::from_utf8_lossy(&body[11..11 + size]).into_owned()
    };
    Some(Global {
        symtype,
        offset,
        segment,
        name,
    })
}

/// Walk the GSYM stream (`parse_gdata_stream` in `gdata.inc.c`):
/// u16 length-prefixed records; only leaves 0x110E and 0x1009 are
/// globals. A zero length ends the walk; a length under 2 or past
/// the end of the stream fails the whole load, like the reference
/// (`stream_file->error` checked after the parse).
fn parse_gsym(data: &[u8]) -> Option<Vec<Global>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if data.len() - pos < 2 {
            return None;
        }
        let len = le16(data, pos)? as usize;
        pos += 2;
        if len == 0 {
            break;
        }
        if len < 2 || len > data.len() - pos {
            return None;
        }
        let record = &data[pos..pos + len];
        pos += len;
        let leaf = le16(record, 0)?;
        if (leaf == 0x110E || leaf == 0x1009)
            && let Some(g) = parse_global(&record[2..], leaf)
        {
            out.push(g);
        }
    }
    Some(out)
}

/// The PE section-header stream (`parse_pe_stream` in
/// `stream_pe.c`): 40-byte `IMAGE_SECTION_HEADER` records; only
/// `virtual_address` (offset 12) is used by `symbols_vec`.
fn parse_sect_hdrs(data: &[u8]) -> Vec<u32> {
    data.as_chunks::<40>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes([c[12], c[13], c[14], c[15]]))
        .collect()
}

/// The OMAP stream (`parse_omap_stream` in `omap.c`): 8-byte
/// (from, to) pairs.
fn parse_omap(data: &[u8]) -> Vec<(u32, u32)> {
    data.as_chunks::<8>()
        .0
        .iter()
        .map(|c| {
            (
                u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
            )
        })
        .collect()
}

/// `omap_remap` in `omap.c`: binary search for an exact `from`
/// match; -1 when absent, 0 when the entry maps to 0, else
/// `to + (address - from)`. `None` means no OMAP stream at all,
/// which leaves the address unchanged.
fn omap_remap(entries: Option<&[(u32, u32)]>, address: u32) -> i64 {
    let Some(entries) = entries else {
        return address as i64;
    };
    match entries.binary_search_by_key(&address, |e| e.0) {
        Err(_) => -1,
        Ok(i) => {
            let to = entries[i].1;
            if to == 0 {
                0
            } else {
                (to as i64) + (address as i64 - entries[i].0 as i64)
            }
        }
    }
}

/// Materialize the MSF7 streams (`pdb7_parse` +
/// `init_pdb7_root_stream` in `pdb.c`): the superblock, the root
/// index pages, the root stream directory, then each stream's
/// pages concatenated and truncated to its size. Returns `None`
/// when the superblock or directory is malformed.
fn materialize_streams(data: &[u8]) -> Option<Vec<Option<Vec<u8>>>> {
    if data.len() < 52 || data[0..32] != *PDB7_SIGNATURE {
        return None;
    }
    let page_size = le32(data, 32)? as i32;
    let root_size = le32(data, 44)? as i32;
    if root_size <= 0 || !(1..=0xffff).contains(&page_size) {
        return None;
    }
    let file_pages = (data.len() as i32) / page_size;
    let num_root_pages = count_pages(root_size, page_size);
    if num_root_pages > 0xffff || num_root_pages > file_pages {
        return None;
    }
    let num_root_index_pages = count_pages(num_root_pages * 4, page_size);
    if num_root_index_pages > 4096 || num_root_index_pages > file_pages {
        return None;
    }
    // Root-index page numbers live at offset 52 in the superblock.
    let mut root_page_list = Vec::with_capacity(num_root_pages as usize);
    let mut root_page_data = Vec::new();
    for i in 0..num_root_index_pages {
        let page_index = le32(data, 52 + (i as usize) * 4)? as i32;
        if page_index >= file_pages {
            return None;
        }
        let start = (page_index as usize) * (page_size as usize);
        let page = data.get(start..start + page_size as usize)?;
        root_page_data.extend_from_slice(page);
    }
    for i in 0..num_root_pages {
        root_page_list.push(le32(&root_page_data, (i as usize) * 4)?);
    }
    // The root stream directory.
    let mut root = Vec::new();
    for &p in &root_page_list {
        let start = (p as usize) * (page_size as usize);
        root.extend_from_slice(data.get(start..start + page_size as usize)?);
    }
    root.truncate(root_size as usize);
    if root.len() < 4 {
        return None;
    }
    let num_streams = le32(&root, 0)? as usize;
    if num_streams > (root.len() - 4) / 4 {
        return None;
    }
    let mut sizes = Vec::with_capacity(num_streams);
    for i in 0..num_streams {
        let size = le32(&root, 4 + i * 4)? as i32;
        sizes.push(if size == -1 { 0 } else { size });
        if size < -1 {
            return None;
        }
    }
    let mut page_off = 4 + num_streams * 4;
    let mut streams = Vec::with_capacity(num_streams);
    for &size in &sizes {
        let num_pages = count_pages(size, page_size);
        let avail = root.len().checked_sub(page_off)? / 4;
        if num_pages as usize > avail {
            return None;
        }
        let mut bytes = Vec::new();
        for j in 0..num_pages as usize {
            let page_index = le32(&root, page_off + j * 4)? as i32;
            if page_index < 0 || page_index >= file_pages {
                return None;
            }
            let start = (page_index as usize) * (page_size as usize);
            bytes.extend_from_slice(data.get(start..start + page_size as usize)?);
        }
        page_off += (num_pages as usize) * 4;
        bytes.truncate(size as usize);
        streams.push(if size == 0 { None } else { Some(bytes) });
    }
    Some(streams)
}

pub fn parse_pdb(data: &[u8]) -> Option<BinFile> {
    let streams = materialize_streams(data)?;
    // Stream 1 (info) is parsed for validation only; stream 2
    // (TPI) must validate or the whole load fails.
    if let Some(Some(info)) = streams.get(1)
        && info.len() < 32
    {
        return None;
    }
    if let Some(Some(tpi)) = streams.get(2)
        && !validate_tpi(tpi)
    {
        return None;
    }
    // Stream 3 (DBI) names the typed streams.
    let dbi = match streams.get(3) {
        Some(Some(dbi_data)) => parse_dbi(dbi_data)?,
        _ => return Some(pdb_info_only()),
    };
    // Typed-stream registration (`fill_list_for_stream_parsing`):
    // first registration wins; index -1 means absent. Registration
    // (named by the DBI) and content (the stream has pages, so its
    // parser ran) are tracked separately: the reference registers
    // the OMAP and section-header parsers even for empty streams,
    // and then every OMAP remap returns -1 and every section
    // lookup misses.
    let stream_at = |idx: i16| -> Option<&[u8]> {
        if idx < 0 {
            return None;
        }
        streams.get(idx as usize).and_then(|s| s.as_deref())
    };
    let omap_registered = dbi.dbg.omap_from_src >= 0;
    let sects_registered = dbi.dbg.section_hdr >= 0;
    let sects_orig_registered = dbi.dbg.section_hdr_orig >= 0;
    // `None` = not registered; `Some(None)` = registered but its
    // stream has no pages; `Some(Some(..))` = parsed content.
    let omap: Option<Option<Vec<(u32, u32)>>> = if omap_registered {
        Some(stream_at(dbi.dbg.omap_from_src).map(parse_omap))
    } else {
        None
    };
    let sects: Option<Vec<u32>> = if sects_registered {
        Some(
            stream_at(dbi.dbg.section_hdr)
                .map(parse_sect_hdrs)
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let sects_orig: Option<Vec<u32>> = if sects_orig_registered {
        Some(
            stream_at(dbi.dbg.section_hdr_orig)
                .map(parse_sect_hdrs)
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let gsym = stream_at(dbi.symrec_stream).and_then(parse_gsym);
    let mut out = pdb_info_only();
    out.info.as_mut().unwrap().machine = dbi.machine as u32;

    let Some(globals) = gsym else {
        return Some(out);
    };
    // `pe_stream`: the orig section headers when both an OMAP and
    // orig headers are registered, else the plain headers.
    let pe_stream = if omap_registered && sects_orig.is_some() {
        sects_orig.as_ref()
    } else {
        sects.as_ref()
    };
    let Some(pe_stream) = pe_stream else {
        return Some(out);
    };
    for g in &globals {
        let idx = g.segment as i32 - 1;
        if idx < 0 || idx as usize >= pe_stream.len() {
            continue;
        }
        let section_va = pe_stream[idx as usize];
        let address = g.offset.wrapping_add(section_va);
        let remapped = match &omap {
            // No OMAP stream at all: the address is unchanged.
            None => address as i64,
            // Registered but no pages: the reference's zeroed
            // stream has count 0, so every remap misses.
            Some(None) => -1,
            Some(Some(entries)) => omap_remap(Some(entries.as_slice()), address),
        };
        let vaddr = remapped as u64;
        let name = demangle_msvc(&g.name).unwrap_or_else(|| g.name.clone());
        out.symbols.push(Symbol {
            name,
            addr: vaddr,
            size: 0,
            kind: if g.symtype == 2 {
                SymbolKind::Func
            } else {
                SymbolKind::Object
            },
            bind: SymbolBind::Global,
            is_import: false,
        });
    }
    Some(out)
}

/// A PDB with no usable DBI stream (or no GSYM/section streams):
/// info only, no symbols — like the reference, whose `info` is
/// hardcoded (arch x86, bits 64, has_va false).
fn pdb_info_only() -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Pdb,
            arch: Arch::X86,
            bits: 64,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    }
}

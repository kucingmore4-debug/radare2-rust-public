//! Windows minidump parsing (the `mdmp` bin plugin).
//!
//! Faithful port of `libr/bin/p/bin_mdmp.c` and
//! `libr/bin/format/mdmp/mdmp.c` (+ `mdmp_pe.c`), including the
//! reference quirks:
//!
//! * The load fails when the header has no streams, when the stream
//!   directory RVA lies inside the 32-byte header, or when the
//!   header checksum is non-zero.
//! * A stream whose data runs past the end of the file fails the
//!   whole load.
//! * `get_paddr` only matches `Memory64` ranges by exact start, so
//!   module images are only found through the `Memory64` list; a
//!   32-bit dump with only a `Memory` list yields no PE sub-bins.
//! * Embedded PE images are copied with each section header's
//!   `PointerToRawData` patched to its `VirtualAddress` before the
//!   PE parse, so section file offsets are RVAs in the image copy.
//! * Sections are the memory ranges (`Memory_Section`, perm from
//!   the memory-info list, default `R`), the module ranges
//!   (informational, perm 0), and the embedded PE sections
//!   (rebased to the module base, perm from the section
//!   characteristics, no default read bit).
//! * Symbols are the embedded PEs' exports (global, func) and
//!   imports (imported, bind none); imports are also the import
//!   list. Entries are the embedded PEs' entry points, rebased the
//!   way `mdmp_pe_get_entrypoint` does it. TLS callbacks are not
//!   reproduced (they come from the reference PE sdb, which has no
//!   equivalent here).
//! * The OS string and the `mdmp.*` sdb keys have no equivalent in
//!   this crate's `BinInfo`, so they are not carried; arch/bits
//!   come from the system-info stream.

use goblin::Object;

use crate::parse::BinFile;
use crate::types::{
    Arch, BinFormat, BinInfo, Entry, EntryKind, Export, Import, Section, Symbol, SymbolBind,
    SymbolKind,
};
use r2io::Perm;
use r2util::Endian;

const MDMP_MAGIC: &[u8; 6] = b"MDMP\x93\xa7";
const HEADER_SIZE: usize = 32;

const THREAD_LIST: u32 = 3;
const MODULE_LIST: u32 = 4;
const MEMORY_LIST: u32 = 5;
const EXCEPTION: u32 = 6;
const SYSTEM_INFO: u32 = 7;
const THREAD_EX_LIST: u32 = 8;
const MEMORY_64_LIST: u32 = 9;
const COMMENT_A: u32 = 10;
const COMMENT_W: u32 = 11;
const HANDLE_DATA: u32 = 12;
const FUNCTION_TABLE: u32 = 13;
const UNLOADED_MODULE_LIST: u32 = 14;
const MISC_INFO: u32 = 15;
const MEMORY_INFO_LIST: u32 = 16;
const THREAD_INFO_LIST: u32 = 17;
const HANDLE_OPERATION_LIST: u32 = 18;
const TOKEN: u32 = 19;

fn le16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(
        data.get(off..off + 2)
            .unwrap_or(&[0, 0])
            .try_into()
            .unwrap(),
    )
}

fn le32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(
        data.get(off..off + 4)
            .unwrap_or(&[0, 0, 0, 0])
            .try_into()
            .unwrap(),
    )
}

fn le64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(
        data.get(off..off + 8)
            .unwrap_or(&[0; 8])
            .try_into()
            .unwrap(),
    )
}

fn has_bytes(data: &[u8], addr: u64, size: usize) -> bool {
    let addr = addr as usize;
    addr <= data.len() && size <= data.len() - addr
}

/// Clamp a list count to what fits in the stream, like the
/// reference `safe_loop_count`.
fn safe_loop_count(offset: u64, count: u64, item_size: usize, obj_size: usize) -> u32 {
    if item_size == 0 || offset as usize >= obj_size {
        return 0;
    }
    let available = obj_size - offset as usize;
    let max_count = available / item_size;
    count.min(max_count as u64) as u32
}

#[derive(Debug, Clone, Default)]
struct MemoryRange {
    start: u64,
    size: u64,
    /// File offset of the range data (`Memory` list), or 0 for
    /// `Memory64` ranges (whose data starts at `base_rva`).
    rva: u64,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
struct MemoryInfo {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    state: u32,
    protect: u32,
    mem_type: u32,
}

#[derive(Debug, Clone, Default)]
struct Module {
    base_of_image: u64,
    size_of_image: u32,
    module_name_rva: u32,
    version_signature: u32,
    version_ms: u32,
    version_ls: u32,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
struct SystemInfo {
    processor_architecture: u16,
    product_type: u8,
    major_version: u32,
    minor_version: u32,
    build_number: u32,
}

#[derive(Debug, Default)]
#[allow(dead_code)]
struct Mdmp {
    checksum: u32,
    flags: u64,
    memories: Vec<MemoryRange>,
    memories64_base_rva: u64,
    memories64: Vec<MemoryRange>,
    memory_infos: Vec<MemoryInfo>,
    modules: Vec<Module>,
    system_info: Option<SystemInfo>,
}

impl Mdmp {
    /// `r_bin_mdmp_get_paddr`: only `Memory64` ranges, exact start.
    fn get_paddr(&self, vaddr: u64) -> u64 {
        let mut paddr = self.memories64_base_rva;
        for m in &self.memories64 {
            if vaddr == m.start {
                return paddr;
            }
            paddr = paddr.saturating_add(m.size);
        }
        0
    }

    fn get_mem_info(&self, vaddr: u64) -> Option<&MemoryInfo> {
        self.memory_infos
            .iter()
            .find(|m| m.allocation_base != 0 && vaddr == m.base_address)
    }

    /// `r_bin_mdmp_get_perm`: the memory-info protect mapping, or
    /// read-only when there is no memory info for the address.
    fn get_perm(&self, vaddr: u64) -> Perm {
        let Some(info) = self.get_mem_info(vaddr) else {
            return Perm::R;
        };
        match info.protect {
            0x02 => Perm::R,
            0x04 => Perm::RW,
            0x10 => Perm::X,
            0x20 => Perm::RX,
            0x40 => Perm::RWX,
            _ => Perm(0),
        }
    }
}

/// Read a UTF-16LE minidump string at `rva` (length in bytes).
fn read_mdmp_string(data: &[u8], rva: u32) -> Option<String> {
    let rva = rva as usize;
    if rva + 4 > data.len() {
        return None;
    }
    let len = le32(data, rva) as usize;
    if len == 0 || len > 512 {
        return None;
    }
    let start = rva + 4;
    if start + len > data.len() {
        return None;
    }
    let units: Vec<u16> = data[start..start + len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn parse_stream(mdmp: &mut Mdmp, data: &[u8], stream_type: u32, rva: u32, size: u32) -> bool {
    let rva = rva as usize;
    let size = size as usize;
    let stream_end = rva + size;
    if stream_end > data.len() {
        return false;
    }
    match stream_type {
        MODULE_LIST => {
            let count = le32(data, rva);
            let mut offset = rva + 4;
            let max = safe_loop_count(offset as u64, count as u64, 108, stream_end);
            for _ in 0..max {
                if !has_bytes(data, offset as u64, 108) {
                    break;
                }
                mdmp.modules.push(Module {
                    base_of_image: le64(data, offset),
                    size_of_image: le32(data, offset + 8),
                    module_name_rva: le32(data, offset + 20),
                    version_signature: le32(data, offset + 24),
                    version_ms: le32(data, offset + 32),
                    version_ls: le32(data, offset + 36),
                });
                offset += 108;
            }
        }
        MEMORY_LIST => {
            if !has_bytes(data, rva as u64, 4) {
                return true;
            }
            let count = le32(data, rva);
            let mut offset = rva + 4;
            let max = safe_loop_count(offset as u64, count as u64, 16, stream_end);
            for _ in 0..max {
                if !has_bytes(data, offset as u64, 16) {
                    break;
                }
                mdmp.memories.push(MemoryRange {
                    start: le64(data, offset),
                    size: le32(data, offset + 8) as u64,
                    rva: le32(data, offset + 12) as u64,
                });
                offset += 16;
            }
        }
        SYSTEM_INFO => {
            if mdmp.system_info.is_some() {
                return true;
            }
            if !has_bytes(data, rva as u64, 56) {
                return true;
            }
            mdmp.system_info = Some(SystemInfo {
                processor_architecture: le16(data, rva),
                product_type: data.get(rva + 7).copied().unwrap_or(0),
                major_version: le32(data, rva + 8),
                minor_version: le32(data, rva + 12),
                build_number: le32(data, rva + 16),
            });
        }
        MEMORY_64_LIST => {
            if !has_bytes(data, rva as u64, 16) {
                return true;
            }
            let count = le64(data, rva);
            let base_rva = le64(data, rva + 8);
            let mut offset = rva + 16;
            let max = safe_loop_count(offset as u64, count, 16, stream_end);
            mdmp.memories64_base_rva = base_rva;
            for _ in 0..max {
                if !has_bytes(data, offset as u64, 16) {
                    break;
                }
                mdmp.memories64.push(MemoryRange {
                    start: le64(data, offset),
                    size: le64(data, offset + 8),
                    rva: 0,
                });
                offset += 16;
            }
        }
        MEMORY_INFO_LIST => {
            if !has_bytes(data, rva as u64, 16) {
                return true;
            }
            let count = le64(data, rva + 8);
            let mut offset = rva + 16;
            let max = safe_loop_count(offset as u64, count, 48, stream_end);
            for _ in 0..max {
                if !has_bytes(data, offset as u64, 48) {
                    break;
                }
                mdmp.memory_infos.push(MemoryInfo {
                    base_address: le64(data, offset),
                    allocation_base: le64(data, offset + 8),
                    allocation_protect: le32(data, offset + 16),
                    state: le32(data, offset + 32),
                    protect: le32(data, offset + 36),
                    mem_type: le32(data, offset + 40),
                });
                offset += 48;
            }
        }
        // Streams the reference parses only into sdb / raw lists
        // that this crate has no field for: threads, thread-ex,
        // exception, comments, handle data, function table,
        // unloaded modules, misc info, thread info, handle
        // operations and tokens are accepted and ignored.
        THREAD_LIST
        | THREAD_EX_LIST
        | EXCEPTION
        | COMMENT_A
        | COMMENT_W
        | HANDLE_DATA
        | FUNCTION_TABLE
        | UNLOADED_MODULE_LIST
        | MISC_INFO
        | THREAD_INFO_LIST
        | HANDLE_OPERATION_LIST
        | TOKEN => {}
        _ => {}
    }
    true
}

fn parse_mdmp_obj(data: &[u8]) -> Option<Mdmp> {
    if data.len() < HEADER_SIZE || data[..6] != *MDMP_MAGIC {
        return None;
    }
    let number_of_streams = le32(data, 8);
    let stream_directory_rva = le32(data, 12);
    let checksum = le32(data, 16);
    let flags = le64(data, 24);
    if number_of_streams == 0 {
        return None;
    }
    if stream_directory_rva < HEADER_SIZE as u32 {
        return None;
    }
    if checksum != 0 {
        return None;
    }
    let mut mdmp = Mdmp {
        checksum,
        flags,
        ..Default::default()
    };
    let rvadir = stream_directory_rva as usize;
    let bytes_left = if rvadir < data.len() {
        data.len() - rvadir
    } else {
        0
    };
    let max_entries = (number_of_streams as usize).min(bytes_left / 12);
    for i in 0..max_entries {
        let off = rvadir + i * 12;
        if !has_bytes(data, off as u64, 12) {
            break;
        }
        let stream_type = le32(data, off);
        let loc_size = le32(data, off + 4);
        let loc_rva = le32(data, off + 8);
        if !parse_stream(&mut mdmp, data, stream_type, loc_rva, loc_size) {
            return None;
        }
    }
    Some(mdmp)
}

/// Patch a copied PE image the way `patch_pe_headers` does: each
/// section header's `PointerToRawData` becomes its
/// `VirtualAddress`, so the image parses as if loaded.
fn patch_pe_headers(image: &mut [u8]) -> Option<()> {
    if image.len() < 0x40 || &image[..2] != b"MZ" {
        return None;
    }
    let e_lfanew = le32(image, 0x3c) as usize;
    if image.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = e_lfanew + 24;
    let magic = le16(image, opt);
    let is64 = match magic {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let num_sections = le16(image, e_lfanew + 6) as usize;
    let size_opt = le16(image, e_lfanew + 20) as usize;
    let sect_off = opt + size_opt;
    // Section header: 40 bytes; PointerToRawData at +20,
    // VirtualAddress at +12.
    for i in 0..num_sections {
        let at = sect_off + i * 40;
        if at + 40 > image.len() {
            break;
        }
        let va = le32(image, at + 12);
        image[at + 20..at + 24].copy_from_slice(&va.to_le_bytes());
    }
    let _ = is64;
    Some(())
}

/// Read the PE optional-header magic of an image copy (`MZ` +
/// `PE` signatures required), like `read_pe_magic`.
fn read_pe_magic(image: &[u8]) -> u16 {
    if image.len() < 0x40 || &image[..2] != b"MZ" {
        return 0;
    }
    let nt_offset = le32(image, 0x3c) as usize;
    let magic_offset = nt_offset + 24;
    if magic_offset + 2 > image.len() {
        return 0;
    }
    if image.get(nt_offset..nt_offset + 2) != Some(b"PE") {
        return 0;
    }
    le16(image, magic_offset)
}

/// One embedded PE image found in a module's memory.
struct PeBin {
    /// Module base address.
    vaddr: u64,
    /// File offset of the module image in the dump.
    paddr: u64,
    image_base: u64,
    entry_rva: u32,
    /// File offset of the AddressOfEntryPoint field (see
    /// `load_pe_bin`); the mdmp entry's `hpaddr` is
    /// `paddr + entry_haddr`.
    entry_haddr: u32,
    sections: Vec<(String, u32, u32, u32, u32, Perm)>,
    imports: Vec<(String, String, u32, u32)>,
    exports: Vec<(String, u32, u32, u32)>,
}

fn pe_perm(characteristics: u32) -> Perm {
    let mut p = Perm(0);
    if characteristics & 0x2000_0000 != 0 {
        p.0 |= Perm::X.0;
    }
    if characteristics & 0x8000_0000 != 0 {
        p.0 |= Perm::W.0;
    }
    if characteristics & 0x4000_0000 != 0 {
        p.0 |= Perm::R.0;
    }
    p
}

fn load_pe_bin(mdmp: &Mdmp, data: &[u8], module: &Module) -> Option<PeBin> {
    let vaddr = module.base_of_image;
    let paddr = mdmp.get_paddr(vaddr);
    if paddr == 0 || paddr as usize >= data.len() || module.size_of_image == 0 {
        return None;
    }
    let size = (module.size_of_image as usize).min(data.len() - paddr as usize);
    let mut image = data[paddr as usize..paddr as usize + size].to_vec();
    match read_pe_magic(&image) {
        0x10b | 0x20b => {}
        _ => return None,
    }
    patch_pe_headers(&mut image)?;
    let Object::PE(pe) = Object::parse(&image).ok()? else {
        return None;
    };
    let entry_rva = pe.entry;
    // File offset of the AddressOfEntryPoint field, like the
    // reference `r_bin_pe_get_entrypoint` (`haddr`): the mdmp entry
    // reports `pe_paddr + haddr`.
    let entry_haddr = le32(&image, 0x3c) + 40;
    let (section_alignment, file_alignment) = match &pe.header.optional_header {
        Some(opt) => (
            opt.windows_fields.section_alignment,
            opt.windows_fields.file_alignment,
        ),
        None => (0, 0),
    };
    let mut sections = Vec::new();
    for s in &pe.sections {
        // The reference mdmp PE sections reuse the PE plugin's
        // parsed sections (see `crate::parse::pe_section_sizes` for
        // the SectionAlignment/FileAlignment math), then clamp a
        // section larger than the PE image to its virtual size, or
        // to one page.
        let (raw, mut sz, mut vsize) = crate::parse::pe_section_sizes(
            s.size_of_raw_data,
            s.virtual_size,
            s.pointer_to_raw_data,
            section_alignment,
            file_alignment,
            image.len() as u64,
        );
        if sz > image.len() as u64 {
            if vsize < image.len() as u64 {
                sz = vsize;
            } else {
                sz = 4096;
            }
        }
        if vsize == 0 && sz != 0 {
            vsize = sz;
        }
        sections.push((
            s.name().unwrap_or("").to_string(),
            s.virtual_address,
            raw as u32,
            sz as u32,
            vsize as u32,
            pe_perm(s.characteristics),
        ));
    }
    let mut imports = Vec::new();
    for imp in &pe.imports {
        // `offset` is the FirstThunk (IAT) slot RVA, like the
        // reference import address; `rva` is the hint/name table.
        imports.push((
            imp.name.to_string(),
            imp.dll.to_string(),
            imp.offset as u32,
            imp.ordinal as u32,
        ));
    }
    let mut exports = Vec::new();
    for exp in &pe.exports {
        exports.push((
            exp.name.unwrap_or("").to_string(),
            exp.rva as u32,
            0u32,
            0u32,
        ));
    }
    Some(PeBin {
        vaddr,
        paddr,
        image_base: pe.image_base,
        entry_rva,
        entry_haddr,
        sections,
        imports,
        exports,
    })
}

pub fn parse_mdmp(data: &[u8], extract: bool) -> Option<BinFile> {
    let mdmp = parse_mdmp_obj(data)?;
    let (arch, bits) = match mdmp.system_info.as_ref() {
        Some(sys) => match sys.processor_architecture {
            // IA64 has no `Arch` variant here; the reference reports
            // arch `IA64` with 64 bits, which this crate cannot
            // spell, so it stays x86_64.
            0x0000 => (Arch::X86, 32),
            0x0005 => (Arch::Arm, 32),
            0x0006 | 0x0009 => (Arch::X86_64, 64),
            _ => (Arch::X86_64, 64),
        },
        None => (Arch::X86_64, 64),
    };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Mdmp,
            arch,
            bits,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: mdmp
                .system_info
                .as_ref()
                .map(|s| s.processor_architecture as u32)
                .unwrap_or(0),
            name: None,
        }),
        ..Default::default()
    };

    // Memory ranges first, then Memory64 ranges, like the
    // reference `sections_vec`.
    let mut p64 = mdmp.memories64_base_rva;
    for m in &mdmp.memories {
        out.sections.push(Section {
            name: "Memory_Section".to_string(),
            vaddr: m.start,
            paddr: m.rva,
            size: m.size,
            vsize: m.size,
            perm: mdmp.get_perm(m.start),
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    for m in &mdmp.memories64 {
        out.sections.push(Section {
            name: "Memory_Section".to_string(),
            vaddr: m.start,
            paddr: p64,
            size: m.size,
            vsize: m.size,
            perm: mdmp.get_perm(m.start),
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        p64 = p64.saturating_add(m.size);
    }

    // Embedded PE images, one per module (first match wins for a
    // repeated base, like `has_pe_bin`).
    let mut pe_bins: Vec<PeBin> = Vec::new();
    for module in &mdmp.modules {
        if pe_bins
            .iter()
            .any(|p: &PeBin| p.vaddr == module.base_of_image)
        {
            continue;
        }
        if let Some(pe) = load_pe_bin(&mdmp, data, module) {
            pe_bins.push(pe);
        }
    }

    for module in &mdmp.modules {
        let name = read_mdmp_string(data, module.module_name_rva)
            .unwrap_or_else(|| format!("0x{:08x}", module.base_of_image));
        out.sections.push(Section {
            name,
            vaddr: module.base_of_image,
            paddr: mdmp.get_paddr(module.base_of_image),
            size: module.size_of_image as u64,
            vsize: module.size_of_image as u64,
            perm: Perm(0),
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        // PE subsections for this module, if it has a PE bin.
        for pe in &pe_bins {
            if pe.vaddr != module.base_of_image {
                continue;
            }
            for (sname, va, raw, sz, vsz, perm) in &pe.sections {
                let is_data = perm.0 & Perm::R.0 != 0
                    && perm.0 & Perm::X.0 == 0
                    && *sz > 0
                    && (sname.starts_with(".rsrc")
                        || sname.starts_with(".data")
                        || sname.starts_with(".rdata"));
                out.sections.push(Section {
                    name: sname.clone(),
                    vaddr: pe.vaddr.saturating_add(*va as u64),
                    paddr: (*raw as u64).saturating_add(pe.paddr),
                    size: *sz as u64,
                    vsize: *vsz as u64,
                    perm: *perm,
                    flags: 0,
                    is_segment: false,
                    is_data,
                });
            }
        }
    }

    // Entries: one program entry per PE bin, rebased like
    // `mdmp_pe_get_entrypoint` (TLS callbacks omitted, see above).
    for pe in &pe_bins {
        let entry_vaddr = pe.image_base.saturating_add(pe.entry_rva as u64);
        let mut offset = entry_vaddr;
        if offset > pe.vaddr {
            offset -= pe.vaddr;
        }
        out.entries.push(Entry {
            paddr: offset.saturating_add(pe.paddr),
            vaddr: offset.saturating_add(pe.vaddr),
            // `mdmp_pe_get_entrypoint`: `hpaddr` is the file offset
            // of the entrypoint field; `baddr` is unset — the mdmp
            // object has no base address, like the reference.
            hpaddr: pe.paddr.saturating_add(pe.entry_haddr as u64),
            hvaddr: None,
            baddr: u64::MAX,
            kind: EntryKind::Program,
        });
    }

    // Symbols: PE exports then imports, like `symbols_vec`.
    for pe in &pe_bins {
        for (name, rva, ordinal, _) in &pe.exports {
            let vaddr = pe.image_base.saturating_add(*rva as u64);
            let mut offset = vaddr;
            if offset > pe.vaddr {
                offset -= pe.vaddr;
            }
            out.symbols.push(Symbol {
                name: name.clone(),
                addr: offset.saturating_add(pe.vaddr),
                size: 0,
                kind: SymbolKind::Func,
                bind: SymbolBind::Global,
                is_import: false,
            });
            let _ = ordinal;
        }
        for (name, _lib, rva, ordinal) in &pe.imports {
            let vaddr = pe.image_base.saturating_add(*rva as u64);
            let mut offset = vaddr;
            if offset > pe.vaddr {
                offset -= pe.vaddr;
            }
            out.symbols.push(Symbol {
                name: name.clone(),
                addr: offset.saturating_add(pe.vaddr),
                size: 0,
                kind: SymbolKind::Func,
                bind: SymbolBind::Unknown,
                is_import: true,
            });
            let _ = ordinal;
        }
        // Imports (the import list mirrors the import symbols).
        for (name, lib, rva, _) in &pe.imports {
            out.imports.push(Import {
                name: name.clone(),
                lib: lib.clone(),
                addr: pe.image_base.saturating_add(*rva as u64),
            });
        }
        for (name, rva, _, _) in &pe.exports {
            out.exports.push(Export {
                name: name.clone(),
                addr: pe.image_base.saturating_add(*rva as u64),
            });
        }
    }

    if extract {
        out.strings = crate::strings::extract_strings(data, &out.sections, 4, bits, false);
    }
    Some(out)
}

/// Extract the RTM revision from ntoskrnl.exe / ntdll.dll, like the
/// reference `extract_rtm_from_modules` (kept for the OS version;
/// unused: `BinInfo` has no OS field).
#[allow(dead_code)]
fn extract_rtm(mdmp: &Mdmp, data: &[u8], major: u32, minor: u32, build: u32) -> u32 {
    for target in ["ntoskrnl.exe", "ntdll.dll"] {
        for module in &mdmp.modules {
            let Some(name) = read_mdmp_string(data, module.module_name_rva) else {
                continue;
            };
            let base = name.rsplit(['\\', '/']).next().unwrap_or(&name);
            if !base.eq_ignore_ascii_case(target) {
                continue;
            }
            if module.version_signature != 0xFEEF04BD {
                continue;
            }
            let mod_major = (module.version_ms >> 16) & 0xFFFF;
            let mod_minor = module.version_ms & 0xFFFF;
            let mod_build = (module.version_ls >> 16) & 0xFFFF;
            let revision = module.version_ls & 0xFFFF;
            if target == "ntdll.dll" && revision > 0 {
                return revision;
            }
            if target == "ntoskrnl.exe"
                && mod_major == major
                && mod_minor == minor
                && mod_build == build
                && revision > 0
            {
                return revision;
            }
        }
    }
    0
}

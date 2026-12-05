//! Bin extractor plugins (`libr/bin/p/bin_xtr_*.c`): sub-binaries
//! carved out of a container file, with their metadata.

/// `RBinXtrMetadata`: what the extractor knows about a sub-binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XtrMetadata {
    pub arch: Option<String>,
    pub bits: u32,
    pub machine: Option<String>,
    pub kind: Option<String>,
    pub libname: Option<String>,
    pub xtr_type: String,
}

/// `RBinXtrData`: one extracted sub-binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XtrData {
    pub data: Vec<u8>,
    pub offset: u64,
    /// `RBinXtrData.size`; not always `data.len()` (dyldcache).
    pub size: u64,
    pub narch: u32,
    pub metadata: XtrMetadata,
}

fn meta(xtr_type: &str) -> XtrMetadata {
    XtrMetadata {
        arch: None,
        bits: 0,
        machine: None,
        kind: None,
        libname: None,
        xtr_type: xtr_type.to_string(),
    }
}

fn rd32le(data: &[u8], off: usize) -> u32 {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

// --- xtr.ftab (bin_xtr_ftab.c) ---

struct FtabEntry {
    tag: String,
    offset: u32,
    size: u32,
}

/// The plugin check always fails; extraction is only reachable
/// through the extractor API, never autodetection.
pub fn xtr_ftab_check(_data: &[u8]) -> bool {
    false
}

fn ftab_entries(data: &[u8]) -> Option<Vec<FtabEntry>> {
    if data.len() < 0x30 || &data[0x20..0x28] != b"rkosftab" {
        return None;
    }
    let n_entries = rd32le(data, 0x28);
    if n_entries == 0 || n_entries > 4096 || rd32le(data, 0x2c) != 0 {
        return None;
    }
    if n_entries as u64 * 16 > data.len() as u64 - 0x30 {
        return None;
    }
    let mut entries = Vec::new();
    for i in 0..n_entries as usize {
        let off = 0x30 + i * 16;
        let entry = FtabEntry {
            tag: String::from_utf8_lossy(&data[off..off + 4]).into_owned(),
            offset: rd32le(data, off + 4),
            size: rd32le(data, off + 8),
        };
        if rd32le(data, off + 12) != 0
            || entry.offset as u64 > data.len() as u64
            || entry.size as u64 > data.len() as u64 - entry.offset as u64
        {
            return None;
        }
        entries.push(entry);
    }
    (!entries.is_empty()).then_some(entries)
}

fn ftab_extract_entry(data: &[u8], entry: &FtabEntry, n_entries: u32) -> XtrData {
    let mut metadata = meta("ftab");
    metadata.libname = Some(entry.tag.clone());
    metadata.machine = Some("Apple C4000".to_string());
    metadata.kind = Some("firmware".to_string());
    let (arch, bits) = match entry.tag.as_str() {
        "GNS1" => (Some("arc"), 16),
        "illb" | "rkos" | "rkol" | "l1cs" | "cdpd" | "cdpu" | "sbd1" => (Some("arm"), 64),
        "cdph" | "pmfw" | "apmu" => (Some("arm"), 32),
        _ => (None, 0),
    };
    metadata.arch = arch.map(str::to_string);
    metadata.bits = bits;
    XtrData {
        data: data[entry.offset as usize..(entry.offset + entry.size) as usize].to_vec(),
        offset: entry.offset as u64,
        size: entry.size as u64,
        narch: n_entries,
        metadata,
    }
}

/// Extract by index: the GNS1 entry, when present, is index 0 and
/// the remaining entries follow in table order.
pub fn xtr_ftab_extract(data: &[u8], idx: usize) -> Option<XtrData> {
    let entries = ftab_entries(data)?;
    let ordered: Vec<&FtabEntry> = entries
        .iter()
        .filter(|e| e.tag == "GNS1")
        .take(1)
        .chain(entries.iter().filter(|e| e.tag != "GNS1"))
        .collect();
    // Without a GNS1 entry the reference indexes the table as-is;
    // with one, later GNS1 entries are unreachable by index.
    let entry = if entries.iter().any(|e| e.tag == "GNS1") {
        ordered.get(idx)?
    } else {
        entries.get(idx)?
    };
    Some(ftab_extract_entry(data, entry, entries.len() as u32))
}

/// All entries, GNS1 first (only the first GNS1), then the rest in
/// table order.
pub fn xtr_ftab_extractall(data: &[u8]) -> Option<Vec<XtrData>> {
    let entries = ftab_entries(data)?;
    let n = entries.len() as u32;
    let mut out = Vec::new();
    if let Some(gns1) = entries.iter().find(|e| e.tag == "GNS1") {
        out.push(ftab_extract_entry(data, gns1, n));
    }
    out.extend(
        entries
            .iter()
            .filter(|e| e.tag != "GNS1")
            .map(|e| ftab_extract_entry(data, e, n)),
    );
    Some(out)
}

// --- xtr.xalz (bin_xtr_xalz.c) ---

pub fn xtr_xalz_check(data: &[u8]) -> bool {
    data.len() >= 0x20 && data.starts_with(b"XALZ")
}

/// The single extracted assembly: the LZ4 block after the 12-byte
/// header, whose decompressed size must match the header's.
pub fn xtr_xalz_extractall(data: &[u8]) -> Option<Vec<XtrData>> {
    if !xtr_xalz_check(data) {
        return None;
    }
    let osz = rd32le(data, 8) as usize;
    let payload = lz4_flex::decompress(&data[0xc..], osz).ok()?;
    if payload.len() != osz {
        return None;
    }
    let mut metadata = meta("xalz");
    metadata.machine = Some("mono".to_string());
    metadata.kind = Some("assembly".to_string());
    Some(vec![XtrData {
        size: payload.len() as u64,
        data: payload,
        offset: 0,
        narch: 0,
        metadata,
    }])
}

// --- xtr.pemixed (bin_xtr_pemixed.c, format/pe/pemixed.c) ---

pub const SUB_BIN_DOS: usize = 0;
pub const SUB_BIN_NATIVE: usize = 1;
pub const SUB_BIN_NET: usize = 2;

/// The plugin check always fails (the PE plugin claims the file).
pub fn xtr_pemixed_check(_data: &[u8]) -> bool {
    false
}

/// A mixed-mode (native + .NET) PE32: returns the DOS stub size
/// (`e_lfanew`) when the file has a CLR header and is not IL-only.
fn pemixed_dos_size(data: &[u8]) -> Option<usize> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = rd32le(data, 0x3c) as usize;
    let opt = e_lfanew.checked_add(24)?;
    if data.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    // PE32 optional header only (the reference uses RBinPEObj).
    if u16::from_le_bytes([*data.get(opt)?, *data.get(opt + 1)?]) != 0x10b {
        return None;
    }
    let n_dirs = rd32le(data, opt + 92) as usize;
    if n_dirs <= 14 {
        return None;
    }
    let clr_rva = rd32le(data, opt + 96 + 14 * 8) as u64;
    if clr_rva == 0 {
        return None;
    }
    // va2pa through the section table; unmapped RVAs pass through.
    let n_sections =
        u16::from_le_bytes([*data.get(e_lfanew + 6)?, *data.get(e_lfanew + 7)?]) as usize;
    let opt_size =
        u16::from_le_bytes([*data.get(e_lfanew + 20)?, *data.get(e_lfanew + 21)?]) as usize;
    let sections = opt.checked_add(opt_size)?;
    let mut clr_pa = clr_rva;
    for i in 0..n_sections {
        let s = sections + i * 40;
        let vsize = rd32le(data, s + 8) as u64;
        let vaddr = rd32le(data, s + 12) as u64;
        if clr_rva >= vaddr && clr_rva < vaddr + vsize {
            clr_pa = rd32le(data, s + 20) as u64 + (clr_rva - vaddr);
            break;
        }
    }
    let clr = usize::try_from(clr_pa).ok()?;
    if rd32le(data, clr) != 0x48 || clr.checked_add(0x48)? > data.len() {
        return None;
    }
    // IL-only assemblies have no native component to extract.
    if rd32le(data, clr + 16) & 1 != 0 {
        return None;
    }
    Some(e_lfanew)
}

/// Extract one component: DOS stub, native PE (CLR directory
/// zeroed), or the original .NET PE.
pub fn xtr_pemixed_extract(data: &[u8], sub_bin: usize) -> Option<XtrData> {
    let dos_size = pemixed_dos_size(data)?;
    let payload = match sub_bin {
        SUB_BIN_DOS => data.get(..dos_size)?.to_vec(),
        SUB_BIN_NATIVE => {
            let mut native = data.to_vec();
            // Zero the CLR data directory (last-but-one directory).
            let at = dos_size + 232;
            native.get_mut(at..at + 8)?.fill(0);
            native
        }
        SUB_BIN_NET => data.to_vec(),
        _ => return None,
    };
    Some(XtrData {
        size: payload.len() as u64,
        data: payload,
        offset: 0,
        narch: 3,
        metadata: meta("net"),
    })
}

/// DOS first, then native, then .NET; fails when DOS extraction
/// fails, like the reference.
pub fn xtr_pemixed_extractall(data: &[u8]) -> Option<Vec<XtrData>> {
    let mut out = vec![xtr_pemixed_extract(data, SUB_BIN_DOS)?];
    if let Some(native) = xtr_pemixed_extract(data, SUB_BIN_NATIVE) {
        out.push(native);
    }
    if let Some(net) = xtr_pemixed_extract(data, SUB_BIN_NET) {
        out.push(net);
    }
    Some(out)
}

// --- xtr.dyldcache (bin_xtr_dyldcache.c, format/mach0/dyldcache.c) ---

/// The plugin check always fails (the reference tells the user to
/// force `-F xtr.dyldcache` / use `dsc://`); extraction is only
/// reachable through the extractor API.
pub fn xtr_dyldcache_check(_data: &[u8]) -> bool {
    false
}

fn rd64le(data: &[u8], off: usize) -> u64 {
    data.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

fn patch32(buf: &mut Vec<u8>, value: u32, at: usize) {
    if buf.len() < at + 4 {
        buf.resize(at + 4, 0);
    }
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn mach_arch(cputype: u32) -> &'static str {
    match cputype {
        1 => "vax",
        6 => "mc680x0",
        7 | 0x0100_0007 => "x86",
        8 => "mips",
        10 => "mc98000",
        11 => "hppa",
        12 | 0x0100_000c | 0x0200_000c => "arm",
        13 => "mc88000",
        14 => "sparc",
        15 => "i860",
        18 | 0x0100_0012 => "ppc",
        24 => "riscv",
        _ => "unknown",
    }
}

fn mach_subtype(cputype: u32, subtype: u32) -> &'static str {
    let sub = subtype & 0xff;
    match cputype {
        0x0100_000c => match sub {
            0 => "all",
            1 => "arm64v8",
            2 => "arm64e",
            3 => "arm64.x1",
            12 => "arm64e.x1",
            _ => "Unknown arm64 subtype",
        },
        12 => match sub {
            0 => "all",
            5 => "v4t",
            6 => "v6",
            7 => "v5",
            8 => "xscale",
            9 => "v7",
            10 => "v7f",
            11 => "v7s",
            12 => "v7k",
            14 => "v6m",
            15 => "v7m",
            16 => "v7em",
            _ => "unknown arm subtype",
        },
        0x0100_0007 => match sub {
            3 => "x86 64 all",
            4 => "x86 arch 1",
            _ => "Unknown x86 subtype",
        },
        7 => match sub {
            3 => "386",
            4 => "486",
            0x84 => "486sx",
            5 => "Pentium",
            0x16 => "Pentium Pro",
            0x36 => "Pentium 3 M3",
            0x56 => "Pentium 3 M5",
            0x67 => "Celeron",
            0x77 => "Celeron Mobile",
            8 => "Pentium 3",
            0x18 => "Pentium 3 M",
            0x28 => "Pentium 3 Xeon",
            9 => "Pentium M",
            10 => "Pentium 4",
            0x1a => "Pentium 4 M",
            11 => "Itanium",
            0x1b => "Itanium 2",
            12 => "Xeon",
            0x1c => "Xeon MP",
            _ => "Unknown i386 subtype",
        },
        _ => "Unknown cputype",
    }
}

fn mach_filetype(filetype: u32) -> &'static str {
    match filetype {
        1 => "Relocatable object",
        2 => "Executable file",
        3 => "Fixed VM shared library",
        4 => "Core file",
        5 => "Preloaded executable file",
        6 => "Dynamically bound shared library",
        7 => "Dynamic link editor",
        8 => "Dynamically bound bundle file",
        9 => "Shared library stub for static linking (no sections)",
        10 => "Companion file with only debug sections",
        11 => "Kernel extension bundle file",
        12 => "Kernel cache file",
        _ => "Unknown",
    }
}

/// Extract one library from a dyld shared cache, following
/// `r_bin_dyldcache_extract` including its quirks: only 32-bit
/// `LC_SEGMENT` payloads are copied (a 64-bit image yields just
/// header + load commands and `size` 0), segment/section patches
/// always land at the first load command, and section headers are
/// read at `cmdptr + nsect * sizeof(segment_command)`.
pub fn xtr_dyldcache_extract(data: &[u8], idx: usize) -> Option<XtrData> {
    let size = data.len();
    if size < 1 {
        return None;
    }
    // cache_header: version[16], baseaddroff, mappingCount,
    // startaddr (imagesOffset), numlibs (imagesCount), ...
    let baseaddroff = rd32le(data, 16) as usize;
    let startaddr = rd32le(data, 24) as usize;
    let nlibs = rd32le(data, 28) as i32;
    if nlibs < 0 || idx >= nlibs as usize {
        return None;
    }
    if startaddr > size || baseaddroff > size {
        return None;
    }
    if nlibs as usize * 32 > size {
        return None;
    }
    let image = startaddr + idx * 32;
    let dyld_vmbase = rd64le(data, baseaddroff);
    let liboff = rd64le(data, image).wrapping_sub(dyld_vmbase);
    if liboff > size as u64 {
        return None;
    }
    let liboff = liboff as usize;
    let pfo = rd32le(data, image + 24) as i32;
    if pfo < 0 || pfo as usize > size {
        return None;
    }
    // 64-byte path read, last byte forced to NUL.
    let mut path_buf = [0u8; 64];
    let avail = data.get(pfo as usize..).unwrap_or(&[]);
    let n = avail.len().min(64);
    path_buf[..n].copy_from_slice(&avail[..n]);
    path_buf[63] = 0;
    let path_end = path_buf.iter().position(|&b| b == 0).unwrap_or(64);
    let path = String::from_utf8_lossy(&path_buf[..path_end]).into_owned();

    let mh = data.get(liboff..liboff + 28)?;
    let magic = rd32le(mh, 0);
    if magic != 0xfeed_face && magic != 0xfeed_facf {
        return None;
    }
    let addend = if magic == 0xfeed_face { 28 } else { 32 };
    let ncmds = rd32le(mh, 16) as usize;
    let mut dbuf = data.get(liboff..liboff + addend)?.to_vec();
    // Load commands verbatim.
    let mut cmdptr = liboff + addend;
    for _ in 0..ncmds {
        let cmdsize = rd32le(data, cmdptr + 4) as usize;
        if cmdsize < 8 || cmdptr + cmdsize > size {
            return None;
        }
        dbuf.extend_from_slice(&data[cmdptr..cmdptr + cmdsize]);
        cmdptr += cmdsize;
    }
    // Segments and offset patches.
    let mut linkedit_offset: u64 = 0;
    let mut libsz: i64 = 0;
    cmdptr = liboff + addend;
    for _ in 0..ncmds {
        let cmd = rd32le(data, cmdptr);
        let cmdsize = rd32le(data, cmdptr + 4) as usize;
        match cmd {
            0x1 => {
                // LC_SEGMENT
                let seg = data.get(cmdptr..cmdptr + 56)?;
                let fileoff = rd32le(seg, 32);
                let filesize = rd32le(seg, 36);
                if fileoff.wrapping_add(filesize) as usize > size || fileoff as usize > size {
                    return None;
                }
                let end = fileoff as usize + filesize as usize;
                if end > size {
                    return None;
                }
                dbuf.extend_from_slice(&data[fileoff as usize..end]);
                let new_len = dbuf.len() as u32;
                patch32(&mut dbuf, new_len, addend + 32);
                let sect_offset = fileoff as i64 - libsz;
                libsz = dbuf.len() as i64;
                let segname_end = seg[8..24].iter().position(|&b| b == 0).unwrap_or(16);
                if &seg[8..8 + segname_end] == b"__LINKEDIT" {
                    linkedit_offset = sect_offset as u64;
                }
                let nsects = rd32le(seg, 48) as usize;
                for nsect in 0..nsects {
                    let Some(sect) = data.get(cmdptr + nsect * 56..cmdptr + nsect * 56 + 68) else {
                        break;
                    };
                    let offset = rd32le(sect, 40);
                    if offset as i64 > libsz {
                        patch32(&mut dbuf, (offset as i64 - sect_offset) as u32, addend + 40);
                    }
                }
            }
            0x2 => {
                // LC_SYMTAB: symoff, stroff
                for off in [8usize, 16] {
                    let v = rd32le(data, cmdptr + off);
                    if v > 0 {
                        patch32(
                            &mut dbuf,
                            v.wrapping_sub(linkedit_offset as u32),
                            addend + off,
                        );
                    }
                }
            }
            0xb => {
                // LC_DYSYMTAB
                for off in [32usize, 40, 48, 56, 64, 72] {
                    let v = rd32le(data, cmdptr + off);
                    if v > 0 {
                        patch32(
                            &mut dbuf,
                            v.wrapping_sub(linkedit_offset as u32),
                            addend + off,
                        );
                    }
                }
            }
            0x22 | 0x8000_0022 => {
                // LC_DYLD_INFO / LC_DYLD_INFO_ONLY
                for off in [8usize, 16, 24, 32, 40] {
                    let v = rd32le(data, cmdptr + off);
                    if v > 0 {
                        patch32(
                            &mut dbuf,
                            v.wrapping_sub(linkedit_offset as u32),
                            addend + off,
                        );
                    }
                }
            }
            _ => {}
        }
        cmdptr += cmdsize;
    }

    let cputype = rd32le(&dbuf, 4);
    let cpusubtype = rd32le(&dbuf, 8);
    let mut metadata = meta("");
    metadata.arch = Some(mach_arch(cputype).to_string());
    metadata.bits = if magic == 0xfeed_facf || cputype == 0x0200_000c {
        64
    } else if cpusubtype & 0xff00_0000 == 12 << 24 {
        16
    } else {
        32
    };
    metadata.machine = Some(mach_subtype(cputype, cpusubtype).to_string());
    metadata.kind = Some(mach_filetype(rd32le(&dbuf, 12)).to_string());
    metadata.libname = Some(path.rsplit('/').next().unwrap_or(&path).to_string());
    Some(XtrData {
        size: libsz as u64,
        data: dbuf,
        offset: liboff as u64,
        narch: nlibs as u32,
        metadata,
    })
}

/// All libraries; fails when the first extraction fails, and
/// stops appending after a failed later extraction (the
/// reference appends the NULL and ends the list there).
pub fn xtr_dyldcache_extractall(data: &[u8]) -> Option<Vec<XtrData>> {
    let first = xtr_dyldcache_extract(data, 0)?;
    let nlib = first.narch as usize;
    if nlib < 1 {
        return None;
    }
    let mut out = vec![first];
    for i in 1..nlib {
        match xtr_dyldcache_extract(data, i) {
            Some(x) => out.push(x),
            None => break,
        }
    }
    Some(out)
}

// --- ldr_linux (bin_ldr_linux.c) ---

/// `ldr.linux` load: succeeds only when the current bin file
/// already carries an extractor object (`xtr_obj`); it also
/// adopts the current file as the loader file when unset, which
/// has no separate state in this crate.
pub fn ldr_linux_load(has_xtr_obj: bool) -> bool {
    has_xtr_obj
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ftab() -> Vec<u8> {
        let mut data = vec![0u8; 0x200];
        data[0x20..0x28].copy_from_slice(b"rkosftab");
        data[0x28..0x2c].copy_from_slice(&2u32.to_le_bytes());
        for (i, (tag, off)) in [(b"illb", 0x100u32), (b"GNS1", 0x140)].iter().enumerate() {
            let at = 0x30 + i * 16;
            data[at..at + 4].copy_from_slice(*tag);
            data[at + 4..at + 8].copy_from_slice(&off.to_le_bytes());
            data[at + 8..at + 12].copy_from_slice(&0x40u32.to_le_bytes());
        }
        data
    }

    #[test]
    fn ftab_gns1_first() {
        let data = ftab();
        assert!(!xtr_ftab_check(&data));
        let all = xtr_ftab_extractall(&data).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].metadata.libname.as_deref(), Some("GNS1"));
        assert_eq!(all[0].metadata.arch.as_deref(), Some("arc"));
        assert_eq!(all[0].metadata.bits, 16);
        assert_eq!(all[0].offset, 0x140);
        assert_eq!(all[1].metadata.arch.as_deref(), Some("arm"));
        assert_eq!(all[1].metadata.bits, 64);
        assert_eq!(xtr_ftab_extract(&data, 0), Some(all[0].clone()));
        assert_eq!(xtr_ftab_extract(&data, 2), None);
        assert_eq!(xtr_ftab_extractall(b"garbage"), None);
    }

    #[test]
    fn xalz_roundtrip() {
        let payload = b"MZ".to_vec();
        let mut plain = payload.clone();
        plain.extend((0..200u32).map(|i| (i * 37 % 251) as u8));
        let mut data = b"XALZ\0\0\0\0".to_vec();
        data.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        data.extend_from_slice(&lz4_flex::compress(&plain));
        assert!(xtr_xalz_check(&data));
        let all = xtr_xalz_extractall(&data).unwrap();
        assert_eq!(all[0].data, plain);
        assert_eq!(all[0].metadata.machine.as_deref(), Some("mono"));
        let mut bad = data.clone();
        bad[8] = 99;
        assert_eq!(xtr_xalz_extractall(&bad), None);
        assert!(!xtr_xalz_check(b"XALZ"));
    }

    fn pemixed(flags: u32) -> Vec<u8> {
        let mut data = vec![0u8; 0x400];
        data[0..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
        let opt = 0x98;
        data[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        data[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        data[opt + 96 + 14 * 8..opt + 100 + 14 * 8].copy_from_slice(&0x2000u32.to_le_bytes());
        let sec = opt + 224;
        data[sec + 8..sec + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        data[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[0x200..0x204].copy_from_slice(&0x48u32.to_le_bytes());
        data[0x210..0x214].copy_from_slice(&flags.to_le_bytes());
        data
    }

    #[test]
    fn pemixed_split() {
        let data = pemixed(0);
        assert!(!xtr_pemixed_check(&data));
        let all = xtr_pemixed_extractall(&data).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].data.len(), 0x80);
        assert_eq!(all[1].data.len(), data.len());
        assert_eq!(&all[1].data[0x80 + 232..0x80 + 240], &[0; 8]);
        assert_eq!(all[2].data, data);
        assert!(
            all.iter()
                .all(|x| x.narch == 3 && x.metadata.xtr_type == "net")
        );
        assert_eq!(xtr_pemixed_extractall(&pemixed(1)), None);
        assert_eq!(xtr_pemixed_extract(&data, 3), None);
    }

    fn dyldcache() -> Vec<u8> {
        let mut d = vec![0u8; 0x1000];
        d[0..16].copy_from_slice(b"dyld_v1   arm64\0");
        for (off, v) in [(16, 0x100u32), (20, 1), (24, 0x140), (28, 2)] {
            d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        d[0x100..0x108].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
        for (at, addr, pfo) in [
            (0x140usize, 0x1_8000_0400u64, 0x300u32),
            (0x160, 0x1_8000_0600, 0x340),
        ] {
            d[at..at + 8].copy_from_slice(&addr.to_le_bytes());
            d[at + 24..at + 28].copy_from_slice(&pfo.to_le_bytes());
        }
        d[0x300..0x300 + 23].copy_from_slice(b"/usr/lib/libTest.dylib\0");
        d[0x340..0x340 + 22].copy_from_slice(b"/usr/lib/libArm.dylib\0");
        // 64-bit image: LC_SEGMENT_64 only.
        for (off, v) in [
            (0x400, 0xfeed_facfu32),
            (0x404, 0x0100_000c),
            (0x408, 2),
            (0x40c, 6),
            (0x410, 1),
            (0x414, 72),
            (0x420, 0x19),
            (0x424, 72),
        ] {
            d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        d[0x428..0x42e].copy_from_slice(b"__TEXT");
        // 32-bit image: LC_SEGMENT + LC_SYMTAB.
        for (off, v) in [
            (0x600, 0xfeed_faceu32),
            (0x604, 12),
            (0x608, 9),
            (0x60c, 6),
            (0x610, 2),
            (0x614, 80),
            (0x61c, 0x1),
            (0x620, 56),
            (0x63c, 0x800),
            (0x640, 0x40),
            (0x654, 0x2),
            (0x658, 24),
            (0x65c, 0x900),
            (0x664, 0x980),
        ] {
            d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        d[0x624..0x62a].copy_from_slice(b"__TEXT");
        d[0x800..0x840].fill(0xaa);
        d
    }

    #[test]
    fn dyldcache_extract() {
        let data = dyldcache();
        assert!(!xtr_dyldcache_check(&data));
        let all = xtr_dyldcache_extractall(&data).unwrap();
        assert_eq!(all.len(), 2);
        // 64-bit: header + commands only, size 0 (LC_SEGMENT_64
        // payloads are not copied by the reference).
        assert_eq!(all[0].data.len(), 32 + 72);
        assert_eq!(all[0].size, 0);
        assert_eq!(all[0].offset, 0x400);
        assert_eq!(all[0].narch, 2);
        assert_eq!(all[0].metadata.arch.as_deref(), Some("arm"));
        assert_eq!(all[0].metadata.bits, 64);
        assert_eq!(all[0].metadata.machine.as_deref(), Some("arm64e"));
        assert_eq!(
            all[0].metadata.kind.as_deref(),
            Some("Dynamically bound shared library")
        );
        assert_eq!(all[0].metadata.libname.as_deref(), Some("libTest.dylib"));
        // 32-bit: segment payload appended, fileoff patched to the
        // new end, symtab offsets shifted by linkedit_offset (0
        // here, since __TEXT is not __LINKEDIT).
        assert_eq!(all[1].data.len(), 28 + 80 + 0x40);
        assert_eq!(all[1].size, (28 + 80 + 0x40) as u64);
        assert_eq!(all[1].metadata.bits, 32);
        assert_eq!(all[1].metadata.machine.as_deref(), Some("v7"));
        assert_eq!(all[1].metadata.libname.as_deref(), Some("libArm.dylib"));
        assert_eq!(rd32le(&all[1].data, 28 + 32), (28 + 80 + 0x40) as u32);
        assert!(all[1].data[28 + 80..].iter().all(|&b| b == 0xaa));
        assert_eq!(xtr_dyldcache_extract(&data, 2), None);
        assert_eq!(xtr_dyldcache_extractall(b"garbage"), None);
        assert_eq!(xtr_dyldcache_extractall(&[]), None);
    }
    #[test]
    fn ldr_linux() {
        assert!(ldr_linux_load(true));
        assert!(!ldr_linux_load(false));
    }
}

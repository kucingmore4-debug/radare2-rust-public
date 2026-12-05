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
}

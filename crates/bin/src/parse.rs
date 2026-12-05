use goblin::Object;
use goblin::elf::Sym;
use goblin::mach::exports::ExportInfo;
use goblin::strtab::Strtab;
use r2io::Perm;
use r2util::Endian;

use crate::error::{Error, Result};
use crate::strings::extract_strings;
use crate::types::{
    Arch, BinFormat, BinInfo, BinString, Entry, EntryKind, Export, Import, Reloc, Section, Symbol,
    SymbolBind, SymbolKind,
};

/// A parsed binary: header info plus sections, symbols, imports, exports,
/// relocations and printable strings.
#[derive(Debug, Clone, Default)]
pub struct BinFile {
    pub info: Option<BinInfo>,
    pub sections: Vec<Section>,
    /// Program-header segments (ELF PT_LOAD only for now), kept apart
    /// from the sections: the reference lists them under "segments",
    /// not "sections", but analysis reads sections followed by
    /// segments. Only the ARM thumb scan consumes this so far.
    pub segments: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub relocations: Vec<Reloc>,
    pub strings: Vec<BinString>,
    /// Entry points (`rabin2 -e` / `-ee`): the program entry plus
    /// init/fini/preinit entries where the format provides them.
    /// Formats that do not fill this in get a single program entry
    /// derived from `info.entry` (see `fill_entries`).
    pub entries: Vec<Entry>,
}

impl BinFile {
    pub fn format(&self) -> Option<BinFormat> {
        self.info.as_ref().map(|i| i.format)
    }
}

/// Parse the first binary in `data`. Fat Mach-O returns the first slice;
/// use `parse_all` for every slice.
pub fn parse(data: &[u8]) -> Result<BinFile> {
    parse_all(data).and_then(|mut v| {
        v.drain(..)
            .next()
            .ok_or_else(|| Error::Parse("empty input".into()))
    })
}

/// Parse every binary in `data` (one entry, or one per fat Mach-O slice).
pub fn parse_all(data: &[u8]) -> Result<Vec<BinFile>> {
    let mut out = parse_all_depth(data, 0, true, None)?;
    for bin in &mut out {
        fill_entries(bin);
    }
    Ok(out)
}

/// Like `parse`, but skips printable-string extraction. The strings
/// live in a separate field nothing in the session reads; extracting
/// them on every open scans whole data sections and keeps every string
/// alive for the duration of the parse.
pub fn parse_light(data: &[u8]) -> Result<BinFile> {
    parse_all_depth(data, 0, false, None).and_then(|mut v| {
        let mut bin = v
            .drain(..)
            .next()
            .ok_or_else(|| Error::Parse("empty input".into()))?;
        fill_entries(&mut bin);
        Ok(bin)
    })
}

/// Like `parse_light`, but with the on-disk file name, so the
/// extension-gated weak formats (TIC-80 `.tic`, MSX `.rom`/`.mx1`)
/// match the reference checks, which refuse any other name
/// (`bin_tic.c`, `bin_msx.c` — both note the false-positive risk
/// without the gate). Callers without a name keep the old ungated
/// weak guess.
pub fn parse_light_named(data: &[u8], filename: &str) -> Result<BinFile> {
    parse_all_depth(data, 0, false, Some(filename)).and_then(|mut v| {
        let mut bin = v
            .drain(..)
            .next()
            .ok_or_else(|| Error::Parse("empty input".into()))?;
        fill_entries(&mut bin);
        Ok(bin)
    })
}

/// Parse with a forced bin plugin name (`rabin2 -F <name>`). Only
/// `prg` (no magic; its check always fails, so forcing is the only
/// way to load it) and `prj` are forceable here; an unknown name
/// falls back to autodetection, like the reference, while a known
/// name whose check fails is an error.
pub fn parse_forced(data: &[u8], name: &str) -> Result<BinFile> {
    let mut bin = match name {
        "prg" => from_prg(data),
        "prj" => {
            if data.len() < 8 || !data.starts_with(b"RPRJ") {
                return Err(Error::Unsupported("not a prj file".into()));
            }
            from_prj()
        }
        "dis" => from_dis(data).ok_or_else(|| Error::Unsupported("not a dis file".into()))?,
        "pcap" => from_pcap(data).ok_or_else(|| Error::Unsupported("not a pcap file".into()))?,
        "som" => from_som(data).ok_or_else(|| Error::Unsupported("not a som file".into()))?,
        "vsf" => from_vsf(data).ok_or_else(|| Error::Unsupported("not a vsf file".into()))?,
        "lua" => from_lua(data).ok_or_else(|| Error::Unsupported("not a lua file".into()))?,
        "xbe" => from_xbe(data).ok_or_else(|| Error::Unsupported("not a xbe file".into()))?,
        "qnx" => from_qnx(data).ok_or_else(|| Error::Unsupported("not a qnx file".into()))?,
        "fs" => from_fs(data).ok_or_else(|| Error::Unsupported("not a fs file".into()))?,
        "io" => from_io(data),
        _ => return parse_light(data),
    };
    fill_entries(&mut bin);
    Ok(bin)
}

/// Commodore 64 PRG (`libr/bin/p/bin_prg.c`): a little-endian u16
/// load address (0xffff means 0) followed by the program image,
/// exposed as one RWX `prg` section and the entry point. Files
/// under two bytes have no section but still report the entry.
fn from_prg(data: &[u8]) -> BinFile {
    let base = rd16le0(data, 0);
    let baddr = if base != u16::MAX { base as u64 } else { 0 };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Prg,
            arch: Arch::M6502,
            bits: 8,
            endian: Endian::Little,
            entry: baddr,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    if data.len() >= 2 {
        let size = (data.len() - 2) as u64;
        out.sections.push(Section {
            name: "prg".to_string(),
            vaddr: baddr,
            paddr: 2,
            size,
            vsize: size,
            perm: Perm::RWX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    out.entries.push(Entry {
        baddr,
        ..Entry::program(2, baddr)
    });
    out
}

/// Radare2 project (`libr/bin/p/bin_prj.c`): info only, no
/// sections, entries or strings; arch is unset, bits 64.
fn from_prj() -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Prj,
            arch: Arch::Any,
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

/// Inferno Dis bytecode (`libr/bin/p/bin_dis.c` + `arch/p/dis/dis.c`):
/// OP-encoded header (XMAGIC, or SMAGIC + signature), then code,
/// types, data (sized by header, not present in file layout order:
/// sections are code/types/data/link with module name skipped
/// between data-sized region and link), and link sections. Load
/// fails on any malformed instruction/type/link, like the reference.
fn dis_operand(data: &[u8], pos: &mut usize) -> Option<i32> {
    let c = *data.get(*pos)?;
    *pos += 1;
    match c & 0xc0 {
        0x00 => Some(c as i32),
        0x40 => Some(c as i32 | !0x7f),
        0x80 => {
            let b = *data.get(*pos)?;
            *pos += 1;
            let c = if c & 0x20 != 0 { c | !0x3f } else { c & 0x3f };
            Some(((c as i32) << 8) | b as i32)
        }
        _ => {
            let k = data.get(*pos..*pos + 3)?;
            *pos += 3;
            let c = if c & 0x20 != 0 { c | !0x3f } else { c & 0x3f };
            Some(((c as u32) << 24 | (k[0] as u32) << 16 | (k[1] as u32) << 8 | k[2] as u32) as i32)
        }
    }
}

fn dis_instr_len(data: &[u8], pos: &mut usize) -> Option<()> {
    // DIS_OP_INVALID is one past DIS_OP_SELF (arch/p/dis/dis.h).
    const DIS_OP_INVALID: u8 = 175;
    let opcode = *data.get(*pos)?;
    *pos += 1;
    if opcode >= DIS_OP_INVALID {
        return None;
    }
    let mode = *data.get(*pos)?;
    *pos += 1;
    let mmode = (mode >> 6) & 3;
    if mmode != 0 {
        dis_operand(data, pos)?;
    }
    for m in [(mode >> 3) & 7, mode & 7] {
        // 0/1 indirect, 2 immediate, 4/5 double-indirect, else none.
        if matches!(m, 0 | 1 | 2 | 4 | 5) {
            dis_operand(data, pos)?;
        }
        if matches!(m, 4 | 5) {
            dis_operand(data, pos)?;
        }
    }
    Some(())
}

fn is_dis(data: &[u8]) -> bool {
    if data.len() <= 12 {
        return false;
    }
    let mut pos = 0;
    matches!(dis_operand(data, &mut pos), Some(0xc8030) | Some(0xe1722))
}

fn from_dis(data: &[u8]) -> Option<BinFile> {
    let mut pos = 0usize;
    let magic = dis_operand(data, &mut pos)?;
    if magic == 0xe1722 {
        let sig = dis_operand(data, &mut pos)?;
        if sig < 0 {
            return None;
        }
        pos = pos.checked_add(sig as usize)?;
        if pos > data.len() {
            // Reference seeks past end; next operand read then fails.
            return None;
        }
    } else if magic != 0xc8030 {
        return None;
    }
    let _runtime_flags = dis_operand(data, &mut pos)?;
    let stack_extent = dis_operand(data, &mut pos)?;
    let code_size = dis_operand(data, &mut pos)?;
    let data_size = dis_operand(data, &mut pos)?;
    let type_size = dis_operand(data, &mut pos)?;
    let link_size = dis_operand(data, &mut pos)?;
    let entry_pc = dis_operand(data, &mut pos)?;
    let entry_type = dis_operand(data, &mut pos)?;
    if stack_extent < 0
        || code_size < 1
        || data_size < 0
        || type_size < 0
        || link_size < 0
        || entry_pc < 0
        || entry_type < 0
    {
        return None;
    }
    let header_size = pos as u64;
    let mut pcs = Vec::new();
    for _ in 0..code_size {
        pcs.push(pos as u64);
        dis_instr_len(data, &mut pos)?;
    }
    let code_bytes = pos as u64 - header_size;
    let type_start = pos;
    for _ in 0..type_size {
        dis_operand(data, &mut pos)?; // desc_number
        dis_operand(data, &mut pos)?; // size
        let nptrs = dis_operand(data, &mut pos)?;
        if nptrs < 0 {
            return None;
        }
        pos = pos.checked_add(nptrs as usize)?;
        if pos > data.len() {
            return None;
        }
    }
    let type_bytes = (pos - type_start) as u64;
    let mod_start = pos;
    loop {
        let b = *data.get(pos)?;
        pos += 1;
        if b == 0 {
            break;
        }
    }
    let module_name_size = (pos - mod_start) as u64;
    let link_start = pos;
    for _ in 0..link_size {
        dis_operand(data, &mut pos)?; // pc
        dis_operand(data, &mut pos)?; // desc_number
        pos = pos.checked_add(4)?; // signature
        if pos > data.len() {
            return None;
        }
        loop {
            let b = *data.get(pos)?;
            pos += 1;
            if b == 0 {
                break;
            }
        }
    }
    let link_bytes = (pos - link_start) as u64;
    let entry = pcs.get(entry_pc as usize).copied();
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Dis,
            arch: Arch::Dis,
            bits: 32,
            endian: Endian::Big,
            entry: entry.unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let mut addr = header_size;
    for (name, size, perm, is_data) in [
        ("code", code_bytes, Perm::RX, false),
        ("types", type_bytes, Perm::R, false),
        ("data", data_size as u64, Perm::RW, true),
    ] {
        out.sections.push(Section {
            name: name.to_string(),
            vaddr: addr,
            paddr: addr,
            size,
            vsize: size,
            perm,
            flags: 0,
            is_segment: false,
            is_data,
        });
        addr += size;
    }
    addr += module_name_size;
    out.sections.push(Section {
        name: "link".to_string(),
        vaddr: addr,
        paddr: addr,
        size: link_bytes,
        vsize: link_bytes,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    if let Some(e) = entry {
        out.entries.push(Entry::program(e, e));
    }
    Some(out)
}

/// Packet capture (`libr/bin/p/bin_pcap.c` + `format/pcap/pcap.c`):
/// info + frame/ethernet/IP/transport symbols, no sections/entries.
/// A truncated record fails the whole load, like the reference.
struct PcapRec {
    paddr: u64,
    incl_len: u32,
    orig_len: u32,
    ether: Option<([u8; 6], [u8; 6], u16)>,
    v6: bool,
    ip_src: [u8; 16],
    ip_dst: [u8; 16],
    ip_ver: u8,
    ip_hdrlen: u64,
    proto: u8,
    sport: u16,
    dport: u16,
    seq: u32,
    dataoff: u64,
    datasz: u32,
}

struct PcapObj {
    big_endian: bool,
    version_major: u16,
    version_minor: u16,
    max_pkt_len: u32,
    network: u32,
    recs: Vec<PcapRec>,
}

fn pcap_network_string(network: u32) -> &'static str {
    match network {
        0 => "No link-layer encapsulation",
        1 => "Ethernet",
        2 => "3Mb Ethernet",
        3 => "AX.25",
        4 => "ProNET",
        5 => "CHAOS",
        6 => "Token Ring",
        7 => "ARCNET",
        8 => "SLIP",
        9 => "PPP",
        10 => "FDDI",
        11 | 100 => "RFC 1483 ATM",
        12 | 101 => "raw IP",
        13 | 102 => "BSD/OS SLIP",
        14 | 103 => "BSD/OS PPP",
        19 => "Linux ATM Classical IP",
        50 => "PPP or Cisco HDLC",
        51 => "PPP-over-Ethernet",
        99 => "Symantec Enterprise Firewall",
        104 => "BSD/OS Cisco HDLC",
        105 => "802.11",
        106 => "Linux Classical IP over ATM",
        107 => "Frame Relay",
        108 => "OpenBSD loopback",
        109 => "OpenBSD IPsec encrypted",
        112 => "Cisco HDLC",
        113 => "Linux \"cooked\"",
        114 => "LocalTalk",
        117 => "OpenBSD PFLOG",
        119 => "802.11 with Prism header",
        122 => "RFC 2625 over Fibre Channel",
        123 => "SunATM",
        127 => "802.11 with radiotap header",
        129 => "Linux ARCNET",
        138 => "Apple IP over IEEE 1394",
        140 => "MTP2",
        141 => "MTP3",
        143 => "DOCSIS",
        144 => "IrDA",
        163 => "802.11 with AVS header",
        _ => "Unknown",
    }
}

fn is_pcap(data: &[u8]) -> bool {
    data.len() >= 4
        && matches!(
            u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
            0xd4c3b2a1 | 0xa1b2c3d4 | 0x4d3cb2a1 | 0xa1b23c4d
        )
}

fn parse_pcap(data: &[u8]) -> Option<PcapObj> {
    if !is_pcap(data) || data.is_empty() {
        return None;
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let big_endian = matches!(magic_be, 0xa1b2c3d4 | 0xa1b23c4d);
    let rd16 = |off: usize| -> u16 {
        let b = [
            data.get(off).copied().unwrap_or(0),
            data.get(off + 1).copied().unwrap_or(0),
        ];
        if big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    let rd32 = |off: usize| -> u32 {
        let mut b = [0u8; 4];
        for (i, x) in b.iter_mut().enumerate() {
            *x = data.get(off + i).copied().unwrap_or(0);
        }
        if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let mut obj = PcapObj {
        big_endian,
        version_major: rd16(4),
        version_minor: rd16(6),
        max_pkt_len: rd32(16),
        network: rd32(20),
        recs: Vec::new(),
    };
    let be16 = |off: usize| -> u16 {
        u16::from_be_bytes([
            data.get(off).copied().unwrap_or(0),
            data.get(off + 1).copied().unwrap_or(0),
        ])
    };
    let mut off = 24usize;
    while off < data.len() {
        let incl_len = rd32(off + 8);
        let orig_len = rd32(off + 12);
        let pkt_off = off + 16;
        if pkt_off.checked_add(incl_len as usize)? > data.len() {
            return None;
        }
        let mut rec = PcapRec {
            paddr: off as u64,
            incl_len,
            orig_len,
            ether: None,
            v6: false,
            ip_src: [0; 16],
            ip_dst: [0; 16],
            ip_ver: 0,
            ip_hdrlen: 0,
            proto: 0,
            sport: 0,
            dport: 0,
            seq: 0,
            dataoff: 0,
            datasz: 0,
        };
        if obj.network == 1 {
            let mut dst = [0u8; 6];
            let mut src = [0u8; 6];
            for i in 0..6 {
                dst[i] = data.get(pkt_off + i).copied().unwrap_or(0);
                src[i] = data.get(pkt_off + 6 + i).copied().unwrap_or(0);
            }
            let etype = be16(pkt_off + 12);
            rec.ether = Some((dst, src, etype));
            let ip_off = pkt_off + 14;
            let rec_end = pkt_off as u64 + incl_len as u64;
            let transport = |rec: &mut PcapRec, toff: usize, proto: u8, size: u32| {
                if (toff as u64) >= rec_end {
                    return;
                }
                let size = size.min((rec_end - toff as u64) as u32);
                match proto {
                    6 if size >= 20 => {
                        let hdrlen = ((data.get(toff + 12).copied().unwrap_or(0) >> 4) as u32) * 4;
                        if hdrlen >= 20 && hdrlen <= size {
                            rec.proto = 6;
                            rec.sport = be16(toff);
                            rec.dport = be16(toff + 2);
                            rec.seq = u32::from_be_bytes([
                                data.get(toff + 4).copied().unwrap_or(0),
                                data.get(toff + 5).copied().unwrap_or(0),
                                data.get(toff + 6).copied().unwrap_or(0),
                                data.get(toff + 7).copied().unwrap_or(0),
                            ]);
                            rec.dataoff = toff as u64 + hdrlen as u64;
                            rec.datasz = size - hdrlen;
                        }
                    }
                    17 if size >= 8 => {
                        let len = be16(toff + 4) as u32;
                        let len = len.min(size);
                        if len >= 8 {
                            rec.proto = 17;
                            rec.sport = be16(toff);
                            rec.dport = be16(toff + 2);
                            rec.dataoff = toff as u64 + 8;
                            rec.datasz = len - 8;
                        }
                    }
                    _ => {}
                }
            };
            match etype {
                0x0800 => {
                    let ver_len = data.get(ip_off).copied().unwrap_or(0);
                    let tot_len = be16(ip_off + 2) as u32;
                    let protocol = data.get(ip_off + 9).copied().unwrap_or(0);
                    rec.ip_ver = (ver_len >> 4) & 0xf;
                    rec.ip_hdrlen = ((ver_len & 0xf) as u64) * 4;
                    for i in 0..4 {
                        rec.ip_src[i] = data.get(ip_off + 12 + i).copied().unwrap_or(0);
                        rec.ip_dst[i] = data.get(ip_off + 16 + i).copied().unwrap_or(0);
                    }
                    let hdrlen = ((ver_len & 0xf) as u32) * 4;
                    if hdrlen >= 20 && tot_len >= hdrlen {
                        transport(
                            &mut rec,
                            ip_off + hdrlen as usize,
                            protocol,
                            tot_len - hdrlen,
                        );
                    }
                }
                0x86dd => {
                    rec.v6 = true;
                    rec.ip_ver = 6;
                    rec.ip_hdrlen = 40;
                    let plen = be16(ip_off + 4) as u32;
                    let nxt = data.get(ip_off + 6).copied().unwrap_or(0);
                    for i in 0..16 {
                        rec.ip_src[i] = data.get(ip_off + 8 + i).copied().unwrap_or(0);
                        rec.ip_dst[i] = data.get(ip_off + 24 + i).copied().unwrap_or(0);
                    }
                    transport(&mut rec, ip_off + 40, nxt, plen);
                }
                _ => {}
            }
        }
        obj.recs.push(rec);
        off = pkt_off + incl_len as usize;
    }
    Some(obj)
}

fn ipv6_string(addr: &[u8; 16]) -> String {
    let words: Vec<u16> = (0..8)
        .map(|i| u16::from_be_bytes([addr[i * 2], addr[i * 2 + 1]]))
        .collect();
    let (mut start, mut maxlen, mut len) = (-1i32, 0i32, 0i32);
    for (i, w) in words.iter().enumerate() {
        len = if *w == 0 { len + 1 } else { 0 };
        if len > maxlen {
            maxlen = len;
            start = i as i32 - len + 1;
        }
    }
    if maxlen < 2 {
        start = -1;
    }
    let mut out = String::new();
    let mut i = 0i32;
    while i < 8 {
        if i == start {
            out.push_str("::");
            i += maxlen - 1;
        } else {
            if i > 0 && i != start + maxlen {
                out.push(':');
            }
            out.push_str(&format!("{:x}", words[i as usize]));
        }
        i += 1;
    }
    out
}

fn pcap_symbol(name: String, addr: u64) -> Symbol {
    Symbol {
        name,
        addr,
        size: 0,
        kind: SymbolKind::Unknown,
        bind: SymbolBind::Unknown,
        is_import: false,
    }
}

fn from_pcap(data: &[u8]) -> Option<BinFile> {
    let obj = parse_pcap(data)?;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Pcap,
            arch: Arch::Any,
            bits: 64,
            endian: if obj.big_endian {
                Endian::Big
            } else {
                Endian::Little
            },
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: obj.network,
            name: Some(format!(
                "v{}.{} maxpktlen={} {}",
                obj.version_major,
                obj.version_minor,
                obj.max_pkt_len,
                pcap_network_string(obj.network)
            )),
        }),
        ..Default::default()
    };
    out.symbols.push(pcap_symbol(
        format!(
            "tcpdump capture file - version {}.{} ({}, capture length {})",
            obj.version_major,
            obj.version_minor,
            pcap_network_string(obj.network),
            obj.max_pkt_len
        ),
        0,
    ));
    if obj.network == 1 {
        for (n, rec) in obj.recs.iter().enumerate() {
            out.symbols.push(pcap_symbol(
                format!(
                    "{:#x}: Frame {}, {} bytes on wire, {} bytes captured",
                    rec.paddr,
                    n + 1,
                    rec.orig_len,
                    rec.incl_len
                ),
                rec.paddr,
            ));
            let Some((dst, src, etype)) = rec.ether else {
                continue;
            };
            let eaddr = rec.paddr + 16;
            let mac = |m: [u8; 6]| {
                m.iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            };
            out.symbols.push(pcap_symbol(
                format!("{eaddr:#x}: Ethernet, Src: {}, Dst: {}", mac(src), mac(dst)),
                eaddr,
            ));
            let iaddr = eaddr + 14;
            match etype {
                0x0800 => out.symbols.push(pcap_symbol(
                    format!(
                        "{iaddr:#x}: IPV{}, Src: {}.{}.{}.{}, Dst: {}.{}.{}.{}",
                        rec.ip_ver,
                        rec.ip_src[0],
                        rec.ip_src[1],
                        rec.ip_src[2],
                        rec.ip_src[3],
                        rec.ip_dst[0],
                        rec.ip_dst[1],
                        rec.ip_dst[2],
                        rec.ip_dst[3]
                    ),
                    iaddr,
                )),
                0x86dd => out.symbols.push(pcap_symbol(
                    format!(
                        "{iaddr:#x}: IPV6, Src: {}, Dst: {}",
                        ipv6_string(&rec.ip_src),
                        ipv6_string(&rec.ip_dst)
                    ),
                    iaddr,
                )),
                _ => continue,
            }
            let tname = match rec.proto {
                6 => "Transmission Control Protocol",
                17 => "User Datagram Protocol",
                _ => continue,
            };
            let taddr = iaddr + rec.ip_hdrlen;
            out.symbols.push(pcap_symbol(
                format!(
                    "{taddr:#x}: {tname}, Src Port: {}, Dst port: {}, Len: {}",
                    rec.sport, rec.dport, rec.datasz
                ),
                taddr,
            ));
        }
    }
    Some(out)
}

struct PcapStream {
    id: usize,
    proto: u8,
    v6: bool,
    ip: [[u8; 16]; 2],
    port: [u16; 2],
    bytes: [u64; 2],
    recs: Vec<usize>,
}

fn pcap_streams(obj: &PcapObj) -> (Vec<PcapStream>, Vec<Option<(usize, usize)>>) {
    let mut streams: Vec<PcapStream> = Vec::new();
    let mut assign: Vec<Option<(usize, usize)>> = vec![None; obj.recs.len()];
    for (ri, rec) in obj.recs.iter().enumerate() {
        if rec.proto == 0 {
            continue;
        }
        let ep = |dst: bool| -> [u8; 18] {
            let mut e = [0u8; 18];
            e[..16].copy_from_slice(if dst { &rec.ip_dst } else { &rec.ip_src });
            let p = if dst { rec.dport } else { rec.sport };
            e[16..].copy_from_slice(&p.to_be_bytes());
            e
        };
        let (e0, e1) = (ep(false), ep(true));
        let lo = usize::from(e0 > e1);
        let key = (rec.proto, [e0, e1][lo], [e0, e1][1 - lo]);
        let sid = match streams.iter().position(|s: &PcapStream| {
            let se = |i: usize| -> [u8; 18] {
                let mut e = [0u8; 18];
                e[..16].copy_from_slice(&s.ip[i]);
                e[16..].copy_from_slice(&s.port[i].to_be_bytes());
                e
            };
            let (s0, s1) = (se(0), se(1));
            let slo = usize::from(s0 > s1);
            (s.proto, [s0, s1][slo], [s0, s1][1 - slo]) == key
        }) {
            Some(i) => i,
            None => {
                streams.push(PcapStream {
                    id: streams.len(),
                    proto: rec.proto,
                    v6: rec.v6,
                    ip: [rec.ip_src, rec.ip_dst],
                    port: [rec.sport, rec.dport],
                    bytes: [0, 0],
                    recs: Vec::new(),
                });
                streams.len() - 1
            }
        };
        let dir =
            usize::from(rec.ip_src != streams[sid].ip[0] || rec.sport != streams[sid].port[0]);
        streams[sid].bytes[dir] += rec.datasz as u64;
        streams[sid].recs.push(ri);
        assign[ri] = Some((sid, dir));
    }
    (streams, assign)
}

const PCAP_HELP: &str = "Usage: i:[snp]  reconstruct tcp/udp streams\n\
| i:s         list the streams, '*' marks the selected one\n\
| i:s <n>     select the stream number <n>\n\
| i:s.        select the stream of the packet at the current offset\n\
| i:sp        list the messages (payload offset, direction, size) of the selected stream\n\
| i:sa        dump the payload sent by the stream initiator (a -> b)\n\
| i:sb        dump the payload sent by the stream responder (b -> a)\n\
| i:n         seek to the next message in the stream of the current packet\n\
| i:p         seek to the previous message in the stream of the current packet";

/// The pcap plugin `cmd` callback (`i:s`/`i:n`/`i:p` family).
/// Returns the output text and an optional seek target; `None`
/// mirrors the reference returning NULL (error / unknown subcommand).
pub fn pcap_command(
    data: &[u8],
    cmd: &str,
    cur: &mut usize,
    offset: u64,
) -> Option<(String, Option<u64>)> {
    let obj = parse_pcap(data)?;
    let (streams, assign) = pcap_streams(&obj);
    let stream_line = |s: &PcapStream, cur: usize| -> String {
        let ep = |i: usize| -> String {
            if s.v6 {
                format!("[{}]:{}", ipv6_string(&s.ip[i]), s.port[i])
            } else {
                format!(
                    "{}.{}.{}.{}:{}",
                    s.ip[i][0], s.ip[i][1], s.ip[i][2], s.ip[i][3], s.port[i]
                )
            }
        };
        format!(
            "{} {} {} {} -> {} pkts={} a={} b={}",
            if s.id == cur { '*' } else { ' ' },
            s.id,
            if s.proto == 6 { "tcp" } else { "udp" },
            ep(0),
            ep(1),
            s.recs.len(),
            s.bytes[0],
            s.bytes[1]
        )
    };
    let rec_at = |addr: u64| -> Option<usize> {
        obj.recs
            .iter()
            .position(|r| addr >= r.paddr && addr < r.paddr + 16 + r.incl_len as u64)
    };
    let mut chars = cmd.chars();
    match chars.next() {
        Some('n') | Some('p') => {
            let next = cmd.starts_with('n');
            let mut addr = offset;
            let mut sid = *cur;
            if let Some(ri) = rec_at(addr) {
                addr = obj.recs[ri].paddr;
                if let Some((s, _)) = assign[ri] {
                    sid = s;
                }
            }
            let Some(s) = streams.get(sid) else {
                return Some(("WARN: No stream at the current offset".to_string(), None));
            };
            let mut hit: Option<usize> = None;
            for &ri in &s.recs {
                let rec = &obj.recs[ri];
                if rec.datasz == 0 {
                    continue;
                }
                if rec.paddr > addr {
                    if next {
                        hit = Some(ri);
                    }
                    break;
                }
                if rec.paddr < addr {
                    hit = Some(ri);
                }
            }
            // No hit: reference warns and returns empty success.
            let warn = if hit.is_none() {
                format!(
                    "WARN: No {} message in stream {}",
                    if next { "next" } else { "previous" },
                    sid
                )
            } else {
                String::new()
            };
            Some((warn, hit.map(|ri| obj.recs[ri].dataoff)))
        }
        Some('s') => {
            let rest = &cmd[1..];
            if !rest.starts_with(' ') && streams.get(*cur).is_none() {
                return None;
            }
            match rest {
                "" => Some((
                    streams
                        .iter()
                        .map(|s| stream_line(s, *cur))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    None,
                )),
                "." => {
                    let ri = rec_at(offset)?;
                    let (sid, _) = assign[ri]?;
                    *cur = sid;
                    Some((stream_line(&streams[sid], *cur), None))
                }
                "p" => {
                    let s = &streams[*cur];
                    let lines: Vec<String> = s
                        .recs
                        .iter()
                        .filter(|&&ri| obj.recs[ri].datasz > 0)
                        .map(|&ri| {
                            let rec = &obj.recs[ri];
                            let dir = assign[ri].map(|(_, d)| d).unwrap_or(0);
                            format!(
                                "0x{:08x} {} {}",
                                rec.dataoff,
                                if dir != 0 { '<' } else { '>' },
                                rec.datasz
                            )
                        })
                        .collect();
                    Some((lines.join("\n"), None))
                }
                "a" | "b" => {
                    let dir = usize::from(rest == "b");
                    let s = &streams[*cur];
                    let mut buf: Vec<u8> = Vec::new();
                    let (mut next_seq, mut first) = (0u32, true);
                    for &ri in &s.recs {
                        let rec = &obj.recs[ri];
                        if assign[ri].map(|(_, d)| d) != Some(dir) || rec.datasz == 0 {
                            continue;
                        }
                        let (mut off, mut sz) = (rec.dataoff as usize, rec.datasz as usize);
                        if s.proto == 6 {
                            if first {
                                next_seq = rec.seq;
                                first = false;
                            }
                            let delta = rec.seq.wrapping_sub(next_seq) as i32;
                            if delta < 0 {
                                if (-(delta as i64)) as usize >= sz {
                                    continue;
                                }
                                off = (off as i64 - delta as i64) as usize;
                                sz = (sz as i64 + delta as i64) as usize;
                            }
                            if rec.seq.wrapping_add(rec.datasz).wrapping_sub(next_seq) as i32 > 0 {
                                next_seq = rec.seq.wrapping_add(rec.datasz);
                            }
                        }
                        if let Some(slice) = data.get(off..off + sz) {
                            buf.extend_from_slice(slice);
                        }
                    }
                    Some((String::from_utf8_lossy(&buf).into_owned(), None))
                }
                _ if rest.starts_with(' ') => {
                    let id: usize = rest.trim().parse().ok()?;
                    let s = streams.get(id)?;
                    *cur = id;
                    Some((stream_line(s, *cur), None))
                }
                _ => Some((PCAP_HELP.to_string(), None)),
            }
        }
        None | Some('?') => Some((PCAP_HELP.to_string(), None)),
        _ => None,
    }
}

/// HP PA-RISC SOM (`libr/bin/p/bin_som.c` + `format/som/som.c`):
/// big-endian 128-byte header, spaces/subspaces (sections),
/// symbols, and the `$SHLIB_INFO$` dynamic-loader header carrying
/// imports. Base address is the reference `SOM_BADDR`.
fn is_som(data: &[u8]) -> bool {
    data.len() >= 4
        && matches!(
            rd16be0(data, 2),
            0x0106 | 0x0107 | 0x0108 | 0x0109 | 0x010b | 0x010d | 0x010e
        )
}

fn som_name(table: Option<&[u8]>, table_size: u32, off: u32) -> Option<String> {
    let table = table?;
    if off >= table_size {
        return None;
    }
    let bytes = table.get(off as usize..)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn som_table(data: &[u8], loc: u32, size: u32) -> Option<&[u8]> {
    if loc == 0 || size == 0 || size > (1 << 24) {
        return None;
    }
    let (loc, size) = (loc as usize, size as usize);
    if loc >= data.len() || size > data.len() - loc {
        return None;
    }
    data.get(loc..loc + size)
}

fn from_som(data: &[u8]) -> Option<BinFile> {
    if !is_som(data) || data.len() < 128 {
        return None;
    }
    const BADDR: u64 = 0xc000_0000;
    let be32 = |off: usize| rd32be0(data, off);
    let system_id = rd16be0(data, 0);
    let magic = rd16be0(data, 2);
    let version_id = be32(4);
    let (entry_space, entry_subspace, entry_offset) = (be32(16), be32(20), be32(24));
    let space_strings_size = be32(72);
    let symbol_strings_size = be32(112);
    let space_strings = som_table(data, be32(68), space_strings_size);
    let symbol_strings = som_table(data, be32(108), symbol_strings_size);

    // Spaces: only their count matters (entry validation).
    let mut spaces = 0usize;
    if be32(48) > 0 && be32(48) < 1024 {
        for i in 0..be32(48) as usize {
            if data
                .get(be32(44) as usize + i * 32..be32(44) as usize + i * 32 + 32)
                .is_none()
            {
                break;
            }
            spaces += 1;
        }
    }
    // Subspaces: (flags, file_loc, init_len, start, length, name).
    let mut subspaces: Vec<(u32, u32, u32, u32, u32, u32)> = Vec::new();
    if be32(56) > 0 && be32(56) < 4096 {
        for i in 0..be32(56) as usize {
            let off = be32(52) as usize + i * 40;
            if data.get(off..off + 40).is_none() {
                break;
            }
            subspaces.push((
                be32(off + 4),
                be32(off + 8),
                be32(off + 12),
                be32(off + 16),
                be32(off + 20),
                be32(off + 28),
            ));
        }
    }

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Som,
            arch: if system_id == 2 && version_id == 1 {
                Arch::M68k
            } else {
                Arch::Hppa
            },
            bits: 32,
            endian: Endian::Big,
            entry: 0,
            is_lib: !matches!(magic, 0x0106 | 0x0107),
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    for &(flags, file_loc, _init_len, start, length, name) in &subspaces {
        let is_data = flags & (1 << 16) == 0;
        out.sections.push(Section {
            name: som_name(space_strings, space_strings_size, name)
                .unwrap_or_else(|| format!("subspace_{name}")),
            vaddr: start as u64 + BADDR,
            paddr: file_loc as u64,
            size: length as u64,
            vsize: length as u64,
            // Reference quirk: data subspaces get RX, code RWX.
            perm: if is_data { Perm::RX } else { Perm::RWX },
            flags: 0,
            is_segment: false,
            is_data,
        });
    }

    if (entry_space as usize) < spaces && (entry_subspace as usize) < subspaces.len() {
        let paddr = subspaces[entry_subspace as usize].1 as u64 + entry_offset as u64;
        let vaddr = paddr + BADDR;
        if let Some(info) = &mut out.info {
            info.entry = vaddr;
        }
        out.entries.push(Entry {
            baddr: BADDR,
            ..Entry::program(paddr, vaddr)
        });
    }

    // Symbols.
    if be32(96) > 0 && be32(96) < 65536 {
        for i in 0..be32(96) as usize {
            let off = be32(92) as usize + i * 16;
            let Some(rec) = data.get(off..off + 16) else {
                break;
            };
            // Reference loads unnamed symbols by default (rabin2
            // shows empty/unknown names, sym_<off> without a table).
            let name = som_name(symbol_strings, symbol_strings_size, be32(off))
                .unwrap_or_else(|| format!("sym_{}", be32(off)));
            out.symbols.push(Symbol {
                name,
                addr: be32(off + 8) as u64 + BADDR,
                size: 0,
                kind: match rec[12] {
                    3..=6 => SymbolKind::Func,
                    2 | 7 => SymbolKind::Object,
                    _ => SymbolKind::Unknown,
                },
                bind: if rec[13] == 1 {
                    SymbolBind::Local
                } else {
                    SymbolBind::Global
                },
                is_import: false,
            });
        }
    }

    // Dynamic-loader header in the `$SHLIB_INFO$` subspace: imports.
    if space_strings.is_some() {
        let dl = subspaces.iter().find(|s| {
            som_name(space_strings, space_strings_size, s.5).as_deref() == Some("$SHLIB_INFO$")
        });
        if let Some(&(_, dl_base, dl_len, _, _, _)) = dl {
            let (dl_base, dl_len) = (dl_base as usize, dl_len as usize);
            if dl_len >= 0x70 && data.get(dl_base..dl_base + 0x70).is_some() {
                let dl32 = |off: usize| rd32be0(data, dl_base + off);
                let str_size = dl32(44);
                let dl_strings = if str_size > 0 && (dl32(40) as usize) < dl_len {
                    let str_off = dl_base + dl32(40) as usize;
                    let max_len = (dl_base + dl_len).saturating_sub(str_off);
                    som_table(data, str_off as u32, str_size.min(max_len as u32))
                } else {
                    None
                };
                let dl_strings_size = dl_strings.map_or(0, |t| t.len() as u32);
                let (count, loc) = (dl32(20), dl32(16) as usize);
                if count > 0 && count < 1024 && loc < dl_len && dl_strings.is_some() {
                    let list_off = dl_base + loc;
                    let avail = (dl_base + dl_len).saturating_sub(list_off);
                    let n = (count as usize).min(avail / 8);
                    for i in 0..n {
                        let off = list_off + i * 8;
                        if data.get(off..off + 8).is_none() {
                            break;
                        }
                        let name_off = rd32be0(data, off);
                        if name_off == u32::MAX {
                            continue;
                        }
                        out.imports.push(Import {
                            name: som_name(dl_strings, dl_strings_size, name_off)
                                .unwrap_or_else(|| format!("import_{name_off}")),
                            lib: String::new(),
                            addr: 0,
                        });
                    }
                }
            }
        }
    }
    Some(out)
}

const VSF_SYMBOLS: &[(u16, &str)] = &[
    (0xd000, "VIC_SPR0_X"),
    (0xd001, "VIC_SPR0_Y"),
    (0xd002, "VIC_SPR1_X"),
    (0xd003, "VIC_SPR1_Y"),
    (0xd004, "VIC_SPR2_X"),
    (0xd005, "VIC_SPR2_Y"),
    (0xd006, "VIC_SPR3_X"),
    (0xd007, "VIC_SPR3_Y"),
    (0xd008, "VIC_SPR4_X"),
    (0xd009, "VIC_SPR4_Y"),
    (0xd00a, "VIC_SPR5_X"),
    (0xd00b, "VIC_SPR5_Y"),
    (0xd00c, "VIC_SPR6_X"),
    (0xd00d, "VIC_SPR6_Y"),
    (0xd00e, "VIC_SPR7_X"),
    (0xd00f, "VIC_SPR7_Y"),
    (0xd010, "VIC_SPR_HI_X"),
    (0xd015, "VIC_SPR_ENA"),
    (0xd017, "VIC_SPR_EXP_Y"),
    (0xd01d, "VIC_SPR_EXP_X"),
    (0xd01c, "VIC_SPR_MCOLOR"),
    (0xd01b, "VIC_SPR_BG_PRIO"),
    (0xd025, "VIC_SPR_MCOLOR0"),
    (0xd026, "VIC_SPR_MCOLOR1"),
    (0xd027, "VIC_SPR0_COLOR"),
    (0xd028, "VIC_SPR1_COLOR"),
    (0xd029, "VIC_SPR2_COLOR"),
    (0xd02a, "VIC_SPR3_COLOR"),
    (0xd02b, "VIC_SPR4_COLOR"),
    (0xd02c, "VIC_SPR5_COLOR"),
    (0xd02d, "VIC_SPR6_COLOR"),
    (0xd02e, "VIC_SPR7_COLOR"),
    (0xd011, "VIC_CTRL1"),
    (0xd016, "VIC_CTRL2"),
    (0xd012, "VIC_HLINE"),
    (0xd013, "VIC_LPEN_X"),
    (0xd014, "VIC_LPEN_Y"),
    (0xd018, "VIC_VIDEO_ADR"),
    (0xd019, "VIC_IRR"),
    (0xd01a, "VIC_IMR"),
    (0xd020, "VIC_BORDERCOLOR"),
    (0xd021, "VIC_BG_COLOR0"),
    (0xd022, "VIC_BG_COLOR1"),
    (0xd023, "VIC_BG_COLOR2"),
    (0xd024, "VIC_BG_COLOR3"),
    (0xd02f, "VIC_KBD_128"),
    (0xd030, "VIC_CLK_128"),
    (0xd400, "SID_S1Lo"),
    (0xd401, "SID_S1Hi"),
    (0xd402, "SID_PB1Lo"),
    (0xd403, "SID_PB1Hi"),
    (0xd404, "SID_Ctl1"),
    (0xd405, "SID_AD1"),
    (0xd406, "SID_SUR1"),
    (0xd407, "SID_S2Lo"),
    (0xd408, "SID_S2Hi"),
    (0xd409, "SID_PB2Lo"),
    (0xd40a, "SID_PB2Hi"),
    (0xd40b, "SID_Ctl2"),
    (0xd40c, "SID_AD2"),
    (0xd40d, "SID_SUR2"),
    (0xd40e, "SID_S3Lo"),
    (0xd40f, "SID_S3Hi"),
    (0xd410, "SID_PB3Lo"),
    (0xd411, "SID_PB3Hi"),
    (0xd412, "SID_Ctl3"),
    (0xd413, "SID_AD3"),
    (0xd414, "SID_SUR3"),
    (0xd415, "SID_FltLo"),
    (0xd416, "SID_FltHi"),
    (0xd417, "SID_FltCtl"),
    (0xd418, "SID_Amp"),
    (0xd419, "SID_ADConv1"),
    (0xd41a, "SID_ADConv2"),
    (0xd41b, "SID_Noise"),
    (0xd41c, "SID_Read3"),
    (0xd600, "VDC_INDEX"),
    (0xd601, "VDC_DATA"),
    (0xdc00, "CIA1_PRA"),
    (0xdc01, "CIA1_PRB"),
    (0xdc02, "CIA1_DDRA"),
    (0xdc03, "CIA1_DDRB"),
    (0xdc08, "CIA1_TOD10"),
    (0xdc09, "CIA1_TODSEC"),
    (0xdc0a, "CIA1_TODMIN"),
    (0xdc0b, "CIA1_TODHR"),
    (0xdc0d, "CIA1_ICR"),
    (0xdc0e, "CIA1_CRA"),
    (0xdc0f, "CIA1_CRB"),
    (0xdd00, "CIA2_PRA"),
    (0xdd01, "CIA2_PRB"),
    (0xdd02, "CIA2_DDRA"),
    (0xdd03, "CIA2_DDRB"),
    (0xdd08, "CIA2_TOD10"),
    (0xdd09, "CIA2_TODSEC"),
    (0xdd0a, "CIA2_TODMIN"),
    (0xdd0b, "CIA2_TODHR"),
    (0xdd0d, "CIA2_ICR"),
    (0xdd0e, "CIA2_CRA"),
    (0xdd0f, "CIA2_CRB"),
];

/// VICE snapshot (`libr/bin/p/bin_vsf.c`): C64/C128 machine header,
/// then length-prefixed modules; ROM/RAM sections, fixed I/O
/// symbols, entry from MAINCPU pc.
fn is_vsf(data: &[u8]) -> bool {
    data.starts_with(b"VICE Snapshot File\x1a")
}

fn from_vsf(data: &[u8]) -> Option<BinFile> {
    if !is_vsf(data) || data.len() < 21 {
        return None;
    }
    let machine = &data[21..data.len().min(41)];
    let c128 = if machine.starts_with(b"C64") {
        false
    } else if machine.starts_with(b"C128") {
        true
    } else {
        return None;
    };
    let mut offset = 37usize;
    if data
        .get(offset..offset + 14)
        .is_some_and(|v| &v[..13] == b"VICE Version\x1a")
    {
        offset += 21;
    }
    let (mut mem, mut rom, mut pc) = (0u64, 0u64, None);
    while offset < data.len() {
        let hdr = data.get(offset..offset + 22)?;
        let name = &hdr[..16];
        let (major, length) = (hdr[16], rd32le0(hdr, 18) as usize);
        if length == 0 {
            break;
        }
        let body = (offset + 22) as u64;
        if major == 0 {
            if (name.starts_with(b"C64MEM") && !name.starts_with(b"C64MEMHACKS"))
                || name.starts_with(b"C128MEM")
            {
                mem = body;
            } else if name.starts_with(b"C64ROM") || name.starts_with(b"C128ROM") {
                rom = body;
            }
        } else if major == 1 && name.starts_with(b"MAINCPU") {
            pc = data
                .get(offset + 22..offset + 22 + 19)
                .map(|cpu| rd16le0(cpu, 8) as u64);
        }
        offset += length;
    }
    let mem_off: u64 = if c128 { 12 } else { 4 };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Vsf,
            arch: Arch::M6502,
            bits: 8,
            endian: Endian::Little,
            entry: pc.unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let add = |out: &mut BinFile, name: &str, paddr: u64, size: u64, vaddr: u64, perm: Perm| {
        out.sections.push(Section {
            name: name.to_string(),
            vaddr,
            paddr,
            size,
            vsize: size,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    };
    if rom != 0 {
        if !c128 {
            add(&mut out, "BASIC", rom + 8192, 8192, 0xa000, Perm::RX);
            add(&mut out, "KERNAL", rom, 8192, 0xe000, Perm::RX);
        } else {
            add(&mut out, "BASIC", rom + 8192, 28 * 1024, 0x4000, Perm::RX);
            add(
                &mut out,
                "MONITOR",
                rom + 8192 + 28 * 1024,
                4096,
                0xb000,
                Perm::RX,
            );
            add(&mut out, "EDITOR", rom + 40960, 4096, 0xc000, Perm::RX);
            add(&mut out, "KERNAL", rom, 8192, 0xe000, Perm::RX);
        }
    }
    if mem != 0 {
        if !c128 {
            add(&mut out, "RAM", mem + mem_off, 64 * 1024, 0, Perm::RWX);
        } else {
            add(
                &mut out,
                "RAM BANK 0",
                mem + mem_off,
                64 * 1024,
                0,
                Perm::RWX,
            );
            add(
                &mut out,
                "RAM BANK 1",
                mem + mem_off + 64 * 1024,
                64 * 1024,
                0,
                Perm::RWX,
            );
        }
    }
    for &(addr, name) in VSF_SYMBOLS {
        out.symbols.push(Symbol {
            name: name.to_string(),
            addr: addr as u64,
            size: 2,
            kind: SymbolKind::Unknown,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
        let _ = mem + mem_off + addr as u64; // reference paddr
    }
    out.entries
        .push(Entry::program(mem + mem_off, pc.unwrap_or(0)));
    Some(out)
}

/// Compiled Lua (`libr/bin/p/bin_lua.c` + `format/lua/lua.c`):
/// 5.3/5.4/5.5 headers, recursive function prototypes. Sections
/// are segments in the reference (`rabin2 -SS`), emitted
/// post-order (nested prototypes before their parent), as are
/// the per-function symbols. A valid header loads even when the
/// root function then fails to parse; whatever nested functions
/// completed stay listed and no entry is reported.
struct LuaHeader {
    ver: u8,
    is_le: bool,
    int_size: usize,
    size_size: usize,
    instruction_size: usize,
    lua_int_size: usize,
    lua_number_size: usize,
    header_size: usize,
    symbols: Vec<Symbol>,
}

fn lua_symbol(name: String, addr: u64, size: u64, kind: SymbolKind) -> Symbol {
    Symbol {
        name,
        addr,
        size,
        kind,
        bind: SymbolBind::Unknown,
        is_import: false,
    }
}

fn lua_header(data: &[u8]) -> Option<LuaHeader> {
    if !data.starts_with(b"\x1bLua") {
        return None;
    }
    let mut lh = LuaHeader {
        ver: 0,
        is_le: true,
        int_size: 4,
        size_size: 8,
        instruction_size: 4,
        lua_int_size: 8,
        lua_number_size: 8,
        header_size: 0,
        symbols: Vec::new(),
    };
    let mut pos = 4usize;
    let mark = |lh: &mut LuaHeader, pos: usize, name: &str, start: usize| {
        if pos > start {
            lh.symbols.push(lua_symbol(
                name.to_string(),
                start as u64,
                (pos - start) as u64,
                SymbolKind::Unknown,
            ));
        }
        pos
    };
    let byte = |data: &[u8], pos: &mut usize| -> Option<u8> {
        let b = *data.get(*pos)?;
        *pos += 1;
        Some(b)
    };
    let valid_size = |data: &[u8], pos: &mut usize| -> Option<usize> {
        let n = byte(data, pos)? as usize;
        matches!(n, 2 | 4 | 8).then_some(n)
    };
    let read_int = |data: &[u8], pos: &mut usize, size: usize, le: bool| -> Option<u64> {
        let bytes = data.get(*pos..*pos + size)?;
        *pos += size;
        let mut v = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            v |= (b as u64) << (8 * if le { i } else { size - 1 - i });
        }
        Some(v)
    };
    let mut where_ = mark(&mut lh, pos, "lua-header", 0);
    lh.ver = byte(data, &mut pos)?;
    if !(0x53..=0x55).contains(&lh.ver) {
        return None;
    }
    where_ = mark(&mut lh, pos, "lua-version", where_);
    byte(data, &mut pos)?; // format, unchecked
    where_ = mark(&mut lh, pos, "lua-format", where_);
    if data.get(pos..pos + 6)? != b"\x19\x93\r\n\x1a\n" {
        return None;
    }
    pos += 6;
    where_ = mark(&mut lh, pos, "stringterminators", where_);
    // checkInteger with endian detection: try current, flip once.
    let check_int = |lh: &mut LuaHeader,
                     data: &[u8],
                     pos: &mut usize,
                     size: usize,
                     expected: u64,
                     detect: bool|
     -> bool {
        let mask = u64::MAX >> (64 - size * 8);
        let start = *pos;
        let Some(v) = read_int(data, pos, size, lh.is_le) else {
            return false;
        };
        if v == expected & mask {
            return true;
        }
        if detect {
            lh.is_le = !lh.is_le;
            *pos = start;
            return read_int(data, pos, size, lh.is_le) == Some(expected & mask);
        }
        false
    };
    if lh.ver == 0x53 || lh.ver == 0x55 {
        lh.int_size = valid_size(data, &mut pos)?;
        where_ = mark(&mut lh, pos, "int-size", where_);
        if lh.ver == 0x53 {
            lh.size_size = valid_size(data, &mut pos)?;
            where_ = mark(&mut lh, pos, "size-size", where_);
        } else {
            let size = lh.int_size;
            if !check_int(&mut lh, data, &mut pos, size, (-0x5678i64) as u64, true) {
                return None;
            }
            where_ = mark(&mut lh, pos, "check-c-int", where_);
        }
    }
    lh.instruction_size = valid_size(data, &mut pos)?;
    where_ = mark(&mut lh, pos, "instruction-size", where_);
    if lh.instruction_size != 4 {
        return None;
    }
    if lh.ver == 0x55 {
        let size = lh.instruction_size;
        if !check_int(&mut lh, data, &mut pos, size, 0x1234_5678, false) {
            return None;
        }
        where_ = mark(&mut lh, pos, "check-instruction", where_);
    }
    lh.lua_int_size = valid_size(data, &mut pos)?;
    where_ = mark(&mut lh, pos, "lua-int-size", where_);
    if lh.ver != 0x55 {
        lh.lua_number_size = valid_size(data, &mut pos)?;
        where_ = mark(&mut lh, pos, "lua-number-size", where_);
    }
    let expected = if lh.ver == 0x55 {
        (-0x5678i64) as u64
    } else {
        0x5678
    };
    let (size, detect) = (lh.lua_int_size, lh.ver != 0x55);
    if !check_int(&mut lh, data, &mut pos, size, expected, detect) {
        return None;
    }
    where_ = mark(&mut lh, pos, "check-int", where_);
    if lh.ver == 0x55 {
        lh.lua_number_size = valid_size(data, &mut pos)?;
        where_ = mark(&mut lh, pos, "lua-number-size", where_);
    }
    let num_bits = read_int(data, &mut pos, lh.lua_number_size, lh.is_le)?;
    let want = if lh.ver == 0x55 { -370.5 } else { 370.5 };
    if f64::from_bits(num_bits) != want {
        return None;
    }
    where_ = mark(&mut lh, pos, "check-number", where_);
    byte(data, &mut pos)?; // upvalues
    where_ = mark(&mut lh, pos, "upvalues", where_);
    lh.header_size = where_;
    Some(lh)
}

struct LuaFunc {
    offset: usize,
    name: String,
    line_offset: usize,
    lastline_offset: usize,
    code_offset: usize,
    code_start: usize,
    code_size: u64,
    code_count_size: u64,
    const_offset: usize,
    const_count_size: u64,
    upvalue_offset: usize,
    upvalue_count_size: u64,
    protos_offset: usize,
    protos_count_size: u64,
    debug_offset: usize,
    size: usize,
}

struct LuaParser<'a> {
    lh: &'a LuaHeader,
    data: &'a [u8],
    strings: Vec<BinString>,
    stored: Vec<(usize, usize)>,
    funcs: Vec<LuaFunc>,
}

impl LuaParser<'_> {
    fn has(&self, offset: usize, len: usize) -> bool {
        offset <= self.data.len() && len <= self.data.len() - offset
    }

    fn read_count(&self, offset: &mut usize) -> Option<(u64, u64)> {
        let start = *offset;
        let mut n = 0u64;
        if self.lh.ver >= 0x54 {
            loop {
                if !self.has(*offset, 1) || *offset - start >= 10 {
                    return None;
                }
                let b = self.data[*offset];
                *offset += 1;
                if n > (u64::MAX - (b & 0x7f) as u64) / 128 {
                    return None;
                }
                n = (n << 7) | (b & 0x7f) as u64;
                let cont = if self.lh.ver == 0x55 {
                    b & 0x80 != 0
                } else {
                    b & 0x80 == 0
                };
                if !cont {
                    break;
                }
            }
        } else {
            let size = self.lh.int_size;
            if !self.has(*offset, size) {
                return None;
            }
            for i in 0..size {
                let shift = 8 * if self.lh.is_le { i } else { size - 1 - i };
                n |= (self.data[*offset + i] as u64) << shift;
            }
            *offset += size;
        }
        Some((n, (*offset - start) as u64))
    }

    /// Returns (next offset, content offset, content length).
    /// `collect` mirrors the reference strings callback.
    fn parse_string(&mut self, mut offset: usize, collect: bool) -> Option<(usize, usize, usize)> {
        let mut n: u64;
        if self.lh.ver >= 0x54 {
            n = self.read_count(&mut offset)?.0;
        } else {
            if !self.has(offset, 1) {
                return None;
            }
            n = self.data[offset] as u64;
            offset += 1;
            if n == 0xff {
                let size = self.lh.size_size;
                if !self.has(offset, size) {
                    return None;
                }
                // parseSize is little-endian regardless of header.
                n = 0;
                for i in 0..size {
                    n |= (self.data[offset + i] as u64) << (8 * i);
                }
                offset += size;
            }
        }
        let stored_nul = self.lh.ver == 0x55;
        let mut content = offset;
        if n == 0 {
            if !stored_nul {
                return Some((offset, content, 0));
            }
            let index = self.read_count(&mut offset)?.0;
            if index > self.stored.len() as u64 {
                return None;
            }
            if index == 0 {
                return Some((offset, content, 0));
            }
            let (off, len) = self.stored[index as usize - 1];
            content = off;
            n = len as u64;
        } else {
            n -= 1;
            let n = usize::try_from(n).ok()?;
            if !self.has(offset, n)
                || (stored_nul && (!self.has(offset + n, 1) || self.data[offset + n] != 0))
            {
                return None;
            }
            if stored_nul {
                self.stored.push((offset, n));
            }
            offset += n + stored_nul as usize;
            if collect {
                self.strings.push(BinString {
                    addr: content as u64,
                    value: String::from_utf8_lossy(&self.data[content..content + n]).into_owned(),
                });
            }
            return Some((offset, content, n));
        }
        Some((offset, content, n as usize))
    }

    fn parse_constants(&mut self, mut offset: usize) -> Option<(usize, u64)> {
        let (count, width) = self.read_count(&mut offset)?;
        if count > (self.data.len() - offset) as u64 {
            return None;
        }
        for _ in 0..count {
            if !self.has(offset, 1) {
                return None;
            }
            let mut ty = self.data[offset];
            offset += 1;
            if self.lh.ver >= 0x54 {
                if ty == 1 || ty == 17 {
                    continue;
                }
                if ty == 3 || ty == 19 {
                    ty ^= 16;
                }
            }
            let n = match ty {
                0 => 0,
                1 => 1,
                3 => self.lh.lua_number_size,
                19 => {
                    if self.lh.ver == 0x55 {
                        self.read_count(&mut offset)?;
                        0
                    } else {
                        self.lh.lua_int_size
                    }
                }
                4 | 20 => {
                    offset = self.parse_string(offset, true)?.0;
                    0
                }
                _ => return None,
            };
            if !self.has(offset, n) {
                return None;
            }
            offset += n;
        }
        Some((offset, width))
    }

    fn parse_upvalues(&self, mut offset: usize) -> Option<(usize, u64)> {
        let (count, width) = self.read_count(&mut offset)?;
        let each: u64 = if self.lh.ver >= 0x54 { 3 } else { 2 };
        let bytes = count.checked_mul(each)?;
        if bytes > (self.data.len() - offset) as u64 {
            return None;
        }
        Some((offset + bytes as usize, width))
    }

    fn align(&self, offset: &mut usize, align: usize) -> Option<()> {
        let padding = (align - *offset % align) % align;
        if !self.has(*offset, padding) {
            return None;
        }
        *offset += padding;
        Some(())
    }

    fn parse_debug(&mut self, mut offset: usize) -> Option<usize> {
        let (count, _) = self.read_count(&mut offset)?;
        let each: u64 = if self.lh.ver >= 0x54 {
            1
        } else {
            self.lh.int_size as u64
        };
        let bytes = count.checked_mul(each)?;
        if bytes > (self.data.len() - offset) as u64 {
            return None;
        }
        offset += bytes as usize;
        if self.lh.ver >= 0x54 {
            let (count, _) = self.read_count(&mut offset)?;
            if count > ((self.data.len() - offset) / 2) as u64 {
                return None;
            }
            if self.lh.ver == 0x55 && count != 0 {
                self.align(&mut offset, self.lh.int_size)?;
                let bytes = count.checked_mul((self.lh.int_size * 2) as u64)?;
                if bytes > (self.data.len() - offset) as u64 {
                    return None;
                }
                offset += bytes as usize;
            } else {
                for _ in 0..count {
                    self.read_count(&mut offset)?;
                    self.read_count(&mut offset)?;
                }
            }
        }
        let (count, _) = self.read_count(&mut offset)?;
        if count > (self.data.len() - offset) as u64 {
            return None;
        }
        for _ in 0..count {
            offset = self.parse_string(offset, true)?.0;
            self.read_count(&mut offset)?;
            self.read_count(&mut offset)?;
        }
        let (count, _) = self.read_count(&mut offset)?;
        if count > (self.data.len() - offset) as u64 {
            return None;
        }
        for _ in 0..count {
            offset = self.parse_string(offset, true)?.0;
        }
        Some(offset)
    }

    fn parse_function(&mut self, offset: usize, depth: usize) -> Option<usize> {
        let start = offset;
        let mut offset = offset;
        let mut name = String::new();
        if self.lh.ver != 0x55 {
            let (next, content, len) = self.parse_string(offset, false)?;
            offset = next;
            name = String::from_utf8_lossy(&self.data[content..content + len]).into_owned();
        }
        let line_offset = offset;
        self.read_count(&mut offset)?;
        let lastline_offset = offset;
        self.read_count(&mut offset)?;
        if !self.has(offset, 3) {
            return None;
        }
        offset += 3; // numParams, isVarArg, maxStackSize
        let code_offset = offset;
        let (code_size, code_count_size) = self.read_count(&mut offset)?;
        if self.lh.ver == 0x55 {
            self.align(&mut offset, self.lh.instruction_size)?;
        }
        let code_bytes = code_size.checked_mul(self.lh.instruction_size as u64)?;
        if code_bytes > (self.data.len() - offset) as u64 {
            return None;
        }
        let code_start = offset;
        offset += code_bytes as usize;
        let const_offset = offset;
        let (next, const_count_size) = self.parse_constants(offset)?;
        offset = next;
        let upvalue_offset = offset;
        let (next, upvalue_count_size) = self.parse_upvalues(offset)?;
        offset = next;
        let protos_offset = offset;
        let (count, protos_count_size) = self.read_count(&mut offset)?;
        if count > (self.data.len() - offset) as u64 || depth >= 200 {
            return None;
        }
        for _ in 0..count {
            offset = self.parse_function(offset, depth + 1)?;
        }
        if self.lh.ver == 0x55 {
            let (next, content, len) = self.parse_string(offset, true)?;
            offset = next;
            name = String::from_utf8_lossy(&self.data[content..content + len]).into_owned();
        }
        let debug_offset = offset;
        offset = self.parse_debug(offset)?;
        self.funcs.push(LuaFunc {
            offset: start,
            name,
            line_offset,
            lastline_offset,
            code_offset,
            code_start,
            code_size,
            code_count_size,
            const_offset,
            const_count_size,
            upvalue_offset,
            upvalue_count_size,
            protos_offset,
            protos_count_size,
            debug_offset,
            size: offset - start,
        });
        Some(offset)
    }
}

fn is_lua(data: &[u8]) -> bool {
    data.starts_with(b"\x1bLua")
}

fn from_lua(data: &[u8]) -> Option<BinFile> {
    let lh = lua_header(data)?;
    let mut parser = LuaParser {
        lh: &lh,
        data,
        strings: Vec::new(),
        stored: Vec::new(),
        funcs: Vec::new(),
    };
    let root_ok = parser.parse_function(lh.header_size, 0).is_some();
    let funcs = parser.funcs;
    let strings = parser.strings;
    let entry = if root_ok {
        funcs.last().map_or(0, |f| f.code_start as u64)
    } else {
        0
    };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Lua,
            arch: Arch::Lua,
            bits: (lh.instruction_size * 8) as u32,
            endian: if lh.is_le {
                Endian::Little
            } else {
                Endian::Big
            },
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        strings,
        ..Default::default()
    };
    let segment = |name: String, addr: usize, size: usize, perm: Perm| Section {
        name,
        vaddr: addr as u64,
        paddr: addr as u64,
        size: size as u64,
        vsize: size as u64,
        perm,
        flags: 0,
        is_segment: true,
        is_data: false,
    };
    out.segments.push(segment(
        "lua-header".to_string(),
        0,
        lh.header_size,
        Perm::R,
    ));
    out.symbols.extend(lh.symbols.iter().cloned());
    for f in &funcs {
        let label = if f.name.is_empty() {
            format!("0x{:x}", f.offset)
        } else {
            f.name.clone()
        };
        out.segments.push(segment(
            format!("header.{label}"),
            f.offset,
            f.code_offset - f.offset,
            Perm::R,
        ));
        out.segments.push(segment(
            format!("code.{label}"),
            f.code_offset,
            f.const_offset - f.code_offset,
            Perm::RX,
        ));
        out.segments.push(segment(
            format!("consts.{label}"),
            f.const_offset,
            f.upvalue_offset - f.const_offset,
            Perm::R,
        ));
        out.segments.push(segment(
            format!("upvalues.{label}"),
            f.upvalue_offset,
            f.protos_offset - f.upvalue_offset,
            Perm::R,
        ));
        out.segments.push(segment(
            format!("debuginfo.{label}"),
            f.debug_offset,
            f.offset + f.size - f.debug_offset,
            Perm::R,
        ));
        let sym_label = label.replace('@', "_");
        let fields: [(&str, usize, u64, SymbolKind); 10] = [
            (
                "lineDefined",
                f.line_offset,
                (f.lastline_offset - f.line_offset) as u64,
                SymbolKind::Unknown,
            ),
            (
                "lastLineDefined",
                f.lastline_offset,
                (f.code_offset - 3 - f.lastline_offset) as u64,
                SymbolKind::Unknown,
            ),
            ("numParams", f.code_offset - 3, 1, SymbolKind::Unknown),
            ("isVarArg", f.code_offset - 2, 1, SymbolKind::Unknown),
            ("maxStackSize", f.code_offset - 1, 1, SymbolKind::Unknown),
            (
                "codesize",
                f.code_offset,
                f.code_count_size,
                SymbolKind::Unknown,
            ),
            (
                "func",
                f.code_start,
                lh.instruction_size as u64 * f.code_size,
                SymbolKind::Func,
            ),
            (
                "constsize",
                f.const_offset,
                f.const_count_size,
                SymbolKind::Unknown,
            ),
            (
                "upvaluesize",
                f.upvalue_offset,
                f.upvalue_count_size,
                SymbolKind::Unknown,
            ),
            (
                "prototypesize",
                f.protos_offset,
                f.protos_count_size,
                SymbolKind::Unknown,
            ),
        ];
        for (field, addr, size, kind) in fields {
            out.symbols.push(lua_symbol(
                format!("{field}.{sym_label}"),
                addr as u64,
                size,
                kind,
            ));
        }
    }
    if root_ok {
        out.entries.push(Entry::program(entry, entry));
    }
    Some(out)
}

/// Microsoft Xbox XBE (`libr/bin/p/bin_xbe.c`): 376-byte header,
/// section table, kernel thunk table XOR-obfuscated with the
/// retail/debug/Chihiro keys selected from the stored entry
/// point. Library versions have no `BinFile` field (like SOM
/// libs) and are not retained.
fn is_xbe(data: &[u8]) -> bool {
    data.starts_with(b"XBEH")
}

fn from_xbe(data: &[u8]) -> Option<BinFile> {
    if !is_xbe(data) || data.len() < 376 {
        return None;
    }
    let le32 = |off: usize| rd32le0(data, off);
    let base = le32(260);
    let sections_count = le32(284);
    let sechdr_addr = le32(288);
    let stored_ep = le32(296);
    let kernel_thunk_addr = le32(344);
    let (ep_key, kt_key): (u32, u32) = if stored_ep & 0xf000_0000 == 0x4000_0000 {
        (0x40b5_c16e, 0x2290_059d)
    } else if (stored_ep ^ 0xa8fc_57ab) > 0x0100_0000 {
        (0x9485_9d4b, 0xefb1_f152)
    } else {
        (0xa8fc_57ab, 0x5b6d_40b6)
    };
    let ep = stored_ep ^ ep_key;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Xbe,
            arch: Arch::X86,
            bits: 32,
            endian: Endian::Little,
            entry: ep as u64,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.entries.push(Entry {
        baddr: base as u64,
        ..Entry::program((ep as u64).wrapping_sub(base as u64), ep as u64)
    });

    // Sections: any table/name failure drops the whole list,
    // like the reference sections_vec error path.
    let mut sects: Vec<(u32, u32, u32, u32, u32, u32)> = Vec::new();
    if (1..=255).contains(&sections_count) {
        let addr = sechdr_addr.wrapping_sub(base) as usize;
        let table_bytes = sections_count as usize * 56;
        if addr <= data.len() && table_bytes <= data.len() - addr {
            for i in 0..sections_count as usize {
                let off = addr + i * 56;
                sects.push((
                    le32(off),
                    le32(off + 4),
                    le32(off + 8),
                    le32(off + 12),
                    le32(off + 16),
                    le32(off + 20),
                ));
            }
        }
    }
    let mut sections: Vec<Section> = Vec::new();
    let mut sections_ok = !sects.is_empty();
    for (i, &(flags, vaddr, vsize, offset, size, name_addr)) in sects.iter().enumerate() {
        let name_off = name_addr.wrapping_sub(base) as usize;
        if name_off > data.len() || 256 > data.len() - name_off {
            sections_ok = false;
            break;
        }
        let raw = &data[name_off..name_off + 256];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(255);
        let name_bytes = &raw[..end];
        let printable = name_bytes
            .iter()
            .all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'));
        let name = if printable {
            String::from_utf8_lossy(name_bytes).into_owned()
        } else {
            String::new()
        };
        let mut perm = Perm::R;
        if flags & 0x04 != 0 {
            perm = Perm(perm.0 | Perm::X.0);
        }
        if flags & 0x01 != 0 {
            perm = Perm(perm.0 | Perm::W.0);
        }
        sections.push(Section {
            name: format!("{name}.{i}"),
            vaddr: vaddr as u64,
            paddr: offset as u64,
            size: size as u64,
            vsize: vsize as u64,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    if sections_ok {
        out.sections = sections;
    }

    // Kernel thunk symbols: the thunk table must sit inside a
    // section and the full 378-entry table must fit in the file.
    let kt_addr = kernel_thunk_addr ^ kt_key;
    if sechdr_addr >= base && !sects.is_empty() {
        let holder = sects
            .iter()
            .find(|&&(_, vaddr, vsize, _, _, _)| {
                kt_addr >= vaddr && (kt_addr as u64) < vaddr as u64 + vsize as u64
            })
            .copied();
        if let Some((_, vaddr, _, offset, _, _)) = holder {
            let addr = offset as usize + (kt_addr - vaddr) as usize;
            if addr <= data.len() && 378 * 4 <= data.len() - addr {
                for i in 0..378usize {
                    let thunk = le32(addr + i * 4);
                    if thunk == 0 {
                        break;
                    }
                    let index = thunk ^ 0x8000_0000;
                    if thunk & 0x8000_0000 != 0 && (1..=378).contains(&index) {
                        let vaddr = kt_addr as u64 + 4 * i as u64;
                        out.symbols.push(Symbol {
                            name: format!(
                                "kt.{}",
                                crate::xbe_kernel::XBE_KERNEL[index as usize - 1]
                            ),
                            addr: vaddr,
                            size: 4,
                            kind: SymbolKind::Unknown,
                            bind: SymbolBind::Unknown,
                            is_import: false,
                        });
                    }
                }
            }
        }
    }
    Some(out)
}

/// QNX LMF executable (`libr/bin/p/bin_qnx.c`): 6-byte records
/// (type, reserved, data_nbytes u16, spare u16) after a 48-byte
/// header record. Load/resource records become sections (perm
/// none, like the reference), fixup records relocations of kind
/// 'f'/'F'; the walk must reach an image-end record. Header
/// fields, resources and the rw-end signature have no `BinFile`
/// field and are not retained. The entry vaddr is the header
/// code_offset with baddr image_base, as the reference displays.
fn is_qnx(data: &[u8]) -> bool {
    data.len() >= 6
        && data[0] == 0
        && data[1] == 0
        && rd16le0(data, 4) == 0
        && (rd16le0(data, 2) as usize) >= 48
        && (rd16le0(data, 2) as usize) <= data.len() - 6
}

fn from_qnx(data: &[u8]) -> Option<BinFile> {
    if data.len() < 6 {
        return None;
    }
    let (code_offset, image_base) = if data.len() >= 54 {
        (rd32le0(data, 30) as u64, rd32le0(data, 42) as u64)
    } else {
        (0, 0)
    };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Qnx,
            arch: Arch::X86,
            bits: 64,
            endian: Endian::Little,
            entry: code_offset,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.entries.push(Entry {
        baddr: image_base,
        ..Entry::program(code_offset, code_offset)
    });
    let mut offset = 6 + rd16le0(data, 2) as usize;
    loop {
        if offset + 6 > data.len() {
            return None;
        }
        let rec_type = data[offset];
        let nbytes = rd16le0(data, offset + 2) as usize;
        offset += 6;
        match rec_type {
            5 => break,
            6 => {
                if nbytes < 8 || offset + 8 > data.len() {
                    return None;
                }
                let size = (nbytes - 8) as u64;
                out.sections.push(Section {
                    name: "LMF_RESOURCE".to_string(),
                    vaddr: 0,
                    paddr: (offset + 8) as u64,
                    size,
                    vsize: size,
                    perm: Perm(0),
                    flags: 0,
                    is_segment: false,
                    is_data: false,
                });
            }
            2 => {
                if offset + 6 > data.len() || nbytes < 6 {
                    return None;
                }
                let size = (nbytes - 6) as u64;
                out.sections.push(Section {
                    name: "LMF_LOAD".to_string(),
                    vaddr: rd32le0(data, offset + 2) as u64,
                    paddr: offset as u64,
                    size,
                    vsize: size,
                    perm: Perm(0),
                    flags: 0,
                    is_segment: false,
                    is_data: false,
                });
            }
            3 | 4 => {
                if offset + 6 > data.len() {
                    return None;
                }
                out.relocations.push(Reloc {
                    addr: rd32le0(data, offset + 2) as u64,
                    kind: if rec_type == 3 {
                        b'f' as u32
                    } else {
                        b'F' as u32
                    },
                    symbol: None,
                    addend: None,
                });
            }
            _ => {}
        }
        offset += nbytes;
    }
    Some(out)
}

/// FAT boot-sector geometry check (`libr/fs/p/fs_fat.h`), boolean
/// part only: `bin_fs` uses it to claim a file as "fat" before
/// the generic filesystem magic table.
fn fat_geometry_ok(b: &[u8]) -> bool {
    if rd16le0(b, 510) != 0xaa55 {
        return false;
    }
    let sector_size = rd16le0(b, 11) as u64;
    let spc = b[13] as u64;
    if !(512..=4096).contains(&sector_size)
        || sector_size & (sector_size - 1) != 0
        || spc == 0
        || spc > 128
        || spc & (spc - 1) != 0
    {
        return false;
    }
    let reserved = rd16le0(b, 14) as u64;
    let fats = b[16] as u64;
    let root_entries = rd16le0(b, 17) as u64;
    let mut sectors = rd16le0(b, 19) as u64;
    if sectors == 0 {
        sectors = rd32le0(b, 32) as u64;
    }
    let fat16 = rd16le0(b, 22) as u64;
    let fat_sectors = if fat16 != 0 {
        fat16
    } else {
        rd32le0(b, 36) as u64
    };
    let root_sectors = (root_entries * 32).div_ceil(sector_size);
    let overhead = reserved + fats * fat_sectors + root_sectors;
    if reserved == 0 || fats == 0 || fat_sectors == 0 || overhead >= sectors {
        return false;
    }
    let clusters = (sectors - overhead) / spc;
    let bits: u64 = if clusters < 4085 {
        12
    } else if clusters < 65525 {
        16
    } else {
        32
    };
    if clusters == 0
        || clusters >= 0x0fff_fff0
        || (clusters + 2) * bits > fat_sectors * sector_size * 8
    {
        return false;
    }
    if bits == 32 {
        let root_cluster = (rd32le0(b, 44) & 0x0fff_ffff) as u64;
        let flags = rd16le0(b, 40);
        let active = if flags & 0x80 != 0 { flags & 15 } else { 0 } as u64;
        if fat16 != 0
            || root_entries != 0
            || rd16le0(b, 42) != 0
            || active >= fats
            || root_cluster < 2
            || root_cluster >= clusters + 2
        {
            return false;
        }
    } else if fat16 == 0 || root_entries == 0 {
        return false;
    }
    true
}

/// Filesystem autodetect (`libr/bin/p/bin_fs.c` + the `fstypes`
/// table in `libr/fs/fs.c`; tar/cpio/zip rows are AUTOZIP-gated
/// and absent from the reference build). The reference loop
/// breaks, not continues, when a 1024-byte read at a type's
/// magic offset runs past EOF, so types after fossil are only
/// reachable in files of at least 0x20400 bytes.
fn fs_name(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 512 && fat_geometry_ok(&data[..512]) {
        return Some("fat");
    }
    const TYPES: &[(usize, &[u8], &str)] = &[
        (0x400, b"BD", "hfs"),
        (0x400, b"H+", "hfsplus"),
        (0x400, b"HX", "hfsplus"),
        (0x0, b"\x31\x18", "ubifs"),
        (0x36, b"FAT12", "fat"),
        (0x36, b"FAT16", "fat"),
        (0x52, b"FAT32", "fat"),
        (0x20000, b"\x37\x76\xae\x89", "fossil"),
        (0x438, b"\x53\xef", "ext2"),
        (0x10040, b"_BHRfS_M", "btrfs"),
        (0x8000, b"\x01CD0", "iso9660"),
        (0x5020, b"NXSB", "apfs"),
        (0x3, b"NTFS    ", "ntfs"),
        (0x410, b"\x7f\x13", "minix"),
        (0x8000, b"JFS1", "jfs"),
        (0x10034, b"ReIsEr", "reiserfs"),
        (0x0, b"hsqs", "squashfs"),
        (0x0, b"XFSB", "xfs"),
        (0x8000, b"BEA01", "udf"),
        (0x0, b"DOS", "affs"),
        (544, b"\x31\x53\x46\x42", "bfs"),
        (544, b"\x31\x53\x42\x4f", "bfs"),
    ];
    for &(off, magic, name) in TYPES {
        if data.len() < off + 1024 {
            break;
        }
        if &data[off..off + magic.len()] == magic {
            return Some(name);
        }
    }
    None
}

fn from_fs(data: &[u8]) -> Option<BinFile> {
    let name = fs_name(data)?;
    Some(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Fs,
            arch: Arch::Any,
            bits: 32,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: Some(name.to_string()),
        }),
        ..Default::default()
    })
}

/// IO-plugin bin (`libr/bin/p/bin_io.c`): check always fails, so
/// only forcing loads it; load always succeeds. Info is fixed
/// (arm/64/big-endian) with the class taken from bytes at 0x100;
/// sections/symbols/entries come from IO commands and are empty
/// without a live IO backend, like the reference under rabin2.
fn from_io(data: &[u8]) -> BinFile {
    let raw = data.get(0x100..0x120).unwrap_or(&[]);
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let class: String = raw[..end]
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Io,
            arch: Arch::Arm,
            bits: 64,
            endian: Endian::Big,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: if class.is_empty() { None } else { Some(class) },
        }),
        ..Default::default()
    }
}

/// Virtual address to file offset through the section table, or
/// `None` when no section holds the address.
fn v2p(sections: &[Section], vaddr: u64) -> Option<u64> {
    sections.iter().find_map(|s| {
        if vaddr >= s.vaddr && vaddr < s.vaddr.saturating_add(s.size) {
            Some(s.paddr.saturating_add(vaddr - s.vaddr))
        } else {
            None
        }
    })
}

/// Fill `bin.entries` when the format parser left it empty: a single
/// program entry from `info.entry`, with its file offset resolved
/// through the sections (falling back to the entry address itself
/// when no section holds it, as the reference does for unbacked
/// executables), and `baddr` 0 (the reference's default when a
/// plugin has no `baddr` callback). Formats whose reference plugin
/// has no entries callback — or returns an empty list, like SFC —
/// get no entry at all: UF2, SFC, SMS, DMP64, ZIMG and WAD.
/// Parsers that know more (ELF, NE, FIRM, NDS, DOL, ...) fill
/// `entries` themselves and are left alone.
/// Rename duplicate section names in place, mirroring the
/// reference's `r_bin_filter_sections_vec` (`libr/bin/bfilter.c`)
/// over the plugin's combined sections vector (segments first,
/// then sections): the first occurrence of a name keeps it; a
/// later occurrence at a different vaddr is renamed
/// `name_{count-1}` (2nd -> `_1`); a later occurrence at an
/// already-seen vaddr keeps the name. A name with a non-printable
/// byte becomes `_<vaddr>` (plus the same suffix on repeats); the
/// reference's hash fallback for vaddr 0 / `UT64_MAX` is not
/// reproduced — such a name is kept as-is.
pub(crate) fn dedupe_section_names(sections: &mut [Section]) {
    use std::collections::{HashMap, HashSet};
    struct State {
        count: u64,
        vaddrs: HashSet<u64>,
    }
    let mut db: HashMap<String, State> = HashMap::new();
    for sec in sections.iter_mut() {
        let printable = sec.name.bytes().all(|b| (0x20..0x7f).contains(&b));
        match db.get_mut(&sec.name) {
            None => {
                let mut vaddrs = HashSet::new();
                vaddrs.insert(sec.vaddr);
                db.insert(sec.name.clone(), State { count: 1, vaddrs });
                if !printable && sec.vaddr != 0 && sec.vaddr != u64::MAX {
                    sec.name = format!("_{}", sec.vaddr);
                }
            }
            Some(state) => {
                state.count += 1;
                if state.vaddrs.contains(&sec.vaddr) {
                    continue;
                }
                state.vaddrs.insert(sec.vaddr);
                let suffix = state.count - 1;
                sec.name = if printable {
                    format!("{}_{}", sec.name, suffix)
                } else if sec.vaddr != 0 && sec.vaddr != u64::MAX {
                    format!("_{}_{}", sec.vaddr, suffix)
                } else {
                    sec.name.clone()
                };
            }
        }
    }
}

fn fill_entries(bin: &mut BinFile) {
    if !bin.entries.is_empty() {
        return;
    }
    let Some(info) = &bin.info else {
        return;
    };
    if matches!(
        info.format,
        BinFormat::Uf2
            | BinFormat::Sfc
            | BinFormat::Sms
            | BinFormat::Dmp64
            | BinFormat::Zimg
            | BinFormat::Wad
            // XCOFF64 has an entries callback that returns an empty
            // list when there is no optional header; no default
            // entry is added then.
            | BinFormat::Xcoff64
            // A Pebble resource pack reports no entries either.
            | BinFormat::Pebble
            // A REL has no entries callback at all in the
            // reference, and GNS1/FTAB return an empty list when
            // there is no text segment / no GNS1 entry: no default
            // entry is ever synthesized for these three.
            | BinFormat::Rel
            | BinFormat::Gns1
            | BinFormat::Ftab
            // OMF has an entries callback that returns an empty list
            // when there is no `_start` symbol: no default entry is
            // ever synthesized for it either.
            | BinFormat::Omf
            // PEF has an entries callback that returns an empty list
            // when no main/init/fini pointer is valid: no default
            // entry is ever synthesized for it either.
            | BinFormat::Pef
            // Wasm has an entries callback that returns an empty list
            // when there is no code section / no entrypoint: no
            // default entry is ever synthesized for it either.
            | BinFormat::Wasm
            // DEX has an entries callback that returns an empty list
            // when no onCreate/main method with code exists: no
            // default entry is ever synthesized for it either.
            | BinFormat::Dex
            // Java has an entries callback that returns an empty list
            // when no main/<init>/<clinit>/static method exists: no
            // default entry is ever synthesized for it either.
            | BinFormat::Java
            // The kernelcache plugin's entries callback returns at
            // most the one pa2va-gated entry (see from_kernelcache):
            // no default entry is ever synthesized for it either.
            | BinFormat::XnuKernelcache
            // ELF always goes through `elf_entries`, which owns the
            // list: empty there means the reference shows no entry.
            | BinFormat::Elf32
            | BinFormat::Elf64
            // PRJ has no entries callback in the reference.
            | BinFormat::Prj
            // DIS entries are explicit (empty when entry_pc is
            // out of range); PCAP has no entries callback.
            | BinFormat::Dis
            | BinFormat::Pcap
            // SOM entries are explicit (empty without spaces).
            | BinFormat::Som
            | BinFormat::Vsf
            // Lua/XBE entries are explicit (Lua empty when the
            // root function fails to parse).
            | BinFormat::Lua
            | BinFormat::Xbe
            // QNX entries are explicit; FS/IO have no entries
            // callback (IO entries come from the IO backend).
            | BinFormat::Qnx
            | BinFormat::Fs
            | BinFormat::Io
            // MDMP entries are explicit (one per embedded PE);
            // XTAC has no entries callback in the reference.
            | BinFormat::Mdmp
            | BinFormat::Xtac
            // MDT entries are explicit (the one init entry from the
            // header e_entry); PDB and symbols have no entries
            // callback in the reference at all.
            | BinFormat::Mdt
            | BinFormat::Pdb
            | BinFormat::Symbols
    ) {
        return;
    }
    let paddr = v2p(&bin.sections, info.entry).unwrap_or(info.entry);
    // The reference's base address is `UT64_MAX` when the plugin
    // has no `baddr` callback (bflt, bf, hunk, pyc, nes, ...); only
    // the formats whose callback returns 0 (off, msx, smd, bios,
    // menuet) report 0. Formats with a computed base (dol, mbn,
    // z64, p9, art, nro, te, ...) set their entries explicitly
    // instead.
    let baddr = if matches!(
        info.format,
        BinFormat::Off | BinFormat::Msx | BinFormat::Smd | BinFormat::Bios | BinFormat::Menuet
    ) {
        0
    } else {
        u64::MAX
    };
    bin.entries.push(Entry {
        baddr,
        ..Entry::program(paddr, info.entry)
    });
}

/// Maximum nesting depth for fat Mach-O slices. Real containers nest at
/// most one level deep; a slice that points back at its own container
/// (offset 0, size covering the whole input) would otherwise recurse
/// until the stack overflows, so deeper nesting is rejected.
const MAX_FAT_DEPTH: u32 = 4;

/// A copy of a PE with its CLR data directory zeroed, or None when
/// `data` is not a PE with a CLR directory.
fn pe_without_clr(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    let opt = e_lfanew.checked_add(24)?;
    if data.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let magic = u16::from_le_bytes([*data.get(opt)?, *data.get(opt + 1)?]);
    let (n_dirs_at, dirs_at) = match magic {
        0x10b => (opt + 92, opt + 96),
        0x20b => (opt + 108, opt + 112),
        _ => return None,
    };
    let n_dirs = u32::from_le_bytes(data.get(n_dirs_at..n_dirs_at + 4)?.try_into().ok()?);
    if n_dirs <= 14 {
        return None;
    }
    let clr_at = dirs_at + 14 * 8;
    if data.get(clr_at..clr_at + 8)?.iter().all(|&b| b == 0) {
        return None;
    }
    let mut patched = data.to_vec();
    patched[clr_at..clr_at + 8].fill(0);
    Some(patched)
}

fn parse_all_depth(
    data: &[u8],
    depth: u32,
    extract: bool,
    filename: Option<&str>,
) -> Result<Vec<BinFile>> {
    if depth > MAX_FAT_DEPTH {
        return Err(Error::Unsupported("fat binary nested too deep".into()));
    }
    if data.is_empty() {
        return Err(Error::Truncated {
            expected: 4,
            got: 0,
        });
    }
    // TE (Terse Executable) images start with "VZ" (0x56 0x5a), the same
    // two-byte check the reference `r_bin_plugin_te.check` uses. They are
    // parsed by hand below (from_te) instead of goblin, so the reference's
    // own stripped-size rebase math can be reproduced exactly.
    // Radare2 project files start with "RPRJ" and need at least
    // the 8-byte header the reference check reads (bin_prj.c).
    if data.len() >= 8 && data.starts_with(b"RPRJ") {
        return Ok(vec![from_prj()]);
    }
    // Xamarin LZ4 assembly container (xtr.xalz): the extracted
    // payload is the sub-binary that gets parsed.
    if crate::xtr::xtr_xalz_check(data)
        && let Some(mut all) = crate::xtr::xtr_xalz_extractall(data)
        && let Some(first) = all.drain(..).next()
    {
        return parse_all_depth(&first.data, depth + 1, extract, None);
    }
    // Inferno Dis bytecode: OP-encoded XMAGIC/SMAGIC, size > 12.
    // A magic match that fails to load falls through, as in the
    // reference plugin check/load split.
    if is_dis(data)
        && let Some(f) = from_dis(data)
    {
        return Ok(vec![f]);
    }
    // Packet capture: pcap magic (either endian, usec/nsec).
    if is_pcap(data)
        && let Some(f) = from_pcap(data)
    {
        return Ok(vec![f]);
    }
    // Windows minidump: "MDMP\x93\xa7" magic; a magic match that
    // fails to load falls through, as in the reference plugin
    // check/load split.
    if data.len() >= 6
        && data.starts_with(b"MDMP\x93\xa7")
        && let Some(f) = crate::mdmp::parse_mdmp(data, extract)
    {
        return Ok(vec![f]);
    }
    // Compiled XTA cache: "XTAC" magic, larger than the 56-byte
    // header; a magic match that fails to load falls through.
    if data.len() > 56
        && data.starts_with(b"XTAC")
        && let Some(f) = crate::xtac::parse_xtac(data, extract)
    {
        return Ok(vec![f]);
    }
    // Microsoft Program Database: MSF 7.00 signature; a magic
    // match that fails to load falls through, as in the reference
    // plugin check/load split.
    if data.len() >= 32
        && data.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0")
        && let Some(f) = crate::pdb::parse_pdb(data)
    {
        return Ok(vec![f]);
    }
    // Apple dyld symbols file: magic 02 ff 01 ff; a magic match
    // that fails to load falls through.
    if data.len() >= 4
        && data.starts_with(b"\x02\xff\x01\xff")
        && let Some(f) = crate::symbols::parse_symbols(data)
    {
        return Ok(vec![f]);
    }
    // HP SOM: magic at +2; VICE snapshot magic string.
    if is_som(data)
        && let Some(f) = from_som(data)
    {
        return Ok(vec![f]);
    }
    if is_vsf(data)
        && let Some(f) = from_vsf(data)
    {
        return Ok(vec![f]);
    }
    // Compiled Lua 5.3/5.4/5.5 and Xbox XBE magics.
    if is_lua(data)
        && let Some(f) = from_lua(data)
    {
        return Ok(vec![f]);
    }
    if is_xbe(data)
        && let Some(f) = from_xbe(data)
    {
        return Ok(vec![f]);
    }
    if data.starts_with(b"VZ") {
        return Ok(vec![from_te(data)?]);
    }
    // NES ROMs start with "NES\x1a"; the reference check also requires the
    // file to be larger than 4 bytes.
    if data.len() > 4 && data.starts_with(b"NES\x1a") {
        return Ok(vec![from_nes(data)?]);
    }
    // PS-X executables start with "PS-X EXE".
    if data.starts_with(b"PS-X EXE") {
        return Ok(vec![from_psxexe(data)?]);
    }
    // Nintendo 64 ROMs (.z64, big-endian): magic 80 37 12 40, size
    // at least 0x1000 (the reference check in bin_z64.c).
    if data.len() >= 0x1000 && data.starts_with(b"\x80\x37\x12\x40") {
        return Ok(vec![from_z64(data)?]);
    }
    // SEGA Master System / Game Gear: "TMR SEGA" (or "SDSC") header.
    if sms_header_offset(data).is_some() {
        return Ok(vec![from_sms(data)?]);
    }
    // Super NES ROMs: a valid LoROM/HiROM header checksum pair.
    if sfc_layout(data).is_some() {
        return Ok(vec![from_sfc(data)?]);
    }
    // UF2 firmware: "UF2\n" magic, larger than 0x10 bytes.
    if data.len() > 0x10 && data.starts_with(b"UF2\n") {
        return Ok(vec![from_uf2(data)]);
    }
    // Amiga Hunk executables start with 00 00 03 f3, size over 4
    // bytes (the reference check in bin_hunk.c).
    if data.len() > 4 && data.starts_with(b"\x00\x00\x03\xf3") {
        return Ok(vec![from_hunk(data)]);
    }
    // Linux zImage kernels start with two ARM `mov r0, r0`; the
    // reference load also requires the 44-byte header (bin_zimg.c).
    if data.len() >= 44 && data.starts_with(b"\x00\x00\xa0\xe1\x00\x00\xa0\xe1") {
        return Ok(vec![from_zimg(data)]);
    }
    // OS/360 object files start with c9 c5 e6 d7 (bin_off.c).
    if data.starts_with(b"\xc9\xc5\xe6\xd7") {
        return Ok(vec![from_off(data)]);
    }
    // Nintendo Switch NSO: "NSO0" at offset 0. Checked before NRO:
    // an NSO header's text_memoffset could otherwise never match
    // the NRO check (which reads at 0x10), but the order keeps the
    // two Switch formats adjacent and explicit.
    if is_nso(data) {
        return Ok(vec![from_nso(data)]);
    }
    // Nintendo Switch NRO: "NRO0"/"NRR0"/"MOD0" at offset 0x10.
    if is_nro(data) {
        return Ok(vec![from_nro(data)]);
    }
    // Qualcomm MBN/SBL: validated header fields, no magic
    // (bin_mbn.c).
    if is_mbn(data) {
        return Ok(vec![from_mbn(data)]);
    }
    // Windows 64-bit crash dumps start with "PAGEDU64".
    if data.starts_with(b"PAGEDU64") {
        return Ok(vec![from_dmp64(data)?]);
    }
    // Plan 9 a.out: a known big-endian magic word (bin_p9.c).
    if is_p9(data) {
        return Ok(vec![from_p9(data)?]);
    }
    // GameCube/Wii DOL: the reference's weak 12-byte check.
    if data.len() >= 0x100 && is_dol(data) {
        return Ok(vec![from_dol(data)?]);
    }
    // Game Boy Advance ROMs: the 156-byte Nintendo logo at offset
    // 4 (bin_ningba.c). Checked before BIOS: a large ROM could
    // otherwise match the weak BIOS check.
    if is_ningba(data) {
        return Ok(vec![from_ningba(data)]);
    }
    // Game Boy ROMs: the Nintendo logo at 0x104 (bin_ningb.c).
    // Checked with ningba, before BIOS: a large ROM could otherwise
    // match the weak BIOS check.
    if is_ningb(data) {
        return Ok(vec![from_ningb(data)]);
    }
    // Nintendo 3DS FIRM images start with "FIRM" (bin_nin3ds.c).
    if is_nin3ds(data) {
        return Ok(vec![from_nin3ds(data)?]);
    }
    // Nintendo DS ROMs: the Nintendo logo at offset 0xc0
    // (bin_ninds.c).
    if is_ninds(data) {
        return Ok(vec![from_ninds(data)?]);
    }
    // Android ART images start with "art\n" (bin_art.c).
    if is_art(data) {
        return Ok(vec![from_art(data)?]);
    }
    // MenuetOS executables start with "MENUET0" + version
    // (bin_menuet.c).
    if is_menuet(data) {
        return Ok(vec![from_menuet(data)]);
    }
    // DARPA Cyber Grand Challenge: an ELF32 with a CGC magic
    // (bin_cgc.c reuses the ELF plugin).
    if is_cgc(data) {
        return Ok(vec![from_cgc(data, extract)?]);
    }
    // Android boot image: "ANDROID!" magic (bin_bootimg.c).
    if is_bootimg(data) {
        return Ok(vec![from_bootimg(data)]);
    }
    // PDP-11 a.out: magic 0407 (octal) with a size bound and a
    // small must-be-zero field (bin_pdp11.c). Checked before BIOS:
    // a large a.out could otherwise match the weak BIOS check.
    if is_pdp11(data) {
        return Ok(vec![from_pdp11(data)]);
    }
    // IBM AIX XCOFF64: big-endian magic 0x1e7/0x1ef/0x1f7
    // (bin_xcoff64.c). The load can fail on a truncated table, so
    // a magic match that fails to parse falls through to the next
    // formats instead of erroring out.
    if is_xcoff64(data)
        && let Some(f) = from_xcoff64(data)
    {
        return Ok(vec![f]);
    }
    // IBM s390 load module: CESD record magic (bin_s390.c).
    if is_s390(data)
        && let Some(f) = from_s390(data)
    {
        return Ok(vec![f]);
    }
    // Pebble watch app / resource pack (bin_pebble.c).
    if is_pebble(data)
        && let Some(f) = from_pebble(data)
    {
        return Ok(vec![f]);
    }
    // MobiCore Load Format trustlet/driver (bin_mclf.c): "MCLF"
    // (little-endian) or "FLCM" (big-endian) magic.
    if is_mclf(data)
        && let Some(f) = from_mclf(data)
    {
        return Ok(vec![f]);
    }
    // Apple C4000 FTAB container (bin_ftab.c): "rkosftab" magic at
    // 0x20. Checked before GNS1: an FTAB file's first bytes are
    // zero, so it cannot match the bare GNS1 table check, but the
    // magic is the stronger signal.
    if is_ftab(data)
        && let Some(f) = from_ftab(data)
    {
        return Ok(vec![f]);
    }
    // Apple C4000 baseband firmware (bin_gns1.c): a bare GNS1
    // segment table at offset 0. An FTAB-wrapped GNS1 is claimed
    // by the FTAB plugin above, never here: the reference gns1
    // `check` only tries the bare table.
    if is_gns1(data)
        && let Some(f) = from_gns1(data)
    {
        return Ok(vec![f]);
    }
    // BIOS images have no magic; the reference check is a size bound plus
    // a jump opcode at the reset vector (see `is_bios`).
    if is_bios(data) {
        return Ok(vec![from_bios(data)]);
    }
    // DOOM WAD files start with "IWAD" or "PWAD".
    if data.starts_with(b"IWAD") || data.starts_with(b"PWAD") {
        return Ok(vec![from_wad(data, extract)]);
    }
    // PEF (bin_pef.c): "Joy!peff" magic in the first 8 bytes. The
    // load can fail on a truncated header, so a magic match that
    // fails to parse falls through instead of erroring.
    if is_pef(data)
        && let Some(f) = from_pef(data)
    {
        return Ok(vec![f]);
    }
    // Linear Executables (bin_le.c): "LX"/"LE" at the start, or
    // behind an MZ stub whose e_lfanew points at one. The load can
    // fail on a truncated header, so a magic match that fails to
    // parse falls through to the next formats instead of erroring.
    if is_le(data)
        && let Some(f) = from_le(data)
    {
        return Ok(vec![f]);
    }
    // New Executables start with an MZ stub whose e_lfanew points
    // at an "NE" header; the MZ check below excludes them, so NE is
    // tried first.
    if is_ne(data) {
        return Ok(vec![from_ne(data, extract)?]);
    }
    // Plain DOS MZ executables (see `is_mz` for the reference
    // check, which excludes files with a PE/NE/LE/LX/PL header).
    if is_mz(data) {
        return Ok(vec![from_mz(data)?]);
    }
    // bFLT flat binaries start with "bFLT".
    if data.starts_with(b"bFLT") {
        return Ok(vec![from_bflt(data, extract)?]);
    }
    // WebAssembly modules start with "\0asm" (bin_wasm.c). The
    // reference check is just the 4-byte magic; the version word is
    // not validated. Parsing is defensive: a truncated module still
    // loads with whatever sections parsed (see from_wasm).
    if data.starts_with(b"\x00asm") {
        return Ok(vec![from_wasm(data, extract)]);
    }
    // Dalvik DEX files start with "dex\n" (bin_dex.c). The reference
    // check accepts any "dex\n*" version; the load then fails on a
    // short file, a bad header size, a non-little-endian tag, or a
    // string table outside the file (see from_dex).
    if data.starts_with(b"dex\n") {
        return Ok(vec![from_dex(data, extract)?]);
    }
    // JVM class files start with 0xCAFEBABE (bin_java.c). The
    // reference check is the magic plus a non-zero constant-pool
    // count and a major version in (0, 1024); the load then fails
    // on a bad constant pool or a truncated member table (see
    // from_java).
    if is_java(data) {
        return Ok(vec![from_java(data, extract)?]);
    }
    // Dyld shared caches start with "dyld_v1" plus the architecture
    // (bin_dyldcache.c). The reference only opens them through the
    // dsc:// IO plugin, but the bytes are the same; the load fails
    // on a bad header, missing mappings, or no sub-binaries.
    if is_dyldcache(data) {
        return Ok(vec![from_dyldcache(data, extract)?]);
    }
    // XNU kernelcaches are arm64 Mach-O 64 files the reference's
    // bin_xnu_kernelcache plugin claims (MH_FILESET, or MH_PIE
    // with the prelink sections); the load needs all three prelink
    // sections. They parse as Mach-O below, with the kernelcache
    // adjustments (see from_kernelcache).
    if is_kernelcache(data) {
        return Ok(vec![from_kernelcache(data, extract)?]);
    }
    // Python bytecode: the first word is a known CPython magic.
    if is_pyc(data) {
        return Ok(vec![crate::pyc::parse(data, extract)?]);
    }
    // QNX LMF (weak_guess in the reference) and filesystem
    // images (bin_fs): strong header/magic checks, tried after
    // the executable formats and before goblin. A QNX check
    // match whose record walk fails falls through.
    if is_qnx(data)
        && let Some(f) = from_qnx(data)
    {
        return Ok(vec![f]);
    }
    if let Some(f) = from_fs(data) {
        return Ok(vec![f]);
    }
    // Qualcomm MDT firmware: the header is a valid ELF, so this
    // must be checked before goblin parses it as plain ELF. The
    // filename (when known) names the `<base>.bNN` parts.
    if crate::mdt::mdt_check(data)
        && let Some(f) = crate::mdt::parse_mdt(data, filename)
    {
        return Ok(vec![f]);
    }
    // goblin can panic on hostile input; turn that into an error.
    let object = match std::panic::catch_unwind(|| Object::parse(data)) {
        Ok(Ok(object)) => object,
        Ok(Err(e)) => {
            // goblin rejects PE files whose CLR directory it cannot
            // parse; retry with that directory zeroed (the native
            // view of xtr.pemixed), like the reference PE plugin,
            // which tolerates a malformed CLR header.
            if let Some(patched) = pe_without_clr(data)
                && let Ok(Ok(Object::PE(pe))) = std::panic::catch_unwind(|| Object::parse(&patched))
            {
                return Ok(vec![from_pe(&pe, data, extract)]);
            }
            return Err(e.into());
        }
        Err(_) => return Err(Error::Parse("parser panicked on malformed input".into())),
    };
    match object {
        Object::Elf(elf) => Ok(vec![from_elf(&elf, data, extract)]),
        Object::PE(pe) => Ok(vec![from_pe(&pe, data, extract)]),
        Object::TE(_) => Ok(vec![from_te(data)?]),
        Object::COFF(coff) => Ok(vec![from_coff(&coff)]),
        Object::Mach(mach) => match mach {
            goblin::mach::Mach::Binary(macho) => Ok(vec![from_macho(&macho, data, extract)]),
            goblin::mach::Mach::Fat(fat) => {
                let mut out = Vec::new();
                for arch in fat.arches()? {
                    let off = arch.offset as usize;
                    let end = off.saturating_add(arch.size as usize).min(data.len());
                    if off >= data.len() || off >= end {
                        continue;
                    }
                    if let Ok(mut inner) =
                        parse_all_depth(&data[off..end], depth + 1, extract, None)
                    {
                        out.append(&mut inner);
                    }
                }
                if out.is_empty() {
                    return Err(Error::Unsupported(
                        "fat binary with no readable slices".into(),
                    ));
                }
                Ok(out)
            }
        },
        Object::Archive(_) => Err(Error::Unsupported("archive".into())),
        Object::Unknown(magic) => {
            // Weak plugins, tried last like the reference `weak_guess`
            // plugins: SMD ("SEGA" at 0x100), MSX ("AB"/0xFE, gated
            // on `.rom`/`.mx1` like `bin_msx.c`), TIC-80 chunk walk
            // (gated on `.tic` like `bin_tic.c`), brainfuck text.
            if let Some(bin) = weak_format(data, filename) {
                return Ok(vec![bin]);
            }
            Err(Error::Unsupported(format!("unknown magic {magic:#x}")))
        }
        _ => {
            if let Some(bin) = weak_format(data, filename) {
                return Ok(vec![bin]);
            }
            Err(Error::Unsupported("unrecognized object".into()))
        }
    }
}

/// Intel Object Module Format (libr/bin/p/bin_omf.c and
/// libr/bin/format/omf/omf.c). A file is a sequence of records
/// `[type u8][size u16 LE][size-1 content bytes][checksum u8]`, the
/// checksum making the whole record sum to 0 mod 256. Sections come
/// from LEDATA blocks, symbols from PUBDEF records, the entry from
/// the first `_start` symbol. The base address is 0x1000.
const OMF_BASE_ADDR: u64 = 0x1000;

const OMF_VALID_TYPES: &[u8] = &[
    0x80, 0x82, 0x88, 0x8a, 0x8b, 0x8c, 0x90, 0x91, 0x94, 0x95, 0x96, 0x98, 0x99, 0x9a, 0x9c, 0x9d,
    0xa0, 0xa1, 0xa2, 0xa3, 0xb0, 0xb2, 0xb3, 0xb4, 0xb6, 0xb7, 0xb8, 0xbc, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc8, 0xc9, 0xca, 0xcc, 0xce,
];

/// Reference `r_bin_checksum_omf_ok` on the record at the start of
/// `buf` (which runs to the end of the file, like the C buffer).
fn omf_checksum_ok(buf: &[u8]) -> bool {
    if buf.len() < 3 {
        return false;
    }
    let size = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    if buf.len() < size + 3 {
        return false;
    }
    // Some compilers set the checksum to 0.
    if buf[size + 2] == 0 {
        return true;
    }
    buf[..size + 3].iter().fold(0u8, |a, &b| a.wrapping_add(b)) == 0
}

/// Reference `omf_get_idx`: a 1-byte index, or 2 bytes when the high
/// bit is set. Fewer than 2 bytes left reads as 0, like the C check.
fn omf_get_idx(buf: &[u8], off: usize) -> u16 {
    if buf.len().saturating_sub(off) < 2 {
        return 0;
    }
    if buf[off] & 0x80 != 0 {
        ((buf[off] & 0x7f) as u16) * 0x100 + buf[off + 1] as u16
    } else {
        buf[off] as u16
    }
}

fn is_omf(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let ch = data[0];
    if ch != 0x80 && ch != 0x82 {
        return false;
    }
    let rec_size = u16::from_le_bytes([data[1], data[2]]) as usize;
    let str_size = data[3] as usize;
    if str_size + 2 != rec_size || data.len() < rec_size + 3 {
        return false;
    }
    if data[4..4 + str_size].iter().any(|&b| b > 0x7f) {
        return false;
    }
    omf_checksum_ok(data)
}

struct OmfSegment {
    name_idx: u32,
    size: u64,
    bits: u8,
    vaddr: u64,
    data: Vec<OmfData>,
}

struct OmfData {
    paddr: u64,
    size: u64,
    offset: u32,
    seg_idx: u16,
    /// Cumulative end of this block within its segment, for the
    /// binary search in `omf_find_data`.
    end: u64,
}

struct OmfSymbol {
    name: String,
    seg_idx: u16,
    offset: u32,
}

enum OmfContent {
    Lnames(Vec<Option<String>>),
    Segdef { name_idx: u32, size: u64, bits: u8 },
    Pubdef(Vec<OmfSymbol>),
    Ledata(OmfData),
    Generic,
}

fn omf_parse_lnames(buf: &[u8], size: u16) -> Option<Vec<Option<String>>> {
    let content_len = (size as usize).saturating_sub(1);
    let mut nb_elem = 0usize;
    let mut tmp = 0usize;
    while tmp < content_len {
        let idx = 3 + tmp;
        if idx >= buf.len() {
            break;
        }
        let next = buf[idx] as usize + 1;
        nb_elem += 1;
        if next < 1 {
            break;
        }
        tmp += next;
    }
    let mut names = vec![None; nb_elem];
    let mut ct_name = 0usize;
    tmp = 0;
    while tmp < content_len {
        if ct_name >= nb_elem {
            break;
        }
        let idx = 3 + tmp;
        if idx >= buf.len() {
            break;
        }
        let cb = buf[idx] as usize;
        if cb < 1 {
            ct_name += 1;
            tmp += 1;
            continue;
        }
        if size as usize + 3 < tmp + cb {
            return None;
        }
        let name = if tmp + 4 + cb < buf.len() {
            String::from_utf8_lossy(&buf[3 + tmp + 1..3 + tmp + 1 + cb]).into_owned()
        } else {
            String::new()
        };
        names[ct_name] = Some(name);
        ct_name += 1;
        tmp += cb + 1;
    }
    Some(names)
}

fn omf_parse_segdef(buf: &[u8], size: u16, is32: bool) -> Option<OmfContent> {
    if size < 2 || buf.len() < 4 {
        return None;
    }
    let off_add = if buf[3] & 0xe != 0 { 0usize } else { 3usize };
    if is32 {
        if size < 5 + off_add as u16 || buf.len() < 9 + off_add {
            return None;
        }
        let name_idx = omf_get_idx(buf, 8 + off_add) as u32;
        let seg_size = if buf[3] & 2 != 0 {
            u32::MAX as u64
        } else {
            u32::from_le_bytes([
                buf[4 + off_add],
                buf[5 + off_add],
                buf[6 + off_add],
                buf[7 + off_add],
            ]) as u64
        };
        Some(OmfContent::Segdef {
            name_idx,
            size: seg_size,
            bits: if buf[3] & 1 != 0 { 32 } else { 16 },
        })
    } else {
        if size < 3 + off_add as u16 || buf.len() < 7 + off_add {
            return None;
        }
        let name_idx = omf_get_idx(buf, 6 + off_add) as u32;
        let seg_size = if buf[3] & 2 != 0 {
            u16::MAX as u64
        } else {
            u16::from_le_bytes([buf[4 + off_add], buf[5 + off_add]]) as u64
        };
        Some(OmfContent::Segdef {
            name_idx,
            size: seg_size,
            bits: if buf[3] & 1 != 0 { 32 } else { 16 },
        })
    }
}

/// Reference `omf_count_symb`: count the symbols in a PUBDEF record
/// starting at `ct` (absolute in the record buffer).
fn omf_count_symb(total_size: u16, mut ct: usize, buf: &[u8], bits: u8) -> u32 {
    let limit = (total_size as usize).min(buf.len());
    if limit < 2 {
        return 0;
    }
    let mut nb_symb = 0u32;
    while ct < limit - 1 {
        ct += buf[ct] as usize + 1 + if bits == 32 { 4 } else { 2 };
        if ct > limit - 1 {
            return nb_symb;
        }
        if buf[ct] & 0x80 != 0 {
            ct += 2;
        } else {
            ct += 1;
        }
        nb_symb += 1;
    }
    nb_symb
}

fn omf_parse_pubdef(buf: &[u8], size: u16, rtype: u8) -> Option<OmfContent> {
    if size < 2 {
        return None;
    }
    let mut ct = 3usize;
    let base_grp = omf_get_idx(buf, ct);
    if ct >= buf.len() {
        return None;
    }
    ct += if buf[ct] & 0x80 != 0 { 2 } else { 1 };
    let seg_idx = omf_get_idx(buf, ct);
    if ct >= buf.len() {
        return None;
    }
    ct += if buf[ct] & 0x80 != 0 { 2 } else { 1 };
    if base_grp == 0 && seg_idx == 0 {
        ct += 2;
    }
    let bits = if rtype & 1 != 0 { 32 } else { 16 };
    let nb_elem = omf_count_symb(size.wrapping_add(3), ct, buf, bits);
    let off = if bits == 32 { 4usize } else { 2usize };
    let mut symbols = Vec::new();
    while (symbols.len() as u32) < nb_elem {
        if size == 0 || ct > size as usize + 1 {
            return None;
        }
        if ct >= buf.len() {
            return None;
        }
        let str_size = buf[ct] as usize;
        if ct + str_size + off > size as usize + 2 {
            return None;
        }
        let offset = if bits == 32 {
            if ct + 1 + str_size + 4 > buf.len() {
                return None;
            }
            u32::from_le_bytes([
                buf[ct + 1 + str_size],
                buf[ct + 1 + str_size + 1],
                buf[ct + 1 + str_size + 2],
                buf[ct + 1 + str_size + 3],
            ])
        } else {
            if ct + 1 + str_size + 2 > buf.len() {
                return None;
            }
            u16::from_le_bytes([buf[ct + 1 + str_size], buf[ct + 1 + str_size + 1]]) as u32
        };
        let name = if ct + 1 + str_size > buf.len() {
            return None;
        } else {
            String::from_utf8_lossy(&buf[ct + 1..ct + 1 + str_size]).into_owned()
        };
        symbols.push(OmfSymbol {
            name,
            seg_idx,
            offset,
        });
        ct += 1 + str_size + off;
        if ct >= buf.len() {
            return None;
        }
        ct += if buf[ct] & 0x80 != 0 { 2 } else { 1 };
    }
    Some(OmfContent::Pubdef(symbols))
}

fn omf_parse_ledata(buf: &[u8], size: u16, is32: bool, global_ct: u64) -> Option<OmfContent> {
    let mut ct = 4usize;
    if (!is32 && size < 4) || size < 6 {
        return None;
    }
    let seg_idx = omf_get_idx(buf, 3);
    // Quirk, reproduced: the extra index byte is consumed only when
    // the decoded index has a high byte, so a 2-byte index with a
    // small value desyncs the offset read.
    if seg_idx & 0xff00 != 0 {
        if (!is32 && size < 5) || size < 7 {
            return None;
        }
        ct += 1;
    }
    let offset = if is32 {
        if ct + 4 > buf.len() {
            return None;
        }
        let v = u32::from_le_bytes([buf[ct], buf[ct + 1], buf[ct + 2], buf[ct + 3]]);
        ct += 4;
        v
    } else {
        if ct + 2 > buf.len() {
            return None;
        }
        let v = u16::from_le_bytes([buf[ct], buf[ct + 1]]) as u32;
        ct += 2;
        v
    };
    // u16 wrapping arithmetic, like the C `record->size - 1 - (ct - 3)`.
    let dsize = size
        .wrapping_sub(1)
        .wrapping_sub((ct as u16).wrapping_sub(3)) as u64;
    Some(OmfContent::Ledata(OmfData {
        paddr: global_ct + ct as u64,
        size: dsize,
        offset,
        seg_idx,
        end: 0,
    }))
}

fn omf_parse_record(buf: &[u8], global_ct: u64) -> Option<(u8, u16, OmfContent)> {
    let rtype = *buf.first()?;
    if !OMF_VALID_TYPES.contains(&rtype) || !omf_checksum_ok(buf) {
        return None;
    }
    if buf.len() < 4 {
        return None;
    }
    let size = u16::from_le_bytes([buf[1], buf[2]]);
    if size as usize > buf.len() - 3 {
        return None;
    }
    let content = match rtype {
        0x96 => OmfContent::Lnames(omf_parse_lnames(buf, size)?),
        0x98 | 0x99 => omf_parse_segdef(buf, size, rtype == 0x99)?,
        0x90 | 0x91 | 0xb6 | 0xb7 => omf_parse_pubdef(buf, size, rtype)?,
        0xa0 | 0xa1 => omf_parse_ledata(buf, size, rtype == 0xa1, global_ct)?,
        _ => {
            if size == 0 {
                return None;
            }
            OmfContent::Generic
        }
    };
    // SEGDEF32/PUBDEF32/LPUBDEF32/LEDATA32 normalize to the 16-bit
    // type for consistent indexing, like the reference.
    let normalized = match rtype {
        0x99 => 0x98,
        0x91 | 0xb6 | 0xb7 => 0x90,
        0xa1 => 0xa0,
        t => t,
    };
    Some((normalized, size, content))
}

/// First data block of `seg` whose cumulative end passes `offset`,
/// like the reference's binary search over `seg->blocks`.
fn omf_find_data(seg: &OmfSegment, offset: u32) -> Option<&OmfData> {
    let offset = offset as u64;
    let mut lo = 0usize;
    let mut hi = seg.data.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if seg.data[mid].end > offset {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    seg.data.get(lo)
}

fn from_omf(data: &[u8]) -> Option<BinFile> {
    let mut names: Vec<Option<String>> = Vec::new();
    let mut segments: Vec<OmfSegment> = Vec::new();
    let mut symbols: Vec<OmfSymbol> = Vec::new();
    let mut datas: Vec<OmfData> = Vec::new();
    let mut ct = 0usize;
    while ct < data.len() {
        let (_, size, content) = omf_parse_record(&data[ct..], ct as u64)?;
        match content {
            OmfContent::Lnames(mut ns) => names.append(&mut ns),
            OmfContent::Segdef {
                name_idx,
                size: seg_size,
                bits,
            } => segments.push(OmfSegment {
                name_idx,
                size: seg_size,
                bits,
                vaddr: 0,
                data: Vec::new(),
            }),
            OmfContent::Pubdef(mut ss) => symbols.append(&mut ss),
            OmfContent::Ledata(d) => datas.push(d),
            OmfContent::Generic => {}
        }
        ct += 3 + size as usize;
    }
    // Segment virtual addresses accumulate from the declared sizes.
    let mut vaddr = 0u64;
    for seg in &mut segments {
        seg.vaddr = vaddr;
        vaddr = vaddr.saturating_add(seg.size);
    }
    // A LEDATA block for an unknown segment fails the load.
    for d in datas {
        if d.seg_idx < 1 || d.seg_idx as usize > segments.len() {
            return None;
        }
        segments[d.seg_idx as usize - 1].data.push(d);
    }
    for seg in &mut segments {
        let mut end = 0u64;
        for d in &mut seg.data {
            end += d.size;
            d.end = end;
        }
    }
    let bits = if segments.iter().any(|s| s.bits == 32) {
        32
    } else {
        16
    };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Omf,
            arch: Arch::X86,
            bits,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    for seg in &segments {
        for (ct_name, d) in (1u32..).zip(seg.data.iter()) {
            let name = if seg.name_idx != 0 && (seg.name_idx as usize) - 1 < names.len() {
                format!(
                    "{}_{}",
                    names[(seg.name_idx as usize) - 1]
                        .as_deref()
                        .unwrap_or("(null)"),
                    ct_name
                )
            } else {
                format!("no_name_{ct_name}")
            };
            out.sections.push(Section {
                name,
                vaddr: seg.vaddr + d.offset as u64 + OMF_BASE_ADDR,
                paddr: d.paddr,
                size: d.size,
                vsize: d.size,
                perm: Perm::RWX,
                flags: 0,
                is_segment: false,
                is_data: false,
            });
        }
    }
    for sym in &symbols {
        // The reference reports paddr separately, but the workspace
        // `Symbol` carries only `addr`, so the vaddr is kept here;
        // the paddr is exercised by the entry computation below and
        // by the repo test's `omf_find_data` coverage.
        let vaddr = if sym.seg_idx < 1 || sym.seg_idx as usize > segments.len() {
            0
        } else {
            let seg = &segments[sym.seg_idx as usize - 1];
            seg.vaddr + sym.offset as u64 + OMF_BASE_ADDR
        };
        out.symbols.push(Symbol {
            name: sym.name.clone(),
            addr: vaddr,
            size: 0,
            kind: SymbolKind::Unknown,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    // Entry: the first `_start` symbol with a covering data block.
    // An invalid segment for `_start` fails the entry outright.
    let mut entry = None;
    for sym in &symbols {
        if sym.name != "_start" {
            continue;
        }
        if sym.seg_idx < 1 || sym.seg_idx as usize > segments.len() {
            return Some(out);
        }
        let seg = &segments[sym.seg_idx as usize - 1];
        let vaddr = seg.vaddr + sym.offset as u64 + OMF_BASE_ADDR;
        if let Some(d) = omf_find_data(seg, sym.offset) {
            entry = Some(Entry {
                paddr: sym.offset as u64 - d.offset as u64 + d.paddr,
                vaddr,
                hpaddr: u64::MAX,
                hvaddr: None,
                baddr: OMF_BASE_ADDR,
                kind: EntryKind::Program,
            });
            break;
        }
    }
    if let Some(e) = entry {
        out.info.as_mut().unwrap().entry = e.vaddr;
        out.entries.push(e);
    }
    Some(out)
}

/// Linear Executables (libr/bin/p/bin_le.c and
/// libr/bin/format/le/le.c): OS/2, Windows VxD and DOS-extender
/// "LX"/"LE" executables, bare or behind an MZ stub. Objects are
/// split into pages (legal / iterated / zeroed); symbols come from
/// the resident and non-resident name tables via the entry table;
/// imports from the import procedure table; relocs from the fixup
/// page/record tables.
const LE_O_READABLE: u32 = 1;
const LE_O_WRITABLE: u32 = 1 << 1;
const LE_O_EXECUTABLE: u32 = 1 << 2;
const LE_O_RESOURCE: u32 = 1 << 3;

const LE_P_LEGAL: u16 = 0;
const LE_P_ITERATED: u16 = 1;
const LE_P_COMPRESSED: u16 = 5;

const LE_M_TYPE_MASK: u32 = 0x38000;
const LE_M_TYPE_DLL: u32 = 0x08000;

const LE_MAX_SECTIONS: usize = 0x10000;

#[derive(Default, Clone, Copy)]
struct LeHeader {
    magic: [u8; 2],
    worder: u8,
    cpu: u16,
    mflags: u32,
    mpages: u32,
    startobj: u32,
    eip: u32,
    pagesize: u32,
    pageshift: u32,
    fixupsize: u32,
    objtab: u32,
    objcnt: u32,
    objmap: u32,
    itermap: u32,
    restab: u32,
    enttab: u32,
    fpagetab: u32,
    frectab: u32,
    impmod: u32,
    impmodcnt: u32,
    impproc: u32,
    datapage: u32,
    nrestab: u32,
    cbnrestab: u32,
}

#[derive(Default, Clone, Copy)]
struct LeObject {
    virtual_size: u32,
    reloc_base_addr: u32,
    flags: u32,
    page_tbl_idx: u32,
    page_tbl_entries: u32,
}

struct LeBin<'a> {
    data: &'a [u8],
    header: LeHeader,
    is_le: bool,
    header_off: u64,
    objects: Vec<LeObject>,
    obj_bases: Vec<u64>,
    filename: Option<String>,
}

impl<'a> LeBin<'a> {
    /// Byte/word-order readers: the header's word order selects the
    /// endianness of every multi-byte field the reference reads with
    /// `r_buf_fread` / `r_buf_read_ble*`.
    fn rd16(&self, off: usize) -> u16 {
        let b = self.read_at(off, 2);
        if self.header.worder != 0 {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        }
    }

    fn rd32(&self, off: usize) -> u32 {
        let b = self.read_at(off, 4);
        if self.header.worder != 0 {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
    }

    /// Short reads are zero-padded, like `r_buf_read_at` into a
    /// zeroed buffer.
    fn read_at(&self, off: usize, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        if off < self.data.len() {
            let n = (self.data.len() - off).min(len);
            out[..n].copy_from_slice(&self.data[off..off + n]);
        }
        out
    }

    fn object_base(&self, idx: usize) -> u64 {
        if idx < self.obj_bases.len() {
            self.obj_bases[idx]
        } else {
            self.objects[idx].reloc_base_addr as u64
        }
    }
}

fn is_le(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let mut idx_bytes = [0u8; 4];
    if data.len() > 0x3c {
        let n = (data.len() - 0x3c).min(4);
        idx_bytes[..n].copy_from_slice(&data[0x3c..0x3c + n]);
    }
    let idx = u32::from_le_bytes(idx_bytes) as u64;
    if idx + 26 < data.len() as u64 {
        if &data[0..2] == b"LX" || &data[0..2] == b"LE" {
            return true;
        }
        if &data[0..2] == b"MZ" {
            let idx = idx as usize;
            if data.len() > idx + 2
                && (&data[idx..idx + 2] == b"LX" || &data[idx..idx + 2] == b"LE")
            {
                return true;
            }
        }
    }
    false
}

fn le_parse_header(data: &[u8], off: usize) -> Option<LeHeader> {
    if data.len() < off + 176 {
        return None;
    }
    let be = data[off + 3] != 0;
    let rd16 = |o: usize| {
        let b = [data[o], data[o + 1]];
        if be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    let rd32 = |o: usize| {
        let b = [data[o], data[o + 1], data[o + 2], data[o + 3]];
        if be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let mut h = LeHeader {
        magic: [data[off], data[off + 1]],
        worder: data[off + 3],
        cpu: rd16(off + 8),
        ..Default::default()
    };
    // The 41 u32 fields from `ver` to `stacksize` at off+12.
    let mut vals = [0u32; 41];
    for (i, v) in vals.iter_mut().enumerate() {
        *v = rd32(off + 12 + i * 4);
    }
    // ver, mflags, mpages, startobj, eip, stackobj, esp, pagesize,
    // pageshift, fixupsize, fixupsum, ldrsize, ldrsum, objtab,
    // objcnt, objmap, itermap, rsrctab, rsrccnt, restab, enttab,
    // dirtab, dircnt, fpagetab, frectab, impmod, impmodcnt, impproc,
    // pagesum, datapage, preload, nrestab, cbnrestab, nressum,
    // autodata, debuginfo, debuglen, instpreload, instdemand,
    // heapsize, stacksize.
    h.mflags = vals[1];
    h.mpages = vals[2];
    h.startobj = vals[3];
    h.eip = vals[4];
    h.pagesize = vals[7];
    h.pageshift = vals[8];
    h.fixupsize = vals[9];
    h.objtab = vals[13];
    h.objcnt = vals[14];
    h.objmap = vals[15];
    h.itermap = vals[16];
    h.restab = vals[19];
    h.enttab = vals[20];
    h.fpagetab = vals[23];
    h.frectab = vals[24];
    h.impmod = vals[25];
    h.impmodcnt = vals[26];
    h.impproc = vals[27];
    h.datapage = vals[29];
    h.nrestab = vals[31];
    h.cbnrestab = vals[32];
    Some(h)
}

/// Reference `__read_nonnull_str_at`: a length-prefixed string
/// (length masked to 7 bits); `None` on an empty string or a read
/// past the end. Advances `offset` past the string either way it
/// succeeds.
fn le_read_str(data: &[u8], offset: &mut u64) -> Option<String> {
    let off = *offset as usize;
    if off >= data.len() {
        return None;
    }
    let size = (data[off] & 0x7f) as usize;
    if size == 0 {
        return None;
    }
    *offset += 1;
    let start = *offset as usize;
    let end = start.saturating_add(size).min(data.len());
    let s = String::from_utf8_lossy(&data[start..end]).into_owned();
    *offset += size as u64;
    Some(s)
}

fn le_new_bin(data: &[u8]) -> Option<LeBin<'_>> {
    let header_off = if data.len() >= 2 && &data[0..2] == b"MZ" {
        let mut b = [0u8; 4];
        if data.len() > 0x3c {
            let n = (data.len() - 0x3c).min(4);
            b[..n].copy_from_slice(&data[0x3c..0x3c + n]);
        }
        u32::from_le_bytes(b) as u64
    } else {
        0
    };
    let header = le_parse_header(data, header_off as usize)?;
    let is_le = &header.magic == b"LE";
    let mut objcnt = header.objcnt;
    let maxcount = 0xfffff / 24;
    if objcnt > maxcount {
        objcnt = maxcount;
    }
    let mut bin = LeBin {
        data,
        header,
        is_le,
        header_off,
        objects: Vec::new(),
        obj_bases: Vec::new(),
        filename: None,
    };
    // Object table: 6 u32s per object, short reads zero-filled.
    for i in 0..objcnt as usize {
        let base = header_off as usize + header.objtab as usize + i * 24;
        let rd = |o: usize| {
            let mut b = [0u8; 4];
            if base + o < data.len() {
                let n = (data.len() - (base + o)).min(4);
                b[..n].copy_from_slice(&data[base + o..base + o + n]);
            }
            if header.worder != 0 {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }
        };
        bin.objects.push(LeObject {
            virtual_size: rd(0),
            reloc_base_addr: rd(4),
            flags: rd(8),
            page_tbl_idx: rd(12),
            page_tbl_entries: rd(16),
        });
    }
    let mut off = header_off + header.restab as u64;
    bin.filename = le_read_str(data, &mut off);
    // RABIN2_LE_BASES: colon-separated object-base overrides.
    if let Ok(raw) = std::env::var("RABIN2_LE_BASES") {
        for part in raw.split(':') {
            if part.is_empty() {
                continue;
            }
            let v = part
                .strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .or_else(|| part.parse::<u64>().ok());
            if let Some(v) = v {
                bin.obj_bases.push(v);
            }
        }
    }
    Some(bin)
}

struct LePage {
    flags: u16,
    paddr: u64,
    data_size: u64,
    vaddr: u64,
    vsize: u64,
    has_data: bool,
}

/// Reference `object_page`.
fn le_object_page(bin: &LeBin<'_>, object_index: usize, page_index: u32) -> Option<LePage> {
    let h = &bin.header;
    if object_index >= bin.objects.len() || h.pagesize == 0 {
        return None;
    }
    let object = &bin.objects[object_index];
    if object.page_tbl_idx == 0 || page_index >= object.page_tbl_entries {
        return None;
    }
    let table_index = object.page_tbl_idx as u64 - 1 + page_index as u64;
    if object_index + 1 < bin.objects.len() {
        let next_index = bin.objects[object_index + 1].page_tbl_idx;
        if next_index == 0 || table_index >= next_index as u64 - 1 {
            return None;
        }
    }
    let entry_size = if bin.is_le { 4u64 } else { 8u64 };
    let entry_offset = bin.header_off + h.objmap as u64 + table_index * entry_size;
    let mut page = LePage {
        flags: 0,
        paddr: 0,
        data_size: 0,
        vaddr: 0,
        vsize: 0,
        has_data: false,
    };
    let (raw_offset, raw_size, raw_flags) = if bin.is_le {
        let raw = u32::from_be_bytes(bin.read_at(entry_offset as usize, 4).try_into().unwrap());
        (raw >> 8, 0u16, (raw & 0xff) as u16)
    } else {
        let off = bin.rd32(entry_offset as usize);
        let size = bin.rd16(entry_offset as usize + 4);
        let flags = bin.rd16(entry_offset as usize + 6);
        (off, size, flags)
    };
    if bin.is_le {
        page.data_size = if raw_offset == h.mpages && h.pageshift != 0 {
            h.pageshift as u64
        } else {
            h.pagesize as u64
        };
    } else {
        page.data_size = raw_size as u64;
    }
    page.flags = raw_flags;
    let logical_offset = page_index as u64 * h.pagesize as u64;
    if logical_offset >= object.virtual_size as u64 {
        return None;
    }
    page.vaddr = bin.object_base(object_index).checked_add(logical_offset)?;
    page.vsize = (h.pagesize as u64).min(object.virtual_size as u64 - logical_offset);
    let (base, page_offset) = match raw_flags {
        LE_P_LEGAL => {
            let base = h.datapage as u64;
            let page_offset = if bin.is_le {
                if raw_offset == 0 || raw_offset > h.mpages {
                    return None;
                }
                (raw_offset as u64 - 1).checked_mul(h.pagesize as u64)?
            } else {
                if h.pageshift > 63 {
                    return None;
                }
                (raw_offset as u64).checked_mul(1u64 << h.pageshift)?
            };
            (base, page_offset)
        }
        LE_P_ITERATED => {
            let base = h.itermap as u64;
            if !bin.is_le && h.pageshift > 63 {
                return None;
            }
            let shift = if bin.is_le { 0 } else { h.pageshift };
            let page_offset = (raw_offset as u64).checked_mul(1u64 << shift)?;
            (base, page_offset)
        }
        _ => return Some(page),
    };
    let paddr = base.checked_add(page_offset)?;
    let file_size = bin.data.len() as u64;
    if paddr > file_size || page.data_size > file_size - paddr {
        return None;
    }
    page.paddr = paddr;
    page.has_data = true;
    Some(page)
}

fn le_perm(flags: u32) -> Perm {
    let mut perm = Perm(0);
    if flags & LE_O_READABLE != 0 {
        perm.0 |= Perm::R.0;
    }
    if flags & LE_O_WRITABLE != 0 {
        perm.0 |= Perm::W.0;
    }
    if flags & LE_O_EXECUTABLE != 0 {
        perm.0 |= Perm::X.0;
    }
    perm
}

/// Reference `create_iter_sections`: one section per repetition of
/// an iterated-data record, plus a zerofill tail when the page is
/// not fully covered. Returns false on a malformed record, in
/// which case the caller keeps the sections collected so far.
fn le_create_iter_sections(
    sections: &mut Vec<Section>,
    bin: &LeBin<'_>,
    sec_name: &str,
    sec_perm: Perm,
    sec_is_data: bool,
    page: &LePage,
    cur_page: u32,
) -> bool {
    let Some(end) = page.paddr.checked_add(page.data_size) else {
        return false;
    };
    if !page.has_data || page.flags != LE_P_ITERATED || page.data_size == 0 {
        return false;
    }
    let mut offset = page.paddr;
    let mut vaddr = page.vaddr;
    let mut remaining = page.vsize;
    let mut iter_cnt = 0;
    while offset < end {
        if end - offset < 4 {
            return false;
        }
        let iter_n = bin.rd16(offset as usize);
        let data_size = bin.rd16(offset as usize + 2);
        offset += 4;
        if iter_n == 0 || data_size == 0 || data_size as u64 > end - offset {
            return false;
        }
        for _ in 0..iter_n {
            if remaining == 0 {
                break;
            }
            if sections.len() >= LE_MAX_SECTIONS {
                return false;
            }
            let size = (data_size as u64).min(remaining);
            sections.push(Section {
                name: format!("{sec_name}.page.{cur_page}.iter.{iter_cnt}"),
                vaddr,
                paddr: offset,
                size,
                vsize: size,
                perm: sec_perm,
                flags: 0,
                is_segment: false,
                is_data: sec_is_data,
            });
            vaddr += size;
            remaining -= size;
            iter_cnt += 1;
        }
        offset += data_size as u64;
    }
    if remaining > 0 {
        sections.push(Section {
            name: format!("{sec_name}.page.{cur_page}.iter.zerofill"),
            vaddr,
            paddr: 0,
            size: 0,
            vsize: remaining,
            perm: sec_perm,
            flags: 0,
            is_segment: false,
            is_data: sec_is_data,
        });
    }
    true
}

fn le_load_sections(bin: &LeBin<'_>) -> Vec<Section> {
    let h = &bin.header;
    let mut sections = Vec::new();
    for (i, entry) in bin.objects.iter().enumerate() {
        let sec_name = format!("obj.{}", i + 1);
        let vsize = entry.virtual_size as u64;
        let vaddr = bin.object_base(i);
        let perm = le_perm(entry.flags);
        let is_data = entry.flags & LE_O_RESOURCE != 0 || perm.0 & Perm::X.0 == 0;
        if entry.page_tbl_entries == 0 {
            sections.push(Section {
                name: sec_name,
                vaddr,
                paddr: 0,
                size: 0,
                vsize,
                perm,
                flags: 0,
                is_segment: false,
                is_data,
            });
            continue;
        }
        let mut page_size_sum = 0u64;
        let page_count = if h.pagesize != 0 {
            (entry.page_tbl_entries as u64).min(vsize.div_ceil(h.pagesize as u64))
        } else {
            0
        };
        let mut j = 0u64;
        while j < page_count && page_size_sum < vsize {
            let Some(page) = le_object_page(bin, i, j as u32) else {
                break;
            };
            if page.flags == LE_P_ITERATED {
                if !le_create_iter_sections(
                    &mut sections,
                    bin,
                    &sec_name,
                    perm,
                    is_data,
                    &page,
                    j as u32,
                ) {
                    return sections;
                }
                page_size_sum += page.vsize;
                j += 1;
                continue;
            }
            let paddr = if page.flags == LE_P_COMPRESSED {
                0
            } else if page.has_data {
                page.paddr
            } else {
                0
            };
            sections.push(Section {
                name: format!("{sec_name}.page.{j}"),
                vaddr: page.vaddr,
                paddr,
                size: page.data_size.min(page.vsize),
                vsize: page.vsize,
                perm,
                flags: 0,
                is_segment: false,
                is_data,
            });
            page_size_sum += page.vsize;
            j += 1;
        }
        if page_size_sum < vsize {
            sections.push(Section {
                name: format!("{sec_name}.page.zerofill"),
                vaddr: vaddr + page_size_sum,
                paddr: 0,
                size: 0,
                vsize: vsize - page_size_sum,
                perm,
                flags: 0,
                is_segment: false,
                is_data,
            });
        }
    }
    sections
}

/// Reference `__get_entries`: entry addresses by ordinal - 1;
/// unused ordinals hold 0, forwarders occupy no slot. A failed or
/// unknown bundle entry ends the walk (the reference would spin
/// on it; this port stops instead).
fn le_get_entries(bin: &LeBin<'_>) -> Vec<u64> {
    let h = &bin.header;
    let mut out: Vec<u64> = Vec::new();
    let mut offset = h.enttab as u64 + bin.header_off;
    loop {
        if offset as usize + 4 > bin.data.len() {
            break;
        }
        let count = bin.data[offset as usize];
        let typ_raw = bin.data[offset as usize + 1];
        let objnum = bin.rd16(offset as usize + 2);
        if count == 0 {
            break;
        }
        if out.len() + count as usize > 0xffff {
            break;
        }
        let typ = typ_raw & !0x80;
        if typ == 0 {
            // UNUSED bundle: 2 bytes only, no object number.
            offset += 2;
            out.extend(std::iter::repeat_n(0, count as usize));
            continue;
        }
        offset += 4;
        let typeinfo = typ_raw & 0x80 != 0;
        let has_base = objnum > 0 && (objnum as usize) <= bin.objects.len();
        let base = if has_base {
            bin.object_base(objnum as usize - 1)
        } else {
            0
        };
        let mut done = false;
        for _ in 0..count {
            let entry_size = match typ {
                1 => 3usize,
                2 => 5usize,
                3 => 5usize,
                4 => 7usize,
                _ => 0,
            };
            if entry_size == 0 || offset as usize + entry_size > bin.data.len() {
                done = true;
                break;
            }
            let flags = bin.data[offset as usize];
            let mut entry: Option<u64> = None;
            match typ {
                1 => {
                    if has_base {
                        entry = Some(base + bin.rd16(offset as usize + 1) as u64);
                    }
                }
                2 => {
                    if has_base {
                        entry = Some(base + bin.rd16(offset as usize + 1) as u64);
                    }
                }
                3 => {
                    if has_base {
                        entry = Some(base + bin.rd32(offset as usize + 1) as u64);
                    }
                }
                4 => {}
                _ => unreachable!(),
            }
            offset += entry_size as u64;
            if typeinfo && typ != 4 {
                offset += ((flags & 0xf8) as u64) * 2;
            }
            if let Some(e) = entry {
                out.push(e);
            }
        }
        if done {
            break;
        }
    }
    out
}

fn le_symbols_at(bin: &LeBin<'_>, entries: &[u64], mut offset: u64, end: u64) -> Vec<Symbol> {
    let mut out = Vec::new();
    while offset < end {
        let Some(name) = le_read_str(bin.data, &mut offset) else {
            break;
        };
        let ordinal = bin.rd16(offset as usize);
        offset += 2;
        if ordinal != 0
            && let Some(addr) = entries.get(ordinal as usize - 1)
        {
            out.push(Symbol {
                name,
                addr: *addr,
                size: 0,
                kind: SymbolKind::Func,
                bind: SymbolBind::Global,
                is_import: false,
            });
        }
    }
    out
}

fn le_load_symbols(bin: &LeBin<'_>) -> Vec<Symbol> {
    let entries = le_get_entries(bin);
    let h = &bin.header;
    let mut out = le_symbols_at(
        bin,
        &entries,
        h.restab as u64 + bin.header_off,
        h.enttab as u64 + bin.header_off,
    );
    let mut nonres = le_symbols_at(
        bin,
        &entries,
        h.nrestab as u64,
        h.nrestab as u64 + h.cbnrestab as u64,
    );
    out.append(&mut nonres);
    out
}

fn le_load_imports(bin: &LeBin<'_>) -> Vec<Import> {
    let h = &bin.header;
    let mut out = Vec::new();
    let mut offset = h.impproc as u64 + bin.header_off + 1;
    let end = h.fixupsize as u64 + h.fpagetab as u64 + bin.header_off;
    while offset < end {
        let Some(name) = le_read_str(bin.data, &mut offset) else {
            break;
        };
        out.push(Import {
            name,
            lib: String::new(),
            addr: 0,
        });
    }
    out
}

fn le_load_modnames(bin: &LeBin<'_>) -> Vec<Option<String>> {
    let h = &bin.header;
    let max = (h.impmodcnt as usize).min(0xffff);
    let mut names = Vec::new();
    let mut off = h.impmod as u64 + bin.header_off;
    while names.len() < max {
        match le_read_str(bin.data, &mut off) {
            Some(name) => names.push(Some(name)),
            None => break,
        }
    }
    names
}

fn le_reloc_record_end(data: &[u8], offset: u64, limit: u64) -> Option<u64> {
    if offset > limit || limit - offset < 2 {
        return None;
    }
    let off = offset as usize;
    let source = data[off];
    let target = data[off + 1];
    let source_list = source & 0x20 != 0;
    let mut size = 2u64 + if source_list { 1 } else { 2 };
    if size > limit - offset {
        return None;
    }
    let count = if source_list { data[off + 2] } else { 0 };
    size += if target & 0x40 != 0 { 2 } else { 1 };
    match target & 0x3 {
        0 => {
            if source & 0xf != 2 {
                size += if target & 0x10 != 0 { 4 } else { 2 };
            }
        }
        1 => {
            if target & 0x80 != 0 {
                size += 1;
            } else {
                size += if target & 0x10 != 0 { 4 } else { 2 };
            }
        }
        2 => {
            size += if target & 0x10 != 0 { 4 } else { 2 };
        }
        3 => {}
        _ => unreachable!(),
    }
    if target & 0x04 != 0 {
        size += if target & 0x20 != 0 { 4 } else { 2 };
    }
    size += count as u64 * 2;
    if size > limit - offset {
        return None;
    }
    Some(offset + size)
}

fn le_object_page_at(
    bin: &LeBin<'_>,
    table_index: u64,
    object_index: &mut usize,
) -> Option<LePage> {
    while *object_index < bin.objects.len() {
        let object = &bin.objects[*object_index];
        if object.page_tbl_idx == 0 {
            *object_index += 1;
            continue;
        }
        let first = object.page_tbl_idx as u64 - 1;
        if table_index < first {
            return None;
        }
        let relative = table_index - first;
        if relative < object.page_tbl_entries as u64 {
            return le_object_page(bin, *object_index, relative as u32);
        }
        *object_index += 1;
    }
    None
}

fn le_reloc_page_bounds(bin: &LeBin<'_>, page: u64, fixup_end: u64) -> Option<(u64, u64)> {
    let h = &bin.header;
    let page_offset = h.fpagetab as u64 + bin.header_off + page * 4;
    if page_offset > fixup_end || fixup_end - page_offset < 8 {
        return None;
    }
    let first = bin.rd32(page_offset as usize);
    let last = bin.rd32(page_offset as usize + 4);
    if first == u32::MAX || last == u32::MAX {
        return None;
    }
    let records = h.frectab as u64 + bin.header_off;
    let start = records + first as u64;
    let end = records + last as u64;
    if start <= end && end <= fixup_end {
        Some((start, end))
    } else {
        None
    }
}

fn le_get_relocs(bin: &LeBin<'_>) -> Vec<Reloc> {
    let h = &bin.header;
    let mut out: Vec<Reloc> = Vec::new();
    let entries = le_get_entries(bin);
    let modnames = le_load_modnames(bin);
    let fixup_start = h.fpagetab as u64 + bin.header_off;
    let fixup_end = (fixup_start + h.fixupsize as u64).min(bin.data.len() as u64);
    let mut object_index = 0usize;
    for cur_page in 0..h.mpages as u64 {
        let Some((mut offset, end)) = le_reloc_page_bounds(bin, cur_page, fixup_end) else {
            break;
        };
        let page_ref = le_object_page_at(bin, cur_page, &mut object_index);
        let mut chained: std::collections::HashSet<u32> = std::collections::HashSet::new();
        while offset < end {
            let Some(record_end) = le_reloc_record_end(bin.data, offset, end) else {
                break;
            };
            let source_byte = bin.data[offset as usize];
            let target_byte = bin.data[offset as usize + 1];
            offset += 2;
            let kind = match source_byte & 0xf {
                0 => 8u32,
                2 | 5 => 16,
                7 | 3 | 8 => 32,
                6 => 48,
                _ => 0,
            };
            let mut symbol: Option<String> = None;
            let mut addend: i64 = 0;
            let repeat: u64;
            let source: i32;
            if source_byte & 0x20 != 0 {
                repeat = bin.data[offset as usize] as u64;
                offset += 1;
                source = 0;
            } else {
                repeat = 0;
                let raw = bin.rd16(offset as usize);
                source = if raw & 0x8000 != 0 {
                    raw as i32 - 0x10000
                } else {
                    raw as i32
                };
                offset += 2;
            }
            let ordinal = if target_byte & 0x40 != 0 {
                let v = bin.rd16(offset as usize);
                offset += 2;
                v as u32
            } else {
                let v = bin.data[offset as usize];
                offset += 1;
                v as u32
            };
            match target_byte & 0x3 {
                0 => {
                    if ordinal > 0 && (ordinal as usize - 1) < bin.objects.len() {
                        addend = bin.object_base(ordinal as usize - 1) as i64;
                        if source_byte & 0xf != 2 {
                            if target_byte & 0x10 != 0 {
                                addend += bin.rd32(offset as usize) as i64;
                                offset += 4;
                            } else {
                                addend += bin.rd16(offset as usize) as i64;
                                offset += 2;
                            }
                        }
                    }
                }
                1 => {
                    let mod_name = if ordinal > 0 {
                        modnames.get(ordinal as usize - 1).and_then(|m| m.clone())
                    } else {
                        None
                    };
                    if let Some(mod_name) = mod_name {
                        let proc_ord = if target_byte & 0x80 != 0 {
                            let v = bin.data[offset as usize];
                            offset += 1;
                            v as u32
                        } else if target_byte & 0x10 != 0 {
                            let v = bin.rd32(offset as usize);
                            offset += 4;
                            v
                        } else {
                            let v = bin.rd16(offset as usize);
                            offset += 2;
                            v as u32
                        };
                        symbol = Some(format!("{mod_name}.{proc_ord}"));
                    }
                }
                2 => {
                    let nameoff = if target_byte & 0x10 != 0 {
                        let v = bin.rd32(offset as usize);
                        offset += 4;
                        v
                    } else {
                        let v = bin.rd16(offset as usize);
                        offset += 2;
                        v as u32
                    };
                    let mut proc_off = h.impproc as u64 + nameoff as u64 + bin.header_off;
                    let proc_name = le_read_str(bin.data, &mut proc_off).unwrap_or_default();
                    let mod_name = if ordinal > 0 {
                        modnames
                            .get(ordinal as usize - 1)
                            .and_then(|m| m.clone())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    symbol = Some(format!("{mod_name}.{proc_name}"));
                }
                3 => {
                    if ordinal > 0
                        && let Some(addr) = entries.get(ordinal as usize - 1)
                    {
                        addend = *addr as i64;
                    }
                }
                _ => unreachable!(),
            }
            if target_byte & 0x04 != 0 {
                if target_byte & 0x20 != 0 {
                    addend += bin.rd32(offset as usize) as i64;
                    offset += 4;
                } else {
                    addend += bin.rd16(offset as usize) as i64;
                    offset += 2;
                }
            }
            let source_list_size = repeat * 2;
            if offset != record_end - source_list_size {
                offset = record_end;
                continue;
            }
            let emit = |out: &mut Vec<Reloc>, source: i32, addend: i64| {
                let Some(page) = &page_ref else {
                    return;
                };
                if source < 0 || source as u64 >= page.vsize {
                    return;
                }
                let Some(vaddr) = page.vaddr.checked_add(source as u64) else {
                    return;
                };
                out.push(Reloc {
                    addr: vaddr,
                    kind,
                    symbol: symbol.clone(),
                    addend: Some(addend),
                });
            };
            if repeat > 0 {
                for _ in 0..repeat {
                    let raw = bin.rd16(offset as usize);
                    let list_source = if raw & 0x8000 != 0 {
                        raw as i32 - 0x10000
                    } else {
                        raw as i32
                    };
                    offset += 2;
                    emit(&mut out, list_source, addend);
                }
            } else if target_byte & 0x08 != 0
                && let Some(page) = &page_ref
                && page.has_data
            {
                let mut chain_source = source;
                let mut base_target = addend;
                let mut first = true;
                while chain_source >= 0
                    && page.data_size >= 4
                    && (chain_source as u64) <= page.data_size - 4
                    && chained.insert(chain_source as u32)
                {
                    let fixupinfo = bin.rd32(page.paddr as usize + chain_source as usize);
                    if first {
                        base_target -= (fixupinfo & 0xfffff) as i64;
                        first = false;
                    }
                    emit(
                        &mut out,
                        chain_source,
                        base_target + (fixupinfo & 0xfffff) as i64,
                    );
                    chain_source = ((fixupinfo >> 20) & 0xfff) as i32;
                    if chain_source == 0xfff {
                        break;
                    }
                }
            } else {
                emit(&mut out, source, addend);
            }
            offset = record_end;
        }
    }
    out
}

fn from_le(data: &[u8]) -> Option<BinFile> {
    let bin = le_new_bin(data)?;
    let h = bin.header;
    let arch = match h.cpu {
        1..=3 => Arch::X86,
        0x40..=0x42 => Arch::Mips,
        _ => Arch::X86,
    };
    let (entry_vaddr, entry_paddr) =
        if h.startobj > 0 && (h.startobj as usize - 1) < bin.objects.len() {
            (bin.object_base(h.startobj as usize - 1) + h.eip as u64, 0)
        } else {
            (0, 0)
        };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Le,
            arch,
            bits: 32,
            endian: if h.worder != 0 {
                Endian::Big
            } else {
                Endian::Little
            },
            entry: entry_vaddr,
            is_lib: h.mflags & LE_M_TYPE_MASK == LE_M_TYPE_DLL,
            thumb: false,
            machine: h.cpu as u32,
            name: bin.filename.clone(),
        }),
        ..Default::default()
    };
    out.sections = le_load_sections(&bin);
    out.symbols = le_load_symbols(&bin);
    out.imports = le_load_imports(&bin);
    out.relocations = le_get_relocs(&bin);
    out.entries.push(Entry::program(entry_paddr, entry_vaddr));
    Some(out)
}

// ---------------------------------------------------------------------------
// PEF (Preferred Executable Format, bin_pef.c)
// ---------------------------------------------------------------------------

/// The reference `check` (bin_pef.c): magic "Joy!peff" in the first
/// 8 bytes.
fn is_pef(data: &[u8]) -> bool {
    data.len() >= 8 && &data[..8] == b"Joy!peff"
}

fn pef_be16(data: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([
        data.get(off).copied().unwrap_or(0),
        data.get(off + 1).copied().unwrap_or(0),
    ])
}

fn pef_be32(data: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([
        data.get(off).copied().unwrap_or(0),
        data.get(off + 1).copied().unwrap_or(0),
        data.get(off + 2).copied().unwrap_or(0),
        data.get(off + 3).copied().unwrap_or(0),
    ])
}

/// A NUL-terminated string at a file offset (`r_buf_get_string`):
/// `None` past EOF, otherwise the bytes up to the first NUL (or EOF).
fn pef_cstr(data: &[u8], off: u64) -> Option<String> {
    let off = usize::try_from(off).ok()?;
    let bytes = data.get(off..)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// The reference `class2string`: the low nibble of the class byte
/// picks the symbol type; the 0x80 bit is the weak bind.
fn pef_class_kind(class: u8) -> SymbolKind {
    match class & 0xf {
        0 | 4 => SymbolKind::Func,
        1 | 2 => SymbolKind::Object,
        3 => SymbolKind::Section,
        _ => SymbolKind::Unknown,
    }
}

/// The pidata packed-data unpacker (`unpack_pidata`): opcodes in the
/// top 3 bits of each byte, a 5-bit argument (0 means an extended
/// variable-length count follows). Returns false on any bounds or
/// opcode error, or when the output is not exactly filled.
fn pef_unpack_pidata(dest: &mut [u8], src: &[u8]) -> bool {
    fn getcount(src: &[u8], s: &mut usize) -> Option<u32> {
        let mut ret: u32 = 0;
        loop {
            if *s >= src.len() {
                return None;
            }
            let byte = src[*s];
            *s += 1;
            ret = (ret << 7) | (byte & 0x7f) as u32;
            if ret & 0x8000_0000 != 0 {
                return None;
            }
            if byte & 0x80 == 0 {
                return Some(ret);
            }
        }
    }
    let mut d = 0usize;
    let mut s = 0usize;
    while s < src.len() {
        let first = src[s];
        s += 1;
        let opcode = first >> 5;
        let mut arg = (first & 0x1f) as u32;
        if arg == 0 {
            let Some(c) = getcount(src, &mut s) else {
                return false;
            };
            arg = c;
        }
        match opcode {
            0 => {
                // Put zeros.
                for _ in 0..arg {
                    if d >= dest.len() {
                        return false;
                    }
                    dest[d] = 0;
                    d += 1;
                }
            }
            1 => {
                // Copy block.
                for _ in 0..arg {
                    if s >= src.len() || d >= dest.len() {
                        return false;
                    }
                    dest[d] = src[s];
                    d += 1;
                    s += 1;
                }
            }
            2 => {
                // Repeated block: `arg` bytes repeated `count + 1` times.
                let block_size = arg;
                let Some(repeat_min1) = getcount(src, &mut s) else {
                    return false;
                };
                if block_size == 0 {
                    continue;
                }
                let mut remaining = repeat_min1;
                loop {
                    for i in 0..block_size as usize {
                        if s + i >= src.len() || d >= dest.len() {
                            return false;
                        }
                        dest[d] = src[s + i];
                        d += 1;
                    }
                    if remaining == 0 {
                        break;
                    }
                    remaining -= 1;
                }
                s += block_size as usize;
            }
            3 => {
                // Interleave a repeated block with a custom block.
                let common_size = arg;
                let Some(custom_size) = getcount(src, &mut s) else {
                    return false;
                };
                let Some(repeat_count) = getcount(src, &mut s) else {
                    return false;
                };
                if common_size == 0 && custom_size == 0 {
                    continue;
                }
                let common_start = s;
                for _ in 0..common_size {
                    if s >= src.len() || d >= dest.len() {
                        return false;
                    }
                    dest[d] = src[s];
                    d += 1;
                    s += 1;
                }
                for _ in 0..repeat_count {
                    for _ in 0..custom_size {
                        if s >= src.len() || d >= dest.len() {
                            return false;
                        }
                        dest[d] = src[s];
                        d += 1;
                        s += 1;
                    }
                    for j in 0..common_size as usize {
                        if d >= dest.len() {
                            return false;
                        }
                        dest[d] = src[common_start + j];
                        d += 1;
                    }
                }
            }
            4 => {
                // Interleave a zero block with a custom block.
                let common_size = arg;
                let Some(custom_size) = getcount(src, &mut s) else {
                    return false;
                };
                let Some(repeat_count) = getcount(src, &mut s) else {
                    return false;
                };
                if common_size == 0 && custom_size == 0 {
                    continue;
                }
                for _ in 0..common_size {
                    if d >= dest.len() {
                        return false;
                    }
                    dest[d] = 0;
                    d += 1;
                }
                for _ in 0..repeat_count {
                    for _ in 0..custom_size {
                        if s >= src.len() || d >= dest.len() {
                            return false;
                        }
                        dest[d] = src[s];
                        d += 1;
                        s += 1;
                    }
                    for _ in 0..common_size {
                        if d >= dest.len() {
                            return false;
                        }
                        dest[d] = 0;
                        d += 1;
                    }
                }
            }
            _ => return false,
        }
    }
    d == dest.len()
}

#[derive(Debug, Clone, Copy)]
struct PefReloc {
    offset: u32,
    target: u32,
    is_import: bool,
}

#[derive(Debug, Clone)]
struct PefSection {
    len_total: u32,
    len_unpack: u32,
    len_disk: u32,
    offset: u32,
    kind: u8,
    addr: u64,
    unpack: Option<Vec<u8>>,
    relocs: Vec<PefReloc>,
}

fn pef_push_reloc(
    out: &mut Vec<PefReloc>,
    offset: &mut u32,
    target: u32,
    is_import: bool,
    step: u32,
    section_size: u32,
    target_count: u32,
) -> bool {
    if out.len() >= 0x100000 || section_size < 4 || *offset > section_size - 4 {
        return false;
    }
    if target >= target_count {
        return false;
    }
    out.push(PefReloc {
        offset: *offset,
        target,
        is_import,
    });
    let Some(next) = offset.checked_add(step) else {
        return false;
    };
    *offset = next;
    true
}

/// The reloc bytecode interpreter (`pef_decode_reloc_bytecode`):
/// a small VM over BE16 instructions, with codeA/dataA section
/// selectors, an import cursor, and a single-level repeat loop.
/// `None` on any malformed program (including an empty result).
fn pef_decode_reloc_bytecode(
    data: &[u8],
    at: u32,
    inst_count: u32,
    section_count: u32,
    import_count: u32,
    section_size: u32,
) -> Option<Vec<PefReloc>> {
    macro_rules! push {
        ($out:expr, $raddr:expr, $target:expr, $import:expr, $step:expr) => {
            if !pef_push_reloc(
                $out,
                $raddr,
                $target,
                $import,
                $step,
                section_size,
                if $import { import_count } else { section_count },
            ) {
                return None;
            }
        };
    }
    let mut out: Vec<PefReloc> = Vec::new();
    let mut code_a: u32 = 0;
    let mut data_a: u32 = 1;
    let mut rsym_i: u32 = 0;
    let mut raddr: u32 = 0;
    let mut loop_instruct: u32 = u32::MAX;
    let mut loop_done: u32 = 0;
    let mut executed: u32 = 0;
    let mut pc: u32 = 0;
    while pc < inst_count {
        if executed >= 0x100000 {
            return None;
        }
        executed += 1;
        let op = pef_be16(data, at as usize + 2 * pc as usize);
        pc += 1;
        let mut longop: u32 = 0;
        if op >= 0xa000 {
            if pc >= inst_count {
                return None;
            }
            longop = ((op as u32) << 16) | pef_be16(data, at as usize + 2 * pc as usize) as u32;
            pc += 1;
        }
        if op <= 0x3fff {
            // RelocBySectDWithSkip (DDAT)
            let skip_count = ((op >> 6) & 0xff) as u32;
            let reloc_count = (op & 0x3f) as u32;
            raddr = raddr.checked_add(4 * skip_count)?;
            for _ in 0..reloc_count {
                push!(&mut out, &mut raddr, data_a, false, 4);
            }
        } else if (0x4000..=0x41ff).contains(&op) {
            // RelocBySectC (CODE)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, code_a, false, 4);
            }
        } else if (0x4200..=0x43ff).contains(&op) {
            // RelocBySectD (DATA)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, data_a, false, 4);
            }
        } else if (0x4400..=0x45ff).contains(&op) {
            // RelocTVector12 (DESC)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, code_a, false, 4);
                push!(&mut out, &mut raddr, data_a, false, 8);
            }
        } else if (0x4600..=0x47ff).contains(&op) {
            // RelocTVector8 (DSC2)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, code_a, false, 4);
                push!(&mut out, &mut raddr, data_a, false, 4);
            }
        } else if (0x4800..=0x49ff).contains(&op) {
            // RelocVTable8 (VTBL)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, data_a, false, 8);
            }
        } else if (0x4a00..=0x4bff).contains(&op) {
            // RelocImportRun (SYMR)
            let run_length = ((op & 0x1ff) + 1) as u32;
            for _ in 0..run_length {
                push!(&mut out, &mut raddr, rsym_i, true, 4);
                rsym_i = rsym_i.checked_add(1)?;
            }
        } else if (0x6000..=0x61ff).contains(&op) {
            // RelocSmByImport (SYMB)
            let index = (op & 0x1ff) as u32;
            push!(&mut out, &mut raddr, index, true, 4);
            rsym_i = index + 1;
        } else if (0x6200..=0x63ff).contains(&op) {
            // RelocSmSetSectC (CDIS)
            code_a = (op & 0x1ff) as u32;
        } else if (0x6400..=0x65ff).contains(&op) {
            // RelocSmSetSectD (DTIS)
            data_a = (op & 0x1ff) as u32;
        } else if (0x6600..=0x67ff).contains(&op) {
            // RelocSmBySection (SECN)
            let index = (op & 0x1ff) as u32;
            push!(&mut out, &mut raddr, index, false, 4);
        } else if op >> 12 == 0b1000 {
            // RelocIncrPosition (DELT)
            let offset = ((op & 0x0fff) + 1) as u32;
            raddr = raddr.checked_add(offset)?;
        } else if (0x9000..=0x9fff).contains(&op) {
            // RelocSmRepeat (RPT)
            let block_count = (((op >> 8) & 0xf) + 1) as u32;
            let repeat_count = ((op & 0xff) + 1) as u32;
            if loop_instruct != u32::MAX && loop_instruct != pc {
                return None;
            }
            loop_instruct = pc;
            if loop_done == repeat_count {
                loop_done = 0;
            } else {
                loop_done += 1;
                pc -= 1; // rewind over "op"
                if block_count > pc {
                    return None;
                }
                pc -= block_count;
            }
        } else if (0xa000..=0xa3ff).contains(&op) {
            // RelocSetPosition (LABS)
            raddr = longop & 0x3ffffff;
        } else if (0xa400..=0xa7ff).contains(&op) {
            // RelocLgByImport (LSYM)
            let index = longop & 0x3ffffff;
            push!(&mut out, &mut raddr, index, true, 4);
            rsym_i = index + 1;
        } else if (0xb000..=0xb3ff).contains(&op) {
            // RelocLgRepeat (LRPT)
            let block_count = (((op >> 8) & 0xf) + 1) as u32;
            let repeat_count = (longop & 0x3fffff) + 1;
            if loop_instruct != u32::MAX && loop_instruct != pc {
                return None;
            }
            loop_instruct = pc;
            if loop_done == repeat_count {
                loop_done = 0;
            } else {
                loop_done += 1;
                pc -= 2; // rewind over "longop"
                if block_count > pc {
                    return None;
                }
                pc -= block_count;
            }
        } else if (0xb400..=0xb43f).contains(&op) {
            // RelocLgBySection (LSEC LSECN)
            let index = longop & 0x3fffff;
            push!(&mut out, &mut raddr, index, false, 4);
        } else if (0xb440..=0xb47f).contains(&op) {
            // RelocLgSetSectC (LSEC LDIS)
            code_a = longop & 0x3fffff;
        } else if (0xb480..=0xb4bf).contains(&op) {
            // RelocLgSetSectD (LSEC LTIS)
            data_a = longop & 0x3fffff;
        } else {
            return None;
        }
    }
    if out.is_empty() {
        return None;
    }
    out.sort_by_key(|r| r.offset);
    Some(out)
}

/// The section kind table from `sections_vec`: (type name, perm,
/// is_data). Kinds outside 0..=8 are skipped, as in the reference.
/// Our `Perm` has no shared bit, so the reference's `share != 1`
/// `R_PERM_S` has no equivalent here (documented divergence).
fn pef_section_kind(kind: u8) -> Option<(&'static str, Perm, bool)> {
    Some(match kind {
        0 => ("code", Perm::RX, false),
        1 => ("data", Perm::RW, true),
        2 => ("pidata", Perm::RW, true),
        3 => ("rodata", Perm::R, true),
        4 => ("loader", Perm::default(), false),
        5 => ("debug", Perm::default(), false),
        6 => ("selfmodcode", Perm::RWX, true),
        7 => ("exception", Perm::default(), false),
        8 => ("traceback", Perm::default(), false),
        _ => return None,
    })
}

fn from_pef(data: &[u8]) -> Option<BinFile> {
    if data.len() < 40 {
        return None;
    }
    let nsec = pef_be16(data, 32) as usize;
    if nsec > 1024 || 40 + 28 * nsec > data.len() {
        return None;
    }
    let mut secs: Vec<PefSection> = Vec::with_capacity(nsec);
    let mut ldrsec: u32 = 0;
    let mut climb: u64 = 0;
    let mut pidata_total: u32 = 0;
    for i in 0..nsec {
        let off = 40 + 28 * i;
        let mut sec = PefSection {
            len_total: pef_be32(data, off + 8),
            len_unpack: pef_be32(data, off + 12),
            len_disk: pef_be32(data, off + 16),
            offset: pef_be32(data, off + 20),
            kind: data[off + 24],
            addr: 0,
            unpack: None,
            relocs: Vec::new(),
        };
        if sec.kind <= 3 || sec.kind == 6 {
            // Section alignment shifts of 64 or more are undefined
            // in the reference; fail closed instead.
            if data[off + 26] >= 64 {
                return None;
            }
            let alignmask = (1u64 << data[off + 26]) - 1;
            sec.addr = (climb + alignmask) & !alignmask;
            climb = sec.addr + sec.len_total as u64;
        }
        if sec.kind == 4 {
            ldrsec = sec.offset;
        }
        if sec.kind == 2 {
            // Pidata, extracted now (`load`).
            if sec.len_disk == u32::MAX || sec.len_unpack == u32::MAX {
                return None;
            }
            let end = (sec.offset as u64).checked_add(sec.len_disk as u64)?;
            if end > data.len() as u64 || sec.len_unpack > 0x10000000 {
                return None;
            }
            // Over the 64 MiB total unpack budget the reference
            // logs a warning and keeps the section packed.
            if sec.len_unpack <= 0x4000000 - pidata_total {
                pidata_total += sec.len_unpack;
                let packed = &data[sec.offset as usize..end as usize];
                let mut unpacked = vec![0u8; sec.len_unpack as usize];
                if !pef_unpack_pidata(&mut unpacked, packed) {
                    return None;
                }
                sec.unpack = Some(unpacked);
            }
        }
        secs.push(sec);
    }

    // Reloc-block table (`pef_read_reloc_blocks`).
    let imp_lib_count = pef_be32(data, ldrsec as usize + 24);
    let total_syms = pef_be32(data, ldrsec as usize + 28);
    let reloc_sec_count = pef_be32(data, ldrsec as usize + 32);
    let reloc_instr_off = pef_be32(data, ldrsec as usize + 36);
    if imp_lib_count > 0x10000000 || total_syms > 0x10000000 || reloc_sec_count > 0x10000000 {
        return None;
    }
    if reloc_sec_count as usize > nsec {
        return None;
    }
    let bsz = data.len() as u64;
    if ldrsec as u64 + 56 > bsz {
        return None;
    }
    let reloc_table = (ldrsec as u64)
        .checked_add(56)?
        .checked_add(imp_lib_count as u64 * 24)?
        .checked_add(total_syms as u64 * 4)?;
    let reloc_base = (ldrsec as u64).checked_add(reloc_instr_off as u64)?;
    if reloc_table > bsz || reloc_table > u32::MAX as u64 || reloc_base > u32::MAX as u64 {
        return None;
    }
    if reloc_sec_count as u64 > (bsz - reloc_table) / 12 {
        return None;
    }

    let arch = match data.get(8..12) {
        Some(b"pwpc") => Arch::PowerPc,
        Some(b"m68k") => Arch::M68k,
        _ => Arch::Unknown(0),
    };
    let info = BinInfo {
        format: BinFormat::Pef,
        arch,
        bits: 32,
        endian: Endian::Big,
        // The reference reports no program entry for PEF (its
        // main/init/fini pointers are initfini entries), so the
        // session entry stays 0, like OMF without `_start`.
        entry: 0,
        is_lib: false,
        thumb: false,
        machine: 0,
        name: None,
    };
    let mut out = BinFile {
        info: Some(info),
        ..Default::default()
    };

    for (i, sec) in secs.iter().enumerate() {
        let Some((ty, perm, is_data)) = pef_section_kind(sec.kind) else {
            continue;
        };
        let (mut paddr, mut size) = (sec.offset as u64, sec.len_disk as u64);
        let (mut vaddr, mut vsize) = (0u64, 0u64);
        if perm != Perm::default() {
            vaddr = sec.addr;
            vsize = sec.len_total as u64;
        }
        if sec.unpack.is_some() {
            // Unpacked in memory, not readable from disk: the
            // reference reports paddr/size 0 with a malloc backing.
            paddr = 0;
            size = 0;
        }
        out.sections.push(Section {
            name: format!(".{ty}-{i}"),
            vaddr,
            paddr,
            size,
            vsize,
            perm,
            flags: 0,
            is_segment: false,
            is_data,
        });
    }

    out.imports = pef_load_imports(data, ldrsec, imp_lib_count, total_syms);
    out.symbols = pef_load_symbols(data, &secs, ldrsec);
    out.entries = pef_load_entries(data, &secs, ldrsec);
    out.relocations = pef_load_relocs(
        data,
        &mut secs,
        reloc_table,
        reloc_base,
        reloc_sec_count,
        total_syms,
        &out.imports,
    );
    Some(out)
}

/// Imported symbols (`imports_vec`): one entry per imported symbol
/// covered by a library record, in ordinal order. An empty import
/// list (no symbols, or a bad count) matches the reference, which
/// leaves the imports vector empty then.
fn pef_load_imports(data: &[u8], ldrsec: u32, lib_count: u32, total_syms: u32) -> Vec<Import> {
    if !(1..=0xFFFF).contains(&total_syms) || lib_count > u32::MAX / 24 {
        return Vec::new();
    }
    let loader_strings_off = pef_be32(data, ldrsec as usize + 40);
    let strings_base = ldrsec as u64 + loader_strings_off as u64;
    let mut filled: Vec<(u32, Import)> = Vec::new();
    for i in 0..lib_count {
        let at = ldrsec as usize + 56 + 24 * i as usize;
        let lib_name_ptr = pef_be32(data, at);
        let lib_sym_count = pef_be32(data, at + 12);
        let first_sym = pef_be32(data, at + 16);
        if first_sym > total_syms
            || lib_sym_count > total_syms
            || first_sym > u32::MAX - lib_sym_count
        {
            continue;
        }
        let libname = pef_cstr(data, strings_base + lib_name_ptr as u64).unwrap_or_default();
        for j in first_sym..first_sym + lib_sym_count {
            if j >= total_syms {
                break;
            }
            let at = ldrsec as usize + 56 + 24 * lib_count as usize + 4 * j as usize;
            // The import kind byte (class + weak bit) is the top
            // byte of the be32 below and has no home in our
            // `Import`: only the name and library are kept.
            let sym_name_ptr = pef_be32(data, at) & 0xffffff;
            let Some(name) = pef_cstr(data, strings_base + sym_name_ptr as u64) else {
                continue;
            };
            filled.push((
                j,
                Import {
                    name,
                    lib: libname.clone(),
                    addr: 0,
                },
            ));
        }
    }
    filled.sort_by_key(|(j, _)| *j);
    filled.into_iter().map(|(_, imp)| imp).collect()
}

/// Exported symbols (`symbols_vec`): the hash table, the 4-byte
/// strided name-length table, and the 10-byte export entries.
fn pef_load_symbols(data: &[u8], secs: &[PefSection], ldrsec: u32) -> Vec<Symbol> {
    let loader_strings_off = pef_be32(data, ldrsec as usize + 40);
    let export_hash_off = pef_be32(data, ldrsec as usize + 44);
    let export_hash_power = pef_be32(data, ldrsec as usize + 48);
    let exported_count = pef_be32(data, ldrsec as usize + 52);
    if export_hash_power >= 30 || exported_count > 0x10000000 {
        return Vec::new();
    }
    let hash_size = 4u64 << export_hash_power;
    if hash_size > 0xffffffff {
        return Vec::new();
    }
    let bsize = data.len() as u64;
    let string_len_table = ldrsec as u64 + export_hash_off as u64 + hash_size;
    let export_table = string_len_table + 4 * exported_count as u64;
    if export_table > bsize || exported_count as u64 > (bsize - export_table) / 10 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..exported_count {
        let ofs = export_table + 10 * i as u64;
        let kind = data[ofs as usize];
        let name_ofs = ldrsec as u64
            + loader_strings_off as u64
            + (pef_be32(data, ofs as usize) & 0xffffff) as u64;
        let addr = pef_be32(data, ofs as usize + 4);
        let index = pef_be16(data, ofs as usize + 8) as i16;
        if index < 0 || index as usize >= secs.len() {
            continue;
        }
        let name_len = pef_be16(data, (string_len_table + 4 * i as u64) as usize) as u64;
        if name_ofs > bsize || name_len > bsize - name_ofs {
            continue;
        }
        let name =
            String::from_utf8_lossy(&data[name_ofs as usize..(name_ofs + name_len) as usize])
                .into_owned();
        out.push(Symbol {
            name,
            addr: secs[index as usize].addr + addr as u64,
            size: 0,
            kind: pef_class_kind(kind),
            bind: SymbolBind::Global,
            is_import: false,
        });
    }
    out
}

/// Entry points (`entries`): main, init and fini, all initfini
/// entries in the reference (`-e -j` shows an empty `entries`
/// list). `paddr` is the section address, as in the reference.
fn pef_load_entries(data: &[u8], secs: &[PefSection], ldrsec: u32) -> Vec<Entry> {
    let kinds = [EntryKind::Main, EntryKind::Init, EntryKind::Fini];
    let mut out = Vec::new();
    for (i, kind) in kinds.iter().enumerate() {
        let sec = pef_be32(data, ldrsec as usize + i * 8);
        let offset = pef_be32(data, ldrsec as usize + i * 8 + 4);
        if (sec as usize) < secs.len()
            && (offset as u64) < secs[sec as usize].addr + secs[sec as usize].len_total as u64
        {
            out.push(Entry {
                paddr: secs[sec as usize].addr,
                vaddr: secs[sec as usize].addr + offset as u64,
                hpaddr: u64::MAX,
                hvaddr: None,
                baddr: u64::MAX,
                kind: *kind,
            });
        }
    }
    out
}

/// Relocations (`relocs`): decode each reloc section's bytecode,
/// then map section targets to the target section's address and
/// import targets to `lib_name` (the reference `-R` prints
/// `CarbonLib_MyFunc` for such a reloc). Import relocs whose target
/// was dropped from the import vector are skipped, as in the
/// reference.
fn pef_load_relocs(
    data: &[u8],
    secs: &mut [PefSection],
    reloc_table: u64,
    reloc_base: u64,
    reloc_sec_count: u32,
    total_syms: u32,
    imports: &[Import],
) -> Vec<Reloc> {
    for i in 0..reloc_sec_count {
        let at = reloc_table + 12 * i as u64;
        let sec = pef_be16(data, at as usize);
        let inst_count = pef_be32(data, at as usize + 4);
        let first_inst = pef_be32(data, at as usize + 8);
        if (sec as usize) >= secs.len() || inst_count == 0 || inst_count > 0x100000 {
            continue;
        }
        let Some(reloc_at) = reloc_base.checked_add(first_inst as u64) else {
            continue;
        };
        let Some(reloc_end) = reloc_at.checked_add(inst_count as u64 * 2) else {
            continue;
        };
        if reloc_at > u32::MAX as u64 || reloc_end > data.len() as u64 {
            continue;
        }
        if let Some(decoded) = pef_decode_reloc_bytecode(
            data,
            reloc_at as u32,
            inst_count,
            secs.len() as u32,
            total_syms,
            secs[sec as usize].len_total,
        ) {
            secs[sec as usize].relocs = decoded;
        }
    }
    let mut out = Vec::new();
    for sec in secs.iter() {
        for r in &sec.relocs {
            if r.is_import {
                let Some(imp) = imports.get(r.target as usize) else {
                    continue;
                };
                out.push(Reloc {
                    addr: sec.addr + r.offset as u64,
                    kind: 32,
                    symbol: Some(format!("{}_{}", imp.lib, imp.name)),
                    addend: None,
                });
            } else {
                out.push(Reloc {
                    addr: sec.addr + r.offset as u64,
                    kind: 32,
                    symbol: None,
                    addend: Some(secs[r.target as usize].addr as i64),
                });
            }
        }
    }
    out
}

/// Weak (magic-less or extension-gated) formats, tried only after
/// every strong check and the goblin parse have failed, like the
/// reference `weak_guess` plugins. `filename` is the on-disk name
/// when known; the extension gates (`.tic`, `.rom`/`.mx1`) apply
/// only then, matching `bin_tic.c`/`bin_msx.c`.
fn weak_format(data: &[u8], filename: Option<&str>) -> Option<BinFile> {
    if is_smd(data) {
        return Some(from_smd(data));
    }
    if filename.is_none_or(|f| f.ends_with(".rom") || f.ends_with(".mx1")) && is_msx(data) {
        return Some(from_msx(data));
    }
    if filename.is_none_or(|f| f.ends_with(".tic")) && is_tic(data) {
        return Some(from_tic(data));
    }
    if is_bf(data) {
        return Some(from_bf(data));
    }
    if is_avr(data) {
        return Some(from_avr(data));
    }
    // Intel Object Module Format (bin_omf.c): first record is a
    // THEADR/LHEADR with an ASCII module name and a valid checksum.
    if is_omf(data)
        && let Some(f) = from_omf(data)
    {
        return Some(f);
    }
    // Nintendo Wii REL relocatable module (bin_rel.c): no magic,
    // so it lives with the other weak plugins. The reference
    // `check` also requires a `.rel` filename, which this parser
    // never sees (like the MSX plugin's filename gate, dropped
    // for the same reason); the header validation in `is_rel`
    // (section/imp tables in bounds) stands in for it.
    if is_rel(data)
        && let Some(f) = from_rel(data)
    {
        return Some(f);
    }
    None
}

fn cstr_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn strtab_get(tab: &Strtab<'_>, idx: usize) -> String {
    tab.get_at(idx).unwrap_or("").to_string()
}

fn elf_perm(flags: u64) -> Perm {
    let mut p = Perm(0);
    if flags & 0x2 != 0 {
        p.0 |= Perm::R.0;
    }
    if flags & 0x1 != 0 {
        p.0 |= Perm::W.0;
    }
    if flags & 0x4 != 0 {
        p.0 |= Perm::X.0;
    }
    if p.0 == 0 {
        p = Perm::R;
    }
    p
}

fn sym_kind(st_type: u8) -> SymbolKind {
    match st_type {
        2 => SymbolKind::Func,
        1 => SymbolKind::Object,
        3 => SymbolKind::Section,
        4 => SymbolKind::File,
        _ => SymbolKind::Unknown,
    }
}

fn sym_bind(bind: u8) -> SymbolBind {
    match bind {
        0 => SymbolBind::Local,
        1 => SymbolBind::Global,
        2 => SymbolBind::Weak,
        _ => SymbolBind::Unknown,
    }
}

/// First relocation slot per dynamic symbol, for data imports: the
/// slot address, when the slot already holds a value in the file.
/// Keyed by dynamic symbol index; the first relocation seen wins.
fn data_import_addrs(
    elf: &goblin::elf::Elf<'_>,
    sections: &[Section],
    data: &[u8],
) -> std::collections::HashMap<usize, u64> {
    let mut out = std::collections::HashMap::new();
    let (types, word): (&[u32], usize) = match elf.header.e_machine {
        40 => (&[21, 2], 4),
        183 => (&[1025], 8),
        _ => return out,
    };
    let v2p = |vaddr: u64| -> Option<usize> {
        sections.iter().find_map(|s| {
            if vaddr >= s.vaddr && vaddr < s.vaddr + s.size {
                Some((s.paddr + (vaddr - s.vaddr)) as usize)
            } else {
                None
            }
        })
    };
    let mut scan = |rels: &goblin::elf::RelocSection<'_>| {
        for r in rels.iter() {
            if !types.contains(&r.r_type) || out.contains_key(&r.r_sym) {
                continue;
            }
            let Some(off) = v2p(r.r_offset) else {
                continue;
            };
            if off + word > data.len() {
                continue;
            }
            let mut slot = 0u64;
            if elf.little_endian {
                for (i, b) in data[off..off + word].iter().enumerate() {
                    slot |= (*b as u64) << (8 * i);
                }
            } else {
                for b in &data[off..off + word] {
                    slot = (slot << 8) | *b as u64;
                }
            }
            let all_ones = if word == 8 { u64::MAX } else { 0xffff_ffff };
            if slot != 0 && slot != all_ones {
                out.insert(r.r_sym, r.r_offset);
            }
        }
    };
    scan(&elf.dynrelas);
    scan(&elf.dynrels);
    scan(&elf.pltrelocs);
    for (_, rels) in &elf.shdr_relocs {
        scan(rels);
    }
    out
}

/// Whether a 32-bit ARM file holds Thumb code: the entry point has
/// its low bit set, or (for shared objects and relocatables) the
/// symbol table holds Thumb mapping symbols or Thumb functions,
/// marked by an odd address. Mapping symbols are authoritative when
/// present; otherwise any Thumb function counts.
fn elf_uses_thumb(elf: &goblin::elf::Elf<'_>) -> bool {
    if elf.header.e_machine != 40 {
        return false;
    }
    if elf.header.e_entry & 1 != 0 {
        return true;
    }
    if elf.header.e_type == 2 {
        return false;
    }
    let mut map_thumb = 0;
    let mut map_arm = 0;
    let mut thumb_funcs = 0;
    let mut scan = |name: &str, st_type: u8, st_value: u64| {
        let b = name.as_bytes();
        if b.len() >= 2 && b[0] == b'$' && (b.len() == 2 || b[2] == b'.') {
            match b[1] {
                b't' => map_thumb += 1,
                b'a' => map_arm += 1,
                _ => {}
            }
            return;
        }
        if matches!(st_type, 2 | 10 | 13) && st_value & 1 != 0 {
            thumb_funcs += 1;
        }
    };
    for sym in elf.syms.iter() {
        scan(
            &strtab_get(&elf.strtab, sym.st_name),
            sym.st_type(),
            sym.st_value,
        );
    }
    for sym in elf.dynsyms.iter() {
        scan(
            &strtab_get(&elf.dynstrtab, sym.st_name),
            sym.st_type(),
            sym.st_value,
        );
    }
    if map_thumb + map_arm > 0 {
        return map_thumb > 0;
    }
    thumb_funcs > 0
}

fn from_elf(elf: &goblin::elf::Elf<'_>, data: &[u8], extract: bool) -> BinFile {
    let info = BinInfo {
        format: if elf.is_64 {
            BinFormat::Elf64
        } else {
            BinFormat::Elf32
        },
        arch: Arch::from_elf_machine(elf.header.e_machine),
        bits: if elf.is_64 { 64 } else { 32 },
        endian: if elf.little_endian {
            Endian::Little
        } else {
            Endian::Big
        },
        entry: elf.header.e_entry,
        is_lib: elf.is_lib,
        thumb: elf_uses_thumb(elf),
        machine: elf.header.e_machine as u32,
        name: elf.soname.map(|s| s.to_string()),
    };
    let mut out = BinFile {
        info: Some(info),
        ..Default::default()
    };

    for sh in elf.section_headers.iter() {
        out.sections.push(Section {
            name: strtab_get(&elf.shdr_strtab, sh.sh_name),
            vaddr: sh.sh_addr,
            paddr: sh.sh_offset,
            size: sh.sh_size,
            vsize: sh.sh_size,
            perm: elf_perm(sh.sh_flags),
            flags: sh.sh_flags,
            is_segment: false,
            is_data: false,
        });
    }

    // Program-header segments, kept apart from the sections: the
    // reference lists them under "segments" (`rabin2 -SS`), not
    // under "sections", but its section vector for analysis
    // (`get_sections_vec`) is sections followed by these segments,
    // and the ARM thumb scan reads the executable LOAD segments
    // after the executable sections. Only PT_LOAD segments are
    // carried: the other program headers never carry R_PERM_X.
    // `size` is the file size, `vsize` the memory size.
    let mut load_idx = 0u32;
    for ph in elf.program_headers.iter() {
        if ph.p_type != 1 {
            continue;
        }
        let mut perm = Perm(0);
        if ph.p_flags & 4 != 0 {
            perm.0 |= Perm::R.0;
        }
        if ph.p_flags & 2 != 0 {
            perm.0 |= Perm::W.0;
        }
        if ph.p_flags & 1 != 0 {
            perm.0 |= Perm::X.0;
        }
        out.segments.push(Section {
            name: format!("LOAD{load_idx}"),
            vaddr: ph.p_vaddr,
            paddr: ph.p_offset,
            size: ph.p_filesz,
            vsize: ph.p_memsz,
            perm,
            flags: ph.p_flags as u64,
            is_segment: true,
            is_data: false,
        });
        load_idx += 1;
    }

    // Imported data objects resolve to the first relocation slot that
    // references them, when the slot already holds a value in the file.
    // A slot left zero is filled in at load time and keeps no address.
    let data_imports = data_import_addrs(elf, &out.sections, data);

    let push_sym = |sym: &Sym, tab: &Strtab<'_>, out: &mut BinFile| {
        let name = strtab_get(tab, sym.st_name);
        if name.is_empty() && sym.st_value == 0 {
            return;
        }
        out.symbols.push(Symbol {
            name,
            addr: sym.st_value,
            size: sym.st_size,
            kind: sym_kind(sym.st_type()),
            bind: sym_bind(sym.st_bind()),
            is_import: sym.is_import(),
        });
    };
    for (i, sym) in elf.dynsyms.iter().enumerate() {
        let before = out.symbols.len();
        push_sym(&sym, &elf.dynstrtab, &mut out);
        if out.symbols.len() == before {
            continue;
        }
        if sym.is_import()
            && sym.st_value == 0
            && sym.st_type() == 1
            && let Some(addr) = data_imports.get(&i)
        {
            out.symbols.last_mut().unwrap().addr = *addr;
        }
    }
    for sym in elf.syms.iter() {
        push_sym(&sym, &elf.strtab, &mut out);
    }
    // Keep table order (dynamic symbols first, then the static table):
    // the reference derives C++ classes from the symbol order, so the
    // first method of a class is the first in this order, not the
    // lowest address. Duplicates across the two tables are dropped,
    // keeping the first occurrence.
    let mut seen: std::collections::HashSet<(u64, String, SymbolKind)> =
        std::collections::HashSet::new();
    out.symbols
        .retain(|s| seen.insert((s.addr, s.name.clone(), s.kind)));

    for sym in elf.dynsyms.iter() {
        if sym.is_import() {
            out.imports.push(Import {
                name: strtab_get(&elf.dynstrtab, sym.st_name),
                lib: String::new(),
                addr: 0,
            });
        } else if sym.st_bind() != 0 && sym.st_value != 0 {
            out.exports.push(Export {
                name: strtab_get(&elf.dynstrtab, sym.st_name),
                addr: sym.st_value,
            });
        }
    }

    let dyn_names: Vec<String> = elf
        .dynsyms
        .iter()
        .map(|s| strtab_get(&elf.dynstrtab, s.st_name))
        .collect();
    // The light parse feeds the session view, which reads relocations
    // to map imported names to procedure-linkage-table stubs
    // (jump-slot) and to seed vtable-slot functions from RELATIVE
    // addends. A large file carries over a million relocations,
    // each cloning its symbol name, so the light parse keeps just
    // those two kinds; RELATIVE entries have no symbol to clone.
    // The full parse keeps them all.
    let (jump_slot, relative) = match elf.header.e_machine {
        183 => (Some(1026u32), Some(1027u32)),
        40 => (Some(22u32), Some(23u32)),
        62 | 3 => (Some(7u32), Some(8u32)),
        _ => (None, None),
    };
    // RELATIVE entries are kept only for `.data.rel.ro` slots
    // (the vtable-slot seeding reads those); keeping every
    // RELATIVE relocation of a large file cost ~50 MiB RSS.
    let rel_ro: Vec<(u64, u64)> = out
        .sections
        .iter()
        .filter(|s| s.name == ".data.rel.ro" || s.name == ".data.rel.ro.local")
        .map(|s| (s.vaddr, s.vaddr + s.size))
        .collect();
    let push_relocs = |rels: &goblin::elf::RelocSection<'_>, out: &mut BinFile| {
        for r in rels.iter() {
            if !extract && jump_slot.is_some() {
                let keep = Some(r.r_type) == jump_slot
                    || (Some(r.r_type) == relative
                        && rel_ro
                            .iter()
                            .any(|(lo, hi)| r.r_offset >= *lo && r.r_offset < *hi));
                if !keep {
                    continue;
                }
            }
            out.relocations.push(Reloc {
                addr: r.r_offset,
                kind: r.r_type,
                symbol: dyn_names.get(r.r_sym).cloned().filter(|n| !n.is_empty()),
                addend: r.r_addend,
            });
        }
    };
    push_relocs(&elf.dynrelas, &mut out);
    push_relocs(&elf.dynrels, &mut out);
    push_relocs(&elf.pltrelocs, &mut out);
    for (_, rels) in &elf.shdr_relocs {
        push_relocs(rels, &mut out);
    }

    if extract {
        let bits = out.info.as_ref().map(|i| i.bits).unwrap_or(64);
        let big_endian = out
            .info
            .as_ref()
            .map(|i| i.endian == Endian::Big)
            .unwrap_or(false);
        out.strings = extract_strings(data, &out.sections, 4, bits, big_endian);
    }
    elf_entries(elf, data, &mut out);
    out
}

/// Entry points for an ELF file, following the reference
/// `bin_elf.inc.c` `entries()`:
///
/// * the program entry: file offset of `e_entry` through the
///   sections, `hpaddr` 0x18 (the `e_entry` field offset in the ELF
///   header), `hvaddr` the virtual address of file offset 0x18,
///   `baddr` 0; on 32-bit ARM an odd entry address is realigned down
///   (Thumb bit) on both `vaddr` and `paddr`;
/// * the first `Java*_init` symbol, if any, as an init entry;
/// * constructors from `.fini_array` / `.init_array` /
///   `.preinit_array` (in section order; a zero or all-ones slot is
///   skipped, an unmappable target gets `paddr` 0);
/// * the same arrays read through `PT_DYNAMIC` (`DT_*_ARRAY` /
///   `DT_*_ARRAYSZ`), appended only when no entry of the same type
///   and `paddr` is already listed; a zero/all-ones slot or a
///   failed `v2p` stops that array's scan.
fn elf_entries(elf: &goblin::elf::Elf<'_>, data: &[u8], out: &mut BinFile) {
    let Some(info) = out.info.clone() else {
        return;
    };
    let mut entries: Vec<Entry> = Vec::new();
    let word = if info.bits == 64 { 8 } else { 4 };
    let read_word = |at: usize| -> Option<u64> {
        if at + word > data.len() {
            return None;
        }
        let b = &data[at..at + word];
        Some(if word == 8 {
            if info.endian == Endian::Big {
                u64::from_be_bytes(b.try_into().ok()?)
            } else {
                u64::from_le_bytes(b.try_into().ok()?)
            }
        } else if info.endian == Endian::Big {
            u32::from_be_bytes(b[..4].try_into().ok()?) as u64
        } else {
            u32::from_le_bytes(b[..4].try_into().ok()?) as u64
        })
    };

    // Program entry, following the reference's `Elf_(get_entry_offset)`:
    // when `e_entry` is set, its file offset through the sections;
    // when it is 0 (a shared library with no entry point), the file
    // offset of the `.text` section; when neither exists there is no
    // program entry at all. The virtual address is the file offset
    // resolved back through the program headers (`Elf_(p2v)`), except
    // in the unbacked case — `e_entry` set but unmappable, inside a
    // PT_LOAD — where the reference keeps `e_entry` as the virtual
    // address and `paddr` as `UT64_MAX`.
    let e_entry = info.entry;
    let program: Option<(u64, u64)> = if e_entry != 0 {
        match v2p(&out.sections, e_entry) {
            Some(p) => Some((e_entry, p)),
            None => {
                let in_load = elf.program_headers.iter().any(|ph| {
                    ph.p_type == 1
                        && e_entry >= ph.p_vaddr
                        && e_entry < ph.p_vaddr.saturating_add(ph.p_memsz)
                });
                // Unbacked: keep `e_entry` as the virtual address
                // with `paddr` unset; otherwise no program entry.
                if in_load {
                    Some((e_entry, u64::MAX))
                } else {
                    None
                }
            }
        }
    } else {
        // A shared library with no entry point: the `.text`
        // section's file offset is the entry.
        out.sections
            .iter()
            .find(|s| s.name == ".text")
            .map(|text| (text.vaddr, text.paddr))
    };
    let mut program = program.map(|(mut vaddr, mut paddr)| {
        if info.arch == Arch::Arm && info.bits != 64 {
            if vaddr & 1 != 0 {
                vaddr -= 1;
            }
            if paddr != u64::MAX && paddr & 1 != 0 {
                paddr -= 1;
            }
        }
        (vaddr, paddr)
    });
    // The virtual address of file offset 0x18 (the `e_entry` field)
    // comes from the program headers, like the reference's
    // `Elf_(p2v)`: offset 0x18 sits in the ELF header, which no
    // section covers, so the section table cannot resolve it.
    let hvaddr = elf.program_headers.iter().find_map(|ph| {
        if ph.p_type != 1 {
            return None;
        }
        if 0x18 >= ph.p_offset && 0x18 < ph.p_offset.saturating_add(ph.p_filesz) {
            Some(ph.p_vaddr.saturating_add(0x18 - ph.p_offset))
        } else {
            None
        }
    });
    // The base address is the first PT_LOAD segment's vaddr (0 for
    // the usual ET_DYN libraries, the image base for ET_EXEC files
    // like the CGC fixture); the reference reports it as `baddr`.
    let baddr = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == 1)
        .map(|ph| ph.p_vaddr)
        .unwrap_or(0);
    if let Some((vaddr, paddr)) = program.take() {
        entries.push(Entry {
            paddr,
            vaddr,
            hpaddr: 0x18,
            hvaddr,
            baddr,
            kind: EntryKind::Program,
        });
    }

    // First Java*_init symbol.
    if let Some(sym) = out
        .symbols
        .iter()
        .find(|s| s.name.starts_with("Java") && s.name.ends_with("_init"))
    {
        entries.push(Entry {
            paddr: v2p(&out.sections, sym.addr).unwrap_or(sym.addr),
            vaddr: sym.addr,
            hpaddr: u64::MAX,
            hvaddr: None,
            baddr,
            kind: EntryKind::Init,
        });
    }

    let push_array = |entries: &mut Vec<Entry>,
                      at: u64,
                      size: u64,
                      kind: EntryKind,
                      sections: &[Section],
                      stop_on_bad: bool| {
        let mut off = at;
        let end = at.saturating_add(size);
        while off < end {
            let Some(slot) = read_word(off as usize) else {
                break;
            };
            let all_ones = if word == 8 { u64::MAX } else { 0xffff_ffff };
            if slot == 0 || slot == all_ones {
                if stop_on_bad {
                    break;
                }
                off += word as u64;
                continue;
            }
            let Some(p) = v2p(sections, slot) else {
                if stop_on_bad {
                    break;
                }
                off += word as u64;
                continue;
            };
            entries.push(Entry {
                paddr: p,
                vaddr: slot,
                hpaddr: off,
                hvaddr: sections.iter().find_map(|s| {
                    if off >= s.paddr && off < s.paddr.saturating_add(s.size) {
                        Some(s.vaddr.saturating_add(off - s.paddr))
                    } else {
                        None
                    }
                }),
                baddr,
                kind,
            });
            off += word as u64;
        }
    };

    // Constructors from the section table, in section order.
    for sec in out.sections.clone() {
        let kind = match sec.name.as_str() {
            ".fini_array" => EntryKind::Fini,
            ".init_array" => EntryKind::Init,
            ".preinit_array" => EntryKind::Preinit,
            _ => continue,
        };
        // Unmappable targets get paddr 0 (the reference's
        // `newEntry`); that case is handled by a dedicated scan
        // below rather than `push_array`.
        let mut off = sec.paddr;
        let end = sec.paddr.saturating_add(sec.size);
        while off + word as u64 <= end {
            let Some(slot) = read_word(off as usize) else {
                break;
            };
            let all_ones = if word == 8 { u64::MAX } else { 0xffff_ffff };
            if slot != 0 && slot != all_ones {
                let hpaddr = off;
                let hvaddr = out.sections.iter().find_map(|s| {
                    if off >= s.paddr && off < s.paddr.saturating_add(s.size) {
                        Some(s.vaddr.saturating_add(off - s.paddr))
                    } else {
                        None
                    }
                });
                entries.push(Entry {
                    paddr: v2p(&out.sections, slot).unwrap_or(0),
                    vaddr: slot,
                    hpaddr,
                    hvaddr,
                    baddr,
                    kind,
                });
            }
            off += word as u64;
        }
    }

    // The same arrays through PT_DYNAMIC, deduped against the
    // section scan by (type, paddr), like the reference.
    let mut dyn_arrays: Vec<(u64, u64, EntryKind)> = Vec::new();
    let mut preinit = (u64::MAX, u64::MAX);
    let mut init = (u64::MAX, u64::MAX);
    let mut fini = (u64::MAX, u64::MAX);
    for ph in &elf.program_headers {
        if ph.p_type != 2 {
            continue;
        }
        let dyn_size = if info.bits == 64 { 16 } else { 8 };
        let mut at = ph.p_offset as usize;
        let end = at.saturating_add(ph.p_filesz as usize).min(data.len());
        while at + dyn_size <= end {
            let tag = read_word(at).unwrap_or(u64::MAX);
            let val = read_word(at + word).unwrap_or(0);
            if tag == 0 {
                break;
            }
            match tag {
                16 => preinit.0 = val,
                17 => preinit.1 = val,
                25 => init.0 = val,
                27 => init.1 = val,
                26 => fini.0 = val,
                28 => fini.1 = val,
                _ => {}
            }
            at += dyn_size;
        }
    }
    if preinit.0 != u64::MAX && preinit.1 != u64::MAX {
        dyn_arrays.push((preinit.0, preinit.1, EntryKind::Preinit));
    }
    if init.0 != u64::MAX && init.1 != u64::MAX {
        dyn_arrays.push((init.0, init.1, EntryKind::Init));
    }
    if fini.0 != u64::MAX && fini.1 != u64::MAX {
        dyn_arrays.push((fini.0, fini.1, EntryKind::Fini));
    }
    for (addr, size, kind) in dyn_arrays {
        let Some(from) = v2p(&out.sections, addr) else {
            continue;
        };
        let before = entries.len();
        push_array(&mut entries, from, size, kind, &out.sections, true);
        // Drop DT entries already listed by the section scan.
        let mut kept: Vec<Entry> = entries[..before].to_vec();
        for e in entries[before..].iter() {
            if !kept.iter().any(|k| k.kind == e.kind && k.paddr == e.paddr) {
                kept.push(*e);
            }
        }
        entries = kept;
    }

    out.entries = entries;
}

fn pe_perm(characteristics: u32) -> Perm {
    let mut p = Perm(0);
    if characteristics & 0x4000_0000 != 0 {
        p.0 |= Perm::R.0;
    }
    if characteristics & 0x8000_0000 != 0 {
        p.0 |= Perm::W.0;
    }
    if characteristics & 0x2000_0000 != 0 {
        p.0 |= Perm::X.0;
    }
    if p.0 == 0 {
        p = Perm::R;
    }
    p
}

/// TE (Terse Executable) image, a stripped PE/COFF used by UEFI. Faithful
/// port of libr/bin/format/te/te.c and libr/bin/p/bin_te.c, including its
/// quirks:
///
/// * the entry point and every section address are rebased by
///   `StrippedSize - sizeof(TE header)` (40 bytes) when the address is at
///   least that delta, and left unchanged otherwise (`te_rebase`);
/// * an entry point that rebases to 0 falls back to the image base;
/// * the entry's file offset is looked up against the section table's
///   *raw* virtual addresses, so it is usually 0 (the rebased entry rarely
///   falls inside a raw range) — BinFile has no entry-paddr field, so this
///   is only documented, not stored;
/// * `r_bin_te_get_bits` always returns 32, and the info always reports
///   big-endian, even though the file itself is little-endian;
/// * the machine-to-arch mapping defaults to x86, so even AMD64 reports
///   "x86" (see `Arch::from_te_machine`);
/// * the reference finds no strings in a TE file (`rabin2 -z` is empty on
///   TE fixtures, 2026-12-03), so no string extraction is done here.
fn from_te(data: &[u8]) -> Result<BinFile> {
    /// Size of the TE header (`TE_image_file_header`, te_specs.h).
    const TE_HEADER_SIZE: usize = 40;
    /// Size of one TE section-table entry (`TE_image_section_header`).
    const TE_SECTION_SIZE: usize = 40;

    let rd_u16 = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]);
    let rd_u32 =
        |off: usize| u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let rd_u64 = |off: usize| {
        u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ])
    };

    if data.len() < TE_HEADER_SIZE {
        return Err(Error::Truncated {
            expected: TE_HEADER_SIZE,
            got: data.len(),
        });
    }
    let machine = rd_u16(2);
    let nsections = data[4] as usize;
    let stripped_size = rd_u16(6) as u64;
    let entry_point = rd_u32(8) as u64;
    let image_base = rd_u64(16);
    let table_end = TE_HEADER_SIZE + nsections * TE_SECTION_SIZE;
    if data.len() < table_end {
        return Err(Error::Truncated {
            expected: table_end,
            got: data.len(),
        });
    }
    // r_bin_te_get_stripped_delta: 0 when StrippedSize < header size.
    let delta = stripped_size.saturating_sub(TE_HEADER_SIZE as u64);
    let rebase = |addr: u64| if addr >= delta { addr - delta } else { addr };

    let mut entry = rebase(entry_point);
    if entry == 0 {
        entry = image_base;
    }

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Te,
            arch: Arch::from_te_machine(machine),
            bits: 32,
            endian: Endian::Big,
            entry,
            is_lib: false,
            thumb: false,
            machine: machine as u32,
            name: None,
        }),
        ..Default::default()
    };

    for i in 0..nsections {
        let off = TE_HEADER_SIZE + i * TE_SECTION_SIZE;
        let name = cstr_name(&data[off..off + 8]);
        let vsize = rd_u32(off + 8) as u64;
        let vaddr = rd_u32(off + 12) as u64;
        let size = rd_u32(off + 16) as u64;
        let paddr = rd_u32(off + 20) as u64;
        let characteristics = rd_u32(off + 36);
        out.sections.push(Section {
            name,
            vaddr: rebase(vaddr),
            paddr: rebase(paddr),
            size,
            vsize,
            perm: pe_perm(characteristics),
            flags: characteristics as u64,
            is_segment: false,
            is_data: false,
        });
    }
    // The reference's base address is the TE image base.
    out.entries = vec![Entry {
        paddr: v2p(&out.sections, entry).unwrap_or(entry),
        vaddr: entry,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: image_base,
        kind: EntryKind::Program,
    }];
    Ok(out)
}

/// Nintendo NES ROM (iNES format). Faithful port of
/// libr/bin/p/bin_nes.c and libr/bin/format/nes/nes_specs.h:
///
/// * the entry point is the ROM start address (0x8000);
/// * sections are the PRG ROM and, for a 16 KiB PRG ROM, its mirror at
///   0xC000 (the reference mirrors whenever `0x8000 + rom_size <= 0xC000`);
/// * symbols are the 22 fixed vector/register names with `paddr == vaddr`;
/// * the CPU is 2a03 (NTSC) or 2a07 (PAL), but `BinInfo` has no cpu field,
///   so that is not stored;
/// * the reference finds no strings in a NES file (`rabin2 -z` is empty on
///   NES fixtures, 2026-12-03), so no string extraction is done here;
/// * the memory map (`mem`: RAM, PPU regs, APU, SRAM) has no counterpart
///   in `BinFile` and is not represented.
fn from_nes(data: &[u8]) -> Result<BinFile> {
    /// Size of the iNES header.
    const INES_HDR_SIZE: usize = 16;
    /// Size of one PRG-ROM page.
    const PRG_PAGE_SIZE: u64 = 0x4000;
    /// CPU address where the PRG ROM is mapped.
    const ROM_START_ADDRESS: u64 = 0x8000;
    /// Size of the CPU window the PRG ROM is mapped into.
    const ROM_SIZE: u64 = 0x8000;
    /// CPU address of the PRG ROM mirror.
    const ROM_MIRROR_ADDRESS: u64 = 0xC000;

    /// Fixed vector/register symbols from `symbols_vec`, as
    /// (name, address, size).
    const NES_SYMBOLS: &[(&str, u64, u64)] = &[
        ("NMI_VECTOR_START_ADDRESS", 0xFFFA, 2),
        ("RESET_VECTOR_START_ADDRESS", 0xFFFC, 2),
        ("IRQ_VECTOR_START_ADDRESS", 0xFFFE, 2),
        ("PPU_CTRL_REG1", 0x2000, 1),
        ("PPU_CTRL_REG2", 0x2001, 1),
        ("PPU_STATUS", 0x2002, 1),
        ("PPU_SPR_ADDR", 0x2003, 1),
        ("PPU_SPR_DATA", 0x2004, 1),
        ("PPU_SCROLL_REG", 0x2005, 1),
        ("PPU_ADDRESS", 0x2006, 1),
        ("PPU_DATA", 0x2007, 1),
        ("SND_REGISTER", 0x4000, 0x15),
        ("SND_SQUARE1_REG", 0x4000, 4),
        ("SND_SQUARE2_REG", 0x4004, 4),
        ("SND_TRIANGLE_REG", 0x4008, 4),
        ("SND_NOISE_REG", 0x400C, 2),
        ("SND_DELTA_REG", 0x4010, 4),
        ("SND_MASTERCTRL_REG", 0x4015, 5),
        ("SPR_DMA", 0x4014, 2),
        ("JOYPAD_PORT", 0x4016, 1),
        ("JOYPAD_PORT1", 0x4016, 1),
        ("JOYPAD_PORT2", 0x4017, 1),
    ];

    if data.len() < INES_HDR_SIZE {
        return Err(Error::Truncated {
            expected: INES_HDR_SIZE,
            got: data.len(),
        });
    }
    let rom_size = data[4] as u64 * PRG_PAGE_SIZE;

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Nes,
            arch: Arch::M6502,
            bits: 8,
            endian: Endian::Little,
            entry: ROM_START_ADDRESS,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    out.sections.push(Section {
        name: "ROM".to_string(),
        vaddr: ROM_START_ADDRESS,
        paddr: INES_HDR_SIZE as u64,
        size: rom_size,
        vsize: ROM_SIZE,
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    if ROM_START_ADDRESS + rom_size <= ROM_MIRROR_ADDRESS {
        out.sections.push(Section {
            name: "ROM_MIRROR".to_string(),
            vaddr: ROM_MIRROR_ADDRESS,
            paddr: INES_HDR_SIZE as u64,
            size: rom_size,
            vsize: ROM_SIZE,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }

    for (name, addr, size) in NES_SYMBOLS {
        out.symbols.push(Symbol {
            name: name.to_string(),
            addr: *addr,
            size: *size,
            kind: SymbolKind::Unknown,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    Ok(out)
}

/// True when `data` is a PDP-11 a.out (`libr/bin/p/bin_pdp11.c`):
/// a 16-bit little-endian magic of octal 0407, file size in
/// [32, 0x1ffff), and the must-be-zero word at offset 14 at most 8.
/// (The reference `check` also `eprintf`s the header fields
/// — "TS/DS/EP/BS/SY/RL" lines on stderr — which this parser does
/// not reproduce: it is a debug print inside `check`, not output.)
fn is_pdp11(data: &[u8]) -> bool {
    if data.len() < 32 || data.len() >= 0x1ffff {
        return false;
    }
    if rd16le0(data, 0) != 0o407 {
        return false;
    }
    rd16le0(data, 14) <= 8
}

/// True when `data` is an IBM s390 load module
/// (`libr/bin/p/bin_s390.c`): at least 8 bytes, first 6 bytes
/// `20 00 00 00 01 00`, and the file longer than 8 + the BE16 CESD
/// count at offset 6.
fn is_s390(data: &[u8]) -> bool {
    if data.len() < 8 || data[..6] != [0x20, 0x00, 0x00, 0x00, 0x01, 0x00] {
        return false;
    }
    data.len() > 8 + rd16be0(data, 6) as usize
}

/// True when `data` is an IBM AIX XCOFF64 file
/// (`libr/bin/p/bin_xcoff64.c`): at least a 24-byte header and a
/// big-endian magic of 0x1e7 (U803TOC), 0x1ef (U803XTOC) or 0x1f7
/// (U64). The reference `check` reads 24 bytes and calls
/// `r_xcoff64_supported_arch` on the first two.
fn is_xcoff64(data: &[u8]) -> bool {
    data.len() >= 24 && matches!(rd16be0(data, 0), 0x1e7 | 0x1ef | 0x1f7)
}

/// PDP-11 a.out (`libr/bin/p/bin_pdp11.c`): two sections both named
/// `text` in the plugin (the reference's section filter renames the
/// second to `text_1`, as here); a single entry at 0x10; info is
/// arch "pdp11", 16 bits, little-endian.
///
/// Known divergence: the reference `size` callback returns
/// `UT16_MAX` (65535) whatever the file size, so its `rabin2 -I`
/// reports binsz 65535; ours reports the real file size (the
/// workspace has no per-format size override).
fn from_pdp11(data: &[u8]) -> BinFile {
    let size = data.len() as u64;
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Pdp11,
            arch: Arch::Pdp11,
            bits: 16,
            endian: Endian::Little,
            entry: 0x10,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections: vec![
            Section {
                name: "text".to_string(),
                vaddr: 0,
                paddr: 0,
                size: 16,
                vsize: 16,
                perm: Perm::R,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "text_1".to_string(),
                vaddr: 16,
                paddr: 16,
                size,
                vsize: size,
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
        ],
        entries: vec![Entry {
            paddr: 0x10,
            vaddr: 0x10,
            hpaddr: u64::MAX,
            hvaddr: None,
            // The plugin's baddr callback returns BADDR (0).
            baddr: 0,
            kind: EntryKind::Program,
        }],
        ..Default::default()
    }
}

/// The reference BIOS detection from libr/bin/p/bin_bios.c `check`:
/// larger than 64 KiB, first byte neither 0xcf (IRET) nor 0x7f (ELF),
/// not starting with "dex" or "MZ", and a jump opcode (0xea far jmp or
/// 0xe9 near jmp) at the reset vector, `size - 0x10000 + 0xfff0`.
fn is_bios(data: &[u8]) -> bool {
    if data.len() <= 0xffff {
        return false;
    }
    let b0 = data[0];
    if b0 == 0xcf || b0 == 0x7f {
        return false;
    }
    if data.starts_with(b"dex") || data.starts_with(b"MZ") {
        return false;
    }
    let ep = data.len() - 0x10000 + 0xfff0;
    matches!(data[ep], 0xea | 0xe9)
}

/// Real mode Intel BIOS image. Faithful port of libr/bin/p/bin_bios.c:
///
/// * one `bootblk` section covering the last 64 KiB of the file, mapped
///   at 0xf0000, plus an `_e000` section for the preceding 64 KiB when
///   the image is at least 128 KiB;
/// * the entry point is the reset vector, 0xffff0, at file offset 0;
/// * the reference reports no strings (`strings` returns NULL), so no
///   string extraction is done here.
fn from_bios(data: &[u8]) -> BinFile {
    let size = data.len() as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Bios,
            arch: Arch::X86,
            bits: 16,
            endian: Endian::Little,
            entry: 0xffff0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    out.sections.push(Section {
        name: "bootblk".to_string(),
        vaddr: 0xf0000,
        paddr: size - 0x10000,
        size: 0x10000,
        vsize: 0x10000,
        perm: Perm::RWX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    if size >= 0x20000 {
        out.sections.push(Section {
            name: "_e000".to_string(),
            vaddr: 0xe0000,
            paddr: size - 2 * 0x10000,
            size: 0x10000,
            vsize: 0x10000,
            perm: Perm::RWX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    out
}

/// DOOM WAD file. Faithful port of libr/bin/p/bin_wad.c:
///
/// * the header is a 12-byte little-endian triple: magic, lump count,
///   directory offset. When the file is shorter than 12 bytes the
///   reference still loads it with a zeroed header, so no error is
///   returned here either;
/// * symbols are the lumps: name (up to 8 bytes), file offset as both
///   paddr and vaddr, and size. A directory that runs past the end of
///   the file yields no symbols instead of an error;
/// * there are no sections and no entry point. Unlike TE/NES/BIOS, the
///   reference *does* find strings in a WAD (whole-file scan), so string
///   extraction is left on;
/// * the header-fields view (`wad_fields`) has no counterpart in
///   `BinFile` and is not represented.
fn from_wad(data: &[u8], extract: bool) -> BinFile {
    /// Size of one lump directory entry (filepos, size, name[8]).
    const WAD_DIR_ENTRY_SIZE: usize = 16;

    let (numlumps, diroff) = if data.len() >= 12 {
        let rd_u32 = |off: usize| {
            u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
        };
        (rd_u32(4) as u64, rd_u32(8) as u64)
    } else {
        (0, 0)
    };

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Wad,
            arch: Arch::Any,
            bits: 32,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    let bsize = data.len() as u64;
    if diroff < bsize && numlumps <= (bsize - diroff) / WAD_DIR_ENTRY_SIZE as u64 {
        for i in 0..numlumps {
            let off = (diroff + i * WAD_DIR_ENTRY_SIZE as u64) as usize;
            let rd_u32 =
                |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
            let filepos = rd_u32(off) as u64;
            let size = rd_u32(off + 4) as u64;
            let name = cstr_name(&data[off + 8..off + 16]);
            out.symbols.push(Symbol {
                name,
                addr: filepos,
                size,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
        }
    }

    if extract {
        out.strings = extract_strings(data, &out.sections, 4, 32, false);
    }
    out
}

// ---------------------------------------------------------------------------
// DOS MZ executables
// ---------------------------------------------------------------------------
//
// Port of `libr/bin/p/bin_mz.c` + `libr/bin/format/mz/mz.c` (reference 6.2.7).
// Sections are the segment-derived `seg_XXX` entries plus `.mzhdr`/`.text`;
// `rabin2 -S` prints those, `rabin2 -SS` prints the `seg_XXX` ones only
// (they have `is_segment = true`).
//
// Reference quirks reproduced here:
// * the stack segment is added unconditionally after the reloc-derived
//   segments, with no deduplication against them, so a fixture whose
//   stack segment coincides with a reloc-derived one yields two
//   segments with the same vaddr (the second one empty);
// * entry is the linear address `(cs << 4) + ip` masked to 20 bits, or 0
//   when that address is outside the loaded module;
// * relocations are listed only when their linear address is inside the
//   loaded module.

/// The 28-byte DOS MZ header (all fields little-endian). `sp` is
/// parsed for completeness but never used by the loader.
#[allow(dead_code)]
struct MzHeader {
    bytes_in_last_block: u16,
    blocks_in_file: u16,
    num_relocs: u16,
    header_paragraphs: u16,
    ss: u16,
    sp: u16,
    ip: u16,
    cs: u16,
    reloc_table_offset: u16,
}

impl MzHeader {
    fn parse(data: &[u8]) -> MzHeader {
        let rd = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]);
        MzHeader {
            bytes_in_last_block: rd(0x02),
            blocks_in_file: rd(0x04),
            num_relocs: rd(0x06),
            header_paragraphs: rd(0x08),
            ss: rd(0x0e),
            sp: rd(0x10),
            ip: rd(0x14),
            cs: rd(0x16),
            reloc_table_offset: rd(0x18),
        }
    }
}

/// Reference `r_bin_mz_knownHeaderBuffer`: true when the header at
/// `offset` is a PE header (with the 0x0b01 signature at +0x18) or an
/// NE/LE/LX/PL header.
fn mz_known_header(data: &[u8], offset: usize) -> bool {
    if offset + 2 > data.len() {
        return false;
    }
    let h = &data[offset..offset + 2];
    if h == b"PE" {
        offset + 0x20 < data.len() && &data[offset + 0x18..offset + 0x1a] == b"\x0b\x01"
    } else {
        matches!(h, b"NE" | b"LE" | b"LX" | b"PL")
    }
}

/// Reference `r_bin_mz_checkEntrypointBuffer`: the header-paragraph
/// count must be at least 1 and the computed entry must lie inside
/// the file (and not point at a PE header).
fn mz_check_entrypoint(data: &[u8]) -> bool {
    let rd = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]);
    let v = rd(0x08);
    if (v as i16) < 1 {
        return false;
    }
    let cs = rd(0x16) as u32;
    let ip = rd(0x14) as u32;
    let pa = ((((v as u32) + cs) << 4) + ip) & 0xffff;
    if pa < 0x20 || pa + 1 >= data.len() as u32 {
        return false;
    }
    if data.len() > 0x3c {
        // Short reads are zero-padded, like `r_buf_read_le32_at`.
        let mut pe_bytes = [0u8; 4];
        let avail = data.len().saturating_sub(0x3c).min(4);
        pe_bytes[..avail].copy_from_slice(&data[0x3c..0x3c + avail]);
        let pe = u32::from_le_bytes(pe_bytes);
        if (pe as usize) + 2 < data.len()
            && data.len() > 0x104
            && &data[pe as usize..pe as usize + 2] == b"PE"
        {
            return false;
        }
    }
    true
}

/// Reference `r_bin_mz_check_buffer`.
fn is_mz(data: &[u8]) -> bool {
    if data.len() < 0x1c || &data[0..2] != b"MZ" {
        return false;
    }
    if data.len() > 0x3d {
        // Short reads are zero-padded, like `r_buf_read_le32_at`.
        let mut off_bytes = [0u8; 4];
        let avail = data.len().saturating_sub(0x3c).min(4);
        off_bytes[..avail].copy_from_slice(&data[0x3c..0x3c + avail]);
        let off = u32::from_le_bytes(off_bytes) as usize;
        if data.len() > off + 2 && mz_known_header(data, off) {
            return false;
        }
    }
    mz_check_entrypoint(data)
}

fn from_mz(data: &[u8]) -> Result<BinFile> {
    let h = MzHeader::parse(data);
    if h.blocks_in_file < 1 {
        return Err(Error::Unsupported(
            "MZ file with zero blocks in file".to_string(),
        ));
    }
    let dos_file_size = if h.bytes_in_last_block == 0 {
        (h.blocks_in_file as u64) << 9
    } else {
        (((h.blocks_in_file - 1) as u64) << 9) + h.bytes_in_last_block as u64
    };
    let dos_file_size = dos_file_size.min(data.len() as u64);
    let header_bytes = (h.header_paragraphs as u64) << 4;
    let load_module_size = if dos_file_size < header_bytes {
        dos_file_size
    } else {
        dos_file_size - header_bytes
    };
    let reloc_size = h.num_relocs as usize * 4;
    if h.reloc_table_offset as usize + reloc_size > data.len() {
        return Err(Error::Truncated {
            expected: h.reloc_table_offset as usize + reloc_size,
            got: data.len(),
        });
    }
    let rd = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]);

    // Relocation entries (offset, segment) pairs.
    let mut reloc_pairs: Vec<(u16, u16)> = Vec::new();
    for i in 0..h.num_relocs as usize {
        let off = h.reloc_table_offset as usize + i * 4;
        reloc_pairs.push((rd(off), rd(off + 2)));
    }

    // Entry point: linear address masked to 20 bits, file offset is the
    // linear address plus the header size.
    let la = (((h.cs as u64) << 4) + h.ip as u64) & 0xfffff;
    let entry = if la >= load_module_size { 0 } else { la };
    let la_to_pa = |la: u64| la + header_bytes;

    // Segments: segment 0, then one per relocation target that points
    // at a word inside the module (deduplicated), then the stack
    // segment — added unconditionally, see the module doc comment.
    let mut segs: Vec<u64> = vec![0];
    for &(r_off, r_seg) in &reloc_pairs {
        let laddr = ((r_seg as u64) << 4) + r_off as u64;
        if laddr + 2 >= load_module_size {
            continue;
        }
        let paddr = la_to_pa(laddr);
        if (data.len() as u64) < paddr + 2 {
            continue;
        }
        let section_laddr = (rd(paddr as usize) as u64) << 4;
        if section_laddr > load_module_size || segs.contains(&section_laddr) {
            continue;
        }
        segs.push(section_laddr);
    }
    if ((h.ss as u64) << 4) < load_module_size {
        segs.push((h.ss as u64) << 4);
    }
    segs.sort();

    // Build the segment sections; each section's size is the gap to
    // the next segment (the last one runs to the end of the module).
    let mut sections: Vec<Section> = Vec::new();
    for (i, &vaddr) in segs.iter().enumerate() {
        if i > 0 {
            let prev = &mut sections[i - 1];
            prev.size = vaddr - prev.vaddr;
            prev.vsize = prev.size;
        }
        sections.push(Section {
            name: format!("seg_{i:03}"),
            vaddr,
            paddr: la_to_pa(vaddr),
            size: 0,
            vsize: 0,
            perm: Perm::RWX,
            flags: 0,
            is_segment: true,
            is_data: false,
        });
    }
    if let Some(last) = sections.last_mut() {
        last.size = load_module_size - last.vaddr;
        last.vsize = last.size;
    }

    // `.mzhdr` (the DOS header itself) and `.text` (the whole file
    // body) are plain sections, not segments.
    let text_vsize = (h.blocks_in_file as u64) * 512 + h.bytes_in_last_block as u64;
    sections.push(Section {
        name: ".mzhdr".to_string(),
        vaddr: 0,
        paddr: 0,
        size: header_bytes,
        vsize: 0,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    sections.push(Section {
        name: ".text".to_string(),
        vaddr: 0,
        paddr: header_bytes,
        size: text_vsize.min((data.len() as u64).saturating_sub(header_bytes)),
        vsize: text_vsize,
        perm: Perm::RWX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });

    let mut relocs = Vec::new();
    for &(r_off, r_seg) in &reloc_pairs {
        let vaddr = ((r_seg as u64) << 4) + r_off as u64;
        if vaddr < load_module_size {
            relocs.push(Reloc {
                addr: vaddr,
                kind: 16,
                symbol: None,
                addend: None,
            });
        }
    }

    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Mz,
            arch: Arch::X86,
            bits: 16,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        relocations: relocs,
        // The reference's entry is the linear address with the
        // header size added for the file offset; it reports no
        // base address.
        entries: vec![Entry {
            paddr: la_to_pa(la),
            vaddr: entry,
            hpaddr: u64::MAX,
            hvaddr: None,
            baddr: u64::MAX,
            kind: EntryKind::Program,
        }],
        ..Default::default()
    })
}

// ---------------------------------------------------------------------------
// New Executable (NE) files
// ---------------------------------------------------------------------------
//
// Port of `libr/bin/p/bin_ne.c` + `libr/bin/format/ne/ne.c` (reference
// 6.2.7). NE files start with an MZ stub whose e_lfanew points at an
// "NE" header. All sections are segments (`is_segment = true`), so
// `rabin2 -S` shows nothing and `rabin2 -SS` shows them.
//
// Reference quirks reproduced here:
// * the NE header is a 64-byte packed structure read with
//   `r_buf_fread` format `"4c2si4c4si8si3s2c3s2c"`; the 4th byte of
//   the second `4c` group is struct padding before InitHeapSize;
// * `FileAlnSzShftCnt` is clamped to 15; the sector alignment is
//   `1 << shift`;
// * entry bundles: a fixed bundle's last entry is dropped when its
//   delta ends exactly at the table length (`off + 2 >= length`);
//   a skip bundle (type 0) consumes only its header bytes;
// * a resident/non-resident name whose entry ordinal has no entry
//   yields a symbol at address `u64::MAX`, and entry points with no
//   name become `entryN` filler symbols;
// * relocation fixup chains are followed with a visited set: a zero
//   word at the patch site creates a second reloc at the segment
//   start;
// * the reference loader stores only `paddr` for a segment; its
//   listings nevertheless show that address as the virtual address,
//   so this port stores `vaddr = paddr` for NE sections.

/// NE segment flags (from `ne_specs.h`).
const NE_SEG_IS_DATA: u16 = 0x0001;
const NE_SEG_IS_RX: u16 = 0x1100;
const NE_SEG_IS_MOVEABLE: u16 = 0x0010;
const NE_SEG_RELOCINFO: u16 = 0x0100;

/// NE relocation flags (from `ne.h`).
const NE_RELOC_IMPORTORD: u8 = 0x01;
const NE_RELOC_IMPORTNAME: u8 = 0x02;
const NE_RELOC_OSFIXUP: u8 = 0x04;
const NE_RELOC_ADDITIVE: u8 = 0x08;

/// One entry of the NE segment table (8 bytes).
struct NeSegmentEntry {
    offset: u16,
    length: u16,
    flags: u16,
    min_alloc: u16,
}

/// The 64-byte NE header (packed file layout, not the C struct layout).
/// Fields the loader parses but never uses are kept for completeness.
#[allow(dead_code)]
struct NeHeader {
    entry_table_offset: u16,
    entry_table_length: u16,
    prog_flags: u8,
    appl_flags: u8,
    auto_data_seg: u8,
    ip_entry_point: u16,
    cs_entry_point: u16,
    seg_count: u16,
    mod_refs: u16,
    nonres_names_tab_size: u16,
    seg_table_offset: u16,
    res_table_offset: u16,
    resid_nam_table: u16,
    mod_ref_table: u16,
    import_name_table: u16,
    off_start_non_res_tab: u32,
    file_aln_sz_shft_cnt: u16,
    targ_os: u8,
}

impl NeHeader {
    fn parse(data: &[u8], offset: usize) -> NeHeader {
        let rd = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
        let rd32 = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        NeHeader {
            entry_table_offset: rd(offset + 4),
            entry_table_length: rd(offset + 6),
            prog_flags: data[offset + 12],
            appl_flags: data[offset + 13],
            auto_data_seg: data[offset + 14],
            ip_entry_point: rd(offset + 20),
            cs_entry_point: rd(offset + 22),
            seg_count: rd(offset + 28),
            mod_refs: rd(offset + 30),
            nonres_names_tab_size: rd(offset + 32),
            seg_table_offset: rd(offset + 34),
            res_table_offset: rd(offset + 36),
            resid_nam_table: rd(offset + 38),
            mod_ref_table: rd(offset + 40),
            import_name_table: rd(offset + 42),
            off_start_non_res_tab: rd32(offset + 44),
            file_aln_sz_shft_cnt: rd(offset + 50),
            targ_os: data[offset + 54],
        }
    }
}

/// Reference `r_bin_ne_get_header_offset`: the NE header offset is the
/// u32 at 0x3c, with a u16 fallback for legacy files.
fn ne_header_offset(data: &[u8]) -> Option<usize> {
    fn at(data: &[u8], off: usize) -> bool {
        data.len() >= 0x40
            && off <= data.len()
            && data.len() - off > 26
            && &data[off..off + 2] == b"NE"
    }
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let candidate = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if at(data, candidate) {
        return Some(candidate);
    }
    let legacy = candidate & 0xffff;
    if legacy != candidate && at(data, legacy) {
        return Some(legacy);
    }
    None
}

/// Reference `r_bin_ne_check_buffer`.
fn is_ne(data: &[u8]) -> bool {
    ne_header_offset(data).is_some()
}

/// Reference `__translate_perms` (from `ne.c`).
fn ne_perm(flags: u16) -> Perm {
    let mut perm = Perm(0);
    if flags & NE_SEG_IS_RX != 0 {
        perm = if flags & NE_SEG_IS_DATA != 0 {
            Perm::R
        } else {
            Perm::X
        };
    }
    if perm.0 == 0 {
        perm = Perm::RWX;
    }
    perm
}

/// Read a length-prefixed (Pascal) string at `offset`, bounded by
/// `end`; returns `None` when the size byte is zero or runs past the
/// end. Reference `pascalstr_at`.
fn ne_pascal_str(data: &[u8], offset: u64, end: u64) -> Option<String> {
    if offset >= end {
        return None;
    }
    let size = data[offset as usize] as u64;
    if size == 0 || size > end - offset - 1 {
        return None;
    }
    let s = &data[offset as usize + 1..(offset + 1 + size) as usize];
    Some(String::from_utf8_lossy(s).into_owned())
}

/// Entry-table access with the reference's zero padding past the end
/// of the table (the table buffer is `calloc`'d at 4x its length).
fn ne_entry_byte(table: &[u8], off: usize) -> u8 {
    table.get(off).copied().unwrap_or(0)
}

fn ne_entry_u16(table: &[u8], off: usize) -> u16 {
    ne_entry_byte(table, off) as u16 | ((ne_entry_byte(table, off + 1) as u16) << 8)
}

/// Reference `r_bin_ne_get_entrypoints`. `seg_count` is the clamped
/// segment-table count (the reference mutates the header's SegCount
/// when the table is truncated), so it always matches `segments`.
fn ne_entries(
    data: &[u8],
    header_offset: usize,
    h: &NeHeader,
    segments: &[NeSegmentEntry],
    seg_count: usize,
    alignment: u64,
    entry_table: &[u8],
) -> Vec<u64> {
    let mut entries = Vec::new();
    if h.cs_entry_point != 0 {
        let cs = h.cs_entry_point as usize;
        let paddr = if cs > 0 && cs <= segments.len() {
            segments[cs - 1].offset as u64 * alignment + h.ip_entry_point as u64
        } else {
            h.ip_entry_point as u64
        };
        entries.push(paddr);
    }
    let tableat = header_offset as u64 + h.entry_table_offset as u64;
    let bufsz = data.len() as u64;
    let mut off = 0usize;
    while off < h.entry_table_length as usize {
        if tableat + off as u64 >= bufsz {
            break;
        }
        let bundle_length = ne_entry_byte(entry_table, off) as usize;
        if bundle_length == 0 {
            break;
        }
        off += 1;
        let bundle_type = ne_entry_byte(entry_table, off);
        off += 1;
        for _ in 0..bundle_length {
            if tableat + off as u64 + 4 >= bufsz {
                break;
            }
            off += 1;
            if bundle_type == 0 {
                // Skip bundle: consumes only its header bytes.
                off -= 1;
                break;
            } else if bundle_type == 0xff {
                // Moveable bundle: 2 unused bytes, segment number,
                // then a 16-bit offset.
                off += 2;
                let segnum = ne_entry_byte(entry_table, off);
                off += 1;
                if off > h.entry_table_length as usize {
                    break;
                }
                let segoff = ne_entry_u16(entry_table, off);
                if segnum > 0 && (segnum as usize) < seg_count {
                    entries.push(
                        segments[segnum as usize - 1].offset as u64 * alignment + segoff as u64,
                    );
                }
            } else {
                // Fixed bundle: the 16-bit delta is dropped when it
                // ends exactly at the table length.
                if off + 2 >= h.entry_table_length as usize {
                    break;
                }
                let delta = ne_entry_u16(entry_table, off);
                if (bundle_type as usize) < seg_count {
                    entries.push(
                        segments[bundle_type as usize - 1].offset as u64 * alignment + delta as u64,
                    );
                }
            }
            off += 2;
        }
    }
    entries
}

/// Reference `r_bin_ne_load_symbols` (resident + non-resident name
/// tables, then `entryN` fillers for unnamed entries).
fn ne_symbols(data: &[u8], header_offset: usize, h: &NeHeader, entries: &[u64]) -> Vec<Symbol> {
    let bufsz = data.len() as u64;
    let rd = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
    let mut symbols = Vec::new();
    let mut off = h.resid_nam_table as u64 + header_offset as u64;
    let mut resident = true;
    let mut first = true;
    loop {
        if off >= bufsz {
            break;
        }
        let sz = data[off as usize];
        if sz == 0 {
            first = true;
            if resident {
                resident = false;
                off = h.off_start_non_res_tab as u64;
                if off >= bufsz || data[off as usize] == 0 {
                    break;
                }
            } else {
                break;
            }
        }
        let Some(name) = ne_pascal_str(data, off, bufsz) else {
            break;
        };
        off += name.len() as u64 + 1;
        if bufsz - off < 2 {
            break;
        }
        let entry_off = rd(off as usize);
        off += 2;
        let paddr = entries.get(entry_off as usize).copied().unwrap_or(u64::MAX);
        symbols.push(Symbol {
            name,
            addr: paddr,
            size: 0,
            kind: SymbolKind::Unknown,
            bind: if first {
                SymbolBind::Unknown
            } else {
                SymbolBind::Global
            },
            is_import: false,
        });
        first = false;
    }
    for (i, en) in entries.iter().enumerate() {
        if !symbols.iter().any(|s| s.addr == *en) {
            symbols.push(Symbol {
                name: format!("entry{i}"),
                addr: *en,
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Global,
                is_import: false,
            });
        }
    }
    symbols
}

/// Reference `r_bin_ne_load_imports`: module names from the import
/// name table (the leading zero byte is skipped), one per module
/// reference.
fn ne_imports(data: &[u8], header_offset: usize, h: &NeHeader, mod_refs: u16) -> Vec<Import> {
    let bufsz = data.len() as u64;
    let mut off = h.import_name_table as u64 + header_offset as u64 + 1;
    let mut imports = Vec::new();
    for _ in 0..mod_refs {
        let Some(name) = ne_pascal_str(data, off, bufsz) else {
            break;
        };
        off += name.len() as u64 + 1;
        imports.push(Import {
            name,
            lib: String::new(),
            addr: 0,
        });
    }
    imports
}

/// One 8-byte NE relocation item.
struct NeRelocItem {
    ty: u8,
    flags: u8,
    offset: u16,
    /// First u16 of the union (module index for imports, segment
    /// number for internal fixed relocs).
    index: u16,
    /// Second u16 of the union (function ordinal, entry ordinal,
    /// name offset, or segment offset depending on the kind).
    target: u16,
}

impl NeRelocItem {
    fn parse(data: &[u8], off: usize) -> Option<NeRelocItem> {
        if off + 8 > data.len() {
            return None;
        }
        let rd = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
        Some(NeRelocItem {
            ty: data[off],
            flags: data[off + 1],
            offset: rd(off + 2),
            index: rd(off + 4),
            target: rd(off + 6),
        })
    }
}

/// Reference `r_bin_ne_get_relocs`. The eight parameters mirror the
/// reference, which takes the whole bin context; grouping them would
/// only hide the port's correspondence.
#[allow(clippy::too_many_arguments)]
fn ne_relocs(
    data: &[u8],
    header_offset: usize,
    h: &NeHeader,
    segments: &[NeSegmentEntry],
    sections: &[Section],
    symbols: &[Symbol],
    entries: &[u64],
    mod_refs: u16,
) -> Vec<Reloc> {
    if sections.is_empty() {
        return Vec::new();
    }
    let bufsz = data.len() as u64;
    let max_relocs = bufsz;
    let rd = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);

    // Module reference table (u16 per module reference).
    let modref_off = h.mod_ref_table as u64 + header_offset as u64;
    let mut modref: Vec<u16> = vec![0; mod_refs as usize];
    for (i, slot) in modref.iter_mut().enumerate() {
        let o = modref_off as usize + i * 2;
        if o + 2 <= data.len() {
            *slot = rd(o);
        }
    }

    let mut relocs: Vec<Reloc> = Vec::new();
    'segments: for (index, seg) in sections.iter().enumerate() {
        if index >= segments.len() {
            break;
        }
        if segments[index].flags & NE_SEG_RELOCINFO == 0 {
            continue;
        }
        let start = seg.paddr + seg.size;
        let off0 = start as usize;
        let length = if off0 + 2 <= data.len() { rd(off0) } else { 0 };
        if length == 0 {
            continue;
        }
        let mut off = start + 2;
        let mut visited: std::collections::HashSet<u16> = std::collections::HashSet::new();
        while off < start + length as u64 * 8 {
            if relocs.len() as u64 >= max_relocs {
                break 'segments;
            }
            let Some(item) = NeRelocItem::parse(data, off as usize) else {
                // The reference frees the whole list on a short read.
                return Vec::new();
            };
            let kind = match item.ty {
                0 => 8,
                2 | 5 => 16,
                3 | 13 => 32,
                11 => 64,
                _ => 0,
            };
            let mut reloc = Reloc {
                addr: seg.paddr + item.offset as u64,
                kind,
                symbol: None,
                addend: None,
            };
            if item.flags & (NE_RELOC_IMPORTORD | NE_RELOC_IMPORTNAME) != 0 {
                let mut name: Option<String> = None;
                if item.index > mod_refs {
                    name = Some(format!("UnknownModule{}_{:x}", item.index, off));
                } else if item.index > 0 {
                    let offset = header_offset as u64
                        + h.import_name_table as u64
                        + modref[item.index as usize - 1] as u64;
                    name = ne_pascal_str(data, offset, bufsz);
                }
                if item.flags & NE_RELOC_IMPORTORD != 0 {
                    // The reference looks the function name up in an
                    // sdb keyed by DLL ordinal, which this port has
                    // no copy of; the ordinal itself is used.
                    let fname = item.target.to_string();
                    reloc.symbol = Some(format!("{}.{}", name.unwrap_or_default(), fname));
                } else {
                    let offset =
                        header_offset as u64 + h.import_name_table as u64 + item.target as u64;
                    let func = ne_pascal_str(data, offset, bufsz);
                    reloc.symbol = Some(format!(
                        "{}.{}",
                        name.unwrap_or_default(),
                        func.unwrap_or_default()
                    ));
                }
            } else if item.flags & NE_RELOC_OSFIXUP != 0 {
                // TODO in the reference: nothing is done.
            } else {
                let target = if seg.name.contains("FIXED") {
                    if item.index >= 1 && (item.index as usize) <= sections.len() {
                        sections[item.index as usize - 1].paddr + item.target as u64
                    } else {
                        u64::MAX
                    }
                } else if item.target > 0 {
                    entries
                        .get(item.target as usize - 1)
                        .copied()
                        .unwrap_or(u64::MAX)
                } else {
                    u64::MAX
                };
                reloc.addend = Some(target as i64);
                if let Some(sym) = symbols.iter().find(|s| s.addr == target) {
                    reloc.symbol = Some(sym.name.clone());
                }
            }
            relocs.push(reloc.clone());
            if item.flags & NE_RELOC_ADDITIVE != 0 {
                // Additive relocs have no fixup chain.
            } else if visited.insert(item.offset) {
                // Follow the fixup chain: the word at the patch site
                // holds the next offset in the chain.
                let mut cur_paddr = reloc.addr;
                let mut cur = reloc.clone();
                while cur_paddr <= bufsz && bufsz - cur_paddr >= 2 {
                    let offset = rd(cur_paddr as usize);
                    if offset == 0xffff || !visited.insert(offset) {
                        break;
                    }
                    if seg.paddr > bufsz || offset as u64 > bufsz - seg.paddr {
                        break;
                    }
                    let next_paddr = seg.paddr + offset as u64;
                    if bufsz - next_paddr < 2 || relocs.len() as u64 >= max_relocs {
                        break;
                    }
                    let mut next = cur.clone();
                    next.addr = next_paddr;
                    relocs.push(next.clone());
                    cur = next;
                    cur_paddr = next_paddr;
                }
            }
            off += 8;
        }
    }
    relocs
}

fn from_ne(data: &[u8], extract: bool) -> Result<BinFile> {
    let header_offset = ne_header_offset(data)
        .ok_or_else(|| Error::Unsupported("no NE header found in MZ file".to_string()))?;
    // The header is 64 bytes; a short read leaves the rest zeroed,
    // like the reference's `r_buf_fread` into a zeroed struct.
    let mut hdr_bytes = [0u8; 64];
    let avail = data.len().saturating_sub(header_offset).min(64);
    hdr_bytes[..avail].copy_from_slice(&data[header_offset..header_offset + avail]);
    let h = NeHeader::parse(&hdr_bytes, 0);
    let mut seg_count = h.seg_count;
    let mut mod_refs = h.mod_refs;
    let mut file_aln = h.file_aln_sz_shft_cnt;
    if file_aln > 15 {
        file_aln = 15;
    }
    let alignment: u64 = 1u64 << file_aln;

    // Clamp the module-reference count to what the file holds.
    let from = h.mod_ref_table as u64 + header_offset as u64;
    if from >= data.len() as u64 {
        mod_refs = 0;
    } else {
        let left = data.len() as u64 - from;
        if mod_refs as u64 * 2 > left {
            mod_refs = (left / 2) as u16;
        }
    }

    // Segment table (8 bytes per entry).
    let mut segments: Vec<NeSegmentEntry> = Vec::new();
    let seg_table_off = h.seg_table_offset as usize + header_offset;
    if seg_table_off < data.len() {
        let remaining = data.len() - seg_table_off;
        let size = (seg_count as usize * 8).min(remaining);
        seg_count = (size / 8) as u16;
        let rd = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
        for i in 0..seg_count as usize {
            let o = seg_table_off + i * 8;
            segments.push(NeSegmentEntry {
                offset: rd(o),
                length: rd(o + 2),
                flags: rd(o + 4),
                min_alloc: rd(o + 6),
            });
        }
    }

    // Entry table (zero-padded past the end).
    let entry_table_len = h.entry_table_length as usize;
    let mut entry_table = vec![0u8; entry_table_len];
    let entry_off = header_offset + h.entry_table_offset as usize;
    let avail = data.len().saturating_sub(entry_off).min(entry_table_len);
    if avail > 0 {
        entry_table[..avail].copy_from_slice(&data[entry_off..entry_off + avail]);
    }

    let mut sections: Vec<Section> = Vec::new();
    for se in &segments {
        let paddr = se.offset as u64 * alignment;
        let vsize = if se.min_alloc != 0 {
            se.min_alloc as u64
        } else {
            64000
        };
        sections.push(Section {
            name: format!(
                "{}.{}",
                if se.flags & NE_SEG_IS_MOVEABLE != 0 {
                    "MOVEABLE"
                } else {
                    "FIXED"
                },
                paddr
            ),
            vaddr: paddr,
            paddr,
            size: se.length as u64,
            vsize,
            perm: ne_perm(se.flags),
            flags: se.flags as u64,
            is_segment: true,
            is_data: se.flags & NE_SEG_IS_DATA != 0,
        });
    }

    let entries = ne_entries(
        data,
        header_offset,
        &h,
        &segments,
        segments.len(),
        alignment,
        &entry_table,
    );
    let symbols = ne_symbols(data, header_offset, &h, &entries);
    let imports = ne_imports(data, header_offset, &h, mod_refs);
    let relocs = ne_relocs(
        data,
        header_offset,
        &h,
        &segments,
        &sections,
        &symbols,
        &entries,
        mod_refs,
    );

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Ne,
            arch: Arch::X86,
            bits: 16,
            endian: Endian::Little,
            entry: entries.first().copied().unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        symbols,
        imports,
        relocations: relocs,
        // The reference lists every entry-table address as a program
        // entry (`rabin2 -e` shows the same address twice on the
        // fixture: the CS:IP entry plus the entry-table entry).
        entries: entries.iter().map(|&a| Entry::program(a, a)).collect(),
        ..Default::default()
    };
    if extract {
        // Only data segments are scanned.
        out.strings = extract_strings(data, &out.sections, 4, 32, false);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// bFLT flat binaries
// ---------------------------------------------------------------------------
//
// Port of `libr/bin/p/bin_bflt.c` + `libr/bin/format/bflt/bflt.c`
// (reference 6.2.7). The header is 64 bytes of big-endian u32s;
// only revision 4 is supported. The entry point is the header's
// entry field. Listed relocations come only from the relocation
// table; the GOT scan builds a table that is never listed (so GOT
// relocations do not appear in `rabin2 -R`).

/// CPU type values in the header's `cpu_type` field (offset 60).
fn bflt_arch(cpu_type: u32) -> Arch {
    match cpu_type {
        1 => Arch::M68k,       // BFLT_CPU_68K
        2 => Arch::X86,        // BFLT_CPU_386
        4 => Arch::Arm,        // BFLT_CPU_ARM
        8 => Arch::Mips,       // BFLT_CPU_MIPS
        0x10 => Arch::PowerPc, // BFLT_CPU_PPC
        0x20 => Arch::Sh,      // BFLT_CPU_SH
        0x40 => Arch::M68k,    // BFLT_CPU_COLDFIRE
        _ => Arch::Arm,        // default, including 0
    }
}

fn from_bflt(data: &[u8], extract: bool) -> Result<BinFile> {
    if data.len() < 64 {
        return Err(Error::Truncated {
            expected: 64,
            got: data.len(),
        });
    }
    let be32 =
        |off: usize| u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let rev = be32(4);
    if rev != 4 {
        return Err(Error::Unsupported(format!(
            "bFLT revision {rev} is not supported (only revision 4)"
        )));
    }
    let entry = be32(8) as u64;
    let bss_end = be32(20);
    let reloc_start = be32(28);
    let reloc_count = be32(32);
    let _flags = be32(36);
    let mut cpu_type = be32(60);
    if cpu_type == 0 || cpu_type > 0x100 {
        cpu_type = 4; // ARM
    }

    // Relocations: the table holds `reloc_count` big-endian u32s; the
    // stored value plus 64 is the patch offset. Any out-of-bounds
    // condition drops the whole list, like the reference's
    // `out_error` path.
    let mut relocs = Vec::new();
    if reloc_count > 0 {
        let amount = reloc_count as u64 * 4;
        if (reloc_start as u64) + amount <= data.len() as u64 {
            let mut failed = false;
            for i in 0..reloc_count {
                let stored = be32(reloc_start as usize + i as usize * 4);
                let reloc_offset = stored as u64 + 64;
                if reloc_offset < bss_end as u64 && reloc_offset < data.len() as u64 {
                    if reloc_offset + 4 > data.len() as u64 {
                        failed = true;
                        break;
                    }
                    relocs.push(Reloc {
                        addr: reloc_offset,
                        kind: 32,
                        symbol: None,
                        addend: None,
                    });
                }
            }
            if failed {
                relocs.clear();
            }
        }
        // If the table itself is out of bounds, the list stays empty.
    }

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Bflt,
            arch: bflt_arch(cpu_type),
            bits: 32,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: cpu_type,
            name: None,
        }),
        relocations: relocs,
        ..Default::default()
    };
    if extract {
        // No sections, so this is a whole-file string scan.
        out.strings = extract_strings(data, &out.sections, 4, 32, false);
    }
    Ok(out)
}

/// True when the first four bytes are a known CPython magic number.
/// Reference `r_bin_pyc_check_buffer`.
fn is_pyc(data: &[u8]) -> bool {
    if data.len() <= 4 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    crate::pyc_magic::pyc_version(magic).is_some()
}

/// Sony PlayStation 1 executable (`libr/bin/p/bin_psxexe.c`).
/// Header, all little-endian: 8-byte id "PS-X EXE", then 17 u32s
/// (text, data, pc0, gp0, t_addr, t_size, d_addr, d_size, b_addr,
/// b_size, S_addr, S_size, SavedSP, SavedFP, SavedGP, SavedRA,
/// SavedS0). The code lives at file offset 0x800.
fn from_psxexe(data: &[u8]) -> Result<BinFile> {
    /// Full header size (8 id bytes + 17 u32s).
    const HDR_LEN: usize = 76;
    /// File offset of the code.
    const TEXT_OFFSET: u64 = 0x800;
    if data.len() < HDR_LEN {
        return Err(Error::Truncated {
            expected: HDR_LEN,
            got: data.len(),
        });
    }
    let rd32 =
        |off: usize| u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let pc0 = rd32(16) as u64;
    let t_addr = rd32(24) as u64;
    let t_size = rd32(28) as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::PsxExe,
            arch: Arch::Mips,
            bits: 32,
            endian: Endian::Little,
            entry: pc0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "TEXT".to_string(),
        vaddr: t_addr,
        paddr: TEXT_OFFSET,
        size: (data.len() as u64).saturating_sub(TEXT_OFFSET),
        vsize: t_size,
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    // The reference's entry file offset is the entry's distance
    // from the load address plus the 0x800-byte header; it reports
    // no base address.
    out.entries = vec![Entry {
        paddr: pc0.saturating_sub(t_addr) + TEXT_OFFSET,
        vaddr: pc0,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: u64::MAX,
        kind: EntryKind::Program,
    }];
    Ok(out)
}

/// Nintendo 64 ROM, big-endian `.z64` (`libr/bin/p/bin_z64.c`).
/// The reference check requires size >= 0x1000 and the magic
/// `80 37 12 40`; the boot address is the big-endian u32 at offset 8.
fn from_z64(data: &[u8]) -> Result<BinFile> {
    /// File offset of the boot code / text section.
    const ROM_START: u64 = 0x1000;
    let boot = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Z64,
            arch: Arch::Mips,
            bits: 64,
            endian: Endian::Big,
            entry: boot,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "text".to_string(),
        vaddr: boot,
        paddr: ROM_START,
        size: (data.len() as u64).saturating_sub(ROM_START),
        vsize: (data.len() as u64).saturating_sub(ROM_START),
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    // The reference's base address is the boot address read from
    // the header, the same value as the entry point.
    out.entries = vec![Entry {
        paddr: ROM_START,
        vaddr: boot,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: boot,
        kind: EntryKind::Program,
    }];
    Ok(out)
}

/// File offset of the SEGA Master System / Game Gear header, if any
/// (`libr/bin/p/bin_sms.c` `get_buffer`): the "TMR SEGA" signature
/// sits 16 bytes before one of 0x2000/0x4000/0x8000/0x9000, and the
/// "SDSC" signature is also accepted at 0x8000 - 16.
fn sms_header_offset(data: &[u8]) -> Option<usize> {
    for off in [0x2000usize, 0x4000, 0x8000, 0x9000] {
        let hdr = off.checked_sub(16)?;
        if hdr + 16 > data.len() {
            continue;
        }
        if &data[hdr..hdr + 8] == b"TMR SEGA" {
            return Some(hdr);
        }
        if off == 0x8000 && &data[hdr..hdr + 4] == b"SDSC" {
            return Some(hdr);
        }
    }
    None
}

/// SEGA Master System / Game Gear ROM (`libr/bin/p/bin_sms.c`).
/// The reference plugin implements only check/load/info: arch z80,
/// 8 bits, no sections or entries.
fn from_sms(_data: &[u8]) -> Result<BinFile> {
    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Sms,
            arch: Arch::Z80,
            bits: 8,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    })
}

/// Super NES / Super Famicom ROM header layout
/// (`libr/bin/format/sfc/sfc_specs.h`): 21-byte title, rom_setup,
/// rom_type, rom_size, sram_size, dest_code, fixed 0x33, rom_version,
/// then little-endian comp_check and checksum (32 bytes total).
/// A header is valid when comp_check == ~checksum.
fn sfc_header_at(data: &[u8], off: usize) -> Option<[u8; 32]> {
    let hdr = data.get(off..off + 32)?;
    let comp = u16::from_le_bytes([hdr[0x1c], hdr[0x1d]]);
    let sum = u16::from_le_bytes([hdr[0x1e], hdr[0x1f]]);
    if comp == !sum {
        Some(hdr.try_into().unwrap())
    } else {
        None
    }
}

/// Resolved SFC layout: (copier-header offset, is HiROM).
/// Follows the reference `sfc_layout`: a 512-byte copier header is
/// present when the size is 0x200 mod 0x400; when both the LoROM
/// (0x7fc0) and HiROM (0xffc0) headers look valid, the one whose map
/// mode agrees with its location wins.
fn sfc_layout(data: &[u8]) -> Option<(usize, bool)> {
    let rom_paddr = if data.len() % 0x400 == 0x200 {
        0x200
    } else {
        0
    };
    if data.len() < rom_paddr + 0x8000 {
        return None;
    }
    let lorom = sfc_header_at(data, rom_paddr + 0x7fc0);
    let hirom = sfc_header_at(data, rom_paddr + 0xffc0);
    match (lorom, hirom) {
        (None, None) => None,
        (Some(_), None) => Some((rom_paddr, false)),
        (None, Some(_)) => Some((rom_paddr, true)),
        (Some(_), Some(h)) => {
            let mode = h[0x15] & 0xf;
            Some((rom_paddr, mode == 1 || mode == 5))
        }
    }
}

/// Super NES / Super Famicom ROM (`libr/bin/p/bin_sfc.c`).
/// Sections mirror the reference `sections_vec`: LoROM maps each
/// 32 KiB chunk at 0x8000 + i * 0x10000, HiROM maps them at
/// 0x400000 + i * 0x8000 with a mirror at i * 0x8000 for odd chunks.
fn from_sfc(data: &[u8]) -> Result<BinFile> {
    let (rom_paddr, is_hirom) =
        sfc_layout(data).ok_or_else(|| Error::Unsupported("not an sfc rom".into()))?;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Sfc,
            arch: Arch::Snes,
            bits: 16,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let chunks = (data.len() - rom_paddr) / 0x8000;
    for i in 0..chunks {
        let paddr = (rom_paddr + i * 0x8000) as u64;
        if is_hirom {
            out.sections.push(Section {
                name: format!("ROM_{i:02x}"),
                vaddr: 0x400000 + (i as u64) * 0x8000,
                paddr,
                size: 0x8000,
                vsize: 0x8000,
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            });
            if i % 2 == 1 {
                out.sections.push(Section {
                    name: format!("ROM_MIRROR_{i:02x}"),
                    vaddr: (i as u64) * 0x8000,
                    paddr,
                    size: 0x8000,
                    vsize: 0x8000,
                    perm: Perm::RX,
                    flags: 0,
                    is_segment: false,
                    is_data: false,
                });
            }
        } else {
            out.sections.push(Section {
                name: format!("ROM_{i:02x}"),
                vaddr: 0x8000 + (i as u64) * 0x10000,
                paddr,
                size: 0x8000,
                vsize: 0x8000,
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            });
        }
    }
    Ok(out)
}

/// GameCube / Wii DOL executable (`libr/bin/p/bin_dol.c`).
/// Header, all big-endian: 7 text paddr, 11 data paddr, 7 text
/// vaddr, 11 data vaddr, 7 text size, 11 data size, bss addr, bss
/// size, entrypoint (228 bytes of fields; the reference reads a
/// 268-byte struct, but only the first 228 bytes carry fields).
fn from_dol(data: &[u8]) -> Result<BinFile> {
    /// Documented header size; the reference `load` requires the
    /// 268-byte struct, but real files always have data past 0x100.
    const HDR_LEN: usize = 0x100;
    if data.len() < HDR_LEN {
        return Err(Error::Truncated {
            expected: HDR_LEN,
            got: data.len(),
        });
    }
    let rd32 =
        |off: usize| u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let entry = rd32(224) as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Dol,
            arch: Arch::PowerPc,
            bits: 32,
            endian: Endian::Big,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    for i in 0..7 {
        let paddr = rd32(i * 4) as u64;
        let vaddr = rd32(72 + i * 4) as u64;
        let size = rd32(144 + i * 4) as u64;
        if paddr == 0 || vaddr == 0 {
            continue;
        }
        out.sections.push(Section {
            name: format!("text_{i}"),
            vaddr,
            paddr,
            size,
            vsize: size,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    for i in 0..11 {
        let paddr = rd32(28 + i * 4) as u64;
        let vaddr = rd32(100 + i * 4) as u64;
        let size = rd32(172 + i * 4) as u64;
        if paddr == 0 || vaddr == 0 {
            continue;
        }
        out.sections.push(Section {
            name: format!("data_{i}"),
            vaddr,
            paddr,
            size,
            vsize: size,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: true,
        });
    }
    out.sections.push(Section {
        name: "bss".to_string(),
        vaddr: rd32(216) as u64,
        paddr: 0,
        size: rd32(220) as u64,
        vsize: rd32(220) as u64,
        perm: Perm::RW,
        flags: 0,
        is_segment: false,
        is_data: true,
    });
    // The reference's entry file offset is the entrypoint's low
    // 16 bits, and its base address is the fixed 0x80b00000.
    out.entries = vec![Entry {
        paddr: entry & 0xffff,
        vaddr: entry,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: 0x80b0_0000,
        kind: EntryKind::Program,
    }];
    Ok(out)
}

/// True when the first 12 bytes match the reference DOL check
/// (`libr/bin/p/bin_dol.c`): `00 00 01 00 00 00` followed by six
/// zero bytes. Deliberately weak in the reference (`weak_guess`).
fn is_dol(data: &[u8]) -> bool {
    data.len() >= 12 && data[..6] == [0x00, 0x00, 0x01, 0x00, 0x00, 0x00] && data[6..12] == [0u8; 6]
}

/// Microsoft UF2 firmware (`libr/bin/p/bin_uf2.c`). The reference
/// plugin implements only check/load/info (arch arm, 32 bits, and
/// big_endian set), so this is info-only too.
fn from_uf2(_data: &[u8]) -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Uf2,
            arch: Arch::Arm,
            bits: 32,
            endian: Endian::Big,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    }
}

/// Little-endian u32 at `off`, or 0 past the end of the buffer: the
/// reference `r_buf_read_le32_at` returns 0 for out-of-range reads,
/// and several of the formats below rely on that.
fn rd32le0(data: &[u8], off: usize) -> u32 {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

/// Little-endian u16 at `off`, or 0 past the end of the buffer.
fn rd16le0(data: &[u8], off: usize) -> u16 {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .unwrap_or(0)
}

/// Big-endian u16 at `off`, or 0 past the end of the buffer.
fn rd16be0(data: &[u8], off: usize) -> u16 {
    data.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .unwrap_or(0)
}

/// Big-endian u32 at `off`, or 0 past the end of the buffer.
fn rd32be0(data: &[u8], off: usize) -> u32 {
    data.get(off..off + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

/// Big-endian u64 at `off`, or 0 past the end of the buffer.
fn rd64be0(data: &[u8], off: usize) -> u64 {
    data.get(off..off + 8)
        .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
        .unwrap_or(0)
}

/// IBM AIX XCOFF64 (`libr/bin/p/bin_xcoff64.c` + `libr/bin/format/coff/xcoff64.c`):
/// big-endian 24-byte file header (magic 0x1e7/0x1ef/0x1f7), a 0x78-byte
/// optional header, 72-byte section headers, 18-byte symbols and a
/// string table. Section VAs follow `r_bin_xcoff64_init_scn_va`: the
/// text/data sections named by the optional header keep their declared
/// starts, the rest are placed after, rounded up to 0x100 first then
/// 16 per section (sizes under 16 count as 16). The reference's
/// optional-header reader uses a format string one field too long
/// (`"2S1I3L8S8c6L4S3I"` reads 124 bytes into a 120-byte struct, so
/// the function "fails" while still filling the header — the 4
/// overflow bytes land in the section-header pointer, which the next
/// step overwrites with calloc; there is no observable effect, so
/// this port reads exactly the 120 struct bytes).
/// Load fails in the reference when the section table or the symbol
/// table does not fit in the file, and when there are zero symbols
/// (`f_nsyms == 0`); those failures are replicated. Symbols with
/// auxiliary entries are skipped with `i += n_numaux` exactly as in
/// `symbols_vec`. Note `_fill_bin_symbol` never sets the symbol
/// address: `n_value` is ignored and every symbol reports
/// vaddr/paddr 0, which this port replicates. The plugin's `size()`
/// returns 0, but the reference `rabin2 -I` still reports binsz as
/// the file size (r2 falls back to the file size when the size
/// callback returns 0), so there is no binsz divergence.
fn from_xcoff64(data: &[u8]) -> Option<BinFile> {
    let magic = rd16be0(data, 0);
    if !matches!(magic, 0x1e7 | 0x1ef | 0x1f7) {
        return None;
    }
    let nscns = rd16be0(data, 2) as usize;
    let symptr = rd64be0(data, 8);
    let opthdr = rd16be0(data, 16);
    let nsyms = rd32be0(data, 20) as usize;

    // Optional header: only read when f_opthdr == 0x78; any other
    // value leaves it zeroed (the reference returns early without
    // reading, and the caller ignores the failure).
    let opt = if opthdr == 0x78 {
        Xcoff64OptHdr {
            text_start: rd64be0(data, 24 + 8),
            data_start: rd64be0(data, 24 + 16),
            sntext: rd16be0(data, 24 + 34),
            sndata: rd16be0(data, 24 + 36),
            tsize: rd64be0(data, 24 + 56),
            dsize: rd64be0(data, 24 + 64),
            entry: rd64be0(data, 24 + 80),
        }
    } else {
        Xcoff64OptHdr::default()
    };
    // Optional-header field offsets (struct xcoff64_opt_hdr, 120
    // bytes): magic 0, vstamp 2, o_debugger 4, text_start 8,
    // data_start 16, o_toc 24, o_snentry 32, o_sntext 34, o_sndata
    // 36, o_sntoc 38, o_snloader 40, o_snbss 42, o_algntext 44,
    // o_algndata 46, o_modtype 48, o_cpuflag 50, o_cputype 51,
    // o_textpsize 52, o_datapsize 53, o_stackpsize 54, o_flags 55,
    // tsize 56, dsize 64, bsize 72, entry 80, o_maxstack 88,
    // o_maxdata 96, o_sntdata 104, o_sntbss 106, o_x64flags 108,
    // o_resv3a 110, o_resv3 112.

    // Section headers at 24 + f_opthdr, 72 bytes each.
    let scn_off = 24usize.saturating_add(opthdr as usize);
    let scn_size = nscns.saturating_mul(72);
    if scn_off > data.len() || scn_off.saturating_add(scn_size) > data.len() {
        return None;
    }
    let mut scns = Vec::with_capacity(nscns);
    for i in 0..nscns {
        let o = scn_off + i * 72;
        scns.push(Xcoff64ScnHdr {
            name: data[o..o + 8].try_into().unwrap(),
            size: rd64be0(data, o + 24),
            scnptr: rd64be0(data, o + 32),
            flags: rd32be0(data, o + 64),
        });
    }

    // Section VAs (r_bin_xcoff64_init_scn_va).
    let mut scn_va = vec![0u64; nscns];
    let mut va = 0u64;
    if opthdr != 0 {
        let snt = opt.sntext as usize;
        if (1..=nscns).contains(&snt) {
            scn_va[snt - 1] = opt.text_start;
            va = va.max(opt.text_start.saturating_add(opt.tsize));
        }
        let snd = opt.sndata as usize;
        if (1..=nscns).contains(&snd) {
            scn_va[snd - 1] = opt.data_start;
            va = va.max(opt.data_start.saturating_add(opt.dsize));
        }
    }
    va = va.div_ceil(0x100) * 0x100;
    for i in 0..nscns {
        if scn_va[i] != 0 {
            continue;
        }
        let sz = scns[i].size.max(16);
        scn_va[i] = va;
        va = va.saturating_add(sz);
        va = va.div_ceil(16) * 16;
    }

    // Symbol table: 18-byte entries at f_symptr; zero symbols or a
    // table that does not fit fails the load.
    if nsyms == 0 || nsyms >= 0xffffff {
        return None;
    }
    let sym_size = nsyms.saturating_mul(18);
    let sym_off = symptr as usize;
    if sym_size > data.len()
        || sym_off > data.len()
        || sym_off.saturating_add(sym_size) > data.len()
    {
        return None;
    }
    let mut syms = Vec::with_capacity(nsyms);
    for i in 0..nsyms {
        let o = sym_off + i * 18;
        // n_value is not stored: _fill_bin_symbol ignores it.
        syms.push(Xcoff64Sym {
            offset: rd32be0(data, o + 8),
            sclass: data[o + 16],
            numaux: data[o + 17],
        });
    }
    let nametbl_off = sym_off.saturating_add(sym_size);

    let entry_vaddr = if opthdr != 0 { opt.entry } else { 0 };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Xcoff64,
            arch: Arch::PowerPc,
            bits: 64,
            endian: Endian::Big,
            entry: entry_vaddr,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    for (i, s) in scns.iter().enumerate() {
        let name = String::from_utf8_lossy(&s.name)
            .trim_end_matches('\0')
            .to_string();
        let perm = match s.flags & 0xffff {
            0x20 => Perm::RX,
            0x40 | 0x80 | 0x400 | 0x800 => Perm::RW,
            _ => Perm(0),
        };
        out.sections.push(Section {
            name: name.clone(),
            vaddr: scn_va[i],
            paddr: s.scnptr,
            size: s.size,
            vsize: s.size,
            perm,
            flags: 0,
            is_segment: false,
            is_data: name.contains("data"),
        });
    }

    let mut i = 0usize;
    while i < nsyms {
        let sym = &syms[i];
        // r_xcoff64_symbol_name: up to 1024 bytes at
        // nametbl_off + n_offset, NUL-terminated; NULL when the
        // offset is past the end of the file or the read is empty.
        let paddr = nametbl_off.saturating_add(sym.offset as usize);
        let name = if paddr < data.len() {
            let end = data[paddr..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| paddr + p)
                .unwrap_or(data.len().min(paddr + 1024));
            let end = end.min(paddr + 1024);
            if end > paddr {
                String::from_utf8_lossy(&data[paddr..end]).into_owned()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        if !name.is_empty() {
            let kind = match sym.sclass {
                101 => SymbolKind::Func,
                103 => SymbolKind::File,
                104 => SymbolKind::Section,
                _ => SymbolKind::Unknown,
            };
            out.symbols.push(Symbol {
                name,
                // _fill_bin_symbol never sets the address: n_value
                // is ignored and every symbol reports address 0.
                addr: 0,
                size: 4,
                kind,
                bind: SymbolBind::Local,
                is_import: false,
            });
        }
        i += 1 + sym.numaux as usize;
    }

    // r_xcoff64_get_entry: hpaddr is the file offset of the entry
    // field (24-byte file header + 80 bytes into the optional
    // header); paddr is entry - text_start when entry >= text_start.
    if opthdr != 0 {
        out.entries.push(Entry {
            paddr: entry_vaddr.saturating_sub(opt.text_start),
            vaddr: entry_vaddr,
            hpaddr: 104,
            hvaddr: None,
            baddr: 0,
            kind: EntryKind::Program,
        });
    }
    Some(out)
}

/// IBM s390 load module (`libr/bin/p/bin_s390.c`): a sequence of
/// tagged records walked by `sections_vec`.
///
/// * CESD record (0x20): 8-byte header (`Count` BE16 at +6), then
///   `Count / 16` 16-byte entries: an 8-byte EBCDIC symbol name
///   (`r_magic_from_ebcdic`, non-printables become `.` via
///   `r_str_filter`, trimmed by `symbols_vec`), a type byte, a
///   3-byte big-endian address, a zero byte, a 3-byte ID/length.
/// * CSECT IDR record (0x80): 3-byte header, a section named
///   `record{rec}` at the data offset, length `Count - 2` (the
///   ut8 count promotes to int before the subtraction, so a count
///   under 2 wraps to a huge ut16 length — replicated here).
/// * Control / RLD / Control+RLD records (0x01, 0x02, 0x03, 0x05,
///   0x06, 0x07, 0x0d, 0x0e, 0x0f): 16-byte header (`Count` BE16
///   at +4), then `Count / 4` 4-byte entries whose BE16 `Length`
///   fields sum to the text length; a section named `record{rec}`
///   covers the text, and the first such record sets
///   `text0`/`entry0` (`entry0 = text + 0xc`, hardcoded in the
///   reference). Any other first byte ends the walk.
///
/// Sections are `record{rec}` at the file offset, vaddr = offset +
/// `S390_BADDR` (0xa5000), perm RX. Symbols report
/// `cesd_address + text0 + S390_BADDR` with size 0. The single
/// entry is `entry0` / `entry0 + S390_BADDR`, baddr `S390_BADDR`.
///
/// Known divergences: `symbols_vec` calls `sections_vec`, which
/// re-appends every CESD symbol to the symbol list it never
/// clears — so the reference reports each symbol **twice**, and
/// this port emits each symbol twice to match. The reference
/// `eprintf`s "Use the `iH` command...", "SECTION AT..." and
/// "TEXT..." lines while walking, and a `headers` (`iH`) string
/// this model does not carry; neither is reproduced. A truncated
/// file makes the reference walk return false mid-way (partial
/// sections/symbols/entry still reported by the callers that
/// ignore the failure); this port returns no file at all for a
/// truncated walk.
fn from_s390(data: &[u8]) -> Option<BinFile> {
    if !is_s390(data) {
        return None;
    }
    let w = s390_walk(data)?;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::S390,
            arch: Arch::S390,
            bits: 32,
            endian: Endian::Big,
            entry: w.entry0 + S390_BADDR,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    for (name, paddr, len) in &w.sections {
        out.sections.push(Section {
            name: name.clone(),
            vaddr: paddr + S390_BADDR,
            paddr: *paddr,
            size: *len,
            vsize: *len,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    // Each CESD symbol twice: see the doc comment above.
    for (name, a) in &w.symbols {
        for _ in 0..2 {
            out.symbols.push(Symbol {
                name: name.clone(),
                addr: a + w.text0 + S390_BADDR,
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
        }
    }
    out.entries.push(Entry {
        paddr: w.entry0,
        vaddr: w.entry0 + S390_BADDR,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: S390_BADDR,
        kind: EntryKind::Program,
    });
    Some(out)
}

/// Base address of an s390 load module (`S390_BADDR`).
const S390_BADDR: u64 = 0xa5000;

/// Result of one `sections_vec` walk over an s390 load module.
struct S390Walk {
    /// (name, file offset, length) of each `record{rec}` section.
    sections: Vec<(String, u64, u64)>,
    /// (name, CESD address) of each symbol, in record order.
    symbols: Vec<(String, u64)>,
    /// File offset of the first control record's text.
    text0: u64,
    /// File offset of the entry point (`text0 + 0xc`).
    entry0: u64,
}

/// Walk the s390 records; `None` when a record header or its data
/// runs past the end of the file (the reference returns false from
/// `sections_vec` then).
fn s390_walk(data: &[u8]) -> Option<S390Walk> {
    let mut out = S390Walk {
        sections: Vec::new(),
        symbols: Vec::new(),
        text0: 0,
        entry0: 0,
    };
    let mut x = 0usize;
    let mut rec = 0u32;
    loop {
        let tag = *data.get(x)?;
        match tag {
            0x20 => {
                if data.len() < x + 8 {
                    return None;
                }
                let lon = rd16be0(data, x + 6) as usize;
                rec += 1;
                x += 8;
                for _ in 0..lon / 16 {
                    if data.len() < x + 16 {
                        return None;
                    }
                    // r_magic_from_ebcdic + r_str_filter: non-
                    // printable bytes become '.', then symbols_vec
                    // trims the name.
                    let mut name = String::new();
                    for &b in &data[x..x + 8] {
                        let c = crate::ebcdic37::EBCDIC_TO_ASCII[b as usize];
                        name.push(if (0x20..0x7f).contains(&c) {
                            c as char
                        } else {
                            '.'
                        });
                    }
                    let name = name.trim().to_string();
                    let a = ((data[x + 9] as u64) << 16)
                        | ((data[x + 10] as u64) << 8)
                        | data[x + 11] as u64;
                    out.symbols.push((name, a));
                    x += 16;
                }
                if data.len() <= x {
                    return None;
                }
            }
            0x80 => {
                if data.len() < x + 3 {
                    return None;
                }
                // ut8 Count promotes to int before subtracting 2,
                // then narrows to ut16: a count under 2 wraps huge.
                let lon = ((data[x + 1] as i32 - 2) as u16) as usize;
                rec += 1;
                x += 3;
                out.sections
                    .push((format!("record{rec}"), x as u64, lon as u64));
                x += lon;
                if data.len() <= x {
                    return None;
                }
            }
            0x01 | 0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x0d | 0x0e | 0x0f => {
                if data.len() < x + 16 {
                    return None;
                }
                let lon = rd16be0(data, x + 4) as usize;
                rec += 1;
                x += 16;
                let mut lon_cr = 0usize;
                for _ in 0..lon / 4 {
                    if data.len() < x + 4 {
                        return None;
                    }
                    lon_cr += rd16be0(data, x + 2) as usize;
                    x += 4;
                }
                out.sections
                    .push((format!("record{rec}"), x as u64, lon_cr as u64));
                if out.entry0 == 0 {
                    out.text0 = x as u64;
                    out.entry0 = x as u64 + 0xc;
                }
                x += lon_cr;
                if data.len() <= x {
                    return None;
                }
            }
            _ => break,
        }
    }
    Some(out)
}

/// Pebble watch app and resource pack (`libr/bin/p/bin_pebble.c`).
/// Two sub-formats, in the order `check` tries them:
/// * App: 8-byte magic `PBLAPP\0\0`, then a 124-byte little-endian
///   `PebbleAppInfo` (versions, size, entry offset, crc, 32-byte
///   name, 32-byte company, icon id, symtab address, flags, reloc
///   list start, reloc count, 16-byte uuid). Sections, in order:
///   `relocs` (only when the reloc list starts inside the file;
///   size `num_reloc * 4` clamped to the remaining file),
///   `symtab` (size 0 at the symtab address), `text` at 0x80 up to
///   the smaller of the reloc/symtab addresses, `header` (124
///   bytes). One entry at the app offset; arch arm, 16 bits, baddr 0.
/// * Resource pack: 12-byte manifest (`num_files`, crc,
///   timestamp), then a table of 16-byte entries (id, offset,
///   size, crc). `check` tries table sizes 256 (application) then
///   512 (system): the file must cover the table, `num_files`
///   must fit, entries must have 1-based ids and stay inside the
///   content, unused table entries must be zero, and the farthest
///   entry end must equal the content size exactly. Sections:
///   `manifest` (12 bytes), `resource_table` (table_size * 16),
///   `resources` (the rest); no entries; 8 bits, no VA.
///
/// The pack's resources (`load_resources`) are not carried by the
/// workspace's `BinFile` model for any format.
fn from_pebble(data: &[u8]) -> Option<BinFile> {
    if let Some((table_size, content_start)) = pebble_pack(data, 256)
        .map(|cs| (256u64, cs))
        .or_else(|| pebble_pack(data, 512).map(|cs| (512u64, cs)))
    {
        let size = data.len() as u64;
        let mut out = BinFile {
            info: Some(BinInfo {
                format: BinFormat::Pebble,
                arch: Arch::Any,
                bits: 8,
                endian: Endian::Little,
                entry: 0,
                is_lib: false,
                thumb: false,
                machine: 0,
                name: None,
            }),
            ..Default::default()
        };
        for (name, addr, len, perm) in [
            ("manifest", 0, 12, Perm::R),
            ("resource_table", 12, table_size * 16, Perm::R),
            ("resources", content_start, size - content_start, Perm::R),
        ] {
            out.sections.push(Section {
                name: name.to_string(),
                vaddr: addr,
                paddr: addr,
                size: len,
                vsize: len,
                perm,
                flags: 0,
                is_segment: false,
                is_data: false,
            });
        }
        return Some(out);
    }
    if data.len() < 8 || &data[..8] != b"PBLAPP\0\0" {
        return None;
    }
    if data.len() < PEBBLE_APP_INFO_SIZE {
        return None;
    }
    let offset = rd32le0(data, 16) as u64;
    let sym_table_addr = rd32le0(data, 92) as u64;
    let reloc_list_start = rd32le0(data, 100) as u64;
    let num_reloc = rd32le0(data, 104) as u64;
    let size = data.len() as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Pebble,
            arch: Arch::Arm,
            bits: 16,
            endian: Endian::Little,
            entry: offset,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let mut textsize = u64::MAX;
    if reloc_list_start < size {
        let mut sz = num_reloc * 4;
        if reloc_list_start + sz >= size {
            sz = size - reloc_list_start;
        }
        out.sections.push(Section {
            name: "relocs".to_string(),
            vaddr: reloc_list_start,
            paddr: reloc_list_start,
            size: sz,
            vsize: sz,
            perm: Perm::RWX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        textsize = textsize.min(reloc_list_start);
    }
    out.sections.push(Section {
        name: "symtab".to_string(),
        vaddr: sym_table_addr,
        paddr: sym_table_addr,
        size: 0,
        vsize: 0,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    textsize = textsize.min(sym_table_addr);
    out.sections.push(Section {
        name: "text".to_string(),
        vaddr: 0x80,
        paddr: 0x80,
        size: textsize.wrapping_sub(0x80),
        vsize: textsize.wrapping_sub(0x80),
        perm: Perm::RWX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out.sections.push(Section {
        name: "header".to_string(),
        vaddr: 0,
        paddr: 0,
        size: PEBBLE_APP_INFO_SIZE as u64,
        vsize: PEBBLE_APP_INFO_SIZE as u64,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out.entries.push(Entry {
        paddr: offset,
        vaddr: offset,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: 0,
        kind: EntryKind::Program,
    });
    Some(out)
}

/// Size of `PebbleAppInfo` (124 bytes, packed).
const PEBBLE_APP_INFO_SIZE: usize = 124;

/// Validate a Pebble resource pack with the given table size
/// (`read_resource_pack_with_table`); returns the content start on
/// success.
fn pebble_pack(data: &[u8], table_size: u32) -> Option<u64> {
    let content_start = 12u64 + table_size as u64 * 16;
    if (data.len() as u64) < content_start {
        return None;
    }
    let num_files = rd32le0(data, 0);
    if num_files > table_size {
        return None;
    }
    let content_size = data.len() as u64 - content_start;
    let mut max_end = 0u64;
    for i in 0..num_files {
        let at = 12 + i as usize * 16;
        if rd32le0(data, at) != i + 1 {
            return None;
        }
        let end = rd32le0(data, at + 4) as u64 + rd32le0(data, at + 8) as u64;
        if end > content_size {
            return None;
        }
        max_end = max_end.max(end);
    }
    for i in num_files..table_size {
        let at = 12 + i as usize * 16;
        match data.get(at..at + 16) {
            Some(b) if b.iter().all(|&x| x == 0) => {}
            _ => return None,
        }
    }
    if max_end != content_size {
        return None;
    }
    Some(content_start)
}

/// True when `data` is a Pebble watch app or resource pack
/// (`libr/bin/p/bin_pebble.c`): the `PBLAPP` magic, or a valid
/// resource pack with a 256- or 512-entry table.
fn is_pebble(data: &[u8]) -> bool {
    (data.len() >= 8 && &data[..8] == b"PBLAPP\0\0")
        || pebble_pack(data, 256).is_some()
        || pebble_pack(data, 512).is_some()
}

/// MobiCore Load Format header (`libr/bin/p/bin_mclf.c`).
/// `MCLF` is little-endian, `FLCM` big-endian.
struct MclfHeader {
    be: bool,
    version: u32,
    text_va: u32,
    text_len: u32,
    data_va: u32,
    data_len: u32,
    bss_len: u32,
    entry: u32,
    mc_lib_entry: u32,
}

fn mclf_rd32(data: &[u8], off: usize, be: bool) -> u32 {
    if be {
        rd32be0(data, off)
    } else {
        rd32le0(data, off)
    }
}

/// Parse the MCLF header (`parse_header`); `None` when the file is
/// too short or the magic is not `MCLF`/`FLCM`.
fn mclf_parse_header(data: &[u8]) -> Option<MclfHeader> {
    if data.len() < 0x48 {
        return None;
    }
    let be = if &data[..4] == b"MCLF" {
        false
    } else if &data[..4] == b"FLCM" {
        true
    } else {
        return None;
    };
    let mut h = MclfHeader {
        be,
        version: mclf_rd32(data, 0x4, be),
        text_va: mclf_rd32(data, 0x30, be),
        text_len: mclf_rd32(data, 0x34, be),
        data_va: mclf_rd32(data, 0x38, be),
        data_len: mclf_rd32(data, 0x3c, be),
        bss_len: mclf_rd32(data, 0x40, be),
        entry: mclf_rd32(data, 0x44, be),
        mc_lib_entry: 0,
    };
    // The text header (descriptor) at 0x80 is only read when the
    // file is at least 0xa4 bytes; the service version at 0x48 when
    // it is at least 0x4c. Neither value is surfaced, but the
    // mcLibEntry it carries becomes a symbol.
    if data.len() >= 0xa4 {
        h.mc_lib_entry = mclf_rd32(data, 0x8c, be);
    }
    Some(h)
}

/// The reference `check`: magic, sane sizes against the file size,
/// a mapped entry point, and a known version.
fn is_mclf(data: &[u8]) -> bool {
    let Some(h) = mclf_parse_header(data) else {
        return false;
    };
    let fsz = data.len() as u64;
    if h.text_len == 0 || h.data_len as u64 > fsz || h.text_len as u64 > fsz {
        return false;
    }
    if h.text_len as u64 + h.data_len as u64 > fsz {
        return false;
    }
    if h.text_va == 0 || h.entry == 0 {
        return false;
    }
    h.version >= 0x20001
}

/// MobiCore API ordinals (`mc_api_list`): the full import table the
/// reference emits for every MCLF file, in table order.
const MCLF_API: &[(u32, &str)] = &[
    (0x80000000, "mcLib_init"),
    (0, "tlApiNOP"),
    (1, "tlApiGetVersion"),
    (2, "tlApiGetMobicoreVersion"),
    (3, "tlApiGetPlatformInfo"),
    (4, "tlApiExit"),
    (5, "tlApiLogvPrintf"),
    (6, "tlApiWaitNotification"),
    (7, "tlApiNotify"),
    (8, "tlApi_callDriver"),
    (9, "tlApiWrapObjectExt"),
    (10, "tlApiUnwrapObjectExt"),
    (11, "tlApiGetSuid"),
    (12, "tlApiSecSPICmd"),
    (13, "tlApiCrAbort"),
    (14, "tlApiRandomGenerateData"),
    (15, "tlApiGenerateKeyPair"),
    (16, "tlApiCipherInitWithData"),
    (17, "tlApiCipherUpdate"),
    (18, "tlApiCipherDoFinal"),
    (19, "tlApiSignatureInitWithData"),
    (20, "tlApiSignatureUpdate"),
    (21, "tlApiSignatureSign"),
    (22, "tlApiSignatureVerify"),
    (23, "tpiApiMessageDigestInitWithData"),
    (24, "tlApiMessageDigestUpdate"),
    (25, "tlApiMessageDigestDoFinal"),
    (26, "tlApiGetVirtMemType"),
    (27, "tlApiDeriveKey"),
    (28, "tlApiMalloc"),
    (29, "tlApiRealloc"),
    (30, "tlApiFree"),
    (43, "tlApiGetIDs"),
    (83, "tlApiRandomGenerateData_wrap"),
    (84, "tlApiCrash"),
    (85, "tlApiEndorse"),
    (86, "tlApiTuiGetScreenInfo"),
    (87, "tlApiTuiOpenSession"),
    (88, "tlApiTuiCloseSession"),
    (89, "tlApiTuiSetImage"),
    (90, "tlApiTuiGetTouchEvent"),
    (91, "tlApiTuiGetTouchEventsLoop"),
    (92, "tlApiDrmProcessContent"),
    (93, "tlApiDrmOpenSession"),
    (94, "tlApiDrmCloseSession"),
    (95, "tlApiDrmCheckLink"),
    (96, "tlApiDeriveKey_wrapper"),
    (97, "tlApiUnwrapObjectExt_wrapper"),
    (98, "tlApiGetSecureTimestamp"),
    (0x1000, "drApiGetVersion"),
    (0x1001, "drApiExit"),
    (0x1002, "drApiMapPhys"),
    (0x1003, "drApiUnmap"),
    (0x1004, "drApiMapPhysPage4KBWithHardware"),
    (0x1005, "drApiMapClient"),
    (0x1006, "drApiMapClientAndParams"),
    (0x1007, "drApiAddrTranslateAndCheck"),
    (0x1008, "drApiGetTaskid"),
    (0x1009, "drApiTaskidGetThreadid"),
    (0x100a, "drApiGetLocalThreadId"),
    (0x100b, "drApiStartThread"),
    (0x100c, "drApiStopThread"),
    (0x100d, "drApiResumeThread"),
    (0x100e, "drApiThreadSleep"),
    (0x100f, "drApiSetThreadPriority"),
    (0x1010, "drApiIntrAttach"),
    (0x1011, "drApiIntrDetach"),
    (0x1012, "drApiWaitForIntr"),
    (0x1013, "drApiTriggerIntr"),
    (0x1014, "drApiIpcWaitForMessage"),
    (0x1015, "drApiIpcCallToIPCH"),
    (0x1016, "drApiIpcSignal"),
    (0x1017, "drApiIpcSigWait"),
    (0x1018, "drApiNotify"),
    (0x1019, "drApiSystemCtrl"),
    (0x101b, "drApiVirt2Phys"),
    (0x101c, "drApiCacheDataClean"),
    (0x101d, "drApiCacheDataCleanAndInvalidate"),
    (0x101e, "drApiNotifyClient"),
    (0x101f, "drApiThreadExRegs"),
    (0x1020, "drApiInstallFc"),
    (0x1021, "drApiIpcUnknownMessage"),
    (0x1022, "drApiIpcUnknownException"),
    (0x1023, "drApiGetPhysMemType"),
    (0x1024, "drApiGetClientRootAndSpId"),
    (0x1025, "drApiCacheDataCleanRange"),
    (0x1026, "drApiCacheDataCleanAndInvalidateRange"),
    (0x1027, "drApiMapPhys64"),
    (0x1028, "drApiMapPhys64_2"),
    (0x1029, "drApiVirt2Phys64"),
    (0x102a, "drApiGetPhysMemType64"),
    (0x102b, "drApiUpdateNotificationThread"),
    (0x102c, "drApiRestartThread"),
    (0x102d, "drApiGetSecureTimestamp"),
    (0x102e, "drApiFastCall"),
    (0x102f, "drApiGetClientUuid"),
    (0x1031, "drApiMapVirtBuf"),
    (0x1032, "drApiUnmapPhys2"),
    (0x1033, "drApiMapPhys2"),
    (0x1034, "drApiUnmapVirtBuf2"),
];

/// MobiCore Load Format trustlet/driver (`libr/bin/p/bin_mclf.c`):
/// `.text`/`.data`/`.bss` sections, `_start` plus header anchors
/// (and `mcLibEntry` when present) as symbols, the full MobiCore
/// API table as imports, one entry at the (Thumb-cleared) entry
/// point. The reference's `size()` (text_len + data_len) is not
/// modelled: the session uses the file size.
fn from_mclf(data: &[u8]) -> Option<BinFile> {
    let h = mclf_parse_header(data)?;
    if !is_mclf(data) {
        return None;
    }
    let entry = h.entry & !1;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Mclf,
            arch: Arch::Arm,
            bits: 32,
            endian: if h.be { Endian::Big } else { Endian::Little },
            entry: entry as u64,
            is_lib: false,
            thumb: h.entry & 1 != 0,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    // The reference sets has_strings on .text and .data.
    let mut sec = |name: &str, paddr: u64, vaddr: u64, size: u64, vsize: u64, perm: Perm| {
        out.sections.push(Section {
            name: name.to_string(),
            vaddr,
            paddr,
            size,
            vsize,
            perm,
            flags: 0,
            is_segment: false,
            is_data: true,
        });
    };
    sec(
        ".text",
        0,
        h.text_va as u64,
        h.text_len as u64,
        h.text_len as u64,
        Perm::RX,
    );
    let mut data_perm = Perm::R;
    if h.data_len != 0 {
        data_perm.0 |= Perm::W.0;
    }
    sec(
        ".data",
        h.text_len as u64,
        h.data_va as u64,
        h.data_len as u64,
        h.data_len as u64,
        data_perm,
    );
    if h.bss_len != 0 {
        sec(
            ".bss",
            0,
            h.data_va as u64 + h.data_len as u64,
            0,
            h.bss_len as u64,
            Perm::RW,
        );
    }
    let start_paddr = if entry >= h.text_va {
        (entry - h.text_va) as u64
    } else {
        0
    };
    // Symbol addresses are virtual; the reference also records
    // file offsets (0 for _start/__mclf_header, 0x80 for the
    // descriptor), which this model does not carry.
    for (name, vaddr, kind) in [
        ("_start", entry as u64, SymbolKind::Func),
        ("__mclf_header", h.text_va as u64, SymbolKind::Object),
        (
            "__mclf_text_descriptor",
            h.text_va as u64 + 0x80,
            SymbolKind::Object,
        ),
    ] {
        out.symbols.push(Symbol {
            name: name.to_string(),
            addr: vaddr,
            size: 0,
            kind,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    if h.mc_lib_entry != 0 {
        let vaddr = (h.mc_lib_entry & !1) as u64;
        out.symbols.push(Symbol {
            name: "mcLibEntry".to_string(),
            addr: vaddr,
            size: 0,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    for &(ord, name) in MCLF_API {
        let lib = if ord == 0x80000000 {
            "mclib"
        } else if ord >= 0x1000 {
            "drApi"
        } else {
            "tlApi"
        };
        out.imports.push(Import {
            name: name.to_string(),
            lib: lib.to_string(),
            addr: 0,
        });
    }
    out.entries.push(Entry::program(start_paddr, entry as u64));
    Some(out)
}

// --- Apple C4000 GNS1 / FTAB (bin_gns1.c, bin_ftab.c) ---

const GNS1_SEGMENT_ENTRY_SIZE: u64 = 12;
const GNS1_MIN_FILE_SIZE: u64 = 64;
const GNS1_FTAB_HEADER_SIZE: u64 = 0x30;
const GNS1_FTAB_MAGIC_OFFSET: usize = 0x20;
const GNS1_FTAB_ENTRY_COUNT_OFFSET: usize = 0x28;
const GNS1_FTAB_ENTRY_OFFSET: usize = 0x30;
const GNS1_FTAB_ENTRY_SIZE: u64 = 16;
const GNS1_FTAB_MAX_ENTRIES: u32 = 4096;
const GNS1_REGION1_BASE: u32 = 0x12000000;
const GNS1_REGION2_BASE: u32 = 0x15000000;
const GNS1_REGION2_END: u32 = 0x16000000;
const GNS1_INTERNAL_BASE: u64 = 0x10000000;
const GNS1_ADDRMASK: u32 = 0xFFFFFF;
const GNS1_MAX_VALID_SEGMENTS: usize = 1000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gns1SegType {
    Text,
    Data,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gns1Region {
    Unknown,
    A,
    B,
}

#[derive(Clone, Copy)]
struct Gns1Segment {
    size: u32,
    paddr: u32,
    offset: u32,
    seg_type: Gns1SegType,
    region: Gns1Region,
}

#[derive(Clone)]
struct Gns1FtabEntry {
    tag: [u8; 4],
    offset: u32,
    size: u32,
}

fn gns1_region(pa: u32) -> Gns1Region {
    if (GNS1_REGION1_BASE..GNS1_REGION2_BASE).contains(&pa) {
        Gns1Region::A
    } else if (GNS1_REGION2_BASE..GNS1_REGION2_END).contains(&pa) {
        Gns1Region::B
    } else {
        Gns1Region::Unknown
    }
}

fn gns1_translate_vaddr(paddr: u32) -> u64 {
    if gns1_region(paddr & 0xFF000000) == Gns1Region::A {
        GNS1_INTERNAL_BASE + (paddr & GNS1_ADDRMASK) as u64
    } else {
        paddr as u64
    }
}

fn gns1_is_erased(e: &Gns1Segment) -> bool {
    e.size == u32::MAX && e.paddr == u32::MAX && e.offset == u32::MAX
}

fn gns1_is_first_segment(e: &Gns1Segment) -> bool {
    !gns1_is_erased(e) && e.seg_type == Gns1SegType::Text && e.region != Gns1Region::Unknown
}

fn gns1_is_valid_segment(e: &Gns1Segment, image_size: u64, min_offset: u64) -> bool {
    if e.size == 0 || gns1_is_erased(e) || e.region == Gns1Region::Unknown {
        return false;
    }
    let size = e.size as u64;
    let off = e.offset as u64;
    size <= image_size && off >= min_offset && off < image_size && off <= image_size - size
}

fn gns1_parse_segment(data: &[u8], base: u64, off: &mut u64) -> Option<Gns1Segment> {
    let at = base.checked_add(*off)? as usize;
    data.get(at..at + GNS1_SEGMENT_ENTRY_SIZE as usize)?;
    let size = rd32le0(data, at);
    let paddr = rd32le0(data, at + 4);
    let offset = rd32le0(data, at + 8);
    *off += GNS1_SEGMENT_ENTRY_SIZE;
    Some(Gns1Segment {
        size,
        paddr,
        offset,
        seg_type: if paddr & GNS1_ADDRMASK == 0 {
            Gns1SegType::Text
        } else {
            Gns1SegType::Data
        },
        region: gns1_region(paddr),
    })
}

fn gns1_is_zero_filled(data: &[u8], base: u64, off: u64, end: u64) -> bool {
    if base.checked_add(end).is_none() {
        return false;
    }
    let start = match base.checked_add(off) {
        Some(v) => v as usize,
        None => return false,
    };
    let stop = match base.checked_add(end) {
        Some(v) => v as usize,
        None => return false,
    };
    match data.get(start..stop) {
        Some(b) => b.iter().all(|&x| x == 0),
        None => false,
    }
}

/// Parse a GNS1 segment table at `base` covering `image_size`
/// bytes (`parse_segment_table`); returns the segments and the
/// table size (`data_start`, the first segment's data offset).
fn gns1_parse_segment_table(
    data: &[u8],
    base: u64,
    image_size: u64,
) -> Option<(Vec<Gns1Segment>, u64)> {
    if image_size < GNS1_MIN_FILE_SIZE {
        return None;
    }
    let buf_size = data.len() as u64;
    if base > buf_size || image_size > buf_size - base {
        return None;
    }
    let mut off = 0u64;
    let first = gns1_parse_segment(data, base, &mut off)?;
    if !gns1_is_first_segment(&first) {
        return None;
    }
    let data_start = first.offset as u64;
    if data_start < 0x64 || !gns1_is_valid_segment(&first, image_size, data_start) {
        return None;
    }
    off = 0;
    let mut segments = Vec::new();
    let mut terminated = false;
    while off < data_start {
        if segments.len() > GNS1_MAX_VALID_SEGMENTS {
            return None;
        }
        if data_start - off < GNS1_SEGMENT_ENTRY_SIZE {
            terminated = gns1_is_zero_filled(data, base, off, data_start);
            off = data_start;
            break;
        }
        let entry = gns1_parse_segment(data, base, &mut off)?;
        if off > data_start {
            return None;
        }
        if gns1_is_erased(&entry) {
            terminated = true;
            break;
        }
        if entry.size == 0 {
            if entry.paddr != 0 || entry.offset != 0 {
                return None;
            }
            terminated = true;
            break;
        }
        if !gns1_is_valid_segment(&entry, image_size, data_start) {
            return None;
        }
        segments.push(entry);
    }
    if !terminated || segments.is_empty() || !gns1_is_zero_filled(data, base, off, data_start) {
        return None;
    }
    Some((segments, data_start))
}

/// Parse the FTAB header (`parse_ftab` in bin_gns1.c): the
/// `rkosftab` magic, entry count, and every entry's bounds. On
/// success returns the entries plus the base/size of the `GNS1`
/// entry (the LAST one wins, as in bin_gns1.c — bin_ftab.c takes
/// the first instead).
fn gns1_parse_ftab(data: &[u8]) -> Option<(Vec<Gns1FtabEntry>, u64, u64, u32)> {
    if data.len() < GNS1_FTAB_ENTRY_OFFSET + GNS1_FTAB_ENTRY_SIZE as usize {
        return None;
    }
    if &data[GNS1_FTAB_MAGIC_OFFSET..GNS1_FTAB_MAGIC_OFFSET + 8] != b"rkosftab" {
        return None;
    }
    let buf_size = data.len() as u64;
    let n_entries = rd32le0(data, GNS1_FTAB_ENTRY_COUNT_OFFSET);
    let zero = rd32le0(data, GNS1_FTAB_ENTRY_COUNT_OFFSET + 4);
    if n_entries == 0 || n_entries > GNS1_FTAB_MAX_ENTRIES || zero != 0 {
        return None;
    }
    let table_size = n_entries as u64 * GNS1_FTAB_ENTRY_SIZE;
    if table_size > buf_size - GNS1_FTAB_ENTRY_OFFSET as u64 {
        return None;
    }
    let mut entries = Vec::with_capacity(n_entries as usize);
    let (mut base, mut image_size) = (0u64, 0u64);
    let mut off = GNS1_FTAB_ENTRY_OFFSET as u64;
    for _ in 0..n_entries {
        let at = off as usize;
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&data[at..at + 4]);
        let entry_off = rd32le0(data, at + 4);
        let entry_size = rd32le0(data, at + 8);
        if entry_off as u64 > buf_size || entry_size as u64 > buf_size - entry_off as u64 {
            return None;
        }
        entries.push(Gns1FtabEntry {
            tag,
            offset: entry_off,
            size: entry_size,
        });
        if &tag == b"GNS1" {
            if entry_size == 0 {
                return None;
            }
            base = entry_off as u64;
            image_size = entry_size as u64;
        }
        off += GNS1_FTAB_ENTRY_SIZE;
    }
    if image_size == 0 {
        return None;
    }
    Some((entries, base, image_size, n_entries))
}

/// A parsed GNS1 image: bare or FTAB-wrapped (`parse_gns1`).
struct Gns1Image {
    segments: Vec<Gns1Segment>,
    ftab_entries: Vec<Gns1FtabEntry>,
    base_offset: u64,
    table_size: u64,
    is_ftab: bool,
}

fn gns1_parse(data: &[u8]) -> Option<Gns1Image> {
    let buf_size = data.len() as u64;
    if let Some((segments, table_size)) = gns1_parse_segment_table(data, 0, buf_size) {
        return Some(Gns1Image {
            segments,
            ftab_entries: Vec::new(),
            base_offset: 0,
            table_size,
            is_ftab: false,
        });
    }
    let (ftab_entries, base, image_size, _) = gns1_parse_ftab(data)?;
    let (segments, table_size) = gns1_parse_segment_table(data, base, image_size)?;
    Some(Gns1Image {
        segments,
        ftab_entries,
        base_offset: base,
        table_size,
        is_ftab: true,
    })
}

/// True when `data` holds a bare GNS1 segment table at offset 0
/// (`check_buffer` in bin_gns1.c — the FTAB-wrapped form is NOT
/// accepted by the gns1 `check`, only by `load`).
fn is_gns1(data: &[u8]) -> bool {
    gns1_parse_segment_table(data, 0, data.len() as u64).is_some()
}

/// The lowest-paddr TEXT segment per region, in region order
/// (the reference `entries` callbacks for both gns1 and ftab).
fn gns1_entries(img: &Gns1Image) -> Vec<Entry> {
    let mut out = Vec::new();
    for region in [Gns1Region::A, Gns1Region::B] {
        let best = img
            .segments
            .iter()
            .filter(|e| e.seg_type == Gns1SegType::Text && e.region == region)
            .min_by_key(|e| e.paddr);
        if let Some(e) = best {
            out.push(Entry::program(
                img.base_offset + e.offset as u64,
                gns1_translate_vaddr(e.paddr),
            ));
        }
    }
    out
}

fn gns1_section(out: &mut BinFile, name: String, paddr: u64, size: u64, vaddr: u64, perm: Perm) {
    out.sections.push(Section {
        name,
        vaddr,
        paddr,
        size,
        vsize: size,
        perm,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
}

/// Apple C4000 baseband firmware (`libr/bin/p/bin_gns1.c`): a
/// `gns1_segments` table section plus one section per segment
/// (`region_[ab]_text|data_N`), entries at the lowest TEXT segment
/// of each region. FTAB-wrapped images also expose the FTAB header,
/// entry table and per-entry sections.
fn from_gns1(data: &[u8]) -> Option<BinFile> {
    let img = gns1_parse(data)?;
    if img.segments.is_empty() {
        return None;
    }
    let entries = gns1_entries(&img);
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Gns1,
            arch: Arch::Arc,
            bits: 16,
            endian: Endian::Little,
            entry: entries.first().map(|e| e.vaddr).unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    if img.is_ftab {
        gns1_section(
            &mut out,
            "ftab_header".to_string(),
            0,
            GNS1_FTAB_HEADER_SIZE,
            0,
            Perm::R,
        );
        gns1_section(
            &mut out,
            "ftab_entries".to_string(),
            GNS1_FTAB_ENTRY_OFFSET as u64,
            img.ftab_entries.len() as u64 * GNS1_FTAB_ENTRY_SIZE,
            GNS1_FTAB_ENTRY_OFFSET as u64,
            Perm::R,
        );
        for fe in &img.ftab_entries {
            let tag = String::from_utf8_lossy(&fe.tag).into_owned();
            gns1_section(
                &mut out,
                format!("ftab_{tag}"),
                fe.offset as u64,
                fe.size as u64,
                fe.offset as u64,
                Perm::R,
            );
        }
    }
    gns1_section(
        &mut out,
        "gns1_segments".to_string(),
        img.base_offset,
        img.table_size,
        img.base_offset,
        Perm::R,
    );
    for (idx, e) in img.segments.iter().enumerate() {
        let seg_type = if e.seg_type == Gns1SegType::Text {
            "text"
        } else {
            "data"
        };
        let name = match e.region {
            Gns1Region::A => format!("region_a_{seg_type}_{idx}"),
            Gns1Region::B => format!("region_b_{seg_type}_{idx}"),
            Gns1Region::Unknown => format!("{seg_type}_{idx}"),
        };
        gns1_section(
            &mut out,
            name,
            img.base_offset + e.offset as u64,
            e.size as u64,
            gns1_translate_vaddr(e.paddr),
            if e.seg_type == Gns1SegType::Text {
                Perm::RX
            } else {
                Perm::RW
            },
        );
    }
    out.entries = entries;
    Some(out)
}

// --- Apple C4000 FTAB container (bin_ftab.c) ---

/// Validate and parse the FTAB entry table
/// (`parse_ftab_entries` in bin_ftab.c): the `rkosftab` magic,
/// entry count, printable 4-byte tags, zero `zero` fields, and
/// every entry in bounds. Unlike bin_gns1.c's copy, the tag
/// bytes must be printable and the entry `zero` field must be 0.
fn ftab_parse_entries(data: &[u8]) -> Option<Vec<Gns1FtabEntry>> {
    if data.len() < GNS1_FTAB_HEADER_SIZE as usize
        || &data[GNS1_FTAB_MAGIC_OFFSET..GNS1_FTAB_MAGIC_OFFSET + 8] != b"rkosftab"
    {
        return None;
    }
    let buf_size = data.len() as u64;
    let n_entries = rd32le0(data, GNS1_FTAB_ENTRY_COUNT_OFFSET);
    let zero = rd32le0(data, GNS1_FTAB_ENTRY_COUNT_OFFSET + 4);
    if n_entries == 0 || n_entries > GNS1_FTAB_MAX_ENTRIES || zero != 0 {
        return None;
    }
    let table_size = n_entries as u64 * GNS1_FTAB_ENTRY_SIZE;
    if table_size > buf_size - GNS1_FTAB_ENTRY_OFFSET as u64 {
        return None;
    }
    let mut entries = Vec::with_capacity(n_entries as usize);
    let mut off = GNS1_FTAB_ENTRY_OFFSET as u64;
    for _ in 0..n_entries {
        let at = off as usize;
        let tag = &data[at..at + 4];
        if !tag.iter().all(|&c| (0x20..=0x7e).contains(&c)) {
            return None;
        }
        let mut tag_arr = [0u8; 4];
        tag_arr.copy_from_slice(tag);
        let entry = Gns1FtabEntry {
            tag: tag_arr,
            offset: rd32le0(data, at + 4),
            size: rd32le0(data, at + 8),
        };
        if rd32le0(data, at + 12) != 0
            || entry.offset as u64 > buf_size
            || entry.size as u64 > buf_size - entry.offset as u64
        {
            return None;
        }
        entries.push(entry);
        off += GNS1_FTAB_ENTRY_SIZE;
    }
    Some(entries)
}

fn is_ftab(data: &[u8]) -> bool {
    ftab_parse_entries(data).is_some()
}

/// Per-tag section hint (`section_hint` in bin_ftab.c): known
/// ARM firmware blobs get an executable section (and drive the
/// file's arch/bits when there is no GNS1 image).
fn ftab_section_hint(tag: &[u8; 4]) -> (Option<Arch>, u32, Perm) {
    let tag = tag as &[u8];
    if tag == b"illb"
        || tag == b"rkos"
        || tag == b"rkol"
        || tag == b"l1cs"
        || tag == b"cdpd"
        || tag == b"cdpu"
        || tag == b"sbd1"
    {
        (Some(Arch::Arm), 64, Perm::RX)
    } else if tag == b"cdph" || tag == b"pmfw" || tag == b"apmu" {
        (Some(Arch::Arm), 32, Perm::RX)
    } else {
        (None, 0, Perm::R)
    }
}

/// Apple C4000 FTAB firmware container (`libr/bin/p/bin_ftab.c`):
/// header + entry-table sections, one section per entry (named
/// `ftab_<tag>_<idx>`), and, when a `GNS1` entry holds a valid
/// segment table, the GNS1 sections and entries (named with a
/// `gns1_` prefix). With no GNS1 the arch/bits come from the
/// first ARM-hinted entry, else arch `any` and bits 0.
///
/// NOTE: the installed reference 6.2.7 does not register this
/// plugin — `libr/config.h` lists gns1 and mclf but no ftab, and
/// `rabin2 -L` shows only the `xtr .ftab` extractor — so there is
/// no live reference binary to diff against. This parser follows
/// bin_ftab.c line by line and is verified by repo tests on
/// synthetic fixtures instead.
fn from_ftab(data: &[u8]) -> Option<BinFile> {
    let entries = ftab_parse_entries(data)?;
    let mut gns1: Option<Gns1Image> = None;
    for fe in &entries {
        if &fe.tag != b"GNS1" {
            continue;
        }
        if let Some((segments, table_size)) =
            gns1_parse_segment_table(data, fe.offset as u64, fe.size as u64)
        {
            gns1 = Some(Gns1Image {
                segments,
                ftab_entries: Vec::new(),
                base_offset: fe.offset as u64,
                table_size,
                is_ftab: true,
            });
        }
        break;
    }
    let (arch, bits) = if gns1.is_some() {
        (Arch::Arc, 16u32)
    } else {
        let mut found = (Arch::Any, 0u32);
        for fe in &entries {
            let (arch, bits, _) = ftab_section_hint(&fe.tag);
            if let Some(arch) = arch {
                found = (arch, bits);
                break;
            }
        }
        found
    };
    let ftab_entries = gns1.as_ref().map(gns1_entries).unwrap_or_default();
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Ftab,
            arch,
            bits,
            endian: Endian::Little,
            entry: ftab_entries.first().map(|e| e.vaddr).unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    gns1_section(
        &mut out,
        "ftab_header".to_string(),
        0,
        GNS1_FTAB_HEADER_SIZE,
        0,
        Perm::R,
    );
    gns1_section(
        &mut out,
        "ftab_entries".to_string(),
        GNS1_FTAB_ENTRY_OFFSET as u64,
        entries.len() as u64 * GNS1_FTAB_ENTRY_SIZE,
        GNS1_FTAB_ENTRY_OFFSET as u64,
        Perm::R,
    );
    for (idx, fe) in entries.iter().enumerate() {
        let tag = String::from_utf8_lossy(&fe.tag).into_owned();
        let (_, _, perm) = ftab_section_hint(&fe.tag);
        gns1_section(
            &mut out,
            format!("ftab_{tag}_{idx}"),
            fe.offset as u64,
            fe.size as u64,
            fe.offset as u64,
            perm,
        );
    }
    if let Some(img) = &gns1 {
        gns1_section(
            &mut out,
            "gns1_segments".to_string(),
            img.base_offset,
            img.table_size,
            img.base_offset,
            Perm::R,
        );
        for (idx, e) in img.segments.iter().enumerate() {
            let seg_type = if e.seg_type == Gns1SegType::Text {
                "text"
            } else {
                "data"
            };
            let name = match e.region {
                Gns1Region::A => format!("gns1_region_a_{seg_type}_{idx}"),
                Gns1Region::B => format!("gns1_region_b_{seg_type}_{idx}"),
                Gns1Region::Unknown => format!("gns1_{seg_type}_{idx}"),
            };
            gns1_section(
                &mut out,
                name,
                img.base_offset + e.offset as u64,
                e.size as u64,
                gns1_translate_vaddr(e.paddr),
                if e.seg_type == Gns1SegType::Text {
                    Perm::RX
                } else {
                    Perm::RW
                },
            );
        }
    }
    out.entries = ftab_entries;
    Some(out)
}

// --- Nintendo Wii REL (bin_rel.c) ---

const REL_MAX_SECTION_COUNT: u32 = 128;
const REL_MAX_IMP_COUNT: u32 = 128;
const REL_MAX_RELOC_COUNT: u64 = 1 << 26;

/// The reference loads REL files at base address `UT64_MAX`
/// (the plugin's `baddr` callback returns the unset `bo->baddr`),
/// so every virtual address is the file offset minus one
/// (wrapping): `rabin2 -S` shows text_0 at vaddr 0xff for paddr
/// 0x100. All REL vaddr math below uses wrapping arithmetic
/// against this base.
const REL_BADDR: u64 = u64::MAX;

const REL_R_PPC_ADDR32: u8 = 1;
const REL_R_PPC_ADDR24: u8 = 2;
const REL_R_PPC_ADDR16_LO: u8 = 4;
const REL_R_PPC_ADDR16_HI: u8 = 5;
const REL_R_PPC_ADDR16_HA: u8 = 6;
const REL_R_PPC_REL24: u8 = 10;
const REL_R_RVL_SECT: u8 = 202;
const REL_R_RVL_STOP: u8 = 203;

struct RelHeader {
    module_id: u32,
    num_sections: u32,
    section_table_paddr: u32,
    module_version: u32,
    imp_table_paddr: u32,
    imp_table_size: u32,
    prolog_section: u8,
    epilog_section: u8,
    unresolved_section: u8,
    prolog_offset: u32,
    epilog_offset: u32,
    unresolved_offset: u32,
}

#[derive(Clone, Copy)]
struct RelSection {
    offset_packed: u32,
    size: u32,
}

impl RelSection {
    fn paddr(&self) -> u32 {
        self.offset_packed & 0xFFFFFFFC
    }
    fn is_executable(&self) -> bool {
        self.offset_packed & 1 != 0
    }
}

#[derive(Clone, Copy)]
struct RelImp {
    module: u32,
    relocs_paddr: u32,
}

#[derive(Clone, Copy)]
struct RelReloc {
    offset: u16,
    reloc_type: u8,
    section: u8,
    addend: u32,
}

struct RelFile {
    header: RelHeader,
    sections: Vec<RelSection>,
    /// Virtual address per section index (0 for sections that
    /// were skipped: empty, or a duplicate bss).
    section_vaddrs: Vec<u64>,
    imps: Vec<RelImp>,
    relocs: Vec<Vec<RelReloc>>,
}

/// Read the REL header (`load_rel_header`); `None` under 64 bytes.
fn rel_parse_header(data: &[u8]) -> Option<RelHeader> {
    if data.len() < 64 {
        return None;
    }
    Some(RelHeader {
        module_id: rd32be0(data, 0x00),
        num_sections: rd32be0(data, 0x0c),
        section_table_paddr: rd32be0(data, 0x10),
        module_version: rd32be0(data, 0x1c),
        imp_table_paddr: rd32be0(data, 0x28),
        imp_table_size: rd32be0(data, 0x2c),
        prolog_section: data[0x30],
        epilog_section: data[0x31],
        unresolved_section: data[0x32],
        prolog_offset: rd32be0(data, 0x34),
        epilog_offset: rd32be0(data, 0x38),
        unresolved_offset: rd32be0(data, 0x3c),
    })
}

/// Count the relocs in one table (`load_reloc_table` with a NULL
/// output): entries until the STOP entry, a short read, or the
/// cap. The count excludes the STOP entry itself.
fn rel_count_relocs(data: &[u8], addr: u64) -> usize {
    let mut count = 0usize;
    let mut at = addr as usize;
    while (count as u64) < REL_MAX_RELOC_COUNT {
        let Some(b) = data.get(at..at + 8) else {
            break;
        };
        if b[2] == REL_R_RVL_STOP {
            break;
        }
        count += 1;
        at += 8;
    }
    count
}

fn rel_read_reloc(data: &[u8], at: usize) -> Option<RelReloc> {
    let b = data.get(at..at + 8)?;
    Some(RelReloc {
        offset: u16::from_be_bytes([b[0], b[1]]),
        reloc_type: b[2],
        section: b[3],
        addend: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
    })
}

/// Load a REL file (`load` in bin_rel.c): header, section table,
/// import table (sorted by reloc-table address, overlapping
/// tables skipped), and every import's reloc subtable. `None`
/// when the header or section table cannot be read.
fn rel_load(data: &[u8]) -> Option<RelFile> {
    let mut header = rel_parse_header(data)?;
    // Version 3 reads a 12-byte extension at 0x40; the values
    // are unused, but a short file fails the load.
    if header.module_version == 3 && data.len() < 0x4c {
        return None;
    }
    if header.num_sections > REL_MAX_SECTION_COUNT {
        header.num_sections = REL_MAX_SECTION_COUNT;
    }
    let nsec = header.num_sections as usize;
    let table_at = header.section_table_paddr as usize;
    let table = data.get(table_at..table_at.checked_add(nsec * 8)?)?;
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        sections.push(RelSection {
            offset_packed: u32::from_be_bytes([
                table[i * 8],
                table[i * 8 + 1],
                table[i * 8 + 2],
                table[i * 8 + 3],
            ]),
            size: u32::from_be_bytes([
                table[i * 8 + 4],
                table[i * 8 + 5],
                table[i * 8 + 6],
                table[i * 8 + 7],
            ]),
        });
    }
    let mut num_imps = (header.imp_table_size / 8) as usize;
    if num_imps > REL_MAX_IMP_COUNT as usize {
        num_imps = REL_MAX_IMP_COUNT as usize;
    }
    let mut imps = vec![
        RelImp {
            module: 0,
            relocs_paddr: 0
        };
        num_imps
    ];
    for (i, imp) in imps.iter_mut().enumerate() {
        // The reference ignores a short imp-table read, leaving
        // the rest of the entries zeroed (module 0, no relocs).
        let at = header.imp_table_paddr as usize + i * 8;
        if let Some(b) = data.get(at..at + 8) {
            imp.module = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            imp.relocs_paddr = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        }
    }
    // Walk the tables in file order so shared or overlapping ones
    // are loaded only once (qsort by relocs_paddr).
    imps.sort_by_key(|i| i.relocs_paddr);
    let mut relocs: Vec<Vec<RelReloc>> = vec![Vec::new(); num_imps];
    let mut loaded_end = 0u64;
    for i in 0..num_imps {
        let paddr = imps[i].relocs_paddr as u64;
        if paddr == 0 || paddr < loaded_end {
            continue;
        }
        let count = rel_count_relocs(data, paddr);
        loaded_end = paddr + (count as u64 + 1) * 8;
        let mut table = Vec::with_capacity(count);
        for j in 0..count {
            let Some(r) = rel_read_reloc(data, paddr as usize + j * 8) else {
                break;
            };
            table.push(r);
        }
        relocs[i] = table;
    }
    Some(RelFile {
        header,
        sections,
        section_vaddrs: vec![0; nsec],
        imps,
        relocs,
    })
}

/// The reference `check` (plus the `.rel` filename gate, which
/// this parser cannot see): a section count and a version, with
/// the section and import tables in bounds so stray headers do
/// not false-positive.
fn is_rel(data: &[u8]) -> bool {
    let Some(header) = rel_parse_header(data) else {
        return false;
    };
    if header.num_sections == 0 || header.module_version > 3 {
        return false;
    }
    let nsec = header.num_sections.min(REL_MAX_SECTION_COUNT) as usize;
    let table_at = header.section_table_paddr as usize;
    let Some(table) = data.get(table_at..table_at.saturating_add(nsec * 8)) else {
        return false;
    };
    if table.len() < nsec * 8 {
        return false;
    }
    for i in 0..nsec {
        let paddr = u32::from_be_bytes([
            table[i * 8],
            table[i * 8 + 1],
            table[i * 8 + 2],
            table[i * 8 + 3],
        ]) & 0xFFFFFFFC;
        let size = u32::from_be_bytes([
            table[i * 8 + 4],
            table[i * 8 + 5],
            table[i * 8 + 6],
            table[i * 8 + 7],
        ]);
        // A non-bss section holds file bytes; a bss section
        // (paddr 0) holds none.
        if paddr != 0 && (paddr as u64) + (size as u64) > data.len() as u64 {
            return false;
        }
    }
    let imp_at = header.imp_table_paddr as usize;
    let imp_size = header.imp_table_size as usize;
    !(imp_size > 0 && data.get(imp_at..imp_at.saturating_add(imp_size)).is_none())
}

/// Advance the reloc site `P` (`reloc_step_vaddr`): a SECT entry
/// resets it to the section's vaddr (0 aborts the walk), STOP
/// ends the walk, anything else adds the entry offset.
fn rel_step_vaddr(rel: &RelFile, reloc: &RelReloc, p: &mut u32) -> bool {
    if reloc.reloc_type == REL_R_RVL_SECT {
        let vaddr = rel
            .section_vaddrs
            .get(reloc.section as usize)
            .copied()
            .unwrap_or(0);
        if vaddr == 0 {
            return false;
        }
        *p = vaddr as u32;
    } else if reloc.reloc_type == REL_R_RVL_STOP {
        return false;
    } else {
        *p = p.wrapping_add(reloc.offset as u32);
    }
    true
}

/// Compute the reloc list (`relocs` in bin_rel.c, which runs the
/// patch walk with overlay writes stubbed out, so the list is
/// computed but no bytes are patched): one entry per applied
/// reloc, with the raw type as `kind` and the addend. The old
/// word at the site never matters for the list — the stubbed
/// walk never reads it — so no file reads happen here. Relocs
/// against other REL modules are skipped, as are unsupported
/// types (ADDR16, ADDR14, REL14, NONE, SECT).
fn rel_relocations(rel: &RelFile) -> Vec<Reloc> {
    let mut out = Vec::new();
    for i in 0..rel.imps.len() {
        let imp = &rel.imps[i];
        if imp.module != 0 && imp.module != rel.header.module_id {
            continue;
        }
        let mut p: u32 = 0;
        for reloc in &rel.relocs[i] {
            if !rel_step_vaddr(rel, reloc, &mut p) {
                break;
            }
            // A self-module reloc needs its section's vaddr (S);
            // an unknown section skips just this reloc.
            if imp.module != 0 {
                let s = rel
                    .section_vaddrs
                    .get(reloc.section as usize)
                    .copied()
                    .unwrap_or(0);
                if s == 0 {
                    continue;
                }
            }
            // Only the types the reference patches (ADDR32,
            // ADDR24, REL24, ADDR16_LO/HI/HA) produce entries;
            // NONE, SECT, ADDR16, ADDR14 and REL14 do not.
            if !matches!(
                reloc.reloc_type,
                REL_R_PPC_ADDR32
                    | REL_R_PPC_ADDR24
                    | REL_R_PPC_REL24
                    | REL_R_PPC_ADDR16_LO
                    | REL_R_PPC_ADDR16_HI
                    | REL_R_PPC_ADDR16_HA
            ) {
                continue;
            }
            out.push(Reloc {
                addr: p as u64,
                kind: reloc.reloc_type as u32,
                symbol: None,
                addend: Some(reloc.addend as i64),
            });
        }
    }
    out
}

/// Nintendo Wii relocatable module (`libr/bin/p/bin_rel.c`):
/// big-endian header, section table, import/reloc tables.
/// Sections are `text_N`/`data_N`/`bss` at vaddr paddr-1 (the
/// reference base address is UT64_MAX); symbols are the header
/// prolog/epilog/unresolved functions; relocations are computed
/// like the reference `relocs()` callback (no patching: this
/// parser has no IO overlay to write through).
fn from_rel(data: &[u8]) -> Option<BinFile> {
    let mut rel = rel_load(data)?;
    let file_size = data.len() as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Rel,
            arch: Arch::PowerPc,
            bits: 32,
            endian: Endian::Big,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let mut has_bss = false;
    for (i, sec) in rel.sections.iter().enumerate() {
        if sec.size == 0 {
            continue;
        }
        let paddr = sec.paddr() as u64;
        if paddr == 0 && has_bss {
            continue;
        }
        let (name, vaddr) = if paddr == 0 {
            has_bss = true;
            (
                "bss".to_string(),
                REL_BADDR.wrapping_add(file_size).wrapping_add(0x3c),
            )
        } else if sec.is_executable() {
            (format!("text_{i}"), REL_BADDR.wrapping_add(paddr))
        } else {
            (format!("data_{i}"), REL_BADDR.wrapping_add(paddr))
        };
        let perm = if sec.is_executable() {
            Perm::RWX
        } else {
            Perm::RW
        };
        rel.section_vaddrs[i] = vaddr;
        out.sections.push(Section {
            name,
            vaddr,
            paddr,
            size: sec.size as u64,
            vsize: sec.size as u64,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    let header = &rel.header;
    for (name, section, offset) in [
        ("prolog", header.prolog_section, header.prolog_offset),
        ("epilog", header.epilog_section, header.epilog_offset),
        (
            "unresolved",
            header.unresolved_section,
            header.unresolved_offset,
        ),
    ] {
        if section == 0 || section as usize >= rel.sections.len() {
            continue;
        }
        let paddr = rel.sections[section as usize].paddr() as u64 + offset as u64;
        out.symbols.push(Symbol {
            name: name.to_string(),
            addr: REL_BADDR.wrapping_add(paddr),
            size: 0,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    out.relocations = rel_relocations(&rel);
    Some(out)
}

/// Optional header of an XCOFF64 file (struct xcoff64_opt_hdr);
/// only the fields the plugin reads are kept.
#[derive(Default)]
struct Xcoff64OptHdr {
    text_start: u64,
    data_start: u64,
    sntext: u16,
    sndata: u16,
    tsize: u64,
    dsize: u64,
    entry: u64,
}

/// One XCOFF64 section header (struct xcoff64_scn_hdr); only the
/// fields the plugin reads are kept.
struct Xcoff64ScnHdr {
    name: [u8; 8],
    size: u64,
    scnptr: u64,
    flags: u32,
}

/// One XCOFF64 symbol-table entry (struct xcoff64_symbol); only
/// the fields the plugin reads are kept (`n_value` is ignored by
/// `_fill_bin_symbol`).
struct Xcoff64Sym {
    offset: u32,
    sclass: u8,
    numaux: u8,
}
/// `HUNK_HEADER` section covering the whole file, entry at the first
/// `HUNK_CODE` word (00 00 03 e9) found at offset >= 0x18 in the
/// first 1024 bytes, +8. No code word means no entry in the
/// reference; this port reports entry 0 then.
fn from_hunk(data: &[u8]) -> BinFile {
    let mut entry = 0u64;
    let read = data.len().min(1024);
    if read >= 4 {
        let last = read - 4;
        let mut addr = 0x18usize;
        while addr <= last {
            if data[addr..addr + 4] == [0x00, 0x00, 0x03, 0xe9] {
                entry = (addr + 8) as u64;
                break;
            }
            addr += 4;
        }
    }
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Hunk,
            arch: Arch::M68k,
            bits: 32,
            endian: Endian::Big,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "HUNK_HEADER".to_string(),
        vaddr: 0,
        paddr: 0,
        size: data.len() as u64,
        vsize: data.len() as u64,
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out
}

/// Big-endian u64 at `off`, or `None` past the end of the buffer.
fn rd64be(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

/// Big-endian u16 at `off`, or `u16::MAX` past the end: the reference
/// `r_buf_read_be16_at` returns `UT16_MAX` for out-of-range reads.
fn rd16be_max(data: &[u8], off: usize) -> u16 {
    data.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .unwrap_or(u16::MAX)
}

/// Plan 9 a.out (`libr/bin/p/bin_p9.c`, `libr/bin/format/p9/p9bin.c`):
/// a 32-byte header of big-endian u32s (magic, text, data, bss, syms,
/// entry, spsz, pcsz), with an extra 64-bit entry word for the
/// `HDR_MAGIC` (64-bit) magics. The magic is
/// `_MAGIC(flags, b) = flags | (4*b*b + 7)`, read big-endian.
fn p9_arch(magic: u32) -> Option<(Arch, u32, Endian)> {
    Some(match magic {
        0x0107 => (Arch::M68k, 32, Endian::Big),
        0x01eb => (Arch::X86, 32, Endian::Little),
        0x8a97 => (Arch::X86_64, 64, Endian::Little),
        0x02ab => (Arch::Sparc, 32, Endian::Big),
        0x09cb => (Arch::Sparc, 64, Endian::Big),
        0x0407 => (Arch::Mips, 32, Endian::Big),
        0x0517 => (Arch::Mips64, 64, Endian::Big),
        0x0797 => (Arch::Mips64, 64, Endian::Little),
        0x0907 => (Arch::Mips, 32, Endian::Little),
        0x0647 => (Arch::Arm, 32, Endian::Little),
        0x8c47 => (Arch::Arm64, 64, Endian::Little),
        0x06eb => (Arch::PowerPc, 32, Endian::Big),
        0x8b6b => (Arch::PowerPc64, 64, Endian::Big),
        0x8e17 => (Arch::RiscV64, 64, Endian::Little),
        _ => return None,
    })
}

/// Base address for a Plan 9 executable (`baddr` in bin_p9.c).
fn p9_baddr(magic: u32, is_kernel: bool) -> u64 {
    match magic {
        0x8c47 => {
            if is_kernel {
                0xffff_ffff_c008_0000
            } else {
                0x10000
            }
        }
        0x8a97 => {
            if is_kernel {
                0xffff_ffff_8011_0000
            } else {
                0x200000
            }
        }
        0x8b6b => 0x200000,
        0x8e17 => {
            if is_kernel {
                0xffff_ffff_c020_0000
            } else {
                0x10000
            }
        }
        _ => 0x1000,
    }
}

/// The 156-byte Nintendo logo all GBA ROMs carry at offset 4
/// (`libr/bin/format/nin/gba.h`, `lic_gba`).
const GBA_LOGO: [u8; 156] = [
    0x24, 0xff, 0xae, 0x51, 0x69, 0x9a, 0xa2, 0x21, 0x3d, 0x84, 0x82, 0x0a, 0x84, 0xe4, 0x09, 0xad,
    0x11, 0x24, 0x8b, 0x98, 0xc0, 0x81, 0x7f, 0x21, 0xa3, 0x52, 0xbe, 0x19, 0x93, 0x09, 0xce, 0x20,
    0x10, 0x46, 0x4a, 0x4a, 0xf8, 0x27, 0x31, 0xec, 0x58, 0xc7, 0xe8, 0x33, 0x82, 0xe3, 0xce, 0xbf,
    0x85, 0xf4, 0xdf, 0x94, 0xce, 0x4b, 0x09, 0xc1, 0x94, 0x56, 0x8a, 0xc0, 0x13, 0x72, 0xa7, 0xfc,
    0x9f, 0x84, 0x4d, 0x73, 0xa3, 0xca, 0x9a, 0x61, 0x58, 0x97, 0xa3, 0x27, 0xfc, 0x03, 0x98, 0x76,
    0x23, 0x1d, 0xc7, 0x61, 0x03, 0x04, 0xae, 0x56, 0xbf, 0x38, 0x84, 0x00, 0x40, 0xa7, 0x0e, 0xfd,
    0xff, 0x52, 0xfe, 0x03, 0x6f, 0x95, 0x30, 0xf1, 0x97, 0xfb, 0xc0, 0x85, 0x60, 0xd6, 0x80, 0x25,
    0xa9, 0x63, 0xbe, 0x03, 0x01, 0x4e, 0x38, 0xe2, 0xf9, 0xa2, 0x34, 0xff, 0xbb, 0x3e, 0x03, 0x44,
    0x78, 0x00, 0x90, 0xcb, 0x88, 0x11, 0x3a, 0x94, 0x65, 0xc0, 0x7c, 0x63, 0x87, 0xf0, 0x3c, 0xaf,
    0xd6, 0x25, 0xe4, 0x8b, 0x38, 0x0a, 0xac, 0x72, 0x21, 0xd4, 0xf8, 0x07,
];

/// True when `data` is a Game Boy Advance ROM: the Nintendo logo at
/// offset 4 (`libr/bin/p/bin_ningba.c`). The reference reads the
/// logo into a stack buffer, so a file shorter than the logo cannot
/// match.
fn is_ningba(data: &[u8]) -> bool {
    data.len() >= 4 + GBA_LOGO.len() && data[4..4 + GBA_LOGO.len()] == GBA_LOGO
}

/// Game Boy Advance ROM (`libr/bin/p/bin_ningba.c`): the title is the
/// 12 bytes at 0xa0, the game code the 4 bytes at 0xac; one `ROM`
/// section maps the whole file at 0x8000000, and the entry is
/// 0x8000000.
fn from_ningba(data: &[u8]) -> BinFile {
    let title = cstr_field(data, 0xa0, 12);
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Ningba,
            arch: Arch::Arm,
            bits: 32,
            endian: Endian::Little,
            entry: 0x8000000,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: if title.is_empty() { None } else { Some(title) },
        }),
        sections: vec![Section {
            name: "ROM".to_string(),
            vaddr: 0x8000000,
            paddr: 0,
            size: data.len() as u64,
            vsize: 0x2000000,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        }],
        // The reference's entry is 0x8000000 for both addresses;
        // it reports no base address.
        entries: vec![Entry::program(0x8000000, 0x8000000)],
        ..Default::default()
    }
}

/// The 48-byte Nintendo logo all Game Boy ROMs carry at offset
/// 0x104 (`libr/bin/format/nin/nin.h`, `lic`).
const GB_LOGO: [u8; 48] = [
    0xce, 0xed, 0x66, 0x66, 0xcc, 0x0d, 0x00, 0x0b, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0c, 0x00, 0x0d,
    0x00, 0x08, 0x11, 0x1f, 0x88, 0x89, 0x00, 0x0e, 0xdc, 0xcc, 0x6e, 0xe6, 0xdd, 0xdd, 0xd9, 0x99,
    0xbb, 0xbb, 0x67, 0x63, 0x6e, 0x0e, 0xec, 0xcc, 0xdd, 0xdc, 0x99, 0x9f, 0xbb, 0xb9, 0x33, 0x3e,
];

/// ROM bank count from the header byte at 0x148
/// (`libr/bin/format/nin/nin.h`, `gb_get_rombanks`).
fn gb_get_rombanks(id: u8) -> u64 {
    match id {
        0 => 2,
        1 => 4,
        2 => 8,
        3 => 16,
        4 => 32,
        5 => 64,
        6 => 128,
        7 => 256,
        8 => 512,
        0x52 => 72,
        0x53 => 80,
        0x54 => 96,
        _ => 2,
    }
}

/// True when `data` is a Game Boy ROM: the Nintendo logo at offset
/// 0x104 (`libr/bin/p/bin_ningb.c`). The reference `load` also
/// requires at least 0x150 bytes, so shorter files fall through.
fn is_ningb(data: &[u8]) -> bool {
    data.len() >= 0x150 && data[0x104..0x104 + GB_LOGO.len()] == GB_LOGO
}

/// Game Boy ROM (`libr/bin/p/bin_ningb.c`): the title is the 16 bytes
/// at 0x134; one `rombank00` section (first 0x4000 bytes at vaddr 0)
/// plus one `rombank%02x` section per further ROM bank (vaddr
/// `i * 0x10000 - 0xc000`); 13 fixed symbols (8 `rst_N` vectors
/// plus the 5 interrupt vectors); a single entry at 0x100.
///
/// Not carried over (the workspace's `BinFile` model has no fields
/// for them, for any format): the `mem` list (fastram/ioports/oam/
/// videoram/iram + echo), the `binsym` MAIN address (the `jp` at
/// 0x100 when `init_jmp[1] == 0xc3`), and the info `type` string
/// (`gb_get_gbtype` + `gb_add_cardtype` — "Gameboy-Rom" /
/// "SuperGameboy-Rom" / "GameboyColor-Rom" plus "\ncard\t<card>";
/// note the reference's `gb_add_cardtype` indexes TAMA5/HUC3/HUC1
/// as `gb_card_type_str[cardcode - 240]`, i.e. the wrong strings).
fn from_ningb(data: &[u8]) -> BinFile {
    let title = cstr_field(data, 0x134, 16);
    let banks = gb_get_rombanks(data[0x148]);
    let size = data.len() as u64;
    let mut sections = vec![Section {
        name: "rombank00".to_string(),
        vaddr: 0,
        paddr: 0,
        size: size.min(0x4000),
        vsize: 0x4000,
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    }];
    for i in 1..banks {
        let offset = i * 0x4000;
        if offset >= size {
            break;
        }
        sections.push(Section {
            name: format!("rombank{i:02x}"),
            vaddr: i * 0x10000 - 0xc000,
            paddr: offset,
            size: (size - offset).min(0x4000),
            vsize: 0x4000,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    let mut symbols = Vec::new();
    for i in 0..8 {
        symbols.push(Symbol {
            name: format!("rst_{}", i * 8),
            addr: (i * 8) as u64,
            size: 1,
            kind: SymbolKind::Unknown,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    for (i, name) in [
        "Interrupt_Vblank",
        "Interrupt_LCDC-Status",
        "Interrupt_Timer-Overflow",
        "Interrupt_Serial-Transfere",
        "Interrupt_Joypad",
    ]
    .iter()
    .enumerate()
    {
        symbols.push(Symbol {
            name: name.to_string(),
            addr: 64 + (i * 8) as u64,
            size: 1,
            kind: SymbolKind::Unknown,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
    }
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Ningb,
            arch: Arch::Gb,
            bits: 16,
            endian: Endian::Little,
            entry: 0x100,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: if title.is_empty() { None } else { Some(title) },
        }),
        sections,
        symbols,
        // The reference entry carries hpaddr 0x100 (the entries()
        // callback sets paddr = vaddr = hpaddr = 0x100).
        entries: vec![Entry {
            paddr: 0x100,
            vaddr: 0x100,
            hpaddr: 0x100,
            hvaddr: None,
            baddr: 0,
            kind: EntryKind::Program,
        }],
        ..Default::default()
    }
}

/// True when `data` is a Nintendo 3DS FIRM image: the "FIRM" magic
/// plus a full 0x200-byte header (`libr/bin/p/bin_nin3ds.c`; the
/// reference `load` fails on a short header, so a truncated file
/// falls through to the next plugin).
fn is_nin3ds(data: &[u8]) -> bool {
    data.len() >= 0x200 && data.starts_with(b"FIRM")
}

/// Nintendo 3DS FIRM image (`libr/bin/p/bin_nin3ds.c`, `nin/n3ds.h`):
/// four section headers at 0x40 (skipped when size is 0; a used
/// section with an unknown type drops every section); the info
/// entry is arm9_ep (the first entry the reference prints; arm11_ep
/// is the second).
fn from_nin3ds(data: &[u8]) -> Result<BinFile> {
    if data.len() < 0x200 {
        return Err(Error::Truncated {
            expected: 0x200,
            got: data.len(),
        });
    }
    let arm9_ep = rd32le0(data, 0x0c) as u64;
    let arm11_ep = rd32le0(data, 0x08) as u64;
    let mut sections = Vec::new();
    let mut bad_type = false;
    for i in 0..4 {
        let base = 0x40 + i * 48;
        let offset = rd32le0(data, base) as u64;
        let address = rd32le0(data, base + 4) as u64;
        let size = rd32le0(data, base + 8) as u64;
        let typ = rd32le0(data, base + 12);
        if size == 0 {
            continue;
        }
        let name = match typ {
            0 => "arm9",
            1 => "arm11",
            _ => {
                bad_type = true;
                break;
            }
        };
        sections.push(Section {
            name: name.to_string(),
            vaddr: address,
            paddr: offset,
            size,
            vsize: size,
            perm: Perm::RWX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    if bad_type {
        sections.clear();
    }
    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Nin3ds,
            arch: Arch::Arm,
            bits: 32,
            endian: Endian::Little,
            entry: arm9_ep,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        // The reference lists arm9_ep then arm11_ep, both with
        // paddr 0 (only the vaddr is set).
        entries: vec![Entry::program(0, arm9_ep), Entry::program(0, arm11_ep)],
        ..Default::default()
    })
}

/// True when `data` is a Nintendo DS ROM: the Nintendo logo (or the
/// homebrew magic) at offset 0xc0, plus a full 0x160-byte header
/// (`libr/bin/p/bin_ninds.c`; the reference `load` fails on a short
/// header, so a truncated file falls through).
fn is_ninds(data: &[u8]) -> bool {
    if data.len() < 0x160 || data.len() < 0xc0 + 6 {
        return false;
    }
    let head = &data[0xc0..0xc0 + 6];
    head == &GBA_LOGO[..6] || head == b"\xC8\x60\x4F\xE2\x01\x70"
}

/// Nintendo DS ROM (`libr/bin/p/bin_ninds.c`, `nin/nds.h`): arm9/arm7
/// sections from the header, info file "TITLE - GAME" (12 + 4
/// bytes). The info entry is the ARM9 entry (the first entry the
/// reference prints; the ARM7 entry is the second).
fn from_ninds(data: &[u8]) -> Result<BinFile> {
    if data.len() < 0x160 {
        return Err(Error::Truncated {
            expected: 0x160,
            got: data.len(),
        });
    }
    let title = cstr_field(data, 0, 12);
    let gamecode = cstr_field(data, 0x0c, 4);
    let arm9_off = rd32le0(data, 0x20) as u64;
    let arm9_entry = rd32le0(data, 0x24) as u64;
    let arm9_ram = rd32le0(data, 0x28) as u64;
    let arm9_size = rd32le0(data, 0x2c) as u64;
    let arm7_off = rd32le0(data, 0x30) as u64;
    let arm7_entry = rd32le0(data, 0x34) as u64;
    let arm7_ram = rd32le0(data, 0x38) as u64;
    let arm7_size = rd32le0(data, 0x3c) as u64;
    let name = format!("{title} - {gamecode}");
    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Ninds,
            arch: Arch::Arm,
            bits: 32,
            endian: Endian::Little,
            entry: arm9_entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: Some(name),
        }),
        sections: vec![
            Section {
                name: "arm9".to_string(),
                vaddr: arm9_ram,
                paddr: arm9_off,
                size: arm9_size,
                vsize: arm9_size,
                perm: Perm::RWX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "arm7".to_string(),
                vaddr: arm7_ram,
                paddr: arm7_off,
                size: arm7_size,
                vsize: arm7_size,
                perm: Perm::RWX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
        ],
        // The reference lists the ARM9 then the ARM7 entry, both
        // with paddr 0 (only the vaddr is set); baddr is the ARM9
        // RAM address, which the reference reports for both.
        entries: vec![
            Entry {
                baddr: arm9_ram,
                ..Entry::program(0, arm9_entry)
            },
            Entry {
                baddr: arm9_ram,
                ..Entry::program(0, arm7_entry)
            },
        ],
        ..Default::default()
    })
}

/// True when `data` is an Android ART image: the "art\n" magic plus
/// a full 56-byte header (`libr/bin/p/bin_art.c`).
fn is_art(data: &[u8]) -> bool {
    data.len() >= 56 && data.starts_with(b"art\n")
}

/// Android Runtime image (`libr/bin/p/bin_art.c`): a 56-byte
/// little-endian header (magic + version + 12 u32 fields); four
/// sections (`load`, `bitmap`, `oat`, `oat_data`); one zero entry.
/// The reference reports 16 bits here.
fn from_art(data: &[u8]) -> Result<BinFile> {
    if data.len() < 56 {
        return Err(Error::Truncated {
            expected: 56,
            got: data.len(),
        });
    }
    let rd = |off: usize| rd32le0(data, off) as u64;
    let image_base = rd(8);
    let image_size = rd(12);
    let bitmap_offset = rd(16);
    let bitmap_size = rd(20);
    let oat_file_begin = rd(28);
    let oat_data_begin = rd(32);
    let oat_data_end = rd(36);
    let oat_file_end = rd(40);
    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Art,
            arch: Arch::Arm,
            bits: 16,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections: vec![
            Section {
                name: "load".to_string(),
                vaddr: image_base,
                paddr: 0,
                size: data.len() as u64,
                vsize: image_size,
                perm: Perm::R,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "bitmap".to_string(),
                vaddr: image_base.wrapping_add(bitmap_offset),
                paddr: bitmap_offset,
                size: bitmap_size,
                vsize: bitmap_size,
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "oat".to_string(),
                vaddr: oat_file_begin,
                paddr: bitmap_offset,
                size: oat_file_end.wrapping_sub(oat_file_begin),
                vsize: oat_file_end.wrapping_sub(oat_file_begin),
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "oat_data".to_string(),
                vaddr: oat_data_begin,
                paddr: bitmap_offset,
                size: oat_data_end.wrapping_sub(oat_data_begin),
                vsize: oat_data_end.wrapping_sub(oat_data_begin),
                perm: Perm::R,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
        ],
        // The reference's entry is 0/0 and its base address is
        // the image base from the header.
        entries: vec![Entry {
            paddr: 0,
            vaddr: 0,
            hpaddr: u64::MAX,
            hvaddr: None,
            baddr: image_base,
            kind: EntryKind::Program,
        }],
        ..Default::default()
    })
}

/// True when `data` is a MenuetOS executable: "MENUET0" + a version
/// byte of '0', '1' or '2', at least 32 bytes (`libr/bin/p/bin_menuet.c`).
fn is_menuet(data: &[u8]) -> bool {
    data.len() >= 32 && data.starts_with(b"MENUET0") && matches!(data[7], b'0' | b'1' | b'2')
}

/// MenuetOS / KolibriOS executable (`libr/bin/p/bin_menuet.c`):
/// little-endian header, entry at offset 12, `text` and `idata`
/// sections whose vsize is `size + size % 4096`. The idata section
/// is always emitted (the reference's version check is true for
/// every accepted version); a short file zero-pads the 64-byte
/// header window, so the fields read as 0.
fn from_menuet(data: &[u8]) -> BinFile {
    let mut buf = [0u8; 64];
    let n = data.len().min(64);
    buf[..n].copy_from_slice(&data[..n]);
    let rd = |off: usize| {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as u64
    };
    let start = rd(12);
    let text_size = rd(16);
    let idata_start = rd(40);
    let idata_end = rd(44);
    let idata_size = idata_end.wrapping_sub(idata_start);
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Menuet,
            arch: Arch::X86,
            bits: 32,
            endian: Endian::Little,
            entry: start,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections: vec![
            Section {
                name: "text".to_string(),
                vaddr: start,
                paddr: start,
                size: text_size,
                vsize: text_size + text_size % 4096,
                perm: Perm::RX,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
            Section {
                name: "idata".to_string(),
                vaddr: idata_start,
                paddr: idata_start,
                size: idata_size,
                vsize: idata_size + idata_size % 4096,
                perm: Perm::R,
                flags: 0,
                is_segment: false,
                is_data: false,
            },
        ],
        ..Default::default()
    }
}

/// True when `data` is a DARPA Cyber Grand Challenge executable:
/// the `\x7fCGC` magic with a 32-bit class byte (`libr/bin/p/bin_cgc.c`;
/// the reference rejects class 2, i.e. 64-bit).
fn is_cgc(data: &[u8]) -> bool {
    data.len() >= 5 && data.starts_with(b"\x7fCGC") && data[4] == 1
}

/// Cyber Grand Challenge executable (`libr/bin/p/bin_cgc.c`): an
/// ELF32 whose magic reads CGC instead of ELF. The reference plugin
/// reuses the whole ELF plugin, so the file is parsed as ELF (with
/// the magic patched back) and only the format name differs — the
/// reference itself reports bintype `elf` for these files.
fn from_cgc(data: &[u8], extract: bool) -> Result<BinFile> {
    let mut patched = data.to_vec();
    patched[1..4].copy_from_slice(b"ELF");
    let object = std::panic::catch_unwind(|| goblin::Object::parse(&patched))
        .map_err(|_| Error::Parse("parser panicked on malformed input".into()))??;
    match object {
        goblin::Object::Elf(elf) => {
            let mut out = from_elf(&elf, &patched, extract);
            if let Some(info) = out.info.as_mut() {
                info.format = BinFormat::Cgc;
            }
            Ok(out)
        }
        _ => Err(Error::Unsupported("not a CGC executable".into())),
    }
}

/// Android boot image header size (v0 `boot_img_hdr`, 1632 bytes).
const BOOTIMG_HEADER_SIZE: u64 = 1632;

/// True when `data` starts with the Android boot image magic
/// (`libr/bin/p/bin_bootimg.c` checks the first 13 bytes).
fn is_bootimg(data: &[u8]) -> bool {
    data.len() > 12 && data.starts_with(b"ANDROID!")
}

/// Android boot image (`libr/bin/p/bin_bootimg.c`): a 1632-byte v0
/// header, then kernel / ramdisk / second payloads each starting on
/// a `page_size` boundary. The reference's `vsize` is
/// `size + size % page_size` (not a round-up), and the ramdisk /
/// second offsets are `ROUND_DOWN(size_sum + 2 * page_size - 1,
/// page_size)`. The entry is `(page_size, kernel_addr)`; no symbols
/// or strings are reported.
fn from_bootimg(data: &[u8]) -> BinFile {
    let rd32 = |off: usize| -> u64 {
        data.get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
            .unwrap_or(0)
    };
    let page_size = rd32(36);
    let kernel_size = rd32(8);
    let kernel_addr = rd32(12);
    let ramdisk_size = rd32(16);
    let ramdisk_addr = rd32(20);
    let second_size = rd32(24);
    let second_addr = rd32(28);
    let add_rem = |size: u64| -> u64 { size + if page_size != 0 { size % page_size } else { 0 } };
    let round_down = |val: u64| -> u64 {
        if page_size != 0 {
            val - val % page_size
        } else {
            val
        }
    };
    let mut sections = vec![
        Section {
            name: "header".to_string(),
            vaddr: 0,
            paddr: 0,
            size: BOOTIMG_HEADER_SIZE,
            vsize: page_size,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        },
        Section {
            name: "kernel".to_string(),
            vaddr: kernel_addr,
            paddr: page_size,
            size: kernel_size,
            vsize: add_rem(kernel_size),
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        },
    ];
    if ramdisk_size > 0 {
        let base = kernel_size + 2 * page_size - 1;
        sections.push(Section {
            name: "ramdisk".to_string(),
            vaddr: ramdisk_addr,
            paddr: round_down(base),
            size: ramdisk_size,
            vsize: add_rem(ramdisk_size),
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    if second_size > 0 {
        let base = kernel_size + ramdisk_size + 2 * page_size - 1;
        sections.push(Section {
            name: "second".to_string(),
            vaddr: second_addr,
            paddr: round_down(base),
            size: second_size,
            vsize: add_rem(second_size),
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Bootimg,
            arch: Arch::Arm,
            bits: 16,
            endian: Endian::Little,
            entry: kernel_addr,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        entries: vec![Entry {
            paddr: page_size,
            vaddr: kernel_addr,
            hpaddr: u64::MAX,
            hvaddr: None,
            // The reference's base address is the kernel load
            // address from the header.
            baddr: kernel_addr,
            kind: EntryKind::Program,
        }],
        ..Default::default()
    }
}

/// AVR `rjmp` at `addr`: the high byte's top nibble is 0xc.
fn avr_is_rjmp(data: &[u8], addr: usize) -> bool {
    data.get(addr + 1)
        .map(|b| b & 0xf0 == 0xc0)
        .unwrap_or(false)
}

/// AVR 32-bit `jmp` at `addr`: words 0x940c.
fn avr_is_jmp(data: &[u8], addr: usize) -> bool {
    data.get(addr).copied() == Some(0x0c) && data.get(addr + 1).copied() == Some(0x94)
}

/// Destination of the `rjmp` at `addr` (the reference's `rjmp_dest`).
fn avr_rjmp_dest(data: &[u8], addr: usize) -> u64 {
    let lo = data.get(addr).copied().unwrap_or(0) as u64;
    let hi = data.get(addr + 1).copied().unwrap_or(0) as u64;
    2 + addr as u64 + lo * 2 + (((hi & 0xf) * 2) << 8)
}

/// Destination of the 32-bit `jmp` at `addr` (the reference's
/// `jmp_dest`).
fn avr_jmp_dest(data: &[u8], addr: usize) -> u64 {
    let lo = data.get(addr + 2).copied().unwrap_or(0) as u64;
    let hi = data.get(addr + 3).copied().unwrap_or(0) as u64;
    (lo + (hi << 8)) * 2
}

/// True when `data` looks like raw AVR firmware
/// (`libr/bin/p/bin_avr.c`): at least 32 bytes, and the reset vector
/// is an `rjmp` (also present at offsets 4, 8 and 12, with its
/// destination inside the file) or a `jmp` (also at 4, 8 and 12).
fn is_avr(data: &[u8]) -> bool {
    if data.len() < 32 {
        return false;
    }
    if avr_is_rjmp(data, 0) {
        if !(avr_is_rjmp(data, 4) && avr_is_rjmp(data, 8) && avr_is_rjmp(data, 12)) {
            return false;
        }
        let dst = avr_rjmp_dest(data, 0);
        dst >= 1 && dst <= data.len() as u64
    } else {
        if !(avr_is_jmp(data, 0)
            && avr_is_jmp(data, 4)
            && avr_is_jmp(data, 8)
            && avr_is_jmp(data, 12))
        {
            return false;
        }
        let dst = avr_jmp_dest(data, 0);
        dst >= 1 && dst <= data.len() as u64
    }
}

/// Raw AVR firmware (`libr/bin/p/bin_avr.c`): no magic, just the
/// interrupt-vector heuristic above. The entry is the reset vector's
/// destination. With an `rjmp` reset vector the interrupt table
/// yields `vector.<name>` at the vector slot and `syscall.<name>`
/// at the `rjmp` destination read from that slot (atmega8 table);
/// a `jmp` reset vector yields no symbols. The reference reports
/// no strings for AVR files.
fn from_avr(data: &[u8]) -> BinFile {
    let entry = if avr_is_rjmp(data, 0) {
        avr_rjmp_dest(data, 0)
    } else {
        avr_jmp_dest(data, 0)
    };
    let mut symbols = Vec::new();
    if avr_is_rjmp(data, 0) {
        for (name, slot) in [
            ("int0", 2u64),
            ("int1", 4),
            ("timer2cmp", 6),
            ("timer2ovf", 8),
            ("timer1capt", 10),
            ("timer1cmpa", 12),
        ] {
            symbols.push(Symbol {
                name: format!("vector.{name}"),
                addr: slot,
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
            symbols.push(Symbol {
                name: format!("syscall.{name}"),
                addr: avr_rjmp_dest(data, slot as usize),
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
        }
    }
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Avr,
            arch: Arch::Avr,
            bits: 8,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        symbols,
        entries: vec![Entry::program(entry, entry)],
        ..Default::default()
    }
}

/// A NUL-terminated string field: up to `len` bytes at `off`,
/// stopping at the first NUL, lossy-decoded.
fn cstr_field(data: &[u8], off: usize, len: usize) -> String {
    let end = data.len().min(off + len);
    if off >= end {
        return String::new();
    }
    let field = &data[off..end];
    let nul = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..nul]).into_owned()
}

fn is_p9(data: &[u8]) -> bool {
    data.len() >= 32 && p9_arch(rd32be0(data, 0)).is_some()
}

fn from_p9(data: &[u8]) -> Result<BinFile> {
    let magic = rd32be0(data, 0);
    let (arch, bits, endian) =
        p9_arch(magic).ok_or_else(|| Error::Unsupported("not a plan9 executable".into()))?;
    let text = rd32be0(data, 4) as u64;
    let data_size = rd32be0(data, 8) as u64;
    let bss = rd32be0(data, 12) as u64;
    let syms_size = rd32be0(data, 16) as u64;
    let entry32 = rd32be0(data, 20) as u64;
    let spsz = rd32be0(data, 24) as u64;
    let pcsz = rd32be0(data, 28) as u64;
    let mut header_size = 32u64;
    let entry = if magic & 0x8000 != 0 {
        let e = rd64be(data, 32).ok_or(Error::Truncated {
            expected: 40,
            got: data.len(),
        })?;
        if e == u64::MAX {
            return Err(Error::Parse(
                "plan9 extended entry is 0xffffffffffffffff".into(),
            ));
        }
        header_size += 8;
        e
    } else {
        entry32
    };
    // Kernels are loaded high (`KERNEL_MASK`); the header is not mapped.
    let is_kernel = entry & 0xffff_8000_0000_0000 != 0;
    let baddr = p9_baddr(magic, is_kernel);

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::P9,
            arch,
            bits,
            endian,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };

    // Sections (`sections_vec` in bin_p9.c): text, data, bss, syms,
    // pcsp, pcline. Only the text vsize uses the per-arch alignment;
    // the rest align to 4 KiB. The header is part of the text
    // section for regular applications, not for kernels.
    let align = match magic {
        0x8a97 => 0x200000,
        0x0407 => 0x4000,
        0x8c47 => 0x10000,
        _ => 0x1000,
    };
    let align_up = |v: u64, a: u64| (v + a - 1) & !(a - 1);
    let mut phys = if is_kernel { header_size } else { 0 };
    let mut vsize = 0u64;
    let push_section = |out: &mut BinFile,
                        name: &str,
                        size: u64,
                        vsize: u64,
                        paddr: u64,
                        vaddr: u64,
                        perm: Perm| {
        out.sections.push(Section {
            name: name.to_string(),
            vaddr,
            paddr,
            size,
            vsize,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    };
    let text_size = text + if is_kernel { 0 } else { header_size };
    push_section(
        &mut out,
        "text",
        text_size,
        align_up(text, align),
        phys,
        baddr,
        Perm::RX,
    );
    phys += text_size;
    vsize += align_up(text, align);
    push_section(
        &mut out,
        "data",
        data_size,
        align_up(data_size, 0x1000),
        phys,
        baddr + vsize,
        Perm::RW,
    );
    phys += data_size;
    vsize += align_up(data_size, 0x1000);
    push_section(
        &mut out,
        "bss",
        0,
        align_up(bss, 0x1000),
        0,
        baddr + vsize,
        Perm::RW,
    );
    vsize += align_up(bss, 0x1000);
    push_section(
        &mut out,
        "syms",
        syms_size,
        align_up(syms_size, 0x1000),
        phys,
        baddr + vsize,
        Perm::R,
    );
    phys += syms_size;
    vsize += align_up(syms_size, 0x1000);
    push_section(
        &mut out,
        "pcsp",
        spsz,
        align_up(spsz, 0x1000),
        phys,
        baddr + vsize,
        Perm::R,
    );
    phys += spsz;
    vsize += align_up(spsz, 0x1000);
    push_section(
        &mut out,
        "pcline",
        pcsz,
        align_up(pcsz, 0x1000),
        phys,
        baddr + vsize,
        Perm::R,
    );

    // Symbols (`symbols_vec` in bin_p9.c). Each entry is a value
    // (BE u32, or BE u64 for `HDR_MAGIC` magics), a type byte and a
    // NUL-terminated name, at `header_size + text + data`. Only
    // T/t/L/l/D/d/B/b produce symbols; `f` records file-name
    // components, `z`/`Z` records consume u16 indices — both only
    // feed the line-number history, which this port does not emit,
    // but their bytes must still be consumed or the table desyncs.
    // A bad entry stops the scan, keeping the symbols parsed so far,
    // like the reference's `goto error` path.
    let syms_base = header_size + text + data_size;
    if syms_base <= data.len() as u64 && syms_size <= data.len() as u64 - syms_base {
        let mut names: Vec<Option<String>> = Vec::new();
        let mut offset = 0u64;
        'outer: while offset < syms_size {
            let at = syms_base + offset;
            let (value, vsize) = if magic & 0x8000 != 0 {
                match rd64be(data, at as usize) {
                    Some(v) if v != u64::MAX => (v, 8u64),
                    _ => break,
                }
            } else {
                match data.get(at as usize..at as usize + 4) {
                    Some(b) => {
                        let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                        if v == u32::MAX {
                            break;
                        }
                        (v as u64, 4u64)
                    }
                    None => break,
                }
            };
            let typ = match data.get((at + vsize) as usize) {
                Some(&b) if b != u8::MAX => b & 0x7f,
                _ => break,
            };
            let name_start = (at + vsize + 1) as usize;
            let name_end = match data[name_start..].iter().position(|&b| b == 0) {
                Some(p) => name_start + p,
                None => break,
            };
            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            offset += vsize + 1 + (name_end - name_start) as u64 + 1;
            match typ {
                b'f' => {
                    // 1-based index into the file-name components.
                    if value > data.len() as u64 / 4 {
                        break;
                    }
                    if value == 0 {
                        continue;
                    }
                    let idx = (value - 1) as usize;
                    while names.len() <= idx {
                        names.push(None);
                    }
                    names[idx] = Some(name);
                }
                b'z' | b'Z' => {
                    // Consume u16 indices until a zero index. The
                    // path they build is only used for line numbers.
                    let fin = syms_size - offset;
                    let mut i = 0u64;
                    while i < fin {
                        let index = rd16be_max(data, (syms_base + offset + i) as usize);
                        if index == u16::MAX {
                            break 'outer;
                        }
                        if index == 0 {
                            offset += i + 2;
                            break;
                        }
                        i += 2;
                    }
                    // No zero index inside the table: the reference
                    // falls through without consuming the indices.
                }
                b'T' | b't' | b'L' | b'l' | b'D' | b'd' | b'B' | b'b' => {
                    out.symbols.push(Symbol {
                        name,
                        addr: value,
                        size: 0,
                        kind: if typ == b'T' || typ == b't' {
                            SymbolKind::Func
                        } else {
                            SymbolKind::Object
                        },
                        bind: if typ.is_ascii_uppercase() {
                            SymbolBind::Global
                        } else {
                            SymbolBind::Local
                        },
                        is_import: false,
                    });
                }
                _ => {}
            }
        }
    }
    // The reference's entry file offset follows the sections; its
    // base address is the Plan 9 magic's load base.
    out.entries = vec![Entry {
        paddr: v2p(&out.sections, entry).unwrap_or(entry),
        vaddr: entry,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr,
        kind: EntryKind::Program,
    }];
    Ok(out)
}

/// Linux zImage kernel (`libr/bin/p/bin_zimg.c`). The reference
/// plugin implements only check/load/info (arch arm, 32 bits), so
/// this is info-only too.
fn from_zimg(_data: &[u8]) -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Zimg,
            arch: Arch::Arm,
            bits: 32,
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

/// OS/360 object file (`libr/bin/p/bin_off.c`): arch s390, 64 bits,
/// big-endian, fixed entry 0x1928.
fn from_off(_data: &[u8]) -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Off,
            arch: Arch::S390,
            bits: 64,
            endian: Endian::Big,
            entry: 0x1928,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    }
}

/// True when `data` is a SEGA Genesis/Megadrive ROM
/// (`libr/bin/p/bin_smd.c`): larger than 0x190 bytes with "SEGA" at
/// 0x100.
fn is_smd(data: &[u8]) -> bool {
    data.len() > 0x190 && data[0x100..0x104] == *b"SEGA"
}

/// SEGA Genesis/Megadrive ROM (`libr/bin/p/bin_smd.c`). Header
/// (256 bytes) at 0x100: RomStart/RomEnd/RamStart/RamEnd are
/// big-endian u32s at header offsets 160/164/168/172. Sections:
/// `vtable` (first 0x100 bytes), `header`, `text` (rest of the
/// file, vaddr 0x200 + RomStart). Entry is the Reset vector
/// (big-endian u32 at offset 4); symbols are the four header
/// addresses plus the 64 vector names for nonzero vectors.
fn from_smd(data: &[u8]) -> BinFile {
    const HDR: usize = 0x100;
    const VEC_NAMES: [&str; 64] = [
        "SSP",
        "Reset",
        "BusErr",
        "AdrErr",
        "InvOpCode",
        "DivBy0",
        "Check",
        "TrapV",
        "GPF",
        "Trace",
        "Reserv0",
        "Reserv1",
        "Reserv2",
        "Reserv3",
        "Reserv4",
        "BadInt",
        "Reserv10",
        "Reserv11",
        "Reserv12",
        "Reserv13",
        "Reserv14",
        "Reserv15",
        "Reserv16",
        "Reserv17",
        "BadIRQ",
        "IRQ1",
        "EXT",
        "IRQ3",
        "HBLANK",
        "IRQ5",
        "VBLANK",
        "IRQ7",
        "Trap0",
        "Trap1",
        "Trap2",
        "Trap3",
        "Trap4",
        "Trap5",
        "Trap6",
        "Trap7",
        "Trap8",
        "Trap9",
        "Trap10",
        "Trap11",
        "Trap12",
        "Trap13",
        "Trap14",
        "Trap15",
        "Reserv30",
        "Reserv31",
        "Reserv32",
        "Reserv33",
        "Reserv34",
        "Reserv35",
        "Reserv36",
        "Reserv37",
        "Reserv38",
        "Reserv39",
        "Reserv3A",
        "Reserv3B",
        "Reserv3C",
        "Reserv3D",
        "Reserv3E",
        "Reserv3F",
    ];
    let rom_start = rd32be0(data, HDR + 160) as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Smd,
            arch: Arch::M68k,
            bits: 32,
            endian: Endian::Big,
            entry: if data.len() < 256 {
                0x200
            } else {
                rd32be0(data, 4) as u64
            },
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "vtable".to_string(),
        vaddr: 0,
        paddr: 0,
        size: 0x100,
        vsize: 0x100,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out.sections.push(Section {
        name: "header".to_string(),
        vaddr: 0x100,
        paddr: 0x100,
        size: 0x100,
        vsize: 0x100,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out.sections.push(Section {
        name: "text".to_string(),
        vaddr: 0x200 + rom_start,
        paddr: 0x200,
        size: (data.len() as u64).saturating_sub(0x200),
        vsize: (data.len() as u64).saturating_sub(0x200),
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    if data.len() >= HDR + 256 {
        for (name, off) in [
            ("rom_start", HDR + 160),
            ("rom_end", HDR + 164),
            ("ram_start", HDR + 168),
            ("ram_end", HDR + 172),
        ] {
            out.symbols.push(Symbol {
                name: name.to_string(),
                addr: rd32be0(data, off) as u64,
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
        }
        for (i, name) in VEC_NAMES.iter().enumerate() {
            let v = rd32be0(data, i * 4);
            if v != 0 {
                out.symbols.push(Symbol {
                    name: (*name).to_string(),
                    addr: v as u64,
                    size: 0,
                    kind: SymbolKind::Unknown,
                    bind: SymbolBind::Unknown,
                    is_import: false,
                });
            }
        }
    }
    out
}

/// True when `data` is an MSX ROM image (`libr/bin/p/bin_msx.c`):
/// at most 1 MiB, starting with "AB" (and larger than the 16-byte
/// ROM header) or 0xFE (and larger than the 8-byte BIN header).
/// The reference also requires a `.rom`/`.mx1` filename, which this
/// parser never sees, so the extension gate is not applied here.
fn is_msx(data: &[u8]) -> bool {
    if data.len() > 0x100000 {
        return false;
    }
    if data.starts_with(b"AB") {
        return data.len() > 16;
    }
    data.first() == Some(&0xfe) && data.len() > 8
}

/// MSX ROM image (`libr/bin/p/bin_msx.c`). ROM header (16 bytes):
/// "AB", InitAddress, RuntimeAddress, DeviceAddress, PointAddress
/// (all LE16); BIN header (8 bytes: the u16 fields are 2-byte
/// aligned, so 0xFE, one padding byte, StartAddress @2, EndAddress
/// @4, InitAddress @6). Sections are `header` (the header bytes) and
/// `text` (the rest, vaddr = the start/init address page); symbols
/// are the header fields, addressed by their *values* like the
/// reference; the entry is the init address. Sections, symbols and
/// the entry need the 32/16-byte reads the reference makes.
fn from_msx(data: &[u8]) -> BinFile {
    let is_rom = data.starts_with(b"AB");
    let hdrsize: u64 = if is_rom { 16 } else { 8 };
    let (baddr, entry) = if data.len() >= 32 {
        if is_rom {
            ((rd16le0(data, 2) & 0xff00) as u64, rd16le0(data, 2) as u64)
        } else {
            ((rd16le0(data, 2) & 0xff00) as u64, rd16le0(data, 6) as u64)
        }
    } else {
        (0, 0)
    };
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Msx,
            arch: Arch::Z80,
            bits: 8,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    if data.len() >= 32 {
        out.sections.push(Section {
            name: "header".to_string(),
            vaddr: 0,
            paddr: 0,
            size: hdrsize,
            vsize: hdrsize,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        out.sections.push(Section {
            name: "text".to_string(),
            vaddr: baddr,
            paddr: 0,
            size: (data.len() as u64).saturating_sub(hdrsize),
            vsize: (data.len() as u64).saturating_sub(hdrsize),
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    if data.len() >= 16 {
        let fields: &[(&str, u64)] = if is_rom {
            &[
                ("ROMSignature", 0),
                ("InitAddress", rd16le0(data, 2) as u64),
                ("RuntimeAddress", rd16le0(data, 4) as u64),
                ("DeviceAddress", rd16le0(data, 6) as u64),
                ("PointAddress", rd16le0(data, 8) as u64),
            ]
        } else {
            &[
                ("BINSignature", 0xfe),
                ("StartAddress", rd16le0(data, 2) as u64),
                ("EndAddress", rd16le0(data, 4) as u64),
                ("InitAddress", rd16le0(data, 6) as u64),
            ]
        };
        for (name, addr) in fields {
            out.symbols.push(Symbol {
                name: (*name).to_string(),
                addr: *addr,
                size: 0,
                kind: SymbolKind::Unknown,
                bind: SymbolBind::Unknown,
                is_import: false,
            });
        }
    }
    out
}

/// True when `data` is a Nintendo Switch NRO (`libr/bin/p/bin_nro.c`):
/// "NRO0", "NRR0", "MOD0" or "NSO0" at offset 0x10 (the reference
/// `fileType` accepts all four).
fn is_nro(data: &[u8]) -> bool {
    data.len() >= 0x14 && matches!(&data[0x10..0x14], b"NRO0" | b"NRR0" | b"MOD0" | b"NSO0")
}

/// Nintendo Switch NRO (`libr/bin/p/bin_nro.c`, `nxo/nxo.h`).
/// Layout: 16-byte NXOStart (mod_memoffset LE32 at 4, the base
/// address), then the NRO header at 0x10: magic, size, text/ro/data
/// memoffset+size pairs at 0x20/0x24, 0x28/0x2c, 0x30/0x34, bss_size
/// at 0x38. Sections: `header` (0x80 bytes), `mod0` and `sig0`
/// when their pointers are valid, then `text`/`ro`/`data`. Entry
/// is 0x80 + base address.
fn from_nro(data: &[u8]) -> BinFile {
    let ba = rd32le0(data, 4) as u64;
    let bufsz = data.len() as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Nro,
            arch: Arch::Arm,
            bits: 64,
            endian: Endian::Little,
            entry: 0x80 + ba,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "header".to_string(),
        vaddr: 0,
        paddr: 0,
        size: 0x80,
        vsize: 0x80,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    let mod0 = rd32le0(data, 4) as u64;
    if mod0 != 0 && mod0 + 8 < bufsz {
        let size = rd32le0(data, mod0 as usize + 4) as u64;
        out.sections.push(Section {
            name: "mod0".to_string(),
            vaddr: mod0 + ba,
            paddr: mod0,
            size,
            vsize: size,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    let sig0 = rd32le0(data, 0x18) as u64;
    if sig0 != 0 && sig0 + 8 < bufsz {
        let size = rd32le0(data, sig0 as usize + 4) as u64;
        out.sections.push(Section {
            name: "sig0".to_string(),
            vaddr: sig0 + ba,
            paddr: sig0,
            size,
            vsize: size,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    for (name, off, size_off, perm) in [
        ("text", 0x20usize, 0x24usize, Perm::RX),
        ("ro", 0x28, 0x2c, Perm::R),
        ("data", 0x30, 0x34, Perm::RW),
    ] {
        let paddr = rd32le0(data, off) as u64;
        let size = rd32le0(data, size_off) as u64;
        out.sections.push(Section {
            name: name.to_string(),
            vaddr: paddr + ba,
            paddr,
            size,
            vsize: size,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    // The reference's entry is at file offset 0x80 and virtual
    // address 0x80 + mod_memoffset; its base address is
    // mod_memoffset itself (the u32 at offset 4).
    out.entries = vec![Entry {
        paddr: 0x80,
        vaddr: 0x80 + ba,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: ba,
        kind: EntryKind::Program,
    }];
    out
}

/// Nintendo Switch NSO (`libr/bin/p/bin_nso.c`): "NSO0" at offset
/// 0, 64-byte header with text/ro/data memoffset/loc/size at
/// 16/20/24, 32/36/40, 48/52/56 and bss_size at 60. Base address
/// 0x8000000. Sections carry the *decompressed* sizes with the
/// *compressed* paddr, like the reference's sections_vec; entry is
/// text_loc + 0x8000000. The reference's load() decompresses the
/// three LZ4 segments into the IO cache and refuses to open the
/// file at all in rabin2 (io.cache is not writable there), so this
/// parser is header-level; the LZ4 round-trip is validated in the
/// unit test below instead.
const NSO_BADDR: u64 = 0x8000000;

fn is_nso(data: &[u8]) -> bool {
    data.len() >= 0x40 && data.starts_with(b"NSO0")
}

fn from_nso(data: &[u8]) -> BinFile {
    let text_off = rd32le0(data, 16) as u64;
    let text_loc = rd32le0(data, 20) as u64;
    let text_size = rd32le0(data, 24) as u64;
    let ro_off = rd32le0(data, 32) as u64;
    let ro_loc = rd32le0(data, 36) as u64;
    let ro_size = rd32le0(data, 40) as u64;
    let data_off = rd32le0(data, 48) as u64;
    let data_loc = rd32le0(data, 52) as u64;
    let data_size = rd32le0(data, 56) as u64;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Nso,
            arch: Arch::Arm,
            bits: 64,
            endian: Endian::Little,
            entry: text_loc + NSO_BADDR,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    for (name, vaddr, paddr, size, perm) in [
        ("header", 0u64, 0u64, text_off, Perm::R),
        ("text", text_loc + NSO_BADDR, text_off, text_size, Perm::RX),
        ("ro", ro_loc + NSO_BADDR, ro_off, ro_size, Perm::R),
        ("data", data_loc + NSO_BADDR, data_off, data_size, Perm::RW),
    ] {
        out.sections.push(Section {
            name: name.to_string(),
            vaddr,
            paddr,
            size,
            vsize: size,
            perm,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    out.entries = vec![Entry {
        paddr: text_off,
        vaddr: text_loc + NSO_BADDR,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: NSO_BADDR,
        kind: EntryKind::Program,
    }];
    out
}

/// True when `data` is a Qualcomm MBN/SBL image
/// (`libr/bin/p/bin_mbn.c`): 10 LE u32 header fields with
/// version 3, a plausible load address and sizes, and a load index
/// in 1..=0x40.
fn is_mbn(data: &[u8]) -> bool {
    if data.len() <= 40 {
        return false;
    }
    let bufsz = data.len() as u64;
    let h = |i: usize| rd32le0(data, i * 4) as u64;
    let (load_index, version, paddr, vaddr, psize) = (h(0), h(1), h(2), h(3), h(4));
    let (code_pa, sign_va, sign_sz, cert_va, cert_sz) = (h(5), h(6), h(7), h(8), h(9));
    let _ = code_pa;
    version == 3
        && paddr + 40 <= bufsz
        && vaddr >= 0x100
        && psize <= bufsz
        && cert_va >= vaddr
        && cert_sz < 0xf0000
        && sign_va >= vaddr
        && sign_sz < 0xf0000
        && (1..=0x40).contains(&load_index)
}

/// Qualcomm MBN/SBL bootloader (`libr/bin/p/bin_mbn.c`). Header:
/// 10 LE u32s (load_index, version, paddr, vaddr, psize, code_pa,
/// sign_va, sign_sz, cert_va, cert_sz). Sections: `text` (psize
/// bytes at paddr+40, vaddr), `sign`, and `cert` when present.
/// Entry is 40 + code_pa + vaddr.
fn from_mbn(data: &[u8]) -> BinFile {
    let h = |i: usize| rd32le0(data, i * 4) as u64;
    let (paddr, vaddr, psize, code_pa) = (h(2), h(3), h(4), h(5));
    let (sign_va, sign_sz, cert_va, cert_sz) = (h(6), h(7), h(8), h(9));
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Mbn,
            arch: Arch::Arm,
            bits: 16,
            endian: Endian::Little,
            entry: 40 + code_pa + vaddr,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    out.sections.push(Section {
        name: "text".to_string(),
        vaddr,
        paddr: paddr + 40,
        size: psize,
        vsize: psize,
        perm: Perm::RX,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    out.sections.push(Section {
        name: "sign".to_string(),
        vaddr: sign_va,
        paddr: sign_va.saturating_sub(vaddr),
        size: sign_sz,
        vsize: sign_sz,
        perm: Perm::R,
        flags: 0,
        is_segment: false,
        is_data: false,
    });
    if cert_sz != 0 && cert_va > vaddr {
        out.sections.push(Section {
            name: "cert".to_string(),
            vaddr: cert_va,
            paddr: cert_va.saturating_sub(vaddr),
            size: cert_sz,
            vsize: cert_sz,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    // The reference's entry is `40 + code_pa` (file) and
    // `40 + code_pa + vaddr` (virtual); its base address is the
    // header's load address.
    out.entries = vec![Entry {
        paddr: 40 + code_pa,
        vaddr: 40 + code_pa + vaddr,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: vaddr,
        kind: EntryKind::Program,
    }];
    out
}

/// Windows 64-bit crash dump (`libr/bin/p/bin_dmp64.c`,
/// `libr/bin/format/dmp/dmp64.c`). The 0x2000-byte header holds the
/// fields the reference prints; DumpType 1 (FULL) lists pages from
/// the physical-memory runs at 0x98, DumpType 5/6 (BITMAPFULL/
/// BITMAPKERNEL) from the "SDMPDUMP" bitmap header at 0x2000, and
/// other types list no pages. Each page becomes a `Memory_Section`
/// of 0x1000 bytes.
fn from_dmp64(data: &[u8]) -> Result<BinFile> {
    /// Header size (`sizeof (dmp64_header)`).
    const HDR: usize = 0x2000;
    /// Page size.
    const PAGE: u64 = 0x1000;
    let rd32 = |off: usize| rd32le0(data, off) as u64;
    let rd64 = |off: usize| -> u64 {
        data.get(off..off + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .unwrap_or(0)
    };
    let dump_type = rd32(0xf98);
    let mut pages: Vec<(u64, u64)> = Vec::new();
    match dump_type {
        1 => {
            // FULL: physical-memory runs.
            if data.get(0x88..0x8c) == Some(b"PAGE".as_slice()) {
                return Err(Error::Parse("invalid PhysicalMemoryDescriptor".into()));
            }
            let num_runs = rd32(0x88);
            let runs_size = num_runs.saturating_mul(16);
            if num_runs < 1 || runs_size > 0x2b0 || data.len() < HDR {
                return Err(Error::Parse("invalid PhysicalMemoryDescriptor".into()));
            }
            let max_file_pages = (data.len() as u64 - HDR as u64) / PAGE;
            let mut num_page = 0u64;
            for i in 0..num_runs {
                let run_off = 0x98 + (i as usize) * 16;
                let base_page = rd64(run_off);
                let page_count = rd64(run_off + 8);
                if page_count < 1
                    || num_page > max_file_pages
                    || page_count > max_file_pages - num_page
                    || num_page >= 0x7fff_ffff
                    || page_count > 0x7fff_ffff - num_page
                {
                    return Err(Error::Parse("invalid PageCount".into()));
                }
                if base_page
                    .checked_add(page_count - 1)
                    .is_none_or(|v| v > u64::MAX / PAGE)
                {
                    return Err(Error::Parse("invalid PageCount".into()));
                }
                for j in 0..page_count {
                    pages.push(((base_page + j) * PAGE, HDR as u64 + num_page * PAGE));
                    num_page += 1;
                }
            }
        }
        5 | 6 => {
            // BITMAPFULL / BITMAPKERNEL: bitmap header + bitmap.
            if data.len() < HDR + 0x38 || data[HDR..HDR + 8] != *b"SDMPDUMP" {
                return Err(Error::Parse("invalid Bitmap Magic".into()));
            }
            let first_page = rd64(HDR + 0x20);
            let total_present = rd64(HDR + 0x28);
            let npages = rd64(HDR + 0x30);
            let bitmap_size = npages.div_ceil(8);
            let bitmap_off = HDR + 0x38;
            if !(1..=0x7fff_ffff).contains(&bitmap_size)
                || (data.len() as u64) < bitmap_off as u64
                || bitmap_size > data.len() as u64 - bitmap_off as u64
            {
                return Err(Error::Parse("invalid Bitmap Size".into()));
            }
            if (data.len() as u64) < first_page {
                return Err(Error::Parse("invalid dump size".into()));
            }
            let max_file_pages = (data.len() as u64 - first_page) / PAGE;
            let mut num_bitset = 0u64;
            for i in 0..npages {
                let byte = data[bitmap_off + (i as usize) / 8];
                if byte & (1 << (i % 8)) != 0 {
                    if num_bitset >= max_file_pages {
                        return Err(Error::Parse("present page is beyond the dump size".into()));
                    }
                    pages.push((i * PAGE, first_page + num_bitset * PAGE));
                    num_bitset += 1;
                }
            }
            if total_present != num_bitset {
                return Err(Error::Parse("TotalPresentPages not matched".into()));
            }
        }
        _ => {}
    }
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Dmp64,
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
    };
    for (i, (start, file_offset)) in pages.into_iter().enumerate() {
        // The reference post-filters section names: the first page
        // keeps "Memory_Section", later pages get "_1", "_2", ...
        // (libr/bin/bfilter.c `r_bin_filter_sections_vec`).
        let name = if i == 0 {
            "Memory_Section".to_string()
        } else {
            format!("Memory_Section_{i}")
        };
        out.sections.push(Section {
            name,
            vaddr: start,
            paddr: file_offset,
            size: PAGE,
            vsize: PAGE,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
    }
    Ok(out)
}

/// True when `data` is a TIC-80 cartridge (`libr/bin/p/bin_tic.c`):
/// larger than 0xff and at most 10 MiB, walking as 4-byte chunk
/// headers (bank in the top 3 bits, type in the low 5) with only
/// known chunk types. The reference also requires a `.tic`
/// filename, which this parser never sees.
fn is_tic(data: &[u8]) -> bool {
    let sz = data.len();
    if sz <= 0xff || sz > 10 * 1024 * 1024 {
        return false;
    }
    let mut off = 0usize;
    while off < sz {
        if off + 4 > sz {
            return false;
        }
        let hb = data[off];
        let len = u16::from_le_bytes([data[off + 1], data[off + 2]]) as usize;
        if !matches!(
            hb & 0x1f,
            1 | 2 | 3 | 4 | 5 | 6 | 9 | 10 | 12 | 13 | 14 | 15 | 16 | 17 | 18
        ) {
            return false;
        }
        off += 4 + len;
    }
    true
}

/// TIC-80 cartridge (`libr/bin/p/bin_tic.c`). One section per chunk,
/// named `<type>.<bank>`, at the chunk data offset with the type's
/// fixed RAM address (or the data offset itself for code/cover/zip/
/// default/screen chunks); a section is a segment exactly when its
/// paddr equals its vaddr. Entry is 0xffff0.
fn from_tic(data: &[u8]) -> BinFile {
    const NAMES: [&str; 19] = [
        "", "tiles", "sprites", "cover", "map", "code", "flags", "", "", "samples", "waveform", "",
        "palette", "patterns", "music", "patterns", "zip", "default", "screen",
    ];
    const VADDRS: [u64; 19] = [
        0, 0x4000, 0x6000, 0, 0x8000, 0, 0x14404, 0, 0, 0x100e4, 0xffea, 0, 0x3fc0, 0, 0x13e64,
        0x11164, 0, 0, 0,
    ];
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Tic,
            arch: Arch::Z80,
            bits: 16,
            endian: Endian::Little,
            entry: 0xffff0,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        ..Default::default()
    };
    let sz = data.len();
    let mut off = 0usize;
    while off < sz {
        if off + 4 > sz {
            break;
        }
        let hb = data[off];
        let len = u16::from_le_bytes([data[off + 1], data[off + 2]]) as usize;
        let bank = (hb >> 5) & 7;
        let ty = (hb & 0x1f) as usize;
        if ty >= NAMES.len() || NAMES[ty].is_empty() {
            break;
        }
        let paddr = (off + 4) as u64;
        let vaddr = if VADDRS[ty] != 0 { VADDRS[ty] } else { paddr };
        out.sections.push(Section {
            name: format!("{}.{}", NAMES[ty], bank),
            vaddr,
            paddr,
            size: len as u64,
            vsize: len as u64,
            perm: Perm::RW,
            flags: 0,
            is_segment: paddr == vaddr,
            is_data: false,
        });
        off += 4 + len;
    }
    // The reference's entry is the fixed code start 0xffff0 at
    // file offset 0, with base address 0.
    out.entries = vec![Entry {
        paddr: 0,
        vaddr: 0xffff0,
        hpaddr: u64::MAX,
        hvaddr: None,
        baddr: 0,
        kind: EntryKind::Program,
    }];
    out
}

/// True when `data` is a brainfuck program (`libr/bin/p/bin_bf.c`):
/// at least 12 bytes, and the first 63 bytes are only brainfuck
/// characters (after an optional leading `[...]` comment).
fn is_bf(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    let first = &data[..data.len().min(63)];
    let mut i = 0usize;
    if first[0] == b'[' {
        match first.iter().position(|&b| b == b']') {
            Some(p) => i = p,
            None => return false,
        }
    }
    first[i..].iter().all(|&b| {
        matches!(
            b,
            b'+' | b'-' | b'>' | b'<' | b'[' | b']' | b',' | b'.' | b' ' | b'\t' | b'\n' | b'\r'
        )
    })
}

/// Brainfuck program (`libr/bin/p/bin_bf.c`). Info-only: arch bf,
/// 32 bits, entry 0.
fn from_bf(_data: &[u8]) -> BinFile {
    BinFile {
        info: Some(BinInfo {
            format: BinFormat::Bf,
            arch: Arch::Bf,
            bits: 32,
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

/// PE section `(paddr, size, vsize)` as the reference parser
/// computes them (`libr/bin/format/pe/pe.c`): `size` starts as
/// `SizeOfRawData` and `vsize` as `VirtualSize` (or `SizeOfRawData`
/// when that is 0), then `vsize` is rounded up to
/// `SectionAlignment`; `paddr` is rounded down to a
/// `min(FileAlignment, 0x200)` sector (growing `size` by the same
/// amount) and `size` is rounded up to that sector, capped by the
/// bytes available in the file.
pub(crate) fn pe_section_sizes(
    size_of_raw_data: u32,
    virtual_size: u32,
    pointer_to_raw_data: u32,
    section_alignment: u32,
    file_alignment: u32,
    pe_size: u64,
) -> (u64, u64, u64) {
    let mut paddr = pointer_to_raw_data as u64;
    let mut size = size_of_raw_data as u64;
    let mut vsize = if virtual_size != 0 {
        virtual_size as u64
    } else {
        size_of_raw_data as u64
    };
    let sa = section_alignment as u64;
    if sa != 0 {
        let diff = vsize % sa;
        if diff != 0 {
            vsize += sa - diff;
        }
    }
    let fa = (file_alignment as u64).min(0x200);
    if fa != 0 {
        let diff = paddr % fa;
        if diff != 0 {
            paddr -= diff;
            size += diff;
        }
        let rem = size % fa;
        if rem != 0 && pe_size > 0 && paddr < pe_size {
            let avail = pe_size - paddr;
            size = (size + fa - rem).min(size.max(avail));
        }
    }
    (paddr, size, vsize)
}

fn from_pe(pe: &goblin::pe::PE<'_>, data: &[u8], extract: bool) -> BinFile {
    let base = pe.image_base;
    let mut out = BinFile {
        info: Some(BinInfo {
            format: if pe.is_64 {
                BinFormat::Pe32Plus
            } else {
                BinFormat::Pe32
            },
            arch: Arch::from_pe_machine(pe.header.coff_header.machine),
            bits: if pe.is_64 { 64 } else { 32 },
            endian: Endian::Little,
            entry: base.saturating_add(pe.entry as u64),
            is_lib: pe.is_lib,
            thumb: false,
            machine: pe.header.coff_header.machine as u32,
            name: pe.name.map(|s| s.to_string()),
        }),
        ..Default::default()
    };

    let (section_alignment, file_alignment) = match &pe.header.optional_header {
        Some(opt) => (
            opt.windows_fields.section_alignment,
            opt.windows_fields.file_alignment,
        ),
        None => (0, 0),
    };
    for s in &pe.sections {
        let (paddr, size, vsize) = pe_section_sizes(
            s.size_of_raw_data,
            s.virtual_size,
            s.pointer_to_raw_data,
            section_alignment,
            file_alignment,
            data.len() as u64,
        );
        out.sections.push(Section {
            name: s.name().unwrap_or("").to_string(),
            vaddr: base.saturating_add(s.virtual_address as u64),
            paddr,
            size,
            vsize,
            perm: pe_perm(s.characteristics),
            flags: s.characteristics as u64,
            is_segment: false,
            is_data: false,
        });
    }

    for imp in &pe.imports {
        // The reference import address is the FirstThunk (IAT) slot
        // (`bin_pe_parse_imports`: `FirstThunk + i * 4`), which is
        // goblin's `offset`, not the hint/name-table `rva`.
        out.imports.push(Import {
            name: imp.name.to_string(),
            lib: imp.dll.to_string(),
            addr: base.saturating_add(imp.offset as u64),
        });
    }
    for exp in &pe.exports {
        out.exports.push(Export {
            name: exp.name.unwrap_or("").to_string(),
            addr: base.saturating_add(exp.rva as u64),
        });
    }

    if extract {
        let bits = out.info.as_ref().map(|i| i.bits).unwrap_or(64);
        let big_endian = out
            .info
            .as_ref()
            .map(|i| i.endian == Endian::Big)
            .unwrap_or(false);
        out.strings = extract_strings(data, &out.sections, 4, bits, big_endian);
    }
    out
}

fn from_coff(coff: &goblin::pe::Coff<'_>) -> BinFile {
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Coff,
            arch: Arch::from_pe_machine(coff.header.machine),
            bits: 32,
            endian: Endian::Little,
            entry: 0,
            is_lib: false,
            thumb: false,
            machine: coff.header.machine as u32,
            name: None,
        }),
        ..Default::default()
    };

    for s in &coff.sections {
        out.sections.push(Section {
            name: s.name().unwrap_or("").to_string(),
            vaddr: s.virtual_address as u64,
            paddr: s.pointer_to_raw_data as u64,
            size: s.size_of_raw_data as u64,
            vsize: s.virtual_size as u64,
            perm: pe_perm(s.characteristics),
            flags: s.characteristics as u64,
            is_segment: false,
            is_data: false,
        });
    }

    if let Some(symbols) = &coff.symbols {
        for (_, name, sym) in symbols.iter() {
            let name = name.unwrap_or("").to_string();
            if name.is_empty() && sym.value == 0 {
                continue;
            }
            out.symbols.push(Symbol {
                name,
                addr: sym.value as u64,
                size: 0,
                kind: if sym.typ == 0x20 {
                    SymbolKind::Func
                } else {
                    SymbolKind::Unknown
                },
                bind: match sym.storage_class {
                    2 => SymbolBind::Global,
                    3 => SymbolBind::Local,
                    _ => SymbolBind::Unknown,
                },
                is_import: false,
            });
        }
    }

    out
}

fn from_macho(macho: &goblin::mach::MachO<'_>, data: &[u8], extract: bool) -> BinFile {
    let mut out = BinFile {
        info: Some(BinInfo {
            format: if macho.is_64 {
                BinFormat::MachO64
            } else {
                BinFormat::MachO32
            },
            arch: Arch::from_macho_cputype(macho.header.cputype),
            bits: if macho.is_64 { 64 } else { 32 },
            endian: if macho.little_endian {
                Endian::Little
            } else {
                Endian::Big
            },
            entry: macho.entry,
            is_lib: macho.header.filetype == goblin::mach::header::MH_DYLIB,
            thumb: false,
            machine: macho.header.cputype,
            name: macho.name.map(|s| s.to_string()),
        }),
        ..Default::default()
    };

    for segment in macho.segments.iter() {
        let perm = vm_perm(segment.initprot);
        let Ok(sections) = segment.sections() else {
            continue;
        };
        for (section, _) in sections {
            out.sections.push(Section {
                name: format!(
                    "{}.{}",
                    cstr_name(&section.segname),
                    cstr_name(&section.sectname)
                ),
                vaddr: section.addr,
                paddr: section.offset as u64,
                size: section.size,
                vsize: section.size,
                perm,
                flags: section.flags as u64,
                is_segment: false,
                is_data: false,
            });
        }
    }

    for item in macho.symbols() {
        let Ok((name, nlist)) = item else { continue };
        out.symbols.push(Symbol {
            name: name.to_string(),
            addr: nlist.n_value,
            size: 0,
            kind: if nlist.n_type & 0x0e == 0x0e {
                SymbolKind::Object
            } else {
                SymbolKind::Unknown
            },
            bind: if nlist.n_type & 0x01 != 0 {
                SymbolBind::Global
            } else {
                SymbolBind::Local
            },
            is_import: nlist.n_type & 0x0e == 0x00 && nlist.n_sect == 0,
        });
    }

    if let Ok(imports) = macho.imports() {
        for imp in imports {
            out.imports.push(Import {
                name: imp.name.to_string(),
                lib: imp.dylib.to_string(),
                addr: imp.address,
            });
        }
    }
    if let Ok(exports) = macho.exports() {
        for exp in exports {
            let addr = match &exp.info {
                ExportInfo::Regular { address, .. } => *address,
                _ => exp.offset,
            };
            out.exports.push(Export {
                name: exp.name.clone(),
                addr,
            });
        }
    }

    if let Ok(relocs) = macho.relocations() {
        for (_, iter, section) in relocs {
            for r in iter {
                let Ok(r) = r else { continue };
                out.relocations.push(Reloc {
                    addr: section.addr.saturating_add(r.r_address.max(0) as u64),
                    kind: r.r_type() as u32,
                    symbol: None,
                    addend: None,
                });
            }
        }
    }

    if extract {
        let bits = out.info.as_ref().map(|i| i.bits).unwrap_or(64);
        let big_endian = out
            .info
            .as_ref()
            .map(|i| i.endian == Endian::Big)
            .unwrap_or(false);
        out.strings = extract_strings(data, &out.sections, 4, bits, big_endian);
    }
    out
}

/// XNU kernelcache check (`libr/bin/p/bin_xnu_kernelcache.c` via
/// `libr/bin/format/mach0/mach064_is_kernelcache.c`): an arm64
/// Mach-O 64 file. `MH_FILESET` is always a kernelcache; otherwise
/// it needs `MH_PIE` and (a `LC_KEXT`, or `LC_UNIXTHREAD` plus a
/// negative-`vmaddr` segment plus all three prelink sections —
/// `__PRELINK_INFO.__info`, `__PRELINK_TEXT.__text`,
/// `__PRELINK_DATA.__data`, the last satisfiable by a `__DATA`
/// segment). A `LC_LOAD_DYLIB`/`LC_LOAD_WEAK_DYLIB`/
/// `LC_LAZY_LOAD_DYLIB` anywhere disqualifies it. The reference's
/// check does not look at the magic; ours additionally requires the
/// `MH_MAGIC_64` word, so a non-Mach-O file whose bytes happen to
/// match at +4/+12/+24 is not claimed (the reference's load would
/// reject it anyway when the Mach-O parse fails).
fn is_kernelcache(data: &[u8]) -> bool {
    const MH_MAGIC_64: u32 = 0xfeedfacf;
    const CPU_TYPE_ARM64: u32 = 0x0100000c;
    const MH_FILESET: u32 = 0xc;
    const MH_PIE: u32 = 0x00200000;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_UNIXTHREAD: u32 = 0x5;
    const LC_KEXT: u32 = 0x80000035;
    if data.len() < 32 || dex_u32(data, 0) != Some(MH_MAGIC_64) {
        return false;
    }
    if dex_u32(data, 4) != Some(CPU_TYPE_ARM64) {
        return false;
    }
    if dex_u32(data, 12) == Some(MH_FILESET) {
        return true;
    }
    if dex_u32(data, 24).unwrap_or(0) & MH_PIE == 0 {
        return false;
    }
    let ncmds = dex_u32(data, 16).unwrap_or(0) as usize;
    let sizeofcmds = dex_u32(data, 20).unwrap_or(0) as usize;
    if sizeofcmds > data.len() - 32 || ncmds > sizeofcmds / 8 {
        return false;
    }
    let end = 32 + sizeofcmds;
    let mut cursor = 32usize;
    let mut has_kext = false;
    let mut has_unixthread = false;
    let mut has_negative_vaddr = false;
    for _ in 0..ncmds {
        if end - cursor < 8 {
            return false;
        }
        let cmd = dex_u32(data, cursor as u64).unwrap_or(0);
        let size = dex_u32(data, cursor as u64 + 4).unwrap_or(0) as usize;
        if size < 8 || size > end - cursor {
            return false;
        }
        match cmd {
            LC_KEXT => has_kext = true,
            LC_UNIXTHREAD => has_unixthread = true,
            0xc | 0x80000018 | 0x20 => return false,
            LC_SEGMENT_64 => {
                if size < 72 {
                    return false;
                }
                let vmaddr = data
                    .get(cursor + 24..cursor + 32)
                    .map(|b| i64::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                if vmaddr < 0 {
                    has_negative_vaddr = true;
                }
            }
            _ => {}
        }
        cursor += size;
    }
    if has_kext || !has_unixthread || !has_negative_vaddr {
        return has_kext;
    }
    has_prelink_sections(data, 32, end, ncmds)
}

/// Whether the load commands between `cursor` and `end` carry all
/// three prelink sections (see `is_kernelcache`): `__PRELINK_INFO`
/// / `__info`, `__PRELINK_TEXT` / `__text`, `__PRELINK_DATA` /
/// `__data` — a `__DATA` segment stands in for the last one. A
/// segment whose size does not match its section count, or more
/// than 4096 sections in total (`MACHO_MAX_SECTIONS`), fails the
/// check, as in the reference.
fn has_prelink_sections(data: &[u8], mut cursor: usize, end: usize, ncmds: usize) -> bool {
    const LC_SEGMENT_64: u32 = 0x19;
    let mut found: u32 = 0;
    let mut has_data_segment = false;
    let mut total: u32 = 0;
    for _ in 0..ncmds {
        if cursor >= end {
            break;
        }
        let cmd = dex_u32(data, cursor as u64).unwrap_or(0);
        let size = dex_u32(data, cursor as u64 + 4).unwrap_or(0) as usize;
        if size < 8 || size > end - cursor {
            return false;
        }
        if cmd == LC_SEGMENT_64 {
            if size < 72 {
                return false;
            }
            let segname = cstr_name(data.get(cursor + 8..cursor + 24).unwrap_or(&[]));
            if segname == "__DATA" {
                has_data_segment = true;
            }
            let nsects = dex_u32(data, cursor as u64 + 64).unwrap_or(0);
            if nsects > 4096 - total || size - 72 != nsects as usize * 80 {
                return false;
            }
            total += nsects;
            let mut sect = cursor + 72;
            for _ in 0..nsects {
                let sectname = cstr_name(data.get(sect..sect + 16).unwrap_or(&[]));
                let seg = cstr_name(data.get(sect + 16..sect + 32).unwrap_or(&[]));
                let full = format!("{seg}.{sectname}");
                if full.contains("__PRELINK_INFO.__info") {
                    found |= 1;
                }
                if full.contains("__PRELINK_TEXT.__text") {
                    found |= 2;
                }
                if full.contains("__PRELINK_DATA.__data") {
                    found |= 4;
                }
                sect += 80;
            }
        }
        cursor += size;
    }
    if found & 4 == 0 && has_data_segment {
        found |= 4;
    }
    found == 7
}

/// XNU kernelcache (`libr/bin/p/bin_xnu_kernelcache.c`): the
/// kernel's Mach-O 64 parsed as usual (sections, `LC_SYMTAB`
/// symbols, imports/exports), with the kernelcache plugin's
/// adjustments. Sections are numbered in load-command order
/// (`0.__TEXT.__text`, as the reference's `sections_from_mach0`
/// names them); kexts are NOT ported — the reference lists each
/// kext's sections and symbols too (via the prelink-info dict or
/// `LC_KEXT` commands), so on a real cache our section/symbol
/// lists cover only the kernel itself. The entry is the Mach-O
/// entry (the `LC_UNIXTHREAD` PC) translated back to a file
/// offset through `pa2va_exec` (`__PRELINK_TEXT.__text` vaddr
/// minus paddr), and only when `pa2va_exec <= entry` — otherwise
/// the plugin reports no entry at all (a fileset cache whose
/// entry sits below the prelink range has an empty `rabin2 -e`).
fn from_kernelcache(data: &[u8], extract: bool) -> Result<BinFile> {
    // The reference's load fails without the prelink range (all
    // three prelink sections, with the `__DATA` segment standing in
    // for `__PRELINK_DATA.__data`): a fileset file without them
    // is not opened at all — its check passes, so no other plugin
    // claims it either ("Cannot open file"). The check above
    // already guarantees the range for the prelink variant; the
    // fileset variant needs the same gate here.
    let ncmds = dex_u32(data, 16).unwrap_or(0) as usize;
    let sizeofcmds = dex_u32(data, 20).unwrap_or(0) as usize;
    if sizeofcmds > data.len().saturating_sub(32)
        || ncmds > sizeofcmds / 8
        || !has_prelink_sections(data, 32, 32 + sizeofcmds, ncmds)
    {
        return Err(Error::Unsupported(
            "kernelcache without the prelink sections".into(),
        ));
    }
    let object = std::panic::catch_unwind(|| Object::parse(data))
        .map_err(|_| Error::Parse("parser panicked on malformed input".into()))??;
    let macho = match object {
        Object::Mach(goblin::mach::Mach::Binary(macho)) => macho,
        _ => return Err(Error::Unsupported("not a Mach-O binary".into())),
    };
    let mut out = from_macho(&macho, data, extract);
    let pa2va_exec = out
        .sections
        .iter()
        .find(|s| s.name == "__PRELINK_TEXT.__text")
        .map(|s| s.vaddr.wrapping_sub(s.paddr));
    // The kernel base for pointer undecoration: the `__TEXT`
    // segment's vmaddr when there is no rebase info (the reference
    // reads it from the rebase info first, and only then falls back
    // to `__TEXT` — our fixtures have no rebase info).
    let kernel_base = macho
        .segments
        .iter()
        .find(|s| s.name().is_ok_and(|n| n == "__TEXT"))
        .map(|s| s.vmaddr)
        .unwrap_or(0);
    for (i, section) in out.sections.iter_mut().enumerate() {
        section.name = format!("{i}.{}", section.name);
        // Section vaddrs go through the kernelcache's pointer
        // undecoration (`K_PPTR`, `r_ptr_undecorate`): a kernel
        // address is left alone, anything else is tried as an
        // iOS-12 decorated pointer, then as a 30-bit decorated
        // pointer (`kernel_base + low 30 bits`). On a prelink
        // cache that collapses every low section vaddr onto the
        // kernel base (the reference prints `0xffffffff00000000`
        // for all four sections of a prelink fixture); on a
        // fileset cache the round trip is the identity. A zero
        // result falls back to the file offset, as in the
        // reference.
        let v = kc_undecorate(section.vaddr, kernel_base);
        section.vaddr = if v == 0 { section.paddr } else { v };
    }
    if let Some(info) = &mut out.info {
        info.format = BinFormat::XnuKernelcache;
        let entry = macho.entry;
        match pa2va_exec {
            Some(pa) if pa <= entry => {
                info.entry = entry;
                out.entries
                    .push(Entry::program(entry.wrapping_sub(pa), entry));
            }
            _ => info.entry = 0,
        }
    }
    Ok(out)
}

/// Kernelcache pointer undecoration (`r_ptr_undecorate` in
/// `libr/bin/p/bin_xnu_kernelcache.c`): a kernel address
/// (top 28 bits all set) or zero is returned unchanged; otherwise
/// the value is tried as an iOS-12 decorated pointer, then as a
/// 30-bit decorated pointer (`kernel_base + low 30 bits`), and the
/// first result that is a kernel address wins — otherwise the
/// original value is kept.
fn kc_undecorate(p: u64, kernel_base: u64) -> u64 {
    const IS_KERNEL_MASK: u64 = 0xffffff_f000000000;
    let is_kernel_addr = |x: u64| x & IS_KERNEL_MASK == IS_KERNEL_MASK;
    if p == 0 || is_kernel_addr(p) {
        return p;
    }
    if p & (1 << 61) != 0 {
        let a = kernel_base.wrapping_add(p & ((1 << 30) - 1));
        if is_kernel_addr(a) {
            return a;
        }
    }
    let a = kc_undecorate_ios12(p, kernel_base);
    if is_kernel_addr(a) {
        return a;
    }
    let a = kernel_base.wrapping_add(p & ((1 << 30) - 1));
    if is_kernel_addr(a) { a } else { p }
}

/// The iOS-12 pointer undecoration from `r_ptr_undecorate`.
fn kc_undecorate_ios12(p: u64, kernel_base: u64) -> u64 {
    if p & (1 << 62) != 0 {
        return p;
    }
    if p & (1 << 63) != 0 {
        return kernel_base.wrapping_add(p & 0xffff_ffff);
    }
    let mut r = ((p << 13) & 0xff00_0000_0000_0000) | (p & 0x7ff_ffff_ffff);
    if p & 0x400_0000_0000 != 0 {
        r |= 0x00ff_fc00_0000_0000;
    }
    r
}

fn vm_perm(prot: u32) -> Perm {
    let mut p = Perm(0);
    if prot & 0x1 != 0 {
        p.0 |= Perm::R.0;
    }
    if prot & 0x2 != 0 {
        p.0 |= Perm::W.0;
    }
    if prot & 0x4 != 0 {
        p.0 |= Perm::X.0;
    }
    if p.0 == 0 {
        p = Perm::R;
    }
    p
}

/// WebAssembly (`libr/bin/p/bin_wasm.c` and
/// `libr/bin/format/wasm/wasm.c`): a module is the 4-byte magic
/// `\0asm` plus the version word, then a sequence of sections. Each
/// section is `[id u7][size u32 LEB][payload]`; the reference names
/// the 14 known ids and reads the LEB-encoded name for custom
/// sections. The port follows the reference closely, including its
/// quirks, because `rabin2 -I/-S/-s/-i/-e/-z` output is compared
/// against it differentially (see `docs/round21/parity.md`):
///
/// * section size is the payload length, address the payload start
///   (`offset`, i.e. just past the id+size fields); DATA and MEMORY
///   sections are `is_data`, so strings are scanned from them;
/// * the start section's function index indexes the *code* vector
///   directly (not the combined import+defined index space), so a
///   start of 1 with one imported function reports the second
///   defined function as the entry; with no usable start the entry
///   falls back to the first code body, and with no code section
///   there is no entry at all;
/// * only the *first* subsection of the first `name` custom section
///   is ever read (the reference seeks to the end of the custom
///   section after it), so a module subsection first hides the
///   function names;
/// * names are C-identifier-encoded (`_XX_` for other bytes), and
///   the encoder's `oi + 6 < maxsize` guard drops single-character
///   names entirely;
/// * without a code section the symbol callback fails after the
///   imports, so globals never appear (imports already added stay).
struct WasmSection {
    id: u8,
    /// Raw declared size (the size LEB value).
    size: u32,
    name: String,
    /// Payload start (just past the id+size fields).
    offset: u64,
    payload_data: u64,
    payload_len: u64,
}

/// A function type's arg/ret counts. The reference uses these for
/// the `get_cc` calling-convention strings, which our CLI does not
/// surface, so nothing outside the round-21 tests reads them yet.
#[allow(dead_code)]
struct WasmFuncType {
    args: u32,
    rets: u32,
}

struct WasmImport {
    module: String,
    field: String,
    kind: u8,
}

struct WasmGlobal {
    file_offset: u64,
    content_type: u8,
}

struct WasmExport {
    field: String,
    kind: u8,
    index: u32,
    sec_i: u32,
}

struct WasmCode {
    /// File offset of the first instruction byte (past the locals).
    code: u64,
    /// Body length past the locals, including the trailing 0x0b.
    len: u64,
}

/// A cursor over the module bytes with an inclusive `bound` (the
/// last readable index), mirroring the reference's `RBuffer` +
/// `bound` consume helpers.
struct WasmCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WasmCursor<'a> {
    /// Reference `read_u32_leb128`: up to 5 bytes; each candidate
    /// length requires its terminating byte to be in bounds.
    fn u32_leb(&mut self, bound: usize) -> Option<u32> {
        for n in 1..=5usize {
            let idx = self.pos + n - 1;
            if idx > bound || idx >= self.data.len() {
                return None;
            }
            if self.data[idx] & 0x80 == 0 {
                let mut v: u32 = 0;
                for i in 0..n {
                    v |= ((self.data[self.pos + i] & 0x7f) as u32).wrapping_shl((7 * i) as u32);
                }
                self.pos += n;
                return Some(v);
            }
        }
        None
    }

    fn u7(&mut self, bound: usize) -> Option<u8> {
        self.u32_leb(bound).map(|v| (v & 0x7f) as u8)
    }

    fn byte(&mut self, bound: usize) -> Option<u8> {
        if self.pos > bound || self.pos >= self.data.len() {
            return None;
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Some(b)
    }

    /// Reference `consume_mut_r`: a mutability byte must be 0 or 1.
    fn mutability(&mut self, bound: usize) -> Option<u8> {
        let b = self.byte(bound)?;
        if b > 1 { None } else { Some(b) }
    }

    /// Reference `consume_valtype_r`: a value-type byte; the two
    /// reference types consume one more LEB128 after them.
    fn valtype(&mut self, bound: usize) -> Option<u8> {
        let t = self.byte(bound)?;
        if (t == 0x63 || t == 0x64) && !self.leb(bound, 5) {
            return None;
        }
        Some(t)
    }

    /// Reference `consume_leb_r`: up to `maxlen` bytes, true when a
    /// byte without the high bit is found.
    fn leb(&mut self, bound: usize, maxlen: usize) -> bool {
        for _ in 0..maxlen {
            match self.byte(bound) {
                Some(b) if b & 0x80 == 0 => return true,
                Some(_) => {}
                None => return false,
            }
        }
        false
    }

    /// Reference `consume_bytes_r`.
    fn skip(&mut self, bound: usize, count: usize) -> bool {
        if self.pos > bound || count > bound - self.pos + 1 {
            return false;
        }
        self.pos += count;
        true
    }

    /// Reference `consume_limits_r`: flags, initial, and a maximum
    /// whenever the flags are nonzero (any nonzero value, not just 1).
    fn limits(&mut self, bound: usize) -> Option<(u8, u32, Option<u32>)> {
        let flags = self.u7(bound)?;
        let initial = self.u32_leb(bound)?;
        let maximum = if flags != 0 {
            Some(self.u32_leb(bound)?)
        } else {
            None
        };
        Some((flags, initial, maximum))
    }

    /// Reference `consume_str_r`: `len` raw bytes within `bound`.
    fn str_bytes(&mut self, bound: usize, len: usize) -> Option<&'a [u8]> {
        if bound == 0 || bound >= self.data.len() {
            return None;
        }
        let end = self.pos.checked_add(len)?;
        if end > bound + 1 {
            return None;
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Some(s)
    }

    /// Reference `consume_encoded_name_new`: a length-prefixed name
    /// with non-C-identifier bytes encoded as `_XX_` (lowercase
    /// hex). The loop guard `oi + 6 < maxsize` is reproduced exactly:
    /// a one-character name comes out empty, and a name of all
    /// encoded bytes loses its last character.
    fn encoded_name(&mut self, bound: usize) -> Option<String> {
        let len = self.u32_leb(bound)? as usize;
        if len > 0xffff {
            return None;
        }
        let orig = self.str_bytes(bound, len)?;
        let maxsize = len * 4 + 2;
        let mut out: Vec<u8> = Vec::with_capacity(maxsize);
        let mut i = 0usize;
        while i < len && out.len() + 6 < maxsize {
            let c = orig[i];
            if wasm_name_char_ok(orig, i, len) {
                out.push(c);
            } else {
                out.extend_from_slice(format!("_{c:02x}_").as_bytes());
            }
            i += 1;
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }

    /// Reference `consume_init_expr_r`: a constant-expression
    /// bytecode run up to the `eoc` terminator (0x0b). Returns the
    /// consumed length (always nonzero on success).
    fn init_expr(&mut self, bound: usize) -> Option<usize> {
        if bound >= self.data.len() || self.pos > bound {
            return None;
        }
        let start = self.pos;
        while self.pos <= bound {
            let op = self.byte(bound)?;
            if op == 0x0b {
                return Some(self.pos - start);
            }
            match op {
                0x23 | 0x41 | 0xd2 => {
                    if !self.leb(bound, 5) {
                        return None;
                    }
                }
                0x42 => {
                    if !self.leb(bound, 10) {
                        return None;
                    }
                }
                0x43 => {
                    if !self.skip(bound, 4) {
                        return None;
                    }
                }
                0x44 => {
                    if !self.skip(bound, 8) {
                        return None;
                    }
                }
                0xd0 => {
                    if !self.leb(bound, 5) {
                        return None;
                    }
                }
                0xfd => {
                    let sub = self.u32_leb(bound)?;
                    if sub != 12 || !self.skip(bound, 16) {
                        return None;
                    }
                }
                0xfb => {
                    let sub = self.u32_leb(bound)?;
                    let n = match sub {
                        0..=1 | 6..=7 | 11..=14 | 16 | 20..=23 => 1,
                        2..=5 | 8..=10 | 17..=19 => 2,
                        15 | 26..=30 => 0,
                        _ => return None,
                    };
                    for _ in 0..n {
                        if !self.leb(bound, 5) {
                            return None;
                        }
                    }
                }
                _ => {
                    if !(0x45..=0xc4).contains(&op) && op != 0xd1 && op != 0xd3 && op != 0xd4 {
                        return None;
                    }
                }
            }
        }
        None
    }

    /// Reference `consume_locals_r`: the local-entry count, or 0 on
    /// failure (also 0 when `count` is 0, which the caller accepts).
    fn locals(&mut self, bound: usize, count: u32) -> u32 {
        if !(1..=32767).contains(&count) {
            return 0;
        }
        for _ in 0..count {
            if self.u32_leb(bound).is_none() || self.valtype(bound).is_none() {
                return 0;
            }
        }
        count
    }
}

/// The `WASM_IS_OK` test from `consume_encoded_name_new`: letters,
/// non-leading digits, and underscores that do not start a `_XX_`
/// sequence pass through unchanged.
fn wasm_name_char_ok(s: &[u8], i: usize, max: usize) -> bool {
    let c = s[i];
    if c.is_ascii_alphabetic() || (i != 0 && c.is_ascii_digit()) {
        return true;
    }
    if c == b'_' {
        if max - i < 4 {
            return true;
        }
        let is_hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
        return !is_hex(s[i + 1]) || !is_hex(s[i + 2]) || s[i + 3] != b'_';
    }
    false
}

/// Inclusive bound of a section payload (`payload_data +
/// payload_len - 1`), or `None` for an empty payload.
fn wasm_sec_bound(sec: &WasmSection) -> Option<usize> {
    sec.payload_data
        .checked_add(sec.payload_len)
        .and_then(|end| end.checked_sub(1))
        .map(|b| b as usize)
}

/// Reference `r_bin_wasm_get_sections`: the section walk from offset
/// 8. A section with size 0, or one whose id/size cannot be read,
/// ends the walk with the sections so far (`beach`). A section that
/// runs past the end of file has its size reduced to fit. Unknown
/// section ids are skipped whole here; the reference skips one byte
/// short and re-reads the last payload byte as the next id, which
/// misparses the rest of the file (see `docs/round21/parity.md`).
fn wasm_sections(data: &[u8]) -> Vec<WasmSection> {
    let mut out = Vec::new();
    if data.len() < 8 {
        return out;
    }
    let bound = data.len() - 1;
    let mut cur = WasmCursor { data, pos: 8 };
    while cur.pos <= bound {
        let id = match cur.u7(bound) {
            Some(v) => v,
            None => break,
        };
        let mut size = match cur.u32_leb(bound) {
            Some(v) => v,
            None => break,
        };
        if size < 1 {
            break;
        }
        let offset = cur.pos as u64;
        let name = match id {
            0 => match cur.encoded_name(bound) {
                Some(n) => n,
                None => break,
            },
            1 => "type".to_string(),
            2 => "import".to_string(),
            3 => "function".to_string(),
            4 => "table".to_string(),
            5 => "memory".to_string(),
            6 => "global".to_string(),
            7 => "export".to_string(),
            8 => "start".to_string(),
            9 => "element".to_string(),
            10 => "code".to_string(),
            11 => "data".to_string(),
            12 => "datacount".to_string(),
            13 => "tag".to_string(),
            _ => {
                cur.pos = cur.pos.saturating_add(size as usize);
                continue;
            }
        };
        if offset + size as u64 - 1 > bound as u64 {
            let diff = size as u64 - (bound as u64 + 1 - offset);
            size -= diff as u32;
        }
        let payload_data = cur.pos as u64;
        let payload_len = match (size as u64).checked_sub(payload_data - offset) {
            Some(v) => v,
            None => break,
        };
        cur.pos = cur.pos.saturating_add(payload_len as usize);
        out.push(WasmSection {
            id,
            size,
            name,
            offset,
            payload_data,
            payload_len,
        });
    }
    out
}

/// Reference `count_fits_r`.
fn wasm_count_fits(cur: &WasmCursor, bound: usize, count: u32) -> bool {
    cur.pos <= bound && count as u64 <= (bound - cur.pos + 1) as u64
}

fn wasm_parse_type_vec(cur: &mut WasmCursor, bound: usize) -> Option<Vec<u8>> {
    let count = cur.u32_leb(bound)?;
    if !wasm_count_fits(cur, bound, count) {
        return None;
    }
    let mut types = Vec::new();
    for _ in 0..count {
        types.push(cur.valtype(bound)?);
    }
    Some(types)
}

/// Reference `parse_field_type`: a packed type (0x77/0x78) is a
/// single byte, anything else a value type, then a mutability byte.
fn wasm_parse_field_type(cur: &mut WasmCursor, bound: usize) -> Option<()> {
    let t = cur.byte(bound)?;
    if t != 0x77 && t != 0x78 {
        cur.pos -= 1;
        cur.valtype(bound)?;
    }
    cur.mutability(bound)?;
    Some(())
}

/// Reference `parse_composite_type`: `Some(Some(..))` is a function
/// type (arg/ret counts kept), `Some(None)` an array/struct type,
/// `None` a parse failure.
fn wasm_parse_composite_type(
    cur: &mut WasmCursor,
    bound: usize,
    form: u8,
) -> Option<Option<WasmFuncType>> {
    match form {
        0x60 => {
            let args = wasm_parse_type_vec(cur, bound)?;
            let rets = wasm_parse_type_vec(cur, bound)?;
            Some(Some(WasmFuncType {
                args: args.len() as u32,
                rets: rets.len() as u32,
            }))
        }
        0x5e => {
            wasm_parse_field_type(cur, bound)?;
            Some(None)
        }
        0x5f => {
            let count = cur.u32_leb(bound)?;
            if !wasm_count_fits(cur, bound, count) {
                return None;
            }
            for _ in 0..count {
                wasm_parse_field_type(cur, bound)?;
            }
            Some(None)
        }
        _ => None,
    }
}

/// Reference `parse_subtype` (rec-group members excluded: the `sub`
/// forms 0x4f/0x50 read their supertype list first).
fn wasm_parse_subtype(
    cur: &mut WasmCursor,
    bound: usize,
    first: u8,
) -> Option<Option<WasmFuncType>> {
    let mut form = first;
    if first == 0x4f || first == 0x50 {
        let count = cur.u32_leb(bound)?;
        if !wasm_count_fits(cur, bound, count) {
            return None;
        }
        for _ in 0..count {
            cur.u32_leb(bound)?;
        }
        form = cur.byte(bound)?;
    }
    wasm_parse_composite_type(cur, bound, form)
}

/// Reference `parse_type_section`: rec groups (0x4e) hold several
/// subtypes; a failure anywhere drops the whole section (`None`).
fn wasm_parse_type_section(data: &[u8], sec: &WasmSection) -> Option<Vec<Option<WasmFuncType>>> {
    let bound = wasm_sec_bound(sec)?;
    let mut cur = WasmCursor {
        data,
        pos: sec.payload_data as usize,
    };
    let groups = cur.u32_leb(bound)?;
    if !wasm_count_fits(&cur, bound, groups) {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..groups {
        let first = cur.byte(bound)?;
        let mut count = 1u32;
        if first == 0x4e {
            count = cur.u32_leb(bound)?;
            if !wasm_count_fits(&cur, bound, count) {
                return None;
            }
        }
        for _ in 0..count {
            let subtype = if first == 0x4e {
                cur.byte(bound)?
            } else {
                first
            };
            out.push(wasm_parse_subtype(&mut cur, bound, subtype)?);
        }
    }
    Some(out)
}

/// Reference `parse_vec`: a count-prefixed vector; a count of 0 (or
/// a negative one read as signed) yields `None`, an oversized count
/// is clamped to the remaining file bytes, and the first entry that
/// fails to parse ends the vector with the entries so far. `None`
/// and an empty `Some` are distinct: a missing section is `None`,
/// a present-but-unparseable first entry is `Some(vec![])`.
fn wasm_parse_vec<T>(
    data: &[u8],
    sec: &WasmSection,
    mut parse_entry: impl FnMut(&mut WasmCursor, usize, u32) -> Option<T>,
) -> Option<Vec<T>> {
    let bound = wasm_sec_bound(sec)?;
    let mut cur = WasmCursor {
        data,
        pos: sec.payload_data as usize,
    };
    let mut count = cur.u32_leb(bound)?;
    if count as u64 > data.len() as u64 {
        count = (data.len() - cur.pos) as u32;
    }
    if (count as i32) < 1 {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..count {
        match parse_entry(&mut cur, bound, i) {
            Some(e) => out.push(e),
            None => break,
        }
    }
    Some(out)
}

fn wasm_parse_import_entry(cur: &mut WasmCursor, bound: usize) -> Option<WasmImport> {
    let module = cur.encoded_name(bound)?;
    let field = cur.encoded_name(bound)?;
    let kind = cur.u7(bound)?;
    match kind {
        0 => {
            cur.u32_leb(bound)?;
        }
        1 => {
            cur.valtype(bound)?;
            cur.limits(bound)?;
        }
        2 => {
            cur.limits(bound)?;
        }
        3 => {
            cur.valtype(bound)?;
            cur.mutability(bound)?;
        }
        _ => return None,
    }
    Some(WasmImport {
        module,
        field,
        kind,
    })
}

/// Reference `parse_import_sec`: imports are grouped into four
/// vectors by kind (function, table, memory, global); a count over
/// 0xfffff or an unreadable count yields no imports at all, while a
/// bad entry keeps the imports parsed so far.
fn wasm_parse_imports(data: &[u8], sections: &[WasmSection]) -> [Vec<WasmImport>; 4] {
    let mut out: [Vec<WasmImport>; 4] = Default::default();
    let Some(sec) = sections.iter().find(|s| s.id == 2) else {
        return out;
    };
    let Some(bound) = wasm_sec_bound(sec) else {
        return out;
    };
    let mut cur = WasmCursor {
        data,
        pos: sec.payload_data as usize,
    };
    let count = match cur.u32_leb(bound) {
        Some(c) => c,
        None => return out,
    };
    if count > 0xfffff {
        return out;
    }
    for _ in 0..count {
        match wasm_parse_import_entry(&mut cur, bound) {
            Some(imp) if imp.kind < 4 => out[imp.kind as usize].push(imp),
            _ => break,
        }
    }
    out
}

fn wasm_parse_code_entry(cur: &mut WasmCursor, bound: usize) -> Option<WasmCode> {
    let body_size = cur.u32_leb(bound)?;
    let body_end = cur.pos.checked_add(body_size as usize)?.checked_sub(1)?;
    if body_end > bound {
        return None;
    }
    let j = cur.pos;
    let local_count = cur.u32_leb(bound)?;
    if cur.locals(bound, local_count) < local_count {
        return None;
    }
    let code = cur.pos as u64;
    let len = (body_size as u64).checked_sub(code - j as u64)?;
    if len == 0 {
        return None;
    }
    cur.pos = cur.pos.checked_add(len as usize - 1)?;
    if cur.byte(bound)? != 0x0b {
        return None;
    }
    Some(WasmCode { code, len })
}

fn wasm_parse_global_entry(cur: &mut WasmCursor, bound: usize) -> Option<WasmGlobal> {
    let file_offset = cur.pos as u64;
    let content_type = cur.valtype(bound)?;
    cur.mutability(bound)?;
    cur.init_expr(bound)?;
    Some(WasmGlobal {
        file_offset,
        content_type,
    })
}

fn wasm_parse_export_entry(cur: &mut WasmCursor, bound: usize, sec_i: u32) -> Option<WasmExport> {
    let field = cur.encoded_name(bound)?;
    let kind = cur.u7(bound)?;
    let index = cur.u32_leb(bound)?;
    Some(WasmExport {
        field,
        kind,
        index,
        sec_i,
    })
}

/// Reference `r_bin_wasm_get_start`: the first start section's
/// function index, or `u32::MAX` when there is none / it is
/// unreadable.
fn wasm_start(data: &[u8], sections: &[WasmSection]) -> u32 {
    let Some(sec) = sections.iter().find(|s| s.id == 8) else {
        return u32::MAX;
    };
    let Some(bound) = wasm_sec_bound(sec) else {
        return u32::MAX;
    };
    let mut cur = WasmCursor {
        data,
        pos: sec.payload_data as usize,
    };
    cur.u32_leb(bound).unwrap_or(u32::MAX)
}

/// The function-name map from the `name` custom section, if any.
/// Only the first name subsection is read (see the module docs):
/// the reference seeks to the end of the custom section after it,
/// so a module subsection first hides the function names. Only a
/// leading function subsection yields names.
fn wasm_func_names(
    data: &[u8],
    sections: &[WasmSection],
) -> std::collections::HashMap<u32, String> {
    let mut out = std::collections::HashMap::new();
    let Some(sec) = sections.iter().find(|s| {
        s.id == 0
            && s.size > 6
            && (s.offset as usize) + 5 <= data.len()
            && &data[s.offset as usize..s.offset as usize + 5] == b"\x04name"
    }) else {
        return out;
    };
    let Some(bound) = wasm_sec_bound(sec) else {
        return out;
    };
    let mut cur = WasmCursor {
        data,
        pos: sec.payload_data as usize,
    };
    if cur.pos >= bound {
        return out;
    }
    let ty = match cur.u7(bound) {
        Some(t) => t,
        None => return out,
    };
    if cur.u32_leb(bound).is_none() {
        return out;
    }
    match ty {
        0 => {
            let _ = cur.encoded_name(bound);
        }
        1 => {
            if let Some(count) = cur.u32_leb(bound) {
                for _ in 0..count {
                    let idx = match cur.u32_leb(bound) {
                        Some(v) => v,
                        None => break,
                    };
                    let name = match cur.encoded_name(bound) {
                        Some(n) => n,
                        None => break,
                    };
                    out.entry(idx).or_insert(name);
                }
            }
        }
        2 => {
            // Local names: a per-function namemap, parsed and
            // discarded (the reference keeps it, nothing in
            // `rabin2` output reads it).
            if let Some(count) = cur.u32_leb(bound) {
                for _ in 0..count {
                    if cur.u32_leb(bound).is_none() {
                        break;
                    }
                    if let Some(n) = cur.u32_leb(bound) {
                        for _ in 0..n {
                            if cur.u32_leb(bound).is_none() {
                                break;
                            }
                            if cur.encoded_name(bound).is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Reference `vec_bsearch` with `_export_finder` over the exports
/// sorted by (kind, index, sec_i): the first match a binary search
/// lands on, which for duplicate (kind, index) pairs depends on the
/// vector length.
fn wasm_find_export(exports: &[WasmExport], kind: u8, index: u32) -> Option<&WasmExport> {
    let mut low: i64 = 0;
    let mut high: i64 = exports.len() as i64 - 1;
    while low <= high {
        let mid = low + ((high - low) >> 1);
        let exp = &exports[mid as usize];
        match (exp.kind, exp.index).cmp(&(kind, index)) {
            std::cmp::Ordering::Equal => return Some(exp),
            std::cmp::Ordering::Less => low = mid + 1,
            std::cmp::Ordering::Greater => high = mid - 1,
        }
    }
    None
}

/// Reference `sym_set_content_type`: the size a global symbol gets
/// from its value type (reference types keep size 0).
fn wasm_global_content_size(t: u8) -> u64 {
    match t {
        0x7f | 0x7d => 4,
        0x7e | 0x7c => 8,
        0x7b => 16,
        _ => 0,
    }
}

/// Reference `symbol_name` for a function: the export name wins
/// (even when empty), then the name-section name (only when
/// non-empty), then the synthetic `fcn.N`.
fn wasm_func_symbol_name(
    exports: &[WasmExport],
    func_names: &std::collections::HashMap<u32, String>,
    ordinal: u32,
) -> (String, bool) {
    if let Some(e) = wasm_find_export(exports, 0, ordinal) {
        return (e.field.clone(), true);
    }
    if let Some(n) = func_names.get(&ordinal)
        && !n.is_empty()
    {
        return (n.clone(), false);
    }
    (format!("fcn.{ordinal}"), false)
}

fn from_wasm(data: &[u8], extract: bool) -> BinFile {
    let sections = wasm_sections(data);
    let sec = |id: u8| sections.iter().find(|s| s.id == id);
    // Reference init order: types, imports, functions, tables,
    // memories, globals, exports, codes, datas, custom names,
    // entrypoint. Types, tables, memories, elements and datas are
    // parsed but their results only feed `get_cc`/analysis paths
    // our CLI does not surface, so they are dropped here.
    let _types: Vec<Option<WasmFuncType>> = match sec(1) {
        Some(s) => wasm_parse_type_section(data, s).unwrap_or_default(),
        None => Vec::new(),
    };
    let imports = wasm_parse_imports(data, &sections);
    let _funcs: Vec<u32> = match sec(3) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| cur.u32_leb(bound)).unwrap_or_default(),
        None => Vec::new(),
    };
    let _tables: Vec<()> = match sec(4) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| {
            cur.valtype(bound)?;
            cur.limits(bound)?;
            Some(())
        })
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let _memories: Vec<()> = match sec(5) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| {
            cur.limits(bound)?;
            Some(())
        })
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let globals: Vec<WasmGlobal> = match sec(6) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| wasm_parse_global_entry(cur, bound))
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let mut exports: Vec<WasmExport> = match sec(7) {
        Some(s) => wasm_parse_vec(data, s, wasm_parse_export_entry).unwrap_or_default(),
        None => Vec::new(),
    };
    exports.sort_by_key(|e| (e.kind, e.index, e.sec_i));
    let codes: Option<Vec<WasmCode>> = match sec(10) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| wasm_parse_code_entry(cur, bound)),
        None => None,
    };
    let _elements: Vec<()> = match sec(9) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| {
            cur.u32_leb(bound)?;
            cur.init_expr(bound)?;
            let num = cur.u32_leb(bound)?;
            // The reference never increments its counter here, so
            // this consumes u32s until the section bound, not `num`
            // of them; reproduced as-is (elements are not observable
            // in rabin2 output).
            let j = 0u32;
            while cur.pos <= bound && j < num {
                cur.u32_leb(bound)?;
            }
            Some(())
        })
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let _datas: Vec<()> = match sec(11) {
        Some(s) => wasm_parse_vec(data, s, |cur, bound, _| {
            cur.u32_leb(bound)?;
            cur.init_expr(bound)?;
            let size = cur.u32_leb(bound)? as usize;
            cur.pos = cur.pos.saturating_add(size);
            Some(())
        })
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let func_names = wasm_func_names(data, &sections);

    // Reference `r_bin_wasm_get_entrypoint` + `entries()`: the start
    // index looks the code vector up directly (see the module docs);
    // a zero/missing entrypoint falls back to the first code body.
    let start = wasm_start(data, &sections);
    let entrypoint: u64 = match (&codes, start) {
        (Some(codes), s) if s != u32::MAX => codes.get(s as usize).map(|c| c.code).unwrap_or(0),
        _ => 0,
    };
    let entry: u64 = if entrypoint != 0 {
        entrypoint
    } else {
        match &codes {
            Some(codes) => codes.first().map(|c| c.code).unwrap_or(0),
            None => 0,
        }
    };

    let num_func_imports = imports[0].len() as u32;
    let num_global_imports = imports[3].len() as u32;

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Wasm,
            arch: Arch::Wasm,
            bits: 32,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections: sections
            .iter()
            .map(|s| Section {
                name: s.name.clone(),
                vaddr: s.offset,
                paddr: s.offset,
                size: s.payload_len,
                vsize: s.payload_len,
                perm: Perm::default(),
                flags: 0,
                is_segment: false,
                // Reference `sections_vec`: DATA and MEMORY.
                is_data: s.id == 11 || s.id == 5,
            })
            .collect(),
        ..Default::default()
    };

    // Reference `imports_vec` / `symbols_vec`: imports grouped by
    // kind (function, table, memory, global), each with a per-kind
    // ordinal. Import symbols carry no address (the reference's
    // vaddr/paddr are UT64_MAX, printed as `----------`; ours
    // prints the same for an imported symbol with addr 0).
    for (kind, imps) in imports.iter().enumerate() {
        for imp in imps {
            out.symbols.push(Symbol {
                name: imp.field.clone(),
                addr: 0,
                size: 0,
                kind: if kind == 0 {
                    SymbolKind::Func
                } else {
                    SymbolKind::Object
                },
                bind: SymbolBind::Unknown,
                is_import: true,
            });
            out.imports.push(Import {
                name: imp.field.clone(),
                lib: imp.module.clone(),
                addr: 0,
            });
        }
    }

    // Reference `symbols_vec`: code symbols, then globals — but only
    // when a code section parsed at all (`symbols_add_code` fails
    // without one and the globals are never reached, while the
    // imports above stay).
    if let Some(codes) = &codes {
        for (code_idx, code) in codes.iter().enumerate() {
            let ordinal = num_func_imports + code_idx as u32;
            let (name, exported) = wasm_func_symbol_name(&exports, &func_names, ordinal);
            out.symbols.push(Symbol {
                name,
                addr: code.code,
                size: code.len,
                kind: SymbolKind::Func,
                bind: if exported {
                    SymbolBind::Global
                } else {
                    SymbolBind::Unknown
                },
                is_import: false,
            });
        }
        for (i, g) in globals.iter().enumerate() {
            let ordinal = num_global_imports + i as u32;
            let (name, exported) = match wasm_find_export(&exports, 3, ordinal) {
                Some(e) => (e.field.clone(), true),
                None => (format!("global.{ordinal}"), false),
            };
            out.symbols.push(Symbol {
                name,
                addr: g.file_offset,
                size: wasm_global_content_size(g.content_type),
                kind: SymbolKind::Object,
                bind: if exported {
                    SymbolBind::Global
                } else {
                    SymbolBind::Unknown
                },
                is_import: false,
            });
        }
    }

    // The export list behind `rabin2 -E` (symbols with bind GLOBAL):
    // exported defined functions and exported globals. Exported
    // memories/tables and exported imports have no symbol and are
    // not listed by the reference either. Like the global symbols,
    // these only exist when a code section parsed (see above).
    if let Some(codes) = &codes {
        for e in &exports {
            if e.kind == 0
                && e.index >= num_func_imports
                && let Some(c) = codes.get((e.index - num_func_imports) as usize)
            {
                out.exports.push(Export {
                    name: e.field.clone(),
                    addr: c.code,
                });
            }
        }
        for e in &exports {
            if e.kind == 3
                && e.index >= num_global_imports
                && let Some(g) = globals.get((e.index - num_global_imports) as usize)
            {
                out.exports.push(Export {
                    name: e.field.clone(),
                    addr: g.file_offset,
                });
            }
        }
    }

    if entry != 0 {
        // The reference's `baddr` callback returns 0 for wasm.
        out.entries.push(Entry {
            paddr: entry,
            vaddr: entry,
            hpaddr: u64::MAX,
            hvaddr: None,
            baddr: 0,
            kind: EntryKind::Program,
        });
    }

    if extract {
        out.strings = extract_strings(data, &out.sections, 4, 32, false);
    }
    out
}

/// Dalvik DEX (`libr/bin/p/bin_dex.c` and
/// `libr/bin/format/dex/dex.c`): a 112-byte header, then the id
/// tables (strings, types, protos, fields, methods, classes) and the
/// data area (string_data items, type lists, class_data items, code
/// items). The port follows the reference closely, including its
/// clamping of table sizes to the file and its quirks, because
/// `rabin2 -I/-S/-s/-i/-e/-z` output is compared against it
/// differentially (see `docs/round22/parity.md`):
///
/// * the header must be at least 112 bytes with a little-endian tag
///   (`0x12345678`); the string table must fit or the whole load
///   fails, while the other tables are clamped to the bytes left;
/// * sections are derived from the code range, not from the header:
///   `header` (0..112), `constpool` (112..first code), `code`
///   (first..last code byte), `data` (last code..EOF), `file`
///   (0..EOF); with no code the constpool runs to `data_off` and
///   there is no code section. `code` and `file` are also segments;
/// * symbols come from the class_data walk in reference order:
///   static fields, instance fields, direct methods, virtual methods
///   per class, then imports for methods whose class has no
///   class_def. A method with code is `FUNC` at `code_off + 16`
///   with size `insns_size * 2`; one without is `METH` at its
///   encoded-method record with size 0. A code offset whose header
///   would run past EOF skips the symbol but still marks the method
///   as defined, so it never becomes an import either;
/// * entries are the first code method ending in
///   `.onCreate(Landroid/os/Bundle;)V`, else the first ending in
///   `.main([Ljava/lang/String;)V`;
/// * strings follow the reference `strings()` callback: length 6..512
///   from the string table, class descriptors skipped, and a single
///   bad offset or overrun drops the whole list.
/// * classes have no home in the workspace model (`BinFile` carries
///   no class list and `rabin2` has no `-c` flag): a class is visible
///   through its field/method symbols, as for every other format.
const DEX_HEADER_SIZE: usize = 112;
const DEX_ENDIAN_CONSTANT: u32 = 0x12345678;
/// Reference `R_BIN_SIZEOF_STRINGS`: the strings callback only
/// reports strings shorter than this.
const DEX_MAX_STRING_LEN: u64 = 512;

struct DexHeader {
    header_size: u32,
    endian: u32,
    strings_size: u32,
    strings_off: u32,
    types_size: u32,
    types_off: u32,
    protos_size: u32,
    protos_off: u32,
    fields_off: u32,
    methods_size: u32,
    methods_off: u32,
    classes_off: u32,
    data_off: u32,
}

#[derive(Clone, Copy)]
struct DexProto {
    return_type_id: u32,
    parameters_off: u32,
}

#[derive(Clone, Copy)]
struct DexField {
    type_id: u16,
    name_id: u32,
}

#[derive(Clone, Copy)]
struct DexMethod {
    class_id: u16,
    proto_id: u16,
    name_id: u32,
}

#[derive(Clone, Copy)]
struct DexClass {
    class_id: u32,
    class_data_off: u32,
}

fn dex_u16(data: &[u8], off: u64) -> Option<u16> {
    let off = usize::try_from(off).ok()?;
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn dex_u32(data: &[u8], off: u64) -> Option<u32> {
    let off = usize::try_from(off).ok()?;
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reference `r_buf_uleb128`: up to 10 bytes (a full u64), with
/// overflow and truncation both failing.
fn dex_uleb(data: &[u8], mut pos: u64) -> Option<(u64, usize)> {
    let mut out: u64 = 0;
    let mut shift = 0u32;
    for n in 0..10usize {
        let b = *data.get(usize::try_from(pos).ok()?)?;
        pos += 1;
        if shift == 63 && b > 1 {
            return None;
        }
        out |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((out, n + 1));
        }
        shift += 7;
    }
    None
}

/// A parsed DEX file: the header plus the id tables, following the
/// reference `r_bin_dex_new_buf` clamping rules.
struct Dex<'a> {
    data: &'a [u8],
    header: DexHeader,
    strings: Vec<u32>,
    types: Vec<u32>,
    protos: Vec<DexProto>,
    methods: Vec<DexMethod>,
    classes: Vec<DexClass>,
}

impl<'a> Dex<'a> {
    /// Reference `r_bin_dex_new_buf`: fails on a short file, a header
    /// smaller than 112 bytes or smaller than the file size, a
    /// non-little-endian tag, a string table outside the file, or a
    /// type table outside the file; the other tables are clamped to
    /// the bytes left in the file.
    fn load(data: &'a [u8]) -> Result<Dex<'a>> {
        let len = data.len() as u64;
        if data.len() < DEX_HEADER_SIZE {
            return Err(Error::Truncated {
                expected: DEX_HEADER_SIZE,
                got: data.len(),
            });
        }
        let w = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let header = DexHeader {
            header_size: w(36),
            endian: w(40),
            strings_size: w(56),
            strings_off: w(60),
            types_size: w(64),
            types_off: w(68),
            protos_size: w(72),
            protos_off: w(76),
            fields_off: w(84),
            methods_size: w(88),
            methods_off: w(92),
            classes_off: w(100),
            data_off: w(108),
        };
        if header.header_size < DEX_HEADER_SIZE as u32
            || (w(32) as u64) < (header.header_size as u64)
        {
            return Err(Error::Parse("invalid dex header size".into()));
        }
        if header.endian != DEX_ENDIAN_CONSTANT {
            return Err(Error::Unsupported("non-little-endian dex".into()));
        }
        // The reference clamps a table to the bytes left when its
        // declared span would run past EOF (types instead fail the
        // load when the table starts past EOF or its size overflows).
        let clamp = |off: u32, count: u32, entry: u64| -> u32 {
            let bytes = count as u64 * entry;
            if (off as u64).saturating_add(bytes) >= len {
                let avail = len.saturating_sub(off as u64);
                (avail / entry) as u32
            } else {
                count
            }
        };
        let strings_size = header.strings_size;
        let strings_bytes = strings_size as u64 * 4;
        if (header.strings_off as u64).saturating_add(strings_bytes) > len {
            return Err(Error::Parse("dex string table outside file".into()));
        }
        let mut strings = Vec::with_capacity(strings_size as usize);
        for i in 0..strings_size {
            strings.push(dex_u32(data, header.strings_off as u64 + i as u64 * 4).unwrap_or(0));
        }
        let types_size = {
            let bytes = header.types_size as u64 * 4;
            if bytes / 4 != header.types_size as u64 || (header.types_off as u64) >= len {
                return Err(Error::Parse("dex type table outside file".into()));
            }
            clamp(header.types_off, header.types_size, 4)
        };
        let mut types = Vec::with_capacity(types_size as usize);
        for i in 0..types_size {
            types.push(dex_u32(data, header.types_off as u64 + i as u64 * 4).unwrap_or(0));
        }
        let protos_size = clamp(header.protos_off, header.protos_size, 12);
        let mut protos = Vec::with_capacity(protos_size as usize);
        for i in 0..protos_size {
            let off = header.protos_off as u64 + i as u64 * 12;
            protos.push(DexProto {
                return_type_id: dex_u32(data, off + 4).unwrap_or(0),
                parameters_off: dex_u32(data, off + 8).unwrap_or(0),
            });
        }
        let methods_size = clamp(header.methods_off, header.methods_size, 8);
        let mut methods = Vec::with_capacity(methods_size as usize);
        for i in 0..methods_size {
            let off = header.methods_off as u64 + i as u64 * 8;
            methods.push(DexMethod {
                class_id: dex_u16(data, off).unwrap_or(0),
                proto_id: dex_u16(data, off + 2).unwrap_or(0),
                name_id: dex_u32(data, off + 4).unwrap_or(0),
            });
        }
        let classes_size = clamp(header.classes_off, w(96), 32);
        let mut classes = Vec::with_capacity(classes_size as usize);
        for i in 0..classes_size {
            let off = header.classes_off as u64 + i as u64 * 32;
            classes.push(DexClass {
                class_id: dex_u32(data, off).unwrap_or(0),
                class_data_off: dex_u32(data, off + 24).unwrap_or(0),
            });
        }
        Ok(Dex {
            data,
            header,
            strings,
            types,
            protos,
            methods,
            classes,
        })
    }

    /// Reference `getstr` (both dex.c and bin_dex.c): the string_data
    /// item for a string id, validated — the uleb length must fit in
    /// the 6 probe bytes, be smaller than the file, and equal the
    /// UTF-8 character count of the NUL-terminated payload.
    fn getstr(&self, idx: u32) -> Option<String> {
        let off = *self.strings.get(idx as usize)? as u64;
        if off + 6 > self.data.len() as u64 {
            return None;
        }
        let (len, uleb_len) = dex_uleb(self.data, off)?;
        if len >= self.data.len() as u64 {
            return None;
        }
        let start = (off as usize).checked_add(uleb_len)?;
        let rest = self.data.get(start..)?;
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let payload = &rest[..end];
        let s = std::str::from_utf8(payload).ok()?;
        if s.chars().count() as u64 != len {
            return None;
        }
        Some(s.to_string())
    }

    /// A type id's descriptor string.
    fn type_descriptor(&self, type_idx: u32) -> Option<String> {
        let desc_id = *self.types.get(type_idx as usize)?;
        self.getstr(desc_id)
    }

    /// Reference `dex_get_proto`: "(params)return", with "?;" for a
    /// parameter whose type id is out of range and "..." past the
    /// 64 KiB signature cap.
    fn proto_signature(&self, proto_id: u32) -> Option<String> {
        let proto = *self.protos.get(proto_id as usize)?;
        let ret = self.type_descriptor(proto.return_type_id)?;
        let params_off = proto.parameters_off as u64;
        if params_off == 0 {
            return Some(format!("(){ret}"));
        }
        if params_off >= self.data.len() as u64 {
            return None;
        }
        let count = dex_u32(self.data, params_off)?;
        if count > 255 {
            return None;
        }
        let mut sig = String::from("(");
        for i in 0..count {
            let type_idx = dex_u16(self.data, params_off + 4 + i as u64 * 2)?;
            let desc = if (type_idx as usize) < self.types.len() {
                self.type_descriptor(type_idx as u32)
            } else {
                None
            };
            sig.push_str(desc.as_deref().unwrap_or("?;"));
            if sig.len() > 64 * 1024 {
                sig.push_str("...");
                break;
            }
        }
        sig.push_str(&format!("){ret}"));
        Some(sig)
    }

    /// A class's descriptor with the trailing ';' cut, as the
    /// reference does for symbol names (`r_str_replace_char (s, ';',
    /// 0)`).
    fn class_name(&self, type_idx: u32) -> Option<String> {
        let mut name = self.type_descriptor(type_idx)?;
        if let Some(semi) = name.find(';') {
            name.truncate(semi);
        }
        Some(name)
    }

    /// Reference `strings()`: the string table as printable strings,
    /// lengths 6..512, class descriptors skipped; a single bad offset
    /// or overrun drops the whole list.
    fn table_strings(&self) -> Vec<BinString> {
        let len = self.data.len() as u64;
        let mut out = Vec::new();
        for &str_off in self.strings.iter() {
            let str_off = str_off as u64;
            if str_off > len || str_off + 6 > len {
                return Vec::new();
            }
            let Some((str_len, uleb_len)) = dex_uleb(self.data, str_off) else {
                return Vec::new();
            };
            if str_len <= 5 || str_len >= DEX_MAX_STRING_LEN {
                continue;
            }
            let start = str_off + uleb_len as u64;
            if start + str_len >= len {
                return Vec::new();
            }
            let bytes = &self.data[start as usize..(start + str_len) as usize];
            let Ok(value) = std::str::from_utf8(bytes) else {
                continue;
            };
            if (value.starts_with('L') && value.contains('/')) || value.starts_with("[L") {
                continue;
            }
            out.push(BinString {
                addr: str_off,
                value: value.to_string(),
            });
        }
        out
    }
}

/// A cursor over a class_data item, reading uleb128 values the way
/// the reference `peek_uleb` does (sequential reads from the buffer
/// position, failing on a truncated value).
struct DexCursor<'a> {
    data: &'a [u8],
    pos: u64,
}

impl<'a> DexCursor<'a> {
    fn uleb(&mut self) -> Option<u64> {
        let (v, n) = dex_uleb(self.data, self.pos)?;
        self.pos += n as u64;
        Some(v)
    }
}

fn from_dex(data: &[u8], extract: bool) -> Result<BinFile> {
    let dex = Dex::load(data)?;
    let len = data.len() as u64;
    let mut symbols: Vec<Symbol> = Vec::new();
    let mut imports: Vec<Import> = Vec::new();
    let mut defined = vec![false; dex.methods.len()];
    // Encoded members take 2+ bytes, so the class data walk cannot
    // list more members than half the file (the reference's
    // `members_left` budget).
    let mut members_left = len / 2;
    // First and last code byte, for the section split; only code
    // symbols whose end stays inside the file count (the reference's
    // `fast_code_size` skips the rest).
    let mut code_from = u64::MAX;
    let mut code_to = 0u64;
    // Code method symbols in order, for the entry search.
    let mut code_methods: Vec<(String, u64)> = Vec::new();

    for class in &dex.classes {
        let Some(cls_name) = dex.class_name(class.class_id) else {
            continue;
        };
        let class_data_off = class.class_data_off as u64;
        if class_data_off == 0 {
            continue;
        }
        // class_data_offset must sit past the class_defs table.
        let defs_end = dex.header.classes_off as u64 + dex.classes.len() as u64 * 32;
        if class_data_off < defs_end {
            continue;
        }
        let mut cur = DexCursor {
            data,
            pos: class_data_off,
        };
        let Some(static_fields) = cur.uleb() else {
            continue;
        };
        let Some(instance_fields) = cur.uleb() else {
            continue;
        };
        let Some(direct_methods) = cur.uleb() else {
            continue;
        };
        let Some(virtual_methods) = cur.uleb() else {
            continue;
        };
        // Reference `parse_dex_class_fields`: field indices are
        // delta-encoded per list.
        for (count, is_static) in [(static_fields, true), (instance_fields, false)] {
            let mut last = 0u64;
            for _ in 0..count {
                if members_left == 0 {
                    break;
                }
                members_left -= 1;
                let Some(delta) = cur.uleb() else { break };
                let Some(_access) = cur.uleb() else { break };
                last += delta;
                let field_idx = last;
                let total = dex.header.fields_off as u64 + field_idx * 8;
                if total + 8 > len {
                    break;
                }
                // The reference reads the field raw from the buffer
                // at the computed offset, not from the id table.
                let field = DexField {
                    type_id: dex_u16(data, total + 2).unwrap_or(0),
                    name_id: dex_u32(data, total + 4).unwrap_or(0),
                };
                if (field.type_id as usize) >= dex.types.len() {
                    break;
                }
                let Some(name) = dex.getstr(field.name_id) else {
                    continue;
                };
                let Some(type_str) = dex.type_descriptor(field.type_id as u32) else {
                    continue;
                };
                let kind = if is_static { "sfield" } else { "ifield" };
                symbols.push(Symbol {
                    name: format!("{cls_name}.{kind}_{name}:{type_str}"),
                    addr: total,
                    size: 0,
                    kind: SymbolKind::Object,
                    bind: SymbolBind::Unknown,
                    is_import: false,
                });
            }
        }
        // Reference `parse_dex_class_method`: method indices are
        // delta-encoded per list; direct methods first.
        for count in [direct_methods, virtual_methods] {
            let mut last = 0u64;
            for _ in 0..count {
                if members_left == 0 {
                    break;
                }
                members_left -= 1;
                let encoded_addr = cur.pos;
                let Some(delta) = cur.uleb() else { break };
                let Some(access) = cur.uleb() else { break };
                let Some(code_off) = cur.uleb() else { break };
                last += delta;
                let method_idx = last;
                if (method_idx as usize) < defined.len() {
                    defined[method_idx as usize] = true;
                }
                let Some(method) = dex.methods.get(method_idx as usize) else {
                    continue;
                };
                let Some(name) = dex.getstr(method.name_id) else {
                    continue;
                };
                let sig = dex
                    .proto_signature(method.proto_id as u32)
                    .unwrap_or_default();
                let flag_name = format!("{cls_name}.method.{name}{sig}");
                let bind = if access & 1 == 1 {
                    SymbolBind::Global
                } else {
                    SymbolBind::Local
                };
                if code_off > 0 {
                    if code_off + 16 >= len {
                        continue;
                    }
                    let Some(regsz) = dex_u16(data, code_off) else {
                        continue;
                    };
                    let Some(ins_size) = dex_u16(data, code_off + 2) else {
                        continue;
                    };
                    let Some(tries_size) = dex_u16(data, code_off + 6) else {
                        continue;
                    };
                    if regsz == u16::MAX || ins_size == u16::MAX || tries_size == u16::MAX {
                        break;
                    }
                    let Some(insns_size) = dex_u32(data, code_off + 12) else {
                        continue;
                    };
                    let paddr = code_off + 16;
                    let size = insns_size as u64 * 2;
                    symbols.push(Symbol {
                        name: flag_name.clone(),
                        addr: paddr,
                        size,
                        kind: SymbolKind::Func,
                        bind,
                        is_import: false,
                    });
                    if paddr <= len && size <= len && paddr + size <= len {
                        if paddr < code_from {
                            code_from = paddr;
                        }
                        if paddr + size > code_to {
                            code_to = paddr + size;
                        }
                    }
                    if size >= 1 {
                        code_methods.push((flag_name, paddr));
                    }
                } else {
                    symbols.push(Symbol {
                        name: flag_name,
                        addr: encoded_addr,
                        size: 0,
                        kind: SymbolKind::Func,
                        bind,
                        is_import: false,
                    });
                }
            }
        }
    }

    // Reference `dex_loadcode` import pass: every method no class
    // claims, whose class type exists and has a name, becomes an
    // import (plus an imported symbol at its method-table slot).
    let has_code: std::collections::HashSet<u32> = dex.classes.iter().map(|c| c.class_id).collect();
    for (i, method) in dex.methods.iter().enumerate() {
        if defined[i] {
            continue;
        }
        let cid = method.class_id as u32;
        if (cid as usize) >= dex.types.len() || has_code.contains(&cid) {
            continue;
        }
        let Some(class_name) = dex.class_name(cid) else {
            continue;
        };
        if class_name.is_empty() {
            continue;
        }
        let Some(name) = dex.getstr(method.name_id) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let sig = dex
            .proto_signature(method.proto_id as u32)
            .unwrap_or_default();
        let full = format!("{class_name}.method.{name}{sig}");
        let addr = dex.header.methods_off as u64 + i as u64 * 8;
        imports.push(Import {
            name: full.clone(),
            lib: String::new(),
            addr,
        });
        symbols.push(Symbol {
            name: full,
            addr,
            size: 0,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: true,
        });
    }

    // Reference `entries()`: the first code method ending in
    // `.onCreate(Landroid/os/Bundle;)V`, else the first ending in
    // `.main([Ljava/lang/String;)V`.
    let mut entries = Vec::new();
    let entry = code_methods
        .iter()
        .find(|(n, _)| n.len() > 30 && n.ends_with(".onCreate(Landroid/os/Bundle;)V"))
        .or_else(|| {
            code_methods
                .iter()
                .find(|(n, _)| n.len() > 26 && n.ends_with(".main([Ljava/lang/String;)V"))
        });
    if let Some((_, paddr)) = entry {
        entries.push(Entry {
            paddr: *paddr,
            vaddr: *paddr,
            hpaddr: u64::MAX,
            hvaddr: None,
            // The reference `baddr` callback returns 0 for DEX.
            baddr: 0,
            kind: EntryKind::Program,
        });
    }

    // Reference `sections_vec`: with no code the constpool runs to
    // `data_off`; an invalid data offset yields no sections at all.
    let data_off = dex.header.data_off as u64;
    let mut sections: Vec<Section> = Vec::new();
    let mut segments: Vec<Section> = Vec::new();
    if data_off >= DEX_HEADER_SIZE as u64 && data_off <= len {
        if code_from == u64::MAX || code_to == 0 {
            code_from = data_off;
            code_to = data_off;
        }
        let section = |name: &str, addr: u64, size: u64, perm: Perm, is_data: bool| Section {
            name: name.to_string(),
            vaddr: addr,
            paddr: addr,
            size,
            vsize: size,
            perm,
            flags: 0,
            is_segment: false,
            is_data,
        };
        sections.push(section("header", 0, DEX_HEADER_SIZE as u64, Perm::R, false));
        if code_from > DEX_HEADER_SIZE as u64 {
            sections.push(section(
                "constpool",
                DEX_HEADER_SIZE as u64,
                code_from - DEX_HEADER_SIZE as u64,
                Perm::R,
                // The string table lives here, so the reference's
                // `-z` attributes its strings to this section.
                true,
            ));
        }
        if code_to > code_from {
            sections.push(section(
                "code",
                code_from,
                code_to - code_from,
                Perm::RX,
                false,
            ));
            segments.push(Section {
                is_segment: true,
                ..section("code", code_from, code_to - code_from, Perm::RX, false)
            });
        }
        if code_to < len {
            sections.push(section("data", code_to, len - code_to, Perm::R, true));
        }
        sections.push(section("file", 0, len, Perm::R, false));
        segments.push(Section {
            is_segment: true,
            ..section("file", 0, len, Perm::R, false)
        });
    }

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Dex,
            arch: Arch::Dalvik,
            bits: 32,
            endian: Endian::Little,
            entry: entries.first().map(|e| e.vaddr).unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        segments,
        symbols,
        imports,
        entries,
        ..Default::default()
    };
    if extract {
        out.strings = dex.table_strings();
    }
    Ok(out)
}

/// JVM class file (`libr/bin/p/bin_java.c` on top of
/// `shlr/java/class.c`): the 0xCAFEBABE format. The port follows the
/// reference closely, because `rabin2 -I/-S/-s/-i/-E/-e` output is
/// compared against it differentially (see `docs/round25/parity.md`):
///
/// * the check is the magic plus a non-zero constant-pool count and
///   a major version in (0, 1024); the load then fails on a bad
///   constant pool, a short class header, or a truncated interfaces
///   / fields / methods table — but a truncated member only drops
///   the rest of that list, and a class-attributes region with two
///   or fewer bytes left yields no attributes section at all (the
///   reference's `offset + 2 >= len` early return);
/// * sections come from the region offsets the reference records:
///   `constant_pool` (whose reported address is the *interfaces*
///   offset — `r_bin_java_parse_interfaces` overwrites
///   `bin->cp_offset`), `fields` / `methods` (plus one
///   `attrs.<name>` per member, whose size is the record size plus
///   8 — the reference computes `size - (file_offset -
///   attr_offset)` with unsigned wraparound), `interfaces`,
///   `attributes`. Every section's vaddr is its paddr, as the
///   reference reports;
/// * symbols are two per member (the member itself plus a
///   `meta_<name>` symbol at the record offset, kind Unknown — it
///   is metadata, not code), then one imported symbol per
///   Fieldref/Methodref/InterfaceMethodref constant-pool entry, at
///   the entry's CP index as its address;
/// * imports are the same references in constant-pool order, named
///   `Class.member` (the reference's swapped type labels —
///   Fieldref "INTERFACE_METHOD", InterfaceMethodref "FIELD" — have
///   no home in this model, which carries no import type);
/// * entries are the methods named `main`, `<init>` or `<clinit>`,
///   or with the static flag, in file order, at their code offset
///   with the record offset as the header address;
/// * strings are every Utf8 constant-pool entry at its tag offset,
///   filled only when `extract` is set (like the dex port).
/// * not ported: classes (`rabin2 -c`, which our CLI has no flag
///   for) and libraries (`rabin2 -l`, no home in `BinFile`) — the
///   class names are still visible through the field/method symbols
///   and the `Class.member` import names.
fn is_java(data: &[u8]) -> bool {
    data.len() >= 10
        && data.starts_with(b"\xca\xfe\xba\xbe")
        && u16::from_be_bytes([data[8], data[9]]) > 0
        && (1..1024).contains(&u16::from_be_bytes([data[6], data[7]]))
}

/// One constant-pool entry: the tag byte offset plus the decoded
/// payload the symbol/import/string passes need. `a`/`b` hold the
/// two u16 indices (class/name, name/descriptor, ...); `text` the
/// Utf8 payload.
#[derive(Debug, Clone)]
struct JavaCp {
    tag: u8,
    offset: u64,
    a: u16,
    b: u16,
    text: Option<String>,
}

struct JavaClass {
    access_flags: u16,
    attrs_count: u16,
    cp: Vec<Option<JavaCp>>,
    cp_size: u64,
    this_class: u16,
    super_class: u16,
    interfaces_offset: u64,
    interfaces_size: u64,
    interfaces: Vec<u16>,
    fields_offset: u64,
    fields_size: u64,
    methods_offset: u64,
    methods_size: u64,
    attrs_offset: u64,
    attrs_size: u64,
    fields: Vec<JavaMember>,
    methods: Vec<JavaMember>,
}

/// One field_info / method_info record.
#[derive(Debug, Clone)]
struct JavaMember {
    flags: u16,
    name_idx: u16,
    desc_idx: u16,
    descriptor: String,
    attr_count: u16,
    attrs: Vec<(String, u64, u64)>,
    name: String,
    file_offset: u64,
    attr_offset: u64,
    size: u64,
    code_offset: u64,
    code_size: u64,
}

fn java_u16(data: &[u8], off: u64) -> Option<u16> {
    let off = usize::try_from(off).ok()?;
    let b = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn java_u32(data: &[u8], off: u64) -> Option<u32> {
    let off = usize::try_from(off).ok()?;
    let b = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

impl JavaClass {
    fn utf8(&self, idx: u16) -> Option<&str> {
        match self.cp.get(idx as usize)?.as_ref()? {
            JavaCp {
                tag: 1,
                text: Some(t),
                ..
            } => Some(t.as_str()),
            _ => None,
        }
    }

    fn class_name(&self, idx: u16) -> Option<String> {
        match self.cp.get(idx as usize)?.as_ref()? {
            JavaCp { tag: 7, a, .. } => self.utf8(*a).map(str::to_string),
            _ => None,
        }
    }

    fn name_and_type(&self, idx: u16) -> Option<(String, String)> {
        match self.cp.get(idx as usize)?.as_ref()? {
            JavaCp { tag: 12, a, b, .. } => Some((
                self.utf8(*a).unwrap_or("").to_string(),
                self.utf8(*b).unwrap_or("").to_string(),
            )),
            _ => None,
        }
    }
}

fn java_parse_cp(data: &[u8]) -> Result<(Vec<Option<JavaCp>>, u64)> {
    let count = java_u16(data, 8).unwrap_or(0) as usize;
    let mut cp: Vec<Option<JavaCp>> = vec![None; count];
    // adv starts at 2 for the count field; cp_offset is 8.
    let mut adv: u64 = 2;
    let mut i = 1usize;
    while i < count {
        let off = 8 + adv;
        let tag = *data
            .get(off as usize)
            .ok_or_else(|| Error::Parse("java: constant pool overruns file".into()))?;
        // Serialized size of this entry (tag byte included).
        let size: u64 = match tag {
            1 => {
                let len = java_u16(data, off + 1)
                    .ok_or_else(|| Error::Parse("java: truncated Utf8 entry".into()))?
                    as u64;
                3 + len
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => 5,
            5 | 6 => 9,
            7 | 8 | 16 | 19 | 20 => 3,
            15 => 4,
            _ => {
                return Err(Error::Parse(format!(
                    "java: unknown constant-pool tag {tag}"
                )));
            }
        };
        if off + size > data.len() as u64 {
            return Err(Error::Parse("java: constant pool overruns file".into()));
        }
        let (a, b) = match tag {
            7 | 8 | 16 | 19 | 20 => (java_u16(data, off + 1).unwrap_or(0), 0),
            9 | 10 | 11 | 12 | 17 | 18 => (
                java_u16(data, off + 1).unwrap_or(0),
                java_u16(data, off + 3).unwrap_or(0),
            ),
            15 => (data[(off + 1) as usize] as u16, 0),
            _ => (0, 0),
        };
        let text = if tag == 1 {
            let len = java_u16(data, off + 1).unwrap_or(0) as usize;
            let start = (off + 3) as usize;
            Some(String::from_utf8_lossy(&data[start..start + len]).into_owned())
        } else {
            None
        };
        cp[i] = Some(JavaCp {
            tag,
            offset: off,
            a,
            b,
            text,
        });
        adv += size;
        if tag == 5 || tag == 6 {
            // Long/Double occupy two slots; the second holds no bytes.
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok((cp, adv))
}

/// Parse one attributes table at `off` (count + entries), returning
/// the bytes consumed and, for each attribute, its name, start and
/// total size. A table that overruns the file stops the list — the
/// reference breaks the enclosing member loop the same way.
fn java_parse_attrs(data: &[u8], off: u64, cp: &JavaClass) -> (u64, Vec<(String, u64, u64)>) {
    let Some(count) = java_u16(data, off) else {
        return (0, Vec::new());
    };
    let mut adv: u64 = 2;
    let mut out = Vec::new();
    for _ in 0..count {
        let start = off + adv;
        let Some(name_idx) = java_u16(data, start) else {
            break;
        };
        let Some(len) = java_u32(data, start + 2) else {
            break;
        };
        let size = 6 + len as u64;
        if start + size > data.len() as u64 {
            break;
        }
        let name = cp.utf8(name_idx).unwrap_or("").to_string();
        out.push((name, start, size));
        adv += size;
    }
    (adv, out)
}

/// Parse the fields or methods table at `off`. A member whose header
/// does not fit, or whose attributes overrun the file, ends the list
/// (the reference breaks the loop the same way); members parsed so
/// far are kept.
fn java_parse_members(
    data: &[u8],
    off: u64,
    cp: &JavaClass,
    is_method: bool,
) -> (u64, Vec<JavaMember>) {
    let Some(count) = java_u16(data, off) else {
        return (0, Vec::new());
    };
    let mut adv: u64 = 2;
    let mut out = Vec::new();
    for ord in 0..count {
        let start = off + adv;
        // The reference's method reader requires offset + 8 < len
        // (strict); its field reader requires 8 bytes remaining.
        let fits = if is_method {
            start + 8 < data.len() as u64
        } else {
            start + 8 <= data.len() as u64
        };
        if !fits {
            break;
        }
        let flags = java_u16(data, start).unwrap_or(0);
        let name_idx = java_u16(data, start + 2).unwrap_or(0);
        let desc_idx = java_u16(data, start + 4).unwrap_or(0);
        let descriptor = cp.utf8(desc_idx).unwrap_or("").to_string();
        let attr_count = java_u16(data, start + 6).unwrap_or(0);
        // The reference falls back to `sym.method_%08x` /
        // `sym.field_%08x` when the name does not resolve, and to
        // "NULL" for a missing descriptor.
        let name = cp.utf8(name_idx).map_or_else(
            || {
                format!(
                    "sym.{}_{ord:08x}",
                    if is_method { "method" } else { "field" }
                )
            },
            str::to_string,
        );
        let attr_off = start + 8;
        let (attr_adv, attrs) = java_parse_attrs(data, start + 6, cp);
        // java_parse_attrs stops at the first bad attribute; if it
        // consumed fewer than attr_count entries the record is
        // corrupt and the list ends here.
        if attrs.len() as u16 != attr_count {
            break;
        }
        // attr_adv already covers the count word plus every
        // attribute's bytes; the loop below only hunts for Code.
        let size = 6 + attr_adv;
        let mut code_offset = 0u64;
        let mut code_size = 0u64;
        for (aname, astart, asize) in &attrs {
            if aname == "Code" && code_offset == 0 {
                // max_stack(2) + max_locals(2) + code_length(4),
                // then the bytecode; the reference clamps the
                // length to the attribute's remaining bytes.
                let clen = java_u32(data, astart + 10).unwrap_or(0) as u64;
                let avail = asize.saturating_sub(14);
                code_size = clen.min(avail);
                code_offset = astart + 14;
            }
        }
        out.push(JavaMember {
            flags,
            name_idx,
            desc_idx,
            descriptor,
            attr_count,
            attrs: attrs.clone(),
            name,
            file_offset: start,
            attr_offset: attr_off,
            size,
            code_offset,
            code_size,
        });
        adv += size;
    }
    (adv, out)
}

fn parse_java_class(data: &[u8]) -> Result<JavaClass> {
    let len = data.len() as u64;
    if len < 10 || !data.starts_with(b"\xca\xfe\xba\xbe") {
        return Err(Error::Parse("java: bad magic".into()));
    }
    let major = java_u16(data, 6).unwrap_or(0);
    if major == 0 {
        return Err(Error::Parse("java: zero major version".into()));
    }
    let (cp, cp_size) = java_parse_cp(data)?;
    let mut cls = JavaClass {
        access_flags: 0,
        attrs_count: 0,
        cp,
        cp_size,
        this_class: 0,
        super_class: 0,
        interfaces_offset: 0,
        interfaces_size: 0,
        interfaces: Vec::new(),
        fields_offset: 0,
        fields_size: 0,
        methods_offset: 0,
        methods_size: 0,
        attrs_offset: 0,
        attrs_size: 0,
        fields: Vec::new(),
        methods: Vec::new(),
    };
    // Class header: access_flags, this_class, super_class.
    let mut pos = 8 + cp_size;
    let Some(flags) = java_u16(data, pos) else {
        return Err(Error::Parse("java: truncated class header".into()));
    };
    cls.access_flags = flags;
    cls.this_class = java_u16(data, pos + 2).unwrap_or(0);
    cls.super_class = java_u16(data, pos + 4).unwrap_or(0);
    pos += 6;
    // Interfaces: the reference overwrites cp_offset with this
    // offset, which is what the constant_pool section reports.
    cls.interfaces_offset = pos;
    let Some(icount) = java_u16(data, pos) else {
        return Err(Error::Parse("java: truncated interfaces".into()));
    };
    let mut iadv: u64 = 2;
    for _ in 0..icount {
        let Some(idx) = java_u16(data, pos + iadv) else {
            return Err(Error::Parse("java: truncated interfaces".into()));
        };
        cls.interfaces.push(idx);
        iadv += 2;
    }
    cls.interfaces_size = iadv;
    pos += iadv;
    // Fields, then methods (the reference parses in this order).
    cls.fields_offset = pos;
    let (fadv, fields) = java_parse_members(data, pos, &cls, false);
    if fadv == 0 && java_u16(data, pos).is_none() {
        return Err(Error::Parse("java: truncated fields".into()));
    }
    cls.fields_size = fadv;
    cls.fields = fields;
    pos += fadv;
    cls.methods_offset = pos;
    let (madv, methods) = java_parse_members(data, pos, &cls, true);
    if madv == 0 && java_u16(data, pos).is_none() {
        return Err(Error::Parse("java: truncated methods".into()));
    }
    cls.methods_size = madv;
    cls.methods = methods;
    pos += madv;
    // Class attributes: two or fewer bytes left yields no section
    // at all (the reference's `offset + 2 >= len` early return),
    // and a count above its 4096 cap is likewise ignored.
    cls.attrs_offset = pos;
    if len - pos.min(len) > 2
        && let Some(acount) = java_u16(data, pos)
        && acount <= 4096
    {
        cls.attrs_count = acount;
        let (aadv, _) = java_parse_attrs(data, pos, &cls);
        cls.attrs_size = aadv;
    }
    Ok(cls)
}

/// Public view of a parsed JVM class file for the `java` core
/// plugin commands (`libr/core/p/core_java.c`, round 28). The
/// session re-parses the class bytes on demand instead of carrying
/// the constant pool in `BinInfo`.
#[derive(Debug, Clone)]
pub struct JavaCpInfo {
    pub tag: u8,
    pub offset: u64,
    pub a: u16,
    pub b: u16,
    pub text: Option<String>,
    /// Raw big-endian payload word(s) for numeric entries
    /// (Integer/Float in `a`-sized form is not kept; this holds
    /// the 4- or 8-byte value bits).
    pub bits: u64,
}

#[derive(Debug, Clone)]
pub struct JavaMemberInfo {
    pub flags: u16,
    pub name: String,
    pub name_idx: u16,
    pub desc_idx: u16,
    pub descriptor: String,
    pub file_offset: u64,
    pub code_offset: u64,
    pub code_size: u64,
    pub attr_count: u16,
    pub attrs: Vec<(String, u64, u64)>,
}

#[derive(Debug, Clone)]
pub struct JavaClassInfo {
    pub access_flags: u16,
    pub name: String,
    pub super_name: String,
    pub interfaces: Vec<String>,
    pub cp: Vec<Option<JavaCpInfo>>,
    pub cp_size: u64,
    pub fields: Vec<JavaMemberInfo>,
    pub methods: Vec<JavaMemberInfo>,
    pub fields_size: u64,
    pub methods_size: u64,
    pub attrs_size: u64,
    pub attrs_count: u16,
    pub interfaces_size: u64,
    /// Dotted class names the reference lists as imports: the CP
    /// Class entries in constant-pool order, deduplicated.
    pub imports: Vec<String>,
}

impl JavaClassInfo {
    pub fn utf8(&self, idx: u16) -> Option<&str> {
        match self.cp.get(idx as usize)?.as_ref()? {
            JavaCpInfo {
                tag: 1,
                text: Some(t),
                ..
            } => Some(t.as_str()),
            _ => None,
        }
    }

    pub fn class_name(&self, idx: u16) -> Option<String> {
        match self.cp.get(idx as usize)?.as_ref()? {
            JavaCpInfo { tag: 7, a, .. } => self.utf8(*a).map(str::to_string),
            _ => None,
        }
    }
}

/// Parse `data` as a JVM class file for the `java` commands;
/// `None` when it is not one.
pub fn java_class_info(data: &[u8]) -> Option<JavaClassInfo> {
    if !is_java(data) {
        return None;
    }
    let cls = parse_java_class(data).ok()?;
    let member = |m: &JavaMember| JavaMemberInfo {
        flags: m.flags,
        name: m.name.clone(),
        name_idx: m.name_idx,
        desc_idx: m.desc_idx,
        descriptor: m.descriptor.clone(),
        file_offset: m.file_offset,
        code_offset: m.code_offset,
        code_size: m.code_size,
        attr_count: m.attr_count,
        attrs: m.attrs.clone(),
    };
    // Imports are the CP Class entries in constant-pool order,
    // deduplicated, with `/` dotted.
    let mut imports: Vec<String> = Vec::new();
    for e in cls.cp.iter().flatten() {
        if e.tag == 7
            && let Some(n) = cls.utf8(e.a)
        {
            let dotted = n.replace('/', ".");
            if !dotted.is_empty() && !imports.contains(&dotted) {
                imports.push(dotted);
            }
        }
    }
    Some(JavaClassInfo {
        access_flags: cls.access_flags,
        name: cls.class_name(cls.this_class).unwrap_or_default(),
        super_name: cls.class_name(cls.super_class).unwrap_or_default(),
        interfaces: cls
            .interfaces
            .iter()
            .filter_map(|i| cls.class_name(*i))
            .collect(),
        cp: cls
            .cp
            .iter()
            .map(|e| {
                e.as_ref().map(|e| {
                    let bits = match e.tag {
                        3 | 4 => java_u32(data, e.offset + 1).unwrap_or(0) as u64,
                        5 | 6 => {
                            let hi = java_u32(data, e.offset + 1).unwrap_or(0) as u64;
                            let lo = java_u32(data, e.offset + 5).unwrap_or(0) as u64;
                            (hi << 32) | lo
                        }
                        _ => 0,
                    };
                    JavaCpInfo {
                        tag: e.tag,
                        offset: e.offset,
                        a: e.a,
                        b: e.b,
                        text: e.text.clone(),
                        bits,
                    }
                })
            })
            .collect(),
        cp_size: cls.cp_size,
        fields: cls.fields.iter().map(member).collect(),
        methods: cls.methods.iter().map(member).collect(),
        fields_size: cls.fields_size,
        methods_size: cls.methods_size,
        attrs_size: cls.attrs_size,
        attrs_count: cls.attrs_count,
        interfaces_size: cls.interfaces_size,
        imports,
    })
}

fn from_java(data: &[u8], extract: bool) -> Result<BinFile> {
    let cls = parse_java_class(data)?;
    // Sections, in the reference's order. Every section's vaddr is
    // its paddr, as the reference reports; only the constant pool
    // is scanned for strings.
    let mut sections: Vec<Section> = Vec::new();
    let section = |name: &str, paddr: u64, size: u64, perm: Perm, is_data: bool| Section {
        name: name.to_string(),
        vaddr: paddr,
        paddr,
        size,
        vsize: 0,
        perm,
        flags: 0,
        is_segment: false,
        is_data,
    };
    if !cls.cp.is_empty() {
        sections.push(section(
            "constant_pool",
            cls.interfaces_offset,
            cls.cp_size,
            Perm::R,
            true,
        ));
    }
    if !cls.fields.is_empty() {
        sections.push(section(
            "fields",
            cls.fields_offset,
            cls.fields_size,
            Perm::R,
            false,
        ));
        for f in &cls.fields {
            sections.push(section(
                &format!("attrs.{}", f.name),
                f.attr_offset,
                // The reference computes size - (file_offset -
                // attr_offset) in unsigned arithmetic: the record
                // size plus the 8-byte member header.
                f.size + 8,
                Perm::R,
                false,
            ));
        }
    }
    if !cls.methods.is_empty() {
        sections.push(section(
            "methods",
            cls.methods_offset,
            cls.methods_size,
            Perm::RX,
            false,
        ));
        for m in &cls.methods {
            sections.push(section(
                &format!("attrs.{}", m.name),
                m.attr_offset,
                m.size + 8,
                Perm::RX,
                false,
            ));
        }
    }
    if !cls.interfaces.is_empty() {
        sections.push(section(
            "interfaces",
            cls.interfaces_offset,
            cls.interfaces_size,
            Perm::R,
            false,
        ));
    }
    if cls.attrs_size > 0 {
        sections.push(section(
            "attributes",
            cls.attrs_offset,
            cls.attrs_size,
            Perm::R,
            false,
        ));
    }

    // Symbols: methods, then fields, then imports.
    let mut symbols: Vec<Symbol> = Vec::new();
    for m in &cls.methods {
        let bind = if m.flags & 0x0001 != 0 {
            SymbolBind::Global
        } else {
            SymbolBind::Local
        };
        symbols.push(Symbol {
            name: m.name.clone(),
            addr: m.code_offset,
            size: m.code_size,
            kind: SymbolKind::Func,
            bind,
            is_import: false,
        });
        symbols.push(Symbol {
            name: format!("meta_{}", m.name),
            addr: m.file_offset,
            size: m.size,
            kind: SymbolKind::Unknown,
            bind,
            is_import: false,
        });
    }
    for f in &cls.fields {
        let bind = if f.flags & 0x0001 != 0 {
            SymbolBind::Global
        } else {
            SymbolBind::Local
        };
        symbols.push(Symbol {
            name: f.name.clone(),
            addr: f.file_offset,
            size: f.size,
            kind: SymbolKind::Object,
            bind,
            is_import: false,
        });
        symbols.push(Symbol {
            name: format!("meta_{}", f.name),
            addr: f.file_offset,
            size: f.size,
            kind: SymbolKind::Unknown,
            bind,
            is_import: false,
        });
    }
    // Imports: one per Fieldref/Methodref/InterfaceMethodref, in
    // constant-pool order, plus a matching imported symbol at the
    // entry's CP index as its address.
    let mut imports: Vec<Import> = Vec::new();
    for (idx, entry) in cls.cp.iter().enumerate() {
        let Some(e) = entry else { continue };
        if !matches!(e.tag, 9..=11) {
            continue;
        }
        let Some((name, _)) = cls.name_and_type(e.b) else {
            continue;
        };
        let Some(class) = cls.class_name(e.a) else {
            continue;
        };
        let full = format!("{class}.{name}");
        imports.push(Import {
            name: full,
            lib: String::new(),
            addr: 0,
        });
        symbols.push(Symbol {
            name,
            addr: idx as u64,
            size: 0,
            kind: if e.tag == 9 {
                SymbolKind::Object
            } else {
                SymbolKind::Func
            },
            bind: SymbolBind::Unknown,
            is_import: true,
        });
    }
    // Entries: main, <init>, <clinit>, or any static method, in
    // file order, at the code offset with the record offset as the
    // header address.
    let mut entries = Vec::new();
    for m in &cls.methods {
        if m.name == "main" || m.name == "<init>" || m.name == "<clinit>" || m.flags & 0x0008 != 0 {
            entries.push(Entry {
                paddr: m.code_offset,
                vaddr: m.code_offset,
                hpaddr: m.file_offset,
                hvaddr: None,
                baddr: 0,
                kind: EntryKind::Program,
            });
        }
    }

    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Java,
            arch: Arch::Java,
            bits: 32,
            // The reference reports little-endian for java
            // (`big_endian = 0`) even though the file itself is
            // big-endian.
            endian: Endian::Little,
            entry: entries.first().map(|e| e.vaddr).unwrap_or(0),
            is_lib: false,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        segments: Vec::new(),
        symbols,
        imports,
        entries,
        ..Default::default()
    };
    if extract {
        out.strings = cls
            .cp
            .iter()
            .flatten()
            .filter(|e| e.tag == 1)
            .map(|e| BinString {
                addr: e.offset,
                value: e.text.clone().unwrap_or_default(),
            })
            .collect();
    }
    Ok(out)
}

/// Apple dyld shared cache (`libr/bin/p/bin_dyldcache.c`): a
/// 152-byte header per subcache, a mapping table, an images table
/// naming one Mach-O per library, and an optional local-symbols
/// area. The reference only opens a cache through the `dsc://` IO
/// plugin ("Use dsc:// for dyld caches"), but the bytes are the
/// same, so this parses the raw file. The port follows the reference
/// closely, because `rabin2 -I/-S/-SS/-s/-i/-e` output is compared
/// against it differentially (see `docs/round22/parity.md`):
///
/// * headers are walked subcache by subcache, each bounded by its
///   code-signature end; the maps of every header are concatenated,
///   and the images table is global when all but one header has no
///   images of its own (which is always the case for a single
///   header);
/// * each image whose address maps into a mapping and starts with
///   the 64-bit Mach-O magic becomes a sub-binary; its sections and
///   segments come from the embedded Mach-O, named
///   `<file>.<section-index>.<seg>.<sect>` and `<file>.<seg>` (the
///   file is the last two path components), with addresses from
///   `va2pa` over the maps — the reference's Mach-O section names
///   carry the section index, unlike our standalone Mach-O port;
/// * symbols are the sub-binaries' `LC_SYMTAB` symbols (defined
///   ones only: no `N_STAB`, and for a dylib `n_value >= 100`) plus
///   the local-symbols entries, deduplicated by vaddr;
/// * entries are always exactly one: the first mapping with
///   `fileOffset == 0`, at `(0, map.address)` — or `(0, 0)` when no
///   mapping starts at file offset 0. `baddr` is the reference's
///   hardcoded `0x180000000`.
/// * not ported: the export-trie / function-starts symbols the
///   reference's Mach-O loader adds for images with dyld info, the
///   ObjC classes (`rabin2 -c`, which our CLI has no flag for), the
///   sub-binary list (`rabin2 -A`, also no flag), and the mapping
///   slide flags (they only gate `STUBS_ISLAND` sections).
const DYLD_CACHE_HEADER_SIZE: usize = 152;
const DYLD_CACHE_BADDR: u64 = 0x180000000;
const MH_MAGIC_64: u32 = 0xfeedfacf;
#[cfg(test)]
const LC_SEGMENT: u32 = 0x1;
#[cfg(test)]
const LC_SEGMENT_64: u32 = 0x19;

fn dyld_u64(data: &[u8], off: u64) -> Option<u64> {
    let off = usize::try_from(off).ok()?;
    let b = data.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(b.try_into().unwrap()))
}

fn is_dyldcache(data: &[u8]) -> bool {
    data.len() >= 16
        && matches!(
            &data[..16],
            b"dyld_v1   arm64\0"
                | b"dyld_v1  arm64e\0"
                | b"dyld_v1  x86_64\0"
                | b"dyld_v1 x86_64h\0"
        )
}

struct DyldCacheHeader {
    mapping_off: u32,
    mapping_count: u32,
    images_off: u32,
    images_count: u32,
    codesig_off: u64,
    codesig_size: u64,
    locsym_off: u64,
    locsym_size: u64,
}

#[derive(Clone, Copy)]
struct DyldMap {
    address: u64,
    size: u64,
    file_off: u64,
    init_prot: u32,
}

struct DyldBin {
    header_at: u64,
    va: u64,
    file: Option<String>,
    nlist_start: u32,
    nlist_count: u32,
}

struct DyldLocSym {
    local_off: u64,
    nlists_off: u32,
    nlists_count: u32,
    strings_off: u32,
    strings_size: u32,
}

/// Reference `va2pa`: the file offset of a virtual address through
/// the mappings, or `None` when no mapping holds it.
fn dyld_va2pa(addr: u64, maps: &[DyldMap]) -> Option<u64> {
    maps.iter().find_map(|m| {
        if addr >= m.address && addr < m.address.saturating_add(m.size) {
            Some(m.file_off + (addr - m.address))
        } else {
            None
        }
    })
}

/// Reference `read_cache_header`: the 152-byte header at `offset`,
/// with the legacy fallback that reads the images table location
/// from 0x1c0 when the header carries none.
fn dyld_read_header(data: &[u8], offset: u64) -> Option<DyldCacheHeader> {
    if offset + DYLD_CACHE_HEADER_SIZE as u64 > data.len() as u64 {
        return None;
    }
    let magic = &data[offset as usize..offset as usize + 16];
    if !matches!(
        magic,
        b"dyld_v1   arm64\0" | b"dyld_v1  arm64e\0" | b"dyld_v1  x86_64\0" | b"dyld_v1 x86_64h\0"
    ) {
        return None;
    }
    let base = offset;
    let mut images_off = dex_u32(data, base + 24).unwrap_or(0);
    let mut images_count = dex_u32(data, base + 28).unwrap_or(0);
    if images_count == 0 && images_off == 0 {
        images_off = dex_u32(data, base + 0x1c0).unwrap_or(0);
        images_count = dex_u32(data, base + 0x1c4).unwrap_or(0);
    }
    Some(DyldCacheHeader {
        mapping_off: dex_u32(data, base + 16).unwrap_or(0),
        mapping_count: dex_u32(data, base + 20).unwrap_or(0),
        images_off,
        images_count,
        codesig_off: dyld_u64(data, base + 40).unwrap_or(0),
        codesig_size: dyld_u64(data, base + 48).unwrap_or(0),
        locsym_off: dyld_u64(data, base + 72).unwrap_or(0),
        locsym_size: dyld_u64(data, base + 80).unwrap_or(0),
    })
}

/// Reference `resolve_symbols_off`: the adjustment between where a
/// sub-binary's `__LINKEDIT` segment actually sits in the cache and
/// the file offset its Mach-O header claims, found by walking the
/// load commands for the `__LINKEDIT` segment. The parser itself
/// does not need it — goblin reads the embedded Mach-O slice
/// directly — so it only lives to verify the fixture's `__LINKEDIT`
/// layout in the unit test below.
#[cfg(test)]
fn dyld_resolve_symbols_off(data: &[u8], maps: &[DyldMap], pa: u64) -> u64 {
    if dex_u32(data, pa) != Some(MH_MAGIC_64) {
        return 0;
    }
    // The Mach-O header is magic, cputype, cpusubtype, filetype,
    // ncmds, then sizeofcmds at +20.
    let sizeofcmds = match dex_u32(data, pa + 20) {
        Some(v) if v != 0 => v as u64,
        _ => return 0,
    };
    let mut cursor = pa + 32;
    let end = cursor.saturating_add(sizeofcmds);
    while cursor < end {
        let cmd = dex_u32(data, cursor).unwrap_or(u32::MAX);
        if cmd == u32::MAX {
            return 0;
        }
        let cmdsize = dex_u32(data, cursor + 4).unwrap_or(u32::MAX);
        if cmdsize == u32::MAX || cmdsize < 1 {
            return 0;
        }
        if cmd == LC_SEGMENT || cmd == LC_SEGMENT_64 {
            let segname = data.get(cursor as usize + 8..cursor as usize + 24);
            if segname.is_some_and(|s| cstr_name(s) == "__LINKEDIT") {
                let Some(vmaddr) = dyld_u64(data, cursor + 24) else {
                    return 0;
                };
                let Some(fileoff) = dyld_u64(data, cursor + 40) else {
                    return 0;
                };
                for m in maps {
                    if vmaddr >= m.address && vmaddr < m.address.saturating_add(m.size) {
                        return (vmaddr - m.address + m.file_off).wrapping_sub(fileoff);
                    }
                }
                return 0;
            }
        }
        cursor = match cursor.checked_add(cmdsize as u64) {
            Some(v) => v,
            None => return 0,
        };
    }
    0
}

/// Reference `create_cache_bins` file naming: the last two path
/// components (`/usr/lib/libTest.dylib` -> `lib/libTest.dylib`).
/// The 256-byte path read must fit in the file, like the reference.
fn dyld_bin_file(data: &[u8], path_off: u32) -> Option<String> {
    let off = path_off as usize;
    let buf = data.get(off..off.checked_add(256)?)?;
    let end = buf.iter().position(|&b| b == 0).unwrap_or(256);
    let path = std::str::from_utf8(&buf[..end]).ok()?;
    let Some(last) = path.rfind('/') else {
        return Some(path.to_string());
    };
    if last == 0 {
        return Some(path[1..].to_string());
    }
    match path[..last].rfind('/') {
        Some(prev) => Some(path[prev + 1..].to_string()),
        None => Some(path[last + 1..].to_string()),
    }
}

fn from_dyldcache(data: &[u8], _extract: bool) -> Result<BinFile> {
    let len = data.len() as u64;
    let magic = &data[..16];
    // Headers, walked subcache by subcache; each is bounded by its
    // code-signature end, and the offsets the reference shifts by
    // the subcache base are shifted here too.
    let mut headers: Vec<DyldCacheHeader> = Vec::new();
    let mut hdr_offsets: Vec<u64> = Vec::new();
    let mut hdr_overheads: Vec<u64> = Vec::new();
    let mut offset = 0u64;
    let mut overhead = 0u64;
    while headers.len() < 128 {
        let Some(mut hdr) = dyld_read_header(data, offset) else {
            break;
        };
        let size = hdr.codesig_off.saturating_add(hdr.codesig_size);
        if size == 0 || size > len {
            break;
        }
        hdr.codesig_off += offset;
        hdr.locsym_off += offset;
        headers.push(hdr);
        hdr_offsets.push(offset);
        hdr_overheads.push(overhead);
        offset += size;
        overhead += headers.last().unwrap().codesig_size;
    }
    if headers.is_empty() {
        return Err(Error::Parse("dyldcache: no valid header".into()));
    }
    // Maps of every header, concatenated.
    let n_maps_total: u64 = headers.iter().map(|h| h.mapping_count as u64).sum();
    if n_maps_total > len / 4 {
        return Err(Error::Parse("dyldcache: invalid map count".into()));
    }
    let mut maps: Vec<DyldMap> = Vec::new();
    let mut maps_index: Vec<u32> = Vec::new();
    for (i, h) in headers.iter().enumerate() {
        maps_index.push(maps.len() as u32);
        if h.mapping_count == 0 || h.mapping_off == 0 {
            continue;
        }
        let mut ok = true;
        let mut header_maps = Vec::new();
        for j in 0..h.mapping_count {
            let off = h.mapping_off as u64 + hdr_offsets[i] + j as u64 * 32;
            let Some(address) = dyld_u64(data, off) else {
                ok = false;
                break;
            };
            let Some(size) = dyld_u64(data, off + 8) else {
                ok = false;
                break;
            };
            let Some(file_off) = dyld_u64(data, off + 16) else {
                ok = false;
                break;
            };
            let Some(init_prot) = dex_u32(data, off + 28) else {
                ok = false;
                break;
            };
            header_maps.push(DyldMap {
                address,
                size,
                file_off: file_off + hdr_offsets[i],
                init_prot,
            });
        }
        if ok {
            maps.extend_from_slice(&header_maps);
        }
    }
    if maps.is_empty() {
        return Err(Error::Parse("dyldcache: no mappings".into()));
    }
    let images_are_global = headers
        .iter()
        .filter(|h| h.images_count == 0 && h.images_off == 0)
        .count()
        == headers.len() - 1;

    // Images -> sub-binaries. The images table is read once when it
    // is global, per header otherwise.
    let read_images = |hdr: &DyldCacheHeader, hdr_off: u64| -> Vec<(u64, u32)> {
        let mut out = Vec::new();
        if hdr.images_count == 0 || hdr.images_off == 0 {
            return out;
        }
        for j in 0..hdr.images_count {
            let off = hdr.images_off as u64 + hdr_off + j as u64 * 32;
            let Some(address) = dyld_u64(data, off) else {
                return Vec::new();
            };
            let Some(path_off) = dex_u32(data, off + 24) else {
                return Vec::new();
            };
            out.push((address, path_off));
        }
        out
    };
    let mut bins: Vec<DyldBin> = Vec::new();
    let mut seen_pa: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut add_images = |images: Vec<(u64, u32)>, hdr_overhead: u64| {
        for (address, path_off) in images {
            let Some(pa) = dyld_va2pa(address, &maps) else {
                continue;
            };
            if dex_u32(data, pa) != Some(MH_MAGIC_64) {
                continue;
            }
            if !seen_pa.insert(pa.wrapping_sub(hdr_overhead)) {
                continue;
            }
            bins.push(DyldBin {
                header_at: pa,
                va: address,
                file: dyld_bin_file(data, path_off),
                nlist_start: 0,
                nlist_count: 0,
            });
        }
    };
    if images_are_global {
        let images = read_images(&headers[0], hdr_offsets[0]);
        add_images(images, hdr_overheads[0]);
    } else {
        for (i, h) in headers.iter().enumerate() {
            let images = read_images(h, hdr_offsets[i]);
            let overhead = hdr_overheads[i];
            add_images(images, overhead);
        }
    }
    if bins.is_empty() {
        return Err(Error::Parse("dyldcache: no sub-binaries".into()));
    }
    // Local symbols: the first header that carries them wins, and
    // its entries name each sub-binary's nlist range by dylib offset.
    let mut locsym: Option<DyldLocSym> = None;
    for h in &headers {
        if h.locsym_size == 0 || h.locsym_off == 0 {
            continue;
        }
        let base = h.locsym_off;
        let Some(nlist_off) = dex_u32(data, base) else {
            break;
        };
        let Some(nlist_count) = dex_u32(data, base + 4) else {
            break;
        };
        let Some(strings_off) = dex_u32(data, base + 8) else {
            break;
        };
        let Some(strings_size) = dex_u32(data, base + 12) else {
            break;
        };
        let Some(entries_off) = dex_u32(data, base + 16) else {
            break;
        };
        let Some(entries_count) = dex_u32(data, base + 20) else {
            break;
        };
        let has_large = headers.len() > 1;
        let entry_size: u64 = if has_large { 16 } else { 12 };
        let entries_base = base + entries_off as u64;
        let mut entries_ok = true;
        let mut entries: Vec<(u64, u32, u32)> = Vec::new();
        for i in 0..entries_count {
            let off = entries_base + i as u64 * entry_size;
            if has_large {
                let Some(dylib_off) = dyld_u64(data, off) else {
                    entries_ok = false;
                    break;
                };
                let Some(start) = dex_u32(data, off + 8) else {
                    entries_ok = false;
                    break;
                };
                let Some(count) = dex_u32(data, off + 12) else {
                    entries_ok = false;
                    break;
                };
                entries.push((dylib_off, start, count));
            } else {
                let Some(dylib_off) = dex_u32(data, off) else {
                    entries_ok = false;
                    break;
                };
                let Some(start) = dex_u32(data, off + 4) else {
                    entries_ok = false;
                    break;
                };
                let Some(count) = dex_u32(data, off + 8) else {
                    entries_ok = false;
                    break;
                };
                entries.push((dylib_off as u64, start, count));
            }
        }
        if !entries_ok {
            break;
        }
        let base_va = maps[0].address;
        for (dylib_off, start, count) in entries {
            if let Some(bin) = bins
                .iter_mut()
                .find(|b| b.va >= base_va && b.va - base_va == dylib_off)
            {
                bin.nlist_start = start;
                bin.nlist_count = count;
            }
        }
        locsym = Some(DyldLocSym {
            local_off: base,
            nlists_off: nlist_off,
            nlists_count: nlist_count,
            strings_off,
            strings_size,
        });
        break;
    }

    let mut sections: Vec<Section> = Vec::new();
    let mut segments: Vec<Section> = Vec::new();
    let mut symbols: Vec<Symbol> = Vec::new();
    // Reference `symbols_vec` seeds the locsym dedup with every
    // Mach-O symbol's vaddr.
    let mut seen_vaddrs: std::collections::HashSet<u64> = std::collections::HashSet::new();

    for bin in &bins {
        let Some(slice) = data.get(bin.header_at as usize..) else {
            continue;
        };
        let parsed = std::panic::catch_unwind(|| goblin::Object::parse(slice));
        let Ok(Ok(goblin::Object::Mach(goblin::mach::Mach::Binary(macho)))) = parsed else {
            continue;
        };
        if !macho.is_64 {
            continue;
        }
        let prefix = bin.file.clone().unwrap_or_default();
        let named = |base: &str| {
            if prefix.is_empty() {
                base.to_string()
            } else {
                format!("{prefix}.{base}")
            }
        };
        // Sections, in Mach-O order with the global section index
        // the reference's Mach-O loader puts in the name.
        let mut sec_idx = 0u32;
        for segment in macho.segments.iter() {
            let Ok(sects) = segment.sections() else {
                continue;
            };
            for (section, _) in sects {
                let name = named(&format!(
                    "{sec_idx}.{}.{}",
                    cstr_name(&section.segname),
                    cstr_name(&section.sectname)
                ));
                let vaddr = section.addr;
                let paddr = dyld_va2pa(vaddr, &maps).unwrap_or(0);
                // A zero-sized section is a zerofill section: the
                // reference reports size 0 but keeps the full vsize.
                let size = if section.flags == 1 { 0 } else { section.size };
                sections.push(Section {
                    name: name.clone(),
                    vaddr: if vaddr == 0 { paddr } else { vaddr },
                    paddr,
                    size,
                    vsize: section.size,
                    perm: vm_perm(segment.initprot),
                    flags: section.flags as u64,
                    is_segment: false,
                    // Reference `__is_data_section`: the cstring /
                    // objc-name sections are the data sections.
                    is_data: [
                        "_cstring",
                        "_os_log",
                        "_objc_methname",
                        "_objc_classname",
                        "_objc_methtype",
                    ]
                    .iter()
                    .any(|n| name.contains(n)),
                });
                sec_idx += 1;
            }
        }
        // Segments with a nonzero initprot, in the same per-bin
        // position the reference puts them (right after the bin's
        // sections).
        for segment in macho.segments.iter() {
            if segment.initprot == 0 {
                continue;
            }
            let name = named(&cstr_name(&segment.segname));
            let vaddr = segment.vmaddr;
            let paddr = dyld_va2pa(vaddr, &maps).unwrap_or(0);
            segments.push(Section {
                name,
                vaddr: if vaddr == 0 { paddr } else { vaddr },
                paddr,
                size: segment.filesize,
                vsize: segment.vmsize,
                perm: vm_perm(segment.initprot),
                flags: segment.flags as u64,
                is_segment: true,
                is_data: false,
            });
        }
        // Mach-O symtab symbols, filtered like the reference
        // `load_symbols`: no N_STAB entries, and for a dylib only
        // symbols with a real value.
        let is_object = macho.header.filetype == goblin::mach::header::MH_OBJECT;
        let mut bin_names: std::collections::HashSet<(String, u64)> =
            std::collections::HashSet::new();
        for item in macho.symbols() {
            let Ok((name, nlist)) = item else {
                continue;
            };
            if nlist.n_type & 0xe0 != 0 || name.is_empty() {
                continue;
            }
            if is_object {
                if nlist.n_type & 0x0e != 0x02 {
                    continue;
                }
            } else if nlist.n_value < 100 {
                continue;
            }
            if !bin_names.insert((name.to_string(), nlist.n_value)) {
                continue;
            }
            seen_vaddrs.insert(nlist.n_value);
            symbols.push(Symbol {
                name: name.to_string(),
                addr: nlist.n_value,
                size: 0,
                kind: if nlist.n_type & 0x0e == 0x0e {
                    SymbolKind::Object
                } else {
                    SymbolKind::Unknown
                },
                bind: if nlist.n_type & 0x01 != 0 {
                    SymbolBind::Global
                } else {
                    SymbolBind::Local
                },
                is_import: false,
            });
        }
    }

    // Local-symbols entries, in bin order, deduplicated by vaddr
    // against every Mach-O symbol (and against each other: the
    // reference marks a vaddr as seen before checking its string).
    if let Some(locsym) = &locsym {
        for bin in &bins {
            if bin.nlist_start as u64 >= locsym.nlists_count as u64
                || bin.nlist_start as u64 + bin.nlist_count as u64 > locsym.nlists_count as u64
            {
                continue;
            }
            for j in 0..bin.nlist_count {
                let off =
                    locsym.local_off + locsym.nlists_off as u64 + (bin.nlist_start + j) as u64 * 16;
                let Some(n_strx) = dex_u32(data, off) else {
                    continue;
                };
                let Some(n_value) = dyld_u64(data, off + 8) else {
                    continue;
                };
                if !seen_vaddrs.insert(n_value) {
                    continue;
                }
                if n_strx >= locsym.strings_size {
                    continue;
                }
                let str_off = locsym.local_off + locsym.strings_off as u64 + n_strx as u64;
                let Some(rest) = data.get(str_off as usize..) else {
                    continue;
                };
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                let Ok(name) = std::str::from_utf8(&rest[..end]) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                symbols.push(Symbol {
                    name: name.to_string(),
                    addr: n_value,
                    size: 0,
                    kind: SymbolKind::Func,
                    bind: SymbolBind::Local,
                    is_import: false,
                });
            }
        }
    }

    // The mappings themselves, as segments.
    for (i, m) in maps.iter().enumerate() {
        segments.push(Section {
            name: format!("cache_map.{i}"),
            vaddr: m.address,
            paddr: m.file_off,
            size: m.size,
            vsize: m.size,
            perm: vm_perm(m.init_prot),
            flags: 0,
            is_segment: true,
            is_data: false,
        });
    }
    // Reference `sections_vec` STUBS_ISLAND fallback: only when no
    // mapping flags exist and the cache is not images-global, with a
    // single large r-x first mapping on an images-less header.
    if !images_are_global {
        let mut island = 0u32;
        for (i, h) in headers.iter().enumerate() {
            if h.mapping_count < 1 {
                continue;
            }
            let Some(first) = maps.get(maps_index[i] as usize) else {
                continue;
            };
            if h.images_count == 0
                && h.mapping_count == 1
                && first.size > 0x4000
                && first.init_prot == 5
            {
                sections.push(Section {
                    name: format!("STUBS_ISLAND.{island}"),
                    vaddr: first.address + 0x4000,
                    paddr: first.file_off + 0x4000,
                    size: first.size - 0x4000,
                    vsize: first.size - 0x4000,
                    perm: vm_perm(first.init_prot),
                    flags: 0,
                    is_segment: false,
                    is_data: false,
                });
                island += 1;
            }
        }
    }

    // Entries: always exactly one entry, the first mapping with
    // fileOffset 0 — or (0, 0) when there is none.
    let (entry_paddr, entry_vaddr) = maps
        .iter()
        .find(|m| m.file_off == 0)
        .map(|m| (0u64, m.address))
        .unwrap_or((0, 0));
    let entries = vec![Entry {
        paddr: entry_paddr,
        vaddr: entry_vaddr,
        hpaddr: u64::MAX,
        hvaddr: None,
        // The reference `baddr` callback is hardcoded.
        baddr: DYLD_CACHE_BADDR,
        kind: EntryKind::Program,
    }];

    let (arch, bits) = if magic.windows(6).any(|w| w == b"x86_64") {
        (Arch::X86, 64)
    } else if magic.windows(5).any(|w| w == b"arm64") {
        (Arch::Arm, 64)
    } else {
        (Arch::Arm, 32)
    };
    Ok(BinFile {
        info: Some(BinInfo {
            format: BinFormat::Dyldcache,
            arch,
            bits,
            endian: Endian::Little,
            entry: entry_vaddr,
            // The reference reports the type "library-cache".
            is_lib: true,
            thumb: false,
            machine: 0,
            name: None,
        }),
        sections,
        segments,
        symbols,
        entries,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prg_forced_and_prj_magic() {
        // PRG: load address 0x0801, one RWX section, entry there.
        let bin = parse_forced(&[0x01, 0x08, 0x0b, 0x08, 0x0a, 0x00], "prg").unwrap();
        let info = bin.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Prg);
        assert_eq!(info.arch, Arch::M6502);
        assert_eq!(info.bits, 8);
        assert_eq!(bin.sections.len(), 1);
        assert_eq!(bin.sections[0].name, "prg");
        assert_eq!(bin.sections[0].paddr, 2);
        assert_eq!(bin.sections[0].vaddr, 0x801);
        assert_eq!(bin.sections[0].size, 4);
        assert_eq!(bin.sections[0].perm, Perm::RWX);
        assert_eq!(bin.entries[0].paddr, 2);
        assert_eq!(bin.entries[0].vaddr, 0x801);
        // 0xffff load address means base 0; under two bytes, no section.
        let bin = parse_forced(&[0xff, 0xff, 1, 2], "prg").unwrap();
        assert_eq!(bin.entries[0].vaddr, 0);
        let bin = parse_forced(&[0x01], "prg").unwrap();
        assert!(bin.sections.is_empty());
        assert_eq!(bin.entries[0].vaddr, 0);
        // PRG has no magic: autodetection must not claim it.
        assert_ne!(
            parse(&[0x01, 0x08, 0x0b, 0x08])
                .ok()
                .and_then(|b| b.format()),
            Some(BinFormat::Prg)
        );
        // PRJ: RPRJ magic, info only, no entries; forced check fails
        // on other data, unknown forced names autodetect.
        let bin = parse(b"RPRJ\x01\x00\x00\x00hello").unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Prj));
        assert!(bin.sections.is_empty() && bin.entries.is_empty());
        assert!(parse_forced(b"nope-nope", "prj").is_err());
        assert_eq!(
            parse_forced(b"RPRJ\x01\x00\x00\x00x", "bogus")
                .unwrap()
                .format(),
            Some(BinFormat::Prj)
        );
        // Short RPRJ prefix is not a project file.
        assert_ne!(
            parse(b"RPRJ\x01").ok().and_then(|b| b.format()),
            Some(BinFormat::Prj)
        );
    }

    #[test]
    fn dis_and_pcap() {
        fn unhex(h: &str) -> Vec<u8> {
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        }
        let dis = unhex("c00c80300010020801010100003f003f010401016d6f6400000112345678666e00");
        let bin = parse(&dis).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Dis));
        let info = bin.info.as_ref().unwrap();
        assert_eq!((info.arch, info.bits), (Arch::Dis, 32));
        let secs: Vec<_> = bin
            .sections
            .iter()
            .map(|s| (s.name.as_str(), s.paddr, s.size))
            .collect();
        assert_eq!(
            secs,
            [
                ("code", 12, 4),
                ("types", 16, 4),
                ("data", 20, 8),
                ("link", 32, 9)
            ]
        );
        assert_eq!(bin.entries[0].paddr, 14);
        // Signed (SMAGIC) variant shifts everything by the signature.
        let signed =
            unhex("c00e1722036162630010020801010100003f003f010401016d6f6400000112345678666e00");
        let bin = parse(&signed).unwrap();
        assert_eq!(bin.sections[0].paddr, 16);
        assert_eq!(bin.entries[0].paddr, 18);
        // Bad opcode / truncated pcap record fail the load.
        let mut bad = dis.clone();
        bad[12] = 200;
        assert_ne!(
            parse(&bad).ok().and_then(|b| b.format()),
            Some(BinFormat::Dis)
        );
        let pcap = unhex(
            "d4c3b2a1020004000000000000000000000004000100000000f153657b0000002f0000002f00000000112233445566778899aabb08004500002100010000401100000a0000010a00000204d20035000d000068656c6c6f01f153657b0000003b0000003b00000000112233445566778899aabb08004500002d00020000400600000a0000020a00000100503039000003e8000000005018200000000000474554202f02f153657b000000400000004000000000112233445566778899aabb86dd60000000000a11400000000000000000000000000000000120010db800000000000000000000000114e914e9000a00006869",
        );
        let bin = parse(&pcap).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Pcap));
        assert!(bin.sections.is_empty() && bin.entries.is_empty());
        assert_eq!(bin.symbols.len(), 13);
        assert!(bin.symbols[1].name.contains("Frame 1, 47 bytes"));
        assert!(bin.symbols[12].name.contains("User Datagram Protocol"));
        let mut cur = 0;
        let (out, _) = pcap_command(&pcap, "s", &mut cur, 0).unwrap();
        assert!(
            out.contains("* 0 udp 10.0.0.1:1234 -> 10.0.0.2:53 pkts=1 a=5 b=0"),
            "{out}"
        );
        let (out, _) = pcap_command(&pcap, "sa", &mut cur, 0).unwrap();
        assert_eq!(out, "hello");
        let (out, _) = pcap_command(&pcap, "s 1", &mut cur, 0).unwrap();
        assert!(out.starts_with("* 1 tcp"), "{out}");
        let (out, seek) = pcap_command(&pcap, "n", &mut cur, 0).unwrap();
        assert_eq!(out, "");
        assert_eq!(seek, Some(0x57 + 16 + 14 + 20 + 20));
        // Big-endian nsec, non-Ethernet: header symbol only.
        let be = unhex(
            "a1b23c4d0002000400000000000000000000ffff000000650000000100000002000000040000000461626364",
        );
        let bin = parse(&be).unwrap();
        assert_eq!(bin.info.as_ref().unwrap().endian, Endian::Big);
        assert_eq!(bin.symbols.len(), 1);
        assert!(bin.symbols[0].name.contains("raw IP"));
    }

    #[test]
    fn som_and_vsf() {
        // Minimal SOM: header + 1 space + 1 code subspace + strings.
        let mut som = vec![0u8; 512];
        som[2..4].copy_from_slice(&0x0107u16.to_be_bytes());
        let be32 =
            |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        be32(&mut som, 4, 2); // version
        be32(&mut som, 24, 0x10); // entry offset
        be32(&mut som, 44, 128);
        be32(&mut som, 48, 1); // spaces
        be32(&mut som, 52, 160);
        be32(&mut som, 56, 1); // subspaces
        be32(&mut som, 68, 200);
        be32(&mut som, 72, 7); // "$TEXT$\0"
        be32(&mut som, 92, 220);
        be32(&mut som, 96, 1); // symbols
        be32(&mut som, 108, 240);
        be32(&mut som, 112, 5); // "main\0"
        // subspace: code-only+loadable, file 0x100, start 0, len 0x40
        be32(&mut som, 164, (1 << 16) | (1 << 21));
        be32(&mut som, 168, 0x100);
        be32(&mut som, 172, 0x40);
        be32(&mut som, 180, 0x40);
        som[200..207].copy_from_slice(b"$TEXT$\0");
        be32(&mut som, 228, 0x10); // symbol value
        som[232] = 3; // ST_CODE
        som[240..245].copy_from_slice(b"main\0");
        let bin = parse(&som).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Som));
        let info = bin.info.as_ref().unwrap();
        assert_eq!(
            (info.arch, info.bits, info.endian),
            (Arch::Hppa, 32, Endian::Big)
        );
        assert_eq!(bin.sections[0].name, "$TEXT$");
        assert_eq!(bin.sections[0].vaddr, 0xc000_0000);
        assert_eq!(bin.entries[0].paddr, 0x110);
        assert_eq!(bin.entries[0].vaddr, 0xc000_0110);
        assert_eq!(bin.symbols[0].name, "main");
        assert_eq!(bin.symbols[0].kind, SymbolKind::Func);
        // Short SOM is not claimed.
        assert_ne!(
            parse(&som[..64]).ok().and_then(|b| b.format()),
            Some(BinFormat::Som)
        );

        // Minimal C64 VSF: MAINCPU + C64MEM + C64ROM modules.
        fn module(name: &[u8], major: u8, body: &[u8]) -> Vec<u8> {
            let mut m = name.to_vec();
            m.resize(16, 0);
            m.push(major);
            m.push(0);
            m.extend_from_slice(&((22 + body.len()) as u32).to_le_bytes());
            m.extend_from_slice(body);
            m
        }
        let mut vsf = b"VICE Snapshot File\x1a\x02\x00C64".to_vec();
        vsf.resize(37, 0);
        let mut cpu = vec![0u8; 19];
        cpu[8..10].copy_from_slice(&0x0801u16.to_le_bytes());
        vsf.extend(module(b"MAINCPU", 1, &cpu));
        vsf.extend(module(b"C64MEM", 0, &vec![0u8; 4 + 65536]));
        vsf.extend(module(b"C64ROM", 0, &vec![0u8; 20480]));
        let bin = parse(&vsf).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Vsf));
        let info = bin.info.as_ref().unwrap();
        assert_eq!((info.arch, info.bits), (Arch::M6502, 8));
        let secs: Vec<_> = bin.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(secs, ["BASIC", "KERNAL", "RAM"]);
        assert_eq!(bin.entries[0].vaddr, 0x0801);
        assert_eq!(bin.symbols.len(), 100);
        assert_eq!(bin.symbols[0].name, "VIC_SPR0_X");
        // Unsupported machine is not claimed.
        let mut pet = vsf.clone();
        pet[21..24].copy_from_slice(b"PET");
        assert_ne!(
            parse(&pet).ok().and_then(|b| b.format()),
            Some(BinFormat::Vsf)
        );
    }

    #[test]
    fn qnx_fs_io() {
        fn rec(t: u8, payload: &[u8]) -> Vec<u8> {
            let mut r = vec![t, 0];
            r.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            r.extend_from_slice(&[0, 0]);
            r.extend_from_slice(payload);
            r
        }
        let mut hdr = vec![0u8; 48];
        hdr[24..28].copy_from_slice(&0x10u32.to_le_bytes());
        hdr[36..40].copy_from_slice(&0x10000u32.to_le_bytes());
        let mut qnx = rec(0, &hdr);
        let mut load = vec![1, 0];
        load.extend_from_slice(&0x10000u32.to_le_bytes());
        load.extend_from_slice(&[0x90; 16]);
        qnx.extend(rec(2, &load));
        let mut fix = vec![1, 0];
        fix.extend_from_slice(&0x10004u32.to_le_bytes());
        qnx.extend(rec(3, &fix));
        qnx.extend(rec(5, &[]));
        let bin = parse(&qnx).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Qnx));
        assert_eq!(bin.sections[0].name, "LMF_LOAD");
        assert_eq!(bin.sections[0].vaddr, 0x10000);
        assert_eq!(bin.relocations[0].addr, 0x10004);
        assert_eq!(bin.relocations[0].kind, b'f' as u32);
        assert_eq!(
            (bin.entries[0].vaddr, bin.entries[0].baddr),
            (0x10, 0x10000)
        );
        // No image-end record: not claimed.
        assert_ne!(
            parse(&qnx[..qnx.len() - 6]).ok().and_then(|b| b.format()),
            Some(BinFormat::Qnx)
        );
        // FS: squashfs magic is only reached in a large file (the
        // reference loop breaks at the fossil offset on small ones).
        let mut small = vec![0u8; 8192];
        small[..4].copy_from_slice(b"hsqs");
        assert_ne!(
            parse(&small).ok().and_then(|b| b.format()),
            Some(BinFormat::Fs)
        );
        let mut big = vec![0u8; 0x21000];
        big[..4].copy_from_slice(b"hsqs");
        let bin = parse(&big).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Fs));
        assert_eq!(bin.info.unwrap().name.as_deref(), Some("squashfs"));
        // IO: forced only, fixed info.
        let bin = parse_forced(b"hello", "io").unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Io));
        let info = bin.info.unwrap();
        assert_eq!(
            (info.arch, info.bits, info.endian),
            (Arch::Arm, 64, Endian::Big)
        );
        assert!(bin.entries.is_empty());
        assert!(parse_forced(b"hello", "fs").is_err());
    }

    #[test]
    fn lua_and_xbe() {
        // Lua 5.3: header + one function with a string constant.
        let mut lua = b"\x1bLua\x53\x00\x19\x93\r\n\x1a\n".to_vec();
        lua.extend_from_slice(&[4, 8, 4, 8, 8]);
        lua.extend_from_slice(&0x5678i64.to_le_bytes());
        lua.extend_from_slice(&370.5f64.to_le_bytes());
        lua.push(1); // upvalues
        let i32le = |b: &mut Vec<u8>, v: i32| b.extend_from_slice(&v.to_le_bytes());
        lua.push(10);
        lua.extend_from_slice(b"@main.lua");
        i32le(&mut lua, 0);
        i32le(&mut lua, 0);
        lua.extend_from_slice(&[0, 1, 2]);
        i32le(&mut lua, 1);
        let code_start = lua.len() as u64;
        lua.extend_from_slice(&0x26u32.to_le_bytes());
        i32le(&mut lua, 1);
        lua.push(4);
        lua.push(6);
        lua.extend_from_slice(b"hello");
        i32le(&mut lua, 1);
        lua.extend_from_slice(&[1, 0]);
        i32le(&mut lua, 0); // protos
        i32le(&mut lua, 0);
        i32le(&mut lua, 0);
        i32le(&mut lua, 0);
        let bin = parse(&lua).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Lua));
        let info = bin.info.as_ref().unwrap();
        assert_eq!((info.arch, info.bits), (Arch::Lua, 32));
        assert_eq!(bin.entries[0].vaddr, code_start);
        assert_eq!(bin.segments[0].name, "lua-header");
        assert!(bin.segments.iter().any(|s| s.name == "code.@main.lua"));
        assert!(
            bin.symbols
                .iter()
                .any(|s| s.name == "func._main.lua" && s.kind == SymbolKind::Func)
        );
        assert_eq!(bin.strings.len(), 1);
        assert_eq!(bin.strings[0].value, "hello");
        assert_ne!(
            parse(&lua[..20]).ok().and_then(|b| b.format()),
            Some(BinFormat::Lua)
        );

        // XBE retail: one .text section, two kernel thunks.
        let mut xbe = vec![0u8; 0x2000];
        xbe[0..4].copy_from_slice(b"XBEH");
        let w =
            |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let base = 0x10000u32;
        w(&mut xbe, 260, base);
        w(&mut xbe, 284, 1); // sections
        w(&mut xbe, 288, base + 0x178);
        w(&mut xbe, 296, 0x11000 ^ 0xa8fc_57ab);
        w(&mut xbe, 344, 0x11400 ^ 0x5b6d_40b6);
        for (j, v) in [5, 0x11000, 0x800, 0x1000, 0x800, base + 0x230, 1, 0, 0]
            .iter()
            .enumerate()
        {
            w(&mut xbe, 0x178 + j * 4, *v);
        }
        xbe[0x230..0x236].copy_from_slice(b".text\0");
        w(&mut xbe, 0x1400, 0x8000_0001);
        w(&mut xbe, 0x1404, 0x8000_000e);
        let bin = parse(&xbe).unwrap();
        assert_eq!(bin.format(), Some(BinFormat::Xbe));
        let info = bin.info.as_ref().unwrap();
        assert_eq!((info.arch, info.bits, info.entry), (Arch::X86, 32, 0x11000));
        assert_eq!(bin.sections[0].name, ".text.0");
        assert_eq!(bin.sections[0].perm, Perm::RWX);
        assert_eq!(bin.entries[0].paddr, 0x1000);
        assert_eq!(bin.entries[0].baddr, base as u64);
        let syms: Vec<_> = bin.symbols.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(syms, ["kt.AvGetSavedDataAddress", "kt.ExAllocatePool"]);
        assert_ne!(
            parse(&xbe[..100]).ok().and_then(|b| b.format()),
            Some(BinFormat::Xbe)
        );
    }

    fn elf64_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64-bit
        b[5] = 1; // little endian
        b[6] = 1; // version
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        b[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        b
    }

    fn pe_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes()); // e_lfanew
        b[128..132].copy_from_slice(b"PE\0\0");
        b[132..134].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        b[134..136].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        b[136..140].copy_from_slice(&0u32.to_le_bytes()); // timestamp
        b[140..144].copy_from_slice(&0u32.to_le_bytes()); // symtab ptr
        b[144..148].copy_from_slice(&0u32.to_le_bytes()); // num symbols
        b[148..150].copy_from_slice(&240u16.to_le_bytes()); // opt header size
        b[150..152].copy_from_slice(&0x2022u16.to_le_bytes()); // characteristics
        b[152..154].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+ magic
        b[168..172].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        b[172..176].copy_from_slice(&0x1000u32.to_le_bytes()); // base of code
        b[176..184].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
        b[184..188].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
        b[188..192].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
        b[192..196].copy_from_slice(&0u32.to_le_bytes()); // size of image (patched below)
        b[208..212].copy_from_slice(&0x2000u32.to_le_bytes()); // size of headers
        // section table at 152 + 240 = 392
        b[392..400].copy_from_slice(b".text\0\0\0");
        b[400..404].copy_from_slice(&0x100u32.to_le_bytes()); // virtual size
        b[404..408].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
        b[408..412].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[412..416].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        b[416..420].copy_from_slice(&0u32.to_le_bytes());
        b[420..424].copy_from_slice(&0u32.to_le_bytes());
        b[424..426].copy_from_slice(&0u16.to_le_bytes());
        b[426..428].copy_from_slice(&0u16.to_le_bytes());
        b[428..432].copy_from_slice(&0x60000020u32.to_le_bytes()); // code | exec | read
        b
    }

    fn macho64_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes()); // MH_MAGIC_64
        b[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes()); // arm64
        b[8..12].copy_from_slice(&0u32.to_le_bytes()); // subtype
        b[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        b[16..20].copy_from_slice(&0u32.to_le_bytes()); // ncmds
        b[20..24].copy_from_slice(&0u32.to_le_bytes()); // sizeofcmds
        b[24..28].copy_from_slice(&0u32.to_le_bytes()); // flags
        b[28..32].copy_from_slice(&0u32.to_le_bytes()); // reserved
        b
    }

    fn pe32_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes()); // e_lfanew
        b[128..132].copy_from_slice(b"PE\0\0");
        b[132..134].copy_from_slice(&0x14cu16.to_le_bytes()); // i386
        b[134..136].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        b[148..150].copy_from_slice(&224u16.to_le_bytes()); // opt header size
        b[150..152].copy_from_slice(&0x0102u16.to_le_bytes()); // characteristics
        b[152..154].copy_from_slice(&0x10bu16.to_le_bytes()); // PE32 magic
        b[168..172].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        b[172..176].copy_from_slice(&0x1000u32.to_le_bytes()); // base of code
        b[180..184].copy_from_slice(&0x400000u32.to_le_bytes()); // image base
        b[184..188].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
        b[188..192].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
        // section table at 152 + 224 = 376
        b[376..384].copy_from_slice(b".text\0\0\0");
        b[384..388].copy_from_slice(&0x100u32.to_le_bytes()); // virtual size
        b[388..392].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
        b[392..396].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[396..400].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        b[412..416].copy_from_slice(&0x60000020u32.to_le_bytes()); // code | exec | read
        b
    }

    fn macho32_minimal() -> Vec<u8> {
        // 32 bytes: goblin needs a full header-sized buffer even though
        // the 32-bit Mach-O header is only 28 bytes.
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(&0xfeedfaceu32.to_le_bytes()); // MH_MAGIC
        b[4..8].copy_from_slice(&7u32.to_le_bytes()); // x86
        b[8..12].copy_from_slice(&0u32.to_le_bytes()); // subtype
        b[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        b[16..20].copy_from_slice(&0u32.to_le_bytes()); // ncmds
        b[20..24].copy_from_slice(&0u32.to_le_bytes()); // sizeofcmds
        b[24..28].copy_from_slice(&0u32.to_le_bytes()); // flags
        b
    }

    fn coff_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0..2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        b[2..4].copy_from_slice(&0u16.to_le_bytes()); // 0 sections
        b[16..18].copy_from_slice(&0u16.to_le_bytes()); // opt header size
        b[18..20].copy_from_slice(&0x0002u16.to_le_bytes()); // characteristics
        b
    }

    #[test]
    fn elf_parses() {
        let bin = parse(&elf64_minimal()).unwrap();
        let info = bin.info.unwrap();
        assert_eq!(info.format, BinFormat::Elf64);
        assert_eq!(info.arch, Arch::X86_64);
        assert_eq!(info.entry, 0x401000);
        assert_eq!(info.bits, 64);
    }

    #[test]
    fn pe_parses() {
        let bin = parse(&pe_minimal()).unwrap();
        let info = bin.info.unwrap();
        assert_eq!(info.format, BinFormat::Pe32Plus);
        assert_eq!(info.arch, Arch::X86_64);
        assert_eq!(info.entry, 0x140001000);
        assert_eq!(bin.sections.len(), 1);
        assert_eq!(bin.sections[0].name, ".text");
    }

    #[test]
    fn macho_parses() {
        let bin = parse(&macho64_minimal()).unwrap();
        let info = bin.info.unwrap();
        assert_eq!(info.format, BinFormat::MachO64);
        assert_eq!(info.arch, Arch::Arm64);
    }

    #[test]
    fn pe32_parses() {
        // A 32-bit PE: the reference reports the same format/arch/entry
        // for this header (`rabin2 -I` on the synthetic file).
        let bin = parse(&pe32_minimal()).unwrap();
        let info = bin.info.unwrap();
        assert_eq!(info.format, BinFormat::Pe32);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.entry, 0x401000);
        assert_eq!(info.bits, 32);
        assert_eq!(bin.sections.len(), 1);
        assert_eq!(bin.sections[0].name, ".text");
    }

    #[test]
    fn macho32_parses() {
        let bin = parse(&macho32_minimal()).unwrap();
        let info = bin.info.unwrap();
        assert_eq!(info.format, BinFormat::MachO32);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
    }

    #[test]
    fn coff_parses() {
        let bin = parse(&coff_minimal()).unwrap();
        assert_eq!(bin.info.unwrap().format, BinFormat::Coff);
    }

    #[test]
    fn pe_image_base_near_u64_max_does_not_overflow() {
        // An image base close to u64::MAX plus a nonzero entry RVA used
        // to panic on arithmetic overflow.
        let mut b = pe_minimal();
        b[176..184].copy_from_slice(&0xffff_ffff_ffff_f000u64.to_le_bytes());
        let bin = parse(&b).unwrap();
        assert_eq!(bin.info.unwrap().entry, u64::MAX);
    }

    #[test]
    fn fat_slice_pointing_at_itself_is_rejected() {
        // A fat header whose only slice covers the whole input again
        // used to recurse until the stack overflowed.
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        b[4..8].copy_from_slice(&1u32.to_be_bytes());
        b[8..12].copy_from_slice(&0x0100000cu32.to_be_bytes()); // arm64
        b[12..16].copy_from_slice(&0u32.to_be_bytes());
        b[16..20].copy_from_slice(&0u32.to_be_bytes()); // offset 0
        b[20..24].copy_from_slice(&0xffff_ffffu32.to_be_bytes()); // size: whole file
        b[24..28].copy_from_slice(&0u32.to_be_bytes());
        assert!(parse(&b).is_err());
        assert!(parse_all(&b).is_err());
    }

    fn te_minimal() -> Vec<u8> {
        // Minimal TE (Terse Executable) image, mirroring the fixture used
        // for the reference `rabin2` comparison: AMD64 machine, EFI
        // application subsystem, one .text section.
        let mut b = vec![0u8; 336];
        b[0..2].copy_from_slice(b"VZ");
        b[2..4].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        b[4] = 1; // 1 section
        b[5] = 10; // EFI_APPLICATION
        b[6..8].copy_from_slice(&0x200u16.to_le_bytes()); // stripped size
        b[8..12].copy_from_slice(&0x300u32.to_le_bytes()); // entry point
        b[12..16].copy_from_slice(&0x200u32.to_le_bytes()); // base of code
        b[16..24].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
        // section table at 40
        b[40..48].copy_from_slice(b".text\0\0\0");
        b[48..52].copy_from_slice(&0x100u32.to_le_bytes()); // virtual size
        b[52..56].copy_from_slice(&0x200u32.to_le_bytes()); // virtual address
        b[56..60].copy_from_slice(&0x100u32.to_le_bytes()); // raw size
        b[60..64].copy_from_slice(&0x80u32.to_le_bytes()); // raw pointer
        b[76..80].copy_from_slice(&0x60000020u32.to_le_bytes()); // characteristics
        b[0x80..0x84].copy_from_slice(&[0x48, 0x31, 0xc0, 0xc3]); // xor rax,rax; ret
        b[0x90..0x97].copy_from_slice(b"HelloTE");
        b
    }

    fn nes_minimal() -> Vec<u8> {
        // Minimal iNES ROM: 1x16K PRG, 1x8K CHR, NTSC (cpu 2a03),
        // mirroring the fixture used for the reference `rabin2` comparison.
        let mut b = vec![0u8; 16 + 0x4000 + 0x2000];
        b[0..4].copy_from_slice(b"NES\x1a");
        b[4] = 1; // PRG pages
        b[5] = 1; // CHR pages
        b[9] = 0; // TV system 0 = NTSC
        b[0x10 + 0x100..0x10 + 0x108].copy_from_slice(b"HelloNES");
        // vectors at the end of PRG: NMI/RESET/IRQ -> 0x8000
        let v = 0x10 + 0x3ffa;
        b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x00, 0x80, 0x00, 0x80]);
        b
    }

    fn bios_minimal() -> Vec<u8> {
        // BIOS image just over 64 KiB, with a far jump (0xea) at the reset
        // vector (size - 0x10000 + 0xfff0), mirroring the fixture used for
        // the reference `rabin2` comparison.
        let mut b = vec![0u8; 0x10001];
        b[0xfff1] = 0xea;
        b[0x100..0x108].copy_from_slice(b"HelloBIO");
        b
    }

    fn wad_minimal() -> Vec<u8> {
        // Minimal IWAD: 2 lumps, mirroring the fixture used for the
        // reference `rabin2` comparison.
        let mut b = Vec::new();
        b.extend_from_slice(b"IWAD");
        b.extend_from_slice(&2u32.to_le_bytes()); // numlumps
        b.extend_from_slice(&44u32.to_le_bytes()); // diroffset
        b.extend_from_slice(&(1u8..17).collect::<Vec<u8>>()); // PLAYPAL data
        b.extend_from_slice(b"HelloWAD\0");
        b.extend_from_slice(&[0u8; 7]); // TEXTURE1 data (16 bytes)
        b.extend_from_slice(&12u32.to_le_bytes()); // lump 0 filepos
        b.extend_from_slice(&16u32.to_le_bytes()); // lump 0 size
        b.extend_from_slice(b"PLAYPAL\0");
        b.extend_from_slice(&28u32.to_le_bytes()); // lump 1 filepos
        b.extend_from_slice(&16u32.to_le_bytes()); // lump 1 size
        b.extend_from_slice(b"TEXTURE1");
        b
    }

    #[test]
    fn wad_iwad_two_lumps() {
        // Pins the reference `rabin2 -I/-s` output for this fixture:
        // arch any, bits 32, PLAYPAL and TEXTURE1 lump symbols.
        let bin = parse(&wad_minimal()).expect("WAD parses");
        let info = bin.info.as_ref().expect("info");
        assert_eq!(info.format, BinFormat::Wad);
        assert_eq!(info.format.name(), "wad");
        assert_eq!(info.format.bits(), 32);
        assert_eq!(info.arch, Arch::Any);
        assert_eq!(info.arch.name(), "any");
        assert_eq!(info.bits, 32);
        assert_eq!(info.endian, Endian::Little);
        assert_eq!(info.entry, 0);
        assert!(!info.is_lib);
        assert!(bin.sections.is_empty());
        assert_eq!(bin.symbols.len(), 2);
        assert_eq!(bin.symbols[0].name, "PLAYPAL");
        assert_eq!(bin.symbols[0].addr, 0xc);
        assert_eq!(bin.symbols[0].size, 16);
        assert_eq!(bin.symbols[1].name, "TEXTURE1");
        assert_eq!(bin.symbols[1].addr, 0x1c);
        assert_eq!(bin.symbols[1].size, 16);
        assert!(bin.imports.is_empty());
        assert!(bin.exports.is_empty());
        // The reference also finds the whole-file strings, including the
        // run of control bytes 0x07-0x0d in the PLAYPAL lump data.
        let strings: Vec<(u64, &str)> = bin
            .strings
            .iter()
            .map(|s| (s.addr, s.value.as_str()))
            .collect();
        assert!(strings.contains(&(0, "IWAD")));
        // The scanner stores control bytes pre-escaped as literal "\a" etc.
        assert!(strings.contains(&(0x12, "\\a\\b\\t\\n\\v\\f\\r")));
        assert!(strings.contains(&(0x1c, "HelloWAD")));
        assert!(strings.contains(&(0x34, "PLAYPAL")));
        assert!(strings.contains(&(0x44, "TEXTURE1")));
    }

    #[test]
    fn wad_pwad_magic_and_short_file() {
        // PWAD is accepted too.
        let mut b = wad_minimal();
        b[0..4].copy_from_slice(b"PWAD");
        assert!(parse(&b).is_ok());
        // A 4-byte IWAD loads with a zeroed header and no symbols, as in
        // the reference (its header load fails but load still succeeds).
        let bin = parse(b"IWAD").expect("short WAD parses");
        assert_eq!(bin.info.as_ref().unwrap().format, BinFormat::Wad);
        assert!(bin.symbols.is_empty());
    }

    #[test]
    fn wad_bad_directory_yields_no_symbols() {
        // Directory offset past the end of the file: no symbols, no error.
        let mut b = wad_minimal();
        b[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        let bin = parse(&b).expect("WAD parses");
        assert!(bin.symbols.is_empty());
        // More lumps than fit in the directory: same.
        let mut b = wad_minimal();
        b[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
        let bin = parse(&b).expect("WAD parses");
        assert!(bin.symbols.is_empty());
        // Every truncation must not panic.
        let full = wad_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
    }

    #[test]
    fn bios_64k() {
        // Pins the reference `rabin2 -I/-S/-e` output: arch x86, bits 16,
        // entry 0xffff0, one bootblk section at 0xf0000.
        let bin = parse(&bios_minimal()).expect("BIOS parses");
        let info = bin.info.as_ref().expect("info");
        assert_eq!(info.format, BinFormat::Bios);
        assert_eq!(info.format.name(), "bios");
        assert_eq!(info.format.bits(), 16);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 16);
        assert_eq!(info.endian, Endian::Little);
        assert_eq!(info.entry, 0xffff0);
        assert!(!info.is_lib);
        assert_eq!(bin.sections.len(), 1);
        let s = &bin.sections[0];
        assert_eq!(s.name, "bootblk");
        assert_eq!(s.paddr, 1);
        assert_eq!(s.size, 0x10000);
        assert_eq!(s.vaddr, 0xf0000);
        assert_eq!(s.vsize, 0x10000);
        assert!(s.perm.read() && s.perm.write() && s.perm.exec());
        assert!(bin.symbols.is_empty());
        assert!(bin.imports.is_empty());
        assert!(bin.exports.is_empty());
        // The reference `rabin2 -z` finds no strings in a BIOS image.
        assert!(bin.strings.is_empty());
    }

    #[test]
    fn bios_128k_has_e000_section() {
        let mut b = vec![0u8; 0x20000];
        b[0x1fff0] = 0xe9; // near jump at the reset vector
        let bin = parse(&b).expect("BIOS parses");
        assert_eq!(bin.sections.len(), 2);
        let boot = &bin.sections[0];
        assert_eq!(boot.name, "bootblk");
        assert_eq!(boot.paddr, 0x10000);
        assert_eq!(boot.vaddr, 0xf0000);
        let e000 = &bin.sections[1];
        assert_eq!(e000.name, "_e000");
        assert_eq!(e000.paddr, 0);
        assert_eq!(e000.vaddr, 0xe0000);
        assert_eq!(e000.size, 0x10000);
    }

    #[test]
    fn bios_check_rejects() {
        // Too small.
        assert!(parse(&vec![0u8; 0xffff]).is_err());
        // First byte 0xcf (IRET) or 0x7f (ELF) is rejected.
        let mut b = bios_minimal();
        b[0] = 0xcf;
        assert!(parse(&b).is_err());
        let mut b = bios_minimal();
        b[0] = 0x7f;
        assert!(parse(&b).is_err());
        // "MZ" and "dex" prefixes are rejected.
        let mut b = bios_minimal();
        b[0..2].copy_from_slice(b"MZ");
        assert!(parse(&b).is_err());
        let mut b = bios_minimal();
        b[0..3].copy_from_slice(b"dex");
        assert!(parse(&b).is_err());
        // No jump opcode at the reset vector.
        let b = vec![0u8; 0x10001];
        assert!(parse(&b).is_err());
        // Every truncation of a valid BIOS image must not panic.
        let full = bios_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
    }

    #[test]
    fn nes_prg1_chr1() {
        // Pins the reference `rabin2 -I/-S/-s/-e` output for this fixture:
        // arch 6502, bits 8, entry 0x8000, ROM + ROM_MIRROR sections, and
        // the 22 fixed vector/register symbols.
        let bin = parse(&nes_minimal()).expect("NES parses");
        let info = bin.info.as_ref().expect("info");
        assert_eq!(info.format, BinFormat::Nes);
        assert_eq!(info.format.name(), "nes");
        assert_eq!(info.format.bits(), 8);
        assert_eq!(info.arch, Arch::M6502);
        assert_eq!(info.arch.name(), "6502");
        assert_eq!(info.bits, 8);
        assert_eq!(info.endian, Endian::Little);
        assert_eq!(info.entry, 0x8000);
        assert!(!info.is_lib);
        assert_eq!(bin.sections.len(), 2);
        let rom = &bin.sections[0];
        assert_eq!(rom.name, "ROM");
        assert_eq!(rom.paddr, 0x10);
        assert_eq!(rom.size, 0x4000);
        assert_eq!(rom.vaddr, 0x8000);
        assert_eq!(rom.vsize, 0x8000);
        assert!(rom.perm.read() && rom.perm.exec() && !rom.perm.write());
        let mirror = &bin.sections[1];
        assert_eq!(mirror.name, "ROM_MIRROR");
        assert_eq!(mirror.paddr, 0x10);
        assert_eq!(mirror.size, 0x4000);
        assert_eq!(mirror.vaddr, 0xc000);
        assert_eq!(mirror.vsize, 0x8000);
        assert_eq!(bin.symbols.len(), 22);
        assert_eq!(bin.symbols[0].name, "NMI_VECTOR_START_ADDRESS");
        assert_eq!(bin.symbols[0].addr, 0xfffa);
        assert_eq!(bin.symbols[0].size, 2);
        assert_eq!(bin.symbols[1].name, "RESET_VECTOR_START_ADDRESS");
        assert_eq!(bin.symbols[1].addr, 0xfffc);
        assert_eq!(bin.symbols[2].name, "IRQ_VECTOR_START_ADDRESS");
        assert_eq!(bin.symbols[2].addr, 0xfffe);
        assert_eq!(bin.symbols[11].name, "SND_REGISTER");
        assert_eq!(bin.symbols[11].addr, 0x4000);
        assert_eq!(bin.symbols[11].size, 0x15);
        assert_eq!(bin.symbols[21].name, "JOYPAD_PORT2");
        assert_eq!(bin.symbols[21].addr, 0x4017);
        assert!(bin.imports.is_empty());
        assert!(bin.exports.is_empty());
        // The reference `rabin2 -z` finds no strings in a NES file.
        assert!(bin.strings.is_empty());
    }

    #[test]
    fn nes_two_prg_pages_have_no_mirror() {
        // 0x8000 + 0x8000 > 0xC000, so the reference adds no ROM_MIRROR.
        let mut b = nes_minimal();
        b[4] = 2;
        let bin = parse(&b).expect("NES parses");
        assert_eq!(bin.sections.len(), 1);
        assert_eq!(bin.sections[0].name, "ROM");
        assert_eq!(bin.sections[0].size, 0x8000);
    }

    #[test]
    fn nes_truncated_rejected_without_panic() {
        assert!(parse(b"NES\x1a").is_err()); // magic only, 4 bytes
        assert!(parse(b"NES\x1aX").is_err()); // 5 bytes, header truncated
        assert!(parse(&nes_minimal()[..15]).is_err());
        let full = nes_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
    }

    #[test]
    fn te_amd64_efi_app() {
        // Pins the reference `rabin2 -I/-S` output for this fixture:
        // arch x86 (AMD64 falls through to the reference's x86 default),
        // bits 32, endian big, entry 0x128, .text vaddr 0x28 paddr 0x80.
        let bin = parse(&te_minimal()).expect("TE parses");
        let info = bin.info.as_ref().expect("info");
        assert_eq!(info.format, BinFormat::Te);
        assert_eq!(info.format.name(), "te");
        assert_eq!(info.format.bits(), 32);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
        assert_eq!(info.endian, Endian::Big);
        assert_eq!(info.entry, 0x128);
        assert_eq!(info.machine, 0x8664);
        assert!(!info.is_lib);
        assert_eq!(bin.sections.len(), 1);
        let s = &bin.sections[0];
        assert_eq!(s.name, ".text");
        assert_eq!(s.vaddr, 0x28);
        assert_eq!(s.paddr, 0x80);
        assert_eq!(s.size, 0x100);
        assert_eq!(s.vsize, 0x100);
        assert!(s.perm.read() && s.perm.exec() && !s.perm.write());
        assert!(bin.symbols.is_empty());
        assert!(bin.imports.is_empty());
        assert!(bin.exports.is_empty());
        // The reference `rabin2 -z` finds no strings in a TE file.
        assert!(bin.strings.is_empty());
    }

    #[test]
    fn te_arch_mapping_matches_reference() {
        assert_eq!(Arch::from_te_machine(0x0184), Arch::Alpha);
        assert_eq!(Arch::from_te_machine(0x0284), Arch::Alpha);
        assert_eq!(Arch::from_te_machine(0x01c0), Arch::Arm);
        assert_eq!(Arch::from_te_machine(0x01c2), Arch::Arm);
        assert_eq!(Arch::from_te_machine(0x0268), Arch::M68k);
        assert_eq!(Arch::from_te_machine(0x0266), Arch::Mips);
        assert_eq!(Arch::from_te_machine(0x0366), Arch::Mips);
        assert_eq!(Arch::from_te_machine(0x0466), Arch::Mips);
        assert_eq!(Arch::from_te_machine(0x0169), Arch::Mips);
        assert_eq!(Arch::from_te_machine(0x01f0), Arch::PowerPc);
        assert_eq!(Arch::from_te_machine(0x01f1), Arch::PowerPc);
        // Not in the reference switch: default x86, even AMD64 and R3000.
        assert_eq!(Arch::from_te_machine(0x8664), Arch::X86);
        assert_eq!(Arch::from_te_machine(0x014c), Arch::X86);
        assert_eq!(Arch::from_te_machine(0x0162), Arch::X86);
        assert_eq!(Arch::from_te_machine(0x0000), Arch::X86);
    }

    #[test]
    fn te_entry_zero_falls_back_to_image_base() {
        let mut b = te_minimal();
        b[8..12].copy_from_slice(&0u32.to_le_bytes()); // entry point 0
        let bin = parse(&b).expect("TE parses");
        assert_eq!(bin.info.as_ref().unwrap().entry, 0x140000000);
    }

    #[test]
    fn te_stripped_size_below_header_means_no_rebase() {
        // StrippedSize < 40 -> delta 0 -> addresses pass through unchanged.
        let mut b = te_minimal();
        b[6..8].copy_from_slice(&20u16.to_le_bytes());
        let bin = parse(&b).expect("TE parses");
        let info = bin.info.as_ref().unwrap();
        assert_eq!(info.entry, 0x300);
        assert_eq!(bin.sections[0].vaddr, 0x200);
        assert_eq!(bin.sections[0].paddr, 0x80);
    }

    #[test]
    fn te_truncated_rejected_without_panic() {
        assert!(parse(b"VZ").is_err());
        assert!(parse(&te_minimal()[..40]).is_err()); // header, no section table
        let full = te_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
    }

    #[test]
    fn garbage_and_truncation() {
        assert!(parse(b"").is_err());
        assert!(parse(b"not a binary at all, just text").is_err());
        assert!(parse(&[0xff; 64]).is_err());
        // Every truncation of a valid ELF must return an error, never panic.
        let full = elf64_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
        let pe = pe_minimal();
        for len in 0..pe.len() {
            let _ = parse(&pe[..len]);
        }
        let macho = macho64_minimal();
        for len in 0..macho.len() {
            let _ = parse(&macho[..len]);
        }
        // Random bytes must not panic either.
        let mut seed: u64 = 0x12345678;
        let mut rnd = vec![0u8; 512];
        for b in rnd.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 33) as u8;
        }
        for len in 0..rnd.len() {
            let _ = parse(&rnd[..len]);
        }
    }

    // --- MZ / NE / BFLT / PYC (round 11) -------------------------------

    /// Minimal DOS MZ executable, mirroring the `mz.exe` fixture:
    /// 2 blocks, header paragraphs 2, one reloc at (seg 0, off 0x40)
    /// whose target word is 0x10, stack segment 0x10, entry cs:ip
    /// 0:0x20. The reloc-derived segment and the stack segment both
    /// land at vaddr 0x100, so the reference lists two of them.
    fn mz_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 1024];
        b[0..2].copy_from_slice(b"MZ");
        b[0x02..0x04].copy_from_slice(&0u16.to_le_bytes()); // bytes in last block
        b[0x04..0x06].copy_from_slice(&2u16.to_le_bytes()); // blocks in file
        b[0x06..0x08].copy_from_slice(&1u16.to_le_bytes()); // relocs
        b[0x08..0x0a].copy_from_slice(&2u16.to_le_bytes()); // header paragraphs
        b[0x0a..0x0c].copy_from_slice(&0u16.to_le_bytes()); // min extra
        b[0x0c..0x0e].copy_from_slice(&0xffffu16.to_le_bytes()); // max extra
        b[0x0e..0x10].copy_from_slice(&0x10u16.to_le_bytes()); // ss
        b[0x10..0x12].copy_from_slice(&0x100u16.to_le_bytes()); // sp
        b[0x14..0x16].copy_from_slice(&0x20u16.to_le_bytes()); // ip
        b[0x16..0x18].copy_from_slice(&0u16.to_le_bytes()); // cs
        b[0x18..0x1a].copy_from_slice(&0x1cu16.to_le_bytes()); // reloc table
        // Reloc table at 0x1c: (offset 0x40, segment 0).
        b[0x1c..0x1e].copy_from_slice(&0x40u16.to_le_bytes());
        b[0x1e..0x20].copy_from_slice(&0u16.to_le_bytes());
        // Reloc target word at paddr 0x60: segment 0x10.
        b[0x60..0x62].copy_from_slice(&0x10u16.to_le_bytes());
        b
    }

    #[test]
    fn mz_sections_segments_entry_reloc() {
        let f = parse(&mz_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Mz);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 16);
        assert_eq!(info.entry, 0x20);
        // Segments (is_segment) plus .mzhdr/.text sections.
        let segs: Vec<&Section> = f.sections.iter().filter(|s| s.is_segment).collect();
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].name, "seg_000");
        assert_eq!(
            (segs[0].vaddr, segs[0].paddr, segs[0].size),
            (0, 0x20, 0x100)
        );
        // The reloc-derived and the stack segment share vaddr 0x100.
        assert_eq!(
            (segs[1].vaddr, segs[1].paddr, segs[1].size),
            (0x100, 0x120, 0)
        );
        assert_eq!(
            (segs[2].vaddr, segs[2].paddr, segs[2].size),
            (0x100, 0x120, 0x2e0)
        );
        let plain: Vec<&Section> = f.sections.iter().filter(|s| !s.is_segment).collect();
        assert_eq!(plain.len(), 2);
        assert_eq!(plain[0].name, ".mzhdr");
        assert_eq!(
            (plain[0].paddr, plain[0].size, plain[0].vsize),
            (0, 0x20, 0)
        );
        assert_eq!(plain[1].name, ".text");
        assert_eq!(
            (plain[1].paddr, plain[1].size, plain[1].vsize),
            (0x20, 0x3e0, 0x400)
        );
        assert_eq!(f.relocations.len(), 1);
        assert_eq!(f.relocations[0].addr, 0x40);
        assert_eq!(f.relocations[0].kind, 16);
        assert!(f.symbols.is_empty());
        // No data sections, so no strings.
        assert!(f.strings.is_empty());
    }

    #[test]
    fn mz_truncations_do_not_panic() {
        let full = mz_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
        // A file claiming a reloc table past EOF is rejected.
        let mut bad = mz_minimal();
        bad[0x18..0x1a].copy_from_slice(&0x800u16.to_le_bytes());
        assert!(parse(&bad).is_err());
    }

    /// Minimal NE executable, mirroring the `ne.exe` fixture: MZ
    /// stub with e_lfanew 0x40, two segments (code at sector 1 with
    /// the reloc block, data at sector 2), resident names MYAPP /
    /// MyFunc, non-resident EXPORTED, one import KERNEL, an entry
    /// bundle whose second entry is dropped by the reference's
    /// off-by-one, and one reloc with a fixup chain.
    fn ne_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x410];
        b[0..2].copy_from_slice(b"MZ");
        b[0x08..0x0a].copy_from_slice(&4u16.to_le_bytes()); // header paragraphs
        b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        // NE header at 0x40 (64 bytes, packed layout).
        b[0x40..0x42].copy_from_slice(b"NE");
        b[0x42] = 5; // linker major
        b[0x44..0x46].copy_from_slice(&0x50u16.to_le_bytes()); // entry table offset
        b[0x46..0x48].copy_from_slice(&8u16.to_le_bytes()); // entry table length
        b[0x4e] = 2; // auto data segment
        b[0x50..0x52].copy_from_slice(&0x100u16.to_le_bytes()); // init heap
        b[0x52..0x54].copy_from_slice(&0x200u16.to_le_bytes()); // init stack size
        b[0x54..0x56].copy_from_slice(&0x10u16.to_le_bytes()); // ip entry
        b[0x56..0x58].copy_from_slice(&1u16.to_le_bytes()); // cs entry
        b[0x58..0x5c].copy_from_slice(&0x00020100u32.to_le_bytes()); // init stack
        b[0x5c..0x5e].copy_from_slice(&2u16.to_le_bytes()); // segment count
        b[0x5e..0x60].copy_from_slice(&1u16.to_le_bytes()); // module refs
        b[0x60..0x62].copy_from_slice(&12u16.to_le_bytes()); // non-res names size
        b[0x62..0x64].copy_from_slice(&0x40u16.to_le_bytes()); // segment table offset
        b[0x64..0x66].copy_from_slice(&0x60u16.to_le_bytes()); // resource table offset
        b[0x66..0x68].copy_from_slice(&0x70u16.to_le_bytes()); // resident names offset
        b[0x68..0x6a].copy_from_slice(&0x90u16.to_le_bytes()); // mod ref table offset
        b[0x6a..0x6c].copy_from_slice(&0x98u16.to_le_bytes()); // import name table offset
        b[0x6c..0x70].copy_from_slice(&0xf0u32.to_le_bytes()); // non-res tab offset
        b[0x72..0x74].copy_from_slice(&9u16.to_le_bytes()); // file alignment shift
        b[0x76] = 2; // target OS: Windows
        b[0x7e] = 3; // expected Windows version, major
        // Segment table at 0x80: (offset, length, flags, min alloc).
        // seg1: sector 1, len 0x20, RX + reloc info, min alloc 0x20.
        b[0x80..0x82].copy_from_slice(&1u16.to_le_bytes());
        b[0x82..0x84].copy_from_slice(&0x20u16.to_le_bytes());
        b[0x84..0x86].copy_from_slice(&0x1100u16.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&0x20u16.to_le_bytes());
        // seg2: sector 2, len 0x10, DATA, min alloc 0x10.
        b[0x88..0x8a].copy_from_slice(&2u16.to_le_bytes());
        b[0x8a..0x8c].copy_from_slice(&0x10u16.to_le_bytes());
        b[0x8c..0x8e].copy_from_slice(&0x0001u16.to_le_bytes());
        b[0x8e..0x90].copy_from_slice(&0x10u16.to_le_bytes());
        // Entry table at 0x90: fixed bundle, two entries; each
        // entry is [segnum][delta lo][delta hi], and the second
        // entry's delta ends exactly at the table length, so the
        // reference drops it.
        b[0x90..0x98].copy_from_slice(&[2, 1, 0x01, 0x10, 0x00, 0x01, 0x18, 0x00]);
        // Resource table at 0xa0: alignment 9, empty type info.
        b[0xa0..0xa2].copy_from_slice(&9u16.to_le_bytes());
        // Resident name table at 0xb0: MYAPP (entry 0), MyFunc
        // (entry 1), terminator.
        let mut o = 0xb0;
        for (name, entry) in [("MYAPP", 0u16), ("MyFunc", 1u16)] {
            b[o] = name.len() as u8;
            o += 1;
            b[o..o + name.len()].copy_from_slice(name.as_bytes());
            o += name.len();
            b[o..o + 2].copy_from_slice(&entry.to_le_bytes());
            o += 2;
        }
        b[o] = 0;
        // Module ref table at 0xd0: one entry, offset 1.
        b[0xd0..0xd2].copy_from_slice(&1u16.to_le_bytes());
        // Import name table at 0xd8: leading zero, "KERNEL".
        b[0xd8] = 0;
        b[0xd9] = 6;
        b[0xda..0xe0].copy_from_slice(b"KERNEL");
        // Non-resident name table at 0xf0: EXPORTED (entry 2).
        b[0xf0] = 8;
        b[0xf1..0xf9].copy_from_slice(b"EXPORTED");
        b[0xf9..0xfb].copy_from_slice(&2u16.to_le_bytes());
        b[0xfb] = 0;
        // Segment 1 data at 0x200; the word at 0x210 (the reloc
        // patch site) is zero, which makes the fixup chain add a
        // second reloc at the segment start.
        b[0x200..0x208].copy_from_slice(&[0xff, 0xff, 0xb8, 0x00, 0x4c, 0xcd, 0x21, 0x90]);
        b[0x208..0x210].copy_from_slice(b"HelloNE\0");
        // Reloc block at 0x220 (seg1 paddr + size): count 1, one
        // OFF_16 internal-fixed item: offset 0x10, segnum 1,
        // segoff 0x20.
        b[0x220..0x222].copy_from_slice(&1u16.to_le_bytes());
        b[0x222..0x22a].copy_from_slice(&[5, 0, 0x10, 0x00, 0x01, 0x00, 0x20, 0x00]);
        // Segment 2 data at 0x400: "HelloNE2".
        b[0x400..0x409].copy_from_slice(b"HelloNE2\0");
        b
    }

    #[test]
    fn ne_segments_symbols_imports_relocs() {
        let f = parse(&ne_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ne);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 16);
        assert_eq!(info.entry, 0x210);
        // All NE sections are segments.
        assert_eq!(f.sections.len(), 2);
        assert!(f.sections.iter().all(|s| s.is_segment));
        assert_eq!(f.sections[0].name, "FIXED.512");
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (512, 32));
        assert_eq!(f.sections[0].perm, Perm::X);
        assert_eq!(f.sections[1].name, "FIXED.1024");
        assert_eq!((f.sections[1].paddr, f.sections[1].size), (1024, 16));
        assert!(f.sections[1].is_data);
        // MYAPP (first name, bind Unknown) and MyFunc (Global)
        // resolve to the main entry 0x210; EXPORTED has no entry
        // and lands at u64::MAX.
        assert_eq!(f.symbols.len(), 3);
        assert_eq!(f.symbols[0].name, "MYAPP");
        assert_eq!(f.symbols[0].addr, 0x210);
        assert_eq!(f.symbols[0].bind, SymbolBind::Unknown);
        assert_eq!(f.symbols[1].name, "MyFunc");
        assert_eq!(f.symbols[1].addr, 0x210);
        assert_eq!(f.symbols[1].bind, SymbolBind::Global);
        assert_eq!(f.symbols[2].name, "EXPORTED");
        assert_eq!(f.symbols[2].addr, u64::MAX);
        assert_eq!(f.imports.len(), 1);
        assert_eq!(f.imports[0].name, "KERNEL");
        // One reloc plus its fixup-chain copy.
        assert_eq!(f.relocations.len(), 2);
        assert_eq!(f.relocations[0].addr, 0x210);
        assert_eq!(f.relocations[0].kind, 16);
        assert_eq!(f.relocations[0].addend, Some(0x220));
        assert_eq!(f.relocations[1].addr, 0x200);
        // Only the data segment is string-scanned.
        assert_eq!(f.strings.len(), 1);
        assert_eq!(f.strings[0].addr, 0x400);
        assert_eq!(f.strings[0].value, "HelloNE2");
    }

    #[test]
    fn ne_truncations_do_not_panic() {
        let full = ne_minimal();
        for len in 0..full.len() {
            let _ = parse(&full[..len]);
        }
    }

    /// Minimal bFLT binary, mirroring the `bflt.bin` fixture:
    /// ARM, entry 0x40, GOT flag set with GOT entries at data_start
    /// (not listed), two reloc-table entries at 0x90/0x94.
    fn bflt_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[0..4].copy_from_slice(b"bFLT");
        let be = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        be(&mut b, 4, 4); // revision
        be(&mut b, 8, 0x40); // entry
        be(&mut b, 12, 0x80); // data_start
        be(&mut b, 16, 0xc0); // data_end
        be(&mut b, 20, 0xc0); // bss_end
        be(&mut b, 24, 0x1000); // stack size
        be(&mut b, 28, 0xe0); // reloc_start
        be(&mut b, 32, 2); // reloc_count
        be(&mut b, 36, 0x2); // flags: GOTPIC
        be(&mut b, 60, 4); // cpu_type: ARM
        // GOT entries at data_start: 0x40, then terminator.
        be(&mut b, 0x80, 0x40);
        be(&mut b, 0x84, 0xffff_ffff);
        // "HelloBFL" string at 0x88.
        b[0x88..0x90].copy_from_slice(b"HelloBFL");
        // Reloc patch targets: BE u32 values at 0x90 and 0x94.
        be(&mut b, 0x90, 0x10);
        be(&mut b, 0x94, 0x20);
        // Reloc pointer table at 0xe0: stored values are target - 64.
        be(&mut b, 0xe0, 0x90 - 64);
        be(&mut b, 0xe4, 0x94 - 64);
        b
    }

    #[test]
    fn bflt_info_relocs_strings() {
        let f = parse(&bflt_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Bflt);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x40);
        assert!(f.sections.is_empty());
        // The GOT reloc at 0x40 is not listed; only the two
        // reloc-table entries are.
        assert_eq!(f.relocations.len(), 2);
        assert_eq!(f.relocations[0].addr, 0x90);
        assert_eq!(f.relocations[0].kind, 32);
        assert_eq!(f.relocations[1].addr, 0x94);
        // Whole-file string scan.
        assert!(
            f.strings
                .iter()
                .any(|s| s.value == "HelloBFL" && s.addr == 0x88)
        );
        assert!(f.strings.iter().any(|s| s.value == "bFLT" && s.addr == 0));
    }

    #[test]
    fn bflt_bad_revision_rejected() {
        let mut b = bflt_minimal();
        b[4..8].copy_from_slice(&5u32.to_be_bytes());
        assert!(parse(&b).is_err());
        let mut short = bflt_minimal();
        short.truncate(32);
        assert!(parse(&short).is_err());
    }

    // --- PYC (round 11) ------------------------------------------------

    /// One marshalled code object for the given CPython layout:
    /// `five_fields` writes the 3.11+ header (no `co_nlocals`),
    /// otherwise the 3.10 layout (six u32 fields). The code string
    /// holds four dummy bytes so the section size is non-zero.
    fn pyc_code_obj(name: &str, consts: &[Vec<u8>], five_fields: bool) -> Vec<u8> {
        let mut b = vec![b'c'];
        let nfields = if five_fields { 5 } else { 6 };
        for _ in 0..nfields {
            b.extend_from_slice(&0u32.to_le_bytes());
        }
        // code: short-ascii string of four dummy bytes.
        b.push(b's');
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(&[0x64, 0x00, 0x53, 0x00]);
        // consts tuple.
        b.push(b'(');
        b.extend_from_slice(&(consts.len() as u32).to_le_bytes());
        for c in consts {
            b.extend_from_slice(c);
        }
        // names, varnames, freevars, cellvars: empty tuples.
        for _ in 0..4 {
            b.push(b'(');
            b.extend_from_slice(&0u32.to_le_bytes());
        }
        // filename "test.py".
        b.push(b's');
        b.extend_from_slice(&7u32.to_le_bytes());
        b.extend_from_slice(b"test.py");
        // name.
        b.push(b's');
        b.extend_from_slice(&(name.len() as u32).to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        // firstlineno.
        b.extend_from_slice(&1u32.to_le_bytes());
        // lnotab: empty short-ascii string.
        b.push(b's');
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }

    /// Minimal `.pyc`: 16-byte header plus a `<module>` code object
    /// whose consts are `(None, <greet code object>)`.
    fn pyc_minimal(magic: u32, five_fields: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&magic.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // bitfield
        b.extend_from_slice(&0u32.to_le_bytes()); // mtime
        b.extend_from_slice(&0u32.to_le_bytes()); // size
        let greet = pyc_code_obj("greet", &[], five_fields);
        let module = pyc_code_obj("<module>", &[vec![b'N'], greet], five_fields);
        b.extend_from_slice(&module);
        b
    }

    #[test]
    fn pyc_310_sections_symbols_entry() {
        let f = parse(&pyc_minimal(0x0a0d_0d6f, false)).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pyc);
        assert_eq!(info.arch, Arch::Pyc);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x2e);
        assert_eq!(f.sections.len(), 2);
        assert_eq!(f.sections[0].name, "<module>");
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (0x2e, 4));
        assert_eq!(f.sections[1].name, "<module>.greet");
        assert_eq!(f.sections[1].size, 4);
        assert_eq!(f.symbols.len(), 2);
        assert_eq!(f.symbols[0].name, "<module>");
        assert_eq!(f.symbols[0].kind, SymbolKind::Func);
        assert_eq!(f.symbols[1].name, "<module>.greet");
        // No data sections, so the whole-file scan finds nothing
        // printable of length >= 4 in this tiny stream... except
        // the "test.py" names are only 7 bytes but split by the
        // length bytes; there are no 4+ printable runs.
        assert!(f.strings.is_empty());
    }

    #[test]
    fn pyc_312_five_field_layout_parses_without_panic() {
        // The 3.11+ layout desyncs the reference's six-field read;
        // the parse must still succeed and never panic. The exact
        // section/symbol outcome is checked against the reference
        // by the differential script (target/parity11/diff_bin.sh).
        let f = parse(&pyc_minimal(0x0a0d_0dcb, true)).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pyc);
        assert_eq!(info.entry, 0x2e);
    }

    fn psxexe_minimal() -> Vec<u8> {
        // 0x800-byte header area + 0x100 bytes of code.
        let mut b = vec![0u8; 0x900];
        b[0..8].copy_from_slice(b"PS-X EXE");
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut b, 16, 0x80010000); // pc0
        w32(&mut b, 20, 0x80020000); // gp0
        w32(&mut b, 24, 0x80000000); // t_addr
        w32(&mut b, 28, 0x100); // t_size
        b
    }

    fn z64_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x1400];
        b[0..4].copy_from_slice(b"\x80\x37\x12\x40");
        b[8..12].copy_from_slice(&0x80000400u32.to_be_bytes()); // BootAddress
        b[0x20..0x26].copy_from_slice(b"TEST64");
        b[0x3e] = b'E'; // country code
        b
    }

    fn sms_minimal() -> Vec<u8> {
        // 32 KiB ROM with the header at 0x7ff0.
        let mut b = vec![0u8; 0x8000];
        b[0x7ff0..0x7ff8].copy_from_slice(b"TMR SEGA");
        b[0x7ffa..0x7ffc].copy_from_slice(&0x1234u16.to_le_bytes()); // checksum
        b[0x7ffc] = 0x30; // product code
        b[0x7ffe] = 0x00;
        b[0x7fff] = 0x4e; // region 4 (export), size 0xe (64 KiB)
        b
    }

    fn sfc_minimal_lorom() -> Vec<u8> {
        // 32 KiB LoROM: header at 0x7fc0 with a valid checksum pair.
        let mut b = vec![0u8; 0x8000];
        b[0x7fc0..0x7fc0 + 21].copy_from_slice(b"TEST LOROM GAME      ");
        b[0x7fd5] = 0x20; // rom_setup: LoROM, fastrom
        b[0x7fd7] = 0x02; // rom_size: 2 (32 KiB in the reference's units)
        b[0x7fdc..0x7fde].copy_from_slice(&(!0x1234u16).to_le_bytes()); // comp_check
        b[0x7fde..0x7fe0].copy_from_slice(&0x1234u16.to_le_bytes()); // checksum
        b
    }

    fn sfc_minimal_hirom() -> Vec<u8> {
        // 64 KiB HiROM: header at 0xffc0 with a valid checksum pair.
        let mut b = vec![0u8; 0x10000];
        b[0xffc0..0xffc0 + 21].copy_from_slice(b"TEST HIROM GAME      ");
        b[0xffd5] = 0x21; // rom_setup: HiROM
        b[0xffdc..0xffde].copy_from_slice(&(!0x00ffu16).to_le_bytes()); // comp_check
        b[0xffde..0xffe0].copy_from_slice(&0x00ffu16.to_le_bytes()); // checksum
        b
    }

    fn dol_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        // text_0: file 0x100, vaddr 0x80003000, size 0x80.
        w32(&mut b, 0, 0x100);
        w32(&mut b, 72, 0x80003000);
        w32(&mut b, 144, 0x80);
        // data_0: file 0x180, vaddr 0x80004000, size 0x40.
        w32(&mut b, 28, 0x180);
        w32(&mut b, 100, 0x80004000);
        w32(&mut b, 172, 0x40);
        w32(&mut b, 216, 0x80005000); // bss_addr
        w32(&mut b, 220, 0x1000); // bss_size
        w32(&mut b, 224, 0x80003000); // entrypoint
        b
    }

    fn uf2_minimal() -> Vec<u8> {
        // One 512-byte UF2 block.
        let mut b = vec![0u8; 512];
        b[0..4].copy_from_slice(b"UF2\n");
        b[4..8].copy_from_slice(&0x9e5d_5157u32.to_le_bytes());
        b[8..12].copy_from_slice(&0x00002000u32.to_le_bytes()); // flags
        b[12..16].copy_from_slice(&0x20000000u32.to_le_bytes()); // address
        b[16..20].copy_from_slice(&256u32.to_le_bytes()); // payload size
        b[20..24].copy_from_slice(&0u32.to_le_bytes()); // block number
        b[24..28].copy_from_slice(&1u32.to_le_bytes()); // block count
        b[508..512].copy_from_slice(&0x0ab1_6f30u32.to_le_bytes());
        b
    }

    #[test]
    fn psxexe_parses() {
        let f = parse(&psxexe_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::PsxExe);
        assert_eq!(info.arch, Arch::Mips);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x80010000);
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "TEXT");
        assert_eq!(f.sections[0].paddr, 0x800);
        assert_eq!(f.sections[0].vaddr, 0x80000000);
        assert_eq!(f.sections[0].size, 0x100);
        assert_eq!(f.sections[0].vsize, 0x100);
        assert!(f.sections[0].perm.exec());
        // Truncated header is an error, not a panic.
        assert!(parse(&psxexe_minimal()[..40]).is_err());
    }

    #[test]
    fn z64_parses() {
        let f = parse(&z64_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Z64);
        assert_eq!(info.arch, Arch::Mips);
        assert_eq!(info.bits, 64);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x80000400);
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "text");
        assert_eq!(f.sections[0].paddr, 0x1000);
        assert_eq!(f.sections[0].vaddr, 0x80000400);
        assert_eq!(f.sections[0].size, 0x400);
        // Shorter than 0x1000 bytes: the reference check fails and the
        // file falls through to the other parsers.
        assert!(parse(&z64_minimal()[..0x800]).is_err());
    }

    #[test]
    fn sms_parses() {
        let f = parse(&sms_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Sms);
        assert_eq!(info.arch, Arch::Z80);
        assert_eq!(info.bits, 8);
        assert!(f.sections.is_empty());
        // No "TMR SEGA" header: not an SMS ROM.
        assert!(parse(&vec![0u8; 0x8000]).is_err());
    }

    #[test]
    fn sfc_lorom_parses() {
        let f = parse(&sfc_minimal_lorom()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Sfc);
        assert_eq!(info.arch, Arch::Snes);
        assert_eq!(info.bits, 16);
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "ROM_00");
        assert_eq!(f.sections[0].paddr, 0);
        assert_eq!(f.sections[0].vaddr, 0x8000);
        assert_eq!(f.sections[0].size, 0x8000);
        // Bad checksum pair: not an SFC ROM.
        let mut bad = sfc_minimal_lorom();
        bad[0x7fdc] ^= 0xff;
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn sfc_hirom_parses() {
        let f = parse(&sfc_minimal_hirom()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Sfc);
        // Two 32 KiB chunks: ROM_00 at 0x400000, ROM_01 at 0x408000,
        // plus the odd-chunk mirror ROM_MIRROR_01 at 0x8000.
        assert_eq!(f.sections.len(), 3);
        assert_eq!(f.sections[0].name, "ROM_00");
        assert_eq!(f.sections[0].vaddr, 0x400000);
        assert_eq!(f.sections[1].name, "ROM_01");
        assert_eq!(f.sections[1].vaddr, 0x408000);
        assert_eq!(f.sections[2].name, "ROM_MIRROR_01");
        assert_eq!(f.sections[2].vaddr, 0x8000);
    }

    #[test]
    fn dol_parses() {
        let f = parse(&dol_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Dol);
        assert_eq!(info.arch, Arch::PowerPc);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x80003000);
        assert_eq!(f.sections.len(), 3);
        assert_eq!(f.sections[0].name, "text_0");
        assert_eq!(
            (f.sections[0].paddr, f.sections[0].vaddr),
            (0x100, 0x80003000)
        );
        assert_eq!(f.sections[1].name, "data_0");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr),
            (0x180, 0x80004000)
        );
        assert_eq!(f.sections[2].name, "bss");
        assert_eq!((f.sections[2].paddr, f.sections[2].vaddr), (0, 0x80005000));
        assert_eq!(f.sections[2].size, 0x1000);
    }

    #[test]
    fn uf2_parses() {
        let f = parse(&uf2_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Uf2);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        // The reference plugin sets big_endian; it is info-only.
        assert!(matches!(info.endian, Endian::Big));
        assert!(f.sections.is_empty());
    }

    fn hunk_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[0..4].copy_from_slice(&[0x00, 0x00, 0x03, 0xf3]); // HUNK_HEADER
        b[0x20..0x24].copy_from_slice(&[0x00, 0x00, 0x03, 0xe9]); // HUNK_CODE
        b
    }

    fn zimg_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[0..8].copy_from_slice(&[0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1]);
        b
    }

    fn off_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x100];
        b[0..4].copy_from_slice(&[0xc9, 0xc5, 0xe6, 0xd7]);
        b
    }

    fn smd_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..4].copy_from_slice(&0x00ff0000u32.to_be_bytes()); // SSP
        b[4..8].copy_from_slice(&0x00000200u32.to_be_bytes()); // Reset
        b[0x100..0x104].copy_from_slice(b"SEGA");
        b[0x1a0..0x1a4].copy_from_slice(&0u32.to_be_bytes()); // RomStart
        b[0x1a4..0x1a8].copy_from_slice(&0x3ffu32.to_be_bytes()); // RomEnd
        b[0x1a8..0x1ac].copy_from_slice(&0xff0000u32.to_be_bytes()); // RamStart
        b[0x1ac..0x1b0].copy_from_slice(&0xffff00u32.to_be_bytes()); // RamEnd
        b
    }

    fn msx_rom_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"AB");
        b[2..4].copy_from_slice(&0x4000u16.to_le_bytes()); // InitAddress
        b[4..6].copy_from_slice(&0x4000u16.to_le_bytes()); // RuntimeAddress
        b
    }

    fn msx_bin_minimal() -> Vec<u8> {
        // Padded 8-byte BIN header: 0xFE, pad, StartAddress @2,
        // EndAddress @4, InitAddress @6.
        let mut b = vec![0u8; 0x200];
        b[0] = 0xfe;
        b[2..4].copy_from_slice(&0x8000u16.to_le_bytes()); // StartAddress
        b[4..6].copy_from_slice(&0x8100u16.to_le_bytes()); // EndAddress
        b[6..8].copy_from_slice(&0x8000u16.to_le_bytes()); // InitAddress
        b
    }

    fn nro_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x480];
        b[4..8].copy_from_slice(&0x80u32.to_le_bytes()); // mod_memoffset
        b[0x10..0x14].copy_from_slice(b"NRO0");
        b[0x14..0x18].copy_from_slice(&0x470u32.to_le_bytes()); // size
        b[0x18..0x1c].copy_from_slice(&0x90u32.to_le_bytes()); // sig0
        b[0x20..0x24].copy_from_slice(&0x100u32.to_le_bytes()); // text off
        b[0x24..0x28].copy_from_slice(&0x200u32.to_le_bytes()); // text size
        b[0x28..0x2c].copy_from_slice(&0x300u32.to_le_bytes()); // ro off
        b[0x2c..0x30].copy_from_slice(&0x100u32.to_le_bytes()); // ro size
        b[0x30..0x34].copy_from_slice(&0x400u32.to_le_bytes()); // data off
        b[0x34..0x38].copy_from_slice(&0x80u32.to_le_bytes()); // data size
        b[0x38..0x3c].copy_from_slice(&0x40u32.to_le_bytes()); // bss size
        b[0x80..0x84].copy_from_slice(b"MOD0");
        b[0x84..0x88].copy_from_slice(&0x20u32.to_le_bytes()); // mod0 size
        b[0x90..0x94].copy_from_slice(b"SIG0");
        b[0x94..0x98].copy_from_slice(&0x10u32.to_le_bytes()); // sig0 size
        b
    }

    fn mbn_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x1400];
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut b, 0, 0x19); // load_index
        w32(&mut b, 4, 3); // version
        w32(&mut b, 8, 0x1000); // paddr
        w32(&mut b, 12, 0x80000000); // vaddr
        w32(&mut b, 16, 0x200); // psize
        w32(&mut b, 20, 0x100); // code_pa
        w32(&mut b, 24, 0x80000200); // sign_va
        w32(&mut b, 28, 0x80); // sign_sz
        w32(&mut b, 32, 0x80000280); // cert_va
        w32(&mut b, 36, 0x40); // cert_sz
        b
    }

    fn dmp64_full_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x4000];
        b[0..8].copy_from_slice(b"PAGEDU64");
        b[8..12].copy_from_slice(&10u32.to_le_bytes()); // MajorVersion
        b[48..52].copy_from_slice(&0x8664u32.to_le_bytes()); // MachineImageType
        b[0x88..0x8c].copy_from_slice(&1u32.to_le_bytes()); // NumberOfRuns
        b[0x90..0x98].copy_from_slice(&2u64.to_le_bytes()); // NumberOfPages
        b[0x98..0xa0].copy_from_slice(&0x100u64.to_le_bytes()); // BasePage
        b[0xa0..0xa8].copy_from_slice(&2u64.to_le_bytes()); // PageCount
        b[0xf98..0xf9c].copy_from_slice(&1u32.to_le_bytes()); // DumpType FULL
        b[0x1040..0x1044].copy_from_slice(&1u32.to_le_bytes()); // ProductType
        b
    }

    fn dmp64_bitmap_minimal() -> Vec<u8> {
        let mut b = vec![0u8; 0x6000];
        b[0..8].copy_from_slice(b"PAGEDU64");
        b[8..12].copy_from_slice(&10u32.to_le_bytes()); // MajorVersion
        b[48..52].copy_from_slice(&0x8664u32.to_le_bytes()); // MachineImageType
        b[0xf98..0xf9c].copy_from_slice(&5u32.to_le_bytes()); // BITMAPFULL
        b[0x1040..0x1044].copy_from_slice(&3u32.to_le_bytes()); // SERVER
        b[0x2000..0x2008].copy_from_slice(b"SDMPDUMP");
        b[0x2020..0x2028].copy_from_slice(&0x4000u64.to_le_bytes()); // FirstPage
        b[0x2028..0x2030].copy_from_slice(&2u64.to_le_bytes()); // TotalPresentPages
        b[0x2030..0x2038].copy_from_slice(&4u64.to_le_bytes()); // Pages
        b[0x2038] = 0x05; // bitmap: pages 0 and 2 present
        b
    }

    fn tic_minimal() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x05, 0x04, 0x00, 0x00]); // code.0
        b.extend_from_slice(b"abcd");
        b.extend_from_slice(&[0x01, 0x08, 0x00, 0x00]); // tiles.0
        b.extend_from_slice(&[0u8; 8]);
        b.extend_from_slice(&[0x2c, 0x00, 0x01, 0x00]); // palette.1
        b.extend_from_slice(&[0u8; 0x100]);
        b
    }

    #[test]
    fn hunk_parses() {
        let f = parse(&hunk_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Hunk);
        assert_eq!(info.arch, Arch::M68k);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x28);
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "HUNK_HEADER");
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (0, 0x100));
        assert!(f.sections[0].perm.exec());
        // No HUNK_CODE hunk: entry 0, still a hunk.
        let mut no_code = hunk_minimal();
        no_code[0x20..0x24].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(parse(&no_code).unwrap().info.unwrap().entry, 0);
        // Wrong magic: not a hunk.
        assert!(parse(&vec![0u8; 0x100]).is_err());
    }

    #[test]
    fn zimg_parses() {
        let f = parse(&zimg_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Zimg);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0);
        assert!(f.sections.is_empty());
        // Shorter than the 44-byte header: not a zimg.
        assert!(parse(&zimg_minimal()[..40]).is_err());
    }

    #[test]
    fn off_parses() {
        let f = parse(&off_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Off);
        assert_eq!(info.arch, Arch::S390);
        assert_eq!(info.bits, 64);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x1928);
        assert!(f.sections.is_empty());
        assert!(parse(&vec![0u8; 0x100]).is_err());
    }

    #[test]
    fn smd_parses() {
        let f = parse(&smd_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Smd);
        assert_eq!(info.arch, Arch::M68k);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x200);
        assert_eq!(f.sections.len(), 3);
        assert_eq!(f.sections[0].name, "vtable");
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (0, 0x100));
        assert_eq!(f.sections[1].name, "header");
        assert_eq!((f.sections[1].paddr, f.sections[1].size), (0x100, 0x100));
        assert_eq!(f.sections[2].name, "text");
        assert_eq!(
            (f.sections[2].paddr, f.sections[2].vaddr, f.sections[2].size),
            (0x200, 0x200, 0x200)
        );
        assert!(f.sections[2].perm.exec());
        // 4 header fields + the 2 nonzero vectors.
        assert_eq!(f.symbols.len(), 6);
        assert_eq!(f.symbols[0].name, "rom_start");
        assert_eq!(f.symbols[0].addr, 0);
        assert_eq!(f.symbols[1].name, "rom_end");
        assert_eq!(f.symbols[1].addr, 0x3ff);
        assert_eq!(f.symbols[4].name, "SSP");
        assert_eq!(f.symbols[4].addr, 0xff0000);
        assert_eq!(f.symbols[5].name, "Reset");
        assert_eq!(f.symbols[5].addr, 0x200);
        // No "SEGA" at 0x100: not an SMD ROM.
        let mut bad = smd_minimal();
        bad[0x100] = b'X';
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn msx_rom_parses() {
        let f = parse(&msx_rom_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Msx);
        assert_eq!(info.arch, Arch::Z80);
        assert_eq!(info.bits, 8);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x4000);
        assert_eq!(f.sections.len(), 2);
        assert_eq!(f.sections[0].name, "header");
        assert_eq!(f.sections[0].size, 16);
        assert_eq!(f.sections[1].name, "text");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (0, 0x4000, 0x3f0)
        );
        assert_eq!(f.symbols.len(), 5);
        assert_eq!(f.symbols[0].name, "ROMSignature");
        assert_eq!(f.symbols[1].name, "InitAddress");
        assert_eq!(f.symbols[1].addr, 0x4000);
        // "AB" but too short: not an MSX ROM.
        assert!(parse(&msx_rom_minimal()[..16]).is_err());
    }

    #[test]
    fn msx_bin_parses() {
        let f = parse(&msx_bin_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Msx);
        assert_eq!(info.arch, Arch::Z80);
        assert_eq!(info.bits, 8);
        assert_eq!(info.entry, 0x8000);
        assert_eq!(f.sections.len(), 2);
        // The BIN header is 8 bytes with struct padding.
        assert_eq!(f.sections[0].name, "header");
        assert_eq!(f.sections[0].size, 8);
        assert_eq!(f.sections[1].name, "text");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (0, 0x8000, 0x1f8)
        );
        assert_eq!(f.symbols.len(), 4);
        assert_eq!(f.symbols[0].name, "BINSignature");
        assert_eq!(f.symbols[0].addr, 0xfe);
        assert_eq!(f.symbols[1].name, "StartAddress");
        assert_eq!(f.symbols[1].addr, 0x8000);
        assert_eq!(f.symbols[2].name, "EndAddress");
        assert_eq!(f.symbols[2].addr, 0x8100);
        assert_eq!(f.symbols[3].name, "InitAddress");
        assert_eq!(f.symbols[3].addr, 0x8000);
        // 0xfe but too short for the 8-byte header: not MSX.
        assert!(parse(&msx_bin_minimal()[..8]).is_err());
    }

    #[test]
    fn nro_parses() {
        let f = parse(&nro_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Nro);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 64);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x100);
        assert_eq!(f.sections.len(), 6);
        assert_eq!(f.sections[0].name, "header");
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (0, 0x80));
        assert_eq!(f.sections[1].name, "mod0");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (0x80, 0x100, 0x20)
        );
        assert_eq!(f.sections[2].name, "sig0");
        assert_eq!(
            (f.sections[2].paddr, f.sections[2].vaddr, f.sections[2].size),
            (0x90, 0x110, 0x10)
        );
        assert_eq!(f.sections[3].name, "text");
        assert_eq!(
            (f.sections[3].paddr, f.sections[3].vaddr, f.sections[3].size),
            (0x100, 0x180, 0x200)
        );
        assert_eq!(f.sections[4].name, "ro");
        assert_eq!(f.sections[5].name, "data");
        assert!(f.sections[5].perm.write());
        // Wrong magic: not an NRO.
        let mut bad = nro_minimal();
        bad[0x10] = b'X';
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn mbn_parses() {
        let f = parse(&mbn_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Mbn);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x80000128);
        assert_eq!(f.sections.len(), 3);
        assert_eq!(f.sections[0].name, "text");
        assert_eq!(
            (f.sections[0].paddr, f.sections[0].vaddr, f.sections[0].size),
            (0x1028, 0x80000000, 0x200)
        );
        assert_eq!(f.sections[1].name, "sign");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (0x200, 0x80000200, 0x80)
        );
        assert_eq!(f.sections[2].name, "cert");
        assert_eq!(
            (f.sections[2].paddr, f.sections[2].vaddr, f.sections[2].size),
            (0x280, 0x80000280, 0x40)
        );
        // version != 3: not an MBN.
        let mut bad = mbn_minimal();
        bad[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn dmp64_full_parses() {
        let f = parse(&dmp64_full_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Dmp64);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 64);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0);
        assert_eq!(f.sections.len(), 2);
        // Duplicate names get the reference's "_N" suffix.
        assert_eq!(f.sections[0].name, "Memory_Section");
        assert_eq!(
            (f.sections[0].paddr, f.sections[0].vaddr, f.sections[0].size),
            (0x2000, 0x100000, 0x1000)
        );
        assert_eq!(f.sections[1].name, "Memory_Section_1");
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (0x3000, 0x101000, 0x1000)
        );
        // Zero runs: the reference rejects the dump.
        let mut bad = dmp64_full_minimal();
        bad[0x88..0x8c].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse(&bad).is_err());
        // Not a dump at all.
        assert!(parse(&vec![0u8; 0x4000]).is_err());
    }

    #[test]
    fn dmp64_bitmap_parses() {
        let f = parse(&dmp64_bitmap_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Dmp64);
        assert_eq!(f.sections.len(), 2);
        assert_eq!(f.sections[0].name, "Memory_Section");
        assert_eq!((f.sections[0].paddr, f.sections[0].vaddr), (0x4000, 0));
        assert_eq!(f.sections[1].name, "Memory_Section_1");
        assert_eq!((f.sections[1].paddr, f.sections[1].vaddr), (0x5000, 0x2000));
        // Bitmap claims 2 pages but only 1 bit is set: reject.
        let mut bad = dmp64_bitmap_minimal();
        bad[0x2038] = 0x01;
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn tic_parses() {
        let f = parse(&tic_minimal()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Tic);
        assert_eq!(info.arch, Arch::Z80);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0xffff0);
        assert_eq!(f.sections.len(), 3);
        // code.0 is a segment (paddr == vaddr), not a section.
        assert_eq!(f.sections[0].name, "code.0");
        assert!(f.sections[0].is_segment);
        assert_eq!(
            (f.sections[0].paddr, f.sections[0].vaddr, f.sections[0].size),
            (4, 4, 4)
        );
        assert_eq!(f.sections[1].name, "tiles.0");
        assert!(!f.sections[1].is_segment);
        assert_eq!(
            (f.sections[1].paddr, f.sections[1].vaddr, f.sections[1].size),
            (12, 0x4000, 8)
        );
        assert_eq!(f.sections[2].name, "palette.1");
        assert_eq!(
            (f.sections[2].paddr, f.sections[2].vaddr, f.sections[2].size),
            (24, 0x3fc0, 0x100)
        );
        // 0xff bytes or fewer: the reference check fails.
        assert!(parse(&tic_minimal()[..0xff]).is_err());
        // Unknown chunk type: not a TIC-80 cartridge.
        let mut bad = tic_minimal();
        bad[0] = 0x07; // type 7 is not a known chunk
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn p9_parses() {
        fn p9_386() -> Vec<u8> {
            // Header: magic 0x1eb (i386), text 0x100, data 0x40,
            // bss 0x200, syms 105, entry 0x1020, spsz 0x10, pcsz 0x10.
            let mut syms = Vec::new();
            let entry = |v: u32, t: u8, name: &str| {
                let mut e = v.to_be_bytes().to_vec();
                e.push(t);
                e.extend_from_slice(name.as_bytes());
                e.push(0);
                e
            };
            syms.extend(entry(0x1020, b'T', "main"));
            syms.extend(entry(0x1040, b't', "helper"));
            syms.extend(entry(0x2000, b'D', "global_data"));
            syms.extend(entry(1, b'f', "sys"));
            syms.extend(entry(2, b'f', "src"));
            syms.extend(entry(1, b'z', ""));
            syms.extend_from_slice(&1u16.to_be_bytes());
            syms.extend_from_slice(&2u16.to_be_bytes());
            syms.extend_from_slice(&0u16.to_be_bytes());
            syms.extend(entry(0, b'Z', ""));
            syms.extend_from_slice(&1u16.to_be_bytes());
            syms.extend_from_slice(&0u16.to_be_bytes());
            syms.extend(entry(0x3000, b'B', "bss_var"));
            syms.extend(entry(0x4000, b'X', "ignored"));
            assert_eq!(syms.len(), 105);
            let mut b = vec![0u8; 32 + 0x100 + 0x40 + 105 + 0x10 + 0x10];
            let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
                b[off..off + 4].copy_from_slice(&v.to_be_bytes());
            };
            w32(&mut b, 0, 0x1eb);
            w32(&mut b, 4, 0x100);
            w32(&mut b, 8, 0x40);
            w32(&mut b, 12, 0x200);
            w32(&mut b, 16, 105);
            w32(&mut b, 20, 0x1020);
            w32(&mut b, 24, 0x10);
            w32(&mut b, 28, 0x10);
            b[32 + 0x100 + 0x40..32 + 0x100 + 0x40 + 105].copy_from_slice(&syms);
            b
        }
        let f = parse(&p9_386()).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::P9);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x1020);
        assert_eq!(f.sections.len(), 6);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("text", 0, 0x1000, 0x120, 0x1000),
                ("data", 0x120, 0x2000, 0x40, 0x1000),
                ("bss", 0, 0x3000, 0, 0x1000),
                ("syms", 0x160, 0x4000, 105, 0x1000),
                ("pcsp", 0x1c9, 0x5000, 0x10, 0x1000),
                ("pcline", 0x1d9, 0x6000, 0x10, 0x1000),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr))
                .collect::<Vec<_>>(),
            [
                ("main", 0x1020),
                ("helper", 0x1040),
                ("global_data", 0x2000),
                ("bss_var", 0x3000),
            ]
        );
        assert_eq!(f.symbols[0].kind, SymbolKind::Func);
        assert_eq!(f.symbols[0].bind, SymbolBind::Global);
        assert_eq!(f.symbols[1].bind, SymbolBind::Local);
        assert_eq!(f.symbols[2].kind, SymbolKind::Object);

        // AMD64: extended 64-bit entry, 2 MiB text alignment.
        let mut amd64 = vec![0u8; 40 + 0x100];
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        w32(&mut amd64, 0, 0x8a97);
        w32(&mut amd64, 4, 0x100);
        w32(&mut amd64, 20, 0); // entry low word unused
        amd64[32..40].copy_from_slice(&0x200028u64.to_be_bytes());
        let f = parse(&amd64).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::P9);
        assert_eq!(info.arch, Arch::X86_64);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0x200028);
        assert_eq!(f.sections[0].vaddr, 0x200000);
        assert_eq!((f.sections[0].size, f.sections[0].vsize), (0x128, 0x200000));
        assert!(f.symbols.is_empty());
        // AMD64 kernel: the high entry maps the kernel base and the
        // header is not part of the text section.
        let mut kern = amd64.clone();
        kern[32..40].copy_from_slice(&0xffff_ffff_8011_0028u64.to_be_bytes());
        let f = parse(&kern).unwrap();
        assert_eq!(f.sections[0].vaddr, 0xffff_ffff_8011_0000);
        assert_eq!((f.sections[0].paddr, f.sections[0].size), (40, 0x100));

        // Unknown magic / truncated header: not a p9 binary.
        let mut bad = p9_386();
        bad[0..4].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        assert!(parse(&bad).is_err());
        assert!(parse(&p9_386()[..31]).is_err());
    }

    #[test]
    fn nintendo_formats_parse() {
        // GBA: logo at offset 4, title at 0xa0.
        let mut gba = vec![0u8; 0x1000];
        gba[0..4].copy_from_slice(&[0x2e, 0x00, 0x00, 0xea]);
        gba[4..4 + GBA_LOGO.len()].copy_from_slice(&GBA_LOGO);
        gba[0xa0..0xa8].copy_from_slice(b"TESTGAME");
        let f = parse(&gba).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ningba);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x8000000);
        assert_eq!(info.name.as_deref(), Some("TESTGAME"));
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [("ROM", 0, 0x8000000, 0x1000, 0x2000000)]
        );
        // Short file / wrong logo: not a GBA ROM.
        assert!(parse(&gba[..0x9f]).is_err());
        let mut bad = gba.clone();
        bad[4] ^= 0xff;
        assert!(parse(&bad).is_err());

        // 3DS FIRM: arm9/arm11 sections and entries.
        let mut firm = vec![0u8; 0x1a00];
        firm[0..4].copy_from_slice(b"FIRM");
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut firm, 0x08, 0x08000000); // arm11_ep
        w32(&mut firm, 0x0c, 0x08004000); // arm9_ep
        w32(&mut firm, 0x40, 0x200);
        w32(&mut firm, 0x44, 0x08000000);
        w32(&mut firm, 0x48, 0x1000);
        w32(&mut firm, 0x4c, 0);
        w32(&mut firm, 0x70, 0x1200);
        w32(&mut firm, 0x74, 0x1ff80000);
        w32(&mut firm, 0x78, 0x800);
        w32(&mut firm, 0x7c, 1);
        let f = parse(&firm).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Nin3ds);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x08004000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("arm9", 0x200, 0x08000000, 0x1000, 0x1000),
                ("arm11", 0x1200, 0x1ff80000, 0x800, 0x800),
            ]
        );
        // Truncated header: not a FIRM image. (It falls through to
        // the weak formats; the reference rejects it outright
        // because its tic check has a `.tic` filename gate our
        // parser lacks.)
        assert_ne!(
            parse(&firm[..0x1ff])
                .ok()
                .and_then(|f| f.info.map(|i| i.format)),
            Some(BinFormat::Nin3ds)
        );
        // A used section with an unknown type drops every section.
        let mut bad_type = firm.clone();
        w32(&mut bad_type, 0x4c, 7);
        assert!(parse(&bad_type).unwrap().sections.is_empty());

        // NDS: logo at 0xc0, arm9/arm7 header fields.
        let mut nds = vec![0u8; 0x1a00];
        nds[0..12].copy_from_slice(b"TESTNDSGAME\0");
        nds[0x0c..0x10].copy_from_slice(b"ABCD");
        w32(&mut nds, 0x20, 0x200);
        w32(&mut nds, 0x24, 0x02000000);
        w32(&mut nds, 0x28, 0x02000000);
        w32(&mut nds, 0x2c, 0x1000);
        w32(&mut nds, 0x30, 0x1200);
        w32(&mut nds, 0x34, 0x03800000);
        w32(&mut nds, 0x38, 0x03800000);
        w32(&mut nds, 0x3c, 0x800);
        nds[0xc0..0xc0 + GBA_LOGO.len()].copy_from_slice(&GBA_LOGO);
        let f = parse(&nds).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ninds);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x02000000);
        assert_eq!(info.name.as_deref(), Some("TESTNDSGAME - ABCD"));
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("arm9", 0x200, 0x02000000, 0x1000, 0x1000),
                ("arm7", 0x1200, 0x03800000, 0x800, 0x800),
            ]
        );
        // Homebrew magic is accepted too; truncated header is not.
        let mut homebrew = nds.clone();
        homebrew[0xc0..0xc6].copy_from_slice(b"\xC8\x60\x4F\xE2\x01\x70");
        assert_eq!(
            parse(&homebrew).unwrap().info.as_ref().unwrap().format,
            BinFormat::Ninds
        );
        assert!(parse(&nds[..0x15f]).is_err());
    }

    #[test]
    fn art_menuet_cgc_parse() {
        // ART: "art\n" + 56-byte header, four sections.
        let mut art = vec![0u8; 0x5000];
        art[0..4].copy_from_slice(b"art\n");
        art[4..8].copy_from_slice(b"001\0");
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut art, 8, 0x70000000);
        w32(&mut art, 12, 0x10000);
        w32(&mut art, 16, 0x1000);
        w32(&mut art, 20, 0x800);
        w32(&mut art, 28, 0x70001000);
        w32(&mut art, 32, 0x70002000);
        w32(&mut art, 36, 0x70003000);
        w32(&mut art, 40, 0x70004000);
        let f = parse(&art).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Art);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 16);
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("load", 0, 0x70000000, 0x5000, 0x10000),
                ("bitmap", 0x1000, 0x70001000, 0x800, 0x800),
                ("oat", 0x1000, 0x70001000, 0x3000, 0x3000),
                ("oat_data", 0x1000, 0x70002000, 0x1000, 0x1000),
            ]
        );
        assert!(parse(&art[..55]).is_err());

        // MenuetOS: "MENUET01" header, text + idata sections.
        let mut mnu = vec![0u8; 0x1000];
        mnu[0..8].copy_from_slice(b"MENUET01");
        w32(&mut mnu, 8, 1);
        w32(&mut mnu, 12, 0x20);
        w32(&mut mnu, 16, 0x1000);
        w32(&mut mnu, 40, 0x800);
        w32(&mut mnu, 44, 0x900);
        let f = parse(&mnu).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Menuet);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x20);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("text", 0x20, 0x20, 0x1000, 0x1000),
                ("idata", 0x800, 0x800, 0x100, 0x200),
            ]
        );
        // Version '3' and short files are rejected as MenuetOS
        // (version '3' falls through to the weak formats; see the
        // FIRM note above).
        let mut bad = mnu.clone();
        bad[7] = b'3';
        assert_ne!(
            parse(&bad).ok().and_then(|f| f.info.map(|i| i.format)),
            Some(BinFormat::Menuet)
        );
        assert!(parse(&mnu[..31]).is_err());

        // CGC: an ELF32 with the CGC magic parses as ELF, only the
        // format name differs (the reference reports bintype `elf`).
        let mut cgc = vec![0u8; 0x200];
        cgc[0..4].copy_from_slice(b"\x7fCGC");
        cgc[4] = 1;
        cgc[5] = 1;
        cgc[6] = 1;
        let w16 = |b: &mut Vec<u8>, off: usize, v: u16| {
            b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        w16(&mut cgc, 16, 2);
        w16(&mut cgc, 18, 3);
        w32(&mut cgc, 20, 1);
        w32(&mut cgc, 24, 0x8048000);
        w32(&mut cgc, 28, 52);
        w32(&mut cgc, 32, 0);
        w16(&mut cgc, 40, 52);
        w16(&mut cgc, 42, 32);
        w16(&mut cgc, 44, 0);
        w16(&mut cgc, 46, 0);
        w16(&mut cgc, 48, 0);
        w16(&mut cgc, 50, 0);
        let f = parse(&cgc).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Cgc);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x8048000);
        // Class 2 (64-bit) is rejected by the reference check.
        let mut bad = cgc.clone();
        bad[4] = 2;
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn bootimg_and_avr_parse() {
        // Android boot image: v0 header, kernel 100 @ 0x8000,
        // ramdisk 50 @ 0x1000000, page_size 2048.
        let mut img = vec![0u8; 4146];
        img[0..8].copy_from_slice(b"ANDROID!");
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut img, 8, 100);
        w32(&mut img, 12, 0x8000);
        w32(&mut img, 16, 50);
        w32(&mut img, 20, 0x1000000);
        w32(&mut img, 36, 2048);
        let f = parse(&img).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Bootimg);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 16);
        assert_eq!(info.entry, 0x8000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("header", 0, 0, 1632, 2048),
                ("kernel", 2048, 0x8000, 100, 200),
                ("ramdisk", 4096, 0x1000000, 50, 100),
            ]
        );
        assert_eq!(f.sections[2].perm, Perm::RX);
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 2048);
        assert_eq!(f.entries[0].vaddr, 0x8000);
        assert_eq!(f.entries[0].baddr, 0x8000);
        assert_eq!(f.entries[0].kind, EntryKind::Program);
        assert!(parse(b"ANDROID!").is_err());

        // AVR: rjmp vectors at 0, 4, 8, 12 (k=0x10 -> 0x22).
        let mut avr = vec![0u8; 64];
        for off in [0, 4, 8, 12] {
            avr[off] = 0x10;
            avr[off + 1] = 0xC0;
        }
        let f = parse(&avr).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Avr);
        assert_eq!(info.arch, Arch::Avr);
        assert_eq!(info.bits, 8);
        assert_eq!(info.entry, 0x22);
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x22);
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr))
                .collect::<Vec<_>>(),
            [
                ("vector.int0", 2),
                ("syscall.int0", 4),
                ("vector.int1", 4),
                ("syscall.int1", 0x26),
                ("vector.timer2cmp", 6),
                ("syscall.timer2cmp", 8),
                ("vector.timer2ovf", 8),
                ("syscall.timer2ovf", 0x2a),
                ("vector.timer1capt", 10),
                ("syscall.timer1capt", 12),
                ("vector.timer1cmpa", 12),
                ("syscall.timer1cmpa", 0x2e),
            ]
        );
        assert!(f.strings.is_empty());
        // jmp vectors instead of rjmp: same entry, no symbols.
        let mut jmp = vec![0u8; 64];
        for off in [0, 4, 8, 12] {
            jmp[off] = 0x0c;
            jmp[off + 1] = 0x94;
            jmp[off + 2] = 0x11;
            jmp[off + 3] = 0x00;
        }
        let f = parse(&jmp).unwrap();
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Avr);
        assert_eq!(f.info.as_ref().unwrap().entry, 0x22);
        assert!(f.symbols.is_empty());
        // Too short, and a missing vector, are not AVR.
        assert_ne!(
            parse(&avr[..31])
                .ok()
                .and_then(|f| f.info.map(|i| i.format)),
            Some(BinFormat::Avr)
        );
        let mut bad = avr.clone();
        bad[5] = 0x00;
        assert_ne!(
            parse(&bad).ok().and_then(|f| f.info.map(|i| i.format)),
            Some(BinFormat::Avr)
        );
    }

    #[test]
    fn nso_parse() {
        // NSO0 header: text 0x100 @ loc 0x1000, ro 0x80 @ 0x2000,
        // data 0x40 @ 0x3000, bss 0x20. Compressed offsets are
        // past the 0x40 header; the sizes are the decompressed ones.
        let mut nso = vec![0u8; 0x40 + 0x100 + 0x80 + 0x40];
        nso[0..4].copy_from_slice(b"NSO0");
        let w32 = |b: &mut Vec<u8>, off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        w32(&mut nso, 16, 0x40);
        w32(&mut nso, 20, 0x1000);
        w32(&mut nso, 24, 0x100);
        w32(&mut nso, 32, 0x140);
        w32(&mut nso, 36, 0x2000);
        w32(&mut nso, 40, 0x80);
        w32(&mut nso, 48, 0x1c0);
        w32(&mut nso, 52, 0x3000);
        w32(&mut nso, 56, 0x40);
        w32(&mut nso, 60, 0x20);
        let f = parse(&nso).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Nso);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0x8000000 + 0x1000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("header", 0, 0, 0x40, 0x40),
                ("text", 0x40, 0x8001000, 0x100, 0x100),
                ("ro", 0x140, 0x8002000, 0x80, 0x80),
                ("data", 0x1c0, 0x8003000, 0x40, 0x40),
            ]
        );
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x40);
        assert_eq!(f.entries[0].vaddr, 0x8001000);
        assert_eq!(f.entries[0].baddr, 0x8000000);
        assert_eq!(f.entries[0].kind, EntryKind::Program);
        assert!(f.symbols.is_empty());
        assert!(parse(b"NSO0").is_err());

        // The reference's load() decompresses the three segments
        // with LZ4; the same blocks must round-trip here, and the
        // real fixture must parse to the reference's values.
        for (plain, size) in [
            (vec![0xabu8; 0x80], 0x80usize),
            (
                (0..0x40u32).map(|i| (0x40 - i) as u8).collect::<Vec<u8>>(),
                0x40,
            ),
        ] {
            let compressed = lz4_flex::compress(&plain);
            let back = lz4_flex::decompress(&compressed, size).unwrap();
            assert_eq!(back, plain);
        }
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/parity16/game.nso");
        let f = parse(&std::fs::read(base).unwrap()).unwrap();
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Nso);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("header", 0, 0, 64),
                ("text", 64, 0x8001000, 256),
                ("ro", 322, 0x8002000, 128),
                ("data", 334, 0x8003000, 64),
            ]
        );
        assert_eq!(f.entries[0].paddr, 64);
        assert_eq!(f.entries[0].vaddr, 0x8001000);
    }

    #[test]
    fn entries_match_reference_on_fixtures() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();

        // ELF arm64: single program entry, hpaddr 0x18, hvaddr 0x18.
        let f = load("arm64-v8a/libgame.so");
        let prog: Vec<_> = f
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Program)
            .collect();
        assert_eq!(prog.len(), 1);
        assert_eq!(prog[0].paddr, 0xe13a0);
        assert_eq!(prog[0].vaddr, 0xe13a0);
        assert_eq!(prog[0].hpaddr, 0x18);
        assert_eq!(prog[0].hvaddr, Some(0x18));
        assert_eq!(prog[0].baddr, 0);

        // ELF arm32: program entry plus init/fini entries from the
        // .init_array/.fini_array sections (fini first, in section
        // order); the first fini entry names its array slot.
        let f = load("armeabi-v7a/libgame.so");
        let initfini: Vec<_> = f
            .entries
            .iter()
            .filter(|e| e.kind != EntryKind::Program)
            .collect();
        assert_eq!(initfini[0].kind, EntryKind::Fini);
        assert_eq!(initfini[0].paddr, 0x6b728);
        assert_eq!(initfini[0].hpaddr, 0x387010);
        assert_eq!(initfini[0].hvaddr, Some(0x388010));
        assert!(initfini.len() > 100);
        assert!(initfini.iter().all(|e| e.kind == EntryKind::Init
            || e.kind == EntryKind::Fini
            || e.kind == EntryKind::Preinit));

        // FIRM: arm9 then arm11 program entries, paddr 0.
        let f = load("parity15/firm.3ds");
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr))
                .collect::<Vec<_>>(),
            [(0, 0x08004000), (0, 0x08000000)]
        );
        // NDS: arm9 then arm7, baddr is the ARM9 RAM address.
        let f = load("parity15/game.nds");
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr))
                .collect::<Vec<_>>(),
            [(0, 0x02000000, 0x02000000), (0, 0x03800000, 0x02000000)]
        );
        // NE: the CS:IP entry plus the entry-table entry (same
        // address twice on the fixture).
        let f = load("parity11/ne.exe");
        assert_eq!(f.entries.len(), 2);
        assert!(f.entries.iter().all(|e| e.paddr == 528 && e.vaddr == 528));
    }

    #[test]
    fn bf_parses() {
        let b = b"++++++++[>++++<-]>+.";
        let f = parse(b).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Bf);
        assert_eq!(info.arch, Arch::Bf);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0);
        assert!(f.sections.is_empty());
        // '!' is not a brainfuck character.
        assert!(parse(b"hello world!").is_err());
        // Unmatched '[' in the first 63 bytes.
        assert!(parse(b"++++++++[>++++").is_err());
        // Too short to check.
        assert!(parse(b"++.").is_err());
    }

    #[test]
    fn ningb_and_pdp11_match_reference() {
        // Round 18: sections/symbols/entries/info verified against
        // the reference `rabin2 -I/-S/-s/-e` on the parity18 fixtures
        // (see target/parity18/diff_bin.sh).
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();

        // Game Boy ROM, plain cart: 2 banks, title TESTGAME.
        let f = load("parity18/game.gb");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ningb);
        assert_eq!(info.arch, Arch::Gb);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x100);
        assert_eq!(info.name.as_deref(), Some("TESTGAME"));
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [
                ("rombank00", 0, 0, 0x4000, 0x4000),
                ("rombank01", 0x4000, 0x4000, 0x4000, 0x4000),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr, s.size))
                .collect::<Vec<_>>(),
            [
                ("rst_0", 0, 1),
                ("rst_8", 8, 1),
                ("rst_16", 16, 1),
                ("rst_24", 24, 1),
                ("rst_32", 32, 1),
                ("rst_40", 40, 1),
                ("rst_48", 48, 1),
                ("rst_56", 56, 1),
                ("Interrupt_Vblank", 64, 1),
                ("Interrupt_LCDC-Status", 72, 1),
                ("Interrupt_Timer-Overflow", 80, 1),
                ("Interrupt_Serial-Transfere", 88, 1),
                ("Interrupt_Joypad", 96, 1),
            ]
        );
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x100);
        assert_eq!(f.entries[0].vaddr, 0x100);
        assert_eq!(f.entries[0].hpaddr, 0x100);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // MBC5 cart: 4 banks (rombank vaddr i*0x10000-0xc000).
        let f = load("parity18/game_mbc5.gb");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Ningb);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("rombank00", 0, 0, 0x4000),
                ("rombank01", 0x4000, 0x4000, 0x4000),
                ("rombank02", 0x8000, 0x14000, 0x4000),
                ("rombank03", 0xc000, 0x24000, 0x4000),
            ]
        );

        // Bank-count table (gb_get_rombanks), including the default.
        assert_eq!(gb_get_rombanks(0), 2);
        assert_eq!(gb_get_rombanks(5), 64);
        assert_eq!(gb_get_rombanks(0x52), 72);
        assert_eq!(gb_get_rombanks(0x54), 96);
        assert_eq!(gb_get_rombanks(0xff), 2);

        // A file with the wrong logo is not a Game Boy ROM, and a
        // truncated one (logo present, under 0x150 bytes) falls through.
        let mut bad = vec![0u8; 0x200];
        assert!(!is_ningb(&bad));
        bad[0x104..0x104 + GB_LOGO.len()].copy_from_slice(&GB_LOGO);
        assert!(is_ningb(&bad));
        assert!(!is_ningb(&bad[..0x140]));

        // PDP-11 a.out: two text sections (second renamed text_1),
        // one entry at 0x10.
        let f = load("parity18/game.pdp11");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pdp11);
        assert_eq!(info.arch, Arch::Pdp11);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x10);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize))
                .collect::<Vec<_>>(),
            [("text", 0, 0, 16, 16), ("text_1", 16, 16, 0x120, 0x120),]
        );
        assert!(f.symbols.is_empty());
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x10);
        assert_eq!(f.entries[0].vaddr, 0x10);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // Wrong magic / mustzero > 8 / too small: not pdp11.
        let mut bad = vec![0u8; 64];
        assert!(!is_pdp11(&bad));
        bad[0] = 0x07;
        bad[1] = 0x01;
        assert!(is_pdp11(&bad));
        bad[14] = 9;
        assert!(!is_pdp11(&bad));
        bad[14] = 0;
        assert!(!is_pdp11(&bad[..31]));

        // XCOFF64: optional header, .text/.data/.bss, two symbols
        // (helper has one aux entry, skipped), entry at text_start.
        let f = load("parity18/game.xcoff64");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Xcoff64);
        assert_eq!(info.arch, Arch::PowerPc);
        assert_eq!(info.bits, 64);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x100000000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm, s.is_data))
                .collect::<Vec<_>>(),
            [
                (".text", 360, 0x100000000, 0x100, Perm::RX, false),
                (".data", 616, 0x200000000, 0x80, Perm::RW, true),
                (".bss", 0, 0x200000100, 0x40, Perm::RW, false),
            ]
        );
        // Symbol addresses are 0: _fill_bin_symbol never sets them.
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr, s.size, s.kind, s.bind))
                .collect::<Vec<_>>(),
            [
                ("main", 0, 4, SymbolKind::Unknown, SymbolBind::Local),
                ("helper", 0, 4, SymbolKind::Func, SymbolBind::Local),
            ]
        );
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0);
        assert_eq!(f.entries[0].vaddr, 0x100000000);
        assert_eq!(f.entries[0].hpaddr, 104);
        assert_eq!(f.entries[0].baddr, 0);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // No optional header: no entry, section VAs placed from 0.
        let f = load("parity18/game2.xcoff64");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Xcoff64);
        assert_eq!(f.info.as_ref().unwrap().entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [(".text", 168, 0, 0x40), (".data", 232, 0x40, 0x20),]
        );
        assert_eq!(f.symbols.len(), 1);
        assert_eq!(f.symbols[0].name, "only");
        assert!(f.entries.is_empty());

        // Wrong magic / truncated tables: not xcoff64, or a magic
        // match that fails to load (falls through in parse_all).
        let mut bad = vec![0u8; 64];
        assert!(!is_xcoff64(&bad));
        bad[0] = 0x01;
        bad[1] = 0xf7;
        assert!(is_xcoff64(&bad));
        assert!(from_xcoff64(&bad).is_none());
        assert!(!is_xcoff64(&bad[..23]));

        // s390 load module: one CESD symbol (FOO at 0x10), one
        // control record (32 bytes of text at 44, entry 44 + 0xc).
        let f = load("parity18/game.s390");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::S390);
        assert_eq!(info.arch, Arch::S390);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0xa5038);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [("record2", 44, 0xa502c, 0x20, Perm::RX)]
        );
        // Each symbol twice: symbols_vec re-runs sections_vec,
        // which re-appends to the never-cleared list.
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr, s.size))
                .collect::<Vec<_>>(),
            [("FOO", 0xa503c, 0), ("FOO", 0xa503c, 0)]
        );
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x38);
        assert_eq!(f.entries[0].vaddr, 0xa5038);
        assert_eq!(f.entries[0].baddr, 0xa5000);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // With an IDR record: record2 is the IDR section, record3
        // the control-record text.
        let f = load("parity18/game2.s390");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::S390);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [("record2", 27, 0xa501b, 8), ("record3", 55, 0xa5037, 0x20),]
        );
        assert_eq!(f.entries[0].paddr, 0x43);
        assert_eq!(f.entries[0].vaddr, 0xa5043);

        // Wrong magic / file too short for the CESD count: not s390.
        let mut bad = vec![0u8; 64];
        assert!(!is_s390(&bad));
        bad[..6].copy_from_slice(&[0x20, 0, 0, 0, 1, 0]);
        bad[6] = 0;
        bad[7] = 0x10;
        assert!(is_s390(&bad));
        assert!(!is_s390(&bad[..24]));
        assert!(from_s390(&bad[..24]).is_none());

        // Pebble watch app: relocs/symtab/text/header sections,
        // one entry at the app offset.
        let f = load("parity18/game.pebble");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pebble);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x80);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("relocs", 0x800, 0x800, 0x10, Perm::RWX),
                ("symtab", 0x1000, 0x1000, 0, Perm::R),
                ("text", 0x80, 0x80, 0x780, Perm::RWX),
                ("header", 0, 0, 124, Perm::R),
            ]
        );
        assert!(f.symbols.is_empty());
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x80);
        assert_eq!(f.entries[0].vaddr, 0x80);
        assert_eq!(f.entries[0].baddr, 0);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // Pebble resource pack, app table (256 entries): manifest,
        // resource table, resources; no entries.
        let f = load("parity18/game.pblres");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pebble);
        assert_eq!(info.bits, 8);
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("manifest", 0, 0, 12),
                ("resource_table", 12, 12, 0x1000),
                ("resources", 0x100c, 0x100c, 8),
            ]
        );
        assert!(f.entries.is_empty());

        // System table (512 entries): the 256-entry check fails
        // (max_end != content_size), the 512-entry check passes.
        let f = load("parity18/game2.pblres");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Pebble);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("manifest", 0, 12),
                ("resource_table", 12, 0x2000),
                ("resources", 0x200c, 0x10),
            ]
        );
        assert!(f.entries.is_empty());

        // Pack validation: bad id, non-zero padding, entry past the
        // content, and max_end != content size all reject the pack.
        let mut bad = vec![0u8; 4116];
        bad[0] = 2;
        assert!(pebble_pack(&bad, 256).is_none()); // entry id 0 != 1
        bad[0] = 1;
        assert!(pebble_pack(&bad, 256).is_none()); // entry id 0 != 1
        let mut good = vec![0u8; 4116];
        good[0] = 1;
        good[12] = 1;
        good[16] = 0;
        good[20] = 8;
        assert!(pebble_pack(&good, 256).is_some());
        good[12] = 2;
        assert!(pebble_pack(&good, 256).is_none());
        good[12] = 1;
        good[28] = 1;
        assert!(pebble_pack(&good, 256).is_none());
        good[28] = 0;
        assert!(!is_pebble(&bad));
        assert!(is_pebble(&good));
        assert!(!is_pebble(b"PBLAPP"));
        assert!(is_pebble(b"PBLAPP\0\0"));
    }

    #[test]
    fn round19_mclf_gns1_ftab_rel_match_reference() {
        // Round 19: sections/symbols/imports/entries/info verified
        // against the reference `rabin2 -I/-S/-s/-i/-e` (and `-R`
        // for REL) on the parity19 fixtures. FTAB has no live
        // reference plugin (see from_ftab), so its expectations
        // are transcribed from bin_ftab.c instead.
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();

        // MCLF trustlet, little-endian: Thumb entry, mcLibEntry,
        // bss. Reference: .text/.data/.bss, 4 symbols, 100
        // imports, one entry at 0x10000.
        let f = load("parity19/game.mclf");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Mclf);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x10000);
        assert!(info.thumb);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.vsize, s.perm))
                .collect::<Vec<_>>(),
            [
                (".text", 0, 0x10000, 0x100, 0x100, Perm::RX),
                (".data", 0x100, 0x20000, 0x40, 0x40, Perm::RW),
                (".bss", 0, 0x20040, 0, 0x20, Perm::RW),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr, s.kind))
                .collect::<Vec<_>>(),
            [
                ("_start", 0x10000, SymbolKind::Func),
                ("__mclf_header", 0x10000, SymbolKind::Object),
                ("__mclf_text_descriptor", 0x10080, SymbolKind::Object),
                ("mcLibEntry", 0x10040, SymbolKind::Func),
            ]
        );
        assert_eq!(f.imports.len(), 100);
        assert_eq!(f.imports[0].name, "mcLib_init");
        assert_eq!(f.imports[0].lib, "mclib");
        assert_eq!(f.imports[1].name, "tlApiNOP");
        assert_eq!(f.imports[1].lib, "tlApi");
        assert_eq!(f.imports[49].name, "drApiGetVersion");
        assert_eq!(f.imports[49].lib, "drApi");
        assert!(f.imports.iter().all(|i| i.addr == 0));
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0);
        assert_eq!(f.entries[0].vaddr, 0x10000);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // MCLF, big-endian "FLCM": no mcLibEntry, no bss, plain entry.
        let f = load("parity19/game2.mclf");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Mclf);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0x10000);
        assert!(!info.thumb);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            [".text", ".data"]
        );
        assert_eq!(f.symbols.len(), 3);
        assert_eq!(f.imports.len(), 100);
        assert_eq!(f.entries.len(), 1);

        // Wrong magic / old version / empty text / truncated:
        // not mclf.
        let mut bad = vec![0u8; 0x140];
        assert!(!is_mclf(&bad));
        bad[..4].copy_from_slice(b"MCLF");
        assert!(!is_mclf(&bad)); // version 0
        bad[4..8].copy_from_slice(&0x20001u32.to_le_bytes());
        assert!(!is_mclf(&bad)); // text_len 0
        bad[0x30..0x34].copy_from_slice(&0x10000u32.to_le_bytes());
        bad[0x34..0x38].copy_from_slice(&0x100u32.to_le_bytes());
        bad[0x44..0x48].copy_from_slice(&0x10000u32.to_le_bytes());
        assert!(is_mclf(&bad));
        assert!(!is_mclf(&bad[..0x47]));

        // Bare GNS1: region A text+data, region B text, zero
        // terminator. Reference: gns1_segments + 3 segment
        // sections, 2 entries, no symbols.
        let f = load("parity19/game.gns1");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Gns1);
        assert_eq!(info.arch, Arch::Arc);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x10000000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("gns1_segments", 0, 0, 0x100, Perm::R),
                ("region_a_text_0", 0x100, 0x10000000, 0x100, Perm::RX),
                ("region_a_data_1", 0x200, 0x10000100, 0x40, Perm::RW),
                ("region_b_text_2", 0x240, 0x15000000, 0x80, Perm::RX),
            ]
        );
        assert!(f.symbols.is_empty());
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr))
                .collect::<Vec<_>>(),
            [(0x100, 0x10000000), (0x240, 0x15000000)]
        );

        // Region B only, erased terminator: one entry.
        let f = load("parity19/game2.gns1");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Gns1);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("gns1_segments", 0, 0, 0x100),
                ("region_b_text_0", 0x100, 0x15000000, 0x80),
                ("region_b_data_1", 0x180, 0x15000080, 0x20),
            ]
        );
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x100);
        assert_eq!(f.entries[0].vaddr, 0x15000000);

        // Not a bare table: zeroed file, or a first segment
        // outside both regions.
        let bad = vec![0u8; 0x100];
        assert!(!is_gns1(&bad));
        let mut bad = bad.clone();
        bad[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        bad[4..8].copy_from_slice(&0x10000000u32.to_le_bytes());
        bad[8..12].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(!is_gns1(&bad));

        // FTAB with a GNS1 entry (transcribed from bin_ftab.c:
        // no live reference plugin to diff against). Sections:
        // header, entry table, one per entry, then the GNS1
        // sections with a gns1_ prefix; entries from the GNS1
        // lowest TEXT segment of each region.
        let f = load("parity19/game.ftab");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ftab);
        assert_eq!(info.arch, Arch::Arc);
        assert_eq!(info.bits, 16);
        assert_eq!(info.entry, 0x10000000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("ftab_header", 0, 0, 0x30, Perm::R),
                ("ftab_entries", 0x30, 0x30, 48, Perm::R),
                ("ftab_GNS1_0", 0x100, 0x100, 0x2c0, Perm::R),
                ("ftab_illb_1", 0x3d0, 0x3d0, 0x40, Perm::RX),
                ("ftab_rkos_2", 0x410, 0x410, 0x20, Perm::RX),
                ("gns1_segments", 0x100, 0x100, 0x100, Perm::R),
                ("gns1_region_a_text_0", 0x200, 0x10000000, 0x100, Perm::RX),
                ("gns1_region_a_data_1", 0x300, 0x10000100, 0x40, Perm::RW),
                ("gns1_region_b_text_2", 0x340, 0x15000000, 0x80, Perm::RX),
            ]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr))
                .collect::<Vec<_>>(),
            [(0x200, 0x10000000), (0x340, 0x15000000)]
        );

        // FTAB without GNS1: arch/bits from the first ARM-hinted
        // entry (illb -> arm 64), no entries.
        let f = load("parity19/game2.ftab");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Ftab);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("ftab_header", 0, 0x30, Perm::R),
                ("ftab_entries", 0x30, 32, Perm::R),
                ("ftab_illb_0", 0x100, 0x40, Perm::RX),
                ("ftab_cdph_1", 0x140, 0x20, Perm::RX),
            ]
        );
        assert!(f.entries.is_empty());

        // FTAB validation: wrong magic, non-printable tag, bad
        // entry bounds all reject; a no-hint FTAB parses with
        // arch "any" and bits 0 and no entries.
        let mut bad = vec![0u8; 0x50];
        assert!(!is_ftab(&bad));
        bad[0x20..0x28].copy_from_slice(b"rkosftab");
        bad[0x28..0x2c].copy_from_slice(&1u32.to_le_bytes());
        bad[0x30..0x34].copy_from_slice(b"zzzz");
        bad[0x34..0x38].copy_from_slice(&0x40u32.to_le_bytes());
        bad[0x38..0x3c].copy_from_slice(&0x10u32.to_le_bytes());
        assert!(is_ftab(&bad));
        let f = parse(&bad).unwrap();
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Ftab);
        assert_eq!(f.info.as_ref().unwrap().arch, Arch::Any);
        assert_eq!(f.info.as_ref().unwrap().bits, 0);
        assert!(f.entries.is_empty());
        bad[0x30] = 0x01;
        assert!(!is_ftab(&bad));

        // Wii REL v1: sections at vaddr paddr-1 (the reference
        // base is UT64_MAX), header symbols, 4 relocs (the
        // ADDR14 entry produces none), no entries.
        let f = load("parity19/game.rel");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Rel);
        assert_eq!(info.arch, Arch::PowerPc);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("text_0", 0x100, 0xff, 0x80, Perm::RWX),
                ("data_1", 0x180, 0x17f, 0x40, Perm::RW),
                ("bss", 0, 0x263, 0x20, Perm::RW),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr, s.kind))
                .collect::<Vec<_>>(),
            [
                ("prolog", 0x18f, SymbolKind::Func),
                ("epilog", 0x19f, SymbolKind::Func),
                ("unresolved", 0x3, SymbolKind::Func),
            ]
        );
        assert!(f.entries.is_empty());
        assert_eq!(
            f.relocations
                .iter()
                .map(|r| (r.addr, r.kind, r.addend))
                .collect::<Vec<_>>(),
            [
                (0x10f, 1, Some(0x1000)),
                (0x113, 10, Some(0x1000)),
                (0x187, 6, Some(0x12345678)),
                (0x18b, 4, Some(0x12345678)),
            ]
        );

        // Wii REL v3: the other-module table and the overlapping
        // self table are skipped at load; the main table's walk
        // absorbs the self table's entries (its STOP was
        // overwritten), so both ADDR32 relocs come from imp 0.
        // Only the epilog symbol survives (prolog section 0,
        // unresolved section out of range).
        let f = load("parity19/game2.rel");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Rel);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("text_0", 0x100, 0xff, 0x40),
                ("data_1", 0x140, 0x13f, 0x20),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr))
                .collect::<Vec<_>>(),
            [("epilog", 0x147)]
        );
        assert_eq!(
            f.relocations
                .iter()
                .map(|r| (r.addr, r.kind, r.addend))
                .collect::<Vec<_>>(),
            [(0x10f, 1, Some(0x2000)), (0x10f, 1, Some(0x3000)),]
        );

        // REL validation: version 4, zero sections, a short
        // header, and a section table past EOF all reject.
        let mut bad = vec![0u8; 0x120];
        bad[0x0c..0x10].copy_from_slice(&1u32.to_be_bytes());
        bad[0x10..0x14].copy_from_slice(&0x40u32.to_be_bytes());
        bad[0x1c..0x20].copy_from_slice(&1u32.to_be_bytes());
        bad[0x40..0x44].copy_from_slice(&0x100u32.to_be_bytes());
        bad[0x44..0x48].copy_from_slice(&0x10u32.to_be_bytes());
        assert!(is_rel(&bad));
        bad[0x1c..0x20].copy_from_slice(&4u32.to_be_bytes());
        assert!(!is_rel(&bad));
        bad[0x1c..0x20].copy_from_slice(&1u32.to_be_bytes());
        bad[0x0c..0x10].copy_from_slice(&0u32.to_be_bytes());
        assert!(!is_rel(&bad));
        assert!(!is_rel(&bad[..63]));
    }

    #[test]
    fn round20_omf_matches_reference() {
        // Round 20: sections/symbols/entries/info verified against
        // the reference `rabin2 -I/-S/-s/-e` on the parity20 fixtures.
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();

        // 16-bit OMF: THEADR + LNAMES + 2x SEGDEF + 2x LEDATA +
        // 2x PUBDEF + MODEND. Reference: CODE_1/DATA_1 sections,
        // 3 symbols, one entry at _start.
        let f = load("parity20/game.omf");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Omf);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 16);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x1000);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size, s.perm))
                .collect::<Vec<_>>(),
            [
                ("CODE_1", 0x37, 0x1000, 0x10, Perm::RWX),
                ("DATA_1", 0x4e, 0x1010, 0x8, Perm::RWX),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr))
                .collect::<Vec<_>>(),
            [("_start", 0x1000), ("helper", 0x1004), ("gvar", 0x1012)]
        );
        assert!(f.imports.is_empty());
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0x37);
        assert_eq!(f.entries[0].vaddr, 0x1000);
        assert_eq!(f.entries[0].baddr, 0x1000);
        assert_eq!(f.entries[0].kind, EntryKind::Program);

        // 32-bit OMF: LHEADR, SEGDEF32/PUBDEF32/LEDATA32, no
        // _start (no entry). The LEDATA with a 2-byte segment
        // index whose value is 1 desyncs the reference parse: the
        // offset is read as 1 and the data size as 17, so the
        // section is TEXT32_1 at vaddr 0x1001, size 0x11. The
        // second segment's name index (256) is out of range, so
        // its section is "no_name_1".
        let f = load("parity20/game2.omf");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Omf);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (s.name.as_str(), s.paddr, s.vaddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("TEXT32_1", 0x3d, 0x1001, 0x11),
                ("no_name_1", 0x57, 0x1010, 0x4)
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.as_str(), s.addr))
                .collect::<Vec<_>>(),
            [("orphan", 0), ("func32", 0x1008)]
        );
        assert!(f.entries.is_empty());

        // Negative checks: bad checksum, non-ASCII name, wrong
        // first byte, truncated file.
        let good = std::fs::read(base.join("parity20/game.omf")).unwrap();
        assert!(is_omf(&good));
        let mut bad = good.clone();
        bad[8] ^= 0xff; // corrupt the THEADR checksum byte
        assert!(!is_omf(&bad));
        assert!(parse(&bad).is_err());
        let mut bad = good.clone();
        bad[4] = 0x80; // non-ASCII module name
        assert!(!is_omf(&bad));
        let mut bad = good.clone();
        bad[0] = 0x81;
        assert!(!is_omf(&bad));
        assert!(!is_omf(&good[..8])); // first record incomplete
        assert!(parse(&good[..20]).is_err()); // load fails mid-way
    }

    #[test]
    fn round20_le_matches_reference() {
        // Round 20: sections/symbols/imports/entries/relocs/info
        // verified against the reference `rabin2 -I/-S/-s/-i/-e/-R`
        // on the parity20 LE fixtures (LX, LE, MZ-wrapped LX).
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();
        let sections = |f: &BinFile| {
            f.sections
                .iter()
                .map(|s| (s.name.clone(), s.paddr, s.vaddr, s.size, s.vsize, s.perm))
                .collect::<Vec<_>>()
        };
        let symbols = |f: &BinFile| {
            f.symbols
                .iter()
                .map(|s| (s.name.clone(), s.addr, s.kind, s.bind))
                .collect::<Vec<_>>()
        };
        let relocs = |f: &BinFile| {
            f.relocations
                .iter()
                .map(|r| (r.addr, r.kind, r.addend, r.symbol.clone()))
                .collect::<Vec<_>>()
        };
        let expected_sections = [
            (
                "obj.1.page.0".to_string(),
                0x1c3,
                0x1000,
                0x100,
                0x100,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.0".to_string(),
                0x447,
                0x1100,
                0x40,
                0x40,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.1".to_string(),
                0x447,
                0x1140,
                0x40,
                0x40,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.2".to_string(),
                0x48b,
                0x1180,
                0x30,
                0x30,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.3".to_string(),
                0x4bf,
                0x11b0,
                0x50,
                0x50,
                Perm::RX,
            ),
            (
                "obj.2.page.0".to_string(),
                0x3c3,
                0x2000,
                0x80,
                0x80,
                Perm::RW,
            ),
            ("obj.3".to_string(), 0, 0x3000, 0, 0x40, Perm::R),
        ];
        let expected_symbols = [
            (
                "start".to_string(),
                0x1010,
                SymbolKind::Func,
                SymbolBind::Global,
            ),
            (
                "helper".to_string(),
                0x1040,
                SymbolKind::Func,
                SymbolBind::Global,
            ),
            ("hole".to_string(), 0, SymbolKind::Func, SymbolBind::Global),
            (
                "ext1".to_string(),
                0x2008,
                SymbolKind::Func,
                SymbolBind::Global,
            ),
        ];
        let expected_relocs = [
            (0x1020, 32, Some(0x2234), None),
            (
                0x1030,
                16,
                Some(0),
                Some("KERNEL.GetProcAddress".to_string()),
            ),
            (0x1040, 32, Some(0), Some("KERNEL.7".to_string())),
            (0x1060, 16, Some(0x2050), None),
            (0x1070, 16, Some(0x2050), None),
            (0x1080, 32, Some(0x1000), None),
            (0x1090, 32, Some(0x1010), None),
            (0x10a0, 32, Some(0x1040), None),
        ];

        // LX: legal + iterated pages, resident + non-resident
        // symbols, imports, entry, all six fixup shapes.
        let f = load("parity20/game.le");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Le);
        assert_eq!(info.arch, Arch::X86);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        assert_eq!(info.entry, 0x1010);
        assert_eq!(sections(&f), expected_sections);
        assert_eq!(symbols(&f), expected_symbols);
        assert_eq!(
            f.imports
                .iter()
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>(),
            ["ExitProcess", "GetProcAddress"]
        );
        assert!(f.imports.iter().all(|i| i.addr == 0));
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].paddr, 0);
        assert_eq!(f.entries[0].vaddr, 0x1010);
        assert_eq!(f.entries[0].kind, EntryKind::Program);
        assert_eq!(relocs(&f), expected_relocs);

        // LE: big-endian u32 page entries, last-page size from
        // pageshift. Same logical content; only file offsets move
        // (12-byte page table instead of 24).
        let f = load("parity20/game2.le");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Le);
        assert_eq!(info.entry, 0x1010);
        let expected2 = [
            (
                "obj.1.page.0".to_string(),
                0x1b7,
                0x1000,
                0x100,
                0x100,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.0".to_string(),
                0x43b,
                0x1100,
                0x40,
                0x40,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.1".to_string(),
                0x43b,
                0x1140,
                0x40,
                0x40,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.2".to_string(),
                0x47f,
                0x1180,
                0x30,
                0x30,
                Perm::RX,
            ),
            (
                "obj.1.page.1.iter.3".to_string(),
                0x4b3,
                0x11b0,
                0x50,
                0x50,
                Perm::RX,
            ),
            (
                "obj.2.page.0".to_string(),
                0x3b7,
                0x2000,
                0x80,
                0x80,
                Perm::RW,
            ),
            ("obj.3".to_string(), 0, 0x3000, 0, 0x40, Perm::R),
        ];
        assert_eq!(sections(&f), expected2);
        assert_eq!(symbols(&f), expected_symbols);
        assert_eq!(relocs(&f), expected_relocs);

        // MZ-wrapped LX: header-relative tables shift by the stub,
        // file-relative tables (datapage/itermap/nrestab) are
        // absolute. Same content, section paddrs + 0x80.
        let f = load("parity20/game3.le");
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Le);
        assert_eq!(f.info.as_ref().unwrap().entry, 0x1010);
        let expected3: Vec<_> = expected_sections
            .iter()
            .map(|(n, p, v, s, vs, perm)| {
                (
                    n.clone(),
                    if *p == 0 { 0 } else { p + 0x80 },
                    *v,
                    *s,
                    *vs,
                    *perm,
                )
            })
            .collect();
        assert_eq!(sections(&f), expected3);
        assert_eq!(symbols(&f), expected_symbols);
        assert_eq!(relocs(&f), expected_relocs);

        // Negative checks: not LE, truncated header.
        assert!(!is_le(b"hello world, not a binary"));
        assert!(!is_le(b"LX"));
        let good = std::fs::read(base.join("parity20/game.le")).unwrap();
        assert!(is_le(&good));
        assert!(parse(&good[..100]).is_err());
    }

    #[test]
    fn round20_pef_unpacker() {
        // Round 20: every pidata opcode, straight from the
        // reference `unpack_pidata` in bin_pef.c.
        let mut dest = [0u8; 3];
        assert!(pef_unpack_pidata(&mut dest, &[0x03]));
        assert_eq!(dest, [0, 0, 0]);
        let mut dest = [0u8; 5];
        assert!(pef_unpack_pidata(&mut dest, &[0x00, 0x05]));
        assert_eq!(dest, [0; 5]);
        let mut dest = [0u8; 4];
        assert!(pef_unpack_pidata(&mut dest, &[0x42, 0x01, b'A', b'B']));
        assert_eq!(dest, *b"ABAB");
        let mut dest = [0u8; 3];
        assert!(pef_unpack_pidata(
            &mut dest,
            &[0x61, 0x01, 0x01, b'X', b'Y']
        ));
        assert_eq!(dest, *b"XYX");
        let mut dest = [0u8; 3];
        assert!(pef_unpack_pidata(&mut dest, &[0x81, 0x01, 0x01, b'Y']));
        assert_eq!(dest, [0, b'Y', 0]);
        // Illegal opcode, and output not exactly filled.
        let mut dest = [0u8; 1];
        assert!(!pef_unpack_pidata(&mut dest, &[0xa0]));
        let mut dest = [0u8; 4];
        assert!(!pef_unpack_pidata(&mut dest, &[0x03]));
    }

    #[test]
    fn round20_pef_reloc_decoder() {
        // Round 20: CDIS/DTIS/CODE/RPT/LABS/SECN, straight from the
        // reference `pef_decode_reloc_bytecode` in bin_pef.c. The
        // RPT repeats the CODE run once, so two section-0 relocs
        // land at 0 and 4; LABS moves the cursor to 0x10 for the
        // section-1 reloc.
        let prog: Vec<u8> = [0x6200u16, 0x6401, 0x4000, 0x9000, 0xa000, 0x0010, 0x6601]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        let relocs = pef_decode_reloc_bytecode(&prog, 0, 7, 2, 0, 0x40).unwrap();
        assert_eq!(
            relocs
                .iter()
                .map(|r| (r.offset, r.target, r.is_import))
                .collect::<Vec<_>>(),
            [(0, 0, false), (4, 0, false), (0x10, 1, false)]
        );
        // No relocs at all decodes to failure, as in the reference.
        assert!(pef_decode_reloc_bytecode(&[0x62, 0x00], 0, 1, 2, 0, 0x40).is_none());
    }

    #[test]
    fn round20_pef_matches_reference() {
        // Round 20: sections/symbols/imports/entries/relocs/info
        // verified against the reference `rabin2 -I/-S/-s/-i/-ee/-R`
        // on the parity20 PEF fixture (PowerPC "Joy!peff").
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        let data = std::fs::read(base.join("parity20/game.pef")).unwrap();
        assert!(is_pef(&data));
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pef);
        assert_eq!(info.arch, Arch::PowerPc);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Big));
        // The reference reports no program entry for PEF.
        assert_eq!(info.entry, 0);
        assert_eq!(
            f.sections
                .iter()
                .map(|s| (
                    s.name.clone(),
                    s.paddr,
                    s.vaddr,
                    s.size,
                    s.vsize,
                    s.perm,
                    s.is_data
                ))
                .collect::<Vec<_>>(),
            [
                (".code-0".to_string(), 0x98, 0, 0x40, 0x40, Perm::RX, false),
                (
                    ".data-1".to_string(),
                    0xd8,
                    0x40,
                    0x20,
                    0x20,
                    Perm::RW,
                    true
                ),
                (".pidata-2".to_string(), 0, 0x60, 0, 0x30, Perm::RW, true),
                (
                    ".loader-3".to_string(),
                    0x12a,
                    0,
                    0xbc,
                    0,
                    Perm::default(),
                    false
                ),
            ]
        );
        assert_eq!(
            f.symbols
                .iter()
                .map(|s| (s.name.clone(), s.addr, s.kind, s.bind))
                .collect::<Vec<_>>(),
            [
                (
                    "ExportFunc".to_string(),
                    0x30,
                    SymbolKind::Func,
                    SymbolBind::Global
                ),
                (
                    "ExportData".to_string(),
                    0x50,
                    SymbolKind::Object,
                    SymbolBind::Global
                ),
            ]
        );
        assert_eq!(
            f.imports
                .iter()
                .map(|i| (i.name.clone(), i.lib.clone(), i.addr))
                .collect::<Vec<_>>(),
            [
                ("MyFunc".to_string(), "CarbonLib".to_string(), 0),
                ("MyData".to_string(), "CarbonLib".to_string(), 0),
            ]
        );
        // All three pointers are initfini entries; `paddr` is the
        // section address, and baddr/hpaddr are unset (MAX).
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr, e.hpaddr, e.kind))
                .collect::<Vec<_>>(),
            [
                (0, 0x10, u64::MAX, u64::MAX, EntryKind::Main),
                (0, 0x20, u64::MAX, u64::MAX, EntryKind::Init),
                (0x40, 0x48, u64::MAX, u64::MAX, EntryKind::Fini),
            ]
        );
        assert_eq!(
            f.relocations
                .iter()
                .map(|r| (r.addr, r.kind, r.addend, r.symbol.clone()))
                .collect::<Vec<_>>(),
            [
                (0, 32, Some(0), None),
                (4, 32, Some(0), None),
                (8, 32, Some(0x40), None),
                (0xc, 32, None, Some("CarbonLib_MyFunc".to_string())),
            ]
        );

        // Negative checks: not PEF, truncated header.
        assert!(!is_pef(b"hello world, not a binary"));
        assert!(!is_pef(b"Joy!pef"));
        assert!(parse(&data[..20]).is_err());
    }

    fn wasm_fixture(name: &str) -> Vec<u8> {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        std::fs::read(base.join("parity21").join(name)).unwrap()
    }

    fn bin_sections(f: &BinFile) -> Vec<(String, u64, u64, u64, u64, Perm, bool)> {
        f.sections
            .iter()
            .map(|s| {
                (
                    s.name.clone(),
                    s.paddr,
                    s.vaddr,
                    s.size,
                    s.vsize,
                    s.perm,
                    s.is_data,
                )
            })
            .collect()
    }

    fn bin_symbols(f: &BinFile) -> Vec<(String, u64, u64, SymbolKind, SymbolBind, bool)> {
        f.symbols
            .iter()
            .map(|s| (s.name.clone(), s.addr, s.size, s.kind, s.bind, s.is_import))
            .collect()
    }

    #[test]
    fn round21_wasm_game_matches_reference() {
        // Round 21: sections/symbols/imports/exports/entry/strings
        // verified against the reference `rabin2 -I/-S/-s/-i/-E/-e/-z`
        // on the parity21 game fixture (see docs/round21/parity.md).
        let data = wasm_fixture("game.wasm");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Wasm);
        assert_eq!(info.arch, Arch::Wasm);
        assert_eq!(info.bits, 32);
        assert!(matches!(info.endian, Endian::Little));
        // Start 2 indexes the code vector directly (only two code
        // bodies), so the entry falls back to the first code body.
        assert_eq!(info.entry, 0x99);
        assert_eq!(
            bin_sections(&f),
            [
                (
                    "type".to_string(),
                    0xa,
                    0xa,
                    0x9,
                    0x9,
                    Perm::default(),
                    false
                ),
                (
                    "import".to_string(),
                    0x15,
                    0x15,
                    0x2c,
                    0x2c,
                    Perm::default(),
                    false
                ),
                (
                    "function".to_string(),
                    0x43,
                    0x43,
                    0x3,
                    0x3,
                    Perm::default(),
                    false
                ),
                (
                    "table".to_string(),
                    0x48,
                    0x48,
                    0x4,
                    0x4,
                    Perm::default(),
                    false
                ),
                (
                    "memory".to_string(),
                    0x4e,
                    0x4e,
                    0x3,
                    0x3,
                    Perm::default(),
                    true
                ),
                (
                    "global".to_string(),
                    0x53,
                    0x53,
                    0x12,
                    0x12,
                    Perm::default(),
                    false
                ),
                (
                    "export".to_string(),
                    0x67,
                    0x67,
                    0x21,
                    0x21,
                    Perm::default(),
                    false
                ),
                (
                    "start".to_string(),
                    0x8a,
                    0x8a,
                    0x1,
                    0x1,
                    Perm::default(),
                    false
                ),
                (
                    "element".to_string(),
                    0x8d,
                    0x8d,
                    0x7,
                    0x7,
                    Perm::default(),
                    false
                ),
                (
                    "code".to_string(),
                    0x96,
                    0x96,
                    0xd,
                    0xd,
                    Perm::default(),
                    false
                ),
                (
                    "data".to_string(),
                    0xa5,
                    0xa5,
                    0x1c,
                    0x1c,
                    Perm::default(),
                    true
                ),
                (
                    "datacount".to_string(),
                    0xc3,
                    0xc3,
                    0x1,
                    0x1,
                    Perm::default(),
                    false
                ),
                (
                    "tag".to_string(),
                    0xc6,
                    0xc6,
                    0x3,
                    0x3,
                    Perm::default(),
                    false
                ),
                (
                    "name".to_string(),
                    0xcb,
                    0xcb,
                    0x24,
                    0x24,
                    Perm::default(),
                    false
                ),
                (
                    "my_20_sect_21_".to_string(),
                    0xf6,
                    0xf6,
                    0x3,
                    0x3,
                    Perm::default(),
                    false
                ),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "log".to_string(),
                    0,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "tbl".to_string(),
                    0,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "mem".to_string(),
                    0,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "g0".to_string(),
                    0,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "hello_20_world".to_string(),
                    0x99,
                    3,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "main".to_string(),
                    0xa0,
                    3,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "g1".to_string(),
                    0x54,
                    4,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "global.2".to_string(),
                    0x59,
                    8,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
            ]
        );
        assert_eq!(
            f.imports
                .iter()
                .map(|i| (i.name.clone(), i.lib.clone(), i.addr))
                .collect::<Vec<_>>(),
            [
                ("log".to_string(), "env".to_string(), 0),
                ("tbl".to_string(), "env".to_string(), 0),
                ("mem".to_string(), "env".to_string(), 0),
                ("g0".to_string(), "env".to_string(), 0),
            ]
        );
        assert_eq!(
            f.exports
                .iter()
                .map(|e| (e.name.clone(), e.addr))
                .collect::<Vec<_>>(),
            [
                ("hello_20_world".to_string(), 0x99),
                ("main".to_string(), 0xa0),
                ("g1".to_string(), 0x54),
            ]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr, e.hpaddr, e.kind))
                .collect::<Vec<_>>(),
            [(0x99, 0x99, 0, u64::MAX, EntryKind::Program)]
        );
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [
                (0xab, "hello wasm".to_string()),
                (0xb6, "world-data".to_string()),
            ]
        );
        // The two function types: (i32)->i32 and ()->(). The
        // reference's type parser drops this whole section: the
        // trailing ()->() type's empty rets vector has its count on
        // the last payload byte, so `count_fits` (checked after the
        // count read) fails and the section is discarded. Our port
        // reproduces that, so the parse is `None` here; arg/ret
        // counts are unobservable in `rabin2` output anyway.
        let sections = wasm_sections(&data);
        assert!(
            wasm_parse_type_section(&data, sections.iter().find(|s| s.id == 1).unwrap(),).is_none()
        );
        // A type section whose last type has a result parses fine:
        // one ()->i32 function type and one struct type.
        let payload: &[u8] = &[0x02, 0x60, 0x00, 0x01, 0x7f, 0x5f, 0x01, 0x7f, 0x00];
        let sec = WasmSection {
            id: 1,
            size: payload.len() as u32,
            name: "type".to_string(),
            offset: 0,
            payload_data: 0,
            payload_len: payload.len() as u64,
        };
        let types = wasm_parse_type_section(payload, &sec).unwrap();
        assert_eq!(
            types
                .iter()
                .map(|t| t.as_ref().map(|f| (f.args, f.rets)))
                .collect::<Vec<_>>(),
            [Some((0, 1)), None]
        );
    }

    #[test]
    fn round21_wasm_name_section_first_subsection_only() {
        // The reference reads only the first name subsection: with
        // the module subsection first the function name is lost
        // ("fcn.0"), with the function subsection first it loads.
        let f = parse(&wasm_fixture("minimal.wasm")).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0x17);
        assert_eq!(
            bin_symbols(&f),
            [(
                "fcn.0".to_string(),
                0x17,
                1,
                SymbolKind::Func,
                SymbolBind::Unknown,
                false
            )]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.kind))
                .collect::<Vec<_>>(),
            [(0x17, 0x17, EntryKind::Program)]
        );
        let f = parse(&wasm_fixture("names2.wasm")).unwrap();
        assert_eq!(
            bin_symbols(&f),
            [(
                "only_name".to_string(),
                0x17,
                1,
                SymbolKind::Func,
                SymbolBind::Unknown,
                false
            )]
        );
    }

    #[test]
    fn round21_wasm_start_indexes_code_vector() {
        // One imported function + two defined functions, start = 1:
        // in the combined index space that is the first defined
        // function, but the reference indexes the code vector
        // directly, so the entry is the second defined function.
        // The imported field "f" is a single character, which the
        // reference's name encoder drops entirely.
        let data = wasm_fixture("startimp.wasm");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0x2b);
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "".to_string(),
                    0,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "fcn.1".to_string(),
                    0x26,
                    3,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "fcn.2".to_string(),
                    0x2b,
                    3,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    false
                ),
            ]
        );
        assert_eq!(
            f.imports
                .iter()
                .map(|i| (i.name.clone(), i.lib.clone()))
                .collect::<Vec<_>>(),
            [("".to_string(), "env".to_string())]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.kind))
                .collect::<Vec<_>>(),
            [(0x2b, 0x2b, EntryKind::Program)]
        );
    }

    #[test]
    fn round21_wasm_globals_match_reference() {
        // Globals of every value type: i32/i64/f32/f64/v128 plus the
        // reference types. f32 reports type "u32" (size 4) in the
        // reference; funcref/externref report REF/EXTREF with size 0.
        let data = wasm_fixture("globals.wasm");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0x61);
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "fcn.0".to_string(),
                    0x61,
                    1,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "gi32".to_string(),
                    0x11,
                    4,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "global.1".to_string(),
                    0x16,
                    8,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "global.2".to_string(),
                    0x1b,
                    4,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "global.3".to_string(),
                    0x23,
                    8,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "global.4".to_string(),
                    0x2f,
                    16,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "global.5".to_string(),
                    0x44,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "global.6".to_string(),
                    0x49,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
            ]
        );
        assert_eq!(
            f.exports
                .iter()
                .map(|e| (e.name.clone(), e.addr))
                .collect::<Vec<_>>(),
            [("gi32".to_string(), 0x11)]
        );
    }

    #[test]
    fn round21_wasm_no_code_section_has_imports_only() {
        // Without a code section the reference's symbol callback
        // fails after the imports: the global (even exported) never
        // appears, and there is no entry.
        let data = wasm_fixture("nocode.wasm");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0);
        assert!(f.entries.is_empty());
        assert_eq!(
            bin_symbols(&f),
            [(
                "log".to_string(),
                0,
                0,
                SymbolKind::Func,
                SymbolBind::Unknown,
                true
            )]
        );
        assert!(f.exports.is_empty());
    }

    #[test]
    fn round21_wasm_name_encoding() {
        // The reference's `_XX_` encoder, including its guard that
        // drops one-character names and the last character of an
        // all-encoded name. The bound is the last data index, as in
        // the reference's section-bounded reads.
        let bytes = b"\x0bhello world\x01x\x03   ";
        let mut cur = WasmCursor {
            data: bytes,
            pos: 0,
        };
        let bound = bytes.len() - 1;
        assert_eq!(cur.encoded_name(bound).as_deref(), Some("hello_20_world"));
        assert_eq!(cur.encoded_name(bound).as_deref(), Some(""));
        assert_eq!(cur.encoded_name(bound).as_deref(), Some("_20__20_"));
        // A leading digit is encoded; an underscore starting a
        // `_XX_` sequence is encoded, a plain one is not.
        let bytes = b"\x049a_b\x05_41_x\x04a__b";
        let mut cur = WasmCursor {
            data: bytes,
            pos: 0,
        };
        let bound = bytes.len() - 1;
        assert_eq!(cur.encoded_name(bound).as_deref(), Some("_39_a_b"));
        assert_eq!(cur.encoded_name(bound).as_deref(), Some("_5f_41_x"));
        assert_eq!(cur.encoded_name(bound).as_deref(), Some("a__b"));
    }

    #[test]
    fn round21_wasm_truncated_inputs_do_not_panic() {
        // Magic only, header only, and a cut-off import section:
        // all load with whatever parsed (the reference does the same).
        let f = parse(b"\x00asm").unwrap();
        assert_eq!(f.info.as_ref().unwrap().format, BinFormat::Wasm);
        assert!(f.sections.is_empty());
        assert!(f.entries.is_empty());
        let f = parse(b"\x00asm\x01\x00\x00\x00").unwrap();
        assert!(f.sections.is_empty());
        let data = wasm_fixture("game.wasm");
        let f = parse(&data[..21]).unwrap();
        assert_eq!(
            f.sections
                .iter()
                .map(|s| s.name.clone())
                .collect::<Vec<_>>(),
            ["type".to_string(), "import".to_string()]
        );
        assert_eq!(f.sections[1].size, 0);
        assert!(f.symbols.is_empty());
        // Not wasm at all.
        assert!(parse(b"\x00as").is_err());
        assert!(parse(b"hello world, not a binary").is_err());
    }

    fn dex_fixture(name: &str) -> Vec<u8> {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        std::fs::read(base.join("parity22").join(name)).unwrap()
    }

    fn dyldcache_fixture(name: &str) -> Vec<u8> {
        dex_fixture(name)
    }

    #[test]
    fn round22_dyldcache_game_matches_reference() {
        // Round 22: sections/segments/symbols/entry verified against
        // the reference `rabin2 -I/-S/-SS/-s/-i/-E/-e dsc://...` on
        // the parity22 game fixture (see docs/round22/parity.md).
        let data = dyldcache_fixture("game.dyldcache");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Dyldcache);
        assert_eq!(info.arch, Arch::Arm);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0x180000000);
        assert_eq!(
            bin_sections(&f),
            [(
                "lib/libTest.dylib.0.__TEXT.__text".to_string(),
                0x320,
                0x180000320,
                0x10,
                0x10,
                Perm::RX,
                false
            )]
        );
        assert_eq!(
            f.segments
                .iter()
                .map(|s| (s.name.clone(), s.paddr, s.vaddr, s.size, s.vsize, s.perm))
                .collect::<Vec<_>>(),
            [
                (
                    "lib/libTest.dylib.__TEXT".to_string(),
                    0x200,
                    0x180000200,
                    0x140,
                    0x140,
                    Perm::RX
                ),
                (
                    "lib/libTest.dylib.__LINKEDIT".to_string(),
                    0x340,
                    0x180000340,
                    0xc0,
                    0xc0,
                    Perm::R
                ),
                (
                    "cache_map.0".to_string(),
                    0,
                    0x180000000,
                    0x450,
                    0x450,
                    Perm::RX
                ),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "_test_func".to_string(),
                    0x180000320,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "_loc_func".to_string(),
                    0x180000330,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Local,
                    false
                ),
            ]
        );
        assert!(f.imports.is_empty());
        assert!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr, e.kind))
                .collect::<Vec<_>>()
                == [(0, 0x180000000, 0x180000000, EntryKind::Program)]
        );
        assert!(f.strings.is_empty());
    }

    #[test]
    fn round22_dyldcache_linkedit_adjustment() {
        // The reference's `resolve_symbols_off` for the fixture: the
        // `__LINKEDIT` segment sits at cache offset 0x340 while its
        // Mach-O header claims file offset 0x140.
        let data = dyldcache_fixture("game.dyldcache");
        let maps = vec![DyldMap {
            address: 0x180000000,
            size: 0x450,
            file_off: 0,
            init_prot: 5,
        }];
        assert_eq!(dyld_resolve_symbols_off(&data, &maps, 0x200), 0x200);
        assert_eq!(dyld_resolve_symbols_off(&data, &maps, 0x100), 0);
    }

    #[test]
    fn round22_dyldcache_truncated_inputs_do_not_panic() {
        // Magic only, bad code signature, no mappings, and no
        // sub-binaries: the reference load fails on all of these.
        assert!(parse(b"dyld_v1   arm64\0").is_err());
        let mut header_only = vec![0u8; 152];
        header_only[..16].copy_from_slice(b"dyld_v1   arm64\0");
        assert!(parse(&header_only).is_err());
        let data = dyldcache_fixture("game.dyldcache");
        // Zero the code signature offset and size: the header walk
        // finds no subcache (size 0), so the load fails.
        let mut no_codesig = data.clone();
        no_codesig[40..56].copy_from_slice(&[0u8; 16]);
        assert!(parse(&no_codesig).is_err());
        // Zero the mapping count: no mappings, load fails.
        let mut no_maps = data.clone();
        no_maps[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse(&no_maps).is_err());
        // Break the embedded Mach-O magic: no sub-binaries.
        let mut no_macho = data.clone();
        no_macho[0x200..0x204].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse(&no_macho).is_err());
        // Truncations of a valid file never panic.
        for cut in [152, 300, 600, 1000, 1103] {
            let _ = parse(&data[..cut]);
        }
        // Not a dyldcache at all.
        assert!(parse(b"hello world, not a binary").is_err());
    }

    #[test]
    fn round22_dex_game_matches_reference() {
        // Round 22: sections/symbols/imports/entry/strings verified
        // against the reference `rabin2 -I/-S/-s/-i/-e/-z` on the
        // parity22 game fixture (see docs/round22/parity.md).
        let data = dex_fixture("game.dex");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Dex);
        assert_eq!(info.arch, Arch::Dalvik);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x21f);
        assert_eq!(
            bin_sections(&f),
            [
                ("header".to_string(), 0, 0, 0x70, 0x70, Perm::R, false),
                (
                    "constpool".to_string(),
                    0x70,
                    0x70,
                    0x1af,
                    0x1af,
                    Perm::R,
                    true
                ),
                (
                    "code".to_string(),
                    0x21f,
                    0x21f,
                    0x16,
                    0x16,
                    Perm::RX,
                    false
                ),
                ("data".to_string(), 0x235, 0x235, 0x14, 0x14, Perm::R, true),
                ("file".to_string(), 0, 0, 0x249, 0x249, Perm::R, false),
            ]
        );
        assert_eq!(
            f.segments
                .iter()
                .map(|s| (s.name.clone(), s.paddr, s.size))
                .collect::<Vec<_>>(),
            [
                ("code".to_string(), 0x21f, 0x16),
                ("file".to_string(), 0, 0x249),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "Lcom/example/Game.sfield_score:I".to_string(),
                    0xfc,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "Lcom/example/Game.ifield_name:Ljava/lang/String;".to_string(),
                    0x104,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    false
                ),
                (
                    "Lcom/example/Game.method.main([Ljava/lang/String;)V".to_string(),
                    0x231,
                    4,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "Lcom/example/Game.method.onCreate(Landroid/os/Bundle;)V".to_string(),
                    0x21f,
                    2,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "Lcom/example/Game.method.update()V".to_string(),
                    0x245,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "Ljava/lang/Object.method.hashCode()I".to_string(),
                    0x124,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
            ]
        );
        assert_eq!(
            f.imports
                .iter()
                .map(|i| (i.name.clone(), i.lib.clone(), i.addr))
                .collect::<Vec<_>>(),
            [(
                "Ljava/lang/Object.method.hashCode()I".to_string(),
                String::new(),
                0x124
            )]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr, e.kind))
                .collect::<Vec<_>>(),
            [(0x21f, 0x21f, 0, EntryKind::Program)]
        );
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [
                (0x1b8, "onCreate".to_string()),
                (0x1c8, "update".to_string()),
                (0x1d0, "hashCode".to_string()),
                (0x1e7, "Game.java".to_string()),
                (0x1f6, "Hello, dex!".to_string()),
            ]
        );
    }

    #[test]
    fn round22_dex_nocode_has_no_code_or_entries() {
        // A class with an abstract method only: no code section, no
        // entries, one METH symbol at its encoded-method record.
        let data = dex_fixture("nocode.dex");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0);
        assert_eq!(
            bin_sections(&f),
            [
                ("header".to_string(), 0, 0, 0x70, 0x70, Perm::R, false),
                (
                    "constpool".to_string(),
                    0x70,
                    0x70,
                    0x54,
                    0x54,
                    Perm::R,
                    true
                ),
                ("data".to_string(), 0xc4, 0xc4, 0x47, 0x47, Perm::R, true),
                ("file".to_string(), 0, 0, 0x10b, 0x10b, Perm::R, false),
            ]
        );
        assert_eq!(
            f.segments
                .iter()
                .map(|s| (s.name.clone(), s.paddr, s.size))
                .collect::<Vec<_>>(),
            [("file".to_string(), 0, 0x10b)]
        );
        assert_eq!(
            bin_symbols(&f),
            [(
                "Lcom/example/NoCode.method.run()V".to_string(),
                0x107,
                0,
                SymbolKind::Func,
                SymbolBind::Global,
                false
            )]
        );
        assert!(f.imports.is_empty());
        assert!(f.entries.is_empty());
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [(0xf6, "NoCode.java".to_string())]
        );
    }

    #[test]
    fn round22_dex_minimal_has_no_symbols() {
        let data = dex_fixture("minimal.dex");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0);
        assert_eq!(
            bin_sections(&f),
            [
                ("header".to_string(), 0, 0, 0x70, 0x70, Perm::R, false),
                ("constpool".to_string(), 0x70, 0x70, 0xc, 0xc, Perm::R, true),
                ("data".to_string(), 0x7c, 0x7c, 0x20, 0x20, Perm::R, true),
                ("file".to_string(), 0, 0, 0x9c, 0x9c, Perm::R, false),
            ]
        );
        assert!(f.symbols.is_empty());
        assert!(f.imports.is_empty());
        assert!(f.entries.is_empty());
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [(0x8f, "Hello, dex!".to_string())]
        );
    }

    #[test]
    fn round22_dex_truncated_inputs_do_not_panic() {
        // Magic only, header only, bad endian, bad header size, and
        // a string table outside the file: the reference load fails
        // on all of these, so parsing errors instead of panicking.
        assert!(parse(b"dex\n").is_err());
        assert!(parse(b"dex\n035\0").is_err());
        let mut header_only = vec![0u8; 112];
        header_only[..8].copy_from_slice(b"dex\n035\0");
        assert!(parse(&header_only).is_err());
        // Bad endian tag.
        let mut bad_endian = dex_fixture("game.dex");
        bad_endian[40..44].copy_from_slice(&0x78563412u32.to_le_bytes());
        assert!(parse(&bad_endian).is_err());
        // String table outside the file.
        let mut bad_strings = dex_fixture("game.dex");
        bad_strings[60..64].copy_from_slice(&0xffffu32.to_le_bytes());
        assert!(parse(&bad_strings).is_err());
        // Truncations of a valid file never panic: they either load
        // with clamped tables or fail cleanly.
        let data = dex_fixture("game.dex");
        for cut in [112, 200, 300, 400, 500, 584] {
            let _ = parse(&data[..cut]);
        }
        // Not dex at all.
        assert!(parse(b"hello world, not a binary").is_err());
    }

    fn java_fixture(name: &str) -> Vec<u8> {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        std::fs::read(base.join("parity25").join(name)).unwrap()
    }

    #[test]
    fn round25_java_game_matches_reference() {
        // Round 25: sections/symbols/imports/entries/strings verified
        // against the reference `rabin2 -I/-S/-s/-i/-E/-e/-z` on the
        // parity25 game fixture (see docs/round25/parity.md).
        let data = java_fixture("game.class");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Java);
        assert_eq!(info.arch, Arch::Java);
        assert_eq!(info.bits, 32);
        assert_eq!(info.entry, 0x233);
        assert_eq!(
            bin_sections(&f),
            [
                (
                    "constant_pool".to_string(),
                    0x1f5,
                    0x1f5,
                    0x1e7,
                    0,
                    Perm::R,
                    true
                ),
                ("fields".to_string(), 0x1f9, 0x1f9, 0x22, 0, Perm::R, false),
                (
                    "attrs.score".to_string(),
                    0x203,
                    0x203,
                    0x10,
                    0,
                    Perm::R,
                    false
                ),
                (
                    "attrs.name".to_string(),
                    0x20b,
                    0x20b,
                    0x10,
                    0,
                    Perm::R,
                    false
                ),
                (
                    "attrs.count".to_string(),
                    0x213,
                    0x213,
                    0x18,
                    0,
                    Perm::R,
                    false
                ),
                (
                    "methods".to_string(),
                    0x21b,
                    0x21b,
                    0x8a,
                    0,
                    Perm::RX,
                    false
                ),
                (
                    "attrs.<init>".to_string(),
                    0x225,
                    0x225,
                    0x27,
                    0,
                    Perm::RX,
                    false
                ),
                (
                    "attrs.main".to_string(),
                    0x244,
                    0x244,
                    0x2b,
                    0,
                    Perm::RX,
                    false
                ),
                (
                    "attrs.update".to_string(),
                    0x267,
                    0x267,
                    0x2f,
                    0,
                    Perm::RX,
                    false
                ),
                (
                    "attrs.getScore".to_string(),
                    0x28e,
                    0x28e,
                    0x27,
                    0,
                    Perm::RX,
                    false
                ),
                (
                    "interfaces".to_string(),
                    0x1f5,
                    0x1f5,
                    0x4,
                    0,
                    Perm::R,
                    false
                ),
                (
                    "attributes".to_string(),
                    0x2a5,
                    0x2a5,
                    0xa,
                    0,
                    Perm::R,
                    false
                ),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "<init>".to_string(),
                    0x233,
                    5,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_<init>".to_string(),
                    0x21d,
                    31,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "main".to_string(),
                    0x252,
                    9,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_main".to_string(),
                    0x23c,
                    35,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "update".to_string(),
                    0x275,
                    13,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_update".to_string(),
                    0x25f,
                    39,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "getScore".to_string(),
                    0x29c,
                    5,
                    SymbolKind::Func,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_getScore".to_string(),
                    0x286,
                    31,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "score".to_string(),
                    0x1fb,
                    8,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_score".to_string(),
                    0x1fb,
                    8,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "name".to_string(),
                    0x203,
                    8,
                    SymbolKind::Object,
                    SymbolBind::Local,
                    false
                ),
                (
                    "meta_name".to_string(),
                    0x203,
                    8,
                    SymbolKind::Unknown,
                    SymbolBind::Local,
                    false
                ),
                (
                    "count".to_string(),
                    0x20b,
                    16,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "meta_count".to_string(),
                    0x20b,
                    16,
                    SymbolKind::Unknown,
                    SymbolBind::Global,
                    false
                ),
                (
                    "score".to_string(),
                    14,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "name".to_string(),
                    18,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "count".to_string(),
                    22,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "out".to_string(),
                    26,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "<init>".to_string(),
                    30,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "<init>".to_string(),
                    32,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "main".to_string(),
                    36,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "update".to_string(),
                    39,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "println".to_string(),
                    43,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
                (
                    "run".to_string(),
                    46,
                    0,
                    SymbolKind::Func,
                    SymbolBind::Unknown,
                    true
                ),
            ]
        );
        assert_eq!(
            f.imports
                .iter()
                .map(|i| (i.name.clone(), i.lib.clone(), i.addr))
                .collect::<Vec<_>>(),
            [
                ("Game.score".to_string(), String::new(), 0),
                ("Game.name".to_string(), String::new(), 0),
                ("Game.count".to_string(), String::new(), 0),
                ("java/lang/System.out".to_string(), String::new(), 0),
                ("java/lang/Object.<init>".to_string(), String::new(), 0),
                ("Game.<init>".to_string(), String::new(), 0),
                ("Game.main".to_string(), String::new(), 0),
                ("Game.update".to_string(), String::new(), 0),
                ("java/io/PrintStream.println".to_string(), String::new(), 0),
                ("java/lang/Runnable.run".to_string(), String::new(), 0),
            ]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.hpaddr, e.baddr, e.kind))
                .collect::<Vec<_>>(),
            [
                (0x233, 0x233, 0x21d, 0, EntryKind::Program),
                (0x252, 0x252, 0x23c, 0, EntryKind::Program),
            ]
        );
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [
                (0x0a, "Game".to_string()),
                (0x14, "java/lang/Object".to_string()),
                (0x2a, "java/lang/Runnable".to_string()),
                (0x42, "java/lang/System".to_string()),
                (0x58, "java/io/PrintStream".to_string()),
                (0x71, "score".to_string()),
                (0x79, "I".to_string()),
                (0x87, "name".to_string()),
                (0x8e, "Ljava/lang/String;".to_string()),
                (0xad, "count".to_string()),
                (0xb5, "J".to_string()),
                (0xc3, "out".to_string()),
                (0xc9, "Ljava/io/PrintStream;".to_string()),
                (0xeb, "<init>".to_string()),
                (0xf4, "()V".to_string()),
                (0x10e, "main".to_string()),
                (0x115, "([Ljava/lang/String;)V".to_string()),
                (0x138, "update".to_string()),
                (0x14b, "println".to_string()),
                (0x155, "(Ljava/lang/String;)V".to_string()),
                (0x177, "run".to_string()),
                (0x187, "hello".to_string()),
                (0x1ae, "ConstantValue".to_string()),
                (0x1be, "Code".to_string()),
                (0x1c5, "getScore".to_string()),
                (0x1d0, "()I".to_string()),
                (0x1d6, "SourceFile".to_string()),
                (0x1e3, "Game.java".to_string()),
            ]
        );
    }

    #[test]
    fn round25_java_minimal_has_no_members() {
        let data = java_fixture("minimal.class");
        let f = parse(&data).unwrap();
        assert_eq!(f.info.as_ref().unwrap().entry, 0);
        assert_eq!(
            bin_sections(&f),
            [
                (
                    "constant_pool".to_string(),
                    0x4b,
                    0x4b,
                    0x3d,
                    0,
                    Perm::R,
                    true
                ),
                ("attributes".to_string(), 0x51, 0x51, 0xa, 0, Perm::R, false),
            ]
        );
        assert!(f.symbols.is_empty());
        assert!(f.imports.is_empty());
        assert!(f.entries.is_empty());
        assert_eq!(
            f.strings
                .iter()
                .map(|s| (s.addr, s.value.clone()))
                .collect::<Vec<_>>(),
            [
                (0x0a, "Empty".to_string()),
                (0x15, "java/lang/Object".to_string()),
                (0x2b, "SourceFile".to_string()),
                (0x38, "Empty.java".to_string()),
            ]
        );
    }

    #[test]
    fn round25_java_noattr_loads_without_attributes_section() {
        // The class-attributes region has two bytes left (the count
        // itself): the reference loads the file but emits no
        // attributes section (see from_java).
        let data = java_fixture("noattr.class");
        let f = parse(&data).unwrap();
        assert_eq!(
            bin_sections(&f),
            [(
                "constant_pool".to_string(),
                0x4b,
                0x4b,
                0x3d,
                0,
                Perm::R,
                true
            ),]
        );
        assert!(f.entries.is_empty());
    }

    #[test]
    fn round25_java_truncated_inputs_do_not_panic() {
        // Magic only, a constant pool cut mid-entry, and a bad major
        // version: the reference load fails on all of these.
        assert!(parse(b"\xca\xfe\xba\xbe").is_err());
        let data = java_fixture("truncated.class");
        assert!(parse(&data).is_err());
        let mut bad_major = java_fixture("game.class");
        bad_major[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse(&bad_major).is_err());
        // Truncations of a valid file never panic.
        let data = java_fixture("game.class");
        for cut in [10, 40, 100, 300, 500, 600, 686] {
            let _ = parse(&data[..cut]);
        }
        // Not java at all.
        assert!(parse(b"hello world, not a binary").is_err());
    }

    fn kc_fixture(name: &str) -> Vec<u8> {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
        std::fs::read(base.join("parity23").join(name)).unwrap()
    }

    #[test]
    fn round23_kernelcache_fileset_matches_reference() {
        // Round 23: sections/symbols/entry verified against the
        // reference `rabin2 -I/-S/-s/-e` on the parity23 fileset
        // fixture (see docs/round23/parity.md). The reference
        // reports no entry: pa2va_exec (0x2ffffe000) is above the
        // unixthread entry (0x100000000), so its entries callback
        // returns an empty list.
        let data = kc_fixture("kc_fileset.bin");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::XnuKernelcache);
        assert_eq!(info.arch, Arch::Arm64);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0);
        assert_eq!(
            bin_sections(&f),
            [
                (
                    "0.__TEXT.__text".to_string(),
                    0x800,
                    0x100000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
                (
                    "1.__PRELINK_INFO.__info".to_string(),
                    0x1000,
                    0x200000000,
                    0x55,
                    0x55,
                    Perm::RX,
                    false
                ),
                (
                    "2.__PRELINK_TEXT.__text".to_string(),
                    0x2000,
                    0x300000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
                (
                    "3.__PRELINK_DATA.__data".to_string(),
                    0x3000,
                    0x400000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "_start".to_string(),
                    0x100000000,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "_kernel_sym".to_string(),
                    0x300000000,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
            ]
        );
        assert!(f.imports.is_empty());
        assert!(f.entries.is_empty());
    }

    #[test]
    fn round23_kernelcache_prelink_matches_reference() {
        // Round 23: the prelink-style fixture (MH_EXECUTE, MH_PIE,
        // negative __TEXT vmaddr, unixthread PC in the kernel
        // range). The entry IS reported (pa2va_exec 0x2ffffe000 is
        // below it), and every section vaddr undecorates onto the
        // kernel base 0xffffffff00000000, as the reference prints.
        let data = kc_fixture("kc_prelink.bin");
        let f = parse(&data).unwrap();
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::XnuKernelcache);
        assert_eq!(info.arch, Arch::Arm64);
        assert_eq!(info.bits, 64);
        assert_eq!(info.entry, 0xfffffff007000000);
        assert_eq!(
            bin_sections(&f),
            [
                (
                    "0.__TEXT.__text".to_string(),
                    0x800,
                    0xffffffff00000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
                (
                    "1.__PRELINK_INFO.__info".to_string(),
                    0x1000,
                    0xffffffff00000000,
                    0x55,
                    0x55,
                    Perm::RX,
                    false
                ),
                (
                    "2.__PRELINK_TEXT.__text".to_string(),
                    0x2000,
                    0xffffffff00000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
                (
                    "3.__PRELINK_DATA.__data".to_string(),
                    0x3000,
                    0xffffffff00000000,
                    0x8,
                    0x8,
                    Perm::RX,
                    false
                ),
            ]
        );
        assert_eq!(
            bin_symbols(&f),
            [
                (
                    "_start".to_string(),
                    0xfffffff007000000,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
                (
                    "_kernel_sym".to_string(),
                    0x300000000,
                    0,
                    SymbolKind::Object,
                    SymbolBind::Global,
                    false
                ),
            ]
        );
        assert_eq!(
            f.entries
                .iter()
                .map(|e| (e.paddr, e.vaddr, e.baddr, e.kind))
                .collect::<Vec<_>>(),
            [(
                0xffffffed07002000,
                0xfffffff007000000,
                u64::MAX,
                EntryKind::Program
            )]
        );
    }

    #[test]
    fn round23_kernelcache_detection_and_truncation() {
        // The check is the reference's `is_kernelcache_buffer`:
        // MH_FILESET claims the file, and so does MH_PIE with a
        // unixthread, a negative-vaddr segment and the prelink
        // sections — but a plain MH_EXECUTE Mach-O (positive
        // vaddrs, no prelink sections) is not a kernelcache.
        let fileset = kc_fixture("kc_fileset.bin");
        assert!(is_kernelcache(&fileset));
        let prelink = kc_fixture("kc_prelink.bin");
        assert!(is_kernelcache(&prelink));
        let mut plain = fileset.clone();
        plain[12..16].copy_from_slice(&0x2u32.to_le_bytes());
        assert!(!is_kernelcache(&plain));
        // A fileset file without the prelink sections passes the
        // check but fails the load, exactly like the reference
        // ("Cannot open file"): no other plugin claims it either.
        let noprelink = kc_fixture("kc_noprelink.bin");
        assert!(is_kernelcache(&noprelink));
        assert!(parse(&noprelink).is_err());
        // Truncations of a valid file never panic.
        for cut in [32, 100, 500, 1000, 5000, 16000] {
            let _ = parse(&fileset[..cut]);
            let _ = parse(&prelink[..cut]);
        }
        assert!(parse(b"hello world, not a binary").is_err());
    }

    #[test]
    fn round60_mdt_pdb_symbols() {
        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/parity60");
        let load = |rel: &str| parse(&std::fs::read(base.join(rel)).unwrap()).unwrap();
        let load_named =
            |rel: &str| parse_light_named(&std::fs::read(base.join(rel)).unwrap(), rel).unwrap();

        // MDT: ELF32/ARM header, two PT_LOAD parts with p_filesz 0.
        // The format is source-verified (the installed reference
        // does not register the mdt plugin); part names come from
        // the filename, so parse with the name.
        let f = load_named("game.mdt");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Mdt);
        assert_eq!((info.arch, info.bits), (Arch::Arm, 32));
        assert_eq!(info.entry, 0x1100);
        let secs: Vec<_> = f
            .sections
            .iter()
            .map(|s| (s.name.as_str(), s.paddr, s.size, s.vaddr, s.vsize))
            .collect();
        assert_eq!(
            secs,
            [
                ("game.b00", 0x1000, 0, 0x1000, 0x1000),
                ("game.b01", 0x2000, 0, 0x2000, 0x2000),
            ]
        );
        assert!(f.sections.iter().all(|s| s.is_segment));
        // The single entry is init, e_entry mapped through the
        // containing PT_LOAD; no program entry is synthesized.
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].kind, EntryKind::Init);
        assert_eq!((f.entries[0].paddr, f.entries[0].vaddr), (0x100, 0x1100));
        assert!(f.symbols.is_empty());
        // Without a filename the parts are named firmware.bNN.
        let raw = std::fs::read(base.join("game.mdt")).unwrap();
        let f = parse(&raw).unwrap();
        assert_eq!(f.sections[0].name, "firmware.b00");
        // No layout flag: not an MDT (falls through to plain ELF).
        let mut bad = raw.clone();
        bad[52 + 24..52 + 28].copy_from_slice(&5u32.to_le_bytes());
        assert_ne!(
            parse(&bad).ok().and_then(|b| b.format()),
            Some(BinFormat::Mdt)
        );

        // PDB: MSF7 with GSYM globals; the reference's own parser
        // output (print_gvars) is the expected symbol list — live
        // `rabin2 -s` shows none due to the upstream
        // SStreamParseFunc layout bug in bin_pdb.c.
        let f = load("game.pdb");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Pdb);
        assert_eq!((info.arch, info.bits), (Arch::X86, 64));
        assert!(f.sections.is_empty() && f.entries.is_empty());
        let syms: Vec<_> = f
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.addr, s.kind, s.bind))
            .collect();
        assert_eq!(
            syms,
            [
                ("TestFunc", 0x1100, SymbolKind::Func, SymbolBind::Global),
                ("gVar", 0x1200, SymbolKind::Object, SymbolBind::Global),
            ]
        );
        // OMAP fixture: addresses remapped, mangled name demangled.
        let f = load("game_omap.pdb");
        let syms: Vec<_> = f
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.addr, s.kind))
            .collect();
        assert_eq!(
            syms,
            [
                ("TestFunc", 0x2100, SymbolKind::Func),
                ("gVar", 0x2200, SymbolKind::Object),
                ("void __cdecl TestFunc(void)", 0x2400, SymbolKind::Func),
            ]
        );
        // A bare signature is not a PDB.
        assert_ne!(
            parse(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0")
                .ok()
                .and_then(|b| b.format()),
            Some(BinFormat::Pdb)
        );

        // Symbols file: arm64 cputype, one __TEXT segment/section
        // (the section is renamed __TEXT_1 by the duplicate-name
        // filter, like the reference), two symbols.
        let f = load("game.symbols");
        let info = f.info.as_ref().unwrap();
        assert_eq!(info.format, BinFormat::Symbols);
        assert_eq!((info.arch, info.bits), (Arch::Arm, 64));
        assert_eq!(f.segments.len(), 1);
        assert_eq!(f.segments[0].name, "__TEXT");
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "__TEXT_1");
        assert_eq!((f.sections[0].paddr, f.sections[0].vaddr), (0x2000, 0x2000));
        assert!(f.entries.is_empty());
        let syms: Vec<_> = f
            .symbols
            .iter()
            .map(|s| (s.name.as_str(), s.addr, s.size, s.kind, s.bind))
            .collect();
        assert_eq!(
            syms,
            [
                ("_myFunc", 0x1100, 64, SymbolKind::Func, SymbolBind::Unknown),
                ("helper", 0x1200, 32, SymbolKind::Func, SymbolBind::Unknown),
            ]
        );
        // Magic alone is not a symbols file.
        assert_ne!(
            parse(b"\x02\xff\x01\xff").ok().and_then(|b| b.format()),
            Some(BinFormat::Symbols)
        );
    }
}

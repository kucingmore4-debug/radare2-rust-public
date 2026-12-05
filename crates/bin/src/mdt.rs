//! Qualcomm MDT firmware parsing (the `mdt` bin plugin).
//!
//! Faithful port of `libr/bin/p/bin_mdt.c` and
//! `libr/bin/format/mdt/mdt.{c,h}`: the header is an ELF whose first
//! program header carries the layout flag in its `p_flags` (bits
//! 24..=26 == 7); each program header is a part named
//! `<base>.bNN` (base = header filename minus `.mdt`, or
//! `"firmware"` with no filename). One section per part
//! (`paddr`/`vaddr`/`size`/`vsize` from the phdr, perm
//! `p_flags & 7`, `is_segment`), and a single entry: the header
//! `e_entry` mapped through the containing PT_LOAD (paddr relative
//! to the segment, vaddr rebased, type init), or the raw `e_entry`
//! as a program entry when no PT_LOAD contains it.
//!
//! The installed reference build does not register the MDT plugin
//! (`rabin2 -L` lists no `mdt`; `r_bin_plugin_mdt` is absent from
//! the installed `libr_bin.so`), so this is source-verified against
//! `bin_mdt.c` rather than live-compared, like `bin_ftab` in
//! round 19.
//!
//! Known gap (same scoping as the dyldcache gaps): the reference
//! reads the part *contents* from sidecar `<base>.bNN` files on
//! disk — symbols and relocs come from the nested ELF in each
//! sidecar, and the `headers` text dumps the MBN auth header. This
//! crate's parser is pure `&[u8]` (no filesystem reads in
//! `crates/bin`, except tests), so sidecar symbols, relocs and
//! header text are not carried; sections, entries and info come
//! from the header ELF alone.

use std::panic::catch_unwind;

use goblin::elf::Elf;

use crate::parse::BinFile;
use crate::types::{Arch, BinFormat, BinInfo, Entry, EntryKind, Section};
use r2io::Perm;
use r2util::Endian;

/// Qualcomm MDT type mask / layout value: bits 24..=26 of `p_flags`.
const MDT_TYPE_MASK: u32 = 7 << 24;

/// `p_flags` permission bits (ELF `PF_X`/`PF_W`/`PF_R`) to [`Perm`].
fn mdt_perm(flags: u32) -> Perm {
    let mut p = Perm(0);
    if flags & 4 != 0 {
        p.0 |= Perm::R.0;
    }
    if flags & 2 != 0 {
        p.0 |= Perm::W.0;
    }
    if flags & 1 != 0 {
        p.0 |= Perm::X.0;
    }
    p
}

/// The reference `r_bin_mdt_check_buffer`: ELF magic, size over
/// 0x34, and the u32 at 0x4c (the first phdr's `p_flags`, assuming
/// `e_phoff` is 0x34) read with the `EI_DATA` endianness whose
/// type bits are the layout value.
pub fn mdt_check(data: &[u8]) -> bool {
    if data.len() <= 0x34 || &data[0..4] != b"\x7fELF" {
        return false;
    }
    // The reference reads the 4 flag bytes at 0x4c and returns
    // false when the read is short; files between 0x35 and 0x4f
    // bytes are not MDT.
    let Some(bytes) = data.get(0x4c..0x50) else {
        return false;
    };
    let flags = match data[5] {
        2 => u32::from_be_bytes(bytes.try_into().unwrap()),
        _ => u32::from_le_bytes(bytes.try_into().unwrap()),
    };
    flags & MDT_TYPE_MASK == MDT_TYPE_MASK
}

/// Base name for the `<base>.bNN` part names: the header filename
/// minus a trailing `.mdt`, basename only; `"firmware"` with no
/// filename, like the reference `load_segment_part`.
fn part_base_name(filename: Option<&str>) -> String {
    let Some(file) = filename else {
        return "firmware".to_string();
    };
    let base = file.rsplit('/').next().unwrap_or(file);
    base.strip_suffix(".mdt").unwrap_or(base).to_string()
}

pub fn parse_mdt(data: &[u8], filename: Option<&str>) -> Option<BinFile> {
    if !mdt_check(data) {
        return None;
    }
    let elf = catch_unwind(|| Elf::parse(data)).ok()?.ok()?;
    let base = part_base_name(filename);
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Mdt,
            arch: Arch::from_elf_machine(elf.header.e_machine),
            bits: if elf.is_64 { 64 } else { 32 },
            endian: if elf.little_endian {
                Endian::Little
            } else {
                Endian::Big
            },
            entry: elf.header.e_entry,
            is_lib: false,
            thumb: false,
            machine: elf.header.e_machine as u32,
            name: None,
        }),
        ..Default::default()
    };

    // One section per part, in phdr order (the reference loads a
    // part per phdr, skipping only parts whose sidecar file is
    // missing — unknowable without filesystem access, so every
    // phdr yields a part here).
    for (i, ph) in elf.program_headers.iter().enumerate() {
        out.sections.push(Section {
            name: format!("{base}.b{i:02}"),
            vaddr: ph.p_vaddr,
            paddr: ph.p_paddr,
            size: ph.p_filesz,
            vsize: ph.p_memsz,
            perm: mdt_perm(ph.p_flags),
            flags: ph.p_flags as u64,
            is_segment: true,
            is_data: false,
        });
    }

    // The single entry: the header e_entry mapped through the
    // containing PT_LOAD, like the reference `entries`.
    let e_entry = elf.header.e_entry;
    let mut entry = Entry {
        paddr: e_entry,
        vaddr: e_entry,
        hpaddr: 0,
        hvaddr: None,
        baddr: 0,
        kind: EntryKind::Program,
    };
    for ph in elf.program_headers.iter() {
        if ph.p_type != 1 {
            continue;
        }
        if e_entry >= ph.p_paddr && e_entry < ph.p_paddr.saturating_add(ph.p_memsz) {
            let rel = e_entry - ph.p_paddr;
            entry.paddr = rel;
            entry.vaddr = ph.p_vaddr.saturating_add(rel);
            entry.kind = EntryKind::Init;
            break;
        }
    }
    out.entries.push(entry);
    Some(out)
}

use r2io::Perm;
use r2util::Endian;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe32Plus,
    MachO32,
    MachO64,
    FatMachO,
    Coff,
    Te,
    Nes,
    Bios,
    Wad,
    Mz,
    Ne,
    Bflt,
    Pyc,
    PsxExe,
    Z64,
    Sms,
    Sfc,
    Dol,
    Uf2,
    Hunk,
    Zimg,
    Off,
    Smd,
    Msx,
    Nro,
    Bf,
    Tic,
    Mbn,
    Dmp64,
    P9,
    Ningba,
    Nin3ds,
    Ninds,
    Art,
    Menuet,
    Cgc,
    Bootimg,
    Avr,
    Nso,
    Ningb,
    Pdp11,
    Xcoff64,
    S390,
    Pebble,
    Mclf,
    Gns1,
    Ftab,
    Rel,
    Omf,
    Le,
    Pef,
    Wasm,
    Dex,
    Java,
    Dyldcache,
    XnuKernelcache,
    Prg,
    Prj,
    Dis,
    Pcap,
    Som,
    Vsf,
    Lua,
    Xbe,
    Qnx,
    Fs,
    Io,
    Null,
    Mdmp,
    Xtac,
    Mdt,
    Pdb,
    Symbols,
}

impl BinFormat {
    pub fn name(&self) -> &'static str {
        match self {
            BinFormat::Elf32 => "elf32",
            BinFormat::Elf64 => "elf64",
            BinFormat::Pe32 => "pe32",
            BinFormat::Pe32Plus => "pe32+",
            BinFormat::MachO32 => "macho32",
            BinFormat::MachO64 => "macho64",
            BinFormat::FatMachO => "fat-macho",
            BinFormat::Coff => "coff",
            BinFormat::Te => "te",
            BinFormat::Nes => "nes",
            BinFormat::Bios => "bios",
            BinFormat::Wad => "wad",
            BinFormat::Mz => "mz",
            BinFormat::Ne => "ne",
            BinFormat::Bflt => "bflt",
            BinFormat::Pyc => "pyc",
            BinFormat::PsxExe => "psxexe",
            BinFormat::Z64 => "z64",
            BinFormat::Sms => "sms",
            BinFormat::Sfc => "sfc",
            BinFormat::Dol => "dol",
            BinFormat::Uf2 => "uf2",
            BinFormat::Hunk => "hunk",
            BinFormat::Zimg => "zimg",
            BinFormat::Off => "off",
            BinFormat::Smd => "smd",
            BinFormat::Msx => "msx",
            BinFormat::Nro => "nro",
            BinFormat::Bf => "bf",
            BinFormat::Tic => "tic",
            BinFormat::Mbn => "mbn",
            BinFormat::Dmp64 => "dmp64",
            BinFormat::P9 => "p9",
            BinFormat::Ningba => "ningba",
            BinFormat::Nin3ds => "nin3ds",
            BinFormat::Ninds => "ninds",
            BinFormat::Art => "art",
            BinFormat::Menuet => "menuet",
            BinFormat::Cgc => "cgc",
            BinFormat::Bootimg => "bootimg",
            BinFormat::Avr => "avr",
            BinFormat::Nso => "nso",
            BinFormat::Ningb => "ningb",
            BinFormat::Pdp11 => "pdp11",
            BinFormat::Xcoff64 => "xcoff64",
            BinFormat::S390 => "s390",
            BinFormat::Pebble => "pebble",
            BinFormat::Mclf => "mclf",
            BinFormat::Gns1 => "gns1",
            BinFormat::Ftab => "ftab",
            BinFormat::Rel => "rel",
            BinFormat::Omf => "omf",
            BinFormat::Le => "le",
            BinFormat::Pef => "pef",
            BinFormat::Wasm => "wasm",
            BinFormat::Dex => "dex",
            BinFormat::Java => "java",
            BinFormat::Dyldcache => "dyldcache",
            BinFormat::XnuKernelcache => "kernelcache",
            BinFormat::Prg => "prg",
            BinFormat::Prj => "prj",
            BinFormat::Dis => "dis",
            BinFormat::Pcap => "pcap",
            BinFormat::Som => "som",
            BinFormat::Vsf => "vsf",
            BinFormat::Lua => "lua",
            BinFormat::Xbe => "xbe",
            BinFormat::Qnx => "qnx",
            BinFormat::Fs => "fs",
            BinFormat::Io => "io",
            BinFormat::Null => "null",
            BinFormat::Mdmp => "mdmp",
            BinFormat::Xtac => "xtac",
            BinFormat::Mdt => "mdt",
            BinFormat::Pdb => "pdb",
            BinFormat::Symbols => "symbols",
        }
    }

    pub fn bits(&self) -> u32 {
        match self {
            BinFormat::Nes => 8,
            BinFormat::Sms => 8,
            BinFormat::Msx => 8,
            BinFormat::Avr => 8,
            BinFormat::Prg => 8,
            BinFormat::Dis => 32,
            BinFormat::Som => 32,
            BinFormat::Vsf => 8,
            BinFormat::Lua => 32,
            BinFormat::Xbe => 32,
            BinFormat::Fs => 32,
            BinFormat::Bios => 16,
            BinFormat::Sfc => 16,
            BinFormat::Tic => 16,
            BinFormat::Mbn => 16,
            BinFormat::Mz | BinFormat::Ne => 16,
            BinFormat::Art => 16,
            BinFormat::Bootimg => 16,
            BinFormat::Ningb | BinFormat::Pdp11 => 16,
            BinFormat::Xcoff64 => 64,
            BinFormat::S390 => 32,
            BinFormat::Pebble => 16,
            BinFormat::Mclf => 32,
            BinFormat::Gns1 => 16,
            BinFormat::Ftab => 16,
            BinFormat::Rel => 32,
            BinFormat::Omf => 16,
            BinFormat::Le => 32,
            BinFormat::Pef => 32,
            BinFormat::Wasm => 32,
            BinFormat::Dex => 32,
            BinFormat::Java => 32,
            BinFormat::Ningba
            | BinFormat::Nin3ds
            | BinFormat::Ninds
            | BinFormat::Menuet
            | BinFormat::Cgc => 32,
            BinFormat::Elf32
            | BinFormat::Pe32
            | BinFormat::MachO32
            | BinFormat::Coff
            | BinFormat::Te
            | BinFormat::Wad
            | BinFormat::Bflt
            | BinFormat::Pyc
            | BinFormat::PsxExe
            | BinFormat::Dol
            | BinFormat::Uf2
            | BinFormat::Hunk
            | BinFormat::Zimg
            | BinFormat::Smd
            | BinFormat::Bf => 32,
            _ => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    Arm64,
    Mips,
    Mips64,
    RiscV32,
    RiscV64,
    PowerPc,
    PowerPc64,
    Sparc,
    Alpha,
    M68k,
    M6502,
    Sh,
    Pyc,
    Z80,
    Snes,
    S390,
    Bf,
    Avr,
    Gb,
    Pdp11,
    Arc,
    Wasm,
    Dalvik,
    Java,
    Dis,
    Hppa,
    Lua,
    Any,
    Unknown(u32),
}

impl Arch {
    pub fn name(&self) -> String {
        match self {
            Arch::X86 => "x86".into(),
            Arch::X86_64 => "x86_64".into(),
            Arch::Arm => "arm".into(),
            Arch::Arm64 => "arm64".into(),
            Arch::Mips => "mips".into(),
            Arch::Mips64 => "mips64".into(),
            Arch::RiscV32 => "riscv32".into(),
            Arch::RiscV64 => "riscv64".into(),
            Arch::PowerPc => "ppc".into(),
            Arch::PowerPc64 => "ppc64".into(),
            Arch::Sparc => "sparc".into(),
            Arch::Alpha => "alpha".into(),
            Arch::M68k => "m68k".into(),
            Arch::M6502 => "6502".into(),
            Arch::Sh => "sh".into(),
            Arch::Pyc => "pyc".into(),
            Arch::Z80 => "z80".into(),
            Arch::Snes => "snes".into(),
            Arch::S390 => "s390".into(),
            Arch::Bf => "bf".into(),
            Arch::Avr => "avr".into(),
            Arch::Gb => "gb".into(),
            Arch::Pdp11 => "pdp11".into(),
            Arch::Arc => "arc".into(),
            Arch::Wasm => "wasm".into(),
            Arch::Dalvik => "dalvik".into(),
            Arch::Java => "java".into(),
            Arch::Dis => "dis".into(),
            Arch::Hppa => "hppa".into(),
            Arch::Lua => "lua".into(),
            Arch::Any => "any".into(),
            Arch::Unknown(v) => format!("unknown({v:#x})"),
        }
    }

    pub fn from_elf_machine(machine: u16) -> Self {
        match machine {
            3 => Arch::X86,
            62 => Arch::X86_64,
            40 => Arch::Arm,
            183 => Arch::Arm64,
            8 => Arch::Mips,
            243 => Arch::RiscV32,
            20 => Arch::PowerPc,
            21 => Arch::PowerPc64,
            // EM_SPARC is 18 (32-bit); 43 is EM_SPARCV9, which the
            // reference also reports as arch "sparc" (with 64 bits
            // from the ELF class). Round 15: 18 was missing, so a
            // SPARC ELF32 fell through to Unknown and reported
            // arch "x86".
            18 | 43 => Arch::Sparc,
            v => Arch::Unknown(v as u32),
        }
    }

    pub fn from_pe_machine(machine: u16) -> Self {
        match machine {
            0x14c => Arch::X86,
            0x8664 => Arch::X86_64,
            0x1c0 => Arch::Arm,
            0xaa64 => Arch::Arm64,
            0x166 => Arch::Mips,
            0x1f0 => Arch::PowerPc,
            0x5032 => Arch::RiscV32,
            0x5064 => Arch::RiscV64,
            v => Arch::Unknown(v as u32),
        }
    }

    pub fn from_macho_cputype(cputype: u32) -> Self {
        match cputype {
            7 => Arch::X86,
            0x01000007 => Arch::X86_64,
            12 => Arch::Arm,
            0x0100000c => Arch::Arm64,
            18 => Arch::PowerPc,
            0x01000012 => Arch::PowerPc64,
            v => Arch::Unknown(v),
        }
    }

    /// Machine value from a TE (Terse Executable) header, following the
    /// reference `r_bin_te_get_arch` in libr/bin/format/te/te.c. Note the
    /// default is X86: even AMD64 (0x8664) reports "x86", and the reference
    /// always reports 32 bits for TE.
    pub fn from_te_machine(machine: u16) -> Self {
        match machine {
            0x0184 | 0x0284 => Arch::Alpha,
            0x01c0 | 0x01c2 => Arch::Arm,
            0x0268 => Arch::M68k,
            0x0266 | 0x0366 | 0x0466 | 0x0169 => Arch::Mips,
            0x01f0 | 0x01f1 => Arch::PowerPc,
            _ => Arch::X86,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinInfo {
    pub format: BinFormat,
    pub arch: Arch,
    pub bits: u32,
    pub endian: Endian,
    pub entry: u64,
    pub is_lib: bool,
    /// 32-bit ARM files whose code is Thumb (low bit set on the
    /// entry point or on function symbols, or Thumb mapping symbols).
    pub thumb: bool,
    /// Raw machine / cputype value from the header.
    pub machine: u32,
    /// Soname / dylib install name, when present.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    pub name: String,
    pub vaddr: u64,
    pub paddr: u64,
    pub size: u64,
    pub vsize: u64,
    pub perm: Perm,
    pub flags: u64,
    /// A segment (program header / NE segment / MZ segment) rather
    /// than a section: the reference lists these under "segments"
    /// (`rabin2 -SS`), not under "sections" (`rabin2 -S`).
    pub is_segment: bool,
    /// The section holds data: the reference scans strings only from
    /// sections with this flag (or a data-like name), so an NE data
    /// segment is scanned while its code segments are not.
    pub is_data: bool,
}

impl Section {
    /// File offset to virtual address, if inside this section.
    pub fn paddr_to_vaddr(&self, paddr: u64) -> Option<u64> {
        if paddr >= self.paddr && paddr < self.paddr.saturating_add(self.size) {
            Some(self.vaddr.saturating_add(paddr - self.paddr))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SymbolKind {
    Func,
    Object,
    Section,
    File,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymbolBind {
    Local,
    Global,
    Weak,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub kind: SymbolKind,
    pub bind: SymbolBind,
    pub is_import: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    pub name: String,
    pub lib: String,
    pub addr: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub name: String,
    pub addr: u64,
}

/// One program entry point: the reference's `RBinAddr`, as listed by
/// `rabin2 -e` (program entries) and `rabin2 -ee` (init/fini/preinit
/// entries). `hpaddr` is the file offset of the header field or array
/// slot naming the entry (`u64::MAX` when the reference reports none,
/// printed as `----------`); `hvaddr` is that slot's virtual address.
/// `baddr` is the base address the reference reports (`u64::MAX`
/// when it reports none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub paddr: u64,
    pub vaddr: u64,
    pub hpaddr: u64,
    pub hvaddr: Option<u64>,
    pub baddr: u64,
    pub kind: EntryKind,
}

impl Entry {
    /// A plain program entry with no header address, like the
    /// reference reports for most formats (`hpaddr`/`baddr` unset).
    pub fn program(paddr: u64, vaddr: u64) -> Self {
        Entry {
            paddr,
            vaddr,
            hpaddr: u64::MAX,
            hvaddr: None,
            baddr: u64::MAX,
            kind: EntryKind::Program,
        }
    }
}

/// The kind of an [`Entry`]; the reference's `R_BIN_ENTRY_TYPE_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryKind {
    Program,
    Main,
    Init,
    Fini,
    Preinit,
}

impl EntryKind {
    pub fn name(&self) -> &'static str {
        match self {
            EntryKind::Program => "program",
            EntryKind::Main => "main",
            EntryKind::Init => "init",
            EntryKind::Fini => "fini",
            EntryKind::Preinit => "preinit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reloc {
    pub addr: u64,
    pub kind: u32,
    pub symbol: Option<String>,
    pub addend: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinString {
    pub addr: u64,
    pub value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paddr_to_vaddr_near_u64_max_saturates() {
        let section = Section {
            name: ".text".to_string(),
            vaddr: u64::MAX - 4,
            paddr: 0x200,
            size: 0x100,
            vsize: 0x100,
            perm: Perm::R,
            flags: 0,
            is_segment: false,
            is_data: false,
        };
        assert_eq!(section.paddr_to_vaddr(0x200), Some(u64::MAX - 4));
        assert_eq!(section.paddr_to_vaddr(0x205), Some(u64::MAX));
        assert_eq!(section.paddr_to_vaddr(0x300), None);
    }
}

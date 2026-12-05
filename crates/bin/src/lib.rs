//! Binary format parsing: ELF, PE, Mach-O (including fat), COFF.

pub mod demangle;
pub mod ebcdic37;
pub mod error;
pub mod mdmp;
pub mod mdt;
pub mod msvc;
pub mod parse;
pub mod pdb;
pub mod pyc;
pub mod pyc_magic;
pub mod strings;
pub mod swift;
pub mod symbols;
pub mod types;
pub mod write;
pub(crate) mod xbe_kernel;
pub mod xtac;
pub mod xtr;

pub use error::{Error, Result};
pub use parse::{
    BinFile, JavaClassInfo, JavaCpInfo, JavaMemberInfo, java_class_info, parse, parse_all,
    parse_forced, parse_light, parse_light_named, pcap_command,
};
pub use strings::extract_strings;
pub use types::{
    Arch, BinFormat, BinInfo, BinString, Entry, EntryKind, Export, Import, Reloc, Section, Symbol,
    SymbolBind, SymbolKind,
};

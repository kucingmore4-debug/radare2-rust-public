use r2util::Endian;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Arch {
    X86,
    X86_64,
    Arm,
    ArmThumb,
    Aarch64,
    Riscv32,
    Riscv64,
    Mips,
    Mips64,
    Sparc,
    Sparc64,
    PowerPc,
    PowerPc64,
    S390,
    XCore,
    M680x,
    Tms320,
    Evm,
    Wasm,
    Avr,
    M6502,
    M6502Cs,
    M68000,
    Xtensa,
    Bpf,
    Chip8,
    Bf,
    I8080,
    Gb,
    Z80,
    Sh,
    TriCore,
    Java,
    Null,
    Uxn,
    Ws,
    Malbolge,
    Jdh8,
    Propeller,
    Sm5xx,
    Fslsp,
    Mcs96,
    Mcore,
    E0c62,
    Cosmac,
    Xap,
    Pdp11,
    Lm32,
    Or1k,
    Msp430,
    Snes,
    I4004,
    V810,
    Nios2,
    Lh5801,
    Dis,
    Cil,
    Pickle,
    Ebc,
    Amd29k,
    Cr16,
    Ptx,
    Lua,
    S1c88,
    I8051,
    Pic,
    Rsp,
    Dalvik,
    Stm8,
    H8300,
    BpfMr,
    DalvikNs,
    Lanai,
    Vax,
    S390Gnu,
    Alpha,
    Hppa,
    PpcNz,
    AnyAs,
    AnyVasm,
    X86Nasm,
    X86Nz,
    ShCs,
    LoongArch,
    Sbpf,
    Cris,
    V850,
    Nds32,
    Kvx,
    Pyc,
    M68kGnu,
    TriCoreGnu,
    MipsGnu,
    Arc,
    Arc600,
    Arc700,
    ArcCompact,
    ArcCompact700,
}

impl Arch {
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86_64",
            Arch::Arm => "arm",
            Arch::ArmThumb => "arm_thumb",
            Arch::Aarch64 => "aarch64",
            Arch::Riscv32 => "riscv32",
            Arch::Riscv64 => "riscv64",
            Arch::Mips => "mips",
            Arch::Mips64 => "mips64",
            Arch::Sparc => "sparc",
            Arch::Sparc64 => "sparc64",
            Arch::PowerPc => "ppc",
            Arch::PowerPc64 => "ppc64",
            Arch::S390 => "s390",
            Arch::XCore => "xcore",
            Arch::M680x => "m680x",
            Arch::Tms320 => "tms320",
            Arch::Evm => "evm",
            Arch::Wasm => "wasm",
            Arch::Avr => "avr",
            Arch::M6502 => "6502",
            Arch::M6502Cs => "6502_cs",
            Arch::M68000 => "m68k",
            Arch::Xtensa => "xtensa",
            Arch::Bpf => "bpf",
            Arch::Chip8 => "chip8",
            Arch::Bf => "bf",
            Arch::I8080 => "i8080",
            Arch::Gb => "gb",
            Arch::Z80 => "z80",
            Arch::Sh => "sh",
            Arch::TriCore => "tricore.cs",
            Arch::TriCoreGnu => "tricore",
            Arch::Java => "java",
            // The reference null arch plugin registers under the
            // arch name "none" (libr/arch/p/null/plugin.c).
            Arch::Null => "none",
            Arch::Uxn => "uxn",
            Arch::Ws => "ws",
            Arch::Malbolge => "malbolge",
            Arch::Jdh8 => "jdh8",
            Arch::Propeller => "propeller",
            Arch::Sm5xx => "sm5xx",
            Arch::Fslsp => "fslsp",
            Arch::Mcs96 => "mcs96",
            Arch::Mcore => "mcore",
            Arch::E0c62 => "e0c62",
            Arch::Cosmac => "cosmac",
            Arch::Xap => "xap",
            Arch::Pdp11 => "pdp11",
            Arch::Lm32 => "lm32",
            Arch::Or1k => "or1k",
            Arch::Msp430 => "msp430",
            Arch::Snes => "snes",
            Arch::I4004 => "i4004",
            Arch::V810 => "v810",
            Arch::Nios2 => "nios2",
            Arch::Lh5801 => "lh5801",
            Arch::Dis => "dis",
            Arch::Cil => "cil",
            Arch::Pickle => "pickle",
            Arch::Ebc => "ebc",
            Arch::Amd29k => "amd29k",
            Arch::Cr16 => "cr16",
            Arch::Ptx => "ptx",
            Arch::Lua => "lua",
            Arch::S1c88 => "s1c88",
            Arch::I8051 => "8051",
            Arch::Pic => "pic",
            Arch::Rsp => "rsp",
            Arch::Dalvik => "dalvik",
            Arch::Stm8 => "stm8",
            Arch::H8300 => "h8300",
            Arch::BpfMr => "bpf.mr",
            Arch::DalvikNs => "dalvik.ns",
            Arch::Lanai => "lanai",
            Arch::Vax => "vax",
            Arch::S390Gnu => "s390.gnu",
            Arch::Alpha => "alpha",
            Arch::Hppa => "hppa",
            Arch::PpcNz => "ppc.nz",
            Arch::AnyAs => "any.as",
            Arch::AnyVasm => "any.vasm",
            Arch::X86Nasm => "x86.nasm",
            Arch::X86Nz => "x86.nz",
            Arch::ShCs => "sh.cs",
            Arch::LoongArch => "loongarch",
            Arch::Sbpf => "sbpf",
            Arch::Cris => "cris",
            Arch::V850 => "v850",
            Arch::Nds32 => "nds32",
            Arch::Kvx => "kvx",
            Arch::Pyc => "pyc",
            Arch::M68kGnu => "m68k.gnu",
            Arch::MipsGnu => "mips.gnu",
            Arch::Arc => "arc",
            Arch::Arc600 => "arc600",
            Arch::Arc700 => "arc700",
            Arch::ArcCompact => "arc.compact",
            Arch::ArcCompact700 => "arc.compact700",
        }
    }

    pub fn from_name(name: &str) -> Option<Arch> {
        let n = name.trim().to_ascii_lowercase();
        let n = n.replace('-', "_");
        Some(match n.as_str() {
            "x86" | "i386" | "i686" | "x86_32" => Arch::X86,
            "x86_64" | "amd64" | "x64" => Arch::X86_64,
            "arm" | "arm32" | "armv7" => Arch::Arm,
            "arm_thumb" | "thumb" | "armthumb" => Arch::ArmThumb,
            "aarch64" | "arm64" | "armv8" => Arch::Aarch64,
            "riscv32" | "rv32" | "riscv" => Arch::Riscv32,
            "riscv64" | "rv64" => Arch::Riscv64,
            "mips" | "mips32" | "mipsel" => Arch::Mips,
            "mips64" | "mips64el" => Arch::Mips64,
            "sparc" | "sparc32" => Arch::Sparc,
            "sparc_cs" => Arch::Sparc,
            "sparc64" => Arch::Sparc64,
            "ppc" | "powerpc" | "powerpc32" => Arch::PowerPc,
            // The reference ppc_cs/sparc_cs plugins register under the
            // plain names ("ppc"/"sparc"); the `_cs` spellings are
            // aliases for the same capstone-backed archs.
            "ppc_cs" => Arch::PowerPc,
            "ppc64" | "powerpc64" | "ppc64le" => Arch::PowerPc64,
            "s390" => Arch::S390,
            "xcore" | "xcore_cs" => Arch::XCore,
            "m680x" | "m680x_cs" => Arch::M680x,
            "tms320" | "tms320c64x" => Arch::Tms320,
            "evm" => Arch::Evm,
            "wasm" | "wasm32" | "webassembly" => Arch::Wasm,
            "avr" => Arch::Avr,
            "6502" | "m6502" => Arch::M6502,
            "6502_cs" | "6502.cs" => Arch::M6502Cs,
            "m68k" | "m68k_cs" | "m68000" | "68k" => Arch::M68000,
            "xtensa" => Arch::Xtensa,
            "bpf" | "bpf_cs" | "ebpf" => Arch::Bpf,
            "chip8" => Arch::Chip8,
            "bf" | "brainfuck" => Arch::Bf,
            "i8080" | "8080" => Arch::I8080,
            "gb" | "gameboy" => Arch::Gb,
            "z80" => Arch::Z80,
            "sh" | "sh4" | "sh4a" => Arch::Sh,
            "sh.cs" | "sh_cs" => Arch::ShCs,
            "loongarch" => Arch::LoongArch,
            "sbpf" | "sbpf_cs" | "sbpf.cs" => Arch::Sbpf,
            "cris" => Arch::Cris,
            "v850" => Arch::V850,
            "nds32" => Arch::Nds32,
            "kvx" => Arch::Kvx,
            "pyc" => Arch::Pyc,
            "m68k.gnu" | "m68k_gnu" => Arch::M68kGnu,
            "mips.gnu" | "mips_gnu" => Arch::MipsGnu,
            "arc" => Arch::Arc,
            "arc600" | "arc601" => Arch::Arc600,
            "arc700" => Arch::Arc700,
            "arc.compact" | "arc_compact" => Arch::ArcCompact,
            "arc.compact700" | "arc_compact700" => Arch::ArcCompact700,
            "tricore" => Arch::TriCoreGnu,
            "tricore.cs" | "tricore_cs" | "tc162" => Arch::TriCore,
            "java" => Arch::Java,
            "none" => Arch::Null,
            "uxn" => Arch::Uxn,
            "ws" | "whitespace" => Arch::Ws,
            "malbolge" => Arch::Malbolge,
            "jdh8" => Arch::Jdh8,
            "propeller" => Arch::Propeller,
            "sm5xx" => Arch::Sm5xx,
            "fslsp" => Arch::Fslsp,
            "mcs96" => Arch::Mcs96,
            "mcore" => Arch::Mcore,
            "e0c62" => Arch::E0c62,
            "cosmac" => Arch::Cosmac,
            "xap" => Arch::Xap,
            "pdp11" => Arch::Pdp11,
            "lm32" => Arch::Lm32,
            "or1k" => Arch::Or1k,
            "msp430" => Arch::Msp430,
            "snes" => Arch::Snes,
            "i4004" => Arch::I4004,
            "v810" => Arch::V810,
            "nios2" => Arch::Nios2,
            "lh5801" => Arch::Lh5801,
            "dis" => Arch::Dis,
            "cil" => Arch::Cil,
            "pickle" => Arch::Pickle,
            "ebc" => Arch::Ebc,
            "amd29k" => Arch::Amd29k,
            "cr16" => Arch::Cr16,
            "ptx" => Arch::Ptx,
            "lua" => Arch::Lua,
            "s1c88" => Arch::S1c88,
            "8051" => Arch::I8051,
            "pic" => Arch::Pic,
            "rsp" => Arch::Rsp,
            "dalvik" => Arch::Dalvik,
            "stm8" => Arch::Stm8,
            "h8300" => Arch::H8300,
            "bpf.mr" | "bpf_mr" => Arch::BpfMr,
            "dalvik.ns" | "dalvik_ns" => Arch::DalvikNs,
            "lanai" => Arch::Lanai,
            "vax" => Arch::Vax,
            "s390.gnu" | "s390_gnu" => Arch::S390Gnu,
            "alpha" => Arch::Alpha,
            "hppa" => Arch::Hppa,
            "ppc.nz" | "ppc_nz" => Arch::PpcNz,
            "any.as" | "any_as" => Arch::AnyAs,
            "any.vasm" | "any_vasm" => Arch::AnyVasm,
            "x86.nasm" | "x86_nasm" => Arch::X86Nasm,
            "x86.nz" | "x86_nz" => Arch::X86Nz,
            _ => return None,
        })
    }

    pub fn bits(self) -> u8 {
        match self {
            Arch::Sm5xx | Arch::I4004 => 4,
            Arch::Cosmac
            | Arch::Snes
            | Arch::Lh5801
            | Arch::Pickle
            | Arch::S1c88
            | Arch::I8051
            | Arch::Stm8
            | Arch::H8300
            | Arch::Pic => 8,
            Arch::I8080
            | Arch::Gb
            | Arch::Z80
            | Arch::Jdh8
            | Arch::Mcs96
            | Arch::E0c62
            | Arch::Xap
            | Arch::Pdp11
            | Arch::Msp430
            | Arch::Avr
            | Arch::Cr16
            | Arch::Hppa => 16,
            Arch::X86
            | Arch::Arm
            | Arch::ArmThumb
            | Arch::Riscv32
            | Arch::Mips
            | Arch::Sparc
            | Arch::PowerPc
            | Arch::XCore
            | Arch::M680x
            | Arch::Tms320
            | Arch::Evm
            | Arch::Wasm
            | Arch::M6502
            | Arch::M6502Cs
            | Arch::M68000
            | Arch::Xtensa
            | Arch::Bpf
            | Arch::Chip8
            | Arch::Bf
            | Arch::Sh
            | Arch::ShCs
            | Arch::TriCore
            | Arch::Java
            | Arch::Uxn
            | Arch::Ws
            | Arch::Malbolge
            | Arch::Propeller
            | Arch::Fslsp
            | Arch::Mcore
            | Arch::Lm32
            | Arch::Or1k
            | Arch::V810
            | Arch::Nios2
            | Arch::Dis
            | Arch::Cil
            | Arch::Ebc
            | Arch::Amd29k
            | Arch::Lua
            | Arch::Dalvik
            | Arch::BpfMr
            | Arch::DalvikNs
            | Arch::Lanai
            | Arch::Vax
            | Arch::Cris
            | Arch::V850
            | Arch::Nds32
            | Arch::Pyc
            | Arch::M68kGnu
            | Arch::TriCoreGnu
            | Arch::MipsGnu
            | Arch::Arc
            | Arch::Arc600
            | Arch::Arc700
            | Arch::Rsp => 32,
            Arch::ArcCompact | Arch::ArcCompact700 => 16,
            Arch::X86_64
            | Arch::Null
            | Arch::Aarch64
            | Arch::Riscv64
            | Arch::Mips64
            | Arch::Sparc64
            | Arch::S390
            | Arch::PowerPc64
            | Arch::S390Gnu
            | Arch::Alpha
            | Arch::PpcNz
            | Arch::AnyAs
            | Arch::AnyVasm
            | Arch::X86Nasm
            | Arch::X86Nz
            | Arch::LoongArch
            | Arch::Sbpf
            | Arch::Kvx
            | Arch::Ptx => 64,
        }
    }

    pub fn is_64bit(self) -> bool {
        self.bits() == 64
    }

    pub fn endian(self) -> Endian {
        match self {
            Arch::Mips
            | Arch::Mips64
            | Arch::Sparc
            | Arch::Sparc64
            | Arch::PowerPc
            | Arch::PowerPc64
            | Arch::S390
            | Arch::XCore
            | Arch::M680x
            | Arch::Tms320
            | Arch::M68000
            | Arch::Mcore
            | Arch::Lm32
            | Arch::Dis
            | Arch::H8300
            | Arch::Lanai
            | Arch::S390Gnu
            | Arch::Hppa
            | Arch::M68kGnu
            | Arch::I4004 => Endian::Big,
            _ => Endian::Little,
        }
    }

    pub fn is_big_endian(self) -> bool {
        self.endian() == Endian::Big
    }

    pub fn address_size(self) -> usize {
        (self.bits() / 8) as usize
    }

    /// Architectures the bundled disassembler backend can handle.
    pub fn capstone_supported(self) -> bool {
        !matches!(
            self,
            Arch::Avr
                | Arch::M6502
                | Arch::Chip8
                | Arch::Bf
                | Arch::I8080
                | Arch::Gb
                | Arch::Z80
                | Arch::Java
                | Arch::Wasm
                | Arch::Null
                | Arch::Uxn
                | Arch::Ws
                | Arch::Malbolge
                | Arch::Jdh8
                | Arch::Propeller
                | Arch::Sm5xx
                | Arch::Fslsp
                | Arch::Mcs96
                | Arch::Mcore
                | Arch::E0c62
                | Arch::Cosmac
                | Arch::Xap
                | Arch::Pdp11
                | Arch::Lm32
                | Arch::Or1k
                | Arch::Msp430
                | Arch::Snes
                | Arch::I4004
                | Arch::V810
                | Arch::Nios2
                | Arch::Lh5801
                | Arch::Dis
                | Arch::Cil
                | Arch::Pickle
                | Arch::Ebc
                | Arch::Amd29k
                | Arch::Cr16
                | Arch::Ptx
                | Arch::Lua
                | Arch::S1c88
                | Arch::I8051
                | Arch::Pic
                | Arch::Rsp
                | Arch::Dalvik
                | Arch::Stm8
                | Arch::H8300
                | Arch::BpfMr
                | Arch::DalvikNs
                | Arch::Lanai
                | Arch::Vax
                | Arch::S390Gnu
                | Arch::Alpha
                | Arch::Hppa
                | Arch::AnyAs
                | Arch::AnyVasm
                | Arch::Sh
                | Arch::LoongArch
                | Arch::Sbpf
                | Arch::Cris
                | Arch::V850
                | Arch::Nds32
                | Arch::Kvx
                | Arch::Pyc
                | Arch::M68kGnu
                | Arch::TriCoreGnu
                | Arch::MipsGnu
                | Arch::Xtensa
                | Arch::Arc
                | Arch::Arc600
                | Arch::Arc700
                | Arch::ArcCompact
                | Arch::ArcCompact700
        )
    }

    /// Architectures with a hand-written fallback decoder in this crate.
    pub fn fallback_supported(self) -> bool {
        matches!(
            self,
            Arch::X86_64
                | Arch::Aarch64
                | Arch::M6502
                | Arch::Chip8
                | Arch::Bf
                | Arch::Bpf
                | Arch::I8080
                | Arch::Gb
                | Arch::Z80
                | Arch::Java
                | Arch::Wasm
                | Arch::Null
                | Arch::Uxn
                | Arch::Ws
                | Arch::Malbolge
                | Arch::Jdh8
                | Arch::Propeller
                | Arch::Sm5xx
                | Arch::Fslsp
                | Arch::Mcs96
                | Arch::Mcore
                | Arch::E0c62
                | Arch::Cosmac
                | Arch::Xap
                | Arch::Pdp11
                | Arch::Lm32
                | Arch::Or1k
                | Arch::Msp430
                | Arch::Snes
                | Arch::I4004
                | Arch::V810
                | Arch::Nios2
                | Arch::Lh5801
                | Arch::Dis
                | Arch::Cil
                | Arch::Pickle
                | Arch::Ebc
                | Arch::Amd29k
                | Arch::Cr16
                | Arch::Ptx
                | Arch::Lua
                | Arch::S1c88
                | Arch::I8051
                | Arch::Pic
                | Arch::Rsp
                | Arch::Dalvik
                | Arch::Stm8
                | Arch::Avr
                | Arch::H8300
                | Arch::BpfMr
                | Arch::DalvikNs
                | Arch::Lanai
                | Arch::Vax
                | Arch::S390Gnu
                | Arch::Alpha
                | Arch::Hppa
                | Arch::AnyAs
                | Arch::AnyVasm
                | Arch::X86Nasm
                | Arch::X86Nz
                | Arch::Sh
                | Arch::LoongArch
                | Arch::Sbpf
                | Arch::Cris
                | Arch::V850
                | Arch::Nds32
                | Arch::Kvx
                | Arch::Pyc
                | Arch::M68kGnu
                | Arch::TriCoreGnu
                | Arch::MipsGnu
                | Arch::Xtensa
                | Arch::Arc
                | Arch::Arc600
                | Arch::Arc700
                | Arch::ArcCompact
                | Arch::ArcCompact700
        )
    }

    pub fn all() -> &'static [Arch] {
        &[
            Arch::X86,
            Arch::X86_64,
            Arch::Arm,
            Arch::ArmThumb,
            Arch::Aarch64,
            Arch::Riscv32,
            Arch::Riscv64,
            Arch::Mips,
            Arch::Mips64,
            Arch::Sparc,
            Arch::Sparc64,
            Arch::PowerPc,
            Arch::PowerPc64,
            Arch::S390,
            Arch::XCore,
            Arch::M680x,
            Arch::Tms320,
            Arch::Evm,
            Arch::Wasm,
            Arch::Avr,
            Arch::M6502,
            Arch::M6502Cs,
            Arch::M68000,
            Arch::Xtensa,
            Arch::Bpf,
            Arch::Chip8,
            Arch::Bf,
            Arch::I8080,
            Arch::Gb,
            Arch::Z80,
            Arch::Java,
            Arch::Null,
            Arch::Uxn,
            Arch::Ws,
            Arch::Malbolge,
            Arch::Jdh8,
            Arch::Propeller,
            Arch::Sm5xx,
            Arch::Fslsp,
            Arch::Mcs96,
            Arch::Mcore,
            Arch::E0c62,
            Arch::Cosmac,
            Arch::Xap,
            Arch::Pdp11,
            Arch::Lm32,
            Arch::Or1k,
            Arch::Msp430,
            Arch::Snes,
            Arch::I4004,
            Arch::V810,
            Arch::Nios2,
            Arch::Lh5801,
            Arch::Dis,
            Arch::Cil,
            Arch::Pickle,
            Arch::Ebc,
            Arch::Amd29k,
            Arch::Cr16,
            Arch::Ptx,
            Arch::Lua,
            Arch::S1c88,
            Arch::I8051,
            Arch::Pic,
            Arch::Rsp,
            Arch::Dalvik,
            Arch::Stm8,
            Arch::H8300,
            Arch::BpfMr,
            Arch::DalvikNs,
            Arch::Lanai,
            Arch::Vax,
            Arch::S390Gnu,
            Arch::Alpha,
            Arch::Hppa,
            Arch::PpcNz,
            Arch::AnyAs,
            Arch::AnyVasm,
            Arch::X86Nasm,
            Arch::X86Nz,
            Arch::Sh,
            Arch::ShCs,
            Arch::LoongArch,
            Arch::Sbpf,
            Arch::Cris,
            Arch::V850,
            Arch::Nds32,
            Arch::Kvx,
            Arch::Pyc,
            Arch::M68kGnu,
            Arch::TriCoreGnu,
            Arch::MipsGnu,
            Arch::Arc,
            Arch::Arc600,
            Arch::Arc700,
            Arch::ArcCompact,
            Arch::ArcCompact700,
        ]
    }
}

impl std::fmt::Display for Arch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Arch {
    type Err = crate::Error;

    fn from_str(s: &str) -> std::result::Result<Arch, Self::Err> {
        Arch::from_name(s).ok_or_else(|| crate::Error::UnsupportedArch(s.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_roundtrip() {
        for arch in Arch::all() {
            assert_eq!(Arch::from_name(arch.name()), Some(*arch), "{}", arch.name());
        }
        assert_eq!(Arch::from_name("amd64"), Some(Arch::X86_64));
        assert_eq!(Arch::from_name("ARM64"), Some(Arch::Aarch64));
        assert_eq!(Arch::from_name("rv64"), Some(Arch::Riscv64));
        assert_eq!(Arch::from_name("nonsense"), None);
    }

    #[test]
    fn sizes_and_endian() {
        assert_eq!(Arch::X86_64.bits(), 64);
        assert_eq!(Arch::X86.bits(), 32);
        assert_eq!(Arch::Aarch64.address_size(), 8);
        assert!(Arch::Sparc.is_big_endian());
        assert!(!Arch::X86_64.is_big_endian());
        assert!(!Arch::Avr.capstone_supported());
        assert!(Arch::X86_64.fallback_supported());
    }
}

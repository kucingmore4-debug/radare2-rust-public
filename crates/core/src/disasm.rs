use r2arch::{Arch, Disassembler as ArchDisassembler, Endian};
use serde::Serialize;

use crate::error::{Error, Result};

/// One disassembled instruction.
#[derive(Debug, Clone, Serialize)]
pub struct Insn {
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub op_str: String,
}

impl std::fmt::Display for Insn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.op_str.is_empty() {
            write!(f, "{:#010x}  {}", self.addr, self.mnemonic)
        } else {
            write!(f, "{:#010x}  {} {}", self.addr, self.mnemonic, self.op_str)
        }
    }
}

fn arch_for(name: &str, bits: u32) -> Result<Arch> {
    let arch = match (name, bits) {
        ("x86" | "x86_64" | "amd64" | "x64", 32) => Arch::X86,
        ("x86" | "x86_64" | "amd64" | "x64", _) => Arch::X86_64,
        ("arm" | "arm32", 16) => Arch::ArmThumb,
        ("arm" | "arm32", _) => Arch::Arm,
        ("arm64" | "aarch64", _) => Arch::Aarch64,
        ("mips", 64) => Arch::Mips64,
        ("mips", _) => Arch::Mips,
        ("ppc" | "powerpc", 64) => Arch::PowerPc64,
        ("ppc" | "powerpc", _) => Arch::PowerPc,
        ("ppc_cs", 64) => Arch::PowerPc64,
        ("ppc_cs", _) => Arch::PowerPc,
        ("riscv" | "riscv32", _) => Arch::Riscv32,
        ("riscv64", _) => Arch::Riscv64,
        ("sparc", 64) => Arch::Sparc64,
        ("sparc", _) => Arch::Sparc,
        ("sparc_cs", 64) => Arch::Sparc64,
        ("sparc_cs", _) => Arch::Sparc,
        ("m68k" | "m68k_cs", _) => Arch::M68000,
        ("s390", _) => Arch::S390,
        ("xcore" | "xcore_cs", _) => Arch::XCore,
        ("m680x" | "m680x_cs", _) => Arch::M680x,
        ("tms320", _) => Arch::Tms320,
        ("bpf" | "bpf_cs", _) => Arch::Bpf,
        ("evm", _) => Arch::Evm,
        ("sh", _) => Arch::Sh,
        ("sh.cs" | "sh_cs", _) => Arch::ShCs,
        ("loongarch", _) => Arch::LoongArch,
        ("sbpf" | "sbpf_cs" | "sbpf.cs", _) => Arch::Sbpf,
        ("cris", _) => Arch::Cris,
        ("v850", _) => Arch::V850,
        ("nds32", _) => Arch::Nds32,
        ("kvx", _) => Arch::Kvx,
        ("pyc", _) => Arch::Pyc,
        ("m68k.gnu" | "m68k_gnu", _) => Arch::M68kGnu,
        ("mips.gnu" | "mips_gnu", _) => Arch::MipsGnu,
        ("tricore", _) => Arch::TriCoreGnu,
        ("tricore.cs" | "tricore_cs", _) => Arch::TriCore,
        ("xtensa", _) => Arch::Xtensa,
        ("arc", 16) => Arch::ArcCompact,
        ("arc", _) => Arch::Arc,
        ("6502" | "m6502", _) => Arch::M6502,
        ("6502_cs" | "6502.cs", _) => Arch::M6502Cs,
        ("chip8", _) => Arch::Chip8,
        ("bf" | "brainfuck", _) => Arch::Bf,
        ("java", _) => Arch::Java,
        ("none", _) => Arch::Null,
        ("uxn", _) => Arch::Uxn,
        ("ws" | "whitespace", _) => Arch::Ws,
        ("malbolge", _) => Arch::Malbolge,
        ("jdh8", _) => Arch::Jdh8,
        ("propeller", _) => Arch::Propeller,
        ("sm5xx", _) => Arch::Sm5xx,
        ("fslsp", _) => Arch::Fslsp,
        ("mcs96", _) => Arch::Mcs96,
        ("mcore", _) => Arch::Mcore,
        ("e0c62", _) => Arch::E0c62,
        ("cosmac", _) => Arch::Cosmac,
        ("xap", _) => Arch::Xap,
        ("pdp11", _) => Arch::Pdp11,
        ("lm32", _) => Arch::Lm32,
        ("or1k", _) => Arch::Or1k,
        ("msp430", _) => Arch::Msp430,
        ("snes", _) => Arch::Snes,
        ("i4004", _) => Arch::I4004,
        ("v810", _) => Arch::V810,
        ("nios2", _) => Arch::Nios2,
        ("lh5801", _) => Arch::Lh5801,
        ("dis", _) => Arch::Dis,
        ("cil", _) => Arch::Cil,
        ("pickle", _) => Arch::Pickle,
        ("ebc", _) => Arch::Ebc,
        ("amd29k", _) => Arch::Amd29k,
        ("cr16", _) => Arch::Cr16,
        ("ptx", _) => Arch::Ptx,
        ("lua", _) => Arch::Lua,
        ("s1c88", _) => Arch::S1c88,
        ("8051", _) => Arch::I8051,
        ("pic", _) => Arch::Pic,
        ("rsp", _) => Arch::Rsp,
        ("dalvik", _) => Arch::Dalvik,
        ("stm8", _) => Arch::Stm8,
        ("h8300", _) => Arch::H8300,
        ("avr", _) => Arch::Avr,
        ("bpf.mr", _) => Arch::BpfMr,
        ("dalvik.ns" | "dalvik_ns", _) => Arch::DalvikNs,
        ("lanai", _) => Arch::Lanai,
        ("vax", _) => Arch::Vax,
        ("s390.gnu" | "s390_gnu", _) => Arch::S390Gnu,
        ("alpha", _) => Arch::Alpha,
        ("hppa", _) => Arch::Hppa,
        ("ppc.nz" | "ppc_nz", _) => Arch::PpcNz,
        // Encode-only plugins: any.* decode as one-byte invalid,
        // x86.nasm falls back to the x86 capstone plugin at the
        // configured bitness.
        ("any.as" | "any_as", _) => Arch::AnyAs,
        ("any.vasm" | "any_vasm", _) => Arch::AnyVasm,
        ("x86.nasm" | "x86_nasm", 16 | 32) => Arch::X86,
        ("x86.nasm" | "x86_nasm", _) => Arch::X86Nasm,
        // x86.nz has no decode callback; the reference falls back
        // to the x86 capstone plugin at the configured bitness.
        ("x86.nz" | "x86_nz", 16 | 32) => Arch::X86,
        ("x86.nz" | "x86_nz", _) => Arch::X86Nz,
        // The null asm plugin has no disassemble callback, so the
        // reference falls back to the default x86 arch.
        ("null", 32) => Arch::X86,
        ("null", _) => Arch::X86_64,
        ("wasm" | "wasm32" | "webassembly", _) => Arch::Wasm,
        ("i8080" | "8080", _) => Arch::I8080,
        ("gb" | "gameboy", _) => Arch::Gb,
        ("z80", _) => Arch::Z80,
        _ => {
            return Err(Error::Unsupported(format!(
                "no disassembler for {name}/{bits}"
            )));
        }
    };
    Ok(arch)
}

/// Disassembler for one arch/bits pair, backed by the arch crate.
pub struct Disassembler {
    inner: ArchDisassembler,
}

impl Disassembler {
    pub fn new(arch: &str, bits: u32) -> Result<Self> {
        let inner = ArchDisassembler::new(arch_for(arch, bits)?)?;
        Ok(Self { inner })
    }

    /// Decode with an explicit endianness, like the reference's
    /// `arch.endian` config (round 15): the session passes its
    /// effective endianness here, so `pd` on a big-endian PowerPC
    /// or a little-endian SPARC file decodes like the reference.
    pub fn with_endian(arch: &str, bits: u32, endian: Endian) -> Result<Self> {
        let inner = ArchDisassembler::with_endian(arch_for(arch, bits)?, endian)?;
        Ok(Self { inner })
    }

    /// Decode with an explicit CPU (reference `-c`, `asm.cpu`) and
    /// endianness. Only `arc` uses the CPU today: `arc60*` selects
    /// the ARC600 machine, `arc700`/`nps400` the ARC700 machine,
    /// anything else the ARCv2 default; bits 16 selects ARCompact
    /// regardless of CPU.
    pub fn with_cpu_endian(
        arch: &str,
        bits: u32,
        cpu: Option<&str>,
        endian: Endian,
    ) -> Result<Self> {
        let mut resolved = arch_for(arch, bits)?;
        if arch.eq_ignore_ascii_case("arc") {
            if bits == 16 {
                resolved = Arch::ArcCompact;
                if let Some(cpu) = cpu
                    && (cpu.eq_ignore_ascii_case("arc700") || cpu.eq_ignore_ascii_case("nps400"))
                {
                    resolved = Arch::ArcCompact700;
                }
            } else if let Some(cpu) = cpu {
                if cpu.starts_with("arc60") {
                    resolved = Arch::Arc600;
                } else if cpu.eq_ignore_ascii_case("arc700") || cpu.eq_ignore_ascii_case("nps400") {
                    resolved = Arch::Arc700;
                }
            }
        }
        let inner = ArchDisassembler::with_endian(resolved, endian)?;
        Ok(Self { inner })
    }

    /// Disassemble up to `count` instructions, stopping at the first byte
    /// that does not decode instead of failing the whole block.
    pub fn disasm(&self, code: &[u8], addr: u64, count: usize) -> Result<Vec<Insn>> {
        let insns = self.inner.disassemble_prefix(code, addr, count)?;
        Ok(insns
            .into_iter()
            .map(|insn| Insn {
                addr: insn.address,
                bytes: insn.bytes,
                mnemonic: insn.mnemonic,
                op_str: insn.operands,
            })
            .collect())
    }

    /// Disassemble instructions fully inside the first `len` bytes.
    pub fn disasm_bytes(&self, code: &[u8], addr: u64, len: usize) -> Result<Vec<Insn>> {
        let code = &code[..len.min(code.len())];
        let insns = self.inner.disassemble_prefix(code, addr, usize::MAX)?;
        Ok(insns
            .into_iter()
            .take_while(|insn| insn.address + insn.size() as u64 <= addr + len as u64)
            .map(|insn| Insn {
                addr: insn.address,
                bytes: insn.bytes,
                mnemonic: insn.mnemonic,
                op_str: insn.operands,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m6502_decodes() {
        let d = Disassembler::new("6502", 8).unwrap();
        let insns = d
            .disasm(&[0xa9, 0x01, 0x8d, 0x00, 0x02, 0xd0, 0x02], 0x1000, 10)
            .unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "lda");
        assert_eq!(insns[0].op_str, "#0x01");
        assert_eq!(insns[1].mnemonic, "sta");
        assert_eq!(insns[1].op_str, "0x0200");
        assert_eq!(insns[2].mnemonic, "bne");
        assert_eq!(insns[2].op_str, "0x001009");
    }

    #[test]
    fn x86_nop_ret() {
        let d = Disassembler::new("x86", 64).unwrap();
        let insns = d.disasm(&[0x90, 0xc3], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[1].mnemonic, "ret");
        assert_eq!(insns[1].addr, 0x1001);
    }

    #[test]
    fn arm64_decodes() {
        let d = Disassembler::new("arm64", 64).unwrap();
        let insns = d
            .disasm(
                &[0xfd, 0x7b, 0xbf, 0xa9, 0xc0, 0x03, 0x5f, 0xd6],
                0x1000,
                10,
            )
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "stp");
        assert_eq!(insns[1].mnemonic, "ret");
    }

    #[test]
    fn new_capstone_archs_decode() {
        let cases: [(&str, u32, &[u8], &str, &str); 7] = [
            ("m68k", 32, &[0x4e, 0x75], "rts", ""),
            ("s390", 64, &[0x07, 0xfe], "br", "r14"),
            ("xcore", 32, &[0x08, 0x23], "shl", "r0, r6, r4"),
            ("m680x", 8, &[0x86, 0x01], "ldaa", "#1"),
            ("tms320", 32, &[0x00, 0x00, 0x00, 0x00], "nop", ""),
            ("bpf", 64, &[0x95, 0, 0, 0, 0, 0, 0, 0], "exit", ""),
            ("evm", 8, &[0x60, 0x01], "push1", "0x01"),
        ];
        for (arch, bits, bytes, mnemonic, op_str) in cases {
            let d = Disassembler::new(arch, bits).unwrap();
            let insns = d.disasm(bytes, 0x1000, 10).unwrap();
            assert_eq!(insns.len(), 1, "{arch}");
            assert_eq!(insns[0].mnemonic, mnemonic, "{arch}");
            assert_eq!(insns[0].op_str, op_str, "{arch}");
        }
    }

    #[test]
    fn null_arch_decodes_invalid_and_null_asm_falls_back() {
        // Round 29: arch "none" (the null arch plugin) decodes
        // every byte as a one-byte invalid; asm "null" has no
        // callback and falls back to x86, like the reference.
        let d = Disassembler::new("none", 64).unwrap();
        let insns = d.disasm(&[0x00, 0xff], 0, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert!(insns.iter().all(|i| i.mnemonic == "invalid"));
        let d = Disassembler::new("null", 64).unwrap();
        let insns = d.disasm(&[0x90], 0, 10).unwrap();
        assert_eq!(insns[0].mnemonic, "nop");
    }

    #[test]
    fn unknown_arch_errors() {
        assert!(Disassembler::new("notanarch", 8).is_err());
    }

    #[test]
    fn z80_disassembles() {
        // The z80 fallback decoder is reachable through core's
        // arch mapping (round 14 parity).
        let d = Disassembler::new("z80", 16).unwrap();
        let insns = d.disasm(&[0x3e, 0x42, 0x00], 0x100, 10).unwrap();
        assert_eq!(insns.len(), 2, "{insns:?}");
        assert_eq!(insns[0].mnemonic, "ld");
        assert_eq!(insns[0].op_str, "a, 0x42");
        assert_eq!(insns[1].mnemonic, "nop");
    }
}

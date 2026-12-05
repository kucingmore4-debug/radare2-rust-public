//! Hand-written decoders for the most common x86-64 and AArch64 encodings.
//! Used when the capstone backend is unavailable. Covers the encodings the
//! assembler in this crate can emit, plus the usual prologue/branch forms.

use crate::error::{Error, Result};
use crate::{Arch, InsnType, Instruction};

pub fn decode_one(arch: Arch, bytes: &[u8], base: u64) -> Result<Instruction> {
    match arch {
        Arch::X86_64 => decode_x86_64(bytes, base),
        Arch::Aarch64 => decode_aarch64(bytes, base),
        Arch::M6502 => decode_m6502(bytes, base),
        Arch::Chip8 => decode_chip8(bytes, base),
        Arch::Bf => decode_bf(bytes, base),
        Arch::I8080 => decode_i8080(bytes, base),
        Arch::Gb => decode_gb(bytes, base),
        Arch::Z80 => decode_z80(bytes, base),
        Arch::Bpf => decode_bpf(bytes, base),
        Arch::Java => decode_java(bytes, base),
        Arch::Uxn => decode_uxn(bytes, base),
        Arch::Ws => decode_ws(bytes, base),
        Arch::Malbolge => decode_malbolge(bytes, base),
        Arch::Jdh8 => decode_jdh8(bytes, base),
        Arch::Propeller => decode_propeller(bytes, base),
        Arch::Sm5xx => decode_sm5xx(bytes, base),
        Arch::Fslsp => decode_fslsp(bytes, base),
        Arch::Mcs96 => decode_mcs96(bytes, base),
        Arch::Mcore => decode_mcore(bytes, base),
        Arch::E0c62 => decode_e0c62(bytes, base),
        Arch::Cosmac => decode_cosmac(bytes, base),
        Arch::Xap => decode_xap(bytes, base),
        Arch::Pdp11 => decode_pdp11(bytes, base),
        Arch::Lm32 => decode_lm32(bytes, base),
        Arch::Or1k => decode_or1k(bytes, base),
        Arch::Msp430 => decode_msp430(bytes, base),
        Arch::Snes => decode_snes(bytes, base),
        Arch::I4004 => decode_i4004(bytes, base),
        Arch::V810 => decode_v810(bytes, base),
        Arch::Nios2 => decode_nios2(bytes, base),
        Arch::Lh5801 => decode_lh5801(bytes, base),
        Arch::Dis => decode_dis(bytes, base),
        Arch::Cil => decode_cil(bytes, base),
        Arch::Pickle => decode_pickle(bytes, base),
        Arch::Ebc => decode_ebc(bytes, base),
        Arch::Amd29k => decode_amd29k(bytes, base),
        Arch::Cr16 => decode_cr16(bytes, base),
        Arch::Ptx => decode_ptx(bytes, base),
        Arch::Lua => decode_lua(bytes, base),
        Arch::S1c88 => decode_s1c88(bytes, base),
        Arch::I8051 => decode_8051(bytes, base),
        Arch::Pic => decode_pic(bytes, base),
        Arch::Rsp => decode_rsp(bytes, base),
        Arch::Dalvik => decode_dalvik(bytes, base),
        Arch::Stm8 => decode_stm8(bytes, base),
        Arch::H8300 => decode_h8300(bytes, base),
        Arch::Avr => decode_avr(bytes, base),
        Arch::BpfMr => decode_bpf_mr(bytes, base),
        Arch::DalvikNs => decode_dalvik_ns(bytes, base),
        Arch::Wasm => crate::wasm::decode_wasm(bytes, base),
        // The null arch has no decode callback: every byte is a
        // one-byte invalid instruction, as in the reference.
        Arch::Null => {
            get(bytes, 0)?;
            Ok(Instruction::new(base, bytes[..1].to_vec(), "invalid", ""))
        }
        _ => Err(Error::UnsupportedArch(format!(
            "no fallback decoder for {}",
            arch.name()
        ))),
    }
}

/// eBPF: capstone 5.0.0 (the bundled version) rejects the `callx`
/// form (opcode 0x8d); capstone 5.0.9, which the reference uses,
/// decodes it as `callx r<imm>` — the immediate field printed as a
/// register. Only that form is handled here; everything else is
/// left to capstone.
fn decode_bpf(bytes: &[u8], base: u64) -> Result<Instruction> {
    if get(bytes, 0)? != 0x8d {
        return Err(Error::UnsupportedArch(
            "no fallback decoder for bpf".to_string(),
        ));
    }
    if bytes.len() < 8 {
        return Err(err_trunc(0));
    }
    let imm = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    Ok(Instruction::new(
        base,
        bytes[..8].to_vec(),
        "callx",
        format!("r{imm}"),
    ))
}

fn err_trunc(offset: usize) -> Error {
    Error::Truncated { offset }
}

fn get(bytes: &[u8], i: usize) -> Result<u8> {
    bytes.get(i).copied().ok_or_else(|| err_trunc(i))
}

fn get_u16(bytes: &[u8], i: usize) -> Result<u16> {
    let lo = get(bytes, i)? as u16;
    let hi = get(bytes, i + 1)? as u16;
    Ok(lo | (hi << 8))
}

fn get_u32(bytes: &[u8], i: usize) -> Result<u32> {
    Ok((get(bytes, i)? as u32)
        | ((get(bytes, i + 1)? as u32) << 8)
        | ((get(bytes, i + 2)? as u32) << 16)
        | ((get(bytes, i + 3)? as u32) << 24))
}

fn get_u64(bytes: &[u8], i: usize) -> Result<u64> {
    let mut v = 0u64;
    for k in 0..8 {
        v |= (get(bytes, i + k)? as u64) << (8 * k);
    }
    Ok(v)
}

fn sign_extend(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn fmt_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("-0x{:x}", (-v) as u64)
    } else {
        format!("0x{:x}", v as u64)
    }
}

// ---------------------------------------------------------------- x86-64

const REG64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const REG32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d",
];
const REG16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
    "r14w", "r15w",
];
const REG8_REX: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
    "r13b", "r14b", "r15b",
];
const REG8: [&str; 16] = [
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b",
    "r14b", "r15b",
];

fn reg_name(idx: usize, size: usize, has_rex: bool) -> &'static str {
    let idx = idx & 0xf;
    match size {
        8 => REG64[idx],
        4 => REG32[idx],
        2 => REG16[idx],
        _ => {
            if has_rex {
                REG8_REX[idx]
            } else {
                REG8[idx]
            }
        }
    }
}

struct X86 {
    bytes: Vec<u8>,
    base: u64,
    pos: usize,
    rex: Option<u8>,
    opsize: usize,
}

impl X86 {
    fn rex_w(&self) -> bool {
        self.rex.map(|r| r & 0x8 != 0).unwrap_or(false)
    }
    fn rex_r(&self) -> usize {
        self.rex.map(|r| ((r >> 2) & 1) as usize * 8).unwrap_or(0)
    }
    fn rex_b(&self) -> usize {
        self.rex.map(|r| (r & 1) as usize * 8).unwrap_or(0)
    }
    fn rex_x(&self) -> usize {
        self.rex.map(|r| ((r >> 1) & 1) as usize * 8).unwrap_or(0)
    }
    fn has_rex(&self) -> bool {
        self.rex.is_some()
    }
    fn data_size(&self) -> usize {
        if self.rex_w() { 8 } else { self.opsize }
    }

    fn take(&mut self, n: usize) -> Result<()> {
        if self.pos + n > self.bytes.len() {
            return Err(err_trunc(self.pos));
        }
        self.pos += n;
        Ok(())
    }

    fn byte(&mut self) -> Result<u8> {
        let b = get(&self.bytes, self.pos)?;
        self.pos += 1;
        Ok(b)
    }

    /// Parse a ModRM byte at the current position. Returns (reg index,
    /// rm operand text, size of the rm operand).
    fn modrm(&mut self, size: usize) -> Result<(usize, String, usize)> {
        let b = self.byte()?;
        let mode = (b >> 6) & 3;
        let reg = (((b >> 3) & 7) as usize) + self.rex_r();
        let rm = ((b & 7) as usize) + self.rex_b();
        if mode == 3 {
            return Ok((reg, reg_name(rm, size, self.has_rex()).to_string(), size));
        }
        // Memory operand.
        let mut text = String::new();
        let mut disp: i64 = 0;
        let mut has_disp = false;
        let mut base_reg: Option<usize> = Some(rm);
        if rm & 7 == 4 {
            let sib = self.byte()?;
            let scale = (sib >> 6) & 3;
            let index = (((sib >> 3) & 7) as usize) + self.rex_x();
            let base = ((sib & 7) as usize) + self.rex_b();
            if mode == 0 && (sib & 7) == 5 {
                base_reg = None;
                disp = get_u32(&self.bytes, self.pos)? as i32 as i64;
                self.take(4)?;
                has_disp = true;
            } else {
                base_reg = Some(base);
                if index != 4 {
                    text.push_str(&format!("{}*{}", reg_name(index, 8, false), 1u64 << scale));
                }
            }
        } else if mode == 0 && rm & 7 == 5 {
            // RIP-relative.
            let d = get_u32(&self.bytes, self.pos)? as i32 as i64;
            self.take(4)?;
            let target = (self.base + self.pos as u64).wrapping_add(d as u64);
            return Ok((reg, format!("[rip + {:#x}]", target), 8));
        }
        match mode {
            1 => {
                disp = get(&self.bytes, self.pos)? as i8 as i64;
                self.take(1)?;
                has_disp = true;
            }
            2 => {
                disp = get_u32(&self.bytes, self.pos)? as i32 as i64;
                self.take(4)?;
                has_disp = true;
            }
            _ => {}
        }
        let mut parts: Vec<String> = Vec::new();
        if let Some(b) = base_reg {
            parts.push(reg_name(b, 8, false).to_string());
        }
        if !text.is_empty() {
            parts.push(text);
        }
        if has_disp && disp != 0 {
            parts.push(format!("{:#x}", disp.unsigned_abs()));
            if disp < 0 {
                // Render as base - disp instead of base + -disp.
                let joined = parts[..parts.len() - 1].join(" + ");
                let s = if joined.is_empty() {
                    format!("-{:#x}", disp.unsigned_abs())
                } else {
                    format!("{} - {:#x}", joined, disp.unsigned_abs())
                };
                return Ok((reg, format!("[{}]", s), size));
            }
        }
        Ok((reg, format!("[{}]", parts.join(" + ")), size))
    }

    fn finish(&self, mnemonic: &str, operands: String, ty: InsnType) -> Instruction {
        let mut insn = Instruction::new(
            self.base,
            self.bytes[..self.pos].to_vec(),
            mnemonic,
            operands,
        );
        insn.ty = ty;
        insn
    }

    fn finish_branch(&self, mnemonic: &str, rel: i64, ty: InsnType) -> Instruction {
        let target = (self.base + self.pos as u64).wrapping_add(rel as u64);
        let mut insn = self.finish(mnemonic, format!("{:#x}", target), ty);
        insn.branch_target = Some(target);
        insn
    }
}

const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
    "jle", "jg",
];

const GROUP1: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];

fn decode_x86_64(bytes: &[u8], base: u64) -> Result<Instruction> {
    if bytes.is_empty() {
        return Err(err_trunc(0));
    }
    let mut d = X86 {
        bytes: bytes.to_vec(),
        base,
        pos: 0,
        rex: None,
        opsize: 4,
    };
    loop {
        let b = d.byte()?;
        match b {
            0x40..=0x4f => d.rex = Some(b),
            0x66 => d.opsize = 2,
            0x67 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 => {}
            0xf0 | 0xf2 | 0xf3 => {}
            _ => {
                return decode_x86_64_opcode(&mut d, b);
            }
        }
    }
}

fn two_reg_op(
    d: &mut X86,
    mnemonic: &str,
    dir_rm_first: bool,
    ty: InsnType,
) -> Result<Instruction> {
    let size = d.data_size();
    let (reg, rm, _) = d.modrm(size)?;
    let ops = if dir_rm_first {
        format!("{}, {}", rm, reg_name(reg, size, d.has_rex()))
    } else {
        format!("{}, {}", reg_name(reg, size, d.has_rex()), rm)
    };
    Ok(d.finish(mnemonic, ops, ty))
}

fn decode_x86_64_opcode(d: &mut X86, op: u8) -> Result<Instruction> {
    let size = d.data_size();
    match op {
        0x90 => Ok(d.finish("nop", String::new(), InsnType::Nop)),
        0xc3 => Ok(d.finish("ret", String::new(), InsnType::Ret)),
        0xc9 => Ok(d.finish("leave", String::new(), InsnType::Other)),
        0xcc => Ok(d.finish("int3", String::new(), InsnType::Interrupt)),
        0xf4 => Ok(d.finish("hlt", String::new(), InsnType::Interrupt)),
        0x99 => Ok(d.finish(
            if d.rex_w() { "cqo" } else { "cdq" },
            String::new(),
            InsnType::Other,
        )),
        0x98 => Ok(d.finish(
            if d.rex_w() { "cdqe" } else { "cwde" },
            String::new(),
            InsnType::Other,
        )),
        0xc2 => {
            let imm = get_u16(&d.bytes, d.pos)?;
            d.take(2)?;
            Ok(d.finish("ret", format!("{:#x}", imm), InsnType::Ret))
        }
        0xcd => {
            let imm = d.byte()?;
            Ok(d.finish("int", format!("{:#x}", imm), InsnType::Interrupt))
        }
        0x50..=0x57 => {
            let r = ((op & 7) as usize) + d.rex_b();
            Ok(d.finish("push", reg_name(r, 8, false).to_string(), InsnType::Push))
        }
        0x58..=0x5f => {
            let r = ((op & 7) as usize) + d.rex_b();
            Ok(d.finish("pop", reg_name(r, 8, false).to_string(), InsnType::Pop))
        }
        0x68 => {
            let imm = get_u32(&d.bytes, d.pos)? as i32;
            d.take(4)?;
            Ok(d.finish("push", format!("{:#x}", imm), InsnType::Push))
        }
        0x6a => {
            let imm = d.byte()? as i8;
            Ok(d.finish("push", format!("{:#x}", imm), InsnType::Push))
        }
        0x70..=0x7f => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch(JCC[(op & 0xf) as usize], rel, InsnType::Jcc))
        }
        0xe8 => {
            let rel = get_u32(&d.bytes, d.pos)? as i32 as i64;
            d.take(4)?;
            Ok(d.finish_branch("call", rel, InsnType::Call))
        }
        0xe9 => {
            let rel = get_u32(&d.bytes, d.pos)? as i32 as i64;
            d.take(4)?;
            Ok(d.finish_branch("jmp", rel, InsnType::Jmp))
        }
        0xeb => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch("jmp", rel, InsnType::Jmp))
        }
        0xe0 => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch("loopne", rel, InsnType::Jcc))
        }
        0xe1 => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch("loope", rel, InsnType::Jcc))
        }
        0xe2 => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch("loop", rel, InsnType::Jcc))
        }
        0xe3 => {
            let rel = d.byte()? as i8 as i64;
            Ok(d.finish_branch("jrcxz", rel, InsnType::Jcc))
        }
        0x01 => two_reg_op(d, "add", true, InsnType::Add),
        0x03 => two_reg_op(d, "add", false, InsnType::Add),
        0x09 => two_reg_op(d, "or", true, InsnType::Or),
        0x0b => two_reg_op(d, "or", false, InsnType::Or),
        0x11 => two_reg_op(d, "adc", true, InsnType::Add),
        0x13 => two_reg_op(d, "adc", false, InsnType::Add),
        0x19 => two_reg_op(d, "sbb", true, InsnType::Sub),
        0x1b => two_reg_op(d, "sbb", false, InsnType::Sub),
        0x21 => two_reg_op(d, "and", true, InsnType::And),
        0x23 => two_reg_op(d, "and", false, InsnType::And),
        0x29 => two_reg_op(d, "sub", true, InsnType::Sub),
        0x2b => two_reg_op(d, "sub", false, InsnType::Sub),
        0x31 => two_reg_op(d, "xor", true, InsnType::Xor),
        0x33 => two_reg_op(d, "xor", false, InsnType::Xor),
        0x39 => two_reg_op(d, "cmp", true, InsnType::Cmp),
        0x3b => two_reg_op(d, "cmp", false, InsnType::Cmp),
        0x85 => two_reg_op(d, "test", true, InsnType::Test),
        0x89 => two_reg_op(d, "mov", true, InsnType::Mov),
        0x8b => two_reg_op(d, "mov", false, InsnType::Mov),
        0x8d => {
            let (reg, rm, _) = d.modrm(size)?;
            Ok(d.finish(
                "lea",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Lea,
            ))
        }
        0x63 => {
            let (reg, rm, _) = d.modrm(size)?;
            Ok(d.finish(
                "movsxd",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        0x86 => {
            let (reg, rm, _) = d.modrm(1)?;
            Ok(d.finish(
                "xchg",
                format!("{}, {}", rm, reg_name(reg, 1, d.has_rex())),
                InsnType::Mov,
            ))
        }
        0x87 => {
            let (reg, rm, _) = d.modrm(size)?;
            Ok(d.finish(
                "xchg",
                format!("{}, {}", rm, reg_name(reg, size, d.has_rex())),
                InsnType::Mov,
            ))
        }
        0x80 | 0x81 | 0x83 => {
            let (reg, rm, _) = d.modrm(size)?;
            let mnemonic = GROUP1[reg & 7];
            let ty = match mnemonic {
                "cmp" => InsnType::Cmp,
                "add" => InsnType::Add,
                "sub" => InsnType::Sub,
                "xor" => InsnType::Xor,
                "and" => InsnType::And,
                "or" => InsnType::Or,
                _ => InsnType::Other,
            };
            let imm: i64 = match op {
                0x80 => d.byte()? as i8 as i64,
                0x81 => {
                    let v = get_u32(&d.bytes, d.pos)? as i32 as i64;
                    d.take(4)?;
                    v
                }
                _ => d.byte()? as i8 as i64,
            };
            Ok(d.finish(mnemonic, format!("{}, {:#x}", rm, imm), ty))
        }
        0xc0 | 0xc1 => {
            let (reg, rm, _) = d.modrm(size)?;
            let names = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
            let imm = d.byte()?;
            Ok(d.finish(names[reg & 7], format!("{}, {:#x}", rm, imm), InsnType::Shl))
        }
        0xd0..=0xd3 => {
            let sz = if op & 1 == 0 { 1 } else { size };
            let (reg, rm, _) = d.modrm(sz)?;
            let names = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
            let count = if op & 2 == 0 {
                "1".to_string()
            } else {
                "cl".to_string()
            };
            Ok(d.finish(names[reg & 7], format!("{}, {}", rm, count), InsnType::Shl))
        }
        0xc6 => {
            let (reg, rm, _) = d.modrm(1)?;
            if reg & 7 != 0 {
                return Err(Error::UnsupportedInstruction(format!(
                    "opcode 0xc6 /{}",
                    reg & 7
                )));
            }
            let imm = d.byte()?;
            Ok(d.finish("mov", format!("{}, {:#x}", rm, imm), InsnType::Mov))
        }
        0xc7 => {
            let (reg, rm, _) = d.modrm(size)?;
            if reg & 7 != 0 {
                return Err(Error::UnsupportedInstruction(format!(
                    "opcode 0xc7 /{}",
                    reg & 7
                )));
            }
            let imm = if size == 8 {
                get_u32(&d.bytes, d.pos)? as i32 as i64
            } else if size == 2 {
                get_u16(&d.bytes, d.pos)? as i16 as i64
            } else {
                get_u32(&d.bytes, d.pos)? as i32 as i64
            };
            d.take(if size == 2 { 2 } else { 4 })?;
            Ok(d.finish("mov", format!("{}, {:#x}", rm, imm), InsnType::Mov))
        }
        0xf6 | 0xf7 => {
            let sz = if op == 0xf6 { 1 } else { size };
            let (reg, rm, _) = d.modrm(sz)?;
            let (mnemonic, ty) = match reg & 7 {
                0 => ("test", InsnType::Test),
                2 => ("not", InsnType::Not),
                3 => ("neg", InsnType::Neg),
                4 => ("mul", InsnType::Mul),
                5 => ("imul", InsnType::Mul),
                6 => ("div", InsnType::Div),
                7 => ("idiv", InsnType::Div),
                _ => {
                    return Err(Error::UnsupportedInstruction(format!(
                        "opcode {:#x} /{}",
                        op,
                        reg & 7
                    )));
                }
            };
            if reg & 7 == 0 {
                let imm = if sz == 1 {
                    d.byte()? as i64
                } else {
                    let v = get_u32(&d.bytes, d.pos)? as i32 as i64;
                    d.take(4)?;
                    v
                };
                Ok(d.finish(mnemonic, format!("{}, {:#x}", rm, imm), ty))
            } else {
                Ok(d.finish(mnemonic, rm, ty))
            }
        }
        0xfe => {
            let (reg, rm, _) = d.modrm(1)?;
            match reg & 7 {
                0 => Ok(d.finish("inc", rm, InsnType::Add)),
                1 => Ok(d.finish("dec", rm, InsnType::Sub)),
                _ => Err(Error::UnsupportedInstruction(format!(
                    "opcode 0xfe /{}",
                    reg & 7
                ))),
            }
        }
        0xff => {
            let (reg, rm, _) = d.modrm(size)?;
            match reg & 7 {
                0 => Ok(d.finish("inc", rm, InsnType::Add)),
                1 => Ok(d.finish("dec", rm, InsnType::Sub)),
                2 => Ok(d.finish("call", rm, InsnType::Call)),
                4 => Ok(d.finish("jmp", rm, InsnType::Jmp)),
                6 => Ok(d.finish("push", rm, InsnType::Push)),
                _ => Err(Error::UnsupportedInstruction(format!(
                    "opcode 0xff /{}",
                    reg & 7
                ))),
            }
        }
        0x8f => {
            let (reg, rm, _) = d.modrm(size)?;
            if reg & 7 != 0 {
                return Err(Error::UnsupportedInstruction("opcode 0x8f".to_string()));
            }
            Ok(d.finish("pop", rm, InsnType::Pop))
        }
        0x69 | 0x6b => {
            let (reg, rm, _) = d.modrm(size)?;
            let imm: i64 = if op == 0x6b {
                d.byte()? as i8 as i64
            } else {
                let v = get_u32(&d.bytes, d.pos)? as i32 as i64;
                d.take(4)?;
                v
            };
            Ok(d.finish(
                "imul",
                format!("{}, {}, {:#x}", reg_name(reg, size, d.has_rex()), rm, imm),
                InsnType::Mul,
            ))
        }
        0xb0..=0xb7 => {
            let r = ((op & 7) as usize) + d.rex_b();
            let imm = d.byte()?;
            Ok(d.finish(
                "mov",
                format!("{}, {:#x}", reg_name(r, 1, d.has_rex()), imm),
                InsnType::Mov,
            ))
        }
        0xb8..=0xbf => {
            let r = ((op & 7) as usize) + d.rex_b();
            let imm: u64 = if size == 8 {
                get_u64(&d.bytes, d.pos)?
            } else if size == 2 {
                get_u16(&d.bytes, d.pos)? as u64
            } else {
                get_u32(&d.bytes, d.pos)? as u64
            };
            d.take(size)?;
            Ok(d.finish(
                "mov",
                format!("{}, {:#x}", reg_name(r, size, d.has_rex()), imm),
                InsnType::Mov,
            ))
        }
        0x0f => decode_x86_64_0f(d),
        _ => Err(Error::UnsupportedInstruction(format!("opcode {:#x}", op))),
    }
}

fn decode_x86_64_0f(d: &mut X86) -> Result<Instruction> {
    let op = d.byte()?;
    let size = d.data_size();
    match op {
        0x05 => Ok(d.finish("syscall", String::new(), InsnType::Syscall)),
        0x0b => Ok(d.finish("ud2", String::new(), InsnType::Interrupt)),
        0x1f => {
            let (_, rm, _) = d.modrm(size)?;
            let _ = rm;
            Ok(d.finish("nop", String::new(), InsnType::Nop))
        }
        0x80..=0x8f => {
            let rel = get_u32(&d.bytes, d.pos)? as i32 as i64;
            d.take(4)?;
            Ok(d.finish_branch(JCC[(op & 0xf) as usize], rel, InsnType::Jcc))
        }
        0xaf => {
            let (reg, rm, _) = d.modrm(size)?;
            Ok(d.finish(
                "imul",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mul,
            ))
        }
        0xb6 => {
            let (reg, rm, _) = d.modrm(1)?;
            Ok(d.finish(
                "movzx",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        0xb7 => {
            let (reg, rm, _) = d.modrm(2)?;
            Ok(d.finish(
                "movzx",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        0xbe => {
            let (reg, rm, _) = d.modrm(1)?;
            Ok(d.finish(
                "movsx",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        0xbf => {
            let (reg, rm, _) = d.modrm(2)?;
            Ok(d.finish(
                "movsx",
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        0x44..=0x4f => {
            let names = [
                "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova",
                "cmovs", "cmovns", "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg",
            ];
            let (reg, rm, _) = d.modrm(size)?;
            Ok(d.finish(
                names[(op & 0xf) as usize],
                format!("{}, {}", reg_name(reg, size, d.has_rex()), rm),
                InsnType::Mov,
            ))
        }
        _ => Err(Error::UnsupportedInstruction(format!(
            "opcode 0x0f {:#x}",
            op
        ))),
    }
}

// ---------------------------------------------------------------- AArch64

fn a64_reg(idx: u32, wide: bool) -> String {
    if idx == 31 {
        if wide {
            "sp".to_string()
        } else {
            "wsp".to_string()
        }
    } else if wide {
        format!("x{}", idx)
    } else {
        format!("w{}", idx)
    }
}

fn a64_reg_or_zr(idx: u32, wide: bool) -> String {
    if idx == 31 {
        if wide {
            "xzr".to_string()
        } else {
            "wzr".to_string()
        }
    } else if wide {
        format!("x{}", idx)
    } else {
        format!("w{}", idx)
    }
}

const A64_COND: [&str; 16] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

fn decode_aarch64(bytes: &[u8], base: u64) -> Result<Instruction> {
    if bytes.len() < 4 {
        return Err(err_trunc(bytes.len()));
    }
    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let raw = bytes[..4].to_vec();
    let mk = |mnemonic: &str, operands: String, ty: InsnType| {
        let mut insn = Instruction::new(base, raw.clone(), mnemonic, operands);
        insn.ty = ty;
        insn
    };
    let mk_branch = |mnemonic: &str, target: u64, ty: InsnType| {
        let mut insn = mk(mnemonic, format!("{:#x}", target), ty);
        insn.branch_target = Some(target);
        insn
    };
    if w == 0xd503201f {
        return Ok(mk("nop", String::new(), InsnType::Nop));
    }
    if w & 0xffff_fc1f == 0xd65f_0000 {
        let rn = (w >> 5) & 0x1f;
        return Ok(mk("ret", a64_reg_or_zr(rn, true), InsnType::Ret));
    }
    if w & 0xffff_fc1f == 0xd61f_0000 {
        let rn = (w >> 5) & 0x1f;
        return Ok(mk("br", a64_reg(rn, true), InsnType::Jmp));
    }
    if w & 0xffff_fc1f == 0xd63f_0000 {
        let rn = (w >> 5) & 0x1f;
        return Ok(mk("blr", a64_reg(rn, true), InsnType::Call));
    }
    if w & 0xfc00_0000 == 0x1400_0000 {
        let imm = sign_extend((w & 0x03ff_ffff) as u64, 26) << 2;
        let target = base.wrapping_add(imm as u64);
        return Ok(mk_branch("b", target, InsnType::Jmp));
    }
    if w & 0xfc00_0000 == 0x9400_0000 {
        let imm = sign_extend((w & 0x03ff_ffff) as u64, 26) << 2;
        let target = base.wrapping_add(imm as u64);
        return Ok(mk_branch("bl", target, InsnType::Call));
    }
    if w & 0xff00_0010 == 0x5400_0000 {
        let imm = sign_extend(((w >> 5) & 0x7_ffff) as u64, 19) << 2;
        let cond = A64_COND[(w & 0xf) as usize];
        let target = base.wrapping_add(imm as u64);
        return Ok(mk_branch(&format!("b.{}", cond), target, InsnType::Jcc));
    }
    if w & 0x7f00_0000 == 0x3400_0000 || w & 0x7f00_0000 == 0x3500_0000 {
        let is_cbnz = w & 0x0100_0000 != 0;
        let wide = w & 0x8000_0000 != 0;
        let imm = sign_extend(((w >> 5) & 0x7_ffff) as u64, 19) << 2;
        let rt = w & 0x1f;
        let target = base.wrapping_add(imm as u64);
        return Ok(
            mk_branch(if is_cbnz { "cbnz" } else { "cbz" }, target, InsnType::Jcc)
                .with_operands_first(a64_reg_or_zr(rt, wide), target),
        );
    }
    if w & 0x7f00_0000 == 0x3600_0000 || w & 0x7f00_0000 == 0x3700_0000 {
        let is_tbnz = w & 0x0100_0000 != 0;
        let imm = sign_extend(((w >> 5) & 0x3fff) as u64, 14) << 2;
        let rt = w & 0x1f;
        let bit = ((w >> 19) & 0x20) | ((w >> 31) & 0x1f);
        let target = base.wrapping_add(imm as u64);
        let mut insn = mk_branch(if is_tbnz { "tbnz" } else { "tbz" }, target, InsnType::Jcc);
        insn.operands = format!("{}, #{}, {:#x}", a64_reg_or_zr(rt, true), bit, target);
        return Ok(insn);
    }
    if w & 0xffe0_001f == 0xd400_0001 {
        let imm = (w >> 5) & 0xffff;
        return Ok(mk("svc", format!("#{}", imm), InsnType::Syscall));
    }
    if w & 0xff00_0000 == 0x1000_0000 || w & 0xff00_0000 == 0x9000_0000 {
        let is_adrp = w & 0x8000_0000 != 0;
        let rd = w & 0x1f;
        let immlo = ((w >> 29) & 3) as i64;
        let immhi = sign_extend(((w >> 5) & 0x7_ffff) as u64, 19);
        let imm = (immhi << 2) | immlo;
        let target = if is_adrp {
            (base & !0xfff).wrapping_add(((imm as u64) << 12) & 0xffff_ffff_ffff_f000)
        } else {
            base.wrapping_add(imm as u64)
        };
        return Ok(mk(
            if is_adrp { "adrp" } else { "adr" },
            format!("{}, {:#x}", a64_reg(rd, true), target),
            InsnType::Lea,
        ));
    }
    if w & 0xff80_0000 == 0xd280_0000
        || w & 0xff80_0000 == 0xf280_0000
        || w & 0xff80_0000 == 0x9280_0000
    {
        let (mnemonic, ty) = if w & 0xff80_0000 == 0xd280_0000 {
            ("movz", InsnType::Mov)
        } else if w & 0xff80_0000 == 0xf280_0000 {
            ("movk", InsnType::Mov)
        } else {
            ("movn", InsnType::Mov)
        };
        let wide = w & 0x8000_0000 != 0;
        let rd = w & 0x1f;
        let imm = (w >> 5) & 0xffff;
        let shift = ((w >> 21) & 3) * 16;
        let ops = if shift == 0 {
            format!("{}, #{:#x}", a64_reg(rd, wide), imm)
        } else {
            format!("{}, #{:#x}, lsl #{}", a64_reg(rd, wide), imm, shift)
        };
        return Ok(mk(mnemonic, ops, ty));
    }
    // add/sub (immediate), including cmp/cmn aliases when rd is 31.
    if w & 0xff80_0000 == 0x1100_0000
        || w & 0xff80_0000 == 0x9100_0000
        || w & 0xff80_0000 == 0x5100_0000
        || w & 0xff80_0000 == 0xd100_0000
    {
        let wide = w & 0x8000_0000 != 0;
        let is_sub = w & 0x4000_0000 != 0;
        let rd = w & 0x1f;
        let rn = (w >> 5) & 0x1f;
        let mut imm = ((w >> 10) & 0xfff) as u64;
        if w & 0x0040_0000 != 0 {
            imm <<= 12;
        }
        if rd == 31 {
            let mnemonic = if is_sub { "cmp" } else { "cmn" };
            return Ok(mk(
                mnemonic,
                format!("{}, #{:#x}", a64_reg_or_zr(rn, wide), imm),
                InsnType::Cmp,
            ));
        }
        let mnemonic = if is_sub { "sub" } else { "add" };
        let ty = if is_sub { InsnType::Sub } else { InsnType::Add };
        return Ok(mk(
            mnemonic,
            format!(
                "{}, {}, #{:#x}",
                a64_reg(rd, wide),
                a64_reg_or_zr(rn, wide),
                imm
            ),
            ty,
        ));
    }
    // add/sub (shifted register).
    if w & 0xff20_0000 == 0x0b00_0000
        || w & 0xff20_0000 == 0x8b00_0000
        || w & 0xff20_0000 == 0x4b00_0000
        || w & 0xff20_0000 == 0xcb00_0000
    {
        let wide = w & 0x8000_0000 != 0;
        let is_sub = w & 0x4000_0000 != 0;
        let rd = w & 0x1f;
        let rn = (w >> 5) & 0x1f;
        let rm = (w >> 16) & 0x1f;
        let shift_kind = ["lsl", "lsr", "asr", "ror"][(w >> 22 & 3) as usize];
        let shift = (w >> 10) & 0x3f;
        if rd == 31 {
            let mnemonic = if is_sub { "cmp" } else { "cmn" };
            return Ok(mk(
                mnemonic,
                format!("{}, {}", a64_reg_or_zr(rn, wide), a64_reg_or_zr(rm, wide)),
                InsnType::Cmp,
            ));
        }
        let mnemonic = if is_sub { "sub" } else { "add" };
        let ty = if is_sub { InsnType::Sub } else { InsnType::Add };
        let ops = if shift == 0 {
            format!(
                "{}, {}, {}",
                a64_reg(rd, wide),
                a64_reg_or_zr(rn, wide),
                a64_reg_or_zr(rm, wide)
            )
        } else {
            format!(
                "{}, {}, {}, {} #{}",
                a64_reg(rd, wide),
                a64_reg_or_zr(rn, wide),
                a64_reg_or_zr(rm, wide),
                shift_kind,
                shift
            )
        };
        return Ok(mk(mnemonic, ops, ty));
    }
    // ldr/str (unsigned offset).
    if w & 0xffc0_0000 == 0x3900_0000
        || w & 0xffc0_0000 == 0x3940_0000
        || w & 0xffc0_0000 == 0x7900_0000
        || w & 0xffc0_0000 == 0x7940_0000
        || w & 0xffc0_0000 == 0xb900_0000
        || w & 0xffc0_0000 == 0xb940_0000
        || w & 0xffc0_0000 == 0xf900_0000
        || w & 0xffc0_0000 == 0xf940_0000
    {
        let size = (w >> 30) & 3;
        let is_load = w & 0x0040_0000 != 0;
        let wide = size >= 2;
        let rt = w & 0x1f;
        let rn = (w >> 5) & 0x1f;
        let scale: u32 = 1 << size;
        let imm = (((w >> 10) & 0xfff) as u64) * (scale as u64);
        let mnemonic = if is_load { "ldr" } else { "str" };
        let ty = if is_load {
            InsnType::Load
        } else {
            InsnType::Store
        };
        return Ok(mk(
            mnemonic,
            format!(
                "{}, [{}, #{:#x}]",
                a64_reg(rt, wide),
                a64_reg(rn, true),
                imm
            ),
            ty,
        ));
    }
    // ldp/stp (signed offset, pre-index, post-index).
    if w & 0xffc0_0000 == 0x2800_0000
        || w & 0xffc0_0000 == 0x2840_0000
        || w & 0xffc0_0000 == 0x2880_0000
        || w & 0xffc0_0000 == 0x28c0_0000
        || w & 0xffc0_0000 == 0x2900_0000
        || w & 0xffc0_0000 == 0x2940_0000
        || w & 0xffc0_0000 == 0x2980_0000
        || w & 0xffc0_0000 == 0x29c0_0000
        || w & 0xffc0_0000 == 0xa800_0000
        || w & 0xffc0_0000 == 0xa840_0000
        || w & 0xffc0_0000 == 0xa880_0000
        || w & 0xffc0_0000 == 0xa8c0_0000
        || w & 0xffc0_0000 == 0xa900_0000
        || w & 0xffc0_0000 == 0xa940_0000
        || w & 0xffc0_0000 == 0xa980_0000
        || w & 0xffc0_0000 == 0xa9c0_0000
    {
        let wide = w & 0x8000_0000 != 0;
        let is_load = w & 0x0040_0000 != 0;
        let rt = w & 0x1f;
        let rt2 = (w >> 10) & 0x1f;
        let rn = (w >> 5) & 0x1f;
        let scale: i64 = if wide { 8 } else { 4 };
        let imm = sign_extend(((w >> 15) & 0x7f) as u64, 7) * scale;
        let mnemonic = if is_load { "ldp" } else { "stp" };
        let ty = if is_load {
            InsnType::Load
        } else {
            InsnType::Store
        };
        let mode = (w >> 23) & 0x3;
        let (mnemonic, operands) = match mode {
            0 => (
                if is_load { "ldnp" } else { "stnp" },
                format!(
                    "{}, {}, [{}, #{}]",
                    a64_reg(rt, wide),
                    a64_reg(rt2, wide),
                    a64_reg(rn, true),
                    fmt_signed_hex(imm)
                ),
            ),
            1 => (
                mnemonic,
                format!(
                    "{}, {}, [{}], #{}",
                    a64_reg(rt, wide),
                    a64_reg(rt2, wide),
                    a64_reg(rn, true),
                    fmt_signed_hex(imm)
                ),
            ),
            3 => (
                mnemonic,
                format!(
                    "{}, {}, [{}, #{}]!",
                    a64_reg(rt, wide),
                    a64_reg(rt2, wide),
                    a64_reg(rn, true),
                    fmt_signed_hex(imm)
                ),
            ),
            _ => (
                mnemonic,
                format!(
                    "{}, {}, [{}, #{}]",
                    a64_reg(rt, wide),
                    a64_reg(rt2, wide),
                    a64_reg(rn, true),
                    fmt_signed_hex(imm)
                ),
            ),
        };
        return Ok(mk(mnemonic, operands, ty));
    }
    Err(Error::UnsupportedInstruction(format!(
        "aarch64 word {:#010x}",
        w
    )))
}

trait WithOperandsFirst {
    fn with_operands_first(self, reg: String, target: u64) -> Instruction;
}

impl WithOperandsFirst for Instruction {
    fn with_operands_first(mut self, reg: String, target: u64) -> Instruction {
        self.operands = format!("{}, {:#x}", reg, target);
        self
    }
}

// ---------------------------------------------------------------- 6502
//
// The full 256-opcode table (official + unofficial) and operand
// formats follow the reference's `libr/arch/p/6502/6502dis.inc.c`:
// immediates print `#0xNN`, zero page `0xNN`, absolute `0xNNNN`,
// indirect `(0xNNNN)`, and branch targets wrap to 16 bits and print
// as `0xNNNNNN`.

const M6502_IMP: u8 = 0;
const M6502_ACC: u8 = 1;
const M6502_IMM: u8 = 2;
const M6502_ZP: u8 = 3;
const M6502_ZPX: u8 = 4;
const M6502_ZPY: u8 = 5;
const M6502_ABS: u8 = 6;
const M6502_ABSX: u8 = 7;
const M6502_ABSY: u8 = 8;
const M6502_IND: u8 = 9;
const M6502_INDX: u8 = 10;
const M6502_INDY: u8 = 11;
const M6502_REL: u8 = 12;

const OP6502: [(&str, u8); 256] = [
    ("brk", M6502_IMP),
    ("ora", M6502_INDX),
    ("hlt", M6502_IMP),
    ("slo", M6502_INDX),
    ("nop", M6502_ZP),
    ("ora", M6502_ZP),
    ("asl", M6502_ZP),
    ("slo", M6502_ZP),
    ("php", M6502_IMP),
    ("ora", M6502_IMM),
    ("asl", M6502_ACC),
    ("anc", M6502_IMM),
    ("nop", M6502_ABS),
    ("ora", M6502_ABS),
    ("asl", M6502_ABS),
    ("slo", M6502_ABS),
    ("bpl", M6502_REL),
    ("ora", M6502_INDY),
    ("hlt", M6502_IMP),
    ("slo", M6502_INDY),
    ("nop", M6502_ZPX),
    ("ora", M6502_ZPX),
    ("asl", M6502_ZPX),
    ("slo", M6502_ZPX),
    ("clc", M6502_IMP),
    ("ora", M6502_ABSY),
    ("nop", M6502_IMP),
    ("slo", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("ora", M6502_ABSX),
    ("asl", M6502_ABSX),
    ("slo", M6502_ABSX),
    ("jsr", M6502_ABS),
    ("and", M6502_INDX),
    ("hlt", M6502_IMP),
    ("rla", M6502_INDX),
    ("bit", M6502_ZP),
    ("and", M6502_ZP),
    ("rol", M6502_ZP),
    ("rla", M6502_ZP),
    ("plp", M6502_IMP),
    ("and", M6502_IMM),
    ("rol", M6502_ACC),
    ("anc", M6502_IMM),
    ("bit", M6502_ABS),
    ("and", M6502_ABS),
    ("rol", M6502_ABS),
    ("rla", M6502_ABS),
    ("bmi", M6502_REL),
    ("and", M6502_INDY),
    ("hlt", M6502_IMP),
    ("rla", M6502_INDY),
    ("nop", M6502_ZPX),
    ("and", M6502_ZPX),
    ("rol", M6502_ZPX),
    ("rla", M6502_ZPX),
    ("sec", M6502_IMP),
    ("and", M6502_ABSY),
    ("nop", M6502_IMP),
    ("rla", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("and", M6502_ABSX),
    ("rol", M6502_ABSX),
    ("rla", M6502_ABSX),
    ("rti", M6502_IMP),
    ("eor", M6502_INDX),
    ("hlt", M6502_IMP),
    ("sre", M6502_INDX),
    ("nop", M6502_ZP),
    ("eor", M6502_ZP),
    ("lsr", M6502_ZP),
    ("sre", M6502_ZP),
    ("pha", M6502_IMP),
    ("eor", M6502_IMM),
    ("lsr", M6502_ACC),
    ("asr", M6502_IMM),
    ("jmp", M6502_ABS),
    ("eor", M6502_ABS),
    ("lsr", M6502_ABS),
    ("sre", M6502_ABS),
    ("bvc", M6502_REL),
    ("eor", M6502_INDY),
    ("hlt", M6502_IMP),
    ("sre", M6502_INDY),
    ("nop", M6502_ZPX),
    ("eor", M6502_ZPX),
    ("lsr", M6502_ZPX),
    ("sre", M6502_ZPX),
    ("cli", M6502_IMP),
    ("eor", M6502_ABSY),
    ("nop", M6502_IMP),
    ("sre", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("eor", M6502_ABSX),
    ("lsr", M6502_ABSX),
    ("sre", M6502_ABSX),
    ("rts", M6502_IMP),
    ("adc", M6502_INDX),
    ("hlt", M6502_IMP),
    ("rra", M6502_INDX),
    ("nop", M6502_ZP),
    ("adc", M6502_ZP),
    ("ror", M6502_ZP),
    ("rra", M6502_ZP),
    ("pla", M6502_IMP),
    ("adc", M6502_IMM),
    ("ror", M6502_ACC),
    ("arr", M6502_IMM),
    ("jmp", M6502_IND),
    ("adc", M6502_ABS),
    ("ror", M6502_ABS),
    ("rra", M6502_ABS),
    ("bvs", M6502_REL),
    ("adc", M6502_INDY),
    ("hlt", M6502_IMP),
    ("rra", M6502_INDY),
    ("nop", M6502_ZPX),
    ("adc", M6502_ZPX),
    ("ror", M6502_ZPX),
    ("rra", M6502_ZPX),
    ("sei", M6502_IMP),
    ("adc", M6502_ABSY),
    ("nop", M6502_IMP),
    ("rra", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("adc", M6502_ABSX),
    ("ror", M6502_ABSX),
    ("rra", M6502_ABSX),
    ("nop", M6502_IMM),
    ("sta", M6502_INDX),
    ("nop", M6502_IMM),
    ("sax", M6502_INDX),
    ("sty", M6502_ZP),
    ("sta", M6502_ZP),
    ("stx", M6502_ZP),
    ("sax", M6502_ZP),
    ("dey", M6502_IMP),
    ("nop", M6502_IMM),
    ("txa", M6502_IMP),
    ("ane", M6502_IMM),
    ("sty", M6502_ABS),
    ("sta", M6502_ABS),
    ("stx", M6502_ABS),
    ("sax", M6502_ABS),
    ("bcc", M6502_REL),
    ("sta", M6502_INDY),
    ("hlt", M6502_IMP),
    ("sha", M6502_INDY),
    ("sty", M6502_ZPX),
    ("sta", M6502_ZPX),
    ("stx", M6502_ZPY),
    ("sax", M6502_ZPY),
    ("tya", M6502_IMP),
    ("sta", M6502_ABSY),
    ("txs", M6502_IMP),
    ("shs", M6502_ABSY),
    ("shy", M6502_ABSX),
    ("sta", M6502_ABSX),
    ("shx", M6502_ABSY),
    ("sha", M6502_ABSY),
    ("ldy", M6502_IMM),
    ("lda", M6502_INDX),
    ("ldx", M6502_IMM),
    ("lax", M6502_INDX),
    ("ldy", M6502_ZP),
    ("lda", M6502_ZP),
    ("ldx", M6502_ZP),
    ("lax", M6502_ZP),
    ("tay", M6502_IMP),
    ("lda", M6502_IMM),
    ("tax", M6502_IMP),
    ("lxa", M6502_IMM),
    ("ldy", M6502_ABS),
    ("lda", M6502_ABS),
    ("ldx", M6502_ABS),
    ("lax", M6502_ABS),
    ("bcs", M6502_REL),
    ("lda", M6502_INDY),
    ("hlt", M6502_IMP),
    ("lax", M6502_INDY),
    ("ldy", M6502_ZPX),
    ("lda", M6502_ZPX),
    ("ldx", M6502_ZPY),
    ("lax", M6502_ZPY),
    ("clv", M6502_IMP),
    ("lda", M6502_ABSY),
    ("tsx", M6502_IMP),
    ("lae", M6502_ABSY),
    ("ldy", M6502_ABSX),
    ("lda", M6502_ABSX),
    ("ldx", M6502_ABSY),
    ("lax", M6502_ABSY),
    ("cpy", M6502_IMM),
    ("cmp", M6502_INDX),
    ("nop", M6502_IMM),
    ("dcp", M6502_INDX),
    ("cpy", M6502_ZP),
    ("cmp", M6502_ZP),
    ("dec", M6502_ZP),
    ("dcp", M6502_ZP),
    ("iny", M6502_IMP),
    ("cmp", M6502_IMM),
    ("dex", M6502_IMP),
    ("sbx", M6502_IMM),
    ("cpy", M6502_ABS),
    ("cmp", M6502_ABS),
    ("dec", M6502_ABS),
    ("dcp", M6502_ABS),
    ("bne", M6502_REL),
    ("cmp", M6502_INDY),
    ("hlt", M6502_IMP),
    ("dcp", M6502_INDY),
    ("nop", M6502_ZPX),
    ("cmp", M6502_ZPX),
    ("dec", M6502_ZPX),
    ("dcp", M6502_ZPX),
    ("cld", M6502_IMP),
    ("cmp", M6502_ABSY),
    ("nop", M6502_IMP),
    ("dcp", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("cmp", M6502_ABSX),
    ("dec", M6502_ABSX),
    ("dcp", M6502_ABSX),
    ("cpx", M6502_IMM),
    ("sbc", M6502_INDX),
    ("nop", M6502_IMM),
    ("isb", M6502_INDX),
    ("cpx", M6502_ZP),
    ("sbc", M6502_ZP),
    ("inc", M6502_ZP),
    ("isb", M6502_ZP),
    ("inx", M6502_IMP),
    ("sbc", M6502_IMM),
    ("nop", M6502_IMP),
    ("sbc", M6502_IMM),
    ("cpx", M6502_ABS),
    ("sbc", M6502_ABS),
    ("inc", M6502_ABS),
    ("isb", M6502_ABS),
    ("beq", M6502_REL),
    ("sbc", M6502_INDY),
    ("hlt", M6502_IMP),
    ("isb", M6502_INDY),
    ("nop", M6502_ZPX),
    ("sbc", M6502_ZPX),
    ("inc", M6502_ZPX),
    ("isb", M6502_ZPX),
    ("sed", M6502_IMP),
    ("sbc", M6502_ABSY),
    ("nop", M6502_IMP),
    ("isb", M6502_ABSY),
    ("nop", M6502_ABSX),
    ("sbc", M6502_ABSX),
    ("inc", M6502_ABSX),
    ("isb", M6502_ABSX),
];

// ---------------------------------------------------------------- Intel 8080 / Game Boy
//
// Hand-written decoders transcribed from the reference tables
// (`libr/arch/p/i8080/optable.h`, `libr/arch/p/gb/gb_op_table.h`)
// by target/parity13/gen_arch_tables.py. The reference keeps the
// whole disassembly in one string; here it is split into mnemonic
// + operands at the first space, like decode_m6502/decode_chip8.

// Intel 8080 opcode table, transcribed from the reference
// `libr/arch/p/i8080/optable.h` (i8080_opcodes[256]).
// Each entry: (InsnType, size, name, arg1, arg2); an arg is
// (kind, shift, mask, fmt) where kind 1 = imm8 `0x%02x`,
// kind 2 = imm16 `0x%04x`, kind 3 = in-opcode register
// fmt[(opcode >> shift) & mask], fmt 1=reg 2=rp 3=push_rp 4=rst.
/// One i8080 table argument: (kind, shift, mask, fmt-table id).
type Arg8080 = (u8, u8, u8, u8);
/// One i8080 opcode table entry: (type, size, name, arg1, arg2).
type Op8080 = (InsnType, u8, &'static str, Arg8080, Arg8080);
const OP8080: [Op8080; 256] = [
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lxi", (3, 4, 3, 2), (2, 0, 0, 0)),
    (InsnType::Store, 1, "stax", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Load, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Other, 1, "rlc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "dad", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Load, 1, "ldax", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Mov, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Other, 1, "rrc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lxi", (3, 4, 3, 2), (2, 0, 0, 0)),
    (InsnType::Store, 1, "stax", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Load, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Other, 1, "ral", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "dad", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Load, 1, "ldax", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Mov, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Other, 1, "rar", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lxi", (3, 4, 3, 2), (2, 0, 0, 0)),
    (InsnType::Store, 3, "shld", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Load, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Add, 1, "daa", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "dad", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lhld", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Mov, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Not, 1, "cma", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lxi", (3, 4, 3, 2), (2, 0, 0, 0)),
    (InsnType::Store, 3, "sta", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Load, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Other, 1, "stc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Nop, 1, "nop", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 1, "dad", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Load, 3, "lda", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcx", (3, 4, 3, 2), (0, 0, 0, 0)),
    (InsnType::Add, 1, "inr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "dcr", (3, 3, 7, 1), (0, 0, 0, 0)),
    (InsnType::Mov, 2, "mvi", (3, 3, 7, 1), (1, 0, 0, 0)),
    (InsnType::Not, 1, "cmc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Nop, 1, "hlt", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Mov, 1, "mov", (3, 3, 7, 1), (3, 0, 7, 1)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "add", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Add, 1, "adc", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sub", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Sub, 1, "sbb", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::And, 1, "ana", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Xor, 1, "xra", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Or, 1, "ora", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Cmp, 1, "cmp", (3, 0, 7, 1), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rnz", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Pop, 1, "pop", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jnz", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jmp, 3, "jmp", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cnz", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Push, 1, "push", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Add, 2, "adi", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rz", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Ret, 1, "ret", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Cmp, 3, "jz", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "invalid", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cz", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "call", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Add, 2, "aci", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rnc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Pop, 1, "pop", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jnc", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 2, "out", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cnc", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Push, 1, "push", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Sub, 2, "sui", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jmp, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rc", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "invalid", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jc", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 2, "in", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cc", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 3, "invalid", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Sub, 2, "sbi", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rpo", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Pop, 1, "pop", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jpo", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "xthl", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cpo", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Push, 1, "push", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::And, 2, "ani", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jmp, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rpe", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "pchl", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jpe", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Mov, 1, "xchg", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cpe", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 3, "invalid", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Xor, 2, "xri", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rp", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Pop, 1, "pop", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jp", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "di", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cp", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Push, 1, "push", (3, 4, 3, 3), (0, 0, 0, 0)),
    (InsnType::Or, 2, "ori", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jmp, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
    (InsnType::Jcc, 1, "rm", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Load, 1, "sphl", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Jcc, 3, "jm", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 1, "ei", (0, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 3, "cm", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Other, 3, "invalid", (2, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Cmp, 2, "cpi", (1, 0, 0, 0), (0, 0, 0, 0)),
    (InsnType::Call, 1, "rst", (3, 3, 7, 4), (0, 0, 0, 0)),
];

const FMT8080_REG: [&str; 8] = ["b", "c", "d", "e", "h", "l", "m", "a"];
const FMT8080_RP: [&str; 4] = ["b", "d", "h", "sp"];
const FMT8080_PUSH_RP: [&str; 4] = ["b", "d", "h", "psw"];
const FMT8080_RST: [&str; 8] = ["0", "1", "2", "3", "4", "5", "6", "7"];

// Game Boy opcode table, transcribed from the reference
// `libr/arch/p/gb/gb_op_table.h` (gb_op[256]).
// Each entry: (name-format, type) with type bits
// GB_8BIT=1 GB_16BIT=2 ARG_8=4 ARG_16=8 GB_IO=16.
const GB_OP: [(&str, u8); 256] = [
    ("nop", 1),
    ("ld bc, 0x%04x", 9),
    ("ld [bc], a", 1),
    ("inc bc", 1),
    ("inc b", 1),
    ("dec b", 1),
    ("ld b, 0x%02x", 5),
    ("rlca", 1),
    ("ld [0x%04x], sp", 9),
    ("add hl, bc", 1),
    ("ld a, [bc]", 1),
    ("dec bc", 1),
    ("inc c", 1),
    ("dec c", 1),
    ("ld c, 0x%02x", 5),
    ("rrca", 1),
    ("stop", 5),
    ("ld de, 0x%04x", 9),
    ("ld [de], a", 1),
    ("inc de", 1),
    ("inc d", 1),
    ("dec d", 1),
    ("ld d, 0x%02x", 5),
    ("rla", 1),
    ("jr 0x%02x", 5),
    ("add hl, de", 1),
    ("ld a, [de]", 1),
    ("dec de", 1),
    ("inc e", 1),
    ("dec e", 1),
    ("ld e, 0x%02x", 5),
    ("rra", 1),
    ("jr nZ, 0x%02x", 5),
    ("ld hl, 0x%04x", 9),
    ("ldi [hl], a", 1),
    ("inc hl", 1),
    ("inc h", 1),
    ("dec h", 1),
    ("ld h, 0x%02x", 5),
    ("daa", 1),
    ("jr Z, 0x%02x", 5),
    ("add hl, hl", 1),
    ("ldi a, [hl]", 1),
    ("dec hl", 1),
    ("inc l", 1),
    ("dec l", 1),
    ("ld l, 0x%02x", 5),
    ("cpl", 1),
    ("jr nC, 0x%02x", 5),
    ("ld sp, 0x%04x", 9),
    ("ldd [hl], a", 1),
    ("inc sp", 1),
    ("inc [hl]", 1),
    ("dec [hl]", 1),
    ("ld [hl], 0x%02x", 5),
    ("scf", 1),
    ("jr C, 0x%02x", 5),
    ("add hl, sp", 1),
    ("ldd a, [hl]", 1),
    ("dec sp", 1),
    ("inc a", 1),
    ("dec a", 1),
    ("ld a, 0x%02x", 5),
    ("ccf", 1),
    ("ld b, b", 1),
    ("ld b, c", 1),
    ("ld b, d", 1),
    ("ld b, e", 1),
    ("ld b, h", 1),
    ("ld b, l", 1),
    ("ld b, [hl]", 1),
    ("ld b, a", 1),
    ("ld c, b", 1),
    ("ld c, c", 1),
    ("ld c, d", 1),
    ("ld c, e", 1),
    ("ld c, h", 1),
    ("ld c, l", 1),
    ("ld c, [hl]", 1),
    ("ld c, a", 1),
    ("ld d, b", 1),
    ("ld d, c", 1),
    ("ld d, d", 1),
    ("ld d, e", 1),
    ("ld d, h", 1),
    ("ld d, l", 1),
    ("ld d, [hl]", 1),
    ("ld d, a", 1),
    ("ld e, b", 1),
    ("ld e, c", 1),
    ("ld e, d", 1),
    ("ld e, e", 1),
    ("ld e, h", 1),
    ("ld e, l", 1),
    ("ld e, [hl]", 1),
    ("ld e, a", 1),
    ("ld h, b", 1),
    ("ld h, c", 1),
    ("ld h, d", 1),
    ("ld h, e", 1),
    ("ld h, h", 1),
    ("ld h, l", 1),
    ("ld h, [hl]", 1),
    ("ld h, a", 1),
    ("ld l, b", 1),
    ("ld l, c", 1),
    ("ld l, d", 1),
    ("ld l, e", 1),
    ("ld l, h", 1),
    ("ld l, l", 1),
    ("ld l, [hl]", 1),
    ("ld l, a", 1),
    ("ld [hl], b", 1),
    ("ld [hl], c", 1),
    ("ld [hl], d", 1),
    ("ld [hl], e", 1),
    ("ld [hl], h", 1),
    ("ld [hl], l", 1),
    ("halt", 1),
    ("ld [hl], a", 1),
    ("ld a, b", 1),
    ("ld a, c", 1),
    ("ld a, d", 1),
    ("ld a, e", 1),
    ("ld a, h", 1),
    ("ld a, l", 1),
    ("ld a, [hl]", 1),
    ("ld a, a", 1),
    ("add b", 1),
    ("add c", 1),
    ("add d", 1),
    ("add e", 1),
    ("add h", 1),
    ("add l", 1),
    ("add [hl]", 1),
    ("add a", 1),
    ("adc b", 1),
    ("adc c", 1),
    ("adc d", 1),
    ("adc e", 1),
    ("adc h", 1),
    ("adc l", 1),
    ("adc [hl]", 1),
    ("adc a", 1),
    ("sub b", 1),
    ("sub c", 1),
    ("sub d", 1),
    ("sub e", 1),
    ("sub h", 1),
    ("sub l", 1),
    ("sub [hl]", 1),
    ("sub a", 1),
    ("sbc b", 1),
    ("sbc c", 1),
    ("sbc d", 1),
    ("sbc e", 1),
    ("sbc h", 1),
    ("sbc l", 1),
    ("sbc [hl]", 1),
    ("sbc a", 1),
    ("and b", 1),
    ("and c", 1),
    ("and d", 1),
    ("and e", 1),
    ("and h", 1),
    ("and l", 1),
    ("and [hl]", 1),
    ("and a", 1),
    ("xor b", 1),
    ("xor c", 1),
    ("xor d", 1),
    ("xor e", 1),
    ("xor h", 1),
    ("xor l", 1),
    ("xor [hl]", 1),
    ("xor a", 1),
    ("or b", 1),
    ("or c", 1),
    ("or d", 1),
    ("or e", 1),
    ("or h", 1),
    ("or l", 1),
    ("or [hl]", 1),
    ("or a", 1),
    ("cp b", 1),
    ("cp c", 1),
    ("cp d", 1),
    ("cp e", 1),
    ("cp h", 1),
    ("cp l", 1),
    ("cp [hl]", 1),
    ("cp a", 1),
    ("ret nZ", 1),
    ("pop bc", 1),
    ("jp nZ, 0x%04x", 9),
    ("jp 0x%04x", 9),
    ("call nZ, 0x%04x", 9),
    ("push bc", 1),
    ("add 0x%02x", 5),
    ("rst 0", 1),
    ("ret Z", 1),
    ("ret", 1),
    ("jp Z, 0x%04x", 9),
    ("", 2),
    ("call Z, 0x%04x", 9),
    ("call 0x%04x", 9),
    ("adc 0x%02x", 5),
    ("rst 8", 1),
    ("ret nC", 1),
    ("pop de", 1),
    ("jp nC, 0x%04x", 9),
    ("invalid", 1),
    ("call nC, 0x%04x", 9),
    ("push de", 1),
    ("sub 0x%02x", 5),
    ("rst 16", 1),
    ("ret C", 1),
    ("reti", 1),
    ("jp C, 0x%04x", 9),
    ("invalid", 1),
    ("call C, 0x%04x", 9),
    ("invalid", 1),
    ("sbc 0x%02x", 5),
    ("rst 24", 1),
    ("ldh [%s], a", 21),
    ("pop hl", 1),
    ("ld [0xff00 + c], a", 1),
    ("invalid", 1),
    ("invalid", 1),
    ("push hl", 1),
    ("and 0x%02x", 5),
    ("rst 32", 1),
    ("add sp, 0x%02x", 5),
    ("jp hl", 1),
    ("ld [0x%04x], a", 9),
    ("invalid", 1),
    ("invalid", 1),
    ("invalid", 1),
    ("xor 0x%02x", 5),
    ("rst 40", 1),
    ("ldh a, [%s]", 21),
    ("pop af", 1),
    ("ld a, [0xff00 + c]", 1),
    ("di", 1),
    ("invalid", 1),
    ("push af", 1),
    ("or 0x%02x", 5),
    ("rst 48", 1),
    ("ld hl, sp + 0x%02x", 5),
    ("ld sp, hl", 1),
    ("ld a, [0x%04x]", 9),
    ("ei", 1),
    ("invalid", 1),
    ("invalid", 1),
    ("cp 0x%02x", 5),
    ("rst 56", 1),
];

const GB_CB_OPS: [&str; 32] = [
    "rlc", "rrc", "rl", "rr", "sla", "sra", "swap", "srl", "bit 0,", "bit 1,", "bit 2,", "bit 3,",
    "bit 4,", "bit 5,", "bit 6,", "bit 7,", "res 0,", "res 1,", "res 2,", "res 3,", "res 4,",
    "res 5,", "res 6,", "res 7,", "set 0,", "set 1,", "set 2,", "set 3,", "set 4,", "set 5,",
    "set 6,", "set 7,",
];

const GB_CB_REGS: [&str; 8] = ["b", "c", "d", "e", "h", "l", "[hl]", "a"];

// Named IO registers (gb_io_regs); unnamed entries print as 0xff%02x.
const GB_IO_REGS: [Option<&str>; 256] = [
    Some("rP1"),        // 0x00
    Some("rSB"),        // 0x01
    Some("rSC"),        // 0x02
    None,               // 0x03
    Some("rDIV"),       // 0x04
    Some("rTIMA"),      // 0x05
    Some("rTMA"),       // 0x06
    Some("rTAC"),       // 0x07
    None,               // 0x08
    None,               // 0x09
    None,               // 0x0a
    None,               // 0x0b
    None,               // 0x0c
    None,               // 0x0d
    None,               // 0x0e
    Some("rIF"),        // 0x0f
    Some("rAUD1SWEEP"), // 0x10
    Some("rAUD1LEN"),   // 0x11
    Some("rAUD1ENV"),   // 0x12
    Some("rAUD1LOW"),   // 0x13
    Some("rAUD1HIGH"),  // 0x14
    None,               // 0x15
    Some("rAUD2LEN"),   // 0x16
    Some("rAUD2ENV"),   // 0x17
    Some("rAUD2LOW"),   // 0x18
    Some("rAUD2HIGH"),  // 0x19
    Some("rAUD3ENA"),   // 0x1a
    Some("rAUD3LEN"),   // 0x1b
    Some("rAUD3LEVEL"), // 0x1c
    Some("rAUD3LOW"),   // 0x1d
    Some("rAUD3HIGH"),  // 0x1e
    None,               // 0x1f
    Some("rAUD4LEN"),   // 0x20
    Some("rAUD4ENV"),   // 0x21
    Some("rAUD4POLY"),  // 0x22
    Some("rAUD4GO"),    // 0x23
    Some("rAUDVOL"),    // 0x24
    Some("rAUDTERM"),   // 0x25
    Some("rAUDENA"),    // 0x26
    None,               // 0x27
    None,               // 0x28
    None,               // 0x29
    None,               // 0x2a
    None,               // 0x2b
    None,               // 0x2c
    None,               // 0x2d
    None,               // 0x2e
    None,               // 0x2f
    None,               // 0x30
    None,               // 0x31
    None,               // 0x32
    None,               // 0x33
    None,               // 0x34
    None,               // 0x35
    None,               // 0x36
    None,               // 0x37
    None,               // 0x38
    None,               // 0x39
    None,               // 0x3a
    None,               // 0x3b
    None,               // 0x3c
    None,               // 0x3d
    None,               // 0x3e
    None,               // 0x3f
    Some("rLCDC"),      // 0x40
    Some("rSTAT"),      // 0x41
    Some("rSCY"),       // 0x42
    Some("rSCX"),       // 0x43
    Some("rLY"),        // 0x44
    Some("rLYC"),       // 0x45
    Some("rDMA"),       // 0x46
    Some("rBGP"),       // 0x47
    Some("rOBP0"),      // 0x48
    Some("rOBP1"),      // 0x49
    Some("rWY"),        // 0x4a
    Some("rWX"),        // 0x4b
    None,               // 0x4c
    Some("rKEY1"),      // 0x4d
    None,               // 0x4e
    Some("rVBK"),       // 0x4f
    None,               // 0x50
    Some("rHDMA1"),     // 0x51
    Some("rHDMA2"),     // 0x52
    Some("rHDMA3"),     // 0x53
    Some("rHDMA4"),     // 0x54
    Some("rHDMA5"),     // 0x55
    Some("rRP"),        // 0x56
    None,               // 0x57
    None,               // 0x58
    None,               // 0x59
    None,               // 0x5a
    None,               // 0x5b
    None,               // 0x5c
    None,               // 0x5d
    None,               // 0x5e
    None,               // 0x5f
    None,               // 0x60
    None,               // 0x61
    None,               // 0x62
    None,               // 0x63
    None,               // 0x64
    None,               // 0x65
    None,               // 0x66
    None,               // 0x67
    Some("rBCPS"),      // 0x68
    Some("rBCPD"),      // 0x69
    Some("rOCPS"),      // 0x6a
    Some("rOCPD"),      // 0x6b
    None,               // 0x6c
    None,               // 0x6d
    None,               // 0x6e
    None,               // 0x6f
    Some("rSVBK"),      // 0x70
    None,               // 0x71
    None,               // 0x72
    None,               // 0x73
    None,               // 0x74
    None,               // 0x75
    Some("rPCM12"),     // 0x76
    Some("rPCM34"),     // 0x77
    None,               // 0x78
    None,               // 0x79
    None,               // 0x7a
    None,               // 0x7b
    None,               // 0x7c
    None,               // 0x7d
    None,               // 0x7e
    None,               // 0x7f
    None,               // 0x80
    None,               // 0x81
    None,               // 0x82
    None,               // 0x83
    None,               // 0x84
    None,               // 0x85
    None,               // 0x86
    None,               // 0x87
    None,               // 0x88
    None,               // 0x89
    None,               // 0x8a
    None,               // 0x8b
    None,               // 0x8c
    None,               // 0x8d
    None,               // 0x8e
    None,               // 0x8f
    None,               // 0x90
    None,               // 0x91
    None,               // 0x92
    None,               // 0x93
    None,               // 0x94
    None,               // 0x95
    None,               // 0x96
    None,               // 0x97
    None,               // 0x98
    None,               // 0x99
    None,               // 0x9a
    None,               // 0x9b
    None,               // 0x9c
    None,               // 0x9d
    None,               // 0x9e
    None,               // 0x9f
    None,               // 0xa0
    None,               // 0xa1
    None,               // 0xa2
    None,               // 0xa3
    None,               // 0xa4
    None,               // 0xa5
    None,               // 0xa6
    None,               // 0xa7
    None,               // 0xa8
    None,               // 0xa9
    None,               // 0xaa
    None,               // 0xab
    None,               // 0xac
    None,               // 0xad
    None,               // 0xae
    None,               // 0xaf
    None,               // 0xb0
    None,               // 0xb1
    None,               // 0xb2
    None,               // 0xb3
    None,               // 0xb4
    None,               // 0xb5
    None,               // 0xb6
    None,               // 0xb7
    None,               // 0xb8
    None,               // 0xb9
    None,               // 0xba
    None,               // 0xbb
    None,               // 0xbc
    None,               // 0xbd
    None,               // 0xbe
    None,               // 0xbf
    None,               // 0xc0
    None,               // 0xc1
    None,               // 0xc2
    None,               // 0xc3
    None,               // 0xc4
    None,               // 0xc5
    None,               // 0xc6
    None,               // 0xc7
    None,               // 0xc8
    None,               // 0xc9
    None,               // 0xca
    None,               // 0xcb
    None,               // 0xcc
    None,               // 0xcd
    None,               // 0xce
    None,               // 0xcf
    None,               // 0xd0
    None,               // 0xd1
    None,               // 0xd2
    None,               // 0xd3
    None,               // 0xd4
    None,               // 0xd5
    None,               // 0xd6
    None,               // 0xd7
    None,               // 0xd8
    None,               // 0xd9
    None,               // 0xda
    None,               // 0xdb
    None,               // 0xdc
    None,               // 0xdd
    None,               // 0xde
    None,               // 0xdf
    None,               // 0xe0
    None,               // 0xe1
    None,               // 0xe2
    None,               // 0xe3
    None,               // 0xe4
    None,               // 0xe5
    None,               // 0xe6
    None,               // 0xe7
    None,               // 0xe8
    None,               // 0xe9
    None,               // 0xea
    None,               // 0xeb
    None,               // 0xec
    None,               // 0xed
    None,               // 0xee
    None,               // 0xef
    None,               // 0xf0
    None,               // 0xf1
    None,               // 0xf2
    None,               // 0xf3
    None,               // 0xf4
    None,               // 0xf5
    None,               // 0xf6
    None,               // 0xf7
    None,               // 0xf8
    None,               // 0xf9
    None,               // 0xfa
    None,               // 0xfb
    None,               // 0xfc
    None,               // 0xfd
    None,               // 0xfe
    Some("rIE"),        // 0xff
];

/// Format one i8080 table argument (`libr/arch/p/i8080/i8080.c`
/// `get_args`): kind 1 is the imm8 `0x%02x`, kind 2 the imm16
/// `0x%04x`, kind 3 the in-opcode register
/// `fmt[(opcode >> shift) & mask]`.
fn fmt_arg8080(arg: Arg8080, opcode: u8, data: u32) -> String {
    match arg.0 {
        1 => format!("0x{data:02x}"),
        2 => format!("0x{data:04x}"),
        3 => {
            let idx = ((opcode >> arg.1) & arg.2) as usize;
            let table = match arg.3 {
                1 => FMT8080_REG.as_slice(),
                2 => FMT8080_RP.as_slice(),
                3 => FMT8080_PUSH_RP.as_slice(),
                _ => FMT8080_RST.as_slice(),
            };
            table[idx].to_string()
        }
        _ => String::new(),
    }
}

/// Intel 8080 (`libr/arch/p/i8080/i8080.c` `i8080_disasm`): look the
/// opcode up in OP8080, format the name and args, split at the first
/// space into mnemonic + operands. The type comes from the table;
/// jumps/calls record the absolute target, `rst n` the vector n*8.
fn decode_i8080(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (ty, size, name, arg1, arg2) = OP8080[op as usize];
    let size = size as usize;
    if bytes.len() < size {
        return Err(err_trunc(bytes.len()));
    }
    let data: u32 = match size {
        2 => bytes[1] as u32,
        3 => get_u16(bytes, 1)? as u32,
        _ => 0,
    };
    let mut text = name.to_string();
    if arg1.0 != 0 {
        text.push(' ');
        text.push_str(&fmt_arg8080(arg1, op, data));
    }
    if arg2.0 != 0 {
        text.push_str(", ");
        text.push_str(&fmt_arg8080(arg2, op, data));
    }
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), &mnemonic, operands);
    insn.ty = ty;
    if matches!(ty, InsnType::Jmp | InsnType::Jcc | InsnType::Call) {
        insn.branch_target = Some(if name == "rst" {
            // 1-byte form: the vector is the rst number times 8.
            (((op >> 3) & 7) as u64) * 8
        } else {
            data as u64
        });
    }
    Ok(insn)
}

/// Game Boy (`libr/arch/p/gb/gbdis.c` `gbDisass`): the table gives a
/// printf-style name and a type; GB_16BIT is the 0xcb prefix form
/// (`cb_ops[buf[1] >> 3] + " " + cb_regs[buf[1] & 7]`), ARG_8/ARG_16
/// fill the `%02x`/`%04x` with the operand bytes, GB_IO fills `%s`
/// with the named IO register (or `0xff%02x` when unnamed). `jr`
/// prints the raw offset byte, not the target; the branch target is
/// still recorded. Unconditional `jp`/`jr` are Jmp, conditional
/// forms Jcc; `rst n` is a call to vector n.
fn decode_gb(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (fmt, ty) = GB_OP[op as usize];
    // Type bits: GB_8BIT=1 GB_16BIT=2 ARG_8=4 ARG_16=8 GB_IO=16.
    let size = match ty {
        1 => 1,          // GB_8BIT
        2 | 5 | 21 => 2, // GB_16BIT, GB_8BIT+ARG_8, GB_8BIT+ARG_8+GB_IO
        9 => 3,          // GB_8BIT+ARG_16
        _ => 1,
    };
    if bytes.len() < size {
        return Err(err_trunc(bytes.len()));
    }
    let text = match ty {
        1 => fmt.to_string(), // GB_8BIT
        2 => {
            // GB_16BIT: the 0xcb prefix form.
            let b1 = bytes[1] as usize;
            format!("{} {}", GB_CB_OPS[b1 >> 3], GB_CB_REGS[b1 & 7])
        }
        5 => fmt.replace("%02x", &format!("{:02x}", bytes[1])), // GB_8BIT+ARG_8
        9 => {
            // GB_8BIT+ARG_16.
            fmt.replace("%04x", &format!("{:04x}", get_u16(bytes, 1)?))
        }
        21 => {
            // GB_8BIT+ARG_8+GB_IO.
            let b1 = bytes[1];
            let reg = match GB_IO_REGS[b1 as usize] {
                Some(name) => name.to_string(),
                None => format!("0xff{b1:02x}"),
            };
            fmt.replace("%s", &reg)
        }
        _ => "invalid".to_string(),
    };
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), &mnemonic, &operands);
    match mnemonic.as_str() {
        "jp" => {
            if operands == "hl" {
                insn.ty = InsnType::Jmp;
            } else {
                insn.ty = if operands.starts_with("nZ,")
                    || operands.starts_with("Z,")
                    || operands.starts_with("nC,")
                    || operands.starts_with("C,")
                {
                    InsnType::Jcc
                } else {
                    InsnType::Jmp
                };
                insn.branch_target = Some(get_u16(bytes, 1)? as u64);
            }
        }
        "call" => {
            insn.ty = InsnType::Call;
            insn.branch_target = Some(get_u16(bytes, 1)? as u64);
        }
        "ret" => {
            insn.ty = if operands.is_empty() {
                InsnType::Ret
            } else {
                InsnType::Jcc
            };
        }
        "reti" => insn.ty = InsnType::Ret,
        "jr" => {
            insn.ty = if operands.starts_with("nZ,")
                || operands.starts_with("Z,")
                || operands.starts_with("nC,")
                || operands.starts_with("C,")
            {
                InsnType::Jcc
            } else {
                InsnType::Jmp
            };
            // Relative target, wrapped to the 16-bit address space.
            let rel = bytes[1] as i8 as i64;
            insn.branch_target = Some(base.wrapping_add(2).wrapping_add(rel as u64) & 0xffff);
        }
        "rst" => {
            insn.ty = InsnType::Call;
            if let Ok(n) = insn.operands.trim().parse::<u64>() {
                insn.branch_target = Some(n);
            }
        }
        "cp" => insn.ty = InsnType::Cmp,
        "ldh" | "ldi" | "ldd" => {
            insn.ty = if insn.operands.starts_with("a,") {
                InsnType::Load
            } else {
                InsnType::Store
            };
        }
        _ => {}
    }
    Ok(insn)
}

// Z80 opcode tables, generated from the reference
// `libr/arch/p/z80/z80_tab.h` by target/parity14/gen_z80.py.
// Type bits: UNK=1, OP8=2, OP16=4, OP24=8, ARG8=16,
// ARG16=32, ENC0=64, ENC1=128.
const Z80_OP: [(&str, u8); 256] = [
    ("nop", 2),
    ("ld bc, 0x%04x", 34),
    ("ld [bc], a", 2),
    ("inc bc", 2),
    ("inc b", 2),
    ("dec b", 2),
    ("ld b, 0x%02x", 18),
    ("rlca", 2),
    ("ex af, af'", 2),
    ("add hl, bc", 2),
    ("ld a, [bc]", 2),
    ("dec bc", 2),
    ("inc c", 2),
    ("dec c", 2),
    ("ld c, 0x%02x", 18),
    ("rrca", 2),
    ("djnz 0x%02x", 18),
    ("ld de, 0x%04x", 34),
    ("ld [de], a", 2),
    ("inc de", 2),
    ("inc d", 2),
    ("dec d", 2),
    ("ld d, 0x%02x", 18),
    ("rla", 2),
    ("jr 0x%02x", 18),
    ("add hl, de", 2),
    ("ld a, [de]", 2),
    ("dec de", 2),
    ("inc e", 2),
    ("dec e", 2),
    ("ld e, 0x%02x", 18),
    ("rra", 2),
    ("jr nz, 0x%02x", 18),
    ("ld hl, 0x%04x", 34),
    ("ld [0x%04x], hl", 34),
    ("inc hl", 2),
    ("inc h", 2),
    ("dec h", 2),
    ("ld h, 0x%02x", 18),
    ("daa", 2),
    ("jr z, 0x%02x", 18),
    ("add hl, hl", 2),
    ("ld hl, [0x%04x]", 34),
    ("dec hl", 2),
    ("inc l", 2),
    ("dec l", 2),
    ("ld l, 0x%02x", 18),
    ("cpl", 2),
    ("jr nc, 0x%02x", 18),
    ("ld sp, 0x%04x", 34),
    ("ld [0x%04x], a", 34),
    ("inc sp", 2),
    ("inc [hl]", 2),
    ("dec [hl]", 2),
    ("ld [hl], 0x%02x", 18),
    ("scf", 2),
    ("jr c, 0x%02x", 18),
    ("add hl, sp", 2),
    ("ld a, [0x%04x]", 34),
    ("dec sp", 2),
    ("inc a", 2),
    ("dec a", 2),
    ("ld a, 0x%02x", 18),
    ("ccf", 2),
    ("ld b, b", 2),
    ("ld b, c", 2),
    ("ld b, d", 2),
    ("ld b, e", 2),
    ("ld b, h", 2),
    ("ld b, l", 2),
    ("ld b, [hl]", 2),
    ("ld b, a", 2),
    ("ld c, b", 2),
    ("ld c, c", 2),
    ("ld c, d", 2),
    ("ld c, e", 2),
    ("ld c, h", 2),
    ("ld c, l", 2),
    ("ld c, [hl]", 2),
    ("ld c, a", 2),
    ("ld d, b", 2),
    ("ld d, c", 2),
    ("ld d, d", 2),
    ("ld d, e", 2),
    ("ld d, h", 2),
    ("ld d, l", 2),
    ("ld d, [hl]", 2),
    ("ld d, a", 2),
    ("ld e, b", 2),
    ("ld e, c", 2),
    ("ld e, d", 2),
    ("ld e, e", 2),
    ("ld e, h", 2),
    ("ld e, l", 2),
    ("ld e, [hl]", 2),
    ("ld e, a", 2),
    ("ld h, b", 2),
    ("ld h, c", 2),
    ("ld h, d", 2),
    ("ld h, e", 2),
    ("ld h, h", 2),
    ("ld h, l", 2),
    ("ld h, [hl]", 2),
    ("ld h, a", 2),
    ("ld l, b", 2),
    ("ld l, c", 2),
    ("ld l, d", 2),
    ("ld l, e", 2),
    ("ld l, h", 2),
    ("ld l, l", 2),
    ("ld l, [hl]", 2),
    ("ld l, a", 2),
    ("ld [hl], b", 2),
    ("ld [hl], c", 2),
    ("ld [hl], d", 2),
    ("ld [hl], e", 2),
    ("ld [hl], h", 2),
    ("ld [hl], l", 2),
    ("halt", 2),
    ("ld [hl], a", 2),
    ("ld a, b", 2),
    ("ld a, c", 2),
    ("ld a, d", 2),
    ("ld a, e", 2),
    ("ld a, h", 2),
    ("ld a, l", 2),
    ("ld a, [hl]", 2),
    ("ld a, a", 2),
    ("add a, b", 2),
    ("add a, c", 2),
    ("add a, d", 2),
    ("add a, e", 2),
    ("add a, h", 2),
    ("add a, l", 2),
    ("add a, [hl]", 2),
    ("add a, a", 2),
    ("adc a, b", 2),
    ("adc a, c", 2),
    ("adc a, d", 2),
    ("adc a, e", 2),
    ("adc a, h", 2),
    ("adc a, l", 2),
    ("adc a, [hl]", 2),
    ("adc a, a", 2),
    ("sub b", 2),
    ("sub c", 2),
    ("sub d", 2),
    ("sub e", 2),
    ("sub h", 2),
    ("sub l", 2),
    ("sub [hl]", 2),
    ("sub a", 2),
    ("sbc a, b", 2),
    ("sbc a, c", 2),
    ("sbc a, d", 2),
    ("sbc a, e", 2),
    ("sbc a, h", 2),
    ("sbc a, l", 2),
    ("sbc a, [hl]", 2),
    ("sbc a, a", 2),
    ("and b", 2),
    ("and c", 2),
    ("and d", 2),
    ("and e", 2),
    ("and h", 2),
    ("and l", 2),
    ("and [hl]", 2),
    ("and a", 2),
    ("xor b", 2),
    ("xor c", 2),
    ("xor d", 2),
    ("xor e", 2),
    ("xor h", 2),
    ("xor l", 2),
    ("xor [hl]", 2),
    ("xor a", 2),
    ("or b", 2),
    ("or c", 2),
    ("or d", 2),
    ("or e", 2),
    ("or h", 2),
    ("or l", 2),
    ("or [hl]", 2),
    ("or a", 2),
    ("cp b", 2),
    ("cp c", 2),
    ("cp d", 2),
    ("cp e", 2),
    ("cp h", 2),
    ("cp l", 2),
    ("cp [hl]", 2),
    ("cp a", 2),
    ("ret nz", 2),
    ("pop bc", 2),
    ("jp nz, 0x%04x", 34),
    ("jp 0x%04x", 34),
    ("call nz, 0x%04x", 34),
    ("push bc", 2),
    ("add a, 0x%02x", 18),
    ("rst 0x00", 2),
    ("ret z", 2),
    ("ret", 2),
    ("jp z, 0x%04x", 34),
    ("", 4),
    ("call z, 0x%04x", 34),
    ("call 0x%04x", 34),
    ("adc a, 0x%02x", 18),
    ("rst 0x08", 2),
    ("ret nc", 2),
    ("pop de", 2),
    ("jp nc, 0x%04x", 34),
    ("out [0x%02x], a", 18),
    ("call nc, 0x%04x", 34),
    ("push de", 2),
    ("sub 0x%02x", 18),
    ("rst 0x10", 2),
    ("ret c", 2),
    ("exx", 2),
    ("jp c, 0x%04x", 34),
    ("in a, [0x%02x]", 18),
    ("call c, 0x%04x", 34),
    ("", 65),
    ("sbc a, 0x%02x", 18),
    ("rst 0x18", 2),
    ("ret po", 2),
    ("pop hl", 2),
    ("jp po, 0x%04x", 34),
    ("ex [sp], hl", 2),
    ("call po, 0x%04x", 34),
    ("push hl", 2),
    ("and 0x%02x", 18),
    ("rst 0x20", 2),
    ("ret pe", 2),
    ("jp [hl]", 2),
    ("jp pe, 0x%04x", 34),
    ("ex de, hl", 2),
    ("call pe, 0x%04x", 34),
    ("", 129),
    ("xor 0x%02x", 18),
    ("rst 0x28", 2),
    ("ret p", 2),
    ("pop af", 2),
    ("jp p, 0x%04x", 34),
    ("di", 2),
    ("call p, 0x%04x", 34),
    ("push af", 2),
    ("or 0x%02x", 18),
    ("rst 0x30", 2),
    ("ret m", 2),
    ("ld sp, hl", 2),
    ("jp m, 0x%04x", 34),
    ("ei", 2),
    ("call m, 0x%04x", 34),
    ("", 65),
    ("cp 0x%02x", 18),
    ("rst 0x38", 2),
];

const Z80_DD: [(&str, u8); 87] = [
    ("add ix, bc", 4),
    ("add ix, de", 4),
    ("ld ix, 0x%04x", 36),
    ("ld [0x%04x], ix", 36),
    ("inc ix", 4),
    ("inc ixh", 4),
    ("dec ixh", 4),
    ("ld ixh, 0x%02x", 20),
    ("add ix, ix", 4),
    ("ld ix, [0x%04x]", 36),
    ("dec ix", 4),
    ("inc ixl", 4),
    ("dec ixl", 4),
    ("ld ixl, 0x%02x", 20),
    ("inc [ix+0x%02x]", 20),
    ("dec [ix+0x%02x]", 20),
    ("ld [ix+0x%02x], 0x%02x", 52),
    ("add ix, sp", 4),
    ("ld b, ixh", 4),
    ("ld b, ixl", 4),
    ("ld b, [ix+0x%02x]", 20),
    ("ld c, ixh", 4),
    ("ld c, ixl", 4),
    ("ld c, [ix+0x%02x]", 20),
    ("ld d, ixh", 4),
    ("ld d, ixl", 4),
    ("ld d, [ix+0x%02x]", 20),
    ("ld e, ixh", 4),
    ("ld e, ixl", 4),
    ("ld e, [ix+0x%02x]", 20),
    ("ld ixh, b", 4),
    ("ld ixh, c", 4),
    ("ld ixh, d", 4),
    ("ld ixh, e", 4),
    ("ld ixh, ixh", 4),
    ("ld ixh, ixl", 4),
    ("ld h, [ix+0x%02x]", 20),
    ("ld ixh, a", 4),
    ("ld ixl, b", 4),
    ("ld ixl, c", 4),
    ("ld ixl, d", 4),
    ("ld ixl, e", 4),
    ("ld ixl, ixh", 4),
    ("ld ixl, ixl", 4),
    ("ld l, [ix+0x%02x]", 20),
    ("ld ixl, a", 4),
    ("ld [ix+0x%02x], b", 20),
    ("ld [ix+0x%02x], c", 20),
    ("ld [ix+0x%02x], d", 20),
    ("ld [ix+0x%02x], e", 20),
    ("ld [ix+0x%02x], h", 20),
    ("ld [ix+0x%02x], l", 20),
    ("ld [ix+0x%02x], a", 20),
    ("ld a, ixh", 4),
    ("ld a, ixl", 4),
    ("ld a, [ix+0x%02x]", 20),
    ("add a, ixh", 4),
    ("add a, ixl", 4),
    ("add a, [ix+0x%02x]", 20),
    ("adc a, ixh", 4),
    ("adc a, ixl", 4),
    ("adc a, [ix+0x%02x]", 20),
    ("sub a, ixh", 4),
    ("sub a, ixl", 4),
    ("sub [ix+0x%02x]", 20),
    ("sbc a, ixh", 4),
    ("sbc a, ixl", 4),
    ("sbc a, [ix+0x%02x]", 20),
    ("and ixh", 4),
    ("and ixl", 4),
    ("and [ix+0x%02x]", 20),
    ("xor ixh", 4),
    ("xor ixl", 4),
    ("xor [ix+0x%02x]", 20),
    ("or ixh", 4),
    ("or ixl", 4),
    ("or [ix+0x%02x]", 20),
    ("cp ixh", 4),
    ("cp ixl", 4),
    ("cp [ix+0x%02x]", 20),
    ("", 24),
    ("pop ix", 4),
    ("ex [sp], ix", 4),
    ("push ix", 4),
    ("jp [ix]", 4),
    ("ld sp, ix", 4),
    ("invalid", 4),
];

const Z80_ED: [(&str, u8); 60] = [
    ("in b, [c]", 4),
    ("out [c], b", 4),
    ("sbc hl, bc", 4),
    ("ld [0x%04x], bc", 36),
    ("neg", 4),
    ("retn", 4),
    ("im 0", 4),
    ("ld i, a", 4),
    ("in c, [c]", 4),
    ("out [c], c", 4),
    ("adc hl, bc", 4),
    ("ld bc, [0x%04x]", 36),
    ("reti", 4),
    ("ld r, a", 4),
    ("in d, [c]", 4),
    ("out [c], d", 4),
    ("sbc hl, de", 4),
    ("ld [0x%04x], de", 36),
    ("im 1", 4),
    ("ld a, i", 4),
    ("in e, [c]", 4),
    ("out [c], e", 4),
    ("adc hl, de", 4),
    ("ld de, [0x%04x]", 36),
    ("im 2", 4),
    ("ld a, r", 4),
    ("in h, [c]", 4),
    ("out [c], h", 4),
    ("sbc hl, hl", 4),
    ("rrd", 4),
    ("in l, [c]", 4),
    ("out [c], l", 4),
    ("adc hl, hl", 4),
    ("rld", 4),
    ("in [c]", 4),
    ("out [c], 0", 4),
    ("sbc hl, sp", 4),
    ("ld [0x%04x], sp", 36),
    ("in a, [c]", 4),
    ("out [c], a", 4),
    ("adc hl, sp", 4),
    ("ld sp, [0x%04x]", 36),
    ("ldi", 4),
    ("cpi", 4),
    ("ini", 4),
    ("outi", 4),
    ("ldd", 4),
    ("cpd", 4),
    ("ind", 4),
    ("outd", 4),
    ("ldir", 4),
    ("cpir", 4),
    ("inir", 4),
    ("otir", 4),
    ("lddr", 4),
    ("cpdr", 4),
    ("indr", 4),
    ("otdr", 4),
    ("invalid", 4),
    ("invalid", 4),
];

const Z80_FD: [(&str, u8); 87] = [
    ("add iy, bc", 4),
    ("add iy, de", 4),
    ("ld iy, 0x%04x", 36),
    ("ld [0x%04x], iy", 36),
    ("inc iy", 4),
    ("inc iyh", 4),
    ("dec iyh", 4),
    ("ld iyh, 0x%02x", 20),
    ("add iy, iy", 4),
    ("ld iy, [0x%04x]", 36),
    ("dec iy", 4),
    ("inc iyl", 4),
    ("dec iyl", 4),
    ("ld iyl, 0x%02x", 20),
    ("inc [iy+0x%02x]", 20),
    ("dec [iy+0x%02x]", 20),
    ("ld [iy+0x%02x], 0x%02x", 52),
    ("add iy, sp", 4),
    ("ld b, iyh", 4),
    ("ld b, iyl", 4),
    ("ld b, [iy+0x%02x]", 20),
    ("ld c, iyh", 4),
    ("ld c, iyl", 4),
    ("ld c, [iy+0x%02x]", 20),
    ("ld d, iyh", 4),
    ("ld d, iyl", 4),
    ("ld d, [iy+0x%02x]", 20),
    ("ld e, iyh", 4),
    ("ld e, iyl", 4),
    ("ld e, [iy+0x%02x]", 20),
    ("ld iyh, b", 4),
    ("ld iyh, c", 4),
    ("ld iyh, d", 4),
    ("ld iyh, e", 4),
    ("ld iyh, iyh", 4),
    ("ld iyh, iyl", 4),
    ("ld h, [iy+0x%02x]", 20),
    ("ld iyh, a", 4),
    ("ld iyl, b", 4),
    ("ld iyl, c", 4),
    ("ld iyl, d", 4),
    ("ld iyl, e", 4),
    ("ld iyl, iyh", 4),
    ("ld iyl, iyl", 4),
    ("ld l, [iy+0x%02x]", 20),
    ("ld iyl, a", 4),
    ("ld [iy+0x%02x], b", 20),
    ("ld [iy+0x%02x], c", 20),
    ("ld [iy+0x%02x], d", 20),
    ("ld [iy+0x%02x], e", 20),
    ("ld [iy+0x%02x], h", 20),
    ("ld [iy+0x%02x], l", 20),
    ("ld [iy+0x%02x], a", 20),
    ("ld a, iyh", 4),
    ("ld a, iyl", 4),
    ("ld a, [iy+0x%02x]", 20),
    ("add a, iyh", 4),
    ("add a, iyl", 4),
    ("add a, [iy+0x%02x]", 20),
    ("adc a, iyh", 4),
    ("adc a, iyl", 4),
    ("adc a, [iy+0x%02x]", 20),
    ("sub iyh", 4),
    ("sub iyl", 4),
    ("sub [iy+0x%02x]", 20),
    ("sbc a, iyh", 4),
    ("sbc a, iyl", 4),
    ("sbc a, [iy+0x%02x]", 20),
    ("and iyh", 4),
    ("and iyl", 4),
    ("and [iy+0x%02x]", 20),
    ("xor iyh", 4),
    ("xor iyl", 4),
    ("xor [iy+0x%02x]", 20),
    ("or iyh", 4),
    ("or iyl", 4),
    ("or [iy+0x%02x]", 20),
    ("cp iyh", 4),
    ("cp iyl", 4),
    ("cp [iy+0x%02x]", 20),
    ("", 24),
    ("pop iy", 4),
    ("ex [sp], iy", 4),
    ("push iy", 4),
    ("jp [iy]", 4),
    ("ld sp, iy", 4),
    ("invalid", 4),
];

const Z80_CB: [&str; 256] = [
    "rlc b",
    "rlc c",
    "rlc d",
    "rlc e",
    "rlc h",
    "rlc l",
    "rlc [hl]",
    "rlc a",
    "rrc b",
    "rrc c",
    "rrc d",
    "rrc e",
    "rrc h",
    "rrc l",
    "rrc [hl]",
    "rrc a",
    "rl b",
    "rl c",
    "rl d",
    "rl e",
    "rl h",
    "rl l",
    "rl [hl]",
    "rl a",
    "rr b",
    "rr c",
    "rr d",
    "rr e",
    "rr h",
    "rr l",
    "rr [hl]",
    "rr a",
    "sla b",
    "sla c",
    "sla d",
    "sla e",
    "sla h",
    "sla l",
    "sla [hl]",
    "sla a",
    "sra b",
    "sra c",
    "sra d",
    "sra e",
    "sra h",
    "sra l",
    "sra [hl]",
    "sra a",
    "sll b",
    "sll c",
    "sll d",
    "sll e",
    "sll h",
    "sll l",
    "sll [hl]",
    "sll a",
    "srl b",
    "srl c",
    "srl d",
    "srl e",
    "srl h",
    "srl l",
    "srl [hl]",
    "srl a",
    "bit 0, b",
    "bit 0, c",
    "bit 0, d",
    "bit 0, e",
    "bit 0, h",
    "bit 0, l",
    "bit 0, [hl]",
    "bit 0, a",
    "bit 1, b",
    "bit 1, c",
    "bit 1, d",
    "bit 1, e",
    "bit 1, h",
    "bit 1, l",
    "bit 1, [hl]",
    "bit 1, a",
    "bit 2, b",
    "bit 2, c",
    "bit 2, d",
    "bit 2, e",
    "bit 2, h",
    "bit 2, l",
    "bit 2, [hl]",
    "bit 2, a",
    "bit 3, b",
    "bit 3, c",
    "bit 3, d",
    "bit 3, e",
    "bit 3, h",
    "bit 3, l",
    "bit 3, [hl]",
    "bit 3, a",
    "bit 4, b",
    "bit 4, c",
    "bit 4, d",
    "bit 4, e",
    "bit 4, h",
    "bit 4, l",
    "bit 4, [hl]",
    "bit 4, a",
    "bit 5, b",
    "bit 5, c",
    "bit 5, d",
    "bit 5, e",
    "bit 5, h",
    "bit 5, l",
    "bit 5, [hl]",
    "bit 5, a",
    "bit 6, b",
    "bit 6, c",
    "bit 6, d",
    "bit 6, e",
    "bit 6, h",
    "bit 6, l",
    "bit 6, [hl]",
    "bit 6, a",
    "bit 7, b",
    "bit 7, c",
    "bit 7, d",
    "bit 7, e",
    "bit 7, h",
    "bit 7, l",
    "bit 7, [hl]",
    "bit 7, a",
    "res 0, b",
    "res 0, c",
    "res 0, d",
    "res 0, e",
    "res 0, h",
    "res 0, l",
    "res 0, [hl]",
    "res 0, a",
    "res 1, b",
    "res 1, c",
    "res 1, d",
    "res 1, e",
    "res 1, h",
    "res 1, l",
    "res 1, [hl]",
    "res 1, a",
    "res 2, b",
    "res 2, c",
    "res 2, d",
    "res 2, e",
    "res 2, h",
    "res 2, l",
    "res 2, [hl]",
    "res 2, a",
    "res 3, b",
    "res 3, c",
    "res 3, d",
    "res 3, e",
    "res 3, h",
    "res 3, l",
    "res 3, [hl]",
    "res 3, a",
    "res 4, b",
    "res 4, c",
    "res 4, d",
    "res 4, e",
    "res 4, h",
    "res 4, l",
    "res 4, [hl]",
    "res 4, a",
    "res 5, b",
    "res 5, c",
    "res 5, d",
    "res 5, e",
    "res 5, h",
    "res 5, l",
    "res 5, [hl]",
    "res 5, a",
    "res 6, b",
    "res 6, c",
    "res 6, d",
    "res 6, e",
    "res 6, h",
    "res 6, l",
    "res 6, [hl]",
    "res 6, a",
    "res 7, b",
    "res 7, c",
    "res 7, d",
    "res 7, e",
    "res 7, h",
    "res 7, l",
    "res 7, [hl]",
    "res 7, a",
    "set 0, b",
    "set 0, c",
    "set 0, d",
    "set 0, e",
    "set 0, h",
    "set 0, l",
    "set 0, [hl]",
    "set 0, a",
    "set 1, b",
    "set 1, c",
    "set 1, d",
    "set 1, e",
    "set 1, h",
    "set 1, l",
    "set 1, [hl]",
    "set 1, a",
    "set 2, b",
    "set 2, c",
    "set 2, d",
    "set 2, e",
    "set 2, h",
    "set 2, l",
    "set 2, [hl]",
    "set 2, a",
    "set 3, b",
    "set 3, c",
    "set 3, d",
    "set 3, e",
    "set 3, h",
    "set 3, l",
    "set 3, [hl]",
    "set 3, a",
    "set 4, b",
    "set 4, c",
    "set 4, d",
    "set 4, e",
    "set 4, h",
    "set 4, l",
    "set 4, [hl]",
    "set 4, a",
    "set 5, b",
    "set 5, c",
    "set 5, d",
    "set 5, e",
    "set 5, h",
    "set 5, l",
    "set 5, [hl]",
    "set 5, a",
    "set 6, b",
    "set 6, c",
    "set 6, d",
    "set 6, e",
    "set 6, h",
    "set 6, l",
    "set 6, [hl]",
    "set 6, a",
    "set 7, b",
    "set 7, c",
    "set 7, d",
    "set 7, e",
    "set 7, h",
    "set 7, l",
    "set 7, [hl]",
    "set 7, a",
];

const Z80_DDCB: [&str; 201] = [
    "rlc [ix+0x%02x], b",
    "rlc [ix+0x%02x], c",
    "rlc [ix+0x%02x], d",
    "rlc [ix+0x%02x], e",
    "rlc [ix+0x%02x], h",
    "rlc [ix+0x%02x], l",
    "rlc [ix+0x%02x]",
    "rlc [ix+0x%02x], a",
    "rrc [ix+0x%02x], b",
    "rrc [ix+0x%02x], c",
    "rrc [ix+0x%02x], d",
    "rrc [ix+0x%02x], e",
    "rrc [ix+0x%02x], h",
    "rrc [ix+0x%02x], l",
    "rrc [ix+0x%02x]",
    "rrc [ix+0x%02x], a",
    "rl [ix+0x%02x], b",
    "rl [ix+0x%02x], c",
    "rl [ix+0x%02x], d",
    "rl [ix+0x%02x], e",
    "rl [ix+0x%02x], h",
    "rl [ix+0x%02x], l",
    "rl [ix+0x%02x]",
    "rl [ix+0x%02x], a",
    "rr [ix+0x%02x], b",
    "rr [ix+0x%02x], c",
    "rr [ix+0x%02x], d",
    "rr [ix+0x%02x], e",
    "rr [ix+0x%02x], h",
    "rr [ix+0x%02x], l",
    "rr [ix+0x%02x]",
    "rr [ix+0x%02x], a",
    "sla [ix+0x%02x], b",
    "sla [ix+0x%02x], c",
    "sla [ix+0x%02x], d",
    "sla [ix+0x%02x], e",
    "sla [ix+0x%02x], h",
    "sla [ix+0x%02x], l",
    "sla [ix+0x%02x]",
    "sla [ix+0x%02x], a",
    "sra [ix+0x%02x], b",
    "sra [ix+0x%02x], c",
    "sra [ix+0x%02x], d",
    "sra [ix+0x%02x], e",
    "sra [ix+0x%02x], h",
    "sra [ix+0x%02x], l",
    "sra [ix+0x%02x]",
    "sra [ix+0x%02x], a",
    "sll [ix+0x%02x], b",
    "sll [ix+0x%02x], c",
    "sll [ix+0x%02x], d",
    "sll [ix+0x%02x], e",
    "sll [ix+0x%02x], h",
    "sll [ix+0x%02x], l",
    "sll [ix+0x%02x]",
    "sll [ix+0x%02x], a",
    "srl [ix+0x%02x], b",
    "srl [ix+0x%02x], c",
    "srl [ix+0x%02x], d",
    "srl [ix+0x%02x], e",
    "srl [ix+0x%02x], h",
    "srl [ix+0x%02x], l",
    "srl [ix+0x%02x]",
    "srl [ix+0x%02x], a",
    "bit 0, [ix+0x%02x]",
    "bit 1, [ix+0x%02x]",
    "bit 2, [ix+0x%02x]",
    "bit 3, [ix+0x%02x]",
    "bit 4, [ix+0x%02x]",
    "bit 5, [ix+0x%02x]",
    "bit 6, [ix+0x%02x]",
    "bit 7, [ix+0x%02x]",
    "res 0, [ix+0x%02x], b",
    "res 0, [ix+0x%02x], c",
    "res 0, [ix+0x%02x], d",
    "res 0, [ix+0x%02x], e",
    "res 0, [ix+0x%02x], h",
    "res 0, [ix+0x%02x], l",
    "res 0, [ix+0x%02x]",
    "res 0, [ix+0x%02x], a",
    "res 1, [ix+0x%02x], b",
    "res 1, [ix+0x%02x], c",
    "res 1, [ix+0x%02x], d",
    "res 1, [ix+0x%02x], e",
    "res 1, [ix+0x%02x], h",
    "res 1, [ix+0x%02x], l",
    "res 1, [ix+0x%02x]",
    "res 1, [ix+0x%02x], a",
    "res 2, [ix+0x%02x], b",
    "res 2, [ix+0x%02x], c",
    "res 2, [ix+0x%02x], d",
    "res 2, [ix+0x%02x], e",
    "res 2, [ix+0x%02x], h",
    "res 2, [ix+0x%02x], l",
    "res 2, [ix+0x%02x]",
    "res 2, [ix+0x%02x], a",
    "res 3, [ix+0x%02x], b",
    "res 3, [ix+0x%02x], c",
    "res 3, [ix+0x%02x], d",
    "res 3, [ix+0x%02x], e",
    "res 3, [ix+0x%02x], h",
    "res 3, [ix+0x%02x], l",
    "res 3, [ix+0x%02x]",
    "res 3, [ix+0x%02x], a",
    "res 4, [ix+0x%02x], b",
    "res 4, [ix+0x%02x], c",
    "res 4, [ix+0x%02x], d",
    "res 4, [ix+0x%02x], e",
    "res 4, [ix+0x%02x], h",
    "res 4, [ix+0x%02x], l",
    "res 4, [ix+0x%02x]",
    "res 4, [ix+0x%02x], a",
    "res 5, [ix+0x%02x], b",
    "res 5, [ix+0x%02x], c",
    "res 5, [ix+0x%02x], d",
    "res 5, [ix+0x%02x], e",
    "res 5, [ix+0x%02x], h",
    "res 5, [ix+0x%02x], l",
    "res 5, [ix+0x%02x]",
    "res 5, [ix+0x%02x], a",
    "res 6, [ix+0x%02x], b",
    "res 6, [ix+0x%02x], c",
    "res 6, [ix+0x%02x], d",
    "res 6, [ix+0x%02x], e",
    "res 6, [ix+0x%02x], h",
    "res 6, [ix+0x%02x], l",
    "res 6, [ix+0x%02x]",
    "res 6, [ix+0x%02x], a",
    "res 7, [ix+0x%02x], b",
    "res 7, [ix+0x%02x], c",
    "res 7, [ix+0x%02x], d",
    "res 7, [ix+0x%02x], e",
    "res 7, [ix+0x%02x], h",
    "res 7, [ix+0x%02x], l",
    "res 7, [ix+0x%02x]",
    "res 7, [ix+0x%02x], a",
    "set 0, [ix+0x%02x], b",
    "set 0, [ix+0x%02x], c",
    "set 0, [ix+0x%02x], d",
    "set 0, [ix+0x%02x], e",
    "set 0, [ix+0x%02x], h",
    "set 0, [ix+0x%02x], l",
    "set 0, [ix+0x%02x]",
    "set 0, [ix+0x%02x], a",
    "set 1, [ix+0x%02x], b",
    "set 1, [ix+0x%02x], c",
    "set 1, [ix+0x%02x], d",
    "set 1, [ix+0x%02x], e",
    "set 1, [ix+0x%02x], h",
    "set 1, [ix+0x%02x], l",
    "set 1, [ix+0x%02x]",
    "set 1, [ix+0x%02x], a",
    "set 2, [ix+0x%02x], b",
    "set 2, [ix+0x%02x], c",
    "set 2, [ix+0x%02x], d",
    "set 2, [ix+0x%02x], e",
    "set 2, [ix+0x%02x], h",
    "set 2, [ix+0x%02x], l",
    "set 2, [ix+0x%02x]",
    "set 2, [ix+0x%02x], a",
    "set 3, [ix+0x%02x], b",
    "set 3, [ix+0x%02x], c",
    "set 3, [ix+0x%02x], d",
    "set 3, [ix+0x%02x], e",
    "set 3, [ix+0x%02x], h",
    "set 3, [ix+0x%02x], l",
    "set 3, [ix+0x%02x]",
    "set 3, [ix+0x%02x], a",
    "set 4, [ix+0x%02x], b",
    "set 4, [ix+0x%02x], c",
    "set 4, [ix+0x%02x], d",
    "set 4, [ix+0x%02x], e",
    "set 4, [ix+0x%02x], h",
    "set 4, [ix+0x%02x], l",
    "set 4, [ix+0x%02x]",
    "set 4, [ix+0x%02x], a",
    "set 5, [ix+0x%02x], b",
    "set 5, [ix+0x%02x], c",
    "set 5, [ix+0x%02x], d",
    "set 5, [ix+0x%02x], e",
    "set 5, [ix+0x%02x], h",
    "set 5, [ix+0x%02x], l",
    "set 5, [ix+0x%02x]",
    "set 5, [ix+0x%02x], a",
    "set 6, [ix+0x%02x], b",
    "set 6, [ix+0x%02x], c",
    "set 6, [ix+0x%02x], d",
    "set 6, [ix+0x%02x], e",
    "set 6, [ix+0x%02x], h",
    "set 6, [ix+0x%02x], l",
    "set 6, [ix+0x%02x]",
    "set 6, [ix+0x%02x], a",
    "set 7, [ix+0x%02x], b",
    "set 7, [ix+0x%02x], c",
    "set 7, [ix+0x%02x], d",
    "set 7, [ix+0x%02x], e",
    "set 7, [ix+0x%02x], h",
    "set 7, [ix+0x%02x], l",
    "set 7, [ix+0x%02x]",
    "set 7, [ix+0x%02x], a",
    "%x\rinvalid",
];

const Z80_FDCB: [&str; 201] = [
    "rlc b, [iy+0x%02x]",
    "rlc c, [iy+0x%02x]",
    "rlc d, [iy+0x%02x]",
    "rlc e, [iy+0x%02x]",
    "rlc h, [iy+0x%02x]",
    "rlc l, [iy+0x%02x]",
    "rlc [iy+0x%02x]",
    "rlc a, [iy+0x%02x]",
    "rrc b, [iy+0x%02x]",
    "rrc c, [iy+0x%02x]",
    "rrc d, [iy+0x%02x]",
    "rrc e, [iy+0x%02x]",
    "rrc h, [iy+0x%02x]",
    "rrc l, [iy+0x%02x]",
    "rrc [iy+0x%02x]",
    "rrc a, [iy+0x%02x]",
    "rl b, [iy+0x%02x]",
    "rl c, [iy+0x%02x]",
    "rl d, [iy+0x%02x]",
    "rl e, [iy+0x%02x]",
    "rl h, [iy+0x%02x]",
    "rl l, [iy+0x%02x]",
    "rl [iy+0x%02x]",
    "rl a, [iy+0x%02x]",
    "rr b, [iy+0x%02x]",
    "rr c, [iy+0x%02x]",
    "rr d, [iy+0x%02x]",
    "rr e, [iy+0x%02x]",
    "rr h, [iy+0x%02x]",
    "rr l, [iy+0x%02x]",
    "rr [iy+0x%02x]",
    "rr a, [iy+0x%02x]",
    "sla b, [iy+0x%02x]",
    "sla c, [iy+0x%02x]",
    "sla d, [iy+0x%02x]",
    "sla e, [iy+0x%02x]",
    "sla h, [iy+0x%02x]",
    "sla l, [iy+0x%02x]",
    "sla [iy+0x%02x]",
    "sla a, [iy+0x%02x]",
    "sra b, [iy+0x%02x]",
    "sra c, [iy+0x%02x]",
    "sra d, [iy+0x%02x]",
    "sra e, [iy+0x%02x]",
    "sra h, [iy+0x%02x]",
    "sra l, [iy+0x%02x]",
    "sra [iy+0x%02x]",
    "sra a, [iy+0x%02x]",
    "sll b, [iy+0x%02x]",
    "sll c, [iy+0x%02x]",
    "sll d, [iy+0x%02x]",
    "sll e, [iy+0x%02x]",
    "sll h, [iy+0x%02x]",
    "sll l, [iy+0x%02x]",
    "sll [iy+0x%02x]",
    "sll a, [iy+0x%02x]",
    "srl b, [iy+0x%02x]",
    "srl c, [iy+0x%02x]",
    "srl d, [iy+0x%02x]",
    "srl e, [iy+0x%02x]",
    "srl h, [iy+0x%02x]",
    "srl l, [iy+0x%02x]",
    "srl [iy+0x%02x]",
    "srl a, [iy+0x%02x]",
    "bit 0, [iy+0x%02x]",
    "bit 1, [iy+0x%02x]",
    "bit 2, [iy+0x%02x]",
    "bit 3, [iy+0x%02x]",
    "bit 4, [iy+0x%02x]",
    "bit 5, [iy+0x%02x]",
    "bit 6, [iy+0x%02x]",
    "bit 7, [iy+0x%02x]",
    "res 0, [iy+0x%02x], b",
    "res 0, [iy+0x%02x], c",
    "res 0, [iy+0x%02x], d",
    "res 0, [iy+0x%02x], e",
    "res 0, [iy+0x%02x], h",
    "res 0, [iy+0x%02x], l",
    "res 0, [iy+0x%02x]",
    "res 0, [iy+0x%02x], a",
    "res 1, [iy+0x%02x], b",
    "res 1, [iy+0x%02x], c",
    "res 1, [iy+0x%02x], d",
    "res 1, [iy+0x%02x], e",
    "res 1, [iy+0x%02x], h",
    "res 1, [iy+0x%02x], l",
    "res 1, [iy+0x%02x]",
    "res 1, [iy+0x%02x], a",
    "res 2, [iy+0x%02x], b",
    "res 2, [iy+0x%02x], c",
    "res 2, [iy+0x%02x], d",
    "res 2, [iy+0x%02x], e",
    "res 2, [iy+0x%02x], h",
    "res 2, [iy+0x%02x], l",
    "res 2, [iy+0x%02x]",
    "res 2, [iy+0x%02x], a",
    "res 3, [iy+0x%02x], b",
    "res 3, [iy+0x%02x], c",
    "res 3, [iy+0x%02x], d",
    "res 3, [iy+0x%02x], e",
    "res 3, [iy+0x%02x], h",
    "res 3, [iy+0x%02x], l",
    "res 3, [iy+0x%02x]",
    "res 3, [iy+0x%02x], a",
    "res 4, [iy+0x%02x], b",
    "res 4, [iy+0x%02x], c",
    "res 4, [iy+0x%02x], d",
    "res 4, [iy+0x%02x], e",
    "res 4, [iy+0x%02x], h",
    "res 4, [iy+0x%02x], l",
    "res 4, [iy+0x%02x]",
    "res 4, [iy+0x%02x], a",
    "res 5, [iy+0x%02x], b",
    "res 5, [iy+0x%02x], c",
    "res 5, [iy+0x%02x], d",
    "res 5, [iy+0x%02x], e",
    "res 5, [iy+0x%02x], h",
    "res 5, [iy+0x%02x], l",
    "res 5, [iy+0x%02x]",
    "res 5, [iy+0x%02x], a",
    "res 6, [iy+0x%02x], b",
    "res 6, [iy+0x%02x], c",
    "res 6, [iy+0x%02x], d",
    "res 6, [iy+0x%02x], e",
    "res 6, [iy+0x%02x], h",
    "res 6, [iy+0x%02x], l",
    "res 6, [iy+0x%02x]",
    "res 6, [iy+0x%02x], a",
    "res 7, [iy+0x%02x], b",
    "res 7, [iy+0x%02x], c",
    "res 7, [iy+0x%02x], d",
    "res 7, [iy+0x%02x], e",
    "res 7, [iy+0x%02x], h",
    "res 7, [iy+0x%02x], l",
    "res 7, [iy+0x%02x]",
    "res 7, [iy+0x%02x], a",
    "set 0, [iy+0x%02x], b",
    "set 0, [iy+0x%02x], c",
    "set 0, [iy+0x%02x], d",
    "set 0, [iy+0x%02x], e",
    "set 0, [iy+0x%02x], h",
    "set 0, [iy+0x%02x], l",
    "set 0, [iy+0x%02x]",
    "set 0, [iy+0x%02x], a",
    "set 1, [iy+0x%02x], b",
    "set 1, [iy+0x%02x], c",
    "set 1, [iy+0x%02x], d",
    "set 1, [iy+0x%02x], e",
    "set 1, [iy+0x%02x], h",
    "set 1, [iy+0x%02x], l",
    "set 1, [iy+0x%02x]",
    "set 1, [iy+0x%02x], a",
    "set 2, [iy+0x%02x], b",
    "set 2, [iy+0x%02x], c",
    "set 2, [iy+0x%02x], d",
    "set 2, [iy+0x%02x], e",
    "set 2, [iy+0x%02x], h",
    "set 2, [iy+0x%02x], l",
    "set 2, [iy+0x%02x]",
    "set 2, [iy+0x%02x], a",
    "set 3, [iy+0x%02x], b",
    "set 3, [iy+0x%02x], c",
    "set 3, [iy+0x%02x], d",
    "set 3, [iy+0x%02x], e",
    "set 3, [iy+0x%02x], h",
    "set 3, [iy+0x%02x], l",
    "set 3, [iy+0x%02x]",
    "set 3, [iy+0x%02x], a",
    "set 4, [iy+0x%02x], b",
    "set 4, [iy+0x%02x], c",
    "set 4, [iy+0x%02x], d",
    "set 4, [iy+0x%02x], e",
    "set 4, [iy+0x%02x], h",
    "set 4, [iy+0x%02x], l",
    "set 4, [iy+0x%02x]",
    "set 4, [iy+0x%02x], a",
    "set 5, [iy+0x%02x], b",
    "set 5, [iy+0x%02x], c",
    "set 5, [iy+0x%02x], d",
    "set 5, [iy+0x%02x], e",
    "set 5, [iy+0x%02x], h",
    "set 5, [iy+0x%02x], l",
    "set 5, [iy+0x%02x]",
    "set 5, [iy+0x%02x], a",
    "set 6, [iy+0x%02x], b",
    "set 6, [iy+0x%02x], c",
    "set 6, [iy+0x%02x], d",
    "set 6, [iy+0x%02x], e",
    "set 6, [iy+0x%02x], h",
    "set 6, [iy+0x%02x], l",
    "set 6, [iy+0x%02x]",
    "set 6, [iy+0x%02x], a",
    "set 7, [iy+0x%02x], b",
    "set 7, [iy+0x%02x], c",
    "set 7, [iy+0x%02x], d",
    "set 7, [iy+0x%02x], e",
    "set 7, [iy+0x%02x], h",
    "set 7, [iy+0x%02x], l",
    "set 7, [iy+0x%02x]",
    "set 7, [iy+0x%02x], a",
    "%x\rinvalid",
];

/// Z80 type bits from `z80_tab.h`: UNK=1, OP8=2, OP16=4, OP24=8,
/// ARG8=16, ARG16=32, ENC0=64, ENC1=128.
const Z80_UNK: u8 = 1;
const Z80_OP8: u8 = 2;
const Z80_OP16: u8 = 4;
const Z80_OP24: u8 = 8;
const Z80_ARG8: u8 = 16;
const Z80_ARG16: u8 = 32;
const Z80_ENC0: u8 = 64;
const Z80_ENC1: u8 = 128;

/// Z80 disassembly, a direct port of the reference
/// `libr/arch/p/z80/z80dis.c` + `z80_tab.h` (the reference has no
/// capstone Z80 backend, so the tables are copied verbatim).
///
/// Sizes come from the type bits of the (sub-)table entry
/// (`z80_op_size`); the ED/DD/FD tables are indexed through the
/// reference's branch-index functions, whose defaults land on the
/// tables' `"invalid"` entries. Names are printf-style templates:
/// `%02x`/`%04x`/`%x` are filled with the operand bytes in order,
/// except relative branches (`djnz`, `jr`), which print the absolute
/// 16-bit target. The DDCB/FDCB "invalid" entry is literally
/// `"%x\rinvalid"` in the reference table (`//HACK`), so it formats
/// to e.g. `"ab\rinvalid"` instead of failing — reproduced here.
fn decode_z80(bytes: &[u8], base: u64) -> Result<Instruction> {
    let b0 = *bytes.first().ok_or_else(|| err_trunc(0))?;
    let entry = Z80_OP[b0 as usize];
    // Size of the instruction (z80_op_size): the type comes from
    // the sub-table entry for prefixed opcodes, else the main table.
    let ty = match b0 {
        0xed => {
            let b1 = *bytes.get(1).ok_or_else(|| err_trunc(1))?;
            Z80_ED[z80_ed_index(b1)].1
        }
        0xcb => Z80_OP16,
        0xdd => {
            let b1 = *bytes.get(1).ok_or_else(|| err_trunc(1))?;
            Z80_DD[z80_fddd_index(b1)].1
        }
        0xfd => {
            let b1 = *bytes.get(1).ok_or_else(|| err_trunc(1))?;
            Z80_FD[z80_fddd_index(b1)].1
        }
        _ => entry.1,
    };
    let prefix = if ty & Z80_OP8 != 0 {
        1
    } else if ty & Z80_OP16 != 0 {
        2
    } else if ty & Z80_OP24 != 0 {
        3
    } else {
        0
    };
    let size = if ty & Z80_ARG16 != 0 {
        prefix + 2
    } else if ty & Z80_ARG8 != 0 {
        prefix + 1
    } else {
        prefix
    };
    if bytes.len() < size || size == 0 {
        return Err(err_trunc(bytes.len()));
    }
    let rd16 = |at: usize| -> u16 { u16::from_le_bytes([bytes[at], bytes[at + 1]]) };
    // Format the mnemonic string (z80dis).
    let text = match entry.1 {
        Z80_OP8 => entry.0.to_string(),
        t if t == Z80_OP8 ^ Z80_ARG8 => {
            if b0 == 0x10 || b0 == 0x18 || (b0 & 0xe7) == 0x20 {
                z80_fmt(entry.0, &[z80_rel_target(base, 2, bytes[1])])
            } else {
                z80_fmt(entry.0, &[bytes[1] as u64])
            }
        }
        t if t == Z80_OP8 ^ Z80_ARG16 => z80_fmt(entry.0, &[rd16(1) as u64]),
        Z80_OP16 => Z80_CB[bytes[1] as usize].to_string(), // 0xcb
        t if t == Z80_UNK ^ Z80_ENC1 => {
            // 0xed
            let (name, sub) = Z80_ED[z80_ed_index(bytes[1])];
            if sub == Z80_OP16 {
                name.to_string()
            } else if sub == Z80_OP16 ^ Z80_ARG16 {
                z80_fmt(name, &[rd16(2) as u64])
            } else {
                "invalid".to_string()
            }
        }
        t if t == Z80_UNK ^ Z80_ENC0 => {
            // 0xdd / 0xfd
            let (table, cbtab) = if b0 == 0xdd {
                (Z80_DD, Z80_DDCB)
            } else {
                (Z80_FD, Z80_FDCB)
            };
            let (name, sub) = table[z80_fddd_index(bytes[1])];
            if sub == Z80_OP16 {
                name.to_string()
            } else if sub == Z80_OP16 ^ Z80_ARG16 {
                z80_fmt(name, &[rd16(2) as u64])
            } else if sub == Z80_OP16 ^ Z80_ARG8 {
                z80_fmt(name, &[bytes[2] as u64])
            } else if sub == Z80_OP24 ^ Z80_ARG8 {
                z80_fmt(cbtab[z80_ddcb_index(bytes[3])], &[bytes[2] as u64])
            } else if sub == Z80_OP16 ^ Z80_ARG8 ^ Z80_ARG16 {
                z80_fmt(name, &[bytes[2] as u64, bytes[3] as u64])
            } else {
                "invalid".to_string()
            }
        }
        _ => "invalid".to_string(),
    };
    if text == "invalid" {
        return Err(Error::UnsupportedInstruction(format!(
            "invalid z80 opcode 0x{b0:02x}"
        )));
    }
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), mnemonic, operands);
    // The generic classifier misses a few Z80 forms; fix them up
    // following the reference plugin's type assignment.
    match insn.mnemonic.as_str() {
        "jp" => {
            insn.ty = if insn.operands.contains(',') {
                InsnType::Jcc
            } else {
                InsnType::Jmp
            };
            if !insn.operands.starts_with('(') && !insn.operands.starts_with('[') {
                insn.branch_target = Some(rd16(1) as u64);
            }
        }
        "jr" => {
            insn.ty = if insn.operands.contains(',') {
                InsnType::Jcc
            } else {
                InsnType::Jmp
            };
            insn.branch_target = Some(z80_rel_target(base, 2, bytes[1]));
        }
        "djnz" => {
            insn.ty = InsnType::Jcc;
            insn.branch_target = Some(z80_rel_target(base, 2, bytes[1]));
        }
        "call" => {
            insn.ty = if insn.operands.contains(',') {
                InsnType::Jcc
            } else {
                InsnType::Call
            };
            insn.branch_target = Some(rd16(1) as u64);
        }
        "ret" => {
            if !insn.operands.is_empty() {
                insn.ty = InsnType::Jcc;
            }
        }
        "reti" => insn.ty = InsnType::Ret,
        "rst" => {
            insn.ty = InsnType::Call;
            insn.branch_target = Some(((b0 >> 3) & 7) as u64 * 8);
        }
        "halt" => insn.ty = InsnType::Interrupt,
        _ => {}
    }
    Ok(insn)
}

/// Fill a Z80 name template's `%02x`/`%04x`/`%x` fields with `args`
/// in order (printf semantics: `%02x` is a minimum width of 2).
fn z80_fmt(template: &str, args: &[u64]) -> String {
    let mut out = String::with_capacity(template.len() + 8);
    let mut argi = 0;
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut pad = false;
        let mut width = 0usize;
        if chars.peek() == Some(&'0') {
            chars.next();
            pad = true;
        }
        while let Some(&d) = chars.peek() {
            if d.is_ascii_digit() {
                width = width * 10 + (d as usize - '0' as usize);
                chars.next();
            } else {
                break;
            }
        }
        if chars.peek() == Some(&'x') {
            chars.next();
            let v = args.get(argi).copied().unwrap_or(0);
            argi += 1;
            if pad {
                out.push_str(&format!("{v:0width$x}", width = width));
            } else {
                out.push_str(&format!("{v:x}"));
            }
        } else {
            out.push('%');
        }
    }
    out
}

/// Relative branch target, wrapped to the 16-bit address space
/// (`z80_rel_target` in the reference plugin).
fn z80_rel_target(addr: u64, ilen: u64, rel: u8) -> u64 {
    let disp = rel as i8 as i64;
    (addr & !0xffff) | ((addr.wrapping_add(ilen).wrapping_add(disp as u64)) & 0xffff)
}

/// `z80_ed_branch_index_res` in `z80_tab.h`.
fn z80_ed_index(hex: u8) -> usize {
    let h = hex as i32;
    if hex > 0x3f && hex < 0x4c {
        return (h - 0x40) as usize;
    }
    if hex == 0x4d {
        return 0x0c;
    }
    if hex > 0x4d && hex < 0x54 {
        return (h - 0x42) as usize;
    }
    if hex > 0x55 && hex < 0x5c {
        return (h - 0x44) as usize;
    }
    if hex > 0x5d && hex < 0x63 {
        return (h - 0x46) as usize;
    }
    if hex > 0x66 && hex < 0x6b {
        return (h - 0x4a) as usize;
    }
    if hex > 0x6e && hex < 0x74 {
        return (h - 0x4e) as usize;
    }
    if hex > 0x77 && hex < 0x7c {
        return (h - 0x52) as usize;
    }
    if hex > 0x9f && hex < 0xa4 {
        return (h - 0x76) as usize;
    }
    if hex > 0xa7 && hex < 0xac {
        return (h - 0x7a) as usize;
    }
    if hex > 0xaf && hex < 0xb4 {
        return (h - 0x7e) as usize;
    }
    if hex > 0xb7 && hex < 0xbc {
        return (h - 0x82) as usize;
    }
    0x3b
}

/// `z80_fddd_branch_index_res` in `z80_tab.h`.
fn z80_fddd_index(hex: u8) -> usize {
    let h = hex as i32;
    match hex {
        0x09 => 0x00,
        0x19 => 0x01,
        0x21..=0x26 => (h - 0x1f) as usize,
        0x29..=0x2e => (h - 0x21) as usize,
        0x34..=0x36 => (h - 0x26) as usize,
        0x39 => 0x11,
        0x44..=0x46 => (h - 0x32) as usize,
        0x4c..=0x4e => (h - 0x37) as usize,
        0x54..=0x56 => (h - 0x3c) as usize,
        0x5c..=0x5e => (h - 0x41) as usize,
        0x60..=0x75 => (h - 0x42) as usize,
        0x77 => 0x34,
        0x7c..=0x7e => (h - 0x47) as usize,
        0x84..=0x86 => (h - 0x4c) as usize,
        0x8c..=0x8e => (h - 0x51) as usize,
        0x94..=0x96 => (h - 0x56) as usize,
        0x9c..=0x9e => (h - 0x5b) as usize,
        0xa4..=0xa6 => (h - 0x60) as usize,
        0xac..=0xae => (h - 0x65) as usize,
        0xb4..=0xb6 => (h - 0x6a) as usize,
        0xbc..=0xbe => (h - 0x6f) as usize,
        0xcb => 0x50,
        0xe1 => 0x51,
        0xe3 => 0x52,
        0xe5 => 0x53,
        0xe9 => 0x54,
        0xf9 => 0x55,
        _ => 0x56,
    }
}

/// `z80_op_24_branch_index_res` in `z80_tab.h` (DDCB/FDCB).
fn z80_ddcb_index(hex: u8) -> usize {
    if hex < 0x40 {
        return hex as usize;
    }
    if hex < 0x80 {
        if hex & 0x07 == 0x06 {
            return 0x40 + (((hex - 0x46) >> 3) as usize);
        }
        return 0xc8;
    }
    (hex - 0x38) as usize
}

fn decode_m6502(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (mnemonic, mode) = OP6502[op as usize];
    let size = match mode {
        M6502_IMP | M6502_ACC => 1,
        M6502_IMM | M6502_ZP | M6502_ZPX | M6502_ZPY | M6502_INDX | M6502_INDY | M6502_REL => 2,
        _ => 3,
    };
    if bytes.len() < size {
        return Err(err_trunc(bytes.len()));
    }
    let mut branch_target: Option<u64> = None;
    let operands = match mode {
        M6502_IMP => String::new(),
        M6502_ACC => "a".to_string(),
        M6502_IMM => format!("#0x{:02x}", bytes[1]),
        M6502_ZP => format!("0x{:02x}", bytes[1]),
        M6502_ZPX => format!("0x{:02x},x", bytes[1]),
        M6502_ZPY => format!("0x{:02x},y", bytes[1]),
        M6502_ABS => format!("0x{:04x}", get_u16(bytes, 1)?),
        M6502_ABSX => format!("0x{:04x},x", get_u16(bytes, 1)?),
        M6502_ABSY => format!("0x{:04x},y", get_u16(bytes, 1)?),
        M6502_IND => format!("(0x{:04x})", get_u16(bytes, 1)?),
        M6502_INDX => format!("(0x{:02x},x)", bytes[1]),
        M6502_INDY => format!("(0x{:02x}),y", bytes[1]),
        M6502_REL => {
            // The reference's branch_target is a ut16: pc + 2 + rel,
            // wrapped to 16 bits.
            let rel = bytes[1] as i8 as i64;
            let target = base.wrapping_add(2).wrapping_add(rel as u64) & 0xffff;
            branch_target = Some(target);
            format!("0x{target:06x}")
        }
        _ => unreachable!(),
    };
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), mnemonic, operands);
    match mnemonic {
        "jmp" => {
            insn.ty = InsnType::Jmp;
            if mode == M6502_ABS {
                branch_target = Some(get_u16(bytes, 1)? as u64);
            }
        }
        "jsr" => {
            insn.ty = InsnType::Call;
            branch_target = Some(get_u16(bytes, 1)? as u64);
        }
        "rts" | "rti" => insn.ty = InsnType::Ret,
        "bpl" | "bmi" | "bvc" | "bvs" | "bcc" | "bcs" | "bne" | "beq" => {
            insn.ty = InsnType::Jcc;
        }
        "nop" => insn.ty = InsnType::Nop,
        _ => {}
    }
    insn.branch_target = branch_target;
    Ok(insn)
}

// ---------------------------------------------------------------- CHIP-8
//
// A direct port of the reference's `libr/arch/p/chip8/plugin.c`
// decoder: every opcode is 2 bytes, big-endian. The reference keeps
// the whole disassembly in one string; here it is split into
// mnemonic + operands at the first space. Conditional skips and
// calls record their branch targets the way the reference records
// `jump`/`fail`.

fn decode_chip8(bytes: &[u8], base: u64) -> Result<Instruction> {
    if bytes.len() < 2 {
        return Err(err_trunc(bytes.len()));
    }
    let opcode = u16::from_be_bytes([bytes[0], bytes[1]]);
    let x = ((opcode >> 8) & 0x0f) as u8;
    let y = ((opcode >> 4) & 0x0f) as u8;
    let nibble = (opcode & 0x0f) as u8;
    let nnn = opcode & 0x0fff;
    let kk = (opcode & 0xff) as u8;
    let (text, ty, branch_target): (String, InsnType, Option<u64>) = match opcode >> 12 {
        0x0 => match opcode {
            0x00e0 => ("cls".to_string(), InsnType::Other, None),
            0x00ee => ("ret".to_string(), InsnType::Ret, None),
            0x00fb => ("scr".to_string(), InsnType::Other, None),
            0x00fc => ("scl".to_string(), InsnType::Other, None),
            0x00fd => ("exit".to_string(), InsnType::Other, None),
            0x00fe => ("low".to_string(), InsnType::Other, None),
            0x00ff => ("high".to_string(), InsnType::Other, None),
            _ if opcode & 0xfff0 == 0x00c0 => (format!("scd 0x{nibble:x}"), InsnType::Other, None),
            _ => ("invalid".to_string(), InsnType::Invalid, None),
        },
        0x1 => (
            format!("jp 0x{nnn:03x}"),
            InsnType::Jmp,
            Some(u64::from(nnn)),
        ),
        0x2 => (
            format!("call 0x{nnn:03x}"),
            InsnType::Call,
            Some(u64::from(nnn)),
        ),
        0x3 => (
            format!("se v{x:x}, 0x{kk:02x}"),
            InsnType::Jcc,
            Some(base + 4),
        ),
        0x4 => (
            format!("sne v{x:x}, 0x{kk:02x}"),
            InsnType::Jcc,
            Some(base + 4),
        ),
        0x5 => (format!("se v{x:x}, v{y:x}"), InsnType::Jcc, Some(base + 4)),
        0x6 => (format!("ld v{x:x}, 0x{kk:02x}"), InsnType::Mov, None),
        0x7 => (format!("add v{x:x}, 0x{kk:02x}"), InsnType::Add, None),
        0x8 => match nibble {
            0x0 => (format!("ld v{x:x}, v{y:x}"), InsnType::Mov, None),
            0x1 => (format!("or v{x:x}, v{y:x}"), InsnType::Or, None),
            0x2 => (format!("and v{x:x}, v{y:x}"), InsnType::And, None),
            0x3 => (format!("xor v{x:x}, v{y:x}"), InsnType::Xor, None),
            0x4 => (format!("add v{x:x}, v{y:x}"), InsnType::Add, None),
            0x5 => (format!("sub v{x:x}, v{y:x}"), InsnType::Sub, None),
            0x6 => (format!("shr v{x:x}, v{y:x}"), InsnType::Shr, None),
            0x7 => (format!("subn v{x:x}, v{y:x}"), InsnType::Sub, None),
            0xe => (format!("shl v{x:x}, v{y:x}"), InsnType::Shl, None),
            _ => ("invalid".to_string(), InsnType::Invalid, None),
        },
        0x9 if nibble == 0 => (format!("sne v{x:x}, v{y:x}"), InsnType::Jcc, Some(base + 4)),
        0x9 => (format!("sne v{x:x}, v{y:x}"), InsnType::Other, None),
        0xa => (format!("ld i, 0x{nnn:03x}"), InsnType::Mov, None),
        0xb => (
            format!("jp v0, 0x{nnn:03x}"),
            InsnType::Jmp,
            Some(u64::from(nnn)),
        ),
        0xc => (format!("rnd v{x:x}, 0x{kk:02x}"), InsnType::Other, None),
        0xd => (
            format!("drw v{x:x}, v{y:x}, 0x{nibble:x}"),
            InsnType::Other,
            None,
        ),
        0xe => match kk {
            0x9e => (format!("skp v{x:x}"), InsnType::Jcc, Some(base + 4)),
            0xa1 => (format!("sknp v{x:x}"), InsnType::Jcc, Some(base + 4)),
            _ => ("invalid".to_string(), InsnType::Invalid, None),
        },
        0xf => match kk {
            0x07 => (format!("ld v{x:x}, dt"), InsnType::Mov, None),
            0x0a => (format!("ld v{x:x}, k"), InsnType::Mov, None),
            0x15 => (format!("ld dt, v{x:x}"), InsnType::Mov, None),
            0x18 => (format!("ld st, v{x:x}"), InsnType::Mov, None),
            0x1e => (format!("add i, v{x:x}"), InsnType::Add, None),
            0x29 => (format!("ld f, v{x:x}"), InsnType::Load, None),
            0x30 => (format!("ld hf, v{x:x}"), InsnType::Load, None),
            0x33 => (format!("ld b, v{x:x}"), InsnType::Store, None),
            0x55 => (format!("ld [i], v{x:x}"), InsnType::Store, None),
            0x65 => (format!("ld v{x:x}, [i]"), InsnType::Load, None),
            0x75 => (format!("ld r, v{x:x}"), InsnType::Store, None),
            0x85 => (format!("ld v{x:x}, r"), InsnType::Load, None),
            _ => ("invalid".to_string(), InsnType::Invalid, None),
        },
        _ => ("invalid".to_string(), InsnType::Invalid, None),
    };
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let mut insn = Instruction::new(base, bytes[..2].to_vec(), mnemonic, operands);
    insn.ty = ty;
    insn.branch_target = branch_target;
    Ok(insn)
}

// ---------------------------------------------------------------- brainfuck
//
// A direct port of the reference's `libr/arch/p/bf/plugin.c`
// decoder. Runs of the same byte collapse into one instruction
// (`+++` -> `add [ptr], 3`); the repeat count is part of the
// disassembly text for every byte, but only `>`, `<`, `+` and `-`
// actually consume the run — brackets and other bytes are size 1,
// so `[[` prints `while [ptr], 2` and then `while [ptr]` again.
// A `[` scans the supplied bytes for its matching `]` (nesting
// aware) and records the address just past it as its branch target,
// like the reference's `jump` field.

fn decode_bf(bytes: &[u8], base: u64) -> Result<Instruction> {
    if bytes.is_empty() {
        return Err(err_trunc(0));
    }
    let byte = bytes[0];
    // Traps never count repetitions, like the reference.
    let rep = if byte == 0x00 || byte == 0xff {
        1
    } else {
        bytes.iter().take_while(|&&b| b == byte).count()
    };
    let (base_text, ty): (&str, InsnType) = match byte {
        b'[' => ("while [ptr]", InsnType::Jcc),
        b']' => ("loop", InsnType::Jmp),
        b'>' => (if rep > 1 { "add ptr" } else { "inc ptr" }, InsnType::Add),
        b'<' => (if rep > 1 { "sub ptr" } else { "dec ptr" }, InsnType::Sub),
        b'+' => (
            if rep > 1 { "add [ptr]" } else { "inc [ptr]" },
            InsnType::Add,
        ),
        b'-' => (
            if rep > 1 { "sub [ptr]" } else { "dec [ptr]" },
            InsnType::Sub,
        ),
        b',' => ("in [ptr]", InsnType::Load),
        b'.' => ("out [ptr]", InsnType::Store),
        0x00 | 0xff => ("trap", InsnType::Trap),
        _ => ("nop", InsnType::Nop),
    };
    let text = if rep > 1 {
        if base_text.contains(' ') {
            format!("{base_text}, {rep}")
        } else {
            format!("{base_text} {rep}")
        }
    } else {
        base_text.to_string()
    };
    let size = match byte {
        b'>' | b'<' | b'+' | b'-' => rep,
        _ => 1,
    };
    let branch_target = if byte == b'[' {
        let mut level = 0i32;
        let mut target = None;
        for (i, &b) in bytes.iter().enumerate().skip(1) {
            match b {
                b'[' => level += 1,
                b']' => {
                    level -= 1;
                    if level < 0 {
                        target = Some(base + i as u64 + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        target
    } else {
        None
    };
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), mnemonic, operands);
    insn.ty = ty;
    insn.branch_target = branch_target;
    Ok(insn)
}

// ---------------------------------------------------------------- Java bytecode
//
// A direct port of the reference's shlr/java/code.c
// (`java_print_opcode`) plus the op-type mapping in
// libr/arch/p/java/plugin.c (`map_java_op_to_anal_op_type` and
// `decode`). The opcode table itself lives in `java_ops.rs`,
// generated from the reference's shlr/java/ops.c.
//
// The decoder has no constant pool: CP references print the
// reference's no-bin form `(<idx>) INVALID CP_OBJ`, exactly what
// its `r_bin_java_resolve_*` returns for a NULL bin object (what
// `rasm2 -a java` prints). A loaded class file resolves them —
// that needs the CP threaded through the disassembler, which is a
// round-26 item (see docs/round25/parity.md).
//
// Operand quirks reproduced from code.c:
// * `ldc`/`ldc_w`/`ldc2_w`/invokes/field ops print the resolved CP
//   name when a bin is present, else `(<idx>) INVALID CP_OBJ`.
// * `ifnull`/`ifnonnull` are NOT in the branch case list, so they
//   take the generic size-3 form: `ifnull 0x00c6 0x0000`.
// * `goto_w`/`jsr_w` take the generic size-5 form: `goto_w 0`.
// * `multianewarray` (size 4) hits no generic case, so it prints
//   nothing in the reference — the plugin then reports it as
//   `invalid` with size 4.
// * Branches print the absolute target (`addr + delta`), formatted
//   as `0x%04x` (at least 4 hex digits).
// * Switches compute their size like the reference's
//   `enter_switch_op`: padding to a 4-byte boundary from the
//   instruction address, then the table; a table that does not fit
//   in the supplied bytes decodes as size 1.

use crate::java_ops::{JAVA_FLOW, JAVA_OPS, JavaFlow};

/// Switch size like the reference's `enter_switch_op` in
/// shlr/java/code.c: returns (size, default target).
fn java_switch_size(op: u8, base: u64, bytes: &[u8]) -> (usize, u64) {
    let len = bytes.len();
    let padding = (4 - ((base + 1) & 3)) & 3;
    let header = 1 + padding as usize;
    let mut size = 1usize;
    let mut def_jmp = 0i64;
    if len >= header + 8 {
        def_jmp = i32::from_be_bytes([
            bytes[header],
            bytes[header + 1],
            bytes[header + 2],
            bytes[header + 3],
        ]) as i64;
        if op == 0xaa && len >= header + 12 {
            let min = i32::from_be_bytes([
                bytes[header + 4],
                bytes[header + 5],
                bytes[header + 6],
                bytes[header + 7],
            ]) as i64;
            let max = i32::from_be_bytes([
                bytes[header + 8],
                bytes[header + 9],
                bytes[header + 10],
                bytes[header + 11],
            ]) as i64;
            let cases = max - min + 1;
            if cases > 0 && cases <= (len - header - 12) as i64 / 4 {
                size = header + 12 + cases as usize * 4;
            }
        } else if op == 0xab {
            let pairs = i32::from_be_bytes([
                bytes[header + 4],
                bytes[header + 5],
                bytes[header + 6],
                bytes[header + 7],
            ]) as i64;
            if pairs >= 0 && pairs <= (len - header - 8) as i64 / 8 {
                size = header + 8 + pairs as usize * 8;
            }
        }
    }
    (size, base.wrapping_add(def_jmp as u64))
}

fn decode_java(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (name, fixed_size) = JAVA_OPS[op as usize];
    let flow = JAVA_FLOW[op as usize];
    let len = bytes.len();
    // The reference's java_print_opcode returns -1 (invalid) when
    // the special cases do not have enough bytes; the generic case
    // prints "truncated" and returns -1 when the fixed size does
    // not fit. Either way the instruction does not decode here —
    // the tolerant path skips one byte, like the reference's `pd`
    // printing `invalid` for the truncated tail.
    let need = |n: usize| -> Result<()> { if len < n { Err(err_trunc(len)) } else { Ok(()) } };
    let be_u16 =
        |i: usize| -> Result<u16> { Ok(u16::from_be_bytes([get(bytes, i)?, get(bytes, i + 1)?])) };
    let (mnemonic, operands, size, ty, branch_target): (
        String,
        String,
        usize,
        InsnType,
        Option<u64>,
    ) = match op {
        // bipush: signed byte operand.
        0x10 => {
            need(2)?;
            (
                name.to_string(),
                format!("{}", bytes[1] as i8),
                2,
                InsnType::Push,
                None,
            )
        }
        // sipush: the reference prints the operand UNSIGNED
        // (USHORT), unlike bipush.
        0x11 => {
            need(3)?;
            (
                name.to_string(),
                format!("{}", be_u16(1)?),
                3,
                InsnType::Push,
                None,
            )
        }
        // ldc: one-byte CP index.
        0x12 => {
            need(2)?;
            (
                name.to_string(),
                format!("({}) INVALID CP_OBJ", bytes[1]),
                2,
                InsnType::Push,
                None,
            )
        }
        // ldc_w / ldc2_w: two-byte CP index.
        0x13 | 0x14 => {
            need(3)?;
            (
                name.to_string(),
                format!("({}) INVALID CP_OBJ", be_u16(1)?),
                3,
                InsnType::Push,
                None,
            )
        }
        // iinc: two one-byte operands.
        0x84 => {
            need(3)?;
            (
                name.to_string(),
                format!("{} {}", bytes[1], bytes[2]),
                3,
                InsnType::Add,
                None,
            )
        }
        // 16-bit relative branches (ifeq..jsr): absolute target.
        0x99..=0xa8 => {
            need(3)?;
            let delta = be_u16(1)? as i16 as i64;
            let target = base.wrapping_add(delta as u64);
            let ty = if op == 0xa7 {
                InsnType::Jmp
            } else if op == 0xa8 {
                InsnType::Call
            } else {
                InsnType::Jcc
            };
            (
                name.to_string(),
                format!("0x{target:04x}"),
                3,
                ty,
                Some(target),
            )
        }
        // tableswitch / lookupswitch: variable size.
        0xaa | 0xab => {
            let (size, target) = java_switch_size(op, base, bytes);
            (
                name.to_string(),
                format!("default: 0x{target:04x}"),
                size,
                // No Switch variant in InsnType: a switch is an
                // unconditional multi-way jump ending the block,
                // so it flows like Jmp to the default target.
                InsnType::Jmp,
                Some(target),
            )
        }
        // Invokes: two-byte CP index (invokeinterface and
        // invokedynamic are 5 bytes; the trailing bytes are the
        // count/zero the reference ignores).
        0xb6..=0xba => {
            need(3)?;
            (
                name.to_string(),
                format!("({}) INVALID CP_OBJ", be_u16(1)?),
                fixed_size as usize,
                InsnType::Call,
                None,
            )
        }
        // new / anewarray / checkcast / instanceof: CP index.
        0xbb | 0xbd | 0xc0 | 0xc1 => {
            need(3)?;
            let ty = match op {
                0xbb | 0xbd => InsnType::Call,
                0xc0 => InsnType::Mov,
                _ => InsnType::Other,
            };
            (
                name.to_string(),
                format!("({}) INVALID CP_OBJ", be_u16(1)?),
                3,
                ty,
                None,
            )
        }
        // getstatic / putstatic / getfield / putfield: CP index.
        0xb2..=0xb5 => {
            need(3)?;
            let ty = if op == 0xb2 || op == 0xb4 {
                InsnType::Load
            } else {
                InsnType::Store
            };
            (
                name.to_string(),
                format!("({}) INVALID CP_OBJ", be_u16(1)?),
                3,
                ty,
                None,
            )
        }
        // 32-bit relative branches.
        0xc8 | 0xc9 => {
            // Generic size-5 form in code.c: `%s %d` with bytes[1].
            // The flow type still follows the reference's plugin:
            // goto_w is a jump, jsr_w a call.
            need(5)?;
            let delta = i32::from_be_bytes([
                get(bytes, 1)?,
                get(bytes, 2)?,
                get(bytes, 3)?,
                get(bytes, 4)?,
            ]) as i64;
            let target = base.wrapping_add(delta as u64);
            let ty = if op == 0xc8 {
                InsnType::Jmp
            } else {
                InsnType::Call
            };
            (
                name.to_string(),
                format!("{}", bytes[1]),
                5,
                ty,
                Some(target),
            )
        }
        // multianewarray: no generic case prints anything, so the
        // reference reports it as `invalid` — with its size of 4.
        0xc5 => {
            need(4)?;
            (
                "invalid".to_string(),
                String::new(),
                4,
                InsnType::Invalid,
                None,
            )
        }
        // ifnull / ifnonnull: generic size-3 form — the reference
        // prints the opcode byte and the first operand byte in hex.
        0xc6 | 0xc7 => {
            need(3)?;
            (
                name.to_string(),
                format!("0x{op:04x} 0x{:04x}", bytes[1]),
                3,
                InsnType::Jcc,
                // The reference's plugin never sets a jump target
                // for these (its CJMP arm keys on the op type, and
                // the generic form carries no target); the flow
                // type is still conditional.
                None,
            )
        }
        _ => {
            let size = fixed_size as usize;
            if len < size {
                return Err(err_trunc(len));
            }
            let ty = match flow {
                JavaFlow::Nop => InsnType::Nop,
                JavaFlow::Cjmp => InsnType::Jcc,
                JavaFlow::Jmp => InsnType::Jmp,
                JavaFlow::Call => InsnType::Call,
                JavaFlow::Ret => InsnType::Ret,
                JavaFlow::Switch => InsnType::Jmp,
                JavaFlow::Trap => InsnType::Trap,
                JavaFlow::Swi => InsnType::Interrupt,
                JavaFlow::Other => java_plain_ty(op),
            };
            let operands = match size {
                1 => String::new(),
                2 => format!("{}", bytes[1]),
                3 => format!("0x{:04x} 0x{:04x}", bytes[0], bytes[1]),
                5 => format!("{}", bytes[1]),
                // No size-4 opcode reaches here (multianewarray is
                // handled above); a table change landing one here
                // prints nothing, like the reference's generic
                // switch with no matching case.
                _ => String::new(),
            };
            // 16-bit relative branches are all handled above; the
            // only flow opcodes reaching here are ret (0xa9, size 2)
            // and the returns, which carry no target.
            (name.to_string(), operands, size, ty, None)
        }
    };
    // invokeinterface/invokedynamic report their table size (5) even
    // when only the CP index bytes are present — the reference decodes
    // `b9 00 2b 02` (4 bytes) as invokeinterface — so the byte vector
    // is clamped to what is actually available instead of panicking.
    let mut insn = Instruction::new(base, bytes[..size.min(len)].to_vec(), mnemonic, operands);
    insn.ty = ty;
    insn.branch_target = branch_target;
    Ok(insn)
}

/// Plain (non-flow) type for a JVM opcode, following the
/// reference plugin's op-type mapping: loads push, stores pop,
/// arithmetic maps to its operator, conversions are moves.
fn java_plain_ty(op: u8) -> InsnType {
    match op {
        // aconst_null, iconst_*, lconst_*, fconst_*, dconst_*,
        // xload[_n], xaload: values pushed on the stack.
        0x01..=0x35 => InsnType::Load,
        // xstore[_n], xastore: values popped off the stack.
        0x36..=0x56 => InsnType::Store,
        // pop, pop2.
        0x57 | 0x58 => InsnType::Pop,
        // dup, dup_x1, dup_x2, dup2, dup2_x1, dup2_x2.
        0x59..=0x5e => InsnType::Push,
        // swap.
        0x5f => InsnType::Mov,
        // iadd/ladd/fadd/dadd.
        0x60..=0x63 => InsnType::Add,
        // isub/lsub/fsub/dsub.
        0x64..=0x67 => InsnType::Sub,
        // imul/lmul/fmul/dmul.
        0x68..=0x6b => InsnType::Mul,
        // idiv/ldiv/fdiv/ddiv.
        0x6c..=0x6f => InsnType::Div,
        // irem/lrem/frem/drem.
        0x70..=0x73 => InsnType::Mod,
        // ineg/lneg/fneg/dneg: the reference maps these to NOT.
        0x74..=0x77 => InsnType::Not,
        // ishl/lshl.
        0x78 | 0x79 => InsnType::Shl,
        // ishr/lshr/iushr/lushr.
        0x7a..=0x7d => InsnType::Shr,
        // iand/land.
        0x7e | 0x7f => InsnType::And,
        // ior/lor.
        0x80 | 0x81 => InsnType::Or,
        // ixor/lxor.
        0x82 | 0x83 => InsnType::Xor,
        // i2l..i2s conversions: casts are moves.
        0x85..=0x93 => InsnType::Mov,
        // lcmp/fcmpl/fcmpg/dcmpl/dcmpg.
        0x94..=0x98 => InsnType::Cmp,
        // arraylength.
        0xbe => InsnType::Call,
        // wide: repeats the next instruction; on its own it is
        // the reference's NULL op.
        0xc4 => InsnType::Other,
        // monitorenter / monitorexit.
        0xc2 => InsnType::Push,
        0xc3 => InsnType::Pop,
        // breakpoint is Interrupt via the flow table; impdep and
        // undefined land here.
        0xfe | 0xff => InsnType::Invalid,
        _ => InsnType::Other,
    }
}

// ---------------------------------------------------------------- Uxn / Ws / Malbolge
//
// Round 30 parity. Uxn: port of libr/arch/p/uxn/uxndisass.inc.c,
// including its operand-length quirks (0x80 `lit` and 0xa0..=0xbf
// take a 16-bit operand, 0x2c..=0x2e likewise, 0x60 `jsi` and the
// rest of >=0x80 take one byte, `jci`/`jmi` take none; truncated
// operands read as zero, as the reference's padded buffer does).
// Ws: port of libr/arch/p/ws/wsdis.c, including `push` printing
// the instruction size instead of the value. Malbolge: port of
// libr/arch/p/malbolge/plugin.c (not registered in the installed
// reference build, like bin_ftab in round 19; verified against
// the source).

const UXN_MNEMONICS: [&str; 256] = [
    "brk", "inc", "pop", "nip", "swp", "rot", "dup", "ovr", "equ", "neq", "gth", "lth", "jmp",
    "jcn", "jsr", "sth", "ldz", "stz", "ldr", "str", "lda", "sta", "dei", "deo", "add", "sub",
    "mul", "div", "and", "ora", "eor", "sft", "jci", "inc2", "pop2", "nip2", "swp2", "rot2",
    "dup2", "ovr2", "equ2", "neq2", "gth2", "lth2", "jmp2", "jcn2", "jsr2", "sth2", "ldz2", "stz2",
    "ldr2", "str2", "lda2", "sta2", "dei2", "deo2", "add2", "sub2", "mul2", "div2", "and2", "ora2",
    "eor2", "sft2", "jmi", "incr", "popr", "nipr", "swpr", "rotr", "dupr", "ovrr", "equr", "neqr",
    "gthr", "lthr", "jmpr", "jcnr", "jsrr", "sthr", "ldzr", "stzr", "ldrr", "strr", "ldar", "star",
    "deir", "deor", "addr", "subr", "mulr", "divr", "andr", "orar", "eorr", "sftr", "jsi", "inc2r",
    "pop2r", "nip2r", "swp2r", "rot2r", "dup2r", "ovr2r", "equ2r", "neq2r", "gth2r", "lth2r",
    "jmp2r", "jcn2r", "jsr2r", "sth2r", "ldz2r", "stz2r", "ldr2r", "str2r", "lda2r", "sta2r",
    "dei2r", "deo2r", "add2r", "sub2r", "mul2r", "div2r", "and2r", "ora2r", "eor2r", "sft2r",
    "lit", "inck", "popk", "nipk", "swpk", "rotk", "dupk", "ovrk", "equk", "neqk", "gthk", "lthk",
    "jmpk", "jcnk", "jsrk", "sthk", "ldzk", "stzk", "ldrk", "strk", "ldak", "stak", "deik", "deok",
    "addk", "subk", "mulk", "divk", "andk", "orak", "eork", "sftk", "lit2", "inc2k", "pop2k",
    "nip2k", "swp2k", "rot2k", "dup2k", "ovr2k", "equ2k", "neq2k", "gth2k", "lth2k", "jmp2k",
    "jcn2k", "jsr2k", "sth2k", "ldz2k", "stz2k", "ldr2k", "str2k", "lda2k", "sta2k", "dei2k",
    "deo2k", "add2k", "sub2k", "mul2k", "div2k", "and2k", "ora2k", "eor2k", "sft2k", "litr",
    "inckr", "popkr", "nipkr", "swpkr", "rotkr", "dupkr", "ovrkr", "equkr", "neqkr", "gthkr",
    "lthkr", "jmpkr", "jcnkr", "jsrkr", "sthkr", "ldzkr", "stzkr", "ldrkr", "strkr", "ldakr",
    "stakr", "deikr", "deokr", "addkr", "subkr", "mulkr", "divkr", "andkr", "orakr", "eorkr",
    "sftkr", "lit2r", "inc2kr", "pop2kr", "nip2kr", "swp2kr", "rot2kr", "dup2kr", "ovr2kr",
    "equ2kr", "neq2kr", "gth2kr", "lth2kr", "jmp2kr", "jcn2kr", "jsr2kr", "sth2kr", "ldz2kr",
    "stz2kr", "ldr2kr", "str2kr", "lda2kr", "sta2kr", "dei2kr", "deo2kr", "add2kr", "sub2kr",
    "mul2kr", "div2kr", "and2kr", "ora2kr", "eor2kr", "sft2kr",
];

fn split_text(base: u64, bytes: &[u8], size: usize, text: String) -> Instruction {
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    let take = size.min(bytes.len()).max(1);
    Instruction::new(base, bytes[..take].to_vec(), mnemonic, operands)
}

fn decode_uxn(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let name = UXN_MNEMONICS[op as usize];
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let (text, size) = if op == 0x80 || (0xa0..=0xbf).contains(&op) || (0x2c..=0x2e).contains(&op) {
        (
            format!("{name} 0x{:04x}", ((b(1) as u16) << 8) | b(2) as u16),
            3,
        )
    } else if op == 0x60 || op >= 0x80 {
        (format!("{name} 0x{:02x}", b(1)), 2)
    } else {
        (name.to_string(), 1)
    };
    Ok(split_text(base, bytes, size, text))
}

fn decode_malbolge(bytes: &[u8], base: u64) -> Result<Instruction> {
    let byte = get(bytes, 0)? as u64;
    let (text, ty) = match (byte + base) % 94 {
        4 => ("jmp [d]", InsnType::Jmp),
        5 => ("out a", InsnType::Other),
        23 => ("in a", InsnType::Other),
        39 => ("rotr [d], mov a, [d]", InsnType::Other),
        40 => ("mov d, [d]", InsnType::Load),
        62 => ("crz [d], a, mov a, [d]", InsnType::Xor),
        81 => ("end", InsnType::Trap),
        _ => ("nop", InsnType::Nop),
    };
    let mut insn = split_text(base, bytes, 1, text.to_string());
    insn.ty = ty;
    Ok(insn)
}

fn ws_token(bytes: &[u8], from: usize) -> Option<usize> {
    (from..bytes.len()).find(|&i| matches!(bytes[i], b' ' | b'\t' | 10))
}

// get_ws_val: sign token, then space/tab bits until LF.
fn ws_val(bytes: &[u8], from: usize, len: usize) -> i32 {
    let end = (from + len).min(bytes.len());
    let Some(mut tok) = ws_token(&bytes[..end], from) else {
        return 0;
    };
    let sig = bytes[tok] == b'\t';
    let mut ret: i32 = 0;
    for _ in 0..30 {
        tok += 1;
        let Some(next) = ws_token(&bytes[..end], tok) else {
            return if sig { -ret } else { ret };
        };
        tok = next;
        if bytes[tok] == 10 {
            return if sig { -ret } else { ret };
        }
        ret = (ret << 1) + (bytes[tok] == b'\t') as i32;
    }
    if sig { -ret } else { ret }
}

// test_ws_token_exist: token steps until `token` (never -1).
fn ws_steps(bytes: &[u8], from: usize, token: u8, len: usize) -> usize {
    let end = (from + len).min(bytes.len());
    let mut ptr = ws_token(&bytes[..end], from);
    let mut size = 1usize;
    while let Some(p) = ptr {
        if bytes[p] == token {
            break;
        }
        ptr = ws_token(&bytes[..end], p + 1);
        size += 1;
    }
    size
}

fn decode_ws(bytes: &[u8], base: u64) -> Result<Instruction> {
    let first = get(bytes, 0)?;
    let len = bytes.len();
    let invalid = |size: usize| split_text(base, bytes, size, "invalid".to_string());
    // Second token after the prefix token, skipping non-tokens.
    let second = |from: usize| ws_token(bytes, from).and_then(|p| ws_token(bytes, p + 1));
    let (text, size): (String, usize) = match first {
        b' ' => {
            // Stack manipulation.
            let Some(t1) = ws_token(bytes, 1) else {
                return Ok(invalid(1));
            };
            match bytes[t1] {
                b' ' => {
                    let n = ws_steps(bytes, 0, 10, len);
                    (format!("push {n}"), n)
                }
                10 => {
                    let Some(p) = second(t1) else {
                        return Ok(invalid(1));
                    };
                    let name = match bytes[p] {
                        b' ' => "dup",
                        b'\t' => "swap",
                        _ => "pop",
                    };
                    (name.to_string(), p + 1)
                }
                _ => {
                    let Some(p) = second(t1) else {
                        return Ok(invalid(1));
                    };
                    match bytes[p] {
                        b'\t' => ("illegal_stack_t".to_string(), p + 1),
                        c => {
                            let name = if c == b' ' { "copy" } else { "slide" };
                            let rest = len.saturating_sub(p + 2);
                            let val = ws_val(bytes, p + 1, rest);
                            let steps = ws_steps(bytes, p + 1, 10, rest);
                            (format!("{name} {val}"), steps + p + 2)
                        }
                    }
                }
            }
        }
        b'\t' => {
            // Prefixed: arith (space), heap (tab), io (LF).
            let Some(t1) = ws_token(bytes, 1) else {
                return Ok(invalid(1));
            };
            match bytes[t1] {
                b' ' => {
                    let Some(p) = second(t1) else {
                        return Ok(invalid(1));
                    };
                    match bytes[p] {
                        10 => ("illegal_ar".to_string(), p + 1),
                        c => {
                            let Some(q) = ws_token(bytes, p + 1) else {
                                return Ok(invalid(1));
                            };
                            let name = match (c, bytes[q]) {
                                (b' ', b' ') => "add",
                                (b' ', b'\t') => "sub",
                                (b' ', _) => "mul",
                                (b'\t', b' ') => "div",
                                (b'\t', b'\t') => "mod",
                                _ => "illegal_ar_t",
                            };
                            (name.to_string(), q + 1)
                        }
                    }
                }
                b'\t' => {
                    let Some(p) = second(t1) else {
                        return Ok(invalid(1));
                    };
                    let name = match bytes[p] {
                        b' ' => "store",
                        b'\t' => "load",
                        _ => "illegal_heap",
                    };
                    (name.to_string(), p + 1)
                }
                _ => {
                    let Some(p) = second(t1) else {
                        return Ok(invalid(1));
                    };
                    if bytes[p] == 10 {
                        return Ok(split_text(base, bytes, p + 1, "illegal_io".to_string()));
                    }
                    let Some(q) = ws_token(bytes, p + 1) else {
                        return Ok(invalid(1));
                    };
                    let name = match (bytes[p], bytes[q]) {
                        (b' ', b' ') => "putc",
                        (b' ', b'\t') => "puti",
                        (b'\t', b' ') => "getc",
                        (b'\t', b'\t') => "geti",
                        _ => "illegal_io",
                    };
                    (name.to_string(), q + 1)
                }
            }
        }
        10 => {
            // Flow control.
            let Some(t1) = ws_token(bytes, 1) else {
                return Ok(invalid(1));
            };
            match bytes[t1] {
                10 => {
                    let Some(p) = ws_token(bytes, t1 + 1) else {
                        return Ok(invalid(1));
                    };
                    let name = if bytes[p] == 10 {
                        "exit"
                    } else {
                        "illegal_fl_lf"
                    };
                    (name.to_string(), p + 1)
                }
                b'\t' => {
                    let Some(p) = ws_token(bytes, t1 + 1) else {
                        return Ok(invalid(1));
                    };
                    match bytes[p] {
                        10 => ("ret".to_string(), p + 1),
                        c => {
                            let name = if c == b'\t' { "jn" } else { "jz" };
                            let rest = len.saturating_sub(p + 1);
                            let val = ws_val(bytes, p + 1, rest.saturating_sub(1));
                            let steps = ws_steps(bytes, p + 1, 10, rest);
                            (format!("{name} {val}"), p + 2 + steps)
                        }
                    }
                }
                _ => {
                    let Some(p) = ws_token(bytes, t1 + 1) else {
                        return Ok(invalid(1));
                    };
                    let name = match bytes[p] {
                        10 => "jmp",
                        b'\t' => "call",
                        _ => "mark",
                    };
                    let rest = len.saturating_sub(p + 1);
                    let val = ws_val(bytes, p + 1, rest.saturating_sub(1));
                    let steps = ws_steps(bytes, p + 1, 10, rest);
                    (format!("{name} {val}"), p + 2 + steps)
                }
            }
        }
        _ => ("nop".to_string(), 1),
    };
    Ok(split_text(base, bytes, size, text))
}

// ---------------------------------------------------------------- Jdh8 / Propeller / Sm5xx
//
// Round 31 parity. Jdh8: port of libr/arch/p/jdh8/jdh8dis.c. The
// reference reports the whole input buffer length as the
// instruction size (`*dlen = len`), so one decode consumes the
// buffer; a truncated instruction (computed length over the
// buffer) decodes as one-byte `invalid`. Propeller: port of
// libr/arch/p/propeller/propeller_disas.c including its bugs:
// hubop always prints `clkset` (ext table indexed by the constant
// PROP_CLKSET), waitpeq/waitpne have no table entry and print
// `(null)`, opcode 0x33 always prints `subx` and 0x21 always
// `cmp` (the 0x08000000 test is fixed by the opcode bits), and
// condition 0 decodes as `nop`. Sm5xx: the plugin always decodes
// as CPU_SM500 at pc 0 (libr/arch/p/sm5xx/{plugin,sm5xx}.c); the
// second byte of a two-byte opcode is never read (the parameter
// fetch is commented out), so `lbl` always prints `0x00` and the
// extended opcode 0x5e always resolves to `cend`.

fn decode_jdh8(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (high, low) = (op >> 4, op & 0xf);
    const LEN: [usize; 16] = [2, 3, 3, 1, 1, 3, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2];
    let ilen = match LEN[high as usize] {
        3 if low & 8 != 0 => 2,
        1 if low & 8 == 0 => 2,
        n => n,
    };
    if ilen > bytes.len() {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let reg = |r: u8| -> char {
        const REG: [char; 6] = ['A', 'B', 'C', 'D', 'L', 'H'];
        REG.get(r as usize).copied().unwrap_or('?')
    };
    let (r, b1) = (reg(low & 7), bytes.get(1).copied().unwrap_or(0));
    let text = match high {
        0 if low & 8 != 0 => format!("mw {r}, {}", reg(b1)),
        0 => format!("mw {r}, 0x{b1:02x}"),
        1 if ilen == 2 => format!("lw {r}, {}", reg(b1)),
        1 => format!("lw {r}, 0x{b1:02x}"),
        2 if ilen == 2 => format!("sw {r}, {}", reg(b1)),
        2 => format!(
            "sw 0x{:04x}, {r}",
            ((b1 as u16) << 8) | bytes.get(2).copied().unwrap_or(0) as u16
        ),
        3 if ilen == 1 => format!("push {r}"),
        3 => format!("push 0x{b1:02x}"),
        4 => format!("pop {r}"),
        5 => format!(
            "lda 0x{:03x}",
            ((b1 as u16) << 8) | bytes.get(2).copied().unwrap_or(0) as u16
        ),
        6 if ilen == 1 => format!("jnz {r}"),
        6 => format!("jnz 0x{b1:02x}"),
        _ => {
            let name = [
                "inb", "outb", "add", "adc", "and", "or", "nor", "cmp", "sbb",
            ][(high - 7) as usize];
            if low & 8 != 0 {
                format!("{name} {r}, {}", reg(b1))
            } else {
                format!("{name} {r}, 0x{b1:02x}")
            }
        }
    };
    // Reference size is the whole buffer length, not `ilen`.
    Ok(split_text(base, bytes, bytes.len(), text))
}

fn decode_propeller(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let invalid = || split_text(base, bytes, 1, "invalid".to_string());
    if bytes.len() < 4 {
        return Ok(invalid());
    }
    let v = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let opcode = (v >> 26) as usize;
    let con = (v >> 18) & 0xf;
    if con == 0 {
        return Ok(split_text(base, bytes, 4, "nop".to_string()));
    }
    const CONDS: [&str; 16] = [
        "",
        "if_a",
        "if_nc_and_z",
        "if_ae",
        "if_c_and_nz",
        "if_ne",
        "if_c_ne_z",
        "if_nc_or_nz",
        "if_c_and_z",
        "if_c_eq_z",
        "if_e",
        "if_z_or_c",
        "if_b",
        "if_nz_or_c",
        "if_be",
        "",
    ];
    // instrs[] from propeller_disas.c; empty = no entry (`(null)`),
    // except opcodes the switch does not handle at all (invalid).
    const INSTRS: [&str; 64] = [
        "rdbyte", "rdword", "rdlong", "hubop", "", "", "", "", "ror", "rol", "shr", "shl", "rcr",
        "rcl", "sar", "rev", "mins", "maxs", "min", "max", "movs", "movd", "movi", "call", "and",
        "andn", "or", "xor", "muxc", "muxnc", "muxz", "muxnz", "add", "cmp", "addabs", "subabs",
        "sumc", "sumnc", "sumz", "sumnz", "mov", "neg", "abs", "absneg", "negc", "negnc", "negz",
        "negnz", "cmps", "cmpsx", "addx", "cmpx", "adds", "subs", "addsx", "subsx", "cmpsub",
        "djnz", "", "tjz", "", "", "waitcnt", "waitvid",
    ];
    let src = v & 0x1ff;
    let dst = ((v >> 9) & 0x1ff) << 2;
    let zcri = (v >> 22) & 0xf;
    let imm = v & 0x0040_0000 != 0;
    let (instr, operands): (String, String) = match opcode {
        // Hubop: ext decode always yields `clkset <dst>`.
        0x03 => ("clkset".to_string(), format!("{dst}")),
        // Jmp/jmpret share opcode 0x17.
        0x17 if zcri & 0x2 != 0 => {
            if zcri & 1 != 0 {
                ("jmpret".into(), format!("0x{dst:x}, #0x{:x}", src << 2))
            } else {
                ("jmpret".into(), format!("0x{dst:x}, 0x{:x}", src << 2))
            }
        }
        0x17 => {
            if zcri & 1 != 0 {
                ("jmp".into(), format!("#0x{:x}", src << 2))
            } else {
                ("jmp".into(), format!("0x{:x}", src << 2))
            }
        }
        0x04..=0x07 | 0x3a => return Ok(invalid()),
        _ => {
            let mut name = INSTRS[opcode].to_string();
            if name.is_empty() {
                name = "(null)".to_string();
            }
            if opcode <= 0x02 && zcri & 0x2 == 0 {
                name.replace_range(..2, "wr");
            }
            if opcode == 0x21 && v & 0x0800_0000 != 0 {
                name = "sub".to_string();
            } else if opcode == 0x33 && v & 0x0800_0000 != 0 {
                name = "subx".to_string();
            }
            let operands = if imm {
                format!("0x{dst:x}, #{src}")
            } else {
                format!("0x{dst:x}, 0x{:x}", src << 2)
            };
            (name, operands)
        }
    };
    let prefix = CONDS[con as usize];
    let text = if prefix.is_empty() {
        format!("{instr} {operands}")
    } else {
        format!("{prefix} {instr} {operands}")
    };
    Ok(split_text(base, bytes, 4, text))
}

fn decode_sm5xx(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    // SM500 table collapsed to (mnemonic, parameter bits) runs;
    // 0x5e is the extended opcode, always resolving to `cend`.
    let (name, bits): (&str, u32) = match op {
        0x00 => ("skip", 0),
        0x01 => ("atr", 0),
        0x02 => ("exksa", 0),
        0x03 => ("atbp", 0),
        0x04..=0x07 => ("rm", 2),
        0x08 => ("add", 0),
        0x09 => ("addc", 0),
        0x0a => ("coma", 0),
        0x0b => ("exbla", 0),
        0x0c..=0x0f => ("sm", 2),
        0x10..=0x13 => ("exc", 2),
        0x14..=0x17 => ("exci", 2),
        0x18..=0x1b => ("lda", 2),
        0x1c..=0x1f => ("excd", 2),
        0x20..=0x2f => ("lax", 4),
        0x30 => ("ats", 0),
        0x31..=0x3f => ("adx", 4),
        0x40..=0x4f => ("lb", 4),
        0x50 => ("ta", 0),
        0x51 => ("tb", 0),
        0x52 => ("tc", 0),
        0x53 => ("tam", 0),
        0x54..=0x57 => ("tm", 2),
        0x58 => ("tg", 0),
        0x59 => ("ptw", 0),
        0x5a => ("ta0", 0),
        0x5b => ("tabl", 0),
        0x5c => ("tw", 0),
        0x5d => ("dtw", 0),
        0x5e => ("cend", 8),
        0x5f => ("lbl", 8),
        0x60 => ("comcn", 0),
        0x61 => ("pdtw", 0),
        0x62 => ("wr", 0),
        0x63 => ("ws", 0),
        0x64 => ("incb", 0),
        0x65 => ("idiv", 0),
        0x66 => ("rc", 0),
        0x67 => ("sc", 0),
        0x68 => ("rmf", 0),
        0x69 => ("smf", 0),
        0x6a => ("kta", 0),
        0x6b => ("exkfa", 0),
        0x6c => ("decb", 0),
        0x6d => ("comcb", 0),
        0x6e => ("rtn", 0),
        0x6f => ("rtns", 0),
        0x70..=0x7f => ("ssr", 4),
        0x80..=0xbf => ("tr", 6),
        0xc0..=0xff => ("trs", 6),
    };
    let param = (op as u32) & ((1u32 << (bits & 7)) - 1);
    let size = if bits >= 8 { 2 } else { 1 };
    let text = if bits == 0 || op == 0x5e {
        name.to_string()
    } else if bits <= 4 {
        if param < 10 {
            format!("{name} {param}")
        } else {
            format!("{name} 0x{param:x}")
        }
    } else {
        // bits 6 (tr/trs) and 8 (lbl, param always 0).
        format!("{name} 0x{param:02x}")
    };
    Ok(split_text(base, bytes, size, text))
}

// Round 32 parity. Fslsp: port of libr/arch/p/fslsp/plugin.c
// (little-endian words; reads past the buffer are
// zero-padded, as in the reference rasm2 buffer). Mcs96: port of
// libr/arch/p/mcs96/{plugin.c,mcs96.h} including the FE-prefix
// 3B_OR_4B length bug (keyed on buf[1], not buf[2]). Mcore: port
// of libr/arch/p/mcore/{plugin.c,mcore.c}; the word is read
// little-endian despite the plugin declaring big-endian, the
// first table entry whose mask covers the word wins, `lrw` with
// register field 0xf becomes `jsri`, and LOAD/STORE printing
// (including `lrw`) uses args[2]/args[0]/args[1]<<shift[args[3]].

fn decode_fslsp(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let w = |i: usize| -> u32 {
        let b = |j: usize| bytes.get(i + j).copied().unwrap_or(0) as u32;
        b(0) | (b(1) << 8) | (b(2) << 16) | (b(3) << 24)
    };
    let word = w(0);
    let header = (word >> 24) as u8;
    let invalid = || split_text(base, bytes, 1, "invalid".to_string());
    let (text, size): (String, usize) = if header == 0x80 {
        let cmd = ((word >> 16) & 0xff) as u8;
        match cmd {
            0x00 => (
                format!(
                    "Block Copy src 0x{:x}, from 0x{:x}, to 0x{:x}, size 0x{:x}",
                    word & 0xffff,
                    w(4),
                    w(8),
                    w(12)
                ),
                16,
            ),
            0x02 => (
                format!(
                    "CCSR Write from Address word type {}, from 0x{:x}, to 0x{:x}, size 0x{:x}",
                    word & 3,
                    w(4),
                    w(8),
                    w(12)
                ),
                16,
            ),
            0x10 => ("Load RCW with Checksum".into(), 136),
            0x11 => ("Load RCW w/o Checksum".into(), 136),
            0x12 => (
                format!("Load Alternate Config Window {}", (word >> 1) & 0x3fff),
                4,
            ),
            0x14 => (
                format!("Load Condition from 0x{:x}, mask 0x{:x}", w(4), w(8)),
                12,
            ),
            0x20 => ("Load Security Header".into(), 84),
            0x22 => (format!("Load Boot 1 CSF Header Ptr {:08x}", w(4)), 8),
            0x42 => (
                format!(
                    "CCSR Read, Modify and Write from Address ops type {}, mask type {}, CCSR 0x{:x}, mask 0x{:x}, data 0x{:x}",
                    (word >> 2) & 3,
                    word & 3,
                    w(4),
                    w(8),
                    w(12)
                ),
                16,
            ),
            0x80 | 0x81 => (
                format!(
                    "Poll {} addr 0x{:x}, mask 0x{:x}, condition 0x{:x}",
                    if cmd == 0x80 { "Short" } else { "Long" },
                    w(4),
                    w(8),
                    w(12)
                ),
                16,
            ),
            0x82 => (format!("Wait {} cycles", word & 0xffff), 4),
            0x84 => (format!("Jump offset 0x{:x}", w(4)), 8),
            0x85 => (
                format!("Jump Conditional offset 0x{:x}, condition {:x}", w(4), w(8)),
                12,
            ),
            0x8f => (format!("CRC and Stop crc 0x{:x}", w(4)), 8),
            0xff => ("Stop".into(), 8),
            _ => return Ok(invalid()),
        }
    } else if header & 0xc0 == 0 {
        let mask = match (header >> 4) & 3 {
            1 => 0xff,
            3 => 0xffff_ffff,
            _ => return Ok(invalid()),
        };
        (
            format!(
                "CCSR Write sys_addr 0x{:07x}, data 0x{:x}",
                word & 0xfff_ffff,
                w(4) & mask
            ),
            8,
        )
    } else if header & 0xc0 == 0x80 && header & 0x3c != 0 {
        ("Alternate Configuration Write".into(), 8)
    } else {
        return Ok(invalid());
    };
    Ok(split_text(base, bytes, size, text))
}

const MCS96_OP: [(&str, u32); 256] = [
    ("skip", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("shr", 0x4),
    ("shl", 0x4),
    ("shra", 0x4),
    ("invalid", 0x1),
    ("shrl", 0x4),
    ("shll", 0x4),
    ("shral", 0x4),
    ("norml", 0x4),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("shrb", 0x4),
    ("shlb", 0x4),
    ("shrab", 0x4),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("sjmp", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("scall", 0x4002),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbc", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("jbs", 0x4),
    ("and", 0x208),
    ("and", 0x210),
    ("and", 0x208),
    ("and", 0x280),
    ("add", 0x208),
    ("add", 0x210),
    ("add", 0x208),
    ("add", 0x280),
    ("sub", 0x208),
    ("sub", 0x210),
    ("sub", 0x208),
    ("sub", 0x280),
    ("mulu", 0x2208),
    ("mulu", 0x2210),
    ("mulu", 0x2208),
    ("mulu", 0x2280),
    ("andb", 0x1208),
    ("andb", 0x208),
    ("andb", 0x208),
    ("andb", 0x280),
    ("addb", 0x208),
    ("addb", 0x208),
    ("addb", 0x208),
    ("addb", 0x280),
    ("subb", 0x208),
    ("subb", 0x208),
    ("subb", 0x208),
    ("subb", 0x280),
    ("mulub", 0x2208),
    ("mulub", 0x2208),
    ("mulub", 0x2208),
    ("mulub", 0x2280),
    ("and", 0x104),
    ("and", 0x108),
    ("and", 0x104),
    ("and", 0x140),
    ("add", 0x104),
    ("add", 0x108),
    ("add", 0x104),
    ("add", 0x140),
    ("sub", 0x104),
    ("sub", 0x108),
    ("sub", 0x104),
    ("sub", 0x140),
    ("mulu", 0x2104),
    ("mulu", 0x2108),
    ("mulu", 0x2104),
    ("mulu", 0x2140),
    ("andb", 0x1104),
    ("andb", 0x104),
    ("andb", 0x104),
    ("andb", 0x140),
    ("addb", 0x1104),
    ("addb", 0x104),
    ("addb", 0x104),
    ("addb", 0x140),
    ("subb", 0x1104),
    ("subb", 0x104),
    ("subb", 0x104),
    ("subb", 0x140),
    ("mulub", 0x3104),
    ("mulub", 0x2104),
    ("mulub", 0x2104),
    ("mulub", 0x2140),
    ("or", 0x104),
    ("or", 0x108),
    ("or", 0x104),
    ("or", 0x140),
    ("xor", 0x104),
    ("xor", 0x108),
    ("xor", 0x104),
    ("xor", 0x140),
    ("cmp", 0x104),
    ("cmp", 0x108),
    ("cmp", 0x104),
    ("cmp", 0x140),
    ("divu", 0x2104),
    ("divu", 0x2108),
    ("divu", 0x2104),
    ("divu", 0x2140),
    ("orb", 0x1104),
    ("orb", 0x104),
    ("orb", 0x104),
    ("orb", 0x140),
    ("xorb", 0x1104),
    ("xorb", 0x104),
    ("xorb", 0x104),
    ("xorb", 0x140),
    ("cmpb", 0x1104),
    ("cmpb", 0x104),
    ("cmpb", 0x104),
    ("cmpb", 0x140),
    ("divub", 0x3104),
    ("divub", 0x2104),
    ("divub", 0x2104),
    ("divub", 0x2140),
    ("ld", 0x104),
    ("ld", 0x108),
    ("ld", 0x104),
    ("ld", 0x140),
    ("addc", 0x104),
    ("addc", 0x108),
    ("addc", 0x104),
    ("addc", 0x140),
    ("subc", 0x104),
    ("subc", 0x108),
    ("subc", 0x104),
    ("subc", 0x140),
    ("lbsze", 0x104),
    ("lbsze", 0x104),
    ("lbsze", 0x104),
    ("lbsze", 0x140),
    ("ldb", 0x1104),
    ("ldb", 0x104),
    ("ldb", 0x104),
    ("ldb", 0x140),
    ("addcb", 0x1104),
    ("addcb", 0x104),
    ("addcb", 0x104),
    ("addcb", 0x140),
    ("subcb", 0x1104),
    ("subcb", 0x104),
    ("subcb", 0x104),
    ("subcb", 0x140),
    ("ldbse", 0x1104),
    ("ldbse", 0x104),
    ("ldbse", 0x104),
    ("ldbse", 0x140),
    ("st", 0x104),
    ("invalid", 0x1),
    ("st", 0x104),
    ("st", 0x140),
    ("stb", 0x104),
    ("invalid", 0x1),
    ("stb", 0x104),
    ("stb", 0x140),
    ("push", 0x2),
    ("push", 0x4),
    ("push", 0x2),
    ("push", 0x20),
    ("pop", 0x2),
    ("invalid", 0x1),
    ("pop", 0x2),
    ("pop", 0x20),
    ("jnst", 0x8002),
    ("jnh", 0x8002),
    ("jgt", 0x8002),
    ("jnc", 0x8002),
    ("jnvt", 0x8002),
    ("jnv", 0x8002),
    ("jge", 0x8002),
    ("jne", 0x8002),
    ("jst", 0x8002),
    ("jh", 0x8002),
    ("jle", 0x8002),
    ("jc", 0x8002),
    ("jvt", 0x8002),
    ("jv", 0x8002),
    ("jlt", 0x8002),
    ("je", 0x8002),
    ("djnz", 0x4),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("br", 0x2),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("ljmp", 0x10004),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("lcall", 0x10004),
    ("ret", 0x1),
    ("invalid", 0x1),
    ("pushf", 0x1),
    ("popf", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("invalid", 0x1),
    ("trap", 0x1),
    ("clrc", 0x1),
    ("setc", 0x1),
    ("di", 0x1),
    ("ei", 0x1),
    ("clrvt", 0x1),
    ("nop", 0x1),
    ("invalid", 0x1),
    ("rst", 0x1),
];

fn decode_mcs96(bytes: &[u8], base: u64) -> Result<Instruction> {
    let b0 = get(bytes, 0)?;
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let invalid = || split_text(base, bytes, 1, "invalid".to_string());
    // Sequential length assignment, in reference order (later wins).
    let len_of = |ty: u32, fe: bool| -> Option<usize> {
        let mut ret = 1usize;
        if ty & 0x80 != 0 {
            if bytes.len() < if fe { 3 } else { 2 } {
                return None;
            }
            ret = (if fe { 6 } else { 5 }) + (b(if fe { 2 } else { 1 }) & 1) as usize;
        }
        if ty & 0x40 != 0 {
            if bytes.len() < if fe { 3 } else { 2 } {
                return None;
            }
            ret = (if fe { 5 } else { 4 }) + (b(if fe { 2 } else { 1 }) & 1) as usize;
        }
        if ty & 0x20 != 0 {
            if bytes.len() < if fe { 3 } else { 2 } {
                return None;
            }
            ret = (if fe { 4 } else { 3 }) + (b(1) & 1) as usize;
        }
        if ty & 0x10 != 0 {
            ret = if fe { 6 } else { 5 };
        }
        if ty & 0x08 != 0 {
            ret = if fe { 5 } else { 4 };
        }
        if ty & 0x04 != 0 {
            ret = if fe { 4 } else { 3 };
        }
        if ty & 0x02 != 0 {
            ret = if fe { 3 } else { 2 };
        }
        Some(ret)
    };
    if b0 == 0xfe && bytes.len() >= 2 && MCS96_OP[b(1) as usize].1 & 0x2000 != 0 {
        let ty = MCS96_OP[b(1) as usize].1;
        let Some(ret) = len_of(ty, true) else {
            return Ok(invalid());
        };
        if ret > bytes.len() {
            return Ok(invalid());
        }
        const FE_OP: [&str; 8] = [
            "mul", "mulb", "mul", "mulb", "div", "divb", "invalid", "invalid",
        ];
        let name = FE_OP[(((b(1) & 0x70) >> 4) ^ 4) as usize];
        let text = if ty & 0x1100 == 0x1100 && b(2) > 0x19 && b(3) > 0x19 {
            format!("{name} rb{:02x}, rb{:02x}", b(2) - 0x1a, b(3) - 0x1a)
        } else {
            name.to_string()
        };
        return Ok(split_text(base, bytes, ret, text));
    }
    let (name, ty) = MCS96_OP[b0 as usize];
    let Some(ret) = len_of(ty, false) else {
        return Ok(invalid());
    };
    if ret > bytes.len() {
        return Ok(invalid());
    }
    let text = if b0 == 0xf0 {
        name.to_string()
    } else if ty & 0x1100 == 0x1100 && b(1) > 0x19 && b(2) > 0x19 {
        format!("{name} rb{:02x}, rb{:02x}", b(1) - 0x1a, b(2) - 0x1a)
    } else if ty & 0x02 != 0 {
        if ty & 0x4000 != 0 {
            let rela = (((b0 & 7) as u64) << 8) | b(1) as u64;
            format!(
                "{name} 0x{:04x}",
                base.wrapping_add(2)
                    .wrapping_sub(rela & 0x400)
                    .wrapping_add(rela & 0x3ff)
            )
        } else if ty & 0x8000 != 0 {
            format!(
                "{name} 0x{:04x}",
                base.wrapping_add(2)
                    .wrapping_sub((b(1) & 0x80) as u64)
                    .wrapping_add((b(1) & 0x7f) as u64)
            )
        } else {
            name.to_string()
        }
    } else if ty & 0x04 != 0 && ty & 0x1_0000 != 0 {
        let rela = ((b(2) as u64) << 8) | b(1) as u64;
        format!(
            "{name} 0x{:04x}",
            base.wrapping_add(3)
                .wrapping_sub(rela & 0x8000)
                .wrapping_add(rela & 0x7fff)
        )
    } else {
        name.to_string()
    };
    Ok(split_text(base, bytes, ret, text))
}

// (name, mask, load/store, n_args, [(mask, shift, type)])
type McoreOp = (&'static str, u16, u8, u8, &'static [(u16, u8, u8)]);
const MCORE_OP: &[McoreOp] = &[
    ("bkpt", 0x0, 0, 0, &[]),
    ("sync", 0x1, 0, 0, &[]),
    ("rte", 0x2, 0, 0, &[]),
    ("rfi", 0x3, 0, 0, &[]),
    ("stop", 0x4, 0, 0, &[]),
    ("wait", 0x5, 0, 0, &[]),
    ("doze", 0x6, 0, 0, &[]),
    ("idly4", 0x7, 0, 0, &[]),
    ("trap", 0xb, 0, 1, &[(0x3, 0, 2)]),
    ("mvtc", 0xc, 0, 0, &[]),
    ("cprc", 0xd, 0, 0, &[]),
    ("cpseti", 0x1f, 0, 1, &[(0xf, 0, 2)]),
    ("mvc", 0x2f, 0, 1, &[(0xf, 0, 1)]),
    ("mvcv", 0x3f, 0, 1, &[(0xf, 0, 1)]),
    ("ldq", 0x4f, 0, 1, &[(0xf, 0, 1)]),
    ("stq", 0x5f, 0, 1, &[(0xf, 0, 1)]),
    ("ldm", 0x6f, 0, 1, &[(0xf, 0, 1)]),
    ("stm", 0x7f, 0, 1, &[(0xf, 0, 1)]),
    ("dect", 0x8f, 0, 1, &[(0xf, 0, 1)]),
    ("decf", 0x9f, 0, 1, &[(0xf, 0, 1)]),
    ("inct", 0xaf, 0, 1, &[(0xf, 0, 1)]),
    ("incf", 0xbf, 0, 1, &[(0xf, 0, 1)]),
    ("jmp", 0xcf, 0, 1, &[(0xf, 0, 1)]),
    ("jsr", 0xdf, 0, 1, &[(0xf, 0, 1)]),
    ("ff1", 0xef, 0, 1, &[(0xf, 0, 1)]),
    ("brev", 0xff, 0, 1, &[(0xf, 0, 1)]),
    ("xtrb3", 0x10f, 0, 1, &[(0xf, 0, 1)]),
    ("xtrb2", 0x11f, 0, 1, &[(0xf, 0, 1)]),
    ("xtrb1", 0x12f, 0, 1, &[(0xf, 0, 1)]),
    ("xtrb0", 0x13f, 0, 1, &[(0xf, 0, 1)]),
    ("zextb", 0x14f, 0, 2, &[(0xf, 0, 1), (0xf, 0, 1)]),
    ("sextb", 0x15f, 0, 2, &[(0xf, 0, 1), (0xf, 0, 1)]),
    ("zexth", 0x16f, 0, 2, &[(0xf, 0, 1), (0xf, 0, 1)]),
    ("sexth", 0x17f, 0, 2, &[(0xf, 0, 1), (0xf, 0, 1)]),
    ("declt", 0x18f, 0, 1, &[(0xf, 0, 1)]),
    ("declt", 0x19f, 0, 1, &[(0xf, 0, 1)]),
    ("decgt", 0x1af, 0, 1, &[(0xf, 0, 1)]),
    ("decne", 0x1bf, 0, 1, &[(0xf, 0, 1)]),
    ("clrt", 0x1cf, 0, 1, &[(0xf, 0, 1)]),
    ("clrf", 0x1df, 0, 1, &[(0xf, 0, 1)]),
    ("abs", 0x1ef, 0, 1, &[(0xf, 0, 1)]),
    ("not", 0x1ff, 0, 1, &[(0xf, 0, 1)]),
    ("movt", 0x2ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("mult", 0x3ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("subu", 0x5ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("addc", 0x6ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("subc", 0x7ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("cprgr", 0x9ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 1)]),
    ("movf", 0xaff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("lsr", 0xbff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("cmphs", 0xbff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("cmplt", 0xdff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("tst", 0xeff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("cmpne", 0xfff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("mfcr", 0x11ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 6)]),
    ("psrclr", 0x11f7, 0, 1, &[(0x7, 0, 1)]),
    ("psrset", 0x11ff, 0, 1, &[(0x7, 0, 1)]),
    ("mov", 0x12ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("bgenr", 0x13ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("rsub", 0x14ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("lxw", 0x15ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("and", 0x16ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("xor", 0x17ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("mtcr", 0x11ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 6)]),
    ("asr", 0x1aff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("lsl", 0x1bff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("addu", 0x1cff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("lxh", 0x1dff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("or", 0x1eff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    ("andn", 0x1fff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 1)]),
    (
        "addi",
        0x21ff,
        0,
        3,
        &[(0xf, 0, 1), (0xf, 0, 1), (0x1f0, 4, 2)],
    ),
    ("cmplti", 0x23ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("subi", 0x25ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("cpwgr", 0x27ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 6)]),
    ("rsubi", 0x29ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("cmpnei", 0x2bff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("bmaski", 0x2c0f, 0, 1, &[(0xf, 0, 1)]),
    ("divu", 0x2c1f, 0, 1, &[(0xf, 0, 1)]),
    ("mflos", 0x2c2f, 0, 1, &[(0xf, 0, 1)]),
    ("mfhis", 0x2c2f, 0, 1, &[(0xf, 0, 1)]),
    ("mtlo", 0x2c4f, 0, 1, &[(0xf, 0, 1)]),
    ("mthi", 0x2c5f, 0, 1, &[(0xf, 0, 1)]),
    ("mtlo", 0x2c6f, 0, 1, &[(0xf, 0, 1)]),
    ("mthi", 0x2c7f, 0, 1, &[(0xf, 0, 1)]),
    ("bmaski", 0x2cff, 0, 2, &[(0xf, 0, 1), (0x70, 4, 2)]),
    ("bmaski", 0x2dff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 2)]),
    ("andi", 0x2fff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("bclri", 0x31ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("cpwir", 0x320f, 0, 1, &[(0xf, 0, 1)]),
    ("divs", 0x321f, 0, 1, &[(0xf, 0, 1)]),
    ("cprsr", 0x322f, 0, 1, &[(0xf, 0, 1)]),
    ("cpwsr", 0x323f, 0, 1, &[(0xf, 0, 1)]),
    ("bgeni", 0x327f, 0, 1, &[(0xf, 0, 1)]),
    ("bgeni", 0x32ff, 0, 2, &[(0xf, 0, 1), (0x70, 4, 2)]),
    ("bgeni", 0x33ff, 0, 2, &[(0xf, 0, 1), (0xf0, 4, 2)]),
    ("bgeni", 0x35ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("btsti", 0x37ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("xsr", 0x380f, 0, 1, &[(0xf, 0, 1)]),
    ("rotli", 0x39ff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("asrc", 0x3a0f, 0, 1, &[(0xf, 0, 1)]),
    ("asri", 0x3bff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("lslc", 0x3c0f, 0, 1, &[(0xf, 0, 1)]),
    ("lsli", 0x3dff, 0, 2, &[(0xf, 0, 1), (0x1f0, 4, 2)]),
    ("movi", 0x67ff, 0, 2, &[(0xf, 0, 1), (0x7f0, 4, 2)]),
    ("cpwcr", 0x6fff, 0, 2, &[(0x7, 0, 1), (0xf8, 4, 2)]),
    ("jmpi", 0x70ff, 0, 2, &[(0xff, 0, 4)]),
    ("lrw", 0x7fff, 1, 2, &[(0xff, 0, 3), (0xf00, 8, 1)]),
    ("jsri", 0x7fff, 0, 1, &[(0xff, 0, 5)]),
    (
        "ld.w",
        0x8fff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    (
        "st.w",
        0x9fff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    (
        "ld.b",
        0xafff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    (
        "st.b",
        0xbfff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    (
        "ld.h",
        0xcfff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    (
        "st.h",
        0xdfff,
        1,
        4,
        &[(0xf, 0, 0), (0xf0, 4, 0), (0xf00, 8, 0), (0x6000, 13, 0)],
    ),
    ("bt", 0xe7ff, 0, 1, &[(0x7ff, 0, 4)]),
    ("bf", 0xefff, 0, 1, &[(0x7ff, 0, 4)]),
    ("br", 0xf7ff, 0, 1, &[(0x7ff, 0, 4)]),
    ("bsr", 0xffff, 0, 1, &[(0x7ff, 0, 4)]),
];

fn decode_mcore(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let data = (bytes[0] as u16) | ((bytes[1] as u16) << 8);
    let mut idx = 0usize;
    if data != 0 {
        idx = MCORE_OP.len();
        for (i, op) in MCORE_OP.iter().enumerate().skip(1) {
            if data & op.1 == data {
                idx = i;
                break;
            }
        }
        if idx == MCORE_OP.len() {
            return Ok(split_text(base, bytes, 2, "illegal".to_string()));
        }
    }
    if MCORE_OP[idx].0 == "lrw" && data & 0xf00 == 0xf00 && idx + 1 < 265 {
        idx += 1;
    }
    let (name, _, load_store, n_args, args) = MCORE_OP[idx];
    let val = |i: usize| -> u32 {
        args.get(i)
            .map(|a| ((data & a.0) >> a.1) as u32)
            .unwrap_or(0)
    };
    let text = if load_store != 0 {
        const SHIFT: [u32; 4] = [2, 0, 1, 0];
        let imm = val(1) << SHIFT[(val(3) & 3) as usize];
        format!("{name} r{}, (r{}, 0x{:x})", val(2), val(0), imm)
    } else if n_args == 0 {
        name.to_string()
    } else {
        const CTRL: [&str; 33] = [
            "psr", "vbr", "epsr", "fpsr", "epc", "fpc", "ss0", "ss1", "ss2", "ss3", "ss4", "gcr",
            "gsr", "cpidr", "dcsr", "cwr", "cr16", "cfr", "ccr", "capr", "pacr", "prsr", "cr22",
            "cr23", "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31", "unknown",
        ];
        let mut parts: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < n_args as usize {
            let ty = args.get(i).map(|a| a.2).unwrap_or(0);
            match ty {
                1 => parts.push(format!("r{}", val(i))),
                2 => parts.push(format!("0x{:x}", val(i))),
                3 => {
                    parts.push(format!("0x{:x}(r{})", val(i + 1), val(i)));
                    i += 1;
                }
                5 => parts.push(format!(
                    "[0x{:x}]",
                    base.wrapping_add(((val(i) << 2) & 0xffff_fffc) as u64)
                )),
                4 => parts.push(format!("0x{:x}", base.wrapping_add(val(i) as u64 + 1))),
                6 => parts.push(CTRL[(val(i) as usize).min(32)].to_string()),
                _ => {}
            }
            i += 1;
        }
        if parts.is_empty() {
            name.to_string()
        } else {
            format!("{name} {}", parts.join(", "))
        }
    };
    Ok(split_text(base, bytes, 2, text))
}

// Round 33: e0c62/cosmac/xap arch decoders, ported from
// libr/arch/p/{e0c62,cosmac,xap}. E0c62: first table entry whose
// mask matches the little-endian word wins; words above 0xfff and
// unmatched words are invalid (one byte, as rasm2 advances).
// Cosmac: 0x68 escapes to the second table but the size stays
// three bytes whatever the second opcode's argc, and operand
// bytes past the buffer read as zero. Xap: state is fresh on
// every decode in the reference plugin, so prefix/U state never
// carries over; the prefix form decodes to empty text.

fn decode_e0c62(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let word = (bytes[0] as u16) | ((bytes[1] as u16) << 8);
    let entry = if word > 0xfff {
        None
    } else {
        E0C62_OP.iter().find(|op| word & op.1 == op.0)
    };
    let Some((_, _, name, dst, src)) = entry else {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    };
    let operand = |spec: Option<&str>| -> String {
        const RQ: [&str; 4] = ["a", "b", "mx", "my"];
        let text = spec.unwrap_or("");
        if text.starts_with('[') {
            return format!("[0x{:x}]", word & 15);
        }
        if text.len() == 1 {
            match text {
                "R" => return RQ[((word >> 4) & 3) as usize].to_string(),
                "r" => return RQ[((word >> 2) & 3) as usize].to_string(),
                "q" => return RQ[(word & 3) as usize].to_string(),
                "i" => return format!("0x{:x}", word & 15),
                "p" => return format!("0x{:x}", word & 31),
                "s" => return format!("0x{:x}", word & 255),
                _ => {}
            }
        }
        text.to_string()
    };
    let (dst, src) = (operand(*dst), operand(*src));
    let mut text = name.to_string();
    if !dst.is_empty() {
        text.push(' ');
        text.push_str(&dst);
    }
    if !src.is_empty() {
        text.push_str(", ");
        text.push_str(&src);
    }
    Ok(split_text(base, bytes, 2, text))
}

fn decode_cosmac(bytes: &[u8], base: u64) -> Result<Instruction> {
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    get(bytes, 0)?;
    let (name, argc, size, at) = if bytes[0] == 0x68 {
        let (name, argc) = COSMAC_OP2[b(1) as usize];
        (name, argc, 3usize, 1usize)
    } else {
        let (name, argc) = COSMAC_OP[bytes[0] as usize];
        (name, argc, argc as usize + 1, 0usize)
    };
    let text = match argc {
        1 => format!("{name} 0x{:02x}", b(at + 1)),
        2 => format!("{name} 0x{:02x}{:02x}", b(at + 1), b(at + 2)),
        _ => name.to_string(),
    };
    Ok(split_text(base, bytes, size, text))
}

fn decode_xap(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let word = (bytes[0] as u16) | ((bytes.get(1).copied().unwrap_or(0) as u16) << 8);
    let fixed = match word {
        0x0000 => Some("nop"),
        0x0004 => Some("brk"),
        0x0008 => Some("sleep"),
        0x000c => Some("sif"),
        0xff09 => Some("bc"),
        0xfe09 => Some("brxl"),
        0x00e2 => Some("rts"),
        _ => None,
    };
    if let Some(name) = fixed {
        return Ok(split_text(base, bytes, 2, name.to_string()));
    }
    let mode = word & 3;
    let reg_field = (word >> 2) & 3;
    let opcode = (word >> 4) & 0xf;
    let operand = (word >> 8) as i32;
    let (mut ptr, mut idx) = (true, true);
    let (mut reg, mut imm, mut branch, mut rti) = (false, false, false, false);
    let mut regn: Option<&str> = None;
    let op: Option<&str> = match opcode {
        0 => {
            if reg_field == 0 && mode == 0 {
                // Prefix form: empty mnemonic in the reference.
                return Ok(split_text(base, bytes, 2, String::new()));
            }
            let found = match word & 0xf {
                1 => Some(("st", "FLAGS")),
                2 => Some(("st", "UX")),
                3 => Some(("st", "UY")),
                5 => Some(("ld", "FLAGS")),
                6 => Some(("ld", "UX")),
                7 => Some(("ld", "UY")),
                0xa => Some(("st", "XH")),
                0xd => Some(("rti", "")),
                0xe => Some(("ld", "XH")),
                _ => None,
            };
            match found {
                Some((name, r)) => {
                    regn = Some(r);
                    rti = name == "rti";
                    Some(name)
                }
                None => None,
            }
        }
        1 => {
            reg = true;
            imm = true;
            Some("ld")
        }
        2 => {
            reg = true;
            if mode == 0 {
                imm = true;
                Some("print")
            } else {
                Some("st")
            }
        }
        3..=8 | 0xb..=0xd => {
            reg = true;
            imm = true;
            Some(match opcode {
                3 => "add",
                4 => "addc",
                5 => "sub",
                6 => "subc",
                7 => "nadd",
                8 => "cmp",
                0xb => "or",
                0xc => "and",
                _ => "xor",
            })
        }
        9 => match reg_field {
            0 => {
                imm = true;
                Some("smult")
            }
            1 => {
                imm = true;
                Some("sdiv")
            }
            2 => {
                imm = true;
                Some("tst")
            }
            _ => {
                branch = true;
                Some("bsr")
            }
        },
        0xa => {
            imm = true;
            Some(match reg_field {
                0 => "asl",
                1 => "asr",
                2 => "rol",
                _ => "ror",
            })
        }
        0xe => {
            branch = true;
            Some(match reg_field {
                0 => "bra",
                1 => "blt",
                2 => "bpl",
                _ => "bmi",
            })
        }
        _ => {
            branch = true;
            Some(match reg_field {
                0 => "bne",
                1 => "beq",
                2 => "bcc",
                _ => "bcs",
            })
        }
    };
    let Some(op) = op else {
        return Ok(split_text(base, bytes, 2, format!("DC 0x{word:04x}")));
    };
    // ptr/idx start set in the reference even where a case only
    // sets imm; the adjustments below apply on top.
    if ptr && mode == 0 {
        ptr = false;
    }
    if branch && mode == 2 {
        ptr = false;
    }
    if idx && mode & 2 == 0 {
        idx = false;
    }
    if regn.is_some() {
        ptr = true;
        idx = true;
        reg = true;
    }
    let mut text = op.to_string();
    if reg && !rti {
        const REGNAMES: [&str; 4] = ["AH", "AL", "X", "Y"];
        let r = regn.unwrap_or(REGNAMES[reg_field as usize]);
        if !r.is_empty() {
            text.push_str(&format!(" {r},"));
        }
    }
    if ptr {
        text.push('@');
    } else if imm {
        text.push('#');
    }
    if idx && ptr {
        text.push('(');
    }
    let (sign, value) = if (branch && idx) || rti {
        let v = operand as i8 as i32;
        if v < 0 { ("-", -v) } else { ("", v) }
    } else if operand & 0x80 != 0 {
        ("", operand | 0xff00)
    } else {
        ("", operand)
    };
    text.push_str(&format!("{sign}0x{value:04X}"));
    if idx {
        let r = if regn.is_some() || mode != 2 {
            "Y"
        } else {
            "X"
        };
        text.push_str(&format!(", {r}"));
        if ptr {
            text.push(')');
        }
    }
    Ok(split_text(base, bytes, 2, text))
}

type E0cOp = (
    u16,
    u16,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);
const E0C62_OP: &[E0cOp] = &[
    (0xe40, 0xfe0, "pset", Some("p"), None),
    (0x000, 0xf00, "jp", Some("s"), None),
    (0x200, 0xf00, "jp", Some("c"), Some("s")),
    (0x300, 0xf00, "jp", Some("nc"), Some("s")),
    (0x600, 0xf00, "jp", Some("z"), Some("s")),
    (0x700, 0xf00, "jp", Some("nz"), Some("s")),
    (0x400, 0xf00, "call", Some("s"), None),
    (0x500, 0xf00, "calz", Some("s"), None),
    (0x100, 0xf00, "retd", Some("s"), None),
    (0xfe8, 0xfff, "jpba", None, None),
    (0xfdf, 0xfff, "ret", None, None),
    (0xfde, 0xfff, "rets", None, None),
    (0xffb, 0xfff, "nop5", None, None),
    (0xfff, 0xfff, "nop7", None, None),
    (0xff8, 0xfff, "halt", None, None),
    (0xff9, 0xfff, "slp", None, None),
    (0xee0, 0xfff, "inc", Some("x"), None),
    (0xef0, 0xfff, "inc", Some("y"), None),
    (0xfdb, 0xfff, "inc", Some("sp"), None),
    (0xfcb, 0xfff, "dec", Some("sp"), None),
    (0xb00, 0xf00, "ld", Some("x"), Some("s")),
    (0x800, 0xf00, "ld", Some("y"), Some("s")),
    (0xe80, 0xffc, "ld", Some("xp"), Some("q")),
    (0xea0, 0xffc, "ld", Some("q"), Some("xp")),
    (0xe84, 0xffc, "ld", Some("xh"), Some("q")),
    (0xea4, 0xffc, "ld", Some("q"), Some("xh")),
    (0xe88, 0xffc, "ld", Some("xl"), Some("q")),
    (0xea8, 0xffc, "ld", Some("q"), Some("xl")),
    (0xe90, 0xffc, "ld", Some("yp"), Some("q")),
    (0xeb0, 0xffc, "ld", Some("q"), Some("yp")),
    (0xe94, 0xffc, "ld", Some("yh"), Some("q")),
    (0xeb4, 0xffc, "ld", Some("q"), Some("yh")),
    (0xe98, 0xffc, "ld", Some("yl"), Some("q")),
    (0xeb8, 0xffc, "ld", Some("q"), Some("yl")),
    (0xa00, 0xff0, "adc", Some("xh"), Some("i")),
    (0xa40, 0xff0, "cp", Some("xh"), Some("i")),
    (0xa10, 0xff0, "adc", Some("xl"), Some("i")),
    (0xa50, 0xff0, "cp", Some("xl"), Some("i")),
    (0xa20, 0xff0, "adc", Some("yh"), Some("i")),
    (0xa60, 0xff0, "cp", Some("yh"), Some("i")),
    (0xa30, 0xff0, "adc", Some("yl"), Some("i")),
    (0xa70, 0xff0, "cp", Some("yl"), Some("i")),
    (0xe00, 0xfc0, "ld", Some("R"), Some("i")),
    (0xec0, 0xff0, "ld", Some("r"), Some("q")),
    (0xfa0, 0xff0, "ld", Some("a"), Some("[i]")),
    (0xfb0, 0xff0, "ld", Some("b"), Some("[i]")),
    (0xf80, 0xff0, "ld", Some("[i]"), Some("a")),
    (0xf90, 0xff0, "ld", Some("[i]"), Some("b")),
    (0xe60, 0xff0, "ldpx", Some("mx"), Some("i")),
    (0xe70, 0xff0, "ldpy", Some("my"), Some("i")),
    (0xee0, 0xff0, "ldpx", Some("r"), Some("q")),
    (0xef0, 0xff0, "ldpy", Some("r"), Some("q")),
    (0x900, 0xf00, "lbpx", Some("mx"), Some("s")),
    (0xf41, 0xfff, "scf", None, None),
    (0xf5e, 0xfff, "rcf", None, None),
    (0xf42, 0xfff, "szf", None, None),
    (0xf5d, 0xfff, "rzf", None, None),
    (0xf44, 0xfff, "sdf", None, None),
    (0xf5b, 0xfff, "rdf", None, None),
    (0xf48, 0xfff, "ei", None, None),
    (0xf57, 0xfff, "di", None, None),
    (0xf40, 0xff0, "set", Some("f"), Some("i")),
    (0xf50, 0xff0, "rst", Some("f"), Some("i")),
    (0xfc0, 0xffc, "push", Some("q"), None),
    (0xfc4, 0xfff, "push", Some("xp"), None),
    (0xfc5, 0xfff, "push", Some("xh"), None),
    (0xfc6, 0xfff, "push", Some("xl"), None),
    (0xfc7, 0xfff, "push", Some("yp"), None),
    (0xfc8, 0xfff, "push", Some("yh"), None),
    (0xfc9, 0xfff, "push", Some("yl"), None),
    (0xfca, 0xfff, "push", Some("f"), None),
    (0xfd0, 0xffc, "pop", Some("q"), None),
    (0xfd4, 0xfff, "pop", Some("xp"), None),
    (0xfd5, 0xfff, "pop", Some("xh"), None),
    (0xfd6, 0xfff, "pop", Some("xl"), None),
    (0xfd7, 0xfff, "pop", Some("yp"), None),
    (0xfd8, 0xfff, "pop", Some("yh"), None),
    (0xfd9, 0xfff, "pop", Some("yl"), None),
    (0xfda, 0xfff, "pop", Some("f"), None),
    (0xfe0, 0xffc, "ld", Some("sph"), Some("q")),
    (0xff0, 0xffc, "ld", Some("spl"), Some("q")),
    (0xfe4, 0xffc, "ld", Some("q"), Some("sph")),
    (0xff4, 0xffc, "ld", Some("q"), Some("spl")),
    (0xc00, 0xfc0, "add", Some("R"), Some("i")),
    (0xc40, 0xfc0, "adc", Some("R"), Some("i")),
    (0xd40, 0xfc0, "sbc", Some("R"), Some("i")),
    (0xc80, 0xfc0, "and", Some("R"), Some("i")),
    (0xcc0, 0xfc0, "or", Some("R"), Some("i")),
    (0xd0f, 0xfcf, "not", Some("R"), None),
    (0xd00, 0xfc0, "xor", Some("R"), Some("i")),
    (0xdc0, 0xfc0, "cp", Some("R"), Some("i")),
    (0xd80, 0xfc0, "fan", Some("R"), Some("i")),
    (0xa80, 0xff0, "add", Some("r"), Some("q")),
    (0xa90, 0xff0, "adc", Some("r"), Some("q")),
    (0xaa0, 0xff0, "sub", Some("r"), Some("q")),
    (0xab0, 0xff0, "sbc", Some("r"), Some("q")),
    (0xac0, 0xff0, "and", Some("r"), Some("q")),
    (0xad0, 0xff0, "or", Some("r"), Some("q")),
    (0xae0, 0xff0, "xor", Some("r"), Some("q")),
    (0xf00, 0xff0, "cp", Some("r"), Some("q")),
    (0xf10, 0xff0, "fan", Some("r"), Some("q")),
    (0xaf0, 0xfff, "rlc", Some("q"), None),
    (0xaf5, 0xfff, "rlc", Some("q"), None),
    (0xafa, 0xfff, "rlc", Some("q"), None),
    (0xaff, 0xfff, "rlc", Some("q"), None),
    (0xe8c, 0xffc, "rrc", Some("q"), None),
    (0xf60, 0xff0, "inc", Some("[i]"), None),
    (0xf70, 0xff0, "dec", Some("[i]"), None),
    (0xf28, 0xffc, "acpx", Some("mx"), Some("q")),
    (0xf2c, 0xffc, "acpy", Some("my"), Some("q")),
    (0xf38, 0xffc, "scpx", Some("mx"), Some("q")),
    (0xf3c, 0xffc, "scpy", Some("my"), Some("q")),
];
const COSMAC_OP: &[(&str, u8)] = &[
    ("idl", 0),
    ("ldn r1", 0),
    ("ldn r2", 0),
    ("ldn r3", 0),
    ("ldn r4", 0),
    ("ldn r5", 0),
    ("ldn r6", 0),
    ("ldn r7", 0),
    ("ldn r8", 0),
    ("ldn r9", 0),
    ("ldn ra", 0),
    ("ldn rb", 0),
    ("ldn rc", 0),
    ("ldn rd", 0),
    ("ldn re", 0),
    ("ldn rf", 0),
    ("inc r0", 0),
    ("inc r1", 0),
    ("inc r2", 0),
    ("inc r3", 0),
    ("inc r4", 0),
    ("inc r5", 0),
    ("inc r6", 0),
    ("inc r7", 0),
    ("inc r8", 0),
    ("inc r9", 0),
    ("inc ra", 0),
    ("inc rb", 0),
    ("inc rc", 0),
    ("inc rd", 0),
    ("inc re", 0),
    ("inc rf", 0),
    ("dec r0", 0),
    ("dec r1", 0),
    ("dec r2", 0),
    ("dec r3", 0),
    ("dec r4", 0),
    ("dec r5", 0),
    ("dec r6", 0),
    ("dec r7", 0),
    ("dec r8", 0),
    ("dec r9", 0),
    ("dec ra", 0),
    ("dec rb", 0),
    ("dec rc", 0),
    ("dec rd", 0),
    ("dec re", 0),
    ("dec rf", 0),
    ("br", 1),
    ("bq", 1),
    ("bz", 1),
    ("bdf", 1),
    ("b1", 1),
    ("b2", 1),
    ("b3", 1),
    ("b4", 1),
    ("skp", 1),
    ("bnq", 1),
    ("bnz", 1),
    ("bnf", 1),
    ("bn1", 1),
    ("bn2", 1),
    ("bn3", 1),
    ("bn4", 1),
    ("lda r0", 0),
    ("lda r1", 0),
    ("lda r2", 0),
    ("lda r3", 0),
    ("lda r4", 0),
    ("lda r5", 0),
    ("lda r6", 0),
    ("lda r7", 0),
    ("lda r8", 0),
    ("lda r9", 0),
    ("lda ra", 0),
    ("lda rb", 0),
    ("lda rc", 0),
    ("lda rd", 0),
    ("lda re", 0),
    ("lda rf", 0),
    ("str r0", 0),
    ("str r1", 0),
    ("str r2", 0),
    ("str r3", 0),
    ("str r4", 0),
    ("str r5", 0),
    ("str r6", 0),
    ("str r7", 0),
    ("str r8", 0),
    ("str r9", 0),
    ("str ra", 0),
    ("str rb", 0),
    ("str rc", 0),
    ("str rd", 0),
    ("str re", 0),
    ("str rf", 0),
    ("irx", 0),
    ("out 1", 0),
    ("out 2", 0),
    ("out 3", 0),
    ("out 4", 0),
    ("out 5", 0),
    ("out 6", 0),
    ("out 7", 0),
    ("doublefetch", 1),
    ("inp 1", 0),
    ("inp 2", 0),
    ("inp 3", 0),
    ("inp 4", 0),
    ("inp 5", 0),
    ("inp 6", 0),
    ("inp 7", 0),
    ("ret", 0),
    ("dis", 0),
    ("ldxa", 0),
    ("stxd", 0),
    ("adc", 0),
    ("sdb", 0),
    ("shrc", 0),
    ("smb", 0),
    ("sav", 0),
    ("mark", 0),
    ("req", 0),
    ("seq", 0),
    ("adci", 1),
    ("sdbi", 1),
    ("shlc", 0),
    ("smbi", 0),
    ("glo r0", 0),
    ("glo r1", 0),
    ("glo r2", 0),
    ("glo r3", 0),
    ("glo r4", 0),
    ("glo r5", 0),
    ("glo r6", 0),
    ("glo r7", 0),
    ("glo r8", 0),
    ("glo r9", 0),
    ("glo ra", 0),
    ("glo rb", 0),
    ("glo rc", 0),
    ("glo rd", 0),
    ("glo re", 0),
    ("glo rf", 0),
    ("ghi r0", 0),
    ("ghi r1", 0),
    ("ghi r2", 0),
    ("ghi r3", 0),
    ("ghi r4", 0),
    ("ghi r5", 0),
    ("ghi r6", 0),
    ("ghi r7", 0),
    ("ghi r8", 0),
    ("ghi r9", 0),
    ("ghi ra", 0),
    ("ghi rb", 0),
    ("ghi rc", 0),
    ("ghi rd", 0),
    ("ghi re", 0),
    ("ghi rf", 0),
    ("plo r0", 0),
    ("plo r1", 0),
    ("plo r2", 0),
    ("plo r3", 0),
    ("plo r4", 0),
    ("plo r5", 0),
    ("plo r6", 0),
    ("plo r7", 0),
    ("plo r8", 0),
    ("plo r9", 0),
    ("plo ra", 0),
    ("plo rb", 0),
    ("plo rc", 0),
    ("plo rd", 0),
    ("plo re", 0),
    ("plo rf", 0),
    ("phi r0", 0),
    ("phi r1", 0),
    ("phi r2", 0),
    ("phi r3", 0),
    ("phi r4", 0),
    ("phi r5", 0),
    ("phi r6", 0),
    ("phi r7", 0),
    ("phi r8", 0),
    ("phi r9", 0),
    ("phi ra", 0),
    ("phi rb", 0),
    ("phi rc", 0),
    ("phi rd", 0),
    ("phi re", 0),
    ("phi rf", 0),
    ("lbr", 2),
    ("lbq", 2),
    ("lbz", 2),
    ("lbdf", 2),
    ("nop", 0),
    ("lsnq", 0),
    ("lsnz", 0),
    ("lsnf", 0),
    ("lskp", 2),
    ("lbnq", 2),
    ("lbnz", 2),
    ("lbnf", 2),
    ("lsie", 0),
    ("lsq", 0),
    ("lsz", 0),
    ("lsdf", 0),
    ("sep r0", 0),
    ("sep r1", 0),
    ("sep r2", 0),
    ("sep r3", 0),
    ("sep r4", 0),
    ("sep r5", 0),
    ("sep r6", 0),
    ("sep r7", 0),
    ("sep r8", 0),
    ("sep r9", 0),
    ("sep ra", 0),
    ("sep rb", 0),
    ("sep rc", 0),
    ("sep rd", 0),
    ("sep re", 0),
    ("sep rf", 0),
    ("sex r0", 0),
    ("sex r1", 0),
    ("sex r2", 0),
    ("sex r3", 0),
    ("sex r4", 0),
    ("sex r5", 0),
    ("sex r6", 0),
    ("sex r7", 0),
    ("sex r8", 0),
    ("sex r9", 0),
    ("sex ra", 0),
    ("sex rb", 0),
    ("sex rc", 0),
    ("sex rd", 0),
    ("sex re", 0),
    ("sex rf", 0),
    ("ldx", 0),
    ("or", 0),
    ("and", 0),
    ("xor", 0),
    ("add", 0),
    ("sd", 0),
    ("shr", 0),
    ("sm", 0),
    ("ldi", 1),
    ("ori", 1),
    ("ani", 1),
    ("xri", 1),
    ("adi", 1),
    ("sdi", 1),
    ("shl", 0),
    ("smi", 1),
];
const COSMAC_OP2: &[(&str, u8)] = &[
    ("stpc", 0),
    ("dtc", 0),
    ("spm2", 0),
    ("scm2", 0),
    ("spm1", 0),
    ("scm1", 0),
    ("ldc", 0),
    ("stm", 0),
    ("gec", 0),
    ("etq", 0),
    ("xie", 0),
    ("xid", 0),
    ("cie", 0),
    ("cid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("dbnz r0,", 2),
    ("dbnz r1,", 2),
    ("dbnz r2,", 2),
    ("dbnz r3,", 2),
    ("dbnz r4,", 2),
    ("dbnz r5,", 2),
    ("dbnz r6,", 2),
    ("dbnz r7,", 2),
    ("dbnz r8,", 2),
    ("dbnz r9,", 2),
    ("dbnz ra,", 2),
    ("dbnz rb,", 2),
    ("dbnz rc,", 2),
    ("dbnz rd,", 2),
    ("dbnz re,", 2),
    ("dbnz rf,", 2),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("bci", 0),
    ("bxi", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("rlxa r0,", 2),
    ("rlxa r1,", 2),
    ("rlxa r2,", 2),
    ("rlxa r3,", 2),
    ("rlxa r4,", 2),
    ("rlxa r5,", 2),
    ("rlxa r6,", 2),
    ("rlxa r7,", 2),
    ("rlxa r8,", 2),
    ("rlxa r9,", 2),
    ("rlxa ra,", 2),
    ("rlxa rb,", 2),
    ("rlxa rc,", 2),
    ("rlxa rd,", 2),
    ("rlxa re,", 2),
    ("rlxa rf,", 2),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("dadc", 0),
    ("invalid", 0),
    ("dsav", 0),
    ("dsmb", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("daci", 1),
    ("invalid", 0),
    ("invalid", 0),
    ("dsbi", 1),
    ("scal r0", 0),
    ("scal r1", 0),
    ("scal r2", 0),
    ("scal r3", 0),
    ("scal r4", 0),
    ("scal r5", 0),
    ("scal r6", 0),
    ("scal r7", 0),
    ("scal r8", 0),
    ("scal r9", 0),
    ("scal ra", 0),
    ("scal rb", 0),
    ("scal rc", 0),
    ("scal rd", 0),
    ("scal re", 0),
    ("scal rf", 0),
    ("sret r0", 0),
    ("sret r1", 0),
    ("sret r2", 0),
    ("sret r3", 0),
    ("sret r4", 0),
    ("sret r5", 0),
    ("sret r6", 0),
    ("sret r7", 0),
    ("sret r8", 0),
    ("sret r9", 0),
    ("sret ra", 0),
    ("sret rb", 0),
    ("sret rc", 0),
    ("sret rd", 0),
    ("sret re", 0),
    ("sret rf", 0),
    ("rsxd r0", 0),
    ("rsxd r1", 0),
    ("rsxd r2", 0),
    ("rsxd r3", 0),
    ("rsxd r4", 0),
    ("rsxd r5", 0),
    ("rsxd r6", 0),
    ("rsxd r7", 0),
    ("rsxd r8", 0),
    ("rsxd r9", 0),
    ("rsxd ra", 0),
    ("rsxd rb", 0),
    ("rsxd rc", 0),
    ("rsxd rd", 0),
    ("rsxd re", 0),
    ("rsxd rf", 0),
    ("rnx r0", 0),
    ("rnx r1", 0),
    ("rnx r2", 0),
    ("rnx r3", 0),
    ("rnx r4", 0),
    ("rnx r5", 0),
    ("rnx r6", 0),
    ("rnx r7", 0),
    ("rnx r8", 0),
    ("rnx r9", 0),
    ("rnx ra", 0),
    ("rnx rb", 0),
    ("rnx rc", 0),
    ("rnx rd", 0),
    ("rnx re", 0),
    ("rnx rf", 0),
    ("rldi r0,", 2),
    ("rldi r1,", 2),
    ("rldi r2,", 2),
    ("rldi r3,", 2),
    ("rldi r4,", 2),
    ("rldi r5,", 2),
    ("rldi r6,", 2),
    ("rldi r7,", 2),
    ("rldi r8,", 2),
    ("rldi r9,", 2),
    ("rldi ra,", 2),
    ("rldi rb,", 2),
    ("rldi rc,", 2),
    ("rldi rd,", 2),
    ("rldi re,", 2),
    ("rldi rf,", 2),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("dadd", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("dsm", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("dadi", 1),
    ("invalid", 0),
    ("invalid", 0),
    ("dsmi", 1),
];

// Round 34: pdp11/lm32/or1k arch decoders, ported from
// libr/arch/p/{pdp11,lm32,or1k}. Pdp11: the plugin decodes from
// a zero-padded 4-byte buffer, so an instruction needing a second
// extension word fails and rasm2 shows a one-byte `invalid`;
// addresses print as 0x%08x and immediates in octal. Lm32: the
// word is big-endian; an invalid encoding leaves op->size at the
// whole remaining buffer, so rasm2 stops there; raise never
// decodes and sri (opcode 5) always comes out invalid:
// is_pseudo_instr_raise compares the opcode against the
// raise_instr type enum value 5. Or1k: the word
// is little-endian (no endian in the plugin), invalid opcodes
// are four-byte `invalid`, truncated input advances one byte.

fn decode_pdp11(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0) as u16;
    let opcode = b(0) | (b(1) << 8);
    let src = (opcode >> 6) & 0x3f;
    let dst = opcode & 0x3f;
    let reg = |r: u16| match r & 7 {
        6 => "sp".to_string(),
        7 => "pc".to_string(),
        r => format!("r{r}"),
    };
    let signed_octal = |n: i32| {
        if n < 0 {
            format!("-{:o}", -n)
        } else {
            format!("{n:o}")
        }
    };
    // Extension word: only the first fits the plugin's 4-byte
    // buffer; a second read fails the whole decode.
    let mut ext_used = false;
    let mut operand = |code: u16, jump: bool, float: bool| -> Option<String> {
        let mode = (code >> 3) & 7;
        let r = code & 7;
        if float && mode == 0 {
            return Some(format!("fr{r}"));
        }
        let mut ext = || -> Option<u16> {
            if ext_used {
                return None;
            }
            ext_used = true;
            Some(b(2) | (b(3) << 8))
        };
        Some(match mode {
            0 => reg(r),
            1 => format!("({})", reg(r)),
            2 if r == 7 => {
                let data = ext()? as i16 as i32;
                format!("${}", signed_octal(data))
            }
            2 => format!("({})+", reg(r)),
            3 if r == 7 => format!("*${:o}", ext()?),
            3 => format!("*({})+", reg(r)),
            4 => format!("-({})", reg(r)),
            5 => format!("*-({})", reg(r)),
            _ => {
                let disp = ext()? as i16 as i64;
                if r == 7 {
                    let addr = base.wrapping_add(4).wrapping_add(disp as u64);
                    let star = if mode == 7 { "*" } else { "" };
                    let dollar = if jump { "" } else { "$" };
                    format!("{star}{dollar}0x{addr:08x}")
                } else {
                    let star = if mode == 7 { "*" } else { "" };
                    format!("{star}{}({})", signed_octal(disp as i32), reg(r))
                }
            }
        })
    };
    let (name, _, _, ty) = PDP11_OP
        .iter()
        .find(|op| opcode & op.2 == op.1)
        .copied()
        .unwrap_or(("", 0, 0, 12));
    let ac = format!("fr{}", (opcode & 0xe0) >> 6);
    let text: Option<String> = match ty {
        0 => Some(name.to_string()),
        1 => Some(format!("{name} {}", reg(dst))),
        2 => operand(dst, name == "jmp", false).map(|o| format!("{name} {o}")),
        14 => operand(dst, false, true).map(|o| format!("{name} {o}")),
        3 => operand(dst, name == "jsr", false).map(|o| format!("{name} {}, {o}", reg(src))),
        4 => operand(dst, false, false).map(|o| format!("{name} {o}, {}", reg(src))),
        5 => operand(dst, false, true).map(|o| format!("{name} {ac}, {o}")),
        13 => operand(dst, false, true).map(|o| format!("{name} {o}, {ac}")),
        15 => operand(dst, false, false).map(|o| format!("{name} {ac}, {o}")),
        16 => operand(dst, false, false).map(|o| format!("{name} {o}, {ac}")),
        6 => match (operand(src, false, false), operand(dst, false, false)) {
            (Some(s), Some(d)) => Some(format!("{name} {s}, {d}")),
            _ => None,
        },
        7 => {
            let displ = ((opcode & 0xff) as i8 as i64) * 2;
            let addr = base.wrapping_add(2).wrapping_add(displ as u64);
            Some(format!("{name} 0x{addr:08x}"))
        }
        8 => {
            let addr = base
                .wrapping_add(2)
                .wrapping_sub(((opcode & 0x3f) * 2) as u64);
            Some(format!("{name} {}, 0x{addr:08x}", reg(src)))
        }
        9 => Some(format!("{name} {:o}", opcode & 0xff)),
        10 => Some(format!("{name} {:o}", opcode & 0x3f)),
        11 => Some(format!("{name} {:o}", opcode & 7)),
        _ => Some(format!(".word {opcode:o}")),
    };
    match text {
        Some(text) => {
            let size = if ext_used { 4 } else { 2 };
            Ok(split_text(base, bytes, size, text))
        }
        None => Ok(split_text(base, bytes, 1, "invalid".to_string())),
    }
}

fn decode_lm32(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let invalid = || split_text(base, bytes, bytes.len(), "invalid".to_string());
    if bytes.len() < 4 {
        return Ok(invalid());
    }
    let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let op = word >> 26;
    let (name, ty) = LM32_OP[op as usize];
    let (u, v, w) = ((word >> 21) & 31, (word >> 16) & 31, (word >> 11) & 31);
    let reg = |r: u32| -> String {
        match r {
            26 => "gp".to_string(),
            27 => "fp".to_string(),
            28 => "sp".to_string(),
            29 => "ra".to_string(),
            30 => "ea".to_string(),
            31 => "ba".to_string(),
            r => format!("r{r}"),
        }
    };
    let csr = |c: u32| -> Option<&'static str> {
        Some(match c {
            0 => "IE",
            1 => "IM",
            2 => "IP",
            3 => "ICC",
            4 => "DCC",
            5 => "CC",
            6 => "CFG",
            7 => "EBA",
            8 => "DC",
            9 => "DEBA",
            10 => "CFG2",
            14 => "JTX",
            15 => "JRX",
            16 => "BP0",
            17 => "BP1",
            18 => "BP2",
            19 => "BP3",
            24 => "WP0",
            25 => "WP1",
            26 => "WP2",
            27 => "WP3",
            _ => return None,
        })
    };
    let imm16 = word & 0xffff;
    let sext16 = imm16 as u16 as i16 as i32 as u32;
    // Pseudo-instructions, as print_pseudo_instruction.
    let pseudo: Option<Option<String>> = match op {
        0x05 => Some(None),
        0x30 if u == 0x1d && word & 0x1f_ffff == 0 => Some(Some("ret".to_string())),
        0x2e if u == 0 => Some(Some(format!("mv {}, {}", reg(w), reg(v)))),
        0x1e if u == 0 => Some(Some(format!("mvhi {}, 0x{imm16:x}", reg(v)))),
        0x29 if u == 0 => Some(Some(format!("not {}, {}", reg(w), reg(v)))),
        0x0d if u == 0 => Some(Some(if v == 0 && imm16 == 0 {
            "nop".to_string()
        } else {
            format!("mvi {}, 0x{sext16:x}", reg(v))
        })),
        _ => None,
    };
    if let Some(text) = pseudo {
        return Ok(match text {
            Some(text) => split_text(base, bytes, 4, text),
            None => invalid(),
        });
    }
    let text: Option<String> = match ty {
        1 => Some(format!("{name} {}, {}, 0x{sext16:x}", reg(v), reg(u))),
        2 => Some(format!(
            "{name} {}, {}, 0x{:x}",
            reg(v),
            reg(u),
            (base as u32).wrapping_add(sext16 << 2)
        )),
        3 => Some(format!("{name} {}, {}, 0x{imm16:x}", reg(v), reg(u))),
        4 if word & 0xffe0 == 0 => {
            Some(format!("{name} {}, {}, 0x{:x}", reg(v), reg(u), word & 31))
        }
        6 if word & 0x1f_ffff == 0 => Some(format!("{name} {}", reg(u))),
        7 if word & 0x1f_07ff == 0 => Some(format!("{name} {}, {}", reg(w), reg(u))),
        8 => Some(format!("{name} {}, {}, {}", reg(w), reg(v), reg(u))),
        9 if word & 0xffff == 0 => csr(u).map(|c| format!("{name} {c}, {}", reg(v))),
        10 if word & 0x1f_07ff == 0 => csr(u).map(|c| format!("{name} {}, {c}", reg(w))),
        11 => {
            let imm = ((word & 0x3ff_ffff) << 6) as i32 >> 4;
            Some(format!(
                "{name} 0x{:x}",
                (base as u32).wrapping_add(imm as u32)
            ))
        }
        _ => None,
    };
    Ok(match text {
        Some(text) => split_text(base, bytes, 4, text),
        None => invalid(),
    })
}

fn decode_or1k(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (name, ty, extra) = OR1K_OP[(word >> 26) as usize];
    let (name, ty) = if extra >= 0 {
        match OR1K_EXTRA[extra as usize]
            .iter()
            .find(|e| word & e.1 == e.0)
        {
            Some(e) => (e.2, e.3),
            None => return Ok(split_text(base, bytes, 4, "invalid".to_string())),
        }
    } else if ty == 0 {
        return Ok(split_text(base, bytes, 4, "invalid".to_string()));
    } else {
        (name, ty)
    };
    let (d, a, b) = ((word >> 21) & 31, (word >> 16) & 31, (word >> 11) & 31);
    let n = word & 0x3ff_ffff;
    let i = word & 0xffff;
    let text = match ty {
        1 => name.to_string(),
        2 => {
            let sext = if n & 0x200_0000 != 0 {
                n | !0x3ff_ffff
            } else {
                n
            };
            format!("{name} 0x{:x}", (sext << 2).wrapping_add(base as u32))
        }
        3 => format!("{name} r{d}, 0x{:x}", n.wrapping_shl(13)),
        4 => format!("{name} 0x{i:x}"),
        5 => format!("{name} r{d}, 0x{i:x}"),
        6 => format!("{name} r{d}"),
        7 => format!("{name} r{b}"),
        8 => format!("{name} r{a}, 0x{i:x}"),
        9 | 10 => format!("{name} r{d}, r{a}, 0x{i:x}"),
        11 => format!("{name} r{d}, r{a}, 0x{:x}", word & 63),
        13 => format!("{name} r{a}, r{b}"),
        14 => format!("{name} r{d}, r{a}"),
        15 => format!("{name} r{d}, r{a}, r{b}"),
        _ => format!("{name} r{a}, r{b}, 0x{:x}", (d << 11) | (word & 0x7ff)),
    };
    Ok(split_text(base, bytes, 4, text))
}

// (name, opcode, mask, type) from pdp11-opc.c; types: 0 no_ops,
// 1 reg, 2 op, 3 reg_op, 4 reg_op_rev, 5 ac_fop, 6 op_op,
// 7 displ, 8 reg_displ, 9 imm8, 10 imm6, 11 imm3, 12 illegal,
// 13 fop_ac, 14 fop, 15 ac_op, 16 op_ac.
const PDP11_OP: &[(&str, u16, u16, u8)] = &[
    ("halt", 0x0000, 0xffff, 0),
    ("wait", 0x0001, 0xffff, 0),
    ("rti", 0x0002, 0xffff, 0),
    ("bpt", 0x0003, 0xffff, 0),
    ("iot", 0x0004, 0xffff, 0),
    ("reset", 0x0005, 0xffff, 0),
    ("rtt", 0x0006, 0xffff, 0),
    ("mfpt", 0x0007, 0xffff, 0),
    ("jmp", 0x0040, 0xffc0, 2),
    ("rts", 0x0080, 0xfff8, 1),
    ("", 0x0088, 0xfff8, 12),
    ("", 0x0090, 0xfff8, 12),
    ("spl", 0x0098, 0xfff8, 11),
    ("nop", 0x00a0, 0xffff, 0),
    ("clc", 0x00a1, 0xffff, 0),
    ("clv", 0x00a2, 0xffff, 0),
    ("cl_3", 0x00a3, 0xffff, 0),
    ("clz", 0x00a4, 0xffff, 0),
    ("cl_5", 0x00a5, 0xffff, 0),
    ("cl_6", 0x00a6, 0xffff, 0),
    ("cl_7", 0x00a7, 0xffff, 0),
    ("cln", 0x00a8, 0xffff, 0),
    ("cl_9", 0x00a9, 0xffff, 0),
    ("cl_a", 0x00aa, 0xffff, 0),
    ("cl_b", 0x00ab, 0xffff, 0),
    ("cl_c", 0x00ac, 0xffff, 0),
    ("cl_d", 0x00ad, 0xffff, 0),
    ("cl_e", 0x00ae, 0xffff, 0),
    ("ccc", 0x00af, 0xffff, 0),
    ("se_0", 0x00b0, 0xffff, 0),
    ("sec", 0x00b1, 0xffff, 0),
    ("sev", 0x00b2, 0xffff, 0),
    ("se_3", 0x00b3, 0xffff, 0),
    ("sez", 0x00b4, 0xffff, 0),
    ("se_5", 0x00b5, 0xffff, 0),
    ("se_6", 0x00b6, 0xffff, 0),
    ("se_7", 0x00b7, 0xffff, 0),
    ("sen", 0x00b8, 0xffff, 0),
    ("se_9", 0x00b9, 0xffff, 0),
    ("se_a", 0x00ba, 0xffff, 0),
    ("se_b", 0x00bb, 0xffff, 0),
    ("se_c", 0x00bc, 0xffff, 0),
    ("se_d", 0x00bd, 0xffff, 0),
    ("se_e", 0x00be, 0xffff, 0),
    ("scc", 0x00bf, 0xffff, 0),
    ("swab", 0x00c0, 0xffc0, 2),
    ("br", 0x0100, 0xff00, 7),
    ("bne", 0x0200, 0xff00, 7),
    ("beq", 0x0300, 0xff00, 7),
    ("bge", 0x0400, 0xff00, 7),
    ("blt", 0x0500, 0xff00, 7),
    ("bgt", 0x0600, 0xff00, 7),
    ("ble", 0x0700, 0xff00, 7),
    ("jsr", 0x0800, 0xfe00, 3),
    ("clr", 0x0a00, 0xffc0, 2),
    ("com", 0x0a40, 0xffc0, 2),
    ("inc", 0x0a80, 0xffc0, 2),
    ("dec", 0x0ac0, 0xffc0, 2),
    ("neg", 0x0b00, 0xffc0, 2),
    ("adc", 0x0b40, 0xffc0, 2),
    ("sbc", 0x0b80, 0xffc0, 2),
    ("tst", 0x0bc0, 0xffc0, 2),
    ("ror", 0x0c00, 0xffc0, 2),
    ("rol", 0x0c40, 0xffc0, 2),
    ("asr", 0x0c80, 0xffc0, 2),
    ("asl", 0x0cc0, 0xffc0, 2),
    ("mark", 0x0d00, 0xffc0, 10),
    ("mfpi", 0x0d40, 0xffc0, 2),
    ("mtpi", 0x0d80, 0xffc0, 2),
    ("sxt", 0x0dc0, 0xffc0, 2),
    ("csm", 0x0e00, 0xffc0, 2),
    ("tstset", 0x0e40, 0xffc0, 2),
    ("wrtlck", 0x0e80, 0xffc0, 2),
    ("", 0x0ec0, 0xffe0, 12),
    ("mov", 0x1000, 0xf000, 6),
    ("cmp", 0x2000, 0xf000, 6),
    ("bit", 0x3000, 0xf000, 6),
    ("bic", 0x4000, 0xf000, 6),
    ("bis", 0x5000, 0xf000, 6),
    ("add", 0x6000, 0xf000, 6),
    ("mul", 0x7000, 0xfe00, 4),
    ("div", 0x7200, 0xfe00, 4),
    ("ash", 0x7400, 0xfe00, 4),
    ("ashc", 0x7600, 0xfe00, 4),
    ("xor", 0x7800, 0xfe00, 3),
    ("fadd", 0x7a00, 0xfff8, 1),
    ("fsub", 0x7a08, 0xfff8, 1),
    ("fmul", 0x7a10, 0xfff8, 1),
    ("fdiv", 0x7a18, 0xfff8, 1),
    ("", 0x7a20, 0xffe0, 12),
    ("", 0x7a40, 0xffc0, 12),
    ("", 0x7a80, 0xff80, 12),
    ("", 0x7b00, 0xffe0, 12),
    ("l2dr", 0x7c10, 0xfff8, 1),
    ("movc", 0x7c18, 0xffff, 0),
    ("movrc", 0x7c19, 0xffff, 0),
    ("movtc", 0x7c1a, 0xffff, 0),
    ("locc", 0x7c20, 0xffff, 0),
    ("skpc", 0x7c21, 0xffff, 0),
    ("scanc", 0x7c22, 0xffff, 0),
    ("spanc", 0x7c23, 0xffff, 0),
    ("cmpc", 0x7c24, 0xffff, 0),
    ("matc", 0x7c25, 0xffff, 0),
    ("addn", 0x7c28, 0xffff, 0),
    ("subn", 0x7c29, 0xffff, 0),
    ("cmpn", 0x7c2a, 0xffff, 0),
    ("cvtnl", 0x7c2b, 0xffff, 0),
    ("cvtpn", 0x7c2c, 0xffff, 0),
    ("cvtnp", 0x7c2d, 0xffff, 0),
    ("ashn", 0x7c2e, 0xffff, 0),
    ("cvtln", 0x7c2f, 0xffff, 0),
    ("l3dr", 0x7c30, 0xfff8, 1),
    ("addp", 0x7c38, 0xffff, 0),
    ("subp", 0x7c39, 0xffff, 0),
    ("cmpp", 0x7c3a, 0xffff, 0),
    ("cvtpl", 0x7c3b, 0xffff, 0),
    ("mulp", 0x7c3c, 0xffff, 0),
    ("divp", 0x7c3d, 0xffff, 0),
    ("ashp", 0x7c3e, 0xffff, 0),
    ("cvtlp", 0x7c3f, 0xffff, 0),
    ("movci", 0x7c58, 0xffff, 0),
    ("movrci", 0x7c59, 0xffff, 0),
    ("movtci", 0x7c5a, 0xffff, 0),
    ("locci", 0x7c60, 0xffff, 0),
    ("skpci", 0x7c61, 0xffff, 0),
    ("scanci", 0x7c62, 0xffff, 0),
    ("spanci", 0x7c63, 0xffff, 0),
    ("cmpci", 0x7c64, 0xffff, 0),
    ("matci", 0x7c65, 0xffff, 0),
    ("addni", 0x7c68, 0xffff, 0),
    ("subni", 0x7c69, 0xffff, 0),
    ("cmpni", 0x7c6a, 0xffff, 0),
    ("cvtnli", 0x7c6b, 0xffff, 0),
    ("cvtpni", 0x7c6c, 0xffff, 0),
    ("cvtnpi", 0x7c6d, 0xffff, 0),
    ("ashni", 0x7c6e, 0xffff, 0),
    ("cvtlni", 0x7c6f, 0xffff, 0),
    ("addpi", 0x7c78, 0xffff, 0),
    ("subpi", 0x7c79, 0xffff, 0),
    ("cmppi", 0x7c7a, 0xffff, 0),
    ("cvtpli", 0x7c7b, 0xffff, 0),
    ("mulpi", 0x7c7c, 0xffff, 0),
    ("divpi", 0x7c7d, 0xffff, 0),
    ("ashpi", 0x7c7e, 0xffff, 0),
    ("cvtlpi", 0x7c7f, 0xffff, 0),
    ("med", 0x7d80, 0xffff, 0),
    ("xfc", 0x7dc0, 0xffc0, 10),
    ("sob", 0x7e00, 0xfe00, 8),
    ("bpl", 0x8000, 0xff00, 7),
    ("bmi", 0x8100, 0xff00, 7),
    ("bhi", 0x8200, 0xff00, 7),
    ("blos", 0x8300, 0xff00, 7),
    ("bvc", 0x8400, 0xff00, 7),
    ("bvs", 0x8500, 0xff00, 7),
    ("bcc", 0x8600, 0xff00, 7),
    ("bcs", 0x8700, 0xff00, 7),
    ("emt", 0x8800, 0xff00, 9),
    ("sys", 0x8900, 0xff00, 9),
    ("clrb", 0x8a00, 0xffc0, 2),
    ("comb", 0x8a40, 0xffc0, 2),
    ("incb", 0x8a80, 0xffc0, 2),
    ("decb", 0x8ac0, 0xffc0, 2),
    ("negb", 0x8b00, 0xffc0, 2),
    ("adcb", 0x8b40, 0xffc0, 2),
    ("sbcb", 0x8b80, 0xffc0, 2),
    ("tstb", 0x8bc0, 0xffc0, 2),
    ("rorb", 0x8c00, 0xffc0, 2),
    ("rolb", 0x8c40, 0xffc0, 2),
    ("asrb", 0x8c80, 0xffc0, 2),
    ("aslb", 0x8cc0, 0xffc0, 2),
    ("mtps", 0x8d00, 0xffc0, 2),
    ("mfpd", 0x8d40, 0xffc0, 2),
    ("mtpd", 0x8d80, 0xffc0, 2),
    ("mfps", 0x8dc0, 0xffc0, 2),
    ("movb", 0x9000, 0xf000, 6),
    ("cmpb", 0xa000, 0xf000, 6),
    ("bitb", 0xb000, 0xf000, 6),
    ("bicb", 0xc000, 0xf000, 6),
    ("bisb", 0xd000, 0xf000, 6),
    ("sub", 0xe000, 0xf000, 6),
    ("cfcc", 0xf000, 0xffff, 0),
    ("setf", 0xf001, 0xffff, 0),
    ("seti", 0xf002, 0xffff, 0),
    ("ldub", 0xf003, 0xffff, 0),
    ("setd", 0xf009, 0xffff, 0),
    ("setl", 0xf00a, 0xffff, 0),
    ("ldfps", 0xf040, 0xffc0, 2),
    ("stfps", 0xf080, 0xffc0, 2),
    ("stst", 0xf0c0, 0xffc0, 2),
    ("clrf", 0xf100, 0xffc0, 14),
    ("tstf", 0xf140, 0xffc0, 14),
    ("absf", 0xf180, 0xffc0, 14),
    ("negf", 0xf1c0, 0xffc0, 14),
    ("mulf", 0xf200, 0xff00, 13),
    ("modf", 0xf300, 0xff00, 13),
    ("addf", 0xf400, 0xff00, 13),
    ("ldf", 0xf500, 0xff00, 13),
    ("subf", 0xf600, 0xff00, 13),
    ("cmpf", 0xf700, 0xff00, 13),
    ("stf", 0xf800, 0xff00, 5),
    ("divf", 0xf900, 0xff00, 13),
    ("stexp", 0xfa00, 0xff00, 15),
    ("stcfi", 0xfb00, 0xff00, 15),
    ("stcff", 0xfc00, 0xff00, 5),
    ("ldexp", 0xfd00, 0xff00, 16),
    ("ldcif", 0xfe00, 0xff00, 16),
    ("ldcff", 0xff00, 0xff00, 13),
    ("", 0x0000, 0x0000, 12),
];
// (type, name) by top-6 opcode from lm32_isa.h; types: 0 reserved,
// 1 imm16s, 2 imm16s<<2, 3 imm16z, 4 imm5, 5 raise, 6 one_reg,
// 7 two_regs, 8 three_regs, 9 reg_csr, 10 csr_reg, 11 imm26.
const LM32_OP: &[(&str, u8)] = &[
    ("srui", 4),
    ("nori", 3),
    ("muli", 1),
    ("sh", 1),
    ("lb", 1),
    ("sri", 4),
    ("xori", 3),
    ("lh", 1),
    ("andi", 3),
    ("xnori", 3),
    ("lw", 1),
    ("lhu", 1),
    ("sb", 1),
    ("addi", 1),
    ("ori", 3),
    ("sli", 4),
    ("lbu", 1),
    ("be", 2),
    ("bg", 2),
    ("bge", 2),
    ("bgeu", 2),
    ("bgu", 2),
    ("sw", 1),
    ("bne", 2),
    ("andhi", 3),
    ("cmpei", 1),
    ("cmpgi", 1),
    ("cmpgei", 1),
    ("cmpgeui", 3),
    ("cmpgui", 3),
    ("orhi", 3),
    ("cmpnei", 1),
    ("sru", 8),
    ("nor", 8),
    ("mul", 8),
    ("divu", 8),
    ("rcsr", 10),
    ("sr", 8),
    ("xor", 8),
    ("div", 8),
    ("and", 8),
    ("xnor", 8),
    ("reserved", 0),
    ("raise", 5),
    ("sextb", 7),
    ("add", 8),
    ("or", 8),
    ("sl", 8),
    ("b", 6),
    ("modu", 8),
    ("sub", 8),
    ("reserved", 0),
    ("wcsr", 9),
    ("mod", 8),
    ("call", 6),
    ("sexth", 7),
    ("bi", 11),
    ("cmpe", 8),
    ("cmpg", 8),
    ("cmpge", 8),
    ("cmpgeu", 8),
    ("cmpgu", 8),
    ("calli", 11),
    ("cmpne", 8),
];
// or1k extra descriptors: (opcode, mask, name, type); types as
// in or1k_disas.h INSN_* order (X=1 .. IABI=16).
const OR1K_EXTRA_0X5: &[(u32, u32, &str, u8)] = &[(
    (0x05 << 26) | (0x1 << 24),
    0xfc000000 | (0x3 << 24),
    "l.nop",
    4,
)];
const OR1K_EXTRA_0X6: &[(u32, u32, &str, u8)] = &[
    ((0x06 << 26), 0xfc000000 | (1 << 16), "l.movhi", 5),
    (
        (0x06 << 26) | (1 << 16),
        0xfc000000 | (1 << 16),
        "l.macrc",
        6,
    ),
];
const OR1K_EXTRA_0X8: &[(u32, u32, &str, u8)] = &[
    ((0x08 << 26), 0xfc000000 | 0x3ff << 16, "l.sys", 4),
    (
        (0x08 << 26) | (0x100),
        0xfc000000 | 0x3ff << 16,
        "l.trap",
        4,
    ),
    (
        (0x08 << 26) | (0x2000000),
        0xfc000000 | 0x3ffffff,
        "l.msync",
        1,
    ),
    (
        (0x08 << 26) | (0x2800000),
        0xfc000000 | 0x3ffffff,
        "l.psync",
        1,
    ),
    (
        (0x08 << 26) | (0x3000000),
        0xfc000000 | 0x3ffffff,
        "l.csync",
        1,
    ),
];
const OR1K_EXTRA_0X2E: &[(u32, u32, &str, u8)] = &[
    ((0x2e << 26), 0xfc000000 | (0x3 << 6), "l.slli", 11),
    (
        (0x2e << 26) | (0x1 << 6),
        0xfc000000 | (0x3 << 6),
        "l.srli",
        11,
    ),
    (
        (0x2e << 26) | (0x2 << 6),
        0xfc000000 | (0x3 << 6),
        "l.srai",
        11,
    ),
    (
        (0x2e << 26) | (0x3 << 6),
        0xfc000000 | (0x3 << 6),
        "l.rori",
        11,
    ),
];
const OR1K_EXTRA_0X2F: &[(u32, u32, &str, u8)] = &[
    ((0x2f << 26), 0xfc000000 | (0x1f << 21), "l.sfeqi", 8),
    (
        (0x2f << 26) | (0x1 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfnei",
        8,
    ),
    (
        (0x2f << 26) | (0x2 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgtui",
        8,
    ),
    (
        (0x2f << 26) | (0x3 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgeui",
        8,
    ),
    (
        (0x2f << 26) | (0x4 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfltui",
        8,
    ),
    (
        (0x2f << 26) | (0x5 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfleui",
        8,
    ),
    (
        (0x2f << 26) | (0xa << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgtsi",
        8,
    ),
    (
        (0x2f << 26) | (0xb << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgesi",
        8,
    ),
    (
        (0x2f << 26) | (0xc << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfltsi",
        8,
    ),
    (
        (0x2f << 26) | (0xd << 21),
        0xfc000000 | (0x1f << 21),
        "l.sflesi",
        8,
    ),
];
const OR1K_EXTRA_0X31: &[(u32, u32, &str, u8)] = &[
    ((0x31 << 26) | (0x1), 0xfc000000 | (0xf), "l.mac", 13),
    ((0x31 << 26) | (0x3), 0xfc000000 | (0xf), "l.macu", 13),
    ((0x31 << 26) | (0x2), 0xfc000000 | (0xf), "l.msb", 13),
    ((0x31 << 26) | (0x4), 0xfc000000 | (0xf), "l.msbu", 13),
];
const OR1K_EXTRA_0X32: &[(u32, u32, &str, u8)] = &[
    ((0x32 << 26) | (0x8), 0xfc000000 | (0xff), "lf.sfeq.s", 13),
    ((0x32 << 26) | (0x9), 0xfc000000 | (0xff), "lf.sfne.s", 13),
    ((0x32 << 26) | (0xa), 0xfc000000 | (0xff), "lf.sfgt.s", 13),
    ((0x32 << 26) | (0xb), 0xfc000000 | (0xff), "lf.sfge.s", 13),
    ((0x32 << 26) | (0xc), 0xfc000000 | (0xff), "lf.sflt.s", 13),
    ((0x32 << 26) | (0xd), 0xfc000000 | (0xff), "lf.sfle.s", 13),
    ((0x32 << 26) | (0x18), 0xfc000000 | (0xff), "lf.sfeq.d", 13),
    ((0x32 << 26) | (0x19), 0xfc000000 | (0xff), "lf.sfne.d", 13),
    ((0x32 << 26) | (0x1a), 0xfc000000 | (0xff), "lf.sfgt.d", 13),
    ((0x32 << 26) | (0x1b), 0xfc000000 | (0xff), "lf.sfge.d", 13),
    ((0x32 << 26) | (0x1c), 0xfc000000 | (0xff), "lf.sflt.d", 13),
    ((0x32 << 26) | (0x1d), 0xfc000000 | (0xff), "lf.sfle.d", 13),
    ((0x32 << 26) | (0x28), 0xfc000000 | (0xff), "lf.sfueq.s", 13),
    ((0x32 << 26) | (0x29), 0xfc000000 | (0xff), "lf.sfune.s", 13),
    ((0x32 << 26) | (0x2a), 0xfc000000 | (0xff), "lf.sfugt.s", 13),
    ((0x32 << 26) | (0x2b), 0xfc000000 | (0xff), "lf.sfuge.s", 13),
    ((0x32 << 26) | (0x2c), 0xfc000000 | (0xff), "lf.sfult.s", 13),
    ((0x32 << 26) | (0x2d), 0xfc000000 | (0xff), "lf.sfule.s", 13),
    ((0x32 << 26) | (0x2e), 0xfc000000 | (0xff), "lf.sfun.s", 13),
    ((0x32 << 26) | (0x34), 0xfc000000 | (0xff), "lf.stod.d", 13),
    ((0x32 << 26) | (0x35), 0xfc000000 | (0xff), "lf.dtos.d", 13),
    ((0x32 << 26) | (0x38), 0xfc000000 | (0xff), "lf.sfueq.d", 13),
    ((0x32 << 26) | (0x39), 0xfc000000 | (0xff), "lf.sfune.d", 13),
    ((0x32 << 26) | (0x3a), 0xfc000000 | (0xff), "lf.sfugt.d", 13),
    ((0x32 << 26) | (0x3b), 0xfc000000 | (0xff), "lf.sfuge.d", 13),
    ((0x32 << 26) | (0x3c), 0xfc000000 | (0xff), "lf.sfult.d", 13),
    ((0x32 << 26) | (0x3d), 0xfc000000 | (0xff), "lf.sfule.d", 13),
    ((0x32 << 26) | (0x3e), 0xfc000000 | (0xff), "lf.sfun.d", 13),
    (
        (0x32 << 26) | (0xd << 4),
        0xfc000000 | (0xf << 4),
        "lf.cust1.s",
        13,
    ),
    (
        (0x32 << 26) | (0xe << 4),
        0xfc000000 | (0xf << 4),
        "lf.cust1.d",
        13,
    ),
    ((0x32 << 26) | (0x4), 0xfc000000 | (0xff), "lf.itof.s", 14),
    ((0x32 << 26) | (0x5), 0xfc000000 | (0xff), "lf.ftoi.s", 14),
    ((0x32 << 26) | (0x14), 0xfc000000 | (0xff), "lf.itof.d", 14),
    ((0x32 << 26) | (0x15), 0xfc000000 | (0xff), "lf.ftoi.d", 14),
    ((0x32 << 26), 0xfc000000 | (0xff), "lf.add.s", 15),
    ((0x32 << 26) | (0x1), 0xfc000000 | (0xff), "lf.sub.s", 15),
    ((0x32 << 26) | (0x2), 0xfc000000 | (0xff), "lf.mul.s", 15),
    ((0x32 << 26) | (0x3), 0xfc000000 | (0xff), "lf.div.s", 15),
    ((0x32 << 26) | (0x7), 0xfc000000 | (0xff), "lf.madd.s", 15),
    ((0x32 << 26) | (0x10), 0xfc000000 | (0xff), "lf.add.d", 15),
    ((0x32 << 26) | (0x11), 0xfc000000 | (0xff), "lf.sub.d", 15),
    ((0x32 << 26) | (0x12), 0xfc000000 | (0xff), "lf.mul.d", 15),
    ((0x32 << 26) | (0x13), 0xfc000000 | (0xff), "lf.div.d", 15),
    ((0x32 << 26) | (0x17), 0xfc000000 | (0xff), "lf.madd.d", 15),
];
const OR1K_EXTRA_0X38: &[(u32, u32, &str, u8)] = &[
    (
        (0x38 << 26) | (0xc),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.exths",
        14,
    ),
    (
        (0x38 << 26) | (0xd),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.extws",
        14,
    ),
    (
        (0x38 << 26) | (0x1 << 6) | (0xc),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.extbs",
        14,
    ),
    (
        (0x38 << 26) | (0x1 << 6) | (0xd),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.extwz",
        14,
    ),
    (
        (0x38 << 26) | (0x2 << 6) | (0xc),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.exthz",
        14,
    ),
    (
        (0x38 << 26) | (0x3 << 6) | (0xc),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.extbz",
        14,
    ),
    ((0x38 << 26), 0xfc000000 | (0xc << 6) | 0xf, "l.add", 15),
    (
        (0x38 << 26) | (0x1),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.addc",
        15,
    ),
    (
        (0x38 << 26) | (0x2),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.sub",
        15,
    ),
    (
        (0x38 << 26) | (0x3),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.and",
        15,
    ),
    (
        (0x38 << 26) | (0x4),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.or",
        15,
    ),
    (
        (0x38 << 26) | (0x5),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.xor",
        15,
    ),
    (
        (0x38 << 26) | (0xe),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.cmov",
        15,
    ),
    (
        (0x38 << 26) | (0xf),
        0xfc000000 | (0xc << 6) | 0xf,
        "l.ff1",
        14,
    ),
    (
        (0x38 << 26) | (0x8),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.sll",
        15,
    ),
    (
        (0x38 << 26) | (0x1 << 6) | (0x8),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.srl",
        15,
    ),
    (
        (0x38 << 26) | (0x2 << 6) | (0x8),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.sra",
        15,
    ),
    (
        (0x38 << 26) | (0x3 << 6) | (0x8),
        0xfc000000 | (0xf << 6) | 0xf,
        "l.ror",
        15,
    ),
    (
        (0x38 << 26) | (0x1 << 8) | (0xf),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.fl1",
        14,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0x6),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.mul",
        15,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0x7),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.muld",
        13,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0x9),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.div",
        15,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0xa),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.divu",
        15,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0xb),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.mulu",
        15,
    ),
    (
        (0x38 << 26) | (0x3 << 8) | (0xc),
        0xfc000000 | (0x3 << 8) | 0xf,
        "l.muldu",
        13,
    ),
];
const OR1K_EXTRA_0X39: &[(u32, u32, &str, u8)] = &[
    ((0x39 << 26), 0xfc000000 | (0x1f << 21), "l.sfeq", 13),
    (
        (0x39 << 26) | (0x1 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfne",
        13,
    ),
    (
        (0x39 << 26) | (0x2 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgtu",
        13,
    ),
    (
        (0x39 << 26) | (0x3 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgeu",
        13,
    ),
    (
        (0x39 << 26) | (0x4 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfltu",
        13,
    ),
    (
        (0x39 << 26) | (0x5 << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfleu",
        13,
    ),
    (
        (0x39 << 26) | (0xa << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfgts",
        13,
    ),
    (
        (0x39 << 26) | (0xb << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfges",
        13,
    ),
    (
        (0x39 << 26) | (0xc << 21),
        0xfc000000 | (0x1f << 21),
        "l.sflts",
        13,
    ),
    (
        (0x39 << 26) | (0xd << 21),
        0xfc000000 | (0x1f << 21),
        "l.sfles",
        13,
    ),
];
// or1k main table by top-6 opcode: (name, type, extra index or -1).
const OR1K_OP: &[(&str, u8, i8)] = &[
    ("l.j", 2, -1),      // 0x00
    ("l.jal", 2, -1),    // 0x01
    ("l.adrp", 3, -1),   // 0x02
    ("l.bnf", 2, -1),    // 0x03
    ("l.bf", 2, -1),     // 0x04
    ("", 1, 0),          // 0x05
    ("", 1, 1),          // 0x06
    ("", 0, -1),         // 0x07
    ("", 1, 2),          // 0x08
    ("l.rfe", 1, -1),    // 0x09
    ("lv.ext0a", 1, -1), // 0x0a
    ("", 0, -1),         // 0x0b
    ("", 0, -1),         // 0x0c
    ("", 0, -1),         // 0x0d
    ("", 0, -1),         // 0x0e
    ("", 0, -1),         // 0x0f
    ("", 0, -1),         // 0x10
    ("l.jr", 7, -1),     // 0x11
    ("l.jalr", 7, -1),   // 0x12
    ("l.maci", 8, -1),   // 0x13
    ("", 0, -1),         // 0x14
    ("", 0, -1),         // 0x15
    ("", 0, -1),         // 0x16
    ("", 0, -1),         // 0x17
    ("", 0, -1),         // 0x18
    ("", 0, -1),         // 0x19
    ("l.lf", 9, -1),     // 0x1a
    ("l.lwa", 9, -1),    // 0x1b
    ("l.cust1", 1, -1),  // 0x1c
    ("l.cust2", 1, -1),  // 0x1d
    ("l.cust3", 1, -1),  // 0x1e
    ("l.cust4", 1, -1),  // 0x1f
    ("l.ld", 9, -1),     // 0x20
    ("l.lwz", 9, -1),    // 0x21
    ("l.lws", 9, -1),    // 0x22
    ("l.lbz", 9, -1),    // 0x23
    ("l.lbs", 9, -1),    // 0x24
    ("l.lhz", 9, -1),    // 0x25
    ("l.lhs", 9, -1),    // 0x26
    ("l.addi", 9, -1),   // 0x27
    ("l.addic", 9, -1),  // 0x28
    ("l.andi", 10, -1),  // 0x29
    ("l.ori", 10, -1),   // 0x2a
    ("l.xori", 9, -1),   // 0x2b
    ("l.muli", 9, -1),   // 0x2c
    ("l.mfspr", 10, -1), // 0x2d
    ("", 1, 3),          // 0x2e
    ("", 1, 4),          // 0x2f
    ("l.mtspr", 12, -1), // 0x30
    ("", 1, 5),          // 0x31
    ("", 1, 6),          // 0x32
    ("l.swa", 16, -1),   // 0x33
    ("", 0, -1),         // 0x34
    ("l.sw", 16, -1),    // 0x35
    ("l.sb", 16, -1),    // 0x36
    ("l.sh", 16, -1),    // 0x37
    ("", 1, 7),          // 0x38
    ("", 1, 8),          // 0x39
    ("", 0, -1),         // 0x3a
    ("", 0, -1),         // 0x3b
    ("l.cust5", 1, -1),  // 0x3c
    ("l.cust6", 1, -1),  // 0x3d
    ("l.cust7", 1, -1),  // 0x3e
    ("l.cust8", 1, -1),  // 0x3f
];
const OR1K_EXTRA: &[&[(u32, u32, &str, u8)]] = &[
    OR1K_EXTRA_0X5,
    OR1K_EXTRA_0X6,
    OR1K_EXTRA_0X8,
    OR1K_EXTRA_0X2E,
    OR1K_EXTRA_0X2F,
    OR1K_EXTRA_0X31,
    OR1K_EXTRA_0X32,
    OR1K_EXTRA_0X38,
    OR1K_EXTRA_0X39,
];

// Round 35: msp430/snes/i4004 arch decoders, ported from
// libr/arch/p/{msp430,snes,i4004}. Msp430: little-endian word,
// extension words read as zero when absent, emulated
// instructions as in msp430_disas.c, and the plugin strips every
// '#', '&' and '%' from the printed text. Snes: optable.h with
// the M/X flags clear (the stateless decoder cannot track
// rep/sep across instructions); truncated input is a one-byte
// `truncated`. I4004: two-byte forms with a missing second byte
// are a one-byte `invalid`, as rasm2 shows them.

fn decode_msp430(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    const REGS: [&str; 16] = [
        "pc", "sp", "sr", "cg", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15",
    ];
    let instr = u16::from_le_bytes([bytes[0], bytes[1]]);
    let word = |i: usize| -> u16 {
        match (bytes.get(i), bytes.get(i + 1)) {
            (Some(&lo), Some(&hi)) => u16::from_le_bytes([lo, hi]),
            _ => 0,
        }
    };
    let (op1, op2) = (word(2), word(4));
    let opcode = instr >> 12;
    let (as_, ad, bw) = ((instr >> 4) & 3, (instr >> 7) & 1, (instr >> 6) & 1);
    let (src, dst) = (((instr >> 8) & 0xf) as usize, (instr & 0xf) as usize);
    let invalid = || split_text(base, bytes, 2, "invalid".to_string());
    let (mut name, mut operands, size): (String, String, usize) = match opcode {
        0 => return Ok(invalid()),
        1 => {
            if instr & 0x0f80 > 0x0300 {
                return Ok(invalid());
            }
            let one = (instr >> 7) & 7;
            let name = ["rrc", "swpb", "rra", "sxt", "push", "call", "reti"][one as usize];
            if one == 6 {
                (name.to_string(), String::new(), 2)
            } else {
                let (operands, size) = match as_ {
                    0 => (
                        if dst == 3 {
                            "#0".to_string()
                        } else {
                            REGS[dst].to_string()
                        },
                        2,
                    ),
                    1 => match dst {
                        3 => ("#1".to_string(), 2),
                        0 => (format!("0x{op1:04x}"), 4),
                        2 => (format!("&0x{op1:04x}"), 4),
                        _ => (format!("0x{op1:x}({})", REGS[dst]), 4),
                    },
                    2 => (
                        match dst {
                            2 => "#4".to_string(),
                            3 => "#2".to_string(),
                            _ => format!("@{}", REGS[dst]),
                        },
                        2,
                    ),
                    _ => (format!("#0x{op1:04x}"), 4),
                };
                (name.to_string(), operands, size)
            }
        }
        2 | 3 => {
            let cond = (instr >> 10) & 7;
            let name = ["jnz", "jeq", "jnc", "jc", "jn", "jge", "jl", "jmp"][cond as usize];
            let addr = instr & 0x3ff;
            let operands = if addr >= 0x300 {
                format!("$-0x{:04x}", 0x400 - ((addr & 0x1ff) * 2 + 2))
            } else {
                format!("$+0x{:04x}", (addr & 0x1ff) * 2 + 2)
            };
            (name.to_string(), operands, 2)
        }
        _ => {
            let two = [
                "", "", "", "", "mov", "add", "addc", "subc", "sub", "cmp", "dadd", "bit", "bic",
                "bis", "xor", "and",
            ][opcode as usize];
            let name = format!("{two}{}", if bw != 0 { ".b" } else { "" });
            let (src_text, src_word, mut size) = match as_ {
                0 => (
                    if src == 3 {
                        "#0".to_string()
                    } else {
                        REGS[src].to_string()
                    },
                    false,
                    2,
                ),
                1 => match src {
                    0 => (format!("0x{op1:04x}"), true, 4),
                    3 => ("#1".to_string(), false, 2),
                    2 => (format!("&0x{op1:04x}"), true, 4),
                    _ => (format!("0x{op1:x}({})", REGS[src]), true, 4),
                },
                2 => (
                    match src {
                        2 => "#4".to_string(),
                        3 => "#2".to_string(),
                        _ => format!("@{}", REGS[src]),
                    },
                    false,
                    2,
                ),
                _ => match src {
                    2 => ("#8".to_string(), false, 2),
                    3 => ("#-1".to_string(), false, 2),
                    0 => (format!("#0x{op1:04x}"), true, 4),
                    _ => (format!("@{}+", REGS[src]), false, 2),
                },
            };
            let dst_text = if ad == 0 {
                REGS[dst].to_string()
            } else {
                let op = if src_word {
                    size = 6;
                    op2
                } else {
                    size = 4;
                    op1
                };
                match dst {
                    0 => format!("0x{op:04x}"),
                    2 => format!("&0x{op:04x}"),
                    _ => format!("0x{op:x}({})", REGS[dst]),
                }
            };
            (name, format!("{src_text}, {dst_text}"), size)
        }
    };
    if opcode >= 4 {
        // decode_emulation, in the reference's order.
        let dot_b = if bw != 0 { ".b" } else { "" };
        let first = operands
            .split_once(", ")
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_else(|| operands.clone());
        let second = operands
            .split_once(", ")
            .map(|(head, _)| head.to_string())
            .unwrap_or_else(|| operands.clone());
        let emu: Option<(String, String)> = if opcode == 6 && as_ == 0 && src == 3 {
            Some((format!("adc{dot_b}"), REGS[dst].to_string()))
        } else if opcode == 4 && as_ == 0 && src == 3 {
            if ad == 0 && dst == 3 {
                Some(("nop".to_string(), String::new()))
            } else {
                Some((format!("clr{dot_b}"), first))
            }
        } else if opcode == 4 && as_ == 3 && src == 1 {
            if dst == 0 {
                Some(("ret".to_string(), String::new()))
            } else {
                Some((format!("pop{dot_b}"), first))
            }
        } else if opcode == 4 && ad == 0 && dst == 0 {
            Some(("br".to_string(), second))
        } else if opcode == 12 && as_ == 2 && src == 2 && dst == 2 && ad == 0 {
            Some(("clrn".to_string(), String::new()))
        } else if opcode == 12 && as_ == 2 && src == 3 && dst == 2 && ad == 0 {
            Some(("clrz".to_string(), String::new()))
        } else if opcode == 12 && as_ == 3 && src == 2 && dst == 2 && ad == 0 {
            Some(("dint".to_string(), String::new()))
        } else if opcode == 13 && as_ == 3 && src == 2 && dst == 2 && ad == 0 {
            Some(("eint".to_string(), String::new()))
        } else if opcode == 10 && as_ == 0 && src == 3 {
            Some((format!("dadc{dot_b}"), first))
        } else if opcode == 8 && as_ == 1 && src == 3 {
            Some((format!("dec{dot_b}"), first))
        } else if opcode == 8 && as_ == 2 && src == 3 {
            Some((format!("decd{dot_b}"), first))
        } else if opcode == 5 && as_ == 1 && src == 3 {
            Some((format!("inc{dot_b}"), first))
        } else if opcode == 5 && as_ == 2 && src == 3 {
            Some((format!("incd{dot_b}"), first))
        } else if opcode == 14 && as_ == 3 && src == 3 {
            Some((format!("inv{dot_b}"), first))
        } else if opcode == 5 && src == dst {
            Some((format!("rla{dot_b}"), second))
        } else if opcode == 6 && src == dst {
            Some((format!("rlc{dot_b}"), second))
        } else if opcode == 7 && as_ == 0 && src == 3 {
            Some((format!("sbc{dot_b}"), first))
        } else if opcode == 13 && as_ == 1 && src == 3 && dst == 2 && ad == 0 {
            Some(("setc".to_string(), String::new()))
        } else if opcode == 13 && as_ == 2 && src == 2 && dst == 2 && ad == 0 {
            Some(("setn".to_string(), String::new()))
        } else if opcode == 13 && as_ == 2 && src == 3 && dst == 2 && ad == 0 {
            Some(("setz".to_string(), String::new()))
        } else if opcode == 9 && as_ == 0 && src == 3 {
            Some((format!("tst{dot_b}"), first))
        } else {
            None
        };
        if let Some((n, o)) = emu {
            name = n;
            operands = o;
        }
    }
    let text = if operands.is_empty() {
        name
    } else {
        format!("{name} {operands}")
    };
    let text: String = text
        .chars()
        .filter(|c| !matches!(c, '#' | '&' | '%'))
        .collect();
    Ok(split_text(base, bytes, size, text))
}

fn decode_snes(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let (fmt, flags) = SNES_OP[op as usize];
    let size = match flags {
        5 | 6 => 3,
        n => n as usize,
    };
    if bytes.len() < size {
        return Ok(split_text(base, bytes, 1, "truncated".to_string()));
    }
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0) as u32;
    let le16 = b(1) | (b(2) << 8);
    let fill = |values: &[u32]| -> String {
        let mut out = fmt.to_string();
        for v in values {
            for pat in ["%02x", "%04x", "%06x", "%02X"] {
                if let Some(pos) = out.find(pat) {
                    let width = pat[2..3].parse::<usize>().unwrap_or(2);
                    let rendered = if pat.ends_with('X') {
                        format!("{v:0width$X}")
                    } else {
                        format!("{v:0width$x}")
                    };
                    out.replace_range(pos..pos + pat.len(), &rendered);
                    break;
                }
            }
        }
        out
    };
    let text = match flags {
        1 => fmt.to_string(),
        2 => {
            if op % 0x20 == 0x10 || op == 0x80 {
                fill(&[(base as u32)
                    .wrapping_add(2)
                    .wrapping_add(b(1) as u8 as i8 as i32 as u32)])
            } else {
                fill(&[b(1)])
            }
        }
        3 => {
            if op == 0x44 || op == 0x54 {
                fill(&[b(1), b(2)])
            } else if op == 0x82 {
                fill(&[(base as u32)
                    .wrapping_add(3)
                    .wrapping_add(le16 as u16 as i16 as i32 as u32)])
            } else {
                fill(&[le16])
            }
        }
        4 => fill(&[b(1) | (b(2) << 8) | (b(3) << 16)]),
        _ => format!("{fmt} #0x{le16:04x}"),
    };
    Ok(split_text(base, bytes, size, text))
}

fn decode_i4004(bytes: &[u8], base: u64) -> Result<Instruction> {
    let byte = get(bytes, 0)?;
    let (high, low) = (byte >> 4, byte & 0xf);
    let size = match high {
        1 | 4 | 5 | 7 => 2,
        2 => {
            if low & 1 != 0 {
                1
            } else {
                2
            }
        }
        _ => 1,
    };
    if bytes.len() < size {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let next = bytes.get(1).copied().unwrap_or(0);
    let text = match high {
        0 => {
            if low != 0 {
                "invalid".to_string()
            } else {
                "nop".to_string()
            }
        }
        1 => format!("jcn 0x{low:x} 0x{next:x}"),
        2 => {
            if size == 1 {
                format!("src r{}", (low & 0xe) >> 1)
            } else {
                format!("fim r{}r{}, 0x{next:x}", low & 0xe, (low & 0xe) + 1)
            }
        }
        3 => {
            if low & 1 != 0 {
                format!("jin r{}r{}", low & 0xe, (low & 0xe) + 1)
            } else {
                format!("fin r{}r{}", low & 0xe, (low & 0xe) + 1)
            }
        }
        4 => format!("jun 0x{:x}", ((low as u16) << 8) | next as u16),
        5 => format!("jms 0x{:x}", ((low as u16) << 8) | next as u16),
        6 => format!("inc r{low}"),
        7 => format!("isz r{low}, 0x{next:x}"),
        8 => format!("add r{low}"),
        9 => format!("sub r{low}"),
        10 => format!("ld r{low}"),
        11 => format!("xch r{low}"),
        12 => format!("bbl 0x{low:x}"),
        13 => format!("ldm 0x{low:x}"),
        14 => [
            "wrm", "wmp", "wrr", "wpm", "wr0", "wr1", "wr2", "wr3", "sbm", "rdm", "rdr", "adm",
            "rd0", "rd1", "rd2", "rd3",
        ][low as usize]
            .to_string(),
        _ => [
            "clb", "clc", "iac", "cmc", "cma", "ral", "rar", "tcc", "dac", "tcs", "stc", "daa",
            "kbp", "dcl", "invalid", "invalid",
        ][low as usize]
            .to_string(),
    };
    Ok(split_text(base, bytes, size, text))
}

// snes optable.h: (format, flags) 1=8bit 2=16bit 3=24bit 4=32bit 5=imm_m 6=imm_x; M/X start clear.
const SNES_OP: [(&str, u8); 256] = [
    ("brk 0x%02x", 2),
    ("ora (0x%02x,x)", 2),
    ("cop 0x%02x", 2),
    ("ora 0x%02x,s", 2),
    ("tsb 0x%02x", 2),
    ("ora 0x%02x", 2),
    ("asl 0x%02x", 2),
    ("ora [0x%02x]", 2),
    ("php", 1),
    ("ora", 5),
    ("asl a", 1),
    ("phd", 1),
    ("tsb 0x%04x", 3),
    ("ora 0x%04x", 3),
    ("asl 0x%04x", 3),
    ("ora 0x%06x", 4),
    ("bpl 0x%06x", 2),
    ("ora (0x%02x),y", 2),
    ("ora (0x%02x)", 2),
    ("ora (0x%02x,s),y", 2),
    ("trb 0x%02x", 2),
    ("ora 0x%02x,x", 2),
    ("asl 0x%02x,x", 2),
    ("ora [0x%02x],y", 2),
    ("clc", 1),
    ("ora 0x%04x,y", 3),
    ("inc a", 1),
    ("tas", 1),
    ("trb 0x%04x", 3),
    ("ora 0x%04x,x", 3),
    ("asl 0x%04x,x", 3),
    ("ora 0x%06x,x", 4),
    ("jsr 0x%04x", 3),
    ("and (0x%02x,x)", 2),
    ("jsr 0x%06x", 4),
    ("and 0x%02x,s", 2),
    ("bit 0x%02x", 2),
    ("and 0x%02x", 2),
    ("rol 0x%02x", 2),
    ("and [0x%02x]", 2),
    ("plp", 1),
    ("and", 5),
    ("rol a", 1),
    ("pld", 1),
    ("bit 0x%04x", 3),
    ("and 0x%04x", 3),
    ("rol 0x%04x", 3),
    ("and 0x%06x", 4),
    ("bmi 0x%06x", 2),
    ("and (0x%02x),y", 2),
    ("and (0x%02x)", 2),
    ("and (0x%02x,s),y", 2),
    ("bit 0x%02x,x", 2),
    ("and 0x%02x,x", 2),
    ("rol 0x%02x,x", 2),
    ("and [0x%02x],y", 2),
    ("sec", 1),
    ("and 0x%04x,y", 3),
    ("dec a", 1),
    ("tsa", 1),
    ("bit 0x%04x,x", 3),
    ("and 0x%04x,x", 3),
    ("rol 0x%04x,x", 3),
    ("and 0x%06x,x", 4),
    ("rti", 1),
    ("eor (0x%02x,x)", 2),
    ("wdm 0x%02X", 2),
    ("eor 0x%02x,s", 2),
    ("mvp 0x%02x,0x%02x", 3),
    ("eor 0x%02x", 2),
    ("lsr 0x%02x", 2),
    ("eor [0x%02x]", 2),
    ("pha", 1),
    ("eor", 5),
    ("lsr a", 1),
    ("phk", 1),
    ("jmp 0x%04x", 3),
    ("eor 0x%04x", 3),
    ("lsr 0x%04x", 3),
    ("eor 0x%06x", 4),
    ("bvc 0x%06x", 2),
    ("eor (0x%02x),y", 2),
    ("eor (0x%02x)", 2),
    ("eor (0x%02x,s),y", 2),
    ("mvn 0x%02x,0x%02x", 3),
    ("eor 0x%02x,x", 2),
    ("lsr 0x%02x,x", 2),
    ("eor [0x%02x],y", 2),
    ("cli", 1),
    ("eor 0x%04x,y", 3),
    ("phy", 1),
    ("tad", 1),
    ("jmp 0x%06x", 4),
    ("eor 0x%04x,x", 3),
    ("lsr 0x%04x,x", 3),
    ("eor 0x%06x,x", 4),
    ("rts", 1),
    ("adc (0x%02x,x)", 2),
    ("per 0x%04x", 3),
    ("adc 0x%02x,s", 2),
    ("stz 0x%02x", 2),
    ("adc 0x%02x", 2),
    ("ror 0x%02x", 2),
    ("adc [0x%02x]", 2),
    ("pla", 1),
    ("adc", 5),
    ("ror a", 1),
    ("rtl", 1),
    ("jmp (0x%04x)", 3),
    ("adc 0x%04x", 3),
    ("ror 0x%04x", 3),
    ("adc 0x%06x", 4),
    ("bvs 0x%06x", 2),
    ("adc (0x%02x),y", 2),
    ("adc (0x%02x)", 2),
    ("adc (0x%02x,s),y", 2),
    ("stz 0x%02x,x", 2),
    ("adc 0x%02x,x", 2),
    ("ror 0x%02x,x", 2),
    ("adc [0x%02x],y", 2),
    ("sei", 1),
    ("adc 0x%04x,y", 3),
    ("ply", 1),
    ("tda", 1),
    ("jmp (0x%04x,x)", 3),
    ("adc 0x%04x,x", 3),
    ("ror 0x%04x,x", 3),
    ("adc 0x%06x,x", 4),
    ("bra 0x%06x", 2),
    ("sta (0x%02x,x)", 2),
    ("brl 0x%06x", 3),
    ("sta 0x%02x,s", 2),
    ("sty 0x%02x", 2),
    ("sta 0x%02x", 2),
    ("stx 0x%02x", 2),
    ("sta [0x%02x]", 2),
    ("dey", 1),
    ("bit", 5),
    ("txa", 1),
    ("phb", 1),
    ("sty 0x%04x", 3),
    ("sta 0x%04x", 3),
    ("stx 0x%04x", 3),
    ("sta 0x%06x", 4),
    ("bcc 0x%06x", 2),
    ("sta (0x%02x),y", 2),
    ("sta (0x%02x)", 2),
    ("sta (0x%02x,s),y", 2),
    ("sty 0x%02x,x", 2),
    ("sta 0x%02x,x", 2),
    ("stx 0x%02x,y", 2),
    ("sta [0x%02x],y", 2),
    ("tya", 1),
    ("sta 0x%04x,y", 3),
    ("txs", 1),
    ("txy", 1),
    ("stz 0x%04x", 3),
    ("sta 0x%04x,x", 3),
    ("stz 0x%04x,x", 3),
    ("sta 0x%06x,x", 4),
    ("ldy", 6),
    ("lda (0x%02x,x)", 2),
    ("ldx", 6),
    ("lda 0x%02x,s", 2),
    ("ldy 0x%02x", 2),
    ("lda 0x%02x", 2),
    ("ldx 0x%02x", 2),
    ("lda [0x%02x]", 2),
    ("tay", 1),
    ("lda", 5),
    ("tax", 1),
    ("plb", 1),
    ("ldy 0x%04x", 3),
    ("lda 0x%04x", 3),
    ("ldx 0x%04x", 3),
    ("lda 0x%06x", 4),
    ("bcs 0x%06x", 2),
    ("lda (0x%02x),y", 2),
    ("lda (0x%02x)", 2),
    ("lda (0x%02x,s),y", 2),
    ("ldy 0x%02x,x", 2),
    ("lda 0x%02x,x", 2),
    ("ldx 0x%02x,y", 2),
    ("lda [0x%02x],y", 2),
    ("clv", 1),
    ("lda 0x%04x,y", 3),
    ("tsx", 1),
    ("tyx", 1),
    ("ldy 0x%04x,x", 3),
    ("lda 0x%04x,x", 3),
    ("ldx 0x%04x,y", 3),
    ("lda 0x%06x,x", 4),
    ("cpy", 6),
    ("cmp (0x%02x,x)", 2),
    ("rep #0x%02x", 2),
    ("cmp 0x%02x,s", 2),
    ("cpy 0x%02x", 2),
    ("cmp 0x%02x", 2),
    ("dec 0x%02x", 2),
    ("cmp [0x%02x]", 2),
    ("iny", 1),
    ("cmp", 5),
    ("dex", 1),
    ("wai", 1),
    ("cpy 0x%04x", 3),
    ("cmp 0x%04x", 3),
    ("dec 0x%04x", 3),
    ("cmp 0x%06x", 4),
    ("bne 0x%06x", 2),
    ("cmp (0x%02x),y", 2),
    ("cmp (0x%02x)", 2),
    ("cmp (0x%02x,s),y", 2),
    ("pei (0x%02x)", 2),
    ("cmp 0x%02x,x", 2),
    ("dec 0x%02x,x", 2),
    ("cmp [0x%02x],y", 2),
    ("cld", 1),
    ("cmp 0x%04x,y", 3),
    ("phx", 1),
    ("stp", 1),
    ("jmp [0x%04x]", 3),
    ("cmp 0x%04x,x", 3),
    ("dec 0x%04x,x", 3),
    ("cmp 0x%06x,x", 4),
    ("cpx", 6),
    ("sbc (0x%02x,x)", 2),
    ("sep #0x%02x", 2),
    ("sbc 0x%02x,s", 2),
    ("cpx 0x%02x", 2),
    ("sbc 0x%02x", 2),
    ("inc 0x%02x", 2),
    ("sbc [0x%02x]", 2),
    ("inx", 1),
    ("sbc", 5),
    ("nop", 1),
    ("swa", 1),
    ("cpx 0x%04x", 3),
    ("sbc 0x%04x", 3),
    ("inc 0x%04x", 3),
    ("sbc 0x%06x", 4),
    ("beq 0x%06x", 2),
    ("sbc (0x%02x),y", 2),
    ("sbc (0x%02x)", 2),
    ("sbc (0x%02x,s),y", 2),
    ("pea 0x%04x", 3),
    ("sbc 0x%02x,x", 2),
    ("inc 0x%02x,x", 2),
    ("sbc [0x%02x],y", 2),
    ("sed", 1),
    ("sbc 0x%04x,y", 3),
    ("plx", 1),
    ("xce", 1),
    ("jsr (0x%04x,x)", 3),
    ("sbc 0x%04x,x", 3),
    ("inc 0x%04x,x", 3),
    ("sbc 0x%06x,x", 4),
];

// Round 36: v810/nios2/lh5801 arch decoders, ported from
// libr/arch/p/{v810,nios2,lh5801}. V810: little-endian words
// (v810_disas.c reads LE regardless of config), invalid and
// truncated forms are one-byte `invalid`; operand-less forms
// print with a trailing space in the reference (`reti `), which
// the mnemonic/operands split does not reproduce. Nios2: the
// GNU opcode table with the disassembler's pseudo-op hash first
// (mov/movhi/movui/movi/nop), other macros never decode,
// undefined words are a one-byte `invalid` and short input a
// one-byte `truncated`, both as rasm2 shows them; little-endian
// (the plugin follows arch.endian, default little). Lh5801: the
// descriptor table in order, 0xfd prefix handling, immediate
// bytes zero-filled when truncated, and the reference's
// `BUG: unknown format` print for `ldi s, imm16`.

fn decode_v810(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let invalid = || split_text(base, bytes, 1, "invalid".to_string());
    if bytes.len() < 2 {
        return Ok(invalid());
    }
    let word1 = u16::from_le_bytes([bytes[0], bytes[1]]);
    let word2 = if bytes.len() >= 4 {
        u16::from_le_bytes([bytes[2], bytes[3]])
    } else {
        0
    };
    let opcode = (word1 >> 10) & 0x3f;
    let (reg1, reg2, imm5) = (word1 & 0x1f, (word1 >> 5) & 0x1f, word1 & 0x1f);
    const INSTRS: [Option<&str>; 64] = [
        Some("mov"),
        Some("add"),
        Some("sub"),
        Some("cmp"),
        Some("shl"),
        Some("shr"),
        Some("jmp"),
        Some("sar"),
        Some("mul"),
        Some("div"),
        Some("mulu"),
        Some("divu"),
        Some("or"),
        Some("and"),
        Some("xor"),
        Some("not"),
        Some("mov"),
        Some("add"),
        Some("setf"),
        Some("cmp"),
        Some("shl"),
        Some("shr"),
        Some("cli"),
        Some("sar"),
        Some("trap"),
        Some("reti"),
        Some("halt"),
        None,
        Some("ldsr"),
        Some("stsr"),
        Some("sei"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some("movea"),
        Some("addi"),
        Some("jr"),
        Some("jal"),
        Some("ori"),
        Some("andi"),
        Some("xori"),
        Some("movhi"),
        Some("ld.b"),
        Some("ld.h"),
        None,
        Some("ld.w"),
        Some("st.b"),
        Some("st.h"),
        None,
        Some("st.w"),
        Some("in.b"),
        Some("in.h"),
        Some("caxi"),
        Some("in.w"),
        Some("out.b"),
        Some("out.h"),
        None,
        Some("out.w"),
    ];
    let sext5 = if imm5 & 0x10 != 0 {
        (imm5 | 0xe0) as u8 as i8
    } else {
        imm5 as i8
    };
    let (text, size): (String, usize) = match opcode {
        0x00..=0x0f => {
            let name = INSTRS[opcode as usize].unwrap();
            if opcode == 0x06 {
                (format!("{name} [r{reg1}]"), 2)
            } else {
                (format!("{name} r{reg1}, r{reg2}"), 2)
            }
        }
        0x10 | 0x11 | 0x13 => (
            format!("{} {sext5}, r{reg2}", INSTRS[opcode as usize].unwrap()),
            2,
        ),
        0x12 | 0x14 | 0x15 | 0x17 => (
            format!("{} {imm5}, r{reg2}", INSTRS[opcode as usize].unwrap()),
            2,
        ),
        0x16 | 0x19 | 0x1a | 0x1e => (INSTRS[opcode as usize].unwrap().to_string(), 2),
        0x18 => (format!("trap {imm5}"), 2),
        0x1c | 0x1d => {
            const SYSREGS: [&str; 26] = [
                "EIPC", "EIPSW", "FEPC", "FEPSW", "ECR", "PSW", "PIR", "TKCW", "", "", "", "", "",
                "", "", "", "", "", "", "", "", "", "", "", "CHCW", "ADTRE",
            ];
            let name = INSTRS[opcode as usize].unwrap();
            if imm5 > 0x19 || (imm5 > 0x07 && imm5 < 0x18) {
                (format!("{name} s{imm5}, r{reg2}"), 2)
            } else {
                (format!("{name} {}, r{reg2}", SYSREGS[imm5 as usize]), 2)
            }
        }
        0x1f => {
            const BIT: [Option<&str>; 16] = [
                Some("sch0bsu"),
                Some("sch0bsd"),
                Some("sch1bsu"),
                Some("sch1bsd"),
                None,
                None,
                None,
                None,
                Some("orbsu"),
                Some("andbsu"),
                Some("xorbsu"),
                Some("movbsu"),
                Some("ornbsu"),
                Some("andnbsu"),
                Some("xornbsu"),
                Some("notbsu"),
            ];
            match BIT.get(reg1 as usize).copied().flatten() {
                Some(name) => (name.to_string(), 2),
                None => return Ok(invalid()),
            }
        }
        0x20..=0x27 => {
            const CONDS: [&str; 16] = [
                "v", "l", "e", "nh", "n", "r", "lt", "le", "nv", "nl", "ne", "h", "p", "", "ge",
                "gt",
            ];
            let cond = ((word1 >> 9) & 0xf) as usize;
            if cond == 0x0d {
                ("nop".to_string(), 2)
            } else {
                let disp = word1 & 0x1fe;
                let disp = if disp & 0x100 != 0 {
                    (disp | 0xfe00) as i16
                } else {
                    disp as i16
                };
                (format!("b{} {disp}", CONDS[cond]), 2)
            }
        }
        0x28 | 0x2c | 0x2d | 0x2e | 0x2f => (
            format!(
                "{} 0x{word2:x}, r{reg1}, r{reg2}",
                INSTRS[opcode as usize].unwrap()
            ),
            4,
        ),
        0x29 => (format!("addi {}, r{reg1}, r{reg2}", word2 as i16), 4),
        0x2a | 0x2b => {
            let disp = (((word1 as u32 & 0x3ff) << 16) | word2 as u32) as i32;
            let disp = if disp & 0x200_0000 != 0 {
                disp | !0x3ff_ffff
            } else {
                disp
            };
            (format!("{} {disp}", INSTRS[opcode as usize].unwrap()), 4)
        }
        0x30 | 0x31 | 0x33 | 0x38 | 0x39 | 0x3a | 0x3b => (
            format!(
                "{} {}[r{reg1}], r{reg2}",
                INSTRS[opcode as usize].unwrap(),
                word2 as i16
            ),
            4,
        ),
        0x34 | 0x35 | 0x37 | 0x3c | 0x3d | 0x3f => (
            format!(
                "{} r{reg2}, {}[r{reg1}]",
                INSTRS[opcode as usize].unwrap(),
                word2 as i16
            ),
            4,
        ),
        0x3e => {
            const EXT: [Option<&str>; 13] = [
                Some("cmpf.s"),
                None,
                Some("cvt.ws"),
                Some("cvt.sw"),
                Some("addf.s"),
                Some("subf.s"),
                Some("mulf.s"),
                Some("divf.s"),
                Some("xb"),
                Some("xh"),
                Some("rev"),
                Some("trnc.sw"),
                Some("mpyhw"),
            ];
            let subop = ((word2 >> 10) & 0x3f) as usize;
            if subop > 0x0c {
                return Ok(invalid());
            }
            match EXT[subop] {
                Some(name) if subop == 0x08 || subop == 0x09 => (format!("{name} r{reg2}"), 4),
                Some(name) => (format!("{name} r{reg1}, r{reg2}"), 4),
                None => return Ok(invalid()),
            }
        }
        _ => return Ok(invalid()),
    };
    if bytes.len() < size {
        return Ok(invalid());
    }
    Ok(split_text(base, bytes, size, text))
}

fn decode_nios2(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        return Ok(split_text(base, bytes, 1, "truncated".to_string()));
    }
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let Some(&(name, args, _, _)) = NIOS2_OPCODES
        .iter()
        .find(|&&(_, _, match_, mask)| word & mask == match_)
    else {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    };
    const REGS: [&str; 32] = [
        "zero", "at", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "et", "bt", "gp",
        "sp", "fp", "ea", "ba", "ra",
    ];
    const CTL: [&str; 32] = [
        "status",
        "estatus",
        "bstatus",
        "ienable",
        "ipending",
        "cpuid",
        "ctl6",
        "exception",
        "pteaddr",
        "tlbacc",
        "tlbmisc",
        "eccinj",
        "badaddr",
        "config",
        "mpubase",
        "mpuacc",
        "ctl16",
        "ctl17",
        "ctl18",
        "ctl19",
        "ctl20",
        "ctl21",
        "ctl22",
        "ctl23",
        "ctl24",
        "ctl25",
        "ctl26",
        "ctl27",
        "ctl28",
        "ctl29",
        "ctl30",
        "ctl31",
    ];
    let (d, s, t) = (
        (word >> 17) & 0x1f,
        (word >> 27) & 0x1f,
        (word >> 22) & 0x1f,
    );
    if name == "mov" && d == 0 && s == 0 {
        return Ok(split_text(base, bytes, 4, "nop".to_string()));
    }
    let custom = word & 0x3f == 50;
    let reg = |idx: u32, coproc: bool| -> String {
        if coproc {
            format!("c{idx}")
        } else {
            REGS[idx as usize].to_string()
        }
    };
    let imm16 = ((word >> 6) & 0xffff) as u16;
    let mut operands = String::new();
    for arg in args.chars() {
        match arg {
            ',' => operands.push_str(", "),
            '(' | ')' => operands.push(arg),
            'd' => operands.push_str(&reg(d, custom && word & 0x4000 == 0)),
            's' => operands.push_str(&reg(s, custom && word & 0x1_0000 == 0)),
            't' => operands.push_str(&reg(t, custom && word & 0x8000 == 0)),
            'i' => operands.push_str(&(imm16 as i16).to_string()),
            'u' => operands.push_str(&imm16.to_string()),
            'o' => operands.push_str(&format!(
                "{:#010x}",
                base.wrapping_add(4)
                    .wrapping_add(imm16 as i16 as i64 as u64)
            )),
            'p' => operands.push_str(&t.to_string()),
            'j' | 'b' => operands.push_str(&((word >> 6) & 0x1f).to_string()),
            'l' => operands.push_str(&((word >> 6) & 0xff).to_string()),
            'm' => operands.push_str(&format!(
                "{:#010x}",
                (base & 0xf000_0000) | (((word >> 6) & 0x3ff_ffff) as u64) << 2
            )),
            'c' => operands.push_str(CTL[((word >> 6) & 0x1f) as usize]),
            _ => operands.push_str("unknown"),
        }
    }
    let text = if args.is_empty() {
        name.to_string()
    } else {
        format!("{name} {operands}")
    };
    Ok(split_text(base, bytes, 4, text))
}
const NIOS2_OPCODES: &[(&str, &str, u32, u32)] = &[
    ("mov", "d,s", 0x0001883a, 0x07c1f83f),
    ("movhi", "t,u", 0x00000034, 0xf800003f),
    ("movui", "t,u", 0x00000014, 0xf800003f),
    ("movi", "t,i", 0x00000004, 0xf800003f),
    ("nop", "", 0x0001883a, 0xffffffff),
    ("add", "d,s,t", 0x0001883a, 0x0001f83f),
    ("addi", "t,s,i", 0x00000004, 0x0000003f),
    ("and", "d,s,t", 0x0000703a, 0x0001f83f),
    ("andhi", "t,s,u", 0x0000002c, 0x0000003f),
    ("andi", "t,s,u", 0x0000000c, 0x0000003f),
    ("beq", "s,t,o", 0x00000026, 0x0000003f),
    ("bge", "s,t,o", 0x0000000e, 0x0000003f),
    ("bgeu", "s,t,o", 0x0000002e, 0x0000003f),
    ("blt", "s,t,o", 0x00000016, 0x0000003f),
    ("bltu", "s,t,o", 0x00000036, 0x0000003f),
    ("bne", "s,t,o", 0x0000001e, 0x0000003f),
    ("br", "o", 0x00000006, 0x0000003f),
    ("break", "b", 0x003da03a, 0xfffff03f),
    ("bret", "", 0xf000483a, 0xffffffff),
    ("flushd", "i(s)", 0x0000003b, 0x0000003f),
    ("flushda", "i(s)", 0x0000001b, 0x0000003f),
    ("flushi", "s", 0x0000603a, 0x07fff83f),
    ("flushp", "", 0x0000203a, 0xffffffff),
    ("initd", "i(s)", 0x00000033, 0x0000003f),
    ("initda", "i(s)", 0x00000013, 0x0000003f),
    ("initi", "s", 0x0001483a, 0x07fff83f),
    ("call", "m", 0x00000000, 0x0000003f),
    ("callr", "s", 0x003ee83a, 0x07fff83f),
    ("cmpeq", "d,s,t", 0x0001003a, 0x0001f83f),
    ("cmpeqi", "t,s,i", 0x00000020, 0x0000003f),
    ("cmpge", "d,s,t", 0x0000403a, 0x0001f83f),
    ("cmpgei", "t,s,i", 0x00000008, 0x0000003f),
    ("cmpgeu", "d,s,t", 0x0001403a, 0x0001f83f),
    ("cmpgeui", "t,s,u", 0x00000028, 0x0000003f),
    ("cmplt", "d,s,t", 0x0000803a, 0x0001f83f),
    ("cmplti", "t,s,i", 0x00000010, 0x0000003f),
    ("cmpltu", "d,s,t", 0x0001803a, 0x0001f83f),
    ("cmpltui", "t,s,u", 0x00000030, 0x0000003f),
    ("cmpne", "d,s,t", 0x0000c03a, 0x0001f83f),
    ("cmpnei", "t,s,i", 0x00000018, 0x0000003f),
    ("div", "d,s,t", 0x0001283a, 0x0001f83f),
    ("divu", "d,s,t", 0x0001203a, 0x0001f83f),
    ("jmp", "s", 0x0000683a, 0x07fff83f),
    ("jmpi", "m", 0x00000001, 0x0000003f),
    ("ldb", "t,i(s)", 0x00000007, 0x0000003f),
    ("ldbio", "t,i(s)", 0x00000027, 0x0000003f),
    ("ldbu", "t,i(s)", 0x00000003, 0x0000003f),
    ("ldbuio", "t,i(s)", 0x00000023, 0x0000003f),
    ("ldh", "t,i(s)", 0x0000000f, 0x0000003f),
    ("ldhio", "t,i(s)", 0x0000002f, 0x0000003f),
    ("ldhu", "t,i(s)", 0x0000000b, 0x0000003f),
    ("ldhuio", "t,i(s)", 0x0000002b, 0x0000003f),
    ("ldl", "t,i(s)", 0x0000001f, 0x0000003f),
    ("ldw", "t,i(s)", 0x00000017, 0x0000003f),
    ("ldwio", "t,i(s)", 0x00000037, 0x0000003f),
    ("mul", "d,s,t", 0x0001383a, 0x0001f83f),
    ("muli", "t,s,i", 0x00000024, 0x0000003f),
    ("mulxss", "d,s,t", 0x0000f83a, 0x0001f83f),
    ("mulxsu", "d,s,t", 0x0000b83a, 0x0001f83f),
    ("mulxuu", "d,s,t", 0x0000383a, 0x0001f83f),
    ("nextpc", "d", 0x0000e03a, 0xffc1f83f),
    ("nor", "d,s,t", 0x0000303a, 0x0001f83f),
    ("or", "d,s,t", 0x0000b03a, 0x0001f83f),
    ("orhi", "t,s,u", 0x00000034, 0x0000003f),
    ("ori", "t,s,u", 0x00000014, 0x0000003f),
    ("rdctl", "d,c", 0x0001303a, 0xffc1f83f),
    ("rdprs", "t,s,i", 0x00000038, 0x0000003f),
    ("ret", "", 0xf800283a, 0xffffffff),
    ("rol", "d,s,t", 0x0000183a, 0x0001f83f),
    ("roli", "d,s,j", 0x0000103a, 0x07c1f83f),
    ("ror", "d,s,t", 0x0000583a, 0x0001f83f),
    ("sll", "d,s,t", 0x0000983a, 0x0001f83f),
    ("slli", "d,s,j", 0x0000903a, 0x07c1f83f),
    ("sra", "d,s,t", 0x0001d83a, 0x0001f83f),
    ("srai", "d,s,j", 0x0001d03a, 0x07c1f83f),
    ("srl", "d,s,t", 0x0000d83a, 0x0001f83f),
    ("srli", "d,s,j", 0x0000d03a, 0x07c1f83f),
    ("stb", "t,i(s)", 0x00000005, 0x0000003f),
    ("stbio", "t,i(s)", 0x00000025, 0x0000003f),
    ("stc", "t,i(s)", 0x0000001d, 0x0000003f),
    ("sth", "t,i(s)", 0x0000000d, 0x0000003f),
    ("sthio", "t,i(s)", 0x0000002d, 0x0000003f),
    ("stw", "t,i(s)", 0x00000015, 0x0000003f),
    ("stwio", "t,i(s)", 0x00000035, 0x0000003f),
    ("sub", "d,s,t", 0x0001c83a, 0x0001f83f),
    ("sync", "", 0x0001b03a, 0x07fff83f),
    ("trap", "b", 0x003b683a, 0xfffff83f),
    ("eret", "", 0xef80083a, 0xffffffff),
    ("custom", "l,d,s,t", 0x00000032, 0x0000003f),
    ("wrctl", "c,s", 0x0001703a, 0x07fff83f),
    ("wrprs", "d,s", 0x0000a03a, 0x07c1f83f),
    ("xor", "d,s,t", 0x0000f03a, 0x0001f83f),
    ("xorhi", "t,s,u", 0x0000003c, 0x0000003f),
    ("xori", "t,s,u", 0x0000001c, 0x0000003f),
];

fn decode_lh5801(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let fd = bytes[0] == 0xfd;
    let off = usize::from(fd);
    if bytes.len() <= off {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    }
    let byte = bytes[off];
    let mut found = None;
    for &(mnem, opcode, fmt) in LH5801_DESCS {
        let fd_ok = match fmt & 0x000c {
            0 => !fd,
            4 => fd,
            8 => true,
            _ => false,
        };
        if !fd_ok {
            continue;
        }
        let reg = fmt & 0x0070;
        if reg == 0x0010 && (byte >> 4) % 4 == 3 {
            continue;
        }
        let mut masked = byte;
        if reg == 0x0010 {
            masked &= 0xcf;
        }
        if fmt & 0x0080 != 0 {
            masked &= 0xf1;
        }
        if fmt & 0x0100 != 0 {
            masked &= 0xef;
        }
        if masked == opcode || (fmt & 0x0200 != 0 && byte & 1 == 0 && (0xc0..=0xf6).contains(&byte))
        {
            found = Some((mnem, fmt));
            break;
        }
    }
    let Some((mnem, fmt)) = found else {
        return Ok(split_text(base, bytes, 1, "invalid".to_string()));
    };
    let imm = |i: usize| bytes.get(off + 1 + i).copied().unwrap_or(0);
    let mnem = if fmt & 0x0080 != 0 {
        format!(
            "{}{}{}",
            &mnem[..1],
            "chzv".as_bytes()[((byte >> 2) % 4) as usize] as char,
            if byte & 2 != 0 { 's' } else { 'r' }
        )
    } else {
        mnem.to_string()
    };
    let reg_text = match fmt & 0x0070 {
        0x0020 => "a".to_string(),
        0x0030 => "s".to_string(),
        0x0040 => "p".to_string(),
        _ => {
            let name = "xyu".as_bytes()[(((byte >> 4) & 3) % 3) as usize] as char;
            match fmt & 0x0c00 {
                0 => name.to_string(),
                0x0400 => format!("{name}l"),
                0x0800 => format!("{name}h"),
                _ => {
                    if fmt & 0x0008 != 0 {
                        format!("{}({name})", if fd { "#" } else { "" })
                    } else {
                        "(null)".to_string()
                    }
                }
            }
        }
    };
    let masked_fmt = fmt & !0x0c00 & !0x0080 & !0x000c;
    let hash = if fd { "#" } else { "" };
    let text = match masked_fmt {
        0x0200 => format!("{mnem} {byte:02x}h"),
        0 => mnem.clone(),
        0x0010 | 0x0020 | 0x0030 | 0x0040 => format!("{mnem} {reg_text}"),
        1 => format!("{mnem} {:02x}h", imm(0)),
        0x0011 | 0x0021 | 0x0031 | 0x0041 => format!("{mnem} {reg_text}, {:02x}h", imm(0)),
        0x0101 => format!(
            "{mnem} {}{:02x}h",
            if byte & 0x10 != 0 { '-' } else { '+' },
            imm(0)
        ),
        2 => {
            if fmt & 0x0008 != 0 {
                format!("{mnem} {hash}({:02x}{:02x}h)", imm(0), imm(1))
            } else {
                format!("{mnem} {:02x}{:02x}h", imm(0), imm(1))
            }
        }
        3 => {
            if fmt & 0x0008 != 0 {
                format!(
                    "{mnem} {hash}({:02x}{:02x}h), {:02x}h",
                    imm(0),
                    imm(1),
                    imm(2)
                )
            } else {
                "imm3 invalid format".to_string()
            }
        }
        _ => format!("{mnem}, BUG: unknown format 0x{fmt:x} -> 0x{masked_fmt:x}"),
    };
    let size = off + 1 + (fmt & 3) as usize;
    Ok(split_text(base, bytes, size, text))
}
const LH5801_DESCS: &[(&str, u8, u16)] = &[
    ("adc", 0x02, 0x0410),
    ("adc", 0x82, 0x0810),
    ("adc", 0x03, 0x0c18),
    ("adc", 0xa3, 0x000a),
    ("adi", 0xb3, 0x0021),
    ("adi", 0x4f, 0x0c19),
    ("adi", 0xef, 0x000b),
    ("dca", 0x8c, 0x0c18),
    ("adr", 0xca, 0x0014),
    ("sbc", 0x00, 0x0410),
    ("sbc", 0x80, 0x0810),
    ("sbc", 0x01, 0x0c18),
    ("sbc", 0xa1, 0x000a),
    ("sbi", 0xb1, 0x0021),
    ("dcs", 0x0c, 0x0c18),
    ("and", 0x09, 0x0c18),
    ("and", 0xa9, 0x000a),
    ("ani", 0xb9, 0x0021),
    ("ani", 0x49, 0x0c19),
    ("ani", 0xe9, 0x000b),
    ("ora", 0x0b, 0x0c18),
    ("ora", 0xab, 0x000a),
    ("ori", 0xbb, 0x0021),
    ("ori", 0x4b, 0x0c19),
    ("ori", 0xeb, 0x000b),
    ("eor", 0x0d, 0x0c18),
    ("eor", 0xad, 0x000a),
    ("eai", 0xbd, 0x0001),
    ("inc", 0xdd, 0x0020),
    ("inc", 0x40, 0x0410),
    ("inc", 0x40, 0x0814),
    ("inc", 0x44, 0x0010),
    ("dec", 0xdf, 0x0020),
    ("dec", 0x42, 0x0410),
    ("dec", 0x42, 0x0814),
    ("dec", 0x46, 0x0010),
    ("cpa", 0x06, 0x0410),
    ("cpa", 0x86, 0x0810),
    ("cpa", 0x07, 0x0c18),
    ("cpa", 0xa7, 0x000a),
    ("cpi", 0x4e, 0x0411),
    ("cpi", 0x4c, 0x0811),
    ("cpi", 0xb7, 0x0021),
    ("bit", 0x0f, 0x0c18),
    ("bit", 0xaf, 0x000a),
    ("bii", 0xbf, 0x0021),
    ("bii", 0x4d, 0x0c19),
    ("bii", 0xed, 0x000b),
    ("lda", 0x04, 0x0410),
    ("lda", 0x84, 0x0810),
    ("lda", 0x05, 0x0c18),
    ("lda", 0xa5, 0x000a),
    ("lde", 0x47, 0x0010),
    ("lin", 0x45, 0x0010),
    ("ldi", 0x4a, 0x0411),
    ("ldi", 0x48, 0x0811),
    ("ldi", 0xb5, 0x0021),
    ("ldi", 0xaa, 0x0032),
    ("ldx", 0x08, 0x0014),
    ("ldx", 0x48, 0x0034),
    ("ldx", 0x58, 0x0044),
    ("sta", 0x0a, 0x0410),
    ("sta", 0x08, 0x0810),
    ("sta", 0x0e, 0x0c18),
    ("sta", 0xae, 0x000a),
    ("sde", 0x43, 0x0010),
    ("sin", 0x41, 0x0010),
    ("stx", 0x4a, 0x0014),
    ("stx", 0x4e, 0x0034),
    ("stx", 0x5e, 0x0044),
    ("psh", 0xc8, 0x0024),
    ("psh", 0x88, 0x0014),
    ("pop", 0x8a, 0x0024),
    ("pop", 0x0a, 0x0014),
    ("att", 0xec, 0x0004),
    ("tta", 0xaa, 0x0004),
    ("tin", 0xf5, 0x0000),
    ("cin", 0xf7, 0x0000),
    ("rol", 0xdd, 0x0000),
    ("ror", 0xd1, 0x0000),
    ("shl", 0xd9, 0x0000),
    ("shr", 0xd5, 0x0000),
    ("drl", 0xd7, 0x0000),
    ("drr", 0xd3, 0x0000),
    ("aex", 0xf1, 0x0000),
    ("am0", 0xce, 0x0004),
    ("am1", 0xde, 0x0004),
    ("cdv", 0x8e, 0x0004),
    ("atp", 0xcc, 0x0004),
    ("sdp", 0xc1, 0x0004),
    ("rdp", 0xc0, 0x0004),
    ("spu", 0xe1, 0x0000),
    ("rpu", 0xe3, 0x0000),
    ("spv", 0xa8, 0x0000),
    ("rpv", 0xb8, 0x0000),
    ("ita", 0xba, 0x0004),
    ("rie", 0xbe, 0x0004),
    ("sie", 0x81, 0x0004),
    ("hlt", 0xb1, 0x0004),
    ("off", 0x4c, 0x0004),
    ("nop", 0x38, 0x0000),
    ("sec", 0xfb, 0x0000),
    ("rec", 0xf9, 0x0000),
    ("jmp", 0xba, 0x0002),
    ("bch", 0x8e, 0x0101),
    ("bcc", 0x81, 0x0181),
    ("lop", 0x88, 0x0001),
    ("sjp", 0xbe, 0x0002),
    ("vej", 0xc0, 0x0200),
    ("vcc", 0xc1, 0x0081),
    ("vmj", 0xcd, 0x0001),
    ("rtn", 0x9a, 0x0000),
    ("rti", 0x8a, 0x0000),
];

// Inferno Dis VM (libr/arch/p/dis/{plugin.c,dis.c}): opcode byte,
// address-mode byte (mmode/smode/dmode), then middle, source and
// destination operands in that read order, printed source, middle,
// destination. Operand integers use the reference's variable-length
// signed encoding, including its ut8 truncation in the 2/4-byte
// forms. Invalid or truncated forms are one-byte `invalid`.
fn decode_dis(bytes: &[u8], base: u64) -> Result<Instruction> {
    let invalid = || Ok(split_text(base, bytes, 1, "invalid".to_string()));
    let opcode = get(bytes, 0)? as usize;
    if opcode >= DIS_OPS.len() || bytes.len() < 2 {
        return invalid();
    }
    let mode = bytes[1];
    // (kind, imm1, imm2): kind 0 none, 1 imm, 2 ind fp, 3 ind mp,
    // 4 dind fp, 5 dind mp, as in enum dis_operand.
    let mut pos = 2usize;
    let read_operand = |pos: &mut usize| -> Option<i32> {
        let c = *bytes.get(*pos)?;
        *pos += 1;
        match c & 0xc0 {
            0x00 => Some(c as i32),
            0x40 => Some(c as i32 | !0x7f),
            0x80 => {
                let b = *bytes.get(*pos)?;
                *pos += 1;
                let hi = if c & 0x20 != 0 { c | 0xc0 } else { c & 0x3f };
                Some(((hi as i32) << 8) | b as i32)
            }
            _ => {
                let k = bytes.get(*pos..*pos + 3)?;
                *pos += 3;
                let hi = if c & 0x20 != 0 { c | 0xc0 } else { c & 0x3f };
                Some(
                    (((hi as u32) << 24)
                        | ((k[0] as u32) << 16)
                        | ((k[1] as u32) << 8)
                        | k[2] as u32) as i32,
                )
            }
        }
    };
    let operand = |kind: u8, pos: &mut usize| -> Option<(u8, i32, i32)> {
        if kind == 0 {
            return Some((0, 0, 0));
        }
        let imm1 = read_operand(pos)?;
        let imm2 = if kind >= 4 { read_operand(pos)? } else { 0 };
        Some((kind, imm1, imm2))
    };
    let mmode = (mode >> 6) & 3;
    let smode = (mode >> 3) & 7;
    let dmode = mode & 7;
    let mkind = [0, 1, 2, 3][mmode as usize];
    let skind = match smode {
        0 => 3,
        1 => 2,
        2 => 1,
        4 => 5,
        5 => 4,
        _ => 0,
    };
    let dkind = match dmode {
        0 => 3,
        1 => 2,
        2 => 1,
        4 => 5,
        5 => 4,
        _ => 0,
    };
    let Some(mop) = operand(mkind, &mut pos) else {
        return invalid();
    };
    let Some(sop) = operand(skind, &mut pos) else {
        return invalid();
    };
    let Some(dop) = operand(dkind, &mut pos) else {
        return invalid();
    };
    let fmt_op = |(kind, imm1, imm2): (u8, i32, i32)| match kind {
        1 => format!("$0x{:x}", imm1 as u32),
        2 => format!("{imm1}(fp)"),
        3 => format!("{imm1}(mp)"),
        4 => format!("{imm2}({imm1}(fp))"),
        _ => format!("{imm2}({imm1}(mp))"),
    };
    let mut text = DIS_OPS[opcode].to_string();
    if sop.0 != 0 {
        text.push_str(&format!(" {}", fmt_op(sop)));
        if mop.0 != 0 || dop.0 != 0 {
            text.push(',');
        }
    }
    if mop.0 != 0 {
        text.push_str(&format!(" {}", fmt_op(mop)));
        if dop.0 != 0 {
            text.push(',');
        }
    }
    if dop.0 != 0 {
        text.push_str(&format!(" {}", fmt_op(dop)));
    }
    Ok(split_text(base, bytes, pos, text))
}

// CIL (libr/arch/p/cil/{plugin.c,cil.inc.c}): one-byte opcodes plus
// the 0xfe extended table; operand kinds are the CilOperandType
// values in the tables below. Unknown opcodes print `ill 0x..`;
// truncated forms (including an over-long switch for the 64-byte
// decode window) are one-byte `invalid`, as rasm2 shows them.
fn fmt_c_float(v: f64) -> String {
    if v.is_nan() {
        "nan".to_string()
    } else if v.is_infinite() {
        if v < 0.0 { "-inf" } else { "inf" }.to_string()
    } else {
        format!("{v:.6}")
    }
}

fn decode_cil(bytes: &[u8], base: u64) -> Result<Instruction> {
    let invalid = || Ok(split_text(base, bytes, 1, "invalid".to_string()));
    let opcode = get(bytes, 0)?;
    let len = bytes.len().min(64);
    let extended = opcode == 0xfe;
    let (mnem, size, operand) = if extended {
        if len < 2 {
            return invalid();
        }
        match CIL_FE_OPS[bytes[1] as usize] {
            Some(e) => e,
            None => {
                return Ok(split_text(
                    base,
                    bytes,
                    2,
                    format!("ill 0xfe{:02x}", bytes[1]),
                ));
            }
        }
    } else {
        match CIL_OPS[opcode as usize] {
            Some(e) => e,
            None => {
                return Ok(split_text(base, bytes, 1, format!("ill 0x{opcode:02x}")));
            }
        }
    };
    let mut size = size as usize;
    if opcode == 0x45 {
        // switch: variable size, count then that many i32 offsets.
        if len < 5 {
            return invalid();
        }
        let count = get_u32(bytes, 1)? as usize;
        if count > (len - 5) / 4 {
            return invalid();
        }
        size = 5 + 4 * count;
        let mut text = mnem.to_string();
        for i in 0..count {
            let offset = get_u32(bytes, 5 + i * 4)? as i32 as i64;
            let target = base.wrapping_add(size as u64).wrapping_add(offset as u64);
            text.push_str(&format!(
                "{}0x{target:08x}",
                if i == 0 { " " } else { ", " }
            ));
        }
        return Ok(split_text(base, bytes, size, text));
    }
    if len < size {
        return invalid();
    }
    let text = match operand {
        1 => format!("{mnem} {}", bytes[size - 1] as i8),
        2 => format!("{mnem} 0x{:08x}", get_u32(bytes, 1)?),
        3 => format!("{mnem} 0x{:016x}", get_u64(bytes, 1)?),
        4 => format!(
            "{mnem} {}",
            fmt_c_float(f32::from_bits(get_u32(bytes, 1)?) as f64)
        ),
        5 => format!("{mnem} {}", fmt_c_float(f64::from_bits(get_u64(bytes, 1)?))),
        6 => {
            let target = base
                .wrapping_add(size as u64)
                .wrapping_add(bytes[size - 1] as i8 as i64 as u64);
            format!("{mnem} 0x{target:08x}")
        }
        7 => {
            let target = base
                .wrapping_add(size as u64)
                .wrapping_add(get_u32(bytes, 1)? as i32 as i64 as u64);
            format!("{mnem} 0x{target:08x}")
        }
        8 => format!(
            "{mnem} 0x{:08x}",
            get_u32(bytes, if extended { 2 } else { 1 })?
        ),
        9 => format!("{mnem} {}", bytes[size - 1]),
        10 => format!("{mnem} {}", get_u16(bytes, 2)?),
        _ => mnem.to_string(),
    };
    Ok(split_text(base, bytes, size, text))
}

// Python pickle (libr/arch/p/pickle/{plugin.c,dis_helper.inc}).
// The reference decodes from a 64-byte window: counted strings are
// truncated to what fits (with a `truncated` suffix), sizes wrap
// through a 32-bit int, and the string/long/float handlers that
// return -1 report `invalid` over the whole window. Other failures
// are one-byte `invalid`.
fn pickle_escape(buf: &[u8]) -> String {
    let mut out = String::new();
    for &c in buf {
        match c {
            0x07 => out.push_str("\\a"),
            0x08 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            0x0b => out.push_str("\\v"),
            0x0c => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out
}

fn decode_pickle(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = get(bytes, 0)?;
    let win = &bytes[..bytes.len().min(64)];
    let invalid = |size: usize| Ok(split_text(base, bytes, size, "invalid".to_string()));
    let num = |buf: &[u8]| -> u64 {
        buf.iter()
            .enumerate()
            .fold(0u64, |v, (i, &b)| v | ((b as u64) << (8 * i)))
    };
    // handle_int: little-endian unsigned of sz bytes.
    let handle_int = |name: &str, sz: usize| -> Result<Instruction> {
        if sz > win.len() - 1 {
            return invalid(1);
        }
        Ok(split_text(
            base,
            bytes,
            sz + 1,
            format!("{name} 0x{:x}", num(&win[1..1 + sz])),
        ))
    };
    // get_line: newline-terminated ASCII (a NUL ends the C string
    // first, so a newline after it is not found).
    let get_line = |buf: &[u8]| -> Option<String> {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let nl = buf[..end].iter().position(|&c| c == b'\n')?;
        if buf[..nl].iter().any(|&c| c >= 0x80) {
            return None;
        }
        Some(buf[..nl].iter().map(|&c| c as char).collect())
    };
    // get_two_lines: two newline-terminated printable, space-free
    // lines joined by a space.
    let get_two_lines = |buf: &[u8]| -> Option<String> {
        let mut out = String::new();
        let mut lines = 0;
        for &c in buf {
            if c == b'\n' {
                lines += 1;
                if lines >= 2 {
                    return Some(out);
                }
                out.push(' ');
            } else if !(0x21..=0x7e).contains(&c) {
                return None;
            } else {
                out.push(c as char);
            }
        }
        None
    };
    let handle_lines = |name: &str, two: bool| -> Result<Instruction> {
        if win.len() < 2 {
            return invalid(1);
        }
        let found = if two {
            get_two_lines(&win[1..])
        } else {
            get_line(&win[1..])
        };
        match found {
            Some(s) => {
                let size = s.len() + 2;
                Ok(split_text(base, bytes, size, format!("{name} \"{s}\"")))
            }
            None => invalid(1),
        }
    };
    // cnt_str: counted string; ptrsize is a ut32, size wraps i32.
    let cnt_str = |name: &str, sz: usize| -> Result<Instruction> {
        if sz > win.len() - 1 {
            return invalid(1);
        }
        let ptrsize = num(&win[1..1 + sz]) as u32;
        let size = (1 + sz as i32).wrapping_add(ptrsize as i32);
        if size <= 0 {
            return invalid(1);
        }
        let avail = win.len() - 1 - sz;
        let max = avail.min(128);
        let (readlen, trunc) = if ptrsize as usize > max {
            (max, "truncated")
        } else {
            (ptrsize as usize, "")
        };
        let text = format!(
            "{name} \"{}\"{}",
            pickle_escape(&win[1 + sz..1 + sz + readlen]),
            trunc
        );
        Ok(split_text(base, bytes, (size as usize).min(64), text))
    };
    let handle_long = |sz: usize| -> Result<Instruction> {
        if sz >= win.len() {
            return invalid(win.len());
        }
        let longlen = num(&win[1..1 + sz]);
        let size = (sz as i32 + 1).wrapping_add(longlen as i32);
        // buflen in the reference is op->size - sz + 1 (sic).
        if longlen <= 8 && longlen as usize <= win.len() - sz + 1 {
            let buf = &win[1 + sz..];
            let byte = |i: usize| buf.get(i).copied().unwrap_or(0);
            let mut val: i64 = 0;
            if longlen > 0 {
                let neg = byte(longlen as usize - 1) & 0x80 != 0;
                let mut out: u64 = 0;
                for i in 0..longlen as usize {
                    let v = if neg { !byte(i) } else { byte(i) };
                    out = out.wrapping_add((v as u64) << (8 * i));
                }
                val = if neg {
                    (out as i64).wrapping_neg().wrapping_sub(1)
                } else {
                    out as i64
                };
            }
            if size <= 0 {
                return invalid(1);
            }
            Ok(split_text(
                base,
                bytes,
                (size as usize).min(64),
                format!("long{sz} {val}"),
            ))
        } else {
            if size <= 0 {
                return invalid(1);
            }
            Ok(split_text(
                base,
                bytes,
                (size as usize).min(64),
                format!("long{sz} <{longlen} bytes long int too big>"),
            ))
        }
    };
    let single = |name: &str| Ok(split_text(base, bytes, 1, name.to_string()));
    match op {
        b'(' => single("mark"),
        b'.' => single("stop"),
        b'0' => single("pop"),
        b'1' => single("pop_mark"),
        b'2' => single("dup"),
        b'F' => handle_lines("float", false),
        b'I' => handle_lines("int", false),
        b'J' => handle_int("binint", 4),
        b'K' => handle_int("binint1", 1),
        b'L' => handle_lines("long", false),
        b'M' => handle_int("binint2", 2),
        b'N' => single("none"),
        b'P' => handle_lines("persid", false),
        b'Q' => single("binpersid"),
        b'R' => single("reduce"),
        b'S' => {
            // handle_opstring: 'text'\n, failure is window-wide.
            if win.len() < 2 || win[1] != b'\'' {
                return invalid(win.len());
            }
            match get_line(&win[2..]) {
                Some(s) if s.ends_with('\'') => {
                    let inner = &s[..s.len() - 1];
                    Ok(split_text(
                        base,
                        bytes,
                        inner.len() + 4,
                        format!("string \"{inner}\""),
                    ))
                }
                _ => invalid(win.len()),
            }
        }
        b'T' => cnt_str("binstring", 4),
        b'U' => cnt_str("short_binstring", 1),
        b'V' => handle_lines("unicode", false),
        b'X' => cnt_str("binunicode", 4),
        b'a' => single("append"),
        b'b' => single("build"),
        b'c' => handle_lines("global", true),
        b'd' => single("dict"),
        b'}' => single("empty_dict"),
        b'e' => single("appends"),
        b'g' => handle_lines("get", false),
        b'h' => handle_int("binget", 1),
        b'i' => handle_lines("inst", true),
        b'j' => handle_int("long_binget", 4),
        b'l' => single("list"),
        b']' => single("empty_list"),
        b'o' => single("obj"),
        b'p' => handle_lines("put", false),
        b'q' => handle_int("binput", 1),
        b'r' => handle_int("long_binput", 4),
        b's' => single("setitem"),
        b't' => single("tuple"),
        b')' => single("empty_tuple"),
        b'u' => single("setitems"),
        b'G' => {
            if win.len() < 9 {
                return invalid(win.len());
            }
            let raw = u64::from_be_bytes(win[1..9].try_into().unwrap());
            Ok(split_text(
                base,
                bytes,
                9,
                format!("binfloat {}", fmt_c_float(f64::from_bits(raw))),
            ))
        }
        0x80 => handle_int("proto", 1),
        0x81 => single("newobj"),
        0x82 => handle_int("ext1", 1),
        0x83 => handle_int("ext2", 2),
        0x84 => handle_int("ext4", 4),
        0x85 => single("tuple1"),
        0x86 => single("tuple2"),
        0x87 => single("tuple3"),
        0x88 => single("newtrue"),
        0x89 => single("newfalse"),
        0x8a => handle_long(1),
        0x8b => handle_long(4),
        b'B' => cnt_str("binbytes", 4),
        b'C' => cnt_str("short_binbytes", 1),
        0x8c => cnt_str("short_binunicode", 1),
        0x8d => cnt_str("binunicode8", 8),
        0x8e => cnt_str("binbytes8", 8),
        0x8f => single("empty_set"),
        0x90 => single("additems"),
        0x91 => single("frozenset"),
        0x92 => single("newobj_ex"),
        0x93 => single("stack_global"),
        0x94 => single("memoize"),
        0x95 => handle_int("frame", 8),
        0x96 => cnt_str("bytearray8", 8),
        0x97 => single("next_buffer"),
        0x98 => single("readonly_buffer"),
        _ => invalid(1),
    }
}

const DIS_OPS: &[&str] = &[
    "nop", "alt", "nbalt", "goto", "call", "frame", "spawn", "runt", "load", "mcall", "mspawn",
    "mframe", "ret", "jmp", "case", "exit", "new", "newa", "newcb", "newcw", "newcf", "newcp",
    "newcm", "newcmp", "send", "recv", "consb", "consw", "consp", "consf", "consm", "consmp",
    "headb", "headw", "headp", "headf", "headm", "headmp", "tail", "lea", "indx", "movp", "movm",
    "movmp", "movb", "movw", "movf", "cvtbw", "cvtwb", "cvtfw", "cvtwf", "cvtca", "cvtac", "cvtwc",
    "cvtcw", "cvtfc", "cvtcf", "addb", "addw", "addf", "subb", "subw", "subf", "mulb", "mulw",
    "mulf", "divb", "divw", "divf", "modw", "modb", "andb", "andw", "orb", "orw", "xorb", "xorw",
    "shlb", "shlw", "shrb", "shrw", "insc", "indc", "addc", "lenc", "lena", "lenl", "beqb", "bneb",
    "bltb", "bleb", "bgtb", "bgeb", "beqw", "bnew", "bltw", "blew", "bgtw", "bgew", "beqf", "bnef",
    "bltf", "blef", "bgtf", "bgef", "beqc", "bnec", "bltc", "blec", "bgtc", "bgec", "slicea",
    "slicela", "slicec", "indw", "indf", "indb", "negf", "movl", "addl", "subl", "divl", "modl",
    "mull", "andl", "orl", "xorl", "shll", "shrl", "bnel", "bltl", "blel", "bgtl", "bgel", "beql",
    "cvtlf", "cvtfl", "cvtlw", "cvtwl", "cvtlc", "cvtcl", "headl", "consl", "newcl", "casec",
    "indl", "movpc", "tcmp", "mnewz", "cvtrf", "cvtfr", "cvtws", "cvtsw", "lsrw", "lsrl", "eclr",
    "newz", "newaz", "raise", "casel", "mulx", "divx", "cvtxx", "mulx0", "divx0", "cvtxx0",
    "mulx1", "divx1", "cvtxx1", "cvtfx", "cvtxf", "expw", "expl", "expf", "self",
];
const CIL_OPS: &[Option<(&str, u8, u8)>] = &[
    Some(("nop", 1, 0)),
    Some(("break", 1, 0)),
    Some(("ldarg.0", 1, 0)),
    Some(("ldarg.1", 1, 0)),
    Some(("ldarg.2", 1, 0)),
    Some(("ldarg.3", 1, 0)),
    Some(("ldloc.0", 1, 0)),
    Some(("ldloc.1", 1, 0)),
    Some(("ldloc.2", 1, 0)),
    Some(("ldloc.3", 1, 0)),
    Some(("stloc.0", 1, 0)),
    Some(("stloc.1", 1, 0)),
    Some(("stloc.2", 1, 0)),
    Some(("stloc.3", 1, 0)),
    Some(("ldarg.s", 2, 9)),
    Some(("ldarga.s", 2, 9)),
    Some(("starg.s", 2, 9)),
    Some(("ldloc.s", 2, 9)),
    Some(("ldloca.s", 2, 9)),
    Some(("stloc.s", 2, 9)),
    Some(("ldnull", 1, 0)),
    Some(("ldc.i4.m1", 1, 0)),
    Some(("ldc.i4.0", 1, 0)),
    Some(("ldc.i4.1", 1, 0)),
    Some(("ldc.i4.2", 1, 0)),
    Some(("ldc.i4.3", 1, 0)),
    Some(("ldc.i4.4", 1, 0)),
    Some(("ldc.i4.5", 1, 0)),
    Some(("ldc.i4.6", 1, 0)),
    Some(("ldc.i4.7", 1, 0)),
    Some(("ldc.i4.8", 1, 0)),
    Some(("ldc.i4.s", 2, 1)),
    Some(("ldc.i4", 5, 2)),
    Some(("ldc.i8", 9, 3)),
    Some(("ldc.r4", 5, 4)),
    Some(("ldc.r8", 9, 5)),
    None,
    Some(("dup", 1, 0)),
    Some(("pop", 1, 0)),
    Some(("jmp", 5, 8)),
    Some(("call", 5, 8)),
    Some(("calli", 5, 8)),
    Some(("ret", 1, 0)),
    Some(("br.s", 2, 6)),
    Some(("brfalse.s", 2, 6)),
    Some(("brtrue.s", 2, 6)),
    Some(("beq.s", 2, 6)),
    Some(("bge.s", 2, 6)),
    Some(("bgt.s", 2, 6)),
    Some(("ble.s", 2, 6)),
    Some(("blt.s", 2, 6)),
    Some(("bne.un.s", 2, 6)),
    Some(("bge.un.s", 2, 6)),
    Some(("bgt.un.s", 2, 6)),
    Some(("ble.un.s", 2, 6)),
    Some(("blt.un.s", 2, 6)),
    Some(("br", 5, 7)),
    Some(("brfalse", 5, 7)),
    Some(("brtrue", 5, 7)),
    Some(("beq", 5, 7)),
    Some(("bge", 5, 7)),
    Some(("bgt", 5, 7)),
    Some(("ble", 5, 7)),
    Some(("blt", 5, 7)),
    Some(("bne.un", 5, 7)),
    Some(("bge.un", 5, 7)),
    Some(("bgt.un", 5, 7)),
    Some(("ble.un", 5, 7)),
    Some(("blt.un", 5, 7)),
    Some(("switch", 0, 0)),
    Some(("ldind.i1", 1, 0)),
    Some(("ldind.u1", 1, 0)),
    Some(("ldind.i2", 1, 0)),
    Some(("ldind.u2", 1, 0)),
    Some(("ldind.i4", 1, 0)),
    Some(("ldind.u4", 1, 0)),
    Some(("ldind.i8", 1, 0)),
    Some(("ldind.i", 1, 0)),
    Some(("ldind.r4", 1, 0)),
    Some(("ldind.r8", 1, 0)),
    Some(("ldind.ref", 1, 0)),
    Some(("stind.ref", 1, 0)),
    Some(("stind.i1", 1, 0)),
    Some(("stind.i2", 1, 0)),
    Some(("stind.i4", 1, 0)),
    Some(("stind.i8", 1, 0)),
    Some(("stind.r4", 1, 0)),
    Some(("stind.r8", 1, 0)),
    Some(("add", 1, 0)),
    Some(("sub", 1, 0)),
    Some(("mul", 1, 0)),
    Some(("div", 1, 0)),
    Some(("div.un", 1, 0)),
    Some(("rem", 1, 0)),
    Some(("rem.un", 1, 0)),
    Some(("and", 1, 0)),
    Some(("or", 1, 0)),
    Some(("xor", 1, 0)),
    Some(("shl", 1, 0)),
    Some(("shr", 1, 0)),
    Some(("shr.un", 1, 0)),
    Some(("neg", 1, 0)),
    Some(("not", 1, 0)),
    Some(("conv.i1", 1, 0)),
    Some(("conv.i2", 1, 0)),
    Some(("conv.i4", 1, 0)),
    Some(("conv.i8", 1, 0)),
    Some(("conv.r4", 1, 0)),
    Some(("conv.r8", 1, 0)),
    Some(("conv.u4", 1, 0)),
    Some(("conv.u8", 1, 0)),
    Some(("callvirt", 5, 8)),
    Some(("cpobj", 5, 8)),
    Some(("ldobj", 5, 8)),
    Some(("ldstr", 5, 8)),
    Some(("newobj", 5, 8)),
    Some(("castclass", 5, 8)),
    Some(("isinst", 5, 8)),
    Some(("conv.r.un", 1, 0)),
    None,
    None,
    Some(("unbox", 5, 8)),
    Some(("throw", 1, 0)),
    Some(("ldfld", 5, 8)),
    Some(("ldflda", 5, 8)),
    Some(("stfld", 5, 8)),
    Some(("ldsfld", 5, 8)),
    Some(("ldsflda", 5, 8)),
    Some(("stsfld", 5, 8)),
    Some(("stobj", 5, 8)),
    Some(("conv.ovf.i1.un", 1, 0)),
    Some(("conv.ovf.i2.un", 1, 0)),
    Some(("conv.ovf.i4.un", 1, 0)),
    Some(("conv.ovf.i8.un", 1, 0)),
    Some(("conv.ovf.u1.un", 1, 0)),
    Some(("conv.ovf.u2.un", 1, 0)),
    Some(("conv.ovf.u4.un", 1, 0)),
    Some(("conv.ovf.u8.un", 1, 0)),
    Some(("conv.ovf.i.un", 1, 0)),
    Some(("conv.ovf.u.un", 1, 0)),
    Some(("box", 5, 8)),
    Some(("newarr", 5, 8)),
    Some(("ldlen", 1, 0)),
    Some(("ldelema", 5, 8)),
    Some(("ldelem.i1", 1, 0)),
    Some(("ldelem.u1", 1, 0)),
    Some(("ldelem.i2", 1, 0)),
    Some(("ldelem.u2", 1, 0)),
    Some(("ldelem.i4", 1, 0)),
    Some(("ldelem.u4", 1, 0)),
    Some(("ldelem.i8", 1, 0)),
    Some(("ldelem.i", 1, 0)),
    Some(("ldelem.r4", 1, 0)),
    Some(("ldelem.r8", 1, 0)),
    Some(("ldelem.ref", 1, 0)),
    Some(("stelem.i", 1, 0)),
    Some(("stelem.i1", 1, 0)),
    Some(("stelem.i2", 1, 0)),
    Some(("stelem.i4", 1, 0)),
    Some(("stelem.i8", 1, 0)),
    Some(("stelem.r4", 1, 0)),
    Some(("stelem.r8", 1, 0)),
    Some(("stelem.ref", 1, 0)),
    Some(("ldelem", 5, 8)),
    Some(("stelem", 5, 8)),
    Some(("unbox.any", 5, 8)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("conv.ovf.i1", 1, 0)),
    Some(("conv.ovf.u1", 1, 0)),
    Some(("conv.ovf.i2", 1, 0)),
    Some(("conv.ovf.u2", 1, 0)),
    Some(("conv.ovf.i4", 1, 0)),
    Some(("conv.ovf.u4", 1, 0)),
    Some(("conv.ovf.i8", 1, 0)),
    Some(("conv.ovf.u8", 1, 0)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("refanyval", 5, 8)),
    Some(("ckfinite", 1, 0)),
    None,
    None,
    Some(("mkrefany", 5, 8)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("ldtoken", 5, 8)),
    Some(("conv.u2", 1, 0)),
    Some(("conv.u1", 1, 0)),
    Some(("conv.i", 1, 0)),
    Some(("conv.ovf.i", 1, 0)),
    Some(("conv.ovf.u", 1, 0)),
    Some(("add.ovf", 1, 0)),
    Some(("add.ovf.un", 1, 0)),
    Some(("mul.ovf", 1, 0)),
    Some(("mul.ovf.un", 1, 0)),
    Some(("sub.ovf", 1, 0)),
    Some(("sub.ovf.un", 1, 0)),
    Some(("endfinally", 1, 0)),
    Some(("leave", 5, 0)),
    Some(("leave.s", 2, 0)),
    Some(("stind.i", 1, 0)),
    Some(("conv.u", 1, 0)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];
const CIL_FE_OPS: &[Option<(&str, u8, u8)>] = &[
    Some(("arglist", 2, 0)),
    Some(("ceq", 2, 0)),
    Some(("cgt", 2, 0)),
    Some(("cgt.un", 2, 0)),
    Some(("clt", 2, 0)),
    Some(("clt.un", 2, 0)),
    Some(("ldftn", 6, 8)),
    Some(("ldvirtftn", 6, 8)),
    None,
    Some(("ldarg", 4, 10)),
    Some(("ldarga", 4, 10)),
    Some(("starg", 4, 10)),
    Some(("ldloc", 4, 10)),
    Some(("ldloca", 4, 10)),
    Some(("stloc", 4, 10)),
    Some(("localloc", 2, 0)),
    None,
    Some(("endfilter", 2, 0)),
    Some(("unaligned.", 3, 1)),
    Some(("volatile.", 2, 0)),
    Some(("tail.", 2, 0)),
    Some(("initobj", 6, 8)),
    Some(("constrained.", 6, 8)),
    Some(("cpblk", 2, 0)),
    Some(("initblk", 2, 0)),
    Some(("no.", 3, 1)),
    Some(("rethrow", 2, 0)),
    None,
    Some(("sizeof", 6, 8)),
    Some(("refanytype", 2, 0)),
    Some(("readonly.", 2, 0)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];

// ebc/amd29k/cr16: ports of libr/arch/p/{ebc,amd29k,cr16}.
// EBC reads past a truncated tail from the reference's zero-padded
// buffer, so missing bytes decode as zero and the reported size is
// clamped to the bytes present; invalid opcodes are one byte.
// amd29k unknown words are a 4-byte invalid (its decode sets size 4
// before failing), shorter tails one byte. cr16 invalid is one byte.
fn split_insn(base: u64, bytes: &[u8], size: usize, text: String) -> Instruction {
    let size = size.min(bytes.len()).max(1);
    let (mnemonic, operands) = match text.split_once(' ') {
        Some((m, o)) => (m.to_string(), o.to_string()),
        None => (text, String::new()),
    };
    Instruction::new(base, bytes[..size].to_vec(), mnemonic, operands)
}

fn invalid_insn(base: u64, bytes: &[u8], size: usize) -> Instruction {
    split_insn(base, bytes, size, "invalid".to_string())
}

// ---- ebc (ebc_disas.c) ----
const EBC_NAMES: [&str; 58] = [
    "break", "jmp", "jmp8", "call", "ret", "cmp", "cmp", "cmp", "cmp", "cmp", "not", "neg", "add",
    "sub", "mul", "mulu", "div", "divu", "mod", "modu", "and", "or", "xor", "shl", "shr", "ashr",
    "extndb", "extndw", "extndd", "movbw", "movww", "movdw", "movqw", "movbd", "movwd", "movdd",
    "movqd", "movsnw", "movsnd", "", "movqq", "loadsp", "storesp", "push", "pop", "cmpi", "cmpi",
    "cmpi", "cmpi", "cmpi", "movnw", "movnd", "", "pushn", "popn", "movi", "movin", "movrel",
];
const EBC_DEDIC: [&str; 8] = [
    "FLAGS",
    "IP",
    "DR_RESERVED1",
    "DR_RESERVED2",
    "DR_RESERVED3",
    "DR_RESERVED4",
    "DR_RESERVED5",
    "DR_RESERVED6",
];

/// (sign char, n, c); the reference's sign enum (PLUS=0, MINUS=1)
/// is printed inverted, so a set sign bit shows '-'.
fn ebc_index(b: &[u8], off: usize, width: u32) -> (char, u32, u32) {
    let mask = |n: u32| -> u64 {
        if n == 0 {
            0
        } else if n >= 64 {
            u64::MAX
        } else {
            (1u64 << n) - 1
        }
    };
    match width {
        16 => {
            let tmp = u16::from_le_bytes([b[off], b[off + 1]]) as u64;
            let a = ((tmp >> 12) & 3) * 2;
            (
                if tmp & 0x8000 != 0 { '-' } else { '+' },
                (tmp & mask(a as u32)) as u32,
                ((tmp >> a) & mask(12 - a as u32)) as u32,
            )
        }
        32 => {
            let tmp = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as u64;
            let a = ((tmp >> 28) & 3) * 4;
            (
                if tmp & 0x8000_0000 != 0 { '-' } else { '+' },
                (tmp & mask(a as u32)) as u32,
                ((tmp >> a) & mask(28 - a as u32)) as u32,
            )
        }
        _ => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&b[off..off + 8]);
            let tmp = u64::from_le_bytes(buf);
            let a = ((tmp >> 60) & 3) * 8;
            // EBC_N_BIT_MASK(60-a) shifts a 32-bit ~0U by >= 32;
            // the compiled reference masks the shift count to 5 bits.
            let cmask = !(!0u32 << ((60 - a as u32) & 31)) as u64;
            (
                if tmp >> 63 != 0 { '-' } else { '+' },
                (tmp & mask(a as u32)) as u32,
                ((tmp >> a) & cmask) as u32,
            )
        }
    }
}

fn ebc_idx_str(b: &[u8], off: usize, width: u32) -> String {
    let (sign, n, c) = ebc_index(b, off, width);
    format!("({sign}{n}, {sign}{c})")
}

/// CHK_SNPRINTF into the 32-byte operands buffer.
fn ebc_chk(operands: String) -> Option<String> {
    if operands.len() >= 32 {
        None
    } else {
        Some(operands)
    }
}

fn decode_ebc(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let mut buf = [0u8; 18];
    let n = bytes.len().min(18);
    buf[..n].copy_from_slice(&bytes[..n]);
    let b = &buf[..];
    let op = b[0] & 0x3f;
    let bit = |byte: u8, i: u8| byte & (1 << i) != 0;
    let bits = if bit(b[0], 6) { 64 } else { 32 };
    let op1 = b[1] & 7;
    let op2 = (b[1] >> 4) & 7;
    let le16 = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let le32 = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let le64 = |o: usize| {
        let mut v = [0u8; 8];
        v.copy_from_slice(&b[o..o + 8]);
        u64::from_le_bytes(v)
    };
    let name = EBC_NAMES.get(op as usize).copied().unwrap_or("");
    // Two-register arithmetic form (not/neg/add..extndd).
    let arith = |instr: String| -> Option<(String, usize)> {
        let (index, ret) = if bit(b[0], 7) {
            if bit(b[1], 7) {
                let (sign, nn, cc) = ebc_index(b, 2, 16);
                (format!(" ({sign}{nn}, {sign}{cc})"), 4)
            } else {
                (format!("({})", le16(2)), 4)
            }
        } else {
            (String::new(), 2)
        };
        let operands = format!(
            "{}r{op1}, {}r{op2}{index}",
            if bit(b[1], 3) { "@" } else { "" },
            if bit(b[1], 7) { "@" } else { "" }
        );
        Some((format!("{instr} {}", ebc_chk(operands)?), ret))
    };
    let mov_args = |width: u32, movqq: bool| -> Option<(String, usize)> {
        let step = (width / 8) as usize;
        let mut ret = 2usize;
        let (mut ind1, mut ind2) = (String::new(), String::new());
        if bit(b[0], 7) {
            ind1 = ebc_idx_str(b, ret, width);
            ret += step;
        }
        if bit(b[0], 6) {
            // movqq overwrites ind1 instead of filling ind2.
            if movqq {
                ind1 = ebc_idx_str(b, ret, width);
            } else {
                ind2 = ebc_idx_str(b, ret, width);
            }
            ret += step;
        }
        let operands = format!(
            "{}r{op1}{ind1}, {}r{op2}{ind2}",
            if bit(b[1], 3) { "@" } else { "" },
            if bit(b[1], 7) { "@" } else { "" }
        );
        Some((format!("{name} {}", ebc_chk(operands)?), ret))
    };
    let result: Option<(String, usize)> = (|| match op {
        0x00 => Some((format!("break {}", b[1]), 2)),
        0x01 => {
            let instr = format!(
                "jmp32{}",
                if bit(b[1], 7) {
                    if bit(b[1], 6) { "cs" } else { "cc" }
                } else {
                    ""
                }
            );
            if bit(b[0], 6) {
                Some((format!("{instr} 0x{:x}", le64(2)), 10))
            } else {
                let op1s = if op1 != 0 {
                    format!("{}r{op1} ", if bit(b[1], 3) { "@" } else { "" })
                } else {
                    String::new()
                };
                if bit(b[0], 7) {
                    let operands = if bit(b[1], 3) {
                        let (sign, nn, cc) = ebc_index(b, 2, 32);
                        format!("{op1s}({sign}{nn}, {sign}{cc})")
                    } else {
                        format!("{op1s}0x{:x}", le32(2) as i32 as u32)
                    };
                    Some((format!("{instr} {}", ebc_chk(operands)?), 6))
                } else if op1s.is_empty() {
                    Some((instr, 2))
                } else {
                    Some((format!("{instr} {op1s}"), 2))
                }
            }
        }
        0x02 => {
            let suff = if bit(b[0], 7) {
                if bit(b[0], 6) { "cs" } else { "cc" }
            } else {
                ""
            };
            Some((format!("jmp8{suff} 0x{:x}", b[1]), 2))
        }
        0x03 => {
            let (operands, ret, cb) = if !bit(b[0], 6) {
                if bit(b[1], 3) {
                    if bit(b[0], 7) {
                        let (sign, nn, cc) = ebc_index(b, 2, 32);
                        (format!("@r{op1}({sign}{nn}, {sign}{cc})"), 6, 32)
                    } else {
                        (format!("@r{op1}"), 2, 32)
                    }
                } else if bit(b[0], 7) {
                    (format!("r{op1}(0x{:x})", le32(2)), 6, 32)
                } else {
                    (format!("r{op1}"), 2, 32)
                }
            } else {
                (format!("0x{:x}", le64(2)), 10, 64)
            };
            let instr = format!(
                "call{cb}{}{}",
                if bit(b[1], 5) { "ex" } else { "" },
                if bit(b[1], 4) { "" } else { "a" }
            );
            Some((format!("{instr} {}", ebc_chk(operands)?), ret))
        }
        0x04 => Some(("ret".to_string(), 2)),
        0x05..=0x09 => {
            let suff = ["eq", "lte", "gte", "ulte", "ugte"][(op - 5) as usize];
            let (operands, ret) = if bit(b[0], 7) {
                if bit(b[1], 7) {
                    let (sign, nn, cc) = ebc_index(b, 2, 16);
                    (format!("r{op1}, @r{op2} ({sign}{nn}, {sign}{cc})"), 4)
                } else {
                    (format!("r{op1}, r{op2} {}", le16(2)), 4)
                }
            } else {
                (format!("r{op1}, r{op2}"), 2)
            };
            Some((format!("cmp{bits}{suff} {}", ebc_chk(operands)?), ret))
        }
        0x0a..=0x1c => arith(format!("{name}{bits}")),
        0x1d..=0x20 => mov_args(16, false),
        0x21..=0x24 => mov_args(32, false),
        0x25 => {
            // movsnw: index16 forms; movsnd has none.
            let mut ret = 2usize;
            let (mut ind1, mut ind2) = (String::new(), String::new());
            if bit(b[0], 7) {
                ret += 2;
                ind1 = ebc_idx_str(b, 2, 16);
            }
            if bit(b[0], 6) {
                ind2 = ebc_idx_str(b, ret, 16);
                ret += 2;
            }
            let operands = format!(
                "{}r{op1}{ind1}, {}r{op2}{ind2}",
                if bit(b[1], 3) { "@" } else { "" },
                if bit(b[1], 7) { "@" } else { "" }
            );
            Some((format!("{name} {}", ebc_chk(operands)?), ret))
        }
        0x26 => {
            let operands = format!(
                "{}r{op1}, {}r{op2}",
                if bit(b[1], 3) { "@" } else { "" },
                if bit(b[1], 7) { "@" } else { "" }
            );
            Some((format!("{name} {}", ebc_chk(operands)?), 2))
        }
        0x28 => mov_args(64, true),
        0x29 => Some((format!("loadsp {}, r{op2}", EBC_DEDIC[op1 as usize]), 2)),
        0x2a => {
            let reg = if op2 < 2 {
                EBC_DEDIC[op2 as usize]
            } else {
                "RESERVED_DEDICATED_REG"
            };
            let operands = format!("r{op1}, {reg}");
            Some((format!("storesp {}", ebc_chk(operands)?), 2))
        }
        0x2b | 0x2c | 0x35 | 0x36 => {
            let op1c = format!("{}r{op1}", if bit(b[1], 3) { "@" } else { "" });
            let (operands, ret) = if bit(b[0], 7) {
                if bit(b[1], 3) {
                    let (sign, nn, cc) = ebc_index(b, 2, 16);
                    (format!("{op1c} ({sign}{nn}, {sign}{cc})"), 4)
                } else {
                    (format!("{op1c} {}", le16(2)), 4)
                }
            } else {
                (op1c, 2)
            };
            Some((format!("{name}{bits} {}", ebc_chk(operands)?), ret))
        }
        0x2d..=0x31 => {
            let suff = ["eq", "lte", "gte", "ulte", "ugte"][(op - 0x2d) as usize];
            let instr = format!("cmpi{bits}{}{suff}", if bit(b[0], 7) { 'd' } else { 'w' });
            let mut ret = 2usize;
            let mut indx = String::new();
            if bit(b[1], 4) {
                let (sign, nn, cc) = ebc_index(b, 2, 16);
                indx = format!(" ({sign}{nn}, {sign}{cc})");
                ret += 2;
            }
            let immed = if bit(b[0], 7) {
                let v = le32(ret);
                ret += 4;
                v
            } else {
                let v = le16(ret) as u32;
                ret += 2;
                v
            };
            let operands = format!(
                "{}r{op1}{indx}, {immed}",
                if bit(b[1], 3) { "@" } else { "" }
            );
            Some((format!("{instr} {}", ebc_chk(operands)?), ret))
        }
        0x32 => mov_args(16, false),
        0x33 => mov_args(32, false),
        0x37..=0x39 => {
            let (p2, step) = match b[0] >> 6 {
                0 => return None,
                1 => ('w', 2usize),
                2 => ('d', 4usize),
                _ => ('q', 8usize),
            };
            let mut ret = 2usize;
            let mut indx = String::new();
            if bit(b[1], 6) {
                indx = ebc_idx_str(b, 2, 16);
                ret += 2;
            }
            let op1s = format!("{}r{op1}", if bit(b[1], 3) { "@" } else { "" });
            if op == 0x37 {
                let p1 = ['b', 'w', 'd', 'q'][((b[1] >> 4) & 3) as usize];
                let immed = match step {
                    2 => le16(ret) as u64,
                    4 => le32(ret) as u64,
                    _ => le64(ret),
                };
                ret += step;
                let operands = format!("{op1s}{indx}, {immed}");
                Some((format!("movi{p1}{p2} {}", ebc_chk(operands)?), ret))
            } else if op == 0x38 {
                let width = (step * 8) as u32;
                let indx2 = ebc_idx_str(b, ret, width);
                ret += step;
                let operands = format!("{op1s}{indx}, {indx2}");
                Some((format!("movin{p2} {}", ebc_chk(operands)?), ret))
            } else {
                // movrel reads the immediate at bytes+2 even when an
                // index16 precedes it.
                let (immed, hexw) = match step {
                    2 => (le16(2) as u64, 4),
                    4 => (le32(2) as u64, 8),
                    _ => (le64(2), 16),
                };
                ret += step;
                let operands = format!("{op1s}{indx}, 0x{immed:0hexw$x}");
                Some((format!("movrel{p2} {}", ebc_chk(operands)?), ret))
            }
        }
        _ => None,
    })();
    Ok(match result {
        Some((text, size)) => split_insn(base, bytes, size, text),
        None => invalid_insn(base, bytes, 1),
    })
}

// ---- amd29k (plugin.c, default cpu 29000) ----
// (opcode, mnemonic, operand form, cpu: 0 any, 1 29000, 2 29050)
const AMD29K_TABLE: &[(u8, &str, &str, u8)] = &[
    (0x00, "illegal", "none", 0),
    (0x14, "add", "ra_rb_rci", 0),
    (0x15, "add", "ra_rb_rci", 0),
    (0x1c, "addc", "ra_rb_rci", 0),
    (0x1d, "addc", "ra_rb_rci", 0),
    (0x18, "addcs", "ra_rb_rci", 0),
    (0x19, "addcs", "ra_rb_rci", 0),
    (0x1a, "addcu", "ra_rb_rci", 0),
    (0x1b, "addcu", "ra_rb_rci", 0),
    (0x10, "adds", "ra_rb_rci", 0),
    (0x11, "adds", "ra_rb_rci", 0),
    (0x12, "addu", "ra_rb_rci", 0),
    (0x13, "addu", "ra_rb_rci", 0),
    (0x90, "and", "ra_rb_rci", 0),
    (0x91, "and", "ra_rb_rci", 0),
    (0x9c, "andn", "ra_rb_rci", 0),
    (0x9d, "andn", "ra_rb_rci", 0),
    (0x70, "aseq", "ra_rb_rci", 0),
    (0x5c, "asge", "ra_rb_rci", 0),
    (0x5d, "asge", "ra_rb_rci", 0),
    (0x5e, "asgeu", "ra_rb_rci", 0),
    (0x5f, "asgeu", "ra_rb_rci", 0),
    (0x58, "asgt", "ra_rb_rci", 0),
    (0x59, "asgt", "ra_rb_rci", 0),
    (0x5a, "asgtu", "ra_rb_rci", 0),
    (0x5b, "asgtu", "ra_rb_rci", 0),
    (0x54, "asle", "ra_rb_rci", 0),
    (0x55, "asle", "ra_rb_rci", 0),
    (0x56, "asleu", "ra_rb_rci", 0),
    (0x57, "asleu", "ra_rb_rci", 0),
    (0x50, "aslt", "ra_rb_rci", 0),
    (0x51, "aslt", "ra_rb_rci", 0),
    (0x52, "asltu", "ra_rb_rci", 0),
    (0x53, "asltu", "ra_rb_rci", 0),
    (0x72, "asneq", "ra_rb_rci", 0),
    (0x73, "asneq", "ra_rb_rci", 0),
    (0xa8, "call", "ra_i16_sh2", 0),
    (0xa9, "call", "ra_i16_sh2", 0),
    (0xc8, "calli", "calli", 0),
    (0xe6, "class", "rc_ra_imm", 2),
    (0x08, "clz", "clz", 0),
    (0x09, "clz", "clz", 0),
    (0x03, "const", "ra_imm16", 0),
    (0x02, "consth", "ra_imm16", 0),
    (0x05, "consthz", "ra_imm16", 0),
    (0x01, "constn", "ra_imm16", 0),
    (0xe4, "convert", "convert", 2),
    (0x2e, "cpbyte", "ra_rb_rci", 0),
    (0x2f, "cpbyte", "ra_rb_rci", 0),
    (0x60, "cpeq", "ra_rb_rci", 0),
    (0x61, "cpeq", "ra_rb_rci", 0),
    (0x4c, "cpge", "ra_rb_rci", 0),
    (0x4d, "cpge", "ra_rb_rci", 0),
    (0x4e, "cpgeu", "ra_rb_rci", 0),
    (0x4f, "cpgeu", "ra_rb_rci", 0),
    (0x48, "cpgt", "ra_rb_rci", 0),
    (0x49, "cpgt", "ra_rb_rci", 0),
    (0x4a, "cpgtu", "ra_rb_rci", 0),
    (0x4b, "cpgtu", "ra_rb_rci", 0),
    (0x44, "cple", "ra_rb_rci", 0),
    (0x45, "cple", "ra_rb_rci", 0),
    (0x46, "cpleu", "ra_rb_rci", 0),
    (0x47, "cpleu", "ra_rb_rci", 0),
    (0x40, "cplt", "ra_rb_rci", 0),
    (0x41, "cplt", "ra_rb_rci", 0),
    (0x42, "cpltu", "ra_rb_rci", 0),
    (0x43, "cpltu", "ra_rb_rci", 0),
    (0x62, "cpneq", "ra_rb_rci", 0),
    (0x63, "cpneq", "ra_rb_rci", 0),
    (0xe9, "cvdf", "rc_ra", 1),
    (0xe7, "cvdint", "rc_ra", 1),
    (0xe8, "cvfd", "rc_ra", 1),
    (0xe6, "cvfint", "rc_ra", 1),
    (0xe5, "cvintd", "rc_ra", 1),
    (0xe4, "cvintf", "rc_ra", 1),
    (0xf1, "dadd", "ra_rb_rc", 0),
    (0xf7, "ddiv", "ra_rb_rc", 0),
    (0xeb, "deq", "ra_rb_rc", 0),
    (0xef, "dge", "ra_rb_rc", 2),
    (0xed, "dgt", "ra_rb_rc", 0),
    (0x6a, "div", "ra_rb_rci", 0),
    (0x6b, "div", "ra_rb_rci", 0),
    (0x68, "div0", "ra_rb_rci", 0),
    (0x69, "div0", "ra_rb_rci", 0),
    (0xe1, "divide", "ra_rb_rc", 0),
    (0xe3, "dividu", "ra_rb_rc", 2),
    (0x6c, "divl", "ra_rb_rci", 0),
    (0x6d, "divl", "ra_rb_rci", 0),
    (0x6e, "divrem", "ra_rb_rci", 0),
    (0x6f, "divrem", "ra_rb_rci", 0),
    (0xef, "dlt", "ra_rb_rc", 1),
    (0xd9, "dmac", "dmac_fmac", 2),
    (0xdb, "dmsm", "ra_rb_rc", 2),
    (0xf5, "dmul", "ra_rb_rc", 0),
    (0xf3, "dsub", "ra_rb_rc", 0),
    (0xf8, "emulate", "ra_rb_rci", 0),
    (0x0a, "exbyte", "ra_rb_rci", 0),
    (0x0b, "exbyte", "ra_rb_rci", 0),
    (0x7c, "exhw", "ra_rb_rci", 0),
    (0x7d, "exhw", "ra_rb_rci", 0),
    (0x7e, "exhws", "rc_ra", 0),
    (0x7a, "extract", "ra_rb_rci", 0),
    (0x7b, "extract", "ra_rb_rci", 0),
    (0xf0, "fadd", "ra_rb_rc", 0),
    (0xf6, "fdiv", "ra_rb_rc", 0),
    (0xf9, "fdmul", "ra_rb_rc", 2),
    (0xea, "feq", "ra_rb_rc", 0),
    (0xee, "fge", "ra_rb_rc", 2),
    (0xec, "fgt", "ra_rb_rc", 0),
    (0xee, "flt", "ra_rb_rc", 1),
    (0xd8, "fmac", "dmac_fmac", 2),
    (0xda, "fmsm", "ra_rb_rc", 2),
    (0xf4, "fmul", "ra_rb_rc", 0),
    (0xf2, "fsub", "ra_rb_rc", 0),
    (0x89, "halt", "none", 0),
    (0x0c, "inbyte", "ra_rb_rci", 0),
    (0x0d, "inbyte", "ra_rb_rci", 0),
    (0x78, "inhw", "ra_rb_rci", 0),
    (0x79, "inhw", "ra_rb_rci", 0),
    (0x9f, "inv", "none", 0),
    (0x88, "iret", "none", 0),
    (0x8c, "iretinv", "none", 0),
    (0xa0, "jmp", "imm16_sh2", 0),
    (0xa1, "jmp", "imm16_sh2", 0),
    (0xa4, "jmpf", "ra_i16_sh2", 0),
    (0xa5, "jmpf", "ra_i16_sh2", 0),
    (0xb4, "jmpfdec", "ra_i16_sh2", 0),
    (0xb5, "jmpfdec", "ra_i16_sh2", 0),
    (0xc4, "jmpfi", "ra_rb", 0),
    (0xc0, "jmpi", "rb", 0),
    (0xac, "jmpt", "ra_i16_sh2", 0),
    (0xcc, "jmpti", "ra_rb", 0),
    (0xe9, "mfacc", "rc_imm", 2),
    (0xe8, "mtacc", "ra_imm", 2),
    (0xc6, "mfsr", "mfsr", 0),
    (0xb6, "mftlb", "rc_ra", 0),
    (0xce, "mtsr", "mtsr", 0),
    (0x04, "mtsrim", "ra_imm16", 0),
    (0xbe, "mttlb", "ra_rb", 0),
    (0x64, "mul", "ra_rb_rci", 0),
    (0x65, "mul", "ra_rb_rci", 0),
    (0x66, "mull", "ra_rb_rci", 0),
    (0x67, "mull", "ra_rb_rci", 0),
    (0xe2, "multiplu", "ra_rb_rc", 2),
    (0xe0, "multiply", "ra_rb_rc", 0),
    (0xde, "multm", "ra_rb_rc", 2),
    (0xdf, "multmu", "ra_rb_rc", 2),
    (0x74, "mulu", "ra_rb_rci", 0),
    (0x75, "mulu", "ra_rb_rci", 0),
    (0x9a, "nand", "ra_rb_rci", 0),
    (0x9b, "nand", "ra_rb_rci", 0),
    (0x98, "nor", "ra_rb_rci", 0),
    (0x99, "nor", "ra_rb_rci", 0),
    (0x92, "or", "ra_rb_rci", 0),
    (0x93, "or", "ra_rb_rci", 0),
    (0xaa, "orn", "ra_rb_rci", 2),
    (0xab, "orn", "ra_rb_rci", 2),
    (0x9e, "setip", "ra_rb_rc", 0),
    (0x80, "sll", "ra_rb_rci", 0),
    (0x81, "sll", "ra_rb_rci", 0),
    (0xe5, "sqrt", "rc_ra_imm", 2),
    (0x86, "sra", "ra_rb_rci", 0),
    (0x87, "sra", "ra_rb_rci", 0),
    (0x82, "srl", "ra_rb_rci", 0),
    (0x83, "srl", "ra_rb_rci", 0),
    (0x16, "load", "load_store", 0),
    (0x17, "load", "load_store", 0),
    (0x06, "loadl", "load_store", 0),
    (0x07, "loadl", "load_store", 0),
    (0x36, "loadm", "load_store", 0),
    (0x37, "loadm", "load_store", 0),
    (0x26, "loadset", "load_store", 0),
    (0x27, "loadset", "load_store", 0),
    (0x1e, "store", "load_store", 0),
    (0x1f, "store", "load_store", 0),
    (0x0e, "storel", "load_store", 0),
    (0x0f, "storel", "load_store", 0),
    (0x3e, "storem", "load_store", 0),
    (0x3f, "storem", "load_store", 0),
    (0x24, "sub", "ra_rb_rci", 0),
    (0x25, "sub", "ra_rb_rci", 0),
    (0x2c, "subc", "ra_rb_rci", 0),
    (0x2d, "subc", "ra_rb_rci", 0),
    (0x28, "subcs", "ra_rb_rci", 0),
    (0x29, "subcs", "ra_rb_rci", 0),
    (0x2a, "subcu", "ra_rb_rci", 0),
    (0x2b, "subcu", "ra_rb_rci", 0),
    (0x34, "subr", "ra_rb_rci", 0),
    (0x35, "subr", "ra_rb_rci", 0),
    (0x3c, "subrc", "ra_rb_rci", 0),
    (0x3d, "subrc", "ra_rb_rci", 0),
    (0x38, "subrcs", "ra_rb_rci", 0),
    (0x39, "subrcs", "ra_rb_rci", 0),
    (0x3a, "subrcu", "ra_rb_rci", 0),
    (0x3b, "subrcu", "ra_rb_rci", 0),
    (0x30, "subrs", "ra_rb_rci", 0),
    (0x31, "subrs", "ra_rb_rci", 0),
    (0x32, "subru", "ra_rb_rci", 0),
    (0x33, "subru", "ra_rb_rci", 0),
    (0x20, "subs", "ra_rb_rci", 0),
    (0x21, "subs", "ra_rb_rci", 0),
    (0x22, "subu", "ra_rb_rci", 0),
    (0x23, "subu", "ra_rb_rci", 0),
    (0x96, "xnor", "ra_rb_rci", 0),
    (0x97, "xnor", "ra_rb_rci", 0),
    (0x94, "xor", "ra_rb_rci", 0),
    (0x95, "xor", "ra_rb_rci", 0),
];

fn decode_amd29k(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let b = &bytes[..4];
    if b == [0x70, 0x40, 0x01, 0x01] {
        return Ok(split_insn(base, bytes, 4, "nop".to_string()));
    }
    let Some(&(_, mnemonic, form, _)) = AMD29K_TABLE
        .iter()
        .find(|&&(mask, _, _, cpu)| mask == b[0] && cpu != 2)
    else {
        return Ok(invalid_insn(base, bytes, 4));
    };
    // Operand kinds: R register, I immediate, J jump target.
    let (r, i, j) = ('R', 'I', 'J');
    let has = b[0] & 1 != 0;
    let i16sh2 = {
        let mut w = ((b[1] as i32) << 10) + ((b[3] as i32) << 2);
        if w & 0x20000 != 0 {
            w |= 0xfffc_0000u32 as i32;
        }
        w
    };
    let ops: Vec<(char, i32)> = match form {
        "ra_rb_rci" => vec![
            (r, b[1] as i32),
            (r, b[2] as i32),
            (if has { i } else { r }, b[3] as i32),
        ],
        "ra_rb_rc" => vec![(r, b[1] as i32), (r, b[2] as i32), (r, b[3] as i32)],
        "ra_imm16" => vec![(r, b[2] as i32), (i, ((b[1] as i32) << 8) + b[3] as i32)],
        "ra_i16_sh2" => vec![(r, b[2] as i32), (if has { i } else { j }, i16sh2)],
        "imm16_sh2" => vec![(if has { j } else { i }, i16sh2)],
        "load_store" => vec![
            (i, (b[1] >> 7) as i32),
            (i, (b[1] & 0x7f) as i32),
            (r, b[2] as i32),
            (if has { i } else { r }, b[3] as i32),
        ],
        "calli" | "mtsr" => vec![(r, b[2] as i32), (r, b[3] as i32)],
        "rc_ra_imm" => vec![(r, b[1] as i32), (r, b[2] as i32), (i, (b[3] & 3) as i32)],
        "clz" => vec![(r, b[1] as i32), (if has { i } else { r }, b[3] as i32)],
        "convert" => vec![
            (r, b[1] as i32),
            (r, b[2] as i32),
            (i, (b[3] >> 7) as i32),
            (i, ((b[3] & 0x70) >> 4) as i32),
            (i, ((b[3] & 0x0c) >> 2) as i32),
            (i, (b[3] & 3) as i32),
        ],
        "rc_ra" | "mfsr" => vec![(r, b[1] as i32), (r, b[2] as i32)],
        "dmac_fmac" => vec![
            (i, ((b[1] & 0x3c) >> 2) as i32),
            (i, (b[1] & 3) as i32),
            (r, b[1] as i32),
            (r, b[2] as i32),
        ],
        "ra_rb" => vec![(r, b[1] as i32), (r, b[3] as i32)],
        "rb" => vec![(r, b[3] as i32)],
        "rc_imm" => vec![
            (r, b[1] as i32),
            (i, ((b[3] & 0x0c) >> 2) as i32),
            (i, (b[3] & 3) as i32),
        ],
        "ra_imm" => vec![
            (r, b[2] as i32),
            (i, ((b[3] & 0x0c) >> 2) as i32),
            (i, (b[3] & 3) as i32),
        ],
        _ => vec![],
    };
    let kinds: Vec<char> = ops.iter().map(|o| o.0).collect();
    let reg = |v: i32| {
        if v < 128 {
            format!("gr{v}")
        } else {
            format!("lr{}", v - 127)
        }
    };
    let imm = |v: i32| {
        if v >= 0 {
            format!("0x{v:x}")
        } else {
            format!("-0x{:x}", -v)
        }
    };
    let jmp = |v: i32| format!("0x{:x}", base.wrapping_add(v as i64 as u64));
    let v: Vec<i32> = ops.iter().map(|o| o.1).collect();
    let operands = match kinds.as_slice() {
        ['R'] => reg(v[0]),
        ['I'] => imm(v[0]),
        ['J'] => jmp(v[0]),
        ['R', 'R'] => format!("{} {}", reg(v[0]), reg(v[1])),
        ['R', 'I'] => format!("{} {}", reg(v[0]), imm(v[1])),
        ['R', 'J'] => format!("{} {}", reg(v[0]), jmp(v[1])),
        ['R', 'R', 'R'] => format!("{} {} {}", reg(v[0]), reg(v[1]), reg(v[2])),
        ['R', 'R', 'I'] => format!("{} {} {}", reg(v[0]), reg(v[1]), imm(v[2])),
        ['I', 'I', 'R', 'R'] => format!("{} {} {} {}", v[0], v[1], reg(v[2]), reg(v[3])),
        ['R', 'R', 'I', 'I', 'I', 'I'] => format!(
            "{} {} {} {} {} {}",
            reg(v[0]),
            reg(v[1]),
            v[2],
            v[3],
            v[4],
            v[5]
        ),
        _ => String::new(),
    };
    let text = if operands.is_empty() {
        mnemonic.to_string()
    } else {
        format!("{mnemonic} {operands}")
    };
    Ok(split_insn(base, bytes, 4, text))
}

// ---- cr16 (cr16_disas.c) ----
const CR16_REGS: [&str; 17] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "ra",
    "sp", "XX",
];
const CR16_CONDS: [&str; 15] = [
    "eq", "ne", "ge", "cs", "cc", "ls", "hi", "gt", "le", "fs", "lo", "fc", "hs", "lt", "uc",
];

fn cr16_instr4(op: u16) -> Option<&'static str> {
    Some(match op {
        0 => "add",
        1 => "addu",
        3 => "mul",
        4 => "ashu",
        5 => "lsh",
        6 => "xor",
        7 => "cmp",
        8 => "and",
        9 => "addc",
        11 | 27 | 59 => "tbit",
        12 => "mov",
        13 => "subc",
        14 => "or",
        15 => "sub",
        56 => "lpr",
        57 => "spr",
        252 => "loadm",
        253 => "storm",
        _ => return None,
    })
}

type Cr16 = Option<(String, String, usize)>;

fn cr16_fields(c: u16) -> (u16, u16, u16, u16) {
    // (opcode_low, dstreg, srcreg, short_imm)
    ((c >> 9) & 0xf, (c >> 5) & 0xf, (c >> 1) & 0xf, c & 0x1f)
}

fn cr16_i_r(bytes: &[u8], c: u16) -> Cr16 {
    if c == 0x0200 {
        return None;
    }
    let (low, dst, _, short) = cr16_fields(c);
    let tbit = matches!(c >> 9, 27 | 59);
    let instr = if tbit {
        cr16_instr4(c >> 9)?.to_string()
    } else {
        format!(
            "{}{}",
            cr16_instr4(low)?,
            if (c >> 13) & 1 != 0 { 'w' } else { 'b' }
        )
    };
    let reg = CR16_REGS[dst as usize];
    if (c & 0x1f) ^ 0x11 == 0 {
        let (immed, ret) = if c & 1 != 0 {
            if bytes.len() < 4 {
                return None;
            }
            (u16::from_le_bytes([bytes[2], bytes[3]]), 4)
        } else {
            (short, 2)
        };
        let operands = if tbit {
            format!("{reg},$0x{immed:04x}")
        } else {
            format!("$0x{immed:04x}, {reg}")
        };
        Some((instr, operands, ret))
    } else {
        let operands = if tbit {
            format!("{reg},$0x{short:02x}")
        } else {
            format!("$0x{short:02x}, {reg}")
        };
        Some((instr, operands, 2))
    }
}

fn cr16_r_r(c: u16) -> Cr16 {
    if c & 1 == 0 {
        return None;
    }
    let (low, dst, src, _) = cr16_fields(c);
    let instr = if matches!(c >> 9, 27 | 59) {
        cr16_instr4(c >> 9)?.to_string()
    } else {
        format!(
            "{}{}",
            cr16_instr4(low)?,
            if (c >> 13) & 1 != 0 { 'w' } else { 'b' }
        )
    };
    Some((
        instr,
        format!("{}, {}", CR16_REGS[src as usize], CR16_REGS[dst as usize]),
        2,
    ))
}

fn cr16_ld_st(bytes: &[u8], c: u16) -> Cr16 {
    let (_, dst, src, _) = cr16_fields(c);
    let instr = format!(
        "{}{}",
        ["stor", "stor", "load", "stor"][(c >> 14) as usize],
        if (c >> 13) & 1 != 0 { 'w' } else { 'b' }
    );
    let disp16 = |bytes: &[u8]| -> Option<u16> {
        if bytes.len() < 4 {
            None
        } else {
            Some(u16::from_le_bytes([bytes[2], bytes[3]]))
        }
    };
    let opcode159 = (c & 1) | ((c >> 8) & 0xfe);
    match opcode159 & !0x20 {
        0x04 => {
            if c & 0xc0 != 0xc0 {
                // fall through to the next form
            } else {
                let d = disp16(bytes)? as u32;
                let disp32 = d | (((c & 0x0100) as u32) << 9) | (((c & 0x0020) as u32) << 11);
                return Some((instr, format!("$0x{src:02x}, 0x{disp32:08x}"), 4));
            }
        }
        0x05 => {
            let d = disp16(bytes)?;
            let reg = CR16_REGS[(dst & 0x9) as usize];
            let operands = if d != 0 {
                format!("$0x{src:02x}, 0x{d:04x}({reg})")
            } else {
                format!("$0x{src:02x}, 0({reg})")
            };
            return Some((instr, operands, 4));
        }
        0x45 if c & 1 != 0 && (c >> 6) & 3 == 3 => {
            let reg = CR16_REGS[(dst & 0x9) as usize];
            return Some((instr, format!("$0x{src:02x}, 0({reg})"), 2));
        }
        _ => {}
    }
    match (c >> 11) & !0x4 {
        0x12 => {
            if c & 1 != 0 {
                let disp32 = disp16(bytes)? as u32 | (((c >> 9) & 3) as u32) << 16;
                return Some((
                    instr,
                    format!(
                        "0x{disp32:08x}({}), {}",
                        CR16_REGS[src as usize], CR16_REGS[dst as usize]
                    ),
                    4,
                ));
            }
        }
        0x13 => {
            let disp32 = disp16(bytes)? as u32 | (((c >> 9) & 3) as u32) << 16;
            let operands = if src == 0xf {
                format!("0x{disp32:08x}, {}", CR16_REGS[dst as usize])
            } else {
                format!(
                    "0x{disp32:08x}({}, {}), {}",
                    CR16_REGS[src as usize + 1],
                    CR16_REGS[src as usize],
                    CR16_REGS[dst as usize]
                )
            };
            return Some((instr, operands, 4));
        }
        0x1b => {
            let disp32 = disp16(bytes)? as u32 | (((c >> 9) & 3) as u32) << 16;
            let operands = if src == 0xf {
                format!("{}, 0x{disp32:08x}", CR16_REGS[dst as usize])
            } else {
                // print_longregreg_reg(swap=1) with src/dst exchanged
                format!(
                    "{}, 0x{disp32:08x}({}, {})",
                    CR16_REGS[dst as usize],
                    CR16_REGS[src as usize + 1],
                    CR16_REGS[src as usize]
                )
            };
            return Some((instr, operands, 4));
        }
        0x1a => {
            let disp32 = disp16(bytes)? as u32 | (((c >> 9) & 3) as u32) << 16;
            return Some((
                instr,
                format!(
                    "{}, 0x{disp32:08x}({})",
                    CR16_REGS[dst as usize], CR16_REGS[src as usize]
                ),
                4,
            ));
        }
        _ => {}
    }
    let disp = (c & 1) | ((c >> 8) & 0x1e);
    let operands = match c >> 14 {
        3 => format!(
            "{}, 0x{disp:04x}({})",
            CR16_REGS[dst as usize], CR16_REGS[src as usize]
        ),
        2 => format!(
            "0x{disp:04x}({}), {}",
            CR16_REGS[src as usize], CR16_REGS[dst as usize]
        ),
        _ => return None,
    };
    Some((instr, operands, 2))
}

fn cr16_slpr(c: u16) -> Cr16 {
    let (_, dst, src, _) = cr16_fields(c);
    let preg = match dst {
        1 => "psr",
        3 => "intbaseh",
        4 => "intbasel",
        5 => "cfg",
        7 => "dsr",
        9 => "dcr",
        11 => "isp",
        13 => "carl",
        14 => "carh",
        _ => return None,
    };
    let instr = cr16_instr4(c >> 9).unwrap_or("").to_string();
    let operands = match c >> 9 {
        56 => format!("{}, {preg}", CR16_REGS[src as usize]),
        57 => format!("{preg}, {}", CR16_REGS[src as usize]),
        _ => String::new(),
    };
    Some((instr, operands, 2))
}

fn cr16_push_pop(c: u16) -> Cr16 {
    if c & 1 != 0 {
        return None;
    }
    let instr = match c >> 7 {
        0xd8 => "push",
        0xd9 => "pop",
        0xda | 0xdb => "popret",
        _ => "",
    };
    Some((
        instr.to_string(),
        format!(
            "$0x{:x}, {}",
            ((c >> 5) & 3) + 1,
            CR16_REGS[((c >> 1) & 0xf) as usize]
        ),
        2,
    ))
}

fn cr16_jmp(c: u16) -> Cr16 {
    let (_, dst, src, _) = cr16_fields(c);
    match c >> 9 {
        0x2a => {
            let instr = if dst == 0xe {
                "jump".to_string()
            } else {
                format!("j{}", CR16_CONDS.get(dst as usize)?)
            };
            Some((instr, CR16_REGS[src as usize].to_string(), 2))
        }
        0x3a => {
            if c & 1 == 0 {
                return None;
            }
            Some((
                "jal".to_string(),
                format!("{}, {}", CR16_REGS[dst as usize], CR16_REGS[src as usize]),
                2,
            ))
        }
        0x0b => {
            if c & 1 == 0 {
                Some((
                    "jal".to_string(),
                    format!(
                        "({}, {}), ({}, {})",
                        CR16_REGS[dst as usize + 1],
                        CR16_REGS[dst as usize],
                        CR16_REGS[src as usize + 1],
                        CR16_REGS[src as usize]
                    ),
                    2,
                ))
            } else if dst != 0xe {
                Some((
                    format!("j{}", CR16_CONDS.get(dst as usize)?),
                    format!(
                        "({}, {})",
                        CR16_REGS[src as usize + 1],
                        CR16_REGS[src as usize]
                    ),
                    2,
                ))
            } else {
                Some((
                    "jump".to_string(),
                    format!(
                        "({}, {})",
                        CR16_REGS[src as usize + 1],
                        CR16_REGS[src as usize]
                    ),
                    2,
                ))
            }
        }
        _ => None,
    }
}

fn cr16_bcond_br(bytes: &[u8], c: u16) -> Cr16 {
    if c & 1 != 0 {
        return None;
    }
    let (low, dst, _, _) = cr16_fields(c);
    if c >> 14 == 0 && low != 0xa {
        return None;
    }
    if dst == 0xe {
        if (c >> 1) & 7 == 7 {
            if bytes.len() < 4 {
                return None;
            }
            let disp = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
            let disp32 = disp | (((c >> 4) & 1) as u32) << 16;
            Some(("br".to_string(), format!("0x{disp32:08x}"), 4))
        } else if (c >> 13) & 1 != 0 {
            if bytes.len() < 4 {
                return None;
            }
            let disp = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
            let mut disp32 = disp | (((c >> 1) & 7) as u32) << 17 | (((c >> 4) & 1) as u32) << 16;
            if disp32 & 0x80000 != 0 {
                disp32 |= 0xfff0_0000;
            }
            Some(("br".to_string(), format!("0x{disp32:08x}"), 4))
        } else {
            let mut disp = (c & 0x1f) | ((c >> 4) & 0x1e0);
            if disp & 0x0100 != 0 {
                disp |= 0xfe00;
            }
            Some(("br".to_string(), format!("0x{disp:04x}"), 2))
        }
    } else {
        let cond = CR16_CONDS.get(dst as usize)?;
        let (disp32, ret) = if c >> 8 == 0x0a {
            if bytes.len() < 4 {
                return None;
            }
            let disp = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
            let mut d = disp | (((c >> 4) & 1) as u32) << 16;
            if d & 0x80000 != 0 {
                d |= 0xfff0_0000;
            }
            (d, 4)
        } else {
            let mut disp = (c & 0x1f) | ((c >> 4) & 0x1e0);
            if disp & 0x0100 != 0 {
                disp |= 0xfe00;
            }
            (disp as u32, 2)
        };
        Some((format!("b{cond}"), format!("0x{disp32:04x}"), ret))
    }
}

fn cr16_bcond01i(c: u16) -> Cr16 {
    if c & 1 == 0 || c >> 14 != 0 {
        return None;
    }
    let name = ["beq0", "beq1", "bne0", "bne1"][((c >> 6) & 3) as usize];
    let (_, dst, _, _) = cr16_fields(c);
    Some((
        format!("{name}{}", if (c >> 13) & 1 != 0 { 'w' } else { 'b' }),
        format!("{}, 0x{:x}", CR16_REGS[dst as usize], (c >> 1) & 0xf),
        2,
    ))
}

fn cr16_misc(c: u16) -> Cr16 {
    let (instr, operands) = match c {
        0x79fe => ("retx", String::new()),
        0x7dde => ("di", String::new()),
        0x7dfe => ("ei", String::new()),
        0x0200 => ("nop", String::new()),
        0x7ffe => ("wait", String::new()),
        0x7fd6 => ("eiwait", String::new()),
        _ if c >> 5 == 0x3df => ("excp", format!("0x{:x}", (c >> 1) & 0xf)),
        _ => return None,
    };
    Some((instr.to_string(), operands, 2))
}

fn cr16_bal(bytes: &[u8], c: u16) -> Cr16 {
    if bytes.len() < 4 {
        return None;
    }
    let disp16 = u16::from_le_bytes([bytes[2], bytes[3]]);
    let (_, dst, _, _) = cr16_fields(c);
    match c >> 9 {
        0x1a => Some((
            "bal".to_string(),
            format!("{}, 0x{disp16:x}", CR16_REGS[dst as usize]),
            4,
        )),
        0x3b => {
            let disp32 = disp16 as u32 | (((c >> 1) & 0xf) as u32) << 16;
            Some((
                "bal".to_string(),
                format!(
                    "({}, {}), 0x{disp32:08x}",
                    CR16_REGS[dst as usize + 1],
                    CR16_REGS[dst as usize]
                ),
                4,
            ))
        }
        _ => None,
    }
}

fn cr16_loadm_storm(c: u16) -> Cr16 {
    if c & 0x1f != 4 {
        return None;
    }
    Some((
        cr16_instr4(c >> 7)?.to_string(),
        format!("$0x{:x}", ((c >> 5) & 3) + 1),
        2,
    ))
}

fn cr16_movz(c: u16) -> Cr16 {
    if c & 1 != 0 {
        return None;
    }
    let instr = match c >> 9 {
        0x34 => "movxb",
        0x35 => "movzb",
        _ => return None,
    };
    let (_, dst, src, _) = cr16_fields(c);
    Some((
        instr.to_string(),
        format!("{}, {}", CR16_REGS[src as usize], CR16_REGS[dst as usize]),
        2,
    ))
}

fn cr16_movd(bytes: &[u8], c: u16) -> Cr16 {
    if bytes.len() < 4 || c & 1 != 0 {
        return None;
    }
    let imm = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
    let imm32 = imm
        | (((c >> 4) & 1) as u32) << 16
        | (((c >> 9) & 1) as u32) << 20
        | (((c >> 1) & 7) as u32) << 17;
    let dst = ((c >> 5) & 0xf) as usize;
    Some((
        "movd".to_string(),
        format!(
            "$0x{imm32:08x}, ({}, {})",
            CR16_REGS[dst + 1],
            CR16_REGS[dst]
        ),
        4,
    ))
}

fn cr16_muls(c: u16) -> Cr16 {
    let (_, dst, src, _) = cr16_fields(c);
    let pair = format!(
        "{}, ({}, {})",
        CR16_REGS[src as usize],
        CR16_REGS[dst as usize + 1],
        CR16_REGS[dst as usize]
    );
    match c >> 9 {
        0x30 => Some((
            "mulsb".to_string(),
            format!("{}, {}", CR16_REGS[src as usize], CR16_REGS[dst as usize]),
            2,
        )),
        0x31 => Some(("mulsw".to_string(), pair, 2)),
        0x3f => {
            if c & 0x000c != 0 {
                return None;
            }
            Some(("muluw".to_string(), pair, 2))
        }
        _ => Some((String::new(), String::new(), 2)),
    }
}

fn cr16_scond(c: u16) -> Cr16 {
    if c & 1 != 0 {
        return None;
    }
    let (_, dst, src, _) = cr16_fields(c);
    Some((
        format!("s{}", CR16_CONDS.get(dst as usize)?),
        CR16_REGS[src as usize].to_string(),
        2,
    ))
}

fn cr16_biti(bytes: &[u8], c: u16) -> Cr16 {
    if ((c >> 6) & 3) == 3 {
        return None;
    }
    let (_, reg, position, _) = cr16_fields(c);
    if reg & 6 == 0 {
        return None;
    }
    let instr = format!(
        "{}{}",
        ["cbit", "sbit", "tbit"][((c >> 6) & 3) as usize],
        if (c >> 13) & 1 != 0 { 'w' } else { 'b' }
    );
    match ((c >> 13) & 2) | (c & 1) {
        0 => {
            if bytes.len() < 4 {
                return None;
            }
            let disp16 = u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
            let abs18 = disp16 | (((reg & 1) as u32) << 16) | (((reg >> 3) as u32) << 17);
            Some((instr, format!("$0x{position:02x}, 0x{abs18:08x}"), 4))
        }
        1 => {
            if bytes.len() < 4 {
                return None;
            }
            let disp16 = u16::from_le_bytes([bytes[2], bytes[3]]);
            Some((
                instr,
                format!(
                    "$0x{position:02x}, 0x{disp16:04x}({})",
                    CR16_REGS[(reg & 0x9) as usize]
                ),
                4,
            ))
        }
        3 => Some((
            instr,
            format!("$0x{position:02x}, 0({})", CR16_REGS[(reg & 0x9) as usize]),
            2,
        )),
        _ => None,
    }
}

fn decode_cr16(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let c = u16::from_le_bytes([bytes[0], bytes[1]]);
    let (low, _, _, _) = cr16_fields(c);
    let mut ret: Cr16 = None;
    match low {
        12 | 0 | 1 | 9 | 3 | 15 | 13 | 7 | 8 | 14 | 6 | 4 | 5 => {
            ret = match c >> 14 {
                0 => cr16_i_r(bytes, c),
                1 => cr16_r_r(c),
                _ => None,
            };
            if ret.is_none() && low == 7 {
                ret = cr16_scond(c);
            }
        }
        10 => ret = cr16_bcond01i(c),
        2 => ret = cr16_biti(bytes, c),
        _ => {}
    }
    if ret.is_none() && matches!(c >> 13, 0 | 2) {
        ret = cr16_bcond_br(bytes, c);
    }
    if ret.is_none() {
        ret = match c >> 9 {
            56 | 57 => cr16_slpr(c),
            59 => cr16_r_r(c).or_else(|| cr16_bal(bytes, c)),
            27 => cr16_i_r(bytes, c),
            26 => cr16_bal(bytes, c),
            42 | 58 | 11 => cr16_jmp(c).or_else(|| cr16_bcond_br(bytes, c)),
            52 | 53 => cr16_movz(c),
            48 | 49 | 63 => cr16_muls(c),
            _ => None,
        };
    }
    if ret.is_none() {
        ret = match c >> 7 {
            0xd8..=0xdb => cr16_push_pop(c),
            0xfc | 0xfd => cr16_loadm_storm(c),
            _ => None,
        };
    }
    if ret.is_none() && c >> 10 == 0x19 {
        ret = cr16_movd(bytes, c);
    }
    if ret.is_none() {
        ret = cr16_misc(c);
    }
    if ret.is_none() {
        ret = cr16_ld_st(bytes, c);
    }
    Ok(match ret {
        Some((instr, operands, size)) => {
            let text = if operands.is_empty() {
                instr
            } else {
                format!("{instr} {operands}")
            };
            split_insn(base, bytes, size, text)
        }
        None => invalid_insn(base, bytes, 1),
    })
}

// ---- ptx (sass.inc.c, default cpu sm_86) ----
const PTX_OPS: [Option<(&str, &str, u8)>; 113] = [
    Some(("nop", "NOP", 0)),
    Some(("iadd3", "ADD", 0)),
    Some(("isub", "SUB", 0)),
    Some(("lop3", "AND", 0)),
    Some(("lop2", "AND", 0)),
    Some(("and", "AND", 0)),
    Some(("or", "OR", 0)),
    Some(("xor", "XOR", 0)),
    Some(("imul32", "MUL", 0)),
    Some(("isad", "MUL", 0)),
    Some(("shr", "SHR", 0)),
    Some(("shl", "SHL", 0)),
    Some(("bfe", "MOV", 0)),
    Some(("bfi", "MOV", 0)),
    Some(("brev", "MOV", 0)),
    Some(("lopc", "MOV", 0)),
    Some(("fadd", "ADD", 0)),
    Some(("fmul", "MUL", 0)),
    Some(("ffma", "MUL", 0)),
    Some(("fsel", "CMOV", 0)),
    Some(("fmov", "MOV", 0)),
    Some(("mufu", "MOV", 0)),
    Some(("sel", "CMOV", 0)),
    Some(("setp", "CMP", 0)),
    Some(("set", "CMP", 0)),
    Some(("psetp", "CMP", 0)),
    Some(("cset", "CMP", 0)),
    Some(("csetp", "CMP", 0)),
    Some(("popc", "MOV", 0)),
    Some(("bfind", "MOV", 0)),
    None,
    Some(("prmt", "MOV", 0)),
    Some(("ld", "LOAD", 0)),
    Some(("st", "STORE", 0)),
    Some(("ldg", "LOAD", 0)),
    Some(("stg", "STORE", 0)),
    Some(("lds", "LOAD", 0)),
    Some(("sts", "STORE", 0)),
    Some(("ldl", "LOAD", 0)),
    Some(("stl", "STORE", 0)),
    Some(("ldc", "LOAD", 0)),
    Some(("tex", "LOAD", 0)),
    Some(("tld", "LOAD", 0)),
    Some(("ldsm", "LOAD", 0)),
    Some(("red", "STORE", 0)),
    Some(("atom", "STORE", 0)),
    Some(("atoms", "STORE", 0)),
    Some(("cas", "STORE", 0)),
    Some(("bra", "JMP", 0)),
    Some(("jmp", "JMP", 0)),
    Some(("break", "TRAP", 0)),
    Some(("exit", "TRAP", 0)),
    Some(("call", "CALL", 0)),
    Some(("ret", "RET", 0)),
    Some(("ssy", "JMP", 0)),
    Some(("bssy", "JMP", 0)),
    Some(("sync", "SYNC", 0)),
    Some(("bsync", "SYNC", 0)),
    Some(("bar", "SYNC", 0)),
    None,
    None,
    None,
    None,
    None,
    Some(("shfl", "MOV", 0)),
    Some(("vote", "CMP", 0)),
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("s2r", "MOV", 0)),
    Some(("lea", "LEA", 0)),
    Some(("isberd", "MOV", 0)),
    Some(("delouter", "MOV", 0)),
    None,
    None,
    None,
    None,
    Some(("max", "MOV", 0)),
    Some(("min", "MOV", 0)),
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("wgmma", "MUL", 13)),
    Some(("bmma", "MUL", 13)),
    Some(("depbar", "SYNC", 13)),
    Some(("cp", "MOV", 13)),
    Some(("bulk", "MOV", 13)),
    Some(("isberd", "MOV", 13)),
    None,
    None,
    Some(("ldtcls", "LOAD", 13)),
    Some(("sttcsl", "STORE", 13)),
    None,
    None,
    None,
    None,
    None,
    None,
    Some(("clause", "MOV", 15)),
    Some(("griddepbar", "SYNC", 15)),
    Some(("dsm", "MOV", 15)),
    Some(("dsmr", "MOV", 15)),
    Some(("done", "TRAP", 15)),
    Some(("cpy", "MOV", 15)),
    Some(("tld4", "LOAD", 15)),
    None,
    Some(("mma", "MUL", 15)),
];
// ---- lua (lua_bc.h, default cpu 5.3) ----
// arg kinds: 0=LUA_OP_MOVE, 1=LUA_OP_LOADI, 2=LUA_OP_LOADF, 3=LUA_OP_LOADK, 4=LUA_OP_LOADKX, 5=LUA_OP_LOADFALSE, 6=LUA_OP_LFALSESKIP, 7=LUA_OP_LOADTRUE, 8=LUA_OP_LOADNIL, 9=LUA_OP_GETUPVAL, 10=LUA_OP_SETUPVAL, 11=LUA_OP_GETTABUP, 12=LUA_OP_GETTABLE, 13=LUA_OP_GETI, 14=LUA_OP_GETFIELD, 15=LUA_OP_SETTABUP, 16=LUA_OP_SETTABLE, 17=LUA_OP_SETI, 18=LUA_OP_SETFIELD, 19=LUA_OP_NEWTABLE, 20=LUA_OP_SELF, 21=LUA_OP_ADDI, 22=LUA_OP_ADDK, 23=LUA_OP_SUBK, 24=LUA_OP_MULK, 25=LUA_OP_MODK, 26=LUA_OP_POWK, 27=LUA_OP_DIVK, 28=LUA_OP_IDIVK, 29=LUA_OP_BANDK, 30=LUA_OP_BORK, 31=LUA_OP_BXORK, 32=LUA_OP_SHRI, 33=LUA_OP_SHLI, 34=LUA_OP_ADD, 35=LUA_OP_SUB, 36=LUA_OP_MUL, 37=LUA_OP_MOD, 38=LUA_OP_POW, 39=LUA_OP_DIV, 40=LUA_OP_IDIV, 41=LUA_OP_BAND, 42=LUA_OP_BOR, 43=LUA_OP_BXOR, 44=LUA_OP_SHL, 45=LUA_OP_SHR, 46=LUA_OP_MMBIN, 47=LUA_OP_MMBINI, 48=LUA_OP_MMBINK, 49=LUA_OP_UNM, 50=LUA_OP_BNOT, 51=LUA_OP_NOT, 52=LUA_OP_LEN, 53=LUA_OP_CONCAT, 54=LUA_OP_CLOSE, 55=LUA_OP_TBC, 56=LUA_OP_JMP, 57=LUA_OP_EQ, 58=LUA_OP_LT, 59=LUA_OP_LE, 60=LUA_OP_EQK, 61=LUA_OP_EQI, 62=LUA_OP_LTI, 63=LUA_OP_LEI, 64=LUA_OP_GTI, 65=LUA_OP_GEI, 66=LUA_OP_TEST, 67=LUA_OP_TESTSET, 68=LUA_OP_CALL, 69=LUA_OP_TAILCALL, 70=LUA_OP_RETURN, 71=LUA_OP_RETURN0, 72=LUA_OP_RETURN1, 73=LUA_OP_FORLOOP, 74=LUA_OP_FORPREP, 75=LUA_OP_TFORPREP, 76=LUA_OP_TFORCALL, 77=LUA_OP_TFORLOOP, 78=LUA_OP_SETLIST, 79=LUA_OP_CLOSURE, 80=LUA_OP_VARARG, 81=LUA_OP_VARARGPREP, 82=LUA_OP_EXTRAARG, 83=LUA_OP_GETVARG, 84=LUA_OP_ERRNNIL, 85=LUA_OP_LOADBOOL, 86=LUA_OP_COUNT, 87=} LuaBCOpcode;, 88=typedef enum {, 89=LUA_ARG_NONE, 90=LUA_ARG_A, 91=LUA_ARG_B, 92=LUA_ARG_C, 93=LUA_ARG_K, 94=LUA_ARG_BX, 95=LUA_ARG_SBX, 96=LUA_ARG_AX, 97=LUA_ARG_SJ, 98=LUA_ARG_SB, 99=LUA_ARG_SC, 100=LUA_ARG_KB, 101=LUA_ARG_KC, 102=LUA_ARG_RKC, 103=LUA_ARG_KBX, 104=LUA_ARG_KAX, 105=LUA_ARG_PBX, 106=LUA_ARG_RB, 107=LUA_ARG_RC, 108=LUA_ARG_VB, 109=LUA_ARG_VC, 110=LUA_ARG_RKB, 111=LUA_ARG_EXTRAX, 112=LUA_ARG_COUNT
const LUA_OP53: [u8; 47] = [
    0, 3, 4, 85, 8, 9, 11, 12, 15, 10, 16, 19, 20, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
    49, 50, 51, 52, 53, 56, 57, 58, 59, 66, 67, 68, 69, 70, 73, 74, 76, 77, 78, 79, 80, 82,
];
const LUA_OPS: [(&str, &[u8]); 86] = [
    ("move", &[90, 91]),
    ("loadi", &[90, 95]),
    ("loadf", &[90, 95]),
    ("loadk", &[90, 103]),
    ("loadkx", &[90, 104]),
    ("loadfalse", &[90]),
    ("lfalseskip", &[90]),
    ("loadtrue", &[90]),
    ("loadnil", &[90, 91]),
    ("getupval", &[90, 91]),
    ("setupval", &[90, 91]),
    ("gettabup", &[90, 91, 102]),
    ("gettable", &[90, 91, 102]),
    ("geti", &[90, 91, 92]),
    ("getfield", &[90, 91, 101]),
    ("settabup", &[90, 110, 102]),
    ("settable", &[90, 110, 102]),
    ("seti", &[90, 91, 102]),
    ("setfield", &[90, 100, 102]),
    ("newtable", &[90, 91, 92]),
    ("self", &[90, 91, 102]),
    ("addi", &[90, 106, 99]),
    ("addk", &[90, 106, 101]),
    ("subk", &[90, 106, 101]),
    ("mulk", &[90, 106, 101]),
    ("modk", &[90, 106, 101]),
    ("powk", &[90, 106, 101]),
    ("divk", &[90, 106, 101]),
    ("idivk", &[90, 106, 101]),
    ("bandk", &[90, 106, 101]),
    ("bork", &[90, 106, 101]),
    ("bxork", &[90, 106, 101]),
    ("shri", &[90, 106, 99]),
    ("shli", &[90, 91, 99]),
    ("add", &[90, 110, 102]),
    ("sub", &[90, 110, 102]),
    ("mul", &[90, 110, 102]),
    ("mod", &[90, 110, 102]),
    ("pow", &[90, 110, 102]),
    ("div", &[90, 110, 102]),
    ("idiv", &[90, 110, 102]),
    ("band", &[90, 110, 102]),
    ("bor", &[90, 110, 102]),
    ("bxor", &[90, 110, 102]),
    ("shl", &[90, 110, 102]),
    ("shr", &[90, 110, 102]),
    ("mmbin", &[90, 91, 92]),
    ("mmbini", &[90, 98, 92, 93]),
    ("mmbink", &[90, 100, 92, 93]),
    ("unm", &[90, 91]),
    ("bnot", &[90, 91]),
    ("not", &[90, 91]),
    ("len", &[90, 91]),
    ("concat", &[90, 91, 92]),
    ("close", &[90]),
    ("tbc", &[90]),
    ("jmp", &[90, 95]),
    ("eq", &[90, 110, 102]),
    ("lt", &[90, 110, 102]),
    ("le", &[90, 110, 102]),
    ("eqk", &[90, 100, 93]),
    ("eqi", &[90, 98, 92, 93]),
    ("lti", &[90, 98, 92, 93]),
    ("lei", &[90, 98, 92, 93]),
    ("gti", &[90, 98, 92, 93]),
    ("gei", &[90, 98, 92, 93]),
    ("test", &[90, 92]),
    ("testset", &[90, 91, 92]),
    ("call", &[90, 91, 92]),
    ("tailcall", &[90, 91, 92]),
    ("return", &[90, 91]),
    ("return0", &[]),
    ("return1", &[90]),
    ("forloop", &[90, 95]),
    ("forprep", &[90, 95]),
    ("tforprep", &[90, 94]),
    ("tforcall", &[90, 92]),
    ("tforloop", &[90, 95]),
    ("setlist", &[90, 91, 92, 111]),
    ("closure", &[90, 105]),
    ("vararg", &[90, 91]),
    ("varargprep", &[90]),
    ("extraarg", &[104]),
    ("getvarg", &[90, 91, 107]),
    ("errnnil", &[90, 94]),
    ("loadbool", &[90, 91, 92]),
];
// (shift, bits, bias, wrap) per arg kind, 5.3 fields over defaults
const LUA_FIELDS: [(u32, u32, i32, Option<&str>); 113] = [
    (0, 0, 0, None),
    (7, 8, 0, None),
    (16, 8, 0, None),
    (24, 8, 0, None),
    (15, 1, 0, None),
    (15, 17, 0, None),
    (15, 17, 65535, None),
    (7, 25, 0, None),
    (7, 25, 16777215, None),
    (16, 8, 127, None),
    (24, 8, 127, None),
    (16, 8, 0, Some("K(")),
    (24, 8, 0, Some("K(")),
    (24, 8, 0, Some("K(")),
    (15, 17, 0, Some("Kst(")),
    (7, 25, 0, Some("Kst(")),
    (15, 17, 0, Some("KPROTO(")),
    (16, 8, 0, None),
    (24, 8, 0, None),
    (16, 6, 0, None),
    (22, 10, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (6, 8, 0, None),
    (23, 9, 0, None),
    (14, 9, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (14, 18, 131071, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (14, 9, 0, Some("K(")),
    (14, 18, 0, Some("Kst(")),
    (6, 26, 0, Some("Kst(")),
    (14, 18, 0, Some("KPROTO(")),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (0, 0, 0, None),
    (23, 9, 0, Some("K(")),
    (6, 26, 0, None),
    (0, 0, 0, None),
];
const LUA_OP_LOADKX: u8 = 4;
const LUA_OP_SETLIST: u8 = 78;
const LUA_OP_EXTRAARG: u8 = 82;
const LUA_ARG_C: u8 = 92;
const LUA_ARG_KAX: u8 = 104;
const LUA_ARG_EXTRAX: u8 = 111;
const LUA_ARG_RKB: u8 = 110;
const LUA_ARG_RKC: u8 = 102;
const S1C88_OP: [(&str, u16, u8); 256] = [
    ("add a, a", 0, 0),
    ("add a, b", 0, 0),
    ("add a, 0x%02x", 1, 0),
    ("add a, [hl]", 0, 0),
    ("add a, [br+0x%02x]", 1, 0),
    ("add a, [0x%04x]", 3, 0),
    ("add a, [ix]", 0, 0),
    ("add a, [iy]", 0, 0),
    ("adc a, a", 0, 0),
    ("adc a, b", 0, 0),
    ("adc a, 0x%02x", 1, 0),
    ("adc a, [hl]", 0, 0),
    ("adc a, [br+0x%02x]", 1, 0),
    ("adc a, [0x%04x]", 3, 0),
    ("adc a, [ix]", 0, 0),
    ("adc a, [iy]", 0, 0),
    ("sub a, a", 0, 0),
    ("sub a, b", 0, 0),
    ("sub a, 0x%02x", 1, 0),
    ("sub a, [hl]", 0, 0),
    ("sub a, [br+0x%02x]", 1, 0),
    ("sub a, [0x%04x]", 3, 0),
    ("sub a, [ix]", 0, 0),
    ("sub a, [iy]", 0, 0),
    ("sbc a, a", 0, 0),
    ("sbc a, b", 0, 0),
    ("sbc a, 0x%02x", 1, 0),
    ("sbc a, [hl]", 0, 0),
    ("sbc a, [br+0x%02x]", 1, 0),
    ("sbc a, [0x%04x]", 3, 0),
    ("sbc a, [ix]", 0, 0),
    ("sbc a, [iy]", 0, 0),
    ("and a, a", 0, 0),
    ("and a, b", 0, 0),
    ("and a, 0x%02x", 1, 0),
    ("and a, [hl]", 0, 0),
    ("and a, [br+0x%02x]", 1, 0),
    ("and a, [0x%04x]", 3, 0),
    ("and a, [ix]", 0, 0),
    ("and a, [iy]", 0, 0),
    ("or a, a", 0, 0),
    ("or a, b", 0, 0),
    ("or a, 0x%02x", 1, 0),
    ("or a, [hl]", 0, 0),
    ("or a, [br+0x%02x]", 1, 0),
    ("or a, [0x%04x]", 3, 0),
    ("or a, [ix]", 0, 0),
    ("or a, [iy]", 0, 0),
    ("cp a, a", 0, 0),
    ("cp a, b", 0, 0),
    ("cp a, 0x%02x", 1, 0),
    ("cp a, [hl]", 0, 0),
    ("cp a, [br+0x%02x]", 1, 0),
    ("cp a, [0x%04x]", 3, 0),
    ("cp a, [ix]", 0, 0),
    ("cp a, [iy]", 0, 0),
    ("xor a, a", 0, 0),
    ("xor a, b", 0, 0),
    ("xor a, 0x%02x", 1, 0),
    ("xor a, [hl]", 0, 0),
    ("xor a, [br+0x%02x]", 1, 0),
    ("xor a, [0x%04x]", 3, 0),
    ("xor a, [ix]", 0, 0),
    ("xor a, [iy]", 0, 0),
    ("ld a, a", 0, 0),
    ("ld a, b", 0, 0),
    ("ld a, l", 0, 0),
    ("ld a, h", 0, 0),
    ("ld a, [br+0x%02x]", 1, 0),
    ("ld a, [hl]", 0, 0),
    ("ld a, [ix]", 0, 0),
    ("ld a, [iy]", 0, 0),
    ("ld b, a", 0, 0),
    ("ld b, b", 0, 0),
    ("ld b, l", 0, 0),
    ("ld b, h", 0, 0),
    ("ld b, [br+0x%02x]", 1, 0),
    ("ld b, [hl]", 0, 0),
    ("ld b, [ix]", 0, 0),
    ("ld b, [iy]", 0, 0),
    ("ld l, a", 0, 0),
    ("ld l, b", 0, 0),
    ("ld l, l", 0, 0),
    ("ld l, h", 0, 0),
    ("ld l, [br+0x%02x]", 1, 0),
    ("ld l, [hl]", 0, 0),
    ("ld l, [ix]", 0, 0),
    ("ld l, [iy]", 0, 0),
    ("ld h, a", 0, 0),
    ("ld h, b", 0, 0),
    ("ld h, l", 0, 0),
    ("ld h, h", 0, 0),
    ("ld h, [br+0x%02x]", 1, 0),
    ("ld h, [hl]", 0, 0),
    ("ld h, [ix]", 0, 0),
    ("ld h, [iy]", 0, 0),
    ("ld [ix], a", 0, 0),
    ("ld [ix], b", 0, 0),
    ("ld [ix], l", 0, 0),
    ("ld [ix], h", 0, 0),
    ("ld [ix], [br+0x%02x]", 1, 0),
    ("ld [ix], [hl]", 0, 0),
    ("ld [ix], [ix]", 0, 0),
    ("ld [ix], [iy]", 0, 0),
    ("ld [hl], a", 0, 0),
    ("ld [hl], b", 0, 0),
    ("ld [hl], l", 0, 0),
    ("ld [hl], h", 0, 0),
    ("ld [hl], [br+0x%02x]", 1, 0),
    ("ld [hl], [hl]", 0, 0),
    ("ld [hl], [ix]", 0, 0),
    ("ld [hl], [iy]", 0, 0),
    ("ld [iy], a", 0, 0),
    ("ld [iy], b", 0, 0),
    ("ld [iy], l", 0, 0),
    ("ld [iy], h", 0, 0),
    ("ld [iy], [br+0x%02x]", 1, 0),
    ("ld [iy], [hl]", 0, 0),
    ("ld [iy], [ix]", 0, 0),
    ("ld [iy], [iy]", 0, 0),
    ("ld [br+0x%02x], a", 1, 0),
    ("ld [br+0x%02x], b", 1, 0),
    ("ld [br+0x%02x], l", 1, 0),
    ("ld [br+0x%02x], h", 1, 0),
    ("invalid", 0, 1),
    ("ld [br+0x%02x], [hl]", 1, 0),
    ("ld [br+0x%02x], [ix]", 1, 0),
    ("ld [br+0x%02x], [iy]", 1, 0),
    ("inc a", 0, 0),
    ("inc b", 0, 0),
    ("inc l", 0, 0),
    ("inc h", 0, 0),
    ("inc br", 0, 0),
    ("inc [br+0x%02x]", 1, 0),
    ("inc [hl]", 0, 0),
    ("inc sp", 0, 0),
    ("dec a", 0, 0),
    ("dec b", 0, 0),
    ("dec l", 0, 0),
    ("dec h", 0, 0),
    ("dec br", 0, 0),
    ("dec [br+0x%02x]", 1, 0),
    ("dec [hl]", 0, 0),
    ("dec sp", 0, 0),
    ("inc ba", 0, 0),
    ("inc hl", 0, 0),
    ("inc ix", 0, 0),
    ("inc iy", 0, 0),
    ("bit a, b", 0, 0),
    ("bit [hl], 0x%02x", 1, 0),
    ("bit a, 0x%02x", 1, 0),
    ("bit b, 0x%02x", 1, 0),
    ("dec ba", 0, 0),
    ("dec hl", 0, 0),
    ("dec ix", 0, 0),
    ("dec iy", 0, 0),
    ("and sc, 0x%02x", 1, 0),
    ("or sc, 0x%02x", 1, 0),
    ("xor sc, 0x%02x", 1, 0),
    ("ld sc, 0x%02x", 1, 0),
    ("push ba", 0, 0),
    ("push hl", 0, 0),
    ("push ix", 0, 0),
    ("push iy", 0, 0),
    ("push br", 0, 0),
    ("push ep", 0, 0),
    ("push xp, yp", 0, 0),
    ("push sc", 0, 0),
    ("pop ba", 0, 0),
    ("pop hl", 0, 0),
    ("pop ix", 0, 0),
    ("pop iy", 0, 0),
    ("pop br", 0, 0),
    ("pop ep", 0, 0),
    ("pop xp, yp", 0, 0),
    ("pop sc", 0, 0),
    ("ld a, 0x%02x", 1, 0),
    ("ld b, 0x%02x", 1, 0),
    ("ld l, 0x%02x", 1, 0),
    ("ld h, 0x%02x", 1, 0),
    ("ld br, 0x%02x", 1, 0),
    ("ld [hl], 0x%02x", 1, 0),
    ("ld [ix], 0x%02x", 1, 0),
    ("ld [iy], 0x%02x", 1, 0),
    ("ld ba, [0x%04x]", 3, 0),
    ("ld hl, [0x%04x]", 3, 0),
    ("ld ix, [0x%04x]", 3, 0),
    ("ld iy, [0x%04x]", 3, 0),
    ("ld [0x%04x], ba", 3, 0),
    ("ld [0x%04x], hl", 3, 0),
    ("ld [0x%04x], ix", 3, 0),
    ("ld [0x%04x], iy", 3, 0),
    ("add ba, 0x%04x", 3, 0),
    ("add hl, 0x%04x", 3, 0),
    ("add ix, 0x%04x", 3, 0),
    ("add iy, 0x%04x", 3, 0),
    ("ld ba, 0x%04x", 3, 0),
    ("ld hl, 0x%04x", 3, 0),
    ("ld ix, 0x%04x", 3, 0),
    ("ld iy, 0x%04x", 3, 0),
    ("ex ba, hl", 0, 0),
    ("ex ba, ix", 0, 0),
    ("ex ba, iy", 0, 0),
    ("ex ba, sp", 0, 0),
    ("ex a, b", 0, 0),
    ("ex a, [hl]", 0, 0),
    ("", 0, 0),
    ("", 0, 0),
    ("sub ba, 0x%04x", 3, 0),
    ("sub hl, 0x%04x", 3, 0),
    ("sub ix, 0x%04x", 3, 0),
    ("sub iy, 0x%04x", 3, 0),
    ("cp ba, 0x%04x", 3, 0),
    ("cp hl, 0x%04x", 3, 0),
    ("cp ix, 0x%04x", 3, 0),
    ("cp iy, 0x%04x", 3, 0),
    ("and [br+0x%02x], 0x%02x", 5, 0),
    ("or [br+0x%02x], 0x%02x", 5, 0),
    ("xor [br+0x%02x], 0x%02x", 5, 0),
    ("cp [br+0x%02x], 0x%02x", 5, 0),
    ("bit [br+0x%02x], 0x%02x", 5, 0),
    ("ld [br+0x%02x], 0x%02x", 5, 0),
    ("pack", 0, 0),
    ("upck", 0, 0),
    ("cars c, 0x%06x", 122, 0),
    ("cars nc, 0x%06x", 122, 0),
    ("cars z, 0x%06x", 122, 0),
    ("cars nz, 0x%06x", 122, 0),
    ("jrs c, 0x%06x", 90, 0),
    ("jrs nc, 0x%06x", 90, 0),
    ("jrs z, 0x%06x", 90, 0),
    ("jrs nz, 0x%06x", 90, 0),
    ("carl c, 0x%06x", 124, 0),
    ("carl nc, 0x%06x", 124, 0),
    ("carl z, 0x%06x", 124, 0),
    ("carl nz, 0x%06x", 124, 0),
    ("jrl c, 0x%06x", 92, 0),
    ("jrl nc, 0x%06x", 92, 0),
    ("jrl z, 0x%06x", 92, 0),
    ("jrl nz, 0x%06x", 92, 0),
    ("cars 0x%06x", 58, 0),
    ("jrs 0x%06x", 26, 0),
    ("carl 0x%06x", 60, 0),
    ("jrl 0x%06x", 28, 0),
    ("jp hl", 16, 0),
    ("djr nz, 0x%06x", 90, 0),
    ("swap a", 0, 0),
    ("swap [hl]", 0, 0),
    ("ret", 128, 0),
    ("rete", 128, 0),
    ("rets", 128, 0),
    ("call [0x%04x]", 51, 0),
    ("int [0x%02x]", 49, 0),
    ("jp [0x%02x]", 17, 0),
    ("invalid", 0, 1),
    ("nop", 0, 0),
];
const S1C88_OP_CE: [(&str, u16, u8); 256] = [
    ("add a, [ix%s0x%02x]", 2, 0),
    ("add a, [iy%s0x%02x]", 2, 0),
    ("add a, [ix+l]", 0, 0),
    ("add a, [iy+l]", 0, 0),
    ("add [hl], a", 0, 0),
    ("add [hl], 0x%02x", 1, 0),
    ("add [hl], [ix]", 0, 0),
    ("add [hl], [iy]", 0, 0),
    ("adc a, [ix%s0x%02x]", 2, 0),
    ("adc a, [iy%s0x%02x]", 2, 0),
    ("adc a, [ix+l]", 0, 0),
    ("adc a, [iy+l]", 0, 0),
    ("adc [hl], a", 0, 0),
    ("adc [hl], 0x%02x", 1, 0),
    ("adc [hl], [ix]", 0, 0),
    ("adc [hl], [iy]", 0, 0),
    ("sub a, [ix%s0x%02x]", 2, 0),
    ("sub a, [iy%s0x%02x]", 2, 0),
    ("sub a, [ix+l]", 0, 0),
    ("sub a, [iy+l]", 0, 0),
    ("sub [hl], a", 0, 0),
    ("sub [hl], 0x%02x", 1, 0),
    ("sub [hl], [ix]", 0, 0),
    ("sub [hl], [iy]", 0, 0),
    ("sbc a, [ix%s0x%02x]", 2, 0),
    ("sbc a, [iy%s0x%02x]", 2, 0),
    ("sbc a, [ix+l]", 0, 0),
    ("sbc a, [iy+l]", 0, 0),
    ("sbc [hl], a", 0, 0),
    ("sbc [hl], 0x%02x", 1, 0),
    ("sbc [hl], [ix]", 0, 0),
    ("sbc [hl], [iy]", 0, 0),
    ("and a, [ix%s0x%02x]", 2, 0),
    ("and a, [iy%s0x%02x]", 2, 0),
    ("and a, [ix+l]", 0, 0),
    ("and a, [iy+l]", 0, 0),
    ("and [hl], a", 0, 0),
    ("and [hl], 0x%02x", 1, 0),
    ("and [hl], [ix]", 0, 0),
    ("and [hl], [iy]", 0, 0),
    ("or a, [ix%s0x%02x]", 2, 0),
    ("or a, [iy%s0x%02x]", 2, 0),
    ("or a, [ix+l]", 0, 0),
    ("or a, [iy+l]", 0, 0),
    ("or [hl], a", 0, 0),
    ("or [hl], 0x%02x", 1, 0),
    ("or [hl], [ix]", 0, 0),
    ("or [hl], [iy]", 0, 0),
    ("cp a, [ix%s0x%02x]", 2, 0),
    ("cp a, [iy%s0x%02x]", 2, 0),
    ("cp a, [ix+l]", 0, 0),
    ("cp a, [iy+l]", 0, 0),
    ("cp [hl], a", 0, 0),
    ("cp [hl], 0x%02x", 1, 0),
    ("cp [hl], [ix]", 0, 0),
    ("cp [hl], [iy]", 0, 0),
    ("xor a, [ix%s0x%02x]", 2, 0),
    ("xor a, [iy%s0x%02x]", 2, 0),
    ("xor a, [ix+l]", 0, 0),
    ("xor a, [iy+l]", 0, 0),
    ("xor [hl], a", 0, 0),
    ("xor [hl], 0x%02x", 1, 0),
    ("xor [hl], [ix]", 0, 0),
    ("xor [hl], [iy]", 0, 0),
    ("ld a, [ix%s0x%02x]", 2, 0),
    ("ld a, [iy%s0x%02x]", 2, 0),
    ("ld a, [ix+l]", 0, 0),
    ("ld a, [iy+l]", 0, 0),
    ("ld [ix%s0x%02x], a", 2, 0),
    ("ld [iy%s0x%02x], a", 2, 0),
    ("ld [ix+l], a", 0, 0),
    ("ld [iy+l], a", 0, 0),
    ("ld b, [ix%s0x%02x]", 2, 0),
    ("ld b, [iy%s0x%02x]", 2, 0),
    ("ld b, [ix+l]", 0, 0),
    ("ld b, [iy+l]", 0, 0),
    ("ld [ix%s0x%02x], b", 2, 0),
    ("ld [iy%s0x%02x], b", 2, 0),
    ("ld [ix+l], b", 0, 0),
    ("ld [iy+l], b", 0, 0),
    ("ld l, [ix%s0x%02x]", 2, 0),
    ("ld l, [iy%s0x%02x]", 2, 0),
    ("ld l, [ix+l]", 0, 0),
    ("ld l, [iy+l]", 0, 0),
    ("ld [ix%s0x%02x], l", 2, 0),
    ("ld [iy%s0x%02x], l", 2, 0),
    ("ld [ix+l], l", 0, 0),
    ("ld [iy+l], l", 0, 0),
    ("ld h, [ix%s0x%02x]", 2, 0),
    ("ld h, [iy%s0x%02x]", 2, 0),
    ("ld h, [ix+l]", 0, 0),
    ("ld h, [iy+l]", 0, 0),
    ("ld [ix%s0x%02x], h", 2, 0),
    ("ld [iy%s0x%02x], h", 2, 0),
    ("ld [ix+l], h", 0, 0),
    ("ld [iy+l], h", 0, 0),
    ("ld [hl], [ix%s0x%02x]", 2, 0),
    ("ld [hl], [iy%s0x%02x]", 2, 0),
    ("ld [hl], [ix+l]", 0, 0),
    ("ld [hl], [iy+l]", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld [ix], [ix%s0x%02x]", 2, 0),
    ("ld [ix], [iy%s0x%02x]", 2, 0),
    ("ld [ix], [ix+l]", 0, 0),
    ("ld [ix], [iy+l]", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld [iy], [ix%s0x%02x]", 2, 0),
    ("ld [iy], [iy%s0x%02x]", 2, 0),
    ("ld [iy], [ix+l]", 0, 0),
    ("ld [iy], [iy+l]", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("sla a", 0, 0),
    ("sla b", 0, 0),
    ("sla [br+0x%02x]", 1, 0),
    ("sla [hl]", 0, 0),
    ("sll a", 0, 0),
    ("sll b", 0, 0),
    ("sll [br+0x%02x]", 1, 0),
    ("sll [hl]", 0, 0),
    ("sra a", 0, 0),
    ("sra b", 0, 0),
    ("sra [br+0x%02x]", 1, 0),
    ("sra [hl]", 0, 0),
    ("srl a", 0, 0),
    ("srl b", 0, 0),
    ("srl [br+0x%02x]", 1, 0),
    ("srl [hl]", 0, 0),
    ("rl a", 0, 0),
    ("rl b", 0, 0),
    ("rl [br+0x%02x]", 1, 0),
    ("rl [hl]", 0, 0),
    ("rlc a", 0, 0),
    ("rlc b", 0, 0),
    ("rlc [br+0x%02x]", 1, 0),
    ("rlc [hl]", 0, 0),
    ("rr a", 0, 0),
    ("rr b", 0, 0),
    ("rr [br+0x%02x]", 1, 0),
    ("rr [hl]", 0, 0),
    ("rrc a", 0, 0),
    ("rrc b", 0, 0),
    ("rrc [br+0x%02x]", 1, 0),
    ("rrc [hl]", 0, 0),
    ("cpl a", 0, 0),
    ("cpl b", 0, 0),
    ("cpl [br+0x%02x]", 1, 0),
    ("cpl [hl]", 0, 0),
    ("neg a", 0, 0),
    ("neg b", 0, 0),
    ("neg [br+0x%02x]", 1, 0),
    ("neg [hl]", 0, 0),
    ("sep", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("halt", 0, 0),
    ("slp", 0, 0),
    ("and b, 0x%02x", 1, 0),
    ("and l, 0x%02x", 1, 0),
    ("and h, 0x%02x", 1, 0),
    ("invalid", 0, 1),
    ("or b, 0x%02x", 1, 0),
    ("or l, 0x%02x", 1, 0),
    ("or h, 0x%02x", 1, 0),
    ("invalid", 0, 1),
    ("xor b, 0x%02x", 1, 0),
    ("xor l, 0x%02x", 1, 0),
    ("xor h, 0x%02x", 1, 0),
    ("invalid", 0, 1),
    ("cp b, 0x%02x", 1, 0),
    ("cp l, 0x%02x", 1, 0),
    ("cp h, 0x%02x", 1, 0),
    ("cp br, 0x%02x", 1, 0),
    ("ld a, br", 0, 0),
    ("ld a, sc", 0, 0),
    ("ld br, a", 0, 0),
    ("ld sc, a", 0, 0),
    ("ld nb, 0x%02x", 1, 0),
    ("ld ep, 0x%02x", 1, 0),
    ("ld xp, 0x%02x", 1, 0),
    ("ld yp, 0x%02x", 1, 0),
    ("ld a, nb", 0, 0),
    ("ld a, ep", 0, 0),
    ("ld a, xp", 0, 0),
    ("ld a, yp", 0, 0),
    ("ld nb, a", 0, 0),
    ("ld ep, a", 0, 0),
    ("ld xp, a", 0, 0),
    ("ld yp, a", 0, 0),
    ("ld a, [0x%04x]", 3, 0),
    ("ld b, [0x%04x]", 3, 0),
    ("ld l, [0x%04x]", 3, 0),
    ("ld h, [0x%04x]", 3, 0),
    ("ld [0x%04x], a", 3, 0),
    ("ld [0x%04x], b", 3, 0),
    ("ld [0x%04x], l", 3, 0),
    ("ld [0x%04x], h", 3, 0),
    ("mlt l, a", 0, 0),
    ("div hl, a", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("jrs lt, 0x%06x", 90, 0),
    ("jrs le, 0x%06x", 90, 0),
    ("jrs gt, 0x%06x", 90, 0),
    ("jrs ge, 0x%06x", 90, 0),
    ("jrs v, 0x%06x", 90, 0),
    ("jrs nv, 0x%06x", 90, 0),
    ("jrs p, 0x%06x", 90, 0),
    ("jrs m, 0x%06x", 90, 0),
    ("jrs f0, 0x%06x", 90, 0),
    ("jrs f1, 0x%06x", 90, 0),
    ("jrs f2, 0x%06x", 90, 0),
    ("jrs f3, 0x%06x", 90, 0),
    ("jrs nf0, 0x%06x", 90, 0),
    ("jrs nf1, 0x%06x", 90, 0),
    ("jrs nf2, 0x%06x", 90, 0),
    ("jrs nf3, 0x%06x", 90, 0),
    ("cars lt, 0x%06x", 122, 0),
    ("cars le, 0x%06x", 122, 0),
    ("cars gt, 0x%06x", 122, 0),
    ("cars ge, 0x%06x", 122, 0),
    ("cars v, 0x%06x", 122, 0),
    ("cars nv, 0x%06x", 122, 0),
    ("cars p, 0x%06x", 122, 0),
    ("cars m, 0x%06x", 122, 0),
    ("cars f0, 0x%06x", 122, 0),
    ("cars f1, 0x%06x", 122, 0),
    ("cars f2, 0x%06x", 122, 0),
    ("cars f3, 0x%06x", 122, 0),
    ("cars nf0, 0x%06x", 122, 0),
    ("cars nf1, 0x%06x", 122, 0),
    ("cars nf2, 0x%06x", 122, 0),
    ("cars nf3, 0x%06x", 122, 0),
];
const S1C88_OP_CF: [(&str, u16, u8); 256] = [
    ("add ba, ba", 0, 0),
    ("add ba, hl", 0, 0),
    ("add ba, ix", 0, 0),
    ("add ba, iy", 0, 0),
    ("adc ba, ba", 0, 0),
    ("adc ba, hl", 0, 0),
    ("adc ba, ix", 0, 0),
    ("adc ba, iy", 0, 0),
    ("sub ba, ba", 0, 0),
    ("sub ba, hl", 0, 0),
    ("sub ba, ix", 0, 0),
    ("sub ba, iy", 0, 0),
    ("sbc ba, ba", 0, 0),
    ("sbc ba, hl", 0, 0),
    ("sbc ba, ix", 0, 0),
    ("sbc ba, iy", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("cp ba, ba", 0, 0),
    ("cp ba, hl", 0, 0),
    ("cp ba, ix", 0, 0),
    ("cp ba, iy", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("add hl, ba", 0, 0),
    ("add hl, hl", 0, 0),
    ("add hl, ix", 0, 0),
    ("add hl, iy", 0, 0),
    ("adc hl, ba", 0, 0),
    ("adc hl, hl", 0, 0),
    ("adc hl, ix", 0, 0),
    ("adc hl, iy", 0, 0),
    ("sub hl, ba", 0, 0),
    ("sub hl, hl", 0, 0),
    ("sub hl, ix", 0, 0),
    ("sub hl, iy", 0, 0),
    ("sbc hl, ba", 0, 0),
    ("sbc hl, hl", 0, 0),
    ("sbc hl, ix", 0, 0),
    ("sbc hl, iy", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("cp hl, ba", 0, 0),
    ("cp hl, hl", 0, 0),
    ("cp hl, ix", 0, 0),
    ("cp hl, iy", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("add ix, ba", 0, 0),
    ("add ix, hl", 0, 0),
    ("add iy, ba", 0, 0),
    ("add iy, hl", 0, 0),
    ("add sp, ba", 0, 0),
    ("add sp, hl", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("sub ix, ba", 0, 0),
    ("sub ix, hl", 0, 0),
    ("sub iy, ba", 0, 0),
    ("sub iy, hl", 0, 0),
    ("sub sp, ba", 0, 0),
    ("sub sp, hl", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("cp sp, ba", 0, 0),
    ("cp sp, hl", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("adc ba, 0x%04x", 3, 0),
    ("adc hl, 0x%04x", 3, 0),
    ("sbc ba, 0x%04x", 3, 0),
    ("sbc hl, 0x%04x", 3, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("add sp, 0x%04x", 3, 0),
    ("invalid", 0, 1),
    ("sub sp, 0x%04x", 3, 0),
    ("invalid", 0, 1),
    ("cp sp, 0x%04x", 3, 0),
    ("invalid", 0, 1),
    ("ld sp, 0x%04x", 3, 0),
    ("invalid", 0, 1),
    ("ld ba, [sp%s0x%02x]", 2, 0),
    ("ld hl, [sp%s0x%02x]", 2, 0),
    ("ld ix, [sp%s0x%02x]", 2, 0),
    ("ld iy, [sp%s0x%02x]", 2, 0),
    ("ld [sp%s0x%02x], ba", 2, 0),
    ("ld [sp%s0x%02x], hl", 2, 0),
    ("ld [sp%s0x%02x], ix", 2, 0),
    ("ld [sp%s0x%02x], iy", 2, 0),
    ("ld sp, [0x%04x]", 3, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld [0x%04x], sp", 3, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("push a", 0, 0),
    ("push b", 0, 0),
    ("push l", 0, 0),
    ("push h", 0, 0),
    ("pop a", 0, 0),
    ("pop b", 0, 0),
    ("pop l", 0, 0),
    ("pop h", 0, 0),
    ("push all", 0, 0),
    ("push ale", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("pop all", 0, 0),
    ("pop ale", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld ba, [hl]", 0, 0),
    ("ld hl, [hl]", 0, 0),
    ("ld ix, [hl]", 0, 0),
    ("ld iy, [hl]", 0, 0),
    ("ld [hl], ba", 0, 0),
    ("ld [hl], hl", 0, 0),
    ("ld [hl], ix", 0, 0),
    ("ld [hl], iy", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld ba, [ix]", 0, 0),
    ("ld hl, [ix]", 0, 0),
    ("ld ix, [ix]", 0, 0),
    ("ld iy, [ix]", 0, 0),
    ("ld [ix], ba", 0, 0),
    ("ld [ix], hl", 0, 0),
    ("ld [ix], ix", 0, 0),
    ("ld [ix], iy", 0, 0),
    ("ld ba, [iy]", 0, 0),
    ("ld hl, [iy]", 0, 0),
    ("ld ix, [iy]", 0, 0),
    ("ld iy, [iy]", 0, 0),
    ("ld [iy], ba", 0, 0),
    ("ld [iy], hl", 0, 0),
    ("ld [iy], ix", 0, 0),
    ("ld [iy], iy", 0, 0),
    ("ld ba, ba", 0, 0),
    ("ld ba, hl", 0, 0),
    ("ld ba, ix", 0, 0),
    ("ld ba, iy", 0, 0),
    ("ld hl, ba", 0, 0),
    ("ld hl, hl", 0, 0),
    ("ld hl, ix", 0, 0),
    ("ld hl, iy", 0, 0),
    ("ld ix, ba", 0, 0),
    ("ld ix, hl", 0, 0),
    ("ld ix, ix", 0, 0),
    ("ld ix, iy", 0, 0),
    ("ld iy, ba", 0, 0),
    ("ld iy, hl", 0, 0),
    ("ld iy, ix", 0, 0),
    ("ld iy, iy", 0, 0),
    ("ld sp, ba", 0, 0),
    ("ld sp, hl", 0, 0),
    ("ld sp, ix", 0, 0),
    ("ld sp, iy", 0, 0),
    ("ld hl, sp", 0, 0),
    ("ld hl, pc", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld ba, sp", 0, 0),
    ("ld ba, pc", 0, 0),
    ("ld ix, sp", 0, 0),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("invalid", 0, 1),
    ("ld iy, sp", 0, 0),
    ("invalid", 0, 1),
];

fn ptx_reg(reg: u8) -> String {
    if reg == 255 {
        "rz".to_string()
    } else {
        format!("r{reg}")
    }
}

fn decode_ptx(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 16 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    // Default cpu is empty, which parse_arch maps to SM_86 (index
    // 10), so the sm_90/sm_110 opcodes and decode_sm110 are
    // unreachable; unknown opcodes keep size 16 with no mnemonic,
    // which the reference prints as one `invalid`.
    let entry = PTX_OPS
        .get(bytes[14] as usize)
        .copied()
        .flatten()
        .filter(|&(_, _, minarch)| minarch <= 10);
    let Some((name, ty, _)) = entry else {
        return Ok(invalid_insn(base, bytes, 16));
    };
    let rd = ptx_reg(bytes[11]);
    let rs0 = ptx_reg(bytes[7]);
    let rs1 = ptx_reg(bytes[3]);
    let rs2 = ptx_reg(bytes[5]);
    let text = match ty {
        "CALL" | "JMP" => format!("{name} 0x{:x}", u16::from_le_bytes([bytes[2], bytes[3]])),
        "NOP" | "RET" | "TRAP" => name.to_string(),
        "LOAD" => format!(
            "{name} {rd}, [{rs0} + {}]",
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        ),
        "STORE" => format!(
            "{name} [{rs0} + {}], {rs1}",
            (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16)
        ),
        _ if name == "s2r" => format!("s2r {rd}, sr_{}", bytes[7]),
        _ if (bytes[10] & 7) != 0 || (bytes[10] & 8) != 0 => format!(
            "@{}p{} {name} {rd}, {rs0}, {rs1}, {rs2}",
            if bytes[10] & 8 != 0 { "!" } else { "" },
            bytes[10] & 7
        ),
        _ => format!("{name} {rd}, {rs0}, {rs1}, {rs2}"),
    };
    let mut insn = split_insn(base, bytes, 16, text);
    if matches!(ty, "CALL" | "JMP") {
        insn.branch_target = Some(u16::from_le_bytes([bytes[2], bytes[3]]) as u64);
    }
    Ok(insn)
}

fn lua_get(word: u32, arg: u8) -> i32 {
    let (shift, bits, bias, _) = LUA_FIELDS[arg as usize];
    if bits == 0 {
        return -bias;
    }
    ((word >> shift) & ((1u32 << bits) - 1)) as i32 - bias
}

fn lua_id(word: u32) -> Option<u8> {
    let code = (word & 63) as usize;
    LUA_OP53.get(code).copied()
}

fn decode_lua(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        return Ok(split_insn(base, bytes, 1, "truncated".to_string()));
    }
    let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let Some(id) = lua_id(word) else {
        // The plugin returns false, so rasm2 advances one byte.
        return Ok(invalid_insn(base, bytes, 1));
    };
    let next = if bytes.len() >= 8 {
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
    } else {
        0
    };
    // lua_bc_pair for 5.3: loadkx, or setlist with C == 0, followed
    // by extraarg; the pair prints as one instruction of size 8.
    let pair = bytes.len() >= 8
        && (id == LUA_OP_LOADKX || (id == LUA_OP_SETLIST && lua_get(word, LUA_ARG_C) == 0))
        && lua_id(next) == Some(LUA_OP_EXTRAARG);
    let (name, args) = LUA_OPS[id as usize];
    let mut text = name.to_string();
    for &kind in args {
        let extension = (kind == LUA_ARG_KAX && id == LUA_OP_LOADKX) || kind == LUA_ARG_EXTRAX;
        if extension && !pair {
            break;
        }
        let mut wrap = LUA_FIELDS[kind as usize].3;
        let mut value = lua_get(if extension { next } else { word }, kind);
        if kind == LUA_ARG_RKB || kind == LUA_ARG_RKC {
            wrap = if value & 256 != 0 { Some("K(") } else { None };
            value &= 255;
        }
        match wrap {
            Some(w) => text.push_str(&format!(" {w}{value})")),
            None => text.push_str(&format!(" {value}")),
        }
    }
    Ok(split_insn(base, bytes, if pair { 8 } else { 4 }, text))
}

fn s1c88_phys(cb: u8, pc: u16) -> u64 {
    if pc < 0x8000 {
        pc as u64
    } else {
        ((cb as u64) << 15) | (pc as u64 & 0x7fff)
    }
}

fn decode_s1c88(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let (table, plen) = match bytes[0] {
        0xce | 0xcf => {
            if bytes.len() < 2 {
                return Ok(invalid_insn(base, bytes, 1));
            }
            (
                if bytes[0] == 0xce {
                    &S1C88_OP_CE
                } else {
                    &S1C88_OP_CF
                },
                2usize,
            )
        }
        _ => (&S1C88_OP, 1usize),
    };
    let (name, ty, ill) = table[bytes[plen - 1] as usize];
    let arg = ty & 7;
    let arglen = [0usize, 1, 1, 2, 2, 2][arg as usize];
    let size = plen + arglen;
    if size > bytes.len() || ill != 0 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let a = &bytes[plen..];
    let rel = ty & 8 != 0;
    let mut jump = 0u64;
    if rel {
        let disp = if arg == 4 {
            i16::from_le_bytes([a[0], a[1]]) as i64
        } else {
            a[0] as i8 as i64
        };
        let cb = if base < 0x8000 { 1 } else { (base >> 15) as u8 };
        let pc = if base < 0x8000 {
            base as u16
        } else {
            (0x8000 | (base & 0x7fff)) as u16
        };
        jump = s1c88_phys(cb, (pc as i64 + size as i64 - 1 + disp) as u16);
    }
    // The table names are printf formats (%02x/%04x/%06x, plus %s
    // for the sign of a non-relative S8 displacement).
    let mut text = String::new();
    let mut rest = name;
    let mut values: Vec<String> = Vec::new();
    match arg {
        1 => values.push(format!("{}", a[0])),
        2 if rel => values.push(format!("{jump}")),
        2 => {
            let d = a[0] as i8;
            values.push(if d < 0 { "-".into() } else { "+".into() });
            values.push(format!("{}", d.unsigned_abs()));
        }
        3 => values.push(format!("{}", u16::from_le_bytes([a[0], a[1]]))),
        4 => values.push(format!("{jump}")),
        5 => {
            values.push(format!("{}", a[0]));
            values.push(format!("{}", a[1]));
        }
        _ => {}
    }
    let mut vi = 0;
    while let Some(pos) = rest.find('%') {
        text.push_str(&rest[..pos]);
        let spec = &rest[pos..];
        let (width, consumed) = if let Some(s) = spec.strip_prefix("%02x") {
            let _ = s;
            (2, 4)
        } else if spec.starts_with("%04x") {
            (4, 4)
        } else if spec.starts_with("%06x") {
            (6, 4)
        } else if spec.starts_with("%x") {
            (0, 2)
        } else if spec.starts_with("%s") {
            (usize::MAX, 2)
        } else {
            (0, 1)
        };
        let v = values.get(vi).cloned().unwrap_or_default();
        vi += 1;
        if width == usize::MAX {
            text.push_str(&v);
        } else {
            let n: u64 = v.parse().unwrap_or(0);
            text.push_str(&format!("{n:0width$x}"));
        }
        rest = &spec[consumed..];
    }
    text.push_str(rest);
    let mut insn = split_insn(base, bytes, size, text);
    if rel {
        insn.branch_target = Some(jump);
    }
    Ok(insn)
}

// ---- 8051 (8051_ops.h + 8051_disas.c) ----
// (op, mask, len, arg1, arg2, arg3, format); arg kinds: 1=@ri 2=rn
// 3=addr11 4=addr16 5=direct 6=bit 7=imm 8=imm16 9=offset.
const OPS8051: &[(u8, u8, usize, u8, u8, u8, &str)] = &[
    (0x00, 0x00, 1, 0, 0, 0, "nop"),
    (0x01, 0xe0, 2, 3, 0, 0, "ajmp 0x%04x"),
    (0x02, 0x00, 3, 4, 0, 0, "ljmp 0x%04x"),
    (0x03, 0x00, 1, 0, 0, 0, "rr a"),
    (0x04, 0x00, 1, 0, 0, 0, "inc a"),
    (0x05, 0x00, 2, 5, 0, 0, "inc 0x%02x"),
    (0x06, 0x01, 1, 1, 0, 0, "inc @r%d"),
    (0x08, 0x07, 1, 2, 0, 0, "inc r%d"),
    (0x10, 0x00, 3, 6, 9, 0, "jbc 0x%02x.%d, 0x%04x"),
    (0x11, 0xe0, 2, 3, 0, 0, "acall 0x%04x"),
    (0x12, 0x00, 3, 4, 0, 0, "lcall 0x%04x"),
    (0x13, 0x00, 1, 0, 0, 0, "rrc a"),
    (0x14, 0x00, 1, 0, 0, 0, "dec a"),
    (0x15, 0x00, 2, 5, 0, 0, "dec 0x%02x"),
    (0x16, 0x01, 1, 1, 0, 0, "dec @r%d"),
    (0x18, 0x07, 1, 2, 0, 0, "dec r%d"),
    (0x20, 0x00, 3, 6, 9, 0, "jb 0x%02x.%d, 0x%04x"),
    (0x22, 0x00, 1, 0, 0, 0, "ret"),
    (0x23, 0x00, 1, 0, 0, 0, "rl a"),
    (0x24, 0x00, 2, 7, 0, 0, "add a, #0x%02x"),
    (0x25, 0x00, 2, 5, 0, 0, "add a, 0x%02x"),
    (0x26, 0x01, 1, 1, 0, 0, "add a, @r%d"),
    (0x28, 0x07, 1, 2, 0, 0, "add a, r%d"),
    (0x30, 0x00, 3, 6, 9, 0, "jnb 0x%02x.%d, 0x%04x"),
    (0x32, 0x00, 1, 0, 0, 0, "reti"),
    (0x33, 0x00, 1, 0, 0, 0, "rlc a"),
    (0x34, 0x00, 2, 7, 0, 0, "addc a, #0x%02x"),
    (0x35, 0x00, 2, 5, 0, 0, "addc a, 0x%02x"),
    (0x36, 0x01, 1, 1, 0, 0, "addc a, @r%d"),
    (0x38, 0x07, 1, 2, 0, 0, "addc a, r%d"),
    (0x40, 0x00, 2, 9, 0, 0, "jc 0x%04x"),
    (0x42, 0x00, 2, 5, 0, 0, "orl 0x%02x, a"),
    (0x43, 0x00, 3, 5, 7, 0, "orl 0x%02x, #0x%02x"),
    (0x44, 0x00, 2, 7, 0, 0, "orl a, #0x%02x"),
    (0x45, 0x00, 2, 5, 0, 0, "orl a, 0x%02x"),
    (0x46, 0x01, 1, 1, 0, 0, "orl a, @r%d"),
    (0x48, 0x07, 1, 2, 0, 0, "orl a, r%d"),
    (0x50, 0x00, 2, 9, 0, 0, "jnc 0x%04x"),
    (0x52, 0x00, 2, 5, 0, 0, "anl 0x%02x, a"),
    (0x53, 0x00, 3, 5, 7, 0, "anl 0x%02x, #0x%02x"),
    (0x54, 0x00, 2, 7, 0, 0, "anl a, #0x%02x"),
    (0x55, 0x00, 2, 5, 0, 0, "anl a, 0x%02x"),
    (0x56, 0x01, 1, 1, 0, 0, "anl a, @r%d"),
    (0x58, 0x07, 1, 2, 0, 0, "anl a, r%d"),
    (0x60, 0x00, 2, 9, 0, 0, "jz 0x%04x"),
    (0x62, 0x00, 2, 5, 0, 0, "xrl 0x%02x, a"),
    (0x63, 0x00, 3, 5, 7, 0, "xrl 0x%02x, #0x%02x"),
    (0x64, 0x00, 2, 7, 0, 0, "xrl a, #0x%02x"),
    (0x65, 0x00, 2, 5, 0, 0, "xrl a, 0x%02x"),
    (0x66, 0x01, 1, 1, 0, 0, "xrl a, @r%d"),
    (0x68, 0x07, 1, 2, 0, 0, "xrl a, r%d"),
    (0x70, 0x00, 2, 9, 0, 0, "jnz 0x%04x"),
    (0x72, 0x00, 2, 6, 0, 0, "orl c, 0x%02x.%d"),
    (0x73, 0x00, 1, 0, 0, 0, "jmp @a+dptr"),
    (0x74, 0x00, 2, 7, 0, 0, "mov a, #0x%02x"),
    (0x75, 0x00, 3, 5, 7, 0, "mov 0x%02x, #0x%02x"),
    (0x76, 0x01, 2, 1, 7, 0, "mov @r%d, #0x%02x"),
    (0x78, 0x07, 2, 2, 7, 0, "mov r%d, #0x%02x"),
    (0x80, 0x00, 2, 9, 0, 0, "sjmp 0x%04x"),
    (0x82, 0x00, 2, 6, 0, 0, "anl c, 0x%02x.%d"),
    (0x83, 0x00, 1, 0, 0, 0, "movc a, @a+pc"),
    (0x84, 0x00, 1, 0, 0, 0, "div ab"),
    (0x85, 0x00, 3, 5, 5, 0, "mov 0x%02x, 0x%02x"),
    (0x86, 0x01, 2, 5, 1, 0, "mov 0x%02x, @r%d"),
    (0x88, 0x07, 2, 5, 2, 0, "mov 0x%02x, r%d"),
    (0x90, 0x00, 3, 8, 0, 0, "mov dptr, #0x%04x"),
    (0x92, 0x00, 2, 6, 0, 0, "mov 0x%02x.%d, c"),
    (0x93, 0x00, 1, 0, 0, 0, "movc a, @a+dptr"),
    (0x94, 0x00, 2, 7, 0, 0, "subb a, #0x%02x"),
    (0x95, 0x00, 2, 5, 0, 0, "subb a, 0x%02x"),
    (0x96, 0x01, 1, 1, 0, 0, "subb a, @r%d"),
    (0x98, 0x07, 1, 2, 0, 0, "subb a, r%d"),
    (0xa0, 0x00, 2, 6, 0, 0, "orl c, /0x%02x.%d"),
    (0xa2, 0x00, 2, 6, 0, 0, "mov c, 0x%02x.%d"),
    (0xa3, 0x00, 1, 0, 0, 0, "inc dptr"),
    (0xa4, 0x00, 1, 0, 0, 0, "mul ab"),
    (0xa5, 0x00, 1, 0, 0, 0, "reserved"),
    (0xa6, 0x01, 2, 1, 5, 0, "mov @r%d, 0x%02x"),
    (0xa8, 0x07, 2, 2, 5, 0, "mov r%d, 0x%02x"),
    (0xb0, 0x00, 2, 6, 0, 0, "anl c, /0x%02x.%d"),
    (0xb2, 0x00, 2, 6, 0, 0, "cpl 0x%02x.%d"),
    (0xb3, 0x00, 1, 0, 0, 0, "cpl c"),
    (0xb4, 0x00, 3, 7, 9, 0, "cjne a, #0x%02x, 0x%04x"),
    (0xb5, 0x00, 3, 5, 9, 0, "cjne a, 0x%02x, 0x%04x"),
    (0xb6, 0x01, 3, 1, 7, 9, "cjne @r%d, #0x%02x, 0x%04x"),
    (0xb8, 0x07, 3, 2, 7, 9, "cjne r%d, #0x%02x, 0x%04x"),
    (0xc0, 0x00, 2, 5, 0, 0, "push 0x%02x"),
    (0xc2, 0x00, 2, 6, 0, 0, "clr 0x%02x.%d"),
    (0xc3, 0x00, 1, 0, 0, 0, "clr c"),
    (0xc4, 0x00, 1, 0, 0, 0, "swap a"),
    (0xc5, 0x00, 2, 5, 0, 0, "xch a, 0x%02x"),
    (0xc6, 0x01, 1, 1, 0, 0, "xch a, @r%d"),
    (0xc8, 0x07, 1, 2, 0, 0, "xch a, r%d"),
    (0xd0, 0x00, 2, 5, 0, 0, "pop 0x%02x"),
    (0xd2, 0x00, 2, 6, 0, 0, "setb 0x%02x.%d"),
    (0xd3, 0x00, 1, 0, 0, 0, "setb c"),
    (0xd4, 0x00, 1, 0, 0, 0, "da a"),
    (0xd5, 0x00, 3, 5, 9, 0, "djnz 0x%02x, 0x%04x"),
    (0xd6, 0x01, 1, 1, 0, 0, "xchd a, @r%d"),
    (0xd8, 0x07, 2, 2, 9, 0, "djnz r%d, 0x%04x"),
    (0xe0, 0x00, 1, 0, 0, 0, "movx a, @dptr"),
    (0xe2, 0x01, 1, 1, 0, 0, "movx a, @r%d"),
    (0xe4, 0x00, 1, 0, 0, 0, "clr a"),
    (0xe5, 0x00, 2, 5, 0, 0, "mov a, 0x%02x"),
    (0xe6, 0x01, 1, 1, 0, 0, "mov a, @r%d"),
    (0xe8, 0x07, 1, 2, 0, 0, "mov a, r%d"),
    (0xf0, 0x00, 1, 0, 0, 0, "movx @dptr, a"),
    (0xf2, 0x01, 1, 1, 0, 0, "movx @r%d, a"),
    (0xf4, 0x00, 1, 0, 0, 0, "cpl a"),
    (0xf5, 0x00, 2, 5, 0, 0, "mov 0x%02x, a"),
    (0xf6, 0x01, 1, 1, 0, 0, "mov @r%d, a"),
    (0xf8, 0x07, 1, 2, 0, 0, "mov r%d, a"),
];
// ---- rsp (rsp_idec.c + plugin.c disassemble) ----
// Operand-kind codes: 0=one, 1=d_rs_rt, 2=d_rt_rs, 3=d_rt_sa, 4=s, 5=s_offset, 6=s_rt_offset, 7=t_base_offset, 8=t_c0_reg, 9=t_c2_creg, 10=t_lui, 11=t_rs_simm, 12=t_rs_zimm, 13=t_vsb, 14=arget, 15=ds_vts, 16=d_vs_c2_accu, 17=d_vs_vte, 18=tb_base_offset1, 19=tb_base_offset16, 20=tb_base_offset2, 21=tb_base_offset4, 22=tb_base_offset8
const RSP_OPS: &[(&str, u8)] = &[
    ("sll", 3),
    ("invalid", 0),
    ("srl", 3),
    ("sra", 3),
    ("sllv", 2),
    ("invalid", 0),
    ("srlv", 2),
    ("srav", 2),
    ("jr", 4),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("break", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("add", 1),
    ("addu", 1),
    ("sub", 1),
    ("subu", 1),
    ("and", 1),
    ("or", 1),
    ("xor", 1),
    ("nor", 1),
    ("invalid", 0),
    ("invalid", 0),
    ("slt", 1),
    ("sltu", 1),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("bltz", 5),
    ("bgez", 5),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("bltzal", 5),
    ("bgezal", 5),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("mfc0", 8),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("mtc0", 8),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("mfc2", 13),
    ("invalid", 0),
    ("cfc2", 9),
    ("invalid", 0),
    ("mtc2", 13),
    ("invalid", 0),
    ("ctc2", 9),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("vmulf", 17),
    ("vmulu", 17),
    ("invalid", 0),
    ("invalid", 0),
    ("vmudl", 17),
    ("vmudm", 17),
    ("vmudn", 17),
    ("vmudh", 17),
    ("vmacf", 17),
    ("vmacu", 17),
    ("invalid", 0),
    ("invalid", 0),
    ("vmadl", 17),
    ("vmadm", 17),
    ("vmadn", 17),
    ("vmadh", 17),
    ("vadd", 17),
    ("vsub", 17),
    ("invalid", 0),
    ("vabs", 17),
    ("vaddc", 17),
    ("vsubc", 17),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("vsar", 16),
    ("invalid", 0),
    ("invalid", 0),
    ("vlt", 17),
    ("veq", 17),
    ("vne", 17),
    ("vge", 17),
    ("vcl", 17),
    ("vch", 17),
    ("vcr", 17),
    ("vmrg", 17),
    ("vand", 17),
    ("vnand", 17),
    ("vor", 17),
    ("vnor", 17),
    ("vxor", 17),
    ("vnxor", 17),
    ("invalid", 0),
    ("invalid", 0),
    ("vrcp", 15),
    ("vrcpl", 15),
    ("vrcph", 15),
    ("vmov", 15),
    ("vrsq", 15),
    ("vrsql", 15),
    ("vrsqh", 15),
    ("vnop", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("lbv", 18),
    ("lsv", 20),
    ("llv", 21),
    ("ldv", 22),
    ("lqv", 19),
    ("lrv", 19),
    ("lpv", 22),
    ("luv", 22),
    ("lhv", 19),
    ("lfv", 19),
    ("invalid", 0),
    ("ltv", 19),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("sbv", 18),
    ("ssv", 20),
    ("slv", 21),
    ("sdv", 22),
    ("sqv", 19),
    ("srv", 22),
    ("spv", 22),
    ("suv", 19),
    ("shv", 19),
    ("sfv", 19),
    ("swv", 19),
    ("stv", 19),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("j", 14),
    ("jal", 14),
    ("beq", 6),
    ("bne", 6),
    ("blez", 6),
    ("bgtz", 6),
    ("addi", 11),
    ("addiu", 11),
    ("slti", 11),
    ("sltiu", 11),
    ("andi", 12),
    ("ori", 12),
    ("xori", 12),
    ("lui", 10),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("lb", 7),
    ("lh", 7),
    ("invalid", 0),
    ("lw", 7),
    ("lbu", 7),
    ("lhu", 7),
    ("invalid", 0),
    ("invalid", 0),
    ("sb", 7),
    ("sh", 7),
    ("invalid", 0),
    ("sw", 7),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("invalid", 0),
    ("nop", 0),
];

fn printf_hex(fmt: &str, values: &[u64]) -> String {
    let mut text = String::new();
    let mut rest = fmt;
    let mut vi = 0;
    while let Some(pos) = rest.find('%') {
        text.push_str(&rest[..pos]);
        let spec = &rest[pos..];
        let (width, consumed, dec) = if spec.starts_with("%02x") {
            (2, 4, false)
        } else if spec.starts_with("%04x") {
            (4, 4, false)
        } else if spec.starts_with("%d") {
            (0, 2, true)
        } else {
            (0, 1, false)
        };
        let v = values.get(vi).copied().unwrap_or(0);
        vi += 1;
        if dec {
            text.push_str(&format!("{v}"));
        } else {
            text.push_str(&format!("{v:0width$x}"));
        }
        rest = &spec[consumed..];
    }
    text.push_str(rest);
    text
}

fn decode_8051(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let Some(&(_, mask, len, arg1, arg2, arg3, fmt)) = OPS8051
        .iter()
        .find(|&&(op, mask, ..)| op == bytes[0] & !mask)
    else {
        return Ok(invalid_insn(base, bytes, 1));
    };
    if bytes.len() < len {
        // r_8051_disas returns "truncated" with olen -1, so the
        // decode fails and rasm2 prints a one-byte invalid.
        return Ok(invalid_insn(base, bytes, 1));
    }
    let pc = base as u16;
    let masked = (bytes[0] & mask) as u64;
    let offset = |at: u16, b: u8| at.wrapping_add(b as i8 as u16) as u64;
    let addr11 = ((pc.wrapping_add(2) & 0xf800)
        | (((bytes[0] & 0xe0) as u16) << 3)
        | bytes.get(1).copied().unwrap_or(0) as u16) as u64;
    let bit = |b: u8| {
        if b < 0x80 { (b >> 3) + 0x20 } else { b & 0xf8 }
    };
    let mut target = None;
    let values: Vec<u64> = match len {
        1 => {
            if arg1 == 1 || arg1 == 2 {
                vec![masked]
            } else {
                vec![]
            }
        }
        2 => {
            if arg1 == 9 {
                target = Some(offset(pc.wrapping_add(2), bytes[1]));
                vec![target.unwrap()]
            } else if arg1 == 3 {
                target = Some(addr11);
                vec![addr11]
            } else if arg1 == 1 || arg1 == 2 {
                if arg2 == 9 {
                    target = Some(offset(pc.wrapping_add(2), bytes[1]));
                    vec![masked, target.unwrap()]
                } else {
                    vec![masked, bytes[1] as u64]
                }
            } else if arg2 == 1 || arg2 == 2 {
                vec![bytes[1] as u64, masked]
            } else if arg1 == 6 {
                vec![bit(bytes[1]) as u64, (bytes[1] & 7) as u64]
            } else {
                vec![bytes[1] as u64]
            }
        }
        _ => {
            if arg1 == 4 || arg1 == 8 {
                let v = ((bytes[1] as u64) << 8) | bytes[2] as u64;
                if arg1 == 4 {
                    target = Some(v);
                }
                vec![v]
            } else if arg2 == 9 {
                target = Some(offset(pc.wrapping_add(3), bytes[2]));
                if arg1 == 6 {
                    vec![bit(bytes[1]) as u64, (bytes[1] & 7) as u64, target.unwrap()]
                } else {
                    vec![bytes[1] as u64, target.unwrap()]
                }
            } else if arg3 == 9 {
                target = Some(offset(pc.wrapping_add(3), bytes[2]));
                vec![masked, bytes[1] as u64, target.unwrap()]
            } else if arg1 == 5 && arg2 == 5 {
                vec![bytes[2] as u64, bytes[1] as u64]
            } else {
                vec![bytes[1] as u64, bytes[2] as u64]
            }
        }
    };
    let mut insn = split_insn(base, bytes, len, printf_hex(fmt, &values));
    insn.branch_target = target;
    Ok(insn)
}

// ---- pic baseline (pic_baseline.c; default cpu) ----
// The midrange analysis pass always reports size 2, even for a
// baseline-invalid word; a lone byte fails as one-byte invalid.
fn decode_pic(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let instr = u16::from_le_bytes([bytes[0], bytes[1]]);
    // (mnemonic, arg kind): 0 none, 1 3f, 2 3k, 3 1d/5f, 4 5f,
    // 5 3b/5f, 6 8k, 7 9k. The reference table lists "andwf" at
    // the addwf slot too; that spelling is preserved.
    let op: Option<(&str, u8)> = if instr & 0xf000 != 0 {
        None
    } else {
        match (instr >> 6) & 0x3f {
            0x07 => Some(("andwf", 3)),
            0x05 => Some(("andwf", 3)),
            0x01 => {
                if instr & (1 << 5) != 0 {
                    Some(("clrf", 4))
                } else if instr & 0x1f == 0 {
                    Some(("clrw", 0))
                } else {
                    None
                }
            }
            0x09 => Some(("comf", 3)),
            0x03 => Some(("decf", 3)),
            0x0b => Some(("decfsz", 3)),
            0x0a => Some(("incf", 3)),
            0x0f => Some(("incfsz", 3)),
            0x04 => Some(("iorwf", 3)),
            0x08 => Some(("movf", 3)),
            0x00 => {
                if instr & (1 << 5) != 0 {
                    Some(("movwf", 4))
                } else {
                    match instr & 0x1f {
                        0x00 => Some(("nop", 0)),
                        0x04 => Some(("clrwdt", 0)),
                        0x02 => Some(("option", 0)),
                        0x03 => Some(("sleep", 0)),
                        0x01 | 0x05..=0x07 => Some(("tris", 1)),
                        0x10..=0x17 => Some(("movlb", 2)),
                        0x1e => Some(("return", 0)),
                        0x1f => Some(("retfie", 0)),
                        _ => None,
                    }
                }
            }
            0x0d => Some(("rlf", 3)),
            0x0c => Some(("rrf", 3)),
            0x02 => Some(("subwf", 3)),
            0x0e => Some(("swapf", 3)),
            0x06 => Some(("xorwf", 3)),
            0x10..=0x13 => Some(("bcf", 5)),
            0x14..=0x17 => Some(("bsf", 5)),
            0x18..=0x1b => Some(("btfsc", 5)),
            0x1c..=0x1f => Some(("btfss", 5)),
            0x38..=0x3b => Some(("andlw", 6)),
            0x24..=0x27 => Some(("call", 6)),
            0x28..=0x2f => Some(("goto", 7)),
            0x34..=0x37 => Some(("iorlw", 6)),
            0x30..=0x33 => Some(("movlw", 6)),
            0x20..=0x23 => Some(("retlw", 6)),
            0x3c..=0x3f => Some(("xorlw", 6)),
            _ => None,
        }
    };
    let Some((name, kind)) = op else {
        return Ok(invalid_insn(base, bytes, 2));
    };
    let text = match kind {
        1 | 2 => format!("{name} 0x{:x}", instr & 7),
        3 => format!(
            "{name} 0x{:x}, {}",
            instr & 0x1f,
            if instr & (1 << 5) != 0 { 'f' } else { 'w' }
        ),
        4 => format!("{name} 0x{:x}", instr & 0x1f),
        5 => format!("{name} 0x{:x}, 0x{:x}", instr & 0x1f, (instr >> 5) & 7),
        6 => format!("{name} 0x{:x}", instr & 0xff),
        7 => format!("{name} 0x{:x}", instr & 0x1ff),
        _ => name.to_string(),
    };
    Ok(split_insn(base, bytes, 2, text))
}

const RSP_GP: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "s8",
    "ra",
];
const RSP_C0: [&str; 16] = [
    "SP_MEM_ADDR",
    "SP_DRAM_ADDR",
    "SP_RD_LEN",
    "SP_WR_LEN",
    "SP_STATUS",
    "SP_DMA_FULL",
    "SP_DMA_BUSY",
    "SP_SEMAPHORE",
    "DPC_START",
    "DPC_END",
    "DPC_CURRENT",
    "DPC_STATUS",
    "DPC_CLOCK",
    "DPC_BUF_BUSY",
    "DPC_PIPE_BUSY",
    "DPC_TMEM_BUSY",
];

fn decode_rsp(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let iw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let idx = if iw == 0 {
        352
    } else {
        match iw >> 26 {
            0 => (iw & 0x3f) as usize,
            1 => 64 + ((iw >> 16) & 0x1f) as usize,
            16 => 96 + ((iw >> 21) & 0x1f) as usize,
            18 if iw & (1 << 25) == 0 => 128 + ((iw >> 21) & 0x1f) as usize,
            18 => 160 + (iw & 0x3f) as usize,
            50 => 224 + ((iw >> 11) & 0x1f) as usize,
            58 => 256 + ((iw >> 11) & 0x1f) as usize,
            op => 288 + op as usize,
        }
    };
    let (name, kind) = RSP_OPS[idx];
    let rs = RSP_GP[((iw >> 21) & 0x1f) as usize];
    let rt = RSP_GP[((iw >> 16) & 0x1f) as usize];
    let rd = RSP_GP[((iw >> 11) & 0x1f) as usize];
    let imm = iw & 0xffff;
    let simm = imm as u16 as i16 as i64;
    let signed = |v: i64| {
        if v < 0 {
            format!("-0x{:04x}", -v)
        } else {
            format!("0x{:04x}", v)
        }
    };
    let offset = (base.wrapping_add(4).wrapping_add((simm << 2) as u64) & 0xfff) | 0x1000;
    let vreg = |n: u32| format!("$v{n}");
    let vd = vreg((iw >> 6) & 0x1f);
    let vs = vreg((iw >> 11) & 0x1f);
    let vt = vreg((iw >> 16) & 0x1f);
    let mut target = None;
    let ops = match kind {
        1 => format!("{rd}, {rs}, {rt}"),
        2 => format!("{rd}, {rt}, {rs}"),
        3 => format!("{rd}, {rt}, {}", (iw >> 6) & 0x1f),
        4 => rs.to_string(),
        5 => {
            target = Some(offset);
            format!("{rs}, 0x{offset:08x}")
        }
        6 => {
            target = Some(offset);
            format!("{rs}, {rt}, 0x{offset:08x}")
        }
        7 => format!("{rt}, {}({rs})", signed(simm)),
        8 => format!("{rt}, {}", RSP_C0[((iw >> 11) & 0x0f) as usize]),
        9 => format!(
            "{rt}, {}",
            ["$vco", "$vcc", "$vce", "???"][((iw >> 11) & 3) as usize]
        ),
        10 => format!("{rt}, 0x{imm:04x}"),
        11 => format!("{rt}, {rs}, {}", signed(simm)),
        12 => format!("{rt}, {rs}, 0x{imm:04x}"),
        13 => format!("{rt}, {vs}[{}]", (iw >> 7) & 0xf),
        14 => {
            let t = (((iw & 0x3ff) << 2) & 0xfff) | 0x1000;
            target = Some(t as u64);
            format!("0x{t:08x}")
        }
        15 => format!("{vd}[{}], {vt}[{}]", (iw >> 11) & 7, (iw >> 21) & 7),
        16 => format!(
            "{vd}, {vs}, {}",
            ["ACC_H", "ACC_M", "ACC_L", "???"][((iw >> 21) & 3) as usize]
        ),
        17 => format!(
            "{vd}, {vs}, {vt}{}",
            [
                "", "[?]", "[0q]", "[1q]", "[0h]", "[1h]", "[2h]", "[3h]", "[0]", "[1]", "[2]",
                "[3]", "[4]", "[5]", "[6]", "[7]"
            ][((iw >> 21) & 0xf) as usize]
        ),
        18..=22 => {
            let scale = [0, 4, 1, 2, 3][(kind - 18) as usize];
            let off = (((iw & 0x7f) as i64 ^ 0x40) - 0x40) << scale;
            format!("{vt}[{}], {}({rs})", (iw >> 7) & 0xf, signed(off))
        }
        _ => String::new(),
    };
    let text = if ops.is_empty() {
        name.to_string()
    } else {
        format!("{name} {ops}")
    };
    let mut insn = split_insn(base, bytes, 4, text);
    insn.branch_target = target;
    Ok(insn)
}

// ---- dalvik/stm8/h8300 (round 41) ----
const DALVIK_OPS: [(&str, u8, u8); 256] = [
    ("nop", 2, 1),
    ("move", 2, 2),
    ("move/from16", 4, 8),
    ("move/16", 6, 19),
    ("move-wide", 2, 2),
    ("move-wide/from16", 4, 8),
    ("move-wide/16", 6, 19),
    ("move-object", 2, 2),
    ("move-object/from16", 4, 8),
    ("move-object/16", 6, 19),
    ("move-result", 2, 4),
    ("move-result-wide", 2, 4),
    ("move-result-object", 2, 4),
    ("move-exception", 2, 4),
    ("return-void", 2, 1),
    ("return", 2, 4),
    ("return-wide", 2, 4),
    ("return-object", 2, 4),
    ("const/4", 2, 3),
    ("const/16", 4, 10),
    ("const", 6, 22),
    ("const/high16", 4, 11),
    ("const-wide/16", 4, 10),
    ("const-wide/32", 6, 22),
    ("const-wide", 10, 32),
    ("const-wide/high16", 4, 11),
    ("const-string", 4, 12),
    ("const-string/jumbo", 6, 23),
    ("const-class", 4, 12),
    ("monitor-enter", 2, 4),
    ("monitor-exit", 2, 4),
    ("check-cast", 4, 12),
    ("instance-of", 4, 17),
    ("array-length", 2, 2),
    ("new-instance", 4, 12),
    ("new-array", 4, 17),
    ("filled-new-array", 6, 24),
    ("filled-new-array/range", 6, 27),
    ("fill-array-data", 6, 21),
    ("throw", 2, 4),
    ("goto", 2, 5),
    ("goto/16", 4, 7),
    ("goto/32", 6, 20),
    ("packed-switch", 6, 21),
    ("sparse-switch", 6, 21),
    ("cmpl-float", 4, 13),
    ("cmpg-float", 4, 13),
    ("cmpl-double", 4, 13),
    ("cmpg-double", 4, 13),
    ("cmp-long", 4, 13),
    ("if-eq", 4, 15),
    ("if-ne", 4, 15),
    ("if-lt", 4, 15),
    ("if-ge", 4, 15),
    ("if-gt", 4, 15),
    ("if-le", 4, 15),
    ("if-eqz", 4, 9),
    ("if-nez", 4, 9),
    ("if-ltz", 4, 9),
    ("if-gez", 4, 9),
    ("if-gtz", 4, 9),
    ("if-lez", 4, 9),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("aget", 4, 13),
    ("aget-wide", 4, 13),
    ("aget-object", 4, 13),
    ("aget-boolean", 4, 13),
    ("aget-byte", 4, 13),
    ("aget-char", 4, 13),
    ("aget-short", 4, 13),
    ("aput", 4, 13),
    ("aput-wide", 4, 13),
    ("aput-object", 4, 13),
    ("aput-boolean", 4, 13),
    ("aput-byte", 4, 13),
    ("aput-char", 4, 13),
    ("aput-short", 4, 13),
    ("iget", 4, 17),
    ("iget-wide", 4, 17),
    ("iget-object", 4, 17),
    ("iget-boolean", 4, 17),
    ("iget-byte", 4, 17),
    ("iget-char", 4, 17),
    ("iget-short", 4, 17),
    ("iput", 4, 17),
    ("iput-wide", 4, 17),
    ("iput-object", 4, 17),
    ("iput-boolean", 4, 17),
    ("iput-byte", 4, 17),
    ("iput-char", 4, 17),
    ("iput-short", 4, 17),
    ("sget", 4, 12),
    ("sget-wide", 4, 12),
    ("sget-object", 4, 12),
    ("sget-boolean", 4, 12),
    ("sget-byte", 4, 12),
    ("sget-char", 4, 12),
    ("sget-short", 4, 12),
    ("sput", 4, 12),
    ("sput-wide", 4, 12),
    ("sput-object", 4, 12),
    ("sput-boolean", 4, 12),
    ("sput-byte", 4, 12),
    ("sput-char", 4, 12),
    ("sput-short", 4, 12),
    ("invoke-virtual", 6, 24),
    ("invoke-super", 6, 24),
    ("invoke-direct", 6, 24),
    ("invoke-static", 6, 24),
    ("invoke-interface", 6, 24),
    ("UNUSED", 2, 0),
    ("invoke-virtual/range", 6, 27),
    ("invoke-super/range", 6, 27),
    ("invoke-direct/range", 6, 27),
    ("invoke-static/range", 6, 27),
    ("invoke-interface/range", 6, 27),
    ("UNUSED", 2, 0),
    ("UNUSED", 2, 0),
    ("neg-int", 2, 2),
    ("not-int", 2, 2),
    ("neg-long", 2, 2),
    ("not-long", 2, 2),
    ("neg-float", 2, 2),
    ("neg-double", 2, 2),
    ("int-to-long", 2, 2),
    ("int-to-float", 2, 2),
    ("int-to-double", 2, 2),
    ("long-to-int", 2, 2),
    ("long-to-float", 2, 2),
    ("long-to-double", 2, 2),
    ("float-to-int", 2, 2),
    ("float-to-long", 2, 2),
    ("float-to-double", 2, 2),
    ("double-to-int", 2, 2),
    ("double-to-long", 2, 2),
    ("double-to-float", 2, 2),
    ("int-to-byte", 2, 2),
    ("int-to-char", 2, 2),
    ("int-to-short", 2, 2),
    ("add-int", 4, 13),
    ("sub-int", 4, 13),
    ("mul-int", 4, 13),
    ("div-int", 4, 13),
    ("rem-int", 4, 13),
    ("and-int", 4, 13),
    ("or-int", 4, 13),
    ("xor-int", 4, 13),
    ("shl-int", 4, 13),
    ("shr-int", 4, 13),
    ("ushr-int", 4, 13),
    ("add-long", 4, 13),
    ("sub-long", 4, 13),
    ("mul-long", 4, 13),
    ("div-long", 4, 13),
    ("rem-long", 4, 13),
    ("and-long", 4, 13),
    ("or-long", 4, 13),
    ("xor-long", 4, 13),
    ("shl-long", 4, 13),
    ("shr-long", 4, 13),
    ("ushr-long", 4, 13),
    ("add-float", 4, 13),
    ("sub-float", 4, 13),
    ("mul-float", 4, 13),
    ("div-float", 4, 13),
    ("rem-float", 4, 13),
    ("add-double", 4, 13),
    ("sub-double", 4, 13),
    ("mul-double", 4, 13),
    ("div-double", 4, 13),
    ("rem-double", 4, 13),
    ("add-int/2addr", 2, 2),
    ("sub-int/2addr", 2, 2),
    ("mul-int/2addr", 2, 2),
    ("div-int/2addr", 2, 2),
    ("rem-int/2addr", 2, 2),
    ("and-int/2addr", 2, 2),
    ("or-int/2addr", 2, 2),
    ("xor-int/2addr", 2, 2),
    ("shl-int/2addr", 2, 2),
    ("shr-int/2addr", 2, 2),
    ("ushr-int/2addr", 2, 2),
    ("add-long/2addr", 2, 2),
    ("sub-long/2addr", 2, 2),
    ("mul-long/2addr", 2, 2),
    ("div-long/2addr", 2, 2),
    ("rem-long/2addr", 2, 2),
    ("and-long/2addr", 2, 2),
    ("or-long/2addr", 2, 2),
    ("xor-long/2addr", 2, 2),
    ("shl-long/2addr", 2, 2),
    ("shr-long/2addr", 2, 2),
    ("ushr-long/2addr", 2, 2),
    ("add-float/2addr", 2, 2),
    ("sub-float/2addr", 2, 2),
    ("mul-float/2addr", 2, 2),
    ("div-float/2addr", 2, 2),
    ("rem-float/2addr", 2, 2),
    ("add-double/2addr", 2, 2),
    ("sub-double/2addr", 2, 2),
    ("mul-double/2addr", 2, 2),
    ("div-double/2addr", 2, 2),
    ("rem-double/2addr", 2, 2),
    ("add-int/lit16", 4, 16),
    ("rsub-int", 4, 16),
    ("mul-int/lit16", 4, 16),
    ("div-int/lit16", 4, 16),
    ("rem-int/lit16", 4, 16),
    ("and-int/lit16", 4, 16),
    ("or-int/lit16", 4, 16),
    ("xor-int/lit16", 4, 16),
    ("add-int/lit8", 4, 14),
    ("rsub-int/lit8", 4, 14),
    ("mul-int/lit8", 4, 14),
    ("div-int/lit8", 4, 14),
    ("rem-int/lit8", 4, 14),
    ("and-int/lit8", 4, 14),
    ("or-int/lit8", 4, 14),
    ("xor-int/lit8", 4, 14),
    ("shl-int/lit8", 4, 14),
    ("shr-int/lit8", 4, 14),
    ("ushr-int/lit8", 4, 14),
    ("+iget-volatile", 4, 17),
    ("+iput-volatile", 4, 17),
    ("+sget-volatile", 4, 17),
    ("+sput-volatile", 4, 17),
    ("+iget-object-volatile", 4, 17),
    ("+iget-wide-volatile", 4, 17),
    ("+iput-wide-volatile", 4, 17),
    ("+sget-wide-volatile", 4, 17),
    ("+sput-wide-volatile", 4, 17),
    ("^breakpoint", 4, 17),
    ("^throw-verification-error", 4, 6),
    ("+execute-inline", 6, 30),
    ("+execute-inline/range", 6, 31),
    ("+invoke-object-init-range", 6, 24),
    ("return-void-barrier", 2, 1),
    ("+iget-quick", 4, 18),
    ("+iget-wide-quick", 4, 18),
    ("+iget-object-quick", 4, 18),
    ("+iput-quick", 4, 18),
    ("+iput-wide-quick", 4, 18),
    ("+iput-object-quick", 4, 18),
    ("+invoke-virtual-quick", 6, 25),
    ("+invoke-virtual-quick/range", 6, 28),
    ("invoke-polymorphic", 8, 33),
    ("invoke-polymorphic/range", 8, 34),
    ("invoke-custom", 6, 24),
    ("invoke-custom/range", 6, 27),
    ("+sput-object-volatile", 4, 12),
    ("invalid", 2, 1),
];
const STM8_TABLE: [(&str, u16, u16, u8); 256] = [
    ("neg", 24, 0, 2),
    ("rrwa", 7, 0, 1),
    ("rlwa", 7, 0, 1),
    ("cpl", 24, 0, 2),
    ("srl", 24, 0, 2),
    ("void", 0, 0, 0),
    ("rrc", 24, 0, 2),
    ("sra", 24, 0, 2),
    ("sll", 24, 0, 2),
    ("rlc", 24, 0, 2),
    ("dec", 24, 0, 2),
    ("void", 0, 0, 0),
    ("inc", 24, 0, 2),
    ("tnz", 24, 0, 2),
    ("swap", 24, 0, 2),
    ("clr", 24, 0, 2),
    ("sub", 1, 24, 2),
    ("cp", 1, 24, 2),
    ("sbc", 1, 24, 2),
    ("cpw", 7, 24, 2),
    ("and", 1, 24, 2),
    ("bcp", 1, 24, 2),
    ("ldw", 8, 24, 2),
    ("ldw", 24, 8, 2),
    ("xor", 1, 24, 2),
    ("adc", 1, 24, 2),
    ("or", 1, 24, 2),
    ("add", 1, 24, 2),
    ("addw", 7, 13, 3),
    ("subw", 7, 13, 3),
    ("ldw", 7, 24, 2),
    ("ldw", 24, 7, 2),
    ("jra", 32788, 0, 2),
    ("jrf", 32788, 0, 2),
    ("jrugt", 32788, 0, 2),
    ("jrule", 32788, 0, 2),
    ("jrnc", 32788, 0, 2),
    ("jrc", 32788, 0, 2),
    ("jrne", 32788, 0, 2),
    ("jreq", 32788, 0, 2),
    ("jrnv", 32788, 0, 2),
    ("jrv", 32788, 0, 2),
    ("jrpl", 32788, 0, 2),
    ("jrmi", 32788, 0, 2),
    ("jrsgt", 32788, 0, 2),
    ("jrsle", 32788, 0, 2),
    ("jrsge", 32788, 0, 2),
    ("jrslt", 32788, 0, 2),
    ("neg", 14, 0, 2),
    ("exg", 1, 16, 3),
    ("pop", 16, 0, 3),
    ("cpl", 14, 0, 2),
    ("srl", 14, 0, 2),
    ("mov", 17, 12, 4),
    ("rrc", 14, 0, 2),
    ("sra", 14, 0, 2),
    ("sll", 14, 0, 2),
    ("rlc", 14, 0, 2),
    ("dec", 14, 0, 2),
    ("push", 16, 0, 3),
    ("inc", 14, 0, 2),
    ("tnz", 14, 0, 2),
    ("swap", 14, 0, 2),
    ("clr", 14, 0, 2),
    ("neg", 1, 0, 1),
    ("exg", 1, 2, 1),
    ("mul", 7, 1, 1),
    ("cpl", 1, 0, 1),
    ("srl", 1, 0, 1),
    ("mov", 15, 14, 3),
    ("rrc", 1, 0, 1),
    ("sra", 1, 0, 1),
    ("sll", 1, 0, 1),
    ("rlc", 1, 0, 1),
    ("dec", 1, 0, 1),
    ("push", 12, 0, 2),
    ("inc", 1, 0, 1),
    ("tnz", 1, 0, 1),
    ("swap", 1, 0, 1),
    ("clr", 1, 0, 1),
    ("negw", 7, 0, 1),
    ("exgw", 7, 8, 1),
    ("sub", 9, 12, 2),
    ("cplw", 7, 0, 1),
    ("srlw", 7, 0, 1),
    ("mov", 18, 16, 5),
    ("rrcw", 7, 0, 1),
    ("sraw", 7, 0, 1),
    ("sllw", 7, 0, 1),
    ("rlcw", 7, 0, 1),
    ("decw", 7, 0, 1),
    ("add", 9, 12, 2),
    ("incw", 7, 0, 1),
    ("tnzw", 7, 0, 1),
    ("swapw", 7, 0, 1),
    ("clrw", 7, 0, 1),
    ("neg", 22, 0, 2),
    ("exg", 1, 3, 1),
    ("div", 7, 1, 1),
    ("cpl", 22, 0, 2),
    ("srl", 22, 0, 2),
    ("divw", 7, 8, 1),
    ("rrc", 22, 0, 2),
    ("sra", 22, 0, 2),
    ("sll", 22, 0, 2),
    ("rlc", 22, 0, 2),
    ("dec", 22, 0, 2),
    ("ld", 24, 1, 2),
    ("inc", 22, 0, 2),
    ("tnz", 22, 0, 2),
    ("swap", 22, 0, 2),
    ("clr", 22, 0, 2),
    ("neg", 10, 0, 1),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 10, 0, 1),
    ("srl", 10, 0, 1),
    ("void", 0, 0, 0),
    ("rrc", 10, 0, 1),
    ("sra", 10, 0, 1),
    ("sll", 10, 0, 1),
    ("rlc", 10, 0, 1),
    ("dec", 10, 0, 1),
    ("ld", 1, 24, 2),
    ("inc", 10, 0, 1),
    ("tnz", 10, 0, 1),
    ("swap", 10, 0, 1),
    ("clr", 10, 0, 1),
    ("iret", 0, 0, 1),
    ("ret", 0, 0, 1),
    ("int", 19, 0, 4),
    ("trap", 0, 0, 1),
    ("pop", 1, 0, 1),
    ("popw", 7, 0, 1),
    ("pop", 6, 0, 1),
    ("retf", 0, 0, 1),
    ("push", 1, 0, 1),
    ("pushw", 7, 0, 1),
    ("push", 6, 0, 1),
    ("break", 0, 0, 1),
    ("ccf", 0, 0, 1),
    ("callf", 32787, 0, 4),
    ("halt", 0, 0, 1),
    ("wfi", 0, 0, 1),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 7, 8, 1),
    ("ldw", 9, 7, 1),
    ("ld", 4, 1, 1),
    ("ldw", 7, 9, 1),
    ("ld", 2, 1, 1),
    ("rcf", 0, 0, 1),
    ("scf", 0, 0, 1),
    ("rim", 0, 0, 1),
    ("sim", 0, 0, 1),
    ("rvf", 0, 0, 1),
    ("nop", 0, 0, 1),
    ("ld", 1, 4, 1),
    ("ld", 1, 2, 1),
    ("sub", 1, 12, 2),
    ("cp", 1, 12, 2),
    ("sbc", 1, 12, 2),
    ("cpw", 7, 13, 3),
    ("and", 1, 12, 2),
    ("bcp", 1, 12, 2),
    ("ld", 1, 12, 2),
    ("ldf", 27, 1, 4),
    ("xor", 1, 12, 2),
    ("adc", 1, 12, 2),
    ("or", 1, 12, 2),
    ("add", 1, 12, 2),
    ("jpf", 19, 0, 4),
    ("callr", 32788, 0, 2),
    ("ldw", 7, 13, 3),
    ("ldf", 1, 27, 4),
    ("sub", 1, 14, 2),
    ("cp", 1, 14, 2),
    ("sbc", 1, 14, 2),
    ("cpw", 7, 14, 2),
    ("and", 1, 14, 2),
    ("bcp", 1, 14, 2),
    ("ld", 1, 14, 2),
    ("ld", 14, 1, 2),
    ("xor", 1, 14, 2),
    ("adc", 1, 14, 2),
    ("or", 1, 14, 2),
    ("add", 1, 14, 2),
    ("ldf", 1, 19, 4),
    ("ldf", 19, 1, 4),
    ("ldw", 7, 14, 2),
    ("ldw", 14, 7, 2),
    ("sub", 1, 16, 3),
    ("cp", 1, 16, 3),
    ("sbc", 1, 16, 3),
    ("cpw", 7, 16, 3),
    ("and", 1, 16, 3),
    ("bcp", 1, 16, 3),
    ("ld", 1, 16, 3),
    ("ld", 16, 1, 3),
    ("xor", 1, 16, 3),
    ("adc", 1, 16, 3),
    ("or", 1, 16, 3),
    ("add", 1, 16, 3),
    ("jp", 32784, 0, 3),
    ("call", 32784, 0, 3),
    ("ldw", 7, 16, 3),
    ("ldw", 16, 7, 3),
    ("sub", 1, 25, 3),
    ("cp", 1, 25, 3),
    ("sbc", 1, 25, 3),
    ("cpw", 8, 25, 3),
    ("and", 1, 25, 3),
    ("bcp", 1, 25, 3),
    ("ld", 1, 25, 3),
    ("ld", 25, 1, 3),
    ("xor", 1, 25, 3),
    ("adc", 1, 25, 3),
    ("or", 1, 25, 3),
    ("add", 1, 25, 3),
    ("jp", 25, 0, 3),
    ("call", 32793, 0, 3),
    ("ldw", 7, 25, 3),
    ("ldw", 25, 8, 3),
    ("sub", 1, 22, 2),
    ("cp", 1, 22, 2),
    ("sbc", 1, 22, 2),
    ("cpw", 8, 22, 2),
    ("and", 1, 22, 2),
    ("bcp", 1, 22, 2),
    ("ld", 1, 22, 2),
    ("ld", 22, 1, 2),
    ("xor", 1, 22, 2),
    ("adc", 1, 22, 2),
    ("or", 1, 22, 2),
    ("add", 1, 22, 2),
    ("jp", 22, 0, 2),
    ("call", 32790, 0, 2),
    ("ldw", 7, 22, 2),
    ("ldw", 22, 8, 2),
    ("sub", 1, 10, 1),
    ("cp", 1, 10, 1),
    ("sbc", 1, 10, 1),
    ("cpw", 8, 10, 1),
    ("and", 1, 10, 1),
    ("bcp", 1, 10, 1),
    ("ld", 1, 10, 1),
    ("ld", 10, 1, 1),
    ("xor", 1, 10, 1),
    ("adc", 1, 10, 1),
    ("or", 1, 10, 1),
    ("add", 1, 10, 1),
    ("jp", 10, 0, 1),
    ("call", 32778, 0, 1),
    ("ldw", 7, 10, 1),
    ("ldw", 10, 8, 1),
];
const STM8_TABLE_72: [(&str, u16, u16, u8); 256] = [
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("btjt", 35, 21, 5),
    ("btjf", 35, 21, 5),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("bset", 35, 0, 4),
    ("bres", 35, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("neg", 30, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 30, 0, 4),
    ("srl", 30, 0, 4),
    ("void", 0, 0, 0),
    ("rrc", 30, 0, 4),
    ("sra", 30, 0, 4),
    ("sll", 30, 0, 4),
    ("rlc", 30, 0, 4),
    ("dec", 30, 0, 4),
    ("void", 0, 0, 0),
    ("inc", 30, 0, 4),
    ("tnz", 30, 0, 4),
    ("swap", 30, 0, 4),
    ("clr", 30, 0, 4),
    ("neg", 25, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 25, 0, 4),
    ("srl", 25, 0, 4),
    ("void", 0, 0, 0),
    ("rrc", 25, 0, 4),
    ("sra", 25, 0, 4),
    ("sll", 25, 0, 4),
    ("rlc", 25, 0, 4),
    ("dec", 25, 0, 4),
    ("void", 0, 0, 0),
    ("inc", 25, 0, 4),
    ("tnz", 25, 0, 4),
    ("swap", 25, 0, 4),
    ("clr", 25, 0, 4),
    ("neg", 16, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 16, 0, 4),
    ("srl", 16, 0, 4),
    ("void", 0, 0, 0),
    ("rrc", 16, 0, 4),
    ("sra", 16, 0, 4),
    ("sll", 16, 0, 4),
    ("rlc", 16, 0, 4),
    ("dec", 16, 0, 4),
    ("void", 0, 0, 0),
    ("inc", 16, 0, 4),
    ("tnz", 16, 0, 4),
    ("swap", 16, 0, 4),
    ("clr", 16, 0, 4),
    ("neg", 33, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 33, 0, 4),
    ("srl", 33, 0, 4),
    ("void", 0, 0, 0),
    ("rrc", 33, 0, 4),
    ("sra", 33, 0, 4),
    ("sll", 33, 0, 4),
    ("rlc", 33, 0, 4),
    ("dec", 33, 0, 4),
    ("void", 0, 0, 0),
    ("inc", 33, 0, 4),
    ("tnz", 33, 0, 4),
    ("swap", 33, 0, 4),
    ("clr", 33, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("wfe", 0, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("subw", 8, 13, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("addw", 8, 13, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("subw", 7, 16, 4),
    ("void", 0, 0, 0),
    ("subw", 8, 16, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("addw", 8, 16, 4),
    ("void", 0, 0, 0),
    ("addw", 7, 16, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("sub", 1, 30, 4),
    ("cp", 1, 30, 4),
    ("sbc", 1, 30, 4),
    ("cpw", 7, 30, 4),
    ("and", 1, 30, 4),
    ("bcp", 1, 30, 4),
    ("ld", 1, 30, 4),
    ("ld", 30, 1, 4),
    ("xor", 1, 30, 4),
    ("adc", 1, 30, 4),
    ("or", 1, 30, 4),
    ("add", 1, 30, 4),
    ("jp", 32798, 0, 4),
    ("call", 32798, 0, 4),
    ("ldw", 7, 30, 4),
    ("ldw", 30, 7, 4),
    ("sub", 1, 33, 4),
    ("cp", 1, 33, 4),
    ("sbc", 1, 33, 4),
    ("cpw", 8, 33, 4),
    ("and", 1, 33, 4),
    ("bcp", 1, 33, 4),
    ("ld", 1, 33, 4),
    ("ld", 33, 1, 4),
    ("xor", 1, 33, 4),
    ("adc", 1, 33, 4),
    ("or", 1, 33, 4),
    ("add", 1, 33, 4),
    ("jp", 32801, 0, 4),
    ("call", 32801, 0, 4),
    ("ldw", 7, 33, 4),
    ("ldw", 33, 8, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("subw", 7, 24, 3),
    ("subw", 8, 24, 3),
    ("addw", 8, 24, 3),
    ("addw", 7, 24, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("subw", 7, 24, 3),
    ("void", 0, 0, 0),
    ("subw", 8, 24, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("addw", 8, 24, 3),
    ("void", 0, 0, 0),
    ("addw", 7, 24, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
];
const STM8_TABLE_90: [(&str, u16, u16, u8); 256] = [
    ("void", 0, 0, 0),
    ("rrwa", 8, 0, 2),
    ("rlwa", 8, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("bcpl", 35, 0, 4),
    ("bccm", 35, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("jrnh", 20, 0, 3),
    ("jrh", 20, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("jrnm", 20, 0, 3),
    ("jrm", 20, 0, 3),
    ("jril", 20, 0, 3),
    ("jrih", 20, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("neg", 26, 0, 4),
    ("void", 0, 0, 0),
    ("mul", 8, 1, 2),
    ("cpl", 26, 0, 4),
    ("srl", 26, 0, 4),
    ("void", 0, 0, 0),
    ("rrc", 26, 0, 4),
    ("sra", 26, 0, 4),
    ("sll", 26, 0, 4),
    ("rlc", 26, 0, 4),
    ("dec", 26, 0, 4),
    ("void", 0, 0, 0),
    ("inc", 26, 0, 4),
    ("tnz", 26, 0, 4),
    ("swap", 26, 0, 4),
    ("clr", 26, 0, 4),
    ("negw", 8, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cplw", 8, 0, 2),
    ("srlw", 8, 0, 2),
    ("void", 0, 0, 0),
    ("rrcw", 8, 0, 2),
    ("sraw", 8, 0, 2),
    ("sllw", 8, 0, 2),
    ("rlcw", 8, 0, 2),
    ("decw", 8, 0, 2),
    ("void", 0, 0, 0),
    ("incw", 8, 0, 2),
    ("tnzw", 8, 0, 2),
    ("swapw", 8, 0, 2),
    ("clrw", 8, 0, 2),
    ("neg", 23, 0, 3),
    ("void", 0, 0, 0),
    ("div", 8, 1, 2),
    ("cpl", 23, 0, 3),
    ("srl", 23, 0, 3),
    ("void", 0, 0, 0),
    ("rrc", 23, 0, 3),
    ("sra", 23, 0, 3),
    ("sll", 23, 0, 3),
    ("rlc", 23, 0, 3),
    ("dec", 23, 0, 3),
    ("void", 0, 0, 0),
    ("inc", 23, 0, 3),
    ("tnz", 23, 0, 3),
    ("swap", 23, 0, 3),
    ("clr", 23, 0, 3),
    ("neg", 11, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 11, 0, 2),
    ("srl", 11, 0, 2),
    ("void", 0, 0, 0),
    ("rrc", 11, 0, 2),
    ("sra", 11, 0, 2),
    ("sll", 11, 0, 2),
    ("rlc", 11, 0, 2),
    ("dec", 11, 0, 2),
    ("void", 0, 0, 0),
    ("inc", 11, 0, 2),
    ("tnz", 11, 0, 2),
    ("swap", 11, 0, 2),
    ("clr", 11, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("popw", 8, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("pushw", 8, 0, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 8, 7, 2),
    ("ldw", 9, 8, 2),
    ("ld", 5, 1, 2),
    ("ldw", 8, 9, 2),
    ("ld", 3, 1, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ld", 1, 5, 2),
    ("ld", 1, 3, 2),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpw", 8, 13, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 28, 1, 5),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 8, 13, 4),
    ("ldf", 1, 28, 5),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpw", 8, 14, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 8, 14, 3),
    ("ldw", 14, 8, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpw", 8, 16, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 8, 16, 4),
    ("ldw", 16, 8, 4),
    ("sub", 1, 26, 4),
    ("cp", 1, 26, 4),
    ("sbc", 1, 26, 4),
    ("cpw", 7, 26, 4),
    ("and", 1, 26, 4),
    ("bcp", 1, 26, 4),
    ("ld", 1, 26, 4),
    ("ld", 26, 1, 4),
    ("xor", 1, 26, 4),
    ("adc", 1, 26, 4),
    ("or", 1, 26, 4),
    ("add", 1, 26, 4),
    ("jp", 32794, 0, 4),
    ("call", 32794, 0, 4),
    ("ldw", 8, 26, 4),
    ("ldw", 26, 7, 4),
    ("sub", 1, 23, 3),
    ("cp", 1, 23, 3),
    ("sbc", 1, 23, 3),
    ("cpw", 7, 23, 3),
    ("and", 1, 23, 3),
    ("bcp", 1, 23, 3),
    ("ld", 1, 23, 3),
    ("ld", 23, 1, 3),
    ("xor", 1, 23, 3),
    ("adc", 1, 23, 3),
    ("or", 1, 23, 3),
    ("add", 1, 23, 3),
    ("jp", 32791, 0, 3),
    ("call", 32791, 0, 3),
    ("ldw", 8, 23, 3),
    ("ldw", 23, 7, 3),
    ("sub", 1, 11, 2),
    ("cp", 1, 11, 2),
    ("sbc", 1, 11, 2),
    ("cpw", 7, 11, 2),
    ("and", 1, 11, 2),
    ("bcp", 1, 11, 2),
    ("ld", 1, 11, 2),
    ("ld", 11, 1, 2),
    ("xor", 1, 11, 2),
    ("adc", 1, 11, 2),
    ("or", 1, 11, 2),
    ("add", 1, 11, 2),
    ("jp", 11, 0, 2),
    ("call", 32779, 0, 2),
    ("ldw", 8, 11, 2),
    ("ldw", 11, 7, 2),
];
const STM8_TABLE_91: [(&str, u16, u16, u8); 128] = [
    ("neg", 32, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 32, 0, 3),
    ("srl", 32, 0, 3),
    ("void", 0, 0, 0),
    ("rrc", 32, 0, 3),
    ("sra", 32, 0, 3),
    ("sll", 32, 0, 3),
    ("rlc", 32, 0, 3),
    ("dec", 32, 0, 3),
    ("void", 0, 0, 0),
    ("inc", 32, 0, 3),
    ("tnz", 32, 0, 3),
    ("swap", 32, 0, 3),
    ("clr", 32, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 34, 1, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 1, 34, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpw", 8, 29, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldw", 8, 29, 3),
    ("ldw", 29, 8, 3),
    ("sub", 1, 32, 3),
    ("cp", 1, 32, 3),
    ("sbc", 1, 32, 3),
    ("cpw", 7, 32, 3),
    ("and", 1, 32, 3),
    ("bcp", 1, 32, 3),
    ("ld", 1, 32, 3),
    ("ld", 32, 1, 3),
    ("xor", 1, 32, 3),
    ("adc", 1, 32, 3),
    ("or", 1, 32, 3),
    ("add", 1, 32, 3),
    ("jp", 32800, 0, 3),
    ("call", 32, 0, 3),
    ("ldw", 8, 32, 3),
    ("ldw", 32, 7, 3),
];
const STM8_TABLE_92: [(&str, u16, u16, u8); 176] = [
    ("neg", 29, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 29, 0, 3),
    ("srl", 29, 0, 3),
    ("void", 0, 0, 0),
    ("rrc", 29, 0, 3),
    ("sra", 29, 0, 3),
    ("sll", 29, 0, 3),
    ("rlc", 29, 0, 3),
    ("dec", 29, 0, 3),
    ("void", 0, 0, 0),
    ("inc", 29, 0, 3),
    ("tnz", 29, 0, 3),
    ("swap", 29, 0, 3),
    ("clr", 29, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("neg", 31, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("cpl", 31, 0, 3),
    ("srl", 31, 0, 3),
    ("void", 0, 0, 0),
    ("rrc", 31, 0, 3),
    ("sra", 31, 0, 3),
    ("sll", 31, 0, 3),
    ("rlc", 31, 0, 3),
    ("dec", 31, 0, 3),
    ("void", 0, 0, 0),
    ("inc", 31, 0, 3),
    ("tnz", 31, 0, 3),
    ("swap", 31, 0, 3),
    ("clr", 31, 0, 3),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("callf", 32798, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 33, 1, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("jpf", 32798, 0, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 1, 33, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("ldf", 1, 30, 4),
    ("ldf", 30, 1, 4),
    ("void", 0, 0, 0),
    ("void", 0, 0, 0),
    ("sub", 1, 29, 3),
    ("cp", 1, 29, 3),
    ("sbc", 1, 29, 3),
    ("cpw", 7, 29, 3),
    ("and", 1, 29, 3),
    ("bcp", 1, 29, 3),
    ("ld", 1, 29, 3),
    ("ld", 29, 1, 3),
    ("xor", 1, 29, 3),
    ("adc", 1, 29, 3),
    ("or", 1, 29, 3),
    ("add", 1, 29, 3),
    ("jp", 29, 0, 3),
    ("call", 32797, 0, 3),
    ("ldw", 7, 29, 3),
    ("ldw", 29, 7, 3),
    ("sub", 1, 31, 3),
    ("cp", 1, 31, 3),
    ("sbc", 1, 31, 3),
    ("cpw", 8, 31, 3),
    ("and", 1, 31, 3),
    ("bcp", 1, 31, 3),
    ("ld", 1, 31, 3),
    ("ld", 31, 1, 3),
    ("xor", 1, 31, 3),
    ("adc", 1, 31, 3),
    ("or", 1, 31, 3),
    ("add", 1, 31, 3),
    ("jp", 31, 0, 3),
    ("call", 32799, 0, 3),
    ("ldw", 7, 31, 3),
    ("ldw", 31, 8, 3),
];

fn decode_dalvik(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let op = bytes[0];
    let (name, len, fmt) = DALVIK_OPS[op as usize];
    let len = len as usize;
    if len > bytes.len() {
        return Ok(invalid_insn(base, bytes, 1));
    }
    // Payload pseudo-ops (00 01/02/03): a complete payload header
    // makes the reference set op size 0 (len is zeroed before the
    // size computation), so rasm2 prints a one-byte invalid; a
    // truncated header leaves the two-byte invalid.
    if op == 0 && matches!(bytes[1], 1..=3) {
        let complete = if bytes[1] == 2 {
            bytes.len() > 3
        } else {
            bytes.len() > 7
        };
        return Ok(invalid_insn(base, bytes, if complete { 1 } else { 2 }));
    }
    let b = |i: usize| bytes[i];
    let le16 = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
    let le32 = |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    let addr = |off: i64| format!("0x{:08x}", base.wrapping_add(off as u64));
    let hashx = |v: i32| {
        if v == 0 {
            "0".to_string()
        } else {
            format!("0x{:x}", v as u32)
        }
    };
    let regs = |count: u8, max: u8, first: &[u8]| -> String {
        // {vC, vD, vE, vF, vG} nibble list shared by the invoke forms.
        let all = [
            first[0] & 0x0f,
            first[0] >> 4,
            first[1] & 0x0f,
            first[1] >> 4,
            b(1) & 0x0f,
        ];
        match count {
            1..=5 if count <= max => format!(
                "{{{}}}",
                all[..count as usize]
                    .iter()
                    .map(|r| format!("v{r}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => "{}".to_string(),
        }
    };
    let text = match fmt {
        1 => name.to_string(),
        2 => format!("{name} v{}, v{}", b(1) & 0x0f, b(1) >> 4),
        3 => format!("{name} v{}, {}", b(1) & 0x0f, (b(1) as i8) >> 4),
        4 => format!("{name} v{}", b(1)),
        5 => format!("{name} {}", addr((b(1) as i8 as i64) * 2)),
        6 => format!("{name} v{}, thing+{}", b(1), le16(2)),
        7 => format!("{name} {}", addr((le16(2) as i16 as i64) * 2)),
        8 => format!("{name} v{}, v{}", b(1), le16(2)),
        9 => format!("{name} v{}, {}", b(1), addr((le16(2) as i16 as i64) * 2)),
        10 => {
            let v = le16(2);
            if v == 0 {
                format!("{name} v{}, 0000", b(1))
            } else {
                format!("{name} v{}, 0x{v:02x}", b(1))
            }
        }
        11 => {
            let v = (b(2) as u32) << 16 | (b(3) as u32) << 24;
            if op == 0x19 {
                format!("{name} v{}:v{}, 0x{v:08x}", b(1), b(1) as u16 + 1)
            } else {
                format!("{name} v{}, 0x{v:08x}", b(1))
            }
        }
        12 => {
            let kind = match op {
                0x1a => "string",
                0x1c | 0x1f | 0x22 => "class",
                _ => "field",
            };
            format!("{name} v{}, {kind}+{}", b(1), le16(2))
        }
        13 => format!("{name} v{}, v{}, v{}", b(1), b(2), b(3)),
        14 => format!("{name} v{}, v{}, {}", b(1), b(2), hashx(b(3) as i8 as i32)),
        15 => format!(
            "{name} v{}, v{}, {}",
            b(1) & 0x0f,
            b(1) >> 4,
            addr((le16(2) as i16 as i64) * 2)
        ),
        16 => format!(
            "{name} v{}, v{}, {}",
            b(1) & 0x0f,
            b(1) >> 4,
            hashx(le16(2) as i16 as i32)
        ),
        17 => {
            let kind = if matches!(op, 0x20 | 0x23) {
                "class"
            } else {
                "field"
            };
            format!(
                "{name} v{}, v{}, {kind}+{}",
                b(1) & 0x0f,
                b(1) >> 4,
                le16(2)
            )
        }
        18 => format!(
            "{name} v{}, v{}, [obj+{:04x}]",
            b(1) & 0x0f,
            b(1) >> 4,
            le16(2)
        ),
        19 => format!("{name} v{}, v{}", le16(2), le16(4)),
        20 => format!("{name} {}", addr((le32(2) as i32).wrapping_mul(2) as i64)),
        21 => format!(
            "{name} v{}, {}",
            b(1),
            addr(((le32(2) as i32).wrapping_mul(2).wrapping_add(8)) as i64)
        ),
        22 => {
            if op == 0x17 {
                format!("{name} v{}:v{}, 0x{:08x}", b(1), b(1) as u16 + 1, le32(2))
            } else {
                format!("{name} v{}, 0x{:08x}", b(1), le32(2))
            }
        }
        23 => format!("{name} v{}, string+{}", b(1), le32(2) as i32),
        24 => {
            let kind = match op {
                0x24 => "class",
                0xfc => "call_site",
                _ => "method",
            };
            format!(
                "{name} {}, {kind}+{}",
                regs(b(1) >> 4, 5, &bytes[4..6]),
                le16(2)
            )
        }
        25 => format!(
            "{name} {}, [{:04x}]",
            regs(b(1) >> 4, 4, &bytes[4..6]),
            le16(2)
        ),
        27 => {
            let kind = match op {
                0x25 => "class",
                0xfd => "call_site",
                _ => "method",
            };
            format!(
                "{name} {{v{}..v{}}}, {kind}+{}",
                le16(4),
                le16(4) as i32 + b(1) as i32 - 1,
                le16(2)
            )
        }
        28 | 31 => format!(
            "{name} {{v{}..v{}}}, [{:04x}]",
            le16(4),
            le16(4) as i32 + b(1) as i32 - 1,
            le16(2)
        ),
        30 => format!(
            "{name} {}, [{:04x}]",
            regs(b(1) & 0x0f, 4, &bytes[4..6]),
            le16(2)
        ),
        32 => {
            let v = u64::from_le_bytes([b(2), b(3), b(4), b(5), b(6), b(7), b(8), b(9)]);
            format!("{name} v{}:v{}, 0x{v:x}", b(1), b(1) as u16 + 1)
        }
        33 => {
            let count = b(1) >> 4;
            let list = if (1..=5).contains(&count) {
                regs(count, 5, &bytes[4..6])
            } else {
                format!("{}", b(4) & 0x0f)
            };
            format!("{name} {list}, method+{}, proto+{}", le16(2), le16(6))
        }
        34 => format!(
            "{name} {{v{}..v{}}}, method+{}, proto+{}",
            le16(4),
            le16(4) as i32 + b(1) as i32 - 1,
            le16(2),
            le16(6)
        ),
        // fmt00 and the unused opt formats print invalid, size 2.
        _ => return Ok(invalid_insn(base, bytes, 2)),
    };
    Ok(split_insn(base, bytes, len, text))
}

fn decode_stm8(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    // The reference reads operand bytes past the end of a truncated
    // instruction from a zero-padded buffer.
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let (ins, oc): ((&str, u16, u16, u8), [u8; 6]) = match bytes[0] {
        0x72 => (
            STM8_TABLE_72[b(1) as usize],
            [0x72, b(1), b(2), b(3), b(4), b(5)],
        ),
        0x90 => (
            STM8_TABLE_90[b(1) as usize],
            [0x90, b(1), b(2), b(3), b(4), b(5)],
        ),
        0x91 if (0x60..=0xdf).contains(&b(1)) => (
            STM8_TABLE_91[(b(1) - 0x60) as usize],
            [0x91, b(1), b(2), b(3), b(4), b(5)],
        ),
        0x92 if (0x30..=0xdf).contains(&b(1)) => (
            STM8_TABLE_92[(b(1) - 0x30) as usize],
            [0x92, b(1), b(2), b(3), b(4), b(5)],
        ),
        0x91 | 0x92 => return Ok(invalid_insn(base, bytes, 1)),
        op => (STM8_TABLE[op as usize], [0, op, b(1), b(2), b(3), b(4)]),
    };
    let (name, des, src, size) = ins;
    if size == 0 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let noderef = des & 0x8000 != 0;
    let operand = |code: u16, first: bool| -> String {
        let sep = if first { " " } else { ", " };
        let mem = |s: String, plain: bool| {
            if plain {
                format!("{sep}{s}")
            } else {
                format!("{sep}[{s}]")
            }
        };
        let rel = |at: usize| {
            format!(
                "0x{:08x}",
                (base as u32)
                    .wrapping_add(size as u32)
                    .wrapping_add(oc[at] as i8 as i32 as u32)
            )
        };
        match code & 0xff {
            0 => String::new(),
            1 => format!("{sep}a"),
            2 => format!("{sep}xl"),
            3 => format!("{sep}yl"),
            4 => format!("{sep}xh"),
            5 => format!("{sep}yh"),
            6 => format!("{sep}cc"),
            7 => format!("{sep}x"),
            8 => format!("{sep}y"),
            9 => format!("{sep}sp"),
            10 => format!("{sep}[x]"),
            11 => format!("{sep}[y]"),
            12 => format!("{sep}0x{:02x}", oc[2]),
            13 => format!("{sep}0x{:02x}{:02x}", oc[2], oc[3]),
            14 => mem(format!("0x{:02x}", oc[2]), first && noderef),
            15 => mem(format!("0x{:02x}", oc[3]), first && noderef),
            16 => mem(format!("0x{:02x}{:02x}", oc[2], oc[3]), first && noderef),
            17 => mem(format!("0x{:02x}{:02x}", oc[3], oc[4]), first && noderef),
            18 => mem(format!("0x{:02x}{:02x}", oc[4], oc[5]), first && noderef),
            19 => format!("{sep}[0x{:02x}{:02x}{:02x}]", oc[2], oc[3], oc[4]),
            20 => mem(rel(2), !first || noderef),
            21 => mem(rel(4), !first),
            22 => format!("{sep}[x + 0x{:02x}]", oc[2]),
            23 => format!("{sep}[y + 0x{:02x}]", oc[2]),
            24 => format!("{sep}[sp + 0x{:02x}]", oc[2]),
            25 => format!("{sep}[x + 0x{:02x}{:02x}]", oc[2], oc[3]),
            26 => format!("{sep}[y + 0x{:02x}{:02x}]", oc[2], oc[3]),
            27 => format!("{sep}[x + 0x{:02x}{:02x}{:02x}]", oc[2], oc[3], oc[4]),
            28 => format!("{sep}[y + 0x{:02x}{:02x}{:02x}]", oc[2], oc[3], oc[4]),
            29 => mem(format!("0x{:02x}", oc[2]), first && noderef),
            30 => mem(format!("0x{:02x}{:02x}", oc[2], oc[3]), !first && noderef),
            31 => format!("{sep}[(0x{:02x}) + x]", oc[2]),
            32 => format!("{sep}[(0x{:02x}) + y]", oc[2]),
            33 => format!("{sep}[(0x{:02x}{:02x}) + x]", oc[2], oc[3]),
            34 => format!("{sep}[(0x{:02x}{:02x}) + y]", oc[2], oc[3]),
            35 => {
                let bit = (oc[1] & 0x0f) >> 1;
                if first {
                    format!("{sep}[0x{:02x}{:02x}], {bit}", oc[2], oc[3])
                } else {
                    format!("{sep}0x{:02x}{:02x}, {bit}", oc[2], oc[3])
                }
            }
            _ => String::new(),
        }
    };
    let text = format!("{name}{}{}", operand(des, true), operand(src, false));
    Ok(split_insn(base, bytes, size as usize, text))
}

fn decode_h8300(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    // Operand bytes past a truncated instruction read as zero.
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let (op, x) = (bytes[0], bytes[1]);
    let be16 = ((b(2) as u16) << 8) | b(3) as u16;
    let r8 = |v: u8| format!("r{}{}", v & 7, if v & 8 != 0 { 'l' } else { 'h' });
    let hi8 = |v: u8| format!("r{}{}", (v >> 4) & 7, if v & 0x80 != 0 { 'l' } else { 'h' });
    // commands[] from h8300_disas.c, by opcode byte.
    let cmd: Option<&str> = match op {
        0x00 => Some("nop"),
        0x01 => Some("sleep"),
        0x02 => Some("stc"),
        0x03 | 0x07 => Some("ldc"),
        0x04 => Some("orc"),
        0x05 => Some("xorc"),
        0x06 => Some("andc"),
        0x08 => Some("add.b"),
        0x09 => Some("add.w"),
        0x0a => Some("inc"),
        0x0b => Some("adds"),
        0x0c => Some("mov.b"),
        0x0d => Some("mov.w"),
        0x0e => Some("addx"),
        0x0f => Some("daa"),
        0x10 => Some("shal"),
        0x11 => Some("shar"),
        0x12 => Some("rotl"),
        0x13 => Some("rotr"),
        0x14 => Some("or"),
        0x15 => Some("xor"),
        0x16 => Some("and"),
        0x17 => Some("neg"),
        0x18 => Some("sub.b"),
        0x19 => Some("sub.w"),
        0x1a => Some("dec"),
        0x1b => Some("subs"),
        0x1c => Some("cmp.b"),
        0x1d => Some("cmp.w"),
        0x1e => Some("subx"),
        0x1f => Some("das"),
        0x40..=0x4f => Some(
            [
                "bra", "brn", "bhi", "bls", "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi",
                "bge", "blt", "bgt", "ble",
            ][(op - 0x40) as usize],
        ),
        0x50 => Some("mulxu"),
        0x51 => Some("divxu"),
        0x54 => Some("rts"),
        0x55 => Some("bsr"),
        0x56 => Some("rte"),
        0x59..=0x5b => Some("jmp"),
        0x5d..=0x5f => Some("jsr"),
        0x60 | 0x70 => Some("bset"),
        0x61 | 0x71 => Some("bnot"),
        0x62 | 0x72 => Some("bclr"),
        0x63 | 0x73 => Some("btst"),
        0x67 => Some(if x & 0x80 != 0 { "bist" } else { "bst" }),
        0x68 | 0x6a | 0x6c | 0x6e => Some("mov.b"),
        0x69 | 0x6b | 0x6d | 0x6f | 0x79 => Some("mov.w"),
        0x74 => Some(if x & 0x80 != 0 { "bior" } else { "bor" }),
        0x75 => Some(if x & 0x80 != 0 { "bixor" } else { "bxor" }),
        0x76 => Some(if x & 0x80 != 0 { "biand" } else { "band" }),
        0x77 => Some(if x & 0x80 != 0 { "bild" } else { "bld" }),
        0x7b => Some("eepmov"),
        0x7c..=0x7f => Some("biand"),
        _ => None,
    };
    // 4-bit opcode forms first.
    let four = match op >> 4 {
        0x2 => Some(format!("mov.b @0x{x:x}:8,{}", r8(op))),
        0x3 => Some(format!("mov.b {},@0x{x:x}:8", r8(op))),
        0x8 => Some(format!("add.b #0x{x:x}:8,{}", r8(op))),
        0x9 => Some(format!("addx #0x{x:x}:8,{}", r8(op))),
        0xa => Some(format!("cmp.b #0x{x:x}:8,{}", r8(op))),
        0xb => Some(format!("subx #0x{x:x}:8,{}", r8(op))),
        0xc => Some(format!("or #0x{x:x}:8,{}", r8(op))),
        0xd => Some(format!("xor #0x{x:x}:8,{}", r8(op))),
        0xe => Some(format!("and #0x{x:x}:8,{}", r8(op))),
        0xf => Some(format!("mov.b #0x{x:x}:8,{}", r8(op))),
        _ => None,
    };
    if let Some(text) = four {
        return Ok(split_insn(base, bytes, 2, text));
    }
    let Some(name) = cmd else {
        return Ok(invalid_insn(base, bytes, 1));
    };
    let (text, size): (String, usize) = match op {
        0x06 => (format!("{name} #0x{x:x}:8,ccr"), 2),
        0x0b | 0x1b => (
            format!("{name} #{},r{}", if x & 0x80 != 0 { 2 } else { 1 }, x & 7),
            2,
        ),
        0x09 | 0x1d | 0x0d | 0x19 => (format!("{name} r{},r{}", x >> 4, x & 7), 2),
        0x67 | 0x72 | 0x73 | 0x74 | 0x75 | 0x76 | 0x77 | 0x70 | 0x71 => {
            (format!("{name} #0x{:x}:3,{}", (x >> 4) & 7, r8(x)), 2)
        }
        0x16 | 0x08 | 0x62 | 0x18 | 0x1e | 0x0e | 0x15 | 0x61 | 0x60 | 0x1c | 0x0c | 0x63
        | 0x14 => (format!("{name} {},{}", hi8(x), r8(x)), 2),
        0x7d | 0x7f => {
            // Bit forms: register forms (third byte 0x60-0x62) and
            // immediate forms (0x67/0x70-0x72, plus 0x75 for 0x7d).
            let name = match b(2) {
                0x60 | 0x70 => "bset",
                0x61 | 0x71 => "bnot",
                0x62 | 0x72 => "bclr",
                0x67 => {
                    if b(3) & 0x80 != 0 {
                        "bist"
                    } else {
                        "bst"
                    }
                }
                0x75 if op == 0x7d => {
                    if b(3) & 0x80 != 0 {
                        "bixor"
                    } else {
                        "bxor"
                    }
                }
                _ => return Ok(invalid_insn(base, bytes, 1)),
            };
            let src = if matches!(b(2), 0x60..=0x62) {
                hi8(b(3))
            } else {
                format!("#0x{:x}:3", (b(3) >> 4) & 7)
            };
            if op == 0x7d {
                (format!("{name} {src},@r{}", x >> 4), 4)
            } else {
                (format!("{name} {src},@0x{x:x}:8"), 4)
            }
        }
        0x7c | 0x7e => {
            // decode_opcode renames from the third byte.
            let name = match b(2) {
                0x74 => {
                    if b(3) & 0x80 != 0 {
                        "bior"
                    } else {
                        "bor"
                    }
                }
                0x76 => {
                    if b(3) & 0x80 != 0 {
                        "biand"
                    } else {
                        "band"
                    }
                }
                0x77 => {
                    if b(3) & 0x80 != 0 {
                        "bild"
                    } else {
                        "bld"
                    }
                }
                0x67 => {
                    if b(3) & 0x80 != 0 {
                        "bist"
                    } else {
                        "bst"
                    }
                }
                0x75 => {
                    if b(3) & 0x80 != 0 {
                        "bixor"
                    } else {
                        "bxor"
                    }
                }
                0x60 | 0x70 => "bset",
                0x61 | 0x71 => "bnot",
                _ => name,
            };
            if op == 0x7c {
                (format!("{name} #0x{:x}:3,@r{}", (b(3) >> 4) & 7, x >> 4), 4)
            } else {
                (format!("{name} #0x{:x}:3,@0x{x:x}:8", (b(3) >> 4) & 7), 4)
            }
        }
        0x55 => (format!("{name} .{}", x as i8), 2),
        0x00 => (format!("{name} "), 2),
        0x0f | 0x1f | 0x1a | 0x0a | 0x17 | 0x12 | 0x13 | 0x10 | 0x11 => {
            let name = if x >> 4 == 0 {
                match op {
                    0x17 => "not",
                    0x12 => "rotxl",
                    0x13 => "rotxr",
                    0x10 => "shll",
                    0x11 => "shlr",
                    _ => name,
                }
            } else {
                name
            };
            (format!("{name} {}", r8(x)), 2)
        }
        0x51 | 0x50 => (format!("{name} {},r{}", hi8(x), x & 7), 2),
        0x7b => (format!("{name} "), 4),
        0x54 | 0x56 => (format!("{name} "), 2),
        // sleep goes through decode_eepmov, which returns 4.
        0x01 => (format!("{name} "), 4),
        0x59 | 0x5d => (format!("{name} @r{}", (x >> 4) & 7), 2),
        0x5a | 0x5e => (format!("{name} @0x{be16:x}:16"), 4),
        0x5b | 0x5f | 0x40..=0x4f => (format!("{name} @@0x{x:x}:8"), 2),
        0x04 | 0x03 | 0x07 | 0x02 | 0x05 => {
            let ops = if matches!(op, 0x07 | 0x05 | 0x04) {
                format!("#0x{x:x}:8,ccr")
            } else if op == 0x03 {
                format!("{},ccr", r8(x))
            } else {
                format!("ccr,{}", r8(x))
            };
            (format!("{name} {ops}"), 2)
        }
        0x79 => (format!("{name} #0x{be16:x}:16,r{}", x & 7), 4),
        0x69 => {
            if x & 0x80 != 0 {
                (format!("{name} r{},@r{}", x & 7, (x >> 4) & 7), 2)
            } else {
                (format!("{name} @r{},r{}", (x >> 4) & 7, x & 7), 2)
            }
        }
        0x6f => {
            if x & 0x80 != 0 {
                (
                    format!("{name} r{},@(0x{be16:x}:16,r{})", x & 7, (x >> 4) & 7),
                    4,
                )
            } else {
                (
                    format!("{name} @(0x{be16:x}:16,r{}),r{}", (x >> 4) & 7, x & 7),
                    4,
                )
            }
        }
        0x6d => {
            if matches!(x >> 4, 7 | 0xf) {
                (
                    format!("{} r{}", if x >> 4 == 7 { "pop" } else { "push" }, x & 7),
                    2,
                )
            } else if x & 0x80 != 0 {
                (format!("{name} r{},@-r{}", x & 7, (x >> 4) & 7), 2)
            } else {
                (format!("{name} @r{}+,r{}", (x >> 4) & 7, x & 7), 2)
            }
        }
        0x6b => {
            if x & 0x80 != 0 {
                (format!("{name} r{},@0x{be16:x}:16", x & 7), 4)
            } else {
                (format!("{name} @0x{be16:x}:16,r{}", x & 7), 4)
            }
        }
        0x68 => {
            if x & 0x80 != 0 {
                (format!("{name} {},@r{}", r8(x), (x >> 4) & 7), 2)
            } else {
                (format!("{name} @r{},{}", (x >> 4) & 7, r8(x)), 2)
            }
        }
        0x6e => {
            if x & 0x80 != 0 {
                (
                    format!("{name} {},@(0x{be16:x}:16,r{})", r8(x), (x >> 4) & 7),
                    4,
                )
            } else {
                (
                    format!("{name} @(0x{be16:x}:16,r{}),{}", (x >> 4) & 7, r8(x)),
                    4,
                )
            }
        }
        0x6c => {
            if x & 0x80 != 0 {
                (format!("{name} {},@-r{}", r8(x), (x >> 4) & 7), 2)
            } else {
                (format!("{name} @r{}+,{}", (x >> 4) & 7, r8(x)), 2)
            }
        }
        0x6a => {
            let name = match x >> 4 {
                4 => "movfpe",
                0xc => "movtpe",
                _ => name,
            };
            if x & 0x80 != 0 {
                (format!("{name} {},@0x{be16:x}:16", r8(x)), 4)
            } else {
                (format!("{name} @0x{be16:x}:16,{}", r8(x)), 4)
            }
        }
        _ => return Ok(invalid_insn(base, bytes, 2)),
    };
    // Operand-less forms keep the reference's trailing space
    // ("nop "): split_insn would drop it, so build directly.
    if text.ends_with(' ') {
        return Ok(Instruction::new(
            base,
            bytes[..size.min(bytes.len())].to_vec(),
            text,
            String::new(),
        ));
    }
    Ok(split_insn(base, bytes, size, text))
}

// ---- avr / bpf.mr / dalvik.ns (round 42) ----
// avr: libr/arch/p/avr/{avr_instructionset.c,avr_disasm.c,format.c,
// disasm.c} port. Table order matters (simplified forms first,
// .word last); .word and truncated long forms print invalid, the
// latter advancing one byte like the reference rasm2 loop.
// Operand type codes follow enum AVR_Operand_Types.
type AvrOp = (&'static str, u16, u8, [u16; 2], [u8; 2]);
const AVR_OPS: &[AvrOp] = &[
    ("break", 0x9598, 0, [0x0000, 0x0000], [0, 0]),
    ("clc", 0x9488, 0, [0x0000, 0x0000], [0, 0]),
    ("clh", 0x94d8, 0, [0x0000, 0x0000], [0, 0]),
    ("cli", 0x94f8, 0, [0x0000, 0x0000], [0, 0]),
    ("cln", 0x94a8, 0, [0x0000, 0x0000], [0, 0]),
    ("cls", 0x94c8, 0, [0x0000, 0x0000], [0, 0]),
    ("clt", 0x94e8, 0, [0x0000, 0x0000], [0, 0]),
    ("clv", 0x94b8, 0, [0x0000, 0x0000], [0, 0]),
    ("clz", 0x9498, 0, [0x0000, 0x0000], [0, 0]),
    ("eicall", 0x9519, 0, [0x0000, 0x0000], [0, 0]),
    ("eijmp", 0x9419, 0, [0x0000, 0x0000], [0, 0]),
    ("elpm", 0x95d8, 0, [0x0000, 0x0000], [0, 0]),
    ("icall", 0x9509, 0, [0x0000, 0x0000], [0, 0]),
    ("ijmp", 0x9409, 0, [0x0000, 0x0000], [0, 0]),
    ("lpm", 0x95c8, 0, [0x0000, 0x0000], [0, 0]),
    ("nop", 0x0000, 0, [0x0000, 0x0000], [0, 0]),
    ("ret", 0x9508, 0, [0x0000, 0x0000], [0, 0]),
    ("reti", 0x9518, 0, [0x0000, 0x0000], [0, 0]),
    ("sec", 0x9408, 0, [0x0000, 0x0000], [0, 0]),
    ("seh", 0x9458, 0, [0x0000, 0x0000], [0, 0]),
    ("sei", 0x9478, 0, [0x0000, 0x0000], [0, 0]),
    ("sen", 0x9428, 0, [0x0000, 0x0000], [0, 0]),
    ("ses", 0x9448, 0, [0x0000, 0x0000], [0, 0]),
    ("set", 0x9468, 0, [0x0000, 0x0000], [0, 0]),
    ("sev", 0x9438, 0, [0x0000, 0x0000], [0, 0]),
    ("sez", 0x9418, 0, [0x0000, 0x0000], [0, 0]),
    ("sleep", 0x9588, 0, [0x0000, 0x0000], [0, 0]),
    ("spm", 0x95e8, 0, [0x0000, 0x0000], [0, 0]),
    ("spm", 0x95f8, 1, [0x0000, 0x0000], [23, 0]),
    ("wdr", 0x95a8, 0, [0x0000, 0x0000], [0, 0]),
    ("des", 0x940b, 1, [0x00f0, 0x0000], [11, 0]),
    ("asr", 0x9405, 1, [0x01f0, 0x0000], [2, 0]),
    ("bclr", 0x9488, 1, [0x0070, 0x0000], [13, 0]),
    ("brcc", 0xf400, 1, [0x03f8, 0x0000], [6, 0]),
    ("brcs", 0xf000, 1, [0x03f8, 0x0000], [6, 0]),
    ("breq", 0xf001, 1, [0x03f8, 0x0000], [6, 0]),
    ("brge", 0xf404, 1, [0x03f8, 0x0000], [6, 0]),
    ("brhc", 0xf405, 1, [0x03f8, 0x0000], [6, 0]),
    ("brhs", 0xf005, 1, [0x03f8, 0x0000], [6, 0]),
    ("brid", 0xf407, 1, [0x03f8, 0x0000], [6, 0]),
    ("brie", 0xf007, 1, [0x03f8, 0x0000], [6, 0]),
    ("brlo", 0xf000, 1, [0x03f8, 0x0000], [6, 0]),
    ("brlt", 0xf004, 1, [0x03f8, 0x0000], [6, 0]),
    ("brmi", 0xf002, 1, [0x03f8, 0x0000], [6, 0]),
    ("brne", 0xf401, 1, [0x03f8, 0x0000], [6, 0]),
    ("brpl", 0xf402, 1, [0x03f8, 0x0000], [6, 0]),
    ("brsh", 0xf400, 1, [0x03f8, 0x0000], [6, 0]),
    ("brtc", 0xf406, 1, [0x03f8, 0x0000], [6, 0]),
    ("brts", 0xf006, 1, [0x03f8, 0x0000], [6, 0]),
    ("brvc", 0xf403, 1, [0x03f8, 0x0000], [6, 0]),
    ("brvs", 0xf003, 1, [0x03f8, 0x0000], [6, 0]),
    ("bset", 0x9408, 1, [0x0070, 0x0000], [13, 0]),
    ("call", 0x940e, 1, [0x01f1, 0x0000], [8, 0]),
    ("clr", 0x2400, 1, [0x01f0, 0x020f], [2, 1]),
    ("com", 0x9400, 1, [0x01f0, 0x0000], [2, 0]),
    ("dec", 0x940a, 1, [0x01f0, 0x0000], [2, 0]),
    ("inc", 0x9403, 1, [0x01f0, 0x0000], [2, 0]),
    ("jmp", 0x940c, 1, [0x01f1, 0x0000], [8, 0]),
    ("lpm", 0x9004, 2, [0x01f0, 0x0000], [2, 22]),
    ("lpm", 0x9005, 2, [0x01f0, 0x0000], [2, 23]),
    ("lsl", 0x0c00, 1, [0x01f0, 0x020f], [2, 1]),
    ("lsr", 0x9406, 1, [0x01f0, 0x0000], [2, 0]),
    ("neg", 0x9401, 1, [0x01f0, 0x0000], [2, 0]),
    ("pop", 0x900f, 1, [0x01f0, 0x0000], [2, 0]),
    ("xch", 0x9204, 2, [0x0000, 0x01f0], [22, 2]),
    ("las", 0x9205, 2, [0x0000, 0x01f0], [22, 2]),
    ("lac", 0x9206, 2, [0x0000, 0x01f0], [22, 2]),
    ("lat", 0x9207, 2, [0x0000, 0x01f0], [22, 2]),
    ("push", 0x920f, 1, [0x01f0, 0x0000], [2, 0]),
    ("rcall", 0xd000, 1, [0x0fff, 0x0000], [7, 0]),
    ("rjmp", 0xc000, 1, [0x0fff, 0x0000], [7, 0]),
    ("rol", 0x1c00, 1, [0x01f0, 0x020f], [2, 1]),
    ("ror", 0x9407, 1, [0x01f0, 0x0000], [2, 0]),
    ("ser", 0xef0f, 1, [0x00f0, 0x0000], [3, 0]),
    ("swap", 0x9402, 1, [0x01f0, 0x0000], [2, 0]),
    ("tst", 0x2000, 1, [0x01f0, 0x020f], [2, 1]),
    ("adc", 0x1c00, 2, [0x01f0, 0x020f], [2, 2]),
    ("add", 0x0c00, 2, [0x01f0, 0x020f], [2, 2]),
    ("adiw", 0x9600, 2, [0x0030, 0x00cf], [5, 10]),
    ("and", 0x2000, 2, [0x01f0, 0x020f], [2, 2]),
    ("andi", 0x7000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("bld", 0xf800, 2, [0x01f0, 0x0007], [2, 13]),
    ("brbc", 0xf400, 2, [0x0007, 0x03f8], [13, 6]),
    ("brbs", 0xf000, 2, [0x0007, 0x03f8], [13, 6]),
    ("bst", 0xfa00, 2, [0x01f0, 0x0007], [2, 13]),
    ("cbi", 0x9800, 2, [0x00f8, 0x0007], [9, 13]),
    ("cbr", 0x7000, 2, [0x00f0, 0x0f0f], [3, 12]),
    ("cp", 0x1400, 2, [0x01f0, 0x020f], [2, 2]),
    ("cpc", 0x0400, 2, [0x01f0, 0x020f], [2, 2]),
    ("cpi", 0x3000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("cpse", 0x1000, 2, [0x01f0, 0x020f], [2, 2]),
    ("elpm", 0x9006, 2, [0x01f0, 0x0000], [2, 22]),
    ("elpm", 0x9007, 2, [0x01f0, 0x0000], [2, 23]),
    ("eor", 0x2400, 2, [0x01f0, 0x020f], [2, 2]),
    ("fmul", 0x0308, 2, [0x0070, 0x0007], [3, 3]),
    ("fmuls", 0x0380, 2, [0x0070, 0x0007], [3, 3]),
    ("fmulsu", 0x0388, 2, [0x0070, 0x0007], [3, 3]),
    ("in", 0xb000, 2, [0x01f0, 0x060f], [2, 9]),
    ("ld", 0x900c, 2, [0x01f0, 0x0000], [2, 15]),
    ("ld", 0x900d, 2, [0x01f0, 0x0000], [2, 16]),
    ("ld", 0x900e, 2, [0x01f0, 0x0000], [2, 17]),
    ("ld", 0x8008, 2, [0x01f0, 0x0000], [2, 18]),
    ("ld", 0x9009, 2, [0x01f0, 0x0000], [2, 19]),
    ("ld", 0x900a, 2, [0x01f0, 0x0000], [2, 20]),
    ("ld", 0x8000, 2, [0x01f0, 0x0000], [2, 22]),
    ("ld", 0x9001, 2, [0x01f0, 0x0000], [2, 23]),
    ("ld", 0x9002, 2, [0x01f0, 0x0000], [2, 24]),
    ("ldd", 0x8008, 2, [0x01f0, 0x2c07], [2, 21]),
    ("ldd", 0x8000, 2, [0x01f0, 0x2c07], [2, 25]),
    ("ldi", 0xe000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("std", 0x8208, 2, [0x2c07, 0x01f0], [21, 2]),
    ("std", 0x8200, 2, [0x2c07, 0x01f0], [25, 2]),
    ("lds", 0x9000, 2, [0x01f0, 0x0000], [2, 8]),
    ("lds", 0xA000, 2, [0x00f0, 0x070f], [3, 10]),
    ("mov", 0x2c00, 2, [0x01f0, 0x020f], [2, 2]),
    ("movw", 0x0100, 2, [0x00f0, 0x000f], [4, 4]),
    ("mul", 0x9c00, 2, [0x01f0, 0x020f], [2, 2]),
    ("muls", 0x0200, 2, [0x00f0, 0x000f], [3, 3]),
    ("mulsu", 0x0300, 2, [0x0070, 0x0007], [3, 3]),
    ("or", 0x2800, 2, [0x01f0, 0x020f], [2, 2]),
    ("ori", 0x6000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("out", 0xb800, 2, [0x060f, 0x01f0], [9, 2]),
    ("sbc", 0x0800, 2, [0x01f0, 0x020f], [2, 2]),
    ("sbci", 0x4000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("sbi", 0x9a00, 2, [0x00f8, 0x0007], [9, 13]),
    ("sbic", 0x9900, 2, [0x00f8, 0x0007], [9, 13]),
    ("sbis", 0x9b00, 2, [0x00f8, 0x0007], [9, 13]),
    ("sbiw", 0x9700, 2, [0x0030, 0x00cf], [5, 10]),
    ("sbr", 0x6000, 2, [0x00f0, 0x0f0f], [3, 10]),
    ("sbrc", 0xfc00, 2, [0x01f0, 0x0007], [2, 13]),
    ("sbrs", 0xfe00, 2, [0x01f0, 0x0007], [2, 13]),
    ("st", 0x920c, 2, [0x0000, 0x01f0], [15, 2]),
    ("st", 0x920d, 2, [0x0000, 0x01f0], [16, 2]),
    ("st", 0x920e, 2, [0x0000, 0x01f0], [17, 2]),
    ("st", 0x8208, 2, [0x0000, 0x01f0], [18, 2]),
    ("st", 0x9209, 2, [0x0000, 0x01f0], [19, 2]),
    ("st", 0x920a, 2, [0x0000, 0x01f0], [20, 2]),
    ("st", 0x8200, 2, [0x0000, 0x01f0], [22, 2]),
    ("st", 0x9201, 2, [0x0000, 0x01f0], [23, 2]),
    ("st", 0x9202, 2, [0x0000, 0x01f0], [24, 2]),
    ("sts", 0x9200, 2, [0x0000, 0x01f0], [8, 2]),
    ("sts", 0xA800, 2, [0x070f, 0x00f0], [10, 3]),
    ("sub", 0x1800, 2, [0x01f0, 0x020f], [2, 2]),
    ("subi", 0x5000, 2, [0x00f0, 0x0f0f], [3, 10]),
    (".word", 0x0000, 1, [0xFFFF, 0x0000], [14, 0]),
];
fn avr_extract(data: u16, mask: u16) -> i32 {
    let mut result = 0u16;
    let mut j = 0;
    for i in 0..16 {
        if mask & (1 << i) != 0 {
            if data & (1 << i) != 0 {
                result |= 1 << j;
            }
            j += 1;
        }
    }
    result as i32
}
fn decode_avr(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 2 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let opcode = u16::from_le_bytes([bytes[0], bytes[1]]);
    let mut found = None;
    for (idx, (name, mask, nops, omasks, otypes)) in AVR_OPS.iter().enumerate() {
        let mut search = opcode;
        let mut ghost_ok = true;
        for i in 0..2 {
            if otypes[i] == 1 {
                let first = avr_extract(opcode, omasks[0]);
                if avr_extract(opcode, omasks[i]) != first {
                    ghost_ok = false;
                }
            }
            search &= !omasks[i];
        }
        if ghost_ok && search == *mask {
            found = Some(idx);
            let _ = name;
            let _ = nops;
            break;
        }
    }
    let idx = found.unwrap_or(AVR_OPS.len() - 1);
    let (name, _, nops, omasks, otypes) = AVR_OPS[idx];
    if name.starts_with('.') {
        return Ok(invalid_insn(base, bytes, 2));
    }
    let mut operands = [0i32; 2];
    let mut long_addr: u32 = 0;
    let mut is_long = false;
    for i in 0..nops as usize {
        operands[i] = avr_extract(opcode, omasks[i]);
        if otypes[i] == 8 {
            is_long = true;
            long_addr = (operands[i] as u32) << 16;
        }
        match otypes[i] {
            6 => {
                operands[i] <<= 1;
                if operands[i] & 0x80 != 0 {
                    operands[i] = -((!operands[i] + 1) & 0x7f) + 2;
                } else {
                    operands[i] += 2;
                }
            }
            7 => {
                operands[i] <<= 1;
                if operands[i] & 0x1000 != 0 {
                    operands[i] = -((!operands[i]) & 0xfff) + 1;
                } else {
                    operands[i] += 2;
                }
            }
            3 => operands[i] += 16,
            4 => operands[i] *= 2,
            5 => operands[i] = 24 + operands[i] * 2,
            12 => operands[i] = !operands[i] & 0xff,
            _ => {}
        }
    }
    let size = if is_long {
        if bytes.len() < 4 {
            return Ok(invalid_insn(base, bytes, 1));
        }
        long_addr |= u16::from_le_bytes([bytes[2], bytes[3]]) as u32;
        if name == "call" || name == "jmp" {
            long_addr = long_addr.wrapping_mul(2);
        }
        4
    } else {
        2
    };
    let mut parts: Vec<String> = Vec::new();
    for i in 0..nops as usize {
        let op = operands[i];
        parts.push(match otypes[i] {
            0 | 1 => String::new(),
            2..=5 => format!("r{op}"),
            10 | 12 => format!("0x{op:02x}"),
            13 => format!("{op}"),
            6 | 7 => format!("0x{:x}", (base as u32).wrapping_add(op as u32)),
            8 => format!("0x{long_addr:x}"),
            9 => match op {
                0x3d => "spl".to_string(),
                0x3e => "sph".to_string(),
                0x3f => "sreg".to_string(),
                _ => format!("0x{op:x}"),
            },
            11 => format!("0x{op:02x}"),
            14 => format!("0x{op:x}"),
            15 => "x".to_string(),
            16 => "x+".to_string(),
            17 => "-x".to_string(),
            18 => "y".to_string(),
            19 => "y+".to_string(),
            20 => "-y".to_string(),
            21 => format!("y+{op}"),
            22 => "z".to_string(),
            23 => "z+".to_string(),
            24 => "-z".to_string(),
            25 => format!("z+{op}"),
            _ => String::new(),
        });
    }
    let text = if parts.is_empty() {
        name.to_string()
    } else {
        format!("{name} {}", parts.join(", "))
    };
    Ok(split_insn(base, bytes, size, text))
}

// bpf.mr: libr/arch/p/bpf/plugin.c port. rasm2 defaults to 64
// bits, so the extended (eBPF) decoder runs first and classic
// BPF is the fallback, exactly as disassemble(extended=true).
fn decode_bpf_mr(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 8 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    if let Some((text, size)) = bpf_mr_ebpf(bytes) {
        return Ok(split_insn(base, bytes, size, text));
    }
    let code = u16::from_le_bytes([bytes[0], bytes[1]]);
    let (jt, jf) = (bytes[2] as u64, bytes[3] as u64);
    let k = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let hashx = |v: u32| {
        if v == 0 {
            "0".to_string()
        } else {
            format!("0x{v:x}")
        }
    };
    let (op, val): (&str, String) = match code {
        0x06 => ("ret", hashx(k)),
        0x16 => ("ret", "a".into()),
        0x0e => ("ret", "x".into()),
        0x07 => ("tax", String::new()),
        0x87 => ("txa", String::new()),
        0x02 => ("st", format!("M[{}]", k as i32)),
        0x03 => ("stx", format!("M[{}]", k as i32)),
        0x20 => ("ld", format!("[{}]", k as i32)),
        0x28 => ("ldh", format!("[{}]", k as i32)),
        0x30 => ("ldb", format!("[{}]", k as i32)),
        0x80 => ("ld", "len".into()),
        0x40 => ("ld", format!("[x{:+}]", k as i32)),
        0x48 => ("ldh", format!("[x{:+}]", k as i32)),
        0x50 => ("ldb", format!("[x{:+}]", k as i32)),
        0x00 => ("ld", hashx(k)),
        0x01 => ("ldx", hashx(k)),
        0x81 => ("ldx", "len".into()),
        0x21 => ("ldx", format!("[{}]", k as i32)),
        0xb1 => ("ldxb", format!("4*([{}]&0xf)", k as i32)),
        0x60 => ("ld", format!("M[{}]", k as i32)),
        0x61 => ("ldx", format!("M[{}]", k as i32)),
        0x05 => (
            "ja",
            format!(
                "{}",
                (base as u32)
                    .wrapping_add(8)
                    .wrapping_add(k.wrapping_mul(8)) as i32
            ),
        ),
        0x2d => ("jgt", "x".into()),
        0x25 => ("jgt", hashx(k)),
        0x3d => ("jge", "x".into()),
        0x35 => ("jge", hashx(k)),
        0x1d => ("jeq", "x".into()),
        0x15 => ("jeq", hashx(k)),
        0x4d => ("jset", "x".into()),
        0x45 => ("jset", hashx(k)),
        0x84 => ("neg", String::new()),
        0x6c => ("lsh", "x".into()),
        0x64 => ("lsh", format!("{}", k as i32)),
        0x7c => ("rsh", "x".into()),
        0x74 => ("rsh", format!("{}", k as i32)),
        0x0c => ("add", "x".into()),
        0x04 => ("add", format!("{}", k as i32)),
        0x1c => ("sub", "x".into()),
        0x14 => ("sub", format!("{}", k as i32)),
        0x2c => ("mul", "x".into()),
        0x24 => ("mul", format!("{}", k as i32)),
        0x3c => ("div", "x".into()),
        0x34 => ("div", format!("{}", k as i32)),
        0x9c => ("mod", "x".into()),
        0x94 => ("mod", format!("{}", k as i32)),
        0x5c => ("and", "x".into()),
        0x54 => ("and", hashx(k)),
        0x4c => ("or", "x".into()),
        0x44 => ("or", hashx(k)),
        0xac => ("xor", "x".into()),
        0xa4 => ("xor", hashx(k)),
        _ => ("invalid", hashx(code as u32)),
    };
    let text = if code & 0x07 == 0x05 && code & 0xf0 != 0 {
        format!(
            "{op} {val}, 0x{:08x}, 0x{:08x}",
            base.wrapping_add(8 + jt * 8),
            base.wrapping_add(8 + jf * 8)
        )
    } else if val.is_empty() {
        format!("{op} ")
    } else {
        format!("{op} {val}")
    };
    Ok(split_insn(base, bytes, 8, text))
}
fn bpf_mr_ebpf(bytes: &[u8]) -> Option<(String, usize)> {
    let opcode = bytes[0];
    let dst = bytes[1] & 0x0f;
    let src = bytes[1] >> 4;
    let off = i16::from_le_bytes([bytes[2], bytes[3]]);
    let imm = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let offbuf = if off >= 0 {
        format!("+0x{off:x}")
    } else {
        format!("-0x{:x}", -(off as i32))
    };
    let reg = opcode & 0x08 != 0;
    let text = match opcode {
        0x18 => {
            if bytes.len() < 16 {
                return None;
            }
            let imm64 = ((u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as u64)
                << 32)
                | imm as u64;
            return Some((format!("lddw r{dst}, 0x{imm64:x}"), 16));
        }
        0x20 => format!("ldw [0x{imm:x}]"),
        0x28 => format!("ldh [0x{imm:x}]"),
        0x30 => format!("ldb [0x{imm:x}]"),
        0x40 | 0x48 | 0x50 => {
            let n = match opcode {
                0x40 => "ldw",
                0x48 => "ldh",
                _ => "ldb",
            };
            if imm != 0 {
                format!("{n} [r{src}+0x{imm:x}]")
            } else {
                format!("{n} [r{src}]")
            }
        }
        0x61 | 0x69 | 0x71 | 0x79 => {
            let n = match opcode {
                0x61 => "ldxw",
                0x69 => "ldxh",
                0x71 => "ldxb",
                _ => "ldxdw",
            };
            if off != 0 {
                format!("{n} r{dst}, [r{src}{offbuf}]")
            } else {
                format!("{n} r{dst}, [r{src}]")
            }
        }
        0x63 | 0x6b | 0x73 | 0x7b | 0xc3 | 0xdb => {
            let n = match opcode {
                0x63 => "stxw",
                0x6b => "stxh",
                0x73 => "stxb",
                0x7b => "stxdw",
                0xc3 => "xaddw",
                _ => "xadddw",
            };
            if off != 0 {
                format!("{n} [r{dst}{offbuf}], r{src}")
            } else {
                format!("{n} [r{dst}], r{src}")
            }
        }
        0x62 | 0x6a | 0x72 | 0x7a => {
            let n = match opcode {
                0x62 => "stw",
                0x6a => "sth",
                0x72 => "stb",
                _ => "stdw",
            };
            if off != 0 {
                format!("{n} [r{dst}{offbuf}], 0x{imm:x}")
            } else {
                format!("{n} [r{dst}], 0x{imm:x}")
            }
        }
        0x05 => format!("jmp {offbuf}"),
        0x85 => format!("call 0x{imm:x}"),
        0x95 => "exit".to_string(),
        0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d | 0x55 | 0x5d | 0x65 | 0x6d
        | 0x75 | 0x7d | 0xa5 | 0xad | 0xb5 | 0xbd | 0xc5 | 0xcd | 0xd5 | 0xdd => {
            let n = match opcode & 0xf7 {
                0x15 => "jeq",
                0x25 => "jgt",
                0x35 => "jge",
                0x45 => "jset",
                0x55 => "jne",
                0x65 => "jsgt",
                0x75 => "jsge",
                0xa5 => "jlt",
                0xb5 => "jle",
                0xc5 => "jslt",
                _ => "jsle",
            };
            if reg {
                format!("{n} r{dst}, r{src}, {offbuf}")
            } else {
                format!("{n} r{dst}, 0x{imm:x}, {offbuf}")
            }
        }
        0xd4 => format!("le{imm} r{dst}"),
        0xdc => format!("be{imm} r{dst}"),
        0x04 | 0x0c | 0x07 | 0x0f | 0x14 | 0x1c | 0x17 | 0x1f | 0x24 | 0x2c | 0x27 | 0x2f
        | 0x34 | 0x3c | 0x37 | 0x3f | 0x44 | 0x4c | 0x47 | 0x4f | 0x54 | 0x5c | 0x57 | 0x5f
        | 0x64 | 0x6c | 0x67 | 0x6f | 0x74 | 0x7c | 0x77 | 0x7f | 0x84 | 0x87 | 0x94 | 0x9c
        | 0x97 | 0x9f | 0xa4 | 0xac | 0xa7 | 0xaf | 0xb4 | 0xbc | 0xb7 | 0xbf => {
            let n = match opcode & 0xf7 {
                0x04 => "add",
                0x07 => "add64",
                0x14 => "sub",
                0x17 => "sub64",
                0x24 => "mul",
                0x27 => "mul64",
                0x34 => "div",
                0x37 => "div64",
                0x44 => "or",
                0x47 => "or64",
                0x54 => "and",
                0x57 => "and64",
                0x64 => "lsh",
                0x67 => "lsh64",
                0x74 => "rsh",
                0x77 => "rsh64",
                0x84 => "neg",
                0x87 => "neg64",
                0x94 => "mod",
                0x97 => "mod64",
                0xa4 => "xor",
                0xa7 => "xor64",
                0xb4 => "mov",
                _ => "mov64",
            };
            if opcode == 0x84 || opcode == 0x87 {
                format!("{n} r{dst}")
            } else if reg {
                format!("{n} r{dst}, r{src}")
            } else {
                format!("{n} r{dst}, 0x{imm:x}")
            }
        }
        _ => return None,
    };
    Some((text, 8))
}

// dalvik.ns: libr/arch/p/dalvik_ns/{dalvik.c,plugin.c} port.
// The plugin is not registered in the installed reference build
// (like malbolge round 30), so this is source-verified; many
// formats print the bare mnemonic (the reference TODOs), branch
// targets are unsigned addr + operand*2, and a complete payload
// pseudo-op extends the nop size over the payload.
const DALVIK_NS_OPS: [(&str, u8, u8); 256] = [
    ("nop", 2, 0),
    ("move", 2, 1),
    ("move/from16", 4, 6),
    ("move/16", 6, 16),
    ("move-wide", 2, 1),
    ("move-wide/from16", 4, 6),
    ("move-wide/16", 6, 16),
    ("move-object", 2, 1),
    ("move-object/from16", 4, 6),
    ("move-object/16", 6, 16),
    ("move-result", 2, 3),
    ("move-result-wide", 2, 3),
    ("move-result-object", 2, 3),
    ("move-exception", 2, 3),
    ("return-void", 2, 0),
    ("return", 2, 3),
    ("return-wide", 2, 3),
    ("return-object", 2, 3),
    ("const/4", 2, 2),
    ("const/16", 4, 8),
    ("const", 6, 19),
    ("const/high16", 4, 9),
    ("const-wide/16", 4, 8),
    ("const-wide/32", 6, 19),
    ("const-wide", 10, 25),
    ("const-wide/high16", 4, 9),
    ("const-string", 4, 10),
    ("const-string/jumbo", 6, 20),
    ("const-class", 4, 10),
    ("monitor-enter", 2, 3),
    ("monitor-exit", 2, 3),
    ("check-cast", 4, 10),
    ("instance-of", 4, 15),
    ("array-length", 2, 1),
    ("new-instance", 4, 10),
    ("new-array", 4, 15),
    ("filled-new-array", 6, 21),
    ("filled-new-array/range", 6, 22),
    ("fill-array-data", 6, 18),
    ("throw", 2, 3),
    ("goto", 2, 4),
    ("goto/16", 4, 5),
    ("goto/32", 6, 17),
    ("packed-switch", 6, 18),
    ("sparse-switch", 6, 18),
    ("cmpl-float", 4, 11),
    ("cmpg-float", 4, 11),
    ("cmpl-double", 4, 11),
    ("cmpg-double", 4, 11),
    ("cmp-long", 4, 11),
    ("if-eq", 4, 13),
    ("if-ne", 4, 13),
    ("if-lt", 4, 13),
    ("if-ge", 4, 13),
    ("if-gt", 4, 13),
    ("if-le", 4, 13),
    ("if-eqz", 4, 7),
    ("if-nez", 4, 7),
    ("if-ltz", 4, 7),
    ("if-gez", 4, 7),
    ("if-gtz", 4, 7),
    ("if-lez", 4, 7),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("aget", 4, 11),
    ("aget-wide", 4, 11),
    ("aget-object", 4, 11),
    ("aget-boolean", 4, 11),
    ("aget-byte", 4, 11),
    ("aget-char", 4, 11),
    ("aget-short", 4, 11),
    ("aput", 4, 11),
    ("aput-wide", 4, 11),
    ("aput-object", 4, 11),
    ("aput-boolean", 4, 11),
    ("aput-byte", 4, 11),
    ("aput-char", 4, 11),
    ("aput-short", 4, 11),
    ("iget", 4, 15),
    ("iget-wide", 4, 15),
    ("iget-object", 4, 15),
    ("iget-boolean", 4, 15),
    ("iget-byte", 4, 15),
    ("iget-char", 4, 15),
    ("iget-short", 4, 15),
    ("iput", 4, 15),
    ("iput-wide", 4, 15),
    ("iput-object", 4, 15),
    ("iput-boolean", 4, 15),
    ("iput-byte", 4, 15),
    ("iput-char", 4, 15),
    ("iput-short", 4, 15),
    ("sget", 4, 10),
    ("sget-wide", 4, 10),
    ("sget-object", 4, 10),
    ("sget-boolean", 4, 10),
    ("sget-byte", 4, 10),
    ("sget-char", 4, 10),
    ("sget-short", 4, 10),
    ("sput", 4, 10),
    ("sput-wide", 4, 10),
    ("sput-object", 4, 10),
    ("sput-boolean", 4, 10),
    ("sput-byte", 4, 10),
    ("sput-char", 4, 10),
    ("sput-short", 4, 10),
    ("invoke-virtual", 6, 21),
    ("invoke-super", 6, 21),
    ("invoke-direct", 6, 21),
    ("invoke-static", 6, 21),
    ("invoke-interface", 6, 21),
    ("", 1, 255),
    ("invoke-virtual/range", 6, 22),
    ("invoke-super/range", 6, 22),
    ("invoke-direct/range", 6, 22),
    ("invoke-static/range", 6, 22),
    ("invoke-interface/range", 6, 22),
    ("", 1, 255),
    ("", 1, 255),
    ("neg-int", 2, 1),
    ("not-int", 2, 1),
    ("neg-long", 2, 1),
    ("not-long", 2, 1),
    ("neg-float", 2, 1),
    ("neg-double", 2, 1),
    ("int-to-long", 2, 1),
    ("int-to-float", 2, 1),
    ("int-to-double", 2, 1),
    ("long-to-int", 2, 1),
    ("long-to-float", 2, 1),
    ("long-to-double", 2, 1),
    ("float-to-int", 2, 1),
    ("float-to-long", 2, 1),
    ("float-to-double", 2, 1),
    ("double-to-int", 2, 1),
    ("double-to-long", 2, 1),
    ("double-to-float", 2, 1),
    ("int-to-byte", 2, 1),
    ("int-to-char", 2, 1),
    ("int-to-short", 2, 1),
    ("add-int", 4, 11),
    ("sub-int", 4, 11),
    ("mul-int", 4, 11),
    ("div-int", 4, 11),
    ("rem-int", 4, 11),
    ("and-int", 4, 11),
    ("or-int", 4, 11),
    ("xor-int", 4, 11),
    ("shl-int", 4, 11),
    ("shr-int", 4, 11),
    ("ushr-int", 4, 11),
    ("add-long", 4, 11),
    ("sub-long", 4, 11),
    ("mul-long", 4, 11),
    ("div-long", 4, 11),
    ("rem-long", 4, 11),
    ("and-long", 4, 11),
    ("or-long", 4, 11),
    ("xor-long", 4, 11),
    ("shl-long", 4, 11),
    ("shr-long", 4, 11),
    ("ushr-long", 4, 11),
    ("add-float", 4, 11),
    ("sub-float", 4, 11),
    ("mul-float", 4, 11),
    ("div-float", 4, 11),
    ("rem-float", 4, 11),
    ("add-double", 4, 11),
    ("sub-double", 4, 11),
    ("mul-double", 4, 11),
    ("div-double", 4, 11),
    ("rem-double", 4, 11),
    ("add-int/2addr", 2, 1),
    ("sub-int/2addr", 2, 1),
    ("mul-int/2addr", 2, 1),
    ("div-int/2addr", 2, 1),
    ("rem-int/2addr", 2, 1),
    ("and-int/2addr", 2, 1),
    ("or-int/2addr", 2, 1),
    ("xor-int/2addr", 2, 1),
    ("shl-int/2addr", 2, 1),
    ("shr-int/2addr", 2, 1),
    ("ushr-int/2addr", 2, 1),
    ("add-long/2addr", 2, 1),
    ("sub-long/2addr", 2, 1),
    ("mul-long/2addr", 2, 1),
    ("div-long/2addr", 2, 1),
    ("rem-long/2addr", 2, 1),
    ("and-long/2addr", 2, 1),
    ("or-long/2addr", 2, 1),
    ("xor-long/2addr", 2, 1),
    ("shl-long/2addr", 2, 1),
    ("shr-long/2addr", 2, 1),
    ("ushr-long/2addr", 2, 1),
    ("add-float/2addr", 2, 1),
    ("sub-float/2addr", 2, 1),
    ("mul-float/2addr", 2, 1),
    ("div-float/2addr", 2, 1),
    ("rem-float/2addr", 2, 1),
    ("add-double/2addr", 2, 1),
    ("sub-double/2addr", 2, 1),
    ("mul-double/2addr", 2, 1),
    ("div-double/2addr", 2, 1),
    ("rem-double/2addr", 2, 1),
    ("add-int/lit16", 4, 14),
    ("rsub-int", 4, 14),
    ("mul-int/lit16", 4, 14),
    ("div-int/lit16", 4, 14),
    ("rem-int/lit16", 4, 14),
    ("and-int/lit16", 4, 14),
    ("or-int/lit16", 4, 14),
    ("xor-int/lit16", 4, 14),
    ("add-int/lit8", 4, 12),
    ("rsub-int/lit8", 4, 12),
    ("mul-int/lit8", 4, 12),
    ("div-int/lit8", 4, 12),
    ("rem-int/lit8", 4, 12),
    ("and-int/lit8", 4, 12),
    ("or-int/lit8", 4, 12),
    ("xor-int/lit8", 4, 12),
    ("shl-int/lit8", 4, 12),
    ("shr-int/lit8", 4, 12),
    ("ushr-int/lit8", 4, 12),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("", 1, 255),
    ("invoke-polymorphic", 8, 23),
    ("invoke-polymorphic/range", 8, 24),
    ("invoke-custom", 6, 21),
    ("invoke-custom/range", 6, 22),
    ("const-method-handle", 4, 10),
    ("const-method-type", 4, 10),
];
fn decode_dalvik_ns(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let op = bytes[0];
    let (name, size, fmt) = DALVIK_NS_OPS[op as usize];
    let size = size as usize;
    if fmt == 255 || size > bytes.len() {
        return Ok(invalid_insn(base, bytes, 1));
    }
    if op == 0
        && matches!(bytes[1], 1..=3)
        && let Some(total) = dalvik_ns_payload(bytes)
    {
        return Ok(split_insn(base, bytes, total, "nop".to_string()));
    }
    let b = |i: usize| bytes[i];
    let le16 = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
    let le32 = |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    let hashx = |v: u32| {
        if v == 0 {
            "0".to_string()
        } else {
            format!("0x{v:x}")
        }
    };
    let text = match fmt {
        1 => format!("{name} v{}, v{}", b(1) & 0x0f, b(1) >> 4),
        2 => format!("{name} v{}, {}", b(1) & 0x0f, hashx((b(1) >> 4) as u32)),
        3 => format!("{name} v{}", b(1)),
        4 => format!("{name} 0x{:x}", base.wrapping_add(b(1) as u64 * 2)),
        5 => format!("{name} 0x{:x}", base.wrapping_add(le16(2) as u64 * 2)),
        6 => format!("{name} v{}, v{}", b(1), le16(2)),
        7 | 8 => format!("{name} v{}, {}", b(1), hashx(le16(2) as u32)),
        9 => {
            let shift = if op == 0x19 { 48 } else { 16 };
            format!("{name} v{}, 0x{:x}", b(1), (le16(2) as u64) << shift)
        }
        11 => format!("{name} v{}, v{}, v{}", b(1), b(2), b(3)),
        12 => format!("{name} v{}, v{}, {}", b(1), b(2), hashx(b(3) as u32)),
        13 => format!(
            "{name} v{}, v{}, 0x{:x}",
            b(1) & 0x0f,
            b(1) >> 4,
            base.wrapping_add(le16(2) as u64 * 2)
        ),
        14 => format!(
            "{name} v{}, v{}, {}",
            b(1) & 0x0f,
            b(1) >> 4,
            hashx(le16(2) as u32)
        ),
        16 => format!("{name} v{}, v{}", le16(2), le16(4)),
        17 => format!("{name} 0x{:x}", base.wrapping_add(le32(2) as u64 * 2)),
        19 => format!("{name} v{}, {}", b(1), hashx(le32(2))),
        20 => format!("{name} v{}, string+{}", b(1), le32(2) as i32),
        25 => format!(
            "{name} v{}, 0x{:08x}",
            b(1),
            u64::from_le_bytes([b(2), b(3), b(4), b(5), b(6), b(7), b(8), b(9)])
        ),
        _ => name.to_string(),
    };
    Ok(split_insn(base, bytes, size, text))
}
fn dalvik_ns_payload(bytes: &[u8]) -> Option<usize> {
    match bytes[1] {
        1 => {
            if bytes.len() < 8 {
                return None;
            }
            let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            if len == 0 {
                return None;
            }
            let total = 8 + len * 4;
            (bytes.len() >= total).then_some(total)
        }
        2 => {
            if bytes.len() < 4 {
                return None;
            }
            let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            if len == 0 {
                return None;
            }
            let total = 4 + len * 8;
            (bytes.len() >= total).then_some(total)
        }
        3 => {
            if bytes.len() < 8 {
                return None;
            }
            let width = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            let len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            if width == 0 || len == 0 {
                return None;
            }
            let payload = len.checked_mul(width)?;
            if payload >= 0x10000000 {
                return None;
            }
            let total = 8 + payload;
            (bytes.len() >= total).then_some(total)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_fallback_basics() {
        // Spellings verified against the reference `rasm2 -a java -d`
        // on the same bytes (no bin object, so CP references print
        // `(<idx>) INVALID CP_OBJ`).
        let cases: &[(&[u8], u64, &str, &str, usize)] = &[
            (
                &[0xb2, 0x00, 0x1a],
                0x252,
                "getstatic",
                "(26) INVALID CP_OBJ",
                3,
            ),
            (&[0x12, 0x30], 0x255, "ldc", "(48) INVALID CP_OBJ", 2),
            (
                &[0xb6, 0x00, 0x2b],
                0x257,
                "invokevirtual",
                "(43) INVALID CP_OBJ",
                3,
            ),
            (&[0xb1], 0x25a, "return", "", 1),
            (&[0x2a], 0x233, "aload_0", "", 1),
            (&[0x10, 0xff], 0, "bipush", "-1", 2),
            (&[0x11, 0x01, 0x00], 0, "sipush", "256", 3),
            (&[0x84, 0x01, 0x05], 0, "iinc", "1 5", 3),
            (&[0x99, 0x00, 0x07], 0x279, "ifeq", "0x0280", 3),
            (&[0xa7, 0x00, 0x03], 0x27d, "goto", "0x0280", 3),
            // ifnull takes the generic size-3 form (code.c has no
            // branch case for it).
            (&[0xc6, 0x00, 0x05], 0, "ifnull", "0x00c6 0x0000", 3),
            // goto_w takes the generic size-5 form.
            (&[0xc8, 0x00, 0x00, 0x00, 0x05], 0x100, "goto_w", "0", 5),
            // multianewarray prints nothing in the reference, so the
            // plugin reports it as invalid with size 4.
            (&[0xc5, 0x00, 0x2a, 0x02], 0, "invalid", "", 4),
            (&[0xc4], 0, "wide", "", 1),
            (&[0xfe], 0, "impdep1", "", 1),
            (&[0xcb], 0, "undefined", "", 1),
        ];
        for (bytes, base, mnemonic, operands, size) in cases {
            let insn = decode_one(Arch::Java, bytes, *base).unwrap();
            assert_eq!(insn.mnemonic, *mnemonic, "bytes {:x?}", bytes);
            assert_eq!(insn.operands, *operands, "bytes {:x?}", bytes);
            assert_eq!(insn.size(), *size, "bytes {:x?}", bytes);
        }
        // Branch targets are absolute.
        let ifeq = decode_one(Arch::Java, &[0x99, 0x00, 0x07], 0x279).unwrap();
        assert_eq!(ifeq.ty, InsnType::Jcc);
        assert_eq!(ifeq.branch_target, Some(0x280));
        let jsr = decode_one(Arch::Java, &[0xa8, 0x00, 0x05], 0x100).unwrap();
        assert_eq!(jsr.ty, InsnType::Call);
        assert_eq!(jsr.branch_target, Some(0x105));
        let ret = decode_one(Arch::Java, &[0xb1], 0).unwrap();
        assert_eq!(ret.ty, InsnType::Ret);
        // A truncated invoke does not decode.
        assert!(decode_one(Arch::Java, &[0xb6], 0).is_err());
    }

    #[test]
    fn java_tableswitch_size() {
        // tableswitch at base 0: 3 pad bytes, default 0, min 1,
        // max 2, two case offsets — 24 bytes, like the reference's
        // enter_switch_op computes.
        let bytes: Vec<u8> = [
            0xaa, 0, 0, 0, // opcode + padding
            0, 0, 0, 0, // default
            0, 0, 0, 1, // min
            0, 0, 0, 2, // max
            0, 0, 0, 10, // case 1
            0, 0, 0, 20, // case 2
        ]
        .to_vec();
        let insn = decode_one(Arch::Java, &bytes, 0).unwrap();
        assert_eq!(insn.mnemonic, "tableswitch");
        assert_eq!(insn.operands, "default: 0x0000");
        assert_eq!(insn.size(), 24);
        // A table that does not fit decodes as size 1, like the
        // reference with a short buffer.
        let short = decode_one(Arch::Java, &bytes[..10], 0).unwrap();
        assert_eq!(short.size(), 1);
    }

    #[test]
    fn java_truncated_invokeinterface_decodes() {
        // The reference decodes `b9 00 2b 02` (4 bytes, one short of
        // the 5-byte invokeinterface) as invokeinterface (43); the
        // decoder used to panic slicing bytes[..5] on the short input.
        let insn = decode_one(Arch::Java, &[0xb9, 0x00, 0x2b, 0x02], 0).unwrap();
        assert_eq!(insn.mnemonic, "invokeinterface");
        assert_eq!(insn.operands, "(43) INVALID CP_OBJ");
        assert_eq!(insn.size(), 4);
        // A 3-byte invokeinterface also decodes (index bytes present).
        let insn = decode_one(Arch::Java, &[0xb9, 0x00, 0x2b], 0).unwrap();
        assert_eq!(insn.size(), 3);
        // Fewer than the index bytes: no decode, the caller prints
        // `invalid` for the byte.
        assert!(decode_one(Arch::Java, &[0xb9, 0x00], 0).is_err());
        assert!(decode_one(Arch::Java, &[0xb9], 0).is_err());
    }

    #[test]
    fn bf_fallback_basics() {
        // The reference `rasm2 -a bf -d` spellings on the same bytes.
        let cases: &[(&[u8], &str, &str, usize)] = &[
            (b"+++", "add", "[ptr], 3", 3),
            (b">>>", "add", "ptr, 3", 3),
            (b"--", "sub", "[ptr], 2", 2),
            (b"<<<", "sub", "ptr, 3", 3),
            (b"+", "inc", "[ptr]", 1),
            (b">", "inc", "ptr", 1),
            (b"-", "dec", "[ptr]", 1),
            (b"<", "dec", "ptr", 1),
            (b",", "in", "[ptr]", 1),
            (b".", "out", "[ptr]", 1),
            (b"\x00", "trap", "", 1),
            (b"\xff", "trap", "", 1),
            (b"a", "nop", "", 1),
            (b"[", "while", "[ptr]", 1),
            (b"]", "loop", "", 1),
        ];
        for (bytes, mnemonic, operands, size) in cases {
            let insn = decode_one(Arch::Bf, bytes, 0x100).unwrap();
            assert_eq!(insn.mnemonic, *mnemonic, "bytes {:x?}", bytes);
            assert_eq!(insn.operands, *operands, "bytes {:x?}", bytes);
            assert_eq!(insn.size(), *size, "bytes {:x?}", bytes);
        }
        // The repeat count is printed for brackets too, but they are
        // still size 1, so a second decode sees the next byte.
        let first = decode_one(Arch::Bf, b"[[", 0x100).unwrap();
        assert_eq!(first.mnemonic, "while");
        assert_eq!(first.operands, "[ptr], 2");
        assert_eq!(first.size(), 1);
        let second = decode_one(Arch::Bf, b"]]", 0x100).unwrap();
        assert_eq!(second.mnemonic, "loop");
        assert_eq!(second.operands, "2");
        let nops = decode_one(Arch::Bf, b"aa", 0x100).unwrap();
        assert_eq!(nops.mnemonic, "nop");
        assert_eq!(nops.operands, "2");
        assert_eq!(nops.size(), 1);
        // `[` records the address just past its matching `]`.
        let open = decode_one(Arch::Bf, b"[+-]", 0x100).unwrap();
        assert_eq!(open.ty, InsnType::Jcc);
        assert_eq!(open.branch_target, Some(0x104));
        let nested = decode_one(Arch::Bf, b"[[+]]", 0x100).unwrap();
        assert_eq!(nested.branch_target, Some(0x105));
        let unmatched = decode_one(Arch::Bf, b"[+", 0x100).unwrap();
        assert_eq!(unmatched.branch_target, None);
        assert!(matches!(
            decode_one(Arch::Bf, &[], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn chip8_fallback_basics() {
        // The reference `rasm2 -a chip8 -d` spellings on the same bytes.
        let cases: &[(&[u8], &str, &str)] = &[
            (&[0x61, 0x02], "ld", "v1, 0x02"),
            (&[0x12, 0x34], "jp", "0x234"),
            (&[0x22, 0x00], "call", "0x200"),
            (&[0x31, 0x50], "se", "v1, 0x50"),
            (&[0x41, 0x50], "sne", "v1, 0x50"),
            (&[0x51, 0x20], "se", "v1, v2"),
            (&[0x71, 0x02], "add", "v1, 0x02"),
            (&[0x81, 0x24], "add", "v1, v2"),
            (&[0x81, 0x26], "shr", "v1, v2"),
            (&[0x91, 0x20], "sne", "v1, v2"),
            (&[0xa2, 0x34], "ld", "i, 0x234"),
            (&[0xb2, 0x34], "jp", "v0, 0x234"),
            (&[0xc1, 0x02], "rnd", "v1, 0x02"),
            (&[0xd0, 0x12], "drw", "v0, v1, 0x2"),
            (&[0xe0, 0x9e], "skp", "v0"),
            (&[0xe0, 0xa1], "sknp", "v0"),
            (&[0xf0, 0x07], "ld", "v0, dt"),
            (&[0xf1, 0x0a], "ld", "v1, k"),
            (&[0xf2, 0x15], "ld", "dt, v2"),
            (&[0xf1, 0x1e], "add", "i, v1"),
            (&[0xf2, 0x29], "ld", "f, v2"),
            (&[0xf0, 0x33], "ld", "b, v0"),
            (&[0xf0, 0x55], "ld", "[i], v0"),
            (&[0xf0, 0x65], "ld", "v0, [i]"),
            (&[0x00, 0xe0], "cls", ""),
            (&[0x00, 0xee], "ret", ""),
            (&[0x00, 0xc5], "scd", "0x5"),
            (&[0x00, 0xfb], "scr", ""),
            (&[0xf0, 0x9e], "invalid", ""),
            (&[0x80, 0x18], "invalid", ""),
        ];
        for (bytes, mnemonic, operands) in cases {
            let insn = decode_one(Arch::Chip8, bytes, 0x200).unwrap();
            assert_eq!(insn.mnemonic, *mnemonic, "bytes {:x?}", bytes);
            assert_eq!(insn.operands, *operands, "bytes {:x?}", bytes);
            assert_eq!(insn.size(), 2);
        }
        let jp = decode_one(Arch::Chip8, &[0x12, 0x34], 0x200).unwrap();
        assert_eq!(jp.ty, InsnType::Jmp);
        assert_eq!(jp.branch_target, Some(0x234));
        let se = decode_one(Arch::Chip8, &[0x31, 0x50], 0x200).unwrap();
        assert_eq!(se.ty, InsnType::Jcc);
        assert_eq!(se.branch_target, Some(0x204));
        let ret = decode_one(Arch::Chip8, &[0x00, 0xee], 0x200).unwrap();
        assert_eq!(ret.ty, InsnType::Ret);
        assert!(matches!(
            decode_one(Arch::Chip8, &[0x61], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn m6502_fallback_basics() {
        // The reference `rasm2 -a 6502 -d` spellings on the same bytes.
        let cases: &[(&[u8], &str, &str)] = &[
            (&[0xa9, 0x01], "lda", "#0x01"),
            (&[0x8d, 0x00, 0x02], "sta", "0x0200"),
            (&[0xa2, 0x00], "ldx", "#0x00"),
            (&[0xa0, 0xff], "ldy", "#0xff"),
            (&[0xca], "dex", ""),
            (&[0xe0, 0x02], "cpx", "#0x02"),
            (&[0xd0, 0x02], "bne", "0x001004"),
            (&[0x4c, 0x02, 0x00], "jmp", "0x0002"),
            (&[0x0a], "asl", "a"),
            (&[0x6c, 0x34, 0x12], "jmp", "(0x1234)"),
            (&[0xff, 0x02, 0xb5], "isb", "0xb502,x"),
            (&[0x20, 0x00, 0x80], "jsr", "0x8000"),
            (&[0x60], "rts", ""),
            (&[0x40], "rti", ""),
            (&[0x00], "brk", ""),
            (&[0xea], "nop", ""),
            (&[0x02], "hlt", ""),
            (&[0x07, 0x44], "slo", "0x44"),
            (&[0xb1, 0x20], "lda", "(0x20),y"),
            (&[0x81, 0x20], "sta", "(0x20,x)"),
            (&[0xbd, 0x00, 0x02], "lda", "0x0200,x"),
            (&[0xb9, 0x00, 0x02], "lda", "0x0200,y"),
            (&[0xb6, 0x20], "ldx", "0x20,y"),
            (&[0xb5, 0x20], "lda", "0x20,x"),
        ];
        for (bytes, mnemonic, operands) in cases {
            let insn = decode_one(Arch::M6502, bytes, 0x1000).unwrap();
            assert_eq!(insn.mnemonic, *mnemonic, "bytes {:x?}", bytes);
            assert_eq!(insn.operands, *operands, "bytes {:x?}", bytes);
            assert_eq!(insn.size(), bytes.len());
        }
        // Branch targets wrap to 16 bits: beq -16 at 0x0007 lands at
        // 0xfff9, as the reference prints it.
        let beq = decode_one(Arch::M6502, &[0xf0, 0xf0], 0x0007).unwrap();
        assert_eq!(beq.operands, "0x00fff9");
        assert_eq!(beq.branch_target, Some(0xfff9));
        assert_eq!(beq.ty, InsnType::Jcc);
        let jsr = decode_one(Arch::M6502, &[0x20, 0x00, 0x80], 0).unwrap();
        assert_eq!(jsr.ty, InsnType::Call);
        assert_eq!(jsr.branch_target, Some(0x8000));
        let rts = decode_one(Arch::M6502, &[0x60], 0).unwrap();
        assert_eq!(rts.ty, InsnType::Ret);
        // Every opcode decodes to its table entry with the right size.
        for op in 0..=255u8 {
            let insn = decode_one(Arch::M6502, &[op, 0x00, 0x00], 0).unwrap();
            assert_eq!(insn.mnemonic, OP6502[op as usize].0, "opcode {op:#04x}");
        }
        assert!(matches!(
            decode_one(Arch::M6502, &[0x8d, 0x00], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn x86_64_fallback_basics() {
        let cases: &[(&[u8], &str, &str)] = &[
            (&[0x90], "nop", ""),
            (&[0xc3], "ret", ""),
            (&[0x55], "push", "rbp"),
            (&[0x5d], "pop", "rbp"),
            (&[0x48, 0x89, 0xe5], "mov", "rbp, rsp"),
            (&[0x48, 0x31, 0xc0], "xor", "rax, rax"),
            (&[0xe8, 0x00, 0x00, 0x00, 0x00], "call", "0x1005"),
            (&[0x74, 0x02], "je", "0x1004"),
            (&[0xeb, 0xfe], "jmp", "0x1000"),
            (&[0xb8, 0x2a, 0x00, 0x00, 0x00], "mov", "eax, 0x2a"),
            (&[0x48, 0xb8, 0x2a, 0, 0, 0, 0, 0, 0, 0], "mov", "rax, 0x2a"),
            (&[0x83, 0xf8, 0x00], "cmp", "eax, 0x0"),
        ];
        for (bytes, mnemonic, operands) in cases {
            let insn = decode_one(Arch::X86_64, bytes, 0x1000).unwrap();
            assert_eq!(insn.mnemonic, *mnemonic, "bytes {:x?}", bytes);
            assert_eq!(insn.operands, *operands, "bytes {:x?}", bytes);
            assert_eq!(insn.size(), bytes.len());
        }
        // call target: 0x1000 + 5 + 0 = 0x1005.
        assert_eq!(
            decode_one(Arch::X86_64, &[0xe8, 0x00, 0x00, 0x00, 0x00], 0x1000)
                .unwrap()
                .branch_target,
            Some(0x1005)
        );
    }

    #[test]
    fn x86_64_fallback_errors() {
        assert!(matches!(
            decode_one(Arch::X86_64, &[], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::X86_64, &[0x48], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::X86_64, &[0x0f, 0x38, 0x00], 0),
            Err(Error::UnsupportedInstruction(_))
        ));
    }

    #[test]
    fn aarch64_fallback_basics() {
        let word = |w: u32| w.to_le_bytes();
        let nop = decode_one(Arch::Aarch64, &word(0xd503201f), 0x1000).unwrap();
        assert_eq!(nop.mnemonic, "nop");
        let ret = decode_one(Arch::Aarch64, &word(0xd65f03c0), 0x1000).unwrap();
        assert_eq!(ret.mnemonic, "ret");
        assert_eq!(ret.ty, InsnType::Ret);
        // b +0x10
        let b = decode_one(Arch::Aarch64, &word(0x14000004), 0x1000).unwrap();
        assert_eq!(b.mnemonic, "b");
        assert_eq!(b.branch_target, Some(0x1010));
        // bl +0x10
        let bl = decode_one(Arch::Aarch64, &word(0x94000004), 0x1000).unwrap();
        assert_eq!(bl.mnemonic, "bl");
        assert_eq!(bl.ty, InsnType::Call);
        // movz x0, #0x2a
        let movz = decode_one(Arch::Aarch64, &word(0xd2800540), 0x1000).unwrap();
        assert_eq!(movz.mnemonic, "movz");
        assert_eq!(movz.operands, "x0, #0x2a");
        // add x0, x1, #1
        let add = decode_one(Arch::Aarch64, &word(0x91000420), 0x1000).unwrap();
        assert_eq!(add.mnemonic, "add");
        assert_eq!(add.operands, "x0, x1, #0x1");
        // svc #0
        let svc = decode_one(Arch::Aarch64, &word(0xd4000001), 0x1000).unwrap();
        assert_eq!(svc.mnemonic, "svc");
        // stp x29, x30, [sp, #-0x20]! (pre-index)
        let stp = decode_one(Arch::Aarch64, &word(0xa9be7bfd), 0x1000).unwrap();
        assert_eq!(stp.mnemonic, "stp");
        assert_eq!(stp.operands, "x29, x30, [sp, #-0x20]!");
        // ldp x29, x30, [sp], #0x20 (post-index)
        let ldp = decode_one(Arch::Aarch64, &word(0xa8c27bfd), 0x1000).unwrap();
        assert_eq!(ldp.mnemonic, "ldp");
        assert_eq!(ldp.operands, "x29, x30, [sp], #0x20");
        // stp x29, x30, [sp, #0x20] (signed offset)
        let stp2 = decode_one(Arch::Aarch64, &word(0xa9027bfd), 0x1000).unwrap();
        assert_eq!(stp2.mnemonic, "stp");
        assert_eq!(stp2.operands, "x29, x30, [sp, #0x20]");
    }

    #[test]
    fn aarch64_fallback_errors() {
        assert!(matches!(
            decode_one(Arch::Aarch64, &[0x1f, 0x20], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::Aarch64, &0x0000_0000u32.to_le_bytes(), 0),
            Err(Error::UnsupportedInstruction(_))
        ));
    }

    #[test]
    fn i8080_spot_checks() {
        // lxi b, 0x1234
        let i = decode_one(Arch::I8080, &[0x01, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "lxi b, 0x1234");
        assert_eq!(i.ty, InsnType::Load);
        // mov b, c / mov a, m (0x76 is hlt, not mov)
        let i = decode_one(Arch::I8080, &[0x41], 0).unwrap();
        assert_eq!(i.text(), "mov b, c");
        assert_eq!(i.ty, InsnType::Mov);
        let i = decode_one(Arch::I8080, &[0x76], 0).unwrap();
        assert_eq!(i.text(), "hlt");
        // mvi a, 0x42
        let i = decode_one(Arch::I8080, &[0x3e, 0x42], 0).unwrap();
        assert_eq!(i.text(), "mvi a, 0x42");
        // jmp 0x1000 / call 0x2000 / ret / rst 7
        let i = decode_one(Arch::I8080, &[0xc3, 0x00, 0x10], 0).unwrap();
        assert_eq!(i.text(), "jmp 0x1000");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, Some(0x1000));
        let i = decode_one(Arch::I8080, &[0xcd, 0x00, 0x20], 0).unwrap();
        assert_eq!(i.text(), "call 0x2000");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(0x2000));
        let i = decode_one(Arch::I8080, &[0xc9], 0).unwrap();
        assert_eq!(i.text(), "ret");
        assert_eq!(i.ty, InsnType::Ret);
        let i = decode_one(Arch::I8080, &[0xff], 0).unwrap();
        assert_eq!(i.text(), "rst 7");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(56));
        // Conditional forms.
        let i = decode_one(Arch::I8080, &[0xc2, 0x00, 0x10], 0).unwrap();
        assert_eq!(i.text(), "jnz 0x1000");
        assert_eq!(i.ty, InsnType::Jcc);
        // Truncated 3-byte instruction.
        assert!(matches!(
            decode_one(Arch::I8080, &[0x01, 0x34], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn i8080_table_covers_every_opcode() {
        // Every opcode decodes (with operand bytes 0x34 0x12
        // appended) and never panics; sizes are 1..=3.
        for op in 0u8..=0xff {
            let bytes = [op, 0x34, 0x12];
            let i = decode_one(Arch::I8080, &bytes, 0).unwrap();
            assert!((1..=3).contains(&i.size()), "opcode 0x{op:02x}");
            assert_eq!(i.bytes.len(), i.size());
        }
    }

    #[test]
    fn gb_spot_checks() {
        // ld bc, 0x1234
        let i = decode_one(Arch::Gb, &[0x01, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "ld bc, 0x1234");
        assert_eq!(i.ty, InsnType::Load);
        // ld a, 0x42
        let i = decode_one(Arch::Gb, &[0x3e, 0x42], 0).unwrap();
        assert_eq!(i.text(), "ld a, 0x42");
        // jp 0x1000 / call 0x2000 / ret / halt
        let i = decode_one(Arch::Gb, &[0xc3, 0x00, 0x10], 0).unwrap();
        assert_eq!(i.text(), "jp 0x1000");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, Some(0x1000));
        let i = decode_one(Arch::Gb, &[0xcd, 0x00, 0x20], 0).unwrap();
        assert_eq!(i.text(), "call 0x2000");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(0x2000));
        let i = decode_one(Arch::Gb, &[0xc9], 0).unwrap();
        assert_eq!(i.text(), "ret");
        assert_eq!(i.ty, InsnType::Ret);
        let i = decode_one(Arch::Gb, &[0x76], 0).unwrap();
        assert_eq!(i.text(), "halt");
        // jr prints the raw offset byte; the target is recorded.
        let i = decode_one(Arch::Gb, &[0x18, 0xfe], 0x100).unwrap();
        assert_eq!(i.text(), "jr 0xfe");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, Some(0x100));
        let i = decode_one(Arch::Gb, &[0x20, 0x02], 0x100).unwrap();
        assert_eq!(i.text(), "jr nZ, 0x02");
        assert_eq!(i.ty, InsnType::Jcc);
        assert_eq!(i.branch_target, Some(0x104));
        // 0xcb prefix: rlc a / bit 0, b / res 7, [hl].
        let i = decode_one(Arch::Gb, &[0xcb, 0x07], 0).unwrap();
        assert_eq!(i.text(), "rlc a");
        let i = decode_one(Arch::Gb, &[0xcb, 0x40], 0).unwrap();
        assert_eq!(i.text(), "bit 0, b");
        let i = decode_one(Arch::Gb, &[0xcb, 0xbe], 0).unwrap();
        assert_eq!(i.text(), "res 7, [hl]");
        // IO registers: named and unnamed.
        let i = decode_one(Arch::Gb, &[0xe0, 0x40], 0).unwrap();
        assert_eq!(i.text(), "ldh [rLCDC], a");
        assert_eq!(i.ty, InsnType::Store);
        let i = decode_one(Arch::Gb, &[0xf0, 0x03], 0).unwrap();
        assert_eq!(i.text(), "ldh a, [0xff03]");
        assert_eq!(i.ty, InsnType::Load);
        // rst 56 is a call to 0x38.
        let i = decode_one(Arch::Gb, &[0xff], 0).unwrap();
        assert_eq!(i.text(), "rst 56");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(56));
        // "invalid" table entries decode as 1-byte invalid.
        let i = decode_one(Arch::Gb, &[0xd3], 0).unwrap();
        assert_eq!(i.text(), "invalid");
        assert_eq!(i.ty, InsnType::Invalid);
        // Truncated 0xcb prefix and 3-byte instruction.
        assert!(matches!(
            decode_one(Arch::Gb, &[0xcb], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::Gb, &[0x01, 0x34], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn gb_table_covers_every_opcode() {
        // Every opcode decodes (with operand bytes 0x34 0x12
        // appended, plus a 0xcb second byte where needed) and never
        // panics; sizes are 1..=3.
        for op in 0u8..=0xff {
            let bytes = [op, 0x34, 0x12];
            let i = decode_one(Arch::Gb, &bytes, 0).unwrap();
            assert!((1..=3).contains(&i.size()), "opcode 0x{op:02x}");
            assert_eq!(i.bytes.len(), i.size());
        }
        for second in 0u8..=0xff {
            let i = decode_one(Arch::Gb, &[0xcb, second], 0).unwrap();
            assert_eq!(i.size(), 2, "cb 0x{second:02x}");
        }
    }

    #[test]
    fn z80_spot_checks() {
        // Main table: nop / ld bc, imm16 / ld b, imm8.
        let i = decode_one(Arch::Z80, &[0x00], 0).unwrap();
        assert_eq!(i.text(), "nop");
        assert_eq!(i.ty, InsnType::Nop);
        let i = decode_one(Arch::Z80, &[0x01, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "ld bc, 0x1234");
        assert_eq!(i.size(), 3);
        let i = decode_one(Arch::Z80, &[0x06, 0x42], 0).unwrap();
        assert_eq!(i.text(), "ld b, 0x42");
        // Relative branches print the absolute 16-bit target
        // (wrapped to 64K) and record it.
        let i = decode_one(Arch::Z80, &[0x18, 0xfe], 0x100).unwrap();
        assert_eq!(i.text(), "jr 0x100");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, Some(0x100));
        let i = decode_one(Arch::Z80, &[0x10, 0x02], 0x100).unwrap();
        assert_eq!(i.text(), "djnz 0x104");
        assert_eq!(i.ty, InsnType::Jcc);
        assert_eq!(i.branch_target, Some(0x104));
        let i = decode_one(Arch::Z80, &[0x28, 0x80], 0x100).unwrap();
        assert_eq!(i.text(), "jr z, 0x82");
        assert_eq!(i.ty, InsnType::Jcc);
        assert_eq!(i.branch_target, Some(0x82));
        // Absolute branches and calls.
        let i = decode_one(Arch::Z80, &[0xc3, 0x00, 0x10], 0).unwrap();
        assert_eq!(i.text(), "jp 0x1000");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, Some(0x1000));
        let i = decode_one(Arch::Z80, &[0xca, 0x00, 0x10], 0).unwrap();
        assert_eq!(i.text(), "jp z, 0x1000");
        assert_eq!(i.ty, InsnType::Jcc);
        assert_eq!(i.branch_target, Some(0x1000));
        let i = decode_one(Arch::Z80, &[0xe9], 0).unwrap();
        assert_eq!(i.text(), "jp [hl]");
        assert_eq!(i.ty, InsnType::Jmp);
        assert_eq!(i.branch_target, None);
        let i = decode_one(Arch::Z80, &[0xcd, 0x00, 0x20], 0).unwrap();
        assert_eq!(i.text(), "call 0x2000");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(0x2000));
        let i = decode_one(Arch::Z80, &[0xc9], 0).unwrap();
        assert_eq!(i.text(), "ret");
        assert_eq!(i.ty, InsnType::Ret);
        let i = decode_one(Arch::Z80, &[0xc0], 0).unwrap();
        assert_eq!(i.text(), "ret nz");
        assert_eq!(i.ty, InsnType::Jcc);
        // rst 0x38 is a call to 0x38; halt is an interrupt.
        let i = decode_one(Arch::Z80, &[0xff], 0).unwrap();
        assert_eq!(i.text(), "rst 0x38");
        assert_eq!(i.ty, InsnType::Call);
        assert_eq!(i.branch_target, Some(56));
        let i = decode_one(Arch::Z80, &[0x76], 0).unwrap();
        assert_eq!(i.text(), "halt");
        assert_eq!(i.ty, InsnType::Interrupt);
        // 0xcb prefix.
        let i = decode_one(Arch::Z80, &[0xcb, 0x00], 0).unwrap();
        assert_eq!(i.text(), "rlc b");
        let i = decode_one(Arch::Z80, &[0xcb, 0x11], 0).unwrap();
        assert_eq!(i.text(), "rl c");
        let i = decode_one(Arch::Z80, &[0xcb, 0x7f], 0).unwrap();
        assert_eq!(i.text(), "bit 7, a");
        // 0xed prefix: neg / retn / reti / ld bc, [imm16].
        let i = decode_one(Arch::Z80, &[0xed, 0x44], 0).unwrap();
        assert_eq!(i.text(), "neg");
        let i = decode_one(Arch::Z80, &[0xed, 0x45], 0).unwrap();
        assert_eq!(i.text(), "retn");
        assert_eq!(i.ty, InsnType::Ret);
        let i = decode_one(Arch::Z80, &[0xed, 0x4d], 0).unwrap();
        assert_eq!(i.text(), "reti");
        assert_eq!(i.ty, InsnType::Ret);
        let i = decode_one(Arch::Z80, &[0xed, 0x4b, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "ld bc, [0x1234]");
        assert_eq!(i.size(), 4);
        // 0xdd / 0xfd prefix: ld ix, imm16 / dec [ix+d] / jp (ix).
        let i = decode_one(Arch::Z80, &[0xdd, 0x21, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "ld ix, 0x1234");
        let i = decode_one(Arch::Z80, &[0xdd, 0x35, 0x05], 0).unwrap();
        assert_eq!(i.text(), "dec [ix+0x05]");
        assert_eq!(i.size(), 3);
        let i = decode_one(Arch::Z80, &[0xdd, 0xe9], 0).unwrap();
        assert_eq!(i.text(), "jp [ix]");
        assert_eq!(i.ty, InsnType::Jmp);
        let i = decode_one(Arch::Z80, &[0xfd, 0x21, 0x34, 0x12], 0).unwrap();
        assert_eq!(i.text(), "ld iy, 0x1234");
        // ddcb / fdcb: the displacement is the second operand byte.
        let i = decode_one(Arch::Z80, &[0xdd, 0xcb, 0x05, 0x00], 0).unwrap();
        assert_eq!(i.text(), "rlc [ix+0x05], b");
        assert_eq!(i.size(), 4);
        let i = decode_one(Arch::Z80, &[0xfd, 0xcb, 0x05, 0x00], 0).unwrap();
        assert_eq!(i.text(), "rlc b, [iy+0x05]");
        // The reference table's "invalid" DDCB entry is the literal
        // string "%x\rinvalid", so it formats instead of failing.
        let i = decode_one(Arch::Z80, &[0xdd, 0xcb, 0x05, 0x40], 0).unwrap();
        assert_eq!(i.text(), "5\rinvalid");
        // Unmapped ED / DD second bytes are invalid.
        assert!(decode_one(Arch::Z80, &[0xed, 0x00], 0).is_err());
        assert!(decode_one(Arch::Z80, &[0xed, 0xff], 0).is_err());
        assert!(decode_one(Arch::Z80, &[0xdd, 0x00], 0).is_err());
        // Truncated prefixed instructions.
        assert!(matches!(
            decode_one(Arch::Z80, &[0xcb], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::Z80, &[0x01, 0x34], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::Z80, &[0xed, 0x4b, 0x34], 0),
            Err(Error::Truncated { .. })
        ));
        assert!(matches!(
            decode_one(Arch::Z80, &[0xdd], 0),
            Err(Error::Truncated { .. })
        ));
    }

    #[test]
    fn z80_table_covers_every_opcode() {
        // Every main-table opcode decodes (with operand bytes
        // 0x34 0x12 appended where needed) and never panics;
        // sizes are 1..=4.
        for op in 0u8..=0xff {
            // 0xed with second byte 0x34 maps to the invalid ED
            // entry; the ED loop below covers it.
            if op == 0xed {
                continue;
            }
            let bytes = [op, 0x34, 0x12, 0x56];
            let i = decode_one(Arch::Z80, &bytes, 0).unwrap();
            assert!((1..=4).contains(&i.size()), "opcode 0x{op:02x}");
            assert_eq!(i.bytes.len(), i.size());
        }
        // Every CB second byte decodes at size 2.
        for second in 0u8..=0xff {
            let i = decode_one(Arch::Z80, &[0xcb, second], 0).unwrap();
            assert_eq!(i.size(), 2, "cb 0x{second:02x}");
        }
        // Every ED second byte either decodes (size 2..=4) or is a
        // documented invalid entry.
        for second in 0u8..=0xff {
            match decode_one(Arch::Z80, &[0xed, second, 0x34, 0x12], 0) {
                Ok(i) => assert!((2..=4).contains(&i.size()), "ed 0x{second:02x}"),
                Err(_) => assert!(
                    matches!(z80_ed_index(second), 58 | 59),
                    "ed 0x{second:02x} unexpectedly invalid"
                ),
            }
        }
        // Same for DD/FD: invalid second bytes map to table index 86.
        for second in 0u8..=0xff {
            for prefix in [0xdd, 0xfd] {
                match decode_one(Arch::Z80, &[prefix, second, 0x34, 0x12], 0) {
                    Ok(i) => assert!((2..=4).contains(&i.size()), "dd/fd 0x{second:02x}"),
                    Err(_) => assert_eq!(
                        z80_fddd_index(second),
                        86,
                        "dd/fd 0x{second:02x} unexpectedly invalid"
                    ),
                }
            }
        }
        // Every DDCB/FDCB fourth byte decodes at size 4.
        for fourth in 0u8..=0xff {
            for prefix in [0xdd, 0xfd] {
                let i = decode_one(Arch::Z80, &[prefix, 0xcb, 0x05, fourth], 0).unwrap();
                assert_eq!(i.size(), 4, "ddcb/fdcb 0x{fourth:02x}");
            }
        }
    }

    #[test]
    fn uxn_ws_malbolge_basics() {
        // Reference `rasm2 -a uxn -d` spellings, incl. quirks:
        // lit (0x80) takes a 16-bit operand, jci/jmi take none.
        let cases: &[(&[u8], &str, usize)] = &[
            (&[0x00], "brk", 1),
            (&[0x20], "jci", 1),
            (&[0x60, 0x80], "jsi 0x80", 2),
            (&[0x80, 0x01, 0x02], "lit 0x0102", 3),
            (&[0xa0, 0x01, 0x02], "lit2 0x0102", 3),
            (&[0x2c, 0x12, 0x34], "jmp2 0x1234", 3),
            (&[0xff, 0x07], "sft2kr 0x07", 2),
            (&[0x80], "lit 0x0000", 1),
        ];
        for (bytes, text, size) in cases {
            let insn = decode_one(Arch::Uxn, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "bytes {bytes:x?}");
            assert_eq!(insn.size(), *size, "bytes {bytes:x?}");
        }
        // Reference `rasm2 -a ws -d` spellings, incl. push printing
        // its size and flow sizes overrunning by one byte.
        let ws: &[(&[u8], &str, usize)] = &[
            (b"  \t\n", "push 4", 4),
            (b" \n ", "dup", 3),
            (b" \n\t", "swap", 3),
            (b" \n\n", "pop", 3),
            (b"\t\t ", "store", 3),
            (b"\t\t\t", "load", 3),
            (b"\t\n  ", "putc", 4),
            (b"\n\n\n", "exit", 3),
            (b"a", "nop", 1),
            (b" ", "invalid", 1),
            (b"\n \n \na", "jmp 0", 6),
        ];
        for (bytes, text, size) in ws {
            let insn = decode_one(Arch::Ws, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "bytes {bytes:x?}");
            assert_eq!(insn.size(), *size, "bytes {bytes:x?}");
        }
        // Malbolge (source-only plugin): (byte + addr) % 94 selects.
        assert_eq!(
            decode_one(Arch::Malbolge, &[4], 0).unwrap().text(),
            "jmp [d]"
        );
        assert_eq!(decode_one(Arch::Malbolge, &[81], 0).unwrap().text(), "end");
        assert_eq!(decode_one(Arch::Malbolge, &[0], 5).unwrap().text(), "out a");
        assert_eq!(decode_one(Arch::Malbolge, &[0], 0).unwrap().text(), "nop");
    }

    #[test]
    fn jdh8_propeller_sm5xx_basics() {
        // jdh8: size is the whole buffer (reference `*dlen = len`);
        // truncated forms are one-byte invalid.
        let jdh8: &[(&[u8], &str, usize)] = &[
            (&[0x00, 0x01], "mw A, 0x01", 2),
            (&[0x08, 0x02], "mw A, C", 2),
            (&[0x10, 0x03], "invalid", 1),
            (&[0x18, 0x01], "lw A, B", 2),
            (&[0x20, 0x01, 0x02], "sw 0x0102, A", 3),
            (&[0x38, 0x01], "push A", 2),
            (&[0x50, 0x01, 0x02, 0x03], "lda 0x102", 4),
            (&[0xf8, 0x01], "sbb A, B", 2),
        ];
        for (bytes, text, size) in jdh8 {
            let insn = decode_one(Arch::Jdh8, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "bytes {bytes:x?}");
            assert_eq!(insn.size(), *size, "bytes {bytes:x?}");
        }
        // propeller: clkset/(null)/subx bugs, con 0 is nop,
        // unhandled opcodes are one-byte invalid.
        let prop: &[(&[u8], &str, usize)] = &[
            (&[0x00, 0x00, 0x00, 0x00], "nop", 4),
            (&[0xff, 0xff, 0xff, 0xff], "waitvid 0x7fc, #511", 4),
            (&[0x00, 0x3c, 0x02, 0x02], "wrbyte 0x4, 0x8", 4),
            (&[0x00, 0xfc, 0x02, 0x02], "rdbyte 0x4, #2", 4),
            (&[0x0c, 0x3c, 0x02, 0x02], "clkset 4", 4),
            (&[0x10, 0x3c, 0x02, 0x02], "invalid", 1),
            (&[0x5c, 0x3c, 0x02, 0x02], "jmp 0x8", 4),
            (&[0x5c, 0xfc, 0x02, 0x02], "jmpret 0x4, #0x8", 4),
            (&[0xcc, 0x3c, 0x02, 0x02], "subx 0x4, 0x8", 4),
            (&[0xf0, 0x3c, 0x02, 0x02], "(null) 0x4, 0x8", 4),
            (&[0x00, 0x28, 0x02, 0x02], "if_e wrbyte 0x4, 0x8", 4),
        ];
        for (bytes, text, size) in prop {
            let insn = decode_one(Arch::Propeller, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "bytes {bytes:x?}");
            assert_eq!(insn.size(), *size, "bytes {bytes:x?}");
        }
        // sm5xx: always SM500; second byte never read.
        let sm: &[(&[u8], &str, usize)] = &[
            (&[0x00], "skip", 1),
            (&[0x2a], "lax 0xa", 1),
            (&[0x4f], "lb 0xf", 1),
            (&[0x5e, 0x00], "cend", 2),
            (&[0x5f, 0x01], "lbl 0x00", 2),
            (&[0x70], "ssr 0", 1),
            (&[0x80], "tr 0x00", 1),
            (&[0xbf], "tr 0x3f", 1),
            (&[0xc0], "trs 0x00", 1),
        ];
        for (bytes, text, size) in sm {
            let insn = decode_one(Arch::Sm5xx, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "bytes {bytes:x?}");
            assert_eq!(insn.size(), *size, "bytes {bytes:x?}");
        }
    }

    #[test]
    fn fslsp_mcs96_mcore_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (
                Arch::Fslsp,
                &[0, 0, 0, 0x10, 1, 2, 3, 4],
                "CCSR Write sys_addr 0x0000000, data 0x1",
                8,
            ),
            (
                Arch::Fslsp,
                &[0x84, 0, 0, 0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
                "Block Copy src 0x84, from 0x4030201, to 0x8070605, size 0xc0b0a09",
                16,
            ),
            (
                Arch::Fslsp,
                &[0, 0, 0x84, 0x80, 1, 2, 3, 4],
                "Jump offset 0x4030201",
                8,
            ),
            (Arch::Fslsp, &[0, 0, 0, 0], "invalid", 1),
            (Arch::Mcs96, &[0x00], "skip", 1),
            (Arch::Mcs96, &[0x70, 0x20, 0x21], "andb rb06, rb07", 3),
            (Arch::Mcs96, &[0x20, 0xff], "sjmp 0x0101", 2),
            (Arch::Mcs96, &[0xd0, 0xff], "jnst 0x0001", 2),
            (Arch::Mcs96, &[0xfe, 0x4c, 0x20, 0x21, 0x22, 0x23], "mul", 5),
            (Arch::Mcs96, &[0x40], "invalid", 1),
            (Arch::Mcore, &[0, 0], "bkpt", 2),
            (Arch::Mcore, &[0x01, 0x02], "movt r1, r0", 2),
            (Arch::Mcore, &[0xff, 0xff], "bsr 0x800", 2),
            (Arch::Mcore, &[0x00, 0x7f], "jsri [0x0]", 2),
            (Arch::Mcore, &[0x00, 0x3e], "lrw r0, (r0, 0x38)", 2),
            (Arch::Mcore, &[0x01], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn e0c62_cosmac_xap_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::E0c62, &[0x00, 0x00], "jp 0x0", 2),
            (Arch::E0c62, &[0x68, 0x00], "jp 0x68", 2),
            (Arch::E0c62, &[0xff, 0x09], "lbpx mx, 0xff", 2),
            (Arch::E0c62, &[0xff, 0xff], "invalid", 1),
            (Arch::E0c62, &[0x00], "invalid", 1),
            (Arch::Cosmac, &[0x00], "idl", 1),
            (Arch::Cosmac, &[0x30, 0xff], "br 0xff", 2),
            (
                Arch::Cosmac,
                &[0x68, 0x20, 0x12, 0x34],
                "dbnz r0, 0x1234",
                3,
            ),
            (Arch::Cosmac, &[0x68, 0xfc, 0x12], "dadi 0x12", 3),
            (Arch::Cosmac, &[0xf8, 0xab], "ldi 0xab", 2),
            (Arch::Xap, &[0x00, 0x00], "nop", 2),
            (Arch::Xap, &[0x12, 0x34], "ld AH,@(0x0034, X)", 2),
            (Arch::Xap, &[0xff, 0xff], "bcs@(-0x0001, Y)", 2),
            (Arch::Xap, &[0x68, 0x00], "subc X,#0x0000", 2),
            (Arch::Xap, &[0x00, 0x09], "", 2),
            (Arch::Xap, &[0x09, 0x00], "DC 0x0009", 2),
            (Arch::Xap, &[0x01, 0x00], "st FLAGS,@(0x0000, Y)", 2),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }

    #[test]
    fn pdp11_lm32_or1k_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Pdp11, &[0x00, 0x00], "halt", 2),
            (Arch::Pdp11, &[0x01], "wait", 1),
            (Arch::Pdp11, &[0x15, 0x00], ".word 25", 2),
            (Arch::Pdp11, &[0x00, 0x15], "mov (r4)+, r0", 2),
            (Arch::Pdp11, &[0x01, 0x01], "br 0x00000004", 2),
            (Arch::Pdp11, &[0xff, 0x7f], "sob pc, 0xffffffffffffff84", 2),
            (
                Arch::Pdp11,
                &[0xff, 0xff, 0x34, 0x12],
                "ldcff *$0x00001238, fr3",
                4,
            ),
            (Arch::Pdp11, &[0x3f, 0x3f, 0x34, 0x12], "invalid", 1),
            (Arch::Lm32, &[0, 0, 0, 0], "srui r0, r0, 0x0", 4),
            (Arch::Lm32, &[0x34, 0, 0, 0], "nop", 4),
            (Arch::Lm32, &[0xc3, 0xa0, 0, 0], "ret", 4),
            (Arch::Lm32, &[0xb8, 0, 0, 0], "mv r0, r0", 4),
            (Arch::Lm32, &[0xff, 0xff, 0xff, 0xff], "cmpne ba, ba, ba", 4),
            (Arch::Lm32, &[0xac, 0, 0, 2], "invalid", 4),
            (Arch::Lm32, &[0x14, 0, 0, 0], "invalid", 4),
            (Arch::Lm32, &[0x00], "invalid", 1),
            (Arch::Or1k, &[0, 0, 0, 0], "l.j 0x0", 4),
            (Arch::Or1k, &[0x15, 0, 0, 0], "l.j 0x54", 4),
            (Arch::Or1k, &[0, 0, 0, 0x15], "l.nop 0x0", 4),
            (Arch::Or1k, &[0xff, 0xff, 0xff, 0xff], "l.cust8", 4),
            (Arch::Or1k, &[0, 0, 0, 0x1c], "invalid", 4),
            (Arch::Or1k, &[0, 0], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn msp430_snes_i4004_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Msp430, &[0x03, 0x43], "nop", 2),
            (Arch::Msp430, &[0x30, 0x41], "ret", 2),
            (Arch::Msp430, &[0x1c, 0x43], "mov 1, r12", 2),
            (Arch::Msp430, &[0x00, 0x43], "clr pc", 2),
            (Arch::Msp430, &[0xff, 0x3f], "jmp $-0x0000", 2),
            (Arch::Msp430, &[0x00, 0x00], "invalid", 2),
            (Arch::Msp430, &[0x00], "invalid", 1),
            (
                Arch::Msp430,
                &[0xff, 0xff, 0xff, 0xff],
                "and.b @r15+, 0xffff(r15)",
                4,
            ),
            (Arch::Snes, &[0x00, 0x00], "brk 0x00", 2),
            (Arch::Snes, &[0x00], "truncated", 1),
            (Arch::Snes, &[0x10, 0xfe], "bpl 0x000000", 2),
            (Arch::Snes, &[0x69, 0x34, 0x12], "adc #0x1234", 3),
            (Arch::Snes, &[0x44, 0x34, 0x12], "mvp 0x34,0x12", 3),
            (Arch::Snes, &[0x42, 0xab], "wdm 0xAB", 2),
            (Arch::I4004, &[0x00], "nop", 1),
            (Arch::I4004, &[0x01], "invalid", 1),
            (Arch::I4004, &[0x1f, 0x34], "jcn 0xf 0x34", 2),
            (Arch::I4004, &[0x20], "invalid", 1),
            (Arch::I4004, &[0x20, 0x34], "fim r0r1, 0x34", 2),
            (Arch::I4004, &[0x21], "src r0", 1),
            (Arch::I4004, &[0xfe], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn v810_nios2_lh5801_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::V810, &[0x00, 0x00], "mov r0, r0", 2),
            (Arch::V810, &[0x00], "invalid", 1),
            (Arch::V810, &[0xff, 0xff], "invalid", 1),
            (Arch::V810, &[0x00, 0xa0], "invalid", 1),
            (
                Arch::V810,
                &[0x00, 0xa0, 0x34, 0x12],
                "movea 0x1234, r0, r0",
                4,
            ),
            (Arch::V810, &[0x00, 0x66], "reti", 2),
            (Arch::Nios2, &[0x00, 0x00, 0x00, 0x00], "call 0x00000000", 4),
            (Arch::Nios2, &[0x06, 0x00, 0x00, 0x00], "br 0x00000004", 4),
            (Arch::Nios2, &[0x00], "truncated", 1),
            (Arch::Nios2, &[0xff, 0xff, 0xff, 0xff], "invalid", 1),
            (Arch::Lh5801, &[0x00], "sbc xl", 1),
            (Arch::Lh5801, &[0xfd], "invalid", 1),
            (Arch::Lh5801, &[0xb3], "adi a, 00h", 1),
            (Arch::Lh5801, &[0xb3, 0x34], "adi a, 34h", 2),
            (Arch::Lh5801, &[0xff], "invalid", 1),
            (Arch::Lh5801, &[0xc0], "vej c0h", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn dis_cil_pickle_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Dis, &[0x00, 0x3f], "nop", 2),
            (Arch::Dis, &[0x00], "invalid", 1),
            (Arch::Dis, &[0xaf, 0x3f], "invalid", 1),
            (Arch::Dis, &[0x00, 0x7f, 0xa0, 0x00], "nop $0xe000", 4),
            (Arch::Dis, &[0x01, 0x01, 0x02, 0x03], "alt 2(mp), 3(fp)", 4),
            (Arch::Cil, &[0x00], "nop", 1),
            (Arch::Cil, &[0x24], "ill 0x24", 1),
            (Arch::Cil, &[0xfe], "invalid", 1),
            (Arch::Cil, &[0xfe, 0x08], "ill 0xfe08", 2),
            (Arch::Cil, &[0x1f, 0xff], "ldc.i4.s -1", 2),
            (Arch::Cil, &[0x45, 0x00, 0x00, 0x00, 0x00], "switch", 5),
            (Arch::Pickle, b".", "stop", 1),
            (Arch::Pickle, b"Z.", "invalid", 1),
            (Arch::Pickle, b"I-1\n", "int \"-1\"", 4),
            (Arch::Pickle, b"cmod\nname\n", "global \"mod name\"", 10),
            (
                Arch::Pickle,
                &[0x8c, 0x03, b'a', 0, b'b'],
                "short_binunicode \"a\\x00b\"",
                5,
            ),
            (Arch::Pickle, b"Sx.", "invalid", 3),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }

    #[test]
    fn ebc_amd29k_cr16_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Ebc, &[0x00, 0x00], "break 0", 2),
            (Arch::Ebc, &[0x00], "break 0", 1),
            (Arch::Ebc, &[0xff, 0x00], "invalid", 1),
            (Arch::Ebc, &[0xf7, 0x00], "movibq r0, 0", 2),
            (
                Arch::Ebc,
                &[0x68, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                "movqq r0(-16777215, -15), r0",
                10,
            ),
            (Arch::Amd29k, &[0x70, 0x40, 0x01, 0x01], "nop", 4),
            (
                Arch::Amd29k,
                &[0x14, 0x01, 0x02, 0x03],
                "add gr1 gr2 gr3",
                4,
            ),
            (Arch::Amd29k, &[0xff, 0xff, 0xff, 0xff], "invalid", 4),
            (Arch::Amd29k, &[0x00, 0x00], "invalid", 1),
            (Arch::Cr16, &[0x00, 0x00], "addb $0x00, r0", 2),
            (Arch::Cr16, &[0x00, 0x02], "nop", 2),
            (
                Arch::Cr16,
                &[0xff, 0xff, 0xff, 0xff],
                "storw sp, 0x0003ffff",
                4,
            ),
            (Arch::Cr16, &[0xff], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn ptx_lua_s1c88_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Ptx, &[0; 16], "nop", 16),
            (Arch::Ptx, &[0], "invalid", 1),
            (
                Arch::Ptx,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0],
                "invalid",
                16,
            ),
            (Arch::Lua, &[0, 0, 0, 0], "move 0 0", 4),
            (Arch::Lua, &[0], "truncated", 1),
            (Arch::Lua, &[0xff, 0xff, 0xff, 0xff], "invalid", 1),
            (Arch::S1c88, &[0x00], "add a, a", 1),
            (Arch::S1c88, &[0x02, 0x34], "add a, 0x34", 2),
            (Arch::S1c88, &[0xce], "invalid", 1),
            (Arch::S1c88, &[0x02], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn i8051_pic_rsp_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::I8051, &[0x00], "nop", 1),
            (Arch::I8051, &[0x02, 0x12, 0x34], "ljmp 0x1234", 3),
            (Arch::I8051, &[0x02], "invalid", 1),
            (Arch::I8051, &[0x85, 0x12, 0x34], "mov 0x34, 0x12", 3),
            (Arch::Pic, &[0x00, 0x00], "nop", 2),
            (Arch::Pic, &[0xff, 0xff], "invalid", 2),
            (Arch::Pic, &[0x00], "invalid", 1),
            (Arch::Rsp, &[0, 0, 0, 0], "nop", 4),
            (Arch::Rsp, &[0xff, 0xff, 0xff, 0xff], "invalid", 4),
            (Arch::Rsp, &[0x00], "invalid", 1),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn dalvik_stm8_h8300_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Dalvik, &[0x00, 0x00], "nop", 2),
            (Arch::Dalvik, &[0x00], "invalid", 1),
            (Arch::Dalvik, &[0x72, 0x00], "invalid", 1),
            (Arch::Dalvik, &[0x73, 0x00], "invalid", 2),
            (
                Arch::Dalvik,
                &[0x13, 0x00, 0x00, 0x00],
                "const/16 v0, 0000",
                4,
            ),
            (Arch::Dalvik, &[0x00, 0x01, 0, 0, 0, 0, 0, 0], "invalid", 1),
            (Arch::Stm8, &[0x00, 0x00], "neg [sp + 0x00]", 2),
            (Arch::Stm8, &[0x72], "btjt [0x0000], 0, 0x00000005", 1),
            (Arch::Stm8, &[0x05, 0x00], "invalid", 1),
            (Arch::Stm8, &[0x91, 0x00], "invalid", 1),
            (Arch::H8300, &[0x00, 0x00], "nop ", 2),
            (Arch::H8300, &[0x00], "invalid", 1),
            (Arch::H8300, &[0x7d, 0x60, 0, 0], "invalid", 1),
            (Arch::H8300, &[0xff, 0xff], "mov.b #0xff:8,r7l", 2),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
    #[test]
    fn avr_bpfmr_dalvikns_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Avr, &[0x00, 0x00], "nop", 2),
            (Arch::Avr, &[0xff, 0xff], "invalid", 2),
            (Arch::Avr, &[0x0c, 0x94, 0x00, 0x00], "jmp 0x0", 4),
            (Arch::Avr, &[0x0c, 0x94], "invalid", 1),
            (
                Arch::BpfMr,
                &[0x07, 0, 0, 0, 1, 0, 0, 0],
                "add64 r0, 0x1",
                8,
            ),
            (Arch::BpfMr, &[0x00, 0, 0, 0, 0, 0, 0, 0], "ld 0", 8),
            (Arch::BpfMr, &[0x00], "invalid", 1),
            (Arch::DalvikNs, &[0x00, 0x00], "nop", 2),
            (Arch::DalvikNs, &[0x01, 0x21], "move v1, v2", 2),
            (Arch::DalvikNs, &[0x3e, 0x00], "invalid", 1),
            (Arch::DalvikNs, &[0x1a, 0x00, 0x34, 0x12], "const-string", 4),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
}

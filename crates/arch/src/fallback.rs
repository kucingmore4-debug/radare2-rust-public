//! Hand-written decoders for the most common x86-64 and AArch64 encodings.
//! Used when the capstone backend is unavailable. Covers the encodings the
//! assembler in this crate can emit, plus the usual prologue/branch forms.

use crate::error::{Error, Result};
use crate::{Arch, InsnType, Instruction};

pub fn decode_one(arch: Arch, bytes: &[u8], base: u64) -> Result<Instruction> {
    match arch {
        Arch::X86_64 | Arch::X86Nasm => decode_x86_64(bytes, base),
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
        Arch::Lanai => decode_lanai(bytes, base),
        Arch::Vax => decode_vax(bytes, base),
        Arch::S390Gnu => decode_s390_gnu(bytes, base),
        Arch::Alpha => decode_alpha(bytes, base),
        Arch::Hppa => decode_hppa(bytes, base),
        Arch::Wasm => crate::wasm::decode_wasm(bytes, base),
        // The null arch has no decode callback: every byte is a
        // one-byte invalid instruction, as in the reference.
        // Encode-only plugins with no decode callback for their
        // "any" arch: every byte is a one-byte invalid.
        Arch::Null | Arch::AnyAs | Arch::AnyVasm => {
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
            // Capstone prints the raw displacement: `[rip]`,
            // `[rip + 0x10]`, `[rip - 0x10]`.
            let text = match d.cmp(&0) {
                std::cmp::Ordering::Equal => "[rip]".to_string(),
                std::cmp::Ordering::Greater => format!("[rip + {d:#x}]"),
                std::cmp::Ordering::Less => format!("[rip - {:#x}]", -d),
            };
            return Ok((reg, text, 8));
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
            // Reference prints the memory size: `movsxd esp,
            // dword [rsi]` (register form has no size word).
            let rm = if rm.contains('[') && !rm.contains("dword") {
                format!("dword {rm}")
            } else {
                rm
            };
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

// ---- lanai (lanai-opc.c table) ----
#[rustfmt::skip]
const LANAI_OPS: &[(&str, u32, u32, &str, u32)] = &[
    ("uld.b", 0xf0035fff, 0x0000a000, "[--1],d", 0x21000),
    ("st.b", 0xf0036fff, 0x00009000, "d,[--1]", 0x21000),
    ("ld.b", 0xf0034fff, 0x0000b000, "[--1],d", 0x21000),
    ("uld.b", 0xf00357ff, 0x0000a800, "[1--],d", 0x21000),
    ("st.b", 0xf00367ff, 0x00009800, "d,[1--]", 0x21000),
    ("ld.b", 0xf00347ff, 0x0000b800, "[1--],d", 0x21000),
    ("punt", 0xf003ff47, 0x00000000, "", 0x2000),
    ("ble.r", 0xfe0bc003, 0x00743f04, "3", 0xc0200),
    ("beq.r", 0xf60bc003, 0x08743f04, "3", 0xc0200),
    ("bmi.r", 0xfa0bc003, 0x04743f04, "3", 0xc0200),
    ("bls.r", 0xf20bc003, 0x0c743f04, "3", 0xc0200),
    ("bule.r", 0xf20bc003, 0x0c743f04, "3", 0xc0201),
    ("blt.r", 0xfc0bc003, 0x02743f04, "3", 0xc0200),
    ("bcs.r", 0xf40bc003, 0x0a743f04, "3", 0xc0200),
    ("buge.r", 0xf40bc003, 0x0a743f04, "3", 0xc0201),
    ("bvs.r", 0xf80bc003, 0x06743f04, "3", 0xc0200),
    ("bf.r", 0xf00bc003, 0x0e743f04, "3", 0x80200),
    ("uld", 0xa0030003, 0x40000004, "2[*1],d", 0x1),
    ("uld", 0xa0030003, 0x40000004, "[*162],d", 0x1),
    ("uld", 0xa0010003, 0x40020004, "2[1*],d", 0x1),
    ("uld", 0xa0010003, 0x40020004, "[1*62],d", 0x1),
    ("uld", 0xa0020003, 0x40010004, "2[1],d", 0x1),
    ("uld", 0xa0020003, 0x40010004, "[162],d", 0x1),
    ("popc.f", 0xc0020003, 0x300007f8, "1,d", 0x200000),
    ("sle", 0xee000003, 0x11000000, "1", 0x8000),
    ("ble.r", 0xee000003, 0x10000000, "b", 0xc0200),
    ("seq", 0xe6000003, 0x19000000, "1", 0x8000),
    ("beq.r", 0xe6000003, 0x18000000, "b", 0xc0200),
    ("smi", 0xea000003, 0x15000000, "1", 0x8000),
    ("bmi.r", 0xea000003, 0x14000000, "b", 0xc0200),
    ("sule", 0xe2000003, 0x1d000000, "1", 0x8000),
    ("sls", 0xe2000003, 0x1d000000, "1", 0x8001),
    ("bls.r", 0xe2000003, 0x1c000000, "b", 0xc0200),
    ("bule.r", 0xe2000003, 0x1c000000, "b", 0xc0201),
    ("slt", 0xec000003, 0x13000000, "1", 0x8000),
    ("blt.r", 0xec000003, 0x12000000, "b", 0xc0200),
    ("suge", 0xe4000003, 0x1b000000, "1", 0x8000),
    ("scs", 0xe4000003, 0x1b000000, "1", 0x8001),
    ("bcs.r", 0xe4000003, 0x1a000000, "b", 0xc0200),
    ("buge.r", 0xe4000003, 0x1a000000, "b", 0xc0201),
    ("svs", 0xe8000003, 0x17000000, "1", 0x8000),
    ("bvs.r", 0xe8000003, 0x16000000, "b", 0xc0200),
    ("bf.r", 0xe0000003, 0x1e000000, "b", 0x80200),
    ("popc", 0xc0000003, 0x300207f8, "1,d", 0x200000),
    ("uld.b", 0xa0030005, 0x40000002, "2[*1],d", 0x20100),
    ("uld.b", 0xa0030005, 0x40000002, "[*162],d", 0x20100),
    ("uld.b", 0xa0010005, 0x40020002, "2[1*],d", 0x20100),
    ("uld.b", 0xa0010005, 0x40020002, "[1*62],d", 0x20100),
    ("uld.b", 0xa0020005, 0x40010002, "2[1],d", 0x20100),
    ("uld.b", 0xa0020005, 0x40010002, "[162],d", 0x20100),
    ("uld.b", 0xf0035c01, 0x0000a3fe, "[++1],d", 0x21000),
    ("st.b", 0xf0036c01, 0x000093fe, "d,[++1]", 0x21000),
    ("ld.b", 0xf0034c01, 0x0000b3fe, "[++1],d", 0x21000),
    ("uld.b", 0xf0035401, 0x0000abfe, "[1++],d", 0x21000),
    ("st.b", 0xf0036401, 0x00009bfe, "d,[1++]", 0x21000),
    ("ld.b", 0xf0034401, 0x0000bbfe, "[1++],d", 0x21000),
    ("ble", 0xfe03c001, 0x00003806, "1", 0x40200),
    ("ble", 0xfe03c001, 0x00003806, "143", 0x40200),
    ("beq", 0xf603c001, 0x08003806, "1", 0x40200),
    ("beq", 0xf603c001, 0x08003806, "143", 0x40200),
    ("bmi", 0xfa03c001, 0x04003806, "1", 0x40200),
    ("bmi", 0xfa03c001, 0x04003806, "143", 0x40200),
    ("bls", 0xf203c001, 0x0c003806, "1", 0x40200),
    ("bls", 0xf203c001, 0x0c003806, "143", 0x40200),
    ("bule", 0xf203c001, 0x0c003806, "1", 0x40201),
    ("bule", 0xf203c001, 0x0c003806, "143", 0x40201),
    ("blt", 0xfc03c001, 0x02003806, "1", 0x40200),
    ("blt", 0xfc03c001, 0x02003806, "143", 0x40200),
    ("bcs", 0xf403c001, 0x0a003806, "1", 0x40200),
    ("bcs", 0xf403c001, 0x0a003806, "143", 0x40200),
    ("buge", 0xf403c001, 0x0a003806, "1", 0x40201),
    ("buge", 0xf403c001, 0x0a003806, "143", 0x40201),
    ("bvs", 0xf803c001, 0x06003806, "1", 0x40200),
    ("bvs", 0xf803c001, 0x06003806, "143", 0x40200),
    ("bf", 0xf003c001, 0x0e003806, "1", 0x200),
    ("bf", 0xf003c001, 0x0e003806, "143", 0x200),
    ("uld.h", 0xa0030001, 0x40000006, "2[*1],d", 0x10100),
    ("uld.h", 0xa0030001, 0x40000006, "[*162],d", 0x10100),
    ("uld.h", 0xa0010001, 0x40020006, "2[1*],d", 0x10100),
    ("uld.h", 0xa0010001, 0x40020006, "[1*62],d", 0x10100),
    ("uld.h", 0xa0020001, 0x40010006, "2[1],d", 0x10100),
    ("uld.h", 0xa0020001, 0x40010006, "[162],d", 0x10100),
    ("ble", 0xee000001, 0x10000002, "B", 0x40200),
    ("beq", 0xe6000001, 0x18000002, "B", 0x40200),
    ("bmi", 0xea000001, 0x14000002, "B", 0x40200),
    ("bls", 0xe2000001, 0x1c000002, "B", 0x40200),
    ("bule", 0xe2000001, 0x1c000002, "B", 0x40201),
    ("blt", 0xec000001, 0x12000002, "B", 0x40200),
    ("bcs", 0xe4000001, 0x1a000002, "B", 0x40200),
    ("buge", 0xe4000001, 0x1a000002, "B", 0x40201),
    ("bvs", 0xe8000001, 0x16000002, "B", 0x40200),
    ("bf", 0xe0000001, 0x1e000002, "B", 0x200),
    ("nop", 0x00000001, 0xfffffffe, "", 0x10),
    ("uld.h", 0xf0031ffe, 0x0000e001, "[--1],d", 0x11000),
    ("st.h", 0xf0032ffe, 0x0000d001, "d,[--1]", 0x11000),
    ("ld.h", 0xf0030ffe, 0x0000f001, "[--1],d", 0x11000),
    ("uld.h", 0xf00317fe, 0x0000e801, "[1--],d", 0x11000),
    ("st.h", 0xf00327fe, 0x0000d801, "d,[1--]", 0x11000),
    ("ld.h", 0xf00307fe, 0x0000f801, "[1--],d", 0x11000),
    ("uld.h", 0xf0031c02, 0x0000e3fd, "[++1],d", 0x11000),
    ("st.h", 0xf0032c02, 0x0000d3fd, "d,[++1]", 0x11000),
    ("ld.h", 0xf0030c02, 0x0000f3fd, "[++1],d", 0x11000),
    ("uld.h", 0xf0031402, 0x0000ebfd, "[1++],d", 0x11000),
    ("st.h", 0xf0032402, 0x0000dbfd, "d,[1++]", 0x11000),
    ("ld.h", 0xf0030402, 0x0000fbfd, "[1++],d", 0x11000),
    ("bgt.r", 0xfe0bc002, 0x00743f05, "3", 0xc0200),
    ("bne.r", 0xf60bc002, 0x08743f05, "3", 0xc0200),
    ("bpl.r", 0xfa0bc002, 0x04743f05, "3", 0xc0200),
    ("bhi.r", 0xf20bc002, 0x0c743f05, "3", 0xc0200),
    ("bugt.r", 0xf20bc002, 0x0c743f05, "3", 0xc0201),
    ("bge.r", 0xfc0bc002, 0x02743f05, "3", 0xc0200),
    ("bcc.r", 0xf40bc002, 0x0a743f05, "3", 0xc0200),
    ("bult.r", 0xf40bc002, 0x0a743f05, "3", 0xc0201),
    ("bvc.r", 0xf80bc002, 0x06743f05, "3", 0xc0200),
    ("bt.r", 0xf00bc002, 0x0e743f05, "3", 0x80200),
    ("st", 0xb0030002, 0x40000005, "d,2[*1]", 0x100),
    ("st", 0xb0030002, 0x40000005, "d,[*162]", 0x100),
    ("ld", 0xa0030002, 0x40000005, "2[*1],d", 0x100),
    ("ld", 0xa0030002, 0x40000005, "[*162],d", 0x100),
    ("st", 0xb0010002, 0x40020005, "d,2[1*]", 0x100),
    ("st", 0xb0010002, 0x40020005, "d,[1*62]", 0x100),
    ("ld", 0xa0010002, 0x40020005, "2[1*],d", 0x100),
    ("ld", 0xa0010002, 0x40020005, "[1*62],d", 0x100),
    ("st", 0xb0020002, 0x40010005, "d,2[1]", 0x100),
    ("st", 0xb0020002, 0x40010005, "d,[162]", 0x100),
    ("ld", 0xa0020002, 0x40010005, "2[1],d", 0x100),
    ("ld", 0xa0020002, 0x40010005, "[162],d", 0x100),
    ("leadz.f", 0xc0020002, 0x300007f9, "1,d", 0x100000),
    ("sgt", 0xee000002, 0x11000001, "1", 0x8000),
    ("bgt.r", 0xee000002, 0x10000001, "b", 0xc0200),
    ("sne", 0xe6000002, 0x19000001, "1", 0x8000),
    ("bne.r", 0xe6000002, 0x18000001, "b", 0xc0200),
    ("spl", 0xea000002, 0x15000001, "1", 0x8000),
    ("bpl.r", 0xea000002, 0x14000001, "b", 0xc0200),
    ("sugt", 0xe2000002, 0x1d000001, "1", 0x8000),
    ("shi", 0xe2000002, 0x1d000001, "1", 0x8001),
    ("bhi.r", 0xe2000002, 0x1c000001, "b", 0xc0200),
    ("bugt.r", 0xe2000002, 0x1c000001, "b", 0xc0201),
    ("sge", 0xec000002, 0x13000001, "1", 0x8000),
    ("bge.r", 0xec000002, 0x12000001, "b", 0xc0200),
    ("sult", 0xe4000002, 0x1b000001, "1", 0x8000),
    ("scc", 0xe4000002, 0x1b000001, "1", 0x8001),
    ("bcc.r", 0xe4000002, 0x1a000001, "b", 0xc0200),
    ("bult.r", 0xe4000002, 0x1a000001, "b", 0xc0201),
    ("svc", 0xe8000002, 0x17000001, "1", 0x8000),
    ("bvc.r", 0xe8000002, 0x16000001, "b", 0xc0200),
    ("bt.r", 0xe0000002, 0x1e000001, "b", 0x80200),
    ("add", 0xe0000002, 0x1e000001, "p,b,P", 0x201),
    ("leadz", 0xc0000002, 0x300207f9, "1,d", 0x100000),
    ("st", 0x9003fffc, 0x60000003, "d,[--1]", 0x80),
    ("ld", 0x8003fffc, 0x70000003, "[--1],d", 0x80),
    ("uld", 0x8003fffc, 0x70000003, "[--1],d", 0x1),
    ("st", 0x9001fffc, 0x60020003, "d,[1--]", 0x80),
    ("ld", 0x8001fffc, 0x70020003, "[1--],d", 0x80),
    ("uld", 0x8001fffc, 0x70020003, "[1--],d", 0x1),
    ("st.b", 0xb0030004, 0x40000003, "d,2[*1]", 0x20100),
    ("st.b", 0xb0030004, 0x40000003, "d,[*162]", 0x20100),
    ("st", 0x90030004, 0x6000fffb, "d,[++1]", 0x80),
    ("ld.b", 0xa0030004, 0x40000003, "2[*1],d", 0x20100),
    ("ld.b", 0xa0030004, 0x40000003, "[*162],d", 0x20100),
    ("ld", 0x80030004, 0x7000fffb, "[++1],d", 0x80),
    ("uld", 0x80030004, 0x7000fffb, "[++1],d", 0x1),
    ("st.b", 0xb0010004, 0x40020003, "d,2[1*]", 0x20100),
    ("st.b", 0xb0010004, 0x40020003, "d,[1*62]", 0x20100),
    ("st", 0x90010004, 0x6002fffb, "d,[1++]", 0x80),
    ("ld.b", 0xa0010004, 0x40020003, "2[1*],d", 0x20100),
    ("ld.b", 0xa0010004, 0x40020003, "[1*62],d", 0x20100),
    ("ld", 0x80010004, 0x7002fffb, "[1++],d", 0x80),
    ("uld", 0x80010004, 0x7002fffb, "[1++],d", 0x1),
    ("st.b", 0xb0020004, 0x40010003, "d,2[1]", 0x20100),
    ("st.b", 0xb0020004, 0x40010003, "d,[162]", 0x20100),
    ("ld.b", 0xa0020004, 0x40010003, "2[1],d", 0x20100),
    ("ld.b", 0xa0020004, 0x40010003, "[162],d", 0x20100),
    ("sha.f", 0xc00207c0, 0x3000003b, "1,2,d", 0x20),
    ("sha", 0xc00007c0, 0x3002003b, "1,2,d", 0x20),
    ("sh.f", 0xc0020780, 0x3000007b, "1,2,d", 0x20),
    ("sh", 0xc0000780, 0x3002007b, "1,2,d", 0x20),
    ("subb.f", 0xc0020300, 0x300004fb, "1,2,d", 0x20),
    ("subb", 0xc0000300, 0x300204fb, "1,2,d", 0x20),
    ("or.f", 0xc0020500, 0x300002fb, "1,2,d", 0x20),
    ("or", 0xc0000500, 0x300202fb, "1,2,d", 0x20),
    ("addc.f", 0xc0020100, 0x300006fb, "1,2,d", 0x20),
    ("addc", 0xc0000100, 0x300206fb, "1,2,d", 0x20),
    ("xor.f", 0xc0020600, 0x300001fb, "1,2,d", 0x20),
    ("xor", 0xc0000600, 0x300201fb, "1,2,d", 0x20),
    ("sub.f", 0xc0020200, 0x300005fb, "1,2,d", 0x20),
    ("sub", 0xc0000200, 0x300205fb, "1,2,d", 0x20),
    ("uld.b", 0xf0035c00, 0x0000a000, "i[*1],d", 0x21000),
    ("uld.h", 0xf0031c00, 0x0000e000, "i[*1],d", 0x11000),
    ("st.b", 0xf0036c00, 0x00009000, "d,i[*1]", 0x21000),
    ("st.h", 0xf0032c00, 0x0000d000, "d,i[*1]", 0x11000),
    ("ld.b", 0xf0034c00, 0x0000b000, "i[*1],d", 0x21000),
    ("ld.h", 0xf0030c00, 0x0000f000, "i[*1],d", 0x11000),
    ("uld.b", 0xf0035400, 0x0000a800, "i[1*],d", 0x21000),
    ("uld.h", 0xf0031400, 0x0000e800, "i[1*],d", 0x11000),
    ("st.b", 0xf0036400, 0x00009800, "d,i[1*]", 0x21000),
    ("st.h", 0xf0032400, 0x0000d800, "d,i[1*]", 0x11000),
    ("ld.b", 0xf0034400, 0x0000b800, "i[1*],d", 0x21000),
    ("ld.h", 0xf0030400, 0x0000f800, "i[1*],d", 0x11000),
    ("and.f", 0xc0020400, 0x300003fb, "1,2,d", 0x20),
    ("and", 0xc0000400, 0x300203fb, "1,2,d", 0x20),
    ("uld.b", 0xf0035800, 0x007ca400, "[i],d", 0x21000),
    ("uld.b", 0xf0035800, 0x0000a400, "i[1],d", 0x21000),
    ("uld.h", 0xf0031800, 0x007ce400, "[i],d", 0x11000),
    ("uld.h", 0xf0031800, 0x0000e400, "i[1],d", 0x11000),
    ("st.b", 0xf0036800, 0x007c9400, "d,[i]", 0x21000),
    ("st.b", 0xf0036800, 0x00009400, "d,i[1]", 0x21000),
    ("st.h", 0xf0032800, 0x007cd400, "d,[i]", 0x11000),
    ("st.h", 0xf0032800, 0x0000d400, "d,i[1]", 0x11000),
    ("ld.b", 0xf0034800, 0x007cb400, "[i],d", 0x21000),
    ("ld.b", 0xf0034800, 0x0000b400, "i[1],d", 0x21000),
    ("ld.h", 0xf0030800, 0x007cf400, "[i],d", 0x11000),
    ("ld.h", 0xf0030800, 0x0000f400, "i[1],d", 0x11000),
    ("bgt", 0xfe03c000, 0x00003807, "1", 0x40200),
    ("bgt", 0xfe03c000, 0x00003807, "143", 0x40200),
    ("bne", 0xf603c000, 0x08003807, "1", 0x40200),
    ("bne", 0xf603c000, 0x08003807, "143", 0x40200),
    ("bpl", 0xfa03c000, 0x04003807, "1", 0x40200),
    ("bpl", 0xfa03c000, 0x04003807, "143", 0x40200),
    ("bhi", 0xf203c000, 0x0c003807, "1", 0x40200),
    ("bhi", 0xf203c000, 0x0c003807, "143", 0x40200),
    ("bugt", 0xf203c000, 0x0c003807, "1", 0x40201),
    ("bugt", 0xf203c000, 0x0c003807, "143", 0x40201),
    ("nop(SBR)", 0xf203c000, 0x0c003800, "", 0x4000),
    ("bge", 0xfc03c000, 0x02003807, "1", 0x40200),
    ("bge", 0xfc03c000, 0x02003807, "143", 0x40200),
    ("bcc", 0xf403c000, 0x0a003807, "1", 0x40200),
    ("bcc", 0xf403c000, 0x0a003807, "143", 0x40200),
    ("bult", 0xf403c000, 0x0a003807, "1", 0x40201),
    ("bult", 0xf403c000, 0x0a003807, "143", 0x40201),
    ("bvc", 0xf803c000, 0x06003807, "1", 0x40200),
    ("bvc", 0xf803c000, 0x06003807, "143", 0x40200),
    ("bt", 0xf003c000, 0x0e003807, "1", 0x200),
    ("bt", 0xf003c000, 0x0e003807, "143", 0x200),
    ("nop(SPLS)", 0xf0030000, 0x0f808000, "", 0x1000),
    ("sha.f", 0x70030000, 0x80000000, "1,s,d", 0x10),
    ("st.h", 0xb0030000, 0x40000007, "d,2[*1]", 0x10100),
    ("st.h", 0xb0030000, 0x40000007, "d,[*162]", 0x10100),
    ("subb.f", 0x30030000, 0xc0000000, "1,J,d", 0x10),
    ("or.f", 0x50030000, 0xa0000000, "1,J,d", 0x10),
    ("st", 0x90030000, 0x60000000, "d,o[*1]", 0x80),
    ("addc.f", 0x10030000, 0xe0000000, "1,J,d", 0x10),
    ("xor.f", 0x60030000, 0x90000000, "1,J,d", 0x10),
    ("ld.h", 0xa0030000, 0x40000007, "2[*1],d", 0x10100),
    ("ld.h", 0xa0030000, 0x40000007, "[*162],d", 0x10100),
    ("sub.f", 0x20030000, 0xd0000000, "1,J,d", 0x10),
    ("and.f", 0x40030000, 0xb0000000, "1,L,d", 0x10),
    ("ld", 0x80030000, 0x70000000, "o[*1],d", 0x80),
    ("uld", 0x80030000, 0x70000000, "o[*1],d", 0x1),
    ("add.f", 0x00030000, 0xf0000000, "1,J,d", 0x10),
    ("mov", 0x40050000, 0xb07a0000, "L,d", 0x10),
    ("st", 0xf0010000, 0x00020000, "d,[Y]", 0x400),
    ("sha", 0x70010000, 0x80020000, "1,s,d", 0x10),
    ("st.h", 0xb0010000, 0x40020007, "d,2[1*]", 0x10100),
    ("st.h", 0xb0010000, 0x40020007, "d,[1*62]", 0x10100),
    ("subb", 0x30010000, 0xc0020000, "1,J,d", 0x10),
    ("mov", 0x50010000, 0xa07e0000, "J,d", 0x10),
    ("mov", 0x50010000, 0xa07e0000, "L,d", 0x10),
    ("or", 0x50010000, 0xa0020000, "1,J,d", 0x10),
    ("st", 0x90010000, 0x60020000, "d,o[1*]", 0x80),
    ("addc", 0x10010000, 0xe0020000, "1,J,d", 0x10),
    ("xor", 0x60010000, 0x90020000, "1,J,d", 0x10),
    ("ld.h", 0xa0010000, 0x40020007, "2[1*],d", 0x10100),
    ("ld.h", 0xa0010000, 0x40020007, "[1*62],d", 0x10100),
    ("sub", 0x20010000, 0xd0020000, "1,J,d", 0x10),
    ("and", 0x40010000, 0xb0020000, "1,L,d", 0x10),
    ("ld", 0x80010000, 0x70020000, "o[1*],d", 0x80),
    ("uld", 0x80010000, 0x70020000, "o[1*],d", 0x1),
    ("mov", 0x00010000, 0xf07e0000, "J,d", 0x10),
    ("add", 0x00010000, 0xf0020000, "1,J,d", 0x10),
    ("nop(SLI)", 0xf0020000, 0x0f810000, "", 0x800),
    ("mov", 0xf0020000, 0x00010000, "I,d", 0x800),
    ("sh.f", 0x70020000, 0x80010000, "1,s,d", 0x10),
    ("st.h", 0xb0020000, 0x40010007, "d,2[1]", 0x10100),
    ("st.h", 0xb0020000, 0x40010007, "d,[162]", 0x10100),
    ("subb.f", 0x30020000, 0xc0010000, "1,j,d", 0x10),
    ("or.f", 0x50020000, 0xa0010000, "1,j,d", 0x10),
    ("st", 0x90020000, 0x607d0000, "d,[o]", 0x80),
    ("st", 0x90020000, 0x60010000, "d,o[1]", 0x80),
    ("addc.f", 0x10020000, 0xe0010000, "1,j,d", 0x10),
    ("xor.f", 0x60020000, 0x90010000, "1,j,d", 0x10),
    ("ld.h", 0xa0020000, 0x40010007, "2[1],d", 0x10100),
    ("ld.h", 0xa0020000, 0x40010007, "[162],d", 0x10100),
    ("sub.f", 0x20020000, 0xd0010000, "1,j,d", 0x10),
    ("add.f", 0xc0020000, 0x300007fb, "1,2,d", 0x20),
    ("and.f", 0x40020000, 0xb0010000, "1,l,d", 0x10),
    ("ld", 0x80020000, 0x707d0000, "[o],d", 0x80),
    ("ld", 0x80020000, 0x70010000, "o[1],d", 0x80),
    ("uld", 0x80020000, 0x70010000, "[o],d", 0x1),
    ("uld", 0x80020000, 0x70010000, "o[1],d", 0x1),
    ("add.f", 0x00020000, 0xf0010000, "1,j,d", 0x10),
    ("mov", 0x40040000, 0xb07b0000, "l,d", 0x10),
    ("bgt", 0xee000000, 0x10000003, "B", 0x40200),
    ("bne", 0xe6000000, 0x18000003, "B", 0x40200),
    ("bpl", 0xea000000, 0x14000003, "B", 0x40200),
    ("bhi", 0xe2000000, 0x1c000003, "B", 0x40200),
    ("bugt", 0xe2000000, 0x1c000003, "B", 0x40201),
    ("nop(BR)", 0xe2000000, 0x1c000000, "", 0x200),
    ("bge", 0xec000000, 0x12000003, "B", 0x40200),
    ("bcc", 0xe4000000, 0x1a000003, "B", 0x40200),
    ("bult", 0xe4000000, 0x1a000003, "B", 0x40201),
    ("bvc", 0xe8000000, 0x16000003, "B", 0x40200),
    ("ld", 0xf0000000, 0x00030000, "[Y],d", 0x400),
    ("uld", 0xf0000000, 0x00030000, "[Y],d", 0x401),
    ("sh", 0x70000000, 0x80030000, "1,s,d", 0x10),
    ("subb", 0x30000000, 0xc0030000, "1,j,d", 0x10),
    ("nop(RRR)", 0xd0000000, 0x2f820000, "", 0x40),
    ("put", 0xd0000000, 0x20000000, "15(243),d", 0x40),
    ("mov", 0x50000000, 0xa07f0000, "j,d", 0x10),
    ("mov", 0x50000000, 0xa07f0000, "l,d", 0x10),
    ("or", 0x50000000, 0xa0030000, "1,j,d", 0x10),
    ("addc", 0x10000000, 0xe0030000, "1,j,d", 0x10),
    ("bt", 0xe0000000, 0x1e000003, "B", 0x200),
    ("mov", 0xe0000000, 0x1e000003, "B,P", 0x1),
    ("xor", 0x60000000, 0x90030000, "1,j,d", 0x10),
    ("sub", 0x20000000, 0xd0030000, "1,j,d", 0x10),
    ("mov", 0xc0000000, 0x307e07fb, "1,d", 0x20),
    ("add", 0xc0000000, 0x300207fb, "1,2,d", 0x20),
    ("nop(RR)", 0xc0000000, 0x3f820000, "", 0x20),
    ("and", 0x40000000, 0xb0030000, "1,l,d", 0x10),
    ("mov", 0x00000000, 0xf07f0000, "j,d", 0x10),
    ("add", 0x00000000, 0xf0030000, "1,j,d", 0x10),
    ("nop(RI)", 0x00000000, 0x8f820000, "", 0x10),
];
// ---- vax (vax.h votstrs) ----
#[rustfmt::skip]
const VAX_OPS: &[(&str, &str, u16)] = &[
    ("halt", "", 0x0000),
    ("nop", "", 0x0001),
    ("rei", "", 0x0002),
    ("bpt", "", 0x0003),
    ("ret", "", 0x0004),
    ("rsb", "", 0x0005),
    ("ldpctx", "", 0x0006),
    ("svpctx", "", 0x0007),
    ("cvtps", "rwabrwab", 0x0008),
    ("cvtsp", "rwabrwab", 0x0009),
    ("index", "rlrlrlrlrlwl", 0x000a),
    ("crc", "abrlrwab", 0x000b),
    ("prober", "rbrwab", 0x000c),
    ("probew", "rbrwab", 0x000d),
    ("insque", "abab", 0x000e),
    ("remque", "abwl", 0x000f),
    ("bsbb", "bb", 0x0010),
    ("brb", "bb", 0x0011),
    ("bneq", "bb", 0x0012),
    ("bnequ", "bb", 0x0012),
    ("beql", "bb", 0x0013),
    ("beqlu", "bb", 0x0013),
    ("bgtr", "bb", 0x0014),
    ("bleq", "bb", 0x0015),
    ("jsb", "ab", 0x0016),
    ("jmp", "ab", 0x0017),
    ("bgeq", "bb", 0x0018),
    ("blss", "bb", 0x0019),
    ("bgtru", "bb", 0x001a),
    ("blequ", "bb", 0x001b),
    ("bvc", "bb", 0x001c),
    ("bvs", "bb", 0x001d),
    ("bcc", "bb", 0x001e),
    ("bgequ", "bb", 0x001e),
    ("blssu", "bb", 0x001f),
    ("bcs", "bb", 0x001f),
    ("addp4", "rwabrwab", 0x0020),
    ("addp6", "rwabrwabrwab", 0x0021),
    ("subp4", "rwabrwab", 0x0022),
    ("subp6", "rwabrwabrwab", 0x0023),
    ("cvtpt", "rwababrwab", 0x0024),
    ("mulp", "rwabrwabrwab", 0x0025),
    ("cvttp", "rwababrwab", 0x0026),
    ("divp", "rwabrwabrwab", 0x0027),
    ("movc3", "rwabab", 0x0028),
    ("cmpc3", "rwabab", 0x0029),
    ("scanc", "rwababrb", 0x002a),
    ("spanc", "rwababrb", 0x002b),
    ("movc5", "rwabrbrwab", 0x002c),
    ("cmpc5", "rwabrbrwab", 0x002d),
    ("movtc", "rwabrbabrwab", 0x002e),
    ("movtuc", "rwabrbabrwab", 0x002f),
    ("bsbw", "bw", 0x0030),
    ("brw", "bw", 0x0031),
    ("cvtwl", "rwwl", 0x0032),
    ("cvtwb", "rwwb", 0x0033),
    ("movp", "rwabab", 0x0034),
    ("cmpp3", "rwabab", 0x0035),
    ("cvtpl", "rwabwl", 0x0036),
    ("cmpp4", "rwabrwab", 0x0037),
    ("editpc", "rwababab", 0x0038),
    ("matchc", "rwabrwab", 0x0039),
    ("locc", "rbrwab", 0x003a),
    ("skpc", "rbrwab", 0x003b),
    ("movzwl", "rwwl", 0x003c),
    ("acbw", "rwrwmwbw", 0x003d),
    ("movaw", "awwl", 0x003e),
    ("pushaw", "aw", 0x003f),
    ("addf2", "rfmf", 0x0040),
    ("addf3", "rfrfwf", 0x0041),
    ("subf2", "rfmf", 0x0042),
    ("subf3", "rfrfwf", 0x0043),
    ("mulf2", "rfmf", 0x0044),
    ("mulf3", "rfrfwf", 0x0045),
    ("divf2", "rfmf", 0x0046),
    ("divf3", "rfrfwf", 0x0047),
    ("cvtfb", "rfwb", 0x0048),
    ("cvtfw", "rfww", 0x0049),
    ("cvtfl", "rfwl", 0x004a),
    ("cvtrfl", "rfwl", 0x004b),
    ("cvtbf", "rbwf", 0x004c),
    ("cvtwf", "rwwf", 0x004d),
    ("cvtlf", "rlwf", 0x004e),
    ("acbf", "rfrfmfbw", 0x004f),
    ("movf", "rfwf", 0x0050),
    ("cmpf", "rfrf", 0x0051),
    ("mnegf", "rfwf", 0x0052),
    ("tstf", "rf", 0x0053),
    ("emodf", "rfrbrfwlwf", 0x0054),
    ("polyf", "rfrwab", 0x0055),
    ("cvtfd", "rfwd", 0x0056),
    ("adawi", "rwmw", 0x0058),
    ("insqhi", "abaq", 0x005c),
    ("insqti", "abaq", 0x005d),
    ("remqhi", "aqwl", 0x005e),
    ("remqti", "aqwl", 0x005f),
    ("addd2", "rdmd", 0x0060),
    ("addd3", "rdrdwd", 0x0061),
    ("subd2", "rdmd", 0x0062),
    ("subd3", "rdrdwd", 0x0063),
    ("muld2", "rdmd", 0x0064),
    ("muld3", "rdrdwd", 0x0065),
    ("divd2", "rdmd", 0x0066),
    ("divd3", "rdrdwd", 0x0067),
    ("cvtdb", "rdwb", 0x0068),
    ("cvtdw", "rdww", 0x0069),
    ("cvtdl", "rdwl", 0x006a),
    ("cvtrdl", "rdwl", 0x006b),
    ("cvtbd", "rbwd", 0x006c),
    ("cvtwd", "rwwd", 0x006d),
    ("cvtld", "rlwd", 0x006e),
    ("acbd", "rdrdmdbw", 0x006f),
    ("movd", "rdwd", 0x0070),
    ("cmpd", "rdrd", 0x0071),
    ("mnegd", "rdwd", 0x0072),
    ("tstd", "rd", 0x0073),
    ("emodd", "rdrbrdwlwd", 0x0074),
    ("polyd", "rdrwab", 0x0075),
    ("cvtdf", "rdwf", 0x0076),
    ("ashl", "rbrlwl", 0x0078),
    ("ashq", "rbrqwq", 0x0079),
    ("emul", "rlrlrlwq", 0x007a),
    ("ediv", "rlrqwlwl", 0x007b),
    ("clrd", "wd", 0x007c),
    ("clrg", "wg", 0x007c),
    ("clrq", "wd", 0x007c),
    ("movq", "rqwq", 0x007d),
    ("movaq", "aqwl", 0x007e),
    ("movad", "adwl", 0x007e),
    ("pushaq", "aq", 0x007f),
    ("pushad", "ad", 0x007f),
    ("addb2", "rbmb", 0x0080),
    ("addb3", "rbrbwb", 0x0081),
    ("subb2", "rbmb", 0x0082),
    ("subb3", "rbrbwb", 0x0083),
    ("mulb2", "rbmb", 0x0084),
    ("mulb3", "rbrbwb", 0x0085),
    ("divb2", "rbmb", 0x0086),
    ("divb3", "rbrbwb", 0x0087),
    ("bisb2", "rbmb", 0x0088),
    ("bisb3", "rbrbwb", 0x0089),
    ("bicb2", "rbmb", 0x008a),
    ("bicb3", "rbrbwb", 0x008b),
    ("xorb2", "rbmb", 0x008c),
    ("xorb3", "rbrbwb", 0x008d),
    ("mnegb", "rbwb", 0x008e),
    ("caseb", "rbrbrb", 0x008f),
    ("movb", "rbwb", 0x0090),
    ("cmpb", "rbrb", 0x0091),
    ("mcomb", "rbwb", 0x0092),
    ("bitb", "rbrb", 0x0093),
    ("clrb", "wb", 0x0094),
    ("tstb", "rb", 0x0095),
    ("incb", "mb", 0x0096),
    ("decb", "mb", 0x0097),
    ("cvtbl", "rbwl", 0x0098),
    ("cvtbw", "rbww", 0x0099),
    ("movzbl", "rbwl", 0x009a),
    ("movzbw", "rbww", 0x009b),
    ("rotl", "rbrlwl", 0x009c),
    ("acbb", "rbrbmbbw", 0x009d),
    ("movab", "abwl", 0x009e),
    ("pushab", "ab", 0x009f),
    ("addw2", "rwmw", 0x00a0),
    ("addw3", "rwrwww", 0x00a1),
    ("subw2", "rwmw", 0x00a2),
    ("subw3", "rwrwww", 0x00a3),
    ("mulw2", "rwmw", 0x00a4),
    ("mulw3", "rwrwww", 0x00a5),
    ("divw2", "rwmw", 0x00a6),
    ("divw3", "rwrwww", 0x00a7),
    ("bisw2", "rwmw", 0x00a8),
    ("bisw3", "rwrwww", 0x00a9),
    ("bicw2", "rwmw", 0x00aa),
    ("bicw3", "rwrwww", 0x00ab),
    ("xorw2", "rwmw", 0x00ac),
    ("xorw3", "rwrwww", 0x00ad),
    ("mnegw", "rwww", 0x00ae),
    ("casew", "rwrwrw", 0x00af),
    ("movw", "rwww", 0x00b0),
    ("cmpw", "rwrw", 0x00b1),
    ("mcomw", "rwww", 0x00b2),
    ("bitw", "rwrw", 0x00b3),
    ("clrw", "ww", 0x00b4),
    ("tstw", "rw", 0x00b5),
    ("incw", "mw", 0x00b6),
    ("decw", "mw", 0x00b7),
    ("bispsw", "rw", 0x00b8),
    ("bicpsw", "rw", 0x00b9),
    ("popr", "rw", 0x00ba),
    ("pushr", "rw", 0x00bb),
    ("chmk", "rw", 0x00bc),
    ("chme", "rw", 0x00bd),
    ("chms", "rw", 0x00be),
    ("chmu", "rw", 0x00bf),
    ("addl2", "rlml", 0x00c0),
    ("addl3", "rlrlwl", 0x00c1),
    ("subl2", "rlml", 0x00c2),
    ("subl3", "rlrlwl", 0x00c3),
    ("mull2", "rlml", 0x00c4),
    ("mull3", "rlrlwl", 0x00c5),
    ("divl2", "rlml", 0x00c6),
    ("divl3", "rlrlwl", 0x00c7),
    ("bisl2", "rlml", 0x00c8),
    ("bisl3", "rlrlwl", 0x00c9),
    ("bicl2", "rlml", 0x00ca),
    ("bicl3", "rlrlwl", 0x00cb),
    ("xorl2", "rlml", 0x00cc),
    ("xorl3", "rlrlwl", 0x00cd),
    ("mnegl", "rlwl", 0x00ce),
    ("casel", "rlrlrl", 0x00cf),
    ("movl", "rlwl", 0x00d0),
    ("cmpl", "rlrl", 0x00d1),
    ("mcoml", "rlwl", 0x00d2),
    ("bitl", "rlrl", 0x00d3),
    ("clrf", "wf", 0x00d4),
    ("clrl", "wl", 0x00d4),
    ("tstl", "rl", 0x00d5),
    ("incl", "ml", 0x00d6),
    ("decl", "ml", 0x00d7),
    ("adwc", "rlml", 0x00d8),
    ("sbwc", "rlml", 0x00d9),
    ("mtpr", "rlrl", 0x00da),
    ("mfpr", "rlwl", 0x00db),
    ("movpsl", "wl", 0x00dc),
    ("pushl", "rl", 0x00dd),
    ("moval", "alwl", 0x00de),
    ("movaf", "afwl", 0x00de),
    ("pushal", "al", 0x00df),
    ("pushaf", "af", 0x00df),
    ("bbs", "rlvbbb", 0x00e0),
    ("bbc", "rlvbbb", 0x00e1),
    ("bbss", "rlvbbb", 0x00e2),
    ("bbcs", "rlvbbb", 0x00e3),
    ("bbsc", "rlvbbb", 0x00e4),
    ("bbcc", "rlvbbb", 0x00e5),
    ("bbssi", "rlvbbb", 0x00e6),
    ("bbcci", "rlvbbb", 0x00e7),
    ("blbs", "rlbb", 0x00e8),
    ("blbc", "rlbb", 0x00e9),
    ("ffs", "rlrbvbwl", 0x00ea),
    ("ffc", "rlrbvbwl", 0x00eb),
    ("cmpv", "rlrbvbrl", 0x00ec),
    ("cmpzv", "rlrbvbrl", 0x00ed),
    ("extv", "rlrbvbwl", 0x00ee),
    ("extzv", "rlrbvbwl", 0x00ef),
    ("insv", "rlrlrbvb", 0x00f0),
    ("acbl", "rlrlmlbw", 0x00f1),
    ("aoblss", "rlmlbb", 0x00f2),
    ("aobleq", "rlmlbb", 0x00f3),
    ("sobgeq", "mlbb", 0x00f4),
    ("sobgtr", "mlbb", 0x00f5),
    ("cvtlb", "rlwb", 0x00f6),
    ("cvtlw", "rlww", 0x00f7),
    ("ashp", "rbrwabrbrwab", 0x00f8),
    ("cvtlp", "rlrwab", 0x00f9),
    ("callg", "abab", 0x00fa),
    ("calls", "rlab", 0x00fb),
    ("xfc", "", 0x00fc),
    ("cvtdh", "rdwh", 0x32fd),
    ("cvtgf", "rgwh", 0x33fd),
    ("addg2", "rgmg", 0x40fd),
    ("addg3", "rgrgwg", 0x41fd),
    ("subg2", "rgmg", 0x42fd),
    ("subg3", "rgrgwg", 0x43fd),
    ("mulg2", "rgmg", 0x44fd),
    ("mulg3", "rgrgwg", 0x45fd),
    ("divg2", "rgmg", 0x46fd),
    ("divg3", "rgrgwg", 0x47fd),
    ("cvtgb", "rgwb", 0x48fd),
    ("cvtgw", "rgww", 0x49fd),
    ("cvtgl", "rgwl", 0x4afd),
    ("cvtrgl", "rgwl", 0x4bfd),
    ("cvtbg", "rbwg", 0x4cfd),
    ("cvtwg", "rwwg", 0x4dfd),
    ("cvtlg", "rlwg", 0x4efd),
    ("acbg", "rgrgmgbw", 0x4ffd),
    ("movg", "rgwg", 0x50fd),
    ("cmpg", "rgrg", 0x51fd),
    ("mnegg", "rgwg", 0x52fd),
    ("tstg", "rg", 0x53fd),
    ("emodg", "rgrwrgwlwg", 0x54fd),
    ("polyg", "rgrwab", 0x55fd),
    ("cvtgh", "rgwh", 0x56fd),
    ("addh2", "rhmh", 0x60fd),
    ("addh3", "rhrhwh", 0x61fd),
    ("subh2", "rhmh", 0x62fd),
    ("subh3", "rhrhwh", 0x63fd),
    ("mulh2", "rhmh", 0x64fd),
    ("mulh3", "rhrhwh", 0x65fd),
    ("divh2", "rhmh", 0x66fd),
    ("divh3", "rhrhwh", 0x67fd),
    ("cvthb", "rhwb", 0x68fd),
    ("cvthw", "rhww", 0x69fd),
    ("cvthl", "rhwl", 0x6afd),
    ("cvtrhl", "rhwl", 0x6bfd),
    ("cvtbh", "rbwh", 0x6cfd),
    ("cvtwh", "rwwh", 0x6dfd),
    ("cvtlh", "rlwh", 0x6efd),
    ("acbh", "rhrhmhbw", 0x6ffd),
    ("movh", "rhwh", 0x70fd),
    ("cmph", "rhrh", 0x71fd),
    ("mnegh", "rhwh", 0x72fd),
    ("tsth", "rh", 0x73fd),
    ("emodh", "rhrwrhwlwh", 0x74fd),
    ("polyh", "rhrwab", 0x75fd),
    ("cvthg", "rhwg", 0x76fd),
    ("clrh", "wh", 0x7cfd),
    ("clro", "wo", 0x7cfd),
    ("movo", "rowo", 0x7dfd),
    ("movah", "ahwl", 0x7efd),
    ("movao", "aowl", 0x7efd),
    ("pushah", "ah", 0x7ffd),
    ("pushao", "ao", 0x7ffd),
    ("cvtfh", "rfwh", 0x98fd),
    ("cvtfg", "rfwg", 0x99fd),
    ("cvthf", "rhwf", 0xf6fd),
    ("cvthd", "rhwd", 0xf7fd),
    ("bugl", "rl", 0xfdff),
    ("bugw", "rw", 0xfeff),
    ("", "", 0x0000),
];
// ---- s390.gnu (s390-opc.c operands + s390-opc.tab) ----
#[rustfmt::skip]
const S390GNU_OPERANDS: &[(u8, u8, u32)] = &[
    (0, 0, 0x0),
    (4, 8, 0x1),
    (4, 12, 0x1),
    (4, 16, 0x1),
    (4, 20, 0x1),
    (4, 24, 0x1),
    (4, 28, 0x1),
    (4, 32, 0x1),
    (4, 8, 0x401),
    (4, 12, 0x401),
    (4, 16, 0x401),
    (4, 20, 0x401),
    (4, 24, 0x401),
    (4, 28, 0x401),
    (4, 32, 0x401),
    (4, 8, 0x2),
    (4, 12, 0x2),
    (4, 16, 0x2),
    (4, 24, 0x2),
    (4, 28, 0x2),
    (4, 32, 0x2),
    (4, 8, 0x402),
    (4, 12, 0x402),
    (4, 16, 0x402),
    (4, 24, 0x402),
    (4, 28, 0x402),
    (4, 32, 0x402),
    (4, 8, 0x800),
    (4, 12, 0x800),
    (4, 12, 0x1800),
    (4, 16, 0x800),
    (4, 32, 0x800),
    (4, 8, 0x4),
    (4, 12, 0x4),
    (4, 24, 0x4),
    (4, 28, 0x4),
    (4, 8, 0x8),
    (4, 12, 0x8),
    (4, 16, 0x21),
    (4, 32, 0x21),
    (4, 12, 0x41),
    (4, 12, 0x840),
    (12, 20, 0x10),
    (12, 36, 0x10),
    (20, 20, 0x110),
    (4, 8, 0x200),
    (4, 12, 0x200),
    (8, 8, 0x200),
    (8, 8, 0x100),
    (8, 32, 0x100),
    (12, 12, 0x100),
    (16, 16, 0x100),
    (16, 32, 0x100),
    (24, 24, 0x100),
    (32, 16, 0x100),
    (4, 8, 0x0),
    (4, 12, 0x0),
    (4, 16, 0x0),
    (4, 20, 0x0),
    (4, 24, 0x0),
    (4, 24, 0x2000),
    (4, 24, 0x4000),
    (4, 24, 0x6000),
    (4, 28, 0x0),
    (4, 28, 0x8000),
    (4, 32, 0x0),
    (4, 36, 0x0),
    (8, 8, 0x0),
    (8, 16, 0x0),
    (6, 26, 0x0),
    (8, 24, 0x0),
    (8, 28, 0x0),
    (8, 32, 0x0),
    (12, 16, 0x0),
    (16, 16, 0x0),
    (16, 32, 0x0),
    (32, 16, 0x0),
    (12, 12, 0x80),
    (16, 16, 0x80),
    (16, 32, 0x80),
    (24, 24, 0x80),
    (32, 16, 0x80),
];
type S390GnuOp = (&'static str, [u8; 6], [u8; 6], [u8; 6], u8, u8);
#[rustfmt::skip]
const S390GNU_OPS: &[S390GnuOp] = &[
    ("dp", [253, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("mp", [252, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("sp", [251, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("ap", [250, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("cp", [249, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("zap", [248, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("unpk", [243, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("pack", [242, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("mvo", [241, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 46, 39], 3, 0),
    ("srp", [240, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 45, 38, 43, 39, 56], 3, 0),
    ("lmd", [239, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 43, 39], 2, 0),
    ("plo", [238, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 38, 2, 43, 39], 3, 0),
    ("cxpt", [237, 0, 0, 0, 0, 175], [255, 0, 0, 0, 0, 255], [26, 42, 47, 38, 66, 0], 2, 0),
    ("cdpt", [237, 0, 0, 0, 0, 174], [255, 0, 0, 0, 0, 255], [20, 42, 47, 38, 66, 0], 2, 0),
    ("cpxt", [237, 0, 0, 0, 0, 173], [255, 0, 0, 0, 0, 255], [26, 42, 47, 38, 66, 0], 2, 0),
    ("cpdt", [237, 0, 0, 0, 0, 172], [255, 0, 0, 0, 0, 255], [20, 42, 47, 38, 66, 0], 2, 0),
    ("cxzt", [237, 0, 0, 0, 0, 171], [255, 0, 0, 0, 0, 255], [26, 42, 47, 38, 66, 0], 2, 0),
    ("cdzt", [237, 0, 0, 0, 0, 170], [255, 0, 0, 0, 0, 255], [20, 42, 47, 38, 66, 0], 2, 0),
    ("czxt", [237, 0, 0, 0, 0, 169], [255, 0, 0, 0, 0, 255], [26, 42, 47, 38, 66, 0], 2, 0),
    ("czdt", [237, 0, 0, 0, 0, 168], [255, 0, 0, 0, 0, 255], [20, 42, 47, 38, 66, 0], 2, 0),
    ("stdy", [237, 0, 0, 0, 0, 103], [255, 0, 0, 0, 0, 255], [15, 44, 40, 38, 0, 0], 2, 0),
    ("stey", [237, 0, 0, 0, 0, 102], [255, 0, 0, 0, 0, 255], [15, 44, 40, 38, 0, 0], 2, 0),
    ("ldy", [237, 0, 0, 0, 0, 101], [255, 0, 0, 0, 0, 255], [15, 44, 40, 38, 0, 0], 2, 0),
    ("ley", [237, 0, 0, 0, 0, 100], [255, 0, 0, 0, 0, 255], [15, 44, 40, 38, 0, 0], 2, 0),
    ("tdgxt", [237, 0, 0, 0, 0, 89], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 2, 0),
    ("tdcxt", [237, 0, 0, 0, 0, 88], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 2, 0),
    ("tdgdt", [237, 0, 0, 0, 0, 85], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 2, 0),
    ("tdcdt", [237, 0, 0, 0, 0, 84], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 2, 0),
    ("tdget", [237, 0, 0, 0, 0, 81], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 2, 0),
    ("tdcet", [237, 0, 0, 0, 0, 80], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 2, 0),
    ("srxt", [237, 0, 0, 0, 0, 73], [255, 0, 0, 0, 15, 255], [26, 21, 42, 40, 38, 0], 2, 0),
    ("slxt", [237, 0, 0, 0, 0, 72], [255, 0, 0, 0, 15, 255], [26, 21, 42, 40, 38, 0], 2, 0),
    ("srdt", [237, 0, 0, 0, 0, 65], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("sldt", [237, 0, 0, 0, 0, 64], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("msd", [237, 0, 0, 0, 0, 63], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("mad", [237, 0, 0, 0, 0, 62], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("myh", [237, 0, 0, 0, 0, 61], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("mayh", [237, 0, 0, 0, 0, 60], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("my", [237, 0, 0, 0, 0, 59], [255, 0, 0, 0, 15, 255], [26, 15, 42, 40, 38, 0], 2, 0),
    ("may", [237, 0, 0, 0, 0, 58], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("myl", [237, 0, 0, 0, 0, 57], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("mayl", [237, 0, 0, 0, 0, 56], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 2, 0),
    ("mee", [237, 0, 0, 0, 0, 55], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sqd", [237, 0, 0, 0, 0, 53], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sqe", [237, 0, 0, 0, 0, 52], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mse", [237, 0, 0, 0, 0, 47], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("mae", [237, 0, 0, 0, 0, 46], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("lxe", [237, 0, 0, 0, 0, 38], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("lxd", [237, 0, 0, 0, 0, 37], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("lde", [237, 0, 0, 0, 0, 36], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("msdb", [237, 0, 0, 0, 0, 31], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("madb", [237, 0, 0, 0, 0, 30], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("ddb", [237, 0, 0, 0, 0, 29], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mdb", [237, 0, 0, 0, 0, 28], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sdb", [237, 0, 0, 0, 0, 27], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("adb", [237, 0, 0, 0, 0, 26], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("cdb", [237, 0, 0, 0, 0, 25], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("kdb", [237, 0, 0, 0, 0, 24], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("meeb", [237, 0, 0, 0, 0, 23], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sqdb", [237, 0, 0, 0, 0, 21], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sqeb", [237, 0, 0, 0, 0, 20], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("tcxb", [237, 0, 0, 0, 0, 18], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("tcdb", [237, 0, 0, 0, 0, 17], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("tceb", [237, 0, 0, 0, 0, 16], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mseb", [237, 0, 0, 0, 0, 15], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("maeb", [237, 0, 0, 0, 0, 14], [255, 0, 0, 0, 15, 255], [20, 15, 42, 40, 38, 0], 3, 0),
    ("deb", [237, 0, 0, 0, 0, 13], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mdeb", [237, 0, 0, 0, 0, 12], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("seb", [237, 0, 0, 0, 0, 11], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("aeb", [237, 0, 0, 0, 0, 10], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ceb", [237, 0, 0, 0, 0, 9], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("keb", [237, 0, 0, 0, 0, 8], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mxdb", [237, 0, 0, 0, 0, 7], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("lxeb", [237, 0, 0, 0, 0, 6], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("lxdb", [237, 0, 0, 0, 0, 5], [255, 0, 0, 0, 255, 255], [21, 42, 40, 38, 0, 0], 3, 0),
    ("ldeb", [237, 0, 0, 0, 0, 4], [255, 0, 0, 0, 255, 255], [15, 42, 40, 38, 0, 0], 3, 0),
    ("lochhino", [236, 14, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghino", [236, 14, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochino", [236, 14, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinh", [236, 13, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinp", [236, 13, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinh", [236, 13, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinp", [236, 13, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinh", [236, 13, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinp", [236, 13, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibnh", [236, 12, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clible", [236, 12, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibnh", [236, 12, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cible", [236, 12, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibnh", [236, 12, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgible", [236, 12, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibnh", [236, 12, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgible", [236, 12, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clijnh", [236, 12, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijle", [236, 12, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cijnh", [236, 12, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijle", [236, 12, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgijnh", [236, 12, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijle", [236, 12, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgijnh", [236, 12, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijle", [236, 12, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhile", [236, 12, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghile", [236, 12, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochile", [236, 12, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinl", [236, 11, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinm", [236, 11, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinl", [236, 11, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinm", [236, 11, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinl", [236, 11, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinm", [236, 11, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibnl", [236, 10, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clibhe", [236, 10, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibnl", [236, 10, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cibhe", [236, 10, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibnl", [236, 10, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgibhe", [236, 10, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibnl", [236, 10, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgibhe", [236, 10, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clijnl", [236, 10, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijhe", [236, 10, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cijnl", [236, 10, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijhe", [236, 10, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgijnl", [236, 10, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijhe", [236, 10, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgijnl", [236, 10, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijhe", [236, 10, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhihe", [236, 10, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghihe", [236, 10, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochihe", [236, 10, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinlh", [236, 9, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinlh", [236, 9, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinlh", [236, 9, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibe", [236, 8, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clibnlh", [236, 8, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibe", [236, 8, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cibnlh", [236, 8, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibe", [236, 8, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgibnlh", [236, 8, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibe", [236, 8, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgibnlh", [236, 8, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clije", [236, 8, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijnlh", [236, 8, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cije", [236, 8, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijnlh", [236, 8, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgije", [236, 8, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijnlh", [236, 8, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgije", [236, 8, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijnlh", [236, 8, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhie", [236, 8, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhiz", [236, 8, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghie", [236, 8, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghiz", [236, 8, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochie", [236, 8, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochiz", [236, 8, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhine", [236, 7, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinz", [236, 7, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghine", [236, 7, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinz", [236, 7, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochine", [236, 7, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinz", [236, 7, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibne", [236, 6, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cliblh", [236, 6, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibne", [236, 6, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("ciblh", [236, 6, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibne", [236, 6, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgiblh", [236, 6, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibne", [236, 6, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgiblh", [236, 6, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clijne", [236, 6, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijlh", [236, 6, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cijne", [236, 6, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijlh", [236, 6, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgijne", [236, 6, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijlh", [236, 6, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgijne", [236, 6, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijlh", [236, 6, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhilh", [236, 6, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghilh", [236, 6, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochilh", [236, 6, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinhe", [236, 5, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinhe", [236, 5, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinhe", [236, 5, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibl", [236, 4, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clibnhe", [236, 4, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibl", [236, 4, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cibnhe", [236, 4, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibl", [236, 4, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgibnhe", [236, 4, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibl", [236, 4, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgibnhe", [236, 4, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clijl", [236, 4, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijnhe", [236, 4, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cijl", [236, 4, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijnhe", [236, 4, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgijl", [236, 4, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijnhe", [236, 4, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgijl", [236, 4, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijnhe", [236, 4, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhil", [236, 4, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhim", [236, 4, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghil", [236, 4, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghim", [236, 4, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochil", [236, 4, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochim", [236, 4, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhinle", [236, 3, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghinle", [236, 3, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochinle", [236, 3, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clibh", [236, 2, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clibnle", [236, 2, 0, 0, 0, 255], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cibh", [236, 2, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cibnle", [236, 2, 0, 0, 0, 254], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clgibh", [236, 2, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("clgibnle", [236, 2, 0, 0, 0, 253], [255, 15, 0, 0, 0, 255], [1, 72, 42, 38, 0, 0], 2, 0),
    ("cgibh", [236, 2, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("cgibnle", [236, 2, 0, 0, 0, 252], [255, 15, 0, 0, 0, 255], [1, 49, 42, 38, 0, 0], 2, 0),
    ("clijh", [236, 2, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clijnle", [236, 2, 0, 0, 0, 127], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cijh", [236, 2, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cijnle", [236, 2, 0, 0, 0, 126], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("clgijh", [236, 2, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("clgijnle", [236, 2, 0, 0, 0, 125], [255, 15, 0, 0, 0, 255], [1, 72, 78, 0, 0, 0], 2, 0),
    ("cgijh", [236, 2, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("cgijnle", [236, 2, 0, 0, 0, 124], [255, 15, 0, 0, 0, 255], [1, 49, 78, 0, 0, 0], 2, 0),
    ("lochhih", [236, 2, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhip", [236, 2, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghih", [236, 2, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghip", [236, 2, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochih", [236, 2, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochip", [236, 2, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochhio", [236, 1, 0, 0, 0, 78], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("locghio", [236, 1, 0, 0, 0, 70], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lochio", [236, 1, 0, 0, 0, 66], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("risbgnz", [236, 0, 0, 128, 0, 89], [255, 0, 0, 192, 0, 255], [1, 2, 68, 69, 72, 0], 2, 0),
    ("risbgz", [236, 0, 0, 128, 0, 85], [255, 0, 0, 192, 0, 255], [1, 2, 68, 69, 72, 0], 2, 0),
    ("clrbnh", [236, 0, 0, 0, 192, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrble", [236, 0, 0, 0, 192, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbnh", [236, 0, 0, 0, 192, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crble", [236, 0, 0, 0, 192, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbnh", [236, 0, 0, 0, 192, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrble", [236, 0, 0, 0, 192, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbnh", [236, 0, 0, 0, 192, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrble", [236, 0, 0, 0, 192, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrjnh", [236, 0, 0, 0, 192, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjle", [236, 0, 0, 0, 192, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjnh", [236, 0, 0, 0, 192, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjle", [236, 0, 0, 0, 192, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfitnh", [236, 0, 0, 0, 192, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfitle", [236, 0, 0, 0, 192, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("citnh", [236, 0, 0, 0, 192, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("citle", [236, 0, 0, 0, 192, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgitnh", [236, 0, 0, 0, 192, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgitle", [236, 0, 0, 0, 192, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgitnh", [236, 0, 0, 0, 192, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgitle", [236, 0, 0, 0, 192, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrjnh", [236, 0, 0, 0, 192, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjle", [236, 0, 0, 0, 192, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjnh", [236, 0, 0, 0, 192, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjle", [236, 0, 0, 0, 192, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrbnl", [236, 0, 0, 0, 160, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrbhe", [236, 0, 0, 0, 160, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbnl", [236, 0, 0, 0, 160, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbhe", [236, 0, 0, 0, 160, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbnl", [236, 0, 0, 0, 160, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbhe", [236, 0, 0, 0, 160, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbnl", [236, 0, 0, 0, 160, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbhe", [236, 0, 0, 0, 160, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrjnl", [236, 0, 0, 0, 160, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjhe", [236, 0, 0, 0, 160, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjnl", [236, 0, 0, 0, 160, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjhe", [236, 0, 0, 0, 160, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfitnl", [236, 0, 0, 0, 160, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfithe", [236, 0, 0, 0, 160, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("citnl", [236, 0, 0, 0, 160, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cithe", [236, 0, 0, 0, 160, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgitnl", [236, 0, 0, 0, 160, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgithe", [236, 0, 0, 0, 160, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgitnl", [236, 0, 0, 0, 160, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgithe", [236, 0, 0, 0, 160, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrjnl", [236, 0, 0, 0, 160, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjhe", [236, 0, 0, 0, 160, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjnl", [236, 0, 0, 0, 160, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjhe", [236, 0, 0, 0, 160, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrbe", [236, 0, 0, 0, 128, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrbnlh", [236, 0, 0, 0, 128, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbe", [236, 0, 0, 0, 128, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbnlh", [236, 0, 0, 0, 128, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbe", [236, 0, 0, 0, 128, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbnlh", [236, 0, 0, 0, 128, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbe", [236, 0, 0, 0, 128, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbnlh", [236, 0, 0, 0, 128, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrje", [236, 0, 0, 0, 128, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjnlh", [236, 0, 0, 0, 128, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crje", [236, 0, 0, 0, 128, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjnlh", [236, 0, 0, 0, 128, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfite", [236, 0, 0, 0, 128, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfitnlh", [236, 0, 0, 0, 128, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cite", [236, 0, 0, 0, 128, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("citnlh", [236, 0, 0, 0, 128, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgite", [236, 0, 0, 0, 128, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgitnlh", [236, 0, 0, 0, 128, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgite", [236, 0, 0, 0, 128, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgitnlh", [236, 0, 0, 0, 128, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrje", [236, 0, 0, 0, 128, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjnlh", [236, 0, 0, 0, 128, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrje", [236, 0, 0, 0, 128, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjnlh", [236, 0, 0, 0, 128, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrbne", [236, 0, 0, 0, 96, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrblh", [236, 0, 0, 0, 96, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbne", [236, 0, 0, 0, 96, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crblh", [236, 0, 0, 0, 96, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbne", [236, 0, 0, 0, 96, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrblh", [236, 0, 0, 0, 96, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbne", [236, 0, 0, 0, 96, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrblh", [236, 0, 0, 0, 96, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrjne", [236, 0, 0, 0, 96, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjlh", [236, 0, 0, 0, 96, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjne", [236, 0, 0, 0, 96, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjlh", [236, 0, 0, 0, 96, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfitne", [236, 0, 0, 0, 96, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfitlh", [236, 0, 0, 0, 96, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("citne", [236, 0, 0, 0, 96, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("citlh", [236, 0, 0, 0, 96, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgitne", [236, 0, 0, 0, 96, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgitlh", [236, 0, 0, 0, 96, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgitne", [236, 0, 0, 0, 96, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgitlh", [236, 0, 0, 0, 96, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrjne", [236, 0, 0, 0, 96, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjlh", [236, 0, 0, 0, 96, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjne", [236, 0, 0, 0, 96, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjlh", [236, 0, 0, 0, 96, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrbl", [236, 0, 0, 0, 64, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrbnhe", [236, 0, 0, 0, 64, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbl", [236, 0, 0, 0, 64, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbnhe", [236, 0, 0, 0, 64, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbl", [236, 0, 0, 0, 64, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbnhe", [236, 0, 0, 0, 64, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbl", [236, 0, 0, 0, 64, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbnhe", [236, 0, 0, 0, 64, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrjl", [236, 0, 0, 0, 64, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjnhe", [236, 0, 0, 0, 64, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjl", [236, 0, 0, 0, 64, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjnhe", [236, 0, 0, 0, 64, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfitl", [236, 0, 0, 0, 64, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfitnhe", [236, 0, 0, 0, 64, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("citl", [236, 0, 0, 0, 64, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("citnhe", [236, 0, 0, 0, 64, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgitl", [236, 0, 0, 0, 64, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgitnhe", [236, 0, 0, 0, 64, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgitl", [236, 0, 0, 0, 64, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgitnhe", [236, 0, 0, 0, 64, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrjl", [236, 0, 0, 0, 64, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjnhe", [236, 0, 0, 0, 64, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjl", [236, 0, 0, 0, 64, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjnhe", [236, 0, 0, 0, 64, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrbh", [236, 0, 0, 0, 32, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrbnle", [236, 0, 0, 0, 32, 247], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbh", [236, 0, 0, 0, 32, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("crbnle", [236, 0, 0, 0, 32, 246], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbh", [236, 0, 0, 0, 32, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clgrbnle", [236, 0, 0, 0, 32, 229], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbh", [236, 0, 0, 0, 32, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cgrbnle", [236, 0, 0, 0, 32, 228], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clrjh", [236, 0, 0, 0, 32, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clrjnle", [236, 0, 0, 0, 32, 119], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjh", [236, 0, 0, 0, 32, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("crjnle", [236, 0, 0, 0, 32, 118], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clfith", [236, 0, 0, 0, 32, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clfitnle", [236, 0, 0, 0, 32, 115], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cith", [236, 0, 0, 0, 32, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("citnle", [236, 0, 0, 0, 32, 114], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgith", [236, 0, 0, 0, 32, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("clgitnle", [236, 0, 0, 0, 32, 113], [255, 15, 0, 0, 255, 255], [1, 74, 0, 0, 0, 0], 2, 0),
    ("cgith", [236, 0, 0, 0, 32, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("cgitnle", [236, 0, 0, 0, 32, 112], [255, 15, 0, 0, 255, 255], [1, 51, 0, 0, 0, 0], 2, 0),
    ("clgrjh", [236, 0, 0, 0, 32, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clgrjnle", [236, 0, 0, 0, 32, 101], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjh", [236, 0, 0, 0, 32, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("cgrjnle", [236, 0, 0, 0, 32, 100], [255, 0, 0, 0, 240, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("clib", [236, 0, 0, 0, 0, 255], [255, 0, 0, 0, 0, 255], [1, 72, 56, 42, 38, 0], 2, 0),
    ("cib", [236, 0, 0, 0, 0, 254], [255, 0, 0, 0, 0, 255], [1, 49, 56, 42, 38, 0], 2, 0),
    ("clgib", [236, 0, 0, 0, 0, 253], [255, 0, 0, 0, 0, 255], [1, 72, 56, 42, 38, 0], 2, 0),
    ("cgib", [236, 0, 0, 0, 0, 252], [255, 0, 0, 0, 0, 255], [1, 49, 56, 42, 38, 0], 2, 0),
    ("clrb", [236, 0, 0, 0, 0, 247], [255, 0, 0, 0, 15, 255], [1, 2, 65, 42, 38, 0], 2, 0),
    ("crb", [236, 0, 0, 0, 0, 246], [255, 0, 0, 0, 15, 255], [1, 2, 65, 42, 38, 0], 2, 0),
    ("clgrb", [236, 0, 0, 0, 0, 229], [255, 0, 0, 0, 15, 255], [1, 2, 65, 42, 38, 0], 2, 0),
    ("cgrb", [236, 0, 0, 0, 0, 228], [255, 0, 0, 0, 15, 255], [1, 2, 65, 42, 38, 0], 2, 0),
    ("alghsik", [236, 0, 0, 0, 0, 219], [255, 0, 0, 0, 240, 255], [1, 2, 51, 0, 0, 0], 2, 0),
    ("alhsik", [236, 0, 0, 0, 0, 218], [255, 0, 0, 0, 240, 255], [1, 2, 51, 0, 0, 0], 2, 0),
    ("aghik", [236, 0, 0, 0, 0, 217], [255, 0, 0, 0, 240, 255], [1, 2, 51, 0, 0, 0], 2, 0),
    ("ahik", [236, 0, 0, 0, 0, 216], [255, 0, 0, 0, 240, 255], [1, 2, 51, 0, 0, 0], 2, 0),
    ("clij", [236, 0, 0, 0, 0, 127], [255, 0, 0, 0, 0, 255], [1, 72, 56, 78, 0, 0], 2, 0),
    ("cij", [236, 0, 0, 0, 0, 126], [255, 0, 0, 0, 0, 255], [1, 49, 56, 78, 0, 0], 2, 0),
    ("clgij", [236, 0, 0, 0, 0, 125], [255, 0, 0, 0, 0, 255], [1, 72, 56, 78, 0, 0], 2, 0),
    ("cgij", [236, 0, 0, 0, 0, 124], [255, 0, 0, 0, 0, 255], [1, 49, 56, 78, 0, 0], 2, 0),
    ("clrj", [236, 0, 0, 0, 0, 119], [255, 0, 0, 0, 0, 255], [1, 2, 65, 78, 0, 0], 2, 0),
    ("crj", [236, 0, 0, 0, 0, 118], [255, 0, 0, 0, 0, 255], [1, 2, 65, 78, 0, 0], 2, 0),
    ("clfit", [236, 0, 0, 0, 0, 115], [255, 15, 0, 0, 15, 255], [1, 74, 65, 0, 0, 0], 2, 0),
    ("cit", [236, 0, 0, 0, 0, 114], [255, 15, 0, 0, 15, 255], [1, 51, 65, 0, 0, 0], 2, 0),
    ("clgit", [236, 0, 0, 0, 0, 113], [255, 15, 0, 0, 15, 255], [1, 74, 65, 0, 0, 0], 2, 0),
    ("cgit", [236, 0, 0, 0, 0, 112], [255, 15, 0, 0, 15, 255], [1, 51, 65, 0, 0, 0], 2, 0),
    ("clgrj", [236, 0, 0, 0, 0, 101], [255, 0, 0, 0, 0, 255], [1, 2, 65, 78, 0, 0], 2, 0),
    ("cgrj", [236, 0, 0, 0, 0, 100], [255, 0, 0, 0, 0, 255], [1, 2, 65, 78, 0, 0], 2, 0),
    ("risbhg", [236, 0, 0, 0, 0, 93], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("risbgn", [236, 0, 0, 0, 0, 89], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("rxsbg", [236, 0, 0, 0, 0, 87], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("rosbg", [236, 0, 0, 0, 0, 86], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("risbg", [236, 0, 0, 0, 0, 85], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("rnsbg", [236, 0, 0, 0, 0, 84], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("risblg", [236, 0, 0, 0, 0, 81], [255, 0, 0, 0, 0, 255], [1, 2, 68, 70, 72, 0], 2, 0),
    ("lochhi", [236, 0, 0, 0, 0, 78], [255, 0, 0, 0, 255, 255], [1, 51, 56, 0, 0, 0], 2, 0),
    ("locghi", [236, 0, 0, 0, 0, 70], [255, 0, 0, 0, 255, 255], [1, 51, 56, 0, 0, 0], 2, 0),
    ("brxlg", [236, 0, 0, 0, 0, 69], [255, 0, 0, 0, 0, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("jxleg", [236, 0, 0, 0, 0, 69], [255, 0, 0, 0, 0, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("brxhg", [236, 0, 0, 0, 0, 68], [255, 0, 0, 0, 0, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("jxhg", [236, 0, 0, 0, 0, 68], [255, 0, 0, 0, 0, 255], [1, 2, 78, 0, 0, 0], 2, 0),
    ("lochi", [236, 0, 0, 0, 0, 66], [255, 0, 0, 0, 255, 255], [1, 51, 56, 0, 0, 0], 2, 0),
    ("stocno", [235, 14, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locno", [235, 14, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgno", [235, 14, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgno", [235, 14, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhno", [235, 14, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhno", [235, 14, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnh", [235, 13, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnp", [235, 13, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnh", [235, 13, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnp", [235, 13, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnh", [235, 13, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnp", [235, 13, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnh", [235, 13, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnp", [235, 13, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnh", [235, 13, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnp", [235, 13, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnh", [235, 13, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnp", [235, 13, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocle", [235, 12, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locle", [235, 12, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgle", [235, 12, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgle", [235, 12, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhle", [235, 12, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhle", [235, 12, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtnh", [235, 12, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtle", [235, 12, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltnh", [235, 12, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltle", [235, 12, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnl", [235, 11, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnm", [235, 11, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnl", [235, 11, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnm", [235, 11, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnl", [235, 11, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnm", [235, 11, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnl", [235, 11, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnm", [235, 11, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnl", [235, 11, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnm", [235, 11, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnl", [235, 11, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnm", [235, 11, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stoche", [235, 10, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("loche", [235, 10, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocghe", [235, 10, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locghe", [235, 10, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhhe", [235, 10, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhhe", [235, 10, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtnl", [235, 10, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgthe", [235, 10, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltnl", [235, 10, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clthe", [235, 10, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnlh", [235, 9, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnlh", [235, 9, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnlh", [235, 9, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnlh", [235, 9, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnlh", [235, 9, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnlh", [235, 9, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stoce", [235, 8, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocz", [235, 8, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("loce", [235, 8, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locz", [235, 8, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocge", [235, 8, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgz", [235, 8, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locge", [235, 8, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgz", [235, 8, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhe", [235, 8, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhz", [235, 8, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhe", [235, 8, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhz", [235, 8, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgte", [235, 8, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtnlh", [235, 8, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clte", [235, 8, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltnlh", [235, 8, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocne", [235, 7, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnz", [235, 7, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locne", [235, 7, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnz", [235, 7, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgne", [235, 7, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnz", [235, 7, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgne", [235, 7, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnz", [235, 7, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhne", [235, 7, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnz", [235, 7, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhne", [235, 7, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnz", [235, 7, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stoclh", [235, 6, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("loclh", [235, 6, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocglh", [235, 6, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locglh", [235, 6, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhlh", [235, 6, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhlh", [235, 6, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtne", [235, 6, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtlh", [235, 6, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltne", [235, 6, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltlh", [235, 6, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnhe", [235, 5, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnhe", [235, 5, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnhe", [235, 5, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnhe", [235, 5, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnhe", [235, 5, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnhe", [235, 5, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocl", [235, 4, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocm", [235, 4, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locl", [235, 4, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locm", [235, 4, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgl", [235, 4, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgm", [235, 4, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgl", [235, 4, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgm", [235, 4, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhl", [235, 4, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhm", [235, 4, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhl", [235, 4, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhm", [235, 4, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtl", [235, 4, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtnhe", [235, 4, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltl", [235, 4, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltnhe", [235, 4, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocnle", [235, 3, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locnle", [235, 3, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgnle", [235, 3, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgnle", [235, 3, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhnle", [235, 3, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhnle", [235, 3, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stoch", [235, 2, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocp", [235, 2, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("loch", [235, 2, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locp", [235, 2, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgh", [235, 2, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgp", [235, 2, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgh", [235, 2, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgp", [235, 2, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhh", [235, 2, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfhp", [235, 2, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhh", [235, 2, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfhp", [235, 2, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgth", [235, 2, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clgtnle", [235, 2, 0, 0, 0, 43], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("clth", [235, 2, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("cltnle", [235, 2, 0, 0, 0, 35], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stoco", [235, 1, 0, 0, 0, 243], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("loco", [235, 1, 0, 0, 0, 242], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocgo", [235, 1, 0, 0, 0, 227], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locgo", [235, 1, 0, 0, 0, 226], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("stocfho", [235, 1, 0, 0, 0, 225], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("locfho", [235, 1, 0, 0, 0, 224], [255, 15, 0, 0, 0, 255], [1, 44, 38, 0, 0, 0], 2, 0),
    ("laal", [235, 0, 0, 0, 0, 250], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("laa", [235, 0, 0, 0, 0, 248], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lax", [235, 0, 0, 0, 0, 247], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lao", [235, 0, 0, 0, 0, 246], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lan", [235, 0, 0, 0, 0, 244], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("stoc", [235, 0, 0, 0, 0, 243], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("loc", [235, 0, 0, 0, 0, 242], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("laalg", [235, 0, 0, 0, 0, 234], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("laag", [235, 0, 0, 0, 0, 232], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("laxg", [235, 0, 0, 0, 0, 231], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("laog", [235, 0, 0, 0, 0, 230], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lang", [235, 0, 0, 0, 0, 228], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("stocg", [235, 0, 0, 0, 0, 227], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("locg", [235, 0, 0, 0, 0, 226], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("stocfh", [235, 0, 0, 0, 0, 225], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("locfh", [235, 0, 0, 0, 0, 224], [255, 0, 0, 0, 0, 255], [1, 44, 38, 56, 0, 0], 2, 0),
    ("sllk", [235, 0, 0, 0, 0, 223], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("srlk", [235, 0, 0, 0, 0, 222], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("slak", [235, 0, 0, 0, 0, 221], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("srak", [235, 0, 0, 0, 0, 220], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("tp", [235, 0, 0, 0, 0, 192], [255, 15, 0, 0, 255, 255], [42, 45, 38, 0, 0, 0], 3, 0),
    ("stamy", [235, 0, 0, 0, 0, 155], [255, 0, 0, 0, 0, 255], [32, 33, 44, 38, 0, 0], 2, 0),
    ("lamy", [235, 0, 0, 0, 0, 154], [255, 0, 0, 0, 0, 255], [32, 33, 44, 38, 0, 0], 2, 0),
    ("lmy", [235, 0, 0, 0, 0, 152], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lmh", [235, 0, 0, 0, 0, 150], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lmh", [235, 0, 0, 0, 0, 150], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("stmy", [235, 0, 0, 0, 0, 144], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("clclu", [235, 0, 0, 0, 0, 143], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 3, 0),
    ("mvclu", [235, 0, 0, 0, 0, 142], [255, 0, 0, 0, 0, 255], [8, 9, 44, 38, 0, 0], 3, 0),
    ("mvclu", [235, 0, 0, 0, 0, 142], [255, 0, 0, 0, 255, 255], [8, 9, 42, 38, 0, 0], 3, 0),
    ("icmy", [235, 0, 0, 0, 0, 129], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("icmh", [235, 0, 0, 0, 0, 128], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("icmh", [235, 0, 0, 0, 0, 128], [255, 0, 0, 0, 255, 255], [1, 56, 42, 38, 0, 0], 2, 0),
    ("algsi", [235, 0, 0, 0, 0, 126], [255, 0, 0, 0, 0, 255], [44, 38, 48, 0, 0, 0], 2, 0),
    ("agsi", [235, 0, 0, 0, 0, 122], [255, 0, 0, 0, 0, 255], [44, 38, 48, 0, 0, 0], 2, 0),
    ("alsi", [235, 0, 0, 0, 0, 110], [255, 0, 0, 0, 0, 255], [44, 38, 48, 0, 0, 0], 2, 0),
    ("asi", [235, 0, 0, 0, 0, 106], [255, 0, 0, 0, 0, 255], [44, 38, 48, 0, 0, 0], 2, 0),
    ("xiy", [235, 0, 0, 0, 0, 87], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("oiy", [235, 0, 0, 0, 0, 86], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("cliy", [235, 0, 0, 0, 0, 85], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("niy", [235, 0, 0, 0, 0, 84], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("mviy", [235, 0, 0, 0, 0, 82], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("tmy", [235, 0, 0, 0, 0, 81], [255, 0, 0, 0, 0, 255], [44, 38, 67, 0, 0, 0], 2, 0),
    ("ecag", [235, 0, 0, 0, 0, 76], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("bxleg", [235, 0, 0, 0, 0, 69], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("bxleg", [235, 0, 0, 0, 0, 69], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("bxhg", [235, 0, 0, 0, 0, 68], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("bxhg", [235, 0, 0, 0, 0, 68], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("cdsg", [235, 0, 0, 0, 0, 62], [255, 0, 0, 0, 0, 255], [8, 9, 44, 38, 0, 0], 2, 0),
    ("cdsg", [235, 0, 0, 0, 0, 62], [255, 0, 0, 0, 255, 255], [8, 9, 42, 38, 0, 0], 2, 0),
    ("cdsy", [235, 0, 0, 0, 0, 49], [255, 0, 0, 0, 0, 255], [8, 9, 44, 38, 0, 0], 2, 0),
    ("csg", [235, 0, 0, 0, 0, 48], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("csg", [235, 0, 0, 0, 0, 48], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("lctlg", [235, 0, 0, 0, 0, 47], [255, 0, 0, 0, 0, 255], [36, 37, 44, 38, 0, 0], 2, 0),
    ("lctlg", [235, 0, 0, 0, 0, 47], [255, 0, 0, 0, 255, 255], [36, 37, 42, 38, 0, 0], 2, 0),
    ("stcmy", [235, 0, 0, 0, 0, 45], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("stcmh", [235, 0, 0, 0, 0, 44], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("stcmh", [235, 0, 0, 0, 0, 44], [255, 0, 0, 0, 255, 255], [1, 56, 42, 38, 0, 0], 2, 0),
    ("clgt", [235, 0, 0, 0, 0, 43], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("stmh", [235, 0, 0, 0, 0, 38], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("stmh", [235, 0, 0, 0, 0, 38], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("stctg", [235, 0, 0, 0, 0, 37], [255, 0, 0, 0, 0, 255], [36, 37, 44, 38, 0, 0], 2, 0),
    ("stctg", [235, 0, 0, 0, 0, 37], [255, 0, 0, 0, 255, 255], [36, 37, 42, 38, 0, 0], 2, 0),
    ("stmg", [235, 0, 0, 0, 0, 36], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("stmg", [235, 0, 0, 0, 0, 36], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("clt", [235, 0, 0, 0, 0, 35], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("clmy", [235, 0, 0, 0, 0, 33], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("clmh", [235, 0, 0, 0, 0, 32], [255, 0, 0, 0, 0, 255], [1, 56, 44, 38, 0, 0], 2, 0),
    ("clmh", [235, 0, 0, 0, 0, 32], [255, 0, 0, 0, 255, 255], [1, 56, 42, 38, 0, 0], 2, 0),
    ("rll", [235, 0, 0, 0, 0, 29], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 3, 0),
    ("rll", [235, 0, 0, 0, 0, 29], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 3, 0),
    ("rllg", [235, 0, 0, 0, 0, 28], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("rllg", [235, 0, 0, 0, 0, 28], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("csy", [235, 0, 0, 0, 0, 20], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("tracg", [235, 0, 0, 0, 0, 15], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("tracg", [235, 0, 0, 0, 0, 15], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("sllg", [235, 0, 0, 0, 0, 13], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("sllg", [235, 0, 0, 0, 0, 13], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("srlg", [235, 0, 0, 0, 0, 12], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("srlg", [235, 0, 0, 0, 0, 12], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("slag", [235, 0, 0, 0, 0, 11], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("slag", [235, 0, 0, 0, 0, 11], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("srag", [235, 0, 0, 0, 0, 10], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("srag", [235, 0, 0, 0, 0, 10], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("lmg", [235, 0, 0, 0, 0, 4], [255, 0, 0, 0, 0, 255], [1, 2, 44, 38, 0, 0], 2, 0),
    ("lmg", [235, 0, 0, 0, 0, 4], [255, 0, 0, 0, 255, 255], [1, 2, 42, 38, 0, 0], 2, 0),
    ("unpka", [234, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("pka", [233, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 43, 47, 39, 0], 3, 0),
    ("mvcin", [232, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("vone", [231, 0, 255, 255, 0, 68], [255, 15, 255, 255, 240, 255], [27, 0, 0, 0, 0, 0], 2, 8),
    ("wfnmaxb", [231, 0, 4, 8, 0, 159], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfnmsxb", [231, 0, 4, 8, 0, 158], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfmaxb", [231, 0, 4, 8, 0, 143], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfmsxb", [231, 0, 4, 8, 0, 142], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vsbiq", [231, 0, 4, 0, 0, 191], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vsbcbiq", [231, 0, 4, 0, 0, 189], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vacq", [231, 0, 4, 0, 0, 187], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vacccq", [231, 0, 4, 0, 0, 185], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("wfnmadb", [231, 0, 3, 8, 0, 159], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfnmsdb", [231, 0, 3, 8, 0, 158], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfmadb", [231, 0, 3, 8, 0, 143], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("wfmsdb", [231, 0, 3, 8, 0, 142], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vgfmag", [231, 0, 3, 0, 0, 188], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmslg", [231, 0, 3, 0, 0, 184], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 0),
    ("vfnmadb", [231, 0, 3, 0, 0, 159], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vfnmsdb", [231, 0, 3, 0, 0, 158], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vfmadb", [231, 0, 3, 0, 0, 143], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vfmsdb", [231, 0, 3, 0, 0, 142], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vstrczfs", [231, 0, 2, 48, 0, 138], [255, 0, 15, 63, 0, 255], [27, 28, 30, 31, 62, 0], 2, 9),
    ("vstrszf", [231, 0, 2, 32, 0, 139], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vstrczf", [231, 0, 2, 32, 0, 138], [255, 0, 15, 47, 0, 255], [27, 28, 30, 31, 61, 0], 2, 9),
    ("vstrcfs", [231, 0, 2, 16, 0, 138], [255, 0, 15, 31, 0, 255], [27, 28, 30, 31, 60, 0], 2, 9),
    ("wfnmasb", [231, 0, 2, 8, 0, 159], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfnmssb", [231, 0, 2, 8, 0, 158], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfmasb", [231, 0, 2, 8, 0, 143], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("wfmssb", [231, 0, 2, 8, 0, 142], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vgfmaf", [231, 0, 2, 0, 0, 188], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaof", [231, 0, 2, 0, 0, 175], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaef", [231, 0, 2, 0, 0, 174], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalof", [231, 0, 2, 0, 0, 173], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalef", [231, 0, 2, 0, 0, 172], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmahf", [231, 0, 2, 0, 0, 171], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalf", [231, 0, 2, 0, 0, 170], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalhf", [231, 0, 2, 0, 0, 169], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vfnmasb", [231, 0, 2, 0, 0, 159], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vfnmssb", [231, 0, 2, 0, 0, 158], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vfmasb", [231, 0, 2, 0, 0, 143], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vfmssb", [231, 0, 2, 0, 0, 142], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vstrsf", [231, 0, 2, 0, 0, 139], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 1),
    ("vstrcf", [231, 0, 2, 0, 0, 138], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 9),
    ("vstrczhs", [231, 0, 1, 48, 0, 138], [255, 0, 15, 63, 0, 255], [27, 28, 30, 31, 62, 0], 2, 9),
    ("vstrszh", [231, 0, 1, 32, 0, 139], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vstrczh", [231, 0, 1, 32, 0, 138], [255, 0, 15, 47, 0, 255], [27, 28, 30, 31, 61, 0], 2, 9),
    ("vstrchs", [231, 0, 1, 16, 0, 138], [255, 0, 15, 31, 0, 255], [27, 28, 30, 31, 60, 0], 2, 9),
    ("vgfmah", [231, 0, 1, 0, 0, 188], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaoh", [231, 0, 1, 0, 0, 175], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaeh", [231, 0, 1, 0, 0, 174], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaloh", [231, 0, 1, 0, 0, 173], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmaleh", [231, 0, 1, 0, 0, 172], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmahh", [231, 0, 1, 0, 0, 171], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalhw", [231, 0, 1, 0, 0, 170], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalhh", [231, 0, 1, 0, 0, 169], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vstrsh", [231, 0, 1, 0, 0, 139], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 1),
    ("vstrch", [231, 0, 1, 0, 0, 138], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 9),
    ("vfaezfs", [231, 0, 0, 48, 32, 130], [255, 0, 15, 63, 240, 255], [27, 28, 30, 62, 0, 0], 2, 9),
    ("vfenezfs", [231, 0, 0, 48, 32, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezfs", [231, 0, 0, 48, 32, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaezhs", [231, 0, 0, 48, 16, 130], [255, 0, 15, 63, 240, 255], [27, 28, 30, 62, 0, 0], 2, 9),
    ("vfenezhs", [231, 0, 0, 48, 16, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezhs", [231, 0, 0, 48, 16, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vstrczbs", [231, 0, 0, 48, 0, 138], [255, 0, 15, 63, 0, 255], [27, 28, 30, 31, 62, 0], 2, 9),
    ("vfaezbs", [231, 0, 0, 48, 0, 130], [255, 0, 15, 63, 240, 255], [27, 28, 30, 62, 0, 0], 2, 9),
    ("vfenezbs", [231, 0, 0, 48, 0, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezbs", [231, 0, 0, 48, 0, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wflpxb", [231, 0, 0, 40, 64, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wflpdb", [231, 0, 0, 40, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wflpsb", [231, 0, 0, 40, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vflpdb", [231, 0, 0, 32, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vflpsb", [231, 0, 0, 32, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vfaezf", [231, 0, 0, 32, 32, 130], [255, 0, 15, 47, 240, 255], [27, 28, 30, 61, 0, 0], 2, 9),
    ("vfenezf", [231, 0, 0, 32, 32, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezf", [231, 0, 0, 32, 32, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaezh", [231, 0, 0, 32, 16, 130], [255, 0, 15, 47, 240, 255], [27, 28, 30, 61, 0, 0], 2, 9),
    ("vfenezh", [231, 0, 0, 32, 16, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezh", [231, 0, 0, 32, 16, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vstrszb", [231, 0, 0, 32, 0, 139], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 0),
    ("vstrczb", [231, 0, 0, 32, 0, 138], [255, 0, 15, 47, 0, 255], [27, 28, 30, 31, 61, 0], 2, 9),
    ("vfaezb", [231, 0, 0, 32, 0, 130], [255, 0, 15, 47, 240, 255], [27, 28, 30, 61, 0, 0], 2, 9),
    ("vfenezb", [231, 0, 0, 32, 0, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeezb", [231, 0, 0, 32, 0, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkhxbs", [231, 0, 0, 28, 64, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhexbs", [231, 0, 0, 28, 64, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkexbs", [231, 0, 0, 28, 64, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhdbs", [231, 0, 0, 28, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkhedbs", [231, 0, 0, 28, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkedbs", [231, 0, 0, 28, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkhsbs", [231, 0, 0, 28, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhesbs", [231, 0, 0, 28, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkesbs", [231, 0, 0, 28, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfchxbs", [231, 0, 0, 24, 64, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfchexbs", [231, 0, 0, 24, 64, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfcexbs", [231, 0, 0, 24, 64, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wflnxb", [231, 0, 0, 24, 64, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfchdbs", [231, 0, 0, 24, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfchedbs", [231, 0, 0, 24, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfcedbs", [231, 0, 0, 24, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wflndb", [231, 0, 0, 24, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfchsbs", [231, 0, 0, 24, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfchesbs", [231, 0, 0, 24, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfcesbs", [231, 0, 0, 24, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wflnsb", [231, 0, 0, 24, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vfkhdbs", [231, 0, 0, 20, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkhedbs", [231, 0, 0, 20, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkedbs", [231, 0, 0, 20, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkhsbs", [231, 0, 0, 20, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfkhesbs", [231, 0, 0, 20, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfkesbs", [231, 0, 0, 20, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vchgs", [231, 0, 0, 16, 48, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlgs", [231, 0, 0, 16, 48, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqgs", [231, 0, 0, 16, 48, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfchdbs", [231, 0, 0, 16, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfchedbs", [231, 0, 0, 16, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfcedbs", [231, 0, 0, 16, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vflndb", [231, 0, 0, 16, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vpksgs", [231, 0, 0, 16, 48, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklsgs", [231, 0, 0, 16, 48, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchfs", [231, 0, 0, 16, 32, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlfs", [231, 0, 0, 16, 32, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqfs", [231, 0, 0, 16, 32, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfchsbs", [231, 0, 0, 16, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfchesbs", [231, 0, 0, 16, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfcesbs", [231, 0, 0, 16, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vflnsb", [231, 0, 0, 16, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vpksfs", [231, 0, 0, 16, 32, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklsfs", [231, 0, 0, 16, 32, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaefs", [231, 0, 0, 16, 32, 130], [255, 0, 15, 31, 240, 255], [27, 28, 30, 60, 0, 0], 2, 9),
    ("vfenefs", [231, 0, 0, 16, 32, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeefs", [231, 0, 0, 16, 32, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vistrfs", [231, 0, 0, 16, 32, 92], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vchhs", [231, 0, 0, 16, 16, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlhs", [231, 0, 0, 16, 16, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqhs", [231, 0, 0, 16, 16, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpkshs", [231, 0, 0, 16, 16, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklshs", [231, 0, 0, 16, 16, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaehs", [231, 0, 0, 16, 16, 130], [255, 0, 15, 31, 240, 255], [27, 28, 30, 60, 0, 0], 2, 9),
    ("vfenehs", [231, 0, 0, 16, 16, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeehs", [231, 0, 0, 16, 16, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vistrhs", [231, 0, 0, 16, 16, 92], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vchbs", [231, 0, 0, 16, 0, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlbs", [231, 0, 0, 16, 0, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqbs", [231, 0, 0, 16, 0, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vstrcbs", [231, 0, 0, 16, 0, 138], [255, 0, 15, 31, 0, 255], [27, 28, 30, 31, 60, 0], 2, 9),
    ("vfaebs", [231, 0, 0, 16, 0, 130], [255, 0, 15, 31, 240, 255], [27, 28, 30, 60, 0, 0], 2, 9),
    ("vfenebs", [231, 0, 0, 16, 0, 129], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfeebs", [231, 0, 0, 16, 0, 128], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vistrbs", [231, 0, 0, 16, 0, 92], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfkhxb", [231, 0, 0, 12, 64, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhexb", [231, 0, 0, 12, 64, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkexb", [231, 0, 0, 12, 64, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhdb", [231, 0, 0, 12, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkhedb", [231, 0, 0, 12, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkedb", [231, 0, 0, 12, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfkhsb", [231, 0, 0, 12, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkhesb", [231, 0, 0, 12, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfkesb", [231, 0, 0, 12, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfmaxxb", [231, 0, 0, 8, 64, 239], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfminxb", [231, 0, 0, 8, 64, 238], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfchxb", [231, 0, 0, 8, 64, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfchexb", [231, 0, 0, 8, 64, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfcexb", [231, 0, 0, 8, 64, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfmxb", [231, 0, 0, 8, 64, 231], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfdxb", [231, 0, 0, 8, 64, 229], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfaxb", [231, 0, 0, 8, 64, 227], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfsxb", [231, 0, 0, 8, 64, 226], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfsqxb", [231, 0, 0, 8, 64, 206], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfpsoxb", [231, 0, 0, 8, 64, 204], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 0),
    ("wflcxb", [231, 0, 0, 8, 64, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfixb", [231, 0, 0, 8, 64, 199], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wflrx", [231, 0, 0, 8, 64, 197], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wftcixb", [231, 0, 0, 8, 64, 74], [255, 0, 0, 15, 240, 255], [27, 28, 73, 0, 0, 0], 2, 0),
    ("wfmaxdb", [231, 0, 0, 8, 48, 239], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfmindb", [231, 0, 0, 8, 48, 238], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfchdb", [231, 0, 0, 8, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfchedb", [231, 0, 0, 8, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfcedb", [231, 0, 0, 8, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfmdb", [231, 0, 0, 8, 48, 231], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfddb", [231, 0, 0, 8, 48, 229], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfadb", [231, 0, 0, 8, 48, 227], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfsdb", [231, 0, 0, 8, 48, 226], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfsqdb", [231, 0, 0, 8, 48, 206], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfpsodb", [231, 0, 0, 8, 48, 204], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 8),
    ("wflcdb", [231, 0, 0, 8, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfidb", [231, 0, 0, 8, 48, 199], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wflrd", [231, 0, 0, 8, 48, 197], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wledb", [231, 0, 0, 8, 48, 197], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wflld", [231, 0, 0, 8, 48, 196], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wcdgb", [231, 0, 0, 8, 48, 195], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wcgdb", [231, 0, 0, 8, 48, 194], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wcdlgb", [231, 0, 0, 8, 48, 193], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wclgdb", [231, 0, 0, 8, 48, 192], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 8),
    ("wftcidb", [231, 0, 0, 8, 48, 74], [255, 0, 0, 15, 240, 255], [27, 28, 73, 0, 0, 0], 2, 8),
    ("wfmaxsb", [231, 0, 0, 8, 32, 239], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfminsb", [231, 0, 0, 8, 32, 238], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("wfchsb", [231, 0, 0, 8, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfchesb", [231, 0, 0, 8, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfcesb", [231, 0, 0, 8, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfmsb", [231, 0, 0, 8, 32, 231], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfdsb", [231, 0, 0, 8, 32, 229], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfasb", [231, 0, 0, 8, 32, 227], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfssb", [231, 0, 0, 8, 32, 226], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("wfsqsb", [231, 0, 0, 8, 32, 206], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfpsosb", [231, 0, 0, 8, 32, 204], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 0),
    ("wflcsb", [231, 0, 0, 8, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfisb", [231, 0, 0, 8, 32, 199], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wflls", [231, 0, 0, 8, 32, 196], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wldeb", [231, 0, 0, 8, 32, 196], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wcefb", [231, 0, 0, 8, 32, 195], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wcfeb", [231, 0, 0, 8, 32, 194], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wcelfb", [231, 0, 0, 8, 32, 193], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wclfeb", [231, 0, 0, 8, 32, 192], [255, 0, 255, 8, 240, 255], [27, 28, 64, 59, 0, 0], 2, 0),
    ("wftcisb", [231, 0, 0, 8, 32, 74], [255, 0, 0, 15, 240, 255], [27, 28, 73, 0, 0, 0], 2, 0),
    ("vfkhdb", [231, 0, 0, 4, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkhedb", [231, 0, 0, 4, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkedb", [231, 0, 0, 4, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfkhsb", [231, 0, 0, 4, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfkhesb", [231, 0, 0, 4, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfkesb", [231, 0, 0, 4, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vllezlf", [231, 0, 0, 0, 96, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vsq", [231, 0, 0, 0, 64, 247], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vscbiq", [231, 0, 0, 0, 64, 245], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vaq", [231, 0, 0, 0, 64, 243], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vaccq", [231, 0, 0, 0, 64, 241], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("wfcxb", [231, 0, 0, 0, 64, 203], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfkxb", [231, 0, 0, 0, 64, 202], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vmxg", [231, 0, 0, 0, 48, 255], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmng", [231, 0, 0, 0, 48, 254], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmxlg", [231, 0, 0, 0, 48, 253], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnlg", [231, 0, 0, 0, 48, 252], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchg", [231, 0, 0, 0, 48, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlg", [231, 0, 0, 0, 48, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqg", [231, 0, 0, 0, 48, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsg", [231, 0, 0, 0, 48, 247], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vscbig", [231, 0, 0, 0, 48, 245], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vag", [231, 0, 0, 0, 48, 243], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavgg", [231, 0, 0, 0, 48, 242], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vaccg", [231, 0, 0, 0, 48, 241], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavglg", [231, 0, 0, 0, 48, 240], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfmaxdb", [231, 0, 0, 0, 48, 239], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("vfmindb", [231, 0, 0, 0, 48, 238], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("vfchdb", [231, 0, 0, 0, 48, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfchedb", [231, 0, 0, 0, 48, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfcedb", [231, 0, 0, 0, 48, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfmdb", [231, 0, 0, 0, 48, 231], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfddb", [231, 0, 0, 0, 48, 229], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfadb", [231, 0, 0, 0, 48, 227], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfsdb", [231, 0, 0, 0, 48, 226], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vlpg", [231, 0, 0, 0, 48, 223], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vlcg", [231, 0, 0, 0, 48, 222], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vecg", [231, 0, 0, 0, 48, 219], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("veclg", [231, 0, 0, 0, 48, 217], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vfsqdb", [231, 0, 0, 0, 48, 206], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vfpsodb", [231, 0, 0, 0, 48, 204], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 8),
    ("vflcdb", [231, 0, 0, 0, 48, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfcdb", [231, 0, 0, 0, 48, 203], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("wfkdb", [231, 0, 0, 0, 48, 202], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vfidb", [231, 0, 0, 0, 48, 199], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vflrd", [231, 0, 0, 0, 48, 197], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vledb", [231, 0, 0, 0, 48, 197], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vcdgb", [231, 0, 0, 0, 48, 195], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vcgdb", [231, 0, 0, 0, 48, 194], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vcdlgb", [231, 0, 0, 0, 48, 193], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vclgdb", [231, 0, 0, 0, 48, 192], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 8),
    ("vgfmg", [231, 0, 0, 0, 48, 180], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpksg", [231, 0, 0, 0, 48, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklsg", [231, 0, 0, 0, 48, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpkg", [231, 0, 0, 0, 48, 148], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesravg", [231, 0, 0, 0, 48, 122], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesrlvg", [231, 0, 0, 0, 48, 120], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verllvg", [231, 0, 0, 0, 48, 115], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verimg", [231, 0, 0, 0, 48, 114], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 8),
    ("veslvg", [231, 0, 0, 0, 48, 112], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumqg", [231, 0, 0, 0, 48, 103], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrhg", [231, 0, 0, 0, 48, 97], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrlg", [231, 0, 0, 0, 48, 96], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vclzg", [231, 0, 0, 0, 48, 83], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vctzg", [231, 0, 0, 0, 48, 82], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vpopctg", [231, 0, 0, 0, 48, 80], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vrepg", [231, 0, 0, 0, 48, 77], [255, 0, 0, 0, 240, 255], [27, 28, 74, 0, 0, 0], 2, 8),
    ("vftcidb", [231, 0, 0, 0, 48, 74], [255, 0, 0, 15, 240, 255], [27, 28, 73, 0, 0, 0], 2, 8),
    ("vgmg", [231, 0, 0, 0, 48, 70], [255, 15, 0, 0, 240, 255], [27, 68, 70, 0, 0, 0], 2, 8),
    ("vrepig", [231, 0, 0, 0, 48, 69], [255, 15, 0, 0, 240, 255], [27, 51, 0, 0, 0, 0], 2, 8),
    ("vesrag", [231, 0, 0, 0, 48, 58], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vesrlg", [231, 0, 0, 0, 48, 56], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("verllg", [231, 0, 0, 0, 48, 51], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("veslg", [231, 0, 0, 0, 48, 48], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vlvgg", [231, 0, 0, 0, 48, 34], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vlgvg", [231, 0, 0, 0, 48, 33], [255, 0, 0, 0, 240, 255], [1, 28, 42, 38, 0, 0], 2, 8),
    ("vlrepg", [231, 0, 0, 0, 48, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vllezg", [231, 0, 0, 0, 48, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vmxf", [231, 0, 0, 0, 32, 255], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnf", [231, 0, 0, 0, 32, 254], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmxlf", [231, 0, 0, 0, 32, 253], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnlf", [231, 0, 0, 0, 32, 252], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchf", [231, 0, 0, 0, 32, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlf", [231, 0, 0, 0, 32, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqf", [231, 0, 0, 0, 32, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsf", [231, 0, 0, 0, 32, 247], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vscbif", [231, 0, 0, 0, 32, 245], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vaf", [231, 0, 0, 0, 32, 243], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavgf", [231, 0, 0, 0, 32, 242], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vaccf", [231, 0, 0, 0, 32, 241], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavglf", [231, 0, 0, 0, 32, 240], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfmaxsb", [231, 0, 0, 0, 32, 239], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("vfminsb", [231, 0, 0, 0, 32, 238], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 0),
    ("vfchsb", [231, 0, 0, 0, 32, 235], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfchesb", [231, 0, 0, 0, 32, 234], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfcesb", [231, 0, 0, 0, 32, 232], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfmsb", [231, 0, 0, 0, 32, 231], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfdsb", [231, 0, 0, 0, 32, 229], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfasb", [231, 0, 0, 0, 32, 227], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vfssb", [231, 0, 0, 0, 32, 226], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vlpf", [231, 0, 0, 0, 32, 223], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vlcf", [231, 0, 0, 0, 32, 222], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vecf", [231, 0, 0, 0, 32, 219], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("veclf", [231, 0, 0, 0, 32, 217], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuphf", [231, 0, 0, 0, 32, 215], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuplf", [231, 0, 0, 0, 32, 214], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuplhf", [231, 0, 0, 0, 32, 213], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vupllf", [231, 0, 0, 0, 32, 212], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vfsqsb", [231, 0, 0, 0, 32, 206], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vfpsosb", [231, 0, 0, 0, 32, 204], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 0),
    ("vflcsb", [231, 0, 0, 0, 32, 204], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfcsb", [231, 0, 0, 0, 32, 203], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("wfksb", [231, 0, 0, 0, 32, 202], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vfisb", [231, 0, 0, 0, 32, 199], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vflls", [231, 0, 0, 0, 32, 196], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vldeb", [231, 0, 0, 0, 32, 196], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vcefb", [231, 0, 0, 0, 32, 195], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vcfeb", [231, 0, 0, 0, 32, 194], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vcelfb", [231, 0, 0, 0, 32, 193], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vclfeb", [231, 0, 0, 0, 32, 192], [255, 0, 255, 0, 240, 255], [27, 28, 63, 59, 0, 0], 2, 0),
    ("vgfmf", [231, 0, 0, 0, 32, 180], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmof", [231, 0, 0, 0, 32, 167], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmef", [231, 0, 0, 0, 32, 166], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlof", [231, 0, 0, 0, 32, 165], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlef", [231, 0, 0, 0, 32, 164], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmhf", [231, 0, 0, 0, 32, 163], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlf", [231, 0, 0, 0, 32, 162], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlhf", [231, 0, 0, 0, 32, 161], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpksf", [231, 0, 0, 0, 32, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklsf", [231, 0, 0, 0, 32, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpkf", [231, 0, 0, 0, 32, 148], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaef", [231, 0, 0, 0, 32, 130], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfenef", [231, 0, 0, 0, 32, 129], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfeef", [231, 0, 0, 0, 32, 128], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vesravf", [231, 0, 0, 0, 32, 122], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesrlvf", [231, 0, 0, 0, 32, 120], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verllvf", [231, 0, 0, 0, 32, 115], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verimf", [231, 0, 0, 0, 32, 114], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 8),
    ("veslvf", [231, 0, 0, 0, 32, 112], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumqf", [231, 0, 0, 0, 32, 103], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumgf", [231, 0, 0, 0, 32, 101], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrhf", [231, 0, 0, 0, 32, 97], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrlf", [231, 0, 0, 0, 32, 96], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsegf", [231, 0, 0, 0, 32, 95], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vistrf", [231, 0, 0, 0, 32, 92], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 9),
    ("vclzf", [231, 0, 0, 0, 32, 83], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vctzf", [231, 0, 0, 0, 32, 82], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vpopctf", [231, 0, 0, 0, 32, 80], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vrepf", [231, 0, 0, 0, 32, 77], [255, 0, 0, 0, 240, 255], [27, 28, 74, 0, 0, 0], 2, 8),
    ("vftcisb", [231, 0, 0, 0, 32, 74], [255, 0, 0, 15, 240, 255], [27, 28, 73, 0, 0, 0], 2, 0),
    ("vgmf", [231, 0, 0, 0, 32, 70], [255, 15, 0, 0, 240, 255], [27, 68, 70, 0, 0, 0], 2, 8),
    ("vrepif", [231, 0, 0, 0, 32, 69], [255, 15, 0, 0, 240, 255], [27, 51, 0, 0, 0, 0], 2, 8),
    ("vesraf", [231, 0, 0, 0, 32, 58], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vesrlf", [231, 0, 0, 0, 32, 56], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("verllf", [231, 0, 0, 0, 32, 51], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("veslf", [231, 0, 0, 0, 32, 48], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vlvgf", [231, 0, 0, 0, 32, 34], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vlgvf", [231, 0, 0, 0, 32, 33], [255, 0, 0, 0, 240, 255], [1, 28, 42, 38, 0, 0], 2, 8),
    ("vlrepf", [231, 0, 0, 0, 32, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vllezf", [231, 0, 0, 0, 32, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vmxh", [231, 0, 0, 0, 16, 255], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnh", [231, 0, 0, 0, 16, 254], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmxlh", [231, 0, 0, 0, 16, 253], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnlh", [231, 0, 0, 0, 16, 252], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchh", [231, 0, 0, 0, 16, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchlh", [231, 0, 0, 0, 16, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceqh", [231, 0, 0, 0, 16, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsh", [231, 0, 0, 0, 16, 247], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vscbih", [231, 0, 0, 0, 16, 245], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vah", [231, 0, 0, 0, 16, 243], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavgh", [231, 0, 0, 0, 16, 242], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vacch", [231, 0, 0, 0, 16, 241], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavglh", [231, 0, 0, 0, 16, 240], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vlph", [231, 0, 0, 0, 16, 223], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vlch", [231, 0, 0, 0, 16, 222], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vech", [231, 0, 0, 0, 16, 219], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("veclh", [231, 0, 0, 0, 16, 217], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuphh", [231, 0, 0, 0, 16, 215], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuplhw", [231, 0, 0, 0, 16, 214], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuplhh", [231, 0, 0, 0, 16, 213], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vupllh", [231, 0, 0, 0, 16, 212], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vgfmh", [231, 0, 0, 0, 16, 180], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmoh", [231, 0, 0, 0, 16, 167], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmeh", [231, 0, 0, 0, 16, 166], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmloh", [231, 0, 0, 0, 16, 165], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmleh", [231, 0, 0, 0, 16, 164], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmhh", [231, 0, 0, 0, 16, 163], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlhw", [231, 0, 0, 0, 16, 162], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlhh", [231, 0, 0, 0, 16, 161], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpksh", [231, 0, 0, 0, 16, 151], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpklsh", [231, 0, 0, 0, 16, 149], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vpkh", [231, 0, 0, 0, 16, 148], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfaeh", [231, 0, 0, 0, 16, 130], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfeneh", [231, 0, 0, 0, 16, 129], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfeeh", [231, 0, 0, 0, 16, 128], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vesravh", [231, 0, 0, 0, 16, 122], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesrlvh", [231, 0, 0, 0, 16, 120], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verllvh", [231, 0, 0, 0, 16, 115], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verimh", [231, 0, 0, 0, 16, 114], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 8),
    ("veslvh", [231, 0, 0, 0, 16, 112], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumgh", [231, 0, 0, 0, 16, 101], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumh", [231, 0, 0, 0, 16, 100], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrhh", [231, 0, 0, 0, 16, 97], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrlh", [231, 0, 0, 0, 16, 96], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsegh", [231, 0, 0, 0, 16, 95], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vistrh", [231, 0, 0, 0, 16, 92], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 9),
    ("vclzh", [231, 0, 0, 0, 16, 83], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vctzh", [231, 0, 0, 0, 16, 82], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vpopcth", [231, 0, 0, 0, 16, 80], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vreph", [231, 0, 0, 0, 16, 77], [255, 0, 0, 0, 240, 255], [27, 28, 74, 0, 0, 0], 2, 8),
    ("vgmh", [231, 0, 0, 0, 16, 70], [255, 15, 0, 0, 240, 255], [27, 68, 70, 0, 0, 0], 2, 8),
    ("vrepih", [231, 0, 0, 0, 16, 69], [255, 15, 0, 0, 240, 255], [27, 51, 0, 0, 0, 0], 2, 8),
    ("vesrah", [231, 0, 0, 0, 16, 58], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vesrlh", [231, 0, 0, 0, 16, 56], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("verllh", [231, 0, 0, 0, 16, 51], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("veslh", [231, 0, 0, 0, 16, 48], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vlvgh", [231, 0, 0, 0, 16, 34], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vlgvh", [231, 0, 0, 0, 16, 33], [255, 0, 0, 0, 240, 255], [1, 28, 42, 38, 0, 0], 2, 8),
    ("vlreph", [231, 0, 0, 0, 16, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vllezh", [231, 0, 0, 0, 16, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vmx", [231, 0, 0, 0, 0, 255], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmxb", [231, 0, 0, 0, 0, 255], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmn", [231, 0, 0, 0, 0, 254], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmnb", [231, 0, 0, 0, 0, 254], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmxl", [231, 0, 0, 0, 0, 253], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmxlb", [231, 0, 0, 0, 0, 253], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmnl", [231, 0, 0, 0, 0, 252], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmnlb", [231, 0, 0, 0, 0, 252], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vch", [231, 0, 0, 0, 0, 251], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 8),
    ("vchb", [231, 0, 0, 0, 0, 251], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vchl", [231, 0, 0, 0, 0, 249], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 8),
    ("vchlb", [231, 0, 0, 0, 0, 249], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vceq", [231, 0, 0, 0, 0, 248], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 8),
    ("vceqb", [231, 0, 0, 0, 0, 248], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vs", [231, 0, 0, 0, 0, 247], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vsb", [231, 0, 0, 0, 0, 247], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vscbi", [231, 0, 0, 0, 0, 245], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vscbib", [231, 0, 0, 0, 0, 245], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("va", [231, 0, 0, 0, 0, 243], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vab", [231, 0, 0, 0, 0, 243], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavg", [231, 0, 0, 0, 0, 242], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vavgb", [231, 0, 0, 0, 0, 242], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vacc", [231, 0, 0, 0, 0, 241], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vaccb", [231, 0, 0, 0, 0, 241], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vavgl", [231, 0, 0, 0, 0, 240], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vavglb", [231, 0, 0, 0, 0, 240], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfmax", [231, 0, 0, 0, 0, 239], [255, 0, 15, 0, 0, 255], [27, 28, 30, 65, 63, 59], 2, 0),
    ("vfmin", [231, 0, 0, 0, 0, 238], [255, 0, 15, 0, 0, 255], [27, 28, 30, 65, 63, 59], 2, 0),
    ("vfch", [231, 0, 0, 0, 0, 235], [255, 0, 15, 0, 0, 255], [27, 28, 30, 65, 63, 59], 2, 8),
    ("vfche", [231, 0, 0, 0, 0, 234], [255, 0, 15, 0, 0, 255], [27, 28, 30, 65, 63, 59], 2, 8),
    ("vfce", [231, 0, 0, 0, 0, 232], [255, 0, 15, 0, 0, 255], [27, 28, 30, 65, 63, 59], 2, 8),
    ("vfm", [231, 0, 0, 0, 0, 231], [255, 0, 15, 240, 0, 255], [27, 28, 30, 65, 63, 0], 2, 8),
    ("vfd", [231, 0, 0, 0, 0, 229], [255, 0, 15, 240, 0, 255], [27, 28, 30, 65, 63, 0], 2, 8),
    ("vfa", [231, 0, 0, 0, 0, 227], [255, 0, 15, 240, 0, 255], [27, 28, 30, 65, 63, 0], 2, 8),
    ("vfs", [231, 0, 0, 0, 0, 226], [255, 0, 15, 240, 0, 255], [27, 28, 30, 65, 63, 0], 2, 8),
    ("vlp", [231, 0, 0, 0, 0, 223], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vlpb", [231, 0, 0, 0, 0, 223], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vlc", [231, 0, 0, 0, 0, 222], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vlcb", [231, 0, 0, 0, 0, 222], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vec", [231, 0, 0, 0, 0, 219], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vecb", [231, 0, 0, 0, 0, 219], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vecl", [231, 0, 0, 0, 0, 217], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("veclb", [231, 0, 0, 0, 0, 217], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vtm", [231, 0, 0, 0, 0, 216], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuph", [231, 0, 0, 0, 0, 215], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vuphb", [231, 0, 0, 0, 0, 215], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vupl", [231, 0, 0, 0, 0, 214], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vuplb", [231, 0, 0, 0, 0, 214], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vuplh", [231, 0, 0, 0, 0, 213], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vuplhb", [231, 0, 0, 0, 0, 213], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vupll", [231, 0, 0, 0, 0, 212], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vupllb", [231, 0, 0, 0, 0, 212], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vfsq", [231, 0, 0, 0, 0, 206], [255, 0, 255, 240, 0, 255], [27, 28, 65, 63, 0, 0], 2, 8),
    ("vfpso", [231, 0, 0, 0, 0, 204], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("wfc", [231, 0, 0, 0, 0, 203], [255, 0, 255, 240, 0, 255], [27, 28, 65, 63, 0, 0], 2, 8),
    ("wfk", [231, 0, 0, 0, 0, 202], [255, 0, 255, 240, 0, 255], [27, 28, 65, 63, 0, 0], 2, 8),
    ("vfi", [231, 0, 0, 0, 0, 199], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vflr", [231, 0, 0, 0, 0, 197], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 0),
    ("vled", [231, 0, 0, 0, 0, 197], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vfll", [231, 0, 0, 0, 0, 196], [255, 0, 255, 240, 0, 255], [27, 28, 65, 63, 0, 0], 2, 0),
    ("vlde", [231, 0, 0, 0, 0, 196], [255, 0, 255, 240, 0, 255], [27, 28, 65, 63, 0, 0], 2, 8),
    ("vcfps", [231, 0, 0, 0, 0, 195], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 0),
    ("vcdg", [231, 0, 0, 0, 0, 195], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vcsfp", [231, 0, 0, 0, 0, 194], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 0),
    ("vcgd", [231, 0, 0, 0, 0, 194], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vcfpl", [231, 0, 0, 0, 0, 193], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 0),
    ("vcdlg", [231, 0, 0, 0, 0, 193], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vclfp", [231, 0, 0, 0, 0, 192], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 0),
    ("vclgd", [231, 0, 0, 0, 0, 192], [255, 0, 255, 0, 0, 255], [27, 28, 65, 63, 59, 0], 2, 8),
    ("vsbi", [231, 0, 0, 0, 0, 191], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vsbcbi", [231, 0, 0, 0, 0, 189], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vgfma", [231, 0, 0, 0, 0, 188], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vgfmab", [231, 0, 0, 0, 0, 188], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vac", [231, 0, 0, 0, 0, 187], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vaccc", [231, 0, 0, 0, 0, 185], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmsl", [231, 0, 0, 0, 0, 184], [255, 0, 0, 15, 0, 255], [27, 28, 30, 31, 58, 59], 2, 0),
    ("vgfm", [231, 0, 0, 0, 0, 180], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vgfmb", [231, 0, 0, 0, 0, 180], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmao", [231, 0, 0, 0, 0, 175], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmaob", [231, 0, 0, 0, 0, 175], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmae", [231, 0, 0, 0, 0, 174], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmaeb", [231, 0, 0, 0, 0, 174], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalo", [231, 0, 0, 0, 0, 173], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmalob", [231, 0, 0, 0, 0, 173], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmale", [231, 0, 0, 0, 0, 172], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmaleb", [231, 0, 0, 0, 0, 172], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmah", [231, 0, 0, 0, 0, 171], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmahb", [231, 0, 0, 0, 0, 171], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmal", [231, 0, 0, 0, 0, 170], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmalb", [231, 0, 0, 0, 0, 170], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmalh", [231, 0, 0, 0, 0, 169], [255, 0, 0, 255, 0, 255], [27, 28, 30, 31, 58, 0], 2, 8),
    ("vmalhb", [231, 0, 0, 0, 0, 169], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vmo", [231, 0, 0, 0, 0, 167], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmob", [231, 0, 0, 0, 0, 167], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vme", [231, 0, 0, 0, 0, 166], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmeb", [231, 0, 0, 0, 0, 166], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlo", [231, 0, 0, 0, 0, 165], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmlob", [231, 0, 0, 0, 0, 165], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmle", [231, 0, 0, 0, 0, 164], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmleb", [231, 0, 0, 0, 0, 164], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmh", [231, 0, 0, 0, 0, 163], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmhb", [231, 0, 0, 0, 0, 163], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vml", [231, 0, 0, 0, 0, 162], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmlb", [231, 0, 0, 0, 0, 162], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmlh", [231, 0, 0, 0, 0, 161], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmlhb", [231, 0, 0, 0, 0, 161], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vfnma", [231, 0, 0, 0, 0, 159], [255, 0, 0, 240, 0, 255], [27, 28, 30, 31, 63, 58], 2, 0),
    ("vfnms", [231, 0, 0, 0, 0, 158], [255, 0, 0, 240, 0, 255], [27, 28, 30, 31, 63, 58], 2, 0),
    ("vpks", [231, 0, 0, 0, 0, 151], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 8),
    ("vpkls", [231, 0, 0, 0, 0, 149], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 8),
    ("vpk", [231, 0, 0, 0, 0, 148], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vfma", [231, 0, 0, 0, 0, 143], [255, 0, 0, 240, 0, 255], [27, 28, 30, 31, 63, 58], 2, 8),
    ("vfms", [231, 0, 0, 0, 0, 142], [255, 0, 0, 240, 0, 255], [27, 28, 30, 31, 63, 58], 2, 8),
    ("vsel", [231, 0, 0, 0, 0, 141], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vperm", [231, 0, 0, 0, 0, 140], [255, 0, 15, 255, 0, 255], [27, 28, 30, 31, 0, 0], 2, 8),
    ("vstrs", [231, 0, 0, 0, 0, 139], [255, 0, 0, 15, 0, 255], [27, 28, 30, 31, 58, 59], 2, 1),
    ("vstrsb", [231, 0, 0, 0, 0, 139], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 1),
    ("vstrc", [231, 0, 0, 0, 0, 138], [255, 0, 0, 15, 0, 255], [27, 28, 30, 31, 58, 59], 2, 9),
    ("vstrcb", [231, 0, 0, 0, 0, 138], [255, 0, 15, 15, 0, 255], [27, 28, 30, 31, 59, 0], 2, 9),
    ("vsrd", [231, 0, 0, 0, 0, 135], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 0),
    ("vsld", [231, 0, 0, 0, 0, 134], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 0),
    ("vbperm", [231, 0, 0, 0, 0, 133], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vpdi", [231, 0, 0, 0, 0, 132], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vfae", [231, 0, 0, 0, 0, 130], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 9),
    ("vfaeb", [231, 0, 0, 0, 0, 130], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfene", [231, 0, 0, 0, 0, 129], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 9),
    ("vfeneb", [231, 0, 0, 0, 0, 129], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vfee", [231, 0, 0, 0, 0, 128], [255, 0, 15, 15, 0, 255], [27, 28, 30, 65, 59, 0], 2, 9),
    ("vfeeb", [231, 0, 0, 0, 0, 128], [255, 0, 15, 15, 240, 255], [27, 28, 30, 59, 0, 0], 2, 9),
    ("vsrab", [231, 0, 0, 0, 0, 127], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsra", [231, 0, 0, 0, 0, 126], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsrlb", [231, 0, 0, 0, 0, 125], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsrl", [231, 0, 0, 0, 0, 124], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesrav", [231, 0, 0, 0, 0, 122], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vesravb", [231, 0, 0, 0, 0, 122], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vesrlv", [231, 0, 0, 0, 0, 120], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vesrlvb", [231, 0, 0, 0, 0, 120], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsldb", [231, 0, 0, 0, 0, 119], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 8),
    ("vslb", [231, 0, 0, 0, 0, 117], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsl", [231, 0, 0, 0, 0, 116], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verllv", [231, 0, 0, 0, 0, 115], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("verllvb", [231, 0, 0, 0, 0, 115], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("verim", [231, 0, 0, 0, 0, 114], [255, 0, 15, 0, 0, 255], [27, 28, 30, 70, 65, 0], 2, 8),
    ("verimb", [231, 0, 0, 0, 0, 114], [255, 0, 15, 0, 240, 255], [27, 28, 30, 70, 0, 0], 2, 8),
    ("veslv", [231, 0, 0, 0, 0, 112], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("veslvb", [231, 0, 0, 0, 0, 112], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("voc", [231, 0, 0, 0, 0, 111], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vnn", [231, 0, 0, 0, 0, 110], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vx", [231, 0, 0, 0, 0, 109], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vnx", [231, 0, 0, 0, 0, 108], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 0),
    ("vno", [231, 0, 0, 0, 0, 107], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vnot", [231, 0, 0, 0, 0, 107], [255, 0, 15, 255, 240, 255], [27, 29, 0, 0, 0, 0], 2, 8),
    ("vo", [231, 0, 0, 0, 0, 106], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vnc", [231, 0, 0, 0, 0, 105], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vn", [231, 0, 0, 0, 0, 104], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumq", [231, 0, 0, 0, 0, 103], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vcksm", [231, 0, 0, 0, 0, 102], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vsumg", [231, 0, 0, 0, 0, 101], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vsum", [231, 0, 0, 0, 0, 100], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vsumb", [231, 0, 0, 0, 0, 100], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vlvgp", [231, 0, 0, 0, 0, 98], [255, 0, 15, 255, 240, 255], [27, 2, 3, 0, 0, 0], 2, 8),
    ("vmrh", [231, 0, 0, 0, 0, 97], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmrhb", [231, 0, 0, 0, 0, 97], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vmrl", [231, 0, 0, 0, 0, 96], [255, 0, 15, 255, 0, 255], [27, 28, 30, 65, 0, 0], 2, 8),
    ("vmrlb", [231, 0, 0, 0, 0, 96], [255, 0, 15, 255, 240, 255], [27, 28, 30, 0, 0, 0], 2, 8),
    ("vseg", [231, 0, 0, 0, 0, 95], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vsegb", [231, 0, 0, 0, 0, 95], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vistr", [231, 0, 0, 0, 0, 92], [255, 0, 255, 15, 0, 255], [27, 28, 65, 59, 0, 0], 2, 9),
    ("vistrb", [231, 0, 0, 0, 0, 92], [255, 0, 255, 15, 240, 255], [27, 28, 59, 0, 0, 0], 2, 9),
    ("vlr", [231, 0, 0, 0, 0, 86], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vclz", [231, 0, 0, 0, 0, 83], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vclzb", [231, 0, 0, 0, 0, 83], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vctz", [231, 0, 0, 0, 0, 82], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vctzb", [231, 0, 0, 0, 0, 82], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 8),
    ("vpopctb", [231, 0, 0, 0, 0, 80], [255, 0, 255, 255, 240, 255], [27, 28, 0, 0, 0, 0], 2, 0),
    ("vpopct", [231, 0, 0, 0, 0, 80], [255, 0, 255, 255, 0, 255], [27, 28, 65, 0, 0, 0], 2, 8),
    ("vrep", [231, 0, 0, 0, 0, 77], [255, 0, 0, 0, 0, 255], [27, 28, 74, 65, 0, 0], 2, 8),
    ("vrepb", [231, 0, 0, 0, 0, 77], [255, 0, 0, 0, 240, 255], [27, 28, 74, 0, 0, 0], 2, 8),
    ("vftci", [231, 0, 0, 0, 0, 74], [255, 0, 0, 0, 0, 255], [27, 28, 73, 65, 63, 0], 2, 8),
    ("vgm", [231, 0, 0, 0, 0, 70], [255, 15, 0, 0, 0, 255], [27, 68, 70, 65, 0, 0], 2, 8),
    ("vgmb", [231, 0, 0, 0, 0, 70], [255, 15, 0, 0, 240, 255], [27, 68, 70, 0, 0, 0], 2, 8),
    ("vrepi", [231, 0, 0, 0, 0, 69], [255, 15, 0, 0, 0, 255], [27, 51, 65, 0, 0, 0], 2, 8),
    ("vrepib", [231, 0, 0, 0, 0, 69], [255, 15, 0, 0, 240, 255], [27, 51, 0, 0, 0, 0], 2, 8),
    ("vgbm", [231, 0, 0, 0, 0, 68], [255, 15, 0, 0, 240, 255], [27, 74, 0, 0, 0, 0], 2, 8),
    ("vzero", [231, 0, 0, 0, 0, 68], [255, 15, 255, 255, 240, 255], [27, 0, 0, 0, 0, 0], 2, 8),
    ("vleif", [231, 0, 0, 0, 0, 67], [255, 15, 0, 0, 0, 255], [27, 51, 65, 0, 0, 0], 2, 8),
    ("vleig", [231, 0, 0, 0, 0, 66], [255, 15, 0, 0, 0, 255], [27, 51, 65, 0, 0, 0], 2, 8),
    ("vleih", [231, 0, 0, 0, 0, 65], [255, 15, 0, 0, 0, 255], [27, 51, 65, 0, 0, 0], 2, 8),
    ("vleib", [231, 0, 0, 0, 0, 64], [255, 15, 0, 0, 0, 255], [27, 51, 65, 0, 0, 0], 2, 8),
    ("vstl", [231, 0, 0, 0, 0, 63], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vstm", [231, 0, 0, 0, 0, 62], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 9),
    ("vesra", [231, 0, 0, 0, 0, 58], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 8),
    ("vesrab", [231, 0, 0, 0, 0, 58], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vesrl", [231, 0, 0, 0, 0, 56], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 8),
    ("vesrlb", [231, 0, 0, 0, 0, 56], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vll", [231, 0, 0, 0, 0, 55], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vlm", [231, 0, 0, 0, 0, 54], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 9),
    ("verll", [231, 0, 0, 0, 0, 51], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 8),
    ("verllb", [231, 0, 0, 0, 0, 51], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("vesl", [231, 0, 0, 0, 0, 48], [255, 0, 0, 0, 0, 255], [27, 28, 42, 38, 65, 0], 2, 8),
    ("veslb", [231, 0, 0, 0, 0, 48], [255, 0, 0, 0, 240, 255], [27, 28, 42, 38, 0, 0], 2, 8),
    ("lcbb", [231, 0, 0, 0, 0, 39], [255, 0, 0, 0, 15, 255], [1, 42, 40, 38, 65, 0], 2, 8),
    ("vlvg", [231, 0, 0, 0, 0, 34], [255, 0, 0, 0, 0, 255], [27, 2, 42, 38, 65, 0], 2, 8),
    ("vlvgb", [231, 0, 0, 0, 0, 34], [255, 0, 0, 0, 240, 255], [27, 2, 42, 38, 0, 0], 2, 8),
    ("vlgv", [231, 0, 0, 0, 0, 33], [255, 0, 0, 0, 0, 255], [1, 28, 42, 38, 65, 0], 2, 8),
    ("vlgvb", [231, 0, 0, 0, 0, 33], [255, 0, 0, 0, 240, 255], [1, 28, 42, 38, 0, 0], 2, 8),
    ("vscef", [231, 0, 0, 0, 0, 27], [255, 0, 0, 0, 0, 255], [27, 42, 41, 38, 65, 0], 2, 8),
    ("vsceg", [231, 0, 0, 0, 0, 26], [255, 0, 0, 0, 0, 255], [27, 42, 41, 38, 65, 0], 2, 8),
    ("vgef", [231, 0, 0, 0, 0, 19], [255, 0, 0, 0, 0, 255], [27, 42, 41, 38, 65, 0], 2, 8),
    ("vgeg", [231, 0, 0, 0, 0, 18], [255, 0, 0, 0, 0, 255], [27, 42, 41, 38, 65, 0], 2, 8),
    ("vst", [231, 0, 0, 0, 0, 14], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 9),
    ("vstef", [231, 0, 0, 0, 0, 11], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vsteg", [231, 0, 0, 0, 0, 10], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vsteh", [231, 0, 0, 0, 0, 9], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vsteb", [231, 0, 0, 0, 0, 8], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vlbb", [231, 0, 0, 0, 0, 7], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vl", [231, 0, 0, 0, 0, 6], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 9),
    ("vlrep", [231, 0, 0, 0, 0, 5], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vlrepb", [231, 0, 0, 0, 0, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vllez", [231, 0, 0, 0, 0, 4], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vllezb", [231, 0, 0, 0, 0, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 8),
    ("vlef", [231, 0, 0, 0, 0, 3], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vleg", [231, 0, 0, 0, 0, 2], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vleh", [231, 0, 0, 0, 0, 1], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("vleb", [231, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 8),
    ("lerv", [230, 0, 0, 0, 96, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vllebrze", [230, 0, 0, 0, 96, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstbrq", [230, 0, 0, 0, 64, 14], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrq", [230, 0, 0, 0, 64, 6], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vsterg", [230, 0, 0, 0, 48, 15], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstbrg", [230, 0, 0, 0, 48, 14], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlerg", [230, 0, 0, 0, 48, 7], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrg", [230, 0, 0, 0, 48, 6], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrrepg", [230, 0, 0, 0, 48, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("ldrv", [230, 0, 0, 0, 48, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vllebrzg", [230, 0, 0, 0, 48, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vsterf", [230, 0, 0, 0, 32, 15], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstbrf", [230, 0, 0, 0, 32, 14], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlerf", [230, 0, 0, 0, 32, 7], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrf", [230, 0, 0, 0, 32, 6], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrrepf", [230, 0, 0, 0, 32, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vllebrzf", [230, 0, 0, 0, 32, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vsterh", [230, 0, 0, 0, 16, 15], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstbrh", [230, 0, 0, 0, 16, 14], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlerh", [230, 0, 0, 0, 16, 7], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrh", [230, 0, 0, 0, 16, 6], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vlbrreph", [230, 0, 0, 0, 16, 5], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vllebrzh", [230, 0, 0, 0, 16, 4], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vsdp", [230, 0, 0, 0, 0, 126], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vrp", [230, 0, 0, 0, 0, 123], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vdp", [230, 0, 0, 0, 0, 122], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vmsp", [230, 0, 0, 0, 0, 121], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vmp", [230, 0, 0, 0, 0, 120], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vcp", [230, 0, 0, 0, 0, 119], [255, 240, 15, 15, 240, 255], [28, 30, 59, 0, 0, 0], 2, 0),
    ("vsp", [230, 0, 0, 0, 0, 115], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vap", [230, 0, 0, 0, 0, 113], [255, 0, 15, 0, 0, 255], [27, 28, 30, 71, 59, 0], 2, 0),
    ("vtp", [230, 0, 0, 0, 0, 95], [255, 240, 255, 255, 240, 255], [28, 0, 0, 0, 0, 0], 2, 0),
    ("vpsop", [230, 0, 0, 0, 0, 91], [255, 0, 0, 0, 0, 255], [27, 28, 71, 68, 59, 0], 2, 0),
    ("vcvdg", [230, 0, 0, 0, 0, 90], [255, 0, 255, 0, 0, 255], [27, 2, 71, 59, 0, 0], 2, 0),
    ("vsrp", [230, 0, 0, 0, 0, 89], [255, 0, 0, 0, 0, 255], [27, 28, 71, 68, 59, 0], 2, 0),
    ("vcvd", [230, 0, 0, 0, 0, 88], [255, 0, 255, 0, 0, 255], [27, 2, 71, 59, 0, 0], 2, 0),
    ("vcvbg", [230, 0, 0, 0, 0, 82], [255, 0, 255, 0, 240, 255], [1, 28, 59, 63, 0, 0], 2, 1),
    ("vcvbg", [230, 0, 0, 0, 0, 82], [255, 0, 255, 15, 240, 255], [1, 28, 59, 0, 0, 0], 2, 0),
    ("vcvb", [230, 0, 0, 0, 0, 80], [255, 0, 255, 0, 240, 255], [1, 28, 59, 63, 0, 0], 2, 1),
    ("vcvb", [230, 0, 0, 0, 0, 80], [255, 0, 255, 15, 240, 255], [1, 28, 59, 0, 0, 0], 2, 0),
    ("vlip", [230, 0, 0, 0, 0, 73], [255, 15, 0, 0, 0, 255], [27, 74, 65, 0, 0, 0], 2, 0),
    ("vstrlr", [230, 0, 0, 0, 0, 63], [255, 240, 0, 0, 0, 255], [31, 2, 42, 38, 0, 0], 2, 0),
    ("vstrl", [230, 0, 0, 0, 0, 61], [255, 0, 0, 0, 0, 255], [31, 42, 38, 67, 0, 0], 2, 0),
    ("vupkz", [230, 0, 0, 0, 0, 60], [255, 0, 0, 0, 0, 255], [31, 42, 38, 67, 0, 0], 2, 0),
    ("vlrlr", [230, 0, 0, 0, 0, 55], [255, 240, 0, 0, 0, 255], [31, 2, 42, 38, 0, 0], 2, 0),
    ("vlrl", [230, 0, 0, 0, 0, 53], [255, 0, 0, 0, 0, 255], [31, 42, 38, 67, 0, 0], 2, 0),
    ("vpkz", [230, 0, 0, 0, 0, 52], [255, 0, 0, 0, 0, 255], [31, 42, 38, 67, 0, 0], 2, 0),
    ("vster", [230, 0, 0, 0, 0, 15], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vstbr", [230, 0, 0, 0, 0, 14], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vstebrf", [230, 0, 0, 0, 0, 11], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("sterv", [230, 0, 0, 0, 0, 11], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstebrg", [230, 0, 0, 0, 0, 10], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("stdrv", [230, 0, 0, 0, 0, 10], [255, 0, 0, 0, 240, 255], [27, 42, 40, 38, 0, 0], 2, 0),
    ("vstebrh", [230, 0, 0, 0, 0, 9], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vler", [230, 0, 0, 0, 0, 7], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vlbr", [230, 0, 0, 0, 0, 6], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vlbrrep", [230, 0, 0, 0, 0, 5], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vllebrz", [230, 0, 0, 0, 0, 4], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vlebrf", [230, 0, 0, 0, 0, 3], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vlebrg", [230, 0, 0, 0, 0, 2], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("vlebrh", [230, 0, 0, 0, 0, 1], [255, 0, 0, 0, 0, 255], [27, 42, 40, 38, 65, 0], 2, 0),
    ("tbeginc", [229, 97, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 75, 0, 0, 0], 2, 4),
    ("tbegin", [229, 96, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 75, 0, 0, 0], 2, 4),
    ("clfhsi", [229, 93, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 75, 0, 0, 0], 2, 0),
    ("chsi", [229, 92, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("clghsi", [229, 89, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 75, 0, 0, 0], 2, 0),
    ("cghsi", [229, 88, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("clhhsi", [229, 85, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 75, 0, 0, 0], 2, 0),
    ("chhsi", [229, 84, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("mvhi", [229, 76, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("mvghi", [229, 72, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("mvhhi", [229, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 52, 0, 0, 0], 2, 0),
    ("mvcdk", [229, 15, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 3, 0),
    ("mvcsk", [229, 14, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 3, 0),
    ("mvcrl", [229, 10, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 2, 0),
    ("strag", [229, 2, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 2, 0),
    ("tprot", [229, 1, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 3, 0),
    ("lasp", [229, 0, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 43, 39, 0, 0], 3, 0),
    ("bi", [227, 240, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bino", [227, 224, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binh", [227, 208, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binp", [227, 208, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bile", [227, 192, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binl", [227, 176, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binm", [227, 176, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bihe", [227, 160, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binlh", [227, 144, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bie", [227, 128, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("biz", [227, 128, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bine", [227, 112, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binz", [227, 112, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bilh", [227, 96, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binhe", [227, 80, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bil", [227, 64, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bim", [227, 64, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("binle", [227, 48, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bih", [227, 32, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bip", [227, 32, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("bio", [227, 16, 0, 0, 0, 71], [255, 240, 0, 0, 0, 255], [44, 40, 38, 0, 0, 0], 2, 0),
    ("clhf", [227, 0, 0, 0, 0, 207], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("chf", [227, 0, 0, 0, 0, 205], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stfh", [227, 0, 0, 0, 0, 203], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lfh", [227, 0, 0, 0, 0, 202], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lfhat", [227, 0, 0, 0, 0, 200], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sthh", [227, 0, 0, 0, 0, 199], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llhh", [227, 0, 0, 0, 0, 198], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lhh", [227, 0, 0, 0, 0, 196], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stch", [227, 0, 0, 0, 0, 195], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llch", [227, 0, 0, 0, 0, 194], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lbh", [227, 0, 0, 0, 0, 192], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lat", [227, 0, 0, 0, 0, 159], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgfat", [227, 0, 0, 0, 0, 157], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgtat", [227, 0, 0, 0, 0, 156], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("slb", [227, 0, 0, 0, 0, 153], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 3, 0),
    ("slb", [227, 0, 0, 0, 0, 153], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("alc", [227, 0, 0, 0, 0, 152], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 3, 0),
    ("alc", [227, 0, 0, 0, 0, 152], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("dl", [227, 0, 0, 0, 0, 151], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 3, 0),
    ("dl", [227, 0, 0, 0, 0, 151], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 3, 0),
    ("ml", [227, 0, 0, 0, 0, 150], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 3, 0),
    ("ml", [227, 0, 0, 0, 0, 150], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 3, 0),
    ("llh", [227, 0, 0, 0, 0, 149], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llc", [227, 0, 0, 0, 0, 148], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgh", [227, 0, 0, 0, 0, 145], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgh", [227, 0, 0, 0, 0, 145], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("llgc", [227, 0, 0, 0, 0, 144], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgc", [227, 0, 0, 0, 0, 144], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lpq", [227, 0, 0, 0, 0, 143], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("lpq", [227, 0, 0, 0, 0, 143], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 2, 0),
    ("stpq", [227, 0, 0, 0, 0, 142], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stpq", [227, 0, 0, 0, 0, 142], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("slbg", [227, 0, 0, 0, 0, 137], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("slbg", [227, 0, 0, 0, 0, 137], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("alcg", [227, 0, 0, 0, 0, 136], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("alcg", [227, 0, 0, 0, 0, 136], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("dlg", [227, 0, 0, 0, 0, 135], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("dlg", [227, 0, 0, 0, 0, 135], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 2, 0),
    ("mlg", [227, 0, 0, 0, 0, 134], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("mlg", [227, 0, 0, 0, 0, 134], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 2, 0),
    ("lgat", [227, 0, 0, 0, 0, 133], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("mg", [227, 0, 0, 0, 0, 132], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("msgc", [227, 0, 0, 0, 0, 131], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("xg", [227, 0, 0, 0, 0, 130], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("xg", [227, 0, 0, 0, 0, 130], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("og", [227, 0, 0, 0, 0, 129], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("og", [227, 0, 0, 0, 0, 129], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("ng", [227, 0, 0, 0, 0, 128], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ng", [227, 0, 0, 0, 0, 128], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("mhy", [227, 0, 0, 0, 0, 124], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("shy", [227, 0, 0, 0, 0, 123], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ahy", [227, 0, 0, 0, 0, 122], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("chy", [227, 0, 0, 0, 0, 121], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lhy", [227, 0, 0, 0, 0, 120], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lgb", [227, 0, 0, 0, 0, 119], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lb", [227, 0, 0, 0, 0, 118], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("laey", [227, 0, 0, 0, 0, 117], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("icy", [227, 0, 0, 0, 0, 115], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stcy", [227, 0, 0, 0, 0, 114], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lay", [227, 0, 0, 0, 0, 113], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sthy", [227, 0, 0, 0, 0, 112], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sly", [227, 0, 0, 0, 0, 95], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("aly", [227, 0, 0, 0, 0, 94], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("mfy", [227, 0, 0, 0, 0, 92], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("sy", [227, 0, 0, 0, 0, 91], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ay", [227, 0, 0, 0, 0, 90], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cy", [227, 0, 0, 0, 0, 89], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ly", [227, 0, 0, 0, 0, 88], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("xy", [227, 0, 0, 0, 0, 87], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("oy", [227, 0, 0, 0, 0, 86], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cly", [227, 0, 0, 0, 0, 85], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ny", [227, 0, 0, 0, 0, 84], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("msc", [227, 0, 0, 0, 0, 83], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("msy", [227, 0, 0, 0, 0, 81], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sty", [227, 0, 0, 0, 0, 80], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lgsc", [227, 0, 0, 0, 0, 77], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lgg", [227, 0, 0, 0, 0, 76], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stgsc", [227, 0, 0, 0, 0, 73], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgfsg", [227, 0, 0, 0, 0, 72], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("bic", [227, 0, 0, 0, 0, 71], [255, 0, 0, 0, 0, 255], [55, 44, 40, 38, 0, 0], 2, 0),
    ("bctg", [227, 0, 0, 0, 0, 70], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("bctg", [227, 0, 0, 0, 0, 70], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("strvh", [227, 0, 0, 0, 0, 63], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("strvh", [227, 0, 0, 0, 0, 63], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("strv", [227, 0, 0, 0, 0, 62], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 3, 0),
    ("strv", [227, 0, 0, 0, 0, 62], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("mgh", [227, 0, 0, 0, 0, 60], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lzrf", [227, 0, 0, 0, 0, 59], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llzrgf", [227, 0, 0, 0, 0, 58], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sgh", [227, 0, 0, 0, 0, 57], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("agh", [227, 0, 0, 0, 0, 56], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("pfd", [227, 0, 0, 0, 0, 54], [255, 0, 0, 0, 0, 255], [55, 44, 40, 38, 0, 0], 2, 0),
    ("cgh", [227, 0, 0, 0, 0, 52], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ltgf", [227, 0, 0, 0, 0, 50], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("clgf", [227, 0, 0, 0, 0, 49], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("clgf", [227, 0, 0, 0, 0, 49], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("cgf", [227, 0, 0, 0, 0, 48], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cgf", [227, 0, 0, 0, 0, 48], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("strvg", [227, 0, 0, 0, 0, 47], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("strvg", [227, 0, 0, 0, 0, 47], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("cvdg", [227, 0, 0, 0, 0, 46], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cvdg", [227, 0, 0, 0, 0, 46], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lzrg", [227, 0, 0, 0, 0, 42], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cvdy", [227, 0, 0, 0, 0, 38], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ntstg", [227, 0, 0, 0, 0, 37], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 4),
    ("stg", [227, 0, 0, 0, 0, 36], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("stg", [227, 0, 0, 0, 0, 36], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("clg", [227, 0, 0, 0, 0, 33], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("clg", [227, 0, 0, 0, 0, 33], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("cg", [227, 0, 0, 0, 0, 32], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cg", [227, 0, 0, 0, 0, 32], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lrvh", [227, 0, 0, 0, 0, 31], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 3, 0),
    ("lrvh", [227, 0, 0, 0, 0, 31], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("lrv", [227, 0, 0, 0, 0, 30], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 3, 0),
    ("lrv", [227, 0, 0, 0, 0, 30], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 3, 0),
    ("dsgf", [227, 0, 0, 0, 0, 29], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("dsgf", [227, 0, 0, 0, 0, 29], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 2, 0),
    ("msgf", [227, 0, 0, 0, 0, 28], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("msgf", [227, 0, 0, 0, 0, 28], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("slgf", [227, 0, 0, 0, 0, 27], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("slgf", [227, 0, 0, 0, 0, 27], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("algf", [227, 0, 0, 0, 0, 26], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("algf", [227, 0, 0, 0, 0, 26], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("sgf", [227, 0, 0, 0, 0, 25], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sgf", [227, 0, 0, 0, 0, 25], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("agf", [227, 0, 0, 0, 0, 24], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("agf", [227, 0, 0, 0, 0, 24], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("llgt", [227, 0, 0, 0, 0, 23], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgt", [227, 0, 0, 0, 0, 23], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("llgf", [227, 0, 0, 0, 0, 22], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("llgf", [227, 0, 0, 0, 0, 22], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lgh", [227, 0, 0, 0, 0, 21], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lgh", [227, 0, 0, 0, 0, 21], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lgf", [227, 0, 0, 0, 0, 20], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lgf", [227, 0, 0, 0, 0, 20], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lray", [227, 0, 0, 0, 0, 19], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lt", [227, 0, 0, 0, 0, 18], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lrvg", [227, 0, 0, 0, 0, 15], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lrvg", [227, 0, 0, 0, 0, 15], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("cvbg", [227, 0, 0, 0, 0, 14], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("cvbg", [227, 0, 0, 0, 0, 14], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("dsg", [227, 0, 0, 0, 0, 13], [255, 0, 0, 0, 0, 255], [8, 44, 40, 38, 0, 0], 2, 0),
    ("dsg", [227, 0, 0, 0, 0, 13], [255, 0, 0, 0, 255, 255], [8, 42, 40, 38, 0, 0], 2, 0),
    ("msg", [227, 0, 0, 0, 0, 12], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("msg", [227, 0, 0, 0, 0, 12], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("slg", [227, 0, 0, 0, 0, 11], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("slg", [227, 0, 0, 0, 0, 11], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("alg", [227, 0, 0, 0, 0, 10], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("alg", [227, 0, 0, 0, 0, 10], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("sg", [227, 0, 0, 0, 0, 9], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("sg", [227, 0, 0, 0, 0, 9], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("ag", [227, 0, 0, 0, 0, 8], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("ag", [227, 0, 0, 0, 0, 8], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("cvby", [227, 0, 0, 0, 0, 6], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lg", [227, 0, 0, 0, 0, 4], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lg", [227, 0, 0, 0, 0, 4], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("lrag", [227, 0, 0, 0, 0, 3], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("lrag", [227, 0, 0, 0, 0, 3], [255, 0, 0, 0, 255, 255], [1, 42, 40, 38, 0, 0], 2, 0),
    ("ltg", [227, 0, 0, 0, 0, 2], [255, 0, 0, 0, 0, 255], [1, 44, 40, 38, 0, 0], 2, 0),
    ("unpku", [226, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("pku", [225, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 43, 47, 39, 0], 3, 0),
    ("edmk", [223, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("ed", [222, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("trt", [221, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("tr", [220, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("mvcs", [219, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 1, 38, 43, 39, 2], 3, 0),
    ("mvcp", [218, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 1, 38, 43, 39, 2], 3, 0),
    ("mvck", [217, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 1, 38, 43, 39, 2], 3, 0),
    ("xc", [215, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("oc", [214, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("clc", [213, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("nc", [212, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("mvz", [211, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("mvc", [210, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("mvn", [209, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 3, 0),
    ("trtr", [208, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 47, 38, 43, 39, 0], 2, 0),
    ("clih", [204, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("cih", [204, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("alsihn", [204, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("alsih", [204, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("aih", [204, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("brcth", [204, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lpdg", [200, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 43, 39, 0], 2, 0),
    ("lpd", [200, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 43, 39, 0], 2, 0),
    ("csst", [200, 2, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [42, 38, 43, 39, 1, 0], 2, 0),
    ("ectg", [200, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [42, 38, 43, 39, 1, 0], 2, 0),
    ("mvcos", [200, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [42, 38, 43, 39, 1, 0], 2, 0),
    ("bpp", [199, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [55, 79, 42, 38, 0, 0], 2, 0),
    ("clrl", [198, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("clgfrl", [198, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("crl", [198, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("cgfrl", [198, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("clgrl", [198, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("cgrl", [198, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("clhrl", [198, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("clghrl", [198, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("chrl", [198, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("cghrl", [198, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("pfdrl", [198, 2, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [55, 81, 0, 0, 0, 0], 2, 0),
    ("exrl", [198, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("bprp", [197, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [55, 77, 80, 0, 0, 0], 2, 0),
    ("strl", [196, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("llgfrl", [196, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lrl", [196, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lgfrl", [196, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("stgrl", [196, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lgrl", [196, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("sthrl", [196, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("llghrl", [196, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lhrl", [196, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("lghrl", [196, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("llhrl", [196, 2, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 2, 0),
    ("clfi", [194, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("clgfi", [194, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("cfi", [194, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("cgfi", [194, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("alfi", [194, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("algfi", [194, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("afi", [194, 9, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("agfi", [194, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("slfi", [194, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("slgfi", [194, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("msfi", [194, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("msgfi", [194, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("jg", [192, 244, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brul", [192, 244, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgno", [192, 228, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnol", [192, 228, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnh", [192, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnp", [192, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnhl", [192, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnpl", [192, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgle", [192, 196, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brlel", [192, 196, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnl", [192, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnm", [192, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnll", [192, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnml", [192, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jghe", [192, 164, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brhel", [192, 164, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnlh", [192, 148, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnlhl", [192, 148, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jge", [192, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgz", [192, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brel", [192, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brzl", [192, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgne", [192, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnz", [192, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnel", [192, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnzl", [192, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jglh", [192, 100, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brlhl", [192, 100, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnhe", [192, 84, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnhel", [192, 84, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgl", [192, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgm", [192, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brll", [192, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brml", [192, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgnle", [192, 52, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brnlel", [192, 52, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgh", [192, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgp", [192, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brhl", [192, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brpl", [192, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("jgo", [192, 20, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("brol", [192, 20, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("llilf", [192, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("llihf", [192, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("oilf", [192, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("oihf", [192, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("nilf", [192, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("nihf", [192, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("iilf", [192, 9, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("iihf", [192, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("xilf", [192, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("xihf", [192, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 76, 0, 0, 0, 0], 2, 0),
    ("brasl", [192, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 3, 0),
    ("jasl", [192, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 3, 0),
    ("brcl", [192, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [55, 81, 0, 0, 0, 0], 3, 0),
    ("jgnop", [192, 4, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [81, 0, 0, 0, 0, 0], 3, 0),
    ("lgfi", [192, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 54, 0, 0, 0, 0], 2, 0),
    ("larl", [192, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 81, 0, 0, 0, 0], 3, 0),
    ("icm", [191, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 56, 42, 38, 0, 0], 3, 0),
    ("stcm", [190, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 56, 42, 38, 0, 0], 3, 0),
    ("clm", [189, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 56, 42, 38, 0, 0], 3, 0),
    ("cds", [187, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 9, 42, 38, 0, 0], 3, 0),
    ("cs", [186, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("msrkc", [185, 253, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("slrk", [185, 251, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("alrk", [185, 250, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("srk", [185, 249, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ark", [185, 248, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("xrk", [185, 247, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ork", [185, 246, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ncrk", [185, 245, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("nrk", [185, 244, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("locrno", [185, 242, 224, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnh", [185, 242, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnp", [185, 242, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrle", [185, 242, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnl", [185, 242, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnm", [185, 242, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrhe", [185, 242, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnlh", [185, 242, 144, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locre", [185, 242, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrz", [185, 242, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrne", [185, 242, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnz", [185, 242, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrlh", [185, 242, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnhe", [185, 242, 80, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrl", [185, 242, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrm", [185, 242, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrnle", [185, 242, 48, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrh", [185, 242, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locrp", [185, 242, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locro", [185, 242, 16, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locr", [185, 242, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("selrno", [185, 240, 14, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnh", [185, 240, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnp", [185, 240, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrle", [185, 240, 12, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnl", [185, 240, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnm", [185, 240, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrhe", [185, 240, 10, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnlh", [185, 240, 9, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selre", [185, 240, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrz", [185, 240, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrne", [185, 240, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnz", [185, 240, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrlh", [185, 240, 6, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnhe", [185, 240, 5, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrl", [185, 240, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrm", [185, 240, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrnle", [185, 240, 3, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrh", [185, 240, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selrp", [185, 240, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selro", [185, 240, 1, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selr", [185, 240, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 58, 0, 0], 2, 0),
    ("msgrkc", [185, 237, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("mgrk", [185, 236, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("slgrk", [185, 235, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("algrk", [185, 234, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("sgrk", [185, 233, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("agrk", [185, 232, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("xgrk", [185, 231, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ogrk", [185, 230, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ncgrk", [185, 229, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ngrk", [185, 228, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrno", [185, 227, 14, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnh", [185, 227, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnp", [185, 227, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrle", [185, 227, 12, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnl", [185, 227, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnm", [185, 227, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrhe", [185, 227, 10, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnlh", [185, 227, 9, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgre", [185, 227, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrz", [185, 227, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrne", [185, 227, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnz", [185, 227, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrlh", [185, 227, 6, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnhe", [185, 227, 5, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrl", [185, 227, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrm", [185, 227, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrnle", [185, 227, 3, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrh", [185, 227, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgrp", [185, 227, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgro", [185, 227, 1, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selgr", [185, 227, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 58, 0, 0], 2, 0),
    ("locgrno", [185, 226, 224, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnh", [185, 226, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnp", [185, 226, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrle", [185, 226, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnl", [185, 226, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnm", [185, 226, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrhe", [185, 226, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnlh", [185, 226, 144, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgre", [185, 226, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrz", [185, 226, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrne", [185, 226, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnz", [185, 226, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrlh", [185, 226, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnhe", [185, 226, 80, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrl", [185, 226, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrm", [185, 226, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrnle", [185, 226, 48, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrh", [185, 226, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgrp", [185, 226, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgro", [185, 226, 16, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locgr", [185, 226, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("popcnt", [185, 225, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 1),
    ("popcnt", [185, 225, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrno", [185, 224, 224, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnh", [185, 224, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnp", [185, 224, 208, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrle", [185, 224, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnl", [185, 224, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnm", [185, 224, 176, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrhe", [185, 224, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnlh", [185, 224, 144, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhre", [185, 224, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrz", [185, 224, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrne", [185, 224, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnz", [185, 224, 112, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrlh", [185, 224, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnhe", [185, 224, 80, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrl", [185, 224, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrm", [185, 224, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrnle", [185, 224, 48, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrh", [185, 224, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhrp", [185, 224, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhro", [185, 224, 16, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("locfhr", [185, 224, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("clhlr", [185, 223, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("chlr", [185, 221, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("slhhlr", [185, 219, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("alhhlr", [185, 218, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("shhlr", [185, 217, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ahhlr", [185, 216, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("clhhr", [185, 207, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("chhr", [185, 205, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("slhhhr", [185, 203, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("alhhhr", [185, 202, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("shhhr", [185, 201, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ahhhr", [185, 200, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrno", [185, 192, 14, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnh", [185, 192, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnp", [185, 192, 13, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrle", [185, 192, 12, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnl", [185, 192, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnm", [185, 192, 11, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrhe", [185, 192, 10, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnlh", [185, 192, 9, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhre", [185, 192, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrz", [185, 192, 8, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrne", [185, 192, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnz", [185, 192, 7, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrlh", [185, 192, 6, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnhe", [185, 192, 5, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrl", [185, 192, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrm", [185, 192, 4, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrnle", [185, 192, 3, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrh", [185, 192, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhrp", [185, 192, 2, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhro", [185, 192, 1, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("selfhr", [185, 192, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 58, 0, 0], 2, 0),
    ("trte", [185, 191, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 2, 1),
    ("srstu", [185, 190, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("trtre", [185, 189, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 2, 1),
    ("cu42", [185, 179, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 13, 0, 0, 0, 0], 2, 0),
    ("cu41", [185, 178, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 13, 0, 0, 0, 0], 2, 0),
    ("cu24", [185, 177, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("cu14", [185, 176, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("pfmf", [185, 175, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("rrbm", [185, 174, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("irbm", [185, 172, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lptea", [185, 170, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 3, 6, 58, 0, 0], 2, 0),
    ("ptf", [185, 162, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 2, 0),
    ("tpei", [185, 161, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ssair", [185, 159, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("pti", [185, 158, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("esea", [185, 157, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 2, 0),
    ("esair", [185, 155, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("epair", [185, 154, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("slbr", [185, 153, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("alcr", [185, 152, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("dlr", [185, 151, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("mlr", [185, 150, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("llhr", [185, 149, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("llcr", [185, 148, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("troo", [185, 147, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 3, 1),
    ("troo", [185, 147, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("trot", [185, 146, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 3, 1),
    ("trot", [185, 146, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("trto", [185, 145, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 3, 1),
    ("trto", [185, 145, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("trtt", [185, 144, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 6, 57, 0, 0, 0], 3, 1),
    ("trtt", [185, 144, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("crdte", [185, 143, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 3, 6, 58, 0, 0], 2, 1),
    ("idte", [185, 142, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 3, 6, 58, 0, 0], 2, 1),
    ("epsw", [185, 141, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("cspg", [185, 138, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("slbgr", [185, 137, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("alcgr", [185, 136, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("dlgr", [185, 135, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 2, 0),
    ("mlgr", [185, 134, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 2, 0),
    ("llghr", [185, 133, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("llgcr", [185, 132, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("flogr", [185, 131, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 2, 0),
    ("xgr", [185, 130, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ogr", [185, 129, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ngr", [185, 128, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("nxrk", [185, 119, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("nork", [185, 118, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ocrk", [185, 117, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("nnrk", [185, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("clrtnh", [185, 115, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtle", [185, 115, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtnl", [185, 115, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrthe", [185, 115, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrte", [185, 115, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtnlh", [185, 115, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtne", [185, 115, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtlh", [185, 115, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtl", [185, 115, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtnhe", [185, 115, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrth", [185, 115, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrtnle", [185, 115, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clrt", [185, 115, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("crtnh", [185, 114, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtle", [185, 114, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtnl", [185, 114, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crthe", [185, 114, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crte", [185, 114, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtnlh", [185, 114, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtne", [185, 114, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtlh", [185, 114, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtl", [185, 114, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtnhe", [185, 114, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crth", [185, 114, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crtnle", [185, 114, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("crt", [185, 114, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("nxgrk", [185, 103, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("nogrk", [185, 102, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("ocgrk", [185, 101, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("nngrk", [185, 100, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("clgrtnh", [185, 97, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtle", [185, 97, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtnl", [185, 97, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrthe", [185, 97, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrte", [185, 97, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtnlh", [185, 97, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtne", [185, 97, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtlh", [185, 97, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtl", [185, 97, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtnhe", [185, 97, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrth", [185, 97, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrtnle", [185, 97, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgrt", [185, 97, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("cgrtnh", [185, 96, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtle", [185, 96, 192, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtnl", [185, 96, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrthe", [185, 96, 160, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrte", [185, 96, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtnlh", [185, 96, 128, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtne", [185, 96, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtlh", [185, 96, 96, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtl", [185, 96, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtnhe", [185, 96, 64, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrth", [185, 96, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrtnle", [185, 96, 32, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgrt", [185, 96, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 0),
    ("cxlftr", [185, 91, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cxlgtr", [185, 90, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cxftr", [185, 89, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cdlftr", [185, 83, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cdlgtr", [185, 82, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cdftr", [185, 81, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("clfxtr", [185, 75, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("clgxtr", [185, 74, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("cfxtr", [185, 73, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("bctgr", [185, 70, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clfdtr", [185, 67, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("clgdtr", [185, 66, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cfdtr", [185, 65, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("klmd", [185, 63, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("kimd", [185, 62, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("prno", [185, 60, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ppno", [185, 60, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("kdsa", [185, 58, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("dfltcc", [185, 57, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 0, 0, 0], 2, 0),
    ("sortl", [185, 56, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgfr", [185, 49, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgfr", [185, 48, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("kmc", [185, 47, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("km", [185, 46, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("kmctr", [185, 45, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 3, 6, 0, 0, 0], 2, 0),
    ("pcc", [185, 44, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 2, 0),
    ("kmo", [185, 43, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("kmf", [185, 42, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("kma", [185, 41, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 3, 6, 0, 0, 0], 2, 0),
    ("pckmo", [185, 40, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 2, 0),
    ("lhr", [185, 39, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lbr", [185, 38, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("sturg", [185, 37, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("clgr", [185, 33, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("cgr", [185, 32, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lrvr", [185, 31, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("kmac", [185, 30, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("dsgfr", [185, 29, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 2, 0),
    ("msgfr", [185, 28, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("slgfr", [185, 27, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("algfr", [185, 26, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("sgfr", [185, 25, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("agfr", [185, 24, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("llgtr", [185, 23, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("llgfr", [185, 22, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lgfr", [185, 20, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lcgfr", [185, 19, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ltgfr", [185, 18, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lngfr", [185, 17, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lpgfr", [185, 16, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lrvgr", [185, 15, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("eregg", [185, 14, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("dsgr", [185, 13, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 2, 0),
    ("msgr", [185, 12, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("slgr", [185, 11, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("algr", [185, 10, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("sgr", [185, 9, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("agr", [185, 8, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lghr", [185, 7, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lgbr", [185, 6, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lurag", [185, 5, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lgr", [185, 4, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lcgr", [185, 3, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ltgr", [185, 2, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lngr", [185, 1, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lpgr", [185, 0, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lctl", [183, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [36, 37, 42, 38, 0, 0], 3, 0),
    ("stctl", [182, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [36, 37, 42, 38, 0, 0], 3, 0),
    ("rrxtr", [179, 255, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 23, 6, 58, 0, 0], 2, 0),
    ("iextr", [179, 254, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 23, 6, 0, 0, 0], 2, 0),
    ("qaxtr", [179, 253, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 23, 25, 58, 0, 0], 2, 0),
    ("cextr", [179, 252, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 2, 0),
    ("cxstr", [179, 251, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cxutr", [179, 250, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 2, 0),
    ("cxgtra", [179, 249, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cxgtr", [179, 249, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 2, 0),
    ("rrdtr", [179, 247, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 17, 6, 58, 0, 0], 2, 0),
    ("iedtr", [179, 246, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 17, 6, 0, 0, 0], 2, 0),
    ("qadtr", [179, 245, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 17, 19, 58, 0, 0], 2, 0),
    ("cedtr", [179, 244, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("cdstr", [179, 243, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cdutr", [179, 242, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cdgtra", [179, 241, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cdgtr", [179, 241, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("esxtr", [179, 239, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 25, 0, 0, 0, 0], 2, 0),
    ("eextr", [179, 237, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 25, 0, 0, 0, 0], 2, 0),
    ("cxtr", [179, 236, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 2, 0),
    ("csxtr", [179, 235, 0, 0, 0, 0], [255, 255, 240, 0, 0, 0], [12, 25, 58, 0, 0, 0], 2, 0),
    ("cuxtr", [179, 234, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 25, 0, 0, 0, 0], 2, 0),
    ("cgxtra", [179, 233, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("cgxtr", [179, 233, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 25, 0, 0, 0], 2, 0),
    ("kxtr", [179, 232, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("esdtr", [179, 231, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 19, 0, 0, 0, 0], 2, 0),
    ("eedtr", [179, 229, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 19, 0, 0, 0, 0], 2, 0),
    ("cdtr", [179, 228, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("csdtr", [179, 227, 0, 0, 0, 0], [255, 255, 240, 0, 0, 0], [5, 19, 58, 0, 0, 0], 2, 0),
    ("cudtr", [179, 226, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 19, 0, 0, 0, 0], 2, 0),
    ("cgdtra", [179, 225, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cgdtr", [179, 225, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 2, 0),
    ("kdtr", [179, 224, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("fixtr", [179, 223, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 25, 58, 0, 0], 2, 0),
    ("ltxtr", [179, 222, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 2, 0),
    ("ldxtr", [179, 221, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 25, 58, 0, 0], 2, 0),
    ("lxdtr", [179, 220, 0, 0, 0, 0], [255, 255, 240, 0, 0, 0], [24, 19, 58, 0, 0, 0], 2, 0),
    ("sxtra", [179, 219, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 25, 23, 58, 0, 0], 2, 0),
    ("sxtr", [179, 219, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 25, 23, 0, 0, 0], 2, 0),
    ("axtra", [179, 218, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 25, 23, 58, 0, 0], 2, 0),
    ("axtr", [179, 218, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 25, 23, 0, 0, 0], 2, 0),
    ("dxtra", [179, 217, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 25, 23, 58, 0, 0], 2, 0),
    ("dxtr", [179, 217, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 25, 23, 0, 0, 0], 2, 0),
    ("mxtra", [179, 216, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 25, 23, 58, 0, 0], 2, 0),
    ("mxtr", [179, 216, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 25, 23, 0, 0, 0], 2, 0),
    ("fidtr", [179, 215, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 19, 58, 0, 0], 2, 0),
    ("ltdtr", [179, 214, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("ledtr", [179, 213, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 19, 58, 0, 0], 2, 0),
    ("ldetr", [179, 212, 0, 0, 0, 0], [255, 255, 240, 0, 0, 0], [18, 19, 58, 0, 0, 0], 2, 0),
    ("sdtra", [179, 211, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 19, 17, 58, 0, 0], 2, 0),
    ("sdtr", [179, 211, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 19, 17, 0, 0, 0], 2, 0),
    ("adtra", [179, 210, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 19, 17, 58, 0, 0], 2, 0),
    ("adtr", [179, 210, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 19, 17, 0, 0, 0], 2, 0),
    ("ddtra", [179, 209, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 19, 17, 58, 0, 0], 2, 0),
    ("ddtr", [179, 209, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 19, 17, 0, 0, 0], 2, 0),
    ("mdtra", [179, 208, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 19, 17, 58, 0, 0], 2, 0),
    ("mdtr", [179, 208, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 19, 17, 0, 0, 0], 2, 0),
    ("lgdr", [179, 205, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 19, 0, 0, 0, 0], 2, 0),
    ("cgxr", [179, 202, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 25, 0, 0, 0], 2, 0),
    ("cgdr", [179, 201, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 2, 0),
    ("cger", [179, 200, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 2, 0),
    ("cxgr", [179, 198, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 2, 0),
    ("cdgr", [179, 197, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cegr", [179, 196, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("ldgr", [179, 193, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cfxr", [179, 186, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 25, 0, 0, 0], 3, 0),
    ("cfdr", [179, 185, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 3, 0),
    ("cfer", [179, 184, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 3, 0),
    ("cxfr", [179, 182, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 3, 0),
    ("cdfr", [179, 181, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 3, 0),
    ("cefr", [179, 180, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 3, 0),
    ("clgxbr", [179, 174, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("clgdbr", [179, 173, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("clgebr", [179, 172, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cgxbra", [179, 170, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("cgxbr", [179, 170, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 25, 0, 0, 0], 2, 0),
    ("cgdbra", [179, 169, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cgdbr", [179, 169, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 2, 0),
    ("cgebra", [179, 168, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cgebr", [179, 168, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 2, 0),
    ("cxgbra", [179, 166, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cxgbr", [179, 166, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 2, 0),
    ("cdgbra", [179, 165, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cdgbr", [179, 165, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cegbra", [179, 164, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cegbr", [179, 164, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 2, 0),
    ("cxlgbr", [179, 162, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cdlgbr", [179, 161, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("celgbr", [179, 160, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("clfxbr", [179, 158, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("clfdbr", [179, 157, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("clfebr", [179, 156, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cfxbra", [179, 154, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 25, 58, 0, 0], 2, 0),
    ("cfxbr", [179, 154, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 25, 0, 0, 0], 3, 0),
    ("cfdbra", [179, 153, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cfdbr", [179, 153, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 3, 0),
    ("cfebra", [179, 152, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 57, 19, 58, 0, 0], 2, 0),
    ("cfebr", [179, 152, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 57, 19, 0, 0, 0], 3, 0),
    ("cxfbra", [179, 150, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cxfbr", [179, 150, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 6, 0, 0, 0, 0], 3, 0),
    ("cdfbra", [179, 149, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cdfbr", [179, 149, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 3, 0),
    ("cefbra", [179, 148, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("cefbr", [179, 148, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 6, 0, 0, 0, 0], 3, 0),
    ("cxlfbr", [179, 146, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 6, 58, 0, 0], 2, 0),
    ("cdlfbr", [179, 145, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("celfbr", [179, 144, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 6, 58, 0, 0], 2, 0),
    ("efpc", [179, 140, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 1),
    ("sfasr", [179, 133, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 2, 0),
    ("sfpc", [179, 132, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 1),
    ("fidr", [179, 127, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("fier", [179, 119, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lzxr", [179, 118, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [24, 0, 0, 0, 0, 0], 3, 0),
    ("lzdr", [179, 117, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [18, 0, 0, 0, 0, 0], 3, 0),
    ("lzer", [179, 116, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [18, 0, 0, 0, 0, 0], 3, 0),
    ("lcdfr", [179, 115, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("cpsdr", [179, 114, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 17, 19, 0, 0, 0], 2, 0),
    ("lndfr", [179, 113, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("lpdfr", [179, 112, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 2, 0),
    ("cxr", [179, 105, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("fixr", [179, 103, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lexr", [179, 102, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 25, 0, 0, 0, 0], 3, 0),
    ("lxr", [179, 101, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lcxr", [179, 99, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("ltxr", [179, 98, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lnxr", [179, 97, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lpxr", [179, 96, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("fidbra", [179, 95, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 19, 58, 0, 0], 2, 0),
    ("fidbr", [179, 95, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 57, 19, 0, 0, 0], 3, 0),
    ("didbr", [179, 91, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 17, 19, 58, 0, 0], 3, 0),
    ("thdr", [179, 89, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("thder", [179, 88, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("fiebra", [179, 87, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 19, 58, 0, 0], 2, 0),
    ("fiebr", [179, 87, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 57, 19, 0, 0, 0], 3, 0),
    ("diebr", [179, 83, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 17, 19, 58, 0, 0], 3, 0),
    ("tbdr", [179, 81, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 57, 19, 0, 0, 0], 3, 0),
    ("tbedr", [179, 80, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [18, 57, 19, 0, 0, 0], 3, 0),
    ("dxbr", [179, 77, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("mxbr", [179, 76, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("sxbr", [179, 75, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("axbr", [179, 74, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("cxbr", [179, 73, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("kxbr", [179, 72, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("fixbra", [179, 71, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 25, 58, 0, 0], 2, 0),
    ("fixbr", [179, 71, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [24, 57, 25, 0, 0, 0], 3, 0),
    ("lexbra", [179, 70, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 25, 58, 0, 0], 2, 0),
    ("lexbr", [179, 70, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("ldxbra", [179, 69, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [24, 57, 25, 58, 0, 0], 2, 0),
    ("ldxbr", [179, 69, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("ledbra", [179, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [18, 57, 19, 58, 0, 0], 2, 0),
    ("ledbr", [179, 68, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lcxbr", [179, 67, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("ltxbr", [179, 66, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lnxbr", [179, 65, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("lpxbr", [179, 64, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("msdr", [179, 63, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("madr", [179, 62, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("myhr", [179, 61, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("mayhr", [179, 60, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("myr", [179, 59, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("mayr", [179, 58, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("mylr", [179, 57, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("maylr", [179, 56, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 2, 0),
    ("meer", [179, 55, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sqxr", [179, 54, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("mser", [179, 47, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("maer", [179, 46, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("lxer", [179, 38, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 19, 0, 0, 0, 0], 3, 0),
    ("lxdr", [179, 37, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 19, 0, 0, 0, 0], 3, 0),
    ("lder", [179, 36, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("msdbr", [179, 31, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("madbr", [179, 30, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("ddbr", [179, 29, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("mdbr", [179, 28, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sdbr", [179, 27, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("adbr", [179, 26, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("cdbr", [179, 25, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("kdbr", [179, 24, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("meebr", [179, 23, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sqxbr", [179, 22, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("sqdbr", [179, 21, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sqebr", [179, 20, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lcdbr", [179, 19, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("ltdbr", [179, 18, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lndbr", [179, 17, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lpdbr", [179, 16, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("msebr", [179, 15, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("maebr", [179, 14, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [17, 18, 19, 0, 0, 0], 3, 0),
    ("debr", [179, 13, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("mdebr", [179, 12, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sebr", [179, 11, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("aebr", [179, 10, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("cebr", [179, 9, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("kebr", [179, 8, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("mxdbr", [179, 7, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 19, 0, 0, 0, 0], 3, 0),
    ("lxebr", [179, 6, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 19, 0, 0, 0, 0], 3, 0),
    ("lxdbr", [179, 5, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 19, 0, 0, 0, 0], 3, 0),
    ("ldebr", [179, 4, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lcebr", [179, 3, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("ltebr", [179, 2, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lnebr", [179, 1, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("lpebr", [179, 0, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("trap4", [178, 255, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("tabort", [178, 252, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 4),
    ("niai", [178, 250, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [59, 63, 0, 0, 0, 0], 2, 0),
    ("tend", [178, 248, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 2, 4),
    ("ecpga", [178, 237, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("etnd", [178, 236, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 2, 4),
    ("ppa", [178, 232, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 4),
    ("epctr", [178, 229, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("ecctr", [178, 228, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("spctr", [178, 225, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("scctr", [178, 224, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 2, 0),
    ("lfas", [178, 189, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("srnmt", [178, 185, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("srnmb", [178, 184, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("lpswe", [178, 178, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("stfl", [178, 177, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stfle", [178, 176, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("cu12", [178, 167, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("cutfu", [178, 167, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("cutfu", [178, 167, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("cu21", [178, 166, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("cuutf", [178, 166, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [12, 13, 57, 0, 0, 0], 2, 1),
    ("cuutf", [178, 166, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 13, 0, 0, 0, 0], 3, 0),
    ("tre", [178, 165, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 6, 0, 0, 0, 0], 3, 0),
    ("lfpc", [178, 157, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stfpc", [178, 156, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("srnm", [178, 153, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("qctri", [178, 142, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("lsctl", [178, 135, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("qsi", [178, 134, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("lpctl", [178, 133, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("lcctl", [178, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("lpp", [178, 128, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("stsi", [178, 125, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stckf", [178, 124, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 2, 0),
    ("sacf", [178, 121, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stcke", [178, 120, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("rp", [178, 119, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("xsch", [178, 118, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("siga", [178, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("cmpsc", [178, 99, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("srst", [178, 94, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("clst", [178, 93, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("bsa", [178, 90, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("bsg", [178, 88, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("cuse", [178, 87, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [12, 13, 0, 0, 0, 0], 3, 0),
    ("mvst", [178, 85, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("mvpg", [178, 84, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("msr", [178, 82, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("csp", [178, 80, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("ear", [178, 79, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 35, 0, 0, 0, 0], 3, 0),
    ("sar", [178, 78, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [34, 6, 0, 0, 0, 0], 3, 0),
    ("cpya", [178, 77, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [34, 35, 0, 0, 0, 0], 3, 0),
    ("tar", [178, 76, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [34, 6, 0, 0, 0, 0], 3, 0),
    ("lura", [178, 75, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("esta", [178, 74, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("ereg", [178, 73, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("palb", [178, 72, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("msta", [178, 71, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("stura", [178, 70, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("sqer", [178, 69, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("sqdr", [178, 68, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [18, 19, 0, 0, 0, 0], 3, 0),
    ("cksm", [178, 65, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("bakr", [178, 64, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("schm", [178, 60, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("rchp", [178, 59, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("stcps", [178, 58, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stcrw", [178, 57, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("rsch", [178, 56, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("sal", [178, 55, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("tpi", [178, 54, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("tsch", [178, 53, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stsch", [178, 52, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("ssch", [178, 51, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("msch", [178, 50, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("hsch", [178, 49, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("csch", [178, 48, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("pgout", [178, 47, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("pgin", [178, 46, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("dxr", [178, 45, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [24, 25, 0, 0, 0, 0], 3, 0),
    ("tb", [178, 44, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("sske", [178, 43, 0, 0, 0, 0], [255, 255, 15, 0, 0, 0], [5, 6, 57, 0, 0, 0], 2, 1),
    ("sske", [178, 43, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("rrbe", [178, 42, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("iske", [178, 41, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("pt", [178, 40, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("esar", [178, 39, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("epar", [178, 38, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("ssar", [178, 37, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("iac", [178, 36, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("ivsk", [178, 35, 0, 0, 0, 0], [255, 255, 255, 0, 0, 0], [5, 6, 0, 0, 0, 0], 3, 0),
    ("ipm", [178, 34, 0, 0, 0, 0], [255, 255, 255, 15, 0, 0], [5, 0, 0, 0, 0, 0], 3, 0),
    ("ipte", [178, 33, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [5, 6, 3, 58, 0, 0], 3, 2),
    ("cfc", [178, 26, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("sac", [178, 25, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("pc", [178, 24, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("sie", [178, 20, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stap", [178, 18, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stpx", [178, 17, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("spx", [178, 16, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("ptlb", [178, 13, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("ipk", [178, 11, 0, 0, 0, 0], [255, 255, 255, 255, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("spka", [178, 10, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stpt", [178, 9, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("spt", [178, 8, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stckc", [178, 7, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("sckc", [178, 6, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stck", [178, 5, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("sck", [178, 4, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("stidp", [178, 2, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("lra", [177, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("mc", [175, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 2, 0),
    ("mc", [175, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("sigp", [174, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("stosm", [173, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("stnsm", [172, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("clcle", [169, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("mvcle", [168, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 9, 42, 38, 0, 0], 3, 0),
    ("j", [167, 244, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("bru", [167, 244, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jno", [167, 228, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brno", [167, 228, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnh", [167, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnp", [167, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnh", [167, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnp", [167, 212, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jle", [167, 196, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brle", [167, 196, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnl", [167, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnm", [167, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnl", [167, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnm", [167, 180, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jhe", [167, 164, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brhe", [167, 164, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnlh", [167, 148, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnlh", [167, 148, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("je", [167, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jz", [167, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("bre", [167, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brz", [167, 132, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jne", [167, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnz", [167, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brne", [167, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnz", [167, 116, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jlh", [167, 100, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brlh", [167, 100, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnhe", [167, 84, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnhe", [167, 84, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jl", [167, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jm", [167, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brl", [167, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brm", [167, 68, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jnle", [167, 52, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brnle", [167, 52, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jh", [167, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jp", [167, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brh", [167, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("brp", [167, 36, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("jo", [167, 20, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("bro", [167, 20, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("cghi", [167, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 2, 0),
    ("chi", [167, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 3, 0),
    ("mghi", [167, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 2, 0),
    ("mhi", [167, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 3, 0),
    ("aghi", [167, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 2, 0),
    ("ahi", [167, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 3, 0),
    ("lghi", [167, 9, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 2, 0),
    ("lhi", [167, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 51, 0, 0, 0, 0], 3, 0),
    ("brctg", [167, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 2, 0),
    ("jctg", [167, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 2, 0),
    ("brct", [167, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 3, 0),
    ("jct", [167, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 3, 0),
    ("bras", [167, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 3, 0),
    ("jas", [167, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 78, 0, 0, 0, 0], 3, 0),
    ("brc", [167, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [55, 78, 0, 0, 0, 0], 3, 0),
    ("jnop", [167, 4, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [78, 0, 0, 0, 0, 0], 3, 0),
    ("tmhl", [167, 3, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("tmhh", [167, 2, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("tmll", [167, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 3, 0),
    ("tml", [167, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 3, 0),
    ("tmlh", [167, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 3, 0),
    ("tmh", [167, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 3, 0),
    ("llill", [165, 15, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("llilh", [165, 14, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("llihl", [165, 13, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("llihh", [165, 12, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("oill", [165, 11, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("oilh", [165, 10, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("oihl", [165, 9, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("oihh", [165, 8, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("nill", [165, 7, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("nilh", [165, 6, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("nihl", [165, 5, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("nihh", [165, 4, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("iill", [165, 3, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("iilh", [165, 2, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("iihl", [165, 1, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("iihh", [165, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 74, 0, 0, 0, 0], 2, 0),
    ("stam", [155, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [32, 33, 42, 38, 0, 0], 3, 0),
    ("lam", [154, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [32, 33, 42, 38, 0, 0], 3, 0),
    ("trace", [153, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("lm", [152, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("xi", [151, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("oi", [150, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("cli", [149, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("ni", [148, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("ts", [147, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("mvi", [146, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("tm", [145, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 67, 0, 0, 0], 3, 0),
    ("stm", [144, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("slda", [143, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 0, 0, 0], 3, 0),
    ("srda", [142, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 0, 0, 0], 3, 0),
    ("sldl", [141, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 0, 0, 0], 3, 0),
    ("srdl", [140, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [8, 42, 38, 0, 0, 0], 3, 0),
    ("sla", [139, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 42, 38, 0, 0, 0], 3, 0),
    ("sra", [138, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 42, 38, 0, 0, 0], 3, 0),
    ("sll", [137, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 42, 38, 0, 0, 0], 3, 0),
    ("srl", [136, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 42, 38, 0, 0, 0], 3, 0),
    ("bxle", [135, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("bxh", [134, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("brxle", [133, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 78, 0, 0, 0], 3, 0),
    ("jxle", [133, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 78, 0, 0, 0], 3, 0),
    ("brxh", [132, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 78, 0, 0, 0], 3, 0),
    ("jxh", [132, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 78, 0, 0, 0], 3, 0),
    ("diag", [131, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 42, 38, 0, 0], 3, 0),
    ("lpsw", [130, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("ssm", [128, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [42, 38, 0, 0, 0, 0], 3, 0),
    ("su", [127, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("au", [126, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("de", [125, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mde", [124, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("me", [124, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("se", [123, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ae", [122, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ce", [121, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("le", [120, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ms", [113, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("ste", [112, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sw", [111, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("aw", [110, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("dd", [109, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("md", [108, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sd", [107, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ad", [106, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("cd", [105, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("ld", [104, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("mxd", [103, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [21, 42, 40, 38, 0, 0], 3, 0),
    ("std", [96, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 42, 40, 38, 0, 0], 3, 0),
    ("sl", [95, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("al", [94, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("d", [93, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 42, 40, 38, 0, 0], 3, 0),
    ("m", [92, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 42, 40, 38, 0, 0], 3, 0),
    ("s", [91, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("a", [90, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("c", [89, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("l", [88, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("x", [87, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("o", [86, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("cl", [85, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("n", [84, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("lae", [81, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("st", [80, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("cvb", [79, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("cvd", [78, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("bas", [77, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("mh", [76, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("sh", [75, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("ah", [74, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("ch", [73, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("lh", [72, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("b", [71, 240, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bno", [71, 224, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnh", [71, 208, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnp", [71, 208, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("ble", [71, 192, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnl", [71, 176, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnm", [71, 176, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bhe", [71, 160, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnlh", [71, 144, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("be", [71, 128, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bz", [71, 128, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bne", [71, 112, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnz", [71, 112, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("blh", [71, 96, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnhe", [71, 80, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bl", [71, 64, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bm", [71, 64, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bnle", [71, 48, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bh", [71, 32, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bp", [71, 32, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bo", [71, 16, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 0),
    ("bc", [71, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [55, 42, 40, 38, 0, 0], 3, 0),
    ("nop", [71, 0, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [42, 40, 38, 0, 0, 0], 3, 1),
    ("bct", [70, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("bal", [69, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("ex", [68, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("ic", [67, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("stc", [66, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("la", [65, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("sth", [64, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 42, 40, 38, 0, 0], 3, 0),
    ("sur", [63, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("aur", [62, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("der", [61, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("mder", [60, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("mer", [60, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("ser", [59, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("aer", [58, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("cer", [57, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("ler", [56, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("sxr", [55, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [21, 22, 0, 0, 0, 0], 3, 0),
    ("axr", [54, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [21, 22, 0, 0, 0, 0], 3, 0),
    ("ledr", [53, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lrer", [53, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("her", [52, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lcer", [51, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lter", [50, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lner", [49, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lper", [48, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("swr", [47, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("awr", [46, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("ddr", [45, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("mdr", [44, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("sdr", [43, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("adr", [42, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("cdr", [41, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("ldr", [40, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("mxdr", [39, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [21, 16, 0, 0, 0, 0], 3, 0),
    ("mxr", [38, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [21, 22, 0, 0, 0, 0], 3, 0),
    ("ldxr", [37, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 22, 0, 0, 0, 0], 3, 0),
    ("lrdr", [37, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 22, 0, 0, 0, 0], 3, 0),
    ("hdr", [36, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lcdr", [35, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("ltdr", [34, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lndr", [33, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("lpdr", [32, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [15, 16, 0, 0, 0, 0], 3, 0),
    ("slr", [31, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("alr", [30, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("dr", [29, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 2, 0, 0, 0, 0], 3, 0),
    ("mr", [28, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [8, 2, 0, 0, 0, 0], 3, 0),
    ("sr", [27, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("ar", [26, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("cr", [25, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("lr", [24, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("xr", [23, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("or", [22, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("clr", [21, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("nr", [20, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("lcr", [19, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("ltr", [18, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("lnr", [17, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("lpr", [16, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("clcl", [15, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("mvcl", [14, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("basr", [13, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("bassm", [12, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("bsm", [11, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("svc", [10, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [67, 0, 0, 0, 0, 0], 3, 0),
    ("br", [7, 240, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnor", [7, 224, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnhr", [7, 208, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnpr", [7, 208, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bler", [7, 192, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnlr", [7, 176, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnmr", [7, 176, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bher", [7, 160, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnlhr", [7, 144, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("ber", [7, 128, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bzr", [7, 128, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bner", [7, 112, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnzr", [7, 112, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("blhr", [7, 96, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnher", [7, 80, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("blr", [7, 64, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bmr", [7, 64, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bnler", [7, 48, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bhr", [7, 32, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bpr", [7, 32, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bor", [7, 16, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 0),
    ("bcr", [7, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [55, 2, 0, 0, 0, 0], 3, 0),
    ("nopr", [7, 0, 0, 0, 0, 0], [255, 240, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0], 3, 1),
    ("bctr", [6, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("balr", [5, 0, 0, 0, 0, 0], [255, 0, 0, 0, 0, 0], [1, 2, 0, 0, 0, 0], 3, 0),
    ("spm", [4, 0, 0, 0, 0, 0], [255, 15, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0], 3, 0),
    ("trap2", [1, 255, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("sam64", [1, 14, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 2, 0),
    ("sam31", [1, 13, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("sam24", [1, 12, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("tam", [1, 11, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("pfpo", [1, 10, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 2, 0),
    ("sckpf", [1, 7, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("ptff", [1, 4, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 2, 0),
    ("upt", [1, 2, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
    ("pr", [1, 1, 0, 0, 0, 0], [255, 255, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], 3, 0),
];

// ---- lanai (libr/arch/p/lanai/{plugin.c,gnu/lanai-dis.c}) ----
// The plugin zero-pads to a 4-byte buffer and always returns
// size 4; the opcode table above is pre-sorted with the
// reference compare_opcodes ordering.
fn decode_lanai(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let mut buf = [0u8; 4];
    buf[..bytes.len().min(4)].copy_from_slice(&bytes[..bytes.len().min(4)]);
    let insn = u32::from_be_bytes(buf);
    const REGS: [&str; 32] = [
        "r0", "r1", "pc", "ps", "sp", "fp", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
        "r27", "r28", "r29", "r30", "r31",
    ];
    const OPS: [&str; 8] = ["add", "addc", "sub", "subb", "and", "or", "xor", "sh"];
    let rs1 = ((insn >> 18) & 0x1f) as usize;
    let c16 = insn & 0xffff;
    let sex = |v: u32, bits: u32| -> u32 { (((v << (32 - bits)) as i32) >> (32 - bits)) as u32 };
    for (name, match_, lose, args, _flags) in LANAI_OPS {
        if match_ & insn != *match_ || lose & insn != 0 {
            continue;
        }
        let mut text = name.to_string();
        for c in args.chars() {
            text.push(' ');
            match c {
                '1' => text.push_str(REGS[rs1]),
                '2' => text.push_str(REGS[((insn >> 11) & 0x1f) as usize]),
                '3' => text.push_str(REGS[((insn >> 3) & 0x1f) as usize]),
                'd' => text.push_str(REGS[((insn >> 23) & 0x1f) as usize]),
                '4' => text.push_str(OPS[(insn & 0x07) as usize]),
                '5' => {
                    text.push_str(OPS[((insn >> 8) & 0x07) as usize]);
                    if insn & 0x0002_0000 != 0 {
                        text.push_str(".f");
                    }
                }
                '6' => text.push_str(OPS[((insn >> 8) & 0x07) as usize]),
                'J' => text.push_str(&format!("0x{:x}", c16 << 16)),
                'j' => text.push_str(&format!("0x{c16:x}")),
                'L' => text.push_str(&format!("0x{:x}", (c16 << 16) | 0xffff)),
                'l' => text.push_str(&format!("0x{:x}", c16 | 0xffff_0000)),
                'k' => text.push_str("***ERROR***"),
                'o' => {
                    let imm = sex(c16, 16);
                    if rs1 == 0 {
                        text.push_str(&format!("0x{imm:08x}"));
                    } else {
                        text.push_str(&format!("0x{imm:x}"));
                    }
                }
                's' => text.push_str(&format!("0x{:x}", sex(c16, 16))),
                'i' => {
                    let imm = sex(insn & 0x3ff, 10);
                    if rs1 == 0 {
                        text.push_str(&format!("0x{imm:08x}"));
                    } else {
                        text.push_str(&format!("0x{imm:x}"));
                    }
                }
                'I' | 'Y' => {
                    let imm = c16 | ((insn & 0x7c_0000) >> 2);
                    text.push_str(&format!("0x{imm:08x}"));
                }
                'B' => text.push_str(&format!("0x{:08x}", insn & 0x1ff_fffc)),
                'b' => text.push_str(&format!("0x{:08x}", sex(insn & 0x1ff_fffc, 25))),
                'P' => text.push_str("%pc"),
                'p' => text.push_str("%ps"),
                'Q' => text.push_str("%apc"),
                'q' => text.push_str("%aps"),
                'S' => text.push_str("%isr"),
                'M' => text.push_str("%imr"),
                '!' => text.push_str("%r1"),
                '0' => text.push_str("%r0"),
                _ => text.push(c),
            }
        }
        return Ok(split_insn(base, bytes, 4, text));
    }
    // "%#8x" of the unmatched word.
    Ok(split_insn(base, bytes, 4, format!("{insn:#8x}")))
}

// ---- vax (libr/arch/p/vax/{vax.c,vax-dis.c}) ----
// The plugin copies at most 8 bytes into a zeroed buffer; reads
// starting at or past byte 8 fail and the instruction becomes a
// one-byte invalid, while a fetch crossing byte 8 sees zeros
// past it. Operand bytes past the input but inside the buffer
// are likewise zero.
struct VaxState {
    buf: [u8; 64],
    max_fetched: usize,
}
impl VaxState {
    fn fetch(&mut self, addr: usize) -> bool {
        if addr <= self.max_fetched {
            return true;
        }
        if self.max_fetched >= 8 {
            return false;
        }
        self.max_fetched = addr;
        true
    }
    fn next_byte(&mut self, p: &mut usize) -> Option<i32> {
        *p += 1;
        if !self.fetch(*p) {
            return None;
        }
        Some(self.buf[*p - 1] as i8 as i32)
    }
    fn next_word(&mut self, p: &mut usize) -> Option<i32> {
        *p += 2;
        if !self.fetch(*p) {
            return None;
        }
        let v = ((self.buf[*p - 1] as u32) << 8) + self.buf[*p - 2] as u32;
        Some(((v ^ 0x8000) as i32) - 0x8000)
    }
    fn next_long(&mut self, p: &mut usize) -> Option<i32> {
        *p += 4;
        if !self.fetch(*p) {
            return None;
        }
        let v = u32::from_le_bytes([
            self.buf[*p - 4],
            self.buf[*p - 3],
            self.buf[*p - 2],
            self.buf[*p - 1],
        ]);
        Some(v as i32)
    }
    // print_insn_mode: returns bytes eaten from p0, appends text.
    fn mode(
        &mut self,
        d: &[u8],
        size: usize,
        p0: usize,
        addr: u64,
        text: &mut String,
    ) -> Option<usize> {
        const REGS: [&str; 16] = [
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "ap", "fp",
            "sp", "pc",
        ];
        let mut p = p0;
        let mode = self.next_byte(&mut p)? as u8;
        let reg = (mode & 0x0f) as usize;
        match mode & 0xf0 {
            0x00 | 0x10 | 0x20 | 0x30 => {
                if matches!(d[1], b'd' | b'f' | b'g' | b'h') {
                    text.push_str(&format!("$0x{mode:x} [{}-float]", d[1] as char));
                } else {
                    text.push_str(&format!("$0x{mode:x}"));
                }
            }
            0x40 => {
                let mut q = p0 + 1;
                let nextmode = self.next_byte(&mut q)? as u8;
                if nextmode < 0x60 || nextmode == 0x8f {
                    text.push_str("[invalid base]");
                } else {
                    p += self.mode(d, size, p0 + 1, addr.wrapping_add(1), text)?;
                }
                text.push_str(&format!("[{}]", REGS[reg]));
            }
            0x50 => text.push_str(REGS[reg]),
            0x60 => text.push_str(&format!("({})", REGS[reg])),
            0x70 => text.push_str(&format!("-({})", REGS[reg])),
            0x80 => {
                if reg == 0x0f {
                    if !self.fetch(p + size) {
                        return None;
                    }
                    text.push_str("$0x");
                    if matches!(d[1], b'd' | b'f' | b'g' | b'h') {
                        let float_word = self.buf[p] as u32 | ((self.buf[p + 1] as u32) << 8);
                        if matches!(d[1], b'd' | b'f') && float_word & 0xff80 == 0x8000 {
                            text.push_str(&format!("[invalid {}-float]", d[1] as char));
                        } else {
                            for i in 0..size {
                                text.push_str(&format!("{:02x}", self.buf[p + size - i - 1]));
                            }
                            text.push_str(&format!(" [{}-float]", d[1] as char));
                        }
                    } else {
                        for i in 0..size {
                            text.push_str(&format!("{:02x}", self.buf[p + size - i - 1]));
                        }
                    }
                    p += size;
                } else {
                    text.push_str(&format!("({})+", REGS[reg]));
                }
            }
            0x90 => {
                if reg == 0x0f {
                    let v = self.next_long(&mut p)?;
                    text.push_str(&format!("*0x{:x}", v as u32));
                } else {
                    text.push_str(&format!("@({})+", REGS[reg]));
                }
            }
            0xa0 | 0xb0 => {
                if mode & 0xf0 == 0xb0 {
                    text.push('*');
                }
                if reg == 0x0f {
                    let v = self.next_byte(&mut p)?;
                    let target = addr.wrapping_add(2).wrapping_add(v as i64 as u64);
                    text.push_str(&format!("0x{target:08x}"));
                } else {
                    let v = self.next_byte(&mut p)?;
                    text.push_str(&format!("0x{:x}({})", v as u32, REGS[reg]));
                }
            }
            0xc0 | 0xd0 => {
                if mode & 0xf0 == 0xd0 {
                    text.push('*');
                }
                if reg == 0x0f {
                    let v = self.next_word(&mut p)?;
                    let target = addr.wrapping_add(3).wrapping_add(v as i64 as u64);
                    text.push_str(&format!("0x{target:08x}"));
                } else {
                    let v = self.next_word(&mut p)?;
                    text.push_str(&format!("0x{:x}({})", v as u32, REGS[reg]));
                }
            }
            _ => {
                // 0xe0 / 0xf0
                if mode & 0xf0 == 0xf0 {
                    text.push('*');
                }
                if reg == 0x0f {
                    let v = self.next_long(&mut p)?;
                    let target = addr.wrapping_add(5).wrapping_add(v as i64 as u64);
                    text.push_str(&format!("0x{target:08x}"));
                } else {
                    let v = self.next_long(&mut p)?;
                    text.push_str(&format!("0x{:x}({})", v as u32, REGS[reg]));
                }
            }
        }
        Some(p - p0)
    }
    fn arg(&mut self, d: &[u8], p0: usize, addr: u64, text: &mut String) -> Option<usize> {
        let arg_len = match d[1] {
            b'b' => 1,
            b'd' | b'g' | b'q' => 8,
            b'f' | b'l' => 4,
            b'h' | b'o' => 16,
            b'w' => 2,
            _ => return None,
        };
        if d[0] == b'b' {
            let mut p = p0;
            let target = if arg_len == 1 {
                let v = self.next_byte(&mut p)?;
                addr.wrapping_add(1).wrapping_add(v as i64 as u64)
            } else {
                let v = self.next_word(&mut p)?;
                addr.wrapping_add(2).wrapping_add(v as i64 as u64)
            };
            text.push_str(&format!("0x{target:08x}"));
            return Some(p - p0);
        }
        self.mode(d, arg_len, p0, addr, text)
    }
}

fn decode_vax(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    let mut st = VaxState {
        buf: [0u8; 64],
        max_fetched: 0,
    };
    let n = bytes.len().min(8);
    st.buf[..n].copy_from_slice(&bytes[..n]);
    // The plugin never sets buffer_length, so print_insn_vax
    // always takes the one-byte path and zeroes buffer[1]
    // before matching: two-byte opcodes never match and the
    // undefined .word prints a zero low byte. Operand fetches
    // still read the real second byte.
    st.fetch(1);
    let found = VAX_OPS
        .iter()
        .find(|(_, _, code)| (*code as u8) == st.buf[0] && *code >> 8 == 0);
    let Some((name, args, code)) = found else {
        let word = (st.buf[0] as u32) << 8;
        return Ok(split_insn(base, bytes, 2, format!(".word 0x{word:x}")));
    };
    let mut arg = if *code >> 8 != 0 { 2 } else { 1 };
    if !st.fetch(arg) {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let mut text = name.to_string();
    if !args.is_empty() {
        text.push(' ');
    }
    let argb = args.as_bytes();
    let mut i = 0;
    while i < argb.len() {
        let addr = base.wrapping_add(arg as u64);
        match st.arg(&argb[i..], arg, addr, &mut text) {
            Some(eaten) => arg += eaten,
            None => return Ok(invalid_insn(base, bytes, 1)),
        }
        i += 2;
        if i < argb.len() {
            text.push_str(", ");
        }
    }
    Ok(split_insn(base, bytes, arg, text))
}

// ---- s390.gnu (libr/arch/p/s390_gnu/{plugin.c,s390-dis.c}) ----
// The plugin refuses inputs under 6 bytes (one-byte invalid in
// the rasm2 loop) and reports unknown encodings as a two-byte
// invalid; known sizes come from the first byte's length bits.
// Default cpu is zarch (modes bit 1).
fn s390gnu_extract(insn: &[u8; 6], operand: (u8, u8, u32)) -> i64 {
    let (bits, shift, flags) = operand;
    let mut idx = (shift / 8) as usize;
    let mut left = (shift & 7) as i32 + bits as i32;
    let mut val: u64 = 0;
    loop {
        val = (val << 8) | insn[idx] as u64;
        idx += 1;
        left -= 8;
        if left <= 0 {
            break;
        }
    }
    val >>= (-left) as u32;
    val &= (1u64 << bits) - 1;
    if bits == 20 && shift == 20 {
        val = ((val & 0xff) << 12) | ((val & 0xfff00) >> 8);
    }
    if flags & (0x100 | 0x80) != 0 {
        // SIGNED | PCREL
        let m = 1i64 << (bits - 1);
        if val as i64 >= m {
            val as i64 - 2 * m
        } else {
            val as i64
        }
    } else if flags & 0x200 != 0 {
        // LENGTH
        (val + 1) as i64
    } else if flags & 0x800 != 0 {
        // VR: extra bit from the RXB field
        let vr = if shift == 32 { 3 } else { shift as u32 / 4 - 2 };
        (val | (((insn[4] & (1 << (3 - vr))) as u64) << (vr + 1))) as i64
    } else {
        val as i64
    }
}

fn decode_s390_gnu(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 6 {
        return Ok(invalid_insn(base, bytes, 1));
    }
    let mut buf = [0u8; 6];
    buf.copy_from_slice(&bytes[..6]);
    let opsize = (((buf[0] >> 6) + 3) & !1) as usize;
    // opc_index points at the first table entry with this major
    // opcode; the scan stops at the first different one.
    let mut best: Option<usize> = None;
    if let Some(start) = S390GNU_OPS.iter().position(|op| op.1[0] == buf[0]) {
        for (i, op) in S390GNU_OPS.iter().enumerate().skip(start) {
            if op.1[0] != buf[0] {
                break;
            }
            if op.4 & 2 == 0 {
                continue;
            }
            let matches = (1..6).all(|k| buf[k] & op.2[k] == op.1[k]);
            if !matches {
                continue;
            }
            let more_specific = match best {
                None => true,
                Some(b) => {
                    op.2.iter().map(|&x| x as u32).sum::<u32>()
                        > S390GNU_OPS[b].2.iter().map(|&x| x as u32).sum::<u32>()
                }
            };
            if more_specific {
                best = Some(i);
            }
        }
    }
    let Some(best) = best else {
        return Ok(invalid_insn(base, bytes, 2));
    };
    let (name, _opcode, _mask, operands, _modes, flags) = S390GNU_OPS[best];
    let mut text = name.to_string();
    let mut separator = ' ';
    let mut idx = 0usize;
    while idx < 6 && operands[idx] != 0 {
        let operand = S390GNU_OPERANDS[operands[idx] as usize];
        let val = s390gnu_extract(&buf, operand);
        let oflags = operand.2;
        let next = if idx + 1 < 6 { operands[idx + 1] } else { 0 };
        let next2 = if idx + 2 < 6 { operands[idx + 2] } else { 0 };
        if oflags & 0x40 != 0 && val == 0 {
            idx += 1;
            continue;
        }
        if oflags & 0x20 != 0 && val == 0 && separator == '(' {
            separator = ',';
            idx += 1;
            continue;
        }
        if flags & 0x3 != 0 && val == 0 && next == 0 {
            break;
        }
        if flags & 0x2 != 0 && val == 0 && next != 0 && next2 == 0 {
            let next_val = s390gnu_extract(&buf, S390GNU_OPERANDS[next as usize]);
            if next_val == 0 {
                break;
            }
        }
        if oflags & 0x1 != 0 {
            text.push_str(&format!("{separator}%r{val}"));
        } else if oflags & 0x2 != 0 {
            text.push_str(&format!("{separator}%f{val}"));
        } else if oflags & 0x800 != 0 {
            text.push_str(&format!("{separator}%v{val}"));
        } else if oflags & 0x4 != 0 {
            text.push_str(&format!("{separator}%a{val}"));
        } else if oflags & 0x8 != 0 {
            text.push_str(&format!("{separator}%c{val}"));
        } else if oflags & 0x80 != 0 {
            let target = base.wrapping_add((2 * val) as u64);
            text.push_str(&format!("{separator}0x{target:08x}"));
        } else if oflags & 0x100 != 0 {
            text.push_str(&format!("{separator}{val}"));
        } else {
            let mut v = val;
            if oflags & 0x2000 != 0 {
                v &= !1;
            }
            if oflags & 0x4000 != 0 {
                v &= !2;
            }
            if oflags & 0x8000 != 0 {
                v &= !8;
            }
            if flags & 0x1 != 0 && v == 0 && next == 0 {
                break;
            }
            text.push_str(&format!("{separator}{v}"));
        }
        if oflags & 0x10 != 0 {
            separator = '(';
        } else if oflags & 0x20 != 0 {
            text.push(')');
            separator = ',';
        } else {
            separator = ',';
        }
        idx += 1;
    }
    Ok(split_insn(base, bytes, opsize, text))
}

// ---- alpha (alpha-opc.c table) ----
const ALPHA_OPS: &[(&str, u32, u32, u32, [u8; 4])] = &[
    ("halt", 0x00000000, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("draina", 0x00000002, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("bpt", 0x00000080, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("bugchk", 0x00000081, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("callsys", 0x00000083, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("chmk", 0x00000083, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("imb", 0x00000086, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("rduniq", 0x0000009e, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("wruniq", 0x0000009f, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("gentrap", 0x000000aa, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("call_pal", 0x00000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("pal", 0x00000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("lda", 0x20000000, 0xfc000000, 0x1, [1, 19, 8, 0]),
    ("lda", 0x20000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldah", 0x24000000, 0xfc000000, 0x1, [1, 19, 8, 0]),
    ("ldah", 0x24000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldbu", 0x28000000, 0xfc000000, 0x100, [1, 19, 10, 0]),
    ("unop", 0x2c1e0000, 0xfc000000, 0x1, [7, 0, 0, 0]),
    ("ldq_u", 0x2c000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldwu", 0x30000000, 0xfc000000, 0x100, [1, 19, 10, 0]),
    ("stw", 0x34000000, 0xfc000000, 0x100, [1, 19, 10, 0]),
    ("stb", 0x38000000, 0xfc000000, 0x100, [1, 19, 10, 0]),
    ("stq_u", 0x3c000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("sextl", 0x40000000, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("sextl", 0x40001000, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("addl", 0x40000000, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("addl", 0x40001000, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s4addl", 0x40000040, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s4addl", 0x40001040, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("negl", 0x40000120, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("negl", 0x40001120, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("subl", 0x40000120, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("subl", 0x40001120, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s4subl", 0x40000160, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s4subl", 0x40001160, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmpbge", 0x400001e0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmpbge", 0x400011e0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s8addl", 0x40000240, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s8addl", 0x40001240, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s8subl", 0x40000360, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s8subl", 0x40001360, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmpult", 0x400003a0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmpult", 0x400013a0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("addq", 0x40000400, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("addq", 0x40001400, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s4addq", 0x40000440, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s4addq", 0x40001440, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("negq", 0x40000520, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("negq", 0x40001520, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("subq", 0x40000520, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("subq", 0x40001520, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s4subq", 0x40000560, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s4subq", 0x40001560, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmpeq", 0x400005a0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmpeq", 0x400015a0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s8addq", 0x40000640, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s8addq", 0x40001640, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("s8subq", 0x40000760, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("s8subq", 0x40001760, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmpule", 0x400007a0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmpule", 0x400017a0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("addl/v", 0x40000800, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("addl/v", 0x40001800, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("negl/v", 0x40000920, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("negl/v", 0x40001920, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("subl/v", 0x40000920, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("subl/v", 0x40001920, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmplt", 0x400009a0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmplt", 0x400019a0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("addq/v", 0x40000c00, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("addq/v", 0x40001c00, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("negq/v", 0x40000d20, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("negq/v", 0x40001d20, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("subq/v", 0x40000d20, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("subq/v", 0x40001d20, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmple", 0x40000da0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmple", 0x40001da0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("and", 0x44000000, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("and", 0x44001000, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("andnot", 0x44000100, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("andnot", 0x44001100, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("bic", 0x44000100, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("bic", 0x44001100, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovlbs", 0x44000280, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovlbs", 0x44001280, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovlbc", 0x440002c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovlbc", 0x440012c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("nop", 0x44000400, 0xfc001fe0, 0x1, [7, 8, 9, 0]),
    ("clr", 0x44000400, 0xfc001fe0, 0x1, [7, 8, 3, 0]),
    ("mov", 0x44000400, 0xfc001fe0, 0x1, [7, 2, 3, 0]),
    ("mov", 0x44000400, 0xfc001fe0, 0x1, [1, 12, 3, 0]),
    ("mov", 0x44001400, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("or", 0x44000400, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("or", 0x44001400, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("bis", 0x44000400, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("bis", 0x44001400, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmoveq", 0x44000480, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmoveq", 0x44001480, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovne", 0x440004c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovne", 0x440014c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("not", 0x44000500, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("not", 0x44001500, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("ornot", 0x44000500, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("ornot", 0x44001500, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("xor", 0x44000800, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("xor", 0x44001800, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovlt", 0x44000880, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovlt", 0x44001880, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovge", 0x440008c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovge", 0x440018c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("eqv", 0x44000900, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("eqv", 0x44001900, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("xornot", 0x44000900, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("xornot", 0x44001900, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("amask", 0x44000c20, 0xfc001fe0, 0x1, [7, 2, 14, 0]),
    ("amask", 0x44001c20, 0xfc001fe0, 0x1, [7, 18, 3, 0]),
    ("cmovle", 0x44000c80, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovle", 0x44001c80, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("cmovgt", 0x44000cc0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("cmovgt", 0x44001cc0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("implver", 0x47e03d80, 0xffffffe0, 0x1, [3, 0, 0, 0]),
    ("mskbl", 0x48000040, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskbl", 0x48001040, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extbl", 0x480000c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extbl", 0x480010c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("insbl", 0x48000160, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("insbl", 0x48001160, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mskwl", 0x48000240, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskwl", 0x48001240, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extwl", 0x480002c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extwl", 0x480012c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("inswl", 0x48000360, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("inswl", 0x48001360, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mskll", 0x48000440, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskll", 0x48001440, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extll", 0x480004c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extll", 0x480014c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("insll", 0x48000560, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("insll", 0x48001560, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("zap", 0x48000600, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("zap", 0x48001600, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("zapnot", 0x48000620, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("zapnot", 0x48001620, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mskql", 0x48000640, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskql", 0x48001640, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("srl", 0x48000680, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("srl", 0x48001680, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extql", 0x480006c0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extql", 0x480016c0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("sll", 0x48000720, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("sll", 0x48001720, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("insql", 0x48000760, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("insql", 0x48001760, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("sra", 0x48000780, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("sra", 0x48001780, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mskwh", 0x48000a40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskwh", 0x48001a40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("inswh", 0x48000ae0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("inswh", 0x48001ae0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extwh", 0x48000b40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extwh", 0x48001b40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("msklh", 0x48000c40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("msklh", 0x48001c40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("inslh", 0x48000ce0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("inslh", 0x48001ce0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extlh", 0x48000d40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extlh", 0x48001d40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mskqh", 0x48000e40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mskqh", 0x48001e40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("insqh", 0x48000ee0, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("insqh", 0x48001ee0, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("extqh", 0x48000f40, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("extqh", 0x48001f40, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mull", 0x4c000000, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mull", 0x4c001000, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mulq", 0x4c000400, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mulq", 0x4c001400, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("umulh", 0x4c000600, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("umulh", 0x4c001600, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mull/v", 0x4c000800, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mull/v", 0x4c001800, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("mulq/v", 0x4c000c00, 0xfc001fe0, 0x1, [1, 2, 14, 0]),
    ("mulq/v", 0x4c001c00, 0xfc001fe0, 0x1, [1, 18, 14, 0]),
    ("itofs", 0x50000080, 0xfc00ffe0, 0x200, [1, 8, 6, 0]),
    ("sqrtf/c", 0x50000140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/c", 0x50000160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("itoff", 0x50000280, 0xfc00ffe0, 0x200, [1, 8, 6, 0]),
    ("itoft", 0x50000480, 0xfc00ffe0, 0x200, [1, 8, 6, 0]),
    ("sqrtg/c", 0x50000540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/c", 0x50000560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/m", 0x50000960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/m", 0x50000d60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf", 0x50001140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts", 0x50001160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg", 0x50001540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt", 0x50001560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/d", 0x50001960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/d", 0x50001d60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/uc", 0x50002140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/uc", 0x50002160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/uc", 0x50002540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/uc", 0x50002560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/um", 0x50002960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/um", 0x50002d60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/u", 0x50003140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/u", 0x50003160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/u", 0x50003540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/u", 0x50003560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/ud", 0x50003960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/ud", 0x50003d60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/sc", 0x50008140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/sc", 0x50008540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/s", 0x50009140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/s", 0x50009540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/suc", 0x5000a140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/suc", 0x5000a160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/suc", 0x5000a540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/suc", 0x5000a560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/sum", 0x5000a960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/sum", 0x5000ad60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtf/su", 0x5000b140, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/su", 0x5000b160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtg/su", 0x5000b540, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/su", 0x5000b560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/sud", 0x5000b960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/sud", 0x5000bd60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/suic", 0x5000e160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/suic", 0x5000e560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/suim", 0x5000e960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/suim", 0x5000ed60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/sui", 0x5000f160, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/sui", 0x5000f560, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrts/suid", 0x5000f960, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("sqrtt/suid", 0x5000fd60, 0xfc00ffe0, 0x200, [7, 5, 16, 0]),
    ("addf/c", 0x54000000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/c", 0x54000020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/c", 0x54000040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/c", 0x54000060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/c", 0x540003c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/c", 0x54000400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/c", 0x54000420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/c", 0x54000440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/c", 0x54000460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/c", 0x54000580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/c", 0x540005a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/c", 0x540005e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqf/c", 0x54000780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqg/c", 0x540007c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf", 0x54001000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negf", 0x54001020, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subf", 0x54001020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf", 0x54001040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf", 0x54001060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg", 0x540013c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg", 0x54001400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negg", 0x54001420, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subg", 0x54001420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg", 0x54001440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg", 0x54001460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpgeq", 0x540014a0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpglt", 0x540014c0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpgle", 0x540014e0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf", 0x54001580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd", 0x540015a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq", 0x540015e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqf", 0x54001780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqg", 0x540017c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/uc", 0x54002000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/uc", 0x54002020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/uc", 0x54002040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/uc", 0x54002060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/uc", 0x540023c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/uc", 0x54002400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/uc", 0x54002420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/uc", 0x54002440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/uc", 0x54002460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/uc", 0x54002580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/uc", 0x540025a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/vc", 0x540025e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/u", 0x54003000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/u", 0x54003020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/u", 0x54003040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/u", 0x54003060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/u", 0x540033c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/u", 0x54003400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/u", 0x54003420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/u", 0x54003440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/u", 0x54003460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/u", 0x54003580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/u", 0x540035a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/v", 0x540035e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/sc", 0x54008000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/sc", 0x54008020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/sc", 0x54008040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/sc", 0x54008060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/sc", 0x540083c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/sc", 0x54008400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/sc", 0x54008420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/sc", 0x54008440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/sc", 0x54008460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/sc", 0x54008580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/sc", 0x540085a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/sc", 0x540085e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/s", 0x54009000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negf/s", 0x54009020, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subf/s", 0x54009020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/s", 0x54009040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/s", 0x54009060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/s", 0x540093c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/s", 0x54009400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negg/s", 0x54009420, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subg/s", 0x54009420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/s", 0x54009440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/s", 0x54009460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpgeq/s", 0x540094a0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpglt/s", 0x540094c0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpgle/s", 0x540094e0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/s", 0x54009580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/s", 0x540095a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/s", 0x540095e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/suc", 0x5400a000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/suc", 0x5400a020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/suc", 0x5400a040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/suc", 0x5400a060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/suc", 0x5400a3c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/suc", 0x5400a400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/suc", 0x5400a420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/suc", 0x5400a440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/suc", 0x5400a460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/suc", 0x5400a580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/suc", 0x5400a5a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/svc", 0x5400a5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addf/su", 0x5400b000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subf/su", 0x5400b020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulf/su", 0x5400b040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divf/su", 0x5400b060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtdg/su", 0x5400b3c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("addg/su", 0x5400b400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subg/su", 0x5400b420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mulg/su", 0x5400b440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divg/su", 0x5400b460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtgf/su", 0x5400b580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgd/su", 0x5400b5a0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtgq/sv", 0x5400b5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/c", 0x58000000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/c", 0x58000020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/c", 0x58000040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/c", 0x58000060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/c", 0x58000400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/c", 0x58000420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/c", 0x58000440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/c", 0x58000460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/c", 0x58000580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/c", 0x580005e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/c", 0x58000780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/c", 0x580007c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/m", 0x58000800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/m", 0x58000820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/m", 0x58000840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/m", 0x58000860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/m", 0x58000c00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/m", 0x58000c20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/m", 0x58000c40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/m", 0x58000c60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/m", 0x58000d80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/m", 0x58000de0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/m", 0x58000f80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/m", 0x58000fc0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds", 0x58001000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negs", 0x58001020, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subs", 0x58001020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls", 0x58001040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs", 0x58001060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt", 0x58001400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negt", 0x58001420, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subt", 0x58001420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult", 0x58001440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt", 0x58001460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptun", 0x58001480, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpteq", 0x580014a0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptlt", 0x580014c0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptle", 0x580014e0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts", 0x58001580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq", 0x580015e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs", 0x58001780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt", 0x580017c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/d", 0x58001800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/d", 0x58001820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/d", 0x58001840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/d", 0x58001860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/d", 0x58001c00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/d", 0x58001c20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/d", 0x58001c40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/d", 0x58001c60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/d", 0x58001d80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/d", 0x58001de0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/d", 0x58001f80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/d", 0x58001fc0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/uc", 0x58002000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/uc", 0x58002020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/uc", 0x58002040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/uc", 0x58002060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/uc", 0x58002400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/uc", 0x58002420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/uc", 0x58002440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/uc", 0x58002460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/uc", 0x58002580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/vc", 0x580025e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/um", 0x58002800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/um", 0x58002820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/um", 0x58002840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/um", 0x58002860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/um", 0x58002c00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/um", 0x58002c20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/um", 0x58002c40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/um", 0x58002c60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/um", 0x58002d80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/vm", 0x58002de0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/u", 0x58003000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/u", 0x58003020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/u", 0x58003040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/u", 0x58003060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/u", 0x58003400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/u", 0x58003420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/u", 0x58003440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/u", 0x58003460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/u", 0x58003580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/v", 0x580035e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/ud", 0x58003800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/ud", 0x58003820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/ud", 0x58003840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/ud", 0x58003860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/ud", 0x58003c00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/ud", 0x58003c20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/ud", 0x58003c40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/ud", 0x58003c60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/ud", 0x58003d80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/vd", 0x58003de0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtst", 0x58005580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/suc", 0x5800a000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/suc", 0x5800a020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/suc", 0x5800a040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/suc", 0x5800a060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/suc", 0x5800a400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/suc", 0x5800a420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/suc", 0x5800a440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/suc", 0x5800a460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/suc", 0x5800a580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svc", 0x5800a5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/sum", 0x5800a800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/sum", 0x5800a820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/sum", 0x5800a840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/sum", 0x5800a860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/sum", 0x5800ac00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/sum", 0x5800ac20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/sum", 0x5800ac40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/sum", 0x5800ac60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/sum", 0x5800ad80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svm", 0x5800ade0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/su", 0x5800b000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negs/su", 0x5800b020, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subs/su", 0x5800b020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/su", 0x5800b040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/su", 0x5800b060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/su", 0x5800b400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negt/su", 0x5800b420, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subt/su", 0x5800b420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/su", 0x5800b440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/su", 0x5800b460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptun/su", 0x5800b480, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmpteq/su", 0x5800b4a0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptlt/su", 0x5800b4c0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cmptle/su", 0x5800b4e0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/su", 0x5800b580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/sv", 0x5800b5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/sud", 0x5800b800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/sud", 0x5800b820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/sud", 0x5800b840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/sud", 0x5800b860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/sud", 0x5800bc00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/sud", 0x5800bc20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/sud", 0x5800bc40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/sud", 0x5800bc60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/sud", 0x5800bd80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svd", 0x5800bde0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtst/s", 0x5800d580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/suic", 0x5800e000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/suic", 0x5800e020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/suic", 0x5800e040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/suic", 0x5800e060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/suic", 0x5800e400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/suic", 0x5800e420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/suic", 0x5800e440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/suic", 0x5800e460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/suic", 0x5800e580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svic", 0x5800e5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/suic", 0x5800e780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/suic", 0x5800e7c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/suim", 0x5800e800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/suim", 0x5800e820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/suim", 0x5800e840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/suim", 0x5800e860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/suim", 0x5800ec00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/suim", 0x5800ec20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/suim", 0x5800ec40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/suim", 0x5800ec60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/suim", 0x5800ed80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svim", 0x5800ede0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/suim", 0x5800ef80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/suim", 0x5800efc0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/sui", 0x5800f000, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negs/sui", 0x5800f020, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subs/sui", 0x5800f020, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/sui", 0x5800f040, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/sui", 0x5800f060, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/sui", 0x5800f400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("negt/sui", 0x5800f420, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("subt/sui", 0x5800f420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/sui", 0x5800f440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/sui", 0x5800f460, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/sui", 0x5800f580, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svi", 0x5800f5e0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/sui", 0x5800f780, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/sui", 0x5800f7c0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("adds/suid", 0x5800f800, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subs/suid", 0x5800f820, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("muls/suid", 0x5800f840, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divs/suid", 0x5800f860, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("addt/suid", 0x5800fc00, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("subt/suid", 0x5800fc20, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mult/suid", 0x5800fc40, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("divt/suid", 0x5800fc60, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtts/suid", 0x5800fd80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvttq/svid", 0x5800fde0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqs/suid", 0x5800ff80, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtqt/suid", 0x5800ffc0, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtlq", 0x5c000200, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("fnop", 0x5c000400, 0xfc00ffe0, 0x1, [7, 8, 9, 0]),
    ("fclr", 0x5c000400, 0xfc00ffe0, 0x1, [7, 8, 6, 0]),
    ("fabs", 0x5c000400, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("fmov", 0x5c000400, 0xfc00ffe0, 0x1, [4, 12, 6, 0]),
    ("cpys", 0x5c000400, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fneg", 0x5c000420, 0xfc00ffe0, 0x1, [4, 12, 6, 0]),
    ("cpysn", 0x5c000420, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cpyse", 0x5c000440, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("mt_fpcr", 0x5c000480, 0xfc00ffe0, 0x1, [4, 12, 13, 0]),
    ("mf_fpcr", 0x5c0004a0, 0xfc00ffe0, 0x1, [4, 12, 13, 0]),
    ("fcmoveq", 0x5c000540, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fcmovne", 0x5c000560, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fcmovlt", 0x5c000580, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fcmovge", 0x5c0005a0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fcmovle", 0x5c0005c0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("fcmovgt", 0x5c0005e0, 0xfc00ffe0, 0x1, [4, 5, 16, 0]),
    ("cvtql", 0x5c000600, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtql/v", 0x5c002600, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("cvtql/sv", 0x5c00a600, 0xfc00ffe0, 0x1, [7, 5, 16, 0]),
    ("trapb", 0x60000000, 0xfc00ffff, 0x1, [0, 0, 0, 0]),
    ("draint", 0x60000000, 0xfc00ffff, 0x1, [0, 0, 0, 0]),
    ("excb", 0x60000400, 0xfc00ffff, 0x1, [0, 0, 0, 0]),
    ("mb", 0x60004000, 0xfc00ffff, 0x1, [0, 0, 0, 0]),
    ("wmb", 0x60004400, 0xfc00ffff, 0x1, [0, 0, 0, 0]),
    ("fetch", 0x60008000, 0xfc00ffff, 0x1, [7, 10, 0, 0]),
    ("fetch_m", 0x6000a000, 0xfc00ffff, 0x1, [7, 10, 0, 0]),
    ("rpcc", 0x6000c000, 0xfc00ffff, 0x1, [1, 8, 0, 0]),
    ("rpcc", 0x6000c000, 0xfc00ffff, 0x1, [1, 2, 0, 0]),
    ("rc", 0x6000e000, 0xfc00ffff, 0x1, [1, 0, 0, 0]),
    ("ecb", 0x6000e800, 0xfc00ffff, 0x1, [7, 10, 0, 0]),
    ("rs", 0x6000f000, 0xfc00ffff, 0x1, [1, 0, 0, 0]),
    ("wh64", 0x6000f800, 0xfc00ffff, 0x1, [7, 10, 0, 0]),
    ("wh64en", 0x6000fc00, 0xfc00ffff, 0x1, [7, 10, 0, 0]),
    ("hw_mfpr", 0x64000000, 0xfc001fe0, 0x2, [1, 12, 26, 0]),
    ("hw_mfpr", 0x64000000, 0xfc000000, 0x4, [1, 12, 28, 0]),
    ("hw_mfpr", 0x64000000, 0xfc000000, 0x8, [1, 8, 29, 0]),
    ("hw_mfpr/i", 0x64000020, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/a", 0x64000040, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/ai", 0x64000060, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/p", 0x64000080, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/pi", 0x640000a0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/pa", 0x640000c0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mfpr/pai", 0x640000e0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("pal19", 0x64000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("jmp", 0x68000000, 0xfc00ffff, 0x1, [7, 11, 0, 0]),
    ("jmp", 0x68000000, 0xfc00c000, 0x1, [1, 11, 22, 0]),
    ("jsr", 0x68004000, 0xfc00c000, 0x1, [1, 11, 22, 0]),
    ("ret", 0x6bfa8001, 0xffffffff, 0x1, [0, 0, 0, 0]),
    ("ret", 0x68008000, 0xfc00c000, 0x1, [1, 11, 23, 0]),
    ("jcr", 0x6800c000, 0xfc00c000, 0x1, [1, 11, 23, 0]),
    ("jsr_coroutine", 0x6800c000, 0xfc00c000, 0x1, [1, 11, 23, 0]),
    ("hw_ldl", 0x6c000000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl", 0x6c000000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl", 0x6c008000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/a", 0x6c004000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/a", 0x6c004000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/a", 0x6c00c000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/al", 0x6c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/ar", 0x6c006000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/av", 0x6c004800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/avl", 0x6c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/aw", 0x6c006000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/awl", 0x6c006400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/awv", 0x6c006800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/awvl", 0x6c006c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/l", 0x6c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/p", 0x6c008000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/p", 0x6c008000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/p", 0x6c000000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/pa", 0x6c00c000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/pa", 0x6c00c000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pal", 0x6c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/par", 0x6c00e000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/pav", 0x6c00c800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pavl", 0x6c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/paw", 0x6c00e000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pawl", 0x6c00e400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pawv", 0x6c00e800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pawvl", 0x6c00ec00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pl", 0x6c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pr", 0x6c00a000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/pv", 0x6c008800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pvl", 0x6c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pw", 0x6c00a000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pwl", 0x6c00a400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pwv", 0x6c00a800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/pwvl", 0x6c00ac00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/r", 0x6c002000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldl/v", 0x6c000800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/v", 0x6c004000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/vl", 0x6c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/w", 0x6c002000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/w", 0x6c00a000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/wa", 0x6c00e000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl/wl", 0x6c002400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/wv", 0x6c002800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl/wvl", 0x6c002c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l", 0x6c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/a", 0x6c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/av", 0x6c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/aw", 0x6c006400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/awv", 0x6c006c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/p", 0x6c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/p", 0x6c002000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldl_l/pa", 0x6c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/pav", 0x6c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/paw", 0x6c00e400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/pawv", 0x6c00ec00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/pv", 0x6c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/pw", 0x6c00a400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/pwv", 0x6c00ac00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/v", 0x6c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/w", 0x6c002400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldl_l/wv", 0x6c002c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq", 0x6c001000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq", 0x6c001000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq", 0x6c009000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/a", 0x6c005000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/a", 0x6c005000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/a", 0x6c00d000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/al", 0x6c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/ar", 0x6c007000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/av", 0x6c005800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/avl", 0x6c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/aw", 0x6c007000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/awl", 0x6c007400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/awv", 0x6c007800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/awvl", 0x6c007c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/l", 0x6c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/p", 0x6c009000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/p", 0x6c009000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/p", 0x6c001000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/pa", 0x6c00d000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/pa", 0x6c00d000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pal", 0x6c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/par", 0x6c00f000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/pav", 0x6c00d800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pavl", 0x6c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/paw", 0x6c00f000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pawl", 0x6c00f400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pawv", 0x6c00f800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pawvl", 0x6c00fc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pl", 0x6c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pr", 0x6c00b000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/pv", 0x6c009800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pvl", 0x6c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pw", 0x6c00b000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pwl", 0x6c00b400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pwv", 0x6c00b800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/pwvl", 0x6c00bc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/r", 0x6c003000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ldq/v", 0x6c001800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/v", 0x6c005000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/vl", 0x6c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/w", 0x6c003000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/w", 0x6c00b000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/wa", 0x6c00f000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq/wl", 0x6c003400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/wv", 0x6c003800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq/wvl", 0x6c003c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l", 0x6c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/a", 0x6c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/av", 0x6c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/aw", 0x6c007400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/awv", 0x6c007c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/p", 0x6c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/p", 0x6c003000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_ldq_l/pa", 0x6c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/pav", 0x6c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/paw", 0x6c00f400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/pawv", 0x6c00fc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/pv", 0x6c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/pw", 0x6c00b400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/pwv", 0x6c00bc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/v", 0x6c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/w", 0x6c003400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ldq_l/wv", 0x6c003c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld", 0x6c000000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld", 0x6c000000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/a", 0x6c004000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/a", 0x6c004000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/al", 0x6c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/aq", 0x6c005000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/aq", 0x6c005000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/aql", 0x6c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/aqv", 0x6c005800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/aqvl", 0x6c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/ar", 0x6c006000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/arq", 0x6c007000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/av", 0x6c004800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/avl", 0x6c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/aw", 0x6c006000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awl", 0x6c006400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awq", 0x6c007000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awql", 0x6c007400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awqv", 0x6c007800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awqvl", 0x6c007c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awv", 0x6c006800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/awvl", 0x6c006c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/l", 0x6c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/p", 0x6c008000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/p", 0x6c008000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pa", 0x6c00c000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/pa", 0x6c00c000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pal", 0x6c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/paq", 0x6c00d000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/paq", 0x6c00d000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/paql", 0x6c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/paqv", 0x6c00d800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/paqvl", 0x6c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/par", 0x6c00e000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/parq", 0x6c00f000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/pav", 0x6c00c800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pavl", 0x6c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/paw", 0x6c00e000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawl", 0x6c00e400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawq", 0x6c00f000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawql", 0x6c00f400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawqv", 0x6c00f800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawqvl", 0x6c00fc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawv", 0x6c00e800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pawvl", 0x6c00ec00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pl", 0x6c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pq", 0x6c009000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/pq", 0x6c009000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pql", 0x6c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pqv", 0x6c009800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pqvl", 0x6c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pr", 0x6c00a000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/prq", 0x6c00b000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/pv", 0x6c008800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pvl", 0x6c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pw", 0x6c00a000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwl", 0x6c00a400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwq", 0x6c00b000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwql", 0x6c00b400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwqv", 0x6c00b800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwqvl", 0x6c00bc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwv", 0x6c00a800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/pwvl", 0x6c00ac00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/q", 0x6c001000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/q", 0x6c001000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/ql", 0x6c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/qv", 0x6c001800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/qvl", 0x6c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/r", 0x6c002000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/rq", 0x6c003000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_ld/v", 0x6c000800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/vl", 0x6c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/w", 0x6c002000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wl", 0x6c002400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wq", 0x6c003000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wql", 0x6c003400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wqv", 0x6c003800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wqvl", 0x6c003c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wv", 0x6c002800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_ld/wvl", 0x6c002c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("pal1b", 0x6c000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("sextb", 0x70000000, 0xfc001fe0, 0x100, [7, 2, 14, 0]),
    ("sextw", 0x70000020, 0xfc001fe0, 0x100, [7, 2, 14, 0]),
    ("ctpop", 0x70000600, 0xfc001fe0, 0x200, [7, 2, 14, 0]),
    ("perr", 0x70000620, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("ctlz", 0x70000640, 0xfc001fe0, 0x200, [7, 2, 14, 0]),
    ("cttz", 0x70000660, 0xfc001fe0, 0x200, [7, 2, 14, 0]),
    ("unpkbw", 0x70000680, 0xfc001fe0, 0x400, [7, 2, 14, 0]),
    ("unpkbl", 0x700006a0, 0xfc001fe0, 0x400, [7, 2, 14, 0]),
    ("pkwb", 0x700006c0, 0xfc001fe0, 0x400, [7, 2, 14, 0]),
    ("pklb", 0x700006e0, 0xfc001fe0, 0x400, [7, 2, 14, 0]),
    ("minsb8", 0x70000700, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("minsb8", 0x70001700, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("minsw4", 0x70000720, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("minsw4", 0x70001720, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("minub8", 0x70000740, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("minub8", 0x70001740, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("minuw4", 0x70000760, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("minuw4", 0x70001760, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("maxub8", 0x70000780, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("maxub8", 0x70001780, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("maxuw4", 0x700007a0, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("maxuw4", 0x700017a0, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("maxsb8", 0x700007c0, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("maxsb8", 0x700017c0, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("maxsw4", 0x700007e0, 0xfc001fe0, 0x400, [1, 2, 14, 0]),
    ("maxsw4", 0x700017e0, 0xfc001fe0, 0x400, [1, 18, 14, 0]),
    ("ftoit", 0x70000e00, 0xfc00ffe0, 0x200, [4, 8, 3, 0]),
    ("ftois", 0x70000f00, 0xfc00ffe0, 0x200, [4, 8, 3, 0]),
    ("hw_mtpr", 0x74000000, 0xfc001fe0, 0x2, [1, 12, 26, 0]),
    ("hw_mtpr", 0x74000000, 0xfc000000, 0x4, [1, 12, 28, 0]),
    ("hw_mtpr", 0x74000000, 0xfc000000, 0x8, [7, 2, 29, 0]),
    ("hw_mtpr/i", 0x74000020, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/a", 0x74000040, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/ai", 0x74000060, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/p", 0x74000080, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/pi", 0x740000a0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/pa", 0x740000c0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("hw_mtpr/pai", 0x740000e0, 0xfc001fe0, 0x2, [1, 12, 25, 0]),
    ("pal1d", 0x74000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("hw_rei", 0x7bff8000, 0xffffffff, 0x6, [0, 0, 0, 0]),
    ("hw_rei_stall", 0x7bffc000, 0xffffffff, 0x4, [0, 0, 0, 0]),
    ("hw_jmp", 0x78000000, 0xfc00e000, 0x8, [7, 10, 30, 0]),
    ("hw_jsr", 0x78004000, 0xfc00e000, 0x8, [7, 10, 30, 0]),
    ("hw_ret", 0x78008000, 0xfc00e000, 0x8, [7, 10, 0, 0]),
    ("hw_jcr", 0x7800c000, 0xfc00e000, 0x8, [7, 10, 0, 0]),
    ("hw_coroutine", 0x7800c000, 0xfc00e000, 0x8, [7, 10, 0, 0]),
    ("hw_jmp/stall", 0x78002000, 0xfc00e000, 0x8, [7, 10, 30, 0]),
    ("hw_jsr/stall", 0x78006000, 0xfc00e000, 0x8, [7, 10, 30, 0]),
    ("hw_ret/stall", 0x7800a000, 0xfc00e000, 0x8, [7, 10, 0, 0]),
    ("hw_jcr/stall", 0x7800e000, 0xfc00e000, 0x8, [7, 10, 0, 0]),
    (
        "hw_coroutine/stall",
        0x7800e000,
        0xfc00e000,
        0x8,
        [7, 10, 0, 0],
    ),
    ("pal1e", 0x78000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("hw_stl", 0x7c000000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl", 0x7c000000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl", 0x7c004000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stl/a", 0x7c004000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/a", 0x7c004000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/a", 0x7c00c000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stl/ac", 0x7c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/ar", 0x7c006000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/av", 0x7c004800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/avc", 0x7c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/c", 0x7c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/p", 0x7c008000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/p", 0x7c008000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/p", 0x7c000000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stl/pa", 0x7c00c000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/pa", 0x7c00c000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pac", 0x7c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pav", 0x7c00c800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pavc", 0x7c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pc", 0x7c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pr", 0x7c00a000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/pv", 0x7c008800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/pvc", 0x7c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/r", 0x7c002000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stl/v", 0x7c000800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl/vc", 0x7c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c", 0x7c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/a", 0x7c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/av", 0x7c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/p", 0x7c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/p", 0x7c002000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stl_c/pa", 0x7c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/pav", 0x7c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/pv", 0x7c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stl_c/v", 0x7c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq", 0x7c001000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq", 0x7c001000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq", 0x7c005000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stq/a", 0x7c005000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/a", 0x7c005000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/a", 0x7c00d000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stq/ac", 0x7c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/ar", 0x7c007000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/av", 0x7c005800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/avc", 0x7c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/c", 0x7c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/p", 0x7c009000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/p", 0x7c009000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/p", 0x7c001000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stq/pa", 0x7c00d000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/pa", 0x7c00d000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/pac", 0x7c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/par", 0x7c00e000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/par", 0x7c00f000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/pav", 0x7c00d800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/pavc", 0x7c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/pc", 0x7c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/pr", 0x7c00b000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/pv", 0x7c009800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/pvc", 0x7c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/r", 0x7c003000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_stq/v", 0x7c001800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq/vc", 0x7c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c", 0x7c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/a", 0x7c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/av", 0x7c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/p", 0x7c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/p", 0x7c003000, 0xfc00f000, 0x8, [1, 24, 10, 0]),
    ("hw_stq_c/pa", 0x7c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/pav", 0x7c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/pv", 0x7c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_stq_c/v", 0x7c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st", 0x7c000000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st", 0x7c000000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/a", 0x7c004000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/a", 0x7c004000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/ac", 0x7c004400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/aq", 0x7c005000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/aq", 0x7c005000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/aqc", 0x7c005400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/aqv", 0x7c005800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/aqvc", 0x7c005c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/ar", 0x7c006000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/arq", 0x7c007000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/av", 0x7c004800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/avc", 0x7c004c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/c", 0x7c000400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/p", 0x7c008000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/p", 0x7c008000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pa", 0x7c00c000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/pa", 0x7c00c000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pac", 0x7c00c400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/paq", 0x7c00d000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/paq", 0x7c00d000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/paqc", 0x7c00d400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/paqv", 0x7c00d800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/paqvc", 0x7c00dc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/par", 0x7c00e000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/parq", 0x7c00f000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/pav", 0x7c00c800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pavc", 0x7c00cc00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pc", 0x7c008400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pq", 0x7c009000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/pq", 0x7c009000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pqc", 0x7c009400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pqv", 0x7c009800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pqvc", 0x7c009c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pr", 0x7c00a000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/prq", 0x7c00b000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/pv", 0x7c008800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/pvc", 0x7c008c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/q", 0x7c001000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/q", 0x7c001000, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/qc", 0x7c001400, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/qv", 0x7c001800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/qvc", 0x7c001c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/r", 0x7c002000, 0xfc00f000, 0x2, [1, 24, 10, 0]),
    ("hw_st/v", 0x7c000800, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("hw_st/vc", 0x7c000c00, 0xfc00f800, 0x4, [1, 27, 10, 0]),
    ("pal1f", 0x7c000000, 0xfc000000, 0x1, [21, 0, 0, 0]),
    ("ldf", 0x80000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("ldg", 0x84000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("lds", 0x88000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("ldt", 0x8c000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("stf", 0x90000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("stg", 0x94000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("sts", 0x98000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("stt", 0x9c000000, 0xfc000000, 0x1, [4, 19, 10, 0]),
    ("ldl", 0xa0000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldq", 0xa4000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldl_l", 0xa8000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("ldq_l", 0xac000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("stl", 0xb0000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("stq", 0xb4000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("stl_c", 0xb8000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("stq_c", 0xbc000000, 0xfc000000, 0x1, [1, 19, 10, 0]),
    ("br", 0xc0000000, 0xfc000000, 0x1, [7, 20, 0, 0]),
    ("br", 0xc0000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("fbeq", 0xc4000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("fblt", 0xc8000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("fble", 0xcc000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("bsr", 0xd0000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("fbne", 0xd4000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("fbge", 0xd8000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("fbgt", 0xdc000000, 0xfc000000, 0x1, [4, 20, 0, 0]),
    ("blbc", 0xe0000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("beq", 0xe4000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("blt", 0xe8000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("ble", 0xec000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("blbs", 0xf0000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("bne", 0xf4000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("bge", 0xf8000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
    ("bgt", 0xfc000000, 0xfc000000, 0x1, [1, 20, 0, 0]),
];
// ---- hppa (opcode/hppa.h table) ----
const HPPA_OPS: &[(&str, u32, u32, &str)] = &[
    ("ldi", 0x34000000, 0xffe00000, "l,x"),
    ("ldi", 0x34000000, 0xffe0c000, "j,x"),
    ("cmpib", 0xec000000, 0xfc000000, "?Qn5,b,w"),
    ("cmpib", 0x84000000, 0xf4000000, "?nn5,b,w"),
    ("comib", 0x84000000, 0xfc000000, "?nn5,b,w"),
    ("comib", 0x8c000000, 0xfc000000, "?nn5,b,w"),
    ("cmpb", 0x9c000000, 0xdc000000, "?Nnx,b,w"),
    ("cmpb", 0x80000000, 0xf4000000, "?nnx,b,w"),
    ("comb", 0x80000000, 0xfc000000, "?nnx,b,w"),
    ("comb", 0x88000000, 0xfc000000, "?nnx,b,w"),
    ("addb", 0xa0000000, 0xf4000000, "?Wnx,b,w"),
    ("addb", 0xa0000000, 0xfc000000, "?@nx,b,w"),
    ("addb", 0xa8000000, 0xfc000000, "?@nx,b,w"),
    ("addib", 0xa4000000, 0xf4000000, "?Wn5,b,w"),
    ("addib", 0xa4000000, 0xfc000000, "?@n5,b,w"),
    ("addib", 0xac000000, 0xfc000000, "?@n5,b,w"),
    ("nop", 0x08000240, 0xffffffff, ""),
    ("copy", 0x08000240, 0xffe0ffe0, "x,t"),
    ("mtsar", 0x01601840, 0xffe0ffff, "x"),
    ("ldd", 0x0c0000c0, 0xfc00d3c0, "cxccx(b),t"),
    ("ldd", 0x0c0000c0, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldd", 0x0c0010e0, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldd", 0x0c0010e0, 0xfc1f33e0, "cocc@(s,b),t"),
    ("ldd", 0x0c0010c0, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldd", 0x0c0010c0, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldd", 0x50000000, 0xfc000002, "cq&(b),x"),
    ("ldd", 0x50000000, 0xfc00c002, "cq#(b),x"),
    ("ldd", 0x50000000, 0xfc000002, "cq#(s,b),x"),
    ("ldw", 0x0c000080, 0xfc00dfc0, "cXx(b),t"),
    ("ldw", 0x0c000080, 0xfc001fc0, "cXx(s,b),t"),
    ("ldw", 0x0c000080, 0xfc00d3c0, "cxccx(b),t"),
    ("ldw", 0x0c000080, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldw", 0x0c0010a0, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldw", 0x0c0010a0, 0xfc1f33e0, "cocc@(s,b),t"),
    ("ldw", 0x0c001080, 0xfc00dfc0, "cM5(b),t"),
    ("ldw", 0x0c001080, 0xfc001fc0, "cM5(s,b),t"),
    ("ldw", 0x0c001080, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldw", 0x0c001080, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldw", 0x4c000000, 0xfc000000, "ce<(b),x"),
    ("ldw", 0x5c000004, 0xfc000006, "ce>(b),x"),
    ("ldw", 0x48000000, 0xfc000000, "l(b),x"),
    ("ldw", 0x5c000004, 0xfc00c006, "ceK(b),x"),
    ("ldw", 0x5c000004, 0xfc000006, "ceK(s,b),x"),
    ("ldw", 0x4c000000, 0xfc00c000, "ceJ(b),x"),
    ("ldw", 0x4c000000, 0xfc000000, "ceJ(s,b),x"),
    ("ldw", 0x48000000, 0xfc00c000, "j(b),x"),
    ("ldw", 0x48000000, 0xfc000000, "j(s,b),x"),
    ("ldh", 0x0c000040, 0xfc00dfc0, "cXx(b),t"),
    ("ldh", 0x0c000040, 0xfc001fc0, "cXx(s,b),t"),
    ("ldh", 0x0c000040, 0xfc00d3c0, "cxccx(b),t"),
    ("ldh", 0x0c000040, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldh", 0x0c001060, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldh", 0x0c001060, 0xfc1f33e0, "cocc@(s,b),t"),
    ("ldh", 0x0c001040, 0xfc00dfc0, "cM5(b),t"),
    ("ldh", 0x0c001040, 0xfc001fc0, "cM5(s,b),t"),
    ("ldh", 0x0c001040, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldh", 0x0c001040, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldh", 0x44000000, 0xfc000000, "l(b),x"),
    ("ldh", 0x44000000, 0xfc00c000, "j(b),x"),
    ("ldh", 0x44000000, 0xfc000000, "j(s,b),x"),
    ("ldb", 0x0c000000, 0xfc00dfc0, "cXx(b),t"),
    ("ldb", 0x0c000000, 0xfc001fc0, "cXx(s,b),t"),
    ("ldb", 0x0c000000, 0xfc00d3c0, "cxccx(b),t"),
    ("ldb", 0x0c000000, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldb", 0x0c001020, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldb", 0x0c001020, 0xfc1f33e0, "cocc@(s,b),t"),
    ("ldb", 0x0c001000, 0xfc00dfc0, "cM5(b),t"),
    ("ldb", 0x0c001000, 0xfc001fc0, "cM5(s,b),t"),
    ("ldb", 0x0c001000, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldb", 0x0c001000, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldb", 0x40000000, 0xfc000000, "l(b),x"),
    ("ldb", 0x40000000, 0xfc00c000, "j(b),x"),
    ("ldb", 0x40000000, 0xfc000000, "j(s,b),x"),
    ("std", 0x0c0012e0, 0xfc00f3ff, "cocCx,@(b)"),
    ("std", 0x0c0012e0, 0xfc0033ff, "cocCx,@(s,b)"),
    ("std", 0x0c0012c0, 0xfc00d3c0, "cmcCx,V(b)"),
    ("std", 0x0c0012c0, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("std", 0x70000000, 0xfc000002, "cqx,&(b)"),
    ("std", 0x70000000, 0xfc00c002, "cqx,#(b)"),
    ("std", 0x70000000, 0xfc000002, "cqx,#(s,b)"),
    ("stw", 0x0c0012a0, 0xfc00f3ff, "cocCx,@(b)"),
    ("stw", 0x0c0012a0, 0xfc0033ff, "cocCx,@(s,b)"),
    ("stw", 0x0c001280, 0xfc00dfc0, "cMx,V(b)"),
    ("stw", 0x0c001280, 0xfc001fc0, "cMx,V(s,b)"),
    ("stw", 0x0c001280, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stw", 0x0c001280, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("stw", 0x6c000000, 0xfc000000, "cex,<(b)"),
    ("stw", 0x7c000004, 0xfc000006, "cex,>(b)"),
    ("stw", 0x68000000, 0xfc000000, "x,l(b)"),
    ("stw", 0x7c000004, 0xfc00c006, "cex,K(b)"),
    ("stw", 0x7c000004, 0xfc000006, "cex,K(s,b)"),
    ("stw", 0x6c000000, 0xfc00c000, "cex,J(b)"),
    ("stw", 0x6c000000, 0xfc000000, "cex,J(s,b)"),
    ("stw", 0x68000000, 0xfc00c000, "x,j(b)"),
    ("stw", 0x68000000, 0xfc000000, "x,j(s,b)"),
    ("sth", 0x0c001260, 0xfc00f3ff, "cocCx,@(b)"),
    ("sth", 0x0c001260, 0xfc0033ff, "cocCx,@(s,b)"),
    ("sth", 0x0c001240, 0xfc00dfc0, "cMx,V(b)"),
    ("sth", 0x0c001240, 0xfc001fc0, "cMx,V(s,b)"),
    ("sth", 0x0c001240, 0xfc00d3c0, "cmcCx,V(b)"),
    ("sth", 0x0c001240, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("sth", 0x64000000, 0xfc000000, "x,l(b)"),
    ("sth", 0x64000000, 0xfc00c000, "x,j(b)"),
    ("sth", 0x64000000, 0xfc000000, "x,j(s,b)"),
    ("stb", 0x0c001220, 0xfc00f3ff, "cocCx,@(b)"),
    ("stb", 0x0c001220, 0xfc0033ff, "cocCx,@(s,b)"),
    ("stb", 0x0c001200, 0xfc00dfc0, "cMx,V(b)"),
    ("stb", 0x0c001200, 0xfc001fc0, "cMx,V(s,b)"),
    ("stb", 0x0c001200, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stb", 0x0c001200, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("stb", 0x60000000, 0xfc000000, "x,l(b)"),
    ("stb", 0x60000000, 0xfc00c000, "x,j(b)"),
    ("stb", 0x60000000, 0xfc000000, "x,j(s,b)"),
    ("ldwm", 0x4c000000, 0xfc00c000, "j(b),x"),
    ("ldwm", 0x4c000000, 0xfc000000, "j(s,b),x"),
    ("stwm", 0x6c000000, 0xfc00c000, "x,j(b)"),
    ("stwm", 0x6c000000, 0xfc000000, "x,j(s,b)"),
    ("ldwx", 0x0c000080, 0xfc00dfc0, "cXx(b),t"),
    ("ldwx", 0x0c000080, 0xfc001fc0, "cXx(s,b),t"),
    ("ldwx", 0x0c000080, 0xfc00d3c0, "cxccx(b),t"),
    ("ldwx", 0x0c000080, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldwx", 0x0c000080, 0xfc00dfc0, "cXx(b),t"),
    ("ldwx", 0x0c000080, 0xfc001fc0, "cXx(s,b),t"),
    ("ldhx", 0x0c000040, 0xfc00dfc0, "cXx(b),t"),
    ("ldhx", 0x0c000040, 0xfc001fc0, "cXx(s,b),t"),
    ("ldhx", 0x0c000040, 0xfc00d3c0, "cxccx(b),t"),
    ("ldhx", 0x0c000040, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldhx", 0x0c000040, 0xfc00dfc0, "cXx(b),t"),
    ("ldhx", 0x0c000040, 0xfc001fc0, "cXx(s,b),t"),
    ("ldbx", 0x0c000000, 0xfc00dfc0, "cXx(b),t"),
    ("ldbx", 0x0c000000, 0xfc001fc0, "cXx(s,b),t"),
    ("ldbx", 0x0c000000, 0xfc00d3c0, "cxccx(b),t"),
    ("ldbx", 0x0c000000, 0xfc0013c0, "cxccx(s,b),t"),
    ("ldbx", 0x0c000000, 0xfc00dfc0, "cXx(b),t"),
    ("ldbx", 0x0c000000, 0xfc001fc0, "cXx(s,b),t"),
    ("ldwa", 0x0c000180, 0xfc00dfc0, "cXx(b),t"),
    ("ldwa", 0x0c000180, 0xfc00d3c0, "cxccx(b),t"),
    ("ldwa", 0x0c0011a0, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldwa", 0x0c001180, 0xfc00dfc0, "cM5(b),t"),
    ("ldwa", 0x0c001180, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldcw", 0x0c0001c0, 0xfc00dfc0, "cXx(b),t"),
    ("ldcw", 0x0c0001c0, 0xfc001fc0, "cXx(s,b),t"),
    ("ldcw", 0x0c0001c0, 0xfc00d3c0, "cxcdx(b),t"),
    ("ldcw", 0x0c0001c0, 0xfc0013c0, "cxcdx(s,b),t"),
    ("ldcw", 0x0c0011c0, 0xfc00dfc0, "cM5(b),t"),
    ("ldcw", 0x0c0011c0, 0xfc001fc0, "cM5(s,b),t"),
    ("ldcw", 0x0c0011c0, 0xfc00d3c0, "cmcd5(b),t"),
    ("ldcw", 0x0c0011c0, 0xfc0013c0, "cmcd5(s,b),t"),
    ("stwa", 0x0c0013a0, 0xfc00d3ff, "cocCx,@(b)"),
    ("stwa", 0x0c001380, 0xfc00dfc0, "cMx,V(b)"),
    ("stwa", 0x0c001380, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stby", 0x0c001300, 0xfc00dfc0, "cAx,V(b)"),
    ("stby", 0x0c001300, 0xfc001fc0, "cAx,V(s,b)"),
    ("stby", 0x0c001300, 0xfc00d3c0, "cscCx,V(b)"),
    ("stby", 0x0c001300, 0xfc0013c0, "cscCx,V(s,b)"),
    ("ldda", 0x0c000100, 0xfc00d3c0, "cxccx(b),t"),
    ("ldda", 0x0c001120, 0xfc1ff3e0, "cocc@(b),t"),
    ("ldda", 0x0c001100, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldcd", 0x0c000140, 0xfc00d3c0, "cxcdx(b),t"),
    ("ldcd", 0x0c000140, 0xfc0013c0, "cxcdx(s,b),t"),
    ("ldcd", 0x0c001140, 0xfc00d3c0, "cmcd5(b),t"),
    ("ldcd", 0x0c001140, 0xfc0013c0, "cmcd5(s,b),t"),
    ("stda", 0x0c0013e0, 0xfc00f3ff, "cocCx,@(b)"),
    ("stda", 0x0c0013c0, 0xfc00d3c0, "cmcCx,V(b)"),
    ("ldwax", 0x0c000180, 0xfc00dfc0, "cXx(b),t"),
    ("ldwax", 0x0c000180, 0xfc00d3c0, "cxccx(b),t"),
    ("ldwax", 0x0c000180, 0xfc00dfc0, "cXx(b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc00dfc0, "cXx(b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc001fc0, "cXx(s,b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc00d3c0, "cxcdx(b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc0013c0, "cxcdx(s,b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc00dfc0, "cXx(b),t"),
    ("ldcwx", 0x0c0001c0, 0xfc001fc0, "cXx(s,b),t"),
    ("ldws", 0x0c001080, 0xfc00dfc0, "cM5(b),t"),
    ("ldws", 0x0c001080, 0xfc001fc0, "cM5(s,b),t"),
    ("ldws", 0x0c001080, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldws", 0x0c001080, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldws", 0x0c001080, 0xfc00dfc0, "cM5(b),t"),
    ("ldws", 0x0c001080, 0xfc001fc0, "cM5(s,b),t"),
    ("ldhs", 0x0c001040, 0xfc00dfc0, "cM5(b),t"),
    ("ldhs", 0x0c001040, 0xfc001fc0, "cM5(s,b),t"),
    ("ldhs", 0x0c001040, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldhs", 0x0c001040, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldhs", 0x0c001040, 0xfc00dfc0, "cM5(b),t"),
    ("ldhs", 0x0c001040, 0xfc001fc0, "cM5(s,b),t"),
    ("ldbs", 0x0c001000, 0xfc00dfc0, "cM5(b),t"),
    ("ldbs", 0x0c001000, 0xfc001fc0, "cM5(s,b),t"),
    ("ldbs", 0x0c001000, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldbs", 0x0c001000, 0xfc0013c0, "cmcc5(s,b),t"),
    ("ldbs", 0x0c001000, 0xfc00dfc0, "cM5(b),t"),
    ("ldbs", 0x0c001000, 0xfc001fc0, "cM5(s,b),t"),
    ("ldwas", 0x0c001180, 0xfc00dfc0, "cM5(b),t"),
    ("ldwas", 0x0c001180, 0xfc00d3c0, "cmcc5(b),t"),
    ("ldwas", 0x0c001180, 0xfc00dfc0, "cM5(b),t"),
    ("ldcws", 0x0c0011c0, 0xfc00dfc0, "cM5(b),t"),
    ("ldcws", 0x0c0011c0, 0xfc001fc0, "cM5(s,b),t"),
    ("ldcws", 0x0c0011c0, 0xfc00d3c0, "cmcd5(b),t"),
    ("ldcws", 0x0c0011c0, 0xfc0013c0, "cmcd5(s,b),t"),
    ("ldcws", 0x0c0011c0, 0xfc00dfc0, "cM5(b),t"),
    ("ldcws", 0x0c0011c0, 0xfc001fc0, "cM5(s,b),t"),
    ("stws", 0x0c001280, 0xfc00dfc0, "cMx,V(b)"),
    ("stws", 0x0c001280, 0xfc001fc0, "cMx,V(s,b)"),
    ("stws", 0x0c001280, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stws", 0x0c001280, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("stws", 0x0c001280, 0xfc00dfc0, "cMx,V(b)"),
    ("stws", 0x0c001280, 0xfc001fc0, "cMx,V(s,b)"),
    ("sths", 0x0c001240, 0xfc00dfc0, "cMx,V(b)"),
    ("sths", 0x0c001240, 0xfc001fc0, "cMx,V(s,b)"),
    ("sths", 0x0c001240, 0xfc00d3c0, "cmcCx,V(b)"),
    ("sths", 0x0c001240, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("sths", 0x0c001240, 0xfc00dfc0, "cMx,V(b)"),
    ("sths", 0x0c001240, 0xfc001fc0, "cMx,V(s,b)"),
    ("stbs", 0x0c001200, 0xfc00dfc0, "cMx,V(b)"),
    ("stbs", 0x0c001200, 0xfc001fc0, "cMx,V(s,b)"),
    ("stbs", 0x0c001200, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stbs", 0x0c001200, 0xfc0013c0, "cmcCx,V(s,b)"),
    ("stbs", 0x0c001200, 0xfc00dfc0, "cMx,V(b)"),
    ("stbs", 0x0c001200, 0xfc001fc0, "cMx,V(s,b)"),
    ("stwas", 0x0c001380, 0xfc00dfc0, "cMx,V(b)"),
    ("stwas", 0x0c001380, 0xfc00d3c0, "cmcCx,V(b)"),
    ("stwas", 0x0c001380, 0xfc00dfc0, "cMx,V(b)"),
    ("stdby", 0x0c001340, 0xfc00d3c0, "cscCx,V(b)"),
    ("stdby", 0x0c001340, 0xfc0013c0, "cscCx,V(s,b)"),
    ("stbys", 0x0c001300, 0xfc00dfc0, "cAx,V(b)"),
    ("stbys", 0x0c001300, 0xfc001fc0, "cAx,V(s,b)"),
    ("stbys", 0x0c001300, 0xfc00d3c0, "cscCx,V(b)"),
    ("stbys", 0x0c001300, 0xfc0013c0, "cscCx,V(s,b)"),
    ("stbys", 0x0c001300, 0xfc00dfc0, "cAx,V(b)"),
    ("stbys", 0x0c001300, 0xfc001fc0, "cAx,V(s,b)"),
    ("ldo", 0x34000000, 0xfc000000, "l(b),x"),
    ("ldo", 0x34000000, 0xfc00c000, "j(b),x"),
    ("ldil", 0x20000000, 0xfc000000, "k,b"),
    ("addil", 0x28000000, 0xfc000000, "k,b,Z"),
    ("addil", 0x28000000, 0xfc000000, "k,b"),
    ("b", 0xe8008000, 0xfc00e000, "cpnXL"),
    ("b", 0xe800a000, 0xfc00e000, "clnXL"),
    ("b", 0xe8000000, 0xfc00e000, "clnW,b"),
    ("b", 0xe8002000, 0xfc00e000, "cgnW,b"),
    ("b", 0xe8000000, 0xffe0e000, "nW"),
    ("bl", 0xe8000000, 0xfc00e000, "nW,b"),
    ("gate", 0xe8002000, 0xfc00e000, "nW,b"),
    ("blr", 0xe8004000, 0xfc00e001, "nx,b"),
    ("bv", 0xe800c000, 0xfc00fffd, "nx(b)"),
    ("bv", 0xe800c000, 0xfc00fffd, "n(b)"),
    ("bve", 0xe800f001, 0xfc1ffffd, "cpn(b)L"),
    ("bve", 0xe800f000, 0xfc1ffffd, "cln(b)L"),
    ("bve", 0xe800d001, 0xfc1ffffd, "cPn(b)"),
    ("bve", 0xe800d000, 0xfc1ffffd, "n(b)"),
    ("be", 0xe4000000, 0xfc000000, "clnz(S,b),Y"),
    ("be", 0xe4000000, 0xfc000000, "clnz(b),Y"),
    ("be", 0xe0000000, 0xfc000000, "nz(S,b)"),
    ("be", 0xe0000000, 0xfc000000, "nz(b)"),
    ("ble", 0xe4000000, 0xfc000000, "nz(S,b)"),
    ("movb", 0xc8000000, 0xfc000000, "?ynx,b,w"),
    ("movib", 0xcc000000, 0xfc000000, "?yn5,b,w"),
    ("combt", 0x80000000, 0xfc000000, "?tnx,b,w"),
    ("combf", 0x88000000, 0xfc000000, "?tnx,b,w"),
    ("comibt", 0x84000000, 0xfc000000, "?tn5,b,w"),
    ("comibf", 0x8c000000, 0xfc000000, "?tn5,b,w"),
    ("addbt", 0xa0000000, 0xfc000000, "?dnx,b,w"),
    ("addbf", 0xa8000000, 0xfc000000, "?dnx,b,w"),
    ("addibt", 0xa4000000, 0xfc000000, "?dn5,b,w"),
    ("addibf", 0xac000000, 0xfc000000, "?dn5,b,w"),
    ("bb", 0xc0006000, 0xffe06000, "?Bnx,!,w"),
    ("bb", 0xc0004000, 0xffe06000, "?bnx,!,w"),
    ("bb", 0xc4004000, 0xfc004000, "?Bnx,B,w"),
    ("bb", 0xc4004000, 0xfc006000, "?bnx,Q,w"),
    ("bb", 0xc4004000, 0xfc006000, "?bnx,Q,w"),
    ("bvb", 0xc0004000, 0xffe04000, "?bnx,w"),
    ("clrbts", 0xe8004005, 0xffffffff, ""),
    ("popbts", 0xe8004005, 0xfffff007, "$"),
    ("pushnom", 0xe8004001, 0xffffffff, ""),
    ("pushbts", 0xe8004001, 0xffe0ffff, "x"),
    ("cmpclr", 0x080008a0, 0xfc000fe0, "?Sx,b,t"),
    ("cmpclr", 0x08000880, 0xfc000fe0, "?sx,b,t"),
    ("comclr", 0x08000880, 0xfc000fe0, "?sx,b,t"),
    ("or", 0x08000260, 0xfc000fe0, "?Lx,b,t"),
    ("or", 0x08000240, 0xfc000fe0, "?lx,b,t"),
    ("xor", 0x080002a0, 0xfc000fe0, "?Lx,b,t"),
    ("xor", 0x08000280, 0xfc000fe0, "?lx,b,t"),
    ("and", 0x08000220, 0xfc000fe0, "?Lx,b,t"),
    ("and", 0x08000200, 0xfc000fe0, "?lx,b,t"),
    ("andcm", 0x08000020, 0xfc000fe0, "?Lx,b,t"),
    ("andcm", 0x08000000, 0xfc000fe0, "?lx,b,t"),
    ("uxor", 0x080003a0, 0xfc000fe0, "?Ux,b,t"),
    ("uxor", 0x08000380, 0xfc000fe0, "?ux,b,t"),
    ("uaddcm", 0x080009a0, 0xfc000fa0, "cT?Ux,b,t"),
    ("uaddcm", 0x08000980, 0xfc000fa0, "cT?ux,b,t"),
    ("uaddcm", 0x08000980, 0xfc000fe0, "?ux,b,t"),
    ("uaddcmt", 0x080009c0, 0xfc000fe0, "?ux,b,t"),
    ("dcor", 0x08000ba0, 0xfc1f0fa0, "ci?Ub,t"),
    ("dcor", 0x08000b80, 0xfc1f0fa0, "ci?ub,t"),
    ("dcor", 0x08000b80, 0xfc1f0fe0, "?ub,t"),
    ("idcor", 0x08000bc0, 0xfc1f0fe0, "?ub,t"),
    ("addi", 0xb0000000, 0xfc000000, "ct?ai,b,x"),
    ("addi", 0xb4000000, 0xfc000000, "cv?ai,b,x"),
    ("addi", 0xb4000000, 0xfc000800, "?ai,b,x"),
    ("addio", 0xb4000800, 0xfc000800, "?ai,b,x"),
    ("addit", 0xb0000000, 0xfc000800, "?ai,b,x"),
    ("addito", 0xb0000800, 0xfc000800, "?ai,b,x"),
    ("add", 0x08000720, 0xfc0007e0, "cY?Ax,b,t"),
    ("add", 0x08000700, 0xfc0007e0, "cy?ax,b,t"),
    ("add", 0x08000220, 0xfc0003e0, "ca?Ax,b,t"),
    ("add", 0x08000200, 0xfc0003e0, "ca?ax,b,t"),
    ("add", 0x08000600, 0xfc000fe0, "?ax,b,t"),
    ("addl", 0x08000a00, 0xfc000fe0, "?ax,b,t"),
    ("addo", 0x08000e00, 0xfc000fe0, "?ax,b,t"),
    ("addc", 0x08000700, 0xfc000fe0, "?ax,b,t"),
    ("addco", 0x08000f00, 0xfc000fe0, "?ax,b,t"),
    ("sub", 0x080004e0, 0xfc0007e0, "ct?Sx,b,t"),
    ("sub", 0x080004c0, 0xfc0007e0, "ct?sx,b,t"),
    ("sub", 0x08000520, 0xfc0007e0, "cB?Sx,b,t"),
    ("sub", 0x08000500, 0xfc0007e0, "cb?sx,b,t"),
    ("sub", 0x08000420, 0xfc0007e0, "cv?Sx,b,t"),
    ("sub", 0x08000400, 0xfc0007e0, "cv?sx,b,t"),
    ("sub", 0x08000400, 0xfc000fe0, "?sx,b,t"),
    ("subo", 0x08000c00, 0xfc000fe0, "?sx,b,t"),
    ("subb", 0x08000500, 0xfc000fe0, "?sx,b,t"),
    ("subbo", 0x08000d00, 0xfc000fe0, "?sx,b,t"),
    ("subt", 0x080004c0, 0xfc000fe0, "?sx,b,t"),
    ("subto", 0x08000cc0, 0xfc000fe0, "?sx,b,t"),
    ("ds", 0x08000440, 0xfc000fe0, "?sx,b,t"),
    ("subi", 0x94000000, 0xfc000000, "cv?si,b,x"),
    ("subi", 0x94000000, 0xfc000800, "?si,b,x"),
    ("subio", 0x94000800, 0xfc000800, "?si,b,x"),
    ("cmpiclr", 0x90000800, 0xfc000800, "?Si,b,x"),
    ("cmpiclr", 0x90000000, 0xfc000800, "?si,b,x"),
    ("comiclr", 0x90000000, 0xfc000800, "?si,b,x"),
    ("shladd", 0x08000220, 0xfc000320, "ca?Ax,.,b,t"),
    ("shladd", 0x08000200, 0xfc000320, "ca?ax,.,b,t"),
    ("sh1add", 0x08000640, 0xfc000fe0, "?ax,b,t"),
    ("sh1addl", 0x08000a40, 0xfc000fe0, "?ax,b,t"),
    ("sh1addo", 0x08000e40, 0xfc000fe0, "?ax,b,t"),
    ("sh2add", 0x08000680, 0xfc000fe0, "?ax,b,t"),
    ("sh2addl", 0x08000a80, 0xfc000fe0, "?ax,b,t"),
    ("sh2addo", 0x08000e80, 0xfc000fe0, "?ax,b,t"),
    ("sh3add", 0x080006c0, 0xfc000fe0, "?ax,b,t"),
    ("sh3addl", 0x08000ac0, 0xfc000fe0, "?ax,b,t"),
    ("sh3addo", 0x08000ec0, 0xfc000fe0, "?ax,b,t"),
    ("hadd", 0x08000300, 0xfc00ff20, "cHx,b,t"),
    ("havg", 0x080002c0, 0xfc00ffe0, "x,b,t"),
    ("hshl", 0xf8008800, 0xffe0fc20, "x,*,t"),
    ("hshladd", 0x08000700, 0xfc00ff20, "x,.,b,t"),
    ("hshr", 0xf800c800, 0xfc1ff820, "cSb,*,t"),
    ("hshradd", 0x08000500, 0xfc00ff20, "x,.,b,t"),
    ("hsub", 0x08000100, 0xfc00ff20, "cHx,b,t"),
    ("mixh", 0xf8008400, 0xfc009fe0, "chx,b,t"),
    ("mixw", 0xf8008000, 0xfc009fe0, "chx,b,t"),
    ("permh", 0xf8000000, 0xfc009020, "c*a,t"),
    ("shrpd", 0xd0000200, 0xfc001fe0, "?Xx,b,!,t"),
    ("shrpd", 0xd0000400, 0xfc001400, "?Xx,b,~,t"),
    ("shrpw", 0xd0000000, 0xfc001fe0, "?xx,b,!,t"),
    ("shrpw", 0xd0000800, 0xfc001c00, "?xx,b,p,t"),
    ("vshd", 0xd0000000, 0xfc001fe0, "?xx,b,t"),
    ("shd", 0xd0000800, 0xfc001c00, "?xx,b,p,t"),
    ("extrd", 0xd0001200, 0xfc001ae0, "cS?Xb,!,%,x"),
    ("extrd", 0xd8000000, 0xfc000000, "cS?Xb,q,|,x"),
    ("extrw", 0xd0001000, 0xfc001be0, "cS?xb,!,T,x"),
    ("extrw", 0xd0001800, 0xfc001800, "cS?xb,P,T,x"),
    ("vextru", 0xd0001000, 0xfc001fe0, "?xb,T,x"),
    ("vextrs", 0xd0001400, 0xfc001fe0, "?xb,T,x"),
    ("extru", 0xd0001800, 0xfc001c00, "?xb,P,T,x"),
    ("extrs", 0xd0001c00, 0xfc001c00, "?xb,P,T,x"),
    ("depd", 0xd4000200, 0xfc001ae0, "cz?Xx,!,%,b"),
    ("depd", 0xf0000000, 0xfc000000, "cz?Xx,~,|,b"),
    ("depdi", 0xd4001200, 0xfc001ae0, "cz?X5,!,%,b"),
    ("depdi", 0xf4000000, 0xfc000000, "cz?X5,~,|,b"),
    ("depw", 0xd4000000, 0xfc001be0, "cz?xx,!,T,b"),
    ("depw", 0xd4000800, 0xfc001800, "cz?xx,p,T,b"),
    ("depwi", 0xd4001000, 0xfc001be0, "cz?x5,!,T,b"),
    ("depwi", 0xd4001800, 0xfc001800, "cz?x5,p,T,b"),
    ("zvdep", 0xd4000000, 0xfc001fe0, "?xx,T,b"),
    ("vdep", 0xd4000400, 0xfc001fe0, "?xx,T,b"),
    ("zdep", 0xd4000800, 0xfc001c00, "?xx,p,T,b"),
    ("dep", 0xd4000c00, 0xfc001c00, "?xx,p,T,b"),
    ("zvdepi", 0xd4001000, 0xfc001fe0, "?x5,T,b"),
    ("vdepi", 0xd4001400, 0xfc001fe0, "?x5,T,b"),
    ("zdepi", 0xd4001800, 0xfc001c00, "?x5,p,T,b"),
    ("depi", 0xd4001c00, 0xfc001c00, "?x5,p,T,b"),
    ("break", 0x00000000, 0xfc001fe0, "r,A"),
    ("rfi", 0x00000c00, 0xffffff1f, "cr"),
    ("rfi", 0x00000c00, 0xffffffff, ""),
    ("rfir", 0x00000ca0, 0xffffffff, ""),
    ("ssm", 0x00000d60, 0xfc00ffe0, "U,t"),
    ("ssm", 0x00000d60, 0xffe0ffe0, "R,t"),
    ("rsm", 0x00000e60, 0xfc00ffe0, "U,t"),
    ("rsm", 0x00000e60, 0xffe0ffe0, "R,t"),
    ("mtsm", 0x00001860, 0xffe0ffff, "x"),
    ("ldsid", 0x000010a0, 0xfc1fffe0, "(b),t"),
    ("ldsid", 0x000010a0, 0xfc1f3fe0, "(s,b),t"),
    ("mtsp", 0x00001820, 0xffe01fff, "x,S"),
    ("mtctl", 0x00001840, 0xfc00ffff, "x,^"),
    ("mtsarcm", 0x016018c0, 0xffe0ffff, "x"),
    ("mfia", 0x000014a0, 0xffffffe0, "t"),
    ("mfsp", 0x000004a0, 0xffff1fe0, "S,t"),
    ("mfctl", 0x016048a0, 0xffffffe0, "cW!,t"),
    ("mfctl", 0x000008a0, 0xfc1fffe0, "^,t"),
    ("sync", 0x00000400, 0xffffffff, ""),
    ("syncdma", 0x00100400, 0xffffffff, ""),
    ("probe", 0x04001180, 0xfc00ffa0, "cw(b),x,t"),
    ("probe", 0x04001180, 0xfc003fa0, "cw(s,b),x,t"),
    ("probei", 0x04003180, 0xfc00ffa0, "cw(b),R,t"),
    ("probei", 0x04003180, 0xfc003fa0, "cw(s,b),R,t"),
    ("prober", 0x04001180, 0xfc00ffe0, "(b),x,t"),
    ("prober", 0x04001180, 0xfc003fe0, "(s,b),x,t"),
    ("proberi", 0x04003180, 0xfc00ffe0, "(b),R,t"),
    ("proberi", 0x04003180, 0xfc003fe0, "(s,b),R,t"),
    ("probew", 0x040011c0, 0xfc00ffe0, "(b),x,t"),
    ("probew", 0x040011c0, 0xfc003fe0, "(s,b),x,t"),
    ("probewi", 0x040031c0, 0xfc00ffe0, "(b),R,t"),
    ("probewi", 0x040031c0, 0xfc003fe0, "(s,b),R,t"),
    ("lpa", 0x04001340, 0xfc00ffc0, "cZx(b),t"),
    ("lpa", 0x04001340, 0xfc003fc0, "cZx(s,b),t"),
    ("lci", 0x04001300, 0xfc00ffe0, "x(b),t"),
    ("lci", 0x04001300, 0xfc003fe0, "x(s,b),t"),
    ("pdtlb", 0x04001600, 0xfc00ffdf, "cLcZx(b)"),
    ("pdtlb", 0x04001600, 0xfc003fdf, "cLcZx(s,b)"),
    ("pdtlb", 0x04001600, 0xfc1fffdf, "cLcZ@(b)"),
    ("pdtlb", 0x04001600, 0xfc1f3fdf, "cLcZ@(s,b)"),
    ("pdtlb", 0x04001200, 0xfc00ffdf, "cZx(b)"),
    ("pdtlb", 0x04001200, 0xfc003fdf, "cZx(s,b)"),
    ("pitlb", 0x04000600, 0xfc001fdf, "cLcZx(S,b)"),
    ("pitlb", 0x04000600, 0xfc1f1fdf, "cLcZ@(S,b)"),
    ("pitlb", 0x04000200, 0xfc001fdf, "cZx(S,b)"),
    ("pdtlbe", 0x04001240, 0xfc00ffdf, "cZx(b)"),
    ("pdtlbe", 0x04001240, 0xfc003fdf, "cZx(s,b)"),
    ("pitlbe", 0x04000240, 0xfc001fdf, "cZx(S,b)"),
    ("idtlba", 0x04001040, 0xfc00ffff, "x,(b)"),
    ("idtlba", 0x04001040, 0xfc003fff, "x,(s,b)"),
    ("iitlba", 0x04000040, 0xfc001fff, "x,(S,b)"),
    ("idtlbp", 0x04001000, 0xfc00ffff, "x,(b)"),
    ("idtlbp", 0x04001000, 0xfc003fff, "x,(s,b)"),
    ("iitlbp", 0x04000000, 0xfc001fff, "x,(S,b)"),
    ("pdc", 0x04001380, 0xfc00ffdf, "cZx(b)"),
    ("pdc", 0x04001380, 0xfc003fdf, "cZx(s,b)"),
    ("fdc", 0x04001280, 0xfc00ffdf, "cZx(b)"),
    ("fdc", 0x04001280, 0xfc003fdf, "cZx(s,b)"),
    ("fdc", 0x04003280, 0xfc00ffff, "5(b)"),
    ("fdc", 0x04003280, 0xfc003fff, "5(s,b)"),
    ("fdc", 0x04001280, 0xfc00ffdf, "cZx(b)"),
    ("fdc", 0x04001280, 0xfc003fdf, "cZx(s,b)"),
    ("fic", 0x040013c0, 0xfc00dfdf, "cZx(b)"),
    ("fic", 0x04000280, 0xfc001fdf, "cZx(S,b)"),
    ("fdce", 0x040012c0, 0xfc00ffdf, "cZx(b)"),
    ("fdce", 0x040012c0, 0xfc003fdf, "cZx(s,b)"),
    ("fice", 0x040002c0, 0xfc001fdf, "cZx(S,b)"),
    ("diag", 0x14000000, 0xfc000000, "D"),
    ("idtlbt", 0x04001800, 0xfc00ffff, "x,b"),
    ("iitlbt", 0x04000800, 0xfc00ffff, "x,b"),
    ("mtcpu", 0x14001600, 0xfc00ffff, "x,^"),
    ("mfcpu", 0x14001a00, 0xfc00ffff, "^,x"),
    ("tocen", 0x14403600, 0xffffffff, ""),
    ("tocdis", 0x14401620, 0xffffffff, ""),
    ("shdwgr", 0x14402600, 0xffffffff, ""),
    ("grshdw", 0x14400620, 0xffffffff, ""),
    ("gfw", 0x04001680, 0xfc00ffdf, "cZx(b)"),
    ("gfw", 0x04001680, 0xfc003fdf, "cZx(s,b)"),
    ("gfr", 0x04001a80, 0xfc00ffdf, "cZx(b)"),
    ("gfr", 0x04001a80, 0xfc003fdf, "cZx(s,b)"),
    ("fldw", 0x24000000, 0xfc00df80, "cXx(b),fT"),
    ("fldw", 0x24000000, 0xfc001f80, "cXx(s,b),fT"),
    ("fldw", 0x24000000, 0xfc00d380, "cxccx(b),fT"),
    ("fldw", 0x24000000, 0xfc001380, "cxccx(s,b),fT"),
    ("fldw", 0x24001020, 0xfc1ff3a0, "cocc@(b),fT"),
    ("fldw", 0x24001020, 0xfc1f33a0, "cocc@(s,b),fT"),
    ("fldw", 0x24001000, 0xfc00df80, "cM5(b),fT"),
    ("fldw", 0x24001000, 0xfc001f80, "cM5(s,b),fT"),
    ("fldw", 0x24001000, 0xfc00d380, "cmcc5(b),fT"),
    ("fldw", 0x24001000, 0xfc001380, "cmcc5(s,b),fT"),
    ("fldw", 0x5c000000, 0xfc000004, "y(b),fe"),
    ("fldw", 0x58000000, 0xfc000000, "cJy(b),fe"),
    ("fldw", 0x5c000000, 0xfc00c004, "d(b),fe"),
    ("fldw", 0x5c000000, 0xfc000004, "d(s,b),fe"),
    ("fldw", 0x58000000, 0xfc00c000, "cJd(b),fe"),
    ("fldw", 0x58000000, 0xfc000000, "cJd(s,b),fe"),
    ("fldd", 0x2c000000, 0xfc00dfc0, "cXx(b),ft"),
    ("fldd", 0x2c000000, 0xfc001fc0, "cXx(s,b),ft"),
    ("fldd", 0x2c000000, 0xfc00d3c0, "cxccx(b),ft"),
    ("fldd", 0x2c000000, 0xfc0013c0, "cxccx(s,b),ft"),
    ("fldd", 0x2c001020, 0xfc1ff3e0, "cocc@(b),ft"),
    ("fldd", 0x2c001020, 0xfc1f33e0, "cocc@(s,b),ft"),
    ("fldd", 0x2c001000, 0xfc00dfc0, "cM5(b),ft"),
    ("fldd", 0x2c001000, 0xfc001fc0, "cM5(s,b),ft"),
    ("fldd", 0x2c001000, 0xfc00d3c0, "cmcc5(b),ft"),
    ("fldd", 0x2c001000, 0xfc0013c0, "cmcc5(s,b),ft"),
    ("fldd", 0x50000002, 0xfc000002, "cq&(b),fx"),
    ("fldd", 0x50000002, 0xfc00c002, "cq#(b),fx"),
    ("fldd", 0x50000002, 0xfc000002, "cq#(s,b),fx"),
    ("fstw", 0x24000200, 0xfc00df80, "cXfT,x(b)"),
    ("fstw", 0x24000200, 0xfc001f80, "cXfT,x(s,b)"),
    ("fstw", 0x24000200, 0xfc00d380, "cxcCfT,x(b)"),
    ("fstw", 0x24000200, 0xfc001380, "cxcCfT,x(s,b)"),
    ("fstw", 0x24001220, 0xfc1ff3a0, "cocCfT,@(b)"),
    ("fstw", 0x24001220, 0xfc1f33a0, "cocCfT,@(s,b)"),
    ("fstw", 0x24001200, 0xfc00df80, "cMfT,5(b)"),
    ("fstw", 0x24001200, 0xfc001f80, "cMfT,5(s,b)"),
    ("fstw", 0x24001200, 0xfc00df80, "cMfT,5(b)"),
    ("fstw", 0x24001200, 0xfc001f80, "cMfT,5(s,b)"),
    ("fstw", 0x7c000000, 0xfc000004, "fE,y(b)"),
    ("fstw", 0x78000000, 0xfc000000, "cJfE,y(b)"),
    ("fstw", 0x7c000000, 0xfc00c004, "fE,d(b)"),
    ("fstw", 0x7c000000, 0xfc000004, "fE,d(s,b)"),
    ("fstw", 0x78000000, 0xfc00c000, "cJfE,d(b)"),
    ("fstw", 0x78000000, 0xfc000000, "cJfE,d(s,b)"),
    ("fstd", 0x2c000200, 0xfc00dfc0, "cXft,x(b)"),
    ("fstd", 0x2c000200, 0xfc001fc0, "cXft,x(s,b)"),
    ("fstd", 0x2c000200, 0xfc00d3c0, "cxcCft,x(b)"),
    ("fstd", 0x2c000200, 0xfc0013c0, "cxcCft,x(s,b)"),
    ("fstd", 0x2c001220, 0xfc1ff3e0, "cocCft,@(b)"),
    ("fstd", 0x2c001220, 0xfc1f33e0, "cocCft,@(s,b)"),
    ("fstd", 0x2c001200, 0xfc00dfc0, "cMft,5(b)"),
    ("fstd", 0x2c001200, 0xfc001fc0, "cMft,5(s,b)"),
    ("fstd", 0x2c001200, 0xfc00d3c0, "cmcCft,5(b)"),
    ("fstd", 0x2c001200, 0xfc0013c0, "cmcCft,5(s,b)"),
    ("fstd", 0x70000002, 0xfc000002, "cqfx,&(b)"),
    ("fstd", 0x70000002, 0xfc00c002, "cqfx,#(b)"),
    ("fstd", 0x70000002, 0xfc000002, "cqfx,#(s,b)"),
    ("fldwx", 0x24000000, 0xfc00df80, "cXx(b),fT"),
    ("fldwx", 0x24000000, 0xfc001f80, "cXx(s,b),fT"),
    ("fldwx", 0x24000000, 0xfc00d380, "cxccx(b),fT"),
    ("fldwx", 0x24000000, 0xfc001380, "cxccx(s,b),fT"),
    ("fldwx", 0x24000000, 0xfc00df80, "cXx(b),fT"),
    ("fldwx", 0x24000000, 0xfc001f80, "cXx(s,b),fT"),
    ("flddx", 0x2c000000, 0xfc00dfc0, "cXx(b),ft"),
    ("flddx", 0x2c000000, 0xfc001fc0, "cXx(s,b),ft"),
    ("flddx", 0x2c000000, 0xfc00d3c0, "cxccx(b),ft"),
    ("flddx", 0x2c000000, 0xfc0013c0, "cxccx(s,b),ft"),
    ("flddx", 0x2c000000, 0xfc00dfc0, "cXx(b),ft"),
    ("flddx", 0x2c000000, 0xfc001fc0, "cXx(s,b),ft"),
    ("fstwx", 0x24000200, 0xfc00df80, "cxfT,x(b)"),
    ("fstwx", 0x24000200, 0xfc001f80, "cxfT,x(s,b)"),
    ("fstwx", 0x24000200, 0xfc00d380, "cxcCfT,x(b)"),
    ("fstwx", 0x24000200, 0xfc001380, "cxcCfT,x(s,b)"),
    ("fstwx", 0x24000200, 0xfc00df80, "cxfT,x(b)"),
    ("fstwx", 0x24000200, 0xfc001f80, "cxfT,x(s,b)"),
    ("fstdx", 0x2c000200, 0xfc00dfc0, "cxft,x(b)"),
    ("fstdx", 0x2c000200, 0xfc001fc0, "cxft,x(s,b)"),
    ("fstdx", 0x2c000200, 0xfc00d3c0, "cxcCft,x(b)"),
    ("fstdx", 0x2c000200, 0xfc0013c0, "cxcCft,x(s,b)"),
    ("fstdx", 0x2c000200, 0xfc00dfc0, "cxft,x(b)"),
    ("fstdx", 0x2c000200, 0xfc001fc0, "cxft,x(s,b)"),
    ("fstqx", 0x3c000200, 0xfc00dfc0, "cXft,x(b)"),
    ("fstqx", 0x3c000200, 0xfc001fc0, "cXft,x(s,b)"),
    ("fldws", 0x24001000, 0xfc00df80, "cm5(b),fT"),
    ("fldws", 0x24001000, 0xfc001f80, "cm5(s,b),fT"),
    ("fldws", 0x24001000, 0xfc00d380, "cmcc5(b),fT"),
    ("fldws", 0x24001000, 0xfc001380, "cmcc5(s,b),fT"),
    ("fldws", 0x24001000, 0xfc00df80, "cm5(b),fT"),
    ("fldws", 0x24001000, 0xfc001f80, "cm5(s,b),fT"),
    ("fldds", 0x2c001000, 0xfc00dfc0, "cm5(b),ft"),
    ("fldds", 0x2c001000, 0xfc001fc0, "cm5(s,b),ft"),
    ("fldds", 0x2c001000, 0xfc00d3c0, "cmcc5(b),ft"),
    ("fldds", 0x2c001000, 0xfc0013c0, "cmcc5(s,b),ft"),
    ("fldds", 0x2c001000, 0xfc00dfc0, "cm5(b),ft"),
    ("fldds", 0x2c001000, 0xfc001fc0, "cm5(s,b),ft"),
    ("fstws", 0x24001200, 0xfc00df80, "cmfT,5(b)"),
    ("fstws", 0x24001200, 0xfc001f80, "cmfT,5(s,b)"),
    ("fstws", 0x24001200, 0xfc00d380, "cmcCfT,5(b)"),
    ("fstws", 0x24001200, 0xfc001380, "cmcCfT,5(s,b)"),
    ("fstws", 0x24001200, 0xfc00df80, "cmfT,5(b)"),
    ("fstws", 0x24001200, 0xfc001f80, "cmfT,5(s,b)"),
    ("fstds", 0x2c001200, 0xfc00dfc0, "cmft,5(b)"),
    ("fstds", 0x2c001200, 0xfc001fc0, "cmft,5(s,b)"),
    ("fstds", 0x2c001200, 0xfc00d3c0, "cmcCft,5(b)"),
    ("fstds", 0x2c001200, 0xfc0013c0, "cmcCft,5(s,b)"),
    ("fstds", 0x2c001200, 0xfc00dfc0, "cmft,5(b)"),
    ("fstds", 0x2c001200, 0xfc001fc0, "cmft,5(s,b)"),
    ("fstqs", 0x3c001200, 0xfc00dfc0, "cMft,5(b)"),
    ("fstqs", 0x3c001200, 0xfc001fc0, "cMft,5(s,b)"),
    ("fadd", 0x30000600, 0xfc00e7e0, "Ffa,fb,fT"),
    ("fadd", 0x38000600, 0xfc00e720, "IfA,fB,fT"),
    ("fsub", 0x30002600, 0xfc00e7e0, "Ffa,fb,fT"),
    ("fsub", 0x38002600, 0xfc00e720, "IfA,fB,fT"),
    ("fmpy", 0x30004600, 0xfc00e7e0, "Ffa,fb,fT"),
    ("fmpy", 0x38004600, 0xfc00e720, "IfA,fB,fT"),
    ("fdiv", 0x30006600, 0xfc00e7e0, "Ffa,fb,fT"),
    ("fdiv", 0x38006600, 0xfc00e720, "IfA,fB,fT"),
    ("fsqrt", 0x30008000, 0xfc1fe7e0, "Ffa,fT"),
    ("fsqrt", 0x38008000, 0xfc1fe720, "FfA,fT"),
    ("fabs", 0x30006000, 0xfc1fe7e0, "Ffa,fT"),
    ("fabs", 0x38006000, 0xfc1fe720, "FfA,fT"),
    ("frem", 0x30008600, 0xfc00e7e0, "Ffa,fb,fT"),
    ("frem", 0x38008600, 0xfc00e720, "FfA,fB,fT"),
    ("frnd", 0x3000a000, 0xfc1fe7e0, "Ffa,fT"),
    ("frnd", 0x3800a000, 0xfc1fe720, "FfA,fT"),
    ("fcpy", 0x30004000, 0xfc1fe7e0, "Ffa,fT"),
    ("fcpy", 0x38004000, 0xfc1fe720, "FfA,fT"),
    ("fcnvff", 0x30000200, 0xfc1f87e0, "FGfa,fT"),
    ("fcnvff", 0x38000200, 0xfc1f8720, "FGfA,fT"),
    ("fcnvxf", 0x30008200, 0xfc1f87e0, "FGfa,fT"),
    ("fcnvxf", 0x38008200, 0xfc1f8720, "FGfA,fT"),
    ("fcnvfx", 0x30010200, 0xfc1f87e0, "FGfa,fT"),
    ("fcnvfx", 0x38010200, 0xfc1f8720, "FGfA,fT"),
    ("fcnvfxt", 0x30018200, 0xfc1f87e0, "FGfa,fT"),
    ("fcnvfxt", 0x38018200, 0xfc1f8720, "FGfA,fT"),
    ("fmpyfadd", 0xb8000000, 0xfc000020, "IfA,fB,fC,fT"),
    ("fmpynfadd", 0xb8000020, 0xfc000020, "IfA,fB,fC,fT"),
    ("fneg", 0x3000c000, 0xfc1fe7e0, "Ffa,fT"),
    ("fneg", 0x3800c000, 0xfc1fe720, "IfA,fT"),
    ("fnegabs", 0x3000e000, 0xfc1fe7e0, "Ffa,fT"),
    ("fnegabs", 0x3800e000, 0xfc1fe720, "IfA,fT"),
    ("fcnv", 0x30000200, 0xfc1c0720, "{_fa,fT"),
    ("fcnv", 0x38000200, 0xfc1c0720, "FGfA,fT"),
    ("fcmp", 0x30000400, 0xfc00e7e0, "F?ffa,fb"),
    ("fcmp", 0x38000400, 0xfc00e720, "I?ffA,fB"),
    ("fcmp", 0x30000400, 0xfc0007e0, "F?ffa,fb,h"),
    ("fcmp", 0x38000400, 0xfc000720, "I?ffA,fB,h"),
    ("fcmp", 0x30000400, 0xfc00e7e0, "F?ffa,fb"),
    ("fcmp", 0x38000400, 0xfc00e720, "I?ffA,fB"),
    ("xmpyu", 0x38004700, 0xfc00e720, "fX,fB,fT"),
    ("fmpyadd", 0x18000000, 0xfc000000, "Hfi,fj,fk,fl,fm"),
    ("fmpysub", 0x98000000, 0xfc000000, "Hfi,fj,fk,fl,fm"),
    ("ftest", 0x30002420, 0xffffffff, ""),
    ("ftest", 0x30002420, 0xffffffe0, ",="),
    ("ftest", 0x30000420, 0xffff1fff, "m"),
    ("fid", 0x30000000, 0xffffffff, ""),
    ("pmdis", 0x30000280, 0xffffffdf, "N"),
    ("pmenb", 0x30000680, 0xffffffff, ""),
    ("spop0", 0x10000000, 0xfc000600, "v,ON"),
    ("spop1", 0x10000200, 0xfc000600, "v,oNt"),
    ("spop2", 0x10000400, 0xfc000600, "v,1Nb"),
    ("spop3", 0x10000600, 0xfc000600, "v,0Nx,b"),
    ("copr", 0x30000000, 0xfc000000, "u,2N"),
    ("cldw", 0x24000000, 0xfc00de00, "ucXx(b),t"),
    ("cldw", 0x24000000, 0xfc001e00, "ucXx(s,b),t"),
    ("cldw", 0x24000000, 0xfc00d200, "ucxccx(b),t"),
    ("cldw", 0x24000000, 0xfc001200, "ucxccx(s,b),t"),
    ("cldw", 0x24001000, 0xfc00d200, "ucocc@(b),t"),
    ("cldw", 0x24001000, 0xfc001200, "ucocc@(s,b),t"),
    ("cldw", 0x24001000, 0xfc00de00, "ucM5(b),t"),
    ("cldw", 0x24001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cldw", 0x24001000, 0xfc00d200, "ucmcc5(b),t"),
    ("cldw", 0x24001000, 0xfc001200, "ucmcc5(s,b),t"),
    ("cldd", 0x2c000000, 0xfc00de00, "ucXx(b),t"),
    ("cldd", 0x2c000000, 0xfc001e00, "ucXx(s,b),t"),
    ("cldd", 0x2c000000, 0xfc00d200, "ucxccx(b),t"),
    ("cldd", 0x2c000000, 0xfc001200, "ucxccx(s,b),t"),
    ("cldd", 0x2c001000, 0xfc00d200, "ucocc@(b),t"),
    ("cldd", 0x2c001000, 0xfc001200, "ucocc@(s,b),t"),
    ("cldd", 0x2c001000, 0xfc00de00, "ucM5(b),t"),
    ("cldd", 0x2c001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cldd", 0x2c001000, 0xfc00d200, "ucmcc5(b),t"),
    ("cldd", 0x2c001000, 0xfc001200, "ucmcc5(s,b),t"),
    ("cstw", 0x24000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstw", 0x24000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cstw", 0x24000200, 0xfc00d200, "ucxcCt,x(b)"),
    ("cstw", 0x24000200, 0xfc001200, "ucxcCt,x(s,b)"),
    ("cstw", 0x24001200, 0xfc00d200, "ucocCt,@(b)"),
    ("cstw", 0x24001200, 0xfc001200, "ucocCt,@(s,b)"),
    ("cstw", 0x24001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstw", 0x24001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("cstw", 0x24001200, 0xfc00d200, "ucmcCt,5(b)"),
    ("cstw", 0x24001200, 0xfc001200, "ucmcCt,5(s,b)"),
    ("cstd", 0x2c000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstd", 0x2c000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cstd", 0x2c000200, 0xfc00d200, "ucxcCt,x(b)"),
    ("cstd", 0x2c000200, 0xfc001200, "ucxcCt,x(s,b)"),
    ("cstd", 0x2c001200, 0xfc00d200, "ucocCt,@(b)"),
    ("cstd", 0x2c001200, 0xfc001200, "ucocCt,@(s,b)"),
    ("cstd", 0x2c001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstd", 0x2c001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("cstd", 0x2c001200, 0xfc00d200, "ucmcCt,5(b)"),
    ("cstd", 0x2c001200, 0xfc001200, "ucmcCt,5(s,b)"),
    ("cldwx", 0x24000000, 0xfc00de00, "ucXx(b),t"),
    ("cldwx", 0x24000000, 0xfc001e00, "ucXx(s,b),t"),
    ("cldwx", 0x24000000, 0xfc00d200, "ucxccx(b),t"),
    ("cldwx", 0x24000000, 0xfc001200, "ucxccx(s,b),t"),
    ("cldwx", 0x24000000, 0xfc00de00, "ucXx(b),t"),
    ("cldwx", 0x24000000, 0xfc001e00, "ucXx(s,b),t"),
    ("clddx", 0x2c000000, 0xfc00de00, "ucXx(b),t"),
    ("clddx", 0x2c000000, 0xfc001e00, "ucXx(s,b),t"),
    ("clddx", 0x2c000000, 0xfc00d200, "ucxccx(b),t"),
    ("clddx", 0x2c000000, 0xfc001200, "ucxccx(s,b),t"),
    ("clddx", 0x2c000000, 0xfc00de00, "ucXx(b),t"),
    ("clddx", 0x2c000000, 0xfc001e00, "ucXx(s,b),t"),
    ("cstwx", 0x24000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstwx", 0x24000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cstwx", 0x24000200, 0xfc00d200, "ucxcCt,x(b)"),
    ("cstwx", 0x24000200, 0xfc001200, "ucxcCt,x(s,b)"),
    ("cstwx", 0x24000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstwx", 0x24000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cstdx", 0x2c000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstdx", 0x2c000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cstdx", 0x2c000200, 0xfc00d200, "ucxcCt,x(b)"),
    ("cstdx", 0x2c000200, 0xfc001200, "ucxcCt,x(s,b)"),
    ("cstdx", 0x2c000200, 0xfc00de00, "ucXt,x(b)"),
    ("cstdx", 0x2c000200, 0xfc001e00, "ucXt,x(s,b)"),
    ("cldws", 0x24001000, 0xfc00de00, "ucM5(b),t"),
    ("cldws", 0x24001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cldws", 0x24001000, 0xfc00d200, "ucmcc5(b),t"),
    ("cldws", 0x24001000, 0xfc001200, "ucmcc5(s,b),t"),
    ("cldws", 0x24001000, 0xfc00de00, "ucM5(b),t"),
    ("cldws", 0x24001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cldds", 0x2c001000, 0xfc00de00, "ucM5(b),t"),
    ("cldds", 0x2c001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cldds", 0x2c001000, 0xfc00d200, "ucmcc5(b),t"),
    ("cldds", 0x2c001000, 0xfc001200, "ucmcc5(s,b),t"),
    ("cldds", 0x2c001000, 0xfc00de00, "ucM5(b),t"),
    ("cldds", 0x2c001000, 0xfc001e00, "ucM5(s,b),t"),
    ("cstws", 0x24001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstws", 0x24001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("cstws", 0x24001200, 0xfc00d200, "ucmcCt,5(b)"),
    ("cstws", 0x24001200, 0xfc001200, "ucmcCt,5(s,b)"),
    ("cstws", 0x24001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstws", 0x24001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("cstds", 0x2c001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstds", 0x2c001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("cstds", 0x2c001200, 0xfc00d200, "ucmcCt,5(b)"),
    ("cstds", 0x2c001200, 0xfc001200, "ucmcCt,5(s,b)"),
    ("cstds", 0x2c001200, 0xfc00de00, "ucMt,5(b)"),
    ("cstds", 0x2c001200, 0xfc001e00, "ucMt,5(s,b)"),
    ("call", 0xe800f000, 0xfc1ffffd, "n(b)"),
    ("call", 0xe800a000, 0xffe0e000, "nW"),
    ("ret", 0xe840d000, 0xfffffffd, "n"),
];

// ---- alpha (libr/arch/p/alpha/{plugin,alpha-dis}.c) ----
const ALPHA_REGS: [&str; 64] = [
    "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "fp",
    "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9", "t10", "t11", "ra", "t12", "at", "gp", "sp",
    "zero", "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13",
    "f14", "f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26",
    "f27", "f28", "f29", "f30", "f31",
];
// (bits, shift, flags, extract) per alpha_operands; flags are the
// AXP_OPERAND_* octal values, extract: 0 none, 1 za, 2 zb, 3 zc,
// 4 rba, 5 rca, 6 bdisp, 7 jhint, 8 ev6hwjhint.
const ALPHA_OPERANDS: [(u32, u32, u32, u8); 31] = [
    (0, 0, 0, 0),
    (5, 21, 0o10, 0),
    (5, 16, 0o10, 0),
    (5, 0, 0o10, 0),
    (5, 21, 0o20, 0),
    (5, 16, 0o20, 0),
    (5, 0, 0o20, 0),
    (5, 21, 0o1, 1),
    (5, 16, 0o1, 2),
    (5, 0, 0o1, 3),
    (5, 16, 0o12, 0),
    (5, 16, 0o16, 0),
    (5, 16, 0o1, 4),
    (5, 0, 0o1, 5),
    (5, 0, 0o1010, 0),
    (5, 0, 0o2010, 0),
    (5, 0, 0o1020, 0),
    (5, 0, 0o2020, 0),
    (8, 13, 0o200, 0),
    (16, 0, 0o100, 0),
    (21, 0, 0o40, 6),
    (26, 0, 0o200, 0),
    (14, 0, 0o1440, 7),
    (14, 0, 0o1200, 0),
    (12, 0, 0o100, 0),
    (5, 0, 0o200, 0),
    (8, 0, 0o200, 0),
    (10, 0, 0o100, 0),
    (16, 0, 0o200, 0),
    (16, 0, 0o200, 0),
    (8, 0, 0o1440, 8),
];

fn alpha_extract(kind: u8, insn: u32) -> (i32, bool) {
    // Returns (value, invalid).
    match kind {
        1 => (0, (insn >> 21) & 0x1f != 31),
        2 => (0, (insn >> 16) & 0x1f != 31),
        3 => (0, insn & 0x1f != 31),
        4 => (0, (insn >> 21) & 0x1f != (insn >> 16) & 0x1f),
        5 => (0, (insn >> 21) & 0x1f != insn & 0x1f),
        6 => (
            4 * (((insn & 0x1f_ffff) ^ 0x10_0000) as i32 - 0x10_0000),
            false,
        ),
        7 => (4 * (((insn & 0x3fff) ^ 0x2000) as i32 - 0x2000), false),
        8 => (4 * (((insn & 0x1fff) ^ 0x1000) as i32 - 0x1000), false),
        _ => (0, false),
    }
}

fn decode_alpha(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    if bytes.len() < 4 {
        // The plugin reports "truncated" without advancing the
        // size, so rasm2 prints it once per remaining byte.
        return Ok(split_insn(base, bytes, 1, "truncated".to_string()));
    }
    let insn = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    // isa_mask is AXP_OPCODE_NOPAL (mach is unset): EV4/EV5/EV6-only
    // PALcode entries never match.
    let found = ALPHA_OPS.iter().find(|op| {
        (insn ^ op.1) & op.2 == 0
            && op.3 & !(2 | 4 | 8) != 0
            && !op.4.iter().take_while(|&&i| i != 0).any(|&i| {
                let operand = ALPHA_OPERANDS[i as usize];
                operand.3 != 0 && alpha_extract(operand.3, insn).1
            })
    });
    let Some(op) = found else {
        // ".long ..." from the GNU printer becomes "invalid"; the
        // plugin returns false, so sequential decoding advances
        // one byte (rasm2 prints one invalid per byte offset).
        return Ok(invalid_insn(base, bytes, 1));
    };
    let mut text = op.0.to_string();
    if op.4[0] != 0 {
        text.push(' ');
    }
    let mut need_comma = false;
    for &idx in op.4.iter().take_while(|&&i| i != 0) {
        let (bits, shift, flags, extract) = ALPHA_OPERANDS[idx as usize];
        if flags & 0o1 != 0 {
            continue;
        }
        let value = if extract != 0 {
            alpha_extract(extract, insn).0
        } else {
            let mut v = ((insn >> shift) & ((1u32 << bits) - 1)) as i32;
            if flags & 0o100 != 0 {
                let signbit = 1i32 << (bits - 1);
                v = (v ^ signbit) - signbit;
            }
            v
        };
        if need_comma && flags & (0o2 | 0o4) != 0o2 {
            text.push_str(", ");
        }
        if flags & 0o2 != 0 {
            text.push('(');
        }
        if flags & 0o10 != 0 {
            text.push_str(ALPHA_REGS[value as usize]);
        } else if flags & 0o20 != 0 {
            text.push_str(ALPHA_REGS[value as usize + 32]);
        } else if flags & 0o40 != 0 {
            let target = base.wrapping_add(4).wrapping_add(value as i64 as u64);
            text.push_str(&format!("0x{target:08x}"));
        } else if flags & 0o100 != 0 {
            text.push_str(&format!("{value}"));
        } else if value == 0 {
            text.push('0');
        } else {
            text.push_str(&format!("0x{value:x}"));
        }
        if flags & 0o2 != 0 {
            text.push(')');
        }
        need_comma = true;
    }
    Ok(split_insn(base, bytes, 4, text))
}

// ---- hppa (libr/arch/p/hppa/gnu/hppa-dis.c) ----
const HPPA_REGS: [&str; 32] = [
    "flags", "r1", "rp", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
    "dp", "ret0", "ret1", "sp", "r31",
];
const HPPA_FP_REGS: [&str; 32] = [
    "fpsr", "fpe2", "fpe4", "fpe6", "fr4", "fr5", "fr6", "fr7", "fr8", "fr9", "fr10", "fr11",
    "fr12", "fr13", "fr14", "fr15", "fr16", "fr17", "fr18", "fr19", "fr20", "fr21", "fr22", "fr23",
    "fr24", "fr25", "fr26", "fr27", "fr28", "fr29", "fr30", "fr31",
];
const HPPA_CONTROL_REGS: [&str; 32] = [
    "rctr", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "pidr1", "pidr2", "ccr", "sar",
    "pidr3", "pidr4", "iva", "eiem", "itmr", "pcsq", "pcoq", "iir", "isr", "ior", "ipsw", "eirr",
    "tr0", "tr1", "tr2", "tr3", "tr4", "tr5", "tr6", "tr7",
];
const HPPA_COMPARE_COND: [&str; 16] = [
    "", ",=", ",<", ",<=", ",<<", ",<<=", ",sv", ",od", ",tr", ",<>", ",>=", ",>", ",>>=", ",>>",
    ",nsv", ",ev",
];
const HPPA_COMPARE_COND_64: [&str; 16] = [
    ",*", ",*=", ",*<", ",*<=", ",*<<", ",*<<=", ",*sv", ",*od", ",*tr", ",*<>", ",*>=", ",*>",
    ",*>>=", ",*>>", ",*nsv", ",*ev",
];
const HPPA_CMPIB_COND_64: [&str; 8] =
    [",*<<", ",*=", ",*<", ",*<=", ",*>>=", ",*<>", ",*>=", ",*>"];
const HPPA_ADD_COND: [&str; 16] = [
    "", ",=", ",<", ",<=", ",nuv", ",znv", ",sv", ",od", ",tr", ",<>", ",>=", ",>", ",uv", ",vnz",
    ",nsv", ",ev",
];
const HPPA_ADD_COND_64: [&str; 16] = [
    ",*", ",*=", ",*<", ",*<=", ",*nuv", ",*znv", ",*sv", ",*od", ",*tr", ",*<>", ",*>=", ",*>",
    ",*uv", ",*vnz", ",*nsv", ",*ev",
];
const HPPA_WIDE_ADD_COND: [&str; 16] = [
    "", ",=", ",<", ",<=", ",nuv", ",*=", ",*<", ",*<=", ",tr", ",<>", ",>=", ",>", ",uv", ",*<>",
    ",*>=", ",*>",
];
const HPPA_LOGICAL_COND: [&str; 16] = [
    "", ",=", ",<", ",<=", "(null)", "(null)", "(null)", ",od", ",tr", ",<>", ",>=", ",>",
    "(null)", "(null)", "(null)", ",ev",
];
const HPPA_LOGICAL_COND_64: [&str; 16] = [
    ",*", ",*=", ",*<", ",*<=", "(null)", "(null)", "(null)", ",*od", ",*tr", ",*<>", ",*>=",
    ",*>", "(null)", "(null)", "(null)", ",*ev",
];
const HPPA_UNIT_COND: [&str; 16] = [
    "", ",swz", ",sbz", ",shz", ",sdc", ",swc", ",sbc", ",shc", ",tr", ",nwz", ",nbz", ",nhz",
    ",ndc", ",nwc", ",nbc", ",nhc",
];
const HPPA_UNIT_COND_64: [&str; 16] = [
    ",*", ",*swz", ",*sbz", ",*shz", ",*sdc", ",*swc", ",*sbc", ",*shc", ",*tr", ",*nwz", ",*nbz",
    ",*nhz", ",*ndc", ",*nwc", ",*nbc", ",*nhc",
];
const HPPA_SHIFT_COND: [&str; 8] = ["", ",=", ",<", ",od", ",tr", ",<>", ",>=", ",ev"];
const HPPA_SHIFT_COND_64: [&str; 8] = [",*", ",*=", ",*<", ",*od", ",*tr", ",*<>", ",*>=", ",*ev"];
const HPPA_BB_COND_64: [&str; 2] = [",*<", ",*>="];
const HPPA_INDEX_COMPL: [&str; 4] = ["", ", m", ", s", ", sm"];
const HPPA_SHORT_LDST_COMPL: [&str; 4] = ["", ", ma", "", ", mb"];
const HPPA_SHORT_BYTES_COMPL: [&str; 4] = ["", ",b,m", ",e", ",e,m"];
const HPPA_FLOAT_FORMAT: [&str; 4] = [",sgl", ",dbl", "", ",quad"];
const HPPA_FCNV_FIXED: [&str; 4] = [",w", ",dw", "", ",qw"];
const HPPA_FCNV_UFIXED: [&str; 4] = [",uw", ",udw", "", ",uqw"];
const HPPA_FLOAT_COMP: [&str; 32] = [
    ",false?", ",false", ",?", ",!<=>", ",=", ",=t", ",?=", ",!<>", ",!?>=", ",<", ",?<", ",!>=",
    ",!?>", ",<=", ",?<=", ",!>", ",!?<=", ",>", ",?>", ",!<=", ",!?<", ",>=", ",?>=", ",!<",
    ",!?=", ",<>", ",!=", ",!=t", ",!?", ",<=>", ",true?", ",true",
];
const HPPA_SIGNED_UNSIGNED: [&str; 2] = [", u", ", s"];
const HPPA_MIX_HALF: [&str; 2] = [", l", ", r"];
const HPPA_SATURATION: [&str; 4] = [", us", ", ss", "(null)", ""];
const HPPA_READ_WRITE: [&str; 2] = [", r", ", w"];
const HPPA_ADD_COMPL: [&str; 4] = ["(null)", "", ", l", ", tsv"];

fn hppa_field(insn: u32, from: u32, to: u32) -> u32 {
    (insn >> (31 - to)) & ((1u32 << (to - from + 1)) - 1)
}
fn hppa_sign_extend(x: i32, len: u32) -> i32 {
    let signbit = 1i32 << (len - 1);
    let mask = (signbit << 1) - 1;
    ((x & mask) ^ signbit) - signbit
}
fn hppa_low_sign_extend(x: i32, len: u32) -> i32 {
    (x >> 1) - ((x & 1) << (len - 1))
}
fn hppa_const(text: &mut String, num: i32) {
    if num < 0 {
        text.push_str(&format!("-0x{:x}", num.unsigned_abs()));
    } else {
        text.push_str(&format!("0x{num:x}"));
    }
}
fn hppa_reg(text: &mut String, reg: u32) {
    text.push_str(if reg != 0 {
        HPPA_REGS[reg as usize]
    } else {
        "r0"
    });
}
fn hppa_fp_reg(text: &mut String, reg: u32) {
    text.push_str(if reg != 0 {
        HPPA_FP_REGS[reg as usize]
    } else {
        "fr0"
    });
}
fn hppa_fp_reg_r(text: &mut String, reg: u32) {
    if reg < 4 {
        text.push_str(&format!("fpe{}", reg * 2 + 1));
    } else {
        text.push_str(HPPA_FP_REGS[reg as usize]);
        text.push('R');
    }
}
fn hppa_extract_16(insn: u32) -> i32 {
    let m0 = hppa_field(insn, 16, 16) as i32;
    let m1 = hppa_field(insn, 17, 17) as i32;
    let m15 = hppa_field(insn, 31, 31) as i32;
    let word =
        ((insn >> 1) & 0x1fff) as i32 | (m15 << 15) | ((m15 ^ m0) << 14) | ((m15 ^ m1) << 13);
    hppa_sign_extend(word, 16)
}
fn hppa_extract_21(insn: u32) -> i32 {
    let word = (insn & 0x1f_ffff) << 11;
    let mut val = hppa_field(word, 20, 20) as i32;
    val = (val << 11) | hppa_field(word, 9, 19) as i32;
    val = (val << 2) | hppa_field(word, 5, 6) as i32;
    val = (val << 5) | hppa_field(word, 0, 4) as i32;
    val = (val << 2) | hppa_field(word, 7, 8) as i32;
    hppa_sign_extend(val, 21) << 11
}
fn hppa_extract_12(insn: u32) -> i32 {
    hppa_sign_extend(
        (hppa_field(insn, 19, 28) | hppa_field(insn, 29, 29) << 10 | (insn & 1) << 11) as i32,
        12,
    ) << 2
}
fn hppa_extract_17(insn: u32) -> i32 {
    hppa_sign_extend(
        (hppa_field(insn, 19, 28)
            | hppa_field(insn, 29, 29) << 10
            | hppa_field(insn, 11, 15) << 11
            | (insn & 1) << 16) as i32,
        17,
    ) << 2
}
fn hppa_extract_22(insn: u32) -> i32 {
    hppa_sign_extend(
        (hppa_field(insn, 19, 28)
            | hppa_field(insn, 29, 29) << 10
            | hppa_field(insn, 11, 15) << 11
            | hppa_field(insn, 6, 10) << 16
            | (insn & 1) << 21) as i32,
        22,
    ) << 2
}

fn decode_hppa(bytes: &[u8], base: u64) -> Result<Instruction> {
    get(bytes, 0)?;
    // The plugin zero-pads to a full word, so a short tail still
    // decodes (as the padded word) with the tail's size.
    let mut buf = [0u8; 4];
    buf[..bytes.len().min(4)].copy_from_slice(&bytes[..bytes.len().min(4)]);
    let insn = u32::from_be_bytes(buf);
    let Some(op) = HPPA_OPS.iter().find(|op| insn & op.2 == op.1) else {
        return Ok(invalid_insn(base, bytes, 4));
    };
    let mut text = op.0.to_string();
    let args: Vec<char> = op.3.chars().collect();
    if !args.is_empty() && !"cfCY?-+nHNZFIuv{".contains(args[0]) {
        text.push(' ');
    }
    let compl = (hppa_field(insn, 26, 26) | hppa_field(insn, 18, 18) << 1) as usize;
    let cond =
        (hppa_field(insn, 16, 18) + if hppa_field(insn, 19, 19) != 0 { 8 } else { 0 }) as usize;
    let mut i = 0usize;
    while i < args.len() {
        let c = args[i];
        let next = args.get(i + 1).copied();
        match c {
            'x' => hppa_reg(&mut text, hppa_field(insn, 11, 15)),
            'a' | 'b' => hppa_reg(&mut text, hppa_field(insn, 6, 10)),
            '^' => text.push_str(HPPA_CONTROL_REGS[hppa_field(insn, 6, 10) as usize]),
            't' => hppa_reg(&mut text, hppa_field(insn, 27, 31)),
            'f' => {
                i += 1;
                match args.get(i).copied().unwrap_or('\0') {
                    't' => hppa_fp_reg(&mut text, hppa_field(insn, 27, 31)),
                    'T' => {
                        if hppa_field(insn, 25, 25) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 27, 31));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 27, 31));
                        }
                    }
                    'a' => {
                        if hppa_field(insn, 25, 25) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 6, 10));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 6, 10));
                        }
                    }
                    'X' => {
                        text.push(' ');
                        if hppa_field(insn, 24, 24) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 6, 10));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 6, 10));
                        }
                    }
                    'A' => {
                        if hppa_field(insn, 24, 24) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 6, 10));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 6, 10));
                        }
                    }
                    'b' => {
                        if hppa_field(insn, 25, 25) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 11, 15));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 11, 15));
                        }
                    }
                    'B' => {
                        if hppa_field(insn, 19, 19) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 11, 15));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 11, 15));
                        }
                    }
                    'C' => {
                        let reg = hppa_field(insn, 21, 22) | hppa_field(insn, 16, 18) << 2;
                        if hppa_field(insn, 23, 23) != 0 {
                            hppa_fp_reg_r(&mut text, reg);
                        } else {
                            hppa_fp_reg(&mut text, reg);
                        }
                    }
                    'i' => hppa_fp_reg(
                        &mut text,
                        hppa_field(insn, 6, 10) | hppa_field(insn, 26, 26) << 4,
                    ),
                    'j' => hppa_fp_reg(
                        &mut text,
                        hppa_field(insn, 11, 15) | hppa_field(insn, 26, 26) << 4,
                    ),
                    'k' => hppa_fp_reg(
                        &mut text,
                        hppa_field(insn, 27, 31) | hppa_field(insn, 26, 26) << 4,
                    ),
                    'l' => hppa_fp_reg(
                        &mut text,
                        hppa_field(insn, 21, 25) | hppa_field(insn, 26, 26) << 4,
                    ),
                    'm' => hppa_fp_reg(
                        &mut text,
                        hppa_field(insn, 16, 20) | hppa_field(insn, 26, 26) << 4,
                    ),
                    'E' => {
                        text.push(' ');
                        if hppa_field(insn, 30, 30) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 11, 15));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 11, 15));
                        }
                    }
                    'e' => {
                        if hppa_field(insn, 30, 30) != 0 {
                            hppa_fp_reg_r(&mut text, hppa_field(insn, 11, 15));
                        } else {
                            hppa_fp_reg(&mut text, hppa_field(insn, 11, 15));
                        }
                    }
                    'x' => hppa_fp_reg(&mut text, hppa_field(insn, 11, 15)),
                    _ => {}
                }
            }
            '5' => hppa_const(
                &mut text,
                hppa_low_sign_extend((insn >> 16 & 0x1f) as i32, 5),
            ),
            's' => {
                let space = hppa_field(insn, 16, 17);
                if space != 0 {
                    text.push_str(&format!("sr{space}"));
                }
            }
            'S' => text.push_str(&format!(
                "sr{}",
                hppa_field(insn, 18, 18) << 2 | hppa_field(insn, 16, 17)
            )),
            'c' => {
                i += 1;
                match args.get(i).copied().unwrap_or('\0') {
                    'x' => text.push_str(HPPA_INDEX_COMPL[compl]),
                    'X' => {
                        text.push_str(HPPA_INDEX_COMPL[compl]);
                        text.push(' ');
                    }
                    'm' => text.push_str(HPPA_SHORT_LDST_COMPL[compl]),
                    'M' => {
                        text.push_str(HPPA_SHORT_LDST_COMPL[compl]);
                        text.push(' ');
                    }
                    'A' => {
                        text.push_str(HPPA_SHORT_BYTES_COMPL[compl]);
                        text.push(' ');
                    }
                    's' => text.push_str(HPPA_SHORT_BYTES_COMPL[compl]),
                    'c' | 'C' => match hppa_field(insn, 20, 21) {
                        1 => text.push_str(",bc "),
                        2 => text.push_str(",sl "),
                        _ => text.push(' '),
                    },
                    'd' => match hppa_field(insn, 20, 21) {
                        1 => text.push_str(",co "),
                        _ => text.push(' '),
                    },
                    'o' => text.push_str(",o"),
                    'g' => text.push_str(",gate"),
                    'p' => text.push_str(",l,push"),
                    'P' => text.push_str(",pop"),
                    'l' | 'L' => text.push_str(",l"),
                    'w' => {
                        text.push_str(HPPA_READ_WRITE[hppa_field(insn, 25, 25) as usize]);
                        text.push(' ');
                    }
                    'W' => text.push_str(",w "),
                    'r' => {
                        if hppa_field(insn, 23, 26) == 5 {
                            text.push_str(", r");
                        }
                    }
                    'Z' => {
                        if hppa_field(insn, 26, 26) != 0 {
                            text.push_str(", m ");
                        } else {
                            text.push(' ');
                        }
                    }
                    'i' => {
                        if hppa_field(insn, 25, 25) != 0 {
                            text.push_str(",i");
                        }
                    }
                    'z' => {
                        if hppa_field(insn, 21, 21) == 0 {
                            text.push_str(",z");
                        }
                    }
                    'a' => text.push_str(HPPA_ADD_COMPL[hppa_field(insn, 20, 21) as usize]),
                    'Y' => {
                        text.push_str(",dc");
                        text.push_str(HPPA_ADD_COMPL[hppa_field(insn, 20, 21) as usize]);
                    }
                    'y' => {
                        text.push_str(",c");
                        text.push_str(HPPA_ADD_COMPL[hppa_field(insn, 20, 21) as usize]);
                    }
                    'v' => {
                        if hppa_field(insn, 20, 20) != 0 {
                            text.push_str(",tsv");
                        }
                    }
                    't' => {
                        text.push_str(",tc");
                        if hppa_field(insn, 20, 20) != 0 {
                            text.push_str(",tsv");
                        }
                    }
                    'B' => {
                        text.push_str(",db");
                        if hppa_field(insn, 20, 20) != 0 {
                            text.push_str(",tsv");
                        }
                    }
                    'b' => {
                        text.push_str(",b");
                        if hppa_field(insn, 20, 20) != 0 {
                            text.push_str(",tsv");
                        }
                    }
                    'T' => {
                        if hppa_field(insn, 25, 25) != 0 {
                            text.push_str(",tc");
                        }
                    }
                    'S' => {
                        text.push_str(HPPA_SIGNED_UNSIGNED[hppa_field(insn, 21, 21) as usize]);
                        if args.get(i + 1).copied() != Some('?') {
                            text.push(' ');
                        }
                    }
                    'h' => text.push_str(HPPA_MIX_HALF[hppa_field(insn, 17, 17) as usize]),
                    'H' => {
                        text.push_str(HPPA_SATURATION[hppa_field(insn, 24, 25) as usize]);
                        text.push(' ');
                    }
                    '*' => text.push_str(&format!(
                        ", {}{}{}{} ",
                        hppa_field(insn, 17, 18),
                        hppa_field(insn, 20, 21),
                        hppa_field(insn, 22, 23),
                        hppa_field(insn, 24, 25)
                    )),
                    'q' => {
                        let m = hppa_field(insn, 28, 28);
                        let a = hppa_field(insn, 29, 29);
                        if m != 0 && a == 0 {
                            text.push_str(", ma ");
                        } else if m != 0 && a != 0 {
                            text.push_str(", mb ");
                        } else {
                            text.push(' ');
                        }
                    }
                    'J' => {
                        let opc = hppa_field(insn, 0, 5);
                        if opc == 0x16 || opc == 0x1e {
                            if hppa_field(insn, 29, 29) == 0 {
                                text.push_str(", ma ");
                            } else {
                                text.push_str(", mb ");
                            }
                        } else {
                            text.push(' ');
                        }
                    }
                    'e' => {
                        let opc = hppa_field(insn, 0, 5);
                        if opc == 0x13 || opc == 0x1b {
                            if hppa_field(insn, 18, 18) == 1 {
                                text.push_str(", mb ");
                            } else {
                                text.push_str(", ma ");
                            }
                        } else if opc == 0x17 || opc == 0x1f {
                            if hppa_field(insn, 31, 31) == 1 {
                                text.push_str(", ma ");
                            } else {
                                text.push_str(", mb ");
                            }
                        } else {
                            text.push(' ');
                        }
                    }
                    _ => {}
                }
            }
            '?' => {
                i += 1;
                let after = args.get(i + 1).copied();
                match args.get(i).copied().unwrap_or('\0') {
                    'f' => {
                        text.push_str(HPPA_FLOAT_COMP[hppa_field(insn, 27, 31) as usize]);
                        text.push(' ');
                    }
                    't' => text.push_str(HPPA_COMPARE_COND[hppa_field(insn, 16, 18) as usize]),
                    'n' => text.push_str(
                        HPPA_COMPARE_COND
                            [(hppa_field(insn, 16, 18) + hppa_field(insn, 4, 4) * 8) as usize],
                    ),
                    'N' => text.push_str(
                        HPPA_COMPARE_COND_64
                            [(hppa_field(insn, 16, 18) + hppa_field(insn, 2, 2) * 8) as usize],
                    ),
                    'Q' => text.push_str(HPPA_CMPIB_COND_64[hppa_field(insn, 16, 18) as usize]),
                    '@' => text.push_str(
                        HPPA_ADD_COND
                            [(hppa_field(insn, 16, 18) + hppa_field(insn, 4, 4) * 8) as usize],
                    ),
                    's' => {
                        text.push_str(HPPA_COMPARE_COND[cond]);
                        text.push(' ');
                    }
                    'S' => {
                        text.push_str(HPPA_COMPARE_COND_64[cond]);
                        text.push(' ');
                    }
                    'a' => {
                        text.push_str(HPPA_ADD_COND[cond]);
                        text.push(' ');
                    }
                    'A' => {
                        text.push_str(HPPA_ADD_COND_64[cond]);
                        text.push(' ');
                    }
                    'd' => text.push_str(HPPA_ADD_COND[hppa_field(insn, 16, 18) as usize]),
                    'W' => text.push_str(
                        HPPA_WIDE_ADD_COND
                            [(hppa_field(insn, 16, 18) + hppa_field(insn, 4, 4) * 8) as usize],
                    ),
                    'l' => {
                        text.push_str(HPPA_LOGICAL_COND[cond]);
                        text.push(' ');
                    }
                    'L' => {
                        text.push_str(HPPA_LOGICAL_COND_64[cond]);
                        text.push(' ');
                    }
                    'u' => {
                        text.push_str(HPPA_UNIT_COND[cond]);
                        text.push(' ');
                    }
                    'U' => {
                        text.push_str(HPPA_UNIT_COND_64[cond]);
                        text.push(' ');
                    }
                    'y' | 'x' | 'b' => {
                        text.push_str(HPPA_SHIFT_COND[hppa_field(insn, 16, 18) as usize]);
                        if after != Some('n') {
                            text.push(' ');
                        }
                    }
                    'X' => {
                        text.push_str(HPPA_SHIFT_COND_64[hppa_field(insn, 16, 18) as usize]);
                        text.push(' ');
                    }
                    'B' => {
                        text.push_str(HPPA_BB_COND_64[hppa_field(insn, 16, 16) as usize]);
                        if after != Some('n') {
                            text.push(' ');
                        }
                    }
                    _ => {}
                }
            }
            'V' => hppa_const(&mut text, hppa_low_sign_extend((insn & 0x1f) as i32, 5)),
            'r' => hppa_const(&mut text, (insn & 0x1f) as i32),
            'R' => hppa_const(&mut text, (insn >> 16 & 0x1f) as i32),
            'U' => hppa_const(&mut text, (insn >> 16 & 0x3ff) as i32),
            'B' | 'Q' => hppa_const(&mut text, (insn >> 21 & 0x1f) as i32),
            'i' => hppa_const(&mut text, hppa_low_sign_extend((insn & 0x7ff) as i32, 11)),
            'j' => hppa_const(&mut text, hppa_low_sign_extend((insn & 0x3fff) as i32, 14)),
            'k' => {
                text.push_str("L%");
                hppa_const(&mut text, hppa_extract_21(insn));
            }
            '<' | 'l' => hppa_const(&mut text, hppa_extract_16(insn)),
            'n' => {
                if insn & 0x2 != 0 {
                    text.push_str(",n ");
                } else {
                    text.push(' ');
                }
            }
            'N' => {
                if insn & 0x20 != 0 && next.is_some() {
                    text.push_str(",n ");
                } else if insn & 0x20 != 0 {
                    text.push_str(",n");
                } else if next.is_some() {
                    text.push(' ');
                }
            }
            'w' => {
                let target = base
                    .wrapping_add(8)
                    .wrapping_add(hppa_extract_12(insn) as i64 as u64);
                text.push_str(&format!("0x{target:08x}"));
            }
            'W' => {
                let target = base
                    .wrapping_add(8)
                    .wrapping_add(hppa_extract_17(insn) as i64 as u64);
                text.push_str(&format!("0x{target:08x}"));
            }
            'z' => hppa_const(&mut text, hppa_extract_17(insn)),
            'Z' => text.push_str("r1"),
            'Y' => text.push_str("sr0, r31"),
            '@' => text.push('0'),
            '.' => text.push_str(&format!("{}", hppa_field(insn, 24, 25))),
            '*' => text.push_str(&format!("{}", hppa_field(insn, 22, 25))),
            '!' => text.push_str("sar"),
            'p' => text.push_str(&format!("{}", 31 - hppa_field(insn, 22, 26))),
            '~' => {
                let num = hppa_field(insn, 20, 20) << 5 | hppa_field(insn, 22, 26);
                text.push_str(&format!("{}", 63 - num));
            }
            'P' => text.push_str(&format!("{}", hppa_field(insn, 22, 26))),
            'q' => {
                let num = hppa_field(insn, 20, 20) << 5 | hppa_field(insn, 22, 26);
                text.push_str(&format!("{num}"));
            }
            'T' => text.push_str(&format!("{}", 32 - hppa_field(insn, 27, 31))),
            '%' => {
                let num = (hppa_field(insn, 23, 23) + 1) * 32 - hppa_field(insn, 27, 31);
                text.push_str(&format!("{num}"));
            }
            '|' => {
                let num = (hppa_field(insn, 19, 19) + 1) * 32 - hppa_field(insn, 27, 31);
                text.push_str(&format!("{num}"));
            }
            '$' => hppa_const(&mut text, hppa_field(insn, 20, 28) as i32),
            'A' => hppa_const(&mut text, hppa_field(insn, 6, 18) as i32),
            'D' => hppa_const(&mut text, hppa_field(insn, 6, 31) as i32),
            'O' => hppa_const(
                &mut text,
                (hppa_field(insn, 6, 20) << 5 | hppa_field(insn, 27, 31)) as i32,
            ),
            'o' => hppa_const(&mut text, hppa_field(insn, 6, 20) as i32),
            '2' => hppa_const(
                &mut text,
                (hppa_field(insn, 6, 22) << 5 | hppa_field(insn, 27, 31)) as i32,
            ),
            '1' => hppa_const(
                &mut text,
                (hppa_field(insn, 11, 20) << 5 | hppa_field(insn, 27, 31)) as i32,
            ),
            '0' => hppa_const(
                &mut text,
                (hppa_field(insn, 16, 20) << 5 | hppa_field(insn, 27, 31)) as i32,
            ),
            'v' | 'u' => text.push_str(&format!(", {}", hppa_field(insn, 23, 25))),
            'F' => {
                text.push_str(HPPA_FLOAT_FORMAT[hppa_field(insn, 19, 20) as usize]);
                if next != Some('G') && next != Some('?') {
                    text.push(' ');
                }
            }
            'G' => {
                text.push_str(HPPA_FLOAT_FORMAT[hppa_field(insn, 17, 18) as usize]);
                text.push(' ');
            }
            'H' => {
                text.push_str(HPPA_FLOAT_FORMAT[if hppa_field(insn, 26, 26) == 1 { 0 } else { 1 }]);
                text.push(' ');
            }
            'I' => {
                text.push_str(HPPA_FLOAT_FORMAT[hppa_field(insn, 20, 20) as usize]);
                if next != Some('?') {
                    text.push(' ');
                }
            }
            'J' => hppa_const(&mut text, hppa_low_sign_extend((insn & 0x3fff) as i32, 14)),
            '#' => {
                let sign = hppa_field(insn, 31, 31);
                let imm10 = hppa_field(insn, 18, 27) as i32;
                let disp = if sign != 0 { imm10 - (1 << 10) } else { imm10 } << 3;
                hppa_const(&mut text, disp);
            }
            'K' | 'd' => {
                let sign = hppa_field(insn, 31, 31);
                let imm11 = hppa_field(insn, 18, 28) as i32;
                let disp = if sign != 0 { imm11 - (1 << 11) } else { imm11 } << 2;
                hppa_const(&mut text, disp);
            }
            '>' | 'y' => hppa_const(&mut text, hppa_extract_16(insn) & !3),
            '&' => hppa_const(&mut text, hppa_extract_16(insn) & !7),
            '_' => {}
            '{' => {
                let sub = hppa_field(insn, 14, 16);
                let df = hppa_field(insn, 17, 18) as usize;
                let sf = hppa_field(insn, 19, 20) as usize;
                if sub == 4 {
                    text.push_str(",UND ");
                } else {
                    let t = if sub & 3 == 3 { ",t" } else { "" };
                    let source = if sub & 3 == 1 {
                        if sub & 4 != 0 {
                            HPPA_FCNV_UFIXED
                        } else {
                            HPPA_FCNV_FIXED
                        }
                    } else {
                        HPPA_FLOAT_FORMAT
                    };
                    let dest = if sub & 2 != 0 {
                        if sub & 4 != 0 {
                            HPPA_FCNV_UFIXED
                        } else {
                            HPPA_FCNV_FIXED
                        }
                    } else {
                        HPPA_FLOAT_FORMAT
                    };
                    text.push_str(&format!("{t}{}{} ", source[sf], dest[df]));
                }
            }
            'm' => {
                let y = hppa_field(insn, 16, 18) as i32;
                if y != 1 {
                    hppa_const(&mut text, (y ^ 1) - 1);
                }
            }
            'h' => {
                let cbit = hppa_field(insn, 16, 18);
                if cbit > 0 {
                    text.push_str(&format!(", {}", cbit - 1));
                }
            }
            '=' => match hppa_field(insn, 27, 31) {
                0 => text.push(' '),
                1 => text.push_str("acc "),
                2 => text.push_str("rej "),
                5 => text.push_str("acc8 "),
                6 => text.push_str("rej8 "),
                9 => text.push_str("acc6 "),
                13 => text.push_str("acc4 "),
                17 => text.push_str("acc2 "),
                _ => {}
            },
            'X' => {
                let target = base
                    .wrapping_add(8)
                    .wrapping_add(hppa_extract_22(insn) as i64 as u64);
                text.push_str(&format!("0x{target:08x}"));
            }
            'L' => text.push_str(", rp"),
            other => text.push(other),
        }
        i += 1;
    }
    // The plugin replaces tabs with spaces; the printer emits none,
    // but trailing spaces from completers are kept by rasm2 only
    // insofar as the mnemonic/operands split keeps them. Trim the
    // trailing space the split would otherwise leave in operands
    // when there are no operands after it.
    let text = text.trim_end().to_string();
    Ok(split_insn(base, bytes, 4, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_hppa_ppcnz_basics() {
        // Spellings verified against the reference rasm2 (round 44
        // diff_probe.py 420234/420234).
        let insn = decode_one(Arch::Alpha, &[0, 0, 0, 0], 0).unwrap();
        assert_eq!(insn.mnemonic, "halt");
        let insn = decode_one(Arch::Alpha, &[0xff, 0xff, 0xff, 0xff], 0).unwrap();
        assert_eq!(insn.mnemonic, "bgt");
        assert_eq!(insn.operands, "zero, 0x00000000");
        // Invalid alpha words advance one byte; truncated too.
        assert_eq!(
            decode_one(Arch::Alpha, &[1, 0, 0x34, 0x12], 0)
                .unwrap()
                .size(),
            1
        );
        assert_eq!(
            decode_one(Arch::Alpha, &[0], 0).unwrap().mnemonic,
            "truncated"
        );
        let insn = decode_one(Arch::Hppa, &[0x12, 0x34, 0x56, 0x78], 0).unwrap();
        assert_eq!(insn.mnemonic, "spop3,");
        assert_eq!(insn.operands, "1,0x158,n r20,r17");
        // Short hppa tails decode as the zero-padded word.
        assert_eq!(decode_one(Arch::Hppa, &[0], 0).unwrap().mnemonic, "break");
        let asm =
            crate::Assembler::with_bits_endian(Arch::PpcNz, 64, crate::Endian::Little).unwrap();
        assert_eq!(
            asm.assemble("li r3, 5", 0).unwrap(),
            [0x05, 0x00, 0x60, 0x38]
        );
        assert_eq!(
            asm.assemble("ld r3, 8(r4)", 0).unwrap(),
            [0x08, 0x00, 0x64, 0xe8]
        );
        let asm32 =
            crate::Assembler::with_bits_endian(Arch::PpcNz, 32, crate::Endian::Big).unwrap();
        assert!(asm32.assemble("ld r3, 8(r4)", 0).is_err());
        assert_eq!(
            asm32.assemble("li r3, 5", 0).unwrap(),
            [0x38, 0x60, 0x00, 0x05]
        );
    }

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
    #[test]
    fn lanai_vax_s390gnu_basics() {
        let cases: &[(Arch, &[u8], &str, usize)] = &[
            (Arch::Lanai, &[0x00, 0x00, 0x00, 0x00], "mov 0x0 , r0", 4),
            (Arch::Lanai, &[0xff], "ld [ 0x00000000 ] , r30", 1),
            (Arch::Lanai, &[0xff, 0xff, 0xff, 0xff], "punt", 4),
            (Arch::Vax, &[0x00], "halt", 1),
            (Arch::Vax, &[0xff], ".word 0xff00", 1),
            (Arch::Vax, &[0x08], "cvtps $0x0, $0x0, $0x0, $0x0", 1),
            (Arch::S390Gnu, &[0x07, 0x00], "invalid", 1),
            (Arch::S390Gnu, &[0x07, 0x00, 0, 0, 0, 0], "nopr", 2),
            (Arch::S390Gnu, &[0x00, 0x00, 0, 0, 0, 0], "invalid", 2),
            (
                Arch::S390Gnu,
                &[0xa7, 0xf4, 0x00, 0x01, 0, 0],
                "j 0x00000002",
                4,
            ),
        ];
        for (arch, bytes, text, size) in cases {
            let insn = decode_one(*arch, bytes, 0).unwrap();
            assert_eq!(insn.text(), *text, "{arch} {bytes:x?}");
            assert_eq!(insn.size(), *size, "{arch} {bytes:x?}");
        }
    }
}

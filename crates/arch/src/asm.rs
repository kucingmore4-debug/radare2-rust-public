//! Minimal assembler for common x86-64 and AArch64 encodings.
//! Branch targets are numeric addresses, not labels. Anything outside the
//! covered set returns an error naming the unsupported piece.

use crate::Arch;
use crate::error::{Error, Result};

pub struct Assembler {
    arch: Arch,
}

fn parse_num(text: &str) -> Result<i64> {
    let t = text.trim().trim_start_matches('#');
    let (neg, t) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let v: i64 = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16)
            .map_err(|_| Error::Assemble(format!("bad number `{}`", text)))?
    } else {
        t.parse()
            .map_err(|_| Error::Assemble(format!("bad number `{}`", text)))?
    };
    Ok(if neg { -v } else { v })
}

fn parse_reg_x86(name: &str) -> Result<(usize, usize)> {
    let n = name.trim().to_ascii_lowercase();
    let table: &[(&str, usize, usize)] = &[
        ("rax", 0, 8),
        ("rcx", 1, 8),
        ("rdx", 2, 8),
        ("rbx", 3, 8),
        ("rsp", 4, 8),
        ("rbp", 5, 8),
        ("rsi", 6, 8),
        ("rdi", 7, 8),
        ("r8", 8, 8),
        ("r9", 9, 8),
        ("r10", 10, 8),
        ("r11", 11, 8),
        ("r12", 12, 8),
        ("r13", 13, 8),
        ("r14", 14, 8),
        ("r15", 15, 8),
        ("eax", 0, 4),
        ("ecx", 1, 4),
        ("edx", 2, 4),
        ("ebx", 3, 4),
        ("esp", 4, 4),
        ("ebp", 5, 4),
        ("esi", 6, 4),
        ("edi", 7, 4),
        ("r8d", 8, 4),
        ("r9d", 9, 4),
        ("r10d", 10, 4),
        ("r11d", 11, 4),
        ("r12d", 12, 4),
        ("r13d", 13, 4),
        ("r14d", 14, 4),
        ("r15d", 15, 4),
        ("ax", 0, 2),
        ("cx", 1, 2),
        ("dx", 2, 2),
        ("bx", 3, 2),
        ("sp", 4, 2),
        ("bp", 5, 2),
        ("si", 6, 2),
        ("di", 7, 2),
        ("al", 0, 1),
        ("cl", 1, 1),
        ("dl", 2, 1),
        ("bl", 3, 1),
        ("spl", 4, 1),
        ("bpl", 5, 1),
        ("sil", 6, 1),
        ("dil", 7, 1),
        ("r8b", 8, 1),
        ("r9b", 9, 1),
        ("r10b", 10, 1),
        ("r11b", 11, 1),
        ("r12b", 12, 1),
        ("r13b", 13, 1),
        ("r14b", 14, 1),
        ("r15b", 15, 1),
    ];
    table
        .iter()
        .find(|(name, _, _)| *name == n)
        .map(|(_, idx, size)| (*idx, *size))
        .ok_or_else(|| Error::Assemble(format!("unknown register `{}`", name)))
}

fn rex(w: bool, r: bool, b: bool) -> u8 {
    0x40 | (u8::from(w) << 3) | (u8::from(r) << 2) | u8::from(b)
}

fn modrm_reg_rm(reg: usize, rm: usize) -> u8 {
    0xc0 | (((reg & 7) as u8) << 3) | ((rm & 7) as u8)
}

impl Assembler {
    pub fn new(arch: Arch) -> Result<Assembler> {
        match arch {
            Arch::X86_64 | Arch::Aarch64 | Arch::Arm | Arch::Wasm => Ok(Assembler { arch }),
            _ => Err(Error::UnsupportedArch(format!(
                "no assembler for {}",
                arch.name()
            ))),
        }
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn assemble(&self, text: &str, addr: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = addr;
        for line in text.split(['\n', ';']) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let bytes = match self.arch {
                Arch::X86_64 => self.assemble_x86_64(line, cur)?,
                Arch::Aarch64 => self.assemble_aarch64(line, cur)?,
                Arch::Arm => self.assemble_arm(line, cur)?,
                Arch::Wasm => crate::wasm::assemble_wasm(line)?,
                _ => unreachable!(),
            };
            cur += bytes.len() as u64;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    fn assemble_x86_64(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        let (mnemonic, rest) = split_mnemonic(line);
        let ops: Vec<&str> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let need = |n: usize| -> Result<()> {
            if ops.len() != n {
                return Err(Error::Assemble(format!(
                    "`{}` takes {} operand(s), got {}",
                    line,
                    n,
                    ops.len()
                )));
            }
            Ok(())
        };
        match mnemonic.as_str() {
            "nop" => {
                need(0)?;
                Ok(vec![0x90])
            }
            "ret" => {
                if ops.is_empty() {
                    Ok(vec![0xc3])
                } else {
                    need(1)?;
                    let imm = parse_num(ops[0])?;
                    Ok(vec![0xc2, imm as u8, (imm >> 8) as u8])
                }
            }
            "int3" => {
                need(0)?;
                Ok(vec![0xcc])
            }
            "int" => {
                need(1)?;
                Ok(vec![0xcd, parse_num(ops[0])? as u8])
            }
            "cdq" | "cwd" => {
                need(0)?;
                Ok(vec![0x99])
            }
            "cbw" | "cwde" => {
                need(0)?;
                Ok(vec![0x98])
            }
            "clc" => {
                need(0)?;
                Ok(vec![0xf8])
            }
            "stc" => {
                need(0)?;
                Ok(vec![0xf9])
            }
            "pushf" => {
                need(0)?;
                Ok(vec![0x9c])
            }
            "popf" => {
                need(0)?;
                Ok(vec![0x9d])
            }
            "inc" | "dec" | "not" | "neg" => {
                need(1)?;
                let (idx, size) = parse_reg_x86(ops[0])?;
                if size != 8 {
                    return Err(Error::Assemble(format!(
                        "`{}` needs a 64-bit register",
                        mnemonic
                    )));
                }
                let ext: u8 = match mnemonic.as_str() {
                    "inc" => 0,
                    "dec" => 1,
                    "not" => 2,
                    _ => 3,
                };
                let mut out = vec![];
                if idx >= 8 {
                    out.push(0x49);
                } else {
                    out.push(0x48);
                }
                // inc/dec use FF /0,/1; not/neg use F7 /2,/3.
                out.push(match mnemonic.as_str() {
                    "inc" | "dec" => 0xff,
                    _ => 0xf7,
                });
                out.push(0xc0 | (ext << 3) | ((idx & 7) as u8));
                Ok(out)
            }
            "xchg" => {
                need(2)?;
                let (dst, dst_size) = parse_reg_x86(ops[0])?;
                let (src, _) = parse_reg_x86(ops[1])?;
                let mut out = vec![];
                if dst_size == 8 || src >= 8 || dst >= 8 {
                    out.push(rex(dst_size == 8, src >= 8, dst >= 8));
                }
                out.push(0x87);
                out.push(modrm_reg_rm(src, dst));
                Ok(out)
            }
            "hlt" => {
                need(0)?;
                Ok(vec![0xf4])
            }
            "syscall" => {
                need(0)?;
                Ok(vec![0x0f, 0x05])
            }
            "leave" => {
                need(0)?;
                Ok(vec![0xc9])
            }
            "push" => {
                need(1)?;
                if let Ok((idx, _)) = parse_reg_x86(ops[0]) {
                    let mut out = vec![];
                    if idx >= 8 {
                        out.push(0x41);
                    }
                    out.push(0x50 + (idx & 7) as u8);
                    return Ok(out);
                }
                let imm = parse_num(ops[0])?;
                if imm >= i8::MIN as i64 && imm <= i8::MAX as i64 {
                    Ok(vec![0x6a, imm as u8])
                } else {
                    let mut out = vec![0x68];
                    out.extend_from_slice(&(imm as i32).to_le_bytes());
                    Ok(out)
                }
            }
            "pop" => {
                need(1)?;
                let (idx, _) = parse_reg_x86(ops[0])?;
                let mut out = vec![];
                if idx >= 8 {
                    out.push(0x41);
                }
                out.push(0x58 + (idx & 7) as u8);
                Ok(out)
            }
            "call" | "jmp" => {
                need(1)?;
                if let Ok((_, _)) = parse_reg_x86(ops[0]) {
                    return Err(Error::Assemble(format!(
                        "indirect {} not supported",
                        mnemonic
                    )));
                }
                let target = parse_num(ops[0])? as u64;
                if mnemonic == "call" {
                    let rel = target.wrapping_sub(addr + 5) as i32 as i64;
                    if rel < i32::MIN as i64 || rel > i32::MAX as i64 {
                        return Err(Error::Assemble("call target out of range".into()));
                    }
                    let mut out = vec![0xe8];
                    out.extend_from_slice(&(rel as i32).to_le_bytes());
                    Ok(out)
                } else {
                    let rel8 = target.wrapping_sub(addr + 2) as i64;
                    if rel8 >= i8::MIN as i64 && rel8 <= i8::MAX as i64 {
                        return Ok(vec![0xeb, rel8 as u8]);
                    }
                    let rel = target.wrapping_sub(addr + 5) as i32 as i64;
                    if rel < i32::MIN as i64 || rel > i32::MAX as i64 {
                        return Err(Error::Assemble("jmp target out of range".into()));
                    }
                    let mut out = vec![0xe9];
                    out.extend_from_slice(&(rel as i32).to_le_bytes());
                    Ok(out)
                }
            }
            "je" | "jne" | "jb" | "jae" | "jbe" | "ja" | "js" | "jns" | "jp" | "jnp" | "jl"
            | "jge" | "jle" | "jg" | "jo" | "jno" => {
                need(1)?;
                let cc: u8 = match mnemonic.as_str() {
                    "jo" => 0,
                    "jno" => 1,
                    "jb" => 2,
                    "jae" => 3,
                    "je" => 4,
                    "jne" => 5,
                    "jbe" => 6,
                    "ja" => 7,
                    "js" => 8,
                    "jns" => 9,
                    "jp" => 10,
                    "jnp" => 11,
                    "jl" => 12,
                    "jge" => 13,
                    "jle" => 14,
                    "jg" => 15,
                    _ => unreachable!(),
                };
                let target = parse_num(ops[0])? as u64;
                let rel8 = target.wrapping_sub(addr + 2) as i64;
                if rel8 >= i8::MIN as i64 && rel8 <= i8::MAX as i64 {
                    return Ok(vec![0x70 + cc, rel8 as u8]);
                }
                let rel = target.wrapping_sub(addr + 6) as i32 as i64;
                if rel < i32::MIN as i64 || rel > i32::MAX as i64 {
                    return Err(Error::Assemble("branch target out of range".into()));
                }
                let mut out = vec![0x0f, 0x80 + cc];
                out.extend_from_slice(&(rel as i32).to_le_bytes());
                Ok(out)
            }
            "mov" | "xor" | "add" | "sub" | "cmp" | "and" | "or" | "test" => {
                need(2)?;
                let (dst, dst_size) = parse_reg_x86(ops[0])?;
                if let Ok((src, _)) = parse_reg_x86(ops[1]) {
                    let base_opcode: u8 = match mnemonic.as_str() {
                        "mov" => 0x89,
                        "xor" => 0x31,
                        "add" => 0x01,
                        "sub" => 0x29,
                        "cmp" => 0x39,
                        "and" => 0x21,
                        "or" => 0x09,
                        "test" => 0x85,
                        _ => unreachable!(),
                    };
                    let opcode = if dst_size == 1 {
                        base_opcode - 1
                    } else {
                        base_opcode
                    };
                    let wide = dst_size == 8;
                    let mut out = vec![];
                    if dst_size == 2 {
                        out.push(0x66);
                    }
                    if wide || src >= 8 || dst >= 8 {
                        out.push(rex(wide, src >= 8, dst >= 8));
                    }
                    out.push(opcode);
                    out.push(modrm_reg_rm(src, dst));
                    return Ok(out);
                }
                // register, immediate
                let imm = parse_num(ops[1])?;
                let (opcode, digit): (u8, u8) = match mnemonic.as_str() {
                    "mov" => {
                        let mut out = vec![];
                        if dst_size == 8 {
                            out.push(rex(true, false, dst >= 8));
                            out.push(0xb8 + (dst & 7) as u8);
                            out.extend_from_slice(&(imm as u64).to_le_bytes());
                        } else if dst_size == 4 {
                            if dst >= 8 {
                                out.push(0x41);
                            }
                            out.push(0xb8 + (dst & 7) as u8);
                            out.extend_from_slice(&(imm as i32).to_le_bytes());
                        } else if dst_size == 2 {
                            out.push(0x66);
                            out.push(0xb8 + (dst & 7) as u8);
                            out.extend_from_slice(&(imm as i16).to_le_bytes());
                        } else {
                            if dst >= 8 {
                                out.push(0x41);
                            }
                            out.push(0xb0 + (dst & 7) as u8);
                            out.push(imm as u8);
                        }
                        return Ok(out);
                    }
                    "add" => (0x83, 0),
                    "or" => (0x83, 1),
                    "adc" => (0x83, 2),
                    "sbb" => (0x83, 3),
                    "and" => (0x83, 4),
                    "sub" => (0x83, 5),
                    "xor" => (0x83, 6),
                    "cmp" => (0x83, 7),
                    "test" => {
                        return Err(Error::Assemble("test with immediate not supported".into()));
                    }
                    _ => unreachable!(),
                };
                let wide = dst_size == 8;
                let mut out = vec![];
                if wide || dst >= 8 {
                    out.push(rex(wide, false, dst >= 8));
                }
                if imm >= i8::MIN as i64 && imm <= i8::MAX as i64 {
                    out.push(opcode);
                    out.push(0xc0 | (digit << 3) | (dst & 7) as u8);
                    out.push(imm as u8);
                } else {
                    out.push(0x81);
                    out.push(0xc0 | (digit << 3) | (dst & 7) as u8);
                    out.extend_from_slice(&(imm as i32).to_le_bytes());
                }
                Ok(out)
            }
            _ => Err(Error::Assemble(format!(
                "unsupported mnemonic `{}`",
                mnemonic
            ))),
        }
    }

    fn assemble_aarch64(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        let (mnemonic, rest) = split_mnemonic(line);
        let ops: Vec<&str> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let need = |n: usize| -> Result<()> {
            if ops.len() != n {
                return Err(Error::Assemble(format!(
                    "`{}` takes {} operand(s), got {}",
                    line,
                    n,
                    ops.len()
                )));
            }
            Ok(())
        };
        let word = |w: u32| w.to_le_bytes().to_vec();
        let reg64 = |name: &str| -> Result<u32> {
            let n = name.trim().to_ascii_lowercase();
            if n == "sp" {
                return Ok(31);
            }
            let num: u32 = n
                .strip_prefix('x')
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::Assemble(format!("unknown register `{}`", name)))?;
            if num > 30 {
                return Err(Error::Assemble(format!("unknown register `{}`", name)));
            }
            Ok(num)
        };
        let reg32 = |name: &str| -> Result<u32> {
            let n = name.trim().to_ascii_lowercase();
            if n == "wsp" {
                return Ok(31);
            }
            let num: u32 = n
                .strip_prefix('w')
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::Assemble(format!("unknown register `{}`", name)))?;
            if num > 30 {
                return Err(Error::Assemble(format!("unknown register `{}`", name)));
            }
            Ok(num)
        };
        match mnemonic.as_str() {
            "nop" => {
                need(0)?;
                Ok(word(0xd503201f))
            }
            "ret" => {
                need(0)?;
                Ok(word(0xd65f03c0))
            }
            "svc" => {
                need(1)?;
                let imm = parse_num(ops[0])?;
                if !(0..=0xffff).contains(&imm) {
                    return Err(Error::Assemble("svc immediate out of range".into()));
                }
                Ok(word(0xd4000001 | ((imm as u32) << 5)))
            }
            "b" | "bl" => {
                need(1)?;
                let target = parse_num(ops[0])? as u64;
                let rel = (target.wrapping_sub(addr) as i64) >> 2;
                if !(-0x200_0000..0x200_0000).contains(&rel) {
                    return Err(Error::Assemble("branch target out of range".into()));
                }
                let base: u32 = if mnemonic == "bl" {
                    0x9400_0000
                } else {
                    0x1400_0000
                };
                Ok(word(base | ((rel as u32) & 0x03ff_ffff)))
            }
            "b.eq" | "b.ne" | "b.hs" | "b.lo" | "b.mi" | "b.pl" | "b.vs" | "b.vc" | "b.hi"
            | "b.ls" | "b.ge" | "b.lt" | "b.gt" | "b.le" | "b.al" => {
                need(1)?;
                let cond: u32 = match mnemonic.as_str() {
                    "b.eq" => 0,
                    "b.ne" => 1,
                    "b.hs" => 2,
                    "b.lo" => 3,
                    "b.mi" => 4,
                    "b.pl" => 5,
                    "b.vs" => 6,
                    "b.vc" => 7,
                    "b.hi" => 8,
                    "b.ls" => 9,
                    "b.ge" => 10,
                    "b.lt" => 11,
                    "b.gt" => 12,
                    "b.le" => 13,
                    "b.al" => 14,
                    _ => unreachable!(),
                };
                let target = parse_num(ops[0])? as u64;
                let rel = (target.wrapping_sub(addr) as i64) >> 2;
                if !(-0x40000..0x40000).contains(&rel) {
                    return Err(Error::Assemble("branch target out of range".into()));
                }
                Ok(word(0x5400_0000 | (((rel as u32) & 0x7_ffff) << 5) | cond))
            }
            "cbz" | "cbnz" => {
                need(2)?;
                let wide = ops[0].trim().starts_with('x');
                let rt = if wide { reg64(ops[0])? } else { reg32(ops[0])? };
                let target = parse_num(ops[1])? as u64;
                let rel = (target.wrapping_sub(addr) as i64) >> 2;
                if !(-0x40000..0x40000).contains(&rel) {
                    return Err(Error::Assemble("branch target out of range".into()));
                }
                let base: u32 = if mnemonic == "cbnz" {
                    0x3500_0000
                } else {
                    0x3400_0000
                };
                Ok(word(
                    base | (u32::from(wide) << 31) | (((rel as u32) & 0x7_ffff) << 5) | rt,
                ))
            }
            "movz" | "movk" | "movn" => {
                need(2)?;
                let wide = ops[0].trim().starts_with('x');
                let rd = if wide { reg64(ops[0])? } else { reg32(ops[0])? };
                let imm = parse_num(ops[1])?;
                if !(0..=0xffff).contains(&imm) {
                    return Err(Error::Assemble("mov immediate out of range".into()));
                }
                let base: u32 = match mnemonic.as_str() {
                    "movz" => 0x5280_0000,
                    "movk" => 0x7280_0000,
                    _ => 0x1280_0000,
                };
                Ok(word(
                    base | (u32::from(wide) << 31) | ((imm as u32) << 5) | rd,
                ))
            }
            "add" | "sub" => {
                need(3)?;
                if ops[2].trim().starts_with('#') || ops[2].trim().starts_with("0x") {
                    let wide = ops[0].trim().starts_with('x');
                    let rd = if wide { reg64(ops[0])? } else { reg32(ops[0])? };
                    let rn = if wide { reg64(ops[1])? } else { reg32(ops[1])? };
                    let imm = parse_num(ops[2])?;
                    if !(0..=0xfff).contains(&imm) {
                        return Err(Error::Assemble("immediate out of range".into()));
                    }
                    let base: u32 = match (mnemonic.as_str(), wide) {
                        ("add", true) => 0x9100_0000,
                        ("add", false) => 0x1100_0000,
                        ("sub", true) => 0xd100_0000,
                        _ => 0x5100_0000,
                    };
                    return Ok(word(base | ((imm as u32) << 10) | (rn << 5) | rd));
                }
                let wide = ops[0].trim().starts_with('x');
                let rd = if wide { reg64(ops[0])? } else { reg32(ops[0])? };
                let rn = if wide { reg64(ops[1])? } else { reg32(ops[1])? };
                let rm = if wide { reg64(ops[2])? } else { reg32(ops[2])? };
                let base: u32 = match (mnemonic.as_str(), wide) {
                    ("add", true) => 0x8b00_0000,
                    ("add", false) => 0x0b00_0000,
                    ("sub", true) => 0xcb00_0000,
                    _ => 0x4b00_0000,
                };
                Ok(word(base | (rm << 16) | (rn << 5) | rd))
            }
            "ldr" | "str" => {
                need(2)?;
                let wide = ops[0].trim().starts_with('x');
                let rt = if wide { reg64(ops[0])? } else { reg32(ops[0])? };
                let mem = ops[1].trim().trim_start_matches('[').trim_end_matches(']');
                let parts: Vec<&str> = mem.split(',').map(str::trim).collect();
                if parts.len() != 2 {
                    return Err(Error::Assemble("ldr/str needs [base, #offset]".into()));
                }
                let rn = reg64(parts[0])?;
                let imm = parse_num(parts[1])?;
                let scale: i64 = if wide { 8 } else { 4 };
                if imm % scale != 0 || !(0..=0xfff * scale).contains(&imm) {
                    return Err(Error::Assemble("load/store offset out of range".into()));
                }
                let base: u32 = match (mnemonic.as_str(), wide) {
                    ("ldr", true) => 0xf940_0000,
                    ("ldr", false) => 0xb940_0000,
                    ("str", true) => 0xf900_0000,
                    _ => 0xb900_0000,
                };
                Ok(word(base | (((imm / scale) as u32) << 10) | (rn << 5) | rt))
            }
            _ => Err(Error::Assemble(format!(
                "unsupported mnemonic `{}`",
                mnemonic
            ))),
        }
    }
    /// ARM32 (A32, condition AL) assembler: the data-processing and
    /// branch subset the reference accepts (`rasm2 -a arm -b 32`).
    fn assemble_arm(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        let (mnemonic, rest) = split_mnemonic(line);
        let ops: Vec<&str> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let need = |n: usize| -> Result<()> {
            if ops.len() != n {
                return Err(Error::Assemble(format!(
                    "`{}` takes {} operand(s), got {}",
                    line,
                    n,
                    ops.len()
                )));
            }
            Ok(())
        };
        let word = |w: u32| w.to_le_bytes().to_vec();
        let reg = |name: &str| -> Result<u32> {
            let n = name.trim().to_ascii_lowercase();
            let num: u32 = match n.as_str() {
                "sp" => 13,
                "lr" => 14,
                "pc" => 15,
                _ => n
                    .strip_prefix('r')
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::Assemble(format!("unknown register `{}`", name)))?,
            };
            if num > 15 {
                return Err(Error::Assemble(format!("unknown register `{}`", name)));
            }
            Ok(num)
        };
        // Is this operand a register (vs an immediate)?
        let as_reg = |op: &str| -> Option<u32> { reg(op).ok() };
        match mnemonic.as_str() {
            "nop" => {
                need(0)?;
                Ok(word(0xe1a0_0000))
            }
            "bx" => {
                need(1)?;
                Ok(word(0xe12f_ff10 | reg(ops[0])?))
            }
            "mov" => {
                need(2)?;
                let rd = reg(ops[0])?;
                if let Some(rm) = as_reg(ops[1]) {
                    Ok(word(0xe1a0_0000 | (rd << 12) | rm))
                } else {
                    let imm = parse_num(ops[1])?;
                    if !(0..=0xff).contains(&imm) {
                        return Err(Error::Assemble(
                            "mov immediate out of range (0..255)".into(),
                        ));
                    }
                    Ok(word(0xe3a0_0000 | (rd << 12) | (imm as u32)))
                }
            }
            "add" | "sub" => {
                need(3)?;
                let rd = reg(ops[0])?;
                let rn = reg(ops[1])?;
                let base: u32 = if mnemonic == "add" {
                    0xe080_0000
                } else {
                    0xe040_0000
                };
                if let Some(rm) = as_reg(ops[2]) {
                    Ok(word(base | (rn << 16) | (rd << 12) | rm))
                } else {
                    let imm = parse_num(ops[2])?;
                    if !(0..=0xfff).contains(&imm) {
                        return Err(Error::Assemble("immediate out of range (0..4095)".into()));
                    }
                    Ok(word(
                        base | 0x0200_0000 | (rn << 16) | (rd << 12) | (imm as u32),
                    ))
                }
            }
            "b" | "bl" => {
                need(1)?;
                let target = parse_num(ops[0])? as u64;
                let rel = (target.wrapping_sub(addr + 8) as i64) >> 2;
                if !(-0x800000..0x800000).contains(&rel) {
                    return Err(Error::Assemble("branch target out of range".into()));
                }
                let base: u32 = if mnemonic == "bl" {
                    0xeb00_0000
                } else {
                    0xea00_0000
                };
                Ok(word(base | ((rel as u32) & 0x00ff_ffff)))
            }
            _ => Err(Error::Assemble(format!(
                "unsupported mnemonic `{}`",
                mnemonic
            ))),
        }
    }
}

fn split_mnemonic(line: &str) -> (String, &str) {
    match line.find(|c: char| c.is_whitespace()) {
        Some(i) => (line[..i].to_ascii_lowercase(), line[i..].trim()),
        None => (line.to_ascii_lowercase(), ""),
    }
}

/// One-line assembly helper.
pub fn assemble(arch: Arch, text: &str, addr: u64) -> Result<Vec<u8>> {
    Assembler::new(arch)?.assemble(text, addr)
}

pub fn supported_mnemonics(arch: Arch) -> &'static [&'static str] {
    match arch {
        Arch::X86_64 => &[
            "nop", "ret", "int3", "int", "hlt", "syscall", "leave", "push", "pop", "call", "jmp",
            "je", "jne", "jb", "jae", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle",
            "jg", "jo", "jno", "mov", "xor", "add", "sub", "cmp", "and", "or", "test", "xchg",
            "inc", "dec", "not", "neg", "cdq", "cwd", "cbw", "cwde", "clc", "stc", "pushf", "popf",
        ],
        Arch::Aarch64 => &[
            "nop", "ret", "svc", "b", "bl", "b.eq", "b.ne", "b.hs", "b.lo", "b.mi", "b.pl", "b.vs",
            "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.al", "cbz", "cbnz", "movz",
            "movk", "movn", "add", "sub", "ldr", "str",
        ],
        Arch::Arm => &["nop", "mov", "add", "sub", "bx", "b", "bl"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_64_roundtrip() {
        let asm = Assembler::new(Arch::X86_64).unwrap();
        let bytes = asm
            .assemble("push rbp; mov rbp, rsp; xor eax, eax; ret", 0x1000)
            .unwrap();
        assert_eq!(bytes, [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3]);
        let bytes = asm.assemble("mov rax, 0x2a", 0x1000).unwrap();
        assert_eq!(bytes, [0x48, 0xb8, 0x2a, 0, 0, 0, 0, 0, 0, 0]);
        let bytes = asm.assemble("call 0x1005", 0x1000).unwrap();
        assert_eq!(bytes, [0xe8, 0x00, 0x00, 0x00, 0x00]);
        let bytes = asm.assemble("je 0x1002", 0x1000).unwrap();
        assert_eq!(bytes, [0x74, 0x00]);
        let bytes = asm.assemble("add rax, 5", 0x1000).unwrap();
        assert_eq!(bytes, [0x48, 0x83, 0xc0, 0x05]);
        let bytes = asm
            .assemble("inc rax; dec rbx; not rcx; neg rdx", 0x1000)
            .unwrap();
        assert_eq!(
            bytes,
            [
                0x48, 0xff, 0xc0, 0x48, 0xff, 0xcb, 0x48, 0xf7, 0xd1, 0x48, 0xf7, 0xda
            ]
        );
        let bytes = asm
            .assemble("xchg rax, rbx; int 0x80; cdq; clc; pushf", 0x1000)
            .unwrap();
        assert_eq!(bytes, [0x48, 0x87, 0xd8, 0xcd, 0x80, 0x99, 0xf8, 0x9c]);
        let bytes = asm.assemble("ret 8", 0x1000).unwrap();
        assert_eq!(bytes, [0xc2, 0x08, 0x00]);
    }

    #[test]
    fn aarch64_roundtrip() {
        let asm = Assembler::new(Arch::Aarch64).unwrap();
        let bytes = asm.assemble("movz x0, #0x2a; ret", 0x1000).unwrap();
        assert_eq!(bytes, [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]);
        let bytes = asm.assemble("b 0x1010", 0x1000).unwrap();
        assert_eq!(bytes, [0x04, 0x00, 0x00, 0x14]);
        let bytes = asm.assemble("add x0, x1, #1", 0x1000).unwrap();
        assert_eq!(bytes, [0x20, 0x04, 0x00, 0x91]);
    }

    #[test]
    fn arm32_roundtrip() {
        // Bytes are exactly what the reference prints for
        // `rasm2 -a arm -b 32 "<insn>"` (assembled at address 0).
        let asm = Assembler::new(Arch::Arm).unwrap();
        let bytes = asm
            .assemble("mov r0, r1; add r0, r1, r2; bx lr; nop", 0)
            .unwrap();
        assert_eq!(
            bytes,
            [
                0x01, 0x00, 0xa0, 0xe1, 0x02, 0x00, 0x81, 0xe0, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00,
                0xa0, 0xe1
            ]
        );
        let bytes = asm.assemble("mov r0, #1", 0).unwrap();
        assert_eq!(bytes, [0x01, 0x00, 0xa0, 0xe3]);
        let bytes = asm.assemble("add r0, r1, #1; sub r2, r3, r4", 0).unwrap();
        assert_eq!(bytes, [0x01, 0x00, 0x81, 0xe2, 0x04, 0x20, 0x43, 0xe0]);
        let bytes = asm.assemble("b 0x1008", 0).unwrap();
        assert_eq!(bytes, [0x00, 0x04, 0x00, 0xea]);
        let bytes = asm.assemble("bl 0x1008", 0).unwrap();
        assert_eq!(bytes, [0x00, 0x04, 0x00, 0xeb]);
        // Assembled bytes disassemble back to the same mnemonics.
        let dis = crate::disassemble(Arch::Arm, &bytes, 0).unwrap();
        assert_eq!(dis[0].mnemonic, "bl");
        assert!(asm.assemble("mov r0, #256", 0).is_err());
        assert!(asm.assemble("bogus", 0).is_err());
    }

    #[test]
    fn assemble_errors() {
        let asm = Assembler::new(Arch::X86_64).unwrap();
        assert!(asm.assemble("bogus", 0x1000).is_err());
        assert!(asm.assemble("mov rax", 0x1000).is_err());
        assert!(asm.assemble("mov foo, rax", 0x1000).is_err());
        assert!(Assembler::new(Arch::Avr).is_err());
    }
}

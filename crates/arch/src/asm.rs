//! Minimal assembler for common x86-64 and AArch64 encodings.
//! Branch targets are numeric addresses, not labels. Anything outside the
//! covered set returns an error naming the unsupported piece.

use crate::Arch;
use crate::error::{Error, Result};

pub struct Assembler {
    arch: Arch,
    bits: u32,
    endian: crate::Endian,
    cpu: Option<String>,
    syntax: Option<String>,
}

/// Temp file removed on drop, in `TMPDIR` (std::env::temp_dir).
struct TempFile(std::path::PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn temp_file(tag: &str) -> Result<TempFile> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    for _ in 0..64 {
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("r_{tag}.{}.{n}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => return Ok(TempFile(path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Assemble(format!("temp file: {e}"))),
        }
    }
    Err(Error::Assemble("temp file: too many collisions".into()))
}
fn run_prog(prog: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<std::process::Output> {
    use std::io::Write;
    // The reference builds a shell command, so a configured program
    // may carry its own flags ("ccache as"); split on whitespace.
    let mut parts = prog.split_whitespace();
    let exe = parts
        .next()
        .ok_or_else(|| Error::Assemble("empty assembler program".into()))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(parts).args(args);
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Assemble(format!("running '{exe}': {e}")))?;
    if let Some(data) = stdin {
        let _ = child.stdin.take().unwrap().write_all(data);
    }
    child
        .wait_with_output()
        .map_err(|e| Error::Assemble(format!("running '{exe}': {e}")))
}
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
/// binutils_as.c: assemble header+watermarks+text, extract the bytes
/// between BEGINMARK and ENDMARK from the first 4096 output bytes.
fn binutils_assemble(
    prog: &str,
    env_override: Option<&str>,
    header: &str,
    opts: &[&str],
    text: &str,
) -> Result<Vec<u8>> {
    let prog = match env_override.and_then(|k| std::env::var(k).ok()) {
        Some(v) if !v.is_empty() => v,
        Some(_) => {
            return Err(Error::Assemble(format!(
                "Please set {} env to define an assembler program",
                env_override.unwrap()
            )));
        }
        None => prog.to_string(),
    };
    let input = temp_file("as")?;
    let output = temp_file("as")?;
    let body = format!("{header}.ascii \"   BEGINMARK\"\n{text}\n.ascii \"ENDMARK\"\n");
    std::fs::write(&input.0, body).map_err(|e| Error::Assemble(e.to_string()))?;
    let mut args: Vec<&str> = opts.to_vec();
    args.push(input.0.to_str().unwrap());
    args.push("-o");
    args.push(output.0.to_str().unwrap());
    // Reference order is `as <opts> <in> -o <out>` via one string;
    // GNU as accepts either, keep opts first as in binutils_as.c
    // (`%s %s %s -o %s` with cmd_opt before ipath).
    let out = run_prog(&prog, &args, None)?;
    if !out.status.success() {
        return Err(Error::Assemble(format!(
            "running: {prog} {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let data = std::fs::read(&output.0).map_err(|e| Error::Assemble(e.to_string()))?;
    let data = &data[..data.len().min(4096)];
    let begin = find_subslice(data, b"BEGINMARK");
    let end = find_subslice(data, b"ENDMARK");
    match (begin, end) {
        (Some(b), Some(e)) if e > b + 9 => Ok(data[b + 9..e].to_vec()),
        _ => Err(Error::Assemble("Cannot find water marks".into())),
    }
}

fn parse_num(text: &str) -> Result<i64> {
    let t = text.trim().trim_start_matches('#').trim_start_matches('+');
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

/// A memory operand `[base]`, `[base+disp]`, `[base-disp]` or
/// `[rip+disp]`. Only a single base register plus displacement is
/// supported (no scaled index); that covers the forms the x86.nz
/// probe exercises.
#[derive(Clone, Copy, Debug)]
enum X86MemBase {
    Reg(usize),
    Rip,
}

#[derive(Clone, Copy, Debug)]
struct X86Mem {
    base: X86MemBase,
    disp: i64,
}

fn parse_x86_mem(text: &str) -> Option<X86Mem> {
    let t = text.trim();
    let inner = t.strip_prefix('[')?.strip_suffix(']')?;
    let inner = inner.trim();
    // `[rip+0x10]`, `[rip-8]`, `[rip]`
    if let Some(rest) = inner.strip_prefix("rip") {
        let disp = parse_mem_disp(rest)?;
        return Some(X86Mem {
            base: X86MemBase::Rip,
            disp,
        });
    }
    // `[rbx]`, `[rbx+8]`, `[rax-0x10]`, `[r8+0x28]`
    let (reg_part, disp_part) = match inner.find(['+', '-']) {
        Some(i) => (&inner[..i], Some(&inner[i..])),
        None => (inner, None),
    };
    let (idx, _) = parse_reg_x86(reg_part.trim()).ok()?;
    let disp = match disp_part {
        Some(d) => parse_mem_disp(d)?,
        None => 0,
    };
    Some(X86Mem {
        base: X86MemBase::Reg(idx),
        disp,
    })
}

fn parse_mem_disp(text: &str) -> Option<i64> {
    let t = text.trim();
    if t.is_empty() {
        return Some(0);
    }
    parse_num(t).ok()
}

/// One operand of an x86 instruction: a register, a memory operand,
/// or an immediate.
#[derive(Clone, Copy, Debug)]
enum X86Op {
    Reg(usize, usize),
    Mem(X86Mem),
    Imm(i64),
}

fn parse_x86_op(text: &str) -> Result<X86Op> {
    let t = text.trim();
    if t.starts_with('[') {
        return parse_x86_mem(t)
            .map(X86Op::Mem)
            .ok_or_else(|| Error::Assemble(format!("bad memory operand `{}`", text)));
    }
    if let Ok((idx, size)) = parse_reg_x86(t) {
        return Ok(X86Op::Reg(idx, size));
    }
    Ok(X86Op::Imm(parse_num(t)?))
}

/// Prefix bytes (0x66 and/or REX) for a ModRM instruction with
/// operand size `size`, reg field `reg` and r/m register `rm`
/// (a register operand, or the base register of a memory operand;
/// `None` for RIP-relative). A REX is emitted when the operand is
/// 64-bit, when either register is extended (r8-r15), and — for
/// 8-bit operands — when a low-byte register that needs REX
/// (spl/bpl/sil/dil) is involved.
fn x86_prefixes(size: usize, reg: usize, rm: Option<usize>) -> Vec<u8> {
    let mut out = vec![];
    if size == 2 {
        out.push(0x66);
    }
    let need_rex = size == 8
        || reg >= 8
        || rm.is_some_and(|r| r >= 8)
        || (size == 1 && (reg >= 4 || rm.is_some_and(|r| r >= 4)));
    if need_rex {
        out.push(rex(size == 8, reg >= 8, rm.is_some_and(|r| r >= 8)));
    }
    out
}

/// The ModRM byte plus any SIB/disp bytes for an r/m operand that is
/// a register (`X86Op::Reg`) or memory (`X86Op::Mem`), with the given
/// reg field. For RIP-relative the displacement is the value as
/// written (nzasm emits it verbatim, no PC adjustment).
fn x86_modrm(reg: usize, rm: X86Op) -> Result<Vec<u8>> {
    match rm {
        X86Op::Reg(idx, _) => Ok(vec![modrm_reg_rm(reg, idx)]),
        X86Op::Mem(mem) => Ok(x86_modrm_mem(reg, mem)),
        X86Op::Imm(_) => Err(Error::Assemble("immediate cannot be an r/m operand".into())),
    }
}

fn x86_modrm_mem(reg: usize, mem: X86Mem) -> Vec<u8> {
    let reg_field = ((reg & 7) as u8) << 3;
    match mem.base {
        X86MemBase::Rip => {
            let mut out = vec![reg_field | 0x05];
            out.extend_from_slice(&(mem.disp as i32).to_le_bytes());
            out
        }
        X86MemBase::Reg(base) => {
            let b = (base & 7) as u8;
            let need_sib = b == 4; // rsp/r12
            let (mode, disp_bytes): (u8, Vec<u8>) = if mem.disp == 0 && b != 5 {
                (0x00, vec![])
            } else if mem.disp >= i8::MIN as i64 && mem.disp <= i8::MAX as i64 {
                (0x40, vec![mem.disp as u8])
            } else {
                (0x80, (mem.disp as i32).to_le_bytes().to_vec())
            };
            let mut out = vec![mode | reg_field | if need_sib { 0x04 } else { b }];
            if need_sib {
                out.push(0x20 | b);
            }
            out.extend_from_slice(&disp_bytes);
            out
        }
    }
}

/// REX.B bit for a memory operand's base register (`false` for RIP).
fn x86_mem_rex_b(mem: X86Mem) -> bool {
    matches!(mem.base, X86MemBase::Reg(b) if b >= 8)
}

/// `op reg, imm` for the ALU mnemonics. `mov` to a 64-bit register
/// uses C7 /0 with a 32-bit immediate when it fits (`mov rax, 5`
/// -> 48 c7 c0) and movabs only otherwise; the accumulator forms
/// (05/2d/3d/...) are used for a non-i8 immediate on eax/rax
/// (`add eax, 0x1234` -> 05); `test` always uses F7 /0 with a
/// full-size immediate (`test rax, 5` -> 48 f7 c0).
fn alu_reg_imm(mnemonic: &str, dst: usize, size: usize, imm: i64, digit: u8) -> Result<Vec<u8>> {
    if mnemonic == "mov" {
        let mut out = vec![];
        if size == 8 {
            out.push(rex(true, false, dst >= 8));
            if imm >= i32::MIN as i64 && imm <= i32::MAX as i64 {
                out.push(0xc7);
                out.push(0xc0 | (dst & 7) as u8);
                out.extend_from_slice(&(imm as i32).to_le_bytes());
            } else {
                out.push(0xb8 + (dst & 7) as u8);
                out.extend_from_slice(&(imm as u64).to_le_bytes());
            }
        } else if size == 4 {
            if dst >= 8 {
                out.push(0x41);
            }
            out.push(0xb8 + (dst & 7) as u8);
            out.extend_from_slice(&(imm as i32).to_le_bytes());
        } else if size == 2 {
            out.push(0x66);
            if dst >= 8 {
                out.push(0x41);
            }
            out.push(0xb8 + (dst & 7) as u8);
            out.extend_from_slice(&(imm as i16).to_le_bytes());
        } else {
            if dst >= 4 {
                out.push(rex(false, false, dst >= 8));
            }
            out.push(0xb0 + (dst & 7) as u8);
            out.push(imm as u8);
        }
        return Ok(out);
    }
    if mnemonic == "test" {
        let mut out = x86_prefixes(size, 0, Some(dst));
        if size == 1 {
            out.push(0xf6);
        } else {
            out.push(0xf7);
        }
        out.push(0xc0 | (dst & 7) as u8);
        match size {
            1 => out.push(imm as u8),
            2 => out.extend_from_slice(&(imm as i16).to_le_bytes()),
            _ => out.extend_from_slice(&(imm as i32).to_le_bytes()),
        }
        return Ok(out);
    }
    if size == 1 {
        let mut out = x86_prefixes(1, 0, Some(dst));
        out.push(0x80);
        out.push(0xc0 | (digit << 3) | (dst & 7) as u8);
        out.push(imm as u8);
        return Ok(out);
    }
    let mut out = x86_prefixes(size, 0, Some(dst));
    if imm >= i8::MIN as i64 && imm <= i8::MAX as i64 {
        out.push(0x83);
        out.push(0xc0 | (digit << 3) | (dst & 7) as u8);
        out.push(imm as u8);
    } else if dst == 0 {
        // Accumulator form: add/or/adc/sbb/and/sub/xor/cmp eax, imm.
        let acc: u8 = match mnemonic {
            "add" => 0x05,
            "or" => 0x0d,
            "adc" => 0x15,
            "sbb" => 0x1d,
            "and" => 0x25,
            "sub" => 0x2d,
            "xor" => 0x35,
            _ => 0x3d,
        };
        out.push(acc);
        if size == 2 {
            out.extend_from_slice(&(imm as i16).to_le_bytes());
        } else {
            out.extend_from_slice(&(imm as i32).to_le_bytes());
        }
    } else {
        out.push(0x81);
        out.push(0xc0 | (digit << 3) | (dst & 7) as u8);
        if size == 2 {
            out.extend_from_slice(&(imm as i16).to_le_bytes());
        } else {
            out.extend_from_slice(&(imm as i32).to_le_bytes());
        }
    }
    Ok(out)
}

/// `op [mem], imm` for the ALU mnemonics. A bare memory operand
/// has no size; nzasm defaults it to 64-bit.
fn alu_mem_imm(mnemonic: &str, mem: X86Mem, imm: i64, digit: u8) -> Result<Vec<u8>> {
    let rm_reg = match mem.base {
        X86MemBase::Reg(b) => Some(b),
        X86MemBase::Rip => None,
    };
    let mut out = x86_prefixes(8, 0, rm_reg);
    match mnemonic {
        "mov" => {
            out.push(0xc7);
            out.extend_from_slice(&x86_modrm(0, X86Op::Mem(mem))?);
            out.extend_from_slice(&(imm as i32).to_le_bytes());
        }
        "test" => {
            out.push(0xf7);
            out.extend_from_slice(&x86_modrm(0, X86Op::Mem(mem))?);
            out.extend_from_slice(&(imm as i32).to_le_bytes());
        }
        _ => {
            if imm >= i8::MIN as i64 && imm <= i8::MAX as i64 {
                out.push(0x83);
                out.extend_from_slice(&x86_modrm(digit as usize, X86Op::Mem(mem))?);
                out.push(imm as u8);
            } else {
                out.push(0x81);
                out.extend_from_slice(&x86_modrm(digit as usize, X86Op::Mem(mem))?);
                out.extend_from_slice(&(imm as i32).to_le_bytes());
            }
        }
    }
    Ok(out)
}

impl Assembler {
    pub fn new(arch: Arch) -> Result<Assembler> {
        Self::with_bits_endian(arch, arch.bits() as u32, arch.endian())
    }

    pub fn with_bits_endian(arch: Arch, bits: u32, endian: crate::Endian) -> Result<Assembler> {
        Self::with_cpu_syntax(arch, bits, endian, None, None)
    }

    pub fn with_cpu_syntax(
        arch: Arch,
        bits: u32,
        endian: crate::Endian,
        cpu: Option<String>,
        syntax: Option<String>,
    ) -> Result<Assembler> {
        match arch {
            Arch::X86_64
            | Arch::Aarch64
            | Arch::Arm
            | Arch::Wasm
            | Arch::PpcNz
            | Arch::AnyAs
            | Arch::AnyVasm
            | Arch::X86Nasm
            | Arch::X86Nz
            | Arch::Bf => Ok(Assembler {
                arch,
                bits,
                endian,
                cpu,
                syntax,
            }),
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
            // The reference (libr/asm/asm.c, `r_asm_assemble_link`)
            // skips leading IS_SEPARATOR characters on every token
            // (space/tab/CR, ',', ';', ':', '[', ']', '(', ')',
            // '{', '}'), so a line of only separators is skipped
            // silently and assembles to nothing.
            let line = line
                .trim_start_matches(|c: char| {
                    matches!(
                        c,
                        ' ' | '\t'
                            | '\n'
                            | '\r'
                            | ','
                            | ';'
                            | ':'
                            | '['
                            | ']'
                            | '('
                            | ')'
                            | '{'
                            | '}'
                    )
                })
                .trim();
            let external = matches!(self.arch, Arch::AnyAs | Arch::AnyVasm | Arch::X86Nasm);
            if line.is_empty() || (!external && (line.starts_with('#') || line.starts_with("//"))) {
                continue;
            }
            let bytes = match self.arch {
                Arch::X86_64 => self.assemble_x86_64(line, cur)?,
                Arch::Aarch64 => self.assemble_aarch64(line, cur)?,
                Arch::Arm => self.assemble_arm(line, cur)?,
                Arch::Wasm => crate::wasm::assemble_wasm(line)?,
                Arch::PpcNz => self.assemble_ppc_nz(line, cur)?,
                Arch::AnyAs => self.assemble_any_as(line, cur)?,
                Arch::AnyVasm => self.assemble_any_vasm(line, cur)?,
                Arch::X86Nasm => self.assemble_x86_nasm(line, cur)?,
                Arch::X86Nz => self.assemble_x86_nz(line, cur)?,
                Arch::Bf => assemble_bf(line)?,
                _ => unreachable!(),
            };
            cur += bytes.len() as u64;
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    /// any.as (libr/arch/p/any_as/plugin.c): delegate to the system
    /// GNU/LLVM assembler selected by cpu/bits/endian/syntax.
    fn assemble_any_as(&self, line: &str, _addr: u64) -> Result<Vec<u8>> {
        let gas = std::env::var("RASM2_AS").unwrap_or_else(|_| "as".into());
        let cpu = self.cpu.as_deref().unwrap_or("x86");
        let big = self.endian == crate::Endian::Big;
        match cpu {
            "ppc" => {
                let a = format!("-a{}", self.bits);
                let opts = ["-mregnames", a.as_str(), if big { "-be" } else { "-le" }];
                binutils_assemble(&gas, Some("R2_PPC_AS"), "", &opts, line)
            }
            "arm" => {
                let env = if self.bits == 64 {
                    "R2_ARM64_AS"
                } else {
                    "R2_ARM32_AS"
                };
                let mut opts: Vec<&str> = Vec::new();
                if self.bits == 16 {
                    opts.push("-mthumb");
                }
                opts.push(if big { "-EB" } else { "-EL" });
                let header = if self.bits <= 32 {
                    ".syntax unified\n"
                } else {
                    ""
                };
                binutils_assemble(&gas, Some(env), header, &opts, line)
            }
            "gas" => {
                let body = format!("BITS {}\nORG 0x{_addr:x}\n{line}\n", self.bits);
                let out = run_prog(
                    "gas",
                    &["/dev/stdin", "-o", "/dev/stdout"],
                    Some(body.as_bytes()),
                )?;
                if out.stdout.is_empty() {
                    return Err(Error::Assemble("running 'gas'".into()));
                }
                Ok(out.stdout)
            }
            "x86" => {
                let syntax = match self.syntax.as_deref() {
                    Some("att") => ".att_syntax\n",
                    Some("intel") | None => ".intel_syntax noprefix\n",
                    Some(_) => "",
                };
                let header = format!("{syntax}.code{}\n", self.bits);
                binutils_assemble(&gas, None, &header, &[], line)
            }
            _ => {
                // Generic path: assemble to a.out, extract .text with
                // rabin2 (reference shells out the same way).
                let dir = temp_file("asdir")?;
                let _ = std::fs::remove_file(&dir.0);
                std::fs::create_dir(&dir.0).map_err(|e| Error::Assemble(e.to_string()))?;
                let aout = dir.0.join("a.out");
                let aout_s = aout.to_str().unwrap().to_string();
                let out = run_prog(
                    &gas,
                    &["-o", &aout_s, "/dev/stdin"],
                    Some(format!("{line}\n").as_bytes()),
                )?;
                let result = if out.status.success() {
                    let r = run_prog("rabin2", &["-rO", "d/S/*text", &aout_s], None)?;
                    if r.stdout.is_empty() {
                        Err(Error::Assemble("any.as: empty .text".into()))
                    } else {
                        Ok(r.stdout)
                    }
                } else {
                    Err(Error::Assemble(format!(
                        "running: {gas} {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )))
                };
                let _ = std::fs::remove_dir_all(&dir.0);
                result
            }
        }
    }

    /// any.vasm (libr/arch/p/any_vasm/plugin.c): `r2pm -r
    /// vasm<cpu>_std -Fbin -quiet -o /dev/stdout /dev/stdin`.
    fn assemble_any_vasm(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        let cpu = self.cpu.as_deref().unwrap_or("x86");
        if cpu.is_empty()
            || !cpu
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(Error::Assemble(format!("bad cpu `{cpu}`")));
        }
        let prog = format!("vasm{cpu}_std");
        let body = format!(".org 0x{addr:x}\n{line}\n");
        let out = run_prog(
            "r2pm",
            &[
                "-r",
                &prog,
                "-Fbin",
                "-quiet",
                "-o",
                "/dev/stdout",
                "/dev/stdin",
            ],
            Some(body.as_bytes()),
        )?;
        if out.stdout.is_empty() {
            return Err(Error::Assemble(format!("running '{prog}'")));
        }
        Ok(out.stdout)
    }

    /// x86.nz (libr/arch/p/x86_nz/plugin.c): encode-only hand-written
    /// assembler (nzasm.c, 7,316 lines). It assembles the same x86
    /// machine code as the x86_64 encoder, so the common subset is
    /// routed there; nzasm's per-mnemonic quirks (bare REX prefixes,
    /// BMI1/BMI2, FPU/MMX/SSE forms) are not reproduced yet.
    fn assemble_x86_nz(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        self.assemble_x86_64(line, addr)
    }
    /// x86.nasm (libr/arch/p/x86_nasm/plugin.c): intel syntax only,
    /// xmmword/ymmword/zmmword stripped, 512-byte output cap.
    fn assemble_x86_nasm(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        if let Some(s) = self.syntax.as_deref()
            && s != "intel"
        {
            return Err(Error::Assemble(
                "asm.x86.nasm only support intel syntax".into(),
            ));
        }
        let clean = line
            .replace("xmmword ", "")
            .replace("ymmword ", "")
            .replace("zmmword ", "");
        let input = temp_file("nasm")?;
        let output = temp_file("nasm")?;
        let body = format!("[BITS {}]\nORG 0x{addr:x}\n{clean}\n", self.bits);
        std::fs::write(&input.0, body).map_err(|e| Error::Assemble(e.to_string()))?;
        let out = run_prog(
            "nasm",
            &[input.0.to_str().unwrap(), "-o", output.0.to_str().unwrap()],
            None,
        )?;
        if !out.status.success() {
            return Err(Error::Assemble("running 'nasm'".into()));
        }
        let data = std::fs::read(&output.0).map_err(|e| Error::Assemble(e.to_string()))?;
        let data = data[..data.len().min(512)].to_vec();
        if data.is_empty() {
            return Err(Error::Assemble("running 'nasm'".into()));
        }
        Ok(data)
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
            "cdq" => {
                need(0)?;
                Ok(vec![0x99])
            }
            // nzasm quirk (verified against the reference probe):
            // `cwd`/`cbw` assemble with a 0x66 prefix, while
            // `cdq`/`cwde` do not.
            "cwd" => {
                need(0)?;
                Ok(vec![0x66, 0x99])
            }
            "cbw" => {
                need(0)?;
                Ok(vec![0x66, 0x98])
            }
            "cwde" => {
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
            // nzasm quirk (verified against the reference probe):
            // `pushf`/`popf` assemble with a 0x66 prefix.
            "pushf" => {
                need(0)?;
                Ok(vec![0x66, 0x9c])
            }
            "popf" => {
                need(0)?;
                Ok(vec![0x66, 0x9d])
            }
            "inc" | "dec" | "not" | "neg" => {
                need(1)?;
                let op = parse_x86_op(ops[0])?;
                // A bare memory operand has no size; nzasm
                // defaults it to 64-bit (`inc [rax]` -> 48 ff 00).
                let size = match op {
                    X86Op::Reg(_, s) => s,
                    X86Op::Mem(_) => 8,
                    X86Op::Imm(_) => {
                        return Err(Error::Assemble(format!(
                            "`{}` needs a register or memory operand",
                            mnemonic
                        )));
                    }
                };
                let ext: u8 = match mnemonic.as_str() {
                    "inc" => 0,
                    "dec" => 1,
                    "not" => 2,
                    _ => 3,
                };
                // 8-bit uses FE/F6, wider uses FF/F7.
                let opcode = if size == 1 {
                    match mnemonic.as_str() {
                        "inc" | "dec" => 0xfe,
                        _ => 0xf6,
                    }
                } else {
                    match mnemonic.as_str() {
                        "inc" | "dec" => 0xff,
                        _ => 0xf7,
                    }
                };
                let rm_reg = match op {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(m) => match m.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let mut out = x86_prefixes(size, 0, rm_reg);
                out.push(opcode);
                out.extend_from_slice(&x86_modrm(ext as usize, op)?);
                Ok(out)
            }
            "xchg" => {
                need(2)?;
                let dst = parse_x86_op(ops[0])?;
                let X86Op::Reg(src, src_size) = parse_x86_op(ops[1])? else {
                    return Err(Error::Assemble("`xchg` needs a register source".into()));
                };
                let (dst_idx, dst_size) = match dst {
                    X86Op::Reg(idx, size) => (Some(idx), size),
                    X86Op::Mem(_) => (None, 8),
                    X86Op::Imm(_) => {
                        return Err(Error::Assemble(
                            "`xchg` needs a register or memory destination".into(),
                        ));
                    }
                };
                if dst_size != src_size {
                    return Err(Error::Assemble("`xchg` operands must match in size".into()));
                }
                // Accumulator form: `xchg eax, ebx` -> 93,
                // `xchg rax, rbx` -> 48 93.
                if let Some(d) = dst_idx
                    && dst_size != 1
                {
                    let other = if d == 0 {
                        src
                    } else if src == 0 {
                        d
                    } else {
                        usize::MAX
                    };
                    if other != usize::MAX {
                        let mut out = vec![];
                        if dst_size == 2 {
                            out.push(0x66);
                        }
                        if dst_size == 8 || other >= 8 {
                            out.push(rex(dst_size == 8, false, other >= 8));
                        }
                        out.push(0x90 + (other & 7) as u8);
                        return Ok(out);
                    }
                }
                let rm_reg = match dst {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(m) => match m.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let opcode = if dst_size == 1 { 0x86 } else { 0x87 };
                let mut out = x86_prefixes(dst_size, src, rm_reg);
                out.push(opcode);
                out.extend_from_slice(&x86_modrm(src, dst)?);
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
                if let Some(mem) = parse_x86_mem(ops[0]) {
                    // `push` is implicitly 64-bit: no REX.W, only
                    // REX.B for an extended base register.
                    let mut out = vec![];
                    if x86_mem_rex_b(mem) {
                        out.push(0x41);
                    }
                    out.push(0xff);
                    out.extend_from_slice(&x86_modrm(6, X86Op::Mem(mem))?);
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
                if let Ok((idx, _)) = parse_reg_x86(ops[0]) {
                    let mut out = vec![];
                    if idx >= 8 {
                        out.push(0x41);
                    }
                    out.push(0x58 + (idx & 7) as u8);
                    return Ok(out);
                }
                if let Some(mem) = parse_x86_mem(ops[0]) {
                    // Like `push`: implicitly 64-bit, no REX.W.
                    let mut out = vec![];
                    if x86_mem_rex_b(mem) {
                        out.push(0x41);
                    }
                    out.push(0x8f);
                    out.extend_from_slice(&x86_modrm(0, X86Op::Mem(mem))?);
                    return Ok(out);
                }
                Err(Error::Assemble(format!("unknown register `{}`", ops[0])))
            }
            "call" | "jmp" => {
                need(1)?;
                // Indirect: `jmp rax` -> ff e0, `call [rax]` -> ff 10.
                // Implicitly 64-bit, so no REX.W, only REX.B for an
                // extended register or base.
                let ext: u8 = if mnemonic == "call" { 2 } else { 4 };
                if let Ok((idx, _)) = parse_reg_x86(ops[0]) {
                    let mut out = vec![];
                    if idx >= 8 {
                        out.push(0x41);
                    }
                    out.push(0xff);
                    out.push(modrm_reg_rm(ext as usize, idx));
                    return Ok(out);
                }
                if let Some(mem) = parse_x86_mem(ops[0]) {
                    let mut out = vec![];
                    if x86_mem_rex_b(mem) {
                        out.push(0x41);
                    }
                    out.push(0xff);
                    out.extend_from_slice(&x86_modrm(ext as usize, X86Op::Mem(mem))?);
                    return Ok(out);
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
            "mov" | "xor" | "add" | "sub" | "cmp" | "and" | "or" | "test" | "adc" | "sbb" => {
                need(2)?;
                let dst = parse_x86_op(ops[0])?;
                let src = parse_x86_op(ops[1])?;
                // Group digit for the 83/81 immediate forms.
                let digit: u8 = match mnemonic.as_str() {
                    "add" => 0,
                    "or" => 1,
                    "adc" => 2,
                    "sbb" => 3,
                    "and" => 4,
                    "sub" => 5,
                    "xor" => 6,
                    _ => 7,
                };
                // Opcode pairs (r/m,r) and (r,r/m) for the
                // register/memory forms.
                let (op_rm_r, op_r_rm): (u8, u8) = match mnemonic.as_str() {
                    "mov" => (0x89, 0x8b),
                    "add" => (0x01, 0x03),
                    "or" => (0x09, 0x0b),
                    "adc" => (0x11, 0x13),
                    "sbb" => (0x19, 0x1b),
                    "and" => (0x21, 0x23),
                    "sub" => (0x29, 0x2b),
                    "xor" => (0x31, 0x33),
                    "cmp" => (0x39, 0x3b),
                    _ => (0x85, 0x85),
                };
                match (dst, src) {
                    (X86Op::Reg(d, dsize), X86Op::Reg(s, _)) => {
                        let opcode = if dsize == 1 { op_rm_r - 1 } else { op_rm_r };
                        let mut out = vec![];
                        if dsize == 2 {
                            out.push(0x66);
                        }
                        // nzasm quirk (verified against the
                        // reference probe): a 32-bit `mov`
                        // reg,reg carries a bare REX byte
                        // (`mov eax, ebx` -> 40 89 d8).
                        if mnemonic == "mov" && dsize == 4 {
                            out.push(rex(false, s >= 8, d >= 8));
                        } else if dsize == 8
                            || s >= 8
                            || d >= 8
                            || (dsize == 1 && (s >= 4 || d >= 4))
                        {
                            out.push(rex(dsize == 8, s >= 8, d >= 8));
                        }
                        out.push(opcode);
                        out.push(modrm_reg_rm(s, d));
                        Ok(out)
                    }
                    (X86Op::Reg(d, dsize), X86Op::Mem(mem)) => {
                        let opcode = if dsize == 1 { op_r_rm - 1 } else { op_r_rm };
                        let rm_reg = match mem.base {
                            X86MemBase::Reg(b) => Some(b),
                            X86MemBase::Rip => None,
                        };
                        let mut out = x86_prefixes(dsize, d, rm_reg);
                        out.push(opcode);
                        out.extend_from_slice(&x86_modrm(d, X86Op::Mem(mem))?);
                        Ok(out)
                    }
                    (X86Op::Mem(mem), X86Op::Reg(s, ssize)) => {
                        let opcode = if ssize == 1 { op_rm_r - 1 } else { op_rm_r };
                        let rm_reg = match mem.base {
                            X86MemBase::Reg(b) => Some(b),
                            X86MemBase::Rip => None,
                        };
                        let mut out = x86_prefixes(ssize, s, rm_reg);
                        out.push(opcode);
                        out.extend_from_slice(&x86_modrm(s, X86Op::Mem(mem))?);
                        Ok(out)
                    }
                    (X86Op::Reg(d, dsize), X86Op::Imm(imm)) => {
                        alu_reg_imm(&mnemonic, d, dsize, imm, digit)
                    }
                    (X86Op::Mem(mem), X86Op::Imm(imm)) => {
                        // A bare memory destination has no size;
                        // nzasm defaults it to 64-bit.
                        alu_mem_imm(&mnemonic, mem, imm, digit)
                    }
                    _ => Err(Error::Assemble(format!(
                        "`{}` cannot take these operands",
                        mnemonic
                    ))),
                }
            }
            "shl" | "sal" | "shr" | "sar" | "rol" | "ror" => {
                need(2)?;
                let op = parse_x86_op(ops[0])?;
                let (size, rm_reg) = match op {
                    X86Op::Reg(idx, s) => (s, Some(idx)),
                    X86Op::Mem(mem) => (
                        8,
                        match mem.base {
                            X86MemBase::Reg(b) => Some(b),
                            X86MemBase::Rip => None,
                        },
                    ),
                    X86Op::Imm(_) => {
                        return Err(Error::Assemble(
                            "shift needs a register or memory operand".into(),
                        ));
                    }
                };
                let ext: u8 = match mnemonic.as_str() {
                    "rol" => 0,
                    "ror" => 1,
                    "shl" | "sal" => 4,
                    "shr" => 5,
                    _ => 7,
                };
                let mut out = x86_prefixes(size, 0, rm_reg);
                if ops[1] == "cl" {
                    out.push(if size == 1 { 0xd2 } else { 0xd3 });
                    out.extend_from_slice(&x86_modrm(ext as usize, op)?);
                } else {
                    let count = parse_num(ops[1])?;
                    if count == 1 {
                        out.push(if size == 1 { 0xd0 } else { 0xd1 });
                        out.extend_from_slice(&x86_modrm(ext as usize, op)?);
                    } else {
                        out.push(if size == 1 { 0xc0 } else { 0xc1 });
                        out.extend_from_slice(&x86_modrm(ext as usize, op)?);
                        out.push(count as u8);
                    }
                }
                Ok(out)
            }
            "lea" => {
                need(2)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                if dsize == 1 {
                    return Err(Error::Assemble(
                        "`lea` needs a 16/32/64-bit register".into(),
                    ));
                }
                let mem = parse_x86_mem(ops[1])
                    .ok_or_else(|| Error::Assemble("`lea` needs a memory operand".into()))?;
                let rm_reg = match mem.base {
                    X86MemBase::Reg(b) => Some(b),
                    X86MemBase::Rip => None,
                };
                let mut out = x86_prefixes(dsize, d, rm_reg);
                out.push(0x8d);
                out.extend_from_slice(&x86_modrm(d, X86Op::Mem(mem))?);
                Ok(out)
            }
            "imul" => {
                if ops.len() == 1 {
                    // One-operand form: F7 /5.
                    let op = parse_x86_op(ops[0])?;
                    let (size, rm_reg) = match op {
                        X86Op::Reg(idx, s) => (s, Some(idx)),
                        X86Op::Mem(mem) => (
                            8,
                            match mem.base {
                                X86MemBase::Reg(b) => Some(b),
                                X86MemBase::Rip => None,
                            },
                        ),
                        X86Op::Imm(_) => {
                            return Err(Error::Assemble(
                                "`imul` needs a register or memory operand".into(),
                            ));
                        }
                    };
                    let mut out = x86_prefixes(size, 0, rm_reg);
                    out.push(if size == 1 { 0xf6 } else { 0xf7 });
                    out.extend_from_slice(&x86_modrm(5, op)?);
                    return Ok(out);
                }
                need(2)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                let src = parse_x86_op(ops[1])?;
                if ops.len() == 3 {
                    // Three-operand form: 6B /r ib or 69 /r id.
                    let imm = parse_num(ops[2])?;
                    let rm_reg = match src {
                        X86Op::Reg(idx, _) => Some(idx),
                        X86Op::Mem(mem) => match mem.base {
                            X86MemBase::Reg(b) => Some(b),
                            X86MemBase::Rip => None,
                        },
                        X86Op::Imm(_) => None,
                    };
                    let mut out = x86_prefixes(dsize, d, rm_reg);
                    if imm >= i8::MIN as i64 && imm <= i8::MAX as i64 {
                        out.push(0x6b);
                        out.extend_from_slice(&x86_modrm(d, src)?);
                        out.push(imm as u8);
                    } else {
                        out.push(0x69);
                        out.extend_from_slice(&x86_modrm(d, src)?);
                        out.extend_from_slice(&(imm as i32).to_le_bytes());
                    }
                    return Ok(out);
                }
                // Two-operand form: 0F AF /r.
                let rm_reg = match src {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let mut out = x86_prefixes(dsize, d, rm_reg);
                out.push(0x0f);
                out.push(0xaf);
                out.extend_from_slice(&x86_modrm(d, src)?);
                Ok(out)
            }
            "mul" | "div" | "idiv" => {
                need(1)?;
                let op = parse_x86_op(ops[0])?;
                let (size, rm_reg) = match op {
                    X86Op::Reg(idx, s) => (s, Some(idx)),
                    X86Op::Mem(mem) => (
                        8,
                        match mem.base {
                            X86MemBase::Reg(b) => Some(b),
                            X86MemBase::Rip => None,
                        },
                    ),
                    X86Op::Imm(_) => {
                        return Err(Error::Assemble(format!(
                            "`{}` needs a register or memory operand",
                            mnemonic
                        )));
                    }
                };
                let ext: u8 = match mnemonic.as_str() {
                    "mul" => 4,
                    "div" => 6,
                    _ => 7,
                };
                let mut out = x86_prefixes(size, 0, rm_reg);
                out.push(if size == 1 { 0xf6 } else { 0xf7 });
                out.extend_from_slice(&x86_modrm(ext as usize, op)?);
                Ok(out)
            }
            "cdqe" => {
                need(0)?;
                Ok(vec![0x48, 0x98])
            }
            "cqo" => {
                need(0)?;
                Ok(vec![0x48, 0x99])
            }
            "seto" | "setno" | "setb" | "setc" | "setae" | "setnc" | "sete" | "setz" | "setne"
            | "setnz" | "setbe" | "setna" | "seta" | "setnbe" | "sets" | "setns" | "setp"
            | "setpe" | "setnp" | "setpo" | "setl" | "setnge" | "setge" | "setnl" | "setle"
            | "setng" | "setg" | "setnle" => {
                need(1)?;
                let cc: u8 = match mnemonic.as_str() {
                    "seto" => 0,
                    "setno" => 1,
                    "setb" | "setc" => 2,
                    "setae" | "setnc" => 3,
                    "sete" | "setz" => 4,
                    "setne" | "setnz" => 5,
                    "setbe" | "setna" => 6,
                    "seta" | "setnbe" => 7,
                    "sets" => 8,
                    "setns" => 9,
                    "setp" | "setpe" => 10,
                    "setnp" | "setpo" => 11,
                    "setl" | "setnge" => 12,
                    "setge" | "setnl" => 13,
                    "setle" | "setng" => 14,
                    _ => 15,
                };
                let op = parse_x86_op(ops[0])?;
                let rm_reg = match op {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let mut out = x86_prefixes(1, 0, rm_reg);
                out.push(0x0f);
                out.push(0x90 + cc);
                out.extend_from_slice(&x86_modrm(0, op)?);
                Ok(out)
            }
            "movzx" | "movsx" => {
                need(2)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                if dsize == 1 {
                    return Err(Error::Assemble(format!(
                        "`{}` needs a 16/32/64-bit destination",
                        mnemonic
                    )));
                }
                let (s, ssize) = parse_reg_x86(ops[1])?;
                if ssize != 1 && ssize != 2 {
                    return Err(Error::Assemble(format!(
                        "`{}` needs an 8/16-bit source",
                        mnemonic
                    )));
                }
                let opcode: u8 = match (mnemonic.as_str(), ssize) {
                    ("movzx", 1) => 0xb6,
                    ("movzx", _) => 0xb7,
                    ("movsx", 1) => 0xbe,
                    _ => 0xbf,
                };
                let mut out = x86_prefixes(dsize, d, Some(s));
                out.push(0x0f);
                out.push(opcode);
                out.push(modrm_reg_rm(d, s));
                Ok(out)
            }
            "bswap" => {
                need(1)?;
                let (idx, size) = parse_reg_x86(ops[0])?;
                if size == 1 || size == 2 {
                    return Err(Error::Assemble("`bswap` needs a 32/64-bit register".into()));
                }
                let mut out = vec![];
                if size == 8 || idx >= 8 {
                    out.push(rex(size == 8, false, idx >= 8));
                }
                out.push(0x0f);
                out.push(0xc8 + (idx & 7) as u8);
                Ok(out)
            }
            "cmpxchg" | "xadd" => {
                need(2)?;
                let dst = parse_x86_op(ops[0])?;
                let X86Op::Reg(s, ssize) = parse_x86_op(ops[1])? else {
                    return Err(Error::Assemble(format!(
                        "`{}` needs a register source",
                        mnemonic
                    )));
                };
                let size = match dst {
                    X86Op::Reg(_, s) => {
                        if s != ssize {
                            return Err(Error::Assemble(format!(
                                "`{}` operands must match in size",
                                mnemonic
                            )));
                        }
                        s
                    }
                    X86Op::Mem(_) => ssize,
                    X86Op::Imm(_) => {
                        return Err(Error::Assemble(format!(
                            "`{}` needs a register or memory destination",
                            mnemonic
                        )));
                    }
                };
                let rm_reg = match dst {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let opcode: u8 = match (mnemonic.as_str(), size == 1) {
                    ("cmpxchg", true) => 0xb0,
                    ("cmpxchg", false) => 0xb1,
                    (_, true) => 0xc0,
                    (_, false) => 0xc1,
                };
                let mut out = x86_prefixes(size, s, rm_reg);
                out.push(0x0f);
                out.push(opcode);
                out.extend_from_slice(&x86_modrm(s, dst)?);
                Ok(out)
            }
            "loop" => {
                // nzasm truncates the rel8 instead of range-checking
                // it (`loop 0x1000` at address 0 -> e2 fe).
                need(1)?;
                let target = parse_num(ops[0])? as u64;
                let rel8 = target.wrapping_sub(addr + 2) as i64;
                Ok(vec![0xe2, rel8 as u8])
            }
            "jcxz" => {
                // Correct encoding is E3 rel8. The reference's
                // nzasm emits garbage here (0f f3 fa 0f 00 00);
                // that mis-encode is not reproduced.
                need(1)?;
                let target = parse_num(ops[0])? as u64;
                let rel8 = target.wrapping_sub(addr + 2) as i64;
                if rel8 < i8::MIN as i64 || rel8 > i8::MAX as i64 {
                    return Err(Error::Assemble("jcxz target out of range".into()));
                }
                Ok(vec![0xe3, rel8 as u8])
            }
            "enter" => {
                need(2)?;
                let frame = parse_num(ops[0])?;
                let level = parse_num(ops[1])?;
                Ok(vec![0xc8, frame as u8, (frame >> 8) as u8, level as u8])
            }
            "cld" => {
                need(0)?;
                Ok(vec![0xfc])
            }
            "std" => {
                need(0)?;
                Ok(vec![0xfd])
            }
            "cli" => {
                need(0)?;
                Ok(vec![0xfa])
            }
            "sti" => {
                need(0)?;
                Ok(vec![0xfb])
            }
            "cmc" => {
                need(0)?;
                Ok(vec![0xf5])
            }
            "lahf" => {
                need(0)?;
                Ok(vec![0x9f])
            }
            "sahf" => {
                need(0)?;
                Ok(vec![0x9e])
            }
            "retf" => {
                need(0)?;
                Ok(vec![0xcb])
            }
            "lzcnt" | "tzcnt" | "bsr" | "bsf" => {
                need(2)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                let src = parse_x86_op(ops[1])?;
                let rm_reg = match src {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let opcode: u8 = match mnemonic.as_str() {
                    "bsr" | "lzcnt" => 0xbd,
                    _ => 0xbc,
                };
                let mut out = vec![];
                if mnemonic == "lzcnt" || mnemonic == "tzcnt" {
                    out.push(0xf3);
                }
                out.extend_from_slice(&x86_prefixes(dsize, d, rm_reg));
                out.push(0x0f);
                out.push(opcode);
                out.extend_from_slice(&x86_modrm(d, src)?);
                Ok(out)
            }
            "fadd" => {
                need(2)?;
                // Only `fadd st0, st(i)` is supported.
                if ops[0] != "st0" {
                    return Err(Error::Assemble(
                        "`fadd` needs `st0` as the destination".into(),
                    ));
                }
                let idx: u8 = ops[1]
                    .strip_prefix("st")
                    .and_then(|s| s.parse().ok())
                    .filter(|&i| i <= 7)
                    .ok_or_else(|| Error::Assemble("`fadd` needs `st0`..`st7`".into()))?;
                Ok(vec![0xd8, 0xc0 + idx])
            }
            "shlx" | "sarx" | "shrx" | "andn" | "bextr" => {
                need(3)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                let (s1, _) = parse_reg_x86(ops[1])?;
                let src2 = parse_x86_op(ops[2])?;
                // VEX-encoded BMI1/BMI2, emitted per the ISA (not
                // nzasm's swapped-operand form for shlx/sarx/shrx/
                // bextr — see docs/decisions.md; those four stay
                // probe misses until the quirk is decided).
                let (opcode, pp): (u8, u8) = match mnemonic.as_str() {
                    "shlx" => (0xf7, 1),
                    "sarx" => (0xf7, 2),
                    "shrx" => (0xf7, 3),
                    "andn" => (0xf2, 0),
                    _ => (0xf7, 0),
                };
                let rm_reg = match src2 {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let rm_ext = rm_reg.is_some_and(|r| r >= 8);
                let byte2: u8 = (u8::from(d < 8) << 7) | (1 << 6) | (u8::from(!rm_ext) << 5) | 0x02;
                let byte3: u8 = (u8::from(dsize == 8) << 7) | (((!s1) & 0xf) as u8) << 3 | pp;
                let mut out = vec![0xc4, byte2, byte3, opcode];
                out.extend_from_slice(&x86_modrm(d, src2)?);
                Ok(out)
            }
            "blsi" | "blsmsk" | "blsr" => {
                need(2)?;
                let (d, dsize) = parse_reg_x86(ops[0])?;
                let src = parse_x86_op(ops[1])?;
                let ext: u8 = match mnemonic.as_str() {
                    "blsi" => 3,
                    "blsmsk" => 2,
                    _ => 1,
                };
                let rm_reg = match src {
                    X86Op::Reg(idx, _) => Some(idx),
                    X86Op::Mem(mem) => match mem.base {
                        X86MemBase::Reg(b) => Some(b),
                        X86MemBase::Rip => None,
                    },
                    X86Op::Imm(_) => None,
                };
                let rm_ext = rm_reg.is_some_and(|r| r >= 8);
                let byte2: u8 = (u8::from(d < 8) << 7) | (1 << 6) | (u8::from(!rm_ext) << 5) | 0x02;
                // VEX.vvvv is unused (1111), pp is F3 (2).
                let byte3: u8 = (u8::from(dsize == 8) << 7) | (0xf << 3) | 2;
                let mut out = vec![0xc4, byte2, byte3, 0xf3];
                out.extend_from_slice(&x86_modrm(ext as usize, src)?);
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
    /// ppc.nz handmade assembler (libr/arch/p/ppc_nz/nzasm.c):
    /// 47 mnemonics, word emitted in the session endianness.
    /// Trailing junk after the last operand is ignored, like the
    /// reference handlers (they never check for end of string).
    fn assemble_ppc_nz(&self, line: &str, addr: u64) -> Result<Vec<u8>> {
        fn err(line: &str) -> Error {
            Error::Assemble(format!("cannot assemble `{line}`"))
        }
        struct P<'a> {
            s: &'a [u8],
            i: usize,
        }
        impl P<'_> {
            fn skip_ws(&mut self) {
                while self.i < self.s.len() && (self.s[self.i] == b' ' || self.s[self.i] == b'\t') {
                    self.i += 1;
                }
            }
            fn eat(&mut self, c: u8) -> bool {
                self.skip_ws();
                if self.i < self.s.len() && self.s[self.i] == c {
                    self.i += 1;
                    true
                } else {
                    false
                }
            }
            fn reg(&mut self) -> Option<i32> {
                self.skip_ws();
                let mut j = self.i;
                if j < self.s.len() && (self.s[j] == b'r' || self.s[j] == b'R') {
                    j += 1;
                }
                if j >= self.s.len() || !self.s[j].is_ascii_digit() {
                    return None;
                }
                let mut n: i32 = 0;
                while j < self.s.len() && self.s[j].is_ascii_digit() {
                    n = n * 10 + (self.s[j] - b'0') as i32;
                    if n > 31 {
                        return None;
                    }
                    j += 1;
                }
                self.i = j;
                Some(n)
            }
            fn imm(&mut self) -> Option<i64> {
                // strtoll with base 0.
                self.skip_ws();
                let start = self.i;
                let mut j = self.i;
                let mut neg = false;
                if j < self.s.len() && (self.s[j] == b'-' || self.s[j] == b'+') {
                    neg = self.s[j] == b'-';
                    j += 1;
                }
                let (radix, digits_start) = if j + 1 < self.s.len()
                    && self.s[j] == b'0'
                    && (self.s[j + 1] == b'x' || self.s[j + 1] == b'X')
                {
                    (16, j + 2)
                } else if j < self.s.len() && self.s[j] == b'0' {
                    (8, j)
                } else {
                    (10, j)
                };
                let mut k = digits_start;
                let mut v: i64 = 0;
                let mut any = false;
                while k < self.s.len() {
                    match (self.s[k] as char).to_digit(radix) {
                        Some(d) => {
                            v = v.saturating_mul(radix as i64).saturating_add(d as i64);
                            any = true;
                            k += 1;
                        }
                        None => break,
                    }
                }
                if !any {
                    self.i = start;
                    return None;
                }
                self.i = k;
                Some(if neg { -v } else { v })
            }
            fn disp(&mut self) -> Option<(i64, i32)> {
                let d = self.imm()?;
                if !self.eat(b'(') {
                    return None;
                }
                let ra = self.reg()?;
                if !self.eat(b')') {
                    return None;
                }
                Some((d, ra))
            }
        }
        fn enc_d(op: u32, rt: i32, ra: i32, simm: i64) -> u32 {
            ((op & 0x3f) << 26)
                | (((rt & 0x1f) as u32) << 21)
                | (((ra & 0x1f) as u32) << 16)
                | (simm as u32 & 0xffff)
        }
        fn enc_ds(op: u32, rt: i32, ra: i32, ds: i64, xo: u32) -> u32 {
            ((op & 0x3f) << 26)
                | (((rt & 0x1f) as u32) << 21)
                | (((ra & 0x1f) as u32) << 16)
                | (ds as u32 & 0xfffc)
                | (xo & 3)
        }
        fn enc_x(op: u32, rt: i32, ra: i32, rb: i32, xo: u32, rc: u32) -> u32 {
            ((op & 0x3f) << 26)
                | (((rt & 0x1f) as u32) << 21)
                | (((ra & 0x1f) as u32) << 16)
                | (((rb & 0x1f) as u32) << 11)
                | ((xo & 0x3ff) << 1)
                | (rc & 1)
        }
        fn enc_xo(op: u32, rt: i32, ra: i32, rb: i32, oe: u32, xo: u32, rc: u32) -> u32 {
            ((op & 0x3f) << 26)
                | (((rt & 0x1f) as u32) << 21)
                | (((ra & 0x1f) as u32) << 16)
                | (((rb & 0x1f) as u32) << 11)
                | ((oe & 1) << 10)
                | ((xo & 0x1ff) << 1)
                | (rc & 1)
        }
        fn enc_b(op: u32, bo: u32, bi: u32, bd: i64, aa: u32, lk: u32) -> u32 {
            ((op & 0x3f) << 26)
                | ((bo & 0x1f) << 21)
                | ((bi & 0x1f) << 16)
                | (bd as u32 & 0xfffc)
                | ((aa & 1) << 1)
                | (lk & 1)
        }
        fn enc_i(op: u32, li: i64, aa: u32, lk: u32) -> u32 {
            ((op & 0x3f) << 26) | (li as u32 & 0x3ff_fffc) | ((aa & 1) << 1) | (lk & 1)
        }
        fn enc_xl(op: u32, bo: u32, bi: u32, xo: u32, lk: u32) -> u32 {
            ((op & 0x3f) << 26)
                | ((bo & 0x1f) << 21)
                | ((bi & 0x1f) << 16)
                | ((xo & 0x3ff) << 1)
                | (lk & 1)
        }
        fn enc_xfx(op: u32, rt: i32, spr: i32, xo: u32) -> u32 {
            let spr_field = ((spr & 0x1f) << 5) | ((spr >> 5) & 0x1f);
            ((op & 0x3f) << 26)
                | (((rt & 0x1f) as u32) << 21)
                | (((spr_field & 0x3ff) as u32) << 11)
                | ((xo & 0x3ff) << 1)
        }

        let bytes = line.as_bytes();
        let mut p = P { s: bytes, i: 0 };
        p.skip_ws();
        let m_start = p.i;
        while p.i < bytes.len() && !bytes[p.i].is_ascii_whitespace() {
            p.i += 1;
        }
        let mnem = line[m_start..p.i].to_ascii_lowercase();
        if mnem.is_empty() || mnem.len() > 15 {
            return Err(err(line));
        }
        let args = &line[p.i..];
        let mut q = P {
            s: args.as_bytes(),
            i: 0,
        };
        let simm16 = |v: i64| (-0x8000..=0x7fff).contains(&v);
        let word: Option<u32> = (|| {
            let reg = |q: &mut P| q.reg();
            match mnem.as_str() {
                "nop" => Some(0x6000_0000),
                "sc" => Some(0x4400_0002),
                "trap" => Some(0x7fe0_0008),
                "blr" => Some(enc_xl(19, 20, 0, 16, 0)),
                "bctr" => Some(enc_xl(19, 20, 0, 528, 0)),
                "bctrl" => Some(enc_xl(19, 20, 0, 528, 1)),
                "li" => {
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let v = q.imm()?;
                    simm16(v).then(|| enc_d(14, rt, 0, v))
                }
                "lis" => {
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let v = q.imm()?;
                    (-0x8000..=0xffff).contains(&v).then(|| enc_d(15, rt, 0, v))
                }
                "addi" | "addis" => {
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let ra = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let v = q.imm()?;
                    if mnem == "addi" {
                        simm16(v).then(|| enc_d(14, rt, ra, v))
                    } else {
                        (-0x8000..=0xffff)
                            .contains(&v)
                            .then(|| enc_d(15, rt, ra, v))
                    }
                }
                "ori" => {
                    let ra = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let rs = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let v = q.imm()?;
                    (0..=0xffff).contains(&v).then(|| enc_d(24, rs, ra, v))
                }
                "lwz" | "stw" | "stwu" | "lbz" | "stb" => {
                    let op = match mnem.as_str() {
                        "lwz" => 32,
                        "stw" => 36,
                        "stwu" => 37,
                        "lbz" => 34,
                        _ => 38,
                    };
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let (d, ra) = q.disp()?;
                    simm16(d).then(|| enc_d(op, rt, ra, d))
                }
                "ld" | "std" | "stdu" | "ldu" => {
                    if self.bits != 64 {
                        return None;
                    }
                    let (op, xo) = match mnem.as_str() {
                        "ld" => (58, 0),
                        "std" => (62, 0),
                        "stdu" => (62, 1),
                        _ => (58, 1),
                    };
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let (d, ra) = q.disp()?;
                    (d & 3 == 0 && simm16(d)).then(|| enc_ds(op, rt, ra, d, xo))
                }
                "cmpw" | "cmpd" => {
                    let l = i32::from(mnem == "cmpd");
                    let first = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let second = reg(&mut q)?;
                    let save = q.i;
                    if q.eat(b',') {
                        let third = reg(&mut q)?;
                        if first > 7 {
                            return None;
                        }
                        Some(enc_x(31, first * 4 + l, second, third, 0, 0))
                    } else {
                        q.i = save;
                        Some(enc_x(31, l, first, second, 0, 0))
                    }
                }
                "cmpwi" | "cmpdi" => {
                    let l = i32::from(mnem == "cmpdi");
                    let first = reg(&mut q)?;
                    let save = q.i;
                    if !q.eat(b',') {
                        return None;
                    }
                    if let Some(maybe_ra) = reg(&mut q) {
                        let probe = q.i;
                        if q.eat(b',') {
                            if first > 7 {
                                return None;
                            }
                            let v = q.imm()?;
                            return simm16(v).then(|| enc_d(11, first * 4 + l, maybe_ra, v));
                        }
                        q.i = probe;
                    }
                    q.i = save;
                    if !q.eat(b',') {
                        return None;
                    }
                    let v = q.imm()?;
                    simm16(v).then(|| enc_d(11, l, first, v))
                }
                "and" | "or" | "xor" => {
                    let xo = match mnem.as_str() {
                        "and" => 28,
                        "or" => 444,
                        _ => 316,
                    };
                    let ra = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let rs = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let rb = reg(&mut q)?;
                    Some(enc_x(31, rs, ra, rb, xo, 0))
                }
                "mr" => {
                    let ra = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let rs = reg(&mut q)?;
                    Some(enc_x(31, rs, ra, rs, 444, 0))
                }
                "add" | "subf" | "mullw" | "divw" | "mulld" | "divd" | "sub" => {
                    let xo = match mnem.as_str() {
                        "add" => 266,
                        "subf" | "sub" => 40,
                        "mullw" => 235,
                        "divw" => 491,
                        "mulld" => 233,
                        _ => 489,
                    };
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let ra = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let rb = reg(&mut q)?;
                    if mnem == "sub" {
                        Some(enc_xo(31, rt, rb, ra, 0, xo, 0))
                    } else {
                        Some(enc_xo(31, rt, ra, rb, 0, xo, 0))
                    }
                }
                "neg" => {
                    let rt = reg(&mut q)?;
                    if !q.eat(b',') {
                        return None;
                    }
                    let ra = reg(&mut q)?;
                    Some(enc_xo(31, rt, ra, 0, 0, 104, 0))
                }
                "beq" | "bne" | "bgt" | "blt" | "bge" | "ble" => {
                    let (bo, bi) = match mnem.as_str() {
                        "beq" => (12, 2),
                        "bne" => (4, 2),
                        "bgt" => (12, 1),
                        "blt" => (12, 0),
                        "bge" => (4, 0),
                        _ => (4, 1),
                    };
                    let tgt = q.imm()?;
                    let disp = tgt - addr as i64;
                    (disp & 3 == 0 && (-0x8000..0x8000).contains(&disp))
                        .then(|| enc_b(16, bo, bi, disp, 0, 0))
                }
                "b" | "bl" => {
                    let tgt = q.imm()?;
                    let disp = tgt - addr as i64;
                    let lim = 1i64 << 25;
                    (disp & 3 == 0 && disp >= -lim && disp < lim)
                        .then(|| enc_i(18, disp, 0, u32::from(mnem == "bl")))
                }
                "mtctr" | "mtlr" | "mfctr" | "mflr" => {
                    let (spr, xo) = match mnem.as_str() {
                        "mtctr" => (9, 467),
                        "mtlr" => (8, 467),
                        "mfctr" => (9, 339),
                        _ => (8, 339),
                    };
                    let r = reg(&mut q)?;
                    Some(enc_xfx(31, r, spr, xo))
                }
                _ => None,
            }
        })();
        let word = word.ok_or_else(|| err(line))?;
        Ok(match self.endian {
            crate::Endian::Big => word.to_be_bytes().to_vec(),
            crate::Endian::Little => word.to_le_bytes().to_vec(),
        })
    }
}

fn split_mnemonic(line: &str) -> (String, &str) {
    match line.find(|c: char| c.is_whitespace()) {
        Some(i) => (line[..i].to_ascii_lowercase(), line[i..].trim()),
        None => (line.to_ascii_lowercase(), ""),
    }
}

/// C `atoi` on a byte slice: optional sign, leading digits, 0 if none.
fn atoi_bytes(s: &str) -> i64 {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        any = true;
        v = v.saturating_mul(10).saturating_add((b[i] - b'0') as i64);
        i += 1;
    }
    if !any {
        0
    } else if neg {
        -v
    } else {
        v
    }
}

/// bf assembler (libr/arch/p/bf/plugin.c `assemble()`): a prefix
/// matcher over the disassembly mnemonics, quirks included. The
/// reference matches case-insensitively (`Trap` -> 0xcc, `WHILE` ->
/// 0x5b), so the line is lowercased first. If `buf[1]` is a space
/// the first two chars are dropped; a `, N` suffix sets the repeat
/// count (atoi); a `[` selects the bracket form. `inc`/`dec`/
/// `while`/`loop` force n=1; `trap` emits 0xcc (while disassembly
/// prints `trap` for 0x00/0xff); n <= 0 fails, like the reference
/// (malloc(0)/malloc(huge) -> return 0 -> `Cannot assemble`).
fn assemble_bf(line: &str) -> Result<Vec<u8>> {
    let lower = line.to_ascii_lowercase();
    let mut buf = lower.as_str();
    let b = buf.as_bytes();
    if b.len() >= 2 && b[1] == b' ' {
        buf = &buf[2..];
    }
    let has_ref = buf.contains('[');
    let n = match buf.find(',') {
        Some(i) => atoi_bytes(&buf[i + 1..]),
        None => 1,
    };
    let fail = || Error::Assemble(format!("cannot assemble '{line}'"));
    let (byte, count): (u8, i64) = if buf.starts_with("trap") {
        (0xcc, n)
    } else if buf.starts_with("nop") {
        (0x90, n)
    } else if buf.starts_with("inc") {
        (if has_ref { b'+' } else { b'>' }, 1)
    } else if buf.starts_with("dec") {
        (if has_ref { b'-' } else { b'<' }, 1)
    } else if buf.starts_with("sub") {
        (if has_ref { b'-' } else { b'<' }, n)
    } else if buf.starts_with("add") {
        (if has_ref { b'+' } else { b'>' }, n)
    } else if buf.starts_with("while") {
        (b'[', 1)
    } else if buf.starts_with("loop") {
        (b']', 1)
    } else if buf.starts_with("in") {
        (b',', n)
    } else if buf.starts_with("out") {
        (b'.', n)
    } else {
        return Err(fail());
    };
    if count <= 0 || count > 1_000_000 {
        return Err(fail());
    }
    Ok(vec![byte; count as usize])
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
        // x86.nz shares the x86_64 encoder (same machine code); the
        // reference nzasm.c is a hand-written assembler whose
        // per-mnemonic quirks (e.g. a bare REX on mov eax, ebx) are
        // not reproduced here — see docs/round63/parity.md.
        Arch::X86Nz => &[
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
        Arch::Bf => &[
            "trap", "nop", "inc", "dec", "sub", "add", "while", "loop", "in", "out",
        ],
        Arch::PpcNz => &[
            "nop", "sc", "trap", "li", "lis", "addi", "addis", "ori", "lwz", "stw", "stwu", "lbz",
            "stb", "ld", "std", "stdu", "ldu", "cmpwi", "cmpw", "cmpdi", "cmpd", "and", "or",
            "xor", "mr", "add", "subf", "sub", "mullw", "divw", "mulld", "divd", "neg", "beq",
            "bne", "bgt", "blt", "bge", "ble", "b", "bl", "blr", "bctr", "bctrl", "mtctr", "mtlr",
            "mfctr", "mflr",
        ],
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
        assert_eq!(bytes, [0x48, 0xc7, 0xc0, 0x2a, 0, 0, 0]);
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
        assert_eq!(bytes, [0x48, 0x93, 0xcd, 0x80, 0x99, 0xf8, 0x66, 0x9c]);
        let bytes = asm.assemble("ret 8", 0x1000).unwrap();
        assert_eq!(bytes, [0xc2, 0x08, 0x00]);
    }

    #[test]
    fn x86_64_mem_and_new_forms() {
        // Round 64: memory operands, accumulator immediates,
        // shifts, lea/imul/mul/div, setcc, movzx/movsx, bswap,
        // cmpxchg/xadd, loop/enter/flags, lzcnt/bsr/bsf, VEX BMI.
        // Expected bytes are what the reference prints for
        // `rasm2 -a x86.nz "<insn>"` (assembled at 0x1000).
        let asm = Assembler::new(Arch::X86_64).unwrap();
        let case = |text: &str, want: &[u8]| {
            let bytes = asm.assemble(text, 0x1000).unwrap();
            assert_eq!(bytes, want, "{text}");
        };
        case("mov rax, [rbx]", &[0x48, 0x8b, 0x03]);
        case("mov [rax], rbx", &[0x48, 0x89, 0x18]);
        case("mov rax, [rbx+8]", &[0x48, 0x8b, 0x43, 0x08]);
        case("mov [rax+16], rbx", &[0x48, 0x89, 0x58, 0x10]);
        case("mov rax, [rip+0x10]", &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0]);
        case("add eax, 0x1234", &[0x05, 0x34, 0x12, 0, 0]);
        case("test rax, 5", &[0x48, 0xf7, 0xc0, 0x05, 0, 0, 0]);
        case("test [rax], 5", &[0x48, 0xf7, 0x00, 0x05, 0, 0, 0]);
        case("inc eax", &[0xff, 0xc0]);
        case("inc al", &[0xfe, 0xc0]);
        case("inc [rax]", &[0x48, 0xff, 0x00]);
        case("not ax", &[0x66, 0xf7, 0xd0]);
        case("push [rax]", &[0xff, 0x30]);
        case("pop [rax]", &[0x8f, 0x00]);
        case("shl rax, 1", &[0x48, 0xd1, 0xe0]);
        case("shl eax, cl", &[0xd3, 0xe0]);
        case("shr rax, cl", &[0x48, 0xd3, 0xe8]);
        case("jmp rax", &[0xff, 0xe0]);
        case("call rax", &[0xff, 0xd0]);
        case("call [rax]", &[0xff, 0x10]);
        case("lea rax, [rbx+8]", &[0x48, 0x8d, 0x43, 0x08]);
        case("imul rax, rbx", &[0x48, 0x0f, 0xaf, 0xc3]);
        case("mul rbx", &[0x48, 0xf7, 0xe3]);
        case("div rcx", &[0x48, 0xf7, 0xf1]);
        case("idiv rcx", &[0x48, 0xf7, 0xf9]);
        case("cdqe", &[0x48, 0x98]);
        case("cqo", &[0x48, 0x99]);
        case("setne al", &[0x0f, 0x95, 0xc0]);
        case("movzx eax, bl", &[0x0f, 0xb6, 0xc3]);
        case("movsx rax, bx", &[0x48, 0x0f, 0xbf, 0xc3]);
        case("bswap eax", &[0x0f, 0xc8]);
        case("cmpxchg rax, rbx", &[0x48, 0x0f, 0xb1, 0xd8]);
        case("xadd rax, rbx", &[0x48, 0x0f, 0xc1, 0xd8]);
        case("loop 0x1000", &[0xe2, 0xfe]);
        case("enter 8, 0", &[0xc8, 0x08, 0x00, 0x00]);
        case("cld", &[0xfc]);
        case("retf", &[0xcb]);
        case("lzcnt eax, ebx", &[0xf3, 0x0f, 0xbd, 0xc3]);
        case("bsr eax, ebx", &[0x0f, 0xbd, 0xc3]);
        case("andn eax, ebx, ecx", &[0xc4, 0xe2, 0x60, 0xf2, 0xc1]);
        case("blsi eax, ebx", &[0xc4, 0xe2, 0x7a, 0xf3, 0xdb]);
        case("blsr eax, ebx", &[0xc4, 0xe2, 0x7a, 0xf3, 0xcb]);
        case("fadd st0, st1", &[0xd8, 0xc1]);
        // nzasm quirks, verified against the reference probe.
        case("mov eax, ebx", &[0x40, 0x89, 0xd8]);
        case("xchg eax, ebx", &[0x93]);
        case("cwd", &[0x66, 0x99]);
        case("cbw", &[0x66, 0x98]);
        case("popf", &[0x66, 0x9d]);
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
    fn external_assemblers() {
        // any.as delegates to the system `as` when present.
        if std::process::Command::new("as")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let asm = Assembler::with_cpu_syntax(
                Arch::AnyAs,
                64,
                crate::Endian::Little,
                Some("x86".into()),
                None,
            )
            .unwrap();
            assert_eq!(
                asm.assemble("mov rax, 1", 0).unwrap(),
                [0x48, 0xc7, 0xc0, 1, 0, 0, 0]
            );
            let att = Assembler::with_cpu_syntax(
                Arch::AnyAs,
                64,
                crate::Endian::Little,
                Some("x86".into()),
                Some("att".into()),
            )
            .unwrap();
            assert_eq!(
                att.assemble("mov $1, %rax", 0).unwrap(),
                [0x48, 0xc7, 0xc0, 1, 0, 0, 0]
            );
            assert!(asm.assemble("bogus", 0).is_err());
        }
        // x86.nasm rejects non-intel syntax before invoking nasm.
        let nasm = Assembler::with_cpu_syntax(
            Arch::X86Nasm,
            64,
            crate::Endian::Little,
            None,
            Some("att".into()),
        )
        .unwrap();
        assert!(nasm.assemble("mov rax, 1", 0).is_err());
        // any.vasm rejects a cpu that is not a plain name.
        let vasm = Assembler::with_cpu_syntax(
            Arch::AnyVasm,
            64,
            crate::Endian::Little,
            Some("../evil".into()),
            None,
        )
        .unwrap();
        assert!(vasm.assemble("nop", 0).is_err());
        // Encode-only any.* decode as one-byte invalid.
        let dis = crate::disassemble(Arch::AnyAs, &[0x90, 0xc3], 0).unwrap();
        assert_eq!(dis.len(), 2);
        assert_eq!(dis[0].mnemonic, "invalid");
        let dis = crate::disassemble(Arch::X86Nasm, &[0x90, 0xc3], 0).unwrap();
        assert_eq!(dis[0].mnemonic, "nop");
    }

    #[test]
    fn assemble_errors() {
        let asm = Assembler::new(Arch::X86_64).unwrap();
        assert!(asm.assemble("bogus", 0x1000).is_err());
        assert!(asm.assemble("mov rax", 0x1000).is_err());
        assert!(asm.assemble("mov foo, rax", 0x1000).is_err());
        assert!(Assembler::new(Arch::Avr).is_err());
    }

    #[test]
    fn assemble_bf_cases() {
        // libr/arch/p/bf/plugin.c `assemble()`, round-70 probe cases.
        let asm = Assembler::new(Arch::Bf).unwrap();
        let ok = |line: &str| asm.assemble(line, 0).unwrap();
        assert_eq!(ok("inc ptr"), vec![0x3e]);
        assert_eq!(ok("dec ptr"), vec![0x3c]);
        assert_eq!(ok("inc [ptr]"), vec![0x2b]);
        assert_eq!(ok("dec [ptr]"), vec![0x2d]);
        assert_eq!(ok("add ptr, 5"), vec![0x3e; 5]);
        assert_eq!(ok("sub [ptr], 3"), vec![0x2d; 3]);
        assert_eq!(ok("inc ptr, 5"), vec![0x3e]); // inc forces n=1
        assert_eq!(ok("while [ptr]"), vec![0x5b]);
        assert_eq!(ok("loop"), vec![0x5d]);
        assert_eq!(ok("loop begin"), vec![0x5d]);
        assert_eq!(ok("in [ptr]"), vec![0x2c]);
        assert_eq!(ok("out [ptr]"), vec![0x2e]);
        assert_eq!(ok("trap, 3"), vec![0xcc; 3]);
        assert_eq!(ok("nop, 4"), vec![0x90; 4]);
        assert_eq!(ok("Trap"), vec![0xcc]); // case-insensitive
        assert_eq!(ok("WHILE"), vec![0x5b]);
        assert_eq!(ok("x inc ptr"), vec![0x3e]); // buf[1]==' ' strip
        assert_eq!(ok("increment byte value in ptr"), vec![0x3e]);
        assert!(asm.assemble("hello", 0).is_err());
        assert!(asm.assemble("add ptr, 0", 0).is_err());
        assert!(asm.assemble("add ptr, -1", 0).is_err());
        assert!(
            asm.assemble("read a byte from keyboard and save it in ptr", 0)
                .is_err()
        );
        assert!(asm.assemble("[", 0).is_ok()); // separators only: skipped, no bytes
        assert!(asm.assemble("[", 0).unwrap().is_empty());
    }
}

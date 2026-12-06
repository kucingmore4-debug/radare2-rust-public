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
            | Arch::X86Nz => Ok(Assembler {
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
            let line = line.trim();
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
}

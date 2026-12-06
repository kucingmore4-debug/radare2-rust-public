use std::collections::HashMap;

use r2arch::{Arch, Assembler, Endian};

use crate::error::{Error, Result};

fn target_arch(arch: &str, bits: u32) -> Result<Arch> {
    match (arch, bits) {
        ("x86" | "x86_64" | "amd64" | "x64", 64) => Ok(Arch::X86_64),
        ("arm64" | "aarch64", _) => Ok(Arch::Aarch64),
        ("wasm" | "wasm32" | "webassembly", _) => Ok(Arch::Wasm),
        // The null asm plugin has no assemble callback either:
        // the reference falls back to x86 (rasm2 -a null nop = 90).
        ("null", 64) => Ok(Arch::X86_64),
        ("ppc.nz" | "ppc_nz", _) => Ok(Arch::PpcNz),
        ("any.as" | "any_as", _) => Ok(Arch::AnyAs),
        ("any.vasm" | "any_vasm", _) => Ok(Arch::AnyVasm),
        ("x86.nasm" | "x86_nasm", _) => Ok(Arch::X86Nasm),
        ("x86.nz" | "x86_nz", _) => Ok(Arch::X86Nz),
        // bf has a real assembler (libr/arch/p/bf/plugin.c).
        ("bf" | "brainfuck", _) => Ok(Arch::Bf),
        _ => Err(Error::Unsupported(format!(
            "assembler only supports x86/64, aarch64 and wasm, got {arch}/{bits}"
        ))),
    }
}

fn arch_error(e: r2arch::Error) -> Error {
    match e {
        r2arch::Error::UnsupportedArch(s) => Error::Unsupported(s),
        other => Error::BadArg(other.to_string()),
    }
}

enum DbOperand {
    Byte(u8),
    Text(String),
}

enum Item {
    Label(String),
    Insn(String),
    Db(Vec<DbOperand>),
}

/// Strip a `;` comment and a `#` comment (`#` followed by space or
/// end of line; `#0x2a` immediates are kept). Quoted text is untouched.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match (quote, b) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b';') => return &line[..i],
            (None, b'#') => {
                let next = bytes.get(i + 1);
                if next.is_none_or(|c| c.is_ascii_whitespace()) {
                    return &line[..i];
                }
            }
            (None, _) => {}
        }
        i += 1;
    }
    line
}

/// Split operands on commas, keeping quoted strings whole.
fn split_operands(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => {
                quote = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                cur.push(c);
            }
            (None, ',') => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            (None, c) => cur.push(c),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn parse_db(rest: &str) -> Result<Vec<DbOperand>> {
    let mut out = Vec::new();
    for op in split_operands(rest) {
        if op.len() >= 2
            && ((op.starts_with('"') && op.ends_with('"'))
                || (op.starts_with('\'') && op.ends_with('\'')))
        {
            out.push(DbOperand::Text(op[1..op.len() - 1].to_string()));
        } else {
            let v = r2util::string::parse_int(&op).map_err(|e| Error::BadArg(e.to_string()))?;
            if !(0..=255).contains(&v) {
                return Err(Error::BadArg(format!("db value out of range: {op}")));
            }
            out.push(DbOperand::Byte(v as u8));
        }
    }
    Ok(out)
}

fn is_label(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .enumerate()
            .all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
}

fn parse_items(text: &str, allow_db: bool) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let (label, rest) = match line.find(':') {
            Some(i) if is_label(line[..i].trim()) => {
                (Some(line[..i].trim().to_string()), line[i + 1..].trim())
            }
            _ => (None, line),
        };
        if let Some(name) = label {
            items.push(Item::Label(name));
        }
        if rest.is_empty() {
            continue;
        }
        let (mnemonic, operands) = match rest.find(char::is_whitespace) {
            Some(i) => (&rest[..i], rest[i..].trim()),
            None => (rest, ""),
        };
        if allow_db && mnemonic.eq_ignore_ascii_case("db") {
            items.push(Item::Db(parse_db(operands)?));
        } else {
            items.push(Item::Insn(rest.to_string()));
        }
    }
    Ok(items)
}

fn mnemonic_of(line: &str) -> String {
    line.split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Long-form size of a branch, used as the first size estimate; the
/// assembler may shrink it to a short form once targets are known.
fn branch_long_size(arch: Arch, mnemonic: &str) -> Option<usize> {
    match arch {
        Arch::X86_64 => match mnemonic {
            "jmp" | "call" => Some(5),
            "je" | "jz" | "jne" | "jnz" | "jl" | "jge" | "jg" | "jle" | "ja" | "jb" | "jae"
            | "jbe" | "js" | "jns" | "jp" | "jnp" | "jo" | "jno" => Some(6),
            _ => None,
        },
        Arch::Aarch64 => match mnemonic {
            "b" | "bl" | "cbz" | "cbnz" => Some(4),
            m if m.starts_with("b.") => Some(4),
            _ => None,
        },
        _ => None,
    }
}

/// Replace label operands with their numeric addresses.
fn substitute(line: &str, labels: &HashMap<String, u64>) -> String {
    let (mnemonic, rest) = match line.find(char::is_whitespace) {
        Some(i) => (&line[..i], line[i..].trim()),
        None => (line, ""),
    };
    if rest.is_empty() {
        return line.to_string();
    }
    // Keep a trailing comma: the reference passes the raw line to the
    // plugin, and a dangling ',' matters (bf `add ptr,` -> atoi("") =
    // 0 -> Cannot assemble; dropping it would assemble `add ptr`).
    let trailing_comma = rest.trim_end().ends_with(',');
    let ops: Vec<String> = split_operands(rest)
        .into_iter()
        .map(|op| match labels.get(&op) {
            Some(&addr) => format!("0x{addr:x}"),
            None => op,
        })
        .collect();
    let mut out = format!("{mnemonic} {}", ops.join(", "));
    if trailing_comma {
        out.push(',');
    }
    out
}

fn db_bytes(ops: &[DbOperand], out: &mut Vec<u8>) {
    for op in ops {
        match op {
            DbOperand::Byte(b) => out.push(*b),
            DbOperand::Text(s) => out.extend_from_slice(s.as_bytes()),
        }
    }
}

fn db_size(ops: &[DbOperand]) -> usize {
    ops.iter()
        .map(|op| match op {
            DbOperand::Byte(_) => 1,
            DbOperand::Text(s) => s.len(),
        })
        .sum()
}

/// Assemble text into bytes. Labels and `db` are handled here; every
/// instruction is encoded by the arch crate's assembler.
pub fn assemble(arch: &str, bits: u32, text: &str) -> Result<Vec<u8>> {
    assemble_endian(arch, bits, text, Endian::Little)
}

pub fn assemble_endian(arch: &str, bits: u32, text: &str, endian: Endian) -> Result<Vec<u8>> {
    assemble_cpu_syntax(arch, bits, text, endian, None, None)
}

/// Assemble with an explicit cpu/syntax (reference `asm.cpu` /
/// `asm.syntax`, rasm2 `-c`/`-S`); the external-assembler plugins
/// (any.as, any.vasm, x86.nasm) select their tool from these. The
/// reference rasm2 defaults asm.cpu to x86.
pub fn assemble_cpu_syntax(
    arch: &str,
    bits: u32,
    text: &str,
    endian: Endian,
    cpu: Option<&str>,
    syntax: Option<&str>,
) -> Result<Vec<u8>> {
    let arch = target_arch(arch, bits)?;
    let cpu = match (cpu, arch) {
        (None, Arch::AnyAs | Arch::AnyVasm) => Some("x86".to_string()),
        (c, _) => c.map(str::to_string),
    };
    let asm = Assembler::with_cpu_syntax(arch, bits, endian, cpu, syntax.map(str::to_string))
        .map_err(arch_error)?;
    let external = matches!(arch, Arch::AnyAs | Arch::AnyVasm | Arch::X86Nasm);
    let items = parse_items(text, !external)?;
    // First size estimate: branches at their long form, other
    // instructions assembled once with label operands set to zero.
    let mut sizes: Vec<usize> = Vec::with_capacity(items.len());
    for item in &items {
        sizes.push(match item {
            Item::Label(_) => 0,
            Item::Db(ops) => db_size(ops),
            Item::Insn(line) => {
                let mn = mnemonic_of(line);
                match branch_long_size(arch, &mn) {
                    Some(n) => n,
                    None => {
                        let zero: HashMap<String, u64> = HashMap::new();
                        asm.assemble(&substitute(line, &zero), 0)
                            .map_err(arch_error)?
                            .len()
                    }
                }
            }
        });
    }
    // Fixed-point label resolution: assembling a branch can shrink it,
    // which moves later labels, which can shrink further branches.
    for _ in 0..32 {
        let mut labels: HashMap<String, u64> = HashMap::new();
        let mut pc: u64 = 0;
        for (item, &size) in items.iter().zip(&sizes) {
            if let Item::Label(name) = item
                && labels.insert(name.clone(), pc).is_some()
            {
                return Err(Error::BadArg(format!("duplicate label '{name}'")));
            }
            pc += size as u64;
        }
        let mut out = Vec::with_capacity(pc as usize);
        let mut new_sizes: Vec<usize> = Vec::with_capacity(items.len());
        let mut pc: u64 = 0;
        for (item, &size) in items.iter().zip(&sizes) {
            match item {
                Item::Label(_) => new_sizes.push(0),
                Item::Db(ops) => {
                    db_bytes(ops, &mut out);
                    new_sizes.push(size);
                }
                Item::Insn(line) => {
                    let bytes = asm
                        .assemble(&substitute(line, &labels), pc)
                        .map_err(arch_error)?;
                    new_sizes.push(bytes.len());
                    out.extend_from_slice(&bytes);
                }
            }
            pc += size as u64;
        }
        if new_sizes == sizes {
            return Ok(out);
        }
        sizes = new_sizes;
    }
    Err(Error::BadArg("label addresses did not settle".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_encoding() {
        assert_eq!(assemble("x86", 64, "nop").unwrap(), vec![0x90]);
        assert_eq!(assemble("x86", 64, "ret").unwrap(), vec![0xc3]);
        assert_eq!(assemble("x86", 64, "push rbp").unwrap(), vec![0x55]);
        assert_eq!(assemble("x86", 64, "push r8").unwrap(), vec![0x41, 0x50]);
        assert_eq!(
            assemble("x86", 64, "mov rax, rbx").unwrap(),
            vec![0x48, 0x89, 0xd8]
        );
        assert_eq!(
            assemble("x86", 64, "xor rax, rax").unwrap(),
            vec![0x48, 0x31, 0xc0]
        );
        assert_eq!(
            assemble("x86", 64, "mov rax, 0x1234").unwrap(),
            vec![0x48, 0xc7, 0xc0, 0x34, 0x12, 0, 0]
        );
    }

    #[test]
    fn labels_and_jumps() {
        // Short branch forms are used once the target is known.
        let bytes = assemble("x86", 64, "loop: nop\njmp loop").unwrap();
        assert_eq!(bytes, vec![0x90, 0xeb, 0xfd]);
        let bytes = assemble("x86", 64, "jmp end\nnop\nend: ret").unwrap();
        assert_eq!(bytes, vec![0xeb, 0x01, 0x90, 0xc3]);
    }

    #[test]
    fn db_directive() {
        assert_eq!(
            assemble("x86", 64, "db 0x41, 0x42, \"hi\"").unwrap(),
            b"ABhi"
        );
    }

    #[test]
    fn aarch64_assembly() {
        let bytes = assemble("arm64", 64, "movz x0, #0x2a\nret").unwrap();
        assert_eq!(bytes, [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]);
        let bytes = assemble("arm64", 64, "b end\nnop\nend: ret").unwrap();
        assert_eq!(
            bytes,
            [
                0x02, 0x00, 0x00, 0x14, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6
            ]
        );
    }

    #[test]
    fn null_asm_falls_back_to_x86() {
        // Round 29: rasm2 -a null nop assembles as x86 in the
        // reference (the null asm plugin has no callback).
        assert_eq!(assemble("null", 64, "nop").unwrap(), [0x90]);
        assert!(assemble("none", 64, "nop").is_err());
    }

    #[test]
    fn errors() {
        assert!(assemble("x86", 64, "bogus").is_err());
        assert!(assemble("arm", 32, "nop").is_err());
        assert!(assemble("x86", 64, "loop: nop\nloop: ret").is_err());
    }
}

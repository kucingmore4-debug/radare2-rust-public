use anyhow::Result;
use clap::Parser;
use r2cli::read_input;
use r2core::{Disassembler, assemble_cpu_syntax};
use r2util::Endian;

/// rasm2: assemble and disassemble.
#[derive(Parser)]
#[command(name = "rasm2", version, about)]
struct Args {
    /// Assembly text, or hex bytes with -d. Use - for stdin.
    input: Option<String>,

    /// Disassemble instead of assembling.
    #[arg(short, long)]
    disassemble: bool,

    /// Target architecture (default x86).
    #[arg(short, long, default_value = "x86")]
    arch: String,

    /// Target bitness (default 64).
    #[arg(short, long, default_value_t = 64)]
    bits: u32,

    /// Start address for disassembly (default 0).
    #[arg(short, long)]
    offset: Option<String>,

    /// Use big endian instead of little endian (disassembly only),
    /// like the reference rasm2 -e.
    #[arg(short, long)]
    endian_big: bool,

    /// Read input from a file.
    #[arg(short, long)]
    file: Option<String>,

    /// JSON output (disassembly only).
    #[arg(short, long)]
    json: bool,

    /// Select specific CPU (reference -c, asm.cpu).
    #[arg(short = 'c', long)]
    cpu: Option<String>,

    /// Select syntax: intel or att (reference -S, asm.syntax).
    #[arg(short = 'S', long)]
    syntax: Option<String>,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let offset = match &args.offset {
        Some(s) => r2util::string::parse_int(s)?,
        None => 0,
    };
    if args.disassemble {
        let text = match (&args.file, &args.input) {
            (Some(f), _) => String::from_utf8(read_input(Some(f))?)?,
            (None, Some(i)) if i == "-" => String::from_utf8(read_input(None)?)?,
            (None, Some(i)) => i.clone(),
            (None, None) => String::from_utf8(read_input(None)?)?,
        };
        let hex: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let code = r2util::hex::decode(&hex)?;
        let d = Disassembler::with_cpu_endian(
            &args.arch,
            args.bits,
            args.cpu.as_deref(),
            if args.endian_big {
                Endian::Big
            } else {
                Endian::Little
            },
        )?;
        if args.json {
            let insns = d.disasm(&code, offset, usize::MAX)?;
            println!("{}", serde_json::to_string_pretty(&insns)?);
            return Ok(());
        }
        // Print as each slice decodes instead of holding every
        // instruction at once. A slice carries a lookahead so an
        // instruction straddling the cut is decoded whole, then
        // printed with the next slice.
        const SLICE: usize = 1 << 16;
        const LOOKAHEAD: usize = 15;
        let mut pos = 0usize;
        while pos < code.len() {
            let slice_end = (pos + SLICE).min(code.len());
            let end = (slice_end + LOOKAHEAD).min(code.len());
            let insns = d.disasm(&code[pos..end], offset + pos as u64, usize::MAX)?;
            if insns.is_empty() {
                break;
            }
            let mut consumed = 0usize;
            for insn in &insns {
                let iend = (insn.addr - (offset + pos as u64)) as usize + insn.bytes.len();
                if iend > slice_end - pos {
                    break;
                }
                println!("{insn}");
                consumed = iend;
            }
            if consumed == 0 {
                // The first instruction is longer than the slice;
                // print it rather than stopping.
                let first = &insns[0];
                println!("{first}");
                consumed = first.bytes.len();
            }
            pos += consumed;
        }
        return Ok(());
    }
    let text = match (&args.file, &args.input) {
        (Some(f), _) => String::from_utf8(read_input(Some(f))?)?,
        (None, Some(i)) if i == "-" => String::from_utf8(read_input(None)?)?,
        (None, Some(i)) => r2cli::split_asm_arg(i),
        (None, None) => String::from_utf8(read_input(None)?)?,
    };
    let endian = if args.endian_big {
        Endian::Big
    } else {
        Endian::Little
    };
    let bytes = match assemble_cpu_syntax(
        &args.arch,
        args.bits,
        &text,
        endian,
        args.cpu.as_deref(),
        args.syntax.as_deref(),
    ) {
        Ok(bytes) => bytes,
        Err(_) => {
            // The reference (libr/asm/asm.c, `r_asm_assemble`) logs
            // `ERROR: Cannot assemble '<line>' at line <n>` on failure
            // and rasm2 exits 1 with no stdout. Match that text
            // exactly (round 65: x86.nz probe, 10 both-fail cases
            // differed only in the error text). The failing line is
            // the first line that fails on its own; if every line
            // assembles alone (a cross-line label/branch failure),
            // fall back to line 1 with the first non-empty line.
            let (line_no, line) = failing_line(
                &args.arch,
                args.bits,
                &text,
                endian,
                args.cpu.as_deref(),
                args.syntax.as_deref(),
            );
            // The reference (libr/asm/asm.c, `parse_asm_directive`)
            // logs `ERROR: Unknown directive (<line>)` first when a
            // '.' line is not one of its known directives.
            if line.starts_with('.') && !is_known_directive(&line) {
                eprintln!("ERROR: Unknown directive ({line})");
            }
            eprintln!("ERROR: Cannot assemble '{line}' at line {line_no}");
            std::process::exit(1);
        }
    };
    if bytes.is_empty() {
        // The reference exits 1 with no output when nothing was
        // assembled (empty input, or a line of only separators:
        // libr/asm/asm.c skips leading IS_SEPARATOR chars, so `[`
        // or `,` alone assemble to zero bytes silently).
        std::process::exit(1);
    }
    println!("{}", r2util::hex::encode(&bytes));
    Ok(())
}

/// Directives the reference (libr/asm/asm.c, `parse_asm_directive`)
/// accepts on a '.' line. A '.' line whose first word is not one of
/// these gets `ERROR: Unknown directive (...)` before the
/// `Cannot assemble` error. Directives in `SPACE_REQ` need a space
/// after the word (`.byte` alone is unknown); the others match on
/// the word alone.
fn is_known_directive(line: &str) -> bool {
    const SPACE_REQ: &[&str] = &[
        ".align",
        ".fillvalue",
        ".arch",
        ".bits",
        ".fill",
        ".kernel",
        ".cpu",
        ".os",
        ".hex",
        ".byte",
        ".int8",
        ".int16",
        ".short",
        ".int32",
        ".int64",
        ".db",
        ".word",
        ".dw",
        ".dword",
        ".dd",
        ".qword",
        ".dq",
        ".uint8",
        ".uint16",
        ".uint32",
        ".uint64",
        ".equ",
        ".org",
        ".offset",
        ".cfloat",
        ".float",
        ".double",
        ".bf16",
        ".incbin",
    ];
    const WORD_ONLY: &[&str] = &[
        ".intel_syntax",
        ".att_syntax",
        ".endian",
        ".big_endian",
        ".lil_endian",
        "little_endian",
        ".extern",
        ".library",
        ".arm64",
        ".arm",
        ".thumb",
        ".charset",
        ".ascii",
        ".asciz",
        ".asciiz",
        ".string",
        ".size",
        ".section",
        ".glob",
        ".text",
        ".data",
        ".include",
        ".error",
        ".warning",
        ".echo",
        ".if",
        ".ifeq",
        ".endif",
        ".else",
        ".set",
        ".get",
    ];
    let word = line.split([' ', '\t']).next().unwrap_or("");
    if WORD_ONLY.contains(&word) {
        return true;
    }
    if SPACE_REQ.contains(&word) {
        let rest = &line[word.len()..];
        return rest.starts_with([' ', '\t']);
    }
    false
}

/// First line of `text` that fails to assemble on its own, as
/// (1-based line number, line text). See the rasm2 error path above.
fn failing_line(
    arch: &str,
    bits: u32,
    text: &str,
    endian: Endian,
    cpu: Option<&str>,
    syntax: Option<&str>,
) -> (usize, String) {
    let mut first = (1usize, String::new());
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if first.1.is_empty() {
            first = (i + 1, trimmed.to_string());
        }
        if assemble_cpu_syntax(arch, bits, trimmed, endian, cpu, syntax).is_err() {
            return (i + 1, trimmed.to_string());
        }
    }
    first
}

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
        let d = if args.endian_big {
            Disassembler::with_endian(&args.arch, args.bits, Endian::Big)?
        } else {
            Disassembler::new(&args.arch, args.bits)?
        };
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
    let bytes = assemble_cpu_syntax(
        &args.arch,
        args.bits,
        &text,
        endian,
        args.cpu.as_deref(),
        args.syntax.as_deref(),
    )?;
    println!("{}", r2util::hex::encode(&bytes));
    Ok(())
}

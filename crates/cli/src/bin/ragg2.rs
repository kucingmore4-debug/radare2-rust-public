use std::io::Write;

use anyhow::Result;
use clap::Parser;
use r2cli::read_input;
use r2core::assemble;

/// ragg2: assemble text into shellcode bytes.
#[derive(Parser)]
#[command(name = "ragg2", version, about)]
struct Args {
    /// Assembly text (use - for stdin).
    input: Option<String>,

    /// Target architecture (default x86).
    #[arg(short, long, default_value = "x86")]
    arch: String,

    /// Target bitness (default 64).
    #[arg(short, long, default_value_t = 64)]
    bits: u32,

    /// Read assembly from a file.
    #[arg(short, long)]
    file: Option<String>,

    /// Write raw bytes to stdout instead of hex.
    #[arg(short, long)]
    raw: bool,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let text = match (&args.file, &args.input) {
        (Some(f), _) => String::from_utf8(read_input(Some(f))?)?,
        (None, Some(i)) if i == "-" => String::from_utf8(read_input(None)?)?,
        (None, Some(i)) => r2cli::split_asm_arg(i),
        (None, None) => String::from_utf8(read_input(None)?)?,
    };
    let bytes = assemble(&args.arch, args.bits, &text)?;
    if args.raw {
        std::io::stdout().write_all(&bytes)?;
    } else {
        println!("{}", r2util::hex::encode(&bytes));
    }
    Ok(())
}

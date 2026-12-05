use anyhow::Result;
use clap::Parser;
use r2cli::open_core;

/// radare2-rust: reverse engineering framework.
#[derive(Parser)]
#[command(name = "r2", version, about)]
struct Args {
    /// File to open (use - for stdin, omit for an empty session).
    file: Option<String>,

    /// Run commands, then exit. May be repeated.
    #[arg(short, long)]
    commands: Vec<String>,

    /// Quiet: skip the banner.
    #[arg(short, long)]
    quiet: bool,

    /// Open the file writable.
    #[arg(short, long)]
    write: bool,

    /// Target architecture (default x86).
    #[arg(short, long)]
    arch: Option<String>,

    /// Target bitness (default 64).
    #[arg(short, long)]
    bits: Option<u32>,

    /// Set a config key=value. May be repeated.
    #[arg(short, long)]
    eval: Vec<String>,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let mut core = open_core(args.file.as_deref(), args.write)?;
    if let Some(arch) = &args.arch {
        core.config.set_str("asm.arch", arch);
    }
    if let Some(bits) = args.bits {
        core.config.set_int("asm.bits", i64::from(bits));
    }
    for kv in &args.eval {
        let Some((k, v)) = kv.split_once('=') else {
            anyhow::bail!("-e needs key=value, got '{kv}'");
        };
        core.config
            .set(k.trim(), v.trim())
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    if args.commands.is_empty() {
        if !args.quiet {
            println!(
                "radare2-rust {} -- reverse engineering framework",
                env!("CARGO_PKG_VERSION")
            );
            println!("Type ? for help, q to quit.");
        }
        r2shell::run_repl(&mut core)?;
    } else {
        r2shell::run_commands(&mut core, &args.commands)?;
    }
    Ok(())
}

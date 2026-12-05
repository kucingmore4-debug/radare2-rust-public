use anyhow::Result;
use clap::Parser;
use r2cli::open_core;
use r2ffi::PipeServer;

/// r2agent: serve r2 commands over a pipe (stdin/stdout).
#[derive(Parser)]
#[command(name = "r2agent", version, about)]
struct Args {
    /// File to open (omit for an empty session).
    file: Option<String>,

    /// Open the file writable.
    #[arg(short, long)]
    write: bool,

    /// Use JSON-lines instead of the null-terminated pipe protocol.
    #[arg(long)]
    json_lines: bool,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let core = open_core(args.file.as_deref(), args.write)?;
    let mut server = PipeServer::new(core);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    if args.json_lines {
        server.serve_lines(stdin.lock(), stdout.lock())?;
    } else {
        server.serve(stdin.lock(), stdout.lock())?;
    }
    Ok(())
}

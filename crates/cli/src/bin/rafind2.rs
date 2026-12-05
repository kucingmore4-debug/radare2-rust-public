use anyhow::Result;
use clap::Parser;
use r2cli::open_core_raw;
use serde_json::json;

/// rafind2: search a file for a string or hex pattern.
#[derive(Parser)]
#[command(name = "rafind2", version, about)]
struct Args {
    /// File to search.
    file: String,

    /// String to search for.
    #[arg(short, long)]
    string: Option<String>,

    /// Hex pattern to search for.
    #[arg(short = 'x', long)]
    hex: Option<String>,

    /// Max hits to report (default 1024).
    #[arg(short, long)]
    max: Option<usize>,

    /// JSON output.
    #[arg(short, long)]
    json: bool,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let pattern: Vec<u8> = match (&args.string, &args.hex) {
        (Some(s), _) => s.as_bytes().to_vec(),
        (None, Some(h)) => {
            let h: String = h.chars().filter(|c| !c.is_whitespace()).collect();
            r2util::hex::decode(&h)?
        }
        (None, None) => anyhow::bail!("rafind2 needs -s <string> or -x <hex>"),
    };
    // Search needs only the raw bytes, never the binary-format parse
    // (sections/symbols); opening raw keeps the ~70k-symbol parse off
    // the resident set on large libraries.
    let mut core = open_core_raw(Some(&args.file), false)?;
    if let Some(max) = args.max {
        core.config.set_int("search.maxhits", max as i64);
    }
    let hits = core.search_bytes(&pattern)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "file": args.file,
                "hits": hits,
            }))?
        );
        return Ok(());
    }
    for h in hits {
        println!("0x{h:08x}");
    }
    Ok(())
}

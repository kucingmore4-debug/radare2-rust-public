use anyhow::Result;
use clap::Parser;
use r2cli::read_input;
use serde_json::json;

/// radiff2: byte-level diff of two files.
#[derive(Parser)]
#[command(name = "radiff2", version, about)]
struct Args {
    /// First file.
    a: String,

    /// Second file.
    b: String,

    /// Only print the count of differing bytes.
    #[arg(short, long)]
    quiet: bool,

    /// Print the similarity ratio (0.0-1.0).
    #[arg(short, long)]
    similarity: bool,

    /// JSON output.
    #[arg(short, long)]
    json: bool,
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    let a = read_input(Some(&args.a))?;
    let b = read_input(Some(&args.b))?;
    let max_len = a.len().max(b.len());
    let mut diffs: Vec<(u64, u8, u8)> = Vec::new();
    let mut equal = 0u64;
    for i in 0..max_len {
        let (x, y) = (a.get(i), b.get(i));
        match (x, y) {
            (Some(x), Some(y)) if x == y => equal += 1,
            (Some(x), Some(y)) => {
                if diffs.len() < 64 {
                    diffs.push((i as u64, *x, *y));
                }
            }
            (Some(x), None) => {
                if diffs.len() < 64 {
                    diffs.push((i as u64, *x, 0));
                }
            }
            (None, Some(y)) => {
                if diffs.len() < 64 {
                    diffs.push((i as u64, 0, *y));
                }
            }
            (None, None) => {}
        }
    }
    let total_diffs = (max_len as u64).saturating_sub(equal);
    let similarity = if max_len == 0 {
        1.0
    } else {
        equal as f64 / max_len as f64
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "a_size": a.len(),
                "b_size": b.len(),
                "diff_bytes": total_diffs,
                "similarity": similarity,
                "diffs": diffs.iter().map(|(o, x, y)| json!({"offset": o, "a": x, "b": y})).collect::<Vec<_>>(),
            }))?
        );
        return Ok(());
    }
    if args.similarity {
        println!("{similarity:.4}");
        return Ok(());
    }
    if args.quiet {
        println!("{total_diffs}");
        return Ok(());
    }
    if total_diffs == 0 {
        println!("files are identical");
        return Ok(());
    }
    println!(
        "{} differing bytes (showing first {})",
        total_diffs,
        diffs.len()
    );
    for (off, x, y) in &diffs {
        println!("  0x{off:08x}: 0x{x:02x} != 0x{y:02x}");
    }
    Ok(())
}

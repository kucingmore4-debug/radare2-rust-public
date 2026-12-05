use anyhow::Result;
use clap::{CommandFactory, Parser};
use r2cli::read_input;
use r2core::{ALGORITHMS, hash};
use std::io::Write;

/// rahash2: hash files.
#[derive(Parser)]
#[command(name = "rahash2", version, about)]
struct Args {
    /// File to hash (use - or omit for stdin).
    file: Option<String>,

    /// Algorithm: md5, sha1, sha256, sha384, sha512, crc32, adler32, xxhash64, md4,
    /// fletcher8/16/32/64, xorpair, parity, hamdist, pcprint, mod255, luhn, elf,
    /// sip, strhash, ssdeep, or all.
    #[arg(short, long, default_value = "md5")]
    algo: String,

    /// JSON output.
    #[arg(short, long)]
    json: bool,

    /// Encrypt with this algorithm (blowfish, serpent-ecb, ed25519,
    /// cps2, or a muta charset). Use -S to set the key.
    #[arg(short = 'E', long)]
    encrypt: Option<String>,

    /// Decrypt with this algorithm (blowfish, serpent-ecb, cps2, or a
    /// muta charset). Use -S to set the key.
    #[arg(short = 'D', long)]
    decrypt: Option<String>,

    /// Seed/key for -E/-D (hexa or s:string; @file reads a file,
    /// - reads stdin, ^ prefixes).
    #[arg(short = 'S', long)]
    seed: Option<String>,

    /// Initialization vector for -E/-D (hexa or s:string).
    #[arg(short = 'I', long)]
    iv: Option<String>,

    /// Hash/encrypt this string instead of files.
    #[arg(short, long)]
    string: Option<String>,

    /// Output in hexpairs instead of binary/plain.
    #[arg(short = 'X', long)]
    hex: bool,

    /// List muta plugins usable with -E/-D.
    #[arg(short = 'L', long)]
    list: bool,
}

/// Muta plugins this `rahash2` can encrypt/decrypt with, in the
/// reference's `-L` format (`{type:<4} {name:>12}  {desc}`).
const MUTA_LIST: &[(&str, &str, &str)] = &[
    (
        "cryp",
        "blowfish",
        "Bruce Schneier's symetric-key block cipher",
    ),
    // Round 17: the 22 muta charset plugins, in the reference's
    // `-L` order (alphabetical by name).
    ("char", "arabic.iso", "arabic ISO stub"),
    ("char", "arabic.win", "arabic Windows stub"),
    ("char", "ascii", "ASCII character set encoding/decoding"),
    ("char", "ascii.ansi", "ASCII ANSI stub"),
    ("char", "ascii.oem", "ASCII OEM stub"),
    ("char", "big5", "Big5 stub"),
    ("char", "cyrillic.iso", "Cyrillic ISO stub"),
    ("char", "cyrillic.win", "Windows-1251 (partial)"),
    ("char", "ebcdic37", "EBCDIC CP37 charset"),
    ("char", "greek.iso", "Greek ISO stub"),
    ("char", "greek.win", "Windows-1253 (partial)"),
    ("char", "hebrew.iso", "Hebrew ISO stub"),
    ("char", "hebrew.win", "Hebrew Windows stub"),
    ("char", "hiragana", "Hiragana stub"),
    ("char", "iso8859_1", "ISO-8859-1 charset"),
    ("char", "iso_646", "ISO 646 (IRV)"),
    ("char", "jis7", "JIS 7-bit Roman (ASCII-like)"),
    ("char", "katakana", "Katakana mapping (legacy-compatible)"),
    ("char", "macintosh", "Macintosh Roman (partial)"),
    (
        "char",
        "pokemon",
        "Transcode from/to Pokémon charset used in Gen 1 games",
    ),
    ("char", "pokered", "Pokemon Red charset"),
    ("char", "seven", "7-bit character set encoding/decoding"),
    ("cryp", "cps2", "Capcom Play System 2"),
    (
        "sign",
        "ed25519",
        "Elliptic curve pubkey cryptographic algorithm used for signing and verification",
    ),
    (
        "cryp",
        "serpent-ecb",
        "Serpent block cipher with Electronic Code Book mode",
    ),
];

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    if args.list {
        for (ty, name, desc) in MUTA_LIST {
            println!("{ty:<4} {name:>12}  {desc}");
        }
        return Ok(());
    }
    if let Some(algo) = args.encrypt.clone().or_else(|| args.decrypt.clone()) {
        return crypt_main(&args, &algo, args.encrypt.is_some());
    }
    let data = read_input(args.file.as_deref())?;
    let name = args.file.as_deref().unwrap_or("-");
    let algos: Vec<&str> = if args.algo == "all" {
        ALGORITHMS.to_vec()
    } else {
        vec![args.algo.as_str()]
    };
    if args.json {
        let mut out = serde_json::Map::new();
        for algo in &algos {
            out.insert(
                algo.to_string(),
                serde_json::Value::String(hash(algo, &data)?),
            );
        }
        out.insert("file".into(), serde_json::Value::String(name.into()));
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    for algo in &algos {
        println!("{}: {}  {}", algo, hash(algo, &data)?, name);
    }
    Ok(())
}

/// Parse a `-S`/`-I` seed the way the reference's `do_hash_seed`
/// does: `s:string` is raw bytes, `0x...`/hexpairs are decoded,
/// `@file` reads a file, `-` reads stdin, a leading `^` is a
/// prefix flag (ignored for crypto). A value that is not valid hex
/// falls back to the raw string with a warning.
fn parse_seed(seed: &str) -> Result<Vec<u8>> {
    let s = seed.strip_prefix('^').unwrap_or(seed);
    if s == "-" {
        return read_input(Some("-"));
    }
    if let Some(path) = s.strip_prefix('@') {
        return Ok(std::fs::read(path)?);
    }
    if let Some(text) = s.strip_prefix("s:") {
        return Ok(text.as_bytes().to_vec());
    }
    let hex = s.strip_prefix("0x").unwrap_or(s);
    match r2crypto::hex_decode(hex) {
        Ok(bytes) if !bytes.is_empty() => Ok(bytes),
        _ => {
            eprintln!("WARN: Expected seed/key in hexpair format, use 0x or s: prefix instead");
            Ok(s.as_bytes().to_vec())
        }
    }
}

/// Print a crypt result the way the reference's `print_result`
/// does: raw bytes by default, hexpairs with `-X`, or
/// `{"algo","mode","data":[bytes...]}` with `-j`.
fn print_crypt_result(args: &Args, algo: &str, result: &[u8]) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if args.hex {
        for b in result {
            write!(out, "{b:02x}")?;
        }
        writeln!(out)?;
    } else if args.json {
        let data: Vec<String> = result.iter().map(|b| b.to_string()).collect();
        // The reference's mode field is `ro->direction? "encrypt":
        // "decrypt"`, but both enum values are nonzero
        // (R_MUTA_OP_DECRYPT = 1, R_MUTA_OP_ENCRYPT = 2), so it
        // always prints "encrypt" — even for -D.
        writeln!(
            out,
            "{{\"algo\":\"{algo}\",\"mode\":\"encrypt\",\"data\":[{}]}}",
            data.join(",")
        )?;
    } else {
        out.write_all(result)?;
        out.flush()?;
    }
    Ok(())
}

fn crypt_main(args: &Args, algo: &str, encrypt: bool) -> Result<()> {
    // The reference prints its usage and exits 0 when crypt mode
    // has no input source at all (no -s, no file) — before any key
    // or algorithm check.
    if args.string.is_none() && args.file.is_none() {
        Args::command().print_help()?;
        return Ok(());
    }
    // The reference's direction messages use `direction? ... : ...`
    // ternaries, but both enum values are nonzero
    // (R_MUTA_OP_DECRYPT = 1, R_MUTA_OP_ENCRYPT = 2), so they
    // always say "Encryption"/"encryption" — even for -D.
    let direction = "encryption";
    // The reference checks the key before looking the algorithm up.
    let Some(seed) = &args.seed else {
        eprintln!("ERROR: Encryption key not defined. Use -S [key]");
        std::process::exit(1);
    };
    let key = parse_seed(seed)?;
    let known = matches!(
        algo,
        "blowfish" | "serpent-ecb" | "serpent" | "ed25519" | "cps2"
    ) || r2crypto::is_charset_plugin(algo);
    if !known {
        eprintln!("ERROR: Unknown {direction} algorithm '{algo}'");
        std::process::exit(1);
    }
    // The reference's three plugins have no IV support: any -I is
    // rejected after the key is accepted.
    let key_ok = match algo {
        "blowfish" => !(key.is_empty() || key.len() > 56),
        "serpent-ecb" | "serpent" => matches!(key.len(), 16 | 24 | 32),
        "cps2" => matches!(key.len(), 8 | 20),
        _ if r2crypto::is_charset_plugin(algo) => !key.is_empty(),
        _ => matches!(key.len(), 32 | 64),
    };
    if !key_ok {
        // A charset with an empty key reports the same "key not
        // defined" error as a missing key (probed against the
        // reference), and exits 1.
        if r2crypto::is_charset_plugin(algo) {
            eprintln!("ERROR: Encryption key not defined. Use -S [key]");
            std::process::exit(1);
        }
        match algo {
            "serpent-ecb" | "serpent" => {
                eprintln!("INFO: key_length: {}", key.len());
                eprintln!("ERROR: Invalid key");
            }
            "ed25519" => {
                eprintln!("ERROR: Invalid key length");
                eprintln!("ERROR: Invalid key");
            }
            _ => eprintln!("ERROR: Invalid key"),
        }
        return Ok(());
    }
    if args.iv.is_some() {
        eprintln!("ERROR: Invalid IV");
        return Ok(());
    }
    // Ed25519 only signs (encrypt direction); decrypt yields no
    // output, like the reference's `update` returning false.
    if algo == "ed25519" && !encrypt {
        return Ok(());
    }
    let data = match &args.string {
        Some(s) => s.as_bytes().to_vec(),
        None => read_input(args.file.as_deref())?,
    };
    let result: Vec<u8> = match algo {
        "blowfish" => {
            let bf = r2crypto::Blowfish::new(&key).unwrap();
            let res = if encrypt {
                bf.encrypt(&data)
            } else {
                bf.decrypt(&data)
            };
            match res {
                Ok(out) => out,
                Err(_) => {
                    // The reference logs the error and emits the
                    // input length in zero bytes (note the two
                    // different message shapes).
                    if encrypt {
                        eprintln!(
                            "ERROR: Invalid input length {}. Expected length is multiple of 8 bytes",
                            data.len()
                        );
                    } else {
                        eprintln!(
                            "Invalid input length {}. Expected length is multiple of 8 bytes.",
                            data.len()
                        );
                    }
                    vec![0; data.len()]
                }
            }
        }
        "serpent-ecb" | "serpent" => {
            let s = r2crypto::Serpent::new(&key).unwrap();
            // The plugin logs the accepted key on stderr.
            eprintln!("INFO: key_length: {}", key.len());
            eprintln!("INFO: key_size: {}", key.len() * 8);
            if encrypt {
                s.encrypt(&data)
            } else {
                s.decrypt(&data)
            }
        }
        "cps2" => {
            let c = r2crypto::Cps2::new(&key).unwrap();
            if encrypt {
                c.encrypt(&data)
            } else {
                c.decrypt(&data)
            }
        }
        // Charsets ignore the direction: the reference never sets
        // the session direction, so both -E and -D run the plugin
        // update with the fresh-session direction — the stub
        // charsets echo the input, the rest emit nothing.
        _ if r2crypto::is_charset_plugin(algo) => {
            r2crypto::charset_crypt(algo, &data).unwrap_or_default()
        }
        _ => r2crypto::ed25519_sign(&key, &data).unwrap().to_vec(),
    };
    print_crypt_result(args, algo, &result)
}

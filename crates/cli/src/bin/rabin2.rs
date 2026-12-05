use anyhow::Result;
use clap::Parser;
use r2cli::open_core;
use r2core::BinInfo;
use serde_json::json;

/// The virtual address as the reference prints it: its
/// `r_bin_get_vaddr` realigns Thumb entry addresses (clears the low
/// bit) when the file is a 32-bit ARM Thumb binary and the entry's
/// file offset sits in an executable section named `*text*`.
/// `BinInfo::thumb` already carries the reference's Thumb detection
/// (odd entry point, or Thumb mapping symbols / functions).
fn display_vaddr(bin: &BinInfo, e: &r2bin::Entry) -> u64 {
    if bin.thumb && bin.arch == "arm" && e.vaddr & 1 != 0 {
        let in_text = bin.sections.iter().any(|s| {
            s.exec
                && s.name.contains("text")
                && e.paddr >= s.offset
                && e.paddr < s.offset.saturating_add(s.size)
        });
        if in_text {
            return e.vaddr & !1;
        }
    }
    e.vaddr
}

/// rabin2: print info about a binary file.
#[derive(Parser)]
#[command(name = "rabin2", version, about)]
struct Args {
    /// File to inspect.
    file: String,

    /// Show file info.
    #[arg(short = 'I', long)]
    info: bool,

    /// Show sections.
    #[arg(short = 'S', long)]
    sections: bool,

    /// Show segments (program headers / MZ / NE segments).
    #[arg(long)]
    segments: bool,

    /// Show symbols.
    #[arg(short, long)]
    symbols: bool,

    /// Show imported symbols.
    #[arg(short, long)]
    imports: bool,

    /// Show exported symbols.
    #[arg(short = 'E', long)]
    exports: bool,

    /// Program entry points (-e); given twice (-ee), the
    /// constructor/destructor (init/fini/preinit) entries.
    #[arg(short = 'e', action = clap::ArgAction::Count)]
    entries: u8,

    /// Show strings.
    #[arg(short = 'z', long)]
    strings: bool,

    /// JSON output.
    #[arg(short, long)]
    json: bool,

    /// Force the bin plugin by name (e.g. prg, which has no magic).
    #[arg(short = 'F', long = "force")]
    force: Option<String>,

    /// Write operation: p/<section>/<perms>, c, c/fix, help.
    #[arg(short = 'O', long = "operation")]
    operation: Option<String>,

    /// Output file for write operations (default: in place).
    #[arg(short = 'o', long = "output")]
    output: Option<String>,
}

fn run_operation(args: &Args, op: &str) -> Result<i32> {
    if op == "help" {
        println!("Usage: iO [expression]:");
        println!(" p/.data/rwx       change section permissions");
        println!(
            " c                 verify checksums and code signature hashes (dex, elf, pe, mach-o, snes, smd, sms)"
        );
        println!(" c/fix             rewrite the checksums that do not match");
        return Ok(0);
    }
    let mut data = std::fs::read(&args.file)?;
    let parts: Vec<&str> = op.split('/').collect();
    let rc = match parts.as_slice() {
        ["p", name, perms_str] => {
            let mut perms = 0;
            for c in perms_str.chars() {
                perms |= match c {
                    'r' => r2bin::write::PERM_R,
                    'w' => r2bin::write::PERM_W,
                    'x' => r2bin::write::PERM_X,
                    's' => r2bin::write::PERM_SHAR,
                    _ => 0,
                };
            }
            let patched = r2bin::write::write_pe_scn_perms(&mut data, name, perms)
                .or_else(|| r2bin::write::write_pe64_scn_perms(&mut data, name, perms));
            match patched {
                Some((newperms, patchoff)) => {
                    println!("wx {newperms:08x} @ 0x{patchoff:x}");
                    std::fs::write(args.output.as_deref().unwrap_or(&args.file), &data)?;
                    0
                }
                None => {
                    eprintln!(
                        "ERROR: Cannot patch section '{name}' permissions (unsupported or not found)"
                    );
                    eprintln!("ERROR: Cannot perform operation");
                    1
                }
            }
        }
        ["c"] | ["c", "fix"] => {
            let fix = parts.len() == 2;
            let result = r2bin::write::write_pe_checksum(&mut data, fix)
                .or_else(|| r2bin::write::write_pe64_checksum(&mut data, fix));
            match result {
                Some((mismatches, report)) => {
                    print!("{report}");
                    if fix {
                        std::fs::write(args.output.as_deref().unwrap_or(&args.file), &data)?;
                        0
                    } else if mismatches > 0 {
                        1
                    } else {
                        0
                    }
                }
                None => {
                    eprintln!("ERROR: Cannot perform operation");
                    1
                }
            }
        }
        _ => {
            eprintln!("ERROR: Unknown operation. use -O help");
            1
        }
    };
    Ok(rc)
}

fn main() -> Result<()> {
    r2cli::reset_sigpipe();
    let args = Args::parse();
    if let Some(op) = &args.operation {
        std::process::exit(run_operation(&args, op)?);
    }
    let mut core = open_core(Some(&args.file), false)?;
    if let Some(name) = &args.force
        && !core.reload_bin_forced(name)
    {
        eprintln!("ERROR: Cannot open file");
        std::process::exit(1);
    }
    let any = args.info
        || args.sections
        || args.segments
        || args.symbols
        || args.imports
        || args.exports
        || args.strings
        || args.entries > 0;
    let info = args.info || !any;
    let bin = core.bin.as_ref();
    if args.json {
        let mut out = json!({});
        if info {
            out["info"] = core.info_json();
        }
        if let Some(bin) = bin {
            if args.entries > 0 {
                // -e lists program entries under "entries"; -ee lists
                // the init/fini entries under "initfini", like the
                // reference. A program entry carries "haddr", an
                // init/fini entry "hpaddr"; "hvaddr" is present only
                // when set.
                let initfini = args.entries >= 2;
                let list: Vec<serde_json::Value> = bin
                    .entries
                    .iter()
                    .filter(|e| (e.kind == r2bin::EntryKind::Program) != initfini)
                    .map(|e| {
                        let mut o = serde_json::Map::new();
                        o.insert("paddr".into(), json!(e.paddr));
                        o.insert("vaddr".into(), json!(display_vaddr(bin, e)));
                        o.insert("baddr".into(), json!(e.baddr));
                        o.insert("laddr".into(), json!(0));
                        if let Some(hv) = e.hvaddr {
                            o.insert("hvaddr".into(), json!(hv));
                        }
                        let key = if e.kind == r2bin::EntryKind::Program {
                            "haddr"
                        } else {
                            "hpaddr"
                        };
                        o.insert(key.into(), json!(e.hpaddr));
                        o.insert("type".into(), json!(e.kind.name()));
                        serde_json::Value::Object(o)
                    })
                    .collect();
                out[if initfini { "initfini" } else { "entries" }] = json!(list);
            }
            if args.sections {
                out["sections"] = json!(bin.sections);
            }
            if args.segments {
                // Segments live in their own vec: every parser pushes
                // them to `BinFile.segments`, so filtering `sections`
                // by `is_segment` always came back empty (round 22).
                out["segments"] = json!(bin.segments);
            }
            if args.symbols {
                out["symbols"] = json!(bin.symbols);
            }
            if args.imports {
                // Imported symbols first; then module-level imports
                // (e.g. NE DLL names) that have no symbol of their
                // own, as symbol-shaped entries.
                let mut imports = json!(bin.imports());
                let shown: Vec<&str> = bin.imports().iter().map(|s| s.name.as_str()).collect();
                if let Some(list) = imports.as_array_mut() {
                    for imp in &bin.raw_imports {
                        if !shown.contains(&imp.name.as_str()) {
                            list.push(json!({
                                "name": imp.name,
                                "addr": imp.addr,
                                "size": 0,
                                "kind": "unknown",
                                "imported": true,
                                "bind": "unknown",
                                "thumb": false,
                            }));
                        }
                    }
                }
                out["imports"] = imports;
            }
            if args.exports {
                out["exports"] = json!(bin.exports());
            }
        }
        if args.strings {
            let strs: Vec<_> = core
                .strings(4)?
                .into_iter()
                .map(|(addr, s)| json!({"addr": addr, "string": s}))
                .collect();
            out["strings"] = json!(strs);
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if info {
        println!("{}", core.info_text());
    }
    if let Some(bin) = bin {
        if args.entries > 0 {
            let initfini = args.entries >= 2;
            let list: Vec<_> = bin
                .entries
                .iter()
                .filter(|e| (e.kind == r2bin::EntryKind::Program) != initfini)
                .collect();
            // The reference prints the table header only when there
            // is at least one entry to show.
            if !list.is_empty() {
                println!("paddr      vaddr      phaddr     vhaddr     type");
                println!("------------------------------------------------");
                for e in list {
                    let hp = if e.hpaddr == u64::MAX {
                        "----------".to_string()
                    } else {
                        format!("0x{:08x}", e.hpaddr)
                    };
                    let hv = match e.hvaddr {
                        Some(v) => format!("0x{v:08x}"),
                        None => "----------".to_string(),
                    };
                    println!(
                        "0x{:08x} 0x{:08x} {} {} {}",
                        e.paddr,
                        display_vaddr(bin, e),
                        hp,
                        hv,
                        e.kind.name()
                    );
                }
            }
        }
        if args.sections {
            println!("sections:");
            for s in bin.sections.iter().filter(|s| !s.is_segment) {
                println!(
                    "  0x{:08x} 0x{:08x} {:#8x} {}",
                    s.addr, s.offset, s.size, s.name
                );
            }
        }
        if args.segments {
            println!("segments:");
            for s in &bin.segments {
                println!(
                    "  0x{:08x} 0x{:08x} {:#8x} {}",
                    s.addr, s.offset, s.size, s.name
                );
            }
        }
        if args.symbols {
            println!("symbols:");
            for s in &bin.symbols {
                let name = if s.imported {
                    format!("imp.{}", s.name)
                } else {
                    s.name.clone()
                };
                let name = r2util::string::truncate(&name, 511);
                if s.imported && s.addr == 0 {
                    println!("  ---------- {:#6x} {}", s.size, name);
                } else {
                    println!("  0x{:08x} {:#6x} {}", s.addr, s.size, name);
                }
            }
        }
        if args.imports {
            println!("imports:");
            for s in bin.imports() {
                if s.addr == 0 {
                    println!("  ---------- {}", s.name);
                } else {
                    println!("  0x{:08x} {}", s.addr, s.name);
                }
            }
            // Module-level imports (e.g. NE DLL names) that have no
            // symbol of their own.
            let shown: Vec<&str> = bin.imports().iter().map(|s| s.name.as_str()).collect();
            for imp in &bin.raw_imports {
                if shown.contains(&imp.name.as_str()) {
                    continue;
                }
                if imp.addr == 0 {
                    println!("  ---------- {}", imp.name);
                } else {
                    println!("  0x{:08x} {}", imp.addr, imp.name);
                }
            }
        }
        if args.exports {
            println!("exports:");
            for s in bin.exports() {
                println!("  0x{:08x} {}", s.addr, s.name);
            }
        }
    }
    if args.strings {
        println!("strings:");
        for (addr, s) in core.strings(4)? {
            println!("  0x{addr:08x} {}", r2util::string::escape_str(&s));
        }
    }
    Ok(())
}

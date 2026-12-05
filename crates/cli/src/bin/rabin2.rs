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

fn parse_num(s: &str) -> u64 {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        s.parse::<u64>().unwrap_or(0)
    }
}

/// Reference `r_str_rwx`: atoi, else r/w/x/s/m letters; "---" and
/// "s---" are valid zero, anything else empty is -1.
fn parse_perms(s: &str) -> i32 {
    let numeric = parse_num(s) as i32;
    if numeric >= 1 {
        return numeric;
    }
    let atoi: i32 = {
        let digits: String = s
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        digits.parse().unwrap_or(0)
    };
    if atoi != 0 {
        return if !(0..32).contains(&atoi) { -1 } else { atoi };
    }
    let mut ret = 0;
    for (c, v) in [('s', 8), ('m', 16), ('r', 4), ('w', 2), ('x', 1)] {
        if s.contains(c) {
            ret |= v;
        }
    }
    if ret == 0 && s != "---" && s != "s---" {
        -1
    } else {
        ret
    }
}

fn run_operation(args: &Args, op: &str) -> Result<i32> {
    if op == "help" {
        println!("Usage: iO [expression]:");
        println!(" e/0x8048000       change entrypoint");
        println!(" d/s/1024          dump symbols");
        println!(" d/S/.text         dump section");
        println!(" r/.data/1024      resize section");
        println!(" R                 remove RPATH");
        println!(" a/l/LIBRARY      add ELF DT_NEEDED or Mach-O LC_LOAD_DYLIB");
        println!(" w/weak//usr/lib/libfoo.dylib    make Mach-O dylib load weak");
        println!(" w/strong//usr/lib/libfoo.dylib  make Mach-O dylib load required");
        println!(" w/symweak/NAME    make an ELF or Mach-O import weak");
        println!(" w/symstrong/NAME  restore a required ELF or Mach-O import");
        println!(" p/.data/rwx       change section permissions");
        println!(
            " P/LOAD0/rwx       change segment permissions (elf: LOAD0, GNU_STACK, PHDR, ...; mach-o: __TEXT, __DATA, ...)"
        );
        println!(
            " c                 verify checksums and code signature hashes (dex, elf, pe, mach-o, snes, smd, sms)"
        );
        println!(" c/fix             rewrite the checksums that do not match");
        println!(" C                 show LDID entitlements");
        return Ok(0);
    }
    let mut data = std::fs::read(&args.file)?;
    let output = args.output.as_deref().unwrap_or(&args.file);
    // Reference split: arg / ptr / ptr2 (ptr2 keeps any slashes).
    let (arg, rest) = match op.split_once('/') {
        Some((a, r)) => (a, Some(r)),
        None => (op, None),
    };
    let (ptr, ptr2) = match rest {
        Some(r) => match r.split_once('/') {
            Some((a, b)) => (Some(a), Some(b)),
            None => (Some(r), None),
        },
        None => (None, None),
    };
    let unknown = || {
        eprintln!("ERROR: Unknown operation. use -O help");
        1
    };
    let cannot = || {
        eprintln!("ERROR: Cannot perform operation");
        1
    };
    let rc = match arg {
        "e" => {
            let addr = ptr.map(parse_num).unwrap_or(0);
            let patched = r2bin::write::write_elf_entry(&mut data, addr)
                .or_else(|| r2bin::write::write_elf64_entry(&mut data, addr));
            match patched {
                Some(line) => {
                    print!("{line}");
                    std::fs::write(output, &data)?;
                    0
                }
                None => cannot(),
            }
        }
        "r" => match (ptr, ptr2) {
            (Some(name), Some(size)) if !size.is_empty() => {
                let size = parse_num(size);
                let mut vec = data.clone();
                let (done, log) = r2bin::write::write_elf_scn_resize(&mut vec, name, size);
                let (done, log) = if done.is_some() || !log.is_empty() {
                    (done, log)
                } else {
                    r2bin::write::write_elf64_scn_resize(&mut vec, name, size)
                };
                eprint!("{log}");
                match done {
                    Some(_) => {
                        std::fs::write(output, &vec)?;
                        0
                    }
                    None => cannot(),
                }
            }
            _ => unknown(),
        },
        "R" => {
            // The reference ignores rpath_del's result, and
            // del_rpath patches the ELF object's buffer rather
            // than the bin file buffer rabin2 writes out, so the
            // output image is unchanged.
            let mut scratch = data.clone();
            let _ = r2bin::write::write_elf_rpath_del(&mut scratch)
                || r2bin::write::write_elf64_rpath_del(&mut scratch);
            std::fs::write(output, &data)?;
            0
        }
        "a" => match (ptr, ptr2) {
            (Some("l"), Some(lib)) if !lib.is_empty() => {
                let mut vec = data.clone();
                let elf_ok = r2bin::write::write_elf_addlib(&mut vec, lib)
                    || r2bin::write::write_elf64_addlib(&mut vec, lib);
                let mach = if elf_ok {
                    Ok(None)
                } else {
                    vec = data.clone();
                    match r2bin::write::write_mach0_addlib(&mut vec, lib) {
                        Ok(log) => Ok(log),
                        Err(e1) => {
                            vec = data.clone();
                            r2bin::write::write_mach064_addlib(&mut vec, lib)
                                .map_err(|e2| e2.or(e1))
                        }
                    }
                };
                match mach {
                    Ok(log) => {
                        if let Some(log) = log {
                            eprintln!("{log}");
                        }
                        std::fs::write(output, &vec)?;
                        0
                    }
                    Err(log) => {
                        if let Some(log) = log {
                            eprintln!("{log}");
                        }
                        eprintln!(
                            "ERROR: Cannot add library (unsupported format or layout, or invalid name)"
                        );
                        1
                    }
                }
            }
            (Some("l"), _) => {
                eprintln!(
                    "ERROR: Cannot add library (unsupported format or layout, or invalid name)"
                );
                1
            }
            _ => unknown(),
        },
        "w" => match (ptr, ptr2) {
            (Some(kind), Some(name)) if !name.is_empty() => {
                let result = match kind {
                    "weak" | "strong" => {
                        let weak = kind == "weak";
                        let mut trial = data.clone();
                        match r2bin::write::write_mach0_lib_weak(&mut trial, name, weak) {
                            Ok(()) => {
                                data = trial;
                                Ok(())
                            }
                            Err(e1) => {
                                let mut trial = data.clone();
                                match r2bin::write::write_mach064_lib_weak(&mut trial, name, weak) {
                                    Ok(()) => {
                                        data = trial;
                                        Ok(())
                                    }
                                    Err(e2) => Err(e2.or(e1)),
                                }
                            }
                        }
                    }
                    "symweak" | "symstrong" => {
                        let weak = kind == "symweak";
                        let mut trial = data.clone();
                        match r2bin::write::write_elf_symbol_weak(&mut trial, name, weak) {
                            Ok(()) => {
                                data = trial;
                                Ok(())
                            }
                            Err(e1) => {
                                let mut trial = data.clone();
                                match r2bin::write::write_elf64_symbol_weak(&mut trial, name, weak)
                                {
                                    Ok(()) => {
                                        data = trial;
                                        Ok(())
                                    }
                                    Err(e2) => {
                                        let mut trial = data.clone();
                                        match r2bin::write::write_mach0_symbol_weak(
                                            &mut trial, name, weak,
                                        ) {
                                            Ok(()) => {
                                                data = trial;
                                                Ok(())
                                            }
                                            Err(e3) => {
                                                let mut trial = data.clone();
                                                match r2bin::write::write_mach064_symbol_weak(
                                                    &mut trial, name, weak,
                                                ) {
                                                    Ok(()) => {
                                                        data = trial;
                                                        Ok(())
                                                    }
                                                    Err(e4) => Err(e4.or(e3).or(e2).or(e1)),
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        return Ok(unknown());
                    }
                };
                match result {
                    Ok(()) => {
                        std::fs::write(output, &data)?;
                        0
                    }
                    Err(msg) => {
                        if let Some(msg) = msg {
                            eprintln!("{msg}");
                        }
                        eprintln!(
                            "ERROR: Cannot change weak binding (unsupported, missing, or ambiguous name)"
                        );
                        1
                    }
                }
            }
            _ => unknown(),
        },
        "p" | "P" => match (ptr, ptr2) {
            (Some(name), Some(perms_str)) if !perms_str.is_empty() => {
                let perms = parse_perms(perms_str);
                if perms < 0 {
                    eprintln!("ERROR: Invalid permissions string ({perms_str})");
                    1
                } else if arg == "P" {
                    let patched = match r2bin::write::write_elf_seg_perms(&mut data, name, perms) {
                        Ok(v) => Ok(v),
                        Err(e1) => {
                            match r2bin::write::write_elf64_seg_perms(&mut data, name, perms) {
                                Ok(v) => Ok(v),
                                Err(e2) => match r2bin::write::write_mach0_seg_perms(
                                    &mut data, name, perms,
                                ) {
                                    Ok(v) => Ok(v),
                                    Err(e3) => r2bin::write::write_mach064_seg_perms(
                                        &mut data, name, perms,
                                    )
                                    .map_err(|e4| e4.or(e3).or(e2).or(e1)),
                                },
                            }
                        }
                    };
                    match patched {
                        Ok(_) => {
                            std::fs::write(output, &data)?;
                            0
                        }
                        Err(msg) => {
                            if let Some(msg) = msg {
                                eprintln!("{msg}");
                            }
                            eprintln!(
                                "ERROR: Cannot patch segment '{name}' permissions (unsupported or not found)"
                            );
                            cannot()
                        }
                    }
                } else {
                    let pe = r2bin::write::write_pe_scn_perms(&mut data, name, perms)
                        .or_else(|| r2bin::write::write_pe64_scn_perms(&mut data, name, perms));
                    if let Some((newperms, patchoff)) = pe {
                        println!("wx {newperms:08x} @ 0x{patchoff:x}");
                        std::fs::write(output, &data)?;
                        0
                    } else {
                        let patched =
                            match r2bin::write::write_elf_scn_perms(&mut data, name, perms) {
                                Ok(v) => Ok(v),
                                Err(e1) => {
                                    r2bin::write::write_elf64_scn_perms(&mut data, name, perms)
                                        .map_err(|e2| e2.or(e1))
                                }
                            };
                        match patched {
                            Ok(_) => {
                                std::fs::write(output, &data)?;
                                0
                            }
                            Err(msg) => {
                                if let Some(msg) = msg {
                                    eprintln!("{msg}");
                                }
                                eprintln!(
                                    "ERROR: Cannot patch section '{name}' permissions (unsupported or not found)"
                                );
                                cannot()
                            }
                        }
                    }
                }
            }
            _ => unknown(),
        },
        "c" => {
            if let Some(p) = ptr
                && p != "fix"
            {
                unknown()
            } else {
                let fix = ptr.is_some();
                let result = r2bin::write::write_pe_checksum(&mut data, fix)
                    .or_else(|| r2bin::write::write_pe64_checksum(&mut data, fix))
                    .or_else(|| r2bin::write::write_elf_checksum(&mut data, fix))
                    .or_else(|| r2bin::write::write_elf64_checksum(&mut data, fix))
                    .map(|(n, report)| (n, report, String::new()))
                    .or_else(|| r2bin::write::write_mach0_checksum(&mut data, fix))
                    .or_else(|| r2bin::write::write_mach064_checksum(&mut data, fix));
                match result {
                    Some((mismatches, report, log)) => {
                        print!("{report}");
                        eprint!("{log}");
                        if mismatches < 0 {
                            eprintln!("ERROR: No checksums to verify in this file");
                            1
                        } else if fix && mismatches > 0 {
                            std::fs::write(output, &data)?;
                            0
                        } else if mismatches > 0 && !fix {
                            1
                        } else {
                            0
                        }
                    }
                    None => {
                        eprintln!("ERROR: No checksums to verify in this file");
                        1
                    }
                }
            }
        }
        _ => unknown(),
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

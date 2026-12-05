//! Print basic info about a binary file: format, arch, sections, symbols,
//! imports, exports, relocations and strings. Used by the differential-test
//! harness; output is plain text, one record per line, sorted for stable diffs.

use std::io::Write;
use std::process::ExitCode;

use r2bin::{parse, parse_all};

fn print_bin<W: Write>(w: &mut W, bin: &r2bin::BinFile) -> std::io::Result<()> {
    let thumb = matches!(bin.info.as_ref().map(|i| i.arch), Some(r2bin::Arch::Arm));
    let sym_addr = |s: &r2bin::Symbol| {
        if thumb && s.kind == r2bin::SymbolKind::Func {
            s.addr & !1
        } else {
            s.addr
        }
    };
    if let Some(info) = &bin.info {
        writeln!(w, "format: {}", info.format.name())?;
        writeln!(w, "arch: {}", info.arch.name())?;
        writeln!(w, "bits: {}", info.bits)?;
        writeln!(w, "endian: {:?}", info.endian)?;
        writeln!(w, "entry: {:#x}", info.entry)?;
        writeln!(w, "is_lib: {}", info.is_lib)?;
        if let Some(name) = &info.name {
            writeln!(w, "name: {name}")?;
        }
    }
    for s in &bin.sections {
        writeln!(
            w,
            "{}: {} vaddr={:#x} paddr={:#x} size={:#x} perm={}",
            if s.is_segment { "segment" } else { "section" },
            s.name,
            s.vaddr,
            s.paddr,
            s.size,
            s.perm
        )?;
    }
    for s in &bin.symbols {
        writeln!(
            w,
            "symbol: {} addr={:#x} size={:#x} import={}",
            s.name,
            sym_addr(s),
            s.size,
            s.is_import
        )?;
    }
    for i in &bin.imports {
        writeln!(w, "import: {} lib={} addr={:#x}", i.name, i.lib, i.addr)?;
    }
    for e in &bin.exports {
        let addr = if thumb { e.addr & !1 } else { e.addr };
        writeln!(w, "export: {} addr={:#x}", e.name, addr)?;
    }
    for r in &bin.relocations {
        match r.addend {
            Some(a) => writeln!(
                w,
                "reloc: addr={:#x} kind={} sym={:?} addend={:#x}",
                r.addr, r.kind, r.symbol, a
            )?,
            None => writeln!(
                w,
                "reloc: addr={:#x} kind={} sym={:?}",
                r.addr, r.kind, r.symbol
            )?,
        }
    }
    for s in &bin.strings {
        writeln!(
            w,
            "string: {:#x} {}",
            s.addr,
            r2util::string::escape_str(&s.value)
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: r2bininfo <file> [--all]");
        return ExitCode::from(2);
    }
    let path = &args[1];
    let all = args.iter().any(|a| a == "--all");
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("r2bininfo: cannot read {path}: {e}");
            return ExitCode::from(1);
        }
    };
    let bins = if all {
        parse_all(&data)
    } else {
        parse(&data).map(|b| vec![b])
    };
    let bins = match bins {
        Ok(b) => b,
        Err(e) => {
            eprintln!("r2bininfo: cannot parse {path}: {e}");
            return ExitCode::from(1);
        }
    };
    let stdout = std::io::stdout();
    let mut w = std::io::BufWriter::new(stdout.lock());
    for (i, bin) in bins.iter().enumerate() {
        if bins.len() > 1 && writeln!(w, "=== slice {i} ===").is_err() {
            return ExitCode::from(1);
        }
        if print_bin(&mut w, bin).is_err() {
            return ExitCode::from(1);
        }
    }
    if w.flush().is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

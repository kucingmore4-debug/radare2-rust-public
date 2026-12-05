use r2core::Core;
use r2core::flags::Flag;
use serde_json::json;

use crate::error::{Error, Result};
use crate::help::{general_help, help_for};
use crate::parser::{Parsed, parse_line, split_args};

/// What a command produced.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub output: String,
    pub quit: bool,
    /// Print the output (plus a newline) even when it is empty.
    /// Some commands always end their output with a newline in the
    /// reference, even when the output itself is empty (`ps` on an
    /// empty decoded string prints a bare newline).
    pub always_print: bool,
}

impl Outcome {
    pub fn text(output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            quit: false,
            always_print: false,
        }
    }

    /// Like `text`, but the output is printed even when empty.
    pub fn text_always(output: impl Into<String>) -> Self {
        Self {
            output: output.into(),
            quit: false,
            always_print: true,
        }
    }

    pub fn empty() -> Self {
        Self {
            output: String::new(),
            quit: false,
            always_print: false,
        }
    }

    pub fn quit() -> Self {
        Self {
            output: String::new(),
            quit: true,
            always_print: false,
        }
    }
}

fn num(s: &str) -> Result<u64> {
    r2util::string::parse_int(s).map_err(|e| Error::BadArgs(e.to_string()))
}

fn opt_num(args: &[String], idx: usize, default: u64) -> Result<u64> {
    match args.get(idx) {
        Some(s) => num(s),
        None => Ok(default),
    }
}

/// Run one command line against the core. `;` is handled by the caller.
///
/// A trailing `@ addr` seeks there for this command only, then restores
/// the previous offset. A trailing `> file` (or `>> file`) redirects
/// the command's output into the file instead of returning it.
pub fn dispatch(core: &mut Core, line: &str) -> Result<Outcome> {
    if parse_line(line).is_none() {
        return Ok(Outcome::empty());
    }
    if let Some((cmd, path, append)) = split_redirect(line) {
        let outcome = dispatch(core, cmd)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        use std::io::Write as _;
        opts.open(path)?.write_all(outcome.output.as_bytes())?;
        return Ok(Outcome::empty());
    }
    let Some(p) = parse_line(line) else {
        return Ok(Outcome::empty());
    };
    let (p, tmpseek) = match p.args.split_once(" @ ") {
        Some((base, addr)) => (
            Parsed {
                name: p.name.clone(),
                args: base.trim_end().to_string(),
                json: p.json,
            },
            Some(num(addr.trim())?),
        ),
        None => match p.args.strip_prefix("@ ").and_then(|a| num(a.trim()).ok()) {
            Some(addr) => (
                Parsed {
                    name: p.name.clone(),
                    args: String::new(),
                    json: p.json,
                },
                Some(addr),
            ),
            None => (p, None),
        },
    };
    let Some(tmpseek) = tmpseek else {
        return dispatch_parsed(core, &p);
    };
    let saved = core.offset;
    core.seek(tmpseek)?;
    let out = dispatch_parsed(core, &p);
    core.seek(saved).ok();
    out
}

/// Split `cmd > file` / `cmd >> file` at the first unquoted `>`.
/// Returns the command, the file path, and whether to append.
fn split_redirect(line: &str) -> Option<(&str, &str, bool)> {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '>') => {
                let (cmd, rest) = (&line[..i], &line[i + 1..]);
                let (append, path) = match rest.strip_prefix('>') {
                    Some(p) => (true, p),
                    None => (false, rest),
                };
                let path = path.trim();
                if cmd.trim().is_empty() || path.is_empty() {
                    return None;
                }
                return Some((cmd.trim_end(), path, append));
            }
            (None, _) => {}
        }
    }
    None
}

fn dispatch_parsed(core: &mut Core, p: &Parsed) -> Result<Outcome> {
    if p.name.starts_with('?') {
        return cmd_help(&p.name[1..], &p.args);
    }
    if p.name.starts_with('!') {
        return cmd_shell(&format!("{} {}", &p.name[1..], p.args));
    }
    // `:` runs a command in the reference's r2pipe/JSON mode; at the
    // top level it produces no output and changes nothing.
    if p.name.starts_with(':') {
        return Ok(Outcome::empty());
    }
    if p.name.starts_with('$') {
        return cmd_alias(core, &p.name[1..], &p.args);
    }
    if p.name.starts_with('*') {
        return cmd_pointer(core, &p.name[1..], &p.args);
    }
    if p.name == "=" {
        // List remote connections; this session has none.
        return Ok(Outcome::empty());
    }
    if p.name.starts_with('+') || p.name.starts_with('-') {
        return cmd_seek_delta(core, &p.name);
    }
    if p.name == "." {
        return cmd_interpret(core, &p.args);
    }
    // Attached seek deltas: `s+16`, `s-8`.
    if let Some(rest) = p.name.strip_prefix('s')
        && rest.starts_with(['+', '-'])
    {
        return cmd_seek(core, &[rest.to_string()]);
    }
    // Bin-plugin commands (`i:...`): only pcap implements one
    // (stream reconstruction, libr/bin/p/bin_pcap.c).
    if let Some(sub) = p.name.strip_prefix("i:") {
        let is_pcap = core
            .bin
            .as_ref()
            .is_some_and(|b| b.format == r2core::bin::FileFormat::Pcap);
        if !is_pcap {
            return Err(Error::UnknownCommand(p.name.clone()));
        }
        let data = core
            .io
            .read_vec_at(0, core.size() as usize)
            .map_err(|e| Error::BadArgs(e.to_string()))?;
        let cmd = if p.args.is_empty() {
            sub.to_string()
        } else {
            format!("{sub} {}", p.args)
        };
        return match r2bin::pcap_command(&data, &cmd, &mut core.pcap_cur, core.offset) {
            Some((out, seek)) => {
                if let Some(addr) = seek {
                    core.offset = addr;
                }
                Ok(Outcome::text(out))
            }
            None => Ok(Outcome::empty()),
        };
    }
    let args = split_args(&p.args);
    match p.name.as_str() {
        "q" | "quit" | "exit" => Ok(Outcome::quit()),
        "i" => cmd_info(core, p.json),
        "iS" => cmd_sections(core, p.json),
        "is" => cmd_symbols(core, p.json),
        "iz" => cmd_strings(core, p.json),
        "ie" => cmd_imports(core, p.json),
        "iE" => cmd_exports(core, p.json),
        "s" => cmd_seek(core, &args),
        "pd" => cmd_disasm(core, &args, p.json),
        "pD" => cmd_disasm_len(core, &args),
        "pdg" => cmd_decompile(core, &args, p.json),
        "px" => cmd_hexdump(core, &args),
        "p8" => cmd_hex(core, &args),
        "ps" => cmd_string(core, &args),
        "aaa" => cmd_analyze(core),
        // anal_null plugin: `a:null` does nothing, `a:null?` is
        // its help line (libr/anal/p/anal_null.c).
        "a:null" => Ok(Outcome::empty()),
        "a:null?" => Ok(Outcome::text("| a:null    do nothing")),
        "java" => crate::java::cmd_java(core, &p.args),
        "afl" => cmd_functions(core, p.json),
        "af" => cmd_add_function(core, &args),
        "afn" => cmd_rename_function(core, &args),
        "e" => cmd_config(core, &p.args),
        "f" => cmd_flags(core, &args),
        "f-" => cmd_flag_remove(core, &args),
        "f-*" => {
            core.flags.clear();
            Ok(Outcome::empty())
        }
        "b" => cmd_block(core, &args),
        "ph" => cmd_hash(core, &args),
        "/" => cmd_search(core, &p.args),
        "/x" => cmd_search_hex(core, &p.args),
        "w" => cmd_write(core, &p.args),
        "wx" => cmd_write_hex(core, &p.args),
        "o" => cmd_open(core, &args),
        other => Err(Error::UnknownCommand(other.to_string())),
    }
}

fn cmd_help(topic: &str, args: &str) -> Result<Outcome> {
    let topic = if topic.is_empty() { args } else { topic };
    if topic.is_empty() {
        return Ok(Outcome::text(general_help()));
    }
    match help_for(topic) {
        Some(text) => Ok(Outcome::text(text)),
        None => Err(Error::BadArgs(format!("no help for '{topic}'"))),
    }
}

fn cmd_shell(command: &str) -> Result<Outcome> {
    let command = command.trim();
    if command.is_empty() {
        return Err(Error::BadArgs("! needs a shell command".into()));
    }
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .output()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(Outcome::text(text.trim_end()))
}

fn cmd_info(core: &Core, json: bool) -> Result<Outcome> {
    if json {
        Ok(Outcome::text(serde_json::to_string_pretty(
            &core.info_json(),
        )?))
    } else {
        Ok(Outcome::text(core.info_text()))
    }
}

fn cmd_sections(core: &Core, json: bool) -> Result<Outcome> {
    let Some(bin) = &core.bin else {
        return Ok(Outcome::text("no binary info"));
    };
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&bin.sections)?));
    }
    let mut out = String::new();
    for s in &bin.sections {
        out.push_str(&format!(
            "0x{:08x} 0x{:08x} {:#8x} {}\n",
            s.addr, s.offset, s.size, s.name
        ));
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_symbols(core: &Core, json: bool) -> Result<Outcome> {
    let Some(bin) = &core.bin else {
        return Ok(Outcome::text("no binary info"));
    };
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&bin.symbols)?));
    }
    let mut out = String::new();
    for s in &bin.symbols {
        let name = if s.imported {
            format!("imp.{}", s.name)
        } else {
            s.name.clone()
        };
        let name = r2util::string::truncate(&name, 511);
        if s.imported && s.addr == 0 {
            out.push_str(&format!("---------- {:#6x} {name}\n", s.size));
        } else {
            out.push_str(&format!("0x{:08x} {:#6x} {name}\n", s.addr, s.size));
        }
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_strings(core: &Core, json: bool) -> Result<Outcome> {
    let strs = core.strings(4)?;
    if json {
        let arr: Vec<_> = strs
            .iter()
            .map(|(addr, text)| json!({"addr": addr, "string": text}))
            .collect();
        return Ok(Outcome::text(serde_json::to_string_pretty(&arr)?));
    }
    let mut out = String::new();
    for (addr, text) in strs {
        out.push_str(&format!(
            "0x{addr:08x} {}\n",
            r2util::string::escape_str(&text)
        ));
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_imports(core: &Core, json: bool) -> Result<Outcome> {
    let Some(bin) = &core.bin else {
        return Ok(Outcome::text("no binary info"));
    };
    let imports = bin.imports();
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&imports)?));
    }
    let mut out = String::new();
    for s in imports {
        if s.addr == 0 {
            out.push_str(&format!("---------- {}\n", s.name));
        } else {
            out.push_str(&format!("0x{:08x} {}\n", s.addr, s.name));
        }
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_exports(core: &Core, json: bool) -> Result<Outcome> {
    let Some(bin) = &core.bin else {
        return Ok(Outcome::text("no binary info"));
    };
    let exports = bin.exports();
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&exports)?));
    }
    let mut out = String::new();
    for s in exports {
        out.push_str(&format!("0x{:08x} {}\n", s.addr, s.name));
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_seek(core: &mut Core, args: &[String]) -> Result<Outcome> {
    let Some(arg) = args.first() else {
        return Ok(Outcome::text(format!("0x{:08x}", core.offset)));
    };
    if let Some(rest) = arg.strip_prefix('+') {
        core.seek_relative(num(rest)? as i64)?;
    } else if let Some(rest) = arg.strip_prefix('-') {
        core.seek_relative(-(num(rest)? as i64))?;
    } else if let Ok(addr) = num(arg) {
        core.seek(addr)?;
    } else if let Some(flag) = core.flags.get(arg) {
        let addr = flag.addr;
        core.seek(addr)?;
    } else {
        return Err(Error::BadArgs(format!("cannot seek to '{arg}'")));
    }
    Ok(Outcome::text(format!("0x{:08x}", core.offset)))
}

fn cmd_disasm(core: &Core, args: &[String], json: bool) -> Result<Outcome> {
    let count = opt_num(args, 0, 16)? as usize;
    let insns = core.disasm(count)?;
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&insns)?));
    }
    let mut out = String::new();
    for i in insns {
        out.push_str(&format!("{i}\n"));
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_disasm_len(core: &Core, args: &[String]) -> Result<Outcome> {
    let len = opt_num(args, 0, 32)? as usize;
    let insns = core.disasm_len(core.offset, len)?;
    let mut out = String::new();
    for i in insns {
        out.push_str(&format!("{i}\n"));
    }
    Ok(Outcome::text(out.trim_end()))
}

/// `pdg [addr]`: decompile the function at the current offset (or
/// the given address) to C-like pseudocode with the `r2ghidra`
/// lifter. `pdgj` emits the same as JSON (`name`, `addr`, `code`).
/// `pdc` is deliberately not wired here: the reference's `pdc` is a
/// per-instruction pseudo-C transliteration, not this structured
/// decompiler.
fn cmd_decompile(core: &Core, args: &[String], json: bool) -> Result<Outcome> {
    let addr = match args.first() {
        Some(a) => num(a)?,
        None => core.offset,
    };
    let d = core.decompile_function(addr)?;
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(&json!({
            "name": d.name,
            "addr": d.addr,
            "code": d.pseudocode,
        }))?));
    }
    Ok(Outcome::text(d.pseudocode.trim_end()))
}

fn cmd_hexdump(core: &Core, args: &[String]) -> Result<Outcome> {
    let len = opt_num(args, 0, core.block_size() as u64)? as usize;
    Ok(Outcome::text(core.hexdump(core.offset, len)?))
}

fn cmd_hex(core: &Core, args: &[String]) -> Result<Outcome> {
    let len = opt_num(args, 0, core.block_size() as u64)? as usize;
    let data = core.read_at(core.offset, len)?;
    Ok(Outcome::text(r2util::hex::encode(&data)))
}

fn cmd_string(core: &Core, args: &[String]) -> Result<Outcome> {
    // Bare `ps` prints the block (default `block.size`) and stops
    // at the first NUL in the decoded output; `ps N` prints exactly
    // N bytes. With `cfg.charset` set both go through the charset
    // decoder, like the reference.
    let exact = !args.is_empty();
    let len = opt_num(args, 0, core.block_size() as u64)? as usize;
    Ok(Outcome::text_always(core.print_string_at(
        core.offset,
        len,
        exact,
    )?))
}

fn cmd_analyze(core: &mut Core) -> Result<Outcome> {
    core.analyze_all();
    Ok(Outcome::text(format!(
        "analyzed {} functions",
        core.functions.len()
    )))
}

fn cmd_functions(core: &Core, json: bool) -> Result<Outcome> {
    if json {
        return Ok(Outcome::text(serde_json::to_string_pretty(
            &core.functions,
        )?));
    }
    let mut out = String::new();
    for f in &core.functions {
        out.push_str(&format!("0x{:08x} {:#6x} {}\n", f.addr, f.size, f.name));
    }
    Ok(Outcome::text(out.trim_end()))
}

fn cmd_add_function(core: &mut Core, args: &[String]) -> Result<Outcome> {
    let (addr, name) = match args.len() {
        0 => (core.offset, None),
        1 => match num(&args[0]) {
            Ok(a) => (a, None),
            Err(_) => (core.offset, Some(args[0].clone())),
        },
        _ => (num(&args[0])?, Some(args[1].clone())),
    };
    core.add_function(addr, name);
    Ok(Outcome::text(format!("0x{addr:08x}")))
}

fn cmd_rename_function(core: &mut Core, args: &[String]) -> Result<Outcome> {
    let Some(name) = args.first() else {
        return Err(Error::BadArgs("afn needs a name".into()));
    };
    if core.rename_function(core.offset, name) {
        Ok(Outcome::empty())
    } else {
        Err(Error::BadArgs("no function at current offset".into()))
    }
}

fn cmd_config(core: &mut Core, args: &str) -> Result<Outcome> {
    let args = args.trim();
    if args.is_empty() {
        let mut out = String::new();
        for (k, v) in core.config.keys() {
            let desc = core.config.desc(k).unwrap_or("");
            out.push_str(&format!("{k} = {v}  ; {desc}\n"));
        }
        return Ok(Outcome::text(out.trim_end()));
    }
    if let Some((key, value)) = args.split_once('=') {
        let key = key.trim();
        let value = value.trim();
        if value == "?" {
            // The reference lists the muta charsets one per line,
            // with a trailing blank line for `cfg.charset` and a
            // trailing `none` line for `bin.charset`.
            match key {
                "cfg.charset" => {
                    return Ok(Outcome::text(format!(
                        "{}\n",
                        r2crypto::CHARSET_LIST_NAMES.join("\n")
                    )));
                }
                "bin.charset" => {
                    return Ok(Outcome::text(format!(
                        "{}\n\nnone",
                        r2crypto::CHARSET_LIST_NAMES.join("\n")
                    )));
                }
                _ => {}
            }
        }
        core.config.set(key, value).map_err(Error::BadArgs)?;
        return Ok(Outcome::empty());
    }
    match core.config.get(args) {
        Some(v) => Ok(Outcome::text(format!("{args} = {v}"))),
        None => Err(Error::BadArgs(format!("unknown config key '{args}'"))),
    }
}

fn cmd_flags(core: &mut Core, args: &[String]) -> Result<Outcome> {
    if args.is_empty() {
        let mut out = String::new();
        for f in core.flags.list() {
            out.push_str(&format!("0x{:08x} {:#6x} {}\n", f.addr, f.size, f.name));
        }
        return Ok(Outcome::text(out.trim_end()));
    }
    let name = args[0].clone();
    let addr = match args.get(1) {
        Some(a) => num(a)?,
        None => core.offset,
    };
    let size = opt_num(args, 2, 1)?;
    core.flags.set(Flag::new(name, addr, size));
    Ok(Outcome::empty())
}

fn cmd_flag_remove(core: &mut Core, args: &[String]) -> Result<Outcome> {
    let Some(name) = args.first() else {
        return Err(Error::BadArgs("f- needs a flag name".into()));
    };
    if core.flags.remove(name).is_none() {
        return Err(Error::BadArgs(format!("no flag '{name}'")));
    }
    Ok(Outcome::empty())
}

fn cmd_block(core: &mut Core, args: &[String]) -> Result<Outcome> {
    match args.first() {
        Some(n) => {
            core.config.set_int("block.size", num(n)? as i64);
            Ok(Outcome::empty())
        }
        None => Ok(Outcome::text(core.block_size().to_string())),
    }
}

fn cmd_search(core: &Core, args: &str) -> Result<Outcome> {
    let needle = args.trim();
    if needle.is_empty() {
        return Err(Error::BadArgs("/ needs a string to search for".into()));
    }
    let hits = core.search_bytes(needle.as_bytes())?;
    Ok(Outcome::text(format_string_hits(
        core,
        needle.as_bytes(),
        &hits,
    )))
}

/// One line per hit: address, hit name, and the printable text around
/// the match, 16 bytes either side, wrapped in dots.
fn format_string_hits(core: &Core, needle: &[u8], hits: &[u64]) -> String {
    let mut out = String::new();
    for (i, h) in hits.iter().enumerate() {
        let prectx = (*h).min(16);
        let pre = core
            .read_at(h - prectx, prectx as usize)
            .unwrap_or_default();
        let post = core
            .read_at(h + needle.len() as u64, 16)
            .unwrap_or_default();
        let printable = |b: &[u8]| -> String {
            b.iter()
                .filter(|c| **c >= 0x20 && **c <= 0x7e)
                .map(|c| *c as char)
                .collect()
        };
        out.push_str(&format!(
            "0x{h:08x} hit0_{i} .{}{}{}.\n",
            printable(&pre),
            encode_keyword(needle),
            printable(&post)
        ));
    }
    out.trim_end().to_string()
}

/// Escape a search keyword the way a hit line shows it: backslash and
/// quote gain a backslash, other bytes become \u00XX.
fn encode_keyword(needle: &[u8]) -> String {
    let mut out = String::with_capacity(needle.len());
    for &b in needle {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\u00{b:02x}")),
        }
    }
    out
}

fn cmd_search_hex(core: &Core, args: &str) -> Result<Outcome> {
    let hex: String = args.chars().filter(|c| !c.is_whitespace()).collect();
    let pat = r2util::hex::decode(&hex).map_err(|e| Error::BadArgs(e.to_string()))?;
    let hits = core.search_bytes(&pat)?;
    Ok(Outcome::text(format_hits(&hits)))
}

fn format_hits(hits: &[u64]) -> String {
    let mut out = String::new();
    for h in hits {
        out.push_str(&format!("0x{h:08x}\n"));
    }
    out.trim_end().to_string()
}

/// Hash the current block, as `ph [algo] [len]`: the reference's hash
/// command (hash used to live under `#`, which is a comment now).
/// Bare `ph` lists the available algorithms.
fn cmd_hash(core: &Core, args: &[String]) -> Result<Outcome> {
    if args.is_empty() {
        return Ok(Outcome::text(r2core::ALGORITHMS.join("\n")));
    }
    let (algo, len_word) = if r2core::ALGORITHMS.contains(&args[0].as_str()) {
        (args[0].clone(), args.get(1).cloned())
    } else {
        ("md5".to_string(), Some(args[0].clone()))
    };
    let len = match len_word {
        Some(w) => num(&w)? as usize,
        None => core.block_size(),
    };
    let digest = core.hash_at(&algo, core.offset, len)?;
    Ok(Outcome::text(digest))
}

/// `$` aliases, as in the reference: `$` lists them (`$name` per
/// line), `$name=cmd` defines one, `$name` runs it.
fn cmd_alias(core: &mut Core, name: &str, args: &str) -> Result<Outcome> {
    let rest = if args.is_empty() {
        name.to_string()
    } else {
        format!("{name} {args}")
    };
    if rest == "?" {
        return Ok(Outcome::text(
            "Usage: $[name[=cmd]]\nList aliases, define one, or run it.\n $foo=s 4   define\n $foo       run",
        ));
    }
    if rest.is_empty() {
        let mut names: Vec<&String> = core.aliases.keys().collect();
        names.sort();
        let out: Vec<String> = names.iter().map(|n| format!("${n}")).collect();
        return Ok(Outcome::text(out.join("\n")));
    }
    if let Some((alias, cmd)) = rest.split_once('=') {
        let alias = alias.trim().to_string();
        if alias.is_empty() || alias.contains(char::is_whitespace) {
            return Err(Error::BadArgs("bad alias name".into()));
        }
        core.aliases.insert(alias, cmd.trim().to_string());
        return Ok(Outcome::empty());
    }
    let Some(cmd) = core.aliases.get(rest.trim()).cloned() else {
        return Err(Error::BadArgs(format!("no alias ${}", rest.trim())));
    };
    dispatch(core, &cmd)
}

/// `*addr`: read 8 bytes at addr and print them as a little-endian
/// `0x...` value, as in the reference (`*0` on "hello wo" prints
/// `0x6f77206f6c6c6568`). Short reads are zero-padded.
fn cmd_pointer(core: &Core, name: &str, args: &str) -> Result<Outcome> {
    let addr_text = if name.is_empty() { args } else { name };
    if addr_text.is_empty() {
        return Ok(Outcome::text(
            "Usage: *<addr>\nRead 8 bytes at addr as a little-endian value.",
        ));
    }
    let addr = num(addr_text)?;
    let mut bytes = [0u8; 8];
    let data = core.read_at(addr, 8)?;
    bytes[..data.len()].copy_from_slice(&data);
    Ok(Outcome::text(format!(
        "0x{:016x}",
        u64::from_le_bytes(bytes)
    )))
}

/// `+n` / `-n` seek by delta, `++` / `--` seek by one block, as in
/// the reference (`+` alone prints help; `-` alone needs a number).
fn cmd_seek_delta(core: &mut Core, name: &str) -> Result<Outcome> {
    let (sign, rest) = if let Some(r) = name.strip_prefix('+') {
        (1i64, r)
    } else {
        (-1i64, &name[1..])
    };
    let delta = match rest {
        "" => {
            if sign > 0 {
                return Ok(Outcome::text(
                    "Usage: +n\nSeek n bytes forward, same as s+n.\n++  seek one block forward.",
                ));
            }
            return Err(Error::BadArgs("- needs a number, e.g. -8".into()));
        }
        "+" if sign > 0 => core.block_size() as i64,
        "-" if sign < 0 => core.block_size() as i64,
        _ => num(rest)? as i64,
    };
    core.seek_relative(sign * delta)?;
    Ok(Outcome::text(format!("0x{:08x}", core.offset)))
}

/// `. file`: interpret a script file, running each line in turn.
fn cmd_interpret(core: &mut Core, args: &str) -> Result<Outcome> {
    let path = args.trim();
    if path.is_empty() {
        return Ok(Outcome::empty());
    }
    let text = std::fs::read_to_string(path)?;
    let mut out = String::new();
    for line in text.lines() {
        let outcome = dispatch(core, line)?;
        if !outcome.output.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&outcome.output);
        }
        if outcome.quit {
            break;
        }
    }
    Ok(Outcome::text(out))
}

fn cmd_write(core: &mut Core, args: &str) -> Result<Outcome> {
    if args.is_empty() {
        return Err(Error::BadArgs("w needs a string to write".into()));
    }
    let addr = core.offset;
    // With `cfg.charset` set the string is encoded through the
    // charset first (like the reference `w`), and only the encoded
    // bytes are written, with no NUL terminator.
    let data = core.encode_string(args);
    core.write_at(addr, &data)?;
    Ok(Outcome::text(format!("wrote {} bytes", data.len())))
}

fn cmd_write_hex(core: &mut Core, args: &str) -> Result<Outcome> {
    let hex: String = args.chars().filter(|c| !c.is_whitespace()).collect();
    let data = r2util::hex::decode(&hex).map_err(|e| Error::BadArgs(e.to_string()))?;
    let addr = core.offset;
    core.write_at(addr, &data)?;
    Ok(Outcome::text(format!("wrote {} bytes", data.len())))
}

fn cmd_open(core: &mut Core, args: &[String]) -> Result<Outcome> {
    match args.first() {
        Some(path) => {
            let write = core.config.get_bool("io.write").unwrap_or(false);
            let aliases = std::mem::take(&mut core.aliases);
            let fresh = Core::open(path, write)?;
            *core = fresh;
            core.aliases = aliases;
            Ok(Outcome::empty())
        }
        None => match &core.path {
            Some(p) => Ok(Outcome::text(p.display().to_string())),
            None => Ok(Outcome::text("no file open")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> Core {
        Core::open_bytes(b"hello world, hello radare!".to_vec(), "t.bin")
    }

    fn run(core: &mut Core, line: &str) -> String {
        dispatch(core, line).unwrap().output
    }

    #[test]
    fn seek_print_and_disasm() {
        let mut c = core();
        assert_eq!(run(&mut c, "s"), "0x00000000");
        assert_eq!(run(&mut c, "s 6"), "0x00000006");
        assert_eq!(run(&mut c, "s+2"), "0x00000008");
        assert_eq!(run(&mut c, "s-8"), "0x00000000");
        assert!(dispatch(&mut c, "bogus").is_err());
    }

    #[test]
    fn print_commands() {
        let mut c = core();
        let dump = run(&mut c, "px 5");
        assert!(dump.contains("68 65 6c 6c 6f"));
        assert_eq!(run(&mut c, "p8 3"), "68656c");
        assert_eq!(run(&mut c, "ps"), "hello world, hello radare!");
    }

    #[test]
    fn info_and_strings() {
        let mut c = core();
        assert!(run(&mut c, "i").contains("size  26"));
        let j: serde_json::Value = serde_json::from_str(&run(&mut c, "ij")).unwrap();
        assert_eq!(j["size"], 26);
        assert!(run(&mut c, "iz").contains("hello world, hello radare!"));
    }

    #[test]
    fn anal_null_plugin() {
        let mut c = core();
        assert_eq!(run(&mut c, "a:null"), "");
        assert_eq!(run(&mut c, "a:null?"), "| a:null    do nothing");
    }

    #[test]
    fn config_flags_functions() {
        let mut c = core();
        assert!(run(&mut c, "e asm.bits").contains("64"));
        run(&mut c, "e asm.bits=32");
        assert_eq!(c.bits(), 32);
        run(&mut c, "f entry 0 4");
        assert!(run(&mut c, "f").contains("entry"));
        run(&mut c, "af 0 myfunc");
        assert!(run(&mut c, "afl").contains("myfunc"));
        run(&mut c, "afn renamed");
        assert!(run(&mut c, "afl").contains("renamed"));
    }

    #[test]
    fn search_hash_write() {
        let mut c = core();
        assert_eq!(
            run(&mut c, "/ hello"),
            "0x00000000 hit0_0 .hello world, hello ra.\n0x0000000d hit0_1 .hello world, hello radare!."
        );
        assert_eq!(run(&mut c, "/x 68656c6c6f"), "0x00000000\n0x0000000d");
        assert_eq!(run(&mut c, "ph md5 5"), "5d41402abc4b2a76b9719d911017c592");
        assert!(run(&mut c, "ph").contains("md5"));
        run(&mut c, "w XYZ");
        assert_eq!(run(&mut c, "ps"), "XYZlo world, hello radare!");
        run(&mut c, "wx 4142");
        assert_eq!(run(&mut c, "p8 2"), "4142");
    }

    #[test]
    fn hash_is_comment_now() {
        // The reference treats `#` as a comment: it does nothing and
        // leaves the offset alone. Hashing moved to `ph`.
        let mut c = core();
        assert_eq!(run(&mut c, "# md5 5"), "");
        assert_eq!(run(&mut c, "#md5"), "");
        assert_eq!(run(&mut c, "s 6 # seek first"), "0x00000006");
        assert_eq!(c.offset, 6);
    }

    #[test]
    fn decompile_pdg() {
        // Round 23: `pdg` decompiles the function at the offset
        // through the `r2ghidra` lifter; `pdgj` is the JSON form.
        let mut c = Core::open_bytes(vec![0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3], "add2.bin");
        run(&mut c, "af 0 add2");
        let out = run(&mut c, "pdg");
        assert!(out.contains("int64_t add2(int64_t a, int64_t b)"), "{out}");
        assert!(out.contains("return a + b;"), "{out}");
        assert!(run(&mut c, "pdg @ 0").contains("return a + b;"));
        let j: serde_json::Value = serde_json::from_str(&run(&mut c, "pdgj")).unwrap();
        assert_eq!(j["name"], "add2");
        assert_eq!(j["addr"], 0);
        assert!(j["code"].as_str().unwrap().contains("return a + b;"));
        assert!(run(&mut c, "?pdg").contains("Decompile"));
        // No function at the offset: an error, not empty output.
        let mut c2 = core();
        assert!(dispatch(&mut c2, "pdg").is_err());
    }

    #[test]
    fn aliases() {
        let mut c = core();
        assert_eq!(run(&mut c, "$"), "");
        run(&mut c, "$foo=s 4");
        assert_eq!(run(&mut c, "$"), "$foo");
        assert_eq!(run(&mut c, "$foo"), "0x00000004");
        assert_eq!(c.offset, 4);
        assert!(dispatch(&mut c, "$nope").is_err());
    }

    #[test]
    fn pointer_read() {
        let mut c = core();
        // "hello wo" as a little-endian u64, as the reference prints it.
        assert_eq!(run(&mut c, "*0"), "0x6f77206f6c6c6568");
        assert!(run(&mut c, "*").contains("Usage"));
    }

    #[test]
    fn seek_deltas() {
        let mut c = core();
        assert_eq!(run(&mut c, "+8"), "0x00000008");
        assert_eq!(run(&mut c, "-8"), "0x00000000");
        assert_eq!(run(&mut c, "++"), "0x00000100");
        assert_eq!(run(&mut c, "--"), "0x00000000");
        assert!(run(&mut c, "+").contains("Usage"));
        assert!(dispatch(&mut c, "-").is_err());
    }

    #[test]
    fn colon_and_equals_are_quiet() {
        // The reference runs `:cmd` with no top-level output and lists
        // no remote connections for bare `=`.
        let mut c = core();
        assert_eq!(run(&mut c, ":s 4"), "");
        assert_eq!(c.offset, 0);
        assert_eq!(run(&mut c, "="), "");
    }

    #[test]
    fn interpret_and_redirect() {
        let mut c = core();
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch-parity");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("r2shell-test-script.r2");
        std::fs::write(&script, "s 4\n# comment\ns 6\n").unwrap();
        assert_eq!(
            run(&mut c, &format!(". {}", script.display())),
            "0x00000004\n0x00000006"
        );
        assert_eq!(c.offset, 6);
        let out = dir.join("r2shell-test-out.txt");
        let _ = std::fs::remove_file(&out);
        assert_eq!(
            run(&mut c, &format!("s > {}", out.display())),
            "",
            "redirect returns no output"
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "0x00000006");
        assert_eq!(
            run(&mut c, &format!("s >> {}", out.display())),
            "",
            "append redirect returns no output"
        );
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "0x000000060x00000006"
        );
        std::fs::remove_file(script).unwrap();
        std::fs::remove_file(out).unwrap();
    }

    #[test]
    fn help_and_quit() {
        let mut c = core();
        assert!(run(&mut c, "?").contains("Commands"));
        assert!(run(&mut c, "?pd").contains("Disassemble"));
        assert!(dispatch(&mut c, "q").unwrap().quit);
    }
}

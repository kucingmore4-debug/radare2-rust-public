use std::collections::BTreeMap;

/// A typed config value.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

impl ConfigValue {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            ConfigValue::Bool(b) => Some(*b),
            ConfigValue::Int(i) => Some(*i != 0),
            ConfigValue::Str(s) => match s.as_str() {
                "true" | "1" | "yes" => Some(true),
                "false" | "0" | "no" => Some(false),
                _ => None,
            },
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            ConfigValue::Int(i) => Some(*i),
            ConfigValue::Bool(b) => Some(i64::from(*b)),
            ConfigValue::Str(s) => s.parse().ok(),
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            ConfigValue::Bool(b) => b.to_string(),
            ConfigValue::Int(i) => i.to_string(),
            ConfigValue::Str(s) => s.clone(),
        }
    }
}

impl std::fmt::Display for ConfigValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_str())
    }
}

/// Mirror of the reference `r_sys_whoami`: `$USER`, else `uid<N>`.
fn default_username() -> String {
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        return user;
    }
    // No libc dependency in this crate; read the uid from /proc.
    let uid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("Uid:")?
                    .split_whitespace()
                    .next()
                    .map(str::to_string)
            })
        })
        .unwrap_or_else(|| "0".to_string());
    format!("uid{uid}")
}

/// Mirror of the reference `r_xdg_datadir(name)`: `$XDG_DATA_HOME/radare2/<name>`
/// else `~/.local/share/radare2/<name>`, else "".
fn xdg_data_file(name: &str) -> String {
    let base = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|h| format!("{h}/.local/share"))
        });
    base.map(|b| format!("{b}/radare2/{name}"))
        .unwrap_or_default()
}

/// Mirror of the reference `r_xdg_cachedir(NULL)`: `$XDG_CACHE_HOME`
/// else `~/.cache`, else "".
fn xdg_cache_dir() -> String {
    let base = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|h| format!("{h}/.cache"))
        });
    base.unwrap_or_default()
}

/// Mirror of the reference `r_sys_getenv (R_SYS_HOME)`: `$HOME`.
fn default_home() -> String {
    std::env::var("HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_default()
}

/// Mirror of the reference `r_file_tmpdir`: `$TMPDIR` else `/tmp`.
fn default_tmpdir() -> String {
    std::env::var("TMPDIR")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/tmp".to_string())
}

/// Install prefix this build was compiled for. The reference bakes
/// its `--prefix` in at configure time; this rewrite has no install
/// step, so the prefix comes from `$R2_PREFIX` when set, else "".
fn install_prefix() -> String {
    std::env::var("R2_PREFIX")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_default()
}

/// Mirror of the reference `R_SYS_ARCH` for `asm.arch` / `asm.parser`:
/// the host architecture in the reference's names.
fn default_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" | "x86" => "x86".to_string(),
        "aarch64" => "arm64".to_string(),
        "arm" => "arm".to_string(),
        "riscv64" => "riscv".to_string(),
        "mips" | "mips64" => "mips".to_string(),
        "powerpc" | "powerpc64" => "ppc".to_string(),
        "s390x" => "s390".to_string(),
        "sparc64" => "sparc".to_string(),
        "loongarch64" => "loongarch".to_string(),
        "wasm32" => "wasm".to_string(),
        other => other.to_string(),
    }
}

/// Mirror of the reference `sysbits` for `asm.bits`: the host word size.
fn default_bits() -> i64 {
    (std::mem::size_of::<usize>() * 8) as i64
}

/// Mirror of the reference `R_SYS_OS` for `asm.os`.
fn default_os() -> String {
    match std::env::consts::OS {
        "macos" => "darwin".to_string(),
        "android" => "linux".to_string(),
        other => other.to_string(),
    }
}

/// Mirror of `rcons_update_color_limit_from_term` for `scr.color`
/// (0: none, 1: ansi, 2: 256 colors, 3: truecolor).
fn default_color_limit() -> i64 {
    if let Ok(ct) = std::env::var("COLORTERM")
        && (ct == "truecolor" || ct == "24bit")
    {
        return 3;
    }
    match std::env::var("TERM").ok().as_deref() {
        Some("dumb") | Some("vt100") | Some("vt102") | Some("vt220") | Some("vt200")
        | Some("cons25") => 0,
        Some(t) if t.starts_with("vt2") => 0,
        Some(t) if t.contains("16color") => 1,
        Some(t) if t.contains("256color") => 3,
        Some("ansi") | Some("screen") => 1,
        _ => 3,
    }
}

/// Mirror of the reference `r_cons_is_utf8`: `$R2_UTF8` wins when set,
/// else the first set of `LC_ALL` / `LC_CTYPE` / `LANG` containing
/// "utf-8" / "utf8". The setlocale/cursor probes need a tty and are
/// not mirrored (they report false in a non-tty run anyway).
fn locale_is_utf8() -> bool {
    if let Ok(v) = std::env::var("R2_UTF8")
        && !v.is_empty()
    {
        return matches!(v.as_str(), "true" | "1" | "yes");
    }
    for key in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(v) = std::env::var(key) {
            return v.to_lowercase().contains("utf-8") || v.to_lowercase().contains("utf8");
        }
    }
    false
}

/// `scr.utf8` is a SETCB (string) node, so its default is the string
/// form of `locale_is_utf8`.
fn default_utf8() -> String {
    if locale_is_utf8() {
        "true".to_string()
    } else {
        "false".to_string()
    }
}

/// Mirror of the reference `http.browser` startup search: try each
/// known opener in PATH, else its standard path, else "firefox".
fn default_http_browser() -> String {
    let termux = std::env::var("TERMUX_PREFIX")
        .ok()
        .filter(|v| !v.is_empty())
        .map(|p| format!("{p}/bin/termux-open"))
        .unwrap_or_default();
    let candidates: [(&str, &str, &str); 5] = [
        ("openURL", "/usr/bin/openURL", ""),
        ("termux-open", &termux, ""),
        (
            "toolbox",
            "/system/bin/toolbox",
            "LD_LIBRARY_PATH=/system/lib am start -a android.intent.action.VIEW -d",
        ),
        ("xdg-open", "/usr/bin/xdg-open", ""),
        ("open", "/usr/bin/open", ""),
    ];
    let path = std::env::var("PATH").unwrap_or_default();
    for (name, std_path, override_cmd) in candidates {
        if std_path.is_empty() && name == "termux-open" {
            continue;
        }
        let mut found: Option<String> = None;
        for dir in path.split(':') {
            let p = format!("{dir}/{name}");
            if std::path::Path::new(&p).is_file() {
                found = Some(p);
                break;
            }
        }
        let chosen = found.or_else(|| {
            if !std_path.is_empty() && std::path::Path::new(std_path).is_file() {
                Some(std_path.to_string())
            } else {
                None
            }
        });
        if let Some(path) = chosen {
            if !override_cmd.is_empty() {
                return override_cmd.to_string();
            }
            return path;
        }
    }
    "firefox".to_string()
}

/// Mirror of the reference `get_www_root` for `http.root`: `$R2_WWWROOT`
/// when set, else the install prefix's `share/radare2/6.2.7/www`.
fn default_www_root() -> String {
    if let Ok(v) = std::env::var("R2_WWWROOT")
        && !v.is_empty()
    {
        return v;
    }
    format!("{}/share/radare2/6.2.7/www", install_prefix())
}
#[derive(Debug, Clone, Default)]
pub struct Config {
    values: BTreeMap<String, ConfigValue>,
    descs: BTreeMap<String, &'static str>,
}

impl Config {
    pub fn new() -> Self {
        let mut c = Self::default();
        // The `asm.*` and `scr.*` groups below define asm.arch, asm.bits,
        // asm.syntax, asm.bytes, scr.color and scr.utf8 with the reference
        // defaults (asm.bytes defaults to true, scr.utf8 follows the
        // locale, scr.color is the terminal color limit 0-3).
        c.define("io.va", ConfigValue::Bool(true), "use virtual addresses");
        c.define("block.size", ConfigValue::Int(256), "default block size");
        c.define(
            "anal.timeout",
            ConfigValue::Int(0),
            "analysis timeout in seconds",
        );
        c.define(
            "bin.demangle",
            ConfigValue::Bool(true),
            "demangle C++ names in analysis listings",
        );
        // `bin.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults). The types
        // follow the reference macros: SETS values stay strings even
        // when they look boolean ("false"/"true").
        c.define(
            "bin.aslr",
            ConfigValue::Bool(false),
            "randomize bin.baddr for static analysis and avoid existing maps on o",
        );
        c.define(
            "bin.at",
            ConfigValue::Bool(false),
            "RBin.cur depends on RCore.offset",
        );
        c.define(
            "bin.baddr",
            ConfigValue::Int(-1),
            "base address of the binary",
        );
        c.define(
            "bin.cache",
            ConfigValue::Str("false".into()),
            "use io.cache.read if bin needs to patch relocs",
        );
        c.define(
            "bin.charset",
            ConfigValue::Str("".into()),
            "charset for scanning strings (empty uses RABIN2_CHARSET or the bin plugin default)",
        );
        c.define(
            "bin.classes",
            ConfigValue::Bool(true),
            "load classes from rbin on startup",
        );
        c.define(
            "bin.classes.namesonly",
            ConfigValue::Bool(false),
            "load class names without methods or fields",
        );
        c.define(
            "bin.dbginfo",
            ConfigValue::Bool(true),
            "load debug information at startup if available",
        );
        c.define(
            "bin.demangle.pfxlib",
            ConfigValue::Bool(false),
            "show library name on demangled symbols names",
        );
        c.define(
            "bin.demangle.trylib",
            ConfigValue::Bool(false),
            "try to use system available libraries to demangle",
        );
        c.define(
            "bin.demangle.usecmd",
            ConfigValue::Bool(false),
            "run xcrun swift-demangle and similar if available (SLOW) (see bin.demangle.trylib)",
        );
        c.define(
            "bin.filter",
            ConfigValue::Bool(true),
            "filter symbol names to fix dupped names",
        );
        c.define(
            "bin.flags",
            ConfigValue::Bool(true),
            "load symbols/imports/classes into flag storage at startup",
        );
        c.define(
            "bin.force",
            ConfigValue::Str("".into()),
            "force that rbin plugin",
        );
        c.define(
            "bin.hashlimit",
            ConfigValue::Str("10M".into()),
            "only compute hash when opening a file if smaller than this size",
        );
        c.define(
            "bin.inmem",
            ConfigValue::Bool(false),
            "read oba input as a mapped memory image",
        );
        c.define(
            "bin.laddr",
            ConfigValue::Int(0),
            "base address for loading library ('*.so')",
        );
        c.define(
            "bin.lang",
            ConfigValue::Str("".into()),
            "language for bin.demangle",
        );
        c.define(
            "bin.libs",
            ConfigValue::Bool(false),
            "try to load libraries after loading main binary",
        );
        c.define(
            "bin.limit",
            ConfigValue::Int(0),
            "stop parsing/listing after finding N entries/imports/symbols/libs/relocs/strings",
        );
        c.define(
            "bin.maxsymlen",
            ConfigValue::Int(0),
            "maximum length for symbol names",
        );
        c.define(
            "bin.meta",
            ConfigValue::Bool(true),
            "auto-emit metadata commands attached to sections by bin plugins (Cd/Css for ELF .got/.dynstr, DEX constpool, Mach-O cstrings, etc)",
        );
        c.define(
            "bin.prefix",
            ConfigValue::Str("".into()),
            "prefix all symbols/sections/relocs with a specific string",
        );
        c.define(
            "bin.relocs",
            ConfigValue::Bool(true),
            "load relocs information at startup if available",
        );
        c.define(
            "bin.relocs.apply",
            ConfigValue::Bool(false),
            "apply reloc information",
        );
        c.define(
            "bin.relocs.xrefs",
            ConfigValue::Bool(true),
            "register xrefs from reloc information",
        );
        c.define(
            "bin.resraw",
            ConfigValue::Bool(false),
            "extract resources without decoding their contents",
        );
        c.define(
            "bin.str.align",
            ConfigValue::Int(0),
            "only consider strings aligned to this value (0 = disabled)",
        );
        c.define(
            "bin.str.debase64",
            ConfigValue::Bool(false),
            "try to debase64 all strings",
        );
        c.define(
            "bin.str.enc",
            ConfigValue::Str("guess".into()),
            "default string encoding of binary",
        );
        c.define(
            "bin.str.filter",
            ConfigValue::Str("".into()),
            "filter strings",
        );
        c.define(
            "bin.str.max",
            ConfigValue::Int(0),
            "maximum string length for r_bin",
        );
        c.define(
            "bin.str.maxbuf",
            ConfigValue::Int(10_485_760),
            "maximum size of range to load strings from",
        );
        c.define(
            "bin.str.min",
            ConfigValue::Int(0),
            "minimum string length for r_bin",
        );
        c.define(
            "bin.str.nofp",
            ConfigValue::Bool(false),
            "set to true to reduce the false positive strings (EXPERIMENTAL)",
        );
        c.define(
            "bin.str.purge",
            ConfigValue::Str("".into()),
            "purge strings (e bin.str.purge=? provides more detail)",
        );
        c.define(
            "bin.str.raw",
            ConfigValue::Bool(false),
            "load strings from raw binaries",
        );
        c.define(
            "bin.str.real",
            ConfigValue::Str("false".into()),
            "set the realname in rbin.strings for better disasm (EXPERIMENTAL)",
        );
        c.define(
            "bin.strings",
            ConfigValue::Bool(true),
            "load strings from rbin on startup",
        );
        c.define(
            "bin.types",
            ConfigValue::Str("true".into()),
            "parse and load filetype and language file header structs",
        );
        c.define(
            "bin.unnamed",
            ConfigValue::Bool(true),
            "load unnamed/synthetic symbols/classes/methods",
        );
        c.define(
            "bin.useldr",
            ConfigValue::Bool(true),
            "use loader plugins when loading files",
        );
        c.define(
            "bin.usextr",
            ConfigValue::Bool(true),
            "use extract plugins when loading files",
        );
        c.define(
            "bin.verbose",
            ConfigValue::Bool(false),
            "show RBin warnings when loading binaries",
        );
        // Round 14: the remaining large `*.*` groups from the reference
        // `libr/core/cconfig.c`, verified against the live 6.2.7 binary
        // (`r2 -q -c 'e <group>.'` on malloc://512, plus a non-quiet run
        // for scr.prompt). Typing follows the reference macros: SETB ->
        // Bool, SETI/SETICB -> Int, SETS/SETCB/NODECB -> Str. SETCB values
        // stay strings even when they read boolean. Live values win over
        // source defaults where they differ (see docs/decisions.md,
        // "Round 14 — parity"); runtime-computed defaults use the
        // default_* helpers above.
        //
        // `asm.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e asm.'`).
        c.define(
            "asm.abi",
            ConfigValue::Str("".into()),
            "specify the abi taken from bin headeres or compiler details",
        );
        c.define(
            "asm.addr",
            ConfigValue::Bool(true),
            "show offsets in disassembly",
        );
        c.define(
            "asm.addr.base",
            ConfigValue::Int(16),
            "show address in base 8, 10, 16 or 36",
        );
        c.define(
            "asm.addr.focus",
            ConfigValue::Bool(false),
            "show only the addresses that branch or located at the beginning of a basic block",
        );
        c.define(
            "asm.addr.relto",
            ConfigValue::Str("".into()),
            "show offset relative to fun,map,sec,flg",
        );
        c.define(
            "asm.addr.segment",
            ConfigValue::Str("false".into()),
            "show segmented address in prompt (x86-16)",
        );
        c.define(
            "asm.addr.segment.bits",
            ConfigValue::Int(4),
            "segment granularity in bits (x86-16)",
        );
        c.define(
            "asm.anal",
            ConfigValue::Bool(false),
            "analyze code and refs while disassembling (see anal.strings)",
        );
        c.define(
            "asm.anos",
            ConfigValue::Bool(true),
            "show annotations (see ano command)",
        );
        c.define(
            "asm.arch",
            ConfigValue::Str(default_arch()),
            "set the arch to be used by asm",
        );
        c.define(
            "asm.assembler",
            ConfigValue::Str("".into()),
            "set the plugin name to use when assembling",
        );
        c.define(
            "asm.bbmiddle",
            ConfigValue::Bool(true),
            "realign disassembly if a basic block starts in the middle of an instruction",
        );
        c.define(
            "asm.bits",
            ConfigValue::Int(default_bits()),
            "word size in bits at assembler",
        );
        c.define(
            "asm.bytes",
            ConfigValue::Bool(true),
            "display the bytes of each instruction",
        );
        c.define(
            "asm.bytes.align",
            ConfigValue::Bool(false),
            "align bytes at right (left padding space)",
        );
        c.define(
            "asm.bytes.asbits",
            ConfigValue::Bool(false),
            "show instruction bits instead of bytes",
        );
        c.define(
            "asm.bytes.ascii",
            ConfigValue::Bool(false),
            "display the bytes in ascii characters instead of hex",
        );
        c.define(
            "asm.bytes.ascmt",
            ConfigValue::Bool(false),
            "display bytes as comments (see asm.bytes.right)",
        );
        c.define(
            "asm.bytes.opcolor",
            ConfigValue::Bool(false),
            "colorize bytes depending on opcode size + variant information",
        );
        c.define(
            "asm.bytes.right",
            ConfigValue::Bool(false),
            "display the bytes at the right of the disassembly",
        );
        c.define(
            "asm.bytes.space",
            ConfigValue::Bool(false),
            "separate hexadecimal bytes with a whitespace",
        );
        c.define(
            "asm.capitalize",
            ConfigValue::Bool(false),
            "use capitalied instructions in the disassembly",
        );
        c.define(
            "asm.cmt.calls",
            ConfigValue::Bool(true),
            "show callee function related info as comments in disasm",
        );
        c.define(
            "asm.cmt.col",
            ConfigValue::Int(71),
            "column to align comments",
        );
        c.define(
            "asm.cmt.esil",
            ConfigValue::Bool(false),
            "show ESIL expressions as comments",
        );
        c.define(
            "asm.cmt.flgrefs",
            ConfigValue::Bool(true),
            "show comment flags associated to branch reference",
        );
        c.define(
            "asm.cmt.fold",
            ConfigValue::Bool(false),
            "fold comments, toggle with Vz",
        );
        c.define(
            "asm.cmt.invalid",
            ConfigValue::Bool(false),
            "comment details on invalid instructions",
        );
        c.define(
            "asm.cmt.off",
            ConfigValue::Str("nodup".into()),
            "show offset comment in disasm (true, false, nodup)",
        );
        c.define(
            "asm.cmt.pseudo",
            ConfigValue::Bool(false),
            "show pseudo disasm as comments (see asm.pseudo)",
        );
        c.define(
            "asm.cmt.refs",
            ConfigValue::Bool(false),
            "show flag and comments from refs in disasm",
        );
        c.define(
            "asm.cmt.reguse",
            ConfigValue::Bool(false),
            "show register-use comments in disassembly",
        );
        c.define(
            "asm.cmt.right",
            ConfigValue::Bool(true),
            "show comments at right of disassembly if they fit in screen",
        );
        c.define(
            "asm.cmt.strings",
            ConfigValue::Bool(true),
            "show comment strings referenced by aop.ptr",
        );
        c.define(
            "asm.cmt.token",
            ConfigValue::Str(";".into()),
            "token to use before printing a comment",
        );
        c.define(
            "asm.cmt.user",
            ConfigValue::Bool(false),
            "show user comments even if asm.comments is false",
        );
        c.define(
            "asm.cmt.wrap",
            ConfigValue::Bool(true),
            "wrap long comments lines on top ignoring asm.cmt.right",
        );
        c.define(
            "asm.comments",
            ConfigValue::Bool(true),
            "show comments in disassembly view (see 'e asm.cmt.')",
        );
        c.define(
            "asm.cpu",
            ConfigValue::Str("x86".into()),
            "set the kind of asm.arch cpu",
        );
        c.define(
            "asm.cycles",
            ConfigValue::Bool(false),
            "show CPU-cycles taken by instruction at disassembly",
        );
        c.define(
            "asm.cyclespace",
            ConfigValue::Bool(false),
            "indent instructions depending on CPU-cycles",
        );
        c.define(
            "asm.decode",
            ConfigValue::Bool(false),
            "use code analysis as a disassembler",
        );
        c.define(
            "asm.demangle",
            ConfigValue::Bool(true),
            "show demangled symbols in disasm",
        );
        c.define(
            "asm.describe",
            ConfigValue::Bool(false),
            "show opcode description",
        );
        c.define(
            "asm.dwarf",
            ConfigValue::Bool(false),
            "show dwarf comment at disassembly",
        );
        c.define(
            "asm.dwarf.abspath",
            ConfigValue::Bool(false),
            "show absolute path in asm.dwarf",
        );
        c.define(
            "asm.dwarf.file",
            ConfigValue::Bool(true),
            "show filename of asm.dwarf in pd",
        );
        c.define(
            "asm.emu",
            ConfigValue::Bool(false),
            "run ESIL emulation analysis on disasm",
        );
        c.define(
            "asm.esil",
            ConfigValue::Bool(false),
            "show ESIL instead of mnemonic",
        );
        c.define(
            "asm.family",
            ConfigValue::Bool(false),
            "show family name in disasm",
        );
        c.define(
            "asm.fcnsig",
            ConfigValue::Bool(true),
            "show function signature in disasm",
        );
        c.define("asm.flags", ConfigValue::Bool(true), "show flags");
        c.define(
            "asm.flags.inbytes",
            ConfigValue::Bool(false),
            "display flags inside the bytes space",
        );
        c.define(
            "asm.flags.inline",
            ConfigValue::Bool(false),
            "display flags in line separated by commas instead of newlines",
        );
        c.define(
            "asm.flags.inoffset",
            ConfigValue::Bool(false),
            "display flags inside the offset column",
        );
        c.define(
            "asm.flags.limit",
            ConfigValue::Int(0),
            "maximum number of flags to show in a single offset",
        );
        c.define(
            "asm.flags.maxname",
            ConfigValue::Int(0),
            "maximum length of flag name with smart chopping",
        );
        c.define(
            "asm.flags.middle",
            ConfigValue::Int(2),
            "realign disassembly if there is a flag in the middle of an instruction",
        );
        c.define(
            "asm.flags.offset",
            ConfigValue::Bool(false),
            "show offset in flags",
        );
        c.define(
            "asm.flags.prefix",
            ConfigValue::Bool(true),
            "show ;-- before the flags",
        );
        c.define(
            "asm.flags.real",
            ConfigValue::Str("false".into()),
            "show flags' unfiltered realnames instead of names, except realnames from demangling",
        );
        c.define(
            "asm.flags.right",
            ConfigValue::Bool(false),
            "show flags as comments at the right side of the disassembly",
        );
        c.define(
            "asm.flags.utf8",
            ConfigValue::Str("false".into()),
            "preserve UTF-8 in newly created or renamed flag names",
        );
        c.define(
            "asm.functions",
            ConfigValue::Bool(true),
            "show functions in disassembly",
        );
        c.define(
            "asm.highlight",
            ConfigValue::Str("".into()),
            "highlight current line",
        );
        c.define(
            "asm.hint.call",
            ConfigValue::Bool(true),
            "show call hints [numbers] in disasm",
        );
        c.define(
            "asm.hint.call.indirect",
            ConfigValue::Bool(true),
            "Hints for indirect call intructions go to the call destination",
        );
        c.define(
            "asm.hint.cdiv",
            ConfigValue::Bool(false),
            "show CDIV hints optimization hint",
        );
        c.define(
            "asm.hint.emu",
            ConfigValue::Bool(false),
            "show asm.emu hints [numbers] in disasm",
        );
        c.define(
            "asm.hint.imm",
            ConfigValue::Bool(false),
            "show immediate hints [numbers] in disasm",
        );
        c.define(
            "asm.hint.jmp",
            ConfigValue::Bool(false),
            "show jump hints [numbers] in disasm",
        );
        c.define(
            "asm.hint.lea",
            ConfigValue::Bool(false),
            "show LEA hints [numbers] in disasm",
        );
        c.define(
            "asm.hint.pos",
            ConfigValue::Int(1),
            "shortcut hint position (-1, 0, 1)",
        );
        c.define(
            "asm.hints",
            ConfigValue::Bool(true),
            "disable all asm.hint* if false",
        );
        c.define(
            "asm.imm.base",
            ConfigValue::Int(0),
            "Specify the default base for immediates in disassembly",
        );
        c.define(
            "asm.imm.str",
            ConfigValue::Bool(true),
            "show immediates values as strings",
        );
        c.define(
            "asm.imm.trim",
            ConfigValue::Bool(false),
            "remove all offsets and constants from disassembly",
        );
        c.define(
            "asm.indent",
            ConfigValue::Bool(false),
            "indent disassembly based on refline/bb depth (EXPERIMENTAL)",
        );
        c.define(
            "asm.indentspace",
            ConfigValue::Int(2),
            "how many spaces to indent the code",
        );
        c.define(
            "asm.instr",
            ConfigValue::Bool(true),
            "display the disassembled instruction",
        );
        c.define(
            "asm.invhex",
            ConfigValue::Str("false".into()),
            "show invalid instructions as hexadecimal numbers",
        );
        c.define(
            "asm.lbytes",
            ConfigValue::Bool(true),
            "align disasm bytes to left",
        );
        c.define(
            "asm.lines",
            ConfigValue::Bool(true),
            "show ASCII-art lines at disassembly",
        );
        c.define(
            "asm.lines.bb",
            ConfigValue::Bool(false),
            "show empty line after every basic block",
        );
        c.define(
            "asm.lines.call",
            ConfigValue::Bool(false),
            "enable call lines",
        );
        c.define(
            "asm.lines.fcn",
            ConfigValue::Bool(true),
            "show function boundary lines",
        );
        c.define(
            "asm.lines.jmp",
            ConfigValue::Bool(true),
            "show flow lines at jumps",
        );
        c.define(
            "asm.lines.limit",
            ConfigValue::Int(16384),
            "dont show control flow lines if function is larger than X bytes",
        );
        c.define(
            "asm.lines.maxref",
            ConfigValue::Int(0),
            "maximum number of reflines to be analyzed and displayed in asm.lines with pd",
        );
        c.define(
            "asm.lines.out",
            ConfigValue::Bool(true),
            "show out of block lines",
        );
        c.define(
            "asm.lines.ret",
            ConfigValue::Bool(false),
            "show separator lines after ret",
        );
        c.define(
            "asm.lines.right",
            ConfigValue::Bool(false),
            "show lines before opcode instead of offset",
        );
        c.define(
            "asm.lines.split",
            ConfigValue::Bool(false),
            "show up/down lines splitted form",
        );
        c.define(
            "asm.lines.wide",
            ConfigValue::Bool(false),
            "put a space between lines",
        );
        c.define(
            "asm.lines.width",
            ConfigValue::Int(7),
            "number of columns for program flow arrows",
        );
        c.define(
            "asm.marks",
            ConfigValue::Bool(true),
            "show marks before the disassembly",
        );
        c.define(
            "asm.meta",
            ConfigValue::Bool(true),
            "display the code/data/format conversions in disasm",
        );
        c.define(
            "asm.midcursor",
            ConfigValue::Bool(false),
            "cursor in visual disasm mode breaks the instruction",
        );
        c.define(
            "asm.middle",
            ConfigValue::Bool(false),
            "allow disassembling jumps in the middle of an instruction",
        );
        c.define(
            "asm.nbytes",
            ConfigValue::Int(6),
            "number of bytes for each opcode at disassembly",
        );
        c.define(
            "asm.nodup",
            ConfigValue::Bool(false),
            "do not show dupped instructions (collapse disasm)",
        );
        c.define(
            "asm.noisy",
            ConfigValue::Bool(true),
            "show comments considered noisy but possibly useful",
        );
        c.define(
            "asm.optype",
            ConfigValue::Bool(false),
            "show opcode type next to the instruction bytes",
        );
        c.define(
            "asm.os",
            ConfigValue::Str(default_os()),
            "select operating system (kernel)",
        );
        c.define(
            "asm.parser",
            ConfigValue::Str(default_arch()),
            "set the asm parser to use",
        );
        c.define(
            "asm.payloads",
            ConfigValue::Bool(false),
            "show payload bytes in disasm",
        );
        c.define(
            "asm.pseudo",
            ConfigValue::Str("false".into()),
            "enable pseudo syntax",
        );
        c.define(
            "asm.pseudo.linear",
            ConfigValue::Bool(false),
            "visual disassemble with pdcl instead of pd (EXPERIMENTAL)",
        );
        c.define(
            "asm.refptr",
            ConfigValue::Bool(true),
            "show refpointer information in disasm",
        );
        c.define(
            "asm.section",
            ConfigValue::Bool(false),
            "show section name before offset",
        );
        c.define(
            "asm.section.col",
            ConfigValue::Int(20),
            "columns width to show asm.section",
        );
        c.define(
            "asm.section.name",
            ConfigValue::Bool(true),
            "show section name in the disasm",
        );
        c.define(
            "asm.section.perm",
            ConfigValue::Bool(false),
            "show section permissions in the disasm",
        );
        c.define(
            "asm.size",
            ConfigValue::Bool(false),
            "show size of opcodes in disassembly (pd)",
        );
        c.define(
            "asm.slow",
            ConfigValue::Bool(true),
            "perform slow analysis operations in disasm",
        );
        c.define(
            "asm.spp",
            ConfigValue::Str("false".into()),
            "use the Simple PreProcessor (SPP) while assembling",
        );
        c.define(
            "asm.stackptr",
            ConfigValue::Bool(false),
            "show stack pointer at disassembly",
        );
        c.define(
            "asm.strip",
            ConfigValue::Str("".into()),
            "strip all instructions given comma separated types",
        );
        c.define(
            "asm.sub.jmp",
            ConfigValue::Bool(true),
            "always substitute jump, call and branch targets in disassembly",
        );
        c.define(
            "asm.sub.names",
            ConfigValue::Bool(true),
            "replace numeric values by flags (e.g. 0x4003e0 -> sym.imp.printf)",
        );
        c.define(
            "asm.sub.reg",
            ConfigValue::Bool(false),
            "substitute register names with their associated role name (drp~=)",
        );
        c.define(
            "asm.sub.rel",
            ConfigValue::Bool(true),
            "substitute pc relative expressions in disasm",
        );
        c.define(
            "asm.sub.section",
            ConfigValue::Str("false".into()),
            "show offsets in disasm prefixed with section/map name",
        );
        c.define(
            "asm.sub.tail",
            ConfigValue::Str("false".into()),
            "replace addresses with prefix .. syntax",
        );
        c.define(
            "asm.sub.var",
            ConfigValue::Bool(true),
            "substitute variables in disassembly",
        );
        c.define(
            "asm.sub.varmin",
            ConfigValue::Int(256),
            "minimum value to substitute in instructions (asm.sub.var)",
        );
        c.define(
            "asm.sub.varonly",
            ConfigValue::Bool(true),
            "substitute the entire variable expression with the local variable name (e.g. [local10h] instead of [ebp+local10h])",
        );
        c.define(
            "asm.switch",
            ConfigValue::Bool(true),
            "show cases below switch instructions with more than two destinations",
        );
        c.define(
            "asm.symbol",
            ConfigValue::Bool(false),
            "show symbol+delta instead of absolute offset",
        );
        c.define(
            "asm.symbol.col",
            ConfigValue::Int(40),
            "columns width to show asm.section",
        );
        c.define(
            "asm.syntax",
            ConfigValue::Str("intel".into()),
            "select assembly syntax",
        );
        c.define("asm.tabs", ConfigValue::Int(0), "use tabs in disassembly");
        c.define(
            "asm.tabs.off",
            ConfigValue::Int(0),
            "tabulate spaces after the offset",
        );
        c.define(
            "asm.tabs.once",
            ConfigValue::Bool(false),
            "only tabulate the opcode, not the arguments",
        );
        c.define(
            "asm.trace",
            ConfigValue::Bool(false),
            "show execution traces for each opcode",
        );
        c.define(
            "asm.trace.color",
            ConfigValue::Bool(true),
            "indent disassembly with trace.count information",
        );
        c.define(
            "asm.trace.space",
            ConfigValue::Bool(false),
            "indent disassembly with trace.count information",
        );
        c.define(
            "asm.trace.stats",
            ConfigValue::Bool(true),
            "indent disassembly with trace.count information",
        );
        c.define(
            "asm.trycatch",
            ConfigValue::Bool(true),
            "annotate and highlight exception regions (requires asm.lines)",
        );
        c.define(
            "asm.types",
            ConfigValue::Int(1),
            "display the fcn types in calls (0=no,1=quiet,2=verbose)",
        );
        c.define(
            "asm.ucase",
            ConfigValue::Bool(false),
            "use uppercase syntax at disassembly",
        );
        c.define(
            "asm.var",
            ConfigValue::Bool(true),
            "show local function variables in disassembly",
        );
        c.define(
            "asm.var.access",
            ConfigValue::Bool(false),
            "show accesses of local variables",
        );
        c.define(
            "asm.var.summary",
            ConfigValue::Int(4),
            "show variables summary instead of full list in disasm (0, 1, 2, 3, 4)",
        );
        c.define(
            "asm.xrefs",
            ConfigValue::Bool(true),
            "show xrefs in disassembly",
        );
        c.define(
            "asm.xrefs.code",
            ConfigValue::Bool(true),
            "show the code xrefs (generated by jumps instead of calls)",
        );
        c.define(
            "asm.xrefs.fold",
            ConfigValue::Int(5),
            "maximum number of xrefs to be displayed as list (use columns above)",
        );
        c.define(
            "asm.xrefs.max",
            ConfigValue::Int(20),
            "maximum number of xrefs to be displayed without folding",
        );

        // `scr.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e scr.'`).
        c.define(
            "scr.analbar",
            ConfigValue::Str("false".into()),
            "show progressbar for aaa instead of logging what its doing",
        );
        c.define(
            "scr.bgfill",
            ConfigValue::Str("false".into()),
            "fill background for ascii art when possible",
        );
        c.define(
            "scr.breaklines",
            ConfigValue::Str("false".into()),
            "break lines in Visual instead of truncating them",
        );
        c.define(
            "scr.breakword",
            ConfigValue::Str("".into()),
            "emulate console break (^C) when a word is printed (useful for pD)",
        );
        c.define(
            "scr.clippy",
            ConfigValue::Str("clippy".into()),
            "default clippy avatar for ?E command",
        );
        c.define(
            "scr.color",
            ConfigValue::Int(default_color_limit()),
            "enable colors (0: none, 1: ansi, 2: 256 colors, 3: truecolor)",
        );
        c.define(
            "scr.color.args",
            ConfigValue::Bool(true),
            "colorize arguments and variables of functions",
        );
        c.define(
            "scr.color.bytes",
            ConfigValue::Bool(true),
            "colorize bytes that represent the opcodes of the instruction",
        );
        c.define(
            "scr.color.grep",
            ConfigValue::Str("false".into()),
            "enable colors when using ~grep",
        );
        c.define(
            "scr.color.mnemonics",
            ConfigValue::Bool(true),
            "colorize instruction mnemonics by opcode type",
        );
        c.define(
            "scr.color.ophex",
            ConfigValue::Str("false".into()),
            "colorize in hexdump depending on opcode type (px)",
        );
        c.define(
            "scr.color.ops",
            ConfigValue::Bool(true),
            "colorize numbers and registers in opcodes",
        );
        c.define(
            "scr.color.pipe",
            ConfigValue::Bool(false),
            "enable colors when using pipes",
        );
        c.define(
            "scr.color.regs",
            ConfigValue::Bool(false),
            "colorize each register differently",
        );
        c.define(
            "scr.cols",
            ConfigValue::Int(0),
            "force console column count (width)",
        );
        c.define(
            "scr.cols.fix",
            ConfigValue::Int(0),
            "workaround for Prompt iOS SSH client",
        );
        c.define(
            "scr.confirmquit",
            ConfigValue::Bool(false),
            "Confirm on quit",
        );
        c.define(
            "scr.css",
            ConfigValue::Str("false".into()),
            "make scr.html use css instead of hardcoded colors (TODO)",
        );
        c.define(
            "scr.css.prefix",
            ConfigValue::Str("".into()),
            "hardcoded prefix for the css output (see ecc command)",
        );
        c.define(
            "scr.cursor",
            ConfigValue::Bool(false),
            "keyboard controlled cursor in visual and panels",
        );
        c.define(
            "scr.cursor.limit",
            ConfigValue::Bool(true),
            "limit print cursor within screen boundaries",
        );
        c.define(
            "scr.demo",
            ConfigValue::Str("false".into()),
            "use demoscene effects if available",
        );
        c.define(
            "scr.drag",
            ConfigValue::Str("true".into()),
            "click and drag to scroll around in visual, hexdump and graph modes",
        );
        c.define(
            "scr.dumpcols",
            ConfigValue::Bool(false),
            "prefer pC commands before p ones",
        );
        c.define(
            "scr.echo",
            ConfigValue::Str("false".into()),
            "show rcons output in realtime to stderr and buffer",
        );
        c.define(
            "scr.feedback",
            ConfigValue::Int(1),
            "set visual feedback level (1=arrow on jump, 2=every key (useful for videos))",
        );
        c.define(
            "scr.fgets",
            ConfigValue::Bool(false),
            "use fgets() instead of dietline for prompt input",
        );
        c.define(
            "scr.flush",
            ConfigValue::Str("false".into()),
            "force flush to console in realtime (breaks scripting)",
        );
        c.define(
            "scr.font.addr",
            ConfigValue::Str("".into()),
            "font family for addresses (use ? to list)",
        );
        c.define(
            "scr.font.asm",
            ConfigValue::Str("".into()),
            "font family for disassembly text (use ? to list)",
        );
        c.define(
            "scr.font.cmt",
            ConfigValue::Str("".into()),
            "font family for comments (use ? to list)",
        );
        c.define(
            "scr.font.flag",
            ConfigValue::Str("".into()),
            "font family for flags (use ? to list)",
        );
        c.define(
            "scr.font.prompt",
            ConfigValue::Str("".into()),
            "font family for the prompt (use ? to list)",
        );
        c.define(
            "scr.fps",
            ConfigValue::Str("false".into()),
            "show FPS in Visual",
        );
        c.define(
            "scr.gadgets",
            ConfigValue::Str("true".into()),
            "run pg in prompt, visual and panels",
        );
        c.define(
            "scr.highlight",
            ConfigValue::Str("".into()),
            "highlight that word at RCons level",
        );
        c.define(
            "scr.highlight.grep",
            ConfigValue::Str("false".into()),
            "highlight (INVERT) the grepped words",
        );
        c.define(
            "scr.hist.block",
            ConfigValue::Str("true".into()),
            "use blocks for histogram",
        );
        c.define(
            "scr.hist.filter",
            ConfigValue::Str("true".into()),
            "filter history for matching lines when using up/down keys",
        );
        c.define(
            "scr.hist.save",
            ConfigValue::Bool(true),
            "always save history on exit",
        );
        c.define(
            "scr.hist.size",
            ConfigValue::Int(256),
            "set input lines history size",
        );
        c.define(
            "scr.html",
            ConfigValue::Str("false".into()),
            "disassembly uses HTML syntax",
        );
        c.define(
            "scr.interactive",
            ConfigValue::Str("false".into()),
            "start in interactive mode",
        );
        c.define(
            "scr.last",
            ConfigValue::Str("true".into()),
            "cache last output after flush to make _ command work (disable for performance)",
        );
        c.define(
            "scr.layout",
            ConfigValue::Str("".into()),
            "name of the selected panels layout to load as default",
        );
        c.define(
            "scr.limit",
            ConfigValue::Int(0),
            "stop printing after N bytes",
        );
        c.define(
            "scr.linesleep",
            ConfigValue::Int(0),
            "flush sleeping some ms in every line",
        );
        c.define(
            "scr.loopnl",
            ConfigValue::Str("false".into()),
            "add a newline after every command executed in @@ loops",
        );
        c.define(
            "scr.maxpage",
            ConfigValue::Int(102400),
            "change max chars to print before prompting the user",
        );
        c.define(
            "scr.maxtab",
            ConfigValue::Int(4096),
            "change max number of auto completion suggestions",
        );
        c.define(
            "scr.nkey",
            ConfigValue::Str("flag".into()),
            "select visual seek mode (affects n/N visual commands)",
        );
        c.define(
            "scr.notch",
            ConfigValue::Int(0),
            "force console row count (height) (duplicate?)",
        );
        c.define(
            "scr.null",
            ConfigValue::Str("false".into()),
            "show no output",
        );
        c.define(
            "scr.pager",
            ConfigValue::Str("".into()),
            "system program (or '..') to use when output exceeds screen boundaries",
        );
        c.define(
            "scr.pagesize",
            ConfigValue::Int(1),
            "flush in pages when scr.linesleep is != 0",
        );
        c.define(
            "scr.panelborder",
            ConfigValue::Bool(false),
            "specify panels border active area (0 by default)",
        );
        c.define(
            "scr.progressbar",
            ConfigValue::Bool(false),
            "display a progress bar when running scripts.",
        );
        c.define(
            "scr.prompt",
            ConfigValue::Bool(true),
            "show user prompt (used by r2 -q)",
        );
        c.define(
            "scr.prompt.code",
            ConfigValue::Bool(false),
            "show last command return code in the prompt",
        );
        c.define(
            "scr.prompt.file",
            ConfigValue::Bool(false),
            "show user prompt file (used by r2 -q)",
        );
        c.define(
            "scr.prompt.flag",
            ConfigValue::Bool(false),
            "show flag name in the prompt",
        );
        c.define(
            "scr.prompt.format",
            ConfigValue::Str("".into()),
            "format string for r2 prompt (supports $(...) command substitution and ${COLOR} placeholders)",
        );
        c.define(
            "scr.prompt.mode",
            ConfigValue::Str("false".into()),
            "set prompt color based on vi mode",
        );
        c.define(
            "scr.prompt.popup",
            ConfigValue::Str("false".into()),
            "show widget dropdown for autocomplete",
        );
        c.define(
            "scr.prompt.prj",
            ConfigValue::Bool(false),
            "show currently used project in prompt",
        );
        c.define(
            "scr.prompt.r2pm",
            ConfigValue::Bool(true),
            "prompt to rebuild or delete outdated r2pm plugins",
        );
        c.define(
            "scr.prompt.sect",
            ConfigValue::Bool(false),
            "show section name in the prompt",
        );
        c.define(
            "scr.prompt.tabhelp",
            ConfigValue::Str("true".into()),
            "show command help when pressing the TAB key",
        );
        c.define(
            "scr.prompt.vi",
            ConfigValue::Str("false".into()),
            "use vi mode for input prompt",
        );
        c.define(
            "scr.rainbow",
            ConfigValue::Str("false".into()),
            "shows rainbow colors depending of address",
        );
        c.define(
            "scr.rainbow.regs",
            ConfigValue::Bool(false),
            "use static rainbow color palette for registers (requires scr.color.regs to be enabled, overrides theme colors)",
        );
        c.define(
            "scr.randpal",
            ConfigValue::Bool(false),
            "random color palete or just get the next one from 'eco'",
        );
        c.define(
            "scr.responsive",
            ConfigValue::Bool(false),
            "auto-adjust Visual depending on screen (e.g. unset asm.bytes)",
        );
        c.define(
            "scr.rows",
            ConfigValue::Str("0".into()),
            "force console row count (height) ",
        );
        c.define(
            "scr.rows.fix",
            ConfigValue::Int(0),
            "Workaround for Linux TTY",
        );
        c.define(
            "scr.scrollbar",
            ConfigValue::Int(0),
            "show flagzone (fz) scrollbar in visual mode (0=no,1=right,2=top,3=bottom)",
        );
        c.define(
            "scr.square",
            ConfigValue::Bool(true),
            "use square pixels or not",
        );
        c.define(
            "scr.str.conv",
            ConfigValue::Str("asciiesc".into()),
            "convert string before display",
        );
        c.define(
            "scr.str.escape",
            ConfigValue::Str("false".into()),
            "escape literal backslashes in displayed strings",
        );
        c.define(
            "scr.tee",
            ConfigValue::Str("".into()),
            "pipe output to file of this name (same as file.output)",
        );
        c.define(
            "scr.theme",
            ConfigValue::Str("default".into()),
            "specify the theme name to load on startup (See 'ec?')",
        );
        c.define(
            "scr.timeout",
            ConfigValue::Int(0),
            "check for timeout during the break.(push|pop) contexts",
        );
        c.define(
            "scr.tts",
            ConfigValue::Bool(false),
            "use tts if available by a command (see ic)",
        );
        c.define(
            "scr.utf8",
            ConfigValue::Str(default_utf8()),
            "show UTF-8 characters instead of ANSI",
        );
        c.define(
            "scr.utf8.curvy",
            ConfigValue::Str("false".into()),
            "show curved UTF-8 corners (requires scr.utf8)",
        );
        c.define(
            "scr.vprompt.format",
            ConfigValue::Str("".into()),
            "format string for visual prompt (supports $(...) command substitution and ${COLOR} placeholders)",
        );
        c.define(
            "scr.vtmode",
            ConfigValue::Int(0),
            "use VT sequences on Windows (0: Disable, 1: Shell, 2: Visual)",
        );
        c.define(
            "scr.wheel",
            ConfigValue::Bool(true),
            "mouse wheel in Visual; temporaryly disable/reenable by right click/Enter)",
        );
        c.define(
            "scr.wheel.hscroll",
            ConfigValue::Bool(false),
            "enable horizontal mouse wheel in visual modes",
        );
        c.define(
            "scr.wheel.nkey",
            ConfigValue::Bool(false),
            "use sn/sp and scr.nkey on wheel instead of scroll",
        );
        c.define("scr.wheel.speed", ConfigValue::Int(4), "mouse wheel speed");
        c.define(
            "scr.wideoff",
            ConfigValue::Str("false".into()),
            "adjust offsets to match asm.bits",
        );

        // `anal.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e anal.'`).
        c.define(
            "anal.arch",
            ConfigValue::Str("x86".into()),
            "select the architecture to use",
        );
        c.define(
            "anal.autoname",
            ConfigValue::Bool(false),
            "speculatively set a name for the functions, may result in some false positives",
        );
        c.define(
            "anal.bb.maxsize",
            ConfigValue::Str("64K".into()),
            "maximum basic block size",
        );
        c.define(
            "anal.brokenrefs",
            ConfigValue::Str("false".into()),
            "follow function references as well if function analysis was failed",
        );
        c.define(
            "anal.calls",
            ConfigValue::Bool(false),
            "make basic af analysis walk into calls",
        );
        c.define(
            "anal.cc",
            ConfigValue::Str("".into()),
            "specify default calling convention",
        );
        c.define(
            "anal.chain",
            ConfigValue::Str("true".into()),
            "register direct jump thunks and hint the original call/jump with the final destination",
        );
        c.define(
            "anal.cs",
            ConfigValue::Int(0),
            "set the value for the x86-16 CS segment register (see asm.addr.segment and asm.addr.segment.bits)",
        );
        c.define(
            "anal.cxxabi",
            ConfigValue::Str("itanium".into()),
            "select C++ RTTI ABI",
        );
        c.define(
            "anal.datarefs",
            ConfigValue::Str("false".into()),
            "follow data references for code coverage",
        );
        c.define(
            "anal.delay",
            ConfigValue::Str("true".into()),
            "enable delay slot analysis if supported by the architecture",
        );
        c.define(
            "anal.depth",
            ConfigValue::Int(128),
            "max depth of the callee recursion in af and of graph path searches",
        );
        c.define(
            "anal.emu",
            ConfigValue::Str("true".into()),
            "run aaef after analysis",
        );
        c.define(
            "anal.emumem",
            ConfigValue::Str("false".into()),
            "run aaef with memory cache enabled after analysis (EXPERIMENTAL)",
        );
        c.define(
            "anal.esil",
            ConfigValue::Bool(false),
            "use the new ESIL code analysis",
        );
        c.define(
            "anal.fcnalign",
            ConfigValue::Int(0),
            "use ArchInfo.funcAlign if zero, otherwise override (used by aap and others)",
        );
        c.define(
            "anal.fixed.arch",
            ConfigValue::Str("false".into()),
            "permit arch changes during analysis",
        );
        c.define(
            "anal.fixed.bits",
            ConfigValue::Str("false".into()),
            "permit bits changes during analysis (arm/thumb)",
        );
        c.define(
            "anal.fixed.gp",
            ConfigValue::Bool(true),
            "set gp register to anal.gp before emulating each instruction in aae",
        );
        c.define(
            "anal.fixed.thumb",
            ConfigValue::Str("true".into()),
            "permit switching between arm:32 and arm:16 during analysis",
        );
        c.define(
            "anal.flagbounds",
            ConfigValue::Str("false".into()),
            "end current basic block before any flagged instruction, taking priority over anal.flagends",
        );
        c.define(
            "anal.flagends",
            ConfigValue::Str("true".into()),
            "end function before a non-entry sym* flag when anal.flagbounds is false",
        );
        c.define(
            "anal.from",
            ConfigValue::Int(-1),
            "lower limit on the address range for analysis",
        );
        c.define(
            "anal.gp",
            ConfigValue::Int(0),
            "global pointer value: MIPS gp register / PPC64 ELFv1 TOC base (r2); auto-detected on file load",
        );
        c.define(
            "anal.gpseed",
            ConfigValue::Str("".into()),
            "seed this register with anal.gp at the start of each ESIL function emulation (PIC base register, e.g. PPC32 r30)",
        );
        c.define(
            "anal.graph_depth",
            ConfigValue::Int(256),
            "max depth for path search",
        );
        c.define(
            "anal.hasnext",
            ConfigValue::Bool(false),
            "continue analysis after each function",
        );
        c.define(
            "anal.hpskip",
            ConfigValue::Str("false".into()),
            "skip `mov reg, reg` and `lea reg, [reg] at the beginning of functions",
        );
        c.define(
            "anal.icods",
            ConfigValue::Str("true".into()),
            "analyze indirect code references",
        );
        c.define(
            "anal.ignbithints",
            ConfigValue::Str("false".into()),
            "ignore the ahb hints (only obey asm.bits)",
        );
        c.define(
            "anal.imports",
            ConfigValue::Bool(true),
            "run af@@@i in aa for better noreturn propagation",
        );
        c.define(
            "anal.in",
            ConfigValue::Str("bin.ormaps.x".into()),
            "specify search boundaries for analysis",
        );
        c.define(
            "anal.jmp.above",
            ConfigValue::Str("true".into()),
            "jump above function pointer",
        );
        c.define(
            "anal.jmp.cref",
            ConfigValue::Str("false".into()),
            "create references for conditional jumps",
        );
        c.define(
            "anal.jmp.indir",
            ConfigValue::Str("false".into()),
            "follow the indirect jumps in function analysis",
        );
        c.define(
            "anal.jmp.mid",
            ConfigValue::Str("true".into()),
            "continue analysis after jump to middle of instruction (x86 only)",
        );
        c.define(
            "anal.jmp.pair",
            ConfigValue::Str("false".into()),
            "treat inverse jcc pairs as obfuscation (x86 only)",
        );
        c.define(
            "anal.jmp.ref",
            ConfigValue::Str("true".into()),
            "create references for unconditional jumps",
        );
        c.define(
            "anal.jmp.retpoline",
            ConfigValue::Str("true".into()),
            "analyze retpolines, may be slower if not needed",
        );
        c.define(
            "anal.jmp.tailcall",
            ConfigValue::Str("true".into()),
            "consume a branch as a call if delta is a function",
        );
        c.define(
            "anal.jmp.tailcall.delta",
            ConfigValue::Int(0),
            "consume a branch as a call if delta is big",
        );
        c.define(
            "anal.jmptbl",
            ConfigValue::Str("true".into()),
            "analyze jump tables in switch statements",
        );
        c.define(
            "anal.jmptbl.maxcases",
            ConfigValue::Int(512),
            "maximum number of jump table cases to analyze",
        );
        c.define(
            "anal.jmptbl.split",
            ConfigValue::Str("false".into()),
            "enable splitting blocks in jump table analysis",
        );
        c.define(
            "anal.limits",
            ConfigValue::Str("false".into()),
            "restrict analysis to address range [anal.from:anal.to]",
        );
        c.define(
            "anal.loads",
            ConfigValue::Str("false".into()),
            "define as dword/string/qword when analyzing load instructions",
        );
        c.define(
            "anal.mask",
            ConfigValue::Bool(false),
            "use the smart aobm command to compute the binary mask of the instruction",
        );
        c.define(
            "anal.nonull",
            ConfigValue::Int(0),
            "do not analyze regions of N null bytes",
        );
        c.define(
            "anal.nopskip",
            ConfigValue::Str("true".into()),
            "skip nops at the beginning of functions",
        );
        c.define(
            "anal.noret",
            ConfigValue::Str("true".into()),
            "propagate noreturn attributes (EXPERIMENTAL)",
        );
        c.define(
            "anal.noret.refs",
            ConfigValue::Str("false".into()),
            "recursive no return checks (EXPERIMENTAL)",
        );
        c.define(
            "anal.norevisit",
            ConfigValue::Str("false".into()),
            "do not visit function analysis twice (EXPERIMENTAL)",
        );
        c.define(
            "anal.onchange",
            ConfigValue::Bool(false),
            "automatically reanalyze function if any byte has changed (EXPERIMENTAL)",
        );
        c.define(
            "anal.plt",
            ConfigValue::Bool(true),
            "name plt stubs of locally defined functions as sym.plt.* during aa",
        );
        c.define(
            "anal.plugins.fcn",
            ConfigValue::Str("".into()),
            "ordered comma-separated list of analysis plugins for analyze_fcn callbacks",
        );
        c.define(
            "anal.plugins.post",
            ConfigValue::Str("".into()),
            "ordered comma-separated list of analysis plugins for post_analysis callbacks",
        );
        c.define(
            "anal.plugins.pre",
            ConfigValue::Str("".into()),
            "ordered comma-separated list of analysis plugins for pre_analysis callbacks",
        );
        c.define(
            "anal.plugins.vars",
            ConfigValue::Str("".into()),
            "ordered comma-separated list of analysis plugins for recover_vars callbacks",
        );
        c.define(
            "anal.prefix.default",
            ConfigValue::Str("fcn".into()),
            "fallback prefix for function names",
        );
        c.define(
            "anal.prefix.dynamic",
            ConfigValue::Str("false".into()),
            "enable dynamic prefix resolution",
        );
        c.define(
            "anal.prefix.marker",
            ConfigValue::Str("pfx.fcn.".into()),
            "flag name prefix to identify dynamic prefixes",
        );
        c.define(
            "anal.prefix.radius",
            ConfigValue::Int(4096),
            "max distance to consider a flag as valid for prefix assignment",
        );
        c.define(
            "anal.prelude",
            ConfigValue::Str("".into()),
            "specify an hexpair to find preludes in code",
        );
        c.define(
            "anal.ptrdepth",
            ConfigValue::Int(3),
            "maximum number of nested pointers to follow in analysis",
        );
        c.define(
            "anal.pushret",
            ConfigValue::Str("false".into()),
            "analyze push+ret as jmp",
        );
        c.define(
            "anal.recont",
            ConfigValue::Str("false".into()),
            "end block after splitting a basic block instead of error",
        );
        c.define(
            "anal.refstr",
            ConfigValue::Str("false".into()),
            "search string references in data references",
        );
        c.define(
            "anal.roregs",
            ConfigValue::Str("gp,zero".into()),
            "comma separated list of register names to be readonly",
        );
        c.define(
            "anal.sleep",
            ConfigValue::Int(0),
            "sleep N usecs every so often during analysis. Avoid 100% CPU usage",
        );
        c.define(
            "anal.slow",
            ConfigValue::Str("true".into()),
            "uses emulation and deeper analysis for better results",
        );
        c.define(
            "anal.stateful",
            ConfigValue::Str("true".into()),
            "track cross-instruction decode state inside by arch plugin",
        );
        c.define(
            "anal.strings",
            ConfigValue::Bool(false),
            "flag strings when performing analysis (see af,aar, e bin.strings)",
        );
        c.define(
            "anal.symsort",
            ConfigValue::Int(0),
            "sort symbols before 'aaa'nalysis (-1: backward, 0: no sort, 1: forward",
        );
        c.define(
            "anal.syscc",
            ConfigValue::Str("".into()),
            "specify default syscall calling convention",
        );
        c.define(
            "anal.timeout",
            ConfigValue::Int(0),
            "stop analyzing after N seconds (0 = no timeout)",
        );
        c.define(
            "anal.to",
            ConfigValue::Int(-1),
            "upper limit on the address range for analysis",
        );
        c.define(
            "anal.trycatch",
            ConfigValue::Str("true".into()),
            "analyze exception handlers from binary metadata",
        );
        c.define(
            "anal.vars",
            ConfigValue::Str("true".into()),
            "analyze local variables and arguments",
        );
        c.define(
            "anal.vars.clobber",
            ConfigValue::Bool(true),
            "honor calling convention clobber sets during ESIL analysis",
        );
        c.define(
            "anal.vars.maxbbsize",
            ConfigValue::Str("64K".into()),
            "maximum basic block size for variable analysis (0 = unlimited)",
        );
        c.define(
            "anal.vars.maxframe",
            ConfigValue::Str("8K".into()),
            "maximum stack-frame delta in bytes for variable takeover (0 = unlimited)",
        );
        c.define(
            "anal.vars.newstack",
            ConfigValue::Str("false".into()),
            "use new sp-relative variable analysis (EXPERIMENTAL)",
        );
        c.define(
            "anal.vars.stackname",
            ConfigValue::Str("false".into()),
            "name variables based on their offset on the stack",
        );
        c.define(
            "anal.verbose",
            ConfigValue::Str("false".into()),
            "show RAnal warnings when analyzing code",
        );
        c.define(
            "anal.vinfun",
            ConfigValue::Bool(false),
            "search values in functions (aav) (false by default to only find on non-code)",
        );
        c.define(
            "anal.vinfunrange",
            ConfigValue::Bool(false),
            "search values outside function ranges (requires anal.vinfun=false)\n",
        );

        // `dbg.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e dbg.'`).
        c.define(
            "dbg.aftersyscall",
            ConfigValue::Str("true".into()),
            "stop execution before the syscall is executed (see dcs)",
        );
        c.define(
            "dbg.args",
            ConfigValue::Str("".into()),
            "set the args of the program to debug",
        );
        c.define(
            "dbg.backend",
            ConfigValue::Str("native".into()),
            "select the debugger backend",
        );
        c.define(
            "dbg.bep",
            ConfigValue::Str("loader".into()),
            "Break on entrypoint",
        );
        c.define(
            "dbg.bpforuntil",
            ConfigValue::Bool(true),
            "honor breakpoints when performing 'dcu', 'dsu'",
        );
        c.define(
            "dbg.bpinmaps",
            ConfigValue::Str("true".into()),
            "activate breakpoints only if they are inside a valid map",
        );
        c.define(
            "dbg.bpsize",
            ConfigValue::Int(1),
            "size of software breakpoints",
        );
        c.define(
            "dbg.bpsysign",
            ConfigValue::Bool(false),
            "ignore unknown/system breakpoints (disable to stop on loader breakpoints)",
        );
        c.define(
            "dbg.btalgo",
            ConfigValue::Str("fuzzy".into()),
            "select backtrace algorithm",
        );
        c.define("dbg.btdepth", ConfigValue::Int(128), "depth of backtrace");
        c.define(
            "dbg.clone",
            ConfigValue::Str("false".into()),
            "stop execution if new thread is created",
        );
        c.define(
            "dbg.consbreak",
            ConfigValue::Str("false".into()),
            "sigint handle for attached processes",
        );
        c.define(
            "dbg.exe.path",
            ConfigValue::Str("".into()),
            "path to binary being debugged",
        );
        c.define(
            "dbg.execs",
            ConfigValue::Str("false".into()),
            "stop execution if new thread is created",
        );
        c.define(
            "dbg.exitkills",
            ConfigValue::Bool(true),
            "kill process on exit",
        );
        c.define(
            "dbg.fasttime",
            ConfigValue::Str("false".into()),
            "skip nanosleep and clock_nanosleep while continuing (linux)",
        );
        c.define(
            "dbg.follow",
            ConfigValue::Int(32),
            "follow program counter when pc > core->addr + dbg.follow",
        );
        c.define(
            "dbg.follow.child",
            ConfigValue::Str("false".into()),
            "continue tracing the child process on fork. By default the parent process is traced",
        );
        c.define(
            "dbg.forks",
            ConfigValue::Str("false".into()),
            "stop execution if fork() is done (see dbg.threads)",
        );
        c.define(
            "dbg.funcarg",
            ConfigValue::Bool(false),
            "display arguments to function call in visual mode",
        );
        c.define(
            "dbg.gdb.page_size",
            ConfigValue::Int(4096),
            "page size on gdb target (useful for QEMU)",
        );
        c.define(
            "dbg.gdb.retries",
            ConfigValue::Int(10),
            "number of retries before gdb packet read times out",
        );
        c.define(
            "dbg.glibc.demangle",
            ConfigValue::Bool(false),
            "demangle linked-lists pointers introduced in glibc 2.32",
        );
        c.define(
            "dbg.glibc.fc_offset",
            ConfigValue::Int(640),
            "first chunk offset from brk_start",
        );
        c.define(
            "dbg.glibc.ma_offset",
            ConfigValue::Int(0),
            "main_arena offset from his symbol",
        );
        c.define(
            "dbg.glibc.main_arena",
            ConfigValue::Int(0),
            "main_arena address",
        );
        c.define(
            "dbg.glibc.path",
            ConfigValue::Str("".into()),
            "if not empty, use the given path to resolve the libc",
        );
        c.define(
            "dbg.glibc.tcache",
            ConfigValue::Bool(true),
            "parse the tcache (glibc.minor > 2.25.x)",
        );
        c.define(
            "dbg.glibc.version",
            ConfigValue::Str("".into()),
            "if not empty, assume the given libc version",
        );
        c.define(
            "dbg.hwbp",
            ConfigValue::Bool(false),
            "use hardware breakpoints instead of software ones when enabled",
        );
        c.define(
            "dbg.libs",
            ConfigValue::Str("".into()),
            "If set stop when loading matching libname",
        );
        c.define(
            "dbg.linkurl",
            ConfigValue::Str("https://debuginfod.debian.net".into()),
            "debuginfo daemon server URL (see idld command and DEBUGINFOD_URLS env)",
        );
        c.define(
            "dbg.malloc",
            ConfigValue::Str("glibc".into()),
            "choose malloc structure parser",
        );
        c.define(
            "dbg.maxsnapsize",
            ConfigValue::Str("32M".into()),
            "dont make snapshots of maps bigger than a specific size",
        );
        c.define(
            "dbg.profile",
            ConfigValue::Str("".into()),
            "path to RRunProfile file (or base64:string)",
        );
        c.define(
            "dbg.rebase",
            ConfigValue::Bool(true),
            "rebase anal/meta/comments/flags when reopening file in debugger",
        );
        c.define(
            "dbg.skipover",
            ConfigValue::Bool(false),
            "make dso perform a dss (same goes for esil and visual/graph",
        );
        c.define(
            "dbg.slow",
            ConfigValue::Bool(false),
            "show stack and regs in visual mode in a slow but verbose mode",
        );
        c.define(
            "dbg.status",
            ConfigValue::Str("false".into()),
            "set cmd.prompt to '.dr*' or '.dr*;drd;sr PC;pi 1;s-'",
        );
        c.define(
            "dbg.swstep",
            ConfigValue::Str("false".into()),
            "force use of software steps (code analysis+breakpoint)",
        );
        c.define(
            "dbg.threads",
            ConfigValue::Str("false".into()),
            "stop all threads when debugger breaks (see dbg.forks)",
        );
        c.define(
            "dbg.trace",
            ConfigValue::Str("false".into()),
            "trace program execution (see asm.trace)",
        );
        c.define(
            "dbg.trace.continue",
            ConfigValue::Str("true".into()),
            "trace every instruction between the initial PC position and the PC position at the end of continue's execution",
        );
        c.define(
            "dbg.trace.inrange",
            ConfigValue::Bool(false),
            "while tracing, avoid following calls outside specified range",
        );
        c.define(
            "dbg.trace.libs",
            ConfigValue::Bool(true),
            "trace library code too",
        );
        c.define("dbg.trace.tag", ConfigValue::Int(0), "trace tag");
        c.define(
            "dbg.unlibs",
            ConfigValue::Str("".into()),
            "If set stop when unloading matching libname",
        );
        c.define(
            "dbg.verbose",
            ConfigValue::Str("false".into()),
            "Verbose debug output",
        );
        c.define(
            "dbg.wrap",
            ConfigValue::Str("false".into()),
            "enable the ptrace-wrap abstraction layer (needed for debugging from iaito)",
        );

        // `cmd.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e cmd.'`).
        c.define(
            "cmd.bbgraph",
            ConfigValue::Str("".into()),
            "basic block renderer (pdcb, CCb, CLLb, pdsb, or any command; empty for disassembly)",
        );
        c.define(
            "cmd.bp",
            ConfigValue::Str("".into()),
            "run when a breakpoint is hit",
        );
        c.define(
            "cmd.cprompt",
            ConfigValue::Str("".into()),
            "column visual prompt commands",
        );
        c.define("cmd.depth", ConfigValue::Int(10), "maximum command depth");
        c.define(
            "cmd.esil.intr",
            ConfigValue::Str("".into()),
            "command to run when an esil interrupt happens",
        );
        c.define(
            "cmd.esil.ioer",
            ConfigValue::Str("".into()),
            "command to run when esil fails to IO (invalid read/write)",
        );
        c.define(
            "cmd.esil.mdev",
            ConfigValue::Str("".into()),
            "command to run when memory device address is accessed",
        );
        c.define(
            "cmd.esil.pin",
            ConfigValue::Str("".into()),
            "command to execute everytime a pin is hit by the program counter",
        );
        c.define(
            "cmd.esil.step",
            ConfigValue::Str("".into()),
            "command to run before performing a step in the emulator",
        );
        c.define(
            "cmd.esil.stepout",
            ConfigValue::Str("".into()),
            "command to run after performing a step in the emulator",
        );
        c.define(
            "cmd.esil.todo",
            ConfigValue::Str("".into()),
            "command to run when the esil instruction contains TODO",
        );
        c.define(
            "cmd.esil.trap",
            ConfigValue::Str("".into()),
            "command to run when an esil trap happens",
        );
        c.define(
            "cmd.exit",
            ConfigValue::Str("".into()),
            "run command before leaving the shell (atexit)",
        );
        c.define(
            "cmd.fcn.delete",
            ConfigValue::Str("".into()),
            "run when a function is deleted",
        );
        c.define(
            "cmd.fcn.new",
            ConfigValue::Str("".into()),
            "run when new function is analyzed",
        );
        c.define(
            "cmd.fcn.rename",
            ConfigValue::Str("".into()),
            "run when a function is renamed",
        );
        c.define(
            "cmd.gprompt",
            ConfigValue::Str("".into()),
            "graph visual prompt commands",
        );
        c.define(
            "cmd.hexcursor",
            ConfigValue::Str("".into()),
            "if set and cursor is enabled display given pf format string",
        );
        c.define(
            "cmd.hit",
            ConfigValue::Str("".into()),
            "run when a search hit is found",
        );
        c.define(
            "cmd.hitinfo",
            ConfigValue::Int(1),
            "show info when a tracepoint/breakpoint is hit",
        );
        c.define(
            "cmd.load",
            ConfigValue::Str("".into()),
            "run when binary is loaded",
        );
        c.define(
            "cmd.log",
            ConfigValue::Str("".into()),
            "every time a new T log is added run this command",
        );
        c.define(
            "cmd.onsyscall",
            ConfigValue::Str("".into()),
            "deprecated alias for cmd.syscall.enter",
        );
        c.define(
            "cmd.open",
            ConfigValue::Str("".into()),
            "run when file is opened",
        );
        c.define(
            "cmd.pdc",
            ConfigValue::Str("".into()),
            "select pseudo-decompiler command to run after pdc",
        );
        c.define("cmd.prompt", ConfigValue::Str("".into()), "prompt commands");
        c.define(
            "cmd.repeat",
            ConfigValue::Str("false".into()),
            "empty command an alias for '..' (repeat last command)",
        );
        c.define(
            "cmd.stack",
            ConfigValue::Str("".into()),
            "command to display the stack in visual debug mode",
        );
        c.define(
            "cmd.step",
            ConfigValue::Str("".into()),
            "run command on every debugger step",
        );
        c.define(
            "cmd.syscall.enter",
            ConfigValue::Str("".into()),
            "run before a syscall is executed",
        );
        c.define(
            "cmd.syscall.leave",
            ConfigValue::Str("".into()),
            "run after a syscall returns",
        );
        c.define(
            "cmd.times",
            ConfigValue::Str("".into()),
            "run when a command is repeated (number prefix)",
        );
        c.define(
            "cmd.undo",
            ConfigValue::Str("true".into()),
            "stack `uc` undo commands when running some commands like w, af, CC, ..",
        );
        c.define(
            "cmd.usr1",
            ConfigValue::Str("".into()),
            "run when SIGUSR1 signal is received",
        );
        c.define(
            "cmd.usr2",
            ConfigValue::Str("".into()),
            "run when SIGUSR2 signal is received",
        );
        c.define(
            "cmd.visual",
            ConfigValue::Str("".into()),
            "replace current print mode",
        );
        c.define(
            "cmd.vprompt",
            ConfigValue::Str("".into()),
            "commands to run (before) the visual prompt",
        );
        c.define(
            "cmd.vprompt2",
            ConfigValue::Str("".into()),
            "commands to execute (after) the visual prompt",
        );

        // `graph.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e graph.'`).
        c.define(
            "graph.addr",
            ConfigValue::Bool(false),
            "show addresses in graphs",
        );
        c.define(
            "graph.aeab",
            ConfigValue::Bool(false),
            "show aeab info on each basic block instead of disasm",
        );
        c.define(
            "graph.bb.maxsize",
            ConfigValue::Int(1024),
            "maximum bytes disassembled per basic block in graph views (0 to disable)",
        );
        c.define(
            "graph.bb.maxwidth",
            ConfigValue::Int(0),
            "maximum width for the basic blocks in the graph",
        );
        c.define(
            "graph.body",
            ConfigValue::Bool(true),
            "show body of the nodes in the graph",
        );
        c.define(
            "graph.bubble",
            ConfigValue::Bool(false),
            "show nodes as bubbles",
        );
        c.define(
            "graph.bytes",
            ConfigValue::Bool(false),
            "show opcode bytes in graphs",
        );
        c.define(
            "graph.cmtright",
            ConfigValue::Bool(false),
            "show comments at right",
        );
        c.define(
            "graph.comments",
            ConfigValue::Bool(true),
            "show disasm comments in graph",
        );
        c.define(
            "graph.dotted",
            ConfigValue::Str("false".into()),
            "dotted lines for conditional jumps in graph",
        );
        c.define(
            "graph.dummy",
            ConfigValue::Bool(true),
            "create dummy nodes in the graph for better layout (20% slower)",
        );
        c.define(
            "graph.edges",
            ConfigValue::Int(2),
            "0=no edges, 1=simple edges, 2=avoid collisions",
        );
        c.define(
            "graph.few",
            ConfigValue::Bool(false),
            "show few basic blocks in the graph",
        );
        c.define(
            "graph.font",
            ConfigValue::Str("Courier".into()),
            "Font for dot graphs",
        );
        c.define(
            "graph.from",
            ConfigValue::Int(-1),
            "lower bound address when drawing global graphs",
        );
        c.define(
            "graph.gv.current",
            ConfigValue::Str("false".into()),
            "highlight the current node in graphviz graph.",
        );
        c.define(
            "graph.gv.edge",
            ConfigValue::Str("".into()),
            "graphviz edge style. (arrowhead=\"vee\")",
        );
        c.define(
            "graph.gv.format",
            ConfigValue::Str("gif".into()),
            "graph image extension when using 'w' format (png, jpg, pdf, ps, svg, json)",
        );
        c.define(
            "graph.gv.graph",
            ConfigValue::Str("".into()),
            "graphviz global style attributes. (bgcolor=white)",
        );
        c.define(
            "graph.gv.node",
            ConfigValue::Str("".into()),
            "graphviz node style. (color=gray, style=filled shape=box)",
        );
        c.define(
            "graph.gv.spline",
            ConfigValue::Str("".into()),
            "graphviz spline style. (splines=\"ortho\")",
        );
        c.define(
            "graph.hints",
            ConfigValue::Bool(true),
            "show true (t) and false (f) hints for conditional edges in graph",
        );
        c.define(
            "graph.invscroll",
            ConfigValue::Bool(false),
            "invert scroll direction in ascii-art graph",
        );
        c.define(
            "graph.json.usenames",
            ConfigValue::Bool(true),
            "use names instead of addresses in Global Call Graph (agCj)",
        );
        c.define(
            "graph.layout",
            ConfigValue::Int(0),
            "graph layout (0=vertical, 1=horizontal)",
        );
        c.define(
            "graph.linemode",
            ConfigValue::Int(1),
            "graph edges (0=diagonal, 1=square)",
        );
        c.define(
            "graph.mini",
            ConfigValue::Bool(false),
            "render a minigraph next to the graph in braile art",
        );
        c.define(
            "graph.nodejmps",
            ConfigValue::Bool(true),
            "enables shortcuts for every node.",
        );
        c.define(
            "graph.ntitles",
            ConfigValue::Bool(true),
            "display title of node",
        );
        c.define(
            "graph.refs",
            ConfigValue::Bool(false),
            "hraph references in callgraphs (.agc*;aggi)",
        );
        c.define(
            "graph.scroll",
            ConfigValue::Int(5),
            "scroll speed in ascii-art graph",
        );
        c.define(
            "graph.title",
            ConfigValue::Str("".into()),
            "title of the graph",
        );
        c.define(
            "graph.to",
            ConfigValue::Int(-1),
            "upper bound address when drawing global graphs",
        );
        c.define(
            "graph.trace",
            ConfigValue::Bool(false),
            "fold all non-traced basic blocks",
        );
        c.define(
            "graph.zoom",
            ConfigValue::Int(0),
            "default zoom value when rendering the graph",
        );

        // `http.*` group, from the reference `libr/core/cconfig.c`
        // (SETB/SETI/SETS/SETCB/SETICB/NODECB defaults, checked
        // against the live 6.2.7 binary `r2 -q -c 'e http.'`).
        c.define(
            "http.allow",
            ConfigValue::Str("".into()),
            "only accept clients from the comma separated IP list",
        );
        c.define(
            "http.auth",
            ConfigValue::Bool(false),
            "enable HTTP authentication (configure http.auth.bearer, http.auth.lp or http.auth.file)",
        );
        c.define(
            "http.auth.bearer",
            ConfigValue::Str("".into()),
            "HTTP bearer token (true generates a new token, empty disables bearer authentication)",
        );
        c.define(
            "http.auth.file",
            ConfigValue::Str("".into()),
            "HTTP Basic authentication file with one login:password pair per line",
        );
        c.define(
            "http.auth.lp",
            ConfigValue::Str("".into()),
            "HTTP Basic authentication login:password pair",
        );
        c.define(
            "http.basepath",
            ConfigValue::Str("/".into()),
            "define base path for http requests",
        );
        c.define(
            "http.bind",
            ConfigValue::Str("localhost".into()),
            "server address (use 'public' for binding to 0.0.0.0)",
        );
        c.define(
            "http.browser",
            ConfigValue::Str(default_http_browser()),
            "command to open HTTP URLs",
        );
        c.define(
            "http.channel",
            ConfigValue::Bool(false),
            "use the new threadchannel based webserver (EXPERIMENTAL)",
        );
        c.define(
            "http.colon",
            ConfigValue::Bool(false),
            "only accept the : command",
        );
        c.define("http.cors", ConfigValue::Bool(false), "enable CORS");
        c.define(
            "http.dietime",
            ConfigValue::Int(0),
            "kill server after N seconds with no client",
        );
        c.define(
            "http.dirlist",
            ConfigValue::Bool(false),
            "enable directory listing",
        );
        c.define(
            "http.homeroot",
            ConfigValue::Str(xdg_data_file("www")),
            "http home root directory",
        );
        c.define(
            "http.index",
            ConfigValue::Str("index.html".into()),
            "main html file to check in directory",
        );
        c.define(
            "http.log",
            ConfigValue::Bool(true),
            "show HTTP requests processed",
        );
        c.define(
            "http.logfile",
            ConfigValue::Str("".into()),
            "specify a log file instead of stderr for http requests",
        );
        c.define(
            "http.maxport",
            ConfigValue::Str("9999".into()),
            "exclusive upper bound for =ll with a fixed http.port",
        );
        c.define(
            "http.maxsize",
            ConfigValue::Int(0),
            "maximum file size for upload",
        );
        c.define(
            "http.port",
            ConfigValue::Str("0".into()),
            "HTTP port (0 or -1 for automatic, min..max for an inclusive range)",
        );
        c.define(
            "http.referer",
            ConfigValue::Str("".into()),
            "csfr protection if set",
        );
        c.define(
            "http.root",
            ConfigValue::Str(default_www_root()),
            "http root directory",
        );
        c.define(
            "http.sandbox",
            ConfigValue::Bool(true),
            "run HTTP commands with restricted permissions (set before starting the server)",
        );
        c.define(
            "http.sandbox.grain",
            ConfigValue::Str("none".into()),
            "HTTP sandbox permissions using cfg.sandbox.grain syntax (set before starting the server)",
        );
        c.define(
            "http.sync",
            ConfigValue::Str("".into()),
            "remote HTTP server to sync events with",
        );
        c.define(
            "http.timeout",
            ConfigValue::Int(3),
            "disconnect clients after N seconds of inactivity",
        );
        c.define(
            "http.ui",
            ConfigValue::Str("m".into()),
            "default webui (m, t, f)",
        );
        c.define(
            "http.upget",
            ConfigValue::Bool(false),
            "/up/ answers GET requests, in addition to POST",
        );
        c.define(
            "http.upload",
            ConfigValue::Bool(false),
            "enable file uploads to /up/<filename>",
        );
        c.define(
            "http.uproot",
            ConfigValue::Str(default_tmpdir()),
            "path where files are uploaded",
        );
        c.define(
            "http.uri",
            ConfigValue::Str("".into()),
            "address of HTTP proxy",
        );
        c.define(
            "http.verbose",
            ConfigValue::Bool(false),
            "output server logs to stdout",
        );

        // Round 12: the remaining small `*.*` groups from the reference
        // `libr/core/cconfig.c`, verified against the live 6.2.7 binary
        // (`r2 -q -c 'e <group>.'`). Typing follows the reference macros:
        // SETB -> Bool, SETI/SETICB -> Int, SETS/SETCB/NODECB -> Str.
        // SETCB values stay strings even when they read boolean.
        //
        // Known live-vs-source deltas (see docs/round12/parity.md):
        // - `arch.autoselect` is commented out in cconfig.c and absent
        //   from the live binary; it is defined here only so the group
        //   count matches docs/config-vars.txt (6).
        // - `arch.codealign` defaults to 0 in cconfig.c, but the live
        //   binary reports 1: the arch-bits callback sets it from
        //   R_ARCH_INFO_CODE_ALIGN of the default x86_64 arch.
        // - `file.log` / `file.output` are behind `#if R2_600` and
        //   absent from the live binary; defined here per config-vars.txt.
        // - `cfg.fortunes` is SETB "true" in cconfig.c but the live
        //   binary reports false at startup; the live value is used.
        // - `log.color` is SETCB "true" in cconfig.c but the live
        //   binary reports false (it follows scr.color); live value used.
        // - `pdb.symstore` / `cfg.user` / `cfg.editor` are computed at
        //   startup in the reference; computed the same way here.
        let cfg_user = default_username();
        let pdb_symstore = xdg_data_file("pdb");
        let cfg_editor = std::env::var("VISUAL")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var("EDITOR").ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| "vi".to_string());
        // `arch.*`
        c.define(
            "arch.autoselect",
            ConfigValue::Str("false".into()),
            "automagically select matching decoder on arch related config changes (has no effect atm)",
        );
        c.define(
            "arch.bits",
            ConfigValue::Int(if cfg!(target_pointer_width = "64") {
                64
            } else {
                32
            }),
            "word size in bits at arch decoder",
        );
        c.define(
            "arch.codealign",
            ConfigValue::Int(1),
            "only recognize as valid instructions aligned to this value",
        );
        c.define(
            "arch.decoder",
            ConfigValue::Str("null".into()),
            "select the instruction decoder to use",
        );
        c.define(
            "arch.endian",
            ConfigValue::Str(
                if cfg!(target_endian = "big") {
                    "big"
                } else {
                    "little"
                }
                .into(),
            ),
            "set arch endianness",
        );
        c.define(
            "arch.platform",
            ConfigValue::Str(String::new()),
            "define arch platform to use",
        );
        // `diff.*`
        c.define(
            "diff.bare",
            ConfigValue::Bool(false),
            "never show function names in diff output",
        );
        c.define(
            "diff.from",
            ConfigValue::Int(0),
            "set source diffing address for px (uses cc command)",
        );
        c.define(
            "diff.sort",
            ConfigValue::Str("addr".into()),
            "specify function diff sorting column see (e diff.sort=?)",
        );
        c.define(
            "diff.to",
            ConfigValue::Int(0),
            "set destination diffing address for px (uses cc command)",
        );
        // `file.*`
        c.define("file.info", ConfigValue::Bool(true), "RBin info loaded");
        c.define(
            "file.loadalign",
            ConfigValue::Int(1024),
            "alignment of load addresses",
        );
        c.define(
            "file.log",
            ConfigValue::Str(String::new()),
            "Save log messages to given filename (alias for log.file)",
        );
        c.define(
            "file.output",
            ConfigValue::Str(String::new()),
            "pipe output to file of this name (scr.tee)",
        );
        c.define(
            "file.type",
            ConfigValue::Str(String::new()),
            "type of current file",
        );
        // `fs.*`
        c.define(
            "fs.cwd",
            ConfigValue::Str("/".into()),
            "current working directory (see 'ms' command)",
        );
        c.define(
            "fs.view",
            ConfigValue::Str("normal".into()),
            "set visibility options for filesystems",
        );
        // `hud.*`
        c.define(
            "hud.path",
            ConfigValue::Str(String::new()),
            "set a custom path for the HUD file",
        );
        // `key.*` (key.f1..f12 also exist in the live binary, generated
        // dynamically in a loop; config-vars.txt counts only s/S here)
        c.define(
            "key.s",
            ConfigValue::Str(String::new()),
            "override step into action",
        );
        c.define(
            "key.S",
            ConfigValue::Str(String::new()),
            "override step over action",
        );
        // `lines.*`
        c.define(
            "lines.abs",
            ConfigValue::Str("false".into()),
            "enable absolute line numbers",
        );
        c.define(
            "lines.from",
            ConfigValue::Int(0),
            "start address for line seek",
        );
        c.define(
            "lines.to",
            ConfigValue::Str("$s".into()),
            "end address for line seek",
        );
        // `pdb.*`
        c.define(
            "pdb.autoload",
            ConfigValue::Int(0),
            "automatically load the required pdb files for loaded DLLs",
        );
        c.define(
            "pdb.extract",
            ConfigValue::Int(1),
            "avoid extract of the pdb file, just download",
        );
        c.define(
            "pdb.server",
            ConfigValue::Str("https://msdl.microsoft.com/download/symbols".into()),
            "Space separated list of base URLs for Microsoft symbol servers",
        );
        c.define(
            "pdb.symstore",
            ConfigValue::Str(pdb_symstore),
            "path to downstream symbol store",
        );
        c.define(
            "pdb.useragent",
            ConfigValue::Str("microsoft-symbol-server/6.11.0001.402".into()),
            "User agent for Microsoft symbol server",
        );
        // `rap.*`
        c.define(
            "rap.loop",
            ConfigValue::Bool(true),
            "run rap as a forever-listening daemon (=:9090)",
        );
        c.define(
            "rap.reverse",
            ConfigValue::Bool(true),
            "allow remote RAP servers to run commands in this r2 instance",
        );
        // `stack.*`
        c.define(
            "stack.annotated",
            ConfigValue::Bool(false),
            "show annotated hexdump in visual debug",
        );
        c.define(
            "stack.bytes",
            ConfigValue::Bool(true),
            "show bytes instead of words in stack",
        );
        c.define(
            "stack.delta",
            ConfigValue::Int(0),
            "delta for the stack dump",
        );
        c.define(
            "stack.reg",
            ConfigValue::Str("SP".into()),
            "which register to use as stack pointer in the visual debug",
        );
        c.define(
            "stack.size",
            ConfigValue::Int(64),
            "size in bytes of stack hexdump in visual debug",
        );
        // `time.*`
        c.define(
            "time.fmt",
            ConfigValue::Str("%Y-%m-%d %H:%M:%S %u".into()),
            "Date format (%Y-%m-%d %H:%M:%S %u)",
        );
        c.define(
            "time.zone",
            ConfigValue::Int(0),
            "time zone, in hours relative to GMT: +2, -1,..",
        );
        // `zoom.*`
        c.define(
            "zoom.byte",
            ConfigValue::Str("h".into()),
            "zoom callback to calculate each byte (See pz? for help)",
        );
        c.define("zoom.from", ConfigValue::Int(0), "zoom start address");
        c.define(
            "zoom.in",
            ConfigValue::Str("io.map".into()),
            "specify boundaries for zoom",
        );
        c.define(
            "zoom.maxsz",
            ConfigValue::Int(512),
            "zoom max size of block",
        );
        c.define("zoom.to", ConfigValue::Int(0), "zoom end address");
        // `gadget.*`
        c.define(
            "gadget.comments",
            ConfigValue::Bool(false),
            "display comments in gadget search output",
        );
        c.define(
            "gadget.cond",
            ConfigValue::Bool(false),
            "include conditional jump, calls and returns in gadget search",
        );
        c.define(
            "gadget.db",
            ConfigValue::Bool(true),
            "categorize gadgets in sdb",
        );
        c.define(
            "gadget.esil",
            ConfigValue::Bool(false),
            "use ESIL to resolve and classify conditional gadgets",
        );
        c.define("gadget.len", ConfigValue::Int(5), "maximum gadget length");
        c.define(
            "gadget.sdb",
            ConfigValue::Bool(false),
            "cache results in sdb (experimental)",
        );
        c.define(
            "gadget.subchains",
            ConfigValue::Bool(false),
            "display every length gadget from gadget.len=X to 2 in /gl",
        );
        // `log.*`
        c.define(
            "log.color",
            ConfigValue::Str("false".into()),
            "Should the log output use colors",
        );
        c.define(
            "log.cons",
            ConfigValue::Str("false".into()),
            "Log messages using rcons (handy for monochannel r2pipe)",
        );
        c.define(
            "log.file",
            ConfigValue::Str(String::new()),
            "Save log messages to given filename",
        );
        c.define(
            "log.filter",
            ConfigValue::Str(String::new()),
            "Filter only messages matching given origin",
        );
        c.define(
            "log.hints",
            ConfigValue::Str("true".into()),
            "Show best-practice hint messages (R_LOG_HINT)",
        );
        c.define(
            "log.level",
            ConfigValue::Int(5),
            "Target log level/severity (0:FATAL 1:ERROR 2:INFO 3:WARN 4:HINT 5:TODO 6:DEBUG)",
        );
        c.define(
            "log.origin",
            ConfigValue::Str("false".into()),
            "Show [origin] in log messages",
        );
        c.define(
            "log.quiet",
            ConfigValue::Str("false".into()),
            "Be quiet, dont log anything to console",
        );
        c.define(
            "log.source",
            ConfigValue::Str("false".into()),
            "Show source [file:line] in the log message",
        );
        c.define(
            "log.traplevel",
            ConfigValue::Int(0),
            "Log level for trapping R2 when hit",
        );
        c.define(
            "log.ts",
            ConfigValue::Str("false".into()),
            "Show timestamp in log messages",
        );
        // `prj.*`
        c.define(
            "prj.abspath",
            ConfigValue::Bool(true),
            "use absolute file paths when saving projects",
        );
        c.define(
            "prj.files",
            ConfigValue::Bool(false),
            "save the target binary inside the project directory",
        );
        c.define(
            "prj.history",
            ConfigValue::Bool(false),
            "per-project command history",
        );
        c.define(
            "prj.name",
            ConfigValue::Str(String::new()),
            "name of current project",
        );
        c.define(
            "prj.new",
            ConfigValue::Bool(false),
            "also save a binary project file in the project directory",
        );
        c.define(
            "prj.prompt",
            ConfigValue::Bool(false),
            "even when the project is already saved, ask the user to save the project when quitting",
        );
        c.define(
            "prj.sandbox",
            ConfigValue::Bool(false),
            "sandbox r2 while loading project files",
        );
        c.define(
            "prj.vc",
            ConfigValue::Bool(true),
            "use your version control system of choice (rvc, git) to manage projects",
        );
        c.define(
            "prj.vc.message",
            ConfigValue::Str(String::new()),
            "default commit message for rvc/git",
        );
        c.define(
            "prj.vc.type",
            ConfigValue::Str("git".into()),
            "what should projects use as a vc",
        );
        c.define(
            "prj.zip",
            ConfigValue::Bool(false),
            "use ZIP format for project files",
        );
        // `emu.*`
        c.define(
            "emu.bb",
            ConfigValue::Bool(false),
            "emulate basic blocks (see: abe, aeb and afbd)",
        );
        c.define(
            "emu.lazy",
            ConfigValue::Bool(false),
            "do not emulate all instructions with aae (optimization)",
        );
        c.define(
            "emu.maxsize",
            ConfigValue::Str("128M".into()),
            "do not emulate regions larger than maxsize bytes. Default: 128M",
        );
        c.define(
            "emu.pre",
            ConfigValue::Bool(false),
            "run ESIL emulation starting at the closest flag in pd",
        );
        c.define(
            "emu.skip",
            ConfigValue::Str("ds".into()),
            "skip metadata of given types in asm.emu",
        );
        c.define(
            "emu.ssa",
            ConfigValue::Bool(false),
            "perform SSA checks and show the ssa reg names as comments",
        );
        c.define(
            "emu.stack",
            ConfigValue::Bool(false),
            "create a temporary fake stack when emulating in disasm (asm.emu)",
        );
        c.define(
            "emu.str",
            ConfigValue::Str("false".into()),
            "show only strings if any in the asm.emu output",
        );
        c.define(
            "emu.str.flag",
            ConfigValue::Bool(true),
            "also show flag (if any) for asm.emu string",
        );
        c.define(
            "emu.str.inv",
            ConfigValue::Bool(true),
            "color-invert emu.str strings",
        );
        c.define(
            "emu.str.lea",
            ConfigValue::Bool(true),
            "disable this in ARM64 code to remove some false positives",
        );
        c.define(
            "emu.str.off",
            ConfigValue::Bool(false),
            "always show offset when printing asm.emu strings",
        );
        c.define(
            "emu.write",
            ConfigValue::Bool(false),
            "allow asm.emu to modify memory (WARNING)",
        );
        // `types.*`
        c.define(
            "types.bbstate",
            ConfigValue::Bool(true),
            "restore register and stack state from a real predecessor block during type analysis",
        );
        c.define(
            "types.constraint",
            ConfigValue::Bool(false),
            "enable constraint types analysis for variables",
        );
        c.define(
            "types.fields",
            ConfigValue::Bool(false),
            "propagate callee types into struct and union members during type analysis",
        );
        c.define(
            "types.maxtrace",
            ConfigValue::Int(0x40000),
            "max register and memory accesses recorded per function during type analysis (0 = unlimited)",
        );
        c.define(
            "types.plugin",
            ConfigValue::Str(String::new()),
            "use the new c parser instead of tcc",
        );
        c.define(
            "types.rollback",
            ConfigValue::Bool(false),
            "enable state rollback for type propagation recovery",
        );
        c.define(
            "types.sizefns",
            ConfigValue::Str(String::new()),
            "name/ptrarg/sizearg[*mularg] fns; ptrarg r/rN = allocator ret; name/- drops; an entry replaces its builtins",
        );
        c.define(
            "types.sizes",
            ConfigValue::Bool(false),
            "harvest object sizes from memset-style and allocator call sites during type analysis",
        );
        c.define(
            "types.spec",
            ConfigValue::Str("gcc".into()),
            "set profile for specifying format chars used in type analysis",
        );
        c.define(
            "types.synth",
            ConfigValue::Bool(false),
            "synthesize struct types for untyped pointer args and allocator returns (see afts)",
        );
        c.define(
            "types.verbose",
            ConfigValue::Bool(false),
            "verbose output from type analysis",
        );
        c.define(
            "types.xrefs",
            ConfigValue::Bool(true),
            "show xrefs in type view commands (tv, tfv, tsv, ...)",
        );
        // `zign.*`
        c.define(
            "zign.autoload",
            ConfigValue::Bool(false),
            "autoload all zignatures located in dir.zigns",
        );
        c.define(
            "zign.bytes",
            ConfigValue::Bool(true),
            "use bytes patterns for matching",
        );
        c.define(
            "zign.diff.bthresh",
            ConfigValue::Str("1.0".into()),
            "threshold for diffing zign bytes [0, 1] (see zc?)",
        );
        c.define(
            "zign.diff.gthresh",
            ConfigValue::Str("1.0".into()),
            "threshold for diffing zign graphs [0, 1] (see zc?)",
        );
        c.define(
            "zign.dups",
            ConfigValue::Bool(false),
            "allow duplicate zignatures",
        );
        c.define(
            "zign.graph",
            ConfigValue::Bool(true),
            "use graph metrics for matching",
        );
        c.define(
            "zign.hash",
            ConfigValue::Bool(true),
            "use Hash for matching",
        );
        c.define(
            "zign.mangled",
            ConfigValue::Bool(false),
            "use the manged name for zignatures (EXPERIMENTAL)",
        );
        c.define(
            "zign.maxsz",
            ConfigValue::Int(500),
            "maximum zignature length",
        );
        c.define(
            "zign.mincc",
            ConfigValue::Int(10),
            "minimum cyclomatic complexity for matching",
        );
        c.define(
            "zign.minsz",
            ConfigValue::Int(16),
            "minimum zignature length for matching",
        );
        c.define(
            "zign.offset",
            ConfigValue::Bool(false),
            "use original offset for matching",
        );
        c.define(
            "zign.prefix",
            ConfigValue::Str("sign".into()),
            "default prefix for zignatures matches",
        );
        c.define(
            "zign.refs",
            ConfigValue::Bool(true),
            "use references for matching",
        );
        c.define(
            "zign.threshold",
            ConfigValue::Str("0.0".into()),
            "minimum similarity required for inclusion in zb output",
        );
        c.define(
            "zign.types",
            ConfigValue::Bool(true),
            "use types for matching",
        );
        // `hex.*`
        c.define(
            "hex.addr",
            ConfigValue::Bool(true),
            "show address/offset in hexdump (px)",
        );
        c.define(
            "hex.align",
            ConfigValue::Bool(false),
            "align hexdump with flag + flagsize",
        );
        c.define(
            "hex.ascii",
            ConfigValue::Bool(true),
            "show ascii column in hexdump",
        );
        c.define(
            "hex.bytes",
            ConfigValue::Bool(true),
            "show bytes column in hexdump",
        );
        c.define(
            "hex.cols",
            ConfigValue::Int(16),
            "number of columns in hexdump",
        );
        c.define(
            "hex.comments",
            ConfigValue::Bool(true),
            "show comments in 'px' hexdump",
        );
        c.define(
            "hex.compact",
            ConfigValue::Bool(false),
            "show smallest 16 byte col hexdump (60 columns)",
        );
        c.define(
            "hex.depth",
            ConfigValue::Int(5),
            "maximal level of recurrence while telescoping memory",
        );
        c.define(
            "hex.flagsz",
            ConfigValue::Int(0),
            "If non zero, overrides the flag size in pxa",
        );
        c.define(
            "hex.gaplines",
            ConfigValue::Int(2),
            "minimum gap size in hexdump lines for pxs and /xs (see hex.cols)",
        );
        c.define(
            "hex.hdroff",
            ConfigValue::Bool(true),
            "show aligned 1 byte in header instead of delta nibble",
        );
        c.define(
            "hex.header",
            ConfigValue::Bool(true),
            "show header in hexdump",
        );
        c.define(
            "hex.onechar",
            ConfigValue::Bool(false),
            "number of columns in hexdump",
        );
        c.define(
            "hex.pairs",
            ConfigValue::Bool(true),
            "show bytes paired in 'px' hexdump",
        );
        c.define(
            "hex.section",
            ConfigValue::Bool(false),
            "show section name before the offset",
        );
        c.define(
            "hex.stride",
            ConfigValue::Int(0),
            "line stride in hexdump (default is 0)",
        );
        c.define(
            "hex.style",
            ConfigValue::Bool(false),
            "improve the hexdump header style",
        );
        // `esil.*`
        c.define(
            "esil.addr.size",
            ConfigValue::Int(64),
            "maximum address size in accessed by the ESIL VM",
        );
        c.define(
            "esil.breakoninvalid",
            ConfigValue::Bool(false),
            "break esil execution when instruction is invalid",
        );
        c.define(
            "esil.dfg.mapinfo",
            ConfigValue::Bool(false),
            "use mapinfo for esil dfg",
        );
        c.define(
            "esil.dfg.maps",
            ConfigValue::Bool(false),
            "set ro maps for esil dfg",
        );
        c.define(
            "esil.exectrap",
            ConfigValue::Str("false".into()),
            "trap when executing code in non-executable memory",
        );
        c.define(
            "esil.fillstack",
            ConfigValue::Str(String::new()),
            "initialize ESIL stack with (random, debruijn, sequence, zeros, ...)",
        );
        c.define(
            "esil.gotolimit",
            ConfigValue::Int(4096),
            "maximum number of gotos and nested definitions per ESIL expression",
        );
        c.define(
            "esil.iotrap",
            ConfigValue::Str("true".into()),
            "invalid read or writes produce a trap exception",
        );
        c.define(
            "esil.maxbacksteps",
            ConfigValue::Int(256),
            "esil back step capacity",
        );
        c.define(
            "esil.maxsteps",
            ConfigValue::Int(0),
            "If !=0 defines the maximum amount of steps to perform on aesu/aec/..",
        );
        c.define(
            "esil.mdev.range",
            ConfigValue::Str(String::new()),
            "comma separated addresses or inclusive ranges (0x100..0x1ff), ending below UT64_MAX, handled by cmd.esil.mdev",
        );
        c.define(
            "esil.nonull",
            ConfigValue::Str("false".into()),
            "prevent memory read, memory write at null pointer",
        );
        c.define(
            "esil.prestep",
            ConfigValue::Bool(true),
            "step before esil evaluation in `de` commands",
        );
        c.define(
            "esil.romem",
            ConfigValue::Str("false".into()),
            "set memory as read-only for ESIL",
        );
        c.define(
            "esil.skipself",
            ConfigValue::Bool(true),
            "skip instructions that return to their own address during ESIL stepping",
        );
        c.define(
            "esil.stack.addr",
            ConfigValue::Int(0x100000),
            "set stack address in ESIL VM",
        );
        c.define(
            "esil.stack.depth",
            ConfigValue::Int(256),
            "number of elements that can be pushed on the esilstack",
        );
        c.define(
            "esil.stack.pattern",
            ConfigValue::Str("0".into()),
            "specify fill pattern to initialize the stack (0, w, d, i)",
        );
        c.define(
            "esil.stack.size",
            ConfigValue::Int(0xf0000),
            "set stack size in ESIL VM",
        );
        c.define(
            "esil.stats",
            ConfigValue::Bool(false),
            "statistics from ESIL emulation stored in sdb",
        );
        c.define(
            "esil.stepover.force",
            ConfigValue::Bool(false),
            "force PC to the return address when ESIL step-over stops before returning",
        );
        c.define(
            "esil.timeout",
            ConfigValue::Int(0),
            "a timeout (in seconds) for when we should give up emulating",
        );
        c.define(
            "esil.traprevert",
            ConfigValue::Str("false".into()),
            "Revert the entire expression, when esil traps, instead of just the pc",
        );
        // `cfg.*`
        c.define(
            "cfg.autoflagspace",
            ConfigValue::Str("false".into()),
            "automatically assign flagspace based on registered name prefixes",
        );
        c.define(
            "cfg.bigendian",
            ConfigValue::Str("false".into()),
            "use little (false) or big (true) endianness",
        );
        c.define(
            "cfg.charset",
            ConfigValue::Str(String::new()),
            "specify encoding to use when printing strings",
        );
        c.define(
            "cfg.codevar",
            ConfigValue::Str(String::new()),
            "define alternative variable name for `pc` (print-code) subcommands",
        );
        c.define(
            "cfg.corelog",
            ConfigValue::Str("false".into()),
            "log changes using the T api needed for realtime syncing",
        );
        c.define(
            "cfg.debug",
            ConfigValue::Str("false".into()),
            "debugger mode",
        );
        c.define(
            "cfg.editor",
            ConfigValue::Str(cfg_editor),
            "select default editor program, portable %EDITOR",
        );
        c.define(
            "cfg.float",
            ConfigValue::Str("ieee754".into()),
            "FPU profile for floating point operations (use -e cfg.float=? for list)",
        );
        c.define(
            "cfg.fortunes",
            ConfigValue::Bool(false),
            "if enabled show tips at start",
        );
        c.define(
            "cfg.fortunes.clippy",
            ConfigValue::Bool(false),
            "use ?E instead of ?e",
        );
        c.define(
            "cfg.fortunes.tts",
            ConfigValue::Bool(false),
            "speak out the fortune",
        );
        c.define(
            "cfg.fortunes.type",
            ConfigValue::Str("fun,tips".into()),
            "type of fortunes to show",
        );
        c.define(
            "cfg.json.num",
            ConfigValue::Str("none".into()),
            "encode numbers from json outputs using the specified option",
        );
        c.define(
            "cfg.json.str",
            ConfigValue::Str("none".into()),
            "encode strings from json outputs using the specified option",
        );
        c.define(
            "cfg.plugins",
            ConfigValue::Bool(true),
            "load plugins at startup",
        );
        c.define(
            "cfg.prefixdump",
            ConfigValue::Str("dump".into()),
            "filename prefix for automated dumps",
        );
        c.define(
            "cfg.r2wars",
            ConfigValue::Bool(false),
            "enable some tweaks for the r2wars game",
        );
        c.define(
            "cfg.regnums",
            ConfigValue::Str("false".into()),
            "Query register values before flags in RNum calls (EXPERIMENTAL)",
        );
        c.define(
            "cfg.sandbox",
            ConfigValue::Str("false".into()),
            "sandbox mode disables systems and open on upper directories",
        );
        c.define(
            "cfg.sandbox.grain",
            ConfigValue::Str("all".into()),
            "select sandbox permissions (all, none, disk, files, exec, socket, network, environ, hidden, script); !name removes a permission",
        );
        c.define(
            "cfg.table.format",
            ConfigValue::Str(String::new()),
            "Change the default output format for tables",
        );
        c.define(
            "cfg.table.maxcol",
            ConfigValue::Int(0),
            "Define maximum column width in tables",
        );
        c.define(
            "cfg.table.wrap",
            ConfigValue::Bool(false),
            "Wrap text to not exceed maxcol",
        );
        c.define(
            "cfg.taskmode",
            ConfigValue::Str("thread".into()),
            "default execution mode for new core tasks (core, thread, fork)",
        );
        c.define(
            "cfg.user",
            ConfigValue::Str(cfg_user),
            "set current username/pid",
        );
        c.define("cfg.wseek", ConfigValue::Bool(false), "Seek after write");
        // `io.*` (io.va is defined above with the pre-existing keys)
        c.define(
            "io.0xff",
            ConfigValue::Int(255),
            "use this value instead of 0xff to fill unallocated areas",
        );
        c.define(
            "io.autofd",
            ConfigValue::Str("true".into()),
            "change fd when opening a new file",
        );
        c.define(
            "io.basemap",
            ConfigValue::Bool(false),
            "create a map at base address 0 when opening a file",
        );
        c.define(
            "io.cache",
            ConfigValue::Str("false".into()),
            "change both of io.cache.{read,write}",
        );
        c.define(
            "io.cache.auto",
            ConfigValue::Str("false".into()),
            "automatic cache all reads in the IO backend",
        );
        c.define(
            "io.cache.nodup",
            ConfigValue::Str("false".into()),
            "do not cache duplicated cache writes",
        );
        c.define(
            "io.cache.read",
            ConfigValue::Str("true".into()),
            "enable read cache for vaddr (or paddr when io.va=0)",
        );
        c.define(
            "io.cache.write",
            ConfigValue::Str("true".into()),
            "enable write cache for vaddr (or paddr when io.va=0)",
        );
        c.define("io.exec", ConfigValue::Bool(true), "see !!r2 -h~-x");
        c.define(
            "io.ff",
            ConfigValue::Str("true".into()),
            "fill invalid buffers with 0xff instead of returning error",
        );
        c.define(
            "io.mapinc",
            ConfigValue::Int(0x10000000),
            "increment map address when overlap with r_io_map_locate",
        );
        c.define(
            "io.mask",
            ConfigValue::Int(0),
            "mask addresses before resolving as maps",
        );
        c.define(
            "io.overlay",
            ConfigValue::Str("true".into()),
            "honor io overlay",
        );
        c.define(
            "io.pava",
            ConfigValue::Str("false".into()),
            "use EXPERIMENTAL paddr -> vaddr address mode",
        );
        c.define(
            "io.pcache",
            ConfigValue::Str("false".into()),
            "io.cache for p-level",
        );
        c.define(
            "io.pcache.read",
            ConfigValue::Str("false".into()),
            "enable read-cache",
        );
        c.define(
            "io.pcache.write",
            ConfigValue::Str("false".into()),
            "enable write-cache",
        );
        c.define(
            "io.unalloc",
            ConfigValue::Str("false".into()),
            "check each byte if it's allocated",
        );
        c.define(
            "io.unalloc.ch",
            ConfigValue::Str(".".into()),
            "char to display if byte is unallocated",
        );
        c.define(
            "io.voidwrites",
            ConfigValue::Bool(true),
            "handle writes to fully unmapped areas as valid operations (requires io.va to be set)",
        );
        // Round 13: the `dir.*` and `search.*` groups from the reference
        // `libr/core/cconfig.c`, verified against the live 6.2.7 binary
        // (`r2 -q -c 'e <group>.'`). Typing follows the reference macros:
        // SETB -> Bool, SETI/SETICB -> Int, SETS/SETCB/NODECB -> Str.
        //
        // Known live-vs-source deltas (see docs/round13/parity.md):
        // - `search.maxhits` defaults to 0 in the reference, meaning "no
        //   limit"; the old 1024 default here is gone, and
        //   `Core::search_bytes` treats 0 as unlimited.
        // - `search.in` is NODECB "io.maps" live; cconfig.c line 1613
        //   also sets it to "dbg.map" under a debug-only condition.
        // - `dir.prefix` has no install-time value in this rewrite, so
        //   it comes from `$R2_PREFIX` (else ""); the prefix-derived
        //   paths (`dir.magic`, `dir.plugins`, `dir.fortunes`,
        //   `dir.binsdb`) join it with the reference 6.2.7 layout, and
        //   `dir.binsdb` stays "" for an empty prefix, as in cconfig.c.
        // - `dir.magic` honors `$R2_MAGICPATH`, as in cconfig.c.
        let dir_prefix = install_prefix();
        let dir_home = default_home();
        let dir_home = if dir_home.is_empty() {
            "/".to_string()
        } else {
            dir_home
        };
        let dir_magic = std::env::var("R2_MAGICPATH")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{dir_prefix}/share/radare2/6.2.7/magic"));
        let dir_binsdb = if dir_prefix.is_empty() {
            String::new()
        } else {
            format!("{dir_prefix}/share/radare2/6.2.7/format/dll")
        };
        // `dir.*`
        c.define(
            "dir.binsdb",
            ConfigValue::Str(dir_binsdb),
            "path to PE import ordinal SDB files",
        );
        c.define(
            "dir.cache",
            ConfigValue::Str(xdg_cache_dir()),
            "override default cache directory (XDG_CACHE_HOME)",
        );
        c.define(
            "dir.debuglink",
            ConfigValue::Str("/usr/lib/debug/".into()),
            "default path for debuglink files (idl* command)",
        );
        c.define(
            "dir.depth",
            ConfigValue::Int(10),
            "maximum depth when searching recursively for files",
        );
        c.define(
            "dir.flirt",
            ConfigValue::Str(xdg_data_file("sigdb")),
            "path to FLIRT signature database",
        );
        c.define(
            "dir.fortunes",
            ConfigValue::Str(format!("{dir_prefix}/share/radare2/6.2.7/fortunes")),
            "directory to load fortune files from",
        );
        c.define(
            "dir.home",
            ConfigValue::Str(dir_home),
            "path for the home directory",
        );
        c.define(
            "dir.libs",
            ConfigValue::Str(String::new()),
            "specify path to find libraries to load when bin.libs=true",
        );
        c.define(
            "dir.magic",
            ConfigValue::Str(dir_magic),
            "path to r_magic files",
        );
        c.define(
            "dir.plugins",
            ConfigValue::Str(format!("{dir_prefix}/lib/radare2/6.2.7")),
            "path to plugin files to be loaded at startup",
        );
        c.define(
            "dir.prefix",
            ConfigValue::Str(dir_prefix),
            "Default prefix r2 was compiled for",
        );
        c.define(
            "dir.projects",
            ConfigValue::Str(xdg_data_file("projects")),
            "default path for projects",
        );
        c.define(
            "dir.source",
            ConfigValue::Str(String::new()),
            "path to find source files",
        );
        c.define(
            "dir.source.base",
            ConfigValue::Str(String::new()),
            "path to trim out from the one in dwarf",
        );
        c.define(
            "dir.tmp",
            ConfigValue::Str(default_tmpdir()),
            "path of the tmp directory",
        );
        c.define(
            "dir.types",
            ConfigValue::Str("/usr/include".into()),
            "default colon-separated list of paths to find C headers to cparse types",
        );
        c.define(
            "dir.zigns",
            ConfigValue::Str(xdg_data_file("zigns")),
            "default path for zignatures (see zo command)",
        );
        // `search.*`
        c.define(
            "search.align",
            ConfigValue::Int(0),
            "only catch aligned search hits",
        );
        c.define(
            "search.badpages",
            ConfigValue::Bool(true),
            "scan and stop searching when finding bad pages",
        );
        c.define(
            "search.bsize",
            ConfigValue::Int(65_536),
            "read block size for prelude searches (aap), independent of b",
        );
        c.define(
            "search.chunk",
            ConfigValue::Int(0),
            "chunk size for /+ (default size is asm.bits/8",
        );
        c.define(
            "search.contiguous",
            ConfigValue::Str("true".into()),
            "accept contiguous/adjacent search hits",
        );
        c.define(
            "search.distance",
            ConfigValue::Int(0),
            "search string distance",
        );
        c.define(
            "search.esilcombo",
            ConfigValue::Int(8),
            "stop search after N consecutive hits",
        );
        c.define(
            "search.flags",
            ConfigValue::Bool(true),
            "all search results are flagged, otherwise only printed",
        );
        c.define("search.from", ConfigValue::Int(-1), "search start address");
        c.define(
            "search.in",
            ConfigValue::Str("io.maps".into()),
            "specify search boundaries",
        );
        c.define(
            "search.kwidx",
            ConfigValue::Int(0),
            "store last search index count",
        );
        c.define(
            "search.maxhits",
            ConfigValue::Int(0),
            "maximum number of hits (0: no limit)",
        );
        c.define(
            "search.named",
            ConfigValue::Bool(false),
            "name flags with given string instead of search.prefix",
        );
        c.define(
            "search.overlap",
            ConfigValue::Bool(false),
            "look for overlapped search hits",
        );
        c.define(
            "search.prefix",
            ConfigValue::Str("hit".into()),
            "prefix name in search hits label",
        );
        c.define(
            "search.show",
            ConfigValue::Bool(true),
            "show search results",
        );
        c.define("search.to", ConfigValue::Int(-1), "search end address");
        c.define(
            "search.verbose",
            ConfigValue::Bool(false),
            "make the output of search commands verbose",
        );
        c
    }

    fn define(&mut self, key: &str, value: ConfigValue, desc: &'static str) {
        self.values.insert(key.to_string(), value);
        self.descs.insert(key.to_string(), desc);
    }

    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.values.get(key)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(ConfigValue::as_bool)
    }

    pub fn get_int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(ConfigValue::as_int)
    }

    pub fn get_str(&self, key: &str) -> Option<String> {
        self.get(key).map(ConfigValue::as_str)
    }

    /// Set a key, coercing the text to the existing value's type.
    /// Unknown keys are stored as strings.
    pub fn set(&mut self, key: &str, text: &str) -> Result<(), String> {
        // The reference validates charset names on set: `cfg.charset`
        // only accepts a known muta charset (empty clears it), and
        // `bin.charset` additionally accepts `none`.
        match key {
            "cfg.charset" if !text.is_empty() && !r2crypto::is_charset_name(text) => {
                return Err(format!("Cannot load muta charset '{text}'"));
            }
            "bin.charset"
                if !text.is_empty() && text != "none" && !r2crypto::is_charset_name(text) =>
            {
                return Err(format!("Unknown string charset '{text}'"));
            }
            _ => {}
        }
        match self.values.get(key) {
            Some(ConfigValue::Bool(_)) => match text {
                "true" | "1" | "yes" => {
                    self.values.insert(key.into(), ConfigValue::Bool(true));
                    Ok(())
                }
                "false" | "0" | "no" => {
                    self.values.insert(key.into(), ConfigValue::Bool(false));
                    Ok(())
                }
                _ => Err(format!("'{text}' is not a boolean")),
            },
            Some(ConfigValue::Int(_)) => {
                let v: i64 = text
                    .parse()
                    .map_err(|_| format!("'{text}' is not an integer"))?;
                self.values.insert(key.into(), ConfigValue::Int(v));
                Ok(())
            }
            Some(ConfigValue::Str(_)) | None => {
                self.values
                    .insert(key.into(), ConfigValue::Str(text.into()));
                Ok(())
            }
        }
    }

    pub fn set_bool(&mut self, key: &str, value: bool) {
        self.values.insert(key.into(), ConfigValue::Bool(value));
    }

    pub fn set_int(&mut self, key: &str, value: i64) {
        self.values.insert(key.into(), ConfigValue::Int(value));
    }

    pub fn set_str(&mut self, key: &str, value: impl Into<String>) {
        self.values
            .insert(key.into(), ConfigValue::Str(value.into()));
    }

    pub fn keys(&self) -> impl Iterator<Item = (&String, &ConfigValue)> {
        self.values.iter()
    }

    pub fn desc(&self, key: &str) -> Option<&'static str> {
        self.descs.get(key).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_get_set() {
        let mut c = Config::new();
        assert_eq!(c.get_str("asm.arch").as_deref(), Some("x86"));
        assert_eq!(c.get_int("asm.bits"), Some(64));
        // `scr.utf8`'s default follows the locale probe
        // (`locale_is_utf8`): it is true under LANG=C.UTF-8 (as on
        // GitHub runners) and false otherwise, so assert the default
        // tracks the probe instead of hard-coding one locale's value
        // (the hard-coded `Some(false)` failed CI run 47245710105).
        // The set/get round-trip below still covers the typed path.
        assert_eq!(c.get_bool("scr.utf8"), Some(locale_is_utf8()));
        c.set("asm.bits", "32").unwrap();
        assert_eq!(c.get_int("asm.bits"), Some(32));
        c.set("scr.utf8", "true").unwrap();
        assert!(c.get_bool("scr.utf8").unwrap());
        assert!(c.set("asm.bits", "nope").is_err());
        c.set("custom.key", "hello").unwrap();
        assert_eq!(c.get_str("custom.key").as_deref(), Some("hello"));
    }

    #[test]
    fn charset_keys_validate() {
        // Round 17: the reference validates charset names on set.
        let mut c = Config::new();
        c.set("cfg.charset", "ebcdic37").unwrap();
        assert_eq!(c.get_str("cfg.charset").as_deref(), Some("ebcdic37"));
        assert!(c.set("cfg.charset", "nope").is_err());
        assert_eq!(c.get_str("cfg.charset").as_deref(), Some("ebcdic37"));
        assert!(c.set("cfg.charset", "none").is_err());
        c.set("cfg.charset", "").unwrap();
        assert_eq!(c.get_str("cfg.charset").as_deref(), Some(""));
        c.set("bin.charset", "none").unwrap();
        assert_eq!(c.get_str("bin.charset").as_deref(), Some("none"));
        c.set("bin.charset", "punycode").unwrap();
        assert!(c.set("bin.charset", "nope").is_err());
    }

    /// The whole `bin.*` group from the reference `cconfig.c`: all
    /// 45 variables present, with the reference defaults and types
    /// (SETS values stay strings even when they read boolean).
    #[test]
    fn bin_group_matches_reference() {
        let c = Config::new();
        let bools: &[(&str, bool)] = &[
            ("bin.aslr", false),
            ("bin.at", false),
            ("bin.classes", true),
            ("bin.classes.namesonly", false),
            ("bin.dbginfo", true),
            ("bin.demangle", true),
            ("bin.demangle.pfxlib", false),
            ("bin.demangle.trylib", false),
            ("bin.demangle.usecmd", false),
            ("bin.filter", true),
            ("bin.flags", true),
            ("bin.inmem", false),
            ("bin.libs", false),
            ("bin.meta", true),
            ("bin.relocs", true),
            ("bin.relocs.apply", false),
            ("bin.relocs.xrefs", true),
            ("bin.resraw", false),
            ("bin.str.debase64", false),
            ("bin.str.nofp", false),
            ("bin.str.raw", false),
            ("bin.strings", true),
            ("bin.unnamed", true),
            ("bin.useldr", true),
            ("bin.usextr", true),
            ("bin.verbose", false),
        ];
        for (key, want) in bools {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Bool(*want)),
                "bool default for {key}"
            );
        }
        let ints: &[(&str, i64)] = &[
            ("bin.baddr", -1),
            ("bin.laddr", 0),
            ("bin.limit", 0),
            ("bin.maxsymlen", 0),
            ("bin.str.align", 0),
            ("bin.str.max", 0),
            ("bin.str.maxbuf", 10_485_760),
            ("bin.str.min", 0),
        ];
        for (key, want) in ints {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Int(*want)),
                "int default for {key}"
            );
        }
        let strs: &[(&str, &str)] = &[
            ("bin.cache", "false"),
            ("bin.charset", ""),
            ("bin.force", ""),
            ("bin.hashlimit", "10M"),
            ("bin.lang", ""),
            ("bin.prefix", ""),
            ("bin.str.enc", "guess"),
            ("bin.str.filter", ""),
            ("bin.str.purge", ""),
            ("bin.str.real", "false"),
            ("bin.types", "true"),
        ];
        for (key, want) in strs {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Str((*want).to_string())),
                "string default for {key}"
            );
        }
        assert_eq!(bools.len() + ints.len() + strs.len(), 45);
        assert_eq!(c.keys().filter(|(k, _)| k.starts_with("bin.")).count(), 45);
    }

    /// Assert one whole group: every variable present with the reference
    /// default and type, and the group count matching docs/config-vars.txt.
    /// `extra` counts group keys whose values are runtime-computed and
    /// checked separately (e.g. `pdb.symstore`, `cfg.user`).
    fn assert_group(
        c: &Config,
        prefix: &str,
        bools: &[(&str, bool)],
        ints: &[(&str, i64)],
        strs: &[(&str, &str)],
        extra: usize,
    ) {
        for (key, want) in bools {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Bool(*want)),
                "bool default for {key}"
            );
        }
        for (key, want) in ints {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Int(*want)),
                "int default for {key}"
            );
        }
        for (key, want) in strs {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Str((*want).to_string())),
                "string default for {key}"
            );
        }
        let total = bools.len() + ints.len() + strs.len() + extra;
        assert_eq!(
            c.keys().filter(|(k, _)| k.starts_with(prefix)).count(),
            total,
            "group count for {prefix}"
        );
    }

    /// The `arch.*`, `diff.*`, `file.*`, `fs.*`, `hud.*`, `key.*`,
    /// `lines.*`, `pdb.*`, `rap.*`, `stack.*`, `time.*` and `zoom.*`
    /// groups: defaults and types from the reference `cconfig.c`,
    /// checked against the live 6.2.7 binary (`r2 -q -c 'e <group>.'`).
    #[test]
    fn small_groups_match_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "arch.",
            &[],
            &[("arch.bits", 64), ("arch.codealign", 1)],
            &[
                ("arch.autoselect", "false"),
                ("arch.decoder", "null"),
                ("arch.endian", "little"),
                ("arch.platform", ""),
            ],
            0,
        );
        assert_group(
            &c,
            "diff.",
            &[("diff.bare", false)],
            &[("diff.from", 0), ("diff.to", 0)],
            &[("diff.sort", "addr")],
            0,
        );
        assert_group(
            &c,
            "file.",
            &[("file.info", true)],
            &[("file.loadalign", 1024)],
            &[("file.log", ""), ("file.output", ""), ("file.type", "")],
            0,
        );
        assert_group(
            &c,
            "fs.",
            &[],
            &[],
            &[("fs.cwd", "/"), ("fs.view", "normal")],
            0,
        );
        assert_group(&c, "hud.", &[], &[], &[("hud.path", "")], 0);
        assert_group(&c, "key.", &[], &[], &[("key.s", ""), ("key.S", "")], 0);
        assert_group(
            &c,
            "lines.",
            &[],
            &[("lines.from", 0)],
            &[("lines.abs", "false"), ("lines.to", "$s")],
            0,
        );
        // pdb.symstore is runtime-computed (XDG); checked separately below.
        assert_group(
            &c,
            "pdb.",
            &[],
            &[("pdb.autoload", 0), ("pdb.extract", 1)],
            &[
                ("pdb.server", "https://msdl.microsoft.com/download/symbols"),
                ("pdb.useragent", "microsoft-symbol-server/6.11.0001.402"),
            ],
            1,
        );
        assert_eq!(
            c.keys().filter(|(k, _)| k.starts_with("pdb.")).count(),
            5,
            "pdb group count includes computed symstore"
        );
        assert!(
            c.get_str("pdb.symstore")
                .is_some_and(|v| v.ends_with("/radare2/pdb")),
            "pdb.symstore is an XDG path: {:?}",
            c.get_str("pdb.symstore")
        );
        assert_group(
            &c,
            "rap.",
            &[("rap.loop", true), ("rap.reverse", true)],
            &[],
            &[],
            0,
        );
        assert_group(
            &c,
            "stack.",
            &[("stack.annotated", false), ("stack.bytes", true)],
            &[("stack.delta", 0), ("stack.size", 64)],
            &[("stack.reg", "SP")],
            0,
        );
        assert_group(
            &c,
            "time.",
            &[],
            &[("time.zone", 0)],
            &[("time.fmt", "%Y-%m-%d %H:%M:%S %u")],
            0,
        );
        assert_group(
            &c,
            "zoom.",
            &[],
            &[("zoom.from", 0), ("zoom.maxsz", 512), ("zoom.to", 0)],
            &[("zoom.byte", "h"), ("zoom.in", "io.map")],
            0,
        );
    }

    /// The `gadget.*`, `log.*`, `prj.*`, `emu.*`, `types.*`, `zign.*`
    /// and `hex.*` groups: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary.
    #[test]
    fn medium_groups_match_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "gadget.",
            &[
                ("gadget.comments", false),
                ("gadget.cond", false),
                ("gadget.db", true),
                ("gadget.esil", false),
                ("gadget.sdb", false),
                ("gadget.subchains", false),
            ],
            &[("gadget.len", 5)],
            &[],
            0,
        );
        assert_group(
            &c,
            "log.",
            &[],
            &[("log.level", 5), ("log.traplevel", 0)],
            &[
                ("log.color", "false"),
                ("log.cons", "false"),
                ("log.file", ""),
                ("log.filter", ""),
                ("log.hints", "true"),
                ("log.origin", "false"),
                ("log.quiet", "false"),
                ("log.source", "false"),
                ("log.ts", "false"),
            ],
            0,
        );
        assert_group(
            &c,
            "prj.",
            &[
                ("prj.abspath", true),
                ("prj.files", false),
                ("prj.history", false),
                ("prj.new", false),
                ("prj.prompt", false),
                ("prj.sandbox", false),
                ("prj.vc", true),
                ("prj.zip", false),
            ],
            &[],
            &[
                ("prj.name", ""),
                ("prj.vc.message", ""),
                ("prj.vc.type", "git"),
            ],
            0,
        );
        assert_group(
            &c,
            "emu.",
            &[
                ("emu.bb", false),
                ("emu.lazy", false),
                ("emu.pre", false),
                ("emu.ssa", false),
                ("emu.stack", false),
                ("emu.str.flag", true),
                ("emu.str.inv", true),
                ("emu.str.lea", true),
                ("emu.str.off", false),
                ("emu.write", false),
            ],
            &[],
            &[
                ("emu.maxsize", "128M"),
                ("emu.skip", "ds"),
                ("emu.str", "false"),
            ],
            0,
        );
        assert_group(
            &c,
            "types.",
            &[
                ("types.bbstate", true),
                ("types.constraint", false),
                ("types.fields", false),
                ("types.rollback", false),
                ("types.sizes", false),
                ("types.synth", false),
                ("types.verbose", false),
                ("types.xrefs", true),
            ],
            &[("types.maxtrace", 0x40000)],
            &[
                ("types.plugin", ""),
                ("types.sizefns", ""),
                ("types.spec", "gcc"),
            ],
            0,
        );
        assert_group(
            &c,
            "zign.",
            &[
                ("zign.autoload", false),
                ("zign.bytes", true),
                ("zign.dups", false),
                ("zign.graph", true),
                ("zign.hash", true),
                ("zign.mangled", false),
                ("zign.offset", false),
                ("zign.refs", true),
                ("zign.types", true),
            ],
            &[("zign.maxsz", 500), ("zign.mincc", 10), ("zign.minsz", 16)],
            &[
                ("zign.diff.bthresh", "1.0"),
                ("zign.diff.gthresh", "1.0"),
                ("zign.prefix", "sign"),
                ("zign.threshold", "0.0"),
            ],
            0,
        );
        assert_group(
            &c,
            "hex.",
            &[
                ("hex.addr", true),
                ("hex.align", false),
                ("hex.ascii", true),
                ("hex.bytes", true),
                ("hex.comments", true),
                ("hex.compact", false),
                ("hex.hdroff", true),
                ("hex.header", true),
                ("hex.onechar", false),
                ("hex.pairs", true),
                ("hex.section", false),
                ("hex.style", false),
            ],
            &[
                ("hex.cols", 16),
                ("hex.depth", 5),
                ("hex.flagsz", 0),
                ("hex.gaplines", 2),
                ("hex.stride", 0),
            ],
            &[],
            0,
        );
    }

    /// The `esil.*`, `cfg.*` and `io.*` groups: defaults and types from
    /// the reference `cconfig.c`, checked against the live 6.2.7 binary.
    /// `cfg.user`, `cfg.editor` and `io.va` are covered by the
    /// runtime-computed / pre-existing-value checks below.
    #[test]
    fn large_groups_match_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "esil.",
            &[
                ("esil.breakoninvalid", false),
                ("esil.dfg.mapinfo", false),
                ("esil.dfg.maps", false),
                ("esil.prestep", true),
                ("esil.skipself", true),
                ("esil.stats", false),
                ("esil.stepover.force", false),
            ],
            &[
                ("esil.addr.size", 64),
                ("esil.gotolimit", 4096),
                ("esil.maxbacksteps", 256),
                ("esil.maxsteps", 0),
                ("esil.stack.addr", 0x100000),
                ("esil.stack.depth", 256),
                ("esil.stack.size", 0xf0000),
                ("esil.timeout", 0),
            ],
            &[
                ("esil.exectrap", "false"),
                ("esil.fillstack", ""),
                ("esil.iotrap", "true"),
                ("esil.mdev.range", ""),
                ("esil.nonull", "false"),
                ("esil.romem", "false"),
                ("esil.stack.pattern", "0"),
                ("esil.traprevert", "false"),
            ],
            0,
        );
        // cfg.user / cfg.editor are runtime-computed; checked separately.
        assert_group(
            &c,
            "cfg.",
            &[
                ("cfg.fortunes", false),
                ("cfg.fortunes.clippy", false),
                ("cfg.fortunes.tts", false),
                ("cfg.plugins", true),
                ("cfg.r2wars", false),
                ("cfg.table.wrap", false),
                ("cfg.wseek", false),
            ],
            &[("cfg.table.maxcol", 0)],
            &[
                ("cfg.autoflagspace", "false"),
                ("cfg.bigendian", "false"),
                ("cfg.charset", ""),
                ("cfg.codevar", ""),
                ("cfg.corelog", "false"),
                ("cfg.debug", "false"),
                ("cfg.float", "ieee754"),
                ("cfg.fortunes.type", "fun,tips"),
                ("cfg.json.num", "none"),
                ("cfg.json.str", "none"),
                ("cfg.prefixdump", "dump"),
                ("cfg.regnums", "false"),
                ("cfg.sandbox", "false"),
                ("cfg.sandbox.grain", "all"),
                ("cfg.table.format", ""),
                ("cfg.taskmode", "thread"),
            ],
            2,
        );
        assert_eq!(
            c.keys().filter(|(k, _)| k.starts_with("cfg.")).count(),
            26,
            "cfg group count includes computed user/editor; note \
             docs/config-vars.txt counts 25 because it misses cfg.editor, \
             which the reference sets with r_config_set, not a SET* macro"
        );
        assert_eq!(
            c.get_str("cfg.user").as_deref(),
            Some(default_username().as_str())
        );
        assert!(!c.get_str("cfg.editor").unwrap_or_default().is_empty());
        // io.va was already defined (Bool true) before this round.
        assert_group(
            &c,
            "io.",
            &[
                ("io.basemap", false),
                ("io.exec", true),
                ("io.va", true),
                ("io.voidwrites", true),
            ],
            &[("io.0xff", 255), ("io.mapinc", 0x10000000), ("io.mask", 0)],
            &[
                ("io.autofd", "true"),
                ("io.cache", "false"),
                ("io.cache.auto", "false"),
                ("io.cache.nodup", "false"),
                ("io.cache.read", "true"),
                ("io.cache.write", "true"),
                ("io.ff", "true"),
                ("io.overlay", "true"),
                ("io.pava", "false"),
                ("io.pcache", "false"),
                ("io.pcache.read", "false"),
                ("io.pcache.write", "false"),
                ("io.unalloc", "false"),
                ("io.unalloc.ch", "."),
            ],
            0,
        );
    }

    /// The `search.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e search.'`). `search.maxhits` is 0, meaning "no
    /// limit" in the reference.
    #[test]
    fn search_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "search.",
            &[
                ("search.badpages", true),
                ("search.flags", true),
                ("search.named", false),
                ("search.overlap", false),
                ("search.show", true),
                ("search.verbose", false),
            ],
            &[
                ("search.align", 0),
                ("search.bsize", 65_536),
                ("search.chunk", 0),
                ("search.distance", 0),
                ("search.esilcombo", 8),
                ("search.from", -1),
                ("search.kwidx", 0),
                ("search.maxhits", 0),
                ("search.to", -1),
            ],
            &[
                ("search.contiguous", "true"),
                ("search.in", "io.maps"),
                ("search.prefix", "hit"),
            ],
            0,
        );
    }

    /// The `dir.*` group: every value is runtime-computed from the
    /// environment (home, XDG dirs, tmpdir, install prefix), so the
    /// test re-derives the expected values from the ambient
    /// environment with the same rules the reference uses
    /// (`r_xdg_cachedir`/`r_xdg_datadir`/`r_file_tmpdir`/`R_SYS_HOME`)
    /// and checks the group count against docs/config-vars.txt (17).
    #[test]
    fn dir_group_matches_reference() {
        let c = Config::new();
        let home = std::env::var("HOME").ok().filter(|v| !v.is_empty());
        let prefix = std::env::var("R2_PREFIX")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_default();
        let home_or_root = home.clone().unwrap_or_else(|| "/".to_string());
        let cache = std::env::var("XDG_CACHE_HOME")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                home.clone()
                    .map(|h| format!("{h}/.cache"))
                    .unwrap_or_default()
            });
        let data = |name: &str| {
            std::env::var("XDG_DATA_HOME")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|b| format!("{b}/radare2/{name}"))
                .unwrap_or_else(|| {
                    home.clone()
                        .map(|h| format!("{h}/.local/share/radare2/{name}"))
                        .unwrap_or_default()
                })
        };
        let tmp = std::env::var("TMPDIR")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/tmp".to_string());
        let magic = std::env::var("R2_MAGICPATH")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{prefix}/share/radare2/6.2.7/magic"));
        let binsdb = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}/share/radare2/6.2.7/format/dll")
        };
        let strs: &[(&str, String)] = &[
            ("dir.binsdb", binsdb),
            ("dir.cache", cache),
            ("dir.debuglink", "/usr/lib/debug/".to_string()),
            ("dir.flirt", data("sigdb")),
            (
                "dir.fortunes",
                format!("{prefix}/share/radare2/6.2.7/fortunes"),
            ),
            ("dir.home", home_or_root),
            ("dir.libs", String::new()),
            ("dir.magic", magic),
            ("dir.plugins", format!("{prefix}/lib/radare2/6.2.7")),
            ("dir.prefix", prefix),
            ("dir.projects", data("projects")),
            ("dir.source", String::new()),
            ("dir.source.base", String::new()),
            ("dir.tmp", tmp),
            ("dir.types", "/usr/include".to_string()),
            ("dir.zigns", data("zigns")),
        ];
        for (key, want) in strs {
            assert_eq!(
                c.get(key),
                Some(&ConfigValue::Str(want.clone())),
                "string default for {key}"
            );
        }
        assert_eq!(c.get("dir.depth"), Some(&ConfigValue::Int(10)));
        assert_eq!(strs.len() + 1, 17);
        assert_eq!(
            c.keys().filter(|(k, _)| k.starts_with("dir.")).count(),
            17,
            "dir group count"
        );
    }

    /// The `asm.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e asm.'`).
    #[test]
    fn asm_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "asm.",
            &[
                ("asm.addr", true),
                ("asm.addr.focus", false),
                ("asm.anal", false),
                ("asm.anos", true),
                ("asm.bbmiddle", true),
                ("asm.bytes", true),
                ("asm.bytes.align", false),
                ("asm.bytes.asbits", false),
                ("asm.bytes.ascii", false),
                ("asm.bytes.ascmt", false),
                ("asm.bytes.opcolor", false),
                ("asm.bytes.right", false),
                ("asm.bytes.space", false),
                ("asm.capitalize", false),
                ("asm.cmt.calls", true),
                ("asm.cmt.esil", false),
                ("asm.cmt.flgrefs", true),
                ("asm.cmt.fold", false),
                ("asm.cmt.invalid", false),
                ("asm.cmt.pseudo", false),
                ("asm.cmt.refs", false),
                ("asm.cmt.reguse", false),
                ("asm.cmt.right", true),
                ("asm.cmt.strings", true),
                ("asm.cmt.user", false),
                ("asm.cmt.wrap", true),
                ("asm.comments", true),
                ("asm.cycles", false),
                ("asm.cyclespace", false),
                ("asm.decode", false),
                ("asm.demangle", true),
                ("asm.describe", false),
                ("asm.dwarf", false),
                ("asm.dwarf.abspath", false),
                ("asm.dwarf.file", true),
                ("asm.emu", false),
                ("asm.esil", false),
                ("asm.family", false),
                ("asm.fcnsig", true),
                ("asm.flags", true),
                ("asm.flags.inbytes", false),
                ("asm.flags.inline", false),
                ("asm.flags.inoffset", false),
                ("asm.flags.offset", false),
                ("asm.flags.prefix", true),
                ("asm.flags.right", false),
                ("asm.functions", true),
                ("asm.hint.call", true),
                ("asm.hint.call.indirect", true),
                ("asm.hint.cdiv", false),
                ("asm.hint.emu", false),
                ("asm.hint.imm", false),
                ("asm.hint.jmp", false),
                ("asm.hint.lea", false),
                ("asm.hints", true),
                ("asm.imm.str", true),
                ("asm.imm.trim", false),
                ("asm.indent", false),
                ("asm.instr", true),
                ("asm.lbytes", true),
                ("asm.lines", true),
                ("asm.lines.bb", false),
                ("asm.lines.call", false),
                ("asm.lines.fcn", true),
                ("asm.lines.jmp", true),
                ("asm.lines.out", true),
                ("asm.lines.ret", false),
                ("asm.lines.right", false),
                ("asm.lines.split", false),
                ("asm.lines.wide", false),
                ("asm.marks", true),
                ("asm.meta", true),
                ("asm.midcursor", false),
                ("asm.middle", false),
                ("asm.nodup", false),
                ("asm.noisy", true),
                ("asm.optype", false),
                ("asm.payloads", false),
                ("asm.pseudo.linear", false),
                ("asm.refptr", true),
                ("asm.section", false),
                ("asm.section.name", true),
                ("asm.section.perm", false),
                ("asm.size", false),
                ("asm.slow", true),
                ("asm.stackptr", false),
                ("asm.sub.jmp", true),
                ("asm.sub.names", true),
                ("asm.sub.reg", false),
                ("asm.sub.rel", true),
                ("asm.sub.var", true),
                ("asm.sub.varonly", true),
                ("asm.switch", true),
                ("asm.symbol", false),
                ("asm.tabs.once", false),
                ("asm.trace", false),
                ("asm.trace.color", true),
                ("asm.trace.space", false),
                ("asm.trace.stats", true),
                ("asm.trycatch", true),
                ("asm.ucase", false),
                ("asm.var", true),
                ("asm.var.access", false),
                ("asm.xrefs", true),
                ("asm.xrefs.code", true),
            ],
            &[
                ("asm.addr.base", 16),
                ("asm.addr.segment.bits", 4),
                ("asm.cmt.col", 71),
                ("asm.flags.limit", 0),
                ("asm.flags.maxname", 0),
                ("asm.flags.middle", 2),
                ("asm.hint.pos", 1),
                ("asm.imm.base", 0),
                ("asm.indentspace", 2),
                ("asm.lines.limit", 16_384),
                ("asm.lines.maxref", 0),
                ("asm.lines.width", 7),
                ("asm.nbytes", 6),
                ("asm.section.col", 20),
                ("asm.sub.varmin", 256),
                ("asm.symbol.col", 40),
                ("asm.tabs", 0),
                ("asm.tabs.off", 0),
                ("asm.types", 1),
                ("asm.var.summary", 4),
                ("asm.xrefs.fold", 5),
                ("asm.xrefs.max", 20),
            ],
            &[
                ("asm.abi", ""),
                ("asm.addr.relto", ""),
                ("asm.addr.segment", "false"),
                ("asm.assembler", ""),
                ("asm.cmt.off", "nodup"),
                ("asm.cmt.token", ";"),
                ("asm.cpu", "x86"),
                ("asm.flags.real", "false"),
                ("asm.flags.utf8", "false"),
                ("asm.highlight", ""),
                ("asm.invhex", "false"),
                ("asm.pseudo", "false"),
                ("asm.spp", "false"),
                ("asm.strip", ""),
                ("asm.sub.section", "false"),
                ("asm.sub.tail", "false"),
                ("asm.syntax", "intel"),
            ],
            4,
        );
        assert_eq!(
            c.get("asm.arch"),
            Some(&ConfigValue::Str(default_arch())),
            "runtime-computed default for asm.arch"
        );
        assert_eq!(
            c.get("asm.bits"),
            Some(&ConfigValue::Int(default_bits())),
            "runtime-computed default for asm.bits"
        );
        assert_eq!(
            c.get("asm.os"),
            Some(&ConfigValue::Str(default_os())),
            "runtime-computed default for asm.os"
        );
        assert_eq!(
            c.get("asm.parser"),
            Some(&ConfigValue::Str(default_arch())),
            "runtime-computed default for asm.parser"
        );
    }

    /// The `scr.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e scr.'`).
    #[test]
    fn scr_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "scr.",
            &[
                ("scr.color.args", true),
                ("scr.color.bytes", true),
                ("scr.color.mnemonics", true),
                ("scr.color.ops", true),
                ("scr.color.pipe", false),
                ("scr.color.regs", false),
                ("scr.confirmquit", false),
                ("scr.cursor", false),
                ("scr.cursor.limit", true),
                ("scr.dumpcols", false),
                ("scr.fgets", false),
                ("scr.hist.save", true),
                ("scr.panelborder", false),
                ("scr.progressbar", false),
                ("scr.prompt", true),
                ("scr.prompt.code", false),
                ("scr.prompt.file", false),
                ("scr.prompt.flag", false),
                ("scr.prompt.prj", false),
                ("scr.prompt.r2pm", true),
                ("scr.prompt.sect", false),
                ("scr.rainbow.regs", false),
                ("scr.randpal", false),
                ("scr.responsive", false),
                ("scr.square", true),
                ("scr.tts", false),
                ("scr.wheel", true),
                ("scr.wheel.hscroll", false),
                ("scr.wheel.nkey", false),
            ],
            &[
                ("scr.cols", 0),
                ("scr.cols.fix", 0),
                ("scr.feedback", 1),
                ("scr.hist.size", 256),
                ("scr.limit", 0),
                ("scr.linesleep", 0),
                ("scr.maxpage", 102_400),
                ("scr.maxtab", 4_096),
                ("scr.notch", 0),
                ("scr.pagesize", 1),
                ("scr.rows.fix", 0),
                ("scr.scrollbar", 0),
                ("scr.timeout", 0),
                ("scr.vtmode", 0),
                ("scr.wheel.speed", 4),
            ],
            &[
                ("scr.analbar", "false"),
                ("scr.bgfill", "false"),
                ("scr.breaklines", "false"),
                ("scr.breakword", ""),
                ("scr.clippy", "clippy"),
                ("scr.color.grep", "false"),
                ("scr.color.ophex", "false"),
                ("scr.css", "false"),
                ("scr.css.prefix", ""),
                ("scr.demo", "false"),
                ("scr.drag", "true"),
                ("scr.echo", "false"),
                ("scr.flush", "false"),
                ("scr.font.addr", ""),
                ("scr.font.asm", ""),
                ("scr.font.cmt", ""),
                ("scr.font.flag", ""),
                ("scr.font.prompt", ""),
                ("scr.fps", "false"),
                ("scr.gadgets", "true"),
                ("scr.highlight", ""),
                ("scr.highlight.grep", "false"),
                ("scr.hist.block", "true"),
                ("scr.hist.filter", "true"),
                ("scr.html", "false"),
                ("scr.interactive", "false"),
                ("scr.last", "true"),
                ("scr.layout", ""),
                ("scr.loopnl", "false"),
                ("scr.nkey", "flag"),
                ("scr.null", "false"),
                ("scr.pager", ""),
                ("scr.prompt.format", ""),
                ("scr.prompt.mode", "false"),
                ("scr.prompt.popup", "false"),
                ("scr.prompt.tabhelp", "true"),
                ("scr.prompt.vi", "false"),
                ("scr.rainbow", "false"),
                ("scr.rows", "0"),
                ("scr.str.conv", "asciiesc"),
                ("scr.str.escape", "false"),
                ("scr.tee", ""),
                ("scr.theme", "default"),
                ("scr.utf8.curvy", "false"),
                ("scr.vprompt.format", ""),
                ("scr.wideoff", "false"),
            ],
            2,
        );
        assert_eq!(
            c.get("scr.color"),
            Some(&ConfigValue::Int(default_color_limit())),
            "runtime-computed default for scr.color"
        );
        assert_eq!(
            c.get("scr.utf8"),
            Some(&ConfigValue::Str(default_utf8())),
            "runtime-computed default for scr.utf8"
        );
    }

    /// The `anal.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e anal.'`).
    #[test]
    fn anal_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "anal.",
            &[
                ("anal.autoname", false),
                ("anal.calls", false),
                ("anal.esil", false),
                ("anal.fixed.gp", true),
                ("anal.hasnext", false),
                ("anal.imports", true),
                ("anal.mask", false),
                ("anal.onchange", false),
                ("anal.plt", true),
                ("anal.strings", false),
                ("anal.vars.clobber", true),
                ("anal.vinfun", false),
                ("anal.vinfunrange", false),
            ],
            &[
                ("anal.cs", 0),
                ("anal.depth", 128),
                ("anal.fcnalign", 0),
                ("anal.from", -1),
                ("anal.gp", 0),
                ("anal.graph_depth", 256),
                ("anal.jmp.tailcall.delta", 0),
                ("anal.jmptbl.maxcases", 512),
                ("anal.nonull", 0),
                ("anal.prefix.radius", 4_096),
                ("anal.ptrdepth", 3),
                ("anal.sleep", 0),
                ("anal.symsort", 0),
                ("anal.timeout", 0),
                ("anal.to", -1),
            ],
            &[
                ("anal.arch", "x86"),
                ("anal.bb.maxsize", "64K"),
                ("anal.brokenrefs", "false"),
                ("anal.cc", ""),
                ("anal.chain", "true"),
                ("anal.cxxabi", "itanium"),
                ("anal.datarefs", "false"),
                ("anal.delay", "true"),
                ("anal.emu", "true"),
                ("anal.emumem", "false"),
                ("anal.fixed.arch", "false"),
                ("anal.fixed.bits", "false"),
                ("anal.fixed.thumb", "true"),
                ("anal.flagbounds", "false"),
                ("anal.flagends", "true"),
                ("anal.gpseed", ""),
                ("anal.hpskip", "false"),
                ("anal.icods", "true"),
                ("anal.ignbithints", "false"),
                ("anal.in", "bin.ormaps.x"),
                ("anal.jmp.above", "true"),
                ("anal.jmp.cref", "false"),
                ("anal.jmp.indir", "false"),
                ("anal.jmp.mid", "true"),
                ("anal.jmp.pair", "false"),
                ("anal.jmp.ref", "true"),
                ("anal.jmp.retpoline", "true"),
                ("anal.jmp.tailcall", "true"),
                ("anal.jmptbl", "true"),
                ("anal.jmptbl.split", "false"),
                ("anal.limits", "false"),
                ("anal.loads", "false"),
                ("anal.nopskip", "true"),
                ("anal.noret", "true"),
                ("anal.noret.refs", "false"),
                ("anal.norevisit", "false"),
                ("anal.plugins.fcn", ""),
                ("anal.plugins.post", ""),
                ("anal.plugins.pre", ""),
                ("anal.plugins.vars", ""),
                ("anal.prefix.default", "fcn"),
                ("anal.prefix.dynamic", "false"),
                ("anal.prefix.marker", "pfx.fcn."),
                ("anal.prelude", ""),
                ("anal.pushret", "false"),
                ("anal.recont", "false"),
                ("anal.refstr", "false"),
                ("anal.roregs", "gp,zero"),
                ("anal.slow", "true"),
                ("anal.stateful", "true"),
                ("anal.syscc", ""),
                ("anal.trycatch", "true"),
                ("anal.vars", "true"),
                ("anal.vars.maxbbsize", "64K"),
                ("anal.vars.maxframe", "8K"),
                ("anal.vars.newstack", "false"),
                ("anal.vars.stackname", "false"),
                ("anal.verbose", "false"),
            ],
            0,
        );
    }

    /// The `dbg.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e dbg.'`).
    #[test]
    fn dbg_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "dbg.",
            &[
                ("dbg.bpforuntil", true),
                ("dbg.bpsysign", false),
                ("dbg.exitkills", true),
                ("dbg.funcarg", false),
                ("dbg.glibc.demangle", false),
                ("dbg.glibc.tcache", true),
                ("dbg.hwbp", false),
                ("dbg.rebase", true),
                ("dbg.skipover", false),
                ("dbg.slow", false),
                ("dbg.trace.inrange", false),
                ("dbg.trace.libs", true),
            ],
            &[
                ("dbg.bpsize", 1),
                ("dbg.btdepth", 128),
                ("dbg.follow", 32),
                ("dbg.gdb.page_size", 4_096),
                ("dbg.gdb.retries", 10),
                ("dbg.glibc.fc_offset", 640),
                ("dbg.glibc.ma_offset", 0),
                ("dbg.glibc.main_arena", 0),
                ("dbg.trace.tag", 0),
            ],
            &[
                ("dbg.aftersyscall", "true"),
                ("dbg.args", ""),
                ("dbg.backend", "native"),
                ("dbg.bep", "loader"),
                ("dbg.bpinmaps", "true"),
                ("dbg.btalgo", "fuzzy"),
                ("dbg.clone", "false"),
                ("dbg.consbreak", "false"),
                ("dbg.exe.path", ""),
                ("dbg.execs", "false"),
                ("dbg.fasttime", "false"),
                ("dbg.follow.child", "false"),
                ("dbg.forks", "false"),
                ("dbg.glibc.path", ""),
                ("dbg.glibc.version", ""),
                ("dbg.libs", ""),
                ("dbg.linkurl", "https://debuginfod.debian.net"),
                ("dbg.malloc", "glibc"),
                ("dbg.maxsnapsize", "32M"),
                ("dbg.profile", ""),
                ("dbg.status", "false"),
                ("dbg.swstep", "false"),
                ("dbg.threads", "false"),
                ("dbg.trace", "false"),
                ("dbg.trace.continue", "true"),
                ("dbg.unlibs", ""),
                ("dbg.verbose", "false"),
                ("dbg.wrap", "false"),
            ],
            0,
        );
    }

    /// The `cmd.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e cmd.'`).
    #[test]
    fn cmd_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "cmd.",
            &[],
            &[("cmd.depth", 10), ("cmd.hitinfo", 1)],
            &[
                ("cmd.bbgraph", ""),
                ("cmd.bp", ""),
                ("cmd.cprompt", ""),
                ("cmd.esil.intr", ""),
                ("cmd.esil.ioer", ""),
                ("cmd.esil.mdev", ""),
                ("cmd.esil.pin", ""),
                ("cmd.esil.step", ""),
                ("cmd.esil.stepout", ""),
                ("cmd.esil.todo", ""),
                ("cmd.esil.trap", ""),
                ("cmd.exit", ""),
                ("cmd.fcn.delete", ""),
                ("cmd.fcn.new", ""),
                ("cmd.fcn.rename", ""),
                ("cmd.gprompt", ""),
                ("cmd.hexcursor", ""),
                ("cmd.hit", ""),
                ("cmd.load", ""),
                ("cmd.log", ""),
                ("cmd.onsyscall", ""),
                ("cmd.open", ""),
                ("cmd.pdc", ""),
                ("cmd.prompt", ""),
                ("cmd.repeat", "false"),
                ("cmd.stack", ""),
                ("cmd.step", ""),
                ("cmd.syscall.enter", ""),
                ("cmd.syscall.leave", ""),
                ("cmd.times", ""),
                ("cmd.undo", "true"),
                ("cmd.usr1", ""),
                ("cmd.usr2", ""),
                ("cmd.visual", ""),
                ("cmd.vprompt", ""),
                ("cmd.vprompt2", ""),
            ],
            0,
        );
    }

    /// The `graph.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e graph.'`).
    #[test]
    fn graph_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "graph.",
            &[
                ("graph.addr", false),
                ("graph.aeab", false),
                ("graph.body", true),
                ("graph.bubble", false),
                ("graph.bytes", false),
                ("graph.cmtright", false),
                ("graph.comments", true),
                ("graph.dummy", true),
                ("graph.few", false),
                ("graph.hints", true),
                ("graph.invscroll", false),
                ("graph.json.usenames", true),
                ("graph.mini", false),
                ("graph.nodejmps", true),
                ("graph.ntitles", true),
                ("graph.refs", false),
                ("graph.trace", false),
            ],
            &[
                ("graph.bb.maxsize", 1_024),
                ("graph.bb.maxwidth", 0),
                ("graph.edges", 2),
                ("graph.from", -1),
                ("graph.layout", 0),
                ("graph.linemode", 1),
                ("graph.scroll", 5),
                ("graph.to", -1),
                ("graph.zoom", 0),
            ],
            &[
                ("graph.dotted", "false"),
                ("graph.font", "Courier"),
                ("graph.gv.current", "false"),
                ("graph.gv.edge", ""),
                ("graph.gv.format", "gif"),
                ("graph.gv.graph", ""),
                ("graph.gv.node", ""),
                ("graph.gv.spline", ""),
                ("graph.title", ""),
            ],
            0,
        );
    }

    /// The `http.*` group: defaults and types from the reference
    /// `cconfig.c`, checked against the live 6.2.7 binary
    /// (`r2 -q -c 'e http.'`).
    #[test]
    fn http_group_matches_reference() {
        let c = Config::new();
        assert_group(
            &c,
            "http.",
            &[
                ("http.auth", false),
                ("http.channel", false),
                ("http.colon", false),
                ("http.cors", false),
                ("http.dirlist", false),
                ("http.log", true),
                ("http.sandbox", true),
                ("http.upget", false),
                ("http.upload", false),
                ("http.verbose", false),
            ],
            &[
                ("http.dietime", 0),
                ("http.maxsize", 0),
                ("http.timeout", 3),
            ],
            &[
                ("http.allow", ""),
                ("http.auth.bearer", ""),
                ("http.auth.file", ""),
                ("http.auth.lp", ""),
                ("http.basepath", "/"),
                ("http.bind", "localhost"),
                ("http.index", "index.html"),
                ("http.logfile", ""),
                ("http.maxport", "9999"),
                ("http.port", "0"),
                ("http.referer", ""),
                ("http.sandbox.grain", "none"),
                ("http.sync", ""),
                ("http.ui", "m"),
                ("http.uri", ""),
            ],
            4,
        );
        assert_eq!(
            c.get("http.browser"),
            Some(&ConfigValue::Str(default_http_browser())),
            "runtime-computed default for http.browser"
        );
        assert_eq!(
            c.get("http.homeroot"),
            Some(&ConfigValue::Str(xdg_data_file("www"))),
            "runtime-computed default for http.homeroot"
        );
        assert_eq!(
            c.get("http.root"),
            Some(&ConfigValue::Str(default_www_root())),
            "runtime-computed default for http.root"
        );
        assert_eq!(
            c.get("http.uproot"),
            Some(&ConfigValue::Str(default_tmpdir())),
            "runtime-computed default for http.uproot"
        );
    }
}

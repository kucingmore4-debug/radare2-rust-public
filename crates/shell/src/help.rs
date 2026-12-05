/// Help text for one command, or `None` when unknown.
pub fn help_for(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "i" => "Usage: i[j]\nPrint info about the open file.\n j  JSON output",
        "iS" => "Usage: iS[j]\nList file sections.",
        "is" => "Usage: is[j]\nList symbols.",
        "iz" => "Usage: iz[j]\nList strings (min length 4).",
        "ie" => "Usage: ie[j]\nList imported symbols.",
        "iE" => "Usage: iE[j]\nList exported symbols.",
        "s" => {
            "Usage: s [addr|+n|-n]\nSeek to an address, or print the current offset.\n s 0x100   seek to 0x100\n s+16      seek forward 16\n s-8       seek back 8"
        }
        "pd" => "Usage: pd[j] [n]\nDisassemble n instructions at the current offset (default 16).",
        "pD" => "Usage: pD [n]\nDisassemble instructions in the next n bytes (default 32).",
        "pdg" => {
            "Usage: pdg[j] [addr]\nDecompile the function at the current offset (or addr) to C-like pseudocode (x86-64 and AArch64 only)."
        }
        "px" => "Usage: px [n]\nHexdump n bytes at the current offset (default block size).",
        "p8" => "Usage: p8 [n]\nPrint n bytes as hex at the current offset.",
        "ps" => "Usage: ps [n]\nPrint the string at the current offset.",
        "aaa" => "Usage: aaa\nAnalyze the whole file: entry point plus function prologues.",
        "afl" => "Usage: afl[j]\nList functions found by analysis.",
        "af" => "Usage: af [addr] [name]\nAdd a function at addr (default current offset).",
        "afn" => "Usage: afn <name>\nRename the function at the current offset.",
        "e" => "Usage: e [key[=value]]\nList config, show one key, or set key=value.",
        "f" => {
            "Usage: f [name [addr [size]]]\nList flags, or set a flag. f- <name> removes one, f-* removes all."
        }
        "b" => "Usage: b [n]\nShow or set the block size.",
        "/" => "Usage: / <string>\nSearch for a string in the file.",
        "/x" => "Usage: /x <hex>\nSearch for hex bytes in the file.",
        "#" => "Usage: # [text]\nComment: does nothing. (Hashing moved to ph.)",
        "$" => "Usage: $[name[=cmd]]\nList aliases, define one ($foo=s 4), or run it ($foo).",
        "*" => "Usage: *<addr>\nRead 8 bytes at addr as a little-endian value.",
        "+" => "Usage: +n\nSeek n bytes forward, same as s+n.\n++  seek one block forward.",
        "-" => "Usage: -n\nSeek n bytes back, same as s-n.\n--  seek one block back.",
        "." => "Usage: . <file>\nInterpret a script file, running each line.",
        ":" => "Usage: :<cmd>\nRun a command (no output at the top level).",
        "=" => "Usage: =\nList remote connections (none in this session).",
        ">" => "Usage: <cmd> > <file>\nRedirect a command's output to a file (>> appends).",
        "ph" => {
            "Usage: ph [algo] [len]\nHash len bytes at the current offset (default md5, block size).\nBare ph lists the algorithms."
        }
        "w" => "Usage: w <string>\nWrite a string at the current offset.",
        "wx" => "Usage: wx <hex>\nWrite hex bytes at the current offset.",
        "o" => "Usage: o [file]\nShow the open file, or open another file.",
        "q" => "Usage: q\nQuit.",
        "?" => "Usage: ?[cmd]\nShow help. ?pd shows help for pd.",
        "!" => "Usage: !<cmd>\nRun a shell command.",
        _ => return None,
    })
}

pub fn general_help() -> String {
    let rows = [
        ("i", "file info"),
        ("iS", "sections"),
        ("is", "symbols"),
        ("iz", "strings"),
        ("ie/iE", "imports/exports"),
        ("s", "seek"),
        ("pd/pD", "disassemble"),
        ("pdg", "decompile function"),
        ("px/p8/ps", "print hex/string"),
        ("aaa/afl/af", "analysis/functions"),
        ("e", "config"),
        ("f", "flags"),
        ("b", "block size"),
        ("/, /x", "search"),
        ("#", "comment"),
        ("$", "aliases"),
        ("*", "pointer read"),
        ("+/-", "seek by delta/block"),
        (".", "interpret script file"),
        (":", "no-op"),
        ("=", "remote connections"),
        (">", "redirect output to file"),
        ("ph", "hash"),
        ("w/wx", "write"),
        ("o", "open file"),
        ("!", "shell command"),
        ("q", "quit"),
    ];
    let mut out = String::from("Commands (append j for JSON where supported, ?cmd for help):\n");
    for (cmd, desc) in rows {
        out.push_str(&format!("  {cmd:<10} {desc}\n"));
    }
    out.trim_end().to_string()
}

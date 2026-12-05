/// One parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// Command name, e.g. `pd`, `i`, `afl`.
    pub name: String,
    /// Everything after the command name, trimmed.
    pub args: String,
    /// True when the name carried a trailing `j` (JSON output).
    pub json: bool,
}

/// Split a line into `;`-separated commands, keeping quoted runs whole.
/// An unquoted `#` starts a comment (as in the reference) and drops the
/// rest of the line, including any `;` after it.
pub fn split_commands(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => {
                quote = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                cur.push(c);
            }
            (None, '#') => break,
            (None, ';') => {
                out.push(std::mem::take(&mut cur));
            }
            (None, c) => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Parse one command line into name, args, and JSON flag.
/// Returns `None` for blank lines and comments: in the reference `#`
/// is a comment (`#` alone, `# text`, or a `#` after a command), so a
/// line starting with `#` is skipped and an unquoted `#` later in the
/// line truncates it. `#!` (interpreter) lines are skipped too.
pub fn parse_line(line: &str) -> Option<Parsed> {
    let line = strip_comment(line).trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Command name is the leading run of non-space characters, except that
    // a `?` help request keeps its topic attached.
    let split = line.find(char::is_whitespace).unwrap_or(line.len());
    let (mut name, args) = (line[..split].to_string(), line[split..].trim().to_string());
    let mut json = false;
    if name.len() > 1 && name.ends_with('j') {
        json = true;
        name.pop();
    }
    Some(Parsed { name, args, json })
}

/// Cut a line at the first `#` outside quotes (the reference treats
/// it as a comment start); quoted `#` characters survive.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '#') => return line[..i].trim_end(),
            (None, _) => {}
        }
    }
    line
}

/// Split args on whitespace, keeping quoted runs whole.
pub fn split_args(args: &str) -> Vec<String> {
    r2util::string::split_words(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basics() {
        assert_eq!(
            parse_line("pd 10").unwrap(),
            Parsed {
                name: "pd".into(),
                args: "10".into(),
                json: false,
            }
        );
        assert_eq!(
            parse_line("ij").unwrap(),
            Parsed {
                name: "i".into(),
                args: "".into(),
                json: true,
            }
        );
        assert_eq!(parse_line("  s 0x100  ").unwrap().args, "0x100");
        assert!(parse_line("").is_none());
        assert!(parse_line("## comment").is_none());
        // `#` is a comment in the reference, not a hash command.
        assert!(parse_line("# comment").is_none());
        assert!(parse_line("#md5").is_none());
        assert!(parse_line("#").is_none());
        // An unquoted `#` truncates the line; a quoted one survives.
        assert_eq!(parse_line("s 0 # comment").unwrap().args, "0");
        assert_eq!(parse_line("w \"a#b\"").unwrap().args, "\"a#b\"");
    }

    #[test]
    fn split_on_semicolons() {
        assert_eq!(split_commands("s 0; pd 2; q"), ["s 0", " pd 2", " q"]);
        assert_eq!(split_commands("w \"a;b\"; q"), ["w \"a;b\"", " q"]);
        assert_eq!(split_commands("s 0 # comment; q"), ["s 0 "]);
        assert_eq!(split_commands("# comment; q"), [] as [&str; 0]);
    }
}

//! Rust symbol demangling (the `demangle_rust` bin plugin): legacy
//! `_ZN...E` and v0 `_R...` mangled names, via the `rustc-demangle`
//! crate — the same demangler rustc itself uses.

/// Swift demangling lives in [`crate::swift`]: a port of the
/// reference's internal Swift demangler.
pub use crate::swift::demangle_swift;

/// Demangle a Rust-mangled symbol, or return None when it is not one.
/// The result omits the trailing hash: `_RNvNtCs5idftIiyDHi_10rustmangle3foo3bar`
/// demangles to `rustmangle::foo::bar`, matching the reference's `is` output.
pub fn demangle_rust(name: &str) -> Option<String> {
    if !name.starts_with("_ZN") && !name.starts_with("_R") && !name.starts_with("__ZN") {
        return None;
    }
    let demangled = rustc_demangle::try_demangle(name).ok()?;
    let text = format!("{demangled:#}");
    if text == name {
        return None;
    }
    Some(text)
}

/// Demangle a Microsoft Visual C++ symbol (the `demangle_msvc` bin
/// plugin), or return None when it is not one. Falls back to the
/// Itanium demangler for RTTI type names stored without the `_Z`
/// prefix, as the reference's `demangle_msvc` does.
pub fn demangle_msvc(name: &str) -> Option<String> {
    if let Some(demangled) = crate::msvc::demangle_msvc(name) {
        return Some(demangled);
    }
    demangle_itanium_rtti_name(name)
}

/// An Itanium RTTI type name without the `_Z` prefix, e.g.
/// `N3foo3barE` -> `foo::bar`. Names starting with `.`, `?`, `@`
/// or `$` are not RTTI names, and the name must contain a digit
/// before its first `E`.
fn demangle_itanium_rtti_name(name: &str) -> Option<String> {
    let first = name.as_bytes().first()?;
    if matches!(first, b'.' | b'?' | b'@' | b'$') {
        return None;
    }
    let candidate = if let Some(stripped) = name.strip_prefix("_Z") {
        let _ = stripped;
        name.to_string()
    } else {
        let e = name.find('E')?;
        if !name[..e].bytes().any(|b| b.is_ascii_digit()) {
            return None;
        }
        format!("_Z{name}")
    };
    let demangled = cpp_demangle::Symbol::new(&candidate)
        .ok()?
        .demangle()
        .ok()?;
    let text = normalize_template_spacing(&demangled.to_string());
    if text == candidate {
        return None;
    }
    Some(text)
}

/// The reference's `normalize_template_spacing`: no space after `<`
/// or `,` inside templates, and none before `>`.
fn normalize_template_spacing(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '<' => {
                depth += 1;
                out.push(c);
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
            }
            ',' if depth > 0 => {
                out.push(c);
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
            }
            '>' if depth > 0 => {
                while out.ends_with(' ') {
                    out.pop();
                }
                depth -= 1;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Demangle a Java method name with its JVM descriptor (the
/// `demangle_java` bin plugin): `nLoadSO(ZILjava/lang/String;)Z`
/// becomes `boolean nLoadSO (boolean, int, java.lang.String)`.
/// Returns None when the input has no descriptor or it is malformed.
pub fn demangle_java(name: &str) -> Option<String> {
    let open = name.find('(')?;
    let member = &name[..open];
    let descriptor = &name[open..];
    let mut types = JavaTypes::new(descriptor)?;
    let args = types.parse_method_args()?;
    let (ret, _) = types.parse_type(true)?;
    if !types.done() {
        return None;
    }
    let member = member.replace('/', ".");
    if member.is_empty() {
        Some(format!("{ret} ({})", args.join(", ")))
    } else {
        Some(format!("{ret} {member} ({})", args.join(", ")))
    }
}

/// A JVM descriptor parser: primitive types, `Lclass;` object types
/// and `[` arrays, with the reference's validation (at most 255 array
/// dimensions and 255 argument slots, no `void` arguments or arrays).
struct JavaTypes<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JavaTypes<'a> {
    fn new(descriptor: &'a str) -> Option<Self> {
        Some(Self {
            bytes: descriptor.as_bytes(),
            pos: 0,
        })
    }

    fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn parse_method_args(&mut self) -> Option<Vec<String>> {
        if self.bump()? != b'(' {
            return None;
        }
        let mut args = Vec::new();
        let mut slots = 0usize;
        while self.peek() != Some(b')') {
            let (text, arg_slots) = self.parse_type(false)?;
            slots += arg_slots;
            if slots > 255 {
                return None;
            }
            args.push(text);
        }
        self.pos += 1;
        Some(args)
    }

    /// One type; returns its display form and argument slots.
    /// `allow_void` is true only for a method return type.
    fn parse_type(&mut self, allow_void: bool) -> Option<(String, usize)> {
        let mut dimensions = 0usize;
        while self.peek() == Some(b'[') {
            dimensions += 1;
            if dimensions > 255 {
                return None;
            }
            self.pos += 1;
        }
        let (text, slots) = match self.bump()? {
            b'L' => {
                let start = self.pos;
                let end = self.bytes[start..].iter().position(|&b| b == b';')? + start;
                let class = &self.bytes[start..end];
                if !java_class_name_valid(class) {
                    return None;
                }
                self.pos = end + 1;
                (String::from_utf8_lossy(class).replace('/', "."), 1)
            }
            b'V' | b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => {
                let tag = self.bytes[self.pos - 1];
                let (name, slots) = match tag {
                    b'V' => ("void", 0),
                    b'Z' => ("boolean", 1),
                    b'B' => ("byte", 1),
                    b'C' => ("char", 1),
                    b'S' => ("short", 1),
                    b'I' => ("int", 1),
                    b'J' => ("long", 2),
                    b'F' => ("float", 1),
                    b'D' => ("double", 2),
                    _ => unreachable!(),
                };
                if tag == b'V' && (!allow_void || dimensions > 0) {
                    return None;
                }
                (name.to_string(), slots)
            }
            _ => return None,
        };
        let slots = if dimensions > 0 { 1 } else { slots };
        let mut text = text;
        for _ in 0..dimensions {
            text.push_str("[]");
        }
        Some((text, slots))
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
}

fn java_class_name_valid(name: &[u8]) -> bool {
    if name.is_empty() || name[0] == b'/' || name[name.len() - 1] == b'/' {
        return false;
    }
    for (i, &ch) in name.iter().enumerate() {
        if ch <= 0x20 || matches!(ch, b'.' | b'[' | b';' | b'(' | b')' | b'\\') {
            return false;
        }
        if ch == b'/' && (i + 1 == name.len() || name[i + 1] == b'/') {
            return false;
        }
    }
    true
}

/// Demangle an Objective-C symbol (the `demangle_objc` bin plugin):
/// `_OBJC_CLASS_$_Foo` becomes `class Foo`, `-[Foo bar:baz:]`
/// becomes `public int Foo::bar(int, int)`, and the GNU-style
/// `_i_Foo__bar_baz` becomes `public int Foo::bar(int)`.
/// Returns None when the symbol is not an Objective-C form.
pub fn demangle_objc(sym: &str) -> Option<String> {
    let bytes = sym.as_bytes();
    let mut clas: Option<String> = None;
    let mut name: Option<String> = None;
    let mut ty: Option<&str> = None;
    let mut nargs = 0usize;
    if let Some(sym2) = sym.strip_prefix("_OBJC_") {
        if let Some(class) = sym2.strip_prefix("Class_") {
            return Some(format!("class {class}"));
        }
        if let Some(class) = sym2.strip_prefix("CLASS_$_") {
            return Some(format!("class {class}"));
        }
        if sym2.starts_with("IVAR_$_") {
            ty = Some("field");
            let rest = &sym[13..];
            match rest.find('.') {
                Some(dot) => {
                    clas = Some(rest[..dot].to_string());
                    name = Some(rest[dot + 1..].to_string());
                }
                None => {
                    clas = Some(rest.to_string());
                }
            }
        }
    }
    // Apple style: `+[Class method:...]` / `-[Class method:...]`.
    if bytes.len() >= 2 && bytes[1] == b'[' {
        if bytes[0] == b'+' {
            ty = Some("static");
        } else if bytes[0] == b'-' {
            ty = Some("public");
        }
        if ty.is_some() {
            let rest = &sym[2..];
            if let Some(space) = rest.find(' ') {
                clas = Some(rest[..space].to_string());
                let method = &rest[space + 1..];
                let mut display = String::new();
                for c in method.chars() {
                    if c == ']' || c == ':' {
                        break;
                    }
                    display.push(c);
                }
                // Every `:` in the method counts as one argument.
                nargs = method.chars().filter(|&c| c == ':').count();
                name = Some(display);
            }
        }
    }
    // GNU style: `_i_Class__method_arg` / `_c_Class__method`.
    if bytes.len() >= 3 && bytes[0] == b'_' && bytes[2] == b'_' {
        let rest = &sym[3..];
        let split = rest.find("__")?;
        clas = Some(rest[..split].to_string());
        let method = &rest[split + 2..];
        let mut display = String::new();
        for c in method.chars() {
            if c == '_' {
                break;
            }
            display.push(c);
        }
        // Each `_` in the method part is one more argument.
        nargs = method[display.len()..]
            .chars()
            .filter(|&c| c == '_')
            .count();
        name = Some(display);
        if bytes[1] == b'i' {
            ty = Some("public");
        } else if bytes[1] == b'c' {
            ty = Some("static");
        }
    }
    let ty = ty?;
    let clas = clas?;
    if ty == "field" {
        return Some(format!(
            "field int {}::{}",
            clas,
            name.as_deref().unwrap_or("(null)")
        ));
    }
    let name = name?;
    if name.is_empty() {
        return None;
    }
    let args = std::iter::repeat_n("int", nargs)
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{ty} int {clas}::{name}({args})"))
}

/// Demangle a Free Pascal symbol (the `demangle_pascal` bin plugin),
/// a faithful port of the reference's `r_bin_demangle_freepascal`:
/// the whole symbol is lowercased, then `<unit>_$$_<func>$<args>$$<ret>`
/// becomes `unit <unit> <func>(<args>)<ret>`, with `$_$` / `_$_`
/// dotted nesting and `::` after an object name. Returns None only
/// for the empty string; any other input yields some spelling (a bare
/// name becomes `<name>()`), matching the reference.
pub fn demangle_pascal(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let m: Vec<u8> = name.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let end = m.len();
    let mut ds = String::new();
    let mut next = 0usize;
    let mut unit = false;

    // <unit>$_$<object>_$_<unit1>_$$_<func_name>$<type0$type1>$$<ret_type>
    if next < end
        && let Some(tmp) = find_sub(&m, next, b"$_$")
        && tmp > next
        && is_pascal_name(m[tmp - 1])
    {
        pascal_unit(&mut ds, &m, next, tmp - next);
        unit = true;
        next = tmp + 3;
        while let Some(tmp) = find_sub(&m, next, b"_$_")
            && tmp > next
            && is_pascal_name(m[tmp - 1])
        {
            ds.push_str(std::str::from_utf8(&m[next..tmp]).unwrap_or(""));
            ds.push('.');
            next = tmp + 3;
        }
        if let Some(tmp) = find_sub(&m, next, b"_$$_")
            && tmp == next
        {
            // Often <unit1> is empty, thus we can skip it.
            next += 4;
        }
    }
    // <unit1>_$$_<func_name>$<type0$type1>$$<ret_type>
    if next < end
        && let Some(tmp) = find_sub(&m, next, b"_$$_")
        && tmp > next
        && is_pascal_name(m[tmp - 1])
    {
        if !unit {
            pascal_unit(&mut ds, &m, next, tmp - next);
        } else {
            pascal_function(&mut ds, &m, next, tmp - next);
            ds.push_str("::");
        }
        next = tmp + 4;
    }
    if next < end
        && let Some(tmp) = find_dollar(&m, next)
        && tmp > next
        && is_pascal_name(m[tmp - 1])
    {
        pascal_function(&mut ds, &m, next, end - next);
    } else {
        // <func_name>
        ds.push_str(std::str::from_utf8(&m[next..end]).unwrap_or(""));
        ds.push_str("()");
    }
    if ds.is_empty() { None } else { Some(ds) }
}

/// `<func_name>$<type0$type1>$$<ret_type>` — the `strchr` calls in the
/// reference are not bounded by the segment end, so the search runs
/// over the whole symbol, exactly as here.
fn pascal_function(ds: &mut String, m: &[u8], start: usize, len: usize) {
    let end = start + len;
    let Some(mut tmp) = find_dollar(m, start) else {
        return;
    };
    ds.push_str(std::str::from_utf8(&m[start..tmp]).unwrap_or(""));
    ds.push('(');
    let mut next = tmp + 1;
    let mut n_arg = 0usize;
    while next < end
        && m[next] != b'$'
        && let Some(t) = find_dollar(m, next)
        && t > next
        && is_pascal_name(m[t - 1])
    {
        tmp = t;
        // <type0$type1>$$<ret_type>
        if n_arg > 0 {
            ds.push(',');
        }
        ds.push_str(std::str::from_utf8(&m[next..tmp]).unwrap_or(""));
        next = tmp + 1;
        n_arg += 1;
    }
    if next < end
        && let Some(t) = find_dollar(m, next)
    {
        tmp = t;
        ds.push(')');
        // $$<ret_type>
        next = tmp + 1;
        if next < end {
            ds.push_str(std::str::from_utf8(&m[next..end]).unwrap_or(""));
        }
    } else {
        if next < end {
            // <type0> (sometimes it may not have a return type, just args.)
            if n_arg > 0 {
                ds.push(',');
            }
            ds.push_str(std::str::from_utf8(&m[next..end]).unwrap_or(""));
        }
        ds.push(')');
    }
}

fn pascal_unit(ds: &mut String, m: &[u8], start: usize, len: usize) {
    ds.push_str("unit ");
    let end = start + len;
    let mut mangled = start;
    if let Some(tmp) = find_sub(m, mangled, b"_$")
        && tmp < end
    {
        ds.push_str(std::str::from_utf8(&m[mangled..tmp]).unwrap_or(""));
        ds.push('.');
        mangled = tmp + 2;
        if let Some(tmp) = find_sub(m, mangled, b"_$$_")
            && tmp < end
        {
            // <unit>_$$_<sub0>_$_<sub1>_$_...
            ds.push_str(std::str::from_utf8(&m[mangled..tmp]).unwrap_or(""));
            mangled = tmp + 4;
            while mangled < end
                && let Some(tmp) = find_sub(m, mangled, b"_$_")
                && tmp > mangled
                && tmp < end
            {
                // <sub0>_$_<sub1>_$_...
                ds.push('.');
                ds.push_str(std::str::from_utf8(&m[mangled..tmp]).unwrap_or(""));
                mangled = tmp + 3;
            }
            if mangled < end {
                ds.push('.');
                ds.push_str(std::str::from_utf8(&m[mangled..end]).unwrap_or(""));
            }
        } else if end > mangled {
            ds.push_str(std::str::from_utf8(&m[mangled..end]).unwrap_or(""));
        }
    } else {
        ds.push_str(std::str::from_utf8(&m[mangled..len + start]).unwrap_or(""));
    }
    ds.push(' ');
}

fn is_pascal_name(ch: u8) -> bool {
    ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'_'
}

fn find_sub(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn find_dollar(hay: &[u8], from: usize) -> Option<usize> {
    hay[from..]
        .iter()
        .position(|&b| b == b'$')
        .map(|p| p + from)
}

/// Demangle a D language symbol (the `demangle_dlang` bin plugin), a
/// faithful port of the reference's `r_demangle_dlang` in
/// `libr/bin/mangling/cxx2/dlang.c`: single pass, function return
/// types and attributes omitted, type modifiers shown, matching the
/// default (non-verbose) output of libiberty's d-demangle
/// (`c++filt -s dlang`). Returns None when the input is not a valid
/// D mangling.
pub fn demangle_dlang(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    let mut p = 0usize;
    if bytes.len() >= 3 && bytes[0] == b'_' && bytes[1] == b'_' && bytes[2] == b'D' {
        p = 1;
    }
    if bytes.len() < p + 2 || bytes[p] != b'_' || bytes[p + 1] != b'D' {
        return None;
    }
    // Back references count bytes from the start of the "_D..." symbol.
    let buf = p;
    // Special case: the C main wrapper.
    if &name[p..] == "_Dmain" {
        return Some("D main".to_string());
    }
    let mut c = DlangCtx {
        buf,
        pos: p + 2,
        end: name.len(),
        depth: 0,
        backref_hops: 0,
        fail: false,
    };
    let mut out = String::new();
    d_qualified(&mut c, name, &mut out);
    // A trailing variable type (or artificial 'Z') is consumed but not
    // shown. The whole symbol must be consumed for valid D mangling.
    if !c.fail && c.pos < c.end {
        if d_peek(&c, name) == b'Z' {
            c.pos += 1;
        } else {
            let mut scratch = String::new();
            d_type(&mut c, name, &mut scratch);
        }
    }
    if c.fail || c.pos != c.end || out.is_empty() {
        return None;
    }
    Some(out)
}

const D_MAX_DEPTH: i32 = 200;
const D_MAX_BACKREF_HOPS: u32 = 1 << 20;

struct DlangCtx {
    /// Byte offset of the start of the "_D..." symbol (backref origin).
    buf: usize,
    pos: usize,
    end: usize,
    depth: i32,
    backref_hops: u32,
    fail: bool,
}

fn d_peek(c: &DlangCtx, s: &str) -> u8 {
    if c.pos < c.end {
        s.as_bytes()[c.pos]
    } else {
        0
    }
}

fn d_take(c: &mut DlangCtx, s: &str) -> u8 {
    let ch = d_peek(c, s);
    if c.pos < c.end {
        c.pos += 1;
    }
    ch
}

/// <number> decimal identifier length.
fn d_number(c: &mut DlangCtx, s: &str) -> i32 {
    if !d_peek(c, s).is_ascii_digit() {
        return -1;
    }
    let mut n: i32 = 0;
    while d_peek(c, s).is_ascii_digit() {
        if n > (i32::MAX - 9) / 10 {
            c.fail = true;
            return -1;
        }
        n = n * 10 + (d_take(c, s) - b'0') as i32;
    }
    n
}

fn d_basic_type(ch: u8) -> Option<&'static str> {
    Some(match ch {
        b'v' => "void",
        b'b' => "bool",
        b'g' => "byte",
        b'h' => "ubyte",
        b's' => "short",
        b't' => "ushort",
        b'i' => "int",
        b'k' => "uint",
        b'l' => "long",
        b'm' => "ulong",
        b'f' => "float",
        b'd' => "double",
        b'e' => "real",
        b'o' => "ifloat",
        b'p' => "idouble",
        b'j' => "ireal",
        b'q' => "cfloat",
        b'r' => "cdouble",
        b'c' => "creal",
        b'a' => "char",
        b'u' => "wchar",
        b'w' => "dchar",
        b'n' => "typeof(null)",
        _ => return None,
    })
}

/// Is the next char the start of a (length-prefixed) symbol name?
fn d_is_symbol(c: &DlangCtx, s: &str) -> bool {
    let ch = d_peek(c, s);
    ch.is_ascii_digit() || ch == b'Q' || ch == b'_'
}

/// <NumberBackRef> = [A-Z]* [a-z] (base 26, a-z terminates). Returns
/// the target byte offset (Q position minus the decoded value).
fn d_backref_target(c: &mut DlangCtx, s: &str) -> Option<usize> {
    let qpos = c.pos; // at 'Q'
    c.pos += 1; // consume 'Q'
    let mut val: u64 = 0;
    let mut got = false;
    while d_peek(c, s).is_ascii_alphabetic() {
        if val > (u64::MAX - 25) / 26 {
            break;
        }
        val *= 26;
        let ch = d_take(c, s);
        if ch.is_ascii_lowercase() {
            val += (ch - b'a') as u64;
            got = val > 0;
            break;
        }
        val += (ch - b'A') as u64;
    }
    if !got || val == 0 || val > (qpos - c.buf) as u64 {
        c.fail = true;
        return None;
    }
    Some(qpos - val as usize)
}

/// <identifier> = <number> <name> | template instance | Q backref
fn d_identifier(c: &mut DlangCtx, s: &str, o: &mut String) {
    // Back reference to an earlier identifier; targets strictly move
    // backwards, so chains are walked iteratively.
    let mut saved: Option<usize> = None;
    while d_peek(c, s) == b'Q' {
        let Some(target) = d_backref_target(c, s) else {
            return;
        };
        if c.fail {
            return;
        }
        c.backref_hops += 1;
        if c.backref_hops > D_MAX_BACKREF_HOPS {
            c.fail = true;
            return;
        }
        if saved.is_none() {
            saved = Some(c.pos);
        }
        c.pos = target;
    }
    if let Some(saved) = saved {
        d_identifier(c, s, o);
        c.pos = saved;
        return;
    }
    let bytes = s.as_bytes();
    // Length-less template instance: __T <name> ... Z
    if c.pos + 2 < c.end
        && bytes[c.pos] == b'_'
        && bytes[c.pos + 1] == b'_'
        && bytes[c.pos + 2] == b'T'
    {
        c.pos += 3;
        // The template name.
        let n = d_number(c, s);
        if n <= 0 || c.pos + n as usize > c.end {
            c.fail = true;
            return;
        }
        o.push_str(&s[c.pos..c.pos + n as usize]);
        c.pos += n as usize;
        o.push_str("!(");
        let mut i = 0;
        while !c.fail && d_peek(c, s) != 0 && d_peek(c, s) != b'Z' {
            let k = d_take(c, s); // template-arg kind: T type, V value, S symbol
            if i > 0 {
                o.push_str(", ");
            }
            i += 1;
            if k == b'T' {
                d_type(c, s, o);
            } else if k == b'S' {
                d_qualified(c, s, o);
            } else {
                // Value or unhandled arg: stop to stay safe.
                c.fail = true;
                break;
            }
        }
        if d_peek(c, s) != b'Z' {
            c.fail = true;
            return;
        }
        c.pos += 1;
        o.push(')');
        return;
    }
    let n = d_number(c, s);
    if n <= 0 || c.pos + n as usize > c.end {
        c.fail = true;
        return;
    }
    o.push_str(&s[c.pos..c.pos + n as usize]);
    c.pos += n as usize;
}

/// Is N<x> a function attribute (pure/nothrow/.../@live) rather than a
/// type modifier? Ng (inout) and Nh (vector) are type constructors.
fn d_is_attr(x: u8) -> bool {
    (b'a'..=b'f').contains(&x) || (b'i'..=b'n').contains(&x)
}

/// Function attributes: a run of N<x> markers, dropped from output.
fn d_skip_attrs(c: &mut DlangCtx, s: &str) {
    while d_peek(c, s) == b'N' && c.pos + 1 < c.end && d_is_attr(s.as_bytes()[c.pos + 1]) {
        c.pos += 2;
    }
}

/// Parse a function type's parameter list and (dropped) return type,
/// emitting "(params)".
fn d_params(c: &mut DlangCtx, s: &str, o: &mut String) {
    o.push('(');
    let mut i = 0;
    while !c.fail
        && d_peek(c, s) != 0
        && d_peek(c, s) != b'Z'
        && d_peek(c, s) != b'X'
        && d_peek(c, s) != b'Y'
    {
        if i > 0 {
            o.push_str(", ");
        }
        i += 1;
        // Parameter storage classes.
        match d_peek(c, s) {
            b'K' => {
                c.pos += 1;
                o.push_str("ref ");
            }
            b'J' => {
                c.pos += 1;
                o.push_str("out ");
            }
            b'L' => {
                c.pos += 1;
                o.push_str("lazy ");
            }
            b'M' => {
                c.pos += 1;
                o.push_str("scope ");
            }
            _ => {}
        }
        if !d_type(c, s, o) {
            break;
        }
    }
    let term = d_take(c, s); // Z (none) / X (typesafe variadic) / Y (C variadic)
    if term == b'X' {
        o.push_str("..."); // typesafe variadic abuts the last param
    } else if term == b'Y' {
        if i > 0 {
            o.push_str(", ...");
        } else {
            o.push_str("...");
        }
    } else if term != b'Z' {
        c.fail = true;
    }
    o.push(')');
    // The return type follows but is not shown for plain functions;
    // callers that need it (function pointers/delegates) handle it.
}

/// Is the cursor at a function type (optionally member-qualified)?
fn d_at_function(c: &DlangCtx, s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut p = c.pos;
    if p < c.end && bytes[p] == b'M' {
        p += 1;
    }
    while p + 1 < c.end && bytes[p] == b'N' && d_is_attr(bytes[p + 1]) {
        p += 2;
    }
    p < c.end && matches!(bytes[p], b'F' | b'U' | b'W' | b'V' | b'R')
}

/// Consume the M/attrs/callconv prefix of a function type.
fn d_func_prefix(c: &mut DlangCtx, s: &str) {
    if d_peek(c, s) == b'M' {
        d_take(c, s); // member 'this'
    }
    d_skip_attrs(c, s);
    let cc = d_peek(c, s);
    if matches!(cc, b'F' | b'U' | b'W' | b'V' | b'R') {
        c.pos += 1;
    }
    d_skip_attrs(c, s); // attributes can also follow the calling convention
}

/// <type>
fn d_type(c: &mut DlangCtx, s: &str, o: &mut String) -> bool {
    if c.fail || c.depth >= D_MAX_DEPTH {
        c.fail = true;
        return false;
    }
    c.depth += 1;
    let mut ok = true;
    let ch = d_peek(c, s);
    match ch {
        b'x' => {
            // const(T)
            c.pos += 1;
            o.push_str("const(");
            d_type(c, s, o);
            o.push(')');
        }
        b'y' => {
            // immutable(T)
            c.pos += 1;
            o.push_str("immutable(");
            d_type(c, s, o);
            o.push(')');
        }
        b'O' => {
            // shared(T)
            c.pos += 1;
            o.push_str("shared(");
            d_type(c, s, o);
            o.push(')');
        }
        b'N' => {
            if c.pos + 1 < c.end && s.as_bytes()[c.pos + 1] == b'g' {
                // inout(T)
                c.pos += 2;
                o.push_str("inout(");
                d_type(c, s, o);
                o.push(')');
            } else {
                ok = false;
            }
        }
        b'A' => {
            // dynamic array T[]
            c.pos += 1;
            d_type(c, s, o);
            o.push_str("[]");
        }
        b'G' => {
            // static array T[N]
            c.pos += 1;
            let n = d_number(c, s);
            let mut el = String::new();
            d_type(c, s, &mut el);
            o.push_str(&format!("{el}[{n}]"));
        }
        b'H' => {
            // associative array V[K]
            c.pos += 1;
            let mut kb = String::new();
            d_type(c, s, &mut kb); // key
            d_type(c, s, o); // value
            o.push_str(&format!("[{kb}]"));
        }
        b'P' => {
            // pointer / function pointer
            c.pos += 1;
            if d_at_function(c, s) {
                // ret(params) function
                d_func_prefix(c, s);
                let mut pb = String::new();
                d_params(c, s, &mut pb);
                d_type(c, s, o); // return type
                o.push_str(&format!("{pb} function"));
            } else {
                d_type(c, s, o);
                o.push('*');
            }
        }
        b'D' => {
            // delegate: ret(params) delegate
            c.pos += 1;
            d_func_prefix(c, s);
            let mut pb = String::new();
            d_params(c, s, &mut pb);
            d_type(c, s, o);
            o.push_str(&format!("{pb} delegate"));
        }
        b'C' | b'S' | b'E' | b'T' => {
            // class / struct / enum / typedef
            c.pos += 1;
            d_qualified(c, s, o);
        }
        b'F' | b'U' | b'W' | b'V' | b'R' => {
            // bare function type
            d_func_prefix(c, s);
            let mut pb = String::new();
            d_params(c, s, &mut pb);
            d_type(c, s, o);
            o.push_str(&format!("{pb} function"));
        }
        _ => {
            if let Some(bt) = d_basic_type(ch) {
                c.pos += 1;
                o.push_str(bt);
            } else {
                ok = false;
            }
        }
    }
    if !ok {
        c.fail = true;
    }
    c.depth -= 1;
    ok && !c.fail
}

/// <QualifiedName> = dotted identifiers; a trailing function type on
/// the last symbol becomes "(params)". A trailing non-function type
/// is the variable's type and is omitted.
fn d_qualified(c: &mut DlangCtx, s: &str, o: &mut String) {
    if c.fail || c.depth >= D_MAX_DEPTH {
        c.fail = true;
        return;
    }
    c.depth += 1;
    let mut first = true;
    loop {
        // Skip anonymous symbols (runs of '0').
        while d_peek(c, s) == b'0' {
            c.pos += 1;
        }
        if !d_is_symbol(c, s) {
            break;
        }
        if !first {
            o.push('.');
        }
        first = false;
        d_identifier(c, s, o);
        // A function type attached to this symbol -> "(params)".
        if d_at_function(c, s) {
            d_func_prefix(c, s);
            d_params(c, s, o);
            // The (dropped) return type follows.
            if !c.fail && d_peek(c, s) != 0 && d_peek(c, s) != b'Z' && !d_is_symbol(c, s) {
                let mut scratch = String::new();
                d_type(c, s, &mut scratch);
            }
        }
        if c.fail || !d_is_symbol(c, s) {
            break;
        }
    }
    c.depth -= 1;
}

/// Demangle an IBM XL C++ symbol (the `demangle_ibmxl` bin plugin),
/// a faithful port of the reference's `r_demangle_ibmxl` in
/// `libr/bin/mangling/cxx2/xlc.c`: the classic XL/AIX frontend
/// mangling (`foo__Fv`, `f__1XFi`, `getAverage__7AverageFv`),
/// including templates, back references, operators, ctors/dtors,
/// conversion operators and `__vft` tables. Returns None when the
/// input is not an IBM XL mangling.
pub fn demangle_ibmxl(name: &str) -> Option<String> {
    ibmxl_parse(name)
}

const IBMXL_MAX_DEPTH: i32 = 128;
const IBMXL_MAX_PARAMS: usize = 4096;
// T<n> and N<count><n> back references expand exponentially; cap
// the output like rust v0.
const IBMXL_MAX_OUTPUT: usize = 1_000_000;

struct IbmxParser<'a> {
    s: &'a [u8],
    cur: usize,
    end: usize,
    fail: bool,
    depth: i32,
    params: Vec<String>,
    total: usize,
}

impl<'a> IbmxParser<'a> {
    fn new(s: &'a [u8], cur: usize, end: usize) -> Self {
        Self {
            s,
            cur,
            end,
            fail: false,
            depth: 0,
            params: Vec::new(),
            total: 0,
        }
    }

    fn peek(&self) -> u8 {
        if self.cur < self.end {
            self.s[self.cur]
        } else {
            0
        }
    }

    fn peek2(&self) -> u8 {
        if self.cur + 1 < self.end {
            self.s[self.cur + 1]
        } else {
            0
        }
    }

    fn take(&mut self) -> u8 {
        let ch = self.peek();
        if self.cur < self.end {
            self.cur += 1;
        }
        ch
    }

    fn eat(&mut self, ch: u8) -> bool {
        if self.peek() == ch {
            self.cur += 1;
            true
        } else {
            false
        }
    }

    fn startswith(&self, pat: &[u8]) -> bool {
        self.end - self.cur >= pat.len() && &self.s[self.cur..self.cur + pat.len()] == pat
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IbmxKind {
    Normal,
    Ctor,
    Dtor,
    Operator,
    Conv,
}

const IBMXL_OPS: &[(&str, &str)] = &[
    ("aa", "&&"),
    ("aad", "&="),
    ("ad", "&"),
    ("adv", "/="),
    ("aer", "^="),
    ("als", "<<="),
    ("amd", "%="),
    ("ami", "-="),
    ("aml", "*="),
    ("aor", "|="),
    ("apl", "+="),
    ("ars", ">>="),
    ("as", "="),
    ("cl", "()"),
    ("cm", ", "),
    ("co", "~"),
    ("dl", " delete"),
    ("dv", "/"),
    ("eq", "=="),
    ("er", "^"),
    ("ge", ">="),
    ("gt", ">"),
    ("le", "<="),
    ("ls", "<<"),
    ("lt", "<"),
    ("md", "%"),
    ("mi", "-"),
    ("ml", "*"),
    ("mm", "--"),
    ("ne", "!="),
    ("nt", "!"),
    ("nw", " new"),
    ("oo", "||"),
    ("or", "|"),
    ("pl", "+"),
    ("pp", "++"),
    ("pt", "->"),
    ("rf", "->"),
    ("rm", "->*"),
    ("rs", ">>"),
    ("sz", "sizeof "),
    ("vc", "[]"),
    ("vd", " delete[]"),
    ("vn", " new[]"),
];

fn ibmxl_op_lookup(op: &str) -> Option<&'static str> {
    IBMXL_OPS
        .iter()
        .find(|(name, _)| *name == op)
        .map(|(_, spelling)| *spelling)
}

fn ibmxl_name_start(ch: u8) -> bool {
    ch.is_ascii_digit() || ch == b'Q'
}

fn ibmxl_declarator_type(ch: u8) -> bool {
    matches!(ch, b'P' | b'R' | b'O' | b'M' | b'A' | b'F')
}

fn ibmxl_builtin(ch: u8) -> Option<&'static str> {
    Some(match ch {
        b'v' => "void",
        b'i' => "int",
        b'c' => "char",
        b's' => "short",
        b'l' => "long",
        b'x' => "long long",
        b'b' => "bool",
        b'w' => "wchar_t",
        b'f' => "float",
        b'd' => "double",
        b'r' => "long double",
        b'e' => "...",
        _ => return None,
    })
}

fn ibmxl_number(p: &mut IbmxParser) -> i32 {
    if !p.peek().is_ascii_digit() {
        return -1;
    }
    let mut n: i32 = 0;
    while p.peek().is_ascii_digit() {
        if n > (i32::MAX - 9) / 10 {
            p.fail = true;
            return -1;
        }
        n = n * 10 + (p.take() - b'0') as i32;
    }
    n
}

fn ibmxl_source_len(p: &mut IbmxParser) -> i32 {
    let start = p.cur;
    let mut bestp: Option<usize> = None;
    let mut best: i32 = -1;
    let mut n: i32 = 0;
    if !p.peek().is_ascii_digit() || p.peek() == b'0' {
        return -1;
    }
    while p.peek().is_ascii_digit() {
        if n > (i32::MAX - 9) / 10 {
            p.fail = true;
            return -1;
        }
        n = n * 10 + (p.take() - b'0') as i32;
        if n > 0 && n as usize <= p.end - p.cur {
            best = n;
            bestp = Some(p.cur);
        }
    }
    if n > 0 && n as usize <= p.end - p.cur {
        return n;
    }
    if best > 0 {
        p.cur = bestp.unwrap_or(start);
        return best;
    }
    p.cur = start;
    -1
}

fn ibmxl_param_number(p: &mut IbmxParser) -> i32 {
    let n = ibmxl_number(p);
    if n < 0 {
        p.fail = true;
        return -1;
    }
    if p.peek() == b'_' {
        p.cur += 1;
    }
    n
}

fn ibmxl_join_inner(left: &str, right: &str) -> String {
    if right.is_empty() {
        left.to_string()
    } else {
        format!("{left}{right}")
    }
}

fn ibmxl_inner_qual(inner: &str, qual: &str) -> String {
    if inner.is_empty() {
        format!(" {qual}")
    } else {
        format!(" {qual} {inner}")
    }
}

fn ibmxl_terminal(out: &mut String, base: &str, inner: &str) {
    out.push_str(base);
    if !inner.is_empty() {
        out.push(' ');
        out.push_str(inner);
    }
}

fn ibmxl_append_template_close(out: &mut String) {
    if out.ends_with('>') {
        out.push_str(" >");
    } else {
        out.push('>');
    }
}

fn ibmxl_push_param(p: &mut IbmxParser, s: &str) -> bool {
    if p.fail {
        return false;
    }
    p.total += s.len();
    if p.total > IBMXL_MAX_OUTPUT || p.params.len() >= IBMXL_MAX_PARAMS {
        p.fail = true;
        return false;
    }
    p.params.push(s.to_string());
    true
}

fn ibmxl_param_ref(p: &mut IbmxParser) -> Option<String> {
    let idx = ibmxl_param_number(p);
    if idx <= 0 || idx as usize > p.params.len() {
        p.fail = true;
        return None;
    }
    Some(p.params[idx as usize - 1].clone())
}

fn ibmxl_template_value(p: &mut IbmxParser) -> Option<String> {
    if p.startswith(b"SP") || p.startswith(b"SN") {
        let neg = p.s[p.cur + 1] == b'N';
        p.cur += 2;
        let n = ibmxl_number(p);
        if n < 0 {
            p.fail = true;
            return None;
        }
        return Some(format!("{}{n}", if neg { "-" } else { "" }));
    }
    if p.startswith(b"SM") {
        p.cur += 2;
        return Some("<repeated>".to_string());
    }
    let start = p.cur;
    while p.cur < p.end && p.peek() != b'_' {
        p.cur += 1;
    }
    if start == p.cur {
        p.fail = true;
        return None;
    }
    Some(String::from_utf8_lossy(&p.s[start..p.cur]).into_owned())
}

fn ibmxl_template_arg(p: &mut IbmxParser, explicit_type_marker: bool) -> Option<String> {
    if explicit_type_marker && p.peek() == b'T' {
        p.cur += 1;
        return ibmxl_type_string(p);
    }
    if !explicit_type_marker {
        if p.startswith(b"SP") || p.startswith(b"SN") || p.startswith(b"SM") {
            return ibmxl_template_value(p);
        }
        return ibmxl_type_string(p);
    }
    if p.startswith(b"SP") || p.startswith(b"SN") || p.startswith(b"SM") || p.peek() == b'A' {
        if p.peek() == b'A' {
            p.cur += 1;
            let v = ibmxl_template_value(p)?;
            return Some(format!("&{v}"));
        }
        return ibmxl_template_value(p);
    }
    ibmxl_template_value(p)
}

fn ibmxl_template_args(p: &mut IbmxParser, explicit_type_marker: bool) -> String {
    let mut out = String::from("<");
    let mut narg = 0;
    while !p.fail && p.cur < p.end && p.peek() != b'_' {
        let Some(arg) = ibmxl_template_arg(p, explicit_type_marker) else {
            p.fail = true;
            break;
        };
        if narg > 0 {
            out.push_str(", ");
        }
        narg += 1;
        out.push_str(&arg);
    }
    if !p.eat(b'_') {
        p.fail = true;
    }
    ibmxl_append_template_close(&mut out);
    out
}

fn ibmxl_qualified(p: &mut IbmxParser) -> Option<String> {
    if !p.eat(b'Q') {
        p.fail = true;
        return None;
    }
    let mut count: i32 = -1;
    if p.eat(b'_') {
        count = ibmxl_number(p);
        if !p.eat(b'_') {
            p.fail = true;
            return None;
        }
    } else if p.peek().is_ascii_digit() {
        count = (p.take() - b'0') as i32;
        p.eat(b'_');
    }
    if count <= 0 || count > 128 {
        p.fail = true;
        return None;
    }
    let mut out = String::new();
    for i in 0..count {
        if p.fail {
            break;
        }
        let Some(part) = ibmxl_name(p) else {
            p.fail = true;
            break;
        };
        if i > 0 {
            out.push_str("::");
        }
        out.push_str(&part);
    }
    if p.fail {
        return None;
    }
    Some(out)
}

fn ibmxl_name(p: &mut IbmxParser) -> Option<String> {
    if p.fail || p.depth > IBMXL_MAX_DEPTH {
        p.fail = true;
        return None;
    }
    p.depth += 1;
    let mut res: Option<String> = None;
    if p.peek() == b'Q' {
        res = ibmxl_qualified(p);
    } else {
        let n = ibmxl_source_len(p);
        if n <= 0 || p.cur + n as usize > p.end {
            p.fail = true;
        } else {
            let name = String::from_utf8_lossy(&p.s[p.cur..p.cur + n as usize]).into_owned();
            p.cur += n as usize;
            if name.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
                p.fail = true;
            } else {
                let mut name = name;
                if p.eat(b'X') {
                    let args = ibmxl_template_args(p, true);
                    name.push_str(&args);
                }
                res = Some(name);
            }
        }
    }
    p.depth -= 1;
    res
}

fn ibmxl_type_qualified(p: &mut IbmxParser, out: &mut String, inner: &str) {
    let mut qb = String::new();
    let mut nquals = 0;
    while matches!(p.peek(), b'C' | b'V' | b'u') {
        let ch = p.take();
        if nquals > 0 {
            qb.push(' ');
        }
        nquals += 1;
        qb.push_str(match ch {
            b'C' => "const",
            b'V' => "volatile",
            _ => "__restrict",
        });
    }
    if ibmxl_declarator_type(p.peek()) {
        let ni = ibmxl_inner_qual(inner, &qb);
        ibmxl_type(p, out, &ni);
    } else {
        let mut tb = String::new();
        ibmxl_type(p, &mut tb, inner);
        if !tb.is_empty() {
            out.push_str(&qb);
            out.push(' ');
            out.push_str(&tb);
        } else {
            p.fail = true;
        }
    }
}

fn ibmxl_args(p: &mut IbmxParser, stop_at_underscore: bool) -> Option<String> {
    let mut out = String::new();
    let mut printed = 0;
    if p.peek() == b'v' && (p.cur + 1 == p.end || (stop_at_underscore && p.peek2() == b'_')) {
        p.cur += 1;
        return Some(out);
    }
    while !p.fail && p.cur < p.end {
        if stop_at_underscore && p.peek() == b'_' {
            break;
        }
        let arg: Option<String> = if p.peek() == b'T' {
            p.cur += 1;
            ibmxl_param_ref(p)
        } else if p.peek() == b'N' {
            p.cur += 1;
            let count = if p.peek().is_ascii_digit() {
                (p.take() - b'0') as i32
            } else {
                -1
            };
            let refr = ibmxl_param_ref(p);
            if !(2..=9).contains(&count) || refr.is_none() {
                p.fail = true;
                break;
            }
            let refr = refr.unwrap_or_default();
            for _ in 0..count {
                if printed > 0 {
                    out.push_str(", ");
                }
                printed += 1;
                out.push_str(&refr);
                if !ibmxl_push_param(p, &refr) {
                    break;
                }
            }
            continue;
        } else {
            ibmxl_type_string(p)
        };
        let Some(arg) = arg else {
            p.fail = true;
            break;
        };
        if arg == "void"
            && printed == 0
            && (p.cur == p.end || (stop_at_underscore && p.peek() == b'_'))
        {
            break;
        }
        if printed > 0 {
            out.push_str(", ");
        }
        printed += 1;
        out.push_str(&arg);
        ibmxl_push_param(p, &arg);
    }
    if p.fail {
        return None;
    }
    Some(out)
}

fn ibmxl_type(p: &mut IbmxParser, out: &mut String, inner: &str) {
    if p.fail || p.depth > IBMXL_MAX_DEPTH {
        p.fail = true;
        return;
    }
    p.depth += 1;
    let ch = p.peek();
    match ch {
        b'P' | b'R' | b'O' => {
            p.cur += 1;
            let sign = match ch {
                b'P' => "*",
                b'R' => "&",
                _ => "&&",
            };
            let la = p.peek();
            let wrap = la == b'F' || la == b'A' || la == b'M';
            let ni = if wrap {
                format!("({sign}{inner})")
            } else {
                ibmxl_join_inner(sign, inner)
            };
            ibmxl_type(p, out, &ni);
        }
        b'C' | b'V' | b'u' => {
            ibmxl_type_qualified(p, out, inner);
        }
        b'U' | b'S' | b'J' => {
            let prefix = match ch {
                b'U' => "unsigned",
                b'S' => "signed",
                _ => "__complex",
            };
            p.cur += 1;
            let mut tb = String::new();
            ibmxl_type(p, &mut tb, inner);
            if !tb.is_empty() {
                out.push_str(prefix);
                out.push(' ');
                out.push_str(&tb);
            } else {
                p.fail = true;
            }
        }
        b'A' => {
            p.cur += 1;
            let n = ibmxl_number(p);
            p.eat(b'_');
            if n < 0 {
                p.fail = true;
            } else {
                let ni = format!("{inner}[{n}]");
                ibmxl_type(p, out, &ni);
            }
        }
        b'F' => {
            p.cur += 1;
            let args = ibmxl_args(p, true);
            if args.is_none() || !p.eat(b'_') {
                p.fail = true;
            } else {
                let args = args.unwrap_or_default();
                let ni = format!("{inner}({args})");
                ibmxl_type(p, out, &ni);
            }
        }
        b'M' => {
            p.cur += 1;
            let cls = ibmxl_name(p);
            if cls.is_none() {
                p.fail = true;
            } else {
                let cls = cls.unwrap_or_default();
                let ni = format!("{cls}::*{inner}");
                ibmxl_type(p, out, &ni);
            }
        }
        b'G' | b'Z' => {
            p.cur += 1;
            ibmxl_type(p, out, inner);
        }
        _ => {
            if let Some(bt) = ibmxl_builtin(ch) {
                p.cur += 1;
                ibmxl_terminal(out, bt, inner);
            } else if ibmxl_name_start(ch) {
                let n = ibmxl_name(p);
                if let Some(n) = n {
                    ibmxl_terminal(out, &n, inner);
                } else {
                    p.fail = true;
                }
            } else {
                p.fail = true;
            }
        }
    }
    p.depth -= 1;
}

fn ibmxl_type_string(p: &mut IbmxParser) -> Option<String> {
    let mut out = String::new();
    ibmxl_type(p, &mut out, "");
    if p.fail {
        return None;
    }
    Some(out)
}

fn ibmxl_basename(name: &str, strip_template: bool) -> String {
    let mut base = name;
    let mut rest = name;
    while let Some(idx) = rest.find("::") {
        base = &rest[idx + 2..];
        rest = &rest[idx + 2..];
    }
    let mut res = base.to_string();
    if strip_template && let Some(lt) = res.find('<') {
        res.truncate(lt);
    }
    res
}

fn ibmxl_this_qual(p: &mut IbmxParser, is_const: &mut bool, is_volatile: &mut bool) -> bool {
    let mut any = false;
    loop {
        if matches!(p.peek(), b'C' | b'V') && ibmxl_name_start(p.peek2()) {
            if p.take() == b'C' {
                *is_const = true;
            } else {
                *is_volatile = true;
            }
            any = true;
            continue;
        }
        break;
    }
    any
}

fn ibmxl_parse_signature(
    root: &str,
    kind: IbmxKind,
    opspell: Option<&str>,
    p: &mut IbmxParser,
) -> Option<String> {
    let mut is_method = false;
    let mut cv_const = false;
    let mut cv_volatile = false;
    let mut function_template = false;
    let mut tpl: Option<String> = None;
    let mut cls: Option<String> = None;
    let mut out = String::new();

    if p.eat(b'H') {
        function_template = true;
        tpl = Some(ibmxl_template_args(p, false));
        if p.fail {
            return None;
        }
    }

    ibmxl_this_qual(p, &mut cv_const, &mut cv_volatile);
    if !function_template && p.eat(b'F') {
        // Global function.
    } else if !function_template && ibmxl_name_start(p.peek()) {
        is_method = true;
        cls = Some(ibmxl_name(p)?);
        while matches!(p.peek(), b'C' | b'V') {
            if p.take() == b'C' {
                cv_const = true;
            } else {
                cv_volatile = true;
            }
        }
        p.eat(b'F');
    } else if !function_template {
        return None;
    }

    if is_method {
        out.push_str(cls.as_deref().unwrap_or(""));
        out.push_str("::");
    }
    match kind {
        IbmxKind::Ctor => {
            let cls = cls.as_deref()?;
            out.push_str(&ibmxl_basename(cls, true));
        }
        IbmxKind::Dtor => {
            let cls = cls.as_deref()?;
            out.push('~');
            out.push_str(&ibmxl_basename(cls, true));
        }
        IbmxKind::Operator => {
            out.push_str("operator");
            out.push_str(opspell.unwrap_or(""));
        }
        IbmxKind::Conv => {
            out.push_str("operator ");
            out.push_str(opspell.unwrap_or(""));
        }
        IbmxKind::Normal => {
            out.push_str(root);
            if let Some(tpl) = &tpl {
                out.push_str(tpl);
            }
        }
    }

    let args = ibmxl_args(p, function_template)?;
    if function_template && p.eat(b'_') {
        let _ret = ibmxl_type_string(p);
    }
    if p.fail || p.cur != p.end {
        return None;
    }
    out.push('(');
    out.push_str(&args);
    out.push(')');
    if cv_const {
        out.push_str(" const");
    }
    if cv_volatile {
        out.push_str(" volatile");
    }
    Some(out)
}

fn ibmxl_find_sep(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < s.len() {
        if s[i] == b'_' && s[i + 1] == b'_' {
            let ch = s.get(i + 2).copied().unwrap_or(0);
            if ch == b'F'
                || ch == b'H'
                || ch == b'C'
                || ch == b'V'
                || ch == b'Q'
                || ch.is_ascii_digit()
            {
                return Some(i);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    None
}

fn ibmxl_special_vft(s: &[u8]) -> Option<String> {
    if !s.starts_with(b"__vft") {
        return None;
    }
    let mut p = IbmxParser::new(s, 5, s.len());
    let cls = ibmxl_name(&mut p)?;
    if p.fail || p.cur != p.end {
        return None;
    }
    Some(format!("{cls} virtual function table"))
}

fn ibmxl_parse(name: &str) -> Option<String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes[0] == b'?' || name.starts_with("_Z") || name.starts_with("__Z") {
        return None;
    }
    let s: &[u8] = if bytes[0] == b'.' { &bytes[1..] } else { bytes };
    if s.is_empty() {
        return None;
    }

    if let Some(vft) = ibmxl_special_vft(s) {
        return Some(vft);
    }

    let mut kind = IbmxKind::Normal;
    let mut opspell: Option<String> = None;
    let mut root = String::new();
    let sig: usize;

    if s[0] == b'Q' {
        let mut p = IbmxParser::new(s, 0, s.len());
        let res = ibmxl_name(&mut p)?;
        if p.fail || p.cur != p.end {
            return None;
        }
        return Some(res);
    }

    if s.starts_with(b"__ct__") {
        kind = IbmxKind::Ctor;
        sig = 6;
    } else if s.starts_with(b"__dt__") {
        kind = IbmxKind::Dtor;
        sig = 6;
    } else if s.len() >= 2 && s[0] == b'_' && s[1] == b'_' {
        let sep = find_sub(s, 2, b"__")?;
        if sep == 2 {
            return None;
        }
        let op = std::str::from_utf8(&s[2..sep]).unwrap_or("");
        if op.len() >= 2 && op.starts_with("op") {
            let mut tp = IbmxParser::new(s, 4, sep);
            let conv = ibmxl_type_string(&mut tp)?;
            if tp.fail || tp.cur != tp.end {
                return None;
            }
            kind = IbmxKind::Conv;
            opspell = Some(conv);
            sig = sep + 2;
        } else {
            let spelling = ibmxl_op_lookup(op)?;
            kind = IbmxKind::Operator;
            opspell = Some(spelling.to_string());
            sig = sep + 2;
        }
    } else {
        let sep = ibmxl_find_sep(s)?;
        if sep == 0 {
            return None;
        }
        root = String::from_utf8_lossy(&s[..sep]).into_owned();
        sig = sep + 2;
    }

    let mut p = IbmxParser::new(s, sig, s.len());
    let res = ibmxl_parse_signature(&root, kind, opspell.as_deref(), &mut p)?;
    if res.is_empty() {
        return None;
    }
    Some(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v0_rust_names() {
        // Real v0 symbol from a cdylib built with this toolchain; the
        // reference prints the same spelling in `is` output.
        assert_eq!(
            demangle_rust("_RNvNtCs5idftIiyDHi_10rustmangle3foo3bar").as_deref(),
            Some("rustmangle::foo::bar")
        );
    }

    #[test]
    fn legacy_rust_names() {
        assert_eq!(
            demangle_rust("_ZN3foo3bar17h0123456789abcdefE").as_deref(),
            Some("foo::bar")
        );
    }

    #[test]
    fn non_rust_names_are_not_demangled() {
        assert_eq!(demangle_rust("main"), None);
        assert_eq!(demangle_rust("_ZNSt6vectorIiSaIiEE9push_backERKi"), None);
        assert_eq!(demangle_rust(""), None);
    }

    #[test]
    fn ibmxl_names() {
        // Reference `rabin2 -D ibmxl` spellings on the same symbols.
        assert_eq!(demangle_ibmxl("foo__Fv").as_deref(), Some("foo()"));
        assert_eq!(demangle_ibmxl("foo__Fi").as_deref(), Some("foo(int)"));
        assert_eq!(demangle_ibmxl("f__1XFi").as_deref(), Some("X::f(int)"));
        assert_eq!(
            demangle_ibmxl("getAverage__7AverageFv").as_deref(),
            Some("Average::getAverage()")
        );
        assert_eq!(
            demangle_ibmxl("foo__FPCc").as_deref(),
            Some("foo(const char *)")
        );
        // Ctors, dtors, operators, conversion operators, vtables,
        // qualified names, pointers/references, cv-qualifiers — all
        // checked against `rabin2 -D ibmxl` on the same symbols.
        assert_eq!(
            demangle_ibmxl("__ct__7AverageFv").as_deref(),
            Some("Average::Average()")
        );
        assert_eq!(
            demangle_ibmxl("__dt__7AverageFv").as_deref(),
            Some("Average::~Average()")
        );
        assert_eq!(
            demangle_ibmxl("__pl__3FooFv").as_deref(),
            Some("Foo::operator+()")
        );
        assert_eq!(
            demangle_ibmxl("__opl__3FooFv").as_deref(),
            Some("Foo::operator long()")
        );
        assert_eq!(
            demangle_ibmxl("__vft7Average").as_deref(),
            Some("Average virtual function table")
        );
        assert_eq!(demangle_ibmxl("Q2_3Foo3bar").as_deref(), Some("Foo::bar"));
        assert_eq!(demangle_ibmxl("foo__H2Ti_Fi"), None);
        assert_eq!(demangle_ibmxl("foo__FPPi").as_deref(), Some("foo(int **)"));
        assert_eq!(demangle_ibmxl("foo__FRi").as_deref(), Some("foo(int &)"));
        assert_eq!(
            demangle_ibmxl("foo__FUi").as_deref(),
            Some("foo(unsigned int)")
        );
        assert_eq!(
            demangle_ibmxl("foo__FSi").as_deref(),
            Some("foo(signed int)")
        );
        assert_eq!(
            demangle_ibmxl("foo__FJi").as_deref(),
            Some("foo(__complex int)")
        );
        assert_eq!(
            demangle_ibmxl("foo__FA3_i").as_deref(),
            Some("foo(int [3])")
        );
        assert_eq!(demangle_ibmxl("bar__1AFZv").as_deref(), Some("A::bar()"));
        assert_eq!(
            demangle_ibmxl("foo__FPCv").as_deref(),
            Some("foo(const void *)")
        );
        assert_eq!(
            demangle_ibmxl("foo__7AverageCFv").as_deref(),
            Some("Average::foo() const")
        );
        assert_eq!(
            demangle_ibmxl("foo__7AverageFv").as_deref(),
            Some("Average::foo()")
        );
        assert_eq!(demangle_ibmxl("main"), None);
        assert_eq!(demangle_ibmxl(""), None);
        assert_eq!(demangle_ibmxl("_ZN3foo3barEv"), None);
    }

    #[test]
    fn dlang_names() {
        // Reference `rabin2 -D dlang` / `c++filt -s dlang` spellings.
        assert_eq!(
            demangle_dlang("_D3foo3barFZv").as_deref(),
            Some("foo.bar()")
        );
        assert_eq!(demangle_dlang("_Dmain").as_deref(), Some("D main"));
        assert_eq!(
            demangle_dlang("_D4test3fooFZv").as_deref(),
            Some("test.foo()")
        );
        assert_eq!(
            demangle_dlang("_D8demangle4testFZv").as_deref(),
            Some("demangle.test()")
        );
        assert_eq!(
            demangle_dlang("_D3foo3barFZi").as_deref(),
            Some("foo.bar()")
        );
        assert_eq!(
            demangle_dlang("_D3foo3barFAyaZv").as_deref(),
            Some("foo.bar(immutable(char)[])")
        );
        // Malformed manglings are rejected, like the reference and
        // libiberty: `6writeln` is one short, and `HAi` has no value
        // type for the associative array.
        assert_eq!(demangle_dlang("_D3std5stdio6writelnFIAyaZv"), None);
        assert_eq!(demangle_dlang("_D3foo3barFHAiZv"), None);
        // The reference's dlang.c only handles the K/J/L/M storage
        // classes, so the `I` ("in") parameter of writeln is rejected
        // by the reference too (rabin2 -D dlang echoes it unchanged),
        // even though libiberty demangles it as `in immutable(char)[]`.
        assert_eq!(demangle_dlang("_D3std5stdio7writelnFIAyaZv"), None);
        assert_eq!(demangle_dlang("main"), None);
        assert_eq!(demangle_dlang(""), None);
        assert_eq!(demangle_dlang("_D"), None);
    }

    #[test]
    fn pascal_units_and_functions() {
        // Reference `r2 -c 'e bin.lang=pascal; is'` spellings on the
        // same symbols (lowercased by the demangler).
        assert_eq!(
            demangle_pascal("MYUNIT_$$_MYFUNC$LONGINT$$LONGINT").as_deref(),
            Some("unit myunit myfunc(longint)longint")
        );
        assert_eq!(
            demangle_pascal("MYUNIT$_$MYOBJ_$_SUB_$$_MYFUNC$LONGINT$$LONGINT").as_deref(),
            Some("unit myunit myobj.sub_()::myfunc(longint)longint")
        );
        assert_eq!(
            demangle_pascal("MYFUNC$LONGINT$$LONGINT").as_deref(),
            Some("myfunc(longint)longint")
        );
        assert_eq!(
            demangle_pascal("MYFUNC$LONGINT").as_deref(),
            Some("myfunc(longint)")
        );
        assert_eq!(demangle_pascal("MYFUNC").as_deref(), Some("myfunc()"));
        assert_eq!(demangle_pascal("").as_deref(), None);
    }
}

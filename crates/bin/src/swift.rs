//! Swift symbol demangling (the `demangle_swift` bin plugin).
//!
//! Faithful port of the reference's internal demangler
//! (`libr/bin/mangling/swift-sd.c`: `r_bin_demangle_swift` and
//! `my_swift_demangler`), as used with `bin.demangle.trylib=false`.
//! The reference first tries `libswiftCore`/`libswiftDemangle` and
//! the `swift-demangle` command; neither exists on this machine, so
//! the internal demangler is what the reference actually runs here,
//! and it is what this port reproduces — including its quirks, like
//! giving up mid-symbol and appending the unparsed tail as
//! `(...<tail>)`. A symbol the internal demangler cannot parse at
//! all still demangles on a machine with Swift installed (via the
//! external demangler); here it returns `None`, like the reference.
//!
//! Positions are byte indices into the mangled name (manglings are
//! ASCII); reads past the end yield `0`, mirroring the C code
//! reading the NUL terminator. `getnum` only writes its number when
//! the input byte is non-zero, exactly like the C helper — several
//! callers rely on the previous value surviving.

/// Demangle a Swift-mangled symbol, or return None when it is not
/// one. `$sSi` -> `Swift.Int`, `$s9CryptoKit8Curve448O...` ->
/// `CryptoKit.Curve448...`, `_$sSo8UIButtonC` -> `__C.UIButton`.
pub fn demangle_swift(name: &str) -> Option<String> {
    demangle_swift_inner(name.as_bytes())
}

type Table = &'static [(&'static str, &'static str)];

/// Basic and standard-library type abbreviations (the `types[]`
/// table in swift-sd.c).
const TYPES: Table = &[
    ("Bi1", "Builtin.Int1"),
    ("Bb", "Builtin.BridgeObject"),
    ("BB", "Builtin.UnsafeValueBuffer"),
    ("Bo", "Builtin.NativeObject"),
    ("aB", "'"),
    ("BO", "Builtin.UnknownObject"),
    ("Bp", "Builtin.RawPointer"),
    ("Bt", "Builtin.SILToken"),
    ("Bw", "Builtin.Word"),
    ("Sa", "Array"),
    ("Sb", "Bool"),
    ("Sc", "UnicodeScalar"),
    ("SD", "Dictionary"),
    ("Sd", "Swift.Double"),
    ("Sf", "Swift.Float"),
    ("SH", "Set"),
    ("Si", "Swift.Int"),
    ("SJ", "Character"),
    ("SN", "ClosedRange"),
    ("Sn", "Range"),
    ("Sp", "UnsafeMutablePointer"),
    ("SP", "UnsafePointer"),
    ("SQ", "ImplicitlyUnwrappedOptional"),
    ("Sq", "Optional"),
    ("SR", "UnsafeBufferPointer"),
    ("Sr", "UnsafeMutableBufferPointer"),
    ("Ss", "Swift.String"),
    ("SS", "Swift.String"),
    ("Su", "UInt"),
    ("Sv", "UnsafeMutableRawPointer"),
    ("SV", "UnsafeRawPointer"),
    ("S_", "Generic"),
    ("FS", "String"),
    ("GV", "mutableAddressor"),
    ("Sg", "GenericAccessor"),
    ("SC", "Synthesized"),
    ("TF", "GenericSpec"),
    ("Ts", "String"),
];

/// Attribute / metadata abbreviations (the `metas[]` table).
const METAS: Table = &[
    ("FC", "ClassFunc"),
    ("S0_FT", "?"),
    ("RxC", ".."),
    ("S0", "self"),
    ("U__FQ_T_", "<A>(A)"),
    ("ToFC", "@objc class func"),
    ("ToF", "@objc func"),
];

/// Accessor flags (the `flags[]` table).
const FLAGS: Table = &[
    ("s", "setter"),
    ("g", "getter"),
    ("G", "globalGetter"),
    ("m", "method"),
    ("d", "destructor"),
    ("D", "deallocator"),
    ("c", "constructor"),
    ("C", "allocator"),
    ("w", "didSet"),
    ("W", "willSet"),
    ("r", "read"),
    ("M", "modify"),
    ("a", "addressor"),
    ("l", "mutableAddressor"),
    ("p", "subscript"),
];

/// Byte at `pos`, or 0 past either end (the C NUL terminator).
fn byte(b: &[u8], pos: isize) -> u8 {
    if pos < 0 || pos as usize >= b.len() {
        0
    } else {
        b[pos as usize]
    }
}

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

fn starts_with(b: &[u8], pos: isize, pat: &str) -> bool {
    let pat = pat.as_bytes();
    if pos < 0 {
        return false;
    }
    let pos = pos as usize;
    pos.checked_add(pat.len()).is_some_and(|end| end <= b.len()) && &b[pos..pos + pat.len()] == pat
}

fn ends_with(b: &[u8], pat: &str) -> bool {
    let pat = pat.as_bytes();
    b.len() >= pat.len() && &b[b.len() - pat.len()..] == pat
}

/// `atoi` over the leading digits at `pos` (no sign/space in a
/// mangling; saturating, non-positive parses as 0).
fn atoi_at(b: &[u8], pos: isize) -> i64 {
    let mut p = pos;
    let mut neg = false;
    if byte(b, p) == b'-' {
        neg = true;
        p += 1;
    }
    let mut v: i64 = 0;
    let mut any = false;
    while is_digit(byte(b, p)) {
        any = true;
        v = v
            .saturating_mul(10)
            .saturating_add((byte(b, p) - b'0') as i64);
        p += 1;
    }
    if !any {
        return 0;
    }
    if neg {
        v = -v;
    }
    if v > 0 { v } else { 0 }
}

/// The C `getnum`: returns the position after the leading number
/// and, when the byte at `pos` is non-zero, the number itself.
/// A single digit followed by a non-digit is the number itself;
/// otherwise the whole digit run is parsed with `atoi`.
fn getnum(b: &[u8], pos: isize) -> (isize, Option<i64>) {
    if is_digit(byte(b, pos)) && !is_digit(byte(b, pos + 1)) {
        return (pos + 1, Some((byte(b, pos) - b'0') as i64));
    }
    let num = if byte(b, pos) != 0 {
        Some(atoi_at(b, pos))
    } else {
        None
    };
    let mut p = pos;
    while is_digit(byte(b, p)) {
        p += 1;
    }
    (p, num)
}

/// Skip forward to the next digit (the C `numpos`).
fn numpos(b: &[u8], pos: isize) -> isize {
    let mut p = pos;
    while byte(b, p) != 0 && !is_digit(byte(b, p)) {
        p += 1;
    }
    p
}

/// First digit at or after `pos` (the C `hasdigit`).
fn hasdigit(b: &[u8], pos: isize) -> Option<isize> {
    let mut p = pos;
    while byte(b, p) != 0 {
        if is_digit(byte(b, p)) {
            return Some(p);
        }
        p += 1;
    }
    None
}

/// First table entry whose code is a prefix of the input at `pos`:
/// the position after the code and the name, or (None, None).
/// The name is only set on a match, like the C `resolve`.
fn resolve(table: Table, b: &[u8], pos: isize) -> (Option<isize>, Option<&'static str>) {
    if pos < 0 || pos as usize >= b.len() {
        // `R_STR_ISEMPTY`: an empty input never matches.
        return (None, None);
    }
    for &(code, name) in table {
        if starts_with(b, pos, code) {
            return (Some(pos + code.len() as isize), Some(name));
        }
    }
    (None, None)
}

/// Append at most `len` bytes from `pos` (the C `strbuf_append_n`:
/// nothing when `len` is out of 1..=255 or the input is shorter).
fn append_n(out: &mut String, b: &[u8], pos: isize, len: i64) {
    if len <= 0 || len > 255 || pos < 0 {
        return;
    }
    let pos = pos as usize;
    let len = len as usize;
    if pos.checked_add(len).is_some_and(|end| end <= b.len()) {
        out.push_str(&String::from_utf8_lossy(&b[pos..pos + len]));
    }
}

fn str_equals_n(b: &[u8], pos: isize, len: i64, cmp: &str) -> bool {
    len == cmp.len() as i64
        && pos >= 0
        && (pos as usize)
            .checked_add(len as usize)
            .is_some_and(|end| end <= b.len())
        && &b[pos as usize..pos as usize + len as usize] == cmp.as_bytes()
}

fn str_isnotempty_n(b: &[u8], pos: isize, len: i64) -> bool {
    len > 0 && byte(b, pos) != 0
}

fn remaining(b: &[u8], pos: isize) -> isize {
    if pos < 0 {
        b.len() as isize
    } else {
        b.len() as isize - pos
    }
}

fn lossy_from(b: &[u8], pos: isize) -> String {
    if pos < 0 || pos as usize >= b.len() {
        String::new()
    } else {
        String::from_utf8_lossy(&b[pos as usize..]).into_owned()
    }
}

fn find_subslice(b: &[u8], from: isize, pat: &[u8]) -> Option<isize> {
    if from < 0 || pat.is_empty() {
        return None;
    }
    let from = from as usize;
    if from >= b.len() {
        return None;
    }
    b[from..]
        .windows(pat.len())
        .position(|w| w == pat)
        .map(|i| (from + i) as isize)
}

fn find_byte(b: &[u8], from: isize, needle: u8) -> Option<isize> {
    if from < 0 {
        return None;
    }
    let from = from as usize;
    if from >= b.len() {
        return None;
    }
    b[from..]
        .iter()
        .position(|&c| c == needle)
        .map(|i| (from + i) as isize)
}

fn conformsto(c: u8) -> Option<&'static str> {
    Some(match c {
        b'A' => "AnyObject",
        b'B' => "BinaryFloatingPoint",
        b'C' => "Collection",
        b'D' => "Decodable",
        b'E' => "Encodable",
        b'F' => "FloatingPoint",
        b'G' => "RandomNumberGenerator",
        b'H' => "Hashable",
        b'I' => "IteratorProtocol",
        b'J' => "Numeric",
        b'K' => "BidirectionalCollection",
        b'L' => "Comparable",
        b'M' => "MutableCollection",
        b'N' => "RangeReplaceableCollection",
        b'O' => "Error",
        b'P' => "CaseIterable",
        b'Q' => "Equatable",
        b'R' => "RandomAccessCollection",
        b'S' => "StringProtocol",
        b'T' => "Sequence",
        b'U' => "UnsignedInteger",
        b'V' => "AdditiveArithmetic",
        b'X' => "RangeExpression",
        b'Y' => "RawRepresentable",
        b'Z' => "SignedInteger",
        b'e' => "Sendable",
        b'j' => "Identifiable",
        _ => return None,
    })
}

fn looks_valid(c: u8) -> bool {
    is_digit(c)
        || matches!(
            c,
            b'A' | b'C'
                | b'E'
                | b'F'
                | b'I'
                | b'M'
                | b'N'
                | b'O'
                | b'P'
                | b'S'
                | b'T'
                | b'V'
                | b'W'
                | b'f'
                | b'o'
                | b's'
                | b't'
                | b'v'
        )
}

/// The C `get_mangled_tail`: a suffix for a trailing accessor or
/// metadata marker. Only the `Fe` case advances the caller's
/// position (by 2).
fn get_mangled_tail(b: &[u8], pos: &mut isize) -> Option<&'static str> {
    let mut p = *pos;
    if byte(b, p + 1) == b'f' {
        p += 1;
    }
    match byte(b, p + 1) {
        b'T' => match byte(b, p + 2) {
            b'W' => Some("..witness.thunk"),
            b'w' => Some("..protocol.witness"),
            b'o' => Some("..objc.thunk"),
            _ => None,
        },
        b'W' => match byte(b, p + 2) {
            b'a' => Some("..protocol"),
            b'C' => Some("..enum.case"),
            _ => None,
        },
        b'F' => {
            if byte(b, p + 2) == b'e' {
                *pos += 2;
                Some("..extension")
            } else {
                None
            }
        }
        b's' => None,
        b'd' => Some("..deinit"),
        b'D' => Some("..deinit.deallocating"),
        b'N' => Some("..metadata.type"),
        b'M' => match byte(b, p + 2) {
            b'e' => Some("..override"),
            b'm' => Some("..metaclass"),
            b'n' => Some("..nominal.type.descriptor"),
            b'o' => Some("..metadata.base"),
            b'V' => Some("..method.descriptor"),
            b'u' => Some("..method.lookup"),
            b'a' => Some("..metadata.accessor"),
            b'L' => Some("..metadata.lazy"),
            _ => Some("..metadata"),
        },
        b'I' => Some("..interface"),
        b'V' => Some("..property.descriptor"),
        b'v' => match byte(b, p + 2) {
            b's' => Some("..setter"),
            b'g' => Some("..getter"),
            b'W' => Some("..willSet"),
            b'w' => Some("..didSet"),
            b'r' => Some("..read"),
            b'M' => Some("..modify"),
            _ => Some("..variable"),
        },
        b'E' | b'e' => Some("..extension"),
        b'A' => {
            if byte(b, p + 2) == b'i' {
                Some("..default.arg")
            } else {
                Some("..partial.apply")
            }
        }
        _ => None,
    }
}

/// The `repeat:` block of the `V` case in `my_swift_demangler`:
/// walks length-prefixed names, appending `.name` or `...tail`.
/// Returns true when the outer loop should move to its next
/// iteration, false when control falls through to `q += 1` and the
/// shared tail code. The C `goto repeat` from the shared tail code
/// re-enters here without resetting `n`, so `n` lives outside.
fn repeat_v(b: &[u8], q: &mut isize, out: &mut String, n: &mut i64, q_end: isize) -> bool {
    loop {
        let (qq, nn) = getnum(b, *q + 1);
        if byte(b, *q + 1) != 0
            && let Some(v) = nn
        {
            *n = v;
        }
        if str_isnotempty_n(b, qq, *n) {
            out.push('.');
            append_n(out, b, qq, *n);
        } else if *q < q_end && byte(b, *q) != 0 {
            out.push_str("...");
            out.push_str(&lossy_from(b, *q));
            *q += remaining(b, *q);
        }
        if *n == 0 {
            return true;
        }
        *q = qq + *n as isize;
        if *q >= q_end {
            return true;
        }
        if !is_digit(byte(b, *q)) {
            if hasdigit(b, *q).is_none() && byte(b, *q) == b'V' {
                out.push_str("...");
                out.push_str(&lossy_from(b, *q));
                *q += remaining(b, *q);
            } else if let Some(dig) = hasdigit(b, *q) {
                *q = dig;
            }
        }
        if is_digit(byte(b, *q)) {
            *q -= 1;
            continue;
        }
        return false;
    }
}

fn my_swift_demangler(s: &[u8]) -> Option<String> {
    let b = s;
    let q_end = b.len() as isize;
    let q_start = 0isize;

    // `So<N><name>C` (ObjC class import without the `$s` prefix).
    if starts_with(b, 0, "So") && ends_with(b, "C") {
        let len = atoi_at(b, 2);
        let mut p = 2isize;
        while is_digit(byte(b, p)) {
            p += 1;
        }
        let n = if len > 0 { len } else { remaining(b, p) as i64 };
        let mut name = String::from("__C.");
        append_n(&mut name, b, p, n);
        return Some(name);
    }

    let mut is_first = true;
    let mut is_generic = false;
    let mut is_retmode = false;
    let mut attr: Option<&'static str> = None;
    let mut attr2: Option<&'static str> = None;
    let mut p: isize = 0;
    let mut out = String::new();

    let trick = starts_with(b, 0, "s");
    let mut tail = get_mangled_tail(b, &mut p);
    if trick {
        if !is_digit(byte(b, p + 1)) {
            return None;
        }
        if byte(b, p + 1) != 0 && byte(b, p + 2) != 0 {
            let len = atoi_at(b, p + 1);
            if len > remaining(b, p + 2) as i64 {
                return None;
            }
        }
    } else {
        let skip = if tail.is_some() {
            1
        } else if byte(b, p) != 0 && byte(b, p + 1) != 0 {
            2
        } else {
            0
        };
        p += skip;
    }

    if !looks_valid(byte(b, p)) {
        return None;
    }
    if starts_with(b, p + 1, "SS") {
        out.push_str("Swift.String.init(");
        p += 3;
    }
    if starts_with(b, p, "vdv") {
        tail = Some("..field");
        p += 3;
    }
    if starts_with(b, p, "oFC") {
        tail = Some("..init.witnesstable");
        p += 4;
    }
    // The identifier scan starts at the first digit after the
    // prefix adjustments, like the C `q = numpos (p)`.
    let mut q = numpos(b, p);
    // Length-prefixed dotted identifiers (`9CryptoKit4P384O...`).
    // `len` is the outer variable the shared tail code also uses.
    let mut len: i64 = 1;
    let mut i = 0i64;
    while len != 0 && q < q_end {
        if byte(b, q) == b'P' {
            q += 1;
        }
        let (nq, nlen) = getnum(b, q);
        q = nq;
        if let Some(v) = nlen {
            len = v;
        }
        if len == 0 {
            break;
        }
        if str_equals_n(b, q, len, "ee") {
            out.push_str("Swift");
        } else {
            if i != 0 && !out.is_empty() {
                out.push('.');
            }
            let l = len.min(remaining(b, q) as i64);
            append_n(&mut out, b, q, l);
            len = l;
        }
        q += len as isize;
        i += 1;
    }
    if q > q_end {
        return None;
    }
    let (mut pp, na) = resolve(FLAGS, b, q);
    if let Some(n) = na {
        attr = Some(n);
    }
    if pp.is_none() && (byte(b, q) == b'U' || byte(b, q) == b'R') {
        let (mp, ma) = resolve(METAS, b, q);
        pp = mp;
        if let Some(n) = ma {
            attr = Some(n);
        }
        if attr.is_some() && byte(b, q) == b'R' {
            attr = None;
            q += 3;
        }
    }
    let mut p_opt = pp;

    // Shared tail state for the `moreitems` loop.
    let mut n_repeat: i64 = 0;
    let mut goto_repeat = false;

    if attr.is_some() {
        if starts_with(b, q, "sE") {
            q += 1;
        }
        let mut alen: i64 = 0;
        let (_, na) = resolve(TYPES, b, q);
        if let Some(n) = na {
            attr = Some(n);
        }
        let (nq, nlen) = getnum(b, q + 1);
        q = nq;
        if let Some(v) = nlen {
            alen = v;
        }
        let arg = if alen < remaining(b, q) as i64 {
            q + alen as isize
        } else {
            q
        };
        let (_, na2) = resolve(TYPES, b, arg);
        if let Some(n) = na2 {
            attr2 = Some(n);
        }
        if str_isnotempty_n(b, q, alen) {
            out.push('.');
            append_n(&mut out, b, q, alen);
        }
        if let Some(a) = attr
            && !a.is_empty()
        {
            out.push('.');
            out.push_str(a);
        }
        if let Some(a) = attr2
            && !a.is_empty()
        {
            out.push_str("__");
            out.push_str(a);
        }
        if byte(b, q) == b'_' {
            out.push_str(" -> ()");
        }
        q = arg;
    }

    // `moreitems`: function parameters, types and the tail.
    while q < q_end && q >= q_start {
        // The C `goto repeat` from the shared tail code re-enters
        // the `V` repeat block, skipping the switch.
        if goto_repeat {
            goto_repeat = false;
            if repeat_v(b, &mut q, &mut out, &mut n_repeat, q_end) {
                continue;
            }
            q += 1;
            if !tail_code(
                b,
                &mut q,
                &mut p_opt,
                &mut attr,
                &mut len,
                &mut is_first,
                &mut is_generic,
                &mut is_retmode,
                &mut out,
                q_end,
                &mut goto_repeat,
            ) {
                break;
            }
            continue;
        }
        if byte(b, q) == b'f' {
            q += 1;
        }
        // The switch on `*q`. `continue` skips the tail code.
        match byte(b, q) {
            b'A' => {
                if !is_digit(byte(b, q + 1)) {
                    q += 2;
                    out.push('.');
                    continue;
                }
                // Fall through to the `C`/`O` handling.
                if case_c_o(b, &mut q, &mut out, q_end) {
                    continue;
                }
            }
            b'C' | b'O' => {
                if case_c_o(b, &mut q, &mut out, q_end) {
                    continue;
                }
            }
            b'b' => {
                out.push_str("bool");
            }
            b's' => {
                let (qq, nn) = getnum(b, q + 1);
                let mut n = 0i64;
                if let Some(v) = nn {
                    n = v;
                }
                append_n(&mut out, b, qq, n);
                q = qq + n as isize + 1;
                continue;
            }
            b'u' => {
                if starts_with(b, q, "uRxs") {
                    let (qq, nn) = getnum(b, q + 4);
                    let mut n = 0i64;
                    if let Some(v) = nn {
                        n = v;
                    }
                    out.push_str("..");
                    append_n(&mut out, b, qq, n);
                    q = qq + n as isize + 1;
                    continue;
                }
            }
            b'S' => {
                if byte(b, q + 1) == b'1' {
                    q += 1;
                }
                match byte(b, q + 1) {
                    b'g' => {
                        out.push_str(&lossy_from(b, q));
                        q = q_end;
                    }
                    b'v' => {
                        if q + 2 < q_end {
                            q += 2;
                            let t2 = get_mangled_tail(b, &mut q);
                            if let Some(t) = t2 {
                                out.push_str(t);
                            } else {
                                out.push('.');
                                out.push_str(&lossy_from(b, q));
                                q = q_end;
                            }
                        } else {
                            out.push('.');
                            out.push_str(&lossy_from(b, q));
                            q = q_end;
                        }
                    }
                    b'0' => {
                        out.push_str(" (self) -> ()");
                        if let Some(a) = attr {
                            out.push_str(a);
                        }
                        q += 1;
                        p_opt = Some(q);
                        attr = Some("");
                    }
                    b'S' => {
                        out.push_str("__String");
                        q += 1;
                    }
                    b'_' if byte(b, q) != 0 && byte(b, q + 1) != 0 && byte(b, q + 2) != 0 => {
                        let (qq, nn) = getnum(b, q + 2);
                        let mut n = 0i64;
                        if let Some(v) = nn {
                            n = v;
                        }
                        out.push_str("..");
                        append_n(&mut out, b, qq, n);
                        q = qq + n as isize + 1;
                        continue;
                    }
                    _ => {}
                }
            }
            b'B' | b'T' | b'I' => {
                let (np, na) = resolve(TYPES, b, q);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
                if let Some(pp) = p_opt
                    && byte(b, pp) != 0
                    && is_digit(byte(b, pp + 1))
                {
                    p_opt = Some(pp - 1);
                }
            }
            b'F' => {
                out.push_str(" ()");
                let rpos = if remaining(b, q) > 2 { q + 3 } else { q_end };
                let (np, na) = resolve(TYPES, b, rpos);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
            }
            b'G' => {
                q += 2;
                if starts_with(b, q, "_V") {
                    q += 2;
                }
                let (np, na) = resolve(TYPES, b, q);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
            }
            b'V' => {
                let (np, na) = resolve(TYPES, b, q + 1);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
                if p_opt.is_none() {
                    n_repeat = 0;
                    if repeat_v(b, &mut q, &mut out, &mut n_repeat, q_end) {
                        continue;
                    }
                }
                q += 1;
            }
            b'_' => {
                let (np, na) = resolve(TYPES, b, q + 1);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
                if p_opt.is_none() {
                    let (qq, nn) = getnum(b, q + 1);
                    let mut n = 0i64;
                    if let Some(v) = nn {
                        n = v;
                    }
                    if str_isnotempty_n(b, qq, n) {
                        out.push('.');
                        append_n(&mut out, b, qq, n);
                    }
                    q = qq + n as isize;
                    if q >= q_end {
                        continue;
                    }
                    if is_digit(byte(b, q)) {
                        let (q2, n2) = getnum(b, q);
                        let mut m = 0i64;
                        if let Some(v) = n2 {
                            m = v;
                        }
                        if str_isnotempty_n(b, q2, m) {
                            out.push('.');
                            append_n(&mut out, b, q2, m);
                        }
                        q = q2 + m as isize;
                    } else if byte(b, q) != 0 {
                        out.push_str("...");
                        out.push_str(&lossy_from(b, q));
                        q += remaining(b, q);
                    }
                }
                q += 1;
            }
            _ => {
                let (np, na) = resolve(TYPES, b, q);
                p_opt = np;
                if let Some(n) = na {
                    attr = Some(n);
                }
            }
        }
        if !tail_code(
            b,
            &mut q,
            &mut p_opt,
            &mut attr,
            &mut len,
            &mut is_first,
            &mut is_generic,
            &mut is_retmode,
            &mut out,
            q_end,
            &mut goto_repeat,
        ) {
            break;
        }
    }

    // Dynamic prefixes for old-style manglings.
    if ends_with(b, "FTX") {
        out.insert_str(0, "dynamic variable ");
    } else if ends_with(b, "FTx") {
        out.insert_str(0, "dynamic key ");
    } else if ends_with(b, "FTI") {
        out.insert_str(0, "dynamic thunk ");
    } else if ends_with(b, "ivs") {
        out.insert_str(0, "setter ");
    } else if ends_with(b, "ivg") {
        out.insert_str(0, "getter ");
    }

    if !out.is_empty() {
        if let Some(t) = tail {
            out.push_str(t);
        }
        // `)(` becomes `__`, like the C post-pass.
        let mut fixed = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.find(")(") {
            fixed.push_str(&rest[..idx]);
            fixed.push_str("__");
            rest = &rest[idx + 2..];
        }
        fixed.push_str(rest);
        return Some(fixed);
    }
    None
}

/// The `C`/`O` cases of the `moreitems` switch (shared with the
/// `A` fall-through). Returns true when the loop should `continue`.
fn case_c_o(b: &[u8], q: &mut isize, out: &mut String, q_end: isize) -> bool {
    if !is_digit(byte(b, *q + 1)) && looks_valid(byte(b, *q + 1)) {
        if byte(b, *q + 1) == b'S' {
            if let Some(t) = conformsto(byte(b, *q + 2)) {
                out.push_str(".conformsto.");
                out.push_str(t);
            } else {
                out.push('.');
                out.push_str(&lossy_from(b, *q));
                *q = q_end;
                return true;
            }
        } else {
            let t = get_mangled_tail(b, q);
            if let Some(t) = t {
                out.push_str(t);
            } else {
                out.push('.');
            }
        }
        *q += 1;
        return true;
    }
    out.push('.');
    if is_digit(byte(b, *q + 1)) {
        let (qq, nn) = getnum(b, *q + 1);
        let mut n = 0i64;
        if let Some(v) = nn {
            n = v;
        }
        append_n(out, b, qq, n);
        *q = qq + n as isize;
        if *q >= q_end {
            return true;
        }
        if is_digit(byte(b, *q)) {
            out.push('.');
            let (q2, n2) = getnum(b, *q);
            let mut m = 0i64;
            if let Some(v) = n2 {
                m = v;
            }
            append_n(out, b, q2, m);
            *q = q2 + m as isize;
        }
        return true;
    }
    false
}

/// The shared code after the `moreitems` switch. Returns false when
/// the loop should `break`. Sets `goto_repeat` when the C code
/// jumps to the `repeat:` label.
#[allow(clippy::too_many_arguments)]
fn tail_code(
    b: &[u8],
    q: &mut isize,
    p_opt: &mut Option<isize>,
    attr: &mut Option<&'static str>,
    len: &mut i64,
    is_first: &mut bool,
    is_generic: &mut bool,
    is_retmode: &mut bool,
    out: &mut String,
    q_end: isize,
    goto_repeat: &mut bool,
) -> bool {
    if *q >= q_end {
        return false;
    }
    if let Some(pp) = *p_opt {
        let (nq, nlen) = getnum(b, pp);
        *q = nq;
        // `getnum` leaves `len` untouched when the byte is NUL,
        // like the C helper: the previous value survives.
        if let Some(v) = nlen {
            *len = v;
        }
        if *attr == Some("generic") {
            *is_generic = true;
        }
        if *len == 0 {
            if *is_retmode {
                if *q > q_end {
                    if let Some(a) = *attr {
                        out.push_str(" -> ");
                        out.push_str(a);
                    }
                    return false;
                }
                let rpos = if byte(b, *q) != 0 { *q + 1 } else { *q };
                let (np, na) = resolve(TYPES, b, rpos);
                *p_opt = np;
                if let Some(n) = na {
                    *attr = Some(n);
                }
                if let Some(a) = *attr {
                    out.push_str(" -> ");
                    out.push_str(a);
                }
                return false;
            }
            *is_retmode = true;
            *len = 1;
        }
        if *len > 256 {
            return false;
        }
        if *len <= (q_end - *q) as i64 && byte(b, *q + *len as isize) != 0 {
            if str_isnotempty_n(b, *q, *len) {
                if *is_first {
                    out.push_str(if *is_generic { "<" } else { ": " });
                    *is_first = false;
                }
                let is_last = remaining(b, *q + *len as isize) < 5;
                if let Some(a) = *attr {
                    out.push_str(a);
                    if !is_last {
                        out.push_str(", ");
                    }
                }
                if !str_equals_n(b, *q, *len, "_") {
                    append_n(out, b, *q, *len);
                    out.push_str(if *is_generic { ">" } else { "" });
                    *is_first = byte(b, *q) != b'_';
                    if *is_generic && !*is_first {
                        return false;
                    }
                } else {
                    out.push(')');
                }
            } else if let Some(a) = *attr {
                out.push_str(" -> ");
                out.push_str(a);
            }
        } else if let Some(a) = *attr {
            out.push_str(" -> ");
            out.push_str(a);
        }
        *q += *len as isize;
        *p_opt = Some(*q);
    } else {
        if *q >= q_end || byte(b, *q) == 0 {
            return true;
        }
        *q += 1;
        if let Some(n) = find_subslice(b, *q, b"__") {
            *q = n + 1;
        } else if let Some(n) = find_byte(b, *q, b'_') {
            *q = n + 1;
        } else if byte(b, *q) != 0 {
            if is_digit(byte(b, *q)) {
                *q -= 1;
                *goto_repeat = true;
            } else {
                out.push_str(&format!("(...{})", lossy_from(b, *q)));
                return false;
            }
        } else {
            *q += 1;
        }
    }
    true
}

fn demangle_swift_inner(s: &[u8]) -> Option<String> {
    let b = s;
    // `_TtCs<N><name>`: `_Tt` + class + Swift module + length-prefixed name.
    if starts_with(b, 0, "_TtCs") && is_digit(byte(b, 5)) {
        let len = atoi_at(b, 5);
        let mut p = 5isize;
        while is_digit(byte(b, p)) {
            p += 1;
        }
        if len > 0 && len <= remaining(b, p) as i64 {
            let mut name = String::from("Swift.");
            append_n(&mut name, b, p, len);
            return Some(name);
        }
    }
    // No libswiftCore / swift-demangle command in this port: the
    // internal demangler below is the `trylib=false` path.
    let os = 0isize;
    let mut hasdollar = byte(b, 0) == b'$';
    let mut pos = 0isize;
    if starts_with(b, 0, "_$") {
        hasdollar = true;
        pos += 2;
    }

    // `symbolic ...` and space-separated prefixed symbols recurse.
    if let Some(space) = find_byte(b, pos, b' ') {
        if is_digit(byte(b, space + 1)) {
            let mut again = b"$s".to_vec();
            again.extend_from_slice(&b[space as usize + 1..]);
            return demangle_swift_inner(&again);
        }
        let res = demangle_swift_inner(&b[space as usize + 1..]);
        if let Some(res) = res {
            if lossy_from(b, pos).contains("symbolic") {
                return Some(format!("symbolic {res}"));
            }
            return Some(res);
        }
    }

    // Strip linker prefixes.
    for pat in ["imp.", "reloc.", "__"] {
        if starts_with(b, pos, pat) {
            pos += pat.len() as isize;
        }
    }

    // `$s` or bare `s` Swift 5 body.
    let swift5_body: Option<isize> = if starts_with(b, pos, "$s") {
        Some(pos + 2)
    } else if byte(b, pos) == b's' && !starts_with(b, pos, "__T") && !starts_with(b, pos, "_T") {
        Some(pos + 1)
    } else {
        None
    };

    // `So<N><name>C`: ObjC class imports (`$sSo8UIButtonC`).
    if let Some(body) = swift5_body
        && starts_with(b, body, "So")
        && is_digit(byte(b, body + 2))
        && ends_with(b, "C")
    {
        let len = atoi_at(b, body + 2);
        let mut p = body + 2;
        while is_digit(byte(b, p)) {
            p += 1;
        }
        if len > 0 && len < remaining(b, p) as i64 {
            let mut name = String::from("__C.");
            append_n(&mut name, b, p, len);
            return Some(name);
        }
    }

    // Bare standard type abbreviations: `$sSi` -> `Swift.Int`.
    if let Some(body) = swift5_body {
        if byte(b, body) == b'S' && byte(b, body + 1) == 0 {
            return Some("Swift.String".to_string());
        }
        let (rest, aname) = resolve(TYPES, b, body);
        if let Some(a) = aname
            && let Some(r) = rest
            && r as usize >= b.len()
        {
            if let Some(stripped) = a.strip_prefix("Swift.") {
                let _ = stripped;
                return Some(a.to_string());
            }
            return Some(format!("Swift.{a}"));
        }
    }

    // Reject non-Swift symbols early.
    if byte(b, pos) != b's'
        && byte(b, pos) != b'T'
        && !starts_with(b, pos, "_T")
        && !starts_with(b, pos, "__T")
    {
        if !starts_with(b, pos, "$s") {
            match byte(b, pos) {
                b'S' | b'B' => {
                    let (_, aname) = resolve(TYPES, b, pos);
                    if let Some(a) = aname {
                        return Some(a.to_string());
                    }
                }
                _ => {}
            }
            if pos > os {
                pos -= 1;
            }
        }
    } else if starts_with(b, pos, "TIFF") {
        return None;
    }

    if b[pos.max(0) as usize..].contains(&b'\'') || find_byte(b, pos, b' ').is_some() {
        return None;
    }

    let res = my_swift_demangler(&b[pos.max(0) as usize..]);
    if res.is_none() && hasdollar {
        let mut s2 = pos;
        if byte(b, s2) == b'$' && byte(b, s2 + 1) != 0 && byte(b, s2 + 2) != 0 {
            s2 += 2;
        }
        return Some(format!("...{}", lossy_from(b, s2)));
    }
    res
}

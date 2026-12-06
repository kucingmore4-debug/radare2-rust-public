//! Itanium C++ name demangling, plus the flag-name form used for
//! function names in listings.

/// Demangle `name`, or return None when it is not a mangled name.
/// The result follows the demangled spelling the reference uses: the
/// `std::string` shorthand for the char specialization of
/// `std::basic_string`, and no space between a type and its closing
/// `>` (a space is kept between two closing `>`s).
pub fn demangle(name: &str) -> Option<String> {
    if !name.starts_with("_Z") && !name.starts_with("__Z") {
        return None;
    }
    let mangled = name
        .strip_prefix("__Z")
        .map(|s| format!("_Z{s}"))
        .unwrap_or_else(|| name.to_string());
    let demangled = cpp_demangle::Symbol::new(&mangled).ok()?.demangle().ok()?;
    if demangled == mangled {
        return None;
    }
    Some(normalize(&demangled))
}

fn normalize(demangled: &str) -> String {
    let mut out = demangled.replace(
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        "std::string",
    );
    // Collapse `X >` to `X>` when X is not `>` itself: a space is kept
    // between two closing `>`s, but not between a type and its `>`.
    let mut collapsed = String::with_capacity(out.len());
    let mut chars = out.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ' '
            && let Some(&'>') = chars.peek()
            && collapsed.chars().last().is_some_and(|p| p != '>')
        {
            continue;
        }
        collapsed.push(c);
    }
    out = collapsed;
    out
}

/// The listing form of a demangled name, mirroring the reference's
/// `r_name_filter_utf8`: letters, digits, `_`, `:` and `.` survive;
/// dash-like characters (`! " $ % ( ) , - / ; < > ? @ [ \ ] \` ~`
/// and space) become `_`; anything else (`* & + = # { } ^ | '` ...)
/// is dropped outright.
pub fn flag_name(demangled: &str) -> String {
    let mut out = String::with_capacity(demangled.len());
    for c in demangled.chars() {
        if c.is_alphanumeric() || c == ':' || c == '.' || c == '_' {
            out.push(c);
        } else if matches!(
            c,
            '!' | '"'
                | '$'
                | '%'
                | '('
                | ')'
                | ','
                | '-'
                | '/'
                | ';'
                | '<'
                | '>'
                | '?'
                | '@'
                | '['
                | '\\'
                | ']'
                | '`'
                | '~'
                | ' '
        ) {
            out.push('_');
        }
        // anything else is dropped
    }
    out
}

/// Split `s` at top-level `::` separators, ignoring `::` inside `<...>`.
fn split_top(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes[i + 1] == b':' => {
                parts.push(&s[start..i]);
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// For a demangled member function, the `method.`-style listing name:
/// `method.[destructor.|constructor.|const.]<scope>.<method+args+quals>`,
/// with the destructor qualifier taking precedence over constructor,
/// and constructor over const. Free functions return None.
pub fn method_name(demangled: &str) -> Option<String> {
    // Candidate split points, rightmost first: a `::` at angle depth 0
    // whose remainder is a method name followed by `(`.
    let bytes = demangled.as_bytes();
    let mut depth = 0i32;
    let mut splits = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes[i + 1] == b':' => splits.push(i),
            _ => {}
        }
        i += 1;
    }
    for &pos in splits.iter().rev() {
        let scope = &demangled[..pos];
        let rest = &demangled[pos + 2..];
        let Some((method, paren)) = method_head(rest) else {
            continue;
        };
        let Some(close) = matching_paren(rest, paren) else {
            continue;
        };
        let quals = rest[close + 1..].trim();
        let cls = split_top(scope).last().copied().unwrap_or("");
        let cls = cls.split('<').next().unwrap_or("");
        let qual = if method.starts_with('~') {
            "destructor."
        } else if method == cls {
            "constructor."
        } else if quals.split_whitespace().any(|w| w == "const") {
            "const."
        } else {
            ""
        };
        return Some(format!(
            "method.{qual}{}.{}",
            flag_name(scope),
            flag_name(rest)
        ));
    }
    None
}

/// The method name at the start of `rest`, and the index of the `(` that
/// opens its argument list. Handles `operator()` and `operator[]`, whose
/// brackets belong to the method name.
fn method_head(rest: &str) -> Option<(&str, usize)> {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    if bytes.first() == Some(&b'~') {
        i = 1;
    }
    if rest[i..].starts_with("operator") {
        let op_end = i + "operator".len();
        i = op_end;
        if rest[i..].starts_with("()") || rest[i..].starts_with("[]") {
            i += 2;
        } else {
            while i < bytes.len() && b"+-*/%=<>!&|^~,".contains(&bytes[i]) {
                i += 1;
            }
        }
        if i == op_end {
            return None;
        }
    } else {
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
    }
    let method = &rest[..i];
    if method == "~" || i >= bytes.len() || bytes[i] != b'(' {
        return None;
    }
    Some((method, i))
}

/// Index of the `)` matching the `(` at `open`.
fn matching_paren(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, &b) in s.as_bytes().iter().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// C++ classes, mirroring the reference's `classes_from_symbols`
// (libr/bin/bobj.c). The reference builds a class list from demangled
// symbols: a symbol proves a class when it is a constructor,
// destructor, thunk, vtable or typeinfo for it, and every method whose
// demangled name has a `Class::method(...)` scope joins that class.
// The class address is the first method's address (in symbol-table
// order); the reference then names the function there `class.<Class>`
// and every other method `method.<attrs>.<Class>.<method>`, where the
// method flag is only set when no flag with that name exists yet (a
// later D0 destructor collides with the D1/D2 method flag and keeps
// its `sym.<Class>.<mangled>` name instead).
// ---------------------------------------------------------------------------

/// Attribute bits for class methods, matching the reference's
/// `R_BIN_ATTR_*` values; `attr_names` renders them in bit order.
pub const ATTR_CONST: u64 = 1 << 16;
pub const ATTR_SYNTHETIC: u64 = 1 << 22;
pub const ATTR_CONSTRUCTOR: u64 = 1 << 26;
pub const ATTR_VOLATILE: u64 = 1 << 36;
pub const ATTR_DESTRUCTOR: u64 = 1 << 47;

/// Addresses of symbols that never return to their caller, for the
/// shadowed-start check: a call in the gap between two close
/// function starts only breaks the fall-through when its target is
/// noreturn (`bl std::terminate`, `bl exit`). Both defined symbols
/// and imports (whose address is their PLT stub) are included, since
/// a call in a shared object reaches an import through its stub.
/// The match is on the demangled base name (before the argument
/// list); the `std::__throw_*` family is matched by prefix.
pub fn noreturn_addrs<'a, I>(symbols: I) -> std::collections::HashSet<u64>
where
    I: IntoIterator<Item = (u64, &'a str)>,
{
    const NORETURN: &[&str] = &[
        "exit",
        "_exit",
        "_Exit",
        "abort",
        "quick_exit",
        "longjmp",
        "_longjmp",
        "siglongjmp",
        "std::terminate",
        "std::__terminate",
        "std::abort",
        "std::exit",
        "std::quick_exit",
        "std::_Exit",
        "std::rethrow_exception",
        "__cxa_throw",
        "__cxa_rethrow",
        "__cxa_pure_virtual",
        "__cxa_bad_cast",
        "__cxa_bad_typeid",
        "__cxa_call_unexpected",
        "__assert_fail",
        "__assert_perror",
        "__stack_chk_fail",
        "__fortify_fail",
    ];
    let mut out = std::collections::HashSet::new();
    for (addr, name) in symbols {
        if addr == 0 {
            continue;
        }
        // PLT import stubs are named `imp.<name>` (e.g. `imp.exit` at
        // 0x2416420 on arm64 libcocos); a `bl` to one is a call to the
        // import, so strip the prefix before matching. Round 67: the
        // `bl imp.exit` at 0x23007d8 was missed, so the strong
        // prologue at 0x23007dc was never a start.
        let name = name.strip_prefix("imp.").unwrap_or(name);
        let Some(dem) = demangle(name) else {
            // Unmangled C names (`exit`, `__cxa_throw`) match as-is.
            if NORETURN.contains(&name) {
                out.insert(addr);
            }
            continue;
        };
        let base = dem.split('(').next().unwrap_or(&dem);
        if NORETURN.contains(&base) || base.starts_with("std::__throw_") {
            out.insert(addr);
        }
    }
    out
}

pub fn attr_names(attrs: u64) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for (bit, name) in [
        (ATTR_CONST, "const"),
        (ATTR_SYNTHETIC, "synthetic"),
        (ATTR_CONSTRUCTOR, "constructor"),
        (ATTR_VOLATILE, "volatile"),
        (ATTR_DESTRUCTOR, "destructor"),
    ] {
        if attrs & bit != 0 {
            parts.push(name);
        }
    }
    parts.join(".")
}

/// A C++ class derived from demangled symbols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxxClass {
    /// Demangled class name, unfiltered.
    pub name: String,
    /// Address of the first method, in symbol-table order (0 when the
    /// class has no method with a nonzero address).
    pub addr: u64,
    pub methods: Vec<CxxMethod>,
}

/// One method of a [`CxxClass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxxMethod {
    pub addr: u64,
    /// Demangled method with arguments and qualifiers, unfiltered.
    pub method: String,
    /// Original (mangled) symbol name.
    pub mangled: String,
    /// Attribute bits ([`ATTR_CONST`], ...).
    pub attrs: u64,
}

struct MemberInfo {
    classname: String,
    method: Option<String>,
    attrs: u64,
    proves_class: bool,
}

/// Byte index of the `:` of the last top-level `::` at or before
/// `end`, ignoring `::` inside `<...>` (mirrors `cxx_last_scope`).
fn last_scope(name: &str, end: usize) -> Option<usize> {
    let bytes = name.as_bytes();
    let mut angles = 0i32;
    let mut p = end;
    while p > 0 {
        p -= 1;
        match bytes[p] {
            b'>' => angles += 1,
            b'<' if angles > 0 => angles -= 1,
            b':' if angles == 0 && p > 0 && bytes[p - 1] == b':' => return Some(p - 1),
            _ => {}
        }
    }
    None
}

/// Byte index of the `(` matching the final `)` (mirrors
/// `cxx_call_open`).
fn call_open(name: &str) -> Option<usize> {
    let bytes = name.as_bytes();
    let mut p = name.rfind(')')?;
    let mut depth = 1i32;
    while p > 0 {
        p -= 1;
        match bytes[p] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(p);
                }
            }
            _ => {}
        }
    }
    None
}

/// Split a demangled `Class::method(args)` name into its class and
/// method (mirrors `cxx_derive_name`).
fn derive_name(name: &str, open: usize, scope: usize) -> Option<(String, String, u64, bool)> {
    let bytes = name.as_bytes();
    let mut owner = scope;
    let mut angles = 0i32;
    let mut parens = 0i32;
    let mut brackets = 0i32;
    while owner > 0 {
        match bytes[owner - 1] {
            b'>' => angles += 1,
            b'<' if angles > 0 => angles -= 1,
            b')' => parens += 1,
            b'(' if parens > 0 => parens -= 1,
            b']' => brackets += 1,
            b'[' if brackets > 0 => brackets -= 1,
            b' ' | b'\t' if angles == 0 && parens == 0 && brackets == 0 => break,
            _ => {}
        }
        owner -= 1;
    }
    let classname = name.get(owner..scope)?.to_string();
    let method = name.get(scope + 2..)?.to_string();
    if classname.is_empty() || method.is_empty() {
        return None;
    }
    let owner_base = {
        let s = last_scope(&classname, classname.len())
            .map(|i| &classname[i + 2..])
            .unwrap_or(&classname);
        s.split('<')
            .next()
            .unwrap_or("")
            .split('[')
            .next()
            .unwrap_or("")
    };
    let method_base = name
        .get(scope + 2..open)?
        .split('[')
        .next()
        .unwrap_or("")
        .split('<')
        .next()
        .unwrap_or("");
    let mut attrs = 0u64;
    let mut proves = false;
    if owner_base == method_base {
        attrs |= ATTR_CONSTRUCTOR;
        proves = true;
    } else if method_base.starts_with('~') && owner_base == &method_base[1..] {
        attrs |= ATTR_DESTRUCTOR;
        proves = true;
    }
    Some((classname, method, attrs, proves))
}

/// Whether a `_ZTI`/`_ZTS` symbol names a class type (mirrors
/// `cxx_typeinfo_is_class`).
fn typeinfo_is_class(mangled: &str) -> bool {
    let mut name = mangled;
    for prefix in ["sym.imp.", "imp.", "reloc."] {
        if let Some(rest) = name.strip_prefix(prefix) {
            name = rest;
            break;
        }
    }
    if name.starts_with("__ZT") {
        // `__ZTI`/`__ZTS`: one leading underscore is skipped.
        name = &name[1..];
    }
    if !name.starts_with("_ZTI") && !name.starts_with("_ZTS") {
        return false;
    }
    let Some(c) = name.as_bytes().get(4) else {
        return false;
    };
    c.is_ascii_digit() || matches!(c, b'N' | b'S' | b'Z')
}

/// Derive the class membership of one mangled symbol (mirrors
/// `cxx_member_info`). Returns None when the symbol proves nothing
/// and names no method.
fn member_info(mangled: &str) -> Option<MemberInfo> {
    let demangled = demangle(mangled)?;
    let mut name = demangled.as_str();
    let mut attrs = 0u64;
    let mut proves = false;
    for prefix in [
        "non-virtual thunk to ",
        "virtual thunk to ",
        "covariant return thunk to ",
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            name = rest;
            attrs |= ATTR_SYNTHETIC;
            proves = true;
            break;
        }
    }
    for prefix in ["vtable for ", "VTT for "] {
        if let Some(rest) = name.strip_prefix(prefix)
            && !rest.is_empty()
            && !rest.starts_with("__cxxabiv1::")
        {
            return Some(MemberInfo {
                classname: rest.to_string(),
                method: None,
                attrs,
                proves_class: true,
            });
        } else if name.starts_with(prefix) {
            return None;
        }
    }
    for prefix in ["typeinfo for ", "typeinfo name for "] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if typeinfo_is_class(mangled) && !rest.is_empty() && !rest.starts_with("__cxxabiv1::") {
                return Some(MemberInfo {
                    classname: rest.to_string(),
                    method: None,
                    attrs,
                    proves_class: true,
                });
            }
            return None;
        }
    }
    let open = call_open(name)?;
    let close = name.rfind(')');
    if let Some(close) = close
        && name.get(close + 1..).is_some_and(|t| t.contains("::"))
    {
        return None;
    }
    let mut scope = last_scope(name, open)?;
    if let Some(conv) = name.find("operator ")
        && conv < scope
        && let Some(earlier) = last_scope(name, conv)
    {
        scope = earlier;
    }
    let (classname, method, dattrs, dproves) = derive_name(name, open, scope)?;
    attrs |= dattrs;
    proves = proves || dproves;
    if classname.contains("JNI") || method.contains("JNI") {
        proves = true;
    }
    if let Some(close) = close {
        let tail = &name[close + 1..];
        if tail.contains(" const") {
            attrs |= ATTR_CONST;
            proves = true;
        }
        if tail.contains(" volatile") {
            attrs |= ATTR_VOLATILE;
            proves = true;
        }
        if tail.contains(" &") {
            proves = true;
        }
    }
    Some(MemberInfo {
        classname,
        method: Some(method),
        attrs,
        proves_class: proves,
    })
}

/// Derive C++ classes from `(address, mangled name)` symbol pairs in
/// symbol-table order (mirrors `classes_from_symbols`).
pub fn classes_from_symbols(symbols: &[(u64, &str)]) -> Vec<CxxClass> {
    let mut classes: Vec<CxxClass> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut members: Vec<(u64, String, String, String, u64)> = Vec::new();
    for &(addr, mangled) in symbols {
        let Some(info) = member_info(mangled) else {
            continue;
        };
        if info.proves_class && !index.contains_key(&info.classname) {
            index.insert(info.classname.clone(), classes.len());
            classes.push(CxxClass {
                name: info.classname.clone(),
                addr: 0,
                methods: Vec::new(),
            });
        }
        if let Some(method) = info.method {
            members.push((
                addr,
                info.classname,
                method,
                mangled.to_string(),
                info.attrs,
            ));
        }
    }
    for (addr, classname, method, mangled, attrs) in members {
        let Some(&ci) = index.get(&classname) else {
            continue;
        };
        let class = &mut classes[ci];
        if class.addr == 0 {
            class.addr = addr;
        }
        if class
            .methods
            .iter()
            .any(|m| m.addr == addr && m.method == method)
        {
            continue;
        }
        class.methods.push(CxxMethod {
            addr,
            method,
            mangled,
            attrs,
        });
    }
    classes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_methods() {
        assert_eq!(
            demangle(
                "_ZNSt6vectorIiSaIiEE13_M_insert_auxEN9__gnu_cxx17__normal_iteratorIPiS1_EERKi"
            )
            .as_deref(),
            Some(
                "std::vector<int, std::allocator<int> >::_M_insert_aux(__gnu_cxx::__normal_iterator<int*, std::vector<int, std::allocator<int> > >, int const&)"
            )
        );
        assert_eq!(
            demangle("_ZNSt3mapIi11AchievementSt4lessIiESaISt4pairIKiS0_EEED2Ev").as_deref(),
            Some(
                "std::map<int, Achievement, std::less<int>, std::allocator<std::pair<int const, Achievement> > >::~map()"
            )
        );
    }

    #[test]
    fn string_shorthand_and_spacing() {
        assert_eq!(
            demangle("_ZNSt6vectorISsSaISsEE9push_backERKSs").as_deref(),
            Some(
                "std::vector<std::string, std::allocator<std::string> >::push_back(std::string const&)"
            )
        );
    }

    #[test]
    fn demangles_lambda_typeinfo_name() {
        let name = "_ZNSt6__ndk110__function6__funcIZ32_i_NSURLConnection__downloadLoopE3$_0NS_9allocatorIS2_EEFvNS_10shared_ptrIKN2mc14HttpConnectionEEEONS6_4DataEiEEE";
        let d = demangle(name);
        assert!(d.is_some(), "cpp_demangle failed on lambda $_0 name");
        assert!(d.unwrap().contains("__func"), "unexpected demangle");
    }

    #[test]
    fn plain_names_are_not_demangled() {
        assert_eq!(demangle("main"), None);
        assert_eq!(demangle("JNI_OnLoad"), None);
        assert_eq!(demangle("_Z"), None);
    }

    #[test]
    fn flag_name_drops_operators() {
        assert_eq!(
            flag_name("std::operator+<char>(std::string const&, char const*)"),
            "std::operator_char__std::string_const__char_const_"
        );
        assert_eq!(
            flag_name("std::vector<int, std::allocator<int> >::~vector()"),
            "std::vector_int__std::allocator_int___::_vector__"
        );
    }

    #[test]
    fn classes_from_methods() {
        // Symbols in table order: a vtable proves the class, the
        // constructor is the first method (so the class flag lands on
        // it), D1/D2 share an address and an entry, D0 is a separate
        // method with the same flag name.
        let syms: Vec<(u64, &str)> = vec![
            (0x1000, "_ZTV7MyClass"),
            (0x2000, "_ZN7MyClassC1Ev"),
            (0x2010, "_ZN7MyClassD1Ev"),
            (0x2010, "_ZN7MyClassD2Ev"),
            (0x2020, "_ZN7MyClassD0Ev"),
            (0x2030, "_ZN7MyClass3fooEi"),
            (0x2040, "_ZN7MyClass3barEv"),
        ];
        let classes = classes_from_symbols(&syms);
        assert_eq!(classes.len(), 1);
        let c = &classes[0];
        assert_eq!(c.name, "MyClass");
        assert_eq!(c.addr, 0x2000);
        assert_eq!(c.methods.len(), 5);
        assert_eq!(c.methods[0].method, "MyClass()");
        assert_eq!(c.methods[0].attrs, ATTR_CONSTRUCTOR);
        assert_eq!(c.methods[1].method, "~MyClass()");
        assert_eq!(c.methods[1].attrs, ATTR_DESTRUCTOR);
        assert_eq!(c.methods[2].method, "~MyClass()");
        assert_eq!(c.methods[2].addr, 0x2020);
        assert_eq!(c.methods[3].method, "foo(int)");
        assert_eq!(c.methods[4].method, "bar()");
        // A free function proves no class and joins none.
        let syms: Vec<(u64, &str)> = vec![(0x3000, "_Z3foov"), (0x3010, "_ZN5OtherC1Ev")];
        let classes = classes_from_symbols(&syms);
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].name, "Other");
        assert_eq!(classes[0].addr, 0x3010);
    }

    #[test]
    fn noreturn_addrs_matches_demangled_names() {
        let syms: Vec<(u64, &str)> = vec![
            (0x1000, "_ZSt9terminatev"),
            (0x1010, "exit"),
            (0x1020, "_ZN7MyClass3fooEv"),
            (0x1030, "__cxa_throw"),
            (0x1040, "_ZSt16__throw_bad_allocv"),
            (0x1050, "malloc"),
            (0x0, "_ZSt9terminatev"),
        ];
        let addrs = noreturn_addrs(syms);
        assert!(addrs.contains(&0x1000));
        assert!(addrs.contains(&0x1010));
        assert!(!addrs.contains(&0x1020));
        assert!(addrs.contains(&0x1030));
        assert!(addrs.contains(&0x1040));
        assert!(!addrs.contains(&0x1050));
        assert!(!addrs.contains(&0x0));
    }

    #[test]
    fn noreturn_addrs_matches_imp_prefixed_plt_stubs() {
        // Round 67: PLT stubs are named `imp.<name>`; a `bl` to one
        // is a call to the import, so `imp.exit` and `imp.abort`
        // are noreturn but `imp.malloc` is not.
        let syms: Vec<(u64, &str)> = vec![
            (0x1000, "imp.exit"),
            (0x1010, "imp.abort"),
            (0x1020, "imp.malloc"),
            (0x1030, "imp.__cxa_throw"),
        ];
        let addrs = noreturn_addrs(syms);
        assert!(addrs.contains(&0x1000));
        assert!(addrs.contains(&0x1010));
        assert!(!addrs.contains(&0x1020));
        assert!(addrs.contains(&0x1030));
    }

    #[test]
    fn classes_from_typeinfo_and_thunks() {
        let syms: Vec<(u64, &str)> = vec![
            (0x1000, "_ZTI7MyClass"),
            (0x2000, "_ZThn8_N7MyClass3fooEv"),
            (0x2010, "_ZN7MyClass3fooEv"),
        ];
        let classes = classes_from_symbols(&syms);
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].name, "MyClass");
        // The thunk proves the class; the first method is the thunk.
        assert_eq!(classes[0].addr, 0x2000);
        assert_eq!(classes[0].methods.len(), 2);
        assert_eq!(classes[0].methods[0].attrs & ATTR_SYNTHETIC, ATTR_SYNTHETIC);
    }

    #[test]
    fn flag_name_matches_reference_filter() {
        // Dash-like characters become `_`, operators are dropped.
        assert_eq!(
            flag_name("std::operator+<char>(std::string const&, char const*)"),
            "std::operator_char__std::string_const__char_const_"
        );
        assert_eq!(flag_name("a/b-c%d!e"), "a_b_c_d_e");
        assert_eq!(flag_name("a*b&c+d=e^f|g#h{i}j'k"), "abcdefghijk");
    }

    #[test]
    fn attr_names_join_in_bit_order() {
        assert_eq!(attr_names(ATTR_CONST | ATTR_DESTRUCTOR), "const.destructor");
        assert_eq!(
            attr_names(ATTR_SYNTHETIC | ATTR_CONSTRUCTOR),
            "synthetic.constructor"
        );
        assert_eq!(attr_names(0), "");
    }

    #[test]
    fn method_names() {
        assert_eq!(
            method_name("std::vector<int, std::allocator<int> >::~vector()").as_deref(),
            Some("method.destructor.std::vector_int__std::allocator_int___._vector__")
        );
        assert_eq!(
            method_name("std::vector<std::string, std::allocator<std::string> >::vector(unsigned long, std::string const&)").as_deref(),
            Some("method.constructor.std::vector_std::string__std::allocator_std::string___.vector_unsigned_long__std::string_const_")
        );
        assert_eq!(
            method_name("google::protobuf::EnumDescriptor::GetSourceLocation(google::protobuf::Descriptor const*) const").as_deref(),
            Some("method.const.google::protobuf::EnumDescriptor.GetSourceLocation_google::protobuf::Descriptor_const__const")
        );
        assert_eq!(
            method_name("std::vector<int, std::allocator<int> >::operator[](unsigned long)")
                .as_deref(),
            Some("method.std::vector_int__std::allocator_int___.operator___unsigned_long_")
        );
        assert_eq!(
            method_name("std::vector<int, std::allocator<int> >::operator()(unsigned long)")
                .as_deref(),
            Some("method.std::vector_int__std::allocator_int___.operator___unsigned_long_")
        );
        assert_eq!(
            method_name("std::vector<int, std::allocator<int> >::push_back(int const&)").as_deref(),
            Some("method.std::vector_int__std::allocator_int___.push_back_int_const_")
        );
        assert_eq!(
            method_name("std::map<int, Achievement, std::less<int>, std::allocator<std::pair<int const, Achievement> > >::~map()").as_deref(),
            Some("method.destructor.std::map_int__Achievement__std::less_int___std::allocator_std::pair_int_const__Achievement_____._map__")
        );
        assert_eq!(method_name("main"), None);
        assert_eq!(method_name("operator+(int, int)"), None);
        assert_eq!(
            method_name("std::vector<int, std::allocator<int> >::_M_insert_aux(__gnu_cxx::__normal_iterator<int*, std::vector<int, std::allocator<int> > >, int const&)").as_deref(),
            Some("method.std::vector_int__std::allocator_int___._M_insert_aux___gnu_cxx::__normal_iterator_int__std::vector_int__std::allocator_int_______int_const_")
        );
    }
}

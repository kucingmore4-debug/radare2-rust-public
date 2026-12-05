//! Microsoft Visual C++ name demangling (the `demangle_msvc` bin plugin).
//!
//! A recursive-descent demangler for the common MSVC mangling forms:
//! free and member functions, constructors, destructors, operators,
//! variables, templates, class/struct/union/enum types, pointers,
//! references, arrays and function pointers, with name and type
//! back-references. Forms outside this subset return `None`, matching
//! the reference demangler, which rejects them too (its `microsoft.c`
//! is far larger; notably member-function pointers, `??_R` RTTI names
//! other than the plain `?`-less form, and `??_C@_` string literals
//! are not covered here).

const MAX_DEPTH: usize = 256;

/// Qualified names parse in mangled order (innermost first); they
/// print outermost first.
fn rev_join(names: &[String]) -> String {
    names.iter().rev().cloned().collect::<Vec<_>>().join("::")
}

pub fn demangle_msvc(name: &str) -> Option<String> {
    if let Some(rest) = name.strip_prefix(".?") {
        return demangle_rtti(rest);
    }
    if !name.starts_with('?') {
        return None;
    }
    let mut p = Parser::new(name.as_bytes());
    let (text, _) = p.demangle_inner(1)?;
    Some(text)
}

/// The `.?` RTTI form: a storage-class letter and a type.
fn demangle_rtti(rest: &str) -> Option<String> {
    let mut p = Parser::new(rest.as_bytes());
    let storage = p.storage_class(p.peek()?)?;
    p.pos += 1;
    let ty = p.parse_type()?;
    let mut text = ty.text;
    if let Some(s) = storage {
        text.push(' ');
        text.push_str(s);
    }
    Some(text)
}

/// One parsed type: its rendered text, where an outer pointer or
/// reference marker goes for function-pointer types, and how many
/// mangled chars it consumed.
struct TypeOut {
    text: String,
    decl_pos: Option<usize>,
    len: usize,
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    depth: usize,
    abbr_names: Vec<String>,
    abbr_types: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self {
            s,
            pos: 0,
            depth: 0,
            abbr_names: Vec::new(),
            abbr_types: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn find(&self, needle: u8, from: usize) -> Option<usize> {
        self.s[from..]
            .iter()
            .position(|&b| b == needle)
            .map(|i| from + i)
    }

    fn starts_with(&self, pat: &[u8]) -> bool {
        self.s[self.pos..].starts_with(pat)
    }

    /// Full demangle of a name plus its encoding, starting at `start`
    /// (just past a leading `?`). Returns the text and the number of
    /// chars consumed, including the `@` that ends the name.
    fn demangle_inner(&mut self, start: usize) -> Option<(String, usize)> {
        self.pos = start;
        let (names, read_len) = self.parse_qualified_name()?;
        if names.is_empty() {
            return None;
        }
        let name = rev_join(&names);
        // One more char: the `@` that ends the qualified name.
        self.pos = start + read_len + 1;
        if self.starts_with(b"$$F") {
            self.pos += 3;
        }
        if self.starts_with(b"_") {
            self.pos += 1;
        }
        let c = self.peek()?;
        let text = if c == b'9' {
            self.pos += 1;
            format!("extern \"C\" {name}")
        } else if c.is_ascii_digit() {
            self.parse_data(name, c)?
        } else if c.is_ascii_alphabetic() || c == b'$' {
            self.parse_function(name)?
        } else {
            return None;
        };
        Some((text, self.pos - start))
    }

    /// The qualified name: components in mangled order, joined by the
    /// caller with `::`. On success `self.pos` is the `@` that ends
    /// the name, and the returned length is the name's read length
    /// (without that final `@`).
    fn parse_qualified_name(&mut self) -> Option<(Vec<String>, usize)> {
        if self.depth > MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_qualified_name_inner();
        self.depth -= 1;
        out
    }

    fn parse_qualified_name_inner(&mut self) -> Option<(Vec<String>, usize)> {
        let start = self.pos;
        let mut names: Vec<String> = Vec::new();
        let mut read_len = 0usize;
        // Whether the first component came from an operator code:
        // only then does a `constructor`/`~destructor` first component
        // get rewritten with the class name.
        let mut first_from_operator = false;
        if self.peek() == Some(b'?') {
            let op = self.parse_operator()?;
            read_len += self.pos - start;
            names.push(op);
            first_from_operator = true;
        }
        let mut prev = self.pos;
        let mut cur = self.find(b'@', prev);
        while let Some(c) = cur {
            let len = c - prev;
            if len == 0 {
                break;
            }
            let tmp = prev;
            if self.s[tmp] == b'?' && self.s.get(tmp + 1) == Some(&b'$') {
                self.pos = tmp + 2;
                let (tpl, used) = self.parse_template()?;
                let consumed = used + 2;
                names.push(tpl);
                read_len += consumed;
                prev = tmp + consumed;
                cur = self.find(b'@', prev);
                continue;
            }
            if self.s[tmp] == b'?' && self.s.get(tmp + 1) == Some(&b'Q') {
                self.pos = tmp + 2;
                let (nested, nested_len) = self.parse_qualified_name()?;
                // "?Q" plus the nested name plus its terminator.
                let consumed = nested_len + 3;
                names.push(format!("[{}]", nested.join("::")));
                read_len += consumed;
                // Past the nested name's terminator.
                self.pos = tmp + consumed;
                prev = self.pos;
                cur = self.find(b'@', prev);
                continue;
            }
            let anonymous = self.s[tmp] == b'?' && self.s.get(tmp + 1) == Some(&b'A');
            if self.s[tmp] == b'?' && !anonymous {
                read_len += 1;
                let mut num = None;
                let mut tmp2 = tmp + 1;
                if self.s.get(tmp2) != Some(&b'?') {
                    self.pos = tmp2;
                    let (n, used) = self.get_num()?;
                    num = Some(n);
                    tmp2 += used + 1;
                    read_len += used + 1;
                }
                self.pos = tmp2 + 1;
                let (demangled, used) = self.demangle_inner(self.pos)?;
                read_len += used + 1;
                let text = match num {
                    Some(n) => format!("`{demangled}'::`{n}'"),
                    None => format!("`{demangled}'"),
                };
                self.abbr_names.push(text.clone());
                names.push(text);
                break;
            }
            let backref = self.s[tmp].is_ascii_digit();
            let (text, comp_len) = if backref {
                let idx = (self.s[tmp] - b'0') as usize;
                (self.abbr_names.get(idx)?.clone(), 1)
            } else if anonymous {
                let text = "`anonymous namespace'".to_string();
                self.abbr_names.push(text.clone());
                (text, len)
            } else {
                let text = std::str::from_utf8(&self.s[tmp..tmp + len])
                    .ok()?
                    .to_string();
                self.abbr_names.push(text.clone());
                (text, len)
            };
            names.push(text);
            read_len += comp_len;
            if backref {
                if self.s.get(prev + 1) == Some(&b'@') {
                    prev = c;
                } else {
                    prev += 1;
                }
            } else {
                prev = c + 1;
                cur = self.find(b'@', c + 1);
                if cur.is_some() {
                    read_len += 1;
                }
            }
        }
        if first_from_operator && names.len() > 1 {
            let first = names[0].clone();
            let stripped = first
                .strip_prefix("~destructor")
                .map(|r| (true, r))
                .or_else(|| first.strip_prefix("constructor").map(|r| (false, r)));
            if let Some((tilde, rest)) = stripped {
                let klass = names[1].clone();
                names[0] = format!("{}{}{}", if tilde { "~" } else { "" }, klass, rest);
            }
        }
        self.pos = start + read_len;
        Some((names, read_len))
    }

    /// An operator code at `self.pos` (which must be `?`). Consumes
    /// `?X` or `?_XX` (and `?$...` templates) and returns the display
    /// string.
    fn parse_operator(&mut self) -> Option<String> {
        if self.peek() != Some(b'?') {
            return None;
        }
        self.pos += 1;
        let code = self.bump()?;
        let simple: Option<&str> = match code {
            b'0' => Some("constructor"),
            b'1' => Some("~destructor"),
            b'2' => Some("operator new"),
            b'3' => Some("operator delete"),
            b'4' => Some("operator="),
            b'5' => Some("operator>>"),
            b'6' => Some("operator<<"),
            b'7' => Some("operator!"),
            b'8' => Some("operator=="),
            b'9' => Some("operator!="),
            b'A' => Some("operator[]"),
            b'B' => Some("operator #{return_type}"),
            b'C' => Some("operator->"),
            b'D' => Some("operator*"),
            b'E' => Some("operator++"),
            b'F' => Some("operator--"),
            b'G' => Some("operator-"),
            b'H' => Some("operator+"),
            b'I' => Some("operator&"),
            b'J' => Some("operator->*"),
            b'K' => Some("operator/"),
            b'L' => Some("operator%"),
            b'M' => Some("operator<"),
            b'N' => Some("operator<="),
            b'O' => Some("operator>"),
            b'P' => Some("operator>="),
            b'Q' => Some("operator,"),
            b'R' => Some("operator()"),
            b'S' => Some("operator~"),
            b'T' => Some("operator^"),
            b'U' => Some("operator|"),
            b'V' => Some("operator&"),
            b'W' => Some("operator||"),
            b'X' => Some("operator*="),
            b'Y' => Some("operator+="),
            b'Z' => Some("operator-="),
            _ => None,
        };
        if let Some(text) = simple {
            return Some(text.to_string());
        }
        match code {
            b'$' => {
                let (tpl, _) = self.parse_template()?;
                Some(tpl)
            }
            b'_' => {
                let sub = self.bump()?;
                let text: &str = match sub {
                    b'0' => "operator/=",
                    b'1' => "operator%=",
                    b'2' => "operator>>=",
                    b'3' => "operator<<=",
                    b'4' => "operator&=",
                    b'5' => "operator|=",
                    b'6' => "operator^=",
                    b'7' => "`vftable'",
                    b'8' => "`vbtable'",
                    b'9' => "`vcall'",
                    b'A' => "typeof",
                    b'B' => "`local static guard'",
                    b'C' => "string",
                    b'D' => "`vbase dtor'",
                    b'E' => "`vector deleting dtor'",
                    b'G' => "`scalar deleting dtor'",
                    b'H' => "`vector ctor iterator'",
                    b'I' => "`vector dtor iterator'",
                    b'J' => "`vector vbase ctor iterator'",
                    b'L' => "`eh vector ctor iterator'",
                    b'M' => "`eh vector dtor iterator'",
                    b'N' => "`eh vector vbase ctor iterator'",
                    b'O' => "`copy ctor closure'",
                    b'S' => "`local vftable'",
                    b'T' => "`local vftable ctor closure'",
                    b'U' => "operator new[]",
                    b'V' => "operator delete[]",
                    b'X' => "`placement delete closure'",
                    b'Y' => "`placement delete[] closure'",
                    b'R' => {
                        return self.parse_rtti_operator();
                    }
                    b'_' => {
                        // User-defined literal `??__K<name>@`.
                        if self.peek() != Some(b'K') {
                            return None;
                        }
                        self.pos += 1;
                        let end = self.find(b'@', self.pos)?;
                        let suffix = std::str::from_utf8(&self.s[self.pos..end])
                            .ok()?
                            .to_string();
                        self.pos = end;
                        return Some(format!("operator \"\"{suffix}"));
                    }
                    _ => return None,
                };
                Some(text.to_string())
            }
            _ => None,
        }
    }

    /// `??_R0` to `??_R4` RTTI operators; `self.pos` is just past `??_R`.
    fn parse_rtti_operator(&mut self) -> Option<String> {
        let code = self.bump()?;
        match code {
            b'0' => {
                let text = if self.peek() == Some(b'?') {
                    self.pos += 1;
                    let storage = self.storage_class(self.peek()?)?;
                    self.pos += 1;
                    let ty = self.parse_type()?;
                    let mut t = ty.text;
                    if let Some(s) = storage {
                        t.push(' ');
                        t.push_str(s);
                    }
                    t
                } else {
                    self.parse_type()?.text
                };
                let glued = text.ends_with('*') || text.ends_with('&');
                Some(format!(
                    "{text}{}`RTTI Type Descriptor'",
                    if glued { "" } else { " " }
                ))
            }
            b'1' => {
                let mut parts = Vec::new();
                for _ in 0..4 {
                    let (n, _) = self.get_num()?;
                    parts.push(n);
                }
                Some(format!(
                    "`RTTI Base Class Descriptor at ({}, {}, {}, {})'",
                    parts[0], parts[1], parts[2], parts[3]
                ))
            }
            b'2' => Some("`RTTI Base Class Array'".to_string()),
            b'3' => Some("`RTTI Class Hierarchy Descriptor'".to_string()),
            b'4' => Some("`RTTI Complete Object Locator'".to_string()),
            _ => None,
        }
    }

    /// A template at `self.pos` (just past `?$`). Returns the text
    /// and chars consumed, not counting the `?$` prefix.
    fn parse_template(&mut self) -> Option<(String, usize)> {
        if self.depth > MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_template_inner();
        self.depth -= 1;
        out
    }

    fn parse_template_inner(&mut self) -> Option<(String, usize)> {
        let start = self.pos;
        let name = if self.peek() == Some(b'?') {
            self.parse_operator()?
        } else {
            let end = self.find(b'@', self.pos)?;
            let text = std::str::from_utf8(&self.s[self.pos..end])
                .ok()?
                .to_string();
            self.pos = end + 1;
            text
        };
        // Template arguments have their own back-reference tables.
        let saved_names = std::mem::take(&mut self.abbr_names);
        let saved_types = std::mem::take(&mut self.abbr_types);
        self.abbr_names.push(name.clone());
        let mut args: Vec<String> = Vec::new();
        let has_args = self.peek() != Some(b'@');
        while self.peek() != Some(b'@') {
            if self.peek().is_none() {
                self.abbr_names = saved_names;
                self.abbr_types = saved_types;
                return None;
            }
            // Empty parameter packs `$$V` and `$$Z` print nothing.
            if self.starts_with(b"$$V") || self.starts_with(b"$$Z") {
                self.pos += 3;
                continue;
            }
            let ty = match self.parse_type() {
                Some(t) => t,
                None => {
                    self.abbr_names = saved_names;
                    self.abbr_types = saved_types;
                    return None;
                }
            };
            if !ty.text.is_empty() {
                args.push(ty.text);
            }
        }
        if self.peek() != Some(b'@') {
            self.abbr_names = saved_names;
            self.abbr_types = saved_types;
            return None;
        }
        self.pos += 1;
        let mut text = name;
        if has_args {
            text.push('<');
            text.push_str(&args.join(", "));
            text.push('>');
        }
        let used = self.pos - start;
        self.abbr_names = saved_names;
        self.abbr_types = saved_types;
        self.abbr_names.push(text.clone());
        Some((text, used))
    }

    /// A mangled number: single `0`-`8` is value+1, `9` is 10, an
    /// `A`-`P` run is base-16 terminated by `@`, `?` negates.
    /// Returns the decimal text and chars consumed.
    fn get_num(&mut self) -> Option<(String, usize)> {
        let start = self.pos;
        if self.peek() == Some(b'?') {
            self.pos += 1;
            let (n, _) = self.get_num()?;
            return Some((format!("-{n}"), self.pos - start));
        }
        match self.peek()? {
            b'0'..=b'8' => {
                let v = self.bump().unwrap() - b'0' + 1;
                Some((v.to_string(), 1))
            }
            b'9' => {
                self.pos += 1;
                Some(("10".to_string(), 1))
            }
            b'A'..=b'P' => {
                let mut ret: u32 = 0;
                while let Some(c) = self.peek() {
                    if !(b'A'..=b'P').contains(&c) {
                        break;
                    }
                    ret = ret.wrapping_mul(16).wrapping_add((c - b'A') as u32);
                    self.pos += 1;
                }
                if self.peek() != Some(b'@') {
                    return None;
                }
                self.pos += 1;
                Some((ret.to_string(), self.pos - start))
            }
            _ => None,
        }
    }

    /// Storage class letter: `A` none, `B`/`J` const, `C`/`G`/`K`
    /// volatile, `D`/`H`/`L` const volatile.
    fn storage_class(&self, c: u8) -> Option<Option<&'static str>> {
        match c {
            b'A' => Some(None),
            b'B' | b'J' => Some(Some("const")),
            b'C' | b'G' | b'K' => Some(Some("volatile")),
            b'D' | b'H' | b'L' => Some(Some("const volatile")),
            _ => None,
        }
    }

    /// Calling convention letter.
    fn calling_conv(&self, c: u8) -> Option<&'static str> {
        match c {
            b'A' => Some("__cdecl"),
            b'B' => Some("__cdecl __declspec(dllexport)"),
            b'C' => Some("__pascal"),
            b'D' => Some("__pascal __declspec(dllexport)"),
            b'E' => Some("__thiscall"),
            b'F' => Some("__thiscall __declspec(dllexport)"),
            b'G' => Some("__stdcall"),
            b'H' => Some("__stdcall __declspec(dllexport)"),
            b'I' => Some("__fastcall"),
            b'J' => Some("__fastcall __declspec(dllexport)"),
            b'K' => Some("default (none given)"),
            b'L' => Some("default (none given) __declspec(dllexport)"),
            b'M' => Some("__clrcall"),
            _ => None,
        }
    }

    /// Pointer modifier letter: `E` __ptr64 (hidden), `F`
    /// __unaligned, `G` `&`, `H` `&&`, `I` __restrict. Returns
    /// (left, right, consumed).
    fn ptr_modifier(&mut self) -> (Option<&'static str>, Option<&'static str>) {
        match self.peek() {
            Some(b'E') => {
                self.pos += 1;
                (Some(""), Some(""))
            }
            Some(b'F') => {
                self.pos += 1;
                (Some("__unaligned "), None)
            }
            Some(b'G') => {
                self.pos += 1;
                (Some(""), Some(" &"))
            }
            Some(b'H') => {
                self.pos += 1;
                (Some(""), Some(" &&"))
            }
            Some(b'I') => {
                self.pos += 1;
                (Some(""), Some(" __restrict"))
            }
            _ => (None, None),
        }
    }

    fn cv_bits(storage: Option<&str>) -> u32 {
        match storage {
            Some("const") => 1,
            Some("volatile") => 2,
            Some("const volatile") => 3,
            _ => 0,
        }
    }

    /// One type at `self.pos`.
    fn parse_type(&mut self) -> Option<TypeOut> {
        if self.depth > MAX_DEPTH {
            return None;
        }
        self.depth += 1;
        let out = self.parse_type_inner();
        self.depth -= 1;
        out
    }

    fn parse_type_inner(&mut self) -> Option<TypeOut> {
        let start = self.pos;
        let one = |text: &str, p: &mut Self| -> Option<TypeOut> {
            p.pos += 1;
            Some(TypeOut {
                text: text.to_string(),
                decl_pos: None,
                len: p.pos - start,
            })
        };
        match self.peek()? {
            b'C' => one("signed char", self),
            b'D' => one("char", self),
            b'E' => one("unsigned char", self),
            b'F' => one("short", self),
            b'G' => one("unsigned short", self),
            b'H' => one("int", self),
            b'I' => one("unsigned int", self),
            b'J' => one("long", self),
            b'K' => one("unsigned long", self),
            b'M' => one("float", self),
            b'N' => one("double", self),
            b'O' => one("long double", self),
            b'X' => one("void", self),
            b'Z' => one("varargs ...", self),
            b'_' => {
                self.pos += 1;
                let text = match self.bump()? {
                    b'J' => "__int64",
                    b'K' => "unsigned __int64",
                    b'P' => "auto",
                    b'T' => "decltype(auto)",
                    b'Z' => "long double(64 bit precision)",
                    b'W' => "wchar_t",
                    b'N' => "bool",
                    b'Q' => "char8_t",
                    b'S' => "char16_t",
                    b'U' => "char32_t",
                    _ => return None,
                };
                Some(TypeOut {
                    text: text.to_string(),
                    decl_pos: None,
                    len: self.pos - start,
                })
            }
            b'V' => {
                self.pos += 1;
                self.user_type("class ", 1)
            }
            b'U' => {
                self.pos += 1;
                self.user_type("struct ", 1)
            }
            b'T' => {
                self.pos += 1;
                self.user_type("union ", 1)
            }
            b'W' => {
                self.pos += 1;
                if self.peek() != Some(b'4') {
                    return None;
                }
                self.pos += 1;
                self.user_type("enum ", 2)
            }
            b'P' => {
                self.pos += 1;
                self.parse_pointer("*")
            }
            b'Q' => {
                self.pos += 1;
                self.parse_pointer("*const")
            }
            b'R' => {
                self.pos += 1;
                self.parse_pointer("*volatile")
            }
            b'S' => {
                self.pos += 1;
                self.parse_pointer("*const volatile")
            }
            b'A' => {
                self.pos += 1;
                self.parse_pointer("&")
            }
            b'B' => {
                self.pos += 1;
                self.parse_pointer("& volatile")
            }
            b'$' => self.parse_dollar(),
            _ => None,
        }
    }

    /// `V`/`U`/`T`/`W4` followed by a qualified name. `self.pos` is
    /// just past the kind letter(s); `kind_len` is 1, or 2 for enums.
    fn user_type(&mut self, prefix: &str, kind_len: usize) -> Option<TypeOut> {
        let kind_start = self.pos - kind_len;
        let (names, _) = self.parse_qualified_name()?;
        // One more char: the `@` that ends the name.
        if self.peek() != Some(b'@') {
            return None;
        }
        self.pos += 1;
        Some(TypeOut {
            text: format!("{prefix}{}", rev_join(&names)),
            decl_pos: None,
            len: self.pos - kind_start,
        })
    }

    /// A pointer or reference at `self.pos`, just past `P`/`Q`/`R`/
    /// `S`/`A`/`B`. `pointer_str` is the declarator (`*`, `&`, ...).
    fn parse_pointer(&mut self, pointer_str: &str) -> Option<TypeOut> {
        if let Some(c) = self.peek()
            && c.is_ascii_digit()
        {
            self.pos += 1;
            if c == b'6' || c == b'7' {
                return self.parse_function_ptr(Some(pointer_str));
            }
            if c == b'8' || c == b'9' {
                // Member function pointers fail in the reference.
                return None;
            }
        }
        self.parse_type_modifier(pointer_str)
    }

    /// The `$$` type forms.
    fn parse_dollar(&mut self) -> Option<TypeOut> {
        let start = self.pos;
        self.pos += 1;
        if self.peek() != Some(b'$') {
            return None;
        }
        self.pos += 1;
        let code = self.bump()?;
        match code {
            b'A' => {
                if self.peek() == Some(b'6') {
                    self.pos += 1;
                    self.parse_function_ptr(None)
                } else {
                    self.parse_pointer("*")
                }
            }
            b'B' | b'C' => self.parse_type_modifier(""),
            b'F' => self.parse_pointer("*"),
            b'Q' => self.parse_type_modifier("&&"),
            b'R' => self.parse_type_modifier("&& volatile"),
            b'T' => Some(TypeOut {
                text: "std::nullptr_t".to_string(),
                decl_pos: None,
                len: self.pos - start,
            }),
            b'V' | b'Z' => Some(TypeOut {
                text: String::new(),
                decl_pos: None,
                len: self.pos - start,
            }),
            _ => None,
        }
    }

    /// Pointer/reference modifiers plus the pointee type.
    fn parse_type_modifier(&mut self, pointer_str: &str) -> Option<TypeOut> {
        let start = self.pos;
        if self.starts_with(b"$0") {
            self.pos += 3;
        }
        let (mod_left, mod_right) = self.ptr_modifier();
        if self.peek() == Some(b'$') {
            // C++/CLI handles (`^`, `%`, pin_ptr) are not covered.
            return None;
        }
        let (mod2_left, mod2_right) = self.ptr_modifier();
        let storage = self.storage_class(self.peek()?)?;
        self.pos += 1;
        let mut modifier = String::new();
        if let Some(s) = storage {
            modifier.push_str(s);
            modifier.push(' ');
        }
        if let Some(left) = mod2_left {
            modifier.push_str(left);
        }
        let is_array = self.peek() == Some(b'Y');
        let suffix = if is_array {
            self.pos += 1;
            let (count, _) = self.get_num()?;
            let count: usize = count.parse().ok()?;
            let mut dims = String::new();
            for _ in 0..count {
                let (d, _) = self.get_num()?;
                dims.push_str(&format!("[{d}]"));
            }
            format!(" ({}{}){}", modifier, pointer_str, dims)
        } else {
            let mut s = format!(
                " {}{}{}{}",
                modifier,
                mod_left.unwrap_or(""),
                pointer_str,
                mod2_right.unwrap_or("")
            );
            if pointer_str.is_empty() {
                while s.ends_with(' ') {
                    s.pop();
                }
            }
            s
        };
        let base = self.parse_type()?;
        let mut text;
        let mut decl_pos = None;
        if let Some(decl) = base.decl_pos
            && !is_array
        {
            text = String::new();
            text.push_str(&base.text[..decl]);
            text.push_str(&suffix);
            decl_pos = Some(text.len());
            text.push_str(&base.text[decl..]);
            if let Some(right) = mod_right {
                text.push_str(right);
            }
            return Some(TypeOut {
                text,
                decl_pos,
                len: self.pos - start,
            });
        }
        text = base.text;
        text.push_str(&suffix);
        if let Some(right) = mod_right {
            text.push_str(right);
        }
        Some(TypeOut {
            text,
            decl_pos,
            len: self.pos - start,
        })
    }

    /// A function pointer (`P6`/`P7`, or `$$A6`): calling convention,
    /// return type, args. `pointer_str` is `Some("*")` for a pointer
    /// to the function, `None` for a bare function type.
    fn parse_function_ptr(&mut self, pointer_str: Option<&str>) -> Option<TypeOut> {
        let start = self.pos;
        let cc = self.calling_conv(self.peek()?)?;
        self.pos += 1;
        let mut storage = None;
        if self.peek() == Some(b'?') {
            self.pos += 1;
            storage = self.storage_class(self.peek()?)?;
            self.pos += 1;
        }
        let ret = self.parse_type()?;
        let args = self.parse_args()?;
        let mut text = ret.text;
        if let Some(s) = storage {
            text.push(' ');
            text.push_str(s);
        }
        let decl_pos = match pointer_str {
            Some(ptr) => {
                text.push_str(&format!(" ({cc} {ptr}"));
                let d = text.len();
                text.push(')');
                Some(d)
            }
            None => {
                text.push(' ');
                text.push_str(cc);
                None
            }
        };
        text.push_str(&args);
        Some(TypeOut {
            text,
            decl_pos,
            len: self.pos - start,
        })
    }

    /// Function arguments up to `Z`, as `(...)`.
    fn parse_args(&mut self) -> Option<String> {
        let mut out = String::from("(");
        let mut prev_len = 0usize;
        loop {
            let c = self.peek()?;
            if c == b'Z' {
                break;
            }
            if c == b'@' {
                self.pos += 1;
                continue;
            }
            if prev_len != 0 {
                out.push_str(", ");
            }
            match self.parse_type() {
                Some(ty) => {
                    let enc_len = ty.len;
                    if enc_len > 1 {
                        self.abbr_types.push(ty.text.clone());
                    }
                    out.push_str(&ty.text);
                    if ty.text == "void" {
                        break;
                    }
                    prev_len = enc_len;
                }
                None => {
                    if c.is_ascii_digit() {
                        let idx = (c - b'0') as usize;
                        let ty = self.abbr_types.get(idx)?.clone();
                        out.push_str(&ty);
                        self.pos += 1;
                        prev_len = 1;
                    } else {
                        return None;
                    }
                }
            }
        }
        while self.peek() == Some(b'@') {
            self.pos += 1;
        }
        if self.peek() != Some(b'Z') {
            return None;
        }
        self.pos += 1;
        out.push(')');
        Some(out)
    }

    /// A data symbol: kind digit `0`-`7` at `self.pos`, `name` already
    /// demangled.
    fn parse_data(&mut self, name: String, kind: u8) -> Option<String> {
        match kind {
            b'0'..=b'5' => {
                self.pos += 1;
                let type_start = self.pos;
                let ty = self.parse_type()?;
                let type_len = self.pos - type_start;
                let (mod_left, mod_right) = self.ptr_modifier();
                let mut storage = self.storage_class(self.peek()?)?;
                self.pos += 1;
                let mut ty_text = ty.text;
                let type_first = self.s[type_start];
                if matches!(type_first, b'P' | b'Q' | b'R' | b'S' | b'A' | b'B')
                    && storage.is_some()
                {
                    // The trailing qualifiers are the pointee's; merge
                    // them into the type and re-parse it.
                    let enc = &self.s[type_start..type_start + type_len];
                    let mut p = 1;
                    while matches!(enc.get(p), Some(b'E') | Some(b'F') | Some(b'I')) {
                        p += 1;
                    }
                    if p < enc.len()
                        && matches!(enc[p], b'A'..=b'D')
                        && enc.get(p + 1) != Some(&b'Y')
                    {
                        let pointee = self.storage_class(enc[p]);
                        let merged = b'A'
                            + (Self::cv_bits(pointee.flatten()) | Self::cv_bits(storage)) as u8;
                        if merged != enc[p] {
                            let mut patched = enc.to_vec();
                            patched[p] = merged;
                            let mut sub = Parser::new(&patched);
                            sub.abbr_names = self.abbr_names.clone();
                            sub.abbr_types = self.abbr_types.clone();
                            if let Some(reparsed) = sub.parse_type() {
                                ty_text = reparsed.text;
                            }
                        }
                    }
                    storage = None;
                }
                let mut left = String::new();
                if let Some(l) = mod_left {
                    left.push_str(l);
                }
                left.push_str(&ty_text);
                if let Some(s) = storage {
                    left.push(' ');
                    left.push_str(s);
                }
                if let Some(r) = mod_right {
                    left.push_str(r);
                }
                let access = match kind {
                    b'0' => "private: static ",
                    b'1' => "protected: static ",
                    b'2' => "public: static ",
                    _ => "",
                };
                let glued = left.ends_with('*') || left.ends_with('&');
                let text = format!("{access}{left}{}{name}", if glued { "" } else { " " });
                Some(text)
            }
            b'6' | b'7' => {
                self.pos += 1;
                let (mod_left, mod_right) = self.ptr_modifier();
                let storage = self.storage_class(self.peek()?)?;
                self.pos += 1;
                let mut right = String::new();
                if self.peek() != Some(b'@') {
                    let (n1, _) = self.parse_qualified_name()?;
                    let n1 = rev_join(&n1);
                    if self.pos < self.s.len() && self.s.get(self.pos + 1) != Some(&b'@') {
                        self.pos += 1;
                        let (n2, _) = self.parse_qualified_name()?;
                        let n2 = rev_join(&n2);
                        right = format!("{{for `{n1}'s `{n2}'}}");
                    } else {
                        right = format!("{{for `{n1}'}}");
                    }
                }
                let mut left = String::new();
                if let Some(s) = storage {
                    left.push_str(s);
                }
                if let Some(l) = mod_left {
                    left.push_str(l);
                }
                if let Some(r) = mod_right {
                    left.push_str(r);
                }
                let glued = left.ends_with('*') || left.ends_with('&');
                let text = format!("{left}{}{name}{right}", if glued { "" } else { " " });
                Some(text)
            }
            _ => None,
        }
    }

    /// A function symbol: access/kind letter at `self.pos`, `name`
    /// already demangled.
    fn parse_function(&mut self, name: String) -> Option<String> {
        if self.starts_with(b"$$F") {
            self.pos += 3;
        }
        if self.starts_with(b"$B") {
            return None;
        }
        let (access, implicit_this, mut thunk_right) = match self.peek()? {
            b'A' | b'B' => ("private:", true, String::new()),
            b'C' | b'D' => ("private: static", false, String::new()),
            b'E' | b'F' => ("private: virtual", true, String::new()),
            b'G' | b'H' => ("[thunk]: private: virtual", true, String::new()),
            b'I' | b'J' => ("protected:", true, String::new()),
            b'K' | b'L' => ("protected: static", false, String::new()),
            b'M' | b'N' => ("protected: virtual", true, String::new()),
            b'O' | b'P' => ("[thunk]: protected: virtual", true, String::new()),
            b'Q' | b'R' => ("public:", true, String::new()),
            b'S' | b'T' => ("public: static", false, String::new()),
            b'U' | b'V' => ("public: virtual", true, String::new()),
            b'W' | b'X' => ("[thunk]: public: virtual", true, String::new()),
            b'Y' | b'Z' => ("", false, String::new()),
            _ => return None,
        };
        let kind = self.peek().unwrap();
        self.pos += 1;
        if matches!(kind, b'G' | b'H' | b'O' | b'P' | b'W' | b'X') {
            let (n, _) = self.get_num()?;
            thunk_right = format!("`adjustor{{{n}}}'");
        }
        if self.peek() == Some(b'E') {
            self.pos += 1;
        }
        if self.peek() == Some(b'$') {
            self.pos += 2;
        }
        let mut memb_access = None;
        if implicit_this {
            memb_access = self.storage_class(self.peek()?)?;
            self.pos += 1;
        }
        let cc = self.calling_conv(self.peek()?)?;
        self.pos += 1;
        let mut ret_storage = None;
        if self.peek() == Some(b'?') {
            self.pos += 1;
            ret_storage = self.storage_class(self.peek()?)?;
            self.pos += 1;
        }
        let mut ret = None;
        if self.peek() == Some(b'@') {
            self.pos += 1;
        } else {
            let ty = self.parse_type()?;
            ret = Some(ty.text);
        }
        let args = self.parse_args()?;
        let mut text = String::new();
        if !access.is_empty() {
            text.push_str(access);
            text.push(' ');
        }
        if let Some(r) = &ret {
            text.push_str(r);
            text.push(' ');
        }
        if let Some(s) = ret_storage {
            text.push_str(s);
            text.push(' ');
        }
        text.push_str(cc);
        text.push(' ');
        text.push_str(&name);
        text.push_str(&thunk_right);
        text.push_str(&args);
        if let Some(m) = memb_access {
            text.push(' ');
            text.push_str(m);
        }
        if let Some(r) = &ret
            && text.contains("#{return_type}")
        {
            text = text.replace("#{return_type}", r);
        }
        Some(text)
    }
}

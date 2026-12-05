//! Python `.pyc` byte-compiled files: marshal stream parsing.
//!
//! Faithful port of the reference `libr/bin/format/pyc/marshal.c`,
//! `pyc.c` and `pyc_magic.c` (version table in `pyc_magic.rs`).
//! Only the shape the reference exposes is kept: one section and one
//! function symbol per code object, named by its dotted path, plus
//! the entry point (the module code object's code start).
//!
//! Two reference behaviours are reproduced deliberately, not fixed:
//!
//! * Python 3.11 removed `co_nlocals` from the marshalled code
//!   object and added `co_qualname` / `co_exceptiontable`, but the
//!   reference still reads six `u32` header fields, so its parse
//!   desyncs and a 3.11+ file yields no sections or symbols. This
//!   port reads the same six fields, so it agrees with the
//!   reference on 3.11+ files (info only, no sections/symbols).
//!   Proper 3.11+ support is future work, not parity.
//! * Object payloads other than strings and code objects are not
//!   surfaced in `BinFile`; only their byte consumption (which keeps
//!   the stream in sync) and their NULL-vs-object distinction (which
//!   decides dict termination and code-object child presence) are
//!   reproduced.

use std::cell::Cell;
use std::collections::HashSet;
use std::rc::Rc;

use r2io::Perm;
use r2util::Endian;

use crate::error::{Error, Result};
use crate::parse::BinFile;
use crate::pyc_magic::pyc_version;
use crate::strings::extract_strings;
use crate::types::{Arch, BinFormat, BinInfo, Section, Symbol, SymbolBind, SymbolKind};

/// Marshal type byte that marks a reference-counted object: the
/// object is entered in the refs table before it is parsed.
const FLAG_REF: u8 = 0x80;
/// Maximum marshal nesting, from the reference (`PYC_MAX_DEPTH`).
const MAX_DEPTH: usize = 512;
/// Longest dotted code-object name the reference keeps
/// (`R_BIN_SIZEOF_STRINGS`).
const MAX_NAME: usize = 512;
/// `ST32_MAX`: sizes at or above this are rejected by the reference.
const MAX_SIZE: u32 = 0x7fff_ffff;

/// Magic numbers whose code objects use the old `TYPE_CODE_v0` tag.
const CODE_V0_MAGICS: &[u32] = &[0x0094_9494, 0x0099_be2a, 0x0099_be3a, 0x0099_9901];

/// What flavour of string an object holds. The reference accepts a
/// code-object name only when it is ASCII, interned or a plain
/// string — never unicode — so the flavour is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrFlavor {
    Ascii,
    Interned,
    Str,
    Unicode,
}

/// Object payloads are parsed only to keep the stream in sync and
/// to tell NULL from a real object; they are not surfaced in
/// `BinFile`, so the fields are intentionally never read.
#[allow(dead_code)]
#[derive(Debug)]
enum PycKind {
    None,
    Bool(bool),
    Int(String),
    Bytes { flavor: StrFlavor, data: Vec<u8> },
    Tuple(Vec<Rc<PycObj>>),
    List(Vec<Rc<PycObj>>),
    Dict(Vec<Rc<PycObj>>),
    Set(Vec<Rc<PycObj>>),
    Code(Box<CodeObj>),
    Ellipsis,
}

/// A parsed marshal object. `height` is the nesting below this
/// object, used by the reference to bound `TYPE_REF` expansion.
#[derive(Debug)]
struct PycObj {
    kind: PycKind,
    height: Cell<usize>,
}

impl PycObj {
    fn new(kind: PycKind) -> Self {
        PycObj {
            kind,
            height: Cell::new(0),
        }
    }
}

/// A code object: only the fields the section/symbol walk reads are
/// kept. `name` and `consts` are `None` when their parse returned
/// NULL (a `TYPE_NULL` byte, an unknown type, a bad ref, or a depth
/// abort), mirroring the reference's NULL child pointers. `argcount`
/// and `kwonlyargcount` are parsed for stream position but never
/// surfaced.
#[allow(dead_code)]
#[derive(Debug)]
struct CodeObj {
    argcount: u32,
    kwonlyargcount: u32,
    name: Option<Rc<PycObj>>,
    consts: Option<Rc<PycObj>>,
    start_offset: u64,
    end_offset: u64,
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    magic: u32,
    refs: Vec<Rc<PycObj>>,
    interned: Vec<Vec<u8>>,
    depth: usize,
    deepest: usize,
    too_deep: bool,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], magic: u32) -> Self {
        Parser {
            data,
            pos: 0,
            magic,
            refs: Vec::new(),
            interned: Vec::new(),
            depth: 0,
            deepest: 0,
            too_deep: false,
        }
    }

    fn u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }

    fn i64(&mut self) -> Option<i64> {
        let b = self.data.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn f64(&mut self) -> Option<f64> {
        let b = self.data.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Read `n` bytes, or `None` when fewer remain. The reference
    /// (`get_bytes`) also rejects sizes at or above `ST32_MAX`.
    fn bytes(&mut self, n: usize) -> Option<Vec<u8>> {
        if n >= MAX_SIZE as usize {
            return None;
        }
        let b = self.data.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(b.to_vec())
    }

    fn get_object(&mut self) -> Option<Rc<PycObj>> {
        if self.too_deep {
            return None;
        }
        if self.depth >= MAX_DEPTH {
            self.too_deep = true;
            return None;
        }
        let saved_deepest = self.deepest;
        self.depth += 1;
        self.deepest = self.depth;
        let ret = self.get_object_at_depth();
        if let Some(obj) = &ret {
            obj.height.set(self.deepest.saturating_sub(self.depth));
        }
        self.deepest = self.deepest.max(saved_deepest);
        self.depth -= 1;
        if self.too_deep {
            return None;
        }
        ret
    }

    fn get_ref_object(&mut self) -> Option<Rc<PycObj>> {
        let index = self.u32()? as usize;
        if index >= self.refs.len() {
            return None;
        }
        let obj = self.refs[index].clone();
        // The levels nested in the referenced object count for the
        // limit too.
        let deepest = self.depth + obj.height.get();
        if deepest > MAX_DEPTH {
            self.too_deep = true;
            return None;
        }
        self.deepest = self.deepest.max(deepest);
        Some(obj)
    }

    fn get_object_at_depth(&mut self) -> Option<Rc<PycObj>> {
        let code = self.u8()?;
        let flag = code & FLAG_REF != 0;
        let ty = code & !FLAG_REF;
        let mut ref_idx = None;
        if flag {
            self.refs.push(Rc::new(PycObj::new(PycKind::None)));
            ref_idx = Some(self.refs.len() - 1);
        }
        let mut ret: Option<Rc<PycObj>> = match ty {
            0x30 => return None, // TYPE_NULL
            b'T' => Some(Rc::new(PycObj::new(PycKind::Bool(true)))),
            b'F' => Some(Rc::new(PycObj::new(PycKind::Bool(false)))),
            b'N' => Some(Rc::new(PycObj::new(PycKind::None))),
            b'r' => return self.get_ref_object(),
            b')' => self.get_small_tuple(),
            b'(' => self.get_tuple(),
            b's' => self.get_string(),
            b'C' => self
                .get_code_object(false)
                .map(|c| Rc::new(PycObj::new(PycKind::Code(Box::new(c))))),
            b'c' => self
                .get_code_object(false)
                .map(|c| Rc::new(PycObj::new(PycKind::Code(Box::new(c))))),
            b'i' => self.get_int(),
            b'A' => self.get_ascii(true),
            b'z' => self.get_short_ascii(false),
            b'a' => self.get_ascii(false),
            b'Z' => self.get_short_ascii(true),
            b'I' => self.get_int64(),
            b't' => self.get_interned(),
            b'R' => self.get_stringref(),
            b'f' => self.get_float(),
            b'g' => self.get_binary_float(),
            b'x' => self.get_complex(),
            b'y' => self.get_binary_complex(),
            b'[' => self.get_list(),
            b'l' => self.get_long(),
            b'u' => self.get_unicode(),
            b'{' => Some(self.get_dict()),
            b'<' | b'>' => self.get_set(),
            b'S' | b'.' => Some(Rc::new(PycObj::new(PycKind::Ellipsis))),
            b'?' => return None, // TYPE_UNKNOWN
            0 => None,
            _ => return None,
        };
        if let (Some(obj), Some(idx)) = (&ret, ref_idx) {
            self.refs[idx] = obj.clone();
        }
        if ret.is_none() {
            // A failed read becomes a None object, entered in the
            // refs table like any other object.
            let none = Rc::new(PycObj::new(PycKind::None));
            self.refs.push(none.clone());
            ret = Some(none);
        }
        ret
    }

    fn get_array(&mut self, size: u32) -> Option<Vec<Rc<PycObj>>> {
        let mut items = Vec::new();
        for _ in 0..size {
            let item = self.get_object()?;
            items.push(item);
        }
        Some(items)
    }

    fn get_small_tuple(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u8()?;
        let items = self.get_array(n as u32)?;
        Some(Rc::new(PycObj::new(PycKind::Tuple(items))))
    }

    fn get_tuple(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if n >= MAX_SIZE {
            return None;
        }
        let items = self.get_array(n)?;
        Some(Rc::new(PycObj::new(PycKind::Tuple(items))))
    }

    fn get_list(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if n >= MAX_SIZE {
            return None;
        }
        let items = self.get_array(n)?;
        Some(Rc::new(PycObj::new(PycKind::List(items))))
    }

    fn get_set(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if !(1..MAX_SIZE).contains(&n) {
            return None;
        }
        let items = self.get_array(n)?;
        Some(Rc::new(PycObj::new(PycKind::Set(items))))
    }

    fn get_dict(&mut self) -> Rc<PycObj> {
        let mut items = Vec::new();
        while let Some(key) = self.get_object() {
            items.push(key);
            let Some(val) = self.get_object() else {
                break;
            };
            items.push(val);
        }
        Rc::new(PycObj::new(PycKind::Dict(items)))
    }

    fn get_string(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if n >= MAX_SIZE {
            return None;
        }
        let data = self.bytes(n as usize)?;
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Str,
            data,
        })))
    }

    fn get_unicode(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if n > MAX_SIZE {
            return None;
        }
        let data = self.bytes(n as usize)?;
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Unicode,
            data,
        })))
    }

    fn get_interned(&mut self) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        if n > MAX_SIZE {
            return None;
        }
        let data = self.bytes(n as usize)?;
        self.interned.push(data.clone());
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Interned,
            data,
        })))
    }

    fn get_ascii_generic(&mut self, size: u32, interned: bool) -> Option<Rc<PycObj>> {
        let data = self.bytes(size as usize)?;
        if interned {
            self.interned.push(data.clone());
            return Some(Rc::new(PycObj::new(PycKind::Bytes {
                flavor: StrFlavor::Interned,
                data,
            })));
        }
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Ascii,
            data,
        })))
    }

    fn get_ascii(&mut self, interned: bool) -> Option<Rc<PycObj>> {
        let n = self.u32()?;
        self.get_ascii_generic(n, interned)
    }

    fn get_short_ascii(&mut self, interned: bool) -> Option<Rc<PycObj>> {
        let n = self.u8()?;
        self.get_ascii_generic(n as u32, interned)
    }

    fn get_stringref(&mut self) -> Option<Rc<PycObj>> {
        let n = self.i32()?;
        if n < 0 || n as usize >= self.interned.len() {
            return None;
        }
        let data = self.interned[n as usize].clone();
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Interned,
            data,
        })))
    }

    fn get_int(&mut self) -> Option<Rc<PycObj>> {
        let i = self.i32()?;
        Some(Rc::new(PycObj::new(PycKind::Int(i.to_string()))))
    }

    fn get_int64(&mut self) -> Option<Rc<PycObj>> {
        let i = self.i64()?;
        Some(Rc::new(PycObj::new(PycKind::Int(i.to_string()))))
    }

    /// Longs are base-2**15 digits; the reference renders them as
    /// hex, so this does too (the value is never surfaced, only the
    /// byte consumption and the NULL conditions matter).
    fn get_long(&mut self) -> Option<Rc<PycObj>> {
        let mut ndigits = self.i32()?;
        let neg = ndigits < 0;
        if neg {
            ndigits = -ndigits;
        }
        if ndigits == 0 {
            return Some(Rc::new(PycObj::new(PycKind::Int("0x0".into()))));
        }
        if !(1..=10).contains(&ndigits) {
            return None;
        }
        let mut tmp: u32 = 0;
        let mut left = 0usize;
        let mut hex = String::new();
        for _ in 0..ndigits {
            let n = self.u16()? as u32;
            tmp |= n << left;
            left += 15;
            while left >= 4 {
                hex.push(char::from_digit(tmp & 0xf, 16).unwrap_or('0'));
                tmp >>= 4;
                left -= 4;
            }
        }
        if tmp != 0 {
            hex.push(char::from_digit(tmp & 0xf, 16).unwrap_or('0'));
        }
        let mut out: String = hex.chars().rev().collect();
        out.insert_str(0, "0x");
        if neg {
            out.insert(0, '-');
        }
        Some(Rc::new(PycObj::new(PycKind::Int(out))))
    }

    fn get_float(&mut self) -> Option<Rc<PycObj>> {
        // The reference does not check the length read for errors:
        // a short length byte yields an empty string object.
        let n = self.u8().unwrap_or(0);
        let data = self.bytes(n as usize)?;
        Some(Rc::new(PycObj::new(PycKind::Bytes {
            flavor: StrFlavor::Str,
            data,
        })))
    }

    fn get_binary_float(&mut self) -> Option<Rc<PycObj>> {
        let f = self.f64()?;
        Some(Rc::new(PycObj::new(PycKind::Int(format!("{f}")))))
    }

    fn get_complex(&mut self) -> Option<Rc<PycObj>> {
        let mut error = false;
        let n1: i32 = if self.magic & 0xffff <= 62061 {
            match self.u8() {
                Some(v) => v as i32,
                None => {
                    error = true;
                    0
                }
            }
        } else {
            match self.i32() {
                Some(v) => v,
                None => {
                    error = true;
                    0
                }
            }
        };
        if error || n1 < 1 || n1 >= MAX_SIZE as i32 {
            return None;
        }
        let s1 = self.bytes(n1 as usize)?;
        let n2: i32 = if self.magic & 0xffff <= 62061 {
            match self.u8() {
                Some(v) => v as i32,
                None => {
                    error = true;
                    0
                }
            }
        } else {
            match self.i32() {
                Some(v) => v,
                None => {
                    error = true;
                    0
                }
            }
        };
        if error || n2 < 1 || n2 >= MAX_SIZE as i32 {
            return None;
        }
        let s2 = self.bytes(n2 as usize)?;
        let text = format!(
            "{}+{}j",
            String::from_utf8_lossy(&s1),
            String::from_utf8_lossy(&s2)
        );
        Some(Rc::new(PycObj::new(PycKind::Int(text))))
    }

    fn get_binary_complex(&mut self) -> Option<Rc<PycObj>> {
        let a = self.f64()?;
        let b = self.f64()?;
        Some(Rc::new(PycObj::new(PycKind::Int(format!("{a}+{b}j")))))
    }
}

/// PEP 440-ish version compare, ported from the reference
/// `py_version_cmp` / `septype` / `py_vint_diff` in `pyc_magic.c`.
/// Returns the sign of `va - vb`, or `Err` when either side is
/// unparsable (a missing number or an unknown separator).
fn py_version_cmp(va: &str, vb: &str) -> std::result::Result<i32, ()> {
    let va = va.as_bytes();
    let vb = vb.as_bytes();
    let mut ia = if va.first() == Some(&b'v') { 1 } else { 0 };
    let mut ib = if vb.first() == Some(&b'v') { 1 } else { 0 };
    let mut err = false;
    let diff = vint_diff(va, &mut ia, vb, &mut ib, &mut err);
    if diff != 0 || err {
        return Ok(diff);
    }
    loop {
        let sepa = septype(va, &mut ia, &mut err);
        let sepb = septype(vb, &mut ib, &mut err);
        if err {
            return Ok(-1);
        }
        let diff = sepa - sepb;
        if diff != 0 || sepa == Sep::End as i32 {
            return Ok(diff);
        }
        let diff = vint_diff(va, &mut ia, vb, &mut ib, &mut err);
        if diff != 0 || err {
            return Ok(diff);
        }
    }
}

/// Separator precedence, in order: `3.0` (END) > `3.0a1`.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Sep {
    Invalid = -1,
    Alpha = 0,
    Beta = 1,
    Rc = 2,
    End = 3,
    Dot = 4,
}

/// Parse an ASCII integer at `*i`, returning (value, digits read).
/// Like `strtol`, a missing number reads zero digits.
fn parse_int(s: &[u8], i: usize) -> (i64, usize) {
    let mut j = i;
    let mut v: i64 = 0;
    while j < s.len() && s[j].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((s[j] - b'0') as i64);
        j += 1;
    }
    (v, j - i)
}

fn septype(s: &[u8], i: &mut usize, err: &mut bool) -> i32 {
    if *i >= s.len() {
        return Sep::End as i32;
    }
    match s[*i] {
        b'.' => {
            *i += 1;
            let (n, used) = parse_int(s, *i);
            if n == 0 {
                // `.0` is special: `3.0.1 != 3.1`, but `3.0 == 3`.
                let mut j = *i + used;
                let ret = septype(s, &mut j, err);
                if *err || ret != Sep::Dot as i32 {
                    *i = j;
                    return ret;
                }
            }
            Sep::Dot as i32
        }
        b'a' => {
            *i += 1;
            Sep::Alpha as i32
        }
        b'b' => {
            *i += 1;
            Sep::Beta as i32
        }
        b'r' => {
            *i += 1;
            if *i >= s.len() || s[*i] != b'c' {
                *err = true;
                return Sep::Invalid as i32;
            }
            *i += 1;
            Sep::Rc as i32
        }
        b'c' => {
            *i += 1;
            Sep::Rc as i32
        }
        _ => {
            *err = true;
            Sep::Invalid as i32
        }
    }
}

fn vint_diff(a: &[u8], ia: &mut usize, b: &[u8], ib: &mut usize, err: &mut bool) -> i32 {
    let (ma, na) = parse_int(a, *ia);
    let (mb, nb) = parse_int(b, *ib);
    if na == 0 || nb == 0 {
        *err = true;
        return -1;
    }
    *ia += na;
    *ib += nb;
    (ma - mb) as i32
}

/// `magic_int_within`: true when `lower <= ver <= upper`. Returns
/// (within, errored); on a compare error the reference reports
/// "not within" and flags the error, which aborts the code object.
fn version_within(ver: &str, lower: &str, upper: &str) -> (bool, bool) {
    let mut errored = false;
    let cu = match py_version_cmp(ver, upper) {
        Ok(d) => d,
        Err(()) => {
            errored = true;
            -1
        }
    };
    if cu > 0 {
        return (false, errored);
    }
    let cl = match py_version_cmp(ver, lower) {
        Ok(d) => d,
        Err(()) => {
            errored = true;
            -1
        }
    };
    if cl < 0 {
        return (false, errored);
    }
    (true, errored)
}

impl<'a> Parser<'a> {
    /// Direct header-field read: resets `error` on success, sets it
    /// on a short read, like the reference's `get_ut16`.
    fn read_u16(&mut self, error: &mut bool) -> u32 {
        match self.u16() {
            Some(v) => {
                *error = false;
                v as u32
            }
            None => {
                *error = true;
                0
            }
        }
    }

    /// Direct header-field read, like the reference's `get_ut32`.
    fn read_u32(&mut self, error: &mut bool) -> u32 {
        match self.u32() {
            Some(v) => {
                *error = false;
                v
            }
            None => {
                *error = true;
                0
            }
        }
    }

    /// Read one code-object header. `light` stops after the header
    /// fields, for entry-point detection (the reference passes a
    /// NULL refs table for that path, which makes `get_code_object`
    /// return early with just `start_offset`).
    fn get_code_object(&mut self, light: bool) -> Option<CodeObj> {
        let ver = pyc_version(self.magic)?;
        let (v10_to_12, e) = version_within(ver, "1.0.1", "1.2");
        let mut error = e;
        let (v13_to_22, e) = version_within(ver, "1.3b1", "2.2a1");
        error |= e;
        let (v11_to_14, e) = version_within(ver, "1.0.1", "1.4");
        error |= e;
        let (v15_to_22, e) = version_within(ver, "1.5a1", "2.2a1");
        error |= e;
        let (v13_to_20, e) = version_within(ver, "1.3b1", "2.0b1");
        error |= e;
        let has_posonly = match py_version_cmp(ver, "v3.8.0a4") {
            Ok(d) => d > 0,
            Err(()) => {
                error = true;
                false
            }
        };
        if error {
            return None;
        }
        // Each direct read resets `error`, exactly like the
        // reference's `get_ut16`/`get_ut32` (which clear the flag
        // before reading); a skipped read leaves it untouched.
        let argcount = if v13_to_22 {
            self.read_u16(&mut error)
        } else if v10_to_12 {
            0
        } else {
            self.read_u32(&mut error)
        };
        let _posonly = if has_posonly {
            self.read_u32(&mut error)
        } else {
            0
        };
        let kwonlyargcount =
            if (3020 < (self.magic & 0xffff)) && ((self.magic & 0xffff) < 20121) && !v11_to_14 {
                self.read_u32(&mut error)
            } else {
                0
            };
        let _nlocals = if v13_to_22 {
            self.read_u16(&mut error)
        } else if v10_to_12 {
            0
        } else {
            self.read_u32(&mut error)
        };
        let _stacksize = if v15_to_22 {
            self.read_u16(&mut error)
        } else if v11_to_14 || v10_to_12 {
            0
        } else {
            self.read_u32(&mut error)
        };
        let _flags = if v13_to_22 {
            self.read_u16(&mut error)
        } else if v10_to_12 {
            0
        } else {
            self.read_u32(&mut error)
        };

        // To help disassembly: 1 byte for the type tag and 4 for
        // the code-string length.
        let start_offset = self.pos as u64 + 5;
        if light {
            return Some(CodeObj {
                argcount,
                kwonlyargcount,
                name: None,
                consts: None,
                start_offset,
                end_offset: start_offset,
            });
        }

        let _code = self.get_object();
        let end_offset = self.pos as u64;
        let consts = self.get_object();
        let _names = self.get_object();
        let _varnames = if v10_to_12 { None } else { self.get_object() };
        let (_freevars, _cellvars) = if v10_to_12 || v13_to_20 {
            (None, None)
        } else {
            (self.get_object(), self.get_object())
        };
        let _filename = self.get_object();
        let name = self.get_object();
        let _firstlineno = if v15_to_22 {
            self.read_u16(&mut error)
        } else if v11_to_14 {
            0
        } else {
            self.read_u32(&mut error)
        };
        let _lnotab = if v11_to_14 { None } else { self.get_object() };
        if error {
            return None;
        }
        Some(CodeObj {
            argcount,
            kwonlyargcount,
            name,
            consts,
            start_offset,
            end_offset,
        })
    }
}

/// Whether the byte at a header offset starts a code object, as in
/// the reference `pyc_is_code`.
fn is_code_byte(b: u8, magic: u32) -> bool {
    if CODE_V0_MAGICS.contains(&magic) && (b & !FLAG_REF) == b'C' {
        return true;
    }
    (b & !FLAG_REF) == b'c'
}

/// The reference `get_code_object_addr`: the code bytes' start
/// offset of the code object just past the type byte at `at`.
fn code_object_addr(data: &[u8], magic: u32, at: usize) -> u64 {
    let mut p = Parser::new(data, magic);
    p.pos = at;
    p.get_code_object(true).map(|c| c.start_offset).unwrap_or(0)
}

/// The reference `get_entrypoint`: scan the header offsets 0x8,
/// 0xc, 0x10 for a code tag. Returns (entry point, code-object
/// offset); the entry is the code bytes' start, or the tag offset
/// itself when that start is 0.
fn get_entrypoint(data: &[u8], magic: u32) -> (u64, u64) {
    for addr in [0x8usize, 0xc, 0x10] {
        let Some(&b) = data.get(addr) else {
            continue;
        };
        if is_code_byte(b, magic) {
            let result = code_object_addr(data, magic, addr + 1);
            let entry = if result == 0 { addr as u64 } else { result };
            return (entry, addr as u64);
        }
    }
    (0, 0)
}

/// Section/symbol collection from the parsed code objects, ported
/// from the reference `extract_sections_symbols`.
#[derive(Default)]
struct Extractor {
    seen: HashSet<u64>,
    sections: Vec<Section>,
    symbols: Vec<Symbol>,
}

impl Extractor {
    fn extract(&mut self, obj: &Rc<PycObj>, prefix: &str) -> bool {
        let PycKind::Code(co) = &obj.kind else {
            return false;
        };
        let Some(name_obj) = &co.name else {
            return false;
        };
        let PycKind::Bytes { flavor, data } = &name_obj.kind else {
            return false;
        };
        if *flavor == StrFlavor::Unicode {
            return false;
        }
        let Some(consts) = &co.consts else {
            return false;
        };
        // `TYPE_REF` shares code objects, so register each only once.
        if self.seen.contains(&co.start_offset) {
            return false;
        }
        self.seen.insert(co.start_offset);
        if co.end_offset <= co.start_offset {
            return false;
        }
        // Dotted name, name part capped at 512 bytes and the whole
        // name capped at 512 characters, as in the reference.
        let name_end = data
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(data.len())
            .min(MAX_NAME);
        let name = String::from_utf8_lossy(&data[..name_end]);
        let mut full = String::new();
        if !prefix.is_empty() {
            full.push_str(prefix);
            full.push('.');
        }
        full.push_str(&name);
        if full.len() > MAX_NAME {
            full.truncate(MAX_NAME);
        }
        let size = co.end_offset - co.start_offset;
        self.sections.push(Section {
            name: full.clone(),
            paddr: co.start_offset,
            vaddr: co.start_offset,
            size,
            vsize: size,
            perm: Perm::RX,
            flags: 0,
            is_segment: false,
            is_data: false,
        });
        let PycKind::Tuple(items) = &consts.kind else {
            return false;
        };
        self.symbols.push(Symbol {
            name: full.clone(),
            addr: co.start_offset,
            size,
            kind: SymbolKind::Func,
            bind: SymbolBind::Unknown,
            is_import: false,
        });
        for child in items {
            self.extract(child, &full);
        }
        true
    }
}

/// Parse a `.pyc` file: header magic check, entry point, and the
/// marshal walk that collects sections and symbols.
pub fn parse(data: &[u8], extract: bool) -> Result<BinFile> {
    if data.len() <= 4 {
        return Err(Error::Truncated {
            expected: 5,
            got: data.len(),
        });
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if pyc_version(magic).is_none() {
        return Err(Error::Unsupported(format!("unknown pyc magic {magic:#x}")));
    }
    let (entry, code_start) = get_entrypoint(data, magic);
    let mut parser = Parser::new(data, magic);
    parser.pos = code_start as usize;
    let top = parser.get_object();
    let mut ex = Extractor::default();
    if let Some(top) = top {
        ex.extract(&top, "");
    }
    let mut out = BinFile {
        info: Some(BinInfo {
            format: BinFormat::Pyc,
            arch: Arch::Pyc,
            bits: 32,
            endian: Endian::Little,
            entry,
            is_lib: false,
            thumb: false,
            machine: magic,
            name: None,
        }),
        sections: ex.sections,
        symbols: ex.symbols,
        ..Default::default()
    };
    if extract {
        out.strings = extract_strings(data, &out.sections, 4, 32, false);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_orders_releases() {
        assert!(py_version_cmp("3.10b1", "3.8.0a4").unwrap() > 0);
        assert!(py_version_cmp("3.8.0a4", "3.10b1").unwrap() < 0);
        assert_eq!(py_version_cmp("3.0", "3").unwrap(), 0);
        assert!(py_version_cmp("3.0.1", "3.1").unwrap() < 0);
        assert!(py_version_cmp("3.0a1", "3.0").unwrap() < 0);
        assert!(py_version_cmp("v3.8.0a4", "3.8.0a4").unwrap() == 0);
        assert!(py_version_cmp("2.2a1", "2.1").unwrap() > 0);
        assert!(py_version_cmp("1.0.1", "1.2").unwrap() < 0);
        assert!(py_version_cmp("3.12b1", "3.12b1").unwrap() == 0);
    }

    #[test]
    fn version_within_bounds() {
        assert!(version_within("1.1", "1.0.1", "1.2").0);
        assert!(!version_within("1.3b1", "1.0.1", "1.2").0);
        assert!(!version_within("3.10b1", "1.3b1", "2.2a1").0);
        assert!(version_within("2.0b1", "1.3b1", "2.2a1").0);
    }

    #[test]
    fn unknown_magic_rejected() {
        assert!(pyc_version(0xdead_beef).is_none());
        assert_eq!(pyc_version(0x0a0d_0d6f), Some("3.10b1"));
        assert_eq!(pyc_version(0x0a0d_0dcb), Some("3.12b1"));
        assert!(parse(&[0xef, 0xbe, 0xad, 0xde, 0, 0], true).is_err());
    }
}

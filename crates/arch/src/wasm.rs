//! WebAssembly decoder and assembler: a port of the reference's
//! `libr/arch/p/wasm/wasm.c` (`wasm_dis` / `wasm_asm`) with the op
//! types from `plugin.c` (`wasm_decode`). The name tables live in
//! `wasm_ops.rs`, generated from the reference sources.
//!
//! Reference quirks reproduced:
//! * `i64.eq` / `i64.ne` / `f32.copysign` carry a leading space in
//!   the table, so they decode (trimmed here) but do not assemble.
//! * Unknown core/misc/atomic opcodes decode as `invalid`, size 1;
//!   SIMD opcodes outside the decode switch (or without a name)
//!   decode as `incorrect`, size 1 + sub-opcode LEB length.
//! * Atomic notify/wait/cmpxchg are not in the decode switch, so
//!   they are `invalid` even though they have names.
//! * SIMD loads/stores read offset before alignment (swapped vs the
//!   spec) and print `o:<offset> a:2^<align>`.
//! * The assembler only knows core opcodes (with immediates) and
//!   thread opcodes (bare `0xfe` + sub-opcode, no immediates);
//!   misc/SIMD mnemonics do not assemble.

use crate::error::{Error, Result};
use crate::insn::{InsnType, Instruction};
use crate::wasm_ops::{WASM_CORE, WASM_MISC, WASM_SIMD, WASM_THREADS};

fn read_uleb32(bytes: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut value: u64 = 0;
    for i in 0..5 {
        let b = *bytes.get(at + i)?;
        value |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Some((value as u32, i + 1));
        }
    }
    None
}

fn read_sleb(bytes: &[u8], at: usize, max: usize) -> Option<(i64, usize)> {
    let mut value: i64 = 0;
    for i in 0..max {
        let b = *bytes.get(at + i)?;
        if 7 * i < 64 {
            value |= ((b & 0x7f) as i64) << (7 * i).min(63);
        }
        if b & 0x80 == 0 {
            let shift = 64 - 7 * (i + 1);
            if shift > 0 {
                value = (value << shift) >> shift;
            }
            return Some((value, i + 1));
        }
    }
    None
}

fn invalid(base: u64, bytes: &[u8]) -> Instruction {
    let mut insn = Instruction::new(base, bytes[..1].to_vec(), "invalid", "");
    insn.ty = InsnType::Invalid;
    insn
}

fn incorrect(base: u64, bytes: &[u8], size: usize) -> Instruction {
    let size = size.min(bytes.len()).max(1);
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), "incorrect", "");
    insn.ty = InsnType::Other;
    insn
}

fn make(base: u64, bytes: &[u8], size: usize, txt: &str, ty: InsnType) -> Instruction {
    let txt = txt.trim_start();
    let (mnemonic, operands) = match txt.split_once(' ') {
        Some((m, o)) => (m, o),
        None => (txt, ""),
    };
    let size = size.min(bytes.len()).max(1);
    let mut insn = Instruction::new(base, bytes[..size].to_vec(), mnemonic, operands);
    insn.ty = ty;
    insn
}

fn fmt_f64(v: f64) -> String {
    if v.is_nan() {
        "nan".to_string()
    } else if v.is_infinite() {
        if v > 0.0 { "inf".into() } else { "-inf".into() }
    } else {
        format!("{v:.6}")
    }
}

/// Core op type per plugin.c `wasm_decode` (UNK -> Other).
fn core_ty(op: u8) -> InsnType {
    match op {
        0x00 => InsnType::Trap,
        0x01 | 0x0b => InsnType::Nop,
        0x0c => InsnType::Jmp,
        0x0d | 0x04 => InsnType::Jcc,
        0x0f => InsnType::Jmp,
        0x10 | 0x11 => InsnType::Call,
        0x20 | 0x28..=0x35 => InsnType::Load,
        0x21 | 0x22 => InsnType::Store,
        0x41..=0x44 => InsnType::Mov,
        0x45..=0x66 => InsnType::Cmp,
        0x6a | 0x7c | 0x92 | 0xa0 => InsnType::Add,
        0x6b | 0x7d | 0x93 | 0xa1 => InsnType::Sub,
        0x6f | 0x81 => InsnType::Mod,
        0x72 | 0x84 => InsnType::Or,
        0x73 | 0x85 => InsnType::Xor,
        _ => InsnType::Other,
    }
}

fn atomic_ty(op: u8) -> InsnType {
    match op {
        0x10..=0x16 => InsnType::Load,
        0x17..=0x1d => InsnType::Store,
        0x1e..=0x24 => InsnType::Add,
        0x25..=0x2b => InsnType::Sub,
        0x2c..=0x32 => InsnType::And,
        0x33..=0x39 => InsnType::Or,
        0x3a..=0x40 => InsnType::Xor,
        0x41..=0x47 => InsnType::Mov,
        _ => InsnType::Other,
    }
}

pub fn decode_wasm(bytes: &[u8], base: u64) -> Result<Instruction> {
    let op = *bytes.first().ok_or(Error::Truncated { offset: 0 })?;
    Ok(decode_core(bytes, base, op).unwrap_or_else(|| invalid(base, bytes)))
}

fn decode_core(bytes: &[u8], base: u64, op: u8) -> Option<Instruction> {
    let len = bytes.len();
    let name = WASM_CORE[op as usize];
    let ty = core_ty(op);
    // Helper: one u32 LEB immediate at offset 1, printed decimal.
    let one_index = |txt: &str| -> Option<Instruction> {
        let (v, n) = read_uleb32(bytes, 1)?;
        if n >= len {
            return None;
        }
        Some(make(base, bytes, 1 + n, &format!("{txt} {v}"), ty))
    };
    let two_index = |txt: &str| -> Option<Instruction> {
        let (a, n) = read_uleb32(bytes, 1)?;
        if n >= len {
            return None;
        }
        let (b, m) = read_uleb32(bytes, 1 + n)?;
        if 1 + n + m > len {
            return None;
        }
        Some(make(base, bytes, 1 + n + m, &format!("{txt} {a} {b}"), ty))
    };

    let decoded: Option<Instruction> = match op {
        // No-immediate core ops (the big first case list in wasm_dis).
        0x00
        | 0x01
        | 0x05
        | 0x0a
        | 0x0b
        | 0x19
        | 0x1a
        | 0x1b
        | 0x45..=0xc4
        | 0xd1
        | 0xd3
        | 0xd4 => name.map(|txt| make(base, bytes, 1, txt, ty)),
        // block / loop / if / try: blocktype LEB.
        0x02 | 0x03 | 0x04 | 0x06 => {
            let txt = name?;
            let (_, n) = read_sleb(bytes, 1, 5)?;
            if n >= len {
                return Some(invalid(base, bytes));
            }
            let suffix = match bytes[1] {
                0x40 => "",
                0x7f => " (result i32)",
                0x7e => " (result i64)",
                0x7d => " (result f32)",
                0x7c => " (result f64)",
                0x7b => " (result v128)",
                _ => " (result ?)",
            };
            Some(make(base, bytes, 1 + n, &format!("{txt}{suffix}"), ty))
        }
        // One index immediate.
        0x07..=0x09 | 0x0c | 0x0d | 0x10 | 0x12 | 0x18 | 0x20..=0x26 | 0xd2 | 0xd5 | 0xd6 => {
            name.and_then(one_index)
        }
        0x0e => {
            // brtable: count, targets, default.
            let txt = name?;
            let (count, n) = read_uleb32(bytes, 1)?;
            if n >= len || count >= 0xffff {
                return Some(invalid(base, bytes));
            }
            let mut at = 1 + n;
            let mut targets = Vec::new();
            for _ in 0..count {
                let (v, m) = match read_uleb32(bytes, at) {
                    Some(x) if at + x.1 <= len => x,
                    _ => return Some(invalid(base, bytes)),
                };
                targets.push(v);
                at += m;
            }
            let (def, m) = match read_uleb32(bytes, at) {
                Some(x) if at + x.1 <= len => x,
                _ => return Some(invalid(base, bytes)),
            };
            let mut txt = format!("{txt} {count} ");
            for t in targets {
                txt.push_str(&format!("{t} "));
            }
            txt.push_str(&def.to_string());
            Some(make(base, bytes, at + m, &txt, ty))
        }
        0x0f => name.map(|txt| make(base, bytes, 1, txt, ty)),
        // call_indirect / return_call_indirect and loads/stores:
        // two u32 LEBs.
        0x11 | 0x13 | 0x28..=0x3e => name.and_then(two_index),
        0x1c => {
            // Typed select: vec of one-byte valtypes.
            let txt = name?;
            let (count, n) = read_uleb32(bytes, 1)?;
            if 1 + n + count as usize > len {
                return Some(invalid(base, bytes));
            }
            Some(make(
                base,
                bytes,
                1 + n + count as usize,
                &format!("{txt} ({count} typed)"),
                ty,
            ))
        }
        0x1f => {
            // try_table: blocktype, handler vec.
            let txt = name?;
            let (_, n) = read_sleb(bytes, 1, 5)?;
            if 1 + n >= len {
                return Some(invalid(base, bytes));
            }
            let mut at = 1 + n;
            let (count, m) = read_uleb32(bytes, at)?;
            if at + m > len {
                return Some(invalid(base, bytes));
            }
            at += m;
            for _ in 0..count {
                let tag = match bytes.get(at) {
                    Some(t) => *t,
                    None => return Some(invalid(base, bytes)),
                };
                at += 1;
                let (_, m) = match read_uleb32(bytes, at) {
                    Some(x) if at + x.1 <= len => x,
                    _ => return Some(invalid(base, bytes)),
                };
                at += m;
                if tag == 0x00 || tag == 0x01 {
                    let (_, m) = match read_uleb32(bytes, at) {
                        Some(x) if at + x.1 <= len => x,
                        _ => return Some(invalid(base, bytes)),
                    };
                    at += m;
                }
            }
            Some(make(
                base,
                bytes,
                at,
                &format!("{txt} ({count} handlers)"),
                ty,
            ))
        }
        0x3f | 0x40 => {
            // current_memory / grow_memory: one reserved byte LEB.
            let txt = name?;
            let (v, n) = read_uleb32(bytes, 1)?;
            if n != 1 || n >= len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, 2, &format!("{txt} {}", v & 1), ty))
        }
        0x41 => {
            let txt = name?;
            let (v, n) = read_sleb(bytes, 1, 5)?;
            if n >= len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, 1 + n, &format!("{txt} {}", v as i32), ty))
        }
        0x42 => {
            let txt = name?;
            let (v, n) = read_sleb(bytes, 1, 10)?;
            if n >= len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, 1 + n, &format!("{txt} {v}"), ty))
        }
        0x43 => {
            let txt = name?;
            if len <= 4 {
                return Some(invalid(base, bytes));
            }
            let v = f32::from_le_bytes(bytes[1..5].try_into().unwrap());
            Some(make(
                base,
                bytes,
                5,
                &format!("{txt} {}", fmt_f64(v as f64)),
                ty,
            ))
        }
        0x44 => {
            let txt = name?;
            if len <= 8 {
                return Some(invalid(base, bytes));
            }
            let v = f64::from_le_bytes(bytes[1..9].try_into().unwrap());
            Some(make(base, bytes, 9, &format!("{txt} {}", fmt_f64(v)), ty))
        }
        0xd0 => {
            let txt = name?;
            let heap = match bytes.get(1) {
                Some(h) => *h,
                None => return Some(invalid(base, bytes)),
            };
            let ht = match heap {
                0x70 => "funcref",
                0x6f => "externref",
                _ => "ref",
            };
            Some(make(base, bytes, 2, &format!("{txt} {ht}"), ty))
        }
        0xfc => return Some(decode_misc(bytes, base)),
        0xfd => return Some(decode_simd(bytes, base)),
        0xfe => return Some(decode_atomic(bytes, base)),
        _ => None,
    };
    decoded
}

fn decode_misc(bytes: &[u8], base: u64) -> Instruction {
    decode_misc_inner(bytes, base).unwrap_or_else(|| invalid(base, bytes))
}

fn decode_misc_inner(bytes: &[u8], base: u64) -> Option<Instruction> {
    let len = bytes.len();
    let Some((subop, n)) = read_uleb32(bytes, 1) else {
        return Some(invalid(base, bytes));
    };
    if 1 + n > len {
        return Some(invalid(base, bytes));
    }
    let at = 1 + n;
    let name = WASM_MISC.get(subop as usize).copied().flatten();
    let ty = InsnType::Other;
    match subop {
        0x00..=0x07 => name.map(|txt| make(base, bytes, at, txt, ty)),
        0x08 => {
            // memory.init <dataidx> 0
            let txt = name?;
            let (idx, m) = read_uleb32(bytes, at)?;
            if at + m + 1 > len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, at + m + 1, &format!("{txt} {idx} 0"), ty))
        }
        0x09 | 0x0d | 0x0f..=0x11 => {
            let txt = name?;
            let (idx, m) = read_uleb32(bytes, at)?;
            if at + m > len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, at + m, &format!("{txt} {idx}"), ty))
        }
        0x0a => {
            let txt = name?;
            if at + 2 > len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, at + 2, txt, ty))
        }
        0x0b => {
            let txt = name?;
            if at + 1 > len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, at + 1, txt, ty))
        }
        0x0c | 0x0e => {
            let txt = name?;
            let (a, m) = read_uleb32(bytes, at)?;
            if at + m >= len {
                return Some(invalid(base, bytes));
            }
            let (b, k) = read_uleb32(bytes, at + m)?;
            if at + m + k > len {
                return Some(invalid(base, bytes));
            }
            Some(make(base, bytes, at + m + k, &format!("{txt} {a} {b}"), ty))
        }
        _ => None,
    }
}

fn decode_atomic(bytes: &[u8], base: u64) -> Instruction {
    let len = bytes.len();
    let Some(&subop) = bytes.get(1) else {
        return invalid(base, bytes);
    };
    // Only load/store/rmw (not notify/wait/cmpxchg) are in the
    // reference's decode switch; the rest are `invalid`, size 1.
    if !(0x10..=0x47).contains(&subop) {
        return invalid(base, bytes);
    }
    let Some(txt) = WASM_THREADS[subop as usize] else {
        return invalid(base, bytes);
    };
    let Some((flag, n)) = read_uleb32(bytes, 2) else {
        return invalid(base, bytes);
    };
    if n >= len {
        return invalid(base, bytes);
    }
    let Some((offset, m)) = read_uleb32(bytes, 2 + n) else {
        return invalid(base, bytes);
    };
    if 2 + n + m > len {
        return invalid(base, bytes);
    }
    make(
        base,
        bytes,
        2 + n + m,
        &format!("{txt} {flag} {offset}"),
        atomic_ty(subop),
    )
}

fn decode_simd(bytes: &[u8], base: u64) -> Instruction {
    decode_simd_inner(bytes, base).unwrap_or_else(|| incorrect(base, bytes, 1))
}

fn decode_simd_inner(bytes: &[u8], base: u64) -> Option<Instruction> {
    let len = bytes.len();
    let Some((subop, n)) = read_uleb32(bytes, 1) else {
        return Some(invalid(base, bytes));
    };
    if n > len {
        return Some(invalid(base, bytes));
    }
    let at = 1 + n;
    let name = WASM_SIMD.get(subop as usize).copied().flatten();
    let ty = InsnType::Other;
    // Sub-opcodes in the reference's no-immediate SIMD case list.
    let plain = matches!(
        subop,
        0x0e..=0x14
            | 0x23..=0x52
            | 0x60..=0x63
            | 0x65..=0x66
            | 0x6b..=0x73
            | 0x76..=0x79
            | 0x7b
            | 0x80..=0x83
            | 0x85..=0x93
            | 0x95..=0x99
            | 0x9b
            | 0xa0..=0xa3
            | 0xa7..=0xae
            | 0xb1
            | 0xb5..=0xb9
            | 0xc1
            | 0xcb..=0xce
            | 0xd1
            | 0xd5
            | 0xe0..=0xe1
            | 0xe3..=0xe9
            | 0xec..=0xed
            | 0xef..=0xf5
            | 0xf8..=0xfb
    );
    if plain {
        return Some(match name {
            Some(txt) => make(base, bytes, at, txt, ty),
            None => incorrect(base, bytes, at),
        });
    }
    let decoded = match subop {
        // v128.load/store and splat loads: offset LEB then align LEB
        // (the reference reads them in that order).
        0x00..=0x0b => {
            let txt = name?;
            let (offset, m) = read_uleb32(bytes, at)?;
            if m >= len {
                return Some(invalid(base, bytes));
            }
            let (align, k) = read_uleb32(bytes, at + m)?;
            if k >= len {
                return Some(invalid(base, bytes));
            }
            Some(make(
                base,
                bytes,
                at + m + k,
                &format!("{txt} o:{offset} a:2^{align}"),
                ty,
            ))
        }
        0x0c | 0x0d => {
            // v128.const / shuffle: 16 raw bytes.
            if len < 18 {
                return Some(invalid(base, bytes));
            }
            let txt = name.unwrap_or("");
            let mut out = txt.to_string();
            for i in 0..16 {
                out.push_str(&format!(" {:02x}", bytes.get(at + i).copied().unwrap_or(0)));
            }
            Some(make(base, bytes, at + 16, &out, ty))
        }
        0x15..=0x22 => {
            // Lane extract/replace: one lane byte.
            let txt = name?;
            if len < 3 {
                return Some(invalid(base, bytes));
            }
            let lane = bytes.get(at).copied()?;
            Some(make(base, bytes, at + 1, &format!("{txt} {lane}"), ty))
        }
        _ => None,
    };
    Some(decoded.unwrap_or_else(|| incorrect(base, bytes, at)))
}

// ------------------------------------------------------------- assembler

fn put_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        out.push(if v != 0 { b | 0x80 } else { b });
        if v == 0 {
            break;
        }
    }
}

fn put_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        let more = !((v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0));
        out.push(if more { b | 0x80 } else { b });
        if !more {
            break;
        }
    }
}

struct Args<'a> {
    rest: &'a str,
}

impl Args<'_> {
    fn num(&mut self) -> Option<i64> {
        let s = self.rest.trim_start();
        let (neg, digits) = match s.strip_prefix('-') {
            Some(d) => (true, d),
            None => (false, s),
        };
        if !digits
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit())
        {
            return None;
        }
        let (v, used) = if let Some(hex) = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_prefix("0X"))
        {
            let end = hex
                .find(|c: char| !c.is_ascii_hexdigit())
                .unwrap_or(hex.len());
            if end == 0 {
                return None;
            }
            (u64::from_str_radix(&hex[..end], 16).ok()?, 2 + end)
        } else {
            let end = digits
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(digits.len());
            (digits[..end].parse::<u64>().ok()?, end)
        };
        let tail = &digits[used..];
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return None;
        }
        self.rest = tail;
        Some(if neg {
            (v as i64).wrapping_neg()
        } else {
            v as i64
        })
    }

    fn index(&mut self, out: &mut Vec<u8>) -> Option<()> {
        let v = self.num()?;
        if !(0..=u32::MAX as i64).contains(&v) {
            return None;
        }
        put_uleb(out, v as u64);
        Some(())
    }

    fn done(&self) -> bool {
        self.rest.trim().is_empty()
    }
}

fn asm_imm(id: u8, args: &str, out: &mut Vec<u8>) -> Option<()> {
    let mut a = Args { rest: args };
    match id {
        0x02 | 0x03 | 0x04 | 0x06 => {
            let s = a.rest.trim_start();
            let mut ty = 0x40u8;
            if !s.is_empty() {
                let inner = s.strip_prefix("(result ")?;
                let mut found = false;
                for (name, code) in [
                    ("i32", 0x7f),
                    ("i64", 0x7e),
                    ("f32", 0x7d),
                    ("f64", 0x7c),
                    ("v128", 0x7b),
                ] {
                    if let Some(tail) = inner.strip_prefix(name)
                        && let Some(tail) = tail.strip_prefix(')')
                    {
                        ty = code;
                        a.rest = tail;
                        found = true;
                        break;
                    }
                }
                if !found {
                    return None;
                }
            } else {
                a.rest = s;
            }
            out.push(ty);
        }
        0x07..=0x09 | 0x0c | 0x0d | 0x10 | 0x12 | 0x18 | 0x20..=0x26 | 0xd2 | 0xd5 | 0xd6 => {
            a.index(out)?;
        }
        0x3f | 0x40 => {
            if !a.rest.trim().is_empty() && a.num()? != 0 {
                return None;
            }
            put_uleb(out, 0);
        }
        0x0e => {
            let count = a.num()?;
            if !(0..0xffff).contains(&count) {
                return None;
            }
            put_uleb(out, count as u64);
            for _ in 0..=count {
                a.index(out)?;
            }
        }
        0x11 | 0x13 | 0x28..=0x3e => {
            a.index(out)?;
            a.index(out)?;
        }
        0x41 => {
            let v = a.num()?;
            if v < i32::MIN as i64 || v > u32::MAX as i64 {
                return None;
            }
            put_sleb(out, v as u32 as i32 as i64);
        }
        0x42 => {
            let v = a.num()?;
            put_sleb(out, v);
        }
        0x43 | 0x44 => {
            let s = a.rest.trim_start();
            let end = s.find(|c: char| c.is_whitespace()).unwrap_or(s.len());
            let d: f64 = s[..end].parse().ok()?;
            if id == 0x43 {
                out.extend_from_slice(&(d as f32).to_le_bytes());
            } else {
                out.extend_from_slice(&d.to_le_bytes());
            }
            a.rest = &s[end..];
        }
        0xd0 => {
            let s = a.rest.trim_start();
            if let Some(tail) = s.strip_prefix("funcref") {
                out.push(0x70);
                a.rest = tail;
            } else {
                let tail = s.strip_prefix("externref")?;
                out.push(0x6f);
                a.rest = tail;
            }
        }
        0x1c | 0x1f => return None,
        _ => {}
    }
    if a.done() { Some(()) } else { None }
}

/// Assemble one wasm instruction, like the reference's `wasm_asm`:
/// core mnemonics with immediates, thread mnemonics bare.
pub fn assemble_wasm(text: &str) -> Result<Vec<u8>> {
    let line = text.trim();
    let mnemonic = line.split(' ').next().unwrap_or("");
    for (i, name) in WASM_CORE.iter().enumerate().take(0xff) {
        if *name == Some(mnemonic) {
            let mut out = vec![i as u8];
            asm_imm(i as u8, &line[mnemonic.len()..], &mut out)
                .ok_or_else(|| Error::Assemble(format!("cannot assemble `{text}`")))?;
            return Ok(out);
        }
    }
    for (i, name) in WASM_THREADS.iter().enumerate().take(0xff) {
        if *name == Some(mnemonic) {
            return Ok(vec![0xfe, i as u8]);
        }
    }
    Err(Error::Assemble(format!("cannot assemble `{text}`")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        decode_wasm(bytes, 0).unwrap().text()
    }

    #[test]
    fn wasm_decode_core() {
        assert_eq!(text(&[0x41, 0x85, 0xfe, 0xff, 0x77]), "i32.const -16777467");
        assert_eq!(text(&[0x02, 0x40]), "block");
        assert_eq!(text(&[0x02, 0x7f]), "block (result i32)");
        assert_eq!(text(&[0x10, 0x05]), "call 5");
        assert_eq!(text(&[0x28, 0x02, 0x00]), "i32.load 2 0");
        assert_eq!(text(&[0x51]), "i64.eq");
        assert_eq!(text(&[0xff]), "invalid");
        assert_eq!(text(&[0x06]), "invalid");
        assert_eq!(text(&[0x0e, 0x02, 0x01, 0x00, 0x02]), "brtable 2 1 0 2");
        assert_eq!(text(&[0xd0, 0x70]), "ref.null funcref");
        assert_eq!(text(&[0x1c, 0x01, 0x7f]), "select (1 typed)");
        assert_eq!(text(&[0x43, 0x00, 0x00, 0xc0, 0x3f]), "f32.const 1.500000");
    }

    #[test]
    fn wasm_decode_prefixes() {
        assert_eq!(text(&[0xfd, 0x0f]), "i8x16.splat");
        assert_eq!(text(&[0xfd, 0xa0, 0x01]), "incorrect");
        assert_eq!(text(&[0xfd, 0x64]), "incorrect");
        assert_eq!(text(&[0xfc, 0x00]), "i32.trunc_sat_f32_s");
        assert_eq!(text(&[0xfc, 0x08]), "invalid");
        assert_eq!(text(&[0xfe, 0x00, 0x00]), "invalid");
        assert_eq!(text(&[0xfe, 0x10, 0x02, 0x00]), "i32.atomic.load 2 0");
        let mut v = vec![0xfd, 0x0c];
        v.extend_from_slice(&[1u8; 16]);
        assert_eq!(
            text(&v),
            "v128.const 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01 01"
        );
        assert_eq!(text(&[0xfd, 0x00, 0x02, 0x00]), "v128.load o:2 a:2^0");
    }

    #[test]
    fn wasm_assemble() {
        assert_eq!(assemble_wasm("nop").unwrap(), vec![0x01]);
        assert_eq!(assemble_wasm("i32.const -5").unwrap(), vec![0x41, 0x7b]);
        assert_eq!(
            assemble_wasm("block (result i32)").unwrap(),
            vec![0x02, 0x7f]
        );
        assert_eq!(assemble_wasm("call 5").unwrap(), vec![0x10, 0x05]);
        assert_eq!(
            assemble_wasm("i32.load 2 0").unwrap(),
            vec![0x28, 0x02, 0x00]
        );
        assert_eq!(assemble_wasm("atomic.notify").unwrap(), vec![0xfe, 0x00]);
        assert_eq!(
            assemble_wasm("brtable 2 1 0 2").unwrap(),
            vec![0x0e, 0x02, 0x01, 0x00, 0x02]
        );
        // Leading-space table names do not assemble, like the reference.
        assert!(assemble_wasm("i64.eq").is_err());
        assert!(assemble_wasm("i8x16.splat").is_err());
    }
}

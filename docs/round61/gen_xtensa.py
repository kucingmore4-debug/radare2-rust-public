#!/usr/bin/env python3
"""Round 61: generate crates/arch/src/xtensa_gen.rs from the reference
GNU Xtensa ISA tables (libr/arch/p/xtensa/gnu/xtensa-modules.c).

The generator transpiles the C subset used by the generated tables:
field getters (bit-field extracts), slot opcode decoders (nested
switch/if/return/break), operand decode functions (arithmetic on a
u32 value) and PC-relative reloc functions (ator/rtoa), plus the
static tables (operands, iclasses, opcodes, regfiles, slot field
getter maps). Everything else (format decode, instruction assembly
from slots, operand printing) is hand-written in crates/arch/src/xtensa.rs.

Usage: python3 docs/round61/gen_xtensa.py
Output: crates/arch/src/xtensa_gen.rs (do not edit by hand).
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MOD = os.path.expanduser("~/workspace/reference/radare2/libr/arch/p/xtensa/gnu/xtensa-modules.c")
OUT = os.path.join(ROOT, "crates", "arch", "src", "xtensa_gen.rs")

SRC = open(MOD).read()

# ---------------------------------------------------------------- C parsing

def find_body(start):
    """start: index of '{'. Returns (body, end_index_past_closing_brace)."""
    d = 0
    j = start
    while True:
        c = SRC[j]
        if c == '{':
            d += 1
        elif c == '}':
            d -= 1
            if d == 0:
                return SRC[start + 1:j], j + 1
        j += 1

def func_body(name_pat):
    """Find a C function by regex (group 1 = name) and return (name, body)."""
    out = {}
    for m in re.finditer(name_pat, SRC):
        brace = SRC.find('{', m.end() - 1)
        body, _ = find_body(brace)
        out[m.group(1)] = body
    return out

# ---------------------------------------------------------------- tokenizer

TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>/\*.*?\*/|//[^\n]*)
  | (?P<num>0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op><<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|[+\-*/%&|^~!<>=\(\)\[\]\{\},;?:.])
""", re.VERBOSE | re.DOTALL)

class Tok:
    def __init__(self, kind, text):
        self.kind = kind
        self.text = text
    def __repr__(self):
        return f"Tok({self.kind},{self.text!r})"

def tokenize(s):
    toks, i = [], 0
    while i < len(s):
        m = TOKEN_RE.match(s, i)
        if not m:
            raise ValueError(f"cannot tokenize at {s[i:i+40]!r}")
        i = m.end()
        kind = m.lastgroup
        if kind in ("ws", "comment"):
            continue
        toks.append(Tok(kind, m.group()))
    toks.append(Tok("eof", ""))
    return toks

# C integer types we track, mapped to Rust types.
CTYPE = {
    "unsigned": "u32", "uint32": "u32", "ut32": "u32",
    "int": "i32", "st32": "i32",
    "ut64": "u64", "st64": "i64",
    "unsigned char": "u8", "char": "i8",
}
RUST_ZERO = {"u32": "0u32", "i32": "0i32", "u64": "0u64", "i64": "0i64", "u8": "0u8", "i8": "0i8", "bool": "false"}

def promote(a, b):
    if a == "bool":
        a = "i32"
    if b == "bool":
        b = "i32"
    if a == b:
        return a
    order = {"i32": 0, "u32": 1, "i64": 2, "u64": 3}
    # signed/unsigned mixing: C promotes to the unsigned type of equal
    # or greater rank, except i64+u32 -> i64.
    if {a, b} == {"i64", "u32"}:
        return "i64"
    if {a, b} == {"u64", "i32"}:
        return "u64"
    return a if order[a] > order[b] else b

def conv(code, from_t, to_t):
    if from_t == to_t:
        return code
    if to_t == "bool":
        return f"({code} != 0)"
    if from_t == "bool":
        return f"({code} as {to_t})"
    return f"({code} as {to_t})"

class ExprParser:
    """Precedence-climbing parser for the C expression subset, emitting
    Rust code with wrapping arithmetic (C two's-complement behaviour)."""

    def __init__(self, toks, env, field_fn):
        self.toks = toks
        self.i = 0
        self.env = env          # name -> C type ('u32','i32','u64','i64','bool')
        self.field_fn = field_fn  # Field_X_get(insn) -> Rust fn name

    def peek(self):
        return self.toks[self.i]

    def next(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, text):
        t = self.next()
        assert t.text == text, f"expected {text!r}, got {t.text!r}"
        return t

    def parse(self):
        code, ty = self.parse_assign()
        return code, ty

    def parse_assign(self):
        # assignment is handled at statement level; here parse ternary
        return self.parse_ternary()

    def parse_ternary(self):
        code, ty = self.parse_or()
        if self.peek().text == "?":
            self.next()
            a, ta = self.parse_ternary()
            self.expect(":")
            b, tb = self.parse_ternary()
            t = promote(ta, tb)
            code = f"(if {code} {{ {conv(a, ta, t)} }} else {{ {conv(b, tb, t)} }})"
            ty = t
        return code, ty

    def parse_or(self):
        code, ty = self.parse_and()
        while self.peek().text == "||":
            self.next()
            b, tb = self.parse_and()
            code = f"({conv(code, ty, 'bool')} || {conv(b, tb, 'bool')})"
            ty = "bool"
        return code, ty

    def parse_and(self):
        code, ty = self.parse_or1()
        while self.peek().text == "&&":
            self.next()
            b, tb = self.parse_or1()
            code = f"({conv(code, ty, 'bool')} && {conv(b, tb, 'bool')})"
            ty = "bool"
        return code, ty

    def parse_or1(self):
        code, ty = self.parse_xor()
        while self.peek().text == "|":
            self.next()
            b, tb = self.parse_xor()
            t = promote(ty, tb)
            code = f"({conv(code, ty, t)} | {conv(b, tb, t)})"
            ty = t
        return code, ty

    def parse_xor(self):
        code, ty = self.parse_band()
        while self.peek().text == "^":
            self.next()
            b, tb = self.parse_band()
            t = promote(ty, tb)
            code = f"({conv(code, ty, t)} ^ {conv(b, tb, t)})"
            ty = t
        return code, ty

    def parse_band(self):
        code, ty = self.parse_eq()
        while self.peek().text == "&":
            self.next()
            b, tb = self.parse_eq()
            t = promote(ty, tb)
            code = f"({conv(code, ty, t)} & {conv(b, tb, t)})"
            ty = t
        return code, ty

    def parse_eq(self):
        code, ty = self.parse_rel()
        while self.peek().text in ("==", "!="):
            op = self.next().text
            b, tb = self.parse_rel()
            t = promote(ty, tb)
            code = f"({conv(code, ty, t)} {op} {conv(b, tb, t)})"
            ty = "bool"
        return code, ty

    def parse_rel(self):
        code, ty = self.parse_shift()
        while self.peek().text in ("<", ">", "<=", ">="):
            op = self.next().text
            b, tb = self.parse_shift()
            t = promote(ty, tb)
            code = f"({conv(code, ty, t)} {op} {conv(b, tb, t)})"
            ty = "bool"
        return code, ty

    def parse_shift(self):
        code, ty = self.parse_add()
        while self.peek().text in ("<<", ">>"):
            op = self.next().text
            b, tb = self.parse_add()
            if op == "<<":
                code = f"({code}).wrapping_shl(({b} as u32))"
            else:
                code = f"({code} >> ({b} as u32))"
            # type stays the left operand's type
        return code, ty

    def parse_add(self):
        code, ty = self.parse_mul()
        while self.peek().text in ("+", "-"):
            op = self.next().text
            b, tb = self.parse_mul()
            t = promote(ty, tb)
            m = "wrapping_add" if op == "+" else "wrapping_sub"
            code = f"({conv(code, ty, t)}).{m}({conv(b, tb, t)})"
            ty = t
        return code, ty

    def parse_mul(self):
        code, ty = self.parse_unary()
        while self.peek().text in ("*", "/", "%"):
            op = self.next().text
            b, tb = self.parse_unary()
            t = promote(ty, tb)
            m = {"*": "wrapping_mul", "/": "wrapping_div", "%": "wrapping_rem"}[op]
            code = f"({conv(code, ty, t)}).{m}({conv(b, tb, t)})"
            ty = t
        return code, ty

    def parse_unary(self):
        t = self.peek()
        if t.text in ("-", "~", "!"):
            self.next()
            code, ty = self.parse_unary()
            if t.text == "-":
                return f"({code}).wrapping_neg()", ty
            if t.text == "~":
                return f"(!({code}))", ty
            return f"(({code}) == 0)", "bool"
        if t.text == "*":
            self.next()
            code, ty = self.parse_unary()
            return f"(*{code})", ty  # *valp -> *valp (valp is &mut u32)
        if t.text == "(":
            # cast or parenthesised expression
            save = self.i
            self.next()
            nt = self.peek()
            if nt.kind == "ident" and nt.text in CTYPE:
                ctype = self.next().text
                if self.peek().text == "char":  # 'unsigned char'
                    self.next()
                    ctype = "unsigned char"
                self.expect(")")
                code, ty = self.parse_unary()
                return conv(code, ty, CTYPE[ctype]), CTYPE[ctype]
            self.i = save
            self.next()
            code, ty = self.parse_ternary()
            self.expect(")")
            return code, ty
        return self.parse_postfix()

    def parse_postfix(self):
        t = self.next()
        if t.kind == "num":
            text = t.text.rstrip("uUlL")
            val = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
            if val <= 0x7fffffff:
                return f"{val}i32", "i32"
            return f"{val}u32", "u32"
        if t.kind == "ident":
            name = t.text
            if self.peek().text == "(":
                # function call: Field_*_get(insn) or CONST_TBL handled below
                self.next()
                args = []
                if self.peek().text != ")":
                    while True:
                        a, _ = self.parse_ternary()
                        args.append(a)
                        if self.peek().text == ",":
                            self.next()
                            continue
                        break
                self.expect(")")
                if name in self.field_fn:
                    return f"{self.field_fn[name]}({', '.join(args)})", "u32"
                raise ValueError(f"unknown call {name}")
            if self.peek().text == "[":
                self.next()
                idx, _ = self.parse_ternary()
                self.expect("]")
                if name.startswith("CONST_TBL_"):
                    return f"{name}[({idx}) as usize]", "u32"
                if name in ("insn", "slotbuf"):
                    return f"{name}[({idx}) as usize]", "u32"
                raise ValueError(f"unknown index {name}")
            if name not in self.env:
                raise ValueError(f"unknown identifier {name}")
            return name, self.env[name]
        raise ValueError(f"unexpected token {t.text!r}")

def expr_to_rust(text, env, field_fn):
    p = ExprParser(tokenize(text), env, field_fn)
    code, ty = p.parse()
    assert p.peek().kind == "eof", f"trailing tokens in {text!r}"
    return code, ty

# ---------------------------------------------------------------- statements

def split_statements(body):
    """Split a C function body into top-level statements (strings),
    keeping braces balanced. Declarations, assignments, ifs, returns."""
    toks = tokenize(body)
    stmts = []
    i = 0
    # Re-tokenize manually: walk tokens, cut at ';' at depth 0, or at
    # balanced '{...}' blocks following if/else.
    depth = 0
    cur = []
    while i < len(toks) - 1:
        t = toks[i]
        cur.append(t)
        if t.text == "{":
            depth += 1
        elif t.text == "}":
            depth -= 1
            if depth == 0 and cur and cur[0].text in ("if", "switch"):
                stmts.append(cur)
                cur = []
        elif t.text == ";" and depth == 0:
            stmts.append(cur)
            cur = []
        i += 1
    if cur:
        stmts.append(cur)
    return stmts

def stmt_text(toks):
    return " ".join(t.text for t in toks)

def transpile_simple_body(body, env, field_fn, ret_type):
    """Transpile a body of declarations/assignments/returns (no switch)
    to Rust statements. env is mutated with declared locals."""
    # Count assignments per name: a local needs `mut` only when it is
    # assigned more than once (its declaration init counts as one).
    assign_counts = {}
    for a, b in zip(tokenize(body), tokenize(body)[1:]):
        if a.kind == "ident" and b.text in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="):
            assign_counts[a.text] = assign_counts.get(a.text, 0) + 1
    lines = []
    for toks in split_statements(body):
        txt = stmt_text(toks)
        if not toks:
            continue
        first = toks[0].text
        if first == "return":
            expr = " ".join(t.text for t in toks[1:-1])
            code, ty = expr_to_rust(expr, env, field_fn)
            lines.append(f"    return {conv(code, ty, ret_type)};")
            continue
        if first == "if":
            raise ValueError(f"unexpected if in simple body: {txt}")
        # declaration? starts with a type name
        if first in CTYPE or (first == "unsigned" and len(toks) > 1 and toks[1].text == "char"):
            # collect type
            j = 0
            ctype = toks[0].text
            j = 1
            if ctype == "unsigned" and toks[j].text == "char":
                ctype = "unsigned char"
                j = 2
            rust_t = CTYPE[ctype]
            # declarators separated by ','
            rest = toks[j:-1]  # drop trailing ';'
            # split on ',' at depth 0
            parts, cur, d = [], [], 0
            for t in rest:
                if t.text == "," and d == 0:
                    parts.append(cur)
                    cur = []
                else:
                    if t.text in ("(", "["):
                        d += 1
                    elif t.text in (")", "]"):
                        d -= 1
                    cur.append(t)
            parts.append(cur)
            for part in parts:
                name = part[0].text
                env[name] = rust_t
                if len(part) >= 3 and part[1].text == "=":
                    expr = " ".join(t.text for t in part[2:])
                    code, ty = expr_to_rust(expr, env, field_fn)
                    mut = "mut " if assign_counts.get(name, 0) > 1 else ""
                    lines.append(f"    let {mut}{name}: {rust_t} = {conv(code, ty, rust_t)};")
                else:
                    mut = "mut " if assign_counts.get(name, 0) > 1 else ""
                    lines.append(f"    let {mut}{name}: {rust_t};")
            continue
        # assignment (possibly compound) to a variable / *valp / insn[i]
        # find '=' at depth 0
        eq = None
        for k, t in enumerate(toks):
            if t.text in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=") and k > 0:
                eq = k
                break
        assert eq is not None, f"unhandled statement: {txt}"
        lhs_toks, op, rhs_toks = toks[:eq], toks[eq].text, toks[eq + 1:-1]
        lhs_txt = " ".join(t.text for t in lhs_toks)
        # determine lhs type and Rust lvalue
        if lhs_toks[0].text == "*":
            lval = "*valp"
            lty = "u32"
        elif len(lhs_toks) >= 4 and lhs_toks[1].text == "[":
            base = lhs_toks[0].text
            idx = " ".join(t.text for t in lhs_toks[2:-1])
            idx_code, _ = expr_to_rust(idx, env, field_fn)
            lval = f"{base}[({idx_code}) as usize]"
            lty = "u32"
        else:
            lval = lhs_toks[0].text
            lty = env[lval]
        rhs = " ".join(t.text for t in rhs_toks)
        code, ty = expr_to_rust(rhs, env, field_fn)
        rhs_c = conv(code, ty, lty)
        if op == "=":
            lines.append(f"    {lval} = {rhs_c};")
        else:
            m = {"+=": "wrapping_add", "-=": "wrapping_sub", "*=": "wrapping_mul",
                 "/=": "wrapping_div", "%=": "wrapping_rem",
                 "&=": None, "|=": None, "^=": None}[op]
            if m is None:
                bop = {"&=": "&", "|=": "|", "^=": "^"}[op]
                lines.append(f"    {lval} = ({lval} {bop} {rhs_c});")
            else:
                lines.append(f"    {lval} = ({lval}).{m}({rhs_c});")
    return lines

# ---------------------------------------------------------------- slot decoders

class SwitchParser:
    def __init__(self, toks, field_fn):
        self.toks = toks
        self.i = 0
        self.field_fn = field_fn
        self.label_n = 0
        self.expr_env = {"insn": "u32"}

    def expr(self):
        p = ExprParser(self.toks, self.expr_env, self.field_fn)
        p.i = self.i
        code, ty = p.parse_ternary()
        self.i = p.i
        return code, ty

    def peek(self):
        return self.toks[self.i]

    def next(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def expect(self, text):
        t = self.next()
        assert t.text == text, f"expected {text!r}, got {t.text!r}"

    def parse_block_stmts(self, label):
        """Parse statements until '}' (consumed) or EOF."""
        lines = []
        while self.peek().text not in ("}", ""):
            lines += self.parse_stmt(label)
        if self.peek().text == "}":
            self.next()
        return lines

    def parse_stmt(self, label):
        t = self.peek()
        if t.text == "switch":
            return self.parse_switch(label)
        if t.text == "if":
            return self.parse_if(label)
        if t.text == "return":
            self.next()
            code, ty = self.expr()
            self.expect(";")
            return [f"return {conv(code, ty, 'i32')};"]
        if t.text == "break":
            self.next()
            self.expect(";")
            return [f"break '{label};"]
        if t.text == "{":
            self.next()
            return self.parse_block_stmts(label)
        raise ValueError(f"unexpected statement token {t.text!r}")

    def parse_if(self, label):
        self.next()  # if
        self.expect("(")
        code, ty = self.expr()
        self.expect(")")
        assert self.peek().text == "{", "if without braces in decoder"
        self.next()
        inner = self.parse_block_stmts(label)
        out = [f"if {code} {{"]
        out += ["    " + l for l in inner]
        out.append("}")
        return out

    def parse_switch(self, label):
        self.next()  # switch
        self.expect("(")
        code, ty = self.expr()
        self.expect(")")
        self.expect("{")
        self.label_n += 1
        my = f"sw{self.label_n}"
        # collect cases: list of (kind, value, stmts)
        cases = []
        cur = None
        while self.peek().text != "}":
            t = self.peek()
            if t.text == "case":
                self.next()
                val = self.next().text
                self.expect(":")
                cur = ["case", int(val, 16) if val.lower().startswith("0x") else int(val, 10), []]
                cases.append(cur)
            elif t.text == "default":
                self.next()
                self.expect(":")
                cur = ["default", None, []]
                cases.append(cur)
            else:
                assert cur is not None, "statement before first case"
                cur[2] += self.parse_stmt(my)
        self.expect("}")
        vals = sorted({v for k, v, _ in cases if k == "case"})
        has_default = any(k == "default" for k, _, _ in cases)
        out = [f"'{my}: loop {{"]
        out.append(f"    let __v = {code};")
        if has_default:
            if vals:
                pat = " | ".join(str(v) for v in vals)
                out.append(f"    let __matched = matches!(__v, {pat});")
            else:
                out.append("    let __matched = false;")
        out.append("    let mut __hit = false;")
        for kind, val, stmts in cases:
            if kind == "case":
                guard = f"if __v == {val} || __hit {{"
            else:
                guard = "if !__matched || __hit {"
            out.append(f"    {guard}")
            out.append("        __hit = true;")
            out += ["        " + l for l in stmts]
            out.append("    }")
        out.append(f"    break '{my};")
        out.append("}")
        return out

def transpile_slot_decoder(name, body, field_fn):
    toks = tokenize(body)
    sp = SwitchParser(toks, field_fn)
    lines = sp.parse_block_stmts("root")
    assert sp.peek().kind == "eof", f"trailing tokens in {name}"
    return lines

# ---------------------------------------------------------------- main

def main():
    # --- field getters -------------------------------------------------
    getters = {}
    for m in re.finditer(r'\nField_(\w+)_Slot_(\w+)_get \(const xtensa_insnbuf insn\)', SRC):
        fname = f"Field_{m.group(1)}_Slot_{m.group(2)}_get"
        brace = SRC.find('{', m.end() - 1)
        body, _ = find_body(brace)
        getters[fname] = body
    rust_getter = {}
    for fname, body in sorted(getters.items()):
        env = {"insn": "u32"}  # insn[i] handled specially below
        # env for identifiers: only 'insn' indexing; local var declared in body
        lines = transpile_simple_body(body, {}, {}, "u32")
        rust_name = "field_" + fname[len("Field_"):-len("_get")].lower()
        rust_getter[fname] = rust_name
        # store lines for emission
        getters[fname] = (rust_name, lines)
    # NOTE: transpile_simple_body for getters needs insn[]: the expression
    # parser treats 'insn' via the index branch, which does not consult
    # env, so env={} is fine.

    # Implicit field getters return a constant (implicit operands).
    for m in re.finditer(r'\nImplicit_Field_(\w+)_get \(const xtensa_insnbuf insn ATTRIBUTE_UNUSED\)', SRC):
        fname = f"Implicit_Field_{m.group(1)}_get"
        brace = SRC.find('{', m.end() - 1)
        body, _ = find_body(brace)
        val = re.search(r'return\s+(\d+)\s*;', body).group(1)
        getters[fname] = (f"implicit_field_{m.group(1).lower()}", [f"    return {val};"])
    # --- slot get fns --------------------------------------------------
    slot_get = {}
    for m in re.finditer(r'\n(Slot_\w+_get) \(const xtensa_insnbuf insn,\s*\n\s*xtensa_insnbuf slotbuf\)', SRC):
        fname = m.group(1)
        brace = SRC.find('{', m.end() - 1)
        body, _ = find_body(brace)
        slot_get[fname] = body

    # --- slot decode fns -----------------------------------------------
    # field_fn maps the full C call name -> generated Rust fn name.
    field_fn = {}
    for fname, (rname, _lines) in getters.items():
        field_fn[fname] = rname
    decoders = {}
    for m in re.finditer(r'\n(Slot_\w+_decode) \(const xtensa_insnbuf insn\)', SRC):
        fname = m.group(1)
        brace = SRC.find('{', m.end() - 1)
        body, _ = find_body(brace)
        decoders[fname] = transpile_slot_decoder(fname, body, field_fn)

    # --- operand decode / reloc fns ------------------------------------
    def operand_fns(kind):
        out = {}
        uses = {}
        for m in re.finditer(rf'\nOperand_(\w+)_{kind} \(uint32 \*valp([^)]*)\)', SRC):
            name = m.group(1)
            brace = SRC.find('{', m.end() - 1)
            body, _ = find_body(brace)
            env = {"valp": "u32", "pc": "u32"}
            lines = transpile_simple_body(body, env, {}, "i32")
            out[name] = lines
            uses[name] = "valp" in [t.text for t in tokenize(body)]
        return out, uses
    op_decode, op_decode_uses = operand_fns("decode")
    op_ator, _ = operand_fns("ator")
    op_rtoa, _ = operand_fns("rtoa")

    # --- constant tables ------------------------------------------------
    const_tbls = {}
    for m in re.finditer(r'static const unsigned (CONST_TBL_\w+)\[\] = \{(.*?)\};', SRC, re.S):
        vals = [int(v.strip(), 0) for v in m.group(2).replace("\n", " ").split(",") if v.strip()]
        const_tbls[m.group(1)] = vals

    # --- operands table -------------------------------------------------
    i = SRC.find('static xtensa_operand_internal operands[]')
    j = SRC.find('};', i)
    ops_txt = SRC[i:j]
    op_re = re.compile(
        r'\{\s*"([^"]+)",\s*(-?\d+),\s*(-?\d+),\s*(\d+),\s*\n?\s*([^,]+),\s*\n?\s*(\w+|0),\s*(\w+|0),\s*\n?\s*(\w+|0),\s*(\w+|0)\s*\}')
    operands = []
    for m in op_re.finditer(ops_txt):
        name, field, regfile, nregs, flags, enc, dec, do_r, undo_r = m.groups()
        operands.append((name, int(field), int(regfile), int(nregs), flags.strip(),
                         dec, do_r, undo_r))
    assert len(operands) == 188, len(operands)

    # --- iclass arg arrays ----------------------------------------------
    arg_arrays = {}
    for m in re.finditer(r'static xtensa_arg_internal (Iclass_\w+)\[\] = \{(.*?)\};', SRC, re.S):
        entries = re.findall(r'\{\s*\{\s*(\d+)[^}]*\},\s*\'(.)\'\s*\}', m.group(2))
        arg_arrays[m.group(1)] = [(int(a), b) for a, b in entries]
    # iclasses table
    i = SRC.find('static xtensa_iclass_internal iclasses[]')
    j = SRC.find('};', i)
    ic_txt = SRC[i:j]
    ic_re = re.compile(
        r'\{\s*(\d+),\s*(\w+|0)(?:\s*/\*[^*]*\*/)?,\s*\n?\s*(\d+),\s*(\w+|0),\s*(\d+),\s*(\w+|0)\s*\}')
    iclasses = []
    for m in ic_re.finditer(ic_txt):
        nops, args, nstate, sargs, nif, ifs = m.groups()
        iclasses.append((int(nops), args, int(nstate), sargs, int(nif), ifs))
    assert len(iclasses) == 355, len(iclasses)
    for nops, args, nstate, sargs, nif, ifs in iclasses:
        assert nif == 0, "interface operands present"
        if nops:
            assert args in arg_arrays, args
            assert len(arg_arrays[args]) == nops, (args, nops, len(arg_arrays[args]))

    # --- opcodes ---------------------------------------------------------
    i = SRC.find('static xtensa_opcode_internal opcodes[]')
    j = SRC.find('};', i)
    oc_txt = SRC[i:j]
    oc_re = re.compile(
        r'\{\s*"([^"]+)",\s*(\d+)(?:\s*/\*[^*]*\*/)?,\s*\n?\s*([^,]+),\s*\n?\s*(\w+),\s*(\d+),\s*(\w+|0)\s*\}')
    opcodes = []
    for m in oc_re.finditer(oc_txt):
        name, iclass, flags, _enc, _nfu, _fu = m.groups()
        opcodes.append((name, int(iclass), flags.strip()))
    assert len(opcodes) == 530, len(opcodes)

    # --- regfiles --------------------------------------------------------
    i = SRC.find('static xtensa_regfile_internal regfiles[]')
    j = SRC.find('};', i)
    regfiles = re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)",', SRC[i:j])
    assert len(regfiles) == 8, regfiles

    # --- slots + formats --------------------------------------------------
    i = SRC.find('static xtensa_slot_internal slots[]')
    j = SRC.find('};', i)
    slots_txt = SRC[i:j]
    slot_re = re.compile(
        r'\{\s*"([^"]+)",\s*"([^"]+)",\s*(\d+),\s*\n?\s*(\w+),\s*(\w+),\s*\n?\s*(\w+),\s*(\w+),\s*\n?\s*(\w+),\s*"([^"]*)"\s*\}')
    slots = []
    for m in slot_re.finditer(slots_txt):
        slots.append(m.groups())
    assert len(slots) == 8, len(slots)
    # formats
    i = SRC.find('static xtensa_format_internal formats[]')
    j = SRC.find('};', i)
    fmt_re = re.compile(r'\{\s*"([^"]+)",\s*(\d+),\s*(\w+),\s*(\d+),\s*(\w+)\s*\}')
    formats = [(m.group(1), int(m.group(2)), int(m.group(4)), m.group(5)) for m in fmt_re.finditer(SRC[i:j])]
    assert len(formats) == 5, formats
    fmt_slots = {}
    for m in re.finditer(r'static int (Format_\w+_slots)\[\] = \{([^}]*)\};', SRC):
        fmt_slots[m.group(1)] = [int(v) for v in m.group(2).split(",") if v.strip()]
    # get_field_fns arrays
    gf_arrays = {}
    for m in re.finditer(r'(Slot_\w+_get_field_fns)\[\] = \{(.*?)\n\};', SRC, re.S):
        entries = [e.strip().rstrip(",") for e in m.group(2).split("\n")]
        entries = [e for e in entries if e]
        gf_arrays[m.group(1)] = entries
    assert len(gf_arrays) == 7, len(gf_arrays)  # slot0 array shared by formats 1 and 2
    for arr in gf_arrays.values():
        assert len(arr) == 135, len(arr)
    # check every referenced getter exists
    missing = set()
    for arr in gf_arrays.values():
        for e in arr:
            if e != "0" and e not in getters:
                missing.add(e)
    assert not missing, missing
    # slot -> get_field_fns array name (from slots table, field 6)
    slot_gf = [s[5] for s in slots]

    # ---------------------------------------------------------------- emit
    def rust_str(s):
        return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

    lines = []
    lines.append("// Generated by docs/round61/gen_xtensa.py from the reference")
    lines.append("// GNU Xtensa ISA tables (libr/arch/p/xtensa/gnu/xtensa-modules.c).")
    lines.append("// Do not edit by hand; regenerate instead.")
    lines.append("// Regenerate with docs/round61/gen_xtensa.py, then run")
    lines.append("// `cargo fmt`: the transpiler's parenthesised lines")
    lines.append("// exceed rustfmt's width, so the file is formatted")
    lines.append("// after generation, not by the generator.")
    lines.append("// The transpiler emits extra parentheses and keeps the C")
    lines.append("// names for the constant tables, so those lints are")
    lines.append("// silenced for this file.")
    lines.append("#![allow(unused_parens, non_upper_case_globals)]")
    lines.append("#![allow(clippy::all)] // generated code: switch loops, returns, parens")
    lines.append("")
    lines.append("/// Operand flags (xtensa-isa-internal.h).")
    lines.append("pub const OP_REGISTER: u32 = 0x1;")
    lines.append("pub const OP_PCREL: u32 = 0x2;")
    lines.append("pub const OP_INVISIBLE: u32 = 0x4;")
    lines.append("pub const OP_UNKNOWN: u32 = 0x8;")
    lines.append("")
    lines.append("/// Opcode flags (xtensa-isa-internal.h): branch=1, jump=2,")
    lines.append("/// loop=4, call=8. Stored as numbers in OPCODES.")
    lines.append("")
    for name, vals in sorted(const_tbls.items()):
        lines.append(f"pub static {name}: &[u32] = &[{', '.join(str(v) for v in vals)}];")
    lines.append("")
    # field getters
    for fname, (rname, body_lines) in sorted(getters.items(), key=lambda kv: kv[1][0]):
        param = "_insn" if rname.startswith("implicit_field_") else "insn"
        lines.append(f"pub fn {rname}({param}: &[u32; 2]) -> u32 {{")
        lines += body_lines
        lines.append("}")
        lines.append("")
    # slot get fns
    for fname, body in sorted(slot_get.items()):
        rname = "slotget_" + fname[len("Slot_"):-len("_get")].lower()
        env = {}
        blines = transpile_simple_body(body, env, {}, "u32")
        # body assigns slotbuf[0]/slotbuf[1]; wrap with a local array
        lines.append(f"pub fn {rname}(insn: &[u32; 2]) -> [u32; 2] {{")
        lines.append("    let mut slotbuf = [0u32; 2];")
        lines += blines
        lines.append("    slotbuf")
        lines.append("}")
        lines.append("")
    slot_get_rust = {f: "slotget_" + f[len("Slot_"):-len("_get")].lower() for f in slot_get}
    # slot decoders
    for fname, body_lines in sorted(decoders.items()):
        rname = "slotdec_" + fname[len("Slot_"):-len("_decode")].lower()
        lines.append(f"pub fn {rname}(insn: &[u32; 2]) -> i32 {{")
        lines += ["    " + l if l else l for l in body_lines]
        lines.append("}")
        lines.append("")
    dec_rust = {f: "slotdec_" + f[len("Slot_"):-len("_decode")].lower() for f in decoders}
    # operand decode fns (param is `_valp` when the body ignores it)
    for name, body_lines in sorted(op_decode.items()):
        param = "valp" if op_decode_uses.get(name) else "_valp"
        lines.append(f"pub fn operand_{name}_decode({param}: &mut u32) -> i32 {{")
        lines += body_lines
        lines.append("}")
        lines.append("")
    for name, body_lines in sorted(op_ator.items()):
        lines.append(f"pub fn operand_{name}_ator(valp: &mut u32, pc: u32) -> i32 {{")
        lines += body_lines
        lines.append("}")
        lines.append("")
    for name, body_lines in sorted(op_rtoa.items()):
        lines.append(f"pub fn operand_{name}_rtoa(valp: &mut u32, pc: u32) -> i32 {{")
        lines += body_lines
        lines.append("}")
        lines.append("")
    # operand table
    flagmap = {"0": "0", "XTENSA_OPERAND_IS_PCRELATIVE": "OP_PCREL",
               "XTENSA_OPERAND_IS_REGISTER": "OP_REGISTER",
               "XTENSA_OPERAND_IS_REGISTER | XTENSA_OPERAND_IS_INVISIBLE": "OP_REGISTER | OP_INVISIBLE",
               "XTENSA_OPERAND_IS_REGISTER | XTENSA_OPERAND_IS_UNKNOWN": "OP_REGISTER | OP_UNKNOWN"}
    lines.append("pub type DecodeFn = fn(&mut u32) -> i32;")
    lines.append("pub type RelocFn = fn(&mut u32, u32) -> i32;")
    lines.append("")
    lines.append("pub struct Operand {")
    lines.append("    #[allow(dead_code)] // kept for parity with the C table; the printer reads the rest")
    lines.append("    pub name: &'static str,")
    lines.append("    pub field: i32,")
    lines.append("    pub regfile: i32,")
    lines.append("    pub num_regs: u32,")
    lines.append("    pub flags: u32,")
    lines.append("    pub decode: DecodeFn,")
    lines.append("    #[allow(dead_code)] // encode-side only; disassembly uses undo_reloc")
    lines.append("    pub do_reloc: Option<RelocFn>,")
    lines.append("    pub undo_reloc: Option<RelocFn>,")
    lines.append("}")
    lines.append("")
    lines.append("pub static OPERANDS: &[Operand] = &[")
    need_identity = False
    for (name, field, regfile, nregs, flags, dec, do_r, undo_r) in operands:
        if dec == "0":
            need_identity = True
            dec_fn = "operand_identity"
        else:
            dec_fn = f"operand_{dec[len('Operand_'):-len('_decode')]}_decode"
        if do_r == "0":
            do_fn = "None"
        else:
            do_fn = f"Some(operand_{do_r[len('Operand_'):-len('_ator')]}_ator)"
        if undo_r == "0":
            undo_fn = "None"
        else:
            undo_fn = f"Some(operand_{undo_r[len('Operand_'):-len('_rtoa')]}_rtoa)"
        lines.append(f"    Operand {{ name: {rust_str(name)}, field: {field}, regfile: {regfile}, num_regs: {nregs}, flags: {flagmap[flags]}, decode: {dec_fn}, do_reloc: {do_fn}, undo_reloc: {undo_fn} }},")
    lines.append("];")
    lines.append("")
    if need_identity:
        lines.append("pub fn operand_identity(_valp: &mut u32) -> i32 { 0 }")
        lines.append("")
    # iclasses: per-iclass operand list
    lines.append("pub static ICLASSES: &[&[(usize, u8)]] = &[")
    for (nops, args, _ns, _sa, _nif, _ifs) in iclasses:
        if nops == 0:
            lines.append("    &[],")
        else:
            ents = ", ".join(f"({oid}, b'{c}')" for oid, c in arg_arrays[args])
            lines.append(f"    &[{ents}],")
    lines.append("];")
    lines.append("")
    # opcodes
    opcflag = {"0": "0", "XTENSA_OPCODE_IS_BRANCH": "1",
               "XTENSA_OPCODE_IS_JUMP": "2", "XTENSA_OPCODE_IS_LOOP": "4",
               "XTENSA_OPCODE_IS_CALL": "8"}
    lines.append("pub static OPCODES: &[(&str, usize, u32)] = &[")
    for (name, iclass, flags) in opcodes:
        lines.append(f"    ({rust_str(name)}, {iclass}, {opcflag[flags]}),")
    lines.append("];")
    lines.append("")
    lines.append("pub static REGFILES: &[(&str, &str)] = &[")
    for (name, short) in regfiles:
        lines.append(f"    ({rust_str(name)}, {rust_str(short)}),")
    lines.append("];")
    lines.append("")
    # formats: (name, length, slot ids)
    lines.append("pub static FORMATS: &[(&str, usize, &[usize])] = &[")
    for (fname, flen, _nslots, slots_arr) in formats:
        sids = ", ".join(str(v) for v in fmt_slots[slots_arr])
        lines.append(f"    ({rust_str(fname)}, {flen}, &[{sids}]),")
    lines.append("];")
    lines.append("")
    # slot get / decode dispatch
    lines.append("pub fn slot_get(slot: usize, insn: &[u32; 2]) -> [u32; 2] {")
    lines.append("    match slot {")
    for idx, s in enumerate(slots):
        get_fn = slot_get_rust[s[3]]
        lines.append(f"        {idx} => {get_fn}(insn),")
    lines.append("        _ => [0, 0],")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append("pub fn slot_decode(slot: usize, insn: &[u32; 2]) -> i32 {")
    lines.append("    match slot {")
    for idx, s in enumerate(slots):
        dec_fn = dec_rust[s[7]]
        lines.append(f"        {idx} => {dec_fn}(insn),")
    lines.append("        _ => -1,")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    # get_field dispatch
    lines.append("pub fn get_field(slot: usize, field: usize, insn: &[u32; 2]) -> Option<u32> {")
    lines.append("    Some(match (slot, field) {")
    for slot_idx, gf_name in enumerate(slot_gf):
        for field_id, getter in enumerate(gf_arrays[gf_name]):
            if getter == "0":
                continue
            rname = getters[getter][0]
            lines.append(f"        ({slot_idx}, {field_id}) => {rname}(insn),")
    lines.append("        _ => return None,")
    lines.append("    })")
    lines.append("}")
    lines.append("")
    with open(OUT, "w") as f:
        f.write("\n".join(lines))
    print(f"wrote {OUT}: {len(lines)} lines")
    print(f"getters={len(getters)} slot_get={len(slot_get)} decoders={len(decoders)} "
          f"op_decode={len(op_decode)} ator={len(op_ator)} rtoa={len(op_rtoa)} "
          f"operands={len(operands)} iclasses={len(iclasses)} opcodes={len(opcodes)}")

if __name__ == "__main__":
    main()

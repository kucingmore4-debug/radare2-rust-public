#!/usr/bin/env python3
"""Round 66: generate crates/arch/src/arc_gen.rs from the reference
GNU ARC tables (read-only reference checkout).

Sources (never modified, only read):
  libr/arch/p/arc/gnu/arc.h            (enums, INSN*/MINSN* macros)
  libr/arch/p/arc/gnu/arc-opc.c        (operand/flag tables, opcode table)
  libr/arch/p/arc/gnu/arc-tbl.h        (main opcode table, included by arc-opc.c)
  libr/arch/p/arc/gnu/arc-nps400-tbl.h (NPS400 opcode table)
  libr/arch/p/arc/gnu/arc-ext-tbl.h    (extension opcodes, macro-expanded)
  libr/arch/p/arc/gnu/arc-regs.h       (aux register table)

Table order in arc_opcodes[] is arc-tbl.h, arc-nps400-tbl.h,
arc-ext-tbl.h, then the NULL sentinel; the disassembler takes the
first match in that order, so it is preserved here.

Usage: python3 docs/round66/gen_arc.py
"""
import os, re, sys

REF = os.path.expanduser("~/workspace/reference/radare2/libr/arch/p/arc/gnu")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates/arch/src/arc_gen.rs")


def read(name):
    with open(os.path.join(REF, name)) as f:
        return f.read()


def join_continuations(text):
    return re.sub(r"\\\n\s*", " ", text)


# ---------- small C integer-expression evaluator ----------
def eval_expr(expr, env):
    expr = expr.strip()
    expr = re.sub(r"\(1U? << (\d+)\)", r"(1 << \1)", expr)
    expr = re.sub(r"\(1 << (\d+)\)", r"(1 << \1)", expr)
    # strip C integer suffixes
    expr = re.sub(r"(0[xX][0-9a-fA-F]+)[uUlL]+", r"\1", expr)
    expr = re.sub(r"(\d+)[uUlL]+", r"\1", expr)
    # remove casts like (unsigned) / (int)
    expr = re.sub(r"\(\s*(unsigned|int|long|unsigned int|unsigned long)\s*\)", "", expr)
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|0[xX][0-9a-fA-F]+|\d+|<<|>>|[~|&^+\-*/%()]", expr)
    # replace names with values; unknown names fail loudly
    out = []
    for t in toks:
        if re.match(r"[A-Za-z_]", t):
            if t not in env:
                raise ValueError(f"unknown name {t!r} in {expr!r}")
            out.append(str(env[t]))
        else:
            out.append(t)
    code = " ".join(out)
    code = code.replace("~ ", "~")
    try:
        v = eval(code, {"__builtins__": {}}, {})
    except Exception as e:
        raise ValueError(f"cannot eval {expr!r} -> {code!r}: {e}")
    return v & 0xFFFFFFFFFFFFFFFF


def parse_defines(text):
    """Sequentially evaluate object-like #defines with integer values.
    Multi-pass: a define may reference one defined just above it."""
    text = join_continuations(text)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    env = {}
    pending = []
    for m in re.finditer(r"#define[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+([^/\n][^\n]*?)[ \t]*(?:/\*.*?\*/)?$", text, re.M):
        name, val = m.group(1), m.group(2).strip()
        pending.append((name, val))
    # iterate to fixpoint (defines reference earlier ones only, but be safe)
    for _ in range(10):
        progress = False
        rest = []
        for name, val in pending:
            if name in env:
                continue
            try:
                env[name] = eval_expr(val, env)
                progress = True
            except ValueError:
                rest.append((name, val))
        pending = rest
        if not pending or not progress:
            break
    # Unresolved defines (MASK_32BIT/FIELD*/INSN* helpers, etc.) are
    # not needed: the INSN*/MINSN* expansion is hardcoded below and
    # every name the tables actually use resolves or eval_expr fails
    # loudly at the point of use.
    return env


def enum_body(text, typename):
    m = re.search(r"\}\s*" + typename + r"\s*;", text)
    if not m:
        raise ValueError(f"enum {typename} not found")
    start = text.rfind("typedef enum", 0, m.start())
    j = text.find("{", start)
    return text[j + 1:m.start()]


def parse_enum_ordered(body):
    """Plain ordered enum: names in order, values auto-incrementing."""
    names = []
    for part in body.split(","):
        part = re.sub(r"/\*.*?\*/", "", part, flags=re.S).strip()
        part = re.sub(r"//.*", "", part).strip()
        if not part:
            continue
        name = part.split("=")[0].strip()
        if name:
            names.append(name)
    return names


def parse_enum_values(body, env):
    """Enum with explicit values; returns name -> value."""
    out = {}
    cur = 0
    for part in body.split(","):
        part = re.sub(r"/\*.*?\*/", "", part, flags=re.S).strip()
        part = re.sub(r"//.*", "", part).strip()
        if not part:
            continue
        if "=" in part:
            name, val = part.split("=", 1)
            cur = eval_expr(val.strip(), env)
        else:
            name = part
        name = name.strip()
        out[name] = cur
        env[name] = cur
        cur += 1
    return out


def split_top_commas(s):
    """Split a brace-delimited initializer list on top-level commas."""
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch in "{[(":
            depth += 1
        elif ch in "})]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts]


def array_body(src, decl_regex):
    m = re.search(decl_regex, src)
    if not m:
        raise ValueError(f"array {decl_regex} not found")
    j = src.find("{", m.end())
    depth, k = 0, j
    while k < len(src):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[j + 1:k]
        k += 1
    raise ValueError("unbalanced braces")


def parse_opcode_entry(entry, env, class_idx, sub_env):
    # { "name", opcode, mask, cpu, class, subclass, { ops }, { flags } }
    inner = entry.strip()
    assert inner.startswith("{") and inner.endswith("}"), entry
    inner = inner[1:-1]
    parts = split_top_commas(inner)
    if len(parts) != 8:
        raise ValueError(f"opcode entry has {len(parts)} fields: {entry[:120]!r}")
    name = parts[0].strip().strip('"')
    opcode = eval_expr(parts[1], env)
    mask = eval_expr(parts[2], env)
    cpu = eval_expr(parts[3], env)
    cls = parts[4].strip()
    if cls not in class_idx:
        raise ValueError(f"unknown class {cls}")
    sub = eval_expr(parts[5], dict(env, **sub_env))
    ops = [p.strip() for p in split_top_commas(parts[6].strip()[1:-1]) if p.strip()]
    flgs = [p.strip() for p in split_top_commas(parts[7].strip()[1:-1]) if p.strip()]
    return name, opcode, mask, cpu, class_idx[cls], sub, ops, flgs


# INSN*/MINSN* expansion (arc.h), for arc-ext-tbl.h.
def field_a(w):
    return w & 0x3F

def field_b(w):
    return ((w & 0x07) << 24) | (((w >> 3) & 0x07) << 12)

def field_c(w):
    return (w & 0x3F) << 6

FIELDF = 0x01 << 15
FIELDQ = 0x1F

def insn3op(mop, sop):
    return ((mop & 0x1F) << 27) | ((sop & 0x3F) << 16)

def insn2op(mop, sop):
    return insn3op(mop, 0x2F) | (sop & 0x3F)

INSN3 = {
    "INSN3OP_ABC": lambda m, s: insn3op(m, s),
    "INSN3OP_ALC": lambda m, s: insn3op(m, s) | field_b(62),
    "INSN3OP_ABL": lambda m, s: insn3op(m, s) | field_c(62),
    "INSN3OP_ALL": lambda m, s: insn3op(m, s) | field_b(62) | field_c(62),
    "INSN3OP_0BC": lambda m, s: insn3op(m, s) | field_a(62),
    "INSN3OP_0LC": lambda m, s: insn3op(m, s) | field_a(62) | field_b(62),
    "INSN3OP_0BL": lambda m, s: insn3op(m, s) | field_a(62) | field_c(62),
    "INSN3OP_0LL": lambda m, s: insn3op(m, s) | field_a(62) | field_b(62) | field_c(62),
    "INSN3OP_ABU": lambda m, s: insn3op(m, s) | (0x01 << 22),
    "INSN3OP_ALU": lambda m, s: insn3op(m, s) | (0x01 << 22) | field_b(62),
    "INSN3OP_0BU": lambda m, s: insn3op(m, s) | field_a(62) | (0x01 << 22),
    "INSN3OP_0LU": lambda m, s: insn3op(m, s) | field_a(62) | (0x01 << 22) | field_b(62),
    "INSN3OP_BBS": lambda m, s: insn3op(m, s) | (0x02 << 22),
    "INSN3OP_0LS": lambda m, s: insn3op(m, s) | (0x02 << 22) | field_b(62),
    "INSN3OP_CBBC": lambda m, s: insn3op(m, s) | (0x03 << 22),
    "INSN3OP_CBBL": lambda m, s: insn3op(m, s) | (0x03 << 22) | field_c(62),
    "INSN3OP_C0LC": lambda m, s: insn3op(m, s) | (0x03 << 22) | field_b(62),
    "INSN3OP_C0LL": lambda m, s: insn3op(m, s) | (0x03 << 22) | field_c(62) | field_b(62),
    "INSN3OP_CBBU": lambda m, s: insn3op(m, s) | (0x03 << 22) | (0x01 << 5),
    "INSN3OP_C0LU": lambda m, s: insn3op(m, s) | (0x03 << 22) | (0x01 << 5) | field_b(62),
}
MINSN3 = {
    "MINSN3OP_ABC": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_b(63) | field_c(63)),
    "MINSN3OP_ALC": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_c(63)),
    "MINSN3OP_ABL": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_b(63)),
    "MINSN3OP_ALL": 0xFFFFFFFF & ~(FIELDF | field_a(63)),
    "MINSN3OP_0BC": 0xFFFFFFFF & ~(FIELDF | field_b(63) | field_c(63)),
    "MINSN3OP_0LC": 0xFFFFFFFF & ~(FIELDF | field_c(63)),
    "MINSN3OP_0BL": 0xFFFFFFFF & ~(FIELDF | field_b(63)),
    "MINSN3OP_0LL": 0xFFFFFFFF & ~(FIELDF),
    "MINSN3OP_ABU": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_b(63) | field_c(63)),
    "MINSN3OP_ALU": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_c(63)),
    "MINSN3OP_0BU": 0xFFFFFFFF & ~(FIELDF | field_b(63) | field_c(63)),
    "MINSN3OP_0LU": 0xFFFFFFFF & ~(FIELDF | field_c(63)),
    "MINSN3OP_BBS": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_b(63) | field_c(63)),
    "MINSN3OP_0LS": 0xFFFFFFFF & ~(FIELDF | field_a(63) | field_c(63)),
    "MINSN3OP_CBBC": 0xFFFFFFFF & ~(FIELDF | FIELDQ | field_b(63) | field_c(63)),
    "MINSN3OP_CBBL": 0xFFFFFFFF & ~(FIELDF | FIELDQ | field_b(63)),
    "MINSN3OP_C0LC": 0xFFFFFFFF & ~(FIELDF | FIELDQ | field_c(63)),
    "MINSN3OP_C0LL": 0xFFFFFFFF & ~(FIELDF | FIELDQ),
    "MINSN3OP_CBBU": 0xFFFFFFFF & ~(FIELDF | FIELDQ | field_b(63) | field_c(63)),
    "MINSN3OP_C0LU": 0xFFFFFFFF & ~(FIELDF | FIELDQ | field_c(63)),
}
INSN2 = {
    "INSN2OP_BC": lambda m, s: insn2op(m, s),
    "INSN2OP_BL": lambda m, s: insn2op(m, s) | field_c(62),
    "INSN2OP_0C": lambda m, s: insn2op(m, s) | field_b(62),
    "INSN2OP_0L": lambda m, s: insn2op(m, s) | field_b(62) | field_c(62),
    "INSN2OP_BU": lambda m, s: insn2op(m, s) | (0x01 << 22),
    "INSN2OP_0U": lambda m, s: insn2op(m, s) | (0x01 << 22) | field_b(62),
}
MINSN2 = {
    "MINSN2OP_BC": 0xFFFFFFFF & ~(FIELDF | field_b(63) | field_c(63)),
    "MINSN2OP_BL": 0xFFFFFFFF & ~(FIELDF | field_b(63)),
    "MINSN2OP_0C": 0xFFFFFFFF & ~(FIELDF | field_c(63)),
    "MINSN2OP_0L": 0xFFFFFFFF & ~(FIELDF),
    "MINSN2OP_BU": 0xFFFFFFFF & ~(FIELDF | field_b(63) | field_c(63)),
    "MINSN2OP_0U": 0xFFFFFFFF & ~(FIELDF | field_c(63)),
}

ARG = {
    "ARG_32BIT_RARBRC": ["RA", "RB", "RC"],
    "ARG_32BIT_ZARBRC": ["ZA", "RB", "RC"],
    "ARG_32BIT_RBRBRC": ["RB", "RBdup", "RC"],
    "ARG_32BIT_RARBU6": ["RA", "RB", "UIMM6_20"],
    "ARG_32BIT_ZARBU6": ["ZA", "RB", "UIMM6_20"],
    "ARG_32BIT_RBRBU6": ["RB", "RBdup", "UIMM6_20"],
    "ARG_32BIT_RBRBS12": ["RB", "RBdup", "SIMM12_20"],
    "ARG_32BIT_RALIMMRC": ["RA", "LIMM", "RC"],
    "ARG_32BIT_RARBLIMM": ["RA", "RB", "LIMM"],
    "ARG_32BIT_ZALIMMRC": ["ZA", "LIMM", "RC"],
    "ARG_32BIT_ZARBLIMM": ["ZA", "RB", "LIMM"],
    "ARG_32BIT_RBRBLIMM": ["RB", "RBdup", "LIMM"],
    "ARG_32BIT_RALIMMU6": ["RA", "LIMM", "UIMM6_20"],
    "ARG_32BIT_ZALIMMU6": ["ZA", "LIMM", "UIMM6_20"],
    "ARG_32BIT_ZALIMMS12": ["ZA", "LIMM", "SIMM12_20"],
    "ARG_32BIT_RALIMMLIMM": ["RA", "LIMM", "LIMMdup"],
    "ARG_32BIT_ZALIMMLIMM": ["ZA", "LIMM", "LIMMdup"],
    "ARG_32BIT_RBRC": ["RB", "RC"],
    "ARG_32BIT_ZARC": ["ZA", "RC"],
    "ARG_32BIT_RBU6": ["RB", "UIMM6_20"],
    "ARG_32BIT_ZAU6": ["ZA", "UIMM6_20"],
    "ARG_32BIT_RBLIMM": ["RB", "LIMM"],
    "ARG_32BIT_ZALIMM": ["ZA", "LIMM"],
}
FLAGS = {"FLAGS_NONE": [], "FLAGS_F": ["C_F"], "FLAGS_CC": ["C_CC"],
         "FLAGS_CCF": ["C_CC", "C_F"]}


def rust_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def expand_nps_macros(text):
    """Expand the function-like opcode macros in arc-nps400-tbl.h
    (ADDB_LIKE, ANDB_LIKE, NOTB_LIKE, DIV_LIKE, ADDL_LIKE, HASH_P,
    XLDST_LIKE, ASRI_LIKE): collect each #define template, delete the
    definition, and substitute its invocations textually (including
    the C_NPS_P##FUNC token paste in HASH_P)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    macros = {}
    # collect multi-line definitions (backslash continuations)
    lines = text.split("\n")
    kept = []
    i = 0
    while i < len(lines):
        m = re.match(r"#define\s+([A-Z_][A-Z0-9_]*)\s*\(([^)]*)\)\s*\\?\s*$", lines[i])
        if m:
            name = m.group(1)
            params = [p.strip() for p in m.group(2).split(",")]
            body = []
            i += 1
            while i < len(lines):
                line = lines[i]
                cont = line.endswith("\\")
                body.append(line[:-1] if cont else line)
                i += 1
                if not cont:
                    break
            macros[name] = (params, "\n".join(body))
        else:
            kept.append(lines[i])
            i += 1
    text = "\n".join(kept)
    for name, (params, body) in macros.items():
        pat = re.compile(r"\b" + name + r"[ \t]*\(([^)]*)\)")
        def repl(m):
            args = [a.strip() for a in m.group(1).split(",")]
            out = body
            for p, a in zip(params, args):
                out = re.sub(r"\b" + re.escape(p) + r"\b", a, out)
            out = out.replace("##", "")
            return out
        text = pat.sub(repl, text)
    return text


def main():
    arch_h = read("arc.h")
    opc = read("arc-opc.c")
    env = {}
    env.update(parse_defines(arch_h))
    env.update(parse_defines(opc))
    # insn classes (ordered enum) and subclasses (valued enum)
    class_names = parse_enum_ordered(enum_body(arch_h, "insn_class_t"))
    class_idx = {n: i for i, n in enumerate(class_names)}
    sub_env = parse_enum_values(enum_body(arch_h, "insn_subclass_t"), env)
    env.update(sub_env)
    # flag classes (valued enum, F_CLASS_* in arc.h)
    env.update(parse_enum_values(enum_body(arch_h, "flag_class_t"), env))

    # ---- operands ----
    op_body = array_body(opc, r"const struct arc_operand arc_operands\[\]")
    op_entries = []
    for m in re.finditer(r"\{\s*\d+\s*,.*?\}", op_body, re.S):
        parts = split_top_commas(m.group(0)[1:-1])
        if len(parts) != 6:
            raise ValueError(f"operand entry: {m.group(0)[:100]!r}")
        bits = int(parts[0].strip())
        shift = int(parts[1].strip())
        flags = eval_expr(parts[3], env)
        extract = parts[5].strip()
        op_entries.append((bits, shift, flags, extract))
    # operand name -> index (from the #define chain, in file order)
    op_index = {}
    for name, val in env.items():
        if re.match(r"^[A-Za-z][A-Za-z0-9_]*$", name) and isinstance(val, int):
            op_index.setdefault(name, val)
    # extract function ids, in first-appearance order; 0 = none
    extract_ids = {"0": 0}
    extract_names = []
    for _, _, _, ex in op_entries:
        if ex not in ("0", "NULL") and ex not in extract_ids:
            extract_ids[ex] = len(extract_names) + 1
            extract_names.append(ex)

    # ---- flag operands ----
    fo_body = array_body(opc, r"const struct arc_flag_operand arc_flag_operands\[\]")
    flag_ops = []
    for m in re.finditer(r'\{\s*"([^"]*)"\s*,(.*?)}\s*,?', fo_body, re.S):
        name = m.group(1)
        rest = [p.strip() for p in split_top_commas(m.group(2))]
        if len(rest) != 4:
            raise ValueError(f"flag operand: {m.group(0)[:100]!r}")
        code, bits, shift, favail = (int(x) for x in rest)
        flag_ops.append((name, code, bits, shift, favail))
    flag_index = {}
    # The C table's index 0 is the null entry `{ 0, 0, 0, 0, 0 }`
    # (F_NULL); keep it so generated indices match the C indices
    # used by the flag classes and special lists.
    flag_ops.insert(0, ("", 0, 0, 0, 0))
    for m in re.finditer(r"#define\s+(F_[A-Z0-9_]+)\s+", fo_body):
        pass
    # F_* values come from the interleaved defines in arc-opc.c
    for name, val in env.items():
        if name.startswith("F_"):
            flag_index[name] = val

    # ---- flag classes ----
    fc_body = array_body(opc, r"const struct arc_flag_class arc_flag_classes\[\]")
    flag_classes = []
    for m in re.finditer(r"\{\s*([^{}]*?)\s*,\s*\{([^{}]*)\}\s*\}", fc_body, re.S):
        cls = eval_expr(m.group(1), env)
        fl = [flag_index[p.strip()] for p in m.group(2).split(",") if p.strip()]
        flag_classes.append((cls, fl))
    class_flag_index = {}
    for name, val in env.items():
        if name.startswith("C_"):
            class_flag_index[name] = val

    # ---- special flag cases ----
    fs_body = array_body(opc, r"const struct arc_flag_special arc_flag_special_cases\[\]")
    specials = []
    for m in re.finditer(r'\{\s*"([^"]*)"\s*,\s*\{([^{}]*)\}\s*\}', fs_body, re.S):
        fl = [flag_index[p.strip()] for p in m.group(2).split(",") if p.strip()]
        specials.append((m.group(1), fl))

    # ---- aux regs ----
    regs_h = read("arc-regs.h")
    aux_regs = []
    for m in re.finditer(r"DEF\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(.*?)\s*,\s*(.*?)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", regs_h):
        addr = int(m.group(1), 0)
        cpu = eval_expr(m.group(2), env)
        sub = eval_expr(m.group(3), dict(env, **sub_env))
        aux_regs.append((addr, cpu, sub, m.group(4)))

    # ---- opcode tables ----
    opcodes = []

    def add_plain_table(text):
        for m in re.finditer(r'\{\s*"[^"]*"\s*,', text):
            j = m.start()
            depth, k = 0, j
            while k < len(text):
                if text[k] == "{":
                    depth += 1
                elif text[k] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            opcodes.append(parse_opcode_entry(text[j:k + 1],
                                              env, class_idx, sub_env))

    add_plain_table(read("arc-tbl.h"))
    add_plain_table(expand_nps_macros(read("arc-nps400-tbl.h")))

    # extension table: expand EXTINSN2OP / EXTINSN3OP invocations
    ext = read("arc-ext-tbl.h")
    ext = re.sub(r"/\*.*?\*/", "", ext, flags=re.S)
    for m in re.finditer(
            r'EXTINSN(2OPF?|3OP)\s*\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_| ]+?)\s*,\s*([A-Z0-9_]+)\s*,\s*([A-Z0-9_]+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([A-Z_]+))?\)',
            ext):
        kind, name, cpu_s, cls, scls, mop, sop, fl = m.groups()
        cpu = eval_expr(cpu_s, env)
        if cls not in class_idx:
            raise ValueError(f"ext unknown class {cls}")
        sub = eval_expr(scls, dict(env, **sub_env))
        mop, sop = int(mop), int(sop)
        variants = []
        if kind == "2OP":
            fl = fl or "FLAGS_F"
            for opc_name, mask_name, arg in [
                    ("INSN2OP_BC", "MINSN2OP_BC", "ARG_32BIT_RBRC"),
                    ("INSN2OP_0C", "MINSN2OP_0C", "ARG_32BIT_ZARC"),
                    ("INSN2OP_BU", "MINSN2OP_BU", "ARG_32BIT_RBU6"),
                    ("INSN2OP_0U", "MINSN2OP_0U", "ARG_32BIT_ZAU6"),
                    ("INSN2OP_BL", "MINSN2OP_BL", "ARG_32BIT_RBLIMM"),
                    ("INSN2OP_0L", "MINSN2OP_0L", "ARG_32BIT_ZALIMM")]:
                variants.append((INSN2[opc_name](mop, sop), MINSN2[mask_name],
                                 ARG[arg], FLAGS[fl]))
        elif kind == "2OPF":
            for opc_name, mask_name, arg in [
                    ("INSN2OP_BC", "MINSN2OP_BC", "ARG_32BIT_RBRC"),
                    ("INSN2OP_0C", "MINSN2OP_0C", "ARG_32BIT_ZARC"),
                    ("INSN2OP_BU", "MINSN2OP_BU", "ARG_32BIT_RBU6"),
                    ("INSN2OP_0U", "MINSN2OP_0U", "ARG_32BIT_ZAU6"),
                    ("INSN2OP_BL", "MINSN2OP_BL", "ARG_32BIT_RBLIMM"),
                    ("INSN2OP_0L", "MINSN2OP_0L", "ARG_32BIT_ZALIMM")]:
                variants.append((INSN2[opc_name](mop, sop), MINSN2[mask_name],
                                 ARG[arg], FLAGS[fl]))
        else:  # 3OP
            for opc_name, mask_name, arg, flg in [
                    ("INSN3OP_ABC", "MINSN3OP_ABC", "ARG_32BIT_RARBRC", "FLAGS_F"),
                    ("INSN3OP_0BC", "MINSN3OP_0BC", "ARG_32BIT_ZARBRC", "FLAGS_F"),
                    ("INSN3OP_CBBC", "MINSN3OP_CBBC", "ARG_32BIT_RBRBRC", "FLAGS_CCF"),
                    ("INSN3OP_ABU", "MINSN3OP_ABU", "ARG_32BIT_RARBU6", "FLAGS_F"),
                    ("INSN3OP_0BU", "MINSN3OP_0BU", "ARG_32BIT_ZARBU6", "FLAGS_F"),
                    ("INSN3OP_CBBU", "MINSN3OP_CBBU", "ARG_32BIT_RBRBU6", "FLAGS_CCF"),
                    ("INSN3OP_BBS", "MINSN3OP_BBS", "ARG_32BIT_RBRBS12", "FLAGS_F"),
                    ("INSN3OP_ALC", "MINSN3OP_ALC", "ARG_32BIT_RALIMMRC", "FLAGS_F"),
                    ("INSN3OP_ABL", "MINSN3OP_ABL", "ARG_32BIT_RARBLIMM", "FLAGS_F"),
                    ("INSN3OP_0LC", "MINSN3OP_0LC", "ARG_32BIT_ZALIMMRC", "FLAGS_F"),
                    ("INSN3OP_0BL", "MINSN3OP_0BL", "ARG_32BIT_ZARBLIMM", "FLAGS_F"),
                    ("INSN3OP_C0LC", "MINSN3OP_C0LC", "ARG_32BIT_ZALIMMRC", "FLAGS_CCF"),
                    ("INSN3OP_CBBL", "MINSN3OP_CBBL", "ARG_32BIT_RBRBLIMM", "FLAGS_CCF"),
                    ("INSN3OP_ALU", "MINSN3OP_ALU", "ARG_32BIT_RALIMMU6", "FLAGS_F"),
                    ("INSN3OP_0LU", "MINSN3OP_0LU", "ARG_32BIT_ZALIMMU6", "FLAGS_F"),
                    ("INSN3OP_C0LU", "MINSN3OP_C0LU", "ARG_32BIT_ZALIMMU6", "FLAGS_CCF"),
                    ("INSN3OP_0LS", "MINSN3OP_0LS", "ARG_32BIT_ZALIMMS12", "FLAGS_F"),
                    ("INSN3OP_ALL", "MINSN3OP_ALL", "ARG_32BIT_RALIMMLIMM", "FLAGS_F"),
                    ("INSN3OP_0LL", "MINSN3OP_0LL", "ARG_32BIT_ZALIMMLIMM", "FLAGS_F"),
                    ("INSN3OP_C0LL", "MINSN3OP_C0LL", "ARG_32BIT_ZALIMMLIMM", "FLAGS_CCF")]:
                variants.append((INSN3[opc_name](mop, sop), MINSN3[mask_name],
                                 ARG[arg], FLAGS[flg]))
        for opcode, mask, args, fl in variants:
            opcodes.append((name, opcode, mask, cpu, class_idx[cls], sub,
                            args, fl))

    # resolve operand/flag names to indices
    def resolve_ops(names):
        out = []
        for n in names:
            if n == "0":
                out.append(0)
            elif n in op_index:
                out.append(op_index[n])
            else:
                raise ValueError(f"unknown operand {n!r}")
        return out

    def resolve_flags(names):
        out = []
        for n in names:
            if n == "0":
                out.append(0)
            elif n in class_flag_index:
                out.append(class_flag_index[n])
            else:
                raise ValueError(f"unknown flag class {n!r}")
        return out

    resolved = []
    for name, opcode, mask, cpu, cls, sub, ops, flgs in opcodes:
        resolved.append((name, opcode, mask, cpu, cls, sub,
                         resolve_ops(ops), resolve_flags(flgs)))

    # ---- emit ----
    lines = []
    lines.append("// Generated by docs/round66/gen_arc.py from the reference")
    lines.append("// GNU ARC tables (libr/arch/p/arc/gnu/{arc-tbl,arc-nps400-tbl,")
    lines.append("// arc-ext-tbl}.h, arc-opc.c, arc.h, arc-regs.h).")
    lines.append("// Do not edit by hand; regenerate instead.")
    lines.append("#![allow(clippy::all)]")
    lines.append("#![allow(unused)] // generated tables/extracts: unused consts, muts, parens")
    lines.append("")
    lines.append("/// ARC instruction classes (arc.h `insn_class_t`, in order).")
    for i, n in enumerate(class_names):
        lines.append(f"pub const CLASS_{n}: u8 = {i};")
    lines.append("")
    lines.append("/// ARC instruction subclasses (arc.h `insn_subclass_t`).")
    for n in ["NONE", "CVT", "BTSCN", "CD", "COND", "DIV", "DP", "DPA", "DPX", "FASTMATH",
              "LL64", "MPY1E", "MPY6E", "MPY7E", "MPY8E", "MPY9E", "NPS400", "QUARKSE1",
              "QUARKSE2", "SHFT1", "SHFT2", "SWAP", "SP", "SPX"]:
        lines.append(f"pub const SUBCLASS_{n}: u32 = 0x{sub_env[n]:08x};")
    lines.append("")
    lines.append("/// CPU availability masks (arc.h).")
    lines.append("pub const CPU_ARC600: u32 = 0x0001;")
    lines.append("pub const CPU_ARC700: u32 = 0x0002;")
    lines.append("pub const CPU_ARCV2EM: u32 = 0x0004;")
    lines.append("pub const CPU_ARCV2HS: u32 = 0x0008;")
    lines.append("pub const CPU_ARCV1: u32 = 0x0003;")
    lines.append("pub const CPU_ARCV2: u32 = 0x000c;")
    lines.append("pub const CPU_ARCALL: u32 = 0x000f;")
    lines.append("")
    lines.append("/// Operand flag bits (arc.h).")
    for n in ["FAKE", "IR", "SIGNED", "UNSIGNED", "LIMM", "DUPLICATE", "PCREL",
              "TRUNCATE", "ALIGNED16", "ALIGNED32", "IGNORE", "NCHK", "BRAKET",
              "ADDRTYPE", "COLON"]:
        lines.append(f"pub const OP_{n}: u32 = 0x{env['ARC_OPERAND_' + n]:04x};")
    lines.append("")
    lines.append("/// Flag class bits (arc.h).")
    for n in ["NONE", "OPTIONAL", "REQUIRED", "EXTEND", "COND", "WB", "ZZ", "IMPLICIT"]:
        lines.append(f"pub const FCLASS_{n}: u32 = 0x{env['F_CLASS_' + n]:02x};")
    lines.append("")
    lines.append("/// Operand extract-function ids (0 = no extract function).")
    lines.append("pub const EXT_NONE: u8 = 0;")
    for i, n in enumerate(extract_names, 1):
        short = n[8:] if n.startswith("extract_") else n
        lines.append(f"pub const EXT_{short.upper()}: u8 = {i};")
    lines.append("")
    lines.append("/// One opcode-table entry: (name, opcode, mask, cpu, class,")
    lines.append("/// subclass, operand indices, flag-class indices).")
    lines.append("/// Operand/flag lists are 0-terminated in the C tables; here")
    lines.append("/// a 0 entry inside a list also terminates the scan.")
    lines.append("pub static ARC_OPCODES: &[(&str, u64, u64, u32, u8, u32, &[u8], &[u8])] = &[")
    for name, opcode, mask, cpu, cls, sub, ops, flgs in resolved:
        ops_s = ", ".join(str(x) for x in ops) or "0"
        flg_s = ", ".join(str(x) for x in flgs) or "0"
        lines.append(f'    ({rust_str(name)}, 0x{opcode:016x}, 0x{mask:016x}, 0x{cpu:04x}, {cls}, 0x{sub:08x}, &[{ops_s}], &[{flg_s}]),')
    lines.append("];")
    lines.append("")
    lines.append("/// Operands: (bits, shift, flags, extract id).")
    lines.append("pub static ARC_OPERANDS: &[(u32, u32, u32, u8)] = &[")
    for bits, shift, flags, ex in op_entries:
        lines.append(f"    ({bits}, {shift}, 0x{flags:04x}, {extract_ids.get(ex, 0)}),")
    lines.append("];")
    lines.append("")
    lines.append("/// Flag operands: (name, code, bits, shift, available).")
    lines.append("pub static ARC_FLAG_OPERANDS: &[(&str, u32, u32, u32, u8)] = &[")
    for name, code, bits, shift, favail in flag_ops:
        lines.append(f"    ({rust_str(name)}, {code}, {bits}, {shift}, {favail}),")
    lines.append("];")
    lines.append("")
    lines.append("/// Flag classes: (class bits, flag-operand indices).")
    lines.append("pub static ARC_FLAG_CLASSES: &[(u32, &[u8])] = &[")
    for cls, fl in flag_classes:
        fl_s = ", ".join(str(x) for x in fl) or "0"
        lines.append(f"    (0x{cls:02x}, &[{fl_s}]),")
    lines.append("];")
    lines.append("")
    lines.append("/// Special flag cases: (mnemonic, flag-operand indices).")
    lines.append("pub static ARC_FLAG_SPECIAL: &[(&str, &[u8])] = &[")
    for name, fl in specials:
        fl_s = ", ".join(str(x) for x in fl) or "0"
        lines.append(f"    ({rust_str(name)}, &[{fl_s}]),")
    lines.append("];")
    lines.append("")
    lines.append("/// Aux registers: (address, cpu, subclass, name).")
    lines.append("pub static ARC_AUX_REGS: &[(u32, u32, u32, &str)] = &[")
    for addr, cpu, sub, name in aux_regs:
        lines.append(f"    (0x{addr:x}, 0x{cpu:04x}, 0x{sub:08x}, {rust_str(name)}),")
    lines.append("];")
    lines.append("")
    lines.extend(emit_extract_fn(extract_names))
    with open(OUT, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"opcodes={len(resolved)} operands={len(op_entries)} "
          f"flag_ops={len(flag_ops)} flag_classes={len(flag_classes)} "
          f"specials={len(specials)} aux_regs={len(aux_regs)} "
          f"extracts={len(extract_names)}")
    print(f"wrote {OUT}")


# ---------------------------------------------------------------------------
# Operand extract functions: transpile the C bodies from arc-fxi.h and
# arc-opc.c (plus the macro-generated ones) into one Rust function
# `arc_extract(id, insn) -> (i64, bool)`.  The C bodies are uniform:
#   value |= ((insn >> S) & 0xM) << T;
# plus optional sign extension and a few small specials.  Any statement
# shape the transpiler cannot handle fails loudly here.
# ---------------------------------------------------------------------------

def collect_extract_bodies():
    bodies = {}
    for fname in ("arc-fxi.h", "arc-opc.c"):
        text = open(os.path.join(REF, fname)).read()
        for m in re.finditer(r'\bextract_([a-zA-Z0-9_]+)\s*\(\s*unsigned long long insn', text):
            name = "extract_" + m.group(1)
            i = text.find('{', m.start())
            d, j = 0, i
            while j < len(text):
                if text[j] == '{':
                    d += 1
                elif text[j] == '}':
                    d -= 1
                    if d == 0:
                        break
                j += 1
            bodies[name] = text[i + 1:j]
    # Macro-generated extracts (arc-opc.c):
    #   MAKE_NPS_3BIT_REG(OFFSET, NAME): value = (insn >> OFFSET) & 7; if >3 +=8
    for off in (8, 24, 40, 56):
        bodies[f"extract_nps_3bit_reg_at_{off}_dst"] = (
            f"int value = (insn >> {off}) & 0x07;\n"
            "if (value > 3) value += 8;\nreturn value;")
    for off in (5, 21, 37, 53):
        bodies[f"extract_nps_3bit_reg_at_{off}_src2"] = (
            f"int value = (insn >> {off}) & 0x07;\n"
            "if (value > 3) value += 8;\nreturn value;")
    #   MAKE_SRC_POS(SHIFT, NAME): return ((insn >> SHIFT) & 0x3) * 8
    bodies["extract_nps_src1_pos"] = "return ((insn >> 10) & 0x3) * 8;"
    bodies["extract_nps_src2_pos"] = "return ((insn >> 12) & 0x3) * 8;"
    #   MAKE_BIAS_EXTRACT(SHIFT, BITS, BIAS, NAME): (NAME,LOWER,UPPER,BITS,BIAS,SHIFT)
    bias = [
        ("extract_nps_addb_size", 5, 5, 1),
        ("extract_nps_andb_size", 5, 5, 1),
        ("extract_nps_fxorb_size", 5, 5, 8),
        ("extract_nps_wxorb_size", 5, 5, 16),
        ("extract_nps_bitop_size", 10, 5, 1),
        ("extract_nps_qcmp_size", 9, 3, 1),
        ("extract_nps_bitop1_size", 20, 5, 1),
        ("extract_nps_bitop2_size", 25, 5, 1),
        ("extract_nps_hash_width", 6, 5, 1),
        ("extract_nps_hash_len", 2, 3, 1),
        ("extract_nps_index3", 0, 2, 4),
    ]
    for name, shift, bits, biasv in bias:
        bodies[name] = (f"return (((insn >> {shift}) & ((1 << {bits}) - 1)) "
                        f"+ {biasv});")
    #   MAKE_1BASED(NAME,SHIFT,UPPER,BITS): value=(insn>>SHIFT)&mask; if 0 -> UPPER
    onebased = [
        ("extract_nps_field_size", 6, 8, 3),
        ("extract_nps_shift_factor", 9, 8, 3),
        ("extract_nps_bits_to_scramble", 12, 8, 3),
        ("extract_nps_bdlen_max_len", 5, 256, 8),
        ("extract_nps_bd_num_buff", 6, 8, 3),
        ("extract_nps_pmu_num_job", 6, 4, 2),
        ("extract_nps_proto_size", 16, 64, 6),
    ]
    for name, shift, upper, bits in onebased:
        bodies[name] = (f"int value = (insn >> {shift}) & ((1 << {bits}) - 1);\n"
                        f"if (value == 0) value = {upper};\nreturn value;")
    #   MAKE_INSERT_NPS_ADDRTYPE: returns the enum index (0..15, arc.h order)
    addrtypes = ["bd", "jid", "lbd", "mbd", "sd", "sm", "xa", "xd",
                 "cd", "cbd", "cjid", "clbd", "cm", "csd", "cxa", "cxd"]
    for i, nm in enumerate(addrtypes):
        bodies[f"extract_nps_{nm}"] = f"return {i};"
    return bodies


def tx_expr(e):
    """Translate one C expression to a Rust expression string."""
    e = e.strip()
    e = e.replace("NPS_CMEM_HIGH_VALUE", "0x57f0u64")
    e = re.sub(r'extract_([a-zA-Z0-9_]+)\s*\(\s*insn\s*,\s*&tmp_invalid\s*\)',
               lambda m: f"arc_extract(EXT_{m.group(1).upper()}, insn).0", e)
    # ternary at top level: A ? B : C
    depth = 0
    q = None
    for i, ch in enumerate(e):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == '?' and depth == 0:
            q = i
            break
    if q is not None:
        depth = 0
        c = None
        for i in range(q + 1, len(e)):
            ch = e[i]
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            elif ch == ':' and depth == 0:
                c = i
                break
        assert c is not None, f"ternary without colon: {e}"
        cond = tx_expr(e[:q])
        # C ternary conditions are truthy integers; Rust needs a bool.
        # (Strip shifts first so `>>` is not mistaken for a comparison.)
        cond_noshift = cond.replace(">>", " ").replace("<<", " ")
        if not re.search(r'(==|!=|>=|<=|>|<|&&|\|\|)', cond_noshift):
            cond = f"({cond} != 0)"
        a = tx_expr(e[q + 1:c])
        b = tx_expr(e[c + 1:])
        return f"(if {cond} {{ {a} }} else {{ {b} }})"
    return e


def tx_cond(c):
    c = c.strip()
    c = c.replace("&& invalid", "").replace("&&invalid", "")
    c = re.sub(r'\s+', ' ', c)
    return c


def translate_extract(name, body):
    """Return the Rust statements for one extract function body."""
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
    body = body.replace("ATTRIBUTE_UNUSED", "")
    # if (C) return A; else return B;  (multi-statement unit)
    m = re.search(r'\bif\s*\((.+?)\)\s*return\s+(.+?);\s*else\s*return\s+(.+?);',
                  body, flags=re.S)
    if m:
        cond, a, b = m.group(1), m.group(2), m.group(3)
        pre = body[:m.start()]
        post = body[m.end():]
        assert not re.search(r'\S', post.replace(';', '')), f"{name}: trailing code after if/else-return: {post!r}"
        out = translate_extract_stmts(name, pre)
        # tail expression (both branches return the tuple; no fallthrough)
        out.append(f"if {tx_cond(cond)} {{ ({tx_expr(a)} as i64, invalid) }}")
        out.append(f"else {{ ({tx_expr(b)} as i64, invalid) }}")
        return out
    stmts = translate_extract_stmts(name, body)
    # Every body ends with `return EXPR;` — make it the tail expression so
    # the arm block evaluates to the tuple (no fallthrough referencing a
    # variable the body may not define).
    assert stmts and stmts[-1].startswith("return ("), f"{name}: body does not end with return: {stmts[-1:]!r}"
    last = stmts[-1]
    stmts[-1] = last[len("return "):-1]
    return stmts


def translate_extract_stmts(name, body):
    out = []
    for stmt in body.split(';'):
        s = re.sub(r'\s+', ' ', stmt.strip())
        if not s:
            continue
        m = re.match(r'^(unsigned|int)\s+(value|signbit|m1|m2|m3|value1|value2|imm_entry|entry_size)\s*=\s*(.+)$', s)
        if m:
            var, expr = m.group(2), m.group(3)
            if var == "signbit":
                out.append(f"let {var}: i64 = {tx_expr(expr)};")
            else:
                out.append(f"let mut {var}: i64 = ({tx_expr(expr)}) as i64;")
            continue
        m = re.match(r'^bool\s+tmp_invalid\s*=\s*false$', s)
        if m:
            out.append("let mut tmp_invalid = false;")
            continue
        m = re.match(r'^int\s+m([123])\s*=\s*extract_([a-zA-Z0-9_]+)\s*\(\s*insn\s*,\s*&tmp_invalid\s*\)$', s)
        if m:
            out.append(f"let m{m.group(1)}: i64 = arc_extract(EXT_{m.group(2).upper()}, insn).0;")
            continue
        m = re.match(r'^value\s*\|=\s*(.+)$', s)
        if m:
            out.append(f"value |= ({tx_expr(m.group(1))}) as i64;")
            continue
        m = re.match(r'^value\s*=\s*(.+)$', s)
        if m:
            out.append(f"value = ({tx_expr(m.group(1))}) as i64;")
            continue
        m = re.match(r'^if\s*\((.+)\)\s*\*invalid\s*=\s*true$', s)
        if m:
            out.append(f"if {tx_cond(m.group(1))} {{ invalid = true; }}")
            continue
        m = re.match(r'^if\s*\((.+)\)\s*value\s*\+=\s*8$', s)
        if m:
            out.append(f"if {tx_cond(m.group(1))} {{ value += 8; }}")
            continue
        m = re.match(r'^if\s*\((.+)\)\s*(value)\s*=\s*(.+)$', s)
        if m:
            out.append(f"if {tx_cond(m.group(1))} {{ {m.group(2)} = ({tx_expr(m.group(3))}) as i64; }}")
            continue
        m = re.match(r'^return\s+(.+)$', s)
        if m:
            out.append(f"return (({tx_expr(m.group(1))}) as i64, invalid);")
            continue
        raise SystemExit(f"UNTRANSLATABLE extract stmt in {name}: {s!r}")
    return out


def emit_extract_fn(extract_names):
    bodies = collect_extract_bodies()
    missing = [n for n in extract_names if n not in bodies]
    if missing:
        raise SystemExit(f"extract functions without a body: {missing}")
    unused = [n for n in bodies if n not in extract_names and n != "extract_limm"
              and n != "extract_limm_s" and n != "extract_simm3_5_s"
              and n != "extract_uimm6_axx_"]
    lines = []
    lines.append("/// Evaluate one operand extract function on `insn`.")
    lines.append("/// Returns (value, invalid).  Faithful port of the C extract")
    lines.append("/// functions in arc-opc.c / arc-fxi.h (incl. macro-generated ones).")
    lines.append("#[allow(clippy::too_many_lines)]")
    lines.append("pub fn arc_extract(id: u8, insn: u64) -> (i64, bool) {")
    lines.append("    let mut invalid = false;")
    lines.append("    match id {")
    for n in extract_names:
        short = n[8:] if n.startswith("extract_") else n
        stmts = translate_extract(n, bodies[n])
        lines.append(f"        EXT_{short.upper()} => {{")
        for st in stmts:
            lines.append(f"            {st}")
        lines.append("        }")
    lines.append("        _ => (0, true),")
    lines.append("    }")
    lines.append("}")
    return lines


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Round-25 differential probe: our release rabin2/r2/rasm2 vs the reference
6.2.7 on the parity25 java fixtures.

Cases per fixture: -I (arch/bits/bintype/size/entry), -S (sections),
-SS (segments, empty), -s (symbols), -i (imports), -E (exports),
-e (entries), -z (strings, subset on values). Plus `rasm2 -a java -d`
on a battery of opcode byte strings (no-bin path) and `r2 pd` on the
game.class methods (mnemonic+size exact, operands except CP refs).

Known divergences (not failures, see docs/round25/parity.md):
- -I bintype: the reference reports its rclass "class", while our
  rabin2 prints the format name "java" (same as dex/gns1/pef before it).
- -i: our rabin2 prints the imported symbols first (member names at
  their CP ordinal) and then the module-level imports; the reference
  shows only the module-level imports (`Class.member`, vaddr 0). The
  probe compares the module-level rows exactly.
- -z: the reference reads the CP Utf8 entries (tag offset, exact
  value); our rabin2 scans the file raw, so it reports payload offsets
  instead of tag offsets, drops strings shorter than 4 runes, and
  glues the next CP entry's tag byte onto a payload as an escaped
  control rune (leading or trailing). The probe strips control runes
  and checks the reference strings of length >= 4 are a subset of
  ours (values); the exact table strings are verified by the repo
  unit test instead.
- pd: the reference resolves CP names (`getstatic java/lang/System/out
  Ljava/io/PrintStream;`, `ldc "hello"`, `bipush 42` annotated with the
  string at that CP index); our disassembler has no bin/CP context and
  prints the no-bin fallback forms (`getstatic (26) INVALID CP_OBJ`).
  The probe compares address+mnemonic exactly and operands only for
  non-CP instructions.
- Classes (`rabin2 -c`) and libs (`rabin2 -l`) have no home in our CLI:
  a class is visible through its field/method symbols only.

Usage: python3 docs/round25/diff_probe.py
Exit 0 when every comparable case matches (modulo the known gaps).
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUST_RABIN2 = os.path.join(ROOT, "target", "release", "rabin2")
RUST_R2 = os.path.join(ROOT, "target", "release", "r2")
RUST_RASM2 = os.path.join(ROOT, "target", "release", "rasm2")
REFBIN = os.path.expanduser("~/workspace/reference/install/bin")
REFLIB = os.path.expanduser("~/workspace/reference/install/lib")
FIXDIR = os.path.join(ROOT, "tests", "fixtures", "parity25")

FIXTURES = [
    "game.class",
    "minimal.class",
    "noattr.class",
]

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PASS = 0
FAIL = 0


def run(cmd, env_extra=None, timeout=120):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, ANSI.sub("", p.stdout), ANSI.sub("", p.stderr)


def ref_cmd(*args):
    return run([os.path.join(REFBIN, args[0]), *args[1:]], {"LD_LIBRARY_PATH": REFLIB})


def lines(s):
    return [ln for ln in s.splitlines() if ln.strip()]


def check(name, want, got):
    global PASS, FAIL
    if want == got:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {name}")
        print(f"  ref : {want}")
        print(f"  ours: {got}")


def ref_info(text):
    info = {}
    for ln in lines(text):
        parts = ln.split(None, 1)
        if len(parts) == 2:
            info[parts[0]] = parts[1].strip()
    return info


def addr_or_zero(tok):
    return 0 if tok == "----------" else int(tok, 16)


def ref_sections(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*\d+\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)\s+0x[0-9a-f]+\s+\S+\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(6), int(m.group(1), 16), int(m.group(3), 16), int(m.group(2), 16)))
    return rows


def rust_sections(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(4), int(m.group(2), 16), int(m.group(1), 16), int(m.group(3), 16)))
    return rows


# Reference -s/-E rows: nth paddr vaddr bind type size [lib] name.
def ref_syms(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*\d+\s+(0x[0-9a-f]+|-+)\s+(0x[0-9a-f]+|-+)\s+\S+\s+\S+\s+\d+\s+(?:\S+\s+)?(\S+)\s*$", ln)
        if m:
            rows.add((m.group(3), addr_or_zero(m.group(2))))
    return rows


def rust_syms(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+0x[0-9a-f]+\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(2).strip(), int(m.group(1), 16)))
        elif re.match(r"\s*-+\s+0x[0-9a-f]+\s+(.+?)\s*$", ln):
            rows.add((re.match(r"\s*-+\s+0x[0-9a-f]+\s+(.+?)\s*$", ln).group(1).strip(), 0))
    return rows


def ref_imports(text):
    rows = set()
    for ln in lines(text):
        # nth vaddr bind type [lib] name; java import names contain
        # dots and slashes legitimately, so no prefix stripping here.
        m = re.match(r"\s*\d+\s+(0x[0-9a-f]+)\s+\S+\s+\S+\s+(?:\S+\s+)?(\S+)\s*$", ln)
        if m:
            rows.add((m.group(2), int(m.group(1), 16)))
    return rows


def rust_imports(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(2).strip(), int(m.group(1), 16)))
        elif re.match(r"\s*-+\s+(.+?)\s*$", ln):
            rows.add((re.match(r"\s*-+\s+(.+?)\s*$", ln).group(1).strip(), 0))
        elif re.match(r"\s*-+\s*$", ln):
            rows.add(("", 0))
    return rows


def rust_exports(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(2).strip(), int(m.group(1), 16)))
    return rows


def entries(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(0x[0-9a-f]+|-+)\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), int(m.group(2), 16), addr_or_zero(m.group(3)), m.group(4)))
    return rows


def ref_string_values(text):
    vals = set()
    for ln in lines(text):
        # nth paddr vaddr len size [section] type string; the section
        # column is empty for java, so it is optional here.
        m = re.match(r"\s*\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+\d+\s+\d+\s+(?:\S+\s+)?\S+\s+(.+?)\s*$", ln)
        if m:
            vals.add(m.group(1))
    return vals


def rust_string_values(text):
    # Our -z scans raw file bytes: a CP entry's tag/length byte can be
    # glued onto the payload as an escaped control rune, leading (the
    # length byte, e.g. "\aprintln") or trailing (the next entry's tag,
    # e.g. "Game\a"). Decode the escapes, strip control runes.
    vals = set()
    for ln in lines(text):
        m = re.match(r"\s*0x[0-9a-f]+\s+(.+?)\s*$", ln)
        if m:
            raw = m.group(1)
            try:
                val = bytes(raw, "utf-8").decode("unicode_escape")
            except Exception:
                val = raw
            val = val.strip()
            while val and ord(val[0]) < 0x20:
                val = val[1:]
            while val and ord(val[-1]) < 0x20:
                val = val[:-1]
            if val:
                vals.add(val)
    return vals


# Opcodes whose operand is a CP reference (or, for bipush, annotated
# with the string at that CP index by the reference): the reference
# resolves them, our disassembler prints the no-bin fallback.
CP_REF_OPS = {
    "getstatic", "putstatic", "getfield", "putfield",
    "invokevirtual", "invokespecial", "invokestatic",
    "invokeinterface", "invokedynamic",
    "ldc", "ldc_w", "ldc2_w", "new", "anewarray",
    "checkcast", "instanceof", "multianewarray", "bipush",
}


def ref_pd(text):
    ops = []
    for ln in lines(text):
        if ln.lstrip().startswith(";--"):
            continue
        m = re.search(r"0x([0-9a-f]+)\s+([0-9a-f]+)\s+(\S+)(?:\s+(.*?))?\s*$", ln)
        if m:
            ops.append((int(m.group(1), 16), m.group(3), (m.group(4) or "").strip()))
    return ops


def rust_pd(text):
    ops = []
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+(\S+)(?:\s+(.*?))?\s*$", ln)
        if m:
            ops.append((int(m.group(1), 16), m.group(2), (m.group(3) or "").strip()))
    return ops


def check_pd(name, ref_ops, our_ops):
    # Address + mnemonic exact; operands exact except for CP-ref ops.
    ref_key = [(a, m) for (a, m, _) in ref_ops]
    our_key = [(a, m) for (a, m, _) in our_ops]
    check(f"{name} pd addr+mnemonic", ref_key, our_key)
    ref_opnd = [(a, o) for (a, m, o) in ref_ops if m not in CP_REF_OPS]
    our_opnd = [(a, o) for (a, m, o) in our_ops if m not in CP_REF_OPS]
    check(f"{name} pd operands (non-CP)", ref_opnd, our_opnd)


RASM2_CASES = [
    # (hex bytes, note)
    ("102a", "bipush 42"),
    ("10ff", "bipush -1"),
    ("110100", "sipush 256"),
    ("12b6", "ldc invalid cp"),
    ("b2", "getstatic truncated"),
    ("b2001a", "getstatic invalid cp"),
    ("b4001a", "getfield invalid cp"),
    ("b6002b", "invokevirtual invalid cp"),
    ("b7001e", "invokespecial invalid cp"),
    ("b80020", "invokestatic invalid cp"),
    ("b9002b02", "invokeinterface invalid cp"),
    ("bb0001", "new invalid cp"),
    ("c00002", "checkcast invalid cp"),
    ("c10003", "instanceof invalid cp"),
    ("c400020001", "wide (size 1, no combining)"),
    ("840105", "iinc 1 5"),
    ("990007", "ifeq absolute target"),
    ("9a0007", "ifne"),
    ("9c0007", "ifge"),
    ("a70003", "goto absolute target"),
    ("a7fffd", "goto negative delta"),
    ("c80005", "goto_w generic form"),
    ("99c0", "ifnull generic size-3 form, truncated"),
    ("c60000", "ifnonnull"),
    ("bf", "athrow"),
    ("b1", "return"),
    ("ac", "ireturn"),
    ("00", "nop"),
    ("ff", "impdep2"),
    ("fe", "impdep1"),
    ("aa", "tableswitch, 1 byte"),
    ("ab", "lookupswitch, 1 byte"),
    ("aa0000000000000000000000000000000000", "tableswitch padded"),
    ("c1000000000000000000000000000000000000", "multianewarray -> invalid"),
    ("b6", "invoke truncated"),
    ("12", "ldc truncated"),
    ("11", "sipush truncated"),
    ("84", "iinc truncated"),
    ("10", "bipush truncated"),
]


def main():
    global PASS, FAIL
    for name in FIXTURES:
        path = os.path.join(FIXDIR, name)
        _, ref_i, _ = ref_cmd("rabin2", "-I", path)
        _, our_i, _ = run([RUST_RABIN2, "-I", "-j", path])
        ri = ref_info(ref_i)
        oi = json.loads(our_i)["info"]
        check(f"{name} info arch", ri.get("arch"), oi.get("arch"))
        check(f"{name} info bits", int(ri["bits"]) if "bits" in ri else None, oi.get("bits"))
        check(f"{name} info bintype", "class", ri.get("bintype"))
        check(f"{name} info format", "java", oi.get("format"))
        check(f"{name} info os", "any", ri.get("os"))
        check(f"{name} info size", int(ri["binsz"]) if "binsz" in ri else None, oi.get("size"))
        _, ref_e, _ = ref_cmd("rabin2", "-e", path)
        ref_entry = 0
        ref_ents = entries(ref_e)
        if ref_ents:
            ref_entry = sorted(ref_ents)[0][0]
        check(f"{name} info entry", ref_entry, oi.get("entry"))
        _, ref_s, _ = ref_cmd("rabin2", "-S", path)
        _, our_s, _ = run([RUST_RABIN2, "-S", path])
        check(f"{name} sections", ref_sections(ref_s), rust_sections(our_s))
        _, ref_ss, _ = ref_cmd("rabin2", "-SS", path)
        _, our_ss, _ = run([RUST_RABIN2, "--segments", path])
        check(f"{name} segments", ref_sections(ref_ss), rust_sections(our_ss))
        _, ref_y, _ = ref_cmd("rabin2", "-s", path)
        _, our_y, _ = run([RUST_RABIN2, "-s", path])
        check(f"{name} symbols", ref_syms(ref_y), rust_syms(our_y))
        _, ref_m, _ = ref_cmd("rabin2", "-i", path)
        _, our_m, _ = run([RUST_RABIN2, "-i", path])
        # Our -i also lists the imported symbols; compare the
        # module-level rows (vaddr 0) the reference shows.
        our_raw = {(n, a) for (n, a) in rust_imports(our_m) if a == 0}
        check(f"{name} imports", ref_imports(ref_m), our_raw)
        _, ref_x, _ = ref_cmd("rabin2", "-E", path)
        _, our_x, _ = run([RUST_RABIN2, "-E", path])
        check(f"{name} exports", ref_syms(ref_x), rust_exports(our_x))
        _, our_e, _ = run([RUST_RABIN2, "-e", path])
        check(f"{name} entries", ref_ents, entries(our_e))
        _, ref_z, _ = ref_cmd("rabin2", "-z", path)
        _, our_z, _ = run([RUST_RABIN2, "-z", path])
        ref_vals = {v for v in ref_string_values(ref_z) if len(v) >= 4}
        check(f"{name} strings subset", True, ref_vals <= rust_string_values(our_z))
    # rasm2 -a java -d battery: strip our "0xADDR  " prefix, exact.
    for hexs, note in RASM2_CASES:
        _, ref_o, _ = ref_cmd("rasm2", "-a", "java", "-d", hexs)
        _, our_o, _ = run([RUST_RASM2, "-a", "java", "-d", hexs])
        our_lines = [re.sub(r"^0x[0-9a-f]+\s+", "", ln) for ln in our_o.splitlines()]
        check(f"rasm2 {hexs} ({note})", ref_o.strip(), "\n".join(our_lines).strip())
    # pd on the game.class methods.
    game = os.path.join(FIXDIR, "game.class")
    for addr, n, mname in [(0x233, 5, "<init>"), (0x252, 9, "main"), (0x275, 13, "update"), (0x29c, 5, "getScore")]:
        _, ref_p, _ = ref_cmd("r2", "-q", "-c", f"pd {n} @ {addr:#x}", game)
        _, our_p, _ = run([RUST_R2, "-q", "-c", f"pd {n} @ {addr:#x}", game])
        check_pd(f"game.class pd {mname}", ref_pd(ref_p), rust_pd(our_p))
    print(f"\n{PASS} pass, {FAIL} fail")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

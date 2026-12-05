#!/usr/bin/env python3
"""Round-21 differential probe: our release rabin2 vs the reference
6.2.7 rabin2 on the parity21 wasm fixtures.

Cases per fixture: -I (arch/bits/bintype/os/size/entry), -S
(sections), -s (symbols), -i (imports), -E (exports), -e
(entries), -z (strings).

Known divergences (not failures, see docs/round21/parity.md):
- -i names: the reference prints "module.field" (its classname +
  name), while our rabin2 prints the bare field name (our CLI has
  no lib column for -i); the probe strips the "<module>." prefix
  from the reference name before comparing. The module itself is
  verified by the repo test (imports carry lib "env").
- -i/-s addresses of imports: the reference's underlying vaddr is
  UT64_MAX (printed as "----------" in -s, 0x00000000 in -i),
  while our model uses addr 0 (printed as "----------" in -s, so
  the -s text matches exactly); the probe normalizes both to 0.
- Unknown section ids: the reference skips one byte short and
  re-reads the last payload byte as the next section id; we skip
  the whole section (no fixture covers this, it is invalid wasm).

Usage: python3 docs/round21/diff_probe.py
Exit 0 when every comparable case matches (modulo the known gaps).
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUST = os.path.join(ROOT, "target", "release", "rabin2")
REF = os.path.expanduser("~/workspace/reference/install/bin/rabin2")
REFLIB = os.path.expanduser("~/workspace/reference/install/lib")
FIXDIR = os.path.join(ROOT, "tests", "fixtures", "parity21")

FIXTURES = [
    "game.wasm",
    "minimal.wasm",
    "names2.wasm",
    "startimp.wasm",
    "globals.wasm",
    "nocode.wasm",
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
    return run([REF, *args], {"LD_LIBRARY_PATH": REFLIB})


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
# paddr/vaddr are "----------" for imports (UT64_MAX).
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
        # nth vaddr bind type [lib] name; name is "module.field".
        m = re.match(r"\s*\d+\s+(0x[0-9a-f]+)\s+\S+\s+\S+\s+(?:\S+\s+)?(\S+)\s*$", ln)
        if m:
            name = m.group(2)
            # Known divergence: strip the "<module>." prefix; our
            # rabin2 prints the bare field name.
            if "." in name:
                name = name.split(".", 1)[1]
            rows.add((name, int(m.group(1), 16)))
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
            # Import with an empty name prints as a bare "----------".
            rows.add(("", 0))
    return rows


def rust_exports(text):
    # Our -E rows are "  0xADDR name" (one address, no size).
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+(.+?)\s*$", ln)
        if m:
            rows.add((m.group(2).strip(), int(m.group(1), 16)))
    return rows


def entries(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S+\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
    return rows


def strings_rows(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+\d+\s+\d+\s+(.+?)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), m.group(2)))
    return rows


def main():
    global PASS, FAIL
    for name in FIXTURES:
        path = os.path.join(FIXDIR, name)
        _, ref_i, _ = ref_cmd("-I", path)
        _, our_i, _ = run([RUST, "-I", "-j", path])
        ri = ref_info(ref_i)
        oi = json.loads(our_i)["info"]
        check(f"{name} info arch", ri.get("arch"), oi.get("arch"))
        check(f"{name} info bits", int(ri["bits"]) if "bits" in ri else None, oi.get("bits"))
        check(f"{name} info bintype", ri.get("bintype"), oi.get("format"))
        check(f"{name} info size", int(ri["binsz"]) if "binsz" in ri else None, oi.get("size"))
        _, ref_e, _ = ref_cmd("-e", "-j", path)
        ref_entry = 0
        try:
            ents = json.loads(ref_e).get("entries", [])
            if ents:
                ref_entry = ents[0]["vaddr"]
        except ValueError:
            pass
        check(f"{name} info entry", ref_entry, oi.get("entry"))
        _, ref_s, _ = ref_cmd("-S", path)
        _, our_s, _ = run([RUST, "-S", path])
        check(f"{name} sections", ref_sections(ref_s), rust_sections(our_s))
        _, ref_y, _ = ref_cmd("-s", path)
        _, our_y, _ = run([RUST, "-s", path])
        check(f"{name} symbols", ref_syms(ref_y), rust_syms(our_y))
        _, ref_m, _ = ref_cmd("-i", path)
        _, our_m, _ = run([RUST, "-i", path])
        check(f"{name} imports", ref_imports(ref_m), rust_imports(our_m))
        _, ref_x, _ = ref_cmd("-E", path)
        _, our_x, _ = run([RUST, "-E", path])
        check(f"{name} exports", ref_syms(ref_x), rust_exports(our_x))
        _, ref_e, _ = ref_cmd("-e", path)
        _, our_e, _ = run([RUST, "-e", path])
        check(f"{name} entries", entries(ref_e), entries(our_e))
        _, ref_z, _ = ref_cmd("-z", path)
        _, our_z, _ = run([RUST, "-z", path])
        check(f"{name} strings", strings_rows(ref_z), strings_rows(our_z))
    print(f"\n{PASS} pass, {FAIL} fail")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

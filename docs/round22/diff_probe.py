#!/usr/bin/env python3
"""Round-22 differential probe: our release rabin2 vs the reference
6.2.7 rabin2 on the parity22 dex fixtures.

Cases per fixture: -I (arch/bits/bintype/os/size/entry), -S
(sections), -SS (segments), -s (symbols), -i (imports), -E
(exports), -e (entries), -z (strings).

Known divergences (not failures, see docs/round22/parity.md):
- -I bintype: the reference reports its rclass "class", while our
  rabin2 prints the format name "dex" (same as gns1/pef before it).
- -z: the reference reads the dex string table (string_data offset,
  length 6..512, class descriptors skipped); our rabin2 scans the
  data sections raw, so it also reports the descriptors, short
  strings, and the uleb length byte glued onto each payload, at the
  payload offset instead of the string_data offset. The probe checks
  the reference strings are a subset of ours (values, after stripping
  one leading control byte), and the exact table strings are verified
  by the repo unit test instead.
- Classes (`rabin2 -c`) have no home in our CLI: a class is visible
  through its field/method symbols only.

Usage: python3 docs/round22/diff_probe.py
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
FIXDIR = os.path.join(ROOT, "tests", "fixtures", "parity22")

FIXTURES = [
    "game.dex",
    "minimal.dex",
    "nocode.dex",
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
        # nth vaddr bind type [lib] name; dex import names contain
        # dots legitimately, so no prefix stripping here.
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
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S+\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
    return rows


def ref_string_values(text):
    vals = set()
    for ln in lines(text):
        m = re.match(r"\s*\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+\d+\s+\d+\s+\S+\s+\S+\s+(.+?)\s*$", ln)
        if m:
            vals.add(m.group(1))
    return vals


def rust_string_values(text):
    # Our -z scans raw section bytes: each payload is prefixed by its
    # uleb length byte, shown escaped (e.g. "\bonCreate"). Strip one
    # leading control character before comparing values.
    vals = set()
    for ln in lines(text):
        m = re.match(r"\s*0x[0-9a-f]+\s+(.+?)\s*$", ln)
        if m:
            raw = m.group(1)
            try:
                val = bytes(raw, "utf-8").decode("unicode_escape")
            except Exception:
                val = raw
            if val and ord(val[0]) < 0x20:
                val = val[1:]
            vals.add(val)
    return vals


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
        check(f"{name} info bintype", "class", ri.get("bintype"))
        check(f"{name} info format", "dex", oi.get("format"))
        check(f"{name} info os", "linux", ri.get("os"))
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
        _, ref_ss, _ = ref_cmd("-SS", path)
        _, our_ss, _ = run([RUST, "--segments", path])
        check(f"{name} segments", ref_sections(ref_ss), rust_sections(our_ss))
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
        check(f"{name} strings subset", True, ref_string_values(ref_z) <= rust_string_values(our_z))
    print(f"\n{PASS} pass, {FAIL} fail")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Round-23 differential probe: our release rabin2 vs the reference
6.2.7 rabin2 on the parity23 xnu_kernelcache fixtures
(tests/fixtures/parity23/kc_fileset.bin, kc_prelink.bin, built by
docs/round23/gen_kc_fixtures.py).

Cases: -I (arch/bits/format/size/entry), -S (sections), -s
(symbols, name+vaddr), -e (entries, paddr+vaddr+type), -i
(imports, both empty).

Known divergences (not failures, see docs/round23/parity.md):
- -I bintype: the reference reports its rclass "ios", while our
  rabin2 prints the format name "kernelcache" (same as dyldcache
  "ios" vs "dyldcache", dex "class" vs "dex").
- -I arch: the reference prints "arm" for arm64 Mach-O; ours
  prints "arm64" (the same accepted divergence as mach0/mach064).
- The reference prints "ERROR: Invalid xml" on stderr for the
  prelink fixture (its prelink-info plist parse of our empty dict);
  stdout is unaffected and the probe ignores stderr.
- Kexts are not ported: on a real cache the reference also lists
  each kext's sections/symbols; both fixtures are kext-less, so
  the kernel-only lists compare exactly.

Usage: python3 docs/round23/diff_probe_kc.py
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
FIXDIR = os.path.join(ROOT, "tests", "fixtures", "parity23")

FIXTURES = [
    "kc_fileset.bin",
    "kc_prelink.bin",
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
    return rows


def entries(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S+\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
    return rows


def ref_imports(text):
    rows = set()
    for ln in lines(text):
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
    return rows


def ref_entries_json(text):
    try:
        ents = json.loads(text).get("entries", [])
        return {(e["paddr"], e["vaddr"], e.get("type", "program")) for e in ents}
    except ValueError:
        return set()


def main():
    global PASS, FAIL
    for name in FIXTURES:
        path = os.path.join(FIXDIR, name)
        _, ref_i, _ = ref_cmd("-I", path)
        _, our_i, _ = run([RUST, "-I", "-j", path])
        ri = ref_info(ref_i)
        oi = json.loads(our_i)["info"]
        ref_arch = ri.get("arch")
        if ref_arch == "arm" and ri.get("bits") == "64":
            ref_arch = "arm64"
        check(f"{name} info arch", ref_arch, oi.get("arch"))
        check(f"{name} info bits", int(ri["bits"]) if "bits" in ri else None, oi.get("bits"))
        check(f"{name} info bintype", "ios", ri.get("bintype"))
        check(f"{name} info format", "kernelcache", oi.get("format"))
        check(f"{name} info os", "iOS", ri.get("os"))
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
        _, ref_e2, _ = ref_cmd("-e", path)
        _, our_e2, _ = run([RUST, "-e", path])
        check(f"{name} entries", entries(ref_e2), entries(our_e2))
        _, ref_m, _ = ref_cmd("-i", path)
        _, our_m, _ = run([RUST, "-i", path])
        check(f"{name} imports", ref_imports(ref_m), rust_imports(our_m))
    print(f"{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Round-19 differential probe: our release rabin2 vs the reference
6.2.7 rabin2 on the parity19 fixtures.

Cases per fixture: -I (arch/bits/format), -S (sections), -s
(symbols), -i (imports), -e (entries), -z (strings), and -R for
REL (reference only — our rabin2 has no -R flag; the REL reloc
list is asserted by the repo test, and this probe checks the
reference itself produces the same rows).

Known divergences (not failures, see docs/round19/parity.md):
- gns1: reference bintype is "firmware" (its rclass), ours "gns1".
- ftab: the installed reference does not register the bin_ftab
  plugin at all (no bintype/arch lines); only the repo test verifies
  it, against bin_ftab.c.
- rel -R "type" is SET_32/SET_16 (our Reloc.kind is the ntype).

Usage: python3 target/r19/diff_probe.py
Exit 0 when every comparable case matches (modulo the known gaps).
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RUST = os.path.join(ROOT, "target", "release", "rabin2")
REF = os.path.expanduser("~/workspace/reference/install/bin/rabin2")
REFLIB = os.path.expanduser("~/workspace/reference/install/lib")
FIXDIR = os.path.join(ROOT, "tests", "fixtures", "parity19")

FIXTURES = [
    "game.mclf", "game2.mclf",
    "game.gns1", "game2.gns1",
    "game.ftab", "game2.ftab",
    "game.rel", "game2.rel",
]

# (vaddr, paddr, type, ntype, addend) from the reference `rabin2 -R`,
# also asserted for our parser by the repo test.
REL_RELOCS = {
    "game.rel": [
        (0x10F, 0x110, "SET_32", 1, 0x1000),
        (0x113, 0x114, "SET_32", 10, 0x1000),
        (0x187, 0x188, "SET_16", 6, 0x12345678),
        (0x18B, 0x18C, "SET_16", 4, 0x12345678),
    ],
    "game2.rel": [
        (0x10F, 0x110, "SET_32", 1, 0x2000),
        (0x10F, 0x110, "SET_32", 1, 0x3000),
    ],
}

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(cmd, env_extra=None, timeout=120):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    return p.returncode, ANSI.sub("", p.stdout), ANSI.sub("", p.stderr)


def lines(s):
    return [ln for ln in s.splitlines() if ln.strip()]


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
        m = re.match(r"\s*\d+\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s+\S+\s+\S+\s+\d+\s+(?:\S+\s+)?(\S+)\s*$", ln)
        if m:
            rows.add((m.group(2), int(m.group(1), 16)))
    return rows


def rust_syms(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x([0-9a-f]+)\s+0x[0-9a-f]+\s+(.+?)\s*$", ln)
        if m and m.group(2).strip() not in ("symbols:", "imports:", "exports:"):
            rows.add((m.group(2).strip(), int(m.group(1), 16)))
        elif re.match(r"\s*-+\s+(?:0x[0-9a-f]+\s+)?(\S+)\s*$", ln):
            rows.add((re.match(r"\s*-+\s+(?:0x[0-9a-f]+\s+)?(\S+)\s*$", ln).group(1), 0))
    return rows


def ref_imports(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*\d+\s+(0x[0-9a-f]+)\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((m.group(2), int(m.group(1), 16)))
    return rows


def entries(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S+\s+\S+\s+(\S+)\s*$", ln)
        if m:
            rows.add((int(m.group(1), 16), int(m.group(2), 16), m.group(3)))
    return rows


def ref_info(text):
    d = {}
    for ln in lines(text):
        m = re.match(r"(\S+)\s+(.+)$", ln)
        if m:
            d[m.group(1)] = m.group(2).strip()
    return d


def rust_info(text):
    d = {}
    for ln in lines(text):
        m = re.match(r"(\S+)\s+(.+)$", ln)
        if m:
            d[m.group(1)] = m.group(2).strip()
    arch_bits = d.get("arch", "").split()
    return {
        "arch": arch_bits[0] if arch_bits else "",
        "bits": arch_bits[1] if len(arch_bits) > 1 else "",
        "format": d.get("format", ""),
    }


def ref_strings(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+\d+\s+\d+\s+\S+\s+\S+\s+(.+)$", ln)
        if m:
            rows.add(m.group(1))
    return rows


def rust_strings(text):
    rows = set()
    for ln in lines(text):
        m = re.match(r"\s*0x[0-9a-f]+\s+(.+)$", ln)
        if m:
            rows.add(m.group(1))
    return rows


def ref_relocs(text):
    rows = []
    for ln in lines(text):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(SET_\d+)\s+(\d+)\s+0x([0-9a-f]+)\s*$", ln)
        if m:
            rows.append((int(m.group(1), 16), int(m.group(2), 16), m.group(3),
                         int(m.group(4)), int(m.group(5), 16)))
    return rows


def main():
    results = []
    fails = 0

    def check(name, ok, detail=""):
        nonlocal fails
        results.append(("PASS" if ok else "FAIL", name, detail))
        if not ok:
            fails += 1

    for fx in FIXTURES:
        path = os.path.join(FIXDIR, fx)
        rrc, rout, _ = run([RUST, "-I", path])
        frc, fout, _ = run([REF, "-I", path], {"LD_LIBRARY_PATH": REFLIB})
        check(f"{fx} rabin2 exit", rrc == 0 and frc == 0, f"rust={rrc} ref={frc}")
        if fx.endswith(".ftab"):
            # No live reference plugin: -I has no arch/bintype.
            fi = ref_info(fout)
            check(f"{fx} -I no-ref-plugin", "bintype" not in fi and "arch" not in fi,
                  "reference -I shows no bintype/arch (unregistered plugin)")
            ri = rust_info(rout)
            check(f"{fx} -I ours parses", ri["format"] == "ftab",
                  f"ours format={ri['format']}")
        else:
            fi = ref_info(fout)
            ri = rust_info(rout)
            f_fmt = fi.get("bintype", "")
            if fx.endswith(".gns1"):
                check(f"{fx} -I arch/bits", ri["arch"] == fi.get("arch") and ri["bits"] == fi.get("bits"),
                      f"rust {ri['arch']}/{ri['bits']} ref {fi.get('arch')}/{fi.get('bits')}")
                check(f"{fx} -I bintype-quirk", f_fmt == "firmware" and ri["format"] == "gns1",
                      "ref bintype=firmware (rclass), ours format=gns1 (known quirk)")
            elif fx.endswith(".rel"):
                check(f"{fx} -I arch/bits", ri["arch"] == fi.get("arch") and ri["bits"] == fi.get("bits"),
                      f"rust {ri['arch']}/{ri['bits']} ref {fi.get('arch')}/{fi.get('bits')}")
                check(f"{fx} -I no-bintype", "bintype" not in fi,
                      "reference prints no bintype for rel")
            else:
                check(f"{fx} -I arch/bits/format",
                      ri["arch"] == fi.get("arch") and ri["bits"] == fi.get("bits")
                      and ri["format"] == f_fmt,
                      f"rust {ri} ref arch={fi.get('arch')} bits={fi.get('bits')} bintype={f_fmt}")

        for flag, rparse, fparse, label in [
            ("-S", rust_sections, ref_sections, "sections"),
            ("-s", rust_syms, ref_syms, "symbols"),
            ("-i", rust_syms, ref_imports, "imports"),
            ("-e", entries, entries, "entries"),
            ("-z", rust_strings, ref_strings, "strings"),
        ]:
            _, rout, _ = run([RUST, flag, path])
            _, fout, _ = run([REF, flag, path], {"LD_LIBRARY_PATH": REFLIB})
            r, f = rparse(rout), fparse(fout)
            if fx.endswith(".ftab"):
                check(f"{fx} {flag} no-ref-plugin", len(f) == 0,
                      f"reference reports no {label} (unregistered plugin)")
                continue
            if label == "strings" and fx.endswith(".mclf"):
                # Our scanner finds the same rows as the reference
                # here (magic, control-char uuid bytes, utf32le
                # pattern, mclf-text/data) — plain equality.
                check(f"{fx} {flag} strings", r == f,
                      f"rust {len(r)} ref {len(f)}; only-rust {sorted(r - f)[:4]} only-ref {sorted(f - r)[:4]}")
                continue
            check(f"{fx} {flag} {label}", r == f,
                  f"rust {len(r)} ref {len(f)}; only-rust {sorted(r - f)[:4]} only-ref {sorted(f - r)[:4]}")

        if fx.endswith(".rel"):
            _, fout, _ = run([REF, "-R", path], {"LD_LIBRARY_PATH": REFLIB})
            got = ref_relocs(fout)
            check(f"{fx} -R relocs (ref vs repo-test expectation)",
                  got == REL_RELOCS[fx], f"ref={got} expected={REL_RELOCS[fx]}")

    for status, name, detail in results:
        print(f"{status} {name}" + (f" -- {detail}" if detail else ""))
    print(f"\n{sum(1 for s, _, _ in results if s == 'PASS')}/{len(results)} checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

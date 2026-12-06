#!/usr/bin/env python3
"""Round 65: test the symbol hypothesis for the 66 b-only sym.plt stubs
on arm64 libcocos. Are the 66 exactly the PLT stub addresses that are
the st_value of a (dyn)sym symbol? Uses readelf on the fixture (read-only)
and the saved round-26 reference afl + round-64 overlap.json."""
import json, re, subprocess, sys
ROOT = "/home/hatch/workspace/radare2-rust"
FIX = ROOT + "/tests/fixtures/arm64-v8a/libcocos2dcpp.so"
REF = ROOT + "/target/r26probe/diff-843ef07/differential-results/arm64-v8a-libcocos2dcpp.so.d/ref-r2_aaa;afl.txt"
OV = json.load(open(ROOT + "/target/round64/overlap.json"))
only_ref = OV["arm64-v8a-libcocos2dcpp.so"]["only_ref"]
ref_names = OV["arm64-v8a-libcocos2dcpp.so"]["ref_names"]
only_ref_plt = [a for a in only_ref if ref_names[a].startswith("sym.plt.")]
print(f"only-ref total {len(only_ref)}, sym.plt {len(only_ref_plt)}")
# reference sym.plt set (all, not just only-ref)
ref_plt = {}
for ln in open(REF, errors="replace"):
    m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln.strip())
    if m and m.group(3).startswith("sym.plt."):
        ref_plt[int(m.group(1), 16)] = m.group(3)
print(f"reference sym.plt functions: {len(ref_plt)}")
# our afl sym.plt set
our_plt = {}
for ln in open(ROOT + "/target/round64/afl/arm64-v8a-libcocos2dcpp.so.afl", errors="replace"):
    m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln.strip())
    if m and m.group(3).startswith("sym.plt."):
        our_plt[int(m.group(1), 16)] = m.group(3)
print(f"our sym.plt functions: {len(our_plt)}")
# dynsym symbols with value in .plt range: use readelf -sW --dyn-syms
out = subprocess.run(["readelf", "-sW", "--dyn-syms", FIX], capture_output=True, text=True).stdout
sym_at = {}
for ln in out.splitlines():
    m = re.match(r"\s*\d+:\s+([0-9a-f]+)\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", ln)
    if not m:
        continue
    val = int(m.group(1), 16)
    typ, bind, ndx, name = m.group(3), m.group(4), m.group(5), m.group(6)
    sym_at.setdefault(val, []).append((name, typ, bind, ndx))
print(f"dynsym entries with distinct values: {len(sym_at)}")
# .plt range from readelf -SW
sec = subprocess.run(["readelf", "-SW", FIX], capture_output=True, text=True).stdout
plt_range = None
for ln in sec.splitlines():
    m = re.search(r"\.plt\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)", ln)
    if m:
        plt_range = (int(m.group(1), 16), int(m.group(1), 16) + int(m.group(2), 16))
print(f".plt range: {[hex(x) for x in plt_range] if plt_range else None}")
in_plt = {a: v for a, v in sym_at.items() if plt_range and plt_range[0] <= a < plt_range[1]}
print(f"dynsym symbols with value inside .plt: {len(in_plt)}")
for a, v in sorted(in_plt.items())[:10]:
    print(f"  {hex(a)}: {v}")
hit66 = [a for a in only_ref_plt if int(a, 16) in in_plt]
print(f"of the {len(only_ref_plt)} only-ref sym.plt, {len(hit66)} have a dynsym symbol at that address")
miss66 = [a for a in only_ref_plt if int(a, 16) not in in_plt]
print(f"missing: {miss66[:20]}")
# reverse: dynsym-in-plt addrs that the reference does NOT list as sym.plt
ref_plt_set = set(ref_plt)
extra = [a for a in in_plt if a not in ref_plt_set]
print(f"dynsym-in-.plt addrs NOT in reference sym.plt: {len(extra)}: {[hex(a) for a in extra[:20]]}")
# and: are the 66 the dynsym-in-plt addrs that are NOT in our afl?
ours_set = set(our_plt)
print(f"dynsym-in-.plt addrs missing from OUR afl: {len([a for a in in_plt if a not in ours_set])}")

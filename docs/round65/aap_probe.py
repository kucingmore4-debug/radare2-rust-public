#!/usr/bin/env python3
"""Round 65: classify AArch64 prelude hits on arm64 libcocos .text.
For each hit: inside our afl span? in a gap? is it a reference function
start? is it one of the 110 only-ref? Also dump the 26 gap hits with
the 4 bytes at each hit for eyeballing (data vs code)."""
import json, re, struct
ROOT = "/home/hatch/workspace/radare2-rust"
FIX = ROOT + "/tests/fixtures/arm64-v8a/libcocos2dcpp.so"
data = open(FIX, "rb").read()
# .text vaddr 0x19a1880, file offset same (checked: sections are vaddr==offset here)
TEXT_ADDR, TEXT_SIZE = 0x19a1880, 0xa6c314
def parse_ours(path):
    out = {}
    for ln in open(path, errors="replace"):
        m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln.strip())
        if m:
            out[int(m.group(1), 16)] = (m.group(3), int(m.group(2), 16))
    return out
def parse_ref(path):
    import re as _re
    ANSI = _re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
    out = {}
    for ln in open(path, errors="replace"):
        ln = ANSI.sub("", ln).strip()
        m = _re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln)
        if m:
            out[int(m.group(1), 16)] = (m.group(3), int(m.group(2)))
    return out
ours = parse_ours(ROOT + "/target/round64/afl/arm64-v8a-libcocos2dcpp.so.afl")
ref = parse_ref(ROOT + "/target/r26probe/diff-843ef07/differential-results/arm64-v8a-libcocos2dcpp.so.d/ref-r2_aaa;afl.txt")
spans = sorted((a, a + sz) for a, (n, sz) in ours.items())
import bisect
starts = [s for s, e in spans]
def inside_span(a):
    i = bisect.bisect_right(starts, a) - 1
    return i >= 0 and a < spans[i][1]
EXACT = {0xd503237f, 0xd503233f, 0xdac1a7fe, 0xdac1a3fe, 0xdac187fe, 0xdac183fe}
hits = []
for off in range(0, TEXT_SIZE, 4):
    w = struct.unpack_from("<I", data, TEXT_ADDR + off)[0]
    a = TEXT_ADDR + off
    kind = None
    if w in EXACT: kind = "exact"
    elif (w & 0xff000ff0) == 0xf8000ff0: kind = "str-sp"
    elif (w & 0xff0000f0) == 0xd1000000: kind = "sub-sp"
    elif (w & 0xff0000f0) == 0xa9000000: kind = "stp-sp"
    if kind:
        hits.append((a, kind, w))
print(f"prelude hits: {len(hits)}")
gap = [(a, k) for a, k, w in hits if not inside_span(a)]
inspan = [(a, k) for a, k, w in hits if inside_span(a)]
print(f"in our spans: {len(inspan)}, in gaps: {len(gap)}")
true_gap = [(a, k) for a, k in gap if a in ref]
false_gap = [(a, k) for a, k in gap if a not in ref]
print(f"gap hits that ARE ref functions: {len(true_gap)}, NOT ref functions: {len(false_gap)}")
true_inspan = [(a, k) for a, k in inspan if a in ref]
print(f"in-span hits that ARE ref functions: {len(true_inspan)}")
print("TRUE gap hits:")
for a, k in true_gap:
    print(f"  {hex(a)} {k} refname={ref[a][0]}")
print("FALSE gap hits (first 30):")
for a, k in false_gap[:30]:
    w = struct.unpack_from("<I", data, a)[0]
    print(f"  {hex(a)} {k} w={hex(w)}")
# how many false gap hits are within 16 bytes of a ref function start?
ref_starts = sorted(ref)
def near_ref(a, d=64):
    i = bisect.bisect_left(ref_starts, a)
    for j in (i - 1, i):
        if 0 <= j < len(ref_starts) and abs(ref_starts[j] - a) <= d:
            return ref_starts[j]
    return None
near = sum(1 for a, k in false_gap if near_ref(a))
print(f"false gap hits within 64B of a ref function start: {near}/{len(false_gap)}")

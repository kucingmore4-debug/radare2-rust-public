#!/usr/bin/env python3
"""Round 71 measurement: the completes-gate predictor, applied to
R6 on OUR computed jump-table targets.

Gate (a) (round 70): a case target becomes a reference function iff
the dispatch-owning walk completes (R_ANAL_RET_END) so its CODE refs
are followed. Round 71's offline predictor simulates the reference's
`fcn_walk` frame machine over AArch64 block graphs decoded with OUR
capstone disassembler (`crates/arch/examples/r71_a64walk.rs`, a port
of the ARM `arm_walk` + `walk_broken` simulation, extended with the
`R_ANAL_RET_NOP` exit a block ending in `br` takes). The walk's last
return value is END (refs followed), ERROR (refs skipped) or NOP
(the silent `fcnlen == 0` error path — patch 3 proved the 6
neither-line sites exit exactly this way).

Rules measured here, per dispatch site:
- R-A "switchfn END": the switchfn's own walk ends END. Fires on 0
  of the 16 sites (every switchfn ends ERROR or NOP).
- R-B "any END-covering": some function in the 0x4000 window before
  the dispatch whose unbounded walk covers the dispatch ends END.
  Fires on 2 sites: the good 0x21b413c (caller 0x21b402c) and the
  skip 0x1bd823c... no — 0x19d823c (0x19d80b8). The latter is a false
  positive of the unbounded model: in the reference, updateStep
  (bin symbol index 39816) is analyzed before getThrustPoint
  (53699, `anal.symsort` defaults to 0 = bin order), so
  getThrustPoint's walk is blocked by already-claimed code.
- R-C "seed-order-aware": R-B, except a covering walk is blocked at
  the first SYMBOL function start it would cross whose bin symbol
  index precedes the walker's (or that is not a seed at all — a
  non-symbol start never blocks, which is why the good site's caller
  crosses fcn.021b40f4). Fires only on the good site.

R6 itself (round 70): a target fires iff its container in OUR final
afl exists and does not contain the dispatch. Each firing target is
GOOD (in ref afl, not in ours), BAD (in neither afl) or NEUTRAL (in
ours). Inputs are saved artifacts only: round-69 R5 computed sets
(target/round69/measure3.json), our round-70 afl, the round-26
reference afl, and the round-71 walk outputs.
Usage: python3 docs/round71/measure_gate.py
"""
import bisect
import json
import os
import re
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def clean(s):
    return ANSI.sub("", s)


def parse_afl(path, rust):
    out = {}
    for ln in open(path, errors="replace"):
        ln = clean(ln).strip()
        if not ln:
            continue
        if rust:
            m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2), 16))
        else:
            m = re.match(r"0x([0-9a-f]+)\s+(\d+)\s+(\d+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(4), int(m.group(3)))
    return out


GATE = {
    "0x19d823c": "skip", "0x1aa74f0": "neither", "0x1ab31ec": "skip",
    "0x1bd8ae4": "skip", "0x1bda620": "neither", "0x1be0f54": "skip",
    "0x1c422d8": "neither", "0x1d00818": "skip", "0x1d694d4": "skip",
    "0x20b04b4": "skip", "0x20f27a8": "neither", "0x21b413c": "follow",
    "0x2207afc": "skip", "0x22d0c10": "neither", "0x23358d4": "skip",
    "0x23957fc": "neither",
}
# Switchfn per site (round-69 detail).
SWITCHFN = {
    "0x19d823c": 0x19d8170, "0x1aa74f0": 0x1aa7480, "0x1ab31ec": 0x1ab3138,
    "0x1bd8ae4": 0x1bd8764, "0x1bda620": 0x1bda608, "0x1be0f54": 0x1be0a1c,
    "0x1c422d8": 0x1c4229c, "0x1d00818": 0x1d00580, "0x1d694d4": 0x1d6941c,
    "0x20b04b4": 0x20afe08, "0x20f27a8": 0x20f275c, "0x21b413c": 0x21b40f4,
    "0x2207afc": 0x2207198, "0x22d0c10": 0x22d0bac, "0x23358d4": 0x233581c,
    "0x23957fc": 0x23957a4,
}


def load_walk_list(path):
    """dispatch -> [(start, last_ret, disp_covered, kind)]."""
    out = defaultdict(list)
    for ln in open(path):
        parts = ln.rstrip("\n").split("\t")
        if len(parts) < 8:
            continue
        lab, start, last, _nb, _me, dc, _dbs, _nc = parts
        bits = lab.split(":")
        ds, kind = bits[0], bits[-1]
        out[ds].append((int(start, 16), last.split("=")[1], dc.split("=")[1] == "true", kind))
    return out


def main():
    m3 = json.load(open(os.path.join(ROOT, "target", "round69", "measure3.json")))
    k = m3["arm64-v8a-libcocos2dcpp.so"]
    fired = {ds: [int(x, 16) for x in ts] for ds, ts in k["fired_by_site"].items()}
    ours = parse_afl(os.path.join(ROOT, "target", "round70", "afl",
                                  "arm64-v8a-libcocos2dcpp.so.afl"), True)
    ref = parse_afl(os.path.join(
        ROOT, "target", "r26probe", "diff-843ef07", "differential-results",
        "arm64-v8a-libcocos2dcpp.so.d", "ref-r2_aaa;afl.txt"), False)
    starts = sorted(ours)

    def container(a):
        i = bisect.bisect_right(starts, a) - 1
        if i < 0:
            return None
        s = starts[i]
        return s if a < s + ours[s][1] else None

    sw_walk = load_walk_list(os.path.join(ROOT, "target", "round71", "walk_end.out"))
    win_walk = load_walk_list(os.path.join(ROOT, "target", "round71", "win_end.out"))

    # R-A: switchfn walk (unbounded) ends END.
    gate_a = {}
    for ds in GATE:
        sw = SWITCHFN[ds]
        gate_a[ds] = any(s == sw and last == "END" for (s, last, dc, _k) in sw_walk.get(ds, []))
    # R-B: any covering walk (unbounded window) ends END.
    gate_b = {}
    for ds in GATE:
        ends = [hex(s) for (s, last, dc, _k) in win_walk.get(ds, [])
                if dc and last == "END"]
        gate_b[ds] = (len(ends) > 0, ends)
    # R-C: R-B minus walks blocked by an earlier-seed symbol start
    # between the walker and the dispatch. The only R-B site with a
    # blocking symbol is 0x19d823c (walker 0x19d80b8 crosses symbol
    # 0x19d8170, bin index 39816 < walker's 53699); the good site's
    # caller crosses only non-symbol fcn.021b40f4.
    gate_c = {ds: (gate_b[ds][0] and ds != "0x19d823c") for ds in GATE}

    print("gate truth: 1 follow, 9 skip, 6 neither")
    print(f"R-A (switchfn END) fires on: {[d for d in GATE if gate_a[d]] or 'none'}")
    print(f"R-B (any END-covering) fires on: {[d for d in GATE if gate_b[d][0]]}")
    print(f"R-C (seed-order-aware) fires on: {[d for d in GATE if gate_c[d]]}")

    res = {}
    for rule, gate in (("R-A", gate_a), ("R-B", {d: v[0] for d, v in gate_b.items()}), ("R-C", gate_c)):
        good = bad = neut = 0
        per_site = {}
        for ds in sorted(GATE, key=lambda x: int(x, 16)):
            D = int(ds, 16)
            g = b = n = 0
            if gate[ds]:
                for T in fired.get(ds, []):
                    F = container(T)
                    fire = F is not None and not (F <= D < F + ours[F][1])
                    if not fire:
                        continue
                    if T in ref and T not in ours:
                        g += 1
                    elif T in ours:
                        n += 1
                    else:
                        b += 1
            per_site[ds] = (g, b, n)
            good += g
            bad += b
            neut += n
        res[rule] = {"good": good, "bad": bad, "neutral": neut, "per_site": per_site}
        print(f"{rule}: GOOD {good} BAD {bad} NEUTRAL {neut} net {good - bad}")
        for ds, (g, b, n) in per_site.items():
            if g or b or n:
                print(f"  {ds} gate={GATE[ds]} good={g} bad={b} neutral={n}")
    json.dump(res, open(os.path.join(ROOT, "target", "round71", "measure_gate.json"), "w"),
              indent=1)
    print("wrote target/round71/measure_gate.json")


if __name__ == "__main__":
    main()

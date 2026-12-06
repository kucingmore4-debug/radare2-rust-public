#!/usr/bin/env python3
"""Round 70 measurement 6: the true jump-table target sets and R6.

Recomputes, from saved artifacts only (no new reference runs):
1. The reference's TRUE case-target sets per dispatch, from the
   `case.*` flags in target/round70/work/ref-aa-br.txt (the
   `anal.brokenrefs=true` run, which lists every resolved table),
   and their overlap with the round-69 R5 computed sets
   (target/round69/measure3.json). R5's 168 BAD targets are almost
   all phantoms: our table parsing (disp/table/bound) resolves
   different targets than the reference for 14 of the 16 sites.
2. R6 on TRUE targets with OUR final afl containers: a target fires
   iff its container exists and does not contain the dispatch.
   GOOD 25 (all at 0x21b413c), BAD 34 (4 at 0x1bd8ae4, 18 at
   0x1c422d8, 12 at 0x1d00818), NEUTRAL-fire 2. Net -9 without the
   completes-gate; with it (only the 0x21b413c switch's refs are
   followed by default) GOOD 25 BAD 0.
3. The completes-gate from the instrumented log
   (target/round70/r70-2.log, default `aa`): exactly one
   refs-followed function (the good site's caller 0x21b402c); 15
   refs-skipped functions, all fcnlen=-1 (R_ANAL_RET_ERROR), 9 of
   them owning one of the 16 dispatches; 6 of the 16 sites have
   neither line (their dispatch-owning walk never reaches either
   branch).
Usage: python3 docs/round70/measure6.py
"""
import bisect, json, os, re
from collections import Counter, defaultdict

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


def main():
    m3 = json.load(open(os.path.join(ROOT, "target", "round69", "measure3.json")))
    k = m3["arm64-v8a-libcocos2dcpp.so"]
    good = set(int(x, 16) for x in k["R5_order_sensitive"]["good"])
    fired = {}
    for ds, ts in k["fired_by_site"].items():
        for t in ts:
            fired[int(t, 16)] = int(ds, 16)
    # 1. true flag targets
    flags = defaultdict(set)
    for ln in open(os.path.join(ROOT, "target", "round70", "work", "ref-aa-br.txt"),
                   errors="replace"):
        m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(case\.0x[0-9a-f]+\.\d+)\s*$", clean(ln))
        if m:
            flags[m.group(2).split(".")[1]].add(int(m.group(1), 16))
    print(f"true flag sites: {len(flags)} total addrs: {sum(len(v) for v in flags.values())}")
    ours = parse_afl(os.path.join(ROOT, "target", "round67", "afl",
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

    # 2. R6 on true targets, 16 R5 sites
    res = {"sites": {}, "R6_true": {"good_fire": [], "bad_fire": [], "neutral_fire": []}}
    for ds in sorted(fired and k["fired_by_site"], key=lambda x: int(x, 16)):
        D = int(ds, 16)
        our_t = set(int(x, 16) for x in k["fired_by_site"][ds])
        true_t = flags.get(ds, set())
        gf = bf = nf = 0
        for T in sorted(true_t):
            F = container(T)
            fire = F is not None and not (F <= D < F + ours[F][1])
            if not fire:
                continue
            if T in ref and T not in ours:
                gf += 1
                res["R6_true"]["good_fire"].append(hex(T))
            elif T in ours:
                nf += 1
                res["R6_true"]["neutral_fire"].append(hex(T))
            else:
                bf += 1
                res["R6_true"]["bad_fire"].append(hex(T))
        res["sites"][ds] = {"our": len(our_t), "true": len(true_t),
                            "overlap": len(our_t & true_t),
                            "good_fire": gf, "bad_fire": bf, "neutral_fire": nf}
        print(f"{ds} our={len(our_t)} true={len(true_t)} overlap={len(our_t & true_t)} "
              f"R6 good-fire={gf} bad-fire={bf} neutral-fire={nf}")
    r6 = res["R6_true"]
    print(f"R6-true: GOOD {len(r6['good_fire'])} BAD {len(r6['bad_fire'])} "
          f"NEUTRAL {len(r6['neutral_fire'])} net {len(r6['good_fire']) - len(r6['bad_fire'])}")
    # 3. completes-gate from the instrumented log (r70-2.log only:
    # r70-br.log predates patch 2 and has no refs-followed/skipped
    # lines; its decision calls are the brokenrefs counterpart).
    for name in ("r70-2.log",):
        followed, skipped = [], []
        for ln in open(os.path.join(ROOT, "target", "round70", name), errors="replace"):
            m = re.match(r"R70 refs-followed fcn=(0x[0-9a-f]+) name=(\S+) size=(\d+)", ln)
            if m:
                followed.append((m.group(1), m.group(2)[:40], m.group(3)))
            m = re.match(r"R70 refs-skipped fcn=(0x[0-9a-f]+) name=(\S+) size=(\d+) fcnlen=(-?\d+)", ln)
            if m:
                skipped.append((m.group(1), m.group(2)[:40], m.group(3), m.group(4)))
        print(f"{name}: refs-followed={len(followed)} refs-skipped={len(skipped)} "
              f"skipped fcnlen={Counter(s[3] for s in skipped)}")
        for f in followed:
            print("  followed:", f)
        for s in skipped:
            print("  skipped:", s)
    json.dump(res, open(os.path.join(ROOT, "target", "round70", "measure6.json"), "w"), indent=1)
    print("MEASURE6 DONE")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Round 67 overlap: fresh local `aaa; afl` (target/round67/afl/)
vs the saved round-26 reference lists
(target/r26probe/diff-843ef07/differential-results/). Prints
only-ours / only-ref per fixture and the symdiff total, and dumps
the address sets to target/round67/overlap.json for lead analysis.
"""
import json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
REFD = os.path.join(ROOT, "target/r26probe/diff-843ef07/differential-results")
OURD = os.path.join(ROOT, "target/round67/afl")
TAGS = ["arm64-v8a-libgame.so", "arm64-v8a-libcocos2dcpp.so",
        "armeabi-v7a-libgame.so", "armeabi-v7a-libcocos2dcpp.so"]
def parse(path, side):
    out = {}
    for ln in open(path, errors="replace"):
        ln = ANSI.sub("", ln).strip()
        if not ln or ln.startswith("analyzed"):
            continue
        if side == "rust":
            m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2), 16))
        else:
            m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2)))
    return out
def main():
    total = 0
    result = {}
    for tag in TAGS:
        ref = parse(os.path.join(REFD, tag + ".d", "ref-r2_aaa;afl.txt"), "ref")
        ours = parse(os.path.join(OURD, tag + ".afl"), "rust")
        oo = sorted(set(ours) - set(ref))
        orf = sorted(set(ref) - set(ours))
        total += len(oo) + len(orf)
        print(f"{tag}: ours {len(oo)} ref {len(orf)} both {len(set(ours) & set(ref))}")
        result[tag] = {
            "only_ours": [hex(a) for a in oo],
            "only_ref": [hex(a) for a in orf],
            "ours_names": {hex(a): ours[a][0] for a in oo},
            "ref_names": {hex(a): ref[a][0] for a in orf},
        }
    print(f"symdiff {total}")
    json.dump(result, open(os.path.join(ROOT, "target/round67/overlap.json"), "w"))
    return 0
if __name__ == "__main__":
    sys.exit(main())

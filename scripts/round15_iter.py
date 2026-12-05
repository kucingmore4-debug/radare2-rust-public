#!/usr/bin/env python3
"""Fast iteration for round 15: run OUR r2 aaa;afl on fixture COPIES,
compare vs saved round-14 ref afl (target/r2diff-ref14-diff).
Usage: python3 scripts/round15_iter.py [--fixtures armeabi-v7a/libcocos2dcpp.so,...]
       [--out target/r2diff-ref15-iter]"""
import argparse, json, os, re, shutil, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST = os.path.join(ROOT, "target", "release")
FIXTURES = [("arm64-v8a", "libgame.so"), ("armeabi-v7a", "libgame.so"),
            ("arm64-v8a", "libcocos2dcpp.so"), ("armeabi-v7a", "libcocos2dcpp.so")]
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def parse_afl(text, side):
    out = {}
    for ln in text.splitlines():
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
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default="")
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "r2diff-ref15-iter"))
    args = ap.parse_args()
    fixtures = FIXTURES
    if args.fixtures:
        wanted = {tuple(x.split("/", 1)) for x in args.fixtures.split(",")}
        fixtures = [f for f in FIXTURES if f in wanted]
    os.makedirs(args.out, exist_ok=True)
    total = 0
    for abi, name in fixtures:
        tag = f"{abi}-{name}"
        src = os.path.join(ROOT, "tests", "fixtures", abi, name)
        copy = os.path.join(args.out, f"{tag}.copy.so")
        shutil.copyfile(src, copy)
        reftxt = open(os.path.join(ROOT, "target", "r2diff-ref14-diff", f"{tag}.d",
                                   "ref-r2_aaa;afl.txt")).read()
        ref = parse_afl(reftxt, "ref")
        p = subprocess.run([f"{RUST}/r2", "-q", "-c", "aaa; afl", copy],
                           capture_output=True, text=True, timeout=1200)
        open(os.path.join(args.out, f"{tag}.ours-afl.txt"), "w").write(p.stdout)
        rust = parse_afl(p.stdout, "rust")
        r, f = set(rust), set(ref)
        both = r & f
        oo, oref = r - f, f - r
        agree = sum(1 for a in both if rust[a][0] == ref[a][0])
        sd = len(oo) + len(oref)
        total += sd
        print(f"{tag}: ref={len(f)} ours={len(r)} both={len(both)} "
              f"only-ours={len(oo)} only-ref={len(oref)} "
              f"name-agree={agree}/{len(both)} symdiff={sd}", flush=True)
        json.dump({"ref": len(f), "ours": len(r), "both": len(both),
                   "only_ours": sorted(hex(a) for a in oo),
                   "only_ref": sorted(hex(a) for a in oref),
                   "rust_names": {hex(a): v[0] for a, v in rust.items()},
                   "ref_names": {hex(a): v[0] for a, v in ref.items()}},
                  open(os.path.join(args.out, f"{tag}.overlap.json"), "w"), indent=1)
    print(f"TOTAL symdiff (4 game fixtures): {total}")


if __name__ == "__main__":
    sys.exit(main())

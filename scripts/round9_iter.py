#!/usr/bin/env python3
"""Fast iteration: run OUR r2 aaa;afl on fixtures, compare vs saved round-8 ref afl.
Usage: python3 scripts/round9_iter.py [--fixtures arm64-v8a/libcocos2dcpp.so,...] [--out target/r2diff-ref9-iter]"""
import argparse, json, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST = os.path.join(ROOT, "target", "release")
FIXTURES = [("arm64-v8a","libgame.so"),("armeabi-v7a","libgame.so"),
            ("arm64-v8a","libcocos2dcpp.so"),("armeabi-v7a","libcocos2dcpp.so")]
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
def parse_afl(text, side):
    out = {}
    for ln in text.splitlines():
        ln = ANSI.sub("", ln).strip()
        if not ln or ln.startswith("analyzed"): continue
        if side == "rust":
            m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln)
            if m: out[int(m.group(1),16)] = (m.group(3), int(m.group(2),16))
        else:
            m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln)
            if m: out[int(m.group(1),16)] = (m.group(3), int(m.group(2)))
    return out
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default="")
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "r2diff-ref9-iter"))
    args = ap.parse_args()
    fixtures = FIXTURES
    if args.fixtures:
        wanted = {tuple(x.split("/",1)) for x in args.fixtures.split(",")}
        fixtures = [f for f in FIXTURES if f in wanted]
    os.makedirs(args.out, exist_ok=True)
    for abi, name in fixtures:
        tag = f"{abi}-{name}"
        src = os.path.join(ROOT, "tests", "fixtures", abi, name)
        saved = json.load(open(os.path.join(ROOT, "target", "r2diff-ref8-overlap", f"{tag}.d", "overlap.json")))
        ref = {int(a,16): (v,0) for a,v in saved["ref_names"].items()}
        p = subprocess.run([f"{RUST}/r2","-q","-c","aaa; afl", src], capture_output=True, text=True, timeout=1200)
        rust = parse_afl(p.stdout, "rust")
        r, f = set(rust), set(ref)
        both = r & f; oo, oref = r - f, f - r
        agree = sum(1 for a in both if rust[a][0] == ref[a][0])
        print(f"== {tag}: ref {len(f)} ours {len(r)} both {len(both)} only-ours {len(oo)} only-ref {len(oref)} agree {agree}/{len(both)} ({100.0*agree/max(len(both),1):.1f}%)")
        work = os.path.join(args.out, f"{tag}.d"); os.makedirs(work, exist_ok=True)
        open(os.path.join(work,"rust-afl.txt"),"w").write(p.stdout)
        json.dump({"tag":tag,"ref":len(f),"ours":len(r),"both":len(both),
                   "only_ours":sorted(hex(a) for a in oo),"only_ref":sorted(hex(a) for a in oref),
                   "agree":agree,"rust_names":{hex(a):v[0] for a,v in rust.items()},
                   "ref_names":{hex(a):v[0] for a,v in ref.items()}},
                  open(os.path.join(work,"overlap.json"),"w"))
    return 0
if __name__ == "__main__":
    sys.exit(main())

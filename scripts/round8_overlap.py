#!/usr/bin/env python3
"""Round 8 focused analysis comparison.

Parses `aaa; afl` outputs from both sides (saved files or fresh runs),
computes address-set overlap and name agreement per fixture, and
classifies only-ours / only-ref addresses by section, PLT membership,
and symbol-table presence.

Usage:
  scripts/round8_overlap.py [--run] [--out DIR] [--fixtures a,b]
  Without --run, parses the saved round-7 outputs under target/r2diff-ref7/.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST = os.path.join(ROOT, "target", "release")
REFBIN = os.path.expanduser("~/workspace/reference/install/bin")
REFLIB = os.path.expanduser("~/workspace/reference/install/lib")
FIXTURES = [
    ("arm64-v8a", "libgame.so"),
    ("armeabi-v7a", "libgame.so"),
    ("arm64-v8a", "libcocos2dcpp.so"),
    ("armeabi-v7a", "libcocos2dcpp.so"),
]
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def parse_afl(text, side):
    """addr -> (name, size)"""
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


def parse_sections(text):
    """name -> (addr, size) from rust rabin2 -S output."""
    out = {}
    for ln in text.splitlines():
        m = re.match(r"\s*0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s*(.*)$", ln)
        if m and m.group(3).strip():
            out[m.group(3).strip()] = (int(m.group(1), 16), int(m.group(2), 16))
    return out


def parse_symbols(text):
    """addr -> [names] from rust rabin2 -s output."""
    out = {}
    for ln in text.splitlines():
        m = re.match(r"\s*0x([0-9a-f]+)\s+(?:0x[0-9a-f]+\s+)?(\S.*)$", ln)
        if m:
            out.setdefault(int(m.group(1), 16), []).append(m.group(2).strip())
    return out


def section_of(addr, sections):
    for name, (lo, size) in sections.items():
        if lo <= addr < lo + size:
            return name
    return "?"


def classify(addrs, sections, symbols, plt_range):
    """Bucket addresses: plt / text-symbol / text-nosym / other."""
    buckets = {"plt": 0, "text_sym": 0, "text_nosym": 0, "other": 0}
    samples = {"plt": [], "text_sym": [], "text_nosym": [], "other": []}
    for a in sorted(addrs):
        if plt_range and plt_range[0] <= a < plt_range[1]:
            b = "plt"
        else:
            sec = section_of(a, sections)
            if sec in (".text", ".text.unlikely", ".text.startup", ".text.exit"):
                b = "text_sym" if a in symbols else "text_nosym"
            elif sec.startswith(".text"):
                b = "text_sym" if a in symbols else "text_nosym"
            else:
                b = "other"
        buckets[b] += 1
        if len(samples[b]) < 12:
            samples[b].append(a)
    return buckets, samples


def overlap_report(tag, rust, ref, sections, symbols):
    r, f = set(rust), set(ref)
    both = r & f
    oo, oref = r - f, f - r
    agree = sum(1 for a in both if rust[a][0] == ref[a][0])
    plt = sections.get(".plt")
    plt_range = (plt[0], plt[0] + plt[1]) if plt else None
    bo, so = classify(oo, sections, symbols, plt_range)
    br, sr = classify(oref, sections, symbols, plt_range)
    print(f"== {tag}")
    print(f"  ref {len(f)} ours {len(r)} both {len(both)} only-ours {len(oo)} only-ref {len(oref)} "
          f"name-agree {agree}/{len(both)} ({100.0*agree/max(len(both),1):.1f}%)")
    print(f"  only-ours: {bo}  samples: " +
          "; ".join(f"{k}={[hex(x) for x in v[:6]]}" for k, v in so.items() if v))
    print(f"  only-ref:  {br}  samples: " +
          "; ".join(f"{k}={[hex(x) for x in v[:6]]}" for k, v in sr.items() if v))
    return {
        "tag": tag, "ref": len(f), "ours": len(r), "both": len(both),
        "only_ours": len(oo), "only_ref": len(oref),
        "agree": agree, "only_ours_set": oo, "only_ref_set": oref,
        "rust": rust, "refmap": ref, "sections": sections, "symbols": symbols,
    }


def run(cmd, env_extra=None, timeout=900):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true", help="run fresh aaa on both sides")
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "r2diff-round8"))
    ap.add_argument("--fixtures", default="")
    ap.add_argument("--saved", default=os.path.join(ROOT, "target", "r2diff-ref7"))
    args = ap.parse_args()
    fixtures = FIXTURES
    if args.fixtures:
        wanted = {tuple(x.split("/", 1)) for x in args.fixtures.split(",")}
        fixtures = [f for f in FIXTURES if f in wanted]
    os.makedirs(args.out, exist_ok=True)
    for abi, name in fixtures:
        tag = f"{abi}-{name}"
        work = os.path.join(args.out, f"{tag}.d")
        os.makedirs(work, exist_ok=True)
        if args.run:
            src = os.path.join(ROOT, "tests", "fixtures", abi, name)
            copy = os.path.join(work, name)
            shutil.copyfile(src, copy)
            rc, rout, _ = run([f"{RUST}/r2", "-q", "-c", "aaa; afl", copy])
            rc2, fout, _ = run([f"{REFBIN}/r2", "-q", "-c", "aaa; afl", copy],
                               env_extra={"LD_LIBRARY_PATH": REFLIB})
            open(os.path.join(work, "rust-afl.txt"), "w").write(rout)
            open(os.path.join(work, "ref-afl.txt"), "w").write(fout)
            if rc != 0:
                print(f"== {tag} RUST ERROR rc={rc}")
            if rc2 != 0:
                print(f"== {tag} REF ERROR rc={rc2}")
            rust_txt, ref_txt = rout, fout
            # sections/symbols via rust rabin2 on the copy
            _, stxt, _ = run([f"{RUST}/rabin2", "-S", copy])
            _, ytxt, _ = run([f"{RUST}/rabin2", "-s", copy])
        else:
            d = os.path.join(args.saved, f"{tag}.d")
            rust_txt = open(os.path.join(d, "rust-r2_aaa;afl.txt")).read()
            ref_txt = open(os.path.join(d, "ref-r2_aaa;afl.txt")).read()
            stxt = open(os.path.join(d, "rust-rabin2_-S.txt")).read()
            ytxt = open(os.path.join(d, "rust-rabin2_-s.txt")).read()
        rust = parse_afl(rust_txt, "rust")
        ref = parse_afl(ref_txt, "ref")
        sections = parse_sections(stxt)
        symbols = parse_symbols(ytxt)
        rep = overlap_report(tag, rust, ref, sections, symbols)
        import json
        json.dump({
            "tag": tag, "ref": rep["ref"], "ours": rep["ours"], "both": rep["both"],
            "only_ours": sorted(hex(a) for a in rep["only_ours_set"]),
            "only_ref": sorted(hex(a) for a in rep["only_ref_set"]),
            "agree": rep["agree"],
            "rust_names": {hex(a): v[0] for a, v in rust.items()},
            "ref_names": {hex(a): v[0] for a, v in ref.items()},
        }, open(os.path.join(work, "overlap.json"), "w"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

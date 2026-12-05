"""Round-16 A/B: alternating single-run pairs (generalized).

Same design as `scripts/ab_round15_pairs.py`, which proved the
noise floor on this shared 4-core box is +/-15-40% per pair
(arm64 controls, where the change under test cannot matter at
all, read +18.3% / -14.5% / +5.3%): for each fixture, run side A
once and side B once back-to-back, N times, swapping the order
each pair, so a sibling job starting mid-run hits both sides of
a pair roughly equally. The median per-pair delta is the
measurement; absolute times are load-contaminated and are not
the claim. Single runs via hyperfine --min-runs 1 (wall + peak
RSS per run). Scratch under target/scratch-ab16 (never /tmp).
Same load guard as the other scripts (refuses above 1-minute
load 2.0 unless --force).

Usage:
  python3 scripts/ab_round16_pairs.py [--force] <r2-A> <r2-B> <tag-A> <tag-B> <json-out>
Example:
  python3 scripts/ab_round16_pairs.py target/bench16-main/target/release/r2 \\
      target/bench16-iter/target/release/r2 main iter \\
      docs/benchmarks/raw/ab-round16-iter.json
"""
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab16")

# (fixture, pairs): 5 on arm32 (expansion runs there), 3 on arm64 (controls).
PLAN = [
    ("armeabi-v7a/libgame.so", 5),
    ("armeabi-v7a/libcocos2dcpp.so", 5),
    ("armeabi-v7a/libUE4.so", 5),
    ("arm64-v8a/libgame.so", 3),
    ("arm64-v8a/libcocos2dcpp.so", 3),
    ("arm64-v8a/libUE4.so", 3),
]

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common
from bench_common import hyperfine_bin, loadavg


def hf_once(cmd):
    out = subprocess.run(
        [hyperfine_bin(), "--shell", "default", "--warmup", "0",
         "--min-runs", "1", "--max-runs", "1",
         "--export-json", "-", cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    s = data["results"][0]["summary"]
    return {"ms": s["time_wall_clock"]["mean"] * 1000,
            "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024)}


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("bin_a")
    ap.add_argument("bin_b")
    ap.add_argument("tag_a")
    ap.add_argument("tag_b")
    ap.add_argument("json_out")
    args = ap.parse_args()
    bench_common.check_load(force=args.force)
    for p in (args.bin_a, args.bin_b):
        if not os.path.isfile(p):
            raise SystemExit(f"missing binary: {p} (build it first)")
    res = {"meta": {"method": "alternating single-run pairs, hyperfine 1 run each, "
                              "order swapped per pair; median of per-pair deltas",
                    "sides": {"a": args.tag_a, "b": args.tag_b},
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "fixtures": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="ab16-", dir=SCRATCH)
    try:
        for fx, npairs in PLAN:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            avals, bvals, deltas = [], [], []
            for i in range(npairs):
                order = ((args.tag_a, args.bin_a), (args.tag_b, args.bin_b)) \
                    if i % 2 == 0 else ((args.tag_b, args.bin_b), (args.tag_a, args.bin_a))
                got = {}
                for tag, b in order:
                    got[tag] = hf_once(f"{b} -q -c 'aaa; q' {dst} > /dev/null")
                avals.append(got[args.tag_a]["ms"])
                bvals.append(got[args.tag_b]["ms"])
                deltas.append(100 * (got[args.tag_b]["ms"] - got[args.tag_a]["ms"])
                              / got[args.tag_a]["ms"])
                print(f"{fx} pair {i + 1}/{npairs}: {args.tag_a} "
                      f"{got[args.tag_a]['ms']:.1f} ms, {args.tag_b} "
                      f"{got[args.tag_b]['ms']:.1f} ms ({deltas[-1]:+.1f}%)",
                      flush=True)
            med = statistics.median
            res["fixtures"][fx] = {
                "pairs": npairs,
                "a_ms_median": med(avals),
                "b_ms_median": med(bvals),
                "pair_delta_pct_median": med(deltas),
                "pair_delta_pct_all": [round(d, 1) for d in deltas],
                "a_ms_all": [round(m, 1) for m in avals],
                "b_ms_all": [round(m, 1) for m in bvals]}
            r = res["fixtures"][fx]
            print(f"{fx}: median {args.tag_a} {r['a_ms_median']:.1f} ms, "
                  f"{args.tag_b} {r['b_ms_median']:.1f} ms, median pair delta "
                  f"{r['pair_delta_pct_median']:+.1f}%", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["meta"]["loadavg_end"] = loadavg()
    out = args.json_out
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(out, "w") as f:
        json.dump(res, f, indent=2)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

"""Round-15 hoist re-measurement: alternating single-run pairs.

The first round-15 A/B (`scripts/ab_round15.py --aaa`) ran its
sides blocked (all main runs, then all hoist runs per fixture)
while sibling round-15 workers ran reference `aaa` jobs on the
same 4-core box, so every fixture came out load-contaminated:
the main side itself was +28-59% above the clean round-14
values, and the hoist side -- which cannot affect arm64 at all
-- read +9-38% on the arm64 controls. Blocked ordering plus
rising load makes that run unusable for a ~5% effect.

This script measures the same two binaries as alternating
single-run pairs instead: for each fixture, run main once and
hoist once back-to-back, N times, swapping the order each pair
so no side always runs second. A sibling job starting mid-run
hits both sides of a pair roughly equally, and the per-pair
delta (not the absolute times) is the measurement. Reports the
median wall time and median peak RSS per side, plus the median
per-pair delta. Raw JSON in
docs/benchmarks/raw/ab-round15-hoist-pairs.json.

Pairs: 5 on the three armeabi fixtures (where expansion runs),
3 on the three arm64 fixtures (controls -- the hoist changes
nothing there, so any delta is the noise floor). Single runs
via hyperfine --min-runs 1 (wall + peak RSS per run). Scratch
under target/scratch-ab15 (never /tmp). Same load guard as the
other scripts (refuses above 1-min load 2.0 unless --force).

Usage:
  python3 scripts/ab_round15_pairs.py [--force]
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
RAW = os.path.join(ROOT, "docs", "benchmarks", "raw")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab15")
MAIN_R2 = os.path.join(ROOT, "target", "bench15-main", "target", "release", "r2")
HOIST_R2 = os.path.join(ROOT, "target", "bench15-hoist", "target", "release", "r2")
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
    args = ap.parse_args()
    bench_common.check_load(force=args.force)
    for p in (MAIN_R2, HOIST_R2):
        if not os.path.isfile(p):
            raise SystemExit(f"missing binary: {p} (build it first)")
    os.makedirs(RAW, exist_ok=True)
    res = {"meta": {"method": "alternating single-run pairs, hyperfine 1 run each, "
                              "order swapped per pair; median of per-pair deltas",
                    "sides": {"main": "pristine HEAD acda9b3",
                              "hoist": "HEAD acda9b3 + hoisted capstone handles"},
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "fixtures": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="hoist-pairs-", dir=SCRATCH)
    try:
        for fx, npairs in PLAN:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            mains, hoists, deltas = [], [], []
            for i in range(npairs):
                # Swap order each pair so neither side always runs second.
                order = (("main", MAIN_R2), ("hoist", HOIST_R2)) if i % 2 == 0 \
                    else (("hoist", HOIST_R2), ("main", MAIN_R2))
                got = {}
                for tag, b in order:
                    got[tag] = hf_once(f"{b} -q -c 'aaa; q' {dst} > /dev/null")
                mains.append(got["main"]["ms"])
                hoists.append(got["hoist"]["ms"])
                deltas.append(100 * (got["hoist"]["ms"] - got["main"]["ms"]) / got["main"]["ms"])
                print(f"{fx} pair {i + 1}/{npairs}: main {got['main']['ms']:.1f} ms, "
                      f"hoist {got['hoist']['ms']:.1f} ms "
                      f"({deltas[-1]:+.1f}%)", flush=True)
            med = statistics.median
            res["fixtures"][fx] = {
                "pairs": npairs,
                "main_ms_median": med(mains),
                "hoist_ms_median": med(hoists),
                "pair_delta_pct_median": med(deltas),
                "pair_delta_pct_all": [round(d, 1) for d in deltas],
                "main_ms_all": [round(m, 1) for m in mains],
                "hoist_ms_all": [round(m, 1) for m in hoists]}
            r = res["fixtures"][fx]
            print(f"{fx}: median main {r['main_ms_median']:.1f} ms, hoist "
                  f"{r['hoist_ms_median']:.1f} ms, median pair delta "
                  f"{r['pair_delta_pct_median']:+.1f}%", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round15-hoist-pairs.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round15-hoist-pairs.json")


if __name__ == "__main__":
    main()

"""Round-15 A/B: hoist prototype vs pristine main tree.

Sides (all release builds, all at HEAD acda9b3):
  main   target/bench15-main/target/release/r2
         (pristine HEAD acda9b3)
  hoist  target/bench15-hoist/target/release/r2
         (HEAD acda9b3 + the hoist: core's expand_arm_calls opens
         the Arm/Thumb capstone handles once per `aaa` and passes
         them to r2anal::arm_expand_calls_with, instead of opening
         two handles per expanded function)

Legs:
  --aaa  r2 aaa on all six fixtures, main vs hoist, hyperfine
         3 runs / 1 warmup, alternating per fixture.
  --afl  aaa;afl output identity: hoist vs main on all six
         fixtures. Single runs; stdout captured to
         target/scratch-ab15/afl/ and diffed (cmp).

Method: hyperfine 2.0.0; refuses above 1-min load 2.0 unless
--force (shared guard in bench_common.py). Scratch under
target/scratch-ab15 (never /tmp). Raw JSON in
docs/benchmarks/raw/ab-round15-hoist.json.

Usage:
  python3 scripts/ab_round15.py [--force] --aaa --afl
"""
import argparse
import json
import os
import shutil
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
FIXTURES = [
    "arm64-v8a/libgame.so",
    "armeabi-v7a/libgame.so",
    "arm64-v8a/libcocos2dcpp.so",
    "armeabi-v7a/libcocos2dcpp.so",
    "arm64-v8a/libUE4.so",
    "armeabi-v7a/libUE4.so",
]

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common
from bench_common import hyperfine_bin, loadavg


def hf(cmd, runs, warmup):
    out = subprocess.run(
        [hyperfine_bin(), "--shell", "default", "--warmup", str(warmup),
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    s = data["results"][0]["summary"]
    std = s["time_wall_clock"]["stddev"]
    return {"ms": s["time_wall_clock"]["mean"] * 1000,
            "std_ms": None if std is None else std * 1000,
            "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024)}


def check_bins(*paths):
    for p in paths:
        if not os.path.isfile(p):
            raise SystemExit(f"missing binary: {p} (build it first)")


def leg_aaa(res):
    check_bins(MAIN_R2, HOIST_R2)
    res["aaa"] = {"meta": {"method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
                           "note": "main = pristine HEAD acda9b3; hoist = same tree + "
                                   "hoisted Arm/Thumb capstone handles in expand_arm_calls",
                           "loadavg_start": loadavg(),
                           "date": time.strftime("%Y-%m-%d %H:%M %Z")},
                  "fixtures": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="hoist-aaa-", dir=SCRATCH)
    try:
        for fx in FIXTURES:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            m = hf(f"{MAIN_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            h = hf(f"{HOIST_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            d = 100 * (h["ms"] - m["ms"]) / m["ms"]
            res["aaa"]["fixtures"][fx] = {
                "main": m, "hoist": h, "hoist_vs_main_pct": d}
            print(f"{fx}: main {m['ms']:.1f} ms / {m['rss_mib']:.1f} MiB; "
                  f"hoist {h['ms']:.1f} ms / {h['rss_mib']:.1f} MiB "
                  f"({d:+.1f}%)", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["aaa"]["meta"]["loadavg_end"] = loadavg()


def run_afl(r2bin, src, dst):
    with open(dst, "w") as out:
        subprocess.run([r2bin, "-q", "-c", "aaa; afl; q", src],
                       stdout=out, stderr=subprocess.DEVNULL, check=True,
                       timeout=900)


def leg_afl(res):
    check_bins(MAIN_R2, HOIST_R2)
    outdir = os.path.join(SCRATCH, "afl")
    os.makedirs(outdir, exist_ok=True)
    res["afl"] = {"meta": {"method": "single aaa;afl runs on fixture copies, stdout captured, diffed",
                           "date": time.strftime("%Y-%m-%d %H:%M %Z")},
                  "fixtures": {}}
    for fx in FIXTURES:
        base = fx.replace("/", "-")
        src = os.path.join(FIX, fx)
        outs = {}
        for tag, b in (("main", MAIN_R2), ("hoist", HOIST_R2)):
            dst = os.path.join(outdir, f"{base}.{tag}.txt")
            run_afl(b, src, dst)
            outs[tag] = dst

        def count(p):
            with open(p) as f:
                return sum(1 for line in f if line.startswith("0x"))

        def identical(p, q):
            return subprocess.run(["cmp", "-s", p, q]).returncode == 0

        res["afl"]["fixtures"][fx] = {
            "main_functions": count(outs["main"]),
            "hoist_functions": count(outs["hoist"]),
            "hoist_identical_to_main": identical(outs["hoist"], outs["main"])}
        r = res["afl"]["fixtures"][fx]
        print(f"{fx}: main {r['main_functions']} fns, hoist "
              f"{r['hoist_functions']} fns; "
              f"hoist identical: {r['hoist_identical_to_main']}", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--aaa", action="store_true")
    ap.add_argument("--afl", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if not (args.aaa or args.afl):
        ap.error("pick at least one leg")
    bench_common.check_load(force=args.force)
    os.makedirs(RAW, exist_ok=True)
    res = {"meta": {"sides": {"main": "pristine HEAD acda9b3",
                              "hoist": "HEAD acda9b3 + hoisted capstone handles"},
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")}}
    if args.aaa:
        leg_aaa(res)
    if args.afl:
        leg_afl(res)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round15-hoist.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round15-hoist.json")


if __name__ == "__main__":
    main()

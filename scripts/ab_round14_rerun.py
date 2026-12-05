"""Round-14 re-runs for two legs whose first clean-run numbers were
suspect: (a) the arm32 capstone control (libgame arm32 `aaa`, main
0.14 vs cs013 0.13) came out +59.1% with a 314 ms stddev on the 0.14
side vs 19 ms on the 0.13 side -- a sibling `cargo test` overlapped
the 0.14 runs; round 13 measured +5.6-6.9% on arm32. (b) the hoist
timing on libgame arm32 (main vs hoist), whose first-run means
carried 15-19% stddevs from the same sibling load.

5 runs / 1 warmup each, alternating per leg, hyperfine 2.0.0.
Writes docs/benchmarks/raw/ab-round14-rerun.json.
"""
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
SCRATCH = os.path.join(ROOT, "target", "scratch-ab14")
MAIN = os.path.join(ROOT, "target", "bench-main-pristine", "target", "release", "r2")
CS013 = os.path.join(ROOT, "target", "bench-capstone013", "target", "release", "r2")
HOIST = os.path.join(ROOT, "target", "bench-expand-hoist", "target", "release", "r2")


def loadavg():
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def hf(cmd, runs=5, warmup=1):
    out = subprocess.run(
        [shutil.which("hyperfine") or os.path.expanduser("~/.cargo/bin/hyperfine"),
         "--shell", "default", "--warmup", str(warmup),
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    s = data["results"][0]["summary"]
    std = s["time_wall_clock"]["stddev"]
    return {"ms": s["time_wall_clock"]["mean"] * 1000,
            "std_ms": None if std is None else std * 1000,
            "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024)}


def main():
    if loadavg() > 2.0:
        print(f"load {loadavg():.2f} > 2.0: refusing")
        sys.exit(3)
    for b in (MAIN, CS013, HOIST):
        assert os.path.isfile(b), f"missing binary: {b}"
    res = {"meta": {"method": "hyperfine 2.0.0, 5 runs, 1 warmup, alternating",
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "legs": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="rerun-", dir=SCRATCH)
    try:
        fx = "armeabi-v7a/libgame.so"
        dst = os.path.join(tmp, "libgame.so")
        shutil.copy(os.path.join(FIX, fx), dst)
        a = hf(f"{MAIN} -q -c 'aaa; q' {dst} > /dev/null")
        b = hf(f"{CS013} -q -c 'aaa; q' {dst} > /dev/null")
        res["legs"]["capstone_arm32_libgame"] = {
            "cs014": a, "cs013": b,
            "delta_pct_014_vs_013": 100 * (a["ms"] - b["ms"]) / b["ms"]}
        print(f"capstone libgame arm32: 0.14 {a['ms']:.1f} ± {a['std_ms']:.1f} ms vs "
              f"0.13 {b['ms']:.1f} ± {b['std_ms']:.1f} ms "
              f"-> {100 * (a['ms'] - b['ms']) / b['ms']:+.1f}%", flush=True)
        a = hf(f"{MAIN} -q -c 'aaa; q' {dst} > /dev/null")
        h = hf(f"{HOIST} -q -c 'aaa; q' {dst} > /dev/null")
        res["legs"]["hoist_arm32_libgame"] = {
            "main": a, "hoist": h,
            "delta_pct_hoist_vs_main": 100 * (h["ms"] - a["ms"]) / a["ms"]}
        print(f"hoist libgame arm32: main {a['ms']:.1f} ± {a['std_ms']:.1f} ms vs "
              f"hoist {h['ms']:.1f} ± {h['std_ms']:.1f} ms "
              f"-> {100 * (h['ms'] - a['ms']) / a['ms']:+.1f}%", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round14-rerun.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round14-rerun.json")


if __name__ == "__main__":
    main()

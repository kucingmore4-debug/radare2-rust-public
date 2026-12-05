#!/usr/bin/env python3
"""Round-22 RSS re-measurement for the fixed tree: pinned worktree
target/bench22-c (2848bc0 + the WalkRefs/merge_intervals fix).
Hyperfine mean of 3 runs per fixture, two interleaved rounds,
same method as scripts/ab22_aaa.py. Scratch under
target/scratch-ab22 in the bench22-c worktree, never /tmp.
Output: docs/benchmarks/raw/ab22-fix.json. Resumable: fixtures
already in the output are skipped.

Usage: python3 scripts/ab22_fix.py [--force]
"""
import json
import os
import shlex
import shutil
import subprocess
import sys

MAIN = "/home/hatch/workspace/radare2-rust"
WT = os.path.join(MAIN, "target", "bench22-c")
sys.path.insert(0, os.path.join(WT, "scripts"))
import bench_common

FIX = os.path.join(MAIN, "tests", "fixtures")
OUT = os.path.join(MAIN, "docs", "benchmarks", "raw", "ab22-fix.json")

FIXTURES = [
    "armeabi-v7a/libgame.so",
    "armeabi-v7a/libcocos2dcpp.so",
    "armeabi-v7a/libUE4.so",
    "arm64-v8a/libgame.so",
    "arm64-v8a/libcocos2dcpp.so",
    "arm64-v8a/libUE4.so",
]


def hyperfine_mean(cmd, runs=3):
    shell_cmd = " ".join(shlex.quote(c) for c in cmd)
    o = subprocess.run(
        ["hyperfine", "--shell", "default", "--warmup", "1",
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", shell_cmd + " > /dev/null"],
        capture_output=True, text=True, check=True)
    data = json.loads(o.stdout[o.stdout.index("{"):])
    s = data["results"][0]["summary"]
    return (s["time_wall_clock"]["mean"] * 1000,
            s["memory_peak_resident"]["mean"] / (1024 * 1024))


def main():
    force = "--force" in sys.argv
    la = bench_common.check_load(force=force)
    print(f"load at start: {la:.2f}", flush=True)
    res = {}
    if os.path.exists(OUT):
        with open(OUT) as f:
            res = json.load(f)
    scratch = os.path.join(WT, "target", "scratch-ab22")
    os.makedirs(scratch, exist_ok=True)
    for fixture in FIXTURES:
        if fixture in res:
            print(f"== {fixture} == already in {OUT}, skipping",
                  flush=True)
            continue
        src = os.path.join(FIX, fixture)
        dst = os.path.join(scratch, os.path.basename(fixture))
        shutil.copy(src, dst)
        leg = []
        for rnd in (1, 2):
            t, rss = hyperfine_mean(
                [os.path.join(WT, "target", "release", "r2"),
                 "-q", "-c", "aaa; q", dst])
            leg.append({"ms": t, "rss_mib": rss})
            print(f"  {fixture} round {rnd} fixed: "
                  f"{t:.1f} ms / {rss:.1f} MiB "
                  f"(load {bench_common.loadavg():.2f})", flush=True)
        res[fixture] = leg
        with open(OUT, "w") as f:
            json.dump(res, f, indent=2)
    print("done", flush=True)


if __name__ == "__main__":
    main()

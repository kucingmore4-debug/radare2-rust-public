#!/usr/bin/env python3
"""Round-17 targeted re-run of the `rafind2` search legs.

The full compare run's libgame-arm32 search leg (ours 50.6 ms) and
the libcocos legs ran under load 4-9. Re-measures all six fixtures
both sides in a quiet window (load guard on), appending to
docs/benchmarks/raw/rerun17-search.json. Fixture copies under
target/scratch-rerun17-search in the worktree, never /tmp.

Usage (from anywhere): python3 target/rerun17_search.py [--force]
"""
import json
import os
import shlex
import shutil
import subprocess
import sys

WT = "/home/hatch/workspace/radare2-rust/target/bench17"
MAIN = "/home/hatch/workspace/radare2-rust"
sys.path.insert(0, os.path.join(WT, "scripts"))
import bench_common

REL = os.path.join(WT, "target", "release")
REF = "/home/hatch/workspace/reference/install/bin"
REF_LIB = "/home/hatch/workspace/reference/install/lib"
FIX = os.path.join(MAIN, "tests", "fixtures")
OUT = os.path.join(MAIN, "docs", "benchmarks", "raw",
                   "rerun17-search.json")
FIXTURES = [
    "arm64-v8a/libgame.so", "arm64-v8a/libcocos2dcpp.so",
    "arm64-v8a/libUE4.so", "armeabi-v7a/libgame.so",
    "armeabi-v7a/libcocos2dcpp.so", "armeabi-v7a/libUE4.so",
]


def hyperfine_mean(cmd, runs=5):
    shell_cmd = " ".join(shlex.quote(c) for c in cmd) + " > /dev/null"
    o = subprocess.run(
        ["hyperfine", "--shell", "default", "--warmup", "1",
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", shell_cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(o.stdout[o.stdout.index("{"):])
    s = data["results"][0]["summary"]
    return (s["time_wall_clock"]["mean"] * 1000,
            s["memory_peak_resident"]["mean"] / (1024 * 1024))


def main():
    force = "--force" in sys.argv
    print(f"1-min load average at start: {bench_common.loadavg():.2f}",
          flush=True)
    bench_common.check_load(force=force)
    res = {}
    if os.path.exists(OUT):
        with open(OUT) as f:
            res = json.load(f)
    scratch = os.path.join(WT, "target", "scratch-rerun17-search")
    os.makedirs(scratch, exist_ok=True)
    for fixture in FIXTURES:
        if fixture in res:
            print(f"{fixture}: already measured, skipping", flush=True)
            continue
        dst = os.path.join(scratch, os.path.basename(fixture))
        shutil.copy(os.path.join(FIX, fixture), dst)
        leg = {}
        for side, cmd in (
                ("ours", [os.path.join(REL, "rafind2"), "-x",
                          "7f454c46", dst]),
                ("ref", ["env", f"LD_LIBRARY_PATH={REF_LIB}",
                         os.path.join(REF, "rafind2"), "-x",
                         "7f454c46", dst])):
            t, rss = hyperfine_mean(cmd)
            leg[side] = {"ms": t, "rss_mib": rss}
            print(f"  {fixture} {side}: {t:.1f} ms / {rss:.1f} MiB",
                  flush=True)
        res[fixture] = leg
        with open(OUT, "w") as f:
            json.dump(res, f, indent=2)
    print("done", flush=True)


if __name__ == "__main__":
    main()

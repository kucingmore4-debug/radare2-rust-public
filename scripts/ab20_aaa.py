#!/usr/bin/env python3
"""Round-20 A/B for bulk decode: pinned worktree target/bench20-perinsn
(same tree as bench20-new but the three decode sites reverted to
per-instruction `disassemble_one_short`) vs target/bench20-new (bulk
`FlowStream` cursor + fast `FlowInsn` construction). Same-window
interleaved runs (perinsn, new, perinsn, new, ...) so host drift
cancels: hyperfine mean of 3 runs per side per fixture, alternating.
Also records the arm64 libgame leg as a control (expected flat: the
arm64 path never touches the converted code). Scratch under
target/scratch-ab20 in the bench20-new worktree, never /tmp. Output:
docs/benchmarks/raw/ab20-aaa.json.

Usage: python3 scripts/ab20_aaa.py [--force]
"""
import json
import os
import shutil
import shlex
import subprocess
import sys

WT = "/home/hatch/workspace/radare2-rust/target/bench20-new"
WT_OLD = "/home/hatch/workspace/radare2-rust/target/bench20-perinsn"
sys.path.insert(0, os.path.join(WT, "scripts"))
import bench_common

MAIN = "/home/hatch/workspace/radare2-rust"
FIX = os.path.join(MAIN, "tests", "fixtures")
OUT = os.path.join(MAIN, "docs", "benchmarks", "raw", "ab20-aaa.json")

FIXTURES = [
    "armeabi-v7a/libgame.so",
    "armeabi-v7a/libcocos2dcpp.so",
    "armeabi-v7a/libUE4.so",
    "arm64-v8a/libgame.so",  # control: expected flat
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
    scratch = os.path.join(WT, "target", "scratch-ab20")
    os.makedirs(scratch, exist_ok=True)
    for fixture in FIXTURES:
        if fixture in res:
            print(f"== {fixture} == already in {OUT}, skipping",
                  flush=True)
            continue
        src = os.path.join(FIX, fixture)
        dst = os.path.join(scratch, os.path.basename(fixture))
        shutil.copy(src, dst)
        leg = {}
        # Interleaved: perinsn, new, perinsn, new — two rounds of
        # 3-run means each, so a drift mid-leg shows up as a split.
        for rnd in (1, 2):
            for side, wt in (("perinsn", WT_OLD), ("bulk", WT)):
                t, rss = hyperfine_mean(
                    [os.path.join(wt, "target", "release", "r2"),
                     "-q", "-c", "aaa; q", dst])
                leg.setdefault(side, []).append(
                    {"ms": t, "rss_mib": rss})
                print(f"  {fixture} round {rnd} {side}: "
                      f"{t:.1f} ms / {rss:.1f} MiB "
                      f"(load {bench_common.loadavg():.2f})", flush=True)
        res[fixture] = leg
        with open(OUT, "w") as f:
            json.dump(res, f, indent=2)
    print("done", flush=True)


if __name__ == "__main__":
    main()

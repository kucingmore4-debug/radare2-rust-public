#!/usr/bin/env python3
"""Round-17 targeted re-run of the load-contaminated `aaa` legs.

The full compare run (docs/benchmarks/raw/compare_round17.json) ran
while sibling round-17 jobs spiked the 1-minute load to 5-9, and
three ours-`aaa` legs plus two reference-`aaa` legs came back far
off their round-16 values. This script re-measures exactly those
legs, in a quiet window (load guard on, same as compare_bench.py),
and appends each leg's result to
docs/benchmarks/raw/rerun17-aaa.json as soon as it finishes, so a
VM restart loses nothing. Scratch lives under target/scratch-rerun17
in the worktree, never /tmp.

Usage (from the bench17 worktree):
  python3 target/rerun17.py [--force]
"""
import json
import os
import shutil
import shlex
import subprocess
import sys
import time

WT = "/home/hatch/workspace/radare2-rust/target/bench17"  # pinned worktree
sys.path.insert(0, os.path.join(WT, "scripts"))
import bench_common

ROOT = WT  # the bench17 worktree
MAIN = "/home/hatch/workspace/radare2-rust"
REL = os.path.join(ROOT, "target", "release")
REF = "/home/hatch/workspace/reference/install/bin"
REF_LIB = "/home/hatch/workspace/reference/install/lib"
FIX = os.path.join(MAIN, "tests", "fixtures")
OUT = os.path.join(MAIN, "docs", "benchmarks", "raw", "rerun17-aaa.json")

# (fixture, ref aaa timeout s); ours aaa is hyperfine mean of 3 runs.
LEGS = [
    ("arm64-v8a/libgame.so", 300),
    ("armeabi-v7a/libgame.so", 300),
    ("arm64-v8a/libcocos2dcpp.so", 600),
    ("armeabi-v7a/libcocos2dcpp.so", 600),
    ("arm64-v8a/libUE4.so", None),      # ours only; ref always times out
    ("armeabi-v7a/libUE4.so", None),    # ours only; ref always times out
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


def timed_once(cmd, timeout):
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           check=False)
        if p.returncode == -9:
            return (time.monotonic() - t0) * 1000, "oom-killed (SIGKILL)"
        return (time.monotonic() - t0) * 1000, "ok"
    except subprocess.TimeoutExpired:
        return None, f"timeout>{timeout}s"


def main():
    force = "--force" in sys.argv
    la = bench_common.check_load(force=force)
    print(f"load at start: {la:.2f}", flush=True)
    if os.path.exists(OUT):
        with open(OUT) as f:
            res = json.load(f)
    else:
        res = {}
    scratch = os.path.join(ROOT, "target", "scratch-rerun17")
    os.makedirs(scratch, exist_ok=True)
    for fixture, timeout in LEGS:
        if fixture in res:
            print(f"== {fixture} == already in {OUT}, skipping",
                  flush=True)
            continue
        src = os.path.join(FIX, fixture)
        dst = os.path.join(scratch, os.path.basename(fixture))
        shutil.copy(src, dst)
        print(f"== {fixture} == load "
              f"{bench_common.loadavg():.2f}", flush=True)
        t, rss = hyperfine_mean(
            [os.path.join(REL, "r2"), "-q", "-c", "aaa; q", dst])
        leg = {"ours": {"ms": t, "rss_mib": rss}}
        print(f"  ours aaa: {t:.1f} ms / {rss:.1f} MiB", flush=True)
        if timeout is not None:
            ms, status = timed_once(
                ["env", f"LD_LIBRARY_PATH={REF_LIB}",
                 os.path.join(REF, "r2"), "-q", "-c", "aaa; q", dst],
                timeout)
            leg["ref"] = {"ms": ms, "status": status}
            print(f"  ref aaa: "
                  f"{ms if ms is None else round(ms, 1)} ms ({status})",
                  flush=True)
        res[fixture] = leg
        with open(OUT, "w") as f:
            json.dump(res, f, indent=2)
    print("done", flush=True)


if __name__ == "__main__":
    main()

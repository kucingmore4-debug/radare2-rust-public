#!/usr/bin/env python3
"""One-off experiment (round 13): does capstone 0.14's disasm_iter
recover any of the `aaa` slowdown vs disasm_all?

Both sides are the round-10 tree (1f5ac03) with capstone 0.14.
Side A: stock worktree-r10-cs014 (disasm_all, 1 MiB chunks).
Side B: worktree-r10-cs014-iter (disassemble_tolerant_short via
cs.disasm_iter, single cs_insn reused; see
target/scratch-ab-capstone/iter-experiment.md for the patch).

Method: hyperfine 2.0.0, 3 runs, 1 warmup, `r2 -q -c 'aaa; q'` on
fixture copies, alternating per fixture, arm64 libgame + libUE4
only (the fixtures where the capstone delta exceeds the +35% pure
decode floor). Correctness gate (run separately before timing):
`aaa; afl` output must be byte-identical between the sides
(verified: libgame 9,511 functions, libUE4 133,308 functions).

Usage: python3 scripts/ab_iter.py [--force]
Output: docs/benchmarks/raw/ab-iter-aaa.json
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
SCRATCH = os.path.join(ROOT, "target", "scratch-ab-capstone")
A = os.path.join(ROOT, "target", "worktree-r10-cs014", "target", "release", "r2")
B = os.path.join(ROOT, "target", "worktree-r10-cs014-iter", "target", "release", "r2")
FIXTURES = ["arm64-v8a/libgame.so", "arm64-v8a/libUE4.so"]
LOAD_LIMIT = 2.0


def loadavg():
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def hyperfine_aaa(r2bin, dst, runs=3, warmup=1):
    hf = shutil.which("hyperfine") or os.path.expanduser("~/.cargo/bin/hyperfine")
    cmd = f"{r2bin} -q -c 'aaa; q' {dst} > /dev/null"
    out = subprocess.run(
        [hf, "--shell", "default", "--warmup", str(warmup),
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
    force = "--force" in sys.argv
    for p in (A, B):
        if not os.path.isfile(p):
            print(f"missing binary: {p}")
            sys.exit(2)
    la = loadavg()
    print(f"1-min load average at start: {la:.2f}")
    if la > LOAD_LIMIT and not force:
        print(f"load {la:.2f} > {LOAD_LIMIT}: refusing (pass --force).")
        sys.exit(3)
    os.makedirs(SCRATCH, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="abiter-", dir=SCRATCH)
    combined = {"meta": {
        "method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
        "note": "both sides round-10 tree + capstone 0.14; A=disasm_all, "
                "B=disasm_iter in disassemble_tolerant_short",
        "disasm_all_binary": A, "disasm_iter_binary": B,
        "loadavg_start": la, "date": time.strftime("%Y-%m-%d %H:%M %Z"),
    }, "fixtures": {}}
    try:
        for fx in FIXTURES:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            a = hyperfine_aaa(A, dst)
            b = hyperfine_aaa(B, dst)
            d_ms, d_pct = b["ms"] - a["ms"], 100 * (b["ms"] - a["ms"]) / a["ms"]
            combined["fixtures"][fx] = {
                "disasm_all": a, "disasm_iter": b,
                "delta_ms": d_ms, "delta_pct": d_pct}
            print(f"{fx}: disasm_all {a['ms']:.1f} ms / disasm_iter "
                  f"{b['ms']:.1f} ms (delta {d_ms:+.1f} ms, {d_pct:+.1f}%)",
                  flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    combined["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-iter-aaa.json"), "w") as f:
        json.dump(combined, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-iter-aaa.json")


if __name__ == "__main__":
    main()

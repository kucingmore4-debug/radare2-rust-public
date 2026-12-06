#!/usr/bin/env python3
"""Round 67: hyperfine `aaa` timings (mean of 3 runs + 1 warmup)
on fixture copies, all 6 legs, with peak RSS. Reference legs are
the round-28 measurements (reference binary/fixtures unchanged).
Usage: python3 docs/round67/bench_aaa.py
"""
import json, os, shlex, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REL = os.path.join(ROOT, "target", "release")
FIX = os.path.join(ROOT, "tests", "fixtures")
REF_MS = {  # round-28 reference `aaa` means
    ("arm64-v8a", "libgame.so"): 98350,
    ("armeabi-v7a", "libgame.so"): 87190,
    ("arm64-v8a", "libcocos2dcpp.so"): 380919,
    ("armeabi-v7a", "libcocos2dcpp.so"): 229689,
}
def hyperfine_mean(cmd, runs=3):
    shell_cmd = " ".join(shlex.quote(c) for c in cmd)
    out = subprocess.run(["hyperfine", "--warmup", "1",
                          "--min-runs", str(runs), "--max-runs", str(runs),
                          "--export-json", "-", shell_cmd],
                         capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    summary = data["results"][0]["summary"]
    return summary["time_wall_clock"]["mean"] * 1000, summary["memory_peak_resident"]["mean"] / (1024 * 1024)
def main():
    scratch = os.path.join(ROOT, "target", "scratch-bench67")
    os.makedirs(scratch, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r2bench67-", dir=scratch)
    # Bench a pinned worktree binary when R2BENCH_BIN is set
    # (round 66: target/bench67 at the round-66 HEAD); otherwise the
    # main tree's release binary.
    r2 = os.environ.get("R2BENCH_BIN") or os.path.join(REL, "r2")
    print("| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |", flush=True)
    for arch in ("arm64-v8a", "armeabi-v7a"):
        for lib in ("libgame.so", "libcocos2dcpp.so", "libUE4.so"):
            dst = os.path.join(tmp, f"{arch}-{lib}")
            shutil.copy(os.path.join(FIX, arch, lib), dst)
            ms, rss = hyperfine_mean([r2, "-q", "-c", "aaa; q", dst])
            ref = REF_MS.get((arch, lib))
            ratio = f"{ref / ms:.1f}x" if ref else "n/a (ref times out)"
            ref_s = f"{ref:,.0f} ms" if ref else "not run (times out)"
            print(f"| {arch} {lib[:-3]} | {ms:,.0f} ms | {ref_s} | **{ratio}** | {rss:.1f} MiB |", flush=True)
    print("done", flush=True)
if __name__ == "__main__":
    main()

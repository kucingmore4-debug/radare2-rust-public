#!/usr/bin/env python3
"""End-to-end timings of the release binaries on fixture copies.

Copies fixtures to a fresh temp dir; never touches the originals.
Times with hyperfine 2.0 (mean of 5 runs, 3 for the slow ones) and
records its peak-RSS measurement as well.
Usage: python3 scripts/e2e_bench.py
Scratch lives in the workspace (target/scratch-bench), never /tmp.
"""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target", "release")
FIX = os.path.join(ROOT, "tests", "fixtures")


def hyperfine_mean(cmd, runs=5):
    """Return (mean wall ms, mean peak RSS MiB) for one shell command.

    hyperfine 2.0 runs until a time budget unless bounded, so pin
    min-runs == max-runs. Its JSON layout is
    results[0].summary.{time_wall_clock,memory_peak_resident}.mean.
    """
    shell_cmd = " ".join(shlex.quote(c) for c in cmd)
    out = subprocess.run(
        ["hyperfine", "--warmup", "1",
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", shell_cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    summary = data["results"][0]["summary"]
    mean_ms = summary["time_wall_clock"]["mean"] * 1000
    rss_mib = summary["memory_peak_resident"]["mean"] / (1024 * 1024)
    return mean_ms, rss_mib


def main():
    # Scratch lives in the workspace, never /tmp.
    scratch_root = os.path.join(ROOT, "target", "scratch-bench")
    os.makedirs(scratch_root, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r2bench-", dir=scratch_root)
    try:
        game = os.path.join(tmp, "libgame.so")
        shutil.copy(os.path.join(FIX, "arm64-v8a", "libgame.so"), game)
        ue4 = os.path.join(tmp, "libUE4.so")
        shutil.copy(os.path.join(FIX, "arm64-v8a", "libUE4.so"), ue4)
        # 100 MiB deterministic buffer for hashing throughput
        big = os.path.join(tmp, "big.bin")
        with open(big, "wb") as f:
            chunk = os.urandom(1 << 20)
            for _ in range(100):
                f.write(chunk)

        r2 = os.path.join(REL, "r2")
        results = {}

        results["startup_rax2_ms"], _ = hyperfine_mean(
            [os.path.join(REL, "rax2"), "0x1000"])
        results["startup_r2_noop_ms"], _ = hyperfine_mean(
            [r2, "-q", "-c", "q", game])
        results["load_rabin2_I_libgame_ms"], _ = hyperfine_mean(
            [os.path.join(REL, "rabin2"), "-I", game])
        results["load_rabin2_I_libUE4_ms"], results["rss_load_rabin2_libUE4_MiB"] = hyperfine_mean(
            [os.path.join(REL, "rabin2"), "-I", ue4])
        results["analysis_aaa_libgame_ms"], _ = hyperfine_mean(
            [r2, "-q", "-c", "aaa; q", game], runs=3)
        results["analysis_aaa_libUE4_ms"], results["rss_analysis_r2_libUE4_MiB"] = hyperfine_mean(
            [r2, "-q", "-c", "aaa; q", ue4], runs=3)
        # disassembly: count decoded lines, then time the same command
        pd = subprocess.run(
            [r2, "-q", "-c", "pd 20000 @ 0xe13a0; q", game],
            capture_output=True, text=True, check=True)
        n_insn = len([ln for ln in pd.stdout.splitlines() if ln.strip()])
        t_pd, _ = hyperfine_mean(
            [r2, "-q", "-c", "pd 20000 @ 0xe13a0; q", game], runs=3)
        results["disasm_pd_lines"] = n_insn
        results["disasm_pd_20000_ms"] = t_pd
        results["disasm_insn_per_s"] = n_insn / (t_pd / 1000.0)
        results["search_rafind2_libgame_ms"], _ = hyperfine_mean(
            [os.path.join(REL, "rafind2"), "-x", "7f454c46", game])
        results["search_rafind2_libUE4_ms"], _ = hyperfine_mean(
            [os.path.join(REL, "rafind2"), "-x", "7f454c46", ue4])
        results["hash_sha256_libgame_ms"], _ = hyperfine_mean(
            [os.path.join(REL, "rahash2"), "-a", "sha256", game])
        t_big, results["rss_hash_100MiB_MiB"] = hyperfine_mean(
            [os.path.join(REL, "rahash2"), "-a", "sha256", big], runs=3)
        results["hash_sha256_100MiB_ms"] = t_big
        results["hash_sha256_100MiB_MiBps"] = 100 / (t_big / 1000.0)
        t_big_md5, _ = hyperfine_mean(
            [os.path.join(REL, "rahash2"), "-a", "md5", big], runs=3)
        results["hash_md5_100MiB_MiBps"] = 100 / (t_big_md5 / 1000.0)

        sizes = {}
        for name in ["r2", "rabin2", "rasm2", "radiff2", "rahash2",
                     "rafind2", "ragg2", "rax2", "r2agent"]:
            sizes[name] = os.path.getsize(os.path.join(REL, name))
        results["binary_sizes_bytes"] = sizes

        print(json.dumps(results, indent=2))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()

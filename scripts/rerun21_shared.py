#!/usr/bin/env python3
"""Round-21 targeted re-run of the shared legs (rasm2 NOP decode,
hash throughput on the 100 MiB buffer), same method as
scripts/rerun18_shared.py (hyperfine mean of 3 runs, NOP_COUNT=1000,
load guard on). The sha256-100MiB leg is the round-18 watch item
(clean 288.8 ms vs 208.5 ms round 17 on an unchanged code path), so
it is measured with 5 runs and repeated in a second block later in
the script, to separate a real shift from window noise. Scratch
under target/scratch-rerun21-shared in the worktree, never /tmp.
Output: docs/benchmarks/raw/rerun21-shared.json.

Usage: python3 scripts/rerun19_shared.py [--force]
"""
import json
import os
import subprocess
import sys

WT = "/home/hatch/workspace/radare2-rust/target/bench21-new"
MAIN = "/home/hatch/workspace/radare2-rust"
sys.path.insert(0, os.path.join(WT, "scripts"))
import bench_common

REL = os.path.join(WT, "target", "release")
REF = "/home/hatch/workspace/reference/install/bin"
REF_LIB = "/home/hatch/workspace/reference/install/lib"
OUT = os.path.join(MAIN, "docs", "benchmarks", "raw",
                   "rerun21-shared.json")


def hyperfine_shell(shell_cmd, runs=3):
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
    scratch = os.path.join(WT, "target", "scratch-rerun21-shared")
    os.makedirs(scratch, exist_ok=True)
    nop_count = int(os.environ.get("NOP_COUNT", "1000"))
    nop64 = os.path.join(scratch, "nop64.hex")
    with open(nop64, "w") as f:
        f.write((0xd503201f).to_bytes(4, "little").hex() * nop_count)
    nop32 = os.path.join(scratch, "nop32.hex")
    with open(nop32, "w") as f:
        f.write((0xe320f000).to_bytes(4, "little").hex() * nop_count)
    big = os.path.join(scratch, "big.bin")
    if not os.path.exists(big):
        with open(big, "wb") as f:
            chunk = os.urandom(1 << 20)
            for _ in range(100):
                f.write(chunk)

    for arch, nopf, aflag, bflag in (
            ("arm64", nop64, "arm64", "64"),
            ("arm32", nop32, "arm", "32")):
        key = f"rasm2_nop_{nop_count}_{arch}"
        if key in res:
            print(f"{key}: already measured, skipping", flush=True)
            continue
        counts = {}
        for side, cmd in (
                ("ours", [os.path.join(REL, "rasm2"), "-a", aflag,
                          "-b", bflag, "-d", "-f", nopf]),
                ("ref", ["env", f"LD_LIBRARY_PATH={REF_LIB}",
                         os.path.join(REF, "rasm2"), "-a", "arm",
                         "-b", bflag, "-d", "-f", nopf])):
            p = subprocess.run(cmd, capture_output=True, text=True)
            counts[side] = len([ln for ln in p.stdout.splitlines()
                                if ln.strip()])
        t_o, _ = hyperfine_shell(
            f"{REL}/rasm2 -a {aflag} -b {bflag} -d -f {nopf} > /dev/null")
        t_r, _ = hyperfine_shell(
            f"LD_LIBRARY_PATH={REF_LIB} {REF}/rasm2 -a arm "
            f"-b {bflag} -d -f {nopf} > /dev/null")
        res[key] = {
            "ours": {"ms": t_o, "lines": counts["ours"],
                     "insn_per_s": counts["ours"] / (t_o / 1000)},
            "ref": {"ms": t_r, "lines": counts["ref"],
                    "insn_per_s": counts["ref"] / (t_r / 1000)},
        }
        print(f"rasm2 NOP {nop_count} {arch}: ours {t_o:.1f} ms "
              f"({counts['ours']} lines) / ref {t_r:.1f} ms "
              f"({counts['ref']} lines)", flush=True)
        with open(OUT, "w") as f:
            json.dump(res, f, indent=2)

    # Hash legs: sha256 twice (two blocks of 5 runs, ours and ref
    # interleaved) to judge the round-18 watch item; md5 once.
    for algo, blocks in (("sha256", 2), ("md5", 1)):
        for block in range(1, blocks + 1):
            key = f"hash_{algo}_100MiB" if blocks == 1 else \
                f"hash_{algo}_100MiB_block{block}"
            if key in res:
                print(f"{key}: already measured, skipping", flush=True)
                continue
            out = {}
            for side, cmd in (
                    ("ours", [os.path.join(REL, "rahash2"),
                             "-a", algo, big]),
                    ("ref", ["env", f"LD_LIBRARY_PATH={REF_LIB}",
                             os.path.join(REF, "rahash2"),
                             "-a", algo, big])):
                shell_cmd = " ".join(cmd) + " > /dev/null"
                t, rss = hyperfine_shell(shell_cmd, runs=5)
                out[side] = {"ms": t, "rss_mib": rss,
                             "mib_per_s": 100 / (t / 1000)}
            res[key] = out
            print(f"hash {algo} 100MiB block {block}: ours "
                  f"{out['ours']['ms']:.1f} ms "
                  f"({out['ours']['mib_per_s']:.0f} MiB/s) / ref "
                  f"{out['ref']['ms']:.1f} ms "
                  f"({out['ref']['mib_per_s']:.0f} MiB/s)", flush=True)
            with open(OUT, "w") as f:
                json.dump(res, f, indent=2)
    print("done", flush=True)


if __name__ == "__main__":
    main()

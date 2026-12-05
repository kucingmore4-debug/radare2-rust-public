#!/usr/bin/env python3
"""Compare release binaries against the reference install, same machine.

Copies fixtures to a fresh temp dir; never touches the originals.
Times with hyperfine 2.0 (mean of N runs) and records its
peak-RSS measurement. Reference runs with LD_LIBRARY_PATH pointed
at its install lib dir. Reference `aaa` is slow, so it is run once
under a timeout instead of under hyperfine and timeouts are recorded
honestly.

Usage: python3 scripts/compare_bench.py [--force] <fixture...> [json-out]
Fixtures are like arm64-v8a/libgame.so. Output JSON is appended per
fixture to the json-out path (default
docs/benchmarks/raw/compare_results.json). Scratch files live under
target/scratch-bench in the workspace, never /tmp.

Refuses above 1-minute load 2.0 unless --force (the shared guard
in bench_common.py; round 14's libgame-arm32 contamination came
through the absence of this guard).
"""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target", "release")
REF = "/home/hatch/workspace/reference/install/bin"
REF_LIB = "/home/hatch/workspace/reference/install/lib"
FIX = os.path.join(ROOT, "tests", "fixtures")

# .text start address per fixture (from readelf -S).
TEXT = {
    "arm64-v8a/libgame.so": "0xe13a0",
    "arm64-v8a/libcocos2dcpp.so": "0x19a1880",
    "arm64-v8a/libUE4.so": "0xbef8c0",
    "armeabi-v7a/libgame.so": "0x6b728",
    "armeabi-v7a/libcocos2dcpp.so": "0xea1b40",
    "armeabi-v7a/libUE4.so": "0x3d9d10",
}
# Reference aaa timeout per fixture, seconds.
AAA_TIMEOUT = {
    "arm64-v8a/libgame.so": 300,
    "armeabi-v7a/libgame.so": 300,
    "arm64-v8a/libcocos2dcpp.so": 600,
    "armeabi-v7a/libcocos2dcpp.so": 600,
    "arm64-v8a/libUE4.so": 600,
    "armeabi-v7a/libUE4.so": 600,
}


def hyperfine_mean(cmd, runs=5):
    """Return (mean wall ms, mean peak RSS MiB) for one shell command."""
    shell_cmd = " ".join(shlex.quote(c) for c in cmd)
    out = subprocess.run(
        ["hyperfine", "--shell", "default", "--warmup", "1",
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", shell_cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    summary = data["results"][0]["summary"]
    mean_ms = summary["time_wall_clock"]["mean"] * 1000
    rss_mib = summary["memory_peak_resident"]["mean"] / (1024 * 1024)
    return mean_ms, rss_mib


def timed_once(cmd, timeout):
    """Run once under a timeout; return (ms or None, status string)."""
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           check=False)
        if p.returncode == -9:
            return (time.monotonic() - t0) * 1000, "oom-killed (SIGKILL)"
        return (time.monotonic() - t0) * 1000, "ok"
    except subprocess.TimeoutExpired:
        return None, f"timeout>{timeout}s"


def ref_cmd(name, *args):
    return ["env", f"LD_LIBRARY_PATH={REF_LIB}",
            os.path.join(REF, name)] + list(args)


def bench_fixture(tmp, fixture):
    src = os.path.join(FIX, fixture)
    dst = os.path.join(tmp, os.path.basename(fixture))
    shutil.copy(src, dst)
    text = TEXT[fixture]
    ours = os.path.join(REL, "r2")
    res = {"fixture": fixture, "size_bytes": os.path.getsize(dst),
           "text_addr": text}

    def both(key, ours_cmd, ref_cmdline, runs=5, to_devnull=True):
        """Time the same command on both sides; stdout to /dev/null."""
        out = {}
        for side, cmd in (("ours", ours_cmd), ("ref", ref_cmdline)):
            # hyperfine takes a shell string; build it directly.
            shell_cmd = " ".join(shlex.quote(x) for x in cmd)
            if to_devnull:
                shell_cmd += " > /dev/null"
            o = subprocess.run(
                ["hyperfine", "--shell", "default", "--warmup", "1",
                 "--min-runs", str(runs), "--max-runs", str(runs),
                 "--export-json", "-", shell_cmd],
                capture_output=True, text=True, check=True)
            data = json.loads(o.stdout[o.stdout.index("{"):])
            s = data["results"][0]["summary"]
            out[side] = {
                "ms": s["time_wall_clock"]["mean"] * 1000,
                "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024),
            }
        res[key] = out
        print(f"  {key}: ours {out['ours']['ms']:.1f} ms / "
              f"ref {out['ref']['ms']:.1f} ms", flush=True)

    print(f"== {fixture} ==", flush=True)
    both("startup_rax2",
         [os.path.join(REL, "rax2"), "0x1000"],
         ref_cmd("rax2", "0x1000"))
    both("startup_r2_noop",
         [ours, "-q", "-c", "q", dst],
         ref_cmd("r2", "-q", "-c", "q", dst))
    both("load_rabin2_I",
         [os.path.join(REL, "rabin2"), "-I", dst],
         ref_cmd("rabin2", "-I", dst))
    both("load_rabin2_s",
         [os.path.join(REL, "rabin2"), "-s", dst],
         ref_cmd("rabin2", "-s", dst))
    both("search_rafind2",
         [os.path.join(REL, "rafind2"), "-x", "7f454c46", dst],
         ref_cmd("rafind2", "-x", "7f454c46", dst))
    both("hash_sha256",
         [os.path.join(REL, "rahash2"), "-a", "sha256", dst],
         ref_cmd("rahash2", "-a", "sha256", dst))
    both("hash_md5",
         [os.path.join(REL, "rahash2"), "-a", "md5", dst],
         ref_cmd("rahash2", "-a", "md5", dst))

    # Disassembly at .text start: count lines first, then time.
    counts = {}
    for side, cmd in (("ours", [ours, "-q", "-c", f"pd 20000 @ {text}; q", dst]),
                      ("ref", ref_cmd("r2", "-q", "-c", f"pd 20000 @ {text}; q", dst))):
        p = subprocess.run(cmd, capture_output=True, text=True)
        counts[side] = len([ln for ln in p.stdout.splitlines() if ln.strip()])
    both("disasm_pd_20000", [ours, "-q", "-c", f"pd 20000 @ {text}; q", dst],
         ref_cmd("r2", "-q", "-c", f"pd 20000 @ {text}; q", dst), runs=3)
    res["disasm_pd_20000"]["ours"]["lines"] = counts["ours"]
    res["disasm_pd_20000"]["ref"]["lines"] = counts["ref"]
    print(f"  pd lines: ours {counts['ours']} / ref {counts['ref']}", flush=True)

    # Analysis: ours under hyperfine, reference once under a timeout.
    t, rss = hyperfine_mean(
        [ours, "-q", "-c", "aaa; q", dst], runs=3)
    res["analysis_aaa"] = {"ours": {"ms": t, "rss_mib": rss}}
    ms, status = timed_once(
        ref_cmd("r2", "-q", "-c", "aaa; q", dst), AAA_TIMEOUT[fixture])
    res["analysis_aaa"]["ref"] = {"ms": ms, "status": status}
    print(f"  analysis aaa: ours {t:.1f} ms / ref "
          f"{ms if ms is None else round(ms, 1)} ms ({status})", flush=True)
    return res


def main():
    args = [a for a in sys.argv[1:] if a != "--force"]
    force = len(args) != len(sys.argv[1:])
    fixtures = args[:-1] if len(args) > 1 else args
    out_path = args[-1] if len(args) > 1 else os.path.join(
        ROOT, "docs", "benchmarks", "raw", "compare_results.json")
    if not fixtures:
        print("usage: compare_bench.py [--force] <fixture...> [json-out]")
        sys.exit(2)
    bench_common.check_load(force=force)
    if os.path.exists(out_path):
        with open(out_path) as f:
            all_res = json.load(f)
    else:
        all_res = {}
    # Scratch lives in the workspace, never /tmp.
    scratch_root = os.path.join(ROOT, "target", "scratch-bench")
    os.makedirs(scratch_root, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="r2cmp-", dir=scratch_root)
    try:
        # Shared inputs: NOP buffers (arm64 + arm32) and 100 MiB file.
        # NOP_COUNT env sets the buffer size; the pre-fix decoder is
        # quadratic, so 1 MiB is only feasible after the fix.
        nop_count = int(os.environ.get("NOP_COUNT", "1000"))
        nop64 = os.path.join(tmp, "nop64.hex")
        with open(nop64, "w") as f:
            f.write((0xd503201f).to_bytes(4, "little").hex() * nop_count)
        nop32 = os.path.join(tmp, "nop32.hex")
        with open(nop32, "w") as f:
            f.write((0xe320f000).to_bytes(4, "little").hex() * nop_count)
        big = os.path.join(tmp, "big.bin")
        with open(big, "wb") as f:
            chunk = os.urandom(1 << 20)
            for _ in range(100):
                f.write(chunk)

        # rasm2 throughput on pure-NOP input, once per arch.
        # Ours takes -a arm64; the reference takes -a arm -b 64.
        for arch, nopf, aflag, bflag in (
                ("arm64", nop64, "arm64", "64"),
                ("arm32", nop32, "arm", "32")):
            counts = {}
            for side, cmd in (
                    ("ours", [os.path.join(REL, "rasm2"), "-a", aflag,
                              "-b", bflag, "-d", "-f", nopf]),
                    ("ref", ref_cmd("rasm2", "-a", "arm", "-b", bflag,
                                    "-d", "-f", nopf))):
                p = subprocess.run(cmd, capture_output=True, text=True)
                counts[side] = len([ln for ln in p.stdout.splitlines()
                                    if ln.strip()])
            shell_ours = (f"{REL}/rasm2 -a {aflag} -b {bflag} -d -f {nopf} "
                          f"> /dev/null")
            o = subprocess.run(
                ["hyperfine", "--shell", "default", "--warmup", "1", "--min-runs", "3",
                 "--max-runs", "3", "--export-json", "-", shell_ours],
                capture_output=True, text=True, check=True)
            data = json.loads(o.stdout[o.stdout.index("{"):])
            t_o = data["results"][0]["summary"]["time_wall_clock"]["mean"] * 1000
            # hyperfine shell redirect for the ref env prefix is awkward;
            # time ref via a shell string instead.
            shell_ref = (f"LD_LIBRARY_PATH={REF_LIB} {REF}/rasm2 -a arm "
                         f"-b {bflag} -d -f {nopf} > /dev/null")
            o = subprocess.run(
                ["hyperfine", "--shell", "default", "--warmup", "1", "--min-runs", "3",
                 "--max-runs", "3", "--export-json", "-", shell_ref],
                capture_output=True, text=True, check=True)
            data = json.loads(o.stdout[o.stdout.index("{"):])
            t_r = data["results"][0]["summary"]["time_wall_clock"]["mean"] * 1000
            all_res[f"rasm2_nop_{nop_count}_{arch}"] = {
                "ours": {"ms": t_o, "lines": counts["ours"],
                         "insn_per_s": counts["ours"] / (t_o / 1000)},
                "ref": {"ms": t_r, "lines": counts["ref"],
                        "insn_per_s": counts["ref"] / (t_r / 1000)},
            }
            print(f"rasm2 NOP {nop_count} {arch}: ours {t_o:.1f} ms "
                  f"({counts['ours']} lines) / ref {t_r:.1f} ms "
                  f"({counts['ref']} lines)", flush=True)

        # Hashing throughput on the 100 MiB buffer.
        for algo in ("sha256", "md5"):
            out = {}
            for side, cmd in (
                    ("ours", [os.path.join(REL, "rahash2"), "-a", algo, big]),
                    ("ref", ref_cmd("rahash2", "-a", algo, big))):
                shell_cmd = " ".join(shlex.quote(x) for x in cmd)
                shell_cmd += " > /dev/null"
                o = subprocess.run(
                    ["hyperfine", "--shell", "default", "--warmup", "1", "--min-runs", "3",
                     "--max-runs", "3", "--export-json", "-", shell_cmd],
                    capture_output=True, text=True, check=True)
                data = json.loads(o.stdout[o.stdout.index("{"):])
                s = data["results"][0]["summary"]
                out[side] = {
                    "ms": s["time_wall_clock"]["mean"] * 1000,
                    "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024),
                    "mib_per_s": 100 / (s["time_wall_clock"]["mean"]),
                }
            all_res[f"hash_{algo}_100MiB"] = out
            print(f"hash {algo} 100MiB: ours {out['ours']['ms']:.1f} ms "
                  f"({out['ours']['mib_per_s']:.0f} MiB/s) / ref "
                  f"{out['ref']['ms']:.1f} ms "
                  f"({out['ref']['mib_per_s']:.0f} MiB/s)", flush=True)

        for fixture in fixtures:
            all_res[fixture] = bench_fixture(tmp, fixture)
            with open(out_path, "w") as f:
                json.dump(all_res, f, indent=2)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(json.dumps(all_res, indent=2))


if __name__ == "__main__":
    main()

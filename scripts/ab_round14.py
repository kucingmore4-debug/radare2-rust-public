"""Round-14 A/B measurements: capstone 0.13 vs 0.14, and ARM32
recursive-expansion cost / hoist prototype.

Sides (all release builds, all at HEAD 6ceaa07 unless noted):
  main   target/bench-main-pristine/target/release/r2 + rasm2
         (capstone 0.14, PRISTINE HEAD 6ceaa07 -- the main checkout's
         target/release/ is rebuilt by sibling workers mid-round
         and must NOT be used as the "current tree" side)
  cs013  target/bench-capstone013/target/release/r2 + rasm2
         (capstone 0.13; sh_cs / tricore_cs / 6502_cs stubbed out
         because 0.13 has no sh/tricore/mos65xx modules, and
         disassemble_tolerant_short reverted to the pre-iter
         disasm_all version because 0.13 has no disasm_iter)
  noexp  target/bench-noexpand/target/release/r2
         (expand_arm_calls returns immediately)
  hoist  target/bench-expand-hoist/target/release/r2
         (arm_expand_calls takes pre-built Arm/Thumb disassemblers
         instead of opening two capstone handles per function)

Legs:
  --nop      pure decode: rasm2 -d on 1 MiB NOP hex (262,144 insns),
             arm64 + arm32, main vs cs013, 5 runs / 1 warmup.
  --cap-aaa  r2 aaa on the three arm64 fixtures + libgame arm32
             control, main vs cs013, 3 runs / 1 warmup.
  --expand   r2 aaa on the three armeabi fixtures, main vs noexp
             vs hoist, 3 runs / 1 warmup.
  --afl      aaa;afl output identity: hoist vs main on the three
             armeabi fixtures (+ libgame arm64 control), and noexp
             vs main function counts. Single runs; stdout captured
             to target/scratch-ab14/afl/ and diffed.

Method: hyperfine 2.0.0, alternating per fixture in one quiet
window; refuses above 1-min load 2.0 unless --force. Scratch
under target/scratch-ab14 (never /tmp). Raw JSONs in
docs/benchmarks/raw/:
  ab-round14-nop.json, ab-round14-capstone.json, ab-round14-expand.json

Usage:
  python3 scripts/ab_round14.py --nop --cap-aaa --expand --afl
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench_common
from bench_common import hyperfine_bin, loadavg
RAW = os.path.join(ROOT, "docs", "benchmarks", "raw")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab14")
MAIN_R2 = os.path.join(ROOT, "target", "bench-main-pristine", "target", "release", "r2")
MAIN_RASM2 = os.path.join(ROOT, "target", "bench-main-pristine", "target", "release", "rasm2")
CS013_R2 = os.path.join(ROOT, "target", "bench-capstone013", "target", "release", "r2")
CS013_RASM2 = os.path.join(ROOT, "target", "bench-capstone013", "target", "release", "rasm2")
NOEXP_R2 = os.path.join(ROOT, "target", "bench-noexpand", "target", "release", "r2")
HOIST_R2 = os.path.join(ROOT, "target", "bench-expand-hoist", "target", "release", "r2")
NOP64 = os.path.join(SCRATCH, "nop-arm64.hex")
NOP32 = os.path.join(SCRATCH, "nop-arm32.hex")
ARM64 = ["arm64-v8a/libgame.so", "arm64-v8a/libcocos2dcpp.so", "arm64-v8a/libUE4.so"]
ARM32 = ["armeabi-v7a/libgame.so", "armeabi-v7a/libcocos2dcpp.so", "armeabi-v7a/libUE4.so"]


def hf(cmd, runs, warmup):
    out = subprocess.run(
        [hyperfine_bin(), "--shell", "default", "--warmup", str(warmup),
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    s = data["results"][0]["summary"]
    std = s["time_wall_clock"]["stddev"]
    return {"ms": s["time_wall_clock"]["mean"] * 1000,
            "std_ms": None if std is None else std * 1000,
            "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024)}


def check_bins(*paths):
    for p in paths:
        if not os.path.isfile(p):
            raise SystemExit(f"missing binary: {p} (build it first)")


def leg_nop():
    check_bins(MAIN_RASM2, CS013_RASM2)
    res = {"meta": {"method": "hyperfine 2.0.0, 5 runs, 1 warmup, alternating per arch",
                    "input": "1 MiB NOPs (262,144 insns), hex text via -f",
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "legs": {}}
    for arch, nop in (("arm64", NOP64), ("arm32", NOP32)):
        a = hf(f"{MAIN_RASM2} -a {arch} -d -f {nop} > /dev/null", 5, 1)
        b = hf(f"{CS013_RASM2} -a {arch} -d -f {nop} > /dev/null", 5, 1)
        d = 100 * (a["ms"] - b["ms"]) / b["ms"]
        res["legs"][arch] = {"cs014": a, "cs013": b,
                             "cs014_insn_s": 262144 / (a["ms"] / 1000),
                             "cs013_insn_s": 262144 / (b["ms"] / 1000),
                             "delta_pct_014_vs_013": d}
        print(f"NOP {arch}: 0.14 {a['ms']:.1f} ms "
              f"({262144 / (a['ms'] / 1000):,.0f} insn/s) vs 0.13 "
              f"{b['ms']:.1f} ms ({262144 / (b['ms'] / 1000):,.0f} insn/s) "
              f"-> 0.14 is {d:+.1f}%", flush=True)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round14-nop.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round14-nop.json")


def leg_cap_aaa():
    check_bins(MAIN_R2, CS013_R2)
    res = {"meta": {"method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
                    "note": "main = HEAD 6ceaa07 capstone 0.14; cs013 = same tree, "
                            "capstone 0.13, sh/tricore/6502_cs stubbed, disasm_all "
                            "tolerant-short (no disasm_iter in 0.13)",
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "fixtures": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="capaaa-", dir=SCRATCH)
    try:
        for fx in ARM64 + ["armeabi-v7a/libgame.so"]:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            a = hf(f"{MAIN_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            b = hf(f"{CS013_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            d = 100 * (a["ms"] - b["ms"]) / b["ms"]
            res["fixtures"][fx] = {"cs014": a, "cs013": b, "delta_pct_014_vs_013": d}
            print(f"{fx}: 0.14 {a['ms']:.1f} ms / {a['rss_mib']:.1f} MiB vs "
                  f"0.13 {b['ms']:.1f} ms / {b['rss_mib']:.1f} MiB "
                  f"-> 0.14 is {d:+.1f}%", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round14-capstone.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round14-capstone.json")


def leg_expand():
    check_bins(MAIN_R2, NOEXP_R2, HOIST_R2)
    res = {"meta": {"method": "hyperfine 2.0.0, 3 runs, 1 warmup, per fixture main/noexp/hoist",
                    "note": "all three sides are HEAD 6ceaa07; noexp disables "
                            "expand_arm_calls; hoist reuses two capstone handles",
                    "loadavg_start": loadavg(),
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "fixtures": {}}
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="exp-", dir=SCRATCH)
    try:
        for fx in ARM32:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            m = hf(f"{MAIN_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            n = hf(f"{NOEXP_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            h = hf(f"{HOIST_R2} -q -c 'aaa; q' {dst} > /dev/null", 3, 1)
            res["fixtures"][fx] = {
                "main": m, "noexpand": n, "hoist": h,
                "noexpand_vs_main_pct": 100 * (n["ms"] - m["ms"]) / m["ms"],
                "hoist_vs_main_pct": 100 * (h["ms"] - m["ms"]) / m["ms"],
                "hoist_vs_noexpand_pct": 100 * (h["ms"] - n["ms"]) / n["ms"]}
            print(f"{fx}: main {m['ms']:.1f} ms / {m['rss_mib']:.1f} MiB; "
                  f"noexpand {n['ms']:.1f} ms ({100 * (n['ms'] - m['ms']) / m['ms']:+.1f}%); "
                  f"hoist {h['ms']:.1f} ms ({100 * (h['ms'] - m['ms']) / m['ms']:+.1f}%)",
                  flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    res["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round14-expand.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round14-expand.json")


def run_afl(r2bin, src, dst):
    with open(dst, "w") as out:
        subprocess.run([r2bin, "-q", "-c", "aaa; afl; q", src],
                       stdout=out, stderr=subprocess.DEVNULL, check=True,
                       timeout=900)


def leg_afl():
    check_bins(MAIN_R2, NOEXP_R2, HOIST_R2)
    outdir = os.path.join(SCRATCH, "afl")
    os.makedirs(outdir, exist_ok=True)
    res = {"meta": {"method": "single aaa;afl runs, stdout captured, diffed",
                    "date": time.strftime("%Y-%m-%d %H:%M %Z")},
           "fixtures": {}}
    for fx in ARM32 + ["arm64-v8a/libgame.so"]:
        base = fx.replace("/", "-")
        src = os.path.join(FIX, fx)
        outs = {}
        for tag, b in (("main", MAIN_R2), ("noexpand", NOEXP_R2), ("hoist", HOIST_R2)):
            dst = os.path.join(outdir, f"{base}.{tag}.txt")
            run_afl(b, src, dst)
            outs[tag] = dst
        def count(p):
            with open(p) as f:
                return sum(1 for line in f if line.startswith("0x"))
        def identical(p, q):
            return subprocess.run(["cmp", "-s", p, q]).returncode == 0
        res["fixtures"][fx] = {
            "main_functions": count(outs["main"]),
            "noexpand_functions": count(outs["noexpand"]),
            "hoist_functions": count(outs["hoist"]),
            "hoist_identical_to_main": identical(outs["hoist"], outs["main"]),
            "noexpand_identical_to_main": identical(outs["noexpand"], outs["main"])}
        r = res["fixtures"][fx]
        print(f"{fx}: main {r['main_functions']} fns, noexpand "
              f"{r['noexpand_functions']} fns, hoist {r['hoist_functions']} fns; "
              f"hoist identical: {r['hoist_identical_to_main']}", flush=True)
    with open(os.path.join(RAW, "ab-round14-afl.json"), "w") as f:
        json.dump(res, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round14-afl.json")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--nop", action="store_true")
    ap.add_argument("--cap-aaa", action="store_true")
    ap.add_argument("--expand", action="store_true")
    ap.add_argument("--afl", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    if not (args.nop or args.cap_aaa or args.expand or args.afl):
        ap.error("pick at least one leg")
    bench_common.check_load(force=args.force)
    os.makedirs(RAW, exist_ok=True)
    if args.nop:
        leg_nop()
    if args.cap_aaa:
        leg_cap_aaa()
    if args.expand:
        leg_expand()
    if args.afl:
        leg_afl()


if __name__ == "__main__":
    main()

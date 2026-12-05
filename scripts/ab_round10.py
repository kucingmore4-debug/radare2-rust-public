#!/usr/bin/env python3
"""A/B: isolate the round-10 recursive-expansion cost on arm32 `aaa` wall time.

Background (docs/decisions.md, rounds 8-11): round 10 added mode-aware
recursive call expansion (`expand_arm_calls` / `arm_expand_calls`) and
libgame arm32 `aaa` rose 1,877 ms -> 2,658 ms (+41.6% vs round 9), while
libUE4 arm32 rose 21.1 s (round 6) -> 87.1 s (round 8) and then fell to
26.8 s (round 10) / 31.8 s (round 9). The arm32 RSS collapse is SOLVED
(round 9 reachability-only ARM32), but the wall-time cost of the
recursive expansion itself was never isolated: every round-10 number
was measured under load (differential + parallel workers), and the
round-11 quiet re-run measured only the round-11 tree. There is still
no quiet measurement of the round-10 tree.

This script prepares and runs that A/B, same method as the round-11
quiet run (`target/rss11/aaa_quiet.py`): hyperfine 2.0, 3 runs, 1 warmup,
`r2 -q -c 'aaa; q'` on fixture copies, all six fixtures, peak RSS from
hyperfine. Both sides are measured in ONE quiet window, alternating
per fixture (round-10 binary, then current binary) so load drift
cancels instead of biasing one side.

Modes (run from anywhere; paths are repo-relative):
  --prepare   Create the round-10 worktree (target/worktree-round10 at
              commit 1f5ac03) and build its release `r2`. Safe to
              re-run: skips work already done. This is the only mode
              that builds; it is NOT a measurement, so it may run
              while other workers build.
  --run       Measure both sides (rebuilds the current-tree release
              `r2` first, builds the round-10 binary if missing) and
              write raw JSONs. REFUSES to measure if the 1-minute
              load average is above 2.0 unless --force: timings taken
              under load are noise, and that is exactly what this A/B
              exists to avoid. Run only in a quiet window, after the
              other workers have stopped building.
  --smoke     One quick timing (hyperfine, 1 run, no warmup) of
              `aaa` on the smallest fixture (arm64 libgame) with the
              CURRENT tree binary. Verifies the harness end to end
              (hyperfine present, binary runs, JSON parses). The
              number it prints is NOT a measurement: it is taken
              under load and must not be recorded anywhere.

Outputs (raw JSON, never /tmp -- scratch lives under target/):
  docs/benchmarks/raw/aaa-quiet-round10.json   round-10 side only, same
              flat shape as aaa-quiet-round11.json ({fixture: {ms,
              std_ms, rss_mib}}) for direct comparison.
  docs/benchmarks/raw/aaa-quiet-round12.json   current-tree side, same shape.
  docs/benchmarks/raw/ab-round10-aaa.json      combined A/B: per fixture
              both sides plus the delta (current - round10) in ms and %,
              and meta (commits, binary paths/mtimes, loadavg, date).

Usage (coordinator, quiet window at the end of round 12):
  python3 scripts/ab_round10.py --prepare   # if not already done
  python3 scripts/ab_round10.py --run

Workspace-only rule: no /tmp anywhere. Cargo's TMPDIR is set inside
the workspace (target/tmp-cargo) for the worktree build. The reference
binary is NOT used here: this A/B is ours-vs-ours, not ours-vs-ref.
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
RAW = os.path.join(ROOT, "docs", "benchmarks", "raw")
WORKTREE = os.path.join(ROOT, "target", "worktree-round10")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab-round10")
TMPDIR = os.path.join(ROOT, "target", "tmp-cargo")
ROUND10_COMMIT = "1f5ac03"
CURRENT_R2 = os.path.join(ROOT, "target", "release", "r2")
ROUND10_R2 = os.path.join(WORKTREE, "target", "release", "r2")
FIXTURES = ["arm64-v8a/libgame.so", "armeabi-v7a/libgame.so",
            "arm64-v8a/libcocos2dcpp.so", "armeabi-v7a/libcocos2dcpp.so",
            "arm64-v8a/libUE4.so", "armeabi-v7a/libUE4.so"]
# Refuse to measure above this 1-minute load average (4 CPUs); the
# round-11 quiet run sat at ~0.6. Override with --force if the
# coordinator judges the window quiet enough anyway.
LOAD_LIMIT = 2.0


def run(cmd, cwd=None, env=None, check=True):
    print("+ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd, env=env, check=check,
                          text=True)


def loadavg():
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def git_head(path):
    out = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def ensure_worktree():
    """Create target/worktree-round10 at 1f5ac03 if needed; return True if new."""
    if os.path.isdir(WORKTREE):
        head = git_head(WORKTREE)
        if head.startswith(ROUND10_COMMIT):
            print(f"worktree already at {head[:9]}; reusing")
            return False
        raise SystemExit(
            f"worktree exists at unexpected commit {head}; remove "
            f"{WORKTREE} by hand before re-running --prepare")
    run(["git", "-C", ROOT, "worktree", "add", WORKTREE, ROUND10_COMMIT])
    return True


def cargo_build(cwd, jobs):
    """Release build of the r2 binary in cwd; TMPDIR stays in workspace."""
    os.makedirs(TMPDIR, exist_ok=True)
    env = dict(os.environ, TMPDIR=TMPDIR,
               PATH=os.path.expanduser("~/.cargo/bin") + ":" +
               os.environ.get("PATH", ""))
    cmd = ["cargo", "build", "--release", "--locked", "--offline",
           "--bin", "r2"]
    if jobs:
        cmd += ["-j", str(jobs)]
    run(cmd, cwd=cwd, env=env)


def prepare(jobs, rebuild=False):
    ensure_worktree()
    if rebuild and os.path.isfile(ROUND10_R2):
        os.remove(ROUND10_R2)
    if os.path.isfile(ROUND10_R2):
        print(f"round-10 r2 already built: {ROUND10_R2}; skipping build "
              "(pass --rebuild to force)")
        return
    cargo_build(WORKTREE, jobs)
    print(f"round-10 r2 ready: {ROUND10_R2}")


def hyperfine_bin():
    """hyperfine lives in ~/.cargo/bin, which is not on every shell's PATH."""
    path = shutil.which("hyperfine")
    if path:
        return path
    cand = os.path.expanduser("~/.cargo/bin/hyperfine")
    if os.path.isfile(cand):
        return cand
    raise SystemExit("hyperfine not found (looked on PATH and ~/.cargo/bin)")


def hyperfine_aaa(r2bin, dst, runs, warmup):
    """One hyperfine aaa leg; returns {ms, std_ms, rss_mib}."""
    cmd = f"{r2bin} -q -c 'aaa; q' {dst} > /dev/null"
    out = subprocess.run(
        [hyperfine_bin(), "--shell", "default", "--warmup", str(warmup),
         "--min-runs", str(runs), "--max-runs", str(runs),
         "--export-json", "-", cmd],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout[out.stdout.index("{"):])
    s = data["results"][0]["summary"]
    # stddev is null for a single run (smoke mode); keep it null, not 0.
    std = s["time_wall_clock"]["stddev"]
    return {"ms": s["time_wall_clock"]["mean"] * 1000,
            "std_ms": None if std is None else std * 1000,
            "rss_mib": s["memory_peak_resident"]["mean"] / (1024 * 1024)}


def measure(force):
    if not os.path.isfile(ROUND10_R2):
        print("round-10 r2 missing; run --prepare first (or --run builds it)")
        sys.exit(2)
    if not os.path.isfile(CURRENT_R2):
        print("current-tree r2 missing; build it first: "
              "cargo build --release --locked --bin r2")
        sys.exit(2)
    la = loadavg()
    print(f"1-min load average at start: {la:.2f}")
    if la > LOAD_LIMIT and not force:
        print(f"load {la:.2f} > {LOAD_LIMIT}: refusing to measure under "
              "load (pass --force to override). Timings now would be noise.")
        sys.exit(3)
    os.makedirs(SCRATCH, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="ab10-", dir=SCRATCH)
    combined = {"meta": {
        "method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
        "round10_commit": git_head(WORKTREE),
        "round10_binary": ROUND10_R2,
        "current_commit": git_head(ROOT),
        "current_binary": CURRENT_R2,
        "loadavg_start": la,
        "date": time.strftime("%Y-%m-%d %H:%M %Z"),
    }, "fixtures": {}}
    side10, side_cur = {}, {}
    try:
        for fx in FIXTURES:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            a = hyperfine_aaa(ROUND10_R2, dst, runs=3, warmup=1)
            b = hyperfine_aaa(CURRENT_R2, dst, runs=3, warmup=1)
            side10[fx], side_cur[fx] = a, b
            d_ms, d_pct = b["ms"] - a["ms"], 100 * (b["ms"] - a["ms"]) / a["ms"]
            combined["fixtures"][fx] = {
                "round10": a, "current": b,
                "delta_ms": d_ms, "delta_pct": d_pct}
            print(f"{fx}: round10 {a['ms']:.1f} ms / current {b['ms']:.1f} ms "
                  f"(delta {d_ms:+.1f} ms, {d_pct:+.1f}%)", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    combined["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round10-aaa.json"), "w") as f:
        json.dump(combined, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-round10.json"), "w") as f:
        json.dump(side10, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-round12.json"), "w") as f:
        json.dump(side_cur, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round10-aaa.json, "
          "aaa-quiet-round10.json, aaa-quiet-round12.json")


def smoke():
    if not os.path.isfile(CURRENT_R2):
        print("current-tree r2 missing; build it first")
        sys.exit(2)
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="smoke-", dir=SCRATCH)
    try:
        dst = os.path.join(tmp, "libgame.so")
        shutil.copy(os.path.join(FIX, "arm64-v8a", "libgame.so"), dst)
        r = hyperfine_aaa(CURRENT_R2, dst, runs=1, warmup=0)
        print(f"smoke OK: libgame arm64 aaa {r['ms']:.1f} ms, "
              f"RSS {r['rss_mib']:.1f} MiB (single run under load -- "
              "harness works, number is NOT a measurement)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--prepare", action="store_true")
    g.add_argument("--run", action="store_true")
    g.add_argument("--smoke", action="store_true")
    ap.add_argument("--jobs", type=int, default=2,
                    help="cargo build jobs (default 2: polite to siblings)")
    ap.add_argument("--rebuild", action="store_true",
                    help="with --prepare, force a rebuild of the round-10 r2")
    ap.add_argument("--force", action="store_true",
                    help="with --run, measure even above the load limit")
    args = ap.parse_args()
    if args.prepare:
        prepare(args.jobs, rebuild=args.rebuild)
    elif args.run:
        if not os.path.isfile(ROUND10_R2):
            print("round-10 r2 missing; building it first")
            prepare(args.jobs)
        print("rebuilding current-tree r2 (no-op if up to date)")
        cargo_build(ROOT, args.jobs)
        measure(args.force)
    elif args.smoke:
        smoke()


if __name__ == "__main__":
    main()

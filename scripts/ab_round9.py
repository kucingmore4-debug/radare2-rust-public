#!/usr/bin/env python3
"""A/B: isolate the round-10 recursive-expansion cost: round-9 vs round-10 `aaa`.

Background (docs/decisions.md, rounds 8-12): round 10 added mode-aware
recursive call expansion (`expand_arm_calls` / `arm_expand_calls`) and
libgame arm32 `aaa` rose 1,877 ms -> 2,658 ms (+41.6% vs round 9), while
libUE4 arm32 rose 21.1 s (round 6) -> 87.1 s (round 8) and then fell to
26.8 s (round 10) / 31.8 s (round 9). The round-12 A/B (scripts/ab_round10.py)
measured the round-10 tree against the current tree, but the round-10
tree ALREADY contains the expansion, so that delta measures everything
AFTER round 10 and does not isolate the expansion cost itself. This
script measures the round-9 tree (fbcd253, before the expansion) against
the round-10 tree (1f5ac03) in one quiet window, alternating per fixture,
so the delta IS the expansion cost (plus the other round-10 changes:
Thumb symbol mode, blx mode-switch, single-slot vtables).

This script prepares and runs that A/B, same method as the round-12
A/B (`scripts/ab_round10.py`): hyperfine 2.0, 3 runs, 1 warmup,
`r2 -q -c 'aaa; q'` on fixture copies, all six fixtures, peak RSS from
hyperfine. Both sides are measured in ONE quiet window, alternating
per fixture (round-9 binary, then round-10 binary) so load drift
cancels instead of biasing one side.

Modes (run from anywhere; paths are repo-relative):
  --prepare   Create the round-9 worktree (target/worktree-round9 at
              commit fbcd253) and build its release `r2`. The
              round-10 binary is expected to already exist at
              target/worktree-round10/target/release/r2 (built by
              scripts/ab_round10.py --prepare in round 12); if it is
              missing, --run builds it too. Safe to re-run: skips
              work already done. This is the only mode that builds;
              it is NOT a measurement, so it may run while other
              workers build.
  --run       Measure both sides and write raw JSONs. REFUSES to
              measure if the 1-minute load average is above 2.0
              unless --force: timings taken under load are noise, and
              that is exactly what this A/B exists to avoid. Run only
              in a quiet window, after the other workers have
              stopped building.
  --smoke     One quick timing (hyperfine, 1 run, no warmup) of
              `aaa` on the smallest fixture (arm64 libgame) with the
              CURRENT tree binary. Verifies the harness end to end
              (hyperfine present, binary runs, JSON parses). The
              number it prints is NOT a measurement: it is taken
              under load and must not be recorded anywhere.

Outputs (raw JSON, never /tmp -- scratch lives under target/):
  docs/benchmarks/raw/aaa-quiet-round9.json    round-9 side only, same
              flat shape as aaa-quiet-round11.json ({fixture: {ms,
              std_ms, rss_mib}}) for direct comparison.
  docs/benchmarks/raw/aaa-quiet-round10-ab9.json  round-10 side as
              re-measured in this window (the round-12 file
              aaa-quiet-round10.json is left untouched).
  docs/benchmarks/raw/ab-round9-aaa.json      combined A/B: per fixture
              both sides plus the delta (round10 - round9) in ms and %,
              and meta (commits, binary paths/mtimes, loadavg, date).

Usage (quiet window in round 13):
  python3 scripts/ab_round9.py --prepare   # if not already done
  python3 scripts/ab_round9.py --run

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
WORKTREE = os.path.join(ROOT, "target", "worktree-round9")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab-round9")
TMPDIR = os.path.join(ROOT, "target", "tmp-cargo")
ROUND9_COMMIT = "fbcd253"
ROUND10_COMMIT = "1f5ac03"
ROUND10_WORKTREE = os.path.join(ROOT, "target", "worktree-round10")
ROUND10_R2 = os.path.join(ROUND10_WORKTREE, "target", "release", "r2")
ROUND9_R2 = os.path.join(WORKTREE, "target", "release", "r2")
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
    """Create target/worktree-round9 at fbcd253 if needed; return True if new."""
    if os.path.isdir(WORKTREE):
        head = git_head(WORKTREE)
        if head.startswith(ROUND9_COMMIT):
            print(f"worktree already at {head[:9]}; reusing")
            return False
        raise SystemExit(
            f"worktree exists at unexpected commit {head}; remove "
            f"{WORKTREE} by hand before re-running --prepare")
    run(["git", "-C", ROOT, "worktree", "add", WORKTREE, ROUND9_COMMIT])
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
    if rebuild and os.path.isfile(ROUND9_R2):
        os.remove(ROUND9_R2)
    if os.path.isfile(ROUND9_R2):
        print(f"round-9 r2 already built: {ROUND9_R2}; skipping build "
              "(pass --rebuild to force)")
    else:
        cargo_build(WORKTREE, jobs)
        print(f"round-9 r2 ready: {ROUND9_R2}")
    if not os.path.isfile(ROUND10_R2):
        print("round-10 r2 missing; building it in target/worktree-round10")
        if not os.path.isdir(ROUND10_WORKTREE):
            run(["git", "-C", ROOT, "worktree", "add",
                 ROUND10_WORKTREE, ROUND10_COMMIT])
        cargo_build(ROUND10_WORKTREE, jobs)
        print(f"round-10 r2 ready: {ROUND10_R2}")
    else:
        print(f"round-10 r2 already built: {ROUND10_R2}")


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
    if not os.path.isfile(ROUND9_R2):
        print("round-9 r2 missing; run --prepare first (or --run builds it)")
        sys.exit(2)
    if not os.path.isfile(ROUND10_R2):
        print("round-10 r2 missing; run --prepare first (or --run builds it)")
        sys.exit(2)
    la = loadavg()
    print(f"1-min load average at start: {la:.2f}")
    if la > LOAD_LIMIT and not force:
        print(f"load {la:.2f} > {LOAD_LIMIT}: refusing to measure under "
              "load (pass --force to override). Timings now would be noise.")
        sys.exit(3)
    os.makedirs(SCRATCH, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="ab9-", dir=SCRATCH)
    combined = {"meta": {
        "method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
        "round9_commit": git_head(WORKTREE),
        "round9_binary": ROUND9_R2,
        "round10_commit": git_head(ROUND10_WORKTREE),
        "round10_binary": ROUND10_R2,
        "loadavg_start": la,
        "date": time.strftime("%Y-%m-%d %H:%M %Z"),
    }, "fixtures": {}}
    side9, side10 = {}, {}
    try:
        for fx in FIXTURES:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            a = hyperfine_aaa(ROUND9_R2, dst, runs=3, warmup=1)
            b = hyperfine_aaa(ROUND10_R2, dst, runs=3, warmup=1)
            side9[fx], side10[fx] = a, b
            d_ms, d_pct = b["ms"] - a["ms"], 100 * (b["ms"] - a["ms"]) / a["ms"]
            combined["fixtures"][fx] = {
                "round9": a, "round10": b,
                "delta_ms": d_ms, "delta_pct": d_pct}
            print(f"{fx}: round9 {a['ms']:.1f} ms / round10 {b['ms']:.1f} ms "
                  f"(delta {d_ms:+.1f} ms, {d_pct:+.1f}%)", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    combined["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-round9-aaa.json"), "w") as f:
        json.dump(combined, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-round9.json"), "w") as f:
        json.dump(side9, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-round10-ab9.json"), "w") as f:
        json.dump(side10, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-round9-aaa.json, "
          "aaa-quiet-round9.json, aaa-quiet-round10-ab9.json")


def smoke():
    if not os.path.isfile(ROUND9_R2):
        print("round-9 r2 missing; run --prepare first")
        sys.exit(2)
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="smoke-", dir=SCRATCH)
    try:
        dst = os.path.join(tmp, "libgame.so")
        shutil.copy(os.path.join(FIX, "arm64-v8a", "libgame.so"), dst)
        r = hyperfine_aaa(ROUND9_R2, dst, runs=1, warmup=0)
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
        if not os.path.isfile(ROUND9_R2) or not os.path.isfile(ROUND10_R2):
            print("a side binary is missing; building it first")
            prepare(args.jobs)
        measure(args.force)
    elif args.smoke:
        smoke()


if __name__ == "__main__":
    main()

"""A/B: isolate the capstone 0.13 -> 0.14 cost on `aaa` wall time.

Background (docs/benchmarks.md, round 12): the quiet A/B of the round-10
tree (1f5ac03) vs the current tree showed the current tree slower on `aaa`
on all six fixtures (+7-60%, arm64-heavy: +31-60% vs +7-11% on arm32),
with function counts flat and RSS flat. Prime suspect is the capstone
bump 0.13 -> 0.14 that landed in round 11 (bundled capstone C library
5.0.0 -> 5.0.6), but that was unproven: the round-12 delta measures
everything after round 10, not the bump alone.

This script isolates the bump on IDENTICAL code: both sides are the
round-10 tree (1f5ac03). One side is the stock tree (capstone 0.13,
binary already built by scripts/ab_round10.py --prepare); the other is
the same tree in a second worktree with ONLY the workspace capstone
requirement changed ("0.13" -> "0.14", Cargo.lock updated offline) and
rebuilt. No source file differs between the two sides, so any delta is
the capstone version (Rust bindings + bundled C library) alone.

Why the round-10 tree and not the round-11 tree (bc6e203, as the round-13
task first framed it): the round-11 tree's disasm.rs imports
capstone::arch::{tricore, ...} and uses mos65xx, modules that do not
exist in capstone 0.13, so a round-11 tree pinned to 0.13 does not
compile without also editing disasm.rs -- which would no longer be a
pure version isolation. The round-10 tree uses only APIs present in
both 0.13 and 0.14 (verified: new_raw, disasm_all, set_skipdata,
Insn::mnemonic/op_str/bytes/address all exist in 0.14 with the same
signatures), so it compiles unchanged against either version.

Method: same as the round-11 quiet run / scripts/ab_round10.py --
hyperfine 2.0, 3 runs, 1 warmup, `r2 -q -c 'aaa; q'` on fixture copies,
all six fixtures, peak RSS from hyperfine, alternating per fixture in
one quiet window.

Modes:
  --prepare   Create the capstone-0.14 worktree
              (target/worktree-r10-cs014 at 1f5ac03 + capstone "0.14"),
              update its Cargo.lock offline, and build its release `r2`.
              Safe to re-run: skips work already done. NOT a
              measurement, so it may run while other workers build.
  --run       Measure both sides and write raw JSONs. REFUSES to
              measure if the 1-minute load average is above 2.0 unless
              --force. Run only in a quiet window.
  --smoke     One quick timing of `aaa` on arm64 libgame with the
              capstone-0.14 binary. Harness check only, NOT a
              measurement.

Outputs (raw JSON, never /tmp -- scratch lives under target/):
  docs/benchmarks/raw/aaa-quiet-cs013.json   capstone-0.13 side only
              ({fixture: {ms, std_ms, rss_mib}}).
  docs/benchmarks/raw/aaa-quiet-cs014.json   capstone-0.14 side only.
  docs/benchmarks/raw/ab-capstone-aaa.json   combined A/B: per fixture
              both sides plus the delta (0.14 - 0.13) in ms and %, and
              meta (commits, binary paths, loadavg, date).

Usage (quiet window in round 13):
  python3 scripts/ab_capstone.py --prepare
  python3 scripts/ab_capstone.py --run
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
WORKTREE = os.path.join(ROOT, "target", "worktree-r10-cs014")
SCRATCH = os.path.join(ROOT, "target", "scratch-ab-capstone")
TMPDIR = os.path.join(ROOT, "target", "tmp-cargo")
BASE_COMMIT = "1f5ac03"
CS013_WORKTREE = os.path.join(ROOT, "target", "worktree-round10")
CS013_R2 = os.path.join(CS013_WORKTREE, "target", "release", "r2")
CS014_R2 = os.path.join(WORKTREE, "target", "release", "r2")
CS014_TOML = os.path.join(WORKTREE, "Cargo.toml")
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
    """Create target/worktree-r10-cs014 at 1f5ac03 if needed; return True if new."""
    if os.path.isdir(WORKTREE):
        head = git_head(WORKTREE)
        if head.startswith(BASE_COMMIT):
            print(f"worktree already at {head[:9]}; reusing")
            return False
        raise SystemExit(
            f"worktree exists at unexpected commit {head}; remove "
            f"{WORKTREE} by hand before re-running --prepare")
    run(["git", "-C", ROOT, "worktree", "add", WORKTREE, BASE_COMMIT])
    return True


def bump_capstone():
    """In the cs014 worktree ONLY, change the workspace capstone
    requirement 0.13 -> 0.14 and update the lockfile offline. The
    main tree is never touched. Idempotent: a worktree already at
    0.14 is left alone."""
    with open(CS014_TOML) as f:
        text = f.read()
    if 'capstone = "0.14"' in text:
        print("worktree Cargo.toml already requires capstone 0.14")
        return
    if 'capstone = "0.13"' not in text:
        raise SystemExit(f"unexpected capstone line in {CS014_TOML}")
    with open(CS014_TOML, "w") as f:
        f.write(text.replace('capstone = "0.13"', 'capstone = "0.14"', 1))
    print("bumped worktree capstone requirement 0.13 -> 0.14")
    env = dict(os.environ, TMPDIR=TMPDIR,
               PATH=os.path.expanduser("~/.cargo/bin") + ":" +
               os.environ.get("PATH", ""))
    # Offline: capstone 0.14.0 / capstone-sys 0.18.0 are in the local
    # registry cache. --precise pins capstone; capstone-sys follows.
    run(["cargo", "update", "-p", "capstone", "--precise", "0.14.0",
         "--offline"], cwd=WORKTREE, env=env)
    out = subprocess.run(["git", "-C", WORKTREE, "diff", "--stat"],
                         capture_output=True, text=True, check=True)
    print(out.stdout)
    lock = subprocess.run(["grep", "-A1", 'name = "capstone"',
                           os.path.join(WORKTREE, "Cargo.lock")],
                          capture_output=True, text=True, check=True)
    print(lock.stdout)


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
    bump_capstone()
    if rebuild and os.path.isfile(CS014_R2):
        os.remove(CS014_R2)
    if os.path.isfile(CS014_R2):
        print(f"capstone-0.14 r2 already built: {CS014_R2}; skipping build "
              "(pass --rebuild to force)")
    else:
        cargo_build(WORKTREE, jobs)
        print(f"capstone-0.14 r2 ready: {CS014_R2}")
    if not os.path.isfile(CS013_R2):
        print("capstone-0.13 r2 missing; build it in target/worktree-round10")
        if not os.path.isdir(CS013_WORKTREE):
            run(["git", "-C", ROOT, "worktree", "add",
                 CS013_WORKTREE, BASE_COMMIT])
        cargo_build(CS013_WORKTREE, jobs)
        print(f"capstone-0.13 r2 ready: {CS013_R2}")
    else:
        print(f"capstone-0.13 r2 already built: {CS013_R2}")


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
    if not os.path.isfile(CS013_R2):
        print("capstone-0.13 r2 missing; run --prepare first (or --run builds it)")
        sys.exit(2)
    if not os.path.isfile(CS014_R2):
        print("capstone-0.14 r2 missing; run --prepare first (or --run builds it)")
        sys.exit(2)
    la = loadavg()
    print(f"1-min load average at start: {la:.2f}")
    if la > LOAD_LIMIT and not force:
        print(f"load {la:.2f} > {LOAD_LIMIT}: refusing to measure under "
              "load (pass --force to override). Timings now would be noise.")
        sys.exit(3)
    os.makedirs(SCRATCH, exist_ok=True)
    os.makedirs(RAW, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="abcs-", dir=SCRATCH)
    combined = {"meta": {
        "method": "hyperfine 2.0.0, 3 runs, 1 warmup, alternating per fixture",
        "base_commit": git_head(WORKTREE),
        "note": "both sides are the round-10 tree (1f5ac03); only the "
                "capstone version differs (0.13 vs 0.14)",
        "cs013_binary": CS013_R2,
        "cs014_binary": CS014_R2,
        "loadavg_start": la,
        "date": time.strftime("%Y-%m-%d %H:%M %Z"),
    }, "fixtures": {}}
    side13, side14 = {}, {}
    try:
        for fx in FIXTURES:
            dst = os.path.join(tmp, os.path.basename(fx))
            shutil.copy(os.path.join(FIX, fx), dst)
            a = hyperfine_aaa(CS013_R2, dst, runs=3, warmup=1)
            b = hyperfine_aaa(CS014_R2, dst, runs=3, warmup=1)
            side13[fx], side14[fx] = a, b
            d_ms, d_pct = b["ms"] - a["ms"], 100 * (b["ms"] - a["ms"]) / a["ms"]
            combined["fixtures"][fx] = {
                "cs013": a, "cs014": b,
                "delta_ms": d_ms, "delta_pct": d_pct}
            print(f"{fx}: capstone 0.13 {a['ms']:.1f} ms / 0.14 {b['ms']:.1f} ms "
                  f"(delta {d_ms:+.1f} ms, {d_pct:+.1f}%)", flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    combined["meta"]["loadavg_end"] = loadavg()
    with open(os.path.join(RAW, "ab-capstone-aaa.json"), "w") as f:
        json.dump(combined, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-cs013.json"), "w") as f:
        json.dump(side13, f, indent=2)
    with open(os.path.join(RAW, "aaa-quiet-cs014.json"), "w") as f:
        json.dump(side14, f, indent=2)
    print("wrote docs/benchmarks/raw/ab-capstone-aaa.json, "
          "aaa-quiet-cs013.json, aaa-quiet-cs014.json")


def smoke():
    if not os.path.isfile(CS014_R2):
        print("capstone-0.14 r2 missing; run --prepare first")
        sys.exit(2)
    os.makedirs(SCRATCH, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="smoke-", dir=SCRATCH)
    try:
        dst = os.path.join(tmp, "libgame.so")
        shutil.copy(os.path.join(FIX, "arm64-v8a", "libgame.so"), dst)
        r = hyperfine_aaa(CS014_R2, dst, runs=1, warmup=0)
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
        if not os.path.isfile(CS013_R2) or not os.path.isfile(CS014_R2):
            print("a side binary is missing; building it first")
            prepare(args.jobs)
        measure(args.force)
    elif args.smoke:
        smoke()


if __name__ == "__main__":
    main()

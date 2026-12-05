"""Shared helpers for the benchmark scripts (`compare_bench.py`,
`ab_round*.py`): the 1-minute load guard and the hyperfine lookup.

Round 14 showed why the guard matters: `ab_round14.py` refused
above 1-minute load 2.0, but `compare_bench.py` had no guard at
all, and both of the round's contamination incidents (the
libgame-arm32 compare block, the libcocos expand leg) came
through that gap. Every benchmark script must call
`check_load()` before doing timed work, and must refuse the
same way. There is no environment-variable override: the only
escape hatch is an explicit `--force` flag on the command line,
so a stale shell variable can never silently defeat the guard.
"""
import os
import shutil
import sys

LOAD_LIMIT = 2.0


def loadavg():
    """1-minute load average from /proc/loadavg."""
    with open("/proc/loadavg") as f:
        return float(f.read().split()[0])


def check_load(limit=LOAD_LIMIT, force=False):
    """Refuse to run timed work when the 1-minute load average is
    above `limit`, unless `force` is set. Prints the load either
    way and exits 3 on refusal (the `ab_round14.py` convention).
    Returns the load average when the run may proceed."""
    la = loadavg()
    print(f"1-min load average at start: {la:.2f}", flush=True)
    if la > limit and not force:
        print(f"load {la:.2f} > {limit}: refusing (pass --force).",
              file=sys.stderr)
        sys.exit(3)
    return la


def hyperfine_bin():
    """Path to the hyperfine binary (PATH, else ~/.cargo/bin)."""
    path = shutil.which("hyperfine")
    if path:
        return path
    cand = os.path.expanduser("~/.cargo/bin/hyperfine")
    if os.path.isfile(cand):
        return cand
    raise SystemExit("hyperfine not found (looked on PATH and ~/.cargo/bin)")

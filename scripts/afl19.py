#!/usr/bin/env python3
"""Round-19 `afl` identity check: `aaa; afl` with the bench19 binary
(HEAD ca6b67b), diffed byte-for-byte against the round-18 outputs in
target/scratch-afl18/ (HEAD 08b6232). Fixture copies and outputs under
target/scratch-afl19 in the worktree, never /tmp. Timing is
irrelevant here (correctness only), so this runs even while sibling
jobs keep the load high. After a perf fix lands, re-run with
AFL19_BASE set to the pre-fix outputs dir to prove byte-identity
before/after the fix.

Usage: python3 scripts/afl19.py [--force]
"""
import os
import shutil
import subprocess
import sys

WT = os.environ.get("AFL19_WT",
                     "/home/hatch/workspace/radare2-rust/target/bench19")
MAIN = "/home/hatch/workspace/radare2-rust"
REL = os.path.join(WT, "target", "release")
FIX = os.path.join(MAIN, "tests", "fixtures")
BASE = os.environ.get("AFL19_BASE",
                      os.path.join(MAIN, "target", "scratch-afl18"))
SCRATCH = os.environ.get(
    "AFL19_SCRATCH", os.path.join(WT, "target", "scratch-afl19"))
FIXTURES = [
    "arm64-v8a/libgame.so", "arm64-v8a/libcocos2dcpp.so",
    "arm64-v8a/libUE4.so", "armeabi-v7a/libgame.so",
    "armeabi-v7a/libcocos2dcpp.so", "armeabi-v7a/libUE4.so",
]


def slug(fixture):
    return fixture.replace("/", "-")


def main():
    os.makedirs(SCRATCH, exist_ok=True)
    for fixture in FIXTURES:
        name = slug(fixture)
        dst = os.path.join(SCRATCH, os.path.basename(fixture))
        shutil.copy(os.path.join(FIX, fixture), dst)
        out_path = os.path.join(SCRATCH, name + ".txt")
        err_path = os.path.join(SCRATCH, name + ".err")
        print(f"== {fixture} ==", flush=True)
        with open(out_path, "w") as out, open(err_path, "w") as err:
            p = subprocess.run(
                [os.path.join(REL, "r2"), "-q", "-c", "aaa; afl; q", dst],
                stdout=out, stderr=err, timeout=900)
        print(f"  exit {p.returncode}, {os.path.getsize(out_path)} bytes",
              flush=True)
        base = os.path.join(BASE, name + ".txt")
        d = subprocess.run(["diff", "-q", base, out_path],
                           capture_output=True, text=True)
        if d.returncode == 0:
            n = sum(1 for _ in open(out_path)) - 1
            print(f"  IDENTICAL to baseline ({n} functions)", flush=True)
        else:
            d2 = subprocess.run(["diff", base, out_path],
                                capture_output=True, text=True)
            lines = d2.stdout.splitlines()
            print(f"  DIFFERS from baseline: {len(lines)} diff lines",
                  flush=True)
            for ln in lines[:40]:
                print(f"    {ln}", flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()

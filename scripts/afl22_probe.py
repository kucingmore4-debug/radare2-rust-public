#!/usr/bin/env python3
"""Round-22 nondeterminism probe: `aaa; afl` on armeabi libUE4 only,
4 runs per binary (pristine round-21 corig vs fixed bench22-c), into
workspace scratch. Armeabi libUE4 has a known run-to-run
nondeterministic flip (rounds 16/17/21 docs); this measures whether
the fixed binary's outputs fall inside the pristine binary's own
variation. The 3 flip addresses from the ab22 afl diff are
0x023e67bc, 0x025ee4c8, 0x0285e2a0.

Usage: python3 scripts/afl22_probe.py
"""
import os
import shutil
import subprocess
import sys

MAIN = "/home/hatch/workspace/radare2-rust"
FIX = os.path.join(MAIN, "tests", "fixtures",
                   "armeabi-v7a", "libUE4.so")
OUT = os.path.join(MAIN, "target", "scratch-afl22-probe")
BINS = {
    "corig": os.path.join(MAIN, "target", "bench22-corig",
                          "target", "release", "r2"),
    "fixed": os.path.join(MAIN, "target", "bench22-c",
                          "target", "release", "r2"),
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for side, r2 in BINS.items():
        for i in (1, 2, 3, 4):
            dst = os.path.join(OUT, f"{side}{i}.so")
            shutil.copy(FIX, dst)
            out_path = os.path.join(OUT, f"{side}{i}.txt")
            with open(out_path, "w") as out:
                p = subprocess.run(
                    [r2, "-q", "-c", "aaa; afl; q", dst],
                    stdout=out, stderr=subprocess.DEVNULL, timeout=900)
            print(f"{side}{i}: exit {p.returncode}, "
                  f"{os.path.getsize(out_path)} bytes", flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()

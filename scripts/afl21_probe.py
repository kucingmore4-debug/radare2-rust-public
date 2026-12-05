#!/usr/bin/env python3
"""Round-21 nondeterminism probe: `aaa; afl` on armeabi libUE4 only,
4 runs per binary (old twin vs unified new), into workspace scratch.
Armeabi libUE4 has a known run-to-run nondeterministic flip
(round 16/17 docs); this measures whether the new binary's outputs
fall inside the old binary's own variation.

Usage: python3 scripts/afl21_probe.py
"""
import os
import shutil
import subprocess
import sys

MAIN = "/home/hatch/workspace/radare2-rust"
FIX = os.path.join(MAIN, "tests", "fixtures",
                   "armeabi-v7a", "libUE4.so")
OUT = os.path.join(MAIN, "target", "scratch-afl21-probe")
BINS = {
    "old": os.path.join(MAIN, "target", "bench21-old",
                        "target", "release", "r2"),
    "new": os.path.join(MAIN, "target", "bench21-new",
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

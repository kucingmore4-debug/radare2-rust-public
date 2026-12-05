#!/usr/bin/env python3
"""Round-20 `afl` identity outputs: `aaa; afl` with a given `r2` binary
on all six fixtures. Fixture copies and outputs under the given outdir
in the workspace, never /tmp. Timing is irrelevant here (correctness
only). Compare two outdirs with `diff -r`.

Usage: python3 scripts/afl20.py <path-to-r2> <outdir>
"""
import os
import shutil
import subprocess
import sys

MAIN = "/home/hatch/workspace/radare2-rust"
FIX = os.path.join(MAIN, "tests", "fixtures")
FIXTURES = [
    "arm64-v8a/libgame.so", "arm64-v8a/libcocos2dcpp.so",
    "arm64-v8a/libUE4.so", "armeabi-v7a/libgame.so",
    "armeabi-v7a/libcocos2dcpp.so", "armeabi-v7a/libUE4.so",
]


def slug(fixture):
    return fixture.replace("/", "-")


def main():
    r2 = sys.argv[1]
    outdir = sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    for fixture in FIXTURES:
        name = slug(fixture)
        dst = os.path.join(outdir, os.path.basename(fixture))
        shutil.copy(os.path.join(FIX, fixture), dst)
        out_path = os.path.join(outdir, name + ".txt")
        err_path = os.path.join(outdir, name + ".err")
        print(f"== {fixture} ==", flush=True)
        with open(out_path, "w") as out, open(err_path, "w") as err:
            p = subprocess.run(
                [r2, "-q", "-c", "aaa; afl; q", dst],
                stdout=out, stderr=err, timeout=900)
        print(f"  exit {p.returncode}, {os.path.getsize(out_path)} bytes",
              flush=True)
    print("done", flush=True)


if __name__ == "__main__":
    main()

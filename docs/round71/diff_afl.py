#!/usr/bin/env python3
"""Round 71: fresh local `aaa; afl` on the four libgame/libcocos
fixtures, byte-compared against the saved round-70 lists in
`target/round70/afl/` (the symdiff baseline: 2,579). The only code
that landed this round is the AArch64 walk-end library
(`aarch64_walk_end`, not wired into `aaa`) plus the chip8 parity
probe (no code change), so all four lists are expected to be
byte-identical to round 70.
Usage: python3 docs/round71/diff_afl.py
"""
import os, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "tests", "fixtures")
BASE70 = os.path.join(ROOT, "target", "round70", "afl")
OUT = os.path.join(ROOT, "target", "round71", "afl")
WORK = os.path.join(ROOT, "target", "round71", "afl-work")
R2 = os.path.join(ROOT, "target", "release", "r2")

FIXTURES = [
    ("arm64-v8a", "libgame.so"),
    ("arm64-v8a", "libcocos2dcpp.so"),
    ("armeabi-v7a", "libgame.so"),
    ("armeabi-v7a", "libcocos2dcpp.so"),
]

os.makedirs(OUT, exist_ok=True)
os.makedirs(WORK, exist_ok=True)
log = []
all_identical = True
for arch, lib in FIXTURES:
    name = f"{arch}-{lib}"
    dst = os.path.join(WORK, name)
    shutil.copy(os.path.join(FIX, arch, lib), dst)
    out_path = os.path.join(OUT, name + ".afl")
    err_path = os.path.join(OUT, name + ".err")
    t0 = time.time()
    with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f:
        r = subprocess.run(
            [R2, "-q", "-c", "aaa; afl", dst],
            stdout=out_f, stderr=err_f,
            stdin=subprocess.DEVNULL, timeout=1200,
        )
    dt = time.time() - t0
    line = f"=== {arch}/{lib} {time.strftime('%H:%M:%S')} ===\nrc={r.returncode} bytes={os.path.getsize(out_path)} err={os.path.getsize(err_path)} {dt:.0f}s"
    print(line, flush=True)
    log.append(line)
    base = os.path.join(BASE70, name + ".afl")
    same = open(out_path, "rb").read() == open(base, "rb").read()
    all_identical &= same
    line = ("IDENTICAL " if same else "DIFF ") + name + ".afl"
    print(line, flush=True)
    log.append(line)
with open(os.path.join(OUT, "run.log"), "w") as f:
    f.write("\n".join(log) + "\n")
print("ALL IDENTICAL" if all_identical else "DIFFERENCES FOUND", flush=True)
sys.exit(0 if all_identical else 1)

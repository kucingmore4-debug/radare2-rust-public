#!/usr/bin/env python3
"""Round 67: fresh local `aaa; afl` on the four libgame/libcocos
fixtures, byte-compared against the saved round-66 lists in
`target/round66/afl/` (the symdiff baseline: 2,581). The noreturn
rule landed (`bl imp.exit` / `stp x29, x30` at 0x23007dc on arm64
libcocos), so the arm64 libcocos list is expected to gain one
function; the other three should be identical unless the
`noreturn_addrs` `imp.` fix changes `drop_shadowed_functions`.
Usage: python3 docs/round67/diff_afl.py
"""
import os, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "tests", "fixtures")
BASE66 = os.path.join(ROOT, "target", "round66", "afl")
OUT = os.path.join(ROOT, "target", "round67", "afl")
WORK = os.path.join(ROOT, "target", "round67", "afl-work")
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
    base = os.path.join(BASE66, name + ".afl")
    same = open(out_path, "rb").read() == open(base, "rb").read()
    all_identical &= same
    line = ("IDENTICAL " if same else "DIFF ") + name + ".afl"
    print(line, flush=True)
    log.append(line)
with open(os.path.join(OUT, "run.log"), "w") as f:
    f.write("\n".join(log) + "\n")
print("ALL IDENTICAL" if all_identical else "DIFFERENCES FOUND", flush=True)
sys.exit(0 if all_identical else 1)

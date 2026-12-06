#!/usr/bin/env python3
"""Round 69: bisect which reference step creates the 24 case.* functions
at the 0x21b413c jump table (arm64 libcocos2dcpp.so).

Round 68 established: `af @@ sym.*` alone gives 0 case functions,
the cumulative head `aac; aar; avrr; af @@ method.*; aap; aaef` gives 0,
full `aa` gives 24 (to be re-confirmed here), full `aaa` gives 24.
Untested hypotheses: anal.calls=false, afva@@F (inside `aa` when run
as plain `aa`, i.e. cmd_aa with aaa=false), dL esil, PRE_ANALYSIS
hooks (jni scan / thumb scan), jacuzzi tail (flag_every_function +
propagate_noreturn).

Each experiment: fresh fixture copy, reference r2 -q -c '<cmds>; afl',
count afl lines matching case.0x21b413c and total afl lines.
Usage: python3 docs/round69/bisect.py [label...]  (default: all)
"""
import os, re, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "tests", "fixtures", "arm64-v8a", "libcocos2dcpp.so")
OUT = os.path.join(ROOT, "target", "round69", "bisect")
WORK = os.path.join(OUT, "work")
REF = "/home/hatch/workspace/reference/install/bin/r2"
REF_ENV = dict(os.environ, LD_LIBRARY_PATH="/home/hatch/workspace/reference/install/lib")

EXPERIMENTS = [
    ("01_aa", "aa"),
    ("02_sym_only", "af @@ sym.*"),
    ("03_aa_nocalls", "e anal.calls=false; aa"),
    ("04_sym_afva", "af @@ sym.*; afva@@F"),
    ("05_sym_afva_head", "af @@ sym.*; afva@@F; aac; aar; avrr; af @@ method.*; aap; aaef"),
    ("06_sym_head_dLesil", "af @@ sym.*; aac; aar; avrr; af @@ method.*; aap; aaef; dL esil"),
]

os.makedirs(OUT, exist_ok=True)
os.makedirs(WORK, exist_ok=True)
want = sys.argv[1:] or None
for label, cmds in EXPERIMENTS:
    if want and label not in want and not any(label.startswith(w) for w in want):
        continue
    dst = os.path.join(WORK, label + ".so")
    shutil.copy(FIX, dst)
    out_path = os.path.join(OUT, label + ".afl")
    err_path = os.path.join(OUT, label + ".err")
    t0 = time.time()
    print(f"=== {label}: {cmds} ===", flush=True)
    try:
        with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f:
            r = subprocess.run(
                [REF, "-q", "-c", cmds + "; afl", dst],
                stdout=out_f, stderr=err_f, env=REF_ENV,
                stdin=subprocess.DEVNULL, timeout=1500,
            )
        rc = r.returncode
    except subprocess.TimeoutExpired:
        rc = "TIMEOUT"
    dt = time.time() - t0
    data = open(out_path, "rb").read().decode("utf-8", "replace") if os.path.exists(out_path) else ""
    case = len(re.findall(r"case\.0x21b413c", data))
    total = len([l for l in data.splitlines() if re.search(r"0x0", l)])
    print(f"{label}: rc={rc} {dt:.0f}s case021b413c={case} afl_lines={total} bytes={len(data)}", flush=True)
    with open(os.path.join(OUT, label + ".result"), "w") as f:
        f.write(f"cmds={cmds}\nrc={rc}\nseconds={dt:.0f}\ncase021b413c={case}\nafl_lines={total}\n")
print("BISECT DONE", flush=True)

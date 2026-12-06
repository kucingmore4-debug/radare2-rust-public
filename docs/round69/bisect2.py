#!/usr/bin/env python3
"""Round 69 phase 2: small pair experiments on the 0x21b413c switch.

Geometry (established from bisect phase 1 + disassembly):
- 0x21b40f4 is the switch function (prologue, `br x10` dispatch at
  0x21b413c, cases from 0x21b4140). It is never its own afl entry.
- sym.mc::inapppurchases::setSubscriptionProrationModes at 0x21b402c
  calls 0x21b40f4 twice (bl at 0x21b407c/0x21b4088).
- `aa` (symbol-table order): 0x21b402c = 4 blocks / 200 bytes, and
  the 24 case targets >= 0x21b4264 become case.* functions.
- `af @@ sym.*` (address order): 0x21b402c = 54 blocks / 960 bytes
  (swallowed the switch + all cases), 0 case functions.
- anal.calls=false changes nothing (01==03 byte-identical), afva@@F
  changes nothing (02==04 counts), the aaa post-aa head changes
  nothing (05: 0 cases).

Each experiment: fresh fixture copy, reference r2, `afl` + `afl`
grep for case.0x21b413c, plus the 0x21b402c entry.
Usage: python3 docs/round69/bisect2.py
"""
import os, re, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "tests", "fixtures", "arm64-v8a", "libcocos2dcpp.so")
OUT = os.path.join(ROOT, "target", "round69", "bisect2")
WORK = os.path.join(OUT, "work")
REF = "/home/hatch/workspace/reference/install/bin/r2"
REF_ENV = dict(os.environ, LD_LIBRARY_PATH="/home/hatch/workspace/reference/install/lib")

EXPERIMENTS = [
    ("10_switch_only", "af @ 0x21b40f4"),
    ("11_caller_only", "af @ 0x21b402c"),
    ("12_perf_first", "af @ 0x21b42f0; af @ 0x21b402c"),
    ("13_caller_first", "af @ 0x21b402c; af @ 0x21b42f0"),
    ("14_switch_then_caller", "af @ 0x21b40f4; af @ 0x21b402c"),
    ("15_caller_then_switch", "af @ 0x21b402c; af @ 0x21b40f4"),
]

os.makedirs(OUT, exist_ok=True)
os.makedirs(WORK, exist_ok=True)
for label, cmds in EXPERIMENTS:
    dst = os.path.join(WORK, label + ".so")
    shutil.copy(FIX, dst)
    out_path = os.path.join(OUT, label + ".afl")
    err_path = os.path.join(OUT, label + ".err")
    t0 = time.time()
    print(f"=== {label}: {cmds} ===", flush=True)
    with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f:
        r = subprocess.run(
            [REF, "-q", "-c", cmds + "; afl", dst],
            stdout=out_f, stderr=err_f, env=REF_ENV,
            stdin=subprocess.DEVNULL, timeout=600,
        )
    dt = time.time() - t0
    data = open(out_path, "rb").read().decode("utf-8", "replace")
    data = re.sub(r"\x1b\[[0-9;]*m", "", data)
    case = len(re.findall(r"case\.0x21b413c", data))
    total = len([l for l in data.splitlines() if re.search(r"0x0", l)])
    f402c = [l.strip()[:90] for l in data.splitlines() if "0x021b402c" in l]
    f40f4 = [l.strip()[:90] for l in data.splitlines() if "0x021b40f4" in l]
    f3e10 = [l.strip()[:60] for l in data.splitlines() if "0x021b3e10" in l]
    print(f"{label}: rc={r.returncode} {dt:.0f}s case={case} afl={total} 402c={f402c} 40f4={f40f4} 3e10={f3e10}", flush=True)
    with open(os.path.join(OUT, label + ".result"), "w") as f:
        f.write(f"cmds={cmds}\nrc={r.returncode}\nseconds={dt:.0f}\ncase021b413c={case}\nafl_lines={total}\n402c={f402c}\n40f4={f40f4}\n3e10={f3e10}\n")
print("BISECT2 DONE", flush=True)

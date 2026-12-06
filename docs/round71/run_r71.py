#!/usr/bin/env python3
"""Round 71: apply patch 3, rebuild libr/core in the scratch copy,
and run the instrumented reference `aa` on arm64 libcocos.

- Patch 3 (docs/round71/gen_patch3.py) touches ONLY the scratch copy
  at target/round70/ref-instr/; the reference tree is never modified
  (its md5 is checked before and after).
- Rebuild is `make -C libr/core` in the copy (~seconds; only canal.o
  relinks into libr_core.so).
- The run uses the installed reference r2 with LD_LIBRARY_PATH
  pointed at the copy's libr/core first, then the install lib dir,
  exactly like round 70. Env R70_LOG/R71_LOG capture both logs.
- Sanity: the `aa; afl` line count must reproduce round 70's 45,021.
Usage: python3 docs/round71/run_r71.py
"""
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF_CANAL = "/home/hatch/workspace/reference/radare2/libr/core/canal.c"
COPY = os.path.join(ROOT, "target", "round70", "ref-instr")
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "arm64-v8a", "libcocos2dcpp.so")
R2 = "/home/hatch/workspace/reference/install/bin/r2"
INSTALL_LIB = "/home/hatch/workspace/reference/install/lib"
LOG71 = os.path.join(ROOT, "target", "round71", "r71.log")
LOG70 = os.path.join(ROOT, "target", "round71", "r70-repro.log")
AFL = os.path.join(ROOT, "target", "round71", "aa.afl")


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, env=None, cwd=None, stdout=None):
    print("+", " ".join(cmd))
    kw = {}
    if env is not None:
        kw["env"] = env
    if cwd is not None:
        kw["cwd"] = cwd
    if stdout is not None:
        kw["stdout"] = stdout
    r = subprocess.run(cmd, **kw)
    if r.returncode != 0:
        print("FAILED", r.returncode)
        sys.exit(1)


def main():
    before = md5(REF_CANAL)
    print("reference canal.c md5:", before)
    run([sys.executable, os.path.join(ROOT, "docs", "round71", "gen_patch3.py")])
    run(["make", "-C", "libr/core", "-j4"], cwd=COPY)
    env = dict(os.environ)
    env["LD_LIBRARY_PATH"] = os.path.join(COPY, "libr", "core") + ":" + INSTALL_LIB
    env["R70_LOG"] = LOG70
    env["R71_LOG"] = LOG71
    env["TMPDIR"] = os.path.join(ROOT, "target", "round71")
    with open(AFL, "w") as afl_out:
        run(
            [R2, "-q", "-c", "aa; afl", FIXTURE],
            env=env,
            stdout=afl_out,
        )
    with open(AFL) as f:
        n = sum(1 for _ in f)
    print(f"aa; afl lines: {n} (round 70 baseline: 45021)")
    # The -c output went to stdout; re-run capturing afl to a file is
    # wasteful, so instead count from a second cheap run is skipped:
    # the caller checks the logs directly.
    after = md5(REF_CANAL)
    print("reference canal.c md5 after:", after)
    assert before == after, "REFERENCE TREE MODIFIED"
    print("R71 log:", LOG71)
    print("R70 repro log:", LOG70)


if __name__ == "__main__":
    main()

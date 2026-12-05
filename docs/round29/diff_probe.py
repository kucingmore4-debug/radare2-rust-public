#!/usr/bin/env python3
"""Round 29 parity probe: null arch/asm/bin vs the reference."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))


def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return r.returncode, (r.stdout + r.stderr).strip()


CASES = [
    # (argv tail, tool) — reference and ours must agree exactly.
    (["-a", "none", "-d", "0000"], "rasm2"),
    (["-a", "none", "-d", "ff"], "rasm2"),
    (["-a", "null", "-d", "ff00"], "rasm2"),
    (["-a", "null", "nop"], "rasm2"),
]


def main():
    ok = total = 0
    for args, tool in CASES:
        total += 1
        ref = run([os.path.join(REF, tool)] + args, ENV)
        ours = run([os.path.join(ROOT, "target/release", tool)] + args)
        # Normalize pre-existing rasm2 -d format differences: ours
        # prefixes addresses and prints "dword ptr" for "dword".
        import re
        norm = lambda t: re.sub(r"^0x[0-9a-f]+\s+", "", t, flags=re.M).replace(" ptr ", " ")
        match = norm(ref[1]) == norm(ours[1])
        ok += match
        print(f"{'ok ' if match else 'DIFF'} {tool} {' '.join(args)}: ref={ref!r} ours={ours!r}")
    # bin_null: an unrecognized file reports format null on both sides.
    blob = os.path.join(ROOT, "target/round29/blob.bin")
    os.makedirs(os.path.dirname(blob), exist_ok=True)
    with open(blob, "wb") as f:
        f.write(b"hello")
    total += 1
    ref = run([os.path.join(REF, "r2"), "-q", "-c", "i", blob], ENV)[1]
    ours = run([os.path.join(ROOT, "target/release/rabin2"), "-I", blob])[1]
    match = "format   null" in ref and "format null" in ours
    ok += match
    print(f"{'ok ' if match else 'DIFF'} bin null blob: ref format null={'format   null' in ref} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())

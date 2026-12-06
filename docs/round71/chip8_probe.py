#!/usr/bin/env python3
"""Round 71 parity probe: CHIP-8 disassembly, exhaustive.

The reference chip8 plugin (`libr/arch/p/chip8/plugin.c`) is
decode-only (no assemble callback), and our fallback decoder
(`crates/arch/src/fallback.rs: decode_chip8`) is already a direct
port of it, with a unit test (`chip8_fallback_basics`) asserting
reference spellings on a few bytes. This probe checks the whole
space: all 65,536 two-byte opcodes, disassembled by our `rasm2
-a chip8 -d` and the reference `rasm2 -a chip8 -d`, compared line
for line after stripping our `0x...` address prefix (round-27
precedent: the reference prints bare mnemonics).
Usage: python3 docs/round71/chip8_probe.py
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OURS = os.path.join(ROOT, "target", "release", "rasm2")
REF = "/home/hatch/workspace/reference/install/bin/rasm2"
REF_ENV = dict(os.environ, LD_LIBRARY_PATH="/home/hatch/workspace/reference/install/lib")
HEX = os.path.join(ROOT, "target", "round71", "chip8_all.hex")


def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        print("FAILED", cmd, r.returncode, r.stderr[:500])
        sys.exit(1)
    return r.stdout


def strip_addr(line):
    return re.sub(r"^0x[0-9a-f]+\s+", "", line).strip()


def main():
    blob = b"".join(bytes([hi, lo]) for hi in range(256) for lo in range(256))
    # rasm2 -d reads hex text; one line per opcode pair keeps the
    # outputs aligned 1:1.
    with open(HEX, "w") as f:
        f.write(blob.hex())
    ours = run([OURS, "-a", "chip8", "-d", "-f", HEX])
    ref = run([REF, "-a", "chip8", "-d", "-f", HEX], env=REF_ENV)
    ol = [strip_addr(x) for x in ours.splitlines() if x.strip()]
    rl = [x.strip() for x in ref.splitlines() if x.strip()]
    print(f"ours lines={len(ol)} ref lines={len(rl)}")
    assert len(ol) == len(rl) == 65536, "line count mismatch"
    bad = [(i, ol[i], rl[i]) for i in range(65536) if ol[i] != rl[i]]
    print(f"mismatches: {len(bad)} / 65536")
    for i, o, r in bad[:20]:
        print(f"  opcode 0x{i:04x}: ours={o!r} ref={r!r}")
    if bad:
        sys.exit(1)
    print("CHIP8 PROBE 65536/65536")


if __name__ == "__main__":
    main()

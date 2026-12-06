#!/usr/bin/env python3
"""Round 70 probe: our rasm2 -a bf vs reference rasm2 -a bf.

Assembles each instruction string with both binaries and compares the
hex output (stdout) plus the error text / return code. The reference
bf assembler is the prefix matcher in libr/arch/p/bf/plugin.c
`assemble()`: buf[1]==' ' strips 2 chars; ',' gives the repeat count
(atoi); '[' selects the bracket form; branches trap/nop/inc/dec/sub/
add/while/loop/in/out by r_str_startswith, with inc/dec/while/loop
forcing n=1 and trap emitting 0xcc, nop 0x90.
Reference: ~/workspace/reference/install/bin/rasm2.
Ours: ~/workspace/radare2-rust/target/release/rasm2.
Usage: python3 docs/round70/bf_probe.py
"""
import os, subprocess, sys

REF = "/home/hatch/workspace/reference/install/bin/rasm2"
OURS = "/home/hatch/workspace/radare2-rust/target/release/rasm2"
REF_ENV = dict(os.environ, LD_LIBRARY_PATH="/home/hatch/workspace/reference/install/lib")

CASES = [
    # plain branches (disassembly mnemonics)
    "trap", "nop", "inc ptr", "dec ptr", "add ptr", "sub ptr",
    "inc [ptr]", "dec [ptr]", "add [ptr]", "sub [ptr]",
    "while [ptr]", "loop", "in [ptr]", "out [ptr]",
    # sdb-description aliases / other prefixes
    "inc", "dec", "add", "sub", "in", "out", "while", "loop",
    "increment ptr", "decrement ptr",
    "increment byte value in ptr", "decrementbyte value in ptr",
    "loop begin", "loop end",
    "read a byte from keyboard and save it in ptr",
    "print byte stored in ptr",
    # prefix collisions (startswith, not equality)
    "incptr", "input", "output", "inside", "trapped", "nobody",
    "whilex", "loopx", "addx", "subx", "decx", "incredible", "outstanding",
    # repeat counts (", N"); inc/dec/while/loop force n=1
    "add ptr, 2", "add ptr, 5", "sub [ptr], 3", "sub ptr, 5",
    "add [ptr], 5", "inc ptr, 5", "dec [ptr], 4", "inc [ptr], 7",
    "trap, 3", "nop, 4", "in [ptr], 2", "out [ptr], 2", "in ptr, 3",
    "out ptr, 3", "while [ptr], 9", "loop, 9", "trap, 1", "nop, 1",
    "add ptr, 0", "add ptr, -1", "add ptr,", "add ptr, abc", "add ptr, 2x",
    "trap, 0", "nop, 0", "in [ptr], 0",
    # two-char prefix strip (buf[1] == ' ')
    "x inc ptr", "x trap", "x nop", "x add [ptr], 3", "a inc ptr",
    "ab nop", " inc ptr", "  inc ptr",
    # case sensitivity (r_str_startswith is case-sensitive)
    "Inc ptr", "INC", "NOP", "Trap", "WHILE", "LOOP", "Add ptr",
    # errors / raw bf source / misc
    "", " ", ">", "+", "<", "[", "]", ".", ",", "_", "hello",
    "mov", "ret", "++", ">>", ">+<-", "a", "x ", ".foo",
    # '-' is left out: both binaries read stdin for it (identical hang).
]

# Informational only (decode side; arch bf is already marked done).
DECODE = ["3e", "3c", "2b", "2d", "5b", "5d", "2e", "2c", "90", "00", "ff",
          "41", "3e3e3e", "2b2b", "5b5b", "5d5d", "9090", "3e3e", "2d2d2d"]


def run(binary, args):
    try:
        r = subprocess.run([binary] + args, capture_output=True, text=True,
                           timeout=10,
                           env=REF_ENV if binary == REF else None)
    except Exception as e:
        return f"ERR:{e}"
    out = r.stdout.strip()
    err = r.stderr.strip()
    if out:
        return out + (f" |STDERR:{err}" if err else "")
    return f"ERR rc={r.returncode} {err[:80]}"


def strip_addr_prefix(out):
    """Our rasm2 -d prefixes each line with '0xADDR  ' (round 27:
    stripped in probes); the reference prints bare mnemonics."""
    import re
    return "\n".join(re.sub(r"^0x[0-9a-f]+ +", "", ln) for ln in out.split("\n"))


def main():
    cases = list(dict.fromkeys(CASES))
    match = 0
    misses = []
    for c in cases:
        ref = run(REF, ["-a", "bf", c])
        ours = run(OURS, ["-a", "bf", c])
        if ref == ours:
            match += 1
        else:
            misses.append((c, ref, ours))
    print(f"bf probe (assemble): {match}/{len(cases)} match")
    for c, ref, ours in misses:
        print(f"  MISS {c!r}: ref={ref} ours={ours}")
    dm = 0
    dmiss = []
    for h in DECODE:
        ref = strip_addr_prefix(run(REF, ["-a", "bf", "-d", h]))
        ours = strip_addr_prefix(run(OURS, ["-a", "bf", "-d", h]))
        if ref == ours:
            dm += 1
        else:
            dmiss.append((h, ref, ours))
    print(f"bf probe (disassemble, informational): {dm}/{len(DECODE)} match")
    for h, ref, ours in dmiss:
        print(f"  D-MISS {h!r}: ref={ref} ours={ours}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

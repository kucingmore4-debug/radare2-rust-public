#!/usr/bin/env python3
"""Round 34 parity probe: pdp11/lm32/or1k arch vs reference."""
import os, random, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
CASES = []
# pdp11: high-byte sweep x operand-field patterns, two extension words
for hi in range(256):
    for lo in (0x00, 0x3f, 0x15):
        CASES.append(["-a", "pdp11", "-d", f"{lo:02x}{hi:02x}3412"])
for hi in range(0, 256, 7):
    CASES.append(["-a", "pdp11", "-d", f"ff{hi:02x}ffff"])
for h in ["00", "01", "0000", "15000000", "3f3f3412", "ffff3412", "ff7f"]:
    CASES.append(["-a", "pdp11", "-d", h])
# lm32: all 64 opcodes x register/immediate field patterns (big-endian)
for op in range(64):
    for u, v, w, imm in [(0,0,0,0), (1,2,3,0x1234), (29,28,27,0xffff),
                         (31,26,0,0x8000), (14,5,6,7), (11,5,6,2)]:
        word = (op << 26) | (u << 21) | (v << 16) | (w << 11) | imm
        CASES.append(["-a", "lm32", "-d", f"{word:08x}"])
for h in ["00", "0000", "ac000002", "ac000007", "c3a00000", "34000000"]:
    CASES.append(["-a", "lm32", "-d", h])
# or1k: all 64 opcodes x field patterns (little-endian word)
for op in range(64):
    for low in (0, 0x1234567, 0x3ffffff, 0x1555555):
        word = (op << 26) | low
        CASES.append(["-a", "or1k", "-d", word.to_bytes(4, "little").hex()])
# or1k extra-descriptor subfields
for op in (0x05, 0x06, 0x08, 0x2e, 0x2f, 0x31, 0x32, 0x38, 0x39):
    for low in range(0, 0x4000000, 0x111111):
        word = (op << 26) | low
        CASES.append(["-a", "or1k", "-d", word.to_bytes(4, "little").hex()])
for h in ["00", "0000", "0000001c", "ffffffff"]:
    CASES.append(["-a", "or1k", "-d", h])
rng = random.Random(34)
for arch in ("pdp11", "lm32", "or1k"):
    for _ in range(40):
        CASES.append(["-a", arch, "-d", f"{rng.randrange(1 << 32):08x}"])
def main():
    ok = 0
    for args in CASES:
        ref = run([os.path.join(REF, "rasm2")] + args, ENV)
        ours = run([os.path.join(ROOT, "target/release/rasm2")] + args)
        norm = lambda t: re.sub(r"^0x[0-9a-f]+(\s+|$)", "", t, flags=re.M)
        m = norm(ref) == norm(ours); ok += m
        if not m:
            print(f"DIFF {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{len(CASES)}")
    return 0 if ok == len(CASES) else 1
if __name__ == "__main__":
    sys.exit(main())

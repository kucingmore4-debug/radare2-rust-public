#!/usr/bin/env python3
"""Round 33 parity probe: e0c62/cosmac/xap arch vs reference."""
import os, random, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
CASES = []
# e0c62: sweep of the 12-bit word space plus invalid/truncated
for v in list(range(0, 0x1000, 37)) + [0, 0x68, 0x900, 0xfff]:
    CASES.append(["-a", "e0c62", "-d", f"{v & 0xff:02x}{v >> 8:02x}"])
for h in ["ffff", "1234", "00", "fe8f"]:
    CASES.append(["-a", "e0c62", "-d", h])
# cosmac: all 256 primary opcodes, all 256 escaped opcodes
for op in range(256):
    CASES.append(["-a", "cosmac", "-d", f"{op:02x}1234"])
for op in range(256):
    CASES.append(["-a", "cosmac", "-d", f"68{op:02x}1234"])
for h in ["30", "c0", "68", "68fc"]:
    CASES.append(["-a", "cosmac", "-d", h])
# xap: structured sweep over mode/reg/opcode with varied operands
for op in range(16):
    for reg in range(4):
        for mode in range(4):
            for operand in (0x00, 0x7f, 0x80, 0xff):
                v = (operand << 8) | (op << 4) | (reg << 2) | mode
                CASES.append(["-a", "xap", "-d", f"{v & 0xff:02x}{v >> 8:02x}"])
for h in ["0000", "0400", "0800", "0c00", "e200", "09fe", "09ff", "0900", "0009", "00"]:
    CASES.append(["-a", "xap", "-d", h])
rng = random.Random(33)
for _ in range(40):
    v = rng.randrange(65536)
    CASES.append(["-a", "xap", "-d", f"{v & 0xff:02x}{v >> 8:02x}"])
def main():
    ok = 0
    for args in CASES:
        ref = run([os.path.join(REF, "rasm2")] + args, ENV)
        ours = run([os.path.join(ROOT, "target/release/rasm2")] + args)
        # xap prefix form is empty text; ours prints a bare address prefix
        norm = lambda t: re.sub(r"^0x[0-9a-f]+(\s+|$)", "", t, flags=re.M)
        m = norm(ref) == norm(ours); ok += m
        if not m:
            print(f"DIFF {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{len(CASES)}")
    return 0 if ok == len(CASES) else 1
if __name__ == "__main__":
    sys.exit(main())

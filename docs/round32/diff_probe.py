#!/usr/bin/env python3
"""Round 32 parity probe: fslsp/mcs96/mcore arch vs reference."""
import os, random, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
CASES = []
# fslsp: every header/cmd class with full-length payloads
for h in ["0000001001020304", "0000003001020304", "0000000001020304",
          "0000002001020304", "840000800102030405060708090a0b0c",
          "020000800102030405060708090a0b0c", "0000108001020304" + "00" * 128,
          "0000118001020304" + "00" * 128, "3412800102030405",
          "000014800102030405060708", "00002080" + "00" * 80,
          "785634228001020304", "050442800102030405060708090a0b0c",
          "000080800102030405060708090a0b0c", "000081800102030405060708090a0b0c",
          "3412828001020304", "0000848001020304", "000085800102030405060708",
          "00008f8001020304", "0000ff8001020304", "0000998001020304",
          "0102038405060708", "0102038105060708", "010203c005060708",
          "00000010", "00000080010203"]:
    CASES.append(["-a", "fslsp", "-d", h])
# mcs96: all 256 opcodes with register-ish payload, FE forms, branches
for op in range(256):
    CASES.append(["-a", "mcs96", "-d", f"{op:02x}202122232425"])
for op in range(0, 256, 7):
    CASES.append(["-a", "mcs96", "-d", f"fe{op:02x}202122232425"])
for h in ["20ff", "27ff", "d0ff", "dfff", "e7ff7f", "efff7f", "f0", "40", "fe4c"]:
    CASES.append(["-a", "mcs96", "-d", h])
# mcore: structured sweep over the 16-bit space
for v in list(range(0, 65536, 251)) + [0, 1, 0x7f00, 0x70ff, 0xffff, 0x3e00]:
    CASES.append(["-a", "mcore", "-d", f"{v & 0xff:02x}{v >> 8:02x}"])
rng = random.Random(32)
for _ in range(60):
    v = rng.randrange(65536)
    CASES.append(["-a", "mcore", "-d", f"{v & 0xff:02x}{v >> 8:02x}"])
def main():
    ok = 0
    for args in CASES:
        ref = run([os.path.join(REF, "rasm2")] + args, ENV)
        ours = run([os.path.join(ROOT, "target/release/rasm2")] + args)
        norm = lambda t: re.sub(r"^0x[0-9a-f]+\s+", "", t, flags=re.M)
        m = norm(ref) == norm(ours); ok += m
        if not m:
            print(f"DIFF {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{len(CASES)}")
    return 0 if ok == len(CASES) else 1
if __name__ == "__main__":
    sys.exit(main())

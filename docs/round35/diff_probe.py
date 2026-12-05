#!/usr/bin/env python3
"""Round 35 parity probe: msp430/snes/i4004 arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms.
Snes rep/sep operands are 0x00 so the reference M/X session
flags stay clear, matching the stateless decoder.
"""
import os, random, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
def norm(t):
    return [re.sub(r"^0x[0-9a-f]+(\s+|$)", "", line) for line in t.splitlines() if line.strip()]
STREAMS = []
# msp430: every two-op opcode x src/dst/as/ad/bw field patterns,
# each word followed by two extension words; one-op and jump sweeps.
data = bytearray()
for op in range(4, 16):
    for src in (0, 1, 2, 3, 5, 15):
        for dst in (0, 1, 2, 3, 5, 15):
            for as_ in range(4):
                for ad in (0, 1):
                    bw = (op + src + dst + as_ + ad) & 1
                    word = (op << 12) | (src << 8) | (ad << 7) | (bw << 6) | (as_ << 4) | dst
                    data += word.to_bytes(2, "little") + bytes.fromhex("34127856")
STREAMS.append(("msp430", bytes(data)))
data = bytearray()
for hi in range(0x1000, 0x4000, 0x11):
    data += hi.to_bytes(2, "little") + bytes.fromhex("3412")
STREAMS.append(("msp430", bytes(data)))
# snes: every opcode with operand bytes (rep/sep operand zeroed).
data = bytearray()
for op in range(256):
    operand = b"\x00\x00\x00" if op in (0xc2, 0xe2) else bytes([0x34, 0x12, 0xab])
    data.append(op); data += operand
STREAMS.append(("snes", bytes(data)))
data = bytearray()
for op in range(256):
    operand = b"\x00\x00\x00" if op in (0xc2, 0xe2) else bytes([0xfe, 0xff, 0x01])
    data.append(op); data += operand
STREAMS.append(("snes", bytes(data)))
# i4004: every opcode with an operand byte.
data = bytearray()
for op in range(256):
    data += bytes([op, 0x34])
STREAMS.append(("i4004", bytes(data)))
rng = random.Random(35)
for arch in ("msp430", "i4004"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(4096))))
CASES = []
for arch, hexs in [
    ("msp430", ["00", "0000", "0343", "034312", "824d", "824d00", "ff3f", "1c43"]),
    ("snes", ["00", "69", "6934", "a2", "82fe", "ea", "42ab", "e200"]),
    ("i4004", ["00", "01", "20", "40", "7f", "fe", "ff", "2034"]),
]:
    for h in hexs:
        CASES.append(["-a", arch, "-d", h])
def main():
    ok = total = 0
    for arch, data in STREAMS:
        hexs = data.hex()
        ref = norm(run([os.path.join(REF, "rasm2"), "-a", arch, "-d", hexs], ENV))
        ours = norm(run([os.path.join(ROOT, "target/release/rasm2"), "-a", arch, "-d", hexs]))
        total += max(len(ref), len(ours))
        for i in range(max(len(ref), len(ours))):
            r = ref[i] if i < len(ref) else "<missing>"
            o = ours[i] if i < len(ours) else "<missing>"
            ok += r == o
            if r != o and total - ok < 20:
                print(f"DIFF {arch} stream line {i}: ref={r!r} ours={o!r}")
    for args in CASES:
        ref = norm(run([os.path.join(REF, "rasm2")] + args, ENV))
        ours = norm(run([os.path.join(ROOT, "target/release/rasm2")] + args))
        total += 1; ok += ref == ours
        if ref != ours:
            print(f"DIFF {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())

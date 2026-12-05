#!/usr/bin/env python3
"""Round 38 parity probe: ebc/amd29k/cr16 arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms.
"""
import os, random, re, struct, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()
def norm(t):
    return [re.sub(r"^0x[0-9a-f]+(\s+|$)", "", line).rstrip()
            for line in t.splitlines() if line.strip()]
STREAMS = []
# ebc: every opcode/modifier byte with several operand bytes and
# index/immediate tails (incl. all-ones for index field extremes).
for tail in (bytes.fromhex("3412785634127856"), b"\xff" * 16,
             bytes.fromhex("0080ff7f0102030405060708")):
    data = bytearray()
    for op in range(256):
        for b1 in (0x00, 0xff, 0x5a, 0xa5, 0x38, 0xc7):
            data += bytes([op, b1]) + tail
    STREAMS.append(("ebc", bytes(data)))
# amd29k: every opcode with several register/immediate operands.
data = bytearray()
for op in range(256):
    for ops in ((0, 0, 0), (0xff, 0xff, 0xff), (0x80, 0x7f, 0x81),
                (0x40, 0x01, 0x01), (0x12, 0x34, 0x56)):
        data += bytes([op]) + bytes(ops)
STREAMS.append(("amd29k", bytes(data)))
# cr16: every 16-bit word, then every word with a displacement word.
data = bytearray()
for w in range(65536):
    data += struct.pack("<H", w)
STREAMS.append(("cr16", bytes(data)))
for disp in (0xffff, 0x1234, 0x0000):
    data = bytearray()
    for w in range(0, 65536, 7):
        data += struct.pack("<HH", w, disp)
    STREAMS.append(("cr16", bytes(data)))
rng = random.Random(38)
for arch in ("ebc", "amd29k", "cr16"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("ebc", ["00", "ff", "3700", "f700", "e800", "a80102030405060708",
             "2800ffffffffffffffff", "e800ffffffffffffffffffffffffffffffff"]),
    ("amd29k", ["00", "0000", "000000", "ffffffff", "70400101", "a0ffffff"]),
    ("cr16", ["00", "0000", "ffff", "ffff00", "000200", "fe79", "000000"]),
]:
    for h in hexs:
        CASES.append(["-a", arch, "-d", h])
def main():
    ok = total = shown = 0
    for arch, data in STREAMS:
     for chunk in [data[i:i+8192] for i in range(0, len(data), 8192)]:
        hexs = chunk.hex()
        ref = norm(run([os.path.join(REF, "rasm2"), "-a", arch, "-d", hexs], ENV))
        ours = norm(run([os.path.join(ROOT, "target/release/rasm2"), "-a", arch, "-d", hexs]))
        total += max(len(ref), len(ours))
        for i in range(max(len(ref), len(ours))):
            r = ref[i] if i < len(ref) else "<missing>"
            o = ours[i] if i < len(ours) else "<missing>"
            ok += r == o
            if r != o and shown < 20:
                shown += 1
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

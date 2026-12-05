#!/usr/bin/env python3
"""Round 43 parity probe: lanai/vax/s390.gnu arch vs reference.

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
    return [re.sub(r"^0x[0-9a-f]+  ", "", line).rstrip()
            for line in t.splitlines() if line.strip()]
STREAMS = []
# lanai: every high halfword with three low-halfword tails.
for tail in (0x1234, 0xffff, 0x0000):
    data = bytearray()
    for hi in range(65536):
        data += struct.pack(">HH", hi, tail)
    STREAMS.append(("lanai", bytes(data)))
# vax: every opcode byte with several operand tails, plus the
# two-byte opcode space (low byte first) with a tail. Tails use
# one/two-byte operand modes only: the reference plugin copies
# at most 8 bytes, and a multi-byte operand fetch crossing that
# buffer prints uninitialized stack bytes, which no port can
# reproduce; those forms are covered by the in-buffer cases.
for tail in (bytes.fromhex("5051525354555657"), bytes(15),
             bytes.fromhex("8081828384858687"),
             bytes.fromhex("405060708090a0b0")):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("vax", bytes(data)))
data = bytearray()
for hi in range(256):
    data += bytes([0xff, hi]) + bytes.fromhex("50515253")
    data += bytes([0xfd, hi]) + bytes.fromhex("50515253")
STREAMS.append(("vax", bytes(data)))
# s390.gnu: every major opcode byte in 6-byte slots with tails.
for tail in (bytes.fromhex("123456789a"), b"\xff" * 5, bytes(5),
             bytes.fromhex("f0f0f0f0f0")):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("s390.gnu", bytes(data)))
rng = random.Random(43)
for arch in ("lanai", "s390.gnu"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(32768))))
# vax random stream over one-byte operand modes (see above).
safe = [b for b in range(256) if b & 0xf0 in (0x00, 0x10, 0x20, 0x30, 0x50, 0x60, 0x70)]
STREAMS.append(("vax", bytes(rng.choice(safe) for _ in range(32768))))
CASES = []
for arch, hexs in [
    ("lanai", ["00", "0000", "ff", "ffff", "ffffffff", "e0000004"]),
    ("vax", ["00", "ff", "ffff", "08", "088f01020304",
              "0a8f010203048f010203048f010203048f010203048f010203048f01020304"]),
    ("s390.gnu", ["00", "0700", "070000000000", "000000000000",
                  "a7f400010000", "ffffffffffff"]),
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
            if r != o and shown < 30:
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

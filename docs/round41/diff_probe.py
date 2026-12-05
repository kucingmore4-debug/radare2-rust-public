#!/usr/bin/env python3
"""Round 41 parity probe: dalvik/stm8/h8300 arch vs reference.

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
# dalvik: every opcode with several operand tails.
for tail in (bytes.fromhex("34127856"), b"\xff" * 9, bytes(9), bytes.fromhex("7f01fe80ff7f0080")):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("dalvik", bytes(data)))
# stm8: every main opcode and every prefix-table slot.
for tail in (bytes.fromhex("34127856"), b"\xff" * 4, bytes(4)):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("stm8", bytes(data)))
    for prefix in (0x72, 0x90, 0x91, 0x92):
        data = bytearray()
        for op in range(256):
            data += bytes([prefix, op]) + tail
        STREAMS.append(("stm8", bytes(data)))
# h8300: every opcode pair with two tails.
for tail in (bytes.fromhex("3412"), b"\xff\xff", bytes(2)):
    data = bytearray()
    for op in range(256):
        for x in range(0, 256, 17):
            data += bytes([op, x]) + tail
    STREAMS.append(("h8300", bytes(data)))
rng = random.Random(41)
for arch in ("dalvik", "stm8", "h8300"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("dalvik", ["00", "0000", "0001", "0001000000000000", "0002", "00020000",
                "0003", "7200", "7300", "ff", "ffff", "1800", "180034120000"]),
    ("stm8", ["00", "05", "72", "7200", "90", "9000", "91", "9160", "92", "9230", "ff"]),
    ("h8300", ["00", "0000", "7c00", "7900", "7b00", "7d600000", "ffff", "52"]),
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

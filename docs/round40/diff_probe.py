#!/usr/bin/env python3
"""Round 40 parity probe: 8051/pic/rsp arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms.
Default cpus: pic baseline.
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
# 8051: every opcode with several operand tails.
for tail in (bytes.fromhex("3412"), b"\xff\xff", bytes.fromhex("0080"), bytes.fromhex("7f01")):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("8051", bytes(data)))
# pic: every 16-bit word (baseline decode, size always 2).
STREAMS.append(("pic", b"".join(struct.pack("<H", w) for w in range(65536))))
# rsp: every escape-table slot with several operand patterns.
for pat in (0, 0xffffffff, 0x12345678, 0x7fffffff, 0x80000000, 0x03e0f83f):
    data = bytearray()
    for top in range(128):
        for low in range(0, 64, 7):
            iw = (top << 25) | (pat & 0x1ffffff) | low
            data += struct.pack("<I", iw)
    STREAMS.append(("rsp", bytes(data)))
for op in range(64):
    data = bytearray()
    for f in (0, 1, 0x12345, 0x3ffffff):
        data += struct.pack("<I", (op << 26) | f)
    STREAMS.append(("rsp", bytes(data)))
rng = random.Random(40)
for arch in ("8051", "pic", "rsp"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("8051", ["00", "02", "0200", "021234", "a5", "85", "8512", "ffffffff"]),
    ("pic", ["00", "0000", "ffff", "00ff", "ff0f", "1c07", "ffffffff"]),
    ("rsp", ["00", "0000", "000000", "00000000", "ffffffff", "0200"]),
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

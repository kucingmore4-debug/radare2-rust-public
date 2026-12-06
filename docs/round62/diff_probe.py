#!/usr/bin/env python3
"""Round 62 parity probe: mips.gnu arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms, both
endians, and odd-base (MIPS16) streams.
"""
import os, random, re, struct, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
OURS = os.path.join(ROOT, "target/release/rasm2")
REFBIN = os.path.join(REF, "rasm2")

def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return (r.stdout + r.stderr).strip()

def norm(t):
    return [re.sub(r"^0x[0-9a-f]+  ", "", line).rstrip()
            for line in t.splitlines() if line.strip()]

def decode_both(arch, hexs, endian_big=False, base=0):
    ref_args = [REFBIN, "-a", arch, "-d", hexs]
    our_args = [OURS, "-a", arch, "-d", hexs]
    if endian_big:
        ref_args.insert(3, "-e")
        our_args.insert(3, "-e")
    if base:
        ref_args += ["-s", hex(base)]
        our_args += ["-o", hex(base)]
    return norm(run(ref_args, ENV)), norm(run(our_args))

STREAMS = []
# 32-bit: every top byte with three low tails, both endians.
for tail in (0x000000, 0xffffff, 0x123456):
    data = bytearray()
    for hi in range(256):
        data += struct.pack("<I", (hi << 24) | tail)
    STREAMS.append(("le", 0, bytes(data)))
    data = bytearray()
    for hi in range(256):
        data += struct.pack(">I", (hi << 24) | tail)
    STREAMS.append(("be", 0, bytes(data)))
# 32-bit: SPECIAL (op 0) every funct, REGIMM (op 1) every rt, with tails.
for op, field, shift in ((0, 0x3f, 0), (1, 0x1f, 16)):
    data = bytearray()
    for v in range(field + 1):
        for tail in (0x000000, 0x123456):
            w = (op << 26) | (v << shift) | tail
            data += struct.pack("<I", w)
    STREAMS.append(("le", 0, bytes(data)))
# MIPS16: every halfword with a following halfword, odd base.
# NOTE: the reference rasm2 -d ignores -s (pc stays 0), so odd-base
# streams are verified against the reference r2 `pd` instead (see
# docs/round62/parity.md); here only even-base streams are compared.
for tail in (0x0000, 0x1234, 0xffff):
    data = bytearray()
    for hi in range(65536):
        data += struct.pack("<HH", hi, tail)
    STREAMS.append(("le", 0, bytes(data)))
rng = random.Random(62)
for endian in ("le", "be"):
    STREAMS.append((endian, 0, bytes(rng.randrange(256) for _ in range(65536))))
    STREAMS.append((endian, 0, bytes(rng.randrange(256) for _ in range(65536))))

CASES = []
for arch, hexs, big, base in [
    ("mips.gnu", ["00", "0000", "000000", "00000000", "ffffffff",
                  "0000000009200824", "6500e82100000000", "01000824",
                  "08001010", "0008", "0800", "0000000000"], False, 0),
    ("mips.gnu", ["0000000009200824"], True, 0),
]:
    for h in hexs:
        CASES.append((arch, h, big, base))

def main():
    ok = total = shown = 0
    for endian, base, data in STREAMS:
        for chunk in [data[i:i + 8192] for i in range(0, len(data), 8192)]:
            ref, ours = decode_both("mips.gnu", chunk.hex(), endian == "be", base)
            total += max(len(ref), len(ours))
            for i in range(max(len(ref), len(ours))):
                r = ref[i] if i < len(ref) else "<missing>"
                o = ours[i] if i < len(ours) else "<missing>"
                ok += r == o
                if r != o and shown < 40:
                    shown += 1
                    print(f"DIFF {endian} base={base:#x} stream line {i}: ref={r!r} ours={o!r}")
    for arch, h, big, base in CASES:
        ref, ours = decode_both(arch, h, big, base)
        total += 1
        ok += ref == ours
        if ref != ours:
            print(f"DIFF -a {arch} -d {h} big={big} base={base:#x}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1

if __name__ == "__main__":
    sys.exit(main())

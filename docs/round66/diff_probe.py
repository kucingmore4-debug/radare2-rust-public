#!/usr/bin/env python3
"""Round 66 parity probe: arc arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms, both
endians, bits 32 (ARCTangent) and 16 (ARCompact), and cpus
arc600/arc700/default. The reference rasm2 -d ignores -s (pc stays
0), so all streams run at base 0.
"""
import os, random, re, struct, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
OURS = os.path.join(ROOT, "target/release/rasm2")
REFBIN = os.path.join(REF, "rasm2")

def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    # Strip only newlines: a blank instruction prints as a line of
    # spaces, and stripping those would hide the address prefix the
    # normalizer removes below.
    return (r.stdout + r.stderr).rstrip("\n")

def norm(t):
    # Strip the address prefix first, then drop empty lines: a blank
    # instruction normalizes to "" on both sides.
    out = []
    for line in t.splitlines():
        line = re.sub(r"^0x[0-9a-f]+  ", "", line).rstrip()
        if line.strip():
            out.append(line)
    return out

def decode_both(hexs, endian_big=False, bits=32, cpu=None):
    # NOTE: -c must precede -d: options after the hex argument are
    # ignored by the reference rasm2 (and would silently change the
    # cpu/mach used for the whole stream).
    ref_args = [REFBIN, "-a", "arc", "-b", str(bits)]
    our_args = [OURS, "-a", "arc", "-b", str(bits)]
    if cpu:
        ref_args += ["-c", cpu]
        our_args += ["-c", cpu]
    if endian_big:
        ref_args += ["-e"]
        our_args += ["-e"]
    ref_args += ["-d", hexs]
    our_args += ["-d", hexs]
    return norm(run(ref_args, ENV)), norm(run(our_args))

STREAMS = []
# 16-bit words: every halfword with a following halfword tail, LE and BE.
for tail in (0x0000, 0x1234, 0xffff):
    data = bytearray()
    for hi in range(65536):
        data += struct.pack("<HH", hi, tail)
    STREAMS.append(("le", 32, None, bytes(data)))
    data = bytearray()
    for hi in range(65536):
        data += struct.pack(">HH", hi, tail)
    STREAMS.append(("be", 32, None, bytes(data)))
# 32-bit words: every top byte with three low tails, LE and BE.
for tail in (0x000000, 0xffffff, 0x123456):
    data = bytearray()
    for hi in range(256):
        data += struct.pack("<I", (hi << 24) | tail)
    STREAMS.append(("le", 32, None, bytes(data)))
    data = bytearray()
    for hi in range(256):
        data += struct.pack(">I", (hi << 24) | tail)
    STREAMS.append(("be", 32, None, bytes(data)))
# Random streams, both endians.
rng = random.Random(66)
for endian in ("le", "be"):
    STREAMS.append((endian, 32, None, bytes(rng.randrange(256) for _ in range(65536))))
    STREAMS.append((endian, 32, None, bytes(rng.randrange(256) for _ in range(65536))))
# CPU variants on the 16-bit-word stream (mach 6/7 length rules + isa mask).
for cpu in ("arc600", "arc700"):
    data = bytearray()
    for hi in range(65536):
        data += struct.pack("<HH", hi, 0x1234)
    STREAMS.append(("le", 32, cpu, bytes(data)))
# Bits 16 (ARCompact): every halfword with a tail, LE and BE.
for tail in (0x0000, 0x1234):
    data = bytearray()
    for hi in range(65536):
        data += struct.pack("<HH", hi, tail)
    STREAMS.append(("le", 16, None, bytes(data)))
    data = bytearray()
    for hi in range(65536):
        data += struct.pack(">HH", hi, tail)
    STREAMS.append(("be", 16, None, bytes(data)))
rng16 = random.Random(1666)
for endian in ("le", "be"):
    STREAMS.append((endian, 16, None, bytes(rng16.randrange(256) for _ in range(65536))))

CASES = []
for h in ["00", "0000", "000000", "00000000", "ffffffff", "781100", "78110040",
          "ffff0040", "ffff0000", "0000000000000000", "7811004000000000",
          "000000000000", "ffffffffffffffff", "80000000", "40000000", "20000000"]:
    CASES.append((h, False, 32, None))
for h in ["00000000", "ffffffff", "78110040"]:
    CASES.append((h, True, 32, None))
for h in ["0000", "ffff", "00000000", "ffffffff", "00", "1234"]:
    CASES.append((h, False, 16, None))
for cpu in ("arc600", "arc700", "nps400", "hs38"):
    CASES.append(("78110040", False, 32, cpu))
    CASES.append(("00000000", False, 32, cpu))
# bits 16: trap0 (mach 7) vs swi (other machs); encoding 2f223f00.
for cpu in ("arc700", "arc600", "nps400", None):
    CASES.append(("2f223f00", False, 16, cpu))
    CASES.append(("2f223f00ffffffff", False, 16, cpu))

def main():
    ok = total = shown = 0
    for endian, bits, cpu, data in STREAMS:
        for chunk in [data[i:i + 8192] for i in range(0, len(data), 8192)]:
            ref, ours = decode_both(chunk.hex(), endian == "be", bits, cpu)
            total += max(len(ref), len(ours))
            for i in range(max(len(ref), len(ours))):
                r = ref[i] if i < len(ref) else "<missing>"
                o = ours[i] if i < len(ours) else "<missing>"
                ok += r == o
                if r != o and shown < 40:
                    shown += 1
                    print(f"DIFF {endian} bits={bits} cpu={cpu} stream line {i}: ref={r!r} ours={o!r}")
    for h, big, bits, cpu in CASES:
        ref, ours = decode_both(h, big, bits, cpu)
        total += 1
        ok += ref == ours
        if ref != ours:
            print(f"DIFF -a arc -b {bits} -d {h} big={big} cpu={cpu}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1

if __name__ == "__main__":
    sys.exit(main())

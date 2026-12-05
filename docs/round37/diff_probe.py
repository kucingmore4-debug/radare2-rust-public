#!/usr/bin/env python3
"""Round 37 parity probe: dis/cil/pickle arch vs reference.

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
# dis: every opcode with several address modes and operand forms.
data = bytearray()
for op in range(256):
    for mode in (0x3f, 0x00, 0x01, 0x7f, 0xff, 0x28, 0x12, 0x5a):
        data += bytes([op, mode, 0x01, 0x42, 0x9f, 0x10, 0xe0, 0x02, 0x03, 0x04, 0x7f])
STREAMS.append(("dis", bytes(data)))
data = bytearray()
for mode in range(256):
    data += bytes([0x2a, mode]) + bytes.fromhex("0102030405060708090a0b0c")
STREAMS.append(("dis", bytes(data)))
# cil: every opcode and fe opcode with operand bytes, switch counts.
data = bytearray()
for op in range(256):
    data += bytes([op]) + bytes.fromhex("3412785634127856")
STREAMS.append(("cil", bytes(data)))
data = bytearray()
for op2 in range(256):
    data += bytes([0xfe, op2]) + bytes.fromhex("34127856")
STREAMS.append(("cil", bytes(data)))
data = bytearray()
for count in (0, 1, 2, 5, 14, 15, 20):
    data += b"\x45" + struct.pack("<I", count) + b"\xfe\xff\xff\xff" * count + b"\x00"
STREAMS.append(("cil", bytes(data)))
for raw in (0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc00000, 0x00000001):
    STREAMS.append(("cil", b"\x22" + struct.pack("<I", raw)))
    STREAMS.append(("cil", b"\x23" + struct.pack("<Q", raw << 32)))
# pickle: every opcode byte with plausible argument bytes.
data = bytearray()
for op in range(256):
    data += bytes([op]) + b"1\n2\n"
STREAMS.append(("pickle", bytes(data)))
cases = [
    b"\x80\x04\x95\x08\x00\x00\x00\x00\x00\x00\x00\x8c\x03abc\x94.",
    b"(dp0\nS'key'\np1\nI42\ns.",
    b"cmod\nname\n)R.",
    b"J\xff\xff\xff\xffK\x05M\x34\x12G?\xf8\x00\x00\x00\x00\x00\x00",
    b"\x8a\x02\xff\x7f\x8a\x01\x80\x8a\x00\x8b\x09\x00\x00\x00" + b"\x01" * 9,
    b"C\x03a\x00bX\x05\x00\x00\x00helloT\x03\x00\x00\x00abc",
    b"\x8c\xc8" + b"A" * 200 + b".",
    b"X" + struct.pack("<I", 300) + b"B" * 300 + b".",
    b"I" + b"1" * 200 + b"\n.",
    b"T\xff\xff\xff\xffABCD",
    b"T\xfe\xff\xff\xffABC",
    b"T\xff\xff\xff\x7f.",
    b"\x8d\xff\xff\xff\xff\xff\xff\xff\xffABCD",
    b"\x8d\x00\x00\x00\x00\x01\x00\x00\x00",
    b"\x8b\xff\xff\xff\xff",
    b"\x8b\xff\xff\xff\x7f",
    b"S'hi'\n.Sx.S'hi'x\n.",
    b"G\x01.J\x01.T\x01\x00.",
    b"c a\nb\nca b\nc\ncmod\nna me\n",
    b"F1.5\nF\xff\nI\x01\nI\x7f\n",
    b"U\x05ab.",
    bytes(range(256)),
]
for c in cases:
    STREAMS.append(("pickle", c))
rng = random.Random(37)
for arch in ("dis", "cil", "pickle"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(8192))))
    # printable-heavy stream exercises pickle line/string handlers
    STREAMS.append((arch, bytes(rng.choice(b"abcXYZ012 \n'().cIgSpq") for _ in range(4096))))
CASES = []
for arch, hexs in [
    ("dis", ["00", "003f", "af3f", "007fa000", "00280102", "00ff010203"]),
    ("cil", ["fe", "fe08", "24", "22", "4501000000", "dd01000000", "deff"]),
    ("pickle", ["53", "5327", "4a", "47", "8a", "8b01", "5a", "8c01", "5400000000"]),
]:
    for h in hexs:
        CASES.append(["-a", arch, "-d", h])
def main():
    ok = total = 0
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

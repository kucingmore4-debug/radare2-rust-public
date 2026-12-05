#!/usr/bin/env python3
"""Round 39 parity probe: ptx/lua/s1c88 arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms.
Default cpus: ptx sm_86, lua 5.3.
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
# ptx: every opcode byte (at offset 14) with several operand
# patterns incl. predicate bits and rz (255) registers.
for pat in (bytes(16), b"\xff" * 16,
            bytes.fromhex("34127856341278563412785634127856"),
            bytes.fromhex("ffffffffffffffffffff0fffffffffff")):
    data = bytearray()
    for op in range(256):
        insn = bytearray(pat)
        insn[14] = op
        data += insn
    STREAMS.append(("ptx", bytes(data)))
for pred in range(16):
    data = bytearray()
    for op in range(0, 256, 3):
        insn = bytearray(bytes.fromhex("0102030405060708090a0b0c0d0e0f10"))
        insn[10] = pred
        insn[14] = op
        data += insn
    STREAMS.append(("ptx", bytes(data)))
# lua: every 6-bit code with several operand words, each also
# followed by an extraarg word (pair forms) and by a move.
for ops in (0, 0xffffffc0, 0x5a5a5a80, 0x123456c0, 0x80000040):
    data = bytearray()
    for code in range(64):
        data += struct.pack("<I", code | ops)
    STREAMS.append(("lua", bytes(data)))
    data = bytearray()
    for code in range(64):
        data += struct.pack("<II", code | ops, 46 | 0x123456c0)
        data += struct.pack("<II", code | ops, 0)
    STREAMS.append(("lua", bytes(data)))
# s1c88: every opcode in all three tables with operand bytes.
for tail in (bytes.fromhex("341278"), b"\xff\xff\xff", bytes.fromhex("00807f")):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("s1c88", bytes(data)))
    for prefix in (0xce, 0xcf):
        data = bytearray()
        for op in range(256):
            data += bytes([prefix, op]) + tail[:2]
        STREAMS.append(("s1c88", bytes(data)))
rng = random.Random(39)
for arch in ("ptx", "lua", "s1c88"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("ptx", ["00", "000000000000000000000000000000",
             "ffffffffffffffffffffffffffffffff",
             "00000000000000000000000000000100"]),
    ("lua", ["00", "000000", "ffffffff", "2e000000", "00000000",
             "020000002e000000", "02000000", "ffffffff00000000"]),
    ("s1c88", ["00", "ce", "cf", "02", "ce02", "f6", "02010203"]),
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

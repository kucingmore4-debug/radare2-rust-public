#!/usr/bin/env python3
"""Round 36 parity probe: v810/nios2/lh5801 arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught) plus per-case truncated forms.
Lines are right-stripped: v810 operand-less forms print with a
trailing space in the reference (`reti `), which our
mnemonic/operands split does not reproduce.
"""
import os, random, re, subprocess, sys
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
# v810: every opcode x reg/imm field patterns, each word followed
# by an extension word; every first word in sequence; ext subops.
data = bytearray()
for op in range(64):
    for reg2 in (0, 1, 17, 31):
        for reg1 in (0, 1, 8, 16, 24, 31):
            word = (op << 10) | (reg2 << 5) | reg1
            data += word.to_bytes(2, "little") + bytes.fromhex("3412")
STREAMS.append(("v810", bytes(data)))
data = bytearray()
for word in range(65536):
    data += word.to_bytes(2, "little")
STREAMS.append(("v810", bytes(data)))
data = bytearray()
for subop in range(64):
    for reg2 in (0, 31):
        word1 = (0x3e << 10) | (reg2 << 5) | 7
        word2 = (subop << 10) | 0x123
        data += word1.to_bytes(2, "little") + word2.to_bytes(2, "little")
STREAMS.append(("v810", bytes(data)))
# nios2: every major opcode and opx with field patterns, the
# exact-match forms and perturbations, pseudo-op patterns.
def nios(s, t, d, imm, op):
    return ((s << 27) | (t << 22) | (d << 17) | (imm << 6) | op).to_bytes(4, "little")
data = bytearray()
for op in range(64):
    for s, t, d, imm in [(0,0,0,0),(5,9,17,0x1234),(31,30,29,0xffff),
                         (0,9,17,0x8001),(5,0,0,0x7fff),(1,2,3,0x20)]:
        data += nios(s, t, d, imm, op)
STREAMS.append(("nios2", bytes(data)))
data = bytearray()
for opx in range(64):
    for s, t, d, imm5 in [(0,0,0,0),(5,9,17,3),(31,0,29,31),(0,0,0,17)]:
        word = (s << 27) | (t << 22) | (d << 17) | (opx << 11) | (imm5 << 6) | 58
        data += word.to_bytes(4, "little")
STREAMS.append(("nios2", bytes(data)))
data = bytearray()
for word in [0x0001883a, 0xf000483a, 0xf800283a, 0xef80083a, 0x0000203a,
             0x003da03a, 0x003b683a, 0x00000032, 0x00004032, 0x00008032,
             0x0000c032, 0x00010032, 0xffffffff, 0x0000003f]:
    for delta in (0, 1, 0x40, 0x8000, 0x10000000):
        data += (word ^ delta).to_bytes(4, "little")
STREAMS.append(("nios2", bytes(data)))
# lh5801: every opcode byte with and without the fd prefix.
for prefix in (b"", b"\xfd"):
    data = bytearray()
    for op in range(256):
        data += prefix + bytes([op, 0x34, 0x12, 0xab])
    STREAMS.append(("lh5801", bytes(data)))
rng = random.Random(36)
for arch in ("v810", "nios2", "lh5801"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(8192))))
CASES = []
for arch, hexs in [
    ("v810", ["00", "0000", "00a0", "00a034", "00a03412", "ffff", "0066",
              "00f8", "1bff", "00fc3412"]),
    ("nios2", ["00", "0000", "000000", "00000000", "ffffffff", "06000000",
               "3a880000", "3a000000"]),
    ("lh5801", ["fd", "b3", "b334", "a3", "a334", "ef3412", "ff", "00",
                "fd40", "aa3412", "fdaa", "c0", "f6"]),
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

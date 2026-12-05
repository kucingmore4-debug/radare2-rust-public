#!/usr/bin/env python3
"""Round 46 parity probe: sh/loongarch/sbpf vs reference.

sh: every 16-bit word, both endians. loongarch: random streams plus
structured top-nibble streams, both endians (word is always LE).
sbpf: every opcode under several field combinations (16-byte slots
so lddw stays aligned), random streams, both endians. Truncated
tails for all three.
"""
import os, random, re, subprocess, sys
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
# sh exhaustive
allwords = b"".join(w.to_bytes(2, "little") for w in range(65536))
STREAMS.append((["-a", "sh"], allwords))
STREAMS.append((["-a", "sh", "-e"], allwords))
STREAMS.append((["-a", "sh.cs"], allwords[:16384]))
rng = random.Random(46)
for endian in ([], ["-e"]):
    STREAMS.append((["-a", "loongarch"] + endian,
                    bytes(rng.randrange(256) for _ in range(65536))))
    # structured: every top nibble with random low bits
    data = b"".join(((top << 28) | rng.randrange(1 << 28)).to_bytes(4, "little")
                    for top in range(16) for _ in range(1024))
    STREAMS.append((["-a", "loongarch"] + endian, data))
    STREAMS.append((["-a", "sbpf"] + endian,
                    bytes(rng.randrange(256) for _ in range(32768))))
for fields in [(0x21, 0xfc, 0xff, 0x78, 0x56, 0x34, 0x12),
               (0x00, 0, 0, 0, 0, 0, 0),
               (0xff, 0x7f, 0x00, 0xff, 0xff, 0xff, 0xff),
               (0xa9, 0x00, 0x80, 0x10, 0, 0, 0),
               (0x55, 0x01, 0x00, 0x40, 0, 0, 0)]:
    data = b"".join(bytes([op]) + bytes(fields) +
                    bytes([0, 0x34, 0x12, 0, 0x78, 0x56, 0x34, 0x12])
                    for op in range(256))
    STREAMS.append((["-a", "sbpf"], data))
    STREAMS.append((["-a", "sbpf", "-e"], data))
CASES = []
for arch in ("sh", "sh.cs", "loongarch", "sbpf"):
    for endian in ([], ["-e"]):
        for h in ("00", "0001", "0900", "0009", "0010", "00000000",
                  "ffffffff", "0701000040000000", "8d00000005000000",
                  "18010000010000000000000002000000"):
            CASES.append(["-a", arch] + endian + ["-d", h])
def main():
    ok = total = shown = 0
    for args, data in STREAMS:
        for i in range(0, len(data), 8192):
            hexs = data[i:i + 8192].hex()
            ref = norm(run([os.path.join(REF, "rasm2")] + args + ["-d", hexs], ENV))
            ours = norm(run([os.path.join(ROOT, "target/release/rasm2")] + args + ["-d", hexs]))
            total += max(len(ref), len(ours))
            for j in range(max(len(ref), len(ours))):
                r = ref[j] if j < len(ref) else "<missing>"
                o = ours[j] if j < len(ours) else "<missing>"
                ok += r == o
                if r != o and shown < 40:
                    shown += 1
                    print(f"DIFF {' '.join(args)} chunk {i} line {j}: ref={r!r} ours={o!r}")
    for args in CASES:
        ref = norm(run([os.path.join(REF, "rasm2")] + args, ENV))
        ours = norm(run([os.path.join(ROOT, "target/release/rasm2")] + args))
        total += 1
        ok += ref == ours
        if ref != ours:
            print(f"DIFF {' '.join(args)}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())

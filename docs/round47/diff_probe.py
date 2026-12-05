#!/usr/bin/env python3
"""Round 47 parity probe: cris/v850/nds32 vs reference.

cris: every 16-bit word (with a fixed tail so the <4-byte gate and
immediate operands are exercised), both endians, plus random
streams. v850: every 16-bit word with a fixed tail, random streams,
both endians. nds32: every 16-bit word, random streams, both
endians. Truncated tails for all three.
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
# cris exhaustive: word + tail bytes (advance is 2/4/6 by first byte,
# so alignment drifts; the stream still covers every word at some
# offset in each chunk run because chunks restart every 8192 bytes)
tail = bytes([0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a])
allwords = b"".join(w.to_bytes(2, "little") + tail for w in range(65536))
STREAMS.append((["-a", "cris"], allwords))
STREAMS.append((["-a", "cris", "-e"], allwords[:262144]))
# v850 exhaustive words with tail
STREAMS.append((["-a", "v850"], allwords))
STREAMS.append((["-a", "v850", "-e"], allwords[:262144]))
# nds32 exhaustive 16-bit words (big-endian read; high bit selects
# 16-bit form, otherwise 32-bit form consumes the next word)
words_be = b"".join(w.to_bytes(2, "big") for w in range(65536))
STREAMS.append((["-a", "nds32"], words_be))
STREAMS.append((["-a", "nds32", "-e"], words_be[:65536]))
rng = random.Random(47)
for arch in ("cris", "v850", "nds32"):
    for endian in ([], ["-e"]):
        STREAMS.append((["-a", arch] + endian,
                        bytes(rng.randrange(256) for _ in range(65536))))
CASES = []
for arch in ("cris", "v850", "nds32"):
    for endian in ([], ["-e"]):
        for h in ("00", "ff", "0000", "ffff", "000000", "ffffffff",
                  "3f", "3f00", "3f0000", "3f000000", "6f0000000000",
                  "bf0000000000", "8000", "12345678", "0701000040000000",
                  "ffffffffffffffff", "0001020304050607"):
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

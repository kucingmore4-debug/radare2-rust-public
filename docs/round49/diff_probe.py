#!/usr/bin/env python3
"""Round 49 parity probe: m68k.gnu/tricore vs reference.

m68k.gnu: every 16-bit first word under several second-word
patterns (the plugin only serves the first four bytes). tricore:
every 16-bit word. Plus random streams, both endians (config
endian is ignored by both plugins), truncated tails.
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
rng = random.Random(49)
for endian in ([], ["-e"]):
    STREAMS.append((["-a", "m68k.gnu"] + endian,
                    bytes(rng.randrange(256) for _ in range(131072))))
for hi in (0x0000, 0xffff, 0x1234, 0x8001):
    STREAMS.append((["-a", "m68k.gnu"],
                    b"".join((w << 16 | hi).to_bytes(4, "big")
                             for w in range(65536))))
for endian in ([], ["-e"]):
    STREAMS.append((["-a", "tricore"] + endian,
                    bytes(rng.randrange(256) for _ in range(131072))))
STREAMS.append((["-a", "tricore"],
                b"".join(w.to_bytes(2, "little") for w in range(65536))))
STREAMS.append((["-a", "tricore"],
                b"".join((w | 0xffff0000).to_bytes(4, "little")
                         for w in range(0, 65536, 2))))
CASES = []
for endian in ([], ["-e"]):
    for h in ("00", "ff", "4e", "4e71", "ffff", "ffffff", "6000",
              "60004e71", "06800001", "203c12345678", "1234",
              "0000000000000000", "ffffffffffffffff"):
        CASES.append(["-a", "m68k.gnu"] + endian + ["-d", h])
    for h in ("00", "ff", "0000", "ffff", "ffffffff", "0000ffffffff0100"):
        CASES.append(["-a", "tricore"] + endian + ["-d", h])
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

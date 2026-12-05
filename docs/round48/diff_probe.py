#!/usr/bin/env python3
"""Round 48 parity probe: kvx/pyc vs reference.

kvx reference side uses r2 pDj (rasm2 advances 2 bytes past a
failed kvx bundle decode, unlike r2 pd; the decoder follows pd).

kvx: random 256 KiB streams (bundle/parallel-bit paths), every
16-bit low word with fixed high bytes, both endians (plugin ignores
config endian), truncated tails. pyc: random stream + cases (decode
returns false without a pyc bin object, one-byte invalid).
"""
import json, os, random, re, subprocess, sys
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
rng = random.Random(48)
for endian in ([], ["-e"]):
    STREAMS.append((["-a", "kvx"] + endian,
                    bytes(rng.randrange(256) for _ in range(262144))))
# every low 16-bit word, high half fixed patterns (steering varies)
for hi in (0x6400, 0x0000, 0xff7f, 0x2000):
    STREAMS.append((["-a", "kvx"],
                    b"".join((w | (hi << 16)).to_bytes(4, "little")
                             for w in range(65536))))
STREAMS.append((["-a", "pyc"], bytes(rng.randrange(256) for _ in range(65536))))
STREAMS.append((["-a", "pyc", "-e"], bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch in ("kvx", "pyc"):
    for endian in ([], ["-e"]):
        for h in ("00", "ff", "0000", "ffff", "000000", "ffffffff",
                  "00000000", "00000064", "ffffff7f", "0000008000000000",
                  "0102030405060708", "ffffffffffffffffffffffffffffffff"):
            CASES.append(["-a", arch] + endian + ["-d", h])
def main():
    ok = total = shown = 0
    for args, data in STREAMS:
        for i in range(0, len(data), 8192):
            hexs = data[i:i + 8192].hex()
            if "kvx" in args:
                out = run([os.path.join(REF, "r2"), "-q", "-c",
                           f"e asm.arch=kvx; e asm.bits=64; e scr.color=0; "
                           f"wx {hexs}; pD {len(hexs)//2} @ 0",
                           f"malloc://{len(hexs)//2}"], ENV)
                ref = [m.group(1).rstrip() for m in
                       (re.search(r"0x[0-9a-f]+\s+[0-9a-f.]+\s+(.*)$", line)
                        for line in out.splitlines()) if m]
            else:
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

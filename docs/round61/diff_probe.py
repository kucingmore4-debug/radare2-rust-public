#!/usr/bin/env python3
"""Round 61 parity probe: xtensa vs reference 6.2.7.

Covers the whole decoder: every 16-bit word (narrow forms and
length-3 truncation), every (byte0, byte1) pair under several byte2
values and every (byte1, byte2) pair under several byte0 values
(24-bit forms), random 3-byte and 8-byte FLIX streams, truncated
tails, the byte-3-dropped FLIX quirk, both endians (decode is
endian-independent), and a non-zero base address (PC-relative
targets). Compare `rasm2 -a xtensa -d` lines, address-stripped.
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
# S1: every 16-bit word, little-endian byte order.
STREAMS.append((["-a", "xtensa"],
                b"".join(w.to_bytes(2, "little") for w in range(65536))))
# S2: every (b0, b1) pair under several b2 values (24-bit forms).
for b2 in (0x00, 0xff, 0x55, 0xaa, 0x12):
    STREAMS.append((["-a", "xtensa"],
                    b"".join(bytes([b0, b1, b2])
                             for b0 in range(256) for b1 in range(256))))
# S3: every (b1, b2) pair under several b0 values.
for b0 in (0x00, 0x36, 0xff, 0x0e, 0x0f, 0x46, 0x86):
    STREAMS.append((["-a", "xtensa"],
                    b"".join(bytes([b0, b1, b2])
                             for b1 in range(256) for b2 in range(256))))
# S4: random 3-byte stream.
rng = random.Random(61)
STREAMS.append((["-a", "xtensa"],
                bytes(rng.randrange(256) for _ in range(3 * 131072))))
# S5: random 8-byte FLIX stream (first byte low nibble forced e/f).
flix = bytearray(rng.randrange(256) for _ in range(8 * 65536))
for i in range(0, len(flix), 8):
    flix[i] = (flix[i] & 0xf0) | rng.choice((0xe, 0xf))
STREAMS.append((["-a", "xtensa"], bytes(flix)))
# S6: same as S4 but big-endian flag (decode must not change).
STREAMS.append((["-a", "xtensa", "-e"],
                bytes(rng.randrange(256) for _ in range(3 * 65536))))
CASES = []
for h in ("00", "0000", "000000", "3641", "364100", "8d", "8d00",
          "0e00", "0e000000000000", "0e00000000000000", "ffffffff",
          "ffffffffffffffff", "0e0000ff00000000", "0e000000000000ff",
          "010000", "100000", "000100", "001000", "000001",
          "460100", "560100", "660100", "b60100", "020000", "030000"):
    CASES.append(["-a", "xtensa", "-d", h])
    CASES.append(["-a", "xtensa", "-e", "-d", h])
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
    # Non-zero base: PC-relative targets shift with the base.
    for base in ("0x1000", "0x400000"):
        hexs = "460100560100660100010000"
        ref = norm(run([os.path.join(REF, "rasm2"), "-a", "xtensa", "-s", base, "-d", hexs], ENV))
        ours = norm(run([os.path.join(ROOT, "target/release/rasm2"), "-a", "xtensa", "--offset", base, "-d", hexs]))
        total += 1
        ok += ref == ours
        if ref != ours:
            print(f"DIFF base {base}: ref={ref!r} ours={ours!r}")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())

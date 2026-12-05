#!/usr/bin/env python3
"""Round 42 parity probe: avr/bpf.mr arch vs reference.

dalvik.ns is not registered in the installed reference build, so
it is source-verified by unit tests only (like malbolge round 30).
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
# avr: every 16-bit word, with a following word for long forms.
for tail in (0x1234, 0xffff, 0x0000):
    data = bytearray()
    for op in range(65536):
        data += struct.pack("<HH", op, tail)
    STREAMS.append(("avr", bytes(data)))
# bpf.mr: every opcode byte with several operand tails (8-byte
# slots; lddw consumes two), plus classic-code sweep in slot form.
for tail in (bytes.fromhex("3412785634127856"), b"\xff" * 15, bytes(15)):
    data = bytearray()
    for op in range(256):
        data += bytes([op]) + tail
    STREAMS.append(("bpf.mr", bytes(data)))
data = bytearray()
for code in range(256):
    data += struct.pack("<HBBI", code, 3, 5, 0x12345678)
STREAMS.append(("bpf.mr", bytes(data)))
rng = random.Random(42)
for arch in ("avr", "bpf.mr"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("avr", ["00", "0000", "ffff", "0c94", "0c940000", "0090", "00900000"]),
    ("bpf.mr", ["00", "0000000000000000", "0700000001000000",
                "18000000010000000000000002000000", "18"]),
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
            if r != o and shown < 30:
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

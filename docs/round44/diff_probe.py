#!/usr/bin/env python3
"""Round 44 parity probe: alpha/hppa/ppc.nz arch vs reference.

Batched byte streams (both sides decode sequentially, so a size
mismatch cascades and is caught), per-case truncated forms, and
ppc.nz assembly cases (success bytes exact; failures compared by
exit status only, since the error wording differs).
"""
import os, random, re, struct, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return r.returncode, (r.stdout + r.stderr).strip()
def norm(t):
    return [re.sub(r"^0x[0-9a-f]+  ", "", line).rstrip()
            for line in t.splitlines() if line.strip()]
STREAMS = []
# alpha (little-endian words) and hppa (big-endian words): every
# high halfword with three low-halfword tails.
for arch, fmt in (("alpha", "<HH"), ("hppa", ">HH")):
    for tail in (0x1234, 0xffff, 0x0000):
        data = bytearray()
        for hi in range(65536):
            data += struct.pack(fmt, hi, tail)
        STREAMS.append((arch, bytes(data)))
# ppc.nz decode falls back to the ppc capstone plugin.
rng = random.Random(44)
for arch in ("alpha", "hppa", "ppc.nz"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(32768))))
CASES = []
for arch, hexs in [
    ("alpha", ["00", "0000", "000000", "ffffffff", "00000000", "0080ff7b"]),
    ("hppa", ["00", "0000", "000000", "ffffffff", "00000000", "12345678", "3400c000"]),
    ("ppc.nz", ["38600005", "05006038", "ffffffff", "00", "0000"]),
]:
    for h in hexs:
        CASES.append(["-a", arch, "-d", h])
        CASES.append(["-a", arch, "-e", "-d", h])
ASM = [
    "nop", "sc", "trap", "blr", "bctr", "bctrl",
    "li r3, 5", "li r3, -1", "li 3, 0x7fff", "li r3, 0x8000",
    "lis r3, 0xff00", "lis r3, -32768", "addi r3, r4, -8",
    "addis r3, r4, 0xffff", "ori r3, r4, 0x1234", "ori r3, r4, -1",
    "lwz r3, 8(r4)", "stw r3, -4(r1)", "stwu r1, -16(r1)",
    "lbz r3, 0(r4)", "stb r3, 1(r4)", "ld r3, 8(r4)",
    "std r3, 8(r4)", "stdu r1, -32(r1)", "ldu r3, 8(r4)",
    "ld r3, 6(r4)", "cmpw r3, r4", "cmpw 1, r3, r4", "cmpd r3, r4",
    "cmpd 7, r3, r4", "cmpw 8, r3, r4", "cmpwi r3, 5",
    "cmpwi 2, r3, -5", "cmpdi r3, 5", "cmpdi 2, r3, 5",
    "and r3, r4, r5", "or r3, r4, r5", "xor r3, r4, r5",
    "mr r3, r4", "add r3, r4, r5", "subf r3, r4, r5",
    "sub r3, r4, r5", "mullw r3, r4, r5", "divw r3, r4, r5",
    "mulld r3, r4, r5", "divd r3, r4, r5", "neg r3, r4",
    "beq 0x100", "bne 0x100", "bgt 0x100", "blt 0x100",
    "bge 0x100", "ble 0x100", "beq 0x102", "b 0x100", "bl 0x100",
    "b -0x100", "mtctr r3", "mtlr r0", "mfctr r3", "mflr r31",
    "LI R3, 5", "li r32, 5", "bogus", "li r3", "add r3, r4",
]
def main():
    ok = total = shown = 0
    for arch, data in STREAMS:
     for chunk in [data[i:i+8192] for i in range(0, len(data), 8192)]:
        hexs = chunk.hex()
        _, ref = run([os.path.join(REF, "rasm2"), "-a", arch, "-d", hexs], ENV)
        _, ours = run([os.path.join(ROOT, "target/release/rasm2"), "-a", arch, "-d", hexs])
        ref, ours = norm(ref), norm(ours)
        total += max(len(ref), len(ours))
        for i in range(max(len(ref), len(ours))):
            r = ref[i] if i < len(ref) else "<missing>"
            o = ours[i] if i < len(ours) else "<missing>"
            ok += r == o
            if r != o and shown < 30:
                shown += 1
                print(f"DIFF {arch} stream line {i}: ref={r!r} ours={o!r}")
    for args in CASES:
        _, ref = run([os.path.join(REF, "rasm2")] + args, ENV)
        _, ours = run([os.path.join(ROOT, "target/release/rasm2")] + args)
        total += 1; ok += norm(ref) == norm(ours)
        if norm(ref) != norm(ours):
            print(f"DIFF {' '.join(args)}: ref={norm(ref)!r} ours={norm(ours)!r}")
    for bits in ("32", "64"):
        for endian in ([], ["-e"]):
            for text in ASM:
                args = ["-a", "ppc.nz", "-b", bits] + endian + [text]
                rc_r, ref = run([os.path.join(REF, "rasm2")] + args, ENV)
                rc_o, ours = run([os.path.join(ROOT, "target/release/rasm2")] + args)
                total += 1
                good = (rc_r == 0) == (rc_o == 0) and (rc_r != 0 or ref == ours)
                ok += good
                if not good:
                    print(f"DIFF asm {' '.join(args)}: ref=({rc_r},{ref!r}) ours=({rc_o},{ours!r})")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())

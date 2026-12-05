#!/usr/bin/env python3
"""Round 45 parity probe: any.as/any.vasm/x86.nasm vs reference.

Decode streams (any.* = one-byte invalid, x86.nasm = x86 capstone
fallback) plus assembly cases. External tools (as/nasm/r2pm) are
whatever PATH provides to both sides; assembly success bytes must
match exactly, failures are compared by exit status only.
"""
import os, random, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return r.returncode, (r.stdout + r.stderr).strip(), r.stdout.strip()
def norm(t):
    return [re.sub(r"^0x[0-9a-f]+  ", "", line).rstrip()
            for line in t.splitlines() if line.strip()]
STREAMS = []
rng = random.Random(45)
for arch in ("any.as", "any.vasm", "x86.nasm"):
    STREAMS.append((arch, bytes(rng.randrange(256) for _ in range(16384))))
CASES = []
for arch, hexs in [
    ("any.as", ["00", "9090c3", "ffffffff"]),
    ("any.vasm", ["00", "9090c3"]),
    ("x86.nasm", ["4889d8", "9090c3", "00", "ffffffff"]),
]:
    for bits in (("32", "64") if arch == "x86.nasm" else ("16", "32", "64")):
        for h in hexs:
            CASES.append(["-a", arch, "-b", bits, "-d", h])
            CASES.append(["-a", arch, "-b", bits, "-e", "-d", h])
ASM = [
    (["-a", "any.as", "-b", "64"], "mov rax, 1"),
    (["-a", "any.as", "-b", "32"], "mov eax, 1"),
    (["-a", "any.as", "-b", "16"], "mov ax, 1"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "mov rax, rbx"),
    (["-a", "any.as", "-b", "64", "-c", "x86", "-S", "att"], "mov $1, %rax"),
    (["-a", "any.as", "-b", "64", "-c", "x86", "-S", "intel"], "mov rax, 1"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "nop; ret"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "loop: nop; jmp loop"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "jmp 0x1000"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "push rbp; mov rbp, rsp; pop rbp; ret"),
    (["-a", "any.as", "-b", "64", "-c", "x86"], "bogus"),
    (["-a", "any.as", "-b", "64", "-c", "arm"], "mov x0, 1"),
    (["-a", "any.as", "-b", "32", "-c", "arm"], "mov r0, 1"),
    (["-a", "any.as", "-b", "16", "-c", "arm"], "mov r0, 1"),
    (["-a", "any.as", "-b", "64", "-c", "arm", "-e"], "mov x0, 1"),
    (["-a", "any.as", "-b", "64", "-c", "ppc"], "li 3, 5"),
    (["-a", "any.as", "-b", "32", "-c", "ppc", "-e"], "li 3, 5"),
    (["-a", "any.as", "-b", "64", "-c", "gas"], "mov rax, 1"),
    (["-a", "any.as", "-b", "64", "-c", "bogus"], "nop"),
    (["-a", "any.vasm"], "nop"),
    (["-a", "any.vasm", "-c", "z80"], "nop"),
    (["-a", "any.vasm", "-c", "6502"], "nop"),
    (["-a", "x86.nasm", "-b", "64"], "mov rax, 1"),
    (["-a", "x86.nasm", "-b", "32"], "mov eax, 1"),
    (["-a", "x86.nasm", "-b", "64", "-S", "att"], "mov rax, 1"),
    (["-a", "x86.nasm", "-b", "64", "-S", "intel"], "mov rax, xmmword [rbx]"),
]
def main():
    ok = total = shown = 0
    for arch, data in STREAMS:
     for chunk in [data[i:i+8192] for i in range(0, len(data), 8192)]:
        hexs = chunk.hex()
        _, ref, _ = run([os.path.join(REF, "rasm2"), "-a", arch, "-d", hexs], ENV)
        _, ours, _ = run([os.path.join(ROOT, "target/release/rasm2"), "-a", arch, "-d", hexs])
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
        _, ref, _ = run([os.path.join(REF, "rasm2")] + args, ENV)
        _, ours, _ = run([os.path.join(ROOT, "target/release/rasm2")] + args)
        total += 1; ok += norm(ref) == norm(ours)
        if norm(ref) != norm(ours):
            print(f"DIFF {' '.join(args)}: ref={norm(ref)!r} ours={norm(ours)!r}")
    for args, text in ASM:
        rc_r, _, ref = run([os.path.join(REF, "rasm2")] + args + [text], ENV)
        rc_o, _, ours = run([os.path.join(ROOT, "target/release/rasm2")] + args + [text])
        total += 1
        good = (rc_r == 0) == (rc_o == 0) and (rc_r != 0 or ref == ours)
        ok += good
        if not good:
            print(f"DIFF asm {' '.join(args)} {text!r}: ref=({rc_r},{ref!r}) ours=({rc_o},{ours!r})")
    print(f"{ok}/{total}")
    return 0 if ok == total else 1
if __name__ == "__main__":
    sys.exit(main())

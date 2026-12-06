#!/usr/bin/env python3
"""Round 65 probe (same cases, re-run): our rasm2 -a x86.nz vs reference rasm2 -a x86.nz.

Assembles each instruction string with both binaries (64-bit, addr
0x1000) and compares the hex output. Prints match/total and the
mismatches. Reference: ~/workspace/reference/install/bin/rasm2.
Ours: ~/workspace/radare2-rust/target/debug/rasm2 (built this round).
"""
import os
import subprocess
import sys

REF = "/home/hatch/workspace/reference/install/bin/rasm2"
OURS = "/home/hatch/workspace/radare2-rust/target/debug/rasm2"
REF_ENV = dict(os.environ, LD_LIBRARY_PATH="/home/hatch/workspace/reference/install/lib")

REGS64 = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "r8", "r9"]
REGS32 = ["eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp", "r8d", "r9d"]
REGS16 = ["ax", "bx", "cx", "dx", "si", "di", "sp", "bp"]
REGS8 = ["al", "bl", "cl", "dl", "sil", "dil", "spl", "bpl"]

CASES = [
    # reference probes (summary)
    "nop", "ret", "mov eax, ebx", "add eax, 1", "jmp 0x1000", "call 0x1000",
    # our x86_64 test cases
    "push rbp", "mov rbp, rsp", "xor eax, eax", "mov rax, 0x2a", "call 0x1005",
    "je 0x1002", "add rax, 5", "inc rax", "dec rbx", "not rcx", "neg rdx",
    "xchg rax, rbx", "int 0x80", "cdq", "clc", "pushf", "ret 8",
    "push r8", "mov rax, rbx",
]

# reg-reg / reg-imm / mem forms for the ALU mnemonics
for m in ["mov", "add", "sub", "cmp", "and", "or", "xor", "test"]:
    CASES += [f"{m} rax, rbx", f"{m} eax, ebx", f"{m} ax, bx", f"{m} al, bl",
              f"{m} rax, 5", f"{m} eax, 0x1234", f"{m} rax, [rbx]",
              f"{m} [rax], rbx", f"{m} [rax], 5", f"{m} r8, r9"]
for m in ["inc", "dec", "not", "neg"]:
    CASES += [f"{m} rax", f"{m} eax", f"{m} ax", f"{m} al", f"{m} r8", f"{m} [rax]"]
for m in ["push", "pop"]:
    CASES += [f"{m} rax", f"{m} rbx", f"{m} r8", f"{m} [rax]"]
for m in ["shl", "shr", "sal", "sar", "rol", "ror"]:
    CASES += [f"{m} rax, 1", f"{m} eax, cl", f"{m} rax, cl"]
for m in ["je", "jne", "jb", "jae", "jbe", "ja", "js", "jns", "jp", "jnp",
          "jl", "jge", "jle", "jg", "jo", "jno"]:
    CASES += [f"{m} 0x1010", f"{m} 0x1000"]
CASES += ["jmp 0x1010", "jmp rax", "call rax", "call [rax]", "leave", "int3",
          "hlt", "syscall", "int 0x3", "cwd", "cbw", "cwde", "stc", "popf",
          "mov rax, [rbx+8]", "mov [rax+16], rbx", "mov rax, [rip+0x10]",
          "lea rax, [rbx]", "lea rax, [rbx+8]", "imul rax, rbx",
          "mul rbx", "div rcx", "idiv rcx", "cdqe", "cqo",
          # nzasm-only forms (expected misses: BMI/FPU/MMX/SSE)
          "shlx eax, ebx, ecx", "sarx eax, ebx, ecx", "shrx eax, ebx, ecx",
          "andn eax, ebx, ecx", "bextr eax, ebx, ecx", "blsi eax, ebx",
          "blsmsk eax, ebx", "blsr eax, ebx", "lzcnt eax, ebx",
          "tzcnt eax, ebx", "bsr eax, ebx", "bsf eax, ebx",
          "movdqa xmm0, xmm1", "movaps xmm0, xmm1", "paddb xmm0, xmm1",
          "fadd st0, st1", "fld qword [rax]", "mov cr0, rax",
          "mov rax, cr0", "mov dr0, rax", "xchg eax, ebx",
          "bswap eax", "cmpxchg rax, rbx", "xadd rax, rbx",
          "setne al", "sete al", "movzx eax, bl", "movsx rax, bl",
          "movzx eax, bx", "movsx rax, bx", "push 5", "push 0x1234",
          "loop 0x1000", "jcxz 0x1000", "enter 8, 0", "pusha", "popa",
          "cld", "std", "cli", "sti", "cmc", "lahf", "sahf",
          "test rax, rax", "cmp rax, 0", "add rsp, 8", "sub rsp, 0x28",
          "mov rbp, rsp", "xor r8d, r8d", "mov r8, r9", "add r8, 1",
          "jmp 0x2000", "call 0x2000", "ret 0x10", "retn", "retf",
          ]


def run(binary, text):
    try:
        r = subprocess.run([binary, "-a", "x86.nz", text],
                           capture_output=True, text=True, timeout=10,
                           env=REF_ENV if binary == REF else None)
    except Exception as e:
        return f"ERR:{e}"
    out = r.stdout.strip()
    return out if out else f"ERR rc={r.returncode} {r.stderr.strip()[:60]}"


def main():
    cases = list(dict.fromkeys(CASES))  # dedupe, keep order
    match = 0
    misses = []
    for c in cases:
        ref = run(REF, c)
        ours = run(OURS, c)
        if ref == ours:
            match += 1
        else:
            misses.append((c, ref, ours))
    print(f"x86.nz probe: {match}/{len(cases)} match")
    for c, ref, ours in misses:
        print(f"  MISS {c!r}: ref={ref} ours={ours}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

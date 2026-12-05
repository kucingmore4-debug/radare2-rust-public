# Round 45 — parity: any_as/any_vasm/x86_nasm arch (298 -> 301/558)

The three external-assembler plugins, wired through
`Arch::{AnyAs,AnyVasm,X86Nasm}`, core's disassembler/assembler
maps, and new cpu/syntax plumbing (`assemble_cpu_syntax`, rasm2
`-c`/`-S`; reference rasm2 defaults asm.cpu to x86). Parity is
now 301/558, arch 76/90 (raw checked lines 302 including the
non-counted r2ghidra plugin line). Verified vs reference 6.2.7
with `docs/round45/diff_probe.py` (**39161/39161**: random decode
streams for all three, truncated/endian cases, and 26 assembly
cases across cpu/bits/syntax/endian; external tools are whatever
PATH provides to both sides — system `as` present, `nasm`/`r2pm`
absent here, so those compare by exit status, with fake-tool
success paths spot-checked manually):

- **any.as**: `libr/arch/p/any_as/{plugin,binutils_as}.c` port —
  cpu x86 (intel/att syntax, `.code<bits>`), arm (thumb/endian
  opts, `.syntax unified`, `R2_ARM32_AS`/`R2_ARM64_AS`), ppc
  (`-mregnames -a<bits> -be/-le`, `R2_PPC_AS`), gas, and the
  generic `as` + `rabin2 -rO d/S/*text` path; `RASM2_AS`
  override; BEGINMARK/ENDMARK extraction from the first 4096
  output bytes. Implemented with `Command` + temp files under
  `TMPDIR`, no shell. Decode is one-byte `invalid` (encode-only
  "any" arch), as in the reference.
- **any.vasm**: `libr/arch/p/any_vasm/plugin.c` port —
  `r2pm -r vasm<cpu>_std -Fbin -quiet -o /dev/stdout /dev/stdin`
  with `.org` header; cpu validated as a plain name instead of
  shell-interpolated. Decode one-byte `invalid`.
- **x86.nasm**: `libr/arch/p/x86_nasm/plugin.c` port — intel
  syntax only, xmmword/ymmword/zmmword stripped, `[BITS]`/`ORG`
  header, 512-byte output cap. Decode falls back to the x86
  capstone plugin at 32/64 bits like the reference; 16-bit x86
  decode remains the pre-existing gap.

Shared x86 decode text now matches the reference capstone:
`qword [rax]` (no `ptr`), sign-extended immediates as unsigned
hex at operand width, `enter` unsigned imm16/imm8, `movsxd`
memory size word, raw rip-relative displacement in the fallback
decoder, LOCK-prefix rejection on non-lockable/register forms
(LOCK before REP is dropped, REP before LOCK applies), and
`lea` register-operand rejection.

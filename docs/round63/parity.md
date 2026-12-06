# Round 63 — parity

## Result: parity stays 343/558

No checklist item flips this round. Two things landed:

- `docs/parity.md` summary line fixed: "Architectures: 87 / 90" ->
  "88 / 90" (mips_gnu is `[x]` in the arch list since round 62).
- `x86.nz` wired (arch registration, decode, assemble routing)
  but NOT marked `[x]`: the probe is 128/262, and the gaps are in
  the shared x86_64 encoder, not in the wiring.

## x86.nz: wired, probe 128/262

The reference plugin (`libr/arch/p/x86_nz/plugin.c`, 34 lines) has
**only `.encode`, no decode** — assemble-only; `nzasm.c` is 7,316
lines of hand-written per-mnemonic encode branches with its own
tokenizer and operand-type system. It decodes via the x86 capstone
plugin (verified: `rasm2 -a x86.nz -d 90` -> `nop`,
`-d 4889d8` -> `mov rax, rbx`), and assembles at 16/32/64 bits.

What was done (`Arch::X86Nz`, in parallel with `X86Nasm`):

- `crates/arch/src/arch.rs`: variant, name `"x86.nz"`, parse
  `"x86.nz" | "x86_nz"`, default bits 64, `fallback_supported`,
  `Arch::all()`.
- `crates/arch/src/asm.rs`: `Assembler::new` accepts it,
  `assemble_x86_nz` delegates to `assemble_x86_64` (same machine
  code), `supported_mnemonics` shares the x86_64 list.
- `crates/arch/src/disasm.rs`, `fallback.rs`, `regs.rs`:
  decodes/registers/pc/sp like `X86_64`/`X86Nasm`.
- `crates/core/src/asm.rs`, `crates/core/src/disasm.rs`:
  `x86.nz` / `x86_nz` resolve (16/32-bit decode via `Arch::X86`).

Probe: `docs/round63/x86_nz_probe.py`, 262 instruction strings,
64-bit, addr 0x1000, ours (`target/debug/rasm2`) vs reference
`rasm2 -a x86.nz`: **128/262 match**. Miss categories:

- Memory operands `[reg]`, `[reg+disp]`, `[rip+disp]` (~25 cases):
  our x86_64 encoder has no memory-operand parsing at all.
- Shifts/rotates `shl/shr/sal/sar/rol/ror` (18): unsupported
  mnemonic in our encoder.
- `inc/dec/not/neg` on 8/16/32-bit regs (12): our encoder requires
  64-bit regs.
- `lea/imul/mul/div/idiv/cdqe/cqo`, `jmp/call` reg, `loop/jcxz`,
  `enter`, flags (`cld/std/cli/sti/cmc/lahf/sahf`), `setcc`,
  `movzx/movsx`, `bswap`, `cmpxchg`, `xadd`, `test` with immediate:
  unsupported mnemonics/forms in our encoder.
- Accumulator immediates (`add eax, 0x1234` -> `05...`, not
  `81c0...`), `mov rax, imm` -> `48c7c0` (mov r/m64, imm32, not
  movabs `48b8`), `xchg` accumulator forms (`xchg eax, ebx` ->
  `93`).
- nzasm quirks (reference behavior, arguably bugs): `mov eax, ebx`
  -> `4089d8` (bare REX), `pushf/popf/cwd/cbw` -> `669c/669d/6699/
  6698` (0x66 operand-size prefix), `jcxz 0x1000` ->
  `0ff3fa0f0000` (looks like a mis-encode).
- BMI1/BMI2 VEX forms (`shlx/sarx/shrx/andn/bextr/blsi/blsmsk/
  blsr`, 12 cases) and `fadd st0, st1`: nzasm-only, not in our
  encoder. SSE (`movdqa/movaps/paddb`), `mov cr0/dr0`, `pusha/popa`,
  `retn`: the reference fails those too (both sides error, with
  different messages — counted as misses).

Next round: extend the shared x86_64 encoder (memory operands,
shifts, single-op sizes, accumulator immediates, `lea`/`imul`/
`mul`/`div`, flags, `setcc`, `movzx/sx`) and re-probe; the VEX
forms and nzasm quirks are a separate decision (matching the
`669c` pushf quirk means reproducing a reference bug).

## arc: still unattempted

`arc` is registered in the installed reference (`rasm2 -L`:
`_dep 16 32 arc`). Its plugin delegates to binutils decoders
(`arc-dis.c` 44 KB + `arcompact-dis.c` 98 KB + `arc-opc.c` 95 KB +
`arc-tbl.h` 1.2 MB); default mach=8 (ARCv2), bits==16 -> ARCompact,
else ARCTangent. Very large port, comparable to or bigger than
mips_gnu (round 62). Not started this round.

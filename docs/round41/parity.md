# Round 41 — parity: dalvik/stm8/h8300 arch (286 -> 289/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Dalvik,Stm8,H8300}` (bits 32/8/8, as in the
reference plugins, with their register sets) and core's
disassembler map. Parity is now 289/558, arch 64/90 (raw
checked lines 290 including the non-counted r2ghidra plugin
line). Verified vs reference 6.2.7 with
`docs/round41/diff_probe.py` (**63466/63466** via
`rasm2 -a <arch> -d`: every dalvik opcode with four operand
tails, every stm8 main/prefix-table slot with three tails,
h8300 opcode pairs with three tails, random streams, plus
truncated forms):

- **dalvik**: `libr/arch/p/dalvik/{opcode.h,plugin.c}` port,
  including the payload pseudo-op size-0 bug (a complete
  packed/sparse/fill payload header prints a one-byte
  `invalid`, a truncated header a two-byte one), truncated
  instructions as one-byte `invalid`, UNUSED formats as
  two-byte `invalid`, `const/16` zero as `0000`, signed
  literals as `0xffffffff`, and `goto/32` 32-bit wrap.
- **stm8**: `libr/arch/p/stm8/gmtdisas/{ins.inc.c,asm.c}`
  port, including the 72/90/91/92 prefix tables, NODEREF
  operand forms, bit operands, and zero-padded operands
  past a truncated instruction.
- **h8300**: `libr/arch/p/h8300/h8300_disas.c` port,
  including 4-bit and 9-bit forms, third-byte bit-op
  renames for the 7c/7d/7e/7f forms, `sleep`/`eepmov`
  size 4, `@r13`-style unmasked registers, and the
  trailing space on operand-less forms.

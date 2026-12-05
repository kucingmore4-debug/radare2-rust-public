# Round 34 — parity: pdp11/lm32/or1k arch (265 -> 268/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Pdp11,Lm32,Or1k}` (bits 16/32/32, as in the
reference plugins; pdp11 and lm32 have the plugins' register
sets, or1k has no regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round34/diff_probe.py`
(**2131/2131** via `rasm2 -a <arch> -d`, including a pdp11
high-byte sweep with extension words, all 64 lm32 opcodes and
all 64 or1k opcodes plus extra-descriptor subfield sweeps):

- **pdp11**: `libr/arch/p/pdp11/{plugin.c,pdp11-dis.c,
  pdp11-opc.c}` port. The plugin decodes from a zero-padded
  4-byte buffer, so an instruction needing a second extension
  word fails and rasm2 shows a one-byte `invalid`; addresses
  print as `0x%08x`, immediates in octal, `.word` for illegal.
- **lm32**: `libr/arch/p/lm32/{plugin.c,lm32_isa.h}` port,
  big-endian word, pseudo-instructions (ret/mv/mvhi/not/mvi/
  nop). Reference bug preserved: `is_pseudo_instr_raise`
  compares the opcode against the `raise_instr` type enum
  value 5, so `sri` (opcode 5) always decodes `invalid` and
  break/scall never decode. An invalid encoding leaves the
  size at the whole remaining buffer, so rasm2 stops there.
- **or1k**: `libr/arch/p/or1k/{plugin.c,or1k_disas.c}` port,
  little-endian word (no endian in the plugin), main table
  plus extra descriptors first-match; invalid opcodes are
  four-byte `invalid`, truncated input advances one byte.

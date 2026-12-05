# Round 36 — parity: v810/nios2/lh5801 arch (271 -> 274/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{V810,Nios2,Lh5801}` (bits 32/32/8, as in the
reference plugins; all three have the plugins' register sets)
and core's disassembler map. Verified vs reference 6.2.7 with
`docs/round36/diff_probe.py` (**71020/71020** via `rasm2 -a <arch> -d`:
every v810 first word in sequence plus opcode/field sweeps and
ext subops, every nios2 major opcode and opx with field
patterns plus exact-match perturbations, every lh5801 opcode
byte with and without the `0xfd` prefix, random streams, plus
truncated forms):

- **v810**: `libr/arch/p/v810/{plugin.c,v810_disas.c}` port,
  little-endian words (the decoder reads LE regardless of
  config), invalid/truncated forms are one-byte `invalid`.
  Operand-less forms print with a trailing space in the
  reference (`reti `); the mnemonic/operands split does not
  reproduce it (probe right-strips).
- **nios2**: `libr/arch/p/nios2/{plugin.c,nios2-dis.c,
  nios2-opc.c}` port, little-endian word (the plugin follows
  `arch.endian`, default little). The disassembler's pseudo-op
  hash is searched first (mov/movhi/movui/movi/nop, with
  `mov zero, zero` printed as `nop`); other macros
  (subi/bgt/cmpgt/movia/…) never decode. Undefined words are a
  one-byte `invalid`, short input a one-byte `truncated`, as
  rasm2 shows them.
- **lh5801**: `libr/arch/p/lh5801/{plugin.c,lh5801.c}` port,
  descriptor table searched in order with `0xfd` prefix
  handling; immediate bytes are zero-filled when truncated, and
  the reference's `BUG: unknown format` print for
  `ldi s, imm16` is preserved.

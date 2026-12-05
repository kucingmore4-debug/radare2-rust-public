# Round 35 — parity: msp430/snes/i4004 arch (268 -> 271/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Msp430,Snes,I4004}` (bits 16/8/4, as in the
reference plugins; msp430 and i4004 have the plugins' register
sets, snes has no regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round35/diff_probe.py`
(**12988/12988** via `rasm2 -a <arch> -d`: batched sequential
streams covering every msp430 two-op opcode x src/dst/as/ad/bw
field pattern, one-op/jump sweeps, every snes and i4004 opcode,
random streams, plus truncated forms):

- **msp430**: `libr/arch/p/msp430/{plugin.c,msp430_disas.c}`
  port, little-endian word, extension words zero when absent,
  emulated instructions (nop/ret/clr/br/pop/adc/dec/inc/rla/…)
  in the reference's order. The plugin strips every `#`, `&`
  and `%` from the printed text, so immediates print bare
  (`mov 1, r12`); jump operands keep `$+0x…`/`$-0x…`.
- **snes**: `libr/arch/p/snes/{plugin.c,optable.h}` port, all
  256 opcodes. The M/X session flags start clear, so immediate
  forms are the 16-bit ones; the stateless decoder cannot track
  `rep`/`sep` flag changes across instructions (probe zeroes
  their operands). Truncated input is a one-byte `truncated`.
- **i4004**: `libr/arch/p/i4004/plugin.c` port (4-bit, big
  endian in the plugin); a two-byte form with a missing second
  byte is a one-byte `invalid`, as rasm2 shows it.

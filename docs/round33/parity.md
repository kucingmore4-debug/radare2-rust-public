# Round 33 — parity: e0c62/cosmac/xap arch (262 -> 265/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{E0c62,Cosmac,Xap}` (bits 16/8/16, as in the
reference plugins; e0c62 and cosmac have the plugins' register
sets, xap has no regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round33/diff_probe.py`
(**1709/1709** via `rasm2 -a <arch> -d`, including all 256
cosmac primary and all 256 escaped opcodes and a structured
xap mode/reg/opcode sweep):

- **e0c62**: `libr/arch/p/e0c62/{plugin.c,opcodes.inc.c}` port.
  First table entry whose mask matches the little-endian word
  wins; words above 0xfff and unmatched words are one-byte
  `invalid`, as `rasm2` advances in the reference.
- **cosmac**: `libr/arch/p/cosmac/plugin.c` port including its
  bug: the 0x68 escape reads the second opcode table but the
  size stays three bytes whatever that opcode's argc, and
  operand bytes past the buffer read as zero.
- **xap**: `libr/arch/p/xap/{plugin.c,dis.c}` port. Plugin state
  is fresh on every decode, so prefix/U state never carries
  over; the prefix form decodes to empty text and `INST_U`
  falls through to `DC 0x0009`.

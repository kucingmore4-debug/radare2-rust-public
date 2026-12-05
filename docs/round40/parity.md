# Round 40 — parity: 8051/pic/rsp arch (283 -> 286/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{I8051,Pic,Rsp}` (bits 8/8/32, as in the
reference plugins, with their register sets) and core's
disassembler map. Parity is now 286/558, arch 61/90 (raw
checked lines 287 including the non-counted r2ghidra plugin
line). Verified vs reference 6.2.7 with
`docs/round40/diff_probe.py` (**98251/98251** via
`rasm2 -a <arch> -d`: every 8051 opcode with four operand
tails, every pic 16-bit word, every rsp escape-table slot
with six operand patterns plus every main opcode, random
streams, plus truncated forms):

- **8051**: `libr/arch/p/8051/{8051_ops.h,8051_disas.c}` port,
  including addr11 page replacement, bit-address mapping,
  signed-offset targets, direct/direct operand swap, and
  `reserved` (0xa5); truncated forms fail decode, so rasm2
  prints a one-byte `invalid`.
- **pic**: `libr/arch/p/pic/pic_baseline.c` port at the
  default (empty) cpu, which falls through to baseline,
  including the reference table's `andwf` spelling at the
  addwf slot; the midrange analysis pass always reports
  size 2, so an invalid word consumes two bytes, while a
  lone byte is a one-byte `invalid`.
- **rsp**: `libr/arch/p/rsp/{rsp_idec.c,plugin.c}` port,
  escape-table decode (SPECIAL/REGIMM/COP0/COP2/VECTOP/
  LWC2/SWC2/MAIN), soft register names, COP2 vector element
  forms, scaled vector load/store offsets, and IMEM-masked
  (`& 0xfff | 0x1000`) branch/jump targets; truncated input
  is a one-byte `invalid`, an unknown word size-4 `invalid`.

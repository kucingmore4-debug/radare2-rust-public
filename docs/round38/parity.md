# Round 38 — parity: ebc/amd29k/cr16 arch (277 -> 280/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Ebc,Amd29k,Cr16}` (bits 32/32/16, as in the
reference plugins; amd29k has the plugin's gp/lr register set,
ebc/cr16 have no regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round38/diff_probe.py`
(**154492/154492** via `rasm2 -a <arch> -d`: every ebc
opcode/modifier byte with six operand bytes and three
index/immediate tails, every amd29k opcode with five operand
forms, every cr16 16-bit word plus stepped words with three
displacement words, random streams, plus truncated forms):

- **ebc**: `libr/arch/p/ebc/{plugin.c,ebc_disas.c}` port,
  including the inverted index sign print (the PLUS=0/MINUS=1
  enum), the movqq second index overwriting the first, movrel
  reading its immediate at bytes+2 even after an index16, the
  32-byte operands `CHK_SNPRINTF` invalid forms, and
  zero-padded truncated tails (size clamped to bytes present).
- **amd29k**: `libr/arch/p/amd29k/plugin.c` port, the full
  207-entry table in reference order with default cpu 29000
  (29050-only forms skipped), the `70400101` nop, gr/lr naming
  (lr = value-127), operand patterns that print mnemonic-only
  (e.g. load/store with immediate last), and 4-byte `invalid`
  for unknown words.
- **cr16**: `libr/arch/p/cr16/{plugin.c,cr16_disas.c}` port in
  the reference's fallthrough order (4-bit forms, bcond/br,
  slpr/tbit/bal/jump/movz/muls, push/pop/loadm/storm, movd,
  misc, ld/st), including the `XX` register-pair overflow name
  and one-byte `invalid`.

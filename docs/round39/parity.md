# Round 39 — parity: ptx/lua/s1c88 arch (280 -> 283/558)

The stale round-38 summary header in `docs/parity.md`
(277/558, arch 52/90) was corrected first, then updated to
283/558, arch 58/90 (raw checked lines 284 including the
non-counted r2ghidra plugin line).

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Ptx,Lua,S1c88}` (bits 64/32/8, as in the
reference plugins, with their register sets) and core's
disassembler map. Verified vs reference 6.2.7 with
`docs/round39/diff_probe.py` (**26709/26709** via
`rasm2 -a <arch> -d`: every ptx opcode byte with four operand
patterns and every predicate value, every lua 6-bit code with
five operand words plus extraarg/move followers, every s1c88
opcode in all three tables with three operand tails, random
streams, plus truncated forms):

- **ptx**: `libr/arch/p/ptx/sass.inc.c` port at the default
  cpu (empty maps to sm_86, so sm_90/sm_110 opcodes and
  `decode_sm110` are unreachable and print `invalid` at size
  16), including predicate prefixes, `rz` for register 255,
  load/store address forms, and one-byte `invalid` below the
  16-byte instruction size.
- **lua**: `libr/arch/p/lua/{plugin.c,lua_bc.h}` port at the
  default cpu 5.3 (47 opcodes, 5.3 field/arg overrides,
  `K(...)` register/constant bit), including loadkx/setlist
  extraarg pairs at size 8, one-byte `truncated` below four
  bytes, and one-byte `invalid` for unknown codes (the plugin
  returns false, so rasm2 advances one byte).
- **s1c88**: `libr/arch/p/s1c88/{plugin.c,s1c88_tab.h}` port,
  all three 256-entry tables (main plus `ce`/`cf` prefixes),
  printf-format operand names, signed-displacement sign
  printing, and banked relative targets; truncated or illegal
  forms are one-byte `invalid`.

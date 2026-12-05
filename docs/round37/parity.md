# Round 37 — parity: dis/cil/pickle arch (274 -> 277/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Dis,Cil,Pickle}` (bits 32/32/8, as in the
reference plugins; dis/cil have the plugins' register sets,
pickle has no regs callback) and core's disassembler map. All
three decode from the reference's 64-byte window. Verified vs
reference 6.2.7 with `docs/round37/diff_probe.py`
(**22983/22983** via `rasm2 -a <arch> -d`: every dis opcode and
address mode, every cil opcode and 0xfe extended opcode plus
switch counts and float forms, every pickle opcode byte plus
counted/line strings, long ints and size-wrap forms, random and
printable-heavy streams, plus truncated forms):

- **dis**: `libr/arch/p/dis/{plugin.c,dis.c,dis.h}` port,
  variable-length signed operands read middle/source/destination
  and printed source/middle/destination, including the ut8
  truncation in the 2/4-byte operand forms (`$0xe000` for
  `a0 00`). Invalid/truncated forms are one-byte `invalid`.
- **cil**: `libr/arch/p/cil/{plugin.c,cil.inc.c}` port, table
  decoder with token/var/branch/float operands and variable-size
  `switch` (over-long for the window is `invalid`); unknown
  opcodes print `ill 0x..`, truncated forms one-byte `invalid`.
  `leave`/`leave.s` print no operand, as in the reference table.
- **pickle**: `libr/arch/p/pickle/{plugin.c,dis_helper.inc}`
  port, counted strings truncated to the window with a
  `truncated` suffix, line/two-line string handlers, long ints,
  and the reference's i32 size wrap for huge counts; the
  string/long/float handlers that return -1 report `invalid`
  over the whole window, other failures one-byte `invalid`.

# Round 31 — parity: jdh8/propeller/sm5xx arch (256 -> 259/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Jdh8,Propeller,Sm5xx}` (bits 16/32/4, as in the
reference plugins; sm5xx has the plugin's register set, the other
two have no regs callback) and core's disassembler map. Verified
vs reference 6.2.7 with `docs/round31/diff_probe.py` (**64/64**
via `rasm2 -a <arch> -d`):

- **jdh8**: `jdh8dis.c` port including its size bug — the
  reference reports the whole input buffer length as the
  instruction size (`*dlen = len`), so one decode consumes the
  buffer; a truncated instruction decodes as one-byte `invalid`.
- **propeller**: `propeller_disas.c` port including its bugs:
  hubop always prints `clkset` (ext table indexed by the constant
  `PROP_CLKSET`), waitpeq/waitpne have no table entry and print
  `(null)`, opcode 0x33 always prints `subx` and 0x21 always
  `cmp` (the `0x08000000` test is fixed by the opcode bits),
  condition 0 decodes as `nop`, unhandled opcodes (0x04-0x07,
  0x3a) are one-byte `invalid`.
- **sm5xx**: the plugin always decodes as CPU_SM500 at pc 0; the
  second byte of a two-byte opcode is never read (the parameter
  fetch is commented out in `common_disasm`), so `lbl` always
  prints `0x00` and the extended opcode 0x5e always resolves to
  `cend`.

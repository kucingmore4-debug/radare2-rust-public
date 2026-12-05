# Round 30 — parity: uxn/ws/malbolge arch (253 -> 256/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Uxn,Ws,Malbolge}` (bits 32, no registers — none of
the plugins has a regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round30/diff_probe.py`
(**22/22**, uxn+ws via `rasm2 -a <arch> -d`):

- **uxn**: 256-mnemonic table from `uxndisass.inc.c` with its
  operand-length quirks reproduced: `lit` (0x80) and 0xa0..=0xbf
  and `jmp2/jcn2/jsr2` (0x2c..=0x2e) take a 16-bit operand, `jsi`
  (0x60) and the rest of >=0x80 take one byte, `jci`/`jmi` take
  none; truncated operands read as zero (reference padded buffer).
- **ws**: `wsdis.c` port including its bugs: `push` prints the
  instruction size instead of the value, flow (`jmp/call/mark/
  jz/jn`) sizes overrun by one byte, `illegal_*` spellings, and
  non-token bytes decode as one-byte `nop`.
- **malbolge**: `(byte + addr) % 94` selector from
  `libr/arch/p/malbolge/plugin.c`. The plugin is not registered
  in the installed reference build (`rasm2 -L` has no malbolge;
  same situation as bin_ftab in round 19), so it is verified by
  repo tests transcribed from the source, not a live probe.

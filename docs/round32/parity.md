# Round 32 — parity: fslsp/mcs96/mcore arch (259 -> 262/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Fslsp,Mcs96,Mcore}` (bits 32/16/32, as in the
reference plugins; mcs96 and mcore have the plugins' register
sets, fslsp has no regs callback) and core's disassembler map.
Verified vs reference 6.2.7 with `docs/round32/diff_probe.py`
(**656/656** via `rasm2 -a <arch> -d`, including all 256 mcs96
opcodes, FE-prefixed forms, and a sweep of the mcore 16-bit
space):

- **fslsp**: `libr/arch/p/fslsp/plugin.c` port. Words are
  little-endian (the plugin has no endian field); reads past the
  buffer are zero-padded; the 84/136-byte commands report the
  reference's 64-byte decode-window cap, so the disasm window
  for fslsp is 64 like wasm.
- **mcs96**: `libr/arch/p/mcs96/{plugin.c,mcs96.h}` port
  including its bugs: sequential length assignment (later flags
  win) and the FE-prefix 3B_OR_4B length keyed on `buf[1]`
  instead of `buf[2]`. Truncated instructions are one-byte
  `invalid`, as in the reference.
- **mcore**: `libr/arch/p/mcore/{plugin.c,mcore.c}` port. The
  word is read little-endian despite the plugin declaring
  big-endian; the first table entry whose mask covers the word
  wins; `lrw` with register field 0xf becomes `jsri`; and
  LOAD/STORE printing (including `lrw`) uses
  args[2]/args[0]/args[1]<<shift[args[3]].

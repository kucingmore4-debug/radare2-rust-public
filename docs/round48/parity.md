# Round 48 — parity: kvx/pyc arch (307 -> 309/558)

Two arch plugins, wired through `Arch::{Kvx,Pyc}`, core's
disassembler map, and register profiles (pc `pc` for both; sp
`r12` kvx, `sp` pyc). Parity is now 309/558, arch 84/90 (raw
checked lines 310 including the non-counted r2ghidra plugin
line). Remaining arch: arc, m68k_gnu, mips_gnu, tricore,
x86_nz, xtensa. Verified vs reference 6.2.7 with
`docs/round48/diff_probe.py` (**469945/469945**: kvx random
256 KiB streams both endians, every low 16-bit word under four
high-half patterns, pyc random streams, truncated/special
cases). The kvx reference side uses `r2 pD` because reference
rasm2 advances two bytes past a failed kvx bundle decode,
unlike `r2 pd`; the decoder follows pd.

- **kvx**: `libr/arch/p/kvx/{plugin,kvx-dis,kvx-reg}.c` +
  `kv3.opc` port (5,744 table entries, 41 operand decoders).
  VLIW bundles of up to 8 syllables: steering/extension slot
  assignment, issue-order serving from a thread-local bundle
  cache (the reference keeps it in the arch session), words
  always little-endian. Reference quirks preserved: an
  extension syllable can open a fresh issue slot (the
  extension-to-unused error branch is dead), a failed bundle
  still shadows following addresses with its partial issue
  state, the odd/even register decoders are swapped, and
  unmatched slots print `invalid` at their syllable size.
- **pyc**: `libr/arch/p/pyc/plugin.c` decode requires a pyc
  bin object with a code object covering the address; without
  one it returns false for every byte, so rasm2 prints one-byte
  `invalid`. That is the behavior wired here (the bin pyc
  parser already exists); decoding inside a loaded .pyc code
  object is not yet wired through the arch API.

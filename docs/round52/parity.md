# Round 52 — parity: bin_som/bin_vsf (316 -> 318/558)

Two binary formats, verified vs reference 6.2.7 with
`docs/round52/diff_probe.py` (**51/51**). Binary formats 71 -> 73/95
(raw checked lines 319 including the non-counted r2ghidra line).
Remaining arch: arc, mips_gnu, x86_nz, xtensa.

- **som** (`libr/bin/p/bin_som.c` + `format/som/som.c`): BE header,
  magic at +2 (reloc/exec/share/shmem/demand/dl/shl), subspaces as
  sections at `subspace_start + 0xc0000000` (data RX / code RWX,
  reference quirk), symbols (unnamed loaded by default), entry via
  space/subspace/offset, `$SHLIB_INFO$` DL imports. Arch hppa
  (m68k for system 2/version 1), bits 32, big endian. Short files
  (<128 bytes) are not claimed. Libs list has no BinFile field.
- **vsf** (`libr/bin/p/bin_vsf.c`): VICE snapshot, C64/C128 only,
  optional `VICE Version` block, length-prefixed modules
  (MAINCPU/C64MEM/C128MEM/C64ROM/C128ROM, C64MEMHACKS excluded),
  ROM-then-RAM sections, 100 fixed I/O symbols, entry from MAINCPU
  pc, arch 6502 bits 8. Truncated module header fails the load;
  `rabin2 -F som|vsf` forcing also works.

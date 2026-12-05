# Round 50 — parity: bin_prg/bin_prj/anal_null (311 -> 314/558)

Three plugins, verified vs reference 6.2.7 with
`docs/round50/diff_probe.py` (**43/43**). Binary formats 67 -> 69/95,
analysis plugins 0 -> 1/14 (raw checked lines 315 including the
non-counted r2ghidra line).

- **prg** (`libr/bin/p/bin_prg.c`): Commodore 64 program, no magic
  (check always false), so it loads only forced: new
  `r2bin::parse_forced`, `Core::reload_bin_forced` and
  `rabin2 -F <name>` (unknown names fall back to autodetection, a
  known name whose check fails exits 1 with `ERROR: Cannot open
  file`, both like the reference). Little-endian u16 load address
  (0xffff = base 0), one RWX `prg` section at paddr 2 / vaddr =
  load address, entry there, arch 6502, bits 8, os c64. Files
  under two bytes have no section but still report the entry.
- **prj** (`libr/bin/p/bin_prj.c`): `RPRJ` magic with at least the
  8-byte header the reference check reads; info-only (no sections,
  entries or strings), bits 64, no arch/os. A short `RPRJ` prefix
  is not claimed.
- **anal_null** (`libr/anal/p/anal_null.c`): shell `a:null` is a
  no-op and `a:null?` prints `| a:null    do nothing`.

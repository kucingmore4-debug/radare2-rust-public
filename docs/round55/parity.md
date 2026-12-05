# Round 55 — parity: xtr_ftab/xtr_xalz/xtr_pemixed (323 -> 326/558)

Three bin extractor plugins, verified vs reference 6.2.7 with
`docs/round55/diff_probe.py` (**17/17**) plus unit tests in
`crates/bin/src/xtr.rs`. Binary formats 78 -> 81/95 (raw checked
lines 327 including the non-counted r2ghidra line). Remaining
arch: arc, mips_gnu, x86_nz, xtensa. Remaining extractor:
xtr_dyldcache.

- **xtr.ftab** (`bin_xtr_ftab.c`): plugin check always fails, so
  no autodetection (reference `-A` shows `unk_0_0`; ours parses
  via the pre-existing bin_ftab plugin). `xtr_ftab_extract` /
  `xtr_ftab_extractall` port the entry-table validation
  (rkosftab magic, 1..4096 entries, zero fields, bounds), the
  GNS1-first ordering (only the first GNS1 in extractall; later
  GNS1 entries unreachable by index), and the tag -> arch/bits
  metadata (GNS1 arc/16, illb/rkos/rkol/l1cs/cdpd/cdpu/sbd1
  arm/64, cdph/pmfw/apmu arm/32, machine "Apple C4000", type
  firmware, libname = tag).
- **xtr.xalz** (`bin_xtr_xalz.c`): check is size >= 0x20 plus
  "XALZ" magic; extraction LZ4-decompresses the block after the
  12-byte header and requires the output size to match the
  header (machine mono, type assembly). Wired into
  `parse_all_depth`: the extracted payload is the parsed
  sub-binary, like the reference (ELF payload reports
  bintype elf / binsz 64 / machine mono; ours format elf).
  A bad-size header fails extraction in both.
- **xtr.pemixed** (`bin_xtr_pemixed.c` + `format/pe/pemixed.c`):
  plugin check always fails. `xtr_pemixed_extract{,all}` split a
  mixed-mode PE32 (CLR header present, HeaderSize 0x48, not
  IL-only) into DOS stub (`e_lfanew` bytes), native PE (CLR data
  directory zeroed), and the original .NET PE, in that order,
  narch 3, xtr_type "net", all other metadata empty. Also fixed
  a pre-existing gap this exposed: goblin rejects PEs whose CLR
  directory it cannot parse, so such files fell back to format
  null; `parse_all_depth` now retries with the CLR directory
  zeroed (the pemixed native view) and reports format pe/32,
  matching the reference bintype pe.

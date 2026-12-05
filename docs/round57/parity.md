# Round 57 — parity: write_elf/write_elf64/ldr_linux (329 -> 332/558)

Three bin plugins, verified vs reference 6.2.7 with
`docs/round57/diff_probe.py` (**169/169**) plus unit tests in
`crates/bin/src/write.rs` / `crates/bin/src/xtr.rs`. Binary
formats 84 -> 87/95 (raw checked lines 333 including the
non-counted r2ghidra line). Remaining arch: arc, mips_gnu,
x86_nz, xtensa. Remaining writers: write_mach0/write_mach064.

- **write_elf / write_elf64** (`bin_write_elf.inc.c` +
  `format/elf/elf_write.c`): all eight ops in
  `crates/bin/src/write.rs` — `scn_resize` (grow-only, NOBITS
  header-only, .rel.plt/.rela.plt r_offset rewrite, section/
  program/ELF header patching, INFO log lines, cross-endian
  rejection), `scn_perms` (SHF_WRITE/SHF_EXECINSTR byte),
  `seg_perms` (synthetic LOAD<n>/DYNAMIC/GNU_STACK/... names,
  low-three-bits p_flags), `rpath_del`, `entry` (`wv4`/`wv8`
  printf line), `addlib` (DT_NEEDED via relocated phdrs/dynamic/
  strtab in a new PT_LOAD, already-needed no-op, section-header
  fixups), `symbol_weak` (unique undefined import, duplicate/
  not-found log lines) and `checksum` (DT_CHECKSUM folded byte
  sum of allocated sections). Wired into the CLI as
  `rabin2 -O e/...`, `r/...`, `R`, `a/l/...`, `w/symweak|symstrong/...`,
  `p/...`, `P/...`, `c[/fix]`, plus the full `-O help` text,
  matching reference output, exit codes and patched bytes on
  ELF32/ELF64 LE and ELF64 BE fixtures (BE addlib/symbol_weak/
  checksum/entry work; resize/perms reject cross-endian).
  Reference quirk kept: `del_rpath` patches the ELF object's
  buffer, not the bin-file buffer rabin2 writes, so `-O R`
  output is byte-identical to the input.
- **ldr_linux** (`bin_ldr_linux.c`): `ldr_linux_load` in
  `crates/bin/src/xtr.rs` — load succeeds only when the current
  bin file already carries an extractor object. No CLI surface.

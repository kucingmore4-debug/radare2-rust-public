# Round 56 — parity: xtr_dyldcache/write_pe/write_pe64 (326 -> 329/558)

Three bin plugins, verified vs reference 6.2.7 with
`docs/round56/diff_probe.py` (**22/22**) plus unit tests in
`crates/bin/src/xtr.rs` / `crates/bin/src/write.rs`. Binary
formats 81 -> 84/95 (raw checked lines 330 including the
non-counted r2ghidra line). Remaining arch: arc, mips_gnu,
x86_nz, xtensa. Remaining writers: write_elf/write_elf64/
write_mach0/write_mach064.

- **xtr.dyldcache** (`bin_xtr_dyldcache.c` +
  `format/mach0/dyldcache.c`): plugin check always fails
  (reference refuses to open, force/`dsc://` message; ours
  parses via the pre-existing dyldcache plugin).
  `xtr_dyldcache_extract{,all}` port `r_bin_dyldcache_extract`
  including its quirks: only 32-bit `LC_SEGMENT` payloads are
  copied (a 64-bit image yields header + load commands and
  `size` 0), segment/section/`LC_SYMTAB`/`LC_DYSYMTAB`/
  `LC_DYLD_INFO` patches always land at the first load command,
  and section headers are read at
  `cmdptr + nsect * sizeof(segment_command)`. Metadata is the
  Mach-O arch/bits/cpusubtype/filetype plus the library
  basename; exotic cpusubtype tables beyond arm/arm64/x86/i386
  fall back to the reference's "Unknown cputype" string.
  `XtrData` gained a `size` field (`RBinXtrData.size`, not
  always `data.len()`).
- **write_pe / write_pe64** (`bin_write_pe.c` +
  `format/pe/pe_write.c`): `scn_perms` (Characteristics
  permission bits, `strncmp(name, sname, 8)` matching) and
  `checksum` (dword sum with the checksum field zeroed, folded
  to 16 bits plus file size; unset/ok/bad/fixed report lines)
  in `crates/bin/src/write.rs`, each gated on its optional-header
  magic (0x10b / 0x20b). Wired into the CLI as
  `rabin2 -O p/<section>/<perms>`, `-O c`, `-O c/fix`, `-O help`
  with `-o` output (default in place), matching the reference
  output, exit codes, and patched bytes on PE32/PE64 fixtures.

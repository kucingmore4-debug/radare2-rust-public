# Round 58 — parity: write_mach0/write_mach064 + io treebuf (332 -> 335/558)

Three plugins, verified vs reference 6.2.7 with
`docs/round58/diff_probe.py` (**146/146**) plus unit tests in
`crates/bin/src/write.rs` / `crates/io/src/backend.rs`. Binary
formats 87 -> 89/95, IO backends 13 -> 14/53 (raw checked lines
336 including the non-counted r2ghidra line). Remaining arch:
arc, mips_gnu, x86_nz, xtensa. Remaining bin writers: none —
all write_* plugins are now done; remaining bin formats are
demangle_swift, mdmp, mdt, pdb, symbols, xtac.

- **write_mach0 / write_mach064** (`bin_write_mach0.c`, the 64-bit
  plugin is the same source with `R_BIN_MACH064`): all five ops
  in `crates/bin/src/write.rs` — `addlib` (LC_LOAD_DYLIB into
  zero header padding, duplicate no-op, link-edit/section/
  segment limit walk, padding-empty check, signed-file warning),
  `lib_weak` (LC_LOAD_DYLIB <-> LC_LOAD_WEAK_DYLIB flip, unique
  match, duplicate/not-found log lines), `symbol_weak` (nlist
  N_WEAK_REF + chained-fixup import flag + dyld bind/lazy
  opcode flag, ordinal cross-checks, ambiguous/not-found log
  lines), `seg_perms` (initprot widened into maxprot, `perms
  & 7` stored verbatim like the reference), and `checksum`
  (embedded-signature CodeDirectory page hashes for sha1/
  sha256/sha384/sha512, `codedirectory` + per-slot + `cdhash`
  report lines). Wired into the CLI as `rabin2 -O a/l/...`,
  `w/weak|strong/...`, `w/symweak|symstrong/...`, `P/...`,
  `c[/fix]`; `w/bogus/...` now reports Unknown operation like
  the reference instead of the weak-binding error. Mach-O
  checksum uses `r2hash` (moved from dev-dependencies to a
  regular dependency of `r2bin`). Fixture notes: the reference
  warns `Unsupported fixups version: 1` for a chained-fixups
  header with version 1 — only version 0 is accepted — so the
  probe fixture uses version 0; `px` layout and the `wx`
  "wrote N bytes" line are pre-existing workspace-wide format
  gaps, so treebuf is compared via `p8`.
- **io treebuf** (`io_treebuf.c`): `TreebufBackend` in
  `crates/io/src/backend.rs` — an unbounded sparse buffer,
  gaps read as 0xff, reads always return the full count, size
  `u64::MAX - 1`, exact `treebuf://` URI, `reset` method for
  the plugin's `reset` system command; wired into
  `r2io::backend::open_uri` and the core URI dispatch.

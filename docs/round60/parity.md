# Round 60 — parity: mdt + pdb + symbols (338 -> 341/558)

The last three binary formats, verified vs reference 6.2.7 with
`docs/round60/diff_probe.py` (**42/42**) plus the unit test
`round60_mdt_pdb_symbols` in `crates/bin/src/parse.rs` (fixtures
in `tests/fixtures/parity60/`). Binary formats 92 -> **95/95
complete** (raw checked lines 342 including the non-counted
r2ghidra line). Remaining arch: arc, mips_gnu, x86_nz, xtensa.

- **mdt** (`libr/bin/p/bin_mdt.c` +
  `libr/bin/format/mdt/mdt.{c,h}`): `crates/bin/src/mdt.rs` —
  the header is an ELF whose first phdr carries the layout flag
  (`p_flags` bits 24..=26 == 7, read at 0x4c with the `EI_DATA`
  endianness); one section per phdr part (`<base>.bNN`, base =
  header filename minus `.mdt`, or `firmware`; paddr/p_vaddr,
  size = `p_filesz`, vsize = `p_memsz`, perm `p_flags & 7`,
  `is_segment`); a single entry, the header `e_entry` mapped
  through the containing PT_LOAD (paddr relative to the segment,
  vaddr rebased, type init) or the raw `e_entry` as a program
  entry when no PT_LOAD contains it. The check runs before
  goblin, since an MDT header is a valid ELF. The installed
  reference build does **not** register the mdt plugin
  (`rabin2 -L` lists no `mdt`; `r_bin_plugin_mdt` is absent
  from the installed `libr_bin.so`), so this is source-verified
  against `bin_mdt.c`, like `bin_ftab` in round 19. Known gap:
  the reference reads part contents from sidecar `<base>.bNN`
  files on disk — symbols and relocs come from the nested ELF
  in each sidecar, and the `headers` text dumps the MBN auth
  header. This crate's parser is pure `&[u8]` (no filesystem
  reads in `crates/bin`), so sidecar symbols, relocs and header
  text are not carried.
- **pdb** (`libr/bin/p/bin_pdb.c` +
  `libr/bin/format/pdb/{pdb,dbi,tpi,stream_pe,omap,gdata.inc}.c`):
  `crates/bin/src/pdb.rs` — MSF 7.00 superblock, root-index
  pages, root-stream directory, stream materialization, info
  (validated only) / TPI header (validated; a bad TPI fails
  the whole load) / DBI (64-byte header, module records
  skipped, 22-byte debug header) streams, the GSYM global
  stream (u16 length-prefixed records, leaves 0x110E
  NUL-terminated and 0x1009 length-prefixed names), the PE
  section-header streams and the OMAP-from-src remap (exact
  `from` binary search, -1 on miss, 0 when `to == 0`). Symbols
  follow `symbols_vec`: name is the MSVC-demangled name when
  it demangles else the raw name, `vaddr = baddr +
  omap_remap(offset + section VA)`, `paddr = offset`, type
  FUNC iff `symtype == 2` else OBJ, bind GLOBAL, size 0.
  Info is hardcoded like the reference (arch x86, bits 64,
  os Windows, `has_va` false); no entries or sections
  callback. Two upstream bugs in the installed 6.2.7 are
  documented, not reproduced: `bin_pdb.c` defines its own
  `SStreamParseFunc` without the leading `RBinPdb *pdb` field
  that `pdb.c`'s version has, so `symbols_vec` reads `type`
  at offset 24 (the real `stream` pointer) and never matches
  GSYM — live `rabin2 -s` shows no PDB symbols for any file,
  while a harness calling `r_bin_pdb_parser_with_buf` +
  `print_gvars` on the same file finds them all (this port
  follows the intended layout and `print_gvars`; the probe
  compares PDB symbols against that harness output). And
  `r_list_get_nth` stops at the first NULL-data node, so
  `types()` returns NULL whenever stream 0 is empty/absent —
  the usual case — and `idp` reports "There is no tpi stream
  in current pdb". TPI type records are walked for shape only;
  struct/union/enum `types` extraction is not ported (no CLI
  surface in this crate).
- **symbols** (`libr/bin/p/bin_symbols.c` +
  `libr/bin/format/mach0/coresymbolication.c`):
  `crates/bin/src/symbols.rs` — the 0x40-byte header (magic
  `02 ff 01 ff`), metadata at 0x40 (cputype -> arch/bits:
  12 -> arm/32, 0x0100000c/0x0200000c -> arm/64, else x86/32;
  size = `n_segments * 32 + namelen + 16`, minus 8 unless the
  u32 at `off + size + 8` is the dragons magic 0xa1b22b1a),
  the `1a2bb2a1` dragons area (retry at `off - 8` on a magic
  mismatch), and the CoreSymbolication element (version 1/7,
  segments, sections, symbols, lined symbols, line info,
  strings; `__PAGEZERO` handling; the first section's
  `name_off == 0` switches all names to strings-relative).
  Sections are segments first then sections, perm RX when the
  name contains `TEXT` else R, with the reference's
  duplicate-name filter over the combined vector (the second
  `__TEXT` at another vaddr becomes `__TEXT_1`, via the new
  shared `dedupe_section_names` helper in
  `crates/bin/src/parse.rs`, mirroring
  `r_bin_filter_sections_vec`). Symbols are lined symbols
  first (deduped by paddr, only when name + mangled name +
  file are all present) then plain symbols (checked against
  the seen set but not added to it); a symbol's name is its
  mangled name when present else its plain name;
  `vaddr = pa2va(paddr)`. The reference's `header` JSON and
  line info have no CLI surface here and are not carried; the
  `size` callback returning `UT64_MAX` likewise has no
  equivalent (same known divergence as the pdp11 `binsz`
  note).

## Fixes found by the probe (general, not format-only)

- `mdt_check` indexed `data[0x4c..0x50]` after only checking
  `len > 0x34`, panicking on ELF files between 0x35 and 0x4f
  bytes (caught by the `garbage_and_truncation` test); the
  reference returns false when that 4-byte read is short.
- The probe itself had three bugs, fixed this round: the
  reference JSON info has `bintype`, not `format` (bintype is
  the plugin rclass — `"pdb"` for PDB, `""` for symbols since
  its info sets no rclass); `-ee` entries live under
  `initfini`, not `entries`; and the MDT check read
  `oj["exports"]`, which our `rabin2` omits without `-E`.
  The probe normalizes our `OBJECT` kind to the reference's
  `OBJ` spelling (our JSON serializes kinds lowercase).

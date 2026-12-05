# Round 22 — parity worker: DEX

## Landed

- **`dex`** (Dalvik DEX, `libr/bin/p/bin_dex.c` +
  `libr/bin/format/dex/dex.c`) — parity **241 → 242/558**
  (binary formats 62 → 63/95).
  - `BinFormat::Dex` + `Arch::Dalvik` (`crates/bin/src/types.rs`),
    `FileFormat::Dex` (`crates/core/src/bin.rs`: format "dex", arch
    "dalvik", os "linux"), dispatch on the `dex\n` magic in
    `parse_all_depth`, and `from_dex` in `crates/bin/src/parse.rs`.
  - Header validation like the reference load: 112-byte minimum,
    `header_size >= 112` and `file_size >= header_size`,
    little-endian tag `0x12345678`; the string table must fit or the
    load fails, the other id tables are clamped to the bytes left
    (types fail the load when they start past EOF).
  - Sections derived from the code range, not the header: `header`
    (0..112), `constpool` (112..first code), `code`
    (first..last code byte), `data` (last code..EOF), `file`
    (0..EOF); `code` and `file` are also segments. With no code the
    constpool runs to `data_off` and there is no code section.
  - Symbols from the class_data walk in reference order (static
    fields, instance fields, direct methods, virtual methods per
    class): field symbols `Class.sfield|ifield_name:Type` at the
    field-table slot, code methods `FUNC` at `code_off + 16` with
    size `insns_size * 2`, code-less methods `METH` at the
    encoded-method record with size 0; bind is global iff the
    access flags have bit 0. A code offset whose 16-byte header
    would run past EOF skips the symbol but still marks the method
    as defined, so it never becomes an import either.
  - Imports for every method no class claims (class type exists and
    has a name): `Class.method.name(signature)` with the
    method-table slot as its address, plus a matching imported
    symbol — the reference's `dex_loadcode` import pass.
  - Entries: the first code method ending in
    `.onCreate(Landroid/os/Bundle;)V`, else the first ending in
    `.main([Ljava/lang/String;)V`; `baddr` 0 like the reference.
  - Strings follow the reference `strings()` callback: lengths
    6..512 from the string table, class descriptors skipped, and a
    single bad offset or overrun drops the whole list.

## Verification

- Fixtures hand-built by `tests/fixtures/parity22/gen_dex.py`
  (no dx/d8/java on the VM): `game.dex` (one class with a static
  field, an instance field, static `main`, virtual `onCreate` with
  code, abstract `update`, an import method on `Object`, and a plain
  string), `nocode.dex` (abstract method only — no code section, no
  entries), `minimal.dex` (header + string/type tables only).
  Checksums are real (SHA-1 + Adler-32); the reference accepts all
  three with valid checksums.
- Differential probe `docs/round22/diff_probe.py` (output in
  `docs/round22/diff_probe.out`): **42/42 checks passed** —
  `-I` (arch/bits/os/size/entry), `-S`, `-SS`, `-s`, `-i`, `-E`,
  `-e` exact; `-z` as a subset check (see below).
- Repo tests: 4 new tests in `crates/bin/src/parse.rs`
  (`round22_dex_game_matches_reference`,
  `round22_dex_nocode_has_no_code_or_entries`,
  `round22_dex_minimal_has_no_symbols`,
  `round22_dex_truncated_inputs_do_not_panic`). Full workspace lib
  suite: **432 passed, 0 failed** (was 428). `cargo fmt --check`
  clean for the touched files, `cargo clippy --workspace
  --all-targets` 0 warnings.

## Known divergences (documented, not failures)

- `-I` bintype: the reference reports its rclass `"class"`, ours
  reports the format name `"dex"` (same situation as gns1/pef).
- `-z`: the reference reads the dex string table; our `rabin2`
  scans the data sections raw (a workspace-wide CLI mechanism), so
  it also reports the class descriptors and short strings, with the
  uleb length byte glued onto each payload, at the payload offset
  instead of the string_data offset. The exact table strings live
  in `BinFile.strings` and are verified by the repo unit test.
- Classes (`rabin2 -c`): no home in the workspace model — `BinFile`
  carries no class list and our `rabin2` has no `-c` flag. A class
  is visible through its field/method symbols, as for every other
  format.
- Try/catch regions, debug info (line numbers/locals) and
  annotations are parsed by the reference but have no home in the
  workspace model; they are not surfaced.

## Drive-by fix (needed to verify `-SS`)

`rabin2 --segments` always printed nothing for every format: it
filtered `bin.sections` by `is_segment`, but every parser pushes
segments into the separate `BinFile.segments` vec (core maps it to
`BinInfo.segments`). Fixed `crates/cli/src/bin/rabin2.rs` (text and
JSON) to read `bin.segments`. Verified on dex (code + file) and on
ELF `libgame.so` (LOAD0/LOAD1 now show).

## dyldcache — DONE (parity 242 → 243/558; binary formats 63 → 64/95)

Reference: `libr/bin/p/bin_dyldcache.c` (1,726 lines). The reference
only opens a cache through the `dsc://` IO plugin ("Use dsc:// for
dyld caches"), so the differential probe runs it as
`rabin2 dsc://<path>` against our plain-file parse of the same bytes.

What landed (`BinFormat::Dyldcache`, `crates/bin/src/parse.rs`,
dispatch in `parse_all_depth`, `FileFormat::Dyldcache` in
`crates/core/src/bin.rs` with OS "iOS"):

- Subcache header walk (152-byte headers, legacy images fallback at
  0x1c0, each subcache bounded by its code-signature end, offsets
  shifted by the subcache base); maps concatenated across headers;
  images table read once when global (all but one header imageless),
  else per header.
- Sub-binaries: each image whose address maps and starts with the
  64-bit Mach-O magic, deduped by `pa - hdr_overhead`, file name =
  last two path components (`/usr/lib/libTest.dylib` ->
  `lib/libTest.dylib`, requires the full 256-byte path read).
- Sections from the embedded Mach-O, named
  `<file>.<global-index>.<seg>.<sect>` (the reference's Mach-O loader
  puts the section index in the name — unlike our standalone Mach-O
  port), paddr via `va2pa`, size 0 for zerofill (`flags == 1`),
  perm from the segment initprot, `is_data` for the cstring/objc-name
  sections; segments with nonzero initprot named `<file>.<seg>`;
  `cache_map.<i>` segments for the mappings; `STUBS_ISLAND` fallback
  (only when not images-global, single large r-x first mapping).
- Symbols: sub-binary `LC_SYMTAB` symbols filtered like the
  reference `load_symbols` (no `N_STAB`, dylib symbols need
  `n_value >= 100`, unnamed skipped, dedup by name+vaddr), plus
  local-symbols entries (FUNC/LOCAL, dedup by vaddr with the mark
  happening before the string-index check, `n_strx >= strings_size`
  skipped). No strings (the reference has no strings callback) and
  no imports.
- Entries: always exactly one — the first mapping with fileOffset 0
  at `(0, map.address)`, baddr hardcoded `0x180000000`. Info: arch
  from the magic (x86_64 -> x86/64, arm64 -> arm/64, else arm/32),
  `is_lib` true (library-cache).

Fixture: `tests/fixtures/parity22/game.dyldcache` (1104 bytes,
generator `gen_dyldcache.py`), hand-built: one map covering the
file at 0x180000000, one image `/usr/lib/libTest.dylib` with an
arm64 Mach-O64 (`__TEXT` + `__text` with 4x `ret`, `__LINKEDIT`,
`LC_SYMTAB` with `_test_func`), local symbols with `_loc_func` at
a different vaddr, 16 dummy code-signature bytes.

Verification:

- Differential probe `docs/round22/diff_probe_dyldcache.py`,
  output `docs/round22/diff_probe_dyldcache.out`: **14/14 checks
  passed** (-I arch/bits/os/size/entry, -S, -SS, -s, -i, -E, -e exact;
  -z both empty). The dex probe was re-run after the fix below and
  still passes 42/42.
- 3 new repo tests in `crates/bin/src/parse.rs`:
  `round22_dyldcache_game_matches_reference`,
  `round22_dyldcache_linkedit_adjustment`,
  `round22_dyldcache_truncated_inputs_do_not_panic`.

Two fixes the probe forced:

- `crates/core/src/core.rs` `reload_bin` forced every arch `"arm"`
  file to 32 session bits, so `rabin2 -I -j` reported bits 32 for
  the arm64 cache (the library itself was right at 64). It now keeps
  64 when the file declares 64 (dyldcache, arm64 firmware) and still
  forces 32/16 for 32-bit/Thumb ARM.
- `dyld_resolve_symbols_off` (kept as a `#[cfg(test)]` helper: our
  parser reads the Mach-O slice directly and does not need the
  `__LINKEDIT` adjustment) read `sizeofcmds` at header offset +16 —
  that is `ncmds` (3), so the walk ended immediately. The reference
  reads the real `mach_header` struct, `sizeofcmds` at +20 (248 in
  the fixture); the helper now does the same and returns 0x200.

Known divergences (documented in `docs/parity.md`): -I bintype
reference reports rclass `"ios"`, ours `"dyldcache"` (same as
dex `"class"`); -s paddr for a sub-binary's symtab symbol is the
Mach-O-relative offset in the reference (`_test_func` 0x120) while
ours prints the vaddr in both columns — the probe compares
name+vaddr. Not ported: export-trie / function-starts symbols
(images with dyld info), ObjC classes (`rabin2 -c`, no CLI flag),
the sub-binary list (`rabin2 -A`, no CLI flag), mapping slide
flags (only gate `STUBS_ISLAND` sections).

## Not attempted

`xnu_kernelcache`, `java` remain open, in that order.
`arch_wasm`/`asm_wasm` were not touched (not the priority).

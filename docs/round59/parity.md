# Round 59 — parity: demangle_swift + mdmp + xtac (335 -> 338/558)

Three bin plugins, verified vs reference 6.2.7 with
`docs/round59/diff_probe.py` (**53/53**) plus unit tests in
`crates/bin/tests/demangle.rs` and `crates/bin/src/*.rs`. Binary
formats 89 -> 92/95 (raw checked lines 339 including the
non-counted r2ghidra line). Remaining arch: arc, mips_gnu,
x86_nz, xtensa. Remaining bin formats are mdt, pdb, symbols.

- **demangle_swift** (`libr/bin/mangling/swift-sd.c`): faithful
  port of the reference's internal demangler
  (`r_bin_demangle_swift` + `my_swift_demangler`, as used with
  `bin.demangle.trylib=false`) in `crates/bin/src/swift.rs` —
  byte-index based, `TYPES`/`METAS`/`FLAGS` tables transcribed,
  the `V`-case `repeat:` block and the shared post-switch tail
  code reproduced with the C control flow intact. Two porting
  bugs found live against the reference: `q = numpos(p)` must be
  recomputed after the `SS`/`vdv`/`oFC` prefix adjustments, and
  `case_c_o` was missing a `.` before the second
  length-prefixed name. Verified against all reference R2R
  cases in `test/db/formats/mangling/swift` (bare types,
  `__C.UIButton`, `_SwiftObject`, HomeWallet/CartFacade/
  CryptoKit/IOSSecuritySuite/PasswordCheck long symbols) via
  the unit test and the probe's live `iD swift` check. Known
  gap: symbols needing the external `swift-demangle` program
  (e.g. the R2R `Swift.String.init(...)` case) do not match;
  this port is the `trylib=false` internal path only. Swift
  names are not wired into core `is` listings (same as the
  other demanglers).
- **mdmp** (`libr/bin/p/bin_mdmp.c` + `libr/bin/format/mdmp/`):
  `crates/bin/src/mdmp.rs` — header/stream parsing with the
  reference quirks (load fails on 0 streams, directory RVA <
  32, or checksum != 0; a stream past EOF fails the whole
  load), `Memory64`-only `get_paddr`, embedded PE images with
  each section header's `PointerToRawData` patched to its
  `VirtualAddress` before the goblin parse, sections from
  memory ranges + module ranges + PE sections, symbols from PE
  exports (global func) then imports (imported, bind none),
  one program entry per PE bin. Entry `hpaddr` is
  `pe_paddr + haddr` (the file offset of the AddressOfEntryPoint
  field, `e_lfanew + 40`) and `baddr` is unset (`UT64_MAX`),
  like the reference. TLS callbacks are not reproduced (they
  come from the reference PE sdb); the OS string and `mdmp.*`
  sdb keys are not carried (`BinInfo` has no OS field).
  Probe fixtures: a 64-bit dump with one module (minimal PE64
  with one export + one import) and a 32-bit dump with a
  `Memory` list only, which yields no PE sections (the
  `get_paddr` quirk).
- **xtac** (`libr/bin/p/bin_xtac.c` + `libr/bin/format/xtac/`):
  `crates/bin/src/xtac.rs` — 56-byte header, x86->arm64
  address pairs, UTF-16 module/NT-path names, BLCK stub chain
  (max 20), XTAC linked list (validated only). Sections are
  `header` + one `blck_code_N`/`trans_code_N` pair per stub
  (stub-header advance is +16, not +12). Symbols are
  `x86.%08x` of `x86_rva + baddr` at the arm64 RVAs; with no
  base address set the reference's `baddr` is `UT64_MAX`, so
  the u32 sum wraps to `x86_rva - 1` (verified live with
  `rabin2 -B 0x1000`, which shifts the names by 0x1000).

## Fixes found by the probe (general, not mdmp/xtac-only)

- `patch_pe_headers` in `mdmp.rs` wrote the `VirtualAddress`
  into the section header at +16 (`SizeOfRawData`) instead of
  +20 (`PointerToRawData`), so goblin read the section data
  from the wrong file offset and found no exports/imports.
- PE section `vsize` is rounded up to `SectionAlignment`
  (and `size`/`paddr` get the reference `FileAlignment`
  adjustments) — new shared helper `pe_section_sizes` in
  `crates/bin/src/parse.rs`, used by `from_pe` and the mdmp
  PE path. The mdmp path then applies its own size clamp
  (`> image size` -> vsize or 4096).
- PE import addresses use goblin's `offset` (the FirstThunk /
  IAT slot RVA), not `rva` (the hint/name table) — the
  reference import address is `FirstThunk + i * 4`. Note the
  reference steps by 4 even for PE64 (thunk size 8); goblin
  steps by the real thunk size, which is used here instead.
- The reference `tic` and `msx` checks gate on the file
  extension (`.tic`, `.rom`/`.mx1`); our weak-format guess
  had no filename, so a non-`.tic` file whose bytes happen to
  walk as TIC-80 chunks was claimed as `tic` (this hijacked
  the first mdmp fixture). `parse_light_named` /
  `BinInfo::parse_named` now thread the on-disk name through,
  and `Core::reload_bin` uses it; callers without a name keep
  the old ungated guess.

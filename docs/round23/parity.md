# Round 23 — parity notes

Parity **243 → 244/558**: `xnu_kernelcache` checked off in
`docs/parity.md`. Java was NOT done this round — its items remain
open (`arch_java`, `bin_java`, `asm_java`, `core_java`), as do
`arch_wasm`/`asm_wasm` (bin_wasm landed in round 21).

## xnu_kernelcache — scope

Port of the reference's kernelcache plugin
(`libr/bin/p/bin_kernelcache.c`, `libr/bin/p/bin_mach064.c`,
`libr/bin/format/mach0/mach064_is_kernelcache.c`): the kernel
Mach-O inside an iOS kernelcache, plus the modern (MH_FILESET)
and prelink (MH_EXECUTE + MH_PIE) variants. Kexts are NOT ported
(see gaps below).

Files: `crates/bin/src/parse.rs` (`is_kernelcache`,
`has_prelink_sections`, `from_kernelcache`, `kc_undecorate`,
`kc_undecorate_ios12`), `crates/bin/src/types.rs`
(`BinFormat::XnuKernelcache`), `crates/core/src/bin.rs`
(`FileFormat::XnuKernelcache`, OS string "iOS").

## Reference behavior (established by probing)

- **Detection** (`mach064_is_kernelcache`): arm64 Mach-O 64;
  `MH_FILESET` (0xC) always a kernelcache; else needs `MH_PIE` +
  (LC_KEXT 0x80000035, or LC_UNIXTHREAD + a negative-vaddr
  segment + all three prelink sections
  `__PRELINK_INFO.__info` + `__PRELINK_TEXT.__text` +
  `__PRELINK_DATA.__data`, the last satisfiable by a `__DATA`
  segment). LC_LOAD_DYLIB (0xC) / LC_LOAD_WEAK_DYLIB
  (0x80000018) / LC_LAZY_LOAD_DYLIB (0x20) disqualify. Ours
  additionally requires `MH_MAGIC_64` (0xfeedfacf).
- **`load()`** requires all three prelink sections
  (`get_prelink_info_range_from_mach0`); a fileset file without
  them passes the check but fails the load and no other plugin
  claims it ("Cannot open file") — ours reproduces that by
  erroring in `from_kernelcache` when the range is missing.
- **Sections**: kernel Mach-O sections, names numbered in
  load-command order (`0.__TEXT.__text`), vaddrs through
  `K_PPTR`/`r_ptr_undecorate` (kernel addr = top 28 bits all set,
  `0xFFFFFFF000000000` mask; else iOS-12 undecorate then 30-bit
  `kernel_base + low 30 bits`; kernel_base = `__TEXT` vmaddr when
  no rebase info; zero result falls back to paddr).
- **Entry**: Mach-O entry (LC_UNIXTHREAD PC) translated to paddr
  via `pa2va_exec` (`__PRELINK_TEXT.__text` vaddr − paddr), only
  when `pa2va_exec <= entry`, else no entry.
- Non-modern caches also parse the `__info` plist (an empty-dict
  plist prints "ERROR: Missing next state for elem: plist phase:
  0 / ERROR: Invalid xml" on stderr but still opens — noted, not
  fatal in observed runs).

## Probe results

`docs/round23/diff_probe_kc.py` compares `-I/-S/-s/-e/-i`
against the reference 6.2.7 `rabin2` on two synthetic fixtures
(`tests/fixtures/parity23/kc_fileset.bin`,
`kc_prelink.bin`, built by `docs/round23/gen_kc_fixtures.py`,
16,436 bytes each): **22/22 pass**.

- kc_fileset matches exactly on -I/-S/-s/-e (format kernelcache,
  entry 0, 4 numbered sections, 2 symbols `_start` @
  0x100000000, `_kernel_sym` @ 0x300000000, empty -e).
- kc_prelink matches on -S (all four vaddrs collapse to
  0xffffffff00000000), symbols, and -e (paddr
  0xffffffed07002000, vaddr 0xfffffff007000000, program).

Three new unit tests in `crates/bin/src/parse.rs`
(`round23_kernelcache_fileset_matches_reference`,
`round23_kernelcache_prelink_matches_reference`,
`round23_kernelcache_detection_and_truncation`) pass.

## Known gaps and divergences

- **Kexts NOT ported**: on a real cache the reference also lists
  each kext's sections/symbols via the prelink-info dict or
  LC_KEXT. Both fixtures are kext-less, so the kernel-only lists
  compare exactly.
- **Prelink plist not validated**: for non-modern caches the
  reference fails to open a cache whose `__info` plist does not
  parse (observed: a minimal plist without the XML declaration /
  DOCTYPE → "Cannot open file"); ours does not validate the plist
  and opens it. A cheap `<plist version=` sniff was considered
  and rejected — it would wrongly reject binary plists.
- **Rebase info not applied**: kernel_base falls back to the
  `__TEXT` vmaddr when the cache carries no rebase info; the
  reference applies `LC_DYLD_INFO` / `__TEXT.__rebase` when
  present.
- **Reference `-I` bintype "ios"** vs our format "kernelcache"
  (same accepted divergence as dyldcache's "ios" vs "dyldcache").
- **Reference `-I` arch "arm"** vs our "arm64" (same accepted
  divergence as mach0/mach064).
- Goblin quirk found while probing: Mach-O files whose segment
  filesize overshoots the file are rejected ("format unknown");
  the fixtures set filesizes to real lengths.

## Not done this round

- `java`: `arch_java`, `bin_java`, `asm_java`, `core_java` all
  still open in `docs/parity.md`.
- `arch_wasm`/`asm_wasm`: still open as separate plugins after
  bin_wasm landed in round 21.

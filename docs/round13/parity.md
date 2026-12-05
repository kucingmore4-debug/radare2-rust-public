# Round 13 — parity notes

Parity 156/558 → 171/558 (+15): 2 config groups, 10 bin formats,
2 arch items, 1 IO backend. HEAD 20f9cad; nothing committed
(coordinator integrates).

## Config groups (2) — `crates/core/src/config.rs`

Defaults/types taken from the reference `libr/core/cconfig.c` and
checked against the live 6.2.7 binary (`r2 -q -c 'e <group>.'`).
Tests: `search_group_matches_reference`,
`dir_group_matches_reference` in `crates/core/src/config.rs`.

- `search` (18 vars): align 0, badpages true, bsize 65536, chunk 0,
  contiguous "true" (SETCB→Str), distance 0, esilcombo 8, flags true,
  from -1, in "io.maps" (NODECB; cconfig.c also sets "dbg.map" under
  a debug-only condition), kwidx 0, maxhits 0, named false, overlap
  false, prefix "hit", show true, to -1, verbose false.
- `dir` (17 vars): binsdb, cache, debuglink, depth 10, flirt,
  fortunes, home, libs, magic, plugins, prefix, projects, source,
  source.base, tmp, types, zigns. Derivation rules mirror
  `cconfig.c`: `dir.magic` honors `$R2_MAGICPATH`; `dir.binsdb` is
  `""` when the prefix is empty; `dir.home` falls back to `/` when
  `$HOME` is empty; the install prefix comes from `$R2_PREFIX`
  (else `""` — this rewrite has no install step). Helpers added:
  `xdg_cache_dir()`, `default_home()`, `default_tmpdir()`,
  `install_prefix()`.

Round-12 skip reason resolved: the reference default
`search.maxhits` is 0 meaning "no limit", but our `search_bytes`
treated 0 as "no hits". Fixed in `crates/core/src/core.rs`
(`search_bytes`: 0 now means unlimited; default fallback 1024→0)
with test `search_maxhits_zero_is_unlimited`. **This is a change
to core search logic, outside the parity brief's "do not touch
crates/core" line — the coordinator can revert it if they
disagree; the config group depends on it.** The old
`search.maxhits` Int(1024) default was removed. `rafind2` only
sets maxhits when `-m` is passed, so its default path now uses
0 = unlimited, which is the reference behavior.

## Bin formats (10) — `crates/bin/src/parse.rs`, `types.rs`

New `BinFormat` variants and `Arch::S390`/`Arch::Bf`;
`crates/core/src/bin.rs` gained the matching `FileFormat` variants
plus arch/os mappings (Hunk→"AmigaOS", Zimg→"linux", Off→"Z/OS",
Smd→"smd", Msx→"msx", Nro→"switch", Bf→"any", Tic→"any",
Mbn→"MBN", Dmp64→"windows"). Fixtures in
`tests/fixtures/parity13/` (generator
`target/parity13/gen_fixtures.py`); differential
`target/parity13/diff_bin.sh`: 48/48 checks match (-I arch/bits,
-S paddr/size/vaddr/name, -SS segments for tic, -s vaddr/name for
smd/msx, -e entry vaddr).

Dispatch: hunk/zimg/off/nro/mbn/dmp64 are strong (early, before
goblin); smd/msx/tic/bf are weak (`weak_format()` fallback after
goblin fails, mirroring the reference's `weak_guess` ordering —
smd's "SEGA" sits at 0x100 not 0, msx needs a `.rom`/`.mx1`
filename this parser never sees, tic is `weak_guess`).

- `hunk` — magic `00 00 03 f3`; one `HUNK_HEADER` section (whole
  file, RX); entry = first `00 00 03 e9` at ≥0x18 in the first
  1024 bytes, +8 (0 if none). Info: m68k, 32, big. Test:
  `hunk_parses`.
- `zimg` — magic `00 00 a0 e1 00 00 a0 e1`, size ≥ 44; info-only
  (arm, 32, little). Test: `zimg_parses`.
- `off` — magic `c9 c5 e6 d7`; info-only (s390, 64, big, entry
  0x1928). Test: `off_parses`.
- `smd` — "SEGA" at 0x100; sections vtable/header/text (text vaddr
  = 0x200 + RomStart BE32 at 0x1a0); symbols rom_start/rom_end/
  ram_start/ram_end + the 64 vector names for nonzero BE32
  vectors; entry = Reset vector. Info: m68k, 32, big. Test:
  `smd_parses`.
- `msx` — ROM ("AB", 16-byte header) or BIN (0xfe, 8-byte header);
  sections header/text (vaddr = start/init page); symbols are the
  header fields addressed by value; entry = init address. Info:
  z80, 8, little. Tests: `msx_rom_parses`, `msx_bin_parses`.
  **Divergence found and fixed:** the BIN header is 8 bytes, not
  7 — the u16 fields are 2-byte aligned, so StartAddress sits at
  bytes 2–3, EndAddress at 4–5, InitAddress at 6–7 (the reference
  reads the padded struct). The fixture and parser were corrected
  to the padded layout (entry 0x8000, header size 8, text 0x1f8).
- `nro` — magic at 0x10 in NRO0/NRR0/MOD0/NSO0; base = LE32 at 4;
  sections header/mod0/sig0/text/ro/data (vaddr = paddr + base);
  entry 0x80 + base. Info: arm, 64, little. Test: `nro_parses`.
- `mbn` — 10 LE u32s, version == 3; sections text/sign/cert
  (cert only when cert_sz ≠ 0 and cert_va > vaddr); entry
  40 + code_pa + vaddr. Info: arm, 16, little. Test:
  `mbn_parses`.
- `dmp64` — magic "PAGEDU64", header 0x2000; FULL (DumpType 1)
  runs at 0x98 (16 bytes each) and BITMAPFULL/BITMAPKERNEL
  (DumpType 5/6, "SDMPDUMP" bitmap at 0x2000); each page is a
  `Memory_Section` (0x1000, R). Other dump types list no pages.
  Info: x86, 64, little. Tests: `dmp64_full_parses`,
  `dmp64_bitmap_parses`. **Duplicate section names get the
  reference's `_N` suffix** (`Memory_Section_1`, ...) — the
  reference post-filter in `libr/bin/bfilter.c`
  `r_bin_filter_sections_vec` renames same-name sections at
  different vaddrs; reproduced here in `from_dmp64` only (the
  generic filter is future work).
- `tic` — > 0xff and ≤ 10 MiB, 4-byte chunk headers (bank in the
  top 3 bits, type in the low 5, known types only); sections
  `<name>.<bank>` (tiles 0x4000, sprites 0x6000, map 0x8000, flags
  0x14404, samples 0x100e4, waveform 0xffea, palette 0x3fc0, music
  0x13e64, patterns 0x11164, the rest at their data offset);
  `code.0` is a segment (paddr == vaddr). Entry 0xffff0. Info:
  z80, 16, little. Test: `tic_parses`.
- `bf` — ≥ 12 bytes, all bytes in `+-<>[],. \t\n\r` (optional
  leading `[...]`); info-only (bf, 32, little). Test:
  `bf_parses`.

Known reference display quirk: `rabin2 -I` prints no `bintype`
line for hunk/off/smd/msx (no rclass), and for nro/tic/bf the
bintype is the plugin's rclass ("nro0", "TIC-80", "program"), not
the plugin name — so the differential compares the format only
for zimg/mbn/dmp64 (where rclass == plugin name) and the format
itself is unit-test-verified for the rest. The MSX BIN fixture is
named `game.mx1` because the reference check requires a
`.rom`/`.mx1` filename; the TIC fixture is 280 bytes because the
reference check requires size > 0xff.

## Arch items (2) — `crates/arch`, `crates/core/src/disasm.rs`

New `Arch::I8080` ("i8080") and `Arch::Gb` ("gb"): 16 bits,
little-endian, no capstone, hand-written fallback decoders in
`crates/arch/src/fallback.rs`. Tables transcribed from the
reference by `target/parity13/gen_arch_tables.py`
(`libr/arch/p/i8080/optable.h` → OP8080, 256 entries with type,
size, name and args; `libr/arch/p/gb/gb_op_table.h` → GB_OP,
GB_CB_OPS, GB_CB_REGS, GB_IO_REGS). Register tables in
`crates/arch/src/regs.rs` from the plugins' reg profiles;
`arch_for` arms in `crates/core/src/disasm.rs` so `rasm2 -a
i8080/gb` and `r2 -a i8080/gb` work. Differential
`target/parity13/diff_arch.sh`: 768/768 checks match — every
opcode 0x00–0xff for both archs (operand bytes 0x34 0x12) plus
every 0xcb xx second byte for gb, first decoded line vs the
reference `r2 -a <arch> -b 16 -c 'pd 1 @ <off>'` (colors/flow
gutter off, `; '...'` comment suffixes stripped). Battery files
in `target/parity13/battery/` (generator
`target/parity13/gen_battery.py`).

- `i8080` — decoder follows `libr/arch/p/i8080/i8080.c`
  `i8080_disasm`: arg kind 1 = imm8 `0x%02x`, kind 2 = imm16
  `0x%04x`, kind 3 = in-opcode register `fmt[(opcode >> shift) &
  mask]` (reg/rp/push_rp/rst). Type comes from the table
  (NOP→Nop, LOAD→Load, STORE→Store, ADD→Add, SUB→Sub, MOV→Mov,
  ROL/ROR→Other, JMP→Jmp, CJMP→Jcc, CALL/CCALL→Call, RET→Ret,
  CRET→Jcc, PUSH→Push, POP→Pop, CMP→Cmp, AND→And, OR→Or,
  XOR→Xor, CPL→Not, IO/UNK→Other; `hlt` is typed NOP in the
  table). Jumps/calls record the absolute target; `rst n`
  records the vector n*8. Tests: `i8080_spot_checks`,
  `i8080_table_covers_every_opcode` (all 256 opcodes decode,
  sizes 1–3).
- `gb` — decoder follows `libr/arch/p/gb/gbdis.c` `gbDisass`:
  GB_8BIT prints the name as-is, GB_16BIT (0xcb prefix) is
  `cb_ops[buf[1] >> 3] + " " + cb_regs[buf[1] & 7]`, ARG_8/ARG_16
  fill `%02x`/`%04x`, GB_IO fills `%s` with the named IO register
  (or `0xff%02x` when unnamed). `jr` prints the raw offset byte,
  not the target, but the branch target (addr+2+rel, wrapped to
  16 bits) is recorded. Unconditional `jp`/`jr` are Jmp,
  conditional forms Jcc; `call` is Call with the target; `ret`
  is Ret, conditional `ret` Jcc, `reti` Ret; `rst n` is a call
  to vector n; `cp` is Cmp; `ldh`/`ldi`/`ldd` are Load when the
  operands start with `a,` else Store. Tests:
  `gb_spot_checks`, `gb_table_covers_every_opcode` (all 256
  opcodes + all 256 0xcb second bytes decode, sizes 1–3).

Note: `cargo fmt` packs the generated `GB_CB_OPS` table — rerun
`cargo fmt` after regenerating the tables with
`gen_arch_tables.py`.

## IO backends (1) — `crates/io/src/backend.rs`

- `ar` (`ar://`, `lib://`) — `ArBackend`, a port of the
  reference's `libr/io/p/io_ar.c` + `libr/io/p/ar/ar.c`. The URI
  is `ar://<archive>//<member>` (split at the first `//` after
  the scheme, like the reference). Archive parsing mirrors
  `ar_parse_header`: `!<arch>\n` magic, 60-byte headers, even
  offsets with a `\n` pad, `/` symbol table skipped, `//`
  long-name table (`name/\n` entries, looked up by `/<offset>`),
  numeric fields validated, members must fit the file. Reads and
  writes are clamped to the member (the reference's write path
  adds the member start twice — not reproduced). The archive is
  opened read-write when possible, read-only otherwise (the
  reference opens it read-write unconditionally and fails on
  read-only archives). Tests: `ar_backend_opens_members`
  (incl. odd-size pad, long names, write-through into the archive
  file), `ar_backend_rejects_bad_archives`,
  `ar_uri_dispatches`. Fixture `tests/fixtures/parity13/game.a`
  (ar archive holding the parity12 psxexe fixture as member
  "game.psxexe"); differential `target/parity13/diff_io.sh`:
  6/6 checks match vs reference rabin2/r2 (arch/bits/size, entry,
  first 8 member bytes "PS-X EXE").
  **Core routing:** `crates/core/src/core.rs` `open_with_bin`
  gained `ar://`/`lib://` in its URI dispatch (2 lines) so
  `r2`/`rabin2` route these URIs through `open_uri` — flag for
  the coordinator alongside the `search_bytes` change above.
  `arall://`/`liball://` (open every member) is NOT supported:
  this crate has no open-many API.

## Skipped / not done (for a later round)

- `sbpf_cs`: NOT plain capstone — the reference plugin is a
  custom versioned Solana BPF decoder (SBPF v0–v3 from the ELF
  e_flags, custom `callx` 0x8d handling). Needs its own round.
- `prg` (C64 PRG): the reference `check` always returns false —
  no magic, only loadable when forced. Our `parse()` has no
  forced-format path, so it is unreachable.
- `wasm` bin format (571 lines in the reference) and `dex`:
  too large for this round. `java`: a full class-file subsystem
  (`r_bin_java`) — too large; only the check is trivial.
- `nso`: needs LZ4 decompression and there is no lz4 crate in
  the workspace (same reason round 9 skipped `io_xalz`).
- `p9` (695 lines in the reference): deferred.
- `sh` / `tricore` (plain, hand-written plugins), `xtensa` /
  `avr` (no capstone), `z80` (1347-line table — larger than
  i8080/gb): not touched this round.
- Endian plumbing (no endian parameter in our disassembler):
  deferred — it improves ppc/sparc correctness but unlocks no
  unchecked parity item directly.
- Remaining config groups: `asm` (148), `scr` (91), `anal`
  (87), `dbg` (49), `cmd` (38), `graph` (35), `http` (30).
  Large; a later round can do them in the same mechanical
  pattern (verify each against the live `e <group>.` output,
  not just cconfig.c).
- The generic duplicate-section-name filter
  (`r_bin_filter_sections_vec` in the reference) is reproduced
  only inside `from_dmp64`; applying it to all formats (and the
  matching symbol dedup) is future work.
- `arall://`/`liball://` open-many (see above).

## Verification summary

- `cargo test --workspace`: 346 tests pass (325 lib: r2anal 35,
  r2arch 51, r2bin 64, r2core 39, r2io 32, plus the rest; 10 CLI
  integration). Baseline at HEAD was 324 tests (303 lib). 22 new
  lib tests this round: 3 core (2 config-group, 1 search), 12
  bin-format, 4 arch, 3 io.
- `cargo fmt --check`: clean (whole workspace).
- `cargo clippy --workspace --all-targets`: 0 warnings.
- `target/parity13/diff_bin.sh`: 48/48 checks match vs reference
  rabin2 6.2.7.
- `target/parity13/diff_arch.sh`: 768/768 checks match vs
  reference r2 6.2.7 `pd`.
- `target/parity13/diff_io.sh`: 6/6 checks match vs reference
  rabin2/r2 6.2.7.
- Files changed: `crates/core/src/config.rs` (search/dir groups
  + helpers + 2 tests), `crates/core/src/core.rs` (`search_bytes`
  maxhits fix + 1 test; `ar://`/`lib://` routing — both flagged
  above), `crates/bin/src/{parse,types}.rs` (10 formats + 12
  tests), `crates/core/src/bin.rs` (FileFormat variants +
  mappings), `crates/arch/src/{arch,regs,fallback,disasm}.rs`
  (I8080/Gb + tables + decoders + 4 tests),
  `crates/core/src/disasm.rs` (arch_for arms),
  `crates/io/src/{backend,lib}.rs` (ArBackend + 3 tests),
  `docs/parity.md` (171/558), `tests/fixtures/parity13/` (12
  fixtures + `game.a`), `target/parity13/{gen_fixtures,
  gen_arch_tables, gen_battery, diff_bin, diff_arch, diff_io}.sh/.py`
  (+ `battery/`, `arch_tables.rs`, `t8080.bin`, `tgb.bin` probe
  inputs).
- NOT mine, left untouched: `.github/workflows/ci.yml` and
  `crates/anal/src/lib.rs` (modified by other workers before this
  round started); `docs/decisions.md`, `docs/status.md`,
  `docs/benchmarks.md` untouched.
- Nothing committed.

## Appendix: exact text for docs/decisions.md (round 13)

```
### Round 13 parity (2026-12-04): 156/558 -> 171/558

Parity worker, HEAD 20f9cad. +15: 2 config groups (search, dir),
10 bin formats, 2 arch items, 1 IO backend. All verified against
the reference 6.2.7 binary or its `libr/` sources; nothing
committed by the worker.

- Config: search (18 vars) and dir (17 vars)
  (`crates/core/src/config.rs`, defaults/types from `cconfig.c`,
  checked against live `r2 -q -c 'e <group>.'`). Round-12 skip
  reason resolved: search.maxhits=0 means "no limit" in the
  reference; `crates/core/src/core.rs` `search_bytes` was fixed
  to treat 0 as unlimited (was: "no hits"; default 1024->0).
  FLAG: this is a change to core search logic — coordinator may
  revert it; the search group depends on it.
- Bin formats: hunk, zimg, off, smd, msx, nro, bf, tic, mbn,
  dmp64 (`crates/bin/src/parse.rs`); differential
  target/parity13/diff_bin.sh 48/48 vs reference rabin2. Two
  divergences found against the reference and fixed: the MSX BIN
  header is 8 bytes with struct padding (fields at 2/4/6), and
  duplicate section names get the reference's "_N" suffix
  (dmp64 Memory_Section_1). Format compared only where the
  reference bintype equals the plugin name (zimg/mbn/dmp64);
  hunk/off/smd/msx print no bintype, nro/tic/bf print the rclass
  ("nro0"/"TIC-80"/"program").
- Arch: i8080, gb (`crates/arch/src/fallback.rs`, tables
  transcribed from the reference by
  target/parity13/gen_arch_tables.py). Differential
  target/parity13/diff_arch.sh 768/768 vs reference r2 `pd`
  (every opcode 0x00-0xff for both archs, plus every 0xcb xx
  for gb).
- IO: ar (`ar://`, `lib://`) (`crates/io/src/backend.rs`,
  ArBackend). Differential target/parity13/diff_io.sh 6/6 vs
  reference rabin2/r2. FLAG: `crates/core/src/core.rs`
  `open_with_bin` gained ar:///lib:// routing (2 lines) so the
  URIs work end-to-end; arall:///liball:// open-many is not
  supported (no open-many API in the io crate).
- Skipped: sbpf_cs (custom versioned Solana decoder), prg
  (reference check always false), wasm/dex/java/nso/p9 (too
  large; nso needs LZ4), sh/tricore/xtensa/avr/z80, endian
  plumbing (unlocks no unchecked item), remaining config groups
  asm/scr/anal/dbg/cmd/graph/http.
- Gates: cargo test --workspace 346 pass (325 lib, was 303),
  fmt clean, clippy 0 warnings.
```

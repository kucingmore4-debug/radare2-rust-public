# Round 12 — parity notes

Parity 125/558 → 156/558 (+31): 22 config groups, 6 bin formats,
3 arch items. HEAD bc6e203; nothing committed (coordinator integrates).

## Config groups (22) — `crates/core/src/config.rs`

All defaults/types/descriptions taken from the reference
`libr/core/cconfig.c` (SETB → Bool, SETI/SETICB → Int,
SETS/SETCB/NODECB → Str) and checked against the live 6.2.7 binary
(`r2 -q -c 'e <group>.'`). Tests: `small_groups_match_reference`,
`medium_groups_match_reference`, `large_groups_match_reference` in
`crates/core/src/config.rs` — each group asserts every default, its
type, and the group count from `docs/config-vars.txt`.

Groups done: arch (6), diff (4), file (5), fs (2), hud (1), key (2),
lines (3), pdb (5), rap (2), stack (5), time (2), zoom (5), gadget (7),
log (11), prj (11), emu (13), types (12), zign (16), hex (17), esil (23),
cfg (26 — see below), io (21).

Live-vs-source deltas found (all recorded in a comment in config.rs):
- `arch.autoselect` is commented out in cconfig.c and absent from the
  live binary; defined here (Str "false") only so the group count
  matches config-vars.txt (6).
- `arch.codealign`: cconfig.c default 0, but the live binary reports 1
  (the arch-bits callback sets it from R_ARCH_INFO_CODE_ALIGN of the
  default x86_64 arch). Defined as Int(1).
- `file.log` / `file.output` are behind `#if R2_600` and absent from
  the live binary; defined here (Str "") per config-vars.txt.
- `cfg.fortunes`: SETB "true" in cconfig.c, but the live binary reports
  false at startup. Live value used (Bool false).
- `log.color`: SETCB "true" in cconfig.c, but the live binary reports
  false (it follows scr.color). Live value used (Str "false").
- `cfg` group is 26 vars live, not 25: config-vars.txt misses
  `cfg.editor` (set with `r_config_set`, not a SET* macro). The
  parity.md line was updated to 26; the "(756 variables)" total in the
  summary was left for the coordinator (it would become 757).
- `key.f1`..`key.f12` also exist live (generated in a loop), but
  config-vars.txt counts only `key.s`/`key.S` (2); only those two are
  defined.
- `pdb.symstore`, `cfg.user`, `cfg.editor` are computed at startup in
  the reference and are computed the same way here: `$USER` else
  `uid<N>` (uid read from /proc/self/status, no new dependency),
  `$XDG_DATA_HOME/radare2/pdb` else `~/.local/share/radare2/pdb`,
  `$VISUAL` else `$EDITOR` else "vi".
- `arch.bits`/`arch.endian` are host-derived (64/little on x86_64),
  matching the reference's sysbits/R_SYS_ENDIAN defaults.
- The pre-existing non-reference key `io.write` was removed from
  `Config::new` (it is not a reference variable; `set_bool` inserts it
  dynamically where core.rs/shell use it, and `get_bool` there already
  falls back to false). This keeps the `io.*` count at the reference 21.

## Bin formats (6) — `crates/bin/src/parse.rs`, `types.rs`

Dispatch added in `parse_all_depth` after the NES check and before
the weak BIOS check (specific magics first). New `BinFormat` variants
and `Arch::Z80`/`Arch::Snes`; `crates/core/src/bin.rs` gained the
matching `FileFormat` variants plus arch/os mappings. Fixtures in
`tests/fixtures/parity12/` (generator `target/parity12/gen_fixtures.py`);
differential `target/parity12/diff_bin.sh`: 24/24 checks match
(-I arch/bits, -S paddr/size/vaddr/name, -e entry vaddr).

- `psxexe` — header "PS-X EXE", LE fields; TEXT section at paddr
  0x800, vaddr t_addr; entry pc0. Tests: `psxexe_parses`.
- `z64` — magic `80 37 12 40`, size ≥ 0x1000; BE boot address at
  offset 8; "text" section at paddr 0x1000. Tests: `z64_parses`.
  (Byte-swapped .n64/.v64 magics are NOT accepted by the reference
  check either, so they are not accepted here.)
- `sms` — "TMR SEGA" (or "SDSC" at 0x8000) header scan at
  0x1ff0/0x3ff0/0x7ff0/0x8ff0; info-only like the reference plugin
  (arch z80, 8 bits). Tests: `sms_parses`. The reference's SMS log
  lines on the fixture (Checksum 0x1234, Region Export, RomSize 64KB)
  match the fixture's header fields.
- `sfc` — LoROM (0x7fc0) / HiROM (0xffc0) headers, valid when
  comp_check == ~checksum; 512-byte copier header when size % 0x400
  == 0x200; LoROM chunks at 0x8000 + i*0x10000, HiROM at 0x400000 +
  i*0x8000 with mirrors for odd chunks. Tests: `sfc_lorom_parses`,
  `sfc_hirom_parses`.
- `dol` — weak 12-byte check from the reference (`00 00 01 00 00 00`
  + 6 zero bytes); BE header; text_*/data_*/bss sections; entry from
  the header. Tests: `dol_parses`. Note: the reference `load` also
  requires a `.dol` filename and a 268-byte struct read; our parse
  requires only the documented 0x100-byte header (only the first 228
  bytes carry fields) — the differential fixture is named game.dol.
- `uf2` — "UF2\n" magic, size > 0x10; info-only like the reference
  plugin (arch arm, 32 bits, big-endian per the reference's
  `big_endian = 1`). Tests: `uf2_parses`.

Known reference display quirk: `rabin2 -I` prints no `bintype` line
for any of these six formats (same as NE in round 11), so the
differential skips the format check when the reference prints none;
the format itself is covered by the unit tests.

## Arch items (3) — `crates/arch`, `crates/core/src/disasm.rs`

- `6502_cs` — new `Arch::M6502Cs` via capstone MOS65XX, plain 6502
  mode (`mos65xx::ArchMode::Mos65xx6502`); capstone already prints
  `0x`-style operands (`lda #0x00`, `sta 0x0200`), so no
  normalization was needed. Names `6502_cs` and `6502.cs` both
  resolve (the reference plugin registers as "6502.cs"). Tests:
  `m6502_cs_via_capstone` (6 lines match the reference `r2 -a 6502.cs
  -b 16 -c 'pd 6 @ 0'` exactly; a 65c02-only opcode decodes as
  `invalid`). Differential `target/parity12/diff_arch.sh`: 3/3.
- `ppc_cs` — the reference plugin registers under the plain name
  "ppc", so `ppc_cs` is an alias for the existing capstone-backed
  `Arch::PowerPc` (`arch.rs` from_name + core `arch_for`). Verified:
  our `rasm2 -a ppc_cs -d` on `4c000020` prints
  `subfic r0, r0, 0x4c`, identical to the reference `r2 -a ppc -b 32
  -c 'pd 1 @ 0'` with its default arch.endian=little.
  Test: `ppc_cs_and_sparc_cs_are_capstone_aliases`.
- `sparc_cs` — same aliasing story for `Arch::Sparc`. Verified with
  matching endianness: our `rasm2 -a sparc_cs -d` on
  `81c3e00890100009` prints `retl` / `mov o1, o0`, identical to the
  reference with `e arch.endian=big`. Test: same as above.

Endianness caveat (pre-existing, affects the already-checked-off
`ppc`/`sparc` too): our disassembler has no endian parameter. The
reference drives capstone endianness from `arch.endian` (default
little on an x86_64 host; real PPC/SPARC binaries set it to big via
bin info). Ours decodes PPC little-endian (capstone builder default)
and SPARC big-endian (capstone SPARC default), so PPC matches the
reference's default config and SPARC matches its big-endian mode;
with a real big-endian PPC file opened by r2, the reference would
decode BE while ours still decodes LE. Wiring `arch.endian` through
`Disassembler` is future work. Also, our invalid advance for PPC is
1 byte vs the reference's 4 (fixed-width arch), so the ppc_cs
differential uses a cleanly decoding word.

## Skipped / not done (for a later round)

- `search` config group (18 vars): the reference default
  `search.maxhits` is 0 meaning "no limit", but
  `crates/core/src/core.rs` `search_bytes` treats 0 as "no hits".
  Fixing that means editing core search logic — sibling-worker
  territory (crates/core analysis stream). Left unchecked.
- `dir` config group (17 vars): defaults are install-prefix and
  XDG-dependent (`dir.home`, `dir.tmp`, `dir.cache`, `dir.projects`,
  `dir.zigns`, `dir.plugins`, `dir.magic`, ...). Left unchecked.
- Remaining config groups: `asm` (148), `scr` (91), `anal` (87),
  `dbg` (49), `cmd` (38), `graph` (35), `http` (30). Large; a later
  round can do them in the same mechanical pattern (verify each
  against the live `e <group>.` output, not just cconfig.c).
- `sbpf_cs`: NOT plain capstone — the reference plugin is a custom
  versioned Solana BPF decoder (SBPF v0–v3 from the ELF e_flags,
  custom `callx` 0x8d handling). Left unchecked; needs its own round.
- `prg` (C64 PRG): the reference `check` always returns false — no
  magic, only loadable when forced. Our `parse()` has no forced-format
  path, so it is unreachable. Left unchecked.
- `wasm` bin format (571 lines in the reference) and `dex`/`java`:
  too large for this round. `tic` (303 lines), `nro` (237), `p9`
  (695) also deferred.
- `sh` / `tricore` (plain, hand-written plugins): not touched, per
  the round brief.
- `xtensa` / `avr` archs: no capstone support, skipped per the brief.

## Verification summary

- `cargo test --workspace`: 324 tests pass (303 lib: r2arch 47,
  r2bin 52, r2core 36, plus the rest; 12 new lib tests this round:
  3 config-group tests, 7 bin-format tests, 2 arch tests).
  Baseline at HEAD was 291 lib tests.
- `cargo fmt --check`: clean (whole workspace).
- `cargo clippy --workspace --all-targets`: 0 warnings.
- `target/parity12/diff_bin.sh`: 24/24 checks match vs reference
  rabin2 6.2.7 (format check skipped where the reference prints no
  bintype line — see above).
- `target/parity12/diff_arch.sh`: 3/3 checks match vs reference
  r2 6.2.7 `pd`.
- Files changed: `crates/core/src/config.rs` (22 groups + tests,
  `io.write` default removed — see above),
  `crates/bin/src/{parse,types}.rs` (6 formats + tests),
  `crates/core/src/bin.rs` (FileFormat variants + mappings),
  `crates/core/src/disasm.rs` (rasm2 name aliases),
  `crates/arch/src/{arch,disasm,regs}.rs` (M6502Cs + aliases +
  register tables), `docs/parity.md` (156/558),
  `tests/fixtures/parity12/` (7 fixtures),
  `target/parity12/{gen_fixtures,diff_bin,diff_arch}.sh`
  (+ `t6502.bin`, `tppc.bin`, `tppc_le.bin`, `tsparc.bin`,
  `tsbpf.bin`, `t6502bad.bin` scratch inputs used by the diff
  scripts — note `tsbpf.bin` was only used for a manual sbpf check
  and is not part of any passing differential).
- Nothing committed; `docs/decisions.md`, `docs/status.md`,
  `docs/benchmarks.md` untouched.

## Appendix: exact text for docs/decisions.md (round 12)

```
### Round 12 parity (2026-12-04): 125/558 -> 156/558

Parity worker, HEAD bc6e203. +31: 22 config groups, 6 bin formats,
3 arch items. All verified against the reference 6.2.7 binary or its
`libr/` sources; nothing committed by the worker.

- Config: arch, diff, file, fs, hud, key, lines, pdb, rap, stack,
  time, zoom, gadget, log, prj, emu, types, zign, hex, esil, cfg, io
  (`crates/core/src/config.rs`, defaults/types from `cconfig.c`,
  checked against live `r2 -q -c 'e <group>.'`). Live-vs-source
  deltas: arch.codealign is 1 live (0 in source; the arch-bits
  callback sets it), cfg.fortunes false live (true in source),
  log.color false live (true in source), arch.autoselect and
  file.log/file.output absent from the live binary (kept per
  config-vars.txt), cfg is 26 vars live (config-vars.txt says 25;
  it misses cfg.editor). Runtime-computed defaults mirrored:
  cfg.user ($USER else uid<N>), pdb.symstore (XDG), cfg.editor
  ($VISUAL/$EDITOR/vi). Non-reference key io.write removed from
  Config::new (still set dynamically by core.rs/shell).
- Bin formats: psxexe, z64, sms, sfc, dol, uf2
  (`crates/bin/src/parse.rs`); differential
  target/parity12/diff_bin.sh 24/24 vs reference rabin2. The
  reference prints no bintype line for these formats, so the
  format field is unit-test-verified only.
- Arch: 6502_cs (new Arch::M6502Cs, capstone MOS65XX 6502 mode),
  ppc_cs/sparc_cs (aliases: the reference plugins register as
  "ppc"/"sparc"). Differential target/parity12/diff_arch.sh 3/3.
  Known gap: our disassembler has no endian parameter; PPC decodes
  LE (matches the reference default) and SPARC BE (matches the
  reference with arch.endian=big). Wiring arch.endian through is
  future work; it also affects real BE PPC files.
- Skipped: search group (search.maxhits=0 means "no limit" in the
  reference but "no hits" in core.rs search_bytes — needs a core
  change, sibling territory), dir group (install-prefix/XDG
  defaults), sbpf_cs (custom versioned Solana decoder, not plain
  capstone), prg (reference check always false; no forced-format
  path), wasm/dex/java/tic/nro/p9 (too large for one round).
- Gates: cargo test --workspace 324 pass (303 lib, was 291), fmt
  clean, clippy 0 warnings.
```

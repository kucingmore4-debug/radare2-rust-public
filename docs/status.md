# Status

> Rounds 23 and older are archived in [status-archive.md](status-archive.md).

## Round 71 — coordinator (2026-12-06)

- Local HEAD `df349b7` + round-71 work (uncommitted at write time),
  parity **346/558** (CHIP-8 disassembly probe 65536/65536 vs
  reference, decode-only plugin, no code change; see
  `docs/round71/parity.md`). Lib tests **537 pass** (was 531; +6
  new AArch64 walk-end tests), fmt clean, clippy 0 warnings.
- Differential: local only; symdiff unchanged **2,579** (224 / 425 /
  1286 / 644), verified by byte-identical `aaa; afl` output vs
  round 70 on all four fixtures. Last verified full headline
  remains **114/120** (round 26); reference `aaa` on libUE4 not
  run locally (known timeout). See `docs/round71/differential.md`.
- **Predictor found (round 70's lead):** an AArch64 port of the
  reference `fcn_walk` frame machine, landed as
  `aarch64_walk_end()` in `crates/anal`, predicts gate (a) on all
  16 fired sites — 1 follow (caller 0x21b402c `END`), 9 skip
  (switchfn `ERROR`), 6 neither (switchfn `NOP`; patch 3 proves
  they exit via `fcnlen == 0` because a `br`-ending block returns
  `R_ANAL_RET_NOP`). R-C (seed-order-aware gate) measured on our
  computed targets: **GOOD 25 BAD 0 net +25**. Firing itself is
  NOT landed (needs the jump-table resolution port) — round 72.
  See `docs/round71/analysis.md`.
- Benchmarks: ratios vs round-28 reference legs **69.8x / 50.1x /
  51.5x / 20.7x** (libUE4 ref not run, times out), flat within
  noise vs round 70, RSS flat. See `docs/round71/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 72): port reference arm64 jump-table resolution,
  wire `aarch64_walk_end` with R-C seed-order blocking as gate
  (a), fire R6 in `aaa`, verify full differential (expect symdiff
  2579 → 2554). Local differential only; sync public mirror after.

## Round 36 — coordinator (2026-12-05)

- Local HEAD `998244e` (code), parity **274/558** (v810/
  nios2/lh5801 arch landed; probe 71020/71020 vs reference, see
  `docs/round36/parity.md`). Lib tests **472 pass** (493
  workspace), fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 35 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round36/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench36`; ratios vs round-28 reference legs **70.2x /
  64.3x / 52.5x / 22.1x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round36/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 37): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 35 — coordinator (2026-12-05)

- Local HEAD `a0e9c11` (code), parity **271/558** (msp430/
  snes/i4004 arch landed; probe 12988/12988 vs reference, see
  `docs/round35/parity.md`). Lib tests **471 pass** (492
  workspace), fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 34 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round35/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench35`; ratios vs round-28 reference legs **72.6x /
  63.8x / 53.6x / 22.1x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round35/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 36): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 34 — coordinator (2026-12-05)

- Local HEAD `def670a` (code), parity **268/558** (pdp11/
  lm32/or1k arch landed; probe 2131/2131 vs reference, see
  `docs/round34/parity.md`). Lib tests **470 pass** (491
  workspace), fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 33 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round34/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench34`; ratios vs round-28 reference legs **66.0x /
  66.8x / 49.5x / 22.9x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round34/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 35): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 33 — coordinator (2026-12-05)

- Local HEAD `cad6768` (code), parity **265/558** (e0c62/
  cosmac/xap arch landed; probe 1709/1709 vs reference, see
  `docs/round33/parity.md`). Lib tests **469 pass** (490
  workspace), fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 32 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round33/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench33`; ratios vs round-28 reference legs **65.6x /
  66.3x / 50.3x / 22.3x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round33/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 34): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 32 — coordinator (2026-12-05)

- Local HEAD `19c6029` (code), parity **262/558** (fslsp/
  mcs96/mcore arch landed; probe 656/656 vs reference, see
  `docs/round32/parity.md`). Lib tests **468 pass** (489
  workspace), fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 31 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round32/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench32`; ratios vs round-28 reference legs **69.6x /
  64.7x / 50.7x / 23.0x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round32/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 33): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 31 — coordinator (2026-12-05)

- Local HEAD `06e9d43` (code), parity **259/558** (jdh8/
  propeller/sm5xx arch landed; probe 64/64 vs reference, see
  `docs/round31/parity.md`). Lib tests **467 pass**, fmt clean,
  clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439), verified by byte-identical
  `aaa; afl` output vs round 30 on all four fixtures. No `aaa`
  code landed. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round31/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench31`; ratios vs round-28 reference legs **66.7x /
  63.2x / 50.0x / 23.1x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round31/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 32): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 30 — coordinator (2026-12-05)

- Local HEAD `69dac40` (code), parity **256/558** (uxn/ws/
  malbolge arch landed; probe 22/22 vs reference for uxn+ws,
  malbolge source-verified as it is not registered in the
  installed reference, see `docs/round30/parity.md`). Lib tests
  **466 pass**, fmt clean, clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439). No `aaa` code landed: the 7
  only-ref on arm64 libgame classified as ELF-header/`b`-thunk/
  ICOD-`aaef`-reachable with no branch or pointer refs, and
  simple only-ours filters re-checked offline on both arm64
  fixtures with no separating discriminator. Last verified full
  headline remains **114/120** (round 26); reference `aaa` on
  libUE4 not run locally (known timeout). See
  `docs/round30/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench30`; ratios vs round-28 reference legs **68.0x /
  66.4x / 49.2x / 20.7x** (libUE4 ref not run, times out),
  within noise, RSS flat. See `docs/round30/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 31): block-splitting claiming + AArch64 ICOD
  follow, `aaef`, vtable `std::__func` offset, CP-resolved
  `pd`, next parity items. Local differential only; sync public
  mirror after.

## Round 29 — coordinator (2026-12-05)

- Local HEAD `de66740` (code), parity **253/558** (null
  arch/asm/bin landed; probe 5/5 vs reference, see
  `docs/round29/parity.md`). Lib tests **465 pass**, fmt clean,
  clippy 0 warnings.
- Differential: local partial only; symdiff unchanged **3,397**
  (224 / 435 / 1,299 / 1,439). No `aaa` code landed: ARM PLT
  seeding from expansion-only targets (1,439 -> 12,173) and from
  clean-walk targets (1,439 -> 8,537) were measured and rejected,
  AArch64 adrp/add ICOD seeding has no reachable gain, and the
  `case.*` pattern occurs 552 times with case functions created
  for only one. Last verified full headline remains **114/120**
  (round 26); reference `aaa` on libUE4 not run locally (known
  timeout). See `docs/round29/analysis.md`.
- Benchmarks: ours re-measured in pinned worktree
  `target/bench29`; ratios vs round-28 reference legs **67.7x /
  64.7x / 50.3x / 23.0x** (libUE4 ref not run, times out), within
  noise, RSS flat. See `docs/round29/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 30): block-splitting claiming + AArch64 ICOD follow,
  `aaef`, vtable `std::__func` offset, CP-resolved `pd`, next
  parity items. Local differential only; sync public mirror
  after.

## Round 28 — coordinator (2026-12-05)

- Local HEAD `a86b665` (code), parity **250/558** (`core_java`
  landed; probe 84/84 vs reference, see `docs/round28/parity.md`).
  Lib tests **463 pass**, fmt clean, clippy 0 warnings.
- Differential: local partial only (strategy reversal stands);
  symdiff **3,481 -> 3,397** (224 / 435 / 1,299 / 1,439) from two
  additive AArch64 fixes — callee-saved `str` pre-index prologue
  head and `.data.rel.ro` reloc-slot prologue seeding. Reloc-
  applied vtable scan measured and rejected (3,418 -> 8,820).
  Last verified full headline remains **114/120** (round 26);
  reference `aaa` on libUE4 not run locally (known timeout). See
  `docs/round28/analysis.md`.
- Benchmarks: headline `aaa` ratios **61.5x / 65.4x / 48.1x /
  22.9x** (libUE4 ref not run, times out), ours within noise of
  round 27, RSS flat. Pinned worktree `target/bench28` via
  `scripts/rerun28_aaa.py`; see `docs/round28/benchmarks.md`.
- Private repo remains unpushed; differential local only; public
  code-only mirror synced after the round (free CI monitored).
- Next (round 29): block-splitting claiming + AArch64 ICOD follow,
  `aaef`, `case.*` switch targets, vtable `std::__func` offset,
  CP-resolved `pd`, next parity items. Local differential only;
  sync public mirror after.

## Round 27 — coordinator (2026-12-05)

- Local HEAD `9818e03` (code `5e39b01`), parity **249/558**
  (`arch_wasm`/`asm_wasm` landed; probe 173/173 vs reference, see
  `docs/round27/parity.md`). Lib tests **460 pass** (457 + 3 wasm),
  fmt clean, clippy 0 warnings (`-D warnings`).
- Differential: no `aaa` code changed; local partial check (fresh
  local `aaa; afl` vs saved round-26 reference lists) confirms
  symdiff unchanged **3,481** (246 / 435 / 1,361 / 1,439). Last
  verified full headline remains **114/120** (round 26); reference
  `aaa` on libUE4 not run locally (known timeout). See
  `docs/round27/analysis.md`.
- Benchmarks: headline `aaa` ratios **64.5x / 78.3x / 52.8x /
  22.2x** (libUE4 ref not run, times out), ours within noise of
  round 26, RSS flat. Pinned worktree `target/bench27` via
  `scripts/rerun27_aaa.py`; see `docs/round27/benchmarks.md`.
- Strategy reversal 14:35 WIB: GitHub Actions quota ~90% used, so
  the private repo stays unpushed (local HEAD ahead of
  origin/master) and differential testing is local-only. Public
  code-only mirror `kucingmore4-debug/radare2-rust-public`
  (proprietary fixture dirs excluded, synthetic parity fixtures
  included, no `.so`, differential.yml removed) carries free CI;
  sync via `~/workspace/sync-radare2-public.sh` after each round.
  Details in `docs/decisions.md`.
- Next (round 28): block-splitting claiming + AArch64 ICOD follow,
  `aaef`, vtable `std::__func` offset, `core_java`, CP-resolved
  `pd`. Local differential only; sync public mirror after.

## Round 26 — coordinator (2026-12-05)

- HEAD `843ef07` (code `67bff4d`, unchanged this round), parity
  **247/558**, differential **114/120** — follow-up GitHub
  Differential run 47478030958 on the docs HEAD completed
  (39m45s; 114 match / 5 mismatch / 1 ref-error, same five
  `aaa;afl` cases); CI 47478030921 **7/7 green**. Symdiff
  unchanged **3,481** (246 / 435 / 1,361 / 1,439).
- Differential: the AArch64 walk-based `aaa` pipeline (frame-machine
  walks in `aaa` order + claimed-block map, tailcall rule, `aap`
  preludes) was built and measured locally, then **reverted** —
  every variant regressed arm64 symdiff (libgame 246 → 601 best,
  libcocos 1,361 → 3,548). Blocker identified: the reference
  splits blocks and resizes containers, so contained functions
  coexist; exclusive claiming cannot match the prologue scan's
  recall without ICOD/`aar`/`avrr`/`aaef` + block splitting.
  Variant table and verified reference mechanisms in
  `docs/round26/analysis.md`. No code landed.
- Benchmarks: headline `aaa` ratios **67.2x / 70.3x / 53.9x /
  23.4x** (libUE4 ref times out), round-25 gains hold on identical
  code, RSS flat. Pinned worktree `target/bench26` via
  `scripts/rerun26_aaa.py`; see `docs/round26/benchmarks.md`.
- Parity: unchanged 247/558. `arch_wasm`/`asm_wasm` scoped
  (reference `wasm.c` 1,692 lines) but not attempted — the
  differential investigation consumed the round.
- Next (round 27): block-splitting claiming + AArch64 ICOD follow
  (prerequisites for any walk pipeline), `aaef`, vtable
  `std::__func` offset, `core_java`, CP-resolved `pd`,
  `arch_wasm`/`asm_wasm`.

## Round 25 — coordinator (2026-12-05)

- HEAD `67bff4d`, tree clean, parity **247/558** (java: arch/bin/
  asm landed, `core_java` open), differential **114/120** from
  GitHub run 47474382549 on the code HEAD `67bff4d` (39m21s; 5
  mismatch, 1 ref-error, 0 rust-error — same headline since round
  4, same five `aaa;afl` cases); CI 47474382522 **7/7 green**
  (4m13s). Symdiff **3,635 → 3,481 (−154)**, confirmed from the
  run's artifact (246 / 435 / 1,361 / 1,439). **478 tests**
  (471 + 7 new java tests), fmt clean, clippy 0 warnings.
- Differential: mid-walk ARM/Thumb hint consultation landed
  (commit `1cf92ed`) — `arm_walk` now consults the live hint map
  mid-walk like the reference's `r_anal_op`; `aa` seeds are entry
  + FUNC symbols in table order only; below-start following kept
  in the hinted walk. Hint divergence 17,880 → 13,822. Run-to-run
  nondeterminism FIXED (`aaa;afl` on armeabi libcocos now
  byte-identical across runs). Full notes in
  `docs/round25/analysis.md`.
- Benchmarks: headline `aaa` ratios **68.4x / 70.5x / 54.1x /
  23.4x** (libUE4 ref times out), all four comparable ratios up
  from round 24 (58.1x / 35.5x / 51.1x / 20.9x); ours `aaa`
  faster on every fixture (arm64 libgame 3,931 → 1,502 ms),
  RSS flat everywhere. Re-measured in pinned worktree
  `target/bench25` via `scripts/rerun25_aaa.py`; see
  `docs/round25/benchmarks.md`.
- Parity: `arch_java` / `bin_java` / `asm_java` landed —
  `diff_probe.py` **89/89** vs the reference on the parity25
  `.class` fixtures (`-I/-S/-SS/-s/-i/-E/-e/-z`, 39-case rasm2
  battery, `pd` on the four methods). One decoder panic found by
  the probe and fixed (truncated invokeinterface). Known
  divergences documented in `docs/round25/parity.md`
  (`core_java`, CP-resolved `pd`, `-l`/`-c` with no home).
- Next (round 26): `aaef`, vtable `std::__func` offset, aaa-order
  ICOD follow, remaining 4,627 missing hints, `core_java`,
  CP-resolved `pd`, `arch_wasm`/`asm_wasm`.

## Round 24 — coordinator (2026-12-05)

- HEAD `aa1da45`, tree clean, parity **244/558** (no parity
  items landed this round), differential 114/120 from GitHub
  run 47450941463 on the previous docs HEAD `0f5573a` (5
  mismatch, 1 ref-error, 0 rust-error — same headline since
  round 4). Official round-24 Differential run 47462146669 on
  docs HEAD `6fe54e7` (code `aa1da45`): **114/120** (5 mismatch,
  1 ref-error, 0 rust-error); CI 47459453331 and 47462146666
  both **7/7 green**. The Differential run on `aa1da45`
  (47459453267) was cancelled by the docs push via the
  workflow's cancel-in-progress; see `docs/round24/ci.md`.
  **471 tests** (450 lib + 21 integration/doc), fmt clean,
  clippy 0 warnings.
- Analysis: the `aac*`/sweep gap diagnosed to the mechanism
  (our `arm_walk` never flips mode mid-walk, the reference's
  `r_anal_op` consults the live hint map at every address;
  16,536 ours-only ARM aa-hints, Thumb hints identical).
  A cheap post-filter was evaluated and REJECTED with numbers
  (extra −30, missing +197). The faithful fix (mid-walk hint
  consultation) is deferred to round 25. Full notes in
  `docs/round24/analysis.md`.
- Benchmarks: the round-22 slowdown profiled and fixed —
  `analyze_all` on armeabi libgame 2,317 → 1,506 ms (−35%),
  `aa_hints` 1,055 → 375 ms: no below-start follow in the
  aa-hints walk (765,684 → 71,139 below-start insns) plus
  FxHash for the walk's hot sets (−265 ms). `afl`
  byte-identical on libgame/arm64; libcocos within the known
  run-to-run nondeterminism band. Headline re-measurement via
  `scripts/rerun24_aaa.py` (pinned worktree `target/bench24f`):
  ratios 58.1x/35.5x/51.1x/20.9x/>32.6x/>52.6x; the armeabi
  libgame leg ran at load 5.87 so its 2,726 ms understates the
  fix (controlled: 1,506 ms), and the VM restarted mid-round
  so absolute times are not comparable to round 23 — see the
  caveats in `docs/round24/benchmarks.md`.
- Parity: no items landed (round spent on differential +
  benchmarks). `java` first, then `arch_wasm`/`asm_wasm`,
  carried to round 25. See `docs/round24/parity.md`.

## Current state

- Workspace loads whole: 16 member crates (`util`, `core`, `io`, `bin`,
  `arch`, `anal`, `esil`, `debug`, `search`, `hash`, `crypto`, `shell`,
  `ghidra`, `symbolic`, `ffi`, `cli`), Rust 1.100.1, edition 2024.
- `cargo test --lib --workspace`: **238 tests pass, 0 fail**. CLI
  integration tests: 10 pass. Harness tests (`diff_harness`,
  `diff_test`): 4 pass on fixture copies. `cargo fmt --check` clean.
- `cargo clippy --workspace --all-targets`: 0 errors, 0 warnings.
- `core` now delegates parsing to `r2bin`, disassembly/assembly to
  `r2arch`, hashing to `r2hash`, and searching to `r2search`; the
  session view and the binary parser agree on every fixture
  (regression test `core_and_bin_agree_on_fixture_copies`).
- Benches are wired into their owning crates (criterion 0.5.1) and
  have been run; see `docs/benchmarks.md` for the measured numbers.
  Fuzz targets build with `cargo +nightly fuzz build` (nightly
  toolchain installed for this); hyperfine 2.0.0 is installed via
  cargo and `scripts/bench.sh` uses it when present.
- Release build (`cargo build --release -p r2cli`) succeeds; all 9
  binaries built. Smoke-tested on copies of the fixtures (see below).
- `docs/parity.md`: 558 items inventoried, **107 checked**
  (round 9). `docs/benchmarks.md` holds measured numbers with
  raw JSONs in `docs/benchmarks/raw/`.

## What is built

- `util`: hex, base64, bits, endian, address ranges, number parsing.
- `io`: file, mmap, memory, null, sparse backends; maps, vaddr translation.
- `bin`: ELF32/64, PE32/32+, Mach-O + fat, COFF via goblin; sections,
  symbols, imports, exports, strings; truncation sweeps assert no panic.
- `arch`: capstone disassembly (x86, arm, arm64, riscv, mips, sparc,
  ppc) plus hand-written x86-64/aarch64 fallback decoder and assemblers.
- `anal`: function discovery, basic blocks, CFG, xrefs.
- `esil`: stack machine (registers, memory, conditionals, step limit).
- `core` + `shell`: config, flags, seek, commands (`i`, `s`, `pd`, `px`,
  `aaa`/`afl`/`af`, `e`, `f`, `/`, `#`, `w`, `?`, `q`, …), REPL, batch.
- `ffi`: pipe protocol (null-terminated, JSON, JSON-lines).
- `cli`: `r2`, `rabin2`, `rasm2`, `radiff2`, `rahash2`, `rafind2`,
  `ragg2`, `rax2`, `r2agent`.
- `hash`: md5/sha1/sha256/sha512, crc32/crc16, adler32, xxhash64, entropy.
- `search`: hex patterns with wildcards, bounded regex, strings, values.
- `crypto`: AES, DES/3DES, RC4, XOR, codecs, entropy heuristics.
- `debug`: backend trait, Linux ptrace backend, emulated process.
- `ghidra`: IR lifter + structured decompiler for small x86-64/aarch64
  functions. `symbolic`: symbolic expressions, linear solver, ESIL
  emulator, path explorer.
- Harness: `tests/diff_test.rs`, `tests/diff_harness.rs`,
  `scripts/diff_test.sh` — copies fixtures to a scratch dir and runs
  our binaries on copies only. Fixture copies live in guard objects
  that remove their temp dir on drop, and `scripts/diff_test.sh`
  removes scratch dirs from earlier runs, so copies no longer
  accumulate under `target/r2diff-*/`. Reference comparison gated
  behind `R2_DIFF_REFERENCE`, off.

## Smoke test (release binaries, fixture copies only)

- `rabin2 -I` on arm64 `libgame.so`: elf, arm64 64, entry `0xe13a0`,
  21 sections, 1279 symbols — matching the `r2bin` crate exactly.
  The earlier disagreement (20 / 1277) is fixed: the session parser
  used to drop the null section header and every unnamed symbol, while
  the binary parser keeps the null header and unnamed symbols with a
  nonzero address (the two section symbols for `.text` and
  `.data.rel.ro`).
- `rahash2 -a md5/sha256`, `rax2 0x1000` → 4096, `rasm2 "push rbp; ret"`
  → `55c3`, `radiff2` arm64 vs arm libgame, `rafind2 -s test`, and
  `r2 -q -c 'i; q'` all work. `r2agent` JSON round-trip works.

## Reference baseline (2026-12-03)

The user confirmed in plain words on 2026-12-03 that building and
running the reference checkout is OK, clearing the earlier blocker.
Source: `~/workspace/reference/radare2/`, git commit `7e560e4`
("Fix leaks in the dol bin plugin"). The source tree was not modified;
`git status` is clean after the build. Build artifacts live inside the
checkout (in-place build); the install prefix is separate.

Build commands (run from `~/workspace/reference/radare2/`):

```
./configure --prefix=$HOME/workspace/reference/install
make -j2
make install
```

All three exited 0. `make -j2` took about 11 minutes. No `apt-get`
was run. `meson` and `ninja` are not present on this VM; they were not
needed — the `configure`/`make` build was used.

Configure result: version 6.2.7, `PREFIX =
/home/hatch/workspace/reference/install`, host/target
`x86_64-unknown-linux-gnu`, gcc 13.3. Bundled capstone-v5 and zydis
were used (`USE_CAPSTONE = 0`, `USE_ZYDIS = 0` — no system copies);
QuickJS enabled (`WANT_QJS = 1`); libatomic forced. Optional system
libraries not found, built without them or with bundled fallbacks:
libgmp, OpenSSL, libmagic, xxhash, libzip, liblz4, squashfs, gperf.
One build warning (const qualifier in `libr/core/p/newprj/load.inc.c`)
and one ignored `Error 127` for the missing `xattr` tool in
`libr/lang` (a macOS-only helper); neither affects the binaries.

Install prefix: `/home/hatch/workspace/reference/install` (97 MB).
Binaries in `<prefix>/bin`, libraries in `<prefix>/lib`. The binaries
carry no rpath, so they need
`LD_LIBRARY_PATH=$HOME/workspace/reference/install/lib` at runtime
(or the same prefix on the loader path).

Built binaries and versions (`-v` output, all identical except the
program name):

| binary | path | version |
|---|---|---|
| `r2` | `/home/hatch/workspace/reference/install/bin/r2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `radare2` | `/home/hatch/workspace/reference/install/bin/radare2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `rabin2` | `/home/hatch/workspace/reference/install/bin/rabin2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `rasm2` | `/home/hatch/workspace/reference/install/bin/rasm2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `radiff2` | `/home/hatch/workspace/reference/install/bin/radiff2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `rahash2` | `/home/hatch/workspace/reference/install/bin/rahash2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `rafind2` | `/home/hatch/workspace/reference/install/bin/rafind2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `ragg2` | `/home/hatch/workspace/reference/install/bin/ragg2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `rax2` | `/home/hatch/workspace/reference/install/bin/rax2` | radare2 6.2.7 +1 abi:202 @ linux-x86_64 |
| `r2agent` | `/home/hatch/workspace/reference/install/bin/r2agent` | r2agent 6.2.7 +1 abi:202 @ linux-x86_64 |

Each also prints a second line: `birth: git.6.2.7
2026-12-02__19:29:45`.

Smoke tests (fixture copies only, in `/tmp/r2smoke/`):

- `rabin2 -I` on a copy of arm64 `libgame.so`: `arch arm`, `bintype
  elf`, `bits 64`, `class ELF64`, `binsz 5388776`, `canary true`.
- `r2 -qc 'i; q'` on the same copy: opens the file, `size 0x523f28`,
  `mode r-x` (plus a hint that relocs are not applied by default).
- `rax2 0x10` → `16`, `rax2 16` → `0x10`.
- `rasm2 -a arm -b 64 "ret"` → `c0035fd6`.

The baseline is ready: all ten binaries run, so the harness can now
enable its reference side (`R2_DIFF_REFERENCE`) for differential
testing and measured benchmarks.

## CI (2026-12-02)

- Workflow `.github/workflows/ci.yml` validated and corrected; the YAML
  parses and the matrix loads as 13 jobs: Linux x86_64/aarch64/armv7/
  riscv64, Android aarch64/armv7/x86_64, macOS x86_64/aarch64, Windows
  x86_64/aarch64, FreeBSD x86_64, OpenBSD x86_64.
- Fixes to the workflow: toolchain action changed to
  `dtolnay/rust-toolchain@master` with an explicit `toolchain: 1.100.1`
  input (the documented form when a toolchain input is given); the
  `macos-13` runner (retired 2025-12-04) replaced with `macos-15-intel`;
  Windows AArch64 moved from `cross` on a Windows runner (no container
  engine there) to the native `windows-11-arm` runner; Test/Clippy
  gating changed from the string `if: "!matrix.cross"` (always true)
  to `${{ !matrix.cross }}`; build/test/clippy now pass `--workspace`
  explicitly; `cross` is installed from a prebuilt binary
  (`taiki-e/install-action@cross`) instead of compiled on every run;
  Android jobs added (`aarch64-linux-android`,
  `armv7-linux-androideabi`, `x86_64-linux-android`); OpenBSD kept
  non-blocking because `cross` 0.2.5 ships no stock image for
  `x86_64-unknown-openbsd`.
- Toolchain on this VM: Rust 1.100.1; `cross` 0.2.5 installed
  (`cargo install cross --locked`). Rust std targets added for the
  pinned 1.100.1 toolchain: `aarch64-unknown-linux-gnu`,
  `armv7-unknown-linux-gnueabihf`, `riscv64gc-unknown-linux-gnu`,
  `x86_64-pc-windows-gnu`, `x86_64-apple-darwin`,
  `aarch64-apple-darwin`, `aarch64-linux-android`,
  `armv7-linux-androideabi`, `x86_64-linux-android`.
- Local verification on this Linux VM:
  - `cargo fmt --check`: clean.
  - `cargo clippy --workspace --all-targets -- -D warnings`: 0
    warnings, 0 errors.
  - `cargo test --lib --workspace`: 123 passed, 0 failed.
  - `cargo check --workspace --target <t>` for all 9 non-host
    targets fails on `capstone-sys` 0.17.0 only: its C library needs a
    target C compiler this VM does not have (`aarch64-linux-gnu-gcc`,
    `arm-linux-gnueabihf-gcc`, `riscv64-linux-gnu-gcc`,
    `x86_64-w64-mingw32-gcc`, `aarch64-linux-android-clang`,
    `arm-linux-androideabi-clang`, `x86_64-linux-android-clang`; the
    Darwin targets fail because host `cc` rejects Apple's `-arch`
    flag). No Rust code failed in the full workspace check.
  - The ten crates that do not depend on the C library (`r2util`,
    `r2io`, `r2bin`, `r2search`, `r2hash`, `r2crypto`, `r2esil`,
    `r2debug`, `r2ghidra`, `r2symbolic`) check clean on all 9 targets
    after the two fixes below.
  - `cross build --release --target aarch64-unknown-linux-gnu`:
    fails with "no container engine found" — neither Docker nor
    Podman is installed on this VM.
  - `cargo build --release --target aarch64-unknown-linux-gnu`:
    fails at `capstone-sys` for the missing `aarch64-linux-gnu-gcc`.
- Fixes made while checking targets:
  - `crates/debug/src/ptrace.rs`: `execv` and `argv` now use `c_char`
    instead of `i8` — on ARM/RISC-V Linux `c_char` is `u8`, so the old
    code did not compile there. Register read/write is now only
    compiled for x86-64 and AArch64; other Linux architectures return
    Unsupported instead of failing to build (`UserRegs` only exists
    for those two).
  - `crates/io/src/backend.rs`: `FileBackend` no longer imports
    `std::os::unix::fs::FileExt` unconditionally; Unix uses
    `read_at`/`write_at`, Windows uses `seek_read`/`seek_write`, and
    other targets use seek plus read/write on a cloned handle.
- Still cannot be verified on this VM:
  - No green CI run has happened on hosted runners; the macOS,
    Windows, FreeBSD, OpenBSD, and Android jobs need real runners.
  - Full workspace builds for non-host targets need a container
    engine for `cross` (Docker/Podman) or the target C toolchains
    listed above, plus an Apple SDK for the Darwin targets.
  - OpenBSD needs a custom `cross` image or a native runner.

## Known limitations

- Decompiler: small functions only; no type recovery, alias analysis,
  switches, FP/SIMD, indirect calls. Symbolic engine: linear
  constraints exact, non-linear only by bounded brute force.
- PE base relocations not parsed; ELF imports carry an empty `lib`
  field; Mach-O export addresses fall back to file offset.
- 16-bit x86 and SystemZ disassembly are unsupported: the arch crate
  has no mode for them. Branch instructions now use the short form
  when the target is in range, so assembled label jumps encode
  shorter than before.
- Differential fixture test (`fixtures_parse_hash_and_search`) takes
  ~90 s over the large fixtures.
- No green CI run yet; see the CI section above for what was validated
  locally and what needs hosted runners.

## What is blocked

- The reference baseline is now built and runnable (see "Reference
  baseline (2026-12-03)" above): all ten binaries work from
  `/home/hatch/workspace/reference/install/bin` with
  `LD_LIBRARY_PATH` set to the install `lib` dir. The harness can
  enable its reference side (`R2_DIFF_REFERENCE`) for differential
  testing and measured benchmarks.
- Cross-compilation targets in CI (aarch64, armv7, riscv64, macOS,
  Windows, FreeBSD, OpenBSD) need `cross` and the relevant toolchains
  on their runners; the workflow is corrected but has not had a green
  run yet, and this VM cannot build the full workspace for non-host
  targets (see the CI section).

## Inventory basis

Counts in `docs/parity.md` were obtained by reading the reference tree:

- 19 entries under `binr/`; 25 directories under `libr/`.
- 90 architecture plugin directories under `libr/arch/p/`.
- 95 `bin_*.c` files under `libr/bin/p/`; 53 `io_*.c` under `libr/io/p/`;
  42 assembler plugins under `libr/asm/p/`.
- 756 config variables defined with `SET*` macros in
  `libr/core/cconfig.c`.
- 53 top-level command letters; 124 command handler functions.
- 1103 files under the reference `test/db/` tree.

# Decisions — archive (rounds 7–18)

Older entries moved out of the main file on 2026-12-05 to keep it readable. Content is unchanged, only relocated.

## Analysis round 7 (2026-12-03)

- Strong prologues are contextual: a strong prologue starts a
  function only at a boundary (section start, after a terminator,
  or after all-zero padding). Mid-function saves no longer start
  functions unconditionally. After a terminator, a prologue found
  within 13 instructions is walked back over a PC-relative load
  (ARM `ldr Rd, [pc]` only; the AArch64 `adrp`/`adr`/`ldr`-literal
  walk-back was tried and reverted — it moved ~367 real starts 4
  bytes too early). AArch64 callee-saved `stp x19..x28` counts as a
  weak prologue. Net effect on libcocos arm64: only-ours 16,842 ->
  2,704 for a small recall cost.
- The reference's `aaa;afl` lists PLT stub functions. On libcocos,
  17,273 of 17,352 reference-only functions (arm64) and 13,180 of
  16,862 (armeabi) fall inside `.plt`, which the sweep used to skip.
  `analyze_all` now seeds every PLT stub that is a direct `bl`
  target (plus the PLT0 resolver), with the stub size from the
  `PltLayout` derivation and the reference's naming
  (`sym.plt.<name>` on AArch64, `fcn.<addr>` on ARM32). Seeding `b`
  targets as well was tried and reverted (thousands of false
  positives). On armeabi libcocos this adds ~4,230 functions the
  reference does not list — real `bl` instructions to defined-symbol
  stubs the reference omits; no discriminator was found, and the
  recall gain (72.0% -> 93.8%) was kept over the precision cost
  (79.4% -> 78.5%).
- Forcing the Thumb sweep on armeabi libcocos was tried and
  reverted: +50 shared functions for +8,125 only-ours. That
  fixture's `.text` is predominantly ARM, and `.ARM.attributes`
  Tag_THUMB_ISA_use does not discriminate between the armeabi
  fixtures, so no Thumb fallback is kept.

## CI round 8 (2026-12-03)

- `actions/checkout@v4` -> `@v5` in `.github/workflows/ci.yml`.
  v4 runs on the Node.js 20 action runtime, which GitHub
  deprecated and removed from hosted runners in September 2026;
  v4 steps now warn on every run and are on the path to failing.
  v5 is the first major declaring `node24`, with no input
  changes for a plain checkout. `dtolnay/rust-toolchain@master`
  and `taiki-e/install-action@cross` need no bump: both are
  composite actions with no Node runtime.
- Runner labels re-verified against GitHub's hosted-runner
  reference (Dec 2026): `ubuntu-24.04`, `macos-15-intel`,
  `macos-latest` (M1 arm64), `windows-latest` (x64),
  `windows-11-arm` all exist and are current.
- The capstone-sys cross failure needs no workflow fix. Cross's
  `targets.toml` marks all seven non-OpenBSD cross targets
  (`aarch64-unknown-linux-gnu`, `armv7-unknown-linux-gnueabihf`,
  `riscv64gc-unknown-linux-gnu`, `aarch64-linux-android`,
  `armv7-linux-androideabi`, `x86_64-linux-android`,
  `x86_64-unknown-freebsd`) `cpp = true`, and the stock images
  export `CC_<target>` / `CXX_<target>` /
  `CARGO_TARGET_<TARGET>_LINKER` pointing at the target gcc,
  which the `cc` crate that `capstone-sys` 0.17.0 builds through
  reads. The local failure (`cargo check` on the host, missing
  `aarch64-linux-gnu-gcc` etc.) is a host-toolchain gap, not a
  workflow defect; under `cross` on a hosted runner the C
  library should build. Feature-gating capstone was rejected:
  `r2arch` is a non-optional dependency of `r2core` and `r2anal`,
  so gating it would be a large refactor for a problem cross
  already solves.
- OpenBSD still has no stock cross image: `x86_64-unknown-openbsd`
  is absent from cross's `targets.toml` entirely, so that job
  stays `allow_failure` until a custom image exists. No green
  hosted CI run exists yet; the next step is a push to trigger
  the hosted runners.
- `scripts/e2e_bench.py` used `tempfile.mkdtemp` with no `dir`,
  i.e. `/tmp`; it now uses `target/scratch-bench` in the
  workspace like `scripts/compare_bench.py`, per the
  workspace-only rule.

## Benchmarks round 8 (2026-12-03)

- Full head-to-head re-measurement on all six fixtures is in
  `docs/benchmarks.md` ("Measured 2026-12-03 (round 8)"), raw
  JSON in `docs/benchmarks/raw/compare_round8.json`. Headline:
  `aaa` still 46–110x faster than the reference where it
  finishes, and finishes on both libUE4 fixtures where the
  reference times out past 600 s — but `aaa` wall time rose vs
  round 6 on libUE4 arm32 (21.1 s -> 87.1 s), libUE4 arm64
  (43.0 s -> 50.7 s) and libgame arm32 (0.95 s -> 1.67 s) at
  unchanged RSS, flagged as a possible real cost of finding
  more functions vs load noise from parallel round-8 work; it
  needs a quiet re-run or a profile, not an assumption either
  way. Search on armeabi libcocos is the only fast leg where
  the reference wins on time (258.4 ms vs 228.3 ms).
- The first benchmark run was killed mid-fixture by a VM
  restart (no OOM evidence); it was resumed for the last
  fixture only, which re-ran the shared legs — both runs'
  shared-leg values are recorded in the doc.

## Parity round 8 (2026-12-03)

- Demanglers live in `crates/bin` (`demangle.rs` + `msvc.rs`), following
  round 7's `demangle_rust` precedent: a demangle function plus tests
  is the parity unit. They are not wired into `r2anal::demangle` (that
  crate is owned by another worker this round).
- MSVC demangler covers the common forms (functions, member functions,
  ctors/dtors/operators, variables, templates, pointers/references/
  arrays/function pointers, name and type back-references, RTTI `.?`
  names, and the Itanium-RTTI fallback for `_Z`-less names). It
  deliberately returns None for member-function pointers, C++/CLI
  handles, `??_C@_` string literals, vtordisp/`$B` thunks and
  `??_R` RTTI names other than the plain form, matching the reference
  demangler, which rejects those too.
- Java demangler follows the reference's JVM descriptor rules,
  including its 255 argument-slot and array-dimension limits and its
  rejection of void arguments and void arrays. Class names need no
  package: `Lbad;` demangles, as the reference shows.
- ObjC demangler covers `_OBJC_Class_`/`_OBJC_CLASS_$_`/`_OBJC_IVAR_$_`
  and both Apple (`+[C m:a:]`) and GNU (`_i_C__m_a`) method forms;
  `_OBJC_METACLASS_$_` and methods with no name stay untouched, as in
  the reference.
- `rahash2` accepts `sip` and `strhash` even though the reference's
  `rahash2 -a` rejects them (they are not in its name table); both are
  real reference algorithms (SipHash-2-4 in `libr/muta/hash/sip.c`,
  the wyhash-style mix in `libr/util/str.c`), and the diff harness
  does not compare `rahash2 -a all`. `strhash` hashes bytes up to the
  first NUL, like the reference's C-string treatment.
- `ssdeep` output is the reference's text form (`3:uG:uG`), not hex,
  so `r2hash` has a `finish_text` path for it.
- SM4 constants (S-box, FK, CK) were transcribed from the reference
  header `libr/include/r_muta/r_sm4.h` and cross-checked against an
  independent implementation of the SM4 spec and a C oracle built
  against the reference libraries.
- `gzip://` decompresses the whole file into memory, clamps writes to
  the decompressed size, and never writes changes back, matching the
  reference plugin (which logs that write-back is not yet supported).
- `ihex://` and `srec://` keep a sparse image filled with 0xff.
  `ihex://` writes rewrite the whole file as canonical ihex text
  (16-byte records, `04` record on upper-address change, EOF record),
  as the reference does on every write; `srec://` is read-only, as
  the reference has no write for it. Bounds (`min`/`max`) ignore
  all-0xff data, as the reference's `update_bounds` does.
- `SparseBackend` now merges adjacent/overlapping writes into one
  chunk (later bytes win), like the reference sparse buffer, so ihex
  dumps emit 16-byte records instead of one short record per write.
- The `anal` library-module parity line stays unchecked: the reference
  `libr/anal` is 38 core files plus 14 analysis plugins (variables,
  types, calling conventions, control-flow graph), while `crates/anal`
  is only function-boundary/xref detection. It does not cover the
  core surface.

## Analysis round 8 (2026-12-03)

- Vtable scan name check relaxed (crates/anal `vtable_names`): the
  old all-alphanumeric-or-`_` check rejected typeinfo names of
  `std::__function::__func` lambda objects, which contain `$_0`.
  The check now requires a leading alphanumeric and allows `$`;
  the demangle check remains the real filter. On armeabi libcocos
  the scan went from 16 vtables / 71 entries to 692 / 6,177, and
  only-ref fell 3,703 -> 134 (2,445 `virtual_*` + 1,165
  `entry.init*` recovered).
- `name_init_array` (core) now adds missing `.init_array` targets
  as functions (`entry.initN`, numbered over non-zero entries in
  file order), guarded to executable-section targets; it used to
  only rename functions the sweep already found.
- Shadowed-start merge (core `drop_shadowed_functions`, anal
  `is_shadowed_start`): when two function starts are <=16 bytes
  apart, the gap decodes exactly with no terminator, and the later
  start opens with a prologue, the later one is dropped — a symbol
  at a PC-relative load with the frame save a few bytes later, or
  an AArch64 FP save before the `stp x29, x30`, used to list both
  the real start and the frame save. It runs after the symbol
  pass and before the `.init_array`/vtable passes. It drops
  1,488 old only-ours on arm64 libcocos for 46 lost ref functions
  (all symbol-prev cases where the reference lists both starts);
  811 / 703 / 120 dropped on the other fixtures for 41 / 5 / 1
  lost. The functions list is kept sorted by `add_function`, so
  consecutive pairs are adjacent in address.
- AArch64 FP saves (`str`/`stp` of `d8`..`d15` off sp) as prologues
  was tried and reverted: the masks were verified against capstone
  by bit-flipping (`stp` D is `(w & 0xff40_0000) == 0x6d00_0000`,
  bit 22 clear selects the store; `str` D is
  `(w & 0xffc0_0400) == 0xfc00_0400`, bit 11 is pre-index), but the
  sweep then moved ~1,000 starts 4-8 bytes earlier than the
  reference on arm64 libcocos (857 paired with a new only-ours,
  only-ref 145 -> 1,100). The reference starts such functions at
  the `stp x29, x30`, not at the FP save, except where a symbol
  forces the earlier address — and the merge above already handles
  that case.
- Seeding `b` (tail-call) targets as PLT stubs was tried again
  with the new evidence that the 66 arm64-libcocos only-ref PLT
  stubs are all `b` targets, and reverted again: it added ~2,480
  stubs the reference does not list on arm64 libcocos for those
  66, and recovered none on armeabi libcocos. The reference's
  `aac` evidently does not seed `b` targets generally; how it
  lists those 66 is still unexplained.
- The armeabi-libcocos 4,230 PLT discriminator is still not
  found: ruled out defined vs undefined symbols, binding,
  whether the real function is listed, call-site reachability
  inside ref-listed functions, call-site relocations (the file
  has no `R_ARM_CALL`/`R_ARM_JUMP24`/`R_ARM_PC24` at all), and
  caller Thumb/ARM mode via dynsym parity. Leading hypothesis is
  that the reference's linear decode loses sync and misses some
  `bl`s; left as residual.
- Vtable entries the reference does not list: after the relaxed
  scan, armeabi libcocos gained 1,443 `virtual_*` only-ours.
  No discriminator found — first instruction (`b` to a PLT stub,
  bare `bx lr`, or other) and `virtual_N` slot do not separate
  them from the 3,651 recovered entries, and both populations
  come from vtables in `.data.rel.ro`.
- Name agreement was not improved this round. The largest bucket
  on armeabi libcocos is the reference naming 3,599 functions
  `class.<Class>` where we name `method.<Class>.<method>` (e.g.
  `AA12::updateItemStep(float)`); the rule that makes the
  reference choose `class.` for some methods and `method.` for
  others (e.g. `AA12::getWeaponRect`) was not found — it comes
  from `r_core_bin_classes` (`libr/core/cbin.c`), and the ELF
  plugin reports no classes, so the class list is built
  elsewhere in the reference. Template-name shortening and
  virtual-signature handling were likewise left unverified.
- ARM32 over-seeding (class B uncontained functions, ~14k on
  armeabi libcocos) is still open: the reference's `aaa` runs the
  prelude search only for 64-bit ARM, so 32-bit ARM analysis is
  reachability-only. A full ARM32 reachability redesign (drop
  prologue-only starts, add data-ref seeding) was not attempted.

## Round 9 — analysis (2026-12-03)

- 32-bit ARM is now reachability-only (no blind prologue scan);
  functions come from entry/symbols/imports/PLT/`.init_array`/
  vtables plus mode-aware `aac`-equivalent call targets. Net:
  armeabi libcocos only-ours 16,056 -> 7,416 with `both` +36;
  armeabi libgame only-ours 2,462 -> 1,185 with `both` -670
  (tail-call/`aar`/`aaef`-only functions lost).
- `class.`/`method.` naming implemented from
  `r_core_bin_classes` (demangled-symbol derivation,
  `r_name_filter_utf8`, collision fallback); name agreement
  +7,298 on armeabi libcocos, +6,959 on arm64 libcocos.
- Fixed latent `add_functions_sorted` duplicate bug (dropped
  both copies; now keeps existing) — exposed by the redesign
  seeding PLT stubs before `seed_plt_functions`.
- Shadowed-start merge corrected to a fall-through
  discriminator (Ret/Jmp/Trap/noreturn-call block the merge;
  conditional branches and returning calls do not).
- Vtable discriminators ruled out by measurement: offset-to-top
  <= 0 and the reference's read-only-section list (both no
  effect). `__func` vtable entries: reference's `avrr`
  truncates a vtable at the first slot with an xref
  (virtual-call load); replicating it needs `aar`-level
  analysis — not done this round. Removing the `name_vtables`
  create-branch was measured net-negative and reverted.
- PLT-stub discriminator for defined symbols still not found;
  `anal.plt`, `anal.imports`, the `sym.plt.*` flag, hints,
  valid flag, relocs, and `afva`/entries all ruled out by
  direct reference bisection (stub 0x19e6360, armeabi libcocos).
- Differential round 9 (game fixtures): 76/80, 4 mismatches
  all `aaa;afl`; full 120-case run (incl. libUE4) pending at
  the time of the analysis report.

## Round 9 — parity (2026-12-03)

- Round 9 parity: demangle_pascal/dlang/ibmxl,
  muta_base91/punycode/bech32/aes_wrap/add, io_cyclic/io_bits,
  arch 6502/chip8/bf implemented as faithful ports of the
  reference sources, each with unit tests and CLI checks
  against the reference binaries; parity 94 -> 107/558.
- D demangler reproduces the reference's rejection of the `I`
  ("in") storage class in `_D3std5stdio7writelnFIAyaZv`, even
  though libiberty accepts it — the reference's `dlang.c`
  only handles K/J/L/M.
- Bech32 reproduces the reference quirk that
  `bech32_final_constant` returns 1 for both bech32 and
  bech32m, so only checksum-1 strings decode.
- Punycode reproduces the reference's trailing `-` on
  all-ASCII input; encode rejects invalid UTF-8 where the
  reference's hand-rolled decoder accepts some overlong
  forms (documented divergence).
- `muta_add` could not be verified through the installed
  reference `rahash2 -a add` (it lists `add` in `-L` but
  rejects it at runtime); vectors follow
  `libr/muta/p/muta_add.c` directly.
- bf decoder reproduces the reference quirk that the repeat
  count is printed for every byte but only `>`, `<`, `+`, `-`
  consume the run.
- CHIP-8 `0x5000`/`0x9000` reproduce the reference exactly:
  `0x5XYN` is always a conditional skip, `0x9XYN` only when
  N==0.
- `io_rbuf` skipped as not portable to Rust (raw-pointer
  wrapper); `io_xalz` skipped (needs LZ4, no crate in
  workspace); `io_self` skipped (1002 lines).

## Benchmarks round 9 (2026-12-03)

- The round-8 `aaa` wall-time rise was a quadratic in
  `Core::add_function_with_size`: push + a full `sort_by_key`
  after every insert, O(n^2) in the function count, which the
  round-7/8 analysis work pushed to 251,318 on libUE4 arm32
  (micro-benchmark: 9.47 s at n=76,042, 36.49 s at n=150,000).
  The fix inserts at the binary-search position; `afl` output
  is byte-identical before/after, and user CPU fell 3.9x on
  libUE4 arm32 (85.9 s -> 21.9 s), 2.6x on libcocos arm32,
  1.1x on libgame arm32, at unchanged RSS. Isolated A/B in a
  clean worktree at HEAD 5b0ba5b vs HEAD + only this fix.
- Round-9 head-to-head on the two armeabi-v7a fixtures is in
  `docs/benchmarks.md` ("Measured 2026-12-03 (round 9)"), raw
  JSON in `docs/benchmarks/raw/compare_round9.json`. Headline:
  libUE4 arm32 `aaa` 87.1 s -> 31.8 s at 402 MiB RSS,
  reference still timing out past 600 s; libgame arm32 `aaa`
  1,877 ms vs reference 104,878 ms. A VM restart killed the
  first run mid-fixture (no OOM evidence); it was resumed for
  the libUE4 fixture only, which re-ran the shared legs.
- Search RSS is now below the reference everywhere
  (4.6-4.7 MiB vs 16.4 MiB): `rafind2` uses a new
  `Core::open_raw` / `open_core_raw` that skips the binary
  parse, which on libcocos meant ~70k symbols kept twice as
  owned Strings. The scan itself already streamed in 1 MiB
  chunks; the parse was the whole remaining cost. `rahash2`
  still parses on open; its 102 MiB RSS on the 100 MiB buffer
  is the whole-buffer read, left alone.

## CI round 9 (2026-12-03)

- Verified `git remote -v` is empty and `.git/config` has no
  `[remote]` section; no remote URL exists in docs, README, or
  the environment. No hosted CI run is possible until the user
  creates a GitHub repo and adds the remote — not done here,
  it needs the user's account.
- `actions/checkout@v5` -> `@v7` in `.github/workflows/ci.yml`.
  v7.0.1 is the current major (v7.0.0 released 2026-06-18); its
  only breaking change blocks fork-PR checkout under
  `pull_request_target` / `workflow_run`, neither of which this
  workflow uses (only `push` + `pull_request`), so the gate is
  inert here. The same refusal was already backported to
  v5.1.0/v6.1.0, so this is currency, not a behavior fix.
  `dtolnay/rust-toolchain@master` and
  `taiki-e/install-action@cross` need no bump (composite
  actions, no Node runtime; cross's latest release is still
  0.2.5).
- Push trigger `branches: [main]` -> `[main, master]`: the
  local branch is `master`, so a push of the current branch
  would have triggered zero runs. Recommend renaming local
  `master` -> `main` before the first push; the `master` entry
  is then inert.
- Runner labels re-verified against GitHub's hosted-runner
  reference (Dec 2026): `ubuntu-24.04`, `macos-15-intel`,
  `macos-latest` (M1), `windows-latest`, `windows-11-arm` all
  still exist and are current.
- Local re-verification (logs in `target/ci-round9/`):
  capstone-free crates (`r2util`, `r2io`, `r2esil`, `r2debug`,
  `r2search`, `r2hash`, `r2crypto`, `r2ghidra`, `r2symbolic`)
  `cargo check` PASS on all 12 locally checkable targets
  (installed the 3 missing std targets: freebsd,
  aarch64/x86_64-pc-windows-msvc). Full-workspace `cargo check`
  passes on host Linux and FreeBSD; the other 10 targets fail
  only in the `capstone-sys` 0.17.0 build script — missing
  `aarch64-linux-gnu-gcc`, `arm-linux-gnueabihf-gcc`,
  `riscv64-linux-gnu-gcc`, `*-linux-android-clang`,
  `lib.exe` (MSVC), or host gcc rejecting `-arch` (Apple).
  Host-toolchain gap, not a workflow defect; `cross` on a
  hosted runner provides those compilers. The FreeBSD local
  PASS is a `cargo check` artifact (`cc-rs` falls back to host
  `cc`, check never links) — the hosted `cross build` is the
  real proof.
- OpenBSD is doubly blocked, new finding: `rustup target add
  x86_64-unknown-openbsd` fails on 1.100.1 ("no prebuilt
  artifacts available"), so the hosted OpenBSD job fails at
  the Install Rust step before ever reaching the missing cross
  image. Job stays `allow_failure`; unblocking it needs a
  custom image and a from-source std (or a different
  toolchain).
- Green-run checklist: user creates the GitHub repo, adds the
  remote, settles the branch name (recommend `main`), pushes.
  Expected first hosted run: 12/13 green, OpenBSD failing but
  allowed. Optional follow-up, not done: add
  `Swatinem/rust-cache` — without it all 13 jobs build from
  scratch on every push.

## Round 10 — analysis (2026-12-03)

- Root cause of the libgame recall loss found: `map_symbols`
  masked the Thumb low bit for all ARM Func symbols, so
  `arm_hints` never produced a Thumb hint and the sweep decoded
  everything as ARM. Fix: `Symbol.thumb` from the raw address
  low bit, `blx #imm` mode-switch in the disassembler, and a
  mode-aware recursive call expansion (`expand_arm_calls`,
  `arm_expand_calls`), plus an `effective_entry` fallback
  (`.init.text` -> `.text` when `e_entry` is 0). Armeabi
  libgame: both 10,686 -> 11,353, only-ref 832 -> 165,
  only-ours 1,185 -> 918; name agreement 98.4%. Cost: libgame
  arm32 `aaa` 1,877 ms -> 2,658 ms (+41.6% vs round 9).
- Single-slot vtables (`n >= 2` -> `n >= 1` in
  `vtable_names`): pure win, libgame both +13.
- (a) PLT-stub discriminator: bisect is decisive — `aac`
  alone creates stub 0x19e6360, but after `aa` runs first,
  `aac` does NOT create it, and it stays absent through full
  `aaa`. The omission is ORDER-dependent, not a per-stub
  property. Ruled out as static discriminators on all 20,531
  stubs: defined-ness, GOT value, binding, call-site count,
  call-site location, containing-function kind, name kind.
  Omission is position-dependent (call-site bands ~0% to 35%
  omitted). No implementable rule found; replicating the
  reference's exact `aa`-then-`aac` interaction was judged out
  of scope for this round. These 4,230 stubs may be an r2
  ordering artifact.
- (b) `__func` vtable slots: corrected an address error
  (earlier "0x1a3c368" was a file offset; true vaddr
  0x1a3d368). `av` finds all 9 methods of that vtable (no
  truncation in the search); `axt` shows no xrefs to any slot
  after `aac; aar` and after full `aaa`; but `avrr` creates no
  `method.*` flag for slot 1 (0x10afaac), so `af @@ method.*`
  never analyzes it — while slot 0 gets a flag and appears in
  afl. The omission is driven by r2's class-DB method-flag
  semantics for shared thunks, not by thunk shape or xref
  truncation. Dropping `b`-to-PLT / `bx lr` vtable thunks was
  measured net-negative (both vs only-ours 576/266 and
  401/197) and not implemented.

## Round 10 — parity (2026-12-03)

- Round 10 parity: arch m68k_cs / s390 / xcore_cs /
  m680x_cs / tms320 / evm / bpf_cs (capstone-wired, reference
  quirks ported, 58/58 differential battery
  `target/parity10/diff_arch.sh`), bin te / nes / bios / wad
  (synthetic fixtures, `rabin2` comparison); parity
  107 -> 118/558. Lib tests 238 -> 275.
- Not checked off: sh_cs, tricore_cs (need capstone 5.x Rust
  bindings; capstone 0.13 / bundled 5.0.0 has neither),
  xtensa, avr (no capstone support), mips_gnu, x86_nz, bpf
  (hand-written plugin), cgc (writer only, not a parser),
  mz, ne, bflt, pyc (larger than the four formats finished).

## Benchmarks round 10 (2026-12-03)

- Differential round 10 (`target/r2diff-ref10/summary.tsv`,
  one full driver run + a resume after a VM restart killed
  the first run mid-fixture-3; merged into one 120-row
  summary with the driver's own `compare()`): **114 match,
  4 mismatch, 2 ref-errors** — same headline as rounds 6-9.
  All 4 mismatches are `aaa;afl` on the game fixtures; the
  2 ref-errors are reference `aaa` timeouts on libUE4.
  Overlap moved only on armeabi libgame (see analysis).
- `aaa` (round 10, hyperfine 2.0.0, all 6 fixtures; raw JSON
  `docs/benchmarks/raw/compare_round10.json`): libgame
  arm64 970 ms vs 98,896 ms ref; libgame arm32 2,658 ms vs
  87,989 ms ref; libcocos arm64 5,597 ms vs 409,992 ms;
  libcocos arm32 10,727 ms vs 228,873 ms; libUE4 arm64
  11.8 s (ref timeout >600 s); libUE4 arm32 26.8 s at
  96.1 MiB RSS (ref timeout; round 9: 31.8 s at 402 MiB).
  Search RSS 4.6-4.7 MiB vs 16.4-16.5 MiB reference on all
  6 fixtures. Nothing is slower/heavier than the reference
  anywhere.
- Arm32 `aaa` RSS collapse is real and unexplained: libgame
  88.4 -> 15.8, libcocos 218.0 -> 100.9, libUE4 402.0 ->
  96.1 MiB, arm64 unchanged; re-measured independently
  with a `getrusage` wrapper (matching to 0.1 MiB). No
  round-10 change obviously explains it; needs a
  profile/bisect, not an assumption.

## CI round 10 (2026-12-03)

- `Swatinem/rust-cache@v2` (v2.9.3) added after "Install
  Rust"; `--locked` added to Build/Test/Clippy; `cargo
  audit` step on the host-Linux job only (0.23.0: exit 0,
  0 vulnerabilities across 127 locked crates, 1 allowed
  warning for yanked pin-project-lite 0.2.18). Runner
  labels and action versions re-verified current (Dec 2026).
- `cargo-deny` rejected: `unicode-ident 1.0.27` is licensed
  `(MIT OR Apache-2.0) AND Unicode-3.0`, and `Unicode-3.0`
  is not in `deny.toml`'s allowlist; plus 16 warnings
  (workspace crates declare deprecated SPDX `LGPL-3.0`).
  Follow-up: add `Unicode-3.0` to the allowlist and
  modernize the workspace license identifier, then the deny
  step can be added.
- Incident: the first `cargo install cargo-audit` failed
  with "No space left on device" because `cargo install`
  builds in `/tmp`, a 512M tmpfs on this VM; residue was
  deleted and installs retried with `TMPDIR` inside the
  workspace. Future workers: never let `cargo install` use
  default `/tmp` on this VM.
- Still blocked: no remote exists, so no hosted run is
  possible until the user creates a GitHub repo and adds
  the remote.

## Round 11 — benchmarks/CI (2026-12-03)

### The arm32 `aaa` RSS collapse — solved: it happened in round 9, not round 10

The round-10 report left the arm32 RSS drop unexplained
(libgame 88.4 -> 15.8, libcocos 218.0 -> 100.9, libUE4
402.0 -> 96.1 MiB, arm64 unchanged) and assumed the cause
was a round-10 change. Bisect by building release `r2` at
older commits in scratch worktrees (all inside
`~/workspace`, removed afterwards) and measuring `r2 -q -c
'aaa; q'` with a `resource.getrusage` wrapper
(`target/rss11/rss.py`, fixture copies in workspace
scratch; wrapper matches round-10 hyperfine to 0.1 MiB):

| Commit | libgame arm32 | libcocos arm32 | libUE4 arm32 |
| ------ | ------------- | ------------- | ------------ |
| 5b0ba5b (round-8 HEAD) | 88.4 MiB | — | 386.3 MiB |
| e56f040 (round-9 parity) | 15.3 MiB | — | 92.6 MiB |
| fbcd253 (round-9 HEAD) | 15.3 MiB | 98.3 MiB | 92.5 MiB |
| 1f5ac03 (round-10 HEAD) | 15.8 MiB | 101.0 MiB | 96.0 MiB |

(The 5b0ba5b libUE4 run took 128.8 s wall vs 87.1 s in
round 8 — load noise on wall time, not on RSS; 386 vs 402
MiB is the same regime.) The drop is already present at
e56f040, so it happened between 5b0ba5b and e56f040. The
only code commits in that range are 45d5f9f (analysis
round 9) and e56f040 (parity round 9); d539bed is
rafind2-wiring + docs only, e2bcac7 is CI only, fbcd253 is
docs only. 45d5f9f does not build standalone (its
`crates/core/src/disasm.rs` references `Arch::Chip8` /
`Arch::Bf`, which the parity commit e56f040 adds — the
round-9 workers' trees were interleaved), so the bisect
stops at the two-commit range; attribution to 45d5f9f is by
elimination plus code reading: e56f040 touches no
analysis-path file (its only `crates/core` change is one
line in `hash.rs`; the rest is demangle/crypto/hash/io and
new arch decoders for 6502/chip8/bf, none used on ARM
fixtures), while 45d5f9f rewrites the arm32 `aaa` path.

Mechanism (read from the 45d5f9f diff of
`crates/core/src/core.rs`, `analyze_all`): before round 9,
arm32 `aaa` ran `r2anal::analyze_summary_with_calls` over
every executable section — which calls
`Disassembler::disassemble_tolerant_short` and materializes
a whole-section `Vec<ShortInsn>` (40 bytes per
instruction: u64 address, u8 size, InsnType, Option<u64>
branch target, 2 bools) — and then decoded all of `.text`
a second time as Thumb via `call_targets` to seed Thumb
functions. Round 9 made 32-bit ARM reachability-only and
replaced both decodes with `arm_calls_mode_aware`, which
decodes one instruction at a time through a 16-byte window
(`disassemble_one_short`) and keeps only (call-target,
thumb) pairs. The old `Vec<ShortInsn>` is gone, and with
it the transient per-1 MiB-chunk capstone buffer
(`cs.disasm_all` returns ~250k `cs_insn` of ~232 bytes
each, ~60 MiB) that overlapped the growing vector at peak.
Rough arithmetic on `.text` sizes (libUE4 arm32 .text
39.1 MB -> ~8.3M instructions at ~1 per 4.7 bytes ->
~330 MB retained vector + ~60 MB chunk buffer ~= 390 MB,
measured 386-402; libgame arm32 .text 2.8 MB -> ~0.6M
instructions -> ~24 MB vector + ~60 MB chunk buffer + ~15
MB base ~= 100 MB, measured 88.4). The fit is within
~10-15% on all three fixtures; the exact split was not
measured with a heap profiler (none is installed), so
treat the arithmetic as a consistency check on the
mechanism, not a measurement. Why arm64 did not move:
arm64 still takes the `else` branch and calls
`analyze_summary_with_calls` — its whole-section decode
is still there (arm64 libUE4 `aaa` still 432 MiB). The
round-9 compare run's 402 MiB figure was measured on a
binary built before the reachability change landed, which
is why the drop only showed up in the round-10 numbers.
Correction to the record: the RSS collapse is a round-9
analysis win (reachability-only ARM32), not a round-10
mystery; nothing is wrong with the round-10 numbers.

### cargo-deny follow-up — done, verified locally, deny step added to CI

- `deny.toml`: added `Unicode-3.0` to the allowlist
  (covers unicode-ident 1.0.27's `(MIT OR Apache-2.0) AND
  Unicode-3.0`) and replaced the deprecated `LGPL-3.0`
  entry with `LGPL-3.0-only`.
- Workspace license in root `Cargo.toml`: `LGPL-3.0` ->
  `LGPL-3.0-only` (the SPDX-deprecated identifier maps to
  `-only`; all 16 crates inherit it, so no per-crate
  edits). No dependency needed the old `LGPL-3.0`
  identifier — the check passes without it.
- `cargo deny check` (cargo-deny 0.22.3, already installed
  in `~/.cargo/bin`, no install needed): exit 0 —
  advisories ok, bans ok, licenses ok, sources ok; 0
  deprecated-license warnings (was: licenses FAILED +
  16 warnings). Full output in `target/rss11/deny-after.txt`.
- CI: added an `Install cargo-deny` step
  (`taiki-e/install-action@cargo-deny`) and a `Check
  licenses and bans` step (`cargo deny check`) to
  `.github/workflows/ci.yml`, host-Linux job only (same
  pattern as the audit step — deny reads Cargo.lock, so
  one run covers all 13 jobs). `ci.yml` re-validated as
  YAML. Still blocked: no remote exists, so no hosted run
  is possible.

## Round 11 — analysis (2026-12-03)

- Shadowed-start fix (the one code change that landed):
  `drop_shadowed_functions` in `crates/core/src/core.rs` now
  never merges away a start the symbol table names. Root
  cause: our merge dropped the real function `__adddf3` at
  0x310e74 on armeabi libgame — the bytes at 0x310e70 are a
  4-byte libgcc `__subdf3` stub (`eor r3, r3, #0x80000000`)
  falling through into 0x310e74 (`push {r4, r5, lr}`,
  `__adddf3`, 316 bytes per the reference), and the merge
  treated the symbol-named 0x310e74 as the second half of
  0x310e70's prologue. The reference analyzes every valid
  symbol as its own function, so both are listed. Fix: a
  `symbol_addrs` set of Func-kind symbols; the merge skips
  any later start that is a symbol address. Regression test
  `analyze_keeps_symbol_after_fallthrough_stub` (real
  fixture bytes, symbols at both addresses). Measured on
  armeabi libgame: only-ref 165 -> 164 (0x310e74 recovered),
  only-ours unchanged at 918. Also addresses the 46 lost
  ref functions noted in round 8 (symbol-prev cases); the
  1,488 only-ours drops on arm64 libcocos (sweep-found
  prologue halves, non-symbol) are unaffected. Note: the
  name at 0x310e70 still differs (we say
  `sym.__aeabi_dsub`, ref says `sym.__subdf3`) — aliased
  symbols at one address; naming order is a separate minor
  issue, not investigated.
- (a) PLT-stub discriminator — mechanism narrowed, replication
  NOT implemented, documented as an artifact. Reference
  source (`libr/core/cmd_anal.inc.c`, `canal.c`): `aaa` runs
  `aa` then `aac`; `aac` (`_anal_calls`) sweeps executable
  maps for CALLs and calls `r_core_anal_fcn` per call site.
  Probes on stub 0x19e6360 (armeabi libcocos): `aac` alone
  creates the CALL xref (and the stub); `aa` then `aac`
  still creates the xref but NOT the function; manual `af @
  0x19e6360` after `aa` DOES create it. `afi` after `aa`
  shows no function at the stub and no function contains it
  (`fd` shows only the nearest preceding flag,
  `fcn.019e6300 + 96` — not containment). So the suppression
  is inside `r_core_anal_fcn` / `__core_anal_fcn` /
  `fcn_walk`, dependent on analysis state created by `aa`
  (visited-set / containment semantics of r2's
  recursive-descent walker), not on any property of the
  stub or call site. Replicating it would require
  reimplementing r2's `fcn_walk` visited/containment
  semantics in our pipeline — a large, fragile undertaking
  with no clean rule (omission is position-dependent, ~0%
  to 35% by call-site band, per rounds 8-10). Our pipeline
  has no equivalent of that state. Accepted as an artifact:
  the 4,230 stubs on armeabi libcocos are an r2 ordering
  artifact, not a per-stub property we can match.
- (b) `__func` vtable slots — direction is the opposite of
  the task framing: matching the reference means REMOVING
  excess slots, not adding any. `virtual_*` slots are net
  only-ours everywhere (armeabi libcocos 2,249 only-ours /
  0 only-ref; armeabi libgame 624 / 0; arm64 libgame 0 / 0;
  arm64 libcocos 11 method.* only-ours / 0 only-ref). All
  of the reference's virtual_* functions are already in our
  list. Vtable-set hypothesis RULED OUT by measurement: a
  run-length scan of `.rodata` / `.data.rel.ro` on armeabi
  libcocos maps all 5,888 virtual slots to vtable runs, and
  every one of those runs — both the 3,639 kept and the
  2,249 omitted — is among the 923 vtables the reference's
  `av` finds (`target/r2diff-ref11-iter/vt_compare.py`).
  Mechanism found in reference source
  (`libr/anal/vtable.c`, `r_anal_vtable_parse_at`): after
  each slot it checks `r_anal_xrefs_count_at` on the NEXT
  slot's address, and a slot address with any xref ends the
  vtable — so a vtable is truncated at the first slot whose
  address in the vtable is referenced, and only the slots
  before it get method flags via `recovery_apply_vtable` /
  `r_anal_class_method_set`. `recovery_apply_vtable` itself
  registers every method in the parsed list unconditionally,
  so the filtering is entirely in the parse. Also ruled out
  as discriminators (measured): containment inside a known
  function (11/2249 libcocos, 281/624 libgame), slot index,
  duplicate (class,slot) across vtables (24/2241), typeinfo
  [0] word (all slots, kept and omitted, come from vtables
  with ti[0]==8), name length (fully overlapping
  distributions). NOT implemented this round: replicating
  the truncation needs a data-xref graph (xrefs to vtable
  slot addresses) that our pipeline does not yet compute.
  Round-12 item: build the xref graph (or approximate it
  from literal-pool values and immediates that equal a
  vtable slot address), truncate our vtables the same way,
  and verify the empirical truncation point first
  (`axt` on the 0x1a3d368 slot addresses — 0x1a3d36c is
  predicted to carry an xref).
- (c) Literal-pool-ref scan — implemented, measured, and
  REVERTED: it makes the numbers strictly worse, so per the
  round task's own condition ("implement if it recovers
  functions without adding false positives") it does not
  land. What was built: `r2anal::arm_literal_refs` (walk
  each known function, decode-based, follow Jcc/Jmp, read
  `ldr [pc]` pool values; ARM / Thumb-16 / Thumb-32
  encodings verified against reference `rasm2`) plus
  `r2anal::arm_looks_like_function_start` (a faithful port
  of the reference's `r_anal_check_fcn`: prologue, or
  push/mov/branch > 5 in the first 10 insns within 64
  bytes, every branch target in range, no undecodable word
  — including the strict reading that a register-indirect
  branch rejects, since r2's `op.jump` is unset there),
  wired into core as `scan_literal_pool_refs` after
  `expand_arm_calls`. Reference mechanism confirmed in
  source: `r_anal_analyze_fcn_refs` follows each function's
  DATA refs via `r_anal_try_get_fcn`, gated on
  `r_anal_check_fcn`, when `anal.followdatarefs` is set.
  Measurements on armeabi libgame: without the gate the
  scan added 11,305 only-ours (23,581 functions) for 5
  recovered; with the gate it added 739 only-ours (1,657)
  and recovered 10 — but lost 10 other ref functions
  (drop_shadowed_functions merged them once a pool function
  landed just before them), for a net only-ref change of
  0 and symdiff 1,083 -> 1,822. Reverted in full (anal +
  core + tests); after revert, libgame is back to
  only-ours 918, only-ref 164, symdiff 1,082, and the 10
  lost functions returned. Why the gate cannot recover the
  headline pool targets: the loaders are Thumb PIC code
  (`ldr r3, [pc]` loads an OFFSET, `add r3, pc` makes it
  an address, then `str`/`ldr [r3]` touches a GOT slot) —
  the pool values 0xaf418 / 0xb4924 are pc-relative offsets
  the reference misreads as function addresses, and its own
  `check_fcn` scores 0xaf418 at exactly 5 (not > 5), with
  no symbol and no flag at the address, so the creation
  path bypasses the gate by a mechanism not pinned down
  after extensive source reading (candidates: flag-based
  `r_anal_is_prelude` on a flag created earlier in the
  pass, or the `followbrokenfcnsrefs` path in
  `__core_anal_fcn`). Replicating it would mean
  deliberately adding artifact functions; not pursued.
  The scan code is gone from the tree; the measurement
  scripts remain (`scripts/round11_analyze.py`,
  `scripts/round11_iter.py`,
  `target/r2diff-ref11-iter/vt_compare.py`).
- Observation (not an analysis change — for the coordinator /
  parity worker): differential round 11 shows a NEW mismatch
  vs round 10, `r2 pd 10 @ entry` on arm64 libcocos: our
  disassembler now prints `udf #0` where the reference prints
  `invalid` (round 10 printed `invalid` for all 10 insns at
  entry). Cause is a dependency bump in `Cargo.lock` this
  round, capstone 0.13.0 -> 0.14.0 (capstone-sys 0.17.0 ->
  0.18.0): the newer capstone decodes AArch64 UDF words as
  the `udf` mnemonic, while the reference's capstone 5.0.9
  reports them `invalid`. The sibling's `disasm.rs` edits
  this round (SH/TriCore setup, BPF `lddw`) do not touch
  AArch64 UDF. Proposed fix (arch crate, not done here to
  avoid colliding with the parity worker's in-flight edits):
  map capstone's `udf` mnemonic back to `invalid` in
  `from_capstone`, or pin capstone back to 0.13.0. This is
  the only round-10-to-11 regression in the finished driver
  (113/120 vs 114/120); the `aaa;afl` mismatches are
  unchanged in kind.
- Iteration tooling: `scripts/round11_iter.py` (fast
  iteration vs saved round-10 ref afl) and
  `scripts/round11_analyze.py` (round-10 re-parse +
  overlap + only-ref classification) are new this round.
  Note: a transient `cargo test` failure mid-round was a
  sibling worker's half-written `r2bin` edit (tree is
  shared this round); re-running after the sibling's edit
  landed passed. Also: a probe appended to
  `crates/anal/src/lib.rs` was removed with `git checkout`,
  which wiped the in-progress anal edits — they were
  re-applied from the conversation record and re-verified
  (42 anal + 33 core tests green at that point). Lesson:
  never `git checkout` a file with uncommitted work to
  remove a probe; delete the probe text with an edit
  instead.

## Round 11 — parity (2026-12-03)

- Round 11 parity: bin mz / ne / bflt / pyc (synthetic
  fixtures under `tests/fixtures/parity11/`, 59/59
  differential checks in `target/parity11/diff_bin.sh`
  against reference rabin2 6.2.7), config `bin` group
  (all 45 variables, `config::tests::bin_group_matches_reference`),
  arch sh_cs / tricore_cs via a workspace-wide capstone
  0.13 -> 0.14 upgrade (bundled capstone 5.0.0 -> 5.0.6;
  41/41 differential checks in
  `target/parity11/diff_arch11.sh`, round-10 battery still
  58/58). Parity 118 -> 125/558. Lib tests 275 -> 290
  workspace-wide (r2bin 37 -> 45, r2arch 42 -> 44,
  r2core config +1).
- MZ: port of `bin_mz.c`/`mz.c`. Sections are the
  segment-derived `seg_XXX` entries (is_segment) plus
  `.mzhdr`/`.text`. The stack segment is added
  unconditionally after the reloc-derived segments with
  no dedup, so a fixture whose stack segment collides
  with a reloc-derived one yields two segments with the
  same vaddr (seg_001 size 0, seg_002 size 0x2e0) —
  reproduced, not fixed.
- NE: port of `bin_ne.c`/`ne.c`. All sections are
  segments. Quirks reproduced: the entry-table
  off-by-one (a fixed-bundle entry whose delta ends
  exactly at the table length is dropped); skip bundles
  consume only their header bytes; fixup chains are
  followed with a visited set (a zero word at the patch
  site adds a second reloc at the segment start);
  a name whose entry ordinal has no entry lands at
  address u64::MAX; the import name table is read from
  ImportNameTable+1. The loader stores only paddr for a
  segment; this port stores vaddr = paddr, which matches
  the reference's r2 `iSSj` and its `-z` addresses. Its
  rabin2 `-SS` shows the raw vaddr (0) for a segment
  without read permission (its VA_NOREBASE display
  rule); `diff_bin.sh` compares paddr/size/name only
  for NE segments for that reason.
- NE imports: the reference lists module names under
  `-i` but not under `-s`. Core `BinInfo` now carries
  the raw import list (`raw_imports`) and `rabin2 -i`
  prints module-only imports after the import symbols,
  so `-i` shows KERNEL without adding a row to `-s`.
  `r2bininfo` also prints reloc addends now (NE only;
  no other format sets one).
- BFLT: port of `bin_bflt.c`/`bflt.c`, revision 4 only.
  Listed relocs come only from the reloc table; the GOT
  scan builds a table that is never listed, so GOT
  relocations do not appear in `-R`. Any out-of-bounds
  reloc-table condition drops the whole list, like the
  reference's `out_error` path.
- PYC: faithful port of `marshal.c`/`pyc.c` (265-magic
  table generated from the reference). Python 3.11
  removed `co_nlocals` and added `co_qualname` /
  `co_exceptiontable`, but the reference still reads six
  u32 header fields, so its parse desyncs and 3.11+
  files yield no sections/symbols; this port reads the
  same six fields and agrees with the reference on
  3.11+ files (info only, whole-file strings). Proper
  3.11+ support is future work, not parity.
- Capstone upgrade: 0.14.0 is a clean upgrade — the
  only API breakage in our use was none (our calls are
  `Capstone::new`/`new_raw`/`disasm_all`), but bundled
  5.0.6 fixed the `lddw` destination-register bug, so
  the `from_capstone` workaround that restored it was
  removed (it duplicated the register: `lddw r0, r0,
  0x0`). `Cargo.lock` updated (capstone 0.14.0,
  capstone-sys 0.18.0, static_assertions 1.1.0).
  SH uses mode 0 via `new_raw` (like the reference
  sh_cs plugin); TriCore defaults to TC162 (like
  tricore_cs). Operand normalization follows the
  plugins: sh_cs deletes `#` and rewrites `,` as `, `,
  tricore_cs deletes `#`. Both plugins report invalid
  words as size 2, so `invalid_step` is 2 for both.
  The reference `-a` names are dotted (`sh.cs`,
  `tricore.cs`); plain `sh` resolves to the
  hand-written plugin, which is a different item and
  stays unchecked, as do `tricore` (hand-written) and
  the assembler-plugin `pyc`/`tricore`.
- Not checked off: `sh` / `tricore` (hand-written
  plugins, not capstone), `pyc` under Architectures and
  Assembler plugins, xtensa, avr (no capstone support),
  the remaining 31 config groups.
- Shared-tree note: sibling workers were editing the
  same tree during this round (round-11 analysis,
  benchmarks/CI). Two `cargo test` failures mid-round
  were their half-landed edits (a missing
  `r2anal::arm_looks_like_function_start`, then two
  `BinInfo` literals missing the new `raw_imports`
  field); re-running after their edits landed passed,
  and the literals were given `raw_imports: vec![]` as
  a mechanical fix for this round's own change. The
  capstone 0.14 check artifacts
  (`target/parity11/capstone014.crate`,
  `capstone-0.14.0/`, `capstone014-full/`) were removed
  at the end of the round.

### Benchmarks round 11 (2026-12-03)

- Full head-to-head (`scripts/compare_bench.py`, raw JSON
  `docs/benchmarks/raw/compare_round11.json`, tree: HEAD
  1f5ac03 + uncommitted round-11 analysis/parity work).
  Load warning: a VM restart killed differential round 11
  mid-flight; the compare run launched into the quiet
  window, but the differential resumed at 15:50, the same
  minute the run started, and ran concurrently for most
  of the hour (plus another worker's `cargo test`/`fmt`).
  Reference times rose on every fixture with no reference
  code change (libgame arm64 98.9 s -> 209.4 s), so wall
  times are upper bounds. Peak RSS is unchanged vs round
  10 on all six fixtures (within 0.2 MiB): no memory
  regression; the arm32 RSS collapse holds.
- Quiet re-run of the six `aaa` legs after the
  differential finished (hyperfine 3 runs, load ~0.6,
  tight stddevs; raw JSON
  `docs/benchmarks/raw/aaa-quiet-round11.json`,
  script `target/rss11/aaa_quiet.py`): libgame arm64
  1,466.5 ms, libgame arm32 2,833.2 ms, libcocos arm64
  7,320.5 ms, libcocos arm32 11,507.7 ms, libUE4 arm64
  18,380.2 ms, libUE4 arm32 30,639.7 ms — all at round-10
  RSS (98.0 / 16.0 / 217.9 / 101.2 / 433.2 / 96.3 MiB).
  The loaded run overstated `aaa` wall time by 27–35% on
  five of six legs (libUE4 arm32 ran after the
  differential finished: 29,570 ms loaded vs 30,640 ms
  quiet). The quiet numbers are still above round 10
  (arm64 +31–55%, arm32 +7–14%), but they measure the
  round-11 tree, so the round-10 recursive-expansion cost
  (+41.6% on libgame arm32) remains un-isolated — there
  is still no quiet measurement of the round-10 tree.
- Nothing measured both-sides is slower or heavier than
  the reference anywhere (search RSS 4.6–4.7 MiB vs
  16.4–16.5 MiB ref; `aaa` finishes on both libUE4
  fixtures where the reference times out past 600 s).
  `rahash2` RSS on the 100 MiB buffer unchanged at
  102.4 MiB vs 115.9 MiB ref (whole-buffer read, out of
  scope).
- Verification on the final tree: `cargo test --workspace
  --lib` 290 passed, 0 failed; `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets` 0 warnings.
  (An earlier clippy run failed to compile `r2bin` with
  14 errors in the parity worker's in-progress pyc/mz/ne
  code; the parity worker fixed it before the release
  build. A `cargo fmt --check` diff seen earlier in
  `rabin2.rs` was also another worker's in-progress file,
  since formatted by that worker. None of it was this
  worker's code — no `.rs` file was touched here.)

## Round 12 — analysis (2026-12-03)

- `__func` vtable slots — the xref-truncation hypothesis is RULED
  OUT by measurement (round 12). `axt` on the `0x1a3d368` slot
  addresses (armeabi libcocos) is empty after `aa`, after `aa;
  aar`, after `aa; aac; aar`, and after full `aaa`; `0x1a3d36c`
  occurs exactly once in the file, in `.rel.dyn`, never as a pool
  value or code reference. The reference's own `av` parses that
  vtable with all 9 slots, so `r_anal_vtable_parse_at` does not
  truncate it. The slots are lost at method registration instead:
  a reproduced `aa; aac; aar; avrr; af @@ method.*` run sets no
  `method.*showAsync*.virtual_*` flag anywhere, and `acl` after
  `avrr` lists 470 classes with zero containing "showAsync",
  while the short
  `__func___0__std::__ndk1::allocator___0___bool____` class is
  present. On armeabi libcocos only 5 of our 338 only-ours
  virtual classes appear in the reference at all (44 slots, the
  shared-slot-0 collision cases); the other 333 classes (2,205
  slots) are never registered by the reference. Do NOT build the
  data-xref graph for this. Open: why
  `r_anal_rtti_recover_all` skips those vtables during `avrr`
  while `avr` succeeds on the same bytes — next test is `av` in
  the avrr-time session (search inclusion) and the
  `r_anal_class_create` return for the long demangled name.
  Detail, scripts, logs: `docs/round12/analysis.md`,
  `target/r2diff-ref12/`.
- arm64 libcocos only-ref is 145 on the current tree, same as
  round 11 (the "145 → 191" rise does not reproduce; the 46
  shadowed-start victims are already inside the 145). No cheap
  recall win: the 66 `sym.plt.*` are the known `b`-target dead
  end, the gap≤16 group is the merge tradeoff (1,488 only-ours
  for ~46), the 24 `case.*` come from a single jump table, and a
  guarded `aap` prelude scan recovers 1 function (`0x240a8e0`)
  for 337 false positives (unguarded: 156,470 candidates for
  53). No change made.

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

## Round 12 — benchmarks/CI (2026-12-03)

- A/B to isolate the round-10 recursive-expansion cost: PREPARED, not
  run. Script `scripts/ab_round10.py` (`--prepare` / `--run` /
  `--smoke`) measures `aaa` on all six fixtures with hyperfine 3
  runs / 1 warmup, both sides in one quiet window, alternating per
  fixture; raw JSONs to `docs/benchmarks/raw/` (`ab-round10-aaa.json`,
  `aaa-quiet-round10.json`, `aaa-quiet-round12.json`). Round-10 tree
  (1f5ac03) checked out to workspace-local worktree
  `target/worktree-round10`, release `r2` built (exit 0, 2m 54 s at
  `-j2`, TMPDIR in workspace), sanity run exits 0. No measurement
  was taken: siblings were building all round (load 3.07 at the
  guard test) and `--run` refuses above load 2.0 unless `--force`.
  Coordinator command for the quiet window:
  `python3 scripts/ab_round10.py --run` (~8-9 min). Smoke test
  (`--smoke`, single run, arm64 libgame) passes; its numbers
  (5,688 ms / 4,299 ms vs quiet 1,466 ms) are load noise, not
  recorded. Two script fixes from smoke-testing: hyperfine `stddev`
  is null for a single run, and hyperfine is resolved from
  `~/.cargo/bin` when not on PATH.
- Harness: `scripts/e2e_bench.py` / `scripts/compare_bench.py`
  py_compile clean, no breakage (both use workspace scratch, read
  only hyperfine `mean`); `scripts/bench.sh` fine as-is. No full
  harness run this round (would have been a measurement under load).
- CI re-verified locally, no workflow change: `cargo deny check`
  exit 0 (0.22.3, all four checks ok); `cargo audit` exit 0
  (0.23.0, 0 vulnerabilities across 128 locked crates, 1 allowed
  yanked warning for pin-project-lite 0.2.18). Capstone-free crates
  (`r2util r2io r2hash r2search r2crypto r2debug r2esil r2ghidra
  r2symbolic`) `cargo check` PASS on all 12 targets with installed
  std; full-workspace cross check on aarch64-unknown-linux-gnu
  exits 101 with exactly one error, capstone-sys missing
  `aarch64-linux-gnu-gcc`; `cross` still unusable (no container
  engine; docker/podman not installed). Still blocked: no remote
  exists, so no hosted run is possible until the user creates a
  GitHub repo and adds the remote.
- Note: `cargo fmt --check` is red on sibling-owned
  `crates/core/src/config.rs` (14 diffs, uncommitted parity work);
  no Rust file was touched by this worker.

## Round 12 — coordinator note (2026-12-03)

- A/B result (run by the coordinator in the quiet window after the
  differential finished, load 0.52 -> 1.05, alternating per
  fixture): the current tree (3d7fadf) is slower than the round-10
  tree (1f5ac03) on `aaa` on ALL six fixtures — arm64 libgame
  +60.4% (1,012 -> 1,623 ms), armeabi libgame +10.6% (2,520 ->
  2,786 ms), arm64 libcocos +30.6% (5,786 -> 7,554 ms), armeabi
  libcocos +7.4% (10,448 -> 11,219 ms), arm64 libUE4 +59.5%
  (12,431 -> 19,823 ms), armeabi libUE4 +10.3% (27,117 ->
  29,901 ms). Stddevs are small vs the deltas (e.g. libgame
  arm64 1,012 ± 40 vs 1,623 ± 88); RSS is unchanged on every leg
  (within 0.5 MiB), so this is CPU time, not memory. The numbers
  confirm the round-11 quiet re-run almost exactly (+51% /
  +31% / +55% there). Raw JSON:
  `docs/benchmarks/raw/ab-round10-aaa.json`.
- Scope correction: this A/B does NOT isolate the
  recursive-expansion cost. The round-10 tree already contains
  recursive expansion, so the delta measures everything AFTER
  round 10 (rounds 11+12: capstone 0.13 -> 0.14 bump, the
  shadowed-start fix, parity work). The expansion cost itself
  still needs a round-9 tree (fbcd253) vs round-10 tree
  (1f5ac03) A/B — round-13 item, same script pattern
  (`scripts/ab_round10.py` generalizes by changing the
  worktree commit).
- Prime suspect for the post-round-10 arm64 slowdown is the
  capstone 0.13 -> 0.14 bump: the delta is concentrated on
  AArch64 (+31–60% vs +7–11% on arm32), function counts are
  flat between round 10 and round 12, and RSS is flat — i.e.
  the same functions cost more per instruction to decode.
  Unproven: isolating it needs a build of the round-11 tree
  with capstone pinned to 0.13 vs 0.14 (round-13 item). Note
  the current tree is still far faster than the reference on
  `aaa` everywhere (libcocos arm64 7.5 s vs 435 s ref; libUE4
  20–30 s vs ref timeout > 600 s), so the regression is
  against our own round-10 tree, not against the reference.
- Measurement correction: an early coordinator overlap run
  this round invoked `scripts/round8_overlap.py` as `--out
  target/r2diff-ref12-diff` without `--saved`, so it silently
  read the default saved dir `target/r2diff-ref7` (round-7
  outputs) and reported symdiff 25,718 — that is round 7's
  number, not round 12's. The stale JSONs it wrote into the
  round-12 dir were deleted. Correct invocation is
  `--saved <driver-out-dir> --out <overlap-dir>`; the
  corrected round-12 symdiff is 10,202, flat vs round 11.
  Rule for future rounds: always pass `--saved` explicitly
  and sanity-check the `ours` count against the driver's
  `aaa;afl` word counts (e.g. arm64 libcocos rust words
  148,640 -> ~73,295 functions, not 74,783).
- Infrastructure: a VM restart (uptime reset, no OOM
  evidence) SIGTERMed the first differential run ~9 s in;
  the repo was intact and the run was re-started with output
  to `target/diff12.log`. Differential round 12 completed
  114/120 in 43 minutes of driver time.
- Verification on the final tree: `cargo test --workspace`
  324 pass (303 lib + 21 integration/doc), 0 failed;
  `cargo fmt --check` clean; `cargo clippy --workspace
  --all-targets` 0 warnings; tree clean after the docs commit.

## Round 13 — analysis (2026-12-04)

- Lead tests (reference, armeabi libcocos): `av` pre-avrr lists
  the showAsync vtable (923 vtables, 9 slots) — search inclusion
  ruled out. `avr @ 0x1a3d368` at avrr time prints the full
  typeinfo — parsing succeeds; failure is downstream in class
  creation. `acl` has 470 classes, zero containing "showAsync".
- Root cause found (ground truth from a 923-`avr` sweep: 677
  named, 246 not): (1) SDB 255-char drop — `sdb_set` silently
  drops class keys >= 255 chars, so the reference never
  registers those classes; sanitized lengths separate perfectly
  at 255 (in-acl 64–252, not-in-acl 257–1366, zero overlap).
  (2) NAME_BUF_SIZE 256 drop — vtables whose raw mangled name
  is >= 256 bytes are skipped (the reference reads the name
  into a 256-byte buffer and truncates, so its typeinfo read
  fails); mangled lengths separate at 256 (named <=255, 14/15
  unnamed >=269). The transform-based drop rule scores 0 wrong
  drops, 0 wrong keeps on all 677.
- Reference `__func` spelling: the reference's in-house
  Itanium demangler shortens
  `__func<Lambda, allocator<Lambda>, Ret>` to
  `Lambda(allocator<allocator>, Ret)` (variant 1), or to
  `Lambda, allocator<{last lambda}>, Ret` when the lambda type
  itself contains `allocator<` (variant 2); the full form is
  kept when the return type mentions an allocator. Emitted
  virtual names now use the SDB sanitize (keep
  `[A-Za-z0-9_:]`, else `_`) instead of `flag_name`.
- Fix in `crates/anal/src/lib.rs` `vtable_names` (+270/-2):
  the two length drops + reference spelling, with 5 new
  regression tests (showAsync dropped, long mangled name
  dropped, variant-1 spelling exact vs the reference
  `aaa;afl` listing, return-type allocator gate, variant-2
  shortening). Gates: r2anal 40/40, r2core 39/39, fmt/clippy
  clean.
- Differential round 13: still 114/120 (4 `aaa;afl`
  mismatches + 2 libUE4 reference timeouts), but symdiff
  10,202 -> 8,320 (-1,882), verified by the coordinator with
  an independent overlap re-run (`--saved
  target/r2diff-ref13`): armeabi libcocos only-ours 7,416 ->
  5,534 (4,230 of them `fcn.*` in `.plt`), only-ref 97,
  name-agree 54,516/60,022. All other fixtures byte-identical
  to round 12.
- What remains: 120/120 is now blocked by arm32 over-seeding,
  not vtables. Top lead: 4,230 only-ours `fcn.*` in `.plt` on
  armeabi libcocos (we create 18,089 functions in `.plt`, the
  reference ~13,880; sym.imp agrees exactly, 503 vs 503) —
  next round must find what distinguishes the ~4,230 PLT stubs
  the reference skips. Armeabi libgame still has 523 more
  virtual functions than the reference (4,570 vs 4,047) with no
  length-limit cause — a separate vtable-recall gap. 22
  demangler-spelling mismatches remain (would need porting the
  reference's in-house Itanium parser). Edge documented: the
  reference's 256-byte name read also fails when fewer than
  256 bytes remain in the file; no fixture hits it.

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

## Round 13 — benchmarks (2026-12-04)

- Recursive-expansion cost ISOLATED (round-9 fbcd253 vs round-10
  1f5ac03 A/B, scripts/ab_round9.py, hyperfine 3 runs / 1 warmup,
  alternating per fixture; clean re-run load 0.35 -> 0.42, tight
  stddevs): arm64 `aaa` -1% (libgame), -7.8% (libcocos), -4.9%
  (libUE4) — no cost, slight win; arm32 +101.7% (libgame 1,756 ->
  3,542 ms), +33.8% (libcocos), +74.6% (libUE4). RSS unchanged.
  Correction: round 10's "+41.6% on libgame arm32" understated the
  cost — its round-9 baseline (1,877 ms) was load-inflated; the
  quiet value is 1,756 ms. Raw JSONs:
  docs/benchmarks/raw/ab-round9-aaa.json, aaa-quiet-round9.json,
  aaa-quiet-round10-ab9.json (run-1 contaminated files preserved
  as *-run1.json).
- Capstone 0.13 -> 0.14 ISOLATED on identical code (round-10 tree
  twice, scripts/ab_capstone.py; 0.14 side is worktree-r10-cs014
  with ONLY Cargo.toml "0.13" -> "0.14" + lock update, no source
  diff): pure AArch64 decode (rasm2 -d, 1 MiB NOPs, 5 runs) +34.8%
  (238,186 -> 176,676 insn/s), arm32 -0.5%. `aaa` run 1
  (contaminated late by a sibling cargo test): arm64 +78% libgame
  / +64% libcocos, arm32 +7.9% libcocos. Clean re-run DONE
  (load 0.29 -> 1.39): arm64 +34.5% libgame (1,114 -> 1,498 ms),
  +20.6% libcocos, +59.6% libUE4; arm32 +5.6% libgame, +6.4%
  libcocos, +6.9% libUE4; RSS flat. The 0.13 sides reproduce the
  round-12 quiet values within ~1-11% and the 0.14 sides reproduce
  the current tree's round-12 values — the post-round-10 slowdown
  is the capstone bump, not the round-11/12 parity work. Raw JSONs:
  docs/benchmarks/raw/ab-capstone-aaa.json, aaa-quiet-cs013.json,
  aaa-quiet-cs014.json, nop-capstone.json.
- Mechanism: the slowdown is inside capstone's bundled C library
  (5.0.0 -> 5.0.6), not our usage or the Rust bindings: disasm_all
  is identical between bindings 0.13/0.14, detail is never enabled
  by our code, and the C AArch64 backend changed wholesale.
- Fix applied in the main tree: `disassemble_tolerant_short`
  (crates/arch/src/disasm.rs) now streams with `cs.disasm_iter`
  instead of chunked `disasm_all` (worktree experiment
  target/worktree-r10-cs014-iter, scripts/ab_iter.py; raw JSON
  docs/benchmarks/raw/ab-iter-aaa.json). Time: -5.0% libgame
  arm64, -2.3% libUE4 arm64 — NOT a recovery of the capstone
  decoder cost (+35% is the floor). Memory: `aaa` RSS libgame
  arm64 98.0 -> 36.7 MiB, libUE4 arm64 432.0 -> 386.0 MiB;
  `aaa; afl` byte-identical (libgame arm64 9,511, libUE4 arm64
  133,308 functions). Gates on the main tree: r2arch 51 lib tests
  pass, rustfmt clean on the file, clippy -p r2arch clean; main-tree
  binary `aaa; afl` byte-identical to the round-13 differential's
  saved output. Pinning capstone back to 0.13 would drop the
  round-11 parity items needing 0.14-only modules (sh, tricore,
  mos65xx) — coordinator decision. Recursive-expansion fix lives
  in crates/core / crates/anal (barred for this worker) — handed
  over with numbers.
- Headline vs reference re-measured this round (round-13 tree:
  HEAD 20f9cad + uncommitted round-13 work + the disasm_iter fix;
  raw JSON docs/benchmarks/raw/compare_round13.json):
  `aaa` libgame arm64 1,450 ms vs 98,615 ms ref (68x), arm32
  2,809 vs 86,393 ms (31x); libcocos arm64 7,307 vs 391,781 ms
  (54x), arm32 11,068 vs 231,393 ms (21x); libUE4 arm64 18,586 ms
  vs ref timeout > 600 s, arm32 29,564 ms vs timeout. Nothing
  measured is slower or heavier than the reference anywhere; the
  round-8 search leg on armeabi libcocos is resolved (rafind2
  31.3 vs 231.4 ms, 4.8 vs 16.4 MiB). sha256 100 MiB 197.4 ms
  (507 MiB/s) vs 1,292.3 ms ref (77 MiB/s). Full tables in
  docs/round13/benchmarks.md §5 and docs/benchmarks.md (round 13).
- Measurement note: host vCPU frequency drifts ~±40% between quiet
  windows (same binary/fixture 1,012 -> 1,440 ms); compare only
  same-window alternating A/B deltas, never absolute ms across
  windows.

## CI round 13 (2026-12-04)

- Re-verified locally, all green: `cargo deny check` exit 0
  (0.22.3, all four checks ok); `cargo audit` exit 0 (0.23.0,
  0 vulnerabilities across 128 locked crates, 1 allowed
  yanked warning for pin-project-lite 0.2.18). Capstone-free
  crates (`r2util r2io r2hash r2search r2crypto r2debug r2esil
  r2ghidra r2symbolic`) `cargo check` PASS on all 12 targets
  with installed std; full-workspace check on
  aarch64-unknown-linux-gnu exits 101 with exactly one error,
  capstone-sys missing `aarch64-linux-gnu-gcc`; `cross` still
  unusable (no container engine; docker/podman not
  installed). `cargo fmt --check` clean.
- Actions and runners re-verified current (Dec 2026):
  actions/checkout v7.0.1 is the current major, rust-cache
  v2.9.3 is current under `@v2`, all five runner labels
  (ubuntu-24.04, macos-15-intel, macos-latest, windows-latest,
  windows-11-arm) still exist.
- Hardening only, no defect found: top-level
  `permissions: contents: read` (least privilege; the workflow
  only checks out and builds) and `timeout-minutes: 60` on the
  build job (GitHub default is 360 min; bounds a hung cross
  build). YAML re-validated after the edit; no job behavior
  changed. SHA-pinning actions was considered and rejected:
  public sources disagree on the v7.0.1 SHA, so no verified
  value exists to pin to.
- Still blocked: no remote exists, so no hosted run is
  possible until the user creates a GitHub repo and adds the
  remote.

## Round 13 — coordinator note (2026-12-04)

- All four workers completed; coordinator verified gates on the
  combined tree itself: `cargo test --workspace` 330 lib tests
  pass (325 parity + 5 analysis), 0 failed; `cargo fmt --check`
  clean; `cargo clippy --workspace --all-targets` 0 warnings;
  tree clean after the docs commit. Differential round 13
  114/120 independently re-verified from
  target/r2diff-ref13/summary.tsv (114 match, 4 mismatch, 2
  ref-errors); symdiff 8,320 re-verified with an independent
  overlap re-run.
- Parity worker touched `crates/core/src/core.rs`
  (`search_maxhits` 0 = unlimited fix, `ar://`/`lib://` URI
  dispatch) despite the brief — kept: both follow the round-12
  precedent (config.rs is the parity worker's file) and are
  required for the items; the search fix matches reference
  semantics.
- Benchmark worker used the round-10 tree (1f5ac03) for the
  capstone isolation, not the round-11 tree as tasked, because
  the round-11 tree cannot compile against capstone 0.13 (it
  imports 0.14-only tricore/mos65xx modules) — the round-10
  tree is the only pure version isolation. Accepted.
- Benchmark worktrees under target/ removed after landing; raw
  A/B JSONs preserved in docs/benchmarks/raw/.
- Still not done: differential 120/120 (4 `aaa` cases, now
  dominated by arm32 PLT over-seeding), parity 171/558, CI
  green (blocked on repo creation), recursive-expansion arm32
  cost (+34–102%) and capstone 0.14 decode cost (+21–60%
  arm64) unrecovered (pinning 0.13 would drop round-11
  sh/tricore/mos65xx parity items — decision deferred).

## Round 14 — parity worker (2026-12-04)

Parity 171/558 -> 180/558 (+9): config groups `asm` (148 vars),
`scr` (92), `anal` (86), `dbg` (49), `cmd` (38), `graph` (35),
`http` (32) = 480 vars; bin format `p9`; arch `z80`
(disassembler only; the z80 assembler plugin stays unchecked).

### Config groups (7 items, `crates/core/src/config.rs`)
- Generated from live reference values (`r2 -q -c 'e <group>.'`
  on `malloc://512`, saved in `target/parity14/refm-*.txt`) plus
  types/descriptions parsed from the reference `libr/core/cconfig.c`
  SET*/NODE* macros (`target/parity14/cconfig7.json`). Generator:
  `target/parity14/gen_config.py`; emitted defines/tests in
  `target/parity14/config_defines.rs.txt`,
  `config_tests.rs.txt`; counts in `config_counts.json`.
- Live-vs-`docs/config-vars.txt` deltas (union real total 480,
  txt 478, live 480): `scr.fgets` live-only; `anal.cpu` and
  `dbg.aslr` commented out in `cconfig.c` (excluded, do not exist);
  `dbg.follow`, `http.browser`, `http.uproot` live-only.
  `docs/parity.md` keeps the txt per-group counts in the checklist
  lines; the summary is now 32/32 groups.
- Pre-existing defaults corrected to the live reference:
  `asm.bytes` false->true, `scr.utf8` true->false (locale-derived),
  `scr.color` Bool(false)->Int(3) (terminal color limit 0-3).
- New runtime helpers: `default_arch()` (ARCH->r2 names),
  `default_bits()` (pointer width), `default_os()`
  (macos->darwin, android->linux), `default_color_limit()`
  (COLORTERM truecolor/24bit->3; TERM dumb/vt*/cons25->0,
  16color->1, 256color->3, ansi/screen->1, else 3),
  `locale_is_utf8()`/`default_utf8()` (R2_UTF8 wins, else first
  set of LC_ALL/LC_CTYPE/LANG containing utf-8/utf8),
  `default_http_browser()` (PATH search over
  openURL/termux-open/toolbox/xdg-open/open, else "firefox"),
  `default_www_root()` ($R2_WWWROOT else
  `{prefix}/share/radare2/6.2.7/www`).
- Special cases: `scr.prompt` is false under `-q` (artifact) but
  true non-quiet (verified) -> literal true; `asm.dwarf` false in
  source and on file open, true on `malloc://` is a backend
  artifact -> literal false; `dbg.follow` 32 (64 when console rows
  >30; tests run non-tty); `asm.cmt.off` ("nodup") and
  `asm.cmt.token` (";") are SETB in source but string-valued ->
  Str; `scr.rows` first SETCB wins -> Str; duplicate macro
  definitions are `#if` branches resolved by live values;
  `graph.from/to` and `anal.from/to` are UT64_MAX -> Int(-1);
  `asm.lines.limit` 16384; `anal.jmptbl.maxcases` 512;
  `scr.hist.size` 256; `anal.depth` live 128 (source dup 32/128);
  `anal.in` live "bin.ormaps.x" (second NODECB wins);
  `http.auth.bearer` is `http.auth.bearer <redacted> = ` (empty).
- `typed_get_set` test updated to use `scr.utf8` instead of
  `scr.color`. All 14 config tests pass.

### Bin format p9 (1 item, `crates/bin/src/parse.rs`, `crates/core/src/bin.rs`)
- `BinFormat::P9` / `FileFormat::P9` ("p9", OS "Plan9"). Port of
  the reference `libr/bin/p/bin_p9.c`: BE u32 magic encodes the
  target (`_MAGIC(flags,b)=flags|(4b^2+7)`); 8xBE u32 header;
  HDR_MAGIC `0x8000` -> BE u64 entry at offset 32;
  `u64::MAX` -> error; kernel baddr masks
  (`0xffff800000000000`); sections text/data/bss/syms/pcsp/pcline
  (header included in text size/paddr for non-kernels only; bss
  paddr 0, size 0); symbols T/t/L/l/D/d/B/b with Func/Object kind,
  Global/Local bind; `f` records file-name components; `z`/`Z`
  consume BE u16 indices until 0 (path only feeds line numbers,
  not emitted, but bytes must be consumed or the table desyncs);
  `u16::MAX` index stops all parsing; no zero index -> indices
  not consumed; bad entry stops scan keeping partial symbols.
- Verified: unit test `p9_parses` (386 + amd64 + kernel variants,
  bad magic, truncation) and differential
  `target/parity14/diff_bin.sh` 12/12 vs reference `rabin2`
  (fixtures `tests/fixtures/parity14/game.p9`, `game64.p9`,
  generator `target/parity14/gen_p9_fixtures.py`).

### Arch z80 (1 item, `crates/arch/src/fallback.rs`, `arch.rs`, `regs.rs`, `crates/core/src/disasm.rs`)
- Hand-written table-driven decoder, a direct port of the
  reference `libr/arch/p/z80/z80dis.c` + `z80_tab.h` (capstone
  0.14 has no Z80 backend; the capstone version was not changed).
  Tables generated by `target/parity14/gen_z80.py` into
  `crates/arch/src/fallback.rs` (256 main + 87 dd + 60 ed + 87 fd
  + 256 cb + 201 ddcb + 201 fdcb entries).
- Sizes from the type bits (`z80_op_size`); ED/DD/FD tables
  indexed through the reference's branch-index functions, whose
  defaults land on the tables' `"invalid"` entries (ED index 59,
  DD/FD index 86); relative branches print the absolute 16-bit
  target wrapped to 64K; the DDCB/FDCB `"invalid"` entry is
  literally `"%x\rinvalid"` in the reference table (`//HACK`), so
  it formats to e.g. `"5\rinvalid"` instead of failing —
  reproduced exactly.
- Reference table quirks reproduced: `jp [hl]` / `jp [ix]` /
  `jp [iy]` use square brackets (not parens — the initial
  `starts_with('(')` check missed this and panicked on `rd16(1)`
  for the 1-byte `jp [hl]`; the check now covers `[` too);
  `rst` prints `rst 0x38` (hex), not `rst 56`; `%02x` is a minimum
  width, so `jr 0x100` not `jr 0x0100`.
- Branch classification follows the reference plugin: jp/jr
  Jmp vs Jcc by condition, djnz always Jcc, call/call-cond,
  ret/ret-cond (Jcc), retn/reti Ret, rst Call to the vector,
  halt Interrupt. `Arch::Z80` wired in `arch.rs` (name `z80`,
  bits 16, capstone unsupported, fallback supported, in `all()`)
  and `crates/core/src/disasm.rs::arch_for` (needed by rasm2 and
  core); registers added in `regs.rs` (af/f/a, bc/b/c, de/d/e,
  hl/h/l, ix/ixh/ixl, iy/iyh/iyl, sp, pc, i, r, Z/N/H/C).
- Verified: unit tests `z80_spot_checks` and
  `z80_table_covers_every_opcode` (every main/CB/ED/DD/FD/DDCB/
  FDCB byte either decodes at the right size or is a documented
  invalid entry), and differential
  `target/parity14/diff_arch.sh` 1792/1792 vs reference `r2 pd`
  (batteries `tests/fixtures/parity14/battery/*.bin`,
  generator `target/parity14/gen_z80_battery.py`). The battery
  strips the reference's `; [0xADDR:N]=...` dereference comments
  and decodes our side at the same base offset (relative-branch
  targets are base-dependent).
- Assembler plugin `z80` is a separate parity line and stays
  unchecked (same as round-13 i8080/gb).

### Skipped this round (with reasons)
- java bin format: `shlr/java/class.c` is ~7000+ lines — not a
  feasible faithful port this round.
- wasm bin: `bin_wasm.c` 571 lines + `format/wasm/wasm.c`
  1548 lines — too large this round.
- dex bin: `bin_dex.c` 2518 + `format/dex/dex.c` 521 — too large.
- sbpf_cs: custom versioned Solana decoder, not plain capstone.
- prg: the reference check always returns false.
- nso: needs an LZ4 dependency; deferred (no new dependency
  wanted this round).
- sh/tricore hand-written plugins, xtensa, avr (no capstone
  support): skipped per round 13.
- Endian plumbing for PPC/SPARC: unlocks no unchecked item.

## Round 14 — parity worker (resume verification) (2026-12-04)

Re-ran every claimed verification from scratch; all 9 items
verified, nothing fixed, nothing unchecked. Parity stays 180/558.
- Config: `cargo test -p r2core --lib config` 14/14 pass. Test
  coverage re-counted from source: every group test asserts all
  claimed vars including runtime-computed defaults (asm 148, scr
  92, anal 86, dbg 49, cmd 38, graph 35, http 32 = 480).
  Independent live spot-check vs reference `r2` on `malloc://512`
  confirmed the sampled defaults incl. the three corrections:
  `asm.bytes=true`, `scr.utf8=false`, `scr.color=3`,
  `anal.depth=128`, `anal.in=bin.ormaps.x`, `dbg.follow=32`,
  `http.timeout=3`, `asm.lines.limit=0x4000`,
  `graph.from=0xffffffffffffffff`, `asm.cmt.off=nodup`,
  `asm.cmt.token=;`. Note: `parity.md` checklist lines keep the
  `docs/config-vars.txt` per-group counts (scr 91, anal 87,
  http 30) while the live total is 480 — intentional, as recorded
  in the round-14 section above.
- Bin p9: `p9_parses` unit test passes;
  `target/parity14/diff_bin.sh` re-run 12/12 vs reference rabin2.
- Arch z80: `z80_spot_checks` + `z80_table_covers_every_opcode`
  pass; `target/parity14/diff_arch.sh` re-run 1792/1792 vs
  reference `r2 pd`.
- Gates re-run on the final tree: lib tests 345 passed, 0 failed;
  `cargo fmt --check` clean; `cargo clippy --workspace
  --all-targets` clean.
- z80 assembler plugin line stays unchecked in `docs/parity.md`;
  `grep -c '^- \[x\]' docs/parity.md` = 180, matching the header.
- Skipped list re-checked against the reference source: java
  `shlr/java/class.c` 7804 lines; wasm 571 + 1548 lines; dex
  2518 + 521 lines; `bin_prg.c` `check()` unconditionally
  `return false`; `bin_nso.c` calls `r_inflate_lz4`; sh/tricore/
  xtensa/avr plugin dirs all present in `libr/arch/p/`.

## Round 14 — benchmarks (2026-12-04)

### Capstone decision: STAY on 0.14 (decided this round, with numbers)

Re-measured on the current tree (HEAD 6ceaa07) in a clean
same-window A/B: pristine worktree `target/bench-main-pristine`
(capstone 0.14) vs `target/bench-capstone013` (same tree,
capstone 0.13; sh/tricore/6502_cs stubbed out and
`disassemble_tolerant_short` reverted to the pre-iter
`disasm_all` version, because 0.13 has neither the modules nor
`disasm_iter`). Runner: `scripts/ab_round14.py`, hyperfine
2.0.0, pure decode 5 runs / 1 warmup, `aaa` 3 runs / 1 warmup,
alternating per fixture. Raw JSONs:
`docs/benchmarks/raw/ab-round14-nop.json`,
`ab-round14-capstone.json` (plus `ab-round14-rerun.json`,
load-contaminated, not used).

Pure decode (`rasm2 -d`, 1 MiB NOPs, 262,144 insns):

| Arch | 0.13 | 0.14 | Delta (0.14 vs 0.13) |
| ---- | ---- | ---- | -------------------- |
| arm64 | 1,175.5 ms (223,008 insn/s) | 1,520.3 ms (172,432 insn/s) | +29.3% |
| arm32 | 274.1 ms (956,266 insn/s) | 267.8 ms (978,872 insn/s) | -2.3% |

Reproduces round 13 almost exactly (+34.8% / -0.5% there);
stddevs tight (arm64 +/-97/159 ms, arm32 +/-4/1 ms). The
AArch64 decoder itself is ~30% slower in capstone 5.0.6;
ARM32 is unaffected.

`aaa` (0.14 vs 0.13, same tree):

| Fixture | 0.13 | 0.14 | Delta |
| ------- | ---- | ---- | ----- |
| libgame arm64 | 1,032.1 ms / 98.0 MiB | 1,491.5 ms / 36.9 MiB | +44.5% time, -62% RSS |
| libcocos arm64 | 5,578.9 ms / 217.7 MiB | 7,449.8 ms / 158.3 MiB | +33.5% time, -27% RSS |
| libUE4 arm64 | 16,897.5 ms / 432.8 MiB | 18,834.9 ms / 386.4 MiB | +11.5% time, -11% RSS |
| libgame arm32 (control) | 2,682.4 ms | 4,268.0 ms | +59.1% (UNRELIABLE, see below) |

The arm64 legs have tight stddevs (2-3%) and agree with round
13 (+34.5% / +20.6% / +59.6% on the round-10 tree). The
libgame-arm32 control does NOT agree with round 13 (+5.6-6.9%)
and is not trusted: the 0.14 side's stddev was 314 ms vs 19 ms
on the 0.13 side (a sibling `cargo test` overlapped the 0.14
runs), and a re-run came out -40.5% with a 2,527 ms stddev on
the 0.13 side (sibling load again). Both arm32 `aaa` attempts
this round are load-contaminated in opposite directions; the
standing evidence for ARM32 is the clean NOP leg (-2.3%) plus
round 13's clean `aaa` (+6%): capstone 0.14 costs ~nothing on
ARM32.

What pinning to 0.13 would cost (verified, not assumed):
- 3 checked parity items, all capstone-0.14-only modules
  (checked in the registry sources: capstone 0.13.0 has no
  `sh`, `tricore`, or `mos65xx` arch modules, and no
  `disasm_iter`): `sh_cs`, `tricore_cs`, `6502_cs`
  (`docs/parity.md` lines 77, 144, 152; round-14 parity is
  180/558, so a pin would take it to 177/558). Replacing them
  with hand-written decoders is weeks of work (tricore alone
  is a large ISA); there is no 0.13-compatible capstone path
  to them.
- The round-13 `disasm_iter` RSS win, because 0.13 has no
  `disasm_iter`: `aaa` RSS would go back up libgame arm64
  36.9 -> 98.0 MiB, libcocos arm64 158.3 -> 217.7 MiB,
  libUE4 arm64 386.4 -> 432.8 MiB (measured on the 0.13 side
  above, which uses `disasm_all`).
- The pin is not a version-number-only change: the 0.13 tree
  needed source edits (stub three archs, revert the streaming
  decoder), so it is a code change with its own review cost.

Recommendation: STAY on capstone 0.14. The recovered time
(~30% of AArch64 decode, +11-45% of arm64 `aaa`) does not buy
back three parity items plus the RSS win, and we remain far
faster than the reference on `aaa` everywhere (20-100x; see
the headline section in `docs/benchmarks.md`). Untested
alternative, noted not pursued: build capstone-sys against a
system capstone 5.0.9 (the reference's version) — it would add
a build dependency, and the reference's own `rasm2` arm64 NOP
leg is slower than ours through its own stack, so there is no
evidence 5.0.9's raw decode is faster than 5.0.6's.

### ARM32 recursive-expansion cost, re-quantified on the current tree

Same-window A/B, pristine 6ceaa07 tree vs worktree
`target/bench-noexpand` (`expand_arm_calls` returns
immediately); hyperfine 3 runs / 1 warmup. Raw JSON:
`docs/benchmarks/raw/ab-round14-expand.json`.

| Fixture | With expansion | Without | Expansion cost |
| ------- | -------------- | ------- | -------------- |
| libgame arm32 | 2,833.8 ms / 16.2 MiB | 1,731.1 ms / 16.1 MiB | +63.7% |
| libcocos arm32 | 15,103.1 ms / 101.3 MiB | 9,438.5 ms / 99.1 MiB | +60.0% |
| libUE4 arm32 | 30,748.8 ms / 96.3 MiB | 26,988.4 ms / 96.4 MiB | +13.9% |

RSS unchanged. Same direction as round 13's round-9-vs-10
isolation (+101.7% / +33.8% / +74.6%); the libUE4 leg is the
least precise (noexpand stddev 3,782 ms under sibling load).
Net function effect of expansion at 6ceaa07 (`aaa;afl`
counts, raw JSON `ab-round14-afl.json`): libgame 12,272 vs
12,272 (zero), libcocos 65,556 vs 65,556 (zero), libUE4
40,871 vs 38,478 (+2,393). So on the two smaller fixtures
expansion costs ~60% wall time for zero net functions in the
final listing (the recovered targets are absorbed by the
`drop_shadowed_functions` / `name_vtables` interplay
downstream); its recall value is concentrated on libUE4.
Dropping expansion wholesale would keep libgame/libcocos
`afl` byte-identical but lose 2,393 libUE4 functions, so it
is not a free win — the differential would stay 114/120
(the `afl` cases already mismatch on all four game
fixtures), but the libUE4 symdiff would grow.

### Hoist prototype: behaviorally identical, timing unproven

Worktree `target/bench-expand-hoist`: `arm_expand_calls`
takes pre-built Arm/Thumb `Disassembler`s instead of opening
two capstone handles per expanded function (7,151 pops on
libgame arm32, i.e. ~14,300 `cs_open`/`cs_close` pairs per
`aaa`). Correctness is proven, not assumed:
`aaa;afl` output is byte-identical to the pristine main tree
on all four game fixtures (libgame arm32 12,272, libcocos
arm32 65,556, libUE4 arm32 40,871, libgame arm64 9,511), and
an instrumented run reports identical expansion counts
(pops 7,151, targets 22,799, functions-at-end-of-expansion
7,357 on libgame arm32). The differential would stay
114/120 with the hoist. Timing is NOT proven: every hoist
timing attempt overlapped sibling load (first run stddevs
15-19% on the hoist side; re-run main side 5,607 ms vs
2,834 ms clean). Expected saving is bounded by handle
creation, not the decode work: even at a generous 10 us per
`cs_open`, 14,302 opens are ~143 ms of a 2,834 ms `aaa`
(~5%), and the per-instruction `disasm_all` + `Vec` alloc
in `disassemble_one_short` is the dominant cost. Do NOT land
the hoist on timing grounds; it is safe to try but does not
fix the +34-102% expansion cost. The real fix would be in
the per-instruction decode path (a bigger change, out of
scope for the benchmarks worker).

### Methodology incident: run-1 A/B numbers were invalid

The first A/B run this round used the main checkout's
`target/release/` binaries as the "current tree" side. A
sibling worker rebuilt those binaries mid-round
(`r2` 20:50 -> 22:11, `rasm2` 22:10) from the
sibling-modified tree, while the main tree itself accumulated
uncommitted round-14 work — so run 1 compared worktree
binaries against a moving, non-6ceaa07 target (its libgame
arm32 `afl` count was 11,991 vs the true 6ceaa07 count
12,272). All run-1 JSONs are preserved as
`docs/benchmarks/raw/ab-round14-*-run1-invalid.json` and must
not be cited. The clean re-runs used a pristine worktree
(`target/bench-main-pristine` at 6ceaa07), verified by
byte-identical `aaa;afl` output to the round-13 saved
differential output on libgame arm32. Lesson: on a shared
tree with parallel workers, never benchmark the main
checkout's `target/` — always a pinned worktree.

### Headline vs reference

Re-measured this round from the pristine worktree with
`scripts/compare_bench.py` (all six fixtures); tables in
`docs/benchmarks.md` ("Measured 2026-12-04 (round 14)"), raw
JSON `docs/benchmarks/raw/compare_round14.json`.

## CI round 14 (2026-12-04)

- Re-verified locally, all green: `cargo deny check` exit 0
  (0.22.3, advisories/bans/licenses/sources ok); `cargo audit`
  exit 0 (0.23.0, 0 vulnerabilities across 128 locked crates,
  1 allowed yanked warning for pin-project-lite 0.2.18).
  `cargo fmt --check` clean (run as part of the workspace
  gates by the coordinator; not re-run here).
- Actions and runners re-verified current (Dec 2026):
  `actions/checkout@v7` (v7.0.1 is the current release),
  `Swatinem/rust-cache@v2` (v2.9.3, commit d1527c8),
  `dtolnay/rust-toolchain@master` and
  `taiki-e/install-action@cross` / `@cargo-audit` /
  `@cargo-deny` need no bump (composite actions, no Node
  runtime). Runner labels unchanged from round 13.
- One improvement, locally verifiable (YAML re-validated):
  top-level `concurrency` group
  `${{ github.workflow }}-${{ github.ref }}` with
  `cancel-in-progress: true`. A second push to the same
  branch supersedes the first instead of burning 13 runners
  on a tree nobody will merge; PR and master runs never
  cancel each other (different refs). No job behavior
  changed otherwise; permissions stay `contents: read`,
  job timeout stays 60 minutes.
- Still blocked: no remote exists, so no hosted run is
  possible until the user creates a GitHub repo and adds
  the remote.

## Round 14 — benchmarks+CI worker (resume, 2026-12-04)

The first benchmarks+CI worker was cancelled before writing
`docs/benchmarks.md`; this resume finished that write-up from
the clean JSONs only (never the `*-run1-invalid.json` files or
`ab-round14-rerun.json`). Tables added to `docs/benchmarks.md`
("Measured 2026-12-04 (round 14)"): headline vs reference,
capstone 0.13 vs 0.14 A/B + STAY decision, ARM32 expansion
cost, hoist non-landing, per-fixture tables, shared legs, and
the methodology lesson. Every headline number was
cross-checked against the JSONs (14 spot-checks, 0 failures).

Discrepancies found vs the earlier round-14 record:
- `docs/decisions.md` ("Round 14 — benchmarks", headline
  paragraph) says the headline was re-measured on "all six
  fixtures" — wrong. `compare_round14.json` has only five;
  armeabi libUE4 was never run. A second compare invocation
  started 23:53 and was killed during the shared legs
  (scratch `target/bench-main-pristine/target/scratch-bench/
  r2cmp-e8are9xk` has only NOP/hash inputs, no fixture copy).
  The benchmarks.md table carries the libUE4 arm32 row forward
  from round 13, marked as not re-measured.
- The compare run's armeabi libgame block is load-contaminated:
  `aaa` 8,693.3 ms vs the clean 2,833.8 ms (expand A/B, tight
  stddev) and 2,809.0 ms (round 13); even fixture-independent
  legs inflated (`rax2` startup 11.4 ms vs ~1.5 ms, `pd` 379.9
  vs 67.7 ms). The block ran 23:06–23:20, exactly when the
  sibling rebuild of the main checkout's `target/release/r2`
  landed (23:08) on this 4-core box. The benchmarks.md table
  flags the row and gives the clean ~56.8x speedup. The
  pristine-worktree claim for the compare run is corroborated
  by the scratch dir (`.../bench-main-pristine/target/
  scratch-bench/r2cmp-idl1r4o2`, fixture copies 23:06/23:20/
  23:40 in run order).
- The libcocos expansion cost +60.0% is inflated: its main leg
  (15,103.1 ms) disagrees with two clean measurements of the
  same tree (11,068.3 ms round 13, 11,051.8 ms round-14
  compare) by +37%, and the whole libcocos block of the
  expand A/B was noisy (stddevs 1,166–2,198 ms; run ended at
  loadavg 2.27). Clean cross-check gives ~+17.1%
  (11,051.8 vs 9,438.5 ms), though the noexpand leg itself is
  noisy (stddev 16%). The libgame +63.7% stands (main leg
  agrees with round 13 within +0.9%, both stddevs ~1.3%).
- No other discrepancies: all capstone NOP/`aaa` numbers,
  expansion libgame/libUE4 legs, and `afl` counts
  (12,272 / 65,556 / 40,871 vs 38,478 / 9,511) agree with the
  JSONs and with the earlier decisions.md numbers.

CI re-verified on resume: `cargo deny check` exit 0
(0.22.3, advisories/bans/licenses/sources ok), `cargo audit`
exit 0 (0.23.0, 0 vulnerabilities, 128 crates, 1 allowed
yanked warning pin-project-lite 0.2.18). `.github/workflows/
ci.yml` re-validated by YAML parse: top-level `concurrency`
group `${{ github.workflow }}-${{ github.ref }}` with
`cancel-in-progress: true` is correct — PR refs
(`refs/pull/N/merge`) and master (`refs/heads/master`) never
share a group, so they never cancel each other; permissions
stay `contents: read`, job timeout 60 min. (PyYAML folds the
`on:` key to boolean `True` — a YAML 1.1 parser quirk, not a
workflow error; triggers intact.) Still no remote, so no
hosted run is possible.

Cleanup: the five benchmark worktrees
(`target/bench-main-pristine`, `bench-capstone013`,
`bench-noexpand`, `bench-expand-hoist`, `bench-expand-count`)
were removed after the tables were written and the raw JSONs
confirmed preserved in `docs/benchmarks/raw/`; nothing under
`docs/` or `scripts/` was touched. Gap noted for next round:
`scripts/compare_bench.py` has no load guard while
`scripts/ab_round14.py` refuses above 1-min load 2.0 —
the two contamination incidents this round both came through
that gap.

## Round 14 — analysis worker (2026-12-04) [analysis worker; merge with other round-14 sections]

### Task 2 (done): this-adjustment thunk rule — libgame virtual excess

- Symptom (round 13): armeabi libgame had 523 more virtual functions
  than the reference (4,570 vs 4,047), no length-limit cause.
- Root cause (measured on saved round-13 outputs): many only-ours
  virtual targets sit exactly 8 bytes inside a ref-listed function
  named `virtual_<off>_<slot>` (a secondary vtable). Code shape: the
  secondary vtable points at a thunk start (`sub r0, r0, #imm; b
  <body>`, 8 bytes ARM); the primary vtable points 8 bytes in, at the
  real body. The reference lists the thunk (its walker follows the
  branch, absorbing the body) and NOT the +8 body. We listed both (our
  thunk function is 8 bytes — the walker stops at the branch).
- Rule (implemented in `crates/core/src/core.rs`, `is_thunk_body()` +
  filter in `name_vtables()`, gated on `anal_arch() == Arch::Arm`):
  drop a vtable pair target T iff T is not a call target AND the pair
  set contains T−8 AND the bytes at T−8 are
  `[sub/add r0, r0, #imm][b -> T]` AND T's first instruction is NOT
  `bx lr` (0xE12FFF1E) and NOT an unconditional `b` (0xEA000000).
- Measured: libgame TP 277, FP 4 (0x1264e0, 0x22d674, 0x23d8a8,
  0x23d8ec); libcocos TP 0, FP 0. End-to-end (release binary vs saved
  round-13 ref afl): libgame symdiff 1,082 -> 802 (-280; only-ours
  918 -> 639, only-ref 164 -> 163), virtuals 4,570 -> 4,289 (ref
  4,047). Libcocos unchanged by this rule.
- Regression test `analyze_drops_thunk_body_vtable_slots` (real libgame
  fixture: 0x71598 and 0x717b0 absent, thunk 0x71590 present, bx-lr
  body 0x711fc kept) — passes.
- Remainder (libgame, 347 only-ours virtuals after the rule):
  class-absent 322, inside-ref-fn 11, other 14. The class-absent
  bucket is NOT a discovery failure: reference `av` on libgame DOES
  find those vtables (e.g. GarageUpgradeNode 0x38dc08, CCUserDefault
  0x3a60c0), so the drop is downstream (in `avrr`/method registration
  or `af @@ method.*`). The xref-break hypothesis FAILED for
  CCUserDefault (no slot's successor is a call target, yet the ref
  registers 0/16 of its methods; it lists 3/16 slots only under other
  names). Note: `r_anal_vtable_parse_at`'s break checks
  `r_anal_xrefs_count_at` on the NEXT SLOT address in the vtable, not
  the method address — an earlier probe checked the wrong thing and it
  has not been re-tested with the correct interpretation. Needs
  `aaa; av` on libgame for truncation ground truth.
- Libcocos remainder (367 virtuals) is a different, uninvestigated
  pattern (`std::__function::__func_...` lambda classes, ours-size 4).

### Task 1: PLT over-seeding — sweep fidelity fixed, production pass-2 NOT viable as designed

- Mechanism (established): suppression is purely the `aa`-before-`aac`
  interaction. `aac`-alone creates 18,087 PLT stubs, `aa`+`aac` only
  13,866, `aaa` 13,880. Our pipeline behaved like `aac`-alone.
  Dropped stubs' call sites are invisible to the sweep after `aa`
  (4,187/4,233 have zero surviving sites; mean site-survival 0.008 vs
  0.816 for kept stubs) — a mode/sync loss, not containment.
- Sweep fidelity fixes (implemented, `crates/anal/src/lib.rs` +
  `crates/arch/src/insn.rs`):
  1. Conditional-BL classifier: capstone reports conditional
     branch-link as `blne`/`bleq`/`blls` etc., which fell through to
     `InsnType::Other` with no target. Now 4-char `bl` + 2-letter ARM
     condition code -> `Call`. (3-char `bls`/`blo` are plain `b` +
     LS/LO jumps, stay `Jcc`.)
  2. Decode-failure step = 4: the reference plugin sets `op->size =
     4` on capstone failure, so its sweep steps 4 over a bad word
     even in Thumb mode. We stepped `minop` (2 in Thumb). First
     divergence: invalid 32-bit Thumb word at 0xed7600.
  3. `Invalid` clears `valid` in the sweep (reference ILL suppresses
     the next call); `udf`/`hint` mnemonics now map to
     `InsnType::Invalid` (the full `pd` path already renames `udf` ->
     `invalid`).
  4. Sweep initial mode reverted to ARM (`is_thumb = false`): the
     reference defaults to 32-bit; starting in Thumb broke the
     pre-existing `mode_aware_sweep_switches_at_hints` test.
- Measured (experiment tests, since deleted; numbers from the run):
  with symbol hints our sweep gives total 20,767 / PLT 18,087 —
  EXACTLY the reference `aac*` alone (0 extra, 0 missing). With the
  reference's true post-`aa` hints (ranged model: last hint <= addr)
  it gives PLT 12,190 vs the reference `aa+aac*` 12,117 (both 12,117,
  73 extra, 0 missing). The sweep is faithful; the gap is the hints.
  (An exact-match hint model was tried and rejected: 18,059 PLT,
  5,953 extra.)
- Why the generated-hints pass-2 does NOT work (measured):
  `expand_arm_calls` now returns the (target, mode) pairs it finds
  (new out-param; `analyze_all` currently discards them), and the
  pass-2 experiment built hints2 = symbol hints + sweep-target modes
  + expansion modes. Result: 0 Thumb modes out of 20,767 entries
  (expansion found 106,548 pairs, 0 Thumb), so pass-2 == pass-1
  (PLT 18,087, unchanged). There is no source of Thumb-mode
  information in our pipeline:
  * libcocos has 0 `$a`/`$t`/`$d` mapping symbols and 0 odd (Thumb)
    FUNC symbols (41,869 even) — zero mode info in symbols.
  * libcocos `.text` has ZERO ARM `blx #imm` at any 4-aligned offset
    (decode-based scan: blx=0, bl=227,325, invalid=31,574). All
    interworking is Thumb `blx`/`bx`, which the ARM-mode sweep sees
    as garbage.
  * The reference's own post-`aa` 16-bit hints are mostly noise:
    2,361 of 2,373 odd ones sit in `.rodata` (0 in `.text`), with no
    functions and no xrefs there (`axt` on them returns nothing) —
    written when `aa` analyzes data as code. Only ~98 even 16-bit
    hints sit in `.text`; their effect comes from the RANGED
    semantics (a hint flips the mode until the next hint, so one hint
    can flip a long stretch of code).
  * The reference enters Thumb mode via `r_core_anal_fcn` ->
    `r_core_seek_arch_bits`, which reads the ranged hint at the
    function address — a closure that starts from a `blx` hint write
    during an earlier function's analysis. Reproducing its exact hint
    set requires replicating `aa`'s full function-analysis closure
    (46,931 functions, following branch targets, writing hints), not
    a second sweep.
- Consequence for the production code: `seed_plt_functions` still
  uses the byte scan (mode-unaware, unconditional ARM `bl` only), so
  the PLT over-seeding is UNFIXED this round. End-to-end: armeabi
  libcocos PLT-range functions 18,106 vs ref 13,880 (was 18,089;
  +17 from the conditional-BL classifier finding more call targets),
  symdiff 5,631 -> 5,624 (essentially unchanged). The classifier fix
  is correct in isolation (those conditional `bl`s ARE calls) but
  adds 25 functions on libcocos (17 PLT) until the hint-based
  suppression exists.
- Next-round options (not implemented): (a) replicate `aa`'s
  hint-writing closure in the analysis (analyze functions in seed
  mode, write a hint at every `bl`/`b`/`blx` target with the implied
  mode, iterate); or (b) a dual-mode decode heuristic — walk each
  seed function in both modes and pick the coherent one, or test
  each call site in Thumb mode to reject ARM `bl` phantoms. The
  `expand_arm_calls` out-param (already landed) is the hook for (a):
  it returns the (target, mode) pairs the expansion finds.
- `arm_expand_calls` breaks on decode failure (pre-existing deviation
  from the reference's function analysis, which continues past ILL
  ops) — noted as follow-up, not changed this round.

### Task 3: demangler — NOT tractable this round

- Reference Itanium demangler is 2,499 lines of C
  (`libr/bin/mangling/cxx2/itanium.c`); ours are
  `crates/anal/src/demangle.rs` (796 lines) and
  `crates/bin/src/demangle.rs` (2,009 lines). Name-diff census on
  round-13 afl: armeabi libgame 183, libcocos 5,506, arm64 libgame 45,
  libcocos 6,352. Buckets: sym-vs-other 4,743; other 3,836;
  `__func`-spelling 3,081; fcn-vs-named 254; class-vs-method 159;
  method-vs-class 13. The "22" was 22 class-name spellings among 677
  named vtables on libcocos, each propagating to ~70 method names.
  Sample: ours
  `...__value_func_void__mc::Any_const__.__value_func_void_NetworkCourierConnectionHandler::registerPermanentCallback_mini`
  vs ref
  `...__value_func_NetworkCourierConnectionHandler::registerPermanentCallback_minimilit`
  — substitution-boundary/resolution differences. Fixing requires
  porting the demangler's substitution semantics, not a local patch.
  Left as-is.

### Validation (round 14, release binary vs saved round-13 ref afl)

- armeabi libgame: symdiff (addr) 1,082 -> 802 (-280); only-ours
  918 -> 639, only-ref 164 -> 163, name-diff 182; virtuals
  4,570 -> 4,289 (ref 4,047). Ours functions 12,272 -> 11,994
  (283 removed, 5 added).
- armeabi libcocos: symdiff 5,631 -> 5,624; only-ours 5,543,
  only-ref 81, name-diff 5,506; PLT-range 18,106 vs ref 13,880.
  Ours functions 65,556 -> 65,581 (25 added, 0 removed).
- arm64 libgame: ours afl BYTE-IDENTICAL to round 13 (9,511 fns, 0
  added/removed/renamed). Symdiff vs ref 246 (217+29), name-diff 45.
- arm64 libcocos: ours afl BYTE-IDENTICAL to round 13 (73,295 fns).
  Symdiff vs ref 1,361 (1,216+145), name-diff 6,352.
- The 4 `aaa;afl` game cases still mismatch (as in round 13) — no
  case flips either way. Full diff driver (`scripts/diff_ref.py`)
  NOT run this round; the 114 matching cases are expected unaffected
  (arm64 outputs identical; ARM32 changes are confined to call-target
  discovery, which feeds `aaa;afl`/`aac`), but not re-verified by
  the driver.
- Tests: `cargo test --workspace` 366 passed, 0 failed (30 test
  executables). `cargo fmt --check` clean. `cargo clippy --workspace
  --all-targets` clean (no errors/warnings). New regression tests
  kept: `arm_conditional_bl_is_call`, `arm_blx_sets_mode_switch`
  (`crates/arch`), `sweep_blx_records_thumb_callee`
  (`crates/anal`), `analyze_drops_thunk_body_vtable_slots`
  (`crates/core`). Temporary experiment tests deleted.
- Scratch: `target/r2diff-ref14/r14val/` (our release `aaa;afl`
  outputs for the 4 game fixtures + fixture copies).

## Round 14 — differential worker (resume) (2026-12-04)

Full differential driver finally run this round (the analysis worker
had not run it). One uninterrupted run, no VM restart, ~41 min,
EXIT=0. Release binary was current with the uncommitted tree (no
`.rs` file newer than `target/release/r2`), so no rebuild was needed.

### Method

- `python3 scripts/diff_ref.py --out target/r2diff-ref14-diff`,
  log `target/r2diff-ref14-diff.log`, summary
  `target/r2diff-ref14-diff/summary.tsv` (120 rows).
- Overlap: `python3 scripts/round8_overlap.py --saved
  target/r2diff-ref14-diff --out target/r2diff-ref14-overlap`
  (`--saved` passed explicitly; the round-12 mistake of silently
  reading stale outputs was not repeated). Per-fixture JSONs in
  `target/r2diff-ref14-overlap/*/*.d/overlap.json`, run log
  `target/r2diff-ref14-overlap.log`.
- Reference `~/workspace/reference/radare2/` untouched (read-only);
  only the installed reference binaries under
  `~/workspace/reference/install/bin` were executed.

### Headline: 114/120 — no case flips vs round 13

- 114 match, 4 mismatch, 2 ref-error. The (fixture, case, verdict)
  columns of `target/r2diff-ref14-diff/summary.tsv` are identical
  to round 13's (`diff` of the first three columns is empty): all
  114 matching cases confirmed unaffected, no case flips either way.
- The 4 mismatches are all `r2 aaa;afl` on the game fixtures
  (arm64 libcocos, arm64 libgame, armeabi libcocos, armeabi
  libgame). The 2 ref-errors are both reference `aaa` timeouts
  (>600 s) on the libUE4 fixtures — reference-side, not ours.
- Word-count movement in the 4 mismatches vs round 13: arm64
  fixtures identical word counts on both sides (148,640/146,783
  libcocos; 19,871/19,628 libgame); armeabi libcocos rust words
  130,949 -> 130,999 (+50), only-rust 14,066 -> 14,084, only-ref
  3,302 -> 3,270; armeabi libgame rust words 25,893 -> 25,339
  (-554), only-rust 2,639 -> 2,082, only-ref 1,324 -> 1,321.

### Function-level overlap (fresh round-14 outputs)

| fixture | ref | ours | both | only-ours | only-ref | name-agree | symdiff r13 -> r14 |
|---|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,511 | 9,294 | 217 | 29 | 9,249/9,294 (99.5%) | 246 -> 246 |
| armeabi libgame | 11,518 | 11,994 | 11,355 | 639 | 163 | 11,173/11,355 (98.4%) | 1,082 -> 802 |
| arm64 libcocos | 72,224 | 73,295 | 72,079 | 1,216 | 145 | 65,727/72,079 (91.2%) | 1,361 -> 1,361 |
| armeabi libcocos | 60,119 | 65,581 | 60,038 | 5,543 | 81 | 54,532/60,038 (90.8%) | 5,631 -> 5,624 |

- Total symdiff 8,320 -> 8,033 (-287): libgame -280 (thunk rule,
  exactly as the analysis worker measured end-to-end against saved
  round-13 ref outputs: 918 -> 639 only-ours, 164 -> 163 only-ref),
  libcocos -7 (only-ours 5,534 -> 5,543, +9 from the conditional-BL
  classifier; only-ref 97 -> 81, -16).
- Name-diff total 12,086 -> 12,085 (-1): arm64 libgame 45,
  armeabi libgame 183 -> 182, arm64 libcocos 6,352, armeabi
  libcocos 5,506 (all unchanged except libgame -1).
- Buckets: armeabi libgame only-ours are all text_nosym (639);
  armeabi libcocos only-ours are 4,233 PLT + 1,310 text_nosym;
  armeabi libcocos only-ref are 7 PLT + 74 text_nosym. The PLT
  over-seeding is unchanged in kind (4,233 PLT only-ours).
- Sanity checks: raw `afl` line counts (ANSI-stripped for the ref
  side, whose lines carry a leading `\x1b[0m`) match the overlap
  `ours`/`ref` counts exactly on all 4 fixtures. Ref `afl` outputs
  are byte-identical to round 13 on all 4 fixtures; ours `afl` is
  byte-identical to round 13 on both arm64 fixtures (confirming the
  analysis worker's claim) and differs only on the two armeabi
  fixtures, as expected from the round-14 analysis changes.

### What remains open

- Differential still 114/120: the same 4 `aaa;afl` game cases, plus
  the 2 reference `aaa` timeouts on libUE4 (unmeasurable with the
  600 s driver timeout, same as every prior round).
- Symdiff 8,033 is dominated by armeabi libcocos (5,624), of which
  4,233 are PLT over-seeding — still unfixed; the hint-writing
  closure replication (option (a) in the analysis worker's notes)
  or a dual-mode heuristic (option (b)) is the next step.
- Name-diff 12,085 is dominated by the demangler (6,352 arm64
  libcocos + 5,506 armeabi libcocos); the demangler port was ruled
  not tractable this round.
- Armeabi libgame remainder: 639 only-ours (347 virtuals after the
  thunk rule per the analysis worker: 322 class-absent, 11
  inside-ref-fn, 14 other) and 163 only-ref.

## Round 15 — parity worker (2026-12-04)

Parity 180/558 -> 186/558 (bin formats 40/95 -> 46/95). Two work
streams: six small bin formats, and endianness plumbing for the
disassembler. All changes left uncommitted for the coordinator.

### Bin formats (6 checked off)

Implemented in `crates/bin` (+ `FileFormat` mapping in
`crates/core/src/bin.rs`), each with unit tests and a differential
script `target/parity15/diff_bin.sh`: **31/31 checks match** the
reference rabin2 6.2.7 on the new fixtures in
`tests/fixtures/parity15/` (info arch/bits, sections, symbols,
first entry).

- **ningba** (Game Boy Advance ROM): check is the 156-byte Nintendo
  logo at offset 4 (verbatim from reference `gba.h`); title = 12
  bytes at 0xa0; one `ROM` section (whole file at vaddr
  `0x8000000`, vsize `0x2000000`, perm RX); entry `0x8000000`.
- **nin3ds** (3DS FIRM): `"FIRM"` magic + full 0x200-byte header;
  4 section headers at 0x40 (skipped when size is 0; a used
  section with unknown type drops every section); info entry =
  arm9_ep (first entry the reference prints). The reference also
  lists arm11_ep via `rabin2 -e`, which our single-entry model
  does not surface.
- **ninds** (Nintendo DS ROM): Nintendo logo (first 6 bytes) OR
  homebrew magic at 0xc0 + full 0x160-byte header; arm9/arm7
  sections; info entry = arm9 entry; info name `"TITLE - GAME"`;
  base address = ARM9 RAM address. Same single-entry caveat for
  the ARM7 entry.
- **art** (Android ART image): `"art\n"` + 56-byte LE header; four
  sections `load`/`bitmap`/`oat`/`oat_data`; one zero entry; the
  reference reports **16 bits**.
- **menuet** (MenuetOS/KolibriOS): `"MENUET0"` + version byte
  `'0'|'1'|'2'`, len >= 32; entry = LE u32 at offset 12; sections
  `text` and `idata`, vsize = `size + size % 4096`; idata always
  emitted; short files zero-pad the 64-byte header window.
- **cgc** (DARPA Cyber Grand Challenge): an ELF32 whose magic reads
  `CGC` instead of `ELF`; the implementation patches bytes 1..3
  back to `ELF`, parses via goblin + the existing ELF path, then
  overrides the format to `Cgc`.

Documented divergences (also noted next to the items in
`docs/parity.md`): ningba/nin3ds/ninds — the reference prints no
`bintype` line; art — the reference reports bintype `program`
(its rclass), ours `art`; cgc — the reference reports bintype
`elf`.

Weak-format note: a truncated FIRM and a MENUET03 file do not fail
our `parse()` — they fall through to the weak TIC-80 check, which
accepts them. The reference rejects both because its TIC check
has a `.tic` filename gate our parser lacks. Tightening `is_tic`
would NOT be faithful to the reference, so the unit tests assert
"not parsed as the target format" instead of an error. The same
documented limitation applies to MSX in the dispatch code.

### Endianness plumbing

The disassembler had no endian parameter (PPC LE, SPARC BE gap).
Probed reference behavior first: it drives capstone endianness
from `arch.endian` for every capstone plugin (shared
`capstone.inc.c` re-opens capstone when the config changes);
`rasm2 -e` is a boolean big-endian flag; the default
`arch.endian` is the host endianness (little on x86_64); opening
a big-endian SPARC ELF sets `arch.endian=big`; the SPARC plugin
is the GNU one, so it follows `arch.endian` (unlike capstone).

- `Disassembler::with_endian(arch, endian)` in
  `crates/arch/src/disasm.rs` (plus an `endian()` accessor);
  `build_capstone` threads the endian to Arm/ArmThumb/Aarch64/
  Riscv32/Riscv64/Mips/Mips64/Sparc/Sparc64/PowerPc/PowerPc64/Sh/
  TriCore/Bpf. Fixed-BE raw constructors stay for M68000, S390,
  XCore, Tms320 (they mirror the reference's GNU plugins).
- **Capstone's SPARC backend is big-endian only**: its
  `readInstruction32` says "Encoded as a big-endian 32-bit word
  in the stream" and ignores the mode's endianness. So
  little-endian SPARC is decoded word-swapped: `Disassembler`
  carries a `word_swap` flag (Sparc/Sparc64 + Little), swaps each
  complete 4-byte word before capstone sees it (all six capstone
  entry points: `disassemble`, `disassemble_prefix`,
  `disassemble_tolerant`, `disassemble_tolerant_short`,
  `disassemble_one`, `disassemble_one_short`), and swaps the
  reported instruction bytes back, so `Instruction.bytes` stays
  the original stream bytes. Fallback decoders and `invalid`
  placeholders always read the original bytes.
- `Disassembler::new` defaults to the **host endianness** for
  config-driven arches (only the fixed-BE arches stay Big). This
  corrected the round-12 default: SPARC was Big, but the
  reference's default is little, so a plain `rasm2 -a sparc -d`
  on BE bytes must print `invalid`. Two round-12 tests
  (`sparc_via_capstone`, the SPARC half of
  `ppc_cs_and_sparc_cs_are_capstone_aliases`) were updated to
  decode their BE bytes via explicit `with_endian(..., Big)` —
  their own comments already said the reference defaults to LE.
- **Invalid-word advance is 4 for SPARC/PPC** (was 1): the
  reference prints one `invalid` per 4-byte word (`rasm2 -a sparc
  -d 81c3e00890100009` prints `invalid` then `sethi 0x1090,
  g4`). `invalid_step()` gained Sparc/Sparc64/PowerPc/PowerPc64
  -> 4, and the two tolerant fallback `step` matches were
  replaced with `self.invalid_step()` (which also gives SH/
  TriCore step 2 in the tolerant paths).
- Core wiring (`crates/core`): `Disassembler::with_endian` in
  `crates/core/src/disasm.rs`; `Core::reload_bin` sets
  `arch.endian` from the binary's endianness; `Core::endian()`
  reads the config (`"big"` -> Big, else Little); `disasm_at`/
  `disasm_len` and `plt_head_size` use it. Analysis
  (`crates/anal`): `analyze`, `analyze_summary`,
  `analyze_summary_with_calls`, `call_targets`,
  `is_shadowed_start` each gained an `endian: Endian` parameter
  and decode with `with_endian`; the two core call sites pass
  `self.endian()`. All fixtures are ARM LE, so analysis output
  is unchanged.
- `rasm2 -e/--endian-big` (`crates/cli/src/bin/rasm2.rs`):
  boolean flag matching the reference's `-e` ("use big endian
  instead of little endian"); when set, the disassembler is
  built with `Endian::Big`.
- Verification: `target/parity15/diff_endian.sh` —
  **16/16 checks match** (rasm2 PPC/SPARC/MIPS LE/BE, invalid
  cases, `r2 -a/-b/-e pd` on raw files, and opening the SPARC
  ELF: `arch.endian = big` with `pd 2 @ 0x10080` -> `retl`,
  `mov o1, o0`). Full gates at the end of the round:
  `cargo test --workspace` 371 passed / 0 failed across all
  suites (per-crate lib tests: arch 56, anal 42, bin 67, core
  49), `cargo fmt --check` clean, `cargo clippy --workspace
  --all-targets` clean except the one `arm_expand_calls_with`
  warning noted below, and `target/parity15/diff_bin.sh` still
  31/31.

### Bugs found and fixed while verifying the ELF case

- **EM_SPARC was missing from `from_elf_machine`**
  (`crates/bin/src/types.rs`): it mapped only 43 (EM_SPARCV9)
  to Sparc, so a SPARC ELF32 (e_machine 18) fell through to
  `Unknown` and reported arch "x86". Now `18 | 43 => Sparc`
  (the reference also reports V9 as arch "sparc"; the 64 bits
  come from the ELF class, and core's `arch_for("sparc", 64)`
  selects Sparc64).
- **`Core::read_at` did no vaddr translation**
  (`crates/core/src/core.rs`): `pd @ 0x10080` on an ELF read
  file offset 0x10080 (past EOF) instead of the section's bytes.
  It now translates through the loaded binary's sections
  (`bytes_at_vaddr`), falling back to a raw offset when no
  section holds the address. All `read_at` callers are
  address-space reads (`pd`, `px`, `ps`, hash, `plt_head_size`),
  so the translation belongs there. New unit test
  `read_at_translates_vaddr_through_sections`.
- **Header-only files**: the round-15 SPARC ELF fixture has no
  section or program headers, so section translation still found
  nothing. The reference maps such a file at the entry page
  (`fmap.uphdr`, e.g. entry 0x10080 maps at 0x10000), so
  `bytes_at_vaddr` now falls back, only when the bin has no
  sections at all, to file offset `addr - (entry & !0xffff)`.

### Skipped (no new evidence)

sh/tricore hand-written plugins (1,344-line macro decoder / GNU
binutils — too large); sbpf_cs (custom versioned decoder); java /
wasm / dex (thousands of lines; only a verifiable slice would
justify them); nso + IO xalz (need LZ4 — `lz4_flex` remains the
candidate); charsets (~20 `muta_charset_*` plugins need the whole
`cfg.charset` print framework); prg (reference check always
false); IO rbuf (pointer-passing hack); bin ldr_linux / null
(not real formats); hash blowfish/serpent/cps2/ed25519 (not
attempted this round).

### What remains

- Differential is still 114/120 from round 14 (not re-run this
  round; the anal changes are endian-parameter-only and all
  fixtures are ARM LE, so no output change is expected — the
  coordinator's differential worker owns the re-run).
- Parity 186/558: the next tractable items are the small bin
  formats (pcap/le/bootimg/avr/omf, 182–269 lines each), the
  hash plugins (blowfish/serpent/ed25519), and nso + IO xalz via
  `lz4_flex`.
- One clippy warning remains in the tree, in
  `crates/anal/src/lib.rs::arm_expand_calls_with` (too many
  arguments, 8/7) — that function was added by a concurrent
  round-15 worker, not by this worker; left for its owner.
- `rabin2 -e` still prints only the single info entry; the
  reference lists arm9+arm11 (FIRM) / arm9+arm7 (NDS) entries.
  Surfacing multiple entries needs an `entries` list on
  `BinFile` through core to the CLI.

## Round 15 — CI fixes for run 47245710105 (coordinator, 2026-12-04)

Run 47245710105 (commit 43c95d0, 7 jobs Linux+Android): 3 failures,
4 green (linux-armv7, linux-aarch64, linux-riscv64, android-armv7).
Logs fetched with `gh run view 47245710105 --log-failed`, saved to
`target/ci-logs/run-47245710105-failed.log` (also the passing
android-armv7 job log, for the discriminator).

### 1. linux-x86_64: `config::tests::typed_get_set` (1 failed, 47 passed)
- Failure: `crates/core/src/config.rs:4234`, `left: Some(true)`,
  `right: Some(false)`. The test asserted the `scr.utf8` default is
  `Some(false)`, but the default follows `locale_is_utf8()`
  (config.rs:181, sniffs `R2_UTF8`, then `LC_ALL`/`LC_CTYPE`/`LANG`
  for "utf-8"). GitHub runners have LANG=C.UTF-8, so the default is
  true there and the test fails on any UTF-8 locale.
- Fix: assert the default tracks the probe —
  `assert_eq!(c.get_bool("scr.utf8"), Some(locale_is_utf8()))` —
  the same pattern the `scr` group test already uses at line ~5170
  (`Some(&ConfigValue::Str(default_utf8()))`). No test skipped; the
  set/get round-trip assertions are unchanged.
- Verified locally: `typed_get_set` passes under both LANG=C.UTF-8
  and LANG=C; full `r2core` lib suite passes under C.UTF-8 (51 passed).

### 2. android-aarch64 / android-x86_64: link failure, `cannot find -lunwind`
- Failure: `linking with 'aarch64-linux-android-gcc' failed`,
  `ld: cannot find -lunwind`, undefined `_Unwind_Resume`,
  `_Unwind_GetLanguageSpecificData`, `_Unwind_GetIPInfo`, etc.
  (same for x86_64). The failing binary is the plain `r2bininfo`
  binary target, linked by rustc.
- Root cause, verified from the cross 0.2.5 image sources (fetched
  via `gh api` on cross-rs/cross v0.2.5): the images use NDK r21d
  (`docker/android-ndk.sh`: `NDK_URL=...android-ndk-r21d...`,
  `make_standalone_toolchain.py --arch arm64 --api 28`), i.e. GCC
  4.9 standalone toolchains at /android-ndk (the error's ld path is
  `/android-ndk/.../lib/gcc/aarch64-linux-android/4.9.x/...`). The
  image sets `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=
  aarch64-linux-android-gcc`. rustc 1.100.1's link lines for the
  64-bit Android targets include `-lunwind` (std's `_Unwind_*`
  symbols), which the GCC 4.9 toolchain does not provide.
- Discriminator (why android-armv7 passes with the same setup):
  ARM EHABI unwinding lives in libgcc, so the armv7 target needs no
  `-lunwind`; only the 64-bit Android targets need libunwind.
- Fix: point the Rust linker for the two failing targets at the
  NDK's clang driver (`aarch64-linux-android-clang`,
  `x86_64-linux-android-clang` — the standalone toolchain's clang
  wrappers in /android-ndk/bin, on PATH in the image). NDK r21d's
  standalone toolchain ships clang 9.0.8 alongside GCC, and clang
  links the NDK's compiler-rt libunwind for Android targets (the
  mechanism cargo-ndk relies on). C compilation (capstone-sys via
  the `cc` crate) keeps the GCC driver, which already works.
- Mechanism: workflow Build step sets the two
  `CARGO_TARGET_*_LINUX_ANDROID_LINKER` vars; `Cross.toml`
  `[build.env] passthrough` declares them so cross 0.2.5 forwards
  them into the container, overriding the image ENV defaults
  (a `.cargo/config.toml` linker would NOT work — the image ENV var
  takes precedence over config files in cargo).
- Matrix unchanged (still 7 jobs Linux + Android).
- NOT verified locally: `cross` needs Docker/Podman, not on this VM.
  Verification is the pushed CI run. If the clang wrappers are
  absent from the image after all (linker-not-found in the next run),
  the fallback is to drop `cross` for the Android jobs and build
  with plain cargo against the runner's preinstalled modern NDK
  (`ANDROID_NDK_LATEST_HOME`, NDK 27/28), i.e. the cargo-ndk recipe.

### Sequencing note
The fixes were committed locally as their own commit on top of
43c95d0, but NOT pushed immediately: the round-15 analysis worker
was mid-edit with the tree temporarily uncompilable (transient
E0599 in core.rs while it refactored), so pushing then would have
run CI on a broken tree and validated nothing. Push happens after
the workers finish and the integrated tree is verified green, as
part of the round-15 push; the CI run then validates the fixes on
the integrated tree.

## Round 15 — analysis worker (2026-12-04)

Goal: close the 4 remaining differential `aaa` cases (114/120 -> 120/120).
Baseline re-verified with the fast-iteration harness
(`scripts/round15_iter.py`, ours `aaa;afl` vs saved round-14 ref afl):
total symdiff **8,033** — arm64 libgame 246, armeabi libgame 802,
arm64 libcocos 1,361, armeabi libcocos 5,624. Final re-run after all
changes: identical 8,033 (no regression, no improvement yet).

### 1. PLT over-seeding — mechanism CONFIRMED, generation NOT solved

- Sweep-only `.plt` targets on armeabi libcocos: symbol hints 18,087;
  with the reference's post-`aa` hints merged: **12,117 — exactly the
  reference's `aa+aac*` count** (round 14 measured 12,190 with a
  coarser merge; the exact merge now gives 12,117, 0 extra, 0 missing).
  So the sweep is the mechanism: give it the reference's hints and the
  PLT count matches exactly. The byte scan is NOT the lever: with the
  same reference hints it gives only 18,050 (vs 18,070 symbol-only).
- The 83 post-`aa` 16-bit `.text` hints flip 165,686 bytes of `.text`
  to Thumb (24 spans >1KB, longest 40KB). In those spans the sequential
  sweep decodes Thumb (few `bl`s); the byte scan checks every offset
  and over-counts Thumb `bl` as it over-counts ARM `bl` in Thumb code.
- The reference's thumb scan (`libr/anal/p/anal_thumb.c`) is the sole
  source of all 16-bit hints beyond the bin-load set: `a:thumb` alone
  produces exactly the post-`aa` 16-bit set (2,907 total; 83 in `.text`);
  `af@@@s` adds ZERO 16-bit hints. Scan message: "1142 mode switch
  hints added" (net new 1,136; 6 overwrote existing). It is NOT
  idempotent (second run adds 109 more). Forcing `e asm.bits=16` gives
  1,144 — start mode does not drive it.
- A faithful Python simulation of `thumb_scan` (LE, ranged hints via
  bisect, feedback updating the hint dict, chunked 4096B, 256B re-reads)
  reproduces a STRICT SUBSET on libgame (170 of 219 net-new hints, 0
  false positives) but **0 on libcocos** (real: 1,136 net new). Ruled
  out as the cause: big-endian (worse), start mode 16 vs 32 (both 0 on
  libcocos), ranged lookup (verified via `ahb @ ADDR` returning 32),
  chunk/grid offsets (0 ARM blx on every grid offset in libcocos
  `.text`), IO vs file bytes (md5 identical), and the scan not running
  (it reports 1,142 added). The reference binary's scan behaviour does
  not match its own source as modelled — the exact generation step
  remains unexplained. The 83 hints are mostly not branch targets
  (ARM B targets 3, BL 0, BLX 0; Thumb BL/BLX 0; 53 of 83 have no branch
  target within +/-16). Do NOT ship an env-var/file-loader hint hack;
  the next step is either resolving the scan-model discrepancy or
  another hint-generation method (see coherence, below).
- Decode-coherence at function starts is DEAD: only 2 of 41,821 FUNC
  symbols fall in flipped regions; the rule "ARM-invalids > Thumb-
  invalids" predicts Thumb for 42 ARM-region functions (0.1%) and gets
  both true Thumbs wrong. The flipped stretches are mid-function /
  symbol-free regions, not function starts — mode flips happen inside
  functions, driven by `blx` targets, exactly as the thumb scan does.
- Landed: mode-aware PLT call scan (`scan_calls_mode_aware` in
  `crates/core/src/core.rs`): walks each section once with the ranged
  hint map (last hint <= addr wins, ARM before first hint), ARM steps
  4 over 4-aligned words (`bl` = `1110 1011 imm24`), Thumb steps 2
  over halfwords (`bl` = 32-bit pair), aligns by single bytes at a
  mode boundary. `seed_plt_functions` now takes `arm_hints`
  (hoisted in `analyze_all`); `scan_thumb_calls` deleted (inlined).
  Measured: with symbol hints only it reproduces the baseline
  EXACTLY (8,033) — no regression, no improvement (libcocos has no
  Thumb symbol hints; libgame's were already covered). Permanent
  synthetic regression test `plt_scan_mode_aware_synthetic` (hand-
  built ARM+Thumb buffer: real ARM `bl`, real Thumb `bl`, and a false
  ARM `bl` pattern inside the Thumb region) passes; with hints it
  finds only the two real calls, with all-ARM hints it finds the
  false one and misses the real Thumb call — the over-seeding
  mechanism in miniature.

### 2. Libgame virtuals — truncation is real but small; std:: cluster unexplained

- Corrected `r_anal_vtable_parse_at` interpretation CONFIRMED in source
  (`libr/anal/vtable.c`): after adding slot S_i, the break checks xrefs
  at the NEXT SLOT address S_{i+1} (a data address in the vtable), not
  the method address. So a vtable truncates before the first slot whose
  slot-address carries an xref.
- Post-`aaa` `av` on libgame: 844 vtables both fresh and post-`aaa`;
  43 change slot counts (fresh 28,218 -> aaa 26,920 slots, -1,298).
  For the 69 absent-class vtables (482 slots): 59 parse fully, 10
  truncate (e.g. CCUserDefault 16->1, 0x3a81b0 10->1, 0x390c40 120->7),
  total 482->418 (-64). Truncation explains only ~13% of the absent-
  class slots. For CCUserDefault specifically it explains the absence
  (slot 0 already named). For GarageUpgradeNode, all 73 slot targets
  are ref functions under other names — not an only-ours problem
  (ours: 1).
- The std:: cluster (std::ios_base::failure, std::runtime_error,
  __gnu_cxx::__concurrence_lock_error, std::locale::facet) registers
  ZERO `method.*.virtual_*` even though: `avra` parses the typeinfo
  fine, `acl` shows the class in the DB post-`aaa`, `avr` resolves the
  name/parent, `af` works manually at the slot targets (valid Thumb
  code), and `avrr` alone DOES create GarageUpgradeNode/CCUserDefault
  methods (16) — but still zero for the std:: cluster. `af @@
  method.std::*` after `avrr` creates 64 std:: methods, all DEMANGLED
  names, zero `virtual_N` names. Root cause NOT found in
  `recovery_apply_vtable`/`method_set`/`class_create` (verified
  unconditional/passing in isolation — `method_set` checks
  `sdb_exists(sdb_classes, key_class(name))`, and `acl` proves the
  class is present). Something in `aa` (running before `avrr` in
  `aaa`) prevents GarageUpgradeNode/CCUserDefault methods, while the
  std:: cluster fails even in `avrr` alone. UNCRACKED — needs a
  debugger-level trace of `r_anal_class_method_set` for a std:: class.
- Truncation-rule implementation was NOT attempted: it needs an xref
  graph (xrefs TO vtable slot addresses, from literal-pool loads /
  `adr` during expansion) and its measured upper bound is small
  (~64 slots on the absent-class set). Recommended only if the std::
  mystery is solved first, since 59/69 absent vtables parse fully.

### 3. What remains (for the coordinator / round 16)

- The 4,233 PLT stubs on armeabi libcocos: the sweep mechanism is
  proven (12,117 with reference hints); the blocker is generating
  those hints. Candidates: (a) resolve the thumb-scan model
  discrepancy (faithful simulation gives 0 on libcocos, 170/219 subset
  on libgame); (b) a different principled generation — e.g. mode
  discovery from `blx` targets found by a first pass that decodes
  BOTH modes and keeps the mode whose decode yields valid `blx` chains.
- The std:: vtable method-registration failure (see above).
- Vtable truncation rule (small, needs xref graph; measure first with
  the reference post-`aaa` parses as oracle).
- Differential still 114/120 (4 `aaa` mismatches on game fixtures, 2
  reference timeouts on libUE4). Parity, benchmarks, CI are handled by
  the sibling workers / coordinator.

### Files changed (uncommitted)

- `crates/core/src/core.rs`: mode-aware PLT scan (`scan_calls_mode_aware`,
  `seed_plt_functions` takes `arm_hints`, `arm_hints` hoisted in
  `analyze_all`, `scan_thumb_calls` removed); permanent test
  `plt_scan_mode_aware_synthetic`; temporary experiment tests removed.
- `docs/decisions.md`: this section.
- Probe data under `target/r2diff-ref15-probe/` (fixture copies,
  `init-ah.txt`, `thumb_scan_py.json`, `sim_thumb.py`, `r15_task2.py`,
  `r15_absent.json`, `lg-aaa-av.txt`, `lg-avrr*.txt`, `lg-avra.txt`,
  `lg-aaa-acl.txt`, `thumb-ah*.txt`); baseline/final overlaps in
  `target/r2diff-ref15-base/` and `target/r2diff-ref15-final/`.
- Verification: `cargo test -p r2core -p r2anal` 50 + 41 pass;
  `cargo fmt --check` clean; `cargo clippy --workspace --all-targets`
  0 warnings.

## Round 15 — benchmarks/CI (2026-12-04)

### Hoist prototype: PROVEN identical, DROPPED on timing

Rebuilt on HEAD acda9b3 as `r2anal::arm_expand_calls_with`
(core opens the Arm/Thumb handles once per `aaa` and passes
them in) with a unit test pinning the two variants to
identical output on both modes. Measured in pinned
worktrees (`target/bench15-main` pristine,
`target/bench15-hoist` + prototype; both release builds,
~5 min each). Correctness proven: `aaa;afl` byte-identical
on all six fixtures (9,511 / 11,994 / 73,295 / 65,581 /
133,307 / 41,933 functions). Timing does not prove out:

- Blocked A/B (`scripts/ab_round15.py --aaa`, hyperfine 3
  runs, main-then-hoist per fixture) is INVALID: sibling
  reference `aaa` jobs overlapped it; main ran +28–97% above
  clean round-14 values and libUE4 arm32 flipped to −45.1%
  when the sibling job ended between the two sides. Its
  `aaa` leg is preserved in
  `docs/benchmarks/raw/ab-round15-hoist.json` and must not
  be cited; only its `afl` leg is.
- Alternating-pairs re-measurement
  (`scripts/ab_round15_pairs.py`, order swapped per pair,
  median per-pair delta): libgame arm32 −0.4%, libcocos
  arm32 +9.9%, libUE4 arm32 −6.6%. The arm64 controls
  (+18.3% / −14.5% / +5.3%) — where the hoist cannot matter
  at all — prove the noise floor (±15–40% per pair) exceeds
  the hoist's theoretical maximum (~5% of `aaa`; the
  dominant cost is the per-instruction `disasm_all` + `Vec`
  alloc in `disassemble_one_short`, confirmed in the acda9b3
  source, which the hoist does not touch). Raw JSON:
  `docs/benchmarks/raw/ab-round15-hoist-pairs.json`.
- Verdict: DROPPED. Reverted in full from the main tree
  (variant, test, core call site; no trace left in the diff
  of either file — verified by grep). The revert also removes
  the clippy `too_many_arguments` warning (8/7) the `_with`
  function drew, which the parity worker had flagged as
  left for its owner. The prototype scripts stay for
  repeatability. The real fix for the expansion cost is in
  the per-instruction decode path, out of scope here.

### Load guard: closed with a shared helper

New `scripts/bench_common.py`: `check_load(limit=2.0,
force=False)` — prints the 1-minute load, exits 3 on
refusal, no environment-variable override (only an explicit
`--force` flag). `compare_bench.py` takes `[--force]` and
guards before any timed work; `ab_round14.py` was unified
onto the same helper (identical limit, message, exit code).
Verified by running the guard path: `check_load(limit=0.0)`
exits 3 with the refusal message, `force=True` proceeds,
usage path unchanged; both round-15 runs passed the guard
(loads 0.49 / 0.51 at start).

### Armeabi libUE4 headline: measured

First measurement of the sixth fixture (never run in round
14): `aaa` ours 33,566.9 ms / 96.9 MiB vs reference timeout
> 600 s (> 17.8x). Full table + shared legs in
`docs/benchmarks.md` ("Measured 2026-12-04 (round 15)"),
raw JSON `docs/benchmarks/raw/compare_round15.json`. The
first attempt was killed by a VM restart during the
reference `aaa` (uptime reset, no OOM evidence, as in
rounds 8–10); its early legs were host-throttled (sha256
121 MiB/s ours vs 526 on the re-run, `rax2` 25.7 ms vs
1.3 ms) and are not cited — the re-run started post-restart
at load 1.56 with fast legs agreeing with round 13 within
a few percent. Lesson reinforced (round 14's, again):
blocked ordering plus sibling load invalidates a timing run
— the pairs design is the one to reuse on this box.

### CI: verification only (workflow edits belong to the coordinator)

- `cargo deny check` (0.22.3): exit 0 — advisories, bans,
  licenses, sources ok. `cargo audit` (0.23.0): exit 0 —
  0 vulnerabilities across 128 locked crates, 1 allowed
  yanked warning (pin-project-lite 0.2.18).
  `.github/workflows/ci.yml` re-validated by YAML parse
  (13-job matrix at the time; see the note below).
- Task-premise change: the brief said "NO remote exists".
  That was cleared mid-round by the user (08:43 WIB
  2026-12-04): remote `origin`
  `https://github.com/kucingmore4-debug/radare2-rust.git`
  exists, HEAD acda9b3 pushed, and the first hosted CI runs
  happened. Commit 43c95d0 (08:42 WIB, "CI: skip macOS,
  Windows, FreeBSD, OpenBSD — Linux + Android only") trimmed
  the matrix to 7 jobs per user request (free-tier minutes);
  it also already contains the "128 locked crates" audit
  comment, so this worker has NO uncommitted changes to
  `ci.yml` (verified: `git diff -- .github/workflows/ci.yml`
  empty) and, per the coordinator's instruction, made no
  further workflow edits.
- Hosted runs (read via `gh`, no push from this worker):
  run 47245355102 (first push) was CANCELLED by the
  superseding push — the round-14 concurrency group
  (`${{ github.workflow }}-${{ github.ref }}`,
  cancel-in-progress) working as designed; its OpenBSD job
  had already failed in 11 s with exit 1 (the expected
  no-prebuilt-std failure). Run 47245710105 (43c95d0, 7
  jobs) FAILED overall: 3 failed jobs (linux-x86_64
  `config::tests::typed_get_set` — `scr.utf8` default
  follows the locale, GitHub runners have LANG=C.UTF-8;
  android-aarch64 and android-x86_64 link failures,
  `cannot find -lunwind`, missing `_Unwind_*` symbols),
  4 green (linux-armv7, linux-aarch64, linux-riscv64,
  android-armv7). The fixes landed as commit 328d556
  ("CI: fix locale-dependent scr.utf8 test; link Android
  64-bit with NDK clang": test asserts the default tracks
  the locale probe; `Cross.toml` passes NDK clang linkers
  through; matrix unchanged at 7 jobs) — not yet pushed at
  the time of writing; the re-run follows integration.
  This worker did not touch those files.
- No local capstone-free cross-checks were re-run this round:
  the brief's CI scope was narrowed mid-round to
  deny/audit verification, and a `cargo check` sweep would
  have loaded the machine under the timed benchmark runs.
  Last verified state (round 14, still true of the
  unchanged workflow shape): capstone-free crates check
  clean on all locally checkable targets; full-workspace
  cross fails only on capstone-sys missing target compilers.

### Verification (this worker, main tree after the hoist revert)

- `cargo test -p r2anal -p r2core --lib`: 41 + 50 passed,
  0 failed (anal is back to 41 without the hoist test;
  core gained 2 sibling tests since round 14).
- `cargo fmt --check`: clean. `cargo clippy -p r2anal
  -p r2core --all-targets`: 0 warnings (re-checked after
  `touch`, both crates "Checking", no diagnostics).
- Worktrees `target/bench15-main` and
  `target/bench15-hoist` were removed after the tables were
  written; all raw JSONs are preserved in
  `docs/benchmarks/raw/` (`ab-round15-hoist.json`,
  `ab-round15-hoist-pairs.json`, `compare_round15.json`).
- Files changed (uncommitted, this worker): `scripts/
  bench_common.py` (new), `scripts/compare_bench.py`
  (load guard), `scripts/ab_round14.py` (unified onto the
  guard), `scripts/ab_round15.py` (new),
  `scripts/ab_round15_pairs.py` (new),
  `docs/benchmarks.md` (round-15 section + round-14
  cross-reference), `docs/decisions.md` (this section).
  No code changes remain: the hoist was reverted.

## Round 15 — CI fixes follow-up: run 47262606956, clang insufficient, NDK approach (coordinator, 2026-12-04)

Run 47262606956 (push of the round-15 commits): **5 green, 2 red**.
Green: linux-x86_64 (the `typed_get_set` fix is confirmed — full
Test/Clippy/Format/Audit/Deny steps pass), linux-armv7,
linux-aarch64, linux-riscv64, android-armv7. Red: android-aarch64
and android-x86_64, still at the Build step.

### Why the clang-linker fix (commit 328d556) did NOT work
The override worked mechanically: the error became `linking with
'aarch64-linux-android-clang' failed` — the wrapper exists and was
invoked, and the Cross.toml passthrough forwarded the variable into
the container. But the failure is identical underneath:
`/android-ndk/.../lib/gcc/aarch64-linux-android/4.9.x/.../bin/ld:
cannot find -lunwind`. The NDK r21d `*-clang` wrapper (clang 9.0)
delegates linking to the SAME GNU ld from the GCC 4.9 toolchain,
and `libunwind.a` is genuinely absent from the standalone
toolchain's library search paths — clang's resource dir does not
supply it either. So the driver was never the problem; the library
is missing. (Log: `target/ci-logs/run-47262606956-failed.log`.)

### New approach: plain cargo + runner's preinstalled modern NDK
The two Android 64-bit jobs (`matrix.ndk`) now build with plain
`cargo` against the runner's preinstalled modern NDK instead of
`cross` (the cargo-ndk recipe). The modern NDK's clang links its
own libunwind from the sysroot. The Build step resolves
`NDK_HOME="${ANDROID_NDK_LATEST_HOME:-$ANDROID_NDK_HOME}"` (both
are standard runner env vars; the runner-images README lists
`ANDROID_NDK_LATEST_HOME`, e.g. NDK 27.x default / 30.x latest),
fails fast if unset or if any of the six clang/clang++/llvm-ar/
llvm-ranlib tools is missing, then exports per-target linker +
`CC`/`CXX`/`AR`/`RANLIB` for the `cc` crate (capstone-sys C
compilation). API level 21 wrappers (the minimum for 64-bit
Android) are used. No bindgen is involved anywhere
(capstone-sys 0.18.0 has no bindgen in Cargo.lock; no build.rs in
the workspace), so no `LIBCLANG_PATH` is needed. "Install cross"
is skipped for the NDK jobs; Test/Clippy stay skipped for Android
(`cross: true` is kept in the matrix for exactly that gating).
armv7 stays on `cross` (it already links). Matrix unchanged
(still 7 jobs Linux + Android).
- Superseded and removed: the `Cross.toml` passthrough and the
  Build-step `*-clang` linker env from commit 328d556 (dead config
  once the NDK jobs no longer use `cross`).
- Not verified locally (no NDK here, no Docker for `cross`);
  verification is the pushed CI run. If the NDK jobs still fail,
  the next fallback is a `libunwind.a` linker script redirecting
  to libgcc (`INPUT(-lgcc)`) — not attempted yet, because the
  modern-NDK path is the standard, supported one.

### Outcome: run 47263992273 — 7/7 GREEN (2026-12-04)
The NDK approach worked first try: **all 7 jobs green**
(linux-x86_64, linux-aarch64, linux-armv7, linux-riscv64,
android-aarch64, android-armv7, android-x86_64). This is the first
green hosted CI run for the repo. The `typed_get_set` fix, the NDK
linker/CC/AR env, and the untouched cross jobs all held. CI
completion criterion is now MET.

## Round 16 — parity worker (2026-12-04)

### `rabin2 -e` / `-ee`: entries list (160/160 differential match)

- `BinFile.entries: Vec<Entry>` now exists (`crates/bin/src/types.rs`:
  `Entry { paddr, vaddr, hpaddr, hvaddr, baddr, kind }`,
  `EntryKind::{Program, Init, Fini, Preinit}`); `rabin2 -e` prints
  program entries, `-ee` init/fini/preinit, with the reference's
  JSON keys (`"entries"`/`"haddr"` for program, `"initfini"`/`"hpaddr"`
  otherwise) and text header. Verified by
  `target/parity16/diff_entries.sh`: **160/160 match** over all
  fixtures (`-e`, `-ee`, `-e -j`, `-ee -j`).
- ELF program entry follows `Elf_(get_entry_offset)`: `e_entry`
  through the sections when set; otherwise the `.text` section's
  file offset (this was the libcocos/libgame-arm32 `vaddr 0` bug —
  the headers have `e_entry == 0`); no program entry when neither
  exists; `hvaddr` via program headers (offset 0x18 is in the ELF
  header, no section covers it); `baddr` = first PT_LOAD `p_vaddr`
  (CGC: 0x8048000). Unbacked case (`e_entry` set but unmappable,
  inside a PT_LOAD) keeps `e_entry` as `vaddr` with `paddr` MAX.
- ELF init/fini entries: section scan + PT_DYNAMIC arrays, deduped
  by (type, paddr), zero/all-ones slots skipped, `stop_on_bad` for
  the dynamic arrays.
- Displayed `vaddr` goes through the reference's `r_bin_get_vaddr`
  Thumb realignment (`crates/cli/src/bin/rabin2.rs::display_vaddr`):
  a 32-bit ARM Thumb file (`BinInfo::thumb`, which already mirrors
  the reference's `get_bits` ARM hack) with an odd `vaddr` whose
  `paddr` sits in an executable `*text*` section shows the low bit
  cleared. This was the last armeabi `-ee` difference (5 entries
  in libgame, 190 in libUE4 — all with odd `paddr` in `.text`,
  `vaddr` shown cleared by the reference).
- `fill_entries` (generic single program entry) now skips formats
  whose reference plugin has no entries callback or returns an
  empty list (UF2, SFC, SMS, DMP64, ZIMG, WAD) and all ELF (owned
  by `elf_entries`); its `baddr` is MAX unless the plugin's
  `baddr()` returns 0 (off, msx, smd, bios, menuet). Formats with a
  computed base set entries explicitly: dol (`paddr = entry &
  0xffff`, baddr 0x80b00000), psxexe (`paddr = pc0 - t_addr +
  0x800`), mbn (`40 + code_pa`, baddr = load addr), tic (0 /
  0xffff0), ningba (0x8000000), z64 (baddr = BootAddress), p9
  (baddr = `p9_baddr`), art (baddr = image base), nro (baddr =
  mod_memoffset at offset 4, entry paddr 0x80), te (baddr = image
  base), bootimg (baddr = kernel_addr), mz (baddr MAX).
- `norm_json` in the diff scripts used to let Python consume stdin
  and then `cat` an empty stream, so non-JSON outputs compared
  empty-vs-empty (false matches). Fixed to read once and echo the
  input back when it is not JSON. `diff_entries.sh` was unaffected
  (only JSON went through it); `diff_bin.sh` results changed from
  a bogus 17/18 to a true 8/18 — see below.

### bootimg + avr bin formats (parity 186 -> 188/558)

- `from_bootimg` (`ANDROID!`, 1632-byte header, kernel/ramdisk/
  second sections) and `from_avr` (rjmp/jmp vector heuristic,
  atmega8 `vector.*`/`syscall.*` symbols) implemented with
  fixtures in `tests/fixtures/parity16/` and unit tests
  (`bootimg_and_avr_parse`, `entries_match_reference_on_fixtures`).
- Two bugs found by the differential: `avr_rjmp_dest` had a
  precedence bug (`<< 8` applied to the whole sum instead of only
  the high part — the reference splits it into two statements);
  bootimg entries had `baddr` MAX instead of `kernel_addr`.
- Verified: `-e`/`-e -j` match the reference exactly on all three
  fixtures; sections and symbol names/addresses match exactly.
  `-I`/`-S`/`-s` *text* and `-s -j` differ only by the pre-existing
  workspace-wide CLI rendering/JSON-shape gaps (our `-I` is a short
  summary vs the reference's key-value dump; our `-S`/`-s` tables
  are short forms; our symbol JSON uses
  `addr/bind/imported/kind/name/size/thumb` vs the reference's
  `flagname/is_imported/name/ordinal/paddr/realname/size/vaddr/
  type`) — the same gaps show on libgame.so, so they are not
  bootimg/avr content errors and are out of this round's scope.
  Also fixed while here: `reload_bin` forced ARM `asm.bits` to 32
  unless Thumb, but bootimg/mbn/art declare 16 bits (reference
  `-I` bits 16); it now respects an explicit 16-bit declaration,
  so `-I -j` bits match for bootimg, avr, art, mbn.
- Known divergences, same pattern as art/cgc in round 15: the
  reference reports bootimg bintype `"image"`, ours `"bootimg"`.

### Still to do (in task order)

- Hash plugins blowfish / serpent / ed25519: the reference exposes
  them through `rahash2 -E`/`-D` (encrypt/decrypt), NOT `-a`
  (`rahash2 -a blowfish` errors "Invalid hashing algorithm").
  Our `rahash2` has no `-E`/`-D` at all; the crypto crate has
  aes/des/sm4/rc4 but no blowfish/serpent/ed25519. Crates are
  fetchable (`cargo fetch` worked for blowfish 0.9, serpent 0.2,
  ed25519-dalek 2.2.0 in `target/scratch-r16/nettest/`).
- nso (needs LZ4 decompression of 3 segments; MOD0 symbol parsing
  is the bigger lift and was deferred) + IO `xalz` (`xalz://`,
  12-byte header + LZ4 block, via `lz4_flex` 0.11).
- pcap (~300 lines Rust port of `libr/bin/format/pcap/pcap.c`).
- le (1058 lines) / omf (742 lines): not read in depth; likely
  document-and-skip unless time remains.
- The `avr` arch and asm parity lines are NOT checked off: only the
  bin format was implemented, not AVR disassembly/assembly.

### `rahash2 -E`/`-D`: blowfish / serpent / ed25519 (parity 188 -> 191/558)

- New `crates/crypto` modules: `blowfish.rs` (ECB via the
  `blowfish` crate, big-endian word order), `serpent.rs` (ECB via
  the `serpent` 0.2 crate, old `block-cipher` API, `new_varkey`),
  `ed25519.rs` (RFC 8032 signing via `ed25519-dalek` 2 with the
  `hazmat` feature for the 64-byte expanded-key case). Unit tests
  assert the reference's exact vectors (blowfish
  `51ec4fef729b2c08`, serpent `a7c49ad6...`, ed25519 signatures for
  the empty and "hello" messages).
- `rahash2` gained `-E`/`-D` (encrypt/decrypt), `-S` (seed/key:
  `s:` string, hex/`0x`, `@file`, `-` stdin, `^` prefix),
  `-I` (IV), `-s` (string input), `-X` (hex output), `-L`
  (lists the three plugins in the reference's format). The hash
  path (`-a`, `-j`) is untouched.
- Verified by `target/parity16/diff_crypto.sh`: **38/38 match**
  (stdout, stderr and exit code) over blowfish/serpent/ed25519
  encrypt/decrypt, `-X`/`-j`/raw/`-s`/stdin/`-`/hex/`@file` keys,
  short keys, bad lengths and unknown algorithms.
- Reference quirks replicated exactly, not smoothed over:
  * blowfish input not a multiple of 8: the input length in zero
    bytes on stdout + `ERROR: Invalid input length N. Expected
    length is multiple of 8 bytes` (encrypt) or `Invalid input
    length N. Expected length is multiple of 8 bytes.` with a
    trailing period and no prefix (decrypt), exit 0.
  * serpent zero-pads to 16 bytes in both directions (no dummy
    block, padding not stripped on decrypt); key must be 16/24/32
    bytes, else `INFO: key_length: N` + `ERROR: Invalid key`, no
    output, exit 0; a good key logs `INFO: key_length: N` +
    `INFO: key_size: N*8` on stderr.
  * ed25519 signs only (decrypt yields no output, exit 0); a bad
    key logs `ERROR: Invalid key length` + `ERROR: Invalid key`.
  * any `-I` is rejected with `ERROR: Invalid IV` (no output,
    exit 0) — none of the three plugins supports an IV.
  * no key at all: `ERROR: Encryption key not defined. Use -S
    [key]`, exit 1; unknown algorithm: `ERROR: Unknown encryption
    algorithm '...'`, exit 1; no input source (no `-s`, no file):
    usage on stdout, exit 0 — and the no-file check runs before
    the key check.
  * the reference's direction ternaries are always truthy
    (`R_MUTA_OP_DECRYPT = 1`, `R_MUTA_OP_ENCRYPT = 2`), so its
    messages always say "Encryption"/"encryption" and its `-j`
    mode is always `"encrypt"` — even for `-D`. Ours matches.
  * `-E serpent` (without `-ecb`) is accepted, like the reference.
- Not done: `-L` lists only the three implemented plugins, not
  the reference's full 40-line list (that would need `-E` wiring
  for aes/des/rc4/sm4/base64/...). The `-a` hash output format
  (`md5: <hash>  <file>` vs the reference's
  `<file>: 0x...-0x... md5: <hash>`) is a pre-existing workspace-wide
  gap, untouched here.

### NSO + IO `xalz` (parity 191 -> 193/558)

- NSO (`libr/bin/p/bin_nso.c`): `from_nso` parses the 64-byte
  NSO0 header (text/ro/data memoffset/loc/size, bss_size), baddr
  0x8000000, four sections (header/text/ro/data, decompressed
  sizes with compressed paddr, per the reference's sections_vec),
  one program entry (text_memoffset, text_loc + 0x8000000).
  `lz4_flex` is a dev-dependency of `r2bin` for the unit test,
  which round-trips the LZ4 segments and parses the real fixture.
- The reference's `rabin2` **cannot open NSO files at all**: its
  load() requires writable io.cache and fails with `INFO: Please
  add '-e io.cache=true'...` + `ERROR: Cannot open file`. The
  verification therefore compares against reference `r2 -e
  io.cache=true` (`i`, `ie`, `iej`, `iSj`):
  `target/parity16/diff_nso.sh` is **5/5 match** (`-e` text
  byte-identical, `-e -j` and `-S -j` field-identical, `-I`
  subset). Our parser is header-level: it does not decompress
  the segments into the IO cache the way the reference's load()
  does, and MOD0 symbols (`nxo/nxo.c` `parseMod`) are still
  deferred — that is why the reference prints `INFO: MOD Offset`
  and `magic ffffffff` on open while ours stays silent. Known
  divergence, same pattern as bootimg: our bintype is `"nso"`,
  the reference's is `"nso0"`.
- IO `xalz` (`libr/io/p/io_xalz.c`): new `XalzBackend` in
  `crates/io/src/backend.rs` (12-byte header: `"XALZ"`, 4 unused
  bytes, LE32 decompressed size at 8; one LZ4 block from 0xc,
  decompressed via `lz4_flex` into memory, RW, writes clamped to
  the decompressed size and never written back). Dispatched in
  `open_uri` (`xalz://`) and added to the URI prefix list in
  `crates/core/src/core.rs` `open_with_bin` — without that second
  change `r2 xalz://...` fell through to the plain file path.
  Unit tests mirror the gzip ones (round-trip, bad data, dispatch).
  Verified by `target/parity16/diff_xalz.sh`: **3/3 match** vs
  reference `r2` (64 decompressed bytes via `pxj`, size 64, write
  round-trip; the file on disk stays unchanged).
- `xtr_xalz` (the `bin_xtr_xalz.c` extractor) is NOT done: there
  is no xtr (extraction) framework anywhere in the Rust code —
  no `RBinXtrPlugin` equivalent, no `oneshotall_buffer` concept —
  so that item needs a new subsystem, not a port. Left unchecked.

### pcap / le / omf assessed, deferred to their own rounds (parity stays 193/558)

All three were read in full this round; each is a multi-hundred-line
port with its own subsystem, too big to land verified alongside the
seven items above. None is checked off.

- pcap (`libr/bin/p/bin_pcap.c` 269 lines +
  `libr/bin/format/pcap/pcap.c` 575 lines): global header with 4
  magic variants (LE/BE, nsec LE/BE), per-record Ethernet/IPv4/
  IPv6/TCP/UDP parsing into symbols (`tcpdump capture file -
  version X.Y (...)` header symbol + per-packet frame/ether
  symbols), `libs` = ether/tcp/ipv4/ipv6, and a whole `i:s` /
  `i:sa` / `i:sb` / `i:n` / `i:p` TCP-stream command system
  (`pcap_cmd`, stream reassembly) that has no Rust equivalent
  yet — the stream commands need core support, not just a parser.
  No sections or entries. A future round should port the record
  + frame parsing first (info + symbols), then the stream commands.
- le (`libr/bin/p/bin_le.c` 246 lines +
  `libr/bin/format/le/le.c` 1058 lines): Linear Executables
  (OS/2, VxD, DOS extenders). The plugin delegates everything:
  40-line `header()` text dump, sections, symbols, imports,
  libs, relocs, patch_relocs (writes fixups into the IO overlay),
  resources, entrypoints. A full port of `le.c` (object table,
  page map, fixup tables, import module/procedure tables).
- omf (`libr/bin/p/bin_omf.c` 182 lines +
  `libr/bin/format/omf/omf.c` 742 lines): Object Module Format
  record stream (THEADR/LNAMES/SEGDEF/PUBDEF/LEDATA/FIXUPP...),
  checksum validation in `check`, segments as sections
  (`name_N` / `no_name_N`, RWX, vaddr = seg vaddr + offset +
  OMF_BASE_ADDR), symbols with `r_bin_omf_get_paddr_sym` /
  `get_vaddr_sym`, entry via `r_bin_omf_get_entry`, bits from
  `r_bin_omf_get_bits`. A full port of `omf.c` record decoding.

## Round 16 — analysis worker (2026-12-04)

Goal: close the 4 remaining differential `aaa` cases (114/120 -> 120/120).
Baseline (fast-iteration harness, `scripts/round15_iter.py`, ours
`aaa;afl` vs saved round-14 ref afl): total symdiff **8,033** — arm64
libgame 246, armeabi libgame 802, arm64 libcocos 1,361, armeabi libcocos
5,624. Final measured state after all changes below: **7,689** — arm64
libgame 246, armeabi libgame 473, arm64 libcocos 1,361, armeabi libcocos
5,609 (full 4-fixture run; the armeabi-only runs in between are
consistent). The 4 `aaa` cases are still the 4 game fixtures; the
differential driver result is pending (task 3, running).

### 1. Thumb-scan hints — CRACKED and implemented (exact reproduction)

- Root cause of the round-15 simulation gap: the reference's section
  vector is `[ELF sections..., PHDR segment sections...]`. The ELF
  plugin adds one section per program header (`elf.c:4879`
  `_add_sections_from_phdr`); PT_LOAD becomes `LOAD0`, `LOAD1`, ... with
  `vaddr=p_vaddr`, `vsize=p_memsz`, `perm=p_flags`, `is_segment=true`.
  `r_bin_get_sections_vec` returns them, and `thumb_scan` (`anal_thumb.c`)
  scans every R_PERM_X section. `LOAD0` (first PT_LOAD, R-X, vaddr 0,
  vsize = p_memsz = 0x1a1e1a0 on libcocos) is scanned AFTER `.text`/`.plt`.
  The `.text`/`.plt` passes write ZERO (no aligned ARM BLX in `.text`,
  all hints 32); the LOAD0 pass decodes the whole first LOAD segment
  (headers, dynsym, dynstr, relocs, rodata, text, plt) as code — its
  data bytes contain BLX patterns at absolute-4-aligned offsets, and
  16-bit hints flip the mode to Thumb — producing all 1,142 writes,
  including the 83 in-`.text` 16-bit hints that flip the PLT sweep.
  This also explains the synthetic-ELF observations (2 writes for 1 BLX:
  `.text` pass + LOAD0 pass each find it once) and the non-idempotency
  (feedback between passes).
- The last piece was the start mode: it is the file's config bits —
  16 for libgame, 32 for libcocos (`rabin2 -I` bits; our `asm.bits`
  already matches via `bin.thumb`). A simulation with start=16 on
  libgame reproduces exactly; with start=32 it missed one hint
  (0x473904, a Thumb BLX in `.plt` found only when the scan starts
  Thumb). The reference's `get_bits` Thumb hack and our
  `elf_uses_thumb` agree in substance (odd FUNC symbols, mapping
  symbols authoritative).
- Faithful simulation `target/r2diff-ref16-probe/sim3.py` (exact source
  semantics + PHDR X LOAD segments, 4096-byte chunks, chunk-start +
  256-byte ranged re-reads, ARM align-skip, Thumb step 2/4, feedback,
  64-bit unmasked BLX targets): libcocos dense EXACT (1,142 writes,
  1,138 new, 0 diff), libcocos cleared EXACT (2,777 writes, 0 diff),
  libgame dense EXACT with start=16 (2,704 writes, 219 new, 0 diff).
- The decisive tool was LD_PRELOAD interposition (`shim.c`/`shim2.c` in
  `target/r2diff-ref16-probe/`): `r_anal_hint_set_bits`/`r_anal_hint_get`
  logging proved the scan order (`.text`, `.plt`, LOAD0), the chunk
  runs, and that the `.text`/`.plt` passes wrote zero. gdb is NOT
  installable on this VM (no installation candidate); interposition is
  the working debugger substitute.
- Landed: `r2anal::thumb_scan_hints` (`crates/anal/src/lib.rs`, with
  5 unit tests incl. feedback/256B re-read, 32MiB cap, short-read
  break); PT_LOAD segments plumbed as `BinFile.segments` /
  `BinInfo.segments` (`crates/bin/src/parse.rs`,
  `crates/core/src/bin.rs`; kept apart from sections so `iS` output
  is untouched) and `Section.vsize` on the core side; `Core::arm_hints`
  rewritten to the full reference rule (see §2); `arm_mode_hints`
  merges symbol hints with the scan and feeds the sweep + PLT seed.
  Fixture tests pin the init map (libgame 3,056 hints / 1,602 Thumb;
  libcocos 69,415 / 2,373 Thumb) and the scan (libgame 2,704 writes /
  219 new; libcocos 1,142 / 1,138) — both exact against the reference.

### 2. Init hint map — full reference rule (all symbols, PHDR v2p)

- The reference's `bin_symbols` SET pass hints EVERY symbol
  (`handle_arm_symbol`/`handle_arm_special_symbol`/`handle_arm_entry`,
  `libr/core/cbin.c`): `$a`->32, `$t`->16, `$x`->64, `$d`->none; any
  other symbol hints 16 when its file offset is odd or it is a Thumb
  function, else 32; section/file symbols are skipped; an imported
  symbol with no address hints `UT64_MAX` (the single garbage hint in
  both maps). Symbol bits follow `_set_arm_thumb_bits` (`elf.c:5578`):
  `$t` clears the Thumb bit from vaddr/paddr, function symbols
  (FUNC/LOPROC/GNU_IFUNC) clear it and are 16 iff it was set.
- Two subtleties that took a wrong turn each: (a) the file offset is
  the reference's `Elf_(v2p)`, which translates through PROGRAM
  HEADERS (`p_offset + vaddr - p_vaddr`, file-backed range only
  `p_filesz`), NOT sections — section translation gives `.bss` symbols
  a bogus odd offset (libcocos `.bss` delta is 0x2007) and marks 2,090
  of them Thumb; PHDR translation gives them no file offset (past
  `p_filesz`) so they hint 32, matching the reference exactly. (b)
  Imported FUNC symbols ARE at PLT stub addresses in the reference
  (`rabin2 -s` shows `imp.__cxa_finalize` at 0x6ad8c) — the ELF plugin
  rewrites them via `plt_get_import_addr`, like our `map_symbols`.
- The init map now matches the reference's fresh-open `ah` dump
  exactly in count and Thumb count on both armeabi fixtures
  (test `arm_hints_match_reference_init_map`). `SymbolKind::Section` /
  `File` added to the core kind enum so the skip is by kind, not name.

### 3. The `.text` sweep uses EXACT hints, not ranged — the 4,900 regression

- Wiring the full hint map into the sweep REGRESSED armeabi libcocos
  5,624 -> 10,318 (only-ours 10,231; +4,880 in `.text`, PLT nearly
  unchanged). The governing-hint analysis showed only 43/4,937 added
  functions flipped ARM->Thumb at their own address — the flips happen
  UPSTREAM during the walk: a ranged lookup flips the mode right after
  every hint, including data-region hints and hints the sweep steps
  over mid-instruction, and the Thumb-decoded stretch emits false
  `bl` targets that land in ARM regions.
- The reference's `_anal_calls` (`libr/core/cmd_anal.inc.c:11261`)
  uses `r_anal_hint_get` — EXACT address, not the ranged
  `r_anal_hint_bits_at`. The mode changes only when the sweep lands
  exactly on a hint address. (The round-12/14 ranged finding was
  about the PLT scan, not this sweep — the comment in
  `arm_calls_mode_aware` said so on the wrong function.)
- Landed: `arm_calls_mode_aware` takes `start_thumb` (config bits)
  and switches mode only on an exact hint at the current address
  (cursor advances past hints below the address). Regression test
  `mode_aware_sweep_ignores_stepped_over_hint` (a Thumb hint inside an
  ARM `bl` must not flip the mode). The PLT scan
  (`scan_calls_mode_aware`) KEEPS ranged hints (round-15 proof:
  ranged gives exactly 12,117 PLT targets, exact gives 18,059).
  Measured after the fix: libcocos back to 5,623, libgame 779
  (total 8,009 vs 8,033 baseline).

### 4. PLT seeding from the sweep's targets (byte scan dropped on ARM32)

- The 4,227 extra `.plt` functions on armeabi libcocos are all
  `fcn.*` (defined stubs), not imported. The seed now uses the
  analysis sweep's own direct-call targets instead of the byte scan
  (`seed_plt_functions(&call_targets, &arm_hints)`; ARM only — other
  arches keep `plt_call_targets` because their sweep call list keeps
  only in-section targets, so cross-section calls into `.plt` never
  appear there). The byte scan checks positions a real decode never
  reaches (second halfword of a 32-bit Thumb instruction, `bl`
  patterns inside Thumb code decoded as ARM).
- Two knock-ons fixed while landing it: the sweep now accepts PLT
  stub addresses as code addresses (a stub is a valid target even
  when `.plt` is not a section — the synthetic PLT tests), and the
  sweep/expansion no longer `add_function` a `.plt` address at all
  (the seed owns `.plt`: adding it with size 0 shadowed the seed's
  sized stub in the merge; a mid-stub misdecoded target is not a
  function). The expansion likewise does not create `.plt` functions.
- Measured effect: NONE on the symdiff (libcocos .plt only-ours
  4,227 -> 4,226 -> 4,210 across the three changes). The extra stubs
  are NOT from the byte scan, the sweep's `add_function`, or the
  expansion — the sweep itself finds ~16,337 stub targets vs the
  reference's 12,117. The extra stubs ARE stub starts (16-byte grid,
  head 32 — the earlier "mid-stub" reading was wrong: 16-byte stubs
  give mod-12 residues 0/4/8). None are pointed to by vtable slots
  (0/4,210 in RO sections), so `name_vtables` is not the source.
- Leading hypothesis (TESTED AND REJECTED): the reference's `aac`
  runs AFTER `aa`, and `aa` writes a mode hint at every `bl`/`b`/`blx`
  target it walks past; our sweep runs FIRST, without those hints.
  A second sweep was implemented (`arm_sweep` factored out of
  `analyze_all`; the expansion's `found` hints merged into a second
  pass; the seed taken from expansion + second-sweep targets) and
  measured: libcocos 5,609 -> 5,623 (worse by 14; `.plt` only-ours
  4,210 -> 4,227), libgame unchanged — REVERTED. The extra stub
  targets are NOT mode errors the hints would fix: the reference's
  own `aac*` on libcocos finds 12,139 distinct `.plt` targets
  (`target/r2diff-ref16-probe/lg-aacstar.txt`, 177,231 `af @` lines)
  vs ~16,337 for ours, and the extra targets are real ARM `bl`s our
  decoder finds (13,213 call sites in `.text`, 1 Thumb) that the
  reference's sweep misses by losing sync — e.g. the `bl 0x19ce330`
  at 0xeaebe8 (a real `bl` in `EMPNADE::updateRemoteWeaponStep`'s
  prologue region) is absent from `aac*` although the sweep decoded
  the calls at 0xeaeb00 and 0xeaeb6c just before it; a scan-written
  16-bit hint sits at 0xeaeba4 between them, and the reference's sweep
  evidently loses sync across the Thumb flip there while ours does
  not. The gap is a decoder/sync difference (our decoder vs the
  reference's ARM plugin, or the exact step sizes out of a Thumb
  region), not a hint difference. Relocations are ruled out (zero
  R_ARM_CALL/JUMP24/PC24/THM_CALL in the file) and zero-blocks are
  ruled out (no >=256B zero/0xff run in `.text`, so the block-skip
  never fires). Matching it would mean reproducing the reference's
  exact decode sync — a round-17 investigation, not a hint fix.
  The byte scan, the sweep's `add_function`, the expansion, and
  `name_vtables` are all ruled out as the source (measured, each ~0
  effect).

### 5. std:: vtable cluster — CRACKED via LD_PRELOAD trace

- The reference DOES parse all 69 absent-class vtables (844
  `r_anal_vtable_parse_at` calls in the shim trace; all 69 absent
  ones, including the std:: cluster) and DOES register their methods:
  826 `r_anal_class_create`, 826 `r_anal_class_vtable_set`, 27,878
  `r_anal_class_method_set` calls (`target/r2diff-ref16-probe/vt3.log`,
  shim `shim3.c` interposing `parse_at`/`class_create`/`method_set`/
  `vtable_set` during `aaa` on libgame). The std:: methods ARE in the
  class DB with correct addresses and virtual_N names.
- The gap is in `af @@ method.*` (the step after `avrr` in `aaa`):
  `r_anal_class_method_set` also creates a `method.<class>.<meth>`
  FLAG at the method address — and for Thumb methods the slot value
  (hence the flag) carries the Thumb bit (odd address). `af` at an odd
  address creates NO function (verified directly: `avrr; af @ 0x2efcd9`
  yields nothing in `afl`, while `avrr; af @ 0x711b4` yields
  `method.AchievementMenu.virtual_16`): the analysis expects an even
  address, the Thumb bit belonging in the mode. So the method is
  registered but never becomes a function, and no `method.*` name ever
  attaches. Verified across all 27,878 traced methods: ZERO of 486
  odd-slot methods are named `method.*` in the reference's `afl`
  (168 have a function at the even address, named `fcn.*` or
  `sym.__cxa_pure_virtual`); 4,047 of 27,392 even-slot methods ARE
  named `method.*`. The flags exist (28,192 `method.*` flags after
  `avrr`, including `method.std::ios_base::failure.virtual_0` at
  0x2efc75); `af` at those odd addresses is what fails.
- The std:: method addresses are real Thumb functions (verified with
  `pd` — proper `push {r4, lr}` prologues), not stubs or data, and they
  are not covered by other functions — `af` fails purely on the odd
  address. (The round-15 note that "`af` works manually at the slot
  targets" was about the EVEN addresses.)
- Landed: `vtable_names` (`crates/anal/src/lib.rs`) skips pairs whose
  32-bit slot value is odd — the reference never names such a method,
  so our naming pass must not add or rename it. Three existing tests
  that expected an odd slot (0x1011) to name a function were updated
  to even slots (they enshrined the old behaviour); new test
  `vtable_names_skips_thumb_slot` pins the rule. Measured: armeabi
  libgame symdiff 779 -> 473 (only-ours 640 -> 331, -306; only-ref
  139 -> 142). Armeabi libcocos unchanged (5,609).

### 6. What remains

- Differential driver (task 3): run `scripts/diff_ref.py` as round 16
  (takes ~40 min; reference `aaa` timeouts on libUE4 expected) and
  report x/120 with the per-fixture overlap table
  (`scripts/round8_overlap.py --saved`, sanity-checking `ours` against
  the driver's word counts per the round-12 rule). NOTE: a GitHub
  differential workflow now exists (commit 6fd4766, run 47267491750:
  114 match, 5 mismatch, 1 ref-error — the known 4 plus armeabi libUE4
  `aaa`); the local driver still measures THIS tree's uncommitted
  changes, which no GitHub run has seen.
- The 4,210 extra `.plt` stubs on armeabi libcocos (see §4): the
  second-sweep hypothesis was tried and reverted; the remaining lead
  is the decoder/sync difference (our sweep finds real `bl`s the
  reference's sweep misses after a Thumb flip). A round-17
  investigation could compare the two sweeps' decode streams
  instruction by instruction around a known miss (e.g. 0xeaebe8)
  to find where they diverge.
- NOTE on concurrent editing: during this round another worker
  overwrote `crates/anal/src/lib.rs`, wiping this worker's
  thumb-scan / exact-sweep / vtable changes from the file (their
  change: conditional jump/return fall-through in
  `arm_expand_calls`, +28 lines). The analysis changes were
  re-applied on top of theirs and all tests pass (anal 49, core 53);
  the coordinator should be aware the file was contested.
- The remaining `.text` only-ours (1,332 libcocos, 331 libgame) and
  only-ref (57 libcocos, 142 libgame) are the next tranche after the
  PLT; the vtable truncation rule (round 15, ~64 slots) is still
  unimplemented and small.
- The `plt_scan_mode_aware_synthetic` test still exercises the (now
  non-ARM-only) byte scan; it passes unchanged.

## Round 16 — benchmarks (2026-12-04)

### The real expansion-cost fix: LANDED

Round 15 proved the dominant cost is the per-instruction
`disasm_all` + `Vec` alloc in `disassemble_one_short`.
This round replaces it with `cs.disasm_iter` (one
instruction, one `cs_insn`, no window decode, no `Vec`) in
`crates/arch/src/disasm.rs` (`disassemble_one` and
`disassemble_one_short`), plus two corrections the change
made necessary (below). Landed in the main tree,
uncommitted: `crates/arch/src/disasm.rs` (+146 lines,
variant + strip + test) and `crates/anal/src/lib.rs`
(+28 lines, walk fix + test). Worktree-only files NOT
landed: `crates/anal/examples/sweepbench.rs`,
`crates/arch/examples/{probe,capprobe}.rs`, the `r2bin` /
`capstone` dev-deps in `crates/anal/Cargo.toml` /
`crates/arch/Cargo.toml`, and the 1-line `Cargo.lock`
change they caused.

Proven faster in a same-window A/B
(`scripts/ab_round16_pairs.py`, alternating pairs, order
swapped, load 0.99 at start; raw JSON
`docs/benchmarks/raw/ab-round16-iter.json`): median pair
delta libgame arm32 −71.9% (3.6x), libcocos arm32 −49.9%
(2.0x), libUE4 arm32 −75.1% (3.9x); arm64 controls ~0
(−8.7% / −1.4% / −0.9%). Micro-benchmark (sweepbench,
final code): decode path 3.5–4.2x, sweep 3.1–4.6x, and
`one_short` is now at streaming speed, so no further
persistent-iterator variant was pursued. Headline vs the
reference (`docs/benchmarks/raw/compare_round16.json`):
`aaa` libgame arm32 101.2x (was ~56.8x), libcocos arm32
42.7x (was 22.3x), libUE4 arm32 >51.9x (was >17.8x);
arm64 90.0x / 50.6x / >22.9x. Full tables in
`docs/benchmarks.md` ("Measured 2026-12-04 (round 16)").

### IT-block correction: strip + conditional fall-through

The raw `disasm_iter` change lost 2 functions on armeabi
libUE4 and 12 `blx` call sites. Root cause: capstone keeps
Thumb IT-block state in the handle, and `cs_disasm_iter`
does not reset it between calls, so a per-instruction
decode sees `movne`/`blxne` where the old per-window
`disasm_all` saw the plain mnemonic, and
`classify_with_operands` did not recognize the suffixed
forms. Fix, in two parts: (1) `strip_arm_condition` in
`short_from_capstone` strips a trailing ARM condition code
before classifying (guards: base must classify to a real
type; single-letter bases excluded; `al` is not
conditional; the full `pd` path is untouched so `pd` still
prints the suffixed mnemonic). (2) A `conditional` flag on
`ShortInsn`, and `arm_expand_calls` falls through on a
conditional return/jump instead of breaking — the strip
alone lost 19 real functions on armeabi libUE4 (ARM
prologues whose only callers sit after a conditional
return). Tests: `arm_it_condition_suffix_classifies_as_base`
(arch) and
`arm_expand_calls_falls_through_conditional_return`
(anal). `cargo test --workspace --lib` 370 passed, 0
failed; `cargo clippy --workspace --all-targets` 0
warnings; `cargo fmt --check` clean (all verified on the
main tree after the sibling analysis worker re-applied its
own `anal` changes — see the note below).

### `afl` identity, and the libUE4 verdict vs the reference

`aaa;afl` byte-identical on five of six fixtures; sweep
call-site dumps byte-identical on all three arm32
fixtures. Armeabi libUE4 differs (main 41,932 vs iter
41,940 functions, 14 addresses). Arbitrated against the
reference from the GitHub differential artifact (run
47267491750, reference 6.2.7 `aaa;afl`, 32,742 functions):
address-set symdiff main 17,264 vs iter 17,262 (in-ref
28,705 -> 28,710) — no regression, +5 in-ref. The
artifact's own rust side is address-identical to the local
main (symdiff 0), which validates the comparison. Caveat:
`aaa;afl` on armeabi libUE4 is not deterministic at the
±1 level for the same binary (main gave 41,932 twice and
41,933 once); byte-identity there is not a stable
criterion.

### Measurement notes

- A VM restart hit mid-round (05:21–05:22, uptime reset,
  no OOM evidence); the first pairs-A/B attempt died with
  it before writing anything and was re-run clean.
- The compare run (05:42–06:39 WIB) overlapped a sibling
  reference `aaa;afl` job; both sides slowed (libcocos
  arm64 +43% on ours and on the reference vs round 14,
  ratio flat at 50.6x vs 50.8x). The two arm64 `aaa` ratios
  that fell vs round 15 are load/reference variation, not
  the fix (pairs A/B arm64 controls ~0).
- One apparently-slower leg: `rahash2 -a md5` on libgame
  arm64, ours 43.0 ms vs ref 38.3 ms — startup-dominated
  5.4 MB file, both sides wobble ±15 ms between rounds
  (round 14: ours 28.1 vs ref 46.1); RSS ours 7.6 vs ref
  21.0 MiB. Not a regression.
- NOTE on concurrent editing: landing the fix with `cp`
  from the iter worktree overwrote the sibling analysis
  worker's uncommitted `crates/anal/src/lib.rs` changes
  (thumb-scan / exact-sweep / vtable). They re-applied
  their changes on top of mine; the file now holds both
  (+379/−39 vs HEAD) and the full workspace suite passes.
  The coordinator should be aware the file was contested,
  and future landings should merge (`git diff` + patch)
  rather than copy whole files when siblings share a
  checkout.

## Round 16 — CI fix (coordinator, after the round-16 push)

- CI run 47284252801 (HEAD 43a69ee) went 6/7: only
  `linux-x86_64` failed, in the `cargo audit` step — 1
  vulnerability, curve25519-dalek 4.1.3, RUSTSEC-2026-0620
  (scalar-multiplication arithmetic bug in the AVX-512 backend,
  advisory dated 2026-11-29, fix >= 5.1.0). It arrived with
  this round's ed25519 hash plugin (ed25519-dalek 2.2.0 pulls
  curve25519-dalek 4.1.3). The other 6 jobs were green, so the
  failure was the audit gate, not the build or tests.
- Fix (commit 70f0dc7): ed25519-dalek 2 -> 3.0.0, which depends
  on curve25519-dalek 5.1.0 (patched). Its `hazmat::raw_sign`
  now requires a digest-0.11 hasher, so the crypto crate gains
  an aliased `sha2-011` (sha2 0.11) dependency used only for
  that call; the test's SHA-512 stays on sha2 0.10. Verified
  locally: `cargo audit` exit 0 (0 vulns, 2 allowed warnings),
  `cargo deny check` exit 0, 370 lib tests pass, clippy
  0 warnings, fmt clean. Signatures are deterministic RFC 8032
  and the exact-vector test still passes, so the parity item
  (ed25519, 38/38 differential) is unaffected.

## Round 17 — CI

- Differential run 47285291453 (HEAD 4831ae1, started
  2026-12-04T06:56:53Z, ~46 min): completed **failure**, which is
  the expected fail-on-mismatch gate, not a CI break. Measured
  from the uploaded artifact (`target/ci-round17/diff-47285291453/summary.tsv`,
  downloaded and counted locally): **114 match, 4 mismatch,
  2 ref-error** — identical to the local round-16 number. All 4
  mismatches are `aaa;afl` on the game fixtures (arm64 libcocos
  only-rust 6,291 / only-ref 4,434; arm64 libgame 1,101 / 858;
  armeabi libcocos 14,101 / 3,242; armeabi libgame 1,524 /
  1,276); both ref-errors are reference `aaa` TIMEOUTs on libUE4
  (arm64 + armeabi). Deviation vs the first GitHub run
  47267491750 (114/5/1): same 114 matches — armeabi libUE4 `aaa`
  timed out on the reference here instead of finishing and
  mismatching, so it counts as ref-error rather than mismatch.
  That is reference-side timing variance, not a change in our
  output. The run took ~46 min vs ~30 min for the first run; the
  two 600 s reference timeouts account for most of the extra
  time. No weakening of the gate: fail-on-mismatch stays.
- `cargo deny check` (0.22.3): exit 0 — advisories, bans,
  licenses, sources all ok. `cargo audit` (0.23.0): exit 0, 0
  vulnerabilities across 154 locked crates (was 128 in the CI
  comment; the lockfile grew with round-16 work), 2 allowed
  warnings — the same two as before (block-cipher 0.8.0
  unmaintained RUSTSEC-2020-0057, pin-project-lite 0.2.18
  yanked). **No new advisory.** RUSTSEC-2026-0620
  (curve25519-dalek) no longer appears — the round-16
  ed25519-dalek 3.0.0 / curve25519-dalek 5.1.0 fix holds.
  Both re-run exit 0 against the current uncommitted tree too
  (deny-tree.log / audit-tree.log under target/ci-round17/).
- Local cross-checks (no Docker/Podman on this VM; no cross C
  compiler, so only capstone-free crates on non-host targets):
  full `cargo check --locked --workspace --all-targets` on
  x86_64-unknown-linux-gnu exit 0; capstone-free crates
  (r2util, r2crypto, r2debug, r2esil, r2ghidra, r2hash, r2io,
  r2search, r2symbolic) `cargo check --locked` exit 0 on all
  six other CI targets (aarch64/armv7/riscv64 Linux,
  aarch64/armv7/x86_64 Android). Re-run on the current
  uncommitted tree: host + all six cross targets exit 0.
  Logs in target/ci-round17/ (separate CARGO_TARGET_DIR so as
  not to disturb siblings' builds; TMPDIR also inside the
  workspace).
- Workflow validation: both YAML files parse; matrix is still
  **7 jobs, Linux + Android only** (ci.yml unchanged). Action
  versions verified against current releases: actions/checkout@v7
  (v7.0.1 latest), Swatinem/rust-cache@v2 (v2.9.3 latest),
  dtolnay/rust-toolchain@master (rolling), taiki-e/install-action
  (tool-pinned, always latest) — all current.
- **One real defect found and fixed (uncommitted):
  `.github/workflows/differential.yml` used
  `actions/upload-artifact@v4`. v4 runs on the Node 20 runtime,
  removed from hosted runners 2026-09-23; current major is v7
  (v7.0.2, 2026-11-12). Bumped to `@v7` with a comment.
  Inputs unchanged and `archive` defaults to true in v7, so the
  artifact is still zipped exactly as under v4; the
  `differential-results` upload, the gate, and the fail-on-mismatch
  behavior are untouched. No other workflow change was needed.
- Sibling-work CI impact: the round-17 tree so far adds no new
  external crate — Cargo.lock gains only two internal edges
  (`r2core` and `r2shell` now depend on workspace `r2crypto`),
  and the new charset modules are pure-Rust tables generated by
  `scripts/gen_charset_tables.py`. No deny/audit config change
  needed. (Verified by the re-runs above, which cover the
  current tree.)
- What remains: the coordinator must push the round-17 tree;
  the next CI run (47285291512 was 7/7 green on 4831ae1) and the
  next differential run will then re-measure against the new
  HEAD — the differential run is expected to fail again until
  the 4 `aaa;afl` mismatches are fixed, by design. The
  upload-artifact v7 bump gets its first live test on that next
  differential run.

## Round 17 — parity (2026-12-04)

Landed the 22 `muta_charset_*` plugins: parity 193/558 → **215/558**
(hash section 28/51 → 50/51; only `muta_cps2` remains there).
Differential script `target/parity17/diff_charset.sh`: **360/360 match,
0 mismatches** vs the live reference 6.2.7 (rahash2 `-L`, `-E`/`-D`
on `hello` and on an all-256-bytes file, r2 `ps`/`ps N`/`w`+`p8`,
`e cfg.charset=?` / `e bin.charset=?`).

What was built:

- `crates/crypto/src/charset.rs` — the engine: `CHARSET_NAMES` (22,
  reference `-L` order), `CHARSET_LIST_NAMES` (23, + `punycode`),
  `parse_default` (bracket tokens, `\s \t \n \r \\` escapes,
  `'r/'d/'l/'s` tokens, UTF-8 continuation grouping max 4),
  table lookup/decode/encode, `seven_decode`/`seven_encode`,
  `ebcdic37_encode`, `decode_one`, per-plugin `update`
  (`Dir::{Hash,Decrypt,Encrypt}`), plus `charset_decode`,
  `charset_encode`, `charset_crypt` (HASH-direction semantics),
  `charset_encode_strict` (the `pa .charset` path).
  13 unit tests, all passing.
- `crates/crypto/src/charset_tables.rs` (generated, do not edit by
  hand) — 933 table entries: ISO8859_1 256, CP1251 161, CP1253 160,
  MacRoman 129, Pokémon 113, PokéRed 114, plus the EBCDIC37
  byte maps and the Unicode→EBCDIC37 map. Generator:
  `scripts/gen_charset_tables.py` (mechanically transcribes the
  reference C tables; verified counts and spot checks).
- `crates/core`: `r2crypto` dependency; `Config::set` validates
  `cfg.charset` (known muta charset or empty, else
  `Cannot load muta charset '<v>'`) and `bin.charset` (additionally
  accepts `none`, else `Unknown string charset '<v>'`); new
  `Core::cfg_charset`, `render_print_string`, `print_string_at`
  (bare `ps` stops at the first NUL in the decoded output, `ps N`
  renders exactly N bytes), `encode_string`.
- `crates/shell`: `cmd_string` uses `print_string_at` (default
  length is now `block.size`, 256, as in the reference, not a
  hardcoded 256); `cmd_write` encodes through `cfg.charset` when
  set and reports the encoded length; `cmd_config` answers
  `cfg.charset=?` (23 names + trailing blank line) and
  `bin.charset=?` (23 names + blank line + `none`), byte-exact vs
  the reference. New `Outcome::text_always` (printed even when
  empty): `ps` on an empty decoded string prints a bare newline
  in the reference, while our run loops used to suppress empty
  output entirely.
- `crates/cli/src/bin/rahash2.rs`: `MUTA_LIST` gains the 22
  charsets in reference `-L` order with verbatim descriptions;
  `crypt_main` accepts them (any non-empty key; any `-I` →
  `ERROR: Invalid IV`; empty key → `ERROR: Encryption key not
  defined`, exit 1, like the reference); `-E` and `-D` both run
  `charset_crypt`.

Findings (all probed against the live reference 6.2.7 binary,
commit 7e560e4, not just read from source):

- The `dir` bug: `RMutaSession.dir` is never assigned by the
  session machinery (fresh session → `Hash`). So `rahash2 -E`/`-D`
  on a charset runs `update` with direction `Hash`: the 10 stub
  charsets (`arabic.iso`, `arabic.win`, `ascii.ansi`, `ascii.oem`,
  `big5`, `cyrillic.iso`, `greek.iso`, `hebrew.iso`, `hebrew.win`,
  `hiragana`) echo the input, the other 12 emit nothing, and `-E`
  and `-D` outputs are identical. No `-S` key → `ERROR:
  Encryption key not defined`, exit 1; empty `-S s:` → the same
  error, exit 1; any `-I` → `ERROR: Invalid IV`.
- `ps` rendering (`r_print_string`): `\` → `\\`, `\n` stays a
  newline, printable 0x20–0x7e as-is, everything else `\xNN`
  lowercase per byte — multi-byte UTF-8 is escaped byte-wise
  (katakana `radare` → `\xe3\x83\xa9...`, verified live; the
  reference test file's katakana case uses `pr 9`, not `ps`).
- Bare `ps` vs `ps N`: bare stops at the first NUL in the decoded
  output (capped at `len` decoded bytes); `ps N` prints exactly N
  bytes of the decoded buffer. When the decoded output is SHORTER
  than N, the reference reads past the buffer into heap memory —
  nondeterministic garbage (seven `ps 5` on `e8329bfd06` gave
  three different tails in three runs). Ours deterministically
  zero-pads instead; the differential script only compares `ps N`
  where the decoded output is at least N bytes, and documents the
  exception.
- Seven's `ut8` truncation is real and ported: encode("hello") =
  `e8329bfd06`, encode("A") = `41`, encode("AB") = `4121`;
  decode("e8329bfd06") = `hello`, decode("68329bfd06") = `hdllo`
  (the earlier `hdllo` probe used the miscalculated hex).
- The plugin `encode` callbacks (`ebcdic37`, `pokered`) ARE used —
  by the assembler (`pa .charset`), not by `w`/`ps`. `w` encodes
  through `update`: `w ABé` with ebcdic37 writes `c1 c2 6f`
  (multi-byte char → `0x6f`), while `pa .string "ABé"` gives
  `c1 c2 51` (Unicode table) — both ported and tested separately.
  The assembler rejects charsets with no `encode` callback
  (`pokemon`, `cyrillic.win`, ...); our shell has no `pa`, so
  that surface stays unimplemented.
- `punycode` is the 23rd list name and is accepted by config
  validation, but `charset_decode("punycode")` returns `None`
  (its reference `ps` is broken — update switches on the
  `set_key` flag, decode fallback sets only `dir`) and our `ps`
  falls back to plain printing. Its `rahash2 -L` row is also
  missing from ours: `rahash2 -E/-D punycode` is a pre-existing
  gap (the plugin was checked off via its codec in an earlier
  round), out of scope here; the `-L` check in the diff script
  excludes that one line.
- `izz` with `bin.charset` is deferred: charset-aware string
  scanning needs per-charset decode semantics and probing beyond
  this round's scope. `bin.charset` validation is in place for
  when it lands.
- Two shell pre-existing gaps found while verifying (not fixed,
  out of scope): our r2 has no `-n` flag, and it cannot open
  `malloc://` URIs (the diff script uses a real 512-byte scratch
  file instead). Our shell also does not support quoted commands
  (`"w <RIVAL>"` → `unknown command`), so the reference's quoted
  pokered test vector is verified at the library level only.
  Unquoted `w A<LINE>B` redirects on `>` in BOTH shells
  (`w A<LINE` + redirect to file `B`) — that case matches, and a
  stray empty file `B` the redirect created was removed.
- Reference getopt stops parsing options at the first positional
  argument: `rahash2 -E ... file -X` ignores `-X` (raw output)
  while our clap parses it (hex). The diff script puts `-X`
  before the file.
- Reference `rahash2 -L` order is alphabetical by name; the 22
  charset rows sit between `blowfish` and `ed25519` in our list.

Tests: `cargo test -p r2crypto --lib` — 12 charset tests pass;
`cargo test -p r2core --lib charset` — 2 pass
(`charset_print_and_encode_match_reference`,
`charset_keys_validate`); full `cargo test --workspace --lib`
passed once (exit 0) before the analysis worker's in-progress
edit broke the `r2core` build (see below). `cargo fmt --check`
on my files: clean; `cargo clippy -p r2crypto -p r2core -p
r2shell -p r2cli --all-targets`: 0 warnings in my code.

Deferred with reasons:

- `muta_cps2` (799-line Feistel cipher port) — too big alongside
  the charsets; the only remaining hash item (50/51).
- `izz` with `bin.charset` — needs charset-aware string scanning
  design + probing; validation only for now.
- `rahash2 -E/-D punycode` and its `-L` row — pre-existing gap,
  needs the punycode session-flag semantics wired through
  `crypt_main`.
- `pcap` / `le` / `omf` — full-round ports, not attempted.

Concurrent-worker notes (round 17 runs several workers in one
tree): I did not run workspace-wide `cargo fmt` (it would
reformat the analysis worker's in-progress code) — only
`rustfmt --check` on my own files. The analysis worker is
actively editing `crates/core/src/core.rs` (thumb sweep):
`cargo fmt --check` currently flags only their regions, their
`probe_eaebe8_decode_stream` test fails, `cargo clippy`
currently reports 3 warnings in `crates/anal`, and at the time
of writing they broke the `r2core` build mid-edit
(`vtable_names` gained a 5th `&HashSet<u64>` parameter in
`crates/anal/src/lib.rs:1212` while its two call sites in
`crates/core/src/core.rs:1801,1808` still pass 4 args) — none
of that is my code, and I did not touch it. The full
`cargo test --workspace --lib` and workspace `clippy` gates
therefore cannot be re-run green until their edit lands; the
per-crate gates for my code are green as reported above.

## Round 17 — analysis (2026-12-04)

### Differential round 17 (old binary): 114/120 — same as round 16

`scripts/diff_ref.py --out target/r2diff-ref17` ran against the
round-16 `target/release/r2` (the round-17 code was not measured
by it; the driver has no resume logic and was relaunched once
after a VM restart ~07:15 UTC). Result: **114 match, 3 mismatch,
3 ref-errors** of 120. All 3 mismatches are `r2 aaa;afl` on the
game fixtures (arm64 libgame: only-rust 1,101 / only-ref 858
words; armeabi libcocos: 14,101 / 3,242; armeabi libgame:
1,524 / 1,276). All 3 ref-errors are reference `aaa` timeouts
>600 s (both libUE4, plus arm64 libcocos this time — it finished
inside the limit in round 16, so it is timing variance, not a
regression). The round-17 code was verified instead by targeted
`aaa;afl` comparisons against the round-16 reference afl (see
below); the coordinator's round-18 driver measures all fixtures
with the new binary.

### 1. Libcocos decoder/sync difference — CRACKED and LANDED (top lead)

The reference's `_anal_calls` sweep loses sync in Thumb-flip
regions and misses ~5,320 call targets; our old sweep did not
lose sync the same way. Mechanism, proven with an `r_anal_op`
LD_PRELOAD shim trace (`shim4.c`, 100,489 ops in
`[0xeae000, 0xf10000)`):

- `_anal_calls` (`libr/core/cmd_anal.inc.c:11261`) is a linear
  sweep, 4096-byte buffers, `bufi` reset when >4080, zero/`0xff`
  4 KiB block skip, `valid` flag (ILL/failure clears it; a
  successful non-ILL decode sets it; a CALL is recorded only
  when `valid`), target checks (no reloc with import/symbol;
  4 bytes at target not all zero).
- The decoder mode does **not** come from the sweep's own
  exact-hint `setBits`. It comes from `r_anal_op`
  (`libr/anal/op.c:125`) calling `anal->coreb.archBits` →
  `r_core_seek_arch_bits` → `r_core_arch_bits_at`
  (`libr/core/cio.c:347`): section bits if the containing
  section declares them, else **RANGED hint**
  (`r_anal_hint_bits_at`, last hint ≤ addr), else bits unchanged.
- `r_anal_op` alignment check first: `codealign` = 2 if
  bits==16 else 4; if `addr % codealign != 0` → ILL,
  `size = codealign - addr%codealign`, return -1 (no decode
  attempted). Decode via capstone (`analop`,
  `libr/arch/p/arm/plugin_cs.c:6416`): rejects mnemonics
  starting with `hint`/`udf` (`is_valid_mnemonic`); on capstone
  failure sets ILL size 4, returns -1 only if `len < 4`, else
  returns success-with-ILL. On failure the `r_anal_op` tail
  sets `op->size = MINOP_SIZE + (nextpc % codealign)`.
- `_anal_calls` computes `minop` **once per range** from the
  session bits at range start (4 for libcocos, an ARM file). On
  `ret < 1` it steps `minop` (4); on success it steps `op.size`.
- **The trap, concretely:** at `0xeaeba4` a scan-written 16-bit
  hint flips mode to Thumb; the sweep decodes Thumb 2/4-byte
  steps; at `0xeaebd8` there is a 32-bit hint, so the ranged
  lookup at `0xeaebda` returns 32 → bits=32 → codealign=4 →
  `0xeaebda` (2-mod-4) fails the alignment check → step
  minop=4 → lands on 2-mod-4 addresses forever, every one
  failing alignment (ranged hints are 4-aligned and never landed
  on) → **333 KiB with zero calls** (gap `0xeaeb6c` →
  `0xf00584`). Escape at `0xf0043e` (a 16-bit hint, 2-mod-4):
  ranged hint 16 → codealign 2 → decode attempted → capstone
  fails but len≥4 → ILL size 4 → step 4 → `0xf00442` (0-mod-4)
  → ranged hint still 16 → Thumb decode succeeds → back on the
  0-mod-4 grid, can land on 32-bit hints again.
- C tests with the reference's own bundled capstone v5
  (`cstest.c`, `cstest2.c`): plain capstone does **not**
  reproduce the cascade (1,780 ok / 220 fails in 2,000 steps
  from `0xeaeba4`; first fail `0xeaebb2` matches the reference).
  So the cascade lives in the plugin/session layer (archBits +
  codealign), not in capstone.
- The reference's `aac*` target sets (armeabi libcocos):
  scan-only (`a:thumb; aac*`, no `aa`): 15,537 targets; with
  `aa` (`aa; a:thumb; aac*`): **13,589 targets** — `aa` writes
  hints that change the sweep, so the **aa set is the relevant
  comparison** (the real `aaa` sweep runs after `aa`).
  `aaa` order (`cmd_anal.inc.c` ~15730–15860): `cmd_aa` →
  pre-analysis hooks / thumb scan → `afva@@F` → `aac` → `aar`
  → `avrr` → `af @@ method.*`. Plain `aa` does **not** run
  pre-analysis.
- **Validation:** the faithful sweep (ranged bits + codealign
  trap + frozen minop + valid flag + ILL step 4) reproduces the
  reference's scan-only set almost exactly — **15,534 vs
  15,537, 0 extra, 3 missing** (all 3 are calls **from** `.plt`
  stubs at 0x19dcbd8/0x19dcbe8/0x19dcbf8 to data addresses; our
  sweep does not cover `.plt`). Reference `ax` from-addresses
  are strictly monotonic, min `0xea1bfc`, max `0x19dcbf8`, **zero
  sites below `.text`** → LOAD0 is **not** swept by `_anal_calls`.
- **Landed:** `arm_calls_mode_aware` in `crates/anal/src/lib.rs`
  now implements the faithful model (ranged lookup via running
  index, codealign trap, frozen `minop_loop` = 2 if start_thumb
  else 4, Invalid steps 4, failure steps 4 or `minop_loop` if
  <4 remain). Unit tests updated: the old
  `mode_aware_sweep_ignores_stepped_over_hint` (asserted the
  wrong exact semantics) replaced by
  `mode_aware_sweep_flips_on_stepped_over_hint` (ranged flip)
  and `mode_aware_sweep_codealign_trap` (trap in miniature).

### 2. `aa` hints — implemented, validated, partially closing the gap

- `aa` writes hints at `bl`/`b`/`blx` targets
  (`libr/anal/fcn.c:1635`: `if (op->hint.new_bits)
  r_anal_hint_set_bits(anal, op->jump, op->hint.new_bits)`). The
  ARM plugin sets `new_bits` for: `BLX label` (opposite mode),
  `BL label` (caller's bits), `B label` (caller's bits),
  `BX PC` (32) — `libr/arch/p/arm/plugin_cs.c:5850,5861,5889,5906`.
- Ground truth `ah-after-aa.txt` (`aa; a:thumb; ah`, 286,792
  lines): 192,586 hints; the scan wrote **1,192 hints after
  `aa`** (vs 1,142 on a fresh open — 50 more, because aa's hints
  change the scan's decode). Diff vs our old merged map
  (init+scan, 70,551): `aa` adds **122,052 hints** (104,875 in
  `.text`, 17,105 in `.plt` at 16-byte stub spacing, 24
  below-text, 48 above-plt; 121,967 bits=32, only 85 bits=16);
  only-ours 17; conflicts 0.
- **Implemented:** `arm_branch_hint_targets` in
  `crates/anal/src/lib.rs` (refactored `arm_expand_calls` into
  shared `arm_walk` returning `(call_targets, branch_hints)`;
  branch hints cover Call (callee mode), Jcc and Jmp (caller
  mode), including out-of-range targets). `arm_aa_hints` in
  `crates/core/src/core.rs`: worklist over symbol Func + entry
  seeds (mode from symbol low bit), stop_at = next seed, found
  branch targets join the worklist. Merged in
  `arm_mode_hints(bin, aa_hints)` as init → aa-hints → scan.
- **Validation:** computed map vs `ah-after-aa.txt`: **only-ref
  916** (was 7,428 with per-seed walk), **only-ours 16,533**,
  conflicts 0. Faithful sweep + aa-hints vs ref-aa targets
  (13,589): **only-faithful 1,837, only-ref 415** (vs 3,485 /
  1,540 without aa-hints). Of the 1,837 extra, 1,327 are in
  scanonly (the reference finds them without aa-hints but not
  with them — my map fails to reproduce those traps) and 510 in
  neither; 1,468 of the extra are `.plt` targets, 368 `.text`.
  Missing: 369 `.plt`, 44 `.text`. No call relocs exist in the
  file (RELA types are only 2, 21, 22, 23 — no R_ARM_CALL 28 /
  JUMP24 29 / THM_CALL 10), so the reloc filter cannot explain
  the gap.
- Mode differences between the two maps are tiny: **22
  intervals, 3,628 bytes total in `.text`**; biggest is
  `0x13f0dd0`–`0x13f1adc` (3,340 B, ref=Thumb, ours=ARM), caused
  by MY extra 32-hint at `0x13f0dd0`, written from ARM `b`
  instructions at `0x13ef15c`/`0x13ef168` — which are
  **misdecodes of jump-table data** (after `add pc, r1, r0` at
  `0x13ef104`; table entries from `0x13ef108` decode as `andeq`
  etc.). The reference's `aa` never decodes the jump table as
  code; my worklist walk enters it via some branch and decodes
  through it. This is a known remaining divergence (aa's
  fcn-analysis stopping rules vs my walk); chasing each such
  hint was judged too deep for this round.

### 3. Vtable truncation — measured, implemented, 59/59 recall, −263 in afl

- Reference rule (`r_anal_vtable_parse_at`,
  `libr/anal/vtable.c:195`): after appending each slot, advance
  by word size; if `r_anal_xrefs_count_at(anal, addr) > 0`
  (xrefs **to the next slot's address**) → break.
  `VTABLE_METHODS_MAX` is `0x4000`, not 64 — the "~64 slots" in
  the task was not a cap.
- **Measurement:** all 367 `method.*` only-ours on armeabi
  libcocos are vtable-added (0 are sweep targets). 707 distinct
  slot addresses queried via an `axt` batch
  (`aa; a:thumb; aac; aar`, 707 MARKs): **59 slot addresses have
  xrefs; 263/367 method.* slots explained by truncation (72%)**.
  All 61 xrefs are CODE (57) or CALL (4), **zero DATA**. All 61
  xref source addresses are **below `.text`** (`0x180330`–
  `0x28xxxx`, metadata/dynsym/hash region) — they come from
  `aar`'s linear scan over LOAD0 decoding data bytes as ARM
  branches (`bvc`/`bpl` → CJMP → CODE xref). No reference
  function contains those source addresses (`axt` shows
  `(nofunc)`).
- **Implemented:** `arm_xref_targets` in
  `crates/anal/src/lib.rs` — the `aar`-equivalent scan
  (`r_core_anal_search_xrefs`, `libr/core/canal.c:5173`): linear
  decode over the given bytes with the same `r_anal_op` decoder
  (ranged bits, codealign check), but **no `valid` flag** and on
  failure it steps the frozen `minopsz` and realigns by adding
  the remainder (`i += minopsz; d = (at+i) % codealign; if (d)
  i += d` — bug-for-bug, it adds `d`, not `codealign - d`), so it
  does NOT strand itself like the sweep. ILL (including
  `udf`/`hint`) steps 4, no xref; only <4 remaining bytes take
  the failure step. `minopsz`/`codealign` frozen from file bits
  (4/4 libcocos, 2/2 Thumb files). Records Call/Jcc/Jmp branch
  targets (`anal.jmp.ref` defaults to true,
  `libr/core/cconfig.c:4200`). DATA xrefs (`op.val`/`op.ptr`/
  `op.disp`) are NOT recorded — our disassembler does not expose
  them, and none were measured at slot addresses. 16 KiB
  all-zero/all-0xff block skip. `aar` scans the X IO maps
  (LOAD0, 0–0x1a1e1a0).
- Wired in core: `Core::arm_xref_targets(hints)` scans exec
  LOAD segments with the `aar`-time hint map;
  `name_vtables(call_targets, xrefs)` →
  `vtable_name_pairs(xrefs)` → `r2anal::vtable_names(...,
  xrefs)`; in `vtable_names` the slot loop breaks before slot
  `k ≥ 1` when `xrefs` contains that slot's address. Unit test
  `vtable_names_truncates_at_xref` added (3-slot run, xref at
  slot 1 → only slot 0 named; without xref all 3 named). Probe
  `probe_xref_recall`: **59/59 slot addresses found** (scan
  yields 298,853 xref targets total).
- **Confirmed in afl:** method.* only-ours on armeabi libcocos
  fell 367 → **104** (exactly −263).

### 4. PLT seed ordering bug — found; both extra-seed fixes REJECTED (worse)

- **Bug:** `seed_plt_functions` runs in `analyze_all` BEFORE
  the expansion, so expansion-recovered stub targets (e.g.
  `bl 0x19ce330` at `0xeaebe8`, inside the ARM symbol function
  at `0xeaebd8` `_ZN7EMPNADE22updateRemoteWeaponStepEf`, 44
  bytes) are never seeded. The faithful sweep correctly misses
  that call (codealign trap); the expansion recovers it (proven
  in isolation by probe `probe_expand_eaebd8`), but the stub was
  missing from `afl`.
- **Fix 1 tried:** a second `seed_plt_functions` call after the
  expansion (from `call_targets`). Result on armeabi libcocos
  `aaa;afl`: only-ref fell 1,620 → 91, but only-ours rose
  1,544 → 4,419 (`.plt` only-ours 3,758), symdiff 4,510 —
  WORSE than without it (3,164). Cause: the expansion walks
  sweep-target-only functions `aa` never analyzes, and their
  `.plt` calls seed extra stubs. **Reverted.**
- **Fix 2 tried:** seed `.plt` stubs from the **aa-hints** at
  the first seed call (aa-hints come from symbol/entry-seeded
  walks = exactly `aa`'s set). Result: symdiff **6,622**
  (only-ours 6,534, only-ref 88; `.plt` only-ours 5,873).
  WORSE. Cause: the aa-hints are polluted by phantom branches
  from misdecoded data — my worklist walk decodes jump-table
  data as code (see §2, `0x13ef15c`) and finds phantom `bl
  <plt stub>` calls the reference's `aa` never makes.
  **Reverted.** The aa-hints are right for the *mode map*
  (only 22 differing intervals) but too polluted as a *call
  set* for seeding.
- **What remains:** seed ONLY the 1,575 missing `.plt` stubs
  without the extras. The clean discriminator is provenance:
  stubs called from symbol functions (or from functions both
  we and the reference list), not from sweep-target-only
  functions or misdecoded regions. The natural implementation
  is to track provenance in the expansion (which call targets
  came from symbol-seeded walks) and seed `.plt` from those
  only — or to make the aa-hint walk match `aa`'s block
  analysis so it never decodes jump-table data. Either is a
  round-18 item, not a quick patch.

### 5. Measured `aaa;afl` on armeabi libcocos (vs round-16 reference afl, 60,119 funcs)

| variant | ours | only-ours | only-ref | symdiff |
|---|---|---|---|---|
| round 16 | 65,594 | 5,542 (5,175 fcn + 367 method) | 67 | 5,609 |
| round 17 (faithful sweep + aa-hints + truncation) | 60,043 | 1,544 (1,440 fcn + 104 method) | 1,620 (1,614 fcn + 4 method + 2 other) | **3,164** |
| round 17b (second PLT seed) | 64,447 | 4,419 | 91 | 4,510 |
| round 17c (aa-hint PLT seed) | 66,565 | 6,534 | 88 | 6,622 |

Round 17 final (verified twice with two builds of the final
tree — `afl-cocos-ours-r17.txt` and `afl-cocos-ours-r17d.txt`
are byte-identical): **symdiff 3,164, −44% vs round 16**.
Remaining gap: `.text` only-ours 661 / only-ref 45;
`.plt` only-ours 883 / only-ref 1,575. Sweep-target level:
faithful+aa-hints vs ref-aa = 1,837 extra / 415 missing.
The other fixtures were NOT re-measured with the new binary
this round (round-16 symdiff: arm64 libgame 246, armeabi
libgame 473, arm64 libcocos 1,361); the round-18 driver
measures all of them.

### 6. What remains

- The 1,575 missing `.plt` stubs + 883 extra `.plt` (see §4
  for the provenance fix).
- The remaining `.text` only-ours 661 / only-ref 45
  (Lead 2): not yet classified this round; the sweep-sync fix
  moved most of it.
- The 3 `.plt`-from sweep targets (sweep does not cover `.plt`).
- The 22 mode-differing hint intervals (notably the
  jump-table misdecode at `0x13ef15c`/`0x13ef168` → extra hint
  at `0x13f0dd0`).
- Section-bits `iSj` probe result never confirmed (assumed
  unset); the faithful sweep reproduces the reference without
  it.
- Lead 4 (std:: vtable method-registration): already cracked
  in round 16; not attempted this round (no concrete new test
  presented itself).

### 7. Gates and hygiene (this round)

- `cargo test --workspace --lib`: **all pass, 0 failures**
  (16 crates; r2anal 52, r2core 55).
- `cargo fmt --check`: clean (ran `cargo fmt` once after
  deleting the probe tests).
- `cargo clippy --workspace --all-targets`: **0 warnings**
  (fixed 3 `r2anal` warnings from the new code: two
  `manual_is_multiple_of` on `addr % codealign != 0`, one
  `type_complexity` on the `arm_walk` tuple return — fixed with
  a `WalkedCalls` type alias).
- Temp probe tests deleted before landing:
  `probe_dump_merged_hints`, `probe_faithful_sweep`,
  `probe_xref_recall`, `probe_expand_eaebd8`,
  `probe_eaebe8_decode_stream` (the last asserted the old
  wrong behavior that our sweep finds `0x19ce330`). A stray
  `crates/core/target/` dir created by the probe tests was
  removed.
- Files changed (UNCOMMITTED): `crates/anal/src/lib.rs`
  (faithful `arm_calls_mode_aware`, `arm_walk` refactor +
  `arm_branch_hint_targets`, `arm_xref_targets`,
  `vtable_names` xrefs param + truncation, unit tests),
  `crates/core/src/core.rs` (`arm_aa_hints` worklist,
  `arm_mode_hints(bin, aa_hints)` init → aa-hints → scan,
  `arm_xref_targets` wiring, `name_vtables`/
  `vtable_name_pairs` xrefs param), `docs/decisions.md`
  (this section).
- Pre-existing, not mine: `r2crypto` build warning
  ("consider removing the dependency on `sha2`").

## Round 17 — benchmarks (2026-12-04)

Pure re-measurement at HEAD 4831ae1 (no benchmark-relevant
code changed since round 16). Worktree `target/bench17`
(detached HEAD 4831ae1), release build 9m 39s
(`CARGO_BUILD_JOBS=2`), 0 warnings; worktree removed after
the tables were written. No Rust code touched, so no
fmt/clippy run for this worker (nothing to check).

- Full compare (`scripts/compare_bench.py`, raw JSON
  `docs/benchmarks/raw/compare_round17.json`) ran 07:15–
  08:31 WIB under sibling load (1-min load 5–9, two
  concurrent reference `aaa` processes seen at 08:12).
  The first attempt died at 07:15 in a VM restart (uptime
  reset, no OOM evidence, as in rounds 8–10, 15, 16)
  after only the shared legs; re-run from scratch.
- Contaminated legs were re-measured in a quiet window
  (load 0.94–1.34): all six ours-`aaa` legs + four
  reference-`aaa` legs, `target/rerun17.py` (saved as
  `scripts/rerun17_aaa.py`), raw JSON
  `docs/benchmarks/raw/rerun17-aaa.json`. The first
  `rerun17.py` run crashed immediately on an unquoted
  `;` in the hyperfine shell string (`-c aaa; q`); fixed
  with `shlex.quote` (as `compare_bench.py` does) plus a
  worktree-path fix — no timed legs were lost, the script
  writes each leg to JSON as it finishes. Search legs
  re-run clean at load 0.20 (`target/rerun17_search.py`,
  saved as `scripts/rerun17_search.py`, raw JSON
  `docs/benchmarks/raw/rerun17-search.json`).
- Headline (quiet re-run): 72.2x / 110.5x / 57.3x /
  39.0x / >32.5x / >71.5x. Ours `aaa` is at or below the
  round-16 compare value on every fixture in the quiet
  window (arm32: 808 / 5,808 / 8,386 ms vs pairs-A/B
  medians 862 / 5,740 / 10,896 ms). No regression.
  The reference moved the same direction in the quiet
  window (libcocos arm32 226.7 s vs 335.3 s round 16),
  so ratio moves are window variation, not a trend.
  RSS flat vs round 16 on all six fixtures — the
  load-independent check.
- Loaded-run artifacts, all load-caused (gone in the
  quiet window): reference `aaa` timeouts on libgame
  arm32 (>300 s, quiet: 89.3 s) and libcocos arm64
  (>600 s, quiet: 400.0 s); ours-`aaa` inflations +54%
  (libUE4 arm64), +136% (libgame arm32), +165% (libUE4
  arm32); libgame-arm32 fast legs 5–10x on both sides.
- Search (clean): ours 7.0–74.7 ms vs ref 37.8–583.1 ms
  (3.3–7.7x), RSS 4.9–5.0 vs 16.4–16.5 MiB on all six
  fixtures. Round 8's armeabi-libcocos search note is
  now rebutted both-sides (30.5 vs 233.7 ms).
- `afl` identity vs the saved round-16 differential
  outputs: byte-identical on 5/6 fixtures; armeabi
  libUE4 differs by exactly the known nondeterministic
  address 0x023842b8 (41,132 vs 41,131 functions). The
  arm32 counts differ from the round-16 benchmarks
  section's iter-worktree figures (11,994 / 65,581 /
  41,940) because HEAD 4831ae1 carries the round-16
  analysis work (ThumbScan, exact sweep) — the
  differential outputs already had these counts, so
  this is round 16's own change, not a round-17 one.
- Open items: the round-13 arm32 recursive-expansion
  and capstone-0.14 costs show no remaining gap — same
  code, quiet times at/below round 16 everywhere, and
  the round-16 streaming fix is what recovered the
  arm32 cost. The capstone cost cannot be separated
  from window variation by re-measurement. The
  reference's single-run `aaa` time remains the least
  stable number in the comparison (±40% between
  windows); headline ratios inherit that swing.
- Files changed (UNCOMMITTED): `docs/benchmarks.md`
  (round-17 section), `docs/decisions.md` (this
  section), `docs/benchmarks/raw/compare_round17.json`,
  `docs/benchmarks/raw/rerun17-aaa.json`,
  `docs/benchmarks/raw/rerun17-search.json`,
  `scripts/rerun17_aaa.py`, `scripts/rerun17_search.py`.
  Scratch (git-ignored, not landed):
  `target/bench17-build.log`, `target/compare17.log`,
  `target/rerun17.log`, `target/rerun17-search.log`,
  `target/scratch-afl17/`, `target/rerun17.py`,
  `target/rerun17_search.py`.


## Round 17 — CI fix: linux-aarch64/armv7 leave `cross` (2026-12-04)

- Run 47303136278 (HEAD `acade2c`) went 5/7: linux-aarch64 and
  linux-armv7 failed in `cross build` on curve25519-dalek 5.1.0's
  build script — `/lib/x86_64-linux-gnu/libc.so.6: weak version
  'GLIBC_2.25' not found`, exit 127. Root cause: cross 0.2.5
  images are Ubuntu 16.04-based (glibc 2.23; `UBUNTU_BASE =
  "ubuntu:16.04"` in cross source); rustc 1.100.1's std references
  `getrandom` (glibc 2.25+), so any build-script re-run fails
  inside the container. Same image digest
  (sha256:7f8308a8...) in the green run 47285291512 — that run only
  passed because a warm rust-cache skipped re-running the build
  script; the round-17 Cargo.lock change busted the cache. Latent
  defect: any future lockfile change would re-break these jobs.
- Fix: linux-aarch64 and linux-armv7 build with plain cargo + apt
  cross gcc (`gcc-aarch64-linux-gnu` / `gcc-arm-linux-gnueabihf`,
  Ubuntu 24.04 gcc 13), same pattern as the Android 64-bit jobs
  leaving `cross`. Build scripts run on the host (glibc 2.39).
  Matrix stays 7 jobs; riscv64 stays on `cross` (its image
  passes); Test/Clippy still skipped for cross jobs.
- Verified locally on this VM before pushing: `cargo build
  --locked --release --workspace` for both targets with the same
  CC/CXX/AR/LINKER env the workflow now sets — aarch64 finished
  in 4m 12s, armv7 in 3m 50s (sequential, to avoid thrashing the
  1.5-CPU VM).
- Alternatives rejected: newer cross (0.2.5 is current; no newer
  release with newer images found); downgrading curve25519-dalek
  (reintroduces the RUSTSEC-2026-0620 audit failure); feature-gating
  ed25519 off on cross targets (drops the plugin on those targets).

## Round 18 — CI

- CI run 47311373766 on HEAD 08b6232 ("Round 17 docs: CI re-run
  47308249420 7/7 green on 3d8e158", push 2026-12-04T09:57:35Z):
  **7/7 GREEN** in ~6 min. Per-job: linux-x86_64 6m2s,
  linux-aarch64 2m37s, linux-armv7 3m1s, linux-riscv64 2m49s,
  android-aarch64 2m44s, android-armv7 3m42s, android-x86_64
  1m47s. The round-17 apt-cross-gcc fix holds on the new HEAD;
  no CI break.
- Differential run 47308249099 (on 3d8e158, started 09:37:25Z):
  **cancelled, not failed**. Concurrency (`cancel-in-progress:
  true`) cancelled it at 20m01s, mid-"Run differential", when the
  08b6232 push queued run 47311373757. The upload-artifact@v7
  step still ran and succeeded — the round-17 v4→v7 bump's first
  live exercise works. No mismatch verdict can be read from this
  run; its partial artifact is not representative.
- Differential run 47311373757 (on 08b6232, started 09:57:35Z):
  still running at time of writing (~10:05 UTC, in the "Run
  differential" step); expected failure on the 4 known `aaa;afl`
  mismatches + libUE4 reference timeouts, by design. Check with
  `gh run view 47311373757 --repo kucingmore4-debug/radare2-rust`
  and count the artifact's summary.tsv when done.
- Action versions re-verified against current releases (gh api,
  2026-12-04): actions/checkout@v7 (v7.0.1 latest),
  actions/upload-artifact@v7 (v7.0.2 latest),
  Swatinem/rust-cache@v2 (v2.9.3 latest),
  taiki-e/install-action (v2.90.13 latest; tool branches
  @cross/@cargo-audit/@cargo-deny always latest),
  dtolnay/rust-toolchain@master (latest commit df2a88e,
  2026-11-15). All current, no bumps needed.
- Local verification (logs under target/ci-round18/, TMPDIR
  inside the workspace, separate CARGO_TARGET_DIR so as not to
  disturb siblings' builds): `cargo deny check` (0.22.3) exit 0
  — advisories, bans, licenses, sources all ok; `cargo audit`
  (0.23.0) exit 0 — 0 vulnerabilities across 154 locked crates,
  2 allowed warnings (block-cipher 0.8.0 unmaintained
  RUSTSEC-2020-0057, pin-project-lite 0.2.18 yanked; same two as
  round 17, no new advisory); full `cargo check --locked
  --workspace --all-targets` on x86_64-unknown-linux-gnu exit 0;
  capstone-free crates (r2util, r2crypto, r2debug, r2esil,
  r2ghidra, r2hash, r2io, r2search, r2symbolic) `cargo check
  --locked` exit 0 on all six cross targets.
- False alarm, worth recording: the first Android cross-check
  pass showed aarch64-linux-android and armv7-linux-androideabi
  exit 101 with E0425 `FN1_GROUP_A` / `FN2_GROUP_A` not found in
  `crates/crypto/src/cps2.rs` plus E0277s — but the tree was
  mid-edit by the sibling parity worker (untracked
  `crates/crypto/src/cps2.rs` / `cps2_tables.rs` created
  10:02:54–56 UTC, exactly while the check ran; the tables file
  on disk seconds later already had the `FN1_GROUP_A` names).
  Re-ran both Android checks minutes later: exit 0. Lesson:
  local checks during a round run against a moving tree; a
  failure in a file a sibling is actively writing is a race, not
  a defect — re-run before reporting it. CI itself (pinned HEAD
  08b6232) is unaffected, which is why the 7/7 green stands.
  Note: deny/audit ran before the cps2 files appeared, so they
  cover the committed tree; the cross-checks ran against HEAD
  plus in-flight sibling edits (cps2, core.rs, rahash2.rs).
- Workflow edits (uncommitted, comment-only; YAML re-parsed OK;
  matrix still 7 jobs Linux+Android): ci.yml audit comment
  updated — 128→154 locked crates, 1→2 allowed warnings
  (block-cipher unmaintained added); corrected release dates —
  rust-cache v2.9.3 2026-11-12→2026-10-20, upload-artifact v7.0.2
  2026-11-12→2026-10-07. No behavior change, no action bumps,
  no matrix change.
- Not changed (deliberately): differential.yml still does a full
  `git clone` of radare2 on every run — wasteful but not a
  defect; a shallow fetch of the pinned commit would be an
  optimization for a later round, not a fix. No other defects
  found: no header in summary.tsv (the gate's `wc -l` total is
  exact), `grep -P` is fine on ubuntu-24.04, timeouts (60 min CI
  / 240 min differential) have ample headroom vs observed
  runtimes.

## Round 18 — parity (2026-12-04)

Landed 18 items: parity 215/558 → **233/558** (hash 50/51 → 51/51,
bp 0/9 → 9/9, esil 0/3 → 3/3, bin 49/95 → 54/95). All verified
against the live reference 6.2.7; all changes left uncommitted
for the coordinator to integrate.

### `muta_cps2` (+1; hash now 51/51)

- `scripts/gen_cps2_tables.py` mechanically transcribes the
  reference `libr/muta/p/muta_cps2.c` tables into
  `crates/crypto/src/cps2_tables.rs` (32 S-boxes, 2,048 table
  entries, 256 key-expansion bits; the generator asserts counts).
- `crates/crypto/src/cps2.rs` ports `fn`, `expand_1st_key` /
  `expand_2nd_key` / `expand_subkey`, `feistel`,
  `optimise_sboxes`, `cps2_crypt`, plus `set_key` (8-byte
  big-endian key, or 20-byte bit-permuted form). `UPPER_LIMIT`
  0x400000; the reference's `Crypting N%\r` stderr progress (256
  prints, 0..99%) is replicated; an odd trailing byte outputs
  `0x00`; words past the upper limit are byte-swapped copies.
- Wired into `crates/crypto/src/lib.rs` and
  `crates/cli/src/bin/rahash2.rs` (`-L` row between `seven` and
  `ed25519`; key valid iff 8 or 20 bytes). 4 unit tests pass.
- Differential `target/parity18/diff_cps2.sh`: **48 pass, 0 fail**
  (stdout + stderr compared, progress lines normalized).
  Reference vectors probed live (key `0011223344556677` on ASCII
  `0123456789abcdef0123456789abcdef` → `68fe4c56…`; 20-byte key;
  odd input `ABCDE` → `f64480d700`; empty input → empty output;
  no key → `ERROR: Encryption key not defined. Use -S [key]`,
  exit 1; bad key length → `ERROR: Invalid key`, exit 0;
  any `-I` → `ERROR: Invalid IV`).

### Breakpoint plugins ×9 (+9; bp now 9/9)

- `crates/debug/src/bp.rs`: `BP_PLUGINS` transcribed verbatim
  from `libr/bp/p/bp_*.c` (arm 10, bf 2, mips 4, null 0, ppc 2,
  riscv 2, s390 3, sh 2, x86 2 entries); `breakpoint_bytes()`
  mirrors `r_bp_get_bytes` (entries with `bits==0` match any
  bits; length + endianness must match; retry once with length 4;
  then pad with the first entry tiled over the **retried**
  length). 5 unit tests pass.
- Verification: `target/parity18/diff_bp.py` parses the reference
  C tables and diffs them against the Rust tables → **9 plugins
  match, 0 fail**. There is no CLI surface for bp bytes in the
  reference (only used by debug backends with a live debuggee),
  so the source-level diff is the verification.
- Subtleties pinned: pad uses the retried length (x86 len 3 →
  `[0xcc;4]`; sh len 8 → `[0x20,0xc3,0x20,0xc3]`; mips bits=16
  len=4 pads to `[0x0d,0,0,0]`). The s390x plugin file is
  `bp_s390x.c` but the plugin name is `s390`. ppc uses illegal
  instruction `0x0d000000`, not standard `tw`.

### ESIL plugins ×3 (+3; esil now 3/3)

- `crates/esil/src/lib.rs`: `Item` made public; `Machine` gains
  `custom_ops`, `interrupt_handlers`, `syscall_handlers`,
  `loaded_plugins`; `eval` dispatches custom ops before treating
  a token as a register/number.
- `crates/esil/src/plugins.rs`: `EsilPlugin` trait, `NullPlugin`
  (registers nothing), `DummyPlugin` (`dummy_op` + interrupt /
  syscall handlers on 1337, no-ops that `eprintln!` the
  reference's `R_LOG_INFO` lines), `ForthPlugin` (`OVER`: pop a,
  pop b, push b, a, b); `ESIL_PLUGINS` static
  `[dummy, forth, null]`; activate/deactivate/query helpers.
  10 esil lib tests pass (6 old + 4 new).
- Live reference probed: `r2 -q -c 'Le'` → `dummy, forth, null`;
  `aeL forth` prints `INFO: esil.forth: Activated`;
  `ae 1,2,OVER; aesl` prints `1,2,1`. Our shell has **no**
  `ae`/`aeL`/`aesl` commands — shell wiring is deferred,
  library-level only.

### Bin formats `ningb` + `pdp11` (+2)

- Fixtures in `tests/fixtures/parity18/` (5 GB ROMs, 2 PDP-11
  a.outs). GB Nintendo logo at 0x104; title at 0x134; cart type
  0x147; ROM size code 0x148; SGB flag 0x146; CGB flag 0x143.
- `ningb`: `is_ningb` (len ≥ 0x150 + logo at 0x104); sections
  `rombank00` + `rombank%02x` (vaddr `i*0x10000-0xc000`); 13
  fixed symbols `rst_0..rst_56` + 5 interrupts, size 1; single
  entry 0x100; info entry 0x100, name=title.
- `pdp11`: `is_pdp11` (len in [32, 0x1ffff), LE16 magic octal
  0407 = 0x107, word at offset 14 ≤ 8); sections `text` 16 bytes
  + `text_1` whole file, entry 0x10, baddr 0.
- Differential `target/parity18/diff_bin.py`: **47 pass, 0 fail**
  at the time (7 fixtures; now 94/94 with the xcoff64/s390/
  pebble fixtures added below).
- Known divergences: reference pdp11 `size()` returns UT16_MAX
  (65535) whatever the file size, so its `rabin2 -I` reports
  binsz 65535 vs our real file size (no per-format size override
  exists); the ningb info `type` string, `mem` list, and `binsym`
  MAIN are not carried by the workspace's `BinFile` model for any
  format, and our `r2 i` prints no type line for any format; the
  reference pdp11 `check()` `eprintf`s TS/DS/EP/BS/SY/RL debug
  lines on stderr, not reproduced; the GB `type` quirk —
  `gb_add_cardtype` indexes TAMA5/HUC3/HUC1 as
  `gb_card_type_str[cardcode-240]`, i.e. wrong strings —
  confirmed live via `r2 i` (TAMA5 shows
  `card\tROM+MMM0+SRAM+BAT`, MBC5 correctly shows `ROM+MBC5`).

### Bin format `xcoff64` (+1)

- `libr/bin/p/bin_xcoff64.c` + `libr/bin/format/coff/xcoff64.c`
  (205 lines): big-endian 24-byte file header (magic 0x1e7 /
  0x1ef / 0x1f7), a 0x78-byte optional header, 72-byte section
  headers, 18-byte symbols, string table.
- Section VAs follow `r_bin_xcoff64_init_scn_va`: the text/data
  sections named by the optional header keep their declared
  starts, the rest are placed after, rounded up to 0x100 first
  then 16 per section (sizes under 16 count as 16). Load fails
  in the reference when the section table or the symbol table
  does not fit, and when there are zero symbols — replicated
  (`from_xcoff64` returns `None`, `parse_all` falls through).
- Two reference bugs verified live and replicated or noted:
  the optional-header reader uses a format string one field too
  long (`"2S1I3L8S8c6L4S3I"` reads 124 bytes into a 120-byte
  struct, so the function "fails" while still filling the
  header — the 4 overflow bytes land in the section-header
  pointer, which the next step overwrites with calloc; no
  observable effect, so this port reads exactly the 120 struct
  bytes); `_fill_bin_symbol` never sets the symbol address, so
  every symbol reports vaddr/paddr 0 (`n_value` is ignored —
  caught by the live reference, which also showed the entry
  `hpaddr` is 104 = 24 + 80, not 112 as first computed).
  `size()` returns 0, but the reference `rabin2 -I` still
  reports binsz as the file size (r2 falls back to the file size
  when the size callback returns 0), so there is no binsz
  divergence. No entry when `f_opthdr == 0` (`fill_entries`
  excludes `Xcoff64`); the reference logs `ERROR: unexpected
  auxiliary header size in xcoff64: 0` on stderr then, not
  reproduced.

### Bin format `s390` (+1)

- `libr/bin/p/bin_s390.c` (384 lines, self-contained record
  walker): CESD records (0x20, EBCDIC symbol names), CSECT IDR
  records (0x80, sections `record{rec}`), Control/RLD records
  (0x01/0x02/0x03/0x05/0x06/0x07/0x0d/0x0e/0x0f, text sections;
  the first sets `text0`/`entry0 = text + 0xc`, hardcoded).
  Base address 0xa5000; sections RX at offset + 0xa5000; symbols
  at `cesd_address + text0 + 0xa5000`, size 0; single entry.
- `scripts/gen_ebcdic37_table.py` transcribes the 256-byte
  EBCDIC→ASCII table from `libr/magic/ascmagic.c`
  (`ebcdic_to_ascii`) into `crates/bin/src/ebcdic37.rs`
  (spot-checked: 0xC1→'A', 0xF0→'0', 0x40→' ', 0x81→'a').
  Names go through `r_str_filter` (non-printables become `.`)
  and `r_str_trim_dup` (trimmed).
- Reference quirk replicated: `symbols_vec` calls
  `sections_vec`, which re-appends every CESD symbol to the
  symbol list it never clears — so the reference reports each
  symbol **twice**, and this port emits each symbol twice
  (verified live: `rabin2 -s` shows FOO twice at 0xa503c).
- `check` needs the first 6 bytes `20 00 00 00 01 00` — i.e.
  ESDID as BE16 0x0100, not 0x0001 (the first fixture had the
  bytes swapped and was not detected). A truncated walk makes
  the reference `sections_vec` return false mid-way while its
  callers still report partial sections/symbols/entry; this port
  returns no file at all for a truncated walk. The `eprintf`
  noise (`Use the iH command…`, `SECTION AT…`, `TEXT…`) and the
  `iH` headers string are not reproduced.

### Bin format `pebble` (+1)

- `libr/bin/p/bin_pebble.c` (389 lines, self-contained): two
  sub-formats. App: `PBLAPP\0\0` magic + 124-byte little-endian
  `PebbleAppInfo`; sections `relocs` (only when the reloc list
  starts inside the file, size `num_reloc * 4` clamped to the
  remaining file), `symtab` (size 0), `text` at 0x80 up to the
  smaller of the reloc/symtab addresses, `header` (124 bytes);
  one entry at the app offset; arch arm, 16 bits, baddr 0.
  Resource pack: 12-byte manifest + table of 16-byte entries;
  `check` tries table sizes 256 (application) then 512 (system)
  with strict rules (file covers the table, `num_files` fits,
  1-based entry ids, entries inside the content, unused table
  entries zero, farthest entry end == content size exactly);
  sections `manifest` / `resource_table` / `resources`; no
  entries (added to the `fill_entries` exclusion list); 8 bits,
  no VA; the reference reports no arch line for packs, so the
  diff skips the arch check there. The pack's resources
  (`load_resources`) are not carried by the workspace's `BinFile`
  model for any format.

### Stretch survey (round 18)

- `bin_dis` (278 lines) needs the whole Dis VM instruction
  decoder (`arch/p/dis/dis.c`, itself an unchecked arch) — too big.
- xtr plugins (`xtr_pemixed`, `xtr_ftab`, `xtr_dyldcache`) need
  an xtr framework that does not exist — skip.
- `bin_som` needs format/som (602 lines), `bin_lua` needs
  format/lua (560), `bin_qnx` / `bin_vsf` / `bin_xtac` need their
  format subsystems — skip.
- Assessed tractable for round 19 (all self-contained, no format
  subsystem): `bin_mclf` (438 lines), `bin_gns1` (472),
  `bin_ftab` (477), `bin_rel` (622). `bin_s390`, `bin_pebble`,
  `bin_xcoff64` were the tractable ones landed this round.
- Note: the round-16 diff script reported 11/30 at the start of
  this round (its log at round-16 time showed 15/18) — the tree
  had drifted since (pre-existing workspace-wide gaps in `-I`
  text shape and `-s` text header, plus more fixtures); not this
  round's scope.

## Round 18 — analysis (2026-12-04)

Baseline (round-17 final overlap, verified): symdiff 5,385 —
arm64 libgame 246, armeabi libgame 614, arm64 libcocos 1,361,
armeabi libcocos 3,164. Classification of the round-17
only-sets (`target/classify17.py`):

| fixture | only-ours | only-ref |
|---|---|---|
| armeabi libcocos | 883 `.plt` + 661 `.text` | 1,575 `.plt` + 45 `.text` |
| armeabi libgame | 348 `.text` | 266 `.text` |
| arm64 libcocos | 1,205 `.text` + 11 `.text:sym` | 78 `.text` + 66 `.plt` + 1 other |
| arm64 libgame | 217 `.text` | 27 `.text` + 2 other |

So the round-17 "recall loss" (only-ref 67 → 1,620 on libcocos)
is almost entirely **`.plt` stubs** (1,575), not `.text`
functions; libgame's 266 are all `.text`.

### 1. PLT provenance seeding — implemented, measured NET NEGATIVE

Round 17 left the item: seed only the 1,575 missing stubs, with
provenance (stubs called from symbol/entry-rooted `aa` walks).
Implemented in `crates/core/src/core.rs`: `expand_arm_calls`
now carries an `is_aa` flag per work item (`aa` items are pushed
on top of the stack, so they are all expanded before any
sweep-only item; a function reached from both sides is expanded
once, as `aa`); `.plt` targets found by `aa` walks join
`aa_plt_targets`, and `analyze_all` calls a second
`seed_plt_stubs(&aa_plt_targets)` after the expansion
(`seed_plt_functions` refactored: seed-building extracted into
`seed_plt_called`, merge stays idempotent via
`add_functions_sorted`).

Measured (fresh `aaa;afl` both sides,
`target/r18overlap-plt`, PLT-only binary): armeabi libcocos
**only-ref 1,620 → 97, but only-ours 1,544 → 4,418** (`.plt`
only-ours 3,757), symdiff 3,164 → 4,515 — essentially identical
to round-17 fix-1 (4,510). Libgame unchanged (266/348). The
`aa` walks find essentially ALL the extra stubs the full
expansion finds, so provenance does not discriminate at all.

Why (ground truth from the reference source + live probes):

- In the reference, plt stubs become functions via the import
  pass (`af@@@i`) and the `aac` sweep (`_anal_calls` →
  `r_core_anal_fcn` per target, depth 31, which recurses into
  that function's own calls). `aa` itself (`cmd_aa`) also
  recurses into call targets (`__core_anal_fcn` →
  `r_anal_analyze_fcn_refs`, depth `anal.depth` = 32) — proven
  live: `afr @ 0xefa970` creates stub 0x19ce340 (12 bytes), and
  `axt 0x19ce340` shows the CALL xref from `0xefa980 [CALL] bl
  0x19ce340` after plain `af @ 0xefa970` (which does not recurse
  — `anal.calls` defaults to false — yet records the xref).
- The extra stubs' calls are REAL `bl`s in REAL functions both
  sides list (byte-pattern scan for 6 sample extra stubs, e.g.
  `bl 0x19ce340` at 0xefa980 inside
  `method.POWERUP.setAmmoType_ItemType_`). The reference's
  faithful sweep misses those calls (probe:
  `probe_libcocos_sweep_plt_targets` — our sweep has
  0x19ce340/0x19ce490/0x19ce580/0x19cf160: false; 0x19ced20/
  0x19cf0c0: true; sweep plt targets 13,128 of 20,531 stubs),
  and its `aa` evidently does not create those stubs either —
  proven by the finished reference `aa`-only run on libcocos
  (`target/r18probe/ref-libcocos-aa-afl.txt`, 8.9 MB):
  0x19ce340, 0x19ce490 and 0x19ce580 are all ABSENT from it.
  So neither `aa` nor the faithful `aac` sweep creates them,
  yet the full `aaa` does — they come from the sweep's
  `r_core_anal_fcn` recursion (depth 31, into the callee's own
  calls), whose target set our expansion does not reproduce.
  The discriminator is still unsolved, but `aa` provenance is
  ruled out as the rule.
- Consequence: the discriminator is NOT "called from an `aa`
  function" — the reference's `aa` and `aac` both miss these
  calls for other reasons (sweep sync/trap; `aa` hint-map state
  at analysis time). Seeding from any walk's call set
  over-seeds by ~3,700. The correct seed set remains the
  sweep's (round-17 plain seed, symdiff 3,164), unless the
  sweep-recursion rule is cracked. **REVERTED in round 18:**
  the `is_aa` provenance, `aa_plt_targets` and `seed_plt_stubs`
  are removed from `crates/core/src/core.rs`; only the
  `seed_plt_called` refactor (seed-building extracted from
  `seed_plt_functions`) is kept.

### 2. Expansion 512-instruction cap — CRACKED (libgame `.text`)

Reference `aaa; ax` dump for armeabi libgame (503,182 xrefs)
classifies its 266 only-ref `.text` functions: 54
CALL-from-both-fn, 55 CALL-from-refonly-fn (clusters calling
each other — the entry into the cluster is missing), 53
JMP/CODE-only-from-ref-fn, 84 xref-from-nofunc/data, 20 no-xref
(all `method.*`, see §3).

The 54 CALL-from-both-fn cases: the call site is inside a
function both list, before the next function — not `stop_at`.
Concrete case 0x6bfd0, called from 0x1c4ae4 inside 0x1c4178
(ARM in the reference; our `pd` without `aaa` decodes the
region as Thumb, but the sweep seed for 0x1c4178 is ARM —
probe `probe_libgame_1c4178_seed_mode`). The expansion walk of
0x1c4178 in ARM mode finds only 4 targets at cap 512 and
misses 0x6bfd0; at cap 1024 it finds 6 including 0x6bfd0
(function is ~639 instructions: 0x1c4178–0x1c4cf6). **The
per-function `max_insns` cap of 512 truncates large
functions.** The reference has no such cap
(`r_anal_function` walks the whole function); our walk is
already bounded by its `seen` set and `stop_at`, so the cap is
pure truncation.

Landed: both production call sites raised 512 → `usize::MAX`
(`arm_aa_hints` hint walk and `expand_arm_calls`), with the
stale "cap bounds pathological cases" comment corrected.

Measured end-to-end (fresh `aaa;afl` both sides,
`target/r18overlap-2`, release build with cap + xref
restriction, PLT seeding reverted): armeabi libgame
only-ref 266 → **244**, only-ours 348 → 355 (symdiff
614 → 599); armeabi libcocos only-ref 1,620 → 1,620,
only-ours 1,544 → 1,569 (symdiff 3,164 → 3,189).
Re-classification of libgame's 244 only-ref against the
reference `ax` dump: **CALL-from-both-fn 54 → 0** (the cap
bucket is gone — e.g. 0x6bfd0 is now listed by both sides),
**no-xref 20 → 0**, method.* only-ref 116 → **3**
(0x1264e0, 0x23d8a8, 0x23d8ec — residual, unexamined).
So both fixes worked exactly on their target buckets; the
remaining gap is the refonly clusters below. Cost: the cap
removal also recovers ~25 extra `.text` functions on
libcocos the reference never lists (large-function walks
finding targets past real ends), so libcocos symdiff got
slightly worse (+25). Net armeabi symdiff 3,778 → 3,788 —
essentially flat, but the composition improved (true
functions recovered, false-positive mix changed).

### 3. Vtable truncation cuts 20 true methods on libgame (phantom xrefs)

The 20 no-xref only-ref functions on armeabi libgame are all
`method.*` that were in our round-16 list (probe
`probe_libgame_vtable_truncation`: truncation cuts 49 methods
on libgame, including 18 of the 20). The reference has NO xref
to the break slots (checked via the `ax` dump: slot addresses
0x3930cc MenuGarageMain virtual_308, 0x3918cc EULADialog
virtual_308, 0x39f034 StageNorthpole virtual_556 — zero
incoming xrefs in the reference), so our `arm_xref_targets`
set contains PHANTOM xrefs the reference's `aar` never
records. A byte-pattern scan for branch encodings to those
slot addresses finds almost nothing (only one ARM `bleq` at
0x3103c4 → 0x39f034 in `.text`), so the phantoms come from
our scan decoding with a different sync/mode than the
reference's `aar` — i.e. from our hint-map divergence (16,533
extra aa-hints on libcocos). The truncation rule itself is the
reference's rule (`r_anal_vtable_parse_at`); the divergence is
in the xref set feeding it. Net effect of truncation stays
strongly positive (libcocos method.* only-ours 367 → 104 vs
20 true methods lost on libgame); a fix needs a cleaner xref
set (e.g. only xrefs whose source is below `.text`, where all
61 measured real slot xrefs on libcocos sit).

Fix tried in round 18 — xref source restriction: `Core::
arm_xref_targets` passes the minimum exec-section address as
`code_start` to `r2anal::arm_xref_targets`, which records
only branches sourced below `.text` (genuine slot xrefs all
come from the scan decoding the metadata region below `.text`
as code; no real instruction branches to data). Measured:
libgame cut 49 → **0** (all 20 true methods return, but the
~29 false ones return too; net libgame ≈ +9 symdiff),
libcocos cut stays **267**. Roughly neutral on libgame,
harmless on libcocos — kept.

Second fix tried and REVERTED — vtable-start break rule:
break a run before a slot that is itself the start of
another vtable (detectable by the header check at that
address), to reproduce the reference's DATA-xref truncation
without data refs. Measured: libgame cut 0 → 0, libcocos
267 → 267 — it never fires. Root cause, from dumping the
EULADialog group (0x391790–0x391a00): a secondary vtable's
header words (ott 0xfffffeec = −276, typeinfo 0x391940)
sit BETWEEN the primary and secondary slots and are not
code pointers, so the run already ends there and the
secondary is found as its own run start. The per-slot
header check and restart logic were removed; only the
`vtable_header` helper (run-start validation factored out)
is kept.

Note: the reference's slot xrefs are mostly DATA xrefs
(`0xf4cb0 > DATA:r-- > 0x3918f8 vtable.EULADialog.1`) to
secondary vtable starts — our scan cannot record DATA xrefs
(the disassembler exposes no op.val/ptr/disp). The ~29 false
methods on libgame are the residual of that gap; closing it
needs a data-reference pass over `.data.rel.ro`, not yet
tried.

### 4. Still open (after cap fix + xref restriction, measured)

Libgame only-ref 244 reclassified (reference `ax` dump):
- **180 XREF-from-refonly-fn** (159 pure + 21 mixed with
  nofunc): clusters of missing functions calling each other;
  the cluster ENTRY is still missing — the next lead is to
  find entries (sweep sync around a cluster entry, e.g.
  decode-stream comparison like the 0xeaebe8 lead on
  libcocos, or a JMP-only entry `aa` promotes).
- **85 XREF-from-nofunc** (64 pure + 21 mixed): CALL xrefs
  from code with no containing reference function — sweep
  targets our sweep misses (hint divergence) or the
  expansion misses.
- 0 CALL-from-both, 0 no-xref — both round-17 buckets closed.
- Libcocos only-ref `.text` still 45, `.plt` still 1,575 —
  the decoder/sync lead (0xeaebe8) and the PLT
  sweep-recursion rule are both still unsolved (see §1).
- arm64 fixtures (1,361 + 246) untouched this round.

Round-18 driver result (`target/r2diff-ref18`, finished):
**114 match, 6 mismatch/error** — but 4 of the 6 are
reference TIMEOUTs on `aaa;afl` (arm64 libUE4, arm64
libcocos, armeabi libUE4, armeabi libcocos), most likely
CPU-contention artifacts: the driver's reference runs
shared 1.5 CPUs with this round's release build, lib-test
runs and overlap runs. The 2 genuine mismatches are the
`aaa;afl` cases on arm64 libgame and armeabi libgame.
A clean re-run of the driver (nothing else running) is
needed before treating the timeout count as signal.

## Round 18 — benchmarks

- Pinned worktree `target/bench18` (detached HEAD 08b6232),
  release build 12m 20s with `CARGO_BUILD_JOBS=2`; 1
  pre-existing manifest warning (unused dep `sha2` in
  r2crypto) — present at HEAD, not introduced here. No Rust
  code changed by the benchmarks worker. Worktree removed
  after the tables were written; raw JSONs preserved in
  `docs/benchmarks/raw/` (`compare_round18.json`,
  `rerun18-aaa.json`, `rerun18-search.json`,
  `rerun18-shared.json`, `rerun18-verify.json`).
- Method: `scripts/compare_bench.py` from the worktree (so
  it benchmarks the worktree's `target/release`, never the
  main checkout's — the round-14 invalidation lesson).
  Launcher waited for 1-min load <= 1.5 (got 0.77) before
  starting; full compare ran 10:13–11:25 UTC. New rerun
  scripts saved (uncommitted): `scripts/rerun18_aaa.py`,
  `scripts/rerun18_search.py`, `scripts/rerun18_shared.py`
  — same pattern as round 17's, plus a shared-legs rerun
  (round 17 had no equivalent; this round's loaded shared
  legs were the most contaminated).
- Contamination this round was memory, not just CPU: 447
  MiB swapped at 10:20 UTC with two concurrent sibling
  reference `aaa` processes (1.0–1.5 GiB RSS each). Fast
  legs came back 3–9x inflated on both sides. The load
  guard (refuse above 2.0) only samples at script start,
  so a dip to 0.77 at launch did not protect the run —
  the round-17 two-part presentation (loaded compare kept
  visible, quiet rerun as headline) was used again.
- Headline (quiet rerun): 73.7x / 49.8x / 55.5x / 20.4x /
  >34.2x / >39.6x (libgame arm64 / libgame arm32 /
  libcocos arm64 / libcocos arm32 / libUE4 arm64 / libUE4
  arm32). Search clean: 6.0–8.6x, faster than round 17
  on all six fixtures.
- Real regression found, not hidden: arm32 `aaa` ~2.0–2.1x
  slower and 24–41% heavier in peak RSS at HEAD 08b6232
  vs 4831ae1 (round-17 quiet), on all three armeabi
  fixtures, confirmed by an independent re-measurement
  within 2–3% (libgame 1,681 ms / 20.9 MiB, libcocos
  11,291 ms / 132.3 MiB) and by the loaded compare
  agreeing in direction. Arm64 flat. Attributed to the
  round-17 analysis work (function-boundary tightening
  with walk-back) between the two HEADs; analysis worker
  owns the fix. Same change moves arm32 `afl` counts
  (libgame −107, libcocos −5,551, libUE4 +5,554) with
  mixed arbitration vs the reference: libgame arm32
  symdiff 473 -> 614 (regression — merges drop 124
  in-ref functions), libcocos arm32 symdiff 5,609 ->
  3,164 (improvement — 4,000 false positives removed vs
  1,583 in-ref lost), libUE4 arm32 unarbitrated locally
  (reference times out; only the GitHub artifact has it).
- Methodology discrepancy flagged, not resolved: the
  round-18 differential worker's rust `aaa;afl` differs
  from this round's pinned-HEAD outputs on libgame arm32
  (11,629 vs 11,600) and libcocos arm32 (64,506 vs
  60,043) because it runs the main checkout's
  `target/release/r2`, rebuilt 10:58 UTC mid-round from a
  tree with uncommitted round-18 analysis work. The main
  checkout tree was clean at round start and dirty by
  mid-round (other workers' uncommitted changes); the
  bench18 worktree was never touched by them. The
  coordinator should treat the differential worker's rust
  side on those two fixtures as a different code state.
- Watch item, not a claim: clean sha256-100MiB ours
  288.8 ms vs 208.5 ms round 17 (+38%) on an unchanged
  code path; reference moved the other way, so it reads
  as window variation — re-measure next round.
- The `afl` outputs were first written under the worktree
  scratch and would have died with its removal, so the
  worktree was rebuilt (3m 32s on a quiet box) and the
  `afl` check re-run with outputs preserved in main
  `target/scratch-afl18/` (next round's baseline, same
  layout as `scratch-afl17/`). The re-run reproduced the
  first run byte-for-byte on all six fixtures (same diff
  line counts vs round 17; libUE4 arm32 46,686 both
  times, no ±1 flip this time) and re-arbitrates to the
  same symdiffs (libgame arm32 473 -> 614, libcocos
  arm32 5,609 -> 3,164).


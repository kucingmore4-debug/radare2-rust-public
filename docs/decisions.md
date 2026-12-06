# Decisions

> Round 7–18 decisions are archived in [decisions-archive.md](decisions-archive.md).

## Toolchain

- Rust 1.100.1, pinned in `rust-toolchain.toml`. Edition 2024 for all
  crates. `rustfmt` and `clippy` components are part of the pinned
  toolchain.

## Workspace layout

- One Cargo workspace at the repo root, 16 member crates under `crates/`:
  `util`, `core`, `io`, `bin`, `arch`, `anal`, `esil`, `debug`, `search`,
  `hash`, `crypto`, `shell`, `ghidra`, `symbolic`, `ffi`, `cli`.
- Crate names use the `r2` prefix (`r2util`, `r2core`, ...); the CLI
  crate builds the `radare2`-equivalent binary and the companion tools.
- Shared versions, edition, and license are set in
  `[workspace.package]`; shared dependencies in `[workspace.dependencies]`.
- Release profile: LTO on, single codegen unit, stripped, `opt-level = 3`,
  `panic = "abort"`.

## Parsing and disassembly

- Binary parsing uses `goblin` 0.10 (ELF, PE, Mach-O, archive).
  Formats goblin does not cover get hand-written parsers in `crates/bin`.
- Disassembly uses `capstone` 0.13. Architectures capstone does not cover
  get hand-written decoders in `crates/arch`.
- No C code is vendored into the build; the only native dependency is
  capstone's bundled C library via its Rust bindings.

## License

- LGPL-3.0 for the whole repo. Full text in `LICENSE`. The workspace
  `Cargo.toml` declares `license = "LGPL-3.0"`, and `deny.toml` allows
  LGPL-3.0 along with MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, and
  Unicode-DFS-2016.

## Plugins

- Only two plugins ship: `ghidra` (decompiler, `crates/ghidra`) and
  `esilsolve` (symbolic execution over ESIL, `crates/symbolic`). No other
  plugin system is planned; additional architectures, formats, and IO
  backends are built into their crates.
- Attribution for third-party work lives in `NOTICE` at the repo root
  only, not in per-crate files.

## Style

- Comments are rare, short, and direct. No work-tracking labels in code
  or docs. Code is written from the format specifications and the
  behaviour the tests pin down, not by copying existing implementations.

## Core delegation

- `r2core` no longer parses, disassembles, hashes, searches, or encodes
  instructions itself. It delegates to `r2bin` (parsing), `r2arch`
  (disassembly, assembly), `r2hash` (hashing, entropy) and `r2search`
  (strings, byte patterns), and keeps only thin view types (`BinInfo`,
  `Section`, `Symbol`, `Insn`) with the field names the shell uses.
- The binary parser is authoritative for sections and symbols, so the
  session view reports every section header including the null header,
  and keeps unnamed symbols with a nonzero address (the section symbols
  for `.text` and `.data.rel.ro` on arm64 libgame.so). That fixed the
  earlier disagreement: 20 sections / 1277 symbols vs 21 / 1279.
- Session arch names stay as before (`x86` for both 32- and 64-bit
  x86, `arm64`, `ppc`, `riscv`), even though the binary parser names
  them differently, so existing output is unchanged.
- `Core` parses the whole file on open, not just the first 16 MiB:
  section headers and symbol tables can sit past the head of the file.
  Files over 512 MiB still parse from the first 16 MiB only.
- Disassembly stops at the first byte that does not decode and returns
  what decoded so far, instead of failing the whole block.
- The arch crate has no 16-bit x86 mode and no SystemZ target, so those
  two combinations now report unsupported instead of decoding.
- Assembly: label resolution and the `db` directive live in `r2core`;
  every instruction is encoded by the arch crate. Branch instructions
  use the short form when the target is in range, so label jumps now
  encode shorter than before. AArch64 assembly is supported through the
  same path. The `not`/`neg` encodings were corrected to `F7 /2,/3`;
  the old `FF` form decodes as `call`/`jmp`.
- Unused shared dependencies (`r2crypto`, `r2debug`,
  `r2esil`, `r2ghidra`, `r2symbolic`) were removed from
  `[workspace.dependencies]`; the crates stay workspace members and
  keep building and testing, they are just not shared dependencies
  until something depends on them. `r2anal` was added back as a shared
  dependency when the core session started using it for function
  analysis.

## Differential testing

- The reference used for comparison is version 6.2.7, installed at
  `~/workspace/reference/install/`. Its binaries carry no rpath, so
  every invocation needs `LD_LIBRARY_PATH` set to its `lib` directory.
- Out of scope for this rewrite: `r2pm`, `r2r`, `rafs2`, `rapatch2`,
  `rarun2`, `rasign2`, `ravc2`, `r2bb`, `blob`, `preload`. Only
  `r2ghidra` and `esilsolve` ship as plugins, and the nine named
  binaries are `r2`, `rabin2`, `rasm2`, `radiff2`, `rahash2`,
  `rafind2`, `ragg2`, `rax2`, `r2agent`. Out-of-scope items stay
  unchecked in `docs/parity.md`.
- ARM32 reports `bits 16` for these fixtures; the rewrite reports the
  file bitness (`32`). The reference default reflects its Thumb
  disassembly mode, not the file.
- Symbol names are shown truncated to 511 characters, matching the
  reference display limit for very long C++ names.
- ARM32 function symbols carry the Thumb mode in the low address bit;
  the session view clears it, so displayed addresses are the
  instruction addresses.
- ARM PLT stubs are 12 or 16 bytes depending on the binary; the stub
  size is derived from the `.plt` section size and the jump-slot
  relocation count, trying 12 first, then 16.
- The `rabin2 -I` output is a minimal field set (arch, bits, format,
  plus session fields). The reference reports many more fields
  (os, endian, canary, nx, pic, relro, stripped, compiler, and more)
  that the rewrite does not compute.
- Function analysis is a linear sweep over executable sections, not
  recursive descent: it finds call targets, prologues, and the code
  after unconditional terminators, then seeds extra starts from
  symbol-table function symbols, from direct call targets decoded
  in the other mode (Thumb call targets on ARM32 Thumb files), and
  from vtable entries. It finds most functions but also some that
  the reference does not list, and misses some the reference finds
  through deeper control-flow following. ARM32 disassembly defaults
  to Thumb (`asm.bits` 16 on open, matching the reference default),
  while analysis sweeps ARM32 in ARM mode, which finds more
  functions on these files than the Thumb sweep and uses half the
  memory. Sweep starts outside the swept section are dropped, since
  a below-base call target would otherwise steal the first chunk.
- Function names in listings are demangled C++ names (`cpp_demangle`
  0.6, with the `std::string` shorthand and the reference's spacing
  and flag-name sanitizing), controlled by `bin.demangle` (default
  true). Member functions take `method.` names
  (`method.[destructor.|constructor.|const.]<scope>.<method+args>`).
  The entry point is named `entry0`, `.init_array` targets
  `entry.initN` in file order, and vtable entries
  `method.<class>.virtual_<slot>` (with the secondary-vtable offset
  as `virtual_<offset>_<slot>`); a vtable entry that is also a direct
  call target keeps its sweep name. Destructors and constructors
  take `method.destructor.`/`method.constructor.` names. The
  `method.`-over-`sym.` choice for ordinary members was tested
  against discovery origin, dynamic-symbol membership, vtable
  membership, call-target status, binding, and method kind without
  finding a separating rule; `method.` is used for all members
  because it matches far more often overall (measured on the four
  game fixtures). Two demangling gaps remain: deeply nested
  `std::__function::__func<...>` template names, where the
  reference's form is shorter than any Itanium demangler output,
  and some virtual methods, where the reference keeps the full
  signature in parentheses instead of the sanitized form.
- On ARM32 the reference's vtable bytes are usable as stored, while
  on AArch64 they are zero in the file (relocated by the loader), so
  the vtable scan finds nothing there and the reference names no
  `virtual_` functions on AArch64 either.
- The ESIL virtual machine exists as a library crate but no `ae`
  commands are bound in the shell, so ESIL is not reachable from `r2`.
  Decompilation needs the `r2ghidra` plugin, which is not installed in
  the reference used for comparison either, so `pdg` is unavailable
  on both sides.

## Benches and fuzz

- Criterion benches live in `benches/` and are wired into their owning
  crates as `[[bench]]` targets with `harness = false`, using
  criterion 0.5.1. Each bench calls the owning crate's real API.
- Fuzz targets feed arbitrary bytes to `r2bin::parse`, which dispatches
  on magic; each target's seed corpus steers it at one format. Seeds
  are the minimal valid headers from the `r2bin` test suite.
- The differential harness cleans up after itself: fixture copies live
  in guard objects that remove their temp dir on drop, and
  `scripts/diff_test.sh` removes scratch dirs from earlier runs.


## Workspace-only runs (2026-12-03)

- Per the user's instruction, no work runs in /tmp. All runs, scratch
  fixture copies, differential/benchmark outputs, logs, and temp files
  stay in the workspace (under ~/workspace/radare2-rust/, e.g. target/).
  Scripts whose default is /tmp must be pointed at a workspace path.

## Strategy change: differential testing moves to GitHub (2026-12-04, round 18)

User order, overriding the round-18 brief's differential plan mid-round:
STOP running full local differential testing; test on GitHub instead.

- Why: the GitHub Differential workflow finishes all 120 cases in
  ~30 min. Locally the same run takes 1+ hour because the VM has
  only 1.5 shared CPUs, and the reference `aaa` on libUE4 often
  times out at the 600 s cap. Two local round-18 driver runs were
  killed by VM restarts (uptime reset to ~24 min both times) before
  finishing — the second one died partway through arm64 libcocos.
- What changed: NEVER run a full local differential again
  (`scripts/diff_ref.py` on all 6 fixtures). Locally, only quick /
  small partial tests when debugging something specific (single
  fixture, `--only` a case, or a targeted `aaa;afl` comparison).
- New source of truth: the GitHub Differential workflow result.
  Flow: push first, then wait for and read the workflow run
  (`gh run watch` / `gh run view`, repo
  kucingmore4-debug/radare2-rust, gh CLI logged in as
  kucingmore4-debug) and download the `differential-results`
  artifact — its `summary.tsv` is the authoritative result. The
  workflow fails by design while any case mismatches (fail-on-
  mismatch gate); that failure is expected, not a CI break. If a
  run fails for infra reasons (not the mismatch gate), re-trigger
  or investigate before concluding.
- Round 18 applied it: the local `target/r2diff-ref18c` partial
  run was abandoned (arm64 libUE4 complete, arm64 libcocos
  partial — kept as scratch, not cited). The round-18
  differential result comes from Differential run 47331864809
  on HEAD f91189d.
- This rule stands until the user says otherwise, in this round
  and all following rounds. The standing autonomous order
  (round after round until 100%, never ask) is unchanged.

## Round 19 — analysis (2026-12-04)

- Baseline (fresh HEAD binary vs saved ref16 afl): symdiff **5,395**,
  matching the GitHub round-18 result exactly, so this is the true
  HEAD baseline (arm64 libgame 246, armeabi libgame 599, arm64
  libcocos 1,361, armeabi libcocos 3,189).
- **DATA mechanism cracked.** A reference stage experiment
  (`aa`→`aac`→`aar`→`avrr`→`aavq` on armeabi libgame:
  3,184 → 7,395 → 7,395 → 7,395 → 7,395 vs full `aaa` 11,518)
  proves: `aar` creates zero functions; the 53 `aa`-stage only-ref
  marks (incl. all DATA marks like 0xaf418) come from `af` itself;
  142 come from `aac`; 49 only in full `aaa` (3 `method.*` from
  `af @@ method.*`, 43 `fcn.*` from `aaef` emulation — `anal.emu`
  defaults true). The exact rule, read from the reference source
  and verified with single-`af` probes: during `af`, each `ldr`
  records an ICOD xref to its pool value (`fcn.c:1930`); after the
  function is analyzed, `r_anal_analyze_fcn_refs` follows ICOD
  refs whose target passes `r_anal_data_type` — first instruction
  size > 2 AND PUSH, RET, or prelude. Verified: `af @ entry.init343`
  creates 0xaf418 (ARM `pop {r2,r3,r4,pc}`), while `af @ 0x30b200`
  does not create 0x76970 although its ICOD xref is recorded. Both
  pool values are Thumb PIC deltas, not absolute addresses.
- Tried and reverted, with proof: (1) **ungated `aarr` port** (pool
  values + 10-valid-decode gate + second expansion): libgame
  only-ours 355 → 10,066, symdiff 599 → 10,238 — wrong premise,
  `aaa` never runs `aarr`; (2) **gated ICOD follow**
  (`arm_literal_pool_value` + `arm_icod_gate` + second expansion
  from gated targets, `.init_array` seeded first): libgame
  only-ours 355 → 468 (+113), only-ref 244 → 200 (−44 recovered),
  symdiff 599 → 668 — the gate passes epilogue `pop {..., pc}`
  inside real functions (108/113 extras are contained in a ref
  function); the reference's remaining discriminator is its
  existing-function check, which needs **tight measured extents** —
  ours are loose next-address spans (113/113 extras AND 44/44
  recovered are contained in our baseline functions, so that
  filter kills everything); (3) **branch-target stop in the
  post-terminator lookahead**: arm64 libcocos symdiff 1,361 →
  3,015 — it blocks the primary discovery mechanism (after a
  `ret`/`b` the next genuine function is routinely preceded by a
  branch target); the reference's recursive descent knows the
  current function's extent, the linear sweep does not.
- Top leads for round 20 (full list in `docs/round19/analysis.md`
  §8): tight function extents, then re-apply the gated ICOD
  follow (expected ~44 recovered on libgame at ~0 extras);
  `aac` stage: 142 libgame marks (notably the 0x1c332e mode-mixed
  dispatch region); `aaef` emulation: ~43 full-only `fcn.*`
  (emulate only the `add`-PIC and switch-table owners first);
  re-apply the `pop.w`/`push.w` classifier fix as its own
  measured item; vtable `std::__func` run-start offset; arm64
  contained-starts via real containment (not the reverted
  lookahead stop); PLT hint generation still unsolved (do not
  retry round-18 seeds); never re-implement the `aarr`/ungated
  DATA pass.
- No code changes from analysis this round; notes in
  `docs/round19/analysis.md`. A sibling overwrite removed the
  lookahead-stop edit mid-round (benchmarks landing touched the
  same file); the revert was verified from a clean rebuild.

## Round 19 — parity (2026-12-04)

- **233/558 → 237/558 (+4)**: `bin_mclf`, `bin_gns1`, `bin_ftab`,
  `bin_rel`. Differential probe **64/64** checks passed
  (`docs/round19/diff_probe.py`, output in
  `docs/round19/diff_probe.out`); lib tests 402 → 403.
- `ftab` has **no live reference support** — the installed 6.2.7
  never registered `bin_ftab` (`libr/config.h` lists gns1/mclf
  but no ftab; `rabin2 -L` shows only the `xtr .ftab`
  extractor; the reference opens FTAB files as format `null`).
  Verified instead by repo tests transcribed line-by-line from
  `bin_ftab.c`.
- Known gaps: rel `.rel` filename gate dropped (parser has no
  filename; header validation stands in, MSX precedent); rel
  relocs are computed but not applied to loaded bytes (no IO
  overlay); `rabin2 -R` doesn't exist yet in our CLI so REL
  relocs are verified via the repo test + reference `-R`; mclf
  import ordinals not shown; section `add`/arch hints not
  carried in the model.
- Deferred with reasons: `bin_dis` (needs the Dis VM decoder),
  all xtr plugins (need an xtr framework first). Next
  candidates are the unassessed larger formats (`dex`, `wasm`,
  `dyldcache`, `xnu_kernelcache`, `omf`, `pef`, `le`, `java`).

## Round 19 — benchmarks (2026-12-04)

- Correction to the record: the walk-back/prologue tightening
  (780b97e) predates 4831ae1, so it is **not** the delta. The only
  analysis change between round 16 and the regression measurement
  is e6590e4, which added two new `aaa` stages (`arm_aa_hints`
  worklist, `arm_xref_targets` full linear decode) and changed
  the sweep to ranged hints.
- Profile (`R2_ANAL_TIMING=1`): `arm_xref_targets` was the single
  biggest stage (38% of `aaa` on libgame, 33% on libcocos) — it
  linearly decoded the WHOLE executable LOAD segment with one
  capstone `disasm_iter` call per instruction, but only records
  branches sourced below `.text`; everything past `.text` was
  decoded and thrown away. It also copied the whole file
  (`all.to_vec()`, 74 MiB on libUE4), which drove the +24–41%
  RSS rise.
- Fix landed: `arm_xref_targets` clamps each segment's scan to
  `code_start` (+16-byte overhang so an instruction straddling
  `.text` keeps its full decode window) and borrows the file
  slice instead of copying it (recorded set provably identical);
  `arm_walk` creates only the disassembler the walk uses (was:
  both ARM and Thumb handles per call, one thrown away) and uses
  `HashSet` instead of `BTreeSet` for the membership-only
  `walked`/`seen` sets. Proof: `aaa; afl` with the fixed binary
  is **byte-identical to the clean ca6b67b binary on all six
  fixtures**. Xref stage fell 35× on libgame (2,007 → 57 ms)
  and 3.5× on libcocos (9,712 → 2,795 ms) with identical target
  counts. Same-window A/B (`docs/benchmarks/raw/ab19-aaa.json`):
  libgame arm32 868 → 1,179 ms (+36%, was +114%), libcocos arm32
  5,717 → 9,668 ms (+69%, was +98%), **libUE4 arm32 fully
  recovered** 8,829 → 8,974 ms (+2%, was +80%), arm64 control
  flat (+4%). **Peak RSS fully recovered everywhere** (within 2%
  of round-16 values: 17.4 / 103.3 / 98.8 MiB). Remaining
  libcocos gap is the two new round-17 decode passes themselves
  (`arm_aa_hints` 1,659 ms + `arm_xref_targets` 2,795 ms).
- **sha256 watch item CLOSED — was load noise.** Two 5-run
  blocks in a quiet window: ours 221.5 / 220.2 ms (452/454
  MiB/s), ref 1,286.6 / 1,297.5 ms. Back at round-17 level
  (208.5 ms); round 18's 288.8 ms (+38%) does not reproduce on
  the unchanged code path. md5 flat (437.9 ms).
- Six-fixture headline re-measured
  (`docs/benchmarks/raw/compare_round19.json`): `aaa` **78.2x /
  68.2x / 49.3x / 24.4x / >32.8x / >69.5x** (round 18: 73.7x /
  49.8x / 55.5x / 20.4x / >34.2x / >39.6x); all three arm32
  speedups up. Caveat: the run was split by a VM restart — the
  two libgame legs ran pre-restart under load (libgame arm32
  ours reads 1,638 ms vs the A/B's clean 1,179 ms). Reference
  single-runs swing ±30% between rounds — cite the A/B and RSS
  figures, not the headline ratios, for verdicts.
- Open for round 20: **bulk decode for `arm_walk` / the xref
  scan** (the remaining +69% on libcocos): a `cs_disasm` bulk
  pass per hint-stable run could cut both ~3–5×, but must
  reproduce the per-instruction semantics exactly (mode flips,
  codealign trap, ILL step-4, Thumb 32-bit at chunk ends) and
  prove `afl` byte-identity on all six fixtures before landing.
  Deliberately not attempted this round — a bigger, riskier
  rewrite than the provably-safe fixes above. Benchmark
  worktrees removed after landing.

## Round 19 — CI (2026-12-04)

- CI run 47352342895 on `e72be4d`: **7/7 green**. Differential
  run 47352342726: failure by design; official verdict 114/120
  (see "Round 19 — differential" below). Local `cargo deny
  check` exit 0, `cargo audit` exit 0 (0 vulnerabilities, 154
  locked crates, same 2 allowed warnings as round 18).
- One comment-only fix: `differential.yml` header claimed one
  run is "~1-1.5 h of runner time" — stale; recent runs are
  30–45 min (47331864809: 45m20s, 47311373757: 30m31s). Updated
  with the run ids as evidence; YAML re-validated.
- Watch item: `linux-riscv64` still builds via `cross` 0.2.5
  while linux-aarch64/armv7 moved to plain cargo + apt cross gcc
  after the GLIBC_2.25 build-script failure (run 47303136278).
  It passed 7/7 on this HEAD, so no change was made, but it
  carries the same latent cold-cache risk — if it ever fails
  with exit 127 in the curve25519-dalek build script, move it
  to the `apt_cross` pattern (`gcc-riscv64-linux-gnu`) like the
  ARM jobs. Cosmetic only, left alone: `continue-on-error:
  ${{ matrix.allow_failure || false }}` is dead (no matrix entry
  defines `allow_failure`) but harmless.

## Round 19 — differential (2026-12-04)

- GitHub Differential run **47352342726** on `e72be4d` (the
  source of truth): **114 match, 5 mismatch, 1 ref-error** of
  120. Mismatches: the 4 game-fixture `aaa;afl` cases plus
  armeabi libUE4 `aaa;afl` (the reference finished this time
  and mismatched, instead of timing out — same pattern as the
  round-16 GitHub run 47267491750). Ref-error: arm64 libUE4
  `aaa;afl` (reference timeout at the 600 s case cap).
  Symdiff computed from the run's artifact afl outputs
  (same method as round 15): **5,395, exactly flat vs round
  18** (arm64 libgame 246, armeabi libgame 599, arm64 libcocos
  1,361, armeabi libcocos 3,189; per-fixture numbers identical
  to the round-18 artifact). The benchmarks fix preserved `afl`
  output exactly, as proven locally before the push.

## Round 20 — CI (2026-12-04)

- Workflow review, no changes made. Both workflows re-validated
  as YAML; action majors re-verified current (Dec 2026):
  `actions/checkout@v7` (v7.0.1 latest, no v8 exists),
  `actions/upload-artifact@v7` (v7.0.2 latest),
  `Swatinem/rust-cache@v2` (v2.9.3),
  `dtolnay/rust-toolchain@master` and
  `taiki-e/install-action@{cross,cargo-audit,cargo-deny}`
  unchanged (composite actions, no Node runtime). Matrix stays
  7 jobs Linux + Android; BSD/macOS/Windows stay skipped.
  Timeouts (60 min CI jobs, 240 min Differential), `--locked`
  gates, audit/deny steps, and the concurrency
  cancel-in-progress groups are all sane as-is.
- Local baseline at HEAD ad50c8e (before the round-20 push):
  `cargo fmt --check` clean; `cargo clippy --workspace
  --all-targets` 0 warnings; `cargo deny check` exit 0
  (advisories, bans, licenses, sources all ok);
  `cargo audit` exit 0, 0 vulnerabilities, same 2 allowed
  warnings as round 19 (block-cipher 0.8.0 unmaintained,
  pin-project-lite 0.2.18 yanked). No Rust code or
  dependencies were touched, so no workflow edit was needed
  to re-verify them against.
- Watch item, `linux-riscv64` still on `cross` 0.2.5: LEFT
  ALONE again, no concrete defect found. Refined evidence
  from the last green run's log (47352342895, job
  145107761560, saved in `target/ci-round20/`):
  the job recompiled 66 lib crates but NOT any build script
  — `curve25519-dalek` and `capstone-sys` each show a
  single `Compiling` line, so their build-script outputs
  were cache-fresh and the cold-cache GLIBC failure mode
  (exit 127, proven on the ARM jobs in run 47303136278)
  was NOT exercised for riscv64. The latent risk is
  therefore still untested, not disproven. Trigger and fix
  stay as round 19 recorded: if it ever fails with exit 127
  in the curve25519-dalek build script, move it to the
  `apt_cross` pattern (`gcc-riscv64-linux-gnu`, confirmed
  available on the Ubuntu 24.04 runner as 4:13.2.0-7ubuntu1).
  No container runtime exists on this VM (no docker/podman),
  so the cross build cannot be reproduced locally.
- Cosmetic, left alone: `continue-on-error:
  ${{ matrix.allow_failure || false }}` is still dead (no
  matrix entry defines `allow_failure`) but harmless.
- Runs on HEAD ad50c8e (round-19 docs push, 14:56 UTC):
  CI 47359223069 completed success 7/7 (6m25s) and
  Differential 47359223094 completed failure by design
  (45m3s): 114 match, 4 mismatch, 2 ref-error — the same
  shape as round 19, both ref-errors the libUE4 `aaa;afl`
  reference timeouts. Both finished before the round-20
  push, so no concurrency cancellation happened.
- Round-20 runs on HEAD 197a64c (4 commits, pushed
  16:25 UTC):
  - CI run 47375781904: **7/7 green** (5m25s).
    linux-x86_64, linux-aarch64, linux-armv7,
    linux-riscv64, android-aarch64, android-armv7,
    android-x86_64 — all success. No CI action needed.
  - Differential run 47375781946: failure by design
    (43m38s), official verdict **114 match, 4 mismatch,
    2 ref-error** of 120, from the run's
    `differential-results/summary.tsv` artifact (saved
    under `target/ci-round20/diff-197a64c/`).
    Mismatches, all `r2 aaa;afl` on the game fixtures:
    arm64 libcocos, arm64 libgame, armeabi libcocos,
    armeabi libgame. Ref-errors, both `r2 aaa;afl`:
    arm64 libUE4 and armeabi libUE4 (reference timeout
    at the 600 s case cap). Symdiff from the artifact's
    afl outputs (`target/symdiff20.py`, same method as
    round 15/19): **5,395 — exactly flat vs round 19**
    (arm64 libgame 246, armeabi libgame 599, arm64
    libcocos 1,361, armeabi libcocos 3,189). The
    summary.tsv word counts moved slightly underneath
    (armeabi libcocos only-rust 6,393 -> 6,227, armeabi
    libgame 1,587 -> 1,632) with no symdiff change.

## Round 20 — parity (2026-12-04)

- Landed three bin formats, parity 237 → 240/558 (binary
  formats 58 → 61/95): `omf`, `le`, `pef`. Differential
  probe `docs/round20/diff_probe.py` **61/61** (OMF 20/20,
  LE 30/30, PEF 11/11) vs reference 6.2.7 rabin2; repo tests
  `round20_omf_matches_reference`,
  `round20_le_matches_reference`,
  `round20_pef_matches_reference` plus pidata-unpacker and
  reloc-VM unit tests. Fixtures in `tests/fixtures/parity20/`
  (6 files, synthetic, generated by
  `docs/round20/gen_fixtures.py`). Details in
  `docs/round20/parity.md`.
- Decisions: `EntryKind::Main` added ("main") so PEF's main
  entry sorts with initfini entries, matching the
  reference's empty `-e -j` `entries` list; `info.entry` is
  0 for PEF for the same reason. `fill_entries` excludes
  `Pef` (empty entries list when no entry pointer is valid),
  like `Omf`. PEF/LE dispatch falls through on truncated
  headers instead of erroring. LE port stops the
  entry-bundle walk on a failed/unknown entry instead of
  reproducing the reference's infinite loop (deliberate).
- Known divergences (probe records them, not failures): LE
  reference has no bintype at all, ours reports "le"; PEF
  reference bintype is "cfm" (rclass), ours "pef". Model
  gaps: no shared bit in `Perm` (PEF `share != 1` dropped);
  pidata `malloc://` backing fd not modelled; our `rabin2`
  has no `-R`, so relocs are asserted by repo tests only.
- Deferred with reasons: `bin_dis`/xtr still blocked (no
  Dis VM decoder / xtr framework). `wasm` scoped, not
  attempted — needs a near-complete port of `wasm.c`
  (LEB128 readers, 13 section parsers incl. GC composite
  types, custom name maps) plus `bin_wasm.c` symbol
  synthesis and a new `Arch::Wasm`; too big to verify in
  this round. `dex` (2518 + 521 lines), `dyldcache`
  (1726), `xnu_kernelcache` (3264), `java` (7804) assessed
  too large for one round. Next candidates: `wasm`, then
  `dex`.
- Process note: a sibling worker's half-landed `r2core`
  edit broke `cargo test -p r2bin` (dev-deps include
  `r2core`) mid-round; the round-20 tests were run after
  it landed. No files outside the parity worker's scope
  were touched by this worker.

## Round 20 — analysis

Tight measured function extents (ARM 32-bit) LANDED; gated ICOD follow
TRIED FOUR WAYS, ALL NET-NEGATIVE, REVERTED. Full record:
`docs/round20/analysis.md`.

- Extents: `ArmWalk.intervals` (merged decoded-instruction ranges),
  `Function.extents` (`#[serde(skip)]`), `store_walk_extents` /
  `truncate_extents` (resize at next function start), size tail uses
  `min(max_end, next) - addr` when extents exist. Classifier fix
  re-applied as its own item: `pop.w`/`push.w` classified
  (`insn.rs`, `prologue_flags` strips `.w`). Regression tests added
  in `crates/anal` and `crates/arch`.
- Measured vs saved ref16 afl, all 4 game fixtures: symdiff
  UNCHANGED at 5,395 (246 / 599 / 1,361 / 3,189) — extents change no
  address, only sizes. Size agreement: armeabi libgame 40% → 72%,
  armeabi libcocos 34% → 56%; arm64 unchanged (ARM-32-only work).
- ICOD rules on armeabi libgame (baseline 599): full containment 602
  (8 recovered, 11 added); inner-only 649 (55 / 105); block-start 649
  (50 / 100); block-start + mid-interval 612 (25 / 38). None beats
  baseline, so the pass was reverted entirely
  (`arm_icod_follow` / `arm_icod_candidates` / `hint_mode_at` /
  `expand_arm_calls_from` removed; `expand_arm_calls_inner`
  restored). The revert was verified by re-measuring all 4 fixtures.
- Kept as tested library surface: literal-pool encodings
  (`arm_literal_pool_addr`), pool-ref collection, and `arm_icod_gate`
  (faithful port of `r_anal_data_type`, now returning `Some(size)`).
- Reference findings: gate mode = ranged hint at the target;
  containment is block-level; mid-block targets are followed via
  block split + slow-path takeover + error-path registration
  (0xb5820, 0xaf418 — scan fails yet the function registers);
  0x76970's follow never runs at all (no scan attempt in the debug
  log) although its ICOD xref exists, its op is `ret` size 4, and its
  hint is ARM — the open question for any future ICOD attempt.
- Do not retry: the four ICOD rules above, ungated `aarr`, the
  lookahead stop, PLT seeding. Next leads: the 0x76970 question,
  libcocos `.plt` (1,575 only-ref, via unsolved `aac` rule), `aac`
  142 libgame only-ref, `aaef` 43–46 `fcn.*`, vtable
  `std::__func` offset, armeabi libUE4 flip (GitHub-only).

## Round 20 — benchmarks (2026-12-04)

Verdict: LAND the bulk decode. It is semantics-proven identical
(`afl` byte-identity vs the per-instruction twin on all six
fixtures) and gives a modest, consistent win on the two big arm32
fixtures (~−6% libcocos, ~−10% libUE4 in the clean A/B rounds),
RSS flat, no fixture materially slower beyond the noise floor.
The round-19 hope of recovering the +69% libcocos gap is NOT met
— the remaining cost is raw capstone C decode, and there is no
further usage-level win in the decode path.

### What was built

- `crates/arch/src/disasm.rs`: `FlowInsn` (address, size, CF-only
  `ty` collapsed to Call/Jcc/Jmp/Ret/Invalid/Load/Other,
  `branch_target`, `mode_switch`, `conditional`), fast constructor
  `flow_from_capstone` (reuses `strip_arm_condition` exactly, skips
  operand allocation and prologue matching, parses operands only for
  control-flow instructions), `flow_classify` /
  `flow_classify_lowered` mirroring `classify_with_operands` on the
  preserved classes, `Disassembler::disassemble_one_flow` and
  `Disassembler::stream_flow` -> `FlowStream` (one `cs_disasm_iter`
  per linear run, pulled lazily; `addr()` gives the resume address).
  MIPS/SPARC/S390 take the exact slow path (`flow_from_short`).
  `Load` is preserved because the sibling's `arm_walk` gates
  literal-pool refs on `InsnType::Load`.
- `crates/anal/src/lib.rs`: `FlowCursor` (holds disassembler,
  bytes, base, optional stream, `at`); converted the three decode
  sites (`arm_walk`, `arm_xref_targets`, `arm_calls_mode_aware`).
  All other walk logic unchanged (valid flag, codealign trap, step
  rules, worklist, seen/walked sets, branch-target recording).
  `arm_icod_gate` still uses full `disassemble_one_short`
  (needs Push/prologue); `disassemble_tolerant_short` (arm64)
  untouched.
- Design NOT taken: `disasm_all` (no measured advantage; stops at
  first failure per chunk; transient Vec cost) and handle reuse
  (handle creation ~0.1 µs — never the bottleneck). IT-block state
  lives in the same capstone handle as before, so it evolves
  identically (round-16 finding); decode order is identical by
  construction (cursor pulls lazily, one instruction per walk step;
  stream dropped/reopened on jumps, mode flips, failure steps).

### Micro-profile (why the win is small)

- `Disassembler::new` ~0.1 µs — handle creation is NOT the
  bottleneck. Raw capstone decode dominates (~1.2 µs/insn loaded;
  quieter run 1.9–2.6M insn/s Thumb). Per-instruction `disasm_iter`
  creation (`cs_malloc` per call) + `ShortInsn` conversion (one
  `String` alloc per instruction in `normalize_operands`, plus
  classify/prologue string work) costs ~15–40% on top of raw decode.
- Quiet-window comparison (load ~1.0, 4 MiB slice of armeabi
  libcocos, 2,063,133 Thumb / 956,567 ARM insns): Thumb per-insn
  short 1.069 s -> per-insn flow 0.924 s (−13.6%) -> stream flow
  0.795 s (−25.6% vs short); ARM per-insn short 0.722 s -> flow
  0.748 s (+3.7%, noise) -> stream 0.710 s (−1.6%, noise-level; ARM
  slice had 92,009 failures, each forcing a stream restart).
  Conclusion: round 19's hoped 3–5x is not achievable via iterator
  reuse — C decode dominates; realistic win ~10–25% on decode stages.
- Stage profile (`R2_ANAL_TIMING=1`, temporary env-gated hook in
  `crates/core/src/core.rs`, REMOVED before finishing) on libcocos
  arm32, load ~1.9 (total 16.6 s load-inflated vs round-19 clean
  9.6 s; ratios are the signal): `arm_aa_hints` 5.54 s (33%),
  `arm_xref_targets` 4.11 s (25%), `arm_sweep` 1.53 s (9%),
  `expand_arm_calls` 1.52 s (9%), `arm_mode_hints` 0.26 s,
  `name_vtables` 0.40 s; ~3.3 s unaccounted
  (naming/PLT seed/drop-shadowed/size estimation). Decode stages
  ≈ 76% of `aaa`.

### `afl` proof

- Binaries: pinned worktrees under `target/` — `target/bench20-base`
  (clean ad50c8e), `target/bench20-new` (bulk), `target/bench20-perinsn`
  (per-instruction twin: same tree, three decode sites reverted to
  `disassemble_one_short`). Both proof worktrees are ad50c8e plus the
  current tree's `crates/arch` + `crates/anal`, so they carry the
  sibling's `pop.w` fix and `ArmWalk` work but NOT the sibling's
  `core.rs` extents/ICOD work (clean ad50c8e `core.rs`).
- bulk vs perinsn twin: IDENTICAL (`diff -r` clean) on all six
  fixtures. Per-fixture sizes identical (334,458 / 11,289,216 /
  4,138,871 / 583,919 / 9,897,268 / 1,488,127 B).
- bulk vs HEAD base: 5 of 6 byte-identical. Only armeabi libUE4
  differs (46,698 -> 46,606 functions, 238 diff lines) — the
  sibling's `pop.w` classifier fix, present identically in both
  proof binaries, NOT the bulk decode: blocks now end at
  `pop.w {pc}` instead of falling through, functions merge at real
  returns (0x0244df10 0x242 -> 0x260 absorbing 0x0244e152;
  0x0250c314 0xe8 -> 0x2a8; 0x02648a24 0x3de -> 0xacc).
- Unit tests added in `crates/arch/src/disasm.rs`:
  `flow_matches_short_on_tricky_bytes` and
  `flow_stream_matches_per_instruction` (see docs/benchmarks.md
  round-20 section for the case lists). Both pass.

### A/B (same window, `scripts/ab20_aaa.py`, hyperfine mean of 3, 2 interleaved rounds)

Raw: `docs/benchmarks/raw/ab20-aaa.json`. Load 1.25–2.27.
Means of two rounds: libgame arm32 perinsn 1,754 ms -> bulk
2,078 ms (+19%); libcocos arm32 13,170 -> 9,623 ms (−27%);
libUE4 arm32 9,745 -> 8,821 ms (−10%); arm64 libgame control
1,590 -> 1,453 ms (−9%). RSS flat everywhere (≤0.1 MiB).
Per-round deltas: libgame +30%/+12%, libcocos −40%/−6%,
libUE4 −12%/−7%, arm64 −6%/−11%. The arm64 control does not
touch any changed path, so its −9% mean IS the noise floor for
small fixtures in this window; the libgame mean is
noise-dominated (perinsn itself swung 1,225 -> 2,282 ms between
rounds) and the libcocos mean is pulled by an inflated round-1
perinsn leg (16,079 vs 10,261 ms). Defensible verdict: ~−6%
libcocos, ~−10% libUE4 (round-2 deltas, the clean rounds).
Bulk is also more load-resilient: libcocos rounds agree within
0.6% (9,595/9,652 ms) vs perinsn swinging 56%.

### Headline vs reference (`scripts/rerun20_aaa.py`)

Raw: `docs/benchmarks/raw/compare_round20.json`. Ours (bulk):
arm64 libgame 1,544.8 ms / 37.4 MiB (ref 135.7 s, 87.8x);
arm32 libgame 1,566.0 / 17.3 (ref 96.8 s, 61.8x); arm64
libcocos 7,001.0 / 158.6 (ref 395.7 s, 56.5x); arm32 libcocos
9,532.4 / 103.2 (ref 332.0 s, 34.8x); arm64 libUE4 26,422.3 /
386.8 (ref timeout >600 s, >22.7x); arm32 libUE4 12,482.6 /
98.6 (ref timeout, >48.1x). Caveats: libUE4 ours legs ran at
load 3.06–3.07 and read high vs the A/B (arm32 12,483 vs 8,821
ms) — not a regression; the libcocos arm32 ratio jump
(24.4x -> 34.8x) is mostly reference swing (231.2 s -> 332.0 s
single-run), not our win (ours 9,532 vs 9,483 ms round 19).
Full tables and caveats in docs/benchmarks.md round-20 section.

### Shared-tree caveats (for the coordinator)

- The task statement said HEAD ad50c8e, tree clean; the tree was
  SHARED with concurrent round-20 siblings and was not clean.
  My files: `crates/arch/src/disasm.rs`, `crates/arch/src/insn.rs`
  (only `mentions_pc` -> `pub(crate)`; the `pop.w`/`push.w` arms
  are the sibling's), `crates/arch/src/lib.rs` (export
  FlowInsn/FlowStream), `crates/anal/src/lib.rs` (FlowCursor + 3
  conversions; the rest of the file's round-20 changes are the
  sibling's: `ArmWalk` struct, `arm_expand_calls_full`,
  `arm_literal_pool_addr`, `arm_icod_gate`, `pop.w` fix),
  `scripts/afl20.py`, `scripts/ab20_aaa.py`,
  `scripts/rerun20_aaa.py`, `docs/benchmarks.md` (round-20
  section), this section. Do not touch the siblings' files:
  `crates/bin/src/parse.rs`, `crates/bin/src/types.rs`,
  `crates/core/src/bin.rs`, `docs/parity.md`,
  `docs/round20/`, `tests/fixtures/parity20/`.
- The temporary `R2_ANAL_TIMING` hook in `crates/core/src/core.rs`
  was REMOVED (verified: no `stage!`/`R2_ANAL_TIMING`/`t_stages`
  left; remaining core.rs diff is the sibling's extents/ICOD work).
- `flow_classify` is a manual mirror of `classify_with_operands`:
  a future classifier change can silently diverge it. This round
  caught exactly that (sibling's `pop.w` arm had to be mirrored
  before `walk_measures_tight_extents_through_wide_return`
  passed). The `flow_matches_short` test and the `afl` proof are
  the backstops.
- The clippy fix applied after the A/B and headline runs
  (`FlowCursor::decode_at`, `is_some()` + `unwrap()` -> `if let`
  chain) is a pure refactor of the same condition — same boolean,
  no behavior change — but the proof binaries predate it by that
  one line. The GitHub differential is the verdict for the merged
  tree, as every round.
- Gates at finish: `cargo test --workspace --lib` 416 passed,
  0 failed (16 crates); `cargo fmt --check` clean (whole tree);
  `cargo clippy --workspace --all-targets` 0 warnings (one warning
  in my `FlowCursor` fixed with the `if let` chain above).
  Everything left UNCOMMITTED. Worktrees `target/bench20-base`,
  `target/bench20-new`, `target/bench20-perinsn` left in place for
  the coordinator (round 19 removed its worktrees after landing;
  leaving the decision here since the tree is shared).
- Two runtime restarts interrupted this worker (A/B attempt 1 at
  ~23 s, headline attempt 1 at ~53 s); both were re-run from scratch
  after verifying no partial output existed. No full local
  differential was run, per the standing rule.

## Round 21 — CI (2026-12-05)

- Watch item CLOSED: `linux-riscv64` migrated off `cross` 0.2.5 to
  the proven `apt_cross` pattern (round 17 ARM fix): matrix entry
  gained `apt_cross: true`, `gcc_prefix: riscv64-linux-gnu`,
  `apt_pkg: gcc-riscv64-linux-gnu`. No new build branch — the
  generic `apt_cross` branch derives the env vars from target /
  gcc_prefix. `cross` is now installed for no Linux job (remains
  only for android-armv7). Matrix stays 7 jobs; BSD/macOS/Windows
  stay skipped. Done pre-emptively, not on failure: the job never
  failed, but round 20 proved its cold-cache GLIBC risk was
  untested, not disproven (run 47352342895: build scripts never
  re-run cold), and the failure mode is proven on the ARM jobs
  (run 47303136278, exit 127, GLIBC_2.25).
- Verified locally before pushing: full release build for
  `riscv64gc-unknown-linux-gnu` with the exact workflow env vars —
  exit 0 in 8m 32s; `target/.../release/r2` confirmed as a real
  RISC-V ELF. `gcc-riscv64-linux-gnu` 13.3.0 installed locally via
  apt for the check. Hosted CI run on the pushed commit is the
  final verdict (only the runner exercises the real apt step and
  a cold cache).
- Known asymmetry, harmless: `gcc-riscv64-linux-gnu` ships no
  `g++`, so `CXX_riscv64gc_unknown_linux_gnu` points at a missing
  binary — exactly as for aarch64/armv7, which went green. The
  tree compiles no C++ (no build.rs anywhere), so it is never
  invoked. If a C++ dep ever appears, add the `g++-*-linux-gnu`
  packages to `apt_pkg` for all three `apt_cross` jobs.
- Local gates: `cargo deny check` exit 0, `cargo audit` exit 0 (0
  vulnerabilities, 154 crates, same 2 allowed warnings as round
  18). Both workflow YAMLs re-validated. Action majors re-verified
  current: checkout@v7 (v7.0.1), upload-artifact@v7 (v7.0.2),
  rust-cache@v2 (v2.9.3), dtolnay/rust-toolchain@master,
  taiki-e/install-action unchanged. `differential.yml` untouched.
  Cosmetic dead `continue-on-error: ${{ matrix.allow_failure ||
  false }}` left alone.
- Runs on HEAD 450ce16: CI 47384445890 **7/7 green** (note
  linux-armv7 17m25s vs usual ~3m — slow but green, inside the
  60-min timeout, likely cold cache; watch only). Differential
  47384445929 still running at time of writing (~27 min in).
- Coordinator notes: only `.github/workflows/ci.yml` changed,
  left UNCOMMITTED, nothing pushed. `cargo fmt --check` is
  currently dirty in `crates/bin/src/parse.rs` — the parity
  sibling's uncommitted work, not CI's; do not push until fmt is
  clean again. No full local differential run, per the standing
  rule; nothing in /tmp; reference checkout untouched. Full
  findings in `docs/round21/ci.md`.

### Round 21 — analysis (0x76970 solved; gated ICOD follow landed)

- **The 0x76970 mystery is solved.** The reference never follows
  0x76970's ICOD ref because its referrer `af @0x30b200` FAILS
  analysis (back-edge revisit at 0x30b212, `anal.recont` defaults
  false), and `r_anal_analyze_fcn_refs` (`libr/core/canal.c:498`)
  only follows refs after a completed analysis — on the error path
  only when `anal.brokenrefs` is true (default false). Proof:
  `e anal.brokenrefs=true; af @0x30b200` DOES create
  `fcn.00076970`. The data-type gate would pass (`pop {…,pc}`,
  size 4, type `ret`); the follow simply never runs. The debug-log
  "failed function" set is useless as a discriminator
  (11,489/11,518 ref functions logged a failure, including
  proven-followed ones), and all 44 recovered targets have xrefs
  while none of the 113 added do.
- Landed: `ArmWalk.broken` flag (revisit = duplicate work pop /
  Jcc-Jmp target in `walked` / linear scan hitting `seen`); gated
  ICOD follow (`arm_icod_follow`, fixpoint, gate via
  `r2anal::arm_icod_gate` + ranged hint lookup); `.init_array`
  seeding (without it only 10/44 recovered; with it 36/44);
  inner-function rule from `r_core_anal_fcn` (canal.c:2216 — skip
  a target whose container also contains the loader). Regression
  test `icod_follow_recovers_init_array_targets_not_brokenrefs`
  asserts the 36 recovered targets present and 0x76970 absent.
  Measured (armeabi libgame): build1 strict broken follow 599 →
  594 (10/44); build2 + seeding **599 → 570 (36/44, 7 added)**;
  build3 + inner-function rule 570, byte-identical sets — the rule
  fired 0 times. The 7 added are cross-function loads from
  dispatch-stub functions our walk creates (e.g. `fcn.00238e74`,
  a jump-table region the reference treats as data), not
  same-function epilogue loads. The rule is source-verified and
  harmless, so it stays.
- **Symdiff 5,395 → 5,366 (−29), all on armeabi libgame**
  (246 / 570 / 1,361 / 3,189). Other fixtures flat.
- Open lead (documented, not implemented): the strict `broken`
  flag is too strict — `last_ret` is NOT sticky; a later
  non-inherit exit (a `ret`-ending block) overwrites a mid-walk
  failure (`walk_exit`, fcn.c:1315). Worked example: `fcn.002f33e0`
  → 0xb5820, rescued by the `pop {r4,pc}` fall-through block. The
  8 still-missing targets need this refined frame-machine /
  fall-through-chain model; implementing it is a significant
  `arm_walk` refactor with regression risk — top round-22 lead.
  Other untouched leads: libcocos `.plt` (1,575 only-ref), `aac`
  dispatch region (also the root cause of the 7 added), `aaef`,
  vtable. Full notes in `docs/round21/analysis.md`.

### Round 21 — parity (bin wasm 66/66; dex deferred)

- `bin_wasm` implemented (`bin_wasm.c` 571 lines +
  `format/wasm/wasm.c` 1,548 lines): `BinFormat::Wasm` /
  `Arch::Wasm`, `from_wasm` with the reference's LEB128 / string /
  init-expression readers, section walk, all 14 section kinds
  (type incl. rec/sub/array/struct, import ×4 kinds, function,
  table, memory, global, export, start, element, code, data,
  datacount, tag, custom + `name` namemap). `FileFormat::Wasm`
  mapping in `crates/core/src/bin.rs` (arch "wasm", os
  "WebAssembly").
- Differential probe **66/66** vs live reference 6.2.7
  (`rabin2 -I/-S/-s/-i/-E/-e/-z` on 6 synthetic fixtures,
  `docs/round21/diff_probe.py`, output in
  `docs/round21/diff_probe.out`). 8 new repo tests.
- Reference quirks reproduced: start index looks up the code
  vector directly (game.wasm entry 0x99 = `codes[0]`, not start
  func 0xa0); only the first `name` subsection is read
  (module-first hides function names → `fcn.0`); the `_XX_`
  encoder's `oi+6 < maxsize` guard drops 1-char names (`f` →
  empty name); no code section ⇒ symbols are imports only
  (globals never appear, no entry); trailing `()->()` type drops
  the whole type section via the `count_fits` trap.
- Known divergences (documented): `-i` names — reference prints
  `module.field` (`env.log`), ours the bare field name (CLI has no
  lib column; probe strips the prefix); import addrs — reference
  vaddr is UT64_MAX, ours 0, printing identically
  (`----------`); unknown section ids / element-counter bug —
  reference behavior is buggy, we do the sane thing / reproduce
  as-is, both unobservable in valid fixtures.
- Only the bin-format `wasm` line was checked off; `arch_wasm` /
  `asm_wasm` remain open (separate plugins). Dex (2,518 + 521
  lines) deliberately NOT started — another LE-sized port; the
  round-22 candidate. Full notes in `docs/round21/parity.md`.

### Round 21 — benchmarks (flow_classify unified; headline re-measured)

- `flow_classify` is now a single delegation to the shared
  `classify_with_operands` (collapsing non-flow types to `Other`);
  the ~120-line manual mirror is deleted (−121/+11 lines).
  Arm-by-arm equivalence verified before deleting; both flow unit
  tests pass unchanged.
- The `afl` proof initially looked like a failure — armeabi libUE4
  differed by 2 function sizes — but the identical old binary also
  differs from *itself* on re-runs. An 18-run probe
  (`scripts/afl21_probe.py`, 8 runs per binary) proved it is the
  known armeabi-libUE4 run-to-run nondeterminism, not the
  unification: only 4 flip addresses exist across all 18 runs,
  every one flips in BOTH binaries with the identical alternate
  value, and the majority output is byte-identical between old and
  new. The other 5 fixtures are byte-identical.
- A/B (old twin vs unified, interleaved): performance-neutral, RSS
  flat everywhere (libgame arm32 −0.5%; libcocos arm32 +10.8%
  mean but clean round 2 −2.0% after a load-contaminated round 1;
  libUE4 arm32 +2.6% noise-dominated; arm64 control +11.6%
  investigated, not a regression — the change provably cannot
  touch arm64, and the second arm64 fixture rechecks flat at
  −0.5%; small-fixture noise floor ~±12%). One A/B attempt under
  load 4.36 discarded (kept as `ab21-aaa-noisy.json`, not cited).
- Headline vs reference (quiet, load 1.17–1.37): `aaa` 66.5x /
  76.4x / 53.2x / 22.8x / >31.7x / >68.1x. Ours times flat vs
  round 20; ratio moves are reference swing again.
- **Open item flagged (not the unification's): arm32 peak RSS is
  UP vs round 20's published numbers** (libgame 27.6 vs 17.3,
  libcocos 123.6 vs 103.2, libUE4 194.8 vs 98.6 MiB) while arm64
  RSS is flat. Both round-21 twins agree on RSS to 0.1–0.3 MiB,
  so the unification is RSS-neutral; the rise sits in code merged
  between ad50c8e (round 20's worktree base) and HEAD 450ce16 —
  i.e. the sibling's round-20 `core.rs` work (tight extents
  storage is the prime suspect). Worth one profile before it
  becomes the new baseline — round-22 item.
- No further decode-path work attempted: remaining cost is raw
  capstone C decode (~1.2 µs/insn), no usage-level win expected.

### Round 21 — coordinator (GitHub results)

- Pushed 4 stream commits (450ce16..2848bc0): analysis, parity,
  benchmarks, CI. Gates verified by the coordinator at the pushed
  HEAD: `cargo test --workspace` 449 passed, 0 failed (428 lib +
  21 integration/doc); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings; tree clean.
- CI run 47399642713 on `2848bc0`: **7/7 green** (5m13s) — the
  riscv64 `apt_cross` migration is proven on the hosted runner.
- Differential run 47399642642 on `2848bc0` (37m13s):
  **114/120** (5 mismatch + 1 ref-error) — failure by design
  (mismatch gate). Symdiff recomputed from the artifact's afl
  outputs with `scripts/round8_overlap.py --saved
  target/gh-diff-2848bc0`: **5,366** (246 / 570 / 1,361 /
  3,189), exactly the analysis worker's local measurement. The
  previous HEAD's Differential run 47384445929 also measured
  114/120 (5 mismatch + 1 ref-error), so the round-21 headline
  pattern matches round 19's.
- The `apt-get install gcc-riscv64-linux-gnu` approval in the CI
  worker's local verification timed out unanswered; the install
  itself completed and was verified, and no privileged step was
  retried after the notice. Do not retry it.

## Round 22 (2026-12-05)
- Arm32 peak-RSS rise (round 20 extents + round 21 ICOD follow) was
  NOT inherent: `merge_intervals` pre-sized output to `raw.len()`
  (5.6M capacity vs 50k live on libUE4) and the full `ArmWalk` was
  retained per function. Fixed with grow-from-empty merge + slim
  `WalkRefs` (only `intervals`/`pool_refs`/`broken` retained);
  `afl` byte-identity proves the change is allocation-only.
- Differential gate hardened: `rust-error` now fails the run and
  summaries with fewer than 120 cases now fail. Previously our own
  binary crashing/timing out, or a truncated run, passed silently
  because `diff_ref.py` always exits 0 and the gate only checked
  `mismatch`. `ref-error` stays non-failing (reference timeout).
- `rabin2 -g` segments were always empty: segments live in
  `BinFile.segments`, not in `sections` filtered by `is_segment`.
  Fixed in the CLI to read `bin.segments`.
- `reload_bin` forced every `arm` file to a 32-bit session, so
  arm64 dyldcache/firmware reported bits 32. Now keeps 64 when the
  file declares 64.
- `cargo test` prints a pre-existing `warning: unused dependency
  'sha2'` (no Cargo.toml changed in round 22). Cargo-level warning
  only; clippy reports 0 warnings. Left alone.

## Round 23 (2026-12-05)
- Broken-walk call gate: the reference only follows a function's
  refs when its walk succeeds (`__core_anal_fcn`, canal.c:921;
  `anal.brokenrefs` defaults false). Our expansion followed calls
  out of broken walks unconditionally. Gate landed (local symdiff
  -319); the function stays registered with partial intervals,
  only its calls are dropped.
- `.plt` re-seed after the expansion landed (local symdiff -1,391,
  armeabi libcocos plt only-ref 1,575 -> 134). The round-18
  seeding of ALL expansion stubs was net-negative (+4,418) because
  that expansion followed broken walks; with the gate, the called
  set is clean-only, so the re-seed is safe. Idempotent via
  `seed_plt_called`.
- Blanket jump-absorption plt removal is WRONG and must not be
  retried: only 109 stubs correctly removed vs 1,537 wrongly
  removed (1,430 `fcn.*`, not imports). Most jump-targeted stubs
  ARE listed by the reference — the omission is order-dependent
  (a stub created before its branching function is analyzed is
  not absorbed). Measured 3,641 -> 5,086, fully reverted.
- Kernelcache: a fileset file without the prelink sections passes
  the reference's check but fails its load and no other plugin
  claims it ("Cannot open file"); ours errors in `from_kernelcache`
  for the same case instead of falling through to plain Mach-O.
- Kernelcache prelink plist is NOT validated: the reference fails
  to open a non-modern cache whose `__info` plist does not parse,
  ours opens it. A cheap `<plist version=` sniff was considered
  and rejected — it would wrongly reject binary plists. Kexts are
  not ported; rebase info is not applied (kernel_base falls back
  to the `__TEXT` vmaddr).
- CI uploads the Android aarch64 binaries (r2 + 8 tools) as an
  artifact (commit f5e3d8a, by a parallel worker): the user tests
  the decompiler build on a real device from GitHub CI instead of
  downloading the NDK locally. Android-aarch64 job only; the
  7-job matrix is unchanged.

## Round 24 (2026-12-05)
- Benchmark: no below-start follow in the aa-hints walk
  (`arm_branch_hint_targets` passes `follow_below_start =
  false`; the expansion walk still passes `true`). A
  below-start jump target is still recorded in `branches` and
  seeded once by `arm_aa_hints`' outer worklist, instead of
  being re-decoded inline by every parent walk that jumps into
  it. Measured: `aa_hints` 882 -> 375 ms on armeabi libgame,
  below-start insns 765,684 -> 71,139 (remainder is the
  expansion's, kept deliberately); `afl` byte-identical on
  libgame/arm64.
- Benchmark: hand-rolled FxHash for the ARM walk's hot `u64`
  sets (`seen`, `walked`, `block_starts`, `blocks`,
  `walk_broken`'s `simulated`). `std` SipHash cost ~220 ms on
  armeabi libgame. No new dependency; hash order is not
  observable (every consumer sorts or only tests membership).
  `arm_walk` (8 args) carries
  `#[allow(clippy::too_many_arguments)]` (precedent in
  `crates/bin/src/parse.rs`, `crates/crypto/src/cps2.rs`).
- REJECTED: post-filtering aa-hints by scan(init-only) ranged
  mode (drops 232/138,403 hints, fixes 3 known-bad ones, but
  wrongly drops 197 hints the reference has; merged-map extra
  16,837 -> 16,807, missing 1,043 -> 1,240). The faithful fix
  — mid-walk hint consultation, like the reference's
  `r_anal_op`/`archBits` — is deferred to round 25.
- Do NOT change the sweep's misalignment step: the reference
  also steps `minop` (4) on misalignment and strands in the
  same places; stepping 2 would find calls the reference never
  sees.
- Run-to-run nondeterminism (~20 `afl` lines on armeabi
  libcocos, all 0x10 PLT stubs the reference never lists) is
  pre-existing, not caused by the benchmark fixes.
  `drop_shadowed_functions` is innocent (`self.functions` is
  kept sorted); prime suspect is `arm_icod_follow` iterating
  the walks `HashMap` (random order per process) where
  container/split decisions are order-dependent. Sorting the
  walk addresses before iterating is the round-25 fix to try.
- The saved `target/r2diff-r23/after-r23base/` rust `afl`
  files are STALE (they differ from a pure `0f5573a` binary:
  libgame 11,683 vs 11,659, libcocos 60,068 vs 61,190);
  do not use them as the round-24 baseline — rebuild from the
  HEAD under test instead.

## Round 25 (2026-12-05)
- Mid-walk ARM/Thumb hint consultation landed (commit 1cf92ed):
  `HintMode` ranged lookup over the accumulated hint map, consulted
  by `arm_walk` on block jumps / crossing the next hint address /
  after the walk writes a hint; `aa` seeds are now entry + FUNC
  symbols in table order only (the old worklist expansion to branch
  targets analyzed functions `aa` never touches, e.g. 0x11738c8 on
  armeabi libcocos). Symdiff 3,635 -> 3,481, hint divergence
  17,880 -> 13,822. Below-start following in the hinted walk kept
  (272 missing recovered at +49 extra, afl byte-identical).
- Determinism fixed: `expand_arm_calls_inner` sorts its worklist
  and `arm_icod_follow` iterates walks in sorted address order;
  `aaa;afl` on armeabi libcocos is now byte-identical across runs.
- Java parity (arch/bin/asm) landed 244 -> 247/558; `core_java`
  (1,933 lines) deferred, CP-resolved `pd` deferred to round 26
  (needs a cross-crate bin/CP context for the disassembler).
- `rabin2 -z` on .class files: the reference's constant_pool
  section points at the interfaces offset (cp_offset overwrite),
  so the section scan window runs past EOF and finds nothing.
  `Core::strings` scans the whole file for Java instead; on the
  fixtures that finds exactly the CP payloads and no accidental
  strings. The exact CP strings are verified by repo unit tests.
- `rabin2 -i` on .class files prints the imported symbols first
  (member names at CP ordinals) plus the module-level imports; the
  reference shows only the module-level imports. Documented as a
  known divergence, not fixed: the shared -i printer deliberately
  shows both for formats like NE, and a java-only carve-out there
  would risk regressions.
- Decoder panic fixed: invokeinterface/invokedynamic report table
  size 5 while only the CP index bytes may be present (`b9 00 2b 02`
  sliced `bytes[..5]` and aborted rasm2, rc=101). The byte vector
  is clamped to the available length; regression test added.
- Benchmark scripts need `~/.cargo/bin` on PATH: hyperfine 2.0.0
  lives there (cargo-installed), not on the default PATH, so
  `scripts/rerun25_aaa.py` failed with FileNotFoundError until
  re-run with the export.

## Round 26 (2026-12-05)
- AArch64 walk-based `aaa` pipeline built, measured, and REVERTED:
  replaying the reference's `aaa` order (aa -> aac -> aap) with
  frame-machine walks and an exclusive claimed-block map regressed
  arm64 symdiff on every variant (libgame 246 -> 601 best,
  libcocos 1,361 -> 3,548). The blocker: the reference splits
  blocks and resizes containers, so a function inside another
  function's blocks coexists; exclusive claiming cannot match the
  prologue scan's recall without ICOD/`aar`/`avrr`/`aaef` and
  block splitting. Full variant table and verified reference
  mechanisms (tailcall rule, `aac` = call targets only,
  `anal.depth` 128, `anal.calls` false but refs followed) in
  `docs/round26/analysis.md`. Do not retry until those land.
- No code landed this round; differential stays 114/120 (follow-up
  run 47478030958 on docs HEAD 843ef07 confirmed), parity stays
  247/558. `arch_wasm`/`asm_wasm` scoped (reference wasm.c is
  1,692 lines) but not attempted.
- summary.tsv has NO header row: count all 120 rows
  (`awk -F'\t' '$3 == "match"'` over the whole file).

## Strategy reversal (2026-12-05 14:35 WIB)
- GitHub Actions usage is at roughly 90% of the free quota, so STOP
  using GitHub for radare2-rust and test locally only. This reverses
  the 2026-12-04 GitHub-only testing strategy.
- Do not push to `origin`, trigger workflows, or use `gh run
  watch/list/view` for this project. Do not change repository
  visibility.
- Use local `cargo test`, `cargo clippy`, `cargo fmt`, and local
  differential testing only. Prefer quick/partial local differential
  runs where a full local run is too slow; note explicitly when the
  reference `aaa` on libUE4 times out.
- Local HEAD `9818e03` is ahead of `origin/master` by one commit and
  must remain unpushed until the user explicitly reverses this
  instruction.
- Carry this rule in every future round brief.

## Public mirror update (2026-12-05 ~14:39 WIB)
- The user chose a public code-only mirror:
  `https://github.com/kucingmore4-debug/radare2-rust-public`.
  It was exported from private HEAD `9818e03`, secret-scanned, and
  verified to contain no `.so` files. Only the proprietary game
  fixture dirs `tests/fixtures/arm64-v8a` and
  `tests/fixtures/armeabi-v7a` are excluded; the small synthetic
  parity fixtures are included (94 fixture files, proprietary dirs
  absent) because lib tests need them.
- The mirror has `differential.yml` removed. Its public CI test step
  is `cargo test --locked --workspace --lib --target ...` with
  seven proprietary-fixture tests skipped. First public CI run
  `47494986563` failed (all fixtures had been excluded); after the
  sync-script fix, second public CI run `47495273460` succeeded
  7/7.
- The private repository stays unpushed so it burns no Actions
  minutes; do not flip the private repository public.
- Differential testing stays local only. After each round, once the
  local commits are final, run `~/workspace/sync-radare2-public.sh`
  once to update the public mirror.
- Public-mirror CI is free/unlimited and may be monitored. Carry
  this arrangement in every future round brief.

## Round 28 differential decisions (2026-12-05)
- Reloc-applied vtable scan rejected: applying RELATIVE addends to
  the vtable-name scan regressed symdiff 3,418 -> 8,820; do not
  retry without modeling the reference's RTTI vtable discovery.
- Narrow reloc-slot prologue seeding landed instead (symdiff
  3,481 -> 3,397 with the `str` prologue head). Only
  `.data.rel.ro` RELATIVE slots are retained, as `(slot, target)`
  pairs, to keep RSS flat.

## Round 29 differential decisions (2026-12-05)
- ARM PLT seeding source is the sweep, full stop: seeding from
  expansion-added targets only regressed armeabi libcocos symdiff
  1,439 -> 12,173 and from clean-walk targets only 1,439 -> 8,537.
  Most stub callers are broken walks, yet the reference lists
  their stubs via its `aac` sweep. The 933 only-ours stubs are
  sweep sync difference; do not retry seeding-source variants.
- AArch64 `adrp`+`add` ICOD seeding has no gain on the fixtures
  (1/3 reference functions among 4,272/10,193 non-function
  targets, none with a strong prologue).
- `case.*` creation by byte-table switch pattern is
  net-negative: 552 pattern hits on arm64 libcocos, reference
  case functions for exactly one switch.

## Round 30 differential decisions (2026-12-05)
- The 7 only-ref on arm64 libgame have no prologue-scan
  discriminator: 2 are in the ELF header area, 1 is a `b`-only
  thunk, 4 have no direct branch or absolute-pointer refs
  (ICOD/`aaef` reachability). Simple only-ours filters
  (sub-sp head, prev ret/b/bl, BL-target, sub-sp+stp shape)
  re-checked on both arm64 fixtures: no separation; do not
  retry.
- Malbolge arch plugin is not registered in the installed
  reference build (like bin_ftab round 19); ported from source
  and counted with source-verified tests.

## Round 31 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 30, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- jdh8/propeller/sm5xx arch ports preserve reference bugs
  (whole-buffer jdh8 size; propeller clkset/(null)/subx; sm5xx
  SM500-only with the second byte never read) rather than
  "fixing" them, matching the ws/malbolge precedent.

## Round 32 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 31, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- fslsp/mcs96/mcore arch ports preserve reference bugs
  (fslsp little-endian words and 64-byte size cap; mcs96 FE
  3B_OR_4B length keyed on buf[1]; mcore little-endian word
  despite big-endian plugin, first-mask-wins table, lrw/jsri
  and LOAD/STORE arg printing) rather than "fixing" them.

## Round 33 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 32, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- e0c62/cosmac/xap arch ports preserve reference bugs
  (e0c62 one-byte invalid advance; cosmac 0x68 escape size
  fixed at three bytes with zero-padded operands; xap fresh
  state per decode, empty prefix text, `DC` fallthrough for
  `INST_U`) rather than "fixing" them.

## Round 34 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 33, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- pdp11/lm32/or1k arch ports preserve reference bugs
  (pdp11 4-byte decode buffer with one-byte invalid advance;
  lm32 `is_pseudo_instr_raise` opcode/type-enum confusion making
  `sri` invalid and break/scall undecodable, invalid size =
  whole remaining buffer; or1k little-endian word) rather than
  "fixing" them.

## Round 35 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 34, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- msp430/snes/i4004 arch ports preserve reference behavior
  (msp430 plugin strips every `#`/`&`/`%` from printed text,
  extension words zero when absent, emulated instructions in
  reference order; snes M/X flags start clear and the stateless
  decoder cannot track `rep`/`sep` across instructions,
  truncated input is one-byte `truncated`; i4004 two-byte form
  with missing second byte is one-byte `invalid`) rather than
  "fixing" them.

## Round 36 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 35, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- v810/nios2/lh5801 arch ports preserve reference behavior
  (v810 little-endian words, one-byte `invalid` for
  invalid/truncated forms, trailing space on operand-less
  forms not reproduced by the mnemonic/operands split; nios2
  pseudo-op hash searched before the main table so other
  macros never decode, undefined word is one-byte `invalid`
  and short input one-byte `truncated`; lh5801 descriptor
  table in order with `0xfd` prefix, zero-filled truncated
  immediates, `BUG: unknown format` print for `ldi s, imm16`)
  rather than "fixing" them.

## Round 37 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 36, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- dis/cil/pickle arch ports preserve reference behavior (dis
  ut8 truncation in 2/4-byte operands; cil `ill 0x..` unknown
  opcodes, window-bounded `switch`, operand-less
  `leave`/`leave.s`; pickle 64-byte window truncation with
  `truncated` suffix, i32 size wrap for huge counts, and
  window-wide `invalid` from the -1-returning string/long/
  float handlers) rather than "fixing" them.

## Round 38 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 37, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- ebc/amd29k/cr16 arch ports preserve reference behavior (ebc
  inverted index sign print, movqq index overwrite, movrel
  immediate at bytes+2, zero-padded truncated tails; amd29k
  default cpu 29000 table order, mnemonic-only operand
  patterns, 4-byte unknown-word `invalid`; cr16 fallthrough
  decode order, `XX` pair-overflow register, one-byte
  `invalid`) rather than "fixing" them.

## Round 39 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 38, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- The stale round-38 parity summary header (277/558, arch
  52/90) was corrected; true counts are now 283/558, arch
  58/90 (raw checked 284 incl. the r2ghidra trap line).
- ptx/lua/s1c88 arch ports preserve reference behavior (ptx
  default cpu sm_86 so sm_90/sm_110 forms are size-16
  `invalid`, one-byte `invalid` below 16 bytes; lua default
  cpu 5.3, extraarg pairs at size 8, one-byte
  `truncated`/`invalid`; s1c88 printf-format names, banked
  relative targets, one-byte `invalid` for truncated/illegal)
  rather than "fixing" them.

## Round 40 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 39, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- 8051/pic/rsp arch ports preserve reference behavior (8051
  truncated forms fail decode as one-byte `invalid`; pic
  default cpu falls through to baseline, its table prints
  `andwf` at the addwf slot, and the midrange analysis pass
  forces size 2 even for invalid words; rsp IMEM-masked
  targets, one-byte `invalid` on truncated input) rather
  than "fixing" them.

## Round 41 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 40, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- dalvik/stm8/h8300 arch ports preserve reference behavior
  (dalvik payload size-0 one-byte `invalid`, truncated
  one-byte `invalid`, `const/16` zero as `0000`, `goto/32`
  32-bit wrap; stm8 zero-padded truncated operands; h8300
  third-byte bit-op renames, `sleep` size 4, trailing-space
  operand-less forms) rather than "fixing" them.

## Round 42 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 41, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- avr/bpf/dalvik_ns arch ports preserve reference behavior
  (avr table order with ghost-register simplified forms, `.word`
  two-byte `invalid`, truncated long form one-byte `invalid`;
  bpf.mr extended-first then classic fallback at rasm2 default
  64 bits; dalvik.ns payload pseudo-op size extension,
  bare-mnemonic TODO formats, unsigned branch targets, and the
  plugin not registered in the installed reference so
  source-verified like malbolge) rather than "fixing" them.

## Round 43 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 42, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- lanai/vax/s390_gnu arch ports preserve reference behavior
  (lanai table pre-sorted by compare_opcodes, zero-padded
  4-byte decode, unmatched word as hex; vax 8-byte plugin
  buffer with buffer[1] zeroed before matching so two-byte
  opcodes never match, and zeros where a crossing multi-byte
  fetch prints uninitialized stack in the reference;
  s390.gnu best-match scan from the first major-opcode entry,
  zarch filtering, under-6-byte one-byte invalid, unknown
  two-byte invalid) rather than "fixing" them.

## Round 44 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 43, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- alpha/hppa/ppc_nz arch ports preserve reference behavior
  (alpha NOPAL isa mask so EV4/5/6 PALcode never matches,
  invalid/truncated one-byte advance; hppa pa20w forms included
  since BFD64 is defined, `(null)` completer names, zero-padded
  short tails; ppc.nz encode-only with decode via ppc capstone,
  DS-form 64-bit gating, trailing-junk tolerance). Shared ppc
  capstone text now prints generic `bc` for BO 20-23/28-31 like
  the reference, and truncated capstone tails advance one byte.

## Round 45 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 44, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- any_as/any_vasm/x86_nasm arch ports preserve reference
  behavior (any.as cpu/syntax/endian tool selection with
  BEGINMARK extraction and env overrides; any.vasm r2pm
  delegation with cpu validated as a plain name rather than
  shell-interpolated; x86.nasm intel-only with size-word strip
  and 512-byte cap; any.* decode one-byte invalid, x86.nasm
  decode via x86 capstone at 32/64 bits). External tools run via
  Command + TMPDIR temp files, no shell. Shared x86 decode text
  aligned to reference capstone (no `ptr`, unsigned
  sign-extended immediates, enter/movsxd/rip forms, LOCK and
  lea-reg rejection).

## Round 46 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 45, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- sh/loongarch/sbpf_cs arch ports preserve reference behavior
  (GNU sh split from capstone `sh.cs`, plugin endian inverted,
  pc-relative load invalid advancing one byte past the 16-byte
  plugin buffer, `sh.cs` ignoring config endian; loongarch ASE
  hash-start scan, always-LE word, branch ` #`, operand chunk
  dropped at 32-byte printed text; sbpf default cpu sbpfv0 only,
  plugin LE imm for call/mod64/syscall overrides, v0/v1 custom
  switch past r10, truncated tail a single invalid).

## Round 47 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 46, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- cris/v850/nds32 arch ports preserve reference behavior
  (cris v32 default, GNU advance with first-byte size override,
  signed-int immediate sign-extension, case-trace state
  thread-local instead of process-global; v850 default cpu E2,
  reglist failure rejects the match, invalid/truncated advance
  one byte; nds32 words always big-endian, FPU switch
  fallthrough to fls/fss, plugin invalid/unknown
  post-processing, 32-bit unsigned branch targets).

## Round 48 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 47, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- kvx/pyc arch ports preserve reference behavior (kvx bundle
  serving from session state, here thread-local; extension
  syllable opens a fresh slot; failed bundle shadows following
  addresses; odd/even decoders swapped; pyc decode false
  without a bin code object). kvx probe uses reference `r2 pD`
  because reference rasm2 advances two bytes past a failed
  bundle decode, unlike pd.

## Round 49 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 48, so
  symdiff stays 3,397. Block-splitting claiming + AArch64 ICOD
  follow remain the walk-pipeline prerequisites.
- m68k.gnu/tricore arch ports preserve reference behavior
  (m68k.gnu default cpu ColdFire ISA a/b/c only and 4-byte
  plugin read limit; tricore default cpu v2, hash-bucket
  reverse scan, movh.a/lea state thread-local, plain `tricore`
  is GNU while `tricore.cs` stays capstone). The stale parity
  summary arch count (82) was corrected on the way to 86/90.

## Round 50 differential decisions (2026-12-05)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 49, so
  symdiff stays 3,397 and the headline stays 114/120. Re-checked
  the only-ref/only-ours split against the saved reference lists:
  only-ours are `fcn.*` prologue extras, and the 66 arm64-libcocos
  `sym.plt.*` only-ref are exactly the `b`-reached stubs whose
  seeding was already measured net-negative (~2,480 extras), so
  no proven-negative approach was retried. Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites.
- prg is force-only in the reference (check always false), so
  round 50 adds the forced-format path (`rabin2 -F`) instead of
  claiming PRG by content; unknown `-F` names autodetect and a
  failed forced check is an open error, matching the reference.

## Round 51 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 50, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the walk-pipeline
  prerequisites; no proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 51 instead lands bin_dis + bin_pcap
  (314 -> 316/558). pcap stream state (`i:s <n>` selection) lives
  on Core as `pcap_cur`; payload dump is text-lossy in the shell.

## Round 52 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 51, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the walk-pipeline
  prerequisites; no proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 52 instead lands bin_som + bin_vsf
  (316 -> 318/558). SOM unnamed symbols load by default in the
  reference (empty/unknown names shown); SOM libs have no field
  in our BinFile (imports carry the DL names).

## Round 53 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 52, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 53 instead lands bin_lua + bin_xbe
  (318 -> 320/558). Lua sections are reference segments
  (`rabin2 -SS`), emitted post-order with the per-function
  symbols; a valid Lua header loads even if the root function
  then fails. XBE library versions have no field in our
  BinFile (like SOM libs).

## Round 54 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 53, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 54 instead lands bin_qnx + bin_fs +
  bin_io (320 -> 323/558). bin_fs reproduces the reference
  loop-break at the fossil magic offset (small squashfs/xfs
  images are not claimed) and excludes the AUTOZIP-gated
  tar/cpio/zip rows absent from the reference build. QNX
  resources/header/signature and the fs/io class strings have
  no dedicated BinFile field (class kept in BinInfo.name).

## Round 55 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 54, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 55 instead lands the three remaining
  small bin extractors xtr_ftab + xtr_xalz + xtr_pemixed
  (323 -> 326/558) as a new `crates/bin/src/xtr.rs` API
  (XtrData/XtrMetadata mirroring RBinXtrData/RBinXtrMetadata).
  ftab/pemixed checks always fail in the reference, so extraction
  is API-only there; xalz extraction is wired into parse_all.
  goblin's CLR-directory rejection is worked around by retrying
  PE parse with the CLR directory zeroed (pemixed native view).

## Round 56 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 55, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 56 instead lands xtr_dyldcache +
  write_pe + write_pe64 (326 -> 329/558). xtr_dyldcache keeps
  the reference extraction quirks (LC_SEGMENT-only payload copy,
  first-command patch offsets) and XtrData gained the reference
  `size` field. write_pe/pe64 scn_perms+checksum live in
  `crates/bin/src/write.rs` and are wired to `rabin2 -O`.

## Round 57 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 56, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 57 instead lands write_elf +
  write_elf64 + ldr_linux (329 -> 332/558). All eight ELF write
  ops are wired to `rabin2 -O`; the reference `del_rpath`
  buffer quirk (output unchanged) is kept, and resize/perms
  reject cross-endian while addlib/symbol_weak/checksum are
  endian-aware.

## Round 58 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 56, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 58 instead lands write_mach0 +
  write_mach064 + io treebuf (332 -> 335/558), completing all
  write_* bin plugins. Mach-O addlib/lib_weak/symbol_weak/
  seg_perms/checksum are in `crates/bin/src/write.rs`, wired to
  `rabin2 -O`; the reference accepts only chained-fixups header
  version 0 (`Unsupported fixups version: 1` otherwise), and
  seg_perms stores `perms & 7` verbatim. treebuf is an unbounded
  0xff-fill sparse backend at the exact `treebuf://` URI.

## Round 59 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 56, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Remaining arch (arc/mips_gnu/x86_nz/xtensa) are each large
  GNU/handmade ports; round 59 instead lands demangle_swift +
  mdmp + xtac (335 -> 338/558), leaving only mdt, pdb, symbols
  in bin. The probe caught four general fixes: the mdmp PE
  patch wrote to the wrong section-header field (+16 not +20),
  PE `vsize` is rounded up to `SectionAlignment`, PE import
  addresses use the FirstThunk slot (goblin `offset`, not the
  hint/name `rva`), and the weak-format `tic`/`msx` checks need
  their filename gates (threaded through `parse_light_named` /
  `BinInfo::parse_named`, used by `Core::reload_bin`).
  xtac symbol names wrap to `x86_rva - 1` because the
  reference's unset `baddr` is `UT64_MAX`.

## Round 60 differential decisions (2026-12-06)
- No `aaa` code landed; fresh local `aaa; afl` on the four
  libgame/libcocos fixtures is byte-identical to round 56, so
  symdiff stays 3,397 and the headline stays 114/120 (reference
  libUE4 `aaa` not run locally, known timeout). Block-splitting
  claiming + AArch64 ICOD follow remain the prerequisites; no
  proven-negative approach was retried.
- Round 60 lands mdt + pdb + symbols (338 -> 341/558),
  completing all 95 binary formats. Remaining arch
  (arc/mips_gnu/x86_nz/xtensa) are each large GNU/handmade
  ports and are the next work. MDT is source-verified: the
  installed reference build does not register the mdt plugin
  (`rabin2 -L` lists no `mdt`). MDT sidecar symbols/relocs are
  not carried (no filesystem reads in `crates/bin`).
- PDB symbols follow the source intent (`symbols_vec` with the
  correct struct layout), NOT live reference `rabin2 -s`,
  which shows no PDB symbols for any file: `bin_pdb.c`
  defines its own `SStreamParseFunc` without the leading
  `RBinPdb *pdb` field, so `symbols_vec` reads `type` at
  offset 24 (the real `stream` pointer) and never matches
  GSYM. Proven with a C harness against the installed
  `libr_bin.so` (parser + `print_gvars` finds the globals;
  `rabin2 -s` finds none). The probe compares PDB symbols
  against the harness output. A second upstream quirk:
  `r_list_get_nth` stops at the first NULL-data node, so
  `types()` returns NULL whenever stream 0 is empty/absent.
  TPI type-record contents are not ported (no CLI surface).
- The symbols file port adds the shared
  `dedupe_section_names` helper in `crates/bin/src/parse.rs`,
  mirroring `r_bin_filter_sections_vec` over the combined
  segments-then-sections vector (`__TEXT` -> `__TEXT_1`).

## Round 61 differential decisions (2026-12-06)
- Xtensa lands as arch 87/90 (341 -> 342/558), probe
  1056308/1056308. The reference plugin's 4-byte read limit
  (`INSN_BUFFER_SIZE`) is part of the decode contract: FLIX
  word 1 is always zero, so FLIX slots 1/2 decode from zeros.
  The generated table file carries
  `#![allow(unused_parens, non_upper_case_globals,
  clippy::all)]` because the transpiler's parenthesised
  arithmetic and switch-loop encoding trip clippy's `never_loop`
  (deny by default) and `needless_return` lints; behaviour is
  verified by the probe, not by lint shape.
- `.fini_array` targets are now named `entry.finiN` alongside
  `.init_array` (`name_init_array` generalized), recovering one
  only-ref on armeabi libcocos; symdiff 3,397 -> 3,396.
- PLT `b`-tailcall stubs: no seeding landed. The 66 `sym.plt.*`
  only-ref on arm64 libcocos resist every tested discriminator
  (inside-function, last-insn, defined-FUNC reloc symbol,
  vtable pointers, `af@@@i`, `aar`); the rule needs
  walk-reachability from the round-26 block-split claiming
  model. Full investigation in `docs/round61/differential.md`.

## Round 62 differential decisions (2026-12-06)
- Second ARM expansion pass from vtable seeds lands: symdiff
  3,396 -> 3,367 (−29). `name_vtables` returns the added
  `method.*` addresses; `expand_arm_calls_from_seeds` walks them
  (ARM only), then `arm_icod_follow`, PLT re-seed and a second
  `drop_shadowed_functions` that only re-judges newly added
  functions (the `only` filter fixed a regression that dropped
  0x16d488/0x16f60c/0x205674 on armeabi libgame).
  `drop_shadowed_functions` also gains a call-target exemption
  (the reference `aac` analyzes every `bl` target as its own
  function even inside another span — block split). Residual:
  ~89 method-called only-ref still missing on armeabi libcocos;
  their callers' walks run and find the call but are
  `broken=true`, so the round-23 broken-walk gate drops them.
  Next lead is our divergent aa-hints (e.g. Thumb hint
  0x1113fac); the reference's own sweep strands the same way, so
  stranding itself is faithful.

## Round 62 parity decisions (2026-12-06)
- mips_gnu lands as arch 88/90 (342 -> 343/558), probe
  263885/263885. Tables dumped verbatim from the C sources by a
  small C program compiled against the reference headers;
  operand decoders parsed from the `decode_*_operand` switches.
  microMIPS is generated but unwired (no cpu plumbing for
  disassembly); its items carry `#[allow(dead_code)]`.
- PCREL targets print `0x%08x` (the reference's
  `generic_print_address_func`), not `0x%x`.
- Short tails decode as one `invalid` consuming the whole tail
  (the reference's `MINOP_SIZE` advance), implemented by
  returning `Ok(invalid)` from the decoder rather than `Err`.
- Reference quirks found by probing, documented in
  `docs/round62/parity.md`: `rasm2 -d` ignores `-s` (pc always
  0); MIPS16 is unreachable in the reference's public paths (the
  codealign gate returns `unaligned` before the plugin's
  odd-address dispatch runs, in both the asm and anal layers).
  The mips16 decoder stays wired to odd addresses in
  `decode_mips_gnu` (faithful port of `print_insn_mips16`;
  matching the reference exactly needs the cross-arch codealign
  gate, which no arch in our codebase implements).

## Round 63 differential decisions (2026-12-06)
- `arm_aa_hints` seeds from `bin.entries` after the FUNC symbols,
  as in the reference's `cmd_aa` (entry, symbols, main, entries):
  the `.init_array` / `.fini_array` / `.preinit_array` targets.
  Their walks write the hints the sweep needs — on armeabi
  libcocos 657 of 1,611 init targets have no symbol, aa-hints
  128,281 -> 129,627, symdiff 3,367 -> 2,592 (95 recovered incl.
  0x117380c/0x1177a94, 680 spurious gone, zero new only-ours).
  The 0x1113fac "wrong Thumb hint" lead is dead: the hint is
  faithful (the reference's post-`aaa` `ahj` contains it; `ahl`
  is not a command in 6.2.7). The sweep strands on the thumb-scan
  hints, and the reference's own `aac` strands the same way on the
  same hint map — proven by `aac*` (169,951 `af @` lines, none for
  the four targets) and by staging.
- Bare `aa` runs `cmd_aaa` with an empty input, so its post-`aa`
  tail is skipped: `ref-aa.afl` (46,931) is the symbol-pass-only
  list, not a full `aaa` list. Do not compare staging afl counts
  against it (staging over-creates by ~12k only because it runs
  the full tail).
- Seeding the `arm_aa_hints` accum map from symbol hints was tried
  and reverted: measured zero effect on libcocos (aa-hints total
  still 128,281, Thumb still 0 — no `$t` symbols, no `blx #imm`
  in `.text`: linear decode 285,513 `bl`, 0 `blx`). The reference
  does consult the live map, but on a fixture with mapping
  symbols it needs its own measurement before landing.
- 0x112bb58 stays only-ref: the reference lists it as
  `j.fcn.019e36a0`, a 1-block 4-byte jump alias; our pipeline does
  not create jump-alias stubs.

## Round 63 parity decisions (2026-12-06)
- `docs/parity.md` summary fixed: arch 87 -> 88 (mips_gnu `[x]`
  since round 62). Parity stays 343/558.
- `x86.nz` wired (`Arch::X86Nz`, decode via x86 capstone like the
  reference, `assemble_x86_nz` delegates to `assemble_x86_64`)
  but NOT marked `[x]`: probe `docs/round63/x86_nz_probe.py`
  128/262. The gaps are in the shared x86_64 encoder (no memory
  operands, no shifts/rotates, 64-bit-only inc/dec/not/neg, no
  accumulator immediates, no lea/imul/mul/div, no setcc/movzx/sx),
  plus nzasm quirks (bare REX on `mov eax, ebx`, `66` prefix on
  pushf/popf/cwd/cbw, BMI1/BMI2 VEX forms). Reference quirks found
  by probing, documented in `docs/round63/parity.md`.

## Round 64 differential decisions (2026-12-06)
- Broken-walk gate stays. Removing the `if broken { continue; }`
  gate in `expand_arm_calls_inner` was re-measured this round:
  symdiff 2,592 -> 6,470 (armeabi libcocos only-ours 591 -> 4,484,
  only-ref 53 -> 41, incl. 0x112bb58 recovered). Our fixed-mode
  walk decodes garbage out of a broken walk where the reference's
  hint-guided walk stays in sync; net-negative by ~3,900. The
  reference's own frame machine also ends ERROR on 0x112cf08
  (verified by hand-simulation + Python replay over its 24-block
  graph), yet its `r_core_af` anal_calls loop still creates
  0x112bb58 from the function's recorded CALL refs — the loop
  follows CALL refs regardless of `fcnlen` when `anal.calls` is
  set. Test `analyze_drops_calls_from_broken_walk` pins the gate.
- PLT `b`-tail-call seeding stays OFF. Two attempts, both measured
  net-negative and reverted: linear-stream `b` targets (symdiff
  2,592 -> 5,006, +2,480 spurious stubs) and
  control-flow-reachability-filtered `b` targets (2,592 -> 3,837,
  +1,311 spurious). Both recovered the same 66 `sym.plt.*` on
  arm64 libcocos. The reference lists only 66 of 1,377 `b`-reached
  stubs and no caller-side rule separates them: all 1,377 have
  only `b` callers (no `bl`); the 66's callers are all
  mid-function or in gaps; the 1,311's include 72 reference
  function starts; the reference absorbs a `b`-reached stub into
  the caller's own blocks (`af @ 0x19a1980` walks into 0x240e120)
  without listing it, while listing `sym.plt.__objc_exec_class`
  (0x240ec80) whose `b` callers are all in gaps. The rule is a
  reference-internal `aaa` sequencing detail, not yet understood.
  The reachability walk in `analyze_summary_with_calls` stays as
  infrastructure (tested by
  `aarch64_summary_jumps_only_reachable`) for the AArch64
  control-flow walk / ICOD work, behind a `collect_jumps` flag
  that is OFF in `analyze_all`: the walk costs a visited set over
  the whole section (round 64 measured +57 MiB peak RSS on arm64
  libcocos, 160.8 -> 217.6 MiB) for jumps nothing consumes yet.
  The core-side `jump_targets` plumbing was removed; the ICOD
  work re-adds it when it consumes the jumps.
- `aap` AArch64 prelude deferred: 5,286 prelude hits on arm64
  libcocos `.text`, only 6 of the 110 only-ref are hits, and naive
  gap seeding would be net +14 worse (20 of 26 gap hits are not
  in the reference afl). Needs a block-coverage inside-check; the
  general AArch64 control-flow walk is the prerequisite.
- Differential unchanged: symdiff 2,592, all four afl files
  byte-identical to round 63.

## Round 64 parity decisions (2026-12-06)
- Parity stays 343/558; `x86.nz` NOT marked `[x]`: probe
  128/262 -> 247/262 after the shared x86_64 encoder extension
  (memory operands, shifts, all-size single-ops, accumulator
  immediates, lea/imul/mul/div, flags, setcc, movzx/sx, bswap,
  cmpxchg/xadd, loop/enter, VEX BMI, lzcnt/tzcnt/bsr/bsf, fadd).
  Remaining 15 misses: 4 VEX operand-swap + 1 `jcxz` mis-encode
  (nzasm bugs, deliberately not reproduced — see below) and 10
  both-fail with different error text.
- nzasm quirks reproduced (redundant prefixes only, no semantic
  change): bare REX `40` on 32-bit `mov` reg,reg (`mov eax, ebx`
  -> `40 89 d8`) and `66` prefix on `pushf`/`popf`/`cwd`/`cbw`.
  `loop` truncates rel8 instead of range-checking, as nzasm does.
- nzasm bugs NOT reproduced (they change semantics): VEX
  `shlx`/`sarx`/`shrx`/`bextr` swap their two sources (ref
  `shlx eax, ebx, ecx` -> `c4e271f7c3`, which decodes as `shlx
  eax, ecx, ebx`; ours emits the correct ISA form
  `c4e261f7c1`); `jcxz` emits 6 garbage bytes (`0ff3fa0f0000`)
  instead of E3 rel8. `andn`/`blsi`/`blsmsk`/`blsr` are not
  swapped and match.
- Probe address note: `docs/round63/x86_nz_probe.py` says addr
  0x1000, but both binaries assemble at address 0 (verified:
  `je 0x1002` -> `0f84fc0f0000` on both).

## Round 65 decisions (2026-12-06)
- Parity stays 343/558; `x86.nz` NOT marked `[x]`: probe
  247/262 -> 257/262 after rasm2 prints the reference `ERROR:
  Cannot assemble '<line>' at line <n>` text on assemble failure
  (`failing_line`: first line that fails on its own, else line 1
  with the first non-empty line). Remaining 5 misses are the
  nzasm bugs deliberately not reproduced (4 VEX operand-swap +
  1 `jcxz` garbage-bytes emit); 257/262 is the honest ceiling.
- `paciasp`/`pacibsp` are function starts wherever they occur
  (arm64 libcocos: all 29 such words are reference function
  starts; 6 recovered, symdiff 2592 -> 2581). The other four
  reference `aap` exact patterns (register-form PACIA/AUTIA) stay
  out: capstone does not decode them, they can occur
  mid-function, none occurs in either AArch64 fixture.
- DO-NOT-RETRY: `aap` phase-split PLT `b` seeding (third
  net-negative PLT `b` attempt after round 64's two). The
  stepwise reference probe proves `aap` creates 65/66 b-only
  `sym.plt.*` stubs on arm64 libcocos, and raw caller data proves
  the phase discriminator is real (53/66 true stubs have all
  `b` callers in `aap`-added functions, 0 all-pre; 413/441
  spurious stubs have all callers in pre-`aap` functions). But
  our pre-`aap` set approximation differs from the reference's
  in membership, not size (closure 41,577, +`aac` sweep targets
  only 42,477, vs reference 59,633 pre-`aap` functions), and our
  control-flow-walk attribution is noisier than the raw byte
  scan (it follows `b` chains through gaps). Measured:
  phase-split alone symdiff 2581 -> 2956 (+441 only-ours
  `sym.plt`, all 66 recovered); phase-split + pre-caller veto
  2581 -> 2876 (+348 only-ours, 13 mixed-caller true stubs
  lost). Reverted in full (`seed_aap_plt_stubs`,
  `r2anal::function_edges` + tests removed). A future attempt
  would need the reference's exact pre-`aap` function set, not
  an approximation. Related trap, also found while wiring it in:
  a per-section edge walk silently drops every out-of-section
  target — PLT stubs live in `.plt`, outside the exec sections,
  so the first wired measurement recorded 0 stub jumps despite
  1,134 raw `b`s to the 66 stubs.
- `plt66_probe.py` dynsym hypothesis is unusable: its `.plt`
  range regex reads the `readelf -SW` offset column as the size,
  and its reference-afl regex does not strip ANSI codes (reports
  0 reference `sym.plt` functions). Do not cite its numbers.
- Clippy note: this cargo rejects bare `-D warnings` on
  `cargo clippy` (`unexpected argument '-D'`); use
  `cargo clippy --workspace --all-targets -- -D warnings`.

## Round 66 decisions (2026-12-06)

- ARC bits-16 `rasm2 -d` size comes from the plugin's
  `arcompact_op`, not from `ARCompact_decodeInstr`: `decode`
  disassembles for the mnemonic, then `arcompact_op` overwrites
  the size (2 when the major opcode is >= 0x0c, else 4; 8 for
  limm fields and genops add subopcodes 0x00/0x01/0x14/0x15/0x16;
  6 for the 0x0e limm case; 8 for gp-relative add_s; 4 for
  nop_s). Below 8 remaining bytes `arcompact_op` returns early
  and the disassembler size stands. Ported as
  `arcompact_op_size` in `crates/arch/src/arc_compact.rs`.
  The same decode-size != disassembly-size pattern is worth
  checking when porting other GNU-based plugins.
- ARCompact fallthroughs matter: major-4 subopcodes 32/33 are
  `j` (they fall through to the 34/35 arm, whose `if
  (!instrName)` leaves `j` in place); only 34/35 are `jl`.
- `WRITE_FORMAT_x_COMMA_LB` is `("", ", [", "", ",[")`: the
  comma-space-bracket applies to registers, the comma-bracket
  (no space) to immediates/limms.
- `arc_gen.rs` carries `#![allow(unused)]` alongside
  `#![allow(clippy::all)]`: the generated tables/extracts have
  unused consts/muts/parens by construction (same precedent as
  the existing clippy allow and `mips_gnu_gen.rs`
  `#[allow(dead_code)]` items).
- Reference `rasm2` cannot assemble arc (no encode callback),
  so the assembler-plugin `arc` parity line stays `[ ]`.

## Round 67 decisions (2026-12-06)

- `noreturn_addrs` (`crates/anal/src/demangle.rs`) strips a leading
  `imp.` prefix before matching: PLT import stubs are named
  `imp.<name>` (e.g. `imp.exit` at 0x2416420 on arm64 libcocos), and
  a `bl` to one is a call to the import. This matches the stated
  intent in `crates/anal/src/lib.rs:2662` (the noreturn set holds
  "their PLT stubs for imports"). It also feeds
  `is_shadowed_start`, which now correctly treats `bl imp.exit` as
  non-fall-through.
- A call to a noreturn function is a terminator for the sweep:
  `find_starts_short` now fires the Ret/Jmp+13 first-prologue scan
  and the strong-prologue-at-a-boundary rule after a noreturn call
  too. The noreturn set is plumbed through
  `analyze_summary_with_calls` (new `noreturn` parameter) from
  `analyze_all`, which computes it once from the symbol table.
  Measured: symdiff 2581 → 2579 (+2 on arm64 libcocos, 0x23007dc
  and 0x2117f0c, zero over-fire); armeabi byte-identical; arm64
  libgame address set identical, three extents tightened at
  noreturn calls.
- The +4 Thn-thunk discriminator is an honest non-landing: the
  af-name (plain vs synthetic/flag) IS the discriminator, but no
  computable proxy was found — duplicate-key + flip-shape
  over-fires 59x, symbol size 34x false positives. Do not retry
  the +4 flip / name-collision drop without a new discriminator
  idea. (Full investigation in `docs/round67/analysis.md`.)
- Plain-stp + x29-setup (`0x1cd6498`, `0x1fd856c`) is a measured
  non-landing as a flag change: the sweep never reaches those
  addresses (mid-stream after a returning `bl`), so it needs
  orphan-region `aap` semantics, not a prologue flag.
- `ldp` is an epilogue, not a `stp`: a blast-radius check that
  matches `ldp x29,x30,[sp],#0x10` as a prologue (top-bits mask
  including 0xa8c00000) is wrong — that word is a `b.eq` target
  inside a switch on arm64 libgame, not a new function. The
  correct stp forms are 0xa9000000 / 0xa9800000 / 0xa8000000
  (bit 22 = load/store).

## Round 68 decisions (2026-12-06)

- No code landed: every candidate differential rule was measured
  offline first (Python harness against round-67 our-afl vs
  round-26 ref-afl ground truth) and every one is net-negative,
  so none was implemented. Differential stays symdiff 2579,
  verified by a fresh local `aaa; afl` run byte-identical to
  round 67 on all four fixtures.
- Blanket `b`-target seeding is a do-not-retry: all-`b` GOOD 68
  BAD 50934 on arm64 libcocos; `b`-after-epilogue GOOD 59 BAD
  1064; guard-back (target+4 is a strong prologue) GOOD 1
  (0x1bb2994) BAD 6082. The two genuine leads (0x1bb2994,
  0x2390f38) have no measured local feature separating them.
- Blanket adrp+add / adr code-pointer seeding is a do-not-retry:
  all GOOD 3 (the two `sub.malloc` thunks + 0x1b5eb28) BAD 1160;
  stored-only GOOD 2 BAD 256; called-only GOOD 1 BAD 671.
- Blanket jump-table case seeding is a do-not-retry: 544
  byte-dispatch sites match the shape on arm64 libcocos, exactly
  one (0x21b413c) has any good target (25 good, 0 bad ext); the
  rest give 507 bad outside-extent targets. No measured feature
  (cmp bound, table section, target inside another function,
  dispatch-window tightness) separates the one good site.
- Orphan prologues stay a do-not-retry as flag rules: plain-stp
  frame GOOD 3 BAD 12587; sub-sp frame GOOD 1 (0x1fd856c) BAD 18,
  and even after-`bl 0x240a108` GOOD 1 BAD 11. Both orphans need
  block-based `aap` extents, not a prologue flag.
- The reference's `case.*` flags exist after `af @@ sym.*`
  alone, but the case *functions* are created by some later
  `aaa` step: `aac`, `aar`, `aap`, `aaef`, the cumulative head
  (`aac; aar; avrr; af @@ method.*; aap; aaef`), the same plus
  `afva@@F`/`aaft`/`aavq`, and the entry0-first variant all give
  0 case functions, while full `aa` gives 24. `aan` and `aav`
  are ruled out by reading the code (rename-only; xrefs/flags
  only). Untested for round 69: `anal.calls=false` then `aa`,
  the `dL esil` step, plugin PRE_ANALYSIS hooks, the jacuzzi
  tail (`flag_every_function` + noreturn propagation).
- Two measurement bugs fixed in the harness (not in the Rust
  code): an add-immediate mask that never matched 64-bit adds
  (thunks are found only with the corrected mask), and a
  `.text`-relative table offset that missed `.rodata` tables
  (capstone also prints the extended register as `x11`, not
  `w11` — match by register number).

## Round 69 decisions (2026-12-06)

- No code landed: the case-function creator was isolated by
  bisection to the reference's `cmd_aa` (symbol-table order +
  call-following), and the order-sensitive rule it implies
  (R5: case target inside a function registered before the
  switch function is analyzed) was measured offline as GOOD 25
  BAD 168, net −143 — do not land as modeled. Differential
  stays symdiff 2579, verified by a fresh local `aaa; afl` run
  byte-identical to round 67 on all four fixtures.
- Ruled out by bisection (all measured, not just read):
  `anal.calls=false` (byte-identical to `aa`), `afva@@F`,
  `aac`/`aar`/`avrr`/`af @@ method.*`/`aap`/`aaef`, `dL esil`,
  plugin PRE_ANALYSIS hooks, and the jacuzzi tail
  (`flag_every_function` + noreturn propagation) — plain `aa`
  already creates all 24 case functions, so none of the
  post-`aa` steps can be the creator. The only PRE_ANALYSIS
  plugins are `jni` (sdb only) and `thumb` (ineligible at
  64-bit).
- Order-dependence proved with two-function runs on the
  reference: `af @ performPurchase; af @ caller` creates 9
  case functions (exactly the targets inside performPurchase),
  while caller-first creates 0; switch-alone and caller-alone
  create 0. The 24 in full `aa` are 15 inside `forceUpdate`
  (symbol index 30791) + 9 inside `performPurchase` (2824),
  both analyzed before the caller (31164) in symbol-table
  order.
- `case.*` flags exist for bad sites too (verified with
  `af @@ sym.*; f~case.…`): the switches resolve everywhere,
  so the split gate is downstream in CODE-ref following /
  block ownership, not in table resolution. Round 70 lead:
  instrument the reference's `r_core_anal_fcn` decisions for
  the 16 fired sites rather than re-measuring address-level
  proxies.
- Trap: never name a measurement script after a stdlib module
  it imports. `docs/round69/bisect.py` shadowed stdlib
  `bisect` for `measure3.py` (script dir is `sys.path[0]`),
  so every launch of the measurement re-ran the bisection
  instead. Renamed to `bisect_ref.py`; `bisect` resolves to
  the stdlib again. The replays re-confirmed phase-1 results
  and were harmless apart from one truncated evidence file,
  re-run cleanly afterwards.

## Round 70 (2026-12-06)

- R5 is corrected, not just re-measured: its BAD 168 were almost
  all phantoms. The reference's TRUE resolved target sets (from
  `case.*` flags after `aa`: 575 sites, 4,930 addresses) overlap
  our computed sets by 0 for 14 of the 16 fired sites — our table
  parsing (disp/table/bound) resolves different targets than the
  reference there. `0x1bda620` has zero `case.*` flags (its table
  is never resolved at all). The R5 net of -143 overstated the
  cost of the order-sensitive idea; the idea is still not
  landable.
- R6 (fire iff the target's container exists and does not contain
  the dispatch, our final afl, true targets) measures GOOD 25
  BAD 34 NEUTRAL-fire 2, net -9 — **do not land** (`docs/round70/
  measure6.py`, `target/round70/measure6.json`). With the
  completes-gate it would be GOOD 25 BAD 0, but the gate has no
  offline predictor yet.
- The case-function mechanism is now proved by instrumentation
  (patched reference COPY only, `target/round70/ref-instr/`,
  never the reference tree): a target becomes a function iff
  (a) the dispatch-owning function completes `R_ANAL_RET_END`
  so its CODE refs are followed, and (b) at follow time the
  target's container does not contain the dispatch. Default `aa`
  on arm64 libcocos: exactly one refs-followed function (good
  site's caller 0x21b402c, size 712 after clipping); 15
  refs-skipped, all `fcnlen=-1` (R_ANAL_RET_ERROR); 6 of the 16
  sites have neither line. `__core_anal_fcn` returns false via
  its `error:` label yet still registers a partial function, so
  the return code is not the creation signal. The R5/R6 gate is
  real but operates on TRANSIENT extents (caller 920 B at decision
  time vs 200 B final), which is why every final-extent proxy
  failed.
- `anal.brokenrefs=true` is diagnostic only: it grows the
  reference `aa` afl 45,021 -> 56,950 lines (+11,930, mostly
  `sym.*`) and must not be landed. Correct key is
  `anal.brokenrefs`; `anal.followbrokenfcnsrefs` does not exist
  (a run with it was a silent no-op, afl byte-identical to base).
- bf assembler landed: `rasm2 -a bf` probe 102/102 assemble +
  19/19 disassemble (`docs/round70/bf_probe.py`); parity
  344 -> 345/558. Shared-path fixes forced by the probe: leading
  IS_SEPARATOR strip per line, exit 1 with no output when
  nothing assembled, unknown-directive error line for `.` lines,
  trailing-comma preservation in `substitute`. Regression:
  `x86.nz` probe still 257/262 (same 5 deliberate misses).
- Round 71 lead: find an offline predictor for gate (a) in our
  own analysis state — for each dispatch, does our walk of the
  dispatch-owning function "complete" (vs stopping early)?
  Measure it against the 16 sites' known gate values (1 follow,
  9 skip, 6 neither) before landing anything. If the predictor
  search stalls, instrument the walk-end reason for the 6
  neither-line sites' dispatch owners.
- Round 71: the completes-gate predictor is an AArch64 port of the
  reference `fcn_walk` frame machine (`aarch64_walk_end()`,
  `crates/anal/src/lib.rs`): a block ending in an indirect branch
  (`br`) returns `R_ANAL_RET_NOP` (0), and the walk's LAST exit
  value is the gate. Validated 16/16 on arm64 libcocos (1 follow /
  9 skip / 6 neither); patch 3 proves the 6 neither sites exit
  via `fcnlen == 0` after reaching full size. The gate must be
  evaluated on the dispatch-OWNING walk, which for the good site
  is the CALLER (0x21b402c), not the switchfn (0x21b40f4, NOP).
  Seed order matters: walks are blocked at earlier-seed SYMBOL
  starts (bin order, `anal.symsort` defaults to 0); non-symbol
  starts never block. R-C (seed-order-aware) measures GOOD 25 BAD
  0 net +25 on our computed R5 targets; the naive any-END rule
  (R-B) is +23 with 2 BAD at 0x19d823c (getThrustPoint false
  positive) — do not land R-B without seed-order blocking.
  R6 firing itself is deferred to round 72: it needs the
  reference arm64 jump-table resolution ported first (our crates
  have no jump-table resolution code at all).
- Round 71: CHIP-8 parity landed by exhaustive probe only
  (65536/65536 vs reference `rasm2 -a chip8 -d`); the plugin is
  decode-only in the reference and our fallback decoder already
  ports it, so no code changed. Parity 345 -> 346/558.

# Status — archive (rounds 23 and older)

Older entries moved out of the main file on 2026-12-05 to keep it readable. Content is unchanged, only relocated.

## Round 23 — coordinator (2026-12-05)

- HEAD `bafb927` at push time (code `663db57` + docs), tree clean,
  parity **244/558**, differential 114/120 from GitHub run
  47446203013, **471 tests** (450 lib + 21 integration/doc).
  Started from HEAD `e8b8cd9` (the user-requested `pdg` wiring,
  1 commit ahead of origin, unpushed) plus a parallel worker's
  `f5e3d8a` (CI artifact upload, Android aarch64 binaries). All
  commits pushed same day. CI 47446202926 **7/7 green**;
  Differential 47446203013 **114/120** (35m24s; 5 mismatch, 1
  ref-error, 0 rust-error); symdiff from its artifact **5,351 →
  3,635 (−32%)**. Full notes in `docs/round23/ci.md`; the docs
  commit with those results triggers follow-up runs owned by
  round 24.
- Differential round 22 (official, folded in this round): GitHub
  Differential 47432168420 on 4503e11: **114/120** (37m49s; 5
  mismatch, 1 ref-error, 0 rust-error). Armeabi libUE4 `aaa;afl`
  MISMATCHED instead of timing out — the reference finished but
  found far fewer functions (67,212 vs our 96,573 words). CI
  47432168134 on 4503e11: **7/7 green** (4m15s). The hardened
  differential gate (rust-error fails, short runs fail) was
  exercised live by run 47432168420. No full local differential
  was run, per the standing order.
- Analysis: broken-walk call gate (reference follows refs only
  on a successful walk; `anal.brokenrefs` defaults false) and a
  `.plt` re-seed after the expansion (safe now that the called
  set is clean-only — the round-18 blanket seeding was
  net-negative because it followed broken walks). Local symdiff
  with `scripts/round8_overlap.py --saved`: **5,351 → 3,645
  (−1,706, −32%)**, armeabi libcocos plt only-ref 1,575 → 134.
  Blanket jump-absorption plt removal tried and fully reverted
  (3,641 → 5,086; only 109 stubs correctly removed vs 1,537
  wrongly removed — most jump-targeted stubs ARE listed by the
  reference, order-dependent). ±4 run-to-run fluctuation from
  HashMap worklist order — noted, not chased. Full notes in
  `docs/round23/analysis.md`.
- Parity: 243/558 -> **244/558** (+1): `xnu_kernelcache`
  (MH_FILESET / MH_PIE+prelink detection, kernel address
  undecoration, numbered sections, pa2va-gated entry;
  diff_probe_kc.py 22/22 vs reference rabin2). Known gaps:
  kexts not ported, prelink plist not validated, rebase info not
  applied. Java NOT done this round. Full notes in
  `docs/round23/parity.md`.
- Benchmarks: the round-22 RSS fix HOLDS on the integrated tree
  (all six fixtures within ~1.5 MiB of bench22-c). But the
  headline armeabi ratios fell (libgame 67.4x → 38.1x, libcocos
  23.6x → 19.4x, libUE4 >63.0x → >50.3x) — bisected to the
  round-22 analysis rework 5b8d520 (1,341 → 2,332 ms on armeabi
  libgame), NOT to round-23 work (f5e3d8a 2,354 ms, bafb927
  2,258 ms). The round-22 headline was measured on bench22-c =
  2848bc0 + fix only, which never contained 5b8d520; the
  integrated tree was never benchmarked until now. Headline vs
  reference: 70.3x / 38.1x / 52.6x / 19.4x / >32.7x / >50.3x —
  still 19–70x faster everywhere. Full notes in
  `docs/round23/benchmarks.md`.
- CI: `f5e3d8a` adds an Android aarch64 binaries artifact upload
  (r2 + 8 tools) so the user can test the build (incl. `pdg`) on
  a real device from GitHub CI instead of downloading the NDK
  locally. Android-aarch64 job only; matrix unchanged, 7 jobs
  Linux + Android.
- Gates verified by the coordinator at the final HEAD (before
  push): `cargo test --workspace` **471 passed, 0 failed** (450
  lib + 21 integration/doc); `cargo fmt --check` clean; `cargo
  clippy --workspace --all-targets` 0 warnings (one
  `unusual_byte_groupings` literal in the new kernelcache code
  was fixed before commit); tree clean after commit. Note: the
  `pdg` worker's "468 lib tests" claim was unverified — the
  verified count at the round-23 base was 447 lib (437 round-22
  + 10 pdg), now 450 with the 3 kernelcache tests.

## Round 22 — coordinator (2026-12-05)

- HEAD `951cc26` at round start (code `2848bc0`), tree clean, parity
  241/558, differential 114/120 from GitHub run 47399642642, 428
  lib tests. All four workers finished; integrated, gates verified
  by the coordinator at the merged tree, pushed same day.
- Differential round 22: official result comes from the GitHub
  Differential workflow on the round-22 code HEAD (run pending at
  push time; the 951cc26 follow-up run 47406397812 measured
  114/120, 4 mismatch + 2 ref-error, 0 rust-error, symdiff not
  recomputed there). Analysis symdiff measured locally with
  `scripts/round8_overlap.py --saved`: **5,366 → 5,351 (−15)**,
  all on armeabi libgame (570 → 555); other three fixtures
  unchanged. No full local differential was run, per the standing
  order.
- Analysis: refined frame-machine `broken` (walk_broken replays
  the reference Enter/Exit frame stack; `last_ret` is NOT sticky),
  below-start follow, frame-stack worklist refactor (fall-throughs
  deferred, jump-first pop — pop order now matches the reference
  op log 30/30 on fcn.002738b4), ICOD gate mirrors the plugin's
  kind-specific RET. All 8 missing ICOD targets recovered + 5
  knock-ons; 4 only-ours removed; exactly 2 added (0x126aa8,
  0x264400 — faithful in isolation, lost only by `aaa` order).
  Top round-23 leads: libcocos `.plt` (1,575 only-ref), the `aac`
  dispatch region, `aaef`, vtable `std::__func`, aaa-order ICOD
  follow. Full notes in `docs/round22/analysis.md`.
- Parity: 241/558 -> **243/558** (+2): `dex` (diff probe 42/42
  across game/minimal/nocode.dex) and `dyldcache` (probe 14/14 vs
  reference `dsc://`). Fixes the probes forced: `reload_bin` no
  longer forces arm64 files to a 32-bit session, and `rabin2 -g`
  segments now read `BinFile.segments` (filtering `sections` by
  `is_segment` always came back empty). `xnu_kernelcache` and
  `java` remain next, in that order.
- Benchmarks: arm32 peak-RSS rise FIXED, not inherent.
  `merge_intervals` pre-sized its output to `raw.len()` (one entry
  per decoded instruction; 5,588,503 capacity vs 50,269 live on
  libUE4 = 88.6 MiB waste) and the whole `ArmWalk` was retained
  per function. New slim `WalkRefs` + grow-from-empty merge
  recovers 65–90% of the rise (libUE4 208.6 → 109.1, libgame 33.9
  → 20.5, libcocos 125.0 → 110.9 MiB); residual +3.1/+7.7/+10.6
  MiB vs round 19 is inherent to the tight-extents + ICOD design.
  `afl` byte-identical on 5/6 fixtures (armeabi libUE4 differs
  only at the 3 known nondeterministic flip addresses). Headline
  `aaa` vs reference: 70.3x / 67.4x / 54.5x / 23.6x / >33.7x /
  >63.0x. Full notes in `docs/round22/benchmarks.md`.
- CI: differential gate hardened — `rust-error` now fails the run
  (our crash/timeout used to pass silently) and short runs (<120
  cases) now fail. Matrix unchanged, 7 jobs Linux + Android.
  Follow-up runs on 951cc26: CI 47406397820 success (7/7),
  Differential 47406397812 failure by design (114/120). Round-22
  runs on the new code HEAD pending at push time.
- Gates verified by the coordinator at the merged tree (before
  push): `cargo test --workspace` 458 passed, 0 failed
  (437 lib + 21 integration/doc); `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets` 0 warnings; tree clean
  after commit. Note: `cargo test` prints a pre-existing
  `warning: unused dependency 'sha2'` (no Cargo.toml changed in
  round 22; sha2 is used by hash/crypto crates) — cargo-level
  warning only, clippy is clean.

## Round 21 — coordinator (2026-12-04)

- HEAD `2848bc0` + docs commit this round (4 stream commits), all
  pushed. Starting state was HEAD `450ce16`, tree clean, parity
  240/558, differential 114/120 from GitHub run 47375781946, 416
  lib tests.
- Differential round 21: official result from the GitHub
  Differential workflow on HEAD `2848bc0` (run 47399642642,
  37m13s): **114/120** — 5 mismatch + 1 ref-error. The 4
  mismatches are the known game-fixture `aaa;afl` cases; the 5th
  is armeabi libUE4 `aaa;afl` (the reference finished this time
  and mismatched, instead of timing out); the ref-error is arm64
  libUE4 `aaa;afl` (reference timeout). Symdiff from the
  artifact's afl outputs: **5,395 → 5,366 (−29)**, independently
  confirming the analysis worker's local measurement exactly
  (246 / 570 / 1,361 / 3,189). No full local differential was run,
  per the standing order.
- Analysis: the 0x76970 ICOD mystery is SOLVED — the reference
  never follows that ICOD ref because its referrer `af @0x30b200`
  fails analysis (back-edge revisit, `anal.recont` false) and
  `r_anal_analyze_fcn_refs` only follows refs after a completed
  analysis (proven: `anal.brokenrefs=true` does create
  `fcn.00076970`). Gated ICOD follow landed with `.init_array`
  seeding (36/44 recovered, 7 added). Top round-22 lead: the
  strict `broken` flag is too strict — `last_ret` is not sticky;
  the 8 still-missing targets need a refined frame-machine /
  fall-through-chain model. Full notes in `docs/round21/analysis.md`.
- Parity: 240/558 -> **241/558** (+1): `bin_wasm` — differential
  probe 66/66 vs live reference 6.2.7 on 6 synthetic fixtures.
  Dex deliberately not started (round-22 candidate).
- Benchmarks: `flow_classify` unified with `classify_with_operands`
  (manual ~120-line mirror deleted); `afl` proof byte-identical
  on 5/6 fixtures, armeabi libUE4 differing only via the known
  run-to-run nondeterminism (proven by an 18-run probe). A/B
  performance-neutral, RSS flat. Headline vs reference `aaa`:
  66.5x / 76.4x / 53.2x / 22.8x / >31.7x / >68.1x. Open item
  flagged: arm32 peak RSS is UP vs round 20 (libgame 27.6 vs
  17.3, libcocos 123.6 vs 103.2, libUE4 194.8 vs 98.6 MiB) in code
  merged between ad50c8e and HEAD — needs one profile before it
  becomes the new baseline.
- CI: run 47399642713 on `2848bc0`: **7/7 green** (5m13s),
  including linux-riscv64 on the new `apt_cross` setup — the
  migration is now proven on the hosted runner, not just locally.
  Local deny + audit exit 0 (0 vulns, 154 crates). The previous
  HEAD's runs were also green: CI 47384445890 7/7, Differential
  47384445929 114/120 (5 mismatch + 1 ref-error).
- Gates at final HEAD (verified by the coordinator):
  `cargo test --workspace` 449 passed, 0 failed (428 lib + 21
  integration/doc); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings; tree clean.

- HEAD `39eec5b` + 3 stream commits this round (analysis,
  parity, benchmarks), all pushed; docs commit follows. CI
  review found no defects, no workflow change. Starting state
  was HEAD `ad50c8e`, tree clean, parity 237/558, differential
  114/120 from GitHub run 47352342726, 403 lib tests.
- Differential round 20: official result from the GitHub
  Differential workflow on HEAD `197a64c` (run 47375781946,
  43m38s): **114/120** — 4 mismatch + 2 ref-error. The 4
  mismatches are the known game-fixture `aaa;afl` cases; the
  2 ref-errors are both libUE4 `aaa;afl` (reference timeout
  at the 600 s case cap — both libUE4 cases timed out this
  run, unlike round 19 where armeabi libUE4 finished and
  mismatched). Symdiff from the artifact's afl outputs:
  **5,395, exactly flat vs round 19** (246 / 599 / 1,361 /
  3,189). No full local differential was run, per the
  standing order.
- Analysis: tight measured function extents landed (`ArmWalk`
  intervals, `Function.extents`, truncate at next function
  start; `pop.w`/`push.w` classifier fix). Gated ICOD follow
  tried under 4 containment rules, all net-negative vs
  baseline 599 (best 602) and reverted in full. Open mystery
  for round 21: `af @0x30b200` never creates 0x76970 despite
  a valid ICOD xref. Notes in `docs/round20/analysis.md`.
- Parity: 237/558 -> **240/558** (+3): `bin_omf`, `bin_le`,
  `bin_pef` — differential probe 61/61. Deferred: `wasm`
  (near-complete port, too big for one round), `dex`,
  `dyldcache`, `xnu_kernelcache`, `java`; `bin_dis`/xtr
  still blocked.
- Benchmarks: bulk decode landed (`FlowStream`, one
  `cs_disasm_iter` per linear run). `afl` proof: bulk vs
  per-instruction twin byte-IDENTICAL on all six fixtures.
  Same-window A/B: libcocos arm32 ~-6%, libUE4 arm32 ~-10%,
  RSS flat; remaining cost is raw capstone C decode, no
  further usage-level win in the decode path. Headline vs
  reference 87.8x/61.8x/56.5x/34.8x/>22.7x/>48.1x (ratios
  not citable as verdict: load-contaminated legs).
- CI: 7/7 green on the previous HEAD; round-20 runs: CI
  47375781904 **7/7 green** (5m25s), Differential 47375781946
  114/120 (failure by design, mismatch gate).

## Round 19 — coordinator (2026-12-04)

- HEAD `e72be4d` + 4 stream commits this round (benchmarks,
  parity, analysis notes, CI), all pushed; docs commit follows.
  Starting state was HEAD `ca6b67b`, tree clean, parity 233/558,
  differential 114/120 from GitHub run 47331864809, 402 lib tests.
- Differential round 19 (GitHub Differential run 47352342726 on
  `e72be4d` — the source of truth; see `docs/decisions.md`,
  "Strategy change"): **114/120** — 5 mismatch + 1 ref-error.
  The 4 mismatches are the known game-fixture `aaa;afl` cases;
  the 5th is armeabi libUE4 `aaa;afl` (the reference finished
  this time and mismatched, instead of timing out); the
  ref-error is arm64 libUE4 `aaa;afl` (reference timeout).
  Symdiff computed from the run's artifact afl outputs:
  **5,395, exactly flat vs round 18** (246 / 599 / 1,361 /
  3,189). No full local differential was run, per the standing
  order.
- Analysis: the DATA mechanism is cracked — `aar` creates zero
  functions; the `aa`-stage only-ref marks come from `af`
  itself via ICOD xrefs from `ldr` pool values, followed only
  when the target passes the reference's `r_anal_data_type`
  gate (first instruction size > 2 AND PUSH, RET, or prelude).
  Three fixes tried and reverted with proof (ungated `aarr`
  port: symdiff 599 → 10,238; gated ICOD follow: 599 → 668;
  branch-target lookahead stop: arm64 libcocos 1,361 → 3,015).
  The blocker is tight measured function extents, which the
  gated follow needs for the reference's existing-function
  check. No code changes from analysis this round; notes in
  `docs/round19/analysis.md`.
- Parity: 233/558 -> **237/558** (+4): `bin_mclf`, `bin_gns1`,
  `bin_ftab`, `bin_rel` — differential probe 64/64. `ftab` has
  no live reference support (6.2.7 never registered it),
  verified by repo tests transcribed from `bin_ftab.c`.
  Deferred: `bin_dis` (Dis VM decoder), xtr plugins (no xtr
  framework).
- Benchmarks: the arm32 `aaa` ~2x regression is root-caused
  and largely fixed — the walk-back/prologue tightening
  predates the regression; the delta is the two new round-17
  stages, and `arm_xref_targets` alone was 33–38% of `aaa`
  (it decoded whole LOAD segments but only records branches
  below `.text`). Fix: scan clamped to `code_start` + borrowed
  slice, single disassembler per `arm_walk`, HashSet sets.
  Same-window A/B: libUE4 arm32 fully recovered (+2%, was
  +80%), libgame arm32 +36% (was +114%), libcocos arm32 +69%
  (was +98%); peak RSS fully recovered everywhere. `aaa; afl`
  byte-identical to the clean HEAD binary on all six fixtures.
  sha256 +38% watch item closed (load noise, does not
  reproduce). Headline vs reference: `aaa` 78.2x / 68.2x /
  49.3x / 24.4x / >32.8x / >69.5x. Open: bulk decode for the
  two new stages (remaining +69% on libcocos).
- CI: run 47352342895 on `e72be4d`: **7/7 green**. Local deny +
  audit exit 0 (0 vulns, 154 crates). One comment-only workflow
  fix (differential runtime "~1-1.5 h" → "~30-45 min"). Matrix
  still 7 jobs, Linux + Android only. Watch item: linux-riscv64
  still builds via `cross` 0.2.5 (same latent cold-cache risk
  as the ARM jobs had).
- Gates at final HEAD (verified by the coordinator):
  `cargo test --workspace` 424 passed, 0 failed (403 lib + 21
  integration/doc); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings; tree clean.

## Round 18 — coordinator (2026-12-04)

- HEAD `f91189d` + 5 commits this round (analysis, parity,
  benchmarks, CI, docs). Round 17 was finished first by this
  coordinator: HEAD `08b6232`, tree clean, 387 lib tests, parity
  215/558, differential 114/120 with symdiff 5,385, CI run
  47308249420 7/7 green.
- Differential round 18 (GitHub Differential run 47331864809 on
  `f91189d` — the NEW source of truth; see `docs/decisions.md`,
  "Strategy change"): **114/120** — 4 mismatches + 2 ref-errors
  (both libUE4 reference `aaa` timeouts). Overlap measured by the
  coordinator from the run's artifact: symdiff **5,385 -> 5,395
  (+10, flat)**: arm64 libgame 246 (flat), armeabi libgame 614 ->
  599, arm64 libcocos 1,361 (flat), armeabi libcocos 3,164 ->
  3,189. All 4 `aaa;afl` word sets still differ, so the headline
  stays 114/120. Two local driver runs were killed by VM restarts
  before finishing; their partial output (`target/r2diff-ref18c`)
  is scratch, not cited.
- Analysis: round-17 recall-loss buckets on armeabi libgame fully
  recovered (CALL-from-both 54 -> 0, no-xref 20 -> 0, method.*
  only-ref 116 -> 3) via removing the 512-instruction cap and
  restricting vtable-xref sources to below `.text`. Two ideas
  reverted with proof: PLT provenance seeding (net negative; the
  reference `aa`-only run contains none of the probe stubs) and
  the vtable-start break rule (measured no-op — secondary headers
  already end the run). Libcocos recall loss stands: only-ref
  1,620 (1,575 `.plt` + 45 `.text`); only-ours 1,569 (883 plt +
  686 text). Remaining leads: 180 XREF-from-refonly-fn clusters
  on libgame (sweep-sync / JMP-only entry), 45 `.text` + 1,575
  `.plt` on libcocos, ~29 false vtable methods need a DATA-xref
  pass over `.data.rel.ro`, std:: vtable registration still
  uncracked.
- Parity: 215/558 -> **233/558** (+18): `muta_cps2` (hash 51/51),
  9 breakpoint plugins, 3 ESIL plugins, bin
  ningb/pdp11/xcoff64/s390/pebble — all differential-verified vs
  the live reference 6.2.7.
- Benchmarks: quiet re-run at HEAD `08b6232`: `aaa` 73.7x /
  49.8x / 55.5x / 20.4x / >34.2x / >39.6x; search 6.0–8.6x
  faster, 3.3x lighter on RSS. REGRESSION: arm32 `aaa` ~2x slower
  vs round-17 quiet values (libgame 808 -> 1,726 ms, libcocos
  5,808 -> 11,516 ms, libUE4 8,386 -> 15,138 ms), RSS +24–41%,
  arm64 flat — attributed to the round-17 analysis work
  (function-boundary tightening with walk-back); still 20–74x
  faster than the reference everywhere. Watch item: clean
  sha256-100MiB +38% on an unchanged code path — re-measure next
  round.
- CI: run 47331864537 on `f91189d`: **7/7 green**. Differential
  run 47331864809: failure by design (4 mismatches). Local
  `cargo deny check` exit 0, `cargo audit` exit 0 (0 vulns, 154
  crates). Workflow review: comment-only fixes (128 -> 154
  locked crates, 2 allowed warnings). Matrix still 7 jobs,
  Linux + Android only.
- Gates at final HEAD (verified by the coordinator): `cargo test
  --workspace` 423 passed, 0 failed (402 lib + 21
  integration/doc); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings; tree clean.

## Round 17 — coordinator (2026-12-04)

- HEAD `4831ae1` + 5 commits this round (analysis, parity,
  benchmarks, CI, docs). CI run 47285291512 on `4831ae1` was 7/7
  green at round start; the GitHub differential run 47285291453
  was still in progress.
- Differential round 17 (`target/r2diff-ref17/summary.tsv`, one
  full driver run with the round-16 binary): **114/120** — 3
  mismatches + 3 ref-errors (arm64 libcocos reference `aaa`
  timed out this time — timing variance, not a regression).
  Coordinator re-verified with the NEW release binary:
  targeted `aaa;afl` on all 4 game fixtures vs round-16
  reference afl (`target/r2diff-ref17-final-overlap`): symdiff
  **7,689 -> 5,385 (-2,304, -30%)**: arm64 libgame 246 (flat),
  armeabi libgame 1,083 -> 614 (only-ours 918 -> 348, only-ref
  165 -> 266), arm64 libcocos 1,361 (flat), armeabi libcocos
  5,609 -> 3,164 (-44%). All 4 `aaa;afl` word sets still
  differ, so the headline stays 114/120.
- Analysis: lead 1 cracked — the reference's `_anal_calls`
  sweep strands itself on 2-mod-4 addresses after a Thumb flip
  (codealign trap), losing 333 KiB of calls, proven with an
  `r_anal_op` LD_PRELOAD shim trace; the faithful sweep
  reproduces 15,534/15,537 targets, 0 extra. `aa` hints worklist
  (122,052 hints; computed map matches the reference `ah` dump
  with 916 missing / 16,533 extra / 0 conflicts). Vtable
  truncation rule confirmed: break when the next slot's address
  has xrefs (59 xref'd slots explain 263/367 method only-ours;
  367 -> 104). Both PLT-seed fixes rejected (expansion-seed
  symdiff 4,510; aa-hint-seed 6,622; plain seed 3,164 best) —
  the clean fix needs provenance tracking in the expansion
  (round-18 item). Remaining: 1,575 missing + 883 extra `.plt`
  stubs on armeabi libcocos; `.text` only-ours 661 / only-ref 45.
- Parity: 193/558 -> **215/558** (+22): all 22 `muta_charset_*`
  plugins, **360/360** differential vs the live reference
  6.2.7 (`rahash2 -L`/`-E`/`-D`, r2 `ps`, `w`+`p8`, config
  charset keys). The parity.md summary header was reconciled
  (it still said 186). Deferred with reasons: `muta_cps2`
  (799-line Feistel port), pcap/le/omf (full-round ports).
- Benchmarks: re-measured at HEAD `4831ae1` (benchmarks worker
  built the round-16 binary in a pinned worktree
  `target/bench17`, removed after): headline `aaa` 72.2x /
  110.5x / 57.3x / 39.0x / >32.5x / >71.5x; search 4.9–7.8x
  faster, RSS 4.9–5.0 MiB vs 16.4–16.5 MiB reference. Nothing
  slower/heavier than the reference anywhere. Coordinator-
  measured cost of the NEW analysis code (quiet window, load
  ~1.1, two runs each): arm32 `aaa` ~2x vs the round-16 binary
  (libgame 1.68 s vs 0.81 s; libcocos 11.3 s vs 5.8 s), arm64
  flat (libcocos 6.94–7.20 s vs 6.99 s) — the faithful sweep +
  aa-hints worklist; still 20–52x faster than the reference on
  those legs; round-18 item to profile.
- CI: differential run 47285291453 on `4831ae1`: completed
  failure by design, measured 114/4/2 — identical to local
  round 16. `cargo deny check` exit 0, `cargo audit` exit 0
  (0 vulnerabilities, 154 locked crates); RUSTSEC-2026-0620
  fix holds. One real defect fixed: `actions/upload-artifact`
  v4 -> v7 in `differential.yml` (v4 runs on the removed Node
  20 runtime). Matrix still 7 jobs, Linux + Android only.
- Gates at final HEAD (verified by the coordinator): `cargo test
  --workspace` 408 passed, 0 failed (387 lib + 21
  integration/doc); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings; tree clean. One
  pre-existing cargo warning (r2crypto unused `sha2` dep) is
  not a clippy warning and is unchanged this round.
- CI fix, same day: the push's CI run 47303136278 went 5/7 —
  linux-aarch64 and linux-armv7 failed in `cross build` on
  curve25519-dalek 5.1.0's build script (GLIBC_2.25 not found in
  the cross 0.2.5 Ubuntu 16.04 container; the earlier 7/7 run
  only passed on a warm cache). Both jobs now build with plain
  cargo + apt cross gcc (same pattern as the Android 64-bit jobs);
  matrix stays 7 jobs. See `docs/decisions.md`, "Round 17 — CI
  fix". Re-run 47308249420 on the fix commit `3d8e158`: **7/7
  green** (verified via gh CLI), including both fixed jobs.

## Round 16 — coordinator (2026-12-04)

- HEAD `6fd4766` + 5 commits this round (analysis, parity,
  benchmarks, CI, docs). A commit `6fd4766` landed mid-round from
  outside the round (new GitHub differential workflow,
  `.github/workflows/differential.yml`, running the 120-case driver
  on hosted runners); first run 47267491750: 114 match, 5 mismatch,
  1 ref-error (the known 4 plus armeabi libUE4 `aaa`, which did not
  time out on the runner).
- Differential round 16 (`target/r2diff-ref16-diff/summary.tsv`,
  one full driver run): **114/120** — 4 mismatches all `aaa;afl`
  on the game fixtures, 2 ref-errors (reference `aaa` timeouts on
  libUE4). Symdiff **8,033 -> 7,689 (-344)**: arm64 libgame 246
  (flat), armeabi libgame 802 -> 473 (ThumbScan hints + exact PLT
  sweep), arm64 libcocos 1,361 (flat), armeabi libcocos 5,624 ->
  5,609 (PLT only-ours 4,233 -> 4,210, only-ref 97 -> 67).
- Analysis: faithful `thumb_scan` port + exact sweep reproduces
  the reference's hint set on libgame but the libcocos gap stays
  (decoder/sync difference is the remaining lead — compare the two
  sweeps' decode streams around a known miss, e.g. 0xeaebe8).
  The std:: vtable method-registration failure is still uncracked.
  The analysis worker hit a context limit mid-round and died
  without a final report; its work (ThumbScan, exact sweep, vtable
  notes in `docs/round16/analysis.md`) was in the tree and verified
  by the coordinator, and its driver run completed (114/120 above).
  The `anal` file was contested mid-round (benchmarks landing via
  `cp` overwrote it once; analysis re-applied on top; no duplicate
  definitions, full suite green) — future landings must merge by
  diff/patch, not whole-file copy.
- Parity: 186/558 -> **193/558** (+7): `rabin2 -e` entries
  (160/160), bootimg + avr formats, blowfish/serpent/ed25519
  hash plugins (38/38), nso (reference `rabin2` cannot open NSO
  at all; verified 5/5 via `r2 -e io.cache=true`), xalz IO via
  `lz4_flex` (3/3). Deferred with reasons: pcap, le, omf (each a
  full-round port with its own subsystem), xtr_xalz (no xtr
  framework exists).
- Benchmarks: the real expansion-cost fix landed —
  `disassemble_one` now uses `cs.disasm_iter` (no window decode,
  no `Vec` alloc). Pairs A/B: arm32 `aaa` -71.9% / -49.9% /
  -75.1% (2.0x–3.9x); arm64 controls ~0. Six-fixture headline:
  90.0x / 101.2x / 50.6x / 42.7x / >22.9x / >51.9x (arm32 ratios
  roughly doubled). `afl` byte-identical on 5/6 fixtures; armeabi
  libUE4 differs by 14 addresses (net +5 in-ref vs the reference,
  arbitrated via the GitHub differential artifact). IT-block
  finding: capstone keeps IT state in the handle and
  `disasm_iter` does not reset it — fixed with condition-strip +
  conditional fall-through in `arm_expand_calls`.
- CI: comment-only fix (stale "13 jobs" -> "7"); deny/audit
  exit 0, capstone-free crates check clean on all 7 CI targets.
  No matrix change. A new differential workflow exists (see
  above); it fails while any case mismatches, by design.
  After the push, CI run 47284252801 went 6/7: only
  linux-x86_64 failed, on `cargo audit` — RUSTSEC-2026-0620
  in curve25519-dalek 4.1.3, pulled in by this round's ed25519
  plugin. Fixed the same day (commit 70f0dc7): ed25519-dalek
  2 -> 3.0.0 (curve25519-dalek 5.1.0, patched); audit/deny
  exit 0 locally, 370 lib tests pass. Re-run pending.
- Gates at final HEAD (verified by the coordinator): `cargo test
  --workspace` 391 passed, 0 failed (370 lib + 21 integration/doc);
  `cargo fmt --check` clean; `cargo clippy --workspace --all-targets`
  0 warnings; tree clean.

## Round 15 — coordinator (2026-12-04)

- HEAD `acda9b3` + 5 commits this round (CI fixes, analysis, parity,
  benchmarks, docs). Commits: CI fixes for run 47245710105
  (`scr.utf8` locale test + Android 64-bit NDK clang linkers),
  analysis (mode-aware PLT scan + `read_at` addr-0 fix, differential
  114/120, symdiff flat 8,033), parity 180/558 -> **186/558** (+6),
  benchmarks (hoist dropped as unproven, load guard, libUE4 arm32
  headline), docs.
- Differential round 15 (`target/r2diff-ref15b/summary.tsv`, one full
  driver run, ~41 min): **114/120** — 4 mismatches all `aaa;afl` on
  the game fixtures, 2 ref-errors (reference `aaa` timeouts on
  libUE4). The first driver run measured 110/120 with 4 new `pd 10
  @ entry` mismatches — a regression from the parity worker's new
  `read_at` vaddr->offset translation (non-alloc sections carry
  sh_addr 0, so vaddr 0 read `.comment` bytes as code); fixed the
  same round (skip addr-0/offset-nonzero sections), `pd`-only
  re-run 6/6 match, full re-run back to 114/120 with `aaa` word
  counts byte-identical to round 14. Symdiff **8,033, exactly flat**
  vs round 14: arm64 libgame 246, armeabi libgame 802, arm64
  libcocos 1,361, armeabi libcocos 5,624 (of which 4,233 PLT stubs).
- Analysis: PLT mechanism proven exactly — sweep-only `.plt` targets
  with the reference's post-`aa` hints merged give 12,117, exactly
  the reference's `aa+aac*` count. Generating those hints stays
  unsolved (faithful thumb-scan simulation gives 0 on libcocos).
  Libgame virtuals: corrected `r_anal_vtable_parse_at` confirmed
  (break checks the NEXT slot address); truncation real but small.
  The std:: cluster registers zero `method.*.virtual_*` for unknown
  reasons — uncracked.
- Benchmarks: hoist dropped (timing does not prove out; noise floor
  exceeds its theoretical max). Load guard closed
  (`scripts/bench_common.py`, limit 2.0). Armeabi libUE4 `aaa`
  measured for the first time: 33,566.9 ms / 96.9 MiB vs reference
  timeout > 600 s -> > 17.8x. Six-fixture `aaa` headline complete:
  100.6x / ~56.8x / 50.8x / 22.3x / > 32.1x / > 17.8x.
- CI: run 47245710105 (commit 43c95d0) had 3 failures
  (`typed_get_set` locale test; android-aarch64/x86_64 `-lunwind`
  link failures). Fixed this round (commit `328d556`): the test now
  asserts the `scr.utf8` default tracks the locale probe; the two
  Android jobs link with the NDK's clang driver via Cross.toml
  passthrough. Re-run 47262606956: 5 green, 2 red — the test fix is
  confirmed, but the clang-linker fix did NOT work (that clang
  delegates to the same GNU ld, which still cannot find `-lunwind`).
  Follow-up (commit `c764d8c`): the two Android 64-bit jobs now
  build with plain cargo against the runner's preinstalled modern
  NDK. Re-run **47263992273: 7/7 GREEN** — the first green hosted
  CI run. Completion criterion (4) CI is now MET (hosted run green;
  the repo is private, Linux + Android matrix per user request).
- Gates at final HEAD (verified by the coordinator): `cargo test
  --workspace` 372 passed, 0 failed (351 lib + 21 integration/doc);
  `cargo fmt --check` clean; `cargo clippy --workspace --all-targets`
  0 warnings; tree clean.

## Round 14 — coordinator, resumed (2026-12-04)

- The user stopped the work mid-round at ~06:53 WIB; resumed at
  07:00 WIB on the uncommitted tree. The analysis worker had
  finished; parity and benchmarks+CI workers were cancelled
  mid-way. A resume coordinator re-verified their work with
  three new workers, then integrated and committed.
- HEAD `6ceaa07` + 5 commits this round (analysis, parity,
  benchmarks, CI, docs). Commits: analysis (thunk rule + PLT
  sweep fidelity, differential 114/120, symdiff 8,320 ->
  8,033), parity 171/558 -> **180/558** (+9), benchmarks
  (capstone STAY on 0.14 + expansion cost, headline
  re-measured), CI (concurrency group), docs.
- Differential round 14 (`target/r2diff-ref14-diff/summary.tsv`,
  one full driver run, ~41 min): **114/120** — 4 mismatches all
  `aaa;afl` on the game fixtures, 2 ref-errors (reference
  `aaa` timeouts on libUE4). Verdicts identical to round 13,
  no case flips. Symdiff **8,320 -> 8,033** (-287): armeabi
  libgame 1,082 -> 802 (thunk rule), armeabi libcocos 5,631 ->
  5,624 (PLT over-seeding still unfixed: the reference's
  suppression comes from its `aa` hint-writing closure, which
  a pass-2 cannot reproduce — 0 Thumb modes out of 20,767
  entries). Arm64 outputs byte-identical to round 13.
- Parity: 171/558 -> **180/558** (+9): 7 config groups (asm,
  scr, anal, dbg, cmd, graph, http; 480 vars), bin format p9
  (diff 12/12), arch z80 disassembler (diff 1792/1792). All 9
  items re-verified from scratch by the resume worker.
  Demangler port ruled not tractable this round (reference
  Itanium demangler is 2,499 lines of C).
- Benchmarks: capstone decision STAY on 0.14 (pure decode
  AArch64 +29.3% on 0.14; pinning would cost sh_cs, tricore_cs,
  6502_cs plus the disasm_iter RSS win). ARM32 expansion cost
  re-quantified: +63.7% libgame, ~+17% libcocos (clean
  cross-check; the +60% A/B leg was load-inflated), +13.9%
  libUE4. Headline vs reference re-measured (5 fixtures;
  armeabi libUE4 never ran — compare_round14.json has 5, not
  6). Two methodology incidents recorded: run-1 A/B numbers
  invalid (main checkout's target/ rebuilt mid-round; JSONs
  preserved as `*-run1-invalid.json`, never cite), and the
  compare run's libgame-arm32 block load-contaminated (3.1x
  too high). Lesson: never benchmark the main checkout's
  target/ — always a pinned worktree.
- CI: deny + audit green; concurrency group added
  (`${{ github.workflow }}-${{ github.ref }}`,
  cancel-in-progress). Still no remote — no hosted run
  possible until the user creates a GitHub repo and adds the
  remote.
- Verified by the coordinator on the final tree: `cargo test
  --workspace` 366 passed, 0 failed; `cargo fmt --check`
  clean; `cargo clippy --workspace --all-targets` 0 warnings;
  tree clean.

## Round 13 — coordinator (2026-12-04)

- HEAD `20f9cad` + 5 commits this round (analysis, parity,
  benchmarks, CI, docs). Commits: analysis (vtable SDB/NAME_BUF
  drops + `__func` spelling, differential 114/120, symdiff
  10,202 -> 8,320), parity 156/558 -> **171/558** (+15),
  benchmarks (round-9 vs round-10 + capstone 0.13 vs 0.14 A/B,
  disasm_iter streaming fix), CI (permissions + timeout
  hardening), docs.
- Differential round 13 (`target/r2diff-ref13/summary.tsv`,
  one full driver run): **114/120** — 4 mismatches all
  `aaa;afl` on the game fixtures, 2 ref-errors (reference
  `aaa` timeouts on libUE4). Symdiff **10,202 -> 8,320**:
  armeabi libcocos only-ours 7,416 -> 5,534 (4,230 of them
  `fcn.*` in `.plt`), only-ref 97, name-agree 54,516/60,022;
  all other fixtures byte-identical to round 12. The vtable
  gap is closed: the reference drops classes whose SDB key is
  >= 255 chars and vtables whose mangled name is >= 256 bytes
  (showAsync root cause), and our `__func` spelling now matches
  the reference demangler. Remaining gap is arm32 over-seeding,
  dominated by the 4,230 PLT stubs the reference skips (we
  create 18,089 `.plt` functions vs ~13,880 reference;
  sym.imp agrees 503 vs 503) — top lead for round 14.
- Parity: 156/558 -> **171/558** (+15): search + dir config
  groups, 10 bin formats (hunk, zimg, off, smd, msx, nro, bf,
  tic, mbn, dmp64; diff 48/48), 2 arch items (i8080, gb; diff
  768/768 opcodes), 1 IO backend (ar://, lib://; diff 6/6).
  Two real bugs fixed along the way: search.maxhits=0 is
  "no limit" in the reference (was "no hits"), MSX BIN header
  padding. Skipped: sbpf_cs, prg, wasm/dex/java/nso/p9,
  sh/tricore/xtensa/avr/z80, endian plumbing (unlocks no
  unchecked item), remaining config groups.
- Benchmarks: recursive-expansion cost ISOLATED (round-9 vs
  round-10 A/B): arm64 `aaa` no cost (-1% to -8%), arm32
  +34–102% at unchanged RSS. Capstone 0.13 vs 0.14 ISOLATED
  on identical code: pure AArch64 decode +34.8%, `aaa` arm64
  +21–60%, arm32 +6–7% — the post-round-10 slowdown is the
  capstone bump (bundled C 5.0.0 -> 5.0.6), not round-11/12
  work. Fix applied: `disassemble_tolerant_short` streams with
  `cs.disasm_iter` — `aaa` RSS libgame arm64 98.0 -> 36.7 MiB,
  libUE4 arm64 432 -> 386 MiB, `afl` byte-identical; time gain
  only -2–5% (does not recover the decoder cost). Headline vs
  reference re-measured: `aaa` 68x/31x (libgame), 54x/21x
  (libcocos), >32x/>20x (libUE4, ref timeouts); nothing
  measured slower or heavier than the reference anywhere.
  Raw JSONs in docs/benchmarks/raw/ (ab-round9, ab-capstone,
  ab-iter, compare_round13). Host vCPU drifts ~±40% between
  quiet windows — only same-window A/B deltas are trustworthy.
- CI: `cargo deny check` exit 0, `cargo audit` exit 0 (0
  vulns); capstone-free crates check clean on all 12 targets;
  actions/runner labels re-verified current (checkout v7.0.1,
  rust-cache v2.9.3). Hardening only: `permissions:
  contents: read`, `timeout-minutes: 60`. Still no remote — no
  hosted run possible until the user creates a GitHub repo +
  remote (blocked on the user, not asked).
- Gates on the final tree: `cargo test --workspace` 330 lib
  tests pass, 0 failed; `cargo fmt --check` clean; `cargo
  clippy --workspace --all-targets` 0 warnings.
- Still not done: differential 120/120 (4 `aaa` cases, now
  PLT over-seeding), parity 171/558, CI green (blocked on
  repo creation), arm32 recursive-expansion cost and capstone
  0.14 decode cost unrecovered.

## Round 12 — coordinator (2026-12-03)

- HEAD `3d7fadf` + docs commit (this round). Commits:
  `8b82222` parity 125/558 -> 156/558, `a54c66a`
  benchmarks/CI (A/B script, deny/audit green, no workflow
  change), `3d7fadf` analysis notes (no code change).
- Differential round 12 (`target/r2diff-ref12-diff/summary.tsv`,
  one full driver run, 43 min): **114/120** — the `pd` fix is
  confirmed (arm64 libcocos `pd 10 @ entry` now matches), 4
  mismatches all `aaa;afl` on the game fixtures, 2 ref-errors
  (reference `aaa` timeouts on libUE4). Function overlap flat
  vs round 11: symdiff **10,202** (arm64 libgame 246, armeabi
  libgame 1,082, arm64 libcocos 1,361, armeabi libcocos 7,513).
  Correction: an early coordinator overlap run reported 25,718
  by omitting `--saved` (it silently read round-7 outputs);
  stale JSONs deleted, corrected numbers cross-checked — see
  `docs/decisions.md`, "Round 12 — coordinator note".
- Analysis: the vtable-xref truncation hypothesis is RULED OUT
  (`axt` empty in every state; the reference's own `av` parses
  all 9 slots). The loss is at method registration in
  `r_anal_rtti_recover_all` / `avrr` — next test is `av` in the
  avrr-time session and the `r_anal_class_create` return for
  the long demangled name. Arm64 libcocos only-ref is 145, same
  as round 11; no cheap recall win (merge tradeoff, jump-table
  feature, `b`-target dead end). No code changed.
- Parity: 125/558 -> **156/558** (+31): 22 config groups, 6 bin
  formats (psxexe, z64, sms, sfc, dol, uf2), 3 arch items
  (6502_cs, ppc_cs, sparc_cs), all verified vs the reference.
  Known gap: no endian parameter in our disassembler (PPC LE,
  SPARC BE). Skipped: search/dir groups, sbpf_cs, prg,
  wasm/dex/java/tic/nro/p9.
- Benchmarks: quiet A/B round-10 tree vs current tree
  (`scripts/ab_round10.py --run`, alternating, load 0.52 ->
  1.05): current is SLOWER on `aaa` on all six fixtures —
  arm64 +31–60%, arm32 +7–11%, RSS flat. This measures the
  post-round-10 delta, NOT the recursive-expansion cost
  (round-10 tree already contains it); that still needs a
  round-9 vs round-10 A/B. Prime suspect is the capstone
  0.13 -> 0.14 bump (arm64-concentrated, counts flat, RSS
  flat) — unproven. Still far faster than the reference
  everywhere. Raw JSON: `docs/benchmarks/raw/ab-round10-aaa.json`.
- CI: `cargo deny check` exit 0, `cargo audit` exit 0 (0 vulns);
  capstone-free crates check clean on all 12 targets;
  full-workspace cross still fails only on capstone-sys missing
  target gcc; `cross` still unusable (no container engine).
  Still no remote — no hosted run possible until the user
  creates a GitHub repo + remote (blocked on the user, not
  asked).
- Gates on the final tree: `cargo test --workspace` 324 pass
  (303 lib), 0 failed; `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings.
- Still not done: differential 120/120 (4 `aaa` cases),
  parity 156/558, CI green (blocked on repo creation),
  `aaa` wall-time regression vs round-10 tree.

## Round 11 — analysis (2026-12-03)

- Analysis: shadowed-start fix landed — `drop_shadowed_functions`
  now never merges away a symbol-named start (the reference
  analyzes every valid symbol as its own function). Recovers
  `__adddf3` at 0x310e74 on armeabi libgame (a 4-byte libgcc
  `__subdf3` stub falls through into it). Armeabi libgame:
  only-ref 165 -> 164, only-ours unchanged at 918, symdiff
  1,083 -> 1,082 (fast iteration vs saved round-10 ref afl;
  full differential round 11 still running at time of
  writing). Regression test
  `analyze_keeps_symbol_after_fallthrough_stub`. My crates are
  green (`r2anal` 35, `r2core` 33 — the 33rd is a sibling
  worker's test in the same crate; the workspace-wide
  `cargo test --workspace --lib` currently fails in `r2arch`
  on a sibling's in-flight BPF change, not on analysis
  code).
- (a) PLT-stub omission: mechanism narrowed to r2's
  recursive-descent analysis state — `aac` after `aa` sets
  the CALL xref but `r_core_anal_fcn` does not create the
  stub function, while manual `af` does, and no function
  contains the stub after `aa`. Replicating it would need
  r2's `fcn_walk` visited/containment semantics; judged out
  of scope, documented as an artifact (see `docs/decisions.md`,
  "Round 11 — analysis").
- (b) `__func` vtable slots: vtable-set hypothesis ruled out
  by measurement (all 2,249 omitted slots on armeabi
  libcocos sit in vtables the reference's `av` finds).
  Mechanism found in reference source: `r_anal_vtable_parse_at`
  truncates a vtable at the first slot whose address in the
  vtable carries an xref. Not implemented this round — it
  needs a data-xref graph our pipeline does not yet compute;
  round-12 item (see `docs/decisions.md`).
- (c) Literal-pool-ref scan: implemented (decode-based walk
  + a faithful `r_anal_check_fcn` gate), measured, and
  REVERTED — with the gate it added 739 only-ours and
  recovered 10 while losing 10 (net only-ref change 0,
  symdiff 1,083 -> 1,822 on armeabi libgame). The reference's
  headline pool targets are Thumb PIC GOT offsets it
  misreads as function addresses, created via a path that
  bypasses its own `check_fcn` gate (scores exactly 5, not
  > 5). See `docs/decisions.md` ("Round 11 — analysis").
- Differential round 11 (`target/r2diff-ref11/summary.tsv`,
  one full driver run, no restart): **113 match, 5 mismatch,
  2 ref-errors** of 120 (round 10: 114/120). The 2 ref-errors
  are reference `aaa` timeouts on libUE4, as always. Four
  mismatches are the `aaa;afl` word-set comparison on the game
  fixtures; function-level overlap moved only on armeabi
  libgame (only-ref 165 -> 164, symdiff total 10,203 ->
  10,202). The fifth mismatch is new: `r2 pd 10 @ entry` on
  arm64 libcocos, caused by the capstone 0.13.0 -> 0.14.0 bump
  decoding AArch64 UDF as `udf` instead of `invalid` (see
  `docs/decisions.md`, "Round 11 — analysis", and
  `docs/differential.md`, "Round 11"). Parity and
  benchmarks/CI are other workers' streams this round; see
  their sections.

## Round 10 (2026-12-03)

- Parity: **107/558 -> 118/558** (+11, all verified by a repo
  test and a CLI check against the reference where feasible):
  arch m68k_cs / s390 / xcore_cs / m680x_cs / tms320 / evm /
  bpf_cs (capstone-wired, 58/58 differential battery), bin
  te / nes / bios / wad (synthetic fixtures, `rabin2`
  comparison). Lib tests 238 -> 275. See `docs/decisions.md`
  ("Round 10 — parity").
- Analysis: root cause of the libgame recall loss found —
  `map_symbols` masked the Thumb low bit for all ARM Func
  symbols, so the sweep decoded everything as ARM. Fixed
  with `Symbol.thumb`, `blx` mode-switch, and a mode-aware
  recursive call expansion. Armeabi libgame: both 10,686 ->
  11,353, only-ref 832 -> 165, only-ours 1,185 -> 918.
  Single-slot vtables are a pure win (+13 both). Still open:
  PLT-stub omission is order-dependent (`aa`-before-`aac`
  suppression), no static discriminator found; `__func`
  vtable slot omission is r2 class-DB method-flag semantics,
  not xref truncation. See `docs/decisions.md`
  ("Round 10 — analysis").
- Differential round 10 (`target/r2diff-ref10/summary.tsv`,
  one full driver run + resume after a VM restart killed the
  first run mid-fixture-3): **114 match, 4 mismatch, 2
  ref-errors** of 120 — same headline as rounds 6-9. All 4
  mismatches are `aaa;afl` on the game fixtures; the 2
  ref-errors are reference `aaa` timeouts on libUE4. Overlap
  moved only on armeabi libgame.
- Benchmarks round 10 (`docs/benchmarks/raw/compare_round10.json`):
  `aaa` libgame arm32 2,658 ms vs 87,989 ms reference (round
  9: 1,877 ms — the recursive expansion costs +41.6%);
  libUE4 arm32 `aaa` 26.8 s at 96.1 MiB RSS (round 9: 31.8 s
  at 402 MiB). Arm32 `aaa` RSS collapsed on all three
  fixtures (88.4 -> 15.8, 218.0 -> 100.9, 402.0 -> 96.1
  MiB) — verified real with an independent `getrusage`
  re-measurement, cause unknown, needs a profile/bisect.
  Search RSS 4.6-4.7 MiB vs 16.4-16.5 MiB reference.
  Nothing is slower/heavier than the reference anywhere.
- CI: rust-cache v2, `--locked` gates, `cargo audit` on the
  host-Linux job (0 vulnerabilities). `cargo-deny` rejected
  (Unicode-3.0 not in the allowlist). **No remote exists** —
  no hosted run is possible until the user creates a GitHub
  repo and adds the remote (needs the user's account, not
  done). Expected first hosted run: 12/13 green. See
  `docs/decisions.md` ("CI round 10").

## Round 9 (2026-12-03)

- Parity: **94/558 -> 107/558** (+13, all verified by a repo test
  and a CLI check against the reference where feasible):
  demanglers demangle_pascal / demangle_dlang / demangle_ibmxl
  (faithful ports incl. the reference's `I`-storage-class
  rejection in D), hash/transform base91 / punycode / bech32 /
  AES key wrap (RFC 3394) / `add` checksum, IO backends cyclic /
  bits (all three reference R2R vectors byte-for-byte), arch
  6502 (full 256-opcode table) / chip8 / brainfuck
  disassemblers (CLI output matches the reference exactly).
  Lib tests 212 -> 238. See `docs/decisions.md`
  ("Round 9 — parity").
- Analysis: 32-bit ARM is now reachability-only — no blind
  prologue scan; functions come from entry/symbols/imports/PLT/
  `.init_array`/vtables plus a mode-aware `aac`-equivalent call
  sweep. Net overlap: armeabi libcocos only-ours 16,056 ->
  7,416 (`both` +36), armeabi libgame only-ours 2,462 -> 1,185
  (`both` -670, tail-call/`aar`-only functions lost); arm64
  libcocos only-ref 191 -> 145. `class.`/`method.` naming
  implemented from `r_core_bin_classes`: name agreement +7,298
  on armeabi libcocos, +6,959 on arm64 libcocos. Latent
  `add_functions_sorted` duplicate bug fixed (dropped both
  copies; now keeps existing). Still open: PLT-stub
  discriminator for defined symbols (ruled out: `anal.plt`,
  `anal.imports`, `sym.plt.*` flag, hints, valid flag, relocs,
  `afva`/entries), `__func` vtable truncation at the first
  xref'd slot (needs `aar`-level analysis), libgame recall
  loss (832 only-ref, reachable only via `b` tail-calls /
  `aar`/`aaef`). See `docs/decisions.md` ("Round 9 — analysis").
- Differential round 9 (`target/r2diff-ref9/summary.tsv`, one
  full driver run, ~40 min): **114 match, 4 mismatch, 2
  ref-errors** of 120 — same headline as rounds 6–8. All 4
  mismatches are `aaa;afl` on the game fixtures; the 2
  ref-errors are reference `aaa` timeouts on libUE4. Word gaps
  on the `afl` cases: armeabi libcocos only-rust 18,043 /
  only-ref 4,242; armeabi libgame 3,249 / 2,692; arm64
  libcocos 6,292 / 4,435; arm64 libgame 1,100 / 858. The first
  full run was killed by a VM restart mid-way (uptime reset,
  no OOM evidence); the re-run completed. Function-level
  overlap improved underneath the headline (see the Analysis
  bullet): armeabi libcocos only-ours 16,056 -> 7,416.
- Benchmarks round 9 (`docs/benchmarks/raw/compare_round9.json`):
  the round-8 `aaa` wall-time rise was a quadratic in
  `Core::add_function_with_size` (push + full `sort_by_key`
  after every insert); fixed by binary-search insert, `afl`
  output byte-identical. libUE4 arm32 `aaa` 87.1 s -> 31.8 s
  at 402 MiB RSS (reference still times out >600 s); libgame
  arm32 `aaa` 1,877 ms vs 104,878 ms reference. Search RSS is
  now below the reference everywhere: `rafind2` uses a new
  `Core::open_raw` that skips the binary parse (4.6 MiB vs
  16.4 MiB reference on libcocos). A VM restart killed the
  first compare run mid-fixture (no OOM evidence); resumed for
  that fixture only.
- CI: **no remote exists** (`git remote -v` empty, no
  `[remote]` in `.git/config`) — no hosted run is possible
  until the user creates a GitHub repo and adds the remote
  (needs the user's account, not done). Workflow fixes:
  `actions/checkout@v5` -> `@v7`; push trigger `[main]` ->
  `[main, master]` (local branch is `master`, so a push would
  have triggered zero runs). Local re-verification: capstone-free
  crates check clean on all 12 locally checkable targets;
  full workspace passes on host Linux and FreeBSD; the other
  10 targets fail only in `capstone-sys` (missing target
  compilers — host-toolchain gap). New finding: OpenBSD is
  doubly blocked — rustup 1.100.1 has no prebuilt std for
  `x86_64-unknown-openbsd`, so the hosted OpenBSD job fails at
  the Install Rust step; stays `allow_failure`. Expected first
  hosted run: 12/13 green. See `docs/decisions.md`
  ("CI round 9").

## Round 8 (2026-12-03)

- Parity: **84/558 -> 94/558** (+10, all verified by a repo test):
  demanglers demangle_java / demangle_msvc / demangle_objc (new
  `crates/bin/src/msvc.rs`), IO backends gzip (flate2) / ihex /
  srec (new `crates/io/src/hex.rs`, sparse-backend write merge),
  hash/transform sip / sm4 / ssdeep / strhash (new
  `crates/hash/src/{sip,ssdeep,strhash}.rs`,
  `crates/crypto/src/sm4.rs`, wired into `rahash2`). The `anal`
  library-module line stays unchecked: `crates/anal` is only
  function-boundary/xref detection, not the reference `libr/anal`
  core surface. Lib tests 186 -> 212.
- Analysis: vtable-name check relaxed (lambda typeinfo names
  contain `$_0`), `.init_array` targets now added as functions,
  shadowed-start merge drops a start when the previous start is
  <=16 bytes earlier and the gap decodes exactly with no
  terminator. Total `aaa` symmetric difference 25,718 -> 20,467;
  armeabi libcocos only-ref 3,703 -> 134. Tried and reverted:
  AArch64 FP saves as prologues, `b` tail-call targets as PLT
  stubs. See `docs/decisions.md` ("Analysis round 8").
- Differential round 8 (`target/r2diff-ref8/summary.tsv`, one
  full driver run): **114 match, 4 mismatch, 2 ref-errors** of
  120 — same headline as rounds 6–7. All 4 mismatches are
  `aaa;afl` on the game fixtures; the 2 ref-errors are reference
  `aaa` timeouts on libUE4. Function-level overlap (see
  `docs/differential.md`): arm64 libgame 9,294 both / 217
  only-ours / 29 only-ref (98.8% name agreement); armeabi
  libgame 11,356 / 2,462 / 162 (95.6%); arm64 libcocos 72,033 /
  1,216 / 191 (81.6%); armeabi libcocos 59,985 / 16,056 / 134
  (73.1%). libUE4 ours-only counts: arm64 133,320, armeabi
  251,317. Remaining gap is armeabi libcocos over-seeding
  (~14k ARM32 reachability-only functions plus 4,230 PLT stubs
  with no discriminator found) and the `class.` vs `method.`
  naming rule.
- Benchmarks round 8 (`docs/benchmarks/raw/compare_round8.json`,
  hyperfine 2.0.0, all 6 fixtures): `aaa` libgame arm64 982 ms
  vs 108,368 ms reference, libcocos arm64 9,381 ms vs 434,948 ms;
  libUE4 reference `aaa` still times out >600 s, ours 50.7 s /
  87.1 s. Honest regressions flagged, not assumed away: `aaa`
  wall time rose vs round 6 on libUE4 arm32 (21.1 s -> 87.1 s)
  and libgame arm32 (0.95 s -> 1.67 s) at unchanged RSS —
  possibly the cost of finding far more functions, possibly
  load noise from parallel round-8 work; needs a quiet re-run
  or profile. Search on armeabi libcocos is the one fast leg
  the reference wins on time (258 ms vs 228 ms); search RSS on
  libcocos still 53–59 MiB vs 16.5 MiB. Everything else measured
  is faster and lighter. One benchmark run was killed mid-fixture
  by a VM restart (no OOM evidence); resumed for that fixture
  only, both runs' values recorded.
- CI: `actions/checkout@v4` -> `@v5` (v4 runs on the Node 20
  runtime GitHub removed from hosted runners in Sept 2026).
  Runner labels re-verified current; capstone-sys cross failure
  judged a host-toolchain gap, not a workflow defect (cross's
  stock images export target `CC`/`CXX`/linker, `cpp = true`
  for all 7 non-OpenBSD cross targets); feature-gating capstone
  rejected. OpenBSD still has no stock cross image, stays
  `allow_failure`. `scripts/e2e_bench.py` scratch moved from
  `/tmp` to `target/scratch-bench`. No green hosted CI run yet —
  needs a push to trigger the hosted runners.
- Verification at this round, run by the coordinator:
  `cargo test --workspace` **233 passed, 0 failed** (212 lib +
  21 integration/doc); `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets` 0 warnings.
  Capstone-free crates check clean on all 11 targets with
  installed std (re-verified by the CI worker); full-workspace
  cross check still fails only on `capstone-sys` (missing
  target gcc on host); `cross` 0.2.5 still unusable here (no
  Docker/Podman).
- Final criteria assessment: (1) parity 94/558 — NOT met;
  (2) differential — NOT met, `aaa` function sets still differ
  on 4 fixtures (symmetric difference 20,467, dominated by
  armeabi libcocos over-seeding) and the reference times out on
  libUE4; (3) benchmarks — faster/lighter in every measured
  category except search RSS on libcocos (53–59 vs 16.5 MiB),
  search time on armeabi libcocos, and the unconfirmed `aaa`
  wall-time rise on libUE4; (4) tests/fmt/clippy clean — met;
  CI matrix — no green hosted run; (5) repo clean — met after
  the commits below.

## Analysis, parity and PLT round (2026-12-03)

- Parity (commit `4cc3198`): **59/558 -> 84/558** (+25, all
  verified by a repo test or a differential probe): architectures
  mips/sparc/ppc/riscv (capstone, bytes pinned vs reference
  `rasm2 -d`; also normalizes capstone's `$`/`%` register
  prefixes), binary formats 32-bit PE / 32-bit Mach-O /
  demangle_cxx / demangle_rust (new `crates/bin/src/demangle.rs`
  on `rustc-demangle`), IO backends mmap / fd, hash/transform
  md4 / fletcher / simplehash / rot / null (vectors from
  reference `rahash2`), shell command letters `#` (now a
  comment, hash moved to `ph`), `$`, `*`, `+`/`-`, `.`, `:`,
  `=`, `>` and the A32 assembler (`mov`/`add`/`sub`/`bx`/`b`/
  `bl`/`nop`). Lib tests 149 -> 175 in this commit. Note: the
  installed reference binary emits fletcher digests
  little-endian, contradicting the checked-out `fletcher.c`
  (big-endian writes) — implemented to match the binary.
- Analysis (commit `a550c8c`): strong prologues are now
  contextual (only at a boundary), walk-back over ARM
  PC-relative loads after a terminator, AArch64 callee-saved
  `stp x19..x28` as a weak prologue. libcocos arm64 only-ours
  16,842 -> 2,704 for a small recall cost (both 54,825 ->
  54,872). AArch64 `adrp`/`adr`/`ldr`-literal walk-back and a
  Thumb call-target plausibility filter were tried and reverted
  (net-negative). Lib tests 175 -> 180.
- Analysis, PLT seeding (commit `316d688`): `analyze_all` now
  seeds every PLT stub that is a direct `bl` target (plus the
  PLT0 resolver), with the stub size from the new `PltLayout`
  derivation and the reference's naming. arm64 libcocos
  only-ref 17,352 -> 145; armeabi libcocos 16,862 -> 3,703
  (with ~4,230 added only-ours on armeabi: real `bl` targets
  to defined-symbol stubs the reference omits, no discriminator
  found). Forcing the Thumb sweep on armeabi libcocos was tried
  and reverted (+50 shared for +8,125 only-ours). Lib tests
  180 -> 186.
- Differential round 7 (`target/r2diff-ref7/summary.tsv`):
  **114 match, 4 mismatch, 2 ref-errors** of 120 — same headline
  as round 6, but the function-level overlap underneath moved a
  lot (see `docs/differential.md`): arm64 libcocos both 54,825
  -> 72,079, only-ref 17,399 -> 145, agreement 75.8% -> 81.6%;
  armeabi libcocos both 43,351 -> 56,416, only-ref 16,768 ->
  3,703, agreement 68.2% -> 75.6%; libgame both archs
  essentially unchanged (98.8% / 95.5%). All 4 mismatches are
  `aaa;afl` word-set mismatches (name tokens), and the 2
  ref-errors are reference `aaa` timeouts on libUE4. The first
  driver invocation was killed mid-run (SIGTERM, during arm64
  libgame); the round was completed by a second run for the
  remaining fixtures and merged into one 120-row summary.
- Benchmarks round 7 (`docs/benchmarks/raw/compare_round7.json`,
  arm64 libgame + libcocos): `aaa` 953 ms vs 97,550 ms reference
  (libgame, was 1,393 ms) and 8,931 ms vs 388,527 ms (libcocos,
  was 13,003 ms) — ~32% / ~31% faster than round 6 while
  finding far more functions. `pd 20000` now prints the full
  20,000 lines on both fixtures (it used to stop at the first
  undecodable word). Startup, load, search, hash all still
  faster than the reference; search RSS on libcocos is still
  59 MiB vs 16 MiB (open-time symbol parse).
- `scripts/compare_bench.py` now keeps its scratch dir and JSON
  output in the workspace (`target/scratch-bench/`,
  `docs/benchmarks/raw/`) instead of `/tmp`, per the user's
  instruction; the same workspace-only rule was applied to
  `tests/diff_harness.rs` and `crates/cli/tests/cli.rs`.
- Verification at HEAD `316d688`, run by the coordinator:
  `cargo test --lib --workspace` **186 passed, 0 failed**;
  full `cargo test --workspace` green (CLI 10, diff harness,
  demangle 2); `cargo fmt --check` clean; `cargo clippy
  --workspace --all-targets` 0 warnings, 0 errors. Tree clean
  apart from this status update.
- Final criteria assessment: (1) parity 84/558 — NOT met;
  (2) differential — NOT met, `aaa` word sets still differ on
  4 fixtures (function addresses now agree to 99.8% on arm64
  libcocos, but name tokens differ) and the reference times out
  on libUE4; (3) benchmarks — faster/lighter in every measured
  category except search RSS on libcocos (59 vs 16 MiB) and
  `aaa` wall time is now proven faster, not just under load;
  (4) tests/fmt/clippy/fuzz clean — met; CI matrix — no green
  hosted run, cross-builds need toolchains this VM lacks;
  (5) repo clean — met.

## Analysis and parity round (2026-12-03)

- Analysis (commit `25aa9b6`): C++ demangling added
  (`crates/anal/src/demangle.rs`, Itanium, `bin.demangle`
  default true); sweep-found functions now take symbol names;
  ARM/Thumb branch-target parsing fixed so call-target seeding
  works; vtable entries seeded as functions. Function overlap
  vs the reference, libgame: arm64 both 9,307 of ref 9,323
  (only-ref 16, was 1,153), name agreement 98.8% (was 91.4%);
  armeabi both 11,358 of ref 11,518 (only-ref 160, was 5,338),
  name agreement 95.6% (was 65.3%). `aaa` arm64 libgame 1.1 s /
  98 MiB (was 2.2 s / 97 MiB); arm64 libcocos 12.7 s / 218 MiB.
  Remaining: libcocos address recall (17,399 arm64 / 16,768
  armeabi reference functions still not found; linear sweep,
  not recursive descent), arm32 over-seeding (3,771 only-ours
  on libgame), ~2,719 deeply nested template names where the
  reference form is shorter than any demangler output.
- Differential round 6 (`target/r2diff-ref6/summary.tsv`):
  **114 match, 4 mismatch, 2 ref-error** of 120. All 4
  mismatches are `aaa; afl` (libgame both archs, libcocos
  both archs); the 2 ref-errors are reference `aaa` timeouts
  on libUE4. Every non-analysis case matches on every fixture.
- Parity: **59/558** (commit `ab2fcd1`, +37 verified items:
  CLI tools 8/19, library modules 14/25, architectures 3/90,
  binary formats 5/95, IO backends 4/53, hash plugins 11/51,
  command letters 13/53). Left unchecked: most architectures,
  32-bit PE/Mach-O, demanglers, writers/extractors,
  filesystem/debug/language/egg/breakpoint/analysis/core/ESIL
  plugins, most command letters, all config groups; out-of-scope
  items per `docs/decisions.md` stay unchecked.
- Verification at HEAD `25aa9b6`, run by the coordinator:
  `cargo test --lib --workspace` **149 passed, 0 failed**;
  `cargo fmt --check` clean; `cargo clippy --workspace
  --all-targets` 0 warnings, 0 errors. Tree clean.
- Final criteria assessment: (1) parity 59/558 — NOT met;
  (2) differential — NOT met, analysis cases only;
  (3) benchmarks — faster/lighter in measured categories
  except `aaa` wall time, unproven under load;
  (4) tests/fmt/clippy/fuzz clean — met; CI matrix — no green
  hosted run, cross-builds need toolchains this VM lacks;
  (5) repo clean — met.

## Parity sweep (2026-12-03)

- Parity went from **22/558 to 59/558** (37 items checked off in
  `docs/parity.md`, summary counts rewritten to cover every
  section). Every check-off below rests on a repo test or a
  differential probe run for this sweep on copies of the
  fixtures in a scratch directory; nothing was checked off on
  the strength of code existing alone.
- CLI tools 4 -> 8: `radiff2` (integration test
  `radiff2_counts_diffs`; probe: same differing offsets as the
  reference, but the listing format differs and the reference
  is silent for identical files while this side prints `files
  are identical`), `ragg2` (integration test `ragg2_assembles`;
  probe: `mov eax, 1` assembles to `b801000000` on both sides,
  but the interface differs — the reference takes a file, this
  side takes assembly text; a file argument fails here, and
  `-a x86 -b 32` errors on both sides), `rasm2` (integration
  test `rasm2_roundtrip`; probe: x86 assemble/disassemble match,
  AArch64 disassembly matches with correct byte order, AArch64
  assembly is minimal — `ret` works, `mov x0, 1` fails),
  `r2agent` (integration test `r2agent_pipe_roundtrip` only; it
  was not compared against the reference, being a server).
  `radare2` stays unchecked: the main tool is far from whole.
- Library modules 3 -> 14: `asm` (assemble tests; x86 full,
  AArch64 minimal), `config` (config tests; the mechanism only —
  11 keys exist, variable coverage is tracked separately),
  `debug` and `bp` (emulated backend tests incl. breakpoints;
  the ptrace backend is implemented but untested, and no `d`
  command binds debugging in the shell), `esil` (VM tests; no
  `ae` shell binding), `flag` (flag tests plus the shell `f`
  test), `io` (backend tests), `main` (CLI integration tests
  cover all nine binaries), `muta` (crypto and hash crate
  tests; per-transform coverage is tracked separately),
  `search` (search crate tests plus the differential `/`
  match on all 6 fixtures), `util` (util crate tests).
- Architectures 2 -> 3: `riscv_cs` (`riscv64_via_capstone`
  test; probe: `rasm2 -a riscv64 -d 13050000` decodes the same
  instruction the reference shows as `li a0, 0`, spelled `mv
  a0, zero` here). `mips`, `sparc`, `ppc` have disassembler
  builder code but no test pinning them, so they stay
  unchecked; every other architecture is unimplemented.
- Binary formats 2 -> 5: `pe64`, `mach064`, `coff` (minimal
  synthetic-header parse tests). 32-bit `pe`/`mach0` have
  parser code but no test, so they stay unchecked. All 9
  demanglers stay unchecked (no demangling exists) and all 8
  writers/extractors stay unchecked (not implemented).
- IO backends 0 -> 4: `default` (file backend roundtrip test),
  `malloc` (memory backend test), `null` (null backend test),
  `sparse` (sparse backend test). `mmap` exists but is
  untested, so it stays unchecked; the other 48 backends are
  not implemented.
- Hash / transform plugins 3 -> 11: `muta_aes` (known-vector
  and CBC roundtrip tests), `muta_aes_cbc`, `muta_des`,
  `muta_rc` (RC4 tests), `muta_xor`, `muta_base64`,
  `muta_entropy`, `muta_xxhash` (known-vector tests).
- Top-level command letters 7 -> 13: `!` (probe: `! echo hi`
  prints `hi` on both sides), `b` (probe: `b 4` then `px`
  shows 4 bytes on both sides; this side prints the size in
  decimal, the reference in hex), `e` and `f` (shell test
  `config_flags_functions`), `o` (probe: `o` opens the file
  and `ps` shows its contents), `?` (shell test
  `help_and_quit`). `#` stays unchecked: this side treats it
  as a hash command, the reference treats it as a comment.
  `a` stays unchecked: `af`/`afl`/`afn` work, but `aaa`
  function sets mismatch the reference.
- Still unchecked, by category: architectures, binary formats,
  IO backends, filesystem/debug/language/egg/breakpoint/
  analysis/core/ESIL plugins, and most command letters —
  not implemented. Config variables 0/32 groups — not
  implemented beyond 11 keys (`asm.arch`, `asm.bits`,
  `asm.syntax`, `asm.bytes`, `scr.color`, `scr.utf8`, `io.va`,
  `io.write`, `block.size`, `search.maxhits`,
  `anal.timeout`); no group is fully covered. Out of scope per
  `docs/decisions.md`, staying unchecked: `rafs2`, `rapatch2`,
  `rarun2`, `rasign2`, `ravc2`, `r2r`, `r2pm`, `r2bb`, `blob`,
  `preload`.
- Corrections to earlier notes found during this sweep: the
  reference `radiff2` prints nothing for identical files (it
  does not print `files are identical`); the reference
  `ragg2` takes a file argument, not assembly text, and does
  not assemble from stdin without `-` plus a file; the
  reference `rasm2 -a aarch64` is not a valid plugin name —
  AArch64 uses `-a arm -b 64`.
- Verification at this sweep: `cargo test --lib --workspace`
  **140 passed, 0 failed**; `cargo fmt --check` clean (see
  commit). No Rust code changed; only `docs/parity.md` and
  `docs/status.md`.

## Differential and performance round (2026-12-03)

- Differential, fresh full run `target/r2diff-ref4/summary.tsv`
  (20 cases x 6 fixtures = 120): **114 match, 2 mismatch,
  4 ref-error**. Every non-analysis case matches on every fixture
  (info, sections, symbols, imports, exports, strings, `pd`,
  search, all 7 hashes). Fixes in commit `284da97`: string scanner
  rewritten as a single forward pass (exact match on all 6
  fixtures, 0 only-rust / 0 only-ref); vtable import addresses now
  resolve to the first relocation slot when the stored word is
  neither zero nor all-ones (7 `_ZTVN10__cxxabiv1...` on armeabi
  libcocos2dcpp); `pd` prints `invalid` and continues past
  undecodable words, and ARM32 mode now follows the file instead
  of always forcing Thumb; `/ string` prints the `hit0_N` context
  format. The earlier `r2 iS` ref-error on armeabi libcocos2dcpp
  did not reproduce (reference exit 0, 27 sections) and is
  recorded as transient. Residuals are analysis only: `aaa; afl`
  mismatches on libgame (arm64: ours 17,825 vs ref 19,628 words;
  arm32: 18,048 vs 24,578 — linear sweep vs recursive descent, no
  demangling) and reference timeouts at 600 s on the four large
  fixtures.
- Parity: **22/558** (unchanged — no new items checked off; the
  components touched were already checked, and search is not
  fully verified).
- Performance fixes (commit `284da97` for code, `ea3d300` for the
  numbers): ARM64 disassembly `rasm2 -d` on 1 MiB NOPs now
  301,766 insn/s in a quiet run vs reference 177,148 (was 86,144
  vs 192,426); ARM32 836,452 vs 442,886. Search streams in 1 MiB
  chunks: `rafind2` RSS on libUE4 arm64 17.0 MiB (was 135.7,
  reference 16.5); on libcocos 59.7 vs 16.4 MiB, the rest being
  the open-time symbol-table parse. `aaa` peak RSS on libUE4
  4,481 -> 432 MiB (arm64) and 4,193 -> 399 MiB (arm32); libcocos
  1,192 -> 218 MiB. `aaa` wall time did not demonstrably improve
  under load (libUE4 arm64 43 s -> 125 s loaded, 19 s less
  loaded). `rabin2 -I` on libUE4 arm64: 136 -> 14.9 MiB RSS,
  419 -> 70 ms (1,040,154 relocations had each cloned a symbol
  name). Numbers in `docs/benchmarks.md` ("Measured 2026-12-03
  (performance fixes, vs original 6.2.7)"), raw JSON in
  `docs/benchmarks/raw/perf_20261203.json`. Wall times were
  measured on a machine shared with parallel work, so RSS and
  within-round ratios are the stable comparison.
- Verification at HEAD `ea3d300`, run by the coordinator:
  `cargo test --lib --workspace` **140 passed, 0 failed**;
  `cargo fmt --check` clean; `cargo clippy --workspace
  --all-targets` 0 warnings, 0 errors. Tree clean.
- Still not met: completion criteria 1 (parity 22/558), 2
  (analysis function sets differ on libgame; reference `aaa`
  times out on large fixtures), 3 in part (`aaa` wall time),
  4 in part (no green hosted CI run; full cross-builds need
  target C compilers / Docker this VM lacks).

## Cleanup and verification (2026-12-03)

- Fuzz corpus pruned (commit `b851cd1`): the tree had 2,553 untracked
  files, all fuzz-generated. Removed 2,552 generated corpus files
  (`elf` 837, `macho` 268, `pe` 1,447) and the 3 files under
  `fuzz/artifacts/`. The 3 artifact files were byte-identical to
  already-tracked seeds for the three fixed crashes
  (`elf/self-referencing-fat`, `pe/overflowing-image-base`,
  `pe/section-vaddr-overflow`), so nothing that reproduces a real
  crash was lost. Kept the 6 tracked seeds; `fuzz/README.md` now
  notes what the three crash reproducers are. `.gitignore` now
  ignores `fuzz/artifacts/` and generated `fuzz/corpus/*` files
  while keeping the named seeds tracked (verified with
  `git check-ignore`). Tree is clean apart from in-flight work.
- Raw benchmark JSONs present in `docs/benchmarks/raw/`:
  `compare_pre.json` (5,040 B), `compare_post.json` (9,006 B),
  `compare_ue4.json` (3,075 B), `compare_ue4_32.json` (3,074 B).
- CI re-validation (this Linux VM, Rust 1.100.1, `cargo-fuzz`
  0.13.2, nightly 1.102.0):
  - `.github/workflows/ci.yml` parses; the matrix is 13 jobs
    (unchanged since the 2026-12-02 validation).
  - The ten crates that do not depend on the C library (`r2util`,
    `r2io`, `r2bin`, `r2search`, `r2hash`, `r2crypto`, `r2esil`,
    `r2debug`, `r2ghidra`, `r2symbolic`) check clean with
    `cargo check` on 11 non-host targets: `aarch64-unknown-linux-gnu`,
    `armv7-unknown-linux-gnueabihf`, `riscv64gc-unknown-linux-gnu`,
    `aarch64-linux-android`, `armv7-linux-androideabi`,
    `x86_64-linux-android`, `x86_64-unknown-freebsd`,
    `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`,
    `aarch64-apple-darwin`, `x86_64-apple-darwin`. That is 8 of the
    9 cross targets plus both Windows and both Darwin targets.
    `x86_64-unknown-freebsd` std was added for the pinned 1.100.1
    toolchain to cover it; `x86_64-unknown-openbsd` has no prebuilt
    std for 1.100.1 (or stable), so it cannot be checked on this VM.
  - Full-workspace `cargo check --target aarch64-unknown-linux-gnu`
    still fails only on `capstone-sys` (missing
    `aarch64-linux-gnu-gcc`); no Rust code failed. `cross` is
    installed but still unusable here: no Docker or Podman.
  - `cargo +nightly fuzz build`: all three targets (`elf`, `pe`,
    `macho`) build, exit 0.
  - Still not verified here, and not claimed: no green CI run on
    hosted runners (macOS, Windows, FreeBSD, OpenBSD, Android
    jobs); full workspace cross-builds; the OpenBSD target.
- Baseline verification, committed tree (`b851cd1`, checked in a
  scratch copy so in-flight edits could not affect it):
  `cargo test --lib --workspace` **133 passed, 0 failed**; CLI
  integration tests 10 passed; `diff_test` 1 passed;
  `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` 0 errors,
  0 warnings.
- Same checks on the live tree while sibling edits were in flight:
  lib tests still 133 passed, CLI 10 passed, `diff_test` 1 passed.
  Two failures seen are in uncommitted sibling work, not the
  committed tree: `cargo fmt --check` flags `crates/core/src/core.rs`
  (unformatted), and clippy reports a collapsible `if` in
  `crates/arch/src/disasm.rs:257`. An earlier
  `cargo test --workspace --test cli --test diff_test` run also
  failed to compile `r2bin` while a sibling edit was mid-save
  (E0061, 3 errors) and passed on re-run with no change here.
  These need a final verification pass once the sibling work lands.

## Update 2026-12-03

- hyperfine installed via `cargo install hyperfine`: **2.0.0**
  (`~/.cargo/bin/hyperfine`), verified with `hyperfine --version`.
  Note: hyperfine 2.0 changed its JSON export layout
  (`results[0].summary.time_wall_clock.mean`, per-measurement
  `time_wall_clock.value`) and runs many iterations unless
  `--max-runs` is given; `scripts/e2e_bench.py` accounts for both.
  `/usr/bin/time` is not installed on this VM, so peak RSS comes
  from hyperfine 2.0's own peak-resident measurement.
- Fuzzing (`cargo +nightly fuzz`, nightly 1.102.0, `cargo-fuzz`
  0.13.2), all three `r2bin::parse` targets, bounded sessions:
  - `elf`, 90 s, ~202,000 executions: found a stack overflow —
    a fat Mach-O header whose slice had offset 0 and a size covering
    the whole input made `parse_all` recurse on itself forever.
    Fixed with a nesting-depth cap (`MAX_FAT_DEPTH = 4`) in
    `crates/bin/src/parse.rs`; regression test
    `fat_slice_pointing_at_itself_is_rejected` added, and the
    crashing input saved as `fuzz/corpus/elf/self-referencing-fat`.
    Post-fix 60 s session clean.
  - `pe`, 90 s: found an arithmetic overflow — a hostile image
    base near `u64::MAX` plus a nonzero entry RVA overflowed in
    `from_pe`. Fixed with `saturating_add` for the entry, section
    vaddr, import and export addresses. A second post-fix 60 s
    session found another overflow in
    `Section::paddr_to_vaddr` (`types.rs`), also fixed with
    `saturating_add`, plus a Mach-O relocation address addition
    hardened the same way. Both crashing inputs saved as
    `fuzz/corpus/pe/overflowing-image-base` and
    `fuzz/corpus/pe/section-vaddr-overflow`, with regression tests.
    Final 60 s session clean.
  - `macho`, 90 s, ~94,000 executions: no crash.
  - The bin crate's remaining arithmetic on parsed values was
    audited; no other plain `+` on untrusted values remains
    (`crates/bin/src`).
- QA gate re-run, all green: `cargo test --lib --workspace`
  **126 passed, 0 failed** (123 before, plus 3 new regression
  tests); integration tests: CLI 10 pass, `diff_harness` 3 pass,
  `diff_test` 1 pass; `cargo fmt --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings`: 0 errors,
  0 warnings. No lints weakened.
- Benches re-run (criterion 0.5.1, `--sample-size 10
  --measurement-time 1`) and end-to-end timings taken with
  hyperfine 2.0.0 on release binaries and fixture copies only; real
  measured numbers recorded in `docs/benchmarks.md` under
  "Measured 2026-12-03 (our side only)". Headline figures:
  load `rabin2 -I` 47 ms (libgame.so, 5.4 MB) / 529 ms (libUE4.so,
  74 MB); analysis `aaa` 68 ms / 771 ms (1 function found per
  fixture); sha256 on a 100 MiB buffer 398 MiB/s; x86-64 decode
  1.97M insn/s, aarch64 296k insn/s; peak RSS 141–144 MiB on the
  74 MB fixture; `rax2` startup 2.2 ms. End-to-end runner:
  `scripts/e2e_bench.py`.
- `scripts/bench.sh` was interrupted by a runtime restart before
  finishing; the criterion benches were re-run directly instead
  (same benches, quick flags as in the previous run), and the
  numbers above come from that run.
- Head-to-head benchmark against the 6.2.7 install, same machine,
  same inputs, runner `scripts/compare_bench.py`; real measured
  numbers in `docs/benchmarks.md` under "Measured 2026-12-03 (vs
  original 6.2.7)". Headlines on libgame arm64: startup 1.2 ms vs
  8.3 ms, load 13 ms vs 99 ms, `aaa` 1.4 s vs 103 s, sha256 on
  100 MiB 480 MiB/s vs 77 MiB/s. Reference `aaa` timed out at
  600 s on both libUE4 fixtures; ours finished in 43 s (arm64)
  and 21 s (arm32). Where we are behind: ARM64 `rasm2`
  throughput 86k vs 192k insn/s, `rafind2` slower on the
  30–44 MB fixtures (whole file read into memory, 143–156 MiB
  RSS vs 16.5 MiB), and `aaa` peak RSS 4.2–4.5 GiB on libUE4.
  `pd` also stops at the first undecodable word (8–3,300 lines
  vs 20,000+), so its wall time is not a like-for-like win.
  One optimization from this wave: disassembly was quadratic
  in input length (each step re-decoded the whole remaining
  buffer); a 16-byte decode window in `crates/core/src/disasm.rs`
  made it linear — `rasm2` on 10,000 NOPs went from 111 s to
  0.12 s, `pd 20000` on libgame arm64 from 3.66 s to 27 ms, same
  output. `cargo test --lib --workspace` 133 passed after the
  fix, fmt clean, clippy clean.


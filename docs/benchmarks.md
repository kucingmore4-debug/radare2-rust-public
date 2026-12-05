# Benchmarks

> Measurements up to round 19 are archived in [benchmarks-archive.md](benchmarks-archive.md).

Benchmarks live under `benches/`. The tables below the measured
section are the shape of results to record for fixture-scale runs.
Do not fill in numbers from estimates.

## Measured 2026-12-04 (round 20, vs original 6.2.7)

Bulk decode for `arm_walk` / the xref scan, the round-19 open
item. Runner: `scripts/rerun20_aaa.py` (same method as round
19: hyperfine mean of 3 runs for ours, reference once under a
timeout, fixture copies in a workspace scratch dir, load guard
on). Raw JSON: `docs/benchmarks/raw/compare_round20.json`;
same-window perinsn-vs-bulk A/B in
`docs/benchmarks/raw/ab20-aaa.json`. The binaries are worktree
builds, never the main checkout's `target/`:
`target/bench20-new` (bulk decode) and
`target/bench20-perinsn` (per-instruction twin — the same tree
with the three decode sites reverted to `disassemble_one_short`).
Both worktrees are ad50c8e plus the current tree's
`crates/arch` + `crates/anal` files, so they carry the
sibling's round-20 `pop.w` classifier fix and `ArmWalk` work
but NOT the sibling's `core.rs` extents/ICOD work (clean
ad50c8e `core.rs`). Worktrees left in place for the
coordinator; the `afl` proof ran against them, not the main
checkout.

Load note — read the headline with the A/B beside it. The
headline run's two libUE4 ours legs ran at load 3.06–3.07
(sibling workers active) and read high against the A/B
(libUE4 arm32 12,483 ms here vs 8,650–8,992 ms in the A/B).
The reference single-run values swung again (135.7 / 395.7 /
96.8 / 332.0 s vs round 19's 115.2 / 390.1 / 111.6 / 231.2 s),
so the ratios inherit that swing; the A/B table below is the
trustworthy evidence for the change, the headline table the
recorded round numbers.

### What bulk decode is

`crates/arch/src/disasm.rs`: a `FlowInsn` (address, size, and
only the control-flow facts the walks need — `ty` collapsed
to Call/Jcc/Jmp/Ret/Invalid/Load/Other, `branch_target`,
`mode_switch`, `conditional`) built by a fast constructor
that reuses `strip_arm_condition` exactly and skips operand
allocation and prologue matching, plus `Disassembler::stream_flow`
— one `cs_disasm_iter` per linear run, pulled lazily.
`crates/anal/src/lib.rs`: a `FlowCursor` per decode site
(`arm_walk`, `arm_xref_targets`, `arm_calls_mode_aware`) that
pulls from the open stream when positioned there and reopens
it on jumps, mode flips, and failure steps. Decode order is
identical to per-instruction by construction, and IT-block
state lives in the same capstone handle, so it evolves
identically — the round-16 finding (capstone keeps IT state
in the handle; `disasm_iter` does not reset it) is preserved,
not worked around. `Load` is preserved because the sibling's
`arm_walk` gates literal-pool refs on it. MIPS/SPARC/S390
take the exact slow path (`flow_from_short`), since their
operand normalization rewrites the operand string.

Why not `disasm_all`: no measured advantage in the
micro-profile, and it stops at the first failure per chunk.
Why not handle reuse: handle creation costs ~0.1 µs — it was
never the bottleneck.

### Micro-profile: why the win is small

Quiet-window profile on a 4 MiB slice of armeabi libcocos
(2,063,133 Thumb / 956,567 ARM insns, load ~1.0): raw
capstone C decode dominates (~1.2 µs/insn loaded; 1.9–2.6M
insn/s Thumb). Per-instruction `disasm_iter` creation
(`cs_malloc` per call) plus the `ShortInsn` conversion (one
`String` alloc per instruction in `normalize_operands`, plus
classify/prologue string work) costs ~15–40% on top. Thumb
stream flow was −25.6% vs per-instruction short; ARM was flat
(noise — that slice had 92,009 decode failures, each forcing
a stream restart). The round-19 hope of 3–5x was never
achievable via iterator reuse; the realistic ceiling was
10–25% on decode stages, and the measured win lands at its
low end. The remaining cost is raw capstone decode.

Stage profile (`R2_ANAL_TIMING=1`, temporary worktree-only
hook, since removed) on libcocos arm32 under load ~1.9
(absolute times inflated ~1.7x — shares are the signal):
`arm_aa_hints` 5.54 s (33%), `arm_xref_targets` 4.11 s
(25%), `arm_sweep` 1.53 s (9%), `expand_arm_calls` 1.52 s
(9%); decode stages ≈ 76% of `aaa`; ~3.3 s unaccounted
(naming/PLT seed/drop-shadowed/size estimation).

### A/B: per-instruction twin vs bulk, same window

Interleaved runs (`scripts/ab20_aaa.py`: perinsn, bulk,
perinsn, bulk; hyperfine mean of 3 per round; load 1.25–2.27).
Means of the two rounds:

| Fixture | Perinsn | Bulk | Delta | Round 19 | Round 16 |
| ------- | ------- | ---- | ----- | -------- | -------- |
| libgame arm32 | 1,754 ms / 17.4 MiB | 2,078 ms / 17.3 MiB | +19% / flat | 1,179 / 17.4 | 808 / 16.9 |
| libcocos arm32 | 13,170 ms / 103.2 MiB | 9,623 ms / 103.2 MiB | −27% / flat | 9,668 / 103.3 | 5,808 / 104.1 |
| libUE4 arm32 | 9,745 ms / 98.7 MiB | 8,821 ms / 98.6 MiB | −10% / flat | 8,974 / 98.8 | 8,386 / 97.0 |
| libgame arm64 (control) | 1,590 ms / 37.4 MiB | 1,453 ms / 37.4 MiB | −9% / flat | 1,538 / 37.4 | 1,406 / 37.1 |

Read the means with the round spread beside them — this
window was noisy. Per-round deltas: libgame arm32 +30% /
+12% (the perinsn leg itself swung 1,225 -> 2,282 ms between
rounds, so this fixture is noise-dominated at 1–2.5 s);
libcocos arm32 −40% / −6% (round-1 perinsn 16,079 ms was
load-inflated; round 2 is the clean comparison); libUE4
arm32 −12% / −7% (stable both rounds); arm64 control −6% /
−11%. The control matters: the change does not touch any
arm64 decode path, so its −9% mean IS the noise floor for
small fixtures in this window. The defensible verdict is a
modest real win on the two big arm32 fixtures — ~−6%
libcocos, ~−10% libUE4 (round-2 deltas, the clean rounds) —
RSS flat everywhere, and no fixture materially slower beyond
noise. Bulk is also visibly more load-resilient than
per-instruction: on libcocos its two rounds agree within 0.6%
(9,595 / 9,652 ms) while perinsn swung 56% (16,079 /
10,261 ms).

### `afl` identity — bulk decode preserves output byte-for-byte

`aaa; afl` with both proof binaries (`scripts/afl20.py`):
bulk vs the per-instruction twin is IDENTICAL on all six
fixtures. Bulk vs the HEAD base (`target/bench20-base`, clean
ad50c8e): 5 of 6 identical; armeabi libUE4 differs
(46,698 -> 46,606 functions, 238 diff lines) — that delta is
the sibling's `pop.w` classifier fix, present identically in
both proof binaries, NOT the bulk decode: blocks now end at
`pop.w {pc}` instead of falling through, so functions merge
at real returns (e.g. `0x0244df10` 0x242 -> 0x260 absorbing
`0x0244e152`; `0x0250c314` 0xe8 -> 0x2a8; `0x02648a24` 0x3de ->
0xacc). The proof baseline is the perinsn twin, not clean
HEAD, because the shared tree carries that behavior-changing
fix; the bulk-vs-HEAD delta is reported separately here and
attributed to the sibling.

Two unit tests guard the equivalence in
`crates/arch/src/disasm.rs`: `flow_matches_short_on_tricky_bytes`
(ARM+Thumb tricky words incl. an IT-block sequence from
armeabi libUE4, `bl`/`blx`/`blne`/`bne`, `bx lr`/`bx r3`,
`pop {pc}`/`pop {lr}`, `pop.w {r4, pc}`/`pop.w {r4}`,
`mov pc, lr`, `ldr pc, [sp, #4]`, `udf`, Thumb `bl`/`blx`/`bne`
/`udf`/`ldr r0, [pc]`) and `flow_stream_matches_per_instruction`
(stream + restart loop == per-instruction loop on Thumb bytes
with IT block + `udf` + rejected word + truncated 32-bit tail,
and ARM bytes with `udf` + rejected word).

Caveat for the coordinator: `flow_classify` is a manual mirror
of `classify_with_operands` — a future classifier change can
silently diverge it (this round caught exactly that: the
sibling's `pop.w` arm had to be mirrored before
`walk_measures_tight_extents_through_wide_return` passed).
The `flow_matches_short` test and the `afl` proof above are
the backstops. Also note: the clippy fix applied after the
A/B and headline runs (`FlowCursor::decode_at`, `is_some()` +
`unwrap()` -> `if let` chain) is a pure refactor of the same
condition — same boolean, no behavior change — but the proof
binaries predate it by that one line; the GitHub differential
is the verdict for the merged tree, as every round.

### Analysis (`r2 -q -c 'aaa; q'`) — headline

| Fixture | Ours | Reference | Speedup | Round 19 |
| ------- | ---- | --------- | ------- | -------- |
| libgame arm64 | 1,544.8 ms / 37.4 MiB | 135,706.6 ms | 87.8x | 78.2x |
| libgame arm32 | 1,566.0 ms / 17.3 MiB | 96,840.8 ms | 61.8x | 68.2x |
| libcocos arm64 | 7,001.0 ms / 158.6 MiB | 395,697.1 ms | 56.5x | 49.3x |
| libcocos arm32 | 9,532.4 ms / 103.2 MiB | 331,971.7 ms | 34.8x | 24.4x |
| libUE4 arm64 | 26,422.3 ms / 386.8 MiB | timeout > 600 s | > 22.7x | > 32.8x |
| libUE4 arm32 | 12,482.6 ms / 98.6 MiB | timeout > 600 s | > 48.1x | > 69.5x |

The libUE4 ours legs ran at load 3.06–3.07 and read high
against the A/B (arm32 12,483 vs 8,821 ms; arm64 26,422 vs
round 19's 18,303 ms) — do not cite the libUE4 headline
ratios as a regression; the A/B says arm32 libUE4 is −10%.
The libcocos arm32 ratio jump (24.4x -> 34.8x) is mostly
reference swing (231.2 s -> 332.0 s single-run), not our win:
ours is 9,532 vs 9,483 ms round 19, flat. The arm64 ratios
moved the same way (libgame arm64 ref 115.2 s -> 135.7 s;
libcocos arm64 ours 7,001 vs 7,905 ms at lower load).

### Where we are slower or heavier (round 20)

The remaining arm32 `aaa` gap vs round 16 is essentially
unchanged: libcocos arm32 is still ~+66% (9,623 vs 5,808 ms
in the A/B), because the two new round-17 stages cost
1,659 + 2,795 ms and bulk decode cut only ~6% off the
total. libgame arm32 is too noisy in this window to quote a
gap (perinsn swung 86% between rounds). Peak RSS is flat
everywhere. Everything else is faster and lighter than the
reference on every fixture, and the arm64 side is flat
within noise.

### Open items carried forward

- The two round-17 decode stages still cost ~1.7 s +
  ~2.8 s on libcocos arm32 (round-19 profile); bulk decode
  took ~6–10% off the total, and raw capstone C decode is
  now the whole cost — no further usage-level win is
  available. The remaining levers are merging the two stages
  into a single decode pass, or a non-capstone ARM decoder.
- The round-19 open item about the reference's unstable
  `aaa` time still stands, worse: single-run values this
  round were 135.7 / 395.7 / 96.8 / 332.0 s vs 115.2 / 390.1 /
  111.6 / 231.2 s in round 19 — the ratios inherit a ±30–40%
  swing. The load-independent facts are the RSS figures, the
  A/B table, and the `afl` identity above.

## Measured 2026-12-05 (round 21, vs original 6.2.7)

Unify `flow_classify` with `classify_with_operands` (the round-20
open item): the manual mirror in `crates/arch/src/disasm.rs` is
deleted (−121/+11 lines) and `flow_classify` is now a single
delegation to the shared classifier, collapsing every
non-control-flow, non-load type to `Other`. The two unit tests
(`flow_matches_short_on_tricky_bytes`,
`flow_stream_matches_per_instruction`) pass unchanged, and the
full workspace lib suite is green (428 tests, 0 failed),
fmt/clippy clean. Runner: `scripts/rerun21_aaa.py` (same method
as round 20: hyperfine mean of 3 runs for ours, reference once
under a timeout, fixture copies in a workspace scratch dir, load
guard on). Raw JSONs: `docs/benchmarks/raw/compare_round21.json`
(headline), `docs/benchmarks/raw/ab21-aaa.json` (A/B),
`docs/benchmarks/raw/rerun21-shared.json` (shared legs). The
binaries are pinned worktree builds, never the main checkout's
`target/`: `target/bench21-new` (HEAD 450ce16 + the unification)
and `target/bench21-old` (clean HEAD 450ce16 twin). Worktrees
left in place for the coordinator, with the `afl` proof outputs
under `target/scratch-afl21-new/` and
`target/scratch-afl21-old/`.

### `afl` identity — unification preserves output, modulo known nondeterminism

`aaa; afl` with both proof binaries (`scripts/afl21.py`):
IDENTICAL on five of six fixtures. Armeabi libUE4 differs by
two function sizes in the first pair of runs (0x02326420 0xac
vs 0x4e, 0x025ee4c8 0x62 vs 0x38) — but the identical old
binary differs from itself on a re-run (0x0285e2a0 0x654 vs
0x20), so the strict proof cannot pass on this fixture for
either binary. A probe (`scripts/afl21_probe.py`: 8 runs per
binary, armeabi libUE4 only, plus the 2 full-proof runs = 18
runs) settles it: only 4 flip addresses exist across all 18
runs (0x02326420 0x4e/0xac, 0x025ee4c8 0x38/0x62, 0x0285e2a0
0x654/0x20, 0x023e67bc 0xac/0x2), every one flips in BOTH
binaries with the identical alternate value, and the majority
output (8 of 16 probe runs, old and new alike) is byte-identical
between the two binaries. The new binary's outputs fall
entirely inside the old binary's own variation — this is the
known armeabi-libUE4 run-to-run nondeterminism (round 16/17
docs: 0x023842b8 presence flip), not a classifier divergence,
and reverting the unification would not make the strict proof
pass. No revert.

### A/B: pre-unification twin vs unified, same window

Interleaved runs (`scripts/ab21_aaa.py`: old, new, old, new;
hyperfine mean of 3 per round; load 1.50–2.63). Means of the
two rounds:

| Fixture | Old | New | Delta | Round 20 | Round 19 |
| ------- | --- | --- | ----- | -------- | -------- |
| libgame arm32 | 1,164 ms / 27.5 MiB | 1,158 ms / 27.6 MiB | −0.5% / flat | 2,078 / 17.3 | 1,179 / 17.4 |
| libcocos arm32 | 10,396 ms / 123.6 MiB | 11,524 ms / 123.5 MiB | +10.8% / flat | 9,623 / 103.2 | 9,668 / 103.3 |
| libUE4 arm32 | 9,583 ms / 194.7 MiB | 9,834 ms / 194.4 MiB | +2.6% / flat | 8,821 / 98.6 | 8,974 / 98.8 |
| libgame arm64 (control) | 1,365 ms / 37.6 MiB | 1,523 ms / 37.5 MiB | +11.6% / flat | 1,453 / 37.4 | 1,538 / 37.4 |

Read the means with the round spread beside them. The
libcocos mean is driven by one contaminated round-1 new leg
(12,889 ms at load 2.01); the clean round 2 is 10,158 vs
10,368 ms (−2.0%). libUE4 arm32 is noise-dominated both
rounds (old 10,446 / 8,720; new 10,760 / 8,907). The control
needs a note: it is +11.6% here, yet the change provably
cannot touch the arm64 path — `flow_classify` is reached only
through `FlowCursor`, used only by the ARM-only
`arm_walk`/`arm_xref_targets`/`arm_calls_mode_aware`
(`analyze_all` gates the sweep on `arch == Arm`,
`arm_xref_targets` early-returns for non-ARM), and the two
worktrees differ in exactly one file (`disasm.rs`). A recheck
of a second arm64 fixture, libcocos arm64, is flat (old
9,966/10,082, new 9,882/10,064, −0.5%), and the control swung
−9% in round 20 the same way — the libgame-arm64 gap is
small-fixture noise, and the noise floor for ~1.4 s fixtures
in this window is ~±12%. Verdict: the unification is
performance-neutral — no fixture is slower beyond noise, RSS
flat everywhere. (The first A/B attempt ran under load up to
4.36 with 2x swings and was discarded; its numbers are kept
in `docs/benchmarks/raw/ab21-aaa-noisy.json`, not cited.)

### Analysis (`r2 -q -c 'aaa; q'`) — headline

| Fixture | Ours | Reference | Speedup | Round 20 |
| ------- | ---- | --------- | ------- | -------- |
| libgame arm64 | 1,497.2 ms / 37.6 MiB | 99,615.4 ms | 66.5x | 87.8x |
| libgame arm32 | 1,146.3 ms / 27.6 MiB | 87,625.8 ms | 76.4x | 61.8x |
| libcocos arm64 | 7,676.9 ms / 158.8 MiB | 408,227.1 ms | 53.2x | 56.5x |
| libcocos arm32 | 10,192.4 ms / 123.6 MiB | 232,806.1 ms | 22.8x | 34.8x |
| libUE4 arm64 | 18,913.2 ms / 387.1 MiB | timeout > 600 s | > 31.7x | > 22.7x |
| libUE4 arm32 | 8,809.1 ms / 194.8 MiB | timeout > 600 s | > 68.1x | > 48.1x |

All ours legs ran at load 1.17–1.37. The ours times match the
A/B (libgame arm32 1,146 vs 1,158; libcocos arm32 10,192 vs
10,158 clean round; libUE4 arm32 8,809 vs 8,907; libgame
arm64 1,497 vs 1,523) — the headline is flat vs round 20
once round 20's load-inflated libUE4 legs are set aside
(26,422 / 12,483 ms at load 3.06–3.07). The ratio moves are
reference swing again: libgame arm64 ref 99.6 s vs 135.7 s
round 20, libcocos arm32 ref 232.8 s vs 332.0 s.

### Shared legs (same method as round 19, load 1.74 at start)

| Measurement | Ours | Reference |
| ----------- | ---- | --------- |
| `rasm2 -d`, 1,000 NOPs arm64 | 6.6 ms (152,064 insn/s) | 19.5 ms (51,363 insn/s) |
| `rasm2 -d`, 1,000 NOPs arm32 | 5.2 ms (191,829 insn/s) | 18.8 ms (53,283 insn/s) |
| Hash sha256, 100 MiB buffer | 243.5 ms (411 MiB/s) block 1; 199.7 ms (501 MiB/s) block 2; RSS 102.5 MiB | 1,299.6 ms (77 MiB/s) block 1; 1,311.6 ms (76 MiB/s) block 2 |
| Hash md5, 100 MiB buffer | 440.2 ms (227 MiB/s, RSS 102.5 MiB) | 586.6 ms (170 MiB/s) |

The sha256 blocks disagree (243.5 vs 199.7 ms) — block 1 ran
at the shared script's 1.74 start load and reads high; block 2
(199.7 ms) is the clean value, in line with round 19's
221.5/220.2 ms and round 17's 208.5 ms, and the reference is
flat (1,300/1,312 ms). No stable sha256 regression; the
round-18 watch item stays closed. md5 is flat (440.2 vs 437.9
round 19). The NOP legs are startup-dominated at 5–7 ms
(ours and ref both moved up vs round 19's 3.4/13.4 ms arm32);
the ratios (2.9x/3.6x) are flat.

### Where we are slower or heavier (round 21)

Two things, neither caused by this round's change (both twins
agree, so the unification is neutral on both):

- Arm32 peak RSS is up vs round 20's published numbers:
  libgame arm32 27.6 vs 17.3 MiB, libcocos arm32 123.6 vs
  103.2 MiB, libUE4 arm32 194.8 vs 98.6 MiB — while arm64 RSS
  is flat everywhere (37.6/158.8/387.1 vs 37.4/158.6/386.8).
  Round 20's published numbers came from its worktree binary
  (ad50c8e + arch/anal only, clean ad50c8e `core.rs`), while
  this round's binaries are HEAD 450ce16, so the rise sits in
  the code merged between ad50c8e and 450ce16 — the sibling's
  round-20 `core.rs` work (tight extents / ICOD). Flagged for
  the coordinator: worth one profile before it becomes the new
  baseline, since libUE4 arm32 RSS doubled.
- The arm32 `aaa` gap vs round 16 stands (libcocos arm32
  10,192 vs 5,808 ms in the A/B); the remaining cost is raw
  capstone C decode (~1.2 µs/insn), and per the round brief
  no further usage-level win is expected in the decode path.

### Open items carried forward

- The arm32 RSS rise above (round-20 merged `core.rs` work,
  not this round): profile once, or accept as the new
  baseline.
- The round-19/20 open item about the reference's unstable
  `aaa` time still stands: single-run values this round were
  99.6 / 408.2 / 87.6 / 232.8 s vs 135.7 / 395.7 / 96.8 /
  332.0 s in round 20 — the ratios inherit a ±30–40% swing.
  The load-independent facts are the RSS figures, the A/B
  table, and the `afl` identity above.
- The round-20 caveat about `flow_classify` being a manual
  mirror is now closed by this round's unification — a future
  classifier change can no longer silently diverge the flow
  path; the `flow_matches_short` test and the `afl` proof
  remain the backstops.

## Binary loading

Time to open a file, parse its headers, and list sections/symbols.
Fixture files are under `tests/fixtures/`.

| Fixture | Size | Load (ms) | Sections | Symbols | Date |
| ------- | ---- | --------- | -------- | ------- | ---- |
| | | | | | |

## Disassembly

Instructions decoded per second, per architecture, on a fixed input
buffer.

| Architecture | Input size | Insn/s | Date |
| ------------ | ---------- | ------ | ---- |
| | | | |

## Analysis

Time for full function discovery and ESIL emulation on the fixtures.

| Fixture | Functions found | Analysis (ms) | Date |
| ------- | --------------- | ------------- | ---- |
| | | | |

## Hashing

Throughput of the hash implementations in `crates/hash` on a 100 MiB
buffer.

| Algorithm | MiB/s | Date |
| --------- | ----- | ---- |
| | | |

## Method

- Run with `cargo bench` on the release profile.
- Record the machine, OS, and Rust version alongside each run.
- Re-run after any change to parsing, disassembly, or analysis hot paths.

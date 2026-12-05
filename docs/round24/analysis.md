# Round 24 — analysis

## Headline: still 114/120 (unchanged)

Differential follow-up run `47450941463` on docs HEAD `0f5573a`
(completed 2026-12-05 00:37 UTC): **114/120** — 5 mismatch, 1
ref-error, 0 rust-error, all `aaa;afl` on the game fixtures
(arm64 libcocos, arm64 libgame, armeabi libUE4, armeabi
libcocos, armeabi libgame; ref-error arm64 libUE4). Same headline
as rounds 4–23. The new round-24 Differential run on `aa1da45`
is in progress at write time (see `ci.md`); the benchmark fix
below does not change `afl` on libgame/arm64, so no headline
change is expected from it.

## The `aac*` / sweep gap, diagnosed to the mechanism

This round's analysis work chased the round-23 lead (a): 127 of
the 128 remaining only-ref plt stubs are in the reference's
`aac*` set but our sweep misses them. Case study: armeabi
libcocos, the Thumb orphan region `0x1173912–0x11739dc` and the
ARM hint at `0x117391c`.

Findings (probe data in `target/r24probe/`, reference runs
authorized):

- Our sweep finds ZERO calls across whole 4K+ ranges where the
  reference's after-`aa` sweep finds 100+ (e.g. `0x1173000–
  0x1175000`: ref-after 116 callers, ours 0). The sweep strands:
  it flips to ARM at `0x117391e` (2 mod 4) and steps 4 forever
  until the next Thumb hint at `0x1175158`.
- The flip comes from OUR-ONLY aa-hints `(0x117391c, ARM)`,
  `(0x1173954, ARM)`, `(0x1173988, ARM)` (plus `(0x1173a00,
  ARM)`, `(0x1173a04, ARM)`). Thumb hints match the reference
  EXACTLY (2,907 each, identical set); init hints match exactly
  (69,415 total, 2,373 Thumb). ARM hints: ref 189,589, ours
  205,336 — **16,536 ours-only, 789 ref-only**.
- The spurious hints come from our `arm_aa_hints` walks seeded
  at `0x11738c8` (reached by the ARM `bl 0x11738c8` at
  `0x1172840`), decoding the Thumb orphan region as ARM
  (`beq 0x117391c` at `0x1173900`, `b 0x1173988` at `0x1173924`,
  `b 0x1173a04` at `0x1173918`/`0x1173984`).
- Root cause: our `arm_walk` takes a fixed `is_thumb` and never
  flips mid-walk, while the reference's `r_anal_op` consults the
  live hint map (`archBits`) at EVERY address, so its walk flips
  to Thumb at `0x1173912` (hint written by an earlier `aa`
  function) and decodes the orphan region correctly. The
  reference writes a bits hint only for `BL`/`BLX`/`B` (current
  bits, `BLX` flips) — `plugin_cs.c:5850, 5861, 5889` — and its
  `aa` hint set is what our aa-hints should reproduce.
- The reference's own `a:thumb` scan writes `(0x1173912, 16)`
  and `(0x11739dc, 32)` too (BLX patterns in the R-E first LOAD
  segment's data bytes, `.gnu.hash`/` .rodata`); our scan agrees
  (1,138 writes init-only vs the reference's 1,142). The scans
  are NOT the divergence — only the aa-hints are.
- Do NOT change the sweep's misalignment step: the reference
  also steps `minop` (4) on misalignment and strands in the same
  places (ref-after finds 0 callers in `0x1120000–0x1170000`,
  same as ours). Stepping 2 to realign would find calls the
  reference never sees.

## Cheap fix evaluated and REJECTED (with numbers)

Post-filter "drop any aa-hint whose mode disagrees with the
scan(init-only) ranged mode": drops only 232 of 138,403
aa-hints — it does drop the 3 known-bad hints `(0x117391c,
ARM)`, `(0x1173954, ARM)`, `(0x1173988, ARM)` — but also drops
197 hints the reference HAS (the scan map disagrees with the
reference there, because the reference's walk flips via a hint
its own earlier `aa` wrote). Merged-map comparison vs the
reference's after-`aa` map: extra 16,837 → 16,807 (−30),
missing 1,043 → 1,240 (+197). Net negative; NOT landed.
Evaluation script: `target/r24probe/eval_filter.py`.

## Faithful fix identified, deferred to round 25

Make the aa-hints walk consult the accumulated hint map at
every address (mode flips mid-walk), exactly like the
reference's `r_anal_op`/`archBits`. That is a significant
refactor of `arm_walk` (two cursors, mutable mode, hint lookup
— and the walk is the benchmark hot path, see
`benchmarks.md`), with regression risk across all four
fixtures. It must be verified against the reference's
after-`aa` `aac*` set, local symdiff, and the full gates before
landing. The probe instrumentation used for this diagnosis was
removed before landing (see below).

## Run-to-run nondeterminism: root cause narrowed

`afl` differs by ~20 lines between runs of the SAME binary on
armeabi libcocos (all 0x10 PLT stubs the reference never
lists). Round 23 recorded this as "±10 HashMap worklist order".
This round narrowed it:

- `drop_shadowed_functions` is INNOCENT: `self.functions` is
  kept sorted by address (`add_function_with_size` does a
  sorted insert), so its windows are already true neighbours.
- Prime suspect: `arm_icod_follow` iterates the walks
  `HashMap` (random order per process), and its container/split
  decisions are order-dependent (a target already a block start
  in another function cannot be stolen). Sorting the walk
  addresses before iterating there is the round-25 fix to try;
  it must be verified against symdiff (the deterministic result
  may keep or drop a different handful of stubs than either
  random run).
- Consequence for this round: benchmark `afl` comparisons are
  only meaningful at the ±20-line level on libcocos; libgame
  and both arm64 fixtures are byte-stable run to run.

## Probe cleanup

All temporary round-24 probe instrumentation was removed
before the round landed (`git checkout` of the two files):
`R2_SWEEP_DUMP`/`R2_SWEEP_TRACE` env-gated dumps and
`PROBE24` eprintlns in `crates/anal/src/lib.rs`, and the
`probe_dump_sweep_libcocos` / `probe_dump_hints_libcocos`
tests in `crates/core/src/core.rs`. Probe data is kept under
`target/r24probe/` (gitignored): `aac-star-fresh.txt`,
`aac-star-afteraa.txt`, `our-sweep-ccc.txt`,
`our-hints-ccc.txt`, `our-aahints-ccc.txt`,
`our-inithints-ccc.txt`, `our-trace-ccc.txt`,
`ref-hints-afteraa.txt`, `ref-hints-fresh.txt`,
`ref-hints-scan.txt`, `eval_filter.py`, and the Differential
`47450941463` artifact under `diff-47450941463/`. Two stray
files the reference wrote into the repo root (`0x1173912`,
`0x1173a20`) were deleted.

## Not done this round

- The mid-walk hint-consultation fix (above) — round 25.
- `aaef` (43–46 `fcn.*`), vtable `std::__func` offset,
  aaa-order ICOD follow (`0x126aa8`, `0x264400`) — still open
  leads, unchanged from round 23.
- Do-not-retry list stands: the four round-20 ICOD rules,
  ungated `aarr`, the lookahead stop, PLT blanket seeding
  (round 18), jump-absorption plt removal (round 23:
  3,641 → 5,086), the misalignment-step change (this round:
  proven wrong).

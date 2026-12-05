# Benchmarks — round 22: arm32 peak-RSS rise, profiled and fixed

## Result

The arm32 peak-RSS rise is **fixed, not inherent**. Two changes, both
behavior-identical (contents only; capacities and retention change):

1. `crates/anal/src/lib.rs` — `merge_intervals`: stop pre-sizing the
   merged output to `raw.len()` (one entry per decoded instruction).
   Grow from empty instead.
2. `crates/core/src/core.rs` — replace the retained
   `HashMap<u64, ArmWalk>` (five vecs per function) with a slim
   `WalkRefs { intervals, pool_refs, broken }`: `calls` are moved out
   (not cloned) and consumed by the loop, `block_starts` is never read
   and drops at insert, and `intervals` move onto `Function.extents`
   instead of living in the map twice.

Peak RSS `aaa`, MiB (hyperfine mean of 3 runs × 2 interleaved rounds,
same window; full data in `docs/benchmarks/raw/ab22-aaa.json` and
`ab22-fix.json`):

| fixture | r19 (e72be4d) | r20 (197a64c) | r21 (2848bc0) | fixed | recovered | residual vs r19 |
|---|---:|---:|---:|---:|---:|---:|
| armeabi libgame | 17.4 | 27.4 | 33.9 | **20.5** | −13.4 (−81% of the rise) | +3.1 |
| armeabi libcocos | 103.2 | 123.5 | 125.0 | **110.9** | −14.1 (−65%) | +7.7 |
| armeabi libUE4 | 98.6 | 194.6 | 208.6 | **109.1** | −99.5 (−90%) | +10.6 |
| arm64 libgame | 37.3 | 37.5 | 37.3 | 37.4 | — | +0.2 |
| arm64 libcocos | 158.4 | 158.6 | 158.6 | 158.5 | — | +0.2 |
| arm64 libUE4 | 385.7 | 386.9 | 384.5 | 384.9 | — | −0.8 |

arm64 is flat throughout (control, ±0.4 MiB run noise) — the rise and
the fix are arm32-only, as expected: the expansion walk runs only on
32-bit ARM.

## The rise was TWO rises, not one

Correction to the round-21 report: `compare_round21.json`
(27.6/123.6/194.8) was measured on `bench21-new` at HEAD 450ce16 +
the unified `flow_classify` — i.e. round-20 code, **before** the
round-21 analysis commit `aac1350` (gated ICOD follow) landed. The
true round-21 code is higher. Same-window A/B (3 pinned worktrees,
interleaved):

| fixture | round-20 increment (extents) | round-21 increment (ICOD) |
|---|---:|---:|
| armeabi libgame | +10.1 (17.4 → 27.4) | +6.5 (27.4 → 33.9) |
| armeabi libcocos | +20.2 (103.2 → 123.5) | +1.6 (123.5 → 125.0) |
| armeabi libUE4 | +96.0 (98.6 → 194.6) | +14.0 (194.6 → 208.6) |

The round-21 `flow_classify` unification itself is RSS-neutral
(ab21 twins agree; confirmed again here — the B→C delta is the ICOD
follow, not the classifier).

## Root cause, with numbers

A debug worktree (`target/bench22-dbg`, 2848bc0 + a temporary
`R2RSS_PROBE` print, never ported) recorded the walk map at its
fullest and the process high-water mark (VmHWM) at each phase.

### 1. `merge_intervals` capacity blowup — the round-20 rise

`merge_intervals` allocated its output with
`Vec::with_capacity(raw.len())`, where `raw` holds **one entry per
instruction the walk decoded**, while the merged output is a handful
of ranges. Every function's `intervals` vec in the retained walk map
carried that many entries of unused capacity. Totals at end of
expansion (round-21 code):

| fixture | walks | intervals len | intervals capacity | capacity waste |
|---|---:|---:|---:|---:|
| armeabi libgame | 7,431 | 8,537 | 509,579 | 8.0 MiB |
| armeabi libcocos | 43,141 | 46,526 | 1,756,689 | 27.4 MiB |
| armeabi libUE4 | 45,010 | 50,269 | **5,588,503** | **88.6 MiB** |

The other retained vecs were near-tight by comparison (libUE4:
calls 141,708 len / 383,784 cap; pool_refs 165,882 / 252,084;
block_starts 779,061 / 817,963). The waste is capacity, not live
data — its RSS effect comes from churning those oversized buffers
through the allocator once per walk (45k walks on libUE4) — but the
fix proves the mechanism: removing the pre-size alone is the bulk
of the recovery (see below; the two fix parts were landed together,
so their split is estimated, not measured separately).

### 2. Retaining the whole `ArmWalk` per function — the rest

`expand_arm_calls` kept `HashMap<u64, ArmWalk>` alive through the
ICOD follow: five vecs per function (`calls`, `branches` (empty in
expansion walks), `intervals`, `pool_refs`, `block_starts`) plus a
120-byte map value, and `store_walk_extents` **cloned** `intervals`
into `Function.extents`, so the ranges lived twice. Only
`pool_refs` + `broken` (+ `intervals` of non-function seeds) are
ever read after the loop — `calls` are consumed by the loop,
`block_starts` is never read anywhere in core.

### 3. Phase high-water marks (KiB, round-21 code)

| phase | libgame | libcocos | libUE4 |
|---|---:|---:|---:|
| after `arm_aa_hints` | 16,732 | 88,700 | 90,424 |
| after sweep | 18,332 | 91,808 | 102,088 |
| before expansion | 18,536 | 95,908 | 102,088 |
| after expansion | 30,972 | 127,880 | 206,540 |
| after ICOD follow | 35,188 | 127,880 | 214,184 |
| end of `analyze_all` | 35,256 | 128,200 | 214,184 |

The peak is reached in/just after the expansion + ICOD follow, i.e.
exactly where the walk map is alive. The ICOD follow's own
increment (after-expand → after-icod HWM) is +4.2 MiB (libgame),
+0 (libcocos — no new walks), +7.5 MiB (libUE4): the per-round
`containers` vec (one `(u64, u64, u64)` per extent interval), the
re-expansion reloading section bytes while the full map + extents
are alive, and the new walks it adds (libgame +48, libUE4 +375).

## The fix

`crates/anal/src/lib.rs` (`merge_intervals`): `Vec::new()` instead
of `Vec::with_capacity(raw.len())`, with a comment recording the
numbers. Contents identical; only capacity changes.

`crates/core/src/core.rs`:

- New module-level `WalkRefs { intervals, pool_refs, broken }`
  (comment documents what is kept and why).
- `expand_arm_calls` / `expand_arm_calls_inner` return
  `HashMap<u64, WalkRefs>`. In the loop, `targets` is
  `std::mem::take(&mut walk.calls)` (moved, not cloned); only the
  three needed fields are inserted — `branches`/`block_starts`
  drop with the walk.
- `store_walk_extents` takes `&mut` and **moves** intervals onto
  the function (`std::mem::take`), skipping empty ones. Walks that
  are not functions yet keep their intervals (the ICOD follow's
  container map reads those). The empty-skip is behavior-identical:
  storing empty over empty is a no-op, and the only case a re-walk
  could empty existing extents is a walk that decodes nothing,
  which cannot happen for an in-section function start.
- `arm_icod_follow` takes `&mut HashMap<u64, WalkRefs>`; its body
  is unchanged (it reads only `intervals`, `broken`, `pool_refs`).

## Validation

- **RSS**: table above, `docs/benchmarks/raw/ab22-fix.json`
  (fixed `bench22-c` binary, same hyperfine method). arm32 recovers
  65–90% of the total rise; arm64 unchanged.
- **`afl` byte-identity** (before: pristine 2848bc0
  `target/bench22-corig`; after: fixed `target/bench22-c`;
  `scripts/afl21.py`, outputs in `target/afl22-before/` and
  `target/afl22-after/`): **5 of 6 fixtures byte-identical**
  (identical byte counts: arm64 libgame 334,458; arm64 libcocos
  11,289,216; arm64 UE4 4,138,871; armeabi libgame 585,251;
  armeabi libcocos 9,897,267). Armeabi libUE4 (1,498,603 bytes
  both sides) differs at exactly **3 lines, all known
  nondeterministic flip addresses** with the documented alternate
  values: `0x023e67bc 0xac/0x2`, `0x025ee4c8 0x62/0x38`,
  `0x0285e2a0 0x20/0x654`. An 8-run probe
  (`scripts/afl22_probe.py`, 4 runs per binary) shows the flips in
  both binaries (`0x02326420 0xac/0x4e` flips in both too), and
  round 21's 18-run probe shows all four flip addresses flipping
  in BOTH binaries — including `0x023e67bc = 0x2` once in the old
  binary and once in the new. No new difference from the fix.
- **`cargo fmt --check`**: clean. **`cargo clippy --workspace
  --all-targets`**: exit 0, 0 warnings (r2anal + r2core explicitly
  re-checked after `touch`).
- **`cargo test --workspace --lib`** (combined main tree, which
  also carries the sibling workers' round-22 work): **437 passed,
  0 failed** — above the 428 floor (the +9 are the analysis
  worker's new `broken`-semantics tests).

## Headline `aaa` vs reference 6.2.7 (fixed tree)

`docs/benchmarks/raw/compare_round22.json`, fixed `bench22-c`
binary, reference once per leg under timeout (300 s libgame, 600 s
libcocos; libUE4 ours-only, the reference always times out):

| fixture | ours | ref | ratio | round 21 |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,565 ms / 37.4 MiB | 110,093 ms | **70.3x** | 66.5x |
| armeabi libgame | 1,349 ms / 20.6 MiB | 90,950 ms | **67.4x** | 76.4x |
| arm64 libcocos | 7,356 ms / 158.7 MiB | 400,638 ms | **54.5x** | 53.2x |
| armeabi libcocos | 10,488 ms / 111.2 MiB | 247,397 ms | **23.6x** | 22.8x |
| arm64 libUE4 | 17,828 ms / 387.0 MiB | times out | **>33.7x** (600 s cap) | >31.7x |
| armeabi libUE4 | 9,523 ms / 109.3 MiB | times out | **>63.0x** (600 s cap) | >68.1x |

The round-21 headline holds within window noise: the fix changes
allocation only, no decode work, so no speed change is expected.
Caveat: load ran 0.13–1.30 across legs (and the run was interrupted
once by a service restart mid-ref-leg, then resumed — the script is
resumable per leg); the armeabi-libgame ours leg ran at load 1.30
and is likely ~10% inflated, which explains its ratio dipping
while the other three measured ratios rose.

## Residual and open items

The residual above the round-19 baseline (+3.1 / +7.7 / +10.6 MiB
arm32) is the retained `pool_refs` (required by the ICOD follow),
the `WalkRefs` map table, `Function.extents`, the ICOD `containers`
transient, and the extra `.init_array`-seeded walks — i.e. the
cost of the tight extents + ICOD follow as designed. It is not
chased further here: cutting it would need the ICOD follow to
consume pool refs eagerly (dropping retention) or a sorted-`Vec`
map instead of the `HashMap`, both redesigns with their own risk.

Note for the coordinator: the fix was validated on 2848bc0 + fix
(`bench22-c`). The main tree additionally carries the sibling
round-22 workers' uncommitted work (notably the analysis worker's
`walk_broken` frame-machine rework in `crates/anal/src/lib.rs`,
which also calls `merge_intervals` and benefits from the same
fix). RSS/`afl` on the integrated tree should be re-confirmed
after integration; the headline above is for the fixed tree only.

## Method and files

- Pinned worktrees (never the main checkout's `target/`):
  `target/bench22-a` (e72be4d, round-19 code),
  `target/bench22-b` (197a64c, round-20 code),
  `target/bench22-c` (2848bc0 + fix),
  `target/bench22-corig` (2848bc0, pristine, for the afl
  before/after), `target/bench22-dbg` (2848bc0 + temporary probe
  prints, scratch only, never to be ported).
- A/B: `scripts/ab22_aaa.py` (3 sides × 6 fixtures, hyperfine mean
  of 3 runs, 2 interleaved rounds) → `ab22-aaa.json`. Fix
  re-measurement: `scripts/ab22_fix.py` → `ab22-fix.json`.
  Headline: `scripts/rerun22_aaa.py` → `compare_round22.json`.
  `afl` proof: `scripts/afl21.py` + `scripts/afl22_probe.py`.
- Load guard 2.0 throughout (one refusal at load 3.69 just after
  the service restart; resumed at 0.64). Times in this window are
  load-contaminated (1-min load 0.13–4.14 across runs) — only
  same-window RSS deltas and the ref ratios above are cited, and
  RSS repeated within ±0.2 MiB across rounds.
- No work in `/tmp`. Raw JSONs in `docs/benchmarks/raw/`.
- Remaining decode cost is raw capstone C (~1.2 µs/insn); no
  usage-level decode win was chased, per the task.

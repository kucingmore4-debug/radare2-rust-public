# Round 23 — benchmarks

## Headline `aaa` vs reference 6.2.7 (round-23 HEAD)

`docs/benchmarks/raw/compare_round23.json`, pinned worktree
`target/bench23` (bafb927), `scripts/rerun23_aaa.py` (hyperfine
mean of 3 runs for ours, reference once per leg under timeout —
300 s libgame, 600 s libcocos; libUE4 ours-only, the reference
always times out):

| fixture | ours | ref | ratio | round 22 |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,440 ms / 37.5 MiB | 101,200 ms | **70.3x** | 70.3x |
| armeabi libgame | 2,394 ms / 21.9 MiB | 91,127 ms | **38.1x** | 67.4x |
| arm64 libcocos | 7,520 ms / 158.9 MiB | 395,433 ms | **52.6x** | 54.5x |
| armeabi libcocos | 11,957 ms / 111.0 MiB | 232,362 ms | **19.4x** | 23.6x |
| arm64 libUE4 | 18,362 ms / 387.2 MiB | times out | **>32.7x** (600 s cap) | >33.7x |
| armeabi libUE4 | 11,926 ms / 110.4 MiB | times out | **>50.3x** (600 s cap) | >63.0x |

## The round-22 RSS fix holds on the integrated tree

Peak RSS `aaa` vs the round-22 fixed tree (bench22-c): arm64
libgame 37.5 vs 37.4, armeabi libgame 21.9 vs 20.6, arm64
libcocos 158.9 vs 158.7, armeabi libcocos 111.0 vs 111.2, arm64
libUE4 387.2 vs 387.0, armeabi libUE4 110.4 vs 109.3 MiB — all
within ~1.5 MiB. The residual above the round-19 baseline
(+3.1 / +7.7 / +10.6 MiB arm32) is unchanged and still inherent
to the tight-extents + ICOD design (see round 22 notes).

## The armeabi slowdown is a round-22 artifact, not round 23

All three armeabi legs are slower than the round-22 headline
(libgame +77%, libcocos +14%, libUE4 +25%) while all three arm64
legs are flat or faster. That headline was measured on bench22-c
= **2848bc0 + the RSS fix only** — it never contained the round-22
analysis rework (5b8d520: refined frame-machine `broken`,
below-start follow, frame-stack worklist refactor). The round-22
doc flagged this ("RSS/`afl` on the integrated tree should be
re-confirmed after integration"); this round is the first
measurement of the integrated tree.

Bisect, same file (armeabi libgame), same window, hyperfine mean
of 3 runs:

| binary | `aaa` | RSS | `afl` fcn. count |
|---|---:|---:|---:|
| bench22-c (2848bc0 + fix) | 1,341 ms | 20.6 MiB | 4,871 |
| bench22-int (de865cf = 5b8d520 + fix) | 2,332 ms | 21.4 MiB | — |
| bench23-base (f5e3d8a, pre-A1/A2) | 2,354 ms | 21.4 MiB | 4,882 |
| bench23 (bafb927, round-23 HEAD) | 2,258 ms | 22.0 MiB | 4,858 |

So 5b8d520 alone accounts for the whole slowdown
(1,341 → 2,332 ms); round-23 A1/A2 are performance-neutral to
slightly faster on this leg (2,354 → 2,258 ms) with fewer
functions (4,882 → 4,858). The re-measure of the bench23 leg at
load 1.19 reproduced 2,258 ms, ruling out load noise (the first
2,394 ms leg ran at load 1.43). The slowdown is ARM32-only and
most plausibly the worklist refactor re-expanding known functions
plus below-start follow decoding more code — an open item for
round 24, not chased here: the round-23 task was to confirm the
RSS fix and re-measure the headline, and the headline is still
19–70x faster than the reference on every measured leg.

Caveat: load ran 0.93–1.43 across legs (the VM restarted at
~22:45 UTC just before the run); times are same-window
comparisons, and the bisect legs above were run back-to-back at
load 0.78–1.23.

## Method and files

- Pinned worktree (never the main checkout's `target/`):
  `target/bench23` (bafb927). Bisect worktrees
  `target/bench23-base` (f5e3d8a) and `target/bench22-int`
  (de865cf) were removed after use; their numbers are recorded
  above.
- `scripts/rerun23_aaa.py` → `compare_round23.json`.
- Load guard 2.0 throughout (start load 0.93).
- No work in `/tmp`. Raw JSONs in `docs/benchmarks/raw/`.

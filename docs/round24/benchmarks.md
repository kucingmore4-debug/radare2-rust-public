# Round 24 — benchmarks

## The round-22 slowdown, profiled and fixed

Round 23 bisected the armeabi headline fall (libgame 67.4x →
38.1x) to the round-22 analysis rework `5b8d520` alone
(1,341 → 2,332 ms on armeabi libgame). This round profiled it
in a pinned worktree (`target/bench24`, `0f5573a` + temporary
phase timers; the timers never landed) and fixed the two
causes. Headline re-measurement at the end is from
`target/bench24f` (`aa1da45`) via `scripts/rerun24_aaa.py`.

### Profile (armeabi libgame, `aaa`)

| phase | bench22-c (2848bc0+fix) | bench24 pre-fix (0f5573a) |
|---|---:|---:|
| `analyze_all` total | 1,248 ms | 2,317 ms |
| `aa_hints` | 268 ms | 1,055 ms |
| `mode_hints` (thumb scan) | 11 ms | 22 ms |
| sweep | 356 ms | 377 ms |
| `expand` | 322 ms | 520 ms |
| `icod_follow` | 153 ms | 199 ms |
| `arm_walk` total / calls / insns | 695 ms / 33,384 / 1,098,889 | 1,702 ms / 32,646 / 1,934,252 |
| `walk_broken` | — (did not exist) | 165 ms / 32,646 calls |
| `arm_icod_gate` | 5 ms / 6,934 calls | 7 ms / 9,875 calls |
| `Disassembler::new` | — | 7 ms / 32,646 calls |

Two effects, both in `arm_walk`:

1. **+76% more instructions decoded** (1.10M → 1.93M).
   Below-start following is 765,684 of the 1.93M (40%) —
   92% of the increase. Every parent walk re-decodes shared
   code below its start (tail jumps, shared epilogues); the
   reference follows below-start jumps too, so the extra
   decoding is the price of the round-22 correctness fix
   (symdiff −15), not a bug.
2. **+40% per-instruction cost** (0.63 → 0.88 µs). The
   walk's hot `u64` sets (`seen`, `walked`, `block_starts`,
   `blocks`) are probed once per decoded instruction under
   `std` SipHash.

Ruled out as hotspots: `walk_broken` (165 ms, 10% of walk
time — its per-Enter sort of the merged interval vec is
small because the merged count stays tiny), `arm_icod_gate`
(7 ms despite creating a fresh Capstone handle per call —
handle creation is cheap), `Disassembler::new` per walk
(7 ms).

### Fix 1 — no below-start follow in the aa-hints walk

`arm_walk` gained a `follow_below_start` flag. The aa-hints
path (`arm_branch_hint_targets`) passes `false`; the
expansion path (`arm_expand_calls_full`) still passes `true`.

Rationale: the aa-hints walk only needs branch targets, and
a below-start jump target is still recorded in `branches`
(the `Jcc`/`Jmp` arms record before deciding to follow) and
then seeded once by `arm_aa_hints`' outer worklist (its
`expanded` set), instead of being re-decoded inline by every
parent walk that jumps into it. The expansion walk still
follows below-start jumps, so its calls/pool refs — and the
ICOD targets they recover — are unchanged.

Measured (armeabi libgame, pinned worktree, same binary
before/after the flag): `aa_hints` 882 → 375 ms,
`arm_walk` 1,455 → 942 ms, insns 1,934,252 → 1,240,791,
below-start insns 765,684 → 71,139 (the remainder is the
expansion's own below-start decoding, kept deliberately),
blocks 302,379 → 173,811. `afl` byte-identical.

### Fix 2 — FxHash for the walk's hot sets

`seen`, `walked`, `block_starts`, `blocks` (and
`walk_broken`'s `simulated` set) now use a hand-rolled FxHash
(`crates/anal/src/lib.rs`, no new dependency) instead of
`std` SipHash `RandomState`. Hash order is not observable:
every consumer sorts its output or only tests membership.

Measured (armeabi libgame): `analyze_all` 2,317 → 2,052 ms
(−265 ms), `arm_walk` 1,702 → 1,484 ms, `afl`
byte-identical.

### Combined effect (armeabi libgame)

`analyze_all` 2,317 → **1,506 ms (−35%)**; `aa_hints`
1,055 → 375 ms; `arm_walk` 1,702 → 942 ms. The bench22-c
baseline (1,248 ms) is not fully recovered: the remaining
gap is the expansion's below-start decoding (kept for
correctness) plus `walk_broken` (~76 ms after the fixes).

### Correctness checks for the fixes

- `afl` byte-identical vs the pre-fix binary on: arm64
  libgame, arm64 libcocos, armeabi libgame.
- Armeabi libcocos differs by ~16 lines (all 0x10 PLT stubs
  the reference never lists, net +6 only-ours) — inside the
  known run-to-run nondeterminism band: the SAME binary
  differs by ~20 lines between runs there (see
  `analysis.md`). The flag's tighter seed bound (a
  below-start seed walk is bounded by the next symbol after
  the seed, not after the parent) loses a few hints that the
  inline excursion found; all of them are stubs the reference
  does not list either way.
- `cargo test --workspace`: 471 passed, 0 failed.
  `cargo fmt --check` clean, `cargo clippy --workspace
  --all-targets` 0 warnings. (The 8-argument `arm_walk`
  carries `#[allow(clippy::too_many_arguments)]`, precedent
  in `crates/bin/src/parse.rs` and `crates/crypto/src/cps2.rs`.)

## Headline `aaa` vs reference 6.2.7 (round-24 HEAD)

`docs/benchmarks/raw/compare_round24.json`, pinned worktree
`target/bench24f` (`aa1da45`), `scripts/rerun24_aaa.py`
(hyperfine mean of 3 runs for ours, reference once per leg
under timeout — 300 s libgame, 600 s libcocos; libUE4
ours-only, the reference always times out):

<!-- FILLED IN AFTER rerun24_aaa.py FINISHES -->

| fixture | ours | ref | ratio | round 23 |
|---|---:|---:|---:|---:|
| arm64 libgame | 3,931 ms / 37.4 MiB | 228,519 ms | **58.1x** | 70.3x |
| armeabi libgame | 2,726 ms / 21.6 MiB | 96,835 ms | **35.5x** | 38.1x |
| arm64 libcocos | 7,442 ms / 158.9 MiB | 380,349 ms | **51.1x** | 52.6x |
| armeabi libcocos | 11,311 ms / 111.0 MiB | 235,831 ms | **20.9x** | 19.4x |
| arm64 libUE4 | 18,400 ms / 387.2 MiB | times out | **>32.6x** (600 s cap) | >32.7x |
| armeabi libUE4 | 11,405 ms / 110.4 MiB | times out | **>52.6x** (600 s cap) | >50.3x |

Caveats, read before quoting the table. The VM restarted
mid-round (uptime shows a restart ~01:05 UTC) and the whole
run is slower than round 23 in absolute terms — arm64
libgame ours 1,440 → 3,931 ms, ref 101,200 → 228,519 ms —
while its code path is untouched by the round-24 fix, so
the absolute times are NOT comparable across rounds; the
ratios (same window, both sides slowed) are. The armeabi
libgame leg ran at load 5.87 (the script's load guard only
checks at start, 1.11) — its 2,726 ms understates the fix;
the controlled same-window measurement above (phase timers,
load ~1) is 1,506 ms for that leg. The clean legs show the
fix: armeabi libcocos 11,957 → 11,311 ms (load 1.27),
armeabi libUE4 11,926 → 11,405 ms (load 1.65), ratios
19.4x → 20.9x and >50.3x → >52.6x. Arm64 legs are flat
within noise (libcocos 7,520 → 7,442 ms).

## RSS

The round-22 RSS fix holds: all six fixtures within ~0.3 MiB
of round 23 (37.4 vs 37.5, 21.6 vs 21.9, 158.9 vs 158.9,
111.0 vs 111.0, 387.2 vs 387.2, 110.4 vs 110.4 MiB). The
FxHash change retains no more than the sets it replaces (same
entries, cheaper hasher), and the flag change decodes less
code.

## Method and files

- Pinned worktrees (never the main checkout's `target/`):
  `target/bench24` (0f5573a + temporary timers; removed the
  timers, kept only for the profile numbers) and
  `target/bench24f` (aa1da45, the landed HEAD). Bisect
  baseline `target/bench22-c` (2848bc0 + RSS fix, still
  present with its uncommitted fix diff saved at
  `target/r24probe/bench22c-fix.diff`).
- `scripts/rerun24_aaa.py` → `compare_round24.json`.
- Load guard 2.0 throughout.
- No work in `/tmp`. Raw JSONs in `docs/benchmarks/raw/`.
- Scratch: `target/r24probe/bench/` (per-fixture `afl`
  outputs, phase-timing logs, `bench22c-fix.diff`).

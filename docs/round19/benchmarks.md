# Benchmarks — round 19

Pinned worktrees: `target/bench19` (HEAD ca6b67b + fix),
`target/bench19-old` (4831ae1, round-16 HEAD, pre-regression),
`target/bench19-clean` (ca6b67b, no fix — the afl baseline for the
fix). Worktrees removed after landing (see the final report).

## Open fix item: arm32 `aaa` ~2x regression (round 17 analysis work)

### Profile (stage timing, `R2_ANAL_TIMING=1`, worktree-only hook)

Round-18 quiet totals were libgame arm32 1,726 ms, libcocos arm32
11,516 ms, libUE4 arm32 15,138 ms, vs round-16 808 / 5,808 / 8,386 ms.
The walk-back/prologue tightening (780b97e) predates 4831ae1, so it
is NOT the delta: the only analysis change between 4831ae1 and
08b6232 is e6590e4, which added two new `aaa` stages —
`arm_aa_hints` (worklist over every symbol function) and
`arm_xref_targets` (full linear decode of every executable LOAD
segment) — and changed the sweep to ranged hints.

Pre-fix stage profile (under load ~5, so absolute times inflated
~2.5x — shares are the signal):

| Stage | libgame arm32 | libcocos arm32 |
| ----- | ------------- | ------------- |
| arm_aa_hints (NEW r17) | 703 ms, 21,786 hints | 6,099 ms, 138,403 hints |
| arm_mode_hints (thumb scan) | 61 ms, 24,106 merged | 213 ms, 208,243 merged |
| arm_sweep | 1,225 ms | 2,993 ms |
| symbols_plt_seed | 75 ms | 5,175 ms |
| expand_arm_calls | 911 ms | 2,825 ms |
| shadowed_init_array | 13 ms | 1,687 ms |
| arm_xref_targets (NEW r17) | 2,007 ms, 1,084 targets | 9,712 ms, 84,095 targets |
| name_vtables | 270 ms | 588 ms |
| total analyze_all | 5,265 ms | 29,292 ms |

`arm_xref_targets` was the single biggest stage (38% / 33%). It
decoded the WHOLE executable LOAD segment (libgame 3.7 MiB,
libcocos 27.3 MiB) with one capstone `disasm_iter` call per
instruction, but only records branches sourced below `.text`
(`addr < code_start`); everything decoded past `.text` was thrown
away. It also copied the whole file (`all.to_vec()`, 30 MiB on
libcocos, 74 MiB on libUE4) and held it live through the scan —
part of the +24–41% peak-RSS rise.

### Fix (landed in the working tree, uncommitted)

1. `crates/core/src/core.rs` `arm_xref_targets`: clamp each
   segment's scan to `code_start` (+16-byte overhang so an
   instruction straddling `.text` keeps its full decode window),
   and borrow the file slice instead of copying it. The recorded
   set is provably identical: the scan's state at an address
   depends only on hints/bytes at or below it, and no address at
   or past `code_start` ever records.
2. `crates/anal/src/lib.rs` `arm_walk`: create only the
   disassembler the walk uses (was: both ARM and Thumb capstone
   handles per call, one thrown away), and use `HashSet` instead
   of `BTreeSet` for the membership-only `walked`/`seen` sets
   (a BTreeSet pays a heap node allocation per insert; the walks
   insert millions of addresses on libcocos).

Post-fix stage profile (quiet window, load 0.6–0.8):

| Stage | libgame arm32 | libcocos arm32 |
| ----- | ------------- | ------------- |
| arm_aa_hints | 274.9 ms | 1,659.0 ms |
| arm_mode_hints | 13.0 ms | 85.1 ms |
| arm_sweep | 387.4 ms | 993.7 ms |
| symbols_plt_seed | 16.2 ms | 1,852.3 ms |
| expand_arm_calls | 306.6 ms | 1,141.4 ms |
| shadowed_init_array | 12.6 ms | 576.2 ms |
| arm_xref_targets | 57.3 ms (1,084 targets) | 2,795.1 ms (84,095 targets) |
| name_vtables | 46.8 ms | 297.0 ms |
| total analyze_all | 1,114.9 ms | 9,399.9 ms |

### A/B: old (4831ae1) vs fixed (ca6b67b + fix), same window

Interleaved (`scripts/ab19_aaa.py`: old, new, old, new; hyperfine
mean of 3 per round; load 1.3–1.9). Means of the two rounds;
raw JSON `docs/benchmarks/raw/ab19-aaa.json`.

| Fixture | Old 4831ae1 | Fixed ca6b67b | Delta | Round 16 | Round 18 |
| ------- | ----------- | ------------- | ----- | -------- | -------- |
| libgame arm32 | 868 ms / 17.0 MiB | 1,179 ms / 17.4 MiB | +36% / +2% | 808 / 16.9 | 1,726 / 20.9 |
| libcocos arm32 | 5,717 ms / 104.2 MiB | 9,668 ms / 103.3 MiB | +69% / −1% | 5,808 / 104.1 | 11,516 / 132.3 |
| libUE4 arm32 | 8,829 ms / 97.0 MiB | 8,974 ms / 98.8 MiB | +2% / +2% | 8,386 / 97.0 | 15,138 / 137.3 |
| libgame arm64 (control) | 1,473 ms / 37.3 MiB | 1,538 ms / 37.4 MiB | +4% / flat | 1,406 / 37.1 | 1,328 / 37.3 |

The fix recovered libUE4 arm32 fully, libgame arm32 most of the
way (1,726 -> 1,179 ms), libcocos arm32 partially (11,516 ->
9,668 ms). Peak RSS is fully recovered on all three (within 2%
of round-16 values). The arm64 control is flat. Remaining
libcocos gap (+3,951 ms) is the two new round-17 stages
themselves: `arm_aa_hints` 1,659 ms + `arm_xref_targets`
2,795 ms.

### `afl` identity — fix preserves output byte-for-byte

`aaa; afl` with the fixed binary (`scripts/afl19.py`), diffed
byte-for-byte against the clean ca6b67b outputs
(`target/bench19-clean/target/scratch-afl19-clean/`):
IDENTICAL on all six fixtures — arm64 9,511 / 73,295 / 133,307
functions, arm32 11,629 / 60,068 / 46,698 functions. (Against
round 18's 08b6232 outputs the arm32 fixtures differ, but that
delta is db03980's 512-cap removal, already in ca6b67b — libgame
arm32 11,600 -> 11,629 — not this fix.)

## Watch item: sha256-100MiB +38% (round 18) — CLOSED, was noise

`scripts/rerun19_shared.py`, load 0.87, two 5-run blocks:
ours 221.5 ms (452 MiB/s) and 220.2 ms (454 MiB/s), ref 1,286.6
and 1,297.5 ms. Back at round-17 level (208.5 ms, +6% — host
drift); the round-18 clean value of 288.8 ms (+38%) does not
reproduce on the unchanged code path. md5 flat too: 437.9 ms vs
432.8 round 17, 411.4 round 18. rasm2 NOPs: arm64 6.8 ms,
arm32 3.4 ms (round-18 clean 7.3 / 4.1 ms). Raw JSON
`docs/benchmarks/raw/rerun19-shared.json`.

## Six-fixture `aaa` headline vs reference

`scripts/rerun19_aaa.py`, raw JSON
`docs/benchmarks/raw/compare_round19.json`. The run was split
by a VM restart: the two libgame legs ran before it (load
1.3–2.9, ours legs inflated — libgame arm32 reads 1,638 ms
against the A/B's clean 1,179 ms), the other four after it
(load 1.06–1.60).

| Fixture | Ours | Reference | Speedup | Round 18 |
| ------- | ---- | --------- | ------- | -------- |
| libgame arm64 | 1,472.7 ms / 37.5 MiB | 115,173.5 ms | 78.2x | 73.7x |
| libgame arm32 | 1,637.7 ms / 17.4 MiB | 111,649.4 ms | 68.2x | 49.8x |
| libcocos arm64 | 7,905.1 ms / 158.5 MiB | 390,051.9 ms | 49.3x | 55.5x |
| libcocos arm32 | 9,483.1 ms / 103.3 MiB | 231,231.4 ms | 24.4x | 20.4x |
| libUE4 arm64 | 18,302.8 ms / 387.0 MiB | timeout > 600 s | > 32.8x | > 34.2x |
| libUE4 arm32 | 8,635.8 ms / 98.8 MiB | timeout > 600 s | > 69.5x | > 39.6x |

All three arm32 speedups up on round 18. Reference single-run
values moved +18% / +2% / +30% / −2% vs round 18 — the usual
swing; the A/B table is the trustworthy evidence for the fix.

## Verification

- `cargo test --workspace --lib`: 403 passed, 0 failed (16
  crates; log `target/bench19-test-workspace.log`).
- `cargo clippy -p r2anal -p r2core --lib`: clean, no warnings.
- `rustfmt --check` on the two touched files: clean.
- Port check: `diff` of worktree vs main-tree `anal/lib.rs`
  is empty; `core.rs` differs only by the worktree-only
  timing hook, so the worktree `afl` proof covers the ported
  code exactly. Caveat: the merged round-19 tree also carries
  the parity worker's `bin/parse.rs` changes, which this proof
  does not cover; the GitHub differential is the verdict for
  the merged tree.

## Open items for round 20

- Bulk decode for `arm_walk` / the xref scan: the two new
  round-17 stages cost 1,659 + 2,795 ms on libcocos arm32; a
  `cs_disasm` bulk pass per hint-stable run could cut both
  ~3–5x, but must reproduce the per-instruction semantics
  exactly (mode flips, codealign trap, ILL step-4, Thumb
  32-bit at chunk ends) and prove `afl` byte-identity on all
  six fixtures before landing.
- Reference `aaa` single-run times keep swinging ±30% between
  rounds (115.2 / 390.1 / 111.6 / 231.2 s this round) — ratios
  inherit it; cite the A/B and RSS figures for verdicts.

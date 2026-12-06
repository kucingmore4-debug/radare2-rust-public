# Round 64 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff stays 2,592

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-64 code tree, `docs/round64/diff_afl.py`,
saved in `target/round64/afl/`), compared with
`docs/round64/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 324 | 101 | 425 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 591 | 53 | 644 |

All four afl files are **byte-identical to round 63** (verified
with `diff -q` and the `ALL IDENTICAL` run of `diff_afl.py`).
Nothing in the analysis pipeline changed net: the two attempted
fixes this round were both measured net-negative and reverted (see
`docs/round64/analysis.md`).

## Experiments run (both reverted, numbers recorded)

| experiment | symdiff | arm64 libcocos only-ours / only-ref |
|---|---:|---:|
| baseline (round 63) | 2,592 | 1,189 / 110 |
| broken-walk gate removed | 6,470 | (armeabi libcocos 591 -> 4,484 / 53 -> 41) |
| PLT `b` seeding, linear stream | 5,006 | 3,669 / 44 |
| PLT `b` seeding, reachability-filtered | 3,837 | 2,500 / 44 |
| final tree (both reverted) | **2,592** | 1,189 / 110 |

The PLT `b` experiments recovered all 66 `b`-reached `sym.plt.*`
stubs on arm64 libcocos both times, but added 2,480 (linear) and
1,311 (reachability-filtered) stubs the reference never lists. The
broken-walk experiment recovered 12 only-ref on armeabi libcocos
(incl. 0x112bb58) but added 3,893 unnamed `fcn.*`.

## Still only-ref

- arm64 libcocos (110): 66 `sym.plt.*`, 24 `case.*`, 17 `fcn.*`,
  2 `sub.*`, 1 `try.*`.
- arm64 libgame (7): 0x100, 0x11c, 0x141c5c (`j.fcn.001720dc`),
  0x15c20c, 0x3241a0, 0x3a62a0, 0x3e24e8.
- armeabi libgame (101), armeabi libcocos (53): unchanged from
  round 63, incl. 0x112bb58 (see analysis.md section 1).

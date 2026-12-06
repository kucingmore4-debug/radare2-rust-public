# Round 65 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff 2,592 -> 2,581

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-65 code tree, `docs/round65/diff_afl.py`,
saved in `target/round65/afl/`), compared with
`docs/round65/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff | round 64 |
|---|---:|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 | 224 |
| armeabi libgame | 324 | 101 | 425 | 425 |
| arm64 libcocos | 1,184 | 104 | 1,288 | 1,299 |
| armeabi libcocos | 591 | 53 | 644 | 644 |
| **total** | | | **2,581** | **2,592** |

Only arm64 libcocos changed: the pacibsp/paciasp prologue rule
recovers 6 reference functions (`fcn.*` only-ref 17 -> 11) and
removes 5 spurious ones. All other fixtures are byte-identical
to round 64.

## Experiments run (both reverted, numbers recorded)

| experiment | symdiff | arm64 libcocos only-ours / only-ref |
|---|---:|---:|
| baseline (round 64) | 2,592 | 1,189 / 110 |
| + pacibsp prologue rule (kept) | 2,581 | 1,184 / 104 |
| + `aap` phase-split PLT `b` seeding | 2,956 | 1,625 / 38 |
| + phase-split + pre-caller veto | 2,876 | 1,532 / 51 |
| final tree (seeding reverted) | **2,581** | **1,184 / 104** |

The seeding experiments recovered all 66 `b`-only `sym.plt.*`
stubs (only-ref `sym.plt` 66 -> 0 in attempt 1) but added 441
(attempt 1) / 348 (attempt 2, with the pre-caller veto) stubs
the reference never lists. See `docs/round65/analysis.md` for
the reference stepwise probe (`aap` creates 65/66), the raw
caller-phase table, and why the approximation fails.

## Still only-ref

- arm64 libcocos (104): 66 `sym.plt.*`, 24 `case.*`, 11 `fcn.*`,
  2 `sub.*` (`sub.malloc` 0x21a17dc, `sub.malloc_22b59e0`
  0x22b59e0), 1 `try.*`.
- arm64 libgame (7): 0x100, 0x11c, 0x141c5c (`j.fcn.001720dc`),
  0x15c20c, 0x3241a0, 0x3a62a0, 0x3e24e8.
- armeabi libgame (101): 90 `fcn.*`, 3 `method.*`, 3 `j.*`,
  2 `sub.*`, 2 `case.*`, 1 `loc.*`.
- armeabi libcocos (53): 47 `fcn.*`, 4 `method.*`, 1 `j.*`,
  1 `sub.*`.

## Still only-ours

- arm64 libcocos (1,184): 1,173 `fcn.*`, 11 `method.*`.
- arm64 libgame (217): all `fcn.*`.
- armeabi libgame (324): 286 `fcn.*`, 38 `method.*`.
- armeabi libcocos (591): 487 `fcn.*`, 104 `method.*`.

# Round 66 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged, 2,581

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-66 code tree, `docs/round66/diff_afl.py`,
saved in `target/round66/afl/`), compared with
`docs/round66/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff | round 65 |
|---|---:|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 | 224 |
| armeabi libgame | 324 | 101 | 425 | 425 |
| arm64 libcocos | 1,184 | 104 | 1,288 | 1,288 |
| armeabi libcocos | 591 | 53 | 644 | 644 |
| **total** | | | **2,581** | **2,581** |

**ALL IDENTICAL** to round 65 on all four fixtures. The round's
only change is the ARC decoder (a new arch, no analysis change),
so no differential movement was expected; the re-run confirms the
new code did not regress analysis on any fixture.

# Round 68 — differential

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(`docs/round68/diff_afl.py`, `target/round68/afl/`), compared against
the saved round-67 lists (`target/round67/afl/`) and, via
`docs/round68/overlap.py`, against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`).

## Headline

**symdiff 2579 — unchanged from round 67.** All four `afl` lists
are byte-identical to round 67 (no code landed this round: every
candidate differential rule measured net-negative offline, see
`analysis.md`).

| fixture | only-ours | only-ref | both | total |
|---|---|---|---|---|
| arm64 libgame | 217 | 7 | 9316 | 224 |
| arm64 libcocos | 1184 | 102 | 72122 | 1286 |
| armeabi libgame | 324 | 101 | 11417 | 425 |
| armeabi libcocos | 591 | 53 | 60066 | 644 |

## What changed

Nothing. The verification run confirms the round-67 state is
reproduced exactly by the round-67 binary (no rebuild, no code
change), so there are zero regressions and zero gains to report.

## Remaining only-ref (unchanged from round 67)

Arm64 libcocos (102): 66 `sym.plt` (DO-NOT-RETRY, aap PLT
`b`-seeding), 24 `case.*` + 1 `try.*` at the 0x21b413c jump
table (no landing discriminator found this round — see
`analysis.md`), 3 +4 Thn-thunk starts (no computable
discriminator, do-not-retry), orphans 0x1cd6498 / 0x1fd856c
(need block-based `aap` extents), `sub.malloc` thunks
0x21a17dc / 0x22b59e0 (computed code pointers, no separating
use-shape), 0x2390f38 blocksplit, 0x1bb2994 cbz guard-back,
0x1b5eb28 (ret byte, quirk), 0x1f8, 0x1a70cf8 (quirk),
0x21b4290 (`try.13228.21b4260.from`, part of the jump-table set).
Arm64 libgame (7), armeabi libgame (101), armeabi libcocos
(53): unchanged, not re-triaged this round.

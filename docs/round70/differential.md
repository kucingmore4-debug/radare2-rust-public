# Round 70 — differential

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(`docs/round70/diff_afl.py`, `target/round70/afl/`), compared
against the saved round-67 lists (`target/round67/afl/`) and, via
`docs/round70/overlap.py`, against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`).

## Headline

**symdiff 2579 — unchanged from round 67, 68 and 69.** All four
`afl` lists are byte-identical to round 67. The only code that
landed this round is the bf assembler plus rasm2 CLI text (see
`analysis.md`); it does not touch analysis, and the verification
run confirms zero effect on the analysis output.

| fixture | only-ours | only-ref | both | total |
|---|---|---|---|---|
| arm64 libgame | 217 | 7 | 9316 | 224 |
| arm64 libcocos | 1184 | 102 | 72122 | 1286 |
| armeabi libgame | 324 | 101 | 11417 | 425 |
| armeabi libcocos | 591 | 53 | 60066 | 644 |

## What changed

Nothing in the numbers. The differential work this round was
instrumentation, not a rule landing:

- Instrumented reference runs (`target/round70/r70.log`,
  `r70-2.log`, `r70-br.log`) prove the case-function mechanism:
  a target becomes a function iff (a) the dispatch-owning
  function completes `R_ANAL_RET_END` so its CODE refs are
  followed, and (b) at follow time the target's container does
  not contain the dispatch. Gate (a) fails for 15 of the 16 fired
  sites (9 end `R_ANAL_RET_ERROR`, 6 never reach either branch);
  gate (b) decides the good site's 39 true targets (25 create, 13
  suppress, 1 already a function).
- R5 corrected: its BAD 168 were almost all phantoms — the
  reference's true resolved target sets (from `case.*` flags:
  575 sites, 4,930 addresses) overlap our computed sets by 0 for
  14 of the 16 sites. R6 on true targets measures GOOD 25 BAD 34
  (net −9) without gate (a), GOOD 25 BAD 0 with it — but gate (a)
  has no offline predictor yet, so nothing lands. Full numbers in
  `docs/round70/measure6.py` / `target/round70/measure6.json`.
- `anal.brokenrefs=true` is diagnostic only: it grows the
  reference `aa` afl 45,021 -> 56,950 lines and must not be
  landed (it follows refs of every failed function, not just
  jump tables).

## Remaining only-ref (unchanged from round 67)

Arm64 libcocos (102): 66 `sym.plt` (DO-NOT-RETRY, aap PLT
`b`-seeding), 24 `case.*` + 1 `try.*` at the 0x21b413c jump
table (mechanism now fully instrumented; landing needs a gate-(a)
predictor — round 71 lead), 3 +4 Thn-thunk starts (no computable
discriminator, do-not-retry), orphans 0x1cd6498 / 0x1fd856c (need
block-based `aap` extents), `sub.malloc` thunks 0x21a17dc /
0x22b59e0 (computed code pointers, no separating use-shape),
0x2390f38 blocksplit, 0x1bb2994 cbz guard-back, 0x1b5eb28 (ret
byte, quirk), 0x1f8, 0x1a70cf8 (quirk), 0x21b4290
(`try.13228.21b4260.from`, part of the jump-table set).
Arm64 libgame (7), armeabi libgame (101), armeabi libcocos
(53): unchanged, not re-triaged this round.

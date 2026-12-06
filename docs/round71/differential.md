# Round 71 — differential

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(`docs/round71/diff_afl.py`, `target/round71/afl/`), compared
against the saved round-70 lists (`target/round70/afl/`).

## Headline

**symdiff 2579 — unchanged from round 67, 68, 69 and 70.** All
four `afl` lists are byte-identical to round 70. Expected: the
only code that landed is the AArch64 walk-end library
(`aarch64_walk_end` in `crates/anal`, not wired into `aaa`) and
the chip8 parity probe (no code change), so analysis output
cannot change.

| fixture | only-ours | only-ref | both | total |
|---|---|---|---|---|
| arm64 libgame | 217 | 7 | 9316 | 224 |
| arm64 libcocos | 1184 | 102 | 72122 | 1286 |
| armeabi libgame | 324 | 101 | 11417 | 425 |
| armeabi libcocos | 591 | 53 | 60066 | 644 |

## What changed

Nothing in the numbers. The differential work this round was the
completes-gate predictor (see `analysis.md`):

- The AArch64 walk simulation predicts gate (a) on all 16 fired
  sites: 1 follow (caller 0x21b402c `END`), 9 skip (switchfn
  `ERROR`), 6 neither (switchfn `NOP`). Patch 3 proves the
  neither sites exit via `fcnlen == 0` (`R_ANAL_RET_NOP` from a
  `br`-ending block running last).
- R-C (seed-order-aware gate) measured on OUR computed targets:
  **GOOD 25 BAD 0 NEUTRAL 0, net +25** (`docs/round71/
  measure_gate.py`, `target/round71/measure_gate.json`). The
  naive any-END-covering rule (R-B) is +23 (2 BAD at 0x19d823c,
  the getThrustPoint false positive). Not landed: firing needs
  the jump-table resolution port + gate wiring (round 72); the
  expected gain then is symdiff 2579 → 2554 on arm64 libcocos.
- `aa; afl` on the instrumented reference copy reproduces round
  70 exactly (45,021 lines; 1 refs-followed, 15 refs-skipped).

## Remaining only-ref (unchanged from round 70)

Arm64 libcocos (102): 66 `sym.plt` (DO-NOT-RETRY, aap PLT
`b`-seeding), 24 `case.*` + 1 `try.*` at the 0x21b413c jump table
(25 of them now have a measured landable rule — round 72), 3 +4
Thn-thunk starts (no computable discriminator, do-not-retry),
orphans 0x1cd6498 / 0x1fd856c (need block-based `aap` extents),
`sub.malloc` thunks 0x21a17dc / 0x22b59e0 (computed code pointers,
no separating use-shape), 0x2390f38 blocksplit, 0x1bb2994 cbz
guard-back, 0x1b5eb28 (ret byte, quirk), 0x1f8, 0x1a70cf8
(quirk), 0x21b4290 (`try.13228.21b4260.from`, part of the
jump-table set). Arm64 libgame (7), armeabi libgame (101),
armeabi libcocos (53): unchanged, not re-triaged this round.

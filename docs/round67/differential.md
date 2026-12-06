# Round 67 — differential

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(`docs/round67/diff_afl.py`, `target/round67/afl/`), compared against
the saved round-26 reference lists
(`target/r26probe/diff-843ef07/differential-results/`) via
`docs/round67/overlap.py`.

## Headline

**symdiff 2581 → 2579** (−2, all from arm64 libcocos).

| fixture | only-ours | only-ref | both | total (r66 → r67) |
|---|---|---|---|---|
| arm64 libgame | 217 | 7 | 9316 | 224 → 224 |
| arm64 libcocos | 1184 | 102 | 72122 | 1288 → 1286 |
| armeabi libgame | 324 | 101 | 11417 | 425 → 425 |
| armeabi libcocos | 591 | 53 | 60066 | 644 → 644 |

## What changed

Exactly two functions added on arm64 libcocos, both reference
functions, zero removed, zero regressions:

- `0x23007dc fcn.023007dc` — `bl imp.exit` at `0x23007d8`, then
  `stp x29, x30, [sp, -0x20]!`. The noreturn-call rule.
- `0x2117f0c fcn.02117f0c` — `bl imp.__stack_chk_fail` (noreturn) at
  `0x2117edc`; the +13 first-prologue scan reaches the `sub sp, sp,
  #0x50` at `0x2117f0c`. One of the three orphan-region cases whose
  mechanism was unresolved; now explained by the noreturn rule.

Armeabi is byte-identical to round 66 on both fixtures. Arm64
libgame's address set is identical (0 added, 0 removed); three
only-ours functions have tighter extents ending at a noreturn call
(`sym.png_safe_error` 0xc4→0x84, `sym.__cxa_bad_cast` 0xd8→0x34,
`sym.__cxa_throw_bad_array_length` 0x34→0x3c) from the `imp.` fix
in `noreturn_addrs`, matching the reference's block-based extent
semantics. They are not in the reference afl, so they do not move
symdiff.

## Remaining only-ref (arm64 libcocos, 102)

- 66 `sym.plt` (DO-NOT-RETRY, aap PLT `b`-seeding).
- 24 `case.*` (one jump-table switch at `0x21b413c` — big feature,
  deferred).
- The three +4 Thn-thunk starts (`0x1a70cf8`, `0x1ad5200`,
  `0x1ad526c`) — no computable discriminator (see analysis.md).
- `0x1cd6498`, `0x1fd856c` — plain-stp + x29-setup orphan regions;
  need `aap` orphan-region semantics, not just a prologue flag.
- `0x21a17dc`, `0x22b59e0` — `sub.malloc` thunks (mechanism
  unresolved).
- `0x2390f38` — blocksplit inside `sym.FT_Select_Metrics`.
- Plus `0x1f8`, `0x1a70cf8` (quirk), `0x1b5eb28` (ret byte, quirk),
  `0x1bb2994` (cbz guard-back, +1 net 2), `0x21b4290`
  (`try.13228.21b4260.from`).

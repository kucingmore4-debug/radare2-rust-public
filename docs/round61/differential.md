# Round 61 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff 3,397 -> 3,396

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-61 code tree, `docs/round61/diff_afl.py`,
saved in `target/round61/afl/`), compared with
`docs/round61/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 323 | 112 | 435 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 167 | 1,438 |

The one recovered function: **`.fini_array` targets are now
named `entry.finiN`** (`name_init_array` in
`crates/core/src/core.rs` generalizes over `.init_array` and
`.fini_array`, same rules: rename an existing `fcn.*`, add a
missing target only inside an executable section, zero entries
skipped, numbering counts non-zero entries per table). The
armeabi libcocos `.fini_array` holds one target, 0xea1b54, which
the reference lists as `entry.fini0` (a 4-byte `b` stub, no calls
to follow, so it is not seeded into the ARM expansion). The
armeabi libgame `.fini_array` target (0x6b728) is in neither
list — it is outside executable sections, so both sides skip it,
consistent with the exec-only rule. No other fixture changed.

## PLT `b`-tailcall investigation (unsolved, documented)

The 66 `sym.plt.*` only-ref on arm64 libcocos are PLT stubs
reached by `b` (tail jumps), not `bl`. We list 17,206 of the
reference's 17,272 PLT stubs; the 66 are exactly the gap.
Ruled out as the discriminator, each measured against the
round-26 reference lists:

- Raw aligned `b`-scan over `.text`: finds all 66, but also
  2,480 extra stubs (2,546 new candidates) — the known
  net-negative from round 18.
- `b` site inside a function both sides have (our sizes): 2,531
  new — our sizes are next-function spans, covering dead code.
- `b` site inside a *reference* function (tight sizes): 2,377
  new, 2,311 extras. "Last instruction of the function" keeps
  1,070 extras vs 59 of the 66.
- Stub's reloc symbol is a defined FUNC: 2,508 of the 2,546
  candidates qualify — nearly every PLT stub in this `-fPIC`
  `.so` is for a defined global.
- Vtable entries: none of the 66 stub addresses appear as
  8-byte pointers anywhere in the file.
- `af@@@i` alone creates 372 PLT functions, none of the 66.
- `aar` only records xrefs, never creates functions
  (`found_xref` in the reference's `canal.c`).

What the evidence does show: `axt` on two of the 66 finds the
`b` at the end of a small reference function (`fcn.019bddc4`,
`fcn.01a48774`) — a genuine tailcall the walk follows — while
other `b` sites for the same stub are `(nofunc)` dead code after
a `ret` (e.g. the 4-byte function at 0x1aae19c, a lone `b` after
a `ret`, whose stub the reference does *not* create). The
discriminator is therefore walk-reachability of the `b` site in
the reference's function walk, which needs the block-split
claiming model from round 26 — out of scope for this round.
No `b`-seeding change landed: every tested rule is net
negative (best case +2,311 only-ours for -66 only-ref).

## Still open

Block-splitting claiming + AArch64 ICOD follow remain the
walk-pipeline prerequisites (round 26); `aaef`, the
`case.*`/`try.*` switch targets (27 only-ref on arm64 libcocos),
and the PLT-stub rule above remain open leads. No
proven-net-negative approach was retried.

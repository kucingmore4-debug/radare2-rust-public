# Round 62 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff 3,396 -> 3,367 (no change from the parity work)

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-62 code tree, `docs/round62/diff_afl.py`,
saved in `target/round62/afl/`), compared with
`docs/round62/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 324 | 101 | 425 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 148 | 1,419 |

The 29 recovered functions came from the **second ARM expansion
pass** (see `docs/round62/analysis.md`): `name_vtables` now
returns the newly-added `method.*` addresses, and a second
expansion pass (ARM only, after `name_vtables`) walks
`arm_calls_mode_aware` from those seeds, then re-seeds PLT,
re-runs `arm_icod_follow` and a second `drop_shadowed_functions`
that only re-judges newly added functions. The recovered set
includes 0x111f7d8, 0x111f834, 0x116998c and 0x11734e8 on armeabi
libcocos. One new only-ours appeared on armeabi libgame (0x13acd0,
a `fcn.` call target of a vtable method the reference lacks —
accepted, it is a genuine call target).

The mips_gnu port changed no differential number (arch code does
not affect `aaa` on the ARM fixtures): the re-run after the port
reproduces symdiff 3367 exactly (same four breakdowns).

## Residual

~89 method-called only-ref still missing on armeabi libcocos.
Their callers' walks ARE run and DO find the call, but are
`broken=true`, so the round-23 broken-walk gate drops all their
calls — matching the reference's own error path, so the reference
must reach those targets another way. A reference `aac`-only run
on armeabi libcocos (26 s, `target/round62/scratch/ref-aac.afl`,
20,773 functions) finds all four sampled targets (0x117380c,
0x111f7d8, 0x1177a94, 0x112bb58), i.e. its sweep does not strand
there — pointing back at our divergent aa-hints (e.g. the Thumb
hint at 0x1113fac) as the next lead. Full block-split claiming +
AArch64 ICOD follow remain the round-26 prerequisites; no
proven-negative approach was retried (PLT `b`-seeding, walk
pipeline stay rejected per rounds 26/61).

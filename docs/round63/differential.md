# Round 63 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff 3,367 -> 2,592

Fresh local `aaa; afl` on the four libgame/libcocos fixtures
(release `r2` at the round-63 code tree, `docs/round63/diff_afl.py`,
saved in `target/round63/afl/`), compared with
`docs/round63/overlap.py` against the saved round-26 reference
lists (`target/r26probe/diff-843ef07/differential-results/`):

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 324 | 101 | 425 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 591 | 53 | 644 |

The whole improvement is on armeabi libcocos (1,419 -> 644, -775):
95 recovered (left only-ref) and 680 spurious gone (left
only-ours), zero new only-ours, zero change on the other three
fixtures (byte-identical afl). The fix is the **entries seeds in
`arm_aa_hints`** (`crates/core/src/core.rs`): the aa-hints walks
now seed from `bin.entries` — the `.init_array` / `.fini_array` /
`.preinit_array` targets — after the FUNC symbols, as in the
reference's `cmd_aa`. The 657 init targets with no symbol write the
hints the sweep needs; aa-hints total on armeabi libcocos went
128,281 -> 129,627 (+1,346). The recovered set includes 0x117380c
and 0x1177a94 (the two targets the reference's own `aac` sweep
strands on), plus 0x1177ab4, 0x117b324, 0x117b71c, 0x117c2b4,
0x117fb14, 0x1181e14, 0x1181f40, 0x1182124 and the 0x19e2xxx /
0x19e5xxx / 0x19e6xxx / 0x19e7xxx clusters.

Still only-ref on armeabi libcocos (53): 0x112bb58 remains — the
reference lists it as `j.fcn.019e36a0`, a 1-block 4-byte jump alias
to 0x19e36a0; our pipeline does not create jump-alias stubs. That
is the last of the four round-62 target addresses.

The diagnosis behind the fix is in `docs/round63/analysis.md`:
the 0x1113fac "wrong Thumb hint" lead is dead (the hint is
faithful), the sweep strands on the thumb-scan hints, the
reference's own `aac` strands the same way, and a
command-by-command staging of `cmd_aaa` only reproduced the
recovery once the `.init_array` / `.fini_array` entries were added
(staging4: 0x111f7d8 appears). Bare `aa` runs `cmd_aaa` with an
empty input, so its post-`aa` tail is skipped — `ref-aa.afl`
(46,931 functions) is the symbol-pass-only list, not a full `aaa`
list; do not compare staging afl counts against it.

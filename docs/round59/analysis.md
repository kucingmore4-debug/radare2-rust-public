# Round 59 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged at 3,397

No `aaa` code landed this round. Fresh local `aaa; afl` on the
four libgame/libcocos fixtures produced output byte-identical to
the round-56 lists in `target/round56/` (saved in
`target/round59/afl/`), so the symdiff against the saved
reference lists is unchanged by construction.
Block-splitting claiming + AArch64 ICOD follow remain the
walk-pipeline prerequisites (round 26); `aaef`, vtable handling,
and PLT-stub omission remain open leads. No proven-net-negative
approach was retried.

## Probe: demangle_swift + mdmp + xtac, 53/53

`docs/round59/diff_probe.py` compares `rabin2 -j -I -S -s -e
-i` JSON (reference vs `target/release/rabin2`) on synthetic
mdmp64/mdmp32/xtac fixtures, plus a live reference `iD swift`
check of the 26 demangle cases. What the probe caught and
fixed this round: the mdmp PE-header patch wrote to the wrong
section-header field (+16 instead of +20), PE section `vsize`
was not rounded up to `SectionAlignment`, PE import addresses
used the hint/name RVA instead of the FirstThunk slot, xtac
symbol names need the reference's unset-`baddr` wraparound
(`x86_rva - 1`), and the weak-format `tic`/`msx` checks
needed their filename gates. See `docs/round59/parity.md`.

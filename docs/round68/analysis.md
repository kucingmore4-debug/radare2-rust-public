# Round 68 — analysis notes

## Method: offline blast-radius measurement before any code change

All candidate rules were measured offline in Python
(`target/round68/measure.py`, `measure2.py`) against ground truth:
round-67 our `aaa; afl` vs the saved round-26 reference afl.
A candidate start is GOOD if it is in the reference afl (and not
already in ours), BAD if it is in neither (it would become
only-ours), NEUTRAL if already in ours. Net = GOOD − BAD.
Disassembly is capstone linear with `skipdata` (objdump on this VM
has no AArch64 support; capstone with `detail=True` OOMs on 2.7M
instructions — stream with detail off and keep only `(addr, text)`).

## R1: unconditional-`b` targets as starts (0x1bb2994, 0x2390f38)

Both leads are `b` targets that open with a non-prologue
(`cbz` guard at 0x1bb2994, `ldp` at 0x2390f38), so the sweep's
`at_prologue(t)` rule never seeds them.

- R1a all `b` targets, arm64 libcocos: GOOD 68 BAD 50934.
  The 68 good include the 66 `sym.plt` stubs (the do-not-retry
  aap PLT `b`-seeding) plus 0x1bb2994 and 0x2390f38.
- R1b `b` after an epilogue restore (`ldp x29,x30,[sp],#imm` /
  `add sp,sp,#imm`): GOOD 59 BAD 1064, net −1005.
- R1c branch target whose +4 is a strong prologue (guard-back):
  GOOD 1 (0x1bb2994) BAD 6082.

All three variants are net-negative by orders of magnitude.
**Do not retry blanket `b`-target seeding.** The reference keeps
most `b` targets as blocks of the enclosing function; only two
specific ones become functions, and no measured local feature
(epilogue before the `b`, guard shape at the target) separates
them from the ~1000–50000 that do not.

## R2: adrp+add / adr computed code pointers (sub.malloc thunks)

The thunks ARE computed this way, after an earlier scan bug was
fixed (the first scan's add-immediate mask `0x7f000000 ==
0x91000000` never matches 64-bit adds; the right test is
`== 0x11000000`):

- `0x21a17dc`: `adrp x8, 0x21a1000; add x8, x8, #0x7dc; str x8,
  [x19, #0x38]` in `BZ2_bzCompressInit` (bzalloc slot), then
  `mul w8, w2, w1; sxtw x0, w8; b 0x24136a0` (PLT malloc).
- `0x22b59e0`: same shape in `bd_BZ2_bzCompressInit`.
- `0x1b5eb28` (the round-67 "ret byte, quirk" only-ref) is also
  a code pointer: `adrp x24; add x24, x24, #0xb28; …; blr x24`.

Measured, arm64 libcocos:

- R2 all computed code pointers: GOOD 3 BAD 1160, net −1157.
- R2 stored (`str`/`stp` of the register within 8 insns):
  GOOD 2 (the two thunks) BAD 256, net −254.
- R2 called (`blr`/`br` of the register): GOOD 1 (0x1b5eb28)
  BAD 671, net −670.
- R2 stored-or-called: GOOD 3 BAD 924, net −921.

Arm64 libgame R2 all: GOOD 2 (0x15c20c, 0x3e24e8 — both passed
as call arguments, i.e. "no use" in the next 8 insns) BAD 589.

**Do not retry blanket code-pointer seeding.** The reference
lists 3 of ~1160 computed code pointers as functions; the other
~1157 are callbacks / vtable-ish / mid-function labels it does
not list, and no measured use-shape (stored / called / neither)
separates them.

## R3: byte-indexed jump tables (0x21b413c, 24 case.* + 1 try.*)

Dispatch shape (AArch64, verified by hand and in the reference
`pdf`):

```
adrp x9, 0x16c2000; add x9, x9, #0xf22   ; table 0x16c2f22
adr x10, 0x21b4140                        ; dispatch base
ldrb w11, [x9, x8]                       ; byte index
add x10, x10, x11, lsl 2
br x10
```

Two measurement bugs were found and fixed along the way: capstone
prints the extended register as `x11` (not `w11`), so the add
pattern must match `[wx]\d+` by register number; and the table
lives in `.rodata`, so the vaddr→file-offset conversion must go
through the section table, not `.text`'s base.

Measured on arm64 libcocos (544 dispatch sites match the shape):

- Bound from a `cmp` on the index register (following `mov`
  copies): no `cmp` is found for this switch within 200 insns,
  so the bound defaults to the reference's `maxcases` 512.
  First 80 table bytes give 37 distinct targets; 512 bytes give
  40 (the 3 extra are 0x21b41d0, 0x21b420c — in neither afl —
  and 0x21b4258, a symbol in both).
- R3 all case targets: GOOD 25 BAD 3636 (bound 512) / BAD 3171
  (first 80 bytes only).
- R3 targets outside the dispatching function's fat extent:
  GOOD 25 BAD 507, net −482. The 25 good are exactly the 24
  `case.0x21b413c.*` plus `try.13228.21b4260.from` (0x21b4290).
- Per-site breakdown: exactly ONE site of 544 has any good
  target (0x21b413c: 25 good, 0 bad ext). Every other site has
  0 good and up to 66 bad ext targets. 478/507 bad ext targets
  fall inside a reference function, so "inside another function"
  does not separate them either.

**No discriminator found yet.** The reference resolves this one
table but does not turn the other 543 sites' outside-extent
targets into functions, and no measured feature (bound present,
table section, target inside another function, dispatch-window
tightness) separates the one good site from the rest.
**Do not land blanket jump-table case seeding.**

## Where the reference's case functions actually come from (open)

Step-by-step bisection on the reference binary (each step run as
`af @@ sym.*; <step>; afl | grep -c case.0x21b413c`, libcocos):

- `af @@ sym.*` alone: 0. `+ aac`: 0. `+ aar`: 0. `+ aap`: 0.
  `+ aaef`: 0.
- Cumulative head `aac; aar; avrr; af @@ method.*; aap; aaef`: 0.
- Cumulative head + `afva@@F` (before and after), `aaft`,
  `aavq`: 0.
- Entry0-first variant (`af @ entry0` before the above): 0.
- Ruled out by reading the code, not by running: `aan`
  (autoname only renames existing functions,
  `libr/anal/p/anal_autoname.c`), `aav` (`aav_cb` sets xrefs
  and flags only, and skips values inside functions).
- Full `aa`: 24. Full `aaa` (r26 baseline): 24.
- Still untested hypotheses for round 69: `e anal.calls=false`
  then `aa` (does the call-following path create them?),
  the `dL esil` step, the plugin PRE_ANALYSIS hooks, and the
  jacuzzi tail (`flag_every_function` +
  `r_core_anal_propagate_noreturn`).

What IS established: the `case.*` flags exist after `af @@
sym.*` alone (e.g. `case.0x21b413c.0` at 0x21b4140), so flag
creation happens during the symbol function walk (jump-table
resolution), while function creation at those flags happens in
some later `aaa` step not yet isolated. `aav` was ruled out by
reading `aav_cb` (xrefs/flags only, no functions, and it skips
values inside functions). `aap` was ruled out empirically (only
5/24 case targets match an AArch64 prelude pattern). The
`try.13228.21b4260.from` name shows the same switch's case 66
landed under a `try.*` flag instead of `case.*`.

## R4: orphan-region prologues (0x1cd6498, 0x1fd856c)

- R4a plain `stp x29,x30,[sp,#imm]` + `add x29,sp,#imm`:
  GOOD 3 (0x1cd6498 + two case targets) BAD 12587.
- R4b `sub sp,sp,#imm` then `stp x29,x30,[sp,#off]` within 8:
  GOOD 1 (0x1fd856c) BAD 18, net −17; restricted to sites
  after `bl 0x240a108`: GOOD 1 BAD 11, net −10. The `bl
  0x240a108` prefix is shared by both orphans
  (`bl 0x240dcd0; mov x0, x19; bl 0x240a108; <prologue>`), but
  11 other sites share it too, so it is not a discriminator
  either.

**Do not retry.** Both orphans need true `aap` orphan-region
semantics (block-based extents), not a prologue flag: the sweep
never reaches them as starts because they sit mid-stream inside
another function's fat extent.

## Other leads checked

- 0x1fd856c has a data pointer: file offset 0xf67070 holds the
  8-byte LE value 0x1fd856c (a function-pointer slot in data).
  No other lead address has a code or data reference: no `b`/`bl`
  / `b.cond` / `cbz` / `adr` / `adrp+add` reference to 0x21a17dc,
  0x22b59e0, 0x1cd6498 was found in `.text` (the adrp+add scan
  only found the thunks via the corrected mask, as in R2).
- 0x1bb2994 IS a `b` target from 0x1bb1d8c (after an epilogue)
  and 0x1bb1de8 (after a `cbz`); 0x2390f38 IS a `b` target from
  0x2390f34 (jump to the next instruction — a block-split
  marker) and 0x2391260 (after an epilogue). Both are covered
  by R1's measurement above.
- 0x2390f38's reference function is 1 block, 124 bytes
  (0x2390f38–0x2390fb4), the tail of `sym.FT_Select_Metrics`;
  0x1bb2994's is 10 blocks, 96 bytes, ending where our
  `fcn.01bb2998` ends (0x1bb29f4) — the reference starts 4 bytes
  earlier, at the `cbz` guard.
- `sub.malloc` at 0x21a17dc is 1 block, 12 bytes
  (`mul; sxtw; b`); the sibling free thunk at 0x21a17e8 is in
  NEITHER afl — the reference lists only the malloc one.

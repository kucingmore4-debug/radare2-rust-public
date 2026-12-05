# Round 26 — differential analysis: AArch64 walk pipeline (reverted)

## Summary

Round 26 tried the biggest remaining differential idea: replace the
AArch64 linear prologue scan with a faithful replay of the
reference's `aaa` — walk-based function discovery (`r_anal_function`
frame machine) in `aaa` order with a global claimed-block map. The
thesis was that claiming would absorb the scan's extras (arm64
libgame only-ours 217, 213 of them inside a reference function's
span) and block-sum sizes would replace span sizes (size agreement
78.3%).

**It regressed on every variant and was reverted.** Best variant
symdiff: arm64 libgame 601 (baseline 246), arm64 libcocos 3,548
(baseline 1,361). The blocker is identified below: the reference's
blocks are splittable/shareable, so contained functions coexist;
an exclusive claimed map cannot match the prologue scan's recall
without also modeling ICOD refs, `aar`, `avrr`, `aaef`, and block
splitting/resizing. Do not retry a walk pipeline until those are
modeled — see "What a future attempt needs".

No code landed this round. Differential stays **114/120**
(confirmed on the starting HEAD by follow-up run 47478030958:
114 match / 5 mismatch / 1 ref-error, same five `aaa;afl` cases).
Parity stays **247/558** (`arch_wasm`/`asm_wasm` scoped but not
attempted — the differential investigation consumed the round;
reference `libr/arch/p/wasm/wasm.c` is 1,692 lines).

## What was built (then reverted)

- `r2anal::aarch64_walk` — frame-machine walk mirroring `arm_walk`'s
  shared `BlockRec`/`walk_broken` machinery: flagends stops at FUNC
  symbol addresses, ENTER collision with claimed/seen → Error,
  mid-scan overlap keeps decoding for calls, block-sum `realsize`.
- `r2anal::aarch64_prelude_hits` — the reference's 9 arm64 prelude
  byte patterns (`libr/arch/p/arm/preludes.inc.c`, bits 64).
- Core pipeline `analyze_aarch64`: `aa` (imports → entry → symbols
  in table order, recursive ref following), `aac` (sweep call
  targets ascending), PLT seeding, `aap` (prelude hits in address
  order), `.init_array` targets walked after naming. Symbol loop
  rename-only for named symbols (dropped walks must not resurrect),
  rename-or-add for imports (see below). `drop_shadowed_functions`
  skipped for AArch64.
- 9 unit tests (walk, flagends, collision, tailcall ×2, loop
  rescue, prelude patterns) — all passed; fmt/clippy clean;
  workspace tests 484 pass with the pipeline in.

## Measured variants (local, arm64 fixtures vs round-25 artifact ref)

Baseline = old prologue scan (round-25 artifact, code `67bff4d`).
Only-ours / only-ref per fixture; symdiff = sum.

| variant | libgame | libcocos | total |
|---|---:|---:|---:|
| baseline (old scan) | 217/29 = 246 | 1216/145 = 1,361 | 1,607 |
| pipeline v1 (no sweep starts, depth 32) | 261/199 = 460 | 334/3213 = 3,547 | 4,007 |
| + sweep starts in `aac` | 264/211 = 475 | 383/3258 = 3,641 | 4,116 |
| + tailcall rule, depth 128, sweep in `aac` | 480/129 = 609 | 464/3181 = 3,645 | 4,254 |
| tailcall, no sweep starts | 480/121 = 601 | 417/3131 = 3,548 | 4,149 |
| + below-start claiming | 478/130 = 608 | 417/3135 = 3,552 | 4,160 |
| + prologue recall pass after `aap` | 478/130 = 608 | 435/3135 = 3,570 | 4,178 |

Size agreement on shared functions also regressed on libgame
(73.5% vs 78.3% baseline) and improved on libcocos (85.6% vs
83.1%). Name agreement unchanged (99.5% / 90.8%).

## Reference mechanisms verified from source (new this round)

- **`aaa` order** (`cmd_anal.inc.c` `cmd_aaa`/`cmd_aa`): imports
  (`af@@@i`) → entry0 → symbols (`af@@@s`, symbol-table order,
  `anal.symsort` defaults 0) → main → entries (init/fini) → `aac`
  → `aar` → `avrr` → `af @@ method.*` → `aap` (64-bit ARM only) →
  `aaef` (`anal.emu` defaults true) → `afva` → `aaft` → `aanr` →
  dwarf integration.
- **`anal.calls` defaults false**, but refs are still followed
  recursively: `__core_anal_fcn` (`canal.c`) calls
  `r_anal_analyze_fcn_refs` on success, which follows CODE/CALL
  refs, ICOD refs whose `r_anal_data_type` says code, and DATA
  refs only if `anal.datarefs` (defaults false). On ERROR the
  function is kept iff realsize > 0 and its refs are NOT followed
  (`anal.brokenrefs` defaults false). `anal.depth` defaults **128**
  (32 only on wasi).
- **`aac` analyzes call targets only** (`_anal_calls`): linear
  sweep, at each valid CALL (target not all-zero, valid offset)
  `r_core_anal_fcn(target, from=site, CALL, depth-1)`. It creates
  NO function at prologue-shaped starts. Those come from `aap`,
  refs (ICOD/`aar`), `avrr`, `aaef`, `method.*`.
- **Tailcall rule** (`fcn.c` JMP handling, `anal.jmp.tailcall`
  defaults true): an unconditional jump whose target is an existing
  function, a functions-space flag, or matches a prelude pattern
  (`r_anal_is_prelude`) ends the block; if the target is not yet a
  function it is created and analyzed immediately
  (`r_anal_create_function` + `r_anal_function`, depth cap 32).
  Conditional jumps have NO tailcall check — both successors are
  deferred and absorbed. `anal.jmp.ref` defaults true (CODE xref
  recorded for every unconditional jump, so refs-following also
  reaches jump targets); `anal.jmp.above` defaults true.
- **`is_skippable_addr`** is block-based (`r_anal_get_fcn_in` →
  `r_anal_blocks_foreach_in`) and applies only to top-level `af`
  (`from == UT64_MAX`): skip if inside a function, not its start,
  and no symbols-space flag at the address. Call targets inside
  another function are still analyzed (`anal_fcn_find_existing`):
  if the containing function also contains the caller it is inner
  and skipped; otherwise the target is analyzed and the container
  is resized (`r_anal_function_resize(fcn, at - fcn->addr)`).
- **Continuation loop**: `__core_anal_fcn` re-analyzes at
  `at + linear_size` while `r_anal_function` returns NEW/DUP, so a
  function claims code after gaps as continuations of itself.
- **Import stubs**: the reference lists every import stub. Our
  `seed_plt_functions` seeds only called stubs; the old scan's
  symbol loop added the rest. A rename-only symbol loop (needed so
  dropped named-symbol walks don't resurrect) loses 15 plt stubs on
  arm64 libgame — imports must stay rename-or-add.

## Why it regressed (the blocker)

Lost-function analysis (pipeline v1, arm64 libgame): 206 functions
the old scan and reference both had were lost; 189 are BL targets,
156 are prelude hits. Gained functions were 126, all prelude hits
the reference absorbs. The tailcall rule recovered only-ref
(211 → 121) but created more only-ours (264 → 480): tailcall/`aap`
targets survive in the pipeline where the reference absorbs them,
because the reference's earlier phases claim more code.

The decisive experiment was the recall pass: walking every sweep
prologue start last, under the claimed map, changed almost nothing
(libgame identical). So ~100 libgame / ~3,000 libcocos sweep starts
sit inside pipeline-claimed blocks (or walk empty) yet are
reference functions. **The reference allows a function inside
another function's blocks** — ENTER mid-block splits the block,
the container is resized, both functions coexist with disjoint
block sets. An exclusive claimed map (first walk wins, later
starts inside are skipped) structurally cannot reproduce that
recall. The prologue scan wins by listing everything and eating
the extras (217/1,216 only-ours) in exchange for near-total
recall (29/145 only-ref).

## What a future attempt needs

1. **Block splitting / ownership transfer** in the claiming model:
   walking a start inside claimed code splits the claimed interval
   and transfers the sub-range (container shrinks), instead of
   skipping. This is the core change; everything else is tuning.
2. **ICOD ref following** on AArch64 (adrp/ldr literal refs whose
   target `r_anal_data_type` classifies as code) — the arm32 path
   has `arm_icod_follow`; AArch64 has none.
3. **`avrr` function creation** (vtable entries become functions;
   today `name_vtables` is rename-only) and **`aar`** (linear ref
   scan), **`aaef`** (43–46 `fcn.*` on the game fixtures).
4. Continuation-loop claiming and container resize semantics.
5. Only then re-measure against the variant table above; land only
   if symdiff beats 246 / 1,361 on the arm64 fixtures and the
   armeabi fixtures are untouched.

## Also confirmed this round

- Follow-up Differential 47478030958 on docs HEAD `843ef07`
  completed: **114/120** (114 match / 5 mismatch / 1 ref-error;
  summary.tsv has no header row — count all 120 rows). Same five
  `aaa;afl` mismatches; arm64 libUE4 `aaa;afl` ref-error (timeout).
  CI 47478030921 7/7 green.
- PLT `b`-target seeding remains rejected (already documented in
  `scan_calls`): seeding all `b`-reached stubs adds ~2,480 the
  reference does not list; the 66 plt only-ref on arm64 libcocos
  are the known order-dependent omission.

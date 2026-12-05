# Round 28 — differential (local, partial)

Differential stays local-only (2026-12-05 strategy reversal); the
last verified full headline remains **114/120** (round 26). No new
full result is claimed. Local partial: fresh local `aaa; afl` on
the four libgame/libcocos fixtures vs the saved round-26 reference
lists. Reference `aaa` on libUE4 was not run locally (known
timeout).

## Result: symdiff 3,481 -> 3,397

| fixture | only-ours | only-ref | symdiff (was) |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | **224** (246) |
| armeabi libgame | 323 | 112 | 435 (435) |
| arm64 libcocos | 1,189 | 110 | **1,299** (1,361) |
| armeabi libcocos | 1,271 | 168 | 1,439 (1,439) |

Two additive AArch64 fixes on top of the prologue scan (the
round-26 walk pipeline was NOT retried; block-splitting claiming
remains the prerequisite for that):

1. **Callee-saved `str` pre-index prologue head** (`fc6aeb2`).
   Split prologues opening `str x25, [sp, #-0x40]!; stp x24, x23,
   [sp, #0x10]; ...` were started 4 bytes late, at the first
   `stp`. `is_callee_saved_str_word`/`_full` in `r2anal` now count
   as prologue and prologue-prefix in both scan paths. Offline
   simulation: 26 such starts on arm64 libcocos, all reference
   functions, each paired with an only-ours start 4 bytes later.
   Measured: libcocos symdiff 1,361 -> 1,298, libgame unchanged.
2. **Reloc-slot prologue seeding** (`af5eb84`). Functions reached
   only through a `.data.rel.ro` pointer slot are invisible to
   both scans: the slot is zero in the file and the target lives
   in the RELATIVE relocation's addend (the reference reaches
   them via `avrr` + `af @@ method.*`). The light ELF parse now
   keeps RELATIVE relocations alongside jump-slot ones, core
   carries them in `BinInfo`, and `seed_reloc_prologue_functions`
   adds a slot target that opens with a strong prologue
   (`stp x29, x30`, `sub sp`, callee-saved `str` pre-index).
   Simulation: 22/22 reference functions on arm64 libgame, 7 of
   10 on arm64 libcocos. Measured: libgame only-ref 29 -> 7
   (symdiff 246 -> 224), libcocos symdiff 1,298 -> 1,299
   (only-ref -1, only-ours +2), total 3,418 -> 3,397.

## Rejected experiment: reloc-applied vtable scan

Applying RELATIVE addends to the `.data.rel.ro` copies fed to
`vtable_names` (so the scan sees real vtable pointers on arm64)
was built and measured: symdiff 3,418 -> **8,820** (arm64 libgame
224-ish -> 2,814, libcocos -> 4,132; name agreement also fell).
Our vtable-run heuristic accepts far more runs than the
reference's RTTI recovery (`r_anal_rtti_recover_all`). Reverted;
do not retry without modeling the reference's vtable discovery
strictness. The narrow prologue-gated seeding above is the part
that matches.

## Remaining leads

- Block-splitting claiming + AArch64 ICOD follow (walk-pipeline
  prerequisites, round 26).
- `aaef` (43-46 `fcn.*`), vtable `std::__func` offset, `case.*`
  switch-target functions (24 on arm64 libcocos), PLT-stub
  omission (66 `sym.plt.*` only-ref on arm64 libcocos,
  order-dependent).

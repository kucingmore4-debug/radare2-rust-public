# Round 29 — differential (local, partial)

Differential stays local-only (2026-12-05 strategy reversal); the
last verified full headline remains **114/120** (round 26). No new
full result is claimed. Local partial: fresh local `aaa; afl` on
the four libgame/libcocos fixtures vs the saved round-26 reference
lists. Reference `aaa` on libUE4 was not run locally (known
timeout).

## Result: symdiff unchanged at 3,397

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 323 | 112 | 435 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 168 | 1,439 |

No `aaa` code landed this round. The round's differential work was
three measured-and-rejected experiments plus lead classification:

1. **ARM PLT seeding from expansion-only targets — rejected.**
   Armeabi libcocos carries 933 only-ours `.plt` stubs and 109
   only-ref ones (102 of the 109 have ARM `bl` sites our sweep
   misses). Seeding `.plt` only from targets the expansion added
   beyond the sweep lost nearly every stub (symdiff 1,439 ->
   12,173): the sweep already contains almost all stub targets,
   so the expansion adds almost none.
2. **ARM PLT seeding from clean-walk targets — rejected.**
   Tracking call targets from clean expansion walks separately
   and seeding only those also collapsed recall (symdiff 1,439 ->
   8,537): most stub callers are broken walks (loop back-edge),
   yet the reference lists their stubs because its `aac` sweep
   analyzes the stub directly at the call site, not via refs.
   Sweep seeding is the right mechanism; the 933-stub excess is
   sweep sync difference, not a seeding-source error.
3. **AArch64 ICOD (`adrp`+`add`) seeding — no gain.** Offline
   scan: adrp/add targets not already functions are 4,272
   (libgame) / 10,193 (libcocos), of which 1 / 3 are reference
   functions and none opens with a strong prologue. The
   reloc-slot seeding from round 28 already covers the reachable
   part.

Lead classification confirmed, no new discriminator found:

- The 66 only-ref `sym.plt.*` on arm64 libcocos are all `b`
  (tail-call) targets and none is a `bl` target, a reloc-addend
  target, or an ABS64 target; 2,480 other `b`-reached stubs are
  not listed by the reference, and containing-function named/fcn
  status does not separate them (order-dependent, as known).
- The 24 `case.*` + 1 `try.*` only-ref on arm64 libcocos come
  from one byte-table switch (0x21b413c); the same pattern occurs
  552 times in the fixture and the reference creates case
  functions for none of the others, so pattern-based creation
  would be net-negative.
- Simple only-ours filters (sub-sp prologue, not a BL target,
  not adrp-referenced, prev ret/b) all lose far more shared
  functions than they remove extras on both arm64 fixtures.

Block-splitting claiming + AArch64 ICOD follow remain the
walk-pipeline prerequisites (round 26); `aaef`, vtable
`std::__func` offset, and PLT-stub omission remain open leads.

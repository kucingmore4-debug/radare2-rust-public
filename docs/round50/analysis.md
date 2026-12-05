# Round 50 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged at 3,397

No `aaa` code landed this round. Fresh local `aaa; afl` on the
four libgame/libcocos fixtures produced output byte-identical to
the round-49 lists in `target/round49/`, so the symdiff against
the saved reference lists is unchanged by construction:

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 323 | 112 | 435 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 168 | 1,439 |

Re-checked the split this round: only-ours are almost all `fcn.*`
prologue extras (217/217, 285/323, 1,178/1,189, 1,167/1,271),
none inside a shared function's span. The 66 `sym.plt.*` only-ref
on arm64 libcocos are exactly the `b`-reached stubs whose seeding
was already measured net-negative (~2,480 extras the reference
does not list), so it was not retried. Block-splitting claiming +
AArch64 ICOD follow remain the walk-pipeline prerequisites
(round 26); `aaef`, vtable handling, and PLT-stub omission remain
open leads. No proven-net-negative approach was retried.

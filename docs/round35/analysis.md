# Round 35 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged at 3,397

No `aaa` code landed this round. Fresh local `aaa; afl` on the
four libgame/libcocos fixtures (release `r2` at the round-35 code
tree) produced output byte-identical to the round-34 lists in
`target/round34/`, so the symdiff against the saved round-26
reference lists is unchanged by construction:

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 323 | 112 | 435 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 168 | 1,439 |

Block-splitting claiming + AArch64 ICOD follow remain the
walk-pipeline prerequisites (round 26); `aaef`, vtable
`std::__func` offset, and PLT-stub omission remain open leads.
No proven-net-negative approach was retried.

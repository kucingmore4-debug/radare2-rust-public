# Round 51 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged at 3,397

No `aaa` code landed this round. Fresh local `aaa; afl` on the
four libgame/libcocos fixtures produced output byte-identical to
the round-50 lists in `target/round50/`, so the symdiff against
the saved reference lists is unchanged by construction (224 / 435 /
1,299 / 1,439 per fixture). Block-splitting claiming + AArch64
ICOD follow remain the walk-pipeline prerequisites (round 26);
`aaef`, vtable handling, and PLT-stub omission remain open leads.
No proven-net-negative approach was retried.

# Round 30 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Fresh local `aaa; afl` on the four
libgame/libcocos fixtures vs the saved round-26 reference lists;
reference `aaa` on libUE4 not run locally (known timeout).

## Result: symdiff unchanged at 3,397

| fixture | only-ours | only-ref | symdiff |
|---|---:|---:|---:|
| arm64 libgame | 217 | 7 | 224 |
| armeabi libgame | 323 | 112 | 435 |
| arm64 libcocos | 1,189 | 110 | 1,299 |
| armeabi libcocos | 1,271 | 168 | 1,439 |

No `aaa` code landed. Classification work this round:

- The 7 only-ref on arm64 libgame: `0x100`/`0x11c` are in the ELF
  header/program-header area (not code), `0x141c5c` is a `j.`
  thunk reached only by `b` branches, and `0x15c20c` (sub-sp
  prologue after FP data), `0x3241a0` (after `ret`, no prologue
  head), `0x3a62a0` (strong prologue, no branch/pointer refs),
  `0x3e24e8` (after `ret`, load head) have no direct branch or
  absolute-pointer references in the file — consistent with
  ICOD/`aaef` reachability, not a prologue-scan discriminator.
- Only-ours filters re-checked offline on both arm64 fixtures:
  `sub sp` head (204/217 only-ours vs 6,858/9,316 shared on
  libgame), prev-`ret`/`b`/`bl`, BL-target status, and
  sub-sp+`stp x29` shape all occur at comparable rates in shared
  functions; no filter separates extras without losing far more
  shared functions. Do not retry simple only-ours filters.

Block-splitting claiming + AArch64 ICOD follow remain the
walk-pipeline prerequisites (round 26); `aaef`, vtable
`std::__func` offset, and PLT-stub omission remain open leads.

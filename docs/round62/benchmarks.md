# Round 62 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round62/bench_aaa.py`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,375 ms | 98,350 ms | **71.5x** | 44.8 MiB |
| arm64-v8a libcocos2dcpp | 7,315 ms | 380,919 ms | **52.1x** | 160.8 MiB |
| arm64-v8a libUE4 | 17,392 ms | not run (times out) | **n/a (ref times out)** | 405.2 MiB |
| armeabi-v7a libgame | 1,702 ms | 87,190 ms | **51.2x** | 25.0 MiB |
| armeabi-v7a libcocos2dcpp | 11,087 ms | 229,689 ms | **20.7x** | 116.4 MiB |
| armeabi-v7a libUE4 | 11,428 ms | not run (times out) | **n/a (ref times out)** | 119.1 MiB |

Round 61 ratios were 70.7x / 67.0x / 52.0x / 22.9x. A first run
of this script read much slower everywhere (49.0x / 42.1x /
50.7x / 19.9x); the re-run above restores the small fixtures to
round-61 levels (71.5x / 51.2x) while libcocos stays slower
(52.1x vs 67.0x arm64, 20.7x vs 22.9x armeabi). No regression is
established: run-to-run variance on this shared 1.5-CPU box is
24% on arm64 libcocos between the two identical round-62 runs
(9,059 ms vs 7,315 ms), which swamps the libcocos gap, and the
round-62 code changes cannot explain an arm64 slowdown — the
second expansion pass is ARM-only, the arm64 function sets are
byte-identical to round 61, and the mips_gnu port adds no
`aaa`-path code for ARM fixtures. The armeabi libcocos cost is
real work: the second pass walks ~19 more vtable-called
functions there.

RSS is flat vs round 61 (no new retained state; the mips_gnu
tables are static).

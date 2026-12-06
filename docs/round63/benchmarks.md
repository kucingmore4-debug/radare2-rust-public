# Round 63 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round63/bench_aaa.py`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,426 ms | 98,350 ms | **69.0x** | 44.9 MiB |
| arm64-v8a libcocos2dcpp | 7,728 ms | 380,919 ms | **49.3x** | 160.8 MiB |
| arm64-v8a libUE4 | 18,006 ms | not run (times out) | **n/a (ref times out)** | 405.1 MiB |
| armeabi-v7a libgame | 1,685 ms | 87,190 ms | **51.8x** | 24.8 MiB |
| armeabi-v7a libcocos2dcpp | 14,706 ms | 229,689 ms | **15.6x** | 115.7 MiB |
| armeabi-v7a libUE4 | 12,365 ms | not run (times out) | **n/a (ref times out)** | 119.1 MiB |

Round 62 ratios were 71.5x / 52.1x / 51.2x / 20.7x. The armeabi
libcocos cost is real work: the entries seeds add ~1,611
`.init_array` / `.fini_array` walks there (aa-hints 128,281 ->
129,627), so `aaa` went 11,087 ms -> 14,706 ms and the ratio
20.7x -> 15.6x. That is the price of the -775 symdiff fix
(1,419 -> 644 on that fixture); still 15.6x faster than the
reference. The small arm64 dips (71.5x -> 69.0x, 52.1x -> 49.3x)
are within run-to-run variance on this shared 1.5-CPU box (round
62's own two runs differed 24% on arm64 libcocos); the round-63
code changes add no `aaa`-path work for arm64 fixtures.

RSS is flat vs round 62 (44.8 -> 44.9, 160.8 -> 160.8,
405.2 -> 405.1, 25.0 -> 24.8, 116.4 -> 115.7, 119.1 -> 119.1
MiB): the entries seeds add no retained state.

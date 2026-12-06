# Round 66 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round66/bench_aaa.py`). Benched binary is the main
tree's release `r2` at the round-66 HEAD. Reference legs are the
round-28 measurements (reference binary/fixtures unchanged);
reference `aaa` on libUE4 not run (times out).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,388 ms | 98,350 ms | **70.9x** | 44.8 MiB |
| arm64-v8a libcocos2dcpp | 7,276 ms | 380,919 ms | **52.4x** | 160.9 MiB |
| arm64-v8a libUE4 | 17,512 ms | not run (times out) | **n/a (ref times out)** | 405.1 MiB |
| armeabi-v7a libgame | 1,583 ms | 87,190 ms | **55.1x** | 24.8 MiB |
| armeabi-v7a libcocos2dcpp | 10,204 ms | 229,689 ms | **22.5x** | 116.1 MiB |
| armeabi-v7a libUE4 | 10,582 ms | not run (times out) | **n/a (ref times out)** | 119.3 MiB |

Round 65 ratios were 69.5x / 51.6x / 54.6x / 22.2x. RSS is flat
vs round 65 on every leg (44.9 -> 44.8, 160.8 -> 160.9,
405.0 -> 405.1, 25.3 -> 24.8, 116.0 -> 116.1, 119.1 -> 119.3
MiB). Time differences are box noise on this shared 1.5-CPU box,
not a code change: the round's only change is the ARC decoder
(a new arch, no analysis change).

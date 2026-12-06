# Round 65 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round65/bench_aaa.py`). Benched binary is the pinned
worktree `target/bench65` at the round-65 HEAD (`R2BENCH_BIN`),
not the main tree. Reference legs are the round-28 measurements
(reference binary/fixtures unchanged); reference `aaa` on libUE4
not run (times out).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,415 ms | 98,350 ms | **69.5x** | 44.9 MiB |
| arm64-v8a libcocos2dcpp | 7,381 ms | 380,919 ms | **51.6x** | 160.8 MiB |
| arm64-v8a libUE4 | 17,883 ms | not run (times out) | **n/a (ref times out)** | 405.0 MiB |
| armeabi-v7a libgame | 1,598 ms | 87,190 ms | **54.6x** | 25.3 MiB |
| armeabi-v7a libcocos2dcpp | 10,359 ms | 229,689 ms | **22.2x** | 116.0 MiB |
| armeabi-v7a libUE4 | 10,796 ms | not run (times out) | **n/a (ref times out)** | 119.1 MiB |

Round 64 ratios were 67.5x / 52.6x / 50.9x / 21.0x. RSS is flat
vs round 64 on every leg (44.8 -> 44.9, 160.8 -> 160.8,
405.1 -> 405.0, 25.0 -> 25.3, 115.8 -> 116.0, 119.3 -> 119.1
MiB). Time differences are box noise on this shared 1.5-CPU box,
not a code change: the round's only analysis change is the
pacibsp prologue rule (6 more functions on one fixture).

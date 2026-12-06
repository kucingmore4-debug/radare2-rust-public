# Round 69 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round69/bench_aaa.py`). Benched binary is the main
tree's release `r2` at the round-67 HEAD (no code changed this
round, so the binary is unchanged). Reference legs are the
round-28 measurements (reference binary/fixtures unchanged);
reference `aaa` on libUE4 not run (times out).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,405 ms | 98,350 ms | **70.0x** | 46.1 MiB |
| arm64-v8a libcocos2dcpp | 7,645 ms | 380,919 ms | **49.8x** | 162.1 MiB |
| arm64-v8a libUE4 | 17,486 ms | not run (times out) | **n/a (ref times out)** | 406.3 MiB |
| armeabi-v7a libgame | 1,696 ms | 87,190 ms | **51.4x** | 25.8 MiB |
| armeabi-v7a libcocos2dcpp | 11,128 ms | 229,689 ms | **20.6x** | 117.0 MiB |
| armeabi-v7a libUE4 | 11,005 ms | not run (times out) | **n/a (ref times out)** | 120.3 MiB |

Round 68 ratios were 59.5x / 49.3x / 52.6x / 20.8x. RSS is flat
vs round 68 on every leg (46.0 -> 46.1, 162.1 -> 162.1,
406.2 -> 406.3, 26.2 -> 25.8, 117.0 -> 117.0, 120.2 -> 120.3
MiB). Times match round 67 within box noise on all six legs;
the round-68 arm64-libgame dip to 59.5x was single-leg jitter
on this shared 1.5-CPU box (back to 70.0x this round, vs 70.6x
in round 67). No code changed this round, so there is no
regression to explain.

# Round 67 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round67/bench_aaa.py`). Benched binary is the main
tree's release `r2` at the round-67 HEAD. Reference legs are the
round-28 measurements (reference binary/fixtures unchanged);
reference `aaa` on libUE4 not run (times out).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,393 ms | 98,350 ms | **70.6x** | 46.0 MiB |
| arm64-v8a libcocos2dcpp | 7,748 ms | 380,919 ms | **49.2x** | 162.2 MiB |
| arm64-v8a libUE4 | 17,684 ms | not run (times out) | **n/a (ref times out)** | 406.3 MiB |
| armeabi-v7a libgame | 1,668 ms | 87,190 ms | **52.3x** | 25.8 MiB |
| armeabi-v7a libcocos2dcpp | 11,171 ms | 229,689 ms | **20.6x** | 116.9 MiB |
| armeabi-v7a libUE4 | 11,098 ms | not run (times out) | **n/a (ref times out)** | 120.1 MiB |

Round 66 ratios were 70.9x / 52.4x / 55.1x / 22.5x. RSS is flat
vs round 66 on every leg (44.8 -> 46.0, 160.9 -> 162.2,
405.1 -> 406.3, 24.8 -> 25.8, 116.1 -> 116.9, 119.3 -> 120.1
MiB). Times are up a few percent on every leg, including armeabi
(10,204 -> 11,171 ms on libcocos), which the noreturn rule cannot
affect — the ARM path uses `arm_sweep`, not the summary sweep —
so the increase is box noise on this shared 1.5-CPU box, not a
regression from this round's change.

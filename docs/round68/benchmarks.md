# Round 68 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round68/bench_aaa.py`). Benched binary is the main
tree's release `r2` at the round-67 HEAD (no code changed this
round, so the binary is unchanged). Reference legs are the
round-28 measurements (reference binary/fixtures unchanged);
reference `aaa` on libUE4 not run (times out).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,653 ms | 98,350 ms | **59.5x** | 46.0 MiB |
| arm64-v8a libcocos2dcpp | 7,725 ms | 380,919 ms | **49.3x** | 162.1 MiB |
| arm64-v8a libUE4 | 17,423 ms | not run (times out) | **n/a (ref times out)** | 406.2 MiB |
| armeabi-v7a libgame | 1,657 ms | 87,190 ms | **52.6x** | 26.2 MiB |
| armeabi-v7a libcocos2dcpp | 11,043 ms | 229,689 ms | **20.8x** | 117.0 MiB |
| armeabi-v7a libUE4 | 10,774 ms | not run (times out) | **n/a (ref times out)** | 120.2 MiB |

Round 67 ratios were 70.6x / 49.2x / 52.3x / 20.6x. RSS is flat
vs round 67 on every leg (46.0 -> 46.0, 162.2 -> 162.1,
406.3 -> 406.2, 25.8 -> 26.2, 116.9 -> 117.0, 120.1 -> 120.2
MiB). Times match round 67 within box noise on five legs;
arm64 libgame is 1,393 -> 1,653 ms, the same kind of
single-leg jitter round 67 already noted on this shared
1.5-CPU box. No code changed this round, so there is no
regression to explain.

Note: an earlier bench run this round was discarded — it ran
concurrently with a reference-binary `aaa` test and came out
~35–45% slower on every leg (48.6x / 35.9x / 37.2x / 15.1x).
The numbers above are from a clean re-run with nothing else
on the box.

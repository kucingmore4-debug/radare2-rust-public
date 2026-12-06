# Round 64 — benchmarks: hyperfine `aaa` timings

Mean of 3 runs + 1 warmup on fixture copies, all 6 legs, with peak
RSS (`docs/round64/bench_aaa.py`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
| arm64-v8a libgame | 1,457 ms | 98,350 ms | **67.5x** | 44.8 MiB |
| arm64-v8a libcocos2dcpp | 7,239 ms | 380,919 ms | **52.6x** | 160.8 MiB |
| arm64-v8a libUE4 | 17,539 ms | not run (times out) | **n/a (ref times out)** | 405.1 MiB |
| armeabi-v7a libgame | 1,712 ms | 87,190 ms | **50.9x** | 25.0 MiB |
| armeabi-v7a libcocos2dcpp | 10,927 ms | 229,689 ms | **21.0x** | 115.8 MiB |
| armeabi-v7a libUE4 | 11,196 ms | not run (times out) | **n/a (ref times out)** | 119.3 MiB |

Round 63 ratios were 69.0x / 49.3x / 51.8x / 15.6x. RSS is flat
vs round 63 on every leg (44.9 -> 44.8, 160.8 -> 160.8,
405.1 -> 405.1, 24.8 -> 25.0, 115.7 -> 115.8, 119.1 -> 119.3
MiB). The armeabi libcocos time (14,706 ms -> 10,927 ms) is box
noise on this shared 1.5-CPU box, not a code change: an
intermediate run of the same round-64 tree measured 18,727 ms on
that leg.

## The reachability walk's RSS cost (measured, then gated off)

The control-flow reachability walk added in
`analyze_summary_with_calls` this round keeps a visited set over
the whole section. With the walk running in `analyze_all`, the
same bench measured: arm64 libgame RSS 59.2 MiB (vs 44.9),
arm64 libcocos 217.6 MiB (vs 160.8), arm64 libUE4 621.2 MiB (vs
405.1). The walk's output (reachable `b` targets) is not consumed
by anything yet — PLT `b` seeding was measured net-negative and
reverted — so the walk is now behind a `collect_jumps` flag that
is OFF in `analyze_all`. The numbers above are the gated binary:
RSS back to round-63 levels, times within variance.

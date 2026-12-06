# Round 71 — benchmarks

Hyperfine `aaa` timings (mean of 3 runs + 1 warmup) with
`/usr/bin/time -v` RSS, ours `target/release/r2`, reference
legs are the round-28 measurements (reference binary/fixtures
unchanged; reference `aaa` on libUE4 is not run — it times out).
`docs/round71/bench_aaa.py`, `target/round71/bench_aaa.log`.

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---|---|---|---|
| arm64-v8a libgame | 1,409 ms | 98,350 ms | **69.8x** | 46.0 MiB |
| arm64-v8a libcocos2dcpp | 7,600 ms | 380,919 ms | **50.1x** | 162.0 MiB |
| arm64-v8a libUE4 | 17,479 ms | not run (times out) | **n/a (ref times out)** | 406.3 MiB |
| armeabi-v7a libgame | 1,693 ms | 87,190 ms | **51.5x** | 25.9 MiB |
| armeabi-v7a libcocos2dcpp | 11,115 ms | 229,689 ms | **20.7x** | 117.1 MiB |
| armeabi-v7a libUE4 | 11,065 ms | not run (times out) | **n/a (ref times out)** | 120.2 MiB |

## Comparison with round 70

Round 70 ratios were 69.0x / 49.5x / 50.8x / 21.0x and RSS
46.2 / 162.0 / 405.7 / 26.1 / 117.0 / 120.3 MiB. Round 71 is
flat within run noise (69.8x / 50.1x / 51.5x / 20.7x; RSS
46.0 / 162.0 / 406.3 / 25.9 / 117.1 / 120.2 MiB). Expected:
no analysis code changed this round — the AArch64 walk-end
library is not wired into `aaa` — so `aaa` performance is
unchanged.

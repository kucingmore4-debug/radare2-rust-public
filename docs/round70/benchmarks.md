# Round 70 — benchmarks

Hyperfine `aaa` timings (mean of 3 runs + 1 warmup) with
`/usr/bin/time -v` RSS, ours `target/release/r2`, reference
legs are the round-28 measurements (reference binary/fixtures
unchanged; reference `aaa` on libUE4 is not run — it times out).
`docs/round70/bench_aaa.py`, `target/round70/bench_aaa.log`.

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---|---|---|---|
| arm64-v8a libgame | 1,426 ms | 98,350 ms | **69.0x** | 46.2 MiB |
| arm64-v8a libcocos2dcpp | 7,698 ms | 380,919 ms | **49.5x** | 162.0 MiB |
| arm64-v8a libUE4 | 18,111 ms | not run (times out) | **n/a (ref times out)** | 405.7 MiB |
| armeabi-v7a libgame | 1,715 ms | 87,190 ms | **50.8x** | 26.1 MiB |
| armeabi-v7a libcocos2dcpp | 10,944 ms | 229,689 ms | **21.0x** | 117.0 MiB |
| armeabi-v7a libUE4 | 10,636 ms | not run (times out) | **n/a (ref times out)** | 120.3 MiB |

## Comparison with round 69

Round 69 ratios were 70.0x / 49.8x / 51.4x / 20.6x and RSS
46.1 / 162.1 / 406.3 / 25.8 / 117.0 / 120.3 MiB. Round 70 is
flat within run noise (69.0x / 49.5x / 50.8x / 21.0x; RSS
46.2 / 162.0 / 405.7 / 26.1 / 117.0 / 120.3 MiB). Expected:
no analysis code changed this round — only the bf assembler
and rasm2 CLI text landed — so `aaa` performance is unchanged.

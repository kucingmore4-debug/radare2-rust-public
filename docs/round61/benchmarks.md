# Round 61 — benchmarks

Ours `aaa` re-measured on the round-61 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
`docs/round61/bench_aaa.py`, fixture copies in
`target/scratch-bench61/`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged, no `aaa`
code changed this round except the `.fini_array` naming).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,392 ms | 98,350 ms | **70.7x** | 44.4 MiB |
| armeabi libgame | 1,300 ms | 87,190 ms | **67.0x** | 24.5 MiB |
| arm64 libcocos | 7,332 ms | 380,919 ms | **52.0x** | 160.5 MiB |
| armeabi libcocos | 10,028 ms | 229,689 ms | **22.9x** | 113.3 MiB |
| arm64 libUE4 | 17,714 ms | not run (times out) | n/a | 404.6 MiB |
| armeabi libUE4 | 10,076 ms | not run (times out) | n/a | 112.0 MiB |

Ratios match round 60 (69.8x / 66.3x / 51.9x / 22.6x) within
noise; RSS flat. The xtensa port adds no `aaa` cost (no Xtensa
fixtures in the benchmark set).

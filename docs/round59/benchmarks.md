# Round 59 — benchmarks

Ours `aaa` re-measured on the round-59 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
`docs/round59/bench_aaa.py`, fixture copies in
`target/scratch-bench59/`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged, no `aaa`
code changed this round). Reference `aaa` on libUE4 was not
run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,522 ms | 98,350 ms | **64.6x** | 44.3 MiB |
| armeabi libgame | 1,295 ms | 87,190 ms | **67.3x** | 24.3 MiB |
| arm64 libcocos | 7,581 ms | 380,919 ms | **50.2x** | 160.2 MiB |
| armeabi libcocos | 10,177 ms | 229,689 ms | **22.6x** | 113.1 MiB |
| arm64 libUE4 | 18,160 ms | not run (times out) | > ref | 404.5 MiB |
| armeabi libUE4 | 11,045 ms | not run (times out) | > ref | 111.8 MiB |

Ratios are higher than round 58 (49.8x / 66.6x / 37.8x /
22.8x) on the arm64 legs with no `aaa` code change, so that
is machine/load variance, not a speedup; the armeabi legs
are unchanged within noise. RSS is flat. `aaa` remains
faster than the reference everywhere measured.

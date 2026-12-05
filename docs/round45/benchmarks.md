# Round 45 — benchmarks

Ours `aaa` re-measured on the round-45 code HEAD (`e5d3175`) in
the pinned worktree `target/bench45` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round45/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round45.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,524 ms | 98,350 ms | **64.5x** | 42.9 MiB |
| armeabi libgame | 1,344 ms | 87,190 ms | **64.9x** | 22.8 MiB |
| arm64 libcocos | 7,667 ms | 380,919 ms | **49.7x** | 159.0 MiB |
| armeabi libcocos | 10,139 ms | 229,689 ms | **22.7x** | 111.7 MiB |
| arm64 libUE4 | 18,637 ms | not run (times out) | > ref | 403.4 MiB |
| armeabi libUE4 | 10,468 ms | not run (times out) | > ref | 110.5 MiB |

Round 44 headline was 71.1x / 61.9x / 52.0x / 21.6x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

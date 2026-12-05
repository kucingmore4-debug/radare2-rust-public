# Round 42 — benchmarks

Ours `aaa` re-measured on the round-42 code HEAD (`207ebc6`) in
the pinned worktree `target/bench42` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round42/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round42.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,397 ms | 98,350 ms | **70.4x** | 42.6 MiB |
| armeabi libgame | 1,300 ms | 87,190 ms | **67.1x** | 22.4 MiB |
| arm64 libcocos | 7,374 ms | 380,919 ms | **51.7x** | 158.8 MiB |
| armeabi libcocos | 10,204 ms | 229,689 ms | **22.5x** | 111.4 MiB |
| arm64 libUE4 | 18,041 ms | not run (times out) | > ref | 402.8 MiB |
| armeabi libUE4 | 10,143 ms | not run (times out) | > ref | 110.1 MiB |

Round 41 headline was 63.2x / 65.5x / 47.7x / 22.2x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

# Round 36 — benchmarks

Ours `aaa` re-measured on the round-36 code HEAD (`998244e`) in
the pinned worktree `target/bench36` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round36/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round36.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,401 ms | 98,350 ms | **70.2x** | 42.4 MiB |
| armeabi libgame | 1,357 ms | 87,190 ms | **64.3x** | 22.2 MiB |
| arm64 libcocos | 7,259 ms | 380,919 ms | **52.5x** | 158.4 MiB |
| armeabi libcocos | 10,386 ms | 229,689 ms | **22.1x** | 111.1 MiB |
| arm64 libUE4 | 16,788 ms | not run (times out) | > ref | 402.9 MiB |
| armeabi libUE4 | 10,675 ms | not run (times out) | > ref | 109.8 MiB |

Round 35 headline was 72.6x / 63.8x / 53.6x / 22.1x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

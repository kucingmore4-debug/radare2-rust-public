# Round 43 — benchmarks

Ours `aaa` re-measured on the round-43 code HEAD (`05b732e`) in
the pinned worktree `target/bench43` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round43/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round43.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,429 ms | 98,350 ms | **68.8x** | 42.9 MiB |
| armeabi libgame | 1,350 ms | 87,190 ms | **64.6x** | 22.7 MiB |
| arm64 libcocos | 7,400 ms | 380,919 ms | **51.5x** | 158.8 MiB |
| armeabi libcocos | 10,165 ms | 229,689 ms | **22.6x** | 111.7 MiB |
| arm64 libUE4 | 17,933 ms | not run (times out) | > ref | 403.4 MiB |
| armeabi libUE4 | 10,579 ms | not run (times out) | > ref | 110.4 MiB |

Round 42 headline was 70.4x / 67.1x / 51.7x / 22.5x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

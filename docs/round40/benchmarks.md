# Round 40 — benchmarks

Ours `aaa` re-measured on the round-40 code HEAD (`4252d5d`) in
the pinned worktree `target/bench40` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round40/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round40.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,351 ms | 98,350 ms | **72.8x** | 42.5 MiB |
| armeabi libgame | 1,405 ms | 87,190 ms | **62.1x** | 22.6 MiB |
| arm64 libcocos | 7,380 ms | 380,919 ms | **51.6x** | 158.5 MiB |
| armeabi libcocos | 10,323 ms | 229,689 ms | **22.2x** | 111.5 MiB |
| arm64 libUE4 | 17,728 ms | not run (times out) | > ref | 402.9 MiB |
| armeabi libUE4 | 10,721 ms | not run (times out) | > ref | 110.3 MiB |

Round 39 headline was 65.8x / 66.9x / 50.8x / 22.6x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

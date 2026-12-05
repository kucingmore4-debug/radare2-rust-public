# Round 44 — benchmarks

Ours `aaa` re-measured on the round-44 code HEAD (`34f5ff7`) in
the pinned worktree `target/bench44` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round44/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round44.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,384 ms | 98,350 ms | **71.1x** | 43.0 MiB |
| armeabi libgame | 1,408 ms | 87,190 ms | **61.9x** | 23.1 MiB |
| arm64 libcocos | 7,323 ms | 380,919 ms | **52.0x** | 159.0 MiB |
| armeabi libcocos | 10,648 ms | 229,689 ms | **21.6x** | 111.8 MiB |
| arm64 libUE4 | 17,783 ms | not run (times out) | > ref | 403.4 MiB |
| armeabi libUE4 | 11,034 ms | not run (times out) | > ref | 110.7 MiB |

Round 43 headline was 68.8x / 64.6x / 51.5x / 22.6x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

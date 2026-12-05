# Round 46 — benchmarks

Ours `aaa` re-measured on the round-46 code HEAD (`fcdcf26`) in
the pinned worktree `target/bench46` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round46/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round46.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,352 ms | 98,350 ms | **72.8x** | 43.0 MiB |
| armeabi libgame | 1,381 ms | 87,190 ms | **63.1x** | 22.9 MiB |
| arm64 libcocos | 7,149 ms | 380,919 ms | **53.3x** | 159.0 MiB |
| armeabi libcocos | 10,496 ms | 229,689 ms | **21.9x** | 111.9 MiB |
| arm64 libUE4 | 17,411 ms | not run (times out) | > ref | 403.3 MiB |
| armeabi libUE4 | 10,783 ms | not run (times out) | > ref | 110.6 MiB |

Round 45 headline was 64.5x / 64.9x / 49.7x / 22.7x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

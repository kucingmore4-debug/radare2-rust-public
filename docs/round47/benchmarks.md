# Round 47 — benchmarks

Ours `aaa` re-measured on the round-47 code HEAD (`80a7424`) in
the pinned worktree `target/bench47` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round47/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round47.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,529 ms | 98,350 ms | **64.3x** | 43.1 MiB |
| armeabi libgame | 1,321 ms | 87,190 ms | **66.0x** | 23.1 MiB |
| arm64 libcocos | 7,644 ms | 380,919 ms | **49.8x** | 159.1 MiB |
| armeabi libcocos | 10,023 ms | 229,689 ms | **22.9x** | 112.0 MiB |
| arm64 libUE4 | 18,883 ms | not run (times out) | > ref | 403.5 MiB |
| armeabi libUE4 | 10,277 ms | not run (times out) | > ref | 110.8 MiB |

Round 46 headline was 72.8x / 63.1x / 53.3x / 21.9x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

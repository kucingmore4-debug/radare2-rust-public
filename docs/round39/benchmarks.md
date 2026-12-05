# Round 39 — benchmarks

Ours `aaa` re-measured on the round-39 code HEAD (`7b4feb6`) in
the pinned worktree `target/bench39` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round39/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round39.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,495 ms | 98,350 ms | **65.8x** | 42.5 MiB |
| armeabi libgame | 1,303 ms | 87,190 ms | **66.9x** | 22.5 MiB |
| arm64 libcocos | 7,492 ms | 380,919 ms | **50.8x** | 158.6 MiB |
| armeabi libcocos | 10,160 ms | 229,689 ms | **22.6x** | 111.2 MiB |
| arm64 libUE4 | 18,945 ms | not run (times out) | > ref | 402.8 MiB |
| armeabi libUE4 | 10,409 ms | not run (times out) | > ref | 110.1 MiB |

Round 38 headline was 74.9x / 63.5x / 53.4x / 21.9x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

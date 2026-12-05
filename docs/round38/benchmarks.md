# Round 38 — benchmarks

Ours `aaa` re-measured on the round-38 code HEAD (`39ae95f`) in
the pinned worktree `target/bench38` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round38/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round38.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,313 ms | 98,350 ms | **74.9x** | 42.6 MiB |
| armeabi libgame | 1,373 ms | 87,190 ms | **63.5x** | 22.4 MiB |
| arm64 libcocos | 7,135 ms | 380,919 ms | **53.4x** | 158.6 MiB |
| armeabi libcocos | 10,490 ms | 229,689 ms | **21.9x** | 111.1 MiB |
| arm64 libUE4 | 16,890 ms | not run (times out) | > ref | 402.9 MiB |
| armeabi libUE4 | 10,498 ms | not run (times out) | > ref | 110.1 MiB |

Round 37 headline was 67.5x / 66.0x / 50.3x / 22.6x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

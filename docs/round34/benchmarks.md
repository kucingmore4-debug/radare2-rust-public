# Round 34 — benchmarks

Ours `aaa` re-measured on the round-34 code HEAD (`def670a`) in
the pinned worktree `target/bench34` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round34/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round34.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,489 ms | 98,350 ms | **66.0x** | 42.4 MiB |
| armeabi libgame | 1,305 ms | 87,190 ms | **66.8x** | 22.3 MiB |
| arm64 libcocos | 7,693 ms | 380,919 ms | **49.5x** | 158.5 MiB |
| armeabi libcocos | 10,029 ms | 229,689 ms | **22.9x** | 111.3 MiB |
| arm64 libUE4 | 18,791 ms | not run (times out) | > ref | 402.7 MiB |
| armeabi libUE4 | 10,428 ms | not run (times out) | > ref | 110.0 MiB |

Round 33 headline was 65.6x / 66.3x / 50.3x / 22.3x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

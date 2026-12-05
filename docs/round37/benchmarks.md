# Round 37 — benchmarks

Ours `aaa` re-measured on the round-37 code HEAD (`3d5be4f`) in
the pinned worktree `target/bench37` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round37/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round37.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,457 ms | 98,350 ms | **67.5x** | 42.5 MiB |
| armeabi libgame | 1,321 ms | 87,190 ms | **66.0x** | 22.4 MiB |
| arm64 libcocos | 7,576 ms | 380,919 ms | **50.3x** | 158.4 MiB |
| armeabi libcocos | 10,149 ms | 229,689 ms | **22.6x** | 111.4 MiB |
| arm64 libUE4 | 18,624 ms | not run (times out) | > ref | 402.5 MiB |
| armeabi libUE4 | 10,476 ms | not run (times out) | > ref | 110.2 MiB |

Round 36 headline was 70.2x / 64.3x / 52.5x / 22.1x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

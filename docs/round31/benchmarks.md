# Round 31 — benchmarks

Ours `aaa` re-measured on the round-31 code HEAD (`06e9d43`) in
the pinned worktree `target/bench31` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round31/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round31.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,475 ms | 98,350 ms | **66.7x** | 42.2 MiB |
| armeabi libgame | 1,379 ms | 87,190 ms | **63.2x** | 22.2 MiB |
| arm64 libcocos | 7,612 ms | 380,919 ms | **50.0x** | 158.4 MiB |
| armeabi libcocos | 9,954 ms | 229,689 ms | **23.1x** | 111.1 MiB |
| arm64 libUE4 | 18,882 ms | not run (times out) | > ref | 402.5 MiB |
| armeabi libUE4 | 10,463 ms | not run (times out) | > ref | 109.9 MiB |

Round 30 headline was 68.0x / 66.4x / 49.2x / 20.7x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

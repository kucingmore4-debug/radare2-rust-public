# Round 41 — benchmarks

Ours `aaa` re-measured on the round-41 code HEAD (`22a9422`) in
the pinned worktree `target/bench41` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round41/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round41.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,556 ms | 98,350 ms | **63.2x** | 42.7 MiB |
| armeabi libgame | 1,332 ms | 87,190 ms | **65.5x** | 22.6 MiB |
| arm64 libcocos | 7,994 ms | 380,919 ms | **47.7x** | 158.6 MiB |
| armeabi libcocos | 10,357 ms | 229,689 ms | **22.2x** | 111.4 MiB |
| arm64 libUE4 | 19,588 ms | not run (times out) | > ref | 403.0 MiB |
| armeabi libUE4 | 10,457 ms | not run (times out) | > ref | 110.2 MiB |

Round 40 headline was 72.8x / 62.1x / 51.6x / 22.2x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

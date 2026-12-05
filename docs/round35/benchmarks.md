# Round 35 — benchmarks

Ours `aaa` re-measured on the round-35 code HEAD (`a0e9c11`) in
the pinned worktree `target/bench35` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round35/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round35.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,355 ms | 98,350 ms | **72.6x** | 42.3 MiB |
| armeabi libgame | 1,367 ms | 87,190 ms | **63.8x** | 22.2 MiB |
| arm64 libcocos | 7,104 ms | 380,919 ms | **53.6x** | 158.4 MiB |
| armeabi libcocos | 10,380 ms | 229,689 ms | **22.1x** | 110.8 MiB |
| arm64 libUE4 | 16,251 ms | not run (times out) | > ref | 402.7 MiB |
| armeabi libUE4 | 10,831 ms | not run (times out) | > ref | 109.9 MiB |

Round 34 headline was 66.0x / 66.8x / 49.5x / 22.9x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

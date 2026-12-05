# Round 33 — benchmarks

Ours `aaa` re-measured on the round-33 code HEAD (`cad6768`) in
the pinned worktree `target/bench33` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round33/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round33.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,499 ms | 98,350 ms | **65.6x** | 42.4 MiB |
| armeabi libgame | 1,315 ms | 87,190 ms | **66.3x** | 22.2 MiB |
| arm64 libcocos | 7,573 ms | 380,919 ms | **50.3x** | 158.5 MiB |
| armeabi libcocos | 10,282 ms | 229,689 ms | **22.3x** | 111.2 MiB |
| arm64 libUE4 | 19,195 ms | not run (times out) | > ref | 402.8 MiB |
| armeabi libUE4 | 10,401 ms | not run (times out) | > ref | 109.9 MiB |

Round 32 headline was 69.6x / 64.7x / 50.7x / 23.0x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

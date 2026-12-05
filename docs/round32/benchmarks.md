# Round 32 — benchmarks

Ours `aaa` re-measured on the round-32 code HEAD (`19c6029`) in
the pinned worktree `target/bench32` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round32/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round32.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,412 ms | 98,350 ms | **69.6x** | 42.2 MiB |
| armeabi libgame | 1,347 ms | 87,190 ms | **64.7x** | 22.2 MiB |
| arm64 libcocos | 7,515 ms | 380,919 ms | **50.7x** | 158.5 MiB |
| armeabi libcocos | 9,995 ms | 229,689 ms | **23.0x** | 111.0 MiB |
| arm64 libUE4 | 18,219 ms | not run (times out) | > ref | 402.7 MiB |
| armeabi libUE4 | 10,412 ms | not run (times out) | > ref | 109.9 MiB |

Round 31 headline was 66.7x / 63.2x / 50.0x / 23.1x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

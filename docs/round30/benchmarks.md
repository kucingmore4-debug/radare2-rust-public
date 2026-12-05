# Round 30 — benchmarks

Ours `aaa` re-measured on the round-30 code HEAD (`69dac40`) in
the pinned worktree `target/bench30` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round30/benchfix/`). Raw
JSON: `docs/benchmarks/raw/compare_round30.json`. Reference legs
are the round-28 measurements (reference binary/fixtures
unchanged, no `aaa` code changed this round). Reference `aaa` on
libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,447 ms | 98,350 ms | **68.0x** | 42.3 MiB |
| armeabi libgame | 1,314 ms | 87,190 ms | **66.4x** | 22.2 MiB |
| arm64 libcocos | 7,747 ms | 380,919 ms | **49.2x** | 158.3 MiB |
| armeabi libcocos | 11,120 ms | 229,689 ms | **20.7x** | 111.1 MiB |
| arm64 libUE4 | 19,162 ms | not run (times out) | > ref | 402.8 MiB |
| armeabi libUE4 | 10,602 ms | not run (times out) | > ref | 110.0 MiB |

Round 29 headline was 67.7x / 64.7x / 50.3x / 23.0x. Within
noise (load ~2 during the run; armeabi libcocos is the noisy
leg), RSS flat; `aaa` remains faster than the reference
everywhere measured.

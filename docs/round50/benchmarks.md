# Round 50 — benchmarks

Ours `aaa` re-measured on the round-50 code HEAD (`a81b338`) in
the pinned worktree `target/bench50` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round50/benchfix/`).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,419 ms | 98,350 ms | **69.3x** | 44.2 MiB |
| armeabi libgame | 1,348 ms | 87,190 ms | **64.7x** | 24.1 MiB |
| arm64 libcocos | 7,427 ms | 380,919 ms | **51.3x** | 160.3 MiB |
| armeabi libcocos | 10,191 ms | 229,689 ms | **22.5x** | 113.0 MiB |
| arm64 libUE4 | 17,871 ms | not run (times out) | > ref | 404.6 MiB |
| armeabi libUE4 | 10,548 ms | not run (times out) | > ref | 111.9 MiB |

Round 49 headline was 65.3x / 59.3x / 53.9x / 22.3x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

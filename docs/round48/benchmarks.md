# Round 48 — benchmarks

Ours `aaa` re-measured on the round-48 code HEAD (`5f8ffef`) in
the pinned worktree `target/bench48` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round48/benchfix/`).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,454 ms | 98,350 ms | **67.6x** | 43.7 MiB |
| armeabi libgame | 1,333 ms | 87,190 ms | **65.4x** | 23.9 MiB |
| arm64 libcocos | 7,458 ms | 380,919 ms | **51.1x** | 159.9 MiB |
| armeabi libcocos | 9,833 ms | 229,689 ms | **23.4x** | 112.7 MiB |
| arm64 libUE4 | 18,473 ms | not run (times out) | > ref | 404.2 MiB |
| armeabi libUE4 | 10,355 ms | not run (times out) | > ref | 111.3 MiB |

Round 47 headline was 64.3x / 66.0x / 49.8x / 22.9x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

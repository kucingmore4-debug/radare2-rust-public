# Round 51 — benchmarks

Ours `aaa` re-measured on the round-51 code HEAD (`6149d5d`) in
the pinned worktree `target/bench51` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round51/benchfix/`).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,417 ms | 98,350 ms | **69.4x** | 44.2 MiB |
| armeabi libgame | 1,356 ms | 87,190 ms | **64.3x** | 24.2 MiB |
| arm64 libcocos | 7,596 ms | 380,919 ms | **50.1x** | 160.3 MiB |
| armeabi libcocos | 10,429 ms | 229,689 ms | **22.0x** | 113.0 MiB |
| arm64 libUE4 | 17,787 ms | not run (times out) | > ref | 404.5 MiB |
| armeabi libUE4 | 10,659 ms | not run (times out) | > ref | 111.9 MiB |

Round 50 headline was 69.3x / 64.7x / 51.3x / 22.5x. Within
noise, RSS flat; `aaa` remains faster than the reference
everywhere measured.

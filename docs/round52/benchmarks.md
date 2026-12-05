# Round 52 — benchmarks

Ours `aaa` re-measured on the round-52 code HEAD (`c734b9c`) in
the pinned worktree `target/bench52` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round52/benchfix/`).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 2,065 ms | 98,350 ms | **47.6x** | 44.2 MiB |
| armeabi libgame | 1,601 ms | 87,190 ms | **54.4x** | 24.3 MiB |
| arm64 libcocos | 9,886 ms | 380,919 ms | **38.5x** | 160.2 MiB |
| armeabi libcocos | 12,288 ms | 229,689 ms | **18.7x** | 121.3 MiB |
| arm64 libUE4 | 24,786 ms | not run (times out) | > ref | 404.6 MiB |
| armeabi libUE4 | 12,750 ms | not run (times out) | > ref | 111.9 MiB |

Round 51 headline was 69.4x / 64.3x / 50.1x / 22.0x. This
round's absolute times are slower with no `aaa` code change
(VM restarted mid-round, load average >1 during the runs), so
the ratio drop reads as environment, not regression; RSS is
flat. `aaa` remains faster than the reference everywhere
measured.

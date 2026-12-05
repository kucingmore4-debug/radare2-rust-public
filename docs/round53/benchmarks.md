# Round 53 — benchmarks

Ours `aaa` re-measured on the round-53 code HEAD (`22995db`) in
the pinned worktree `target/bench53` (hyperfine mean of 3 runs +
1 warmup, fixture copies in `target/round53/benchfix/`).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,890 ms | 98,350 ms | **52.0x** | 44.2 MiB |
| armeabi libgame | 1,577 ms | 87,190 ms | **55.3x** | 24.2 MiB |
| arm64 libcocos | 9,676 ms | 380,919 ms | **39.4x** | 160.4 MiB |
| armeabi libcocos | 11,978 ms | 229,689 ms | **19.2x** | 121.2 MiB |
| arm64 libUE4 | 24,045 ms | not run (times out) | > ref | 404.6 MiB |
| armeabi libUE4 | 12,552 ms | not run (times out) | > ref | 111.8 MiB |

Slightly faster than round 52's environment-slow run
(47.6x / 54.4x / 38.5x / 18.7x) with no `aaa` code change; load
average stayed above 1 during the runs, so absolutes still read
as environment, not regression. RSS is flat. `aaa` remains
faster than the reference everywhere measured.

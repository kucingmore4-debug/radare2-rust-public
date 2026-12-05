# Round 29 — benchmarks

Ours `aaa` re-measured on the round-29 code HEAD (`de66740`) in
the pinned worktree `target/bench29` (hyperfine mean of 3 runs +
1 warmup, fixture copies in a workspace scratch dir, load guard
on; load at start 1.30). Raw JSON:
`docs/benchmarks/raw/compare_round29.json`. Reference legs are
the round-28 measurements (the reference binary and fixtures are
unchanged and no `aaa` code changed this round; re-running the
~13 minutes of reference legs would only re-measure the same
binary). Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,453 ms | 98,350 ms | **67.7x** | 42.2 MiB |
| armeabi libgame | 1,347 ms | 87,190 ms | **64.7x** | 22.1 MiB |
| arm64 libcocos | 7,571 ms | 380,919 ms | **50.3x** | 158.3 MiB |
| armeabi libcocos | 9,983 ms | 229,689 ms | **23.0x** | 111.0 MiB |
| arm64 libUE4 | 18,467 ms | not run (times out) | > ref | 402.5 MiB |
| armeabi libUE4 | 10,184 ms | not run (times out) | > ref | 109.9 MiB |

Round 28 headline was 61.5x / 65.4x / 48.1x / 22.9x. Ours is
within noise of round 28 on every fixture and RSS is flat;
`aaa` remains faster than the reference everywhere measured.

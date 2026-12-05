# Round 55 — benchmarks

Ours `aaa` re-measured on the round-55 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
fixture copies are the tracked `tests/fixtures/` files).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 2,222 ms | 98,350 ms | **44.3x** | 44.2 MiB |
| armeabi libgame | 1,642 ms | 87,190 ms | **53.1x** | 24.2 MiB |
| arm64 libcocos | 10,663 ms | 380,919 ms | **35.7x** | 160.3 MiB |
| armeabi libcocos | 11,992 ms | 229,689 ms | **19.2x** | 121.2 MiB |
| arm64 libUE4 | 28,330 ms | not run (times out) | > ref | 404.5 MiB |
| armeabi libUE4 | 12,871 ms | not run (times out) | > ref | 111.8 MiB |

Within environment noise of round 54 (48.8x / 54.3x / 37.2x /
18.9x) with no `aaa` code change. RSS is flat. `aaa` remains
faster than the reference everywhere measured.

# Round 56 — benchmarks

Ours `aaa` re-measured on the round-56 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
fixture copies are the tracked `tests/fixtures/` files).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 2,101 ms | 98,350 ms | **46.8x** | 44.3 MiB |
| armeabi libgame | 1,552 ms | 87,190 ms | **56.2x** | 24.3 MiB |
| arm64 libcocos | 10,510 ms | 380,919 ms | **36.2x** | 160.2 MiB |
| armeabi libcocos | 12,356 ms | 229,689 ms | **18.6x** | 121.2 MiB |
| arm64 libUE4 | 27,872 ms | not run (times out) | > ref | 404.4 MiB |
| armeabi libUE4 | 12,502 ms | not run (times out) | > ref | 111.7 MiB |

Within environment noise of round 55 (44.3x / 53.1x / 35.7x /
19.2x) with no `aaa` code change. RSS is flat. `aaa` remains
faster than the reference everywhere measured.

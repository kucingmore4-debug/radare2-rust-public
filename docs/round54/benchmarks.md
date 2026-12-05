# Round 54 — benchmarks

Ours `aaa` re-measured on the round-54 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
fixture copies are the tracked `tests/fixtures/` files).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 2,015 ms | 98,350 ms | **48.8x** | 44.3 MiB |
| armeabi libgame | 1,606 ms | 87,190 ms | **54.3x** | 24.2 MiB |
| arm64 libcocos | 10,246 ms | 380,919 ms | **37.2x** | 160.3 MiB |
| armeabi libcocos | 12,161 ms | 229,689 ms | **18.9x** | 121.2 MiB |
| arm64 libUE4 | 25,830 ms | not run (times out) | > ref | 404.7 MiB |
| armeabi libUE4 | 12,372 ms | not run (times out) | > ref | 111.9 MiB |

Within environment noise of round 53 (52.0x / 55.3x / 39.4x /
19.2x) with no `aaa` code change; load average stayed above 1
during the runs. RSS is flat. `aaa` remains faster than the
reference everywhere measured.

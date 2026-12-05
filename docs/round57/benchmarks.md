# Round 57 — benchmarks

Ours `aaa` re-measured on the round-57 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
fixture copies are the tracked `tests/fixtures/` files).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 2,161 ms | 98,350 ms | **45.5x** | 44.3 MiB |
| armeabi libgame | 1,711 ms | 87,190 ms | **51.0x** | 24.2 MiB |
| arm64 libcocos | 10,763 ms | 380,919 ms | **35.4x** | 160.2 MiB |
| armeabi libcocos | 11,947 ms | 229,689 ms | **19.2x** | 121.2 MiB |
| arm64 libUE4 | 27,965 ms | not run (times out) | > ref | 404.6 MiB |
| armeabi libUE4 | 12,373 ms | not run (times out) | > ref | 111.9 MiB |

Within environment noise of round 56 (46.8x / 56.2x / 36.2x /
18.6x) with no `aaa` code change. RSS is flat. `aaa` remains
faster than the reference everywhere measured.

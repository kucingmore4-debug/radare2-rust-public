# Round 58 — benchmarks

Ours `aaa` re-measured on the round-58 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
fixture copies are the tracked `tests/fixtures/` files).
Reference legs are the round-28 measurements (reference
binary/fixtures unchanged, no `aaa` code changed this round).
Reference `aaa` on libUE4 was not run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,974 ms | 98,350 ms | **49.8x** | 44.3 MiB |
| armeabi libgame | 1,310 ms | 87,190 ms | **66.6x** | 24.3 MiB |
| arm64 libcocos | 10,087 ms | 380,919 ms | **37.8x** | 160.3 MiB |
| armeabi libcocos | 10,057 ms | 229,689 ms | **22.8x** | 121.2 MiB |
| arm64 libUE4 | 18,342 ms | not run (times out) | > ref | 404.6 MiB |
| armeabi libUE4 | 10,322 ms | not run (times out) | > ref | 111.7 MiB |

Ratios are higher than round 57 (45.5x / 51.0x / 35.4x /
19.2x) with no `aaa` code change: the first bench run was
contaminated by a parallel `cargo test --lib` (armeabi
libcocos 13,784 ms and armeabi libUE4 21,429 ms under load),
so those two legs plus arm64 libUE4 were re-measured clean
(10,057 / 10,322 / 18,342 ms). Even the clean numbers run
faster than round 57, so part of the gain is machine/load
variance, not code. RSS is flat. `aaa` remains faster than
the reference everywhere measured.

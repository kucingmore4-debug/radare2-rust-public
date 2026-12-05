# Round 27 — benchmarks

Headline `aaa` vs the reference 6.2.7, re-measured on the round-27
code HEAD (`5e39b01`, wasm arch/asm parity; `aaa` code untouched)
in the pinned worktree `target/bench27` via
`scripts/rerun27_aaa.py` (same method as round 26: hyperfine mean
of 3 runs for ours, reference once under a timeout, fixture copies
in a workspace scratch dir, load guard on; load at start 1.20).
Raw JSON: `docs/benchmarks/raw/compare_round27.json`.

| fixture | ours `aaa` | ref `aaa` | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,529 ms | 98,531 ms | **64.5x** | 37.7 MiB |
| armeabi libgame | 1,329 ms | 104,094 ms | **78.3x** | 22.0 MiB |
| arm64 libcocos | 7,850 ms | 414,406 ms | **52.8x** | 158.9 MiB |
| armeabi libcocos | 10,480 ms | 232,952 ms | **22.2x** | 110.8 MiB |
| arm64 libUE4 | 19,236 ms | not run (times out) | > ref | 387.4 MiB |
| armeabi libUE4 | 10,370 ms | not run (times out) | > ref | 109.7 MiB |

Round 26 headline was 67.2x / 70.3x / 53.9x / 23.4x. Ours is
within noise of round 26 on every fixture (the reference
single-run legs swung, e.g. armeabi libgame 89.2 s → 104.1 s, so
ratios inherit that swing); RSS flat. Ours `aaa` remains faster
than the reference on every fixture; the reference libUE4 legs
were not run (known local timeout).

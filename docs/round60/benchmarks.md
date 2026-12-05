# Round 60 — benchmarks

Ours `aaa` re-measured on the round-60 code in
`target/release/r2` (hyperfine mean of 3 runs + 1 warmup,
`docs/round60/bench_aaa.py`, fixture copies in
`target/scratch-bench60/`). Reference legs are the round-28
measurements (reference binary/fixtures unchanged, no `aaa`
code changed this round). Reference `aaa` on libUE4 was not
run (known timeout).

| fixture | ours `aaa` | ref `aaa` (round 28) | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,410 ms | 98,350 ms | **69.8x** | 44.3 MiB |
| armeabi libgame | 1,315 ms | 87,190 ms | **66.3x** | 24.3 MiB |
| arm64 libcocos | 7,342 ms | 380,919 ms | **51.9x** | 160.2 MiB |
| armeabi libcocos | 10,147 ms | 229,689 ms | **22.6x** | 113.1 MiB |
| arm64 libUE4 | 17,977 ms | not run (times out) | > ref | 404.8 MiB |
| armeabi libUE4 | 10,449 ms | not run (times out) | > ref | 111.9 MiB |

Ratios match round 59 (64.6x / 67.3x / 50.2x / 22.6x)
within noise on the same code path — no `aaa` code changed
this round, so that is machine/load variance, not a speedup.
RSS is flat. `aaa` remains faster than the reference
everywhere measured.

Note: the first measurement run this round was contaminated
(a concurrent `cargo test --lib` run on this shared 1.5-CPU
VM slowed the armeabi legs to 3,503 ms / 12,549 ms and the
arm64 libcocos leg to 9,318 ms); the numbers above are the
clean re-measurement with nothing else running
(`target/round60/bench2.log`; the contaminated run is
`target/round60/bench.log`).

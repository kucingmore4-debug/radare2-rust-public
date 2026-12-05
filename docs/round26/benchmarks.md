# Round 26 — benchmarks

Headline `aaa` vs the reference 6.2.7, re-measured on the round-26
starting HEAD (`843ef07`; code identical to round-25 `67bff4d` —
the walk-pipeline experiment was reverted, see
`docs/round26/analysis.md`) in the pinned worktree `target/bench26`
via `scripts/rerun26_aaa.py` (same method as round 25: hyperfine
mean of 3 runs for ours, reference once under a timeout, fixture
copies in a workspace scratch dir, load guard on; load at start
1.02). Raw JSON: `docs/benchmarks/raw/compare_round26.json`.

## Headline

| fixture | ours `aaa` | ref `aaa` | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,495 ms | 100,500 ms | **67.2x** | 37.8 MiB |
| armeabi libgame | 1,269 ms | 89,172 ms | **70.3x** | 22.0 MiB |
| arm64 libcocos | 7,203 ms | 388,025 ms | **53.9x** | 159.1 MiB |
| armeabi libcocos | 9,738 ms | 227,615 ms | **23.4x** | 110.9 MiB |
| arm64 libUE4 | 20,218 ms | times out | > ref | 387.2 MiB |
| armeabi libUE4 | 10,097 ms | times out | > ref | 109.7 MiB |

Round 25 headline was 68.4x / 70.5x / 54.1x / 23.4x — the
round-24/25 gains hold; all four ratios are within run-to-run
noise of round 25 on identical code, RSS flat to the MiB
everywhere. Ours `aaa` remains faster than the reference on every
fixture (libUE4 reference still times out).

## Notes

- The first attempt refused with load 4.79 > 2.0 (the worktree
  release build had just finished); retried after the load decayed
  to 1.02.
- No decode-speed work this round: the remaining cost is raw
  capstone C, ~1.2 µs/insn, as before.

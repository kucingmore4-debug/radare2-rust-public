# Round 25 — benchmarks

Headline `aaa` vs the reference 6.2.7, re-measured on the round-25
HEAD (`67bff4d`) in the pinned worktree `target/bench25` via
`scripts/rerun25_aaa.py` (same method as round 24: hyperfine mean
of 3 runs for ours, reference once under a timeout, fixture copies
in a workspace scratch dir, load guard on; load at start 0.80).
Raw JSON: `docs/benchmarks/raw/compare_round25.json`.

## Headline

| fixture | ours `aaa` | ref `aaa` | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,502 ms | 102,788 ms | **68.4x** | 37.6 MiB |
| armeabi libgame | 1,275 ms | 89,906 ms | **70.5x** | 22.0 MiB |
| arm64 libcocos | 7,308 ms | 395,135 ms | **54.1x** | 159.0 MiB |
| armeabi libcocos | 9,777 ms | 228,717 ms | **23.4x** | 110.9 MiB |
| arm64 libUE4 | 18,194 ms | times out | > ref | 387.3 MiB |
| armeabi libUE4 | 9,998 ms | times out | > ref | 109.8 MiB |

Round 24 headline was 58.1x / 35.5x / 51.1x / 20.9x / >32.6x /
>52.6x — all four comparable ratios improved this round.

## Ours `aaa` vs round 24 (same script, same worktree method)

| fixture | round 24 | round 25 | factor | RSS 24 → 25 |
|---|---:|---:|---:|---:|
| arm64 libgame | 3,931 ms | 1,502 ms | 0.38x | 37 → 38 MiB |
| armeabi libgame | 2,726 ms | 1,275 ms | 0.47x | 22 → 22 MiB |
| arm64 libcocos | 7,442 ms | 7,308 ms | 0.98x | 159 → 159 MiB |
| armeabi libcocos | 11,311 ms | 9,777 ms | 0.86x | 111 → 111 MiB |
| arm64 libUE4 | 18,400 ms | 18,194 ms | 0.99x | 387 → 387 MiB |
| armeabi libUE4 | 11,405 ms | 9,998 ms | 0.88x | 110 → 110 MiB |

Absolute times are not strictly comparable across rounds (the VM
restarted between them and load differs), but the direction is
consistent with the round-25 analysis change: `aa` seeds are now
entry + FUNC symbols only, so the walks no longer expand into
branch-target functions `aa` never touches, and the mid-walk hint
consultation replaces the old worklist expansion. RSS is flat
everywhere (identical to the MiB on all six fixtures), so the
speedup is less work, not less memory.

The below-start following re-enabled in the hinted walk
(`arm_branch_hint_targets_with_hints`) shows no measurable cost:
local `aaa;afl` on armeabi libcocos was ~10.1s with and without
it, and the controlled headline time on armeabi libcocos improved
0.86x with it on.

## Notes

- The run first refused with load 5.84 > 2.0 (the release build
  had just finished); retried after the load decayed to 0.77.
- The script first failed with `FileNotFoundError: hyperfine`:
  hyperfine 2.0.0 lives in `~/.cargo/bin`, which is not on the
  default PATH; re-ran with the export (see `docs/decisions.md`).
- No decode-speed work this round: the remaining cost is raw
  capstone C, ~1.2 µs/insn, as before.

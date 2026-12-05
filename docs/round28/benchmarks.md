# Round 28 — benchmarks

Headline `aaa` vs the reference 6.2.7, re-measured on the round-28
code HEAD (`a86b665`) in the pinned worktree `target/bench28` via
`scripts/rerun28_aaa.py` (same method as round 27: hyperfine mean
of 3 runs for ours, reference once under a timeout, fixture copies
in a workspace scratch dir, load guard on; load at start 1.15).
The ours legs were re-run after the reloc-slot RSS fix
(`a86b665`); the reference legs are from the first pass. Raw JSON:
`docs/benchmarks/raw/compare_round28.json`.

| fixture | ours `aaa` | ref `aaa` | ratio | RSS (ours) |
|---|---:|---:|---:|---:|
| arm64 libgame | 1,599 ms | 98,350 ms | **61.5x** | 42.3 MiB |
| armeabi libgame | 1,334 ms | 87,190 ms | **65.4x** | 22.0 MiB |
| arm64 libcocos | 7,920 ms | 380,919 ms | **48.1x** | 158.3 MiB |
| armeabi libcocos | 10,016 ms | 229,689 ms | **22.9x** | 111.0 MiB |
| arm64 libUE4 | 19,807 ms | not run (times out) | > ref | 402.6 MiB |
| armeabi libUE4 | 10,386 ms | not run (times out) | > ref | 109.8 MiB |

Round 27 headline was 64.5x / 78.3x / 52.8x / 22.2x. Ours is
within noise of round 27 on every fixture; RSS flat after the
reloc-slot fix (keeping every RELATIVE relocation had cost
~50 MiB on libcocos — only `.data.rel.ro` slots are kept now).
Ours `aaa` remains faster than the reference on every fixture;
the reference libUE4 legs were not run (known local timeout).

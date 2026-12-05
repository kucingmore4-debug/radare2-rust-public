# Round 25 — CI / Differential

## Official runs on the round-25 code HEAD `67bff4d`

Pushed 2026-12-05 ~10:38 WIB (5 commits: `1cf92ed` differential +
`c848f23` / `78e70ec` / `6b5e835` / `67bff4d` java).

- **CI 47474382522: success, 7/7 green** (4m13s, 03:38:37Z →
  03:42:50Z). Jobs: linux-x86_64, linux-aarch64, linux-armv7,
  linux-riscv64, android-aarch64, android-armv7, android-x86_64 —
  all success. The `r2-android-aarch64` artifact upload still works.
- **Differential 47474382549: completed, conclusion failure**
  (39m21s, 03:38:37Z → 04:17:58Z) — expected, the workflow fails
  on any mismatch. **114/120** (5 mismatch, 1 ref-error, 0
  rust-error), counted from the run's `summary.tsv` artifact with
  `awk -F'\t' '$3 == "match"'` (never `grep -c match`).
  Non-matching cases, all `aaa;afl`: arm64 libUE4 ref-error;
  mismatches on arm64 libcocos, arm64 libgame, armeabi libUE4,
  armeabi libcocos, armeabi libgame — the same five cases as every
  round since round 4.
- **Symdiff confirmed from the artifact: 3,635 → 3,481 (−154)**:
  arm64 libgame 246, armeabi libgame 435, arm64 libcocos 1,361,
  armeabi libcocos 1,439 (address-set symdiff of the artifact's
  `rust-r2_aaa;afl.txt` vs `ref-r2_aaa;afl.txt`). The local
  measurement matches exactly. The symdiff improvement did not
  flip any of the five mismatching cases to an exact match — the
  `aaa;afl` outputs still differ.
- Artifact downloaded to
  `target/r25probe/diff-67bff4d/differential-results/summary.tsv`
  (downloaded with `TMPDIR=$PWD/target/tmp` — `/tmp` is 96% full).

## Follow-up runs on the round-24 docs HEAD `1e458f2` (for reference)

- CI 47466184809: completed, success, 7/7 green (4m42s).
- Differential 47466185023: completed, conclusion failure —
  expected. 114/120 (5 mismatch, 1 ref-error, 0 rust-error),
  identical to round 24 (same code). These were the official
  round-24 follow-up runs; the round-25 runs above supersede them.

## Notes

- No push happened while a Differential run was in flight: the
  push landed after the 47466185023 run completed, and the new
  runs (47474382522 / 47474382549) were the only ones in flight
  when the docs commit was pushed afterwards.
- The docs commit after the code HEAD triggers follow-up CI /
  Differential runs on the docs HEAD (no code change); those are
  owned by round 26.

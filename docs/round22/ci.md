# CI — round 22

## Runs on the round-21 docs commit 951cc26 (code 2848bc0)

| Workflow | Run id | Conclusion | Detail |
|---|---|---|---|
| CI | 47406397820 | success | 7/7 jobs green (linux-x86_64 4m04s, linux-aarch64 3m24s, linux-armv7 2m37s, linux-riscv64 3m22s, android-aarch64 2m26s, android-armv7 3m19s, android-x86_64 1m43s). Includes `cargo audit` + `cargo deny` on the host job. |
| Differential | 47406397812 | failure (by design) | 45m59s. **114/120 match, 4 mismatch, 2 ref-error, 0 rust-error.** Mismatches are all `aaa;afl` (arm64 libcocos2dcpp, arm64 libgame, armeabi libcocos2dcpp, armeabi libgame); ref-errors are both libUE4 `aaa;afl` where the reference itself timed out (600 s). Same 114/120 headline as round 21 (run 47399642642: 5 mismatch + 1 ref-error). |

Counts taken from the `differential-results/summary.tsv` artifact
(`target/diff-47406397812/` in the workspace), counted with
`awk -F'\t' '$3 == "<verdict>"'` — not `grep -c match`, which would
count "mismatch" lines too.

## Runs on the round-22 code HEAD

Push 4503e11 (code HEAD e469f83, parity 243/558), pushed 04:48 WIB
2026-12-05. The coordinator committed the gate fix below as
59ef582, so the round-22 Differential run exercised the hardened
gate live.

| Workflow | Run id | Conclusion | Detail |
|---|---|---|---|
| CI | 47432168134 | success | 7/7 jobs green in 4m15s (linux-x86_64 4m10s, linux-aarch64 3m37s, linux-armv7 2m59s, linux-riscv64 2m54s, android-aarch64 2m50s, android-armv7 3m25s, android-x86_64 1m36s). Includes `cargo fmt --check`, clippy `-D warnings`, `cargo audit` + `cargo deny` on the host job. |
| Differential | 47432168420 | failure (by design) | 37m49s. **114/120 match, 5 mismatch, 1 ref-error, 0 rust-error.** Mismatches are all `aaa;afl` (arm64 libcocos2dcpp, arm64 libgame, armeabi libUE4, armeabi libcocos2dcpp, armeabi libgame); ref-error is arm64 libUE4 `aaa;afl` (reference timed out). Same 114/120 headline as round 21. Note: armeabi libUE4 `aaa;afl` mismatched this run instead of timing out — the reference finished but found far fewer functions (67,212 vs our 96,573 words). |

Counts taken from the `differential-results/summary.tsv` artifact
(`target/diff-47432168420/` in the workspace), counted with
`awk -F'\t' '$3 == "<verdict>"'` — not `grep -c match`, which would
count "mismatch" lines too. The hardened gate's own log line in run
47432168420 confirms it ran: `TOTAL 120 cases, 114 match,
5 mismatch, 1 ref-error, 0 rust-error` — both new checks passed
(120 total, 0 rust-errors), and the run failed only on the
mismatch gate, as designed.

## Fix made this round

`.github/workflows/differential.yml` — gate step hardened (YAML
validated, gate logic tested against 4 synthetic summaries).
Committed by the coordinator as 59ef582 and exercised live in
Differential run 47432168420 (see above):

1. **`rust-error` now fails the run.** `scripts/diff_ref.py`
   `compare()` returns `rust-error` when our binary exits nonzero
   or times out (`run()` returns -1 on timeout), but the gate only
   failed on `mismatch` — our own crash/timeout passed silently.
   `ref-error` stays non-failing (reference timing out is not our
   output differing).
2. **Short runs now fail.** `diff_ref.py` always exits 0, so a
   truncated summary (fewer than the 120 cases `build_cases`
   defines) would previously have passed the gate. The gate now
   requires exactly 120 total lines.

Verified the new gate: 114 match / 5 mismatch / 1 ref-error → fail;
119 match / 1 rust-error → fail; 119 total lines → fail;
120 match → pass.

## Checks

- `cargo fmt --check` / `cargo clippy --workspace --all-targets`:
  clean on the round-21 HEAD (verified locally at the start of the
  round), and green on the round-22 HEAD via CI 47432168134, whose
  host job runs both. (A local re-check run after the round-22 push
  now fails on formatting in `crates/anal/src/lib.rs` and
  `crates/core/src/core.rs` — that is uncommitted round-23 work in
  the tree, not round 22; left untouched.)
- `cargo audit` / `cargo deny`: not re-run locally — round 22 did
  not touch dependencies (no `Cargo.toml`/`Cargo.lock` change in
  the push); both ran green inside CI 47432168134 on the round-22
  HEAD.
- CI matrix unchanged: 7 jobs Linux + Android
  (macOS/Windows/FreeBSD/OpenBSD stay skipped).
- No privileged step retried: the round-21 `apt-get install
  gcc-riscv64-linux-gnu` approval was not re-attempted; the install
  completed and was verified in round 21, and linux-riscv64 stays
  on the proven `apt_cross` pattern.

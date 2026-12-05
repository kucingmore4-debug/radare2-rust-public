# Round 24 — CI

## Follow-up runs on docs HEAD 0f5573a (owned by round 24)

- CI `47450941521`: **completed, success, 7/7 green**
  (linux-aarch64, linux-x86_64, android-x86_64,
  android-armv7, linux-armv7, linux-riscv64,
  android-aarch64). Verified via `gh run view`.
- Differential `47450941463`: **completed, conclusion
  "failure"** — the expected by-design failure on 114/120.
  `summary.tsv` artifact downloaded to
  `target/r24probe/diff-47450941463/differential-results/`:
  **114 match / 5 mismatch / 1 ref-error / 0 rust-error**.
  Mismatches all `aaa;afl` (arm64 libcocos, arm64 libgame,
  armeabi libUE4, armeabi libcocos, armeabi libgame);
  ref-error arm64 libUE4 `aaa;afl`.

## New runs on round-24 HEAD aa1da45

- CI `47459453331`: **completed, success, 7/7 green**
  (linux-aarch64, linux-x86_64, android-x86_64,
  android-armv7, linux-armv7, linux-riscv64,
  android-aarch64). Verified via `gh run view`.
- Differential `47459453267` on `aa1da45`: **completed,
  cancelled** — the docs push (`6fe54e7`) triggered new runs
  and the workflow's `concurrency: cancel-in-progress: true`
  cancelled it ~30 min in. Lesson for future rounds: do not
  push while a Differential run is in flight, or expect the
  follow-up run to be the official one.

## Follow-up runs on docs HEAD 6fe54e7 (official round-24 result)

`6fe54e7` is `aa1da45` + docs only (no code change), so these
are the official round-24 runs:

- CI `47462146666`: **completed, success, 7/7 green**.
- Differential `47462146669`: **completed, conclusion
  "failure"** — the expected by-design failure on **114/120**.
  `summary.tsv` artifact downloaded to
  `target/r24probe/diff-47462146669/differential-results/`:
  **114 match / 5 mismatch / 1 ref-error / 0 rust-error**.
  Mismatches all `aaa;afl` (arm64 libcocos, arm64 libgame,
  armeabi libUE4, armeabi libcocos, armeabi libgame);
  ref-error arm64 libUE4 `aaa;afl`. Same headline as rounds
  4–23; the benchmark fix does not change `afl` on
  libgame/arm64, and the libcocos PLT-stub wobble is within
  run-to-run nondeterminism (see `analysis.md`).

## Notes

- No privileged install steps retried. The only standing
  annotation remains the cosmetic Node.js 20 deprecation
  warning on `actions/upload-artifact@v4`.
- The `r2-android-aarch64` artifact upload (round 23) is
  unchanged and still in the CI matrix (7 jobs Linux +
  Android; never re-add macOS/Windows/FreeBSD/OpenBSD).
- CI matrix stays 7 jobs Linux + Android.

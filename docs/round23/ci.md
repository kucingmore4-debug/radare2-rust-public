# Round 23 — CI notes

## Runs on the round-23 HEAD 9dfd004 (pushed 2026-12-05 06:22 WIB)

- **CI 47446202926: success, 7/7 green.** linux-x86_64 4m25s,
  linux-aarch64 3m8s, linux-armv7 2m46s, linux-riscv64 3m25s,
  android-armv7 3m6s, android-aarch64 2m21s, android-x86_64 2m7s.
  The `r2-android-aarch64` artifact (r2 + 8 tools, incl. `pdg`)
  was uploaded from the android-aarch64 job. One annotation only:
  the Node.js 20 deprecation warning on
  `actions/upload-artifact@v4` (warning, not a failure).
- **Differential 47446203013: failure by design, 114/120**
  (35m24s; 5 mismatch, 1 ref-error, 0 rust-error — same headline
  as rounds 21–22). Mismatches all `aaa;afl`: arm64 libcocos,
  arm64 libgame, armeabi libcocos, armeabi libgame, armeabi
  libUE4. Ref-error: arm64 libUE4 `aaa;afl` (reference timeout).
  Artifact kept in the workspace at
  `target/diff-47446203013/`; summary.tsv verified by awk on the
  verdict column. Symdiff recomputed from the artifact's afl
  outputs with `scripts/round8_overlap.py --saved`: **5,351 →
  3,635 (−1,716, −32%)** = arm64 libgame 246 / armeabi libgame
  569 / arm64 libcocos 1,361 / armeabi libcocos 1,459 — the local
  measurement was 3,645, within the known ±10 run-to-run
  HashMap-order nondeterminism. Armeabi libcocos only-ref plt is
  128 here vs 134 locally; only-ours plt 933, text 338.

## Runs folded in this round (earlier HEADs)

- **Differential 47432168420 on 4503e11 (round 22): failure by
  design, 114/120** (37m49s; 5 mismatch, 1 ref-error, 0
  rust-error). Artifact at `target/diff-47432168420/`.
- **CI 47432168134 on 4503e11 (round 22): success, 7/7 green**
  (4m15s).
- **Differential 47439112789 on f5e3d8a (pdg + CI artifact
  upload, pre-A1/A2): failure by design, 114/120** (39m0s; 5
  mismatch, 1 ref-error, 0 rust-error). Artifact at
  `target/diff-47439112789/`; its overlap recomputes symdiff
  **5,351** exactly (246 / 555 / 1,361 / 3,189), confirming the
  round-23 local baseline and that A1/A2 account for the whole
  5,351 → 3,635 move.
- **CI 47439112783 on f5e3d8a: success, 7/7 green** (6m21s).
  First run to upload the `r2-android-aarch64` artifact (9.2 MB);
  the user downloaded the Android aarch64 `r2` from it.

## Notes

- The `gh run watch --exit-status` on the Differential run
  returned exit 0 even though the run conclusion is `failure`
  (the mismatch gate fails by design); the verdict above comes
  from `gh run view --json status,conclusion` plus the artifact's
  summary.tsv, not from the watch exit code.
- The push of the round-23 docs commit (this file + status
  update) triggers follow-up CI + Differential runs on the docs
  HEAD, as in round 22; round 24 owns watching those.

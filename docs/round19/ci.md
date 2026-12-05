# Round 19 — CI worker notes

HEAD at start: `ca6b67b`, tree clean, all commits pushed to `origin master`.
Checked 2026-12-04 ~20:05–20:30 WIB (13:05–13:30 UTC) via `gh` CLI
(logged in as `kucingmore4-debug`, repo `kucingmore4-debug/radare2-rust`).

## Latest CI run (HEAD ca6b67b)

- Run **47339092266**, push, started 2026-12-04T12:57:35Z, **7/7 success**, 6m9s.
  - linux-x86_64 x86_64-unknown-linux-gnu: success
  - linux-aarch64 aarch64-unknown-linux-gnu: success
  - linux-armv7 armv7-unknown-linux-gnueabihf: success
  - linux-riscv64 riscv64gc-unknown-linux-gnu: success
  - android-aarch64 aarch64-linux-android: success
  - android-armv7 armv7-linux-androideabi: success
  - android-x86_64 x86_64-linux-android: success
- Previous run 47331864537 (f91189d): also 7/7 green. Matrix unchanged
  (7 jobs, Linux + Android only).

## Latest Differential run (HEAD ca6b67b)

- Run **47339091994**, push, started 2026-12-04T12:57:34Z — **completed
  failure (by-design mismatch gate)**, 45m10s. Artifact
  `differential-results` downloaded to
  `target/r2diff-ci-47339091994/` (kept in workspace, not /tmp).
  - **114 match, 4 mismatch, 2 ref-error** (120 cases, summary.tsv
    has 120 lines, no header).
  - Mismatches (all `r2 aaa;afl`, same 4 known cases as round 18):
    - arm64-v8a-libcocos2dcpp.so: only-rust 6291 / only-ref 4434 words
    - arm64-v8a-libgame.so: only-rust 1101 / only-ref 858 words
    - armeabi-v7a-libcocos2dcpp.so: only-rust 6393 / only-ref 6345 words
    - armeabi-v7a-libgame.so: only-rust 1587 / only-ref 1493 words
  - Ref-errors (both `r2 aaa;afl`, reference itself timed out at the
    600 s case timeout — not our output differing):
    - arm64-v8a-libUE4.so, armeabi-v7a-libUE4.so
  - symdiff (same method as `scripts/round15_iter.py`, computed from
    the artifact's afl outputs with scratch script
    `target/symdiff19.py`): **5,395 — exactly flat vs round 18**.
    Per fixture: arm64 libgame 246, armeabi libgame 599,
    arm64 libcocos 1,361, armeabi libcocos 3,189.
  - Note the shift vs run 47331864809 (5 mismatch / 1 ref-error):
    armeabi libUE4 `aaa` now also times out on the reference side,
    so it counts as ref-error instead of mismatch. Match count
    unchanged at 114/120.
- Previous run 47331864809 (f91189d): **failure by design** (mismatch
  gate), 114/120 match, 5 mismatch, 1 ref-error — all `aaa;afl`.
  That failure is expected while cases mismatch; not a CI break.

## Local verification (HEAD ca6b67b)

- `cargo deny check`: exit 0 — advisories ok, bans ok, licenses ok,
  sources ok (cargo-deny 0.22.3).
- `cargo audit`: exit 0 — **0 vulnerabilities**, 154 locked crates,
  2 allowed warnings, unchanged from round 18:
  - block-cipher 0.8.0 unmaintained, RUSTSEC-2020-0057 (no fixed upgrade)
  - pin-project-lite 0.2.18 yanked
  (cargo-audit 0.23.0; advisory DB 1597 advisories.)
- `cargo fmt --check`: exit 0.
- `cargo clippy --locked --workspace --all-targets`: exit 0.
- Capstone scope: `cargo tree -i capstone` shows capstone 0.14.0 /
  capstone-sys 0.18.0 only under `r2arch` → `r2anal`/`r2core` →
  `r2cli`/`r2ffi`/`r2shell`. The capstone-free crates (`r2util`,
  `r2io`, `r2esil`, `r2debug`, `r2search`, `r2hash`, `r2crypto`) still
  do not depend on capstone.
- Both workflow YAML files parse clean (`yaml.safe_load`).

## Workflow review

- `ci.yml`: no real defects found. Verified against live sources:
  - `Swatinem/rust-cache@v2` latest is v2.9.3 (2026-10-20) — comment
    in the file is current.
  - `actions/checkout@v7` / `actions/upload-artifact@v7` — major pins,
    latest v7.0.1 / v7.0.2 respectively; fine.
  - `taiki-e/install-action@cross` / `@cargo-audit` / `@cargo-deny` —
    cross latest still 0.2.5; local cargo-audit 0.23.0 and cargo-deny
    0.22.3 match the versions cited in the CI comments.
  - apt_cross env-var construction (`CC_<triple>`,
    `CARGO_TARGET_<TRIPLE>_LINKER`) verified correct for both ARM
    triples; NDK tool pre-checks cover both 64-bit Android linkers.
  - Cosmetic only, left alone: `continue-on-error:
    ${{ matrix.allow_failure || false }}` — no matrix entry defines
    `allow_failure`, so the expression is dead but harmless.
- `differential.yml`: gate logic verified against `scripts/diff_ref.py`:
  `summary.tsv` has no header, verdict is field $3
  (`match`/`mismatch`/`ref-error`), one `\n`-terminated row per case,
  so `wc -l` total and the `awk -F'\t' '$3 == ...'` counts are
  correct. The mismatch gate is by design; not touched. Upload step
  has `if: always()` so results upload even on gate failure.
  600 s per-case timeout confirmed in `diff_ref.py` (lines 39, 69).

## Defect fixed

- `differential.yml` header comment said one run is "~1-1.5 h of
  runner time" — stale. Recent runs are 30–45 min (47331864809:
  45m20s, 47311373757: 30m31s). Updated the comment to "~30-45 min"
  with the run ids as evidence. Comment-only change; YAML re-validated
  after the edit. Left uncommitted for the coordinator.

## Left for round 20

- Differential run 47339091994 is now complete (114/120, symdiff 5,395
  flat) — no follow-up needed from CI; the 4 `aaa;afl` mismatches are
  analysis work, not CI work.
- Watch item: `linux-riscv64` still builds via `cross` 0.2.5 while
  `linux-aarch64`/`linux-armv7` moved to plain cargo + apt cross gcc
  after the GLIBC_2.25 build-script failure (run 47303136278). The
  riscv64 job passed 7/7 on this HEAD, so no change was made, but it
  carries the same latent cold-cache risk: if it ever fails with
  exit 127 in the `curve25519-dalek` build script, move it to the
  `apt_cross` pattern (`gcc-riscv64-linux-gnu`) like the ARM jobs.
- No other workflow changes needed; matrix stays 7 jobs Linux + Android.

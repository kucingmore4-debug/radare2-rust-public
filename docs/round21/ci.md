# Round 21 — CI

## Change made: linux-riscv64 migrated off `cross` (the carried-forward watch item)

The round-19/20 watch item is closed this round: `linux-riscv64` no
longer builds via `cross` 0.2.5. It now uses the exact proven
`apt_cross` pattern of the linux-aarch64/armv7 jobs (round 17):

- Matrix entry gained `apt_cross: true`,
  `gcc_prefix: riscv64-linux-gnu`, `apt_pkg: gcc-riscv64-linux-gnu`.
- No new build branch was needed: the existing generic `apt_cross`
  branch derives `CC/CXX/AR/RANLIB_<target>` and
  `CARGO_TARGET_<TARGET>_LINKER` from `matrix.target` /
  `matrix.gcc_prefix`, and for `riscv64gc-unknown-linux-gnu` that
  yields `CC_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-gcc`
  etc. — verified by the local build below.
- The `Install cross` step already skips jobs with `apt_cross`
  (`if: matrix.cross && !matrix.ndk && !matrix.apt_cross`), so
  `cross` is no longer installed for any Linux job; it remains only
  for android-armv7 (which links fine under cross, ARM EHABI
  unwinding lives in libgcc).
- Comments updated: the "Install apt cross gcc" step header and the
  `apt_cross` Build-branch comment now record the riscv64 migration
  and why (pre-emptive, not failure-driven — see below).

Why now, when the job never failed: the round-20 evidence showed
the cold-cache GLIBC failure mode was never exercised for riscv64
— its build scripts were never re-run on a cold cache (run
47352342895, job 145107761560: `curve25519-dalek` and `capstone-sys`
each show a single `Compiling` line, build-script outputs
cache-fresh). The risk was untested, not disproven, and identical
in kind to the ARM failure proven in run 47303136278
(curve25519-dalek 5.1.0 build script, exit 127, `GLIBC_2.25` not
found inside cross's Ubuntu 16.04-based image). Waiting for the
first exit-127 on a lockfile-busting push would cost a red round;
the migration is the same three matrix lines the ARM jobs already
proved, so it was done pre-emptively.

## Local verification (HEAD 450ce16 + this change, uncommitted)

- `cargo deny check` — exit 0 (advisories, bans, licenses, sources
  all ok), cargo-deny 0.22.3.
- `cargo audit` — exit 0, 0 vulnerabilities across 154 locked
  crates, same 2 allowed warnings as every round since 18
  (block-cipher 0.8.0 unmaintained RUSTSEC-2020-0057,
  pin-project-lite 0.2.18 yanked), cargo-audit 0.23.0.
- Both workflow YAML files re-validated with `yaml.safe_load`.
- riscv64 release build with the exact env the workflow will set
  (`CC/CXX/AR/RANLIB_riscv64gc_unknown_linux_gnu`,
  `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER`, plain cargo,
  `--locked --release --workspace --target
  riscv64gc-unknown-linux-gnu`) — **exit 0 in 8m 32s** on this VM.
  `gcc-riscv64-linux-gnu` 13.3.0 was installed locally via apt for
  this check. Output verified as a real cross binary:
  `target/riscv64gc-unknown-linux-gnu/release/r2` is `ELF 64-bit
  LSB pie executable, UCB RISC-V, RVC, double-float ABI`,
  interpreter `/lib/ld-linux-riscv64-lp64d.so.1`.
- Two warnings in that build are pre-existing and non-blocking
  (they also occur on the host build; CI's build step does not deny
  warnings): `r2debug` unused `PTRACE_SETREGS`, `r2crypto` unused
  `sha2` dependency. Not my files; left alone.
- **The hosted CI run on the pushed round-21 commit is the final
  verdict** — the local build proves the command line, env vars,
  and toolchain work, but only the runner exercises the real
  `apt-get install gcc-riscv64-linux-gnu` step and a cold rust-cache.

## Known asymmetry (harmless, same as the proven ARM jobs)

`gcc-riscv64-linux-gnu` provides `riscv64-linux-gnu-gcc/ar/ranlib`
but NOT `riscv64-linux-gnu-g++` (the `g++-riscv64-linux-gnu`
package is separate). The workflow still exports
`CXX_riscv64gc_unknown_linux_gnu=riscv64-linux-gnu-g++`, exactly
as it does for aarch64/armv7 — and there it never mattered: the
tree compiles no C++ (no `build.rs` in any crate, no `.cpp`
inputs), so the C++ compiler is never invoked, and the ARM jobs
went 7/7 green with the same dangling `CXX`. `g++` was therefore
not installed locally either (and no install was retried after the
timed-out approval notice on the `gcc` install exec — see
below). If a C++ dependency ever appears, the fix is to add the
`g++-<triple>-linux-gnu` package to `apt_pkg` for all three
`apt_cross` jobs, not just riscv64.

## Workflow review (no other changes)

- Action majors re-verified current (Dec 2026, web search):
  `actions/checkout@v7` (v7.0.1 latest),
  `actions/upload-artifact@v7` (v7.0.2 latest),
  `Swatinem/rust-cache@v2` (v2.9.3),
  `dtolnay/rust-toolchain@master` and
  `taiki-e/install-action@{cross,cargo-audit,cargo-deny}` unchanged
  (composite actions, no Node runtime). No defect found; no bumps.
- Matrix unchanged: still 7 jobs Linux + Android; BSD/macOS/Windows
  stay skipped. Timeouts (60 min CI jobs, 240 min Differential),
  `--locked` gates, audit/deny steps, and the concurrency
  cancel-in-progress groups are all sane as-is.
- Cosmetic, left alone: `continue-on-error:
  ${{ matrix.allow_failure || false }}` is still dead (no matrix
  entry defines `allow_failure`) but harmless.
- `differential.yml` untouched this round — no defect found.

## Pushed runs on HEAD 450ce16 (round-20 tree, verified via `gh`)

- CI run **47384445890**: **7/7 green**. linux-x86_64 6m15s,
  linux-aarch64 3m32s, linux-riscv64 2m44s (last `cross` run for
  this job), linux-armv7 17m25s, android-aarch64 2m43s,
  android-armv7 3m22s, android-x86_64 2m9s. Note: linux-armv7 took
  17m25s vs its usual ~3m — slow but green, well inside the 60-min
  timeout; most likely a cold-cache rebuild. Watch only, no action.
- Differential run **47384445929**: still in progress at time of
  writing (~27 min in, expected 30–45 min). No verdict yet; the
  coordinator checks it, and the round-21 runs after the push.

## Notes for the coordinator

- Only `.github/workflows/ci.yml` changed (3 matrix lines + 2
  comments). Left UNCOMMITTED, nothing pushed.
- `cargo fmt --check` is currently NOT clean — the diff is in
  `crates/bin/src/parse.rs`, the parity sibling's uncommitted work,
  not mine. My files are YAML/Markdown only. Do not push until fmt
  is clean again (parity worker's fix, or re-check after merge).
- The `apt-get install` exec used for local verification returned a
  notice that an approval was not answered in time; the
  `gcc-riscv64-linux-gnu` install itself demonstrably completed
  (binary present, version verified, build used it) and no
  privileged step was retried after that notice. Installing the
  companion `g++-riscv64-linux-gnu` locally was not attempted and
  would still need explicit approval if ever wanted — it is not
  needed for this build (see "Known asymmetry").
- No full local differential was run, per the standing rule.
  Nothing was stored in /tmp; scratch is the workspace `target/`
  dir (the riscv64 release build). The reference checkout was not
  touched.

# Round 13 — CI (worker report)

Date: 2026-12-04 (early WIB). HEAD 20f9cad, tree clean at start.
No commit made by this worker. No crate source, `docs/parity.md`,
`docs/benchmarks.md`, `scripts/`, or sibling round-13 files touched.

## 1. Local re-verification — all green, same as round 12

Tool versions installed locally match the workflow pins:
cargo 1.100.1, cargo-deny 0.22.3, cargo-audit 0.23.0, cross 0.2.5.
`TMPDIR` was pointed inside the workspace
(`target/tmp-cargo`) for all runs; nothing ran in `/tmp`.

- `cargo deny check` (0.22.3): exit 0 — advisories ok, bans ok,
  licenses ok, sources ok. Full output: `target/ci-round13/deny.log`.
- `cargo audit` (0.23.0): exit 0 — 0 vulnerabilities across 128
  locked crates, 1 allowed warning (pin-project-lite 0.2.18
  yanked). Same as the CI comment. Full output:
  `target/ci-round13/audit.log`.
- Capstone-free crates check clean on ALL 12 locally checkable
  targets: `cargo check --locked --offline -p r2util -p r2io -p r2hash
  -p r2search -p r2crypto -p r2debug -p r2esil -p r2ghidra -p r2symbolic
  --target <t>` — PASS on x86_64-unknown-linux-gnu,
  aarch64-unknown-linux-gnu, armv7-unknown-linux-gnueabihf,
  riscv64gc-unknown-linux-gnu, aarch64-linux-android,
  armv7-linux-androideabi, x86_64-linux-android,
  x86_64-apple-darwin, aarch64-apple-darwin,
  x86_64-pc-windows-msvc, aarch64-pc-windows-msvc,
  x86_64-unknown-freebsd. Per-target logs:
  `target/ci-round13/check-<target>.log`. Full log:
  `target/ci-round13/ci-check.log`.
- Full-workspace cross check still fails ONLY on capstone-sys:
  `cargo check --locked --offline --workspace --target
  aarch64-unknown-linux-gnu` exits 101 with exactly one error:
  `failed to run custom build command for capstone-sys v0.18.0`
  (missing `aarch64-linux-gnu-gcc` on the host). Host-toolchain
  gap, not a workflow defect; `cross` on a hosted runner provides
  that compiler.
- `cross` still unusable locally: `cross check -p r2util --target
  aarch64-unknown-linux-gnu` reports `no container engine found`
  / `is docker or podman installed?`. `docker` and `podman` are
  both not installed on this VM.
- `cargo fmt --check`: exit 0 (clean — the round-12 sibling fmt
  issue in `crates/core/src/config.rs` is resolved).
- Workflow YAML re-validated (python `yaml.safe_load`): parses,
  13 matrix targets, `fail-fast: false`, OpenBSD still the only
  `allow_failure` entry. actionlint is not installed locally, so
  no actionlint run was possible; the YAML parse plus the
  structural assertions (permissions, timeout, matrix, steps)
  are the local validation.

## 2. Action and runner currency — re-verified, no bump needed

Checked against public sources on 2026-12-04:

- `actions/checkout@v7`: v7.0.1 is the current major (released
  2026-07-20, node24). No v8 exists. Already current.
- `Swatinem/rust-cache@v2`: v2.9.3 is the current release under
  the floating `v2` tag. Already current.
- `dtolnay/rust-toolchain@master` and
  `taiki-e/install-action@cross` / `@cargo-audit` /
  `@cargo-deny`: composite actions / tool-name refs, no version
  bump applies.
- Runner labels re-verified against GitHub's hosted-runner
  reference: `ubuntu-24.04`, `macos-15-intel`, `macos-latest`
  (M1 arm64), `windows-latest` (x64), `windows-11-arm` all still
  exist and are current.

## 3. Changes made — hardening only (`.github/workflows/ci.yml`)

No defect was found, so this is a small hardening pass. Two
additions, 11 lines, both locally verifiable by YAML parse and
neither changing what any job builds or tests:

1. Top-level `permissions: contents: read`. The workflow only
   checks out the repo and builds it; it never writes to the
   repository, issues, or packages. Least privilege, so a
   compromised or misbehaving action cannot push or mutate
   anything. Safe: checkout, toolchain install, cache, build,
   test, clippy, fmt, audit, and deny all work with read-only
   contents (the cache action uses its own token scope, not
   `contents`).
2. `timeout-minutes: 60` on the `build` job. GitHub's default
   job timeout is 360 minutes; a hung cross build (stuck
   container, stalled download) would burn that whole budget.
   A full release build + tests + clippy on a hosted runner
   should finish well inside an hour, so 60 minutes bounds the
   damage while leaving ample headroom. It does not change
   `fail-fast: false` or the OpenBSD `allow_failure` behavior.

Re-validated after the edit: YAML parses, `permissions ==
{contents: read}`, `timeout-minutes == 60`, 13 matrix targets,
all 11 steps intact, `cargo fmt --check` still clean.

Considered and NOT done: pinning actions to commit SHAs.
Public sources disagree on the SHA for `actions/checkout`
v7.0.1 (two different SHAs claimed), and there is no reliable
local way to resolve the true value, so pinning would risk
breaking the workflow on an unverified value. The floating
major tags (`@v7`, `@v2`) are the established convention in
this repo; SHA pinning stays an open item for someone who can
verify SHAs against the GitHub API.

## 4. Still blocked — no remote, no hosted run possible

`git remote -v` is empty; `.git/config` has no `[remote]`
section; local branch is still `master`. No hosted CI run is
possible until the user creates a GitHub repo and adds the
remote. Not this worker's to fix; do not ask about it. When
that happens, the expected first hosted run is 12/13 green
with OpenBSD failing but allowed — plus two new facts to watch
for on that first run: (a) the `permissions: contents: read`
addition should be inert, but if any step unexpectedly needs
write scope it will fail loudly at that step; (b) the
60-minute timeout should never trigger on a healthy run.

## 5. Handoff to the coordinator

- Only file changed: `.github/workflows/ci.yml` (+11 lines:
  `permissions` block, `timeout-minutes: 60`). Not committed;
  integrate and commit with the round.
- CI needs nothing else this round. The only open CI item
  remains the user-side one: create a GitHub repo + remote so
  a hosted run can happen (and settle the branch name —
  round 9 recommended renaming local `master` -> `main`
  before the first push; the workflow accepts both).
- Logs: `target/ci-round13/` (`deny.log`, `audit.log`,
  `ci-check.log`, `check-<target>.log` per target).

## Appendix: exact text for docs/decisions.md (coordinator to append)

```
## CI round 13 (2026-12-04)

- Re-verified locally, all green: `cargo deny check` exit 0
  (0.22.3, all four checks ok); `cargo audit` exit 0 (0.23.0,
  0 vulnerabilities across 128 locked crates, 1 allowed
  yanked warning for pin-project-lite 0.2.18). Capstone-free
  crates (`r2util r2io r2hash r2search r2crypto r2debug r2esil
  r2ghidra r2symbolic`) `cargo check` PASS on all 12 targets
  with installed std; full-workspace check on
  aarch64-unknown-linux-gnu exits 101 with exactly one error,
  capstone-sys missing `aarch64-linux-gnu-gcc`; `cross` still
  unusable (no container engine; docker/podman not
  installed). `cargo fmt --check` clean.
- Actions and runners re-verified current (Dec 2026):
  actions/checkout v7.0.1 is the current major, rust-cache
  v2.9.3 is current under `@v2`, all five runner labels
  (ubuntu-24.04, macos-15-intel, macos-latest, windows-latest,
  windows-11-arm) still exist.
- Hardening only, no defect found: top-level
  `permissions: contents: read` (least privilege; the workflow
  only checks out and builds) and `timeout-minutes: 60` on the
  build job (GitHub default is 360 min; bounds a hung cross
  build). YAML re-validated after the edit; no job behavior
  changed. SHA-pinning actions was considered and rejected:
  public sources disagree on the v7.0.1 SHA, so no verified
  value exists to pin to.
- Still blocked: no remote exists, so no hosted run is
  possible until the user creates a GitHub repo and adds the
  remote.
```

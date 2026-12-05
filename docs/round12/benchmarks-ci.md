# Round 12 — benchmarks + CI (worker report)

Date: 2026-12-03 (evening WIB). HEAD bc6e203, tree clean at start except
sibling work in progress (see fmt note below). No commit made by this
worker; nothing in docs/decisions.md, docs/status.md, or docs/parity.md
was touched.

## 1. A/B: isolate the round-10 recursive-expansion cost — PREPARED, NOT RUN

Open item from rounds 10/11: round 10 added mode-aware recursive call
expansion (`expand_arm_calls` / `arm_expand_calls`) and libgame arm32
`aaa` rose 1,877 ms -> 2,658 ms (+41.6% vs round 9); libUE4 arm32 went
21.1 s (round 6) -> 87.1 s (round 8) -> 26.8 s (round 10). The arm32 RSS
collapse is SOLVED (round 9 reachability-only ARM32), but the wall-time
cost of the expansion itself was never isolated: every round-10 number
was measured under load, and the round-11 quiet re-run measured only
the round-11 tree. There is still no quiet measurement of the
round-10 tree.

### What is ready

- Script: `scripts/ab_round10.py` (`--prepare` / `--run` / `--smoke`,
  `--jobs`, `--rebuild`, `--force`). Same method as the round-11 quiet
  run (`target/rss11/aaa_quiet.py`): hyperfine 2.0.0, 3 runs, 1 warmup,
  `r2 -q -c 'aaa; q'` on fixture copies, all six fixtures, peak RSS
  from hyperfine. Both sides are measured in ONE quiet window,
  alternating per fixture (round-10 binary, then current binary) so
  load drift cancels instead of biasing one side.
- Round-10 worktree: `target/worktree-round10` at 1f5ac03
  (1f5ac03488f01b7b01fcc109196b306a30c59b30), clean, workspace-local,
  never /tmp. Release `r2` built: exit 0 in 2m 54 s at `-j2` under load
  (`cargo build --release --locked --offline --bin r2`, TMPDIR inside
  the workspace at `target/tmp-cargo`); binary
  `target/worktree-round10/target/release/r2`, 10,408,312 bytes, sanity
  run on a libgame arm64 copy exits 0. Build log:
  `target/scratch-ab-round10/prepare-build.log`.
- `--prepare` is idempotent (re-run verified: reuses the worktree and
  skips the build; `--rebuild` forces it).
- Load guard verified: `--run` refuses to measure when the 1-minute
  load average is above 2.0 (tested at load 3.07: refuses, exit 3).
  Override with `--force` only if the coordinator judges the window
  quiet anyway. The round-11 quiet run sat at load ~0.6.

### Exact command for the coordinator (quiet window, end of round 12)

```
python3 scripts/ab_round10.py --run
```

`--run` rebuilds the current-tree release `r2` first (no-op if up to
date), then measures both sides. Expected duration ~8–9 minutes of
measurements (3 runs x 6 fixtures x 2 sides; round-11 quiet `aaa`
totals ~72 s per side per pass, plus warmups). Outputs, all raw JSON
under `docs/benchmarks/raw/`:

- `ab-round10-aaa.json` — combined: per fixture both sides plus the
  delta (current − round10) in ms and %, with meta (commits, binary
  paths, loadavg start/end, date).
- `aaa-quiet-round10.json` — round-10 side only, same flat shape as
  `aaa-quiet-round11.json` ({fixture: {ms, std_ms, rss_mib}}).
- `aaa-quiet-round12.json` — current-tree side, same shape.

No A/B measurement was run in this round: sibling workers were
building throughout (load 3.07 at guard test), so any timing would
have been noise. The reference binary is NOT used here: this A/B is
ours-vs-ours, not ours-vs-ref.

### Smoke test (harness verification, NOT a measurement)

`python3 scripts/ab_round10.py --smoke` — one quick timing (hyperfine,
1 run, no warmup) of `aaa` on arm64 libgame with the current binary.
Passed twice (exit 0): harness works end to end (hyperfine found,
binary runs, JSON parses, scratch cleaned up). The printed numbers
(5,688.3 ms, then 4,298.6 ms vs the quiet round-11 value 1,466.5 ms)
are pure load noise and were NOT recorded anywhere.

Two real fixes landed in the script from smoke-testing it:
- hyperfine reports `stddev: null` for a single run; the first smoke
  run crashed with `TypeError` on `None * 1000`. Now kept as null.
- hyperfine lives in `~/.cargo/bin`, which is not on every shell's
  PATH (this VM's default PATH lacks it). The script now resolves it
  via `shutil.which`, falling back to `~/.cargo/bin/hyperfine`, and
  fails with a clear message if absent. `cargo` in the build path
  already prepended `~/.cargo/bin` to PATH.

## 2. Benchmark harness status — works, no breakage

- `scripts/e2e_bench.py`, `scripts/compare_bench.py`: `py_compile`
  clean. Both read only hyperfine `mean` (no stddev), so the null
  stddev issue above does not affect them. Both already use
  workspace scratch (`target/scratch-bench`), never /tmp.
- `scripts/bench.sh`: thin criterion wrapper, fine as-is (graceful
  hyperfine fallback, no /tmp use). Not run: criterion suites are
  slow and siblings were building.
- No full `e2e_bench.py` / `compare_bench.py` run this round: that
  would have been a measurement under load. Harness health is
  established by py_compile + the `--smoke` end-to-end path, which
  exercises the same hyperfine invocation and JSON parsing.

## 3. CI — re-verified locally, NO changes made

Everything the workflow claims still matches reality; there was
nothing to fix that local verification could support, so
`.github/workflows/ci.yml` is unchanged.

- `cargo deny check` (cargo-deny 0.22.3, `~/.cargo/bin`): exit 0 —
  advisories ok, bans ok, licenses ok, sources ok. Same as round 11.
- `cargo audit` (cargo-audit 0.23.0): exit 0 — 0 vulnerabilities
  across 128 locked crates (was 127 in round 10), 1 allowed warning
  (pin-project-lite 0.2.18 yanked). Same as the CI comment.
- Capstone-free crates check clean on ALL targets with installed std:
  `cargo check --locked --offline -p r2util -p r2io -p r2hash -p r2search
  -p r2crypto -p r2debug -p r2esil -p r2ghidra -p r2symbolic --target
  <t>` — PASS on all 12: x86_64-unknown-linux-gnu,
  aarch64-unknown-linux-gnu, armv7-unknown-linux-gnueabihf,
  riscv64gc-unknown-linux-gnu, aarch64-linux-android,
  armv7-linux-androideabi, x86_64-linux-android, x86_64-apple-darwin,
  aarch64-apple-darwin, x86_64-pc-windows-msvc, aarch64-pc-windows-msvc,
  x86_64-unknown-freebsd. (Capstone lives only in `crates/arch`; the
  nine crates above have no transitive dep on `r2arch`. The 13th CI
  target, x86_64-unknown-openbsd, has no std installed locally, so it
  cannot be checked here at all — correctly `allow_failure` in CI.)
  Full log: `target/scratch-ab-round10/ci-check.log`. Checks ran on
  the clean tree at bc6e203.
- Full-workspace cross check still fails ONLY on capstone-sys:
  `cargo check --locked --offline --workspace --target
  aarch64-unknown-linux-gnu` exits 101 with exactly one error:
  `failed to run custom build command for capstone-sys v0.18.0`,
  caused by cc-rs `failed to find tool "aarch64-linux-gnu-gcc"`.
  No other crate failed.
- `cross` still unusable: `cross check -p r2util --target
  aarch64-unknown-linux-gnu` exits 1 with `no container engine found`
  / `is docker or podman installed?`. `docker` and `podman` are both
  not installed on this VM (command not found).
- `ci.yml` re-validated as YAML (parses; 13 matrix targets as listed
  in the workflow). Action pins unchanged since round 11
  (actions/checkout@v7, dtolnay/rust-toolchain@master pinning
  1.100.1, Swatinem/rust-cache@v2, taiki-e/install-action@cross /
  @cargo-audit / @cargo-deny); toolchain and tool versions installed
  locally match the pins (cargo/cargo-deny 0.22.3/cargo-audit 0.23.0/
  hyperfine 2.0.0/cross 0.2.5).
- Still blocked (not this worker's to fix, do not ask about it): no
  remote exists, so no hosted CI run is possible until the user
  creates a GitHub repo and adds the remote.

## 4. Gates / tree state

- No Rust file was touched by this worker (only new
  `scripts/ab_round10.py` and this report), so no crate test run or
  clippy run applies to this worker's changes. Script validated with
  `py_compile` + `--smoke` + `--prepare` idempotency + load-guard
  test, all passing.
- `cargo fmt --check` currently exits 1: all 14 diffs are in ONE
  file, `crates/core/src/config.rs`, modified (uncommitted) by a
  sibling worker (parity stream's bin config group work). Not this
  worker's file or stream — left alone for its owner. Log:
  `target/scratch-ab-round10/fmt-check.log`.
- `git status` at end of this worker's run: `M crates/core/src/config.rs`
  (sibling), `?? scripts/ab_round10.py`, `?? docs/round12/` (this
  worker). Everything else clean. No commit made.

## 5. Handoff to the coordinator

1. Run the quiet A/B at the end of the round, after other workers
   have stopped building:
   `python3 scripts/ab_round10.py --run`
   (load guard refuses above 2.0; use `--force` only with cause).
   Then record the three raw JSONs in `docs/benchmarks.md` and check
   the delta: if current-tree arm32 `aaa` is still well above the
   round-10 quiet numbers, the recursive-expansion cost is real and
   the analysis stream owns it; if the two sides match within noise,
   the +41.6% was load noise and the item closes.
2. The round-10 worktree (`target/worktree-round10`, 399 MB including
   its target dir) can be removed after the A/B lands:
   `git worktree remove --force target/worktree-round10`
   (it is gitignored scratch, not part of the repo).
3. CI needs nothing this round. The only open CI item remains the
   user-side one: create a GitHub repo + remote so a hosted run can
   happen.
4. `cargo fmt --check` is red on sibling-owned
   `crates/core/src/config.rs` — the parity worker should run
   `cargo fmt` on it before the round closes.

## Appendix: exact text for docs/decisions.md (coordinator to append)

```
## Round 12 — benchmarks/CI (2026-12-03)

- A/B to isolate the round-10 recursive-expansion cost: PREPARED, not
  run. Script `scripts/ab_round10.py` (`--prepare` / `--run` /
  `--smoke`) measures `aaa` on all six fixtures with hyperfine 3
  runs / 1 warmup, both sides in one quiet window, alternating per
  fixture; raw JSONs to `docs/benchmarks/raw/` (`ab-round10-aaa.json`,
  `aaa-quiet-round10.json`, `aaa-quiet-round12.json`). Round-10 tree
  (1f5ac03) checked out to workspace-local worktree
  `target/worktree-round10`, release `r2` built (exit 0, 2m 54 s at
  `-j2`, TMPDIR in workspace), sanity run exits 0. No measurement
  was taken: siblings were building all round (load 3.07 at the
  guard test) and `--run` refuses above load 2.0 unless `--force`.
  Coordinator command for the quiet window:
  `python3 scripts/ab_round10.py --run` (~8-9 min). Smoke test
  (`--smoke`, single run, arm64 libgame) passes; its numbers
  (5,688 ms / 4,299 ms vs quiet 1,466 ms) are load noise, not
  recorded. Two script fixes from smoke-testing: hyperfine `stddev`
  is null for a single run, and hyperfine is resolved from
  `~/.cargo/bin` when not on PATH.
- Harness: `scripts/e2e_bench.py` / `scripts/compare_bench.py`
  py_compile clean, no breakage (both use workspace scratch, read
  only hyperfine `mean`); `scripts/bench.sh` fine as-is. No full
  harness run this round (would have been a measurement under load).
- CI re-verified locally, no workflow change: `cargo deny check`
  exit 0 (0.22.3, all four checks ok); `cargo audit` exit 0
  (0.23.0, 0 vulnerabilities across 128 locked crates, 1 allowed
  yanked warning for pin-project-lite 0.2.18). Capstone-free crates
  (`r2util r2io r2hash r2search r2crypto r2debug r2esil r2ghidra
  r2symbolic`) `cargo check` PASS on all 12 targets with installed
  std; full-workspace cross check on aarch64-unknown-linux-gnu
  exits 101 with exactly one error, capstone-sys missing
  `aarch64-linux-gnu-gcc`; `cross` still unusable (no container
  engine; docker/podman not installed). Still blocked: no remote
  exists, so no hosted run is possible until the user creates a
  GitHub repo and adds the remote.
- Note: `cargo fmt --check` is red on sibling-owned
  `crates/core/src/config.rs` (14 diffs, uncommitted parity work);
  no Rust file was touched by this worker.
```

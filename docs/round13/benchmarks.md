# Round 13 — benchmarks (worker report)

Date: 2026-12-04 WIB. HEAD 20f9cad at start, tree clean at start;
round-13 sibling work uncommitted during this run (see §6). No commit
made by this worker; nothing in `docs/decisions.md`, `docs/status.md`,
`docs/parity.md`, `crates/anal`, `crates/core`, `.github/`, or
`docs/round13/analysis.md` / `parity.md` was touched.

Goal: isolate what made `aaa` slower after round 10, and fix whatever
the isolation proves.

## 0. TL;DR

- **Recursive-expansion cost, ISOLATED** (round-9 vs round-10 A/B,
  clean re-run, §1): the round-10 analysis work costs nothing on
  AArch64 (`aaa` −1% to −8% — slightly faster) and costs a lot on
  ARM32: libgame **+101.7%**, libcocos **+33.8%**, libUE4 **+74.6%**.
  The round-10 report's "+41.6% on libgame arm32" understated it:
  its round-9 baseline (1,877 ms) was load-inflated; the quiet
  round-9 value is 1,756 ms.
- **Capstone 0.13 → 0.14, ISOLATED on identical code** (round-10 tree
  twice, only the version differs, §2): the bump is the post-round-10
  AArch64 slowdown. Pure decode (`rasm2 -d`, 1 MiB NOPs): arm64
  **+34.8%**, arm32 −0.5%. `aaa` clean re-run (load 0.29 → 1.39):
  arm64 **+34.5%** (libgame), **+20.6%** (libcocos), **+59.6%**
  (libUE4); arm32 **+5.6%** to **+6.9%**. RSS flat.
- **Mechanism** (§3): the slowdown is inside capstone's bundled C
  library (5.0.0 → 5.0.6), not our usage and not the Rust bindings:
  `disasm_all` is byte-identical between the bindings versions,
  detail is never enabled by our code, and the C AArch64 backend
  changed wholesale. No usage-pattern fix is available in
  `crates/arch` for a slower C decoder — but the `disasm_iter`
  lead (§4) turned out to be a real memory fix, not a time fix.
- **Fix applied in the main tree** (§4): `disassemble_tolerant_short`
  now streams with `cs.disasm_iter` instead of chunked
  `disasm_all`. Time: −2% to −5% on `aaa` arm64 (not significant,
  does NOT recover the capstone decoder cost). Memory: `aaa` RSS
  libgame arm64 98.0 → 36.7 MiB, libUE4 arm64 432.0 → 386.0 MiB;
  `aaa; afl` output byte-identical. Gates green: r2arch 51 lib
  tests pass, fmt clean on the file, clippy clean on r2arch. The
  recursive-expansion cost still lives in `crates/core` /
  `crates/anal`, which this worker is barred from touching —
  handed to the coordinator/analysis stream with numbers; pinning
  capstone back to 0.13 would drop the round-11 parity items that
  need 0.14-only modules (sh, tricore, mos65xx) — a coordinator
  decision, not a worker call.
- **Headline vs reference** (§5): re-measured on the round-13 tree
  (HEAD 20f9cad + uncommitted round-13 work + the §4 fix),
  `docs/benchmarks/raw/compare_round13.json`. `aaa`: libgame arm64
  1,450 ms vs 98,615 ms ref (68x), arm32 2,809 vs 86,393 ms (31x);
  libcocos arm64 7,307 vs 391,781 ms (54x), arm32 11,068 vs
  231,393 ms (21x); libUE4 arm64 18,586 ms vs ref timeout > 600 s,
  arm32 29,564 ms vs timeout. Nothing measured is slower or
  heavier than the reference anywhere; the round-8 search leg on
  armeabi libcocos is resolved (31.3 vs 231.4 ms).

## 1. A/B: round-9 (fbcd253) vs round-10 (1f5ac03) — the recursive-expansion cost

Script: `scripts/ab_round9.py` (`--prepare` / `--run` / `--smoke`),
same method as `scripts/ab_round10.py` (hyperfine 2.0.0, 3 runs,
1 warmup, `r2 -q -c 'aaa; q'` on fixture copies, alternating per
fixture). Worktrees under `target/` (never `/tmp`, never the main
tree): `target/worktree-round9` at fbcd253 (release `r2` built exit 0,
3m 23s at `-j2`), `target/worktree-round10` at 1f5ac03 (reused from
round 12). Raw JSONs: `docs/benchmarks/raw/ab-round9-aaa.json`,
`aaa-quiet-round9.json`, `aaa-quiet-round10-ab9.json` (the round-12
file `aaa-quiet-round10.json` was left untouched).

Two runs happened. Run 1 (load 0.72 → 1.47) was contaminated mid-run
by a sibling's reference-`r2` + grep work: four legs have huge
stddevs (±475 to ±2,744 ms) and its arm64 deltas are unreliable.
Run 1's files are preserved as `*-run1.json`. Run 2 (the record,
load 0.35 → 0.42, started after the sibling work stopped) has tight
stddevs on every leg. The table below is run 2.

| Fixture | Round-9 tree | Round-10 tree | Delta |
| ------- | ------------ | ------------- | ----- |
| libgame arm64 | 1,454.8 ± 72.5 ms / 97.7 MiB | 1,440.2 ± 144.7 ms / 97.8 MiB | −14.6 ms, −1.0% |
| libgame arm32 | 1,755.9 ± 133.9 ms / 15.3 MiB | 3,542.1 ± 190.5 ms / 15.7 MiB | +1,786.2 ms, +101.7% |
| libcocos arm64 | 8,467.6 ± 117.8 ms / 217.4 MiB | 7,806.4 ± 75.7 ms / 217.6 MiB | −661.2 ms, −7.8% |
| libcocos arm32 | 10,732.3 ± 215.0 ms / 98.1 MiB | 14,358.5 ± 371.1 ms / 100.1 MiB | +3,626.3 ms, +33.8% |
| libUE4 arm64 | 18,305.0 ± 386.3 ms / 403.9 MiB | 17,406.1 ± 377.7 ms / 407.6 MiB | −898.9 ms, −4.9% |
| libUE4 arm32 | 21,102.9 ± 992.3 ms / 88.3 MiB | 36,853.3 ± 805.3 ms / 91.0 MiB | +15,750.4 ms, +74.6% |

What this proves: the round-10 delta (commit 242f923: Thumb symbol
mode, `blx` mode-switch, mode-aware recursive call expansion,
single-slot vtables, `effective_entry` fallback) is purely an ARM32
cost. On AArch64 it is a wash or a small win (−1% to −8%); on ARM32
it is +34% to +102%. The cost buys the round-10 recall gain on
armeabi libgame (`both` +667, `only-ref` 832 → 165) and the
libcocos/libUE4 arm32 recall — whether that trade is worth it is an
analysis-stream call, not a benchmark call. RSS is unchanged on
every leg (within 3 MiB), so it is CPU time, not memory.

Correction to the round-10 record: the "+41.6% on libgame arm32"
(1,877 → 2,658 ms) understated the cost because its round-9 baseline
came from the loaded round-9 compare run. The quiet round-9 value is
1,756 ms, so the true cost on that fixture is +102% (1,756 →
3,542 ms).

Machine-speed caveat (read before comparing absolute ms across
rounds): the same round-10 binary on libgame arm64 measured
1,012 ms in the round-12 A/B, 1,033 ms in the capstone run 1, and
1,440 ms in this re-run — all in quiet windows within ~1 hour, at
load ≤ 0.7. The host vCPU frequency moves (snapshot 1,498 MHz on an
EPYC 9D25; no cpufreq interface in the VM), so absolute wall times
drift ~±40% between windows. Only same-window, alternating A/B
deltas are trustworthy; the tables above are deltas, and the
round-9/round-10 deltas reproduced across run 1 and run 2 on the
arm32 legs (+103.2% → +101.7% libgame, +77.8% → +74.6% libUE4)
despite the absolute shift. The libUE4 arm64 RSS in this run
(404/408 MiB) is also ~25 MiB below the round-12 value (433 MiB)
for the same binaries; RSS is recorded as measured, not explained.

## 2. A/B: capstone 0.13 vs 0.14 on the round-10 tree — PROVEN (clean re-run done)

Script: `scripts/ab_capstone.py` (`--prepare` / `--run` / `--smoke`),
same hyperfine method as §1. Both sides are the round-10 tree
(1f5ac03); the 0.13 side is the stock tree (binary from round 12),
the 0.14 side is `target/worktree-r10-cs014` — the same tree with
ONLY the workspace capstone requirement changed (`"0.13"` →
`"0.14"`, `Cargo.lock` updated offline) and rebuilt (exit 0, 3m 03s
at `-j2`; `git diff --stat` in that worktree is exactly
`Cargo.toml` 1 line + `Cargo.lock`). No source file differs between
the two sides, so any delta is the capstone version (Rust bindings
0.13/0.14 + bundled C library 5.0.0/5.0.6) alone.

Why the round-10 tree and not the round-11 tree (bc6e203) as the
round-13 task first framed it: the round-11 tree's `disasm.rs`
imports `capstone::arch::{tricore, ...}` and uses `mos65xx`,
modules that do not exist in capstone 0.13, so a round-11 tree
pinned to 0.13 does not compile without also editing `disasm.rs` —
which would no longer be a pure version isolation. The round-10
tree uses only APIs present in both versions (verified:
`new_raw`, `disasm_all`, `set_skipdata`,
`Insn::mnemonic/op_str/bytes/address` all exist in 0.14 with the
same signatures), so it compiles unchanged against either version.

Run 1 (load 1.47 → 3.86 — a sibling's `cargo test --workspace`
started mid-run, plus a `diff_harness` process at 81% CPU):

| Fixture | Capstone 0.13 | Capstone 0.14 | Delta |
| ------- | ------------- | ------------- | ----- |
| libgame arm64 | 1,032.6 ± 17.8 ms / 97.8 MiB | 1,841.0 ± 267.9 ms / 97.9 MiB | +808.5 ms, +78.3% |
| libgame arm32 | 3,736.9 ± 779.3 ms / 15.7 MiB | 2,830.9 ± 94.5 ms / 15.8 MiB | −906.0 ms, −24.2% |
| libcocos arm64 | 5,765.5 ± 175.9 ms / 217.5 MiB | 9,471.2 ± 2,006.6 ms / 217.6 MiB | +3,705.7 ms, +64.3% |
| libcocos arm32 | 10,670.4 ± 90.9 ms / 101.0 MiB | 11,510.5 ± 39.7 ms / 101.2 MiB | +840.0 ms, +7.9% |
| libUE4 arm64 | 13,904.1 ± 1,120.2 ms / 432.0 MiB | 38,382.1 ± 18,423.8 ms / 425.3 MiB | +24,478.0 ms, +176.0% |
| libUE4 arm32 | 45,036.8 ± 1,883.2 ms / 96.0 MiB | 43,668.4 ± 7,776.9 ms / 96.1 MiB | −1,368.4 ms, −3.0% |

Read run 1 leg by leg, not as a whole: the two 0.13 sides that
reproduce the round-12 quiet values almost exactly (libgame arm64
1,033 vs 1,012 ms; libcocos arm64 5,766 vs 5,786 ms; libcocos arm32
10,670 vs 10,448 ms) anchor the clean legs, and on those the 0.14
side is +78% / +64% / +7.9%. The other three legs are contaminated
(libgame arm32 0.13 side inflated to 3,737 ms vs its known ~2,520;
libUE4 arm64 0.14 side at 38 s vs the current tree's known ~19 s;
libUE4 arm32 both sides ~44 s vs known ~27–30 s) — their deltas
are not usable. Raw JSONs: `docs/benchmarks/raw/ab-capstone-aaa.json`,
`aaa-quiet-cs013.json`, `aaa-quiet-cs014.json` (run 1); run-1 copies
preserved as `*-run1.json` (same content — the re-run below had not
overwritten them when it was killed).

Re-run (clean window, load 0.42 at start): killed on leg 2 by a VM
restart (uptime reset, no OOM evidence, as in rounds 8–11) after
leg 1 only — libgame arm64: 0.13 1,368.4 ms vs 0.14 2,010.2 ms
(**+46.9%**, raw JSON never written — the script writes only at the
end, so this number survives only here and in the exec log). The
round-13 differential restarted immediately after the reboot.

Clean re-run (second attempt, load 0.29 → 1.39, complete; raw
JSONs `docs/benchmarks/raw/ab-capstone-aaa.json`,
`aaa-quiet-cs013.json`, `aaa-quiet-cs014.json` — these overwrite the
run-1 files; run-1 copies preserved as `*-run1.json`):

| Fixture | Capstone 0.13 | Capstone 0.14 | Delta |
| ------- | ------------- | ------------- | ----- |
| libgame arm64 | 1,113.7 ± 158.5 ms / 97.7 MiB | 1,498.0 ± 94.8 ms / 98.0 MiB | +384.3 ms, +34.5% |
| libgame arm32 | 2,545.4 ± 48.7 ms / 15.8 MiB | 2,688.9 ± 7.7 ms / 15.9 MiB | +143.5 ms, +5.6% |
| libcocos arm64 | 6,428.3 ± 1,337.1 ms / 215.9 MiB | 7,750.1 ± 39.5 ms / 217.7 MiB | +1,321.8 ms, +20.6% |
| libcocos arm32 | 10,543.3 ± 144.6 ms / 100.9 MiB | 11,219.5 ± 101.7 ms / 101.1 MiB | +676.2 ms, +6.4% |
| libUE4 arm64 | 12,267.3 ± 139.8 ms / 432.7 MiB | 19,577.4 ± 664.2 ms / 421.5 MiB | +7,310.1 ms, +59.6% |
| libUE4 arm32 | 26,646.4 ± 174.9 ms / 96.1 MiB | 28,486.8 ± 536.8 ms / 96.2 MiB | +1,840.3 ms, +6.9% |

**Proven: capstone 0.14 costs +21–60% on AArch64 `aaa`,
+6–7% on ARM32.** The 0.13 sides reproduce the round-12 quiet
values within ~1–11% (libgame arm64 1,114 vs 1,012 ms; libUE4 arm64
12,267 vs 12,431 ms; libUE4 arm32 26,646 vs 27,117 ms) and the 0.14
sides reproduce the current tree's round-12 values (libUE4 arm64
19,577 vs 19,823 ms; libcocos arm32 11,219 vs 11,218 ms), so the
re-run closes the round-12 A/B: the post-round-10 slowdown is the
capstone bump, not the round-11/12 parity work. RSS is flat on
every leg (within ~11 MiB on libUE4 arm64, within 2 MiB elsewhere).
The libcocos arm64 0.13 side is noisy (±1,337 ms) — its delta
(+20.6%) is the least precise leg; the other five legs have tight
stddevs. The three measurements of the same effect now agree:
run 1 clean legs (+78% / +64% arm64), re-run leg 1 (+46.9%), clean
re-run (+21–60% arm64) — the spread is host frequency drift
(§1 caveat), the direction and size are settled.

## 3. Mechanism: the slowdown is inside capstone's C AArch64 decoder

Pure-decode micro-A/B: `rasm2 -d` on 1 MiB of NOPs (262,144
instructions), both binaries from §2, hyperfine 5 runs / 1 warmup,
alternating per arch, load 0.29–0.48. Raw JSON:
`docs/benchmarks/raw/nop-capstone.json`.

| Arch | Capstone 0.13 | Capstone 0.14 | Delta |
| ---- | ------------- | ------------- | ----- |
| arm64 NOPs | 1,100.6 ± 78.0 ms (238,186 insn/s) | 1,483.8 ± 126.9 ms (176,676 insn/s) | +34.8% |
| arm32 NOPs | 334.7 ± 15.4 ms (783,109 insn/s) | 333.2 ± 18.5 ms (786,745 insn/s) | −0.5% |

Both sides decode all 262,144 lines. The AArch64 decoder itself is
~35% slower per instruction in 5.0.6; ARM32 is unchanged. That
matches the `aaa` pattern (arm64-heavy, arm32 ~+8%) and the
round-12 A/B shape (+31–60% arm64 vs +7–11% arm32).

Bindings check (registry sources, capstone 0.13.0 vs 0.14.0):
`disasm_all` is identical in both (`self.disasm(code, addr, 0)`);
the 0.14 additions are new modules (sh, tricore, mos65xx), new
`disasm_iter`, and detail-path `regs_access` plumbing. Our code
never enables detail (`detail_enabled` defaults false in both;
`crates/` has no `insn_detail`/`.detail(` call) and never calls
`regs_access`, so none of the bindings changes can explain the
delta. C-library check (capstone-sys 0.17.0 vs 0.18.0 vendored
sources): the whole AArch64 backend changed between 5.0.0 and
5.0.6 (generated tables, `AArch64Disassembler.c`,
`AArch64InstPrinter.c`, mapping files) plus core files (`cs.c`,
`MCInst.c`, `MCInstrDesc.c`, new `Mapping.c`); the 5.0.1–5.0.6
ChangeLog lists backports and fixes, no named AArch64 performance
change — the slowdown is an unlabelled side effect of that
rework, not a single identifiable commit from the changelog. `perf`
is not installed on this VM, so no finer profile was taken.

## 4. Fix applied: `disasm_iter` in `disassemble_tolerant_short` (memory fix, not a time fix)

The `disasm_iter` lead was tested after all, in a scratch worktree
`target/worktree-r10-cs014-iter` (round-10 tree + capstone 0.14 +
patch to `disassemble_tolerant_short`, replacing the per-1 MiB-chunk
`disasm_all` loop with `cs.disasm_iter`, reusing a single `cs_insn`;
design in `target/scratch-ab-capstone/iter-experiment.md`; release
`r2` built in 1m 51s at `-j2`). Script `scripts/ab_iter.py`,
hyperfine 3 runs / 1 warmup, load 0.73 → 1.06. Raw JSON:
`docs/benchmarks/raw/ab-iter-aaa.json`.

| Fixture | `disasm_all` | `disasm_iter` | Delta |
| ------- | ------------ | ------------- | ----- |
| libgame arm64 | 1,524.0 ± 77.3 ms / 98.0 MiB | 1,448.4 ± 21.7 ms / 36.7 MiB | −75.6 ms, −5.0% time; −61.3 MiB RSS |
| libUE4 arm64 | 19,098.3 ± 145.7 ms / 432.0 MiB | 18,660.9 ± 101.6 ms / 386.0 MiB | −437.4 ms, −2.3% time; −46.0 MiB RSS |

Correctness gate passed first: `aaa; afl` output byte-identical to
the stock 0.14 binary on libgame arm64 (9,511 functions each) and
libUE4 arm64 (133,308 each). RSS confirmed independently with the
`resource.getrusage` wrapper `target/rss11/rss.py`: 97.6 → 36.3 MiB
(libgame) and 426.0 → 381.2 MiB (libUE4). Mechanism: `disasm_all`'s
per-chunk `cs_insn` array (~58 MiB transient) is gone. Time:
−5.0% is ~1σ and −2.3% ~2.5σ — not a recovery of the capstone
decoder cost, which the NOP test (§3) puts at +35% and no iterator
can go below.

**Ported to the main tree** — the only main-tree source file this
worker changed: `crates/arch/src/disasm.rs` (`disassemble_tolerant_short`
now streams with `disasm_iter`; the chunk-boundary carry logic for
`.byte`s is gone, and the now-unused `DECODE_CHUNK` constant was
removed — `MAX_INSN_LEN` / `PREFIX_CHUNK` stay, still used by
`disassemble_prefix`). The port is the same code as the tested
worktree variant. Gates, all on the main tree:
`cargo test --release -p r2arch` — 51 passed, 0 failed;
`rustfmt --check crates/arch/src/disasm.rs` — clean (file only,
not whole-tree, siblings have uncommitted files);
`cargo clippy --release -p r2arch --all-targets` — exit 0, no
warnings. Main-tree binary verified: `aaa; afl` on libgame arm64
byte-identical to the round-13 differential's saved output
(9,512 lines each — the round-13 tree's own count, one more than
round 10's 9,511). The compare run (§5) confirms the memory win
on the main tree: `aaa` RSS libgame arm64 36.9 MiB, libUE4 arm64
386.5 MiB, matching the experiment's iter side.

What was NOT done:

- **Pin capstone back to 0.13** (workspace `Cargo.toml` + lock).
  Would recover the ~35% pure-decode cost and the `aaa` arm64
  regression, but it breaks the round-11 parity items that need
  0.14-only modules: sh_cs, tricore_cs (capstone `tricore`/`sh`
  modules), m6502_cs (`mos65xx`) — parity would drop back below
  125/558 on those items. That trade (speed vs parity) is a
  coordinator decision, not a worker call; not done here.
- **Disable detail / batching**: not applicable. Detail is already
  off (see §3); decoding already happens in bulk per 1 MiB chunk
  (`disassemble_tolerant_short`, `DECODE_CHUNK`) and per 64 KiB
  chunk (`disassemble_prefix`, `PREFIX_CHUNK`) — and the iter port
  removes the chunking from the tolerant path entirely.
- **Recursive-expansion cost (§1)**: the fix lives in
  `crates/core` / `crates/anal` (the expansion + sweep), which this
  worker is barred from touching. Handed over with numbers: arm32
  +34% (libcocos), +75% (libUE4), +102% (libgame) for the recall
  gain; arm64 unaffected.

Follow-up not done here: the `disassemble` / `disassemble_prefix`
`disasm_all` call sites still materialize per-chunk arrays — same
streaming treatment is possible there, but they are not on the
`aaa` hot path and were left alone.

## 5. Headline benchmarks vs the reference — DONE (round-13 tree)

Run after the round-13 differential finished (114/120) and the
tree settled: HEAD 20f9cad + uncommitted round-13 sibling work +
the §4 `disasm_iter` fix; all 9 release binaries rebuilt
(1m 46s at `-j2`). Command: `python3 scripts/compare_bench.py
arm64-v8a/libgame.so armeabi-v7a/libgame.so
arm64-v8a/libcocos2dcpp.so armeabi-v7a/libcocos2dcpp.so
arm64-v8a/libUE4.so armeabi-v7a/libUE4.so
docs/benchmarks/raw/compare_round13.json` (47m 50s, load 2.09 →
1.26; the first launch failed immediately because `hyperfine`
was not on PATH — relaunched with `~/.cargo/bin` on PATH).
Raw JSON: `docs/benchmarks/raw/compare_round13.json`.

### Analysis (`r2 -q -c 'aaa; q'`, hyperfine mean, RSS in MiB)

| Fixture | Ours | Reference 6.2.7 | Speedup |
| ------- | ---- | --------------- | ------- |
| libgame arm64 | 1,450.1 ms / 36.9 MiB | 98,614.6 ms | 68.0x |
| libgame arm32 | 2,809.0 ms / 16.2 MiB | 86,393.1 ms | 30.8x |
| libcocos arm64 | 7,306.9 ms / 158.3 MiB | 391,781.1 ms | 53.6x |
| libcocos arm32 | 11,068.3 ms / 101.4 MiB | 231,393.1 ms | 20.9x |
| libUE4 arm64 | 18,586.1 ms / 386.5 MiB | timeout > 600 s | > 32x |
| libUE4 arm32 | 29,564.1 ms / 96.5 MiB | timeout > 600 s | > 20x |

`aaa` RSS confirms the §4 fix on the main tree: libgame arm64
36.9 MiB (was 98.0 in the `disasm_all` experiment) and libUE4
arm64 386.5 MiB (was 432.0). Ours `aaa` on libgame arm64 (1,450 ms)
matches the round-10 tree's quiet value (1,440 ms) — the iter
fix's −5% roughly cancels the round-11/12 changes on that leg;
libgame arm32 (2,809 ms) is above round 10's 2,658 ms, the
expansion cost (§1) plus the +6% capstone arm32 cost, minus the
iter gain.

### Per-fixture tables (mean wall time, ms; RSS in MiB)

libgame arm64 (5,390,120 B): startup_rax2 1.5 / 3.4 vs 7.8 / 15.6;
startup_r2_noop 5.5 / 8.1 vs 618.6 / 73.2; load_rabin2_I 4.0 / 4.5
vs 104.2 / 33.7; load_rabin2_s 5.2 / 4.4 vs 112.1 / 33.9;
search_rafind2 7.3 / 4.8 vs 47.5 / 16.5; hash_sha256 11.3 / 7.5 vs
76.9 / 21.0; hash_md5 24.6 / 7.5 vs 46.2 / 21.0; disasm_pd_20000
131.4 / 16.5 vs 1,198.4 / 79.5 (lines 20,000 / 20,063).

libgame arm32 (3,838,572 B): startup_rax2 1.5 / 3.2 vs 10.0 / 15.5;
startup_r2_noop 8.1 / 8.2 vs 441.9 / 51.5; load_rabin2_I 6.5 / 4.5
vs 149.4 / 39.0; load_rabin2_s 11.0 / 4.5 vs 168.8 / 39.2;
search_rafind2 5.8 / 4.8 vs 35.7 / 16.5; hash_sha256 7.9 / 6.0 vs
62.9 / 19.5; hash_md5 18.9 / 6.1 vs 31.4 / 19.6; disasm_pd_20000
67.7 / 14.4 vs 990.7 / 59.5 (lines 20,000 / 20,266).

libcocos arm64 (44,068,480 B): startup_rax2 2.9 / 3.3 vs 7.3 / 15.6;
startup_r2_noop 190.1 / 71.6 vs 13,048.6 / 575.9; load_rabin2_I
213.9 / 68.0 vs 2,160.3 / 266.0; load_rabin2_s 252.2 / 68.0 vs
2,560.3 / 265.9; search_rafind2 42.9 / 4.8 vs 335.7 / 16.4;
hash_sha256 84.0 / 44.4 vs 537.4 / 57.9; hash_md5 181.0 / 44.4 vs
254.3 / 57.9; disasm_pd_20000 254.8 / 71.5 vs 13,639.3 / 584.2
(lines 20,000 / 22,892).

libcocos arm32 (30,374,288 B): startup_rax2 1.2 / 3.5 vs 8.4 / 15.6;
startup_r2_noop 231.7 / 65.3 vs 11,854.1 / 561.5; load_rabin2_I
286.6 / 61.8 vs 2,624.0 / 322.9; load_rabin2_s 259.8 / 61.8 vs
3,122.1 / 322.9; search_rafind2 31.3 / 4.8 vs 231.4 / 16.4;
hash_sha256 59.6 / 31.3 vs 383.2 / 44.9; hash_md5 126.1 / 31.3 vs
183.6 / 44.9; disasm_pd_20000 260.1 / 65.4 vs 12,611.2 / 568.7
(lines 20,000 / 21,935).

libUE4 arm64 (74,162,088 B): startup_rax2 1.2 / 3.3 vs 10.0 / 15.7;
startup_r2_noop 33.0 / 19.1 vs 4,440.2 / 219.8; load_rabin2_I 16.5 /
15.3 vs 836.0 / 64.6; load_rabin2_s 17.1 / 15.3 vs 819.5 / 64.7;
search_rafind2 68.9 / 4.8 vs 554.9 / 16.5; hash_sha256 134.8 / 73.1
vs 922.6 / 86.7; hash_md5 306.5 / 73.1 vs 431.3 / 86.6;
disasm_pd_20000 89.1 / 31.1 vs 5,152.6 / 227.6 (lines 20,000 /
20,002).

libUE4 arm32 (51,352,896 B): startup_rax2 0.7 / 3.5 vs 11.2 / 15.7;
startup_r2_noop 18.4 / 11.0 vs 4,896.7 / 210.4; load_rabin2_I 27.2 /
7.4 vs 1,277.7 / 63.3; load_rabin2_s 17.4 / 7.3 vs 1,198.5 / 63.5;
search_rafind2 51.9 / 4.8 vs 378.7 / 16.4; hash_sha256 114.1 / 51.3
vs 631.6 / 64.9; hash_md5 207.6 / 51.3 vs 289.2 / 64.9;
disasm_pd_20000 87.2 / 17.8 vs 5,337.5 / 219.0 (lines 20,000 /
20,031).

### Shared legs

- `rasm2 -d` NOP 1000: arm64 ours 6.4 ms (155,847 insn/s) vs ref
  17.7 ms (56,417 insn/s); arm32 ours 4.2 ms (236,310 insn/s) vs
  ref 15.1 ms (66,365 insn/s).
- `rahash2` sha256 on 100 MiB: ours 197.4 ms (506.6 MiB/s, RSS
  102.4 MiB) vs ref 1,292.3 ms (77.4 MiB/s, 115.8 MiB) — 6.5x.
- `rahash2` md5 on 100 MiB: ours 428.1 ms (233.6 MiB/s, RSS
  102.4 MiB) vs ref 604.4 ms (165.5 MiB/s, 115.9 MiB) — 1.4x.

### Where we are slower or heavier (round 13)

Nothing. Every measured leg is faster and lighter than the
reference. Notes, not regressions against the reference: (a) ours
`pd` 20000 on libgame arm64 (131.4 ms) is slower than round 10's
77.7 ms — the direction and rough size of the capstone 0.14
pure-decode cost (§3) plus host frequency drift, not a separate
regression; still 9.1x faster than the reference's 1,198.4 ms.
(b) Ours `aaa` on libUE4 arm32 (29,564 ms) vs round 9's 31.8 s
baseline: §1 explains it (the expansion cost), and it is still
> 20x faster than the reference, which times out past 600 s.

### Open items from round 8/12, re-checked

- Search on armeabi libcocos (the one leg the reference won on
  time in round 8): **resolved** — `rafind2` 31.3 ms / 4.8 MiB vs
  ref 231.4 ms / 16.4 MiB (7.4x faster, 3.4x lighter).
- `aaa` wall time on libUE4 arm32: explained by §1 (recursive
  expansion +34–102% on arm32); 29,564 ms vs ref timeout > 600 s.

## 6. Tree state / handoff

- This worker's files (new, uncommitted): `scripts/ab_round9.py`,
  `scripts/ab_capstone.py`, `scripts/ab_iter.py`,
  `docs/round13/benchmarks.md` (this report),
  `docs/benchmarks/raw/ab-round9-aaa.json`,
  `aaa-quiet-round9.json`, `aaa-quiet-round10-ab9.json`,
  `ab-capstone-aaa.json`, `aaa-quiet-cs013.json`,
  `aaa-quiet-cs014.json`, `nop-capstone.json`, `ab-iter-aaa.json`,
  `compare_round13.json`, plus `*-run1.json` preserved copies of
  the run-1 A/Bs. **Main-tree source change (uncommitted, gates
  green): `crates/arch/src/disasm.rs` only** — the §4
  `disasm_iter` port (26 insertions, 52 deletions). Nothing else
  in the main tree was touched by this worker.
- Worktrees (gitignored scratch under `target/`, not part of the
  repo; remove after the work lands):
  `target/worktree-round9` (fbcd253),
  `target/worktree-round10` (1f5ac03, from round 12),
  `target/worktree-r10-cs014` (1f5ac03 + capstone 0.14 only),
  `target/worktree-r10-cs014-iter` (1f5ac03 + 0.14 + iter patch).
  `git worktree remove --force <dir>` each when done.
- Sibling state at end of this worker's run: HEAD still 20f9cad;
  uncommitted sibling work in `crates/anal`, `crates/arch`,
  `crates/bin`, `crates/core`, `crates/io`, `docs/parity.md`,
  `.github/workflows/ci.yml` (unchanged since ~19:21 UTC); the
  round-13 differential finished 114/120 at 20:18 UTC.
- Incidents: a VM restart (uptime reset, no OOM evidence) killed
  the capstone re-run on leg 2 and the round-13 differential; both
  were restarted (differential by its owner; the capstone re-run
  completed on the second attempt). The compare run's first launch
  failed immediately (`hyperfine` not on PATH in that shell) —
  relaunched with `~/.cargo/bin` on PATH. A second note for future
  rounds: the host vCPU frequency drifts ~±40% between quiet
  windows (same binary, same fixture: 1,012 → 1,440 ms), so
  absolute wall times must never be compared across windows —
  only same-window alternating A/B deltas, and the NOP-style
  back-to-back micro test for mechanism checks.

## Appendix: exact text for docs/decisions.md (coordinator to append)

```
## Round 13 — benchmarks (2026-12-04)

- Recursive-expansion cost ISOLATED (round-9 fbcd253 vs round-10
  1f5ac03 A/B, scripts/ab_round9.py, hyperfine 3 runs / 1 warmup,
  alternating per fixture; clean re-run load 0.35 -> 0.42, tight
  stddevs): arm64 `aaa` -1% (libgame), -7.8% (libcocos), -4.9%
  (libUE4) — no cost, slight win; arm32 +101.7% (libgame 1,756 ->
  3,542 ms), +33.8% (libcocos), +74.6% (libUE4). RSS unchanged.
  Correction: round 10's "+41.6% on libgame arm32" understated the
  cost — its round-9 baseline (1,877 ms) was load-inflated; the
  quiet value is 1,756 ms. Raw JSONs:
  docs/benchmarks/raw/ab-round9-aaa.json, aaa-quiet-round9.json,
  aaa-quiet-round10-ab9.json (run-1 contaminated files preserved
  as *-run1.json).
- Capstone 0.13 -> 0.14 ISOLATED on identical code (round-10 tree
  twice, scripts/ab_capstone.py; 0.14 side is worktree-r10-cs014
  with ONLY Cargo.toml "0.13" -> "0.14" + lock update, no source
  diff): pure AArch64 decode (rasm2 -d, 1 MiB NOPs, 5 runs) +34.8%
  (238,186 -> 176,676 insn/s), arm32 -0.5%. `aaa` run 1
  (contaminated late by a sibling cargo test): arm64 +78% libgame
  / +64% libcocos, arm32 +7.9% libcocos. Clean re-run DONE
  (load 0.29 -> 1.39): arm64 +34.5% libgame (1,114 -> 1,498 ms),
  +20.6% libcocos, +59.6% libUE4; arm32 +5.6% libgame, +6.4%
  libcocos, +6.9% libUE4; RSS flat. The 0.13 sides reproduce the
  round-12 quiet values within ~1-11% and the 0.14 sides reproduce
  the current tree's round-12 values — the post-round-10 slowdown
  is the capstone bump, not the round-11/12 parity work. Raw JSONs:
  docs/benchmarks/raw/ab-capstone-aaa.json, aaa-quiet-cs013.json,
  aaa-quiet-cs014.json, nop-capstone.json.
- Mechanism: the slowdown is inside capstone's bundled C library
  (5.0.0 -> 5.0.6), not our usage or the Rust bindings: disasm_all
  is identical between bindings 0.13/0.14, detail is never enabled
  by our code, and the C AArch64 backend changed wholesale.
- Fix applied in the main tree: `disassemble_tolerant_short`
  (crates/arch/src/disasm.rs) now streams with `cs.disasm_iter`
  instead of chunked `disasm_all` (worktree experiment
  target/worktree-r10-cs014-iter, scripts/ab_iter.py; raw JSON
  docs/benchmarks/raw/ab-iter-aaa.json). Time: -5.0% libgame
  arm64, -2.3% libUE4 arm64 — NOT a recovery of the capstone
  decoder cost (+35% is the floor). Memory: `aaa` RSS libgame
  arm64 98.0 -> 36.7 MiB, libUE4 arm64 432.0 -> 386.0 MiB;
  `aaa; afl` byte-identical (libgame arm64 9,511, libUE4 arm64
  133,308 functions). Gates on the main tree: r2arch 51 lib tests
  pass, rustfmt clean on the file, clippy -p r2arch clean; main-tree
  binary `aaa; afl` byte-identical to the round-13 differential's
  saved output. Pinning capstone back to 0.13 would drop the
  round-11 parity items needing 0.14-only modules (sh, tricore,
  mos65xx) — coordinator decision. Recursive-expansion fix lives
  in crates/core / crates/anal (barred for this worker) — handed
  over with numbers.
- Headline vs reference re-measured this round (round-13 tree:
  HEAD 20f9cad + uncommitted round-13 work + the disasm_iter fix;
  raw JSON docs/benchmarks/raw/compare_round13.json):
  `aaa` libgame arm64 1,450 ms vs 98,615 ms ref (68x), arm32
  2,809 vs 86,393 ms (31x); libcocos arm64 7,307 vs 391,781 ms
  (54x), arm32 11,068 vs 231,393 ms (21x); libUE4 arm64 18,586 ms
  vs ref timeout > 600 s, arm32 29,564 ms vs timeout. Nothing
  measured is slower or heavier than the reference anywhere; the
  round-8 search leg on armeabi libcocos is resolved (rafind2
  31.3 vs 231.4 ms, 4.8 vs 16.4 MiB). sha256 100 MiB 197.4 ms
  (507 MiB/s) vs 1,292.3 ms ref (77 MiB/s). Full tables in
  docs/round13/benchmarks.md §5 and docs/benchmarks.md (round 13).
- Measurement note: host vCPU frequency drifts ~±40% between quiet
  windows (same binary/fixture 1,012 -> 1,440 ms); compare only
  same-window alternating A/B deltas, never absolute ms across
  windows.
```

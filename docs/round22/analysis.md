# Round 22 — analysis notes

Date: 2026-12-05 (02:18–~05:00 WIB). Worker: analysis. HEAD at start
`951cc26` (code `2848bc0`), parity 241/558, lib tests 428, fmt/clippy clean.
Differential round 21: 114/120 (GitHub run 47399642642), symdiff 5,366
(arm64 libgame 246 / armeabi libgame 570 / arm64 libcocos 1,361 /
armeabi libcocos 3,189).

## 1. What was done

The round's work is the refined `broken` model (lead (a)) plus the
below-start follow (lead (f), step 4), the ICOD gate fix, and the
frame-stack worklist refactor — all in `crates/anal/src/lib.rs`
(`arm_walk`, `walk_broken`, `BlockRec`/`BlockExit`/`BlockSucc`,
`arm_icod_gate`) and one doc-comment update in
`crates/core/src/core.rs` (`arm_icod_follow`). Nothing committed;
everything is in the working tree for the coordinator.

### 1a. Refined frame-machine `broken` (steps 1–3)

`last_ret` is NOT sticky: a mid-walk ENTER failure is overwritten by a
later non-inherit block exit (`walk_exit`, `fcn.c:1315`), and a block's
exit runs after all its successors, in defer order. The walk records
one `BlockRec` per scanned block (start, non-overlapped decoded ranges,
exit/successors in defer order) and `walk_broken` replays the
reference's frame machine over the block graph (Enter/Exit frame stack;
duplicate Enter → ERROR; unscanned address → approximated clean;
Exit overwrites `last_ret` only when non-inherit).

Verified against the reference on synthetic raw ARM functions
(`refdup.bin`, `refloop.bin` in `target/r2diff-ref22-iter/`):
duplicate-deferred target is CLEAN; a true back-edge loop rescued by a
ret-ending fall-through block is CLEAN; a loop whose back-edge is the
last successor's result is BROKEN. The round-21 strict test expectation
("any revisit = broken") was wrong.

Also landed in this step: unconditional `Jmp` ends the block and its
target is deferred (not jumped inline); mid-scan `seen`-hit no longer
breaks the scan — it sets `overlapped=true` and keeps decoding (the
reference's `overlapped` path), recording no more intervals but still
collecting calls/pool refs and the overlapped terminator's exit; `seen`
only holds addresses a decode succeeded at.

### 1b. Below-start follow (step 4)

`Jmp`/`Jcc` targets in `[base, stop_at)` — below the function start,
within the section — are now followed and decoded for calls/pool
refs/branches, but their intervals are NOT added to the walk's output
intervals (extents must stay ≥ start). Their `BlockRec`s ARE recorded,
so the simulation sees them. This recovers `fcn.00249dc4`'s two targets
(0x109df4, 0x1231e4): its walk now has 18 blocks, exactly the
reference's count, and records both pool refs.

### 1c. Frame-stack worklist refactor (found while chasing the 8 added)

The first measurement (ov22, §2) added 8 only-ours functions. Tracing
them showed three of their referrers were falsely clean in our model
while the reference's `af` on them fails. Root cause: our walk scanned
fall-throughs INLINE, but the reference defers BOTH successors of a
conditional branch and pops jump-first. The scan order decides which
ENTERs find a block already there. `fcn.002738b4` proved it: our walk
popped 0x273ae8 third (scanning it as a block); the reference's op log
(`log.level=6`) shows 0x273ae8 is never scanned — its final ENTER from
the 0x273900 block's jump fails and ends the walk with ERROR.

Fix: all three fall-through arms (conditional branch, conditional jump,
conditional return) now defer the fall-through on the worklist instead
of scanning it inline, pushing fall-through first so the jump pops
first. After the fix our pop order for `fcn.002738b4` matches the
reference's op log block for block (30/30, plus the expected duplicate
pop of 0x273ac8), and the walk flips to `broken=true`.

### 1d. ICOD gate: the plugin's RET is kind-specific

The 8th added target, 0xba768, starts with `popeq {r4, r5, r6, r7, r8,
pc}`. The reference's `af @0x2edfb8` SUCCEEDS (its walk returns END —
the "Failed to analyze basic block" log line fires spuriously because
`RET_END` is −4 < 0) and follows refs, but 0xba768 is never created:
the reference's data-type gate (`libr/anal/data.c:6`) takes
`R_ANAL_OP_TYPE_RET` only, and the ARM plugin classifies a conditional
pop-with-pc as `CRET` (`plugin_cs.c:5649`).

First fix attempt (reject every conditional RET) overcorrected: it
lost 0x266a50, which starts with `bxeq lr` — and the plugin's BX case
(`plugin_cs.c:5891`) types `bx lr` as RET with NO condition check
(`aoj @0x266a50` confirms type `ret`). The final rule mirrors the
plugin exactly: `bx lr` passes at any condition; pop-with-pc and
`mov pc, lr` pass only when unconditional; `ldr pc, [sp]` is MJMP,
never RET; PUSH passes at any condition (the plugin has no cc check
for PUSH). `arm_icod_gate` now does a full decode of the first
instruction for its mnemonic (the compact decode has none) and applies
that rule. Unit tests: `popeq` → None, `bxeq lr` → Some(4),
`bxne lr` → Some(4), `bx lr` → Some(4).

## 2. Measurements (local overlap runs only — GitHub Differential is the source of truth)

Baseline (ov22base, re-measured this round): symdiff 5,366 =
arm64 libgame 246 / armeabi libgame 570 / arm64 libcocos 1,361 /
armeabi libcocos 3,189.

After steps 1–3 + step 4 (ov22, before the §1c/§1d fixes):
armeabi libgame 570 → 564 (−6). The other three fixtures were
byte-identical (no change). All 8 missing ICOD targets recovered
(0x109df4, 0x1231e4, 0x123398, 0x146450, 0x239be8, 0x293618, 0xb5820,
0xe8528) plus 5 knock-on recoveries (0x1fff04, 0x241fcc, 0x741a4,
0xec26c, 0xec350) — 13 only-ref recovered — but 8 only-ours added
(0x126aa8, 0x17133c, 0x1d6668, 0x1d66a8, 0x1d68c4, 0x264400, 0xba768,
0xf282c) and 1 only-ours removed (0x1ccab0).

After the §1c/§1d fixes (ov22b): armeabi libgame 570 → **556 (−14)**;
the other three fixtures byte-identical to baseline. Total symdiff
5,366 → **5,352**. Detail vs baseline: only-ours 362 → 360, only-ref
208 → 196. Added only-ours are exactly the 2 aaa-order ones
(0x126aa8, 0x264400); removed only-ours: 0x173310, 0x174584, 0x1ccab0,
0x1da440 (their referrers' walks are now correctly broken, so the
follow no longer follows them — all wins, the reference doesn't have
them). Recovered only-ref: all 13 from ov22 (the 8 targets + the 5
knock-ons). One regression vs baseline: 0x266a50 became only-ref —
the first gate fix (reject every conditional RET) wrongly rejected
its `bxeq lr` start; the kind-specific gate (§1d, final rule) restores
it. See ov22c below.

After the final kind-specific gate (ov22c): armeabi libgame 570 →
**555 (−15)**; the other three fixtures byte-identical. Total symdiff
5,366 → **5,351**. Detail vs baseline: only-ours 362 → 360, only-ref
208 → 195. Added only-ours: exactly the 2 aaa-order ones (0x126aa8,
0x264400). Removed only-ours: 0x173310, 0x174584, 0x1ccab0, 0x1da440.
Recovered only-ref: all 13 (the 8 ICOD targets + the 5 knock-ons).
New only-ref: none — 0x266a50 is back.

### The 8 added, dissected

True referrers found by sweeping all our walks for the target pool
words (`crates/anal/examples/probe22d.rs`, deleted after use):

| added | referrer (ours) | reference `af` on referrer | verdict |
|---|---|---|---|
| 0xf282c | fcn.002738b4 (ARM) | fails (walk ERROR) | falsely clean — fixed by §1c |
| 0x17133c | fcn.001e9940 (ARM) | fails | falsely clean — fixed by §1c |
| 0x1d6668/0x1d66a8/0x1d68c4 | fcn.00171348 (ARM) | fails | falsely clean — fixed by §1c |
| 0xba768 | fcn.002edfb8 (Thumb) | succeeds, but gate rejects `popeq` | gate — fixed by §1d |
| 0x126aa8 | fcn.002256b4 (ARM, below-start load) | CREATES it | faithful in isolation; lost only by aaa order |
| 0x264400 | fcn.001442f0 (ARM, below-start load) | CREATES it | faithful in isolation; lost only by aaa order |

The last two are an aaa-order effect: the reference's isolated `af`
creates them, but in `aaa` the referrer's walk fails because a block it
needs is already claimed by an earlier-analyzed function. Our ICOD
follow is order-free (it runs as a fixpoint after all walks), so it
follows them. Matching that would need aaa-order simulation in the
follow — a round-23 lead, not attempted here.

## 3. Tests / checks

- `cargo test -p r2anal --lib`: 63 passed (was 61; net +2 — the two
  strict-model tests rewritten to the reference-verified expectations,
  plus `walk_loop_back_edge_as_last_successor_is_broken` and
  `walk_jump_back_edge_rescued_by_ret_is_clean`; gate tests added,
  including `bxeq lr` → pass and `popeq` → reject).
- `cargo test -p r2core --lib`: 58 passed, including the round-21 ICOD
  test — 0x76970 stays absent (its referrer's walk is still broken
  under the refined model).
- `cargo test --workspace --lib`: **428 passed, 0 failed** (anal 63,
  arch 59, bin 91, cli 0, core 58, crypto 38, debug 7, esil 10, ffi 4,
  ghidra 5, hash 18, io 34, search 19, shell 14, symbolic 8).
- `cargo fmt --check` (workspace) and `cargo clippy --workspace
  --all-targets`: clean, 0 warnings.
  (Mid-round, another worker's `crates/bin/src/parse.rs` edit was
  broken and blocked the workspace build for a while; it compiled
  again later — not my file, not touched.)

## 4. What did NOT move

- The other three fixtures (arm64 libgame, both libcocos) are
  byte-identical to baseline in every overlap run this round — the
  refined model and below-start follow only touch armeabi libgame so
  far. The libcocos `.plt` gap (1,575 only-ref on armeabi libcocos)
  and the `aac` dispatch region are untouched (leads (b)/(c)).
- `aaef` (43–46 `fcn.*`), vtable `std::__func` offset, and the
  aaa-order ICOD effect (§2) are untouched.
- The 2 faithful-but-order-lost adds (0x126aa8, 0x264400) remain in
  the ov22b measurement unless the aaa-order follow lands.

## 5. Leads for round 23 (in order)

1. **aaa-order ICOD follow**: simulate `aaa` order in the follow —
   a referrer's pool refs should only be followed if its walk would
   succeed with the blocks already claimed by earlier-analyzed
   functions. This is the remaining known source of only-ours from
   the follow (0x126aa8, 0x264400). Note the reference's
   `fcn_scan` bbget failure also SPLITs the containing block — the
   split is a no-op for coverage (union unchanged) but matters for
   which later ENTERs fail.
2. **libcocos `.plt`** (1,575 only-ref armeabi) and the `aac`
   dispatch region / 7 added ICOD extras from round 21 — still the
   biggest remaining gap by count.
3. `aaef` (43–46 full-only `fcn.*`); vtable `std::__func` offset.
4. The reference's `w.failed` is set ONLY on allocation failure, not
   on ENTER failure (`fcn.c` `walk_defer` comment: "the failure
   sticks" refers to allocation failure) — `fcn_walk` returns
   `failed ? ERROR : last_ret`, and ENTER failures only set
   `last_ret`. The simulation already models this correctly; record
   it here so the next round doesn't re-derive it.

## 6. Scratch / references

- Scratch: `target/r2diff-ref22-iter/` (`run_ours.py`,
  `after-base22/`, `ov22base/`, `after-r22/`, `ov22/`,
  `after-r22b/`, `ov22b/`, `text-lg.bin`, `probe-lg.so`,
  `refdup.bin`, `refloop.bin`, `ref2edfb8-debug.log`,
  `ref2738b4-debug.log`, `ref249dc4-debug.log`,
  `refloop*.log`).
- Reference source facts: `libr/anal/fcn.c` (`walk_defer` ~1252,
  `walk_exit` ~1315, `fcn_scan` bbget ~1428–1455, `fcn_walk` driver
  ~2747–2811); `libr/anal/data.c:6` (`r_anal_data_type`);
  `libr/arch/p/arm/plugin_cs.c:5550,5649` (POP-pc → RET iff cc==AL,
  else CRET; PUSH has no cc check); `libr/core/canal.c:498`
  (`r_anal_analyze_fcn_refs`).
- Pre-existing uncommitted changes NOT mine (other round-22 workers):
  `.github/workflows/differential.yml`, `crates/bin/src/parse.rs`,
  `crates/bin/src/types.rs`, `crates/cli/src/bin/rabin2.rs`,
  `crates/core/src/bin.rs`, `docs/parity.md`,
  `docs/benchmarks/raw/ab22-aaa.json`. Do not touch or commit.
- Temporary probe examples (`crates/anal/examples/probe22*.rs`) were
  deleted before finishing.

# Round 20 — analysis worker

Date: 2026-12-04. Start: HEAD `ad50c8e`, parity 237/558, differential
round 19 114/120 (GitHub run 47352342726), 403 lib tests, symdiff 5,395
(246 / 599 / 1,361 / 3,189 per game fixture).

## What landed

### 1. Tight measured function extents (ARM 32-bit only) — KEPT

- `crates/arch/src/insn.rs`: `pop`/`pop.w` → Ret when operands mention
  `pc`, else Pop; `push`/`push.w`/`pushq`/`pushl` → Push. `disasm.rs`
  `prologue_flags` strips a trailing `.w` before comparing, so
  `push.w {..., lr}` counts as a strong prologue. (The `pop.w`/`push.w`
  classifier fix from round 19, re-applied as its own item.)
- `crates/anal/src/lib.rs`: `arm_walk` now returns `ArmWalk` with
  `intervals` — the merged `[start, end)` ranges of every decoded
  instruction — plus `pool_refs` (literal-pool loads, see §2) and
  `block_starts` (see §3). `arm_expand_calls_full` is the new entry
  point; `arm_expand_calls` / `arm_branch_hint_targets` keep their
  old signatures.
- `crates/core/src/core.rs`: `Function.extents: Vec<(u64, u64)>`
  (`#[serde(skip)]`, so `aflj` is unchanged). `analyze_all` stores the
  walks' intervals on the functions (`store_walk_extents`), trims
  them at the next function start (`truncate_extents`, mirrors
  `r_anal_function_resize`), and the size tail uses the tight size
  (`min(max_end, next_addr) - addr`) when extents exist, falling back
  to the next-address estimate otherwise.
- Regression tests (all in `crates/anal` / `crates/arch`):
  `walk_measures_tight_extents_through_wide_return`,
  `walk_collects_literal_pool_refs`,
  `walk_collects_arm_literal_pool_refs`,
  `merge_intervals_joins_adjacent_only`,
  `icod_gate_passes_push_ret_prologue` (now asserts `Some(size)`),
  `walk_records_block_starts`, plus `push.w`/`pop.w` classifier tests.

Measured (single-fixture partial checks vs saved ref16 afl, `ov20.py`):

| fixture | symdiff r19 | symdiff now | size-agree r19 | size-agree now |
|---|---|---|---|---|
| arm64 libgame | 246 | 246 | 7,275/9,294 (78%) | 7,275/9,294 (78%) |
| armeabi libgame | 599 | 599 | 4,496/11,274 (40%) | 8,159/11,274 (72%) |
| arm64 libcocos | 1,361 | 1,361 | 59,929/72,079 (83%) | 59,929/72,079 (83%) |
| armeabi libcocos | 3,189 | 3,189 | 19,909/58,499 (34%) | 32,629/58,499 (56%) |

Total symdiff unchanged at 5,395 — tight extents change no function
address, only sizes. arm64 is untouched (this work is ARM-32 only).
The armeabi gains are the whole point: the loose next-address sizes
were the reason the reference's existing-function check could never
be reproduced from our side.

### 2. Literal-pool refs and the data-type gate — KEPT as library

- `crates/anal/src/lib.rs`: `arm_literal_pool_addr` implements the
  three literal-load encodings verified against fixture bytes (ARM
  `ldr Rt, [pc, #±imm12]`; Thumb 16-bit `ldr Rt, [pc, #imm8]`; Thumb-2
  `ldr.w Rt, [pc, #±imm12]`). `arm_walk` records `(load, pool)` pairs
  only when the instruction classifies as Load and the raw-word
  pattern matches. `arm_icod_gate` is a faithful port of the
  reference's `r_anal_data_type` (`libr/anal/data.c:6`): decodes one
  instruction in the mode the ranged hint at the target says, passes
  iff size > 2 AND type is PUSH, RET, or prelude; returns
  `Some(size)` on a pass. It also enforces the reference's codealign
  check (4 ARM / 2 Thumb) — a pool word with the Thumb bit set never
  passes.
- These stay in the tree as tested library surface even though the
  follow that consumed them was reverted (§3): they document the DATA
  mechanism and are the starting point for any future attempt.

### 3. Gated ICOD follow — TRIED FOUR WAYS, ALL NET-NEGATIVE, REVERTED

Round 19 left the gated ICOD follow at 599 → 668 (44 recovered, 113
added) and blamed the loose extents. With tight extents in place, four
containment rules were measured on armeabi libgame (baseline 599:
only-ours 355, only-ref 244):

| rule | symdiff | only-ours | only-ref | recovered | added |
|---|---|---|---|---|---|
| (a) full containment (block if target inside ANY function's extents) | 602 | 366 | 236 | 8 | 11 |
| (b) inner-only (block only inside the referrer's own extents) | 649 | 460 | 189 | 55 | 105 |
| (c) block-start (b + block if target is a block start inside another function) | 649 | 455 | 194 | 50 | 100 |
| (d) block-start + mid-interval (c + block if target is strictly mid-interval, i.e. target + gate size < interval end) | 612 | 393 | 219 | 25 | 38 |

None beats the 599 baseline, so the whole ICOD pass was reverted:
`arm_icod_follow` / `arm_icod_candidates` / `hint_mode_at` /
`expand_arm_calls_from` removed from `crates/core/src/core.rs`, the
stage call removed from `analyze_all`, and `expand_arm_calls_inner`
restored to its pre-round-20 shape. The revert was verified: all four
fixtures re-measure exactly the round-19 baseline symdiff, and the
size-agreement gains from §1 survive (they do not depend on the ICOD
pass).

Why the rules fail, measured:

- (a) is too strict: 39 of the 44 true targets are contained in
  another function (their containers run past them in our extents),
  so it recovers only 8.
- (b) recovers 55 but adds 105. The extras are overwhelmingly
  epilogue `pop {..., pc}` / mid-function `push` inside real
  functions.
- (c) barely moves (b): the block-start check blocks 681 candidates,
  but only ~10 of them would have been accepted — most would have
  failed the gate anyway. Our walk's block starts do not match the
  reference's blocks closely enough to be the discriminator.
- (d) removes 62 extras but also 20 of the 44 true targets. The
  "last instruction of the interval" test fails in our terms because
  our walks over-extend the tiny thunk containers: e.g. 0x16d488's
  container 0x16d484 is 4 bytes in the reference but 156 in our walk
  (our walk follows the `ldr`/`push`/branches past the thunk). The
  reference's own `af @0x16d484` alone also walks 156 bytes — the
  4-byte size in `aaa` is the *result* of the ICOD follow splitting
  0x16d488 out of it, not the pre-follow state. So "at container end"
  in the final ref afl is circular: it reflects which targets were
  followed, and cannot be used as a pre-follow rule.

Reference probes that pin the mechanism down (armeabi libgame,
single-`af`, `LD_LIBRARY_PATH=~/workspace/reference/install/lib`):

- `af @0x2f33e0` creates 0xb5820 (size 4, 1 block) and shrinks 0xb57fc
  40 → 36, in either order. `afb` shows 0xb57fc's block split at
  0xb5820. The debug log shows the scan *failed* ("Failed to analyze
  basic block at 0xb5820") yet the function is registered — via the
  error path (`__core_anal_fcn`: realsize > 0 → register anyway)
  after the slow-path takeover steals the tail block. Same for
  0xaf418 from `af @0x308980`.
- `af @0x30b200` alone does NOT create 0x76970, and the debug log has
  ZERO mentions of 0x76970 — the follow never runs at all (no scan
  attempt, no "Invalid ICOD" warning). Yet `axt @0x76970` shows the
  ICOD xref exists, `ao @0x76970` says `pop`, type `ret`, size 4, and
  the thumb-scan hints at/before 0x76970 are bits=32 (ARM) — so the
  gate *should* pass by every input we can observe. The reason the
  reference's follow does not run for 0x76970 is still unexplained:
  it is not the gate mode, not the hint map, not containment by
  0x76928 (`af @0x30b200` alone, with 0x76928 unanalyzed, also does
  not create it), and not the ref list (the xref is recorded). This
  is the open question for any future ICOD attempt — see §5.
- 0x76970 *is* a block start in its container (the last block of
  0x76928, `[0x76970, 0x76974)`), while 0xb5820 is mid-block in
  0xb57fc's single block. That motivated rule (c), which did not
  measure out — so the block-start distinction is real for these two
  cases but does not generalize to the 100 extras.

Reference source facts established this round (read-only,
`~/workspace/reference/radare2/`):

- `r_anal_data_type` (`libr/anal/data.c:6`): reads 64 bytes, decodes
  one op, passes iff size > 2 AND PUSH, RET, or `r_anal_is_prelude`.
- Gate mode = `r_core_arch_bits_at` (`libr/core/cio.c:347`): section
  bits if any, else the *ranged* hint at the target
  (`r_anal_hint_bits_at`, last hint ≤ addr). `r_anal_op`
  (`libr/anal/op.c`) applies the codealign check before decoding.
- `r_anal_function_contains` (`libr/anal/function.c:468`) is
  block-level, not `addr < fcn->addr + size`.
- `r_core_anal_fcn` (`libr/core/canal.c:2209-2240`): the
  "inner function" early return, and the resize of the containing
  function to end at the new start.
- `fcn_scan` bbget path (`libr/anal/fcn.c` ~1428), `bbget` (~573),
  `r_anal_block_op_starts_at` (`libr/anal/block.c:680`),
  `r_anal_block_split` (~318), `fcn_takeover_block_recursive`
  (~795): the takeover refuses a block another function *starts*
  at, which is the only C-level support found for the block-start
  hypothesis.
- `r_anal_analyze_fcn_refs` (`libr/core/canal.c:498`) follows ICOD
  refs at the end of each `af`; the ICOD xref is recorded by the
  LOAD case in `libr/anal/fcn.c:1930`.
- `thumb_scan` (`libr/anal/p/anal_thumb.c`) only detects mode switches
  via ARM/Thumb BLX immediates — it does not detect thunk tables.

## Verification (final state)

- `cargo test --workspace --lib`: 416 passed, 0 failed.
- `cargo fmt --check`: clean.
- `cargo clippy --workspace --all-targets`: 1 warning, all in a
  sibling's in-flight code (`crates/anal/src/lib.rs:448`,
  benchmarks worker's `FlowStream::decode_at` unwrap-after-`is_some`).
  My crates are warning-free. (The parity sibling's `parse.rs`
  warnings from earlier in the round are gone — fixed by them.)
- Nothing committed. Tree shared with siblings (parity, benchmarks,
  CI workers); their in-flight changes are untouched.

## Round-21 leads (in order)

1. **The 0x76970 question.** Find why the reference's ICOD follow
   never runs for 0x76970 although the xref exists, the gate inputs
   say pass, and no container blocks it. Until that is answered, any
   ICOD re-attempt is guessing. A useful probe: build a debug
   reference (or add an `e log.level=debug` trace) around
   `r_anal_analyze_fcn_refs` to print each ICOD ref's
   `r_anal_data_type` result — the current log is silent on the
   NULL (no-follow) path.
2. **libcocos `.plt` only-ref (1,575 of 1,620 on armeabi libcocos).**
   Round 18 tried seeding PLT stubs: net negative (only-ref 1,620 →
   97 but only-ours 1,544 → 4,418). The stubs come from the
   reference's `aac` sweep recursion, whose rule is still unsolved.
3. **`aac` stage, 142 libgame only-ref** (incl. the 0x1c332e dispatch
   region: mode-mixed Thumb `b` entries with ARM `bl`s).
4. **`aaef` emulation, 43–46 full-only `fcn.*`** (round 19).
5. **Vtable `std::__func` run-start offset** and the two untested
   `vtable_parse_at` differences (round 19).
6. **armeabi libUE4 flip** (1 case): cannot be measured locally (the
   reference `aaa` on libUE4 times out on this VM); only the GitHub
   Differential result can judge it.
7. **Do not retry:** ungated `aarr` (599 → 10,238), branch-target
   lookahead stop (arm64 libcocos 1,361 → 3,015), PLT seed
   (round 18), and the four ICOD containment rules above — all
   measured net-negative with the numbers in §3.

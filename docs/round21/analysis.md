# Round 21 — analysis worker

Date: 2026-12-05. Start: HEAD `450ce16`, parity 240/558, differential
round 20 114/120 (GitHub run 47375781946), 416 lib tests, symdiff 5,395
(246 / 599 / 1,361 / 3,189 per game fixture).

End state: symdiff **5,366** (246 / **570** / 1,361 / 3,189). The only
mover is armeabi libgame (−29). All other fixtures are byte-identical
to the round-20 baseline. Changes are UNCOMMITTED in the working tree
(coordinator integrates).

## What landed

### 1. The 0x76970 ICOD mystery — SOLVED

The round's main finding. The reference never follows 0x76970's ICOD
ref because the referrer `af @0x30b200` **fails analysis**, and the
reference only follows refs after a function analysis **completes**.

Mechanism, verified against reference source and live probes (armeabi
libgame):

- `r_anal_analyze_fcn_refs` (`libr/core/canal.c:498`) follows ICOD
  refs only after a function analysis completes; on the error path it
  follows refs only if `anal.brokenrefs` is true — config
  `anal.brokenrefs`, **default false** (`libr/core/cconfig.c:4205`).
- `af @0x30b200` fails: the debug log shows
  `r_anal_function_bb() fails at 0x30b212` — the back-edge from block 3
  jumps to the already-existing block 2 start, and `anal.recont`
  defaults to false (`cconfig.c:4180`). The function is still
  registered via the error path (realsize > 0) but its refs are never
  followed.
- **Proof:** `e anal.brokenrefs=true; af @0x30b200` DOES create
  `fcn.00076970` (size 4, 1 block). Default confirmed false via
  `e anal.brokenrefs`. Control: `af @0x308980` creates 0xaf418 with 0
  bb failures.
- `r_anal_data_type` (`libr/anal/data.c:6`): passes iff the
  first-instruction size > 2 AND PUSH, RET, or prelude. Gate mode comes
  from `r_core_arch_bits_at` (`libr/core/cio.c:347`): section bits
  first, else ranged hint at target. Verified `.text` carries **no
  section bits** (`iSj` shows bits=None), so gate mode = ranged hint at
  target. `ao @0x76970` = `pop {r3,r4,r5,r6,r7,pc}`, size 4, type
  `ret` — the gate would pass; the follow simply never runs.
- `r_anal_function_bb` failure (`libr/anal/fcn.c` ~1428–1455): `bbget`
  finds an existing block → if `!recont` → `last_ret = R_ANAL_RET_ERROR`.
  `walk_defer` (`fcn.c:1252`) has **no visited check** — successors are
  deferred unconditionally.
- The debug-log "failed function" set is **useless as a discriminator**:
  a full reference `aaa` debug run on armeabi libgame produced 54,471
  bb-fail lines and "Failed to analyze basic block" (`fcn.c:2957`,
  fires when the walk returns < 0) hit 11,489 of 11,518 ref functions
  (99.7%) — but `0x308980` (entry.init343, proven followed: it creates
  0xaf418) is in that set. Functions are analyzed multiple times during
  `aaa`; a later invocation can fail while the first succeeded. Only 29
  functions never logged a failure, all size 4 or 8 (jump stubs/thunks).
- Xref-recording finding: in a full reference `aaa` session, **all 44
  recovered targets have xrefs (53 lines), NONE of the 113 added targets
  have ANY xref** (`axt` empty for all 113). Stage probe: after `aa`,
  `axt @0x76970` is empty AND `0x30b200` is not even a function yet;
  after `aac`, the ICOD xref exists (`fcn.0030b200 0x30b262 [ICOD:--x]`)
  and 0x30b200 is a function — but by the end of full `aaa` the xref is
  gone (deleted by a later stage, likely `aaef` re-analysis). So
  0x30b200 is analyzed only in `aac`; the follow outcome depends on
  referrer brokenness at analysis time.

### 2. The `broken` walk flag — KEPT (strict approximation)

`crates/anal/src/lib.rs`: `ArmWalk.broken: bool` — set when the walk
revisits decoded code: duplicate work-item pop (`!walked.insert`),
Jcc/Jmp target already in `walked`, linear scan hitting a `seen`
address. Doc comment explains the reference mechanism. 3 new tests:
`walk_marks_loop_back_edge_broken`,
`walk_marks_duplicate_deferred_target_broken`,
`walk_clean_straight_line_not_broken`.

**This flag is a strict approximation — see §6 for the refinement.**
A mid-walk failure does not always stick in the reference (a later
non-inherit exit overwrites `last_ret`). The strict flag therefore
blocks 8 referrers the reference follows. It still nets −29, so it
stays; the refinement is the next round's lead.

### 3. The gated ICOD follow — KEPT

`crates/core/src/core.rs`: `arm_icod_follow(&mut self, sections,
walks, hints, call_targets)` — fixpoint loop (max 8 rounds). Per round:
candidates from the `walks` pool refs where `!walk.broken`; pool word
read via `bytes_at_vaddr` (endian-aware); skip target `0xFFFFFFFF` /
`u64::MAX`, non-code addr (`is_code_addr`), already-a-function; gate
via `r2anal::arm_icod_gate` with `hint_mode_at` (ranged hint lookup:
last hint ≤ addr, default ARM/false); add function + second expansion
via `expand_arm_calls`; merge walks; re-store/truncate extents. Called
in `analyze_all` after the first expansion's `store_walk_extents` /
`truncate_extents`, then store/truncate again.

### 4. `.init_array` seeding — KEPT

ARM path in `analyze_all`, before the first expansion: push
`.init_array` targets (`raw &!1`, thumb = `raw & 1 != 0`) into
`sweep_targets` if `is_code_addr`. Targets are NOT added as functions
here — `name_init_array` still owns that (and `entry.initN` naming)
after `drop_shadowed_functions`. Needed because most of the 44
recovered targets are loaded by `entry.init*` constructors, which were
never walked before. Without seeding the follow recovers only 10/44
(build1); with seeding it recovers 36/44 (build2).

### 5. Inner-function rule — KEPT, zero measured effect

`r_core_anal_fcn` (`libr/core/canal.c:2209–2240`,
`anal_fcn_find_existing` at :2138): finds the function containing the
target; if that container **also contains `from` (the loader)** →
"inner function" → returns true **without creating the function**. So
an ICOD target is NOT created when its containing function also
contains the loader (same function); it IS created when the loader is
in a different function (split, e.g. 0xb5820 shrinks 0xb57fc 40 → 36).
This is **different** from round-20 rule (a) (block if target inside
ANY function — wrongly blocked cross-function targets like 0xb5820),
so it is a new attempt, not a retry.

Implemented in `arm_icod_follow`: per round, a `containers:
Vec<(u64, u64, u64)>` map built from `self.functions`' truncated
extents plus `walks` intervals for walk-keys not in functions (clipped
at next function start), and a `container_of` closure (the intervals
are disjoint, so the container is the last interval starting at or
before the target, when the target lies before its end). The candidate
loop skips when `container_of(target) == Some(*referrer)`.

**Measured effect: none.** Build3 is byte-identical to build2 on all
four fixtures (see §7). The 7 added targets are NOT same-function
loads — see §8. The rule is source-verified and harmless, so it stays,
but it does not address the actual extras.

### 6. The refined broken model — NOT implemented, documented here

`last_ret` is NOT sticky. `walk_exit` (`fcn.c:1315`) overwrites
`last_ret` with the block's exit ret whenever `!inherit`.
Conditional/unconditional jumps, switch, conditional return set
`inherit=true`. So a mid-walk failure is overwritten by a later
non-inherit exit (a `ret`-ending block). The failure sticks only if no
later non-inherit exit overwrites it; the entry block's exit runs last,
so an entry block ending in `ret` means clean regardless of loops. The
faithful model is the reference's ENTER/EXIT frame machine with
`last_ret` tracking.

Worked example — `fcn.002f33e0` (referrer of missing 0xb5820, loader at
0x2f33fe), 58 bytes, 6 blocks. Our strict flag marks it broken: the
`bl` block at 0x2f3412 falls through to 0x2f3416, which was already
decoded inline when the 0x2f3416 block was scanned, so the 0x2f3412
block's fall-through hits `seen`. In the reference, the `cbz` at
0x2f340e defers jump 0x2f3416 and fail 0x2f3410 (pop order: jump first,
then fail). The 0x2f3416 frame fails (split) → `last_ret=RET_ERROR`.
Then the 0x2f3410 block is scanned — it ends in `pop {r4, pc}` (ret),
non-inherit, exit ret `RET_END` → `last_ret=RET_END` → **clean**. The
ret-ending fall-through block's exit runs after the failure and
rescues the function.

Recursive reduction of the frame machine (derived, not yet
implemented): for a block B, `result(B)` = the last `last_ret`
assignment in B's subtree. If B is a duplicate → ERROR. Else if B is
non-inherit → B's exit ret (it pops after all successors). Else
(inherit) → `result(last successor in pop order)` — for a conditional
branch that is the **fall-through** successor, for an unconditional
jump the jump target. So the outcome follows the fall-through chain:
entry → (Jcc → fail, Jmp → target) → … → ret/invalid/stop means clean,
reaching a duplicate block means broken. Implementing this needs
per-block end records (ret / jmp target / jcc (jump, fail) / invalid /
stop) and a post-walk chain-follow using the walk's block sets. It was
not attempted this round: it is a significant `arm_walk` refactor with
regression risk to every walk output, for 8 functions on libgame. It is
the top lead for the next round.

The 8 still-missing referrers (all `fcn.*`, loop-y — clean in the
reference under the refined model, broken under the strict flag):
`0xb5820` ← `fcn.002f33e0` (loader 0x2f33fe); `0xe8528` ←
`sym.png_icc_check_length` (0x2844ec); `0x109df4` ← `fcn.00249dc4`
(0x241bf4); `0x1231e4` ← `fcn.00249dc4` (0x241c44); `0x123398` ←
`fcn.00241a44` (0x241a90); `0x146450` ← `fcn.0020814c` (0x208188);
`0x239be8` ← `fcn.0014e2e8` (0x14f094); `0x293618` ← `fcn.000fd384`
(0xfd3a8).

### 7. Measurements

Baseline (rounds 19/20): symdiff **5,395** = 246 / 599 / 1,361 / 3,189.
Armeabi libgame: ref 11,518, ours 11,629, both 11,274, only-ours 355,
only-ref 244. Round-19 gated follow (no filter, no seeding): 599 →
668 (recovered 44, added 113).

| build | armeabi libgame | total | note |
|---|---|---|---|
| build1: strict broken follow, NO seeding | 594 (only-ours 360, only-ref 234) | 5,390 | recovered 10/44 |
| build2: + `.init_array` seeding | **570** (only-ours 362, only-ref 208) | **5,366** | recovered **36/44**, added 7 |
| build3: + inner-function rule | **570** (identical sets) | **5,366** | rule fired 0 times |

Build1 recovered only 10/44: `0x16f60c, 0x19c5f0, 0x205674,
0x2208f0, 0x2238a0, 0x22d674, 0x2b8b84, 0x2cea44, 0x2f5bf8, 0x2fb2f4`.
Added 5: `0x13bbf4` (new, not in the 113 — fixpoint cascade),
`0x16f878, 0x173310, 0x1ccab0, 0x2ff554`.

Build2 recovered 36/44 (the 10 above plus 26 more via the seeded
`entry.init*` walks). Still missing the 8 in §6. Added 7: `0x13bbf4,
0x16f878, 0x173310, 0x174584, 0x1ccab0, 0x1da440, 0x2ff554` (6 of the
113 + `0x13bbf4` new). Other fixtures unchanged (246 / 1,361 / 3,189).

`0xaf418`'s referrer `entry.init343` (0x308980) is 5 straight-line
Thumb instructions (`ldr r3,[pool]; movs r2,0; add r3,pc; str r2,[r3];
bx lr`, size 10) — clean under any model; it was missed in build1
only because of the missing `.init_array` seeding.

Per-fixture symdiff, build3 (final): arm64 libgame 246 (217 + 29),
armeabi libgame 570 (362 + 208), arm64 libcocos 1,361 (1,216 + 145),
armeabi libcocos 3,189 (1,569 + 1,620). Total **5,366**.

### 8. The 7 added targets — cross-function dispatch-stub loads

The inner-function rule (§5) does not block them because their
loaders are in **different** functions from the targets. Example,
verified by hand: `0x16f878` is loaded from `0x238e74 / 0x238e78 /
0x238e84`, inside OUR function `fcn.00238e74` (size 24) — a jump-table
dispatch region the reference never turns into a function (the pool
words `0x238e8c / 0x238e90 = 0x16f878` sit in the switch's jump table,
which the reference treats as data, not code). The target itself lies
inside the reference's `method.PlayerCarDuneBuggy.virtual_44`
(0x16f630, size 588). So our walk creates the dispatch stub, then
follows its pool refs — the reference never has the stub, so it never
follows. Removing these 7 means not creating the dispatch-stub
functions in the first place, which is the `aac` / jump-table lead
(§9.2), not a follow filter.

### 9. Remaining leads (untouched this round)

1. **Refined broken model** (§6) — implement the last_ret frame
   machine or the fall-through-chain reduction to recover the 8
   missing ICOD targets without adding extras. Expected: libgame 570
   → ~562.
2. **libcocos `.plt`** (1,575 of 1,620 only-ref on armeabi libcocos).
   The stubs come from the reference's `aac` sweep recursion, whose
   rule is still unsolved.
3. **`aac` stage, 142 libgame only-ref** (incl. the 0x1c332e dispatch
   region: mode-mixed Thumb `b` entries with ARM `bl`s). This is also
   the root cause of the 7 added targets (§8): our walk creates
   dispatch-stub functions the reference never creates.
4. **`aaef` emulation, 43–46 full-only `fcn.*`** (round 19).
5. **Vtable `std::__func` run-start offset** and the two untested
   `vtable_parse_at` differences (text-section name check, RTTI
   data-section check) (round 19).

## Reverted / not retried

- Round-19 gated ICOD follow with **no** filter: 599 → 668, reverted
  (kept only in its refined form: strict broken filter + seeding).
- The four ICOD containment rules (round 20, all net-negative vs 599,
  best 602), ungated `aarr` (599 → 10,238), branch-target lookahead
  stop (arm64 libcocos 1,361 → 3,015), PLT seeding (round 18) — all
  measured net-negative with numbers in docs/round20/analysis.md, not
  retried. Round-19 gated ICOD follow (no filter) was 599 → 668
  (recovered 44, added 113), reverted.
- The inner-function rule (§5) is NOT a retry of round-20 rule (a):
  rule (a) blocked targets inside ANY function; this one only blocks
  same-function targets. It measured zero effect and was kept.

## Tests

- `cargo test -p r2anal --lib`: **61 passed** (3 new `broken`-flag
  tests).
- `cargo test -p r2core --lib`: **58 passed** (1 new fixture test,
  `icod_follow_recovers_init_array_targets_not_brokenrefs`:
  `Core::open("../../tests/fixtures/armeabi-v7a/libgame.so", false)`,
  `analyze_all()`, asserts the 36 recovered ICOD targets present and
  `0x76970` absent).
- `cargo fmt --check -p r2anal -p r2core`: clean. Clippy clean for
  both crates (0 warnings).

## Reference source map (established this round)

`libr/core/canal.c`:498 `r_anal_analyze_fcn_refs`; :922/:999 call sites
(RET_END path / broken-refs path); :2138 `anal_fcn_find_existing`;
:2209–2240 inner-function check; :4180 `anal.recont` default false;
:4205 `anal.brokenrefs` default false. `libr/anal/data.c:6`
`r_anal_data_type`. `libr/anal/fcn.c`:1930 LOAD-case ICOD xref (pool
word must be valid offset, `da != UT32_MAX/UT64_MAX`); :1252
`walk_defer` (no visited check); :1315 `walk_exit`; :1380–1470
`fcn_scan` bbget path; :2200–2240 CJMP (defers jump+fail,
`inherit=true` when fail deferred); :2568 ijmp inherit; :2609 CRET
inherit; :2621 RET pushret inherit; :2700 `beach:` label; :2747
`FcnWalk` init `last_ret = R_ANAL_RET_END`; :2772 driver LIFO frame
loop; :2802 `if (!follow) last_ret = RET_ERROR`; :2954–2957 "Failed to
analyze basic block" log in `r_anal_function`. `libr/anal/op.c:125`
`r_anal_op` calls `coreb.archBits` then codealign check.
`libr/core/cio.c:347` `r_core_arch_bits_at`. `libr/anal/xrefs.c:635`
`r_anal_function_get_refs`. Our `crates/core/src/config.rs` already
carries `anal.brokenrefs` (lines 1738, 5257).

## Scratch files

All under `~/workspace/radare2-rust/target/r2diff-ref21-iter/`:
`probe76970.sh/.out/.err`, `probe_control.sh`, `probe_af418.out/.err`,
`probe_brokenrefs.out/.err`, `probe_brokenrefs2.out/.err`
(brokenrefs=true proof), `aaa_debug.sh`, `ref-lg-aaa.afl` (11,518 fns),
`ref-lg-aaa.bbfail` (54,471 lines), `bbfail_analysis.py`,
`ref_broken_functions.json`, `ref_broken_fns.json` (11,489 addrs — the
misleading "ever failed" set), `icod_recovered.txt` (44),
`icod_added.txt` (113), `axt_probe.py`, `axt_157.out` (170 lines),
`axt_157_parsed.json` (correct parse, int keys;
`icod_referrers.json` has a BROKEN parse with empty lists — do not
use), `run_ours.py` (OUT currently `after-icod21c`),
`after-icod21/` + `ov21/` (build1), `after-icod21b/` + `ov21b/`
(build2), `after-icod21c/` + `ov21c/` (build3, final),
`release_build.log/.out`, `release_build2.log/.out`,
`release_build3.log/.out`.
Saved ref outputs: `target/r2diff-ref16-diff/` (used by run_ours.py).
Round-19 data: `target/r2diff-ref19-iter/ov19/` (baseline overlap.json),
`ov-icod/` (round-19 follow), `after-icod/`, `ref-lg/axt.txt` (244
marks with xref lines), `run_ours.py`.
Flow: run `python3 target/r2diff-ref21-iter/run_ours.py` (runs
`./target/release/r2 -q -c 'aaa; afl'` per fixture into OUT dir, copies
saved ref outputs), then `python3 scripts/round8_overlap.py --saved
<OUT> --out <OVDIR>` (single fixture: add
`--fixtures armeabi-v7a/libgame.so`). Full 4-fixture run_ours takes
~30 s once built.

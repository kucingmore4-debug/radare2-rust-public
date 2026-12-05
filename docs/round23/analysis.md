# Round 23 — analysis notes

Differential headline carried from round 22: **114/120** (GitHub
Differential 47432168420 on 4503e11: 5 mismatch, 1 ref-error, 0
rust-error). All mismatches are `aaa;afl` on the game fixtures.
Local symdiff (overlap vs the saved round-16 reference outputs,
`scripts/round8_overlap.py --saved`) at the round-23 base
(e8b8cd9, the `pdg` commit): **5,351** = arm64 libgame 246 /
armeabi libgame 555 / arm64 libcocos 1,361 / armeabi libcocos
3,189. The `pdg` commit did not change `afl` (verified: the same
5,351 as round 22).

## A1 — broken-walk call gate (LANDED, commit 6e01984)

**Reference rule** (`libr/core/canal.c:921`, `__core_anal_fcn`):
on `R_ANAL_RET_ERROR` the function's refs are followed ONLY when
`anal.brokenrefs` is set; it defaults to false
(`libr/core/cconfig.c:4205`). Our `expand_arm_calls_inner`
followed calls out of broken walks unconditionally, decoding
garbage past the failure point and seeding thousands of `.plt`
stubs the reference never lists.

**Change** (`crates/core/src/core.rs`): after storing a walk's
intervals, `if broken { continue; }` — the function stays
registered with its partial intervals; only its calls are dropped.

**Result** (ov23a): **5,351 → 5,032 (−319)**. Armeabi libcocos
3,189 → 2,856 (only-ours text_nosym 686 → 338); armeabi libgame
regressed 555 → 569 (+19 only-ref: functions reached only via
broken walks' calls, incl. round-22 knock-ons 0x741a4, 0xec26c,
0xec350, 0x1fff04 — our `broken` model false-positives on their
referrers, or the reference's `has_next` path recovers them);
arm64 fixtures unchanged.

## A2 — re-seed `.plt` after expansion (LANDED, commit 6e01984)

`seed_plt_functions` was called only before the expansion (sweep
targets only). Added a second call after the ICOD follow, before
`drop_shadowed_functions`. Idempotent (`seed_plt_called` drops
duplicate addresses).

**Rationale**: the reference's `aac` recursion follows call refs
out of every clean function; round-18 seeding of ALL expansion
stubs reverted (+4,418 only-ours) because that expansion followed
broken walks — with the A1 gate, `call_targets` is clean-only.

**Result** (ov23b): **5,032 → 3,641 (−1,391)**. Armeabi libcocos
2,856 → 1,465: only-ref plt 1,575 → 134 (−1,441 recovered),
only-ours plt 883 → 933 (+50). Other fixtures unchanged.

## A3 — jump-absorption plt removal (TRIED, MEASURED, FULLY REVERTED)

**Finding that motivated it**: the reference's `aac*` on armeabi
libcocos finds 18,087 plt targets (all 933 of our only-ours plt
stubs ARE in the ref sweep set — saved at
`target/r2diff-r23/aac-star-ccc.txt`, 454,639 lines); isolated
`af @ 0x19ced20` succeeds, but `af @ 0xf20c60` (its sole caller)
absorbs the stub as its second block — the function ends
`bl 0x19ced20... b 0x19ced20` and `afb` shows blocks
`0xf20c60–0xf20c70` and `0x19ced20–0x19ced2c`. So a plt stub
tail-jumped to by a function is absorbed, never its own function.
Caller distribution ruled out timeout/truncation (callers span
0xec7d50–0x19521b4).

**Implementation**: `ArmWalk.jumps` (direct non-call branch
targets), threaded through expansion, retain-removal of
jump-targeted stubs after the re-seed.

**Result** (ov23c): **3,641 → 5,086 (WORSE, −1,445)**. Only-ref
plt 134 → 1,659; only 109 stubs correctly removed vs 1,537
wrongly removed, overwhelmingly `fcn.*` (1,430 of 1,537), not
imports (86). Conclusion: blanket jump-absorption is wrong — most
jump-targeted stubs ARE listed by the reference (order-dependent:
a stub created before its branching function is analyzed is not
absorbed; the 0x19ced20 case is the exception, brancher analyzed
in `aa` before the stub existed). Reverted entirely in both crates
(`crates/anal/src/lib.rs` back to HEAD exactly; core diff is now
exactly A1+A2). **Do not retry blanket removal.**

Re-verified after revert (ov23d): **3,649**; re-run (ov23e):
**3,645** vs A2's 3,641. The ±4 run-to-run fluctuation (10 plt
stubs gained/lost on armeabi libcocos between runs) is HashMap
worklist-order nondeterminism in the expansion — note it, do not
chase this round.

## Reference facts established this round

- `_anal_calls` (`cmd_anal.inc.c:11261`) — mode-aware linear
  sweep, skips all-zero/all-0xFF 4K blocks, ARM/Thumb hints, only
  CALL ops when `valid` (false after ILL/decode failure), call
  target must read non-zero, call site must have no reloc with
  import/symbol; `r_core_anal_fcn(op.jump, addr, CALL, depth-1)`
  with `anal.depth` default 32.
- `r_anal_analyze_fcn_refs` (`canal.c:498`) follows CALL/CODE refs
  (depth-1), ICOD gated by `r_anal_data_type`, DATA via
  try_get_fcn.
- `aaa` order: `aa` → `aac` → `aar` → `avrr` → `af @@ method.*` →
  `aaef` (when `anal.emu`) → `aan` → `afva` → `aaft` → `aanr` →
  dwarf.

## Remaining leads (not yet attempted)

- 127 of the 134 remaining only-ref plt stubs (ov23b) ARE in the
  reference's `aac*` set but our sweep misses them (sweep-sync
  difference); 7 come from recursion. Remaining ov23b gaps:
  armeabi libcocos only-ours 1,271 (plt 933, text 338), only-ref
  194 (plt 134, text 60); arm64 libcocos only-ours 1,216 /
  only-ref 145 (untouched by ARM work); armeabi libgame 569;
  arm64 libgame 246.
- Round-22 leads still open: `aaef` (43–46 `fcn.*`); vtable
  `std::__func` offset; aaa-order ICOD follow (the 2 remaining
  added functions 0x126aa8, 0x264400 are faithful in isolation,
  lost only by `aaa` order).
- Do NOT retry proven net-negative: the four ICOD rules from
  round 20, ungated `aarr`, the lookahead stop, PLT seeding
  (pre-gate form), blanket jump-absorption (A3 above).
- Round-22 detail from the official run: armeabi libUE4 `aaa;afl`
  MISMATCHED instead of timing out — the reference finished but
  found far fewer functions (67,212 vs our 96,573 words).

## Final local symdiff

**5,351 → 3,645 (−1,706, −32%)** at HEAD bafb927 (ov23e). The
official round-23 differential result comes from the GitHub
Differential run on the pushed HEAD — see docs/round23/ci.md.

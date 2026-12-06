# Round 64 — differential analysis (PLT `b` tail calls, the 0x112bb58 gate, `aap` prelude)

## Headline

**No symdiff change: 2,592 stays 2,592, afl byte-identical to round
63.** Three leads were worked to a measured conclusion and two of
them were reverted; the third is an encoder win that does not touch
analysis. The round's real output is negative results with numbers
attached: the broken-walk gate stays (removing it is +3,878), and
`b`-to-PLT seeding stays off (seeding it is +1,245 even with a
control-flow reachability filter). The reference's rule for which
`b`-reached PLT stubs it lists is not reproducible from any
caller-side property measured this round.

## 1. Jump-alias stub 0x112bb58 — root cause, gate re-measured and KEPT

- Reference lists `0x112bb58` as `j.fcn.019e36a0`, 1 block, 4 bytes;
  bytes are `b 0x19e36a0` (ARM B, word 0xea22ded0). No symbol there
  (DYNSYM only). Two `bl` callers exist: 0x112d118 and 0x1132a84.
- 0x112d118 sits inside function 0x112cf08 (ours, size 0x1c in
  round-63 afl — truncated by `stop_at` at next function 0x112caf0;
  reference has 0x112cad4 at 1,716 bytes spanning it). Our expansion
  walk of 0x112cf08 DOES record `bl 0x112bb58` in its calls, but the
  walk is `broken=true`, so the round-23 broken-walk gate drops it.
  The real-hint linear sweep also misses it (sym-only sweep finds
  it; full hint map strands the sweep). The second caller 0x1132a84
  is inside no function on either side.
- Reference forensics (read from `libr/anal/fcn.c`,
  `libr/core/canal.c`, `cmd_anal.inc.c`): the reference's own frame
  machine ends ERROR on this function too — hand-simulation over its
  exact 24-block graph (loop back-edge 0x112d0b0→0x112cf68 and
  self-loops at 0x112cfb8/0x112d030/0x112d078 assign ERROR, no later
  non-inherit exit rescues it; a Python replay confirmed final
  `last_ret: ERROR`). Yet reference `af @ 0x112cf08` still creates
  0x112bb58, while `af @ 0x112cad4` does not. Reason: `r_core_af`'s
  anal_calls loop (`cmd_anal.inc.c:5668`) follows a function's
  recorded CALL refs when `anal.calls` is set (default true)
  regardless of `fcnlen`; the `anal.brokenrefs` gate (default
  false) only controls the inner `r_anal_analyze_fcn_refs` in
  `__core_anal_fcn`. `anal.esil` defaults false; `anal.recont`
  defaults false.
- Experiment: removed the `if broken { continue; }` gate in
  `expand_arm_calls_inner` (`crates/core/src/core.rs`). Full
  differential: symdiff 2592 -> **6,470**. armeabi libcocos
  only-ours 591 -> 4,484 (+3,893, all unnamed `fcn.*`), only-ref
  53 -> 41 (recovered 12 incl. 0x112bb58, 0x130a53c, 0x18ddad8,
  0x18ddae4, 0x19dc2f0, 0x19e2b10, 0x19e6590, 0x19e65a0, 0x19eb5c0,
  0x19f55e0, 0x19f5890, 0x19f58a0); armeabi libgame only-ours
  324 -> 331, only-ref 101 -> 91; arm64 fixtures byte-identical.
  Conclusion: gate stays — our fixed-mode walk decodes garbage out
  of a broken walk where the reference's hint-guided walk stays in
  sync; net-negative by ~3,900. Gate restored with a round-64
  re-measurement note in the comment.
- Regression test added in `crates/core/src/core.rs`:
  `analyze_drops_calls_from_broken_walk` (synthetic ARM via
  `arm_core`: ARM `blx 0x100a` to Thumb fn at 0x100a with
  `bl 0x1020` then self-loop `b 0x100e`; asserts 0x1020 is NOT
  created).

## 2. `aap` AArch64 prelude — probed, measured, DEFERRED

- Reference behavior read from source:
  `libr/arch/p/arm/preludes.inc.c` (64-bit LE patterns) and
  `libr/core/cmd_search.inc.c` (`r_core_search_preludes`,
  `search_prelude`, `__prelude_cb_hit` -> `prelude_analyze` -> `afr`
  if `anal.calls` else `r_core_anal_fcn`; hits at 4-byte alignment
  in exec ranges, `anal.fcnalign` / `R_ARCH_INFO_FUNC_ALIGN`). In
  `cmd_aaa`, `aap` runs for AArch64 (bits==64 && arch startswith
  "arm") AFTER `avrr` + `af @@ method.*`, BEFORE `aaef`. Masked
  patterns (LE u32): `(w & 0xff000ff0)==0xf8000ff0`
  (`str x?, [sp, #imm]!`); `(w & 0xff0000f0)==0xd1000000`
  (`sub sp, sp, #imm`); `(w & 0xff0000f0)==0xa9000000`
  (`stp x?, x?, [sp, #imm]!`); exact `0xd503237f` (paciasp),
  `0xd503233f`, `0xdac1a7fe`, `0xdac1a3fe`, `0xdac187fe`,
  `0xdac183fe`.
- Probe on arm64 libcocos `.text` (0x19a1880, 10,928,916 bytes):
  5,286 prelude hits (3,526 stp-sp, 1,639 sub-sp, 92 str-sp, 29
  exact). Only 6 of the 110 only-ref are prelude hits (0x2409c64,
  0x240a8e0, 0x240a9fc, 0x240ab4c, 0x240ac78, 0x240d3e8). Gap hits
  (not inside our afl spans): 26, of which 20 are NOT in the
  reference afl — naive gap seeding would be net +14 worse on
  libcocos. Deferred: needs a block-coverage inside-check; the
  general AArch64 control-flow walk is the real prerequisite. Note
  the reference's `af` at a hit inside an existing function fails
  in `fcn_scan` (`fcn_at_addr != fcn` -> ERROR, function freed for
  zero realsize), so hits inside functions must be skipped.
- arm64 libcocos only-ref breakdown (110): 66 `sym.plt.*`, 24
  `case.*`, 17 `fcn.*`, 2 `sub.*`, 1 `try.*`; 68 in gaps, 42 inside
  our spans. arm64 libgame only-ref (7): 0x100, 0x11c, 0x141c5c
  (`j.fcn.001720dc`), 0x15c20c, 0x3241a0, 0x3a62a0, 0x3e24e8.

## 3. PLT `b`-tail-call seeding — attempted twice, measured, REVERTED

The 66 missing `sym.plt.*` on arm64 libcocos are all reached by a
plain AArch64 `b` (tail call), never by `bl` — verified by scanning
all exec sections: all 66 have a `b` caller, and all 17,272
reference `sym.plt` stubs have a BL/B caller. The reference
mechanism was assumed to be `r_core_af` following CODE refs as
well as CALL refs. Our `plt_call_targets` byte scan only accepts
`bl` (0x94000000); its comment records that raw `b` patterns were
tried before and added ~2,480 false stubs, so the fix had to use
the decoded stream, not raw patterns.

### Attempt 1: linear-stream `b` targets — symdiff 2,592 -> 5,006

`analyze_summary_with_calls` (`crates/anal/src/lib.rs`) was
extended to also collect unconditional-jump (`InsnType::Jmp`)
targets, and `seed_plt_functions` unioned `jump_targets ∩ stubs`
into `called` for the non-ARM path. Result: arm64 libcocos
only-ours 1,189 -> 3,669 (+2,480, all `sym.plt.*`), only-ref
110 -> 44 (all 66 recovered, 0 new only-ref). The tolerant linear
disassembly decodes literal pools and misdecoded data as
instructions, so a `b` byte pattern there is not a real branch —
the linear stream is no filter at all for AArch64.

### Attempt 2: reachability-filtered `b` targets — symdiff 2,592 -> 3,837

The walk was restricted to `b` instructions the control-flow walk
reaches from a function start (DFS over the linear insn CFG:
fall-through + Jcc both successors + Jmp target, Call falls
through, Ret stops). New test
`aarch64_summary_jumps_only_reachable` proves a `b` after a `ret`
is not collected. Result: arm64 libcocos only-ours 1,189 ->
2,500 (+1,311), only-ref 110 -> 44 (same 66 recovered). Still
net-negative by 1,245.

### Why the filter is not enough — the reference's rule is not caller-side

Forensics on the 1,311 spurious vs the 66 recovered (raw `b`/`bl`
scan over `.text` + `.plt`, reference afl spans):

- ALL 1,377 stubs have only `b` callers, no `bl` callers — so the
  `bl` theory is dead, and no `bl`-caller property can separate
  them.
- 1,843 of the 1,878 spurious `b` sources ARE inside reference
  functions; 35 are in gaps. The 66 recovered stubs' 1,134 `b`
  sources are all mid-function or in gaps — none is a reference
  function start. Spurious sources include 72 reference function
  starts (39 `method.*`, 33 `sym.*`). "Source is a function start"
  anti-correlates; it does not discriminate.
- The reference's own `af` ABSORBS a `b`-reached stub into the
  caller instead of listing it: `af @ 0x19a1980` walks into
  0x240e120 (its 16 bytes / 4 instrs are the caller's 4th block)
  without listing `sym.plt` there; `af @ 0x19a9f60` (a 1-instruction
  `b` function) walks into 0x240ec80 the same way — yet `aaa; afl`
  DOES list `sym.plt.__objc_exec_class` at 0x240ec80. The stub
  function is created by `aaa` independently of the caller walk
  absorbing it, and the `b` callers of 0x240ec80 (0x19a9f60,
  0x19aa128, 0x19aa3f8) are all in gaps — the reference lists the
  stub without analyzing its caller at all.
- Single-instruction `b` functions exist in the reference afl for
  both groups (e.g. 0x1a8e194, size 4, `b 0x240df40`, stub NOT
  listed; 0x19a9f60, size 4, `b 0x240ec80`, stub listed), so the
  alias-function shape does not discriminate either.

The discriminator is a reference-internal `aaa` sequencing detail
(which step analyzed which caller, and whether that step's
ref-following created the stub), not yet understood. Seeding stays
OFF until the rule is found.

### What stays in the tree

- The reachability walk in `analyze_summary_with_calls` and its
  test stay, behind a `collect_jumps` flag: they are the foundation
  for the AArch64 control-flow walk the ICOD / `aap` inside-check
  work needs. The flag is OFF in `analyze_all` (and in the
  `analyze_summary` wrapper) because the walk costs a visited set
  over the whole section — round 64 measured +57 MiB peak RSS on
  arm64 libcocos (160.8 -> 217.6 MiB) and +14 MiB on arm64 libgame
  for jumps nothing consumes yet. The core-side `jump_targets`
  plumbing was removed; the ICOD work re-adds it when it consumes
  the jumps.
- The `analyze_seeds_tail_called_plt_stubs_arm64` test was removed
  (it asserted the now-disabled seeding).
- `docs/round64/diff_afl.py` + `overlap.py` and
  `target/round64/afl/` are the FINAL (reverted) results, identical
  to round 63. The experiment afls were overwritten by the final
  run; the experiment numbers are recorded here and in
  `docs/decisions.md`.

## 4. x86.nz encoder — 128/262 -> 247/262 (see parity.md)

Shared x86_64 encoder extended: memory operands, shifts, all-size
single-ops, accumulator immediates, `lea`/`imul`/`mul`/`div`,
flags, `setcc`, `movzx/sx`, `bswap`, `cmpxchg`/`xadd`,
`loop`/`enter`, VEX BMI (correct ISA form). Remaining 15 misses:
4 VEX operand-swap (nzasm bug, not reproduced), 1 `jcxz`
mis-encode (not reproduced), 10 both-fail with different error
text. `x86.nz` stays unmarked — not a full match.

## Open questions for round 65

- PLT `b` rule: read `r_core_af` / `__core_anal_fcn` /
  `r_anal_analyze_fcn_refs` in the reference source to find which
  `aaa` step creates a `sym.plt` function from a `b` CODE ref, and
  what distinguishes the 66 from the 1,311 (candidate: the step
  that created the stub is `af @@ sym.*` / `afr` on a symbol list,
  not the caller walk).
- `aap` prelude: needs the block-coverage inside-check; the
  reachability walk from section 3 is the building block.
- `case.*` jump-table functions (24 on arm64 libcocos) and the
  general "follow `b` targets as functions" (beyond PLT stubs).
- arm64 libgame 0x100/0x11c and `j.fcn.` 0x141c5c.
- `arc`: still unattempted (very large port).

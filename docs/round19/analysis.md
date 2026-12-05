# Round 19 — analysis worker notes

Goal: close the remaining 4 differential `aaa` cases (target 120/120).
Starting state: HEAD `ca6b67b`, tree clean, parity 233/558, differential
round 18 114/120 from GitHub run 47331864809, symdiff 5,395, 402 lib tests.

Scratch: `target/r2diff-ref19-iter/` (run_ours.py, baseline19/, ov19/,
after-branchstop/, ref-lg/ with a fresh reference `aaa` + `axt` dump,
vt_dataxref.py, vt_extra.py, contain.py, axt_classify.py). Saved
reference afl comes from `target/r2diff-ref16-diff/` (ref afl bytes
identical to round-17-final for all 4 game fixtures; the local
`target/r2diff-ref18/` ref afl for libcocos is a TIMEOUT stub, and its
rust afl is stale — it does not match a fresh HEAD run, so it is NOT
used as a baseline).

## Baseline (fresh HEAD binary, vs saved ref16 afl)

| fixture | ref | ours | both | only-ours | only-ref | symdiff |
|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,511 | 9,294 | 217 | 29 | 246 |
| armeabi libgame | 11,518 | 11,629 | 11,274 | 355 | 244 | 599 |
| arm64 libcocos | 72,224 | 73,295 | 72,079 | 1,216 | 145 | 1,361 |
| armeabi libcocos | 60,119 | 60,068 | 58,499 | 1,569 | 1,620 | 3,189 |
| **total** | | | | | | **5,395** |

Matches the GitHub round-18 symdiff exactly, so this is the true HEAD
baseline. Name agreement 99.5% / 98.3% / 91.2% / 90.6%.

## 1. Branch-target stop in the post-terminator lookahead — TRIED AND REVERTED

Hypothesis: the post-terminator lookahead (13 insns, `find_starts` /
`find_starts_short`) lands on mid-function callee-saved `stp`s because
it walks straight through a branch target that starts a block of the
same function. Concrete case: arm64 libcocos 0x19a78a8 (`stp x21, x25,
[sp]`, offset 152 into ref fn 0x19a7810 `__hash_table::__hash_value_type`);
the `b` at 0x19a7880 targets 0x19a789c, a block of the same function,
and the `stp` sits past it. The offset-148/152/160 contained-starts
cluster is almost entirely that one `__hash_table` template family.

Fix tried: in the lookahead, stop scanning at the first instruction
that is a direct branch target (a prologue that IS a branch target
still counts, i.e. tail-call targets are kept).

Measured (fresh release build, 4 fixtures): NET NEGATIVE, badly.
- arm64 libcocos: only-ours 1,216 -> 436 (-780) BUT only-ref 145 ->
  2,579 (+2,434); symdiff 1,361 -> 3,015.
- arm64 libgame: only-ours 217 -> 209, only-ref 29 -> 174;
  symdiff 246 -> 383.
- armeabi fixtures: unchanged (they never use `find_starts`).
The rule blocks the primary discovery mechanism for arm64: after a
`ret`/`b` the next genuine function is routinely preceded in the
window by a branch target (an internal block, or a jump into the next
function). The reference's recursive descent knows the current
function's extent; the linear sweep does not, and this approximation
of its containment check is far too aggressive.

Reverted in full (the edit is gone from the tree; see §6 on the
contested file). Arm64 contained-starts (480/1,205 on libcocos) remain
an open lead: the fix needs real containment (recursive descent or a
post-pass that knows function extents), not a lookahead stop.

## 2. Libgame only-ref 244 — classified with the reference's own `axt`

Ran the reference `aaa` on armeabi libgame (fresh, 11,518 lines,
matches saved ref) then `axt @ addr` for all 244 only-ref addresses
(`target/r2diff-ref19-iter/ref-lg/axt.txt`). Per-mark classification
(xref type × containing ref function kind; a mark can carry several):

- DATA|both-fn 79, DATA|nofunc 6, CODE+DATA 6, CALL+DATA 5: ~96 marks
  have a DATA (literal-pool `ldr`) xref. The `ldr` is 96 of 100 DATA
  xrefs; the other 4 are `add r3, pc, r3` (×3, Thumb PIC address
  computation — emulation-derived, not reproducible by a pool scan)
  and one `mov`.
- CALL|nofunc 42, CALL|both-fn 31 (exclusive buckets; 104 CALL xrefs
  from both-fns in total): missed `bl` targets.
- CODE|nofunc 17, CODE|both-fn 14, CODE|refonly-fn 4 (+mixed ~8):
  ~40 `b`/`bx` jump targets; includes switch-table (`tbb`/`tbh`)
  case targets — the 6 "NO-XREF" marks are actually switch targets
  (the first classifier regex missed the `switch table (N cases)`
  `axt` line format).
- CALL|refonly-fn 13, CALL|nofunc/refonly-fn 9, CODE|refonly-fn 4
  (+mixed): ~27 marks whose only callers are themselves only-ref
  (cascade — need the caller first).
- method.* only-ref 3: 0x1264e0 via `b` from a both-fn;
  0x23d8a8 / 0x23d8ec (CCLabelBMFont virtual_300/292) via an `invalid`
  instruction at 0x23d8a4/0x23d8e8 — a reference decoder artifact,
  likely unrecoverable cheaply.

### 2a. DATA mechanism — CORRECTED: it is NOT `aarr` (see §3)

The DATA functions do NOT come from `followdatarefs` (`anal.datarefs`
defaults to false, `libr/core/cconfig.c:4204`). First hypothesis —
`anal_aarr` (`libr/core/cmd_anal.inc.c:15458`) — is WRONG: `aaa`
never calls it (it only runs under `aaaaa`, line 15972). What `aaa`
runs at step 40 is `r_core_anal_refs` ("aar",
`libr/core/canal.c:5173`): a LINEAR SWEEP over executable maps that
decodes instruction by instruction and records xrefs (`op.val` →
DATA, `op.ptr` → typed ref, jumps/calls → CODE/CALL) — and
`found_xref` only calls `r_anal_xrefs_set`; it creates NO functions.
So the DATA functions (0xaf418 etc.) are created by some OTHER step
of `aaa` that consumes those xrefs (or by `aa` itself). A stage
experiment (`ref-lg-stages/`, §7) is running to attribute the step.
The faithful `aarr` port was built, measured net-negative, and
reverted in full (§3) — do not re-implement it on the `aarr`
premise.

### 2b. CALL misses — dispatch-region / sweep-sync lead

Sample: targets 0x741a4, 0x1c09f4, 0xec26c, 0xec350 are `bl`s from
ref fn 0x1c332e (a Thumb jump-dispatch region: 2-byte `b` entries).
The bytes at the `bl` sites are ARM `bl` encodings (0x1c35ec =
`ebfac2ec` → `bl 0x741a4`), while the region around them decodes as
Thumb (`b` entries). The region is mode-mixed and has NO mapping
symbols (`.symtab` is stripped; `readelf -s` shows no `$a`/`$t` in
0x1c3300–0x1c3900). Our expansion walk from 0x1c332e breaks on its
first outward `b`, so these `bl`s are reachable only via the linear
sweep — which must be decoding the region in the wrong mode (or
losing sync) at those addresses. How the reference flips to ARM there
is unsolved: candidates are `blx` seeds into the dispatch entries
(mode-switching calls from ARM code) or an aa-hint at an entry.
Round-20 lead: probe the sweep's mode at 0x1c35ec (e.g. a targeted
`arm_calls_mode_aware` run over the region with the fixture hint
map) and check whether 0x1c35ec/0x1c3720/0x1c3770 are `blx` targets.

The other CALL bucket: 42 CALL|nofunc marks whose call sites sit
inside OUR functions (e.g. `bl` at 0x1ecc4c inside ours fn 0x1ec294,
size 2,804) but inside NO ref function — the reference's function
there is shorter, yet `aac` still records the call and creates the
target. Same sweep-sync question, different region.

## 3. DATA-ref passes — TWO TRIES, BOTH REVERTED (net negative)

### 3a. Ungated `aarr` port — reverted

Built a faithful port of `anal_aarr`/`funref`/`is_valid_code`
(pool values from the walk, executable + no-function + 10-valid-
decode gate, second expansion from the data targets). Measured:
armeabi libgame only-ours 355 → **10,066**, only-ref 244 → 172,
symdiff 599 → **10,238**; other three fixtures unchanged. 8,212/
10,028 extras contained in a reference function — mid-function
garbage. Root cause found after the build: `aaa` never runs
`aarr` (only `aaaaa` does); the real `aar`
(`r_core_anal_search_xrefs`) only RECORDS xrefs, never runs `af`.
Reverted in full.

### 3b. Gated ICOD follow — reverted (the close one)

The real mechanism (§7): during `af`, each `ldr` records an ICOD
xref to its pool value (`fcn.c:1930`, `anal.icods` default true);
after the function is analyzed, `r_anal_analyze_fcn_refs`
(`canal.c:499`) follows ICOD refs whose target passes
`r_anal_data_type` (`data.c:6`): first instruction decodes with
size > 2 AND is PUSH, RET, or a prelude (symbol at the address;
capstone aliases `stmfd`→`push`, `bx lr`→Ret, so the byte-pattern
preludes are subsumed). Implemented as `arm_literal_pool_value`
(pool values from the walk) + `arm_icod_gate` + a core pass after
the first expansion (`.init_array` targets seeded into the walk
first, so their refs are collected), with a second expansion from
the gated targets only (their calls NOT in `call_targets`).
4 new anal tests + classifier fix for Thumb-2 `pop.w`/`push.w`
(see §8). Tests green (anal 56, arch 57, core 56), fmt/clippy
clean (one `too_many_arguments` warning fixed by bundling the
walk's collect flags into a `WalkCollect` struct).

Measured (fresh release build, 4 fixtures, vs baseline §0):

| fixture | only-ours | only-ref | symdiff |
|---|---|---|---|
| armeabi libgame | 355 → 468 (+113) | 244 → 200 (−44) | 599 → **668** |
| arm64 libgame | 217 → 217 | 29 → 29 | 246 → 246 |
| arm64 libcocos | 1,216 → 1,216 | 145 → 145 | 1,361 → 1,361 |
| armeabi libcocos | 1,569 → 1,569 | 1,620 → 1,620 | 3,189 → 3,189 |

Recovered 44 but added 113: 108/113 extras are epilogue
`pop {..., pc}` / mid-function `push` inside real functions — the
gate passes them, yet the reference does not follow them.
Reverted in full (anal + arch + core to HEAD; re-measured after
the revert: baseline numbers reproduced exactly, symdiff 5,395).

Why the gate is not enough (all verified against the reference):
- The ICOD xref IS recorded for the extras' loaders too
  (`axt @ 0x76970` after `af @ 0x30b200` shows the ICOD xref from
  the `ldr` at 0x30b262) — so the difference is in the follow.
- The mode the gate decodes in cannot be the discriminator:
  0xaf418 (followed) and 0x76970 (not followed) have identical
  decode profiles (ARM `pop`→pass, Thumb 2-byte `strh`→fail).
- The remaining candidate is the existing-function check in
  `r_core_anal_fcn` (`anal_fcn_find_existing` /
  `r_anal_function_contains`): 108/113 extras lie inside a
  reference function (tight, measured extents), 0/44 recovered do.
  But OUR sizes are loose next-address estimates that span the
  gaps: 113/113 extras AND 44/44 recovered are contained in our
  baseline functions, so a containment filter against our sizes
  kills everything (projected 355/244 — no change). The ICOD
  follow cannot be implemented faithfully until our function
  extents are tight (measured from the walk, not next-address
  estimates) — see §8 lead 1. The session-bits mode
  (`r_core_seek_arch_bits` at the referrer, order-dependent) is
  the other unreplicated input to `r_anal_data_type`.
- Debug-log proof the follow was attempted for 0xaf418 but not
  0x76970: `af @ entry.init343` logs "Failed to analyze basic
  block at 0xaf418" (the follow ran; the function still registers
  with size 4), while `af @ 0x30b200` logs nothing ICOD-related.

## 4. Vtable false methods — DATA-xref hypothesis DEAD, containment partial

- Armeabi libgame: 38 only-ours `method.*`, 19/20 classes gaining
  exactly 1 extra each; armeabi libcocos: 104 (65 classes +1–2 each,
  mostly `std::__function::__func*`).
- DATA-xref truncation (a word in `.data.rel.ro` equal to an earlier
  slot's address): 0/38 explained on libgame, 0/104 on libcocos.
  The `.rel.dyn` hit for every slot is vacuous (every slot has a
  relocation whose r_offset is the slot address).
- Containment (correctly ANSI-stripped this time — an earlier run
  parsed 0 ref functions and reported vacuous 0s): only-ours
  `method.*` contained in a ref function 11/38 (libgame), 10/104
  (libcocos); only-ours `fcn.*` contained 50/317 (libgame), 27/1,465
  (libcocos), 480/1,205 (arm64 libcocos), 11/217 (arm64 libgame).
  Only-ref contained in an ours function: 244/244 (libgame — trivial,
  our size estimate spans the missed start), 532/1,620 (libcocos),
  26/29 and 77/145 (arm64).
- The 38 extra methods decode as mid-function code in Thumb
  (e.g. 0x8d178 Crocodile virtual_20, 0x7d210 AssetLoader
  virtual_276_0: `lsrs; b #0x7d696`), i.e. their slot values point
  inside real functions — but only 11/38 are inside a ref function,
  so containment alone does not explain them. The reference's
  `r_anal_vtable_parse_at` differs from ours in two untested ways:
  (a) a slot value must lie in a section whose name contains "text"
  AND is executable (`vtable_addr_in_text_section`) — ours accepts
  any executable section (incl. `.plt`); (b) the search only STARTS
  a vtable where the RTTI pointer at addr-4 points into a data
  section (`section_can_contain_rtti`) — ours only demangles the
  typeinfo name. Neither was measured this round. The `std::`
  only-ref methods on armeabi libcocos (4, all
  `__function::__func*` virtual_24/28/32) vs our 104 only-ours
  `__func*` methods (mostly virtual_0/4) suggest our run start for
  those vtables is offset from the reference's (it lists later slots
  we truncate, we list early slots it drops) — worth a direct
  `av`-dump comparison on one `__func` vtable in round 20.

## 5. Libcocos armeabi — the 45 `.text` only-ref

All `fcn.*`, no symbols. Tight clusters of tiny thunks:
0x14d7a3c (`str r0,[r1]; bx lr`), 0x14d7a44 (`bx lr` alone),
0x14d7a48 (`bx lr` alone), 0x14d7a58 (`push {fp,lr}; …`);
0xea1b50 (`bx lr`), 0xea1b54 (`b #0xea1b50`). None are vtable slot
values (checked by word search in `.rodata`/`.data.rel.ro`, except
0x1000010 which appears as a word in `.rodata` tables). They are
reachable only via `b` (tail-call) targets or ICOD refs — the same
mechanisms as §2/§7 (`aac` + ICOD follow), plus the known
0xeaebe8 decoder/sync miss. The 1,575 `.plt` only-ref / 883
only-ours remain the biggest bucket; the mechanism is proven
(sweep-only `.plt` targets + post-`aa` hints = 12,117, exactly the
reference count) but hint generation is still unsolved — the
round-18 expansion-seed and aa-hint-seed tries were net negative
and are NOT retried here. Arm64 libcocos only-ref: 66 `.plt`
(`b`-target stubs, known) + 78 `.text` + 1 other (0x1f8); arm64
libgame only-ref 29 includes 0x100/0x11c (before `.hash` — the
reference analyzes header bytes as code at vaddr 0x100).

## 7. Stage experiment: which `aaa` step creates the DATA functions? — DONE

Reference session on armeabi libgame, one `r2` invocation dumping
`afl` after each step (`target/r2diff-ref19-iter/ref-lg-stages/`):

| stage | functions |
|---|---|
| `aa` | 3,184 |
| `aac` | 7,395 (+4,211) |
| `aar` | 7,395 (0) |
| `avrr` | 7,395 (0) |
| `aavq` | 7,395 (0) |
| full `aaa` | 11,518 |

First-appearance stage of the 244 libgame only-ref marks:
`aa` 53, `aac` 142, `aar`/`avrr`/`aav` 0, full-only 49.
The 53 `aa` marks include all the DATA marks (0xaf418,
0x13cf14, 0x15ea40, 0x16b708, 0x16d488, 0x16f628 — all present
after plain `aa`). The 49 full-only marks are 3 `method.*` and
43 `fcn.*` (+3 other): the `method.*` come from
`af @@ method.*` (4,159 method functions in full afl vs 112
after `avrr`), the `fcn.*` from `aaef` (emulation;
`anal.emu` defaults true, `cconfig.c:4116`) — neither stage was
run in the staged session. So `aar` creates NO functions at
all, and the DATA marks come from `af` itself (§3b mechanism).

Proved with single-`af` probes (fresh sessions, no `aa`):
- `af @ 0x308980` (entry.init343) creates `fcn.000af418`.
- `af @ 0x30b200` does NOT create 0x76970 (an epilogue pop
  inside `sym.std::_Rb_tree...` 0x76928), even though the ICOD
  xref from its loader `ldr` at 0x30b262 IS recorded.
- Direct `af @ 0x6b870` DOES create it (no containment check
  in `af` itself); `af @ 0x30f580` does NOT create 0x6b870.
- The loaders use the same Thumb PIC pattern (`ldr` delta +
  `add reg, pc`): the pool VALUE is a delta, not an absolute
  address — 0xaf418 and 0x6b870 are both PIC deltas that happen
  to point at code. What matters is only whether the follow
  runs, per §3b.

## 8. Round-20 leads (in priority order)

1. **Tight function extents, then the gated ICOD follow (§3b).**
   The gated ICOD pass is implemented, measured, and reverted;
   its only missing piece is the container check: the reference
   follows an ICOD ref only when the target is NOT inside an
   already-existing function (tight extents), and our sizes are
   loose next-address spans (113/113 extras and 44/44 recovered
   are contained in ours). Track per-function measured extents
   from the expansion walk (max decoded address / visited-block
   intervals per function) and use those for the containment
   test in the ICOD pass; re-measure. Expected: recover ~44 on
   libgame at ~0 extras. The session-bits mode for
   `r_anal_data_type` (`r_core_seek_arch_bits` at the referrer,
   order-dependent) is the second unreplicated input — if the
   container check alone is not enough, that is the next thing
   to model.
2. **`aac` stage: 142 libgame only-ref.** The reference's `aac`
   (call-graph expansion) recovers 142 marks our expansion
   misses. Biggest sub-lead: the 0x1c332e dispatch region
   (mode-mixed Thumb `b` entries with ARM `bl`s at 2-mod-4
   addresses; §2b) — probe the sweep's mode at 0x1c35ec and
   whether 0x1c35ec/0x1c3720/0x1c3770 are `blx` targets.
3. **`aaef` (emulation): 43–46 full-only `fcn.*` marks.**
   `anal.emu` defaults true; emulation finds computed refs
   (`add r3, pc, r3` PIC, jump-table targets, missed calls).
   A port is a big build (ESIL emulation over all functions);
   start with a targeted probe: emulate only the functions
   containing the 3 `add`-DATA referrers and the switch-table
   owners, and see which full-only marks appear.
4. **Classifier fix (ready, unapplied): `pop.w`/`push.w`.**
   `classify` in `crates/arch/src/insn.rs` has no `pop.w` /
   `push.w` arms, so Thumb-2 wide pops classify as `Other`
   instead of `Ret`/`Push` — the walk falls through a
   `pop.w {..., pc}` instead of ending the block. Fix + unit
   tests were written and green this round, then reverted with
   the ICOD pass; re-apply as its own measured item.
5. **Vtable `std::__func` run-start offset (§4)** and the two
   untested `vtable_parse_at` differences (text-section name
   check, RTTI data-section check); direct `av`-dump comparison
   on one `__func` vtable.
6. **Arm64 contained-starts (480/1,205 libcocos)** via real
   containment / recursive descent — NOT the reverted lookahead
   stop (§1).
7. **PLT hint generation** still unsolved (mechanism proven,
   round-18 seeds net negative — do not retry them).
8. **`aar` premise is dead**: `aaa` never runs `aarr`, and the
   ungated DATA pass is a proven −9,700-function mistake. Do
   not re-implement either.

## 6. Process notes

- The tree is shared with sibling workers (parity in
  `crates/bin`, CI in `.github/workflows/differential.yml`,
  `crates/core/src/bin.rs`). One `cargo build --release` failed with
  8 errors in `r2bin` from a sibling's in-flight edit; a later build
  succeeded. A sibling OVERWROTE `crates/anal/src/lib.rs` mid-round
  (same contested-file incident as round 16), wiping the
  branch-stop experiment — it was net-negative anyway, so the
  overwrite is its revert, but future workers must diff before
  building/measuring and re-apply after an overwrite.
- A first containment script silently parsed 0 ref functions (the
  reference `afl` carries ANSI escapes; `round8_overlap.py` strips
  them, my ad-hoc parser did not) and reported vacuous 0/38. Fixed
  with ANSI stripping; all containment numbers above are from the
  corrected run (`target/r2diff-ref19-iter/contain.py`).
- Strategy change honored: no full local differential. All
  measurements are single-fixture `aaa;afl` runs vs saved reference
  outputs (ref16 afl) via `scripts/round8_overlap.py --saved`, plus
  single-fixture reference runs on armeabi libgame for the `axt`
  classification, the stage experiment, and the `af` probes
  (each seconds to ~4 min). The revert of both DATA passes was
  verified by re-running all 4 fixtures: baseline numbers
  reproduced exactly (symdiff 5,395).

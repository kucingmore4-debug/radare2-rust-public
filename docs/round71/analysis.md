# Round 71 — analysis notes

## The completes-gate predictor (round 70's lead, found)

Round 70 proved the case-function mechanism by instrumenting the
reference: a jump-table case target becomes a function iff (a) the
dispatch-owning function completes `R_ANAL_RET_END` so its CODE refs
are followed, and (b) at follow time the target's container does not
contain the dispatch. Gate (a) had known values for 10 of the 16
fired sites (1 follow, 9 skip) and no offline predictor; the 6
remaining sites produced neither log line. This round finds the
predictor: **simulate the reference's `fcn_walk` frame machine over
AArch64 block graphs decoded with our own disassembler, and read off
the walk's last return value** — `END` (refs followed), `ERROR`
(refs skipped), or `NOP` (the silent `fcnlen == 0` error path).

### The NOP mechanism (why the 6 sites were "neither")

Patch 3 (`docs/round71/gen_patch3.py`, same scratch copy at
`target/round70/ref-instr/`, reference tree untouched) logs every
silent exit of `__core_anal_fcn` for the 6 neither-line sites. All
6 switchfns were entered once as top-level seeds (`from=UT64_MAX`,
`depth=127`) and exited via `fcnlen == 0` after reaching full size
(`target/round71/r71.log`):

| switchfn | dispatch | size at zero |
|---|---|---|
| 0x1aa7480 | 0x1aa74f0 | 344 |
| 0x1bda608 | 0x1bda620 | 28 |
| 0x1c4229c | 0x1c422d8 | 744 |
| 0x20f275c | 0x20f27a8 | 408 |
| 0x22d0bac | 0x22d0c10 | 324 |
| 0x23957a4 | 0x23957fc | 496 |

`fcn_walk` never returns 0 itself (`w.last_ret` starts
`R_ANAL_RET_END`, `R_ANAL_RET_*` are -1..-4); the 0 is
`R_ANAL_RET_NOP`, assigned by `gotoBeach(R_ANAL_RET_NOP)` in
`fcn_scan`'s arm64 UJMP/RJMP arm: **a block ending in an AArch64
indirect branch (`br` — the jump-table dispatch itself) ends with
ret NOP**, non-inherit, so when that block's exit runs last the
whole walk returns 0 and `__core_anal_fcn` takes the `fcnlen == 0`
error path without logging either patch-2 branch. (The DATA/STRING/
FORMAT meta check at the top of `r_anal_function` is the other
theoretical source of 0; a plain-reference `aa; C*` run shows no
such meta at 4 of the 6 end addresses, and the NOP mechanism
explains all 6 uniformly.) The reproduction run still gives
`aa; afl` 45,021 lines, byte-identical to round 70's baseline, and
the patch-2 lines reproduce exactly (1 refs-followed, 15
refs-skipped).

### The simulator

`crates/arch/examples/r71_a64walk.rs` (scratch probe, deleted after
landing) ports the ARM `arm_walk` scanning loop + `walk_broken`
replay (`crates/anal/src/lib.rs`) to AArch64, with one addition:
a block ending in an indirect branch (`br`, no direct target)
records a `Nop` exit instead of `End`, and the replay returns the
last value (`END`/`ERROR`/`NOP`) instead of just brokenness.
AArch64-only simplifications: fixed 4-byte instructions, no mode
flips, no literal-pool refs, `follow_below_start = true`. Decoding
is one instruction at a time via `disassemble_one_flow`, exact for
AArch64 (no IT-block state).

Measured on the 16 sites (`target/round71/walk_end.out`,
`win_end.out`, `docs/round71/measure_gate.py`), with both
`stop_at` variants (next our-afl function, and section end):

| gate truth | switchfn walk | count |
|---|---|---|
| follow (0x21b413c) | caller 0x21b402c `END` (switchfn itself `NOP`) | 1 |
| skip (9 sites) | switchfn `ERROR` | 9 |
| neither (6 sites) | switchfn `NOP` | 6 |

**16/16, robust to the stop bound.** The only subtlety is the
owner: the good site fires through its CALLER, not its switchfn
(the switchfn is `fcn.021b40f4`, never a reference function). The
window scan (every our-afl function starting within 0x4000 before
each dispatch) finds exactly one other END-covering walk: skip
site 0x19d823c via 0x19d80b8 (`method.HawkDrone.getThrustPoint__`).
That is a false positive of the unbounded model: the reference
analyzes symbols in bin order (`anal.symsort` defaults to 0), and
updateStep (bin index 39816) is analyzed before getThrustPoint
(53699), so getThrustPoint's walk is blocked by already-claimed
code. The seed-order-aware rule (R-C) — a covering walk is blocked
at the first SYMBOL start it would cross whose bin index precedes
the walker's; a non-symbol start never blocks, which is why the
good site's caller crosses `fcn.021b40f4` — fires only on the good
site.

### Measured effect on R6 (our computed targets)

`docs/round71/measure_gate.py` (saved artifacts only):

| rule | GOOD | BAD | NEUTRAL | net |
|---|---|---|---|---|
| R-A switchfn END | 0 | 0 | 0 | 0 |
| R-B any END-covering | 25 | 2 | 0 | +23 |
| **R-C seed-order-aware** | **25** | **0** | **0** | **+25** |

R-B's 2 BAD are both at 0x19d823c (the false-positive owner).
R-C is the landable rule: with gate (a), R6 fires exactly the 25
good-site case targets and nothing else. It is NOT landed this
round: firing needs the jump-table target resolution ported into
our code (the R5 sets live only in measurement scripts; our crates
have no jump-table resolution, only the `anal.jmptbl` config keys)
plus the gate wiring — that is round 72's work, with full
differential verification. Expected gain then: symdiff 2579 → 2554
on arm64 libcocos, no other fixture touched (all 16 sites are on
arm64 libcocos).

### What landed this round

- `aarch64_walk_end()` in `crates/anal/src/lib.rs` (the simulator
  as a library: `Aarch64WalkEnd::{End, Error, Nop}`), with 6
  synthetic unit tests mirroring the ARM walk tests
  (straight-line END, `br`-block NOP, NOP rescued by a later ret
  END — the good-site caller shape — NOP-as-last-successor,
  loop back-edge ERROR, duplicate-target rescue END). Lib tests
  531 → 537.
- CHIP-8 disassembly probe: exhaustive, 65536/65536 vs the
  reference (`docs/round71/chip8_probe.py`). Parity 345 → 346/558.

## Round 72 lead

Port the reference's arm64 jump-table resolution
(`r_anal_jmptbl_arm64_from_br`, `libr/anal/jmptbl.c`) into our
code, wire gate (a) via `aarch64_walk_end` with the R-C
seed-order blocking, fire R6 case targets in `aaa`, and verify
the full differential (expect symdiff 2579 → 2554, all 25 good
targets recovered, 0 BAD). The remaining only-ref after that:
arm64 libcocos 102 − 25 = 77 (66 `sym.plt`, 3 +4 Thn thunks,
orphans, malloc thunks, blocksplit, quirks — see round 70's
differential notes).

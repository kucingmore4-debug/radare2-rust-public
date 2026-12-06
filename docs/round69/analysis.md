# Round 69 — analysis notes

## Method: bisect the reference for the case-function creator, then measure offline

Round 68 left one open question: which `aaa` step creates the 24
`case.*` functions (plus 1 `try.*`) at the 0x21b413c jump table on
arm64 libcocos, when `af @@ sym.*` alone creates 0? The untested
hypotheses were `anal.calls=false`, the `dL esil` step, plugin
PRE_ANALYSIS hooks, and the jacuzzi tail (`flag_every_function` +
noreturn propagation). All were bisected this round on the reference
binary (`docs/round69/bisect_ref.py`, `bisect2.py`), and the
order-sensitive rule they pointed at was measured offline
(`docs/round69/measure3.py`, `target/round69/measure3.json`).

## Bisection phase 1: the creator is inside `cmd_aa`, not the `aaa` tail

Each experiment: fresh fixture copy, reference r2 6.2.7, count
`afl` lines matching `case.0x21b413c` (arm64 libcocos):

| label | commands | case fns | afl lines |
|---|---|---|---|
| 01_aa | `aa` | **24** | 45021 |
| 02_sym_only | `af @@ sym.*` | 0 | 44373 |
| 03_aa_nocalls | `e anal.calls=false; aa` | **24** | 45021, byte-identical to 01 |
| 04_sym_afva | `af @@ sym.*; afva@@F` | 0 | 44373 |
| 05_sym_afva_head | `af @@ sym.*; afva@@F; aac; aar; avrr; af @@ method.*; aap; aaef` | 0 | 72082 |
| 06_sym_head_dLesil | `af @@ sym.*; aac; aar; avrr; af @@ method.*; aap; aaef; dL esil` | 0 | 72082 |

Ruled out: **anal.calls** (03 == 01 byte-identical), **afva@@F**
(04 == 02 counts), **aac/aar/avrr/af @@ method.*/aap/aaef**
(05: 0), **dL esil** (06 == 05 counts), and with them the whole
post-`aa` part of `cmd_aaa`: **PRE_ANALYSIS hooks** and the
**jacuzzi tail** (`flag_every_function` + propagate_noreturn) cannot
be the creator, because plain `aa` (which runs neither) already
gives all 24. Reading the code agrees: the only PRE_ANALYSIS
plugins are `jni` (scan stores tables in sdb, creates no functions)
and `thumb` (ineligible at 64-bit), and `flag_every_function`
only creates flags.

The creator is therefore inside `cmd_aa` itself: entry0, PLT
stubs, imports (`af@@@i`), symbols, main, entries — or the ORDER
in which it analyzes them (`anal.symsort` defaults to 0, i.e.
symbol-table order, where `af @@ sym.*` iterates flags in address
order).

## Geometry: the switch belongs to a transient callee

- The dispatch (`br x10` at 0x21b413c, byte-indexed table at
  0x16c2f22, base 0x21b4140) is inside the switch function at
  **0x21b40f4** (prologue `sub sp,sp,#0x80`, 54 blocks / 772 bytes
  when analyzed alone). 0x21b40f4 is never its own `afl` entry in
  any `aa`/`af @@ sym.*` run.
- `sym.mc::inapppurchases::setSubscriptionProrationModes` at
  0x21b402c calls 0x21b40f4 twice (`bl` at 0x21b407c/0x21b4088).
  In `aa` runs it is 4 blocks / 200 bytes (correct small function);
  in sym-only runs it is 54 blocks / 960 bytes (it swallowed the
  switch function and all its cases).
- The 24 case functions are exactly the case targets
  **>= 0x21b4264**; the ~16 targets in 0x21b4140–0x21b4260 never
  become functions. The 24 split as 15 inside `forceUpdate`
  (0x21b4260, symbol-table index 30791) + 9 inside
  `performPurchase` (0x21b42f0, index 2824). The caller
  0x21b402c is index 31164 — both containers are analyzed before
  it in symbol-table order.

## Bisection phase 2: order-dependence proved with two-function runs

| label | commands | case fns | 0x21b402c |
|---|---|---|---|
| 10_switch_only | `af @ 0x21b40f4` | 0 | — (switch fn 54 blk / 772 B) |
| 11_caller_only | `af @ 0x21b402c` | 0 | 54 blk / 960 B (swallowed) |
| 12_perf_first | `af @ 0x21b42f0; af @ 0x21b402c` | **9** | 42 blk / 684 B |
| 13_caller_first | `af @ 0x21b402c; af @ 0x21b42f0` | 0 | 54 blk / 960 B |
| 14_switch_then_caller | `af @ 0x21b40f4; af @ 0x21b402c` | 0 | 42 blk / 732 B |
| 15_caller_then_switch | `af @ 0x21b402c; af @ 0x21b40f4` | 0 | 54 blk / 960 B |

The 9 in experiment 12 are exactly the case targets inside
performPurchase's 308-byte span (0x21b42f4–0x21b4318). So: a case
target becomes a function only if, at the moment the switch
function is analyzed (via call-following from its caller), the
target already lies inside a *different* registered function.
Analyzing the caller first (11/13/15) lets its walk swallow the
switch and all cases; analyzing the switch alone (10/14) makes
the cases its own blocks. This matches `r_core_anal_fcn`
(`libr/core/canal.c`): following a CODE ref to `at`, it creates
a new function at `at` (and clips the containing function) unless
a function already starts at `at` or the containing function
also contains `from`.

## R5 measurement: the order-sensitive rule is net-negative, do not land

`docs/round69/measure3.py` models `aa` registration time offline:
every symbol function has time = its symbol-table index (entry0 /
imports: -1); any other function has time = the minimum time over
symbols that can reach it through `bl` edges (call-following);
a case target fires iff it lies inside a function F (symbol sizes
from `is`, else our size), F is not the switch function, and
time(F) < time(switch function). Ground truth: round-67 our afl
vs round-26 ref afl. A second variant (R5b) uses our sizes for
all containers; results are identical.

Arm64 libcocos (544 byte-indexed sites), bound 512:

- **R5: GOOD 25 BAD 168, net −143. Do not land.**
- The model captures all 25 good targets (containers:
  `forceUpdate` time 30791, `performPurchase` time 2824, both <
  switch time 31164), but also fires on 168 bad targets at 15
  other sites, 167 of them inside symbol functions. The
  `dispatch inside container` refinement fires on 0 bad (and 0
  good) — it does not separate them.
- Arm64 libgame: 0 sites, GOOD 0 BAD 0.

## Flags check: switches resolve everywhere; the gate is downstream

`af @@ sym.*; f~case.…` on the reference shows `case.*` flags
for the good site AND for bad sites (0x19d823c, 0x1aa74f0,
0x1bd8ae4) — the jump tables are resolved in all of them, so
table resolution is not the discriminator. The split gate is
downstream, in the CODE-ref following / block-ownership state
at the moment the switch is analyzed (which function *first*
contains the target, `anal.depth` limits on call-following,
walk failures). Round 70 lead: instrument the reference's
`r_core_anal_fcn` decisions for the 16 fired sites (or replicate
the block-ownership state machine) instead of re-measuring
address-level proxies — every address-level proxy tried so far
(bound, table section, target-inside-function, dispatch-window,
use-shape, registration order) fails on 168 targets.

## Trap found this round: `import bisect` shadowed the stdlib

`docs/round69/measure3.py` does `import bisect` (stdlib). When
run as `python3 docs/round69/measure3.py`, `sys.path[0]` is
`docs/round69/`, which contained `bisect.py` (the phase-1 script)
— so the import executed the whole bisection again (top-level
code), three times, each time masquerading as the measurement
(new script name, new log name, even a renamed copy all "ran
bisect"). Symptom: a `python3 docs/round69/*.py` process whose
cmdline says one script but whose open files / r2 children are
the bisection's. Fix: the phase-1 script is now
`docs/round69/bisect_ref.py`; `bisect` resolves to the stdlib
again (verified). **Lesson: never name a script in a measured
directory after a stdlib module it (or its imports) use.**
The replays were harmless — they re-confirmed phase-1 results
(01: 24 cases, 02: 0, 03: 24) — but they overwrote
`target/round69/bisect/02_sym_only.afl` mid-run once; it was
re-run cleanly afterwards (77 s, 0 cases, 44373 lines, identical
bytes).

## Other leads checked

- 0x21b4264 (case.34) overlaps `forceUpdate`'s 8-byte analyzed
  extent; the reference lists both the symbol function and the
  case function at overlapping addresses. Our side lists
  `forceUpdate` at 144 bytes (symbol size / next-function
  estimate) and no case functions.
- Our side already matches the reference's *shrunk* container
  size for 0x21b402c (200 bytes in both), but not the case
  functions or the clipped `forceUpdate` (8 B) / `performPurchase`
  (28 B) sizes — those sizes are a consequence of the case
  functions being created, not a separate rule.

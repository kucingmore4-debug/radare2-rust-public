# Round 70 — analysis notes

## Method: instrument the reference instead of re-measuring proxies

Round 69 ended with the lead: instrument the reference's
`r_core_anal_fcn` decisions for the 16 fired case sites, instead of
re-measuring address-level proxies — every proxy tried so far
(bound, table section, target-inside-function, dispatch-window,
use-shape, registration order) fails. This round did exactly that,
in two steps, without modifying the reference tree:

- `docs/round70/gen_patch.py` builds a patched **copy** of the
  reference at `target/round70/ref-instr/` (563 MB copy of
  `~/workspace/reference/radare2`, original md5 unchanged) and adds
  `R70_*` logging to `r_core_anal_fcn` in `libr/core/canal.c`:
  entry (`at`/`from`/reftype/depth), the containing function found
  by `anal_fcn_find_existing` + whether it contains `from`, the
  function containing `from`, and the outcome (already /
  inner-suppress / created). Only `libr/core` was rebuilt in the
  copy (~3 s); the installed `r2` binary runs against the patched
  `libr_core.so` via `LD_LIBRARY_PATH`. Log: `target/round70/r70.log`.
- `docs/round70/gen_patch2.py` extends the same copy with
  `__core_anal_fcn` outcome logging: `R70 refs-followed` when a
  function whose extent contains one of the 16 dispatches ends
  `R_ANAL_RET_END` (its refs are followed), `R70 refs-skipped`
  when it ends in error (refs followed only with
  `anal.brokenrefs=true`). Log: `target/round70/r70-2.log`.

## Result 1: the good site's decisions, call by call

`aa` on arm64 libcocos with the instrumented build reproduces the
round-69 baseline exactly (45,021 `afl` lines, all 24 case
functions). The log has 39 decision calls, all with
`from=0x21b413c` (the good site's dispatch), `rt=355`, `depth=126`:

| outcome | count | what it means |
|---|---|---|
| inner-suppress | 13 | target inside the caller `0x21b402c` (transient size 920, contains `from`) — no new function |
| created | 25 | target inside `forceUpdate`/`performPurchase` (or a just-created case fn), `contains_from=0` — new function, container clipped |
| already | 1 | `0x21b42f0` (`performPurchase` itself, a symbol start) |

The 13 suppressed targets are exactly the case targets in
`0x21b4140–0x21b4260`; the 25 created are exactly the case targets
`>= 0x21b4264`. The `fcn` line for created targets shows the
clipping cascade: `0x21b4264` is created inside `forceUpdate`
(144 B), `0x21b426c` inside the just-created `case.0x21b413c.34`
(120 B), and so on. Note `created=0` in the log: `__core_anal_fcn`
returns false for all 25 (their walks end via the `error:` label)
yet the functions register with partial size (`now_at=1`) — the
return code is not the creation signal.

The round-69 offline model is now explained: it used final/symbol
sizes, but at decision time the caller had swallowed the switch
function (920 B vs its final 200 B), so the offline
`dispatch_in_container` check was false for all 193 fired targets.
The gate is real, but it operates on **transient** extents.

## Result 2: the 15 bad sites are never followed at all

The default-`aa` log has **zero** calls for any bad-site target.
Two follow-up experiments pin down why:

- `e anal.brokenrefs=true; aa` (correct key is `anal.brokenrefs`;
  the first attempt used the nonexistent
  `anal.followbrokenfcnsrefs` and was a silent no-op, afl
  byte-identical to base): afl grows 45,021 -> 56,950 lines
  (+11,930, mostly `sym.*` — following refs of failed functions
  is a global change, not a case rule, and must NOT be landed),
  case functions 24 -> 36 (11 new at `0x1d00818`, 1 at
  `0x1a54f18`, plus the `0x1d00954` target becomes
  `try.5356.1d008d0.from`). The instrumented brokenrefs log
  (`target/round70/r70-br.log`, 103 calls) shows the 12 fired
  targets at `0x1d00818` are all created when followed, and 65
  further calls for true targets of 8 other bad sites are all
  inner-suppressed. The other 156 R5-bad targets never get a call
  even under brokenrefs.
- `f~case.` after `aa` gives the reference's TRUE resolved target
  sets (575 sites, 4,930 flag addresses). Overlap with the R5
  computed sets is 0 for 14 of the 16 sites: our table parsing
  (disp/table/bound) resolves different targets than the reference
  there. R5's BAD 168 are almost all **phantoms** — targets the
  reference never resolves. (`0x1bda620` has zero `case.*` flags:
  its table is never resolved at all.)

## Result 3: the completes-gate (patch 2)

`target/round70/r70-2.log` (default `aa`):

- Exactly **one** `refs-followed`: the good site's caller
  `0x21b402c` (size 712 after clipping, depth 127). The switch
  function's refs are followed as part of the caller's analysis
  completing — the switch code was walked as part of the caller.
- **15** `refs-skipped`, all `fcnlen=-1` (`R_ANAL_RET_ERROR`): 9
  own one of the 16 dispatches (`0x19d8170`, `0x1ab3138`,
  `0x1bd823c`, `0x1be0a1c`, `0x1d00580`, `0x1d6941c`,
  `0x20afe08`, `0x2207198`, `0x233581c`); 6 own other dispatches.
- 6 of the 16 sites (`0x1aa74f0`, `0x1bda620`, `0x1c422d8`,
  `0x20f27a8`, `0x22d0c10`, `0x23957fc`) have neither line: their
  dispatch-owning walk never reaches either branch.

So a case target becomes a reference function iff (a) the
dispatch-owning function completes `R_ANAL_RET_END` (its CODE refs
are followed) **and** (b) at follow time, the target's container
does not contain the dispatch. Gate (a) fails for 15/16 sites;
gate (b) then decides the good site's 39 true targets (25 create,
13 suppress, 1 already).

## R6 measured on TRUE targets (`docs/round70/measure6.py`)

R6 (fire iff the target's container, in our final afl, exists and
does not contain the dispatch), applied to the reference's true
flag targets at the 16 sites:

- **GOOD 25, BAD 34, NEUTRAL-fire 2, net −9.** The 34 bad fires
  are 4 at `0x1bd8ae4`, 18 at `0x1c422d8`, 12 at `0x1d00818` —
  exactly the sites where gate (a) blocks following by default.
  With gate (a) the result would be GOOD 25 BAD 0, but gate (a)
  has no offline predictor yet: it is a property of the
  reference's walk (which function owns the dispatch, whether its
  walk reaches the dispatch and ends `RET_END` vs `RET_ERROR`),
  not of final extents. **Do not land R6 as modeled.**
- R5 is also corrected, not just re-measured: its BAD 168 were
  phantoms (our targets ≠ ref targets), so the R5 net of −143
  overstated the cost of the order-sensitive idea — the idea
  itself is still not landable, because without gate (a) any
  address-level rule fires on the 34 true bad targets too.

## Round 71 lead

Find an offline predictor for gate (a) in our own analysis state:
for each dispatch, does our walk of the dispatch-owning function
"complete" (in our terms — e.g. the function ends at a `ret` with
no truncated/unclaimed block, vs our walk stopping early)? The
candidate must be measured against the 16 sites' known gate
values (1 follow, 9 skip, 6 neither) before any rule is landed.
The 6 neither-line sites need one more instrumentation pass
(log the walk's end reason for their dispatch owners) if the
predictor search stalls.

## Parity: bf assembler lands (345/558)

The only open architecture was `x86.nz` (remaining 5 misses are
nzasm bugs deliberately not reproduced). The next open probe was
the smallest assembler plugin, `bf` (`libr/arch/p/bf/plugin.c`,
`assemble()` is a ~60-line prefix matcher). Probe:
`docs/round70/bf_probe.py`, 102 assemble cases + 19 disassemble
cases, ours (`target/release/rasm2`) vs reference `rasm2 -a bf`.

What landed (`crates/arch/src/asm.rs`, `crates/core/src/asm.rs`,
`crates/cli/src/bin/rasm2.rs`):

- `assemble_bf`: the plugin's prefix matcher, quirks included —
  case-insensitive (`Trap` -> `0xcc`, `WHILE` -> `0x5b`),
  `buf[1]==' '` strips 2 chars, `, N` repeat count (atoi),
  `[` selects the bracket form, `inc`/`dec`/`while`/`loop` force
  n=1, `trap` emits `0xcc` (disassembly prints `trap` for
  0x00/0xff), n <= 0 fails. Wired into `Assembler::new` and the
  `assemble()` dispatch; `target_arch` gains `bf`/`brainfuck`.
- Shared-path fixes the probe forced (all arch-independent, in
  `libr/asm/asm.c` terms): `Assembler::assemble` strips leading
  `IS_SEPARATOR` chars per line (`[`, `]`, `,` alone now assemble
  to nothing, silently); `rasm2` exits 1 with no output when
  nothing was assembled; `rasm2` prints `ERROR: Unknown
  directive (<line>)` before `Cannot assemble` for '.' lines
  whose first word is not a known directive (list transcribed
  from `parse_asm_directive`); `substitute` keeps a trailing
  comma (`add ptr,` -> atoi("") = 0 -> error, instead of silently
  becoming `add ptr`).
- Probe: **assemble 102/102, disassemble 19/19** (the `-d`
  address prefix is stripped per the round-27 precedent).
  Regression: `x86.nz` probe still 257/262 (same 5 deliberate
  misses). `cargo test --workspace --lib` passes, clippy
  `--workspace --all-targets -- -D warnings` clean, fmt clean.
  Parity: **345/558** (assembler plugins 6/42).

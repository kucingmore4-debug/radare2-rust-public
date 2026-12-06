# Round 65 — differential analysis (paciasp/pacibsp prologues, `aap` PLT `b` seeding)

## Headline

**Symdiff 2,592 -> 2,581 (-11, arm64 libcocos only).** The win is
the `paciasp`/`pacibsp` prologue rule (6 reference functions
recovered). The round's main investigation — seeding the 66
`b`-only `sym.plt.*` stubs the reference's `aap` step creates —
was measured net-negative three ways (worst +375) and reverted in
full; the discriminator is real on raw caller data but our
phase-split approximation of the reference's pre-`aap` set cannot
reproduce it, and the control-flow-walk attribution is noisier
than the raw byte scan. Details and numbers below; the reverted
code is recorded in `docs/decisions.md` (do-not-retry).

## 1. paciasp/pacibsp prologues — LANDED (-11 symdiff)

- The reference's `aap` exact prelude patterns include
  `7f2303d5` (`paciasp`) and `3f2303d5` (`pacibsp`). All 29 such
  words in arm64 libcocos `.text` are reference function starts,
  and 6 were missed because the sweep only saw the following `stp`
  (4 bytes late) — e.g. `fcn.0240a9fc` opens with `pacibsp` after
  three `bl`s, with no terminator before it, so none of the
  after-terminator rules fire.
- Fix (`crates/anal/src/lib.rs`, `crates/arch/src/disasm.rs`):
  `paciasp`/`pacibsp` are function starts wherever they occur
  (`find_starts` / `find_starts_short`, exact words `0xd503237f` /
  `0xd503233f`), and weak prologues in `prologue_flags`. Rationale
  for the strong form: compilers emit them only at function
  entries, so unlike `stp`/`sub sp` they are never a mid-function
  save. The other four reference exact patterns (`dac1a7fe` etc.,
  register-form PACIA/AUTIA) are NOT prologues: capstone does not
  even decode them, they can occur mid-function signing a pointer,
  and none occurs in either AArch64 fixture — they stay out.
- `docs/round65/aap_probe.py` (prelude-hit classification on
  arm64 libcocos `.text`): 5,286 hits, 5,260 inside our spans,
  26 in gaps; only 1 gap hit is a reference function
  (`fcn.0240a8e0`, recovered by the pacibsp rule — it is in our
  afl now), 25 are not. Naive gap seeding would be net +14 worse.
- Result: arm64 libcocos only-ours 1,189 -> 1,184, only-ref 110
  -> 104 (17 `fcn.*` -> 11); all other fixtures byte-identical.
  New tests: `aarch64_pacibsp_prologue_starts_at_pacibsp`,
  `aarch64_pacibsp_prologue_starts_mid_stream`.

## 2. `aap` creates the 66 `b`-only `sym.plt.*` stubs — CONFIRMED at the reference, seeding REVERTED

### Stepwise reference probe (measured, `docs/round65/ref_steps.py`)

Ran the reference `r2` on arm64 libcocos with cumulative `aaa`
step prefixes, counting how many of the 66 only-ref `sym.plt.*`
addresses appear after each step:

| steps | functions | of the 66 |
|---|---:|---:|
| `aa` | 45,021 | 0 |
| `aa; aac` | 59,633 | 0 |
| `aa; aac; aar` | 59,633 | 0 |
| `aa; aac; aar; avrr` | 59,633 | 0 |
| `+ af @@ method.*` | 59,633 | 0 |
| `+ aap` | 72,937 | **65** |

`aap` creates 65 of the 66 (the 66th, `sym.plt.__objc_exec_class`
at 0x240ec80, whose `b` callers are all in gaps, comes from a
later `aaa` step). Mechanism, from the reference sources:
`aap` runs `r_core_anal_fcn` at each prelude hit, and the hit
function's ref-following (`r_anal_analyze_fcn_refs`) follows its
CODE refs — which by then include the `aar` sweep's `b` xrefs —
creating the stub; the closure runs to depth 128, so callees of
hit functions create stubs too. Functions the reference already
had before `aap` are never re-analyzed, so a `b` from one of
those creates nothing.

### Raw caller data (measured, byte scan of `.text`)

1,134 raw `b` instructions in arm64 libcocos `.text` target the
66 stubs. Classifying each stub by the reference phase of its
`b` callers (caller function in the `s4` afl = pre-`aap`, in
`s5`-only = `aap`-added):

| stub set | all callers `aap`-added | all callers pre-`aap` | mixed |
|---|---:|---:|---:|
| the 66 true stubs | 53 | 0 | 13 |
| the 441 first-attempt spurious stubs | 24 | 413 | 4 |

The discriminator is real: **no** true stub has all its callers
in pre-`aap` functions, and 413/441 spurious stubs do. (The
`docs/round65/plt66_probe.py` dynsym hypothesis is not usable:
its `.plt` range regex reads the `readelf -SW` offset column as
the size, and its reference-afl regex does not strip ANSI codes,
so it reports 0 reference `sym.plt` functions.)

### Attempt 1: phase-split seeding (measured, reverted)

`seed_aap_plt_stubs` (`r2core::analyze_all`, AArch64 only):
pre-`aap` set = closure of entry + FUNC symbols + `.init_array`
targets under direct call/jump edges from a new
`r2anal::function_edges` (tolerant linear decode per section,
`bl` records target + fall-through, `b` records target, `ret`
stops, fall-through into a known start stops); `aap` set =
remaining starts closed under the same edges without crossing
into pre-`aap` or PLT stubs; seed the `aap` set's `b` targets
that land on PLT stubs.

Two bugs found while wiring it in (both fixed in the attempt,
both worth knowing):

- `function_edges` dropped every out-of-section target: PLT
  stubs live in `.plt`, outside the exec sections, so the first
  wired measurement recorded **0 stub jumps despite 1,134 raw
  `b`s** to the 66 stubs. Fixed with an `outside` parameter
  (extra targets to record even outside the section).
- The `pre` closure as first written (entry/symbols/init_array
  only) was 41,577 functions vs the reference's 59,633 pre-`aap`
  functions — the `aac` layer was missing. Adding the
  `analyze_all` sweep's `call_targets` as pre seeds grew it only
  to 42,477: the sweep's targets were mostly already in the
  closure, so the gap is membership, not size — the reference's
  `aa`/`aac` reach functions our edge walks never reach (its
  frame walk and linear sweep decode differently from our
  tolerant decode, and our walks stop at undecodable words and
  known starts).

Measured (fresh local `aaa; afl` + overlap): symdiff 2,581 ->
**2,956** (+375). All 66 stubs recovered (only-ref `sym.plt`
66 -> 0) but **+441** only-ours `sym.plt`. Reverted.

### Attempt 2: phase-split + pre-caller veto (measured, reverted)

Same as attempt 1, plus: a stub jumped to from any pre-`aap`
function is not seeded even if an `aap` function also jumps to
it (the raw-caller table predicts -53 +24 = -29). Measured:
symdiff 2,581 -> **2,876** (+295). Only-ref `sym.plt` 13 (the
13 mixed-caller true stubs, lost as predicted) but only-ours
`sym.plt` **348** (predicted 24). The walk-based attribution is
far noisier than the raw scan: `function_edges` walks follow
`b` chains through gaps and conditional successors, attributing
gap `b`s to whichever function walked into them. Reverted.

### Conclusion

The `aap` phase split is the right discriminator in the
reference, but it is not reproducible from our side: our
pre-`aap` set approximation differs from the reference's in
membership (not size), and our walk attributes `b`s the
reference's ref-following never sees. The 66 stubs stay
only-ref. Do-not-retry: `docs/decisions.md`. The reverted code
(`seed_aap_plt_stubs`, `function_edges` + its tests) was removed
in full; the tree keeps only the pacibsp rule and the rasm2
error text. A future attempt would need the reference's exact
pre-`aap` function set (e.g. from its own `aap`-step afl), not
an approximation of it.

## 3. x86.nz error text — LANDED (probe 247 -> 257/262)

See `docs/round65/parity.md`. `rasm2` now prints the reference
`ERROR: Cannot assemble '<line>' at line <n>` text on assemble
failure (first failing line, else line 1). The 5 remaining probe
misses are the nzasm VEX operand-swap (4) and `jcxz` garbage-bytes
(1) bugs, deliberately not reproduced.

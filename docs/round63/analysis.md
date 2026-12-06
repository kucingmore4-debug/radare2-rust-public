# Round 63 — differential analysis (armeabi libcocos, the 0x1113fac lead)

## Headline

**Fix landed: symdiff 3,367 -> 2,592 (-775, all on armeabi
libcocos).** The `arm_aa_hints` walks now seed from `bin.entries`
(the `.init_array` / `.fini_array` / `.preinit_array` targets)
after the FUNC symbols, as in the reference's `cmd_aa` — the 657
init targets with no symbol write the hints the sweep needs
(aa-hints 128,281 -> 129,627). 95 functions recovered (incl.
0x117380c, 0x1177a94), 680 spurious gone, zero new only-ours, the
other three fixtures byte-identical. The 0x1113fac "wrong Thumb
hint" lead is dead (the hint is faithful), but the forensics below
are what found the entries gap.

## What was proved

### 1. The 0x1113fac hint is faithful, not wrong

- Our aa-hints (128,281) do not contain 0x1113fac; symbol hints don't
  either. The (0x1113fac, Thumb) hint comes from the thumb scan: an ARM
  BLX-immediate at pc=0x183c2c, word 0xfa3e40de, in the LOAD-segment pass
  (region vaddr 0x0; 0x183c2c is inside `.hash`, not `.text` — the scan
  misdecodes data as code, faithfully).
- The reference's post-`aaa` `ahj` dump (286,702 entries, 192,496 with
  bits) contains (0x1113fac, 16/Thumb). Earlier `ahl~1113fac` printed
  nothing only because `ahl` is not a command in reference 6.2.7; `ahj`
  is the JSON dump.

### 2. Hint-map comparison (ours vs reference post-full-aaa)

- Symbol hints: EXACT match (69,415, 0 diffs).
- Full maps: only-ref 3,551, only-ours 9,188, **value-diff 0**.
- Our aa-hints are all ARM (128,281, zero Thumb) vs the reference's
  123,081 non-symbol aa-hints (532 Thumb) — but the reference dump is
  post-full-`aaa`, not aa-step-only (bare `aa` runs `cmd_aaa`, the full
  pipeline), so the comparison is apples-to-oranges.

### 3. Sweep-layer isolation (armeabi libcocos)

Targets 0x117380c / 0x1177a94 / 0x112bb58 / 0x111f7d8:

| hint layer | sweep targets | 4/4 found |
|---|---|---|
| sym-only | 20,774 | yes (reference `aac`-only: 20,773 functions) |
| sym+aa | 20,774 | yes (aa-hints innocent) |
| sym+scan | 15,539 | **no** (scan hints strand the sweep) |
| full | 15,029 | no |
| reference post-`aaa` map | 14,433 | 2/4 |
| reference prefix map (at `aac` time) | 15,329 | no |

### 4. Broken-walk gate (corrected addresses)

The 7 correct caller functions for the still-missing targets
(0x1171dd8, 0x1175cf0, 0x1176238, 0x1176530, 0x1177368, 0x11752bc,
0x112cf08, 0x1132958): 7 of 8 direct walks find their target call, but
**all are broken=true**, so the round-23 broken-walk gate drops them.
Only 0x1132958's walk misses its target (13 calls, broken=true).
Reference `af @ 0x1176530` alone records the CALL xrefs to 0x117380c
but does NOT create 0x117380c as a function — the reference's walk of
that caller also fails to follow refs.

### 5. Reference pipeline order (from source, `cmd_anal.inc.c`)

`cmd_aaa` order: `af@@@i` → `cmd_aa` (plt stubs, entry, symbols in
table order via `r_core_af` with `anal.calls=false`, main, entries) →
pre-analysis hooks (thumb scan AND jni scan; JNI only stores method
tables in SDB, writes no hints) → `afva@@F` → `aac` (linear scan) →
`aar` (xrefs only, does NOT create functions; on failed decode steps
minop then realigns to codealign) → `avrr` → `af @@ method.*` →
`aaef` (ESIL emulation, only if `anal.emu`) → `aan` → `afva@@@F` →
`aaft` → `aanr` → `aav` (`aavq` in `aaa`; only differs in verbosity)
→ DWARF integration (none here) → `flag_every_function`.

- `_anal_calls`: consults the hint at every address; on `r_anal_op`
  failure steps frozen `minop` (4 for ARM-32). `r_anal_op` returns -1
  on misalignment with size `codealign - (addr % codealign)`, but
  `_anal_calls` overwrites `op.size = minop` on failure — so the
  reference strands on a 2-mod-4 grid exactly like our sweep, given
  the same hint map + decoder.
- `aap` (prelude search) runs only if the file is unknown, or if
  `bits == 64 && asm.arch startswith "arm"` (AArch64). It does NOT run
  for armeabi-v7a in real `aaa` — but our pipeline has no prelude
  search at all, so this is a real gap for arm64 fixtures.
- `aav_cb` does NOT create functions (xref + `Cd` meta + `aav.*`
  flag only). `aav` vs `aavq` differ only in verbosity.
- `anal.symsort` default is 0 (no sort): symbols are analyzed in
  table order. Symbol-order staging (`aas` = `isq` order) produced a
  hint map IDENTICAL to `af@@@s` order (191,756 bits, 0 diffs) — order
  does not change the hint map.

### 6. Thumb-hint mystery resolved (partially)

libcocos has NO `$t`/`$a`/`$d` mapping symbols and NO Thumb FUNC
symbols (`thumb=0`, `odd_addr=0` over 41,823 FUNC symbols); all 2,373
Thumb symbol hints sit outside `.text` (e.g. 0xdb6ce3 in `.rodata`),
zero inside `.text` (0xea1b40..0x19cde50). Linear ARM decode of
`.text`: **285,513 `bl`, 0 `blx`** — there are no BLX-immediate
instructions in `.text` code, so aa-hint walks genuinely never emit
Thumb hints. The reference's 532–534 Thumb hints come from the scan
(ARM BLX targets found while linear-decoding segments including data
regions like `.hash`), not from `aa` walks.

### 7. Staging experiments (all negative)

- Manual prefix staging (`af@@@i; af@ entry0; af@@@s; a:thumb;
  afva@@F; aac; aar; avrr; af @@ method.*; aaef`) — 0x117380c appears
  after NONE of those stages.
- Full staging v2 (`af@@@i; af@ entry0; aas; a:thumb; afva@@F; aac;
  aar; avrr; af @@ method.*; aaef; aan; afva@@@F; aaft; aanr; aav`) —
  both `afl~117380c` checkpoints EMPTY.
- `aac*` (printCommands) in staging: 169,951 `af @` lines, but none
  for 0x117380c / 0x1177a94 / 0x111f7d8 — the reference's own sweep
  does not find them with the staging hint map. (0x112bb58 IS created
  by the symbol pass, as `j.fcn.019e36a0`, 1 block, 4 bytes.)
- Full local `aaa` DOES create all four (0x0117380c, 7 blocks, 92
  bytes, fcn.0117380c; 0x01177a94; 0x0112bb58; 0x0111f7d8), and still
  does with `e anal.emu=false` — aaef is NOT the source.
- Reference prefix hint map (sym + aa-step + scan, at `aac` time,
  `target/round63/ref-prefix-hints.json`): 191,756 bits (2,907 Thumb).
  Vs our full map (198,133): only-ref 2,849 (all ARM), only-ours
  9,226 (all ARM), value-diff 0. Its `a:thumb` added 1,124 hints (vs
  1,142 sym-only, 1,192 after full `aa`).

## The fix: entries seeds (staging4)

Comparing the staging afl against the real `aaa` afl showed the
staging OVER-creates by ~12k functions (59,063 vs 46,931) — because
bare `aa` runs `cmd_aaa` with an empty input, so its post-`aa`
tail is skipped and `ref-aa.afl` is the symbol-pass-only list, not
a full `aaa` list — and misses 1,637 functions real `aaa` has.
Those 1,637 are the `.init_array` / `.fini_array` entries:
`cmd_aa`'s entries loop (`r_bin_get_entries`) analyzes them, and
the reference's `aa`-only afl lists 589 of the 644 non-zero
init/fini targets as functions. 657 of the 1,611 init targets have
NO symbol, so a symbol-only seed set never walks them.

Staging4 (FUNC symbols + init/fini entry addresses, then the full
tail) creates 0x111f7d8 (1 block, 40 bytes) — none of the four
targets is itself an init target, and there is no data pointer to
any of them anywhere in the file, so the recovery comes from the
init functions' walks writing hints that un-strand the sweep (or
from `aaef`; the staging did not separate those two). 0x117380c
and 0x1177a94 still did NOT appear in the reference staging4 —
but they DO appear in OUR pipeline with the entries seeds, because
our expansion follows calls out of clean walks where the
reference's `aac` does not. 0x112bb58 remains only-ref: the
reference lists it as `j.fcn.019e36a0`, a 1-block 4-byte jump
alias to 0x19e36a0; our pipeline does not create jump-alias
stubs.

The fix in `crates/core/src/core.rs` (`arm_aa_hints`): after the
FUNC-symbol seeds, seed from `bin.entries` (mode from the entry's
low bit, as in `arm_hints`), skipping addr 0, first-seed-wins on
duplicates. The walk bound (`stop_at` = next seed by address) now
also reads the entry addresses — the same approximation as for
symbols. Measured: aa-hints 128,281 -> 129,627 on armeabi
libcocos, symdiff 3,367 -> 2,592, no regressions. The reverted
round-63 experiment (seeding the accum map from symbol hints) is
separate and stays reverted: it measured zero effect here.

## Change attempted and reverted

`arm_aa_hints` was changed to seed its accumulated hint map from
`Self::arm_hints(bin)` (symbol hints) with seeds filling only gaps —
faithful to the reference (walks consult the live hint map via
`r_anal_op` → `archBits`). Measured effect on libcocos: **none**
(aa-hints total still 128,281, Thumb still 0; no `$t` symbols, no
`blx` in `.text`). Reverted: unproven on any fixture, and its effect
on fixtures WITH `$t`/Thumb symbols is unmeasured. The observation is
kept as a lead for a future round: test on a fixture with mapping
symbols before landing it.

## Regression test added

`arm_aa_hints_and_symonly_sweep_match_reference` in
`crates/core/src/core.rs` pins the proved facts: aa-hints total in
120,000..135,000 (measured 128,281), Thumb count 0, and the sym-only
sweep finds all four targets.

## Open questions for round 64

1. 0x112bb58 (jump alias `j.fcn.019e36a0`, 1 block, 4 bytes) is
   the last of the four round-62 targets still only-ref. Our
   pipeline drops jump-alias stubs somewhere (shadowed-start
   drop, or the sweep never seeds it because its callers' walks
   are broken). Trace which pass drops it.
2. `aap` for AArch64: our pipeline has no prelude search.
   `cmd_aaa` runs it only when `bits == 64 && asm.arch
   startswith "arm"`, and the reference's loglines confirm it does
   NOT run for armeabi-v7a — but the arm64 fixtures (libgame 224,
   libcocos 1,299 symdiff) may recover functions from an `aap`
   equivalent. Scope it next round.
3. The broken-walk gate drops 7/8 sampled recoverable calls on
   armeabi libcocos; any future attempt to relax it must be
   measured against the round-23/18 regressions (thousands of
   extra `.plt` stubs / only-ours). The entries seeds recovered
   0x117380c/0x1177a94 without touching the gate — prefer
   seed/hint fixes over gate changes.
4. The round-26 prerequisite remains: full block-split claiming +
   AArch64 ICOD follow.
5. x86.nz probe is 128/262: extend the shared x86_64 encoder
   (memory operands, shifts, single-op sizes, accumulator
   immediates, `lea`/`imul`/`mul`/`div`, flags, `setcc`,
   `movzx/sx`) and re-probe; VEX forms and the nzasm quirks
   (`669c` pushf, bare-REX `mov eax, ebx`) are a separate
   decision.

## Arithmetic trap (re-recorded)

Hand-converting decimal addresses to hex produced wrong function
starts (e.g. 18310448 is 0x1176530, not 0x11764d0; 18292184 is
0x1171dd8, not 0x1171e48). Correct containing functions (verified by
code): 0x1171dd8, 0x1175cf0, 0x1176238, 0x1176530, 0x1177368,
0x11752bc, 0x112cf08, 0x1132958. Always compute hex with python, never
by hand.

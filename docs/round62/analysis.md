# Round 62 — analysis

## Differential: vtable methods never walked (fixed, −29 symdiff)

**Only-ref classification** (396 total, `target/round62/*.axt.json`
from reference `aar` + `axt`): armeabi `fcn.*` dominates (101
libgame + 161 libcocos); arm64 libcocos has 66 `sym.plt.*` (known,
needs block-split walk), 24 `case.*` + 1 `try.*` (all jump-table
targets of one switch at 0x21b413c), 17 `fcn.*`. Data-pointer /
`avrr` lead is tiny (29/396 pointed-to by a data word, several
false positives like `.gnu.hash` / `.rela.dyn`), so no
`avrr`-via-data-refs change.

**Key finding:** 128/167 armeabi-libcocos only-ref and 16/112
libgame only-ref have CALL xrefs — direct `bl` targets our sweep
misses. 108 of the libcocos ones are called from `method.*`
(vtable) functions.

**Root cause 1 — sweep stranding:** `arm_calls_mode_aware`
strands on a 2-byte grid after a Thumb→ARM hint flip (codealign
trap steps frozen minop 4 forever, never re-syncs). Proven by
debug prints: the sweep visits 0x111f602, 0x111f606, … (all
2-mod-4, thumb=false) and never lands on the `bl` at 0x111f6f0.
The wrong Thumb hint at 0x1113fac (ARM code, `bl #0x19cdf80`)
comes from our `arm_aa_hints` walk, not symbols (no mapping
symbols / no odd dynsym FUNC there). **The reference also
strands:** a synthetic trap test with reference `rasm2 -a
mips.gnu` analog (ARM bl, Thumb hint, ARM hint, ARM bl) — the
reference `aac` found only the first target. Reference
`r_anal_op` (`libr/anal/op.c:139-143`) returns −1 on misalignment
with size `codealign − (addr % codealign)`; `_anal_calls` then
steps frozen minop (4 for ARM). So stranding is faithful; the
divergence is our aa-hint at 0x1113fac.

**Root cause 2 — vtable methods never walked:**
`name_vtables` adds `method.*` functions AFTER the only expansion
pass, so their calls are never followed (the reference's `af @@
method.*` step is missing). E.g. method 0x111f6c0 contains `bl
0x111f7d8` at 0x111f6f0, but expansion never walked it (verified by
debug: no walk for 0x111f6c0/0x111f5ac).

**Change landed** (only file changed: `crates/core/src/core.rs`,
+122/−17 after fmt):
- `name_vtables` now returns the newly-added method addresses.
- New second expansion pass (ARM only, after `name_vtables`):
  `expand_arm_calls_from_seeds` (new wrapper;
  `expand_arm_calls_inner` gained a `seeds_only` flag so
  symbols/entry are not re-walked), seeded with vtable-added
  addresses (all ARM mode — only even slots name functions), then
  `store_walk_extents` / `truncate_extents`, `arm_icod_follow`,
  re-seed PLT, second `drop_shadowed_functions`.
- `drop_shadowed_functions` gained a call-target exemption (the
  reference `aac` analyzes every `bl` target as its own function
  even inside another span — block split) and a `keep` set
  (vtable methods exempt) plus an `only` filter so the second run
  only re-judges newly added functions.
- Regression caught and fixed during measurement: the second drop
  run initially dropped 0x16d488/0x16f60c/0x205674 on armeabi
  libgame (a new function inserted just before them shadowed
  them); the `only` filter fixed it.

**Measured result:** symdiff 3396 → 3367 (−29): armeabi libgame
435→425, armeabi libcocos 1438→1419, arm64 unchanged. 19 libcocos
+ 11 libgame only-ref recovered; 0 added only-ours on libcocos,
1 on libgame (0x13acd0, accepted).

## Parity: mips_gnu port (342 -> 343/558, arch 87 -> 88/90)

See `docs/round62/parity.md` for the full write-up. In brief: a
faithful port of the binutils `print_insn_mips` /
`print_insn_mips16` paths, tables dumped verbatim from the C
sources by a small C program and operand decoders parsed from the
`decode_*_operand` switches. Probe 263885/263885. microMIPS is
generated but unwired (no cpu plumbing for disassembly). Two
reference quirks found by probing: `rasm2 -d` ignores `-s` (pc
always 0), and MIPS16 is unreachable in the reference's public
paths (the codealign gate returns `unaligned` before the plugin's
odd-address dispatch runs, in both the asm and anal layers).

## Decisions

- Keep the mips16 decoder wired to odd addresses in
  `decode_mips_gnu` even though the reference's display/analysis
  paths print `unaligned` there: the decoder is a faithful port
  of `print_insn_mips16`, the analysis path's plugin dispatch
  would use it, and matching the reference exactly needs the
  cross-arch codealign gate (no arch in our codebase implements
  it — out of scope for this round).
- PCREL targets print `0x%08x` (the reference's
  `generic_print_address_func`), not `0x%x`.
- Short tails decode as one `invalid` consuming the whole tail
  (the reference's `MINOP_SIZE` advance), implemented by
  returning `Ok(invalid)` from the decoder rather than `Err`.
- microMIPS stays unwired this round; its table/decoder are
  generated and marked `#[allow(dead_code)]` for a future round.

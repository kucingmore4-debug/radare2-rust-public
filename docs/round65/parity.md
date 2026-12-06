# Round 65 — parity

## Result: parity stays 343/558

No checklist item flips this round. `x86.nz` stays unmarked: the
probe improved 247/262 -> 257/262, but the 5 remaining misses are
deliberate (correct-ISA encodings vs nzasm bugs — see below), so
257/262 is the honest ceiling unless a real gap is found. `arc`
is still unattempted.

## x86.nz: probe 247/262 -> 257/262 (rasm2 error text)

The 10 both-fail cases from round 64 differed only in the error
text: the reference (`libr/asm/asm.c`, `r_asm_assemble`) logs
`ERROR: Cannot assemble '<line>' at line <n>` and rasm2 exits 1
with no stdout; ours printed `Error: bad argument: assembly
failed: ...`. `crates/cli/src/bin/rasm2.rs` now matches the
reference text exactly on assemble failure, via a new
`failing_line` helper: the failing line is the first line that
fails on its own; if every line assembles alone (a cross-line
label/branch failure), it falls back to line 1 with the first
non-empty line. Probe: `docs/round65/x86_nz_probe.py`, same 262
instruction strings, ours (`target/debug/rasm2`) vs reference
`rasm2 -a x86.nz`, re-run this round: **257/262**.

Remaining 5 misses (unchanged from round 64, deliberately not
reproduced — they are nzasm bugs, reproducing them would
mis-assemble real code):

- **4 VEX operand-swap** (`shlx`/`sarx`/`shrx`/`bextr`): ref
  `shlx eax, ebx, ecx` -> `c4e271f7c3`, which decodes as `shlx
  eax, ecx, ebx`; ours emits the correct ISA form `c4e261f7c1`.
- **1 `jcxz` mis-encode**: ref emits 6 garbage bytes
  (`0ff3fa0f0000`) for `jcxz 0x1000`; ours errors with the
  reference error text (`ERROR: Cannot assemble 'jcxz 0x1000'
  at line 1`, exit 1) instead of emitting garbage.

## arc: still unattempted

`arc` is registered in the installed reference (`rasm2 -L`:
`_dep 16 32 arc`). Its plugin delegates to binutils decoders
(`arc-dis.c` 44 KB + `arcompact-dis.c` 98 KB + `arc-opc.c` 95 KB +
`arc-tbl.h` 1.2 MB); default mach=8 (ARCv2), bits==16 -> ARCompact,
else ARCTangent. Very large port, comparable to or bigger than
mips_gnu (round 62). Not started this round.

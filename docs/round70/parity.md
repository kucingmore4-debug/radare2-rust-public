# Round 70 — parity

## Assembler plugin `bf` lands (102/102 assemble, 19/19 disassemble)

Open item: `bf` (`libr/arch/p/bf/plugin.c`); probe
`docs/round70/bf_probe.py` (102 assemble cases + 19 disassemble,
ours `target/release/rasm2` vs reference `rasm2 -a bf`, `-d`
address prefix stripped per the round-27 precedent).

- Before: 25/102 assemble, 19/19 disassemble (the whole
  `rasm2 -a bf` path failed with Unsupported because
  `target_arch` had no `bf` mapping).
- After: **102/102 assemble, 19/19 disassemble**
  (`target/round70/bf_probe.log`).

Coverage (log): the 102 cases cover every branch keyword
(`inc`/`dec`/`add`/`sub`/`trap`/`nop`/`while`/`loop`/`in`/`out`
and their synonyms, case-insensitive), each with `, N` repeats
(including 0 and negative -> fail), leading separators (`[`,
`]`, `,`, `;`, `:`), mixed-case, and multi-token lines, plus
empty input, unknown directives (`.unknown`), and a real
program (`++++[>++++<-]>.`).

Reference quirks reproduced exactly:

- `Trap` -> `0xcc`, `WHILE` -> `0x5b`, `LOOP` -> `0x5d`
  (case-insensitive); `Add ptr` -> `0x3e`, `Sub ptr` -> `0x3c`,
  `Add val` -> `0x2b`, `Sub val` -> `0x2d`, `Input` -> `0x2c`,
  `Output` -> `0x2e`, `Nop` -> `0x90`, `loop begin`/`loop end`
  both -> `0x5d`; `trap` emits `0xcc` while disassembly prints
  `trap` for `0x00`/`0xff` (asymmetric quirk, both sides match).
- `, N` sets the repeat count via atoi; `inc`/`dec`/`while`/
  `loop` force n=1; n <= 0 -> fail; `[` at position 0 selects
  the bracket form (so `[]` -> `0x5b5d`).
- `r_asm_assemble_link` shared behaviour: leading
  `IS_SEPARATOR` chars (`space/tab/CR/,/;/:/[/]/(/)/{/}`) are
  skipped per token, so `[`, `]`, `,` alone assemble to zero
  bytes silently with rc=1; empty input -> rc=1 with no output;
  a `.` line whose first word is not a known directive prints
  `ERROR: Unknown directive (<line>)` before
  `ERROR: Cannot assemble '...' at line 1` (known-directive set
  transcribed from `parse_asm_directive`).

What landed (`git diff --stat`: `crates/arch/src/asm.rs` +146,
`crates/cli/src/bin/rasm2.rs` +100, `crates/core/src/asm.rs`
trailing-comma fix):

- `crates/arch/src/asm.rs`: `assemble_bf()` (free fn) +
  `atoi_bytes()` helper; `Arch::Bf` added to `Assembler::new`
  and to the `assemble()` dispatch; leading-IS_SEPARATOR strip
  in `Assembler::assemble()` (skip the line if empty after
  strip); `Arch::Bf` entry in `supported_mnemonics`; unit test
  `assemble_bf_cases`.
- `crates/core/src/asm.rs`: `target_arch` maps `bf`/`brainfuck`
  -> `Arch::Bf`; `substitute()` preserves a trailing comma so
  `add ptr,` reaches the plugin intact (x86 `mov eax, ebx,`
  still assembles, verified `4089d8`).
- `crates/cli/src/bin/rasm2.rs`: empty assembled output -> exit
  1 silently; unknown-directive error line for `.` lines (with
  the known-directive gate).

Regression: `docs/round63/x86_nz_probe.py` still **257/262**
(same 5 deliberate nzasm misses — `shlx`/`sarx`/`shrx`/`bextr`
VEX encoding differences and `jcxz`; `target/round70/
x86_nz_probe.log`). The separator-strip and trailing-comma
changes touch all arches and cause no regression.

## Parity

`docs/parity.md`: assembler plugin `bf` `[]` -> `[x]`
(`rasm2 -a bf` probe 102/102 + 19/19); summary **344 -> 345/558**
(assembler plugins 6/42, arch 90, lib 530).

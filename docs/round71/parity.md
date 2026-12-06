# Round 71 — parity notes

## CHIP-8 disassembly lands (346/558)

The next open probe after round 70's `bf` assembler was the
smallest remaining assembler plugin by reference size: `chip8`
(`libr/arch/p/chip8/plugin.c`, 250 lines). It turns out to be
decode-only — the plugin has no `assemble` callback at all — and
our fallback decoder (`crates/arch/src/fallback.rs`,
`decode_chip8`) is already a direct port of it, with a unit test
(`chip8_fallback_basics`) asserting reference spellings on a few
bytes. The probe closes the gap by checking the whole space
instead of a battery.

Probe: `docs/round71/chip8_probe.py` — all 65,536 two-byte
opcodes, disassembled by our `rasm2 -a chip8 -d` and the reference
`rasm2 -a chip8 -d`, compared line for line after stripping our
`0x...` address prefix (round-27 precedent).

**Result: 65536/65536, zero mismatches.** No code change was
needed; the parity item is marked done on the strength of the
exhaustive probe.

Parity: **346/558** (assembler plugins 7/42). Next candidates by
reference plugin size are the other small plugins (`cosmac` 711,
`cil` 742, `6502` 904 lines). Note `ptx` (33 lines) and `uxn` (44)
are architecture plugins (`libr/arch/p/`), a different list from
the assembler plugins (`libr/asm/p/`) — do not confuse the two.

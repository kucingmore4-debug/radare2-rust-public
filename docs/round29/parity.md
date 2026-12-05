# Round 29 — parity: null arch/asm/bin (250 -> 253/558)

Three dummy plugins, verified against the reference 6.2.7 with
`docs/round29/diff_probe.py` (**5/5**):

- **arch_null**: the reference plugin registers under arch name
  `none` with no decode callback, so every byte decodes as a
  one-byte `invalid`. Added `Arch::Null` (name `none`, bits 64,
  no registers — the plugin's regs callback is compiled out) with
  a fallback decoder emitting `invalid`; wired into core's
  disassembler map as `none`.
- **asm_null**: the pseudo plugin has no assemble/disassemble
  callback, so the reference falls back to x86
  (`rasm2 -a null nop` = `90`, `-a null -d ff00` = `inc dword
  [rax]`). Core's asm/disasm maps now route `null` to x86/x86-64
  the same way; `none` assembly still errors, as in the
  reference.
- **bin_null**: the dummy loader claims unrecognized files
  (reference `r2 -c i` on a text blob reports `format null`).
  Added `BinFormat::Null` / `FileFormat::Null`; core's
  unrecognized-input fallback now reports format `null` instead
  of `unknown` (COFF still maps to `unknown`).

Probe normalization note: ours `rasm2 -d` prefixes addresses and
prints `dword ptr` where the reference prints bare `dword` —
pre-existing format differences, normalized in the probe.

# Round 42 — parity: avr/bpf/dalvik_ns arch (289 -> 292/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Avr,BpfMr,DalvikNs}` (bits 16/32/32, with their
register sets) and core's disassembler map. Parity is now
292/558, arch 67/90 (raw checked lines 293 including the
non-counted r2ghidra plugin line). Verified vs reference 6.2.7
with `docs/round42/diff_probe.py` (**404422/404422** via
`rasm2 -a <arch> -d`: every avr 16-bit word with three following
words, every bpf.mr opcode byte with three operand tails, the
classic-code sweep, random streams, plus truncated forms):

- **avr**: `libr/arch/p/avr/{avr_instructionset.c,avr_disasm.c,
  format.c,disasm.c}` port, including table order (ghost-register
  simplified forms first, `.word` last), long jmp/call/lds/sts,
  `.word` as two-byte `invalid`, and a truncated long form as
  one-byte `invalid` like the reference rasm2 loop.
- **bpf** (`bpf.mr` plugin): `libr/arch/p/bpf/plugin.c` port.
  rasm2 defaults to 64 bits, so the extended (eBPF) decoder runs
  first and classic BPF is the fallback, exactly as
  `disassemble(extended=true)`; includes `lddw` two-slot form
  and classic jump-target formatting.
- **dalvik_ns** (`dalvik.ns` plugin): `libr/arch/p/dalvik_ns/
  {dalvik.c,plugin.c}` port, including payload pseudo-op size
  extension, bare-mnemonic TODO formats (21c/22c/31t/35c/3rc/
  45cc/4rcc), unsigned branch targets, and `string+idx` for
  const-string/jumbo. The plugin is not registered in the
  installed reference build (like malbolge round 30), so it is
  source-verified by unit tests, not by the probe.

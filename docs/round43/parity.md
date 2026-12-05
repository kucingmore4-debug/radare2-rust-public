# Round 43 — parity: lanai/vax/s390_gnu arch (292 -> 295/558)

Three fallback decoders in `crates/arch/src/fallback.rs`, wired
through `Arch::{Lanai,Vax,S390Gnu}` (bits 32/32/64, with their
register sets) and core's disassembler map. Parity is now
295/558, arch 70/90 (raw checked lines 296 including the
non-counted r2ghidra plugin line). Verified vs reference 6.2.7
with `docs/round43/diff_probe.py` (**232161/232161** via
`rasm2 -a <arch> -d`: every lanai high halfword with three
low-halfword tails, every vax opcode byte with five operand
tails plus the two-byte opcode space, every s390.gnu major
opcode in 6-byte slots with four tails, random streams, plus
truncated forms):

- **lanai**: `libr/arch/p/lanai/{plugin.c,gnu/lanai-dis.c,
  gnu/lanai-opc.c}` port. The opcode table is pre-sorted with
  the reference `compare_opcodes` ordering (match bits, lose
  bits, alias, args length); the plugin zero-pads to 4 bytes
  and always returns size 4, unmatched words print as hex.
- **vax**: `libr/arch/p/vax/{vax.c,vax-dis.c,vax.h}` port,
  including operand modes, index recursion, float-immediate
  forms, and branch targets. The plugin copies at most 8
  bytes and never sets `buffer_length`, so `buffer[1]` is
  zeroed before opcode matching: two-byte opcodes never match
  and undefined opcodes print `.word 0x<op>00`. A multi-byte
  operand fetch crossing the 8-byte buffer prints
  uninitialized stack bytes in the reference; ours reads
  zeros there, so the probe covers those forms only in-buffer.
- **s390_gnu** (`s390.gnu` plugin): `libr/arch/p/s390_gnu/
  {plugin.c,s390-dis.c,s390-opc.c,s390-opc.tab}` port,
  including the best-match scan that starts at the first
  table entry with the major opcode and stops at the first
  different one, zarch mode filtering, operand extraction
  (20-bit displacement shuffle, vector RXB bit, length+1),
  and the plugin's sizing: under 6 bytes is a one-byte
  invalid, unknown encodings a two-byte invalid.

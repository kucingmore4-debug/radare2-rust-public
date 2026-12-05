# Round 46 — parity: sh/loongarch/sbpf_cs arch (301 -> 304/558)

Three decode-only arch plugins, wired through
`Arch::{Sh,ShCs,LoongArch,Sbpf}`, core's disassembler map, and
register profiles. The GNU `sh` plugin is split from the existing
capstone one, which now registers as `sh.cs` like the reference.
Fallback decoding became endian-aware (`decode_one_endian`) for
SH/sBPF. Parity is now 304/558, arch 79/90 (raw checked lines 305
including the non-counted r2ghidra plugin line). Verified vs
reference 6.2.7 with `docs/round46/diff_probe.py`
(**220234/220234**: SH every 16-bit word in both endians plus
`sh.cs` 16 KiB, LoongArch random + structured top-nibble streams
in both endians, sBPF random streams plus every opcode under five
field combinations in both endians, truncated tails):

- **sh**: `libr/arch/p/sh/gnu/sh-dis.c` + `sh-opc.h` port (237
  table entries). Plugin endian is inverted vs config
  (little-endian config uses `print_insn_shl` nibble order).
  Unmatched words print `.word 0x%02x%02x%02x%02x` from nibbles;
  PC-relative loads whose GNU read would fall at/past the
  plugin's 16-byte decode buffer print `invalid` and advance one
  byte (`op->size` stays -1). `sh.cs` capstone opens mode 0, so
  config endian is ignored there.
- **loongarch**: `loongarch-{dis,opc,coder}.c` port; ASE tables
  scanned in `loongarch_ASEs` order, each scan starting at the
  first non-macro entry with the instruction's top nibble
  (`opc_htab` semantics, macro entries never match). Word is
  always little-endian; unmatched prints `0x%08x`; branch
  operands end with ` #`; two spaces before operands; the whole
  operand chunk is dropped (bare `name `) when printed text
  would reach 32 bytes, as in the reference.
- **sbpf_cs**: registers as `sbpf`, default cpu `sbpfv0` (no
  cpu-version plumbing, matching prior default-cpu scope).
  Capstone eBPF forms plus plugin overrides: jump/call targets,
  `mod32` spelling, `callx` imm register, `exit`, Solana syscall
  names; call/mod64/syscall immediates are read little-endian by
  the plugin regardless of config endian. When capstone rejects
  (register fields past r10 etc.) the v0/v1 custom switch prints
  its forms with signed memory offsets; otherwise `invalid` at
  size 8, and a truncated tail is a single `invalid`.

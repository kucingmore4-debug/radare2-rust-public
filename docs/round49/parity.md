# Round 49 — parity: m68k.gnu/tricore arch (309 -> 311/558)

Two arch plugins, wired through `Arch::{M68kGnu,TriCoreGnu}`,
core's disassembler map, and register profiles (m68k profile for
m68k.gnu, which has no regs callback; the tricore.c profile for
tricore). `tricore.cs` remains the capstone plugin; plain
`tricore` now routes to the GNU decoder like the reference.
Parity is now 311/558, arch 86/90 (raw checked lines 312
including the non-counted r2ghidra plugin line; the stale
summary arch count 82 was also corrected). Remaining arch: arc,
mips_gnu, x86_nz, xtensa. Verified vs reference 6.2.7 with
`docs/round49/diff_probe.py` (**765589/765589**: m68k.gnu every
16-bit first word under four second-word patterns, tricore every
16-bit word, random streams and truncated cases for both, both
endians).

- **m68k.gnu**: `libr/arch/p/m68k_gnu/{plugin,m68k-dis,m68k-opc}.c`
  port (1,883 table entries). Default cpu is
  `detect_cpu(NULL)` = ColdFire ISA a/b/c only, so most classic
  680x0 instructions decode as `.short`. The plugin's
  read_memory only serves the first four bytes from a
  zero-padded buffer, so operand fetches past byte 4 are memory
  errors and rasm2 prints one-byte `invalid`; truncated tails
  decode zero-extended, and all-0xff input over
  `min(len, size)` is `breakpoint`. Config endian is ignored.
  Encode (m68kass, shared with m68k_cs) is not wired, matching
  the existing m68k arch.
- **tricore**: `libr/arch/p/tricore/{tricore.c,gnu/tricore-dis.c,
  gnu/tricore-opc.c,gnu/cpu-tricore.c}` port (1,038 table
  entries). Default cpu v2 masks/ISA filter, hash-bucket scan in
  reverse table order, zero-padded truncated tails, `.hword`
  converted to `invalid` by the plugin's analop, and the
  movh.a/lea symbolic-address state (plus stale regs/cexp)
  mirrored thread-locally. PCP decode is unreachable in the
  reference plugin (no section flag) and not ported.

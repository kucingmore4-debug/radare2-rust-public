# Round 44 — parity: alpha/hppa/ppc_nz arch (295 -> 298/558)

Alpha and hppa fallback decoders in `crates/arch/src/fallback.rs`,
wired through `Arch::{Alpha,Hppa,PpcNz}` and core's disassembler
map; ppc.nz is the `nzasm.c` assembler in `crates/arch/src/asm.rs`
(session bits/endian now plumbed through `Assembler`, core
`assemble_endian`, and rasm2 `-e`), decoding via the ppc capstone
backend like the reference (encode-only plugin). Parity is now
298/558, arch 73/90 (raw checked lines 299 including the
non-counted r2ghidra plugin line). Verified vs reference 6.2.7
with `docs/round44/diff_probe.py` (**420234/420234**: every high
halfword with three low-halfword tails for alpha and hppa, random
streams for all three, truncated/endian cases, and 63 ppc.nz
assembly texts at 32/64 bits in both endiannesses):

- **alpha**: `libr/arch/p/alpha/{plugin,alpha-dis,alpha-opc}.c`
  port (1000-entry table). The ISA mask is NOPAL (mach unset), so
  EV4/EV5/EV6-only PALcode entries never match and fall through
  to the generic `pal` forms; invalid (`.long`) and truncated
  words advance one byte, as sequential reference decoding does.
- **hppa**: `libr/arch/p/hppa/gnu/hppa-dis.c` plus the
  `opcode/hppa.h` table (714 entries) port, including pa20w
  forms (BFD64 is defined in the reference build), the
  args-string completer/condition printer, `(null)` completer
  names, and zero-padded short tails.
- **ppc_nz** (`ppc.nz` plugin): `libr/arch/p/ppc_nz/nzasm.c`
  port, all 47 mnemonics including DS-form 64-bit gating,
  cmpw/cmpd/cmpwi/cmpdi crf forms, and trailing-junk tolerance.
  Also fixed the shared ppc capstone text: bundled capstone
  aliases `bc` with BO 20-23/28-31 to `bdnz`/`bdz`, the
  reference prints the generic `bc` form; and a truncated
  capstone tail now advances one byte per invalid, like the
  reference.

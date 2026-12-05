# Round 47 — parity: cris/v850/nds32 arch (304 -> 307/558)

Three decode-only arch plugins, wired through
`Arch::{Cris,V850,Nds32}`, core's disassembler map, and register
profiles (pc `pc` for all three; sp `r14` cris, `sp` v850/nds32).
Default cpu only, matching prior scope. Parity is now 307/558,
arch 82/90 (raw checked lines 308 including the non-counted
r2ghidra plugin line). Remaining arch: arc, kvx, m68k_gnu,
mips_gnu, pyc, tricore, x86_nz, xtensa. Verified vs reference
6.2.7 with `docs/round47/diff_probe.py` (**895628/895628**:
cris/v850 every 16-bit word with a fixed tail in both endians,
nds32 every 16-bit word big-endian plus partial `-e`, random
64 KiB streams per arch/endian seed 47, truncated/special
cases):

- **cris**: `libr/arch/p/cris/gnu/{cris-dis,cris-opc}.c` port
  (240 table entries, 52 spec regs). Default v32, config endian
  ignored, word little-endian from an 8-byte zero-padded buffer;
  input under 4 bytes prints `invalid`. Size is the GNU advance
  (`bytes_to_skip`), unless the first byte overrides it in the
  plugin switch (0x3f/0x4f -> 4, 0x6f/0x7f/0xbf -> 6). Version
  filter v32; prefix folding is dead in v32. 32-bit immediates
  sum into a signed int in the reference, so a high top byte
  sign-extends in address/decimal printing. Switch-case trace
  state is process-global in the reference; here it is
  thread-local.
- **v850**: `libr/arch/p/v850/{v850dis,opc.inc}.c` port (403
  table entries). Default cpu E2, pc mask 0x1fffffff,
  little-endian. Length logic incl. E2_UP jr/jarl/jmp32, mov32
  and prepare variants; extract functions and operand print
  quirks preserved (ABS_R0REF r0-reference replacement,
  bang/percent prefix placement). A failing reglist operand
  rejects the whole match. Invalid/truncated forms return
  false in the plugin, so the stream advances one byte.
- **nds32**: `libr/arch/p/nds32/nds32-dis.h` port. Words are
  read big-endian from a zero-padded 4-byte buffer regardless of
  config endian; `buf[0] & 0x80` selects the 16-bit form.
  Plugin post-processing preserved: all-0xff or `unknown` text
  becomes `invalid`, empty text `invalid?`, `$`/`#` stripped,
  `+ -` folded. FPU switch fallthrough (unmatched fs1/fd1/mfcp
  prints fls, unmatched mtcp prints fss) and 32-bit unsigned
  branch-target computation preserved.

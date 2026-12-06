# Round 64 — parity

## Result: parity stays 343/558

No checklist item flips this round. `x86.nz` stays unmarked: the
probe improved 128/262 -> 247/262, but 15 misses remain and 5 of
them are deliberate (correct-ISA encodings vs nzasm bugs). `arc`
is still unattempted.

## x86.nz encoder: probe 128/262 -> 247/262

The shared x86_64 encoder (`crates/arch/src/asm.rs`,
`assemble_x86_64`) was extended; `assemble_x86_nz` still delegates
to it. Probe: `docs/round63/x86_nz_probe.py`, 262 instruction
strings, ours (`target/debug/rasm2`) vs reference `rasm2 -a
x86.nz`. (The probe docstring says addr 0x1000; both binaries
actually assemble at address 0 — verified: `je 0x1002` ->
`0f84fc0f0000` on both.)

What landed:

- **Memory operands** (`X86Mem` + `parse_x86_mem` +
  `x86_modrm`/`x86_modrm_mem` + `x86_prefixes`): `[reg]`,
  `[reg+disp]`, `[reg-disp]`, `[rip+disp]` for `mov`/`add`/`sub`/
  `cmp`/`and`/`or`/`xor`/`test`/`adc`/`sbb` (reg,mem and mem,reg),
  `inc`/`dec`/`not`/`neg`, `push`/`pop` (FF /6, 8F /0, no REX.W),
  `call`/`jmp` reg/mem (FF /2, /4, no REX.W), `lea`. SIB for
  rsp/r12 bases, disp8/disp32 selection, rbp/r13-with-zero-disp
  forced to disp8=0, RIP-relative disp emitted verbatim. No scaled
  index (`[base+index*scale]`) yet.
- **Accumulator immediates** (`alu_reg_imm` / `alu_mem_imm`):
  `add eax, 0x1234` -> `05...`, `mov rax, imm` -> `48 c7 c0`
  (C7 /0 imm32 when it fits i32, movabs `48 b8` only otherwise),
  `test rax, 5` -> `48 f7 c0` (F7 /0 full-size imm, always),
  `test [rax], 5` -> `48 f7 00`, `xchg eax, ebx` -> `93`,
  `xchg rax, rbx` -> `48 93`.
- **Single-ops, all sizes**: `inc`/`dec`/`not`/`neg` on 8-bit
  (FE/F6), 16-bit (66 FF/F7), 32-bit (FF/F7), 64-bit (48 FF/F7),
  and memory (defaults to 64-bit: `inc [rax]` -> `48 ff 00`).
- **Shifts/rotates**: `shl`/`shr`/`sal`/`sar`/`rol`/`ror` with
  count 1 (D1/D0), `cl` (D3/D2), imm8 (C1/C0).
- **`lea`/`imul`/`mul`/`div`/`idiv`/`cdqe`/`cqo`**: `lea` 8D /r;
  `imul` 0F AF /r (2-operand) and 6B/69 (3-operand, imm8/imm32);
  `mul`/`div`/`idiv` F7 /4,/6,/7; `cdqe` 48 98, `cqo` 48 99.
- **Flags / misc**: `cld`/`std`/`cli`/`sti`/`cmc`/`lahf`/`sahf`,
  `retf` CB, `loop` E2 rel8 (nzasm truncates instead of
  range-checking — reproduced), `enter` C8 iw ib.
- **`setcc`**: full table incl. aliases (`setc`/`setnc`/`setz`/
  `setnz`/...) — 0F 9x /0.
- **`movzx`/`movsx`**: 0F B6/B7/BE/BF (register sources only;
  memory sources need a size qualifier, not supported).
- **`bswap`** 0F C8+r, **`cmpxchg`** 0F B1/B0, **`xadd`** 0F C1/C0.
- **VEX BMI**: `andn`/`blsi`/`blsmsk`/`blsr` match the reference
  exactly; `shlx`/`sarx`/`shrx`/`bextr` are emitted per the ISA
  (see below — deliberate misses).
- **`lzcnt`/`tzcnt`** F3 0F BD/BC, **`bsr`/`bsf`** 0F BD/BC,
  **`fadd st0, st(i)`** D8 C0+i.
- **nzasm quirks, reproduced** (verified against the reference
  probe; they change no semantics — redundant prefixes only):
  `mov eax, ebx` -> `40 89 d8` (bare REX on 32-bit `mov` reg,reg),
  `pushf`/`popf`/`cwd`/`cbw` -> `66 9c`/`66 9d`/`66 99`/`66 98`
  (0x66 prefix). Existing tests updated to the reference-matching
  bytes (`x86_64_roundtrip` in `crates/arch/src/asm.rs`,
  `basic_encoding` in `crates/core/src/asm.rs`); new test
  `x86_64_mem_and_new_forms` covers the new forms.
- `parse_num` now accepts a leading `+` (needed for `[rip+0x10]`).

Remaining 15 misses:

- **4 VEX operand-swap** (`shlx`/`sarx`/`shrx`/`bextr`):
  nzasm swaps the two sources — ref `shlx eax, ebx, ecx` ->
  `c4e271f7c3` decodes (capstone) as `shlx eax, ecx, ebx`
  (vvvv=~ecx, rm=ebx). Ours emits the correct ISA form
  `c4e261f7c1` (vvvv=~ebx, rm=ecx). Reproducing the swap would
  mis-assemble real code; not reproduced. `andn` is not swapped
  (ref `c4e260f2c1` is correct) and matches.
- **1 `jcxz` mis-encode**: ref emits `0ff3fa0f0000` (6 garbage
  bytes) for `jcxz 0x1000`; ours emits the correct E3 rel8.
  Not reproduced.
- **10 both-fail, different error text** (SSE `movdqa`/`movaps`/
  `paddb`, `fld qword [rax]`, `mov cr0`/`mov rax, cr0`/`mov dr0`,
  `pusha`/`popa`, `retn`): both binaries fail; only the message
  differs (ours `Error: bad argument: assembly failed: ...`, ref
  `ERROR: Cannot assemble '...' at line 1`).

## arc: still unattempted

`arc` is registered in the installed reference (`rasm2 -L`:
`_dep 16 32 arc`). Its plugin delegates to binutils decoders
(`arc-dis.c` 44 KB + `arcompact-dis.c` 98 KB + `arc-opc.c` 95 KB +
`arc-tbl.h` 1.2 MB); default mach=8 (ARCv2), bits==16 -> ARCompact,
else ARCTangent. Very large port, comparable to or bigger than
mips_gnu (round 62). Not started this round.

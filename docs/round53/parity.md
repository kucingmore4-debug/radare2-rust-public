# Round 53 — parity: bin_lua/bin_xbe (318 -> 320/558)

Two binary formats, verified vs reference 6.2.7 with
`docs/round53/diff_probe.py` (**55/55**). Binary formats 73 -> 75/95
(raw checked lines 321 including the non-counted r2ghidra line).
Remaining arch: arc, mips_gnu, x86_nz, xtensa.

- **lua** (`libr/bin/p/bin_lua.c` + `format/lua/lua.c`): 5.3/5.4/5.5
  headers (size fields, endian-detected check int/number, 5.5
  check-c-int/check-instruction), recursive prototypes (depth cap
  200), varint counts (5.4 high-bit-last, 5.5 high-bit-continue),
  constants/upvalues/debug incl. 5.5 string references and code
  alignment. Sections are segments (`lua-header`, then
  header/code/consts/upvalues/debuginfo per function, post-order);
  symbols are the header fields plus ten per function
  (`func.<name>` is FUNC, `@` becomes `_` in symbol names only);
  entry is the root `code_start`. A valid header loads even when
  the root function fails (completed nested functions stay, no
  entry). Const/debug strings are collected in `BinFile.strings`;
  `rabin2 -z` still uses the generic section scan (pre-existing
  shape gap).
- **xbe** (`libr/bin/p/bin_xbe.c`): 376-byte header, retail/debug/
  Chihiro XOR keys chosen from the stored entry point, sections
  named `<name>.<i>` (whole list dropped on any table/name
  failure, like the reference), kernel thunk symbols `kt.<name>`
  from the 378-entry ordinal table (empty names included), entry
  with `baddr` = header base. Library versions (`rabin2 -l`) have
  no `BinFile` field and are not retained, like SOM libs.
  `rabin2 -F lua|xbe` forcing also works.

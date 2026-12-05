# Round 25 — parity worker: Java

## Landed

- **`arch_java` / `asm_java`** (`libr/arch/p/java/plugin.c` +
  `shlr/java/ops.c`, `shlr/java/code.c`) — parity **244 → 247/558**
  (architectures 25 → 26/90, binary formats 65 → 66/95, assembler
  plugins 2 → 3/42; `core_java` stays open).
  - `Arch::Java` (`crates/arch/src/arch.rs`): name "java", 32-bit,
    capstone unsupported, fallback supported, in `all()`. Regs
    (`crates/arch/src/regs.rs`): pc/sp/bp/r0 + l0–l15, pc = "pc",
    sp = "sp".
  - `JAVA_OPS` / `JAVA_FLOW` (`crates/arch/src/java_ops.rs`, new):
    the 256-entry opcode table in byte order 0x00–0xff, generated
    mechanically from the reference's `shlr/java/ops.c` by
    `docs/round25/gen_java_ops.py` (asserts 256 rows in byte order).
  - `decode_java` (`crates/arch/src/fallback.rs`, registered in
    `decode_one`): reproduces `code.c` operand quirks — CP refs as
    `(<idx>) INVALID CP_OBJ` (the no-bin fallback the reference's
    `rasm2 -a java` prints), branches absolute with `0x%04x`,
    switches per `enter_switch_op` (padding from the absolute
    address), multianewarray → `invalid` size 4, ifnull/ifnonnull and
    goto_w in their generic forms, bipush signed / sipush unsigned,
    iinc `1 5`. Flow types per plugin.c (CJMP→Jcc, goto→Jmp,
    jsr/invokes→Call, ret/xreturn→Ret, switch→Jmp to default,
    athrow→Trap, breakpoint→Interrupt, impdep→Invalid).
  - One decoder bug found by the probe and fixed: invokeinterface /
    invokedynamic report their table size (5) while only the CP
    index bytes may be present — `b9 00 2b 02` (4 bytes) panicked
    slicing `bytes[..5]` (r2arch used to abort, rc=101). The byte
    vector is now clamped to the available length; regression test
    `java_truncated_invokeinterface_decodes` added.
- **`bin_java`** (`libr/bin/p/bin_java.c` + `shlr/java/class.c`) —
  JVM `.class` parser (`crates/bin/src/parse.rs`, `from_java`).
  - Check: magic `cafebabe` + `constant_pool_count > 0` + major
    version in (0, 1024).
  - Load order CP → class header (6 bytes) → interfaces → fields →
    methods → class attributes. A truncated member drops the rest of
    that list; a bad CP, short header, or truncated interfaces /
    fields / methods table fails the load (repo tests:
    `round25_java_truncated_inputs_do_not_panic`).
  - Constant pool: all tags incl. double-slot Long (5) / Double (6);
    `cp_offset` is overwritten by the interfaces offset, so the
    `constant_pool` section reports paddr = interfaces offset with
    size = `cp_size` — the reference's quirk, reproduced exactly
    (game.class: paddr 0x1f5, size 0x1e7).
  - Sections in reference order, vaddr = paddr: `constant_pool`
    (is_data), `fields`, one `attrs.<name>` per member (size =
    record size + 8, present even with attr_count 0), `methods`
    (RX), `interfaces`, `attributes`. Code attribute: code_offset =
    attr start + 14, code_length clamped to the attribute's
    remaining bytes.
  - Symbols, methods first then fields then imports: method FUNC at
    code offset (size = code size) + FUNC_META twin at the record
    offset (kind Unknown, size = record size), field FIELD at the
    record offset + meta twin; bind GLOBAL iff the access flags have
    bit 0 (public). Imports are the CP Fieldref/Methodref/
    InterfaceMethodref entries in CP order, symbol at the CP
    ordinal, kind Func for method refs / Object for field refs.
    A member with no matching CP ref falls back to the this-class
    entry (never NULL); a missing name becomes
    `sym.method_%08x` / `sym.field_%08x`.
  - Imports: `Class.member` in CP order, addr 0, lib "". Entries:
    methods named main / `<init>` / `<clinit>` or static, in file
    order, with hpaddr = record offset. Strings: every Utf8 CP
    entry at its tag offset (when extracting).
  - `BinFile` has no libs field, so `rabin2 -l` (5 libs on
    game.class) and `rabin2 -c` (2 classes) have no home — see
    divergences below. `BinInfo`: endian little (the reference
    reports little despite the BE file), bits 32, machine 0,
    entry = first entry's vaddr or 0.
  - Two parser bugs found by the repo tests and fixed: attributes
    were read at the wrong offset (`start + 8` instead of the count
    at `start + 6`), and the record size double-counted attribute
    sizes (`6 + attr_adv` plus a second `+= asize` loop).
  - `fill_entries` now excludes Java (like Dex/Wasm): the
    reference's entries callback returns an empty list when no
    main / `<init>` / `<clinit>` / static method exists, so no
    default entry is synthesized (minimal.class / noattr.class).

## Verified

- Repo tests (`crates/bin/src/parse.rs`,
  `round25_java_game_matches_reference`,
  `round25_java_minimal_has_no_members`,
  `round25_java_noattr_loads_without_attributes_section`,
  `round25_java_truncated_inputs_do_not_panic`): game.class
  sections / symbols / imports / entries / strings, minimal.class
  (constant_pool + attributes only, no members), noattr.class
  (constant_pool only — the class-attributes region has 2 bytes
  left, the reference loads it but emits no attributes section),
  truncated / bad-major inputs error without panicking.
- `docs/round25/diff_probe.py` — **89/89 pass** vs the reference
  6.2.7 (`docs/round25/diff_probe.out`): per fixture (game,
  minimal, noattr) `-I` arch/bits/size/entry, `-S` sections,
  `-SS` segments (empty both), `-s` symbols, `-i` module-level
  imports, `-E` exports, `-e` entries (incl. hpaddr), `-z` string
  values subset; a 39-case `rasm2 -a java -d` battery (exact after
  stripping our `0xADDR` prefix); `r2 pd` on the four game.class
  methods (address + mnemonic exact, operands exact except CP refs).
- Fixtures (`tests/fixtures/parity25/`, generated by `gen_java.py`,
  hand-built JVM.class files, Java 8 / major 52): `game.class`
  (687 bytes, class `Game` + `Runnable`, 3 fields, 4 methods, 60
  CP slots incl. Long + Double double-slot entries),
  `minimal.class` (91 bytes, class `Empty`), `truncated.class`
  (40 bytes, game.class cut mid constant-pool — the reference
  fails to load it), `noattr.class` (83 bytes, minimal minus
  SourceFile).

## Known divergences (documented, not failures)

- `-I` bintype: the reference reports its rclass "class", ours
  prints the format name "java" (same as dex/gns1/pef before it).
- `-i`: our rabin2 prints the imported symbols first (member names
  at their CP ordinal) and then the module-level imports; the
  reference shows only the module-level imports (`Class.member`,
  vaddr 0). The probe compares the module-level rows exactly.
- `-i` import types: the reference labels Fieldref →
  "INTERFACE_METHOD", Methodref → "METHOD", InterfaceMethodref →
  "FIELD" (swapped in the reference); our Import model carries no
  type, so these labels are lost.
- `-z`: the reference reads the CP Utf8 entries (tag offset, exact
  value); our rabin2 scans the file raw, so it reports payload
  offsets, drops strings shorter than 4 runes, and glues the next
  CP entry's tag byte onto a payload as an escaped control rune.
  This needed a fix in `Core::strings` (`crates/core/src/core.rs`):
  the `constant_pool` section's reported address (the interfaces
  offset) makes its scan window run past EOF, so `-z` found
  nothing; for Java the whole file is scanned instead, which on
  the fixtures finds exactly the CP payloads and no accidental
  strings. The exact table strings are verified by the repo test.
- `pd`: the reference resolves CP names via the bin object
  (`getstatic java/lang/System/out Ljava/io/PrintStream;`,
  `ldc "hello"`, `bipush 42` annotated with the string at that CP
  index); our disassembler has no bin/CP context and prints the
  no-bin fallback forms (`getstatic (26) INVALID CP_OBJ`).
  Threading CP context through is deferred to round 26.
- `pd` switches: a tableswitch/lookupswitch whose table exceeds
  the 16-byte decode window in `disassemble_prefix_fallback`
  decodes as size 1 in our `pd` while the reference decodes the
  full table (the decoder is faithful given the same length; the
  divergence is the caller's buffer length). No fixture method
  uses a switch, so the probe does not cover it; the size logic is
  unit-tested directly.
- `rabin2 -l` (libs) and `rabin2 -c` (classes): no home in our
  CLI/`BinFile` (same as dex). The reference lists 5 libs and 2
  classes on game.class.
- `aaa; afl` on game.class differs (reference: 6 functions incl.
  `sym.imp.*` stubs and `method.public.Game.*` names; ours finds
  the code methods but not the import stubs) — informational only,
  the differential suite does not cover .class files.

## Still open

- `core_java` (`libr/core/p/core_java.c`, 1,933 lines of core
  commands) — too big for this round; scope after bin/asm/arch land.
- CP-resolved `pd` (needs a cross-crate bin/CP context for the
  disassembler) — round 26.
- `arch_wasm` / `asm_wasm` (separate plugins; `bin_wasm` landed
  in round 21).

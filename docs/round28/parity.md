# Round 28 — parity: core_java

Parity **249 -> 250/558** (`core_java`, core plugins 0 -> 1/5).

- `crates/shell/src/java.rs`: the `java` command suite
  (`libr/core/p/core_java.c`) — help, summary, prototypes
  (a/c/m/f/i/j, including the reference's invalid-JSON
  `"super":["super":...]` quirk), resolve_cp (s/t/c/a/e;
  `s` output goes to stderr in the reference), calc_flags,
  flags_str, flags_str_at, m_info/f_info (c/n/s), find_cp_value,
  exc. Access-flag tables and help text transcribed from the
  reference; descriptor rendering covers primitives, arrays, and
  object types.
- `r2bin::java_class_info` (new public API in
  `crates/bin/src/parse.rs`): the class parser was extracted to
  `parse_java_class` and now also records member name/descriptor
  indices, descriptors, attributes, and class access flags; the
  shell re-parses class bytes on demand instead of carrying the
  constant pool in `BinInfo`.
- Not ported: the mutating handlers `set_flags`,
  `replace_cp_value`, `replace_classname_value`, `reload_bin`,
  `i_mref`, `yc_w_refs` (they answer with the invalid-syntax
  block), and `calc_sz`/`is_valid` argument handling.
- Probe: `docs/round28/diff_probe.py` — **84/84** vs the
  reference (28 commands x game/minimal/noattr.class).
  2 new unit tests (descriptor types, flag strings).

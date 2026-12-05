# Round 60 — differential (local, partial)

Differential stays local-only; last verified full headline remains
**114/120** (round 26). Reference `aaa` on libUE4 not run locally
(known timeout).

## Result: symdiff unchanged at 3,397

No `aaa` code landed this round. Fresh local `aaa; afl` on the
four libgame/libcocos fixtures produced output byte-identical to
the round-56 lists in `target/round56/` (saved in
`target/round60/afl/`, see `docs/round60/diff_afl.py`), so the
symdiff against the saved reference lists is unchanged by
construction. Block-splitting claiming + AArch64 ICOD follow
remain the walk-pipeline prerequisites (round 26); `aaef`,
vtable handling, and PLT-stub omission remain open leads. No
proven-net-negative approach was retried.

## Probe: mdt + pdb + symbols, 42/42

`docs/round60/diff_probe.py` compares `rabin2 -j -I -S -s -e
-i` JSON (reference vs `target/release/rabin2`) on synthetic
mdt/pdb/symbols fixtures. MDT is source-verified (the installed
reference does not register the mdt plugin); PDB symbols are
compared against the reference parser's own `print_gvars`
output, not live `rabin2 -s` — see the upstream bugs below.
What the probe caught and fixed this round: `mdt_check`
panicked on ELF files between 0x35 and 0x4f bytes (the flag
read at 0x4c needs 0x50 bytes; the reference returns false
when that read is short), and three probe bugs (reference
JSON has `bintype` not `format`, `-ee` entries live under
`initfini`, our `rabin2` omits `exports` without `-E`).

## Upstream bugs found in reference 6.2.7 (documented, not reproduced)

- **PDB `symbols_vec` can never emit symbols.** `bin_pdb.c`
  defines its own `SStreamParseFunc` without the leading
  `RBinPdb *pdb` field that `pdb.c`'s version has, so
  `symbols_vec` reads `type` at offset 24 — the real `stream`
  pointer — and never matches GSYM/SECT_HDR/OMAP. Proven with
  a C harness against the installed `libr_bin.so`
  (`target/round60/pdb_harness.c`): `r_bin_pdb_parser_with_buf`
  + `print_gvars` finds TestFunc @0x1100 / gVar @0x1200 (and
  the OMAP remap + MSVC demangle on the omap fixture), while
  `rabin2 -s` on the same files shows nothing. The Rust port
  follows the intended layout (and `print_gvars`).
- **`r_list_get_nth` stops at the first NULL-data node**, so
  `types()` (`r_list_get_n(pdb_streams, TPI)`) returns NULL
  whenever stream 0 is empty/absent — the usual case, since
  stream 0 is the old directory — and `idp` reports "There is
  no tpi stream in current pdb". Proven by the same harness
  (`pdb_streams` length 7, all entries NULL via `get_n`,
  entries 1..3 present via `r_list_foreach`).
- **MDT is not registered** in the installed build
  (`rabin2 -L` lists no `mdt`; `r_bin_plugin_mdt` is absent
  from the installed `libr_bin.so`), although the plugin
  source ships in the tree.

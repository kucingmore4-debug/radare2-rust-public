# Round 16 — analysis worker notes

Goal: close the remaining 4 differential `aaa` cases (target 120/120).
Starting state: differential 114/120, symdiff 8,033 (arm64 libgame 246,
armeabi libgame 802, arm64 libcocos 1,361, armeabi libcocos 5,624),
parity 186/558, HEAD `15c497f`, tree clean.

Final measured state (fast-iteration harness,
`scripts/round15_iter.py`, ours `aaa;afl` vs saved round-14 ref afl):
total symdiff **7,689** — arm64 libgame 246, armeabi libgame 473,
arm64 libcocos 1,361, armeabi libcocos 5,609. The full differential
driver result (task 3) is pending; see §6.

Scratch: `target/r2diff-ref16-probe/` (sim3.py, sim2.py, mk_syn.py,
syn*.so, shim.c/shim.so, shim2.c/shim2.so, shim3.c/shim3.so, *.log,
ah-*.txt, lg-*.txt, vt3.log, lg-aacstar.txt, lg-aaa-shim-afl.txt).
Reference sources are read-only under `~/workspace/reference/radare2/`.

## 1. Thumb-scan hints — CRACKED (exact reproduction)

Round 15 left the generation unsolved: a faithful simulation
reproduced a subset on libgame and 0 on libcocos. The missing rule
was the section vector.

- The reference's section vector is `[ELF sections..., PHDR segment
  sections...]`. The ELF plugin adds one section per program header
  (`elf.c:4879` `_add_sections_from_phdr`); PT_LOAD becomes `LOAD0`,
  `LOAD1`, ... with `vaddr=p_vaddr`, `vsize=p_memsz`, `perm=p_flags`,
  `is_segment=true`. `thumb_scan` (`libr/anal/p/anal_thumb.c`) scans
  every R_PERM_X section, so `LOAD0` (first PT_LOAD, R-X, vaddr 0,
  vsize = p_memsz = 0x1a1e1a0 on libcocos) is scanned AFTER
  `.text`/`.plt`.
- The `.text`/`.plt` passes write ZERO (no aligned ARM BLX in `.text`,
  all hints 32). The LOAD0 pass decodes the whole first LOAD segment
  (headers, dynsym, dynstr, relocs, rodata, text, plt) as code — its
  data bytes contain BLX patterns at absolute-4-aligned offsets, and
  16-bit hints flip the mode to Thumb — producing all 1,142 writes,
  including the 83 in-`.text` 16-bit hints that flip the PLT sweep.
  This also explains the synthetic-ELF observations (2 writes for 1 BLX:
  `.text` pass + LOAD0 pass each find it once) and the non-idempotency
  (feedback between passes).
- The last piece was the start mode: the file's config bits — 16 for
  libgame, 32 for libcocos (`rabin2 -I` bits; our `asm.bits` already
  matches via `bin.thumb`). With start=16 libgame reproduces exactly;
  with start=32 it missed one hint (0x473904, a Thumb BLX in `.plt`
  found only when the scan starts Thumb).
- Faithful simulation `sim3.py` (exact source semantics + PHDR X LOAD
  segments): libcocos dense EXACT (1,142 writes, 1,138 new, 0 diff),
  libcocos cleared EXACT (2,777 writes, 0 diff), libgame dense EXACT
  with start=16 (2,704 writes, 219 new, 0 diff).
- The decisive tool was LD_PRELOAD interposition (`shim.c`/`shim2.c`):
  `r_anal_hint_set_bits`/`r_anal_hint_get` logging proved the scan
  order (`.text`, `.plt`, LOAD0), the chunk runs, and that the
  `.text`/`.plt` passes wrote zero. gdb is NOT installable on this VM
  (no installation candidate); interposition is the working debugger
  substitute.
- Landed: `r2anal::thumb_scan_hints` (+ 5 unit tests), PT_LOAD segments
  plumbed as `BinFile.segments` / `BinInfo.segments` (kept apart from
  sections so `iS` output is untouched) and `Section.vsize` on the core
  side, `Core::arm_hints` rewritten to the full reference rule (§2),
  `arm_mode_hints` merging symbol hints with the scan. Fixture tests
  pin the init map (libgame 3,056 / 1,602 Thumb; libcocos 69,415 /
  2,373 Thumb) and the scan (libgame 2,704 / 219; libcocos 1,142 /
  1,138) — both exact against the reference.

## 2. Init hint map — full reference rule (all symbols, PHDR v2p)

- The reference's `bin_symbols` SET pass hints EVERY symbol
  (`handle_arm_symbol` / `handle_arm_special_symbol` /
  `handle_arm_entry`, `libr/core/cbin.c`): `$a`->32, `$t`->16,
  `$x`->64, `$d`->none; any other symbol hints 16 when its file
  offset is odd or it is a Thumb function, else 32; section/file
  symbols are skipped; an imported symbol with no address hints
  `UT64_MAX`. Symbol bits follow `_set_arm_thumb_bits` (`elf.c:5578`).
- Two subtleties: (a) the file offset is the reference's `Elf_(v2p)`,
  which translates through PROGRAM HEADERS (`p_offset + vaddr -
  p_vaddr`, file-backed range only `p_filesz`), NOT sections —
  section translation gives `.bss` symbols a bogus odd offset
  (libcocos `.bss` delta is 0x2007) and marks 2,090 of them Thumb;
  PHDR translation gives them no file offset (past `p_filesz`) so they
  hint 32, matching exactly. (b) Imported FUNC symbols ARE at PLT stub
  addresses in the reference (`rabin2 -s` shows `imp.__cxa_finalize`
  at 0x6ad8c) — the ELF plugin rewrites them via
  `plt_get_import_addr`, like our `map_symbols`.
- `SymbolKind::Section` / `File` added to the core kind enum so the
  skip is by kind, not name.

## 3. The `.text` sweep uses EXACT hints, not ranged

- Wiring the full hint map into the sweep REGRESSED armeabi libcocos
  5,624 -> 10,318 (only-ours 10,231; +4,880 in `.text`, PLT nearly
  unchanged). Only 43/4,937 added functions flipped ARM->Thumb at
  their own address — the flips happen UPSTREAM during the walk: a
  ranged lookup flips the mode right after every hint, including
  data-region hints and hints the sweep steps over mid-instruction.
- The reference's `_anal_calls` (`cmd_anal.inc.c:11261`) uses
  `r_anal_hint_get` — EXACT address, not the ranged
  `r_anal_hint_bits_at`. (The round-12/14 ranged finding was about the
  PLT scan, not this sweep.)
- Landed: `arm_calls_mode_aware` takes `start_thumb` (config bits) and
  switches mode only on an exact hint at the current address.
  Regression test `mode_aware_sweep_ignores_stepped_over_hint`. The
  PLT scan (`scan_calls_mode_aware`) KEEPS ranged hints (round-15
  proof: ranged gives exactly 12,117 PLT targets, exact gives 18,059).
  Measured after the fix: libcocos back to 5,623, libgame 779
  (total 8,009 vs 8,033 baseline).

## 4. PLT seeding from the sweep's targets; second sweep tried and reverted

- The 4,227 extra `.plt` functions on armeabi libcocos are all
  `fcn.*` (defined stubs). The seed now uses the analysis sweep's own
  direct-call targets instead of the byte scan
  (`seed_plt_functions(&call_targets, &arm_hints)`; ARM only — other
  arches keep `plt_call_targets` because their sweep call list keeps
  only in-section targets). The byte scan checks positions a real
  decode never reaches and seeds thousands of stubs the reference
  never lists.
- Two knock-ons fixed while landing it: the sweep accepts PLT stub
  addresses as code addresses (a stub is a valid target even when
  `.plt` is not a section), and the sweep/expansion never
  `add_function` a `.plt` address (the seed owns `.plt`: adding it
  with size 0 shadowed the seed's sized stub in the merge).
- Measured effect of the seed change: NONE (libcocos `.plt` only-ours
  4,227 -> 4,226 -> 4,210 across the seed/expansion changes). The
  extra stubs are NOT from the byte scan, the sweep's `add_function`,
  the expansion, or `name_vtables` (0/4,210 pointed to by vtable
  slots in RO sections). They ARE stub starts (16-byte grid, head 32
  — the earlier "mid-stub" reading was wrong: 16-byte stubs give
  mod-12 residues 0/4/8).
- Second sweep tried and REVERTED: `arm_sweep` factored out of
  `analyze_all`; the expansion's `found` hints (target + callee mode
  — the reference's `aa` writes exactly such hints) merged into a
  second pass; the seed taken from expansion + second-sweep targets.
  Measured: libcocos 5,609 -> 5,623 (worse by 14), libgame unchanged.
  The extra stub targets are NOT mode errors the hints would fix.
- The reference's own `aac*` on libcocos finds 12,139 distinct `.plt`
  targets (177,231 `af @` lines in `lg-aacstar.txt`) vs ~16,337 for
  ours, and the extra targets are real ARM `bl`s our decoder finds
  (13,213 call sites in `.text`, 1 Thumb) that the reference's sweep
  misses by losing sync — e.g. the `bl 0x19ce330` at 0xeaebe8 (a real
  `bl` in `EMPNADE::updateRemoteWeaponStep`'s prologue region) is
  absent from `aac*` although the sweep decoded the calls at 0xeaeb00
  and 0xeaeb6c just before it; a scan-written 16-bit hint sits at
  0xeaeba4 between them, and the reference's sweep evidently loses
  sync across the Thumb flip there while ours does not. Relocations
  are ruled out (zero R_ARM_CALL/JUMP24/PC24/THM_CALL in the file)
  and zero-blocks are ruled out (no >=256B zero/0xff run in `.text`,
  so the block-skip never fires). The gap is a decoder/sync
  difference, not a hint difference. Matching it would mean
  reproducing the reference's exact decode sync — a round-17
  investigation (compare the two sweeps' decode streams instruction
  by instruction around a known miss, e.g. 0xeaebe8).

## 5. std:: vtable cluster — CRACKED via LD_PRELOAD trace

- The reference DOES parse all 69 absent-class vtables (844
  `r_anal_vtable_parse_at` calls in the shim trace; all 69 absent
  ones, including the std:: cluster) and DOES register their methods:
  826 `r_anal_class_create`, 826 `r_anal_class_vtable_set`, 27,878
  `r_anal_class_method_set` calls (`vt3.log`, shim `shim3.c`
  interposing `parse_at`/`class_create`/`method_set`/`vtable_set`
  during `aaa` on libgame). The std:: methods ARE in the class DB
  with correct addresses and virtual_N names.
- The gap is in `af @@ method.*` (the step after `avrr` in `aaa`):
  `r_anal_class_method_set` also creates a `method.<class>.<meth>`
  FLAG at the method address — and for Thumb methods the slot value
  (hence the flag) carries the Thumb bit (odd address). `af` at an odd
  address creates NO function (verified directly: `avrr; af @
  0x2efcd9` yields nothing in `afl`, while `avrr; af @ 0x711b4` yields
  `method.AchievementMenu.virtual_16`): the analysis expects an even
  address, the Thumb bit belonging in the mode. So the method is
  registered but never becomes a function, and no `method.*` name ever
  attaches. Verified across all 27,878 traced methods: ZERO of 486
  odd-slot methods are named `method.*` in the reference's `afl`
  (168 have a function at the even address, named `fcn.*` or
  `sym.__cxa_pure_virtual`); 4,047 of 27,392 even-slot methods ARE
  named `method.*`. The flags exist (28,192 `method.*` flags after
  `avrr`, including `method.std::ios_base::failure.virtual_0` at
  0x2efc75); `af` at those odd addresses is what fails.
- The std:: method addresses are real Thumb functions (verified with
  `pd` — proper `push {r4, lr}` prologues), not stubs or data, and
  they are not covered by other functions.
- Landed: `vtable_names` skips pairs whose 32-bit slot value is odd.
  Three existing tests that expected an odd slot (0x1011) to name a
  function were updated to even slots; new test
  `vtable_names_skips_thumb_slot` pins the rule. Measured: armeabi
  libgame symdiff 779 -> 473 (only-ours 640 -> 331, -306; only-ref
  139 -> 142). Armeabi libcocos unchanged (5,609).

## 6. What remains

- Differential driver (task 3): run `scripts/diff_ref.py` as round 16
  (takes ~40 min; reference `aaa` timeouts on libUE4 expected) and
  report x/120 with the per-fixture overlap table
  (`scripts/round8_overlap.py --saved`, sanity-checking `ours` against
  the driver's word counts per the round-12 rule). NOTE: a GitHub
  differential workflow now exists (commit 6fd4766, run 47267491750:
  114 match, 5 mismatch, 1 ref-error — the known 4 plus armeabi libUE4
  `aaa`); the local driver still measures THIS tree's uncommitted
  changes, which no GitHub run has seen.
- The 4,210 extra `.plt` stubs on armeabi libcocos (see §4): the
  second-sweep hypothesis was tried and reverted; the remaining lead
  is the decoder/sync difference.
- NOTE on concurrent editing: during this round another worker
  overwrote `crates/anal/src/lib.rs`, wiping this worker's
  thumb-scan / exact-sweep / vtable changes from the file (their
  change: conditional jump/return fall-through in
  `arm_expand_calls`, +28 lines). The analysis changes were
  re-applied on top of theirs and all tests pass (anal 49, core 53);
  the coordinator should be aware the file was contested.
- The remaining `.text` only-ours (1,332 libcocos, 331 libgame) and
  only-ref (57 libcocos, 142 libgame) are the next tranche after the
  PLT; the vtable truncation rule (round 15, ~64 slots) is still
  unimplemented and small.

## Differential round 16 (driver, 2026-12-04)

- `python3 scripts/diff_ref.py --out target/r2diff-ref16-diff` finished after
  ~50 min: **114/120 match, 6 mismatch/error** — same headline as round 15.
- The 6 non-matches are the same 4 `aaa;afl` mismatches (all game fixtures)
  plus the same 2 reference `aaa` TIMEOUTs on libUE4 (arm64 + armeabi).
  No other case regressed; everything else matches.
- Driver `aaa;afl` word counts (rust / ref / only-rust / only-ref):
  - arm64 libcocos 148640 / 146783 / 6291 / 4434
  - arm64 libgame 19871 / 19628 / 1101 / 858
  - armeabi libcocos 131044 / 120185 / 14101 / 3242
  - armeabi libgame 24826 / 24578 / 1524 / 1276
- Overlap table (`scripts/round8_overlap.py --saved target/r2diff-ref16-diff`,
  sanity-checked: ours line counts in the saved afl files match the overlap
  `ours` counts to within 1 line on all 4 fixtures; driver word counts are
  internally consistent, shared words equal on both sides):

  | fixture | ref | ours | both | only-ours | only-ref | symdiff |
  |---|---|---|---|---|---|---|
  | arm64 libgame | 9323 | 9511 | 9294 | 217 | 29 | 246 |
  | armeabi libgame | 11518 | 11707 | 11376 | 331 | 142 | 473 |
  | arm64 libcocos | 72224 | 73295 | 72079 | 1216 | 145 | 1361 |
  | armeabi libcocos | 60119 | 65594 | 60052 | 5542 | 67 | 5609 |
  | **total** | | | | | | **7689** |

- Symdiff **8,033 → 7,689** (−344) vs round 15, all of it on the armeabi
  game fixtures: libgame 802 → 473 (−329, vtable odd-slot skip), libcocos
  5,624 → 5,609 (−15, hint/sweep work). arm64 fixtures unchanged.
- Armeabi libcocos only-ours is still dominated by `.plt` (4,210 of 5,542);
  `.text` only-ours 1,332, only-ref 57. Name agreement on shared functions
  90.8% (libcocos) / 98.4% (libgame armeabi).

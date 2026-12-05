# Differential testing

Comparison of the Rust rewrite against reference radare2 6.2.7
(git commit 7e560e4), installed at `~/workspace/reference/install/`.
The reference binaries carry no rpath; every invocation sets
`LD_LIBRARY_PATH` to the install `lib` directory. All comparisons run
on copies of the fixtures in a scratch directory, never on the
originals. Fixtures: `tests/fixtures/arm64-v8a` and
`armeabi-v7a`, each with `libUE4.so`, `libcocos2dcpp.so`,
`libgame.so` (6 files).

Driver: `scripts/diff_ref.py` copies each fixture, runs both sides,
and compares semantically (per-side parsers, not raw text). Results
live in `target/r2diff-ref8/` with a TSV summary; earlier runs
(`target/r2diff-ref7/`, `target/r2diff-ref6/`) are superseded.

## Round 8 (2026-12-03)

Full driver run, one invocation, `target/r2diff-ref8/summary.tsv`:
**120 cases, 114 match, 4 mismatch, 2 ref-errors** — the same
headline as rounds 6 and 7, but the function-level overlap
underneath moved again (table below). All 4 mismatches are the
`aaa; afl` word-set comparison on the four game fixtures; the 2
ref-errors are the reference exceeding the driver's 600s timeout
on `aaa` for the two libUE4 fixtures. Every non-analysis case
matches on every fixture.

Driver word counts for the `aaa` cases (rust vs reference words;
only-rust / only-ref words): arm64 libgame 19,864 / 19,628;
1,152 / 916; armeabi libgame 29,199 / 24,578; 6,164 / 1,543;
arm64 libcocos2dcpp 149,149 / 146,783; 11,739 / 9,373; armeabi
libcocos2dcpp 151,868 / 120,185; 40,958 / 9,275. Word counts
count name tokens, not functions; the overlap table below is the
function-level measure (computed by `scripts/round8_overlap.py`
from the round-8 outputs, saved in
`target/r2diff-ref8-overlap/`).

| fixture | ref | this side | both | only this side | only ref | name agreement |
|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,511 | 9,294 | 217 | 29 | 9,185/9,294 (98.8%) |
| armeabi libgame | 11,518 | 13,818 | 11,356 | 2,462 | 162 | 10,853/11,356 (95.6%) |
| arm64 libcocos2dcpp | 72,224 | 73,249 | 72,033 | 1,216 | 191 | 58,767/72,033 (81.6%) |
| armeabi libcocos2dcpp | 60,119 | 76,041 | 59,985 | 16,056 | 134 | 43,835/59,985 (73.1%) |

Round 7 for comparison: 9,632 / 337 / 28; 14,471 / 3,165 / 212;
74,783 / 2,704 / 145; 71,840 / 15,424 / 3,703. Total symmetric
difference (only-this-side + only-ref) fell 25,718 -> 20,467.
The big move is armeabi libcocos recall: only-ref 3,703 -> 134,
from the relaxed vtable-name check (typeinfo names of
`std::__function::__func` lambda objects contain `$_0`) and from
`.init_array` targets now being added as functions instead of
only renamed. The shadowed-start merge (a symbol at a PC-relative
load with the frame save a few bytes later, or an FP save before
`stp x29, x30`, used to list both starts) cut only-ours on the
other three fixtures. Tried and reverted this round: AArch64 FP
saves as prologues (moved ~1,000 starts 4–8 bytes early) and
`b` tail-call targets as PLT stubs (+2,480 stubs for 66
recovered on arm64 libcocos, none on armeabi). See
`docs/decisions.md` ("Analysis round 8").

Still open: armeabi libcocos only-ours 16,056 (4,230 are PLT
stubs for defined symbols the reference omits — still no
discriminator — and ~11,819 are uncontained ARM32 over-seeding;
the reference runs its prelude search only for 64-bit ARM, so
32-bit ARM is reachability-only there). arm64 libcocos only-ref
rose 145 -> 191, the recall cost of the shadowed-start merge.
Name agreement is unchanged on arm64 (81.6%) and down on armeabi
libcocos (75.6% -> 73.1%): the largest bucket is the reference
naming 3,599 functions `class.<Class>` where this side names
`method.<Class>.<method>`; the rule was not found (it comes from
`r_core_bin_classes`, and the ELF plugin reports no classes).

This side's function counts on the libUE4 fixtures (no reference
comparison possible): arm64 133,320 (was 144,831), armeabi
251,317 (was 252,094).

## Round 11 (2026-12-03)

Full driver run, one invocation, `target/r2diff-ref11/summary.tsv`:
**120 cases, 113 match, 5 mismatch, 2 ref-errors** — one worse
than round 10's 114/120. The 2 ref-errors are the reference
exceeding the driver's 600s timeout on `aaa` for the two libUE4
fixtures, as in every round. Four of the 5 mismatches are the
`aaa; afl` word-set comparison on the four game fixtures, as in
rounds 6-10. The fifth is new: `r2 pd 10 @ entry` on arm64
libcocos — our disassembler now prints `udf #0` where the
reference prints `invalid`. Cause is not analysis code: a
dependency bump this round, capstone 0.13.0 -> 0.14.0
(capstone-sys 0.17.0 -> 0.18.0) in `Cargo.lock`, makes the newer
capstone decode AArch64 UDF words as the `udf` mnemonic, while
the reference's capstone 5.0.9 reports them `invalid`. Proposed
fix (arch crate, not done this round to avoid colliding with the
parity worker's in-flight edits): map capstone's `udf` mnemonic
back to `invalid` in `from_capstone`, or pin capstone to 0.13.0.
See `docs/decisions.md` ("Round 11 — analysis").

Driver word counts for the `aaa` cases (rust vs reference words;
only-rust / only-ref words): arm64 libgame 19,871 / 19,628;
1,101 / 858; armeabi libgame 25,893 / 24,578; 2,639 / 1,324;
arm64 libcocos2dcpp 148,640 / 146,783; 6,291 / 4,434; armeabi
libcocos2dcpp 133,988 / 120,185; 18,043 / 4,240. Function-level
overlap (computed from the round-11 outputs, saved in
`target/r2diff-ref11-iter/round11-overlap.json`):

| fixture | ref | this side | both | only this side | only ref | name agreement |
|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,511 | 9,294 | 217 | 29 | 9,249/9,294 (99.5%) |
| armeabi libgame | 11,518 | 12,272 | 11,354 | 918 | 164 | 11,171/11,354 (98.4%) |
| arm64 libcocos2dcpp | 72,224 | 73,295 | 72,079 | 1,216 | 145 | 65,727/72,079 (91.2%) |
| armeabi libcocos2dcpp | 60,119 | 67,438 | 60,022 | 7,416 | 97 | 51,134/60,022 (85.2%) |

Total symmetric difference (only-this-side + only-ref) 10,203 ->
10,202 (-1). The only move is armeabi libgame only-ref 165 ->
164: the shadowed-start fix recovers `__adddf3` at 0x310e74
(a 4-byte libgcc `__subdf3` stub falls through into it, and
`drop_shadowed_functions` used to merge the symbol-named
start away). All other fixtures are byte-identical to round
10 at the function level. The literal-pool-ref scan built
this round was measured and reverted (with its
`r_anal_check_fcn` gate it added 739 only-ours and recovered
10 while losing 10 on armeabi libgame — net zero), so it
contributes nothing to these numbers. Still open: the 4
`aaa;afl` mismatches (PLT-stub ordering artifact, `__func`
vtable-slot truncation by xref, and the remaining only-ref /
only-ours on armeabi libcocos), the capstone UDF regression
above, and CI (no remote, no hosted run). See
`docs/decisions.md` ("Round 11 — analysis").

## Round 12 (2026-12-03)

Full driver run, one invocation, `target/r2diff-ref12-diff/summary.tsv`:
**120 cases, 114 match, 4 mismatch, 2 ref-errors** — back to
round 10's level; the `pd` fix from round 11 is confirmed (the
`r2 pd 10 @ entry` case on arm64 libcocos now matches: capstone
`udf` is mapped back to `invalid` in `from_capstone`). The 2
ref-errors are the reference exceeding the driver's 600s timeout
on `aaa` for the two libUE4 fixtures, as in every round. All 4
mismatches are the `aaa; afl` word-set comparison on the four
game fixtures, as in rounds 6-11.

Driver word counts for the `aaa` cases (rust vs reference words;
only-rust / only-ref words): arm64 libgame 19,871 / 19,628;
1,101 / 858; armeabi libgame 25,893 / 24,578; 2,639 / 1,324;
arm64 libcocos2dcpp 148,640 / 146,783; 6,291 / 4,434; armeabi
libcocos2dcpp 133,988 / 120,185; 18,043 / 4,240 — word-identical
to round 11 on every fixture. Function-level overlap
(`scripts/round8_overlap.py --saved target/r2diff-ref12-diff
--out target/r2diff-ref12-overlap`, saved per-fixture JSONs in
`target/r2diff-ref12-overlap/`):

| fixture | ref | this side | both | only this side | only ref | name agreement |
|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,511 | 9,294 | 217 | 29 | 9,249/9,294 (99.5%) |
| armeabi libgame | 11,518 | 12,272 | 11,354 | 918 | 164 | 11,171/11,354 (98.4%) |
| arm64 libcocos2dcpp | 72,224 | 73,295 | 72,079 | 1,216 | 145 | 65,727/72,079 (91.2%) |
| armeabi libcocos2dcpp | 60,119 | 67,438 | 60,022 | 7,416 | 97 | 51,134/60,022 (85.2%) |

Total symmetric difference 10,202 — exactly flat vs round 11
(and vs round 10 modulo the one `__adddf3`). No analysis code
changed this round: the lead item (vtable-xref truncation) was
ruled out by measurement (see below), so there was nothing to
land. NOTE — measurement correction: an early coordinator
overlap run this round reported symdiff 25,718 by invoking the
script as `--out target/r2diff-ref12-diff` without `--saved`,
so it silently read the default saved dir
`target/r2diff-ref7` (round-7 outputs) and wrote its JSONs into
the round-12 dir. Those stale JSONs were deleted; the numbers
above are from the corrected invocation, cross-checked against
the round-11 fast-iteration JSON and against a fresh
`aaa; afl` run (73,296 lines, byte-identical to the saved
driver rust afl on arm64 libcocos). The 25,718 figure is round
7's symdiff, not round 12's — do not cite it for this round.
Still open: the 4 `aaa;afl` mismatches (PLT-stub ordering
artifact, `__func` vtable registration gating, and the
remaining only-ref / only-ours on armeabi libcocos), and CI
(no remote, no hosted run). See `docs/decisions.md`
("Round 12 — analysis" and "Round 12 — coordinator note").

## Driver results, round 7 (20 cases x 6 fixtures = 120)

| fixture | -I | -S | -s | -i | -E | -z | i | iS | is | iz | pd | aaa | / | hash x7 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| arm64 libUE4 | M | M | M | M | M | M | M | M | M | M | M | T | M | M |
| arm64 libcocos2dcpp | M | M | M | M | M | M | M | M | M | M | M | X | M | M |
| arm64 libgame | M | M | M | M | M | M | M | M | M | M | M | X | M | M |
| armeabi libUE4 | M | M | M | M | M | M | M | M | M | M | M | T | M | M |
| armeabi libcocos2dcpp | M | M | M | M | M | M | M | M | M | M | M | X | M | M |
| armeabi libgame | M | M | M | M | M | M | M | M | M | M | M | X | M | M |

M = match, X = mismatch, T = the reference's analysis exceeded the
driver's 600s timeout on that fixture (ref-error, reference-side).

Counts: 120 cases, 114 match, 4 mismatch, 2 ref-errors. Every case
except the analysis (`aaa; afl`) matches on every fixture. The 4
mismatches are all analysis function sets (see below); the 2
ref-errors are the reference timing out on analysis of the two
libUE4 fixtures. The driver's `aaa` verdict compares word sets of
the `afl` output, so it counts name tokens, not functions: the
function-level overlap table below is the real measure, and the
`aaa` cases still mismatch on word sets even where the address
overlap is now 99%+ (arm64 libcocos: 145 reference-only functions
out of 72,224, but 9,301 differing name words).

## Per-command notes

### rabin2 -I / r2 i (info)

Match on the shared fields (arch, bits, format). The reference
reports many more fields (os, endian, canary, nx, pic, relro,
stripped, compiler, and more) that this side does not compute; the
reference also reports `bits 16` for ARM32 files while this side
reports the file bitness (`32`). See `docs/decisions.md`.

### rabin2 -S / r2 iS (sections)

Match on all 6 fixtures (name, address, size). Section counts:
libUE4 arm64 23, libcocos2dcpp arm64 27, libgame arm64 21,
libUE4 armeabi 23, libcocos2dcpp armeabi 27, libgame armeabi 21.
An earlier run recorded the reference being killed (exit -9) on
`r2 iS` for armeabi libcocos2dcpp; that did not reproduce in the
fresh run, where the reference completed and the sections match.
It was a transient failure, not a difference in behavior.

### rabin2 -s / r2 is (symbols)

Match on all 6 fixtures. Imported C++ typeinfo vtables
(`_ZTVN10__cxxabiv1...`) on armeabi libcocos2dcpp now resolve to
their data relocation slot, matching the reference: an imported
object takes the address of the first relocation that references
it, when the word stored at that slot in the file is neither zero
nor all ones. Slots left zero are filled in at load time and keep
no address, which is why the other imported objects still show
`----------`. Imported functions resolve to their PLT stubs.

Fixed during this wave: ARM32 function symbols carried the Thumb
mode in the low address bit (every address off by one); the session
view now clears it. ARM PLT stubs are 12 or 16 bytes depending on
the binary; the stub size is now derived from the `.plt` section
size and the jump-slot relocation count (libcocos2dcpp armeabi uses
16-byte stubs with a 32-byte head; libgame armeabi uses 12-byte
stubs with a 20-byte head). Symbol names are truncated to 511
characters in listings, matching the reference display limit.

### rabin2 -i (imports)

Match on all 6 fixtures; the 7 vtable imports on armeabi
libcocos2dcpp now resolve to their relocation slots (see above).
Imported functions resolve to their PLT stubs.

### rabin2 -E (exports)

Match on all 6 fixtures.

### rabin2 -z / r2 iz (strings)

Match on all 6 fixtures, exact: the string sets agree with no
only-this-side and no only-reference entries. Unique string texts
per fixture (driver counts): libUE4 arm64 64,573, libcocos2dcpp
arm64 31,736, libgame arm64 7,771, libUE4 armeabi 68,792,
libcocos2dcpp armeabi 31,457, libgame armeabi 7,454. Counting
(address, text) pairs instead: 69,438 / 38,501 / 7,897 / 74,454 /
38,197 / 7,566, again with zero differences on every fixture.

The scanner is a single forward pass per data section: a 4-byte
zero-word skip, a UTF-8 decode probe, wide/UTF-32 type detection
from the bytes after the first rune (with the address-alignment
and false-positive checks), a 4096-byte cap that splits long runs,
the wide-string restart rule for short ASCII blocks, trailing-space
trim only, and the pointer check that drops short strings whose
value points into a section. Printability follows the rune table
and the Unicode block table. The plain-text display collapses a
doubled backslash to one; the JSON form keeps both.

### r2 pd 10 @ entry (disassembly)

Match (10/10 instructions, same mnemonics and operands) on all 6
fixtures. Bytes that do not decode now print as `invalid` and
decoding continues at the next word (4 bytes for ARM64/ARM32, 2
for Thumb, 1 otherwise), instead of stopping. ARM32 disassembly
follows the file: Thumb when the file holds Thumb code (odd entry
point, Thumb mapping symbols, or Thumb function symbols), ARM mode
otherwise; the file bitness stays 32 either way. On the four
fixtures whose entry point is 0, the file header bytes disassemble
as the reference shows them (all `invalid` on arm64, one `invalid`
then ARM instructions on armeabi libcocos2dcpp).

### r2 / JNI_OnLoad (search)

Match on all 6 fixtures. Each hit prints as `0xADDR hit0_N
.PRETEXT KEYWORD POSTTEXT.`, where the pre/post text is the
printable bytes in the 16 bytes either side of the match and N is
the hit index for the keyword. The hit address is the same on both
sides in every fixture.

### rahash2 (hashing)

All 7 algorithms (md5, sha1, sha256, sha384, sha512, crc32,
adler32) match on all 6 fixtures. The reference `-a all` runs
about 40 hashes including ssdeep and xxhash (32-bit); this side
does not implement those.

## Analysis (aaa, afl, af)

The analysis work in this wave: contextual strong prologues
(a strong prologue starts a function only at a boundary — section
start, after a terminator, or after all-zero padding), walk-back
over ARM PC-relative loads after a terminator, AArch64
callee-saved `stp x19..x28` as a weak prologue, and seeding of
called PLT stub functions (see `docs/decisions.md`). The earlier
work still stands: C++ demangling, function naming from symbols,
vtable-entry naming and seeding, `.init_array` entry naming, and
call-target seeding for Thumb code on ARM32 files.

Measured against the reference's `aaa; afl` output (round 7
driver run), per fixture:

| fixture | ref | this side | both | only this side | only ref | name agreement |
|---|---|---|---|---|---|---|
| arm64 libgame | 9,323 | 9,632 | 9,295 | 337 | 28 | 9,185/9,295 (98.8%) |
| armeabi libgame | 11,518 | 14,471 | 11,306 | 3,165 | 212 | 10,801/11,306 (95.5%) |
| arm64 libcocos2dcpp | 72,224 | 74,783 | 72,079 | 2,704 | 145 | 58,802/72,079 (81.6%) |
| armeabi libcocos2dcpp | 60,119 | 71,840 | 56,416 | 15,424 | 3,703 | 42,631/56,416 (75.6%) |

Baseline before this wave (round 6): arm64 libgame 9,307 both /
16 only-ref / 431 only-ours / 98.8%; armeabi libgame 11,358 /
160 / 3,771 / 95.6%; arm64 libcocos 54,825 / 17,399 / 16,842 /
75.8%; armeabi libcocos 43,351 / 16,768 / 14,217 / 68.2%. The
libcocos recall gap is mostly closed by PLT seeding: only-ref
fell from 17,399 to 145 (arm64) and from 16,768 to 3,703
(armeabi), and name agreement rose with the added PLT functions.
The remaining gap on libcocos is names and the armeabi
over-seeding: the reference lists 3,703 functions this side does
not find on armeabi libcocos, and this side lists 15,424 the
reference does not (of which ~4,230 are PLT stubs for
defined symbols that the reference omits — real `bl` targets
with no discriminator found). Name agreement on shared
addresses is 81.6% (arm64) and 75.6% (armeabi); the misses are
mostly deeply nested `std::__function::__func<...>` template
names, where the reference's form is shorter than any Itanium
demangler output, and some virtual methods, where the reference
keeps the full signature in parentheses instead of the
sanitized form.

Speed and memory held: `aaa` on arm64 libgame takes 1.1s and
98 MiB; on armeabi libgame 1.5s and 88 MiB; on arm64 libcocos2dcpp
9.3s and 217 MiB (round 6: 12.7s); on armeabi libcocos2dcpp
7.7s and 218 MiB. The reference takes 3m52s on arm64 libgame
and 3m0s on armeabi libgame.

In the round 7 driver run the analysis case matches on no
fixture: on the two libUE4 fixtures the reference exceeds the
driver's 600s timeout (ref-error, reference-side), and on the
other four the function sets differ by word count (driver word
counts: arm64 libgame this side 20,107 vs reference 19,628;
armeabi libgame 30,529 vs 24,578; arm64 libcocos2dcpp 152,205
vs 146,783; armeabi libcocos2dcpp 146,620 vs 120,185). The
driver's word counts count name tokens, not functions, so they
overstate the difference; the overlap table above is the
function-level measure.

This side's function counts on the libUE4 fixtures (no reference
comparison possible, its analysis times out): arm64 144,831,
armeabi 252,094. The arm64 count fell from 183,155 in round 6
with the contextual-prologue change pruning spurious functions;
the armeabi count is an upper bound, not a verified recall
figure (on armeabi libgame 3,165 of 14,471 are only-this-side).

On armeabi libgame the reference finds 11,518 functions in 3m0s
and this side finds 14,471 in 1.5s, with 11,306 in both (98.2%
of the reference's, 78.1% of this side's). ARM32 code mixes ARM
and Thumb instructions; the sweep uses ARM mode for the linear
pass and seeds Thumb call targets, while the reference follows
both. The extra Thumb-target functions are swept in ARM mode,
which is part of why some land at addresses the reference does
not list.

Disassembly for ARM32 follows the file: Thumb when the file holds
Thumb code (odd entry point, Thumb mapping symbols, or Thumb
function symbols), ARM mode otherwise. The PLT stubs and Thumb
functions disassemble correctly, while ARM-mode functions in a
Thumb file do not, since the mode is per-function and this side has
a single global mode. Analysis itself sweeps ARM32 in ARM mode
with Thumb call-target seeding (see `anal_arch`).

`af @ addr` now adds a function at the address (previously it
errored on the `@` suffix). A manually added function has size 0;
the reference sizes it by analyzing the body.

`axf` (cross-references) is not implemented in the shell; the
analysis library computes xrefs but no command exposes them.

## Malformed and truncated input

Nine malformed copies (0, 4, 16, 64, 512, 4096-byte truncations,
1 KiB of 0xff, a flipped ELF class byte, a bogus section-header
offset) were run through `rabin2 -I/-S/-s` and `r2 -q -c i` on
both sides. No panics on either side. The reference exits 1 on
the 4-byte truncation (`Cannot open file`); this side exits 0
with partial info. Otherwise both sides print empty or partial
output and exit 0.

## Patching, diffing, searching, assembling

- Patching (`wx` with `r2 -w` on copies): both sides refuse to
  write to a read-only open, and both write the bytes with `-w`
  (verified `90 90 90 90` at 0xe13a0 in arm64 libgame, disassembling
  identically afterwards).
- `radiff2`: identical files print `files are identical` on both
  sides. Different files report the same differing byte offsets,
  but the output format differs (this side prints a count plus the
  first 64 diffs; the reference prints one line per diff).
- `rafind2 -s JNI_OnLoad`: same address on both sides, different
  zero-padding (`0x00009df9` vs `0x9df9`).
- `ragg2`: assembling from argv or stdin matches
  (`mov eax, 1` -> `b801000000`). Assembling from a file argument
  fails (the filename is treated as assembly text), and `-a x86
  -b 32` errors (only x86/64 and aarch64 assemblers exist).
- `rasm2`: x86 assemble and disassemble match. AArch64
  disassembly matches; AArch64 assembly is minimal (`ret` works,
  `mov x0, 1` and `stp` fail with `unsupported mnemonic`).
- `rax2`: 24 probed conversions match exactly (hex/decimal,
  floats, base forms, `-s`/`-S`).

## ESIL, decompilation, symbolic execution

- ESIL: the virtual machine exists as a library crate, but no `ae`
  commands are bound in the shell (`aei` is `unknown command`).
- Decompilation (`pdg`): the reference itself reports the
  `r2ghidra` plugin is not installed, so `pdg` is unavailable on
  both sides.
- Symbolic execution: the `symbolic` crate exists but no shell
  command exposes it.

## Out of scope

`r2pm`, `r2r`, `rafs2`, `rapatch2`, `rarun2`, `rasign2`, `ravc2`,
`r2bb`, `blob`, `preload` are not part of this rewrite; see
`docs/decisions.md`. `r2agent` was not compared (it is a server,
not a file tool).

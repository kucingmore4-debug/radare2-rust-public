# Round 13 — analysis worker notes

Goal: close the remaining 4 differential `aaa` cases (target 120/120).
Starting state: differential 114/120, symdiff 10,202 (flat for two rounds),
parity 156/558, HEAD `20f9cad`, tree clean.

## Lead tests (reference, armeabi libcocos2dcpp)

Scratch: `target/r2diff-ref13/` (fixture copy, `av-*.log`, `avr_all.r2`,
`avr_all.log`, `vt_names.json`, `vt_refnames.json`, `acl-names.json`).

- (a) Search inclusion — `aa; aac; aar; av`: the `showAsync` vtable
  (0x1a3d368) IS in the search list pre-avrr: 923 vtables, all 9 slots.
  Ruled out.
- (b) Registration — `aa; aac; aar; avrr; avr @ 0x1a3d368; fl; acl`:
  `avr` prints the full typeinfo at avrr time
  (`__vmi_class_type_info`, demangled showAsync name), so
  `rtti_itanium_type_info_new` SUCCEEDS. But `acl` lists 470 classes
  with zero containing "showAsync". The failure is downstream of the
  typeinfo parse, in class creation / method registration.
- Ground truth: a 923-`avr` sweep in one reference session. 677 vtables
  yield a name, 246 do not.

## Root cause 1 — SDB 255-char key limit (the showAsync case)

`sdb_set_internal` (`subprojects/sdb/src/sdb.c:710`) silently drops
keys with `klen >= SDB_KSZ` (`SDB_KSZ = 0xff = 255`,
`subprojects/sdb/include/sdb/sdb.h:100`). Chain:
`r_anal_rtti_recover_all` → `r_anal_class_create(name)` →
`sdb_set(sdb_classes, sanitized_name, "c", 0)` drops the key →
`recovery_apply_vtable` → `r_anal_class_method_set` →
`r_anal_class_set_attr_raw` → `r_anal_class_exists_raw` false →
`NONEXISTENT_CLASS` → no method flags, no `virtual_*` functions.

Empirical proof (677 named vtables, corrected `acl` parsing — lines
are `ClassName: BaseClassName`, split at `": "`): sanitized names of
in-acl classes are 64–252 chars (ALL < 255), not-in-acl classes are
257–1366 (ALL ≥ 255). Zero overlap. 203 distinct dropped classes, all
9-slot `__func` vtables.

## Root cause 2 — NAME_BUF_SIZE 256 (mangled-name truncation)

`rtti_itanium_read_type_name` (`libr/anal/rtti_itanium.c:74-95`) reads
the mangled name into a 256-byte buffer and forces `buf[255] = 0`; a
mangled name of 256 bytes or more truncates and fails to demangle, so
the typeinfo read fails and the class is never registered. Measured:
all 677 named vtables have mangled length ≤ 255; 14 of the 15
no-name-but-our-demangle vtables have mangled length 269–289. (The
one exception, 0x1a4fa78, has a 123-byte name the reference demangler
rejects for another reason — `Ub` construct — left alone.)

## Root cause 3 — the reference demangles `__func` differently

The reference uses its in-house Itanium demangler
(`libr/bin/mangling/cxx2/itanium.c`); we use `cpp_demangle`
(libiberty-equivalent). For `__func<Lambda, allocator<Lambda>, Ret>`
the reference renders a shortened form. Of 677 named vtables, 204
demangle identically and 473 differ, all involving `__func`:

- Variant 1 (461): `Lambda(allocator<allocator>, Ret)` — commas
  dropped, allocator arg replaced by the bare template name.
- Variant 2 (12): `Lambda, allocator<{last lambda component}>, Ret`.
- No shortening (193): the full expansion is kept. The discriminator
  that fits the data: shortening is skipped when the return type
  mentions `allocator<` (65/65 such cases keep the full form).

A string-level transform reproducing this scores 655/677 exact names;
the remaining 22 differ only inside the return type (substitution
spellings), never in a way that changes the 255-char drop decision:
the transform-based drop rule has 0 wrong drops and 0 wrong keeps on
all 677 named vtables (naive rule on our names: 111 wrong drops).

The emitted method flags also use the SDB sanitize
(keep `[A-Za-z0-9_:]`, everything else → `_`), not our `flag_name`
(which drops `* & + = # { }` etc.): e.g. the reference renders
`{lambda(bool)#1}` as `_lambda_bool__1_`, while `flag_name` gives
`lambda_bool_1`.

## Implementation (`crates/anal/src/lib.rs`, `vtable_names` only)

- `sdb_sanitize`: SDB key form (keep ASCII alnum, `_`, `:`).
- `ref_func_spelling`: the `__func` shortening above (top-level
  template-arg split, angle/paren/brace aware; variant 1/2 with the
  return-type allocator gate).
- `vtable_class_name`: transform + SDB sanitize; returns None when
  the sanitized name is ≥ 255 chars (whole vtable dropped).
- `vtable_names`: skip vtables whose raw mangled name is ≥ 256 bytes;
  emit virtual names from the sanitized reference-spelled class name
  instead of `flag_name`. The general demangle path is untouched.

Regression tests (5 new): showAsync dropped (255 rule), long mangled
name dropped (256 rule), variant-1 spelling exact vs the reference
`aaa;afl` listing, return-type allocator gate (identity), variant-2
shortening. Gates: `cargo test -p r2anal` 40/40, `cargo test -p r2core`
39/39, `cargo fmt` clean, clippy clean for r2anal.

## Offline simulation (round-12 saved outputs, armeabi libcocos)

Applying the fix (drop + respell + drop no-name vtables) to the saved
round-12 rust `aaa;afl`:
- overlap: only-ours 7,416 → 5,672; only-ref 97 → 105; symdiff
  7,513 → 5,777.
- word sets: only-rust 18,042 → 14,234; only-ref 4,328 → 3,422.

## Differential round 13

Driver: `scripts/diff_ref.py --out target/r2diff-ref13`
(25 min wall for the first background attempt, which was SIGTERMed
at 637 s; re-run detached with nohup/setsid, finished 20:18 WIB).
Overlap: `scripts/round8_overlap.py --saved target/r2diff-ref13
--out target/r2diff-ref13-overlap` (`--saved` passed explicitly;
`ours` counts verified against the round-13 afl files).

**TOTAL: 114/120** (unchanged headline: 4 `aaa;afl` mismatches +
2 libUE4 reference timeouts).

Per-fixture `aaa;afl` word gaps (round 12 → round 13):

| fixture | only-rust | only-ref |
|---|---|---|
| arm64 libcocos | 6,291 → 6,291 | 4,434 → 4,434 |
| arm64 libgame | 1,101 → 1,101 | 858 → 858 |
| armeabi libcocos | 18,043 → **14,066** (−3,977) | 4,240 → **3,302** (−938) |
| armeabi libgame | 2,639 → 2,639 | 1,324 → 1,324 |

Address-set overlap (round 12 → round 13):

| fixture | ours | both | only-ours | only-ref | name-agree |
|---|---|---|---|---|---|
| arm64 libgame | 9,511 → 9,511 | 9,294 | 217 → 217 | 29 → 29 | 9,249/9,294 |
| armeabi libgame | 12,272 → 12,272 | 11,354 | 918 → 918 | 164 → 164 | 11,171/11,354 |
| arm64 libcocos | 73,295 → 73,295 | 72,079 | 1,216 → 1,216 | 145 → 145 | 65,727/72,079 |
| armeabi libcocos | 67,438 → **65,556** | 60,022 | 7,416 → **5,534** | 97 → 97 | 51,134 → **54,516**/60,022 |

Symdiff total: 10,202 → **8,320** (−1,882). Our `virtual_*`
functions on armeabi libcocos: 5,888 → 4,006 (reference: 3,639);
on armeabi libgame unchanged at 4,570 vs reference 4,047 (its
virtual classes are all short, so the length limits correctly
change nothing there); arm64: 0 both sides.

The measured improvement matches the offline simulation
(only-rust −3,808 / only-ref −906 predicted; −3,977 / −938 actual).

## What remains (not 120/120)

- The 4 `aaa` mismatches persist. The vtable fix removed the whole
  long-name class gap on armeabi libcocos, but the address sets
  still differ by 8,320, dominated by arm32 over-seeding.
- Top remaining lead on armeabi libcocos: of the 5,534 only-ours,
  **4,230 are `fcn.*` in `.plt`** (0x19cde50–0x1a1e1a0). We create
  18,089 functions in `.plt`; the reference creates ~13,880 there
  (sym.imp counts agree exactly: 503 vs 503). So the reference
  seeds most PLT stubs but skips ~4,230 that we seed — a
  function-seeding question, not a vtable question. Next round
  should find what distinguishes the skipped PLT stubs (called vs
  never-called? relocation type?).
- armeabi libgame still has 523 more virtual functions than the
  reference (4,570 vs 4,047) with no length-limit cause — a
  separate vtable-recall gap (which vtables the reference's search
  finds vs ours).
- libUE4 `aaa` still times out in the reference (600 s) on both
  architectures — a driver/reference cost problem, not a
  correctness gap.
- The 22 demangler-spelling mismatches (substitution spellings
  inside return types) are unaddressed; they do not affect the
  255-char drop decision but leave ~22 class names spelled
  differently. Fully matching the reference demangler would mean
  porting its in-house Itanium parser — out of scope.
- One known unhandled edge: the reference's 256-byte name read
  also fails when fewer than 256 bytes remain in the file after the
  name address (the read must return the full buffer); our
  section-based read cannot express that, and no fixture hits it.

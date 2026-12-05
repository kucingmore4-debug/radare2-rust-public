# Round 12 — analysis worker: vtable-xref truncation + arm64 recall

HEAD bc6e203, tree otherwise untouched by this worker (sibling workers'
edits in `crates/arch`, `crates/bin`, `crates/core`, `docs/parity.md`
were already present; no file tracked by git was modified here).
No code was changed, nothing committed. All scratch lives in
`target/r2diff-ref12/` (scripts, logs, afl captures).

## 1. Lead item: VERDICT — `axt` verification FAILED, do not build the xref graph

Per the task's Step-1 gate, the lead item STOPS here. The predicted xref
does not exist, in any analysis state.

### The test case (armeabi libcocos, vtable at 0x1a3d368)

From the saved round-11 afl files the vtable at `0x1a3d368`
(`.data.rel.ro`) has 9 code-pointer slots; the reference keeps only slot 0
(`method.std::__ndk1::__function::__func___0__std::__ndk1::allocator___0___bool____.virtual_0`
at `0x10afaa8`) while we emit all 9 (`virtual_0`..`virtual_32`).
The round-11 mechanism (reference source `libr/anal/vtable.c`,
`r_anal_vtable_parse_at`) predicts the parse stops after slot 0 because
the NEXT slot address `0x1a3d36c` carries an xref.

### `axt` results (reference 6.2.7, `~/workspace/reference/install/bin/r2`, `LD_LIBRARY_PATH=.../lib`, plain `r2 -q -c ...` exactly as the differential driver runs it)

| state | `axt @ 0x1a3d36c` | `axt` on 0x1a3d368 / 0x1a3d370 / 0x1a3d374 / 0x1a3d388 |
|---|---|---|
| `aa` (1m44s) | empty | empty |
| `aa; aar` (3m23s) | empty | empty |
| `aa; aac; aar` (2m11s) | empty (`axf @ 0x1a3d36c` also empty) | empty |
| full `aaa` (6m55s) | empty | empty (`axt @ 0x1a3d368` also empty) |

So in the exact pre-`avrr` state of `aaa` (`aa` → `aac` → `aar`, see
`libr/core/cmd_anal.inc.c` loglines 30/40/50) there is no xref at the
predicted truncation address, and none appears by the end of `aaa` either.

### Corroborating offline facts

- The word `0x1a3d36c` occurs exactly ONCE in the whole file, in
  `.rel.dyn` (file offset `0x733e30`, a relocation entry) — never as a
  literal-pool value or code reference. Same for `0x1a3d368`
  (once, `.rel.dyn` `0x733e28`). No literal-pool/movw/movt/adr reference
  to either address exists, so the reference's `aar`/icod path
  (`libr/anal/fcn.c:1751,1917`: DATA xref to `op->ptr`, ICOD xref to the
  dereferenced pool value) cannot create one either.
- The reference's own `av` in the post-`aaa` state lists the `0x1a3d368`
  vtable with ALL 9 slots (`0x1a3d368`..`0x1a3d388`); only slot 0 has a
  method name, the rest are "No Name found" (i.e. no function at the
  target). The parse does NOT truncate — `r_anal_vtables_list` prints
  the function at each slot target, and the parse itself yields 9 methods.
- `r_anal_vtable_parse_at`'s only other break conditions do not fire
  here either: slot 1's value `0x10b4360` is in `.text`, the slots are
  not zerofill, and `VTABLE_METHODS_MAX` (0x4000) is far away.

### What actually loses the slots (measured, not the xref mechanism)

The slots are lost at method REGISTRATION, not in the parse:

- A reproduced `aa; aac; aar; avrr; af @@ method.*` run (2m35s) yields
  3,670 `virtual_*` functions (vs 3,639 in the saved full-`aaa` ref afl;
  the 31 gap is later `aaa` stages). In it, NO
  `method.*showAsync*.virtual_*` flag exists anywhere, and no function
  is created at the dropped slot targets (`0x10b4360`, `0x10b4364`,
  `0x10b438c`, …), while the "winner" vtable's slots DO get flags and
  functions (`virtual_4` flag and function at `0x1201154`, etc.).
  All dropped slot targets decode as valid ARM code (`b`, `push {fp,lr}`,
  `ldr`, `bx lr`, … — checked with reference `rasm2`), so `af` failing
  is ruled out.
- The class is absent from the class DB: `acl` after `avrr` lists 470
  classes (459 `__func` classes), including the short
  `std::__ndk1::__function::__func___0__std::__ndk1::allocator___0___bool____`
  class, but ZERO containing "showAsync". So `r_anal_class_create` /
  `recovery_apply_vtable` never ran for the `0x1a3d368` vtable during
  `avrr`, even though `avr` on the same bytes in a fresh session prints
  a valid `__vmi_class_type_info` for it.
- The "one winner per colliding class" pattern explains only a small
  slice: on armeabi libcocos our 2,249 only-ours virtual slots span 338
  classes; only 5 of those classes appear in the reference at all
  (44 slots — e.g. the `__func___0__std::__ndk1::allocator___0___bool____`
  class, whose 10 vtables all share slot-0 target `0x10afaa8` and whose
  `virtual_4`..`virtual_32` point at exactly one vtable's slots,
  `0x1a45c1c`, 9/9 match). The other 333 classes (2,205 slots) are never
  registered by the reference at all. Same shape on armeabi libgame:
  624 only-ours virtual, 48% in classes the reference lists somewhere.
- The `__func` vtables' typeinfo objects are all shaped
  `{0x8, name_ptr, 0x0, 0x8}` — vptr `0x8` is not a pointer, and the
  "typeinfo" sits at `V+0x24`, i.e. inside/after the vtable run — for
  winners and losers alike, so the object shape does not discriminate.
  Reference virtual class names run 64–252 chars; our only-ours classes
  run 122–1,736 chars (overlap, so no hard length cutoff either).

### Open sub-question for round 13 (not resolved here)

WHY `r_anal_rtti_recover_all` skips these vtables during `avrr` while
`r_anal_rtti_itanium_print_at_vtable` (`avr`) succeeds on the same bytes.
Candidates, in order of cheapness to test:
(a) the `r_anal_vtable_search` list at avrr-time does not contain the
vtable (run `av` in the SAME `aa; aac; aar; avrr` session and check for
`0x1a3d368` — the post-`aaa` `av` has it, but avrr-time is unproven);
(b) `r_anal_class_create` fails silently for that (long) demangled name;
(c) `rtti_itanium_type_info_new` returns NULL at avrr-time via the
`raw_rtti_parse` path (`follow = *(rtti_addr) - 8 = 0` → UNKNOWN type →
raw parse; the raw parse looks like it succeeds on these bytes, but the
`get_vsect_at(bin, 0)` branch was not traced to a return value).
The fix direction, once pinned, is to mirror the reference's RTTI
recovery gating in our `vtable_names` (anal) / `name_vtables` (core)
— NOT a data-xref graph. Do not build the graph: there is no xref to
feed it, and the offline simulator (`target/r2diff-ref12/vt_sim.py`)
already showed the approximation fails too (0/92 predicted truncation
addresses occur as an exec-section word).

## 2. Secondary: arm64 libcocos only-ref — NO cheap recall win

Premise check first: the task's "145 → 191" does NOT reproduce. The
current tree (release `r2cli` rebuilt from HEAD bc6e203, `aaa; afl` on
arm64 libcocos, 19.5s) gives ref 72,224 / ours 73,295 / both 72,079 /
only-ours 1,216 / only-ref 145 / symdiff 1,361 — byte-identical to the
saved round-11 rust afl (`diff` empty). The 46 shadowed-start victims
are already inside the 145; there was no net rise in round 11.

Breakdown of the 145 only-ref (round-11 ref afl vs current ours afl):

| group | count | verdict |
|---|---|---|
| `sym.plt.*` (all `b` tail-call targets) | 66 (44 gap≤16, 22 gap>16) | Known dead end: `b`-target seeding tried twice, reverted — adds ~2,480 stubs the reference lacks for these 66 (decisions.md, round 11). |
| `sym.*` gap≤16 (shadowed-start merge victims) | 44 | Known tradeoff: un-merging re-adds 1,488 only-ours for ~46 functions. |
| `fcn.*` gap≤16 | 8 | Same merge family. |
| `case.*` (all 24 from ONE jump table at `0x21b413c`, in `mc::inapppurchases::forceUpdate__` / `performPurchase__`) | 24 | Needs jump-table recovery — a feature, not a cheap win; 0/24 are `b` targets, none appear as data words. |
| `fcn.*` gap>16, no `bl`/`b` target (0/44 `bl`, 3/44 `b`), 32/44 with no data-word reference | 44 | Inside our functions (43/44 strictly inside an ours span) — a function-boundary/split difference (`fcn_walk` semantics, already out of scope). The 41 str/sub/stp/pacibsp-first ones match r2's `aap` prelude patterns (`libr/arch/p/arm/preludes.inc.c`), but a guarded `aap` (only pattern matches outside any ours function) recovers exactly 1 (`0x240a8e0`) at the cost of 337 false positives; unguarded it would add 156,470 candidates for 53 recoverable. NOT a win. |
| `sub.*` / `try.*` | 3 | Negligible. |
| `method.*` only-ours (11, non-virtual: `method.<Class>.<method>` from the symbol pass) | — | Counterparts of merge victims (e.g. ours `method.synthetic.cocos2d::CCAtlasNode.setOpacity…` at `0x1a70cf4` vs ref `fcn.01a70cf8` 4 bytes later): the reference keeps the later start, we keep the symbol start. Same merge tradeoff. |

Net: every only-ref group is either a documented dead end / known
tradeoff, a feature-sized job (jump tables), or a 337:1 false-positive
trade. No change made.

## 3. Overlap numbers (measured this round)

- armeabi libcocos (saved round-11 afl): ref 60,119 / ours 67,438 /
  only-ours 7,416 / only-ref 97 / symdiff 7,513; virtual slots
  rust 5,888 / ref 3,639 / only-ours 2,249 / only-ref 0. Unchanged by
  this worker (no code change).
- armeabi libgame (saved round-11 afl): virtual only-ours 624 /
  only-ref 0.
- arm64 libcocos (current HEAD binary, verified identical to saved
  round-11 rust afl): ref 72,224 / ours 73,295 / only-ours 1,216 /
  only-ref 145 / symdiff 1,361. Unchanged.
- arm64 libcocos has 0 `virtual_*` functions on either side; its 11
  `method.*` only-ours are symbol-based names, not vtable slots.

## 4. Gates / hygiene

- No Rust code touched, so no `cargo test` / `fmt` / `clippy` run was
  required by this worker's change set (there is none). A release
  `cargo build -p r2cli` was run only to measure the current tree.
- No commit, no edits to `docs/decisions.md`, `docs/status.md`,
  `docs/parity.md`, `docs/benchmarks.md`.
- Nothing run or stored in `/tmp`; all scratch is under
  `target/r2diff-ref12/` (`vt_probe.py`, `vt_sim.py`, `cmp_afl.py`,
  `arm64_oref*.py`, `arm64_fcn*.py`, `arm64_aap*.py`, `vt_collide.py`,
  `aaa-axt-av.log`, `axt-aac-aar.log`, `avrr-flags2.log`,
  `avrr-ac.log`, `avrr-acl.log`, `rust-arm64-cocos-afl.txt`).
- Reference checkout `~/workspace/reference/radare2/` never modified
  (only read for source, and its installed binary run with
  `LD_LIBRARY_PATH`).

## 5. Exact text for the coordinator to append to `docs/decisions.md`

> - `__func` vtable slots — the xref-truncation hypothesis is RULED OUT
>   by measurement (round 12). `axt` on the `0x1a3d368` slot addresses
>   (armeabi libcocos) is empty after `aa`, after `aa; aar`, after
>   `aa; aac; aar`, and after full `aaa`; `0x1a3d36c` occurs exactly once
>   in the file, in `.rel.dyn`, never as a pool value or code reference.
>   The reference's own `av` parses that vtable with all 9 slots, so
>   `r_anal_vtable_parse_at` does not truncate it. The slots are lost at
>   method registration instead: a reproduced
>   `aa; aac; aar; avrr; af @@ method.*` run sets no
>   `method.*showAsync*.virtual_*` flag anywhere, and `acl` after `avrr`
>   lists 470 classes with zero containing "showAsync", while the short
>   `__func___0__std::__ndk1::allocator___0___bool____` class is present.
>   On armeabi libcocos only 5 of our 338 only-ours virtual classes
>   appear in the reference at all (44 slots, the shared-slot-0
>   collision cases); the other 333 classes (2,205 slots) are never
>   registered by the reference. Do NOT build the data-xref graph for
>   this. Open: why `r_anal_rtti_recover_all` skips those vtables during
>   `avrr` while `avr` succeeds on the same bytes — next test is `av`
>   in the avrr-time session (search inclusion) and the
>   `r_anal_class_create` return for the long demangled name.
> - arm64 libcocos only-ref is 145 on the current tree, same as round 11
>   (the "145 → 191" rise does not reproduce; the 46 shadowed-start
>   victims are already inside the 145). No cheap recall win: the 66
>   `sym.plt.*` are the known `b`-target dead end, the gap≤16 group is
>   the merge tradeoff (1,488 only-ours for ~46), the 24 `case.*` come
>   from a single jump table, and a guarded `aap` prelude scan recovers
>   1 function (`0x240a8e0`) for 337 false positives (unguarded: 156,470
>   candidates for 53). No change made.

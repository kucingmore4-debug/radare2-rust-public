# Round 67 — analysis notes

## The +4 discriminator (non-landing, measured)

The arm64 libcocos only-ref includes three `fcn.*` starts at +4 after a
Thn-thunk address (`0x1a70cf8`, `0x1ad5200`, `0x1ad526c`): the reference
names the Thn-thunk address with the method name (`af @@ method.*`),
then `__fcn_exists` (name-keyed, `libr/anal/function.c:42`) rejects
the real-method address as a name collision, and `aap` creates the
+4 callee-saved-stp start as `fcn.*`. Our sweep never creates the +4
starts, so the fix is a MOVE (drop +0, add +4), not a flip inside
`drop_shadowed_functions`.

The af-name (plain vs synthetic/flag) IS the discriminator: rejected
members get the plain af-name colliding with their partner; kept
members have distinct af-names. But no computable proxy was found:

- Duplicate-method-key + flip-shape (`stp x29,x30,[sp,#-imm]!` at A,
  callee-saved `stp x19..x28` at A+4): 62 on arm64 libcocos, exactly 3
  are ref-flips, 59 are ref-keeps — over-fires 59x.
- Symbol size: 34 false positives, 0 false negatives.
- Tiny-thunk vs full body, partner Thn, BL callers, vtable-slot
  section, symbol attributes: no separation.
- The reference's own class lookup (`addr2klassmethod`) fails for
  some addresses and succeeds for structurally identical others
  (proven by flag-deletion experiments: deleting the
  `method.synthetic.` flag at `0x1a8644c` changes its af-name to
  `sym.`, deleting it at `0x1a70cf4` leaves the plain method name);
  the underlying cause of the lookup difference was not derived.

**Do not retry the +4 flip / name-collision drop without a new
discriminator idea.** Implementing an over-firing rule would regress
symdiff.

## Noreturn-call rule (landed)

Case: `0x23007d8: bl sym.imp.exit` (target `0x2416420`, noreturn),
`0x23007dc: stp x29, x30, [sp, -0x20]!`. Reference function
`fcn.023007b0` is 44 bytes ending exactly at the `bl`; ours was 144
bytes. Expected gain +1 on arm64 libcocos.

Two gaps fixed:

1. `noreturn_addrs` (`crates/anal/src/demangle.rs`) missed PLT stubs
   named `imp.exit`: `demangle("imp.exit")` returns None and
   `NORETURN` does not contain `"imp.exit"`. The comment at
   `crates/anal/src/lib.rs:2662` says the noreturn set is meant to
   hold "their PLT stubs for imports", so the fix strips a leading
   `imp.` prefix before matching. This also feeds
   `is_shadowed_start`, which now correctly treats `bl imp.exit` as
   non-fall-through.
2. `find_starts_short` (`crates/anal/src/lib.rs`) only treated
   `Ret`/`Jmp` as terminators. A call to a noreturn target is a
   terminator too: the Ret/Jmp+13 first-prologue scan and the
   strong-prologue-at-a-boundary rule now also fire after a noreturn
   call. The noreturn set is plumbed through
   `analyze_summary_with_calls` (new `noreturn` parameter) from
   `analyze_all` (`crates/core/src/core.rs`), which computes it once
   from the symbol table.

Blast-radius measurement (corrected prologue check — `ldp` is an
epilogue, not a `stp`; an earlier version of the check wrongly
counted `ldp x29,x30,[sp],#0x10` at `0x3a3f00` on arm64 libgame as a
site, which is a `b.eq` target inside a switch, not a new function):
arm64 libcocos 1,986 noreturn-call + strong-prologue sites, 1,985
already starts, exactly 1 new (`0x23007dc`); arm64 libgame 41 sites,
all already starts; armeabi 0 sites (AArch64 `bl` encoding only).
Zero over-fire.

**Measured result (round-67 `aaa; afl` vs round-66): symdiff 2581
→ 2579, all from arm64 libcocos (+2, 0 removed, 0 regressions).**
The two new functions are both reference functions:

- `0x23007dc` — the predicted one: `bl imp.exit` at `0x23007d8`,
  then `stp x29, x30, [sp, -0x20]!`. Added by the noreturn-call
  rule directly.
- `0x2117f0c` — a bonus: `bl imp.__stack_chk_fail` (noreturn) at
  `0x2117edc`, and the +13 first-prologue scan reaches the `sub sp,
  sp, #0x50` at `0x2117f0c` (12 instructions later, past three
  returning `bl`s). The reference lists it; it was one of the three
  orphan-region cases (`0x1cd6498`, `0x1fd856c`, `0x2117f0c`) whose
  mechanism was unresolved — this one is now explained by the
  noreturn rule, not by the `bl 0x240a108` after it (that call
  returns normally).

Side effect, also positive: the `imp.` fix makes the core's function
walk end extents at noreturn calls it previously walked past. On
arm64 libgame the address set is unchanged (0 added, 0 removed) but
three only-ours functions now have tighter extents ending at a
noreturn call: `sym.png_safe_error` 0xc4→0x84,
`sym.__cxa_bad_cast` 0xd8→0x34 (ends right after `bl imp.__cxa_throw`
at 0x3a37c0), `sym.__cxa_throw_bad_array_length` 0x34→0x3c.
These are not in the reference afl, so they do not move symdiff,
but the extents now match the reference's block-based semantics.
Armeabi is byte-identical to round 66 on both fixtures.

## Plain-stp + x29-setup (non-landing, measured)

`0x1cd6498` (`stp x29,x30,[sp,#0x10]` + `add x29,sp,#0x10`): flagging
it as a prologue is INSUFFICIENT — the sweep never reaches that
address (mid-stream after a returning `bl`, not a branch/call target,
not after a terminator). It needs orphan-region `aap` semantics (add
starts at prelude hits not covered by an existing function), which
our starts-based fat extents block. Same for `0x1fd856c` /
`0x2117f0c`. Documented, not just a flag change.

# Round 23 — `pdg`: wire the decompiler to the CLI

Date: 2026-12-05. HEAD at start `4503e11`, parity 243/558.

## What was done

`crates/ghidra` (package `r2ghidra`, 1,736 lines) already lifted
`AsmInsn` -> IR -> C-like pseudocode, but no crate depended on it
and no `pdg`/`pdc` command existed anywhere, so decompile did not
work from the CLI at all. This round wires it up:

- `crates/core` now depends on `r2ghidra` (workspace dep +
  `crates/core/Cargo.toml`).
- `Core::decompile_function(addr)` (`crates/core/src/core.rs`):
  finds the function containing the address (exact start, inside a
  known size, or inside a measured tight extent), maps the session
  arch to the lifter's `Arch` (x86-64 and AArch64 only), collects
  the function's instructions, lifts, and renders the pseudocode.
  Instruction collection: measured extents when present, recorded
  size when present, otherwise a bounded recursive-descent
  collection from the entry (follow direct branches, never calls;
  stop at returns, at the next function, or at 2048 insns / 64 KiB).
  Function names are sanitized to C identifiers
  (`fcn.00000000` -> `fcn_00000000`); operands are split on
  top-level commas so AArch64 `[sp, #-16]` stays one operand.
- `pdg [addr]` in `crates/shell` (`commands.rs` + `help.rs`):
  decompiles the function at the current offset, or the given
  address; `pdg @ addr` also works through the shell's tmpseek.
  `pdgj` emits `{"name", "addr", "code"}` JSON.
- Two lifter bugs found by the end-to-end checks and fixed in
  `crates/ghidra`:
  - if/else join missed when the then-side is a fall-through block:
    `Block::successors()` returns nothing for unterminated blocks,
    so `reachable_from` (used by `join_of`) never saw the join and
    the `ret` block rendered inside the then-branch. Fixed by
    adding the fall-through edge (next block in address order) in
    `reachable_from`. The old `decompile_if_else_x86` substring
    assertions passed despite the bug; the test now asserts the
    exact output.
  - AArch64 `ret` never returned a value when `x0` was only
    written (e.g. `add x0, x1, x2; ret` decompiled as `void`): the
    check only looked for x86 `result` in locals. Now arch-specific
    (`result` on x86-64, `a` on AArch64, local or parameter); the
    dead `is_ret_reg` helper was removed (clippy 0 warnings).
- `pdc` is deliberately NOT wired: the reference's `pdc` is a
  per-instruction pseudo-C transliteration (`rax = rdi // arg1`,
  `void` return, raw register names), not this structured
  decompiler. Wiring `pdc` to the lifter would mislabel its output.
  A true `pdc` needs per-instruction pseudo translation and is
  separate future work.

## Verification (live reference r2 6.2.7)

- **The stock reference binary has no `pdg` plugin.** `pdg` on
  the live reference prints `You need to install the plugin with
  r2pm -ci r2ghidra` (the `fallbackcmd.pdg` in `libr/core/core.c`).
  There is no live reference decompiler output to diff against;
  the comparison below is against what the real r2ghidra plugin
  would produce in structure (function signature, structured
  if/else, real return value), plus the reference's `pdc` output
  for style contrast.
- Small fixtures (hand-built bytes in `target/r23-pdg/`, same bytes
  inlined in the repo tests):
  - `add2` (`mov rax, rdi; add rax, rsi; ret`):
    `int64_t fcn_00000000(int64_t a, int64_t b) { return a + b; }`
  - `pick` (`cmp edi, 0; jle; mov eax, 1; jmp; mov eax, 2; ret`):
    exact if/else with `return result;` after the whole `if`.
    Reference `pdc` on the same bytes gives `void fcn.00000000
    (int64_t arg1) { v = edi - 0; if (edi > 0) { eax = 1 } else
    { eax = 2 } return }` — transliteration, loses the return value.
  - AArch64 `add x0, x0, x1; ret`: `return a + b;`.
- Real binary (`/bin/true`, `aaa` then `pdg`): works end-to-end,
  52 functions found; e.g. `fcn.00001a20` decompiles to a structured
  if/else with calls and a return. Honest limits visible there:
  RIP-relative `lea` renders as `v_rip + <off>` (no address
  folding), call targets are raw addresses (`0x1280(c, a)`, no
  symbol names), indirect jumps render as raw `jmp rax;`, empty
  branches print as `if (...) { } else { ... }`, callee-saved regs
  as `v_r12`/`v_r13`. No type recovery, alias analysis, or switch
  reconstruction — same limits as the lifter itself.
- Errors: `pdg` with no function at the offset errors (`no
  function at 0x0 (run af first)`); 32-bit ARM errors
  (`pdg: decompiler does not support arm yet`).

## Tests

- `r2ghidra`: 6 passed (was 5; new AArch64 distinct-regs test;
  if/else test now asserts exact output).
- `r2core`: 66 passed (was 58; 6 new `pdg_*` + 2 helper tests).
- `r2shell`: 15 passed (was 14; new `decompile_pdg` dispatch test
  incl. `pdgj` and the no-function error).
- Workspace gates verified by the coordinator at the final HEAD
  (see round-23 report).

## Parity

- `r2ghidra` added to `docs/parity.md` under a new "External
  plugins (not in the reference tree)" section, checked off. It is
  not one of the 5 `libr/core/p/` items and does not change the
  558 denominator: r2ghidra lives in its own repo
  (radareorg/r2ghidra) and the reference tree read that produced
  the 558 count never included it.

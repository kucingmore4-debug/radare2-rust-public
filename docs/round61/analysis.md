# Round 61 — xtensa arch parity + `.fini_array` naming

## Result

- Parity **341 -> 342/558**, arch **86 -> 87/90**. Remaining arch:
  arc, mips_gnu, x86_nz.
- Xtensa decode probe **1056308/1056308** vs reference 6.2.7
  (`docs/round61/diff_probe.py`): every 16-bit word, every
  (byte0, byte1) pair under 5 byte2 values, every (byte1, byte2)
  pair under 7 byte0 values, random 3-byte and 8-byte FLIX
  streams, truncated tails, both endians, non-zero bases.
- Differential symdiff **3,397 -> 3,396** (`.fini_array`
  `entry.fini0` recovered on armeabi libcocos; all other
  fixtures byte-identical to round 56).
- Benchmarks hold: 70.7x / 67.0x / 52.0x / 22.9x (round 60:
  69.8x / 66.3x / 51.9x / 22.6x), RSS flat.
- Gates: lib tests **507 passed** (505 + 2 new xtensa unit
  tests), `cargo fmt --check` clean, `cargo clippy --locked
  --workspace --all-targets -- -D warnings` clean.

## What landed

- `crates/arch/src/xtensa_gen.rs` (generated, 6,956 lines) +
  `docs/round61/gen_xtensa.py`: GNU xtensa-modules.c tables
  transpiled to Rust (see `docs/round61/parity.md` for counts).
- `crates/arch/src/xtensa.rs`: hand-written runtime —
  length rule, insn-buffer assembly with the byte-3 skip and the
  reference plugin's 4-byte read limit (FLIX word 1 always
  zero), format decode, per-slot decode + operand printing,
  FLIX `{...}` joining, 1-byte `invalid`, type fixups
  (Jmp/Call/Jcc/Ret/Trap) and branch targets.
- `crates/arch/src/{lib,arch,fallback}.rs`,
  `crates/core/src/disasm.rs`: `Arch::Xtensa` wired in.
- `crates/core/src/core.rs`: `name_init_array` now covers
  `.fini_array` (`entry.finiN`).

## What did not land (and why)

- No `b`-reached PLT seeding: every tested discriminator for
  the 66 `sym.plt.*` only-ref on arm64 libcocos is net negative
  (best: +2,311 only-ours for -66 only-ref). The rule needs
  walk-reachability (round-26 block-split claiming). Full
  investigation in `docs/round61/differential.md`.
- No AArch64 ICOD follow / `aaef` / vtable changes: same
  prerequisite as above.
- The pre-existing `r2crypto` manifest warning (unused `sha2`
  dependency, `crates/crypto/Cargo.toml:14`, untouched since
  70f0dc7) is left alone; it does not fail any gate.

## Files

- `docs/round61/{gen_xtensa.py,diff_probe.py,diff_afl.py,overlap.py,bench_aaa.py,parity.md,differential.md,benchmarks.md,analysis.md}`
- `target/round61/{afl/,overlap.json}` (fresh local `aaa; afl`
  + overlap vs the saved round-26 reference lists),
  `target/round61/xt.bin` (raw Xtensa bytes for the `pd` check),
  `target/scratch-bench61/` (benchmark fixture copies).

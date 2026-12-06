# Round 66 — differential analysis (ARC port; arm64 libcocos only-ref leads)

## Headline

**Parity 343/558 -> 344/558 (`arc` lands, probe 1005027/1005027).**
Differential unchanged at symdiff 2,581 (ARC is a new arch, no
analysis change). The arm64 libcocos only-ref leads were analyzed
(recon only, no rule landed — see §2).

## 1. ARC port — LANDED (parity +1)

See `docs/round66/parity.md` for the decoder details. The one
finding worth recording here is the bits-16 size rule: the
reference `rasm2 -d` size for ARCompact comes from the plugin's
`arcompact_op` analysis path, not from the disassembler — the
disassembler gives the mnemonic, `arcompact_op` overwrites the
size (2/4 by major opcode, 8 for limm fields and genops add
subopcodes 0x00/0x01/0x14/0x15/0x16, 6 for the 0x0e limm case, 8
for gp-relative add_s, 4 for nop_s; bails out below 8 remaining
bytes). The same pattern (decode size != disassembly size) is
worth checking when porting other GNU-based plugins.

## 2. arm64 libcocos only-ref 104 — recon only

Baseline (round 65): 66 `sym.plt`, 24 `case.*`, 11 `fcn.*`,
2 `sub.*`, 1 `try.*`.

- **24 `case.*`**: all belong to ONE switch at `0x21b413c`
  (starts with `br x10`; case targets `0x21b4264`–`0x21b4318`,
  dense tiny blocks). Recovering them needs jump-table following
  for arm64 `br` — a significant analysis feature, deferred.
- **11 `fcn.*` + 2 `sub.*`**: `0x1a70cf8`/`0x1ad5200`/`0x1ad526c`
  are `stp x20, x19, [sp, #0x10]` + `mov x29, sp` (plain stp, no
  `!`, no preceding `sub sp`); `0x1cd6498` is `stp x29, x30,
  [sp, #0x10]` + `add x29, sp, #0x10`; `0x1bb2994` starts with a
  `cbz` guard before the prologue; `0x1fd856c`/`0x2117f0c` are
  `sub sp` + delayed `stp x29, x30`; `0x23007dc` is a standard
  `stp...!` prologue missed for unknown reason (possibly inside
  another function's span); `0x2390f38` starts with `ldp` (no
  prologue); `0x1f8` decodes `invalid`; `0x1b5eb28` is a `ret`
  byte (reference off-by-one/quirk). `sub.malloc` at `0x21a17dc`
  and `sub.malloc_22b59e0` are `mul w8, w2, w1; sxtw x0, w8; b
  malloc-PLT` thunks. A "plain-stp + x29 setup" prologue rule
  could recover ~4 but must be measured for spurious additions
  first — not attempted this round (ARC took the round).
- **66 `sym.plt`**: the `aap` PLT `b`-seeding is DO-NOT-RETRY
  (net-negative three times, round 65); the `aap` phase needs the
  exact pre-`aap` set, which our phase-split approximation cannot
  reproduce. No new attempt this round.

## 3. Not attempted

- Plain-stp prologue rule (needs spurious-cost measurement).
- Jump-table following for the `0x21b413c` switch (big feature).
- `aap` PLT `b`-seeding (do-not-retry).

# Round 24 — parity

## Not done this round

No parity items landed in round 24; parity stays **244/558**.
The round was spent on the differential diagnosis
(`analysis.md`) and the benchmark fix (`benchmarks.md`),
which were the two blocking tracks.

## Carried over (in order)

1. `java` first: `arch_java`, `bin_java`, `asm_java`,
   `core_java` still open in `docs/parity.md` (lines 106,
   197, 337, 467).
2. Then `arch_wasm` / `asm_wasm` (lines 157/358; `bin_wasm`
   landed in round 21).

Counting warning (standing): raw
`grep -c "^\- \[x\]" docs/parity.md` returns 245 because the
r2ghidra line is checked off in a separate "External plugins
(not in the reference tree; not counted in the 558)" section —
count only the 558-scope lines; the header 244/558 is correct.

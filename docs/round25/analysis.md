# Round 25 — differential analysis

## Headline

- **Symdiff 3,635 → 3,481 (−154)**, all of it on the armeabi
  fixtures: armeabi libgame 569 → 435, armeabi libcocos 1,459 →
  1,439; arm64 libgame 246 and arm64 libcocos 1,361 unchanged.
- **Determinism FIXED**: `aaa;afl` on armeabi libcocos is now
  byte-identical across two runs (baseline: ~25 diff lines / ~20-line
  wobble run to run).
- **Hint divergence vs the reference after-`aa` map 17,880 → 13,822**:
  extra 16,543 → 9,195, missing 1,043 → 4,627 (with below-start
  following; without it: extra 9,146, missing 4,899, total 14,045).
- The three spurious ARM hints (`0x117391c`, `0x1173954`,
  `0x1173988`) are gone from our aa-hints; `(0x1173912, Thumb)` is
  still not written by our `aa` (it comes from the scan in the
  merged map, which our scan does write).
- Reference local `aaa;afl` counts (fresh runs this round): arm64
  libgame 9,323; arm64 libcocos 72,224; armeabi libgame 11,518;
  armeabi libcocos 60,119. Ours (new build): 9,512 / 73,296 /
  11,730 / 61,223.
- Commit `1cf92ed` (already pushed — see `docs/round25/ci.md` for
  the run results).

## What changed

### 1. Mid-walk ARM/Thumb hint consultation (`crates/anal/src/lib.rs`)

The faithful fix for the aac/sweep gap, deferred from round 24.
Our `arm_walk` never flipped mode mid-walk while the reference's
`r_anal_op` consults the live hint map at every address.

- New `HintMode`: a cached ranged lookup over the accumulated hint
  map (nearest hint at or before the address; a hint written by the
  current walk wins ties), with a fresh lookup only on block jumps,
  on crossing the next hint address, or after the walk writes a
  hint.
- `arm_walk` gained a `hints: Option<&BTreeMap<u64, bool>>`
  parameter; when present it flips disassembler/cursor mid-walk
  (a second handle is opened only then; the no-hints path keeps
  the round-19 single-handle fast path).
- New `arm_branch_hint_targets_with_hints(...)` (consultation +
  follows below-start jumps); the existing
  `arm_branch_hint_targets` / `arm_expand_calls_full` pass `None`
  and are unchanged.
- `Call` / `Jcc` / `Jmp` arms now use the current mode
  (`cur_thumb`) for mode computation, branch recording,
  literal-pool addresses, and self-hint recording.

### 2. Symbol-only `aa` seeds (`crates/core/src/core.rs`, `arm_aa_hints`)

Seeds are now ONLY what the reference's `aa` analyzes — the entry
first, then FUNC-type symbols in symbol-table order (first mode
wins for a repeated address) — with the accumulated map (seeds +
hints written by earlier walks, later write wins) consulted
mid-walk. The old worklist expansion to branch targets was
removed. `stop_at` is still the next seed by address.

### 3. Deterministic expansion (`crates/core/src/core.rs`)

- `expand_arm_calls_inner` sorts its worklist by address (it was
  built from a HashMap, random per process, and walk order decides
  each walk's `stop_at`).
- `arm_icod_follow` iterates walks in sorted address order when
  building containers and collecting new targets.

### 4. Below-start following kept

Setting `follow_below_start=true` in
`arm_branch_hint_targets_with_hints` recovered 272 missing hints
at +49 extra, with `afl` byte-identical on both armeabi fixtures
and no measurable slowdown (`aaa;afl` on libcocos ~10.1s). Kept —
it is faithful (the reference's `af` follows below-start jumps).

## How the reference actually behaves (verified this round)

- `r_anal_op` calls `archBits` at every address;
  `r_anal_hint_bits_at` is a ranged lookup — this justified the
  consultation design.
- Reference `aa` (`cmd_aa`, `libr/core/cmd_anal.inc.c:15557`)
  analyzes the entry, then every FUNC-type symbol in table order
  (`anal.symsort` defaults to 0, no sort), then main and entries —
  with `anal.calls` defaulting to false (`cconfig.c:4147`), so it
  NEVER walks into a call target. The old worklist expansion
  analyzed functions `aa` never touches (e.g. `0x11738c8` on
  armeabi libcocos, a `bl` target with no symbol).
- The thumb scan runs AFTER `aa` in `aaa` (`cmd_aaa`: `cmd_aa`
  first, then "Running plugin pre-analysis hooks" →
  `thumb_pre_analysis` → scan), so the scan's hints are NOT
  available during `aa`. The scan writes 1,142 hints on a fresh
  map on libcocos.
- The reference's own `af @ 0x11738c8` decodes the Thumb orphan
  region `0x1173912–0x11739dc` as ARM (352-byte function,
  `beq 0x117391c` etc.) — the misdecoding is not unique to our
  walk; `aa` simply never analyzes that address. The reference's
  `aa`-only hint map (captured live: `aa; afl; ahb*` on armeabi
  libcocos, 239,427 lines, 192,496 hint entries) is IDENTICAL to
  round 24's `ref-hints-afteraa.txt`, and contains
  `(0x1173912, Thumb)` but NOT the spurious `(0x117391c/0x1173954/
  0x1173988, ARM)` hints. The only direct branch to `0x1173912`
  in `.text` is a Thumb `B` at `0x11731ce` (found by byte-scan);
  some early symbol walk must write a Thumb hint in
  `(0x11730b0, 0x11731ce]` that a later walk overwrites as ARM.
- Reference `plugin_cs.c` hint rule: `BLX label` flips bits,
  `BL label` and `B`/`b.cc` write current bits, `CBZ`/`CBNZ` and
  `BLX reg` write no hint; `fcn.c:1635` writes the hint for every
  decoded op with `new_bits`.
- `anal.flagends` defaults true, `anal.flagbounds` false — the
  reference's walk ends at a non-entry `sym*` flag, which is what
  our `stop_at` = next seed approximates.

## Probe data

All under `target/r25probe/` (gitignored): `compare_hints.py`
(merged init+aa vs ref after-aa map), `symdiff.py` (address-set
symdiff vs reference afl); baselines `ours-<tag>.txt` (+ `.run2`
for libcocos), `new-<tag>.txt` (first fix build), `new2-<tag>.txt`
(symbol-only build), `new3-<tag>.txt` (below-start build,
current), `ref-<tag>.txt` (reference afl, all 4 fixtures),
`our-aahints-ccc.txt` / `our-aahints2-ccc.txt` /
`our-aahints3-ccc.txt` (aa-hint dumps at each stage),
`ref-aa-only-ccc.txt` + `.err` (reference `aa`-only probe).
Round-24 probe data reused from `target/r24probe/`.

## Open differential leads (not attempted this round)

- (c) `aaef` (43–46 `fcn.*`); (d) vtable `std::__func` offset;
  (e) aaa-order ICOD follow (`0x126aa8`, `0x264400` from round 22).
  Full round-24 analysis notes: `docs/round24/analysis.md`.
- Remaining gap: 4,627 missing hints (mostly functions `aa`
  never seeds — the reference's scan + `aaa` order effects — and
  the `(0x1173912, Thumb)` overwrite chain).
- Do NOT retry what is proven net-negative: the four round-20
  ICOD rules, ungated `aarr`, the lookahead stop, PLT blanket
  seeding (round 18), jump-absorption plt removal (round 23:
  3,641 → 5,086, reverted), changing the sweep's misalignment
  step (proven wrong round 24), the cheap post-filter (round 24:
  extra −30, missing +197, rejected).

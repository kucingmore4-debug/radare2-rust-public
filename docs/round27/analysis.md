# Round 27 — differential (local, partial)

No `aaa` code changed this round (wasm parity only), and per the
2026-12-05 14:35 WIB strategy reversal differential testing is
local-only now (see `docs/decisions.md`): no private-repo pushes,
no GitHub Differential. The last verified full headline remains
**114/120** (round 26, GitHub run 47489822993); no new full
120-case result is claimed this round.

Local partial check: fresh local `aaa; afl` on the four
libgame/libcocos fixtures vs the saved round-26 reference `afl`
lists — symdiff unchanged at **3,481** (246 / 435 / 1,361 /
1,439), exactly the round-26 numbers, confirming the wasm work
did not perturb analysis. Reference `aaa` on libUE4 was not run
locally (known timeout limitation).

Containment re-check on the saved lists: our function spans are
disjoint (the scan partitions), so only-ours functions are almost
never contained in another of our spans (0/217 libgame arm64,
6/1,216 libcocos arm64) while many true functions are contained
in reference spans — containment in our own output is not a
usable post-filter discriminator. The round-26 conclusion stands:
block-splitting claiming + AArch64 ICOD follow are prerequisites
for any walk pipeline; do not retry it without them.

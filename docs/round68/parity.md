# Round 68 — parity

No change: **344 / 558**. No code landed this round: every
candidate differential rule measured net-negative offline (see
`analysis.md`), and no new checklist item was probed to
completion.

The only open architecture is `x86_nz` (257/262; the remaining 5
misses are nzasm bugs deliberately not reproduced — see
`docs/parity.md`). Every other open item is a whole plugin
family (IO/debug/filesystem backends, assembler plugins for
other architectures, CLI tools) — no single-round probe was
available, so no parity item was attempted this round. The
next parity work remains a full new plugin port, not a
differential-rule fix.

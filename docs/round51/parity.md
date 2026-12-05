# Round 51 — parity: bin_dis/bin_pcap (314 -> 316/558)

Two binary formats, verified vs reference 6.2.7 with
`docs/round51/diff_probe.py` (**48/48**). Binary formats 69 -> 71/95
(raw checked lines 317 including the non-counted r2ghidra line).
Remaining arch: arc, mips_gnu, x86_nz, xtensa.

- **dis** (`libr/bin/p/bin_dis.c` + `arch/p/dis/dis.c`): OP-encoded
  header, XMAGIC or SMAGIC + signature skip, code/types/data/link
  sections (module name skipped), entry from `entry_pc`, arch dis,
  bits 32, big endian. Malformed instruction (opcode >= 175),
  type or link fails the load; short/bad files are not claimed.
- **pcap** (`libr/bin/p/bin_pcap.c` + `format/pcap/pcap.c`):
  LE/BE usec/nsec magics, header/frame/ethernet/IPv4/IPv6/TCP/UDP
  symbols, no sections/entries, truncated record fails the load.
  Stream reconstruction via shell `i:s`, `i:s <n>`, `i:s.`, `i:sp`,
  `i:sa`, `i:sb`, `i:n`, `i:p`, `i:?` (selection state on Core).
  Reference bintype is `v2.4` (rclass); ours reports `pcap`.
  `rabin2 -F dis|pcap` forcing also works.

# Round 54 — parity: bin_qnx/bin_fs/bin_io (320 -> 323/558)

Three binary formats, verified vs reference 6.2.7 with
`docs/round54/diff_probe.py` (**51/51**). Binary formats 75 -> 78/95
(raw checked lines 324 including the non-counted r2ghidra line).
Remaining arch: arc, mips_gnu, x86_nz, xtensa.

- **qnx** (`libr/bin/p/bin_qnx.c`): LMF record walk (6-byte
  records after the 48-byte header record, image-end record
  required), `LMF_LOAD`/`LMF_RESOURCE` sections with perm none,
  fixup relocations of kind 'f'/'F', entry vaddr = header
  code_offset with baddr = image_base, x86/64/little. Header
  fields, resources and the rw-end signature have no `BinFile`
  field and are not retained.
- **fs** (`libr/bin/p/bin_fs.c` + `fstypes` in `libr/fs/fs.c`):
  FAT boot-sector geometry first, then the filesystem magic
  table (tar/cpio/zip rows are AUTOZIP-gated and absent from
  the reference build, verified). The reference loop breaks
  when a 1024-byte read at a magic offset runs past EOF, so
  types after fossil need a file of at least 0x20400 bytes —
  a small squashfs image is not claimed, like the reference.
  Info-only, bits 32, no arch; the fs class is kept in
  `BinInfo.name`.
- **io** (`libr/bin/p/bin_io.c`): check always fails, so only
  `rabin2 -F io` loads it, and load always succeeds. Fixed
  arm/64/big-endian info, class from bytes at 0x100 (kept in
  `BinInfo.name`); sections/symbols/entries are empty without
  a live IO backend, like the reference under rabin2.
  `rabin2 -F qnx|fs` forcing also works and fails on a bad
  check, like the reference.

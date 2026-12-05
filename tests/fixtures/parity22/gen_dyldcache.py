#!/usr/bin/env python3
"""Generate a minimal dyld shared cache fixture for round-22 parity work.

No real dyldcache exists on the VM, so the file is assembled by hand
from the layout the reference `bin_dyldcache.c` reads:

- 152-byte cache header (magic "dyld_v1   arm64"), one mapping, one
  image, no accelerator info, no slide info, a small local-symbols
  area, and a 16-byte code signature at EOF (its end bounds the
  single subcache, like the reference `populate_cache_headers` loop
  expects).
- one mapping covering the whole file at VA 0x180000000, so every
  VA maps to VA - base as a file offset.
- one image, /usr/lib/libTest.dylib, whose address points at a
  minimal Mach-O64 laid out contiguously exactly like a standalone
  file (header + __TEXT with one __text section holding four arm64
  `ret` instructions + __LINKEDIT with one LC_SYMTAB symbol
  `_test_func`). The Mach-O's file offsets are Mach-O-relative, so
  the reference's `resolve_symbols_off` adjustment lands the symtab
  at its real cache offset.
- a local-symbols area with one extra symbol `_loc_func` at a
  different address (so it survives the reference's vaddr dedup
  against the Mach-O symbols).

Layout (file offsets):
  0x000 header (152 bytes, padded to 0x100)
  0x100 mapping table (1 x 32 bytes)
  0x120 images table (1 x 32 bytes)
  0x140 image path string
  0x200 Mach-O64 (0x160 bytes)
  0x400 local symbols area (63 bytes)
  0x440 code signature (16 bytes) -> EOF 0x450
"""
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
OUT = os.path.join(ROOT, "tests", "fixtures", "parity22")

BASE_VA = 0x180000000
MACHO_OFF = 0x200
MACHO_VA = BASE_VA + MACHO_OFF
TEXT_CODE_OFF = 0x120          # Mach-O-relative offset of the code
LINKEDIT_OFF = 0x140           # Mach-O-relative offset of __LINKEDIT
SYMTAB_OFF = 0x140             # Mach-O-relative offset of the nlist
STRTAB_OFF = 0x150             # Mach-O-relative offset of the strings
LOCSYM_OFF = 0x400
CODESIG_OFF = 0x440
FILE_SIZE = 0x450


def macho64():
    code = struct.pack("<4I", 0xD65F03C0, 0xD65F03C0, 0xD65F03C0, 0xD65F03C0)
    text_addr = MACHO_VA + TEXT_CODE_OFF
    linkedit_va = MACHO_VA + LINKEDIT_OFF
    # Header: magic, cputype arm64, cpusubtype, filetype dylib,
    # ncmds, sizeofcmds, flags, reserved.
    sizeofcmds = 152 + 72 + 24
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, 3, sizeofcmds, 0, 0)
    # LC_SEGMENT_64 __TEXT (cmdsize 72 + 1 section * 80 = 152).
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19, 152, b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        MACHO_VA, LINKEDIT_OFF, 0, LINKEDIT_OFF, 5, 5, 1, 0)
    sect_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        text_addr, 16, TEXT_CODE_OFF, 2, 0, 0, 0x80000400, 0, 0, 0)
    # LC_SEGMENT_64 __LINKEDIT (no sections).
    seg_linkedit = struct.pack(
        "<II16sQQQQIIII",
        0x19, 72, b"__LINKEDIT\x00\x00\x00\x00\x00\x00",
        linkedit_va, 0xC0, LINKEDIT_OFF, 0xC0, 1, 1, 0, 0)
    # LC_SYMTAB.
    symtab = struct.pack("<6I", 0x2, 24, SYMTAB_OFF, 1, STRTAB_OFF, 12)
    body = hdr + seg_text + sect_text + seg_linkedit + symtab
    assert len(body) == 0x118, hex(len(body))
    body += b"\x00" * (TEXT_CODE_OFF - len(body))
    body += code
    assert len(body) == TEXT_CODE_OFF + len(code), hex(len(body))
    body += b"\x00" * (LINKEDIT_OFF - len(body))
    assert len(body) == LINKEDIT_OFF, hex(len(body))
    # nlist_64: _test_func, N_SECT|N_EXT, sect 1, desc 0, value.
    body += struct.pack("<IBBHQ", 1, 0x0F, 1, 0, text_addr)
    assert len(body) == STRTAB_OFF, hex(len(body))
    body += b"\x00_test_func\x00"
    assert len(body) == 0x15C, hex(len(body))
    body += b"\x00" * (0x160 - len(body))
    return body


def locsym():
    # info (6 u32), one entry (3 u32), one nlist_64, strings.
    # Strings sit at info.stringsOffset from the local-symbols base.
    strings = b"\x00_loc_func\x00"
    info = struct.pack("<6I", 36, 1, 52, len(strings), 24, 1)
    entry = struct.pack("<3I", MACHO_OFF, 0, 1)
    nlist = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, MACHO_VA + 0x130)
    return info + entry + nlist + strings


def build():
    f = bytearray(FILE_SIZE)
    # Cache header (152 bytes used by the reference fread).
    magic = b"dyld_v1   arm64\x00"
    assert len(magic) == 16
    struct.pack_into("<16s", f, 0, magic)
    struct.pack_into("<4I", f, 16, 0x100, 1, 0x120, 1)
    struct.pack_into("<7Q", f, 32, BASE_VA, CODESIG_OFF, 16, 0, 0,
                     LOCSYM_OFF, 63)
    # uuid (16 zero bytes at 88), cacheType (8 at 104),
    # branchPoolsOffset/Count (4+4 at 112/116),
    # accelerateInfoAddr/Size (8+8 at 120/128),
    # imagesTextOffset/Count (8+8 at 136/144).
    # Mapping table at 0x100: address, size, fileOffset, maxProt, initProt.
    struct.pack_into("<QQQII", f, 0x100, BASE_VA, FILE_SIZE, 0, 7, 5)
    # Images table at 0x120: address, modTime, inode, pathFileOffset, pad.
    struct.pack_into("<QQQII", f, 0x120, MACHO_VA, 0, 0, 0x140, 0)
    # Image path at 0x140.
    path = b"/usr/lib/libTest.dylib\x00"
    f[0x140:0x140 + len(path)] = path
    # Mach-O64 at 0x200.
    m = macho64()
    f[MACHO_OFF:MACHO_OFF + len(m)] = m
    # Local symbols at 0x400.
    ls = locsym()
    f[LOCSYM_OFF:LOCSYM_OFF + len(ls)] = ls
    # Code signature: 16 dummy bytes at EOF.
    f[CODESIG_OFF:CODESIG_OFF + 16] = b"\x00" * 16
    return bytes(f)


def main():
    os.makedirs(OUT, exist_ok=True)
    raw = build()
    with open(os.path.join(OUT, "game.dyldcache"), "wb") as fh:
        fh.write(raw)
    print(f"game.dyldcache: {len(raw)} bytes")


if __name__ == "__main__":
    main()

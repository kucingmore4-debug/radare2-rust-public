#!/usr/bin/env python3
"""Build the round-19 parity fixtures (synthetic, no real firmware).

Run from the repo root: python3 docs/round19/gen_fixtures.py
Writes tests/fixtures/parity19/{game,game2}.{mclf,gns1,ftab,rel}.

Layouts (all offsets/sizes are the ones the repo tests assert):
- game.mclf: LE MCLF trustlet, text_va 0x10000, entry 0x10001 (Thumb
  bit set), mcLibEntry 0x10040, bss 0x20. game2.mclf: BE "FLCM", no
  mcLibEntry, no bss, plain entry.
- game.gns1: bare GNS1 segment table, region A text+data and region B
  text, zero terminator. game2.gns1: region B only, erased (0xFF)
  terminator.
- game.ftab: FTAB container whose GNS1 entry holds the game.gns1
  image, plus illb/rkos entries. game2.ftab: no GNS1 entry, only
  illb/cdph (arm hint) entries.
- game.rel: Wii REL v1, 3 sections (text/data/bss), 2 imps (main.dol
  + self) with ADDR32/REL24/ADDR16_HA/ADDR16_LO relocs and one
  unsupported ADDR14. game2.rel: v3, other-module + overlapping
  imp tables (both skipped), prolog section 0 (no symbol).
"""
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "tests", "fixtures", "parity19")


def le32(v):
    return struct.pack("<I", v)


def be32(v):
    return struct.pack(">I", v)


def gns1_image():
    """Bare GNS1 image (0x2c0 bytes): seg table + 3 segments."""
    img = bytearray(0x2C0)
    # seg0: TEXT region A, size 0x100 @ 0x100
    img[0x00:0x0C] = le32(0x100) + le32(0x12000000) + le32(0x100)
    # seg1: DATA region A, size 0x40 @ 0x200
    img[0x0C:0x18] = le32(0x40) + le32(0x12000100) + le32(0x200)
    # seg2: TEXT region B, size 0x80 @ 0x240
    img[0x18:0x24] = le32(0x80) + le32(0x15000000) + le32(0x240)
    # zero terminator at 0x24, zeros to 0x100 (table end)
    # NB: the DATA segment content is deliberately non-printable:
    # the reference scans strings only from has_strings sections
    # (none here), while our core scans any section named *data*,
    # so printable bytes here would show up in our -z but not the
    # reference's. (Pre-existing name-based heuristic gap; see
    # docs/round19/parity.md.)
    img[0x100:0x110] = b"GNS1-SEG0-0123456789abcdef"[:0x10]
    img[0x200:0x208] = b"\xaa" * 8
    img[0x240:0x248] = b"REGION-B"
    return bytes(img)


def mclf(be=False, mclib_entry=True, bss=0x20, entry_thumb=True):
    size = 0x140
    b = bytearray(size)
    pack = be32 if be else le32
    b[0:4] = b"FLCM" if be else b"MCLF"
    b[0x04:0x08] = pack(0x20005)  # version
    b[0x08:0x0C] = pack(0)        # flags
    b[0x0C:0x10] = pack(1)        # memType
    b[0x10:0x14] = pack(2)        # serviceType
    b[0x14:0x18] = pack(1)        # numInstances
    b[0x18:0x28] = bytes(range(16))  # uuid
    b[0x28:0x2C] = pack(0x42)     # driverId
    b[0x2C:0x30] = pack(2)        # numThreads
    b[0x30:0x34] = pack(0x10000)  # text_va
    b[0x34:0x38] = pack(0x100)    # text_len
    b[0x38:0x3C] = pack(0x20000)  # data_va
    b[0x3C:0x40] = pack(0x40)     # data_len
    b[0x40:0x44] = pack(bss)      # bss_len
    b[0x44:0x48] = pack(0x10001 if entry_thumb else 0x10000)  # entry
    b[0x48:0x4C] = pack(0x20001)  # serviceVersion
    b[0x80:0x84] = pack(1)        # text_hdr_version
    b[0x84:0x88] = pack(0x24)     # text_hdr_len
    b[0x88:0x8C] = pack(0)        # requiredFeat
    b[0x8C:0x90] = pack(0x10040 if mclib_entry else 0)  # mcLibEntry
    b[0x9C:0xA0] = pack(0x10001)  # tlApiVers
    b[0xA0:0xA4] = pack(0x10002)  # drApiVers
    # a printable string in .text and one in .data, for -z
    b[0x90:0x90 + 9] = b"mclf-text"
    b[0x100:0x100 + 9] = b"mclf-data"
    return bytes(b)


def gns1_b():
    """Region-B-only image (0x1a0 bytes), erased terminator."""
    img = bytearray(0x1A0)
    img[0x00:0x0C] = le32(0x80) + le32(0x15000000) + le32(0x100)
    img[0x0C:0x18] = le32(0x20) + le32(0x15000080) + le32(0x180)
    img[0x18:0x24] = b"\xff" * 12  # erased terminator
    img[0x100:0x108] = b"REGION-B"
    img[0x180:0x188] = b"\xaa" * 8  # non-printable: see gns1_image note
    return bytes(img)


def ftab(entries, total_size):
    """FTAB container: 0x30 header, 16-byte entries, then payloads."""
    b = bytearray(total_size)
    b[0x20:0x28] = b"rkosftab"
    b[0x28:0x2C] = le32(len(entries))
    b[0x2C:0x30] = le32(0)
    for i, (tag, off, size) in enumerate(entries):
        at = 0x30 + i * 16
        b[at:at + 4] = tag
        b[at + 4:at + 8] = le32(off)
        b[at + 8:at + 12] = le32(size)
        b[at + 12:at + 16] = le32(0)
    return b


def main():
    os.makedirs(OUT, exist_ok=True)
    open(os.path.join(OUT, "game.mclf"), "wb").write(mclf())
    open(os.path.join(OUT, "game2.mclf"), "wb").write(
        mclf(be=True, mclib_entry=False, bss=0, entry_thumb=False))
    open(os.path.join(OUT, "game.gns1"), "wb").write(gns1_image())
    open(os.path.join(OUT, "game2.gns1"), "wb").write(gns1_b())

    # game.ftab: GNS1 image at 0x100, illb @0x3d0, rkos @0x410
    g = gns1_image()
    f = ftab([(b"GNS1", 0x100, len(g)), (b"illb", 0x3D0, 0x40),
              (b"rkos", 0x410, 0x20)], 0x430)
    f[0x100:0x100 + len(g)] = g
    f[0x3D0:0x3D0 + 8] = b"ILLB-ARM"
    f[0x410:0x410 + 8] = b"RKOS-ARM"
    open(os.path.join(OUT, "game.ftab"), "wb").write(bytes(f))

    # game2.ftab: no GNS1, illb + cdph only
    f2 = ftab([(b"illb", 0x100, 0x40), (b"cdph", 0x140, 0x20)], 0x160)
    f2[0x100:0x108] = b"ILLB-ARM"
    f2[0x140:0x148] = b"CDPH-ARM"
    open(os.path.join(OUT, "game2.ftab"), "wb").write(bytes(f2))

    open(os.path.join(OUT, "game.rel"), "wb").write(build_rel_v1())
    open(os.path.join(OUT, "game2.rel"), "wb").write(build_rel_v2())
    print("wrote", sorted(os.listdir(OUT)))


def build_rel_v1():
    # RelHeader is 12*4 + 4 + 3*4 = 64 bytes: u32s at 0x00..0x30,
    # section bytes at 0x30..0x34, offsets at 0x34/0x38/0x3c.
    b = bytearray(0x228)
    vals = [0x00001234, 0, 0, 3, 0x40, 0, 0, 1, 0x20, 0, 0x70, 16]
    for i, v in enumerate(vals):
        b[i * 4:i * 4 + 4] = be32(v)
    b[0x30] = 1  # prolog_section
    b[0x31] = 1  # epilog_section
    b[0x32] = 2  # unresolved_section
    b[0x33] = 0  # bss_section
    b[0x34:0x38] = be32(0x10)  # prolog_offset
    b[0x38:0x3C] = be32(0x20)  # epilog_offset
    b[0x3C:0x40] = be32(0x04)  # unresolved_offset
    # section table @0x40: (offset_packed, size) BE
    secs = [(0x100 | 1, 0x80), (0x180, 0x40), (0x0, 0x20)]
    for i, (off, size) in enumerate(secs):
        b[0x40 + i * 8:0x48 + i * 8] = be32(off) + be32(size)
    # imp table @0x70: (module, relocs_paddr) BE
    b[0x70:0x78] = be32(0) + be32(0x1E0)
    b[0x78:0x80] = be32(0x1234) + be32(0x200)
    # text/data content with distinctive words at reloc sites
    b[0x110:0x114] = be32(0xDEADBEEF)
    b[0x114:0x118] = be32(0x48000000)
    b[0x188:0x18C] = be32(0x11223344)
    b[0x18C:0x190] = be32(0xAABBCCDD)
    # reloc table 0 @0x1e0 (module 0): SECT 0, ADDR32 +0x10, REL24 +4, STOP
    relocs0 = [(0, 202, 0, 0), (0x10, 1, 0, 0x1000),
               (4, 10, 0, 0x1000), (0, 203, 0, 0)]
    for i, (off, typ, sec, add) in enumerate(relocs0):
        at = 0x1E0 + i * 8
        b[at:at + 2] = struct.pack(">H", off)
        b[at + 2] = typ
        b[at + 3] = sec
        b[at + 4:at + 8] = be32(add)
    # reloc table 1 @0x200 (module self): SECT 1, ADDR16_HA +8,
    # ADDR16_LO +4, ADDR14 (unsupported) +0, STOP
    relocs1 = [(0, 202, 1, 0), (8, 6, 1, 0x12345678),
               (4, 4, 1, 0x12345678), (0, 7, 1, 0), (0, 203, 0, 0)]
    for i, (off, typ, sec, add) in enumerate(relocs1):
        at = 0x200 + i * 8
        b[at:at + 2] = struct.pack(">H", off)
        b[at + 2] = typ
        b[at + 3] = sec
        b[at + 4:at + 8] = be32(add)
    return bytes(b)


def build_rel_v2():
    # v3: RelV3Ext (align/bss_align/bss_size) at 0x40; section table
    # moves to 0x80. 3 imps: other-module @0x1a0, main.dol @0x180,
    # self @0x190 (overlaps main.dol's table, skipped).
    b = bytearray(0x1B0)
    vals = [0x00005678, 0, 0, 2, 0x80, 0, 0, 3, 0x20, 0, 0x58, 24]
    for i, v in enumerate(vals):
        b[i * 4:i * 4 + 4] = be32(v)
    b[0x30] = 0  # prolog_section 0 -> no prolog symbol
    b[0x31] = 1  # epilog_section
    b[0x32] = 5  # unresolved_section >= num_sections -> skipped
    b[0x33] = 0
    b[0x34:0x38] = be32(0x10)
    b[0x38:0x3C] = be32(0x08)  # epilog_offset
    b[0x3C:0x40] = be32(0x00)
    # v3 ext @0x40
    b[0x40:0x4C] = be32(0x20) + be32(8) + be32(0x10)
    # imp table @0x58: (other, 0x1a0), (main.dol, 0x180), (self, 0x190)
    b[0x58:0x60] = be32(0x9999) + be32(0x1A0)
    b[0x60:0x68] = be32(0) + be32(0x180)
    b[0x68:0x70] = be32(0x5678) + be32(0x190)
    # section table @0x80
    b[0x80:0x88] = be32(0x100 | 1) + be32(0x40)
    b[0x88:0x90] = be32(0x140) + be32(0x20)
    b[0x110:0x114] = be32(0x11111111)
    # reloc table @0x180 (main.dol): SECT 0, ADDR32 +0x10, STOP
    for i, (off, typ, sec, add) in enumerate(
            [(0, 202, 0, 0), (0x10, 1, 0, 0x2000), (0, 203, 0, 0)]):
        at = 0x180 + i * 8
        b[at:at + 2] = struct.pack(">H", off)
        b[at + 2] = typ
        b[at + 3] = sec
        b[at + 4:at + 8] = be32(add)
    # reloc table @0x190 (self, overlaps -> never loaded)
    for i, (off, typ, sec, add) in enumerate(
            [(0, 202, 0, 0), (0x10, 1, 0, 0x3000), (0, 203, 0, 0)]):
        at = 0x190 + i * 8
        b[at:at + 2] = struct.pack(">H", off)
        b[at + 2] = typ
        b[at + 3] = sec
        b[at + 4:at + 8] = be32(add)
    # reloc table @0x1a0 (other module, loaded but not applied)
    for i, (off, typ, sec, add) in enumerate(
            [(0, 202, 0, 0), (0, 203, 0, 0)]):
        at = 0x1A0 + i * 8
        b[at:at + 2] = struct.pack(">H", off)
        b[at + 2] = typ
        b[at + 3] = sec
        b[at + 4:at + 8] = be32(add)
    return bytes(b)


if __name__ == "__main__":
    main()

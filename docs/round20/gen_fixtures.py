#!/usr/bin/env python3
"""Generate synthetic OMF fixtures for round-20 parity work.

OMF record layout: [type u8][size u16 LE][content size-1 bytes][checksum u8];
the checksum makes the sum of all size+3 record bytes == 0 (mod 256).
Record parsing follows libr/bin/format/omf/omf.c (r_bin_internal_omf_load).

game.omf: 16-bit, THEADR + LNAMES + 2x SEGDEF + 2x LEDATA + 2x PUBDEF
  + MODEND. Segment CODE (16 bytes of code, _start at 0, helper at 4),
  DATA (8 bytes, gvar at 2).
game2.omf: 32-bit (SEGDEF32/PUBDEF32/LEDATA32), LHEADR first record,
  no _start (no entry), a 2-byte name index (256 -> "no_name" section),
  a 2-byte segment index in LEDATA, and a PUBDEF with a zero group/seg
  (frame field present).
"""
import os

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "tests", "fixtures", "parity20")


def record(rtype, content):
    size = len(content) + 1
    body = bytes([rtype]) + size.to_bytes(2, "little") + content
    cksum = (-sum(body)) & 0xFF
    return body + bytes([cksum])


def pstr(s):
    b = s.encode()
    return bytes([len(b)]) + b


def theadr(name):
    return record(0x80, pstr(name))


def lheadr(name):
    return record(0x82, pstr(name))


def lnames(names):
    return record(0x96, b"".join(pstr(n) for n in names))


def segdef(attr, size, name_idx, class_idx, overlay_idx=0, bits32=False):
    if bits32:
        content = bytes([attr]) + size.to_bytes(4, "little")
    else:
        content = bytes([attr]) + size.to_bytes(2, "little")
    content += idx(name_idx) + idx(class_idx) + idx(overlay_idx)
    return record(0x99 if bits32 else 0x98, content)


def ledata(seg_idx, offset, data, bits32=False, idx2=False):
    if idx2:
        content = bytes([0x80, seg_idx & 0xFF])
    else:
        content = bytes([seg_idx])
    if bits32:
        content += offset.to_bytes(4, "little")
    else:
        content += offset.to_bytes(2, "little")
    content += data
    return record(0xA1 if bits32 else 0xA0, content)


def idx(i):
    # OMF index: 1 byte, or 2 bytes when >= 0x80.
    if i < 0x80:
        return bytes([i])
    return bytes([0x80 | (i >> 8), i & 0xFF])


def pubdef(grp, seg, syms, bits32=False):
    content = idx(grp) + idx(seg)
    if grp == 0 and seg == 0:
        content += b"\x00\x00"  # frame
    for name, off in syms:
        content += pstr(name)
        if bits32:
            content += off.to_bytes(4, "little")
        else:
            content += off.to_bytes(2, "little")
        content += b"\x00"  # type index
    return record(0x91 if bits32 else 0x90, content)


def modend():
    return record(0x8A, b"\x01")


def game_omf():
    code = bytes([0x90] * 4 + [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]
                 + [0x90] * 6)  # 16 bytes
    data = bytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
    out = b""
    out += theadr("GAME")
    out += lnames(["CODE", "DATA", "CONST"])
    # attr 0x64: para-aligned (A=3), combine public (C=1)
    out += segdef(0x64, 0x10, 1, 2)
    out += segdef(0x64, 0x08, 2, 2)
    out += ledata(1, 0, code)
    out += ledata(2, 0, data)
    out += pubdef(0, 1, [("_start", 0), ("helper", 4)])
    out += pubdef(0, 2, [("gvar", 2)])
    out += modend()
    return out


def game2_omf():
    code = bytes([0x55, 0x89, 0xE5, 0x5D, 0xC3] + [0xCC] * 11)  # 16 bytes
    out = b""
    out += lheadr("GAME2")
    out += lnames(["TEXT32", "DATA32"])
    # attr 0x65: para-aligned, combine public, use32 (P=1)
    out += segdef(0x65, 0x10, 1, 2, bits32=True)
    # name index 256 (2-byte form) -> no lname: "no_name_1"
    out += segdef(0x65, 0x04, 256, 2, bits32=True)
    out += ledata(1, 0, code, bits32=True, idx2=True)
    # LEDATA for segment 2: its SEGDEF name index is 256 (2-byte form),
    # out of range of the LNAMES table, so the section is "no_name_1".
    out += ledata(2, 0, b"\xDE\xAD\xBE\xEF", bits32=True)
    # PUBDEF with group 0 / seg 0: frame field present, symbols dropped
    # (seg_idx 0 means no segment, so paddr/vaddr are 0 and the reference
    # still lists the names).
    out += pubdef(0, 0, [("orphan", 0)], bits32=True)
    out += pubdef(0, 1, [("func32", 8)], bits32=True)
    out += modend()
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, data in [("game.omf", game_omf()), ("game2.omf", game2_omf()),
                       ("game.le", game_le(is_le=False)),
                       ("game2.le", game_le(is_le=True)),
                       ("game3.le", game3_le()),
                       ("game.pef", game_pef())]:
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(data)
        print(f"{path}: {len(data)} bytes")


# ---------------------------------------------------------------- LE ---

def le_header(fields):
    # 176-byte LE/LX image header: magic[2], border, worder, level u32,
    # cpu u16, os u16, then 41 u32s (ver .. stacksize).
    order = ["level", "cpu", "os", "ver", "mflags", "mpages", "startobj",
             "eip", "stackobj", "esp", "pagesize", "pageshift", "fixupsize",
             "fixupsum", "ldrsize", "ldrsum", "objtab", "objcnt", "objmap",
             "itermap", "rsrctab", "rsrccnt", "restab", "enttab", "dirtab",
             "dircnt", "fpagetab", "frectab", "impmod", "impmodcnt",
             "impproc", "pagesum", "datapage", "preload", "nrestab",
             "cbnrestab", "nressum", "autodata", "debuginfo", "debuglen",
             "instpreload", "instdemand", "heapsize", "stacksize"]
    out = bytearray()
    out += fields["magic"]
    out += bytes([fields.get("border", 0), fields.get("worder", 0)])
    out += fields["level"].to_bytes(4, "little")
    out += fields["cpu"].to_bytes(2, "little")
    out += fields["os"].to_bytes(2, "little")
    for key in order[3:]:
        out += fields.get(key, 0).to_bytes(4, "little")
    assert len(out) == 176, len(out)
    return bytes(out)


def game_le(is_le):
    """LX (is_le=False) or LE (is_le=True) with 3 objects.

    obj1: code, 2 pages (legal + iterated), base 0x1000, 32-bit.
    obj2: data, 1 legal page, base 0x2000, 16-bit.
    obj3: no pages (whole-object section), base 0x3000.
    Resident symbols start/helper/hole (+ dropped noord/far);
    non-resident ext1; imports ExitProcess/GetProcAddress;
    fixups: INTERNAL, IMPORTNAME, IMPORTORD, source-list, chain,
    INTERNALENTRY.
    """
    magic = b"LE" if is_le else b"LX"
    pagesize = 0x100
    page_entry_size = 4 if is_le else 8
    # Layout (absolute offsets, headerOff 0).
    objtab = 176
    objmap = objtab + 3 * 24
    restab = objmap + 3 * page_entry_size
    res_names = b"".join([
        # The module name carries a zero ordinal, like every other
        # resident-name entry (the loader reads name + u16 ordinal
        # uniformly and drops ordinal 0).
        pstr("GAME") + (0).to_bytes(2, "little"),
        pstr("start") + (1).to_bytes(2, "little"),
        pstr("helper") + (2).to_bytes(2, "little"),
        pstr("hole") + (3).to_bytes(2, "little"),
        pstr("noord") + (0).to_bytes(2, "little"),
        pstr("far") + (99).to_bytes(2, "little"),
    ])
    enttab = restab + len(res_names)
    # Entry bundles: ENTRY32 x2 (obj1), UNUSED x1, ENTRY16 x1 (obj2), end.
    ent = b""
    ent += bytes([2, 3]) + (1).to_bytes(2, "little")
    ent += bytes([0x01]) + (0x10).to_bytes(4, "little")
    ent += bytes([0x00]) + (0x40).to_bytes(4, "little")
    ent += bytes([1, 0])  # UNUSED bundle: 2 bytes only
    ent += bytes([1, 1]) + (2).to_bytes(2, "little")
    ent += bytes([0x01]) + (0x08).to_bytes(2, "little")
    ent += b"\x00\x00\x00\x00"  # terminator bundle (count 0)
    impmod = enttab + len(ent)
    impmod_names = pstr("KERNEL")
    impproc = impmod + len(impmod_names)
    # impproc: leading NUL, ExitProcess, GetProcAddress, trailing NUL.
    # "GetProcAddress" starts at impproc+13 (nameoff for IMPORTNAME).
    impproc_names = b"\x00" + pstr("ExitProcess") + pstr("GetProcAddress") + b"\x00"
    fpagetab = impproc + len(impproc_names)
    # Fixup records (page 0 only).
    rec_a = bytes([0x07, 0x10]) + (0x20).to_bytes(2, "little") + bytes([1]) + (0x1234).to_bytes(4, "little")
    rec_b = bytes([0x05, 0x42]) + (0x30).to_bytes(2, "little") + (1).to_bytes(2, "little") + (13).to_bytes(2, "little")
    rec_c = bytes([0x07, 0x81]) + (0x40).to_bytes(2, "little") + bytes([1, 7])
    rec_d = bytes([0x25, 0x00, 2, 2]) + (0x50).to_bytes(2, "little") + (0x60).to_bytes(2, "little") + (0x70).to_bytes(2, "little")
    rec_e = bytes([0x07, 0x18]) + (0x80).to_bytes(2, "little") + bytes([1]) + (0).to_bytes(4, "little")
    rec_f = bytes([0x07, 0x03]) + (0xA0).to_bytes(2, "little") + bytes([2])
    records = rec_a + rec_b + rec_c + rec_d + rec_e + rec_f
    frectab = fpagetab + 3 * 8
    datapage = frectab + len(records)
    itermap = datapage + 0x280
    nrestab = itermap + 0x100
    nres = pstr("ext1") + (4).to_bytes(2, "little")

    # Object table: virtual_size, reloc_base, flags, page_tbl_idx,
    # page_tbl_entries, reserved.
    def obj(vsize, base, flags, idx, entries):
        return (vsize.to_bytes(4, "little") + base.to_bytes(4, "little")
                + flags.to_bytes(4, "little") + idx.to_bytes(4, "little")
                + entries.to_bytes(4, "little") + (0).to_bytes(4, "little"))
    # O_READABLE=1, O_WRITABLE=2, O_EXECUTABLE=4, O_BIG_BIT=0x2000.
    objs = obj(0x200, 0x1000, 0x2005, 1, 2)
    objs += obj(0x80, 0x2000, 0x3, 3, 1)
    objs += obj(0x40, 0x3000, 0x1, 4, 0)
    # Object page table.
    if is_le:
        # u32 BE: (offset << 8) | flags.
        def page_be(offset, flags):
            return ((offset << 8) | flags).to_bytes(4, "big")
        pages = page_be(1, 0) + page_be(0, 1) + page_be(3, 0)
    else:
        def page_lx(offset, size, flags):
            return (offset.to_bytes(4, "little") + size.to_bytes(2, "little")
                    + flags.to_bytes(2, "little"))
        pages = page_lx(0, 0x100, 0) + page_lx(0, 0x100, 1) + page_lx(0x200, 0x80, 0)
    # Fixup page table: (first, last) record offsets per page.
    fpt = (0).to_bytes(4, "little") + len(records).to_bytes(4, "little")
    fpt += len(records).to_bytes(4, "little") * 2
    fpt += len(records).to_bytes(4, "little") * 2
    # Page 0 data: NOPs + chain fixupinfo words at 0x80/0x90.
    p0 = bytearray([0x90] * 0x100)
    p0[0x80:0x84] = (0x09000000).to_bytes(4, "little")
    p0[0x90:0x94] = (0xFFF00010).to_bytes(4, "little")
    p2 = bytes([0x11] * 0x80)
    pagedata = bytes(p0) + bytes(0x100) + p2  # 0x280 bytes, page2 at +0x200
    # Iterated data: the (count, size) pairs must exactly fill the
    # page's data extent (entry.size on LX, pagesize on LE), or the
    # pair walk fails. Pairs: (2, 0x40) of 0xCC, (1, 0x30) of 0xDD,
    # (1, 0x84) of 0xEE padding: 4+0x40 + 4+0x30 + 4+0x84 = 0x100.
    itdata = (2).to_bytes(2, "little") + (0x40).to_bytes(2, "little") + bytes([0xCC]) * 0x40
    itdata += (1).to_bytes(2, "little") + (0x30).to_bytes(2, "little") + bytes([0xDD]) * 0x30
    itdata += (1).to_bytes(2, "little") + (0x84).to_bytes(2, "little") + bytes([0xEE]) * 0x84
    assert len(itdata) == 0x100

    hdr = le_header({
        "magic": magic, "level": 0, "cpu": 2, "os": 1, "ver": 0,
        "mflags": 0, "mpages": 3, "startobj": 1, "eip": 0x10,
        "stackobj": 2, "esp": 0x200, "pagesize": pagesize,
        "pageshift": 0x80 if is_le else 0,
        "fixupsize": (frectab - fpagetab) + len(records),
        "objtab": objtab, "objcnt": 3, "objmap": objmap,
        "itermap": itermap, "restab": restab, "enttab": enttab,
        "fpagetab": fpagetab, "frectab": frectab,
        "impmod": impmod, "impmodcnt": 1, "impproc": impproc,
        "datapage": datapage, "nrestab": nrestab,
        "cbnrestab": len(nres),
    })
    out = hdr + objs + pages + res_names + ent + impmod_names
    out += impproc_names + fpt + records + pagedata + itdata + nres
    assert len(out) == nrestab + len(nres), (len(out), nrestab + len(nres))
    return out


def game3_le():
    """MZ-wrapped LX: the LE image starts at 0x80. The datapage,
    itermap and nrestab header fields are file-relative (absolute),
    so they are bumped by 0x80; every other table offset is
    header-relative and stays as built."""
    body = bytearray(game_le(is_le=False))
    for off in (76, 128, 136):  # itermap, datapage, nrestab
        v = int.from_bytes(body[off:off + 4], "little") + 0x80
        body[off:off + 4] = v.to_bytes(4, "little")
    stub = bytearray(0x80)
    stub[0:2] = b"MZ"
    stub[0x3C:0x40] = (0x80).to_bytes(4, "little")
    return bytes(stub) + bytes(body)


def be16(v):
    return v.to_bytes(2, "big")


def be32(v):
    return v.to_bytes(4, "big")


def game_pef():
    """PEF (Preferred Executable Format, "Joy!peff", PowerPC).

    Layout follows libr/bin/p/bin_pef.c:
    - header (40 bytes, big-endian): magic, "pwpc", versions,
      sectionCount 4, instSectionCount 1.
    - 4 section headers (28 bytes each): code (kind 0), data (kind 1),
      pidata (kind 2, packed with the pidata opcode stream), loader
      (kind 4).
    - code bytes (0x40, "HelloPEF" string inside), data bytes (0x20),
      pidata packed bytes, loader section (176 bytes): main/init/fini
      pointers, 1 imported library (CarbonLib) with 2 symbols
      (MyFunc code, MyData weak data), export hash table (power 0)
      with 2 exports (ExportFunc in code, ExportData in data), a
      reloc table with 1 reloc section, and a 5-instruction reloc
      program (CDIS/DTIS/CODE/DATA/SYMB) producing 4 relocs.
    """
    # --- loader section content ---
    strings = b"CarbonLib\0MyFunc\0MyData\0ExportFunc\0ExportData\0"
    # offsets inside the strings blob
    s_carbon = 0
    s_myfunc = 10
    s_mydata = 17
    s_expfunc = 24
    s_expdata = 35
    loader_strings_off = 56 + 24 + 8 + 12  # libs + imports + reloc table
    export_hash_off = loader_strings_off + len(strings)  # 146
    str_len_table = export_hash_off + 4  # power 0 -> 4-byte hash table
    export_table = str_len_table + 8  # 2 exports x 4-byte name lengths
    reloc_instr_off = export_table + 20  # 2 exports x 10 bytes
    reloc_instrs = bytes([
        0x62, 0x00,  # CDIS: codeA = 0
        0x64, 0x01,  # DTIS: dataA = 1
        0x40, 0x01,  # CODE: 2 relocs to section 0
        0x42, 0x00,  # DATA: 1 reloc to section 1
        0x60, 0x00,  # SYMB: 1 reloc to import 0
    ])
    loader = b""
    loader += be32(0) + be32(0x10)  # main: section 0, offset 0x10
    loader += be32(0) + be32(0x20)  # init: section 0, offset 0x20
    loader += be32(1) + be32(0x08)  # fini: section 1, offset 0x08
    loader += be32(1)  # importedLibraryCount
    loader += be32(2)  # totalImportedSymbolCount
    loader += be32(1)  # relocSecCount
    loader += be32(reloc_instr_off)  # relocInstrOffset
    loader += be32(loader_strings_off)  # loaderStringsOffset
    loader += be32(export_hash_off)  # exportHashOffset
    loader += be32(0)  # exportHashTablePower
    loader += be32(2)  # exportedSymbolCount
    assert len(loader) == 56
    # imported library record (24 bytes): name ptr, oldDef, oldImp,
    # libSymCount, firstSym, reserved
    loader += be32(s_carbon) + be32(0) + be32(0) + be32(2) + be32(0) + be32(0)
    # import symbol table (4 bytes each): kind byte + 24-bit name ptr
    loader += bytes([0x00]) + (s_myfunc).to_bytes(3, "big")  # MyFunc, code
    loader += bytes([0x81]) + (s_mydata).to_bytes(3, "big")  # MyData, weak data
    assert len(loader) == 88
    # reloc table (12 bytes): section u16, reserved u16, instCount, firstInst
    loader += be16(0) + be16(0) + be32(5) + be32(0)
    assert len(loader) == loader_strings_off
    loader += strings
    assert len(loader) == export_hash_off
    loader += b"\0\0\0\0"  # hash table (power 0)
    # name lengths: one u16 per export at a 4-byte stride.
    loader += be16(len("ExportFunc")) + b"\0\0"
    loader += be16(len("ExportData")) + b"\0\0"
    assert len(loader) == export_table
    # export table (10 bytes each): kind + 24-bit name ptr, addr, index
    loader += bytes([0x00]) + s_expfunc.to_bytes(3, "big") + be32(0x30) + be16(0)
    loader += bytes([0x01]) + s_expdata.to_bytes(3, "big") + be32(0x10) + be16(1)
    assert len(loader) == reloc_instr_off
    loader += reloc_instrs
    assert len(loader) == 188

    # --- pidata packed stream: copy 0x30 bytes verbatim ---
    # opcode 1 (copy), arg 0 -> extended count 0x30, then the bytes.
    pidata_plain = bytes(range(0x30))
    pidata_packed = bytes([0x20, 0x30]) + pidata_plain

    # --- section contents ---
    code = bytearray(0x40)
    code[0:8] = b"HelloPEF"
    data = bytes([0xAA] * 0x20)

    # --- file layout ---
    nsec = 4
    hdr = b"Joy!peff" + b"pwpc" + be32(1) + be32(0) + be32(0) + be32(0) \
        + be32(0) + be16(nsec) + be16(1) + be32(0)
    assert len(hdr) == 40
    sec_hdrs_off = 40
    code_off = sec_hdrs_off + 28 * nsec
    data_off = code_off + len(code)
    pidata_off = data_off + len(data)
    loader_off = pidata_off + len(pidata_packed)

    def sec_hdr(def_addr, total, unpack, disk, off, kind, share, align):
        return be32(0) + be32(def_addr) + be32(total) + be32(unpack) \
            + be32(disk) + be32(off) + bytes([kind, share, align, 0])

    out = bytearray(hdr)
    out += sec_hdr(0, 0x40, 0, 0x40, code_off, 0, 1, 2)
    out += sec_hdr(0, 0x20, 0, 0x20, data_off, 1, 1, 2)
    out += sec_hdr(0, 0x30, 0x30, len(pidata_packed), pidata_off, 2, 1, 2)
    out += sec_hdr(0, 0, 0, len(loader), loader_off, 4, 1, 2)
    assert len(out) == code_off
    out += code
    out += data
    out += pidata_packed
    out += loader
    assert len(out) == loader_off + len(loader)
    return bytes(out)


if __name__ == "__main__":
    main()

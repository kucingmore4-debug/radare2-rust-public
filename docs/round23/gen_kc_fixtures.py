#!/usr/bin/env python3
"""Generate the round-23 xnu_kernelcache fixtures in tests/fixtures/parity23/.

Both are minimal arm64 Mach-O 64 files the reference's
bin_xnu_kernelcache plugin claims (see docs/round23/parity.md):

- kc_fileset.bin: filetype MH_FILESET, four segments (__TEXT with
  __text, __PRELINK_INFO/__info with an empty plist, __PRELINK_TEXT
  /__text, __PRELINK_DATA/__data), __LINKEDIT with an LC_SYMTAB
  (_start in __text, _kernel_sym in __PRELINK_TEXT), and an
  LC_UNIXTHREAD whose PC is the __text vaddr. The reference opens
  it as kernelcache (bintype ios, class kernelcache) but reports no
  entry: pa2va_exec (0x2ffffe000) is above the entry (0x100000000).
- kc_prelink.bin: same layout, but MH_EXECUTE with MH_PIE, a
  negative __TEXT vmaddr (-0x100000000) and a unixthread PC in the
  kernel range (0xfffffff007000000), so the prelink check passes
  (unixthread + negative vaddr + all three prelink sections) and
  the entry IS reported (paddr = entry - pa2va_exec). Its section
  vaddrs all undecorate onto the kernel base (0xffffffff00000000).
"""
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "tests", "fixtures", "parity23")
CPU_ARM64 = 0x0100000C
MH_EXECUTE = 0x2
MH_FILESET = 0xC
MH_PIE = 0x200000


def seg64(name, vmaddr, vmsize, fileoff, filesize, nsects=0, maxprot=7, initprot=5, flags=0):
    return struct.pack(
        "<II16sQQQQiiII", 0x19, 72 + nsects * 80, name.encode().ljust(16, b"\0"),
        vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags)


def sect64(sectname, segname, addr, size, offset, align=2, reloff=0, nreloc=0, flags=0):
    return struct.pack(
        "<16s16sQQIIIIIIII", sectname.encode().ljust(16, b"\0"),
        segname.encode().ljust(16, b"\0"), addr, size, offset, align, reloff, nreloc,
        flags, 0, 0, 0)


def build(path, filetype, text_vmaddr, pc):
    text = b"\x20\x00\x80\xd2\xc0\x03\x5f\xd6"  # mov x0, #1; ret
    info = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b'<plist version="1.0">\n<dict>\n</dict>\n</plist>\n')
    strtab = b"\0_start\0_kernel_sym\0"
    nlist = (struct.pack("<IBBHQ", 1, 0x0F, 1, 0, pc)
             + struct.pack("<IBBHQ", 8, 0x0F, 3, 0, 0x300000000))
    symoff = 0x4000
    stroff = symoff + len(nlist)
    state = [0] * 68
    state[64] = pc & 0xFFFFFFFF
    state[65] = (pc >> 32) & 0xFFFFFFFF
    ut = struct.pack("<II", 6, 68) + struct.pack("<68I", *state)
    unixthread = struct.pack("<II", 0x5, 8 + len(ut)) + ut
    symtab = struct.pack("<IIIIII", 0x2, 24, symoff, 2, stroff, len(strtab))
    s_text = sect64("__text", "__TEXT", text_vmaddr, len(text), 0x800)
    s_info = sect64("__info", "__PRELINK_INFO", 0x200000000, len(info), 0x1000)
    s_ptext = sect64("__text", "__PRELINK_TEXT", 0x300000000, len(text), 0x2000)
    s_pdata = sect64("__data", "__PRELINK_DATA", 0x400000000, 8, 0x3000)
    cmds = [
        seg64("__TEXT", text_vmaddr, 0x1000, 0, 0x1000, nsects=1) + s_text,
        seg64("__PRELINK_INFO", 0x200000000, 0x1000, 0x1000, 0x1000, nsects=1) + s_info,
        seg64("__PRELINK_TEXT", 0x300000000, 0x1000, 0x2000, 0x1000, nsects=1) + s_ptext,
        seg64("__PRELINK_DATA", 0x400000000, 0x1000, 0x3000, 0x1000, nsects=1) + s_pdata,
        seg64("__LINKEDIT", 0x500000000, 0x1000, 0x4000, 0x34, nsects=0),
        symtab,
        unixthread,
    ]
    sc = sum(len(c) for c in cmds)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, CPU_ARM64, 0, filetype,
                      len(cmds), sc, MH_PIE, 0)
    data = bytearray(hdr + b"".join(cmds))

    def pad_to(off):
        data.extend(b"\0" * (off - len(data)))

    pad_to(0x800)
    data += text
    pad_to(0x1000)
    data += info
    pad_to(0x2000)
    data += text
    pad_to(0x3000)
    data += b"\0" * 8
    pad_to(0x4000)
    data += nlist + strtab
    with open(path, "wb") as f:
        f.write(bytes(data))
    print(path, len(data))


def build_noprelink(path):
    """A fileset cache WITHOUT the prelink sections: the reference's
    check passes but its load fails ("Cannot open file") and no
    other plugin claims it, so ours errors too (see
    from_kernelcache)."""
    text = b"\x20\x00\x80\xd2\xc0\x03\x5f\xd6"  # mov x0, #1; ret
    s_text = sect64("__text", "__TEXT", 0x100000000, len(text), 0x100)
    cmds = [seg64("__TEXT", 0x100000000, 0x1000, 0, 0x108, nsects=1) + s_text]
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, CPU_ARM64, 0, MH_FILESET,
                      len(cmds), sum(len(c) for c in cmds), MH_PIE, 0)
    data = hdr + b"".join(cmds)
    data += b"\0" * (0x100 - len(data)) + text
    with open(path, "wb") as f:
        f.write(data)
    print(path, len(data))


def main():
    os.makedirs(OUT, exist_ok=True)
    build(os.path.join(OUT, "kc_fileset.bin"), MH_FILESET, 0x100000000, 0x100000000)
    build(os.path.join(OUT, "kc_prelink.bin"), MH_EXECUTE,
          (1 << 64) - 0x100000000, 0xFFFFFFF007000000)
    build_noprelink(os.path.join(OUT, "kc_noprelink.bin"))


if __name__ == "__main__":
    main()

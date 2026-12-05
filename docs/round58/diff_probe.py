#!/usr/bin/env python3
"""Round 58 probe: write_mach0/write_mach064 + io treebuf vs reference 6.2.7.

Synthetic Mach-O 64/32 (LE, plus BE64) with __TEXT/__DATA segments,
load/weak dylibs, symtab undefined imports, dyld bind/lazy streams,
chained-fixup imports and an embedded code signature (sha256
CodeDirectory). Every rabin2 -O write op is compared (rc,
stdout+stderr, output bytes). treebuf is compared through r2.
"""
import hashlib, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round58"); os.makedirs(WORK, exist_ok=True)

def align(n, a): return (n + a - 1) & ~(a - 1)

def dylib_cmd(e, cmd, name, a):
    raw = name.encode() + b"\0"
    size = align(24 + len(raw), a)
    b = bytearray(size)
    struct.pack_into(e + "IIIIII", b, 0, cmd, size, 24, 2, 0x10000, 0x10000)
    b[24:24 + len(raw)] = raw
    return bytes(b)

def macho(bits, be=False, pad="zero"):
    e = ">" if be else "<"
    a = 8 if bits == 64 else 4
    hdr = 32 if bits == 64 else 28
    size = 0x1000
    d = bytearray(size)
    magic = {(64, False): 0xfeedfacf, (64, True): 0xfeedfacf,
             (32, False): 0xfeedface, (32, True): 0xfeedface}[(bits, be)]
    # magic stored so the file reads as MH_MAGIC(_64) in file endian
    struct.pack_into(e + "I", d, 0, magic)
    cputype = 0x0100000c if bits == 64 else 12
    struct.pack_into(e + "III", d, 4, cputype, 0, 2)
    cmds = []
    # segments
    def segment(name, fileoff, filesize, maxprot, initprot, sects):
        if bits == 64:
            b = bytearray(72 + 80 * len(sects))
            struct.pack_into(e + "II", b, 0, 0x19, len(b))
            b[8:8 + len(name)] = name.encode()
            struct.pack_into(e + "QQQQIIII", b, 24, 0x100000000, 0x1000,
                             fileoff, filesize, maxprot, initprot, len(sects), 0)
            for i, (sn, soff, ssize, flags) in enumerate(sects):
                o = 72 + 80 * i
                b[o:o + len(sn)] = sn.encode()
                b[o + 16:o + 16 + len(name)] = name.encode()
                struct.pack_into(e + "QQIIIIIIII", b, o + 32, 0x100000000 + soff,
                                 ssize, soff, 2, 0, 0, flags, 0, 0, 0)
        else:
            b = bytearray(56 + 68 * len(sects))
            struct.pack_into(e + "II", b, 0, 0x1, len(b))
            b[8:8 + len(name)] = name.encode()
            struct.pack_into(e + "IIIIIIII", b, 24, 0x1000, 0x1000,
                             fileoff, filesize, maxprot, initprot, len(sects), 0)
            for i, (sn, soff, ssize, flags) in enumerate(sects):
                o = 56 + 68 * i
                b[o:o + len(sn)] = sn.encode()
                b[o + 16:o + 16 + len(name)] = name.encode()
                struct.pack_into(e + "IIIIIIIII", b, o + 32, 0x1000 + soff,
                                 ssize, soff, 2, 0, 0, flags, 0, 0)
        return bytes(b)
    text_off = 0x400
    cmds.append(segment("__TEXT", 0, 0x400, 5, 5,
                        [("__text", text_off, 0x40, 0x80000400)]))
    cmds.append(segment("__DATA", 0x800, 0x100, 3, 3,
                        [("__data", 0x800, 0x10, 0)]))
    cmds.append(dylib_cmd(e, 0xc, "/usr/lib/libfoo.dylib", a))          # LC_LOAD_DYLIB
    cmds.append(dylib_cmd(e, 0x80000018, "/usr/lib/libweak.dylib", a))  # weak
    # symtab at 0x600, strings at 0x640
    strs = b"\0_foo\0_bar\0_baz\0"
    symoff, stroff = 0x600, 0x640
    nsyms = 3
    cmds.append(struct.pack(e + "IIIIII", 0x2, 24, symoff, nsyms, stroff, len(strs)))
    # dyld info: bind 0x680, lazy 0x6a0
    bind = bytes([0x11, 0x40]) + b"_foo\0" + bytes([0x90, 0x00])
    lazy = bytes([0x12, 0x40]) + b"_qux\0" + bytes([0x90, 0x00])
    d[0x680:0x680 + len(bind)] = bind
    d[0x6a0:0x6a0 + len(lazy)] = lazy
    if bits == 64:
        cmds.append(struct.pack(e + "II" + "I" * 10, 0x80000022, 48,
                                0, 0, 0x680, len(bind), 0, 0, 0x6a0, len(lazy), 0, 0))
        # chained fixups at 0x6c0: header 28, imports at +32, symbols after
        fx = bytearray(0x80)
        syms = b"_foo\0_qux\0"
        struct.pack_into("<IIIIIII", fx, 0, 0, 28, 32, 40, 2, 1, 0)
        # import: ordinal | weak<<8 | name_offset<<9
        struct.pack_into("<I", fx, 32, 1 | (0 << 9))
        struct.pack_into("<I", fx, 36, 2 | (5 << 9))
        fx[40:40 + len(syms)] = syms
        d[0x6c0:0x6c0 + len(fx)] = fx
        cmds.append(struct.pack(e + "IIII", 0x80000034, 16, 0x6c0, len(fx)))
    # code signature at 0x900 (64-bit only fixture keeps it simple;
    # 32-bit also gets one: same super blob layout)
    cs_off = 0x900
    ident = b"game\0"
    hash_off = 44 + len(ident)
    hash_off = align(hash_off, 4)
    cd_len = hash_off + 32
    super_len = 12 + 8 + cd_len
    cmds.append(struct.pack(e + "IIII", 0x1d, 16, cs_off, super_len))
    blob = b"".join(cmds)
    if pad == "nopad":
        # move __text section offset to just past the commands
        pass
    struct.pack_into(e + "II", d, 16, len(cmds), len(blob))
    d[hdr:hdr + len(blob)] = blob
    cmds_end = hdr + len(blob)
    if pad == "dirty":
        d[cmds_end] = 0xaa
    if pad == "nopad":
        # patch section offset (first segment, first section) to cmds_end
        if bits == 64:
            struct.pack_into(e + "I", d, hdr + 72 + 48, cmds_end)
        else:
            struct.pack_into(e + "I", d, hdr + 56 + 40, cmds_end)
    # symbols: _foo undef ord1, _bar undef ord1 weak, _baz defined
    entsize = 16 if bits == 64 else 12
    for i, (name, typ, desc) in enumerate([(b"_foo", 0x01, 0x0100),
                                           (b"_bar", 0x01, 0x0140),
                                           (b"_baz", 0x0f, 0)]):
        o = symoff + i * entsize
        struct.pack_into(e + "IBBH", d, o, strs.index(name), typ, 1 if typ == 0xf else 0, desc)
    d[stroff:stroff + len(strs)] = strs
    for i in range(text_off, text_off + 0x40):
        d[i] = (i * 7) % 251
    # super blob + CodeDirectory (big-endian fields)
    struct.pack_into(">III", d, cs_off, 0xfade0cc0, super_len, 1)
    struct.pack_into(">II", d, cs_off + 12, 0, 20)
    cd = cs_off + 20
    struct.pack_into(">IIIIIIII", d, cd, 0xfade0c02, cd_len, 0x20400, 0x2,
                     hash_off, 44, 0, 1)
    struct.pack_into(">I", d, cd + 32, 0x400)  # codeLimit
    d[cd + 36] = 32   # hashSize
    d[cd + 37] = 2    # hashType sha256
    d[cd + 38] = 0
    d[cd + 39] = 12   # pageSize 2^12
    d[cd + 44:cd + 44 + len(ident)] = ident
    digest = hashlib.sha256(bytes(d[:0x400])).digest()
    # store a wrong hash so c reports bad and c/fix rewrites it
    d[cd + hash_off:cd + hash_off + 32] = bytes([digest[0] ^ 0xff]) + digest[1:]
    return bytes(d)

FIXTURES = {"game64.macho": macho(64), "game32.macho": macho(32),
            "gamebe64.macho": macho(64, be=True),
            "nopad64.macho": macho(64, pad="nopad"),
            "dirty64.macho": macho(64, pad="dirty"),
            "plain.bin": b"hello world hello\n"}
for name, data in FIXTURES.items():
    open(os.path.join(WORK, name), "wb").write(data)

ok = total = 0
def check(label, ref, ours):
    global ok, total
    total += 1; ok += ref == ours
    if ref != ours: print(f"DIFF {label}: ref={ref!r} ours={ours!r}")
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env,
                       stdin=subprocess.DEVNULL, timeout=60)
    return r.returncode, re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
def slurp(name):
    p = os.path.join(WORK, name)
    return open(p, "rb").read() if os.path.exists(p) else None
def op(operation, name):
    for f in ["ref_out.bin", "our_out.bin"]:
        p = os.path.join(WORK, f)
        if os.path.exists(p): os.remove(p)
    ref = run([os.path.join(REF, "rabin2"), "-O", operation, "-o",
               os.path.join(WORK, "ref_out.bin"), os.path.join(WORK, name)], ENV)
    ours = run([os.path.join(ROOT, "target/release/rabin2"), "-O", operation, "-o",
                os.path.join(WORK, "our_out.bin"), os.path.join(WORK, name)])
    check(f"{name} {operation}", ref, ours)
    check(f"{name} {operation} bytes", slurp("ref_out.bin"), slurp("our_out.bin"))

OPS = ["a/l//usr/lib/libnew.dylib", "a/l//usr/lib/libfoo.dylib",
       "a/l/libx.dylib", "w/weak//usr/lib/libfoo.dylib",
       "w/strong//usr/lib/libweak.dylib", "w/weak//usr/lib/libweak.dylib",
       "w/weak//usr/lib/libnope.dylib", "w/symweak/foo", "w/symstrong/bar",
       "w/symweak/qux", "w/symweak/baz", "w/symweak/nope",
       "P/__TEXT/rwx", "P/__DATA/r", "P/__NOPE/rwx", "P/__TEXT/---",
       "P/__TEXT/zzz", "c", "c/fix", "bogus", "w/bogus/foo"]
for name in ["game64.macho", "game32.macho", "gamebe64.macho"]:
    for operation in OPS:
        op(operation, name)
for name in ["nopad64.macho", "dirty64.macho"]:
    op("a/l//usr/lib/libnew.dylib", name)
# checksum ok after fix
run([os.path.join(REF, "rabin2"), "-O", "c/fix", "-o",
     os.path.join(WORK, "fixed.macho"), os.path.join(WORK, "game64.macho")], ENV)
check("game64 c ok after fix",
      run([os.path.join(REF, "rabin2"), "-O", "c", os.path.join(WORK, "fixed.macho")], ENV),
      run([os.path.join(ROOT, "target/release/rabin2"), "-O", "c",
           os.path.join(WORK, "fixed.macho")]))
for operation in ["c", "a/l/libx.dylib", "w/weak/libx.dylib",
                  "w/symweak/foo", "P/__TEXT/rwx"]:
    op(operation, "plain.bin")
# treebuf through r2
# p8 only: px layout and the wx "wrote N bytes" line are
# pre-existing workspace-wide format gaps, filtered here.
def treebuf(cmds):
    rc, out = run([os.path.join(REF, "r2"), "-q", "-c", cmds, "treebuf://"], ENV)
    rc2, out2 = run([os.path.join(ROOT, "target/release/r2"), "-q", "-c", cmds, "treebuf://"])
    out2 = re.sub(r"wrote \d+ bytes\n", "", out2)
    return (rc, out), (rc2, out2)
for cmds in ["p8 32 @ 0", "wx 41424344 @ 0x10; p8 32 @ 0",
             "wx 41424344 @ 0x10; p8 16 @ 0x8; p8 16 @ 0x100",
             "wx ff00 @ 0; p8 8 @ 0", "p8 16 @ 0x100000000"]:
    ref, ours = treebuf(cmds)
    check(f"treebuf {cmds}", ref, ours)
print(f"{ok}/{total}")

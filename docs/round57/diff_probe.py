#!/usr/bin/env python3
"""Round 57 probe: write_elf/write_elf64 + ldr_linux vs reference 6.2.7.

Synthetic ELF32/ELF64 (LE, plus BE64 for the endian-aware paths)
with PT_LOAD/PT_DYNAMIC/PT_GNU_STACK, .text/.dynsym/.dynstr/
.dynamic/.got/.rel(a).plt/.bss/.shstrtab, DT_NEEDED/RPATH/
RUNPATH/CHECKSUM and undefined global+weak imports. Every
rabin2 -O write op is compared (rc, stdout+stderr, output bytes).
ldr.linux has no CLI surface; it is covered by the xtr unit test.
"""
import os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round57"); os.makedirs(WORK, exist_ok=True)

def elf(bits, be=False):
    e = ">" if be else "<"
    base = 0 if bits == 64 else 0x10000
    word = 8 if bits == 64 else 4
    ehsize = 64 if bits == 64 else 52
    phsize = 56 if bits == 64 else 32
    shsize = 64 if bits == 64 else 40
    dynsize = 16 if bits == 64 else 8
    symsize = 24 if bits == 64 else 16
    relsize = (24 if bits == 64 else 12)  # rela64 / rel32 entries below
    phnum = 3
    text_off, text_size = 0x200, 0x40
    dynsym_off = 0x240
    dynstr = b"\0libfoo.so\0/tmp/rpath\0/opt/run\0foo\0bar\0baz\0"
    dynstr_off = dynsym_off + 4 * symsize
    dynamic_off = dynstr_off + len(dynstr)
    dynamic_off = (dynamic_off + 7) & ~7
    ndyn = 10
    got_off = dynamic_off + ndyn * dynsize
    rel_off = got_off + 0x10
    shstr = b"\0.text\0.dynsym\0.dynstr\0.dynamic\0.got\0" + \
        (b".rela.plt\0" if bits == 64 else b".rel.plt\0") + b".bss\0.shstrtab\0"
    shstr_off = rel_off + 2 * relsize
    shoff = (shstr_off + len(shstr) + 7) & ~7
    shnum = 9
    size = shoff + shnum * shsize
    d = bytearray(size)
    d[0:4] = b"\x7fELF"; d[4] = 2 if bits == 64 else 1; d[5] = 2 if be else 1; d[6] = 1
    def pack(off, fmt, *v): struct.pack_into(e + fmt, d, off, *v)
    W = "Q" if bits == 64 else "I"
    pack(16, "HHI", 3, 0x3e if bits == 64 else 0x28, 1)
    pack(24, W, base + 0x300)                    # e_entry (past .text)
    pack(24 + word, W, ehsize)                   # e_phoff
    pack(24 + 2 * word, W, shoff)                # e_shoff
    pack(24 + 3 * word, "IHHHHHH", 0, ehsize, phsize, phnum, shsize, shnum, 8)
    def phdr(i, ptype, flags, off, vaddr, filesz, memsz, align):
        o = ehsize + i * phsize
        if bits == 64:
            pack(o, "IIQQQQQQ", ptype, flags, off, vaddr, vaddr, filesz, memsz, align)
        else:
            pack(o, "IIIIIIII", ptype, off, vaddr, vaddr, filesz, memsz, flags, align)
    phdr(0, 1, 5, 0, base, size, size, 0x1000)                       # LOAD0
    phdr(1, 2, 6, dynamic_off, base + dynamic_off,
         ndyn * dynsize, ndyn * dynsize, word)                       # DYNAMIC
    phdr(2, 0x6474e551, 6, 0, 0, 0, 0, 0x10)                        # GNU_STACK
    for i in range(text_off, text_off + text_size):
        d[i] = (i * 7) % 251
    def sym(i, name, info, shndx, value):
        o = dynsym_off + i * symsize
        if bits == 64:
            pack(o, "IBBHQQ", name, info, 0, shndx, value, 0)
        else:
            pack(o, "IIIBBH", name, value, 0, info, 0, shndx)
    sym(1, dynstr.index(b"foo"), 0x12, 0, 0)          # GLOBAL FUNC undef
    sym(2, dynstr.index(b"bar"), 0x22, 0, 0)          # WEAK FUNC undef
    sym(3, dynstr.index(b"baz"), 0x12, 1, base + text_off)
    d[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    dyn = [(1, 1), (15, dynstr.index(b"/tmp/rpath")),
           (29, dynstr.index(b"/opt/run")), (5, base + dynstr_off),
           (10, len(dynstr)), (6, base + dynsym_off), (11, symsize),
           (0x6ffffdf8, 0x1234), (14, 1), (0, 0)]
    for i, (tag, val) in enumerate(dyn):
        o = dynamic_off + i * dynsize
        if bits == 64: pack(o, "qQ", tag if tag < 2**63 else tag - 2**64, val)
        else: pack(o, "iI", tag if tag < 2**31 else tag - 2**32, val)
    for i in range(got_off, got_off + 0x10):
        d[i] = 0xaa
    # rel(a).plt: one entry into .got past .text, one before it
    for i, target in enumerate([got_off + 8, text_off]):
        o = rel_off + i * relsize
        if bits == 64: pack(o, "QQq", base + target, 0x100000007, 0)
        else: pack(o, "II", base + target, 0x107)
    d[shstr_off:shstr_off + len(shstr)] = shstr
    names = [b"", b".text", b".dynsym", b".dynstr", b".dynamic", b".got",
             b".rela.plt" if bits == 64 else b".rel.plt", b".bss", b".shstrtab"]
    secs = [(0, 0, 0, 0, 0, 0, 0),
            (1, 0x6, base + text_off, text_off, text_size, 0, 0),
            (11, 0x2, base + dynsym_off, dynsym_off, 4 * symsize, 3, 1),
            (3, 0x2, base + dynstr_off, dynstr_off, len(dynstr), 0, 0),
            (6, 0x3, base + dynamic_off, dynamic_off, ndyn * dynsize, 3, 0),
            (1, 0x3, base + got_off, got_off, 0x10, 0, 0),
            (4 if bits == 64 else 9, 0x2, base + rel_off, rel_off, 2 * relsize, 2, 5),
            (8, 0x3, base + size, size, 0x40, 0, 0),
            (3, 0, 0, shstr_off, len(shstr), 0, 0)]
    for i, (typ, flags, addr, off, sz, link, info) in enumerate(secs):
        o = shoff + i * shsize
        name = shstr.index(names[i]) if names[i] else 0
        if bits == 64:
            pack(o, "IIQQQQIIQQ", name, typ, flags, addr, off, sz, link, info,
                 word, symsize if typ == 11 else dynsize if typ == 6 else 0)
        else:
            pack(o, "IIIIIIIIII", name, typ, flags, addr, off, sz, link, info,
                 word, symsize if typ == 11 else dynsize if typ == 6 else 0)
    return bytes(d)

FIXTURES = {"game64.elf": elf(64), "game32.elf": elf(32),
            "gamebe64.elf": elf(64, be=True),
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
def op(label, operation, name):
    for f in ["ref_out.bin", "our_out.bin"]:
        p = os.path.join(WORK, f)
        if os.path.exists(p): os.remove(p)
    ref = run([os.path.join(REF, "rabin2"), "-O", operation, "-o",
               os.path.join(WORK, "ref_out.bin"), os.path.join(WORK, name)], ENV)
    ours = run([os.path.join(ROOT, "target/release/rabin2"), "-O", operation, "-o",
                os.path.join(WORK, "our_out.bin"), os.path.join(WORK, name)])
    check(f"{name} {label}", ref, ours)
    check(f"{name} {label} bytes", slurp("ref_out.bin"), slurp("our_out.bin"))

OPS = ["e/0x401000", "r/.text/0x80", "r/.bss/0x100", "r/.text/0x10",
       "r/.nope/16", "r/.text/0", "r/.text/0x40", "R", "a/l/libnew.so", "a/l/libfoo.so",
       "a/l//usr/lib/libx.so", "w/symweak/foo", "w/symstrong/bar",
       "w/symweak/nope", "w/symweak/baz", "w/weak/libfoo.so",
       "p/.text/rw", "p/.text/---", "p/.text/7", "p/.nope/rwx",
       "p/.text/zzz", "P/LOAD0/rwx", "P/GNU_STACK/rw", "P/DYNAMIC/r",
       "P/NOPE/rwx", "c", "c/fix", "bogus", "e", "r/.text", "a/x/lib.so"]
for name in ["game64.elf", "game32.elf"]:
    for operation in OPS:
        op(operation, operation, name)
# checksum ok after fix (both bits): fix with ref, verify with both
for name in ["game64.elf", "game32.elf"]:
    run([os.path.join(REF, "rabin2"), "-O", "c/fix", "-o",
         os.path.join(WORK, "fixed.elf"), os.path.join(WORK, name)], ENV)
    ref = run([os.path.join(REF, "rabin2"), "-O", "c",
               os.path.join(WORK, "fixed.elf")], ENV)
    ours = run([os.path.join(ROOT, "target/release/rabin2"), "-O", "c",
                os.path.join(WORK, "fixed.elf")])
    check(f"{name} c ok after fix", ref, ours)
# big-endian: endian-aware ops work, perms/resize reject cross-endian
for operation in ["p/.text/rw", "P/LOAD0/rwx", "r/.text/0x80", "e/0x401000",
                  "c", "c/fix", "a/l/libnew.so", "w/symweak/foo", "R"]:
    op(operation, operation, "gamebe64.elf")
# non-ELF file
for operation in ["c", "c/fix", "e", "e/0x1000", "R", "p/.text/rwx",
                  "P/LOAD0/rwx", "r/.text/16", "a/l/libx.so",
                  "w/symweak/foo", "w/weak/libx.so", "bogus"]:
    op(operation, operation, "plain.bin")
check("help", run([os.path.join(REF, "rabin2"), "-O", "help",
                   os.path.join(WORK, "plain.bin")], ENV),
      run([os.path.join(ROOT, "target/release/rabin2"), "-O", "help",
           os.path.join(WORK, "plain.bin")]))
print(f"{ok}/{total}")

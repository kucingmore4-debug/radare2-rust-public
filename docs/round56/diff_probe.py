#!/usr/bin/env python3
"""Round 56 probe: xtr_dyldcache + write_pe/write_pe64 vs reference 6.2.7.

xtr.dyldcache check always fails in the reference (force/`dsc://`
message, cannot open), so its CLI surface is that refusal;
extraction itself is covered by the xtr unit tests. write_pe /
write_pe64 are CLI-visible through `rabin2 -O p/...` (section
permissions) and `-O c[/fix]` (checksum), compared byte-for-byte
on synthetic PE32/PE64 fixtures.
"""
import os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round56"); os.makedirs(WORK, exist_ok=True)

def pe(bits, checksum=0):
    d = bytearray(0x400)
    d[0:2] = b"MZ"; struct.pack_into("<I", d, 0x3c, 0x80)
    d[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", d, 0x84, 0x8664 if bits == 64 else 0x14c)
    struct.pack_into("<H", d, 0x86, 1)
    optsz = 240 if bits == 64 else 224
    struct.pack_into("<H", d, 0x94, optsz)
    struct.pack_into("<H", d, 0x96, 0x0022)
    opt = 0x98
    struct.pack_into("<H", d, opt, 0x20b if bits == 64 else 0x10b)
    struct.pack_into("<I", d, opt + 16, 0x1000)
    if bits == 64: struct.pack_into("<Q", d, opt + 24, 0x140000000)
    else: struct.pack_into("<I", d, opt + 28, 0x400000)
    struct.pack_into("<I", d, opt + 32, 0x1000); struct.pack_into("<I", d, opt + 36, 0x200)
    struct.pack_into("<I", d, opt + 56, 0x2000); struct.pack_into("<I", d, opt + 60, 0x200)
    struct.pack_into("<I", d, opt + 64, checksum)
    struct.pack_into("<I", d, opt + (108 if bits == 64 else 92), 16)
    sec = opt + optsz
    d[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", d, sec + 8, 0x100, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", d, sec + 36, 0x60000020)
    for i in range(0x200, 0x400): d[i] = (i * 7) % 251
    return bytes(d)

def dyldcache():
    d = bytearray(0x1000)
    d[0:16] = b"dyld_v1   arm64\0"
    struct.pack_into("<IIII", d, 16, 0x100, 1, 0x140, 2)
    struct.pack_into("<QQ", d, 40, 0xf00, 0x100)  # codeSignatureOffset/Size
    struct.pack_into("<QQQII", d, 0x100, 0x180000000, 0x10000, 0, 5, 5)
    struct.pack_into("<QQQII", d, 0x140, 0x180000400, 0, 0, 0x300, 0)
    struct.pack_into("<QQQII", d, 0x160, 0x180000600, 0, 0, 0x340, 0)
    d[0x300:0x300 + 23] = b"/usr/lib/libTest.dylib\0"
    d[0x340:0x340 + 22] = b"/usr/lib/libArm.dylib\0"
    struct.pack_into("<IIIIIIII", d, 0x400, 0xfeedfacf, 0x0100000c, 2, 6, 1, 72, 0, 0)
    struct.pack_into("<II", d, 0x420, 0x19, 72); d[0x428:0x42e] = b"__TEXT"
    struct.pack_into("<IIIIIII", d, 0x600, 0xfeedface, 12, 9, 6, 2, 80, 0)
    struct.pack_into("<II", d, 0x61c, 0x1, 56); d[0x624:0x62a] = b"__TEXT"
    struct.pack_into("<II", d, 0x63c, 0x800, 0x40)
    struct.pack_into("<IIIIII", d, 0x654, 0x2, 24, 0x900, 0, 0x980, 0)
    for i in range(0x800, 0x840): d[i] = 0xaa
    return bytes(d)

FIXTURES = {"game32.exe": pe(32), "game64.exe": pe(64),
            "badcs32.exe": pe(32, 0xdeadbeef), "badcs64.exe": pe(64, 0xdeadbeef),
            "game.dyldcache": dyldcache()}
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
def ref_op(op, name, out=None):
    cmd = [os.path.join(REF, "rabin2"), "-O", op]
    if out: cmd += ["-o", os.path.join(WORK, out)]
    return run(cmd + [os.path.join(WORK, name)], ENV)
def our_op(op, name, out=None):
    cmd = [os.path.join(ROOT, "target/release/rabin2"), "-O", op]
    if out: cmd += ["-o", os.path.join(WORK, out)]
    return run(cmd + [os.path.join(WORK, name)])
def slurp(name):
    p = os.path.join(WORK, name)
    return open(p, "rb").read() if os.path.exists(p) else None

# write_pe/write_pe64 checksum: unset, bad, fix, ok (both bits)
for name in ["game32.exe", "game64.exe"]:
    check(f"{name} c unset", ref_op("c", name), our_op("c", name))
for name in ["badcs32.exe", "badcs64.exe"]:
    check(f"{name} c bad", ref_op("c", name), our_op("c", name))
    check(f"{name} c/fix", ref_op("c/fix", name, "ref_fixed.exe"),
          our_op("c/fix", name, "our_fixed.exe"))
    check(f"{name} fixed bytes", slurp("ref_fixed.exe"), slurp("our_fixed.exe"))
    check(f"{name} c ok after fix", ref_op("c", "ref_fixed.exe"),
          our_op("c", "our_fixed.exe"))
# section permissions (both bits), unknown section
for name in ["game32.exe", "game64.exe"]:
    check(f"{name} p rwx", ref_op("p/.text/rwx", name, "ref_perms.exe"),
          our_op("p/.text/rwx", name, "our_perms.exe"))
    check(f"{name} perms bytes", slurp("ref_perms.exe"), slurp("our_perms.exe"))
    check(f"{name} p r", ref_op("p/.text/r", name, "ref_perms.exe"),
          our_op("p/.text/r", name, "our_perms.exe"))
    check(f"{name} p nope rc", ref_op("p/.nope/rwx", name, "ref_perms.exe")[0],
          our_op("p/.nope/rwx", name, "our_perms.exe")[0])
check("bogus op rc", ref_op("bogus", "game32.exe")[0], our_op("bogus", "game32.exe")[0])

# xtr.dyldcache: reference check always fails / cannot open;
# ours parses the cache via the pre-existing dyldcache plugin.
rc, out = run([os.path.join(REF, "rabin2"), "-A", os.path.join(WORK, "game.dyldcache")], ENV)
check("dyldcache ref cannot open", (1, True), (rc, "Cannot open file" in out))
rc, out = run([os.path.join(REF, "rabin2"), "-F", "xtr.dyldcache", "-A",
               os.path.join(WORK, "game.dyldcache")], ENV)
check("dyldcache ref forced cannot open", 1, rc)
rc, out = run([os.path.join(ROOT, "target/release/rabin2"), "-j", "-I",
               os.path.join(WORK, "game.dyldcache")])
check("dyldcache ours format", (0, True), (rc, '"format": "dyldcache"' in out))
print(f"{ok}/{total}")

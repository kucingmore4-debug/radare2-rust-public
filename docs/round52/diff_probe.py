#!/usr/bin/env python3
"""Round 52 probe: bin_som/bin_vsf vs reference 6.2.7 (synthetic fixtures)."""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round52"); os.makedirs(WORK, exist_ok=True)

def som(magic=0x0107, system=0x0214, version=2):
    space_str = b"$TEXT$\x00$DATA$\x00$SHLIB_INFO$\x00"
    sym_str = b"main\x00data_var\x00\x00unknown\x00"
    dl_str = b"prog\x00libc.sl\x00printf\x00errno\x00"
    # layout: hdr128 spaces@128 subspaces@160 space_str@280 sym_str@306
    # symbols@352 (4*16) dl@512 text@1024 data@1088
    dl = bytearray(0x70)
    def dl32(off, v): dl[off:off+4] = struct.pack(">I", v)
    dl32(40, 0x70); dl32(44, len(dl_str))          # string table
    imp_loc = 0x70 + len(dl_str); dl32(16, imp_loc); dl32(20, 3)
    shlib_loc = imp_loc + 24; dl32(8, shlib_loc); dl32(12, 2)
    dl += dl_str
    for name_off, typ in [(13, 1), (20, 0), (0xffffffff, 1)]:
        dl += struct.pack(">IBBH", name_off, typ, 0, 0)
    for name_off in [0, 5]:
        dl += struct.pack(">IBBH", name_off, 0, 0, 0)
    buf = bytearray(1152)
    def be32(off, v): buf[off:off+4] = struct.pack(">I", v)
    buf[0:2] = struct.pack(">H", system); buf[2:4] = struct.pack(">H", magic)
    be32(4, version); be32(16, 0); be32(20, 0); be32(24, 0x10); be32(36, len(buf))
    be32(44, 128); be32(48, 1); be32(52, 160); be32(56, 3)
    be32(68, 280); be32(72, len(space_str)); be32(92, 352); be32(96, 4)
    be32(108, 320); be32(112, len(sym_str))
    # space record
    for i, v in enumerate([0, 0, 0, 0, 3]): be32(128 + i*4, v)
    subs = [((1 << 16) | (1 << 21), 1024, 0x40, 0, 0x40, 0),
            (1 << 21, 1088, 0x20, 0x1000, 0x20, 7),
            (0, 512, len(dl), 0x2000, len(dl), 14)]
    for j, (flags, floc, ilen, start, length, name) in enumerate(subs):
        for i, v in enumerate([0, flags, floc, ilen, start, length, 4, name, 0, 0]):
            be32(160 + j*40 + i*4, v)
    buf[280:280+len(space_str)] = space_str
    buf[320:320+len(sym_str)] = sym_str
    for j, (name, val, typ, scope) in enumerate([(0, 0x10, 3, 0), (5, 0x1000, 2, 1),
                                                 (14, 0x20, 3, 0), (15, 0x30, 3, 0)]):
        be32(352 + j*16, name); be32(352 + j*16 + 8, val)
        buf[352 + j*16 + 12] = typ; buf[352 + j*16 + 13] = scope
    buf[512:512+len(dl)] = dl
    return bytes(buf)

def module(name, major, body):
    return name.ljust(16, b"\x00") + bytes([major, 0]) + struct.pack("<I", 22 + len(body)) + body

def vsf(machine, with_version=True):
    hdr = b"VICE Snapshot File\x1a" + bytes([2, 0]) + machine.ljust(16, b"\x00")
    out = hdr
    if with_version: out += b"VICE Version\x1a" + bytes(8)
    cpu = struct.pack("<IBBBBHBII", 12345, 1, 2, 3, 0xfd, 0x0801, 0x20, 0, 0)
    out += module(b"MAINCPU", 1, cpu)
    if machine == b"C64":
        out += module(b"C64MEMHACKS", 0, bytes(8))
        out += module(b"C64MEM", 0, bytes(4) + bytes(65536))
        out += module(b"C64ROM", 0, bytes(20480))
    else:
        out += module(b"C128MEM", 0, bytes(12) + bytes(131072))
        out += module(b"C128ROM", 0, bytes(49152))
    out += b"END".ljust(16, b"\x00") + bytes([0, 0]) + struct.pack("<I", 0)
    return out

FIXTURES = {
    "test.som": som(), "shl.som": som(magic=0x010e), "m68k.som": som(system=2, version=1),
    "short.som": som()[:64],
    "c64.vsf": vsf(b"C64"), "c128.vsf": vsf(b"C128", with_version=False),
    "pet.vsf": vsf(b"PET"), "trunc.vsf": vsf(b"C64")[:50],
}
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

for name in FIXTURES:
    path = os.path.join(WORK, name)
    fmt = name.rsplit(".", 1)[1]
    rc, out = run([os.path.join(REF, "rabin2"), "-I", "-S", "-s", "-e", "-i", path], ENV)
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-j", "-I", "-S", "-s", "-e", "-i", path])
    if name in ("short.som", "pet.vsf", "trunc.vsf"):
        got = json.loads(oout)["info"]["format"] if orc == 0 else None
        check(f"{name} not claimed", True, got != fmt)
        continue
    check(f"{name} exit", 0, orc)
    info = {}
    for ln in out.splitlines():
        p = ln.split(None, 1)
        if len(p) == 2: info[p[0]] = p[1].strip()
    j = json.loads(oout)
    check(f"{name} format", fmt, j["info"]["format"])
    check(f"{name} arch", info.get("arch", ""), j["info"]["arch"])
    check(f"{name} bits", int(info["bits"]), j["info"]["bits"])
    check(f"{name} endian", info["endian"], j["info"].get("endian", info["endian"]))
    rsecs = []
    for ln in out.splitlines():
        m = re.match(r"^\d+\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+(.+?)\s*$", ln)
        if m: rsecs.append((m.group(6), int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)))
    osecs = [(s["name"], s["offset"], s["size"], s["addr"]) for s in j.get("sections", [])]
    check(f"{name} sections", rsecs, osecs)
    rent = [(int(m.group(1), 16), int(m.group(2), 16))
            for m in re.finditer(r"^(0x[0-9a-f]+) (0x[0-9a-f]+) .* program$", out, re.M)]
    oent = [(e["paddr"], e["vaddr"]) for e in j.get("entries", [])]
    check(f"{name} entries", rent, oent)
    rsyms = []
    for ln in out.splitlines():
        m = re.match(r"^\d+\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s+\S+\s+\S+\s+\d+\s*(.*?)\s*$", ln)
        if m: rsyms.append((int(m.group(1), 16), m.group(2)))
    osyms = [(s["addr"], s["name"]) for s in j.get("symbols", [])]
    check(f"{name} symbols", rsyms, osyms)
    rimps = re.findall(r"^\d+\s+0x[0-9a-f]+\s+GLOBAL\s+\S+\s+(\S+)$", out, re.M)
    oimps = [i["name"] for i in j.get("imports", [])]
    check(f"{name} imports", rimps, oimps)

for name, fmt in [("test.som", "som"), ("c64.vsf", "vsf")]:
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-F", fmt, "-j", "-I",
                     os.path.join(WORK, name)])
    check(f"forced {fmt}", (0, fmt), (orc, json.loads(oout)["info"]["format"]))
orc, _ = run([os.path.join(ROOT, "target/release/rabin2"), "-F", "som", "-j", "-I",
              os.path.join(WORK, "c64.vsf")])
check("forced som on vsf fails", True, orc != 0)
print(f"{ok}/{total}")

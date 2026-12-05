#!/usr/bin/env python3
"""Round 53 probe: bin_lua/bin_xbe vs reference 6.2.7 (synthetic fixtures)."""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round53"); os.makedirs(WORK, exist_ok=True)

def lua53():
    h = b"\x1bLua" + bytes([0x53, 0]) + b"\x19\x93\r\n\x1a\n" + bytes([4, 8, 4, 8, 8])
    h += struct.pack("<q", 0x5678) + struct.pack("<d", 370.5) + bytes([1])
    def s(x): return bytes([len(x) + 1]) + x if x else b"\x00"
    def i(n): return struct.pack("<i", n)
    nested = s(b"") + i(1) + i(2) + bytes([1, 0, 3]) + i(1) + struct.pack("<I", 0x80000026)
    nested += i(0) + i(1) + b"\x00\x00" + i(0) + i(0) + i(0) + i(0)
    main = s(b"@main.lua") + i(0) + i(0) + bytes([0, 1, 2]) + i(2)
    main += struct.pack("<II", 0x26, 0x80000026)
    main += i(3) + bytes([4]) + s(b"hello") + bytes([3]) + struct.pack("<d", 3.5)
    main += bytes([19]) + struct.pack("<q", 42)
    main += i(1) + b"\x01\x00" + i(1) + nested
    main += i(2) + i(10) + i(11) + i(1) + s(b"x") + i(0) + i(2) + i(1) + s(b"_ENV")
    return h + main

def c54(n):
    parts = []
    while True:
        parts.append(n & 0x7f); n >>= 7
        if not n: break
    parts.reverse(); parts[-1] |= 0x80
    return bytes(parts)

def lua54():
    h = b"\x1bLua" + bytes([0x54, 0]) + b"\x19\x93\r\n\x1a\n" + bytes([4, 8, 8])
    h += struct.pack("<q", 0x5678) + struct.pack("<d", 370.5) + bytes([1])
    def s(x): return c54(len(x) + 1) + x if x else c54(0)
    nested = s(b"") + c54(1) + c54(2) + bytes([1, 0, 3]) + c54(1) + struct.pack("<I", 0x26)
    nested += c54(0) + c54(1) + b"\x01\x00\x00" + c54(0) + c54(0) + c54(0) + c54(0) + c54(0)
    main = s(b"@main.lua") + c54(0) + c54(0) + bytes([0, 1, 2]) + c54(2)
    main += struct.pack("<II", 0x26, 0x80000026)
    main += c54(4) + bytes([20]) + s(b"hello") + bytes([19]) + struct.pack("<q", 42)
    main += bytes([3]) + struct.pack("<d", 3.5) + bytes([17])
    main += c54(1) + b"\x01\x00\x00" + c54(1) + nested
    main += c54(2) + bytes([10, 11]) + c54(1) + c54(1) + c54(5)
    main += s(b"x") + c54(0) + c54(2) + c54(1) + s(b"_ENV")
    return h + main

def c55(n):
    parts = []
    while True:
        parts.append(n & 0x7f); n >>= 7
        if not n: break
    parts.reverse()
    for i in range(len(parts) - 1): parts[i] |= 0x80
    return bytes(parts)

def lua55():
    h = b"\x1bLua" + bytes([0x55, 0]) + b"\x19\x93\r\n\x1a\n" + bytes([4])
    h += struct.pack("<i", -0x5678) + bytes([4]) + struct.pack("<I", 0x12345678)
    h += bytes([8]) + struct.pack("<q", -0x5678) + bytes([8])
    h += struct.pack("<d", -370.5) + bytes([1])
    def s(x): return c55(len(x) + 1) + x + b"\x00" if x else c55(0) + c55(0)
    def nested_bytes(off):
        b = c55(1) + c55(2) + bytes([1, 0, 3]) + c55(1)
        b += b"\x00" * ((-(off + len(b))) % 4)
        b += struct.pack("<I", 0x26) + c55(0) + c55(1) + b"\x01\x00\x00" + c55(0)
        b += s(b"") + c55(0) + c55(0) + c55(0) + c55(0)
        return b
    main = c55(0) + c55(0) + bytes([0, 1, 2]) + c55(2)
    main += b"\x00" * ((-(len(h) + len(main))) % 4)
    main += struct.pack("<II", 0x26, 0x80000026)
    main += c55(3) + bytes([20]) + s(b"hello") + bytes([3]) + c55(42)
    main += bytes([19]) + struct.pack("<d", 3.5)
    main += c55(1) + b"\x01\x00\x00" + c55(1)
    main += nested_bytes(len(h) + len(main))
    main += s(b"@main.lua")
    dbg = c55(2) + bytes([10, 11]) + c55(1)
    dbg += b"\x00" * ((-(len(h) + len(main) + len(dbg))) % 4)
    dbg += struct.pack("<ii", 1, 5) + c55(1) + s(b"x") + c55(0) + c55(2)
    dbg += c55(1) + s(b"_ENV")
    return h + main + dbg

def xbe(debug=False):
    base = 0x10000
    buf = bytearray(0x2000)
    buf[0:4] = b"XBEH"
    def w(off, v): buf[off:off + 4] = struct.pack("<I", v)
    ep_key, kt_key = (0x94859D4B, 0xefb1f152) if debug else (0xA8FC57AB, 0x5b6d40b6)
    vals = [base, 0x1000, 0x2000, 0x178, 0x12345678, base + 0x300, 2, base + 0x178,
            0, 0x11000 ^ ep_key, base + 0x320, 0, 0, 0, 0, 0, 0, 0,
            base + 0x340, base + 0x360, base + 0x380, 0x11400 ^ kt_key, 0, 2,
            base + 0x3a0, base + 0x3c0, base + 0x3d0, 0, 0]
    for i, v in enumerate(vals): w(260 + i * 4, v)
    secs = [(5, 0x11000, 0x800, 0x1000, 0x800, base + 0x230, 1),
            (1, 0x11800, 0x400, 0x1800, 0x400, base + 0x240, 0)]
    for i, (flags, va, vs, off, sz, name, ref) in enumerate(secs):
        for j, v in enumerate([flags, va, vs, off, sz, name, ref, 0, 0]):
            w(0x178 + i * 56 + j * 4, v)
    buf[0x230:0x236] = b".text\x00"; buf[0x240:0x246] = b".data\x00"
    buf[0x360:0x36c] = b"default.xbe\x00"
    def lib(off, name):
        buf[off:off + 8] = name.ljust(8, b"\x00")[:8]
        buf[off + 8:off + 16] = struct.pack("<HHHH", 1, 0, 4361, 0)
    lib(0x3a0, b"XAPILIB"); lib(0x3b0, b"D3D")
    lib(0x3c0, b"XBOXKRNL"); lib(0x3d0, b"XAPI")
    for i, idx in enumerate([1, 14, 378, 0]):
        w(0x1400 + i * 4, (0x80000000 | idx) if idx else 0)
    return bytes(buf)

FIXTURES = {
    "test53.luac": lua53(), "test54.luac": lua54(), "test55.luac": lua55(),
    "bad.luac": lua53()[:20],
    "game.xbe": xbe(), "debug.xbe": xbe(True), "short.xbe": xbe()[:100],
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
    fmt = "lua" if name.endswith(".luac") else "xbe"
    rc, out = run([os.path.join(REF, "rabin2"), "-j", "-I", "-S", "-s", "-e", "-i", path], ENV)
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-j", "-I", "-S",
                     "--segments", "-s", "-e", "-i", path])
    if name in ("bad.luac", "short.xbe"):
        got = json.loads(oout)["info"]["format"] if orc == 0 else None
        check(f"{name} not claimed", True, got != fmt)
        continue
    check(f"{name} exit", 0, orc)
    rj, oj = json.loads(out), json.loads(oout)
    check(f"{name} format", fmt, oj["info"]["format"])
    check(f"{name} arch", rj["info"]["arch"], oj["info"]["arch"])
    check(f"{name} bits", rj["info"]["bits"], oj["info"]["bits"])
    check(f"{name} endian", rj["info"]["endian"], "little")
    rsecs = [(s["name"], s["paddr"], s["size"], s["vaddr"], s["vsize"])
             for s in rj.get("sections", [])]
    osecs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"])
             for s in oj.get("sections", [])]
    check(f"{name} sections", rsecs, osecs)
    # Reference lua sections are segments (-SS); xbe has none.
    rc2, out2 = run([os.path.join(REF, "rabin2"), "-j", "-SS", path], ENV)
    rsegs = [(s["name"], s["paddr"], s["size"], s["vaddr"], s["vsize"])
             for s in json.loads(out2).get("segments", [])]
    osegs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"])
             for s in oj.get("segments", [])]
    check(f"{name} segments", rsegs, osegs)
    rent = [(e["paddr"], e["vaddr"], e["type"]) for e in rj.get("entries", [])]
    oent = [(e["paddr"], e["vaddr"], e["type"]) for e in oj.get("entries", [])]
    check(f"{name} entries", rent, oent)
    rsyms = [(s["name"], s["vaddr"], s["size"]) for s in rj.get("symbols", [])]
    osyms = [(s["name"], s["addr"], s["size"]) for s in oj.get("symbols", [])]
    check(f"{name} symbols", rsyms, osyms)
    rimps = [s["name"] for s in rj.get("imports", [])]
    oimps = [s["name"] for s in oj.get("imports", [])]
    check(f"{name} imports", rimps, oimps)

for name, fmt in [("test53.luac", "lua"), ("game.xbe", "xbe")]:
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-F", fmt, "-j", "-I",
                     os.path.join(WORK, name)])
    check(f"forced {fmt}", (0, fmt), (orc, json.loads(oout)["info"]["format"]))
orc, _ = run([os.path.join(ROOT, "target/release/rabin2"), "-F", "lua", "-j", "-I",
              os.path.join(WORK, "game.xbe")])
check("forced lua on xbe fails", True, orc != 0)
print(f"{ok}/{total}")

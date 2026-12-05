#!/usr/bin/env python3
"""Round 60 probe: mdt + pdb + symbols vs reference 6.2.7 (synthetic fixtures).

mdt: ELF32/ARM header, e_entry 0x1100, two PT_LOAD segments with
p_filesz 0 (so the reference loads the parts without sidecar .bNN
files): layout segment (p_flags 0x07000005) + plain segment.
pdb: MSF7, page 0x1000; streams info/TPI(empty)/DBI/GSYM/section
headers, plus (pdb_omap.pdb) an OMAP-from-src stream + orig section
headers and a mangled global. symbols: Apple dyld symbols file,
arm64 cputype, one __TEXT segment/section, two symbols + one lined
symbol (dup paddr of the first) + one line-info entry.
"""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round60"); os.makedirs(WORK, exist_ok=True)

def build_mdt():
    e = bytearray(52)
    e[0:4] = b"\x7fELF"; e[4] = 1; e[5] = 1; e[6] = 1
    struct.pack_into("<HHIIIIIHHHHHH", e, 16, 2, 40, 1, 0x1100, 52, 0, 0, 52, 32, 2, 0, 0, 0)
    ph = b""
    ph += struct.pack("<IIIIIIII", 1, 0, 0x1000, 0x1000, 0, 0x1000, 0x07000005, 0x1000)
    ph += struct.pack("<IIIIIIII", 1, 0, 0x2000, 0x2000, 0, 0x2000, 5, 0x1000)
    return bytes(e) + ph

def build_bad_mdt():
    # Same ELF but no layout flag in the first phdr: not an MDT.
    b = bytearray(build_mdt())
    struct.pack_into("<I", b, 52 + 24, 5)
    return bytes(b)

def pdb_stream_pages(streams, page_size=0x1000):
    """streams: list of bytes-or-None (None = absent, size -1). Returns
    (file_bytes, root_size). Page 0 superblock, page 1 root-page list,
    page 2 root stream, then one page per non-empty stream."""
    n = len(streams)
    sizes = [-1 if s is None else len(s) for s in streams]
    npages = [0 if s is None or len(s) == 0 else (len(s) + page_size - 1) // page_size for s in streams]
    dir_size = 4 + 4 * n + 4 * sum(npages)
    root_size = dir_size
    # page assignment: 0 super, 1 root-page-list, 2 root, 3.. streams
    pages = {}
    nxt = 3
    stream_pages = []
    for i, s in enumerate(streams):
        lst = []
        for _ in range(npages[i]):
            lst.append(nxt); nxt += 1
        stream_pages.append(lst)
    num_file_pages = nxt
    directory = struct.pack("<I", n) + b"".join(struct.pack("<i", s) for s in sizes)
    for lst in stream_pages:
        directory += b"".join(struct.pack("<I", p) for p in lst)
    assert len(directory) == dir_size, (len(directory), dir_size)
    file = bytearray(num_file_pages * page_size)
    sig = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
    file[0:32] = sig
    struct.pack_into("<IIIII", file, 32, page_size, 0, num_file_pages, root_size, 0)
    struct.pack_into("<I", file, 52, 1)  # root-index page = page 1
    struct.pack_into("<I", file, page_size, 2)  # root stream page = page 2
    file[2 * page_size:2 * page_size + len(directory)] = directory
    for s, lst in zip(streams, stream_pages):
        for j, p in enumerate(lst):
            chunk = s[j * page_size:(j + 1) * page_size]
            file[p * page_size:p * page_size + len(chunk)] = chunk
    return bytes(file)

def pdb_info_stream():
    return struct.pack("<III", 20000404, 0, 1) + bytes(16) + struct.pack("<I", 0)

def pdb_tpi_stream():
    # 56-byte header, idx_begin == idx_end == 0x1000: no type records.
    return (struct.pack("<IIIII", 20000404, 56, 0x1000, 0x1000, 0)
            + struct.pack("<HH", 0xffff, 0xffff)
            + struct.pack("<iiiIiIiI", 0, 0, 0, 0, 0, 0, 0, 0))

def pdb_dbi_stream(omap_idx, sect_idx, sect_orig_idx, gsym_idx=4):
    hdr = struct.pack("<IIIhHhHhHIIIIIIIIHHI", 0xffffffff, 19990903, 1,
                      -1, 0, -1, 0, gsym_idx, 0, 0, 0, 0, 0, 0, 0, 22, 0, 0, 0x8664, 0)
    assert len(hdr) == 64, len(hdr)
    dbg = struct.pack("<11h", -1, -1, -1, -1, omap_idx, sect_idx, -1, -1, -1, -1, sect_orig_idx)
    return hdr + dbg

def pdb_gsym_record(leaf, symtype, offset, segment, name, length_prefixed=False):
    if length_prefixed:
        body = struct.pack("<IIH", symtype, offset, segment) + bytes([len(name)]) + name.encode()
    else:
        body = struct.pack("<IIH", symtype, offset, segment) + name.encode() + b"\0"
    return struct.pack("<HH", 2 + len(body), leaf) + body

def pdb_sect_stream():
    h = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0x1000, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    assert len(h) == 40
    return h

def build_pdb(with_omap):
    gsym = (pdb_gsym_record(0x110E, 2, 0x100, 1, "TestFunc")
            + pdb_gsym_record(0x1009, 0, 0x200, 1, "gVar", length_prefixed=True)
            + pdb_gsym_record(0x110E, 2, 0x300, 9, "NoSection"))
    if with_omap:
        gsym += pdb_gsym_record(0x110E, 2, 0x400, 1, "?TestFunc@@YAXXZ")
        omap = struct.pack("<IIIIII", 0x1100, 0x2100, 0x1200, 0x2200, 0x1400, 0x2400)
        streams = [b"", pdb_info_stream(), pdb_tpi_stream(),
                   pdb_dbi_stream(5, 6, 7), gsym, omap, pdb_sect_stream(), pdb_sect_stream()]
    else:
        streams = [b"", pdb_info_stream(), pdb_tpi_stream(),
                   pdb_dbi_stream(-1, 6, -1), gsym, None, pdb_sect_stream()]
    return pdb_stream_pages(streams)

def build_symbols():
    strs = b"__TEXT\0myFunc\0_myFunc\0helper\0main.c\0\0"
    assert strs.index(b"myFunc") == 7 and strs.index(b"_myFunc") == 14
    assert strs.index(b"helper") == 22 and strs.index(b"main.c") == 29
    start_of_strings = 0x108
    el = bytearray()
    hdr = struct.pack("<13I16s5I", 1, 0, 1, 1, 2, 1, 1, 0, 0, 0, 0, 0, 0,
                      bytes(range(16)), 0x0100000c, 0, 0, start_of_strings, 0)
    assert len(hdr) == 88, len(hdr)
    el += hdr
    el += struct.pack("<QQ", 0x1000, 0x8000) + b"__TEXT\0" + bytes(9)
    assert len(el) == 0x58 + 0x20
    el += struct.pack("<QQQ", 0x2000, 0x1000, 0)          # section (name_off 0 -> relative)
    el += struct.pack("<IIIIII", 0x1100, 0x40, 0, 7, 14, 0)   # sym0
    el += struct.pack("<IIIIII", 0x1200, 0x20, 0, 22, 36, 0)  # sym1 (mangled -> empty)
    el += struct.pack("<IIIIIIIII", 0x1100, 0x40, 0, 7, 14, 29, 42, 3, 0)  # lined (dup paddr)
    assert len(el) == 0xC0 + 0x24
    el += struct.pack("<IIIII", 0x1300, 0x10, 29, 99, 1)  # line info
    el += bytes(16)  # unknown pairs (n_symbols * 8)
    assert len(el) == start_of_strings, hex(len(el))
    el += strs
    el_size = len(el)
    struct.pack_into("<I", el, 4, el_size)  # hdr.size
    # dragons area + metadata + file header
    file = bytearray(0x88 + el_size)
    file[0:4] = b"\x02\xff\x01\xff"
    struct.pack_into("<I", file, 4, 1)
    file[8:16] = b"\xff" * 8
    struct.pack_into("<HHH", file, 16, 0x2b, 0, 1)
    file[24:40] = bytes(range(16, 32))
    struct.pack_into("<HHH", file, 0x28, 0x2b, 0, 0)
    struct.pack_into("<IIII", file, 0x40, 0x0100000c, 0, 1, 8)  # cputype, subtype, n_segments, namelen
    file[0x50:0x58] = b"test.app"
    file[0x78:0x88] = bytes.fromhex("1a2bb2a1030000001a2bb2a1e0550000")
    file[0x88:] = el
    return bytes(file)

FIXTURES = {
    "game.mdt": build_mdt(),
    "bad.mdt": build_bad_mdt(),
    "game.pdb": build_pdb(False),
    "game_omap.pdb": build_pdb(True),
    "bad.pdb": b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + b"\0" * 40,
    "game.symbols": build_symbols(),
    "bad.symbols": b"\x02\xff\x01\xff" + b"\0" * 40,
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
def ref_json(args, name):
    rc, out = run([os.path.join(REF, "rabin2")] + args + [os.path.join(WORK, name)], ENV)
    line = next((l for l in out.splitlines() if l.startswith("{")), None)
    return rc, json.loads(line) if rc == 0 and line else None
def our_json(args, name):
    rc, out = run([os.path.join(ROOT, "target/release/rabin2")] + args +
                  [os.path.join(WORK, name)])
    return rc, json.loads(out) if rc == 0 and out.strip().startswith("{") else None

ARGS = ["-j", "-I", "-S", "-s", "-e", "-i"]
# Reference JSON info has "bintype", not "format" (bintype is the
# plugin rclass: "pdb" for PDB, "" for symbols since its info sets
# no rclass); compare our format against the expected literal.
EXPECTED_FORMAT = {"game.pdb": "pdb", "game_omap.pdb": "pdb", "game.symbols": "symbols"}
# PDB symbols are NOT live-compared: the installed reference 6.2.7
# has an upstream bug — bin_pdb.c defines its own SStreamParseFunc
# without the leading RBinPdb *pdb field that pdb.c's version has,
# so symbols_vec reads `type` at offset 24 (the real `stream`
# pointer) and never matches GSYM; live `rabin2 -s` shows no PDB
# symbols for any file. The Rust port follows the intended layout,
# and these expected values are the reference parser's own output
# (r_bin_pdb_parser_with_buf + print_gvars harness, round 60):
# TestFunc/gVar (+ the OMAP remap and the MSVC demangle).
EXPECTED_PDB_SYMBOLS = {
    "game.pdb": [("TestFunc", "FUNC", "GLOBAL", 0x1100, 0),
                 ("gVar", "OBJ", "GLOBAL", 0x1200, 0)],
    "game_omap.pdb": [("TestFunc", "FUNC", "GLOBAL", 0x2100, 0),
                      ("gVar", "OBJ", "GLOBAL", 0x2200, 0),
                      ("void __cdecl TestFunc(void)", "FUNC", "GLOBAL", 0x2400, 0)],
}
for name in ["game.pdb", "game_omap.pdb", "game.symbols"]:
    rc, rj = ref_json(ARGS, name)
    orc, oj = our_json(ARGS, name)
    check(f"{name} ref rc", 0, rc)
    check(f"{name} our rc", 0, orc)
    if rj is None or oj is None:
        print(f"SKIP {name}: ref={rj is not None} ours={oj is not None} refout={rj} oursout={oj}")
        continue
    check(f"{name} format", EXPECTED_FORMAT[name], oj["info"]["format"])
    check(f"{name} arch/bits", (rj["info"]["arch"], rj["info"]["bits"]),
          (oj["info"]["arch"], oj["info"]["bits"]))
    rsecs = [(s["name"], s["paddr"], s["size"], s["vaddr"], s["vsize"]) for s in rj["sections"]]
    osecs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"]) for s in oj["sections"]]
    check(f"{name} sections", rsecs, osecs)
    rent = [(e["paddr"], e["vaddr"], e["baddr"], e["haddr"], e["type"]) for e in rj["entries"]]
    oent = [(e["paddr"], e["vaddr"], e["baddr"], e["haddr"], e["type"]) for e in oj["entries"]]
    check(f"{name} entries", rent, oent)
    def norm_sym(nm, kind, bind):
        nm = nm[4:] if nm.startswith("imp.") else nm
        kind = {"OBJECT": "OBJ", "SECTION": "SECT"}.get(kind.upper(), kind.upper())
        return (nm, kind, "NONE" if bind.upper() == "UNKNOWN" else bind.upper())
    osyms = [norm_sym(s["name"], s["kind"], s["bind"]) + (s["addr"], s["size"]) for s in oj["symbols"]]
    if name in EXPECTED_PDB_SYMBOLS:
        check(f"{name} symbols", EXPECTED_PDB_SYMBOLS[name], osyms)
    else:
        rsyms = [norm_sym(s["name"], s["type"], s["bind"]) + (s["vaddr"], s.get("size", 0)) for s in rj["symbols"]]
        check(f"{name} symbols", rsyms, osyms)
    rimps = sorted(i["name"] for i in rj["imports"])
    oimps = sorted(i["name"] for i in oj["imports"])
    check(f"{name} imports", rimps, oimps)
    rexps = [(e["name"], e["vaddr"]) for e in rj.get("exports", [])]
    oexps = [(e["name"], e["addr"]) for e in oj.get("exports", [])]
    check(f"{name} exports", rexps, oexps)

# MDT init entry lives under -ee, not -e.
orc, oj = our_json(["-j", "-I", "-S", "-s", "-e", "-i"], "game.mdt")
check("mdt our rc", 0, orc)
if oj is not None:
    check("mdt format", "mdt", oj["info"]["format"])
    check("mdt arch/bits", ("arm", 32), (oj["info"]["arch"], oj["info"]["bits"]))
    osecs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"]) for s in oj["sections"]]
    check("mdt sections", [("game.b00", 0x1000, 0, 0x1000, 0x1000),
                           ("game.b01", 0x2000, 0, 0x2000, 0x2000)], osecs)
    check("mdt entries -e", [], oj["entries"])
    check("mdt symbols", [], oj["symbols"])
    check("mdt imports", [], oj["imports"])
    check("mdt exports", [], oj.get("exports", []))
orc, oj = our_json(["-j", "-ee"], "game.mdt")
if oj is not None:
    # -ee entries live under "initfini", like the reference.
    oent = [(e["paddr"], e["vaddr"], e["baddr"], e["hpaddr"], e["type"]) for e in oj.get("initfini", [])]
    check("mdt -ee entries", [(0x100, 0x1100, 0, 0, "init")], oent)

# Bad fixtures must not be claimed as the new formats.
for name, fmt in [("bad.mdt", "mdt"), ("bad.pdb", "pdb"), ("bad.symbols", "symbols")]:
    rc, rj = ref_json(["-j", "-I"], name)
    orc, oj = our_json(["-j", "-I"], name)
    # bad.mdt is a plain ELF to the reference (layout flag missing);
    # the other two fail to open in the reference.
    if name == "bad.mdt":
        check("bad.mdt ref is elf", "elf", rj["info"]["bintype"] if rj else None)
        check("bad.mdt ours not mdt", True, oj is None or oj["info"]["format"] != "mdt")
    else:
        check(f"{name} ref fails", True, rc != 0)
        check(f"{name} ours not {fmt}", True, oj is None or oj["info"]["format"] != fmt)

print(f"{ok}/{total} checks passed")

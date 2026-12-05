#!/usr/bin/env python3
"""Round 54 probe: bin_qnx/bin_fs/bin_io vs reference 6.2.7 (synthetic fixtures)."""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round54"); os.makedirs(WORK, exist_ok=True)

def rec(t, payload):
    return struct.pack("<BBHH", t, 0, len(payload), 0) + payload

hdr = struct.pack("<8H4H4I2I", 400, 2, 386, 387, 1, 2, 3, 4,
                  0, 0, 0, 0, 0x10, 0x1000, 0x2000, 0x10000, 0, 0)
q = rec(0, hdr)
q += rec(6, struct.pack("<4H", 0, 0, 0, 0) + b"usage-text\x00\x00")
q += rec(2, struct.pack("<HI", 1, 0x10000) + b"\x90" * 16)
q += rec(3, struct.pack("<HI", 1, 0x10004))
q += rec(4, struct.pack("<HI", 1, 0x10008))
q += rec(7, struct.pack("<HI", 0, 12345))
q += rec(1, b"comment")
q += rec(5, b"")

def fat():
    b = bytearray(512)
    b[0:3] = b"\xeb\x3c\x90"; b[11:13] = struct.pack("<H", 512); b[13] = 1
    b[14:16] = struct.pack("<H", 1); b[16] = 2
    b[17:19] = struct.pack("<H", 16); b[19:21] = struct.pack("<H", 100)
    b[22:24] = struct.pack("<H", 1); b[510:512] = b"\x55\xaa"
    b[0x36:0x3b] = b"FAT12"
    return bytes(b) + b"\x00" * 4096

FIXTURES = {"game.qnx": q, "noend.qnx": q[:-6], "fat.img": fat()}
for name, off, magic, size in [
        ("hfs.img", 0x400, b"BD", 0x2000), ("small.img", 0, b"hsqs", 0x2000),
        ("bigsquash.img", 0, b"hsqs", 0x21000), ("bigext2.img", 0x438, b"\x53\xef", 0x21000),
        ("bigiso.img", 0x8000, b"\x01CD0", 0x21000), ("bigbtrfs.img", 0x10040, b"_BHRfS_M", 0x21000),
        ("bigapfs.img", 0x5020, b"NXSB", 0x21000), ("bigtar.img", 0x101, b"ustar", 0x21000)]:
    b = bytearray(size); b[off:off + len(magic)] = magic
    FIXTURES[name] = bytes(b)
b = bytearray(0x200); b[0x100:0x110] = b"HelloIO\x00World\x01\x02"
FIXTURES["game.io"] = bytes(b)
FIXTURES["garbage.bin"] = b"hello world hello world hello"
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

# qnx autodetect
rc, rj = ref_json(["-j", "-I", "-S", "-s", "-e", "-i", "-R"], "game.qnx")
orc, oj = our_json(["-j", "-I", "-S", "-s", "-e", "-i"], "game.qnx")
check("qnx exit", 0, orc)
check("qnx format", "qnx", oj["info"]["format"])
check("qnx arch/bits", (rj["info"]["arch"], rj["info"]["bits"]),
      (oj["info"]["arch"], oj["info"]["bits"]))
rsecs = [(s["name"], s["paddr"], s["size"], s["vaddr"], s["vsize"]) for s in rj["sections"]]
osecs = [(s["name"], s["offset"], s["size"], s["addr"], s["vsize"]) for s in oj["sections"]]
check("qnx sections", rsecs, osecs)
rent = [(e["paddr"], e["vaddr"], e["baddr"], e["type"]) for e in rj["entries"]]
oent = [(e["paddr"], e["vaddr"], e["baddr"], e["type"]) for e in oj["entries"]]
check("qnx entries", rent, oent)
check("qnx symbols", [], oj["symbols"])
check("qnx reloc addrs (ref -R)", [0x10004, 0x10008],
      [r["vaddr"] for r in rj["relocs"]])
# noend: reference cannot open; ours must not claim qnx
rc, _ = ref_json(["-j", "-I"], "noend.qnx")
check("noend ref fails", True, rc != 0)
orc, oj = our_json(["-j", "-I"], "noend.qnx")
check("noend not qnx", True, oj is None or oj["info"]["format"] != "qnx")

# fs autodetect: class/bintype/bits/arch from reference; format name ours
for name in ["fat.img", "hfs.img", "bigsquash.img", "bigext2.img",
             "bigiso.img", "bigbtrfs.img", "bigapfs.img"]:
    rc, rj = ref_json(["-j", "-I", "-S", "-e"], name)
    orc, oj = our_json(["-j", "-I", "-S", "-e"], name)
    check(f"{name} ref is fs", "fs", rj["info"]["bintype"])
    check(f"{name} format", "fs", oj["info"]["format"])
    check(f"{name} bits/arch", (rj["info"]["bits"], rj["info"]["arch"]),
          (oj["info"]["bits"], oj["info"]["arch"]))
    check(f"{name} sections/entries", ([], []), (oj["sections"], oj["entries"]))
# small squash + tar: reference does not claim fs (loop break / AUTOZIP off)
for name in ["small.img", "bigtar.img"]:
    rc, rj = ref_json(["-j", "-I"], name)
    orc, oj = our_json(["-j", "-I"], name)
    check(f"{name} ref not fs", True, rj["info"]["bintype"] != "fs")
    check(f"{name} ours not fs", True, oj["info"]["format"] != "fs")

# forced io/fs/qnx
rc, rj = ref_json(["-F", "io", "-j", "-I", "-S", "-s", "-e"], "game.io")
orc, oj = our_json(["-F", "io", "-j", "-I", "-S", "-s", "-e"], "game.io")
check("forced io exit", 0, orc)
check("forced io format", "io", oj["info"]["format"])
check("forced io arch/bits", (rj["info"]["arch"], rj["info"]["bits"]),
      (oj["info"]["arch"], oj["info"]["bits"]))
check("forced io sections/entries/symbols", ([], [], []),
      (oj["sections"], oj["entries"], oj["symbols"]))
for fmt, name, want in [("fs", "bigsquash.img", "fs"), ("qnx", "game.qnx", "qnx"),
                        ("io", "garbage.bin", "io")]:
    orc, oj = our_json(["-F", fmt, "-j", "-I"], name)
    check(f"forced {fmt} {name}", (0, want), (orc, oj["info"]["format"]))
for fmt, name in [("fs", "garbage.bin"), ("fs", "small.img"), ("qnx", "garbage.bin")]:
    rc, _ = ref_json(["-F", fmt, "-j", "-I"], name)
    orc, _ = our_json(["-F", fmt, "-j", "-I"], name)
    check(f"forced {fmt} {name} both fail", (True, True), (rc != 0, orc != 0))
print(f"{ok}/{total}")

#!/usr/bin/env python3
"""Round 55 probe: xtr_ftab/xtr_xalz/xtr_pemixed vs reference 6.2.7.

ftab/pemixed checks always fail in the reference, so their CLI
surface is "not autodetected as an extractor"; extraction itself
is covered by the xtr unit tests. xalz extraction is CLI-visible:
the parsed sub-binary is the decompressed payload.
"""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round55"); os.makedirs(WORK, exist_ok=True)

def lz4_literal(payload):
    n = len(payload)
    if n < 15:
        return bytes([n << 4]) + payload
    out = bytearray([0xf0]); rem = n - 15
    while rem >= 255:
        out.append(255); rem -= 255
    out.append(rem)
    return bytes(out) + payload

payload = b"MZ" + b"\x90" * 38
xalz = b"XALZ" + b"\0" * 4 + struct.pack("<I", len(payload)) + lz4_literal(payload)
bad = b"XALZ" + b"\0" * 4 + struct.pack("<I", 999) + lz4_literal(payload)

ftab = bytearray(0x200)
ftab[0x20:0x28] = b"rkosftab"
struct.pack_into("<II", ftab, 0x28, 2, 0)
struct.pack_into("<4sIII", ftab, 0x30, b"illb", 0x100, 0x40, 0)
struct.pack_into("<4sIII", ftab, 0x40, b"GNS1", 0x140, 0x40, 0)

def pemixed(flags):
    d = bytearray(0x400)
    d[0:2] = b"MZ"; struct.pack_into("<I", d, 0x3c, 0x80)
    d[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", d, 0x84, 0x14c)
    struct.pack_into("<H", d, 0x86, 1)
    struct.pack_into("<H", d, 0x94, 224)
    struct.pack_into("<H", d, 0x96, 0x0102)
    opt = 0x98
    struct.pack_into("<H", d, opt, 0x10b)
    struct.pack_into("<I", d, opt + 16, 0x1000)
    struct.pack_into("<I", d, opt + 28, 0x400000)
    struct.pack_into("<I", d, opt + 32, 0x1000)
    struct.pack_into("<I", d, opt + 36, 0x200)
    struct.pack_into("<I", d, opt + 92, 16)
    struct.pack_into("<I", d, opt + 96 + 14 * 8, 0x1000)
    sec = opt + 224
    d[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", d, sec + 8, 0x100, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", d, sec + 36, 0x60000020)
    struct.pack_into("<I", d, 0x200, 0x48)
    struct.pack_into("<I", d, 0x210, flags)
    return bytes(d)

elf = bytearray(64); elf[:4] = b"\x7fELF"; elf[4] = 2; elf[5] = 1; elf[6] = 1
struct.pack_into("<HHI", elf, 16, 2, 62, 1)
elf_xalz = b"XALZ" + b"\0" * 4 + struct.pack("<I", 64) + lz4_literal(bytes(elf))
FIXTURES = {"game.xalz": xalz, "bad.xalz": bad, "elf.xalz": elf_xalz, "game.ftab": bytes(ftab),
            "mixed.exe": pemixed(0), "ilonly.exe": pemixed(1),
            "garbage.bin": b"hello world hello world hello world"}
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
def ref_json(name):
    rc, out = run([os.path.join(REF, "rabin2"), "-j", "-I", "-S", "-s", "-e",
                   os.path.join(WORK, name)], ENV)
    line = next((l for l in out.splitlines() if l.startswith("{")), None)
    try:
        return rc, json.loads(line) if line else None
    except json.JSONDecodeError:
        return rc, None
def our_json(name):
    rc, out = run([os.path.join(ROOT, "target/release/rabin2"), "-j", "-I", "-S", "-s", "-e",
                   os.path.join(WORK, name)])
    return rc, json.loads(out) if rc == 0 and out.strip().startswith("{") else None

# xalz: extracted payload is parsed (binsz == payload size)
rc, rj = ref_json("game.xalz"); orc, oj = our_json("game.xalz")
check("xalz ref binsz", len(payload), rj["info"]["binsz"])
check("xalz ours format", "null", oj["info"]["format"])
check("xalz sections/entries/symbols", ([], [], []),
      (oj["sections"], oj["entries"], oj["symbols"]))
check("xalz ref empty lists", ([], [], []),
      (rj["sections"], rj["entries"], rj["symbols"]))
# bad xalz: reference extraction fails, no info; ours must not
# claim the payload size either
rc, rj = ref_json("bad.xalz"); orc, oj = our_json("bad.xalz")
check("bad xalz ref no info", None, rj)
check("bad xalz ours null", "null", oj["info"]["format"])
rc, rj = ref_json("elf.xalz"); orc, oj = our_json("elf.xalz")
check("elf xalz ref", ("elf", 64, "mono"),
      (rj["info"]["bintype"], rj["info"]["binsz"], rj["info"]["machine"]))
check("elf xalz ours", ("elf", "x86", 64),
      (oj["info"]["format"], oj["info"]["arch"], oj["info"]["bits"]))

# ftab: extractor check fails in reference (unk sub-binary);
# ours parses via the pre-existing bin_ftab plugin instead
rc, out = run([os.path.join(REF, "rabin2"), "-A", os.path.join(WORK, "game.ftab")], ENV)
check("ftab ref unk", True, "unk_0_0" in out)
orc, oj = our_json("game.ftab")
check("ftab ours format", "ftab", oj["info"]["format"])

# pemixed: extractor check fails; both parse as plain PE32
for name in ["mixed.exe", "ilonly.exe"]:
    rc, rj = ref_json(name); orc, oj = our_json(name)
    check(f"{name} ref bintype", "pe", rj["info"]["bintype"])
    check(f"{name} ours format", "pe", oj["info"]["format"])
    check(f"{name} ours bits", 32, oj["info"]["bits"])

rc, rj = ref_json("garbage.bin"); orc, oj = our_json("garbage.bin")
check("garbage ours null", "null", oj["info"]["format"])
print(f"{ok}/{total}")

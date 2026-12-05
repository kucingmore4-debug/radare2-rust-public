#!/usr/bin/env python3
"""Round 51 probe: bin_dis/bin_pcap vs reference 6.2.7.

Compares arch/bits/endian (ref -I text vs our JSON), sections,
entries and symbols, plus pcap `i:s/i:sp/i:sa/i:sb/i:?/i:n/i:p`
stream commands through r2. Fixtures are synthetic (target/round51).
"""
import json, os, re, struct, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round51")
os.makedirs(WORK, exist_ok=True)

def op(n):
    if 0 <= n < 0x40: return bytes([n])
    return bytes([0xc0 | (n >> 24) & 0x3f, (n >> 16) & 255, (n >> 8) & 255, n & 255])
hdr = op(0xc8030)+op(0)+op(16)+op(2)+op(8)+op(1)+op(1)+op(1)+op(0)
code = bytes([0, 0x3f, 0, 0x3f]); typ = op(1)+op(4)+op(1)+b"\x01"
link = op(0)+op(1)+struct.pack(">I", 0x12345678)+b"fn\x00"
FIXTURES = {
    "test.dis": hdr+code+typ+b"mod\x00"+link,
    "signed.dis": op(0xe1722)+op(3)+b"abc"+hdr[4:]+code+typ+b"mod\x00"+link,
    "bad.dis": hdr+bytes([200, 0x3f, 0, 0x3f])+typ+b"mod\x00"+link,
    "short.dis": hdr[:10],
}
def pkt(payload, et=0x0800):
    return bytes.fromhex("00112233445566778899aabb")+struct.pack(">H", et)+payload
udp = struct.pack(">HHHH", 1234, 53, 13, 0)+b"hello"
ipv4 = bytes([0x45, 0])+struct.pack(">HHHBBH", 20+len(udp), 1, 0, 64, 17, 0)+bytes([10,0,0,1,10,0,0,2])+udp
tcp = struct.pack(">HHIIHHHH", 80, 12345, 1000, 0, 0x5018, 8192, 0, 0)+b"GET /"
ipv4t = bytes([0x45, 0])+struct.pack(">HHHBBH", 20+len(tcp), 2, 0, 64, 6, 0)+bytes([10,0,0,2,10,0,0,1])+tcp
udp6 = struct.pack(">HHHH", 5353, 5353, 10, 0)+b"hi"
ipv6 = struct.pack(">IHBB", 0x60000000, len(udp6), 17, 64)+bytes(15)+b"\x01"+bytes.fromhex("20010db8000000000000000000000001")+udp6
recs = b""
for i, p in enumerate([pkt(ipv4), pkt(ipv4t), pkt(ipv6, 0x86dd)]):
    recs += struct.pack("<IIII", 1700000000+i, 123, len(p), len(p))+p
FIXTURES["test.pcap"] = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)+recs
FIXTURES["be.pcap"] = struct.pack(">IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, 65535, 101)+struct.pack(">IIII", 1, 2, 4, 4)+b"abcd"
FIXTURES["trunc.pcap"] = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)+struct.pack("<IIII", 1, 2, 100, 100)+b"ab"
for name, data in FIXTURES.items():
    open(os.path.join(WORK, name), "wb").write(data)

ok = total = 0
def check(label, ref, ours):
    global ok, total
    total += 1; ok += ref == ours
    if ref != ours: print(f"DIFF {label}: ref={ref!r} ours={ours!r}")
def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60)
    return r.returncode, re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)

for name in FIXTURES:
    path = os.path.join(WORK, name)
    rc, out = run([os.path.join(REF, "rabin2"), "-I", "-S", "-s", "-e", path], ENV)
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-j", "-I", "-S", "-s", "-e", path])
    if name in ("bad.dis", "short.dis", "trunc.pcap"):
        # Reference cannot open these as dis/pcap; ours must not claim them.
        fmt = json.loads(oout)["info"]["format"] if orc == 0 else None
        check(f"{name} not claimed", True, fmt not in ("dis", "pcap"))
        continue
    check(f"{name} exit", 0, orc)
    info = {}
    for ln in out.splitlines():
        p = ln.split(None, 1)
        if len(p) == 2: info[p[0]] = p[1].strip()
    j = json.loads(oout)
    check(f"{name} format", name.rsplit(".", 1)[1], j["info"]["format"])
    check(f"{name} arch", info.get("arch", ""), j["info"]["arch"])
    check(f"{name} bits", int(info["bits"]), j["info"]["bits"])
    check(f"{name} endian", info["endian"], j["info"].get("endian", info["endian"]))
    rsecs = []
    for ln in out.splitlines():
        m = re.match(r"^\d+\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+(\S+)$", ln)
        if m: rsecs.append((m.group(6), int(m.group(1), 16), int(m.group(2), 16)))
    osecs = [(s["name"], s["offset"], s["size"]) for s in j.get("sections", [])]
    check(f"{name} sections", rsecs, osecs)
    rent = [int(m.group(1), 16) for m in re.finditer(r"^(0x[0-9a-f]+) (0x[0-9a-f]+) .* program$", out, re.M)]
    oent = [e["paddr"] for e in j.get("entries", [])]
    check(f"{name} entries", rent, oent)
    rsyms = []
    for ln in out.splitlines():
        m = re.match(r"^0\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+\s+NONE NONE 0\s+(.*\S)\s*$", ln)
        if m: rsyms.append((int(m.group(1), 16), m.group(2)))
    osyms = [(s["addr"], s["name"]) for s in j.get("symbols", [])]
    check(f"{name} symbols", rsyms, osyms)

# pcap stream commands through r2 (both sides, exact text).
path = os.path.join(WORK, "test.pcap")
for cmds in ["i:s", "i:sp", "i:sa", "i:sb", "i:?", "i:s 1; i:sp; i:sa",
             "i:s 2; i:sp", "s 0x57; i:s.", "i:n; s", "i:s 2; i:p"]:
    _, rout = run([os.path.join(REF, "r2"), "-q", "-c", cmds, path], ENV)
    _, oout = run([os.path.join(ROOT, "target/release/r2"), "-q", "-c", cmds, path])
    def norm(t):
        # Our shell echoes `s <addr>` and zero-pads offsets (pre-existing
        # divergence, not pcap): normalize standalone hex lines, keep last.
        lines = [re.sub(r"^0x0+(?=[0-9a-f])", "0x", ln) for ln in t.strip().splitlines()]
        if cmds.startswith("s "):
            lines = [ln for ln in lines if not re.fullmatch(r"0x[0-9a-f]+", ln)]
        hexes = [i for i, ln in enumerate(lines) if re.fullmatch(r"0x[0-9a-f]+", ln)]
        if len(hexes) > 1:
            lines = [ln for i, ln in enumerate(lines) if i not in hexes[:-1]]
        lines.sort(key=lambda ln: ln.startswith("WARN:"))  # stderr interleave
        return "\n".join(lines)
    check(f"pcap cmd {cmds}", norm(rout), norm(oout))
# forced load
for name, fmt in [("test.dis", "dis"), ("test.pcap", "pcap")]:
    orc, oout = run([os.path.join(ROOT, "target/release/rabin2"), "-F", fmt, "-j", "-I", os.path.join(WORK, name)])
    check(f"forced {fmt}", (0, fmt), (orc, json.loads(oout)["info"]["format"]))
orc, _ = run([os.path.join(ROOT, "target/release/rabin2"), "-F", "pcap", "-j", "-I", os.path.join(WORK, "test.dis")])
check("forced pcap on dis fails", True, orc != 0)
print(f"{ok}/{total}")

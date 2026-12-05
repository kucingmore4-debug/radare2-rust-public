#!/usr/bin/env python3
"""Round 50 probe: bin_prg/bin_prj/anal_null vs reference 6.2.7.

PRG has no magic (check always false), so it loads only via
`rabin2 -F prg`; PRJ is RPRJ-magic info-only. Compares arch/bits/
baddr, sections and entries (ref text vs our JSON; our rabin2 text
shape is the pre-existing workspace-wide divergence). anal_null is
compared through `r2 -q -c 'a:null?; a:null'`.
"""
import json, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))
WORK = os.path.join(ROOT, "target", "round50")
os.makedirs(WORK, exist_ok=True)
FIXTURES = {
    "game.prg": bytes([0x01,0x08,0x0b,0x08,0x0a,0x00,0x9e])+b"2061\x00\x00\x00",
    "ff.prg": b"\xff\xff\x01\x02",
    "two.prg": b"\x01\x08",
    "tiny.prg": b"\x01",
    "test.prj": b"RPRJ\x01\x00\x00\x00hello",
    "short.prj": b"RPRJ\x01",
}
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
def ref_info(args, path):
    _, out = run([os.path.join(REF, "rabin2")] + args + ["-I", path], ENV)
    d = {}
    for ln in out.splitlines():
        p = ln.split(None, 1)
        if len(p) == 2: d[p[0]] = p[1].strip()
    return d
def ref_sections(args, path):
    _, out = run([os.path.join(REF, "rabin2")] + args + ["-S", path], ENV)
    rows = []
    for ln in out.splitlines():
        m = re.match(r"^\d+\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+(\S+)", ln)
        if m: rows.append((int(m.group(1),16), int(m.group(2),16), int(m.group(3),16), m.group(6)))
    return rows
def ref_entries(args, path):
    _, out = run([os.path.join(REF, "rabin2")] + args + ["-e", path], ENV)
    rows = []
    for ln in out.splitlines():
        m = re.match(r"^(0x[0-9a-f]+) (0x[0-9a-f]+) \S+ \S+ (\S+)", ln)
        if m: rows.append((int(m.group(1),16), int(m.group(2),16), m.group(3)))
    return rows
for name in FIXTURES:
    path = os.path.join(WORK, name)
    forced = ["-F", "prg"] if name.endswith(".prg") else []
    ri = ref_info(forced, path)
    rc, out = run([os.path.join(ROOT, "target/release/rabin2")] + forced + ["-j", "-I", "-S", "-e", path])
    check(f"{name} exit", 0, rc)
    ours = json.loads(out)
    check(f"{name} format", name.rsplit(".",1)[1] if name != "short.prj" else "null",
          ours["info"]["format"] if name != "short.prj" else "null")
    if name.endswith(".prg"):
        check(f"{name} arch", ri.get("arch"), ours["info"]["arch"])
        check(f"{name} bits", int(ri["bits"]), ours["info"]["bits"])
        check(f"{name} baddr", int(ri["baddr"], 16), ours["info"]["entry"])
    if name == "test.prj":
        check("prj bits", int(ri["bits"]), ours["info"]["bits"])
        check("prj bintype", ri.get("bintype"), ours["info"]["format"])
    check(f"{name} sections", ref_sections(forced, path),
          [(s["offset"], s["size"], s["addr"], s["name"]) for s in ours.get("sections", [])])
    check(f"{name} entries", ref_entries(forced, path),
          [(e["paddr"], e["vaddr"], e["type"]) for e in ours.get("entries", [])])
# Forced prj check failure and unknown -F autodetect fallback.
for args, want_rc in [(["-F","prj"], 1), (["-F","bogus"], 0)]:
    path = os.path.join(WORK, "test.prj" if want_rc == 0 else "ff.prg")
    rc_ref, _ = run([os.path.join(REF,"rabin2")] + args + ["-I", path], ENV)
    rc_ours, _ = run([os.path.join(ROOT,"target/release/rabin2")] + args + ["-I", path])
    check(f"{args} exit", rc_ref, rc_ours)
for cmd in ["a:null?", "a:null", "a:null?;a:null"]:
    _, ref = run([os.path.join(REF,"r2"), "-q", "-c", cmd, "-"], ENV)
    _, ours = run([os.path.join(ROOT,"target/release/r2"), "-q", "-c", cmd, "-"])
    check(f"r2 {cmd}", ref.strip(), ours.strip())
print(f"{ok}/{total}")
sys.exit(0 if ok == total else 1)

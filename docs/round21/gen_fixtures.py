#!/usr/bin/env python3
"""Generate synthetic WebAssembly fixtures for round 21 (parity: wasm).

No real-world binaries: every module is built byte by byte here so
each reference behaviour under test is under our control. The
generator prints the file offset of every function body start
(`code` in the reference's terms) for cross-checking.
"""
import os

FIXDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "tests", "fixtures", "parity21")


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def name(s):
    b = s.encode()
    return uleb(len(b)) + b


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def vec(items):
    return uleb(len(items)) + b"".join(items)


def func_type(params, results):
    return b"\x60" + uleb(len(params)) + bytes(params) + uleb(len(results)) + bytes(results)


def code_body(local_groups, instrs):
    body = uleb(len(local_groups))
    for count, ty in local_groups:
        body += uleb(count) + bytes([ty])
    body += bytes(instrs) + b"\x0b"
    return uleb(len(body)) + body


# ---------------------------------------------------------------- game.wasm
# Rich module: every section kind the reference parses, all four import
# kinds, exports, a start section, element + data segments, a name
# custom section (module subsection FIRST, then function, then local)
# and a second custom section whose name needs the reference's
# _XX_ encoding ("my sect!" -> "my_20_sect_21_").
def game():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    # type section (1): (i32)->i32, ()->()
    out += section(1, vec([func_type([0x7F], [0x7F]), func_type([], [])]))
    # import section (2): env.log func 0, env.tbl table, env.mem memory,
    # env.g0 global
    imports = [
        name("env") + name("log") + b"\x00" + uleb(0),
        name("env") + name("tbl") + b"\x01" + b"\x70" + b"\x00" + uleb(1),
        name("env") + name("mem") + b"\x02" + b"\x00" + uleb(1),
        name("env") + name("g0") + b"\x03" + b"\x7f" + b"\x00",
    ]
    out += section(2, vec(imports))
    # function section (3): two defined funcs, types 0 and 1
    out += section(3, vec([uleb(0), uleb(1)]))
    # table section (4): one funcref table, min 2
    out += section(4, vec([b"\x70" + b"\x00" + uleb(2)]))
    # memory section (5): one memory, min 1
    out += section(5, vec([b"\x00" + uleb(1)]))
    # global section (6): i32 mut0 = 42; f64 mut1 = 0.0
    g1 = b"\x7f\x00" + b"\x41\x2a\x0b"
    g2 = b"\x7c\x01" + b"\x44" + bytes(8) + b"\x0b"
    out += section(6, vec([g1, g2]))
    # export section (7): "main" func 2, "mem" memory 1, "g1" global 1,
    # "hello world" func 1 (name needs _XX_ encoding)
    exports = [
        name("main") + b"\x00" + uleb(2),
        name("mem") + b"\x02" + uleb(1),
        name("g1") + b"\x03" + uleb(1),
        name("hello world") + b"\x00" + uleb(1),
    ]
    out += section(7, vec(exports))
    # start section (8): function 2 (the exported main)
    out += section(8, uleb(2))
    # element section (9): one segment, table 0, offset 0, [func 2]
    out += section(9, vec([uleb(0) + b"\x41\x00\x0b" + uleb(1) + uleb(2)]))
    # code section (10): two bodies; record each body's code offset
    body0 = code_body([], [0x41, 0x01])          # i32.const 1
    body1 = code_body([(1, 0x7F)], [0x20, 0x00])  # local.get 0
    payload = vec([body0, body1])
    sec_start = len(out)
    hdr = bytes([10]) + uleb(len(payload))
    out += hdr + payload
    # code0 = after section header + vec count (1) + body0 size LEB
    # + local-count byte (1, value 0)
    p = sec_start + len(hdr) + 1
    n = 0
    while out[p] & 0x80:
        p += 1
    p += 1  # body0 size LEB
    code0 = p + 1  # local-count byte
    # code1 = code0 + body0 instructions (2: 41 01) + end (1),
    # then body1 size LEB + local-count LEB (1) + locals (2)
    q = code0 + 3
    while out[q] & 0x80:
        q += 1
    q += 1  # body1 size LEB
    code1 = q + 1 + 2  # local-count + one (count, type) group
    print(f"game.wasm: code0 (func idx 1) at 0x{code0:x}, "
          f"code1 (func idx 2) at 0x{code1:x}")
    # data section (11): one active segment, offset 0, "hello wasm\\0world-data\\0"
    data_bytes = b"hello wasm\x00world-data\x00"
    out += section(11, vec([b"\x00" + b"\x41\x00\x0b" + uleb(len(data_bytes)) + data_bytes]))
    # datacount section (12): 1 segment
    out += section(12, uleb(1))
    # tag section (13): one tag, attribute 0, type 0
    out += section(13, vec([b"\x00" + uleb(0)]))
    # custom name section (0) "name": module subsection FIRST, then
    # function, then local. This probes the reference's name parsing:
    # only the first subsection may be read (see docs/round21/parity.md).
    mod_sub = b"\x00" + uleb(len(name("mymod"))) + name("mymod")
    func_map = vec([uleb(1) + name("helper"), uleb(2) + name("main_fn")])
    func_sub = b"\x01" + uleb(len(func_map)) + func_map
    local_map = vec([uleb(1) + vec([uleb(0) + name("x")])])
    local_sub = b"\x02" + uleb(len(local_map)) + local_map
    name_payload = name("name") + mod_sub + func_sub + local_sub
    out += section(0, name_payload)
    # second custom section with a name needing _XX_ encoding
    out += section(0, name("my sect!") + b"\x01\x02\x03")
    return bytes(out)


def name_section(subsections):
    """A custom 'name' section from a list of (id, payload) subsections."""
    payload = name("name")
    for sid, sub in subsections:
        payload += bytes([sid]) + uleb(len(sub)) + sub
    return section(0, payload)


def module_sub(modname):
    sub = name(modname)
    return 0, sub


def func_sub(pairs):
    sub = vec([uleb(i) + name(n) for i, n in pairs])
    return 1, sub


# ---------------------------------------------------------------- minimal.wasm
# One defined function, no imports/exports/start. The name section has
# the module subsection FIRST, then the function subsection naming
# func 0 "only_name": probes whether the reference reads past the
# first name subsection (see docs/round21/parity.md).
def minimal():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    out += section(1, vec([func_type([], [])]))
    out += section(3, vec([uleb(0)]))
    out += section(10, vec([code_body([], [])]))
    out += name_section([module_sub("minmod"), func_sub([(0, "only_name")])])
    return bytes(out)


# ---------------------------------------------------------------- names2.wasm
# Same module as minimal, but the function subsection comes FIRST in
# the name section, then the module subsection.
def names2():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    out += section(1, vec([func_type([], [])]))
    out += section(3, vec([uleb(0)]))
    out += section(10, vec([code_body([], [])]))
    out += name_section([func_sub([(0, "only_name")]), module_sub("minmod")])
    return bytes(out)


# ---------------------------------------------------------------- startimp.wasm
# One imported function + two defined functions, start = 1. In the
# combined index space start 1 is defined func 0, but the reference
# indexes the code vector directly (codes[1] = defined func 1):
# the entry must be the SECOND defined function, not the first.
def startimp():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    out += section(1, vec([func_type([], [])]))
    out += section(2, vec([name("env") + name("f") + b"\x00" + uleb(0)]))
    out += section(3, vec([uleb(0), uleb(0)]))
    out += section(8, uleb(1))
    body0 = code_body([], [0x41, 0x00])
    body1 = code_body([], [0x41, 0x01])
    out += section(10, vec([body0, body1]))
    return bytes(out)


# ---------------------------------------------------------------- globals.wasm
# Globals of every value type, one exported, plus one defined function
# (a code section must exist or the reference reports no symbols at
# all — see docs/round21/parity.md). No start section, so the entry
# falls back to the first code body.
def globals_mod():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    out += section(1, vec([func_type([], [])]))
    # (valtype, mut, init expr)
    globs = [
        (0x7F, 0, b"\x41\x00\x0b"),            # i32 = 0
        (0x7E, 0, b"\x42\x00\x0b"),            # i64 = 0
        (0x7D, 0, b"\x43" + bytes(4) + b"\x0b"),  # f32 = 0.0
        (0x7C, 1, b"\x44" + bytes(8) + b"\x0b"),  # f64 = 0.0, mutable
        (0x7B, 0, b"\xfd\x0c" + bytes(16) + b"\x0b"),  # v128.const
        (0x70, 0, b"\xd0\x70\x0b"),            # funcref = null
        (0x6F, 0, b"\xd0\x6f\x0b"),            # externref = null
    ]
    entries = [bytes([t, m]) + e for t, m, e in globs]
    out += section(6, vec(entries))
    out += section(7, vec([name("gi32") + b"\x03" + uleb(0)]))
    out += section(3, vec([uleb(0)]))
    out += section(10, vec([code_body([], [])]))
    return bytes(out)


# ---------------------------------------------------------------- nocode.wasm
# Imports + globals + a global export, but NO code section: the
# reference lists the imports in -s/-i and nothing else (no global
# symbols, no entry). Pins the symbols_add_code early return.
def nocode():
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    out += section(1, vec([func_type([], [])]))
    out += section(2, vec([name("env") + name("log") + b"\x00" + uleb(0)]))
    out += section(6, vec([b"\x7f\x00" + b"\x41\x2a\x0b"]))
    out += section(7, vec([name("gi32") + b"\x03" + uleb(0)]))
    return bytes(out)


def main():
    os.makedirs(FIXDIR, exist_ok=True)
    for fname, fn in [
        ("game.wasm", game),
        ("minimal.wasm", minimal),
        ("names2.wasm", names2),
        ("startimp.wasm", startimp),
        ("globals.wasm", globals_mod),
        ("nocode.wasm", nocode),
    ]:
        data = fn()
        with open(os.path.join(FIXDIR, fname), "wb") as f:
            f.write(data)
        print(f"wrote {fname} ({len(data)} bytes)")


if __name__ == "__main__":
    main()

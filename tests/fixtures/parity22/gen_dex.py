#!/usr/bin/env python3
"""Generate minimal valid DEX fixtures for round-22 parity work.

No dx/d8/java exists on the VM, so the files are assembled by hand
from the DEX spec (https://source.android.com/docs/core/runtime/dex-format):
112-byte header, string_ids, type_ids, proto_ids, field_ids,
method_ids, class_defs, then the data area (string_data items,
type_lists, class_data, code_items). Checksums are real: SHA-1 over
bytes [32..] and Adler-32 over bytes [12..], like the reference
`r_bin_wr_checksum_update` computes.

Fixtures:
- game.dex: one class Lcom/example/Game; (super Ljava/lang/Object;)
  with a static field, an instance field, a static main() with code,
  a virtual onCreate(Landroid/os/Bundle;)V with code, an abstract
  update()V, plus an import method hashCode()I on Object (no
  class_def for Object) and a plain "Hello, dex!" string.
- nocode.dex: one class with an abstract method only — no code items,
  so the reference takes the no-code section path and reports no entries.
- minimal.dex: header + string/type tables only, no classes/methods.
"""
import hashlib
import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))
OUT = os.path.join(ROOT, "tests", "fixtures", "parity22")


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


class DexBuilder:
    def __init__(self, magic=b"dex\n035\x00"):
        self.magic = magic
        self.strings = []          # bytes (MUTF-8 payload, no NUL)
        self.types = []            # string idx
        self.protos = []           # (shorty_idx, return_type_idx, [param_type_idx])
        self.fields = []           # (class_idx, type_idx, name_idx)
        self.methods = []          # (class_idx, proto_idx, name_idx)
        self.classes = []          # dicts, see add_class
        self.data = bytearray()    # data area (after class_defs)
        self.data_base = None

    def s(self, text):
        b = text.encode("utf-8")
        self.strings.append(b)
        return len(self.strings) - 1

    def t(self, string_idx):
        self.types.append(string_idx)
        return len(self.types) - 1

    def proto(self, shorty_idx, return_idx, params):
        self.protos.append((shorty_idx, return_idx, params))
        return len(self.protos) - 1

    def field(self, class_idx, type_idx, name_idx):
        self.fields.append((class_idx, type_idx, name_idx))
        return len(self.fields) - 1

    def method(self, class_idx, proto_idx, name_idx):
        self.methods.append((class_idx, proto_idx, name_idx))
        return len(self.methods) - 1

    def data_here(self):
        return self.data_base + len(self.data)

    def data_bytes(self, b):
        off = self.data_here()
        self.data += b
        return off

    def string_data(self, idx):
        payload = self.strings[idx]
        return self.data_bytes(uleb(len(payload)) + payload + b"\x00")

    def type_list(self, type_idxs):
        off = self.data_here()
        self.data += struct.pack("<I", len(type_idxs))
        for t in type_idxs:
            self.data += struct.pack("<H", t)
        return off

    def code_item(self, regs, ins, outs, insns):
        off = self.data_here()
        self.data += struct.pack(
            "<HHHHII", regs, ins, outs, 0, 0, len(insns))
        for insn in insns:
            self.data += struct.pack("<H", insn)
        return off

    def class_data(self, sfields, ifields, dmeths, vmeths):
        """Each list holds (idx_delta, access_flags[, code_off])."""
        off = self.data_here()
        self.data += uleb(len(sfields)) + uleb(len(ifields))
        self.data += uleb(len(dmeths)) + uleb(len(vmeths))
        for idx, flags, *_ in sfields:
            self.data += uleb(idx) + uleb(flags)
        for idx, flags, *_ in ifields:
            self.data += uleb(idx) + uleb(flags)
        for idx, flags, code in dmeths:
            self.data += uleb(idx) + uleb(flags) + uleb(code)
        for idx, flags, code in vmeths:
            self.data += uleb(idx) + uleb(flags) + uleb(code)
        return off

    def add_class(self, class_idx, access, super_idx, source_idx,
                  class_data_off):
        self.classes.append((class_idx, access, super_idx, 0,
                             source_idx, 0, class_data_off, 0))

    def build(self):
        # Lay out the id tables; the data area starts after class_defs.
        off = 112
        string_ids_off = off
        off += 4 * len(self.strings)
        type_ids_off = off
        off += 4 * len(self.types)
        proto_ids_off = off
        off += 12 * len(self.protos)
        field_ids_off = off
        off += 8 * len(self.fields)
        method_ids_off = off
        off += 8 * len(self.methods)
        class_defs_off = off
        off += 32 * len(self.classes)
        data_off = off
        self.data_base = data_off

        # Data area contents are laid out lazily by the caller through
        # data_here()/data_bytes(); the caller must have recorded the
        # offsets before calling build(). string_data items are emitted
        # here in string-index order when not already emitted.
        # (Callers emit their own data items first; this fills in the
        # string_data items they did not.)
        body = bytearray()
        body += self.magic
        body += b"\x00" * 4   # checksum (patched below)
        body += b"\x00" * 20  # signature (patched below)
        header_words = [
            0,              # file_size (patched below)
            112,            # header_size
            0x12345678,     # endian_tag
            0, 0,           # link_size, link_off
            0,              # map_off
            len(self.strings), string_ids_off,
            len(self.types), type_ids_off,
            len(self.protos), proto_ids_off,
            len(self.fields), field_ids_off,
            len(self.methods), method_ids_off,
            len(self.classes), class_defs_off,
            len(self.data), data_off,
        ]
        for w in header_words:
            body += struct.pack("<I", w)
        assert len(body) == 112
        for s in self.strings:
            body += struct.pack("<I", 0)  # patched below
        for t in self.types:
            body += struct.pack("<I", t)
        for shorty, ret, _params in self.protos:
            body += struct.pack("<III", shorty, ret, 0)  # params patched below
        for c, t, n in self.fields:
            body += struct.pack("<HHI", c, t, n)
        for c, p, n in self.methods:
            body += struct.pack("<HHI", c, p, n)
        for c in self.classes:
            body += struct.pack("<IIIIIIII", *c)
        assert len(body) == data_off
        body += self.data
        return bytes(body), data_off

    def build_with(self, string_data_offs, proto_params_offs):
        raw, data_off = self.build()
        raw = bytearray(raw)
        # Patch string_ids and proto params offsets.
        off = 112
        for s_off in string_data_offs:
            struct.pack_into("<I", raw, off, s_off)
            off += 4
        proto_base = 112 + 4 * len(self.strings) + 4 * len(self.types)
        for i, p_off in enumerate(proto_params_offs):
            struct.pack_into("<I", raw, proto_base + i * 12 + 8, p_off)
        # file_size
        struct.pack_into("<I", raw, 32, len(raw))
        # SHA-1 over [32..], Adler-32 over [12..]
        raw[12:32] = hashlib.sha1(bytes(raw[32:])).digest()
        struct.pack_into("<I", raw, 8, zlib.adler32(bytes(raw[12:])))
        return bytes(raw)


def game_dex():
    b = DexBuilder()
    s_game = b.s("Lcom/example/Game;")
    s_obj = b.s("Ljava/lang/Object;")
    s_v = b.s("V")
    s_i = b.s("I")
    s_str = b.s("Ljava/lang/String;")
    s_strarr = b.s("[Ljava/lang/String;")
    s_bundle = b.s("Landroid/os/Bundle;")
    s_oncreate = b.s("onCreate")
    s_main = b.s("main")
    s_update = b.s("update")
    s_hash = b.s("hashCode")
    s_score = b.s("score")
    s_name = b.s("name")
    s_src = b.s("Game.java")
    s_vl = b.s("VL")
    s_hello = b.s("Hello, dex!")

    t_game = b.t(s_game)
    t_obj = b.t(s_obj)
    t_v = b.t(s_v)
    t_i = b.t(s_i)
    t_str = b.t(s_str)
    t_strarr = b.t(s_strarr)
    t_bundle = b.t(s_bundle)

    p_void = b.proto(s_v, t_v, [])
    p_main = b.proto(s_vl, t_v, [t_strarr])
    p_int = b.proto(s_i, t_i, [])
    p_oncreate = b.proto(s_vl, t_v, [t_bundle])

    f_score = b.field(t_game, t_i, s_score)
    f_name = b.field(t_game, t_str, s_name)

    m_oncreate = b.method(t_game, p_oncreate, s_oncreate)
    m_main = b.method(t_game, p_main, s_main)
    m_update = b.method(t_game, p_void, s_update)
    m_hash = b.method(t_obj, p_int, s_hash)

    # Data area: string_data items first, then type lists, class data,
    # then code items. Offsets are fixed once data_base is known, so
    # pre-compute the layout by building twice: first pass lays out
    # with a dummy data_base to learn sizes, second pass is real.
    # Simpler: lay out manually with a running offset.
    data_off = (112 + 4 * len(b.strings) + 4 * len(b.types)
                + 12 * len(b.protos) + 8 * len(b.fields)
                + 8 * len(b.methods) + 32 * 1)
    b.data_base = data_off
    string_offs = []
    for i in range(len(b.strings)):
        string_offs.append(b.string_data(i))
    proto_offs = [0, b.type_list([t_strarr]), 0, b.type_list([t_bundle])]
    code_oncreate = b.code_item(2, 2, 0, [0x0E00])
    code_main = b.code_item(2, 1, 0, [0x0012, 0x0E00])
    cd_off = b.class_data(
        [(0, 0x9)], [(1, 0x1)],
        [(1, 0x9, code_main)],
        [(0, 0x1, code_oncreate), (2, 0x401, 0)])
    b.add_class(t_game, 0x1, t_obj, s_src, cd_off)
    return b.build_with(string_offs, proto_offs)


def nocode_dex():
    b = DexBuilder()
    s_game = b.s("Lcom/example/NoCode;")
    s_obj = b.s("Ljava/lang/Object;")
    s_v = b.s("V")
    s_run = b.s("run")
    s_src = b.s("NoCode.java")
    t_game = b.t(s_game)
    t_obj = b.t(s_obj)
    t_v = b.t(s_v)
    p_void = b.proto(s_v, t_v, [])
    b.method(t_game, p_void, s_run)
    data_off = (112 + 4 * len(b.strings) + 4 * len(b.types)
                + 12 * len(b.protos) + 8 * len(b.fields)
                + 8 * len(b.methods) + 32 * 1)
    b.data_base = data_off
    string_offs = [b.string_data(i) for i in range(len(b.strings))]
    cd_off = b.class_data([], [], [], [(0, 0x401, 0)])
    b.add_class(t_game, 0x1, t_obj, s_src, cd_off)
    return b.build_with(string_offs, [0])


def minimal_dex():
    b = DexBuilder()
    s_min = b.s("Lcom/example/Min;")
    s_hello = b.s("Hello, dex!")
    b.t(s_min)
    data_off = 112 + 4 * len(b.strings) + 4 * len(b.types)
    b.data_base = data_off
    string_offs = [b.string_data(i) for i in range(len(b.strings))]
    return b.build_with(string_offs, [])


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, fn in [("game.dex", game_dex),
                     ("nocode.dex", nocode_dex),
                     ("minimal.dex", minimal_dex)]:
        raw = fn()
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(raw)
        print(f"{name}: {len(raw)} bytes")


if __name__ == "__main__":
    main()

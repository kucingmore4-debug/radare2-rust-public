#!/usr/bin/env python3
"""Hand-build JVM .class fixtures for the round-25 java parity probe.

No javac/dx on the VM, so the class files are assembled byte by byte
from the JVM spec (JVMS ch. 4). game.class mirrors the round-22 dex
fixture: one class with a static field, an instance field, a static
main with code, a constructor, a branchy method, and a method with no
Methodref in the constant pool (tests the reference's fallback to the
this-class entry). minimal.class is a class with no members.
truncated.class is game.class cut mid constant-pool (load must fail,
never panic).
"""
import struct
import os

OUT = os.path.dirname(os.path.abspath(__file__))


class CP:
    """Constant-pool builder: indices are 1-based, Long/Double take two."""

    def __init__(self):
        self.entries = []  # (tag, bytes) ; index = position + 1
        self.utf8_cache = {}

    def utf8(self, s):
        if s in self.utf8_cache:
            return self.utf8_cache[s]
        b = s.encode("utf-8")
        idx = len(self.entries) + 1
        self.entries.append((1, struct.pack(">H", len(b)) + b))
        self.utf8_cache[s] = idx
        return idx

    def _add(self, tag, payload):
        idx = len(self.entries) + 1
        self.entries.append((tag, payload))
        return idx

    def klass(self, name):
        return self._add(7, struct.pack(">H", self.utf8(name)))

    def string(self, s):
        return self._add(8, struct.pack(">H", self.utf8(s)))

    def name_and_type(self, name, desc):
        return self._add(12, struct.pack(">HH", self.utf8(name), self.utf8(desc)))

    def fieldref(self, cls, name, desc):
        return self._add(9, struct.pack(">HH", cls, self.name_and_type(name, desc)))

    def methodref(self, cls, name, desc):
        return self._add(10, struct.pack(">HH", cls, self.name_and_type(name, desc)))

    def iface_methodref(self, cls, name, desc):
        return self._add(11, struct.pack(">HH", cls, self.name_and_type(name, desc)))

    def integer(self, v):
        return self._add(3, struct.pack(">i", v))

    def float_(self, v):
        return self._add(4, struct.pack(">f", v))

    def long(self, v):
        idx = self._add(5, struct.pack(">q", v))
        self.entries.append(None)  # second slot
        return idx

    def double(self, v):
        idx = self._add(6, struct.pack(">d", v))
        self.entries.append(None)  # second slot
        return idx

    def serialize(self):
        out = struct.pack(">H", len(self.entries) + 1)
        for e in self.entries:
            if e is None:
                continue
            tag, payload = e
            out += struct.pack(">B", tag) + payload
        return out


def code_attr(cp, max_stack, max_locals, code, exc=None):
    body = struct.pack(">HHI", max_stack, max_locals, len(code)) + code
    body += struct.pack(">H", len(exc or []))
    for (s, e, h, t) in (exc or []):
        body += struct.pack(">HHHH", s, e, h, t)
    body += struct.pack(">H", 0)  # nested attributes count
    return struct.pack(">HI", cp.utf8("Code"), len(body)) + body


def member(flags, name, desc, attrs):
    return struct.pack(">HHHH", flags, name, desc, len(attrs)) + b"".join(attrs)


def build_game():
    cp = CP()
    game = cp.klass("Game")
    obj = cp.klass("java/lang/Object")
    runnable = cp.klass("java/lang/Runnable")
    system = cp.klass("java/lang/System")
    printstream = cp.klass("java/io/PrintStream")
    # Fieldrefs / methodrefs (imports in the reference).
    score_ref = cp.fieldref(game, "score", "I")
    name_ref = cp.fieldref(game, "name", "Ljava/lang/String;")
    count_ref = cp.fieldref(game, "count", "J")
    out_ref = cp.fieldref(system, "out", "Ljava/io/PrintStream;")
    obj_init = cp.methodref(obj, "<init>", "()V")
    game_init = cp.methodref(game, "<init>", "()V")
    game_main = cp.methodref(game, "main", "([Ljava/lang/String;)V")
    game_update = cp.methodref(game, "update", "()V")
    println = cp.methodref(printstream, "println", "(Ljava/lang/String;)V")
    run_ref = cp.iface_methodref(runnable, "run", "()V")
    hello = cp.string("hello")
    cp.integer(42)
    cp.float_(1.5)
    long_idx = cp.long(1234567890123)
    cp.double(2.5)

    fields = []
    fields.append(member(0x0001, cp.utf8("score"), cp.utf8("I"), []))
    fields.append(member(0x0002, cp.utf8("name"), cp.utf8("Ljava/lang/String;"), []))
    # count has a ConstantValue attribute -> attrs.count section.
    cv = struct.pack(">HIH", cp.utf8("ConstantValue"), 2, long_idx)
    fields.append(member(0x0009, cp.utf8("count"), cp.utf8("J"), [cv]))

    methods = []
    # <init>: aload_0, invokespecial Object.<init>, return
    init_code = bytes([0x2A, 0xB7]) + struct.pack(">H", obj_init) + bytes([0xB1])
    methods.append(member(0x0001, cp.utf8("<init>"), cp.utf8("()V"),
                          [code_attr(cp, 1, 1, init_code)]))
    # main: getstatic System.out, ldc "hello", invokevirtual println, return
    main_code = (bytes([0xB2]) + struct.pack(">H", out_ref)
                 + bytes([0x12, hello])
                 + bytes([0xB6]) + struct.pack(">H", println)
                 + bytes([0xB1]))
    methods.append(member(0x0009, cp.utf8("main"), cp.utf8("([Ljava/lang/String;)V"),
                          [code_attr(cp, 2, 1, main_code)]))
    # update: bipush 42; istore_1; iload_1; ifeq +7; iconst_1; goto +3; iconst_0; return
    upd_code = bytes([0x10, 42, 0x3C, 0x1B, 0x99, 0x00, 0x07,
                      0x04, 0xA7, 0x00, 0x03, 0x03, 0xB1])
    methods.append(member(0x0001, cp.utf8("update"), cp.utf8("()V"),
                          [code_attr(cp, 2, 2, upd_code)]))
    # getScore: aload_0; getfield Game.score; ireturn (no Methodref -> fallback)
    gs_code = bytes([0x2A, 0xB4]) + struct.pack(">H", score_ref) + bytes([0xAC])
    methods.append(member(0x0001, cp.utf8("getScore"), cp.utf8("()I"),
                          [code_attr(cp, 1, 1, gs_code)]))

    src = struct.pack(">HIH", cp.utf8("SourceFile"), 2, cp.utf8("Game.java"))
    out = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52)  # minor 0, major 52 (Java 8)
    out += cp.serialize()
    out += struct.pack(">HHH", 0x0021, game, obj)  # access, this, super
    out += struct.pack(">H", 1) + struct.pack(">H", runnable)  # interfaces
    out += struct.pack(">H", len(fields)) + b"".join(fields)
    out += struct.pack(">H", len(methods)) + b"".join(methods)
    out += struct.pack(">H", 1) + src  # class attributes
    return out


def build_minimal():
    cp = CP()
    empty = cp.klass("Empty")
    obj = cp.klass("java/lang/Object")
    src = struct.pack(">HIH", cp.utf8("SourceFile"), 2, cp.utf8("Empty.java"))
    out = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52)
    out += cp.serialize()
    out += struct.pack(">HHH", 0x0021, empty, obj)
    out += struct.pack(">H", 0)  # interfaces
    out += struct.pack(">H", 0)  # fields
    out += struct.pack(">H", 0)  # methods
    out += struct.pack(">H", 1) + src
    return out


def main():
    game = build_game()
    with open(os.path.join(OUT, "game.class"), "wb") as f:
        f.write(game)
    with open(os.path.join(OUT, "minimal.class"), "wb") as f:
        f.write(build_minimal())
    with open(os.path.join(OUT, "truncated.class"), "wb") as f:
        f.write(game[:40])
    print(f"game.class {len(game)} bytes, minimal.class {len(build_minimal())} bytes")


if __name__ == "__main__":
    main()

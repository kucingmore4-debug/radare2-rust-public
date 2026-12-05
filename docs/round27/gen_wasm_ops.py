#!/usr/bin/env python3
"""Generate crates/arch/src/wasm_ops.rs from the reference wasm plugin.

Parses the opcode enums in libr/arch/p/wasm/wasm.h and the four
WasmOpDef tables in libr/arch/p/wasm/wasm.c, emitting one
[Option<&str>; 256] name table per prefix space (core, misc 0xfc,
threads 0xfe, simd 0xfd). Names are kept byte-exact, including the
reference's leading-space quirks (" i64.eq", " f32.copysign"), which
make those mnemonics unassemblable in the reference too.
"""
import re
import sys

REF = "/home/hatch/workspace/reference/radare2/libr/arch/p/wasm"
OUT = "/home/hatch/workspace/radare2-rust/crates/arch/src/wasm_ops.rs"


def parse_enums(text):
    values = {}
    for body in re.findall(r"typedef enum \{(.*?)\} \w+;", text, re.S):
        cur = -1
        for line in body.splitlines():
            line = re.sub(r"//.*", "", line).strip().rstrip(",")
            m = re.match(r"(WASM_OP_\w+)(?:\s*=\s*(0x[0-9a-fA-F]+|\d+))?$", line)
            if not m:
                continue
            cur = int(m.group(2), 0) if m.group(2) else cur + 1
            assert m.group(1) not in values, m.group(1)
            values[m.group(1)] = cur
    return values


def parse_table(text, name, values):
    m = re.search(r"static WasmOpDef %s\[256\] = \{(.*?)\n\};" % name, text, re.S)
    assert m, name
    table = [None] * 256
    for sym, txt in re.findall(
        r"\[(WASM_OP_\w+)\s*\]\s*=\s*\{\s*\"([^\"]*)\"", m.group(1)
    ):
        idx = values[sym]
        assert 0 <= idx < 256, (name, sym, idx)
        assert table[idx] is None, (name, sym)
        table[idx] = txt
    return table


def emit(name, table):
    rows = []
    for i, txt in enumerate(table):
        rows.append("    %s, // 0x%02x" % (("Some(%r)" % txt).replace("'", '"') if txt else "None", i))
    return "pub(crate) const %s: [Option<&str>; 256] = [\n%s\n];\n" % (
        name,
        "\n".join(rows),
    )


def main():
    with open(f"{REF}/wasm.h") as f:
        values = parse_enums(f.read())
    with open(f"{REF}/wasm.c") as f:
        c = f.read()
    tables = [
        ("WASM_CORE", parse_table(c, "opcodes", values)),
        ("WASM_MISC", parse_table(c, "opcodes_misc", values)),
        ("WASM_THREADS", parse_table(c, "opcodes_threads", values)),
        ("WASM_SIMD", parse_table(c, "opcodes_simd", values)),
    ]
    for name, t in tables:
        print(name, sum(1 for x in t if x), "named of 256")
    with open(OUT, "w") as f:
        f.write(
            "// Generated from the reference's libr/arch/p/wasm/{wasm.h,wasm.c}\n"
            "// by docs/round27/gen_wasm_ops.py — do not edit by hand.\n"
            "// Names are byte-exact, including leading-space quirks.\n\n"
        )
        for name, t in tables:
            f.write(emit(name, t))
            f.write("\n")
    print("wrote", OUT)


if __name__ == "__main__":
    sys.exit(main())

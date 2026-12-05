#!/usr/bin/env python3
"""Generate the JVM opcode table for crates/arch/src/fallback.rs from
the reference's shlr/java/ops.c (mechanical transcription, no hand
copying of 256 rows). Emits (name, size) per opcode byte plus the
flow classification derived from the reference's
libr/arch/p/java/plugin.c op-type mapping.
"""
import re
import sys

OPS_C = "/home/hatch/workspace/reference/radare2/shlr/java/ops.c"

# Flow classes from plugin.c: CODEOP_CJMP / CODEOP_JMP / CODEOP_CALL /
# CODEOP_RET / CODEOP_SWITCH / CODEOP_TRAP / CODEOP_SWI, plus the
# load/store and binop groups (not flow-relevant).
CJMP = set(range(0x99, 0xA7)) | {0xC6, 0xC7}
JMP = {0xA7, 0xC8}
CALL = {0xA8, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC5, 0xC9}
RET = {0xA9, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1}
SWITCH = {0xAA, 0xAB}
TRAP = {0xBF}
SWI = {0xCA}


def main():
    src = open(OPS_C).read()
    rows = re.findall(r'\{\s*"([^"]+)",\s*0x([0-9a-fA-F]+),\s*(\d+),', src)
    assert len(rows) == 256, f"expected 256 ops, got {len(rows)}"
    by_byte = {}
    for name, byte, size in rows:
        by_byte[int(byte, 16)] = (name, int(size))
    assert sorted(by_byte) == list(range(256)), "table is not 0x00..0xff"
    out = []
    out.append("// JVM opcode table, generated from the reference's")
    out.append("// shlr/java/ops.c by docs/round25/gen_java_ops.py — do not edit by hand.")
    out.append("// (name, fixed size); tableswitch/lookupswitch (0xaa/0xab) have")
    out.append("// variable size and are computed by decode_java.")
    out.append("const JAVA_OPS: [(&str, u8); 256] = [")
    for b in range(256):
        name, size = by_byte[b]
        out.append(f'    ("{name}", {size}), // 0x{b:02x}')
    out.append("];")
    out.append("")
    out.append("/// Flow class per opcode, from the reference's")
    out.append("/// libr/arch/p/java/plugin.c op-type mapping.")
    out.append("const JAVA_FLOW: [JavaFlow; 256] = [")
    for b in range(256):
        if b in CJMP:
            f = "JavaFlow::Cjmp"
        elif b in JMP:
            f = "JavaFlow::Jmp"
        elif b in CALL:
            f = "JavaFlow::Call"
        elif b in RET:
            f = "JavaFlow::Ret"
        elif b in SWITCH:
            f = "JavaFlow::Switch"
        elif b in TRAP:
            f = "JavaFlow::Trap"
        elif b in SWI:
            f = "JavaFlow::Swi"
        elif b == 0x00:
            f = "JavaFlow::Nop"
        else:
            f = "JavaFlow::Other"
        out.append(f"    {f}, // 0x{b:02x} {by_byte[b][0]}")
    out.append("];")
    print("\n".join(out))


if __name__ == "__main__":
    main()

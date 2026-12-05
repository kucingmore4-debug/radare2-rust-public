#!/usr/bin/env python3
"""Round-27 probe: wasm arch/asm vs the reference.

rasm2 -a wasm -d battery (core/misc/atomic/simd, valid + invalid +
truncated forms) and rasm2 -a wasm assembly battery (core with
immediates, thread bare forms, and the mnemonics the reference
cannot assemble). Our rasm2 -d prefixes "0xADDR  "; stripped.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REF = os.path.expanduser("~/workspace/reference/install/bin/rasm2")
OURS = os.path.join(ROOT, "target", "release", "rasm2")
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.expanduser("~/workspace/reference/install/lib"))

DISASM = [
    "00", "01", "0240", "027f", "037e", "047d", "05", "067c", "0701", "0802",
    "0900", "0a", "0b", "0c00", "0d01", "0e02010002", "0e00ff", "0f", "1005",
    "110100", "1203", "130200", "1801", "19", "1a", "1b", "1c017f", "1c00",
    "1f4000", "1f40010001", "2003", "2104", "2205", "2300", "2401", "2500",
    "2600", "280200", "290300", "360200", "3e0200", "3f00", "4000", "4100",
    "417b", "4185feff77", "42ff7f", "430000c03f", "44000000000000f83f",
    "45", "51", "52", "6a", "8f", "92", "a7", "bf", "c0", "c4", "d070",
    "d06f", "d000", "d1", "d205", "d3", "d4", "d500", "d601",
    "ff", "06", "14", "c5", "d7", "10", "41", "02408080808080808080",
    "fc00", "fc07", "fc080300", "fc0902", "fc0a0000", "fc0b00", "fc0c0100",
    "fc0d01", "fc0e0000", "fc0f00", "fc1000", "fc1100", "fc12", "fc08",
    "fe100200", "fe170200", "fe1e0200", "fe410200", "fe0000", "fe480200",
    "fe03", "fd0f", "fd23", "fd4d", "fd60", "fd80", "fda001", "fd64",
    "fd000200", "fd0b0200", "fd070200", "fd1503", "fd0e",
    "fd0c" + "01" * 16, "fd0d" + "00" * 16, "fd0c0101",
    "fd8c01", "fdb001", "fdff03",
]

ASM = [
    "trap", "nop", "block", "block (result i32)", "loop (result f64)",
    "if", "else", "try", "catch 1", "throw 2", "end", "br 0", "br_if 1",
    "brtable 2 1 0 2", "return", "call 5", "call_indirect 1 0",
    "return_call 3", "drop", "select", "get_local 3", "set_local 4",
    "tee_local 5", "get_global 0", "set_global 1", "table.get 0",
    "i32.load 2 0", "i64.store 3 16", "current_memory", "grow_memory 0",
    "i32.const -5", "i32.const 2147483648", "i64.const -123456789",
    "f32.const 1.5", "f64.const -0.25", "i32.eqz", "i32.add", "f64.sqrt",
    "i32.wrap/i64", "ref.null funcref", "ref.null externref", "ref.func 5",
    "br_on_null 0", "i32.extend8_s", "atomic.notify", "i32.atomic.load",
    # The reference cannot assemble these:
    "i64.eq", "i64.ne", "f32.copysign", "i8x16.splat",
    "i32.trunc_sat_f32_s", "select (1 typed)", "try_table", "bogus",
    "call", "call -1", "i32.load 2", "block (result i8)",
]


def run(cmd, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def main():
    passed = failed = 0
    for hexs in DISASM:
        _, ref, _ = run([REF, "-a", "wasm", "-d", hexs], ENV)
        _, ours, _ = run([OURS, "-a", "wasm", "-d", hexs])
        ours_lines = []
        for line in ours.splitlines():
            parts = line.split(None, 1)
            ours_lines.append(parts[1] if len(parts) > 1 else line)
        ours = "\n".join(ours_lines).strip()
        if ref.strip() == ours:
            passed += 1
        else:
            failed += 1
            print(f"DISASM {hexs}: ref={ref.strip()!r} ours={ours!r}")
    for text in ASM:
        rrc, ref, _ = run([REF, "-a", "wasm", text], ENV)
        orc, ours, _ = run([OURS, "-a", "wasm", text])
        # Both must agree on success/failure and on the bytes.
        if (rrc == 0) == (orc == 0) and (rrc != 0 or ref == ours):
            passed += 1
        else:
            failed += 1
            print(f"ASM {text!r}: ref=({rrc},{ref!r}) ours=({orc},{ours!r})")
    print(f"{passed}/{passed + failed} probe cases match")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

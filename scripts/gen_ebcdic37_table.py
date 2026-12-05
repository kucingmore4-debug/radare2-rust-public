#!/usr/bin/env python3
"""Transcribe the EBCDIC (code page 37) to ASCII table from the
reference `libr/magic/ascmagic.c` (`ebcdic_to_ascii`) into
`crates/bin/src/ebcdic37.rs`, for the s390 bin plugin
(`r_magic_from_ebcdic` in `libr/bin/p/bin_s390.c`).

Run from the repo root: `python3 scripts/gen_ebcdic37_table.py`
"""
import os
import re

REF = os.path.expanduser("~/workspace/reference/radare2/libr/magic/ascmagic.c")
OUT = os.path.expanduser("~/workspace/radare2-rust/crates/bin/src/ebcdic37.rs")

src = open(REF).read()
m = re.search(r"ebcdic_to_ascii\[\] = \{(.*?)\};", src, re.S)
assert m, "ebcdic_to_ascii table not found"
body = m.group(1)

# Tokens are decimal numbers or C char literals ('x', '\\', '\'',
# '"', ' ', ...). Strip // comments first.
body = re.sub(r"//[^\n]*", "", body)
toks = re.findall(r"'((?:\\.|[^'\\]))'|(\d+)", body)
values = []
for ch, num in toks:
    if num:
        values.append(int(num))
    else:
        if ch.startswith("\\"):
            esc = {"\\": 92, "'": 39, '"': 34, "n": 10, "t": 9, "r": 13, "0": 0}[ch[1]]
            values.append(esc)
        else:
            assert len(ch) == 1, ch
            values.append(ord(ch))
assert len(values) == 256, f"expected 256 entries, got {len(values)}"

lines = ["/// EBCDIC (code page 37) to ASCII table, transcribed from",
         "/// the reference `libr/magic/ascmagic.c` (`ebcdic_to_ascii`)",
         "/// by `scripts/gen_ebcdic37_table.py`. Used by the s390 bin",
         "/// plugin (`r_magic_from_ebcdic`).",
         "#[rustfmt::skip]",
         "pub(crate) const EBCDIC_TO_ASCII: [u8; 256] = ["]
for i in range(0, 256, 16):
    row = ", ".join(str(v) for v in values[i:i + 16])
    lines.append(f"    {row},")
lines.append("];")
open(OUT, "w").write("\n".join(lines) + "\n")
print(f"wrote {OUT} ({len(values)} entries)")

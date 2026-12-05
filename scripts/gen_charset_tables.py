#!/usr/bin/env python3
"""Generate crates/crypto/src/charset_tables.rs from the reference
radare2 charset tables (read-only; the reference tree is never modified).

The tables are data: each entry maps a UTF-8 string to the byte(s) that
encode it in that charset. The generator transcribes them mechanically
from libr/muta/p/muta_charset_*.c so a typo cannot creep in by hand.

Usage: python3 scripts/gen_charset_tables.py
"""
import re
import sys
from pathlib import Path

REF = Path.home() / "workspace/reference/radare2/libr/muta/p"
OUT = Path(__file__).resolve().parent.parent / "crates/crypto/src/charset_tables.rs"

TABLES = [
    ("muta_charset_iso8859_1.c", "iso8859_1_table", "ISO8859_1_TABLE"),
    ("muta_charset_cyrillic_windows.c", "cp1251_table", "CP1251_TABLE"),
    ("muta_charset_greek_windows.c", "cp1253_table", "CP1253_TABLE"),
    ("muta_charset_macintosh.c", "macroman_table", "MACROMAN_TABLE"),
    ("muta_charset_pokemon.c", "pokemon_table", "POKEMON_TABLE"),
    ("muta_charset_pokered.c", "pokered_table", "POKERED_TABLE"),
]

ARRAYS = [
    ("muta_charset_ebcdic37.c", "ebcdic37_to_ascii", "EBCDIC37_TO_ASCII"),
    ("muta_charset_ebcdic37.c", "ascii_to_ebcdic37", "ASCII_TO_EBCDIC37"),
    ("muta_charset_ebcdic37.c", "unicode_to_ebcdic37", "UNICODE_TO_EBCDIC37"),
]


def unescape_c_string(raw: str) -> str:
    out = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            mapping = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
            elif nxt == "x":
                out.append(chr(int(raw[i + 2 : i + 4], 16)))
                i += 4
            else:
                raise ValueError(f"unsupported escape \\{nxt} in {raw!r}")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def rust_str(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{{{ord(ch):x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def parse_byte_token(tok: str) -> int:
    tok = tok.strip()
    if not tok:
        raise ValueError("empty byte token")
    if tok.startswith("0x") or tok.startswith("0X"):
        return int(tok, 16)
    if tok.startswith("'") and tok.endswith("'") and len(tok) >= 3:
        inner = unescape_c_string(tok[1:-1])
        if len(inner) != 1:
            raise ValueError(f"bad char literal {tok!r}")
        return ord(inner)
    return int(tok, 10)


ENTRY_RE = re.compile(
    r'\{\s*"((?:[^"\\]|\\.)*)"\s*,\s*\{([^}]*)\}\s*,\s*(\d+)\s*\}'
)


def parse_table(path: Path, c_name: str) -> list:
    text = path.read_text(encoding="utf-8")
    m = re.search(
        re.escape(c_name) + r"\[\] = \{(.*?)\n\};", text, re.DOTALL
    )
    if not m:
        raise ValueError(f"table {c_name} not found in {path}")
    body = m.group(1)
    entries = []
    for em in ENTRY_RE.finditer(body):
        key = unescape_c_string(em.group(1))
        byts = [parse_byte_token(t) for t in em.group(2).split(",")]
        count = int(em.group(3))
        if len(byts) != count:
            raise ValueError(
                f"{c_name}: entry {key!r} has {len(byts)} bytes but count {count}"
            )
        entries.append((key, byts))
    if not entries:
        raise ValueError(f"table {c_name} parsed empty")
    return entries


def split_array_tokens(body: str) -> list:
    # Split on commas, but not on the comma inside a ',' char literal.
    toks = []
    cur = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "'":
            j = i + 1
            while j < len(body):
                if body[j] == "\\":
                    j += 2
                    continue
                if body[j] == "'":
                    break
                j += 1
            cur.append(body[i : j + 1])
            i = j + 1
        elif c == ",":
            toks.append("".join(cur))
            cur = []
            i += 1
        else:
            cur.append(c)
            i += 1
    if "".join(cur).strip():
        toks.append("".join(cur))
    return [t for t in toks if t.strip()]


def parse_array(path: Path, c_name: str) -> list:
    text = path.read_text(encoding="utf-8")
    m = re.search(
        re.escape(c_name) + r"\[256\] = \{(.*?)\n\};", text, re.DOTALL
    )
    if not m:
        raise ValueError(f"array {c_name} not found in {path}")
    body = m.group(1)
    # Strip C comments, then split on commas.
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.DOTALL)
    toks = split_array_tokens(body)
    vals = [parse_byte_token(t) for t in toks]
    if len(vals) != 256:
        raise ValueError(f"{c_name}: got {len(vals)} values, want 256")
    return vals


def fmt_bytes(byts: list) -> str:
    return "&[" + ", ".join(f"0x{b:02x}" for b in byts) + "]"


def main() -> int:
    lines = []
    lines.append("//! Charset tables, generated by `scripts/gen_charset_tables.py`")
    lines.append("//! from the reference `libr/muta/p/muta_charset_*.c` tables.")
    lines.append("//! Each entry maps a UTF-8 string to the byte(s) encoding it.")
    lines.append("//! Do not edit by hand; re-run the generator instead.")
    lines.append("")
    lines.append("/// One table entry: the UTF-8 text and its encoded bytes.")
    lines.append("pub type CharsetEntry = (&'static str, &'static [u8]);")
    lines.append("")
    total = 0
    for fname, c_name, rs_name in TABLES:
        entries = parse_table(REF / fname, c_name)
        total += len(entries)
        lines.append(f"/// {c_name} from `{fname}` ({len(entries)} entries).")
        lines.append(f"pub static {rs_name}: &[CharsetEntry] = &[")
        for key, byts in entries:
            lines.append(f"    ({rust_str(key)}, {fmt_bytes(byts)}),")
        lines.append("];")
        lines.append("")
    for fname, c_name, rs_name in ARRAYS:
        vals = parse_array(REF / fname, c_name)
        lines.append(f"/// {c_name} from `{fname}`.")
        lines.append(f"pub static {rs_name}: [u8; 256] = [")
        for i in range(0, 256, 16):
            row = ", ".join(f"0x{v:02x}" for v in vals[i : i + 16])
            lines.append(f"    {row},")
        lines.append("];")
        lines.append("")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT} ({total} table entries + 3 x 256-byte maps)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

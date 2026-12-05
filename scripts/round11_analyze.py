#!/usr/bin/env python3
"""Round 11 analysis: classify round-10 only-ref addresses on the game
fixtures, to decide which recovery scans are worth implementing.

Reads the saved round-10 afl outputs (target/r2diff-ref10/<tag>.d/),
computes address overlap, and for each only-ref address on armeabi
libgame checks:
  - is it a symbol address?
  - is it a vtable slot target (a word in a read-only data section
    whose run passes the vtable header check)?
  - is it the value of a literal-pool word loaded by an `ldr [pc]`
    in .text (ARM or Thumb)?
  - does the address (or addr|1) appear as any word anywhere in the
    file at all?

Usage: python3 scripts/round11_analyze.py [--out target/r2diff-ref11-iter]
"""
import argparse
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FIXTURES = [
    ("arm64-v8a", "libgame.so"),
    ("armeabi-v7a", "libgame.so"),
    ("arm64-v8a", "libcocos2dcpp.so"),
    ("armeabi-v7a", "libcocos2dcpp.so"),
]
SAVED = os.path.join(ROOT, "target", "r2diff-ref10")


def parse_afl(text, side):
    out = {}
    for ln in text.splitlines():
        ln = ANSI.sub("", ln).strip()
        if not ln or ln.startswith("analyzed"):
            continue
        if side == "rust":
            m = re.match(r"0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2), 16))
        else:
            m = re.match(r"0x([0-9a-f]+)\s+\d+\s+(\d+)\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16)] = (m.group(3), int(m.group(2)))
    return out


def parse_sections(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"\s*0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s*(.*)$", ln)
        if m and m.group(4).strip():
            out[m.group(4).strip()] = (
                int(m.group(1), 16),
                int(m.group(2), 16),
                int(m.group(3), 16),
            )
    return out


def parse_symbols(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"\s*0x([0-9a-f]+)\s+(?:0x[0-9a-f]+\s+)?(\S.*)$", ln)
        if m:
            out.setdefault(int(m.group(1), 16), []).append(m.group(2).strip())
    return out


def section_bytes(path, sections):
    data = open(path, "rb").read()
    out = {}
    for name, (addr, off, size) in sections.items():
        out[name] = (addr, data[off : off + size])
    return out


def arm_ldr_literal_targets(text_addr, text):
    """(pool_addr -> value) for ARM `ldr Rt, [pc, #+/-imm12]` in .text."""
    out = {}
    for i in range(0, len(text) - 3, 4):
        w = struct.unpack_from("<I", text, i)[0]
        if (w & 0x0F7F0000) == 0x051F0000 or (w & 0x0F7F0000) == 0x059F0000:
            # cond 0101 U 001 1111 imm12: bits 27-20 0x59 (U=1) / 0x51 (U=0)
            op = (w >> 20) & 0xFF
            if op not in (0x59, 0x51):
                continue
            rn = (w >> 16) & 0xF
            if rn != 0xF:
                continue
            imm = w & 0xFFF
            insn = text_addr + i
            base = (insn + 8) & ~3
            pool = base + imm if op == 0x59 else base - imm
            off = pool - text_addr
            if 0 <= off + 4 <= len(text):
                out[pool] = struct.unpack_from("<I", text, off)[0]
    return out


def thumb_ldr_literal_targets(text_addr, text):
    """(pool_addr -> value) for Thumb `ldr Rt, [pc, #imm8*4]` in .text."""
    out = {}
    for i in range(0, len(text) - 1, 2):
        h = struct.unpack_from("<H", text, i)[0]
        if (h & 0xF800) == 0x4800:
            imm = (h & 0xFF) * 4
            insn = text_addr + i
            pool = ((insn + 4) & ~3) + imm
            off = pool - text_addr
            if 0 <= off + 4 <= len(text):
                out[pool] = struct.unpack_from("<I", text, off)[0]
    return out


def aarch64_ldr_literal_targets(text_addr, text):
    """(pool_addr -> value) for AArch64 `ldr Rt, [pc, #imm19*4]`."""
    out = {}
    for i in range(0, len(text) - 3, 4):
        w = struct.unpack_from("<I", text, i)[0]
        if (w & 0x7C000000) == 0x58000000:
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            insn = text_addr + i
            pool = insn + imm * 4
            off = pool - text_addr
            if 0 <= off + 8 <= len(text):
                out[pool] = struct.unpack_from("<Q", text, off)[0]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "r2diff-ref11-iter"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    for abi, name in FIXTURES:
        tag = f"{abi}-{name}"
        d = os.path.join(SAVED, f"{tag}.d")
        rust = parse_afl(open(os.path.join(d, "rust-r2_aaa;afl.txt")).read(), "rust")
        ref = parse_afl(open(os.path.join(d, "ref-r2_aaa;afl.txt")).read(), "ref")
        sections = parse_sections(open(os.path.join(d, "rust-rabin2_-S.txt")).read())
        symbols = parse_symbols(open(os.path.join(d, "rust-rabin2_-s.txt")).read())
        r, f = set(rust), set(ref)
        both, oo, oref = r & f, r - f, f - r
        agree = sum(1 for a in both if rust[a][0] == ref[a][0])
        print(f"== {tag}: ref {len(f)} ours {len(r)} both {len(both)} "
              f"only-ours {len(oo)} only-ref {len(oref)} "
              f"agree {agree}/{len(both)} ({100.0 * agree / max(len(both), 1):.1f}%)")
        if abi != "armeabi-v7a" or name != "libgame.so":
            continue
        fixture = os.path.join(ROOT, "tests", "fixtures", abi, name)
        secs = section_bytes(fixture, sections)
        text_addr, text = secs[".text"]
        exec_ranges = [(a, a + s) for (a, o, s) in sections.values()
                       if a != 0 and s > 0 and
                       (a, o, s) and True]
        # executable ranges from section names known exec: use .text* only
        exec_ranges = []
        for sname, (a, o, s) in sections.items():
            if sname.startswith(".text") or sname.startswith(".init"):
                exec_ranges.append((a, a + s))
        in_exec = lambda a: any(lo <= a < hi for lo, hi in exec_ranges)
        arm_pool = arm_ldr_literal_targets(text_addr, text)
        thumb_pool = thumb_ldr_literal_targets(text_addr, text)
        pool_targets = set()
        for pool, val in list(arm_pool.items()) + list(thumb_pool.items()):
            pool_targets.add(val & ~1)
        # every word in the file (any section) equal to addr or addr|1
        all_words = set()
        for sname, (a, b) in secs.items():
            for i in range(0, len(b) - 3, 4):
                all_words.add(struct.unpack_from("<I", b, i)[0] & ~1)
        # vtable slot targets: words in read-only data sections that
        # point into exec, in runs whose header passes the typeinfo
        # check (same shape as r2anal::vtable_names, simplified: run
        # of >=1 exec pointers preceded by a typeinfo pointer whose
        # name pointer reads a mangled name).
        vtable_targets = set()
        rodata_names = [n for n in secs if n in
                        (".rodata", ".rdata", ".data.rel.ro", ".data.rel.ro.local")
                        or n.endswith("__const")]
        sec_list = [(a, b) for n, (a, b) in secs.items()]
        for sname in rodata_names:
            base, b = secs[sname]
            i = 0
            while i + 4 <= len(b):
                w = struct.unpack_from("<I", b, i)[0] & ~1
                if not in_exec(w):
                    i += 4
                    continue
                j = i
                while j + 4 <= len(b):
                    wj = struct.unpack_from("<I", b, j)[0] & ~1
                    if in_exec(wj):
                        j += 4
                    else:
                        break
                n = (j - i) // 4
                if n >= 1 and i >= 8:
                    hdr = base + i - 4
                    ti = struct.unpack_from("<I", b, i - 4)[0]
                    # ti points at typeinfo: [ott, name_ptr]; name_ptr
                    # -> mangled name starting with a letter/digit.
                    ti_off = None
                    for (sb, sb_bytes) in sec_list:
                        if sb <= ti < sb + len(sb_bytes):
                            ti_off = ti - sb
                            ti_bytes = sb_bytes
                            break
                    ok = False
                    if ti_off is not None and ti_off + 8 <= len(ti_bytes):
                        name_ptr = struct.unpack_from("<I", ti_bytes, ti_off + 4)[0]
                        for (sb, sb_bytes) in sec_list:
                            if sb <= name_ptr < sb + len(sb_bytes):
                                no = name_ptr - sb
                                end = sb_bytes.find(b"\x00", no)
                                if end != -1:
                                    nm = sb_bytes[no:end]
                                    if nm and all(
                                        c in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$"
                                        for c in nm
                                    ) and nm[:1].isalnum():
                                        ok = True
                                break
                    if ok:
                        for k in range(n):
                            vtable_targets.add(
                                struct.unpack_from("<I", b, i + 4 * k)[0] & ~1)
                i = max(j, i + 4)
        buckets = {"symbol": 0, "vtable": 0, "pool": 0, "any_word": 0, "none": 0}
        samples = {k: [] for k in buckets}
        for a in sorted(oref):
            if a in symbols:
                b = "symbol"
            elif a in vtable_targets:
                b = "vtable"
            elif a in pool_targets:
                b = "pool"
            elif a in all_words:
                b = "any_word"
            else:
                b = "none"
            buckets[b] += 1
            if len(samples[b]) < 10:
                samples[b].append((hex(a), ref[a][0]))
        print(f"  only-ref classification: {buckets}")
        for k, v in samples.items():
            if v:
                print(f"    {k}: {v}")
        # false-positive check for the pool scan: pool targets in exec
        # that are in NEITHER side's afl
        pool_in_exec = {t for t in pool_targets if in_exec(t)}
        neither = pool_in_exec - r - f
        in_ref_only = pool_in_exec & oref
        in_both = pool_in_exec & both
        in_ours_only = pool_in_exec & oo
        print(f"  pool targets in exec: {len(pool_in_exec)} "
              f"(both {len(in_both)}, only-ref {len(in_ref_only)}, "
              f"only-ours {len(in_ours_only)}, neither {len(neither)})")
        print(f"    neither samples: {[hex(a) for a in sorted(neither)[:12]]}")
        # the __func slot from the task
        slot = 0x10AFAAC
        print(f"  slot 0x10afaac: ours={hex(slot) in [hex(a) for a in rust]} "
              f"ref={slot in ref} ref_name={ref.get(slot)} "
              f"rust_name={rust.get(slot)} vtable={slot in vtable_targets} "
              f"pool={slot in pool_targets} symbol={slot in symbols}")
        # save full sets for later use
        json.dump({
            "tag": tag, "ref": len(f), "ours": len(r), "both": len(both),
            "only_ours": sorted(hex(a) for a in oo),
            "only_ref": sorted(hex(a) for a in oref),
            "agree": agree,
            "rust_names": {hex(a): v[0] for a, v in rust.items()},
            "ref_names": {hex(a): v[0] for a, v in ref.items()},
            "pool_in_exec_neither": sorted(hex(a) for a in neither),
            "vtable_targets": sorted(hex(a) for a in vtable_targets),
        }, open(os.path.join(args.out, f"{tag}.overlap.json"), "w"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Differential driver: run the Rust tools and the reference build on the
same fixture copies and compare outputs.

Usage:
  scripts/diff_ref.py [--out DIR] [--fixtures arm64-v8a/libgame.so,...]

Every fixture is copied into a fresh scratch dir first; the originals are
never written to. Reference binaries need LD_LIBRARY_PATH set to the
reference lib dir (they carry no rpath). Results go under
target/r2diff-ref by default; --out keeps them. A summary table is printed
and written to summary.tsv in the output dir.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST = os.path.join(ROOT, "target", "release")
REFBIN = os.environ.get("R2REF_BIN") or os.path.expanduser("~/workspace/reference/install/bin")
REFLIB = os.environ.get("R2REF_LIB") or os.path.expanduser("~/workspace/reference/install/lib")

FIXTURES = [
    ("arm64-v8a", "libUE4.so"),
    ("arm64-v8a", "libcocos2dcpp.so"),
    ("arm64-v8a", "libgame.so"),
    ("armeabi-v7a", "libUE4.so"),
    ("armeabi-v7a", "libcocos2dcpp.so"),
    ("armeabi-v7a", "libgame.so"),
]

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(cmd, env_extra=None, timeout=600):
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"


def ref_env():
    return {"LD_LIBRARY_PATH": REFLIB}


def strip_ansi(s):
    return ANSI.sub("", s)


def lines(s):
    return [ln for ln in strip_ansi(s).splitlines() if ln.strip()]


def norm_words(s):
    return sorted(set(re.findall(r"[A-Za-z0-9_.$]+", strip_ansi(s))))


class Case:
    def __init__(self, name, rust_cmd, ref_cmd, compare="exact", timeout=600):
        self.name = name
        self.rust_cmd = rust_cmd
        self.ref_cmd = ref_cmd
        self.compare = compare
        self.timeout = timeout


def section_set(text, side):
    """(name, vaddr, size) rows. Ref is a table, rust is `addr offset size name`.
    The reference `size` column is the on-disk size (0 for .bss); the
    virtual size is what our size carries, so compare against vsize."""
    rows = set()
    for ln in lines(text):
        if side == "ref":
            m = re.match(
                r"\s*\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+\S+\s+0x[0-9a-f]+\s+\S+\s+(\S+)",
                ln,
            )
            if m:
                rows.add((m.group(3), int(m.group(1), 16), int(m.group(2), 16)))
            elif re.match(r"\s*0\s+0x0+\s+0x0\s+0x0+\s+0x0\s+-", ln):
                rows.add(("", 0, 0))
        else:
            m = re.match(
                r"\s*0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s*(.*)$", ln
            )
            if m:
                rows.add((m.group(3).strip(), int(m.group(1), 16), int(m.group(2), 16)))
    return rows


def sym_set(text, side):
    """(name, vaddr) rows. Ref tables carry nth/paddr/vaddr (or nth/vaddr
    for imports); rust is `addr size name`. A `----------` address reads
    as 0, matching our unresolved imports."""
    rows = set()
    for ln in lines(text):
        if side == "ref":
            m = re.match(
                r"\s*\d+\s+(?:0x[0-9a-f]+|-+)\s+(0x[0-9a-f]+|-+)\s+\S+\s+\S+\s+\d+\s+(.+?)\s*$",
                ln,
            )
            if m:
                name = m.group(2).split()[0]
                addr = 0 if m.group(1) == "-" * 10 else int(m.group(1), 16)
                rows.add((name, addr))
                continue
            m = re.match(
                r"\s*\d+\s+(0x[0-9a-f]+|-+)\s+\S+\s+\S+\s+(.+?)\s*$", ln
            )
            if m:
                name = m.group(2).split()[-1]
                addr = 0 if m.group(1) == "-" * 10 else int(m.group(1), 16)
                rows.add((name, addr))
        else:
            m = re.match(r"\s*0x([0-9a-f]+)\s+(?:0x[0-9a-f]+\s+)?(\S.*)$", ln)
            if m and m.group(2).strip() not in ("symbols:", "imports:", "exports:"):
                rows.add((m.group(2).strip(), int(m.group(1), 16)))
            elif re.match(r"\s*-+\s+(?:0x[0-9a-f]+\s+)?(\S+)\s*$", ln):
                m2 = re.match(r"\s*-+\s+(?:0x[0-9a-f]+\s+)?(\S+)\s*$", ln)
                rows.add((m2.group(1).strip(), 0))
    return rows


def string_set(text, side):
    """String texts. Ref tables carry nth/paddr/vaddr/len/size/section/type/string."""
    rows = set()
    for ln in lines(text):
        if side == "ref":
            m = re.match(
                r"\s*\d+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+\d+\s+\d+\s+\S+\s+\S+\s+(.+)$",
                ln,
            )
            if m:
                rows.add(m.group(1))
        else:
            m = re.match(r"\s*0x[0-9a-f]+\s+(.+)$", ln)
            if m:
                rows.add(m.group(1))
    return rows


def disasm_rows(text, side):
    """(addr, mnemonic, operands) per instruction line, either side."""
    rows = []
    ansi = re.compile(r"\x1b\[[0-9;]*m")
    for ln in lines(text):
        ln = ansi.sub("", ln)
        ln = ln.split(";--")[0]
        if side == "rust":
            m = re.search(r"0x([0-9a-f]+)\s+([a-z][a-z0-9.]*)\s*(.*)$", ln)
        else:
            m = re.search(
                r"0x([0-9a-f]+)\s+(?:[0-9a-f]{2}(?:[0-9a-f]{2})*\s+)?([a-z][a-z0-9.]*)\s*(.*)$",
                ln,
            )
        if m and m.group(2) not in ("section", "entry0"):
            ops = re.sub(r"\s+", " ", m.group(3)).strip()
            ops = ops.split(";")[0].strip()
            ops = ops.replace("#", "")
            rows.append((int(m.group(1), 16), m.group(2), ops))
    return rows


def compare(case, rust_out, ref_out):
    """Return (verdict, detail) where verdict is match/mismatch/error."""
    r_out, r_err = rust_out[1], rust_out[2]
    f_out, f_err = ref_out[1], ref_out[2]
    if rust_out[0] != 0:
        return "rust-error", f"rust exit {rust_out[0]}: {r_err[:200]}"
    if ref_out[0] != 0:
        return "ref-error", f"ref exit {ref_out[0]}: {f_err[:200]}"
    kind = case.compare
    if kind == "exact":
        return (
            ("match", "")
            if lines(r_out) == lines(f_out)
            else ("mismatch", f"{len(lines(r_out))} vs {len(lines(f_out))} lines")
        )
    if kind == "sections":
        r, f = section_set(r_out, "rust"), section_set(f_out, "ref")
        if r == f:
            return "match", f"{len(r)} sections"
        return (
            "mismatch",
            f"rust {len(r)} ref {len(f)}; only-rust {sorted(r-f)[:5]} only-ref {sorted(f-r)[:5]}",
        )
    if kind == "symbols":
        r, f = sym_set(r_out, "rust"), sym_set(f_out, "ref")
        if r == f:
            return "match", f"{len(r)} symbols"
        return (
            "mismatch",
            f"rust {len(r)} ref {len(f)}; only-rust {len(r-f)} only-ref {len(f-r)}",
        )
    if kind == "strings":
        r, f = string_set(r_out, "rust"), string_set(f_out, "ref")
        if r == f:
            return "match", f"{len(r)} strings"
        return (
            "mismatch",
            f"rust {len(r)} ref {len(f)}; only-rust {len(r-f)} only-ref {len(f-r)}",
        )
    if kind == "disasm":
        r, f = disasm_rows(r_out, "rust"), disasm_rows(f_out, "ref")
        if r == f:
            return "match", f"{len(r)} insns"
        common = sum(1 for a, b in zip(r, f) if a == b)
        return (
            "mismatch",
            f"rust {len(r)} ref {len(f)} insns; {common} identical in order; rust[:3]={r[:3]} ref[:3]={f[:3]}",
        )
    if kind == "hashone":
        def digest(out, algo):
            m = re.search(re.escape(algo) + r":\s+([0-9a-f]+)", out)
            return m.group(1) if m else None

        algo = case.name.split()[-1]
        rd, fd = digest(r_out, algo), digest(f_out, algo)
        if rd is None or fd is None:
            return "mismatch", f"no digest found rust={rd} ref={fd}"
        return ("match", rd) if rd == fd else ("mismatch", f"rust={rd} ref={fd}")
    if kind == "hash":
        rd = dict(re.findall(r"(\w+):\s+([0-9a-f]+)", r_out))
        fd = dict(re.findall(r"(\w+):\s+([0-9a-f]+)", f_out))
        shared = set(rd) & set(fd)
        bad = [a for a in shared if rd[a] != fd[a]]
        if not bad:
            return "match", f"{len(shared)} shared algos agree"
        return "mismatch", f"differ: {bad} rust={ {a: rd[a] for a in bad} } ref={ {a: fd[a] for a in bad} }"
    if kind == "info":
        def fields(out):
            d = {}
            for ln in lines(out):
                m = re.match(r"(\S+)\s+(.+)$", ln)
                if m:
                    d[m.group(1)] = m.group(2).strip()
            return d

        rd, fd = fields(r_out), fields(f_out)
        r_parts = (rd.get("arch", "").split() + ["", ""])[:2]
        r_arch, r_bits = r_parts
        f_arch = fd.get("arch", "")
        f_bits = fd.get("bits", "")
        f_machine = fd.get("machine", "")
        if f_arch == "arm" and f_bits == "64" and "aarch64" in f_machine:
            f_arch = "arm64"
        elif f_arch == "x86" and f_bits == "64":
            f_arch = "x86_64"
        elif f_arch == "arm" and f_bits == "16":
            # The reference reports its disassembler default mode (Thumb)
            # for 32-bit ARM; ours reports the file bitness.
            f_bits = "32"
        f_fmt = fd.get("bintype") or re.sub(r"\d+$", "", fd.get("format", ""))
        shared = {}
        if r_arch and f_arch:
            shared["arch"] = (r_arch, f_arch)
        if r_bits and f_bits:
            shared["bits"] = (r_bits, f_bits)
        if rd.get("format") and f_fmt:
            shared["format"] = (rd["format"], f_fmt)
        bad = [k for k, (a, b) in shared.items() if a != b]
        ref_only = sorted(set(fd) - set(rd) - {"machine", "bintype"})
        rust_only = sorted(set(rd) - set(fd))
        detail = f"shared agree: {sorted(shared)}; ref-only: {ref_only}; rust-only: {rust_only}"
        if bad:
            return "mismatch", f"differ: {bad} {detail}"
        return "match", detail
    if kind == "words":
        r, f = set(norm_words(r_out)), set(norm_words(f_out))
        if r == f:
            return "match", f"{len(r)} words"
        return (
            "mismatch",
            f"rust {len(r)} ref {len(f)} words; only-rust {len(r-f)} only-ref {len(f-r)}",
        )
    raise ValueError(kind)


def build_cases(abi, name, copy):
    R = RUST
    B = REFBIN
    base = os.path.basename(copy)
    cases = [
        Case("rabin2 -I", [f"{R}/rabin2", "-I", copy], [f"{B}/rabin2", "-I", copy], "info"),
        Case("rabin2 -S", [f"{R}/rabin2", "-S", copy], [f"{B}/rabin2", "-S", copy], "sections"),
        Case("rabin2 -s", [f"{R}/rabin2", "-s", copy], [f"{B}/rabin2", "-s", copy], "symbols"),
        Case("rabin2 -i", [f"{R}/rabin2", "-i", copy], [f"{B}/rabin2", "-i", copy], "symbols"),
        Case("rabin2 -E", [f"{R}/rabin2", "-E", copy], [f"{B}/rabin2", "-E", copy], "symbols"),
        Case("rabin2 -z", [f"{R}/rabin2", "-z", copy], [f"{B}/rabin2", "-z", copy], "strings"),
        Case("r2 i", [f"{R}/r2", "-q", "-c", "i", copy], [f"{B}/r2", "-q", "-c", "i", copy], "info"),
        Case("r2 iS", [f"{R}/r2", "-q", "-c", "iS", copy], [f"{B}/r2", "-q", "-c", "iS", copy], "sections"),
        Case("r2 is", [f"{R}/r2", "-q", "-c", "is", copy], [f"{B}/r2", "-q", "-c", "is", copy], "symbols"),
        Case("r2 iz", [f"{R}/r2", "-q", "-c", "iz", copy], [f"{B}/r2", "-q", "-c", "iz", copy], "strings"),
        Case("r2 pd 10 @ entry", None, None, "disasm"),
        Case("r2 aaa;afl", [f"{R}/r2", "-q", "-c", "aaa; afl", copy], [f"{B}/r2", "-q", "-c", "aaa; afl", copy], "words"),
        Case("r2 / string", None, None, "words"),
    ]
    # One case per shared hash algorithm: the reference `-a all` runs
    # dozens of slow hashes (ssdeep and friends) on large files.
    for algo in ["md5", "sha1", "sha256", "sha384", "sha512", "crc32", "adler32"]:
        cases.append(
            Case(
                f"rahash2 -a {algo}",
                [f"{R}/rahash2", "-a", algo, copy],
                [f"{B}/rahash2", "-a", algo, copy],
                "hashone",
            )
        )
    return cases


def entry_addr(copy):
    rc, out, _ = run([f"{RUST}/rabin2", "-I", copy])
    m = re.search(r"entry 0x([0-9a-f]+)", out)
    return int(m.group(1), 16) if m else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "target", "r2diff-ref"))
    ap.add_argument("--fixtures", default="")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    fixtures = FIXTURES
    if args.fixtures:
        wanted = {tuple(x.split("/", 1)) for x in args.fixtures.split(",")}
        fixtures = [f for f in FIXTURES if f in wanted]
    only = set(args.only.split(",")) if args.only else None

    summary = []
    for abi, name in fixtures:
        src = os.path.join(ROOT, "tests", "fixtures", abi, name)
        work = os.path.join(args.out, f"{abi}-{name}.d")
        os.makedirs(work, exist_ok=True)
        copy = os.path.join(work, name)
        shutil.copyfile(src, copy)
        entry = entry_addr(copy)
        cases = build_cases(abi, name, copy)
        # Commands needing the entry address filled in per fixture.
        for c in cases:
            if c.name == "r2 pd 10 @ entry":
                cmd = f"pd 10 @ 0x{entry:x}"
                c.rust_cmd = [f"{RUST}/r2", "-q", "-c", cmd, copy]
                c.ref_cmd = [f"{REFBIN}/r2", "-q", "-c", cmd, copy]
            if c.name == "r2 / string":
                c.rust_cmd = [f"{RUST}/r2", "-q", "-c", "/ JNI_OnLoad", copy]
                c.ref_cmd = [f"{REFBIN}/r2", "-q", "-c", "/ JNI_OnLoad", copy]
        for c in cases:
            if only and c.name not in only:
                continue
            r = run(c.rust_cmd, timeout=c.timeout)
            f = run(c.ref_cmd, env_extra=ref_env(), timeout=c.timeout)
            verdict, detail = compare(c, r, f)
            tag = f"{abi}-{name}"
            print(f"{tag}\t{c.name}\t{verdict}\t{detail}", flush=True)
            summary.append((tag, c.name, verdict, detail))
            with open(os.path.join(work, f"rust-{c.name.replace(' ', '_').replace('/', 'slash')}.txt"), "w") as fh:
                fh.write(r[1])
                if r[2]:
                    fh.write("\n[stderr]\n" + r[2])
            with open(os.path.join(work, f"ref-{c.name.replace(' ', '_').replace('/', 'slash')}.txt"), "w") as fh:
                fh.write(f[1])
                if f[2]:
                    fh.write("\n[stderr]\n" + f[2])
        shutil.rmtree(work, ignore_errors=False) if False else None
    with open(os.path.join(args.out, "summary.tsv"), "w") as fh:
        for row in summary:
            fh.write("\t".join(row) + "\n")
    n_match = sum(1 for r in summary if r[2] == "match")
    print(f"TOTAL {len(summary)} cases, {n_match} match, {len(summary) - n_match} mismatch/error")
    return 0


if __name__ == "__main__":
    sys.exit(main())

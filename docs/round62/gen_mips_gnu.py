#!/usr/bin/env python3
"""Generate crates/arch/src/mips_gnu_gen.rs from the reference binutils
tables (libr/arch/p/mips_gnu/{mips,mips16,micromips}-opc.c, mips-dis.c).

Opcode tables come from the C dumper (target/round62/scratch/dump_tables.c
-> mips_tables{0,1,2}.txt); operand decoders, register maps and register
name tables are parsed from the C sources directly.

Usage: python3 docs/round62/gen_mips_gnu.py
"""
import re
import sys
from pathlib import Path

REF = Path.home() / "workspace/reference/radare2/libr/arch/p/mips_gnu"
SCRATCH = Path.home() / "workspace/radare2-rust/target/round62/scratch"
OUT = Path.home() / "workspace/radare2-rust/crates/arch/src/mips_gnu_gen.rs"

REG_TYPES = {
    "GP": "Gp", "FP": "Fp", "CCC": "Ccc", "VEC": "Vec", "ACC": "Acc",
    "COPRO": "Copro", "HW": "Hw", "VF": "Vf", "VI": "Vi",
    "R5900_ACC": "R5900Acc", "R5900_Q": "R5900Q", "R5900_R": "R5900R",
    "R5900_I": "R5900I", "MSA": "Msa", "MSA_CTRL": "MsaCtrl",
}

SPECIAL_KINDS = {
    "SAVE_RESTORE_LIST": "SaveRestoreList",
    "NON_ZERO_REG": "NonZeroReg",
    "PERF_REG": "PerfReg",
    "MDMX_IMM_REG": "MdmxImmReg",
    "CLO_CLZ_DEST": "CloClzDest",
    "LWM_SWM_LIST": "LwmSwmList",
    "ENTRY_EXIT_LIST": "EntryExitList",
    "PC": "Pc",
    "REG28": "Reg28",
    "VU0_SUFFIX": "Vu0Suffix",
    "VU0_MATCH_SUFFIX": "Vu0MatchSuffix",
    "IMM_INDEX": "ImmIndex",
    "REG_INDEX": "RegIndex",
    "SAME_RS_RT": "SameRsRt",
    "REPEAT_PREV_REG": "RepeatPrevReg",
    "REPEAT_DEST_REG": "RepeatDestReg",
    "ADDIUSP_INT": "AddiuspInt",
}


def num(tok):
    return int(tok.strip(), 0)


def boolean(tok):
    return "true" if tok.strip() == "TRUE" else "false"


def rust_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def decode_c_char(raw):
    """Decode a C char literal body (no surrounding quotes)."""
    if raw.startswith("\\"):
        return {"\\": 0x5C, "'": 0x27, '"': 0x22, "n": 0x0A, "t": 0x09,
                "0": 0x00}.get(raw[1:], ord(raw[1]))
    return ord(raw)


def rust_char(byte):
    if 32 <= byte < 127 and byte not in (0x27, 0x5C):
        return "b'%s'" % chr(byte)
    if byte == 0x27:
        return "b'\\''"
    if byte == 0x5C:
        return "b'\\\\'"
    return "0x%02x" % byte


def expand_macro(name, args):
    """Expand one operand-construction macro into a Rust MipsOperand literal."""
    a = [x.strip() for x in args]
    if name == "INT_BIAS":
        size, lsb, maxv, bias, shift, ph = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: %s, shift: %s, print_hex: %s }"
                % (num(size), num(lsb), num(maxv), num(bias), num(shift), boolean(ph)))
    if name == "INT_ADJ":
        size, lsb, maxv, shift, ph = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: 0, shift: %s, print_hex: %s }"
                % (num(size), num(lsb), num(maxv), num(shift), boolean(ph)))
    if name == "UINT":
        size, lsb = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: 0, shift: 0, print_hex: false }"
                % (num(size), num(lsb), (1 << num(size)) - 1))
    if name == "SINT":
        size, lsb = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: 0, shift: 0, print_hex: false }"
                % (num(size), num(lsb), (1 << (num(size) - 1)) - 1))
    if name == "HINT":
        size, lsb = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: 0, shift: 0, print_hex: true }"
                % (num(size), num(lsb), (1 << num(size)) - 1))
    if name == "BIT":
        size, lsb, bias = a
        return ("Int { size: %s, lsb: %s, max_val: %s, bias: %s, shift: 0, print_hex: true }"
                % (num(size), num(lsb), (1 << num(size)) - 1, num(bias)))
    if name == "MAPPED_INT":
        size, lsb, mp, ph = a
        return ("MappedInt { size: %s, lsb: %s, map: %s, print_hex: %s }"
                % (num(size), num(lsb), mp.upper(), boolean(ph)))
    if name == "MSB":
        size, lsb, bias, add_lsb, opsize = a
        return ("Msb { size: %s, lsb: %s, bias: %s, add_lsb: %s, opsize: %s }"
                % (num(size), num(lsb), num(bias), boolean(add_lsb), num(opsize)))
    if name in ("REG", "OPTIONAL_REG"):
        size, lsb, bank = a
        opt = "true" if name == "OPTIONAL_REG" else "false"
        return ("Reg { size: %s, lsb: %s, reg_type: RegType::%s, map: None, optional: %s }"
                % (num(size), num(lsb), REG_TYPES[bank], opt))
    if name in ("MAPPED_REG", "OPTIONAL_MAPPED_REG"):
        size, lsb, bank, mp = a
        opt = "true" if name == "OPTIONAL_MAPPED_REG" else "false"
        return ("Reg { size: %s, lsb: %s, reg_type: RegType::%s, map: Some(%s), optional: %s }"
                % (num(size), num(lsb), REG_TYPES[bank], mp.upper(), opt))
    if name == "REG_PAIR":
        size, lsb, bank, mp = a
        return ("RegPair { size: %s, lsb: %s, reg_type: RegType::%s, map1: %s1, map2: %s2 }"
                % (num(size), num(lsb), REG_TYPES[bank], mp.upper(), mp.upper()))
    if name == "PCREL":
        size, lsb, signed, shift, align, isa_bit, flip = a
        maxv = (1 << (num(size) - (1 if boolean(signed) else 0))) - 1
        return ("Pcrel { size: %s, lsb: %s, max_val: %s, shift: %s, align_log2: %s, "
                "include_isa_bit: %s, flip_isa_bit: %s }"
                % (num(size), num(lsb), maxv, num(shift), num(align),
                   boolean(isa_bit), boolean(flip)))
    if name == "JUMP":
        size, lsb, shift = a
        return ("Pcrel { size: %s, lsb: %s, max_val: %s, shift: %s, align_log2: %s, "
                "include_isa_bit: true, flip_isa_bit: false }"
                % (num(size), num(lsb), (1 << num(size)) - 1, num(shift),
                   num(size) + num(shift)))
    if name == "JALX":
        size, lsb, shift = a
        return ("Pcrel { size: %s, lsb: %s, max_val: %s, shift: %s, align_log2: %s, "
                "include_isa_bit: true, flip_isa_bit: true }"
                % (num(size), num(lsb), (1 << num(size)) - 1, num(shift),
                   num(size) + num(shift)))
    if name == "BRANCH":
        size, lsb, shift = a
        return ("Pcrel { size: %s, lsb: %s, max_val: %s, shift: %s, align_log2: 0, "
                "include_isa_bit: true, flip_isa_bit: false }"
                % (num(size), num(lsb), (1 << (num(size) - 1)) - 1, num(shift)))
    if name == "SPECIAL":
        size, lsb, typ = a
        return ("Special { size: %s, lsb: %s, kind: SpecialKind::%s }"
                % (num(size), num(lsb), SPECIAL_KINDS[typ]))
    if name == "PREV_CHECK":
        size, lsb, gt, lt, eq, zero = a
        return ("CheckPrev { size: %s, lsb: %s, gt_ok: %s, lt_ok: %s, eq_ok: %s, zero_ok: %s }"
                % (num(size), num(lsb), boolean(gt), boolean(lt),
                   boolean(eq), boolean(zero)))
    raise ValueError("unknown macro %s(%s)" % (name, args))


CASE_RE = re.compile(
    r"case\s+'((?:\\.|[^'\\]))'\s*:\s*([A-Z_]+)\s*\(([^)]*)\)")


def parse_two_char_decoder(text, fname):
    """Parse decode_mips_operand / decode_micromips_operand.

    Returns {byte: operand-literal} for single-char cases and
    {(byte, byte): operand-literal} for nested p[1] cases.
    """
    start = text.index(fname)
    body = text[start:text.index("\n}\n", start)]
    single, nested = {}, {}
    outer = None
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("case '"):
            m = re.match(r"case\s+'((?:\\.|[^'\\]))'\s*:\s*(.*)$", stripped)
            if not m:
                raise ValueError("unparsed case line: %r" % line)
            ch = decode_c_char(m.group(1))
            rest = m.group(2)
            if rest.startswith("switch") or (
                    rest == "" and i + 1 < len(lines)
                    and lines[i + 1].strip().startswith("switch")):
                outer = ch
                i += 1
                continue
            mm = re.match(r"([A-Z_]+)\s*\(([^)]*)\)", rest)
            if not mm:
                raise ValueError("unparsed case body: %r" % line)
            lit = expand_macro(mm.group(1), mm.group(2).split(","))
            if outer is not None:
                nested[(outer, ch)] = lit
            else:
                single[ch] = lit
        elif stripped == "break;":
            outer = None
        i += 1
    return single, nested


def parse_mips16_decoder(text):
    """Parse decode_mips16_operand: (common, extended, plain) dicts."""
    start = text.index("decode_mips16_operand")
    body = text[start:text.index("\n}\n", start)]
    # Split into the three switches.
    common_txt = body[:body.index("if (extended_p)")]
    ext_txt = body[body.index("if (extended_p)"):body.index("else")]
    plain_txt = body[body.index("else"):]
    out = []
    for seg in (common_txt, ext_txt, plain_txt):
        d = {}
        for m in CASE_RE.finditer(seg):
            d[decode_c_char(m.group(1))] = expand_macro(
                m.group(2), m.group(3).split(","))
        out.append(d)
    return out  # common, extended, plain


def extract_names(text, name):
    m = re.search(
        r"static const char \*const %s\[32\]\s*=\s*\{([^}]*)\};" % name,
        text, re.S)
    if not m:
        raise ValueError("name table %s not found" % name)
    return re.findall(r'"([^"]*)"', m.group(1))


def extract_maps(text):
    maps = {}
    for m in re.finditer(
            r"static (?:unsigned char|int) (\w+_map\d?)\[\] = \{([^}]*)\};",
            text, re.S):
        name, body = m.group(1), m.group(2)
        vals = [int(v.strip(), 0) for v in body.split(",") if v.strip()]
        if name in maps and maps[name] != vals:
            raise ValueError("conflicting map %s" % name)
        maps[name] = vals
    return maps


def main():
    mips_c = (REF / "mips-opc.c").read_text()
    mips16_c = (REF / "mips16-opc.c").read_text()
    micro_c = (REF / "micromips-opc.c").read_text()
    dis_c = (REF / "mips-dis.c").read_text()

    tables = {}
    for i, name in enumerate(("MIPS_OPS", "MIPS16_OPS", "MICROMIPS_OPS")):
        txt = (SCRATCH / ("mips_tables%d.txt" % i)).read_text()
        m = re.search(r"pub const %s.*?\];" % name, txt, re.S)
        if not m:
            raise ValueError("table %s missing from dump" % name)
        tables[name] = m.group(0)
    isa_m = re.search(r"pub const MIPS_ISA_TABLE.*?\];",
                      (SCRATCH / "mips_tables0.txt").read_text(), re.S)
    isa_table = isa_m.group(0)

    mips_single, mips_nested = parse_two_char_decoder(
        mips_c, "decode_mips_operand")
    micro_single, micro_nested = parse_two_char_decoder(
        micro_c, "decode_micromips_operand")
    m16_common, m16_ext, m16_plain = parse_mips16_decoder(mips16_c)

    maps = {}
    for src in (mips_c, mips16_c, micro_c):
        maps.update(extract_maps(src))

    names = {}
    for tbl in ("mips_gpr_names_oldabi", "mips_fpr_names_numeric",
                "mips_cp0_names_numeric", "mips_cp1_names_numeric",
                "mips_hwr_names_numeric", "msa_control_names"):
        names[tbl] = extract_names(dis_c, tbl)

    out = []
    out.append("// Generated by docs/round62/gen_mips_gnu.py from the reference")
    out.append("// binutils tables (libr/arch/p/mips_gnu/{mips,mips16,micromips}-opc.c,")
    out.append("// mips-dis.c). Do not edit by hand; regenerate.")
    out.append("")
    out.append("/// One row of a binutils opcode table.")
    out.append("#[derive(Clone, Copy, Debug)]")
    out.append("pub struct MipsOp {")
    out.append("    pub name: &'static str,")
    out.append("    pub args: &'static str,")
    out.append("    pub match_: u64,")
    out.append("    pub mask: u64,")
    out.append("    pub pinfo: u64,")
    out.append("    pub pinfo2: u64,")
    out.append("    pub membership: u64,")
    out.append("    pub ase: u64,")
    out.append("    pub exclusions: u64,")
    out.append("}")
    out.append("")
    for name in ("MIPS_OPS", "MIPS16_OPS", "MICROMIPS_OPS"):
        if name == "MICROMIPS_OPS":
            # Not wired up yet: microMIPS needs cpu plumbing (see mips_gnu.rs).
            out.append("#[allow(dead_code)]")
        out.append(tables[name])
        out.append("")
    out.append(isa_table)
    out.append("")
    out.append("// Default disassembly config: set_default_mips_dis_options gives")
    out.append("// loongson2f (ISA_MIPS3 | INSN_LOONGSON_2F, ASE_LOONGSON_MMI).")
    out.append("pub const MIPS_ISA: u32 = 3 | 0x8000_0000;")
    out.append("pub const MIPS_ASE: u32 = 0x0020_0000;")
    out.append("// CPU_LOONGSON_2F is 3002; opcode_is_member folds its bit")
    out.append("// (INSN_LOONGSON_2F) into the exclusions/membership checks.")
    out.append("pub const MIPS_ISA_MASK: u32 = 0x1f;")
    out.append("pub const INSN_MACRO: u64 = 0xffff_ffff;")
    out.append("pub const INSN2_SHORT_ONLY: u64 = 0x0001_0000;")
    out.append("pub const INSN2_VU0_CHANNEL_SUFFIX: u64 = 0x0000_4000;")
    out.append("pub const FP_S: u64 = 0x0100_0000;")
    out.append("pub const FP_D: u64 = 0x0200_0000;")
    out.append("pub const INSN_5400: u64 = 0x0100_0000;")
    out.append("pub const MIPS_SVRS_ALL_ARGS: u32 = 0xe;")
    out.append("pub const MIPS_SVRS_ALL_STATICS: u32 = 0xb;")
    out.append("pub const MIPS16_MASK_RX: u32 = 0x7;")
    out.append("pub const MIPS16_SH_RX: u32 = 8;")
    out.append("pub const MIPS16_MASK_RY: u32 = 0x7;")
    out.append("pub const MIPS16_SH_RY: u32 = 5;")
    out.append("pub const MIPS16_MASK_RZ: u32 = 0x7;")
    out.append("pub const MIPS16_SH_RZ: u32 = 2;")
    out.append("")
    out.append("#[derive(Clone, Copy, Debug, PartialEq, Eq)]")
    out.append("pub enum RegType {")
    out.append("    Gp, Fp, Ccc, Vec, Acc, Copro, Hw, Vf, Vi,")
    out.append("    R5900Acc, R5900Q, R5900R, R5900I, Msa, MsaCtrl,")
    out.append("}")
    out.append("")
    out.append("#[derive(Clone, Copy, Debug, PartialEq, Eq)]")
    out.append("pub enum SpecialKind {")
    out.append("    SaveRestoreList, NonZeroReg, PerfReg, MdmxImmReg, CloClzDest,")
    out.append("    #[allow(dead_code)] // microMIPS-only constructors for now")
    out.append("    LwmSwmList,")
    out.append("    EntryExitList, Pc, Reg28, Vu0Suffix, Vu0MatchSuffix,")
    out.append("    ImmIndex, RegIndex, SameRsRt,")
    out.append("    #[allow(dead_code)] // microMIPS-only constructors for now")
    out.append("    RepeatPrevReg, RepeatDestReg, AddiuspInt,")
    out.append("}")
    out.append("")
    out.append("/// One decoded operand descriptor (a `struct mips_operand`).")
    out.append("#[derive(Clone, Copy, Debug, PartialEq, Eq)]")
    out.append("pub enum MipsOperand {")
    out.append("    Int { size: u32, lsb: u32, max_val: u32, bias: i32, shift: u32, print_hex: bool },")
    out.append("    #[allow(dead_code)] // microMIPS-only constructor for now")
    out.append("    MappedInt { size: u32, lsb: u32, map: &'static [i32], print_hex: bool },")
    out.append("    Msb { size: u32, lsb: u32, bias: i32, add_lsb: bool, opsize: u32 },")
    out.append("    Reg { size: u32, lsb: u32, reg_type: RegType, map: Option<&'static [u8]>, optional: bool },")
    out.append("    #[allow(dead_code)] // microMIPS-only constructor for now")
    out.append("    RegPair { size: u32, lsb: u32, reg_type: RegType, map1: &'static [u8], map2: &'static [u8] },")
    out.append("    Pcrel { size: u32, lsb: u32, max_val: u32, shift: u32, align_log2: u32, include_isa_bit: bool, flip_isa_bit: bool },")
    out.append("    CheckPrev { size: u32, lsb: u32, gt_ok: bool, lt_ok: bool, eq_ok: bool, zero_ok: bool },")
    out.append("    Special { size: u32, lsb: u32, kind: SpecialKind },")
    out.append("}")
    out.append("")
    out.append("impl MipsOperand {")
    out.append("    pub fn size(self) -> u32 {")
    out.append("        match self {")
    out.append("            MipsOperand::Int { size, .. }")
    out.append("            | MipsOperand::MappedInt { size, .. }")
    out.append("            | MipsOperand::Msb { size, .. }")
    out.append("            | MipsOperand::Reg { size, .. }")
    out.append("            | MipsOperand::RegPair { size, .. }")
    out.append("            | MipsOperand::Pcrel { size, .. }")
    out.append("            | MipsOperand::CheckPrev { size, .. }")
    out.append("            | MipsOperand::Special { size, .. } => size,")
    out.append("        }")
    out.append("    }")
    out.append("    pub fn lsb(self) -> u32 {")
    out.append("        match self {")
    out.append("            MipsOperand::Int { lsb, .. }")
    out.append("            | MipsOperand::MappedInt { lsb, .. }")
    out.append("            | MipsOperand::Msb { lsb, .. }")
    out.append("            | MipsOperand::Reg { lsb, .. }")
    out.append("            | MipsOperand::RegPair { lsb, .. }")
    out.append("            | MipsOperand::Pcrel { lsb, .. }")
    out.append("            | MipsOperand::CheckPrev { lsb, .. }")
    out.append("            | MipsOperand::Special { lsb, .. } => lsb,")
    out.append("        }")
    out.append("    }")
    out.append("}")
    out.append("")
    for name, vals in sorted(maps.items()):
        ty = "i32" if name.startswith("int_") else "u8"
        if name in ("int_b_map", "int_c_map", "reg_28_map", "reg_h_map1",
                    "reg_h_map2", "reg_mn_map", "reg_q_map"):
            # microMIPS-only maps for now.
            out.append("#[allow(dead_code)]")
        out.append("pub const %s: &[%s] = &[%s];"
                   % (name.upper(), ty, ", ".join(str(v) for v in vals)))
    out.append("")
    for tbl, const in (
            ("mips_gpr_names_oldabi", "MIPS_GPR_NAMES_OLDABI"),
            ("mips_fpr_names_numeric", "MIPS_FPR_NAMES_NUMERIC"),
            ("mips_cp0_names_numeric", "MIPS_CP0_NAMES_NUMERIC"),
            ("mips_cp1_names_numeric", "MIPS_CP1_NAMES_NUMERIC"),
            ("mips_hwr_names_numeric", "MIPS_HWR_NAMES_NUMERIC"),
            ("msa_control_names", "MSA_CONTROL_NAMES")):
        vals = ", ".join(rust_str(s) for s in names[tbl])
        out.append("pub const %s: &[&str] = &[%s];" % (const, vals))
    out.append("")

    def emit_decoder(fname, single, nested, doc):
        out.append(doc)
        if fname == "decode_micromips_operand":
            # Not wired up yet: microMIPS needs cpu plumbing (see mips_gnu.rs).
            out.append("#[allow(dead_code)]")
        out.append("pub fn %s(p: &[u8]) -> Option<MipsOperand> {" % fname)
        out.append("    let c0 = *p.first()?;")
        out.append("    match c0 {")
        for ch in sorted(single):
            out.append("        %s => Some(MipsOperand::%s)," % (rust_char(ch), single[ch]))
        # nested groups, keyed by outer char
        groups = {}
        for (c0, c1), lit in nested.items():
            groups.setdefault(c0, []).append((c1, lit))
        for c0 in sorted(groups):
            out.append("        %s => {" % rust_char(c0))
            out.append("            let c1 = *p.get(1)?;")
            out.append("            match c1 {")
            for c1, lit in sorted(groups[c0]):
                out.append("                %s => Some(MipsOperand::%s)," % (rust_char(c1), lit))
            out.append("                _ => None,")
            out.append("            }")
            out.append("        }")
        out.append("        _ => None,")
        out.append("    }")
        out.append("}")
        out.append("")

    emit_decoder("decode_mips_operand", mips_single, mips_nested,
                 "/// `decode_mips_operand` (mips-opc.c): 32-bit operand descriptors.")
    emit_decoder("decode_micromips_operand", micro_single, micro_nested,
                 "/// `decode_micromips_operand` (micromips-opc.c).")
    emit_m16 = []
    emit_m16.append("/// `decode_mips16_operand` (mips16-opc.c).")
    emit_m16.append("pub fn decode_mips16_operand(ty: u8, extended: bool) -> Option<MipsOperand> {")
    emit_m16.append("    match ty {")
    for ch in sorted(m16_common):
        emit_m16.append("        %s => Some(MipsOperand::%s)," % (rust_char(ch), m16_common[ch]))
    emit_m16.append("        _ => {")
    emit_m16.append("            if extended {")
    emit_m16.append("                match ty {")
    for ch in sorted(m16_ext):
        emit_m16.append("                    %s => Some(MipsOperand::%s)," % (rust_char(ch), m16_ext[ch]))
    emit_m16.append("                    _ => None,")
    emit_m16.append("                }")
    emit_m16.append("            } else {")
    emit_m16.append("                match ty {")
    for ch in sorted(m16_plain):
        emit_m16.append("                    %s => Some(MipsOperand::%s)," % (rust_char(ch), m16_plain[ch]))
    emit_m16.append("                    _ => None,")
    emit_m16.append("                }")
    emit_m16.append("            }")
    emit_m16.append("        }")
    emit_m16.append("    }")
    emit_m16.append("}")
    emit_m16.append("")
    out.extend(emit_m16)

    OUT.write_text("\n".join(out))
    print("wrote %s (%d lines)" % (OUT, len(out)))
    print("mips decoder: %d single + %d nested cases"
          % (len(mips_single), len(mips_nested)))
    print("micromips decoder: %d single + %d nested cases"
          % (len(micro_single), len(micro_nested)))
    print("mips16 decoder: %d common + %d extended + %d plain cases"
          % (len(m16_common), len(m16_ext), len(m16_plain)))
    print("maps: %s" % ", ".join(sorted(maps)))


if __name__ == "__main__":
    main()

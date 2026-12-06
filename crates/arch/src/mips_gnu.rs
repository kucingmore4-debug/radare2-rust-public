//! MIPS (GNU binutils) disassembler: default 32-bit MIPS + MIPS16.
//!
//! A faithful port of the reference `mips_gnu` plugin's disassembly path
//! (`libr/arch/p/mips_gnu/mips-dis.c`, `print_insn_mips` /
//! `print_insn_mips16`), driven by the generated binutils tables in
//! [`crate::mips_gnu_gen`]. Default config is the reference's
//! `set_default_mips_dis_options`: loongson2f ISA/ASE, oldabi GPR names,
//! numeric FPR/CP0/CP1/HWR names, aliases on.
//!
//! microMIPS (`cpu=micro`) is not wired up: our `rasm2 -c cpu` is
//! assembly-only and there is no cpu plumbing for disassembly. The
//! micromips table and operand decoder are generated but unused until
//! then.

use crate::error::{Error, Result};
use crate::mips_gnu_gen::*;
use crate::{Endian, Instruction};

/// Per-instruction print state, mirroring `struct mips_print_arg_state`.
#[derive(Default, Clone, Copy)]
struct PrintState {
    last_int: u32,
    last_reg_type: Option<RegType>,
    last_regno: u32,
    dest_regno: u32,
    seen_dest: bool,
}

fn seen_register(state: &mut PrintState, regno: u32, reg_type: RegType) {
    state.last_reg_type = Some(reg_type);
    state.last_regno = regno;
    if !state.seen_dest {
        state.seen_dest = true;
        state.dest_regno = regno;
    }
}

fn extract(op: MipsOperand, insn: u32) -> u32 {
    let size = op.size();
    if size == 0 {
        return 0;
    }
    let mask = if size >= 32 {
        u32::MAX
    } else {
        (1u32 << size) - 1
    };
    (insn >> op.lsb()) & mask
}

/// `mips_signed_operand` (mips.h).
fn signed_operand(op: MipsOperand, uval: u32) -> i32 {
    let size = op.size();
    if size == 0 {
        return 0;
    }
    let mask = if size >= 32 {
        u32::MAX
    } else {
        (1u32 << size) - 1
    };
    let sign_bit = 1u32 << (size - 1);
    (uval.wrapping_add(sign_bit) & mask).wrapping_sub(sign_bit) as i32
}

/// `mips_decode_int_operand` (mips.h): the integer an operand encodes.
fn decode_int(max_val: u32, bias: i32, shift: u32, size: u32, uval: u32) -> i32 {
    let mut v = uval;
    v |= max_val.wrapping_sub(uval) & (0u32.wrapping_sub(1u32 << size));
    v = v.wrapping_add(bias as u32);
    v = v.wrapping_shl(shift);
    v as i32
}

/// `mips_decode_pcrel_operand` (mips.h), with the ISA bit cleared the
/// way the reference prints it in rasm2 (its `print_insn_arg` clears
/// `info->target &= -2` whenever the flavour is known).
fn decode_pcrel(operand: MipsOperand, base_pc: u64, uval: u32) -> u64 {
    let MipsOperand::Pcrel {
        size,
        max_val,
        shift,
        align_log2,
        include_isa_bit,
        flip_isa_bit,
        ..
    } = operand
    else {
        return 0;
    };
    let mut addr = base_pc & (0u64.wrapping_sub(1u64 << align_log2));
    let off = decode_int(max_val, 0, shift, size, uval);
    addr = addr.wrapping_add(off as i64 as u64);
    if include_isa_bit {
        addr |= base_pc & 1;
    }
    if flip_isa_bit {
        addr ^= 1;
    }
    if include_isa_bit {
        addr &= !1;
    }
    addr
}

/// `opcode_is_member` (mips.h) for the default loongson2f config.
fn opcode_is_member(op: &MipsOp) -> bool {
    // cpu_is_member(CPU_LOONGSON_2F, mask) == (mask & INSN_LOONGSON_2F) != 0.
    if op.exclusions & 0x8000_0000 != 0 {
        return false;
    }
    let isa = MIPS_ISA & MIPS_ISA_MASK;
    let member_isa = (op.membership & MIPS_ISA_MASK as u64) as u32;
    if isa != 0
        && member_isa != 0
        && (MIPS_ISA_TABLE[(isa - 1) as usize] >> (member_isa - 1)) & 1 != 0
    {
        return true;
    }
    if MIPS_ASE as u64 & op.ase != 0 {
        return true;
    }
    op.membership & 0x8000_0000 != 0
}

/// `print_reg` (mips-dis.c).
fn print_reg(op: &MipsOp, reg_type: RegType, regno: u32) -> String {
    let n = regno as usize;
    match reg_type {
        RegType::Gp => MIPS_GPR_NAMES_OLDABI
            .get(n)
            .copied()
            .unwrap_or("$?")
            .to_string(),
        RegType::Fp => MIPS_FPR_NAMES_NUMERIC
            .get(n)
            .copied()
            .unwrap_or("$?")
            .to_string(),
        RegType::Ccc => {
            if op.pinfo & (FP_D | FP_S) != 0 {
                format!("$fcc{n}")
            } else {
                format!("$cc{n}")
            }
        }
        RegType::Vec => {
            if op.membership & INSN_5400 != 0 {
                format!("$f{n}")
            } else {
                format!("$v{n}")
            }
        }
        RegType::Acc => format!("$ac{n}"),
        RegType::Copro => {
            if op.name.ends_with('0') {
                MIPS_CP0_NAMES_NUMERIC
                    .get(n)
                    .copied()
                    .unwrap_or("$?")
                    .to_string()
            } else if op.name.ends_with('1') {
                MIPS_CP1_NAMES_NUMERIC
                    .get(n)
                    .copied()
                    .unwrap_or("$?")
                    .to_string()
            } else {
                format!("${n}")
            }
        }
        RegType::Hw => MIPS_HWR_NAMES_NUMERIC
            .get(n)
            .copied()
            .unwrap_or("$?")
            .to_string(),
        RegType::Vf => format!("$vf{n}"),
        RegType::Vi => format!("$vi{n}"),
        RegType::R5900I => "$I".to_string(),
        RegType::R5900Q => "$Q".to_string(),
        RegType::R5900R => "$R".to_string(),
        RegType::R5900Acc => "$ACC".to_string(),
        RegType::Msa => format!("$w{n}"),
        RegType::MsaCtrl => MSA_CONTROL_NAMES
            .get(n)
            .copied()
            .unwrap_or("$?")
            .to_string(),
    }
}

/// `print_vu0_channel` (mips-dis.c).
fn print_vu0_channel(size: u32, uval: u32) -> String {
    if size == 4 {
        let mut s = String::new();
        if uval & 8 != 0 {
            s.push('x');
        }
        if uval & 4 != 0 {
            s.push('y');
        }
        if uval & 2 != 0 {
            s.push('z');
        }
        if uval & 1 != 0 {
            s.push('w');
        }
        s
    } else if size == 2 {
        "xyzw".chars().nth(uval as usize).unwrap_or('?').to_string()
    } else {
        String::new()
    }
}

/// `mips_print_save_restore` (mips-dis.c).
fn print_save_restore(
    amask: u32,
    nsreg: u32,
    ra: u32,
    s0: u32,
    s1: u32,
    frame_size: u32,
) -> String {
    let (nargs, nstatics) = if amask == MIPS_SVRS_ALL_ARGS {
        (4, 0)
    } else if amask == MIPS_SVRS_ALL_STATICS {
        (0, 4)
    } else {
        (amask >> 2, amask & 3)
    };
    let mut out = String::new();
    let mut sep = "";
    if nargs > 0 {
        out.push_str(MIPS_GPR_NAMES_OLDABI[4]);
        if nargs > 1 {
            out.push('-');
            out.push_str(MIPS_GPR_NAMES_OLDABI[4 + nargs as usize - 1]);
        }
        sep = ",";
    }
    out.push_str(&format!("{sep}{frame_size}"));
    if ra != 0 {
        out.push(',');
        out.push_str(MIPS_GPR_NAMES_OLDABI[31]);
    }
    let mut smask = 0u32;
    if s0 != 0 {
        smask |= 1 << 0;
    }
    if s1 != 0 {
        smask |= 1 << 1;
    }
    if nsreg > 0 {
        smask |= ((1u32 << nsreg) - 1) << 2;
    }
    let mut i = 0u32;
    while i < 9 {
        if smask & (1 << i) != 0 {
            let reg = |j: u32| MIPS_GPR_NAMES_OLDABI[if j == 8 { 30 } else { 16 + j as usize }];
            out.push(',');
            out.push_str(reg(i));
            let mut j = i;
            while smask & (2 << j) != 0 {
                j += 1;
            }
            if j > i {
                out.push('-');
                out.push_str(reg(j));
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    if nstatics == 1 {
        out.push(',');
        out.push_str(MIPS_GPR_NAMES_OLDABI[7]);
    } else if nstatics > 0 {
        out.push(',');
        out.push_str(MIPS_GPR_NAMES_OLDABI[7 - nstatics as usize + 1]);
        out.push('-');
        out.push_str(MIPS_GPR_NAMES_OLDABI[7]);
    }
    out
}

/// One printed operand. Returns the text and, for a PC-relative
/// branch/jump operand, its target address.
fn print_insn_arg(
    op: &MipsOp,
    operand: MipsOperand,
    state: &mut PrintState,
    base_pc: u64,
    uval: u32,
) -> (String, Option<u64>) {
    match operand {
        MipsOperand::Int {
            size,
            max_val,
            bias,
            shift,
            print_hex,
            ..
        } => {
            let v = decode_int(max_val, bias, shift, size, uval);
            state.last_int = v as u32;
            if print_hex {
                (format!("0x{:x}", v as u32), None)
            } else {
                (format!("{v}"), None)
            }
        }
        MipsOperand::MappedInt {
            size: _,
            map,
            print_hex,
            ..
        } => {
            let v = map.get(uval as usize).copied().unwrap_or(0);
            state.last_int = v as u32;
            if print_hex {
                (format!("0x{:x}", v as u32), None)
            } else {
                (format!("{v}"), None)
            }
        }
        MipsOperand::Msb { bias, add_lsb, .. } => {
            let mut v = uval.wrapping_add(bias as u32);
            if add_lsb {
                v = v.wrapping_sub(state.last_int);
            }
            (format!("0x{v:x}"), None)
        }
        MipsOperand::Reg { reg_type, map, .. } => {
            let regno = map.map_or(uval, |m| m.get(uval as usize).copied().unwrap_or(0) as u32);
            let text = print_reg(op, reg_type, regno);
            seen_register(state, regno, reg_type);
            (text, None)
        }
        MipsOperand::RegPair {
            reg_type,
            map1,
            map2,
            ..
        } => {
            let r1 = map1.get(uval as usize).copied().unwrap_or(0);
            let r2 = map2.get(uval as usize).copied().unwrap_or(0);
            (
                format!(
                    "{},{}",
                    print_reg(op, reg_type, r1 as u32),
                    print_reg(op, reg_type, r2 as u32)
                ),
                None,
            )
        }
        MipsOperand::Pcrel { .. } => {
            let target = decode_pcrel(operand, base_pc, uval);
            // The reference's generic_print_address_func prints
            // "0x%08llx": at least 8 hex digits, zero-padded.
            (format!("0x{target:08x}"), Some(target))
        }
        MipsOperand::CheckPrev { .. }
        | MipsOperand::Special {
            kind: SpecialKind::NonZeroReg,
            ..
        }
        | MipsOperand::Special {
            kind: SpecialKind::SameRsRt,
            ..
        } => {
            let regno = uval & 31;
            let text = print_reg(op, RegType::Gp, regno);
            seen_register(state, regno, RegType::Gp);
            (text, None)
        }
        MipsOperand::Special { kind, .. } => match kind {
            SpecialKind::PerfReg => (format!("{uval}"), None),
            SpecialKind::AddiuspInt => {
                let mut sval = signed_operand(operand, uval) * 4;
                if (-8..8).contains(&sval) {
                    sval ^= 0x400;
                }
                (format!("{sval}"), None)
            }
            SpecialKind::CloClzDest => {
                let reg1 = uval & 31;
                let reg2 = uval >> 5;
                if reg1 == reg2 || reg2 == 0 {
                    (MIPS_GPR_NAMES_OLDABI[reg1 as usize].to_string(), None)
                } else if reg1 == 0 {
                    (MIPS_GPR_NAMES_OLDABI[reg2 as usize].to_string(), None)
                } else {
                    (
                        format!(
                            "{} or {}",
                            MIPS_GPR_NAMES_OLDABI[reg1 as usize],
                            MIPS_GPR_NAMES_OLDABI[reg2 as usize]
                        ),
                        None,
                    )
                }
            }
            SpecialKind::LwmSwmList => {
                if operand.size() == 2 {
                    if uval == 0 {
                        (
                            format!(
                                "{},{}",
                                MIPS_GPR_NAMES_OLDABI[16], MIPS_GPR_NAMES_OLDABI[31]
                            ),
                            None,
                        )
                    } else {
                        (
                            format!(
                                "{}-{},{}",
                                MIPS_GPR_NAMES_OLDABI[16],
                                MIPS_GPR_NAMES_OLDABI[16 + uval as usize],
                                MIPS_GPR_NAMES_OLDABI[31]
                            ),
                            None,
                        )
                    }
                } else {
                    let mut out = String::new();
                    let s_reg_encode = uval & 0xf;
                    if s_reg_encode != 0 {
                        if s_reg_encode == 1 {
                            out.push_str(MIPS_GPR_NAMES_OLDABI[16]);
                        } else if s_reg_encode < 9 {
                            out.push_str(&format!(
                                "{}-{}",
                                MIPS_GPR_NAMES_OLDABI[16],
                                MIPS_GPR_NAMES_OLDABI[15 + s_reg_encode as usize]
                            ));
                        } else if s_reg_encode == 9 {
                            out.push_str(&format!(
                                "{}-{},{}",
                                MIPS_GPR_NAMES_OLDABI[16],
                                MIPS_GPR_NAMES_OLDABI[23],
                                MIPS_GPR_NAMES_OLDABI[30]
                            ));
                        } else {
                            out.push_str("UNKNOWN");
                        }
                    }
                    if uval & 0x10 != 0 {
                        if s_reg_encode == 0 {
                            out.push_str(MIPS_GPR_NAMES_OLDABI[31]);
                        } else {
                            out.push(',');
                            out.push_str(MIPS_GPR_NAMES_OLDABI[31]);
                        }
                    }
                    (out, None)
                }
            }
            SpecialKind::EntryExitList => {
                let mut out = String::new();
                let mut sep = "";
                let amask = (uval >> 3) & 7;
                if amask > 0 && amask < 5 {
                    out.push_str(MIPS_GPR_NAMES_OLDABI[4]);
                    if amask > 1 {
                        out.push('-');
                        out.push_str(MIPS_GPR_NAMES_OLDABI[amask as usize + 3]);
                    }
                    sep = ",";
                }
                let smask = (uval >> 1) & 3;
                if smask == 3 {
                    out.push_str(&format!("{sep}??"));
                    sep = ",";
                } else if smask > 0 {
                    out.push_str(&format!("{sep}{}", MIPS_GPR_NAMES_OLDABI[16]));
                    if smask > 1 {
                        out.push('-');
                        out.push_str(MIPS_GPR_NAMES_OLDABI[smask as usize + 15]);
                    }
                    sep = ",";
                }
                if uval & 1 != 0 {
                    out.push_str(&format!("{sep}{}", MIPS_GPR_NAMES_OLDABI[31]));
                    sep = ",";
                }
                if amask == 5 || amask == 6 {
                    out.push_str(&format!("{sep}{}", MIPS_FPR_NAMES_NUMERIC[0]));
                    if amask == 6 {
                        out.push('-');
                        out.push_str(MIPS_FPR_NAMES_NUMERIC[1]);
                    }
                }
                (out, None)
            }
            SpecialKind::MdmxImmReg => {
                let vsel = uval >> 5;
                let v = uval & 31;
                if vsel & 0x10 == 0 {
                    let mut v = vsel & 0x0f;
                    let mut fmt = 0;
                    while fmt < 3 {
                        if v & 1 == 0 {
                            break;
                        }
                        fmt += 1;
                        v >>= 1;
                    }
                    (
                        format!("{}[{}]", print_reg(op, RegType::Vec, v), v >> 1),
                        None,
                    )
                } else if vsel & 0x08 == 0 {
                    (print_reg(op, RegType::Vec, v), None)
                } else {
                    (format!("0x{v:x}"), None)
                }
            }
            SpecialKind::RepeatPrevReg => (
                print_reg(
                    op,
                    state.last_reg_type.unwrap_or(RegType::Gp),
                    state.last_regno,
                ),
                None,
            ),
            SpecialKind::RepeatDestReg => (
                print_reg(
                    op,
                    state.last_reg_type.unwrap_or(RegType::Gp),
                    state.dest_regno,
                ),
                None,
            ),
            SpecialKind::Pc => ("$pc".to_string(), None),
            SpecialKind::Reg28 => (print_reg(op, RegType::Gp, 28), None),
            SpecialKind::Vu0Suffix | SpecialKind::Vu0MatchSuffix => {
                (print_vu0_channel(operand.size(), uval), None)
            }
            SpecialKind::ImmIndex => (format!("[{uval}]"), None),
            SpecialKind::RegIndex => (format!("[{}]", print_reg(op, RegType::Gp, uval)), None),
            SpecialKind::SaveRestoreList => (String::new(), None),
            SpecialKind::NonZeroReg | SpecialKind::SameRsRt => unreachable!(),
        },
    }
}

/// `validate_insn_args` (mips-dis.c).
fn validate_insn_args(op: &MipsOp, decode: fn(&[u8]) -> Option<MipsOperand>, insn: u32) -> bool {
    let mut state = PrintState::default();
    let args = op.args.as_bytes();
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            b',' | b'(' | b')' => {}
            b'#' => {
                i += 1;
            }
            _ => {
                let Some(operand) = decode(&args[i..]) else {
                    return true;
                };
                let uval = extract(operand, insn);
                match operand {
                    MipsOperand::Reg { reg_type, map, .. } => {
                        let regno =
                            map.map_or(uval, |m| m.get(uval as usize).copied().unwrap_or(0) as u32);
                        seen_register(&mut state, regno, reg_type);
                    }
                    MipsOperand::Special {
                        kind: SpecialKind::SameRsRt,
                        ..
                    } => {
                        let reg1 = uval & 31;
                        let reg2 = uval >> 5;
                        if reg1 != reg2 || reg1 == 0 {
                            return false;
                        }
                    }
                    MipsOperand::CheckPrev {
                        gt_ok,
                        lt_ok,
                        eq_ok,
                        zero_ok,
                        ..
                    } => {
                        let prev_ok = (lt_ok && uval < state.last_regno)
                            || (gt_ok && uval > state.last_regno)
                            || (eq_ok && uval == state.last_regno);
                        if (!zero_ok && uval == 0) || !prev_ok {
                            return false;
                        }
                    }
                    MipsOperand::Special {
                        kind: SpecialKind::NonZeroReg,
                        ..
                    } if uval == 0 => {
                        return false;
                    }
                    _ => {}
                }
                if args[i] == b'm' || args[i] == b'+' || args[i] == b'-' {
                    i += 1;
                }
            }
        }
        i += 1;
    }
    true
}

/// `print_insn_args` (mips-dis.c). Returns the operand text and, for a
/// PC-relative branch/jump operand, its target.
fn print_insn_args(op: &MipsOp, insn: u32, memaddr: u64, length: u64) -> (String, Option<u64>) {
    let mut out = String::new();
    let mut state = PrintState::default();
    let mut target = None;
    let args = op.args.as_bytes();
    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            b',' => out.push_str(", "),
            b'(' | b')' => out.push(args[i] as char),
            b'#' => {
                i += 1;
                if i < args.len() {
                    out.push(args[i] as char);
                    out.push(args[i] as char);
                }
            }
            _ => {
                let Some(operand) = decode_mips_operand(&args[i..]) else {
                    out.push_str("# internal error, undefined operand");
                    break;
                };
                if let MipsOperand::Special {
                    kind: SpecialKind::SaveRestoreList,
                    ..
                } = operand
                {
                    let amask = (insn >> 15) & 0xf;
                    let nsreg = (insn >> 23) & 0x7;
                    let ra = insn & 0x1000;
                    let s0 = insn & 0x800;
                    let s1 = insn & 0x400;
                    let frame_size = (((insn >> 15) & 0xf0) | ((insn >> 6) & 0x0f)) * 8;
                    out.push_str(&print_save_restore(amask, nsreg, ra, s0, s1, frame_size));
                } else if matches!(operand, MipsOperand::Reg { .. })
                    && i + 2 < args.len()
                    && args[i + 1] == b','
                    && args[i + 2] == b'H'
                    && op.name.ends_with('0')
                {
                    // Coprocessor register 0 with sel field; cp0sel
                    // names are NULL for loongson2f, so always "$r,s".
                    let reg = extract(operand, insn);
                    i += 2;
                    let sel_op = decode_mips_operand(&args[i..]).unwrap();
                    let sel = extract(sel_op, insn);
                    out.push_str(&format!("${reg},{sel}"));
                } else {
                    let mut base_pc = memaddr;
                    if let MipsOperand::Pcrel {
                        include_isa_bit: true,
                        ..
                    } = operand
                    {
                        base_pc += length;
                    }
                    let uval = extract(operand, insn);
                    let (text, tgt) = print_insn_arg(op, operand, &mut state, base_pc, uval);
                    out.push_str(&text);
                    if target.is_none() {
                        target = tgt;
                    }
                }
                if args[i] == b'm' || args[i] == b'+' || args[i] == b'-' {
                    i += 1;
                }
            }
        }
        i += 1;
    }
    (out, target)
}

/// Hash start for a 32-bit word's major opcode, mirroring the
/// `mips_hash` table built on first use in `print_insn_mips`.
fn hash_start(opcode: u32) -> usize {
    use std::sync::OnceLock;
    static HASH: OnceLock<[usize; 64]> = OnceLock::new();
    let hash = HASH.get_or_init(|| {
        let mut h = [MIPS_OPS.len(); 64];
        for (idx, op) in MIPS_OPS.iter().enumerate() {
            if op.pinfo == INSN_MACRO {
                continue;
            }
            let key = ((op.match_ >> 26) & 0x3f) as usize;
            if h[key] == MIPS_OPS.len() {
                h[key] = idx;
            }
        }
        h
    });
    hash[(opcode >> 26 & 0x3f) as usize]
}

/// `print_insn_mips` (mips-dis.c). Returns (mnemonic, operands, target).
fn print_insn_mips(word: u32, memaddr: u64) -> (String, String, Option<u64>) {
    let start = hash_start(word);
    for op in &MIPS_OPS[start..] {
        if op.pinfo != INSN_MACRO && (word & (op.mask as u32)) == (op.match_ as u32) {
            if !opcode_is_member(op) && op.name != "jalx" {
                continue;
            }
            if !validate_insn_args(op, decode_mips_operand, word) {
                continue;
            }
            let mut name = op.name.to_string();
            if op.pinfo2 & INSN2_VU0_CHANNEL_SUFFIX != 0 {
                let uval = (word >> 21) & 0xf;
                name.push('.');
                name.push_str(&print_vu0_channel(4, uval));
            }
            if op.args.is_empty() {
                return (name, String::new(), None);
            }
            let (args, target) = print_insn_args(op, word, memaddr, 4);
            return (name, args, target);
        }
    }
    (format!("0x{word:x}"), String::new(), None)
}

/// `print_mips16_insn_arg` (mips-dis.c): one mips16 operand.
fn print_mips16_insn_arg_state(
    op: &MipsOp,
    ty: u8,
    memaddr: u64,
    insn: u32,
    use_extend: bool,
    extend: u32,
    state: &mut PrintState,
) -> (String, Option<u64>) {
    match ty {
        b',' | b'(' | b')' => return (String::from(ty as char), None),
        _ => {}
    }
    let Some(operand) = decode_mips16_operand(ty, false) else {
        return (
            format!(
                "# internal error, undefined operand in `{} {}'",
                op.name, op.args
            ),
            None,
        );
    };
    if let MipsOperand::Special {
        kind: SpecialKind::SaveRestoreList,
        ..
    } = operand
    {
        let amask = extend & 0xf;
        let nsreg = (extend >> 8) & 0x7;
        let ra = insn & 0x40;
        let s0 = insn & 0x20;
        let s1 = insn & 0x10;
        let mut frame_size = ((extend & 0xf0) | (insn & 0x0f)) * 8;
        if frame_size == 0 && !use_extend {
            frame_size = 128;
        }
        return (
            print_save_restore(amask, nsreg, ra, s0, s1, frame_size),
            None,
        );
    }
    let mut operand = operand;
    let mut ext_size = 0u32;
    if use_extend {
        let ext_operand = decode_mips16_operand(ty, true).unwrap_or(operand);
        if ext_operand != operand
            || (matches!(operand, MipsOperand::Int { lsb: 0, .. }) && (op.mask >> 16) != 0)
        {
            ext_size = ext_operand.size();
            operand = ext_operand;
        }
    }
    let uval = if operand.size() == 26 {
        ((extend & 0x1f) << 21) | ((extend & 0x3e0) << 11) | insn
    } else if ext_size == 16 || ext_size == 9 {
        ((extend & 0x1f) << 11) | (extend & 0x7e0) | (insn & 0x1f)
    } else if ext_size == 15 {
        ((extend & 0xf) << 11) | (extend & 0x7f0) | (insn & 0xf)
    } else if ext_size == 6 {
        ((extend >> 6) & 0x1f) | (extend & 0x20)
    } else {
        extract(operand, (extend << 16) | insn)
    };
    let uval = if ext_size == 9 {
        uval & ((1u32 << 9) - 1)
    } else {
        uval
    };
    let mut baseaddr = memaddr + 2;
    if let MipsOperand::Pcrel {
        include_isa_bit: false,
        ..
    } = operand
    {
        // Delay-slot base adjustment needs the preceding halfwords,
        // which the one-shot decode does not see; the common case
        // (no jump in the delay slot) uses memaddr itself.
        if use_extend {
            baseaddr = memaddr.wrapping_sub(2);
        } else {
            baseaddr = memaddr;
        }
    }
    print_insn_arg(op, operand, state, baseaddr + 1, uval)
}

/// `print_insn_mips16` (mips-dis.c). Returns (mnemonic, operands, target, size).
fn print_insn_mips16(
    bytes: &[u8],
    memaddr: u64,
    endian: Endian,
) -> (String, String, Option<u64>, usize) {
    let rd16 = |off: usize| -> u16 {
        match endian {
            Endian::Little => u16::from_le_bytes([bytes[off], bytes[off + 1]]),
            Endian::Big => u16::from_be_bytes([bytes[off], bytes[off + 1]]),
        }
    };
    let first = rd16(0) as u32;
    let (have_second, second) = if bytes.len() >= 4 {
        (true, rd16(2) as u32)
    } else {
        (false, 0)
    };
    let mut full = (first << 16) | second;
    let mut extend_only = false;
    for op in MIPS16_OPS {
        if !opcode_is_member(op) {
            continue;
        }
        let is_32bit = (op.mask >> 16) != 0;
        let (matched, is_full) = if op.pinfo == INSN_MACRO {
            (false, false)
        } else if is_32bit {
            (
                have_second && (full & (op.mask as u32)) == (op.match_ as u32),
                true,
            )
        } else if (first & (op.mask as u32)) == (op.match_ as u32) {
            full = first;
            (true, false)
        } else if (first & 0xf800) == 0xf000
            && have_second
            && !extend_only
            && (second & (op.mask as u32)) == (op.match_ as u32)
        {
            if op.pinfo2 & INSN2_SHORT_ONLY != 0 {
                extend_only = true;
                (false, false)
            } else {
                (true, true)
            }
        } else {
            (false, false)
        };
        if !matched {
            continue;
        }
        let mut args_out = String::new();
        let mut target = None;
        let mut state = PrintState::default();
        if !op.args.is_empty() {
            let args = op.args.as_bytes();
            let mut i = 0usize;
            while i < args.len() {
                let s = args[i];
                if s == b','
                    && i + 1 < args.len()
                    && args[i + 1] == b'w'
                    && (full >> MIPS16_SH_RX) & MIPS16_MASK_RX
                        == (full >> MIPS16_SH_RY) & MIPS16_MASK_RY
                {
                    i += 2;
                    continue;
                }
                if s == b','
                    && i + 1 < args.len()
                    && args[i + 1] == b'v'
                    && (full >> MIPS16_SH_RZ) & MIPS16_MASK_RZ
                        == (full >> MIPS16_SH_RX) & MIPS16_MASK_RX
                {
                    i += 2;
                    continue;
                }
                if s == b'N'
                    && i + 2 < args.len()
                    && args[i + 1] == b','
                    && args[i + 2] == b'O'
                    && op.name.ends_with('0')
                {
                    // cp0sel names are NULL for loongson2f: "$r,s".
                    let reg_op = decode_mips16_operand(b'N', true).unwrap();
                    let reg = extract(reg_op, (first << 16) | second);
                    let sel_op = decode_mips16_operand(b'O', true).unwrap();
                    let sel = extract(sel_op, (first << 16) | second);
                    args_out.push_str(&format!("${reg},{sel}"));
                    i += 3;
                    continue;
                }
                let (text, tgt) = if is_full {
                    print_mips16_insn_arg_state(op, s, memaddr + 2, second, true, first, &mut state)
                } else {
                    print_mips16_insn_arg_state(op, s, memaddr, first, false, 0, &mut state)
                };
                args_out.push_str(&text);
                if target.is_none() {
                    target = tgt;
                }
                i += 1;
            }
        }
        return (
            op.name.to_string(),
            args_out,
            target,
            if is_full { 4 } else { 2 },
        );
    }
    (format!("0x{first:x}"), String::new(), None, 2)
}

fn invalid(base: u64, bytes: &[u8]) -> Instruction {
    Instruction::new(base, bytes.to_vec(), "invalid", "")
}

/// Decode one MIPS instruction (32-bit MIPS, or MIPS16 at an odd
/// address). A short tail decodes as one `invalid` consuming the whole
/// tail, matching the reference's `r_asm_mdisassemble` advance of
/// `MINOP_SIZE` (4) on a failed decode.
pub fn decode_mips_gnu(bytes: &[u8], base: u64, endian: Endian) -> Result<Instruction> {
    if bytes.is_empty() {
        return Err(Error::Truncated { offset: 0 });
    }
    if base & 1 == 1 {
        // MIPS16: one halfword is the smallest unit.
        if bytes.len() < 2 {
            return Ok(invalid(base, bytes));
        }
        let (name, args, target, size) = print_insn_mips16(bytes, base, endian);
        let mut insn = Instruction::new(base, bytes[..size].to_vec(), name, args);
        insn.branch_target = target;
        return Ok(insn);
    }
    if bytes.len() < 4 {
        return Ok(invalid(base, bytes));
    }
    let word = match endian {
        Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
    };
    let (name, args, target) = print_insn_mips(word, base);
    let mut insn = Instruction::new(base, bytes[..4].to_vec(), name, args);
    insn.branch_target = target;
    Ok(insn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dis(bytes: &[u8], base: u64, endian: Endian) -> String {
        let insn = decode_mips_gnu(bytes, base, endian).unwrap();
        insn.text()
    }

    #[test]
    fn basic_words() {
        // nop / li t0, 8201 (alias wins over addiu).
        assert_eq!(dis(&[0x00, 0x00, 0x00, 0x00], 0, Endian::Little), "nop");
        assert_eq!(
            dis(&[0x09, 0x20, 0x08, 0x24], 0, Endian::Little),
            "li t0, 8201"
        );
        assert_eq!(
            dis(&[0x24, 0x08, 0x20, 0x09], 0, Endian::Big),
            "li t0, 8201"
        );
        // Unmatched-field word: sd ra, -1(ra).
        assert_eq!(
            dis(&[0xff, 0xff, 0xff, 0xff], 0, Endian::Little),
            "sd ra, -1(ra)"
        );
        // Short tails are one invalid each.
        assert_eq!(dis(&[0x00, 0x00], 0, Endian::Little), "invalid");
        assert_eq!(dis(&[0x00, 0x00, 0x00], 0, Endian::Little), "invalid");
        assert_eq!(dis(&[0x00], 0, Endian::Little), "invalid");
    }

    #[test]
    fn branch_targets() {
        // jal at 0x1000 -> 0x0; beq at 0x1000 -> 0x1024.
        // PCREL targets print 0x%08x (the reference's print_address).
        assert_eq!(
            dis(&[0x00, 0x00, 0x00, 0x0c], 0x1000, Endian::Little),
            "jal 0x00000000"
        );
        assert_eq!(
            dis(&[0x08, 0x00, 0x10, 0x10], 0x1000, Endian::Little),
            "beq zero, s0, 0x00001024"
        );
    }

    #[test]
    fn mips16_odd_base() {
        assert_eq!(
            dis(
                &[0x65, 0x00, 0xe8, 0x21, 0x00, 0x00, 0x00, 0x00],
                0x1001,
                Endian::Little
            ),
            "addiu s0,sp,404"
        );
    }
}

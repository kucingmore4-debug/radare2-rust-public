//! ARCompact (bits 16) decoder: a port of `ARCompact_decodeInstr` and
//! `dsmOneArcInst` from `libr/arch/p/arc/gnu/arcompact-dis.c`.
//!
//! The reference's extension map is empty in the rasm2 path
//! (`build_ARC_extmap` only runs from `arc_get_disassembler`), so
//! `instruction_name`, `core_reg_name`, `aux_reg_name` and
//! `cond_code_name` all return NULL here. `enable_simd` and
//! `enable_insn_stream` are never set in the r2 path, so the SIMD
//! sub-switch is dead code; the SIMD decoding classes are ported
//! for faithfulness but are unreachable.
//!
//! Output format: `"%s "` (instruction name, with `.f`/`.d`/`.x`/
//! `.a`/`.ab`/`.as`/`.di` suffixes and condition suffix) followed by
//! the operand string, where `@N` markers are replaced by the
//! printed address (`0x%08x`).

use crate::Instruction;
use crate::error::Error;
use crate::error::Result;
use r2util::Endian;

// ---------------------------------------------------------------------------
// Bit helpers (the BITS/BIT macros from arcompact-dis.c)
// ---------------------------------------------------------------------------

/// `BITS(word, s, e)`: bits s..e inclusive, as an unsigned value.
fn bits(word: u32, s: u32, e: u32) -> u32 {
    (word << (31 - e)) >> (s + (31 - e))
}

/// `BITS` on a signed word: the right shift is arithmetic, so the
/// result is sign-extended from bit e.
fn bits_s(word: i32, s: u32, e: u32) -> i32 {
    (((word as u32) << (31 - e)) as i32) >> (s + (31 - e))
}

fn bit(word: u32, n: u32) -> u32 {
    (word >> n) & 1
}

fn sign_extend(value: i32, nbits: u32) -> i32 {
    if bit(value as u32, nbits - 1) == 1 {
        value | ((0xffff_ffffu32 << nbits) as i32)
    } else {
        value
    }
}

/// `bfd_getm32`: swap the two 16-bit halves of a word.
fn getm32(data: u32) -> u32 {
    (((data & 0xff00) | (data & 0xff)) << 16) | (((data & 0xff0000) | (data & 0xff000000)) >> 16)
}

// Field extraction macros from arcompact-dis.c.
fn field_a(w: u32) -> i32 {
    bits(w, 0, 5) as i32
}
fn field_b_lo(w: u32) -> i32 {
    bits(w, 24, 26) as i32
}
fn field_b_hi(w: u32) -> i32 {
    bits(w, 12, 14) as i32
}
fn field_c(w: u32) -> i32 {
    bits(w, 6, 11) as i32
}
fn opcode(w: u32) -> u32 {
    bits(w, 27, 31)
}
fn opcode_ac(w: u32) -> u32 {
    bits(w, 11, 15)
}
fn field_a_ac(w: u32) -> i32 {
    bits(w, 0, 2) as i32
}
fn field_b_ac(w: u32) -> i32 {
    bits(w, 8, 10) as i32
}
fn field_c_ac(w: u32) -> i32 {
    bits(w, 5, 7) as i32
}
fn field_u_ac(w: u32) -> i32 {
    bits(w, 0, 4) as i32
}
/// `FIELDS_AC`: 9-bit signed immediate (sign from bit 8).
fn fields_ac(w: u32) -> i32 {
    bits_s(w as i32, 0, 8)
}
/// `FIELDD`: 8-bit signed immediate (sign from bit 23).
#[allow(dead_code)] // ported field macro; kept for source fidelity
fn field_d(w: u32) -> i32 {
    bits_s(w as i32, 16, 23)
}
/// `FIELDD9`: 9-bit signed immediate, sign in bit 15, low bits 16..23.
fn field_d9(w: u32) -> i32 {
    (bits_s(w as i32, 15, 15) << 8) | bits(w, 16, 23) as i32
}
/// `FIELDS` / `FIELDS9_FLAG`: 12-bit signed immediate.
fn fields(w: u32) -> i32 {
    (bits_s(w as i32, 0, 5) << 6) | bits(w, 6, 11) as i32
}
/// `FIELDS9`: 9-bit signed immediate for bbit, shifted left 1.
fn fields9(w: u32) -> i32 {
    ((bits_s(w as i32, 15, 15) << 7) | bits(w, 17, 23) as i32) << 1
}

// Major opcodes (the `op_*` enum in arcompact-dis.c).
const OP_BC: u32 = 0;
const OP_BLC: u32 = 1;
const OP_LD: u32 = 2;
const OP_ST: u32 = 3;
const OP_MAJOR_4: u32 = 4;
const OP_MAJOR_5: u32 = 5;
const OP_MAJOR_6: u32 = 6;
const OP_SIMD: u32 = 9;
const OP_LD_ADD: u32 = 12;
const OP_ADD_SUB_SHIFT: u32 = 13;
const OP_ADD_MOV_CMP: u32 = 14;
const OP_S: u32 = 15;
const OP_LD_S: u32 = 16;
const OP_LDB_S: u32 = 17;
const OP_LDW_S: u32 = 18;
const OP_LDWX_S: u32 = 19;
const OP_ST_S: u32 = 20;
const OP_STB_S: u32 = 21;
const OP_STW_S: u32 = 22;
const OP_SU5: u32 = 23;
const OP_SP: u32 = 24;
const OP_GP: u32 = 25;
const OP_PCL: u32 = 26;
const OP_MOV_S: u32 = 27;
const OP_ADD_CMP: u32 = 28;
const OP_BR_S: u32 = 29;
const OP_B_S: u32 = 30;
const OP_BL_S: u32 = 31;

/// Condition-code names (`condName[]` in arcompact-dis.c).
const COND_NAMES: [&str; 18] = [
    "", "z", "nz", "p", "n", "c", "nc", "v", "nv", "gt", "ge", "lt", "le", "hi", "ls", "pnz", "ss",
    "sc",
];

/// `%h` formatting in `my_sprintf`: `u > 65536` prints `0x%08x`,
/// otherwise `0x%x` (u is unsigned).
fn fmt_hex(u: u32) -> String {
    if u > 65536 {
        format!("0x{u:08x}")
    } else {
        format!("0x{u:x}")
    }
}

/// `%r` register names.
fn reg_name(val: i32) -> String {
    match val {
        26 => "gp".to_string(),
        27 => "fp".to_string(),
        28 => "sp".to_string(),
        29 => "ilink1".to_string(),
        30 => "ilink2".to_string(),
        31 => "blink".to_string(),
        60 => "lp_count".to_string(),
        63 => "pcl".to_string(),
        _ => format!("r{val}"),
    }
}

// ---------------------------------------------------------------------------
// Format-string builder (the WRITE_FORMAT macros + my_sprintf)
// ---------------------------------------------------------------------------

/// One placeholder in the format string. The value is captured when
/// the placeholder is pushed, matching C's varargs order.
enum Seg {
    Lit(&'static str),
    Reg(i32),
    Aux(i32),
    Dec(i32),
    Hex(i32),
    Str(String),
    Skip,
    Vr(i32),
    Ir(i32),
    Dr(i32),
}

struct Fmt {
    segs: Vec<Seg>,
}

impl Fmt {
    fn new() -> Fmt {
        Fmt { segs: Vec::new() }
    }

    fn lit(&mut self, s: &'static str) {
        self.segs.push(Seg::Lit(s));
    }

    fn str_arg(&mut self, s: String) {
        self.segs.push(Seg::Str(s));
    }

    fn skip(&mut self) {
        self.segs.push(Seg::Skip);
    }

    /// `WRITE_FORMAT(x, cb1, ca1, cb, ca)` for one field.
    #[allow(clippy::too_many_arguments)] // mirrors the C macro's 9 args
    fn field(
        &mut self,
        value: i32,
        is_reg: bool,
        uses_aux: bool,
        uses_simd: i32,
        cb1: &'static str,
        ca1: &'static str,
        cb: &'static str,
        ca: &'static str,
    ) {
        if uses_simd == 1 {
            self.lit(cb1);
            self.segs.push(Seg::Vr(value));
            self.lit(ca1);
        } else if uses_simd == 2 {
            self.lit(cb1);
            self.segs.push(Seg::Ir(value));
            self.lit(ca1);
        } else if uses_simd == 3 {
            self.lit(cb1);
            self.segs.push(Seg::Dr(value));
            self.lit(ca1);
        } else if is_reg {
            self.lit(cb1);
            self.segs.push(Seg::Reg(value));
            self.lit(ca1);
        } else if uses_aux {
            self.lit(cb);
            self.segs.push(Seg::Aux(value));
            self.lit(ca);
        } else if value < 256 && value > -257 {
            self.lit(cb);
            self.segs.push(Seg::Dec(value));
            self.lit(ca);
        } else {
            self.lit(cb);
            self.segs.push(Seg::Hex(value));
            self.lit(ca);
        }
    }

    fn render(&self) -> String {
        let mut out = String::new();
        for seg in &self.segs {
            match seg {
                Seg::Lit(s) => out.push_str(s),
                Seg::Reg(v) => out.push_str(&reg_name(*v)),
                // `%a`: the aux-reg extension map is empty, so this
                // always falls back to `%h`.
                Seg::Aux(v) => out.push_str(&fmt_hex(*v as u32)),
                Seg::Dec(v) => out.push_str(&format!("{v}")),
                Seg::Hex(v) => out.push_str(&fmt_hex(*v as u32)),
                Seg::Str(s) => out.push_str(s),
                Seg::Skip => {}
                Seg::Vr(v) => out.push_str(&format!("vr{v}")),
                Seg::Ir(v) => out.push_str(&format!("i{v}")),
                Seg::Dr(v) => out.push_str(&format!("dr{v}")),
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Decoder state (the arcDisState fields dsmOneArcInst uses, plus its
// locals). `addr` is the instruction address (base).
// ---------------------------------------------------------------------------

struct Dsm {
    words: [u32; 2],
    instruction_len: i32,
    addr: u64,
    endian: Endian,
    /// Whether the machine is ARC700 (mach 7): only the trap0/swi
    /// choice in the major-4 subopcode-47 case depends on it.
    mach700: bool,
    instr: String,
    operand: String,
    addresses: [i32; 4],
    acnt: usize,
    targets: [i32; 4],
    tcnt: usize,
    nullify: bool,
    invalid: bool,
    is_branch: bool,
    opcode: u32,
    offset: i32,
    // Locals of dsmOneArcInst.
    field_a: i32,
    field_b: i32,
    field_c: i32,
    field_a_is_reg: bool,
    field_b_is_reg: bool,
    field_c_is_reg: bool,
    flag: i32,
    cond: i32,
    is_limm: i32,
    sign_extend: bool,
    addr_writeback: i32,
    direct_mem: bool,
    uses_aux_reg: bool,
    uses_simd_a: i32,
    uses_simd_b: i32,
    uses_simd_c: i32,
    simd_scale: i32,
    mul: bool,
    instr_name: Option<&'static str>,
    decoding_class: i32,
    cond_code_in_name: bool,
    fmt: Fmt,
}

impl Dsm {
    fn new(words: [u32; 2], instruction_len: i32, addr: u64, endian: Endian, mach700: bool) -> Dsm {
        Dsm {
            words,
            instruction_len,
            addr,
            endian,
            mach700,
            instr: String::new(),
            operand: String::new(),
            addresses: [0; 4],
            acnt: 0,
            targets: [0; 4],
            tcnt: 0,
            nullify: false,
            invalid: false,
            is_branch: false,
            opcode: 0,
            offset: 0,
            field_a: 0,
            field_b: 0,
            field_c: 0,
            field_a_is_reg: true,
            field_b_is_reg: true,
            field_c_is_reg: true,
            flag: 0,
            cond: 0,
            is_limm: 0,
            sign_extend: false,
            addr_writeback: 0,
            direct_mem: false,
            uses_aux_reg: false,
            uses_simd_a: 0,
            uses_simd_b: 0,
            uses_simd_c: 0,
            simd_scale: -1,
            mul: false,
            instr_name: None,
            decoding_class: 0,
            cond_code_in_name: false,
            fmt: Fmt::new(),
        }
    }

    fn w0(&self) -> u32 {
        self.words[0]
    }

    /// `NEXT_WORD(x)`: offset += 4, return words[x].
    fn next_word(&mut self, x: usize) -> u32 {
        self.offset += 4;
        self.words[x]
    }

    /// `NEXT_WORD_AC(x)`: offset += 2, return words[x].
    fn next_word_ac(&mut self, x: usize) -> u32 {
        self.offset += 2;
        self.words[x]
    }

    /// The LIMM word, byte-swapped for little-endian
    /// (`PUT_NEXT_WORD_IN`): `arrange(words[1])` for LE, raw for BE.
    fn limm_word(&self) -> i32 {
        match self.endian {
            Endian::Little => getm32(self.words[1]) as i32,
            Endian::Big => self.words[1] as i32,
        }
    }

    /// `PUT_NEXT_WORD_IN(field)`: on the first limm field, advance
    /// the offset by 4 (the `mwerror` for a zero limm word is a
    /// no-op: `state->err` is never set in the r2 path).
    fn put_next_word_in(&mut self) -> i32 {
        if self.is_limm == 1 {
            let _ = self.next_word(1);
        }
        self.limm_word()
    }

    // -- CHECK_FIELD family ---------------------------------------------

    /// `CHECK_FIELD(field)`: field == 62 means a limm follows.
    fn check_field(&mut self, which: u8) {
        let v = match which {
            0 => self.field_a,
            1 => self.field_b,
            _ => self.field_c,
        };
        if v == 62 {
            self.is_limm += 1;
            match which {
                0 => self.field_a_is_reg = false,
                1 => self.field_b_is_reg = false,
                _ => self.field_c_is_reg = false,
            }
            let limm = self.put_next_word_in();
            match which {
                0 => self.field_a = limm,
                1 => self.field_b = limm,
                _ => self.field_c = limm,
            }
        }
    }

    /// `CHECK_FIELD_A`: limm marker clears the register flag and
    /// zeroes the field (the limm value itself is fetched by
    /// CHECK_FIELD_B/C).
    fn check_field_a(&mut self) {
        self.field_a = field_a(self.w0());
        if self.field_a == 62 {
            self.field_a_is_reg = false;
            self.field_a = 0;
        }
    }

    /// `FIELD_B`: no limm fetch; a 62 marker clears the register
    /// flag and zeroes the field.
    fn field_b(&mut self) {
        self.field_b = (field_b_hi(self.w0()) << 3) | field_b_lo(self.w0());
        if self.field_b == 62 {
            self.field_b_is_reg = false;
            self.field_b = 0;
        }
    }

    /// `FIELD_C`: no limm fetch; a 62 marker only clears the
    /// register flag (the value stays 62).
    fn field_c_plain(&mut self) {
        self.field_c = field_c(self.w0());
        if self.field_c == 62 {
            self.field_c_is_reg = false;
        }
    }

    fn check_field_b(&mut self) {
        self.field_b = (field_b_hi(self.w0()) << 3) | field_b_lo(self.w0());
        self.check_field(1);
    }

    fn check_field_c(&mut self) {
        self.field_c = field_c(self.w0());
        self.check_field(2);
    }

    /// `CHECK_FIELD_H_AC`: the 6-bit combined field; 62 means limm.
    fn check_field_h_ac(&mut self) {
        self.field_c = (field_a_ac(self.w0()) << 3) | field_c_ac(self.w0());
        self.check_field(2);
    }

    /// `FIELD_H_AC`: values > 60 are not registers.
    fn field_h_ac(&mut self) {
        self.field_c = (field_a_ac(self.w0()) << 3) | field_c_ac(self.w0());
        if self.field_c > 60 {
            self.field_c_is_reg = false;
            self.field_c = 0;
        }
    }

    fn field_c_ac_m(&mut self) {
        self.field_c = field_c_ac(self.w0());
        if self.field_c > 3 {
            self.field_c += 8;
        }
    }

    fn field_b_ac_m(&mut self) {
        self.field_b = field_b_ac(self.w0());
        if self.field_b > 3 {
            self.field_b += 8;
        }
    }

    fn field_a_ac_m(&mut self) {
        self.field_a = field_a_ac(self.w0());
        if self.field_a > 3 {
            self.field_a += 8;
        }
    }

    // -- CHECK_* flag/cond/nullify macros (is_shimm is always 0) ------

    fn check_nullify(&mut self) {
        self.nullify = bit(self.w0(), 5) == 1;
    }

    fn check_cond_nullify(&mut self) {
        self.nullify = bit(self.w0(), 5) == 1;
        self.cond = bits(self.w0(), 0, 4) as i32;
    }

    #[allow(dead_code)] // ported CHECK_* macro; kept for source fidelity
    fn check_flag_cond_nullify(&mut self) {
        self.flag = bit(self.w0(), 15) as i32;
        self.nullify = bit(self.w0(), 5) == 1;
        self.cond = bits(self.w0(), 0, 4) as i32;
    }

    fn check_flag_cond(&mut self) {
        self.flag = bit(self.w0(), 15) as i32;
        self.cond = bits(self.w0(), 0, 4) as i32;
    }

    fn check_flag(&mut self) {
        self.flag = bit(self.w0(), 15) as i32;
    }

    fn check_cond(&mut self) {
        self.cond = bits(self.w0(), 0, 4) as i32;
    }

    // -- post_address / add_target ---------------------------------------

    /// `post_address`: record the address, return its `@N` marker.
    fn post_address(&mut self, addr: i32) -> String {
        if self.acnt < self.addresses.len() {
            let i = self.acnt;
            self.addresses[i] = addr;
            self.acnt += 1;
            format!("@{i}")
        } else {
            String::new()
        }
    }

    fn add_target(&mut self, x: i32) {
        if self.tcnt < self.targets.len() {
            self.targets[self.tcnt] = x;
            self.tcnt += 1;
        }
    }

    // -- write_instr_name_ -----------------------------------------------

    /// `write_instr_name()` also clears the format string.
    fn write_instr_name(&mut self) {
        let Some(name) = self.instr_name else {
            return;
        };
        let mut s = name.to_string();
        if self.cond > 0 {
            if !self.cond_code_in_name {
                s.push('.');
            }
            // cond >= 18 falls back to the extension cond-code
            // names, which are NULL with an empty map.
            let cc = if (self.cond as usize) < COND_NAMES.len() {
                COND_NAMES[self.cond as usize]
            } else {
                "???"
            };
            s.push_str(cc);
        }
        if self.flag != 0 {
            s.push_str(".f");
        }
        if self.nullify && !s.contains(".d") {
            s.push_str(".d");
        }
        if self.sign_extend {
            s.push_str(".x");
        }
        match self.addr_writeback {
            1 => s.push_str(".a"),
            2 => s.push_str(".ab"),
            3 => s.push_str(".as"),
            _ => {}
        }
        if self.direct_mem {
            s.push_str(".di");
        }
        self.instr = s;
        self.fmt = Fmt::new();
    }

    // -- WRITE_FORMAT helpers --------------------------------------------

    /// `WRITE_FORMAT(x, cb1, ca1, cb, ca)` for field A/B/C.
    fn wf(
        &mut self,
        which: u8,
        cb1: &'static str,
        ca1: &'static str,
        cb: &'static str,
        ca: &'static str,
    ) {
        let (value, is_reg, uses_simd) = match which {
            0 => (self.field_a, self.field_a_is_reg, self.uses_simd_a),
            1 => (self.field_b, self.field_b_is_reg, self.uses_simd_b),
            _ => (self.field_c, self.field_c_is_reg, self.uses_simd_c),
        };
        self.fmt.field(
            value,
            is_reg,
            self.uses_aux_reg,
            uses_simd,
            cb1,
            ca1,
            cb,
            ca,
        );
    }

    fn wf_x(&mut self, which: u8) {
        self.wf(which, "", "", "", "");
    }
    fn wf_comma_x(&mut self, which: u8) {
        self.wf(which, ", ", "", ", ", "");
    }
    fn wf_x_comma(&mut self, which: u8) {
        self.wf(which, "", ", ", "", ", ");
    }
    fn wf_x_comma_lb(&mut self, which: u8) {
        // C: WRITE_FORMAT_x_COMMA_LB = ("", ", [", "", ",["): the
        // comma-space-bracket applies to registers, the comma-bracket
        // (no space) to immediates/limms.
        self.wf(which, "", ", [", "", ",[");
    }
    fn wf_comma_x_rb(&mut self, which: u8) {
        self.wf(which, ", ", "]", ", ", "]");
    }
    fn wf_x_rb(&mut self, which: u8) {
        self.wf(which, "", "]", "", "]");
    }
    fn wf_lb(&mut self) {
        self.fmt.lit("[");
    }
    fn wf_rb(&mut self) {
        self.fmt.lit("]");
    }
}

impl Dsm {
    // -- Phase 1: identify the instruction (the big opcode switch) ------
    //
    // `set` records the name; `class` the decoding class. C switch
    // fallthrough is written out explicitly.

    fn set_name(&mut self, name: &'static str) {
        self.instr_name = Some(name);
    }

    fn set_invalid(&mut self, name: &'static str) {
        self.instr_name = Some(name);
        self.invalid = true;
    }

    fn phase1(&mut self) {
        let w = self.w0();
        match self.opcode {
            OP_BC => {
                self.set_name("b");
                self.decoding_class = 13;
                self.cond_code_in_name = true;
                self.is_branch = true;
            }
            OP_BLC => {
                self.decoding_class = 9;
                self.is_branch = true;
                match bits(w, 16, 16) {
                    0 => {
                        if self.instr_name.is_none() {
                            self.set_name("bl");
                        }
                        self.decoding_class = 13;
                        self.cond_code_in_name = true;
                    }
                    _ => match bits(w, 0, 3) {
                        0 => self.set_name("breq"),
                        1 => self.set_name("brne"),
                        2 => self.set_name("brlt"),
                        3 => self.set_name("brge"),
                        4 => self.set_name("brlo"),
                        5 => self.set_name("brhs"),
                        14 => self.set_name("bbit0"),
                        15 => self.set_name("bbit1"),
                        _ => self.set_invalid("??? (0[3])"),
                    },
                }
            }
            OP_LD => {
                self.decoding_class = 6;
                match bits(w, 7, 8) {
                    0 => {
                        self.set_name("ld");
                    }
                    1 => {
                        self.set_name("ldb");
                    }
                    2 => {
                        self.set_name("ldw");
                    }
                    _ => self.set_invalid("??? (0[3])"),
                }
            }
            OP_ST => {
                self.decoding_class = 7;
                match bits(w, 1, 2) {
                    0 => self.set_name("st"),
                    1 => self.set_name("stb"),
                    2 => self.set_name("stw"),
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_MAJOR_4 => {
                self.decoding_class = 0;
                let subopcode = bits(w, 16, 21);
                match subopcode {
                    0 => self.set_name("add"),
                    1 => self.set_name("adc"),
                    2 => self.set_name("sub"),
                    3 => self.set_name("sbc"),
                    4 => self.set_name("and"),
                    5 => self.set_name("or"),
                    6 => self.set_name("bic"),
                    7 => self.set_name("xor"),
                    8 => self.set_name("max"),
                    9 => self.set_name("min"),
                    10 => {
                        if w == 0x264a7000 {
                            self.set_name("nop");
                            self.decoding_class = 26;
                        } else {
                            self.set_name("mov");
                            self.decoding_class = 12;
                        }
                    }
                    11 => {
                        self.set_name("tst");
                        self.decoding_class = 2;
                    }
                    12 => {
                        self.set_name("cmp");
                        self.decoding_class = 2;
                    }
                    13 => {
                        self.set_name("rcmp");
                        self.decoding_class = 2;
                    }
                    14 => self.set_name("rsub"),
                    15 => self.set_name("bset"),
                    16 => self.set_name("bclr"),
                    17 => {
                        self.set_name("btst");
                        self.decoding_class = 2;
                    }
                    18 => self.set_name("bxor"),
                    19 => self.set_name("bmsk"),
                    20 => self.set_name("add1"),
                    21 => self.set_name("add2"),
                    22 => self.set_name("add3"),
                    23 => self.set_name("sub1"),
                    24 => self.set_name("sub2"),
                    25 => self.set_name("sub3"),
                    30 => self.set_name("mpyw"),
                    31 => self.set_name("mpyuw"),
                    32 | 33 => {
                        // C: cases 32/33 set "j" and fall through to
                        // 34/35, where `if (!instrName)` leaves it.
                        self.set_name("j");
                        self.decoding_class = 4;
                        self.cond_code_in_name = true;
                        self.is_branch = true;
                    }
                    34 | 35 => {
                        if self.instr_name.is_none() {
                            self.set_name("jl");
                        }
                        self.decoding_class = 4;
                        self.cond_code_in_name = true;
                        self.is_branch = true;
                    }
                    40 => {
                        self.set_name("lp");
                        self.decoding_class = 11;
                        self.cond_code_in_name = true;
                        self.is_branch = true;
                    }
                    41 => {
                        self.set_name("flag");
                        self.decoding_class = 3;
                    }
                    42 => {
                        self.set_name("lr");
                        self.decoding_class = 10;
                    }
                    43 => {
                        self.set_name("sr");
                        self.decoding_class = 8;
                    }
                    47 => {
                        self.decoding_class = 1;
                        match bits(w, 0, 5) {
                            0 => self.set_name("asl"),
                            1 => self.set_name("asr"),
                            2 => self.set_name("lsr"),
                            3 => self.set_name("ror"),
                            4 => self.set_name("rrc"),
                            5 => self.set_name("sexb"),
                            6 => self.set_name("sexw"),
                            7 => self.set_name("extb"),
                            8 => self.set_name("extw"),
                            9 => self.set_name("abs"),
                            10 => self.set_name("not"),
                            11 => self.set_name("rlc"),
                            12 => {
                                self.set_name("ex");
                                self.decoding_class = 34;
                            }
                            16 => {
                                self.set_name("llock");
                                self.decoding_class = 34;
                            }
                            17 => {
                                self.set_name("scond");
                                self.decoding_class = 34;
                            }
                            63 => {
                                self.decoding_class = 26;
                                match bits(w, 24, 26) {
                                    1 => {
                                        self.set_name("sleep");
                                        self.decoding_class = 32;
                                    }
                                    2 => {
                                        // `info->mach == ARC_MACH_ARC7`
                                        // (mach 7: arc700/nps400).
                                        if self.mach700 {
                                            self.set_name("trap0");
                                        } else {
                                            self.set_name("swi");
                                        }
                                    }
                                    3 => {
                                        if bits(w, 22, 23) == 1 {
                                            self.set_name("sync");
                                        }
                                    }
                                    4 => self.set_name("rtie"),
                                    5 => self.set_name("brk"),
                                    _ => self.set_invalid("???"),
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
                if self.instr_name.is_none() {
                    let subopcode2 = bits(w, 17, 21);
                    self.decoding_class = 5;
                    match subopcode2 {
                        24 => self.set_name("ld"),
                        25 => self.set_name("ldb"),
                        26 => self.set_name("ldw"),
                        _ => self.set_invalid("??? (0[3])"),
                    }
                }
            }
            OP_MAJOR_5 => {
                self.decoding_class = 0;
                match bits(w, 16, 21) {
                    0 => self.set_name("asl"),
                    1 => self.set_name("lsr"),
                    2 => self.set_name("asr"),
                    3 => self.set_name("ror"),
                    4 => {
                        self.set_name("mul64");
                        self.mul = true;
                        self.decoding_class = 2;
                    }
                    5 => {
                        self.set_name("mulu64");
                        self.mul = true;
                        self.decoding_class = 2;
                    }
                    6 => self.set_name("adds"),
                    7 => self.set_name("subs"),
                    8 => self.set_name("divaw"),
                    0xA => self.set_name("asls"),
                    0xB => self.set_name("asrs"),
                    0x28 => self.set_name("addsdw"),
                    0x29 => self.set_name("subsdw"),
                    47 => match bits(w, 0, 5) {
                        0 => {
                            self.set_name("swap");
                            self.decoding_class = 1;
                        }
                        1 => {
                            self.set_name("norm");
                            self.decoding_class = 1;
                        }
                        2 => {
                            self.set_name("sat16");
                            self.decoding_class = 1;
                        }
                        3 => {
                            self.set_name("rnd16");
                            self.decoding_class = 1;
                        }
                        4 => {
                            self.set_name("abssw");
                            self.decoding_class = 1;
                        }
                        5 => {
                            self.set_name("abss");
                            self.decoding_class = 1;
                        }
                        6 => {
                            self.set_name("negsw");
                            self.decoding_class = 1;
                        }
                        7 => {
                            self.set_name("negs");
                            self.decoding_class = 1;
                        }
                        8 => {
                            self.set_name("normw");
                            self.decoding_class = 1;
                        }
                        9 => {
                            self.set_name("swape");
                            self.decoding_class = 1;
                        }
                        _ => self.set_invalid("???"),
                    },
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_MAJOR_6 => {
                self.decoding_class = 44;
                match bits(w, 0, 5) {
                    26 => self.set_name("rtsc"),
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_SIMD => {
                // `enable_simd` is never set in the r2 path.
                self.set_invalid("???_SIMD");
            }
            OP_LD_ADD => {
                self.decoding_class = 15;
                match bits(w, 3, 4) {
                    0 => self.set_name("ld_s"),
                    1 => self.set_name("ldb_s"),
                    2 => self.set_name("ldw_s"),
                    3 => self.set_name("add_s"),
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_ADD_SUB_SHIFT => {
                self.decoding_class = 16;
                match bits(w, 3, 4) {
                    0 => self.set_name("add_s"),
                    1 => self.set_name("sub_s"),
                    2 => self.set_name("asl_s"),
                    3 => self.set_name("asr_s"),
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_ADD_MOV_CMP => {
                self.decoding_class = 17;
                match bits(w, 3, 4) {
                    0 => self.set_name("add_s"),
                    1 | 3 => {
                        self.set_name("mov_s");
                        self.decoding_class = 18;
                    }
                    2 => {
                        self.set_name("cmp_s");
                        self.decoding_class = 18;
                    }
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_S => {
                self.decoding_class = 22;
                match bits(w, 0, 4) {
                    0 => {
                        self.decoding_class = 27;
                        match bits(w, 5, 7) {
                            0 => {
                                self.set_name("j_s");
                                self.is_branch = true;
                            }
                            2 => {
                                if self.instr_name.is_none() {
                                    self.set_name("jl_s");
                                }
                                self.is_branch = true;
                            }
                            1 => {
                                if self.instr_name.is_none() {
                                    self.set_name("j_s.d");
                                }
                                self.is_branch = true;
                            }
                            3 => {
                                if self.instr_name.is_none() {
                                    self.set_name("jl_s.d");
                                }
                                self.is_branch = true;
                            }
                            6 => {
                                self.set_name("sub_s.ne");
                                self.decoding_class = 35;
                            }
                            7 => {
                                self.decoding_class = 26;
                                match bits(w, 8, 10) {
                                    0 => self.set_name("nop_s"),
                                    1 => self.set_name("unimp_s"),
                                    4 => {
                                        self.set_name("jeq_s [blink]");
                                        self.is_branch = true;
                                    }
                                    5 => {
                                        if self.instr_name.is_none() {
                                            self.set_name("jne_s [blink]");
                                        }
                                        self.is_branch = true;
                                    }
                                    6 => {
                                        if self.instr_name.is_none() {
                                            self.set_name("j_s [blink]");
                                        }
                                        self.is_branch = true;
                                    }
                                    7 => {
                                        if self.instr_name.is_none() {
                                            self.set_name("j_s.d [blink]");
                                        }
                                        self.is_branch = true;
                                    }
                                    _ => self.set_invalid("??? (2[3])"),
                                }
                            }
                            _ => self.set_invalid("??? (2[3])"),
                        }
                    }
                    2 => self.set_name("sub_s"),
                    4 => self.set_name("and_s"),
                    5 => self.set_name("or_s"),
                    6 => self.set_name("bic_s"),
                    7 => self.set_name("xor_s"),
                    11 => {
                        self.set_name("tst_s");
                        self.decoding_class = 14;
                    }
                    12 => {
                        self.set_name("mul64_s");
                        self.mul = true;
                        self.decoding_class = 14;
                    }
                    13 => {
                        self.set_name("sexb_s");
                        self.decoding_class = 14;
                    }
                    14 => {
                        self.set_name("sexw_s");
                        self.decoding_class = 14;
                    }
                    15 => {
                        self.set_name("extb_s");
                        self.decoding_class = 14;
                    }
                    16 => {
                        self.set_name("extw_s");
                        self.decoding_class = 14;
                    }
                    17 => {
                        self.set_name("abs_s");
                        self.decoding_class = 14;
                    }
                    18 => {
                        self.set_name("not_s");
                        self.decoding_class = 14;
                    }
                    19 => {
                        self.set_name("neg_s");
                        self.decoding_class = 14;
                    }
                    20 => self.set_name("add1_s"),
                    21 => self.set_name("add2_s"),
                    22 => self.set_name("add3_s"),
                    24 => self.set_name("asl_s"),
                    25 => self.set_name("lsr_s"),
                    26 => self.set_name("asr_s"),
                    27 => {
                        self.set_name("asl_s");
                        self.decoding_class = 14;
                    }
                    28 => {
                        self.set_name("asr_s");
                        self.decoding_class = 14;
                    }
                    29 => {
                        self.set_name("lsr_s");
                        self.decoding_class = 14;
                    }
                    30 => {
                        self.set_name("trap_s");
                        self.decoding_class = 33;
                    }
                    31 => {
                        self.set_name("brk_s");
                        self.decoding_class = 26;
                    }
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_LD_S => {
                self.set_name("ld_s");
                self.decoding_class = 28;
            }
            OP_LDB_S => {
                self.set_name("ldb_s");
                self.decoding_class = 28;
            }
            OP_LDW_S => {
                self.set_name("ldw_s");
                self.decoding_class = 28;
            }
            OP_LDWX_S => {
                self.set_name("ldw_s.x");
                self.decoding_class = 28;
            }
            OP_ST_S => {
                self.set_name("st_s");
                self.decoding_class = 28;
            }
            OP_STB_S => {
                self.set_name("stb_s");
                self.decoding_class = 28;
            }
            OP_STW_S => {
                self.set_name("stw_s");
                self.decoding_class = 28;
            }
            OP_SU5 => {
                self.decoding_class = 23;
                match bits(w, 5, 7) {
                    0 => self.set_name("asl_s"),
                    1 => self.set_name("lsr_s"),
                    2 => self.set_name("asr_s"),
                    3 => self.set_name("sub_s"),
                    4 => self.set_name("bset_s"),
                    5 => self.set_name("bclr_s"),
                    6 => self.set_name("bmsk_s"),
                    7 => {
                        self.set_name("btst_s");
                        self.decoding_class = 21;
                    }
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_SP => {
                self.decoding_class = 19;
                match bits(w, 5, 7) {
                    0 => self.set_name("ld_s"),
                    1 => self.set_name("ldb_s"),
                    2 => self.set_name("st_s"),
                    3 => self.set_name("stb_s"),
                    4 => self.set_name("add_s"),
                    5 => {
                        if bits(w, 8, 8) == 0 {
                            self.set_name("add_s");
                        } else {
                            self.set_name("sub_s");
                        }
                    }
                    6 => {
                        self.set_name("pop_s");
                        self.decoding_class = 31;
                    }
                    7 => {
                        self.set_name("push_s");
                        self.decoding_class = 31;
                    }
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_GP => {
                self.decoding_class = 20;
                match bits(w, 9, 10) {
                    0 => self.set_name("ld_s"),
                    1 => self.set_name("ldb_s"),
                    2 => self.set_name("ldw_s"),
                    3 => self.set_name("add_s"),
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_PCL => {
                self.set_name("ld_s");
                self.decoding_class = 29;
            }
            OP_MOV_S => {
                self.set_name("mov_s");
                self.decoding_class = 30;
            }
            OP_ADD_CMP => {
                self.decoding_class = 21;
                if bit(w, 7) == 1 {
                    self.set_name("cmp_s");
                } else {
                    self.set_name("add_s");
                }
            }
            OP_BR_S => {
                self.decoding_class = 25;
                self.is_branch = true;
                if bit(w, 7) == 1 {
                    self.set_name("brne_s");
                } else {
                    self.set_name("breq_s");
                }
            }
            OP_B_S => {
                self.decoding_class = 24;
                self.is_branch = true;
                match bits(w, 9, 10) {
                    0 => self.set_name("b_s"),
                    1 => self.set_name("beq_s"),
                    2 => self.set_name("bne_s"),
                    3 => match bits(w, 6, 8) {
                        0 => self.set_name("bgt_s"),
                        1 => self.set_name("bge_s"),
                        2 => self.set_name("blt_s"),
                        3 => self.set_name("ble_s"),
                        4 => self.set_name("bhi_s"),
                        5 => self.set_name("bhs_s"),
                        6 => self.set_name("blo_s"),
                        7 => self.set_name("bls_s"),
                        _ => self.set_invalid("??? (2[3])"),
                    },
                    _ => self.set_invalid("??? (2[3])"),
                }
            }
            OP_BL_S => {
                self.decoding_class = 24;
                self.set_name("bl_s");
                self.is_branch = true;
            }
            _ => self.set_invalid("???"),
        }
    }
}

impl Dsm {
    // -- Phase 3: decode the operands (the decoding-class switch) -----
    //
    // Each case ends by rendering `self.fmt` into `self.operand`
    // (the C `my_sprintf(state, state->operandBuffer, formatString,
    // ...)`). Cases that print an address use `post_address`, whose
    // `@N` marker is translated in `finish`.

    fn render(&mut self) {
        self.operand = self.fmt.render();
    }

    fn phase3(&mut self) {
        let w = self.w0();
        let addr = self.addr;
        match self.decoding_class {
            0 => {
                // 32-bit instructions with 3 operands.
                match bits(w, 22, 23) {
                    0 => {
                        self.check_field_c();
                        if self.is_limm == 0 {
                            self.check_field_b();
                        } else {
                            self.field_b();
                            if !self.field_b_is_reg {
                                self.field_b = self.field_c;
                            }
                        }
                        self.check_field_a();
                        self.check_flag();
                    }
                    1 => {
                        self.check_field_b();
                        self.field_c_plain();
                        self.field_c_is_reg = false;
                        self.check_field_a();
                        self.check_flag();
                    }
                    2 => {
                        self.field_c_is_reg = false;
                        self.field_c = fields(w);
                        self.check_field_b();
                        if self.is_limm != 0 {
                            self.field_a_is_reg = false;
                            self.field_a = 0;
                        } else {
                            self.field_a = self.field_b;
                        }
                        self.check_flag();
                    }
                    3 => {
                        self.check_field_b();
                        if self.is_limm != 0 {
                            self.field_a_is_reg = false;
                            self.field_a = 0;
                            self.field_c_plain();
                            if bit(w, 5) == 1 {
                                self.field_c_is_reg = false;
                            } else if self.field_c == 62 {
                                self.field_c_is_reg = false;
                                self.field_c = self.field_b;
                            }
                        } else {
                            self.field_a = self.field_b;
                            if bit(w, 5) == 1 {
                                self.field_c_plain();
                                self.field_c_is_reg = false;
                            } else {
                                self.check_field_c();
                            }
                        }
                        self.check_flag_cond();
                    }
                    _ => {}
                }
                self.write_instr_name();
                self.wf_x(0);
                self.wf_comma_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            1 => {
                // 32-bit instructions with 2 operands.
                self.check_field_c();
                self.field_b();
                self.check_flag();
                if bits(w, 22, 23) == 1 {
                    self.field_c_is_reg = false;
                }
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            2 => {
                // BTST, CMP, MUL64, MULU64.
                let subopcode = bits(w, 22, 23);
                if subopcode == 0 || (subopcode == 3 && bit(w, 5) == 0) {
                    self.check_field_c();
                    if self.is_limm != 0 {
                        self.field_b();
                        if !self.field_b_is_reg {
                            self.field_b = self.field_c;
                        }
                    } else {
                        self.check_field_b();
                    }
                } else if subopcode == 1 || (subopcode == 3 && bit(w, 5) == 1) {
                    self.field_c_plain();
                    self.field_c_is_reg = false;
                    self.check_field_b();
                } else if subopcode == 2 {
                    self.field_b();
                    self.field_c = fields(w);
                    self.field_c_is_reg = false;
                }
                if subopcode == 3 {
                    self.check_cond();
                }
                self.write_instr_name();
                if self.mul {
                    // The first operand is 0 for multiply insns
                    // (fieldA is 0 here, printed as a register).
                    self.wf_x(0);
                    self.wf_comma_x(1);
                    self.wf_comma_x(2);
                } else {
                    self.wf_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            3 => {
                // FLAG instruction.
                let subopcode = bits(w, 22, 23);
                if subopcode == 0 || (subopcode == 3 && bit(w, 5) == 0) {
                    self.check_field_c();
                } else if subopcode == 1 || (subopcode == 3 && bit(w, 5) == 1) {
                    self.field_c_plain();
                    self.field_c_is_reg = false;
                } else if subopcode == 2 {
                    self.field_c = fields(w);
                    self.field_c_is_reg = false;
                }
                if subopcode == 3 {
                    self.check_cond();
                }
                self.flag = 0;
                self.write_instr_name();
                self.wf_x(2);
                self.render();
            }
            4 => {
                // j / jl.
                let subopcode = bits(w, 22, 23);
                if subopcode == 0 || (subopcode == 3 && bit(w, 5) == 0) {
                    self.check_field_c();
                    if self.field_c == 29 || self.field_c == 31 {
                        self.check_flag();
                    }
                } else if subopcode == 1 || (subopcode == 3 && bit(w, 5) == 1) {
                    self.field_c_plain();
                    self.field_c_is_reg = false;
                } else if subopcode == 2 {
                    self.field_c = fields(w);
                    self.field_c_is_reg = false;
                }
                if subopcode == 3 {
                    self.check_cond();
                }
                self.nullify = bit(w, 16) == 1;
                self.write_instr_name();
                if self.field_c_is_reg {
                    self.fmt.lit("[");
                    self.fmt.segs.push(Seg::Reg(self.field_c));
                    self.fmt.lit("]");
                } else {
                    let s = self.post_address(self.field_c);
                    self.fmt.str_arg(s);
                }
                self.render();
            }
            5 => {
                // LD instruction (major-4 fallback class).
                self.check_field_a();
                self.check_field_b();
                if field_a(w) == 62 {
                    self.instr_name = Some("prefetch");
                }
                if self.is_limm != 0 {
                    self.field_c_plain();
                    if !self.field_c_is_reg {
                        self.field_c = self.field_b;
                    }
                } else {
                    self.check_field_c();
                }
                self.direct_mem = bit(w, 15) == 1;
                self.addr_writeback = bits(w, 22, 23) as i32;
                self.sign_extend = bit(w, 16) == 1;
                self.write_instr_name();
                if self.field_a_is_reg {
                    self.wf_x_comma_lb(0);
                } else {
                    self.fmt.skip();
                    self.wf_lb();
                }
                if self.field_b_is_reg || self.field_b != 0 {
                    self.wf_x(1);
                } else {
                    self.field_b = self.field_c;
                }
                self.wf_comma_x_rb(2);
                self.render();
            }
            6 => {
                // LD instruction (op_LD).
                self.check_field_b();
                self.check_field_a();
                if field_a(w) == 62 {
                    self.instr_name = Some("prefetch");
                }
                self.field_c = field_d9(w);
                self.field_c_is_reg = false;
                self.direct_mem = bit(w, 11) == 1;
                if self.field_b_is_reg && self.field_b != 62 {
                    self.addr_writeback = bits(w, 9, 10) as i32;
                }
                self.sign_extend = bit(w, 6) == 1;
                self.write_instr_name();
                if self.field_a_is_reg {
                    self.wf_x_comma_lb(0);
                } else {
                    self.fmt.skip();
                    self.wf_lb();
                }
                if !self.field_b_is_reg {
                    self.field_b += self.field_c;
                    // The offset is fieldC plus the limm (fieldB
                    // holds the limm when it is not a register);
                    // `_offset` was fieldC, plus fieldB.
                    self.wf_x_rb(1);
                } else {
                    self.wf_x(1);
                    self.wf_comma_x_rb(2);
                }
                self.render();
            }
            7 => {
                // ST instruction (op_ST).
                self.check_field_b();
                self.check_field_c();
                self.field_a = field_d9(w);
                self.field_a_is_reg = false;
                self.direct_mem = bit(w, 5) == 1;
                self.addr_writeback = bits(w, 3, 4) as i32;
                self.write_instr_name();
                self.wf_x_comma_lb(2);
                if self.field_a == 0 {
                    self.wf_x_rb(1);
                } else {
                    self.wf_x(1);
                    self.field_a_is_reg = false;
                    self.wf_comma_x_rb(0);
                }
                self.render();
            }
            8 => {
                // SR instruction.
                self.check_field_b();
                match bits(w, 22, 23) {
                    0 => {
                        if self.is_limm != 0 {
                            self.field_c_plain();
                            if !self.field_c_is_reg {
                                self.field_c = self.field_b;
                            }
                        } else {
                            self.check_field_c();
                        }
                    }
                    1 => {
                        self.field_c_plain();
                        self.field_c_is_reg = false;
                    }
                    2 => {
                        self.field_c = fields(w);
                        self.field_c_is_reg = false;
                    }
                    _ => {}
                }
                self.write_instr_name();
                self.wf_x_comma_lb(1);
                self.uses_aux_reg = true;
                self.wf_x(2);
                self.wf_rb();
                self.render();
            }
            9 => {
                // ARC_BBIT0/ARC_BBIT1.
                self.check_field_c();
                if self.is_limm != 0 || bit(w, 4) == 1 {
                    self.field_c_is_reg = false;
                    self.field_b();
                } else {
                    self.check_field_b();
                }
                self.field_a_is_reg = false;
                self.field_a = 0;
                self.field_a = fields9(w);
                self.field_a += (addr & !0x3) as i32;
                self.check_nullify();
                self.write_instr_name();
                self.add_target(self.field_a);
                self.wf_x(1);
                self.wf_comma_x(2);
                self.fmt.lit(",");
                let s = self.post_address(self.field_a);
                self.fmt.str_arg(s);
                self.render();
            }
            10 => {
                // LR instruction.
                self.check_field_b();
                match bits(w, 22, 23) {
                    0 => self.check_field_c(),
                    1 => {
                        self.field_c_plain();
                        self.field_c_is_reg = false;
                    }
                    2 => {
                        self.field_c = fields(w);
                        self.field_c_is_reg = false;
                    }
                    _ => {}
                }
                self.write_instr_name();
                self.wf_x_comma_lb(1);
                self.uses_aux_reg = true;
                self.wf_x(2);
                self.wf_rb();
                self.render();
            }
            11 => {
                // lp instruction.
                if bits(w, 22, 23) == 3 {
                    self.field_c_plain();
                    self.check_cond();
                } else {
                    self.field_c = fields(w);
                }
                self.field_c <<= 1;
                self.field_c += (addr & !0x3) as i32;
                self.write_instr_name();
                self.add_target(self.field_c);
                self.field_c_is_reg = false;
                let s = self.post_address(self.field_c);
                self.fmt.str_arg(s);
                self.render();
            }
            12 => {
                // MOV instruction.
                self.field_b();
                let subopcode = bits(w, 22, 23);
                if subopcode == 0 || (subopcode == 3 && bit(w, 5) == 0) {
                    self.check_field_c();
                } else if subopcode == 1 || (subopcode == 3 && bit(w, 5) == 1) {
                    self.field_c_plain();
                    self.field_c_is_reg = false;
                } else if subopcode == 2 {
                    self.field_c = fields(w);
                    self.field_c_is_reg = false;
                }
                if subopcode == 3 {
                    self.check_flag_cond();
                } else {
                    self.check_flag();
                }
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            13 => {
                // "B", "BL" instruction.
                self.field_a = 0;
                if (self.opcode == OP_BC && bit(w, 16) == 1)
                    || (self.opcode == OP_BLC && bit(w, 17) == 1)
                {
                    self.field_a = (bits(w, 0, 4) << 10) as i32;
                }
                self.field_a |= bits(w, 6, 15) as i32;
                if self.opcode == OP_BLC {
                    self.field_a <<= 9;
                    self.field_a |= bits(w, 18, 26) as i32;
                    self.field_a <<= 2;
                } else {
                    self.field_a <<= 10;
                    self.field_a |= bits(w, 17, 26) as i32;
                    self.field_a <<= 1;
                }
                if (self.opcode == OP_BC && bit(w, 16) == 1)
                    || (self.opcode == OP_BLC && bit(w, 17) == 1)
                {
                    self.field_a = sign_extend(self.field_a, 25);
                } else {
                    self.field_a = sign_extend(self.field_a, 21);
                }
                self.field_a += (addr & !0x3) as i32;
                // The C `else if` repeats the OP_BC/bit-16 arm of the
                // first `if`, so both arms call check_nullify; merge.
                if (bit(w, 16) == 1 && self.opcode == OP_BC)
                    || (self.opcode == OP_BLC && bits(w, 16, 17) == 2)
                {
                    self.check_nullify();
                } else {
                    self.check_cond_nullify();
                }
                self.write_instr_name();
                self.add_target(self.field_a);
                let s = self.post_address(self.field_a);
                self.fmt.str_arg(s);
                self.render();
            }
            14 => {
                // Extension instructions (16-bit) / mul64_s.
                self.field_c_ac_m();
                self.field_b_ac_m();
                self.write_instr_name();
                if self.mul {
                    self.field_a = 0;
                    self.field_a_is_reg = false;
                    self.wf_x(0);
                    self.wf_comma_x(1);
                    self.wf_comma_x(2);
                } else {
                    self.wf_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            15 => {
                // ARCompact 16-bit Load/Add register-register.
                self.field_c_ac_m();
                self.field_b_ac_m();
                self.field_a_ac_m();
                self.write_instr_name();
                if bits(w, 3, 4) != 3 {
                    self.wf_x_comma_lb(0);
                    self.wf_x(1);
                    self.wf_comma_x_rb(2);
                } else {
                    self.wf_x(0);
                    self.wf_comma_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            16 => {
                // ARCompact 16-bit Add/Sub/Shift immediate.
                self.field_c_ac_m();
                self.field_b_ac_m();
                self.field_a = field_a_ac(w);
                self.field_a_is_reg = false;
                self.write_instr_name();
                self.wf_x(2);
                self.wf_comma_x(1);
                self.wf_comma_x(0);
                self.render();
            }
            17 => {
                // add_s: one Dest/Source can be any of r0-r63.
                self.check_field_h_ac();
                self.field_b_ac_m();
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            18 => {
                // mov_s/cmp_s: one Dest/Source can be any of r0-r63.
                if bits(w, 3, 4) == 1 || bits(w, 3, 4) == 2 {
                    self.check_field_h_ac();
                } else if bits(w, 3, 4) == 3 {
                    self.field_h_ac();
                }
                self.field_b_ac_m();
                self.write_instr_name();
                if bits(w, 3, 4) == 3 {
                    self.wf_x(2);
                    self.wf_comma_x(1);
                } else {
                    self.wf_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            19 => {
                // Stack pointer-based instructions.
                if bits(w, 5, 7) == 5 {
                    self.field_a = 28;
                } else {
                    self.field_b_ac_m();
                    self.field_a = self.field_b;
                }
                self.field_b = 28;
                self.field_c = field_u_ac(w) << 2;
                self.field_c_is_reg = false;
                self.write_instr_name();
                match bits(w, 5, 7) {
                    0..=3 => {
                        self.wf_x_comma_lb(0);
                        self.wf_x(1);
                        self.wf_comma_x_rb(2);
                    }
                    _ => {
                        self.wf_x(0);
                        self.wf_comma_x(1);
                        self.wf_comma_x(2);
                    }
                }
                self.render();
            }
            20 => {
                // gp-relative instructions.
                self.field_a = 0;
                self.field_b = 26;
                self.field_c = fields_ac(w);
                match bits(w, 9, 10) {
                    0 | 3 => self.field_c <<= 2,
                    2 => self.field_c <<= 1,
                    _ => {}
                }
                self.field_c_is_reg = false;
                self.write_instr_name();
                if bits(w, 9, 10) != 3 {
                    self.wf_x_comma_lb(0);
                    self.wf_x(1);
                    self.wf_comma_x_rb(2);
                } else {
                    self.wf_x(0);
                    self.wf_comma_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            21 => {
                // add/cmp/btst instructions.
                self.field_b_ac_m();
                if self.opcode == OP_SU5 {
                    self.field_c = bits(w, 0, 4) as i32;
                } else {
                    self.field_c = bits(w, 0, 6) as i32;
                }
                self.field_c_is_reg = false;
                self.write_instr_name();
                if bit(w, 7) == 0 {
                    self.wf_x(1);
                    self.wf_comma_x(1);
                    self.wf_comma_x(2);
                } else {
                    self.wf_x(1);
                    self.wf_comma_x(2);
                }
                self.render();
            }
            22 => {
                // ARCompact 16-bit general ops / single ops.
                self.field_c_ac_m();
                self.field_b_ac_m();
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            23 => {
                // Shift/subtract/bit immediate instructions.
                self.field_b_ac_m();
                self.field_c = field_u_ac(w);
                self.field_c_is_reg = false;
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            24 => {
                // ARCompact 16-bit Branch conditionally.
                if self.opcode == OP_BL_S {
                    self.field_a = (bits(w, 0, 10) << 2) as i32;
                    self.field_a = sign_extend(self.field_a, 13);
                } else if bits(w, 9, 10) != 3 {
                    self.field_a = (bits(w, 0, 8) << 1) as i32;
                    self.field_a = sign_extend(self.field_a, 10);
                } else {
                    self.field_a = (bits(w, 0, 5) << 1) as i32;
                    self.field_a = sign_extend(self.field_a, 7);
                }
                self.field_a += (addr & !0x3) as i32;
                self.write_instr_name();
                self.add_target(self.field_a);
                let s = self.post_address(self.field_a);
                self.fmt.str_arg(s);
                self.render();
            }
            25 => {
                // ARCompact 16-bit Branch conditionally on reg z/nz.
                self.field_b_ac_m();
                self.field_c = (bits(w, 0, 6) << 1) as i32;
                self.field_c = sign_extend(self.field_c, 8);
                self.field_c += (addr & !0x3) as i32;
                self.field_a = 0;
                self.field_a_is_reg = false;
                self.field_c_is_reg = false;
                self.write_instr_name();
                self.add_target(self.field_c);
                self.wf_x(1);
                self.wf_comma_x(0);
                self.fmt.lit(",");
                let s = self.post_address(self.field_c);
                self.fmt.str_arg(s);
                self.render();
            }
            26 => {
                // Zero operand instructions.
                self.write_instr_name();
                self.operand = String::new();
            }
            27 => {
                // j_s instruction.
                self.field_b_ac_m();
                self.write_instr_name();
                self.fmt.lit("[");
                self.fmt.segs.push(Seg::Reg(self.field_b));
                self.fmt.lit("]");
                self.render();
            }
            28 => {
                // Load/Store with offset.
                self.field_c_ac_m();
                self.field_b_ac_m();
                match self.opcode {
                    OP_LD_S | OP_ST_S => self.field_a = field_u_ac(w) << 2,
                    OP_LDB_S | OP_STB_S => self.field_a = field_u_ac(w),
                    OP_LDW_S | OP_LDWX_S | OP_STW_S => self.field_a = field_u_ac(w) << 1,
                    _ => {}
                }
                self.field_a_is_reg = false;
                self.write_instr_name();
                self.wf_x_comma_lb(2);
                self.wf_x(1);
                self.wf_comma_x(0);
                self.wf_rb();
                self.render();
            }
            29 => {
                // Load pc-relative.
                self.field_b_ac_m();
                self.field_c = 63;
                self.field_a = (bits(w, 0, 7) << 2) as i32;
                self.field_a_is_reg = false;
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(2);
                self.wf_comma_x(0);
                self.render();
            }
            30 => {
                // mov immediate.
                self.field_b_ac_m();
                self.field_c = bits(w, 0, 7) as i32;
                self.field_c_is_reg = false;
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            31 => {
                // push/pop instructions.
                if bits(w, 0, 4) == 1 {
                    self.field_b_ac_m();
                } else if bits(w, 0, 4) == 17 {
                    self.field_b = 31;
                }
                self.write_instr_name();
                self.wf_x(1);
                self.render();
            }
            32 => {
                // Single operand instruction.
                if bits(w, 22, 23) == 0 {
                    self.check_field_c();
                } else {
                    self.field_c_plain();
                    self.field_c_is_reg = false;
                }
                self.write_instr_name();
                if self.field_c == 0 {
                    self.operand = String::new();
                } else {
                    self.wf_x(2);
                    self.render();
                }
            }
            33 => {
                // trap_s and the A700 16-bit instructions with
                // unsigned 6-bit fields B and C.
                self.field_c = field_c_ac(w);
                self.field_b = field_b_ac(w);
                self.field_c_is_reg = false;
                self.field_b_is_reg = false;
                self.write_instr_name();
                // The format is a single `%d` of the combined value.
                self.fmt
                    .segs
                    .push(Seg::Dec((self.field_b << 3) | self.field_c));
                self.render();
            }
            34 => {
                // ex/llock/scond: `<op>.<di> b,[c]`.
                self.check_field_c();
                self.field_b();
                self.direct_mem = bit(w, 15) == 1;
                if bits(w, 22, 23) == 1 {
                    self.field_c_is_reg = false;
                }
                self.write_instr_name();
                self.wf_x_comma_lb(1);
                self.wf_x_rb(2);
                self.render();
            }
            35 => {
                // sub_s.ne instruction.
                self.field_b_ac_m();
                self.write_instr_name();
                // The format is `%r,%r,%r` (no spaces).
                self.fmt.segs.push(Seg::Reg(self.field_b));
                self.fmt.lit(",");
                self.fmt.segs.push(Seg::Reg(self.field_b));
                self.fmt.lit(",");
                self.fmt.segs.push(Seg::Reg(self.field_b));
                self.render();
            }
            36 => {
                // 1-operand extension instruction.
                self.field_b_ac_m();
                self.write_instr_name();
                self.wf_x(1);
                self.render();
            }
            37 | 39 | 41 => {
                // SIMD load/store / move (dead code: enable_simd=0).
                self.check_field_a();
                self.check_field_b();
                if self.decoding_class == 41 {
                    self.field_c_plain();
                } else {
                    // FIELD_U8.
                    self.field_c = bits(w, 15, 16) as i32;
                    self.field_c <<= 6;
                    self.field_c |= field_c(w);
                    self.field_c_is_reg = false;
                    if self.simd_scale > 0 {
                        self.field_c <<= self.simd_scale;
                    }
                }
                self.field_c_is_reg = false;
                self.write_instr_name();
                if self.decoding_class == 37 {
                    self.wf_x_comma_lb(0);
                } else {
                    self.wf_x_comma(0);
                }
                self.wf_comma_x(1);
                if self.decoding_class == 37 {
                    self.wf_x_rb(2);
                } else {
                    self.wf_x(2);
                }
                self.render();
            }
            38 => {
                // SIMD load with base register (dead code).
                self.check_field_a();
                self.check_field_b();
                self.write_instr_name();
                self.wf_x_comma_lb(0);
                self.wf_x_rb(1);
                self.render();
            }
            40 => {
                // SIMD two-register ops (dead code).
                self.check_field_b();
                self.check_field_c();
                self.write_instr_name();
                self.wf_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            42 => {
                // SIMD three-register ops (dead code).
                self.check_field_a();
                self.check_field_b();
                self.field_c_plain();
                self.write_instr_name();
                self.wf_x(0);
                self.wf_comma_x(1);
                self.wf_comma_x(2);
                self.render();
            }
            43 => {
                // SIMD single-register ops (dead code).
                self.check_field_c();
                if bits(w, 17, 23) == 55 {
                    self.field_c_is_reg = false;
                }
                self.write_instr_name();
                self.wf_x(2);
                self.render();
            }
            44 => {
                // rtsc instruction.
                self.field_b = 0;
                self.field_b_is_reg = false;
                self.write_instr_name();
                self.wf_x(0);
                self.wf_comma_x(1);
                self.render();
            }
            _ => {
                // Bad decoding class: the C code calls mwerror (a
                // no-op here) and leaves the buffers as they are.
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Driver: dsmOneArcInst + ARCompact_decodeInstr display logic
// ---------------------------------------------------------------------------

impl Dsm {
    /// Run the decoder. Returns the instruction length (the C
    /// `offset`, or the initial length on the early return).
    fn run(&mut self) -> i32 {
        // ARCtangent-A5 basecase instruction, little-endian: the
        // 32-bit word is half-swapped (`bfd_getm32`).
        if self.endian == Endian::Little && self.instruction_len == 4 {
            self.words[0] = getm32(self.words[0]);
        }
        if self.instruction_len == 4 {
            if self.next_word(0) == 0 {
                // `if (!NEXT_WORD (0)) return 0;`: the buffers stay
                // empty, so the display prints a single space.
                return self.instruction_len;
            }
            self.opcode = opcode(self.words[0]);
        } else {
            if self.next_word_ac(0) == 0 {
                return self.instruction_len;
            }
            self.opcode = opcode_ac(self.words[0]);
        }

        self.phase1();

        // Extension instructions: the extension map is empty in the
        // rasm2 path, so `instruction_name` returns NULL and the
        // assignment overwrites any `??? (...)` name set in phase 1
        // with NULL; the fallback then sets it to `???`. The flags
        // stay at the initial AC_SYNTAX_3OP (1).
        if self.invalid {
            self.instr_name = Some("???");
            if self.instruction_len == 2 {
                self.decoding_class = 22;
            } else {
                self.decoding_class = 0;
            }
        }

        // Reset the locals, as the C code does before the decode switch.
        self.field_a_is_reg = true;
        self.field_b_is_reg = true;
        self.field_c_is_reg = true;
        self.flag = 0;
        self.cond = 0;
        self.is_limm = 0;
        self.nullify = false;
        self.sign_extend = false;
        self.addr_writeback = 0;
        self.direct_mem = false;
        self.uses_aux_reg = false;

        self.phase3();
        self.instruction_len = self.offset;
        self.instruction_len
    }

    /// The `ARCompact_decodeInstr` display step: split a space out of
    /// the instruction name when the operand is empty, then translate
    /// the `@N` marker to the printed address.
    fn finish(&self) -> (String, String) {
        let mut instr = self.instr.clone();
        let mut operand = self.operand.clone();
        if let Some(sp) = instr.find(' ')
            && operand.is_empty()
        {
            operand = instr[sp + 1..].to_string();
            instr = instr[..sp].to_string();
        }
        if self.acnt != 0 {
            // `__TRANSLATION_REQUIRED`: replace the first `@N` with
            // the printed address.
            if let Some(at) = operand.find('@') {
                let before = operand[..at].to_string();
                let digit = operand.as_bytes().get(at + 1).copied().unwrap_or(b'0');
                let idx = (digit as char).to_digit(10).unwrap_or(0) as usize;
                let addr = self.addresses.get(idx).copied().unwrap_or(0);
                operand = format!("{before}0x{addr:08x}");
            }
        }
        (instr, operand)
    }
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0) as u32;
    b(off) | (b(off + 1) << 8) | (b(off + 2) << 16) | (b(off + 3) << 24)
}

fn read_u32_be(bytes: &[u8], off: usize) -> u32 {
    let b = |i: usize| bytes.get(i).copied().unwrap_or(0) as u32;
    (b(off) << 24) | (b(off + 1) << 16) | (b(off + 2) << 8) | b(off + 3)
}

/// The size `arcompact_op` in the plugin computes for a bits-16
/// instruction. The plugin's `decode` calls the disassembler for
/// the mnemonic and then `arcompact_op` for the size (and type):
/// the default size is 2 when the major opcode is >= 0x0c and 4
/// otherwise, bumped to 8 (or 6, or 4 for nop_s) by the limm and
/// special-subopcode rules below. `w0`/`w1` are the arranged words
/// (`r_read_me32_arc` for LE, `r_read_be32` for BE).
fn arcompact_op_size(w0: u32, _w1: u32) -> usize {
    let opcode = (w0 & 0xf8000000) >> 27;
    let mut size = if opcode >= 0x0c { 2 } else { 4 };
    // The 6-bit B/C/A fields and the 2-bit format, as computed in
    // `arcompact_op` / `arcompact_genops` from the arranged word.
    let b_field = ((w0 & 0x07000000) >> 24) | ((w0 & 0x7000) >> 9);
    let c_field = (w0 & 0x00000fc0) >> 6;
    let a_field = w0 & 0x3f;
    let format = (w0 & 0x00c00000) >> 22;
    match opcode {
        1 => {
            let fmt = (w0 & 0x00010000) >> 16;
            if fmt == 1 {
                let fmt2 = (w0 & 0x10) >> 4;
                if b_field == 62 || (fmt2 == 0 && c_field == 62) {
                    size = 8;
                }
            }
        }
        2 => {
            if b_field == 62 {
                size = 8;
            }
        }
        3 => {
            if b_field == 62 || c_field == 62 {
                size = 8;
            }
        }
        4 => {
            // `arcompact_genops`: limm fields first, then the add
            // subopcodes (0x00 falls through to 0x01, which sets 8).
            if b_field == 62
                || ((format == 0 || format == 1) && a_field == 62)
                || (format == 0 && c_field == 62)
                || (format == 3 && (a_field & 0x20) == 0 && c_field == 62)
            {
                size = 8;
            }
            let subop = (w0 & 0x003f0000) >> 16;
            if matches!(subop, 0x00 | 0x01 | 0x14 | 0x15 | 0x16) {
                size = 8;
            }
        }
        5..=8 => {
            // Extension instructions: same limm rules, except the
            // format-3 case tests `(a & 0x20) == 0x20` (the opposite
            // of genops).
            if b_field == 62
                || ((format == 0 || format == 1) && a_field == 62)
                || (format == 0 && c_field == 62)
                || (format == 3 && (a_field & 0x20) == 0x20 && c_field == 62)
            {
                size = 8;
            }
        }
        0x0e => {
            let c = ((w0 & 0x00e00000) >> 21) | ((w0 & 0x00070000) >> 13);
            if c == 62 {
                size = 6;
            }
        }
        0x0f => {
            let subop = (w0 & 0x001f0000) >> 16;
            if subop == 0 {
                let c = (w0 & 0x00e00000) >> 21;
                if c == 7 {
                    let b = (w0 & 0x07000000) >> 24;
                    if b == 0 {
                        // nop_s.
                        size = 4;
                    }
                }
            }
        }
        0x19 => {
            let subop = (w0 & 0x06000000) >> 25;
            if subop == 3 {
                // gp-relative add_s.
                size = 8;
            }
        }
        _ => {}
    }
    size
}

/// Decode one ARCompact instruction (bits 16).
///
/// Mirrors the plugin: fewer than 2 bytes is an error (the caller
/// prints one-byte `invalid`); otherwise the words are read with
/// zero padding, `dsmOneArcInst` runs, and the size is capped at
/// the remaining input length.
pub fn decode_arc_compact(
    bytes: &[u8],
    base: u64,
    endian: Endian,
    mach700: bool,
) -> Result<Instruction> {
    if bytes.is_empty() {
        return Err(Error::Truncated { offset: 0 });
    }
    if bytes.len() < 2 {
        // The plugin returns -1; the session prints one-byte `invalid`.
        return Ok(Instruction::new(base, bytes[..1].to_vec(), "invalid", ""));
    }
    let (lowbyte, highbyte) = match endian {
        Endian::Little => (1usize, 0usize),
        Endian::Big => (0usize, 1usize),
    };
    let first_low = bytes.get(lowbyte).copied().unwrap_or(0);
    let is_16bit = (first_low & 0xf8) > 0x38 && (first_low & 0xf8) != 0x48;
    let (words, initial_len) = if is_16bit {
        let w0 = ((bytes[lowbyte] as u32) << 8) | (bytes[highbyte] as u32);
        let w1 = match endian {
            Endian::Little => read_u32_le(bytes, 2),
            Endian::Big => read_u32_be(bytes, 2),
        };
        ([w0, w1], 2)
    } else {
        let w0 = match endian {
            Endian::Little => read_u32_le(bytes, 0),
            Endian::Big => read_u32_be(bytes, 0),
        };
        let w1 = match endian {
            Endian::Little => read_u32_le(bytes, 4),
            Endian::Big => read_u32_be(bytes, 4),
        };
        ([w0, w1], 4)
    };
    let mut dsm = Dsm::new(words, initial_len, base, endian, mach700);
    let computed = dsm.run();
    let (mnemonic, operands) = dsm.finish();
    // The plugin's `decode` takes the mnemonic from the disassembler
    // but the size from `arcompact_op` (which overwrites the
    // disassembler size with 2/4 by major opcode, bumped by the
    // limm/special rules). `arcompact_op` bails out when fewer than
    // 8 bytes remain, leaving the disassembler size in place.
    let final_size = if bytes.len() < 8 {
        (computed as usize).min(bytes.len())
    } else {
        let (w0, w1) = match endian {
            Endian::Little => (getm32(read_u32_le(bytes, 0)), getm32(read_u32_le(bytes, 4))),
            Endian::Big => (read_u32_be(bytes, 0), read_u32_be(bytes, 4)),
        };
        arcompact_op_size(w0, w1).min(bytes.len())
    };
    let mut insn = Instruction::new(base, bytes[..final_size].to_vec(), mnemonic, operands);
    if dsm.tcnt > 0 {
        insn.branch_target = Some(dsm.targets[0] as u32 as u64);
    }
    Ok(insn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(hex: &str) -> Instruction {
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        decode_arc_compact(&bytes, 0, Endian::Little, false).unwrap()
    }

    #[test]
    fn compact_all_zero_is_blank() {
        // words[0] == 0: dsmOneArcInst returns early, the display
        // prints a single space (empty mnemonic, empty operands).
        let insn = dec("0000");
        assert_eq!(insn.mnemonic, "");
        assert_eq!(insn.operands, "");
        assert_eq!(insn.size(), 2);
    }

    #[test]
    fn compact_bl_s_neg() {
        let insn = dec("ffff");
        assert_eq!(insn.mnemonic, "bl_s");
        assert_eq!(insn.operands, "0xfffffffc");
        assert_eq!(insn.size(), 2);
    }

    #[test]
    fn compact_ld_32bit() {
        // 78110040 -> ld r0, [r33, 120] (32-bit insn in compact mode).
        let insn = dec("78110040");
        assert_eq!(insn.mnemonic, "ld");
        assert_eq!(insn.operands, "r0, [r33, 120]");
        assert_eq!(insn.size(), 4);
    }

    #[test]
    fn compact_invalid_extension() {
        // 1234 -> ??? r0, r4, r0 (invalid opcode, 3OP fallback class).
        let insn = dec("1234");
        assert_eq!(insn.mnemonic, "???");
        assert_eq!(insn.operands, "r0, r4, r0");
        assert_eq!(insn.size(), 2);
    }

    #[test]
    fn compact_single_byte_invalid() {
        let insn = decode_arc_compact(&[0x00], 0, Endian::Little, false).unwrap();
        assert_eq!(insn.mnemonic, "invalid");
        assert_eq!(insn.size(), 1);
    }

    #[test]
    fn compact_trap0_vs_swi() {
        // op_MAJOR_4 subopcode 47, BITS(0,5)==63, BITS(24,26)==2.
        let bytes = [0x2f, 0x22, 0x3f, 0x00];
        let swi = decode_arc_compact(&bytes, 0, Endian::Little, false).unwrap();
        assert_eq!(swi.mnemonic, "swi");
        let trap = decode_arc_compact(&bytes, 0, Endian::Little, true).unwrap();
        assert_eq!(trap.mnemonic, "trap0");
    }
}

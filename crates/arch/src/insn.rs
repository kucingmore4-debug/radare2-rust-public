use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InsnType {
    Invalid,
    Nop,
    Mov,
    Load,
    Store,
    Lea,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Not,
    Neg,
    Shl,
    Shr,
    Cmp,
    Test,
    Call,
    Ret,
    Jmp,
    Jcc,
    Push,
    Pop,
    Syscall,
    Interrupt,
    Trap,
    Other,
}

impl InsnType {
    pub fn is_control_flow(self) -> bool {
        matches!(
            self,
            InsnType::Call | InsnType::Ret | InsnType::Jmp | InsnType::Jcc
        )
    }

    pub fn is_unconditional_jump(self) -> bool {
        matches!(self, InsnType::Jmp | InsnType::Ret)
    }

    pub fn is_call(self) -> bool {
        self == InsnType::Call
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub ty: InsnType,
    pub branch_target: Option<u64>,
}

impl Instruction {
    pub fn new(
        address: u64,
        bytes: Vec<u8>,
        mnemonic: impl Into<String>,
        operands: impl Into<String>,
    ) -> Instruction {
        let mnemonic = mnemonic.into();
        let operands = operands.into();
        let ty = classify_with_operands(&mnemonic, &operands);
        Instruction {
            address,
            bytes,
            mnemonic,
            operands,
            ty,
            branch_target: None,
        }
    }

    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    pub fn end_address(&self) -> u64 {
        self.address.wrapping_add(self.size() as u64)
    }

    pub fn is_control_flow(&self) -> bool {
        self.ty.is_control_flow()
    }

    pub fn text(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }
}

impl std::fmt::Display for Instruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#010x}: {}", self.address, self.text())
    }
}

/// Map a mnemonic to a coarse instruction class. Mnemonic matching is
/// case-insensitive and covers x86, ARM/AArch64, RISC-V, MIPS and PowerPC.
/// Mnemonics from a decoder are already lowercase, so the common path
/// matches without allocating a lowered copy.
pub fn classify(mnemonic: &str) -> InsnType {
    classify_with_operands(mnemonic, "")
}

/// Same as [`classify`], but a few forms need their operands to tell a
/// return from an indirect jump: `bx lr` returns, `bx r3` jumps, and a
/// load into `pc` from the stack returns.
pub fn classify_with_operands(mnemonic: &str, operands: &str) -> InsnType {
    if mnemonic.bytes().any(|b| b.is_ascii_uppercase()) {
        return classify_with_operands_lowered(&mnemonic.to_ascii_lowercase(), operands);
    }
    classify_with_operands_lowered(mnemonic, operands)
}

pub(crate) fn mentions_pc(operands: &str) -> bool {
    operands
        .split([',', ' ', '{', '}', '[', ']'])
        .any(|t| t.trim() == "pc")
}

fn classify_with_operands_lowered(m: &str, operands: &str) -> InsnType {
    match m {
        // The reference's capstone plugin treats `udf` and `hint`
        // mnemonics as undecodable (`is_valid_mnemonic` excludes
        // them): a `udf` word is reported `invalid`, and the sweep
        // steps over it as an illegal op rather than a real
        // instruction. The full disassembly path already renames
        // `udf` to `invalid`; the compact path must agree, or the
        // sweep and the expansion diverge on the same bytes.
        "invalid" | "udf" | "hint" => InsnType::Invalid,
        "nop" | "nopw" | "nopl" => InsnType::Nop,
        "ret" | "retn" | "retq" | "retf" => InsnType::Ret,
        "call" | "bl" | "blx" | "bl.w" | "jal" | "jalr" | "blr" | "bctrl" => InsnType::Call,
        "jmp" | "b" | "b.w" | "j" | "jr" | "br" | "bra" => InsnType::Jmp,
        "bx" => {
            if operands.trim() == "lr" {
                InsnType::Ret
            } else {
                InsnType::Jmp
            }
        }
        "pop" | "pop.w" => {
            if mentions_pc(operands) {
                InsnType::Ret
            } else {
                InsnType::Pop
            }
        }
        "syscall" | "sysenter" | "svc" | "ecall" | "sc" => InsnType::Syscall,
        "int" | "int3" | "swi" | "trap" | "bkpt" | "brk" | "hlt" | "ud2" | "ud" => {
            InsnType::Interrupt
        }
        "mov" | "movabs" | "movz" | "movk" | "movn" | "mv" | "li" | "lui" | "movi" => {
            if operands.trim() == "pc, lr" {
                InsnType::Ret
            } else {
                InsnType::Mov
            }
        }
        "lea" | "adr" | "adrp" => InsnType::Lea,
        "ldr" | "ld" | "lw" | "ldrb" | "ldrh" | "ldrsb" | "ldp" | "lb" | "lh" | "lbu" | "lhu"
        | "ldw" | "ldq" => {
            if operands.starts_with("pc, [sp") {
                InsnType::Ret
            } else {
                InsnType::Load
            }
        }
        "str" | "st" | "sw" | "strb" | "strh" | "stp" | "sb" | "sh" | "stw" | "stq" => {
            InsnType::Store
        }
        "push" | "push.w" | "pushq" | "pushl" => InsnType::Push,
        "popq" | "popl" => InsnType::Pop,
        "add" | "addi" | "adds" | "addu" | "addiu" | "adc" | "inc" => InsnType::Add,
        "sub" | "subi" | "subs" | "subu" | "subiu" | "sbb" | "dec" | "rsb" => InsnType::Sub,
        "mul" | "muls" | "imul" | "mult" | "mulu" => InsnType::Mul,
        "div" | "divu" | "idiv" | "divw" | "rem" | "mod" => InsnType::Div,
        "and" | "andi" => InsnType::And,
        "or" | "ori" | "orr" => InsnType::Or,
        "xor" | "xori" | "eor" => InsnType::Xor,
        "not" => InsnType::Not,
        "neg" => InsnType::Neg,
        "shl" | "sal" | "lsl" | "sll" | "slli" => InsnType::Shl,
        "shr" | "sar" | "lsr" | "srl" | "srli" | "sra" | "ror" | "rol" => InsnType::Shr,
        "cmp" | "cmpi" | "cmpl" | "cmn" => InsnType::Cmp,
        "test" | "tst" | "bt" => InsnType::Test,
        _ => {
            // Capstone reports a conditional ARM branch-with-link as
            // `bl` + condition code (`blne`, `bleq`, `blls`, ...): a
            // call, like the reference's plugin, which types every
            // `ARM_INS_BL` as `R_ANAL_OP_TYPE_CALL` regardless of
            // condition. The 3-letter `bls`/`blo` are a plain `b`
            // with condition LS/LO (a jump), so only the 4-letter
            // `bl` + 2-letter-code forms are calls here.
            if m.len() == 4
                && m.starts_with("bl")
                && matches!(
                    &m[2..],
                    "eq" | "ne"
                        | "cs"
                        | "hs"
                        | "cc"
                        | "lo"
                        | "mi"
                        | "pl"
                        | "vs"
                        | "vc"
                        | "hi"
                        | "ls"
                        | "ge"
                        | "lt"
                        | "gt"
                        | "le"
                        | "al"
                )
            {
                return InsnType::Call;
            }
            if m.starts_with('j') && m.len() > 1 && !matches!(m, "jal" | "jalr" | "jmp" | "jr") {
                return InsnType::Jcc;
            }
            if m.contains('.') && m.starts_with('b') {
                return InsnType::Jcc;
            }
            if matches!(
                m,
                "cbz"
                    | "cbnz"
                    | "tbz"
                    | "tbnz"
                    | "beq"
                    | "bne"
                    | "bgt"
                    | "blt"
                    | "bge"
                    | "ble"
                    | "bcs"
                    | "bcc"
                    | "bhi"
                    | "bls"
                    | "bvs"
                    | "bvc"
                    | "bmi"
                    | "bpl"
                    | "bhs"
                    | "blo"
            ) {
                return InsnType::Jcc;
            }
            if m.starts_with("ldm") {
                if mentions_pc(operands) {
                    return InsnType::Ret;
                }
                return InsnType::Load;
            }
            if m.starts_with("ld") {
                return InsnType::Load;
            }
            if m.starts_with("st") {
                return InsnType::Store;
            }
            InsnType::Other
        }
    }
}

/// Parse the first hex address operand out of an operand string, e.g.
/// `0x401000` in `call 0x401000`, `#0x1008` in `bl #0x1008`, or
/// `rip + 0x1234`. Returns None when the operand is not an absolute
/// address.
pub fn parse_hex_operand(operands: &str) -> Option<u64> {
    for tok in operands.split([',', ' ', '[', ']']) {
        let tok = tok.trim().strip_prefix('#').unwrap_or(tok.trim());
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
            && let Ok(v) = u64::from_str_radix(hex, 16)
        {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_basics() {
        assert_eq!(classify("ret"), InsnType::Ret);
        assert_eq!(classify("CALL"), InsnType::Call);
        assert_eq!(classify("je"), InsnType::Jcc);
        assert_eq!(classify("jmp"), InsnType::Jmp);
        assert_eq!(classify("b.eq"), InsnType::Jcc);
        assert_eq!(classify("bl"), InsnType::Call);
        assert_eq!(classify("ldr"), InsnType::Load);
        assert_eq!(classify("str"), InsnType::Store);
        assert_eq!(classify("mov"), InsnType::Mov);
        assert_eq!(classify("syscall"), InsnType::Syscall);
        assert!(InsnType::Ret.is_control_flow());
        assert!(!InsnType::Add.is_control_flow());
    }

    #[test]
    fn parse_hex_operand_works() {
        assert_eq!(parse_hex_operand("0x401000"), Some(0x401000));
        assert_eq!(parse_hex_operand("rip + 0x1234"), Some(0x1234));
        assert_eq!(parse_hex_operand("rax"), None);
        assert_eq!(parse_hex_operand("#0x1008"), Some(0x1008));
        assert_eq!(parse_hex_operand("#0x1004"), Some(0x1004));
        assert_eq!(parse_hex_operand("lr"), None);
    }

    #[test]
    fn arm_branch_forms() {
        assert_eq!(classify_with_operands("blx", "#0x1008"), InsnType::Call);
        assert_eq!(classify_with_operands("blx", "r3"), InsnType::Call);
        assert_eq!(classify_with_operands("bl.w", "#0x1004"), InsnType::Call);
        assert_eq!(classify_with_operands("b.w", "#0x1004"), InsnType::Jmp);
        assert_eq!(classify_with_operands("bx", "lr"), InsnType::Ret);
        assert_eq!(classify_with_operands("bx", "r3"), InsnType::Jmp);
        assert_eq!(classify_with_operands("pop", "{r4, r5, pc}"), InsnType::Ret);
        assert_eq!(classify_with_operands("pop", "{r4, r5, lr}"), InsnType::Pop);
        // Round 20: Thumb-2 wide forms carry a `.w` suffix from
        // capstone (`push.w {r4, lr}`, `pop.w {r4, pc}`); without
        // these arms they classified as `Other`, so the walk fell
        // through a `pop.w {..., pc}` instead of ending the block.
        assert_eq!(
            classify_with_operands("push.w", "{r4, r5, r6, r7, r8, sb, sl, fp, lr}"),
            InsnType::Push
        );
        assert_eq!(
            classify_with_operands("pop.w", "{r2, r3, r4, pc}"),
            InsnType::Ret
        );
        assert_eq!(
            classify_with_operands("pop.w", "{r4, r5, lr}"),
            InsnType::Pop
        );
        assert_eq!(classify_with_operands("ldm.w", "sp!, {pc}"), InsnType::Ret);
        assert_eq!(
            classify_with_operands("ldm", "r0, {r1, r2}"),
            InsnType::Load
        );
        assert_eq!(classify_with_operands("mov", "pc, lr"), InsnType::Ret);
        assert_eq!(classify_with_operands("mov", "r0, r1"), InsnType::Mov);
        assert_eq!(classify_with_operands("ldr", "pc, [sp], #4"), InsnType::Ret);
        assert_eq!(
            classify_with_operands("ldr", "r0, [sp, #4]"),
            InsnType::Load
        );
    }
}

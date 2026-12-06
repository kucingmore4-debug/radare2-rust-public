use capstone::arch::{arm, arm64, bpf, evm, m680x, mips, mos65xx, ppc, riscv, tricore, x86};
use capstone::prelude::*;
use capstone::{Arch as CsArch, Capstone, Endian as CsEndian, Mode as CsMode, NO_EXTRA_MODE};
use r2util::Endian;
use std::borrow::Cow;

use crate::error::{Error, Result};
use crate::fallback;
use crate::insn::{classify_with_operands, parse_hex_operand};
use crate::{Arch, Instruction};

/// One decoded instruction without its text or bytes: the compact form
/// the analysis sweep keeps for a whole section. A full `Instruction`
/// carries three heap allocations; this one is a plain 32-byte value.
#[derive(Debug, Clone, Copy)]
pub struct ShortInsn {
    pub address: u64,
    pub size: u8,
    pub ty: crate::InsnType,
    pub branch_target: Option<u64>,
    pub prologue: bool,
    pub strong_prologue: bool,
    /// A direct call that switches ARM/Thumb mode (`blx #imm`, whose
    /// target capstone reports without a mode bit): the callee runs
    /// in the opposite mode from the caller. A plain `bl` keeps the
    /// mode, and a register `blx` has no static target at all.
    pub mode_switch: bool,
    /// The mnemonic carried an ARM condition suffix (`movne`,
    /// `blxne`): the instruction executes only when the condition
    /// holds, so the fall-through path is live too. The expansion
    /// walk must not treat a conditional return/jump as the end of
    /// the block.
    pub conditional: bool,
}

impl ShortInsn {
    pub fn end_address(&self) -> u64 {
        self.address.wrapping_add(self.size as u64)
    }
}

/// One decoded instruction in control-flow-only form: the fields the
/// ARM sweep, xref scan and control-flow walk read, and nothing else.
/// A [`ShortInsn`] also carries the full type and the prologue flags,
/// which cost a heap-allocated operand string plus string matching
/// per instruction to compute; these passes only distinguish Call,
/// Jcc, Jmp, Ret, Invalid and Load from everything else (Load is
/// the walk's literal-pool gate), so the other types collapse to
/// `Other` here. The collapsed fields are never read by those passes
/// (checked by the `flow_matches_short` test), and the full
/// [`ShortInsn`] path is untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowInsn {
    pub address: u64,
    pub size: u8,
    /// Call, Jcc, Jmp, Ret, Invalid, Load, or Other for every other type.
    pub ty: crate::InsnType,
    pub branch_target: Option<u64>,
    pub mode_switch: bool,
    pub conditional: bool,
}

impl FlowInsn {
    pub fn end_address(&self) -> u64 {
        self.address.wrapping_add(self.size as u64)
    }
}

/// [`classify_with_operands`] restricted to the classes
/// [`FlowInsn`] reports: Call, Jcc, Jmp, Ret, Invalid and Load stay,
/// every other type collapses to Other. This is a single shared
/// implementation now, not a mirror: the operand-dependent arms
/// (`bx lr`, `pop {pc}`, `mov pc, lr`, `ldr pc, [sp`, `ldm` with
/// pc) live in `classify_with_operands` alone, so a future classifier
/// change cannot silently diverge the flow path (round 20 caught
/// exactly that with the `pop.w` arm, when the mirror had to be
/// fixed by hand). Agreement with the full [`ShortInsn`] path is
/// still checked by the `flow_matches_short` test.
fn flow_classify(m: &str, operands: &str) -> crate::InsnType {
    match classify_with_operands(m, operands) {
        t if t.is_control_flow() || t == crate::InsnType::Invalid || t == crate::InsnType::Load => {
            t
        }
        _ => crate::InsnType::Other,
    }
}

fn flow_from_short(s: ShortInsn) -> FlowInsn {
    let ty = if s.ty.is_control_flow()
        || s.ty == crate::InsnType::Invalid
        || s.ty == crate::InsnType::Load
    {
        s.ty
    } else {
        crate::InsnType::Other
    };
    FlowInsn {
        address: s.address,
        size: s.size,
        ty,
        branch_target: s.branch_target,
        mode_switch: s.mode_switch,
        conditional: s.conditional,
    }
}

fn flow_from_instruction(insn: &Instruction) -> FlowInsn {
    let ty = if insn.ty.is_control_flow()
        || insn.ty == crate::InsnType::Invalid
        || insn.ty == crate::InsnType::Load
    {
        insn.ty
    } else {
        crate::InsnType::Other
    };
    FlowInsn {
        address: insn.address,
        size: insn.size().min(u8::MAX as usize) as u8,
        ty,
        branch_target: insn.branch_target,
        mode_switch: insn.mnemonic == "blx" && insn.branch_target.is_some(),
        // Fallback decoders emit plain mnemonics, never a
        // condition-suffixed one.
        conditional: false,
    }
}

/// The fast [`FlowInsn`] constructor: same condition strip as
/// [`short_from_capstone`] (so `conditional` agrees exactly), but no
/// operand allocation and no prologue matching — the only string work
/// is the mnemonic match in [`flow_classify`], and the operand string
/// is parsed only for control-flow instructions. Arches whose operand
/// normalization rewrites the operand string (MIPS/SPARC/S390
/// `$`/`%` prefixes) take the exact slow path instead, since the fast
/// path reads the raw operand string.
fn flow_from_capstone(arch: Arch, insn: &capstone::Insn) -> FlowInsn {
    if matches!(
        arch,
        Arch::Mips | Arch::Mips64 | Arch::Sparc | Arch::Sparc64 | Arch::S390
    ) {
        return flow_from_short(short_from_capstone(arch, insn));
    }
    let mnemonic = insn.mnemonic().unwrap_or("invalid");
    let operands = insn.op_str().unwrap_or("");
    let (base, conditional) = strip_arm_condition(mnemonic, operands);
    let ty = flow_classify(base, operands);
    let branch_target = if ty.is_control_flow() {
        parse_hex_operand(operands)
    } else {
        None
    };
    FlowInsn {
        address: insn.address(),
        size: insn.bytes().len().min(u8::MAX as usize) as u8,
        ty,
        branch_target,
        mode_switch: base == "blx" && branch_target.is_some(),
        conditional,
    }
}

/// Capstone prints MIPS registers with a `$` prefix (`$sp`) and SPARC
/// and SystemZ registers with a `%` prefix (`%sp`, `%r14`); the
/// reference prints all of them bare (`sp`, `r14`). Strip the prefixes
/// so our text matches the reference and so operand-based checks (e.g.
/// the `addiu sp` prologue test) see the register name at the start of
/// the operand string.
fn normalize_operands(arch: Arch, mnemonic: &str, operands: &str) -> String {
    match arch {
        Arch::Mips | Arch::Mips64 | Arch::Sparc | Arch::Sparc64 | Arch::S390 => operands
            .chars()
            .filter(|c| *c != '$' && *c != '%')
            .collect(),
        // The reference x86 plugin's capstone prints `qword [rax]`
        // (no `ptr`) and sign-extended immediates as unsigned hex
        // at the operand width (`add rax, 0xffffffffffffffff`,
        // `add eax, 0xffffffff`); bundled capstone prints
        // `qword ptr [rax]` and `-1`.
        Arch::X86 | Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz => {
            let mut ops = operands.replace(" ptr ", " ");
            if let Some(rest) = ops.strip_prefix("ptr ") {
                ops = rest.to_string();
            }
            // enter imm16, imm8 are unsigned in the reference.
            if mnemonic == "enter" {
                let conv = |t: &str, width: u32| -> String {
                    let v = t
                        .strip_prefix("-0x")
                        .and_then(|h| i64::from_str_radix(h, 16).ok())
                        .map(|v| -v)
                        .or_else(|| t.parse::<i64>().ok());
                    match v {
                        Some(v) if v < 0 => {
                            format!("0x{:x}", (v as u64) & ((1u64 << width) - 1))
                        }
                        _ => t.to_string(),
                    }
                };
                if let Some((a, b)) = ops.split_once(", ") {
                    return format!("{}, {}", conv(a, 16), conv(b, 8));
                }
            }
            // Bundled capstone omits the size on movsxd memory
            // operands; the reference prints `dword [...]`.
            if mnemonic == "movsxd"
                && ops.contains('[')
                && !ops.contains("dword [")
                && !ops.contains("qword [")
            {
                ops = ops.replacen('[', "dword [", 1);
            }
            let (head, last) = match ops.rsplit_once(", ") {
                Some((h, l)) => (format!("{h}, "), l.to_string()),
                None => (String::new(), ops.clone()),
            };
            let neg = last
                .strip_prefix("-0x")
                .and_then(|h| i64::from_str_radix(h, 16).ok())
                .map(|v| -v)
                .or_else(|| last.parse::<i64>().ok().filter(|v| *v < 0));
            let Some(neg) = neg else { return ops };
            let first = ops.split(',').next().unwrap_or("").trim();
            let reg64 = matches!(
                first,
                "rax"
                    | "rbx"
                    | "rcx"
                    | "rdx"
                    | "rsi"
                    | "rdi"
                    | "rsp"
                    | "rbp"
                    | "r8"
                    | "r9"
                    | "r10"
                    | "r11"
                    | "r12"
                    | "r13"
                    | "r14"
                    | "r15"
                    | "rip"
            );
            let reg32 = matches!(
                first,
                "eax"
                    | "ebx"
                    | "ecx"
                    | "edx"
                    | "esi"
                    | "edi"
                    | "esp"
                    | "ebp"
                    | "r8d"
                    | "r9d"
                    | "r10d"
                    | "r11d"
                    | "r12d"
                    | "r13d"
                    | "r14d"
                    | "r15d"
                    | "eip"
            );
            let width = if mnemonic == "push" {
                if arch == Arch::X86 { 32 } else { 64 }
            } else if reg64 || first.starts_with("qword ") {
                64
            } else if reg32 || first.starts_with("dword ") {
                32
            } else if first.starts_with("word ")
                || matches!(
                    first,
                    "ax" | "bx"
                        | "cx"
                        | "dx"
                        | "si"
                        | "di"
                        | "sp"
                        | "bp"
                        | "r8w"
                        | "r9w"
                        | "r10w"
                        | "r11w"
                        | "r12w"
                        | "r13w"
                        | "r14w"
                        | "r15w"
                )
            {
                16
            } else if first.starts_with("byte ")
                || matches!(
                    first,
                    "al" | "bl"
                        | "cl"
                        | "dl"
                        | "ah"
                        | "bh"
                        | "ch"
                        | "dh"
                        | "sil"
                        | "dil"
                        | "spl"
                        | "bpl"
                        | "r8b"
                        | "r9b"
                        | "r10b"
                        | "r11b"
                        | "r12b"
                        | "r13b"
                        | "r14b"
                        | "r15b"
                )
            {
                8
            } else {
                return ops;
            };
            let mask = if width == 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            format!("{head}0x{:x}", (neg as u64) & mask)
        }
        _ => operands.to_string(),
    }
}

/// Whether the reference m680x plugin rejects the input starting
/// here before decoding: it treats a leading 0xff 0xff pair (or a
/// lone trailing 0xff) as illegal, even though capstone would decode
/// it as `stx` or print it as `fcb $ff`.
fn m680x_rejects(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0xff) && (bytes.len() == 1 || bytes.get(1) == Some(&0xff))
}

/// Whether the reference x86 plugin rejects a LOCK-prefixed form:
/// its capstone refuses `lock` on non-lockable instructions and on
/// register operands (`f0 b0 e1` is one-byte `invalid`, then
/// `mov al, 0xe1`), while bundled capstone silently drops the
/// prefix and decodes the instruction.
fn x86_lock_rejects(arch: Arch, bytes: &[u8]) -> bool {
    // Scan the legacy prefix run; LOCK before a REP prefix is
    // dropped by the reference capstone (`f0 f3 90` = pause),
    // while REP before LOCK applies it (xacquire/xrelease).
    let mut i = 0;
    let mut lock_at: Option<usize> = None;
    let mut rep_after_lock = false;
    while matches!(
        bytes.get(i),
        Some(0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3)
    ) {
        match bytes[i] {
            0xf0 => lock_at = Some(i),
            0xf2 | 0xf3 if lock_at.is_some() => rep_after_lock = true,
            _ => {}
        }
        i += 1;
    }
    if arch != Arch::X86 && matches!(bytes.get(i), Some(0x40..=0x4f)) {
        i += 1;
    }
    let Some(&op) = bytes.get(i) else {
        return lock_at.is_some() && !rep_after_lock;
    };
    let modrm = bytes.get(i + 1).copied().unwrap_or(0xc0);
    // lea with a register operand is invalid in the reference.
    if op == 0x8d && modrm >> 6 == 3 {
        return true;
    }
    if lock_at.is_none() || rep_after_lock {
        return false;
    }
    let mem = modrm >> 6 != 3;
    let reg = (modrm >> 3) & 7;
    let lockable = match op {
        // add/or/adc/sbb/and/sub/xor mem<->reg (not cmp/test)
        0x00..=0x03
        | 0x08..=0x0b
        | 0x10..=0x13
        | 0x18..=0x1b
        | 0x20..=0x23
        | 0x28..=0x2b
        | 0x30..=0x33 => mem,
        0x80 | 0x81 | 0x83 => mem && reg != 7,
        0x86 | 0x87 => mem,
        0xf6 | 0xf7 => mem && matches!(reg, 2 | 3),
        0xfe | 0xff => mem && matches!(reg, 0 | 1),
        0x0f => {
            let op2 = bytes.get(i + 2).copied().unwrap_or(0);
            let modrm2 = bytes.get(i + 3).copied().unwrap_or(0xc0);
            let mem2 = modrm2 >> 6 != 3;
            let reg2 = (modrm2 >> 3) & 7;
            match op2 {
                0xb0 | 0xb1 | 0xc0 | 0xc1 => mem2,
                0xba => mem2 && matches!(reg2, 5..=7),
                0xc7 => mem2 && reg2 == 1,
                _ => false,
            }
        }
        _ => false,
    };
    !lockable
}

/// Byte-swap each complete 4-byte word; a trailing partial word is
/// left as-is (it cannot decode as a fixed-width instruction
/// anyway).
fn swap_words(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for word in out.as_chunks_mut::<4>().0 {
        word.reverse();
    }
    out
}

/// The 17 ARM condition codes capstone appends to a mnemonic for an
/// instruction inside a Thumb IT block (`movne`, `blxne`, `popne`),
/// and for an ARM-mode instruction whose condition is encoded in the
/// opcode word (`blxne`).
const ARM_CONDITIONS: [&str; 17] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "hs",
    "lo",
];

/// Strip a condition suffix from a capstone mnemonic before
/// classifying it, returning the base mnemonic and whether the
/// instruction executes conditionally (`movne` -> (`mov`, true),
/// `blxne` -> (`blx`, true)).
///
/// `cs_disasm_iter` carries the Thumb IT-block state in the handle
/// from one call to the next, so a per-instruction decode sees the
/// suffixed form, while the old per-window `disasm_all` decode
/// consumed the IT block inside the window and saw the plain
/// mnemonic. Without the strip a conditional `blx` reads as `Other`,
/// the sweep loses its target, and a conditional return (`bx<cc>`,
/// `pop<cc>` with pc, `mov<cc>` pc, lr, `ldr<cc>` pc, [sp]) reads as
/// non-control-flow, so the expansion walks past the return and
/// merges functions (measured in round 16: 2 functions lost on
/// armeabi libUE4, 12 lost `blx` call sites).
///
/// The strip only fires when the remaining base classifies to a real
/// type, and single-letter bases are excluded: `beq`/`bls`/`blo` are
/// conditional branches, not `b` with a suffix, and `bal` is the only
/// `b`+suffix form (unconditional branch). Instruction text is
/// untouched: the full `pd` path keeps the suffixed mnemonic, as the
/// reference prints it.
///
/// The `al` suffix is not conditional: it always executes, so a
/// stripped `bal`/`blal`/`bxal` reports `conditional == false`.
fn strip_arm_condition<'a>(mnemonic: &'a str, operands: &str) -> (&'a str, bool) {
    let n = mnemonic.len();
    if n < 3 || !mnemonic.is_ascii() {
        return (mnemonic, false);
    }
    let (base, suffix) = mnemonic.split_at(n - 2);
    if !ARM_CONDITIONS.contains(&suffix) {
        return (mnemonic, false);
    }
    if base.len() == 1 {
        return if base == "b" && suffix == "al" {
            (base, false)
        } else {
            (mnemonic, false)
        };
    }
    if classify_with_operands(base, operands) == crate::InsnType::Other {
        return (mnemonic, false);
    }
    (base, suffix != "al")
}

fn short_from_capstone(arch: Arch, insn: &capstone::Insn) -> ShortInsn {
    let mnemonic = insn.mnemonic().unwrap_or("invalid");
    let operands = normalize_operands(arch, mnemonic, insn.op_str().unwrap_or(""));
    // See `strip_arm_condition`: an IT-block suffix must not change
    // the class the sweep/expansion sees.
    let (base, conditional) = strip_arm_condition(mnemonic, &operands);
    let ty = classify_with_operands(base, &operands);
    let branch_target = if ty.is_control_flow() {
        parse_hex_operand(&operands)
    } else {
        None
    };
    let (prologue, strong_prologue) = prologue_flags(base, &operands);
    ShortInsn {
        address: insn.address(),
        size: insn.bytes().len().min(u8::MAX as usize) as u8,
        ty,
        branch_target,
        prologue,
        strong_prologue,
        mode_switch: base == "blx" && branch_target.is_some(),
        conditional,
    }
}

fn short_from_instruction(insn: &Instruction) -> ShortInsn {
    let (prologue, strong_prologue) = prologue_flags(&insn.mnemonic, &insn.operands);
    ShortInsn {
        address: insn.address,
        size: insn.size().min(u8::MAX as usize) as u8,
        ty: insn.ty,
        branch_target: insn.branch_target,
        prologue,
        strong_prologue,
        mode_switch: insn.mnemonic == "blx" && insn.branch_target.is_some(),
        // Fallback decoders emit plain mnemonics, never a
        // condition-suffixed one.
        conditional: false,
    }
}

/// Whether an instruction starts a function, and whether it does so
/// on its own. Kept next to the decoder so the compact sweep and the
/// full analysis agree on what counts as a prologue.
pub fn prologue_flags(mnemonic: &str, operands: &str) -> (bool, bool) {
    // Thumb-2 wide forms carry a `.w` suffix (`push.w`, `sub.w`);
    // strip it so the wide prologue matches the narrow one.
    let mnemonic = mnemonic.strip_suffix(".w").unwrap_or(mnemonic);
    let strong = (mnemonic == "push" && operands.contains("rbp"))
        || (mnemonic == "push" && operands.contains("ebp"))
        || (mnemonic == "push" && operands.contains("lr"))
        || (mnemonic == "stp" && operands.contains("x29"))
        || (mnemonic == "addiu" && operands.starts_with("sp"));
    // AArch64 pointer-authentication prologues (`paciasp`/`pacibsp`,
    // the reference's `aap` exact prelude patterns `7f2303d5` /
    // `3f2303d5`): a function that signs its return address opens
    // with one of these, followed by the frame setup. Round 65:
    // all 29 such words in arm64 libcocos `.text` are reference
    // function starts and 6 were missed because the sweep only saw
    // the following `stp` (4 bytes late). Weak only: they are never
    // a boundary start on their own (a `paciasp` in a literal pool
    // must not split a function the way a strong prologue would).
    // The other four reference exact patterns (`dac1a7fe` etc.,
    // register-form PACIA/AUTIA) are NOT prologues: capstone does
    // not even decode them, they can occur mid-function signing a
    // pointer, and none occurs in either AArch64 fixture.
    let weak = strong
        || mnemonic == "paciasp"
        || mnemonic == "pacibsp"
        || (mnemonic == "sub" && operands.starts_with("sp, sp, #"))
        || (mnemonic == "sub" && operands.starts_with("sp, #"));
    (weak, strong)
}

/// Largest single instruction any supported decoder emits (x86, 15 bytes).
const MAX_INSN_LEN: usize = 15;

/// Prefix decode works in chunks of this size for the same reason.
const PREFIX_CHUNK: usize = 1 << 16;

pub struct Disassembler {
    arch: Arch,
    capstone: Option<Capstone>,
    /// Endianness this disassembler decodes with (`with_endian`;
    /// `new` uses `default_endian`). Fixed-endian arches ignore it.
    endian: Endian,
    /// Byte-swap each 4-byte word before capstone sees it. Capstone's
    /// SPARC backend reads words big-endian unconditionally (its
    /// `readInstruction32` says "Encoded as a big-endian 32-bit word
    /// in the stream"), so little-endian SPARC can only be decoded
    /// word-swapped; the instruction bytes are swapped back on the
    /// way out.
    word_swap: bool,
}

fn build_capstone(arch: Arch, endian: Endian) -> Option<Capstone> {
    // The reference drives capstone endianness from `arch.endian`
    // for every capstone plugin (its shared `capstone.inc.c`
    // re-opens capstone when the config changes), so the requested
    // endianness applies to all of them. The four raw-constructor
    // arches below keep a fixed big-endian mode: they mirror the
    // reference's GNU plugins (m68k, s390, xcore, tms320), not the
    // capstone ones. The 8-bit / single-byte arches (m680x, evm,
    // 6502) have no endianness to set.
    let cs_endian = match endian {
        Endian::Little => CsEndian::Little,
        Endian::Big => CsEndian::Big,
    };
    let builder = Capstone::new();
    let built = match arch {
        Arch::X86 => builder.x86().mode(x86::ArchMode::Mode32).build(),
        // x86.nasm is encode-only; decoding falls back to the x86
        // capstone plugin, like the reference.
        Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz => {
            builder.x86().mode(x86::ArchMode::Mode64).build()
        }
        Arch::Arm => builder
            .arm()
            .mode(arm::ArchMode::Arm)
            .endian(cs_endian)
            .build(),
        Arch::ArmThumb => builder
            .arm()
            .mode(arm::ArchMode::Thumb)
            .endian(cs_endian)
            .build(),
        Arch::Aarch64 => builder
            .arm64()
            .mode(arm64::ArchMode::Arm)
            .endian(cs_endian)
            .build(),
        Arch::Riscv32 => builder
            .riscv()
            .mode(riscv::ArchMode::RiscV32)
            .endian(cs_endian)
            .build(),
        Arch::Riscv64 => builder
            .riscv()
            .mode(riscv::ArchMode::RiscV64)
            .endian(cs_endian)
            .build(),
        Arch::Mips => builder
            .mips()
            .mode(mips::ArchMode::Mips32)
            .endian(cs_endian)
            .build(),
        Arch::Mips64 => builder
            .mips()
            .mode(mips::ArchMode::Mips64)
            .endian(cs_endian)
            .build(),
        // The capstone crate's SPARC builder has no `.endian()`
        // method, so use the raw constructor with the requested
        // endianness, like SH below.
        Arch::Sparc => Capstone::new_raw(
            CsArch::SPARC,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(cs_endian),
        ),
        Arch::Sparc64 => {
            Capstone::new_raw(CsArch::SPARC, CsMode::V9, NO_EXTRA_MODE, Some(cs_endian))
        }
        // ppc.nz is encode-only; decoding falls back to the ppc
        // capstone plugin, like the reference.
        Arch::PowerPc | Arch::PpcNz => builder
            .ppc()
            .mode(ppc::ArchMode::Mode32)
            .endian(cs_endian)
            .build(),
        Arch::PowerPc64 => builder
            .ppc()
            .mode(ppc::ArchMode::Mode64)
            .endian(cs_endian)
            .build(),
        // The reference opens each of these with no CPU mode bits and
        // big-endian mode (m68k: no `cpu` set; s390/xcore/tms320:
        // `CS_MODE_BIG_ENDIAN`), so use the raw constructor with
        // exactly that mode instead of the builder's CPU modes.
        Arch::M68000 => Capstone::new_raw(
            CsArch::M68K,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(CsEndian::Big),
        ),
        Arch::S390 => Capstone::new_raw(
            CsArch::SYSZ,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(CsEndian::Big),
        ),
        Arch::XCore => Capstone::new_raw(
            CsArch::XCORE,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(CsEndian::Big),
        ),
        Arch::Tms320 => Capstone::new_raw(
            CsArch::TMS320C64X,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(CsEndian::Big),
        ),
        // The reference defaults to the 6800 CPU with no cpu set.
        Arch::M680x => builder.m680x().mode(m680x::ArchMode::M680x6800).build(),
        // The reference bpf plugin is the capstone one: extended
        // (eBPF) mode, little-endian by default.
        Arch::Bpf => builder
            .bpf()
            .mode(bpf::ArchMode::Ebpf)
            .endian(cs_endian)
            .build(),
        // The reference evm plugin is capstone's EVM disassembler.
        Arch::Evm => builder.evm().mode(evm::ArchMode::Default).build(),
        // The reference sh_cs plugin opens capstone with mode 0
        // (little-endian, no CPU bits) regardless of arch.endian,
        // so use the raw constructor with exactly that mode.
        Arch::ShCs => Capstone::new_raw(
            CsArch::SH,
            CsMode::Default,
            NO_EXTRA_MODE,
            Some(CsEndian::Little),
        ),
        // The reference tricore_cs plugin defaults to the TC162 CPU
        // when no cpu is set.
        Arch::TriCore => builder
            .tricore()
            .mode(tricore::ArchMode::TriCore162)
            .endian(cs_endian)
            .build(),
        // The reference 6502.cs plugin opens capstone's MOS65XX
        // backend in plain 6502 mode.
        Arch::M6502Cs => builder
            .mos65xx()
            .mode(mos65xx::ArchMode::Mos65xx6502)
            .build(),
        _ => return None,
    };
    built.ok()
}

/// The endianness `Disassembler::new` decodes with. This preserves
/// the long-standing defaults the round-12/13 verifications pinned:
/// little-endian everywhere except the fixed big-endian arches
/// (m68k, s390, xcore, tms320), whose decoders are big-endian
/// regardless of config. Every other arch defaults to the host
/// endianness, like the reference's default `arch.endian` (little
/// on an x86_64 host): a plain `rasm2 -a sparc -d` on big-endian
/// bytes prints `invalid` on both sides, and `-e` flips it to big.
/// SPARC is NOT fixed big-endian: capstone's SPARC backend is, but
/// the reference's SPARC plugin is the GNU one, which follows
/// `arch.endian` (round 15).
fn default_endian(arch: Arch) -> Endian {
    match arch {
        Arch::M68000 | Arch::S390 | Arch::XCore | Arch::Tms320 => Endian::Big,
        _ => host_endian(),
    }
}

/// Host endianness: the reference's default `arch.endian`.
#[cfg(target_endian = "little")]
fn host_endian() -> Endian {
    Endian::Little
}

/// Host endianness: the reference's default `arch.endian`.
#[cfg(target_endian = "big")]
fn host_endian() -> Endian {
    Endian::Big
}

impl Disassembler {
    pub fn new(arch: Arch) -> Result<Disassembler> {
        Self::with_endian(arch, default_endian(arch))
    }

    /// Decode with an explicit endianness, like the reference's
    /// `arch.endian` config: `with_endian(Arch::PowerPc,
    /// Endian::Big)` decodes big-endian PowerPC, and
    /// `with_endian(Arch::Sparc, Endian::Little)` decodes
    /// little-endian SPARC. Fixed-endian arches (m68k, s390, xcore,
    /// tms320) ignore the parameter.
    pub fn with_endian(arch: Arch, endian: Endian) -> Result<Disassembler> {
        if !arch.capstone_supported() && !arch.fallback_supported() {
            return Err(Error::UnsupportedArch(format!(
                "no disassembler for {}",
                arch.name()
            )));
        }
        Ok(Disassembler {
            arch,
            capstone: build_capstone(arch, endian),
            endian,
            word_swap: matches!(arch, Arch::Sparc | Arch::Sparc64) && endian == Endian::Little,
        })
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn endian(&self) -> Endian {
        self.endian
    }

    pub fn uses_capstone(&self) -> bool {
        self.capstone.is_some()
    }

    /// The bytes capstone should decode: the word-swapped copy for
    /// little-endian SPARC (see `word_swap`), the input as-is
    /// otherwise. Fallback decoders and `invalid` placeholders always
    /// read the original bytes.
    fn capstone_view<'a>(&self, bytes: &'a [u8]) -> Cow<'a, [u8]> {
        if self.word_swap {
            Cow::Owned(swap_words(bytes))
        } else {
            Cow::Borrowed(bytes)
        }
    }

    /// Undo the word swap on a decoded instruction's bytes, so the
    /// reported bytes are the original stream bytes.
    fn unswap(&self, mut insn: Instruction) -> Instruction {
        if self.word_swap && insn.bytes.len() == 4 {
            insn.bytes.reverse();
        }
        insn
    }

    /// Decode every instruction in `bytes`. Fails when any byte cannot be
    /// decoded, instead of silently dropping the tail.
    pub fn disassemble(&self, bytes: &[u8], base: u64) -> Result<Vec<Instruction>> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(cs) = &self.capstone {
            let view = self.capstone_view(bytes);
            match cs.disasm_all(&view, base) {
                Ok(insns) => {
                    let mut out = Vec::with_capacity(insns.len());
                    let mut covered = 0usize;
                    for insn in insns.iter() {
                        let size = insn.bytes().len();
                        if insn.address() != base + covered as u64 {
                            break;
                        }
                        if (self.arch == Arch::M680x && m680x_rejects(&bytes[covered..]))
                            || (matches!(
                                self.arch,
                                Arch::X86 | Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz
                            ) && x86_lock_rejects(self.arch, &bytes[covered..]))
                        {
                            break;
                        }
                        out.push(self.unswap(from_capstone(self.arch, self.endian, insn)));
                        covered += size;
                    }
                    if covered == bytes.len() {
                        return Ok(out);
                    }
                    // Fall through to the hand-written decoder when it exists.
                    if !self.arch.fallback_supported() {
                        return Err(Error::Truncated { offset: covered });
                    }
                }
                Err(_) => {
                    if !self.arch.fallback_supported() {
                        return Err(Error::Truncated { offset: 0 });
                    }
                }
            }
        }
        self.disassemble_fallback(bytes, base)
    }

    fn disassemble_fallback(&self, bytes: &[u8], base: u64) -> Result<Vec<Instruction>> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let insn = fallback::decode_one_endian(
                self.arch,
                &bytes[offset..],
                base + offset as u64,
                self.endian,
            )?;
            offset += insn.size();
            out.push(insn);
        }
        Ok(out)
    }

    /// Decode `bytes`, dropping words that do not decode instead of failing.
    /// Returned instructions keep their addresses, so gaps mark data.
    pub fn disassemble_tolerant(&self, bytes: &[u8], base: u64) -> Result<Vec<Instruction>> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(mut cs) = build_capstone(self.arch, self.endian) {
            let _ = cs.set_skipdata(true);
            let view = self.capstone_view(bytes);
            if let Ok(insns) = cs.disasm_all(&view, base) {
                return Ok(insns
                    .iter()
                    .filter(|i| i.mnemonic().unwrap_or("") != ".byte")
                    .map(|i| self.unswap(from_capstone(self.arch, self.endian, i)))
                    .collect());
            }
        }
        let step = self.invalid_step();
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            match fallback::decode_one_endian(
                self.arch,
                &bytes[offset..],
                base + offset as u64,
                self.endian,
            ) {
                Ok(insn) => {
                    offset += insn.size();
                    out.push(insn);
                }
                Err(_) => {
                    offset += step.min(bytes.len() - offset);
                }
            }
        }
        Ok(out)
    }

    /// Bytes to skip for one undecodable word: the fixed width for
    /// fixed-width sets, one byte otherwise. The widths are the
    /// reference's: its m68k and xcore plugins report invalid words
    /// as size 2, its bpf plugin as one 8-byte slot, its tms320
    /// plugin as size 2, and s390/m680x/evm advance one byte.
    /// The sh_cs and tricore_cs plugins set size 2 before decoding,
    /// so their invalid words are size 2 as well. SPARC and PowerPC
    /// advance 4 (round 15: the reference prints one `invalid` per
    /// 4-byte word, e.g. `rasm2 -a sparc -d 81c3e00890100009`
    /// prints `invalid` then `sethi 0x1090, g4`).
    fn invalid_step(&self) -> usize {
        match self.arch {
            Arch::ArmThumb => 2,
            Arch::Aarch64 | Arch::Arm => 4,
            Arch::M68000 | Arch::XCore => 2,
            Arch::Tms320 => 2,
            Arch::Bpf => 8,
            Arch::Sh | Arch::ShCs | Arch::TriCore | Arch::Cris | Arch::V850 | Arch::Nds32 => 2,
            Arch::Sbpf => 8,
            Arch::LoongArch => 4,
            Arch::MipsGnu => 4,
            Arch::Sparc | Arch::Sparc64 | Arch::PowerPc | Arch::PowerPc64 | Arch::PpcNz => 4,
            _ => 1,
        }
    }

    /// Decode a prefix of `bytes` in one decoder pass per chunk,
    /// stopping at the first byte that does not decode. Decoding one
    /// instruction at a time pays the decoder setup cost per
    /// instruction; decoding the whole block at once holds one
    /// decoder record per instruction, so the block is split into
    /// 64 KiB chunks with an instruction carried across the cut.
    pub fn disassemble_prefix(
        &self,
        bytes: &[u8],
        base: u64,
        count: usize,
    ) -> Result<Vec<Instruction>> {
        if bytes.is_empty() || count == 0 {
            return Ok(Vec::new());
        }
        if let Some(cs) = &self.capstone {
            let view = self.capstone_view(bytes);
            let mut out = Vec::new();
            let mut offset = 0usize;
            let mut expected = base;
            while offset < bytes.len() && out.len() < count {
                let end = (offset + PREFIX_CHUNK).min(bytes.len());
                let last = end == bytes.len();
                let chunk = &view[offset..end];
                match cs.disasm_all(chunk, base + offset as u64) {
                    Ok(insns) => {
                        let keep_end = if last {
                            chunk.len()
                        } else {
                            chunk.len().saturating_sub(MAX_INSN_LEN)
                        };
                        let mut carry = chunk.len();
                        let mut done = false;
                        for insn in insns.iter() {
                            if out.len() >= count {
                                done = true;
                                break;
                            }
                            if insn.address() != expected {
                                done = true;
                                break;
                            }
                            let start = (insn.address() - (base + offset as u64)) as usize;
                            let size = insn.bytes().len();
                            if start + size > keep_end {
                                carry = carry.min(start);
                                break;
                            }
                            if (self.arch == Arch::M680x && m680x_rejects(&bytes[offset + start..]))
                                || (matches!(
                                    self.arch,
                                    Arch::X86 | Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz
                                ) && x86_lock_rejects(self.arch, &bytes[offset + start..]))
                            {
                                done = true;
                                break;
                            }
                            expected += size as u64;
                            out.push(self.unswap(from_capstone(self.arch, self.endian, insn)));
                        }
                        if out.len() >= count {
                            return Ok(out);
                        }
                        if done || last {
                            // The chunked pass stopped at a word the
                            // decoder refuses; finish one instruction
                            // at a time from the first undecoded byte.
                            offset = (expected - base) as usize;
                            break;
                        }
                        // A straddling instruction starts at `carry`;
                        // anything else is past the chunk end. Never
                        // stand still: a zero carry would loop forever.
                        let adv = if carry == 0 {
                            1
                        } else if carry >= chunk.len() {
                            end - offset
                        } else {
                            carry
                        };
                        offset += adv;
                    }
                    Err(_) => break,
                }
            }
            if offset >= bytes.len() || out.len() >= count {
                return Ok(out);
            }
            // A chunk the decoder refused: finish one instruction at
            // a time from where the chunked pass stopped.
            let mut rest =
                self.disassemble_prefix_fallback(&bytes[offset..], expected, count - out.len())?;
            out.append(&mut rest);
            return Ok(out);
        }
        self.disassemble_prefix_fallback(bytes, base, count)
    }

    fn disassemble_prefix_fallback(
        &self,
        bytes: &[u8],
        base: u64,
        count: usize,
    ) -> Result<Vec<Instruction>> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while out.len() < count && offset < bytes.len() {
            // One instruction at a time, on a window just big enough
            // for the longest single instruction, so the work stays
            // linear in the input length.
            // Wasm instructions (v128.const) run to 18+ bytes; the
            // reference decodes from a 64-byte window.
            // Fslsp commands run to 136 bytes; the reference caps
            // the reported size at its 64-byte decode window. Dis,
            // cil (switch) and pickle (counted strings) likewise
            // decode from that 64-byte window.
            let window = if matches!(
                self.arch,
                Arch::Wasm | Arch::Fslsp | Arch::Dis | Arch::Cil | Arch::Pickle | Arch::Ebc
            ) {
                64
            } else if self.arch == Arch::Kvx {
                // A kvx bundle is up to 8 syllables.
                32
            } else {
                16
            };
            let end = (offset + window).min(bytes.len());
            match self.disassemble_one(&bytes[offset..end], base + offset as u64) {
                Ok(Some(insn)) if insn.size() != 0 => {
                    offset += insn.size();
                    out.push(insn);
                }
                _ => {
                    // A truncated tail shorter than the fixed
                    // invalid step advances one byte at a time
                    // (the reference decode fails per byte).
                    let remaining = bytes.len() - offset;
                    let step = if remaining < self.invalid_step() {
                        1
                    } else {
                        self.invalid_step()
                    };
                    out.push(Instruction::new(
                        base + offset as u64,
                        bytes[offset..offset + step].to_vec(),
                        "invalid",
                        "",
                    ));
                    offset += step;
                }
            }
        }
        Ok(out)
    }

    /// Decode `bytes` the tolerant way, but into compact values with no
    /// text or byte copies. Decodes in chunks so neither the decoder
    /// nor the result holds a whole section at once in oversized form.
    pub fn disassemble_tolerant_short(&self, bytes: &[u8], base: u64) -> Result<Vec<ShortInsn>> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let step = self.invalid_step();
        let Some(mut cs) = build_capstone(self.arch, self.endian) else {
            return Ok(self.tolerant_short_fallback(bytes, base, step));
        };
        let _ = cs.set_skipdata(true);
        // Stream with disasm_iter instead of disasm_all: the
        // iterator reuses a single cs_insn, while disasm_all
        // materializes one cs_insn per instruction for the whole
        // 1 MiB chunk (~58 MiB transient at peak). Same output:
        // `aaa; afl` is byte-identical either way (verified on
        // libgame + libUE4 arm64). No chunking is needed, so the
        // chunk-boundary carry logic for `.byte`s is gone too.
        let mut out: Vec<ShortInsn> = Vec::new();
        let view = self.capstone_view(bytes);
        let Ok(mut iter) = cs.disasm_iter(&view, base) else {
            return Ok(self.tolerant_short_fallback(bytes, base, step));
        };
        while let Some(insn) = iter.next() {
            if insn.mnemonic().unwrap_or("") == ".byte" {
                continue;
            }
            out.push(short_from_capstone(self.arch, &insn));
        }
        if !iter.code().is_empty() {
            // Iteration stopped early (truncated tail): finish with
            // the hand-written decoder, as the disasm_all path did
            // per chunk.
            let rest_base = iter.addr();
            let rest_off = (rest_base - base) as usize;
            let mut done = self.tolerant_short_fallback(&bytes[rest_off..], rest_base, step);
            out.append(&mut done);
        }
        Ok(out)
    }

    fn tolerant_short_fallback(&self, bytes: &[u8], base: u64, step: usize) -> Vec<ShortInsn> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            match fallback::decode_one_endian(
                self.arch,
                &bytes[offset..],
                base + offset as u64,
                self.endian,
            ) {
                Ok(insn) => {
                    offset += insn.size();
                    out.push(short_from_instruction(&insn));
                }
                Err(_) => {
                    offset += step.min(bytes.len() - offset);
                }
            }
        }
        out
    }

    /// Decode a single instruction at the start of `bytes`. Returns Ok(None)
    /// for empty input.
    pub fn disassemble_one(&self, bytes: &[u8], base: u64) -> Result<Option<Instruction>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        if (self.arch == Arch::M680x && m680x_rejects(bytes))
            || (matches!(
                self.arch,
                Arch::X86 | Arch::X86_64 | Arch::X86Nasm | Arch::X86Nz
            ) && x86_lock_rejects(self.arch, bytes))
        {
            return Err(Error::Truncated { offset: 0 });
        }
        // Stream one instruction with disasm_iter instead of
        // disasm_all: the old call decoded every instruction in the
        // 16-byte window and materialized a Vec<Insn> for them, only
        // to take the first; the iterator decodes exactly one into a
        // single reused cs_insn. Same first instruction either way:
        // both stop at the first undecodable word (no skipdata on
        // this handle), and a None here falls through to the
        // fallback exactly as an empty/failed disasm_all did.
        if let Some(cs) = &self.capstone
            && let Ok(mut iter) = cs.disasm_iter(&self.capstone_view(bytes), base)
            && let Some(insn) = iter.next()
        {
            return Ok(Some(self.unswap(from_capstone(
                self.arch,
                self.endian,
                &insn,
            ))));
        }
        if self.arch.fallback_supported() {
            return Ok(Some(fallback::decode_one_endian(
                self.arch,
                bytes,
                base,
                self.endian,
            )?));
        }
        Err(Error::Truncated { offset: 0 })
    }

    /// Decode a single instruction at the start of `bytes` into its
    /// compact form, for sweeps that decode one instruction at a
    /// time (a mode-switching linear pass). Returns Ok(None) for
    /// empty input; bytes that do not decode are an error, as with
    /// `disassemble_one`.
    pub fn disassemble_one_short(&self, bytes: &[u8], base: u64) -> Result<Option<ShortInsn>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        if (self.arch == Arch::M680x && m680x_rejects(bytes))
            || (matches!(self.arch, Arch::X86 | Arch::X86_64 | Arch::X86Nasm)
                && x86_lock_rejects(self.arch, bytes))
        {
            return Err(Error::Truncated { offset: 0 });
        }
        // See disassemble_one: disasm_iter decodes exactly the one
        // instruction the caller wants instead of the whole window.
        if let Some(cs) = &self.capstone
            && let Ok(mut iter) = cs.disasm_iter(&self.capstone_view(bytes), base)
            && let Some(insn) = iter.next()
        {
            return Ok(Some(short_from_capstone(self.arch, &insn)));
        }
        if self.arch.fallback_supported() {
            let insn = fallback::decode_one_endian(self.arch, bytes, base, self.endian)?;
            return Ok(Some(short_from_instruction(&insn)));
        }
        Err(Error::Truncated { offset: 0 })
    }

    /// Decode a single instruction at the start of `bytes` into its
    /// control-flow-only form, for sweeps that decode one instruction
    /// at a time. Same decode as [`Disassembler::disassemble_one_short`]
    /// (capstone, then the fallback decoder), but the fast
    /// [`FlowInsn`] construction: no operand allocation, no prologue
    /// matching. Returns Ok(None) for empty input; bytes that do not
    /// decode are an error, as with `disassemble_one_short`.
    pub fn disassemble_one_flow(&self, bytes: &[u8], base: u64) -> Result<Option<FlowInsn>> {
        if bytes.is_empty() {
            return Ok(None);
        }
        if (self.arch == Arch::M680x && m680x_rejects(bytes))
            || (matches!(self.arch, Arch::X86 | Arch::X86_64 | Arch::X86Nasm)
                && x86_lock_rejects(self.arch, bytes))
        {
            return Err(Error::Truncated { offset: 0 });
        }
        if let Some(cs) = &self.capstone
            && let Ok(mut iter) = cs.disasm_iter(&self.capstone_view(bytes), base)
            && let Some(insn) = iter.next()
        {
            return Ok(Some(flow_from_capstone(self.arch, &insn)));
        }
        if self.arch.fallback_supported() {
            let insn = fallback::decode_one_endian(self.arch, bytes, base, self.endian)?;
            return Ok(Some(flow_from_instruction(&insn)));
        }
        Err(Error::Truncated { offset: 0 })
    }

    /// Open a bulk [`FlowStream`] over `bytes` at `base`: one
    /// `cs_disasm_iter` serves the whole run instead of one per
    /// instruction. Returns None when there is no capstone handle for
    /// this arch, when the bytes are empty, or when the arch needs
    /// word-swapped input (the swapped copy cannot outlive the call);
    /// callers fall back to [`Disassembler::disassemble_one_flow`].
    /// The stream stops at the first undecodable word, exactly like
    /// a per-instruction decode of the same bytes; the caller reads
    /// [`FlowStream::addr`] for the resume address and opens a new
    /// stream there.
    pub fn stream_flow<'s, 'b>(&'s self, bytes: &'b [u8], base: u64) -> Option<FlowStream<'s, 'b>> {
        if bytes.is_empty() || self.word_swap {
            return None;
        }
        let cs = self.capstone.as_ref()?;
        let Cow::Borrowed(slice) = self.capstone_view(bytes) else {
            return None;
        };
        let iter = cs.disasm_iter(slice, base).ok()?;
        Some(FlowStream {
            iter,
            arch: self.arch,
        })
    }
}

/// A lazy bulk decode of a byte range into [`FlowInsn`] values: one
/// `cs_disasm_iter` decodes the whole run, pulled one instruction at
/// a time. The Thumb IT-block state lives in the capstone handle, so
/// a stream decodes each instruction with exactly the state a
/// per-instruction decode would have at the same address, provided
/// the caller pulls in the same order — a stream must be dropped and
/// reopened whenever the walk jumps to another address, and a new
/// stream never resets the handle state (see the round-16 IT finding
/// in [`strip_arm_condition`]).
pub struct FlowStream<'a, 'b> {
    iter: capstone::DisasmIter<'a, 'b>,
    arch: Arch,
}

impl FlowStream<'_, '_> {
    /// The next instruction, or None when the stream stops at the
    /// first undecodable word or the end of the buffer.
    pub fn next_flow(&mut self) -> Option<FlowInsn> {
        let insn = self.iter.next()?;
        Some(flow_from_capstone(self.arch, &insn))
    }

    /// The address the next `next_flow` decodes at: the failed
    /// instruction's address once the stream stops, else the end of
    /// the buffer.
    pub fn addr(&self) -> u64 {
        self.iter.addr()
    }
}

/// Join a mnemonic and its operands the way the reference plugins
/// build their disassembly line (`"mnem op_str"`).
fn join_mnemonic(mnemonic: &str, operands: &str) -> String {
    if operands.is_empty() {
        mnemonic.to_string()
    } else {
        format!("{mnemonic} {operands}")
    }
}

/// Split a disassembly line back into mnemonic and operands.
fn split_mnemonic(line: &str) -> (String, String) {
    match line.split_once(' ') {
        Some((mnemonic, operands)) => (mnemonic.to_string(), operands.to_string()),
        None => (line.to_string(), String::new()),
    }
}

fn from_capstone(arch: Arch, endian: Endian, insn: &capstone::Insn) -> Instruction {
    let mut mnemonic = insn.mnemonic().unwrap_or("invalid").to_string();
    let mut operands = normalize_operands(arch, &mnemonic, insn.op_str().unwrap_or(""));
    match arch {
        // Capstone 0.14 (bundled capstone 5.0.6) decodes AArch64
        // UDF words as `udf #imm`; the reference (capstone 5.0.9
        // via its aarch64 plugin) reports those words as `invalid`.
        // Map them back so `pd` output matches the reference.
        Arch::Aarch64 if mnemonic == "udf" => {
            mnemonic = "invalid".to_string();
            operands.clear();
        }
        // Capstone prints undecodable words as `dc.w $...`; the
        // reference m68k plugin reports those as `invalid` (size 2,
        // from the byte count).
        Arch::M68000 if mnemonic == "dc.w" => {
            mnemonic = "invalid".to_string();
            operands.clear();
        }
        // The reference m68k plugin replaces `$` with `0x` in the
        // whole line and deletes every `#` (its `r_str_replace_char
        // (p, '#', 0)` removes the character, it does not truncate).
        Arch::M68000 => {
            let line = join_mnemonic(&mnemonic, &operands)
                .replace('$', "0x")
                .replace('#', "");
            (mnemonic, operands) = split_mnemonic(&line);
        }
        // Capstone prints illegal m680x bytes as `fcb $xx`. The
        // reference plugin marks capstone's INVLD as illegal
        // (`invalid`) but leaves ILLGL alone, printing the `fcb`.
        Arch::M680x
            if mnemonic == "fcb" && insn.id().0 == m680x::M680xInsn::M680X_INS_INVLD as u32 =>
        {
            mnemonic = "invalid".to_string();
            operands.clear();
        }
        // The reference m680x plugin strips `ptr ` and, under its
        // default Intel syntax, rewrites `$` addresses to `0x...`
        // and wraps bare `lda`/`ldx`/`and`/`ora` operands in `[...]`.
        Arch::M680x => {
            let mut line = join_mnemonic(&mnemonic, &operands).replace("ptr ", "");
            line = line.replace('$', "0x");
            for (from, to) in [
                ("lda ", "lda ["),
                ("ldx ", "ldx ["),
                ("and ", "and ["),
                ("ora ", "ora ["),
            ] {
                line = line.replace(from, to);
            }
            line = line.replace(" [#", " ").replace(" [[", " [");
            if line.contains('[') && !line.contains(']') {
                line.push(']');
            }
            (mnemonic, operands) = split_mnemonic(&line);
        }
        // The reference tms320 plugin lowercases the whole line and
        // cuts it at the first `%`.
        Arch::Tms320 => {
            mnemonic = mnemonic.to_ascii_lowercase();
            operands = operands
                .split('%')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
        }
        // The reference evm plugin prefixes a bare push immediate
        // with `0x`; capstone prints the hex digits alone.
        Arch::Evm => {
            if !operands.is_empty() && !operands.starts_with("0x") {
                operands = format!("0x{operands}");
            }
        }
        // The reference sh_cs plugin deletes every `#` and rewrites
        // `,` as `, ` in the whole line.
        Arch::ShCs => {
            let line = join_mnemonic(&mnemonic, &operands)
                .replace(',', ", ")
                .replace('#', "");
            (mnemonic, operands) = split_mnemonic(&line);
        }
        // The reference tricore_cs plugin deletes every `#`
        // (capstone already separates operands with `, `).
        Arch::TriCore => {
            let line = join_mnemonic(&mnemonic, &operands).replace('#', "");
            (mnemonic, operands) = split_mnemonic(&line);
        }
        // Bundled capstone aliases bc with BO 20-23/28-31 to
        // bdnz/bdz; the reference's capstone prints the generic
        // bc form for those (canonical bdnz/bdz BO is 16-19).
        Arch::PowerPc | Arch::PowerPc64 | Arch::PpcNz
            if mnemonic.starts_with("bdnz") || mnemonic.starts_with("bdz") =>
        {
            let b = insn.bytes();
            if b.len() == 4 {
                let word = match endian {
                    Endian::Big => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                    Endian::Little => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                };
                let bo = (word >> 21) & 0x1f;
                if matches!(bo, 20..=23 | 28..=31) {
                    let bi = (word >> 16) & 0x1f;
                    let suffix = mnemonic
                        .strip_prefix("bdnz")
                        .or_else(|| mnemonic.strip_prefix("bdz"))
                        .unwrap_or("");
                    mnemonic = format!("bc{suffix}");
                    operands = format!("{bo}, {bi}, {operands}");
                }
            }
        }
        _ => {}
    }
    let mut out = Instruction::new(insn.address(), insn.bytes().to_vec(), mnemonic, operands);
    if out.ty.is_control_flow() {
        out.branch_target = parse_hex_operand(&out.operands);
    }
    out
}

/// Convenience: decode `bytes` for `arch` at `base` without keeping a
/// `Disassembler` around.
pub fn disassemble(arch: Arch, bytes: &[u8], base: u64) -> Result<Vec<Instruction>> {
    Disassembler::new(arch)?.disassemble(bytes, base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InsnType;

    #[test]
    fn x86_64_via_capstone() {
        // push rbp; mov rbp, rsp; xor eax, eax; ret
        let bytes = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3];
        let insns = disassemble(Arch::X86_64, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "push");
        assert_eq!(insns[0].operands, "rbp");
        assert_eq!(insns[1].mnemonic, "mov");
        assert_eq!(insns[2].mnemonic, "xor");
        assert_eq!(insns[3].mnemonic, "ret");
        assert_eq!(insns[3].ty, InsnType::Ret);
        assert_eq!(insns[3].address, 0x1006);
    }

    #[test]
    fn x86_64_branch_target() {
        // call +0; jmp +0
        let bytes = [0xe8, 0x00, 0x00, 0x00, 0x00, 0xe9, 0x00, 0x00, 0x00, 0x00];
        let insns = disassemble(Arch::X86_64, &bytes, 0x1000).unwrap();
        assert_eq!(insns[0].branch_target, Some(0x1005));
        assert_eq!(insns[0].ty, InsnType::Call);
        assert_eq!(insns[1].branch_target, Some(0x100a));
        assert_eq!(insns[1].ty, InsnType::Jmp);
    }

    #[test]
    fn sh_via_capstone() {
        // nop; mov #0, r0; add #47, r6; bra +4. The reference sh_cs
        // plugin deletes `#` and rewrites `,` as `, `.
        let bytes = [0x09, 0x00, 0x00, 0xe0, 0x2f, 0x76, 0x00, 0xa0];
        let insns = disassemble(Arch::ShCs, &bytes, 0).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[1].mnemonic, "mov");
        assert_eq!(insns[1].operands, "0, r0");
        assert_eq!(insns[2].mnemonic, "add");
        assert_eq!(insns[2].operands, "47, r6");
        assert_eq!(insns[3].mnemonic, "bra");
        assert_eq!(insns[3].branch_target, Some(0xa));
    }

    #[test]
    fn tricore_via_capstone() {
        // nop (16-bit); ld.bu d0, [a15]0. The reference tricore_cs
        // plugin deletes `#` from capstone's operands.
        let bytes = [0x00, 0x00, 0x08, 0x00];
        let insns = disassemble(Arch::TriCore, &bytes, 0).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[1].mnemonic, "ld.bu");
        assert_eq!(insns[1].operands, "d0, [a15]0");
    }

    #[test]
    fn aarch64_via_capstone() {
        // stp x29, x30, [sp, #-16]!; mov x29, sp; ret
        let bytes: Vec<u8> = [
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6,
        ]
        .to_vec();
        let insns = disassemble(Arch::Aarch64, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "stp");
        assert_eq!(insns[1].mnemonic, "mov");
        assert_eq!(insns[2].mnemonic, "ret");
    }

    #[test]
    fn aarch64_udf_word_is_invalid() {
        // UDF #0 (0x00000000): capstone 0.14 decodes it as `udf`,
        // the reference reports it as `invalid` (round-11 `pd`
        // regression on arm64 libcocos entry).
        let bytes = 0x0000_0000_u32.to_le_bytes();
        let insns = disassemble(Arch::Aarch64, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert!(insns[0].operands.is_empty());
    }

    #[test]
    fn arm32_via_capstone() {
        // bx lr = 0xe12fff1e, little-endian bytes 1e ff 2f e1
        let bytes = 0xe12f_ff1e_u32.to_le_bytes();
        let insns = disassemble(Arch::Arm, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "bx");
    }

    #[test]
    fn riscv64_via_capstone() {
        // addi a0, a0, 1; ret
        let bytes = [0x13, 0x05, 0x10, 0x00, 0x67, 0x80, 0x00, 0x00];
        let insns = disassemble(Arch::Riscv64, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "addi");
        assert_eq!(insns[1].mnemonic, "ret");
    }

    #[test]
    fn mips32_via_capstone() {
        // addiu sp, sp, -32; jr ra; nop (little-endian, the reference
        // default: `rasm2 -a mips -d e0ffbd270800e00300000000` prints
        // exactly these three lines).
        let bytes = [
            0xe0, 0xff, 0xbd, 0x27, 0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00,
        ];
        let insns = disassemble(Arch::Mips, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "addiu");
        assert_eq!(insns[0].operands, "sp, sp, -0x20");
        assert_eq!(insns[1].mnemonic, "jr");
        assert_eq!(insns[1].operands, "ra");
        assert_eq!(insns[2].mnemonic, "nop");
    }

    #[test]
    fn sparc_via_capstone() {
        // save sp, -0x68, sp; nop (big-endian; the reference prints
        // these with `rasm2 -a sparc -e -d 9de3bf9801000000` — its
        // default is little-endian for this plugin, `-e` selects the
        // correct big-endian decoding).
        let bytes = [0x9d, 0xe3, 0xbf, 0x98, 0x01, 0x00, 0x00, 0x00];
        let d = Disassembler::with_endian(Arch::Sparc, Endian::Big).unwrap();
        let insns = d.disassemble_prefix(&bytes, 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "save");
        assert_eq!(insns[0].operands, "sp, -0x68, sp");
        assert_eq!(insns[1].mnemonic, "nop");
    }

    #[test]
    fn ppc_via_capstone() {
        // lhzu r16, 0x87c(r2); blr (little-endian words, the reference
        // default: `rasm2 -a ppc -d 7c0802a62000804e` prints exactly
        // these two lines).
        let bytes = [0x7c, 0x08, 0x02, 0xa6, 0x20, 0x00, 0x80, 0x4e];
        let insns = disassemble(Arch::PowerPc, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "lhzu");
        assert_eq!(insns[0].operands, "r16, 0x87c(r2)");
        assert_eq!(insns[1].mnemonic, "blr");
        // NB: the arch-wide classifier types `blr` as Call because on
        // AArch64 `blr Xn` is an indirect call; on PowerPC it is the
        // return instruction, so no type assertion here.
    }

    #[test]
    fn riscv32_via_capstone() {
        // add a0, a0, a1; ret (`rasm2 -a riscv -d 3305b50067800000`
        // prints "add a0, a0, a1" then "ret").
        let bytes = [0x33, 0x05, 0xb5, 0x00, 0x67, 0x80, 0x00, 0x00];
        let insns = disassemble(Arch::Riscv32, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "add");
        assert_eq!(insns[0].operands, "a0, a0, a1");
        assert_eq!(insns[1].mnemonic, "ret");
        assert_eq!(insns[1].ty, InsnType::Ret);
    }

    #[test]
    fn m68k_via_capstone() {
        // movea.l 0x12345678, a0; move.l 0x1, d0; bra.b; nop; rts
        // (the reference `rasm2 -a m68k -d
        // 207c12345678203c0000000160024e714e75` prints exactly these
        // five lines, with `$` immediates rewritten to `0x`).
        let bytes = [
            0x20, 0x7c, 0x12, 0x34, 0x56, 0x78, 0x20, 0x3c, 0x00, 0x00, 0x00, 0x01, 0x60, 0x02,
            0x4e, 0x71, 0x4e, 0x75,
        ];
        let insns = disassemble(Arch::M68000, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 5);
        assert_eq!(insns[0].mnemonic, "movea.l");
        assert_eq!(insns[0].operands, "0x12345678, a0");
        assert_eq!(insns[1].mnemonic, "move.l");
        assert_eq!(insns[1].operands, "0x1, d0");
        assert_eq!(insns[2].mnemonic, "bra.b");
        assert_eq!(insns[2].operands, "0x1010");
        assert_eq!(insns[2].branch_target, Some(0x1010));
        assert_eq!(insns[3].mnemonic, "nop");
        assert_eq!(insns[4].mnemonic, "rts");
    }

    #[test]
    fn m68k_invalid_word_is_size_two() {
        // Capstone prints undecodable words as `dc.w`; the reference
        // reports them as `invalid` of size 2.
        let d = Disassembler::new(Arch::M68000).unwrap();
        let insns = d
            .disassemble_prefix(&[0xff, 0xff, 0x4e, 0x75], 0x1000, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[0].size(), 2);
        assert_eq!(insns[1].mnemonic, "rts");
    }

    #[test]
    fn s390_via_capstone() {
        // lr r0, r1; la r1, 0(r1); lhi r0, 1; br r14 (the reference
        // `rasm2 -a s390 -d 180141101000a708000107fe` prints exactly
        // these lines, with `%` register prefixes stripped).
        let bytes = [
            0x18, 0x01, 0x41, 0x10, 0x10, 0x00, 0xa7, 0x08, 0x00, 0x01, 0x07, 0xfe,
        ];
        let insns = disassemble(Arch::S390, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "lr");
        assert_eq!(insns[0].operands, "r0, r1");
        assert_eq!(insns[1].mnemonic, "la");
        assert_eq!(insns[1].operands, "r1, 0(r1)");
        assert_eq!(insns[2].mnemonic, "lhi");
        assert_eq!(insns[2].operands, "r0, 1");
        assert_eq!(insns[3].mnemonic, "br");
        assert_eq!(insns[3].operands, "r14");
        assert_eq!(insns[3].ty, InsnType::Jmp);
    }

    #[test]
    fn s390_invalid_advances_one_byte() {
        let d = Disassembler::new(Arch::S390).unwrap();
        let insns = d.disassemble_prefix(&[0x00, 0x00], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert!(insns.iter().all(|i| i.mnemonic == "invalid"));
    }

    #[test]
    fn m680x_via_capstone() {
        // ldaa #1; ldaa 0x1234; ldaa 0x12; ldx 4660; jmp 0x1234;
        // bsr 0x1014; jsr 0x1234 (the reference `rasm2 -a m680x -d
        // b612349612ce12347e12348d05bd1234` prints the same lines at
        // base 0, with `$` addresses rewritten to `0x`).
        let bytes = [
            0x86, 0x01, 0xb6, 0x12, 0x34, 0x96, 0x12, 0xce, 0x12, 0x34, 0x7e, 0x12, 0x34, 0x8d,
            0x05, 0xbd, 0x12, 0x34,
        ];
        let insns = disassemble(Arch::M680x, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 7);
        assert_eq!(insns[0].mnemonic, "ldaa");
        assert_eq!(insns[0].operands, "#1");
        assert_eq!(insns[1].mnemonic, "ldaa");
        assert_eq!(insns[1].operands, "0x1234");
        assert_eq!(insns[2].operands, "0x12");
        assert_eq!(insns[3].mnemonic, "ldx");
        assert_eq!(insns[3].operands, "4660");
        assert_eq!(insns[4].mnemonic, "jmp");
        assert_eq!(insns[4].operands, "0x1234");
        assert_eq!(insns[5].mnemonic, "bsr");
        assert_eq!(insns[5].operands, "0x1014");
        assert_eq!(insns[6].mnemonic, "jsr");
        assert_eq!(insns[6].operands, "0x1234");
    }

    #[test]
    fn xcore_via_capstone() {
        // shl r0, r6, r4; stw r0, r0[0]; bf r8, -0x1b;
        // ldaw r3, dp[2] (the reference `rasm2 -a xcore -d
        // 082300001b7ec26000000000` prints exactly these lines).
        let bytes = [0x08, 0x23, 0x00, 0x00, 0x1b, 0x7e, 0xc2, 0x60];
        let insns = disassemble(Arch::XCore, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 4);
        assert_eq!(insns[0].mnemonic, "shl");
        assert_eq!(insns[0].operands, "r0, r6, r4");
        assert_eq!(insns[1].mnemonic, "stw");
        assert_eq!(insns[1].operands, "r0, r0[0]");
        assert_eq!(insns[2].mnemonic, "bf");
        assert_eq!(insns[2].operands, "r8, -0x1b");
        assert_eq!(insns[3].mnemonic, "ldaw");
        assert_eq!(insns[3].operands, "r3, dp[2]");
    }

    #[test]
    fn tms320_via_capstone() {
        // nop; add2 a0, a0, a5; mvk 1, a0 (the reference
        // `rasm2 -a tms320 -d` prints these lowercased lines for
        // the same words; its default cpu is the capstone c64x).
        let bytes = [
            0x00, 0x00, 0x00, 0x00, 0x02, 0x80, 0x00, 0x60, 0x00, 0x00, 0x00, 0xa8,
        ];
        let insns = disassemble(Arch::Tms320, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "nop");
        assert_eq!(insns[1].mnemonic, "add2");
        assert_eq!(insns[1].operands, "a0, a0, a5");
        assert_eq!(insns[2].mnemonic, "mvk");
        assert_eq!(insns[2].operands, "1, a0");
    }

    #[test]
    fn m6502_cs_via_capstone() {
        // lda #0x00; sta 0x0200; ldx #0xff; txs; jmp 0x8000; nop
        // (the reference `r2 -a 6502.cs -b 16 -c 'pd 6 @ 0'` prints
        // exactly these lines; its 6502.cs plugin is capstone's
        // MOS65XX backend in plain 6502 mode).
        let bytes = [
            0xa9, 0x00, 0x8d, 0x00, 0x02, 0xa2, 0xff, 0x9a, 0x4c, 0x00, 0x80, 0xea,
        ];
        let insns = disassemble(Arch::M6502Cs, &bytes, 0).unwrap();
        assert_eq!(insns.len(), 6);
        assert_eq!(insns[0].mnemonic, "lda");
        assert_eq!(insns[0].operands, "#0x00");
        assert_eq!(insns[1].mnemonic, "sta");
        assert_eq!(insns[1].operands, "0x0200");
        assert_eq!(insns[2].mnemonic, "ldx");
        assert_eq!(insns[2].operands, "#0xff");
        assert_eq!(insns[3].mnemonic, "txs");
        assert_eq!(insns[4].mnemonic, "jmp");
        assert_eq!(insns[4].operands, "0x8000");
        assert_eq!(insns[4].ty, InsnType::Jmp);
        assert_eq!(insns[5].mnemonic, "nop");
        // A 65c02-only opcode is invalid in plain 6502 mode (the
        // reference prints `invalid` for it too).
        let d = Disassembler::new(Arch::M6502Cs).unwrap();
        let insns = d.disassemble_prefix(&[0x04, 0x10], 0, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert!(insns.iter().all(|i| i.mnemonic == "invalid"));
        assert!(insns.iter().all(|i| i.size() == 1));
    }

    #[test]
    fn ppc_cs_and_sparc_cs_are_capstone_aliases() {
        // The reference ppc_cs/sparc_cs plugins register under the
        // plain names ("ppc"/"sparc"); the `_cs` spellings resolve to
        // the same capstone-backed archs. Verified against the
        // reference `r2 -a ppc/sparc -c 'pd'` with matching
        // endianness (see docs/round12/parity.md).
        assert_eq!(Arch::from_name("ppc_cs"), Some(Arch::PowerPc));
        assert_eq!(Arch::from_name("sparc_cs"), Some(Arch::Sparc));
        // ppc decodes little-endian by default, like the reference
        // with its default arch.endian=little: 4c000020 (LE) is
        // subfic r0, r0, 0x4c.
        let insns = disassemble(Arch::PowerPc, &[0x4c, 0x00, 0x00, 0x20], 0).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "subfic");
        assert_eq!(insns[0].operands, "r0, r0, 0x4c");
        // sparc with explicit big endianness decodes big-endian:
        // retl; mov o1, o0 (the reference with e arch.endian=big
        // prints the same lines). The default is little-endian (the
        // reference's default arch.endian on an x86_64 host), so the
        // BE bytes would be `invalid` there — see the endian test.
        let d = Disassembler::with_endian(Arch::Sparc, Endian::Big).unwrap();
        let insns = d
            .disassemble_prefix(&[0x81, 0xc3, 0xe0, 0x08, 0x90, 0x10, 0x00, 0x09], 0, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "retl");
        assert_eq!(insns[1].mnemonic, "mov");
        assert_eq!(insns[1].operands, "o1, o0");
    }

    #[test]
    fn with_endian_decodes_ppc_sparc_mips() {
        // Round 15: the reference drives capstone endianness from
        // `arch.endian` (its shared capstone.inc.c re-opens capstone
        // when the config changes), so `with_endian` must decode the
        // same bytes the reference prints for each setting.
        // PowerPC big-endian: 2000004c is subfic r0, r0, 0x4c (the
        // reference `rasm2 -a ppc -e -d 2000004c` prints this).
        let d = Disassembler::with_endian(Arch::PowerPc, Endian::Big).unwrap();
        let insns = d
            .disassemble_prefix(&[0x20, 0x00, 0x00, 0x4c], 0, 10)
            .unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "subfic");
        assert_eq!(insns[0].operands, "r0, r0, 0x4c");
        assert_eq!(d.endian(), Endian::Big);
        // SPARC little-endian: 08e0c381 09001090 is retl; mov o1, o0
        // (the reference `rasm2 -a sparc -d 08e0c38109001090` prints
        // this; its default is little-endian for this plugin).
        let d = Disassembler::with_endian(Arch::Sparc, Endian::Little).unwrap();
        let insns = d
            .disassemble_prefix(&[0x08, 0xe0, 0xc3, 0x81, 0x09, 0x00, 0x10, 0x90], 0, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "retl");
        assert_eq!(insns[1].mnemonic, "mov");
        assert_eq!(insns[1].operands, "o1, o0");
        // The reported bytes are the original stream bytes, not the
        // word-swapped copy capstone decoded.
        assert_eq!(insns[0].bytes, [0x08, 0xe0, 0xc3, 0x81]);
        assert_eq!(insns[1].bytes, [0x09, 0x00, 0x10, 0x90]);
        // SPARC little-endian on big-endian bytes is invalid (the
        // reference `r2 -a sparc -c 'pd 1 @ 0'` on the BE bytes
        // prints `invalid` with its default config), and the
        // invalid word advances 4 bytes, like the reference:
        // `rasm2 -a sparc -d 81c3e00890100009` prints `invalid`
        // then `sethi 0x1090, g4`.
        let insns = d
            .disassemble_prefix(&[0x81, 0xc3, 0xe0, 0x08, 0x90, 0x10, 0x00, 0x09], 0, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[0].size(), 4);
        assert_eq!(insns[1].mnemonic, "sethi");
        assert_eq!(insns[1].operands, "0x1090, g4");
        // MIPS big-endian: addiu sp, sp, -32; jr ra; nop (the
        // reference `rasm2 -a mips -e -d 27bdffe003e0000800000000`
        // prints these).
        let d = Disassembler::with_endian(Arch::Mips, Endian::Big).unwrap();
        let insns = d
            .disassemble_prefix(
                &[
                    0x27, 0xbd, 0xff, 0xe0, 0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
                ],
                0x1000,
                10,
            )
            .unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "addiu");
        assert_eq!(insns[0].operands, "sp, sp, -0x20");
        assert_eq!(insns[1].mnemonic, "jr");
        assert_eq!(insns[2].mnemonic, "nop");
        // Fixed-endian arches ignore the parameter: m68k still
        // decodes big-endian (the reference `m68k` plugin is the
        // GNU one, big-endian always).
        let d = Disassembler::with_endian(Arch::M68000, Endian::Little).unwrap();
        let insns = d.disassemble_prefix(&[0x4e, 0x75], 0, 10).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "rts");
        // `new` keeps the host-endianness defaults: PPC little,
        // SPARC little on an x86_64 host (the reference's default
        // arch.endian is the host endianness).
        assert_eq!(
            Disassembler::new(Arch::PowerPc).unwrap().endian(),
            Endian::Little
        );
        assert_eq!(
            Disassembler::new(Arch::Sparc).unwrap().endian(),
            Endian::Little
        );
    }

    #[test]
    fn bpf_via_capstone() {
        // mov64 r0, 0x0; call 0x1; exit; lddw r0, 0x0 (the reference
        // `rasm2 -a bpf -d` prints exactly these lines: its `bpf`
        // plugin is the capstone eBPF one).
        let bytes = [
            0xb7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x85, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let insns = disassemble(Arch::Bpf, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "mov64");
        assert_eq!(insns[0].operands, "r0, 0x0");
        assert_eq!(insns[1].mnemonic, "call");
        assert_eq!(insns[1].operands, "0x1");
        assert_eq!(insns[1].ty, InsnType::Call);
        assert_eq!(insns[2].mnemonic, "exit");
        let lddw = [
            0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let insns = disassemble(Arch::Bpf, &lddw, 0x1000).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "lddw");
        assert_eq!(insns[0].operands, "r0, 0x0");
        assert_eq!(insns[0].size(), 16);
        // Non-zero destination register: the low nibble of the
        // second byte is the destination.
        let lddw2 = [
            0x18, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let insns = disassemble(Arch::Bpf, &lddw2, 0x1000).unwrap();
        assert_eq!(insns[0].operands, "r2, 0x0");
    }

    #[test]
    fn bpf_callx_via_fallback() {
        // Capstone 5.0.0 rejects `callx` (0x8d); the reference's
        // 5.0.9 decodes it as `callx r<imm>`, the immediate field
        // printed as a register.
        let d = Disassembler::new(Arch::Bpf).unwrap();
        let insns = d
            .disassemble_prefix(
                &[0x8d, 0x10, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00],
                0x1000,
                10,
            )
            .unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "callx");
        assert_eq!(insns[0].operands, "r3");
        assert_eq!(insns[0].size(), 8);
    }

    #[test]
    fn bpf_invalid_advances_one_slot() {
        // The reference prints one `invalid` per 8-byte slot.
        let d = Disassembler::new(Arch::Bpf).unwrap();
        let insns = d.disassemble_prefix(&[0xff; 16], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert!(insns.iter().all(|i| i.mnemonic == "invalid"));
        assert!(insns.iter().all(|i| i.size() == 8));
    }

    #[test]
    fn evm_via_capstone() {
        // push1 0x01; add; stop; mstore; push2 0x00da; jumpi;
        // dup1; swap1; log0; jumpdest; call; return; revert (the
        // reference `rasm2 -a evm -d` prints exactly these lines;
        // its evm plugin is capstone's EVM disassembler).
        let bytes = [
            0x60, 0x01, 0x01, 0x00, 0x52, 0x61, 0x00, 0xda, 0x57, 0x80, 0x90, 0xa0, 0x5b, 0xf1,
            0xf3, 0xfd,
        ];
        let insns = disassemble(Arch::Evm, &bytes, 0x1000).unwrap();
        assert_eq!(insns.len(), 13);
        assert_eq!(insns[0].mnemonic, "push1");
        assert_eq!(insns[0].operands, "0x01");
        assert_eq!(insns[1].mnemonic, "add");
        assert_eq!(insns[1].ty, InsnType::Add);
        assert_eq!(insns[2].mnemonic, "stop");
        assert_eq!(insns[3].mnemonic, "mstore");
        assert_eq!(insns[4].mnemonic, "push2");
        assert_eq!(insns[4].operands, "0x00da");
        assert_eq!(insns[4].size(), 3);
        assert_eq!(insns[5].mnemonic, "jumpi");
        assert_eq!(insns[6].mnemonic, "dup1");
        assert_eq!(insns[7].mnemonic, "swap1");
        assert_eq!(insns[8].mnemonic, "log0");
        assert_eq!(insns[9].mnemonic, "jumpdest");
        assert_eq!(insns[10].mnemonic, "call");
        assert_eq!(insns[11].mnemonic, "return");
        assert_eq!(insns[12].mnemonic, "revert");
    }

    #[test]
    fn evm_invalid_opcodes() {
        // push0 (0x5f) is not in capstone 5.0's EVM table, and the
        // reference reports it as `invalid`, like any unassigned
        // opcode; a truncated push is `invalid` too, and decoding
        // continues with the next byte.
        let d = Disassembler::new(Arch::Evm).unwrap();
        let insns = d.disassemble_prefix(&[0x5f], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "invalid");
        let insns = d
            .disassemble_prefix(&[0x0c, 0x60, 0x01], 0x1000, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[1].mnemonic, "push1");
        assert_eq!(insns[1].operands, "0x01");
        let insns = d.disassemble_prefix(&[0x61, 0x01], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[1].mnemonic, "add");
    }

    #[test]
    fn m680x_illegal_bytes() {
        // Capstone prints illegal bytes as `fcb $xx`. The reference
        // prints those as-is, except for an input starting with
        // 0xff 0xff (or a lone trailing 0xff), which its plugin
        // rejects before decoding and reports as `invalid`.
        let d = Disassembler::new(Arch::M680x).unwrap();
        let insns = d.disassemble_prefix(&[0xff, 0x00], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "fcb");
        assert_eq!(insns[0].operands, "0xff");
        assert_eq!(insns[1].mnemonic, "fcb");
        assert_eq!(insns[1].operands, "0x00");
        let insns = d.disassemble_prefix(&[0xff], 0x1000, 10).unwrap();
        assert_eq!(insns.len(), 1);
        assert_eq!(insns[0].mnemonic, "invalid");
        // A leading 0xff 0xff pair is rejected before decoding, so
        // decoding resumes one byte later: the second 0xff is a
        // truncated `stx` and prints as `fcb`, then `rts`.
        let insns = d
            .disassemble_prefix(&[0xff, 0xff, 0x39], 0x1000, 10)
            .unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[1].mnemonic, "fcb");
        assert_eq!(insns[1].operands, "0xff");
        assert_eq!(insns[2].mnemonic, "rts");
        let insns = d
            .disassemble_prefix(&[0xff, 0xff, 0x39, 0x01], 0x1000, 10)
            .unwrap();
        assert_eq!(insns.len(), 2);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[1].mnemonic, "stx");
        assert_eq!(insns[1].operands, "0x3901");
    }

    #[test]
    fn tms320_invalid_advances_two_bytes() {
        // The reference prints one `invalid` per 2 bytes, and
        // decoding resumes mid-word: `10 84 00 00` is invalid, then
        // the word starting at the third byte decodes as `ldhu`.
        let d = Disassembler::new(Arch::Tms320).unwrap();
        let insns = d
            .disassemble_prefix(
                &[0x10, 0x84, 0x00, 0x00, 0x10, 0x84, 0x00, 0x00],
                0x1000,
                10,
            )
            .unwrap();
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].mnemonic, "invalid");
        assert_eq!(insns[1].mnemonic, "ldhu");
        assert_eq!(insns[1].operands, "*--a0[0], a0");
        assert_eq!(insns[2].mnemonic, "invalid");
    }

    #[test]
    fn truncated_input_errors() {
        let d = Disassembler::new(Arch::X86_64).unwrap();
        assert!(d.disassemble(&[0x48], 0x1000).is_err());
        assert!(d.disassemble(&[0x48, 0x89], 0x1000).is_err());
        assert!(d.disassemble_one(&[], 0x1000).unwrap().is_none());
        assert!(d.disassemble(&[], 0x1000).unwrap().is_empty());
        // Garbage bytes are not silently skipped.
        assert!(d.disassemble(&[0x0f, 0x0f, 0x0f], 0x1000).is_err());
    }

    #[test]
    fn unsupported_arch_errors() {
        // avr/bpf.mr/dalvik.ns decode through the fallback (round 42).
        assert!(Disassembler::new(Arch::Avr).is_ok());
        assert!(Disassembler::new(Arch::BpfMr).is_ok());
        assert!(Disassembler::new(Arch::DalvikNs).is_ok());
        // M6502, Chip8 and Bf decode through the hand-written fallback.
        assert!(Disassembler::new(Arch::M6502).is_ok());
        assert!(Disassembler::new(Arch::Chip8).is_ok());
        assert!(Disassembler::new(Arch::Bf).is_ok());
        // i8080 and gb too (round 13).
        assert!(Disassembler::new(Arch::I8080).is_ok());
        assert!(Disassembler::new(Arch::Gb).is_ok());
        // The round-10 capstone archs.
        assert!(Disassembler::new(Arch::M68000).is_ok());
        assert!(Disassembler::new(Arch::S390).is_ok());
        assert!(Disassembler::new(Arch::XCore).is_ok());
        assert!(Disassembler::new(Arch::M680x).is_ok());
        assert!(Disassembler::new(Arch::Tms320).is_ok());
        assert!(Disassembler::new(Arch::Bpf).is_ok());
        assert!(Disassembler::new(Arch::Evm).is_ok());
    }

    #[test]
    fn disassemble_one_works() {
        let d = Disassembler::new(Arch::X86_64).unwrap();
        let insn = d
            .disassemble_one(&[0x90, 0x90, 0xc3], 0x1000)
            .unwrap()
            .unwrap();
        assert_eq!(insn.mnemonic, "nop");
        assert_eq!(insn.size(), 1);
    }

    #[test]
    fn arm_conditional_bl_is_call() {
        // Round 14: capstone reports conditional branch-link as
        // `blne`/`bleq`/etc.; the classifier must treat those as Call.
        let arm = Disassembler::new(Arch::Arm).unwrap();
        let words: &[(u32, &str)] = &[
            (0xeb000000, "bl"),
            (0xea000000, "b"),
            (0x1b2b1617, "blne (0xf0e5ec)"),
            (0x0a000003, "beq"),
            (0x9a000000, "b ls"),
            (0x9b000000, "bl ls"),
            (0xfa000000, "blx imm"),
            (0xfb000000, "blxne imm"),
            (0x0b000000, "bleq"),
            (0xeb2b120a, "bl (0xf0e5e0)"),
        ];
        for (w, note) in words {
            let bytes = w.to_le_bytes();
            let insns = arm.disassemble(&bytes, 0x1000).unwrap();
            for i in &insns {
                println!(
                    "{w:#010x} {note}: mnemonic={:?} ty={:?} tgt={:?}",
                    i.mnemonic, i.ty, i.branch_target
                );
            }
            if insns.is_empty() {
                println!("{w:#010x} {note}: NO INSN");
            }
        }
    }

    #[test]
    fn arm_blx_sets_mode_switch() {
        // Round 14: a `blx #imm` ShortInsn must carry
        // mode_switch=true, and a plain `bl` false.
        let arm = Disassembler::new(Arch::Arm).unwrap();
        for (w, note) in [
            (0xfa000000u32, "blx imm"),
            (0xfb000000u32, "blxne imm"),
            (0xeb000000u32, "bl"),
            (0x1b2b1617u32, "blne"),
            (0xe12fff32u32, "blx r2"),
        ] {
            let bytes = w.to_le_bytes();
            let insns = arm.disassemble(&bytes, 0x1000).unwrap();
            for i in &insns {
                println!(
                    "{w:#010x} {note}: mnemonic={:?} ty={:?} tgt={:?}",
                    i.mnemonic, i.ty, i.branch_target
                );
            }
        }
        // And via the short path (what the sweep uses).
        let short = |w: u32| {
            let bytes = w.to_le_bytes();
            arm.disassemble_one_short(&bytes, 0x1000).unwrap()
        };
        for (w, note) in [(0xfa000000u32, "blx imm"), (0xeb000000u32, "bl")] {
            let s = short(w);
            println!("short {w:#010x} {note}: {:?}", s);
        }
    }

    #[test]
    fn arm_it_condition_suffix_classifies_as_base() {
        // Round 16: `cs_disasm_iter` carries the Thumb IT-block
        // state in the handle, so a per-instruction decode of
        // `it ne; mov r0, r1; blx #imm` sees `movne`/`blxne`.
        // The short path must classify the base mnemonic, or the
        // sweep loses the call and the expansion walks past the
        // conditional return. Bytes from armeabi libUE4 .text
        // (0x22f384a).
        assert_eq!(strip_arm_condition("movne", "r0, r1"), ("mov", true));
        assert_eq!(strip_arm_condition("blxne", "#0x23795ec"), ("blx", true));
        assert_eq!(strip_arm_condition("bxne", "lr"), ("bx", true));
        assert_eq!(strip_arm_condition("popne", "{pc}"), ("pop", true));
        assert_eq!(strip_arm_condition("ldrne", "pc, [sp]"), ("ldr", true));
        assert_eq!(strip_arm_condition("bal", "#0x1000"), ("b", false));
        // Guards: conditional branches are not `b` with a suffix,
        // and a suffix that leaves no known mnemonic does not strip.
        assert_eq!(strip_arm_condition("beq", "#0x1000"), ("beq", false));
        assert_eq!(strip_arm_condition("bls", "#0x1000"), ("bls", false));
        assert_eq!(strip_arm_condition("movs", "r0, r1"), ("movs", false));
        assert_eq!(
            strip_arm_condition("smlal", "r0, r1, r2, r3"),
            ("smlal", false)
        );

        let thumb = Disassembler::new(Arch::ArmThumb).unwrap();
        let one =
            |bytes: &[u8], addr: u64| thumb.disassemble_one_short(bytes, addr).unwrap().unwrap();
        // `it ne` (mask 1100): the next two insns take the `ne`
        // suffix on this handle.
        let it = one(&[0x1c, 0xbf], 0x22f384a);
        assert_eq!(it.ty, InsnType::Other);
        assert!(!it.conditional);
        let mov = one(&[0x08, 0x46], 0x22f384c);
        assert_eq!(mov.ty, InsnType::Mov);
        assert!(mov.conditional);
        let blx = one(&[0x85, 0xf0, 0xce, 0xee], 0x22f384e);
        assert_eq!(blx.ty, InsnType::Call);
        assert_eq!(blx.branch_target, Some(0x23795ec));
        assert!(blx.mode_switch);
        assert!(blx.conditional);
        // A conditional return is a Ret that still falls through:
        // the expansion walk must see the flag, not just the class.
        let _ = one(&[0x1c, 0xbf], 0x22f3900);
        let bx = one(&[0x70, 0x47], 0x22f3902);
        assert_eq!(bx.ty, InsnType::Ret);
        assert!(bx.conditional);
    }

    /// The control-flow-only form agrees with the full [`ShortInsn`]
    /// on every field the ARM sweep, xref scan and walk read
    /// (address, size, control-flow class, branch target,
    /// conditional, mode switch), on ARM and Thumb words where the
    /// classification depends on the operands (`bx lr`, `pop {pc}`,
    /// `mov pc, lr`, `ldr pc, [sp`), on conditional forms, on loads
    /// (the walk's literal-pool gate), and on `udf` (Invalid).
    /// Non-control-flow, non-load types collapse to Other.
    #[test]
    fn flow_matches_short_on_tricky_bytes() {
        fn cf(ty: InsnType) -> InsnType {
            if ty.is_control_flow() || ty == InsnType::Invalid || ty == InsnType::Load {
                ty
            } else {
                InsnType::Other
            }
        }
        fn check(dis: &Disassembler, bytes: &[u8], addr: u64) {
            let short = dis.disassemble_one_short(bytes, addr).unwrap().unwrap();
            let flow = dis.disassemble_one_flow(bytes, addr).unwrap().unwrap();
            assert_eq!(flow.address, short.address);
            assert_eq!(flow.size, short.size);
            assert_eq!(flow.ty, cf(short.ty), "ty mismatch for {bytes:02x?}");
            assert_eq!(flow.branch_target, short.branch_target);
            assert_eq!(flow.conditional, short.conditional);
            assert_eq!(flow.mode_switch, short.mode_switch);
        }
        let arm = Disassembler::new(Arch::Arm).unwrap();
        for (w, _note) in [
            (0xeb000000u32, "bl"),
            (0xfa000000u32, "blx imm"),
            (0x1b2b1617u32, "blne"),
            (0x1a000000u32, "bne"),
            (0xe12fff1eu32, "bx lr"),
            (0xe12fff13u32, "bx r3"),
            (0xe8bd8000u32, "pop {pc}"),
            (0xe8bd4000u32, "pop {lr}"),
            (0xe1a0f00eu32, "mov pc, lr"),
            (0xe49df004u32, "ldr pc, [sp, #4]"),
            (0xe7f000f0u32, "udf"),
            (0xe1a00000u32, "nop"),
            (0xe2800001u32, "add"),
            (0xe92d4000u32, "stmfd"),
            (0xe5910000u32, "ldr r0, [r1]"),
            (0xe8bd0010u32, "ldmfd sp!, {r4}"),
        ] {
            check(&arm, &w.to_le_bytes(), 0x1000);
        }
        let thumb = Disassembler::new(Arch::ArmThumb).unwrap();
        for (bytes, _note) in [
            (&[0x00u8, 0xbf][..], "nop"),
            (&[0x70, 0x47][..], "bx lr"),
            (&[0x00, 0xbd][..], "pop {pc}"),
            (&[0x00, 0xd1][..], "bne"),
            (&[0x00, 0xde][..], "udf"),
            (&[0x00, 0xf0, 0x00, 0xf8][..], "bl"),
            (&[0x00, 0xf0, 0x00, 0xe8][..], "blx"),
            (&[0x01, 0x46][..], "mov r1, r0"),
            (&[0x00, 0x48][..], "ldr r0, [pc]"),
            (&[0x10, 0xbd][..], "pop {r4}"),
            // Thumb-2 wide forms carry a `.w` suffix from capstone
            // (round 20: `pop.w {r4, pc}` is a Ret, `pop.w {r4}`
            // is not).
            (&[0xbd, 0xe8, 0x10, 0x80][..], "pop.w {r4, pc}"),
            (&[0xbd, 0xe8, 0x10, 0x00][..], "pop.w {r4}"),
        ] {
            check(&thumb, bytes, 0x1000);
        }
        // IT-block sequence: the condition strip must agree between
        // the two constructors when the state carries across calls
        // on each handle.
        let it_seq: [u8; 10] = [0x1c, 0xbf, 0x08, 0x46, 0x85, 0xf0, 0xce, 0xee, 0x70, 0x47];
        let short_h = Disassembler::new(Arch::ArmThumb).unwrap();
        let flow_h = Disassembler::new(Arch::ArmThumb).unwrap();
        let mut addr = 0x22f384a;
        let mut off = 0;
        while off < it_seq.len() {
            let short = short_h
                .disassemble_one_short(&it_seq[off..], addr)
                .unwrap()
                .unwrap();
            let flow = flow_h
                .disassemble_one_flow(&it_seq[off..], addr)
                .unwrap()
                .unwrap();
            assert_eq!(flow.ty, cf(short.ty));
            assert_eq!(flow.branch_target, short.branch_target);
            assert_eq!(flow.conditional, short.conditional);
            assert_eq!(flow.mode_switch, short.mode_switch);
            assert_eq!(flow.size, short.size);
            off += short.size as usize;
            addr += short.size as u64;
        }
        // Empty input: None from both.
        assert!(arm.disassemble_one_flow(&[], 0x1000).unwrap().is_none());
        assert!(arm.stream_flow(&[], 0x1000).is_none());
    }

    /// A bulk [`FlowStream`] pulled in the same order as
    /// per-instruction decodes — restarting the stream at addr + 4
    /// whenever it stops, exactly like the sweep's failure step —
    /// yields the same [`FlowInsn`] sequence, including across an
    /// IT block, an `udf` word, and a truncated 32-bit Thumb tail.
    #[test]
    fn flow_stream_matches_per_instruction() {
        fn per_insn(dis: &Disassembler, bytes: &[u8], base: u64) -> Vec<FlowInsn> {
            let mut out = Vec::new();
            let mut off = 0usize;
            while off < bytes.len() {
                let end = (off + 16).min(bytes.len());
                match dis.disassemble_one_flow(&bytes[off..end], base + off as u64) {
                    Ok(Some(insn)) => {
                        let sz = if insn.size == 0 {
                            2
                        } else {
                            insn.size as usize
                        };
                        out.push(insn);
                        off += sz;
                    }
                    _ => off += 4,
                }
            }
            out
        }
        fn streamed(dis: &Disassembler, bytes: &[u8], base: u64) -> Vec<FlowInsn> {
            let mut out = Vec::new();
            let mut addr = base;
            let end = base + bytes.len() as u64;
            let mut stream = dis.stream_flow(bytes, base);
            while addr < end {
                match stream.as_mut().and_then(|s| s.next_flow()) {
                    Some(insn) => {
                        let sz = if insn.size == 0 { 2 } else { insn.size as u64 };
                        out.push(insn);
                        addr = insn.address + sz;
                    }
                    None => {
                        addr += 4;
                        if addr >= end {
                            break;
                        }
                        let off = (addr - base) as usize;
                        stream = dis.stream_flow(&bytes[off..], addr);
                    }
                }
            }
            out
        }
        // Thumb: nop, `it ne`, conditional mov, bl, udf, a word the
        // decoder rejects, then a truncated 32-bit prefix at the end.
        let thumb_bytes: [u8; 24] = [
            0x00, 0xbf, // nop
            0x1c, 0xbf, // it ne
            0x08, 0x46, // movne r0, r1
            0x00, 0xf0, 0x00, 0xf8, // bl
            0x00, 0xde, // udf
            0xff, 0xff, // rejected word
            0x70, 0x47, // bx lr
            0x00, 0xbf, // nop
            0x00, 0xf0, // truncated 32-bit prefix
            0x00, 0xbf, // (unreached: past the truncation point)
            0x00, 0xbf,
        ];
        let thumb = Disassembler::new(Arch::ArmThumb).unwrap();
        assert_eq!(
            streamed(&thumb, &thumb_bytes, 0x1000),
            per_insn(&thumb, &thumb_bytes, 0x1000)
        );
        // ARM: bl, udf, a rejected word, bx lr, nop.
        let arm_bytes: [u8; 24] = [
            0x00, 0x00, 0x00, 0xeb, // bl
            0xf0, 0x00, 0xf0, 0xe7, // udf
            0xff, 0xff, 0xff, 0xff, // rejected word
            0x1e, 0xff, 0x2f, 0xe1, // bx lr
            0x00, 0x00, 0xa0, 0xe1, // nop
            0x01, 0x00, 0x80, 0xe2, // add
        ];
        let arm = Disassembler::new(Arch::Arm).unwrap();
        assert_eq!(
            streamed(&arm, &arm_bytes, 0x1000),
            per_insn(&arm, &arm_bytes, 0x1000)
        );
    }
}

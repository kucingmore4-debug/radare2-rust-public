//! Lift a flat instruction list to IR blocks.
//!
//! Input is a small decoded-instruction record, so the lifter works the
//! same for any disassembler that can supply mnemonic + operands.

use crate::ir::{Arch, BinOp, Block, Expr, FunctionIr, Stmt, UnOp};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmInsn {
    pub addr: u64,
    pub mnemonic: String,
    /// Operands as written, e.g. `["rax", "rdi"]` or `["[rbp-0x10]", "0x5"]`.
    pub operands: Vec<String>,
}

impl AsmInsn {
    pub fn new(addr: u64, mnemonic: &str, operands: &[&str]) -> Self {
        Self {
            addr,
            mnemonic: mnemonic.to_string(),
            operands: operands.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpKind {
    Cmp,
    Test,
}

pub struct Lifter {
    arch: Arch,
    pending_cmp: Option<(Expr, Expr, CmpKind)>,
    /// Argument registers read before being written.
    params: Vec<String>,
    param_set: HashSet<String>,
    /// Argument registers written since the last call.
    call_args: Vec<String>,
    locals: Vec<String>,
    local_set: HashSet<String>,
    returns_value: bool,
}

impl Lifter {
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            pending_cmp: None,
            params: Vec::new(),
            param_set: HashSet::new(),
            call_args: Vec::new(),
            locals: Vec::new(),
            local_set: HashSet::new(),
            returns_value: false,
        }
    }

    /// Canonical variable name for a register.
    pub fn var_name(&self, reg: &str) -> String {
        let r = reg.trim().to_ascii_lowercase();
        match self.arch {
            Arch::X86_64 => match r.as_str() {
                "rdi" | "edi" | "di" | "dil" => "a".into(),
                "rsi" | "esi" | "si" | "sil" => "b".into(),
                "rdx" | "edx" | "dx" | "dl" => "c".into(),
                "rcx" | "ecx" | "cx" | "cl" => "d".into(),
                "r8" | "r8d" | "r8w" | "r8b" => "e".into(),
                "r9" | "r9d" | "r9w" | "r9b" => "f".into(),
                "rax" | "eax" | "ax" | "al" | "ah" => "result".into(),
                "rbp" | "ebp" => "frame".into(),
                "rsp" | "esp" => "stack".into(),
                _ => format!("v_{r}"),
            },
            Arch::Aarch64 => {
                if r == "sp" {
                    return "stack".into();
                }
                if r == "lr" || r == "x30" {
                    return "ret_addr".into();
                }
                if r == "xzr" || r == "wzr" {
                    return "zero".into();
                }
                if let Some(n) = r.strip_prefix('x').or_else(|| r.strip_prefix('w'))
                    && let Ok(i) = n.parse::<u32>()
                {
                    return match i {
                        0 => "a".into(),
                        1 => "b".into(),
                        2 => "c".into(),
                        3 => "d".into(),
                        _ => format!("v_x{i}"),
                    };
                }
                format!("v_{r}")
            }
        }
    }

    fn is_arg_reg(&self, reg: &str) -> bool {
        let r = reg.trim().to_ascii_lowercase();
        match self.arch {
            Arch::X86_64 => matches!(
                r.as_str(),
                "rdi"
                    | "edi"
                    | "di"
                    | "dil"
                    | "rsi"
                    | "esi"
                    | "si"
                    | "sil"
                    | "rdx"
                    | "edx"
                    | "dx"
                    | "dl"
                    | "rcx"
                    | "ecx"
                    | "cx"
                    | "cl"
                    | "r8"
                    | "r8d"
                    | "r8w"
                    | "r8b"
                    | "r9"
                    | "r9d"
                    | "r9w"
                    | "r9b"
            ),
            Arch::Aarch64 => {
                if let Some(n) = r.strip_prefix('x').or_else(|| r.strip_prefix('w')) {
                    matches!(n.parse::<u32>(), Ok(0..=7))
                } else {
                    false
                }
            }
        }
    }

    fn note_read(&mut self, e: &Expr) {
        if let Expr::Var(name) = e
            && (self.is_arg_reg(name) || matches!(name.as_str(), "a" | "b" | "c" | "d" | "e" | "f"))
        {
            // `name` here is already canonical; params track canonical names.
            if !self.param_set.contains(name) && !self.local_set.contains(name) {
                self.param_set.insert(name.clone());
                self.params.push(name.clone());
            }
        }
    }

    fn note_assign(&mut self, name: &str) {
        if name == "zero" || name == "stack" || name == "frame" {
            return;
        }
        if self.param_set.contains(name) {
            return;
        }
        if self.local_set.insert(name.to_string()) {
            self.locals.push(name.to_string());
        }
    }

    /// Parse an operand into an expression. `dst` marks whether the
    /// operand is written (affects parameter inference).
    fn operand(&mut self, op: &str, dst: bool) -> Expr {
        let op = op.trim();
        let op = op
            .strip_prefix("qword ptr ")
            .or_else(|| op.strip_prefix("dword ptr "))
            .or_else(|| op.strip_prefix("word ptr "))
            .or_else(|| op.strip_prefix("byte ptr "))
            .unwrap_or(op);
        if let Some(inner) = op.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return Expr::Mem(Box::new(self.addr_expr(inner)), 8);
        }
        if (op.starts_with("0x") || op.starts_with("0X"))
            && let Ok(v) = i64::from_str_radix(&op[2..], 16)
        {
            return Expr::Const(v);
        }
        if let Ok(v) = op.parse::<i64>() {
            return Expr::Const(v);
        }
        if op.starts_with('-') && op[1..].parse::<i64>().is_ok() {
            return Expr::Const(op.parse().unwrap());
        }
        // Register (possibly with a size suffix handled by var_name).
        let name = self.var_name(op);
        if dst {
            self.note_assign(&name);
        } else {
            self.note_read(&Expr::Var(name.clone()));
        }
        Expr::Var(name)
    }

    /// Parse `[base + off]` / `[base - off]` / `[base]` address expressions.
    fn addr_expr(&mut self, inner: &str) -> Expr {
        let inner = inner.trim();
        for sep in [" + ", " - ", "+", "-"] {
            if let Some((base, off)) = inner.split_once(sep) {
                let base_e = self.operand(base.trim(), false);
                let off_v: i64 = if let Some(hex) = off.trim().strip_prefix("0x") {
                    i64::from_str_radix(hex, 16).unwrap_or(0)
                } else {
                    off.trim().parse().unwrap_or(0)
                };
                let off_v = if sep.contains('-') { -off_v } else { off_v };
                if off_v == 0 {
                    return base_e;
                }
                return Expr::Bin(BinOp::Add, Box::new(base_e), Box::new(Expr::Const(off_v)))
                    .simplify();
            }
        }
        self.operand(inner, false)
    }

    fn parse_target(&self, op: &str) -> Option<u64> {
        let op = op.trim();
        if let Some(hex) = op.strip_prefix("0x").or_else(|| op.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else {
            op.parse().ok()
        }
    }

    fn binop_for(mnemonic: &str) -> Option<BinOp> {
        match mnemonic {
            "add" => Some(BinOp::Add),
            "sub" => Some(BinOp::Sub),
            "imul" | "mul" => Some(BinOp::Mul),
            "and" => Some(BinOp::And),
            "or" => Some(BinOp::Or),
            "xor" => Some(BinOp::Xor),
            "shl" | "sal" => Some(BinOp::Shl),
            "shr" => Some(BinOp::Shr),
            "sar" => Some(BinOp::Sar),
            _ => None,
        }
    }

    fn cond_for(&self, mnemonic: &str) -> Option<Expr> {
        let (a, b, kind) = self.pending_cmp.clone()?;
        let op = match mnemonic {
            "je" | "jz" => BinOp::Eq,
            "jne" | "jnz" => BinOp::Ne,
            "jl" | "jnge" | "jb" | "jnae" => {
                if kind == CmpKind::Test {
                    return None;
                }
                if matches!(mnemonic, "jb" | "jnae") {
                    BinOp::Ult
                } else {
                    BinOp::Lt
                }
            }
            "jge" | "jnl" | "jae" | "jnb" => {
                if kind == CmpKind::Test {
                    return None;
                }
                if matches!(mnemonic, "jae" | "jnb") {
                    BinOp::Uge
                } else {
                    BinOp::Ge
                }
            }
            "jle" | "jng" | "jbe" | "jna" => {
                if kind == CmpKind::Test {
                    return None;
                }
                if matches!(mnemonic, "jbe" | "jna") {
                    BinOp::Ule
                } else {
                    BinOp::Le
                }
            }
            "jg" | "jnle" | "ja" | "jnbe" => {
                if kind == CmpKind::Test {
                    return None;
                }
                if matches!(mnemonic, "ja" | "jnbe") {
                    BinOp::Ugt
                } else {
                    BinOp::Gt
                }
            }
            _ => return None,
        };
        if kind == CmpKind::Test {
            // `test x, x` + je/jne means x == 0 / x != 0.
            if a == b {
                return Some(Expr::Bin(op, Box::new(a), Box::new(Expr::Const(0))).simplify());
            }
            // `test x, y` + je means (x & y) == 0.
            let masked = Expr::Bin(BinOp::And, Box::new(a), Box::new(b)).simplify();
            return Some(Expr::Bin(op, Box::new(masked), Box::new(Expr::Const(0))).simplify());
        }
        Some(Expr::Bin(op, Box::new(a), Box::new(b)).simplify())
    }

    fn is_cond_jump(m: &str) -> bool {
        matches!(
            m,
            "je" | "jz"
                | "jne"
                | "jnz"
                | "jl"
                | "jge"
                | "jle"
                | "jg"
                | "ja"
                | "jb"
                | "jae"
                | "jbe"
                | "jnge"
                | "jnl"
                | "jng"
                | "jnle"
                | "jnae"
                | "jnb"
                | "jna"
                | "jnbe"
                | "b.eq"
                | "b.ne"
                | "b.lt"
                | "b.ge"
                | "b.le"
                | "b.gt"
                | "b.hi"
                | "b.lo"
                | "b.hs"
                | "b.ls"
                | "cbz"
                | "cbnz"
                | "tbz"
                | "tbnz"
        )
    }

    /// Lift one instruction into statements (excluding the terminator
    /// handling done by the caller for jumps).
    fn lift_one(&mut self, insn: &AsmInsn, next_addr: u64) -> Vec<Stmt> {
        let m = insn.mnemonic.to_ascii_lowercase();
        let m = m.as_str();
        let ops = &insn.operands;
        let get = |i: usize| ops.get(i).map(|s| s.as_str()).unwrap_or("");
        match m {
            "nop" => vec![],
            "mov" | "movabs" => {
                if ops.len() >= 2 {
                    let src = self.operand(get(1), false);
                    let dst = self.operand(get(0), true);
                    self.record_call_arg(get(0));
                    vec![Stmt::Assign { dst, src }]
                } else {
                    vec![]
                }
            }
            "movzx" | "movsx" => {
                if ops.len() >= 2 {
                    let src = self.operand(get(1), false);
                    let dst = self.operand(get(0), true);
                    vec![Stmt::Assign {
                        dst,
                        src: Expr::Cast(Box::new(src), 32, m == "movsx"),
                    }]
                } else {
                    vec![]
                }
            }
            "lea" => {
                if ops.len() >= 2 {
                    let dst = self.operand(get(0), true);
                    let inner = get(1).trim().trim_start_matches('[').trim_end_matches(']');
                    let addr = self.addr_expr(inner);
                    vec![Stmt::Assign { dst, src: addr }]
                } else {
                    vec![]
                }
            }
            "add" | "sub" | "imul" | "mul" | "and" | "or" | "xor" | "shl" | "sal" | "shr"
            | "sar" => {
                if ops.len() >= 2 {
                    let op = Self::binop_for(m).unwrap();
                    if ops.len() >= 3 {
                        // Three-operand form (AArch64): dst = src1 op src2.
                        // Read the sources before writing the destination
                        // so an arg register used as both is a parameter.
                        let lhs = self.operand(get(1), false);
                        let rhs = self.operand(get(2), false);
                        let dst = self.operand(get(0), true);
                        vec![Stmt::Assign {
                            dst,
                            src: Expr::Bin(op, Box::new(lhs), Box::new(rhs)).simplify(),
                        }]
                    } else {
                        let dst_e = self.operand(get(0), false);
                        let src = self.operand(get(1), false);
                        if let Expr::Var(name) = &dst_e {
                            self.note_assign(name);
                        }
                        let dst2 = dst_e.clone();
                        vec![Stmt::Assign {
                            dst: dst2,
                            src: Expr::Bin(op, Box::new(dst_e), Box::new(src)).simplify(),
                        }]
                    }
                } else {
                    vec![]
                }
            }
            "inc" => {
                let dst = self.operand(get(0), false);
                let d2 = dst.clone();
                vec![Stmt::Assign {
                    dst: d2,
                    src: Expr::Bin(BinOp::Add, Box::new(dst), Box::new(Expr::Const(1))).simplify(),
                }]
            }
            "dec" => {
                let dst = self.operand(get(0), false);
                let d2 = dst.clone();
                vec![Stmt::Assign {
                    dst: d2,
                    src: Expr::Bin(BinOp::Sub, Box::new(dst), Box::new(Expr::Const(1))).simplify(),
                }]
            }
            "neg" => {
                let dst = self.operand(get(0), false);
                let d2 = dst.clone();
                vec![Stmt::Assign {
                    dst: d2,
                    src: Expr::Un(UnOp::Neg, Box::new(dst)),
                }]
            }
            "not" => {
                let dst = self.operand(get(0), false);
                let d2 = dst.clone();
                vec![Stmt::Assign {
                    dst: d2,
                    src: Expr::Un(UnOp::Not, Box::new(dst)),
                }]
            }
            "cmp" | "test" => {
                if ops.len() >= 2 {
                    let a = self.operand(get(0), false);
                    let b = self.operand(get(1), false);
                    self.pending_cmp = Some((
                        a,
                        b,
                        if m == "cmp" {
                            CmpKind::Cmp
                        } else {
                            CmpKind::Test
                        },
                    ));
                }
                vec![]
            }
            "call" | "bl" => {
                let name = get(0).to_string();
                let args: Vec<Expr> = self
                    .call_args
                    .iter()
                    .map(|n| Expr::Var(n.clone()))
                    .collect();
                self.call_args.clear();
                let ret_reg = match self.arch {
                    Arch::X86_64 => "result".to_string(),
                    Arch::Aarch64 => "a".to_string(),
                };
                self.note_assign(&ret_reg);
                vec![Stmt::Call {
                    name,
                    args,
                    ret: Some(ret_reg),
                }]
            }
            "ret" => {
                // Return the return register when it holds a value:
                // x86-64 `rax` (canonical `result`) when assigned, or
                // AArch64 `x0` (canonical `a`) when assigned or when
                // it is a parameter read before any write. The old
                // check only looked for `result` in locals, so an
                // AArch64 function that writes `x0` (e.g. `add x0,
                // x1, x2; ret`) decompiled as `void`.
                let ret_var = match self.arch {
                    Arch::X86_64 => "result",
                    Arch::Aarch64 => "a",
                };
                let value = if self.local_set.contains(ret_var) || self.param_set.contains(ret_var)
                {
                    Some(Expr::Var(ret_var.to_string()))
                } else {
                    None
                };
                if value.is_some() {
                    self.returns_value = true;
                }
                vec![Stmt::Return(value)]
            }
            "push" | "pop" => vec![Stmt::Raw(format!("{m} {}", get(0)))],
            "jmp" | "b" => {
                if let Some(t) = self.parse_target(get(0)) {
                    vec![Stmt::Branch(t)]
                } else {
                    vec![Stmt::Raw(format!("{m} {}", get(0)))]
                }
            }
            _ if Self::is_cond_jump(m) => {
                // AArch64 cbz/cbnz/tbz/tbnz and b.cc handled here; the
                // caller splits blocks, so emit the terminator now.
                let target = self.parse_target(get(0)).unwrap_or(next_addr);
                let cond = if m == "cbz" || m == "cbnz" {
                    let v = self.operand(get(0), false);
                    // cbz reg, target: operand 0 is the register.
                    let _ = v;
                    let reg = self.operand(ops.first().map(|s| s.as_str()).unwrap_or(""), false);
                    Some(Expr::Bin(
                        if m == "cbz" { BinOp::Eq } else { BinOp::Ne },
                        Box::new(reg),
                        Box::new(Expr::Const(0)),
                    ))
                } else if m.starts_with("b.") {
                    // AArch64 condition from the pending cmp; fall back
                    // to the x86-style mnemonic mapping.
                    let mapped = match m {
                        "b.eq" => "je",
                        "b.ne" => "jne",
                        "b.lt" => "jl",
                        "b.ge" => "jge",
                        "b.le" => "jle",
                        "b.gt" => "jg",
                        "b.hi" => "ja",
                        "b.lo" => "jb",
                        "b.hs" => "jae",
                        "b.ls" => "jbe",
                        _ => "je",
                    };
                    self.cond_for(mapped)
                } else {
                    self.cond_for(m)
                };
                // cbz/cbnz target is operand 1.
                let target = if m == "cbz" || m == "cbnz" {
                    self.parse_target(get(1)).unwrap_or(next_addr)
                } else {
                    target
                };
                let cond = cond.unwrap_or(Expr::Var("flags".into()));
                self.pending_cmp = None;
                vec![Stmt::CondBranch {
                    cond,
                    then_target: target,
                    else_target: next_addr,
                }]
            }
            _ => vec![Stmt::Raw(format!("{m} {}", ops.join(", ")))],
        }
    }

    fn record_call_arg(&mut self, dst_op: &str) {
        let name = self.var_name(dst_op);
        if self.is_arg_reg(dst_op) && !self.call_args.contains(&name) {
            self.call_args.push(name);
        }
    }

    /// Lift a whole function.
    pub fn lift(mut self, name: &str, addr: u64, insns: &[AsmInsn]) -> FunctionIr {
        if insns.is_empty() {
            return FunctionIr {
                name: name.to_string(),
                addr,
                arch: self.arch,
                blocks: BTreeMap::new(),
                entry: addr,
                params: vec![],
                locals: vec![],
                returns_value: false,
            };
        }
        // Leaders: entry, jump targets, instructions after a terminator.
        let mut leaders = BTreeSet::new();
        leaders.insert(insns[0].addr);
        let addr_set: HashSet<u64> = insns.iter().map(|i| i.addr).collect();
        for (i, insn) in insns.iter().enumerate() {
            let m = insn.mnemonic.to_ascii_lowercase();
            let next = insns.get(i + 1).map(|n| n.addr);
            if Self::is_cond_jump(&m)
                || m == "jmp"
                || m == "b"
                || m == "ret"
                || m == "call"
                || m == "bl"
            {
                if let Some(t) = insn.operands.first().and_then(|o| self.parse_target(o))
                    && addr_set.contains(&t)
                {
                    leaders.insert(t);
                }
                if (m == "cbz" || m == "cbnz")
                    && let Some(t) = insn.operands.get(1).and_then(|o| self.parse_target(o))
                    && addr_set.contains(&t)
                {
                    leaders.insert(t);
                }
                if let Some(n) = next {
                    leaders.insert(n);
                }
            }
        }
        // Lift per block.
        let mut blocks: BTreeMap<u64, Block> = BTreeMap::new();
        let mut cur_addr = insns[0].addr;
        let mut cur_stmts: Vec<Stmt> = Vec::new();
        let mut pending: Option<(Expr, Expr, CmpKind)> = None;
        for (i, insn) in insns.iter().enumerate() {
            if leaders.contains(&insn.addr) && insn.addr != cur_addr && !cur_stmts.is_empty() {
                // Close previous block with fallthrough to this leader.
                let fall = insn.addr;
                if !cur_stmts.iter().any(|s| s.is_terminator()) {
                    // Patch a CondBranch else_target if needed (already set).
                }
                blocks.insert(
                    cur_addr,
                    Block {
                        addr: cur_addr,
                        stmts: std::mem::take(&mut cur_stmts),
                    },
                );
                let _ = fall;
                cur_addr = insn.addr;
            }
            if leaders.contains(&insn.addr) && cur_stmts.is_empty() {
                cur_addr = insn.addr;
            }
            // Restore pending cmp across block boundaries is not needed:
            // cmp + jcc are in the same block in practice.
            let next_addr = insns.get(i + 1).map(|n| n.addr).unwrap_or(insn.addr + 4);
            let saved = self.pending_cmp.take();
            self.pending_cmp = pending.take().or(saved);
            let stmts = self.lift_one(insn, next_addr);
            pending = self.pending_cmp.take();
            let is_term = stmts.iter().any(|s| s.is_terminator());
            // A conditional branch's else_target must point at the next
            // block, which is the next leader.
            let mut stmts = stmts;
            if let Some(Stmt::CondBranch { else_target, .. }) = stmts.last_mut()
                && *else_target == next_addr
                && !leaders.contains(&next_addr)
                && insns.get(i + 1).is_some()
            {
                *else_target = next_addr;
            }
            cur_stmts.extend(stmts);
            if is_term {
                blocks.insert(
                    cur_addr,
                    Block {
                        addr: cur_addr,
                        stmts: std::mem::take(&mut cur_stmts),
                    },
                );
                if let Some(n) = insns.get(i + 1) {
                    cur_addr = n.addr;
                }
            }
        }
        if !cur_stmts.is_empty() {
            blocks.insert(
                cur_addr,
                Block {
                    addr: cur_addr,
                    stmts: cur_stmts,
                },
            );
        }
        // Fix CondBranch else_targets that point at a non-leader address:
        // they should fall through to the next block in address order.
        let addrs: Vec<u64> = blocks.keys().copied().collect();
        for (idx, a) in addrs.iter().enumerate() {
            let else_target = blocks.get(a).and_then(|b| match b.stmts.last() {
                Some(Stmt::CondBranch { else_target, .. }) => Some(*else_target),
                _ => None,
            });
            if let Some(else_target) = else_target
                && !blocks.contains_key(&else_target)
                && let Some(n) = addrs.get(idx + 1)
                && let Some(block) = blocks.get_mut(a)
                && let Some(Stmt::CondBranch {
                    else_target: et, ..
                }) = block.stmts.last_mut()
            {
                *et = *n;
            }
        }
        // Params are arg regs read before assignment; drop any that were
        // only ever written (call setup) — keep reads only.
        let params = self.params.clone();
        let mut locals: Vec<String> = self.locals.clone();
        locals.retain(|l| !params.contains(l));
        FunctionIr {
            name: name.to_string(),
            addr,
            arch: self.arch,
            blocks,
            entry: insns[0].addr,
            params,
            locals,
            returns_value: self.returns_value,
        }
    }
}

/// Convenience: lift a function in one call.
pub fn lift_function(name: &str, addr: u64, arch: Arch, insns: &[AsmInsn]) -> FunctionIr {
    Lifter::new(arch).lift(name, addr, insns)
}

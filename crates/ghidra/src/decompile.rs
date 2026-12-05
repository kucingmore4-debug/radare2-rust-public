//! Structured pseudocode from lifted IR: if/else, loops, calls, returns.

use crate::ir::{BinOp, Expr, FunctionIr, Stmt};
use std::collections::{HashMap, HashSet};

/// Result of decompiling one function.
#[derive(Debug, Clone)]
pub struct Decompiled {
    pub name: String,
    pub addr: u64,
    pub pseudocode: String,
    pub ir: FunctionIr,
}

pub fn decompile(ir: &FunctionIr) -> Decompiled {
    let ir = copy_propagate(ir);
    let mut r = Renderer::new(&ir);
    let pseudocode = r.render();
    Decompiled {
        name: ir.name.clone(),
        addr: ir.addr,
        pseudocode,
        ir: ir.clone(),
    }
}

/// Substitute `var` with `repl` inside an expression.
fn subst_expr(e: &Expr, var: &str, repl: &Expr) -> Expr {
    match e {
        Expr::Var(n) if n == var => repl.clone(),
        Expr::Var(_) | Expr::Const(_) => e.clone(),
        Expr::Mem(a, s) => Expr::Mem(Box::new(subst_expr(a, var, repl)), *s),
        Expr::Bin(op, a, b) => Expr::Bin(
            *op,
            Box::new(subst_expr(a, var, repl)),
            Box::new(subst_expr(b, var, repl)),
        ),
        Expr::Un(op, a) => Expr::Un(*op, Box::new(subst_expr(a, var, repl))),
        Expr::Call(n, args) => Expr::Call(
            n.clone(),
            args.iter().map(|a| subst_expr(a, var, repl)).collect(),
        ),
        Expr::Cast(a, bits, signed) => {
            Expr::Cast(Box::new(subst_expr(a, var, repl)), *bits, *signed)
        }
    }
}

fn expr_uses(e: &Expr, var: &str) -> bool {
    match e {
        Expr::Var(n) => n == var,
        Expr::Const(_) => false,
        Expr::Mem(a, _) => expr_uses(a, var),
        Expr::Bin(_, a, b) => expr_uses(a, var) || expr_uses(b, var),
        Expr::Un(_, a) => expr_uses(a, var),
        Expr::Call(_, args) => args.iter().any(|a| expr_uses(a, var)),
        Expr::Cast(a, _, _) => expr_uses(a, var),
    }
}

fn stmt_vars(s: &Stmt) -> Vec<String> {
    fn expr_vars(e: &Expr, out: &mut Vec<String>) {
        match e {
            Expr::Var(n) => out.push(n.clone()),
            Expr::Const(_) => {}
            Expr::Mem(a, _) => expr_vars(a, out),
            Expr::Bin(_, a, b) => {
                expr_vars(a, out);
                expr_vars(b, out);
            }
            Expr::Un(_, a) => expr_vars(a, out),
            Expr::Call(_, args) => args.iter().for_each(|a| expr_vars(a, out)),
            Expr::Cast(a, _, _) => expr_vars(a, out),
        }
    }
    let mut out = Vec::new();
    match s {
        Stmt::Assign { src, .. } => expr_vars(src, &mut out),
        Stmt::Store { addr, value } => {
            expr_vars(addr, &mut out);
            expr_vars(value, &mut out);
        }
        Stmt::Call { args, .. } => args.iter().for_each(|a| expr_vars(a, &mut out)),
        Stmt::Return(Some(e)) => expr_vars(e, &mut out),
        Stmt::CondBranch { cond, .. } => expr_vars(cond, &mut out),
        _ => {}
    }
    out
}

fn stmt_uses(s: &Stmt, var: &str) -> bool {
    match s {
        Stmt::Assign { dst, src } => expr_uses(dst, var) || expr_uses(src, var),
        Stmt::Store { addr, value } => expr_uses(addr, var) || expr_uses(value, var),
        Stmt::Call { args, .. } => args.iter().any(|a| expr_uses(a, var)),
        Stmt::Return(Some(e)) => expr_uses(e, var),
        Stmt::CondBranch { cond, .. } => expr_uses(cond, var),
        _ => false,
    }
}

fn stmt_defines(s: &Stmt, var: &str) -> bool {
    match s {
        Stmt::Assign {
            dst: Expr::Var(n), ..
        } => n == var,
        Stmt::Call { ret: Some(r), .. } => r == var,
        _ => false,
    }
}

/// Copy propagation within each block: `x = e; <use of x>` becomes
/// `<use of e>`, and the copy is dropped when nothing later in the
/// block reads `x` before redefining it.
fn copy_propagate(ir: &FunctionIr) -> FunctionIr {
    // Blocks (other than the current one) that read each variable,
    // used to decide whether a copy can be dropped safely.
    let mut used_elsewhere: std::collections::HashMap<String, std::collections::HashSet<u64>> =
        std::collections::HashMap::new();
    for (addr, block) in &ir.blocks {
        for s in &block.stmts {
            for v in stmt_vars(s) {
                used_elsewhere.entry(v).or_default().insert(*addr);
            }
        }
    }
    let mut out = ir.clone();
    let addrs: Vec<u64> = out.blocks.keys().copied().collect();
    for addr in addrs {
        let Some(block) = out.blocks.get_mut(&addr) else {
            continue;
        };
        let mut i = 0;
        while i + 1 < block.stmts.len() {
            let (var, repl) = match &block.stmts[i] {
                Stmt::Assign {
                    dst: Expr::Var(n),
                    src,
                } => (n.clone(), src.clone()),
                _ => {
                    i += 1;
                    continue;
                }
            };
            // Only propagate into an assignment, a call, or a return.
            // (Propagating into a branch condition and dropping the
            // definition would lose loop-carried updates.)
            let next = &block.stmts[i + 1];
            let uses = match next {
                Stmt::Assign { src, .. } => expr_uses(src, &var),
                Stmt::Call { args, .. } => args.iter().any(|a| expr_uses(a, &var)),
                Stmt::Return(Some(e)) => expr_uses(e, &var),
                _ => false,
            };
            if !uses {
                i += 1;
                continue;
            }
            // Substitute in the next statement.
            match &mut block.stmts[i + 1] {
                Stmt::Assign { src, .. } => *src = subst_expr(src, &var, &repl).simplify(),
                Stmt::Call { args, .. } => {
                    for a in args.iter_mut() {
                        *a = subst_expr(a, &var, &repl).simplify();
                    }
                }
                Stmt::Return(Some(e)) => *e = subst_expr(e, &var, &repl).simplify(),
                _ => {}
            }
            // Drop the copy when the next statement redefines the
            // variable, or when nothing else in the function reads it
            // before redefining it.
            let redefined = stmt_defines(&block.stmts[i + 1], &var);
            let mut later_use = false;
            if !redefined {
                for s in &block.stmts[i + 2..] {
                    if stmt_uses(s, &var) {
                        later_use = true;
                        break;
                    }
                    if stmt_defines(s, &var) {
                        break;
                    }
                }
                if !later_use && let Some(blocks) = used_elsewhere.get(&var) {
                    later_use = blocks.iter().any(|a| *a != addr);
                }
            }
            if redefined || !later_use {
                block.stmts.remove(i);
                // Do not advance: the substituted statement may itself
                // be a copy feeding the next one.
            } else {
                i += 1;
            }
        }
    }
    // Recompute locals from the propagated blocks.
    let mut locals: Vec<String> = Vec::new();
    for block in out.blocks.values() {
        for s in &block.stmts {
            let name = match s {
                Stmt::Assign {
                    dst: Expr::Var(n), ..
                } => Some(n.clone()),
                Stmt::Call { ret: Some(r), .. } => Some(r.clone()),
                _ => None,
            };
            if let Some(n) = name
                && !out.params.contains(&n)
                && !locals.contains(&n)
            {
                locals.push(n);
            }
        }
    }
    out.locals = locals;
    out
}

struct Renderer<'a> {
    ir: &'a FunctionIr,
    out: String,
    indent: usize,
    /// Blocks already emitted.
    emitted: HashSet<u64>,
}

impl<'a> Renderer<'a> {
    fn new(ir: &'a FunctionIr) -> Self {
        Self {
            ir,
            out: String::new(),
            indent: 0,
            emitted: HashSet::new(),
        }
    }

    fn render(&mut self) -> String {
        let ret_ty = if self.ir.returns_value {
            "int64_t"
        } else {
            "void"
        };
        let params = self
            .ir
            .params
            .iter()
            .map(|p| format!("int64_t {p}"))
            .collect::<Vec<_>>()
            .join(", ");
        self.line(&format!("{ret_ty} {}({params}) {{", self.ir.name));
        self.indent += 1;
        for local in &self.ir.locals {
            self.line(&format!("int64_t {local};"));
        }
        if !self.ir.locals.is_empty() {
            // Keep a blank line between declarations and body when there
            // is a body to show.
            if !self.ir.blocks.is_empty() {
                self.out.push('\n');
            }
        }
        self.render_range(self.ir.entry, None);
        self.indent -= 1;
        self.line("}");
        self.out.clone()
    }

    fn line(&mut self, s: &str) {
        if s.is_empty() {
            self.out.push('\n');
            return;
        }
        self.out.push_str(&"    ".repeat(self.indent));
        self.out.push_str(s);
        self.out.push('\n');
    }

    fn reachable_from(&self, start: u64) -> HashSet<u64> {
        let mut seen = HashSet::new();
        let mut stack = vec![start];
        while let Some(a) = stack.pop() {
            if !seen.insert(a) || !self.ir.blocks.contains_key(&a) {
                continue;
            }
            if let Some(b) = self.ir.blocks.get(&a) {
                for s in b.successors() {
                    stack.push(s);
                }
                // A block with no terminator falls through to the
                // next block in address order (the lifter splits
                // blocks at leaders, so fall-through is its only
                // way out). Without this edge the if/else join is
                // missed whenever one side is a fall-through block:
                // the join block is then rendered inside the first
                // side instead of after the whole `if`.
                if !b.stmts.last().map(|s| s.is_terminator()).unwrap_or(false)
                    && let Some(n) = self.next_block(a)
                {
                    stack.push(n);
                }
            }
        }
        seen
    }

    /// First block reachable from both `a` and `b` (the join), if any.
    fn join_of(&self, a: u64, b: u64) -> Option<u64> {
        let ra = self.reachable_from(a);
        let rb = self.reachable_from(b);
        let mut common: Vec<u64> = ra.intersection(&rb).copied().collect();
        common.sort_unstable();
        common.into_iter().find(|c| *c != a && *c != b)
    }

    /// Does any block reachable from `start` (within `limit` steps of
    /// following successors) branch back to `header`?
    fn branches_back(&self, start: u64, header: u64) -> bool {
        let reach = self.reachable_from(start);
        reach.iter().any(|&a| {
            self.ir
                .blocks
                .get(&a)
                .map(|b| b.successors().contains(&header))
                .unwrap_or(false)
        })
    }

    fn next_block(&self, addr: u64) -> Option<u64> {
        self.ir.blocks.keys().filter(|&&a| a > addr).min().copied()
    }

    /// Render blocks from `start` until `stop` (exclusive) or function end.
    fn render_range(&mut self, start: u64, stop: Option<u64>) {
        let mut cur = start;
        loop {
            if Some(cur) == stop {
                return;
            }
            if self.emitted.contains(&cur) {
                // Already rendered elsewhere (e.g. a join reached twice):
                // the structured form has covered it.
                return;
            }
            let Some(block) = self.ir.blocks.get(&cur).cloned() else {
                return;
            };
            self.emitted.insert(cur);
            let term = block.stmts.last().cloned();
            match term {
                Some(Stmt::Return(v)) => {
                    self.emit_stmts(&block.stmts[..block.stmts.len() - 1]);
                    match v {
                        Some(e) => self.line(&format!("return {};", strip_parens(&e.to_string()))),
                        None => self.line("return;"),
                    }
                    return;
                }
                Some(Stmt::CondBranch {
                    cond,
                    then_target,
                    else_target,
                }) => {
                    let body = &block.stmts[..block.stmts.len() - 1];
                    if then_target < cur || else_target < cur {
                        // Back-edge loop: `while (cond) { <body of this block> }`.
                        let cond_s = strip_parens(&cond.to_string());
                        if then_target == cur {
                            // The loop body is this block's own statements.
                            self.line(&format!("while ({cond_s}) {{"));
                            self.indent += 1;
                            self.emit_stmts(body);
                            self.indent -= 1;
                            self.line("}");
                            cur = else_target;
                            continue;
                        }
                        // Back edge to an earlier header: body is the
                        // range [target, cur), this block's stmts close it.
                        self.line(&format!("while ({cond_s}) {{"));
                        self.indent += 1;
                        self.render_range(then_target, Some(cur));
                        self.emit_stmts(body);
                        self.indent -= 1;
                        self.line("}");
                        cur = else_target;
                        continue;
                    }
                    // Header-style loop: one successor leads back here.
                    if self.branches_back(then_target, cur) || self.branches_back(else_target, cur)
                    {
                        let (body_start, exit_target, negate) =
                            if self.branches_back(then_target, cur) {
                                (then_target, else_target, false)
                            } else {
                                (else_target, then_target, true)
                            };
                        let cond_s = if negate {
                            format!("!({})", strip_parens(&cond.to_string()))
                        } else {
                            strip_parens(&cond.to_string())
                        };
                        self.emit_stmts(body);
                        self.line(&format!("while ({cond_s}) {{"));
                        self.indent += 1;
                        self.render_range(body_start, Some(cur));
                        self.indent -= 1;
                        self.line("}");
                        cur = exit_target;
                        continue;
                    }
                    // Plain if/else.
                    let join = self.join_of(then_target, else_target);
                    self.emit_stmts(body);
                    let cond_s = strip_parens(&cond.to_string());
                    self.line(&format!("if ({cond_s}) {{"));
                    self.indent += 1;
                    self.render_range(then_target, join);
                    self.indent -= 1;
                    if join.is_some() || self.ir.blocks.contains_key(&else_target) {
                        // Only print an else when the else side has code.
                        let else_has_code = self
                            .ir
                            .blocks
                            .get(&else_target)
                            .map(|b| !b.stmts.is_empty())
                            .unwrap_or(false);
                        if else_has_code {
                            self.line("} else {");
                            self.indent += 1;
                            self.render_range(else_target, join);
                            self.indent -= 1;
                            self.line("}");
                        } else {
                            self.line("}");
                        }
                    } else {
                        self.line("}");
                    }
                    match join {
                        Some(j) => {
                            cur = j;
                            continue;
                        }
                        None => return,
                    }
                }
                Some(Stmt::Branch(target)) => {
                    let body = &block.stmts[..block.stmts.len() - 1];
                    if target < cur {
                        // Unconditional back edge: a do/while-style loop
                        // whose condition lives in the header.
                        self.emit_stmts(body);
                        cur = target;
                        if self.emitted.contains(&cur) {
                            return;
                        }
                        continue;
                    }
                    self.emit_stmts(body);
                    if Some(target) == stop {
                        return;
                    }
                    if self.emitted.contains(&target) {
                        return;
                    }
                    cur = target;
                    continue;
                }
                _ => {
                    self.emit_stmts(&block.stmts);
                    match self.next_block(cur) {
                        Some(n) if Some(n) != stop => {
                            cur = n;
                            continue;
                        }
                        _ => return,
                    }
                }
            }
        }
    }

    fn emit_stmts(&mut self, stmts: &[Stmt]) {
        for s in stmts {
            match s {
                Stmt::Assign { dst, src } => {
                    let src_s = strip_parens(&src.clone().simplify().to_string());
                    self.line(&format!("{dst} = {src_s};"));
                }
                Stmt::Store { addr, value } => {
                    self.line(&format!(
                        "*({}) = {};",
                        strip_parens(&addr.to_string()),
                        value
                    ));
                }
                Stmt::Call { name, args, ret } => {
                    let args_s = args
                        .iter()
                        .map(|a| strip_parens(&a.to_string()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    match ret {
                        Some(r) => self.line(&format!("{r} = {name}({args_s});")),
                        None => self.line(&format!("{name}({args_s});")),
                    }
                }
                Stmt::Return(v) => match v {
                    Some(e) => self.line(&format!("return {};", strip_parens(&e.to_string()))),
                    None => self.line("return;"),
                },
                Stmt::Branch(t) => self.line(&format!("goto 0x{t:x};")),
                Stmt::CondBranch { .. } => {}
                Stmt::Raw(text) => self.line(&format!("{text};")),
            }
        }
    }
}

/// Drop one layer of redundant parentheses around a whole expression.
fn strip_parens(s: &str) -> String {
    let mut s = s.trim().to_string();
    while s.len() >= 2 && s.starts_with('(') && s.ends_with(')') {
        // Only strip when the outer parens match each other.
        let mut depth = 0;
        let mut matched = true;
        for (i, c) in s.chars().enumerate() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && i != s.len() - 1 {
                        matched = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if matched && depth == 0 {
            s = s[1..s.len() - 1].trim().to_string();
        } else {
            break;
        }
    }
    s
}

/// Negate a simple comparison (used for header-style loops).
#[allow(dead_code)]
fn negate_cond(e: &Expr) -> Expr {
    match e {
        Expr::Bin(op, a, b) => {
            let flipped = match op {
                BinOp::Eq => BinOp::Ne,
                BinOp::Ne => BinOp::Eq,
                BinOp::Lt => BinOp::Ge,
                BinOp::Le => BinOp::Gt,
                BinOp::Gt => BinOp::Le,
                BinOp::Ge => BinOp::Lt,
                BinOp::Ult => BinOp::Uge,
                BinOp::Ule => BinOp::Ugt,
                BinOp::Ugt => BinOp::Ule,
                BinOp::Uge => BinOp::Ult,
                _ => return Expr::Un(crate::ir::UnOp::Not, Box::new(e.clone())),
            };
            Expr::Bin(flipped, a.clone(), b.clone())
        }
        other => Expr::Un(crate::ir::UnOp::Not, Box::new(other.clone())),
    }
}

/// A short human-readable summary of what the decompiler did.
pub fn summarize(ir: &FunctionIr) -> HashMap<String, usize> {
    let mut m = HashMap::new();
    m.insert("blocks".into(), ir.blocks.len());
    m.insert(
        "stmts".into(),
        ir.blocks.values().map(|b| b.stmts.len()).sum(),
    );
    m.insert("params".into(), ir.params.len());
    m.insert("locals".into(), ir.locals.len());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Arch;
    use crate::lifter::{AsmInsn, lift_function};

    fn x86_add() -> FunctionIr {
        lift_function(
            "add2",
            0x1000,
            Arch::X86_64,
            &[
                AsmInsn::new(0x1000, "mov", &["rax", "rdi"]),
                AsmInsn::new(0x1003, "add", &["rax", "rsi"]),
                AsmInsn::new(0x1006, "ret", &[]),
            ],
        )
    }

    #[test]
    fn decompile_add_x86() {
        let ir = x86_add();
        let d = decompile(&ir);
        assert!(
            d.pseudocode.contains("int64_t add2(int64_t a, int64_t b)"),
            "{}",
            d.pseudocode
        );
        assert!(d.pseudocode.contains("return a + b;"), "{}", d.pseudocode);
    }

    #[test]
    fn decompile_if_else_x86() {
        let ir = lift_function(
            "pick",
            0x1000,
            Arch::X86_64,
            &[
                AsmInsn::new(0x1000, "cmp", &["edi", "0"]),
                AsmInsn::new(0x1004, "jle", &["0x1010"]),
                AsmInsn::new(0x1008, "mov", &["eax", "1"]),
                AsmInsn::new(0x100c, "jmp", &["0x1016"]),
                AsmInsn::new(0x1010, "mov", &["eax", "2"]),
                AsmInsn::new(0x1016, "ret", &[]),
            ],
        );
        let d = decompile(&ir);
        // Exact output: the join block (`ret`) must render after the
        // whole if/else, not inside the then-branch (round 23: the
        // join was missed when the then side is a fall-through block,
        // and the old substring assertions passed anyway).
        assert_eq!(
            d.pseudocode,
            "int64_t pick(int64_t a) {\n    int64_t result;\n\n    if (a <= 0) {\n        result = 2;\n    } else {\n        result = 1;\n    }\n    return result;\n}\n",
            "{}",
            d.pseudocode
        );
    }

    #[test]
    fn decompile_loop_x86() {
        let ir = lift_function(
            "count10",
            0x1000,
            Arch::X86_64,
            &[
                AsmInsn::new(0x1000, "mov", &["eax", "0"]),
                AsmInsn::new(0x1004, "add", &["eax", "1"]),
                AsmInsn::new(0x1008, "cmp", &["eax", "10"]),
                AsmInsn::new(0x100c, "jl", &["0x1004"]),
                AsmInsn::new(0x1010, "ret", &[]),
            ],
        );
        let d = decompile(&ir);
        assert!(
            d.pseudocode.contains("while (result < 10)"),
            "{}",
            d.pseudocode
        );
        assert!(
            d.pseudocode.contains("result = result + 1;"),
            "{}",
            d.pseudocode
        );
    }

    #[test]
    fn decompile_add_aarch64() {
        let ir = lift_function(
            "add2",
            0x1000,
            Arch::Aarch64,
            &[
                AsmInsn::new(0x1000, "add", &["x0", "x0", "x1"]),
                AsmInsn::new(0x1004, "ret", &[]),
            ],
        );
        let d = decompile(&ir);
        assert!(
            d.pseudocode.contains("int64_t add2(int64_t a, int64_t b)"),
            "{}",
            d.pseudocode
        );
        assert!(d.pseudocode.contains("return a + b;"), "{}", d.pseudocode);
    }

    #[test]
    fn decompile_add_aarch64_distinct_regs_returns_value() {
        // Round 23: `add x0, x1, x2; ret` writes x0 without ever
        // reading it, so the old `ret` check (which only looked for
        // `result` in locals) decompiled it as `void`.
        let ir = lift_function(
            "add2",
            0x1000,
            Arch::Aarch64,
            &[
                AsmInsn::new(0x1000, "add", &["x0", "x1", "x2"]),
                AsmInsn::new(0x1004, "ret", &[]),
            ],
        );
        let d = decompile(&ir);
        assert!(
            d.pseudocode.contains("int64_t add2(int64_t b, int64_t c)"),
            "{}",
            d.pseudocode
        );
        assert!(d.pseudocode.contains("return b + c;"), "{}", d.pseudocode);
    }

    #[test]
    fn decompile_call() {
        let ir = lift_function(
            "caller",
            0x1000,
            Arch::X86_64,
            &[
                AsmInsn::new(0x1000, "mov", &["rdi", "rsi"]),
                AsmInsn::new(0x1004, "call", &["0x2000"]),
                AsmInsn::new(0x1009, "ret", &[]),
            ],
        );
        let d = decompile(&ir);
        assert!(d.pseudocode.contains("0x2000(b)"), "{}", d.pseudocode);
    }
}

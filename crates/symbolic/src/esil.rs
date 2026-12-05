//! Symbolic ESIL emulation and path exploration.
//!
//! ESIL is a stack-based intermediate language: operands are pushed,
//! operators pop their inputs and push a result, `=` stores the top
//! of the stack into a register or memory address. This module runs
//! ESIL with symbolic values, collects path constraints at
//! conditional branches, and reports the reachable paths.

use crate::expr::{CmpOp, Cond, SymExpr};
use crate::solver::{SolveOutcome, Solver};
use std::collections::HashMap;

/// Symbolic machine state.
#[derive(Debug, Clone)]
pub struct SymbolicState {
    pub regs: HashMap<String, SymExpr>,
    /// Concrete address -> symbolic byte/value.
    pub mem: HashMap<u64, SymExpr>,
    pub constraints: Vec<Cond>,
    /// Program counter (instruction index in the caller's list).
    pub pc: usize,
    /// Steps taken; guards against runaway loops.
    pub steps: usize,
}

impl SymbolicState {
    pub fn new() -> Self {
        Self {
            regs: HashMap::new(),
            mem: HashMap::new(),
            constraints: Vec::new(),
            pc: 0,
            steps: 0,
        }
    }

    pub fn with_symbolic_reg(mut self, name: &str) -> Self {
        self.regs.insert(name.to_string(), SymExpr::var(name));
        self
    }

    pub fn reg(&self, name: &str) -> SymExpr {
        self.regs
            .get(name)
            .cloned()
            .unwrap_or_else(|| SymExpr::var(name))
    }

    pub fn set_reg(&mut self, name: &str, v: SymExpr) {
        self.regs.insert(name.to_string(), v.simplify());
    }

    pub fn read_mem(&self, addr: u64) -> SymExpr {
        self.mem
            .get(&addr)
            .cloned()
            .unwrap_or_else(|| SymExpr::var(&format!("mem_{addr:#x}")))
    }

    pub fn write_mem(&mut self, addr: u64, v: SymExpr) {
        self.mem.insert(addr, v.simplify());
    }

    pub fn add_constraint(&mut self, c: Cond) {
        if c != Cond::True {
            self.constraints.push(c);
        }
    }

    /// Try to find concrete inputs satisfying this state's constraints.
    pub fn solve(&self) -> SolveOutcome {
        Solver::new().solve_outcome(&self.constraints)
    }

    pub fn is_reachable(&self) -> bool {
        !matches!(self.solve(), SolveOutcome::Unsat)
    }
}

impl Default for SymbolicState {
    fn default() -> Self {
        Self::new()
    }
}

/// One ESIL program step result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Continue at the next instruction.
    Next,
    /// Branch taken / not taken; the caller decides which path to follow.
    Branch { target: usize, taken: bool },
    /// Execution halted (`BREAK`, return, ...).
    Halt,
}

/// Errors from ESIL evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EsilError {
    StackUnderflow(String),
    UnknownOp(String),
    BadNumber(String),
}

impl std::fmt::Display for EsilError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StackUnderflow(op) => write!(f, "stack underflow at {op}"),
            Self::UnknownOp(op) => write!(f, "unknown ESIL op {op}"),
            Self::BadNumber(n) => write!(f, "bad number {n}"),
        }
    }
}

impl std::error::Error for EsilError {}

/// Evaluate one ESIL string against a state. The string is a comma
/// separated token list, e.g. `1,rax,+=` or `rax,rbx,==,$z,?{,5,pc,=,}`.
pub struct EsilEmulator {
    pub max_steps: usize,
}

impl EsilEmulator {
    pub fn new() -> Self {
        Self { max_steps: 10_000 }
    }

    /// Run one ESIL expression (one instruction's worth).
    pub fn step(&self, state: &mut SymbolicState, esil: &str) -> Result<StepOutcome, EsilError> {
        let tokens: Vec<&str> = esil
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        let mut stack: Vec<SymExpr> = Vec::new();
        let mut i = 0;
        state.steps += 1;
        while i < tokens.len() {
            let tok = tokens[i];
            match tok {
                // Binary arithmetic / logic.
                "+" | "-" | "*" | "&" | "|" | "^" | "<<" | ">>" | "==" | "<" | ">" | "<="
                | ">=" | "!=" => {
                    let b = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let a = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    stack.push(apply_bin(tok, a, b));
                }
                "!" => {
                    let a = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    stack.push(SymExpr::Not(Box::new(a)).simplify());
                }
                "=" => {
                    let dst = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let val = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    self.assign(state, dst, val)?;
                }
                "+=" | "-=" | "*=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => {
                    let dst = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let val = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let cur = self.read_dst(state, &dst);
                    let op = &tok[..tok.len() - 1];
                    self.assign(state, dst, apply_bin(op, cur, val))?;
                }
                "++" => {
                    let dst = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let cur = self.read_dst(state, &dst);
                    let one = SymExpr::cst(1);
                    self.assign(
                        state,
                        dst,
                        SymExpr::Add(Box::new(cur), Box::new(one)).simplify(),
                    )?;
                }
                "--" => {
                    let dst = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let cur = self.read_dst(state, &dst);
                    let one = SymExpr::cst(1);
                    self.assign(
                        state,
                        dst,
                        SymExpr::Sub(Box::new(cur), Box::new(one)).simplify(),
                    )?;
                }
                "?{" => {
                    // Conditional block: `cond,?{,body,}` — the condition
                    // is the value on top of the stack.
                    let cond_v = stack
                        .pop()
                        .ok_or_else(|| EsilError::StackUnderflow(tok.into()))?;
                    let mut depth = 1;
                    let mut j = i + 1;
                    let mut body: Vec<&str> = Vec::new();
                    while j < tokens.len() {
                        match tokens[j] {
                            "?{" => depth += 1,
                            "}" => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        if depth > 0 {
                            body.push(tokens[j]);
                        }
                        j += 1;
                    }
                    if j >= tokens.len() {
                        return Err(EsilError::UnknownOp("unbalanced ?{".into()));
                    }
                    let taken = cond_v.is_const().map(|v| v != 0);
                    match taken {
                        Some(true) => {
                            let sub = body.join(",");
                            let outcome = self.step(state, &sub)?;
                            if outcome != StepOutcome::Next {
                                return Ok(outcome);
                            }
                        }
                        Some(false) => {}
                        None => {
                            // Symbolic condition: record the constraint
                            // for the taken path and skip the body here;
                            // callers use `fork` for the other path.
                            state.add_constraint(Cond::Ne(cond_v, SymExpr::cst(0)));
                        }
                    }
                    i = j; // skip past `}`
                }
                "}" => {}
                "BREAK" | "TODO" => return Ok(StepOutcome::Halt),
                _ => {
                    stack.push(self.operand(state, tok)?);
                }
            }
            i += 1;
        }
        Ok(StepOutcome::Next)
    }

    fn operand(&self, state: &SymbolicState, tok: &str) -> Result<SymExpr, EsilError> {
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            let v = u64::from_str_radix(hex, 16).map_err(|_| EsilError::BadNumber(tok.into()))?;
            return Ok(SymExpr::cst(v));
        }
        if let Ok(v) = tok.parse::<i64>() {
            return Ok(SymExpr::cst(v as u64));
        }
        if tok.starts_with('[') && tok.ends_with(']') {
            // `[addr]` memory read; addr is a register or number.
            let inner = &tok[1..tok.len() - 1];
            let addr_e = self.operand(state, inner)?;
            if let Some(a) = addr_e.is_const() {
                return Ok(state.read_mem(a));
            }
            return Ok(SymExpr::var(&format!("mem[{inner}]")));
        }
        Ok(state.reg(tok))
    }

    fn read_dst(&self, state: &SymbolicState, dst: &SymExpr) -> SymExpr {
        match dst {
            SymExpr::Var(n, _) => state.reg(n),
            _ => SymExpr::cst(0),
        }
    }

    fn assign(
        &self,
        state: &mut SymbolicState,
        dst: SymExpr,
        val: SymExpr,
    ) -> Result<(), EsilError> {
        match dst {
            SymExpr::Var(n, _) => {
                state.set_reg(&n, val);
                Ok(())
            }
            _ => Err(EsilError::UnknownOp(format!("cannot assign to {dst}"))),
        }
    }
}

impl Default for EsilEmulator {
    fn default() -> Self {
        Self::new()
    }
}

fn apply_bin(op: &str, a: SymExpr, b: SymExpr) -> SymExpr {
    use SymExpr::*;
    let (a, b) = (Box::new(a), Box::new(b));
    match op {
        "+" => Add(a, b).simplify(),
        "-" => Sub(a, b).simplify(),
        "*" => Mul(a, b).simplify(),
        "&" => And(a, b).simplify(),
        "|" => Or(a, b).simplify(),
        "^" => Xor(a, b).simplify(),
        "<<" => Shl(a, b).simplify(),
        ">>" => Shr(a, b).simplify(),
        "==" => Cmp(CmpOp::Eq, a, b).simplify(),
        "!=" => Cmp(CmpOp::Ne, a, b).simplify(),
        "<" => Cmp(CmpOp::Lt, a, b).simplify(),
        "<=" => Cmp(CmpOp::Le, a, b).simplify(),
        ">" => Cmp(CmpOp::Gt, a, b).simplify(),
        ">=" => Cmp(CmpOp::Ge, a, b).simplify(),
        _ => Add(a, b).simplify(),
    }
}

/// Fork a state on a condition: returns (taken, not-taken) states with
/// the constraint (and its negation) recorded.
pub fn fork(state: &SymbolicState, cond: Cond) -> (SymbolicState, SymbolicState) {
    let mut taken = state.clone();
    taken.add_constraint(cond.clone());
    let mut not_taken = state.clone();
    not_taken.add_constraint(cond.negate());
    (taken, not_taken)
}

/// Report for one explored path.
#[derive(Debug, Clone)]
pub struct PathReport {
    pub id: usize,
    pub constraints: Vec<Cond>,
    pub reachable: bool,
    /// Concrete witness inputs, when the solver found one.
    pub witness: Option<HashMap<String, u64>>,
    pub final_regs: HashMap<String, SymExpr>,
}

impl PathReport {
    pub fn describe(&self) -> String {
        let cons = self
            .constraints
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(" && ");
        format!(
            "path {}: reachable={} constraints=[{}] witness={:?}",
            self.id, self.reachable, cons, self.witness
        )
    }
}

/// Explore paths through a list of ESIL programs, forking at each
/// symbolic conditional. `branches` maps an instruction index to the
/// condition that decides whether to jump to `target`.
pub struct PathExplorer {
    pub max_paths: usize,
    pub max_steps: usize,
}

impl PathExplorer {
    pub fn new() -> Self {
        Self {
            max_paths: 64,
            max_steps: 10_000,
        }
    }

    /// Explore. Each program is one instruction's ESIL; `branches[i]`
    /// is `(condition, target_index)` for the branch at instruction `i`.
    pub fn explore(
        &self,
        programs: &[String],
        branches: &HashMap<usize, (Cond, usize)>,
        initial: &SymbolicState,
    ) -> Vec<PathReport> {
        let emu = EsilEmulator::new();
        let mut reports = Vec::new();
        // Worklist of (state, pc).
        let mut work: Vec<(SymbolicState, usize)> = vec![(initial.clone(), 0)];
        let mut id = 0;
        while let Some((mut state, mut pc)) = work.pop() {
            if reports.len() >= self.max_paths {
                break;
            }
            let mut halted = false;
            while pc < programs.len() && state.steps < self.max_steps {
                if let Some((cond, target)) = branches.get(&pc) {
                    // Fork: one path takes the branch, one falls through.
                    let (mut taken, not_taken) = fork(&state, cond.clone());
                    taken.pc = *target;
                    if !matches!(taken.solve(), SolveOutcome::Unsat) {
                        work.push((taken, *target));
                    }
                    state = not_taken;
                    state.pc = pc + 1;
                    pc += 1;
                    continue;
                }
                match emu.step(&mut state, &programs[pc]) {
                    Ok(StepOutcome::Halt) => {
                        halted = true;
                        break;
                    }
                    Ok(_) => {
                        state.pc = pc + 1;
                        pc += 1;
                    }
                    Err(_) => {
                        halted = true;
                        break;
                    }
                }
            }
            let _ = halted;
            let outcome = state.solve();
            let reachable = !matches!(outcome, SolveOutcome::Unsat);
            let witness = match outcome {
                SolveOutcome::Sat(a) => Some(a),
                _ => None,
            };
            reports.push(PathReport {
                id,
                constraints: state.constraints.clone(),
                reachable,
                witness,
                final_regs: state.regs.clone(),
            });
            id += 1;
        }
        reports
    }
}

impl Default for PathExplorer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::SymExpr as E;

    #[test]
    fn esil_symbolic_add() {
        let emu = EsilEmulator::new();
        let mut st = SymbolicState::new().with_symbolic_reg("rax");
        emu.step(&mut st, "1,rax,+=").unwrap();
        assert_eq!(st.reg("rax").to_string(), "(rax + 0x1)");
    }

    #[test]
    fn esil_assign_and_cmp() {
        let emu = EsilEmulator::new();
        let mut st = SymbolicState::new().with_symbolic_reg("rdi");
        emu.step(&mut st, "5,rdi,=").unwrap();
        assert_eq!(st.reg("rdi").is_const(), Some(5));
        emu.step(&mut st, "rdi,3,+,rax,=").unwrap();
        assert_eq!(st.reg("rax").is_const(), Some(8));
    }

    #[test]
    fn fork_and_solve_paths() {
        let initial = SymbolicState::new().with_symbolic_reg("x");
        let explorer = PathExplorer::new();
        let programs = vec!["1,x,+".to_string(), "2,x,+".to_string()];
        let mut branches = HashMap::new();
        branches.insert(0, (Cond::Gt(E::var("x"), E::cst(10)), 2));
        let reports = explorer.explore(&programs, &branches, &initial);
        assert_eq!(reports.len(), 2);
        assert!(reports.iter().all(|r| r.reachable));
        let taken = reports
            .iter()
            .find(|r| r.constraints.iter().any(|c| matches!(c, Cond::Gt(..))))
            .unwrap();
        assert!(taken.witness.as_ref().map(|w| w["x"] > 10).unwrap_or(false));
    }

    #[test]
    fn unreachable_path_pruned() {
        let mut initial = SymbolicState::new().with_symbolic_reg("x");
        initial.add_constraint(Cond::Eq(E::var("x"), E::cst(5)));
        let explorer = PathExplorer::new();
        let programs = vec!["nop".to_string()];
        let mut branches = HashMap::new();
        branches.insert(0, (Cond::Eq(E::var("x"), E::cst(6)), 1));
        let reports = explorer.explore(&programs, &branches, &initial);
        // Taken path (x == 6) contradicts x == 5 and is pruned.
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0]
                .constraints
                .iter()
                .any(|c| matches!(c, Cond::Ne(..)))
        );
    }
}

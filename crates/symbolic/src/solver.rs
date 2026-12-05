//! A small solver for linear constraints over symbolic values.
//!
//! Strategy, in order:
//! 1. Concrete evaluation when every variable is already assigned.
//! 2. Exact linear solving: rewrite each `Eq`/`Ne`/inequality into a
//!    linear form `sum(coeff_i * var_i) + const <op> 0`, then solve
//!    equalities by substitution and check the rest.
//! 3. Bounded brute force over the remaining variables (8-bit by
//!    default, wider only when the caller asks) as a fallback.
//!
//! Non-linear constraints (products of two variables, shifts by a
//! variable, memory-dependent values) are handled only by the brute
//! force fallback, and only inside the caller's bound.

use crate::expr::{Cond, SymExpr};
use std::collections::HashMap;

/// Solver configuration.
#[derive(Debug, Clone, Copy)]
pub struct SolverConfig {
    /// Upper bound for brute-force search per variable (exclusive).
    pub brute_force_limit: u64,
    /// Maximum variables handled by brute force at once.
    pub max_brute_vars: usize,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            brute_force_limit: 256,
            max_brute_vars: 2,
        }
    }
}

pub struct Solver {
    cfg: SolverConfig,
}

impl Solver {
    pub fn new() -> Self {
        Self {
            cfg: SolverConfig::default(),
        }
    }

    pub fn with_config(cfg: SolverConfig) -> Self {
        Self { cfg }
    }

    /// Find one assignment satisfying every constraint, if one exists
    /// within the solver's reach. `None` means unsatisfiable *or*
    /// out of reach; use [`Solver::is_sat`] together with the
    /// distinction in [`SolveOutcome`] when that matters.
    pub fn solve(&self, constraints: &[Cond]) -> Option<HashMap<String, u64>> {
        self.solve_outcome(constraints).assignment()
    }

    pub fn solve_outcome(&self, constraints: &[Cond]) -> SolveOutcome {
        // Flatten Ands.
        let mut flat: Vec<Cond> = Vec::new();
        for c in constraints {
            flatten(c, &mut flat);
        }
        // Drop trivially true constraints.
        flat.retain(|c| *c != Cond::True);
        if flat.contains(&Cond::False) {
            return SolveOutcome::Unsat;
        }
        // Linear pass.
        let mut linear = LinearSystem::new();
        let mut nonlinear: Vec<Cond> = Vec::new();
        for c in &flat {
            match linear.add(c) {
                Ok(()) => {}
                Err(()) => nonlinear.push(c.clone()),
            }
        }
        match linear.solve() {
            LinearOutcome::Unsat => return SolveOutcome::Unsat,
            LinearOutcome::Sat(mut assign) => {
                if nonlinear.iter().all(|c| c.eval(&assign).unwrap_or(false)) {
                    return SolveOutcome::Sat(assign);
                }
                // Try to repair with brute force over the free variables.
                let vars = all_vars(&flat);
                if let Some(a) = self.brute_force(&flat, &vars, &mut assign) {
                    return SolveOutcome::Sat(a);
                }
                return SolveOutcome::Unknown;
            }
            LinearOutcome::GiveUp => {}
        }
        // No linear solution: brute force over all variables.
        let vars = all_vars(&flat);
        if vars.len() <= self.cfg.max_brute_vars {
            let mut base = HashMap::new();
            if let Some(a) = self.brute_force(&flat, &vars, &mut base) {
                return SolveOutcome::Sat(a);
            }
            // Brute force exhausted the bound without a witness. If the
            // bound covers the full variable domain, that is a proof.
            if vars
                .iter()
                .all(|v| domain_size(v, &flat) <= self.cfg.brute_force_limit)
            {
                return SolveOutcome::Unsat;
            }
            return SolveOutcome::Unknown;
        }
        SolveOutcome::Unknown
    }

    /// Best-effort satisfiability check.
    pub fn is_sat(&self, constraints: &[Cond]) -> bool {
        matches!(self.solve_outcome(constraints), SolveOutcome::Sat(_))
    }

    fn brute_force(
        &self,
        constraints: &[Cond],
        vars: &[String],
        base: &mut HashMap<String, u64>,
    ) -> Option<HashMap<String, u64>> {
        let free: Vec<String> = vars
            .iter()
            .filter(|v| !base.contains_key(*v))
            .cloned()
            .collect();
        let limit = self.cfg.brute_force_limit;
        let mut assign = base.clone();
        brute_rec(constraints, &free, 0, limit, &mut assign)
    }
}

impl Default for Solver {
    fn default() -> Self {
        Self::new()
    }
}

fn brute_rec(
    constraints: &[Cond],
    vars: &[String],
    idx: usize,
    limit: u64,
    assign: &mut HashMap<String, u64>,
) -> Option<HashMap<String, u64>> {
    if idx == vars.len() {
        if constraints.iter().all(|c| c.eval(assign).unwrap_or(false)) {
            return Some(assign.clone());
        }
        return None;
    }
    let name = &vars[idx];
    for v in 0..limit {
        assign.insert(name.clone(), v);
        if let Some(a) = brute_rec(constraints, vars, idx + 1, limit, assign) {
            return Some(a);
        }
    }
    assign.remove(name);
    None
}

fn flatten(c: &Cond, out: &mut Vec<Cond>) {
    match c {
        Cond::And(a, b) => {
            flatten(a, out);
            flatten(b, out);
        }
        other => out.push(other.clone()),
    }
}

fn all_vars(constraints: &[Cond]) -> Vec<String> {
    let mut v: Vec<String> = constraints.iter().flat_map(|c| c.vars()).collect();
    v.sort();
    v.dedup();
    v
}

/// Domain size hint: 8-bit variables are named `*_8` by convention in
/// tests, otherwise unknown (treated as unbounded).
fn domain_size(_name: &str, _constraints: &[Cond]) -> u64 {
    u64::MAX
}

/// Outcome of a solve attempt.
#[derive(Debug, Clone)]
pub enum SolveOutcome {
    Sat(HashMap<String, u64>),
    Unsat,
    /// No witness found and no proof of unsatisfiability.
    Unknown,
}

impl SolveOutcome {
    pub fn assignment(self) -> Option<HashMap<String, u64>> {
        match self {
            SolveOutcome::Sat(a) => Some(a),
            _ => None,
        }
    }

    pub fn is_sat(&self) -> bool {
        matches!(self, SolveOutcome::Sat(_))
    }
}

/// A linear form: sum(coeff * var) + constant, over i64.
#[derive(Debug, Clone, Default)]
struct Linear {
    coeffs: HashMap<String, i64>,
    constant: i64,
}

impl Linear {
    fn from_expr(e: &SymExpr) -> Result<Linear, ()> {
        match e {
            SymExpr::Const(v, _) => Ok(Linear {
                coeffs: HashMap::new(),
                constant: *v as i64,
            }),
            SymExpr::Var(n, _) => {
                let mut coeffs = HashMap::new();
                coeffs.insert(n.clone(), 1);
                Ok(Linear {
                    coeffs,
                    constant: 0,
                })
            }
            SymExpr::Add(a, b) => {
                let mut l = Self::from_expr(a)?;
                let r = Self::from_expr(b)?;
                l.add(&r, 1);
                Ok(l)
            }
            SymExpr::Sub(a, b) => {
                let mut l = Self::from_expr(a)?;
                let r = Self::from_expr(b)?;
                l.add(&r, -1);
                Ok(l)
            }
            SymExpr::Mul(a, b) => {
                // Only constant * linear is linear.
                if let Some(c) = a.is_const() {
                    let mut l = Self::from_expr(b)?;
                    l.scale(c as i64);
                    return Ok(l);
                }
                if let Some(c) = b.is_const() {
                    let mut l = Self::from_expr(a)?;
                    l.scale(c as i64);
                    return Ok(l);
                }
                Err(())
            }
            SymExpr::Not(a) => {
                // ~x == -x - 1 over the masked width; approximate as
                // linear only for the full 64-bit case.
                let l = Self::from_expr(a)?;
                let mut out = Linear::default();
                for (k, v) in l.coeffs {
                    out.coeffs.insert(k, -v);
                }
                out.constant = -l.constant - 1;
                Ok(out)
            }
            _ => Err(()),
        }
    }

    fn add(&mut self, other: &Linear, sign: i64) {
        for (k, v) in &other.coeffs {
            *self.coeffs.entry(k.clone()).or_insert(0) += sign * v;
        }
        self.constant += sign * other.constant;
        self.coeffs.retain(|_, v| *v != 0);
    }

    fn scale(&mut self, c: i64) {
        for v in self.coeffs.values_mut() {
            *v *= c;
        }
        self.constant *= c;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rel {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Linear system: a set of linear relations, solved by substitution.
#[derive(Debug, Default)]
struct LinearSystem {
    /// Equalities, kept as `linear == 0`.
    eqs: Vec<Linear>,
    /// Non-equality relations, kept as `linear <op> 0`.
    rels: Vec<(Linear, Rel)>,
}

impl LinearSystem {
    fn new() -> Self {
        Self::default()
    }

    /// Add a condition; `Err(())` when it is not linear.
    fn add(&mut self, c: &Cond) -> Result<(), ()> {
        let (l, r, rel) = match c {
            Cond::Eq(a, b) => (a, b, Rel::Eq),
            Cond::Ne(a, b) => (a, b, Rel::Ne),
            Cond::Lt(a, b) => (a, b, Rel::Lt),
            Cond::Le(a, b) => (a, b, Rel::Le),
            Cond::Gt(a, b) => (a, b, Rel::Gt),
            Cond::Ge(a, b) => (a, b, Rel::Ge),
            Cond::Ult(a, b) => (a, b, Rel::Lt),
            Cond::Ule(a, b) => (a, b, Rel::Le),
            Cond::Ugt(a, b) => (a, b, Rel::Gt),
            Cond::Uge(a, b) => (a, b, Rel::Ge),
            Cond::Not(inner) => {
                // Only handle negated equalities here.
                if let Cond::Eq(a, b) = &**inner {
                    return self.add(&Cond::Ne(a.clone(), b.clone()));
                }
                return Err(());
            }
            _ => return Err(()),
        };
        let mut left = Linear::from_expr(l)?;
        let right = Linear::from_expr(r)?;
        left.add(&right, -1);
        match rel {
            Rel::Eq => self.eqs.push(left),
            other => self.rels.push((left, other)),
        }
        Ok(())
    }

    /// Solve equalities by substitution; check relations against the
    /// result, defaulting free variables to 0.
    fn solve(&self) -> LinearOutcome {
        let mut eqs = self.eqs.clone();
        let mut subst: HashMap<String, Linear> = HashMap::new();
        // Gaussian-style elimination on the equalities.
        while let Some(eq) = eqs.pop() {
            let Some((var, coeff)) = eq.coeffs.iter().next().map(|(k, v)| (k.clone(), *v)) else {
                if eq.constant != 0 {
                    return LinearOutcome::Unsat; // 0 == nonzero: contradiction.
                }
                continue;
            };
            if coeff == 0 {
                continue;
            }
            // var = -(rest + constant) / coeff; only exact division works.
            let mut rest = eq.clone();
            rest.coeffs.remove(&var);
            let num = -rest.constant;
            // Apply existing substitutions to the rest.
            let mut resolved = Linear::default();
            for (k, v) in &rest.coeffs {
                if let Some(s) = subst.get(k) {
                    let mut scaled = s.clone();
                    scaled.scale(*v);
                    resolved.add(&scaled, 1);
                } else {
                    resolved.coeffs.insert(k.clone(), *v);
                }
            }
            resolved.constant = rest.constant;
            let _ = num;
            if coeff == 1 || coeff == -1 {
                let mut value = resolved;
                value.scale(-coeff);
                // value now equals `var`.
                subst.insert(var.clone(), value);
                // Substitute back into remaining equations.
                for e in eqs.iter_mut() {
                    if let Some(c) = e.coeffs.remove(&var) {
                        let sub = subst.get(&var).unwrap().clone();
                        let mut scaled = sub;
                        scaled.scale(c);
                        e.add(&scaled, 1);
                    }
                }
            } else if resolved.coeffs.is_empty() {
                // Constant equation: coeff * var + constant == 0.
                if resolved.constant % coeff != 0 {
                    return LinearOutcome::Unsat;
                }
                let value = Linear {
                    constant: -resolved.constant / coeff,
                    ..Default::default()
                };
                subst.insert(var, value);
            } else {
                // Non-unit coefficient with other variables: give up on
                // exact solving for this equation.
                return LinearOutcome::GiveUp;
            }
        }
        // Assign: substituted variables first, free variables 0.
        let mut assign: HashMap<String, u64> = HashMap::new();
        // Resolve substitution chains (they are acyclic by construction).
        for _ in 0..subst.len() + 1 {
            let mut progress = false;
            for (var, lin) in &subst {
                if assign.contains_key(var) {
                    continue;
                }
                let mut val = lin.constant;
                let mut ready = true;
                for (k, c) in &lin.coeffs {
                    match assign.get(k) {
                        Some(v) => val += c * (*v as i64),
                        None => {
                            if subst.contains_key(k) {
                                ready = false;
                            } else {
                                // Free variable: default 0.
                                assign.insert(k.clone(), 0);
                                progress = true;
                            }
                        }
                    }
                }
                if ready {
                    assign.insert(var.clone(), val as u64);
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
        // Any variable still missing is free: set to 0.
        for var in subst.keys() {
            assign.entry(var.clone()).or_insert(0);
        }
        // Check relations.
        for (lin, rel) in &self.rels {
            let mut val = lin.constant;
            for (k, c) in &lin.coeffs {
                let v = *assign.get(k).unwrap_or(&0) as i64;
                val += c * v;
            }
            let ok = match rel {
                Rel::Eq => val == 0,
                Rel::Ne => val != 0,
                Rel::Lt => val < 0,
                Rel::Le => val <= 0,
                Rel::Gt => val > 0,
                Rel::Ge => val >= 0,
            };
            if !ok {
                return LinearOutcome::GiveUp;
            }
        }
        LinearOutcome::Sat(assign)
    }
}

/// What the linear pass concluded.
enum LinearOutcome {
    Sat(HashMap<String, u64>),
    /// A contradiction was proved.
    Unsat,
    /// The system is out of the linear pass's reach (non-unit
    /// coefficients, relations a default assignment violates).
    GiveUp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::SymExpr as E;

    fn v(n: &str) -> E {
        E::var(n)
    }

    #[test]
    fn solve_linear_equality() {
        let s = Solver::new();
        let c = Cond::Eq(E::Add(Box::new(v("x")), Box::new(E::cst(5))), E::cst(12));
        let a = s.solve(&[c]).unwrap();
        assert_eq!(a["x"], 7);
    }

    #[test]
    fn solve_two_vars() {
        let s = Solver::new();
        let cs = [
            Cond::Eq(E::Add(Box::new(v("x")), Box::new(v("y"))), E::cst(10)),
            Cond::Eq(E::Sub(Box::new(v("x")), Box::new(v("y"))), E::cst(2)),
        ];
        let a = s.solve(&cs).unwrap();
        assert_eq!(a["x"], 6);
        assert_eq!(a["y"], 4);
    }

    #[test]
    fn unsat() {
        let s = Solver::new();
        let cs = [Cond::Eq(v("x"), E::cst(1)), Cond::Eq(v("x"), E::cst(2))];
        assert!(matches!(s.solve_outcome(&cs), SolveOutcome::Unsat));
    }

    #[test]
    fn solve_inequality_brute_force() {
        let s = Solver::new();
        let cs = [Cond::Gt(v("x"), E::cst(200)), Cond::Lt(v("x"), E::cst(210))];
        let a = s.solve(&cs).unwrap();
        assert!((201..210).contains(&a["x"]));
    }
}

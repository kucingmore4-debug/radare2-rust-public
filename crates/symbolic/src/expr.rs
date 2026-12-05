//! Symbolic expressions: constants, variables, arithmetic, comparisons.

use std::collections::HashMap;
use std::fmt;

/// A symbolic (or concrete) value of a given bit width.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SymExpr {
    Const(u64, u8),
    Var(String, u8),
    Add(Box<SymExpr>, Box<SymExpr>),
    Sub(Box<SymExpr>, Box<SymExpr>),
    Mul(Box<SymExpr>, Box<SymExpr>),
    And(Box<SymExpr>, Box<SymExpr>),
    Or(Box<SymExpr>, Box<SymExpr>),
    Xor(Box<SymExpr>, Box<SymExpr>),
    Shl(Box<SymExpr>, Box<SymExpr>),
    Shr(Box<SymExpr>, Box<SymExpr>),
    Not(Box<SymExpr>),
    /// If-then-else.
    Ite(Box<SymExpr>, Box<SymExpr>, Box<SymExpr>),
    /// Comparison, evaluates to 0 or 1.
    Cmp(CmpOp, Box<SymExpr>, Box<SymExpr>),
    /// Zero-extend to `bits`.
    Ext(Box<SymExpr>, u8),
    /// Extract bits [hi:lo].
    Extract(Box<SymExpr>, u8, u8),
}

impl SymExpr {
    pub fn cst(v: u64) -> Self {
        SymExpr::Const(v, 64)
    }

    pub fn cst_bits(v: u64, bits: u8) -> Self {
        SymExpr::Const(mask(v, bits), bits)
    }

    pub fn var(name: &str) -> Self {
        SymExpr::Var(name.to_string(), 64)
    }

    pub fn var_bits(name: &str, bits: u8) -> Self {
        SymExpr::Var(name.to_string(), bits)
    }

    pub fn bits(&self) -> u8 {
        match self {
            SymExpr::Const(_, b) | SymExpr::Var(_, b) => *b,
            SymExpr::Add(a, _)
            | SymExpr::Sub(a, _)
            | SymExpr::Mul(a, _)
            | SymExpr::And(a, _)
            | SymExpr::Or(a, _)
            | SymExpr::Xor(a, _)
            | SymExpr::Shl(a, _)
            | SymExpr::Shr(a, _) => a.bits(),
            SymExpr::Not(a) => a.bits(),
            SymExpr::Ite(_, t, _) => t.bits(),
            SymExpr::Cmp(_, _, _) => 64,
            SymExpr::Ext(_, b) => *b,
            SymExpr::Extract(_, hi, lo) => hi - lo + 1,
        }
    }

    pub fn is_const(&self) -> Option<u64> {
        match self {
            SymExpr::Const(v, _) => Some(*v),
            _ => None,
        }
    }

    pub fn is_var(&self) -> Option<&str> {
        match self {
            SymExpr::Var(n, _) => Some(n),
            _ => None,
        }
    }

    /// Variables this expression depends on.
    pub fn vars(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_vars(&mut out);
        out.sort();
        out.dedup();
        out
    }

    fn collect_vars(&self, out: &mut Vec<String>) {
        match self {
            SymExpr::Var(n, _) => out.push(n.clone()),
            SymExpr::Const(_, _) => {}
            SymExpr::Add(a, b)
            | SymExpr::Sub(a, b)
            | SymExpr::Mul(a, b)
            | SymExpr::And(a, b)
            | SymExpr::Or(a, b)
            | SymExpr::Xor(a, b)
            | SymExpr::Shl(a, b)
            | SymExpr::Shr(a, b)
            | SymExpr::Cmp(_, a, b) => {
                a.collect_vars(out);
                b.collect_vars(out);
            }
            SymExpr::Not(a) | SymExpr::Ext(a, _) | SymExpr::Extract(a, _, _) => a.collect_vars(out),
            SymExpr::Ite(c, t, e) => {
                c.collect_vars(out);
                t.collect_vars(out);
                e.collect_vars(out);
            }
        }
    }

    /// Evaluate with concrete assignments; `None` if a variable is missing.
    pub fn eval(&self, env: &HashMap<String, u64>) -> Option<u64> {
        let v = match self {
            SymExpr::Const(v, b) => mask(*v, *b),
            SymExpr::Var(n, b) => mask(*env.get(n)?, *b),
            SymExpr::Add(a, b) => mask(a.eval(env)?.wrapping_add(b.eval(env)?), self.bits()),
            SymExpr::Sub(a, b) => mask(a.eval(env)?.wrapping_sub(b.eval(env)?), self.bits()),
            SymExpr::Mul(a, b) => mask(a.eval(env)?.wrapping_mul(b.eval(env)?), self.bits()),
            SymExpr::And(a, b) => a.eval(env)? & b.eval(env)?,
            SymExpr::Or(a, b) => a.eval(env)? | b.eval(env)?,
            SymExpr::Xor(a, b) => a.eval(env)? ^ b.eval(env)?,
            SymExpr::Shl(a, b) => mask(a.eval(env)?.wrapping_shl(b.eval(env)? as u32), self.bits()),
            SymExpr::Shr(a, b) => mask(a.eval(env)?.wrapping_shr(b.eval(env)? as u32), self.bits()),
            SymExpr::Not(a) => mask(!a.eval(env)?, self.bits()),
            SymExpr::Cmp(op, a, b) => {
                let (x, y) = (a.eval(env)?, b.eval(env)?);
                let r = match op {
                    CmpOp::Eq => x == y,
                    CmpOp::Ne => x != y,
                    CmpOp::Lt => (x as i64) < (y as i64),
                    CmpOp::Le => (x as i64) <= (y as i64),
                    CmpOp::Gt => (x as i64) > (y as i64),
                    CmpOp::Ge => (x as i64) >= (y as i64),
                    CmpOp::Ult => x < y,
                    CmpOp::Ule => x <= y,
                    CmpOp::Ugt => x > y,
                    CmpOp::Uge => x >= y,
                };
                u64::from(r)
            }
            SymExpr::Ite(c, t, e) => {
                if c.eval(env)? != 0 {
                    t.eval(env)?
                } else {
                    e.eval(env)?
                }
            }
            SymExpr::Ext(a, b) => mask(a.eval(env)?, *b),
            SymExpr::Extract(a, hi, lo) => (a.eval(env)? >> lo) & mask(u64::MAX, hi - lo + 1),
        };
        Some(mask(v, self.bits()))
    }

    /// Constant-fold and drop identities.
    pub fn simplify(self) -> SymExpr {
        use SymExpr::*;
        match self {
            Add(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => {
                        Const(mask(x.wrapping_add(*y), a.bits()), a.bits())
                    }
                    (_, Const(0, _)) => a,
                    (Const(0, _), _) => b,
                    _ => Add(Box::new(a), Box::new(b)),
                }
            }
            Sub(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => {
                        Const(mask(x.wrapping_sub(*y), a.bits()), a.bits())
                    }
                    (_, Const(0, _)) => a,
                    _ if a == b => Const(0, a.bits()),
                    _ => Sub(Box::new(a), Box::new(b)),
                }
            }
            Mul(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => {
                        Const(mask(x.wrapping_mul(*y), a.bits()), a.bits())
                    }
                    (_, Const(1, _)) => a,
                    (Const(1, _), _) => b,
                    (_, Const(0, _)) | (Const(0, _), _) => Const(0, a.bits()),
                    _ => Mul(Box::new(a), Box::new(b)),
                }
            }
            And(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => Const(x & y, a.bits()),
                    (_, Const(0, _)) | (Const(0, _), _) => Const(0, a.bits()),
                    _ if a == b => a,
                    _ => And(Box::new(a), Box::new(b)),
                }
            }
            Or(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => Const(x | y, a.bits()),
                    (_, Const(0, _)) => a,
                    (Const(0, _), _) => b,
                    _ if a == b => a,
                    _ => Or(Box::new(a), Box::new(b)),
                }
            }
            Xor(a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                match (&a, &b) {
                    (Const(x, _), Const(y, _)) => Const(x ^ y, a.bits()),
                    (_, Const(0, _)) => a,
                    (Const(0, _), _) => b,
                    _ if a == b => Const(0, a.bits()),
                    _ => Xor(Box::new(a), Box::new(b)),
                }
            }
            Not(a) => {
                let a = a.simplify();
                match a {
                    Const(x, b) => Const(mask(!x, b), b),
                    other => Not(Box::new(other)),
                }
            }
            Cmp(op, a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                if let (Const(x, _), Const(y, _)) = (&a, &b) {
                    let r = match op {
                        CmpOp::Eq => x == y,
                        CmpOp::Ne => x != y,
                        CmpOp::Lt => (*x as i64) < (*y as i64),
                        CmpOp::Le => (*x as i64) <= (*y as i64),
                        CmpOp::Gt => (*x as i64) > (*y as i64),
                        CmpOp::Ge => (*x as i64) >= (*y as i64),
                        CmpOp::Ult => x < y,
                        CmpOp::Ule => x <= y,
                        CmpOp::Ugt => x > y,
                        CmpOp::Uge => x >= y,
                    };
                    Const(u64::from(r), 64)
                } else {
                    Cmp(op, Box::new(a), Box::new(b))
                }
            }
            other => other,
        }
    }
}

pub fn mask(v: u64, bits: u8) -> u64 {
    if bits >= 64 {
        v
    } else if bits == 0 {
        0
    } else {
        v & ((1u64 << bits) - 1)
    }
}

impl fmt::Display for SymExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SymExpr::Const(v, _) => write!(f, "0x{v:x}"),
            SymExpr::Var(n, _) => write!(f, "{n}"),
            SymExpr::Add(a, b) => write!(f, "({a} + {b})"),
            SymExpr::Sub(a, b) => write!(f, "({a} - {b})"),
            SymExpr::Mul(a, b) => write!(f, "({a} * {b})"),
            SymExpr::And(a, b) => write!(f, "({a} & {b})"),
            SymExpr::Or(a, b) => write!(f, "({a} | {b})"),
            SymExpr::Xor(a, b) => write!(f, "({a} ^ {b})"),
            SymExpr::Shl(a, b) => write!(f, "({a} << {b})"),
            SymExpr::Shr(a, b) => write!(f, "({a} >> {b})"),
            SymExpr::Not(a) => write!(f, "(~{a})"),
            SymExpr::Ite(c, t, e) => write!(f, "({c} ? {t} : {e})"),
            SymExpr::Cmp(op, a, b) => write!(f, "({a} {op} {b})"),
            SymExpr::Ext(a, b) => write!(f, "ext{b}({a})"),
            SymExpr::Extract(a, hi, lo) => write!(f, "{a}[{hi}:{lo}]"),
        }
    }
}

/// Comparison operator for [`SymExpr::Cmp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl fmt::Display for CmpOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
            CmpOp::Ult => "<u",
            CmpOp::Ule => "<=u",
            CmpOp::Ugt => ">u",
            CmpOp::Uge => ">=u",
        };
        write!(f, "{s}")
    }
}

/// A boolean condition over symbolic values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Cond {
    True,
    False,
    Eq(SymExpr, SymExpr),
    Ne(SymExpr, SymExpr),
    Lt(SymExpr, SymExpr),
    Le(SymExpr, SymExpr),
    Gt(SymExpr, SymExpr),
    Ge(SymExpr, SymExpr),
    Ult(SymExpr, SymExpr),
    Ule(SymExpr, SymExpr),
    Ugt(SymExpr, SymExpr),
    Uge(SymExpr, SymExpr),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    Not(Box<Cond>),
}

impl Cond {
    pub fn vars(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.collect(&mut out);
        out.sort();
        out.dedup();
        out
    }

    fn collect(&self, out: &mut Vec<String>) {
        match self {
            Cond::True | Cond::False => {}
            Cond::Eq(a, b)
            | Cond::Ne(a, b)
            | Cond::Lt(a, b)
            | Cond::Le(a, b)
            | Cond::Gt(a, b)
            | Cond::Ge(a, b)
            | Cond::Ult(a, b)
            | Cond::Ule(a, b)
            | Cond::Ugt(a, b)
            | Cond::Uge(a, b) => {
                out.extend(a.vars());
                out.extend(b.vars());
            }
            Cond::And(a, b) | Cond::Or(a, b) => {
                a.collect(out);
                b.collect(out);
            }
            Cond::Not(c) => c.collect(out),
        }
    }

    pub fn eval(&self, env: &HashMap<String, u64>) -> Option<bool> {
        match self {
            Cond::True => Some(true),
            Cond::False => Some(false),
            Cond::Eq(a, b) => Some(a.eval(env)? == b.eval(env)?),
            Cond::Ne(a, b) => Some(a.eval(env)? != b.eval(env)?),
            Cond::Lt(a, b) => Some((a.eval(env)? as i64) < (b.eval(env)? as i64)),
            Cond::Le(a, b) => Some((a.eval(env)? as i64) <= (b.eval(env)? as i64)),
            Cond::Gt(a, b) => Some((a.eval(env)? as i64) > (b.eval(env)? as i64)),
            Cond::Ge(a, b) => Some((a.eval(env)? as i64) >= (b.eval(env)? as i64)),
            Cond::Ult(a, b) => Some(a.eval(env)? < b.eval(env)?),
            Cond::Ule(a, b) => Some(a.eval(env)? <= b.eval(env)?),
            Cond::Ugt(a, b) => Some(a.eval(env)? > b.eval(env)?),
            Cond::Uge(a, b) => Some(a.eval(env)? >= b.eval(env)?),
            Cond::And(a, b) => Some(a.eval(env)? && b.eval(env)?),
            Cond::Or(a, b) => Some(a.eval(env)? || b.eval(env)?),
            Cond::Not(c) => Some(!c.eval(env)?),
        }
    }

    pub fn negate(self) -> Cond {
        match self {
            Cond::True => Cond::False,
            Cond::False => Cond::True,
            Cond::Eq(a, b) => Cond::Ne(a, b),
            Cond::Ne(a, b) => Cond::Eq(a, b),
            Cond::Lt(a, b) => Cond::Ge(a, b),
            Cond::Le(a, b) => Cond::Gt(a, b),
            Cond::Gt(a, b) => Cond::Le(a, b),
            Cond::Ge(a, b) => Cond::Lt(a, b),
            Cond::Ult(a, b) => Cond::Uge(a, b),
            Cond::Ule(a, b) => Cond::Ugt(a, b),
            Cond::Ugt(a, b) => Cond::Ule(a, b),
            Cond::Uge(a, b) => Cond::Ult(a, b),
            Cond::Not(c) => *c,
            other => Cond::Not(Box::new(other)),
        }
    }
}

impl fmt::Display for Cond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cond::True => write!(f, "true"),
            Cond::False => write!(f, "false"),
            Cond::Eq(a, b) => write!(f, "{a} == {b}"),
            Cond::Ne(a, b) => write!(f, "{a} != {b}"),
            Cond::Lt(a, b) => write!(f, "{a} < {b}"),
            Cond::Le(a, b) => write!(f, "{a} <= {b}"),
            Cond::Gt(a, b) => write!(f, "{a} > {b}"),
            Cond::Ge(a, b) => write!(f, "{a} >= {b}"),
            Cond::Ult(a, b) => write!(f, "{a} <u {b}"),
            Cond::Ule(a, b) => write!(f, "{a} <=u {b}"),
            Cond::Ugt(a, b) => write!(f, "{a} >u {b}"),
            Cond::Uge(a, b) => write!(f, "{a} >=u {b}"),
            Cond::And(a, b) => write!(f, "({a} && {b})"),
            Cond::Or(a, b) => write!(f, "({a} || {b})"),
            Cond::Not(c) => write!(f, "!({c})"),
        }
    }
}

//! Intermediate representation for lifted functions.

use std::collections::BTreeMap;
use std::fmt;

/// A value in the IR.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Expr {
    Const(i64),
    Var(String),
    /// Memory read of `size` bytes at `addr`.
    Mem(Box<Expr>, u8),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Un(UnOp, Box<Expr>),
    Call(String, Vec<Expr>),
    /// Zero/sign extension to `bits`.
    Cast(Box<Expr>, u8, bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Neg,
    Not,
}

impl Expr {
    pub fn is_const(&self, v: i64) -> bool {
        matches!(self, Expr::Const(c) if *c == v)
    }

    /// Constant-fold where both sides are known.
    pub fn simplify(self) -> Expr {
        match self {
            Expr::Bin(op, a, b) => {
                let (a, b) = (a.simplify(), b.simplify());
                if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
                    let v = match op {
                        BinOp::Add => x.wrapping_add(*y),
                        BinOp::Sub => x.wrapping_sub(*y),
                        BinOp::Mul => x.wrapping_mul(*y),
                        BinOp::And => x & y,
                        BinOp::Or => x | y,
                        BinOp::Xor => x ^ y,
                        BinOp::Shl => x.wrapping_shl(*y as u32),
                        BinOp::Shr => (*x as u64).wrapping_shr(*y as u32) as i64,
                        BinOp::Eq => return Expr::Const(i64::from(x == y)),
                        BinOp::Ne => return Expr::Const(i64::from(x != y)),
                        _ => return Expr::Bin(op, Box::new(a), Box::new(b)),
                    };
                    return Expr::Const(v);
                }
                // x + 0, x * 1, x & x style folds.
                match op {
                    BinOp::Add if b.is_const(0) => return a,
                    BinOp::Add if a.is_const(0) => return b,
                    BinOp::Sub if b.is_const(0) => return a,
                    BinOp::Mul if b.is_const(1) => return a,
                    BinOp::Mul if a.is_const(1) => return b,
                    BinOp::And if a == b => return a,
                    _ => {}
                }
                Expr::Bin(op, Box::new(a), Box::new(b))
            }
            Expr::Un(op, a) => {
                let a = a.simplify();
                if let Expr::Const(x) = a {
                    return Expr::Const(match op {
                        UnOp::Neg => x.wrapping_neg(),
                        UnOp::Not => !x,
                    });
                }
                Expr::Un(op, Box::new(a))
            }
            other => other,
        }
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::Const(v) => write!(f, "{v}"),
            Expr::Var(n) => write!(f, "{n}"),
            Expr::Mem(addr, _) => write!(f, "*({addr})"),
            Expr::Bin(op, a, b) => write!(f, "({a} {op} {b})"),
            Expr::Un(op, a) => write!(f, "({op}{a})"),
            Expr::Call(name, args) => {
                write!(f, "{name}(")?;
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{a}")?;
                }
                write!(f, ")")
            }
            Expr::Cast(e, bits, signed) => {
                write!(
                    f,
                    "({}){e}",
                    if *signed {
                        format!("int{bits}_t")
                    } else {
                        format!("uint{bits}_t")
                    }
                )
            }
        }
    }
}

impl fmt::Display for BinOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Mod => "%",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr => ">>",
            BinOp::Sar => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::Ult => "<",
            BinOp::Ule => "<=",
            BinOp::Ugt => ">",
            BinOp::Uge => ">=",
        };
        write!(f, "{s}")
    }
}

impl fmt::Display for UnOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                UnOp::Neg => "-",
                UnOp::Not => "~",
            }
        )
    }
}

/// One IR statement.
#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Assign {
        dst: Expr,
        src: Expr,
    },
    Store {
        addr: Expr,
        value: Expr,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        ret: Option<String>,
    },
    Return(Option<Expr>),
    Branch(u64),
    CondBranch {
        cond: Expr,
        then_target: u64,
        else_target: u64,
    },
    /// Assembly with no IR equivalent (push/pop, ...).
    Raw(String),
}

impl Stmt {
    pub fn is_terminator(&self) -> bool {
        matches!(
            self,
            Stmt::Return(_) | Stmt::Branch(_) | Stmt::CondBranch { .. }
        )
    }
}

/// A straight-line block.
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub addr: u64,
    pub stmts: Vec<Stmt>,
}

impl Block {
    pub fn successors(&self) -> Vec<u64> {
        match self.stmts.last() {
            Some(Stmt::Branch(t)) => vec![*t],
            Some(Stmt::CondBranch {
                then_target,
                else_target,
                ..
            }) => vec![*then_target, *else_target],
            Some(Stmt::Return(_)) => vec![],
            _ => vec![],
        }
    }

    pub fn fallthrough(&self) -> Option<u64> {
        match self.stmts.last() {
            Some(Stmt::CondBranch { else_target, .. }) => Some(*else_target),
            _ => None,
        }
    }
}

/// A lifted function: basic blocks plus inferred signature.
#[derive(Debug, Clone)]
pub struct FunctionIr {
    pub name: String,
    pub addr: u64,
    pub arch: Arch,
    pub blocks: BTreeMap<u64, Block>,
    pub entry: u64,
    /// Parameter names, in order.
    pub params: Vec<String>,
    /// Local variable names, in order of first assignment.
    pub locals: Vec<String>,
    pub returns_value: bool,
}

impl FunctionIr {
    pub fn block(&self, addr: u64) -> Option<&Block> {
        self.blocks.get(&addr)
    }

    /// Addresses reachable from the entry.
    pub fn reachable(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut stack = vec![self.entry];
        let mut seen = std::collections::HashSet::new();
        while let Some(a) = stack.pop() {
            if !seen.insert(a) {
                continue;
            }
            out.push(a);
            if let Some(b) = self.blocks.get(&a) {
                for s in b.successors() {
                    if self.blocks.contains_key(&s) {
                        stack.push(s);
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn name(&self) -> &'static str {
        match self {
            Arch::X86_64 => "x86-64",
            Arch::Aarch64 => "aarch64",
        }
    }
}

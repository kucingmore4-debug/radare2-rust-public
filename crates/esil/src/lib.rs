use std::collections::HashMap;

pub mod error;
pub mod plugins;
pub use error::{Error, Result};
pub use plugins::{
    EsilPlugin, activate_plugin, deactivate_plugin, esil_plugin_names, is_plugin_active,
};

/// One stack item: a literal value or a register reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Val(u64),
    Reg(String),
}

/// A custom ESIL operation registered by a plugin: a function over
/// the machine (the reference's `r_esil_set_op` callback).
pub type EsilOp = fn(&mut Machine) -> Result<()>;

/// An interrupt/syscall handler registered by a plugin (the
/// reference's `r_esil_set_interrupt` / `r_esil_set_syscall`
/// callbacks). The second argument is the interrupt/syscall number.
pub type EsilHandler = fn(&mut Machine, u32) -> Result<()>;

/// ESIL stack machine: comma-separated postfix tokens over registers,
/// memory and a value stack. Values are 64-bit, masked to `bits`.
#[derive(Debug)]
pub struct Machine {
    pub bits: u32,
    regs: HashMap<String, u64>,
    stack: Vec<Item>,
    mem: HashMap<u64, u8>,
    pub steps: usize,
    pub step_limit: usize,
    custom_ops: HashMap<String, EsilOp>,
    interrupt_handlers: HashMap<u32, EsilHandler>,
    syscall_handlers: HashMap<u32, EsilHandler>,
    /// Names of the plugins currently activated on this machine
    /// (the reference's `REsil` plugin list), in activation order.
    loaded_plugins: Vec<&'static str>,
}

impl Default for Machine {
    fn default() -> Self {
        Self::new(64)
    }
}

impl Machine {
    pub fn new(bits: u32) -> Self {
        Machine {
            bits,
            regs: HashMap::new(),
            stack: Vec::new(),
            mem: HashMap::new(),
            steps: 0,
            step_limit: 100_000,
            custom_ops: HashMap::new(),
            interrupt_handlers: HashMap::new(),
            syscall_handlers: HashMap::new(),
            loaded_plugins: Vec::new(),
        }
    }

    fn mask(&self, v: u64) -> u64 {
        if self.bits >= 64 {
            v
        } else {
            v & ((1u64 << self.bits) - 1)
        }
    }

    pub fn reg(&self, name: &str) -> u64 {
        self.regs.get(name).copied().unwrap_or(0)
    }

    pub fn set_reg(&mut self, name: &str, value: u64) {
        self.regs.insert(name.to_string(), self.mask(value));
    }

    pub fn read_mem(&self, addr: u64, size: usize) -> u64 {
        let mut v = 0u64;
        for i in 0..size {
            v |= (self.mem.get(&(addr + i as u64)).copied().unwrap_or(0) as u64) << (8 * i);
        }
        v
    }

    pub fn write_mem(&mut self, addr: u64, value: u64, size: usize) {
        for i in 0..size {
            self.mem
                .insert(addr + i as u64, ((value >> (8 * i)) & 0xff) as u8);
        }
    }

    fn resolve(&self, item: Item) -> u64 {
        match item {
            Item::Val(v) => v,
            Item::Reg(name) => self.reg(&name),
        }
    }

    fn pop(&mut self) -> Result<Item> {
        self.stack.pop().ok_or(Error::StackUnderflow)
    }

    /// Pop one raw stack item (value or register reference), for
    /// plugin ops that rearrange the stack (e.g. forth `OVER`).
    pub fn pop_item(&mut self) -> Result<Item> {
        self.pop()
    }

    /// Push one raw stack item, for plugin ops that rearrange the stack.
    pub fn push_item(&mut self, item: Item) {
        self.stack.push(item);
    }

    /// Register a plugin custom op (the reference's `r_esil_set_op`).
    pub fn register_op(&mut self, name: &str, op: EsilOp) {
        self.custom_ops.insert(name.to_string(), op);
    }

    /// Remove a plugin custom op (the reference's `r_esil_del_op`).
    pub fn unregister_op(&mut self, name: &str) {
        self.custom_ops.remove(name);
    }

    /// True when a custom op with this name is registered.
    pub fn has_op(&self, name: &str) -> bool {
        self.custom_ops.contains_key(name)
    }

    /// Register an interrupt handler (the reference's
    /// `r_esil_set_interrupt`).
    pub fn register_interrupt(&mut self, intr: u32, handler: EsilHandler) {
        self.interrupt_handlers.insert(intr, handler);
    }

    /// Remove an interrupt handler (the reference's
    /// `r_esil_del_interrupt`).
    pub fn unregister_interrupt(&mut self, intr: u32) {
        self.interrupt_handlers.remove(&intr);
    }

    /// Register a syscall handler (the reference's
    /// `r_esil_set_syscall`).
    pub fn register_syscall(&mut self, sysc: u32, handler: EsilHandler) {
        self.syscall_handlers.insert(sysc, handler);
    }

    /// Remove a syscall handler (the reference's
    /// `r_esil_del_syscall`).
    pub fn unregister_syscall(&mut self, sysc: u32) {
        self.syscall_handlers.remove(&sysc);
    }

    /// Run the interrupt handler for `intr`, if one is registered.
    /// Returns true when a handler ran (the reference fires
    /// interrupt handlers from ESIL `TRAP` handling).
    pub fn trigger_interrupt(&mut self, intr: u32) -> Result<bool> {
        if let Some(handler) = self.interrupt_handlers.get(&intr).copied() {
            handler(self, intr)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Run the syscall handler for `sysc`, if one is registered.
    /// Returns true when a handler ran.
    pub fn trigger_syscall(&mut self, sysc: u32) -> Result<bool> {
        if let Some(handler) = self.syscall_handlers.get(&sysc).copied() {
            handler(self, sysc)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Names of the plugins currently activated on this machine,
    /// in activation order.
    pub fn loaded_plugins(&self) -> &[&'static str] {
        &self.loaded_plugins
    }

    /// Record a plugin activation (called by `activate_plugin`).
    pub(crate) fn mark_plugin_loaded(&mut self, name: &'static str) {
        if !self.loaded_plugins.contains(&name) {
            self.loaded_plugins.push(name);
        }
    }

    /// Forget a plugin activation (called by `deactivate_plugin`).
    pub(crate) fn mark_plugin_unloaded(&mut self, name: &str) {
        self.loaded_plugins.retain(|n| *n != name);
    }

    fn pop_val(&mut self) -> Result<u64> {
        let item = self.pop()?;
        Ok(self.resolve(item))
    }

    fn push(&mut self, v: u64) {
        self.stack.push(Item::Val(self.mask(v)));
    }

    fn binop(&mut self, op: &str) -> Result<()> {
        let b = self.pop_val()?;
        let a = self.pop_val()?;
        let v = match op {
            "+" => a.wrapping_add(b),
            "-" => a.wrapping_sub(b),
            "*" => a.wrapping_mul(b),
            "/" => {
                if b == 0 {
                    return Err(Error::DivisionByZero);
                }
                a / b
            }
            "%" => {
                if b == 0 {
                    return Err(Error::DivisionByZero);
                }
                a % b
            }
            "&" => a & b,
            "|" => a | b,
            "^" => a ^ b,
            "<<" => a.wrapping_shl(b as u32),
            ">>" => a.wrapping_shr(b as u32),
            "==" => u64::from(a == b),
            "<" => u64::from(a < b),
            ">" => u64::from(a > b),
            "<=" => u64::from(a <= b),
            ">=" => u64::from(a >= b),
            "!=" => u64::from(a != b),
            _ => return Err(Error::UnknownToken(op.to_string())),
        };
        self.push(v);
        Ok(())
    }

    /// Evaluate one ESIL string. `?{...}` runs the braced block only when
    /// the popped condition is non-zero; `[n]` loads `n` bytes from memory.
    pub fn eval(&mut self, esil: &str) -> Result<()> {
        let tokens: Vec<&str> = esil
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        let mut i = 0;
        while i < tokens.len() {
            self.steps += 1;
            if self.steps > self.step_limit {
                return Err(Error::StepLimitExceeded);
            }
            let tok = tokens[i];
            i += 1;
            match tok {
                "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>" | "==" | "<" | ">"
                | "<=" | ">=" | "!=" => self.binop(tok)?,
                "=" => {
                    let dst = self.pop()?;
                    let val = self.pop_val()?;
                    match dst {
                        Item::Reg(name) => self.set_reg(&name, val),
                        Item::Val(addr) => {
                            return Err(Error::InvalidOperand(format!(
                                "cannot assign to address {addr:#x}"
                            )));
                        }
                    }
                }
                "++" => {
                    let v = self.pop_val()?;
                    self.push(v.wrapping_add(1));
                }
                "--" => {
                    let v = self.pop_val()?;
                    self.push(v.wrapping_sub(1));
                }
                "!" => {
                    let v = self.pop_val()?;
                    self.push(u64::from(v == 0));
                }
                "~" => {
                    let v = self.pop_val()?;
                    self.push(!v);
                }
                "DUP" => {
                    let v = self.stack.last().cloned().ok_or(Error::StackUnderflow)?;
                    self.stack.push(v);
                }
                "POP" => {
                    self.pop()?;
                }
                "CLEAR" => self.stack.clear(),
                _ => {
                    // Plugin custom ops (e.g. forth `OVER`, dummy
                    // `dummy_op`) run before the token is treated as
                    // a register or number.
                    if let Some(op) = self.custom_ops.get(tok).copied() {
                        op(self)?;
                    } else if tok.starts_with("?{") {
                        let cond = self.pop_val()?;
                        let body = tok.trim_start_matches("?{").trim_end_matches('}');
                        if cond != 0 {
                            self.eval(body)?;
                        }
                    } else if tok.starts_with('[') && tok.ends_with(']') {
                        let size: usize = tok[1..tok.len() - 1].parse().map_err(|_| {
                            Error::InvalidOperand(format!("bad memory size in {tok}"))
                        })?;
                        let addr = self.pop_val()?;
                        self.push(self.read_mem(addr, size));
                    } else if let Some(reg) = tok.strip_suffix("++") {
                        let v = self.reg(reg);
                        self.set_reg(reg, v.wrapping_add(1));
                    } else if let Some(reg) = tok.strip_suffix("--") {
                        let v = self.reg(reg);
                        self.set_reg(reg, v.wrapping_sub(1));
                    } else if let Some(num) = parse_number(tok) {
                        self.push(num);
                    } else {
                        self.stack.push(Item::Reg(tok.to_string()));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn assign(&mut self, reg: &str, value_esil: &str) -> Result<u64> {
        self.eval(value_esil)?;
        let v = self.pop_val()?;
        self.set_reg(reg, v);
        Ok(v)
    }

    pub fn stack_values(&self) -> Vec<u64> {
        self.stack
            .iter()
            .map(|item| match item {
                Item::Val(v) => *v,
                Item::Reg(name) => self.reg(name),
            })
            .collect()
    }
}

fn parse_number(tok: &str) -> Option<u64> {
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if !tok.is_empty() && tok.chars().all(|c| c.is_ascii_digit()) {
        tok.parse().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic() {
        let mut m = Machine::new(64);
        m.eval("3,4,+,5,*").unwrap();
        assert_eq!(m.stack_values(), vec![35]);
    }

    #[test]
    fn register_assign() {
        let mut m = Machine::new(64);
        m.eval("10,rax,=").unwrap();
        assert_eq!(m.reg("rax"), 10);
        m.eval("rax,1,+").unwrap();
        assert_eq!(m.stack_values(), vec![11]);
    }

    #[test]
    fn compare_and_conditional() {
        let mut m = Machine::new(64);
        m.eval("2,2,==").unwrap();
        assert_eq!(m.stack_values(), vec![1]);
        m.eval("1,?{42}").unwrap();
        assert_eq!(m.stack_values(), vec![1, 42]);
        m.eval("0,?{99}").unwrap();
        assert_eq!(m.stack_values(), vec![1, 42]);
    }

    #[test]
    fn memory_load() {
        let mut m = Machine::new(64);
        m.write_mem(0x1000, 0x1122334455667788, 8);
        m.eval("0x1000,[8]").unwrap();
        assert_eq!(m.stack_values(), vec![0x1122334455667788]);
    }

    #[test]
    fn underflow_and_div_zero() {
        let mut m = Machine::new(64);
        assert!(m.eval("+").is_err());
        assert!(m.eval("1,0,/").is_err());
    }

    #[test]
    fn step_limit() {
        let mut m = Machine::new(64);
        m.step_limit = 3;
        assert!(m.eval("1,2,3,4,5").is_err());
    }
}

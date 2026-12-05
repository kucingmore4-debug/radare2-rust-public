//! Core debugger types: process ids, registers, memory, breakpoints.

use std::collections::HashMap;
use std::fmt;

/// Process identifier.
pub type Pid = u32;

/// A breakpoint: an address plus the original byte it replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub addr: u64,
    /// Original byte at the address (for software breakpoints).
    pub orig_byte: Option<u8>,
    pub enabled: bool,
    pub hits: u64,
}

impl Breakpoint {
    pub fn new(addr: u64) -> Self {
        Self {
            addr,
            orig_byte: None,
            enabled: true,
            hits: 0,
        }
    }
}

/// Register set. Kept as a name -> value map so x86-64 and AArch64
/// share one type; helpers cover the common registers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registers {
    pub values: HashMap<String, u64>,
}

impl Registers {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<u64> {
        self.values.get(&name.to_ascii_lowercase()).copied()
    }

    pub fn set(&mut self, name: &str, value: u64) {
        self.values.insert(name.to_ascii_lowercase(), value);
    }

    pub fn pc(&self) -> Option<u64> {
        self.get("rip").or_else(|| self.get("pc"))
    }

    pub fn set_pc(&mut self, value: u64) {
        if self.values.contains_key("rip") {
            self.set("rip", value);
        } else if self.values.contains_key("pc") {
            self.set("pc", value);
        } else {
            self.set("rip", value);
        }
    }

    pub fn sp(&self) -> Option<u64> {
        self.get("rsp").or_else(|| self.get("sp"))
    }

    pub fn x86_64_default() -> Self {
        let mut r = Self::new();
        for name in [
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "r8", "r9", "r10",
            "r11", "r12", "r13", "r14", "r15", "eflags",
        ] {
            r.set(name, 0);
        }
        r
    }

    pub fn aarch64_default() -> Self {
        let mut r = Self::new();
        for i in 0..31 {
            r.set(&format!("x{i}"), 0);
        }
        r.set("sp", 0);
        r.set("pc", 0);
        r.set("lr", 0);
        r
    }
}

/// A mapped memory region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub name: Option<String>,
}

impl MemoryRegion {
    pub fn contains(&self, addr: u64) -> bool {
        (self.start..self.end).contains(&addr)
    }

    pub fn is_readable(&self) -> bool {
        self.perms.contains('r')
    }

    pub fn is_writable(&self) -> bool {
        self.perms.contains('w')
    }

    pub fn is_executable(&self) -> bool {
        self.perms.contains('x')
    }
}

impl fmt::Display for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:#x}-{:#x} {} {}",
            self.start,
            self.end,
            self.perms,
            self.name.as_deref().unwrap_or("")
        )
    }
}

/// Why a debugged process stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    Breakpoint(u64),
    SingleStep,
    Signal(i32),
    Exited(i32),
    Killed(i32),
    /// Stopped for another reason (e.g. syscall, clone).
    Other(String),
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StopReason::Breakpoint(a) => write!(f, "breakpoint at {a:#x}"),
            StopReason::SingleStep => write!(f, "single step"),
            StopReason::Signal(s) => write!(f, "signal {s}"),
            StopReason::Exited(c) => write!(f, "exited with code {c}"),
            StopReason::Killed(s) => write!(f, "killed by signal {s}"),
            StopReason::Other(m) => write!(f, "{m}"),
        }
    }
}

/// Process state from the debugger's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessState {
    Running,
    Stopped,
    Exited,
    NotStarted,
}

/// Errors from debugger operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugError {
    NotAttached,
    AlreadyAttached,
    NoSuchProcess(Pid),
    NoSuchBreakpoint(u64),
    MemoryAccess(u64, String),
    Unsupported(String),
    Io(String),
    Backend(String),
}

impl fmt::Display for DebugError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAttached => write!(f, "no process attached"),
            Self::AlreadyAttached => write!(f, "already attached to a process"),
            Self::NoSuchProcess(p) => write!(f, "no such process: {p}"),
            Self::NoSuchBreakpoint(a) => write!(f, "no breakpoint at {a:#x}"),
            Self::MemoryAccess(a, m) => write!(f, "memory access at {a:#x}: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
            Self::Backend(m) => write!(f, "backend error: {m}"),
        }
    }
}

impl std::error::Error for DebugError {}

pub type DebugResult<T> = Result<T, DebugError>;

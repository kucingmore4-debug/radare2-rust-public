//! Emulated backend: an in-memory process for tests and for driving
//! the debugger API without a real target. The "program" is a list of
//! steps the emulated CPU performs; each step advances the pc by one
//! instruction and optionally runs a hook.

use crate::backend::DebuggerBackend;
use crate::types::{
    Breakpoint, DebugError, DebugResult, MemoryRegion, Pid, ProcessState, Registers, StopReason,
};
use std::collections::HashMap;

/// One emulated instruction: advances pc and may touch regs/memory.
pub type EmuStep = Box<dyn Fn(&mut Registers, &mut HashMap<u64, u8>) + Send + Sync>;

/// An in-memory process: flat byte memory, registers, breakpoints.
pub struct EmulatedProcess {
    pid: Option<Pid>,
    state: ProcessState,
    regs: Registers,
    /// Sparse byte memory.
    mem: HashMap<u64, u8>,
    breakpoints: HashMap<u64, Breakpoint>,
    /// Optional per-address step hooks, keyed by pc.
    hooks: HashMap<u64, EmuStep>,
    /// Instruction size used when no hook is set.
    insn_size: u64,
    next_pid: Pid,
}

impl EmulatedProcess {
    pub fn new() -> Self {
        Self {
            pid: None,
            state: ProcessState::NotStarted,
            regs: Registers::x86_64_default(),
            mem: HashMap::new(),
            breakpoints: HashMap::new(),
            hooks: HashMap::new(),
            insn_size: 1,
            next_pid: 1000,
        }
    }

    pub fn with_regs(mut self, regs: Registers) -> Self {
        self.regs = regs;
        self
    }

    pub fn with_insn_size(mut self, size: u64) -> Self {
        self.insn_size = size.max(1);
        self
    }

    /// Run a hook when the pc reaches `addr`.
    pub fn on_step<F>(&mut self, addr: u64, hook: F)
    where
        F: Fn(&mut Registers, &mut HashMap<u64, u8>) + Send + Sync + 'static,
    {
        self.hooks.insert(addr, Box::new(hook));
    }

    fn check_attached(&self) -> DebugResult<()> {
        if self.pid.is_none() {
            return Err(DebugError::NotAttached);
        }
        Ok(())
    }

    fn pc(&self) -> u64 {
        self.regs.pc().unwrap_or(0)
    }

    fn run_hook(&mut self) {
        let pc = self.pc();
        // Take the hook out briefly to avoid borrowing `self` twice.
        if let Some(hook) = self.hooks.remove(&pc) {
            hook(&mut self.regs, &mut self.mem);
            self.hooks.insert(pc, hook);
        }
    }

    fn step_once(&mut self) -> DebugResult<StopReason> {
        self.check_attached()?;
        let pc = self.pc();
        if let Some(bp) = self.breakpoints.get_mut(&pc)
            && bp.enabled
        {
            bp.hits += 1;
            self.state = ProcessState::Stopped;
            return Ok(StopReason::Breakpoint(pc));
        }
        self.run_hook();
        let next = self.pc().wrapping_add(self.insn_size);
        self.regs.set_pc(next);
        self.state = ProcessState::Stopped;
        Ok(StopReason::SingleStep)
    }
}

impl Default for EmulatedProcess {
    fn default() -> Self {
        Self::new()
    }
}

impl DebuggerBackend for EmulatedProcess {
    fn name(&self) -> &'static str {
        "emulated"
    }

    fn attach(&mut self, pid: Pid) -> DebugResult<()> {
        if self.pid.is_some() {
            return Err(DebugError::AlreadyAttached);
        }
        self.pid = Some(pid);
        self.state = ProcessState::Stopped;
        Ok(())
    }

    fn spawn(&mut self, _path: &str, _args: &[&str]) -> DebugResult<Pid> {
        if self.pid.is_some() {
            return Err(DebugError::AlreadyAttached);
        }
        let pid = self.next_pid;
        self.next_pid += 1;
        self.pid = Some(pid);
        self.state = ProcessState::Stopped;
        self.regs.set_pc(0x1000);
        Ok(pid)
    }

    fn detach(&mut self, _kill: bool) -> DebugResult<()> {
        self.check_attached()?;
        self.pid = None;
        self.state = ProcessState::NotStarted;
        Ok(())
    }

    fn pid(&self) -> Option<Pid> {
        self.pid
    }

    fn state(&self) -> ProcessState {
        self.state
    }

    fn cont(&mut self) -> DebugResult<StopReason> {
        self.check_attached()?;
        self.state = ProcessState::Running;
        // Run until a breakpoint, or 10k steps as a safety bound.
        for _ in 0..10_000 {
            let pc = self.pc();
            if let Some(bp) = self.breakpoints.get(&pc)
                && bp.enabled
            {
                let bp = self.breakpoints.get_mut(&pc).unwrap();
                bp.hits += 1;
                self.state = ProcessState::Stopped;
                return Ok(StopReason::Breakpoint(pc));
            }
            self.run_hook();
            self.regs.set_pc(pc.wrapping_add(self.insn_size));
        }
        self.state = ProcessState::Stopped;
        Ok(StopReason::Other("step limit reached".into()))
    }

    fn step(&mut self) -> DebugResult<StopReason> {
        // A step from a breakpoint first moves past it.
        let pc = self.pc();
        if self
            .breakpoints
            .get(&pc)
            .map(|b| b.enabled)
            .unwrap_or(false)
        {
            self.run_hook();
            self.regs.set_pc(pc.wrapping_add(self.insn_size));
            self.state = ProcessState::Stopped;
            return Ok(StopReason::SingleStep);
        }
        self.step_once()
    }

    fn add_breakpoint(&mut self, addr: u64) -> DebugResult<Breakpoint> {
        self.check_attached()?;
        let orig = self.mem.get(&addr).copied();
        let bp = Breakpoint {
            addr,
            orig_byte: orig,
            enabled: true,
            hits: 0,
        };
        self.breakpoints.insert(addr, bp.clone());
        Ok(bp)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> DebugResult<()> {
        self.check_attached()?;
        if self.breakpoints.remove(&addr).is_none() {
            return Err(DebugError::NoSuchBreakpoint(addr));
        }
        Ok(())
    }

    fn breakpoints(&self) -> Vec<Breakpoint> {
        let mut bps: Vec<_> = self.breakpoints.values().cloned().collect();
        bps.sort_by_key(|b| b.addr);
        bps
    }

    fn read_regs(&self) -> DebugResult<Registers> {
        self.check_attached()?;
        Ok(self.regs.clone())
    }

    fn write_regs(&mut self, regs: &Registers) -> DebugResult<()> {
        self.check_attached()?;
        self.regs = regs.clone();
        Ok(())
    }

    fn read_mem(&self, addr: u64, len: usize) -> DebugResult<Vec<u8>> {
        self.check_attached()?;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(*self.mem.get(&(addr + i as u64)).unwrap_or(&0));
        }
        Ok(out)
    }

    fn write_mem(&mut self, addr: u64, data: &[u8]) -> DebugResult<()> {
        self.check_attached()?;
        for (i, b) in data.iter().enumerate() {
            self.mem.insert(addr + i as u64, *b);
        }
        Ok(())
    }

    fn memory_map(&self) -> DebugResult<Vec<MemoryRegion>> {
        self.check_attached()?;
        let mut regions: Vec<MemoryRegion> = Vec::new();
        if !self.mem.is_empty() {
            let min = *self.mem.keys().min().unwrap();
            let max = *self.mem.keys().max().unwrap();
            regions.push(MemoryRegion {
                start: min & !0xfff,
                end: (max | 0xfff) + 1,
                perms: "rw-".into(),
                name: Some("[emulated]".into()),
            });
        }
        regions.push(MemoryRegion {
            start: 0x1000,
            end: 0x2000,
            perms: "r-x".into(),
            name: Some("[text]".into()),
        });
        Ok(regions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::DebuggerBackend;

    #[test]
    fn emulated_attach_step_breakpoint() {
        let mut proc = EmulatedProcess::new();
        assert!(proc.read_regs().is_err());
        let pid = proc.spawn("/bin/true", &[]).unwrap();
        assert_eq!(proc.pid(), Some(pid));
        assert_eq!(proc.read_regs().unwrap().pc(), Some(0x1000));

        proc.write_mem(0x1000, &[0x90, 0x90, 0xcc]).unwrap();
        assert_eq!(proc.read_mem(0x1000, 3).unwrap(), vec![0x90, 0x90, 0xcc]);

        proc.add_breakpoint(0x1002).unwrap();
        assert_eq!(proc.cont().unwrap(), StopReason::Breakpoint(0x1002));
        assert_eq!(proc.breakpoints()[0].hits, 1);

        // Stepping from a breakpoint moves past it.
        assert_eq!(proc.step().unwrap(), StopReason::SingleStep);
        assert_eq!(proc.read_regs().unwrap().pc(), Some(0x1003));

        proc.remove_breakpoint(0x1002).unwrap();
        assert!(proc.remove_breakpoint(0x1002).is_err());
        proc.detach(false).unwrap();
        assert_eq!(proc.state(), ProcessState::NotStarted);
    }

    #[test]
    fn emulated_hook_runs() {
        let mut proc = EmulatedProcess::new();
        proc.spawn("/bin/true", &[]).unwrap();
        proc.on_step(0x1001, |regs, _| {
            regs.set("rax", 42);
        });
        proc.step().unwrap();
        proc.step().unwrap();
        assert_eq!(proc.read_regs().unwrap().get("rax"), Some(42));
    }
}

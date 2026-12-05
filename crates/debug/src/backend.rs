//! Backend trait: every process-control implementation speaks this.

use crate::types::{
    Breakpoint, DebugResult, MemoryRegion, Pid, ProcessState, Registers, StopReason,
};

/// Process control: attach/spawn, breakpoints, stepping, registers,
/// memory. Backends are single-process: one target at a time.
pub trait DebuggerBackend {
    /// Human-readable backend name (`ptrace`, `emulated`, ...).
    fn name(&self) -> &'static str;

    /// Attach to a running process.
    fn attach(&mut self, pid: Pid) -> DebugResult<()>;

    /// Spawn a process stopped at its entry point.
    fn spawn(&mut self, path: &str, args: &[&str]) -> DebugResult<Pid>;

    /// Detach (or kill, if `kill` is true) and release the target.
    fn detach(&mut self, kill: bool) -> DebugResult<()>;

    fn pid(&self) -> Option<Pid>;
    fn state(&self) -> ProcessState;

    /// Continue until a breakpoint, signal, or exit.
    fn cont(&mut self) -> DebugResult<StopReason>;

    /// Execute a single instruction.
    fn step(&mut self) -> DebugResult<StopReason>;

    /// Execute a single instruction, stepping over calls.
    fn step_over(&mut self) -> DebugResult<StopReason> {
        self.step()
    }

    /// Install a breakpoint; returns its address.
    fn add_breakpoint(&mut self, addr: u64) -> DebugResult<Breakpoint>;

    /// Remove a breakpoint, restoring the original byte.
    fn remove_breakpoint(&mut self, addr: u64) -> DebugResult<()>;

    fn breakpoints(&self) -> Vec<Breakpoint>;

    fn read_regs(&self) -> DebugResult<Registers>;
    fn write_regs(&mut self, regs: &Registers) -> DebugResult<()>;

    fn read_mem(&self, addr: u64, len: usize) -> DebugResult<Vec<u8>>;
    fn write_mem(&mut self, addr: u64, data: &[u8]) -> DebugResult<()>;

    /// Read a native word at `addr`.
    fn read_word(&self, addr: u64) -> DebugResult<u64> {
        let b = self.read_mem(addr, 8)?;
        Ok(u64::from_le_bytes(b.try_into().map_err(|_| {
            crate::types::DebugError::MemoryAccess(addr, "short read".into())
        })?))
    }

    fn write_word(&mut self, addr: u64, value: u64) -> DebugResult<()> {
        self.write_mem(addr, &value.to_le_bytes())
    }

    fn memory_map(&self) -> DebugResult<Vec<MemoryRegion>>;

    /// Wait for the next stop event (used after async continue).
    fn wait_stop(&mut self) -> DebugResult<StopReason> {
        self.cont()
    }
}

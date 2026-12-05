//! Process control: attach/spawn, breakpoints, step/continue,
//! registers and memory, over a pluggable backend.

pub mod backend;
pub mod bp;
pub mod emulated;
pub mod ptrace;
pub mod types;

pub use backend::DebuggerBackend;
pub use bp::{BP_PLUGINS, BpEntry, BpPlugin, bp_plugin, breakpoint_bytes};
pub use emulated::EmulatedProcess;
pub use ptrace::PtraceDebugger;
pub use types::{
    Breakpoint, DebugError, DebugResult, MemoryRegion, Pid, ProcessState, Registers, StopReason,
};

/// Open a debugger on a process: ptrace on Linux, emulated elsewhere
/// (or when `emulated` is requested).
pub fn open(pid: Option<Pid>, emulated: bool) -> Box<dyn DebuggerBackend> {
    if emulated {
        return Box::new(EmulatedProcess::new());
    }
    #[cfg(target_os = "linux")]
    {
        let mut dbg = PtraceDebugger::new();
        if let Some(pid) = pid {
            // Attach errors are the caller's problem to surface; the
            // debugger is still returned so they can inspect state.
            let _ = dbg.attach(pid);
        }
        Box::new(dbg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Box::new(EmulatedProcess::new())
    }
}

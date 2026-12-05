//! Linux ptrace backend (x86-64 and AArch64).
//!
//! Uses raw `extern "C"` calls only, so the crate stays dependency-free.
//! On non-Linux targets the same type exists but every operation
//! returns [`DebugError::Unsupported`].

use crate::backend::DebuggerBackend;
use crate::types::{
    Breakpoint, DebugError, DebugResult, MemoryRegion, Pid, ProcessState, Registers, StopReason,
};
use std::collections::HashMap;
use std::ffi::CString;
use std::os::raw::c_char;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::raw::{c_char, c_int, c_long, c_void};

    pub const PTRACE_TRACEME: c_long = 0;
    pub const PTRACE_PEEKDATA: c_long = 2;
    pub const PTRACE_POKEDATA: c_long = 5;
    pub const PTRACE_CONT: c_long = 7;
    pub const PTRACE_SINGLESTEP: c_long = 9;
    pub const PTRACE_GETREGS: c_long = 12;
    pub const PTRACE_SETREGS: c_long = 13;
    pub const PTRACE_ATTACH: c_long = 16;
    pub const PTRACE_DETACH: c_long = 17;
    pub const SIGTRAP: c_int = 5;
    pub const SIGSTOP: c_int = 19;

    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct UserRegs {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub rbp: u64,
        pub rbx: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rax: u64,
        pub rcx: u64,
        pub rdx: u64,
        pub rsi: u64,
        pub rdi: u64,
        pub orig_rax: u64,
        pub rip: u64,
        pub cs: u64,
        pub eflags: u64,
        pub rsp: u64,
        pub ss: u64,
        pub fs_base: u64,
        pub gs_base: u64,
        pub ds: u64,
        pub es: u64,
        pub fs: u64,
        pub gs: u64,
    }

    #[cfg(target_arch = "aarch64")]
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct UserRegs {
        pub regs: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
    }

    unsafe extern "C" {
        pub fn ptrace(request: c_long, pid: c_int, addr: *mut c_void, data: *mut c_void) -> c_long;
        pub fn fork() -> c_int;
        pub fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
        pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        pub fn kill(pid: c_int, sig: c_int) -> c_int;
        pub fn raise(sig: c_int) -> c_int;
        pub fn __errno_location() -> *mut c_int;
    }

    pub fn errno() -> i32 {
        unsafe { *__errno_location() }
    }

    pub fn ptrace_call(req: c_long, pid: Pid, addr: u64, data: u64) -> DebugResult<c_long> {
        let r = unsafe { ptrace(req, pid as c_int, addr as *mut c_void, data as *mut c_void) };
        if r == -1 {
            return Err(DebugError::Backend(format!(
                "ptrace {req} failed: errno {}",
                errno()
            )));
        }
        Ok(r)
    }

    pub fn wait_for_stop(pid: Pid) -> DebugResult<StopReason> {
        let mut status: c_int = 0;
        let r = unsafe { waitpid(pid as c_int, &mut status, 0) };
        if r == -1 {
            return Err(DebugError::Backend(format!(
                "waitpid failed: errno {}",
                errno()
            )));
        }
        Ok(decode_status(status))
    }

    pub fn decode_status(status: c_int) -> StopReason {
        if (status & 0x7f) == 0 {
            StopReason::Exited((status >> 8) & 0xff)
        } else if (status & 0x7f) != 0x7f {
            StopReason::Killed(status & 0x7f)
        } else {
            let sig = (status >> 8) & 0xff;
            if sig == SIGTRAP {
                StopReason::SingleStep
            } else {
                StopReason::Signal(sig)
            }
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn regs_to_struct(r: &Registers) -> UserRegs {
        let mut u = UserRegs::default();
        #[cfg(target_arch = "x86_64")]
        {
            macro_rules! get {
                ($n:expr) => {
                    r.get($n).unwrap_or(0)
                };
            }
            u.r15 = get!("r15");
            u.r14 = get!("r14");
            u.r13 = get!("r13");
            u.r12 = get!("r12");
            u.rbp = get!("rbp");
            u.rbx = get!("rbx");
            u.r11 = get!("r11");
            u.r10 = get!("r10");
            u.r9 = get!("r9");
            u.r8 = get!("r8");
            u.rax = get!("rax");
            u.rcx = get!("rcx");
            u.rdx = get!("rdx");
            u.rsi = get!("rsi");
            u.rdi = get!("rdi");
            u.rip = get!("rip");
            u.eflags = get!("eflags");
            u.rsp = get!("rsp");
        }
        #[cfg(target_arch = "aarch64")]
        {
            for i in 0..31 {
                u.regs[i] = r.get(&format!("x{i}")).unwrap_or(0);
            }
            u.sp = r.get("sp").unwrap_or(0);
            u.pc = r.get("pc").unwrap_or(0);
            u.pstate = r.get("pstate").unwrap_or(0);
        }
        u
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub fn struct_to_regs(u: &UserRegs) -> Registers {
        let mut r = Registers::new();
        #[cfg(target_arch = "x86_64")]
        {
            r.set("r15", u.r15);
            r.set("r14", u.r14);
            r.set("r13", u.r13);
            r.set("r12", u.r12);
            r.set("rbp", u.rbp);
            r.set("rbx", u.rbx);
            r.set("r11", u.r11);
            r.set("r10", u.r10);
            r.set("r9", u.r9);
            r.set("r8", u.r8);
            r.set("rax", u.rax);
            r.set("rcx", u.rcx);
            r.set("rdx", u.rdx);
            r.set("rsi", u.rsi);
            r.set("rdi", u.rdi);
            r.set("rip", u.rip);
            r.set("eflags", u.eflags);
            r.set("rsp", u.rsp);
        }
        #[cfg(target_arch = "aarch64")]
        {
            for i in 0..31 {
                r.set(&format!("x{i}"), u.regs[i]);
            }
            r.set("sp", u.sp);
            r.set("pc", u.pc);
            r.set("pstate", u.pstate);
            r.set("lr", u.regs[30]);
        }
        r
    }
}

/// Linux ptrace debugger for one process.
pub struct PtraceDebugger {
    pid: Option<Pid>,
    state: ProcessState,
    breakpoints: HashMap<u64, Breakpoint>,
}

impl PtraceDebugger {
    pub fn new() -> Self {
        Self {
            pid: None,
            state: ProcessState::NotStarted,
            breakpoints: HashMap::new(),
        }
    }

    fn check_attached(&self) -> DebugResult<Pid> {
        self.pid.ok_or(DebugError::NotAttached)
    }

    fn pc(&self) -> DebugResult<u64> {
        let regs = self.read_regs()?;
        regs.pc()
            .ok_or_else(|| DebugError::Backend("no pc register".into()))
    }

    /// Step over a breakpoint at the current pc: restore the original
    /// byte, single-step, then re-insert the breakpoint.
    #[cfg(target_os = "linux")]
    fn step_over_breakpoint(&mut self) -> DebugResult<()> {
        let pid = self.check_attached()?;
        let pc = self.pc()?;
        if let Some(bp) = self.breakpoints.get(&pc).cloned()
            && bp.enabled
        {
            self.write_word_raw(pid, pc, self.word_with_orig(pid, pc, &bp)?)?;
            linux::ptrace_call(linux::PTRACE_SINGLESTEP, pid, 0, 0)?;
            linux::wait_for_stop(pid)?;
            self.write_word_raw(pid, pc, self.word_with_int3(pid, pc)?)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn word_with_orig(&self, pid: Pid, addr: u64, bp: &Breakpoint) -> DebugResult<u64> {
        let word = self.read_word_raw(pid, addr)?;
        let orig = bp.orig_byte.unwrap_or((word & 0xff) as u8);
        Ok((word & !0xff) | u64::from(orig))
    }

    /// The 1-byte software-breakpoint opcode for this host's arch,
    /// from the bp plugin table (`x86` → `0xcc`) rather than
    /// hardcoded. The ptrace backend only ever patches a single
    /// byte, so only the 1-byte entries are usable here; other
    /// arches keep the previous hardcoded `0xcc`.
    #[cfg(target_os = "linux")]
    fn breakpoint_opcode() -> u8 {
        #[cfg(target_arch = "x86_64")]
        {
            crate::bp::breakpoint_bytes("x86", 0, 1, false)
                .and_then(|b| b.first().copied())
                .unwrap_or(0xcc)
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0xcc
        }
    }

    #[cfg(target_os = "linux")]
    fn word_with_int3(&self, pid: Pid, addr: u64) -> DebugResult<u64> {
        let word = self.read_word_raw(pid, addr)?;
        Ok((word & !0xff) | u64::from(Self::breakpoint_opcode()))
    }

    #[cfg(target_os = "linux")]
    fn read_word_raw(&self, pid: Pid, addr: u64) -> DebugResult<u64> {
        let r = linux::ptrace_call(linux::PTRACE_PEEKDATA, pid, addr, 0)?;
        Ok(r as u64)
    }

    #[cfg(target_os = "linux")]
    fn write_word_raw(&self, pid: Pid, addr: u64, word: u64) -> DebugResult<()> {
        linux::ptrace_call(linux::PTRACE_POKEDATA, pid, addr, word)?;
        Ok(())
    }
}

impl Default for PtraceDebugger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl DebuggerBackend for PtraceDebugger {
    fn name(&self) -> &'static str {
        "ptrace"
    }

    fn attach(&mut self, pid: Pid) -> DebugResult<()> {
        if self.pid.is_some() {
            return Err(DebugError::AlreadyAttached);
        }
        linux::ptrace_call(linux::PTRACE_ATTACH, pid, 0, 0)?;
        linux::wait_for_stop(pid)?;
        self.pid = Some(pid);
        self.state = ProcessState::Stopped;
        Ok(())
    }

    fn spawn(&mut self, path: &str, args: &[&str]) -> DebugResult<Pid> {
        if self.pid.is_some() {
            return Err(DebugError::AlreadyAttached);
        }
        let c_path = CString::new(path).map_err(|_| DebugError::Backend("bad path".into()))?;
        let c_args: Vec<CString> = std::iter::once(path)
            .chain(args.iter().copied())
            .map(|a| CString::new(a).map_err(|_| DebugError::Backend("bad arg".into())))
            .collect::<Result<_, _>>()?;
        let mut argv: Vec<*const c_char> = c_args.iter().map(|a| a.as_ptr()).collect();
        argv.push(std::ptr::null());
        let child = unsafe { linux::fork() };
        if child == -1 {
            return Err(DebugError::Backend(format!(
                "fork failed: errno {}",
                linux::errno()
            )));
        }
        if child == 0 {
            // Child: trace me, stop, then exec.
            unsafe {
                linux::ptrace_call(linux::PTRACE_TRACEME, 0, 0, 0).ok();
                linux::raise(linux::SIGSTOP);
                linux::execv(c_path.as_ptr(), argv.as_ptr());
                std::process::exit(127);
            }
        }
        let pid = child as Pid;
        linux::wait_for_stop(pid)?; // SIGSTOP before exec
        linux::ptrace_call(linux::PTRACE_CONT, pid, 0, 0)?;
        linux::wait_for_stop(pid)?; // SIGTRAP at exec entry
        self.pid = Some(pid);
        self.state = ProcessState::Stopped;
        Ok(pid)
    }

    fn detach(&mut self, kill: bool) -> DebugResult<()> {
        let pid = self.check_attached()?;
        if kill {
            unsafe {
                linux::kill(pid as i32, 9);
            }
            linux::wait_for_stop(pid).ok();
        } else {
            // Restore breakpoint bytes before detaching.
            let bps: Vec<Breakpoint> = self.breakpoints.values().cloned().collect();
            for bp in &bps {
                if bp.enabled {
                    let _ =
                        self.write_word_raw(pid, bp.addr, self.word_with_orig(pid, bp.addr, bp)?);
                }
            }
            linux::ptrace_call(linux::PTRACE_DETACH, pid, 0, 0)?;
        }
        self.pid = None;
        self.state = ProcessState::NotStarted;
        self.breakpoints.clear();
        Ok(())
    }

    fn pid(&self) -> Option<Pid> {
        self.pid
    }

    fn state(&self) -> ProcessState {
        self.state
    }

    fn cont(&mut self) -> DebugResult<StopReason> {
        let pid = self.check_attached()?;
        self.step_over_breakpoint()?;
        linux::ptrace_call(linux::PTRACE_CONT, pid, 0, 0)?;
        self.state = ProcessState::Running;
        let reason = linux::wait_for_stop(pid)?;
        self.state = match reason {
            StopReason::Exited(_) | StopReason::Killed(_) => ProcessState::Exited,
            _ => ProcessState::Stopped,
        };
        // A SIGTRAP stop at a breakpoint address is a breakpoint hit.
        if let StopReason::SingleStep = reason {
            let pc = self.pc().unwrap_or(0);
            let hit_addr = pc.wrapping_sub(1);
            if let Some(bp) = self.breakpoints.get_mut(&hit_addr)
                && bp.enabled
            {
                bp.hits += 1;
                let mut regs = self.read_regs()?;
                regs.set_pc(hit_addr);
                self.write_regs(&regs)?;
                return Ok(StopReason::Breakpoint(hit_addr));
            }
        }
        Ok(reason)
    }

    fn step(&mut self) -> DebugResult<StopReason> {
        let pid = self.check_attached()?;
        self.step_over_breakpoint()?;
        linux::ptrace_call(linux::PTRACE_SINGLESTEP, pid, 0, 0)?;
        let reason = linux::wait_for_stop(pid)?;
        self.state = ProcessState::Stopped;
        Ok(reason)
    }

    fn add_breakpoint(&mut self, addr: u64) -> DebugResult<Breakpoint> {
        let pid = self.check_attached()?;
        let word = self.read_word_raw(pid, addr)?;
        let orig = (word & 0xff) as u8;
        self.write_word_raw(
            pid,
            addr,
            (word & !0xff) | u64::from(Self::breakpoint_opcode()),
        )?;
        let bp = Breakpoint {
            addr,
            orig_byte: Some(orig),
            enabled: true,
            hits: 0,
        };
        self.breakpoints.insert(addr, bp.clone());
        Ok(bp)
    }

    fn remove_breakpoint(&mut self, addr: u64) -> DebugResult<()> {
        let pid = self.check_attached()?;
        let bp = self
            .breakpoints
            .remove(&addr)
            .ok_or(DebugError::NoSuchBreakpoint(addr))?;
        if bp.enabled {
            self.write_word_raw(pid, addr, self.word_with_orig(pid, addr, &bp)?)?;
        }
        Ok(())
    }

    fn breakpoints(&self) -> Vec<Breakpoint> {
        let mut bps: Vec<_> = self.breakpoints.values().cloned().collect();
        bps.sort_by_key(|b| b.addr);
        bps
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn read_regs(&self) -> DebugResult<Registers> {
        let pid = self.check_attached()?;
        let mut regs = linux::UserRegs::default();
        linux::ptrace_call(
            linux::PTRACE_GETREGS,
            pid,
            0,
            &mut regs as *mut linux::UserRegs as u64,
        )?;
        Ok(linux::struct_to_regs(&regs))
    }

    // Register layouts are only defined for x86-64 and AArch64; other
    // Linux targets attach and step but cannot read registers yet.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn read_regs(&self) -> DebugResult<Registers> {
        let _ = self.check_attached()?;
        Err(DebugError::Unsupported(
            "register access needs x86-64 or AArch64".into(),
        ))
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn write_regs(&mut self, regs: &Registers) -> DebugResult<()> {
        let pid = self.check_attached()?;
        let mut uregs = linux::regs_to_struct(regs);
        linux::ptrace_call(
            linux::PTRACE_SETREGS,
            pid,
            0,
            &mut uregs as *mut linux::UserRegs as u64,
        )?;
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn write_regs(&mut self, _regs: &Registers) -> DebugResult<()> {
        let _ = self.check_attached()?;
        Err(DebugError::Unsupported(
            "register access needs x86-64 or AArch64".into(),
        ))
    }

    fn read_mem(&self, addr: u64, len: usize) -> DebugResult<Vec<u8>> {
        let pid = self.check_attached()?;
        let mut out = Vec::with_capacity(len);
        let mut cur = addr & !7;
        let skip = (addr - cur) as usize;
        while out.len() < len + skip {
            let word = self.read_word_raw(pid, cur)?;
            out.extend_from_slice(&word.to_le_bytes());
            cur += 8;
        }
        out.drain(..skip);
        out.truncate(len);
        Ok(out)
    }

    fn write_mem(&mut self, addr: u64, data: &[u8]) -> DebugResult<()> {
        let pid = self.check_attached()?;
        let mut cur = addr & !7;
        let mut idx = 0usize;
        // Partial first word.
        if !addr.is_multiple_of(8) {
            let mut word = self.read_word_raw(pid, cur)?.to_le_bytes();
            while idx < data.len() && !(addr as usize + idx).is_multiple_of(8) {
                word[((addr + idx as u64) % 8) as usize] = data[idx];
                idx += 1;
            }
            self.write_word_raw(pid, cur, u64::from_le_bytes(word))?;
            cur += 8;
        }
        while idx + 8 <= data.len() {
            self.write_word_raw(
                pid,
                cur,
                u64::from_le_bytes(data[idx..idx + 8].try_into().unwrap()),
            )?;
            idx += 8;
            cur += 8;
        }
        if idx < data.len() {
            let mut word = self.read_word_raw(pid, cur)?.to_le_bytes();
            for (i, b) in data[idx..].iter().enumerate() {
                word[i] = *b;
            }
            self.write_word_raw(pid, cur, u64::from_le_bytes(word))?;
        }
        Ok(())
    }

    fn memory_map(&self) -> DebugResult<Vec<MemoryRegion>> {
        let pid = self.check_attached()?;
        let path = format!("/proc/{pid}/maps");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| DebugError::Io(format!("cannot read {path}: {e}")))?;
        let mut regions = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            let Some((start, end)) = range.split_once('-') else {
                continue;
            };
            let start = u64::from_str_radix(start, 16).unwrap_or(0);
            let end = u64::from_str_radix(end, 16).unwrap_or(0);
            // Skip offset/dev/inode, keep the pathname if present.
            let name = parts.nth(3).map(|s| s.to_string());
            regions.push(MemoryRegion {
                start,
                end,
                perms: perms.to_string(),
                name,
            });
        }
        Ok(regions)
    }
}

#[cfg(not(target_os = "linux"))]
impl DebuggerBackend for PtraceDebugger {
    fn name(&self) -> &'static str {
        "ptrace"
    }

    fn attach(&mut self, _pid: Pid) -> DebugResult<()> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn spawn(&mut self, _path: &str, _args: &[&str]) -> DebugResult<Pid> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn detach(&mut self, _kill: bool) -> DebugResult<()> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn pid(&self) -> Option<Pid> {
        None
    }

    fn state(&self) -> ProcessState {
        ProcessState::NotStarted
    }

    fn cont(&mut self) -> DebugResult<StopReason> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn step(&mut self) -> DebugResult<StopReason> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn add_breakpoint(&mut self, _addr: u64) -> DebugResult<Breakpoint> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn remove_breakpoint(&mut self, _addr: u64) -> DebugResult<()> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn breakpoints(&self) -> Vec<Breakpoint> {
        Vec::new()
    }

    fn read_regs(&self) -> DebugResult<Registers> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn write_regs(&mut self, _regs: &Registers) -> DebugResult<()> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn read_mem(&self, _addr: u64, _len: usize) -> DebugResult<Vec<u8>> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn write_mem(&mut self, _addr: u64, _data: &[u8]) -> DebugResult<()> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }

    fn memory_map(&self) -> DebugResult<Vec<MemoryRegion>> {
        Err(DebugError::Unsupported("ptrace backend needs Linux".into()))
    }
}

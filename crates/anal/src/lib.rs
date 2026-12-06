use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

use r2arch::{Arch, Disassembler, Endian, FlowInsn, FlowStream, InsnType, Instruction};
use serde::{Deserialize, Serialize};

pub mod demangle;
pub mod error;
pub use error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub addr: u64,
    pub size: u64,
    pub insns: Vec<Instruction>,
    pub successors: Vec<u64>,
}

impl BasicBlock {
    pub fn end(&self) -> u64 {
        self.addr + self.size
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub addr: u64,
    pub name: String,
    pub size: u64,
    pub blocks: Vec<BasicBlock>,
    pub calls: Vec<u64>,
}

impl Function {
    pub fn insn_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XrefKind {
    Call,
    Jump,
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
}

fn is_prologue(insns: &[Instruction]) -> bool {
    if insns.is_empty() {
        return false;
    }
    let first = &insns[0];
    r2arch::prologue_flags(&first.mnemonic, &first.operands).0
}

fn is_strong_prologue(insn: &Instruction) -> bool {
    r2arch::prologue_flags(&insn.mnemonic, &insn.operands).1
}

/// The 4-byte (or 2-byte Thumb) word at `addr` in `bytes`, if in range.
fn word_at(bytes: &[u8], base: u64, addr: u64, arch: Arch) -> Option<u32> {
    let off = (addr.checked_sub(base)?) as usize;
    if arch == Arch::ArmThumb {
        let b = bytes.get(off..off + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]) as u32)
    } else {
        let b = bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// AArch64 `stp` of a callee-saved pair (`x19`..`x28`) off the stack
/// pointer: a prologue form the flag table does not know. Thunks start
/// with it (`stp x20, x19, [sp, #0x10]`), and only the 64-bit
/// offset/pre-index/post-index forms with Rn == sp count.
fn is_callee_saved_stp_word(arch: Arch, word: u32) -> bool {
    if arch != Arch::Aarch64 {
        return false;
    }
    if (word & 0xffc0_0000) != 0xa900_0000
        && (word & 0xffc0_0000) != 0xa980_0000
        && (word & 0xffc0_0000) != 0xa8c0_0000
    {
        return false;
    }
    let rn = (word >> 5) & 0x1f;
    let rt = word & 0x1f;
    let rt2 = (word >> 10) & 0x1f;
    rn == 31 && (19..=28).contains(&rt) && (19..=28).contains(&rt2)
}

/// AArch64 `str` of a callee-saved register (`x19`..`x28`) with
/// pre-index writeback off the stack pointer (`str x25, [sp,
/// #-0x40]!`): the single-register head of a split prologue whose
/// pair saves follow at `[sp, #0x10]` etc. Without it the scan
/// starts such functions 4 bytes late, at the first `stp`
/// (round 28: 26 such starts on arm64 libcocos, all reference
/// functions, each paired with an only-ours start 4 bytes later).
fn is_callee_saved_str_word(arch: Arch, word: u32) -> bool {
    if arch != Arch::Aarch64 {
        return false;
    }
    // STR Xt, [Xn, #imm]! : 1111 1000 000 imm9 11 Rn Rt.
    if (word & 0xffc0_0c00) != 0xf800_0c00 {
        return false;
    }
    let rn = (word >> 5) & 0x1f;
    let rt = word & 0x1f;
    rn == 31 && (19..=28).contains(&rt)
}

/// Whether `insn` can open a prologue sequence: a weak prologue
/// (`sub sp`, `stp x29, x30`, `addiu sp`) or, on ARM/Thumb, a
/// PC-relative load that precedes the frame save (`ldr Rd, [pc,
/// #imm]`). Address computations (`adr`, `adrp`, `ldr` literal) are
/// deliberately not prefixes: the reference starts such functions at
/// the following `sub sp`, not at the address load. The raw word is
/// needed because the short instruction carries no mnemonic.
fn is_prologue_prefix_short(arch: Arch, insn: &r2arch::ShortInsn, word: Option<u32>) -> bool {
    if insn.prologue {
        return true;
    }
    let Some(w) = word else {
        return false;
    };
    match arch {
        Arch::Arm => {
            // LDR Rt, [pc, #+/-imm]: bits 27-20 are 0x59/0x51, Rn=pc.
            let op = (w & 0x0ff0_0000) >> 20;
            let rn = (w >> 16) & 0xf;
            rn == 0xf && (op == 0x59 || op == 0x51)
        }
        Arch::ArmThumb => {
            // LDR Rt, [pc, #imm]: 01001 Rt imm8.
            (w & 0xf800) == 0x4800
        }
        Arch::Aarch64 => is_callee_saved_str_word(arch, w),
        _ => false,
    }
}

/// Whether a full instruction can open a prologue sequence: same as
/// `is_prologue_prefix_short`, read off the mnemonic and operands.
fn is_prologue_prefix_full(insn: &Instruction) -> bool {
    if is_prologue(std::slice::from_ref(insn)) {
        return true;
    }
    (insn.mnemonic == "ldr" && insn.operands.contains("[pc")) || is_callee_saved_str_full(insn)
}

/// Whether a full instruction is an AArch64 callee-saved
/// pre-index `str` (see `is_callee_saved_str_word`).
fn is_callee_saved_str_full(insn: &Instruction) -> bool {
    if insn.mnemonic != "str" || !insn.operands.contains("[sp, #-") || !insn.operands.ends_with('!')
    {
        return false;
    }
    let reg = insn.operands.split(',').next().map(str::trim);
    matches!(reg.and_then(|r| r.strip_prefix('x')).and_then(|r| r.parse::<u32>().ok()),
        Some(r) if (19..=28).contains(&r))
}

/// Whether the bytes of the instruction at `addr` are all zero:
/// zero padding between functions, not code. A strong prologue after
/// such padding still starts a function.
fn is_zero_bytes(bytes: &[u8], base: u64, addr: u64, size: usize) -> bool {
    let Some(off) = addr.checked_sub(base).map(|o| o as usize) else {
        return false;
    };
    let Some(b) = bytes.get(off..off + size) else {
        return false;
    };
    !b.is_empty() && b.iter().all(|&x| x == 0)
}

/// Whether a full instruction is an AArch64 callee-saved `stp`.
fn is_callee_saved_stp_full(insn: &Instruction) -> bool {
    if insn.mnemonic != "stp" || !insn.operands.contains("[sp") {
        return false;
    }
    let mut regs = insn.operands.split(',').take(2).map(str::trim);
    let reg = |s: Option<&str>| -> Option<u32> { s?.strip_prefix('x')?.parse().ok() };
    matches!((reg(regs.next()), reg(regs.next())), (Some(a), Some(b))
        if (19..=28).contains(&a) && (19..=28).contains(&b))
}

fn block_starts(insns: &[Instruction], func_end: u64) -> BTreeSet<u64> {
    let mut starts = BTreeSet::new();
    if let Some(first) = insns.first() {
        starts.insert(first.address);
    }
    for insn in insns {
        if insn.ty.is_control_flow() {
            if let Some(t) = insn.branch_target
                && t >= insns[0].address
                && t < func_end
            {
                starts.insert(t);
            }
            let next = insn.end_address();
            if next < func_end && insn.ty != InsnType::Jmp && insn.ty != InsnType::Ret {
                starts.insert(next);
            }
        }
    }
    starts
}

fn build_blocks(insns: &[Instruction], func_end: u64) -> Vec<BasicBlock> {
    let starts = block_starts(insns, func_end);
    let mut blocks = Vec::new();
    let mut cur: Vec<Instruction> = Vec::new();
    for insn in insns {
        if starts.contains(&insn.address) && !cur.is_empty() {
            blocks.push(finish_block(std::mem::take(&mut cur)));
        }
        cur.push(insn.clone());
        if insn.ty.is_control_flow() {
            blocks.push(finish_block(std::mem::take(&mut cur)));
        }
    }
    if !cur.is_empty() {
        blocks.push(finish_block(cur));
    }
    blocks
}

fn finish_block(insns: Vec<Instruction>) -> BasicBlock {
    let addr = insns.first().map(|i| i.address).unwrap_or(0);
    let size = insns.iter().map(|i| i.size() as u64).sum();
    let mut successors = Vec::new();
    if let Some(last) = insns.last() {
        match last.ty {
            InsnType::Ret => {}
            InsnType::Jmp => {
                if let Some(t) = last.branch_target {
                    successors.push(t);
                }
            }
            InsnType::Jcc => {
                if let Some(t) = last.branch_target {
                    successors.push(t);
                }
                successors.push(last.end_address());
            }
            InsnType::Call => successors.push(last.end_address()),
            _ => successors.push(last.end_address()),
        }
    }
    BasicBlock {
        addr,
        size,
        insns,
        successors,
    }
}

/// Split already-decoded instructions into functions starting at `starts`.
pub fn analyze_insns(insns: &[Instruction], starts: &[u64]) -> Vec<Function> {
    let mut out = Vec::new();
    let mut sorted: Vec<u64> = starts.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.is_empty() || insns.is_empty() {
        return out;
    }
    let mut bodies: Vec<Vec<Instruction>> = vec![Vec::new(); sorted.len()];
    let mut cur = 0usize;
    for insn in insns {
        while cur + 1 < sorted.len() && insn.address >= sorted[cur + 1] {
            cur += 1;
        }
        if insn.address >= sorted[cur] {
            bodies[cur].push(insn.clone());
        }
    }
    for (i, &start) in sorted.iter().enumerate() {
        let body = &bodies[i];
        if body.is_empty() {
            continue;
        }
        let end = sorted
            .get(i + 1)
            .copied()
            .unwrap_or_else(|| insns.last().map(|x| x.end_address()).unwrap_or(start));
        let blocks = build_blocks(body, end);
        let calls: Vec<u64> = body
            .iter()
            .filter(|x| x.ty == InsnType::Call)
            .filter_map(|x| x.branch_target)
            .collect();
        let size = body.iter().map(|x| x.size() as u64).sum();
        out.push(Function {
            addr: start,
            name: format!("fcn.{start:08x}"),
            size,
            blocks,
            calls,
        });
    }
    out
}

/// Discover functions in `bytes`: entry point, call targets, and prologues.
/// `endian` is the session's effective endianness (round 15): the
/// disassembly follows it, so a big-endian PowerPC sweep decodes
/// big-endian.
pub fn analyze(bytes: &[u8], arch: Arch, endian: Endian, base: u64) -> Result<Vec<Function>> {
    if bytes.is_empty() {
        return Err(Error::EmptyInput);
    }
    let dis = Disassembler::with_endian(arch, endian)?;
    let insns = dis.disassemble_tolerant(bytes, base)?;
    if insns.is_empty() {
        return Ok(Vec::new());
    }
    let mut starts = find_starts(&insns, bytes, base);
    starts.retain(|a| *a >= base && *a < base + bytes.len() as u64);
    Ok(analyze_insns(&insns, &starts))
}

/// Discover functions in `bytes`, returning only address and size.
/// Decodes into compact values and looks targets up by binary search,
/// so the sweep holds tens of bytes per instruction instead of a few
/// hundred, and the work stays linear in the instruction count.
pub fn analyze_summary(
    bytes: &[u8],
    arch: Arch,
    endian: Endian,
    base: u64,
) -> Result<Vec<(u64, u64)>> {
    analyze_summary_with_calls(
        bytes,
        arch,
        endian,
        base,
        false,
        &std::collections::HashSet::new(),
    )
    .map(|(fns, _, _)| fns)
}

/// (function address/size pairs, direct call targets)
pub type SummaryWithCalls = (Vec<(u64, u64)>, Vec<u64>, Vec<u64>);

/// Like `analyze_summary`, plus the direct call targets found in the sweep
/// and — only when `collect_jumps` is set — the control-flow-reachable
/// unconditional-jump targets (`b`, not `bl`): a `b` counts only if the
/// control-flow walk from a function start reaches it (a `b` byte pattern
/// in a literal pool or misdecoded data is not a real branch). The walk
/// costs a visited set over the whole section (round 64 measured +57 MiB
/// peak RSS on arm64 libcocos), so callers that do not need the jumps
/// pass `false` and skip it. The jumps are currently not consumed for
/// seeding (measured net-negative, see `seed_plt_functions` in r2core);
/// they are kept for the AArch64 control-flow walk / ICOD work. Jump
/// targets are returned unfiltered (they may lie outside the swept
/// section, in `.plt`); call targets are filtered to the section, as
/// before.
pub fn analyze_summary_with_calls(
    bytes: &[u8],
    arch: Arch,
    endian: Endian,
    base: u64,
    collect_jumps: bool,
    noreturn: &std::collections::HashSet<u64>,
) -> Result<SummaryWithCalls> {
    if bytes.is_empty() {
        return Err(Error::EmptyInput);
    }
    let dis = Disassembler::with_endian(arch, endian)?;
    let insns = dis.disassemble_tolerant_short(bytes, base)?;
    if insns.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    }
    let mut starts = find_starts_short(&insns, bytes, base, arch, noreturn);
    starts.retain(|a| *a >= base && *a < base + bytes.len() as u64);
    let end = base + bytes.len() as u64;
    let mut calls: Vec<u64> = insns
        .iter()
        .filter(|i| i.ty == InsnType::Call)
        .filter_map(|i| i.branch_target)
        .filter(|t| *t >= base && *t < end)
        .collect();
    calls.sort_unstable();
    calls.dedup();
    // Unconditional jumps only, and only from instructions the
    // control-flow walk reaches from a function start (see
    // below): a conditional branch to a stub is a tail call the
    // reference also follows, but no fixture shows one (all 66
    // `b`-reached stubs on arm64 libcocos are plain `b`).
    // Reachability matters: the linear stream decodes literal
    // pools and misdecoded data as instructions, so a `b` byte
    // pattern there is not a real branch — seeding those added
    // ~2,480 stubs the reference never lists. The reference
    // follows a `b` CODE ref only from a function its `af`
    // analyzed, i.e. from control-flow-reachable code.
    // Skipped unless the caller asked for jumps: the walk costs
    // a visited set over the whole section (round 64: +57 MiB
    // peak RSS on arm64 libcocos) and nothing consumes the
    // jumps yet.
    let mut jumps: Vec<u64> = Vec::new();
    if collect_jumps {
        let mut visited: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut stack: Vec<u64> = starts.clone();
        while let Some(addr) = stack.pop() {
            if !visited.insert(addr) {
                continue;
            }
            let Ok(idx) = insns.binary_search_by_key(&addr, |i| i.address) else {
                continue;
            };
            let insn = &insns[idx];
            match insn.ty {
                InsnType::Call => {
                    // Calls return: only the fall-through is
                    // reachable here (the callee is its own
                    // start, walked from there).
                    stack.push(insn.end_address());
                }
                InsnType::Jcc => {
                    if let Some(t) = insn.branch_target {
                        stack.push(t);
                    }
                    stack.push(insn.end_address());
                }
                InsnType::Jmp => {
                    if let Some(t) = insn.branch_target {
                        jumps.push(t);
                        stack.push(t);
                    }
                }
                InsnType::Ret => {}
                _ => {
                    stack.push(insn.end_address());
                }
            }
        }
    }
    jumps.sort_unstable();
    jumps.dedup();
    let mut out = Vec::with_capacity(starts.len());
    let mut sizes = vec![0u64; starts.len()];
    let mut cur = 0usize;
    for insn in &insns {
        while cur + 1 < starts.len() && insn.address >= starts[cur + 1] {
            cur += 1;
        }
        if insn.address >= starts[cur] {
            sizes[cur] += insn.size as u64;
        }
    }
    for (i, &start) in starts.iter().enumerate() {
        if sizes[i] > 0 {
            out.push((start, sizes[i]));
        }
    }
    Ok((out, calls, jumps))
}

/// Linear call-target sweep mirroring the reference's `_anal_calls`
/// (`aac`): a single pass over `bytes`, decoding one instruction at
/// a time and switching ARM/Thumb at hint addresses. `hints` is a
/// sorted list of `(address, is_thumb)`; `start_thumb` is the file's
/// config bits (16 for a Thumb file, 32 otherwise), the mode the
/// sweep starts each section in. A call is recorded only when the
/// previous instruction decoded cleanly (after an undecodable word
/// the next call is suppressed, as in the reference's `valid`
/// flag); 4 KiB all-zero or all-0xff blocks are skipped wholesale.
/// Targets are returned unfiltered: the caller keeps the ones in
/// executable sections and drops calls whose target reads all zero.
/// Direct call targets of the mode-aware linear sweep, as
/// `(target, callee_is_thumb)` pairs: a direct `bl` keeps the
/// caller's mode, while a `blx #imm` switches it, so the callee
/// runs in the mode the call implies. The sweep walks each
/// at the hints; it can lose sync inside a function (a literal pool,
/// a mode the hints do not cover), so callers re-sweep from the found
/// targets with `arm_expand_calls` to recover the calls the linear
/// pass missed — the reference's `aac` does the same recovery by
/// re-analyzing each call target as a function.
///
/// Mode switches are RANGED, not exact: the mode the decoder uses
/// comes from `r_anal_op`'s `archBits` lookup
/// (`libr/core/cio.c:347`, `r_core_arch_bits_at`), which takes the
/// last hint at or before the address (a section's bits win first,
/// but our sections carry none) — `_anal_calls`'s own exact
/// `setBits` is overwritten by that lookup on every decode. So the
/// mode changes as soon as the sweep passes a hint, even one it
/// steps over mid-instruction. That alone would flip the mode after
/// every hint and, on armeabi libcocos, turn the thumb-scan's hints
/// into ~4,900 phantom functions — the trap that saves it is the
/// codealign check in `r_anal_op` (`libr/anal/op.c:125`): with
/// bits 32 the address must be 4-aligned, with bits 16 2-aligned,
/// and a misaligned address fails the decode outright (`ret -1`)
/// and the sweep steps the `minop` frozen at the range start (4
/// for an ARM file, 2 for a Thumb file). A Thumb hint at a
/// 2-mod-4 address followed by a 32-bit hint at a 2-mod-4 address
/// therefore strands the sweep on 2-mod-4 addresses forever — on
/// armeabi libcocos a scan-written 16-bit hint at `0xeaeba4` and a
/// 32-bit hint at `0xeaebd8` leave a 333 KiB stretch
/// (`0xeaeb6c`–`0xf00584`) with zero calls, which is exactly the
/// gap that made our exact-hint sweep find ~5,320 targets the
/// reference never sees. The `valid` flag, the 4-byte ILL step on a
/// failed decode (including `udf`/`hint` mnemonics, which the
/// plugin rejects), and the 4 KiB zero/`0xff` block skip are the
/// same as in `_anal_calls`. Verified with an `r_anal_op` LD_PRELOAD
/// shim trace and a probe sweep over armeabi libcocos (round 17):
/// the faithful model reproduces the reference's scan-only `aac*`
/// target set exactly (15,534 vs 15,537 — 0 extra, the 3 missing
/// are calls from `.plt` stubs, which the sweep does not cover).
/// (The PLT scan is different again: it uses the reference's
/// post-`aa` hints with ranged lookup and finds exactly its
/// 12,117 PLT targets.)
/// A bulk-decode cursor over one disassembler's handle: one
/// `cs_disasm_iter` serves a whole linear run, pulled one instruction
/// at a time in exactly the order a per-instruction decode would
/// visit them, so the handle's Thumb IT-block state evolves
/// identically (the round-16 finding: the state lives in the handle
/// and a new iterator does not reset it). The stream is dropped and
/// reopened whenever the caller jumps to another address — a branch
/// target, a mode flip, a failure step — and reopening never resets
/// the handle state, so the decoded stream is the same as
/// `disassemble_one_flow` would produce at each address in turn
/// (pinned by the `flow_stream_matches_per_instruction` test).
/// When no stream is available for the disassembler (no capstone
/// handle, word-swapped input) each address is decoded on its own,
/// exactly as before.
struct FlowCursor<'a, 'b> {
    dis: &'a Disassembler,
    bytes: &'b [u8],
    base: u64,
    stream: Option<FlowStream<'a, 'b>>,
    /// Address the open stream decodes at next (`u64::MAX` when no
    /// stream is open or the open stream has stopped).
    at: u64,
}

impl<'a, 'b> FlowCursor<'a, 'b> {
    fn new(dis: &'a Disassembler, bytes: &'b [u8], base: u64) -> Self {
        FlowCursor {
            dis,
            bytes,
            base,
            stream: None,
            at: u64::MAX,
        }
    }

    /// Decode the instruction at `addr`, or None when it does not
    /// decode. Pulls from the open stream when it is positioned at
    /// `addr`, else reopens the stream there.
    fn decode_at(&mut self, addr: u64) -> Option<FlowInsn> {
        if self.at == addr
            && let Some(stream) = self.stream.as_mut()
        {
            return match stream.next_flow() {
                Some(insn) => {
                    self.at = insn.address.wrapping_add(insn.size as u64);
                    Some(insn)
                }
                None => {
                    // The stream stopped at `addr`: the instruction
                    // here does not decode. The caller steps away;
                    // a later decode elsewhere reopens the stream.
                    self.at = u64::MAX;
                    None
                }
            };
        }
        let off = addr.checked_sub(self.base)? as usize;
        if off >= self.bytes.len() {
            return None;
        }
        match self.dis.stream_flow(&self.bytes[off..], addr) {
            Some(mut stream) => {
                let insn = stream.next_flow()?;
                self.at = insn.address.wrapping_add(insn.size as u64);
                self.stream = Some(stream);
                Some(insn)
            }
            None => {
                self.stream = None;
                let end = (off + 16).min(self.bytes.len());
                self.dis
                    .disassemble_one_flow(&self.bytes[off..end], addr)
                    .ok()
                    .flatten()
            }
        }
    }
}

pub fn arm_calls_mode_aware(
    bytes: &[u8],
    base: u64,
    hints: &[(u64, bool)],
    start_thumb: bool,
) -> Vec<(u64, bool)> {
    let mut out: Vec<(u64, bool)> = Vec::new();
    if bytes.is_empty() {
        return out;
    }
    let Ok(arm) = Disassembler::new(Arch::Arm) else {
        return out;
    };
    let Ok(thumb) = Disassembler::new(Arch::ArmThumb) else {
        return out;
    };
    // One bulk cursor per mode handle: the sweep flips modes at
    // hints, and each handle keeps its own IT-block state.
    let mut arm_cursor = FlowCursor::new(&arm, bytes, base);
    let mut thumb_cursor = FlowCursor::new(&thumb, bytes, base);
    let end = base + bytes.len() as u64;
    // `_anal_calls` computes `minop` once per range from the
    // session bits at the range start; the sweep steps it on every
    // failed decode, including the codealign trap below.
    let minop_loop = if start_thumb { 2u64 } else { 4u64 };
    let mut addr = base;
    let mut hi = 0usize;
    let mut is_thumb = start_thumb;
    let mut valid = true;
    while addr < end {
        // Ranged bits: the last hint at or before this address
        // wins; with no hint yet the previous mode stands. The
        // sweep only moves forward and the hints are sorted, so a
        // running index is enough.
        while hi < hints.len() && hints[hi].0 <= addr {
            is_thumb = hints[hi].1;
            hi += 1;
        }
        // The reference's `r_anal_op` refuses to decode an address
        // misaligned for its mode (4 for ARM, 2 for Thumb) and
        // returns -1, so the sweep steps the frozen minop — and
        // can strand itself on the wrong grid until a hint flips
        // the mode back (see the doc comment above).
        let codealign = if is_thumb { 2u64 } else { 4u64 };
        if !addr.is_multiple_of(codealign) {
            valid = false;
            addr += minop_loop;
            continue;
        }
        let off = (addr - base) as usize;
        if end - addr >= 4096 {
            let block = &bytes[off..off + 4096];
            if block.iter().all(|b| *b == 0) || block.iter().all(|b| *b == 0xff) {
                addr += 4096;
                continue;
            }
        }
        let (minop, decoded) = if is_thumb {
            (2u64, thumb_cursor.decode_at(addr))
        } else {
            (4u64, arm_cursor.decode_at(addr))
        };
        match decoded {
            Some(insn) => {
                if insn.ty == InsnType::Invalid {
                    // The reference's plugin rejects `udf`/`hint`
                    // mnemonics as ILL with size 4, so the sweep
                    // steps 4 over the bad word even in Thumb mode
                    // — stepping `minop` (2 in Thumb) instead puts
                    // the sweep on a different grid.
                    valid = false;
                    addr += if end - addr >= 4 { 4 } else { minop_loop };
                    continue;
                }
                if valid
                    && insn.ty == InsnType::Call
                    && let Some(t) = insn.branch_target
                {
                    // A `blx #imm` switches mode, so its callee runs
                    // in the opposite mode; a plain `bl` keeps it.
                    out.push((t, is_thumb ^ insn.mode_switch));
                }
                // The reference's plugin reports an undecodable word
                // as ILL and its sweep suppresses the next call after
                // one (`valid` is cleared by `R_ANAL_OP_TYPE_ILL`,
                // and by `UNK` from the fallback path), so an
                // `invalid` instruction clears it here too.
                valid = true;
                addr += if insn.size == 0 {
                    minop
                } else {
                    insn.size as u64
                };
            }
            _ => {
                // The reference's plugin sets `op->size = 4` on a
                // decode failure and returns success, so its sweep
                // steps 4 over the bad word even in Thumb mode —
                // stepping `minop` (2 in Thumb) instead puts the
                // sweep on a different grid and it lands on phantom
                // calls the reference never sees (measured on
                // armeabi libcocos: the first divergence is the
                // invalid 32-bit Thumb word at 0xed7600, where the
                // reference steps to 0xed7604 and the old code
                // stepped to 0xed7602). Only when fewer than 4
                // bytes remain does the plugin return failure and
                // the sweep step the frozen `minop`.
                valid = false;
                addr += if end - addr >= 4 { 4 } else { minop_loop };
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Direct branch targets of the reference's `aar` xref search
/// (`r_core_anal_search_xrefs`, `libr/core/canal.c:5173`), as a set
/// of addresses that have a CODE or CALL xref to them: every direct
/// `bl`/`blx` (CALL), `b.cc` (CJMP) and `b` (JMP, recorded because
/// `anal.jmp.ref` defaults to true) target found by a linear decode
/// over `bytes`. The decoder is the same `r_anal_op` as the sweep
/// (ranged bits from `hints`, the codealign check), but the scan
/// differs from `_anal_calls` in two ways: it has no `valid` flag
/// (an xref is recorded from every successfully decoded op), and
/// on a failed decode it steps the frozen `minopsz` and then
/// realigns by adding the remainder (`i += minopsz; d = (at+i) %
/// codealign; if (d) i += d`) instead of the sweep's frozen-minop
/// trap — so it does not strand itself on the wrong grid. An
/// undecodable word is ILL with size 4 (step 4, no xref); only
/// fewer than 4 remaining bytes return failure. `minopsz` and
/// `codealign` are frozen from the file bits (2 for a Thumb file,
/// 4 otherwise), as `r_arch_info` returns at scan start. DATA
/// xrefs (`op.val`/`op.ptr`/`op.disp` — load/store addresses) are
/// NOT recorded: our disassembler does not expose them, and on
/// armeabi libcocos none of the vtable slot addresses has one
/// (all 61 measured xrefs are CODE/CALL from misdecoded data).
/// Used only for the vtable truncation rule (see `vtable_names`).
///
/// Only branches whose SOURCE address is below `code_start` are
/// recorded: the truncation rule only cares about xrefs to vtable
/// slot addresses (data), and no real instruction branches to
/// data — the genuine slot xrefs all come from the scan decoding
/// the metadata region below `.text` as code (round 17: all 61
/// measured sources on libcocos are below `.text`). Branches
/// sourced inside real code are misdecodes of our hint-divergent
/// scan (round 18: a Thumb `blx r3; bl` sequence at 0x30746c on
/// armeabi libgame misdecodes as an ARM `bl` to slot 0x3930a4,
/// truncating MenuGarageMain's vtable and losing 20 true methods
/// the reference lists); recording them truncates vtables the
/// reference never truncates.
pub fn arm_xref_targets(
    bytes: &[u8],
    base: u64,
    hints: &[(u64, bool)],
    start_thumb: bool,
    code_start: u64,
) -> std::collections::HashSet<u64> {
    let mut out: std::collections::HashSet<u64> = std::collections::HashSet::new();
    if bytes.is_empty() {
        return out;
    }
    let Ok(arm) = Disassembler::new(Arch::Arm) else {
        return out;
    };
    let Ok(thumb) = Disassembler::new(Arch::ArmThumb) else {
        return out;
    };
    // One bulk cursor per mode handle: the scan flips modes at
    // hints, and each handle keeps its own IT-block state.
    let mut arm_cursor = FlowCursor::new(&arm, bytes, base);
    let mut thumb_cursor = FlowCursor::new(&thumb, bytes, base);
    let end = base + bytes.len() as u64;
    // Frozen at scan start from the file bits, as `r_arch_info`
    // returns them before the loop.
    let minopsz = if start_thumb { 2u64 } else { 4u64 };
    let codealign_frozen = minopsz;
    let mut addr = base;
    let mut hi = 0usize;
    let mut is_thumb = start_thumb;
    while addr < end {
        while hi < hints.len() && hints[hi].0 <= addr {
            is_thumb = hints[hi].1;
            hi += 1;
        }
        let codealign = if is_thumb { 2u64 } else { 4u64 };
        if !addr.is_multiple_of(codealign) {
            // `r_anal_op` alignment failure: `ret < 1`, so the
            // scan steps the frozen minopsz and realigns by adding
            // the remainder (the reference's bug-for-bug formula:
            // it adds `d`, not `codealign - d`).
            let mut step = minopsz;
            let d = (addr + step) % codealign_frozen;
            if d != 0 {
                step += d;
            }
            addr += step;
            continue;
        }
        let off = (addr - base) as usize;
        if end - addr >= 16384 {
            let block = &bytes[off..off + 16384];
            if block.iter().all(|b| *b == 0) || block.iter().all(|b| *b == 0xff) {
                addr += 16384;
                continue;
            }
        }
        let (minop, decoded) = if is_thumb {
            (2u64, thumb_cursor.decode_at(addr))
        } else {
            (4u64, arm_cursor.decode_at(addr))
        };
        match decoded {
            Some(insn) => {
                if insn.ty == InsnType::Invalid {
                    // ILL with size 4, no xref; fewer than 4
                    // remaining bytes return failure instead.
                    if end - addr >= 4 {
                        addr += 4;
                    } else {
                        let mut step = minopsz;
                        let d = (addr + step) % codealign_frozen;
                        if d != 0 {
                            step += d;
                        }
                        addr += step;
                    }
                    continue;
                }
                if addr < code_start
                    && matches!(insn.ty, InsnType::Call | InsnType::Jcc | InsnType::Jmp)
                    && let Some(t) = insn.branch_target
                {
                    out.insert(t);
                }
                addr += if insn.size == 0 {
                    minop
                } else {
                    insn.size as u64
                };
            }
            _ => {
                // Capstone failure: ILL with size 4 when 4 or more
                // bytes remain, else `ret < 1` and the frozen
                // minopsz + realign step.
                if end - addr >= 4 {
                    addr += 4;
                } else {
                    let mut step = minopsz;
                    let d = (addr + step) % codealign_frozen;
                    if d != 0 {
                        step += d;
                    }
                    addr += step;
                }
            }
        }
    }
    out
}

/// Direct call targets found by following control flow from one
/// function start, in `is_thumb` mode: linear decode, conditional
/// branches (both directions), unconditional jumps (followed while
/// they stay inside `[start, stop_at)`), stopping at a return, an
/// undecodable word (a literal pool), `stop_at` (the next known
/// function), or after `max_insns` instructions. Each target is
/// returned with the mode its callee inherits — the caller's mode,
/// since a direct `bl` does not switch mode.
///
/// The section-wide linear sweep loses sync inside functions, so a
/// call it missed is recovered by re-decoding from the function
/// start, where the alignment and mode are known to be right.
pub fn arm_expand_calls(
    bytes: &[u8],
    base: u64,
    start: u64,
    is_thumb: bool,
    stop_at: u64,
    max_insns: usize,
) -> Vec<(u64, bool)> {
    arm_expand_calls_full(bytes, base, start, is_thumb, stop_at, max_insns).calls
}

/// Like [`arm_expand_calls`], plus the walk's measured coverage:
/// the merged `[start, end)` ranges of the instructions it decoded
/// (the function's tight extents — see [`ArmWalk`]) and every
/// PC-relative load it passed, as `(load address, pool address)`
/// pairs, for the ICOD follow.
pub fn arm_expand_calls_full(
    bytes: &[u8],
    base: u64,
    start: u64,
    is_thumb: bool,
    stop_at: u64,
    max_insns: usize,
) -> ArmWalk {
    arm_walk(
        bytes, base, start, is_thumb, stop_at, max_insns, false, true, None,
    )
}

/// Every direct branch target the reference's `aa` writes a mode
/// hint for (`libr/anal/fcn.c:1635`: `if (op->hint.new_bits)
/// r_anal_hint_set_bits (anal, op->jump, op->hint.new_bits)`), found
/// by the same control-flow walk as `arm_expand_calls`: direct
/// `bl`/`blx` targets (the mode the callee runs in — the caller's
/// mode, flipped by `blx`), direct `b`/`b.cc` targets (the caller's
/// mode, which is what the plugin records for them), each with the
/// mode the hint carries. The reference's `aa` runs before its
/// thumb scan and sweep, so these hints are in the map the sweep
/// reads; on armeabi libcocos `aa` adds ~122,000 of them (nearly
/// all bits 32), which is what turns the scan-only sweep set
/// (15,537 targets) into the `aaa` sweep set (13,589). Indirect
/// branches write no hint (they have no `op->jump`), so only
/// direct targets are returned.
pub fn arm_branch_hint_targets(
    bytes: &[u8],
    base: u64,
    start: u64,
    is_thumb: bool,
    stop_at: u64,
    max_insns: usize,
) -> Vec<(u64, bool)> {
    arm_walk(
        bytes, base, start, is_thumb, stop_at, max_insns, true, false, None,
    )
    .branches
}

/// Like [`arm_branch_hint_targets`], but the walk consults the
/// accumulated hint map at every address and flips ARM/Thumb
/// mid-walk, exactly like the reference's `r_anal_op`
/// (`libr/anal/op.c`): `hints` is every seed mode plus every hint
/// an earlier walk wrote, by address. The walk also consults the
/// hints it writes itself (a `bl`/`b` target reached later in the
/// same walk decodes in the hinted mode). Only the `aa`-hints
/// pass uses this: the expansion walk keeps its fixed seed mode.
/// Unlike [`arm_branch_hint_targets`], the walk follows jumps
/// below its start, as the reference's `af` does: a backward jump
/// into code below the function start decodes branches there whose
/// hints `aa` writes (round 25: most missing hints' branches sit
/// below the start of the walk that finds them).
pub fn arm_branch_hint_targets_with_hints(
    bytes: &[u8],
    base: u64,
    start: u64,
    is_thumb: bool,
    stop_at: u64,
    max_insns: usize,
    hints: &BTreeMap<u64, bool>,
) -> Vec<(u64, bool)> {
    arm_walk(
        bytes,
        base,
        start,
        is_thumb,
        stop_at,
        max_insns,
        true,
        true,
        Some(hints),
    )
    .branches
}

/// The outcome of one [`arm_walk`]: the direct call targets and
/// branch-hint targets it found, the merged `[start, end)` ranges
/// of the instructions it decoded, and the PC-relative loads it
/// passed.
///
/// The decoded ranges are the function's TIGHT extents: where the
/// reference's `r_anal_function_contains` asks whether an address
/// lies inside a function's basic blocks, these ranges are the
/// answer — the old next-function-address size spans the literal
/// pools, padding, and gaps between functions, so it contains
/// addresses the reference's function does not. The ranges come
/// straight from the expansion walk (every instruction it decoded,
/// merged where contiguous), bounded by `stop_at` (the next known
/// function at walk time); the caller trims them at the next
/// function in the final sorted list, mirroring the reference's
/// `r_anal_function_resize` when a function is found inside
/// another's walked range.
///
/// `pool_refs` are the literal-pool loads (`ldr Rt, [pc, #imm]`)
/// the walk passed: the pool address, not the loaded value — the
/// caller reads the word there, which is the ICOD xref target the
/// reference records during `af` (`libr/anal/fcn.c`: a load whose
/// `op->ptr` is a valid offset reads the word at `op->ptr` and
/// records an ICOD xref to it).
///
/// `broken` is whether the reference's walk of this function
/// FAILED (`libr/anal/fcn.c`: `fcn_walk` returns anything but
/// `R_ANAL_RET_END`, so `r_core_anal_fcn` takes the error path and
/// never follows the function's refs — `anal.brokenrefs`
/// defaults to false, `cconfig.c:4205`). Round 21 recorded the
/// walk as broken the first time it revisited decoded code, but
/// that is only an approximation: `last_ret` is NOT sticky. A
/// mid-walk failure is overwritten by a later non-inherit block
/// exit (`walk_exit`, `fcn.c:1315`: `if (!inherit) last_ret =
/// exit.ret`), and a block's exit runs after all of its
/// successors, in the order they were deferred. So the walk's
/// result is the last `last_ret` assignment in the frame
/// machine's execution order: for a block, that is its own exit
/// ret when it does not inherit, and its LAST deferred
/// successor's result when it does (a conditional branch's
/// fall-through, an unconditional jump's target, a conditional
/// return's fall-through); a deferred frame landing on
/// already-decoded code assigns `R_ANAL_RET_ERROR` with no exit.
/// Which frames land on decoded code depends on the order blocks
/// are scanned, so this walk defers BOTH successors of a
/// conditional branch — the jump and the fall-through — and pops
/// them jump-first, exactly like the reference's frame stack
/// (round 22: the pop order of `fcn.002738b4` on armeabi libgame
/// matches the reference's op log block for block, and the
/// reference's final failing ENTER of 0x273ae8 is reproduced).
/// This walk therefore records every block it scans — its
/// decoded ranges and how it ends — and replays that frame
/// machine over the block graph to compute `broken` (see
/// [`walk_broken`]). Verified against the reference on synthetic
/// ARM functions (round 22): two conditional branches to the
/// same target are CLEAN (the ret-ending fall-through block's
/// exit runs after the duplicate frame's error), while a loop
/// back-edge that is the last successor's result stays BROKEN.
/// The classic trigger of a real failure is a loop: a back-edge
/// to an already decoded block start or mid-block address, with
/// no later ret-ending block to rescue it. That is the whole
/// 0x76970 mystery: `af @0x30b200` fails on the back-edge to
/// its own block 0x30b212, so the ICOD xref from the `ldr` at
/// 0x30b262 is recorded but never followed — proven by
/// `e anal.brokenrefs=true`, which makes the `af` create
/// 0x76970. The ICOD follow must only trust `pool_refs` from
/// walks with `broken == false`.
#[derive(Debug, Clone, Default)]
pub struct ArmWalk {
    pub calls: Vec<(u64, bool)>,
    pub branches: Vec<(u64, bool)>,
    pub intervals: Vec<(u64, u64)>,
    pub pool_refs: Vec<(u64, u64)>,
    pub broken: bool,
    /// Basic-block starts in this walk: the walk seed, every branch
    /// target followed, and the fall-through after a conditional
    /// branch or conditional return. A call does not split a block
    /// (the reference keeps one block across a `bl`), and the
    /// fall-through after an unconditional jump is unreachable.
    /// The ICOD follow uses these to tell a target that is already
    /// a block start in another function (the reference's
    /// `fcn_scan` refuses it, and the split/takeover cannot steal
    /// an existing block) from a target mid-block (the reference
    /// splits the block at the target and steals the tail, creating
    /// the function and resizing the container).
    pub block_starts: Vec<u64>,
}

impl ArmWalk {
    /// The measured end of the function: the last decoded byte, or
    /// the start when nothing was decoded.
    pub fn max_end(&self, start: u64) -> u64 {
        self.intervals
            .iter()
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(start)
    }
}

/// Merge sorted-or-unsorted `[start, end)` ranges into disjoint
/// sorted ranges, joining overlapping or adjacent ones. Adjacent
/// ranges join because the walk decodes whole blocks: an
/// instruction ending where the next begins leaves no gap an
/// address could hide in.
fn merge_intervals(mut raw: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    raw.sort_unstable();
    // Round 22: do NOT pre-size `out` to `raw.len()`. The merged
    // output is a handful of ranges, but `raw` holds one entry per
    // instruction the walk decoded — pre-sizing retained that many
    // entries of capacity in every function's `intervals` vec in
    // the expansion's walk map (5.6M entries / ~89 MiB of capacity
    // on armeabi libUE4, against 50k entries live), and churning
    // those oversized buffers through the allocator was the round-20
    // peak-RSS rise (libUE4 98.6 -> 194.6 MiB). Growing from empty
    // caps the vec at the merged count instead.
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in raw {
        if e <= s {
            continue;
        }
        if let Some(last) = out.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
        } else {
            out.push((s, e));
        }
    }
    out
}

/// The literal-pool address a PC-relative load at `addr` reads, if
/// the word(s) at `off` in `bytes` encode one. `is_thumb` is the
/// mode the instruction decoded in, `size` its decoded length;
/// the load must have classified as [`InsnType::Load`] — the raw
/// pattern alone could match a non-load instruction's bytes.
///
/// * ARM: `ldr Rt, [pc, #+/-imm12]` — bits 27-20 are 0x59 (add)
///   or 0x51 (subtract) with Rn == pc; the pool is `addr + 8 +/-
///   imm12`.
/// * Thumb 16-bit: `ldr Rt, [pc, #imm8]` — `01001 Rt imm8`; the
///   pool is `(addr + 4) & !3 + imm8 * 4`.
/// * Thumb-2 32-bit: `ldr.w Rt, [pc, #+/-imm12]` — first halfword
///   `1111 1000 U101 1111` (U is bit 7); the pool is
///   `(addr + 4) & !3 +/- imm12`.
fn arm_literal_pool_addr(
    bytes: &[u8],
    off: usize,
    addr: u64,
    is_thumb: bool,
    size: u8,
) -> Option<u64> {
    if is_thumb {
        if size == 2 {
            let hw = u16::from_le_bytes(bytes.get(off..off + 2)?.try_into().ok()?) as u32;
            if hw & 0xf800 == 0x4800 {
                return Some(((addr + 4) & !3) + ((hw & 0xff) * 4) as u64);
            }
            None
        } else if size == 4 {
            let hw0 = u16::from_le_bytes(bytes.get(off..off + 2)?.try_into().ok()?) as u32;
            let hw1 = u16::from_le_bytes(bytes.get(off + 2..off + 4)?.try_into().ok()?) as u32;
            if hw0 & 0xff7f == 0xf85f {
                let pool = (addr + 4) & !3;
                let imm = (hw1 & 0xfff) as u64;
                return Some(if hw0 & 0x80 != 0 {
                    pool + imm
                } else {
                    pool.wrapping_sub(imm)
                });
            }
            None
        } else {
            None
        }
    } else {
        if size != 4 {
            return None;
        }
        let w = u32::from_le_bytes(bytes.get(off..off + 4)?.try_into().ok()?);
        let op = (w & 0x0ff0_0000) >> 20;
        if (op == 0x59 || op == 0x51) && (w >> 16) & 0xf == 0xf {
            let imm = (w & 0xfff) as u64;
            return Some(if op == 0x59 {
                addr + 8 + imm
            } else {
                addr + 8 - imm
            });
        }
        None
    }
}

/// The reference's `r_anal_data_type` gate
/// (`libr/anal/data.c:6`) for an ICOD xref target: decode the first
/// instruction at `addr` in `thumb` mode (the mode the reference's
/// `r_anal_op` uses there — the ranged hint at the target) and
/// pass when it decodes with size > 2 AND is a PUSH, a RET, or a
/// prologue. Capstone aliases `stmfd` to `push` and `ldmfd
/// {..., pc}` to `pop`, so the byte-pattern preludes the reference
/// also accepts are subsumed by the PUSH/RET classes here. An
/// address misaligned for its mode fails the reference's codealign
/// check in `r_anal_op` before any decode, so it fails here too
/// (4 for ARM, 2 for Thumb) — a pool word with the Thumb bit set
/// never passes the gate. Returns `Some(size)` of the first
/// instruction on a pass, so the caller can test whether the
/// target is the last instruction of its containing interval.
pub fn arm_icod_gate(bytes: &[u8], base: u64, addr: u64, thumb: bool) -> Option<u32> {
    let codealign = if thumb { 2u64 } else { 4u64 };
    if !addr.is_multiple_of(codealign) {
        return None;
    }
    let Ok(dis) = Disassembler::new(if thumb { Arch::ArmThumb } else { Arch::Arm }) else {
        return None;
    };
    let off = addr.checked_sub(base).map(|o| o as usize)?;
    let window = bytes.get(off..)?;
    match dis.disassemble_one_short(window, addr) {
        Ok(Some(insn)) if insn.size > 2 => {
            // The reference's gate (`libr/anal/data.c:6`) takes
            // `R_ANAL_OP_TYPE_RET` only, and the ARM plugin's RET is
            // kind-specific (`libr/arch/p/arm/plugin_cs.c`): `bx lr`
            // is RET whatever the condition (`bxeq lr` passes — the
            // 0x266a50 target on armeabi libgame), a pop-with-pc or
            // `mov pc, lr` is RET only when unconditional (`popeq`
            // is CRET — the 0xba768 target), and `ldr pc, [sp]` is
            // MJMP, never RET. The compact decode has no mnemonic,
            // so the kind comes from a full decode of the same first
            // instruction.
            let ret_ok = if insn.ty == InsnType::Ret {
                match dis.disassemble_one(window, addr) {
                    Ok(Some(full)) => {
                        let m = full.mnemonic.to_ascii_lowercase();
                        m.starts_with("bx") || (!m.starts_with("ldr") && !insn.conditional)
                    }
                    _ => !insn.conditional,
                }
            } else {
                false
            };
            if insn.ty == InsnType::Push || ret_ok || insn.prologue {
                Some(insn.size as u32)
            } else {
                None
            }
        }
        _ => None,
    }
}

// FxHash (as in rustc-hash): a fast non-cryptographic hasher for
// integer keys. Round 24: the ARM walk's hot sets (`seen`,
// `walked`, `block_starts`, `blocks`) hold `u64` addresses and
// are probed once per decoded instruction (1.9M on armeabi
// libgame); `std`'s SipHash `RandomState` cost ~220 ms there.
// Hash order is not observable: every consumer sorts or only
// tests membership.
#[derive(Default)]
struct FxHasher {
    hash: u64,
}
impl FxHasher {
    #[inline]
    fn add(&mut self, n: u64) {
        self.hash = (self.hash.rotate_left(5) ^ n).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}
impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.add(b as u64);
        }
    }
    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.add(n);
    }
    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.add(n as u64);
    }
}
type FxSet = std::collections::HashSet<u64, std::hash::BuildHasherDefault<FxHasher>>;
type FxMap<V> = std::collections::HashMap<u64, V, std::hash::BuildHasherDefault<FxHasher>>;

/// One deferred successor of a block, in the order the
/// reference defers it (`libr/anal/fcn.c`: `walk_defer` calls in
/// `fcn_scan`, in program order; the beach reversal makes the
/// driver pop them in that same order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockSucc {
    /// Scan the block at this address.
    Addr(u64),
    /// The target is outside the walked bytes: the reference
    /// defers it anyway and the ENTER fails the IO-validity
    /// check, assigning `R_ANAL_RET_ERROR`.
    Invalid,
}

/// How one block ends, in the reference's `walk_exit` terms
/// (`libr/anal/fcn.c:1315`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockExit {
    /// A non-inherit exit: `walk_exit` overwrites `last_ret`
    /// with this value. `End` is `R_ANAL_RET_END` — the block
    /// ends in a return, an out-of-range jump (the reference
    /// ends the block instead of deferring it), an undecodable
    /// instruction, or a fall-off past the walk's bound. `Error`
    /// is `R_ANAL_RET_ERROR` — the block's start was already
    /// decoded when its frame was popped, so the reference
    /// scanned nothing there.
    End,
    Error,
    /// An inherit exit: `walk_exit` leaves `last_ret` as the
    /// last deferred successor's result — a conditional
    /// branch's fall-through, an unconditional jump's target,
    /// or a conditional return's fall-through.
    Inherit(Vec<BlockSucc>),
}

/// One block this walk scanned: its start, the ranges it
/// decoded outside any overlap, and how it ends. The ranges
/// are the block's own coverage: once a block's linear scan
/// reaches an address another block already decoded, the
/// reference keeps decoding (`fcn.c`: the `overlapped` path
/// sets `bb->jump` and carries on) but does not grow the
/// block, so the overlapped ranges are not recorded here —
/// only the terminator the overlapped scan reaches, which is
/// what decides the block's exit.
#[derive(Debug, Clone)]
struct BlockRec {
    intervals: Vec<(u64, u64)>,
    exit: BlockExit,
}

/// Replay the reference's `fcn_walk` frame machine
/// (`libr/anal/fcn.c:2747-2811`) over the blocks this walk
/// recorded, and report whether it returns `R_ANAL_RET_ERROR`
/// — i.e. whether the function is broken and its refs are never
/// followed. The machine is a stack of Enter/Exit frames:
/// popping an Enter for an address already decoded (by a block
/// simulated earlier, or recorded as a duplicate) assigns
/// ERROR; popping an Enter for an unscanned address simulates
/// its block, pushing its Exit below its successors (in reverse
/// defer order, so the first deferred pops first); popping an
/// Exit overwrites `last_ret` only when the block does not
/// inherit. An address the walk never scanned is a fresh block
/// the reference would scan on its own; its result is
/// approximated as clean — the walk's own range is what bounds
/// it, and the blocks it did scan are the ones that decide
/// brokenness in practice.
fn walk_broken(blocks: &FxMap<BlockRec>, entry: u64) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ret {
        End,
        Error,
    }
    enum Frame {
        Enter(u64),
        EnterInvalid,
        Exit { inherit: bool, ret: Ret },
    }
    // Merged decoded ranges, kept sorted: an Enter whose address
    // lies inside one is a duplicate.
    fn contains(decoded: &[(u64, u64)], addr: u64) -> bool {
        let i = decoded.partition_point(|(s, _)| *s <= addr);
        i > 0 && addr < decoded[i - 1].1
    }
    fn merge_into(decoded: &mut Vec<(u64, u64)>, intervals: &[(u64, u64)]) {
        if intervals.is_empty() {
            return;
        }
        decoded.extend_from_slice(intervals);
        *decoded = merge_intervals(std::mem::take(decoded));
    }
    let mut last = Ret::End;
    let mut frames = vec![Frame::Enter(entry)];
    let mut simulated: FxSet = FxSet::default();
    let mut decoded: Vec<(u64, u64)> = Vec::new();
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::EnterInvalid => last = Ret::Error,
            Frame::Enter(addr) => {
                if simulated.contains(&addr) || contains(&decoded, addr) {
                    last = Ret::Error;
                    continue;
                }
                let Some(block) = blocks.get(&addr) else {
                    last = Ret::End;
                    continue;
                };
                simulated.insert(addr);
                merge_into(&mut decoded, &block.intervals);
                match &block.exit {
                    BlockExit::End => frames.push(Frame::Exit {
                        inherit: false,
                        ret: Ret::End,
                    }),
                    BlockExit::Error => frames.push(Frame::Exit {
                        inherit: false,
                        ret: Ret::Error,
                    }),
                    BlockExit::Inherit(succs) => {
                        frames.push(Frame::Exit {
                            inherit: true,
                            ret: Ret::End,
                        });
                        for succ in succs.iter().rev() {
                            match succ {
                                BlockSucc::Addr(a) => frames.push(Frame::Enter(*a)),
                                BlockSucc::Invalid => frames.push(Frame::EnterInvalid),
                            }
                        }
                    }
                }
            }
            Frame::Exit { inherit, ret } => {
                if !inherit {
                    last = ret;
                }
            }
        }
    }
    last == Ret::Error
}

/// The block currently being scanned: its start, its
/// non-overlapped decoded ranges, and whether its scan has
/// overlapped an already-decoded block (the reference keeps
/// decoding past the overlap, so the block's terminator is
/// still found).
struct CurBlock {
    start: u64,
    intervals: Vec<(u64, u64)>,
    overlapped: bool,
}

/// Record the block under construction, if any, with `exit`.
/// A block is recorded at most once per start: the first record
/// wins, so a duplicate pop never overwrites the block the
/// first pop scanned.
fn record_block(blocks: &mut FxMap<BlockRec>, cur: &mut Option<CurBlock>, exit: BlockExit) {
    if let Some(cur) = cur.take() {
        blocks.entry(cur.start).or_insert(BlockRec {
            intervals: cur.intervals,
            exit,
        });
    }
}

/// Ranged ARM/Thumb mode lookup over the hint map the reference's
/// `r_anal_op` consults at every address (`libr/anal/op.c`: the
/// core `archBits` binding calls `r_core_seek_arch_bits`, which
/// reads the nearest bits hint at or before the address —
/// `r_anal_hint_bits_at`, a ranged record). `arm_walk` used to take
/// a fixed seed mode and never flip; the reference's walk flips
/// mid-walk when the live map says so (round 24: the Thumb orphan
/// region `0x1173912–0x11739dc` on armeabi libcocos is decoded as
/// ARM by our walk because the `(0x1173912, Thumb)` hint an
/// earlier `aa` function wrote is never consulted — 16,536
/// ours-only ARM aa-hints).
///
/// The lookup is cached: within one linear block addresses only
/// increase, so the applicable hint and the next hint address past
/// the lookup point are kept, and a fresh (log n) ranged lookup
/// happens only when the walk jumps to a new block, when it
/// crosses the next hint address, or when this walk wrote a hint
/// since the last lookup (it can be the new nearest-preceding
/// hint for the fall-through). The accumulated map never changes
/// during a walk, so the cached `next` stays valid until a write.
struct HintMode<'a> {
    /// Hints from earlier walks (and the seed modes), by address.
    accum: &'a BTreeMap<u64, bool>,
    /// Hints this walk wrote, by address.
    written: BTreeMap<u64, bool>,
    /// Address the cached lookup was done at.
    at: u64,
    /// Applicable hint at `at`: (hint address, mode), or None
    /// when no hint covers it.
    cur: Option<(u64, bool)>,
    /// Next hint address past `at`, across both maps, or None.
    next: Option<(u64, bool)>,
    /// This walk wrote a hint since the last lookup.
    dirty: bool,
}

impl<'a> HintMode<'a> {
    fn new(accum: &'a BTreeMap<u64, bool>) -> Self {
        HintMode {
            accum,
            written: BTreeMap::new(),
            // No lookup done yet: the first `mode_at` looks up.
            at: u64::MAX,
            cur: None,
            next: None,
            dirty: false,
        }
    }

    /// Mode at `addr`: the nearest hint at or before it across
    /// both maps (a hint this walk wrote wins a tie — it is the
    /// later write, as in the reference's hint RBTree), or
    /// `fallback` when no hint covers the address.
    fn mode_at(&mut self, addr: u64, fallback: bool) -> bool {
        if self.dirty
            || addr != self.at && (addr < self.at || self.next.is_some_and(|(n, _)| addr >= n))
        {
            self.lookup(addr);
        }
        self.cur.map(|(_, m)| m).unwrap_or(fallback)
    }

    /// Record a hint this walk's branch wrote at `target`.
    fn record(&mut self, target: u64, mode: bool) {
        self.written.insert(target, mode);
        self.dirty = true;
    }

    fn lookup(&mut self, addr: u64) {
        let a = self.accum.range(..=addr).next_back().map(|(&k, &v)| (k, v));
        let w = self
            .written
            .range(..=addr)
            .next_back()
            .map(|(&k, &v)| (k, v));
        self.cur = match (a, w) {
            (Some(x), Some(y)) => Some(if y.0 >= x.0 { y } else { x }),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        let an = self
            .accum
            .range((Excluded(addr), Unbounded))
            .next()
            .map(|(&k, &v)| (k, v));
        let wn = self
            .written
            .range((Excluded(addr), Unbounded))
            .next()
            .map(|(&k, &v)| (k, v));
        self.next = match (an, wn) {
            (Some(x), Some(y)) => Some(if y.0 <= x.0 { y } else { x }),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        self.at = addr;
        self.dirty = false;
    }
}

/// Shared control-flow walk for `arm_expand_calls` (call targets
/// only) and `arm_branch_hint_targets` (every direct branch target
/// with its hint mode). Returns an [`ArmWalk`]; the `branches`
/// list is empty unless `collect_branches` is set.
#[allow(clippy::too_many_arguments)]
fn arm_walk(
    bytes: &[u8],
    base: u64,
    start: u64,
    is_thumb: bool,
    stop_at: u64,
    max_insns: usize,
    collect_branches: bool,
    follow_below_start: bool,
    hints: Option<&BTreeMap<u64, bool>>,
) -> ArmWalk {
    // Finish a walk: dedup the target lists and merge the decoded
    // ranges into the function's tight extents.
    fn finish(
        out: Vec<(u64, bool)>,
        branches: Vec<(u64, bool)>,
        raw_intervals: Vec<(u64, u64)>,
        mut pool_refs: Vec<(u64, u64)>,
        block_starts: FxSet,
        broken: bool,
    ) -> ArmWalk {
        pool_refs.sort_unstable();
        pool_refs.dedup();
        let mut block_starts: Vec<u64> = block_starts.into_iter().collect();
        block_starts.sort_unstable();
        ArmWalk {
            calls: dedup_calls(out),
            branches: dedup_calls(branches),
            intervals: merge_intervals(raw_intervals),
            pool_refs,
            block_starts,
            broken,
        }
    }
    let mut out: Vec<(u64, bool)> = Vec::new();
    let mut branches: Vec<(u64, bool)> = Vec::new();
    let mut raw_intervals: Vec<(u64, u64)> = Vec::new();
    let mut pool_refs: Vec<(u64, u64)> = Vec::new();
    let mut block_starts: FxSet = FxSet::default();
    // Per-block records for the `broken` simulation (see
    // `ArmWalk::broken`): each block this walk scanned, its
    // non-overlapped decoded ranges, and how it ends in the
    // reference's frame machine.
    let mut blocks: FxMap<BlockRec> = FxMap::default();
    if bytes.is_empty() || start < base || start >= stop_at {
        return finish(out, branches, raw_intervals, pool_refs, block_starts, false);
    }
    let end = base + bytes.len() as u64;
    let stop_at = stop_at.min(end);
    if start >= stop_at {
        return finish(out, branches, raw_intervals, pool_refs, block_starts, false);
    }
    // Round 19: create only the disassembler this walk uses. The
    // old code opened both the ARM and the Thumb capstone handles
    // on every call and used one of them; `arm_aa_hints` and
    // `expand_arm_calls` call this walk once per function
    // (tens of thousands of times on libcocos), so the wasted
    // handle was pure overhead. Failure still abandons the walk,
    // as before.
    let Ok(dis) = (if is_thumb {
        Disassembler::new(Arch::ArmThumb)
    } else {
        Disassembler::new(Arch::Arm)
    }) else {
        return finish(out, branches, raw_intervals, pool_refs, block_starts, false);
    };
    // Mid-walk mode consultation (round 25): when the caller
    // passes the accumulated hint map, the walk flips mode at
    // every address the map says otherwise, exactly like the
    // reference's `r_anal_op` — see `HintMode`. The second
    // disassembler/cursor is opened only then (the no-hints path
    // keeps the round-19 single-handle fast path); a flip to a
    // mode whose handle failed to open ends the block.
    let mut hint_mode = hints.map(HintMode::new);
    let mut cur_thumb = is_thumb;
    let other_dis: Option<Disassembler> = if hints.is_some() {
        Disassembler::new(if is_thumb { Arch::Arm } else { Arch::ArmThumb }).ok()
    } else {
        None
    };
    let mut other_cursor: Option<FlowCursor<'_, '_>> =
        other_dis.as_ref().map(|d| FlowCursor::new(d, bytes, base));
    // Bulk-decode cursor over this walk's handle: one `cs_disasm_iter`
    // serves each linear block, pulled in walk order, so the handle's
    // IT-block state evolves exactly as the per-instruction decode
    // did. The cursor reopens the stream whenever the walk jumps to
    // another block start.
    let mut cursor = FlowCursor::new(&dis, bytes, base);
    // The mode's minimum instruction size; follows `cur_thumb`
    // when the walk flips (see the decode site below).
    let mut minop = if is_thumb { 2u64 } else { 4u64 };
    // Worklist of block starts still to walk; a block is walked at
    // most once, so loops terminate.
    let mut work: Vec<u64> = vec![start];
    // Round 19: HashSet, not BTreeSet. Both sets are membership
    // only (`contains`/`insert` — never iterated, never ranged),
    // and a BTreeSet pays a heap node allocation per insert; on
    // libcocos the walks insert millions of addresses between
    // them. The walk order comes from the `work` stack and the
    // outputs go through `dedup_calls` (sorted), so the set type
    // cannot change any result.
    let mut walked: FxSet = FxSet::default();
    // Every address decoded in this expansion: a backward jump to an
    // address already decoded ends the block instead of looping.
    let mut seen: FxSet = FxSet::default();
    let mut n_insns = 0usize;
    // The reference's walk has no instruction cap (`bb_max_size`
    // bounds blocks by size, not count); `max_insns` only bounds
    // this walk's callers' tests. Hitting it ends the current
    // block like a fall-off instead of abandoning the walk, so
    // the `broken` simulation still runs over the blocks
    // recorded so far.
    let mut capped = false;
    while let Some(mut addr) = work.pop() {
        if !walked.insert(addr) {
            // A block start deferred twice: the reference
            // processes the second frame, finds the block, and
            // fails the function there — the simulation reads
            // that off the referring block's successor list.
            continue;
        }
        // Every address the walk starts decoding from is a basic
        // block start (the seed and each branch target queued
        // below).
        block_starts.insert(addr);
        if seen.contains(&addr) {
            // The start was already decoded as part of another
            // block's scan: the reference's ENTER finds the
            // existing block and fails there, scanning nothing.
            blocks.entry(addr).or_insert(BlockRec {
                intervals: Vec::new(),
                exit: BlockExit::Error,
            });
            continue;
        }
        // The block currently being scanned.
        let mut cur: Option<CurBlock> = Some(CurBlock {
            start: addr,
            intervals: Vec::new(),
            overlapped: false,
        });
        while addr < stop_at {
            if n_insns >= max_insns {
                capped = true;
                break;
            }
            // `seen` holds only addresses a decode succeeded
            // at, so a failed decode never poisons a later
            // block starting there.
            let fresh = !seen.contains(&addr);
            if !fresh && let Some(cur) = cur.as_mut() {
                // First overlap with already-decoded code: the
                // reference keeps decoding (`fcn.c`: the
                // `overlapped` path sets `bb->jump` and carries
                // on), so this block's terminator is still the
                // terminator of the overlapped region — record
                // no more intervals for this block, but keep
                // decoding for its calls, pool refs, and exit.
                cur.overlapped = true;
            }
            let off = (addr - base) as usize;
            if off >= bytes.len() {
                break;
            }
            // Consult the hint map at this address (round 25):
            // the mode can flip mid-walk, like the reference's
            // `r_anal_op`. The flip switches disassembler cursor;
            // without a hints map the seed mode stands.
            if let Some(hm) = hint_mode.as_mut() {
                let mode = hm.mode_at(addr, is_thumb);
                if mode != cur_thumb {
                    if other_cursor.is_none() {
                        break;
                    }
                    cur_thumb = mode;
                    minop = if cur_thumb { 2 } else { 4 };
                }
            }
            let Some(insn) = (if cur_thumb == is_thumb {
                cursor.decode_at(addr)
            } else {
                // `other_cursor` is `Some` here: a flip with no
                // second cursor broke out above.
                other_cursor.as_mut().unwrap().decode_at(addr)
            }) else {
                break;
            };
            n_insns += 1;
            seen.insert(addr);
            let next = addr
                + if insn.size == 0 {
                    minop
                } else {
                    insn.size as u64
                };
            // A fresh instruction outside the overlapped region
            // extends the function's measured coverage — but
            // only at or above the function start: a block below
            // the start (reached by a jump the reference follows
            // with no lower bound) is decoded for its calls,
            // pool refs, and exit, yet its ranges are not this
            // function's extents. A PC-relative load also
            // records its literal-pool address for the ICOD
            // follow — the reference records both for overlapped
            // instructions too, so loads are collected either
            // way. The block record keeps every fresh range,
            // below the start included: the `broken` simulation
            // needs the full decoded set to spot a duplicate
            // landing mid-block.
            let overlapped = cur.as_ref().map(|c| c.overlapped).unwrap_or(false);
            if fresh && !overlapped {
                if addr >= start {
                    raw_intervals.push((addr, next));
                }
                if let Some(cur) = cur.as_mut() {
                    cur.intervals.push((addr, next));
                }
            }
            if insn.ty == InsnType::Load
                && let Some(pool) = arm_literal_pool_addr(bytes, off, addr, cur_thumb, insn.size)
            {
                pool_refs.push((addr, pool));
            }
            match insn.ty {
                InsnType::Call => {
                    if let Some(t) = insn.branch_target {
                        // A `blx #imm` switches mode, so its callee
                        // runs in the opposite mode; a plain `bl`
                        // keeps it.
                        let mode = cur_thumb ^ insn.mode_switch;
                        out.push((t, mode));
                        if collect_branches {
                            branches.push((t, mode));
                        }
                        // The reference writes this hint into the
                        // live map as soon as the op is decoded, so
                        // the rest of this walk consults it.
                        if let Some(hm) = hint_mode.as_mut() {
                            hm.record(t, mode);
                        }
                    }
                    addr = next;
                }
                InsnType::Jcc => {
                    if let Some(t) = insn.branch_target {
                        // A conditional branch writes a hint at its
                        // target with the caller's mode — at every
                        // target the analysis walks past, even one
                        // outside this function.
                        if collect_branches {
                            branches.push((t, cur_thumb));
                        }
                        if let Some(hm) = hint_mode.as_mut() {
                            hm.record(t, cur_thumb);
                        }
                    }
                    // Successors in defer order: the jump, then
                    // the fall-through. A jump outside the walked
                    // bytes is an Invalid successor (the
                    // reference defers it and the ENTER fails).
                    let jump = match insn.branch_target {
                        Some(t)
                            if t >= base && t < stop_at && (follow_below_start || t >= start) =>
                        {
                            BlockSucc::Addr(t)
                        }
                        _ => BlockSucc::Invalid,
                    };
                    record_block(
                        &mut blocks,
                        &mut cur,
                        BlockExit::Inherit(vec![jump, BlockSucc::Addr(next)]),
                    );
                    // Both successors are deferred, not scanned
                    // inline: the reference's frame stack pops the
                    // jump first, then the fall-through, and that
                    // order decides which ENTERs find a block
                    // already there. Pushing the fall-through
                    // first puts the jump on top. The fall-through
                    // after a conditional branch starts a new block.
                    block_starts.insert(next);
                    if next < stop_at && !walked.contains(&next) {
                        work.push(next);
                    }
                    if let Some(t) = insn.branch_target
                        && t >= base
                        && t < stop_at
                        && (follow_below_start || t >= start)
                        && !walked.contains(&t)
                    {
                        work.push(t);
                    }
                    break;
                }
                InsnType::Jmp => {
                    if let Some(t) = insn.branch_target {
                        // As above: an unconditional jump writes a
                        // hint at its target with the caller's mode.
                        if collect_branches {
                            branches.push((t, cur_thumb));
                        }
                        if let Some(hm) = hint_mode.as_mut() {
                            hm.record(t, cur_thumb);
                        }
                    }
                    match insn.branch_target {
                        // An unconditional jump ends the block and
                        // its target is a new block, scanned from
                        // the worklist like any other deferred
                        // target (the reference defers it and
                        // scans it after the current block's exit
                        // is reserved, not inline).
                        Some(t)
                            if !insn.conditional
                                && t >= base
                                && t < stop_at
                                && (follow_below_start || t >= start) =>
                        {
                            block_starts.insert(t);
                            if t >= base && !walked.contains(&t) {
                                work.push(t);
                            }
                            record_block(
                                &mut blocks,
                                &mut cur,
                                BlockExit::Inherit(vec![BlockSucc::Addr(t)]),
                            );
                            break;
                        }
                        // A conditional jump (`bxne r3`, `movne pc, rX`)
                        // falls through when its condition is false, so
                        // the walk continues past it instead of ending.
                        // The reference ends the block there
                        // (indirect jumps are not followed), so the
                        // fall-through starts a new block — deferred
                        // on the worklist like any other successor.
                        _ if insn.conditional => {
                            record_block(&mut blocks, &mut cur, BlockExit::End);
                            block_starts.insert(next);
                            if next < stop_at && !walked.contains(&next) {
                                work.push(next);
                            }
                            break;
                        }
                        _ => {
                            record_block(&mut blocks, &mut cur, BlockExit::End);
                            break;
                        }
                    }
                }
                // A conditional return (`bxne lr`, `popne {pc}`)
                // returns only when its condition holds; otherwise
                // execution falls through to the next instruction,
                // which may hold calls this walk must still find.
                // Breaking here lost 19 real functions on armeabi
                // libUE4 (round 16): their only callers sit after
                // a conditional return.
                InsnType::Ret if insn.conditional => {
                    record_block(
                        &mut blocks,
                        &mut cur,
                        BlockExit::Inherit(vec![BlockSucc::Addr(next)]),
                    );
                    block_starts.insert(next);
                    if next < stop_at && !walked.contains(&next) {
                        work.push(next);
                    }
                    break;
                }
                InsnType::Ret => {
                    record_block(&mut blocks, &mut cur, BlockExit::End);
                    break;
                }
                _ => addr = next,
            }
        }
        // A block that ran off the walk's bound without a
        // terminator ends cleanly (the reference's scan ends the
        // block with `R_ANAL_RET_END` at its size limit). A
        // no-op when a terminator already recorded the block.
        record_block(&mut blocks, &mut cur, BlockExit::End);
        if capped {
            break;
        }
    }
    finish(
        out,
        branches,
        raw_intervals,
        pool_refs,
        block_starts,
        walk_broken(&blocks, start),
    )
}

fn dedup_calls(mut out: Vec<(u64, bool)>) -> Vec<(u64, bool)> {
    out.sort_unstable();
    out.dedup();
    out
}

/// The reference's `fcn_walk` return value for one AArch64 function
/// walk, as [`aarch64_walk_end`] replays it (round 71).
///
/// This is the completes-gate (gate (a)) of the jump-table
/// case-function mechanism: a case target becomes a reference
/// function iff the dispatch-owning walk returns [`Aarch64WalkEnd::End`]
/// so its CODE refs are followed (`__core_anal_fcn`, `canal.c`).
/// `Error` is the `refs-skipped` path (`R_ANAL_RET_ERROR`, the
/// reference's refs are followed only with `anal.brokenrefs=true`);
/// `Nop` is the silent `fcnlen == 0` path: a block ending in an
/// AArch64 indirect branch (`br`, the jump-table dispatch itself)
/// ends with `R_ANAL_RET_NOP` (`libr/anal/fcn.c`, the arm64
/// UJMP/RJMP arm), and when that exit runs last the whole walk
/// returns 0 and `__core_anal_fcn` takes the error path without
/// logging either branch. Round 70's instrumented runs prove the
/// three outcomes on arm64 libcocos (1 follow, 9 skip, 6 neither);
/// this simulation reproduces all 16 from our own disassembly
/// (`docs/round71/measure_gate.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aarch64WalkEnd {
    End,
    Error,
    Nop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum A64Succ {
    Addr(u64),
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum A64Exit {
    End,
    Error,
    Nop,
    Inherit(Vec<A64Succ>),
}

#[derive(Debug, Clone)]
struct A64Block {
    intervals: Vec<(u64, u64)>,
    exit: A64Exit,
}

struct A64Cur {
    start: u64,
    intervals: Vec<(u64, u64)>,
    overlapped: bool,
}

fn a64_record(blocks: &mut FxMap<A64Block>, cur: &mut Option<A64Cur>, exit: A64Exit) {
    if let Some(cur) = cur.take() {
        blocks.entry(cur.start).or_insert(A64Block {
            intervals: cur.intervals,
            exit,
        });
    }
}

/// Replay of [`walk_broken`] over AArch64 blocks, returning the
/// walk's last return value instead of just whether it failed: an
/// `Enter` for an already-decoded address assigns `Error`; an
/// `Enter` for an address the walk never scanned is clean (`End`,
/// the walk's own range bounds it); a non-inherit `Exit` overwrites
/// the last value with its own (`End`, `Error`, or `Nop`).
fn a64_walk_last_ret(blocks: &FxMap<A64Block>, entry: u64) -> Aarch64WalkEnd {
    enum Frame {
        Enter(u64),
        EnterInvalid,
        Exit { inherit: bool, ret: Aarch64WalkEnd },
    }
    fn contains(decoded: &[(u64, u64)], addr: u64) -> bool {
        let i = decoded.partition_point(|(s, _)| *s <= addr);
        i > 0 && addr < decoded[i - 1].1
    }
    let mut last = Aarch64WalkEnd::End;
    let mut frames = vec![Frame::Enter(entry)];
    let mut simulated: FxSet = FxSet::default();
    let mut decoded: Vec<(u64, u64)> = Vec::new();
    while let Some(frame) = frames.pop() {
        match frame {
            Frame::EnterInvalid => last = Aarch64WalkEnd::Error,
            Frame::Enter(addr) => {
                if simulated.contains(&addr) || contains(&decoded, addr) {
                    last = Aarch64WalkEnd::Error;
                    continue;
                }
                let Some(block) = blocks.get(&addr) else {
                    last = Aarch64WalkEnd::End;
                    continue;
                };
                simulated.insert(addr);
                if !block.intervals.is_empty() {
                    decoded.extend_from_slice(&block.intervals);
                    decoded = merge_intervals(std::mem::take(&mut decoded));
                }
                match &block.exit {
                    A64Exit::End => frames.push(Frame::Exit {
                        inherit: false,
                        ret: Aarch64WalkEnd::End,
                    }),
                    A64Exit::Error => frames.push(Frame::Exit {
                        inherit: false,
                        ret: Aarch64WalkEnd::Error,
                    }),
                    A64Exit::Nop => frames.push(Frame::Exit {
                        inherit: false,
                        ret: Aarch64WalkEnd::Nop,
                    }),
                    A64Exit::Inherit(succs) => {
                        frames.push(Frame::Exit {
                            inherit: true,
                            ret: Aarch64WalkEnd::End,
                        });
                        for succ in succs.iter().rev() {
                            match succ {
                                A64Succ::Addr(a) => frames.push(Frame::Enter(*a)),
                                A64Succ::Invalid => frames.push(Frame::EnterInvalid),
                            }
                        }
                    }
                }
            }
            Frame::Exit { inherit, ret } => {
                if !inherit {
                    last = ret;
                }
            }
        }
    }
    last
}

/// AArch64 port of the [`arm_walk`] frame-machine simulation: scan
/// the blocks reachable from `start` (following direct branches,
/// deferring both successors of a conditional branch jump-first,
/// stopping at a return, an indirect branch, an undecodable word,
/// or `stop_at`) and replay the reference's `fcn_walk` over them,
/// returning the walk's last return value (see [`Aarch64WalkEnd`]).
///
/// Differences from [`arm_walk`] are AArch64-only: fixed 4-byte
/// instructions, no mode flips, no literal-pool refs, and no
/// per-instruction cap. Decoding is one instruction at a time via
/// `disassemble_one_flow`, which is exact for AArch64 (no IT-block
/// state, unlike the ARM stream cursor). `stop_at` bounds the walk:
/// pass the next known function for the conservative bound, or the
/// section end for the unbounded walk — the 16-site gate table is
/// the same under both (`docs/round71/measure_gate.py`). The walk
/// does NOT model the reference's already-claimed-code bound: a
/// covering walk that would cross a function the reference analyzed
/// earlier (an earlier-seed symbol, `anal.symsort` defaults to
/// bin order) ends `Error` there in the reference but `End` here,
/// so callers using this as the completes-gate must block the walk
/// at earlier-seed symbol starts first (the R-C rule).
pub fn aarch64_walk_end(bytes: &[u8], base: u64, start: u64, stop_at: u64) -> Aarch64WalkEnd {
    let mut blocks: FxMap<A64Block> = FxMap::default();
    if bytes.is_empty() || start < base || start >= stop_at {
        return Aarch64WalkEnd::End;
    }
    let end = base + bytes.len() as u64;
    let stop_at = stop_at.min(end);
    if start >= stop_at {
        return Aarch64WalkEnd::End;
    }
    let Ok(dis) = Disassembler::new(Arch::Aarch64) else {
        return Aarch64WalkEnd::End;
    };
    let mut work: Vec<u64> = vec![start];
    let mut walked: FxSet = FxSet::default();
    let mut seen: FxSet = FxSet::default();
    while let Some(mut addr) = work.pop() {
        if !walked.insert(addr) {
            continue;
        }
        if seen.contains(&addr) {
            blocks.entry(addr).or_insert(A64Block {
                intervals: Vec::new(),
                exit: A64Exit::Error,
            });
            continue;
        }
        let mut cur: Option<A64Cur> = Some(A64Cur {
            start: addr,
            intervals: Vec::new(),
            overlapped: false,
        });
        while addr < stop_at {
            let fresh = !seen.contains(&addr);
            if !fresh && let Some(c) = cur.as_mut() {
                c.overlapped = true;
            }
            let off = (addr - base) as usize;
            if off >= bytes.len() {
                break;
            }
            let chunk = &bytes[off..(off + 4).min(bytes.len())];
            let Ok(Some(insn)) = dis.disassemble_one_flow(chunk, addr) else {
                break;
            };
            seen.insert(addr);
            let next = addr + if insn.size == 0 { 4 } else { insn.size as u64 };
            let overlapped = cur.as_ref().map(|c| c.overlapped).unwrap_or(false);
            if fresh
                && !overlapped
                && let Some(c) = cur.as_mut()
            {
                c.intervals.push((addr, next));
            }
            match insn.ty {
                InsnType::Call => {
                    addr = next;
                }
                InsnType::Jcc => {
                    let jump = match insn.branch_target {
                        Some(t) if t >= base && t < stop_at => A64Succ::Addr(t),
                        _ => A64Succ::Invalid,
                    };
                    a64_record(
                        &mut blocks,
                        &mut cur,
                        A64Exit::Inherit(vec![jump, A64Succ::Addr(next)]),
                    );
                    if next < stop_at && !walked.contains(&next) {
                        work.push(next);
                    }
                    if let Some(t) = insn.branch_target
                        && t >= base
                        && t < stop_at
                        && !walked.contains(&t)
                    {
                        work.push(t);
                    }
                    break;
                }
                InsnType::Jmp => {
                    match insn.branch_target {
                        Some(t) if !insn.conditional && t >= base && t < stop_at => {
                            if !walked.contains(&t) {
                                work.push(t);
                            }
                            a64_record(
                                &mut blocks,
                                &mut cur,
                                A64Exit::Inherit(vec![A64Succ::Addr(t)]),
                            );
                            break;
                        }
                        _ if insn.conditional => {
                            a64_record(&mut blocks, &mut cur, A64Exit::End);
                            if next < stop_at && !walked.contains(&next) {
                                work.push(next);
                            }
                            break;
                        }
                        _ => {
                            // No direct target: an indirect branch
                            // (`br`). The reference ends the block
                            // with R_ANAL_RET_NOP, not END.
                            a64_record(&mut blocks, &mut cur, A64Exit::Nop);
                            break;
                        }
                    }
                }
                InsnType::Ret if insn.conditional => {
                    a64_record(
                        &mut blocks,
                        &mut cur,
                        A64Exit::Inherit(vec![A64Succ::Addr(next)]),
                    );
                    if next < stop_at && !walked.contains(&next) {
                        work.push(next);
                    }
                    break;
                }
                InsnType::Ret => {
                    a64_record(&mut blocks, &mut cur, A64Exit::End);
                    break;
                }
                _ => addr = next,
            }
        }
        a64_record(&mut blocks, &mut cur, A64Exit::End);
    }
    a64_walk_last_ret(&blocks, start)
}

/// Outcome of the ARM/Thumb mode-switch scan: the merged hint map
/// (initial hints plus every hint the scan wrote, sorted by address)
/// and the number of hint writes the scan made, including writes that
/// overwrote an identical hint (the reference's "mode switch hints
/// added" counts those too).
pub struct ThumbScan {
    pub hints: Vec<(u64, bool)>,
    pub writes: usize,
}

/// Faithful port of the reference's `thumb_scan`
/// (`libr/anal/p/anal_thumb.c`, run by `aa` before the main sweep):
/// scan executable regions for ARM/Thumb mode-switch instructions
/// and record a bits hint at each switch target. `regions` is the
/// scan order — ELF executable sections in file order, then the
/// executable program-header segments (`LOAD0`, ...), exactly the
/// reference's `get_sections_vec` order: the segment pass is where
/// nearly all writes come from, because it decodes the whole first
/// LOAD segment (headers, dynsym, relocs, rodata, text, plt) as code.
/// Each region is `(vaddr, file offset, vsize)`; regions over 32 MiB
/// are skipped, and a chunk whose bytes are not all in the file ends
/// that region, as in the reference. `init` is the symbol-derived
/// hint map; `start_thumb` is the file's config bits (16 for a Thumb
/// file, 32 otherwise). Feedback is exact: a hint written by the
/// scan is visible to every later ranged re-read, in this and in
/// later regions. Verified against the reference on both armeabi
/// fixtures: libcocos writes 1,142 hints (1,138 new), libgame 2,704
/// (219 new), with zero difference against the reference's `a:thumb`
/// output.
pub fn thumb_scan_hints(
    file: &[u8],
    regions: &[(u64, u64, u64)],
    init: &[(u64, bool)],
    start_thumb: bool,
    big_endian: bool,
) -> ThumbScan {
    let mut hints: BTreeMap<u64, bool> = init.iter().copied().collect();
    let mut writes = 0usize;
    fn ranged(hints: &BTreeMap<u64, bool>, addr: u64) -> Option<bool> {
        hints.range(..=addr).next_back().map(|(_, &b)| b)
    }
    let read_u16 = |buf: &[u8], off: usize| -> u16 {
        if big_endian {
            u16::from_be_bytes([buf[off], buf[off + 1]])
        } else {
            u16::from_le_bytes([buf[off], buf[off + 1]])
        }
    };
    let read_u32 = |buf: &[u8], off: usize| -> u32 {
        if big_endian {
            u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        } else {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        }
    };
    for &(vaddr, offset, vsize) in regions {
        if vsize > 32 * 1024 * 1024 {
            continue;
        }
        let mut bits_thumb = start_thumb;
        let end = vaddr.saturating_add(vsize);
        let mut addr = vaddr;
        while addr < end {
            let toread = (end - addr).min(4096);
            let file_off = offset.saturating_add(addr - vaddr) as usize;
            if file_off.saturating_add(toread as usize) > file.len() {
                break;
            }
            let buf = &file[file_off..file_off + toread as usize];
            if let Some(b) = ranged(&hints, addr) {
                bits_thumb = b;
            }
            let mut i = 0usize;
            while i + 3 < toread as usize {
                let pc = addr + i as u64;
                let mut insn_size: usize;
                if !bits_thumb {
                    // ARM: instructions are 4-aligned; an
                    // unaligned position is skipped one byte at a
                    // time, without a hint re-read.
                    if (addr + i as u64) & 3 != 0 {
                        i += 1;
                        continue;
                    }
                    insn_size = 4;
                    let w = read_u32(buf, i);
                    // ARM BLX immediate: 1111 101H + 24-bit
                    // offset; the target is computed in 64 bits
                    // without masking, like the reference.
                    if (w & 0xfe00_0000) == 0xfa00_0000 {
                        let mut off = ((w & 0x00ff_ffff) << 2) as i32;
                        if off & 0x0200_0000 != 0 {
                            off |= 0xfc00_0000u32 as i32;
                        }
                        off += ((w >> 24) & 1) as i32 * 2;
                        let target = pc.wrapping_add(8).wrapping_add(off as u64);
                        hints.insert(target, true);
                        writes += 1;
                    }
                } else {
                    // Thumb: instructions are 2-aligned; a 32-bit
                    // instruction steps 4 as soon as the first
                    // halfword matches F000, even when the second
                    // halfword is not a BLX.
                    if (addr + i as u64) & 1 != 0 {
                        i += 1;
                        continue;
                    }
                    let hw0 = read_u16(buf, i);
                    insn_size = 2;
                    if (hw0 & 0xf800) == 0xf000 && toread as usize - i >= 4 {
                        insn_size = 4;
                        let hw1 = read_u16(buf, i + 2);
                        if (hw1 & 0xd000) == 0xc000 {
                            let s = (hw0 >> 10) & 1;
                            let imm10 = hw0 & 0x3ff;
                            let j1 = (hw1 >> 13) & 1;
                            let j2 = (hw1 >> 11) & 1;
                            let imm11 = hw1 & 0x7ff;
                            let i1 = u32::from(j1 ^ s == 0);
                            let i2 = u32::from(j2 ^ s == 0);
                            let mut off = (u32::from(s) << 24)
                                | (i1 << 23)
                                | (i2 << 22)
                                | (u32::from(imm10) << 12)
                                | (u32::from(imm11) << 1);
                            if s != 0 {
                                off |= 0xfe00_0000;
                            }
                            let target = (pc.wrapping_add(4).wrapping_add(off as i32 as u64)) & !3;
                            hints.insert(target, false);
                            writes += 1;
                        }
                    }
                }
                i += insn_size;
                if (i & 0xff) == 0
                    && let Some(b) = ranged(&hints, addr + i as u64)
                {
                    bits_thumb = b;
                }
            }
            addr += toread;
        }
    }
    ThumbScan {
        hints: hints.into_iter().collect(),
        writes,
    }
}

/// Direct call targets inside `bytes`, decoded in `arch` mode, limited to
/// the byte range. Used to seed functions in code the sweep decodes in a
/// different mode. Decodes in windows so the instruction vector stays
/// small on large sections.
pub fn call_targets(bytes: &[u8], arch: Arch, endian: Endian, base: u64) -> Result<Vec<u64>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let dis = Disassembler::with_endian(arch, endian)?;
    let end = base + bytes.len() as u64;
    let mut out = Vec::new();
    for (off, chunk) in bytes.chunks(1 << 19).enumerate() {
        let chunk_base = base + (off * (1 << 19)) as u64;
        let insns = dis.disassemble_tolerant_short(chunk, chunk_base)?;
        out.extend(
            insns
                .iter()
                .filter(|i| i.ty == InsnType::Call)
                .filter_map(|i| i.branch_target)
                .filter(|t| *t >= base && *t < end),
        );
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn read_word(sections: &[(u64, &[u8])], addr: u64, ptr_size: usize) -> Option<u64> {
    let (base, bytes) = sections
        .iter()
        .find(|(b, d)| addr >= *b && addr + ptr_size as u64 <= *b + d.len() as u64)?;
    let off = (addr - base) as usize;
    let word = &bytes[off..off + ptr_size];
    Some(if ptr_size == 8 {
        u64::from_le_bytes(word.try_into().ok()?)
    } else {
        u32::from_le_bytes(word.try_into().ok()?) as u64
    })
}

fn read_cstr(sections: &[(u64, &[u8])], addr: u64) -> Option<String> {
    let (base, bytes) = sections
        .iter()
        .find(|(b, d)| addr >= *b && addr < *b + d.len() as u64)?;
    let off = (addr - base) as usize;
    let end = bytes[off..].iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[off..off + end])
        .ok()
        .map(|s| s.to_string())
}

/// The reference's SDB key form of a class name: only ASCII letters,
/// digits, `_` and `:` survive, everything else becomes `_`. This is
/// `r_str_sanitize_sdb_key` (`libr/anal/class.c`): the class name the
/// reference stores in its class database, and the form its
/// `method.*.virtual_*` flags are built from.
fn sdb_sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == ':' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Split `s` at top-level commas, ignoring commas inside `<...>`,
/// `(...)` and `{...}`.
fn split_top_level_args(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut args = Vec::new();
    let mut angle = 0i32;
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => angle += 1,
            b'>' => angle -= 1,
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'{' => brace += 1,
            b'}' => brace -= 1,
            b',' if angle == 0 && paren == 0 && brace == 0 => {
                args.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    args.push(s[start..].trim());
    args
}

/// The last `{...}` group in `s`, braces matched, or None.
fn last_brace_group(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let start = bytes.iter().rposition(|&b| b == b'{')?;
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(start) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// The reference's spelling of a `std::__function::__func<...>` class
/// name. The reference demangles with its in-house Itanium demangler
/// (`libr/bin/mangling/cxx2/itanium.c`), not libiberty, and for
/// `__func<Lambda, allocator<Lambda>, Ret>` it renders a shortened
/// form instead of the full expansion:
///
/// * when the lambda type itself contains `allocator<`, the allocator
///   argument becomes `allocator<{last lambda component}>` and the
///   commas are kept;
/// * otherwise the name becomes `Lambda(allocator<allocator>, Ret)`,
///   with the allocator argument dropped.
///
/// When the return type itself mentions an allocator the reference
/// keeps the full expansion. Measured on the 677 named vtables of
/// armeabi libcocos2dcpp (round 13): this reproduces 655 names
/// exactly; the remaining 22 differ only inside the return type
/// (substitution spellings the in-house demangler resolves
/// differently), never in a way that changes the 255-char drop
/// decision below. Names that are not `__func<...>` with exactly
/// three template arguments are returned unchanged.
fn ref_func_spelling(class: &str) -> String {
    let bytes = class.as_bytes();
    let Some(start) = class.find("__func<") else {
        return class.to_string();
    };
    let inner_start = start + "__func<".len();
    let mut depth = 0i32;
    let mut end = None;
    let mut k = inner_start;
    while k < bytes.len() {
        match bytes[k] {
            b'<' => depth += 1,
            b'>' => {
                if depth == 0 {
                    end = Some(k);
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
        k += 1;
    }
    let Some(end) = end else {
        return class.to_string();
    };
    let args = split_top_level_args(&class[inner_start..end]);
    if args.len() != 3 {
        return class.to_string();
    }
    let (a1, a2, a3) = (args[0], args[1], args[2]);
    if a2 != format!("std::__ndk1::allocator<{a1}>") {
        return class.to_string();
    }
    if a3.contains("allocator<") {
        return class.to_string();
    }
    let new_inner = if a1.contains("allocator<") {
        let Some(last) = last_brace_group(a1) else {
            return class.to_string();
        };
        format!("{a1}, std::__ndk1::allocator<{last}>, {a3}")
    } else {
        format!("{a1}(std::__ndk1::allocator<std::__ndk1::allocator>, {a3})")
    };
    format!("{}{}{}", &class[..inner_start], new_inner, &class[end..])
}

/// The listing form of a demangled vtable class name, or None when
/// the reference would never register the class at all:
///
/// * the reference reads the mangled type name into a 256-byte
///   buffer (`NAME_BUF_SIZE`, `libr/anal/rtti_itanium.c:11,74-95`)
///   and forces `buf[255] = 0`; a mangled name of 256 bytes or more
///   truncates and fails to demangle, so the typeinfo read fails.
///   That check happens on the raw mangled name in `vtable_names`,
///   before demangling.
/// * the class is created with `sdb_set` on the sanitized name, and
///   SDB silently drops keys of 255 bytes or more (`SDB_KSZ = 0xff`,
///   `subprojects/sdb/src/sdb.c:710`); the class then does not
///   exist, `r_anal_class_method_set` fails with
///   `NONEXISTENT_CLASS`, and no `method.*.virtual_*` function is
///   ever named. Measured on armeabi libcocos2dcpp (round 13): the
///   470 registered classes all sanitize to under 255 chars and the
///   203 dropped ones all sanitize to 255 or more, with no overlap.
fn vtable_class_name(demangled: &str) -> Option<String> {
    let class = sdb_sanitize(&ref_func_spelling(demangled));
    if class.len() >= 255 {
        None
    } else {
        Some(class)
    }
}

/// Function names reached from vtables: `(target, name)` pairs in vtable
/// address order, so the first name for a target wins. Scans the data
/// sections for runs of pointers into the executable ranges; a run is a
/// vtable when the word before it points at a typeinfo object whose name
/// pointer reads a mangled type name. `sections` is the set of sections
/// the scan may read; `data` is the subset to scan for runs; `exec` is
/// the executable ranges. Only useful when the file holds real vtable
/// pointers.
///
/// Two reference limits are mirrored here: mangled type names of 256
/// bytes or more never demangle in the reference (its 256-byte name
/// buffer truncates them), and classes whose sanitized name is 255
/// chars or more are never registered (SDB drops the key), so neither
/// kind of vtable names any function. See `vtable_class_name`.
///
/// The header check factored out of `vtable_names` so run starts
/// and (in principle) mid-run vtable starts share it. A mid-run
/// check was tried in round 18 and reverted: it never fires — a
/// secondary vtable's header words (offset-to-top, typeinfo) sit
/// between the primary and secondary slots and are not code
/// pointers, so the run already ends there and the secondary is
/// found as its own run start. Measured on libgame and libcocos:
/// cut 0 -> 0 and 267 -> 267, i.e. no effect at all.
fn vtable_header(
    sections: &[(u64, &[u8])],
    vtable_addr: u64,
    ptr_size: usize,
) -> Option<(String, i64)> {
    // The word two slots before the start is the offset to the top
    // of the object: zero for a primary vtable, negative for a
    // secondary one. The reference's Itanium vtable check requires
    // this word (signed) to be <= 0; a positive value means the
    // address does not start a vtable (the word is a code address
    // or data). Checked first: for a mid-run slot the word is the
    // previous slot's method address, so it fails fast without a
    // demangle. An unreadable word counts as 0, as in the run
    // check below.
    let ott = vtable_addr
        .checked_sub((2 * ptr_size) as u64)
        .and_then(|a| read_word(sections, a, ptr_size))
        .map(|w| {
            if ptr_size == 8 {
                w as i64
            } else {
                w as i32 as i64
            }
        })
        .unwrap_or(0);
    if ott > 0 {
        return None;
    }
    let hdr_addr = vtable_addr.checked_sub(ptr_size as u64)?;
    let ti = read_word(sections, hdr_addr, ptr_size)?;
    let name_ptr = read_word(sections, ti + ptr_size as u64, ptr_size)?;
    let name = read_cstr(sections, name_ptr)?;
    if name.is_empty()
        // The reference reads the mangled name into a 256-byte
        // buffer and forces buf[255] = 0, so a name of 256 bytes
        // or more truncates and never demangles (see
        // `vtable_class_name`).
        || name.len() >= 256
        // Mangled type names are letters, digits and `_`, plus
        // `$` for lambda types (`__func<...Z...E3$_0...>`); the
        // first byte is a letter or digit. The demangle check
        // below is what rejects non-mangled strings.
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        || !name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    let class = demangle::demangle(&format!("_Z{name}")).and_then(|c| vtable_class_name(&c))?;
    Some((class, ott))
}

pub fn vtable_names(
    sections: &[(u64, &[u8])],
    data: &[(u64, &[u8])],
    exec: &[(u64, u64)],
    ptr_size: usize,
    xrefs: &std::collections::HashSet<u64>,
) -> Vec<(u64, String)> {
    if ptr_size != 4 && ptr_size != 8 {
        return Vec::new();
    }
    let in_exec = |a: u64| exec.iter().any(|(lo, hi)| a >= *lo && a < *hi);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut data: Vec<&(u64, &[u8])> = data.iter().collect();
    data.sort_unstable_by_key(|(b, _)| *b);
    for (base, bytes) in data {
        let mut i = 0usize;
        while i + ptr_size <= bytes.len() {
            let w = if ptr_size == 8 {
                u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as u64
            };
            let target = if ptr_size == 4 { w & !1 } else { w };
            if !in_exec(target) {
                i += ptr_size;
                continue;
            }
            let mut j = i;
            while j + ptr_size <= bytes.len() {
                let w = if ptr_size == 8 {
                    u64::from_le_bytes(bytes[j..j + 8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(bytes[j..j + 4].try_into().unwrap()) as u64
                };
                let t = if ptr_size == 4 { w & !1 } else { w };
                if in_exec(t) {
                    j += ptr_size;
                } else {
                    break;
                }
            }
            let n = (j - i) / ptr_size;
            // A run of one code pointer is a vtable too when the
            // header checks pass: secondary vtables for a base
            // class (and `__func` thunks) often hold a single
            // slot before the next vtable's header. The typeinfo
            // name check below is what keeps a lone code pointer
            // in data from naming a vtable.
            if n >= 1
                && let Some((class, ott)) = vtable_header(sections, base + i as u64, ptr_size)
            {
                for k in 0..n {
                    // The reference's `r_anal_vtable_parse_at`
                    // stops the run after a slot when the NEXT
                    // slot's address has any xref to it
                    // (`r_anal_xrefs_count_at`): the slot after
                    // a referenced address is not a method of
                    // this vtable. On armeabi libcocos the
                    // xrefs are CODE/CALL from the `aar` scan
                    // decoding data bytes below `.text` as ARM
                    // branches, and truncating at them removes
                    // 263 `method.*` names the reference never
                    // lists (72% of the 367 only-ours).
                    let slot_addr = base + i as u64 + (k * ptr_size) as u64;
                    if k > 0 && xrefs.contains(&slot_addr) {
                        break;
                    }
                    let raw = read_word(sections, slot_addr, ptr_size).unwrap_or(0);
                    // A Thumb method's slot holds the address
                    // with its low bit set. The reference
                    // registers the method (and its flag) at
                    // that odd address, but `af` at an odd
                    // address creates no function — the analysis
                    // expects an even address, the Thumb bit
                    // belonging in the mode — so `af @@ method.*`
                    // silently skips it and no `method.*` name
                    // ever attaches (round 16: the whole std::
                    // cluster on libgame). Only even slot values
                    // name functions here; the odd ones keep
                    // whatever name the sweep gave them, or stay
                    // absent, exactly like the reference.
                    if ptr_size == 4 && raw & 1 != 0 {
                        continue;
                    }
                    let e = if ptr_size == 4 { raw & !1 } else { raw };
                    if e != 0 && seen.insert(e) {
                        let slot = k * ptr_size;
                        let name = if ott < 0 {
                            format!("method.{class}.virtual_{}_{slot}", -ott)
                        } else {
                            format!("method.{class}.virtual_{slot}")
                        };
                        out.push((e, name));
                    }
                }
            }
            i = j.max(i + ptr_size);
        }
    }
    out
}

fn find_starts_short(
    insns: &[r2arch::ShortInsn],
    bytes: &[u8],
    base: u64,
    arch: Arch,
    noreturn: &std::collections::HashSet<u64>,
) -> Vec<u64> {
    use r2arch::InsnType;
    let mut starts = BTreeSet::new();
    starts.insert(base);
    let word = |addr: u64| word_at(bytes, base, addr, arch);
    // Instructions come out in address order; look a target up by
    // binary search instead of building an address map over them.
    // A callee-saved `stp` counts as a prologue here too (see
    // `is_callee_saved_stp_word`).
    let at_prologue = |addr: u64| {
        insns
            .binary_search_by_key(&addr, |i| i.address)
            .map(|idx| {
                insns[idx].prologue
                    || is_callee_saved_stp_word(arch, word(addr).unwrap_or(0))
                    || is_callee_saved_str_word(arch, word(addr).unwrap_or(0))
            })
            .unwrap_or(false)
    };
    for (i, insn) in insns.iter().enumerate() {
        if insn.ty == InsnType::Call
            && let Some(t) = insn.branch_target
        {
            starts.insert(t);
        }
        if insn.ty.is_control_flow()
            && let Some(t) = insn.branch_target
            && at_prologue(t)
        {
            starts.insert(t);
        }
        if insn.ty == InsnType::Ret && at_prologue(insn.end_address()) {
            starts.insert(insn.end_address());
        }
        // Code after an unconditional terminator often starts a new
        // function a few instructions later, past trailing setup code.
        // The function starts at the first prologue, walked back over
        // prologue prefixes (`sub sp`, a PC-relative load) so a
        // two-instruction prologue is not split at its second half.
        // A call to a noreturn function is a terminator too: it
        // never falls through, so the reference's function ends at
        // the call and the next prologue starts a new function
        // (round 67: arm64 libcocos `bl imp.exit` at 0x23007d8, then
        // `stp x29, x30` at 0x23007dc — the reference lists it, the
        // sweep missed it because a `bl` is not a `Ret`/`Jmp`).
        // Measured: 1,986 such sites on arm64 libcocos, 1,985
        // already starts, exactly one new (0x23007dc); 41 on arm64
        // libgame, all already starts — no over-fire.
        if insn.ty == InsnType::Ret
            || insn.ty == InsnType::Jmp
            || (insn.ty == InsnType::Call
                && insn.branch_target.is_some_and(|t| noreturn.contains(&t)))
        {
            let end = (i + 13).min(insns.len());
            let mut found = None;
            for (j, next) in insns[i + 1..end].iter().enumerate() {
                if next.prologue
                    || is_callee_saved_stp_word(arch, word(next.address).unwrap_or(0))
                    || is_callee_saved_str_word(arch, word(next.address).unwrap_or(0))
                {
                    found = Some(i + 1 + j);
                    break;
                }
            }
            if let Some(mut j) = found {
                while j > i + 1
                    && is_prologue_prefix_short(arch, &insns[j - 1], word(insns[j - 1].address))
                {
                    j -= 1;
                }
                starts.insert(insns[j].address);
            }
        }
    }
    // A strong prologue only starts a function at a boundary: the
    // section start, right after a terminator, or after zero padding.
    // Mid-function saves (the second half of a split prologue,
    // shrink-wrapped saves) are not starts; when they really do start
    // a function the rules above find them. A call to a noreturn
    // function is a terminator here too (round 67, same `bl
    // imp.exit` / `stp x29, x30` case as above).
    for (i, insn) in insns.iter().enumerate() {
        if insn.strong_prologue
            && (i == 0
                || matches!(insns[i - 1].ty, InsnType::Ret | InsnType::Jmp)
                || (insns[i - 1].ty == InsnType::Call
                    && insns[i - 1]
                        .branch_target
                        .is_some_and(|t| noreturn.contains(&t)))
                || is_zero_bytes(
                    bytes,
                    base,
                    insns[i - 1].address,
                    insns[i - 1].size as usize,
                ))
        {
            starts.insert(insn.address);
        }
    }
    // Pointer-authentication prologues (`paciasp`/`pacibsp`, the
    // reference's `aap` exact patterns) start a function wherever
    // they occur: compilers emit them only at function entries, so
    // unlike `stp`/`sub sp` they are never a mid-function save.
    // Round 65: arm64 libcocos `fcn.0240a9fc` opens with `pacibsp`
    // after three `bl`s — no terminator before it, so none of the
    // rules above fire — and the reference (via `aap`) lists it.
    // The other four reference exact patterns are register-form
    // PACIA/AUTIA, which can occur mid-function, so they stay out.
    if arch == Arch::Aarch64 {
        for insn in insns {
            if matches!(word(insn.address), Some(0xd503_237f) | Some(0xd503_233f)) {
                starts.insert(insn.address);
            }
        }
    }
    starts.into_iter().collect()
}

fn find_starts(insns: &[Instruction], bytes: &[u8], base: u64) -> Vec<u64> {
    let mut starts = BTreeSet::new();
    starts.insert(base);
    let by_addr: std::collections::HashMap<u64, &Instruction> =
        insns.iter().map(|i| (i.address, i)).collect();
    let at_prologue = |addr: u64| {
        by_addr
            .get(&addr)
            .map(|i| {
                is_prologue(std::slice::from_ref(i))
                    || is_callee_saved_stp_full(i)
                    || is_callee_saved_str_full(i)
            })
            .unwrap_or(false)
    };
    for (i, insn) in insns.iter().enumerate() {
        if insn.ty == InsnType::Call
            && let Some(t) = insn.branch_target
        {
            starts.insert(t);
        }
        if insn.ty.is_control_flow()
            && let Some(t) = insn.branch_target
            && at_prologue(t)
        {
            starts.insert(t);
        }
        if insn.ty == InsnType::Ret && at_prologue(insn.end_address()) {
            starts.insert(insn.end_address());
        }
        // Code after an unconditional terminator often starts a new
        // function a few instructions later, past trailing setup code.
        // The function starts at the first prologue, walked back over
        // prologue prefixes so a two-instruction prologue is not split
        // at its second half.
        if insn.ty == InsnType::Ret || insn.ty == InsnType::Jmp {
            let end = (i + 13).min(insns.len());
            let mut found = None;
            for (j, next) in insns[i + 1..end].iter().enumerate() {
                if is_prologue(std::slice::from_ref(next))
                    || is_callee_saved_stp_full(next)
                    || is_callee_saved_str_full(next)
                {
                    found = Some(i + 1 + j);
                    break;
                }
            }
            if let Some(mut j) = found {
                while j > i + 1 && is_prologue_prefix_full(&insns[j - 1]) {
                    j -= 1;
                }
                starts.insert(insns[j].address);
            }
        }
    }
    // A strong prologue only starts a function at a boundary: the
    // section start, right after a terminator, or after zero padding.
    // Mid-function saves are not starts; when they really do start a
    // function the rules above find them.
    for (i, insn) in insns.iter().enumerate() {
        if is_strong_prologue(insn)
            && (i == 0
                || matches!(insns[i - 1].ty, InsnType::Ret | InsnType::Jmp)
                || is_zero_bytes(bytes, base, insns[i - 1].address, insns[i - 1].size()))
        {
            starts.insert(insn.address);
        }
    }
    // Pointer-authentication prologues (`paciasp`/`pacibsp`) start a
    // function wherever they occur (see `find_starts_short`): the
    // reference lists `fcn.0240a9fc` on arm64 libcocos, whose
    // `pacibsp` follows three `bl`s with no terminator before it.
    for insn in insns {
        if insn.mnemonic == "paciasp" || insn.mnemonic == "pacibsp" {
            starts.insert(insn.address);
        }
    }
    starts.into_iter().collect()
}

/// Whether the function at `cur` is shadowed by the function at
/// `prev`: `cur` opens with a prologue and only fall-through
/// instructions lie between `prev` and `cur`, so `cur` is the second
/// half of the prologue of the function at `prev` (a symbol at a
/// PC-relative load, with the frame save a few bytes later), not a
/// function of its own. `bytes` is the section holding both addresses,
/// `base` its address. Only close pairs (at most 16 bytes apart) are
/// considered, so a genuine short function between the two is never
/// merged away, and the gap must decode exactly up to `cur` with no
/// skipped bytes.
///
/// The discriminator is fall-through, not control flow: a
/// conditional branch (`cbz`, `b.cond`) in the gap falls through to
/// `cur` when its condition is false — a function that starts with a
/// null guard and then its prologue is one function, and the
/// reference lists only its start — so it does not block the merge.
/// What blocks it is an instruction that can never reach `cur`: a
/// `ret`, an unconditional `b`, a trap (`brk` — a pure-virtual
/// destructor is just `brk 1`), or a call to a noreturn function
/// (`bl std::terminate`, `bl exit` in a landing-pad fragment or a
/// noreturn wrapper). `noreturn` holds the addresses of known
/// noreturn functions (their PLT stubs for imports); a call to any
/// other target returns and falls through.
pub fn is_shadowed_start(
    bytes: &[u8],
    base: u64,
    arch: Arch,
    endian: Endian,
    prev: u64,
    cur: u64,
    noreturn: &std::collections::HashSet<u64>,
) -> bool {
    if cur <= prev || cur - prev > 16 {
        return false;
    }
    let Ok(dis) = Disassembler::with_endian(arch, endian) else {
        return false;
    };
    let Some(off) = prev.checked_sub(base).map(|o| o as usize) else {
        return false;
    };
    let Some(chunk) = bytes.get(off..off + (cur - prev) as usize + 4) else {
        return false;
    };
    let Ok(insns) = dis.disassemble_tolerant_short(chunk, prev) else {
        return false;
    };
    let mut addr = prev;
    for insn in &insns {
        if insn.address != addr {
            return false;
        }
        if insn.address == cur {
            let word = word_at(bytes, base, cur, arch);
            return insn.prologue || is_callee_saved_stp_word(arch, word.unwrap_or(0));
        }
        // An instruction that can never fall through to `cur` ends
        // the merge: a return, an unconditional jump, a trap, or a
        // call to a noreturn function. A conditional branch and a
        // call to a returning function both fall through, so they
        // do not.
        if insn.ty == InsnType::Ret
            || insn.ty == InsnType::Jmp
            || matches!(
                insn.ty,
                InsnType::Syscall | InsnType::Interrupt | InsnType::Trap
            )
            || (insn.ty == InsnType::Call
                && insn.branch_target.is_some_and(|t| noreturn.contains(&t)))
        {
            return false;
        }
        addr = insn.end_address();
        if addr > cur {
            return false;
        }
    }
    false
}

/// All cross-references in a decoded instruction stream.
pub fn xrefs(insns: &[Instruction]) -> Vec<Xref> {
    let mut out = Vec::new();
    for insn in insns {
        if let Some(t) = insn.branch_target {
            let kind = match insn.ty {
                InsnType::Call => XrefKind::Call,
                InsnType::Jmp | InsnType::Jcc => XrefKind::Jump,
                _ => continue,
            };
            out.push(Xref {
                from: insn.address,
                to: t,
                kind,
            });
        }
    }
    out
}

/// Map each target address to the xrefs pointing at it.
pub fn xrefs_to(insns: &[Instruction]) -> BTreeMap<u64, Vec<Xref>> {
    let mut map: BTreeMap<u64, Vec<Xref>> = BTreeMap::new();
    for x in xrefs(insns) {
        map.entry(x.to).or_default().push(x);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        // push rbp; mov rbp,rsp; xor eax,eax; call +0; ret
        // 55 48 89 e5 31 c0 e8 00 00 00 00 c3
        vec![
            0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3,
        ]
    }

    #[test]
    fn finds_entry_and_call_target() {
        let fns = analyze(&sample(), Arch::X86_64, Endian::Little, 0x1000).unwrap();
        assert!(!fns.is_empty());
        assert_eq!(fns[0].addr, 0x1000);
        assert_eq!(fns[0].blocks.len(), 1);
        // Call target 0x100b starts a second function, so the first holds 4 insns.
        assert_eq!(fns[0].insn_count(), 4);
        assert_eq!(fns.len(), 2);
    }

    #[test]
    fn blocks_split_on_branch() {
        // xor eax,eax; je +2; nop; ret
        let bytes = [0x31, 0xc0, 0x74, 0x02, 0x90, 0xc3];
        let dis = Disassembler::new(Arch::X86_64).unwrap();
        let insns = dis.disassemble(&bytes, 0x1000).unwrap();
        let fns = analyze_insns(&insns, &[0x1000]);
        assert_eq!(fns.len(), 1);
        assert!(fns[0].blocks.len() >= 2);
    }

    #[test]
    fn aarch64_str_preindex_prologue_starts_at_str() {
        // ret; str x25, [sp, #-0x40]!; stp x24, x23, [sp, #0x10];
        // stp x22, x21, [sp, #0x20]; ret
        let words: [u32; 5] = [
            0xd65f_03c0,
            0xf81c_0ff9,
            0xa901_5ff8,
            0xa902_57f6,
            0xd65f_03c0,
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (fns, _, _) = analyze_summary_with_calls(
            &bytes,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            false,
            &std::collections::HashSet::new(),
        )
        .unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert!(addrs.contains(&0x1004), "starts: {addrs:x?}");
        assert!(!addrs.contains(&0x1008), "starts: {addrs:x?}");
    }

    #[test]
    fn aarch64_pacibsp_prologue_starts_at_pacibsp() {
        // Round 65: ret; pacibsp; stp x29, x30, [sp, #-16]!; ret.
        // The function starts at the `pacibsp`, not at the `stp` 4
        // bytes later: all 29 pacibsp words in arm64 libcocos
        // `.text` are reference function starts, and 6 were missed
        // because the sweep only saw the following `stp`.
        let words: [u32; 4] = [
            0xd65f_03c0, // ret
            0xd503_233f, // pacibsp
            0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
            0xd65f_03c0, // ret
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (fns, _, _) = analyze_summary_with_calls(
            &bytes,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            false,
            &std::collections::HashSet::new(),
        )
        .unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert!(addrs.contains(&0x1004), "starts: {addrs:x?}");
        assert!(!addrs.contains(&0x1008), "starts: {addrs:x?}");
    }

    #[test]
    fn aarch64_pacibsp_prologue_starts_mid_stream() {
        // Round 65: `bl; bl; bl; pacibsp; stp x29, x30, [sp, #-16]!`
        // — the `pacibsp` follows calls, not a terminator, so none
        // of the after-terminator rules fire. The reference lists
        // `fcn.0240a9fc` here (arm64 libcocos). The `pacibsp` word
        // itself is the start; the `bl` targets are not starts
        // (they are outside this byte range).
        let words: [u32; 6] = [
            0x9400_0001, // bl 0x1004 (self-range, harmless)
            0xd503_233f, // pacibsp at 0x1004
            0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
            0xd65f_03c0, // ret
            0xd65f_03c0,
            0xd65f_03c0,
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (fns, _, _) = analyze_summary_with_calls(
            &bytes,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            false,
            &std::collections::HashSet::new(),
        )
        .unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert!(addrs.contains(&0x1004), "starts: {addrs:x?}");
        assert!(!addrs.contains(&0x1008), "starts: {addrs:x?}");
    }

    #[test]
    fn aarch64_noreturn_call_starts_next_prologue() {
        // Round 67: a call to a noreturn function never falls
        // through, so the strong prologue right after it starts a
        // new function (`bl imp.exit` at 0x23007d8, then `stp x29,
        // x30` at 0x23007dc on arm64 libcocos — the reference lists
        // it, the sweep missed it because a `bl` is not a
        // `Ret`/`Jmp`). A call to a returning function does not
        // start one: the prologue after it is mid-stream. (The
        // `mov` between the two calls matters: a `ret` there would
        // make the second `stp` a start through the pre-existing
        // after-`ret` rule instead.)
        let words: [u32; 8] = [
            0x9400_0006, // bl 0x1018 (noreturn)
            0xa9bf_7bfd, // stp x29, x30, [sp, #-16]! at 0x1004
            0xaa01_03e0, // mov x0, x1
            0x9400_0004, // bl 0x101c (returning)
            0xa9bf_7bfd, // stp x29, x30, [sp, #-16]! at 0x1010
            0xd65f_03c0, // ret
            0xd65f_03c0, // 0x1018: ret (noreturn target)
            0xd65f_03c0, // 0x101c: ret (returning target)
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let noreturn: std::collections::HashSet<u64> = [0x1018].into_iter().collect();
        let (fns, _, _) = analyze_summary_with_calls(
            &bytes,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            false,
            &noreturn,
        )
        .unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert!(addrs.contains(&0x1004), "starts: {addrs:x?}");
        assert!(!addrs.contains(&0x1010), "starts: {addrs:x?}");
    }

    #[test]
    fn aarch64_summary_jumps_only_reachable() {
        // Round 64: `b 0x1010` at the section base is reachable
        // and its target is a jump; the `b 0x1020` after the
        // `ret` is dead code (a literal-pool word decodes the
        // same way) and must NOT be collected. Seeding the dead
        // one added ~2,480 stubs the reference never lists on
        // arm64 libcocos.
        let words: [u32; 9] = [
            0x1400_0004, // b 0x1010
            0xd65f_03c0, // ret
            0x1400_0008, // b 0x1020 (unreachable)
            0xd65f_03c0, // ret
            0xd65f_03c0, // 0x1010: ret
            0xd65f_03c0,
            0xd65f_03c0,
            0xd65f_03c0,
            0xd65f_03c0, // 0x1020: ret
        ];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let (_, _, jumps) = analyze_summary_with_calls(
            &bytes,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            true,
            &std::collections::HashSet::new(),
        )
        .unwrap();
        assert_eq!(jumps, vec![0x1010], "jumps: {jumps:x?}");
    }

    #[test]
    fn xrefs_find_call() {
        let dis = Disassembler::new(Arch::X86_64).unwrap();
        let insns = dis.disassemble(&sample(), 0x1000).unwrap();
        let xs = xrefs(&insns);
        assert_eq!(xs.len(), 1);
        assert_eq!(xs[0].kind, XrefKind::Call);
        assert_eq!(xs[0].to, 0x100b);
    }

    #[test]
    fn empty_input_errors() {
        assert!(analyze(&[], Arch::X86_64, Endian::Little, 0x1000).is_err());
    }

    #[test]
    fn aarch64_prologue() {
        let bytes: Vec<u8> = [
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6,
        ]
        .to_vec();
        let fns = analyze(&bytes, Arch::Aarch64, Endian::Little, 0x1000).unwrap();
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].blocks.len(), 1);
    }

    #[test]
    fn call_targets_finds_arm_bl() {
        // bl 0x1008; bx lr; nop; bl 0x1010; bx lr
        let bytes: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0xeb, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
            0xff, 0xeb, 0x1e, 0xff, 0x2f, 0xe1,
        ];
        let targets = call_targets(&bytes, Arch::Arm, Endian::Little, 0x1000).unwrap();
        assert_eq!(targets, vec![0x1008, 0x1010]);
    }

    #[test]
    fn arm_expand_calls_falls_through_conditional_return() {
        // Round 16: `it ne; bx lr` is a conditional return — it
        // returns only when `ne` holds, so the walk must fall
        // through to the `bl` after it. Breaking there lost 19
        // real functions on armeabi libUE4, whose only callers sit
        // after a conditional return. Bytes (Thumb, base 0x1000):
        // `it ne; bx lr; bl 0x1010; bx lr`.
        let bytes: Vec<u8> = vec![
            0x1c, 0xbf, 0x70, 0x47, 0x00, 0xf0, 0x04, 0xf8, 0x70, 0x47, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let calls = arm_expand_calls(&bytes, 0x1000, 0x1000, true, 0x1010, 100);
        assert_eq!(calls, vec![(0x1010, true)]);
    }

    #[test]
    fn mode_aware_sweep_switches_at_hints() {
        // ARM code at 0x1000 (`bl 0x1008`) then a Thumb hint at
        // 0x1008: the Thumb `bl` there (0xf000 0xf802 -> bl 0x1010
        // in Thumb encoding) must be found in Thumb mode, and the
        // ARM bytes at 0x1008 must not be misread as an ARM `bl`.
        let bytes: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0xeb, // 0x1000 ARM bl 0x1008
            0x1e, 0xff, 0x2f, 0xe1, // 0x1004 ARM bx lr
            0x00, 0xf0, 0x02, 0xf8, // 0x1008 Thumb bl 0x1010
            0x00, 0xbf, // 0x100c Thumb nop
            0x70, 0x47, // 0x100e Thumb bx lr
        ];
        let targets = arm_calls_mode_aware(&bytes, 0x1000, &[(0x1008, true)], false);
        assert_eq!(targets, vec![(0x1008, false), (0x1010, true)]);
        // Without the hint the Thumb bytes decode as ARM and the
        // 0x1010 target is missed (the ARM decode of 0x00f001f8 is
        // not a call to 0x1010).
        let targets = arm_calls_mode_aware(&bytes, 0x1000, &[], false);
        assert_eq!(targets, vec![(0x1008, false)]);
    }

    #[test]
    fn mode_aware_sweep_flips_on_stepped_over_hint() {
        // Round 17: the mode comes from the RANGED lookup
        // (`archBits`), so a hint the sweep steps over
        // mid-instruction still flips the mode from the next
        // address on. A Thumb hint at 0x1002 sits inside the ARM
        // `bl` at 0x1000; the sweep lands on 0x1004, where the
        // ranged lookup returns Thumb, and the Thumb `bl` there
        // (0xf000 0xf802 -> bl 0x100c) is found in Thumb mode.
        let bytes: Vec<u8> = vec![
            0x06, 0x00, 0x00, 0xeb, // 0x1000 ARM bl 0x1020
            0x00, 0xf0, 0x02, 0xf8, // 0x1004 Thumb bl 0x100c
            0x70, 0x47, // 0x1008 Thumb bx lr
        ];
        let targets = arm_calls_mode_aware(&bytes, 0x1000, &[(0x1002, true)], false);
        assert_eq!(targets, vec![(0x100c, true), (0x1020, false)]);
    }

    #[test]
    fn mode_aware_sweep_codealign_trap() {
        // Round 17: the codealign trap. A Thumb hint at 0x1002
        // flips the sweep to Thumb at 0x1004; a Thumb `nop` steps
        // to 0x1006, where a 32-bit hint flips it back to ARM —
        // but 0x1006 is 2-mod-4, so the decode fails the alignment
        // check and the sweep steps the frozen minop (4) forever
        // on 2-mod-4 addresses, never landing on the ARM `bl` at
        // 0x1008. Only the first `bl` is found.
        let bytes: Vec<u8> = vec![
            0x06, 0x00, 0x00, 0xeb, // 0x1000 ARM bl 0x1020
            0x00, 0xbf, // 0x1004 Thumb nop
            0x00, 0xbf, // 0x1006 Thumb nop
            0x08, 0x00, 0x00, 0xeb, // 0x1008 ARM bl 0x1030 (never decoded)
            0x1e, 0xff, 0x2f, 0xe1, // 0x100c ARM bx lr
        ];
        let targets =
            arm_calls_mode_aware(&bytes, 0x1000, &[(0x1002, true), (0x1006, false)], false);
        assert_eq!(targets, vec![(0x1020, false)]);
    }

    #[test]
    fn mode_aware_sweep_skips_call_after_invalid() {
        // `bl 0x1008` at 0x1000, then an undecodable word at 0x1004,
        // then `bl 0x1010` at 0x1008: the reference's `valid` flag
        // suppresses the call right after the invalid word.
        let bytes: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0xeb, // 0x1000 ARM bl 0x1008
            0xff, 0xff, 0xff, 0xff, // 0x1004 invalid (ARM)
            0x01, 0x00, 0x00, 0xeb, // 0x1008 ARM bl 0x1010
            0x1e, 0xff, 0x2f, 0xe1, // 0x100c ARM bx lr
        ];
        let targets = arm_calls_mode_aware(&bytes, 0x1000, &[], false);
        assert_eq!(targets, vec![(0x1008, false)]);
    }

    #[test]
    fn sweep_blx_switches_callee_mode() {
        // ARM `blx 0x100a` at 0x1004: the target is a Thumb
        // function, so the sweep reports it with Thumb mode even
        // though the caller is ARM.
        let bytes: Vec<u8> = vec![
            0x00, 0x00, 0xa0, 0xe1, // 0x1000 mov r0, r0
            0xff, 0xff, 0xff, 0xfb, // 0x1004 blx 0x100a
            0x1e, 0xff, 0x2f, 0xe1, // 0x1008 bx lr
        ];
        let targets = arm_calls_mode_aware(&bytes, 0x1000, &[], false);
        assert_eq!(targets, vec![(0x100a, true)]);
    }

    #[test]
    fn branch_hints_cover_calls_and_jumps() {
        // Thumb at 0x1000: cmp r0, #0; beq 0x100a; bl 0x1018; bx lr;
        // 0x100a: nop; 0x100c: bl 0x1026; bx lr. The hint set holds
        // every direct branch target with the caller's mode: the
        // conditional branch to 0x100a and both call targets.
        let bytes: Vec<u8> = vec![
            0x00, 0x28, // 0x1000 cmp r0, #0
            0x02, 0xd0, // 0x1002 beq 0x100a
            0x00, 0xf0, 0x08, 0xf8, // 0x1004 bl 0x1018
            0x70, 0x47, // 0x1008 bx lr
            0x00, 0xbf, // 0x100a nop
            0x00, 0xf0, 0x0b, 0xf8, // 0x100c bl 0x1026
            0x70, 0x47, // 0x1010 bx lr
        ];
        let hints = arm_branch_hint_targets(&bytes, 0x1000, 0x1000, true, 0x1012, 512);
        assert_eq!(hints, vec![(0x100a, true), (0x1018, true), (0x1026, true)]);
    }

    #[test]
    fn expand_calls_follows_conditional_branch() {
        // Thumb at 0x1000: cmp r0, #0; beq 0x100c; bl 0x1020; bx lr;
        // 0x100c: bl 0x1030; bx lr. Both call targets are found,
        // with the caller's (Thumb) mode.
        let bytes: Vec<u8> = vec![
            0x00, 0x28, // 0x1000 cmp r0, #0
            0x03, 0xd0, // 0x1002 beq 0x100c
            0x00, 0xf0, 0x0c, 0xf8, // 0x1004 bl 0x1020
            0x70, 0x47, // 0x1008 bx lr
            0x00, 0x00, // 0x100a padding
            0x00, 0xf0, 0x10, 0xf8, // 0x100c bl 0x1030
            0x70, 0x47, // 0x1010 bx lr
        ];
        let targets = arm_expand_calls(&bytes, 0x1000, 0x1000, true, 0x1040, 64);
        assert_eq!(targets, vec![(0x1020, true), (0x1030, true)]);
    }

    #[test]
    fn expand_calls_stops_at_next_function() {
        // ARM at 0x2000: bl 0x2010; bx lr. The expansion must not
        // walk past stop_at (0x2008) into the next function even
        // though a `bl` sits there.
        let bytes: Vec<u8> = vec![
            0x02, 0x00, 0x00, 0xeb, // 0x2000 bl 0x2010
            0x1e, 0xff, 0x2f, 0xe1, // 0x2004 bx lr
            0x00, 0x00, 0x00, 0xeb, // 0x2008 bl 0x2010 (next fn)
            0x1e, 0xff, 0x2f, 0xe1, // 0x200c bx lr
        ];
        let targets = arm_expand_calls(&bytes, 0x2000, 0x2000, false, 0x2008, 64);
        assert_eq!(targets, vec![(0x2010, false)]);
    }

    #[test]
    fn expand_calls_stops_at_invalid_word() {
        // Thumb at 0x1000: bl 0x1010, then an undecodable halfword
        // pair (a literal pool): the walk ends there instead of
        // decoding pool bytes as calls.
        let bytes: Vec<u8> = vec![
            0x00, 0xf0, 0x06, 0xf8, // 0x1000 bl 0x1010
            0xde, 0xff, // 0x1004 undefined Thumb (0xffde)
            0x00, 0xf0, 0x0b, 0xf8, // 0x1006 bl 0x1020 (unreached)
            0x70, 0x47, // 0x100a bx lr
        ];
        let targets = arm_expand_calls(&bytes, 0x1000, 0x1000, true, 0x1040, 64);
        assert_eq!(targets, vec![(0x1010, true)]);
    }

    #[test]
    fn walk_measures_tight_extents_through_wide_return() {
        // Round 20: the walk's decoded ranges are the function's
        // tight extents. Thumb at 0x1000: push.w {r4, lr};
        // bl 0x1010; pop.w {r4, pc}; then a `bl 0x1020` at 0x100c
        // that must NOT be walked: the `pop.w` ends the block, so
        // the extent stops at 0x100c and the later call is not
        // recorded. (Without the `pop.w` classifier fix the walk
        // fell through and the extent ran to 0x1010 with the extra
        // call.)
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, // 0x1000 push.w {r4, lr}
            0x00, 0xf0, 0x04, 0xf8, // 0x1004 bl 0x1010
            0xbd, 0xe8, 0x10, 0x80, // 0x1008 pop.w {r4, pc}
            0x00, 0xf0, 0x08, 0xf8, // 0x100c bl 0x1020 (unreached)
            0x70, 0x47, // 0x1010 bx lr
        ];
        let walked = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1020, 64);
        assert_eq!(walked.calls, vec![(0x1010, true)]);
        assert_eq!(walked.intervals, vec![(0x1000, 0x100c)]);
        assert_eq!(walked.max_end(0x1000), 0x100c);
    }

    #[test]
    fn walk_collects_literal_pool_refs() {
        // Thumb at 0x1000: ldr r3, [pc, #8] (pool 0x100c);
        // ldr.w fp, [pc, #0x10] (pool 0x1014); bx lr. Both loads
        // record their pool address; the loaded value is read by
        // the caller.
        let bytes: Vec<u8> = vec![
            0x02, 0x4a, // 0x1000 ldr r3, [pc, #8]
            0xdf, 0xf8, 0x10, 0xb0, // 0x1002 ldr.w fp, [pc, #0x10]
            0x70, 0x47, // 0x1006 bx lr
        ];
        let walked = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1020, 64);
        assert_eq!(walked.pool_refs, vec![(0x1000, 0x100c), (0x1002, 0x1014)]);
        assert_eq!(walked.intervals, vec![(0x1000, 0x1008)]);
    }

    #[test]
    fn walk_collects_arm_literal_pool_refs() {
        // ARM at 0x1000: ldr r0, [r1, #4] (register base — no
        // pool ref); ldr r0, [pc, #0] (pool 0x100c); bx lr.
        let bytes: Vec<u8> = vec![
            0x04, 0x00, 0x91, 0xe5, // 0x1000 ldr r0, [r1, #4]
            0x00, 0x00, 0x9f, 0xe5, // 0x1004 ldr r0, [pc, #0]
            0x1e, 0xff, 0x2f, 0xe1, // 0x1008 bx lr
        ];
        let walked = arm_expand_calls_full(&bytes, 0x1000, 0x1000, false, 0x1020, 64);
        assert_eq!(walked.pool_refs, vec![(0x1004, 0x100c)]);
        assert_eq!(walked.intervals, vec![(0x1000, 0x100c)]);
    }

    #[test]
    fn walk_records_block_starts() {
        // `push; b target` (linear, one block) then the branch
        // target: block starts are the seed and the target only —
        // the fall-through after the unconditional branch is
        // unreachable, and a call does not split a block.
        // Bytes: 0x1000 push.w {r4, lr} (2d e9 10 40); 0x1004 b 0x1010
        // (04 e0); 0x1006 bl 0x2000 (unreached); 0x1010 movs r0, #1
        // (01 20); 0x1012 pop {r4, pc} (10 bd).
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x04, 0xe0, 0x00, 0xf0, 0x00, 0xf8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x20, 0x10, 0xbd,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert_eq!(walk.block_starts, vec![0x1000, 0x1010]);
        // A conditional branch splits the block: the target and the
        // fall-through are both block starts.
        // 0x1000 push.w {r4, lr}; 0x1004 beq 0x1010 (04 d0);
        // 0x1006 movs r0, #0; 0x1008 pop {r4, pc};
        // 0x1010 movs r0, #1; 0x1012 pop {r4, pc}.
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x04, 0xd0, 0x00, 0x20, 0x10, 0xbd, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x20, 0x10, 0xbd,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert_eq!(walk.block_starts, vec![0x1000, 0x1006, 0x1010]);
    }

    #[test]
    fn walk_loop_back_edge_rescued_by_ret_is_clean() {
        // Round 22: the round-21 strict flag marked any revisit
        // broken, but the reference's `last_ret` is NOT sticky
        // (`walk_exit`, `fcn.c:1315`): the ret-ending
        // fall-through block's exit runs after the duplicate
        // frame's error and overwrites it. A back-edge to a
        // mid-block address, with the fall-through ending in a
        // return: 0x1000 push.w {r4, lr}; 0x1004 movs r0, #0;
        // 0x1006 bne 0x1004 (fd d1); 0x1008 pop {r4, pc}.
        // Verified against the reference on the equivalent ARM
        // bytes (round 22): `af` creates the pool-load target
        // the function loads, i.e. the walk returns END.
        let bytes: Vec<u8> = vec![0x2d, 0xe9, 0x10, 0x40, 0x00, 0x20, 0xfd, 0xd1, 0x10, 0xbd];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert!(!walk.broken);
        assert_eq!(walk.intervals, vec![(0x1000, 0x100a)]);
    }

    #[test]
    fn walk_loop_back_edge_as_last_successor_is_broken() {
        // The rescue above only works when a ret-ending block
        // runs AFTER the duplicate frame. When the
        // fall-through itself loops back, the duplicate error
        // is the last assignment and the walk fails: 0x1000
        // push.w {r4, lr}; 0x1004 movs r0, #0; 0x1006 bne
        // 0x1004 (fd d1); 0x1008 b 0x1004 (fc e7).
        let bytes: Vec<u8> = vec![0x2d, 0xe9, 0x10, 0x40, 0x00, 0x20, 0xfd, 0xd1, 0xfc, 0xe7];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert!(walk.broken);
    }

    #[test]
    fn walk_duplicate_deferred_target_rescued_by_ret() {
        // Round 22: two conditional branches to the same target
        // defer it twice, and the second frame finds the block
        // — but the ret-ending fall-through block's exit runs
        // after that error and overwrites it, so the reference
        // returns END. Verified against the reference on
        // equivalent ARM bytes (round 22): `af` creates the
        // pool-load target. 0x1000 push.w {r4, lr}; 0x1004 beq
        // 0x1010 (04 d0); 0x1006 beq 0x1010 (03 d0); 0x1008 pop
        // {r4, pc}; 0x1010 movs r0, #1; 0x1012 pop {r4, pc}.
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x04, 0xd0, 0x03, 0xd0, 0x10, 0xbd, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x20, 0x10, 0xbd,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert!(!walk.broken);
    }

    #[test]
    fn walk_jump_back_edge_rescued_by_ret_is_clean() {
        // The fcn.002f33e0 shape (round 21): an unconditional
        // jump back into the entry block, rescued by the
        // ret-ending fall-through block. 0x1000 push.w {r4,
        // lr}; 0x1004 beq 0x100c (02 d0); 0x1006 pop {r4, pc};
        // 0x100c movs r0, #1; 0x100e b 0x1004 (f9 e7).
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x02, 0xd0, 0x10, 0xbd, 0x00, 0x00, 0x00, 0x00, 0x01, 0x20,
            0xf9, 0xe7,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert!(!walk.broken);
    }

    #[test]
    fn walk_clean_straight_line_not_broken() {
        // push.w; bl; pop.w — no revisit, so the reference's walk
        // completes and its refs are followed.
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x00, 0xf0, 0x04, 0xf8, 0xbd, 0xe8, 0x10, 0x80, 0x70, 0x47,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, 64);
        assert!(!walk.broken);
        assert_eq!(walk.calls, vec![(0x1010, true)]);
        // Forward-only branches do not break the walk either:
        // push.w; b 0x1010; (unreached bl); movs r0, #1; pop.
        let bytes: Vec<u8> = vec![
            0x2d, 0xe9, 0x10, 0x40, 0x04, 0xe0, 0x00, 0xf0, 0x00, 0xf8, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x20, 0x10, 0xbd,
        ];
        let walk = arm_expand_calls_full(&bytes, 0x1000, 0x1000, true, 0x1014, usize::MAX);
        assert!(!walk.broken);
    }

    // Round 71: AArch64 walk-end tests. Bytes are hand-encoded
    // little-endian AArch64 (verified against our rasm2 -a arm64):
    // nop 1f 20 03 d5, ret c0 03 5f d6, br x0 00 00 1f d6,
    // cbz x0, #T 0xB4000000 | (((T-pc)/4) << 5), b.ne #T
    // 0x54000000 | (((T-pc)/4) << 5) | 1, b #T
    // 0x14000000 | ((T-pc)/4 & 0x3ffffff).
    fn a64(bytes: &[u8], stop_at: u64) -> Aarch64WalkEnd {
        aarch64_walk_end(bytes, 0x1000, 0x1000, stop_at)
    }

    #[test]
    fn a64_walk_straight_line_ret_is_end() {
        // nop; nop; ret — no revisit, the walk completes.
        let bytes: Vec<u8> = vec![
            0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        assert_eq!(a64(&bytes, 0x100c), Aarch64WalkEnd::End);
    }

    #[test]
    fn a64_walk_br_block_is_nop() {
        // nop; br x0 — the block ends in an indirect branch, so the
        // walk returns R_ANAL_RET_NOP: the neither-line sites' exit.
        let bytes: Vec<u8> = vec![0x1f, 0x20, 0x03, 0xd5, 0x00, 0x00, 0x1f, 0xd6];
        assert_eq!(a64(&bytes, 0x1008), Aarch64WalkEnd::Nop);
    }

    #[test]
    fn a64_walk_br_nop_rescued_by_ret_is_end() {
        // The good-site caller shape: the dispatch block is the
        // conditional branch's jump target and the fall-through
        // returns, so the ret exit runs after the NOP exit and the
        // walk ends END. 0x1000 cbz x0, 0x100c; 0x1004 ret;
        // 0x1008 nop; 0x100c br x0.
        let bytes: Vec<u8> = vec![
            0x60, 0x00, 0x00, 0xb4, 0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20, 0x03, 0xd5, 0x00, 0x00,
            0x1f, 0xd6,
        ];
        assert_eq!(a64(&bytes, 0x1010), Aarch64WalkEnd::End);
    }

    #[test]
    fn a64_walk_br_nop_as_last_successor_is_nop() {
        // The neither-site shape: the dispatch block is the
        // fall-through, so its NOP exit runs last. 0x1000 cbz x0,
        // 0x100c; 0x1004 br x0; 0x1008 nop; 0x100c ret.
        let bytes: Vec<u8> = vec![
            0x60, 0x00, 0x00, 0xb4, 0x00, 0x00, 0x1f, 0xd6, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03,
            0x5f, 0xd6,
        ];
        assert_eq!(a64(&bytes, 0x1010), Aarch64WalkEnd::Nop);
    }

    #[test]
    fn a64_walk_loop_back_edge_as_last_successor_is_error() {
        // Mirror of the ARM test: 0x1000 nop; 0x1004 b.ne 0x1004;
        // 0x1008 b 0x1004. The back-edge error is the last
        // successor's result, so the walk ends ERROR.
        let bytes: Vec<u8> = vec![
            0x1f, 0x20, 0x03, 0xd5, 0x01, 0x00, 0x00, 0x54, 0xff, 0xff, 0xff, 0x17,
        ];
        assert_eq!(a64(&bytes, 0x100c), Aarch64WalkEnd::Error);
    }

    #[test]
    fn a64_walk_duplicate_target_rescued_by_ret_is_end() {
        // Mirror of the ARM test: two conditional branches to the
        // same target, rescued by the ret-ending fall-through.
        // 0x1000 cbz x0, 0x1010; 0x1004 cbz x0, 0x1010; 0x1008 ret;
        // 0x100c nop; 0x1010 ret.
        let bytes: Vec<u8> = vec![
            0x80, 0x00, 0x00, 0xb4, 0x60, 0x00, 0x00, 0xb4, 0xc0, 0x03, 0x5f, 0xd6, 0x1f, 0x20,
            0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        assert_eq!(a64(&bytes, 0x1014), Aarch64WalkEnd::End);
    }

    #[test]
    fn merge_intervals_joins_adjacent_only() {
        assert_eq!(
            merge_intervals(vec![(0x1010, 0x1014), (0x1000, 0x1004), (0x1004, 0x1008)]),
            vec![(0x1000, 0x1008), (0x1010, 0x1014)]
        );
        assert_eq!(
            merge_intervals(vec![(0x1000, 0x1000)]),
            Vec::<(u64, u64)>::new()
        );
    }

    #[test]
    fn icod_gate_passes_push_ret_prologue() {
        // Round 20: the reference's `r_anal_data_type` gate
        // (data.c:6): first instruction size > 2 AND push, ret,
        // or prelude. Real bytes: ARM `pop {r2, r3, r4, pc}` (the
        // 0xaf418 target on armeabi libgame), ARM `push
        // {r4, r5, r6, lr}`, Thumb `push.w {r4, lr}` — all pass.
        // A 2-byte Thumb `strh` and an ARM `add r0, sp, #4` fail.
        let arm_pop: Vec<u8> = vec![0x1c, 0x80, 0xbd, 0xe8];
        assert_eq!(arm_icod_gate(&arm_pop, 0x1000, 0x1000, false), Some(4));
        let arm_push: Vec<u8> = vec![0x70, 0x40, 0x2d, 0xe9];
        assert_eq!(arm_icod_gate(&arm_push, 0x1000, 0x1000, false), Some(4));
        let thumb_pushw: Vec<u8> = vec![0x2d, 0xe9, 0x10, 0x40];
        assert_eq!(arm_icod_gate(&thumb_pushw, 0x1000, 0x1000, true), Some(4));
        let thumb_strh: Vec<u8> = vec![0x08, 0x80];
        assert_eq!(arm_icod_gate(&thumb_strh, 0x1000, 0x1000, true), None);
        let arm_add: Vec<u8> = vec![0x04, 0x00, 0x8d, 0xe2];
        assert_eq!(arm_icod_gate(&arm_add, 0x1000, 0x1000, false), None);
        // Misaligned for the mode: the reference's codealign check
        // fails the decode before it starts, so the gate fails even
        // though the bytes at the odd address decode as a pop.
        assert_eq!(arm_icod_gate(&arm_pop, 0x1000, 0x1001, false), None);
        // Round 22: a conditional return is `CRET`, not `RET`, in
        // the reference's ARM plugin, so it does NOT pass the gate
        // — the 0xba768 target on armeabi libgame starts with
        // `popeq {r4, r5, r6, r7, r8, pc}` and must be rejected.
        // But the plugin's RET is kind-specific: `bx lr` is RET
        // whatever the condition, so `bxeq lr` (the 0x266a50 target)
        // and `bxne lr` pass, while the unconditional `bx lr`
        // passes too.
        let arm_popeq: Vec<u8> = vec![0xf0, 0x81, 0xbd, 0x08];
        assert_eq!(arm_icod_gate(&arm_popeq, 0x1000, 0x1000, false), None);
        let arm_bxeq: Vec<u8> = vec![0x1e, 0xff, 0x2f, 0x01];
        assert_eq!(arm_icod_gate(&arm_bxeq, 0x1000, 0x1000, false), Some(4));
        let arm_bxne: Vec<u8> = vec![0x1e, 0xff, 0x2f, 0x11];
        assert_eq!(arm_icod_gate(&arm_bxne, 0x1000, 0x1000, false), Some(4));
        let arm_bx: Vec<u8> = vec![0x1e, 0xff, 0x2f, 0xe1];
        assert_eq!(arm_icod_gate(&arm_bx, 0x1000, 0x1000, false), Some(4));
        assert_eq!(arm_icod_gate(&thumb_pushw, 0x1000, 0x1001, true), None);
        assert_eq!(arm_icod_gate(&[], 0x1000, 0x1000, false), None);
        assert_eq!(arm_icod_gate(&arm_pop, 0x1000, 0x2000, false), None);
    }

    #[test]
    fn split_prologue_is_one_function() {
        // sub sp, sp, #0x120; stp x29, x30, [sp, #0x100]; ret;
        // stp x29, x30, [sp, #-0x10]!; ret
        // The stp at +4 is the second half of the first prologue, not
        // a function start; the pre-index stp after the ret is one.
        let bytes: Vec<u8> = vec![
            0xff, 0x43, 0x05, 0xd1, 0xfd, 0x7b, 0x10, 0xa9, 0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b,
            0xbf, 0xa9, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        let fns = analyze_summary(&bytes, Arch::Aarch64, Endian::Little, 0x1000).unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, vec![0x1000, 0x100c]);
    }

    #[test]
    fn lookahead_walks_back_over_pc_relative_load() {
        // push {r4, lr}; bx lr; ldr r3, [pc, #0]; push {r4, lr}; bx lr
        // The second function starts at the ldr, not at its push.
        let bytes: Vec<u8> = vec![
            0x10, 0x40, 0x2d, 0xe9, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x30, 0x9f, 0xe5, 0x10, 0x40,
            0x2d, 0xe9, 0x1e, 0xff, 0x2f, 0xe1,
        ];
        let fns = analyze_summary(&bytes, Arch::Arm, Endian::Little, 0x1000).unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, vec![0x1000, 0x1008]);
    }

    #[test]
    fn callee_saved_stp_is_a_prologue() {
        // b #0x1004; stp x20, x19, [sp, #0x10]; mov x29, sp; ret
        // A thunk starting with a callee-saved save is a function start
        // when branched to.
        let bytes: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x14, 0xf4, 0x4f, 0x01, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03,
            0x5f, 0xd6,
        ];
        let fns = analyze_summary(&bytes, Arch::Aarch64, Endian::Little, 0x1000).unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, vec![0x1000, 0x1004]);
    }

    #[test]
    fn prologue_after_zero_padding_is_a_function() {
        // push rbp; mov rbp, rsp at 0 and at 16, zeros between.
        // The second prologue follows no terminator, only zero
        // padding, and must still start a function.
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
        bytes[16..20].copy_from_slice(&[0x55, 0x48, 0x8b, 0xec]);
        let fns = analyze_summary(&bytes, Arch::X86_64, Endian::Little, 0x1000).unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, vec![0x1000, 0x1010]);
    }

    #[test]
    fn adrp_is_not_a_prologue_prefix() {
        // ret; then real bytes from libgame arm64 at 0xe187c:
        // adrp x1, #0x533000; sub sp, sp, #0x20; add x1, x1, #0x8f0;
        // mov x0, x1; ret. The reference starts such a function at
        // the sub sp, not at the adrp.
        let bytes: Vec<u8> = vec![
            0xc0, 0x03, 0x5f, 0xd6, 0x81, 0x22, 0x00, 0xd0, 0xff, 0x83, 0x00, 0xd1, 0x21, 0xc0,
            0x23, 0x91, 0xe0, 0x03, 0x01, 0xaa, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        let fns = analyze_summary(&bytes, Arch::Aarch64, Endian::Little, 0x1000).unwrap();
        let addrs: Vec<u64> = fns.iter().map(|(a, _)| *a).collect();
        assert_eq!(addrs, vec![0x1000, 0x1008]);
    }

    #[test]
    fn shadowed_prologue_is_not_a_function() {
        // ldr r3, [r1], #4; push {r4, lr}; mov r4, r0; bx lr
        // (libgame armeabi at 0x6cbc4): the push is the second half
        // of the prologue of the function at the ldr, not its own.
        let none: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let bytes: Vec<u8> = vec![
            0x04, 0x30, 0x91, 0xe4, 0x10, 0x40, 0x2d, 0xe9, 0x00, 0x40, 0xa0, 0xe1, 0x1e, 0xff,
            0x2f, 0xe1,
        ];
        assert!(is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Arm,
            Endian::Little,
            0x1000,
            0x1004,
            &none
        ));
        // A terminator between the two starts means the second is real.
        let bytes: Vec<u8> = vec![
            0x10, 0x40, 0x2d, 0xe9, 0x1e, 0xff, 0x2f, 0xe1, 0x10, 0x40, 0x2d, 0xe9,
        ];
        assert!(!is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Arm,
            Endian::Little,
            0x1000,
            0x1008,
            &none
        ));
        // A non-prologue at the second address is not shadowed either.
        let bytes: Vec<u8> = vec![
            0x04, 0x30, 0x91, 0xe4, 0x00, 0x40, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1,
        ];
        assert!(!is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Arm,
            Endian::Little,
            0x1000,
            0x1004,
            &none
        ));
        // A conditional branch in the gap still merges: `cbz x0,
        // #0x1010` falls through to the `stp` at 0x1004 when x0 is
        // non-null (libcocos2dcpp arm64 `LZ4_freeStream` at
        // 0x1a40f04), so the frame save is the same function's
        // prologue, not a function of its own.
        let bytes: Vec<u8> = vec![
            0x80, 0x00, 0x00, 0x34, 0xfd, 0x7b, 0xbe, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03,
            0x5f, 0xd6,
        ];
        assert!(is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            0x1004,
            &none
        ));
    }

    #[test]
    fn shadowed_start_with_call_or_trap_is_real() {
        // A `brk` stub (a pure-virtual destructor is just `brk 1`)
        // followed by a real function: the trap never falls through,
        // so the second start is not shadowed.
        let none: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let bytes: Vec<u8> = vec![
            0x20, 0x00, 0x20, 0xd4, 0xfd, 0x7b, 0xbe, 0xa9, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        assert!(!is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            0x1004,
            &none
        ));
        // A landing-pad fragment that calls out (`str x30, [sp,
        // #-16]!; bl __cxa_begin_catch; bl std::terminate`) before a
        // destructor: the second `bl` (at 0x1008, imm26 1, target
        // 0x100c) is noreturn, so the fragment never falls through
        // to the destructor's prologue and the second start is real.
        // With no noreturn target the same bytes merge: a call to a
        // returning function falls through.
        let bytes: Vec<u8> = vec![
            0xfe, 0x0f, 0x1f, 0xf8, 0x01, 0x00, 0x00, 0x94, 0x01, 0x00, 0x00, 0x94, 0xfd, 0x7b,
            0xbe, 0xa9, 0xc0, 0x03, 0x5f, 0xd6,
        ];
        let mut noreturn: std::collections::HashSet<u64> = std::collections::HashSet::new();
        noreturn.insert(0x100c);
        assert!(!is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            0x100c,
            &noreturn
        ));
        assert!(is_shadowed_start(
            &bytes,
            0x1000,
            Arch::Aarch64,
            Endian::Little,
            0x1000,
            0x100c,
            &none
        ));
    }

    #[test]
    fn vtable_names_accepts_lambda_typeinfo() {
        // The typeinfo name of a std::__function::__func lambda
        // object carries `$_0`; it must still name the vtable.
        let name = b"NSt6__ndk110__function6__funcIZ32_i_NSURLConnection__downloadLoopE3$_0NS_9allocatorIS2_EEFvNS_10shared_ptrIKN2mc14HttpConnectionEEEONS6_4DataEiEEE\0".to_vec();
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1010u32.to_le_bytes());
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(names.len(), 2);
        assert!(names[0].1.contains("virtual_0"));
        assert!(names[0].1.starts_with("method."));
    }

    #[test]
    fn vtable_names_drops_show_async_class() {
        // The `AdsService::showAsync` lambda vtable (armeabi
        // libcocos2dcpp, 0x1a3d368): the reference parses the typeinfo
        // fine, but the sanitized class name is 348 chars, so SDB
        // drops the class key and no `method.*.virtual_*` function is
        // ever named. Our vtable must name nothing either.
        let name = b"NSt6__ndk110__function6__funcIZN10AdsService9showAsyncE9AdContextRKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEE3$_3NS7_ISC_EEFbvEEE\0".to_vec();
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1011u32.to_le_bytes());
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert!(names.is_empty());
    }

    #[test]
    fn vtable_names_truncates_at_xref() {
        // The reference's `r_anal_vtable_parse_at` stops a vtable
        // run after the slot whose NEXT slot's address has an xref
        // to it. Here the run has 3 slots (0x2000 + 0x10, 0x14,
        // 0x18 hold code pointers 0x1000, 0x1010, 0x1020) and the
        // second slot's address (0x2014) is xreffed, so only the
        // first slot is named.
        let name = b"NSt6__ndk110__function6__funcIZ32_i_NSURLConnection__downloadLoopE3$_0NS_9allocatorIS2_EEFvNS_10shared_ptrIKN2mc14HttpConnectionEEEONS6_4DataEiEEE\0".to_vec();
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1010u32.to_le_bytes());
        data[24..28].copy_from_slice(&0x1020u32.to_le_bytes());
        let exec: Vec<u8> = vec![0u8; 0x30];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let xrefs: std::collections::HashSet<u64> = [0x2014].into_iter().collect();
        let names = vtable_names(&sections, &data_sections, &[(0x1000, 0x2000)], 4, &xrefs);
        assert_eq!(names.len(), 1);
        assert!(names[0].1.contains("virtual_0"));
        // Without the xref the whole run is named.
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(names.len(), 3);
    }

    #[test]
    fn vtable_names_drops_long_mangled_name() {
        // The `BattlePassService::collectPrize` lambda vtable (armeabi
        // libcocos2dcpp, 0x1a3ef30): its mangled type name is 280
        // bytes, so the reference's 256-byte name buffer truncates it
        // and the typeinfo read fails. Our vtable must name nothing.
        let name = b"NSt6__ndk110__function6__funcIZN17BattlePassService12collectPrizeE19SeasonPassPrizeTypejjONS_8functionIFvRKNS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEjEEEONS4_IFv20ClaimPrizeFailReasonEEEE3$_2NS8_ISK_EEFvRKN7maestro10user_proto32season_prize_collection_responseEEEE\0".to_vec();
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1011u32.to_le_bytes());
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert!(names.is_empty());
    }

    #[test]
    fn vtable_names_spells_func_variant1() {
        // The `AppDelegate::applicationDidFinishLaunching` lambda
        // vtable (armeabi libcocos2dcpp, 0x1a1fbf0): kept by the
        // reference, whose in-house demangler renders the allocator
        // argument as bare `allocator<allocator>`. The emitted names
        // must match the reference's `aaa;afl` listing exactly.
        let name = b"NSt6__ndk110__function6__funcIZN11AppDelegate29applicationDidFinishLaunchingEvE3$_0NS_9allocatorIS3_EEFvvEEE\0".to_vec();
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1010u32.to_le_bytes());
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(
            names,
            vec![
                (
                    0x1000,
                    "method.std::__ndk1::__function::__func_AppDelegate::applicationDidFinishLaunching__::__0_std::__ndk1::allocator_std::__ndk1::allocator___void_____.virtual_0"
                        .to_string()
                ),
                (
                    0x1010,
                    "method.std::__ndk1::__function::__func_AppDelegate::applicationDidFinishLaunching__::__0_std::__ndk1::allocator_std::__ndk1::allocator___void_____.virtual_4"
                        .to_string()
                ),
            ]
        );
    }

    #[test]
    fn ref_func_spelling_keeps_allocator_return() {
        // When the return type itself mentions an allocator, the
        // reference keeps the full `__func<Lambda, allocator<Lambda>,
        // Ret>` expansion (armeabi libcocos2dcpp, 0x1a227e0).
        let demangled = "std::__ndk1::__function::__func<GameplayConnectionHandler::GameplayConnectionHandler()::$_0, std::__ndk1::allocator<GameplayConnectionHandler::GameplayConnectionHandler()::$_0>, mc::Data (std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&)>";
        assert_eq!(ref_func_spelling(demangled), demangled);
    }

    #[test]
    fn ref_func_spelling_shortens_allocator_lambda() {
        // When the lambda type itself contains `allocator<`, the
        // allocator argument becomes `allocator<{last lambda}>`
        // (armeabi libcocos2dcpp, 0x1a5927c).
        let demangled = "std::__ndk1::__function::__func<mc::downloader::PackageDownloader::initialize(mc::downloader::PackageInfo const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&)::$_1::operator()(std::__ndk1::shared_ptr<mc::downloader::FileDownloader>, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >) const::{lambda()#1}, std::__ndk1::allocator<mc::downloader::PackageDownloader::initialize(mc::downloader::PackageInfo const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&)::$_1::operator()(std::__ndk1::shared_ptr<mc::downloader::FileDownloader>, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >) const::{lambda()#1}>, void ()>";
        let expected = "std::__ndk1::__function::__func<mc::downloader::PackageDownloader::initialize(mc::downloader::PackageInfo const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&)::$_1::operator()(std::__ndk1::shared_ptr<mc::downloader::FileDownloader>, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >) const::{lambda()#1}, std::__ndk1::allocator<{lambda()#1}>, void ()>";
        assert_eq!(ref_func_spelling(demangled), expected);
    }

    #[test]
    fn vtable_names_accepts_single_slot() {
        // Same layout as `vtable_names_reads_run`, but only one
        // slot before a non-code word (the next vtable's header):
        // a secondary vtable with a single method still names it.
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0xfffffff0u32.to_le_bytes());
        let name = b"N3foo3BarE\0".to_vec();
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(
            names,
            vec![(0x1000, "method.foo::Bar.virtual_0".to_string())]
        );
    }

    #[test]
    fn vtable_names_reads_run() {
        // exec range 0x1000..0x2000; data section at 0x2000 holding a
        // typeinfo object (vtable ptr, name ptr) and a vtable; rodata
        // at 0x3000 holding the mangled type name N3foo3BarE.
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1010u32.to_le_bytes());
        let name = b"N3foo3BarE\0".to_vec();
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(
            names,
            vec![
                (0x1000, "method.foo::Bar.virtual_0".to_string()),
                (0x1010, "method.foo::Bar.virtual_4".to_string()),
            ]
        );
    }

    #[test]
    fn vtable_names_skips_thumb_slot() {
        // Round 16: a Thumb method's slot holds its address with
        // the low bit set (0x1011). The reference registers the
        // method at that odd address, but `af` at an odd address
        // creates no function, so `af @@ method.*` silently skips
        // it and no `method.*` name ever attaches — the whole std::
        // cluster on libgame (486 odd-slot methods, zero named
        // `method.*` in the reference's `afl`). Only the even slot
        // names a function here.
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1011u32.to_le_bytes());
        let name = b"N3foo3BarE\0".to_vec();
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert_eq!(
            names,
            vec![(0x1000, "method.foo::Bar.virtual_0".to_string())]
        );
    }

    #[test]
    fn vtable_names_rejects_positive_offset_to_top() {
        // Same layout as `vtable_names_reads_run`, but the
        // offset-to-top word is a positive code address (as it
        // would be for a run that starts mid-vtable): the
        // reference's Itanium check requires it to be <= 0, so
        // the run is not a vtable start and yields no names.
        let mut data = vec![0u8; 0x20];
        data[0..4].copy_from_slice(&0x2008u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x3000u32.to_le_bytes());
        data[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        data[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        data[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        data[20..24].copy_from_slice(&0x1011u32.to_le_bytes());
        let name = b"N3foo3BarE\0".to_vec();
        let exec: Vec<u8> = vec![0u8; 0x10];
        let sections: Vec<(u64, &[u8])> = vec![(0x1000, &exec), (0x2000, &data), (0x3000, &name)];
        let data_sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &data_sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert!(names.is_empty());
    }

    #[test]
    fn vtable_names_skips_unnamed_runs() {
        let mut data = vec![0u8; 0x10];
        data[0..4].copy_from_slice(&0x1000u32.to_le_bytes());
        data[4..8].copy_from_slice(&0x1010u32.to_le_bytes());
        let sections: Vec<(u64, &[u8])> = vec![(0x2000, &data)];
        let names = vtable_names(
            &sections,
            &sections,
            &[(0x1000, 0x2000)],
            4,
            &std::collections::HashSet::new(),
        );
        assert!(names.is_empty());
    }

    #[test]
    fn sweep_blx_records_thumb_callee() {
        // Round 14: an ARM `blx #imm` must record its
        // target with callee mode Thumb; a plain `bl` keeps ARM.
        // Buffer at 0x1000: `bl 0x1008` ; `blx 0x1010` ; `bx lr`.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xeb000000u32.to_le_bytes()); // bl +0
        bytes.extend_from_slice(&0xfa000001u32.to_le_bytes()); // blx +4
        bytes.extend_from_slice(&0xe12fff1eu32.to_le_bytes()); // bx lr
        let hints = vec![(0x1000u64, false)];
        let out = arm_calls_mode_aware(&bytes, 0x1000, &hints, false);
        println!("sweep out: {out:?}");
        assert!(out.iter().any(|(t, m)| *t == 0x1008 && !m), "bl keeps ARM");
        assert!(
            out.iter().any(|(t, m)| *t == 0x1010 && *m),
            "blx switches to Thumb"
        );
    }

    #[test]
    fn thumb_scan_arm_blx_writes_thumb_hint() {
        // Round 16: an ARM BLX immediate at 0x1000 targeting
        // 0x1100 writes a 16-bit hint at the target. Word:
        // 0xFA00003E (offset 0xF8, H=0): target = 0x1008 + 0xF8.
        let mut file = vec![0u8; 0x400];
        file[0..4].copy_from_slice(&0xfa00003eu32.to_le_bytes());
        let scan = thumb_scan_hints(&file, &[(0x1000, 0, 0x400)], &[], false, false);
        assert_eq!(scan.writes, 1);
        assert_eq!(scan.hints, vec![(0x1100u64, true)]);
    }

    #[test]
    fn thumb_scan_thumb_blx_writes_arm_hint() {
        // Round 16: a Thumb BLX at 0x1000 targeting 0x1100
        // writes a 32-bit hint at the target (target aligned down
        // to a multiple of 4). hw0 0xF000, hw1 0xE87E: offset 0xFC.
        let mut file = vec![0u8; 0x400];
        file[0..2].copy_from_slice(&0xf000u16.to_le_bytes());
        file[2..4].copy_from_slice(&0xe87eu16.to_le_bytes());
        let scan = thumb_scan_hints(&file, &[(0x1000, 0, 0x400)], &[], true, false);
        assert_eq!(scan.writes, 1);
        assert_eq!(scan.hints, vec![(0x1100u64, false)]);
    }

    #[test]
    fn thumb_scan_feedback_flips_mode_at_256_byte_reread() {
        // Round 16: the LOAD0 mechanism in miniature. The scan
        // starts in ARM mode; an ARM BLX at 0x1000 writes a
        // 16-bit hint at 0x1100, and the 256-byte re-read at
        // 0x1100 flips the scan to Thumb, where it finds the Thumb
        // BLX at 0x1100 targeting 0x1200.
        let mut file = vec![0u8; 0x400];
        file[0..4].copy_from_slice(&0xfa00003eu32.to_le_bytes());
        file[0x100..0x102].copy_from_slice(&0xf000u16.to_le_bytes());
        file[0x102..0x104].copy_from_slice(&0xe87eu16.to_le_bytes());
        let scan = thumb_scan_hints(&file, &[(0x1000, 0, 0x400)], &[], false, false);
        assert_eq!(scan.writes, 2);
        assert_eq!(scan.hints, vec![(0x1100u64, true), (0x1200u64, false)]);
    }

    #[test]
    fn thumb_scan_skips_huge_region() {
        // Round 16: the reference skips sections over 32 MiB.
        let mut file = vec![0u8; 0x400];
        file[0..4].copy_from_slice(&0xfa00003eu32.to_le_bytes());
        let scan = thumb_scan_hints(&file, &[(0x1000, 0, 33 * 1024 * 1024)], &[], false, false);
        assert_eq!(scan.writes, 0);
        assert!(scan.hints.is_empty());
    }

    #[test]
    fn thumb_scan_short_read_ends_region() {
        // Round 16: a chunk whose bytes are not all in the file
        // ends the region, like the reference's read_at check.
        // The first 4 KiB chunk reads fully and its BLX is found;
        // the second chunk is short, so the BLX at file offset
        // 0x1000 is never seen.
        let mut file = vec![0u8; 0x1200];
        file[0..4].copy_from_slice(&0xfa00003eu32.to_le_bytes());
        file[0x1000..0x1004].copy_from_slice(&0xfa00003eu32.to_le_bytes());
        let scan = thumb_scan_hints(&file, &[(0x1000, 0, 0x5000)], &[], false, false);
        assert_eq!(scan.writes, 1);
        assert_eq!(scan.hints, vec![(0x1100u64, true)]);
    }
}

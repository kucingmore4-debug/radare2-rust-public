use std::path::{Path, PathBuf};

use r2io::backend::{FileBackend, MemoryBackend, MmapBackend};
use r2io::{IoBackend, R2Io, SeekFrom};
use serde::Serialize;
use serde_json::json;

use crate::bin::{BinInfo, Section, SymbolBind, SymbolKind};
use crate::config::Config;
use crate::disasm::{Disassembler, Insn};
use crate::error::{Error, Result};
use crate::flags::FlagStore;

/// A function found by analysis.
#[derive(Debug, Clone, Serialize)]
pub struct Function {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// Measured coverage of the function: the merged `[start, end)`
    /// ranges of the instructions the expansion walk decoded for
    /// it (round 20). Empty when the function was never walked
    /// (PLT stubs, `.init_array` / vtable additions, non-ARM
    /// sweeps). These are the function's TIGHT extents — the
    /// reference's `r_anal_function_contains` asks whether an
    /// address lies inside a function's basic blocks, and these
    /// ranges are the answer, where the next-function-address size
    /// spans literal pools, padding, and gaps. Skipped by serde:
    /// `aflj` prints the same JSON as before.
    #[serde(skip)]
    pub extents: Vec<(u64, u64)>,
}

/// What the ARM expansion keeps per walked function, by start
/// address (round 22): the measured coverage, the literal-pool
/// refs the ICOD follow reads, and whether the reference's walk
/// of the function would have failed (`ArmWalk::broken`).
/// Everything else the walk computed is dropped at insert time:
/// `calls` are consumed by the expansion loop itself,
/// `block_starts` is never read, and `intervals` of functions
/// move onto `Function.extents` in `store_walk_extents` instead
/// of living in the map twice — the only `intervals` kept in the
/// map are the walks that are not functions yet (`.init_array`
/// seeds), whose ranges the ICOD follow's container map reads.
/// Retaining the full `ArmWalk` (five vecs per function, plus the
/// 120-byte map value) cost peak RSS on top of the
/// `merge_intervals` capacity blowup it accompanied.
struct WalkRefs {
    intervals: Vec<(u64, u64)>,
    pool_refs: Vec<(u64, u64)>,
    broken: bool,
}

/// Open file plus session state: offset, config, flags, functions.
pub struct Core {
    pub path: Option<PathBuf>,
    pub io: R2Io,
    pub offset: u64,
    pub config: Config,
    pub flags: FlagStore,
    pub functions: Vec<Function>,
    /// `$name` command aliases (`$name=cmd` defines one).
    pub aliases: std::collections::HashMap<String, String>,
    pub bin: Option<BinInfo>,
    /// Selected pcap stream (`i:s <n>`), pcap plugin state.
    pub pcap_cur: usize,
    writable: bool,
}

impl Core {
    pub fn new() -> Self {
        Self {
            path: None,
            io: R2Io::new(Box::new(MemoryBackend::new())),
            offset: 0,
            config: Config::new(),
            flags: FlagStore::new(),
            functions: Vec::new(),
            aliases: std::collections::HashMap::new(),
            bin: None,
            pcap_cur: 0,
            writable: false,
        }
    }

    /// Open a file for reading (or writing with `write`). Read-only
    /// opens map the file instead of reading it in: parsing and
    /// scanning then touch only the pages they need, and no copy of
    /// the whole file is ever held. A `gzip://`, `ihex://`, `srec://`,
    /// `cyclic://`, `bits://`, `ar://`, `lib://` or `treebuf://` URI opens through
    /// the matching IO plugin instead.
    pub fn open(path: impl AsRef<Path>, write: bool) -> Result<Self> {
        Self::open_with_bin(path, write, true)
    }

    /// Like `open`, but skips the binary-format parse: no sections,
    /// symbols, or PLT layout are loaded. For tools that only need the
    /// raw bytes (search, hashing), the parse is pure overhead — on a
    /// file with ~70k symbols it costs ~40 MiB of resident memory in
    /// owned symbol names alone.
    pub fn open_raw(path: impl AsRef<Path>, write: bool) -> Result<Self> {
        Self::open_with_bin(path, write, false)
    }

    fn open_with_bin(path: impl AsRef<Path>, write: bool, parse_bin: bool) -> Result<Self> {
        let path_str = path.as_ref().to_string_lossy().into_owned();
        let backend: Box<dyn IoBackend> = if path_str.starts_with("gzip://")
            || path_str.starts_with("xalz://")
            || path_str.starts_with("ihex://")
            || path_str.starts_with("srec://")
            || path_str.starts_with("cyclic://")
            || path_str.starts_with("bits://")
            || path_str.starts_with("ar://")
            || path_str.starts_with("lib://")
            || path_str == "treebuf://"
        {
            r2io::backend::open_uri(&path_str)?
        } else if write {
            Box::new(FileBackend::open_rw(path.as_ref())?)
        } else if std::fs::metadata(path.as_ref())
            .map(|m| m.len())
            .unwrap_or(0)
            > 0
        {
            match MmapBackend::open(path.as_ref()) {
                Ok(map) => Box::new(map),
                Err(_) => Box::new(FileBackend::open(path.as_ref())?),
            }
        } else {
            Box::new(FileBackend::open(path.as_ref())?)
        };
        let mut core = Self {
            path: Some(path.as_ref().to_path_buf()),
            io: R2Io::new(backend),
            offset: 0,
            config: Config::new(),
            flags: FlagStore::new(),
            functions: Vec::new(),
            aliases: std::collections::HashMap::new(),
            bin: None,
            pcap_cur: 0,
            writable: write,
        };
        core.config.set_bool("io.write", write);
        if parse_bin {
            core.reload_bin();
        }
        Ok(core)
    }

    /// In-memory session over `data`, useful for tests and stdin input.
    pub fn open_bytes(data: Vec<u8>, name: &str) -> Self {
        let mut core = Self {
            path: Some(PathBuf::from(name)),
            io: R2Io::new(Box::new(MemoryBackend::from_vec(data))),
            offset: 0,
            config: Config::new(),
            flags: FlagStore::new(),
            functions: Vec::new(),
            aliases: std::collections::HashMap::new(),
            bin: None,
            pcap_cur: 0,
            writable: true,
        };
        core.reload_bin();
        core
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn size(&self) -> u64 {
        self.io.size()
    }

    pub fn arch(&self) -> String {
        self.config
            .get_str("asm.arch")
            .unwrap_or_else(|| "x86".into())
    }

    pub fn bits(&self) -> u32 {
        self.config.get_int("asm.bits").unwrap_or(64) as u32
    }

    /// Effective disassembly endianness: the `arch.endian` config,
    /// which `reload_bin` sets from the open file (round 15). Any
    /// value other than "big" decodes little-endian, like the
    /// reference's config callback.
    pub fn endian(&self) -> r2util::Endian {
        match self.config.get_str("arch.endian").as_deref() {
            Some("big") => r2util::Endian::Big,
            _ => r2util::Endian::Little,
        }
    }

    pub fn block_size(&self) -> usize {
        self.config.get_int("block.size").unwrap_or(256).max(1) as usize
    }

    fn reload_bin(&mut self) {
        if self.size() == 0 {
            self.bin = None;
            return;
        }
        // Parse from the mapped contents when available, so no copy
        // of the file is made; otherwise read only the head of the
        // file, since section headers and symbol tables can sit past
        // it, parse the whole file when it fits in memory.
        if let Some(data) = self.io.as_slice() {
            let name = self.path.as_ref().map(|p| p.to_string_lossy().into_owned());
            self.bin = Some(match &name {
                Some(name) => BinInfo::parse_named(data, name),
                None => BinInfo::parse(data),
            });
        } else {
            let probe = if self.size() > 512 * 1024 * 1024 {
                16 * 1024 * 1024
            } else {
                self.size()
            } as usize;
            if let Ok(data) = self.io.read_vec_at(0, probe) {
                let name = self.path.as_ref().map(|p| p.to_string_lossy().into_owned());
                self.bin = Some(match &name {
                    Some(name) => BinInfo::parse_named(&data, name),
                    None => BinInfo::parse(&data),
                });
            }
        }
        if let Some(bin) = &self.bin {
            self.config.set_str("asm.arch", bin.arch.clone());
            // The reference sets `arch.endian` from the binary when
            // it opens a file (a big-endian SPARC ELF reports
            // `arch.endian=big`); the session disassembler reads it
            // back through `endian()`.
            self.config.set_str("arch.endian", bin.endian.clone());
            // ARM32 disassembly follows the file: Thumb when the
            // file holds Thumb code, ARM mode otherwise. The file
            // bitness stays 32 either way — except for formats that
            // declare 16 bits outright (bootimg, mbn, art), where
            // the reference also reports 16. A 64-bit ARM file
            // (dyld shared cache, arm64 firmware) keeps 64 bits:
            // the reference reports arch "arm" with bits 64 for
            // those, and forcing 32 would misreport the file.
            let bits = if bin.arch == "arm" {
                if bin.bits == 16 || bin.thumb {
                    16
                } else if bin.bits == 64 {
                    64
                } else {
                    32
                }
            } else {
                bin.bits
            };
            self.config.set_int("asm.bits", bits as i64);
        }
    }

    /// Re-parse the open file with a forced bin plugin name
    /// (`rabin2 -F prg`). False when the forced plugin's check
    /// fails, like the reference refusing to open the file.
    pub fn reload_bin_forced(&mut self, name: &str) -> bool {
        let data = match self.io.as_slice() {
            Some(data) => data.to_vec(),
            None => match self.read_all() {
                Ok(data) => data,
                Err(_) => return false,
            },
        };
        if r2bin::parse_forced(&data, name).is_err() {
            return false;
        }
        self.bin = Some(BinInfo::parse_forced(&data, name));
        if let Some(bin) = &self.bin {
            self.config.set_str("asm.arch", bin.arch.clone());
            self.config.set_str("arch.endian", bin.endian.clone());
            self.config.set_int("asm.bits", bin.bits as i64);
        }
        true
    }

    /// Whole file contents, for the operations that scan it end to end.
    fn read_all(&self) -> Result<Vec<u8>> {
        Ok(self.io.read_vec_at(0, self.size() as usize)?)
    }

    /// Seek to an absolute address.
    pub fn seek(&mut self, addr: u64) -> Result<u64> {
        self.offset = addr;
        self.io.seek(SeekFrom::Start(addr))?;
        Ok(self.offset)
    }

    /// Seek relative to the current offset.
    pub fn seek_relative(&mut self, delta: i64) -> Result<u64> {
        let target = self.offset as i128 + delta as i128;
        if target < 0 {
            return Err(Error::BadAddress("seek before start of file".into()));
        }
        self.seek(target as u64)
    }

    /// Read `len` bytes at virtual address `addr`. When a binary is
    /// loaded, the address is translated through its sections
    /// (round 15: `pd @ 0x10080` on a SPARC ELF must read the
    /// section's file bytes, like the reference's IO maps); when no
    /// section holds the address, it is a raw file offset.
    pub fn read_at(&self, addr: u64, len: usize) -> Result<Vec<u8>> {
        if let Some(bytes) = self.bytes_at_vaddr(addr, len as u64) {
            return Ok(bytes);
        }
        Ok(self.io.read_vec_at(addr, len)?)
    }

    pub fn read_block(&self) -> Result<Vec<u8>> {
        self.read_at(self.offset, self.block_size())
    }

    pub fn write_at(&mut self, addr: u64, data: &[u8]) -> Result<usize> {
        Ok(self.io.write_at(addr, data)?)
    }

    /// Classic hexdump: `0xADDR  hex bytes  |ascii|`, 16 bytes per line.
    pub fn hexdump(&self, addr: u64, len: usize) -> Result<String> {
        let data = self.read_at(addr, len)?;
        Ok(hexdump_str(&data, addr))
    }

    /// A section holding string data: the bin parser flagged it, or
    /// its name contains `data` but not `rel`, or it is a plain `C`
    /// or `_const` section.
    fn is_data_section(s: &crate::bin::Section) -> bool {
        s.is_data
            || (s.name.contains("data") && !s.name.contains("rel") && !s.name.contains("pydata"))
            || s.name == "C"
            || s.name.contains("_const")
    }

    /// Printable strings of at least `min_len`, as (address, text).
    ///
    /// Only data sections are scanned: a section whose name contains
    /// `data` but not `rel`. Files with no sections are scanned end
    /// to end; files whose sections hold no data section yield none.
    pub fn strings(&self, min_len: usize) -> Result<Vec<(u64, String)>> {
        let data = self.read_all()?;
        let Some(bin) = &self.bin else {
            return Ok(r2search::find_strings(&data, min_len));
        };
        if bin.sections.is_empty() {
            return Ok(r2search::find_strings(&data, min_len));
        }
        // Java: the reference's `rabin2 -z` enumerates the constant
        // pool's Utf8 entries, which live near the start of the file
        // — but the constant_pool section it reports points at the
        // interfaces offset (the reference overwrites `cp_offset`
        // while parsing), so its [offset, offset+size) window runs
        // past EOF and the section scan finds nothing. Scan the whole
        // file instead: on the parity25 fixtures that finds exactly
        // the CP payloads (at payload offsets, like the dex raw scan)
        // and no accidental strings.
        if bin.format == crate::bin::FileFormat::Java {
            return Ok(r2search::find_strings(&data, min_len));
        }
        let pranges = r2search::pointer_ranges(
            &bin.sections
                .iter()
                .map(|s| (s.addr, s.size))
                .collect::<Vec<_>>(),
            bin.bits,
        );
        let big_endian = bin.endian != "little";
        let mut out: Vec<(u64, String)> = Vec::new();
        let mut budget = data.len() as u64;
        for s in bin.sections.iter().filter(|s| Self::is_data_section(s)) {
            let start = s.offset;
            if start > data.len() as u64 || s.size > data.len() as u64 - start {
                continue;
            }
            if s.size > budget {
                break;
            }
            budget -= s.size;
            let start = start as usize;
            let end = start + s.size as usize;
            let cfg = r2search::ScanConfig {
                min_len,
                base: start as u64,
                pointer_ranges: pranges.clone(),
                big_endian,
            };
            for (off, value) in r2search::scan_strings(&data[start..end], &cfg) {
                out.push((s.addr.saturating_add(off), value));
            }
        }
        out.sort_by_key(|(addr, _)| *addr);
        out.dedup();
        Ok(out)
    }

    /// All file offsets where `pattern` occurs. Reads in 1 MiB
    /// chunks with a carry of the pattern length, so a large file is
    /// never held in memory at once; a match straddling a chunk
    /// boundary is still found through the carry.
    pub fn search_bytes(&self, pattern: &[u8]) -> Result<Vec<u64>> {
        if pattern.is_empty() {
            return Ok(Vec::new());
        }
        // The reference `search.maxhits` defaults to 0, meaning "no
        // limit" (see `search.maxhits` in `config.rs`); treat 0 as
        // unlimited instead of "no hits".
        let maxhits = self.config.get_int("search.maxhits").unwrap_or(0).max(0) as usize;
        let limit = if maxhits == 0 { usize::MAX } else { maxhits };
        let pat = r2search::Pattern::exact(pattern)?;
        let size = self.size();
        let chunk = (1 << 20).max(pattern.len());
        let mut buf = vec![0u8; chunk];
        let mut window: Vec<u8> = Vec::with_capacity(chunk + pattern.len());
        let mut out: Vec<u64> = Vec::new();
        let mut offset = 0u64;
        while offset < size && out.len() < limit {
            let n = self.io.read_at(offset, &mut buf)?;
            if n == 0 {
                break;
            }
            let carry = window.len();
            window.extend_from_slice(&buf[..n]);
            for hit in pat.find_all(&window) {
                let hit = hit as usize;
                // A hit ending inside the carry was already reported
                // for the previous chunk; only hits reaching into
                // the new bytes are new.
                if hit + pattern.len() > carry {
                    out.push(offset + hit as u64 - carry as u64);
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            let keep = pattern.len().saturating_sub(1).min(window.len());
            window.drain(..window.len() - keep);
            offset += n as u64;
        }
        Ok(out)
    }

    /// Disassemble `count` instructions at the current offset.
    pub fn disasm(&self, count: usize) -> Result<Vec<Insn>> {
        self.disasm_at(self.offset, count)
    }

    pub fn disasm_at(&self, addr: u64, count: usize) -> Result<Vec<Insn>> {
        let d = Disassembler::with_endian(&self.arch(), self.bits(), self.endian())?;
        let code = self.read_at(addr, count.saturating_mul(15).max(16))?;
        d.disasm(&code, addr, count)
    }

    /// Disassemble instructions inside the next `len` bytes.
    pub fn disasm_len(&self, addr: u64, len: usize) -> Result<Vec<Insn>> {
        let d = Disassembler::with_endian(&self.arch(), self.bits(), self.endian())?;
        let code = self.read_at(addr, len)?;
        d.disasm_bytes(&code, addr, len)
    }

    /// Decompile the function at `addr` to C-like pseudocode (`pdg`,
    /// round 23): disassemble the function, lift it with the
    /// `r2ghidra` crate, and render the structured pseudocode. The
    /// lifter only covers x86-64 and AArch64; other architectures
    /// report unsupported. The stock reference r2 6.2.7 has no `pdg`
    /// plugin installed, so it prints the `r2pm -ci r2ghidra`
    /// fallback instead of decompiling — there is no live reference
    /// output to diff against, only the plugin's expected shape.
    pub fn decompile_function(&self, addr: u64) -> Result<r2ghidra::Decompiled> {
        let Some(f) = self.function_at(addr) else {
            return Err(Error::BadAddress(format!(
                "no function at 0x{addr:x} (run af first)"
            )));
        };
        let arch = match self.anal_arch() {
            Some(r2arch::Arch::X86_64) => r2ghidra::Arch::X86_64,
            Some(r2arch::Arch::Aarch64) => r2ghidra::Arch::Aarch64,
            Some(_) => {
                return Err(Error::Unsupported(format!(
                    "pdg: decompiler does not support {} yet (x86-64 and AArch64 only)",
                    self.arch()
                )));
            }
            None => {
                return Err(Error::Unsupported(format!(
                    "pdg: no disassembler for {}",
                    self.arch()
                )));
            }
        };
        let insns = self.collect_function_insns(f)?;
        if insns.is_empty() {
            return Err(Error::BadAddress(format!(
                "no instructions at 0x{:x}",
                f.addr
            )));
        }
        let lifted: Vec<r2ghidra::AsmInsn> = insns
            .iter()
            .map(|i| r2ghidra::AsmInsn {
                addr: i.addr,
                mnemonic: i.mnemonic.clone(),
                operands: split_operands(&i.op_str),
            })
            .collect();
        // Function names are not C identifiers (`fcn.00000000`,
        // `method.Foo.bar`): sanitize so the pseudocode is valid C.
        let name = sanitize_fn_name(&f.name);
        let ir = r2ghidra::lift_function(&name, f.addr, arch, &lifted);
        Ok(r2ghidra::decompile(&ir))
    }

    /// The function containing `addr`: an exact start, inside a known
    /// size, or inside a measured (tight) extent.
    fn function_at(&self, addr: u64) -> Option<&Function> {
        self.functions.iter().find(|f| {
            addr == f.addr
                || (f.size > 0 && addr > f.addr && addr < f.addr + f.size)
                || f.extents.iter().any(|(s, e)| addr >= *s && addr < *e)
        })
    }

    /// Instructions of a function, in address order: its measured
    /// extents when present, its recorded size, or — for a bare `af`
    /// with no size — a bounded recursive-descent collection from
    /// the entry (follow direct branches, stop at returns, the next
    /// function, or the limits).
    fn collect_function_insns(&self, f: &Function) -> Result<Vec<Insn>> {
        if !f.extents.is_empty() {
            let mut out = Vec::new();
            for (s, e) in &f.extents {
                out.extend(self.disasm_len(*s, (*e - *s) as usize)?);
            }
            out.sort_by_key(|i| i.addr);
            out.dedup_by_key(|i| i.addr);
            return Ok(out);
        }
        if f.size > 0 {
            return self.disasm_len(f.addr, f.size as usize);
        }
        self.collect_function_insns_descent(f.addr)
    }

    /// Decode a size-less function by recursive descent: a worklist
    /// of block starts, each decoded linearly until a terminator.
    /// Direct intra-function branches are followed; calls are not
    /// (their targets are other functions). Bounded: at most 2048
    /// instructions within 64 KiB of the entry.
    fn collect_function_insns_descent(&self, start: u64) -> Result<Vec<Insn>> {
        const MAX_INSNS: usize = 2048;
        const MAX_RANGE: u64 = 64 * 1024;
        let d = Disassembler::with_endian(&self.arch(), self.bits(), self.endian())?;
        let mut worklist = vec![start];
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut out: Vec<Insn> = Vec::new();
        while let Some(mut addr) = worklist.pop() {
            while out.len() < MAX_INSNS && addr < start + MAX_RANGE {
                if !seen.insert(addr) {
                    break;
                }
                // Do not swallow the next function: a bare `af` only
                // records starts, so a fall-through into one ends
                // this function here.
                if addr != start
                    && self
                        .functions
                        .binary_search_by_key(&addr, |f| f.addr)
                        .is_ok()
                {
                    break;
                }
                let Ok(code) = self.read_at(addr, 16) else {
                    break;
                };
                let Ok(mut insns) = d.disasm(&code, addr, 1) else {
                    break;
                };
                let Some(insn) = insns.pop() else {
                    break;
                };
                let mnemonic = insn.mnemonic.to_ascii_lowercase();
                let next = addr + insn.bytes.len() as u64;
                // Follow direct intra-function branches (never calls:
                // their targets are other functions).
                if is_branch_mnemonic(&mnemonic)
                    && let Some(target) = branch_target(&mnemonic, &insn.op_str)
                    && target >= start
                    && target < start + MAX_RANGE
                {
                    worklist.push(target);
                }
                out.push(insn);
                if mnemonic == "ret" || mnemonic == "jmp" || mnemonic == "b" {
                    break;
                }
                addr = next;
            }
        }
        out.sort_by_key(|i| i.addr);
        out.dedup_by_key(|i| i.addr);
        Ok(out)
    }

    /// Hash `len` bytes at `addr` with a named algorithm.
    pub fn hash_at(&self, algo: &str, addr: u64, len: usize) -> Result<String> {
        let data = self.read_at(addr, len)?;
        crate::hash::hash(algo, &data)
    }

    /// Read a NUL-terminated printable string at `addr`.
    pub fn read_string_at(&self, addr: u64, max_len: usize) -> Result<String> {
        let data = self.read_at(addr, max_len)?;
        let end = data
            .iter()
            .position(|&b| b == 0 || !r2util::string::is_printable_byte(b))
            .unwrap_or(data.len());
        Ok(String::from_utf8_lossy(&data[..end]).into_owned())
    }

    /// The `cfg.charset` charset name, if one is set.
    pub fn cfg_charset(&self) -> Option<String> {
        match self.config.get_str("cfg.charset") {
            Some(s) if !s.is_empty() => Some(s),
            _ => None,
        }
    }

    /// Render bytes the way the reference `ps` does (`r_print_string`):
    /// backslash is doubled, newline stays a newline, printable
    /// bytes are printed as-is, everything else becomes a lowercase
    /// `\xNN` escape (multi-byte UTF-8 is escaped byte by byte).
    pub fn render_print_string(bytes: &[u8]) -> String {
        let mut out = String::new();
        for &b in bytes {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push('\n'),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
        }
        out
    }

    /// Print a string at `addr` through `cfg.charset` (`ps`): decode
    /// `len` bytes, then render. With `exact` (`ps N`) exactly `len`
    /// bytes are rendered, zero-padding past the end of the decoded
    /// buffer; otherwise rendering stops at the first NUL in the
    /// decoded output (and never prints more than `len` decoded
    /// bytes). With no charset set (or a charset with no decoder,
    /// like `punycode`, whose reference `ps` is broken) this falls
    /// back to plain `read_string_at`.
    pub fn print_string_at(&self, addr: u64, len: usize, exact: bool) -> Result<String> {
        let Some(name) = self.cfg_charset() else {
            return self.read_string_at(addr, len);
        };
        let data = self.read_at(addr, len)?;
        let Some(mut decoded) = r2crypto::charset_decode(&name, &data) else {
            return self.read_string_at(addr, len);
        };
        decoded.truncate(len);
        if exact {
            decoded.resize(len, 0);
        } else if let Some(pos) = decoded.iter().position(|&b| b == 0) {
            decoded.truncate(pos);
        }
        Ok(Self::render_print_string(&decoded))
    }

    /// Encode `text` through `cfg.charset` for `w`, or return the
    /// raw bytes when no charset is set (or the charset has no
    /// encoder, like `punycode`).
    pub fn encode_string(&self, text: &str) -> Vec<u8> {
        match self.cfg_charset() {
            Some(name) => r2crypto::charset_encode(&name, text.as_bytes())
                .unwrap_or_else(|| text.as_bytes().to_vec()),
            None => text.as_bytes().to_vec(),
        }
    }

    pub fn add_function(&mut self, addr: u64, name: Option<String>) {
        self.add_function_with_size(addr, name, 0);
    }

    pub fn add_function_with_size(&mut self, addr: u64, name: Option<String>, size: u64) {
        // The list is kept sorted by address, so the duplicate check is
        // a binary search and the insert lands at the sorted position.
        // A full re-sort after every insert was quadratic in the
        // function count: at ~250k functions (libUE4 arm32) the sorts
        // alone cost ~100 s of `aaa` wall time.
        let name = name.unwrap_or_else(|| format!("fcn.{addr:08x}"));
        if let Err(pos) = self.functions.binary_search_by_key(&addr, |f| f.addr) {
            self.functions.insert(
                pos,
                Function {
                    name,
                    addr,
                    size,
                    extents: Vec::new(),
                },
            );
        }
    }

    pub fn rename_function(&mut self, addr: u64, name: &str) -> bool {
        match self.functions.binary_search_by_key(&addr, |f| f.addr) {
            Ok(i) => {
                self.functions[i].name = name.to_string();
                true
            }
            Err(_) => false,
        }
    }

    /// Scan executable sections for functions, plus the entry point.
    pub fn analyze_all(&mut self) {
        if let Some(bin) = &self.bin
            && let Some(entry) = Self::effective_entry(bin)
        {
            self.add_function(entry, Some("entry0".into()));
        }
        let Some(arch) = self.anal_arch() else {
            return;
        };
        let Some(bin) = &self.bin else {
            return;
        };
        let mut sections: Vec<(u64, u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0 && !s.name.starts_with(".plt"))
            .map(|s| (s.offset, s.size, s.addr))
            .collect();
        if sections.is_empty() {
            sections.push((0, self.size(), 0));
        }
        let mut call_targets: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // (target, caller mode) from the ARM linear sweep, for the
        // expansion pass after the symbol pass below. Empty on
        // other arches.
        let mut sweep_targets: Vec<(u64, bool)> = Vec::new();
        // Ranged mode hints for the ARM sweep and the PLT call scan
        // (see `arm_hints`): symbol and mapping-symbol modes, with
        // ARM as the default before the first hint, merged with the
        // hints `aa` writes during function analysis and the
        // reference's thumb-scan hints. Empty on other arches; the
        // PLT scan only consults it for ARM. The `aa` hints are
        // collected before the sweep, as in the reference, where
        // `aa` runs before the scan and the sweep.
        let arm_hints: Vec<(u64, bool)> = if arch == r2arch::Arch::Arm {
            let aa_hints = self.arm_aa_hints(bin, &sections);
            self.arm_mode_hints(bin, &aa_hints)
        } else {
            Vec::new()
        };
        // PLT stubs are code addresses even when `.plt` is not
        // itself a section in the session's section list (the
        // reference's sweep only asks that the target be a valid
        // offset); without them a call into a stub is dropped
        // before the PLT seed ever sees it. The whole `.plt` range
        // is owned by the PLT seed (see `arm_sweep`).
        let plt_stubs: std::collections::HashSet<u64> = bin
            .plt
            .as_ref()
            .map(|p| p.stubs.iter().map(|(a, _)| *a).collect())
            .unwrap_or_default();
        let plt_range: Option<(u64, u64)> = bin
            .plt
            .as_ref()
            .map(|p| (p.start, p.start + p.head + p.entry * p.stubs.len() as u64));
        // Noreturn targets for the sweep: a call to one never falls
        // through, so the strong prologue right after it starts a new
        // function (round 67: arm64 libcocos `bl imp.exit` at
        // 0x23007d8, then `stp x29, x30` at 0x23007dc). Computed once
        // here and reused by `drop_shadowed_functions` below, which
        // already builds the same set from the same symbols.
        let noreturn =
            r2anal::demangle::noreturn_addrs(bin.symbols.iter().map(|s| (s.addr, s.name.as_str())));
        if arch == r2arch::Arch::Arm {
            // 32-bit ARM is reachability-only in the reference: its
            // prelude search runs only for 64-bit ARM, so there is
            // no blind prologue scan here. Functions come from the
            // entry point, symbols, PLT stubs, `.init_array`,
            // vtables, and the direct call targets of the
            // mode-aware linear sweep (`aac` equivalent): every
            // `bl`/`blx` the sweep finds in executable code, in
            // the mode the hints say applies there. The standalone
            // Thumb sweep is dropped with the prologue scan: it
            // decoded all of `.text` as Thumb and seeded thousands
            // of targets the reference never lists.
            // (target, caller mode) from the linear sweep, for the
            // expansion pass after the symbol pass below.
            sweep_targets = self.arm_sweep(
                &sections,
                &arm_hints,
                &plt_stubs,
                plt_range,
                &mut call_targets,
            );
        } else {
            for (offset, size, addr) in &sections {
                let owned: Vec<u8>;
                let data: &[u8] = match self.io.as_slice() {
                    Some(all) => {
                        let start = (*offset as usize).min(all.len());
                        let end = (*offset as usize + *size as usize).min(all.len());
                        &all[start..end]
                    }
                    None => {
                        let Ok(data) = self.io.read_vec_at(*offset, *size as usize) else {
                            continue;
                        };
                        owned = data;
                        &owned
                    }
                };
                let Ok((funcs, calls, _)) = r2anal::analyze_summary_with_calls(
                    data,
                    arch,
                    self.endian(),
                    *addr,
                    false,
                    &noreturn,
                ) else {
                    continue;
                };
                call_targets.extend(calls);
                for (faddr, size) in funcs {
                    self.add_function_with_size(faddr, None, size);
                }
            }
        }
        // Seed PLT functions the reference lists: the resolver stub at
        // the head of `.plt`, and every stub a direct call target — or
        // a tail-call (`b`) target from the decoded instruction
        // stream (see `seed_plt_functions`). The reference lists no
        // other stubs, so seeding the whole table would add thousands
        // of functions it lacks. On 32-bit ARM the called set is the
        // analysis sweep's own direct-call targets (see
        // `seed_plt_functions`).
        self.seed_plt_functions(&call_targets, &arm_hints);
        let demangle = self.config.get_bool("bin.demangle").unwrap_or(true);
        let (mut imports, mut named) = match &self.bin {
            Some(bin) => (
                bin.symbols
                    .iter()
                    .filter(|s| s.imported && s.kind == SymbolKind::Func && s.addr != 0)
                    .map(|s| {
                        let prefix = if s.bind == SymbolBind::Global || s.kind == SymbolKind::Func {
                            "sym.imp."
                        } else {
                            "loc.imp."
                        };
                        (s.addr, format!("{prefix}{}", s.name))
                    })
                    .collect::<Vec<(u64, String)>>(),
                bin.symbols
                    .iter()
                    .filter(|s| !s.imported && s.kind == SymbolKind::Func && s.addr != 0)
                    .map(|s| {
                        if s.name == "main" {
                            return (s.addr, "main".to_string());
                        }
                        let name = if demangle {
                            r2anal::demangle::demangle(&s.name)
                                .map(|d| r2anal::demangle::flag_name(&d))
                                .unwrap_or_else(|| s.name.clone())
                        } else {
                            s.name.clone()
                        };
                        (s.addr, format!("sym.{name}"))
                    })
                    .collect::<Vec<(u64, String)>>(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        // C++ class and method names, mirroring the reference's
        // `bin_classes` flag pass: the first method of each class (in
        // symbol-table order) is named `class.<Class>`, other methods
        // `method.<attrs>.<Class>.<method>`. A method flag is only set
        // when no classes-space flag is already at its address and no
        // flag with that name exists yet (a D0 destructor collides
        // with the D1/D2 method flag); a method without a method flag
        // keeps its `sym.<Class>.<mangled>` name instead. Among
        // classes-space flags at one address a method flag beats a
        // class flag, and the first set wins a tie, so overrides are
        // recorded in class order with first-wins semantics.
        if demangle && let Some(bin) = &self.bin {
            let syms: Vec<(u64, &str)> = bin
                .symbols
                .iter()
                .map(|s| (s.addr, s.name.as_str()))
                .collect();
            let classes = r2anal::demangle::classes_from_symbols(&syms);
            let mut overrides: std::collections::HashMap<u64, String> =
                std::collections::HashMap::new();
            let mut used_names: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut flagged: std::collections::HashSet<u64> = std::collections::HashSet::new();
            for c in &classes {
                if c.addr != 0 {
                    overrides.entry(c.addr).or_insert_with(|| {
                        format!("class.{}", r2anal::demangle::flag_name(&c.name))
                    });
                    flagged.insert(c.addr);
                }
                for m in &c.methods {
                    if m.addr == 0 || m.addr == c.addr || flagged.contains(&m.addr) {
                        continue;
                    }
                    let attrs = r2anal::demangle::attr_names(m.attrs);
                    let flag = r2anal::demangle::flag_name(&format!(
                        "method.{}{}{}.{}",
                        if attrs.is_empty() { "" } else { &attrs },
                        if attrs.is_empty() { "" } else { "." },
                        c.name,
                        m.method
                    ));
                    if !used_names.insert(flag.clone()) {
                        // Name already taken by an earlier method flag:
                        // no method flag is set, so the function keeps
                        // its `sym.<Class>.<mangled>` name.
                        overrides.entry(m.addr).or_insert_with(|| {
                            format!(
                                "sym.{}.{}",
                                r2anal::demangle::flag_name(&c.name),
                                r2anal::demangle::flag_name(&m.mangled)
                            )
                        });
                        continue;
                    }
                    overrides.insert(m.addr, flag);
                    flagged.insert(m.addr);
                }
            }
            for (addr, name) in named.iter_mut().chain(imports.iter_mut()) {
                if let Some(new) = overrides.get(addr) {
                    *name = new.clone();
                }
            }
        }
        for (addr, name) in imports.into_iter().chain(named) {
            if !self.rename_function(addr, &name) {
                self.add_function(addr, Some(name));
            }
        }
        // The expansion walks, by function start: their measured
        // coverage is each function's tight extents. Empty on
        // non-ARM arches (no expansion walk runs there).
        if arch == r2arch::Arch::Arm {
            // Recover the calls the linear sweep missed by losing
            // sync inside functions: re-decode from each known
            // function start, where alignment and mode are right,
            // and follow its control flow. Seeds are the sweep
            // targets (caller mode) plus symbol/entry functions
            // (mode from the address low bit); PLT stubs are not
            // expanded. New targets join the worklist until it
            // drains, so a recovered call recovers its own callees.
            // (Round 18: seeding the `.plt` stubs this expansion
            // recovers was tried and reverted — it is net negative
            // on libcocos (only-ref 1,620 -> 97 but only-ours
            // 1,544 -> 4,418), and the reference's `aa`-only run
            // never creates those stubs, so `aa` provenance does
            // not discriminate them. The stubs come from the
            // reference's `aac` sweep recursion, whose rule is
            // still unsolved.)
            // `.init_array` targets are entry points the reference
            // analyzes in `aa` (they are named `entry.initN`), so
            // they seed the expansion: their calls are followed and
            // — critically for the ICOD follow — their literal-pool
            // refs are collected. Without this the follow is blind
            // to the constructors: most of the 44 ICOD targets the
            // reference lists are loaded by `entry.init*`
            // functions (e.g. 0xaf418 by `entry.init343`), and the
            // first measurement without this seed recovered only
            // 10 of them. The targets are NOT added as functions
            // here — `name_init_array` still owns that (and the
            // `entry.initN` naming) after `drop_shadowed_functions`,
            // so a constructor is never dropped as a shadowed
            // start. Only executable targets seed the walk.
            if let Some(bin) = &self.bin
                && let Some(sec) = bin.sections.iter().find(|s| s.name == ".init_array")
                && let Some(bytes) = self.section_bytes(sec.offset, sec.size)
            {
                let ptr = if self.bits() == 64 { 8 } else { 4 };
                for chunk in bytes.chunks_exact(ptr) {
                    let raw = if ptr == 8 {
                        u64::from_le_bytes(chunk.try_into().unwrap())
                    } else {
                        u32::from_le_bytes(chunk.try_into().unwrap()) as u64
                    };
                    if raw == 0 {
                        continue;
                    }
                    let target = raw & !1;
                    let thumb = raw & 1 != 0;
                    if self.is_code_addr(target) {
                        sweep_targets.push((target, thumb));
                    }
                }
            }
            let mut walks = self.expand_arm_calls(
                &sections,
                &mut sweep_targets,
                &mut call_targets,
                &mut Vec::new(),
            );
            self.store_walk_extents(&mut walks);
            // Trim the measured extents at the next function start
            // (the reference's `r_anal_function_resize`); the size
            // tail clips at the next address too, but the stored
            // extents stay tight for any later consumer.
            self.truncate_extents();
            // The ICOD follow: the reference's `af` follows each
            // (clean) function's indirect-code xrefs that pass
            // `r_anal_data_type` (see `arm_icod_follow`). New
            // functions join the walk map, so their extents are
            // stored and trimmed the same way.
            self.arm_icod_follow(&sections, &mut walks, &arm_hints, &mut call_targets);
            self.store_walk_extents(&mut walks);
            self.truncate_extents();
            // Round 23: re-seed `.plt` from the final called set.
            // The first seed (before the expansion) only sees the
            // linear sweep's targets; the reference's `aac`
            // recursion follows call refs out of every clean
            // function it analyzes, so stubs called only from
            // expansion-recovered functions are listed by the
            // reference too. Seeding them all was tried in round 18
            // and reverted (+4,418 only-ours) — but that expansion
            // followed calls out of broken walks; with the
            // broken-walk gate above, `call_targets` is clean-only,
            // so the re-seed should recover the reference's stubs
            // without the broken-walk extras. Idempotent:
            // `seed_plt_called` drops addresses already present.
            self.seed_plt_functions(&call_targets, &arm_hints);
        }
        self.drop_shadowed_functions(arch, &call_targets, &std::collections::HashSet::new(), None);
        self.name_init_array();
        // The `aar` xref scan runs before `avrr` in the reference,
        // and its xrefs truncate vtable runs (see `vtable_names`).
        // Computed here, after the sweep and expansion, from the
        // `aar`-time hint map, which `aac` does not change.
        let xref_targets = self.arm_xref_targets(&arm_hints);
        let vtable_added = self.name_vtables(&call_targets, &xref_targets);
        if arch == r2arch::Arch::Aarch64 {
            self.seed_reloc_prologue_functions();
        }
        // Second expansion (round 62, ARM only): the reference's
        // `af @@ method.*` analyzes every vtable method `avrr`
        // added and follows its calls — the first expansion never
        // sees those methods because they do not exist yet when it
        // runs, so their `bl` targets (108 only-ref on armeabi
        // libcocos, all called from `method.*` functions) are
        // missed. Vtable slots hold even addresses, so the methods
        // run ARM. The new calls re-seed `.plt`, the ICOD follow
        // runs again from the new walks, and the shadow-drop runs
        // again with the vtable methods exempt (the reference
        // lists them even when one sits a few bytes inside
        // another's span) and call targets exempt (see
        // `drop_shadowed_functions`).
        if arch == r2arch::Arch::Arm && !vtable_added.is_empty() {
            let keep: std::collections::HashSet<u64> = vtable_added.iter().copied().collect();
            let before: std::collections::HashSet<u64> =
                self.functions.iter().map(|f| f.addr).collect();
            let mut seeds2: Vec<(u64, bool)> = vtable_added.iter().map(|a| (*a, false)).collect();
            let mut walks2 = self.expand_arm_calls_from_seeds(
                &sections,
                &mut seeds2,
                &mut call_targets,
                &mut Vec::new(),
            );
            self.store_walk_extents(&mut walks2);
            self.truncate_extents();
            self.arm_icod_follow(&sections, &mut walks2, &arm_hints, &mut call_targets);
            self.store_walk_extents(&mut walks2);
            self.truncate_extents();
            self.seed_plt_functions(&call_targets, &arm_hints);
            // Only the functions the second pass added are
            // drop candidates (see `drop_shadowed_functions`).
            let added2: std::collections::HashSet<u64> = self
                .functions
                .iter()
                .map(|f| f.addr)
                .filter(|a| !before.contains(a))
                .collect();
            self.drop_shadowed_functions(arch, &call_targets, &keep, Some(&added2));
        }
        // Estimate sizes from the next function's address, where the
        // analysis did not already measure one. A walked function
        // reports its tight measured extent instead: the last
        // decoded byte, clipped at the next function (the
        // reference's `r_anal_function_resize` when a function is
        // found inside another's walked range).
        let addrs: Vec<u64> = self.functions.iter().map(|f| f.addr).collect();
        let size = self.size();
        for (i, f) in self.functions.iter_mut().enumerate() {
            if f.size != 0 {
                continue;
            }
            if !f.extents.is_empty() {
                let max_end = f.extents.iter().map(|(_, e)| *e).max().unwrap_or(f.addr);
                let next = addrs.get(i + 1).copied().unwrap_or(size);
                f.size = max_end.min(next).saturating_sub(f.addr);
                continue;
            }
            let next = addrs.get(i + 1).copied().unwrap_or(size);
            f.size = next.saturating_sub(f.addr);
        }
    }

    /// Effective entry point for analysis: the ELF entry, or (when it
    /// is 0, as in a shared library) the start of `.init.text` then
    /// `.text` — the reference's `get_entry_offset` fallback, which
    /// `rabin2 -e` reports and `aaa` analyzes as `entry0` (the `i`
    /// command still shows the raw entry, 0). ELF-only: other formats
    /// have no such fallback in the reference.
    fn effective_entry(bin: &BinInfo) -> Option<u64> {
        if bin.entry != 0 {
            return Some(bin.entry);
        }
        if bin.format != crate::bin::FileFormat::Elf {
            return None;
        }
        bin.sections
            .iter()
            .find(|s| s.name == ".init.text")
            .or_else(|| bin.sections.iter().find(|s| s.name == ".text"))
            .map(|s| s.addr)
    }

    /// Mode hints for the ARM call sweep and the thumb scan,
    /// mirroring the reference's `bin_symbols` SET pass
    /// (`libr/core/cbin.c`: `handle_arm_special_symbol`,
    /// `handle_arm_symbol`, `handle_arm_entry`): EVERY symbol gets a
    /// bits hint, not just functions. The rules, per symbol:
    /// `$a`/`$t`/`$x` mapping symbols hint 32/16/64 at their address
    /// (`$d` hints nothing); any other symbol hints 16 when its file
    /// offset is odd or it is a Thumb function, else 32 — the file
    /// offset comes from the program headers, exactly the reference's
    /// `Elf_(v2p)`, so a `.bss` symbol (past the file size) has no
    /// file offset and hints 32. Section and file symbols are skipped,
    /// as in the reference. An imported symbol with no address hints
    /// `UT64_MAX` (the reference's single garbage hint there). The
    /// entry point hints its own mode the same way, after the
    /// symbols, so it wins a tie. Hints are ranged — the last hint
    /// at or before an address wins — and later symbols overwrite
    /// earlier ones at the same address, like the reference's
    /// hint RBTree, so the map is built in a `BTreeMap` and returned
    /// sorted by address.
    fn arm_hints(bin: &BinInfo) -> Vec<(u64, bool)> {
        if bin.bits > 32 {
            return Vec::new();
        }
        let mut hints: std::collections::BTreeMap<u64, bool> = std::collections::BTreeMap::new();
        // Virtual address to file offset through the program
        // headers, exactly the reference's `Elf_(v2p)`: the PT_LOAD
        // whose file-backed range holds the address, or `UT64_MAX`
        // when none does (`.bss` addresses are past the file size,
        // so they have no file offset — the section table would
        // give them a bogus odd one).
        let v2p = |addr: u64| -> u64 {
            bin.segments
                .iter()
                .find(|s| addr >= s.addr && addr < s.addr.saturating_add(s.size))
                .map(|s| s.offset.saturating_add(addr - s.addr))
                .unwrap_or(u64::MAX)
        };
        for s in &bin.symbols {
            // Section and file symbols get no hint in the reference.
            if matches!(s.kind, SymbolKind::Section | SymbolKind::File) {
                continue;
            }
            let name = s.name.as_bytes();
            if name.len() >= 2 && name[0] == b'$' && (name.len() == 2 || name[2] == b'.') {
                match name[1] {
                    b'a' => {
                        hints.insert(s.addr, false);
                        continue;
                    }
                    b't' => {
                        // The reference clears the Thumb bit from
                        // a `$t` symbol's address as well.
                        hints.insert(s.addr & !1, true);
                        continue;
                    }
                    b'x' => {
                        // A 64-bit hint decodes as Thumb in the
                        // reference's scan (`bits == 32` is the
                        // only ARM branch).
                        hints.insert(s.addr, true);
                        continue;
                    }
                    b'd' => continue,
                    _ => {}
                }
            }
            let (addr, paddr) = if s.imported && s.addr == 0 {
                (u64::MAX, u64::MAX)
            } else {
                (s.addr, v2p(s.addr))
            };
            let bits = if s.kind == SymbolKind::Func && s.thumb {
                16
            } else {
                32
            };
            let odd = paddr != u64::MAX && paddr & 1 != 0;
            if odd || bits == 16 {
                hints.insert(addr, true);
            } else if bits == 32 {
                hints.insert(addr, false);
            }
        }
        // Entries hint their mode after the symbols, so an entry
        // wins a tie at its address. The entry's file offset decides
        // oddness, its low bit its mode, as in `handle_arm_entry`.
        for entry in &bin.entries {
            let addr = entry.vaddr & !1;
            let odd = entry.paddr != u64::MAX && entry.paddr & 1 != 0;
            if odd || entry.vaddr & 1 != 0 {
                hints.insert(addr, true);
            } else {
                hints.insert(addr, false);
            }
        }
        if let Some(entry) = Self::effective_entry(bin)
            && !bin.entries.iter().any(|e| e.vaddr == entry)
        {
            hints.insert(entry & !1, entry & 1 != 0);
        }
        hints.into_iter().collect()
    }

    /// Mode hints the reference's `aa` writes before its thumb
    /// scan and sweep (`libr/anal/fcn.c:1635`): during recursive
    /// function analysis every direct `bl`/`b`/`blx` target gets a
    /// bits hint with the mode the target runs in. Collected by
    /// walking control flow from every symbol function and the
    /// entry point — the seeds `aa` analyzes from, before the
    /// sweep exists — bounded by the next symbol function, the
    /// same walk `arm_expand_calls` uses, but returning every
    /// direct branch target (`r2anal::arm_branch_hint_targets`),
    /// not just calls. On armeabi libcocos `aa` adds ~122,000 of
    /// these (nearly all bits 32); without them the faithful sweep
    /// reproduces the reference's scan-only set (15,537 targets)
    /// instead of its `aaa` set (13,589).
    fn arm_aa_hints(&self, bin: &BinInfo, sections: &[(u64, u64, u64)]) -> Vec<(u64, bool)> {
        let mut sec_data: Vec<(u64, u64, Vec<u8>)> = Vec::new();
        for (offset, size, addr) in sections {
            if let Some(data) = self.section_bytes(*offset, *size) {
                sec_data.push((*addr, *size, data));
            }
        }
        if sec_data.is_empty() {
            return Vec::new();
        }
        let in_sections = |a: u64| sec_data.iter().any(|(s, sz, _)| a >= *s && a < *s + *sz);
        // Seeds by address; a symbol mode (from the address low
        // bit) is what `aa` analyzes each function in. The walk
        // order is the symbol-table order (round 25): the
        // reference's `aa` (`cmd_aa`, `libr/core/cmd_anal.inc.c`)
        // analyzes the entry point, then every FUNC-type symbol in
        // table order (`anal.symsort` defaults to 0, no sort), then
        // main and the entries — with `anal.calls` defaulting to
        // false, so it never walks into a call target. The old
        // worklist expanded each walk to its branch targets, which
        // analyzed functions `aa` never touches (e.g. 0x11738c8 on
        // armeabi libcocos, a `bl` target with no symbol) and wrote
        // thousands of hints the reference never has — the three
        // spurious ARM hints (0x117391c, 0x1173954, 0x1173988) that
        // flip the sweep back to ARM inside the Thumb orphan region
        // 0x1173912–0x11739dc come from exactly such a walk. The
        // seeds below are only what `aa` analyzes; the walk bound
        // still reads the next seed by address.
        let mut seeds: std::collections::BTreeMap<u64, bool> = std::collections::BTreeMap::new();
        // Entry first, as in the reference.
        if let Some(entry) = Self::effective_entry(bin) {
            seeds.insert(entry & !1, entry & 1 != 0);
        }
        let mut order: Vec<(u64, bool)> = Vec::new();
        if let Some(entry) = Self::effective_entry(bin) {
            order.push((entry & !1, entry & 1 != 0));
        }
        for s in bin
            .symbols
            .iter()
            .filter(|s| s.kind == SymbolKind::Func && s.addr != 0)
        {
            // First mode wins for a repeated address: the
            // reference's second `af` there finds the function
            // already analyzed.
            if seeds.insert(s.addr, s.thumb).is_none() {
                order.push((s.addr, s.thumb));
            }
        }
        // Entries after the symbols, as in the reference's `cmd_aa`
        // (round 63): the program entry, then main, then the
        // `.init_array` / `.fini_array` / `.preinit_array` targets
        // (`r_bin_get_entries`, `bin.entries`). Their walks write
        // the hints the sweep needs: on armeabi libcocos the 657
        // init targets with no symbol un-strand the sweep — staging4
        // (reference, FUNC symbols + init/fini entries) creates
        // 0x111f7d8, which the symbol-only seeds never reach, and
        // the reference's `aa`-only afl lists 589 of the 644
        // non-zero init/fini targets as functions. Mode follows the
        // entry's low bit, as in `arm_hints`.
        for e in &bin.entries {
            let addr = e.vaddr & !1;
            if addr == 0 {
                continue;
            }
            let thumb = (e.paddr != u64::MAX && e.paddr & 1 != 0) || e.vaddr & 1 != 0;
            if seeds.insert(addr, thumb).is_none() {
                order.push((addr, thumb));
            }
        }
        let mut expanded: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut out: Vec<(u64, bool)> = Vec::new();
        // Accumulated hint map the walks consult (round 25): every
        // seed mode plus every hint an earlier walk wrote, with a
        // later write winning — as in the reference's hint RBTree.
        // The walk flips mode mid-walk wherever this map says so,
        // like the reference's `r_anal_op`.
        let mut accum: std::collections::BTreeMap<u64, bool> =
            seeds.iter().map(|(a, t)| (*a, *t)).collect();
        for (addr, thumb) in order {
            if !in_sections(addr) || !expanded.insert(addr) {
                continue;
            }
            let Some((sec_addr, sec_size, data)) = sec_data
                .iter()
                .find(|(s, sz, _)| addr >= *s && addr < *s + *sz)
            else {
                continue;
            };
            // Next known function after this one bounds the walk.
            let next = seeds
                .range(addr + 1..)
                .next()
                .map(|(a, _)| *a)
                .unwrap_or(sec_addr + sec_size);
            let stop_at = next.min(sec_addr + sec_size);
            // No per-function instruction cap: the reference's `aa`
            // walks the whole function, and the walk is bounded by
            // its seen-set and `stop_at` anyway. A 512 cap truncated
            // large functions (round 18: the walk of 0x1c4178 on
            // armeabi libgame stopped before its `bl` at 0x1c4ae4,
            // losing the call to 0x6bfd0).
            for (target, mode) in r2anal::arm_branch_hint_targets_with_hints(
                data,
                *sec_addr,
                addr,
                thumb,
                stop_at,
                usize::MAX,
                &accum,
            ) {
                out.push((target, mode));
                // Into the live map at once: the next walk consults
                // it, like the reference's `aa` writing each hint
                // as its op is decoded.
                accum.insert(target, mode);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Symbol-derived mode hints merged with the reference's
    /// thumb-scan hints (`a:thumb`, run by `aa` before the sweep):
    /// the scan decodes every executable section and then every
    /// executable LOAD segment for ARM/Thumb mode switches and
    /// records a hint at each switch target. The merged map feeds
    /// the sweep and the PLT seed, as in the reference. On non-ARM
    /// files this is just the symbol hints. `aa_hints` are the
    /// hints the reference's `aa` writes during function analysis
    /// (see `arm_aa_hints`): they are in the map before the scan
    /// runs, as in the reference, where the scan reads them and
    /// its own writes land on top — on armeabi libcocos the scan
    /// then writes 1,192 hints (1,142 on a fresh open).
    fn arm_mode_hints(&self, bin: &BinInfo, aa_hints: &[(u64, bool)]) -> Vec<(u64, bool)> {
        let init = Self::arm_hints(bin);
        if self.anal_arch() != Some(r2arch::Arch::Arm) {
            return init;
        }
        // Scan regions in the reference's order: executable
        // sections (including `.plt`) in file order, then
        // executable LOAD segments.
        let regions: Vec<(u64, u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.vsize > 0)
            .map(|s| (s.addr, s.offset, s.vsize))
            .chain(
                bin.segments
                    .iter()
                    .filter(|s| s.exec && s.vsize > 0)
                    .map(|s| (s.addr, s.offset, s.vsize)),
            )
            .collect();
        if regions.is_empty() {
            return init;
        }
        // The `aa` hints go in before the scan: the reference's
        // scan runs after `aa`, reads them, and its writes land on
        // top. A later write wins a tie, as in the hint RBTree.
        let mut merged: std::collections::BTreeMap<u64, bool> = init.into_iter().collect();
        for (a, t) in aa_hints {
            merged.insert(*a, *t);
        }
        let init: Vec<(u64, bool)> = merged.into_iter().collect();
        let start_thumb = self.bits() == 16;
        let big_endian = self.endian() == r2util::Endian::Big;
        if let Some(all) = self.io.as_slice() {
            return r2anal::thumb_scan_hints(all, &regions, &init, start_thumb, big_endian).hints;
        }
        match self.read_all() {
            Ok(all) => {
                r2anal::thumb_scan_hints(&all, &regions, &init, start_thumb, big_endian).hints
            }
            Err(_) => init,
        }
    }

    /// One pass of the ARM linear call-target sweep (`aac`
    /// equivalent) over the executable sections: decode each section
    /// in the mode the hints say applies there and collect the direct
    /// call targets. Targets join `call_targets` and are returned
    /// with their caller mode; non-`.plt` targets are added as
    /// functions. `.plt` targets are never added here — the PLT seed
    /// owns them (adding a stub with size 0 would shadow the seed's
    /// sized stub, and a mid-stub misdecoded target is not a
    /// function). PLT stubs are code addresses even when `.plt` is
    /// not itself a section (the reference's sweep only asks that the
    /// target be a valid offset).
    fn arm_sweep(
        &mut self,
        sections: &[(u64, u64, u64)],
        hints: &[(u64, bool)],
        plt_stubs: &std::collections::HashSet<u64>,
        plt_range: Option<(u64, u64)>,
        call_targets: &mut std::collections::HashSet<u64>,
    ) -> Vec<(u64, bool)> {
        let mut out: Vec<(u64, bool)> = Vec::new();
        let in_plt = |a: u64| -> bool { plt_range.is_some_and(|(s, e)| a >= s && a < e) };
        for (offset, size, addr) in sections {
            let Some(data) = self.section_bytes(*offset, *size) else {
                continue;
            };
            for (target, thumb) in
                r2anal::arm_calls_mode_aware(&data, *addr, hints, self.bits() == 16)
            {
                if !self.is_code_addr(target) && !plt_stubs.contains(&target) {
                    continue;
                }
                // The reference skips a call whose target reads all zero.
                if self
                    .bytes_at_vaddr(target, 4)
                    .is_some_and(|b| b.iter().all(|x| *x == 0))
                {
                    continue;
                }
                call_targets.insert(target);
                out.push((target, thumb));
                if !in_plt(target) {
                    self.add_function(target, None);
                }
            }
        }
        out
    }

    /// Recover ARM call targets the linear sweep missed by losing
    /// sync inside functions: re-decode from each known function
    /// start (correct alignment and mode) and follow its control
    /// flow (`r2anal::arm_expand_calls`), the way the reference's
    /// `aac` re-analyzes each call target as a function. `seeds`
    /// are the sweep targets with their caller mode; symbol and
    /// entry functions seed with the mode from their address low
    /// bit. A recovered target is added as a function and joins the
    /// worklist, so recovery propagates through callees. Expansion
    /// stops at the next known function, so each walk is short.
    /// There is no per-function instruction cap: the reference's
    /// `aa` walks the whole function, and the walk is bounded by
    /// its seen-set and `stop_at` anyway (a 512 cap truncated large
    /// functions — round 18).
    ///
    /// Returns, by start address, what the expansion keeps per
    /// walked function (see `WalkRefs`): the measured coverage is
    /// the function's tight extents, and `pool_refs` records the
    /// literal-pool loads (the reference's ICOD xrefs) the gated
    /// ICOD follow consumes. The gated follow that consumed them
    /// was reverted in round 20 as net-negative — see
    /// `docs/round20/analysis.md` — and re-landed gated in round 21.
    fn expand_arm_calls(
        &mut self,
        sections: &[(u64, u64, u64)],
        seeds: &mut Vec<(u64, bool)>,
        call_targets: &mut std::collections::HashSet<u64>,
        found: &mut Vec<(u64, bool)>,
    ) -> std::collections::HashMap<u64, WalkRefs> {
        self.expand_arm_calls_inner(sections, seeds, call_targets, found, false)
    }

    /// Second expansion pass (round 62): walk ONLY the given
    /// seeds — no symbol/entry re-seeding, so the first pass's
    /// walks are not redone. Used for the vtable methods
    /// `name_vtables` adds after the first expansion: the
    /// reference's `af @@ method.*` analyzes each of them and
    /// follows their calls, which the first pass never sees
    /// because the methods do not exist yet when it runs.
    fn expand_arm_calls_from_seeds(
        &mut self,
        sections: &[(u64, u64, u64)],
        seeds: &mut Vec<(u64, bool)>,
        call_targets: &mut std::collections::HashSet<u64>,
        found: &mut Vec<(u64, bool)>,
    ) -> std::collections::HashMap<u64, WalkRefs> {
        self.expand_arm_calls_inner(sections, seeds, call_targets, found, true)
    }

    fn expand_arm_calls_inner(
        &mut self,
        sections: &[(u64, u64, u64)],
        seeds: &mut Vec<(u64, bool)>,
        call_targets: &mut std::collections::HashSet<u64>,
        found: &mut Vec<(u64, bool)>,
        seeds_only: bool,
    ) -> std::collections::HashMap<u64, WalkRefs> {
        let mut walks: std::collections::HashMap<u64, WalkRefs> = std::collections::HashMap::new();
        // Section bytes, loaded once.
        let mut sec_data: Vec<(u64, u64, Vec<u8>)> = Vec::new();
        for (offset, size, addr) in sections {
            if let Some(data) = self.section_bytes(*offset, *size) {
                sec_data.push((*addr, *size, data));
            }
        }
        if sec_data.is_empty() {
            return walks;
        }
        let in_sections = |a: u64| sec_data.iter().any(|(s, sz, _)| a >= *s && a < *s + *sz);
        // Seeds by address; a symbol/entry mode (from the address
        // low bit) beats the sweep's caller mode for the same
        // address — a Thumb function called from ARM code via `blx`
        // is seeded Thumb by its symbol, not ARM by its caller.
        // With `seeds_only` (second pass) the given seeds are the
        // whole worklist: no symbol/entry re-seeding.
        let mut seed_modes: std::collections::HashMap<u64, bool> =
            std::mem::take(seeds).into_iter().collect();
        if !seeds_only && let Some(bin) = &self.bin {
            for s in bin
                .symbols
                .iter()
                .filter(|s| s.kind == SymbolKind::Func && s.addr != 0)
            {
                seed_modes.insert(s.addr, s.thumb);
            }
            if let Some(entry) = Self::effective_entry(bin) {
                seed_modes.insert(entry & !1, entry & 1 != 0);
            }
        }
        // PLT stubs are not functions the expansion creates: the
        // reference lists a stub only when its sweep (or the import
        // pass) reaches it, and the expansion's recovered calls
        // would otherwise seed thousands of stubs the reference
        // never lists (round 16: 4,226 extra on armeabi libcocos).
        // The stub targets still join `found`/`call_targets` so the
        // seed and the second sweep see them. Any `.plt` address
        // (not just a stub start — a misdecoded call can land
        // mid-stub) is owned by the PLT seed.
        let plt_range: Option<(u64, u64)> = self
            .bin
            .as_ref()
            .and_then(|b| b.plt.as_ref())
            .map(|p| (p.start, p.start + p.head + p.entry * p.stubs.len() as u64));
        let in_plt = |a: u64| -> bool { plt_range.is_some_and(|(s, e)| a >= s && a < e) };
        let mut work: Vec<(u64, bool)> = seed_modes
            .into_iter()
            .filter(|(addr, _)| in_sections(*addr))
            .collect();
        // Deterministic expansion order (round 25): `seed_modes`
        // is a HashMap, so its iteration order is random per
        // process, and the order walks run in decides each walk's
        // `stop_at` (functions added by earlier walks bound later
        // ones) — the same binary differed by ~20 `afl` lines
        // between runs on armeabi libcocos. Sorted by address, the
        // LIFO pop order is descending address, as deterministic
        // as the aa-hints worklist; pushes during the loop keep it
        // deterministic.
        work.sort_unstable();
        let mut expanded: std::collections::HashSet<u64> = std::collections::HashSet::new();
        while let Some((addr, thumb)) = work.pop() {
            if !expanded.insert(addr) {
                continue;
            }
            let Some((sec_addr, sec_size, data)) = sec_data
                .iter()
                .find(|(s, sz, _)| addr >= *s && addr < *s + *sz)
            else {
                continue;
            };
            // Next known function after this one bounds the walk; a
            // function further along is expanded on its own. The
            // list is sorted, so the bound is a binary search.
            let next = self.functions.partition_point(|f| f.addr <= addr);
            let stop_at = self
                .functions
                .get(next)
                .map(|f| f.addr)
                .unwrap_or(sec_addr + sec_size);
            // No per-function instruction cap (see `arm_aa_hints`
            // above): the reference walks the whole function.
            let mut walk =
                r2anal::arm_expand_calls_full(data, *sec_addr, addr, thumb, stop_at, usize::MAX);
            // The call targets are consumed here (moved, not
            // cloned); only what the ICOD follow still needs is
            // kept — see `WalkRefs`. The walk's `branches` are
            // empty (the expansion does not collect them) and its
            // `block_starts` are never read, so both drop here.
            let targets = std::mem::take(&mut walk.calls);
            walks.insert(
                addr,
                WalkRefs {
                    intervals: walk.intervals,
                    pool_refs: walk.pool_refs,
                    broken: walk.broken,
                },
            );
            // Round 23: a broken walk's refs are NOT followed.
            // The reference only follows a function's refs when
            // its walk succeeds (`__core_anal_fcn`, canal.c:921:
            // on R_ANAL_RET_ERROR the refs are followed only
            // when `anal.brokenrefs` is set, and it defaults to
            // false). Following calls out of broken walks decodes
            // garbage past the failure point and seeds thousands
            // of `.plt` stubs the reference never lists. The
            // function itself stays registered (with its partial
            // intervals, stored above) — only its calls are
            // dropped.
            //
            // Round 64 re-measured this (the reference's
            // `r_core_af` anal_calls loop DOES follow a broken
            // function's refs, so the gate looked wrong — and
            // its walk of 0x112cf08 on armeabi libcocos ends
            // ERROR yet `af @ 0x112cf08` still creates the
            // 0x112bb58 stub): dropping the gate recovers 12
            // only-ref on armeabi libcocos (incl. 0x112bb58)
            // and 10 on armeabi libgame, but adds 3,893 unnamed
            // `fcn.*` only-ours on libcocos and 7 on libgame —
            // symdiff 2,592 -> 6,470. The gate stays: our fixed
            // -mode walk decodes garbage out of a broken walk
            // where the reference's hint-guided walk stays in
            // sync, so following broken walks' calls is still
            // net-negative by ~3,900.
            if walk.broken {
                continue;
            }
            for (target, mode) in targets {
                if !self.is_code_addr(target) {
                    continue;
                }
                if self
                    .bytes_at_vaddr(target, 4)
                    .is_some_and(|b| b.iter().all(|x| *x == 0))
                {
                    continue;
                }
                // The callee mode rides along for the second sweep's
                // hints: the reference's `aa` writes a hint at every
                // `bl`/`b`/`blx` target it walks past, with the mode
                // the target runs in, and the second sweep decodes
                // each region in the mode its callers imply.
                found.push((target, mode));
                call_targets.insert(target);
                let known = self
                    .functions
                    .binary_search_by_key(&target, |f| f.addr)
                    .is_ok();
                if !known && !in_plt(target) {
                    self.add_function(target, None);
                    if in_sections(target) {
                        work.push((target, mode));
                    }
                } else if known && in_sections(target) && !expanded.contains(&target) {
                    work.push((target, mode));
                }
            }
        }
        walks
    }

    /// Move each walk's measured coverage onto its function, as its
    /// tight extents. The intervals move, not clone: the map held
    /// the only other copy, and cloning it doubled the retained
    /// ranges. Walks that are not functions yet keep their
    /// intervals — the ICOD follow's container map reads those —
    /// and walks with no intervals store nothing (a function with
    /// no measured coverage keeps the empty extents it started
    /// with, exactly as the clone would have left it; the only
    /// case a re-walk could empty existing extents is a walk that
    /// decodes nothing, which cannot happen for an in-section
    /// function start).
    fn store_walk_extents(&mut self, walks: &mut std::collections::HashMap<u64, WalkRefs>) {
        for (addr, walk) in walks.iter_mut() {
            if walk.intervals.is_empty() {
                continue;
            }
            if let Ok(i) = self.functions.binary_search_by_key(addr, |f| f.addr) {
                self.functions[i].extents = std::mem::take(&mut walk.intervals);
            }
        }
    }

    /// Trim every function's extents at the next function's start:
    /// the reference resizes a function when a new function is
    /// found inside it (`r_anal_function_resize` in
    /// `r_core_anal_fcn`), so a walked range that runs past the
    /// next function start is not part of this function. Run
    /// before any containment test and before the size tail.
    fn truncate_extents(&mut self) {
        for i in 0..self.functions.len() {
            let next = self
                .functions
                .get(i + 1)
                .map(|f| f.addr)
                .unwrap_or(u64::MAX);
            let extents = &mut self.functions[i].extents;
            extents.retain(|(s, _)| *s < next);
            for (_, e) in extents.iter_mut() {
                if *e > next {
                    *e = next;
                }
            }
        }
    }

    /// Mode the ranged hint map says applies at `addr`: the last
    /// hint at or before `addr` (the reference's
    /// `r_anal_hint_bits_at`); ARM (`false`) when no hint covers
    /// the address. `.text` carries no section bits on these
    /// fixtures, so the hint is what the reference's
    /// `r_core_arch_bits_at` returns for the gate decode.
    fn hint_mode_at(hints: &[(u64, bool)], addr: u64) -> bool {
        let i = hints.partition_point(|(a, _)| *a <= addr);
        if i == 0 { false } else { hints[i - 1].1 }
    }

    /// The ICOD follow (round 21): after the first expansion, the
    /// reference's `af` follows each function's indirect-code
    /// xrefs (`r_anal_analyze_fcn_refs`, `libr/core/canal.c:498`)
    /// whose target passes `r_anal_data_type` (`libr/anal/data.c:6`)
    /// — first instruction size > 2 AND PUSH, RET, or prelude —
    /// and analyzes the target as a function. Two inputs the
    /// earlier ungated/gated tries missed:
    ///
    /// * Only CLEAN referrers are followed. The reference's walk
    ///   fails (`R_ANAL_RET_ERROR`) when a deferred frame lands
    ///   on an already-existing block — a loop back-edge does it
    ///   (`anal.recont` defaults to false) — and a failed function
    ///   is registered but its refs are NOT followed
    ///   (`anal.brokenrefs` defaults to false). The walk records
    ///   that failure as `ArmWalk::broken`, computed by replaying
    ///   the reference's frame machine over the walk's blocks
    ///   (round 22): a mid-walk failure is NOT sticky — a later
    ///   ret-ending block's exit overwrites it — so a loop is
    ///   broken only when the fall-through chain ends in a
    ///   duplicate, not merely when the walk revisits code.
    ///   That is the whole 0x76970 mystery: `af @0x30b200` fails
    ///   on the back-edge to its own block 0x30b212, so the ICOD
    ///   xref from the `ldr` at 0x30b262 is recorded but never
    ///   followed — proven by `e anal.brokenrefs=true`, which
    ///   makes the `af` create 0x76970.
    /// * No containment filter: the reference splits the
    ///   containing block at the target and resizes the container
    ///   (0xb5820 shrinks 0xb57fc 40 -> 36), so a target inside
    ///   another function is still followed — UNLESS the container
    ///   is the referrer itself. The reference's `r_core_anal_fcn`
    ///   returns early for an "inner function": a target whose
    ///   containing function also contains the loader
    ///   (`libr/core/canal.c:2216`). That is the rule that blocks
    ///   the epilogue-`pop` extras (a function loading a pool
    ///   value that points at its own epilogue). The four
    ///   containment rules tried in round 20 were all
    ///   net-negative because they blocked targets in ANY
    ///   function; this one only blocks same-function targets.
    ///
    /// The follow recurses to a fixpoint, as the reference does
    /// (a new function's own refs are followed after it is
    /// analyzed): each round follows the pool refs of every walk
    /// collected so far, adds the gated targets as functions, and
    /// expands them so their own calls and pool refs join the
    /// next round. A round that adds nothing ends the loop.
    fn arm_icod_follow(
        &mut self,
        sections: &[(u64, u64, u64)],
        walks: &mut std::collections::HashMap<u64, WalkRefs>,
        hints: &[(u64, bool)],
        call_targets: &mut std::collections::HashSet<u64>,
    ) {
        let big_endian = self.endian() == r2util::Endian::Big;
        for _round in 0..8 {
            // Container map for the inner-function rule below: the
            // reference's `r_core_anal_fcn` does not create a
            // function at a target whose containing function also
            // contains the referrer (`libr/core/canal.c:2216` —
            // "inner function"). The map is the functions' tight
            // (truncated) extents, plus the walks of seeds that
            // are not functions yet (`.init_array` targets) with
            // their intervals clipped at the next function start.
            // Deterministic walk order (round 25): `walks` is a
            // HashMap, so iterating it visits referrers in random
            // per-process order, and the container/split decisions
            // below are order-dependent. Sorted addresses make the
            // follow reproduce exactly, run after run.
            let mut walk_addrs: Vec<u64> = walks.keys().copied().collect();
            walk_addrs.sort_unstable();
            let mut containers: Vec<(u64, u64, u64)> = Vec::new();
            for f in &self.functions {
                for (s, e) in &f.extents {
                    containers.push((*s, *e, f.addr));
                }
            }
            let func_addrs: Vec<u64> = self.functions.iter().map(|f| f.addr).collect();
            for addr in &walk_addrs {
                let walk = &walks[addr];
                if func_addrs.binary_search(addr).is_ok() {
                    continue;
                }
                let next = func_addrs
                    .get(func_addrs.partition_point(|a| *a <= *addr))
                    .copied()
                    .unwrap_or(u64::MAX);
                for (s, e) in &walk.intervals {
                    let e = (*e).min(next);
                    if *s < e {
                        containers.push((*s, e, *addr));
                    }
                }
            }
            containers.sort_unstable();
            // The function containing `target`, if any. The
            // intervals are disjoint (every function's extents are
            // trimmed at the next function start), so the container
            // is the last interval starting at or before the target,
            // when the target lies before its end.
            let container_of = |target: u64| -> Option<u64> {
                let i = containers.partition_point(|(s, _, _)| *s <= target);
                if i == 0 {
                    return None;
                }
                let (_, e, f) = containers[i - 1];
                if target < e { Some(f) } else { None }
            };
            let mut new_targets: Vec<(u64, bool)> = Vec::new();
            for referrer in &walk_addrs {
                let walk = &walks[referrer];
                if walk.broken {
                    continue;
                }
                for (_, pool) in &walk.pool_refs {
                    let Some(word) = self.bytes_at_vaddr(*pool, 4) else {
                        continue;
                    };
                    let Ok(word) = <[u8; 4]>::try_from(word.as_slice()) else {
                        continue;
                    };
                    let target = if big_endian {
                        u32::from_be_bytes(word) as u64
                    } else {
                        u32::from_le_bytes(word) as u64
                    };
                    // The reference records the ICOD xref only for
                    // a valid offset that is not UT32_MAX/UT64_MAX
                    // (`libr/anal/fcn.c`), and `r_core_anal_fcn`
                    // only analyzes executable regions.
                    if target == 0xffff_ffff || target == u64::MAX {
                        continue;
                    }
                    if !self.is_code_addr(target) {
                        continue;
                    }
                    if self
                        .functions
                        .binary_search_by_key(&target, |f| f.addr)
                        .is_ok()
                    {
                        continue;
                    }
                    // Inner function: the target's containing
                    // function is the referrer itself, so the
                    // reference does not create a function there
                    // (`r_core_anal_fcn`, canal.c:2216) — the
                    // target is the referrer's own epilogue or
                    // mid-function code, not a new function.
                    if container_of(target) == Some(*referrer) {
                        continue;
                    }
                    let thumb = Self::hint_mode_at(hints, target);
                    let Some(gate_bytes) = self.bytes_at_vaddr(target, 64) else {
                        continue;
                    };
                    if r2anal::arm_icod_gate(&gate_bytes, target, target, thumb).is_none() {
                        continue;
                    }
                    new_targets.push((target, thumb));
                }
            }
            new_targets.sort_unstable();
            new_targets.dedup();
            new_targets
                .retain(|(t, _)| self.functions.binary_search_by_key(t, |f| f.addr).is_err());
            if new_targets.is_empty() {
                break;
            }
            for (target, _) in &new_targets {
                self.add_function(*target, None);
            }
            let mut seeds = new_targets.clone();
            let mut found = Vec::new();
            let new_walks = self.expand_arm_calls(sections, &mut seeds, call_targets, &mut found);
            walks.extend(new_walks);
        }
    }

    /// Whether `addr` is in an executable section (including
    /// `.plt`): the reference only creates a function at a call
    /// target whose IO region has execute permission.
    fn is_code_addr(&self, addr: u64) -> bool {
        let Some(bin) = &self.bin else {
            return false;
        };
        bin.sections
            .iter()
            .any(|s| s.exec && s.size > 0 && addr >= s.addr && addr < s.addr + s.size)
    }

    /// Bytes at a virtual address, via the section holding it.
    fn bytes_at_vaddr(&self, addr: u64, len: u64) -> Option<Vec<u8>> {
        let bin = self.bin.as_ref()?;
        match bin.sections.iter().find(|s| {
            // A section claiming vaddr 0 while living at a nonzero
            // file offset is not mapped at runtime: in ELF these
            // are the non-alloc sections (.comment, .ARM.attributes,
            // .shstrtab carry sh_addr 0). The reference's IO maps
            // are built from LOAD segments and never map them, so
            // vaddr 0 must fall through to the raw file-offset read
            // (the ELF header bytes) instead of reading .comment
            // bytes — without this, `pd 10 @ entry` (entry 0)
            // disassembled ".GCC: (GNU)..." as code on every
            // armeabi fixture (differential round 15: 4 `pd`
            // regressions). A genuinely mapped section at vaddr 0
            // lives at file offset 0, so it still matches.
            !(s.addr == 0 && s.offset != 0) && addr >= s.addr && addr < s.addr + s.size
        }) {
            Some(sec) => self.section_bytes(sec.offset + (addr - sec.addr), len),
            // No sections at all (a header-only file): the reference
            // maps the whole file at the entry page (`fmap.uphdr`,
            // e.g. entry 0x10080 maps at 0x10000), so the address
            // reads file offset `addr - (entry & !0xffff)`. Only
            // when there is nothing to translate through — a real
            // file's sections always win.
            None if bin.sections.is_empty() => {
                let base = bin.entry & !0xffff;
                self.section_bytes(addr.checked_sub(base)?, len)
            }
            None => None,
        }
    }

    /// Seed functions for the procedure linkage table: the resolver stub
    /// at its head, and every stub a direct call target. The reference
    /// `aaa;afl` lists exactly those: every undefined-import stub is
    /// listed (the import pass below adds those), and a defined-symbol
    /// stub is listed only when code calls it. Stubs nothing calls are
    /// never listed, so seeding the whole table would add thousands of
    /// functions the reference lacks. On AArch64 the reference names
    /// defined stubs `sym.plt.<name>` and the resolver `section..plt`;
    /// on 32-bit ARM it leaves both unnamed (`fcn.<addr>`), and the
    /// import pass renames imported stubs `sym.imp.<name>` either way.
    ///
    /// The called set on 32-bit ARM is the analysis sweep's own
    /// direct-call targets (round 16): with the reference's post-`aa`
    /// hints the sweep finds the called stubs. A byte scan for call
    /// encodings was tried there and rejected — it checks positions a
    /// real decode never reaches (the second halfword of a 32-bit
    /// Thumb instruction, a `bl` pattern inside Thumb code decoded
    /// as ARM) and seeds thousands of stubs the reference never
    /// lists. (A second sweep with the expansion's `aa` hints merged
    /// in was also tried and reverted: it changed nothing — the
    /// sweep's extra stub targets are real `bl`s our decoder finds
    /// and the reference's sweep misses by losing sync after a Thumb
    /// flip, not mode errors the hints would fix. The reference's
    /// `aac*` finds 12,139 `.plt` targets on armeabi libcocos vs
    /// ~16,337 for ours; the gap is a decoder/sync difference, not a
    /// hint difference.) On other arches the sweep's call list keeps
    /// only in-section targets, so cross-section calls into `.plt`
    /// never appear there and the byte scan (`plt_call_targets`) is
    /// still the source.
    /// Seed PLT stubs reached by a direct `bl` only. Tail-call
    /// `b` targets are NOT seeded here, even though the
    /// reference's `r_core_af` follows a function's CODE refs:
    /// measured round 64, seeding the control-flow-reachable
    /// `b` targets recovered 66 stubs on arm64 libcocos but
    /// added 1,311 the reference never lists (symdiff 2592 ->
    /// 3837). The reference lists only 66 of 1,377 `b`-reached
    /// stubs and no caller-side rule separates them: the 66
    /// have only `b` callers, all mid-function or in gaps, and
    /// so do the 1,311; the reference even absorbs a `b`-reached
    /// stub into the caller's own blocks (`af @ 0x19a1980`
    /// walks into 0x240e120) without listing it, while listing
    /// `sym.plt.__objc_exec_class` (0x240ec80) whose `b`
    /// callers are all in gaps. The rule is a reference-internal
    /// `aaa` sequencing detail, not yet understood; seeding
    /// stays off until it is found. The reachable-`b` targets
    /// themselves live in `analyze_summary_with_calls`
    /// (`collect_jumps`), gated off here: the walk costs peak RSS
    /// on large sections (round 64: +57 MiB on arm64 libcocos)
    /// and nothing consumes the jumps yet.
    fn seed_plt_functions(
        &mut self,
        call_targets: &std::collections::HashSet<u64>,
        hints: &[(u64, bool)],
    ) {
        let Some(arch) = self.anal_arch() else {
            return;
        };
        // Owned copy: the seeding below mutates `self` and cannot hold
        // a borrow of `self.bin` at the same time.
        let Some(plt) = self.bin.as_ref().and_then(|b| b.plt.clone()) else {
            return;
        };
        if plt.stubs.is_empty() {
            return;
        }
        let stub_addrs: std::collections::HashSet<u64> =
            plt.stubs.iter().map(|(addr, _)| *addr).collect();
        let called = if arch == r2arch::Arch::Arm {
            call_targets
                .iter()
                .copied()
                .filter(|a| stub_addrs.contains(a))
                .collect::<std::collections::HashSet<u64>>()
        } else {
            self.plt_call_targets(arch, &plt, hints)
        };
        // `b`-reached stubs are NOT seeded (see the doc comment
        // above): round 64 measured it net-negative.
        self.seed_plt_called(&plt, &called);
    }

    /// Build PLT seed functions (resolver head + each called stub)
    /// from a called set and merge them into the function list.
    fn seed_plt_called(
        &mut self,
        plt: &crate::bin::PltLayout,
        called: &std::collections::HashSet<u64>,
    ) {
        let Some(arch) = self.anal_arch() else {
            return;
        };
        let arm64 = arch == r2arch::Arch::Aarch64;
        let head_name = if arm64 {
            "section..plt".to_string()
        } else {
            format!("fcn.{:08x}", plt.start)
        };
        let head_size = self.plt_head_size(plt.start, plt.head, arch);
        // Collect the seeds in stub order (ascending addresses) and
        // merge them in one pass: one sorted insert per stub would
        // rescan and resort the whole function list each time.
        let mut seeds = Vec::with_capacity(called.len() + 1);
        seeds.push(Function {
            name: head_name,
            addr: plt.start,
            size: head_size,
            extents: Vec::new(),
        });
        for (addr, name) in &plt.stubs {
            if !called.contains(addr) {
                continue;
            }
            let seed_name = if arm64 {
                format!("sym.plt.{name}")
            } else {
                format!("fcn.{addr:08x}")
            };
            seeds.push(Function {
                name: seed_name,
                addr: *addr,
                size: plt.entry,
                extents: Vec::new(),
            });
        }
        self.add_functions_sorted(seeds);
    }

    /// Insert pre-sorted functions, merging with the existing sorted
    /// list and dropping addresses already present. A single merge
    /// pass instead of one sorted insert per function.
    fn add_functions_sorted(&mut self, seeds: Vec<Function>) {
        if seeds.is_empty() {
            return;
        }
        let mut merged = Vec::with_capacity(self.functions.len() + seeds.len());
        let mut old = std::mem::take(&mut self.functions).into_iter().peekable();
        let mut new = seeds.into_iter().peekable();
        while let (Some(o), Some(n)) = (old.peek(), new.peek()) {
            if o.addr < n.addr {
                merged.push(old.next().unwrap());
            } else if o.addr > n.addr {
                merged.push(new.next().unwrap());
            } else {
                // Duplicate address: keep the existing entry, drop
                // the seed. (Dropping both here once lost every
                // already-seeded PLT stub when the call sweep had
                // found the same stubs first.)
                merged.push(old.next().unwrap());
                new.next();
            }
        }
        merged.extend(old);
        merged.extend(new);
        self.functions = merged;
    }

    /// Direct call targets that land on a `.plt` stub, found by scanning
    /// the executable sections for the direct-call encoding of the file's
    /// mode (plus Thumb when the file is Thumb). The sweep's own call list
    /// only keeps targets inside the swept section, so cross-section calls
    /// into `.plt` never appear there; decoding the sections a second time
    /// just for this would nearly double the analysis time, while the call
    /// encoding is distinctive enough that a byte scan finds the same
    /// targets (checked against the reference on the ARM fixtures: no
    /// false targets on AArch64, the same set as disassembly on ARM32).
    /// Only targets that are stub addresses are kept, so encodings that
    /// happen to appear in data or literal pools are filtered out.
    fn plt_call_targets(
        &self,
        arch: r2arch::Arch,
        plt: &crate::bin::PltLayout,
        hints: &[(u64, bool)],
    ) -> std::collections::HashSet<u64> {
        let mut out: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let stubs: std::collections::HashSet<u64> =
            plt.stubs.iter().map(|(addr, _)| *addr).collect();
        let Some(bin) = &self.bin else {
            return out;
        };
        for sec in bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0 && !s.name.starts_with(".plt"))
        {
            let Some(data) = self.section_bytes(sec.offset, sec.size) else {
                continue;
            };
            Self::scan_calls(&data, sec.addr, arch, hints, &stubs, &mut out);
        }
        out
    }

    /// Scan one section's bytes for direct calls to a `.plt` stub and
    /// record the targets. AArch64 `bl`, ARM `bl`, Thumb `bl`, and
    /// x86 `call rel32` are the direct-call encodings. Tail jumps
    /// (`b`) are NOT seeded from this byte scan: a `b` byte pattern
    /// also occurs inside literal pools and misdecoded data, and
    /// seeding those added ~2,480 stubs the reference never lists.
    /// Seeding `b` targets from the control-flow walk instead was
    /// measured round 64 and is also net-negative (+1,311 stubs
    /// for 66 recovered); see `seed_plt_functions`.
    ///
    /// On ARM the scan is mode-aware, like the reference's `aac`
    /// sweep: the ranged hint map (`hints`, last hint at or below
    /// the address wins, ARM before the first hint) decides whether
    /// each position decodes as ARM or Thumb. Decoding Thumb code
    /// as ARM finds `bl` byte patterns that are not real calls and
    /// seeds thousands of stubs the reference never lists (round 15:
    /// armeabi libcocos listed 18,089 `.plt` functions against
    /// ~13,880 in the reference, almost all of them false ARM `bl`
    /// patterns inside Thumb code); decoding ARM code as Thumb
    /// misses the real calls.
    fn scan_calls(
        data: &[u8],
        base: u64,
        arch: r2arch::Arch,
        hints: &[(u64, bool)],
        stubs: &std::collections::HashSet<u64>,
        out: &mut std::collections::HashSet<u64>,
    ) {
        match arch {
            r2arch::Arch::Aarch64 => {
                let (chunks, _) = data.as_chunks::<4>();
                for (i, w) in chunks.iter().enumerate() {
                    let w = u32::from_le_bytes(*w);
                    if w & 0xFC00_0000 != 0x9400_0000 {
                        continue;
                    }
                    let mut imm = (w & 0x03FF_FFFF) as i64;
                    if imm & 0x0200_0000 != 0 {
                        imm -= 0x0400_0000;
                    }
                    let target = base.wrapping_add_signed((i as i64) * 4 + imm * 4);
                    if stubs.contains(&target) {
                        out.insert(target);
                    }
                }
            }
            r2arch::Arch::Arm => {
                Self::scan_calls_mode_aware(data, base, hints, stubs, out);
            }
            r2arch::Arch::X86 | r2arch::Arch::X86_64 => {
                for (i, w) in data.windows(5).enumerate() {
                    if w[0] != 0xE8 {
                        continue;
                    }
                    let rel = i32::from_le_bytes(w[1..5].try_into().unwrap()) as i64;
                    let target = base.wrapping_add_signed((i as i64) + 5 + rel);
                    if stubs.contains(&target) {
                        out.insert(target);
                    }
                }
            }
            _ => {}
        }
    }

    /// Mode-aware ARM/Thumb direct-call scan for `.plt` targets (see
    /// `scan_calls`): walk the section once, decoding each position
    /// in the mode the ranged hint map says applies there. ARM steps
    /// by 4 over 4-aligned words (`bl` is `1110 1011 imm24`);
    /// Thumb steps by 2 over halfwords (`bl` is a 32-bit pair,
    /// `11110 S imm10 | 11 J1 J2 imm11`). At a mode boundary the
    /// walk aligns by single bytes, mirroring the reference's
    /// thumb-scan walk. The hint index only moves forward, so the
    /// ranged lookup is linear in the hint count, not per position.
    fn scan_calls_mode_aware(
        data: &[u8],
        base: u64,
        hints: &[(u64, bool)],
        stubs: &std::collections::HashSet<u64>,
        out: &mut std::collections::HashSet<u64>,
    ) {
        // Mode at the section start: last hint at or below `base`,
        // else ARM (the reference sweep's initial mode).
        let mut hi = 0usize;
        let mut thumb = false;
        while hi < hints.len() && hints[hi].0 <= base {
            thumb = hints[hi].1;
            hi += 1;
        }
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let addr = base + i as u64;
            while hi < hints.len() && hints[hi].0 <= addr {
                thumb = hints[hi].1;
                hi += 1;
            }
            if thumb {
                if addr & 1 != 0 {
                    i += 1;
                    continue;
                }
                let h1 = u16::from_le_bytes([data[i], data[i + 1]]);
                if h1 & 0xF800 == 0xF000 {
                    let h2 = u16::from_le_bytes([data[i + 2], data[i + 3]]);
                    if h2 & 0xD000 == 0xD000 {
                        let s = ((h1 >> 10) & 1) as i64;
                        let j1 = ((h2 >> 13) & 1) as i64;
                        let j2 = ((h2 >> 11) & 1) as i64;
                        let i1 = !(j1 ^ s) & 1;
                        let i2 = !(j2 ^ s) & 1;
                        let mut imm = (s << 24)
                            | (i1 << 23)
                            | (i2 << 22)
                            | (((h1 & 0x3FF) as i64) << 12)
                            | (((h2 & 0x7FF) as i64) << 1);
                        if s != 0 {
                            imm -= 1 << 25;
                        }
                        let target = base.wrapping_add_signed((i as i64) + 4 + imm) & !1;
                        if stubs.contains(&target) {
                            out.insert(target);
                        }
                    }
                }
                i += 2;
            } else {
                if addr & 3 != 0 {
                    i += 1;
                    continue;
                }
                let w = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                if w & 0xFF00_0000 == 0xEB00_0000 {
                    let mut imm = (w & 0x00FF_FFFF) as i64;
                    if imm & 0x0080_0000 != 0 {
                        imm -= 0x0100_0000;
                    }
                    let target = base.wrapping_add_signed((i as i64) + 8 + imm * 4);
                    if stubs.contains(&target) {
                        out.insert(target);
                    }
                }
                i += 4;
            }
        }
    }

    /// Size of the resolver stub at the head of `.plt`: the first basic
    /// block, up to and including the first control-transfer instruction.
    /// The head gap to the first stub is larger (nops follow the resolver
    /// on AArch64, and on ARM32 the resolver is shorter than the gap),
    /// so the gap overstates it. Falls back to the gap when the head
    /// cannot be disassembled. Decodes with the analysis arch, not the
    /// session disassembler, which defaults to Thumb on ARM32 and would
    /// misdecode the ARM resolver.
    fn plt_head_size(&self, start: u64, head: u64, arch: r2arch::Arch) -> u64 {
        let Ok(dis) = r2arch::Disassembler::with_endian(arch, self.endian()) else {
            return head;
        };
        let Ok(bytes) = self.read_at(start, head as usize) else {
            return head;
        };
        let Ok(insns) = dis.disassemble(&bytes, start) else {
            return head;
        };
        let mut size = 0u64;
        for insn in insns {
            size += insn.size() as u64;
            let branch = matches!(
                insn.mnemonic.as_str(),
                "b" | "bl" | "bx" | "br" | "ret" | "jmp" | "call"
            ) || ((insn.mnemonic == "ldr" || insn.mnemonic == "mov")
                && insn.operands.starts_with("pc"));
            if branch || size >= head {
                break;
            }
        }
        if size == 0 { head } else { size }
    }

    /// Bytes of a section from the loaded file, if it has file bytes.
    fn section_bytes(&self, offset: u64, size: u64) -> Option<Vec<u8>> {
        if let Some(all) = self.io.as_slice() {
            let start = offset as usize;
            if start > all.len() {
                return None;
            }
            let end = (offset as usize + size as usize).min(all.len());
            Some(all[start..end].to_vec())
        } else {
            self.io.read_vec_at(offset, size as usize).ok()
        }
    }

    /// Name functions reached from `.init_array` entries `entry.initN`,
    /// in file order over the non-zero entries. A target the sweep did
    /// not find is added as a function: constructors are only reached
    /// from this table, so renaming alone leaves them out.
    /// Name the `.init_array` / `.fini_array` targets `entry.initN` /
    /// `entry.finiN`, mirroring the reference's `aa` entries phase:
    /// a target already listed as `fcn.*` is renamed, a missing one
    /// in an executable section is added.
    fn name_init_array(&mut self) {
        let Some(bin) = &self.bin else {
            return;
        };
        let ptr = if self.bits() == 64 { 8 } else { 4 };
        // Only targets inside an executable section are functions; a
        // stray pointer in the table must not invent one.
        let exec: Vec<(u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0)
            .map(|s| (s.addr, s.addr + s.size))
            .collect();
        // Copy the tables up front: the loop below adds functions,
        // which needs `&mut self` while `bin` borrows it.
        let tables: Vec<(&str, Vec<u8>)> = [(".init_array", "init"), (".fini_array", "fini")]
            .iter()
            .filter_map(|(sec_name, kind)| {
                let sec = bin.sections.iter().find(|s| s.name == *sec_name)?;
                let bytes = self.section_bytes(sec.offset, sec.size)?;
                Some((*kind, bytes))
            })
            .collect();
        for (kind, bytes) in &tables {
            let mut n = 0u64;
            for chunk in bytes.chunks_exact(ptr) {
                let target = if ptr == 8 {
                    u64::from_le_bytes(chunk.try_into().unwrap())
                } else {
                    u32::from_le_bytes(chunk.try_into().unwrap()) as u64 & !1
                };
                if target == 0 {
                    continue;
                }
                if let Some(f) = self
                    .functions
                    .iter_mut()
                    .find(|f| f.addr == target && f.name.starts_with("fcn."))
                {
                    f.name = format!("entry.{kind}{n}");
                } else if !self.functions.iter().any(|f| f.addr == target)
                    && exec.iter().any(|(lo, hi)| target >= *lo && target < *hi)
                {
                    self.add_function(target, Some(format!("entry.{kind}{n}")));
                }
                n += 1;
            }
        }
    }

    /// Drop functions that only repeat the prologue of the function just
    /// before them (see `r2anal::is_shadowed_start`): a symbol at a
    /// PC-relative load with the frame save a few bytes later, or an
    /// AArch64 FP save before the `stp x29, x30`, would otherwise list
    /// both the real start and the frame save. Runs after the symbol
    /// pass (which supplies the real starts) and before the vtable and
    /// `.init_array` passes (whose seeds are function starts, never
    /// frame saves). A start the symbol table names is never dropped:
    /// the reference analyzes every valid symbol as its own function,
    /// so a tiny fall-through stub (libgcc `__subdf3`, one `eor` that
    /// flips a sign bit before falling into `__adddf3`) and the
    /// function it falls into are both listed, not merged. A start
    /// that is a direct call target is never dropped either (round
    /// 62): the reference's `aac` analyzes every `bl` target as its
    /// own function even when it sits a few bytes inside another
    /// function's span (block split), so a called prologue a few
    /// bytes after the previous start is a real function, not a
    /// shadow — the fall-through frame saves this pass targets are
    /// never called. `keep` exempts further addresses (the vtable
    /// methods `name_vtables` adds: the reference's `avrr` lists
    /// them even when one sits a few bytes inside another's span).
    /// `only` restricts the drop to the given addresses: the
    /// second run (after the vtable expansion) must not re-judge
    /// functions the first run already kept — a new function
    /// inserted just before one would shadow it, and the
    /// reference lists both (round 62: 0x16d488/0x16f60c/0x205674
    /// on armeabi libgame were lost to exactly that).
    fn drop_shadowed_functions(
        &mut self,
        arch: r2arch::Arch,
        call_targets: &std::collections::HashSet<u64>,
        keep: &std::collections::HashSet<u64>,
        only: Option<&std::collections::HashSet<u64>>,
    ) {
        let Some(bin) = &self.bin else {
            return;
        };
        let symbol_addrs: std::collections::HashSet<u64> = bin
            .symbols
            .iter()
            .filter(|s| s.kind == SymbolKind::Func && s.addr != 0)
            .map(|s| s.addr)
            .collect();
        let sections: Vec<(u64, u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0 && !s.name.starts_with(".plt"))
            .map(|s| (s.offset, s.size, s.addr))
            .collect();
        let mut drop: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let noreturn =
            r2anal::demangle::noreturn_addrs(bin.symbols.iter().map(|s| (s.addr, s.name.as_str())));
        for (offset, size, addr) in &sections {
            let Some(data) = self.section_bytes(*offset, *size) else {
                continue;
            };
            let addrs: Vec<u64> = self
                .functions
                .iter()
                .map(|f| f.addr)
                .filter(|a| *a >= *addr && *a < addr + size)
                .collect();
            for w in addrs.windows(2) {
                if symbol_addrs.contains(&w[1]) {
                    continue;
                }
                if keep.contains(&w[1]) {
                    continue;
                }
                if let Some(only) = only
                    && !only.contains(&w[1])
                {
                    continue;
                }
                if call_targets.contains(&w[1]) {
                    continue;
                }
                if r2anal::is_shadowed_start(
                    &data,
                    *addr,
                    arch,
                    self.endian(),
                    w[0],
                    w[1],
                    &noreturn,
                ) {
                    drop.insert(w[1]);
                }
            }
        }
        if !drop.is_empty() {
            self.functions.retain(|f| !drop.contains(&f.addr));
        }
    }

    /// Name and seed functions reached from vtables. Only functions the
    /// sweep found without a name are renamed; symbol names win. A vtable
    /// entry that is also a direct call target keeps its sweep name: the
    /// call graph found it first.
    /// Whether the code at `addr` is the body of a `this`-adjustment
    /// thunk whose entry sits 8 bytes earlier: `sub`/`add r0, r0,
    /// #imm; b <addr>`. In the Itanium ABI a derived class's
    /// secondary vtable points at the thunk, while the primary
    /// vtable points straight at the body (no adjustment needed for
    /// the primary base). The reference's walker follows the thunk's
    /// branch and absorbs the body into the thunk's function, so the
    /// body never appears as its own function — unless it is itself
    /// just a `bx lr` (or a bare branch), a stub the reference does
    /// list on its own. Measured on armeabi libgame: dropping such
    /// bodies removes 277 functions the reference lacks at a cost
    /// of 4 it lists (and none on armeabi libcocos).
    fn is_thunk_body(&self, addr: u64) -> bool {
        if addr < 8 {
            return false;
        }
        let Some(thunk) = self.bytes_at_vaddr(addr - 8, 8) else {
            return false;
        };
        let Some(first) = self.bytes_at_vaddr(addr, 4) else {
            return false;
        };
        let w0 = u32::from_le_bytes(thunk[0..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(thunk[4..8].try_into().unwrap());
        let f0 = u32::from_le_bytes(first[0..4].try_into().unwrap());
        // `sub r0, r0, #imm` / `add r0, r0, #imm`: condition 1110,
        // immediate form, opcode 0100/1000, S clear, Rn = Rd = r0.
        if (w0 & 0xFFF0_0000) != 0xE240_0000 && (w0 & 0xFFF0_0000) != 0xE280_0000 {
            return false;
        }
        if (w0 >> 12) & 0xF != 0 || (w0 >> 16) & 0xF != 0 {
            return false;
        }
        // `b <addr>`: the branch sits at addr - 4, so its target is
        // (addr - 4) + 8 + imm * 4.
        if (w1 & 0xFF00_0000) != 0xEA00_0000 {
            return false;
        }
        let mut imm = (w1 & 0x00FF_FFFF) as i64;
        if imm & 0x0080_0000 != 0 {
            imm -= 0x0100_0000;
        }
        if (addr - 4).wrapping_add_signed(8 + imm * 4) != addr {
            return false;
        }
        // A body that is just `bx lr` (or just a branch) is a stub
        // the reference lists on its own; only real bodies are
        // absorbed into the thunk's function.
        f0 != 0xE12F_FF1E && (f0 & 0xFF00_0000) != 0xEA00_0000
    }

    /// Addresses with a CODE or CALL xref to them, from the
    /// reference's `aar` scan (`r_core_anal_search_xrefs`) over the
    /// executable LOAD segments: a linear decode of the whole first
    /// LOAD segment (headers, dynsym, relocs, rodata, text, plt) as
    /// code, which is where the xrefs the vtable truncation rule
    /// needs come from. Only the branch-target xrefs are recorded
    /// (see `r2anal::arm_xref_targets`); on non-ARM files the set
    /// is empty. `hints` is the `aar`-time hint map (init +
    /// `aa`-hints + thumb scan), which `aac` does not change.
    fn arm_xref_targets(&self, hints: &[(u64, bool)]) -> std::collections::HashSet<u64> {
        let mut out: std::collections::HashSet<u64> = std::collections::HashSet::new();
        if self.anal_arch() != Some(r2arch::Arch::Arm) {
            return out;
        }
        let Some(bin) = &self.bin else {
            return out;
        };
        let start_thumb = self.bits() == 16;
        // Borrow the file instead of copying it: the old code did
        // `all.to_vec()` here, a whole-file copy (74 MiB on libUE4)
        // held live through the scan, which showed up directly in
        // peak RSS (round 19).
        let owned: Vec<u8>;
        let all: &[u8] = match self.io.as_slice() {
            Some(all) => all,
            None => match self.read_all() {
                Ok(v) => {
                    owned = v;
                    &owned
                }
                Err(_) => return out,
            },
        };
        // Only branches sourced below the first executable section
        // (`.text`) count for vtable truncation (see
        // `r2anal::arm_xref_targets`): real slot xrefs come from
        // the scan decoding the metadata region as code, and
        // in-code sources are misdecodes of our hint-divergent
        // scan that truncate vtables the reference never truncates.
        let code_start = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0)
            .map(|s| s.addr)
            .min()
            .unwrap_or(u64::MAX);
        for seg in bin.segments.iter().filter(|s| s.exec && s.vsize > 0) {
            let start = seg.offset as usize;
            if start >= all.len() {
                continue;
            }
            let seg_end = (seg.offset as usize + seg.vsize as usize).min(all.len());
            // Only branches sourced below the first executable
            // section (`.text`) are recorded (see
            // `r2anal::arm_xref_targets`), and the scan's state at
            // an address depends only on the hints and bytes at or
            // below it — so decoding past `code_start` cannot change
            // the recorded set. Clamp the scan there instead of
            // decoding the whole segment: on armeabi libgame the
            // segment is 3.7 MiB with `.text` at 0x6b728, on
            // libcocos 27.3 MiB with `.text` at 0xea1b40, so the
            // full-segment decode was the single biggest `aaa`
            // stage on arm32 (round 19 profile: 2.0 s of 5.3 s on
            // libgame, 9.7 s of 29.3 s on libcocos, under load).
            // The 16-byte overhang keeps the decode window of an
            // instruction straddling `code_start` (a 32-bit Thumb
            // branch starting at `code_start - 2` needs its 4
            // bytes) identical to the unclamped scan; addresses at
            // or past `code_start` never record, so the overhang
            // cannot add targets. `code_start == u64::MAX` means
            // no executable section exists, in which case nothing
            // is clamped (the old behavior, where every source
            // records).
            let end = if code_start == u64::MAX {
                seg_end
            } else if code_start <= seg.addr {
                start
            } else {
                (seg.offset as usize)
                    .saturating_add((code_start - seg.addr) as usize)
                    .saturating_add(16)
                    .min(seg_end)
            };
            if end <= start {
                continue;
            }
            out.extend(r2anal::arm_xref_targets(
                &all[start..end],
                seg.addr,
                hints,
                start_thumb,
                code_start,
            ));
        }
        out
    }

    fn name_vtables(
        &mut self,
        call_targets: &std::collections::HashSet<u64>,
        xrefs: &std::collections::HashSet<u64>,
    ) -> Vec<u64> {
        let pairs = self.vtable_name_pairs(xrefs);
        let pair_addrs: std::collections::HashSet<u64> =
            pairs.iter().map(|(addr, _)| *addr).collect();
        // A primary-vtable slot that points 8 bytes into a
        // `this`-adjustment thunk is the body the reference already
        // lists at the thunk's entry (see `is_thunk_body`), so the
        // pair is dropped before it can add or rename a function.
        // Call targets are exempt: a body code calls directly is a
        // function in its own right on both sides.
        let arm = self.anal_arch() == Some(r2arch::Arch::Arm);
        // Collect first: the filter reads `self` (thunk bytes) and
        // the loop below mutates it.
        let pairs: Vec<(u64, String)> = pairs
            .into_iter()
            .filter(|(addr, _)| {
                !(arm
                    && !call_targets.contains(addr)
                    && pair_addrs.contains(&addr.wrapping_sub(8))
                    && self.is_thunk_body(*addr))
            })
            .collect();
        // Addresses this pass ADDS as functions (the `method.*`
        // names): the reference's `af @@ method.*` analyzes each
        // of them after `avrr`, so the caller walks their calls —
        // the second expansion pass seeds from exactly this set
        // (round 62). Renames and call-target adds are already
        // walked by the first expansion.
        let mut added: Vec<u64> = Vec::new();
        for (addr, name) in pairs {
            if call_targets.contains(&addr) {
                if !self.functions.iter().any(|f| f.addr == addr) {
                    self.add_function(addr, None);
                }
                continue;
            }
            match self.functions.iter_mut().find(|f| f.addr == addr) {
                Some(f) if f.name.starts_with("fcn.") => f.name = name,
                Some(_) => {}
                None => {
                    self.add_function(addr, Some(name));
                    added.push(addr);
                }
            }
        }
        added
    }

    /// Seed functions reached only through a `.data.rel.ro`
    /// pointer slot: in a shared library the slot is zero in the
    /// file and the target lives in the RELATIVE relocation's
    /// addend, so neither the prologue scan (the start is not
    /// after a terminator and nothing calls it) nor the vtable
    /// name scan (which reads file bytes) sees it. The reference
    /// reaches these through `avrr` + `af @@ method.*`. Applying
    /// relocations to the whole vtable scan was measured and
    /// rejected (round 28: symdiff 3,418 -> 8,820 — our vtable
    /// heuristic accepts far more runs than the reference's RTTI
    /// recovery); the narrow form that matches is a slot target
    /// that itself opens with a strong prologue (`stp x29, x30`,
    /// `sub sp`, callee-saved `str` pre-index): 22/22 reference
    /// functions on arm64 libgame, 7 of 10 on arm64 libcocos.
    fn seed_reloc_prologue_functions(&mut self) {
        let Some(bin) = &self.bin else {
            return;
        };
        let slots: Vec<u64> = bin
            .reloc_slots
            .iter()
            .map(|(_, target)| *target)
            .filter(|target| target.is_multiple_of(4))
            .collect();
        for target in slots {
            if !self.is_code_addr(target)
                || self
                    .functions
                    .binary_search_by_key(&target, |f| f.addr)
                    .is_ok()
            {
                continue;
            }
            let Some(bytes) = self.bytes_at_vaddr(target, 4) else {
                continue;
            };
            if bytes.len() < 4 {
                continue;
            }
            let w = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let stp29 = (w & 0xffc0_7fff) == 0xa980_7bfd || (w & 0xffc0_03ff) == 0xa900_03fd;
            let sub_sp = (w & 0xff00_03ff) == 0xd100_03ff;
            let str_pre = (w & 0xffc0_0c00) == 0xf800_0c00
                && (w >> 5) & 0x1f == 31
                && (19..=28).contains(&(w & 0x1f));
            if stp29 || sub_sp || str_pre {
                self.add_function(target, None);
            }
        }
    }

    fn vtable_name_pairs(&self, xrefs: &std::collections::HashSet<u64>) -> Vec<(u64, String)> {
        let Some(bin) = &self.bin else {
            return Vec::new();
        };
        let ptr = if self.bits() == 64 { 8 } else { 4 };
        let exec: Vec<(u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0)
            .map(|s| (s.addr, s.addr + s.size))
            .collect();
        // The reference's `avrr` only looks for vtables in
        // read-only data sections (`.rodata`, `.rdata`,
        // `.data.rel.ro`, `.data.rel.ro.local`, `*__const`) —
        // never in writable `.data`, where runs of function
        // pointers (callback tables, init arrays) masquerade as
        // vtables and seed thousands of functions the reference
        // never lists.
        let wanted: Vec<&Section> = bin
            .sections
            .iter()
            .filter(|s| {
                s.size > 0
                    && (s.name == ".rodata"
                        || s.name == ".rdata"
                        || s.name == ".data.rel.ro"
                        || s.name == ".data.rel.ro.local"
                        || s.name.ends_with("__const"))
            })
            .collect();
        if let Some(all) = self.io.as_slice() {
            let refs: Vec<(u64, &[u8])> = wanted
                .iter()
                .filter_map(|s| {
                    let start = s.offset as usize;
                    if start > all.len() {
                        return None;
                    }
                    let end = (s.offset as usize + s.size as usize).min(all.len());
                    Some((s.addr, &all[start..end]))
                })
                .collect();
            r2anal::vtable_names(&refs, &refs, &exec, ptr, xrefs)
        } else {
            let owned: Vec<(u64, Vec<u8>)> = wanted
                .iter()
                .filter_map(|s| self.section_bytes(s.offset, s.size).map(|b| (s.addr, b)))
                .collect();
            let refs: Vec<(u64, &[u8])> = owned.iter().map(|(a, b)| (*a, b.as_slice())).collect();
            r2anal::vtable_names(&refs, &refs, &exec, ptr, xrefs)
        }
    }

    fn anal_arch(&self) -> Option<r2arch::Arch> {
        use r2arch::Arch;
        let bits = self.bits();
        Some(match self.arch().as_str() {
            "arm64" => Arch::Aarch64,
            // Analysis sweeps ARM32 in ARM mode: it finds more
            // functions on these files than the Thumb sweep, and the
            // Thumb sweep doubles the instruction count. Disassembly
            // still defaults to Thumb (see reload_bin).
            "arm" => Arch::Arm,
            "x86" => {
                if bits == 64 {
                    Arch::X86_64
                } else {
                    Arch::X86
                }
            }
            "mips" => {
                if bits == 64 {
                    Arch::Mips64
                } else {
                    Arch::Mips
                }
            }
            "ppc" => Arch::PowerPc,
            "ppc64" => Arch::PowerPc64,
            "riscv" => {
                if bits == 64 {
                    Arch::Riscv64
                } else {
                    Arch::Riscv32
                }
            }
            _ => return None,
        })
    }

    /// Session info as JSON.
    pub fn info_json(&self) -> serde_json::Value {
        let bin = self.bin.as_ref();
        json!({
            "file": self.path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "size": self.size(),
            "offset": self.offset,
            "arch": self.arch(),
            "bits": self.bits(),
            "format": bin.map(|b| b.format.to_string()),
            "entry": bin.map(|b| b.entry),
            "sections": bin.map(|b| b.sections.len()).unwrap_or(0),
            "symbols": bin.map(|b| b.symbols.len()).unwrap_or(0),
            "functions": self.functions.len(),
            "flags": self.flags.len(),
            "writable": self.writable,
        })
    }

    /// One-line text summary of the open file.
    pub fn info_text(&self) -> String {
        let mut lines = Vec::new();
        match &self.path {
            Some(p) => lines.push(format!("file  {}", p.display())),
            None => lines.push("file  -".into()),
        }
        lines.push(format!("size  {}", self.size()));
        lines.push(format!("offset 0x{:08x}", self.offset));
        if let Some(bin) = &self.bin {
            lines.push(format!("format {}", bin.format));
            lines.push(format!("arch  {} {}", bin.arch, bin.bits));
            lines.push(format!("entry 0x{:08x}", bin.entry));
            lines.push(format!("sections {}", bin.sections.len()));
            lines.push(format!("symbols {}", bin.symbols.len()));
        } else {
            lines.push(format!("arch  {} {}", self.arch(), self.bits()));
        }
        lines.push(format!("functions {}", self.functions.len()));
        lines.push(format!("flags {}", self.flags.len()));
        lines.join("\n")
    }
}

impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}

/// Split a capstone operand string on top-level commas: commas
/// inside brackets (AArch64 `stp x29, x30, [sp, #-16]!`) do not
/// split, so the lifter sees one operand per list entry.
fn split_operands(op_str: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for c in op_str.chars() {
        match c {
            '[' | '(' => {
                depth += 1;
                cur.push(c);
            }
            ']' | ')' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

/// Make a function name a valid C identifier for the pseudocode:
/// anything that is not ASCII alphanumeric or `_` becomes `_`, and
/// a leading digit gets a `_` prefix (`fcn.00000000` ->
/// `fcn_00000000`).
fn sanitize_fn_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        return "fcn".to_string();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

/// Direct branch target of an instruction, if it has one: x86
/// `jmp`/`jcc` and AArch64 `b`/`b.cc` take it as operand 0,
/// `cbz`/`cbnz` as operand 1, `tbz`/`tbnz` as operand 2. Calls
/// (`call`/`bl`) are not branches and return `None`.
fn is_branch_mnemonic(mnemonic: &str) -> bool {
    // Every x86 `j*` mnemonic is a jump; AArch64 uses `b`, `b.cc`,
    // `cbz`/`cbnz`, `tbz`/`tbnz` (`bl` is a call, not a branch).
    mnemonic.starts_with('j')
        || mnemonic == "b"
        || mnemonic.starts_with("b.")
        || matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz")
}

fn branch_target(mnemonic: &str, op_str: &str) -> Option<u64> {
    let ops = split_operands(op_str);
    let idx = match mnemonic {
        "cbz" | "cbnz" => 1,
        "tbz" | "tbnz" => 2,
        _ => 0,
    };
    let target = ops.get(idx)?;
    let target = target.trim();
    if let Some(hex) = target
        .strip_prefix("0x")
        .or_else(|| target.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        target.parse().ok()
    }
}

pub fn hexdump_str(data: &[u8], base: u64) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        let addr = base + (row * 16) as u64;
        out.push_str(&format!("0x{addr:08x}  "));
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            out.push(if r2util::string::is_printable_byte(b) {
                b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Core {
        Core::open_bytes(
            b"hello world, this is a test binary\x00".to_vec(),
            "test.bin",
        )
    }

    #[test]
    fn read_at_translates_vaddr_through_sections() {
        // Round 15: with a binary loaded, an address inside a
        // section reads the section's file bytes (the reference's
        // IO maps); outside every section it stays a raw offset.
        let mut c = sample();
        c.bin = Some(BinInfo {
            sections: vec![Section {
                name: ".text".to_string(),
                addr: 0x1000,
                offset: 6,
                size: 5,
                vsize: 5,
                exec: true,
                is_segment: false,
                is_data: false,
            }],
            ..Default::default()
        });
        assert_eq!(c.read_at(0x1000, 5).unwrap(), b"world");
        assert_eq!(c.read_at(6, 5).unwrap(), b"world");
    }

    #[test]
    fn read_at_skips_unmapped_addr_zero_sections() {
        // Round 15 regression: non-alloc sections (.comment,
        // .ARM.attributes, .shstrtab) carry sh_addr 0 with a nonzero
        // file offset. vaddr 0 must read the file's first bytes (the
        // ELF header), not the .comment bytes — the reference's IO
        // maps never map those sections. `pd 10 @ entry` (entry 0)
        // disassembled ".GCC: (GNU)..." as Thumb on every armeabi
        // fixture until this filter landed.
        let mut c = sample();
        c.bin = Some(BinInfo {
            sections: vec![
                Section {
                    name: ".text".to_string(),
                    addr: 0x1000,
                    offset: 6,
                    size: 5,
                    vsize: 5,
                    exec: true,
                    is_segment: false,
                    is_data: false,
                },
                Section {
                    name: ".comment".to_string(),
                    addr: 0,
                    offset: 20,
                    size: 10,
                    vsize: 10,
                    exec: false,
                    is_segment: false,
                    is_data: false,
                },
            ],
            ..Default::default()
        });
        assert_eq!(c.read_at(0, 5).unwrap(), b"hello");
        assert_eq!(c.read_at(0x1000, 5).unwrap(), b"world");
    }

    #[test]
    fn seek_and_read() {
        let mut c = sample();
        assert_eq!(c.size(), 35);
        c.seek(6).unwrap();
        assert_eq!(c.offset, 6);
        assert_eq!(c.read_block().unwrap(), b"world, this is a test binary\x00");
        c.seek_relative(-6).unwrap();
        assert_eq!(c.offset, 0);
        assert!(c.seek_relative(-1).is_err());
    }

    #[test]
    fn hexdump_format() {
        let c = sample();
        let dump = c.hexdump(0, 16).unwrap();
        assert!(dump.starts_with("0x00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 2c 20 74 68 69"));
        assert!(dump.contains("|hello world, thi|"));
    }

    #[test]
    fn strings_and_search() {
        let c = sample();
        let strs = c.strings(4).unwrap();
        assert_eq!(strs.len(), 1);
        assert_eq!(strs[0].1, "hello world, this is a test binary");
        assert_eq!(c.search_bytes(b"world").unwrap(), vec![6]);
        assert!(c.search_bytes(b"nope").unwrap().is_empty());
    }

    #[test]
    fn search_maxhits_zero_is_unlimited() {
        // The reference `search.maxhits` defaults to 0, meaning "no
        // limit"; 0 must return every hit, and a positive value caps
        // the count.
        let mut c = sample();
        assert_eq!(c.config.get_int("search.maxhits"), Some(0));
        assert_eq!(c.search_bytes(b"l").unwrap().len(), 3);
        c.config.set_int("search.maxhits", 2);
        assert_eq!(c.search_bytes(b"l").unwrap().len(), 2);
        c.config.set_int("search.maxhits", 1);
        assert_eq!(c.search_bytes(b"l").unwrap(), vec![2]);
    }

    #[test]
    fn search_finds_matches_across_chunk_boundary() {
        // Search reads in 1 MiB chunks; a match straddling the boundary
        // must still be found, exactly once.
        let mut data = vec![0u8; (1 << 20) + 64];
        let pat = b"needle";
        data[(1 << 20) - 3..(1 << 20) + 3].copy_from_slice(pat);
        data[100..106].copy_from_slice(pat);
        data[(1 << 20) + 58..(1 << 20) + 64].copy_from_slice(pat);
        let c = Core::open_bytes(data, "big.bin");
        assert_eq!(
            c.search_bytes(pat).unwrap(),
            vec![100, (1 << 20) - 3, (1 << 20) + 58]
        );
    }

    #[test]
    fn add_functions_sorted_keeps_existing_on_duplicate() {
        // Seeding stubs the sweep already found must not drop
        // either copy: a duplicate address keeps the existing
        // entry and drops the seed.
        let mut c = sample();
        c.add_function(0x1000, Some("fcn.001000".into()));
        c.add_function(0x2000, Some("fcn.002000".into()));
        c.add_functions_sorted(vec![
            Function {
                name: "fcn.002000".into(),
                addr: 0x2000,
                size: 12,
                extents: Vec::new(),
            },
            Function {
                name: "fcn.003000".into(),
                addr: 0x3000,
                size: 12,
                extents: Vec::new(),
            },
        ]);
        let addrs: Vec<u64> = c.functions.iter().map(|f| f.addr).collect();
        assert_eq!(addrs, vec![0x1000, 0x2000, 0x3000]);
        assert_eq!(c.functions[1].name, "fcn.002000");
    }

    #[test]
    fn analyze_finds_entry_and_prologue() {
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5]);
        data[16..20].copy_from_slice(&[0x55, 0x48, 0x8b, 0xec]);
        let mut c = Core::open_bytes(data, "x.bin");
        c.analyze_all();
        assert_eq!(c.functions.len(), 2);
        assert_eq!(c.functions[0].addr, 0);
        assert_eq!(c.functions[1].addr, 16);
    }

    fn plt_core(
        arch: &str,
        code: [u8; 8],
        stubs: Vec<(u64, String)>,
        head: u64,
        entry: u64,
    ) -> Core {
        let mut c = Core::open_bytes(code.to_vec(), "plt.bin");
        // Mirror reload_bin: the analysis arch comes from the config,
        // not from the bin metadata.
        c.config.set_str("asm.arch", arch);
        c.bin = Some(BinInfo {
            format: crate::bin::FileFormat::Elf,
            arch: arch.into(),
            bits: 64,
            endian: "little".into(),
            os: "linux".into(),
            entry: 0,
            sections: vec![Section {
                name: ".text".into(),
                addr: 0x1000,
                offset: 0,
                size: 8,
                vsize: 8,
                exec: true,
                is_segment: false,
                is_data: false,
            }],
            symbols: vec![],
            thumb: false,
            raw_imports: vec![],
            entries: vec![],
            segments: vec![],
            plt: Some(crate::bin::PltLayout {
                start: 0x2000,
                head,
                entry,
                stubs,
            }),
            reloc_slots: vec![],
        });
        c
    }

    #[test]
    fn analyze_seeds_called_plt_stubs_arm64() {
        // .text at 0x1000: `bl 0x2020` (a PLT stub) then `ret`.
        let mut code = [0u8; 8];
        code[0..4].copy_from_slice(&0x94000408u32.to_le_bytes());
        code[4..8].copy_from_slice(&0xD65F03C0u32.to_le_bytes());
        let mut c = plt_core(
            "arm64",
            code,
            vec![(0x2020, "memcpy".into()), (0x2030, "puts".into())],
            32,
            16,
        );
        c.analyze_all();
        // The resolver is seeded (as the section header) and the called
        // stub, with the reference's name and the stub size. The uncalled
        // stub is not seeded: the reference does not list it either.
        assert!(
            c.functions
                .iter()
                .any(|f| f.addr == 0x2000 && f.name == "section..plt")
        );
        let stub = c
            .functions
            .iter()
            .find(|f| f.addr == 0x2020)
            .expect("called plt stub");
        assert_eq!(stub.name, "sym.plt.memcpy");
        assert_eq!(stub.size, 16);
        assert!(!c.functions.iter().any(|f| f.addr == 0x2030));
    }

    #[test]
    fn analyze_seeds_called_plt_stubs_arm32() {
        // .text at 0x1000: `bl 0x2020` (a PLT stub) then `bx lr`.
        let mut code = [0u8; 8];
        code[0..4].copy_from_slice(&0xEB000406u32.to_le_bytes());
        code[4..8].copy_from_slice(&0xE12FFF1Eu32.to_le_bytes());
        let mut c = plt_core(
            "arm",
            code,
            vec![(0x2014, "memcpy".into()), (0x2020, "puts".into())],
            20,
            12,
        );
        c.analyze_all();
        assert!(
            c.functions
                .iter()
                .any(|f| f.addr == 0x2000 && f.name == "fcn.00002000")
        );
        let stub = c
            .functions
            .iter()
            .find(|f| f.addr == 0x2020)
            .expect("called plt stub");
        assert_eq!(stub.name, "fcn.00002020");
        assert_eq!(stub.size, 12);
        assert!(!c.functions.iter().any(|f| f.addr == 0x2014));
    }

    fn arm_core(code: Vec<u8>, symbols: Vec<(u64, &str)>) -> Core {
        let size = code.len() as u64;
        let mut c = Core::open_bytes(code, "arm.bin");
        c.config.set_str("asm.arch", "arm");
        c.bin = Some(BinInfo {
            format: crate::bin::FileFormat::Elf,
            arch: "arm".into(),
            bits: 32,
            endian: "little".into(),
            os: "linux".into(),
            entry: 0,
            sections: vec![Section {
                name: ".text".into(),
                addr: 0x1000,
                offset: 0,
                size,
                vsize: size,
                exec: true,
                is_segment: false,
                is_data: false,
            }],
            symbols: symbols
                .into_iter()
                .map(|(addr, name)| crate::bin::Symbol {
                    // As in `map_symbols`: the address is the low
                    // bit cleared, the mode rides in `thumb`.
                    name: name.into(),
                    addr: addr & !1,
                    size: 0,
                    kind: SymbolKind::Func,
                    bind: SymbolBind::Global,
                    imported: false,
                    thumb: addr & 1 != 0,
                })
                .collect(),
            thumb: true,
            raw_imports: vec![],
            entries: vec![],
            segments: vec![],
            plt: None,
            reloc_slots: vec![],
        });
        c
    }

    #[test]
    fn analyze_entry_falls_back_to_text_start() {
        // ELF shared library with entry 0: the reference's
        // `get_entry_offset` falls back to `.text`, and `aaa`
        // analyzes it as `entry0`.
        let mut c = arm_core(vec![0x1e, 0xff, 0x2f, 0xe1], vec![]);
        c.analyze_all();
        assert!(
            c.functions
                .iter()
                .any(|f| f.addr == 0x1000 && f.name == "entry0")
        );
    }

    #[test]
    fn analyze_expands_thumb_function_missed_by_sweep() {
        // ARM at 0x1000: nop; `blx 0x100a`; `bx lr`. Thumb function
        // at 0x100a (no symbol): `bl 0x1020`; `bx lr`. The linear
        // sweep steps by 4 in ARM mode, so it never lands on 0x100a;
        // at 0x100c it decodes the second half of the Thumb `bl` as
        // ARM and the 0x1020 call is missed. The `blx` seed carries
        // the mode switch, so expansion re-decodes from 0x100a in
        // Thumb mode and recovers it.
        let mut code = vec![0u8; 0x24];
        code[0..4].copy_from_slice(&[0x00, 0x00, 0xa0, 0xe1]); // 0x1000 mov r0, r0
        code[4..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xfb]); // 0x1004 blx 0x100a
        code[8..12].copy_from_slice(&[0x1e, 0xff, 0x2f, 0xe1]); // 0x1008 bx lr
        code[0xa..0xe].copy_from_slice(&[0x00, 0xf0, 0x09, 0xf8]); // 0x100a bl 0x1020
        code[0xe..0x10].copy_from_slice(&[0x70, 0x47]); // 0x100e bx lr
        code[0x20..0x22].copy_from_slice(&[0x70, 0x47]); // 0x1020 bx lr
        let mut c = arm_core(code, vec![]);
        c.analyze_all();
        assert!(
            c.functions.iter().any(|f| f.addr == 0x100a),
            "sweep target 0x100a missing: {:?}",
            c.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
        );
        assert!(
            c.functions.iter().any(|f| f.addr == 0x1020),
            "expanded call target 0x1020 missing: {:?}",
            c.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
        );
    }

    #[test]
    fn analyze_drops_calls_from_broken_walk() {
        // Round 64: a broken walk's calls are NOT followed, even
        // though the reference's `r_core_af` anal_calls loop
        // follows a broken function's refs. Dropping the gate
        // was re-measured this round: it recovers 12 only-ref
        // on armeabi libcocos (incl. the 0x112bb58 jump-alias
        // stub, whose caller walk 0x112cf08 the reference's
        // `af` follows despite ending ERROR) but adds 3,893
        // unnamed `fcn.*` only-ours there — symdiff 2,592 ->
        // 6,470. Our fixed-mode walk decodes garbage out of a
        // broken walk where the reference's hint-guided walk
        // stays in sync. Same shape as
        // `analyze_expands_thumb_function_missed_by_sweep`, but
        // the Thumb function at 0x100a ends in a self-loop
        // (`b 0x100e` at 0x100e), so its walk is broken and the
        // `bl 0x1020` must NOT be followed.
        let mut code = vec![0u8; 0x24];
        code[0..4].copy_from_slice(&[0x00, 0x00, 0xa0, 0xe1]); // 0x1000 mov r0, r0
        code[4..8].copy_from_slice(&[0xff, 0xff, 0xff, 0xfb]); // 0x1004 blx 0x100a
        code[8..12].copy_from_slice(&[0x1e, 0xff, 0x2f, 0xe1]); // 0x1008 bx lr
        code[0xa..0xe].copy_from_slice(&[0x00, 0xf0, 0x09, 0xf8]); // 0x100a bl 0x1020
        code[0xe..0x10].copy_from_slice(&[0xfe, 0xe7]); // 0x100e b 0x100e (self-loop)
        code[0x20..0x22].copy_from_slice(&[0x70, 0x47]); // 0x1020 bx lr
        let mut c = arm_core(code, vec![]);
        c.analyze_all();
        assert!(
            !c.functions.iter().any(|f| f.addr == 0x1020),
            "call target of broken walk 0x100a must be dropped: {:?}",
            c.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
        );
    }

    #[test]
    fn analyze_keeps_symbol_after_fallthrough_stub() {
        // libgcc `__subdf3` on armeabi libgame (0x310e70) is one
        // `eor` that flips a sign bit and falls through into
        // `__adddf3` (0x310e74, `push {r4, r5, lr}`): the reference
        // lists both, so the shadowed-start merge must not drop the
        // symbol-named second start.
        let mut code = vec![0u8; 0x10];
        code[0..4].copy_from_slice(&[0x02, 0x31, 0x23, 0xe2]); // 0x1000 eor r3, r3, #0x80000000
        code[4..8].copy_from_slice(&[0x30, 0x40, 0x2d, 0xe9]); // 0x1004 push {r4, r5, lr}
        code[8..12].copy_from_slice(&[0x1e, 0xff, 0x2f, 0xe1]); // 0x1008 bx lr
        let mut c = arm_core(code, vec![(0x1000, "__subdf3"), (0x1004, "__adddf3")]);
        c.analyze_all();
        assert!(
            c.functions.iter().any(|f| f.addr == 0x1000),
            "stub 0x1000 missing: {:?}",
            c.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
        );
        assert!(
            c.functions.iter().any(|f| f.addr == 0x1004),
            "symbol 0x1004 dropped by shadowed-start merge: {:?}",
            c.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
        );
    }

    #[test]
    fn analyze_drops_thunk_body_vtable_slots() {
        // Armeabi libgame: the AchievementMenu primary vtable points
        // at 0x71598 (8 bytes into the `sub r0, r0, #0x114; b`
        // thunk at 0x71590, reached via its secondary vtable), and
        // the reference lists only the thunk. The body at 0x711fc
        // is just `bx lr`, so the guard keeps it — the reference
        // lists that stub on its own.
        let mut c = Core::open("../../tests/fixtures/armeabi-v7a/libgame.so", false).unwrap();
        c.analyze_all();
        let addrs: Vec<u64> = c.functions.iter().map(|f| f.addr).collect();
        assert!(
            !addrs.contains(&0x71598),
            "thunk body 0x71598 should be dropped"
        );
        assert!(
            !addrs.contains(&0x717b0),
            "thunk body 0x717b0 should be dropped"
        );
        assert!(
            addrs.contains(&0x71590),
            "thunk entry 0x71590 missing: {:?}",
            addrs
                .iter()
                .filter(|a| **a >= 0x71580 && **a < 0x715b0)
                .collect::<Vec<_>>()
        );
        assert!(
            addrs.contains(&0x711fc),
            "bx-lr body 0x711fc should be kept"
        );
    }

    #[test]
    fn icod_follow_recovers_init_array_targets_not_brokenrefs() {
        // Round 21: the ICOD follow creates functions for pool
        // values loaded by clean referrers, but never for 0x76970.
        // The reference follows `r_anal_analyze_fcn_refs` only
        // after a function analysis completes, and on the error
        // path only when `anal.brokenrefs` is set (default false).
        // `af @0x30b200` fails (back-edge revisit, `anal.recont`
        // false), so its refs — including the valid `pop` at
        // 0x76970 — are never followed. The 36 addresses below are
        // the targets the gated follow recovers on armeabi libgame
        // (round-19 set of 44 minus the 8 whose referrers are
        // clean in the reference only because a later non-inherit
        // exit overwrites the mid-walk failure — see
        // docs/round21/analysis.md).
        let mut c = Core::open("../../tests/fixtures/armeabi-v7a/libgame.so", false).unwrap();
        c.analyze_all();
        let addrs: std::collections::HashSet<u64> = c.functions.iter().map(|f| f.addr).collect();
        let recovered = [
            0xaf418, 0x16b708, 0x16d488, 0x16f60c, 0x16f628, 0x1740e4, 0x1741d0, 0x189cbc,
            0x19c5f0, 0x1b41bc, 0x1b62e0, 0x1d6dfc, 0x1daa9c, 0x1e3860, 0x1e3ca4, 0x1ee070,
            0x1f6e64, 0x205674, 0x20dbf0, 0x216504, 0x2180ac, 0x2182e0, 0x2208f0, 0x2238a0,
            0x22d674, 0x234530, 0x237a8c, 0x261d24, 0x2669c8, 0x266a50, 0x269910, 0x29fc8c,
            0x2b8b84, 0x2cea44, 0x2f5bf8, 0x2fb2f4,
        ];
        for target in recovered {
            assert!(
                addrs.contains(&target),
                "ICOD target {target:#x} missing after analyze_all"
            );
        }
        assert!(
            !addrs.contains(&0x76970),
            "0x76970 must stay absent: its referrer 0x30b200 fails analysis"
        );
    }

    #[test]
    fn hash_and_info() {
        let c = sample();
        assert_eq!(
            c.hash_at("md5", 0, 5).unwrap(),
            "5d41402abc4b2a76b9719d911017c592"
        );
        let info = c.info_json();
        assert_eq!(info["size"], 35);
        assert_eq!(info["arch"], "x86");
    }

    /// Synthetic regression test for the mode-aware PLT call scan
    /// (round 15): a hand-built ARM + Thumb buffer. The ARM region
    /// holds a real `bl` to stub 0x2000. The Thumb region (hinted
    /// Thumb) holds the byte pattern of an ARM `bl` to stub 0x4000 —
    /// a false positive the old mode-unaware scan would report — and
    /// a real Thumb `bl` to stub 0x3000. With the hint, the scan must
    /// find 0x2000 and 0x3000 but NOT 0x4000; with all-ARM hints it
    /// finds the false 0x4000 and misses the real Thumb call 0x3000.
    #[test]
    fn plt_scan_mode_aware_synthetic() {
        let base = 0x1000u64;
        // 0x1000: ARM bl -> 0x2000 (imm=(0x2000-0x1000-8)/4=0x3fe)
        // 0x1004..0x100c: mov r0, r0
        // 0x1010: bytes of ARM bl -> 0x4000 (imm=(0x4000-0x1010-8)/4=0xbfa)
        // 0x1014: Thumb bl -> 0x3000 (hw0 0xf001, hw1 0xfff4)
        // 0x1018..0x101e: bx lr
        let data: [u8; 0x20] = [
            0xfe, 0x03, 0x00, 0xeb, 0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1, 0x00, 0x00,
            0xa0, 0xe1, 0xfa, 0x0b, 0x00, 0xeb, 0x01, 0xf0, 0xf4, 0xff, 0x70, 0x47, 0x70, 0x47,
            0x70, 0x47, 0x70, 0x47,
        ];
        let stubs: std::collections::HashSet<u64> =
            [0x2000u64, 0x3000, 0x4000].into_iter().collect();
        let hints = [(0x1010u64, true)];
        let mut found = std::collections::HashSet::new();
        Core::scan_calls_mode_aware(&data, base, &hints, &stubs, &mut found);
        assert!(found.contains(&0x2000), "real ARM bl missed: {found:?}");
        assert!(found.contains(&0x3000), "real Thumb bl missed: {found:?}");
        assert!(
            !found.contains(&0x4000),
            "false ARM bl in Thumb region reported: {found:?}"
        );
        // No hints at all: the old behaviour — false positive present,
        // real Thumb call missed.
        let mut found_arm = std::collections::HashSet::new();
        Core::scan_calls_mode_aware(&data, base, &[], &stubs, &mut found_arm);
        assert!(found_arm.contains(&0x2000));
        assert!(
            found_arm.contains(&0x4000),
            "all-ARM should find false bl: {found_arm:?}"
        );
        assert!(
            !found_arm.contains(&0x3000),
            "all-ARM should miss Thumb bl: {found_arm:?}"
        );
    }

    #[test]
    fn arm_hints_see_thumb_symbols_on_libgame() {
        // Regression test: `map_symbols` used to clear the Thumb
        // bit before `arm_hints` ever saw it, so the sweep decoded
        // every stripped Thumb function as ARM. The fixture has
        // 1,610 Thumb FUNC symbols in `.dynsym`; the hints must
        // carry them.
        let c = Core::open("../../tests/fixtures/armeabi-v7a/libgame.so", false).unwrap();
        let bin = c.bin.as_ref().unwrap();
        let hints = Core::arm_hints(bin);
        assert!(hints.iter().any(|(_, t)| *t), "no Thumb hints");
        assert!(hints.iter().filter(|(_, t)| *t).count() > 1000);
    }

    #[test]
    fn arm_hints_match_reference_init_map() {
        // Round 16: the symbol-derived hint map must match the
        // reference's fresh-open `ah` dump (the map its thumb scan
        // starts from): 3,056 hints on libgame (1,602 Thumb),
        // 69,415 on libcocos (2,373 Thumb). Counts are the pin:
        // a derivation gap (a missing symbol kind, a wrong
        // oddness rule) shifts them.
        for (path, total, thumb) in [
            ("../../tests/fixtures/armeabi-v7a/libgame.so", 3056, 1602),
            (
                "../../tests/fixtures/armeabi-v7a/libcocos2dcpp.so",
                69415,
                2373,
            ),
        ] {
            let c = Core::open(path, false).unwrap();
            let bin = c.bin.as_ref().unwrap();
            let hints = Core::arm_hints(bin);
            assert_eq!(hints.len(), total, "{path}: hint count");
            assert_eq!(
                hints.iter().filter(|(_, t)| *t).count(),
                thumb,
                "{path}: Thumb hint count"
            );
        }
    }

    #[test]
    fn thumb_scan_matches_reference_on_fixtures() {
        // Round 16: the thumb scan must reproduce the reference's
        // `a:thumb` output exactly on both armeabi fixtures —
        // libgame 2,704 writes (219 new hints), libcocos 1,142
        // writes (1,138 new hints) — starting from our
        // symbol-derived hint map, in the reference's region order
        // (executable sections, then executable LOAD segments).
        for (path, start_thumb, writes, new_hints) in [
            (
                "../../tests/fixtures/armeabi-v7a/libgame.so",
                true,
                2704,
                219,
            ),
            (
                "../../tests/fixtures/armeabi-v7a/libcocos2dcpp.so",
                false,
                1142,
                1138,
            ),
        ] {
            let c = Core::open(path, false).unwrap();
            let bin = c.bin.as_ref().unwrap();
            assert_eq!(c.bits() == 16, start_thumb, "{path}: start bits");
            let init = Core::arm_hints(bin);
            let regions: Vec<(u64, u64, u64)> = bin
                .sections
                .iter()
                .filter(|s| s.exec && s.vsize > 0)
                .map(|s| (s.addr, s.offset, s.vsize))
                .chain(
                    bin.segments
                        .iter()
                        .filter(|s| s.exec && s.vsize > 0)
                        .map(|s| (s.addr, s.offset, s.vsize)),
                )
                .collect();
            let bytes = std::fs::read(path).unwrap();
            let scan = r2anal::thumb_scan_hints(&bytes, &regions, &init, start_thumb, false);
            assert_eq!(scan.writes, writes, "{path}: writes");
            let init_map: std::collections::HashMap<u64, bool> = init.into_iter().collect();
            let new = scan
                .hints
                .iter()
                .filter(|(a, b)| init_map.get(a) != Some(b))
                .count();
            assert_eq!(new, new_hints, "{path}: new hints");
        }
    }

    #[test]
    fn charset_print_and_encode_match_reference() {
        // Reference `r2` test vectors from `test/db/cmd/charset`
        // (verified against the live reference 6.2.7 binary).
        let mut c = Core::open_bytes(
            vec![
                0xc8, 0x96, 0x93, 0x81, 0x40, 0x94, 0xa4, 0x95, 0x84, 0x96, 0x15,
            ],
            "t.bin",
        );
        c.config.set("cfg.charset", "ebcdic37").unwrap();
        // `ps` on `c89693814094a495849615` prints `Hola mundo`
        // plus the newline the last byte decodes to.
        assert_eq!(c.print_string_at(0, 256, false).unwrap(), "Hola mundo\n");
        assert_eq!(
            c.encode_string("Hola mundo"),
            vec![0xc8, 0x96, 0x93, 0x81, 0x40, 0x94, 0xa4, 0x95, 0x84, 0x96]
        );

        let mut c = Core::open_bytes(
            vec![0x41, 0x41, 0x41, 0x00, 0x41, 0x41, 0x41, 0x01],
            "t.bin",
        );
        c.config.set("cfg.charset", "iso8859_1").unwrap();
        // `ps 16` on `4141410041414101` prints the table text.
        assert_eq!(c.print_string_at(0, 16, true).unwrap(), "AAA[nul]AAA[stx]");

        let mut c = Core::open_bytes(vec![0x41, 0x42, 0x43, 0x01], "t.bin");
        c.config.set("cfg.charset", "ascii").unwrap();
        assert_eq!(c.print_string_at(0, 256, false).unwrap(), "ABC");

        let mut c = Core::open_bytes(b"e8329bfd06".to_vec(), "t.bin");
        c.config.set("cfg.charset", "seven").unwrap();
        assert_eq!(c.print_string_at(0, 256, false).unwrap(), "hello");
        // `ps 10` renders the decoded buffer exactly; our
        // zero-padding is the deterministic form of the reference's
        // out-of-bounds read past a short decoded buffer.
        assert_eq!(
            c.print_string_at(0, 10, true).unwrap(),
            "hello\\x00\\x00\\x00\\x00\\x00"
        );
        assert_eq!(c.encode_string("hello"), b"e8329bfd06".to_vec());

        let mut c = Core::open_bytes(b"radare".to_vec(), "t.bin");
        c.config.set("cfg.charset", "katakana").unwrap();
        // `ps` escapes multi-byte UTF-8 byte by byte.
        assert_eq!(
            c.print_string_at(0, 256, false).unwrap(),
            "\\xe3\\x83\\xa9\\xe3\\x83\\x80\\xe3\\x83\\xac"
        );

        let mut c = Core::open_bytes(vec![0; 16], "t.bin");
        c.config.set("cfg.charset", "pokered").unwrap();
        assert_eq!(c.encode_string("A<LINE>B"), vec![0x80, 0x4f, 0x81]);
        assert_eq!(c.encode_string("<RIVAL>"), vec![0x53]);

        // With no charset set, `ps` falls back to the plain
        // printable-string reader.
        let c = Core::open_bytes(b"hello\0world".to_vec(), "t.bin");
        assert_eq!(c.print_string_at(0, 256, false).unwrap(), "hello");
        assert_eq!(c.encode_string("hello"), b"hello".to_vec());

        // `punycode` has no charset decoder (its reference `ps`
        // is broken), so it falls back to plain printing too.
        let mut c = Core::open_bytes(b"hello\0world".to_vec(), "t.bin");
        c.config.set("cfg.charset", "punycode").unwrap();
        assert_eq!(c.print_string_at(0, 256, false).unwrap(), "hello");
    }

    #[test]
    fn vtable_truncation_libgame_cuts_nothing() {
        // Round 18 regression: the xref set feeding vtable
        // truncation is restricted to branches sourced below
        // `.text` (`arm_xref_targets` `code_start`), so the
        // phantom in-`.text` xrefs no longer truncate any
        // `method.*` on armeabi libgame (they used to cut 49,
        // including 18 true methods the reference lists).
        let c = Core::open("../../tests/fixtures/armeabi-v7a/libgame.so", false).unwrap();
        let bin = c.bin.as_ref().unwrap();
        let sections: Vec<(u64, u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0 && !s.name.starts_with(".plt"))
            .map(|s| (s.offset, s.size, s.addr))
            .collect();
        let aa_hints = c.arm_aa_hints(bin, &sections);
        let hints = c.arm_mode_hints(bin, &aa_hints);
        let xrefs = c.arm_xref_targets(&hints);
        let with = c.vtable_name_pairs(&xrefs);
        let without = c.vtable_name_pairs(&std::collections::HashSet::new());
        let with_addrs: std::collections::HashSet<u64> = with.iter().map(|(a, _)| *a).collect();
        let cut = without
            .into_iter()
            .filter(|(a, _)| !with_addrs.contains(a))
            .count();
        assert_eq!(with.len(), 4781);
        assert_eq!(cut, 0);
    }

    // Round 23 (`pdg`): decompile the function at an address through
    // the `r2ghidra` lifter. The fixtures are the same hand-built
    // bytes as `target/r23-pdg/` (add2: `mov rax, rdi; add rax,
    // rsi; ret`; pick: `cmp edi, 0; jle; mov eax, 1; jmp; mov eax,
    // 2; ret`).

    #[test]
    fn pdg_add2_x86() {
        let mut c = Core::open_bytes(vec![0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3], "add2.bin");
        c.add_function(0, None);
        let d = c.decompile_function(0).unwrap();
        assert_eq!(d.name, "fcn_00000000");
        assert!(
            d.pseudocode
                .contains("int64_t fcn_00000000(int64_t a, int64_t b)"),
            "{}",
            d.pseudocode
        );
        assert!(d.pseudocode.contains("return a + b;"), "{}", d.pseudocode);
    }

    #[test]
    fn pdg_pick_x86_if_else_returns_after_the_if() {
        let mut c = Core::open_bytes(
            vec![
                0x83, 0xff, 0x00, 0x7e, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x02,
                0x00, 0x00, 0x00, 0xc3,
            ],
            "pick.bin",
        );
        c.add_function(0, None);
        let d = c.decompile_function(0).unwrap();
        assert_eq!(
            d.pseudocode,
            "int64_t fcn_00000000(int64_t a) {\n    int64_t result;\n\n    if (a <= 0) {\n        result = 2;\n    } else {\n        result = 1;\n    }\n    return result;\n}\n",
            "{}",
            d.pseudocode
        );
    }

    #[test]
    fn pdg_sized_function_uses_its_size() {
        let mut c = Core::open_bytes(vec![0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3], "add2.bin");
        c.add_function_with_size(0, Some("add2".into()), 7);
        let d = c.decompile_function(0).unwrap();
        assert!(d.pseudocode.contains("return a + b;"), "{}", d.pseudocode);
    }

    #[test]
    fn pdg_add2_aarch64() {
        let mut c = Core::open_bytes(
            vec![0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6],
            "add2.bin",
        );
        c.config.set_str("asm.arch", "arm64");
        c.add_function(0, None);
        let d = c.decompile_function(0).unwrap();
        assert!(d.pseudocode.contains("return a + b;"), "{}", d.pseudocode);
    }

    #[test]
    fn pdg_no_function_errors() {
        let c = Core::open_bytes(vec![0x48, 0x89, 0xf8, 0xc3], "add2.bin");
        assert!(c.decompile_function(0).is_err());
    }

    #[test]
    fn pdg_unsupported_arch_errors() {
        let mut c = Core::open_bytes(
            vec![0x00, 0x00, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1],
            "a.bin",
        );
        c.config.set_str("asm.arch", "arm");
        c.add_function(0, None);
        assert!(c.decompile_function(0).is_err());
    }

    #[test]
    fn split_operands_keeps_bracket_commas() {
        assert_eq!(
            split_operands("x29, x30, [sp, #-16]!"),
            vec!["x29", "x30", "[sp, #-16]!"]
        );
        assert_eq!(split_operands("rax, rdi"), vec!["rax", "rdi"]);
        assert_eq!(split_operands(""), Vec::<String>::new());
    }

    #[test]
    fn sanitize_fn_name_makes_c_identifiers() {
        assert_eq!(sanitize_fn_name("fcn.00000000"), "fcn_00000000");
        assert_eq!(
            sanitize_fn_name("method.Foo::bar<int>"),
            "method_Foo__bar_int_"
        );
        assert_eq!(sanitize_fn_name("9lives"), "_9lives");
        assert_eq!(sanitize_fn_name(""), "fcn");
    }

    #[test]
    fn arm_aa_hints_and_symonly_sweep_match_reference() {
        // Round 63: the linear sweep with symbol-only hints finds
        // the calls the reference's `aac`-only run finds (0x117380c,
        // 0x1177a94, 0x112bb58, 0x111f7d8 on armeabi libcocos), and
        // the aa-hints walks seed from the `.init_array` /
        // `.fini_array` entries too, as in the reference's `cmd_aa`
        // (their walks un-strand the sweep: differential 3367 ->
        // 2592, all on armeabi libcocos).
        // On this fixture the aa-hints are all ARM: there are no
        // `$t` mapping symbols, no Thumb FUNC symbols, and zero
        // `blx #imm` in `.text` (linear decode: 285,513 `bl`, 0
        // `blx`), so the reference's own Thumb hints here come
        // from the thumb scan, not from `aa`.
        let c = Core::open("../../tests/fixtures/armeabi-v7a/libcocos2dcpp.so", false).unwrap();
        let bin = c.bin.as_ref().unwrap();
        let sections: Vec<(u64, u64, u64)> = bin
            .sections
            .iter()
            .filter(|s| s.exec && s.size > 0 && !s.name.starts_with(".plt"))
            .map(|s| (s.offset, s.size, s.addr))
            .collect();
        let aa = c.arm_aa_hints(bin, &sections);
        // 129,627 measured: 128,281 symbol-only plus 1,346 from
        // the `.init_array` / `.fini_array` entry walks.
        assert!(
            (129_000..=130_500).contains(&aa.len()),
            "aa-hints total: {}",
            aa.len()
        );
        assert_eq!(
            aa.iter().filter(|(_, t)| *t).count(),
            0,
            "aa-hints Thumb count"
        );
        let sym = Core::arm_hints(bin);
        let mut found: Vec<u64> = Vec::new();
        for (offset, size, addr) in &sections {
            let Some(data) = c.section_bytes(*offset, *size) else {
                continue;
            };
            for (t, _) in r2anal::arm_calls_mode_aware(&data, *addr, &sym, false) {
                found.push(t);
            }
        }
        for t in [0x117380cu64, 0x1177a94, 0x112bb58, 0x111f7d8] {
            assert!(found.contains(&t), "sym-only sweep misses 0x{t:x}");
        }
    }
}

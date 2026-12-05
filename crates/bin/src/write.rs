//! Bin write plugins (`libr/bin/p/bin_write_*.c`): in-place
//! patches to a binary image, returning what changed so the CLI
//! can report it like the reference.

fn rd16le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn rd32le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// PE header locations shared by write_pe/write_pe64, gated on the
/// optional-header magic so each plugin only claims its own bits.
struct PeLayout {
    nt_offset: usize,
    opt_offset: usize,
    sections_offset: usize,
    n_sections: usize,
}

fn pe_layout(data: &[u8], bits: u32) -> Option<PeLayout> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let nt_offset = rd32le(data, 0x3c)? as usize;
    if nt_offset == 0 || data.get(nt_offset..nt_offset + 4)? != b"PE\0\0" {
        return None;
    }
    let opt_offset = nt_offset + 24;
    let magic = rd16le(data, opt_offset)?;
    if magic != if bits == 64 { 0x20b } else { 0x10b } {
        return None;
    }
    let opt_size = rd16le(data, nt_offset + 20)? as usize;
    Some(PeLayout {
        nt_offset,
        opt_offset,
        sections_offset: opt_offset + opt_size,
        n_sections: rd16le(data, nt_offset + 6)? as usize,
    })
}

// --- write_pe / write_pe64 (bin_write_pe.c, format/pe/pe_write.c) ---

pub const PERM_X: i32 = 1;
pub const PERM_W: i32 = 2;
pub const PERM_R: i32 = 4;
pub const PERM_SHAR: i32 = 8;

/// `scn_perms`: rewrite the named section's Characteristics
/// permission bits. Returns the new characteristics and the patch
/// offset (the reference prints `wx %08x @ 0x%x` for them).
fn pe_scn_perms(data: &mut [u8], bits: u32, name: &str, perms: i32) -> Option<(u32, usize)> {
    let layout = pe_layout(data, bits)?;
    for i in 0..layout.n_sections {
        let shdr = layout.sections_offset + i * 40;
        let sname = data.get(shdr..shdr + 8)?;
        // strncmp(name, sname, 8): stops at a shared NUL.
        let mut matches = true;
        for (j, &b) in sname.iter().enumerate() {
            let a = name.as_bytes().get(j).copied().unwrap_or(0);
            if a != b {
                matches = false;
                break;
            }
            if a == 0 {
                break;
            }
        }
        if !matches {
            continue;
        }
        let mut newperms = rd32le(data, shdr + 36)?;
        for (perm, flag) in [
            (PERM_X, 0x2000_0000u32),
            (PERM_W, 0x8000_0000),
            (PERM_R, 0x4000_0000),
            (PERM_SHAR, 0x1000_0000),
        ] {
            if perms & perm != 0 {
                newperms |= flag;
            } else {
                newperms &= !flag;
            }
        }
        let patchoff = shdr + 36;
        data.get_mut(patchoff..patchoff + 4)?
            .copy_from_slice(&newperms.to_le_bytes());
        return Some((newperms, patchoff));
    }
    None
}

pub fn write_pe_scn_perms(data: &mut [u8], name: &str, perms: i32) -> Option<(u32, usize)> {
    pe_scn_perms(data, 32, name, perms)
}

pub fn write_pe64_scn_perms(data: &mut [u8], name: &str, perms: i32) -> Option<(u32, usize)> {
    pe_scn_perms(data, 64, name, perms)
}

/// Reference `bin_pe_get_actual_checksum`: sum of LE dwords with
/// the checksum field counted as zero, folded to 16 bits, plus
/// the file size. Trailing bytes form one partial dword.
fn pe_actual_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let byte = |i: usize| -> u8 {
        if (checksum_offset..checksum_offset + 4).contains(&i) {
            0
        } else {
            data.get(i).copied().unwrap_or(0)
        }
    };
    let mut sum: u64 = 0;
    let quarter = data.len() / 4;
    for i in 0..quarter {
        let cur = u32::from_le_bytes([
            byte(i * 4),
            byte(i * 4 + 1),
            byte(i * 4 + 2),
            byte(i * 4 + 3),
        ]) as u64;
        sum = (sum & 0xffff_ffff) + cur + (sum >> 32);
        if sum >> 32 != 0 {
            sum = (sum & 0xffff_ffff) + (sum >> 32);
        }
    }
    let remaining = data.len() % 4;
    if remaining != 0 {
        let base = quarter * 4;
        let mut cur = byte(base) as u64;
        for j in 1..remaining {
            cur |= (byte(base + j) as u64) << (8 * j);
        }
        sum = (sum & 0xffff_ffff) + cur + (sum >> 32);
        if sum >> 32 != 0 {
            sum = (sum & 0xffff_ffff) + (sum >> 32);
        }
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum += sum >> 16;
    (sum & 0xffff) as u32 + data.len() as u32
}

/// `checksum`: compare (and with `fix`, rewrite) the PE checksum.
/// Returns the mismatch count and the report line; `None` is the
/// reference's -1 (no PE header, or size >= 0x40000000).
fn pe_checksum(data: &mut [u8], bits: u32, fix: bool) -> Option<(i32, String)> {
    let layout = pe_layout(data, bits)?;
    if data.len() >= 0x4000_0000 {
        return None;
    }
    let paddr = layout.nt_offset + 4 + 20 + 0x40;
    let claimed = rd32le(data, layout.opt_offset + 64)?;
    if !fix && claimed == 0 {
        // Most linkers leave the checksum unset; not a mismatch.
        return Some((0, format!("pe 0x{paddr:08x} 00000000 unset\n")));
    }
    let computed = pe_actual_checksum(data, paddr);
    let stored_hex: String = claimed
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let computed_hex: String = computed
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if claimed == computed {
        Some((0, format!("pe 0x{paddr:08x} {stored_hex} ok\n")))
    } else if fix {
        data.get_mut(paddr..paddr + 4)?
            .copy_from_slice(&computed.to_le_bytes());
        Some((1, format!("pe 0x{paddr:08x} {computed_hex} fixed\n")))
    } else {
        Some((
            1,
            format!("pe 0x{paddr:08x} {stored_hex} bad {computed_hex}\n"),
        ))
    }
}

pub fn write_pe_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String)> {
    pe_checksum(data, 32, fix)
}

pub fn write_pe64_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String)> {
    pe_checksum(data, 64, fix)
}

// --- write_elf / write_elf64 (bin_write_elf.inc.c,
// format/elf/elf_write.c) ---

#[derive(Clone, Copy, Default)]
struct ElfPhdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[derive(Clone, Copy, Default)]
struct ElfShdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

struct ElfLayout {
    bits: u32,
    be: bool,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum_raw: u16,
    e_shentsize: u16,
    e_shnum_raw: u16,
    e_shstrndx_raw: u16,
    phdrs: Vec<ElfPhdr>,
    shdrs: Vec<ElfShdr>,
    shstrtab: Vec<u8>,
}

impl ElfLayout {
    fn word(&self) -> usize {
        if self.bits == 64 { 8 } else { 4 }
    }
    fn addr_max(&self) -> u64 {
        if self.bits == 64 {
            u64::MAX
        } else {
            u32::MAX as u64
        }
    }
    fn phdr_size(&self) -> usize {
        if self.bits == 64 { 56 } else { 32 }
    }
    fn shdr_size(&self) -> usize {
        if self.bits == 64 { 64 } else { 40 }
    }
    fn dyn_size(&self) -> usize {
        self.word() * 2
    }
    fn sym_size(&self) -> usize {
        if self.bits == 64 { 24 } else { 16 }
    }
    fn baddr(&self) -> u64 {
        let mut base = u64::MAX;
        for p in &self.phdrs {
            if p.p_type == 1 {
                let tmp = p.p_vaddr & 0xffff_ffff_ffff_f000;
                let tmp = tmp - (tmp % 0x1000);
                base = base.min(tmp);
            }
        }
        if base == u64::MAX && self.e_type == 1 {
            0x0800_0000
        } else {
            base
        }
    }
    /// Reference `Elf_(v2p)`: first PT_LOAD whose file span covers
    /// the address (delta < p_filesz, strictly inside the file).
    fn v2p(&self, data_len: usize, vaddr: u64) -> Option<u64> {
        for p in &self.phdrs {
            if p.p_type != 1 || vaddr < p.p_vaddr {
                continue;
            }
            let delta = vaddr - p.p_vaddr;
            if p.p_filesz > u64::MAX - p.p_vaddr || delta >= p.p_filesz {
                continue;
            }
            if p.p_offset > data_len as u64 || delta >= data_len as u64 - p.p_offset {
                continue;
            }
            return Some(p.p_offset + delta);
        }
        None
    }
    fn section_name(&self, sh: &ElfShdr) -> Option<&[u8]> {
        let start = sh.sh_name as usize;
        if start >= self.shstrtab.len() {
            return None;
        }
        let rest = &self.shstrtab[start..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

fn elf_rd(data: &[u8], off: usize, len: usize, be: bool) -> Option<u64> {
    let b = data.get(off..off + len)?;
    let mut v = 0u64;
    if be {
        for &x in b {
            v = (v << 8) | x as u64;
        }
    } else {
        for (i, &x) in b.iter().enumerate() {
            v |= (x as u64) << (8 * i);
        }
    }
    Some(v)
}

fn elf_wr(data: &mut [u8], off: usize, len: usize, be: bool, v: u64) -> bool {
    let Some(b) = data.get_mut(off..off + len) else {
        return false;
    };
    for (i, x) in b.iter_mut().enumerate() {
        let shift = if be { 8 * (len - 1 - i) } else { 8 * i };
        *x = (v >> shift) as u8;
    }
    true
}

/// strncmp(a, b, 512) == 0 with C-string semantics on both sides.
fn elf_name_eq(name: &str, sh_name: &[u8]) -> bool {
    let a = name.as_bytes();
    for i in 0..512 {
        let x = a.get(i).copied().unwrap_or(0);
        let y = sh_name.get(i).copied().unwrap_or(0);
        if x != y {
            return false;
        }
        if x == 0 {
            return true;
        }
    }
    true
}

fn elf_layout(data: &[u8], bits: u32) -> Option<ElfLayout> {
    if data.len() < 16 || !data.starts_with(b"\x7fELF") {
        return None;
    }
    if data[4] != if bits == 64 { 2 } else { 1 } {
        return None;
    }
    let be = match data[5] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let word = if bits == 64 { 8 } else { 4 };
    let ehdr_size = if bits == 64 { 64 } else { 52 };
    if data.len() < ehdr_size {
        return None;
    }
    let rd = |off: usize, len: usize| elf_rd(data, off, len, be);
    let mut l = ElfLayout {
        bits,
        be,
        e_type: rd(16, 2)? as u16,
        e_machine: rd(18, 2)? as u16,
        e_version: rd(20, 4)? as u32,
        e_entry: rd(24, word)?,
        e_phoff: rd(24 + word, word)?,
        e_shoff: rd(24 + 2 * word, word)?,
        e_flags: rd(24 + 3 * word, 4)? as u32,
        e_ehsize: rd(28 + 3 * word, 2)? as u16,
        e_phentsize: rd(30 + 3 * word, 2)? as u16,
        e_phnum_raw: rd(32 + 3 * word, 2)? as u16,
        e_shentsize: rd(34 + 3 * word, 2)? as u16,
        e_shnum_raw: rd(36 + 3 * word, 2)? as u16,
        e_shstrndx_raw: rd(38 + 3 * word, 2)? as u16,
        phdrs: Vec::new(),
        shdrs: Vec::new(),
        shstrtab: Vec::new(),
    };
    // Extended counts live in section[0] (PN_XNUM / e_shnum == 0).
    let shdr_size = l.shdr_size();
    let first_shdr =
        |l: &ElfLayout| -> Option<ElfShdr> { elf_parse_shdr(data, l.e_shoff as usize, bits, be) };
    let phnum: u64 = if l.e_phnum_raw == 0xffff {
        if l.e_shnum_raw > 0 {
            let sh = first_shdr(&l)?;
            if sh.sh_info == 0 {
                0xffff
            } else {
                sh.sh_info as u64
            }
        } else {
            0xffff
        }
    } else {
        l.e_phnum_raw as u64
    };
    if l.e_phnum_raw != 0 {
        let phdr_size = l.phdr_size() as u64;
        let total = phnum.checked_mul(phdr_size)?;
        if total == 0 || total > data.len() as u64 {
            return None;
        }
        if l.e_phoff > data.len() as u64 || total > data.len() as u64 - l.e_phoff {
            return None;
        }
        for i in 0..phnum {
            let off = (l.e_phoff + i * phdr_size) as usize;
            l.phdrs.push(elf_parse_phdr(data, off, bits, be)?);
        }
    }
    let shnum: u64 = if l.e_shnum_raw != 0 {
        l.e_shnum_raw as u64
    } else if l.e_shoff == 0 {
        0
    } else {
        first_shdr(&l).map(|sh| sh.sh_size).unwrap_or(0)
    };
    if shnum > 0 {
        let total = shnum.checked_mul(shdr_size as u64)?;
        if total > data.len() as u64
            || l.e_shoff > data.len() as u64
            || total > data.len() as u64 - l.e_shoff
        {
            return None;
        }
        for i in 0..shnum {
            let off = (l.e_shoff + i * shdr_size as u64) as usize;
            l.shdrs.push(elf_parse_shdr(data, off, bits, be)?);
        }
        // shstrtab (extended index in section[0].sh_link).
        let mut idx = l.e_shstrndx_raw as u32;
        if idx == 0xffff {
            let real = l.shdrs[0].sh_link;
            if real == 0 || real as u64 >= shnum {
                return Some(l);
            }
            idx = real;
        }
        if (idx as u64) < shnum && !(0xff00..=0xffff).contains(&idx) {
            let sh = l.shdrs[idx as usize];
            if sh.sh_size != 0
                && sh.sh_size <= data.len() as u64
                && sh.sh_offset <= data.len() as u64
                && sh.sh_size <= data.len() as u64 - sh.sh_offset
            {
                l.shstrtab =
                    data[sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize].to_vec();
            }
        }
    }
    Some(l)
}

fn elf_parse_phdr(data: &[u8], off: usize, bits: u32, be: bool) -> Option<ElfPhdr> {
    let word = if bits == 64 { 8 } else { 4 };
    let rd = |o: usize, len: usize| elf_rd(data, off + o, len, be);
    let mut p = ElfPhdr {
        p_type: rd(0, 4)? as u32,
        ..Default::default()
    };
    let mut o = 4;
    if bits == 64 {
        p.p_flags = rd(o, 4)? as u32;
        o += 4;
    }
    p.p_offset = rd(o, word)?;
    p.p_vaddr = rd(o + word, word)?;
    p.p_paddr = rd(o + 2 * word, word)?;
    p.p_filesz = rd(o + 3 * word, word)?;
    p.p_memsz = rd(o + 4 * word, word)?;
    o += 5 * word;
    if bits != 64 {
        p.p_flags = rd(o, 4)? as u32;
        o += 4;
    }
    p.p_align = rd(o, word)?;
    Some(p)
}

fn elf_parse_shdr(data: &[u8], off: usize, bits: u32, be: bool) -> Option<ElfShdr> {
    let word = if bits == 64 { 8 } else { 4 };
    let rd = |o: usize, len: usize| elf_rd(data, off + o, len, be);
    let mut sh = ElfShdr {
        sh_name: rd(0, 4)? as u32,
        sh_type: rd(4, 4)? as u32,
        sh_flags: rd(8, word)?,
        sh_addr: rd(8 + word, word)?,
        sh_offset: rd(8 + 2 * word, word)?,
        sh_size: rd(8 + 3 * word, word)?,
        ..Default::default()
    };
    if sh.sh_size > 0x7fff_ffff {
        sh.sh_size = 0;
    }
    let o = 8 + 4 * word;
    sh.sh_link = rd(o, 4)? as u32;
    sh.sh_info = rd(o + 4, 4)? as u32;
    sh.sh_addralign = rd(o + 8, word)?;
    sh.sh_entsize = rd(o + 8 + word, word)?;
    Some(sh)
}

fn elf_write_phdr(data: &mut [u8], off: usize, bits: u32, be: bool, p: &ElfPhdr) {
    let word = if bits == 64 { 8 } else { 4 };
    elf_wr(data, off, 4, be, p.p_type as u64);
    let mut o = off + 4;
    if bits == 64 {
        elf_wr(data, o, 4, be, p.p_flags as u64);
        o += 4;
    }
    for v in [p.p_offset, p.p_vaddr, p.p_paddr, p.p_filesz, p.p_memsz] {
        elf_wr(data, o, word, be, v);
        o += word;
    }
    if bits != 64 {
        elf_wr(data, o, 4, be, p.p_flags as u64);
        o += 4;
    }
    elf_wr(data, o, word, be, p.p_align);
}

fn elf_write_shdr(data: &mut [u8], off: usize, bits: u32, be: bool, sh: &ElfShdr) {
    let word = if bits == 64 { 8 } else { 4 };
    elf_wr(data, off, 4, be, sh.sh_name as u64);
    elf_wr(data, off + 4, 4, be, sh.sh_type as u64);
    elf_wr(data, off + 8, word, be, sh.sh_flags);
    elf_wr(data, off + 8 + word, word, be, sh.sh_addr);
    elf_wr(data, off + 8 + 2 * word, word, be, sh.sh_offset);
    elf_wr(data, off + 8 + 3 * word, word, be, sh.sh_size);
    let o = off + 8 + 4 * word;
    elf_wr(data, o, 4, be, sh.sh_link as u64);
    elf_wr(data, o + 4, 4, be, sh.sh_info as u64);
    elf_wr(data, o + 8, word, be, sh.sh_addralign);
    elf_wr(data, o + 8 + word, word, be, sh.sh_entsize);
}

fn elf_write_ehdr(data: &mut [u8], l: &ElfLayout) {
    // Host-endian struct write, as in the reference (LE here; the
    // resize path already rejected cross-endian files).
    let word = l.word();
    elf_wr(data, 16, 2, false, l.e_type as u64);
    elf_wr(data, 18, 2, false, l.e_machine as u64);
    elf_wr(data, 20, 4, false, l.e_version as u64);
    elf_wr(data, 24, word, false, l.e_entry);
    elf_wr(data, 24 + word, word, false, l.e_phoff);
    elf_wr(data, 24 + 2 * word, word, false, l.e_shoff);
    elf_wr(data, 24 + 3 * word, 4, false, l.e_flags as u64);
    elf_wr(data, 28 + 3 * word, 2, false, l.e_ehsize as u64);
    elf_wr(data, 30 + 3 * word, 2, false, l.e_phentsize as u64);
    elf_wr(data, 32 + 3 * word, 2, false, l.e_phnum_raw as u64);
    elf_wr(data, 34 + 3 * word, 2, false, l.e_shentsize as u64);
    elf_wr(data, 36 + 3 * word, 2, false, l.e_shnum_raw as u64);
    elf_wr(data, 38 + 3 * word, 2, false, l.e_shstrndx_raw as u64);
}

/// Dynamic info the write plugins consult, from the first
/// PT_DYNAMIC (entries stop at DT_NULL, like fill_dynamic_entries).
#[derive(Clone, Copy)]
struct ElfDynInfo {
    dt_strtab: u64,
    dt_strsz: u64,
    dt_symtab: u64,
    dt_syment: u64,
    dt_hash: u64,
    dt_gnu_hash: u64,
    dt_versym: u64,
    dt_mips_symtabno: u64,
}

fn elf_dyn_info(data: &[u8], l: &ElfLayout) -> ElfDynInfo {
    let max = l.addr_max();
    let mut di = ElfDynInfo {
        dt_strtab: max,
        dt_strsz: 0,
        dt_symtab: max,
        dt_syment: 0,
        dt_hash: max,
        dt_gnu_hash: max,
        dt_versym: 0,
        dt_mips_symtabno: 0,
    };
    let Some(dp) = l.phdrs.iter().find(|p| p.p_type == 2) else {
        return di;
    };
    if dp.p_filesz > data.len() as u64
        || dp.p_offset > data.len() as u64
        || dp.p_offset + l.dyn_size() as u64 > data.len() as u64
    {
        return di;
    }
    let Some(loaded) = l.v2p(data.len(), dp.p_vaddr) else {
        return di;
    };
    if dp.p_filesz == 0 || loaded > data.len() as u64 || dp.p_filesz > data.len() as u64 - loaded {
        return di;
    }
    let word = l.word();
    let mut at = loaded;
    while at + l.dyn_size() as u64 <= loaded + dp.p_filesz {
        let Some(tag) = elf_rd(data, at as usize, word, l.be) else {
            break;
        };
        let Some(val) = elf_rd(data, at as usize + word, word, l.be) else {
            break;
        };
        match tag {
            0 => break,
            5 => di.dt_strtab = val,
            10 => di.dt_strsz = val,
            6 => di.dt_symtab = val,
            11 => di.dt_syment = val,
            4 => di.dt_hash = val,
            0x6fff_fef5 => di.dt_gnu_hash = val,
            0x6fff_fff0 => di.dt_versym = val,
            0x7000_0011 => di.dt_mips_symtabno = val,
            _ => {}
        }
        at += l.dyn_size() as u64;
    }
    di
}

/// The loaded DT_STRTAB bytes (`eo->strtab`), when valid.
fn elf_strtab<'a>(data: &'a [u8], l: &ElfLayout, di: &ElfDynInfo) -> Option<&'a [u8]> {
    if di.dt_strtab == l.addr_max() {
        return None;
    }
    let off = l.v2p(data.len(), di.dt_strtab)?;
    if off > data.len() as u64
        || di.dt_strsz > 0x7fff_ffff
        || di.dt_strsz == 0
        || di.dt_strsz > data.len() as u64
        || off + di.dt_strsz > data.len() as u64
    {
        return None;
    }
    Some(&data[off as usize..(off + di.dt_strsz) as usize])
}

/// `scn_resize`: grow the named section, shifting the rest of the
/// file. Returns the delta (0 for SHT_NOBITS / unchanged size);
/// `None` is the reference's UT64_MAX. Cross-endian is rejected.
fn elf_scn_resize(data: &mut Vec<u8>, bits: u32, name: &str, size: u64) -> (Option<u64>, String) {
    let Some(mut l) = elf_layout(data, bits) else {
        return (None, String::new());
    };
    if l.be {
        return (
            None,
            "ERROR: Cross-endian ELF section resizing is not supported\n".to_string(),
        );
    }
    if size == 0 {
        return (None, "ERROR: 0 size section?\n".to_string());
    }
    if l.shdrs.is_empty() || l.shstrtab.is_empty() {
        return (None, "ERROR: Cannot find section\n".to_string());
    }
    let mut found: Option<usize> = None;
    for (i, sh) in l.shdrs.iter().enumerate() {
        let Some(sh_name) = l.section_name(sh) else {
            continue;
        };
        if elf_name_eq(name, sh_name) {
            if size < sh.sh_size {
                return (
                    None,
                    "ERROR: Shrinking sections is not supported\n".to_string(),
                );
            }
            if sh.sh_type == 8 {
                // Virtual section: patch the header only.
                let mut patched = *sh;
                patched.sh_size = size;
                let off = (l.e_shoff as usize) + i * l.shdr_size();
                elf_write_shdr(data, off, bits, false, &patched);
                return (Some(0), String::new());
            }
            found = Some(i);
            break;
        }
    }
    let Some(idx) = found else {
        return (None, "ERROR: Cannot find section\n".to_string());
    };
    let rsz_offset = l.shdrs[idx].sh_offset;
    let rsz_osize = l.shdrs[idx].sh_size;
    let delta = size - rsz_osize;
    if rsz_osize > data.len() as u64 || rsz_offset > data.len() as u64 - rsz_osize {
        return (None, "ERROR: Invalid section bounds\n".to_string());
    }
    if u64::MAX - delta < data.len() as u64 {
        return (
            None,
            "ERROR: Integer overflow in resize delta\n".to_string(),
        );
    }
    let mut log = format!("INFO: File size delta: {delta}\n");
    let end = rsz_offset + rsz_osize;
    // Rewrite .rel.plt/.rela.plt r_offsets past the resized section.
    let (mut got_addr, mut got_offset) = (0u64, 0u64);
    for sh in &l.shdrs {
        if let Some(n) = l.section_name(sh)
            && elf_name_eq(".got", n)
        {
            got_addr = sh.sh_addr;
            got_offset = sh.sh_offset;
        }
    }
    for sh in &l.shdrs {
        let Some(n) = l.section_name(sh) else {
            continue;
        };
        let rela = if elf_name_eq(".rel.plt", n) {
            false
        } else if n == b".rela.plt" {
            true
        } else {
            continue;
        };
        let rel_size = if bits == 64 {
            if rela { 24 } else { 16 }
        } else if rela {
            12
        } else {
            8
        };
        let mut j = 0u64;
        while j < sh.sh_size {
            let off = sh.sh_offset + j;
            if let Some(r_offset) = elf_rd(data, off as usize, l.word(), false)
                && r_offset.wrapping_sub(got_addr).wrapping_add(got_offset) >= end
            {
                elf_wr(
                    data,
                    off as usize,
                    l.word(),
                    false,
                    r_offset.wrapping_add(delta),
                );
            }
            j += rel_size;
        }
        break;
    }
    // Section headers.
    let mut done = false;
    for i in 0..l.shdrs.len() {
        if l.shdrs[i].sh_name as usize >= l.shstrtab.len() {
            continue;
        }
        let matches = l
            .section_name(&l.shdrs[i])
            .is_some_and(|n| elf_name_eq(name, n));
        if !done && matches {
            log.push_str(&format!(
                "INFO: patching the virtual section size from {} to {size}\n",
                l.shdrs[i].sh_size
            ));
            l.shdrs[i].sh_size = size;
            done = true;
        } else if l.shdrs[i].sh_offset >= end {
            l.shdrs[i].sh_offset += delta;
            if l.shdrs[i].sh_addr != 0 {
                l.shdrs[i].sh_addr += delta;
            }
        }
        let off = (l.e_shoff as usize) + i * l.shdr_size();
        let sh = l.shdrs[i];
        elf_write_shdr(data, off, bits, false, &sh);
    }
    // Program headers.
    for i in 0..l.phdrs.len() {
        let p = &mut l.phdrs[i];
        if p.p_offset >= end {
            p.p_offset += delta;
            if p.p_vaddr != 0 {
                p.p_vaddr += delta;
            }
            if p.p_paddr != 0 {
                p.p_paddr += delta;
            }
        } else if p.p_offset.wrapping_add(p.p_filesz) >= end {
            p.p_filesz += delta;
            p.p_memsz += delta;
        }
        let off = (l.e_phoff as usize) + i * l.phdr_size();
        let p = l.phdrs[i];
        elf_write_phdr(data, off, bits, false, &p);
    }
    // ELF header pointers.
    if l.e_entry.wrapping_sub(l.baddr()) >= end {
        l.e_entry += delta;
        log.push_str("INFO: patch entry\n");
    }
    if l.e_phoff >= end {
        l.e_phoff += delta;
        log.push_str("INFO: patch phoff\n");
    }
    if l.e_shoff >= end {
        l.e_shoff += delta;
        log.push_str("INFO: patch shoff\n");
    }
    log.push_str("INFO: writing ehdr\n");
    elf_write_ehdr(data, &l);
    if delta == 0 {
        log.push_str("INFO: Size unchanged\n");
    } else {
        let rest_size = data.len() as u64 - end;
        let rest = data[end as usize..].to_vec();
        data.resize(data.len() + delta as usize, 0);
        data[(rsz_offset + size) as usize..(rsz_offset + size + rest_size) as usize]
            .copy_from_slice(&rest);
        for b in &mut data[end as usize..(end + delta) as usize] {
            *b = 0;
        }
    }
    (Some(delta), log)
}

pub fn write_elf_scn_resize(data: &mut Vec<u8>, name: &str, size: u64) -> (Option<u64>, String) {
    elf_scn_resize(data, 32, name, size)
}

pub fn write_elf64_scn_resize(data: &mut Vec<u8>, name: &str, size: u64) -> (Option<u64>, String) {
    elf_scn_resize(data, 64, name, size)
}

/// `scn_perms`: SHF_WRITE/SHF_EXECINSTR from the W/X bits (ELF has
/// no SHF_READ). Returns the patched byte and its offset.
fn elf_scn_perms(
    data: &mut [u8],
    bits: u32,
    name: &str,
    perms: i32,
) -> Result<(u8, usize), Option<String>> {
    let Some(l) = elf_layout(data, bits) else {
        return Err(None);
    };
    if l.be {
        return Err(Some(
            "ERROR: Cross-endian ELF section permission patching is not supported".to_string(),
        ));
    }
    if l.shstrtab.is_empty() {
        return Err(None);
    }
    for (i, sh) in l.shdrs.iter().enumerate() {
        let Some(sh_name) = l.section_name(sh) else {
            continue;
        };
        if !elf_name_eq(name, sh_name) {
            continue;
        }
        let mut newperms = sh.sh_flags as u8;
        if perms & PERM_X != 0 {
            newperms |= 0x4;
        } else {
            newperms &= !0x4;
        }
        if perms & PERM_W != 0 {
            newperms |= 0x1;
        } else {
            newperms &= !0x1;
        }
        let flags_off = 8;
        let patchoff = l.e_shoff as usize + i * l.shdr_size() + flags_off;
        match data.get_mut(patchoff) {
            Some(b) => *b = newperms,
            None => return Err(None),
        }
        return Ok((newperms, patchoff));
    }
    Err(None)
}

pub fn write_elf_scn_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u8, usize), Option<String>> {
    elf_scn_perms(data, 32, name, perms)
}

pub fn write_elf64_scn_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u8, usize), Option<String>> {
    elf_scn_perms(data, 64, name, perms)
}

/// `seg_perms`: patch p_flags of the segment with the synthetic
/// name (LOAD<n>, DYNAMIC, INTERP, NOTE, TLS, PHDR, GNU_STACK,
/// GNU_RELRO, GNU_EH_FRAME), preserving bits above the low three.
fn elf_seg_perms(
    data: &mut [u8],
    bits: u32,
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    let Some(l) = elf_layout(data, bits) else {
        return Err(None);
    };
    if l.be {
        return Err(Some(
            "ERROR: Cross-endian ELF segment permission patching is not supported".to_string(),
        ));
    }
    if l.phdrs.is_empty() {
        return Err(None);
    }
    let mut load_idx = 0usize;
    for (i, p) in l.phdrs.iter().enumerate() {
        let this_idx = if p.p_type == 1 {
            let idx = load_idx;
            load_idx += 1;
            idx
        } else {
            0
        };
        let pname = match p.p_type {
            1 => format!("LOAD{this_idx}"),
            2 => "DYNAMIC".to_string(),
            3 => "INTERP".to_string(),
            4 => "NOTE".to_string(),
            7 => "TLS".to_string(),
            6 => "PHDR".to_string(),
            0x6474_e551 => "GNU_STACK".to_string(),
            0x6474_e552 => "GNU_RELRO".to_string(),
            0x6474_e550 => "GNU_EH_FRAME".to_string(),
            _ => continue,
        };
        if name != pname {
            continue;
        }
        let newflags = (p.p_flags & !7) | (perms as u32 & 7);
        let flags_off = if bits == 64 { 4 } else { 24 };
        let patchoff = l.e_phoff as usize + i * l.phdr_size() + flags_off;
        if !elf_wr(data, patchoff, 4, false, newflags as u64) {
            return Err(None);
        }
        return Ok((newflags, patchoff));
    }
    Err(None)
}

pub fn write_elf_seg_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    elf_seg_perms(data, 32, name, perms)
}

pub fn write_elf64_seg_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    elf_seg_perms(data, 64, name, perms)
}

/// `rpath_del`: blank the DT_RPATH/DT_RUNPATH strings in the first
/// PT_DYNAMIC. Host-endian struct reads, like the reference; the
/// string offset is DT_STRTAB - baddr. True even with no dynamic
/// segment (only a missing phdr table fails).
fn elf_rpath_del(data: &mut [u8], bits: u32) -> bool {
    let Some(l) = elf_layout(data, bits) else {
        return false;
    };
    if l.phdrs.is_empty() {
        return false;
    }
    for p in &l.phdrs {
        if p.p_type != 2 {
            continue;
        }
        let word = l.word();
        let ndyn = p.p_filesz / l.dyn_size() as u64;
        let mut stroff = 0u64;
        for j in 0..ndyn {
            let at = (p.p_offset + j * l.dyn_size() as u64) as usize;
            if elf_rd(data, at, word, false) == Some(5) {
                stroff = elf_rd(data, at + word, word, false)
                    .unwrap_or(0)
                    .wrapping_sub(l.baddr());
                break;
            }
        }
        for j in 0..ndyn {
            let at = (p.p_offset + j * l.dyn_size() as u64) as usize;
            let tag = elf_rd(data, at, word, false);
            if tag == Some(15) || tag == Some(29) {
                let val = elf_rd(data, at + word, word, false).unwrap_or(0);
                let pos = stroff.wrapping_add(val);
                match data.get_mut(pos as usize) {
                    Some(b) => *b = 0,
                    None => return false,
                }
            }
        }
        break;
    }
    true
}

pub fn write_elf_rpath_del(data: &mut [u8]) -> bool {
    elf_rpath_del(data, 32)
}

pub fn write_elf64_rpath_del(data: &mut [u8]) -> bool {
    elf_rpath_del(data, 64)
}

/// `entry` (chentry): patch e_entry at 0x18, host-endian, and
/// return the reference's printf line.
fn elf_entry(data: &mut [u8], bits: u32, addr: u64) -> Option<String> {
    elf_layout(data, bits)?;
    if bits == 64 {
        if !elf_wr(data, 0x18, 8, false, addr) {
            return None;
        }
        Some(format!("wv8 0x{addr:x} @ 0x18\n"))
    } else {
        let addr32 = addr as u32;
        if !elf_wr(data, 0x18, 4, false, addr32 as u64) {
            return None;
        }
        Some(format!("wv4 0x{addr32:x} @ 0x18\n"))
    }
}

pub fn write_elf_entry(data: &mut [u8], addr: u64) -> Option<String> {
    elf_entry(data, 32, addr)
}

pub fn write_elf64_entry(data: &mut [u8], addr: u64) -> Option<String> {
    elf_entry(data, 64, addr)
}

/// `addlib`: append a DT_NEEDED by relocating the phdrs, dynamic
/// table and string table into a new PT_LOAD at EOF. Already-needed
/// libraries are a no-op success.
fn elf_addlib(data: &mut Vec<u8>, bits: u32, lib: &str) -> bool {
    if lib.is_empty() {
        return false;
    }
    let Some(l) = elf_layout(data, bits) else {
        return false;
    };
    let size = data.len() as u64;
    let di = elf_dyn_info(data, &l);
    if l.phdrs.is_empty()
        || l.phdrs.len() as u64 >= 0xffff - 2
        || size > l.addr_max()
        || (l.e_type != 2 && l.e_type != 3)
        || l.e_phentsize as usize != l.phdr_size()
        || l.e_phoff > size
        || l.phdrs.len() as u64 > (size - l.e_phoff) / l.phdr_size() as u64
        || di.dt_strsz == 0
        || di.dt_strtab == l.addr_max()
    {
        return false;
    }
    let Some(strtab) = elf_strtab(data, &l, &di).map(|s| s.to_vec()) else {
        return false;
    };
    if di.dt_strsz > strtab.len() as u64 {
        return false;
    }
    let Some(stroff) = l.v2p(data.len(), di.dt_strtab) else {
        return false;
    };
    if stroff > size || di.dt_strsz > size - stroff {
        return false;
    }
    let mut align = 0x1000u64;
    let mut last = 0u64;
    let mut dynamic: Option<usize> = None;
    let mut phdr: Option<usize> = None;
    for (i, p) in l.phdrs.iter().enumerate() {
        if p.p_offset > size || p.p_filesz > size - p.p_offset {
            return false;
        }
        match p.p_type {
            1 => {
                if p.p_filesz > p.p_memsz
                    || p.p_memsz > l.addr_max() - p.p_vaddr
                    || (p.p_align != 0 && (p.p_align & (p.p_align - 1)) != 0)
                {
                    return false;
                }
                last = last.max(p.p_vaddr + p.p_memsz);
                align = align.max(p.p_align);
            }
            2 => {
                if dynamic.is_some() {
                    return false;
                }
                dynamic = Some(i);
            }
            6 => {
                if phdr.is_some() {
                    return false;
                }
                phdr = Some(i);
            }
            _ => {}
        }
    }
    let Some(dynamic) = dynamic else {
        return false;
    };
    if last == 0 || align > l.addr_max() - last.max(size) {
        return false;
    }
    let dp = l.phdrs[dynamic];
    let word = l.word();
    let mut dynsize = 0u64;
    let mut strtab_at: Option<u64> = None;
    let mut strsz_at: Option<u64> = None;
    let mut terminated = false;
    let mut i = 0u64;
    while i + l.dyn_size() as u64 <= dp.p_filesz {
        let at = (dp.p_offset + i) as usize;
        let Some(tag) = elf_rd(data, at, word, l.be) else {
            return false;
        };
        let Some(value) = elf_rd(data, at + word, word, l.be) else {
            return false;
        };
        if tag == 0 {
            dynsize = i + 2 * l.dyn_size() as u64;
            terminated = true;
            break;
        }
        match tag {
            5 => strtab_at = Some(i),
            10 => strsz_at = Some(i),
            0x7000_0035 => return false,
            1 => {
                if value >= di.dt_strsz
                    || !strtab[value as usize..di.dt_strsz as usize].contains(&0)
                {
                    return false;
                }
                let existing = &strtab[value as usize..];
                let end = existing.iter().position(|&b| b == 0).unwrap();
                if &existing[..end] == lib.as_bytes() {
                    return true;
                }
            }
            _ => {}
        }
        i += l.dyn_size() as u64;
    }
    let (Some(strtab_at), Some(strsz_at)) = (strtab_at, strsz_at) else {
        return false;
    };
    if !terminated {
        return false;
    }
    let phnum = l.phdrs.len() as u64 + 1 + u64::from(phdr.is_none());
    let phsize = phnum * l.phdr_size() as u64;
    let newoff = (size + align - 1) & !(align - 1);
    let newaddr = (last + align - 1) & !(align - 1);
    let strsize = di.dt_strsz + lib.len() as u64 + 1;
    let payload = phsize + dynsize + strsize;
    if payload > l.addr_max() - newoff.max(newaddr) {
        return false;
    }
    let mut payload_data = vec![0u8; payload as usize];
    let shift = if phdr.is_none() { l.phdr_size() } else { 0 };
    let old_phdrs = &data[l.e_phoff as usize..l.e_phoff as usize + l.phdrs.len() * l.phdr_size()];
    payload_data[shift..shift + old_phdrs.len()].copy_from_slice(old_phdrs);
    let dyn_src = &data
        [dp.p_offset as usize..dp.p_offset as usize + (dynsize - l.dyn_size() as u64) as usize];
    payload_data[phsize as usize..phsize as usize + dyn_src.len()].copy_from_slice(dyn_src);
    payload_data[(phsize + dynsize) as usize..(phsize + dynsize + di.dt_strsz) as usize]
        .copy_from_slice(&strtab[..di.dt_strsz as usize]);
    let addlib_phdr = |buf: &mut [u8],
                       idx: u64,
                       p_type: u32,
                       offset: u64,
                       addr: u64,
                       sz: u64,
                       al: u64,
                       flags: u32| {
        let p = ElfPhdr {
            p_type,
            p_flags: flags,
            p_offset: offset,
            p_vaddr: addr,
            p_paddr: addr,
            p_filesz: sz,
            p_memsz: sz,
            p_align: al,
        };
        elf_write_phdr(buf, (idx * l.phdr_size() as u64) as usize, bits, l.be, &p);
    };
    addlib_phdr(
        &mut payload_data,
        phdr.map(|v| v as u64).unwrap_or(0),
        6,
        newoff,
        newaddr,
        phsize,
        word as u64,
        4,
    );
    addlib_phdr(
        &mut payload_data,
        dynamic as u64 + u64::from(phdr.is_none()),
        2,
        newoff + phsize,
        newaddr + phsize,
        dynsize,
        word as u64,
        4 | 2,
    );
    addlib_phdr(
        &mut payload_data,
        phnum - 1,
        1,
        newoff,
        newaddr,
        payload,
        align,
        4 | 2,
    );
    let dyn_at = phsize as usize;
    elf_wr(
        &mut payload_data,
        dyn_at + strtab_at as usize + word,
        word,
        l.be,
        newaddr + phsize + dynsize,
    );
    elf_wr(
        &mut payload_data,
        dyn_at + strsz_at as usize + word,
        word,
        l.be,
        strsize,
    );
    let needed_at = dyn_at + (dynsize - 2 * l.dyn_size() as u64) as usize;
    elf_wr(&mut payload_data, needed_at, word, l.be, 1);
    elf_wr(&mut payload_data, needed_at + word, word, l.be, di.dt_strsz);
    let lib_at = (phsize + dynsize + di.dt_strsz) as usize;
    payload_data[lib_at..lib_at + lib.len()].copy_from_slice(lib.as_bytes());
    // Assemble the output; only commit on full success.
    let mut out = data.clone();
    out.resize(newoff as usize, 0);
    out.extend_from_slice(&payload_data);
    let phoff_field = 24 + word;
    if !elf_wr(&mut out, phoff_field, word, l.be, newoff) {
        return false;
    }
    if !elf_wr(&mut out, 32 + 3 * word, 2, l.be, phnum) {
        return false;
    }
    if l.e_shoff != 0 {
        if l.shdrs.is_empty()
            || l.e_shentsize as usize != l.shdr_size()
            || l.e_shoff > size
            || l.shdrs.len() as u64 > (size - l.e_shoff) / l.shdr_size() as u64
        {
            return false;
        }
        for (i, sh) in l.shdrs.iter().enumerate() {
            let (at, len) = if sh.sh_type == 6 && sh.sh_offset == dp.p_offset {
                (phsize, dynsize)
            } else if sh.sh_type == 3 && sh.sh_offset == stroff {
                (phsize + dynsize, strsize)
            } else {
                continue;
            };
            let base = l.e_shoff as usize + i * l.shdr_size() + 8 + word;
            if !elf_wr(&mut out, base, word, l.be, newaddr + at)
                || !elf_wr(&mut out, base + word, word, l.be, newoff + at)
                || !elf_wr(&mut out, base + 2 * word, word, l.be, len)
            {
                return false;
            }
        }
    }
    *data = out;
    true
}

pub fn write_elf_addlib(data: &mut Vec<u8>, lib: &str) -> bool {
    elf_addlib(data, 32, lib)
}

pub fn write_elf64_addlib(data: &mut Vec<u8>, lib: &str) -> bool {
    elf_addlib(data, 64, lib)
}

/// `symbol_weak`: flip STB_GLOBAL/STB_WEAK on the unique undefined
/// dynamic import with this name. The error string is the
/// reference's R_LOG_ERROR line, when it prints one.
fn elf_symbol_weak(
    data: &mut [u8],
    bits: u32,
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    if symbol.is_empty() || symbol.len() >= 512 {
        return Err(None);
    }
    let Some(l) = elf_layout(data, bits) else {
        return Err(None);
    };
    let di = elf_dyn_info(data, &l);
    if (l.e_type != 2 && l.e_type != 3)
        || di.dt_symtab == l.addr_max()
        || di.dt_strtab == l.addr_max()
        || di.dt_syment as usize != l.sym_size()
        || di.dt_strsz == 0
    {
        return Err(None);
    }
    let size = data.len() as u64;
    let Some(symtab) = l.v2p(data.len(), di.dt_symtab) else {
        return Err(None);
    };
    let Some(strtab_off) = l.v2p(data.len(), di.dt_strtab) else {
        return Err(None);
    };
    if symtab > size || strtab_off > size || di.dt_strsz > size - strtab_off {
        return Err(None);
    }
    let Some(strtab) = elf_strtab(data, &l, &di).map(|s| s.to_vec()) else {
        return Err(None);
    };
    // Dynsym count: bounded by the next table, capped by DT_HASH
    // nchain / MIPS symtabno when present (load_symbols_from_phdr).
    let mut bound = size;
    for vaddr in [di.dt_strtab, di.dt_gnu_hash, di.dt_hash] {
        if vaddr != l.addr_max()
            && let Some(off) = l.v2p(data.len(), vaddr)
            && off > symtab
        {
            bound = bound.min(off);
        }
    }
    if di.dt_versym != 0
        && let Some(off) = l.v2p(data.len(), di.dt_versym)
        && off > symtab
    {
        bound = bound.min(off);
    }
    for sh in &l.shdrs {
        if sh.sh_offset > symtab {
            bound = bound.min(sh.sh_offset);
        }
    }
    if bound <= symtab {
        return Err(None);
    }
    let mut nsym = (bound - symtab) / l.sym_size() as u64;
    let exact = if l.e_machine == 8 && di.dt_mips_symtabno != 0 {
        di.dt_mips_symtabno
    } else if di.dt_hash != l.addr_max()
        && let Some(off) = l.v2p(data.len(), di.dt_hash)
        && off + 8 <= size
    {
        elf_rd(data, off as usize + 4, 4, l.be).unwrap_or(0)
    } else {
        0
    };
    if exact != 0 && exact < nsym {
        nsym = exact;
    }
    let info_off = if bits == 64 { 4 } else { 12 };
    let shndx_off = if bits == 64 { 6 } else { 14 };
    let mut found_at: Option<usize> = None;
    let mut found_info = 0u8;
    for i in 1..nsym {
        let entry = symtab + i * l.sym_size() as u64;
        let Some(nameoff) = elf_rd(data, entry as usize, 4, l.be) else {
            break;
        };
        let Some(&info) = data.get(entry as usize + info_off) else {
            break;
        };
        let Some(shndx) = elf_rd(data, entry as usize + shndx_off, 2, l.be) else {
            break;
        };
        // Imports only; unnamed entries are skipped, a name outside
        // the strtab ends the walk.
        if nameoff as usize >= strtab.len() {
            break;
        }
        let rest = &strtab[nameoff as usize..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let name = &rest[..end.min(511)];
        if name.is_empty() || shndx != 0 || name != symbol.as_bytes() {
            continue;
        }
        let bind = info >> 4;
        if bind != 1 && bind != 2 {
            return Err(None);
        }
        if nameoff >= di.dt_strsz || symbol.len() as u64 >= di.dt_strsz - nameoff {
            return Err(None);
        }
        let info_at = entry as usize + info_off;
        if let Some(prev) = found_at
            && prev != info_at
        {
            return Err(Some(format!(
                "ERROR: More than one ELF dynamic import matches {symbol}"
            )));
        }
        found_at = Some(info_at);
        found_info = info;
    }
    let Some(info_at) = found_at else {
        return Err(Some(format!(
            "ERROR: ELF dynamic import not found: {symbol}"
        )));
    };
    let new_info = ((if weak { 2 } else { 1 }) << 4) | (found_info & 0xf);
    if new_info != found_info {
        data[info_at] = new_info;
    }
    Ok(())
}

pub fn write_elf_symbol_weak(
    data: &mut [u8],
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    elf_symbol_weak(data, 32, symbol, weak)
}

pub fn write_elf64_symbol_weak(
    data: &mut [u8],
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    elf_symbol_weak(data, 64, symbol, weak)
}

/// `checksum`: DT_CHECKSUM is the folded byte sum of the allocated
/// sections (excluding DYNSYM/DYNAMIC/NOBITS). `None` is the
/// reference's -1 (no phdr/shdr, no PT_DYNAMIC/DT_CHECKSUM).
fn elf_checksum(data: &mut [u8], bits: u32, fix: bool) -> Option<(i32, String)> {
    let l = elf_layout(data, bits)?;
    if l.phdrs.is_empty() || l.shdrs.is_empty() {
        return None;
    }
    let word = l.word();
    for p in &l.phdrs {
        if p.p_type != 2 {
            continue;
        }
        let mut at = 0u64;
        while at + l.dyn_size() as u64 <= p.p_filesz {
            let tag = elf_rd(data, (p.p_offset + at) as usize, word, l.be)?;
            if tag == 0 {
                break;
            }
            if tag != 0x6fff_fdf8 {
                at += l.dyn_size() as u64;
                continue;
            }
            let mut sum: u32 = 0;
            for sh in &l.shdrs {
                if sh.sh_flags & 0x2 == 0 || matches!(sh.sh_type, 11 | 6 | 8) {
                    continue;
                }
                if sh.sh_offset > data.len() as u64 || sh.sh_size > data.len() as u64 - sh.sh_offset
                {
                    return None;
                }
                for &b in &data[sh.sh_offset as usize..(sh.sh_offset + sh.sh_size) as usize] {
                    sum = sum.wrapping_add(b as u32);
                }
            }
            sum = (sum & 0xffff) + (sum >> 16);
            let checksum = (sum + (sum >> 16)) as u16;
            let paddr = p.p_offset + at + word as u64;
            let stored = data.get(paddr as usize..paddr as usize + word)?;
            let mut computed = vec![0u8; word];
            elf_wr(&mut computed, 0, word, l.be, checksum as u64);
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            if stored == computed.as_slice() {
                return Some((0, format!("elf 0x{paddr:08x} {} ok\n", hex(stored))));
            } else if fix {
                data[paddr as usize..paddr as usize + word].copy_from_slice(&computed);
                return Some((1, format!("elf 0x{paddr:08x} {} fixed\n", hex(&computed))));
            } else {
                return Some((
                    1,
                    format!("elf 0x{paddr:08x} {} bad {}\n", hex(stored), hex(&computed)),
                ));
            }
        }
    }
    None
}

pub fn write_elf_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String)> {
    elf_checksum(data, 32, fix)
}

pub fn write_elf64_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String)> {
    elf_checksum(data, 64, fix)
}

// --- write_mach0 / write_mach064 (bin_write_mach0.c, the 64-bit
// plugin is the same source with R_BIN_MACH064) ---

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_DYSYMTAB: u32 = 0xb;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_TWOLEVEL_HINTS: u32 = 0x16;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_MAIN: u32 = 0x8000_0028;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2e;
const LC_NOTE: u32 = 0x31;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

#[derive(Clone, Default)]
struct MachSeg {
    name: [u8; 16],
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
}

#[derive(Clone, Copy, Default)]
struct MachSect {
    size: u64,
    offset: u32,
    flags: u32,
}

struct MachLayout {
    be: bool,
    ncmds: u32,
    sizeofcmds: u32,
    cmds_off: usize,
    segs: Vec<MachSeg>,
    sects: Vec<MachSect>,
    cs: Option<(u64, u64)>,
}

fn mach_rd32(data: &[u8], off: usize, be: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if be {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn mach_rd64(data: &[u8], off: usize, be: bool) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(if be {
        u64::from_be_bytes(a)
    } else {
        u64::from_le_bytes(a)
    })
}

fn mach_rd16(data: &[u8], off: usize, be: bool) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(if be {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        u16::from_le_bytes([b[0], b[1]])
    })
}

fn mach_wr32(data: &mut [u8], off: usize, be: bool, v: u32) -> bool {
    match data.get_mut(off..off + 4) {
        Some(s) => {
            s.copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
            true
        }
        None => false,
    }
}

fn mach_wr16(data: &mut [u8], off: usize, be: bool, v: u16) -> bool {
    match data.get_mut(off..off + 2) {
        Some(s) => {
            s.copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
            true
        }
        None => false,
    }
}

/// Thin Mach-O header at offset 0 (fat slices are extracted by the
/// caller in the reference). `bits` gates the plugin like the
/// reference's separate mach0/mach064 write plugins.
fn mach_layout(data: &[u8], bits: u32) -> Option<MachLayout> {
    let magic = data.get(0..4)?;
    let be = match (bits, magic) {
        (32, [0xfe, 0xed, 0xfa, 0xce]) | (64, [0xfe, 0xed, 0xfa, 0xcf]) => true,
        (32, [0xce, 0xfa, 0xed, 0xfe]) | (64, [0xcf, 0xfa, 0xed, 0xfe]) => false,
        _ => return None,
    };
    let hdr_size = if bits == 64 { 32 } else { 28 };
    if data.len() < hdr_size {
        return None;
    }
    let ncmds = mach_rd32(data, 16, be)?;
    let sizeofcmds = mach_rd32(data, 20, be)?;
    let mut layout = MachLayout {
        be,
        ncmds,
        sizeofcmds,
        cmds_off: hdr_size,
        segs: Vec::new(),
        sects: Vec::new(),
        cs: None,
    };
    let seg_size = if bits == 64 { 72 } else { 56 };
    let sect_size = if bits == 64 { 80 } else { 68 };
    let mut off = hdr_size;
    for _ in 0..ncmds {
        let (Some(cmd), Some(cmdsize)) = (mach_rd32(data, off, be), mach_rd32(data, off + 4, be))
        else {
            break;
        };
        if cmdsize < 8 || off + cmdsize as usize > data.len() {
            break;
        }
        let cmdsize = cmdsize as usize;
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                if cmdsize >= seg_size {
                    let mut name = [0u8; 16];
                    if let Some(s) = data.get(off + 8..off + 24) {
                        name.copy_from_slice(s);
                    }
                    let (fileoff, filesize, maxprot, nsects) = if bits == 64 {
                        (
                            mach_rd64(data, off + 40, be).unwrap_or(0),
                            mach_rd64(data, off + 48, be).unwrap_or(0),
                            mach_rd32(data, off + 56, be).unwrap_or(0),
                            mach_rd32(data, off + 64, be).unwrap_or(0),
                        )
                    } else {
                        (
                            mach_rd32(data, off + 32, be).unwrap_or(0) as u64,
                            mach_rd32(data, off + 36, be).unwrap_or(0) as u64,
                            mach_rd32(data, off + 40, be).unwrap_or(0),
                            mach_rd32(data, off + 48, be).unwrap_or(0),
                        )
                    };
                    layout.segs.push(MachSeg {
                        name,
                        fileoff,
                        filesize,
                        maxprot,
                    });
                    let fits = (cmdsize - seg_size) / sect_size;
                    for j in 0..(nsects as usize).min(fits) {
                        let s = off + seg_size + j * sect_size;
                        let sect = if bits == 64 {
                            MachSect {
                                size: mach_rd64(data, s + 40, be).unwrap_or(0),
                                offset: mach_rd32(data, s + 48, be).unwrap_or(0),
                                flags: mach_rd32(data, s + 64, be).unwrap_or(0),
                            }
                        } else {
                            MachSect {
                                size: mach_rd32(data, s + 36, be).unwrap_or(0) as u64,
                                offset: mach_rd32(data, s + 40, be).unwrap_or(0),
                                flags: mach_rd32(data, s + 64, be).unwrap_or(0),
                            }
                        };
                        layout.sects.push(sect);
                    }
                }
            }
            LC_CODE_SIGNATURE if cmdsize >= 16 => {
                let dataoff = mach_rd32(data, off + 8, be).unwrap_or(0) as u64;
                let datasize = mach_rd32(data, off + 12, be).unwrap_or(0) as u64;
                // parse_signature: cs_present only when the super
                // blob header fits and its length is sane. The
                // super blob fields are big-endian (mach0_endian).
                if datasize >= 12
                    && dataoff <= data.len() as u64
                    && datasize <= data.len() as u64 - dataoff
                {
                    let super_len = mach_rd32(data, dataoff as usize + 4, true).unwrap_or(0) as u64;
                    if super_len >= 12 && super_len <= datasize {
                        layout.cs = Some((dataoff, datasize));
                    }
                }
            }
            _ => {}
        }
        off += cmdsize;
    }
    Some(layout)
}

/// `addlib`: append an LC_LOAD_DYLIB into zero header padding after
/// the load commands. Ok/Err carry the reference log line, if any.
fn mach_addlib(data: &mut [u8], bits: u32, lib: &str) -> Result<Option<String>, Option<String>> {
    let Some(l) = mach_layout(data, bits) else {
        return Err(None);
    };
    if lib.is_empty() {
        return Err(None);
    }
    let size = data.len() as u64;
    let off0 = l.cmds_off as u64;
    if off0 > size || l.sizeofcmds as u64 > size - off0 || l.ncmds == u32::MAX {
        return Err(None);
    }
    let end = off0 + l.sizeofcmds as u64;
    let mut limit = size;
    let alignment: u32 = if bits == 64 { 8 } else { 4 };
    let namelen = lib.len() + 1;
    if namelen > (u32::MAX - 24 - alignment) as usize {
        return Err(None);
    }
    let cmdsize = (24 + namelen as u32 + alignment - 1) & !(alignment - 1);
    if cmdsize > u32::MAX - l.sizeofcmds {
        return Err(None);
    }
    let mut duplicate = false;
    let mut signed_file = false;
    let mut sections: u32 = 0;
    let mut off = off0;
    for _ in 0..l.ncmds {
        if off > end || end - off < 8 {
            return Err(None);
        }
        let (Some(cmd), Some(len)) = (
            mach_rd32(data, off as usize, l.be),
            mach_rd32(data, off as usize + 4, l.be),
        ) else {
            return Err(None);
        };
        if len < 8 || len as u64 > end - off || len % alignment != 0 {
            return Err(None);
        }
        if matches!(
            cmd,
            LC_LOAD_DYLIB
                | LC_LOAD_WEAK_DYLIB
                | LC_REEXPORT_DYLIB
                | LC_LOAD_UPWARD_DYLIB
                | LC_LAZY_LOAD_DYLIB
        ) {
            if len < 24 {
                return Err(None);
            }
            let Some(nameoff) = mach_rd32(data, off as usize + 8, l.be) else {
                return Err(None);
            };
            if nameoff < 24 || nameoff >= len {
                return Err(None);
            }
            if namelen <= (len - nameoff) as usize
                && data
                    .get((off + nameoff as u64) as usize..(off + nameoff as u64) as usize + namelen)
                    == Some(
                        lib.as_bytes()
                            .iter()
                            .chain([0].iter())
                            .copied()
                            .collect::<Vec<u8>>()
                            .as_slice(),
                    )
            {
                duplicate = true;
            }
        }
        match cmd {
            LC_SEGMENT | LC_SEGMENT_64 => {
                let segsize: u32 = if cmd == LC_SEGMENT { 56 } else { 72 };
                let secsize: u32 = if cmd == LC_SEGMENT { 68 } else { 80 };
                if len < segsize {
                    return Err(None);
                }
                let Some(count) = mach_rd32(data, (off + segsize as u64 - 8) as usize, l.be) else {
                    return Err(None);
                };
                if count > (len - segsize) / secsize || count > u32::MAX - sections {
                    return Err(None);
                }
                sections += count;
            }
            LC_NOTE | LC_MAIN => {
                let field: u64 = if cmd == LC_NOTE { 24 } else { 8 };
                if (len as u64) < field + 16 {
                    return Err(None);
                }
                let Some(dataoff) = mach_rd64(data, (off + field) as usize, l.be) else {
                    return Err(None);
                };
                if dataoff != 0 {
                    limit = limit.min(dataoff);
                }
            }
            LC_CODE_SIGNATURE
            | LC_SEGMENT_SPLIT_INFO
            | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_DYLIB_CODE_SIGN_DRS
            | LC_LINKER_OPTIMIZATION_HINT
            | LC_DYLD_EXPORTS_TRIE
            | LC_DYLD_CHAINED_FIXUPS
            | LC_ENCRYPTION_INFO
            | LC_ENCRYPTION_INFO_64
            | LC_TWOLEVEL_HINTS => {
                if cmd == LC_CODE_SIGNATURE {
                    signed_file = true;
                }
                if len < 16 {
                    return Err(None);
                }
                let Some(dataoff) = mach_rd32(data, off as usize + 8, l.be) else {
                    return Err(None);
                };
                if dataoff != 0 {
                    limit = limit.min(dataoff as u64);
                }
            }
            LC_SYMTAB | LC_DYSYMTAB | LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                let count: u64 = match cmd {
                    LC_SYMTAB => 2,
                    LC_DYSYMTAB => 6,
                    _ => 5,
                };
                let start: u64 = if cmd == LC_DYSYMTAB { 32 } else { 8 };
                if (len as u64) < start + count * 8 {
                    return Err(None);
                }
                for j in 0..count {
                    let Some(dataoff) = mach_rd32(data, (off + start + j * 8) as usize, l.be)
                    else {
                        return Err(None);
                    };
                    if dataoff != 0 {
                        limit = limit.min(dataoff as u64);
                    }
                }
            }
            _ => {}
        }
        off += len as u64;
    }
    if off != end {
        return Err(None);
    }
    if duplicate {
        return Ok(None);
    }
    if l.sects.is_empty() || l.segs.is_empty() || sections as usize != l.sects.len() {
        return Err(None);
    }
    for sect in &l.sects {
        let typ = sect.flags & 0xff;
        // S_ZEROFILL / S_GB_ZEROFILL / S_THREAD_LOCAL_ZEROFILL
        if sect.size != 0 && typ != 0x1 && typ != 0xc && typ != 0x12 {
            limit = limit.min(sect.offset as u64);
        }
    }
    for seg in &l.segs {
        if seg.fileoff != 0 && seg.filesize != 0 {
            limit = limit.min(seg.fileoff);
        }
    }
    if l.sects.is_empty()
        || end > limit
        || cmdsize as u64 > limit - end
        || data
            .get(end as usize..end as usize + cmdsize as usize)
            .is_none()
    {
        return Err(Some(
            "ERROR: Not enough Mach-O header padding for library load command".to_string(),
        ));
    }
    if data[end as usize..end as usize + cmdsize as usize]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(Some(
            "ERROR: Mach-O header padding is not empty".to_string(),
        ));
    }
    let mut command = vec![0u8; cmdsize as usize];
    mach_wr32(&mut command, 0, l.be, LC_LOAD_DYLIB);
    mach_wr32(&mut command, 4, l.be, cmdsize);
    mach_wr32(&mut command, 8, l.be, 24);
    command[24..24 + namelen - 1].copy_from_slice(lib.as_bytes());
    data[end as usize..end as usize + cmdsize as usize].copy_from_slice(&command);
    mach_wr32(data, 16, l.be, l.ncmds + 1);
    mach_wr32(data, 20, l.be, l.sizeofcmds + cmdsize);
    Ok(signed_file.then(|| "WARN: Mach-O changed; code signature must be regenerated".to_string()))
}

pub fn write_mach0_addlib(data: &mut [u8], lib: &str) -> Result<Option<String>, Option<String>> {
    mach_addlib(data, 32, lib)
}

pub fn write_mach064_addlib(data: &mut [u8], lib: &str) -> Result<Option<String>, Option<String>> {
    mach_addlib(data, 64, lib)
}

/// `lib_weak`: flip LC_LOAD_DYLIB <-> LC_LOAD_WEAK_DYLIB for the
/// unique matching library load command.
fn mach_lib_weak(data: &mut [u8], bits: u32, lib: &str, weak: bool) -> Result<(), Option<String>> {
    let Some(l) = mach_layout(data, bits) else {
        return Err(None);
    };
    if lib.is_empty() {
        return Err(None);
    }
    let size = data.len() as u64;
    let mut off = l.cmds_off as u64;
    if off > size || l.sizeofcmds as u64 > size - off {
        return Err(None);
    }
    let end = off + l.sizeofcmds as u64;
    let mut found: Option<(u64, u32)> = None;
    for _ in 0..l.ncmds {
        if off > end || end - off < 8 {
            return Err(None);
        }
        let (Some(cmd), Some(cmdsize)) = (
            mach_rd32(data, off as usize, l.be),
            mach_rd32(data, off as usize + 4, l.be),
        ) else {
            return Err(None);
        };
        if cmdsize < 8 || cmdsize as u64 > end - off {
            return Err(None);
        }
        if cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB {
            if cmdsize < 24 {
                return Err(None);
            }
            let Some(nameoff) = mach_rd32(data, off as usize + 8, l.be) else {
                return Err(None);
            };
            if nameoff < 24 || nameoff >= cmdsize {
                return Err(None);
            }
            if lib.len() < (cmdsize - nameoff) as usize {
                let at = (off + nameoff as u64) as usize;
                let mut want = lib.as_bytes().to_vec();
                want.push(0);
                if data.get(at..at + want.len()) == Some(want.as_slice()) {
                    if found.is_some() {
                        return Err(Some(format!(
                            "ERROR: More than one Mach-O library load command matches {lib}"
                        )));
                    }
                    found = Some((off, cmd));
                }
            }
        }
        off += cmdsize as u64;
    }
    let Some((found_at, found_cmd)) = found else {
        return Err(Some(format!(
            "ERROR: Mach-O library load command not found: {lib}"
        )));
    };
    let new_cmd = if weak {
        LC_LOAD_WEAK_DYLIB
    } else {
        LC_LOAD_DYLIB
    };
    if found_cmd == new_cmd {
        return Ok(());
    }
    if mach_wr32(data, found_at as usize, l.be, new_cmd) {
        Ok(())
    } else {
        Err(None)
    }
}

pub fn write_mach0_lib_weak(data: &mut [u8], lib: &str, weak: bool) -> Result<(), Option<String>> {
    mach_lib_weak(data, 32, lib, weak)
}

pub fn write_mach064_lib_weak(
    data: &mut [u8],
    lib: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    mach_lib_weak(data, 64, lib, weak)
}

#[derive(Default)]
struct MachWeakEdit {
    sym_at: Option<usize>,
    sym_desc: u16,
    target_ordinal: u32,
    have_ordinal: bool,
    chain_at: Option<usize>,
    chain_value: u64,
    chain_width: usize,
    bind_at: Option<usize>,
    bind_value: u8,
    lazy_at: Option<usize>,
    lazy_value: u8,
}

fn mach_name_matches(data: &[u8], off: usize, available: usize, name: &str) -> bool {
    let namelen = name.len();
    let mut want = name.as_bytes().to_vec();
    want.push(0);
    if namelen < available && data.get(off..off + namelen + 1) == Some(want.as_slice()) {
        return true;
    }
    let mut want2 = vec![b'_'];
    want2.extend_from_slice(&want);
    namelen + 1 < available && data.get(off..off + namelen + 2) == Some(want2.as_slice())
}

fn mach_weak_skip_leb(data: &[u8], off: &mut usize, end: usize) -> bool {
    for _ in 0..10 {
        if *off >= end {
            return false;
        }
        let byte = match data.get(*off) {
            Some(&b) => b,
            None => return false,
        };
        *off += 1;
        if byte & 0x80 == 0 {
            return true;
        }
    }
    false
}

fn mach_weak_read_uleb(data: &[u8], off: &mut usize, end: usize) -> Option<u64> {
    let mut value: u64 = 0;
    for i in 0..10 {
        if *off >= end {
            return None;
        }
        let byte = *data.get(*off)?;
        *off += 1;
        if i == 9 && byte > 1 {
            return None;
        }
        value |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn mach_weak_bind_stream(
    data: &[u8],
    off: usize,
    length: usize,
    name: &str,
    edit: &mut MachWeakEdit,
    found: &mut Option<(usize, u8)>,
) -> Result<(), Option<String>> {
    if off > data.len() || length > data.len() - off {
        return Err(None);
    }
    let end = off + length;
    let mut off = off;
    let mut ordinal: u32 = 0;
    while off < end {
        let opcode_at = off;
        let Some(&byte) = data.get(off) else {
            return Err(None);
        };
        off += 1;
        let op = byte & 0xf0;
        let imm = byte & 0x0f;
        match op {
            0x00 | 0x50 | 0x90 | 0xb0 => {} // DONE/SET_TYPE/DO_BIND/ADD_ADDR_IMM
            0x10 => ordinal = imm as u32,
            0x30 => ordinal = if imm != 0 { 0xf0 | imm as u32 } else { 0 },
            0x20 => {
                let Some(value) = mach_weak_read_uleb(data, &mut off, end) else {
                    return Err(None);
                };
                if value > u16::MAX as u64 {
                    return Err(None);
                }
                ordinal = value as u32;
            }
            0x40 => {
                let str_at = off;
                loop {
                    if off == end {
                        return Err(None);
                    }
                    let Some(&ch) = data.get(off) else {
                        return Err(None);
                    };
                    off += 1;
                    if ch == 0 {
                        break;
                    }
                }
                if mach_name_matches(data, str_at, off - str_at, name) {
                    if found.is_some() || (edit.have_ordinal && edit.target_ordinal != ordinal) {
                        return Err(Some(format!("ERROR: Ambiguous Mach-O bind import: {name}")));
                    }
                    *found = Some((opcode_at, byte));
                    edit.target_ordinal = ordinal;
                    edit.have_ordinal = true;
                }
            }
            0x60 | 0x70 | 0x80 | 0xa0 => {
                if !mach_weak_skip_leb(data, &mut off, end) {
                    return Err(None);
                }
            }
            0xc0 => {
                if !mach_weak_skip_leb(data, &mut off, end)
                    || !mach_weak_skip_leb(data, &mut off, end)
                {
                    return Err(None);
                }
            }
            0xd0 => {
                if imm == 0 {
                    if !mach_weak_skip_leb(data, &mut off, end) {
                        return Err(None);
                    }
                } else if imm != 1 {
                    return Err(None);
                }
            }
            _ => return Err(None),
        }
    }
    Ok(())
}

/// `symbol_weak`: toggle the weak-import bit everywhere the import
/// is recorded: nlist N_WEAK_REF, chained-fixup import, and the
/// dyld bind/lazy opcode streams.
fn mach_symbol_weak(
    data: &mut [u8],
    bits: u32,
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    let Some(l) = mach_layout(data, bits) else {
        return Err(None);
    };
    if symbol.is_empty() {
        return Err(None);
    }
    // Locate the (unique) symtab / chained-fixups / dyld-info cmds.
    let size = data.len() as u64;
    let mut off = l.cmds_off as u64;
    if off > size || l.sizeofcmds as u64 > size - off {
        return Err(None);
    }
    let end = off + l.sizeofcmds as u64;
    let (mut symtab, mut fixups, mut dyldinfo) = (None, None, None);
    for _ in 0..l.ncmds {
        if off > end || end - off < 8 {
            return Err(None);
        }
        let (Some(cmd), Some(cmdsize)) = (
            mach_rd32(data, off as usize, l.be),
            mach_rd32(data, off as usize + 4, l.be),
        ) else {
            return Err(None);
        };
        if cmdsize < 8 || cmdsize as u64 > end - off {
            return Err(None);
        }
        let slot = match cmd {
            LC_SYMTAB => Some((&mut symtab, 24u32)),
            LC_DYLD_CHAINED_FIXUPS => Some((&mut fixups, 16)),
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => Some((&mut dyldinfo, 48)),
            _ => None,
        };
        if let Some((slot, minimum)) = slot {
            if slot.is_some() || cmdsize < minimum {
                return Err(None);
            }
            *slot = Some(off as usize);
        }
        off += cmdsize as u64;
    }
    let mut edit = MachWeakEdit::default();
    // Symtab.
    if let Some(cmd) = symtab {
        let fields = |i: usize| mach_rd32(data, cmd + 8 + i * 4, l.be);
        let (Some(symoff), Some(nsyms), Some(stroff), Some(strsize)) =
            (fields(0), fields(1), fields(2), fields(3))
        else {
            return Err(None);
        };
        let (symoff, nsyms, stroff, strsize) =
            (symoff as u64, nsyms as u64, stroff as u64, strsize as u64);
        let entry_size: u64 = if bits == 64 { 16 } else { 12 };
        if symoff > size
            || nsyms > (size - symoff) / entry_size
            || stroff > size
            || strsize > size - stroff
        {
            return Err(None);
        }
        for i in 0..nsyms {
            let at = (symoff + i * entry_size) as usize;
            let Some(strx) = mach_rd32(data, at, l.be) else {
                return Err(None);
            };
            let Some(&typ) = data.get(at + 4) else {
                return Err(None);
            };
            if typ & 0xe0 != 0 || typ & 0x0e != 0 || strx as u64 >= strsize {
                continue;
            }
            if !mach_name_matches(
                data,
                (stroff + strx as u64) as usize,
                (strsize - strx as u64) as usize,
                symbol,
            ) {
                continue;
            }
            if edit.sym_at.is_some() {
                return Err(Some(format!(
                    "ERROR: More than one Mach-O undefined symbol matches {symbol}"
                )));
            }
            edit.sym_at = Some(at + 6);
            edit.sym_desc = mach_rd16(data, at + 6, l.be).unwrap_or(0);
            edit.target_ordinal = (edit.sym_desc >> 8) as u32;
            edit.have_ordinal = true;
        }
    }
    // Chained fixups imports (little-endian regardless of header).
    if let Some(cmd) = fixups {
        let (Some(dataoff), Some(datasize)) = (
            mach_rd32(data, cmd + 8, l.be),
            mach_rd32(data, cmd + 12, l.be),
        ) else {
            return Err(None);
        };
        let (dataoff, datasize) = (dataoff as u64, datasize as u64);
        if dataoff > size || datasize > size - dataoff || datasize < 28 {
            return Err(None);
        }
        let hdr = dataoff as usize;
        let rd = |i: usize| mach_rd32(data, hdr + i, false).unwrap_or(0) as u64;
        let (imports_off, symbols_off, count) = (rd(8), rd(12), rd(16));
        let format = rd(20);
        let symbols_format = rd(24);
        let width: u64 = match format {
            3 => 16, // DYLD_CHAINED_IMPORT_ADDEND64
            2 => 8,  // DYLD_CHAINED_IMPORT_ADDEND
            1 => 4,  // DYLD_CHAINED_IMPORT
            _ => 0,
        };
        if width == 0
            || symbols_format != 0
            || imports_off > datasize
            || symbols_off > datasize
            || count > (datasize - imports_off) / width
        {
            return Err(None);
        }
        for i in 0..count {
            let at = (dataoff + imports_off + i * width) as usize;
            let headsize = if width == 16 { 8 } else { 4 };
            let value = if width == 16 {
                match mach_rd64(data, at, false) {
                    Some(v) => v,
                    None => return Err(None),
                }
            } else {
                match mach_rd32(data, at, false) {
                    Some(v) => v as u64,
                    None => return Err(None),
                }
            };
            let ordinal = if width == 16 {
                (value & 0xffff) as u32
            } else {
                (value & 0xff) as u32
            };
            let nameoff = if width == 16 { value >> 32 } else { value >> 9 };
            if nameoff >= datasize - symbols_off {
                return Err(None);
            }
            if !mach_name_matches(
                data,
                (dataoff + symbols_off + nameoff) as usize,
                (datasize - symbols_off - nameoff) as usize,
                symbol,
            ) {
                continue;
            }
            if edit.chain_at.is_some() || (edit.have_ordinal && ordinal != edit.target_ordinal) {
                return Err(Some(format!(
                    "ERROR: Ambiguous Mach-O chained import: {symbol}"
                )));
            }
            edit.chain_at = Some(at);
            edit.chain_value = value;
            edit.chain_width = headsize;
            edit.target_ordinal = ordinal;
            edit.have_ordinal = true;
        }
    }
    // Dyld bind/lazy streams.
    if let Some(cmd) = dyldinfo {
        let f = |i: usize| mach_rd32(data, cmd + 8 + i * 4, l.be).unwrap_or(0) as usize;
        let (bind_off, bind_size, lazy_off, lazy_size) = (f(2), f(3), f(6), f(7));
        let mut bind_found = None;
        if bind_size != 0 {
            mach_weak_bind_stream(
                data,
                bind_off,
                bind_size,
                symbol,
                &mut edit,
                &mut bind_found,
            )?;
        }
        if let Some((at, v)) = bind_found {
            edit.bind_at = Some(at);
            edit.bind_value = v;
        }
        let mut lazy_found = None;
        if lazy_size != 0 {
            mach_weak_bind_stream(
                data,
                lazy_off,
                lazy_size,
                symbol,
                &mut edit,
                &mut lazy_found,
            )?;
        }
        if let Some((at, v)) = lazy_found {
            edit.lazy_at = Some(at);
            edit.lazy_value = v;
        }
    }
    if edit.sym_at.is_none()
        && edit.chain_at.is_none()
        && edit.bind_at.is_none()
        && edit.lazy_at.is_none()
    {
        return Err(Some(format!("ERROR: Mach-O import not found: {symbol}")));
    }
    if let Some(at) = edit.sym_at {
        let desc = if weak {
            edit.sym_desc | 0x0040 // N_WEAK_REF
        } else {
            edit.sym_desc & !0x0040
        };
        if !mach_wr16(data, at, l.be, desc) {
            return Err(None);
        }
    }
    if let Some(at) = edit.chain_at {
        let mask: u64 = if edit.chain_width == 8 {
            1 << 16
        } else {
            1 << 8
        };
        let value = if weak {
            edit.chain_value | mask
        } else {
            edit.chain_value & !mask
        };
        let ok = if edit.chain_width == 8 {
            match data.get_mut(at..at + 8) {
                Some(s) => {
                    s.copy_from_slice(&value.to_le_bytes());
                    true
                }
                None => false,
            }
        } else {
            mach_wr32(data, at, false, value as u32)
        };
        if !ok {
            return Err(None);
        }
    }
    for (at, value) in [
        (edit.bind_at, edit.bind_value),
        (edit.lazy_at, edit.lazy_value),
    ] {
        if let Some(at) = at {
            let v = if weak { value | 1 } else { value & !1 };
            match data.get_mut(at) {
                Some(b) => *b = v,
                None => return Err(None),
            }
        }
    }
    Ok(())
}

pub fn write_mach0_symbol_weak(
    data: &mut [u8],
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    mach_symbol_weak(data, 32, symbol, weak)
}

pub fn write_mach064_symbol_weak(
    data: &mut [u8],
    symbol: &str,
    weak: bool,
) -> Result<(), Option<String>> {
    mach_symbol_weak(data, 64, symbol, weak)
}

/// `seg_perms`: patch initprot (and widen maxprot) of the named
/// segment. The reference stores `perms & 7` verbatim.
fn mach_seg_perms(
    data: &mut [u8],
    bits: u32,
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    let Some(l) = mach_layout(data, bits) else {
        return Err(None);
    };
    if l.segs.is_empty() {
        return Err(None);
    }
    let seg_lc = if bits == 64 {
        LC_SEGMENT_64
    } else {
        LC_SEGMENT
    };
    let mut off = l.cmds_off;
    let mut seg_idx = 0usize;
    for _ in 0..l.ncmds {
        let (Some(cmd), Some(cmdsize)) =
            (mach_rd32(data, off, l.be), mach_rd32(data, off + 4, l.be))
        else {
            return Err(None);
        };
        if cmdsize == 0 {
            return Err(None);
        }
        if cmd == seg_lc {
            if seg_idx >= l.segs.len() {
                return Err(None);
            }
            let segname = &l.segs[seg_idx].name;
            let matches = name.len() <= 16
                && segname[..name.len()] == *name.as_bytes()
                && (name.len() == 16 || segname[name.len()] == 0);
            if matches {
                let new_initprot = perms as u32 & 7;
                let new_maxprot = l.segs[seg_idx].maxprot | new_initprot;
                let (maxprot_off, initprot_off) = if bits == 64 {
                    (off + 56, off + 60)
                } else {
                    (off + 40, off + 44)
                };
                mach_wr32(data, maxprot_off, l.be, new_maxprot);
                mach_wr32(data, initprot_off, l.be, new_initprot);
                return Ok((new_initprot, initprot_off));
            }
            seg_idx += 1;
        }
        off += cmdsize as usize;
    }
    Err(None)
}

pub fn write_mach0_seg_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    mach_seg_perms(data, 32, name, perms)
}

pub fn write_mach064_seg_perms(
    data: &mut [u8],
    name: &str,
    perms: i32,
) -> Result<(u32, usize), Option<String>> {
    mach_seg_perms(data, 64, name, perms)
}

fn mach_hash(name: &str, data: &[u8]) -> Vec<u8> {
    let kind = match name {
        "sha256" => r2hash::HashKind::Sha256,
        "sha384" => r2hash::HashKind::Sha384,
        "sha512" => r2hash::HashKind::Sha512,
        _ => r2hash::HashKind::Sha1,
    };
    r2hash::hash_bytes(kind, data)
}

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One CodeDirectory blob: verify (and with `fix`, rewrite) every
/// code-slot page hash. Returns mismatches, or -1 when the blob is
/// not a usable CodeDirectory.
fn mach_code_directory_checksum(
    data: &mut [u8],
    report: &mut String,
    log: &mut String,
    paddr: usize,
    blob_size: u32,
    fix: bool,
) -> i32 {
    if blob_size < 44 {
        return -1;
    }
    let Some(header) = data.get(paddr..paddr + (blob_size as usize).min(88)) else {
        return -1;
    };
    if header.len() < 44 {
        return -1;
    }
    let be32 = |i: usize| mach_rd32(header, i, true).unwrap_or(0);
    let length = be32(4);
    let version = be32(8);
    let flags = be32(12);
    let hash_offset = be32(16);
    let ident_offset = be32(20);
    let code_slots = be32(28);
    let code_limit = be32(32);
    let hash_size = header[36] as usize;
    let hash_type = header[37];
    let page_shift = header[39];
    let page_size: u64 = if page_shift != 0 {
        1u64 << page_shift.min(63)
    } else {
        code_limit as u64
    };
    let valid = be32(0) == 0xfade_0c02
        && length <= blob_size
        && hash_size > 0
        && hash_size <= length as usize
        && (hash_offset as u64) <= length as u64 - hash_size as u64
        && page_shift < 32
        && page_size > 0
        && page_size <= data.len() as u64;
    if !valid {
        return -1;
    }
    let hash_name = match hash_type {
        2 | 3 => "sha256",
        4 => "sha384",
        5 => "sha512",
        _ => "sha1",
    };
    let ident = if ident_offset < length {
        let at = paddr + ident_offset as usize;
        let raw: Vec<u8> = data
            .get(at..)
            .map(|s| s.iter().take_while(|&&b| b != 0).copied().collect())
            .unwrap_or_default();
        // r_str_filter: non-printable bytes become '.'-ish; keep the
        // printable ASCII the reference would print.
        raw.iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect::<String>()
    } else {
        String::new()
    };
    report.push_str(&format!(
        "codedirectory 0x{paddr:08x} version=0x{version:x} flags=0x{flags:x} ident={ident} hash={hash_name} pagesize={page_size} codelimit=0x{code_limit:x}\n"
    ));
    let mut mismatches = 0i32;
    for slot in 0..code_slots {
        let page_offset = slot as u64 * page_size;
        let hash_at = hash_offset as u64 + slot as u64 * hash_size as u64;
        if hash_at > length as u64 - hash_size as u64 || page_offset >= code_limit as u64 {
            log.push_str(&format!("WARN: Code slot {slot} is out of bounds\n"));
            mismatches += 1;
            break;
        }
        let page_length = page_size.min(code_limit as u64 - page_offset) as usize;
        let Some(page) = data.get(page_offset as usize..page_offset as usize + page_length) else {
            mismatches += 1;
            break;
        };
        let digest = mach_hash(hash_name, page);
        if digest.len() < hash_size {
            mismatches += 1;
            break;
        }
        let computed = &digest[..hash_size];
        let at = paddr + hash_at as usize;
        let Some(stored) = data.get(at..at + hash_size).map(|s| s.to_vec()) else {
            mismatches += 1;
            break;
        };
        if stored == computed {
            report.push_str(&format!("{hash_name} 0x{at:08x} {} ok\n", hex_str(&stored)));
        } else if fix {
            data[at..at + hash_size].copy_from_slice(computed);
            report.push_str(&format!(
                "{hash_name} 0x{at:08x} {} fixed\n",
                hex_str(computed)
            ));
            mismatches += 1;
        } else {
            report.push_str(&format!(
                "{hash_name} 0x{at:08x} {} bad {}\n",
                hex_str(&stored),
                hex_str(computed)
            ));
            mismatches += 1;
        }
    }
    if let Some(blob) = data.get(paddr..paddr + length as usize) {
        let digest = mach_hash(hash_name, blob);
        if !digest.is_empty() {
            report.push_str(&format!("cdhash 0x{paddr:08x} {}\n", hex_str(&digest)));
        }
    }
    mismatches
}

/// `checksum`: walk the embedded-signature super blob's
/// CodeDirectory slots. `None` is the reference's -1 (no usable
/// LC_CODE_SIGNATURE). Returns (mismatches, report, log).
fn mach_checksum(data: &mut [u8], bits: u32, fix: bool) -> Option<(i32, String, String)> {
    let l = mach_layout(data, bits)?;
    let (base, cs_size) = l.cs?;
    let base = base as usize;
    if cs_size < 12 {
        return None;
    }
    let super_magic = mach_rd32(data, base, true)?;
    let super_length = mach_rd32(data, base + 4, true)?;
    let super_count = mach_rd32(data, base + 8, true)?;
    if super_magic != 0xfade_0cc0 || super_length < 12 || super_length as u64 > cs_size {
        return None;
    }
    let max_blobs = (super_length - 12) / 8;
    let blobs = super_count.min(max_blobs);
    let mut report = String::new();
    let mut log = String::new();
    let mut mismatches = -1i32;
    for i in 0..blobs {
        let index_at = base + 12 + i as usize * 8;
        let (Some(slot_type), Some(blob_offset)) = (
            mach_rd32(data, index_at, true),
            mach_rd32(data, index_at + 4, true),
        ) else {
            break;
        };
        let is_cd = slot_type == 0 || (0x1000..0x1005).contains(&slot_type);
        if !is_cd || blob_offset >= super_length {
            continue;
        }
        let bad = mach_code_directory_checksum(
            data,
            &mut report,
            &mut log,
            base + blob_offset as usize,
            super_length - blob_offset,
            fix,
        );
        if bad >= 0 {
            mismatches = mismatches.max(0) + bad;
        }
    }
    if mismatches < 0 {
        // Reference returns -1 but keeps whatever report accumulated;
        // the CLI prints it before the error. Surface both.
        return Some((-1, report, log));
    }
    Some((mismatches, report, log))
}

pub fn write_mach0_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String, String)> {
    mach_checksum(data, 32, fix)
}

pub fn write_mach064_checksum(data: &mut [u8], fix: bool) -> Option<(i32, String, String)> {
    mach_checksum(data, 64, fix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(bits: u32, checksum: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        let opt_size: u16 = if bits == 64 { 240 } else { 224 };
        d[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        let opt = 0x98;
        let magic: u16 = if bits == 64 { 0x20b } else { 0x10b };
        d[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        d[opt + 64..opt + 68].copy_from_slice(&checksum.to_le_bytes());
        let sec = opt + opt_size as usize;
        d[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        d[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        for (i, b) in d.iter_mut().enumerate().skip(0x200) {
            *b = (i * 7 % 251) as u8;
        }
        d
    }

    #[test]
    fn pe_scn_perms_and_checksum() {
        let mut d = pe(32, 0);
        assert_eq!(
            write_pe_scn_perms(&mut d, ".text", PERM_R | PERM_W | PERM_X),
            Some((0xe000_0020, 0x19c))
        );
        assert_eq!(write_pe_scn_perms(&mut d, ".nope", PERM_R), None);
        // The 64-bit plugin does not claim a PE32.
        assert_eq!(write_pe64_scn_perms(&mut d, ".text", PERM_R), None);
        let mut d = pe(32, 0);
        assert_eq!(
            write_pe_checksum(&mut d, false),
            Some((0, "pe 0x000000d8 00000000 unset\n".to_string()))
        );
        let mut d = pe(32, 0xdead_beef);
        let (n, report) = write_pe_checksum(&mut d, false).unwrap();
        assert_eq!(n, 1);
        assert!(
            report.starts_with("pe 0x000000d8 efbeadde bad "),
            "{report}"
        );
        let (n, report) = write_pe_checksum(&mut d, true).unwrap();
        assert_eq!(n, 1);
        assert!(report.ends_with(" fixed\n"), "{report}");
        let (n, report) = write_pe_checksum(&mut d, false).unwrap();
        assert_eq!(n, 0);
        assert!(report.ends_with(" ok\n"), "{report}");
    }

    #[test]
    fn pe64_scn_perms_and_checksum() {
        let mut d = pe(64, 0);
        let sec = 0x98 + 240;
        assert_eq!(
            write_pe64_scn_perms(&mut d, ".text", PERM_R),
            Some((0x4000_0020, sec + 36))
        );
        assert_eq!(write_pe_scn_perms(&mut d, ".text", PERM_R), None);
        let (n, report) = write_pe64_checksum(&mut d, true).unwrap();
        assert_eq!(n, 1);
        assert!(report.starts_with("pe 0x000000d8 "), "{report}");
        assert_eq!(write_pe_checksum(&mut d, false), None);
        assert_eq!(write_pe64_checksum(&mut pe(64, 0), false).unwrap().0, 0);
    }
    fn elf(bits: u32) -> Vec<u8> {
        // Minimal ET_DYN: LOAD+DYNAMIC, .text/.dynsym/.dynstr/
        // .dynamic/.shstrtab, DT_NEEDED/RPATH/CHECKSUM, one
        // undefined GLOBAL import "foo".
        let word = if bits == 64 { 8 } else { 4 };
        let ehsize = if bits == 64 { 64 } else { 52 };
        let phsize = if bits == 64 { 56 } else { 32 };
        let shsize = if bits == 64 { 64 } else { 40 };
        let dynsize = word * 2;
        let symsize = if bits == 64 { 24 } else { 16 };
        let text_off = 0x200usize;
        let dynsym_off = 0x240usize;
        let dynstr: &[u8] = b"\0libfoo.so\0/tmp/rpath\0foo\0";
        let dynstr_off = dynsym_off + 2 * symsize;
        let dynamic_off = (dynstr_off + dynstr.len() + 7) & !7;
        let ndyn = 8usize;
        let shstr: &[u8] = b"\0.text\0.dynsym\0.dynstr\0.dynamic\0.shstrtab\0";
        let shstr_off = dynamic_off + ndyn * dynsize;
        let shoff = (shstr_off + shstr.len() + 7) & !7;
        let size = shoff + 6 * shsize;
        let mut d = vec![0u8; size];
        d[0..4].copy_from_slice(b"\x7fELF");
        d[4] = if bits == 64 { 2 } else { 1 };
        d[5] = 1;
        d[6] = 1;
        let put = |d: &mut Vec<u8>, off: usize, len: usize, v: u64| {
            elf_wr(d, off, len, false, v);
        };
        put(&mut d, 16, 2, 3);
        put(&mut d, 18, 2, if bits == 64 { 0x3e } else { 0x28 });
        put(&mut d, 20, 4, 1);
        put(&mut d, 24, word, 0x300);
        put(&mut d, 24 + word, word, ehsize as u64);
        put(&mut d, 24 + 2 * word, word, shoff as u64);
        for (i, v) in [ehsize, phsize, 2, shsize, 6, 5].iter().enumerate() {
            put(&mut d, 28 + 3 * word + 2 * i, 2, *v as u64);
        }
        let load = ElfPhdr {
            p_type: 1,
            p_flags: 5,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: size as u64,
            p_memsz: size as u64,
            p_align: 0x1000,
        };
        elf_write_phdr(&mut d, ehsize, bits, false, &load);
        let dynamic = ElfPhdr {
            p_type: 2,
            p_flags: 6,
            p_offset: dynamic_off as u64,
            p_vaddr: dynamic_off as u64,
            p_paddr: dynamic_off as u64,
            p_filesz: (ndyn * dynsize) as u64,
            p_memsz: (ndyn * dynsize) as u64,
            p_align: word as u64,
        };
        elf_write_phdr(&mut d, ehsize + phsize, bits, false, &dynamic);
        for (i, b) in d
            .iter_mut()
            .enumerate()
            .take(text_off + 0x40)
            .skip(text_off)
        {
            *b = (i * 7 % 251) as u8;
        }
        // dynsym[1]: GLOBAL FUNC undefined "foo" (name offset 22).
        let sym = dynsym_off + symsize;
        put(&mut d, sym, 4, 22);
        if bits == 64 {
            d[sym + 4] = 0x12;
        } else {
            d[sym + 12] = 0x12;
        }
        d[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);
        let dyn_entries: [(u64, u64); 8] = [
            (1, 1),
            (15, 11),
            (5, dynstr_off as u64),
            (10, dynstr.len() as u64),
            (6, dynsym_off as u64),
            (11, symsize as u64),
            (0x6fff_fdf8, 0x1234),
            (0, 0),
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            put(&mut d, dynamic_off + i * dynsize, word, *tag);
            put(&mut d, dynamic_off + i * dynsize + word, word, *val);
        }
        d[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);
        let secs: [(u32, u64, u64, u64, u32); 6] = [
            (0, 0, 0, 0, 0),
            (1, 0x6, text_off as u64, 0x40, 0),
            (11, 0x2, dynsym_off as u64, (2 * symsize) as u64, 3),
            (3, 0x2, dynstr_off as u64, dynstr.len() as u64, 0),
            (6, 0x3, dynamic_off as u64, (ndyn * dynsize) as u64, 3),
            (3, 0, shstr_off as u64, shstr.len() as u64, 0),
        ];
        let names: [&[u8]; 6] = [
            b"",
            b".text",
            b".dynsym",
            b".dynstr",
            b".dynamic",
            b".shstrtab",
        ];
        for (i, (typ, flags, off, sz, link)) in secs.iter().enumerate() {
            let name = if names[i].is_empty() {
                0
            } else {
                shstr
                    .windows(names[i].len())
                    .position(|w| w == names[i])
                    .unwrap() as u32
            };
            let sh = ElfShdr {
                sh_name: name,
                sh_type: *typ,
                sh_flags: *flags,
                sh_addr: *off,
                sh_offset: *off,
                sh_size: *sz,
                sh_link: *link,
                sh_info: if *typ == 11 { 1 } else { 0 },
                sh_addralign: word as u64,
                sh_entsize: 0,
            };
            elf_write_shdr(&mut d, shoff + i * shsize, bits, false, &sh);
        }
        d
    }

    #[test]
    fn elf64_write_ops() {
        let mut d = elf(64);
        assert_eq!(
            write_elf64_scn_perms(&mut d, ".text", PERM_R | PERM_W),
            Ok((0x3, elf_layout(&d, 64).unwrap().e_shoff as usize + 64 + 8))
        );
        assert_eq!(write_elf_scn_perms(&mut d, ".text", PERM_R), Err(None));
        assert!(write_elf64_seg_perms(&mut d, "LOAD0", PERM_R | PERM_W | PERM_X).is_ok());
        assert_eq!(write_elf64_seg_perms(&mut d, "NOPE", PERM_R), Err(None));
        assert_eq!(
            write_elf64_entry(&mut d, 0x401000).as_deref(),
            Some("wv8 0x401000 @ 0x18\n")
        );
        // Checksum: bad, fix, ok.
        let (n, report) = write_elf64_checksum(&mut d, false).unwrap();
        assert_eq!(n, 1);
        assert!(report.contains(" bad "), "{report}");
        assert_eq!(write_elf64_checksum(&mut d, true).unwrap().0, 1);
        assert_eq!(write_elf64_checksum(&mut d, false).unwrap().0, 0);
        // RPATH blanking at the API level.
        assert!(write_elf64_rpath_del(&mut d));
        assert!(!d.windows(10).any(|w| w == b"/tmp/rpath"));
        // Symbol weak/strong.
        assert_eq!(write_elf64_symbol_weak(&mut d, "foo", true), Ok(()));
        assert_eq!(write_elf64_symbol_weak(&mut d, "foo", false), Ok(()));
        assert!(
            write_elf64_symbol_weak(&mut d, "nope", true)
                .unwrap_err()
                .unwrap()
                .contains("not found")
        );
        // Addlib: new, then already-needed no-op.
        let mut v = d.clone();
        assert!(write_elf64_addlib(&mut v, "libnew.so"));
        assert!(v.windows(9).any(|w| w == b"libnew.so"));
        let len = v.len();
        assert!(write_elf64_addlib(&mut v, "libfoo.so"));
        assert_eq!(v.len(), len);
        // Resize .text by 0x40.
        let mut v = elf(64);
        let (delta, log) = write_elf64_scn_resize(&mut v, ".text", 0x80);
        assert_eq!(delta, Some(0x40));
        assert!(log.contains("File size delta: 64"), "{log}");
        assert_eq!(v.len(), elf(64).len() + 0x40);
        let (delta, log) = write_elf64_scn_resize(&mut elf(64), ".text", 0x10);
        assert_eq!(delta, None);
        assert!(log.contains("Shrinking"), "{log}");
    }

    #[test]
    fn elf32_write_ops() {
        let mut d = elf(32);
        assert!(write_elf_scn_perms(&mut d, ".text", PERM_R | PERM_X).is_ok());
        assert_eq!(write_elf64_scn_perms(&mut d, ".text", PERM_R), Err(None));
        assert!(write_elf_seg_perms(&mut d, "DYNAMIC", PERM_R).is_ok());
        assert_eq!(
            write_elf_entry(&mut d, 0x8048000).as_deref(),
            Some("wv4 0x8048000 @ 0x18\n")
        );
        assert_eq!(write_elf_checksum(&mut d, true).unwrap().0, 1);
        assert_eq!(write_elf_checksum(&mut d, false).unwrap().0, 0);
        assert_eq!(write_elf_symbol_weak(&mut d, "foo", true), Ok(()));
        let mut v = d.clone();
        assert!(write_elf_addlib(&mut v, "libnew.so"));
        let (delta, _) = write_elf_scn_resize(&mut elf(32), ".text", 0x80);
        assert_eq!(delta, Some(0x40));
    }
    fn macho(bits: u32) -> Vec<u8> {
        // Minimal thin Mach-O: __TEXT segment + __text section,
        // one LC_LOAD_DYLIB, symtab with undefined _foo, dyld bind
        // stream for _foo, zero padding up to the section at 0x400.
        let mut d = vec![0u8; 0x800];
        let hdr = if bits == 64 { 32 } else { 28 };
        d[0..4].copy_from_slice(if bits == 64 {
            b"\xcf\xfa\xed\xfe"
        } else {
            b"\xce\xfa\xed\xfe"
        });
        let put = |d: &mut Vec<u8>, off: usize, v: u32| {
            d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut d, 4, if bits == 64 { 0x0100_000c } else { 12 });
        put(&mut d, 12, 2);
        let mut cmds: Vec<u8> = Vec::new();
        if bits == 64 {
            let mut seg = vec![0u8; 72 + 80];
            seg[0..4].copy_from_slice(&0x19u32.to_le_bytes());
            seg[4..8].copy_from_slice(&(152u32).to_le_bytes());
            seg[8..14].copy_from_slice(b"__TEXT");
            seg[40..48].copy_from_slice(&0u64.to_le_bytes());
            seg[48..56].copy_from_slice(&0x400u64.to_le_bytes());
            seg[56..60].copy_from_slice(&5u32.to_le_bytes());
            seg[60..64].copy_from_slice(&5u32.to_le_bytes());
            seg[64..68].copy_from_slice(&1u32.to_le_bytes());
            seg[72..78].copy_from_slice(b"__text");
            seg[88..94].copy_from_slice(b"__TEXT");
            seg[112..120].copy_from_slice(&0x40u64.to_le_bytes());
            seg[120..124].copy_from_slice(&0x400u32.to_le_bytes());
            cmds.extend_from_slice(&seg);
        } else {
            let mut seg = vec![0u8; 56 + 68];
            seg[0..4].copy_from_slice(&1u32.to_le_bytes());
            seg[4..8].copy_from_slice(&(124u32).to_le_bytes());
            seg[8..14].copy_from_slice(b"__TEXT");
            seg[36..40].copy_from_slice(&0x400u32.to_le_bytes());
            seg[40..44].copy_from_slice(&5u32.to_le_bytes());
            seg[44..48].copy_from_slice(&5u32.to_le_bytes());
            seg[48..52].copy_from_slice(&1u32.to_le_bytes());
            seg[56..62].copy_from_slice(b"__text");
            seg[72..78].copy_from_slice(b"__TEXT");
            seg[92..96].copy_from_slice(&0x40u32.to_le_bytes());
            seg[96..100].copy_from_slice(&0x400u32.to_le_bytes());
            cmds.extend_from_slice(&seg);
        }
        let lib = b"/usr/lib/libfoo.dylib\0";
        let a = if bits == 64 { 8 } else { 4 };
        let dylib_size = (24 + lib.len() + a - 1) & !(a - 1);
        let mut dy = vec![0u8; dylib_size];
        dy[0..4].copy_from_slice(&0xcu32.to_le_bytes());
        dy[4..8].copy_from_slice(&(dylib_size as u32).to_le_bytes());
        dy[8..12].copy_from_slice(&24u32.to_le_bytes());
        dy[24..24 + lib.len()].copy_from_slice(lib);
        cmds.extend_from_slice(&dy);
        // LC_SYMTAB: one undefined _foo at 0x600, strings at 0x640.
        let mut sym = vec![0u8; 24];
        for (i, v) in [0x2u32, 24, 0x600, 1, 0x640, 6].iter().enumerate() {
            sym[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        cmds.extend_from_slice(&sym);
        // LC_DYLD_INFO_ONLY: bind stream at 0x680.
        let bind: &[u8] = b"\x11\x40_foo\0\x90\x00";
        d[0x680..0x680 + bind.len()].copy_from_slice(bind);
        let mut info = vec![0u8; 48];
        for (i, v) in [
            0x8000_0022u32,
            48,
            0,
            0,
            0x680,
            bind.len() as u32,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
        .iter()
        .enumerate()
        {
            info[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        cmds.extend_from_slice(&info);
        put(&mut d, 16, 4);
        put(&mut d, 20, cmds.len() as u32);
        d[hdr..hdr + cmds.len()].copy_from_slice(&cmds);
        // nlist: strx=1, type=N_EXT|N_UNDF, desc=ordinal 1.
        put(&mut d, 0x600, 1);
        d[0x604] = 0x01;
        d[0x606..0x608].copy_from_slice(&0x0100u16.to_le_bytes());
        d[0x640..0x646].copy_from_slice(b"\0_foo\0");
        d
    }

    #[test]
    fn mach064_write_ops() {
        let mut d = macho(64);
        // The 32-bit plugin does not claim a Mach-O 64.
        assert!(write_mach0_addlib(&mut d.clone(), "/usr/lib/libx.dylib").is_err());
        let log = write_mach064_addlib(&mut d, "/usr/lib/libnew.dylib").unwrap();
        assert_eq!(log, None);
        assert!(d.windows(8).any(|w| w == b"libnew.d"));
        // Duplicate add is a no-op success.
        assert!(write_mach064_addlib(&mut d, "/usr/lib/libfoo.dylib").is_ok());
        // Lib weak/strong.
        assert_eq!(
            write_mach064_lib_weak(&mut d, "/usr/lib/libfoo.dylib", true),
            Ok(())
        );
        assert_eq!(
            write_mach064_lib_weak(&mut d, "/usr/lib/libfoo.dylib", false),
            Ok(())
        );
        assert!(
            write_mach064_lib_weak(&mut d, "/usr/lib/libnope.dylib", true)
                .unwrap_err()
                .unwrap()
                .contains("not found")
        );
        // Symbol weak flips nlist desc and the bind opcode flag.
        assert_eq!(write_mach064_symbol_weak(&mut d, "foo", true), Ok(()));
        assert_eq!(mach_rd16(&d, 0x606, false), Some(0x0140));
        assert_eq!(d[0x681], 0x41);
        assert_eq!(write_mach064_symbol_weak(&mut d, "foo", false), Ok(()));
        assert_eq!(mach_rd16(&d, 0x606, false), Some(0x0100));
        assert_eq!(d[0x681], 0x40);
        assert!(
            write_mach064_symbol_weak(&mut d, "nope", true)
                .unwrap_err()
                .unwrap()
                .contains("not found")
        );
        // Seg perms stores perms & 7 verbatim (reference quirk).
        let (initprot, _) =
            write_mach064_seg_perms(&mut d, "__TEXT", PERM_R | PERM_W | PERM_X).unwrap();
        assert_eq!(initprot, 7);
        assert_eq!(write_mach064_seg_perms(&mut d, "__NOPE", PERM_R), Err(None));
        // No code signature: checksum is the reference's -1.
        assert_eq!(write_mach064_checksum(&mut d, false), None);
    }

    #[test]
    fn mach0_write_ops() {
        let mut d = macho(32);
        assert!(write_mach064_addlib(&mut d.clone(), "/usr/lib/libx.dylib").is_err());
        assert!(write_mach0_addlib(&mut d, "/usr/lib/libnew.dylib").is_ok());
        assert_eq!(
            write_mach0_lib_weak(&mut d, "/usr/lib/libfoo.dylib", true),
            Ok(())
        );
        assert_eq!(write_mach0_symbol_weak(&mut d, "foo", true), Ok(()));
        assert_eq!(mach_rd16(&d, 0x606, false), Some(0x0140));
        assert!(write_mach0_seg_perms(&mut d, "__TEXT", PERM_R).is_ok());
        assert_eq!(write_mach0_checksum(&mut d, false), None);
    }
}

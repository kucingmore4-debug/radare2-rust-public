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
}

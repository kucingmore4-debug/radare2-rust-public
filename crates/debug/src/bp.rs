//! Software-breakpoint plugins (`libr/bp/p/bp_*.c`): the per-arch
//! breakpoint byte sequences the reference's debugger writes when
//! setting a software breakpoint.
//!
//! Each plugin is a pure data table: entries of (bits, length,
//! endianness, bytes), transcribed verbatim from the reference
//! sources (including the commented-out entries, which are NOT in
//! the tables). `breakpoint_bytes` mirrors the reference's
//! `r_bp_get_bytes` selection: entries whose `bits` is nonzero must
//! match the requested bits exactly (`bits == 0` matches any),
//! the entry length must equal the requested length and the
//! endianness must match; when nothing matches and the requested
//! length is not 4, it retries with length 4; when that also
//! fails, it pads with repetitions of the plugin's first entry
//! over the retried length (returning `None` when that length is
//! not a multiple of the first entry's length).

/// One breakpoint encoding from a plugin table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpEntry {
    /// Address size this entry applies to; 0 matches any bits.
    pub bits: u32,
    /// Length of the breakpoint sequence in bytes.
    pub len: usize,
    /// True for the big-endian encoding, false for little-endian.
    pub big_endian: bool,
    /// The breakpoint bytes.
    pub bytes: &'static [u8],
}

/// One breakpoint plugin: a name, the arch it applies to, and its
/// table (in reference order; the terminating all-zero entry is
/// omitted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpPlugin {
    pub name: &'static str,
    pub arch: &'static str,
    pub entries: &'static [BpEntry],
}

const fn e(bits: u32, len: usize, big_endian: bool, bytes: &'static [u8]) -> BpEntry {
    BpEntry {
        bits,
        len,
        big_endian,
        bytes,
    }
}

/// All nine reference breakpoint plugins, in `libr/bp/p/` order.
pub static BP_PLUGINS: &[BpPlugin] = &[
    BpPlugin {
        name: "arm",
        arch: "arm",
        entries: &[
            e(64, 4, false, &[0x00, 0x00, 0x20, 0xd4]),
            e(64, 4, true, &[0xd4, 0x20, 0x00, 0x00]),
            e(32, 4, false, &[0xf0, 0x01, 0xf0, 0xe7]),
            e(32, 4, true, &[0xe7, 0xf0, 0x01, 0xf0]),
            e(16, 2, false, &[0x01, 0xbe]),
            e(16, 2, true, &[0xbe, 0x01]),
            e(16, 2, false, &[0xfe, 0xdf]),
            e(16, 2, true, &[0xdf, 0xfe]),
            e(16, 4, false, &[0xff, 0xff, 0xff, 0xff]),
            e(16, 4, true, &[0xff, 0xff, 0xff, 0xff]),
        ],
    },
    BpPlugin {
        name: "bf",
        arch: "bf",
        entries: &[e(0, 1, false, &[0xff]), e(0, 1, false, &[0x00])],
    },
    BpPlugin {
        name: "mips",
        arch: "mips",
        entries: &[
            e(32, 4, false, &[0x0d, 0x00, 0x00, 0x00]),
            e(32, 4, true, &[0x00, 0x00, 0x00, 0x0d]),
            e(64, 4, false, &[0x0d, 0x00, 0x00, 0x00]),
            e(64, 4, true, &[0x00, 0x00, 0x00, 0x0d]),
        ],
    },
    BpPlugin {
        name: "null",
        arch: "null",
        entries: &[],
    },
    BpPlugin {
        name: "ppc",
        arch: "ppc",
        entries: &[
            // The reference uses the illegal instruction 0x0d000000
            // as a software trap, not the standard `tw 31,0,0`.
            e(32, 4, false, &[0x00, 0x00, 0x00, 0x0d]),
            e(32, 4, true, &[0x0d, 0x00, 0x00, 0x00]),
        ],
    },
    BpPlugin {
        name: "riscv",
        arch: "riscv",
        entries: &[
            e(32, 2, false, &[0x02, 0x90]),
            e(64, 4, false, &[0x02, 0x90, 0x02, 0x90]),
        ],
    },
    BpPlugin {
        name: "s390",
        arch: "s390",
        entries: &[
            e(32, 2, false, &[0x00, 0x01]),
            e(64, 2, false, &[0x00, 0x01]),
            e(64, 4, false, &[0x00, 0x01, 0x00, 0x01]),
        ],
    },
    BpPlugin {
        name: "sh",
        arch: "sh",
        entries: &[
            e(32, 2, false, &[0x20, 0xc3]),
            e(32, 2, true, &[0xc3, 0x20]),
        ],
    },
    BpPlugin {
        name: "x86",
        arch: "x86",
        entries: &[e(0, 1, false, &[0xcc]), e(0, 2, false, &[0xcd, 0x03])],
    },
];

/// Find the breakpoint plugin for an arch (by plugin name, which is
/// also the `arch` field in every reference plugin).
pub fn bp_plugin(arch: &str) -> Option<&'static BpPlugin> {
    BP_PLUGINS.iter().find(|p| p.arch == arch)
}

/// The breakpoint bytes for `arch` at `bits` address size,
/// `len` bytes long, in the requested endianness — mirroring
/// `r_bp_get_bytes` (see the module docs). Returns `None` when the
/// arch has no plugin or no entry can cover the requested length.
/// On a direct match the result is exactly `len` bytes; on the
/// pad fallback (no entry matched, even after the length-4 retry)
/// it is 4 bytes of the plugin's first entry tiled — the reference
/// pads with the retried length, not the requested one.
pub fn breakpoint_bytes(arch: &str, bits: u32, len: usize, big_endian: bool) -> Option<Vec<u8>> {
    let plugin = bp_plugin(arch)?;
    // First try the requested length, then (once) length 4.
    let mut try_len = len;
    let mut retried = false;
    loop {
        for entry in plugin.entries {
            if entry.bits != 0 && entry.bits != bits {
                continue;
            }
            if entry.len == try_len && entry.big_endian == big_endian {
                return Some(entry.bytes.to_vec());
            }
        }
        if !retried && try_len != 4 {
            try_len = 4;
            retried = true;
            continue;
        }
        break;
    }
    // No match: pad with repetitions of the first entry, over the
    // retried length (4 when the retry ran, else the requested one).
    let first = plugin.entries.first()?;
    if !try_len.is_multiple_of(first.len) {
        return None;
    }
    let mut out = Vec::with_capacity(try_len);
    while out.len() < try_len {
        out.extend_from_slice(first.bytes);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_nine_plugins_present() {
        let names: Vec<&str> = BP_PLUGINS.iter().map(|p| p.name).collect();
        assert_eq!(
            names,
            [
                "arm", "bf", "mips", "null", "ppc", "riscv", "s390", "sh", "x86"
            ]
        );
        // Entry counts are the reference `nbps` values.
        let counts: Vec<usize> = BP_PLUGINS.iter().map(|p| p.entries.len()).collect();
        assert_eq!(counts, [10, 2, 4, 0, 2, 2, 3, 2, 2]);
    }

    #[test]
    fn x86_int3_and_int3_imm() {
        assert_eq!(breakpoint_bytes("x86", 64, 1, false), Some(vec![0xcc]));
        assert_eq!(breakpoint_bytes("x86", 16, 1, false), Some(vec![0xcc]));
        assert_eq!(
            breakpoint_bytes("x86", 32, 2, false),
            Some(vec![0xcd, 0x03])
        );
        // No 4-byte x86 entry: falls back to padding with the first
        // entry (0xcc repeated) over the retried length 4.
        assert_eq!(
            breakpoint_bytes("x86", 64, 4, false),
            Some(vec![0xcc, 0xcc, 0xcc, 0xcc])
        );
        // Length 3 retries with 4, then pads with the first entry
        // over 4 bytes (the reference pads with the retried length).
        assert_eq!(
            breakpoint_bytes("x86", 64, 3, false),
            Some(vec![0xcc, 0xcc, 0xcc, 0xcc])
        );
    }

    #[test]
    fn arm_thumb_and_arm64() {
        assert_eq!(
            breakpoint_bytes("arm", 64, 4, false),
            Some(vec![0x00, 0x00, 0x20, 0xd4])
        );
        assert_eq!(
            breakpoint_bytes("arm", 64, 4, true),
            Some(vec![0xd4, 0x20, 0x00, 0x00])
        );
        assert_eq!(
            breakpoint_bytes("arm", 32, 4, false),
            Some(vec![0xf0, 0x01, 0xf0, 0xe7])
        );
        // Thumb: the first matching 2-byte entry wins.
        assert_eq!(
            breakpoint_bytes("arm", 16, 2, false),
            Some(vec![0x01, 0xbe])
        );
        assert_eq!(breakpoint_bytes("arm", 16, 2, true), Some(vec![0xbe, 0x01]));
        // 16-bit with a 4-byte request matches the 0xffffffff entry.
        assert_eq!(
            breakpoint_bytes("arm", 16, 4, false),
            Some(vec![0xff, 0xff, 0xff, 0xff])
        );
    }

    #[test]
    fn endian_and_bits_selection() {
        assert_eq!(
            breakpoint_bytes("mips", 32, 4, false),
            Some(vec![0x0d, 0x00, 0x00, 0x00])
        );
        assert_eq!(
            breakpoint_bytes("mips", 64, 4, true),
            Some(vec![0x00, 0x00, 0x00, 0x0d])
        );
        // Bits must match exactly when the entry sets them — but
        // the pad fallback still tiles the first entry (length 4
        // divides the requested 4).
        assert_eq!(
            breakpoint_bytes("mips", 16, 4, false),
            Some(vec![0x0d, 0x00, 0x00, 0x00])
        );
        assert_eq!(
            breakpoint_bytes("ppc", 32, 4, false),
            Some(vec![0x00, 0x00, 0x00, 0x0d])
        );
        assert_eq!(
            breakpoint_bytes("ppc", 32, 4, true),
            Some(vec![0x0d, 0x00, 0x00, 0x00])
        );
        assert_eq!(
            breakpoint_bytes("riscv", 32, 2, false),
            Some(vec![0x02, 0x90])
        );
        assert_eq!(
            breakpoint_bytes("riscv", 64, 4, false),
            Some(vec![0x02, 0x90, 0x02, 0x90])
        );
        assert_eq!(
            breakpoint_bytes("s390", 64, 4, false),
            Some(vec![0x00, 0x01, 0x00, 0x01])
        );
        assert_eq!(
            breakpoint_bytes("s390", 32, 2, false),
            Some(vec![0x00, 0x01])
        );
        assert_eq!(breakpoint_bytes("sh", 32, 2, false), Some(vec![0x20, 0xc3]));
        assert_eq!(breakpoint_bytes("sh", 32, 2, true), Some(vec![0xc3, 0x20]));
        // bf entries match any bits (bits == 0); first one wins.
        assert_eq!(breakpoint_bytes("bf", 64, 1, false), Some(vec![0xff]));
        // The null plugin has no entries at all.
        assert_eq!(breakpoint_bytes("null", 64, 1, false), None);
        assert_eq!(breakpoint_bytes("nosucharch", 64, 1, false), None);
    }

    #[test]
    fn length_retry_falls_back_to_four() {
        // sh has no 8-byte entry: retry with 4, then pad with the
        // first entry tiled over the retried length 4.
        assert_eq!(
            breakpoint_bytes("sh", 32, 8, false),
            Some(vec![0x20, 0xc3, 0x20, 0xc3])
        );
    }
}

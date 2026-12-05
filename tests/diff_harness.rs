//! Differential harness skeleton: runs our own parser, hasher, string
//! search and the `r2bininfo` binary on copies of the fixtures, never on
//! the fixture files themselves.
//!
//! Run with `cargo test -p r2bin --test diff_harness`, or via
//! `scripts/diff_test.sh`. Set `R2_DIFF_BASELINE` to a directory of
//! recorded `<abi>-<name>.txt` outputs to compare against; when the
//! variable is set and a baseline file is missing, it is written there.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use r2bin::{Arch, BinFormat, parse};
use r2hash::{HashKind, hash_hex};
use r2search::find_strings;

const FIXTURES: [(&str, &str, Arch, u32, BinFormat); 6] = [
    ("arm64-v8a", "libUE4.so", Arch::Arm64, 64, BinFormat::Elf64),
    (
        "arm64-v8a",
        "libcocos2dcpp.so",
        Arch::Arm64,
        64,
        BinFormat::Elf64,
    ),
    ("arm64-v8a", "libgame.so", Arch::Arm64, 64, BinFormat::Elf64),
    ("armeabi-v7a", "libUE4.so", Arch::Arm, 32, BinFormat::Elf32),
    (
        "armeabi-v7a",
        "libcocos2dcpp.so",
        Arch::Arm,
        32,
        BinFormat::Elf32,
    ),
    ("armeabi-v7a", "libgame.so", Arch::Arm, 32, BinFormat::Elf32),
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn fixture_path(abi: &str, name: &str) -> PathBuf {
    workspace_root()
        .join("tests")
        .join("fixtures")
        .join(abi)
        .join(name)
}

/// Copy a fixture into a fresh temp dir and return the copy's path.
/// The temp dir is removed when the copy is dropped, so a failing test
/// cannot leave fixture copies behind.
struct FixtureCopy {
    dir: PathBuf,
    path: PathBuf,
}

impl std::ops::Deref for FixtureCopy {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for FixtureCopy {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for FixtureCopy {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).ok();
    }
}

fn copy_fixture(abi: &str, name: &str) -> FixtureCopy {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    // Fixture copies stay in the workspace, never /tmp.
    let dir = workspace_root()
        .join("target")
        .join("scratch-parity")
        .join(format!(
            "r2-diff-{}-{}-{}-{n}",
            abi,
            name,
            std::process::id()
        ));
    fs::create_dir_all(&dir).expect("create temp dir");
    let copy = dir.join(name);
    fs::copy(fixture_path(abi, name), &copy).expect("copy fixture");
    FixtureCopy { dir, path: copy }
}

fn bininfo_output(copy: &Path) -> String {
    let exe = env!("CARGO_BIN_EXE_r2bininfo");
    let out = Command::new(exe).arg(copy).output().expect("run r2bininfo");
    assert!(
        out.status.success(),
        "r2bininfo failed on {}: {}",
        copy.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("r2bininfo output is utf8")
}

fn check_baseline(abi: &str, name: &str, output: &str) {
    let Some(base) = std::env::var_os("R2_DIFF_BASELINE") else {
        return;
    };
    let path = PathBuf::from(base).join(format!("{abi}-{name}.txt"));
    match fs::read_to_string(&path) {
        Ok(recorded) => assert_eq!(
            output,
            recorded,
            "r2bininfo output for {abi}/{name} differs from baseline {}",
            path.display()
        ),
        Err(_) => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create baseline dir");
            }
            fs::write(&path, output).expect("write baseline");
        }
    }
}

#[test]
fn fixtures_parse_hash_and_search() {
    for (abi, name, arch, bits, format) in FIXTURES {
        let copy = copy_fixture(abi, name);
        let data = fs::read(&copy).expect("read fixture copy");
        assert!(!data.is_empty(), "{abi}/{name} copy is empty");

        let bin = parse(&data).unwrap_or_else(|e| panic!("{abi}/{name} parse failed: {e}"));
        let info = bin.info.expect("parsed fixture has header info");
        assert_eq!(info.arch, arch, "{abi}/{name} arch");
        assert_eq!(info.bits, bits, "{abi}/{name} bits");
        assert_eq!(info.format, format, "{abi}/{name} format");
        assert!(!bin.sections.is_empty(), "{abi}/{name} has no sections");
        assert!(!bin.strings.is_empty(), "{abi}/{name} has no strings");

        let sha = hash_hex(HashKind::Sha256, &data);
        assert_eq!(sha.len(), 64, "{abi}/{name} sha256 length");
        assert_eq!(sha, hash_hex(HashKind::Sha256, &data), "sha256 stable");
        assert_eq!(
            hash_hex(HashKind::Md5, &data).len(),
            32,
            "{abi}/{name} md5 length"
        );

        assert!(
            !find_strings(&data, 4).is_empty(),
            "{abi}/{name} has no printable strings"
        );

        let output = bininfo_output(&copy);
        assert!(output.contains("format: "), "{abi}/{name} output header");
        assert!(output.contains(&format!("arch: {}", arch.name())));
        check_baseline(abi, name, &output);
    }
}

/// The session view of a fixture must agree with the binary parser on
/// sections and symbols: same counts, same names, same addresses.
/// The two used to disagree on arm64 libgame.so (20 sections / 1277
/// symbols vs 21 / 1279): the session parser dropped the null section
/// header and every unnamed symbol, while the binary parser keeps the
/// null header and unnamed symbols with a nonzero address (the two
/// section symbols for .text and .data.rel.ro).
#[test]
fn core_and_bin_agree_on_fixture_copies() {
    use r2core::Core;
    for (abi, name, _, _, _) in FIXTURES {
        let copy = copy_fixture(abi, name);
        let data = fs::read(&copy).expect("read fixture copy");
        let bin = parse(&data).unwrap_or_else(|e| panic!("{abi}/{name} parse failed: {e}"));
        let core = Core::open(&copy, false)
            .unwrap_or_else(|e| panic!("{abi}/{name} core open failed: {e}"));
        let core_bin = core.bin.as_ref().expect("core parsed fixture");
        assert_eq!(
            core_bin.sections.len(),
            bin.sections.len(),
            "{abi}/{name} section count"
        );
        assert_eq!(
            core_bin.symbols.len(),
            bin.symbols.len(),
            "{abi}/{name} symbol count"
        );
        let mut core_sections: Vec<&str> =
            core_bin.sections.iter().map(|s| s.name.as_str()).collect();
        let mut bin_sections: Vec<&str> = bin.sections.iter().map(|s| s.name.as_str()).collect();
        core_sections.sort_unstable();
        bin_sections.sort_unstable();
        assert_eq!(core_sections, bin_sections, "{abi}/{name} section names");
        let mut core_syms: Vec<(u64, &str)> = core_bin
            .symbols
            .iter()
            .map(|s| (s.addr, s.name.as_str()))
            .collect();
        let mut bin_syms: Vec<(u64, &str)> = bin
            .symbols
            .iter()
            .map(|s| {
                // The session view names unnamed section symbols after
                // their section and resolves imported functions to their
                // PLT stubs; the parser keeps the raw address (0) and
                // the empty name.
                let name = if s.name.is_empty() {
                    bin.sections
                        .iter()
                        .find(|sec| sec.vaddr == s.addr)
                        .map(|sec| sec.name.as_str())
                        .unwrap_or("")
                } else {
                    s.name.as_str()
                };
                let mut addr = if s.is_import && s.addr == 0 {
                    core_bin
                        .symbols
                        .iter()
                        .find(|c| c.name == s.name)
                        .map(|c| c.addr)
                        .unwrap_or(0)
                } else {
                    s.addr
                };
                // The session view clears the ARM Thumb bit from function
                // addresses; the parser keeps the raw value.
                if bin.info.as_ref().map(|i| i.arch) == Some(r2bin::Arch::Arm)
                    && s.kind == r2bin::SymbolKind::Func
                {
                    addr &= !1;
                }
                (addr, name)
            })
            .collect();
        core_syms.sort_unstable();
        bin_syms.sort_unstable();
        assert_eq!(core_syms, bin_syms, "{abi}/{name} symbols");
    }
}

#[test]
fn truncated_fixture_copies_do_not_panic() {
    for (abi, name, _, _, _) in FIXTURES {
        let copy = copy_fixture(abi, name);
        let data = fs::read(&copy).expect("read fixture copy");
        for len in [0, 4, 16, 64, 512, 4096] {
            let _ = parse(&data[..len.min(data.len())]);
        }
        let mut short = data[..1024.min(data.len())].to_vec();
        short.extend_from_slice(&[0xff; 256]);
        let _ = parse(&short);
    }
}

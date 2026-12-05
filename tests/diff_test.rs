// Differential-test harness skeleton.
//
// Copies each fixture into a fresh temp dir and runs our own `r2bininfo`
// on the copies only. The originals under `tests/fixtures/` are never
// executed and never opened for writing.
//
// Reference comparison is gated behind `R2_DIFF_REFERENCE`: set it to the
// path of the reference tool to diff its output against ours. It is off
// by default and must stay off until clearance is given.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const FIXTURES: &[(&str, &str)] = &[
    ("arm64-v8a", "libUE4.so"),
    ("arm64-v8a", "libcocos2dcpp.so"),
    ("arm64-v8a", "libgame.so"),
    ("armeabi-v7a", "libUE4.so"),
    ("armeabi-v7a", "libcocos2dcpp.so"),
    ("armeabi-v7a", "libgame.so"),
];

fn workspace_root() -> PathBuf {
    // crates/bin/tests -> workspace root.
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap().to_path_buf()
}

fn run_r2bininfo(path: &Path) -> (bool, String) {
    let exe = env!("CARGO_BIN_EXE_r2bininfo");
    let out = Command::new(exe).arg(path).arg("--all").output().expect("run r2bininfo");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

fn expected_format(arch_dir: &str) -> &'static str {
    match arch_dir {
        "arm64-v8a" => "elf64",
        "armeabi-v7a" => "elf32",
        _ => "elf64",
    }
}

fn scratch_dir(root: &Path) -> PathBuf {
    // Fixtures are large; keep copies on the workspace disk, not /tmp.
    match std::env::var("R2_DIFF_TMP") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => root.join("target").join(format!("r2diff-{}", std::process::id())),
    }
}

/// Scratch dir that removes itself on drop, so a run (passing or
/// failing) never leaves fixture copies behind.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn diff_fixtures() {
    let root = workspace_root();
    let tmp = ScratchDir(scratch_dir(&root));
    let tmp = &tmp.0;
    fs::create_dir_all(tmp).unwrap();

    let mut failures = Vec::new();
    for (arch_dir, name) in FIXTURES {
        let src = root.join("tests/fixtures").join(arch_dir).join(name);
        assert!(src.exists(), "missing fixture: {}", src.display());
        let copy = tmp.join(format!("{arch_dir}-{name}"));
        fs::copy(&src, &copy).unwrap();

        let (ok, stdout) = run_r2bininfo(&copy);
        let first = stdout.lines().next().unwrap_or("");
        if !ok || first != format!("format: {}", expected_format(arch_dir)) {
            failures.push(format!("{arch_dir}/{name}: ok={ok} first_line={first:?}"));
            continue;
        }
        // Keep the output for later comparison runs.
        let out_path = tmp.join(format!("{arch_dir}-{name}.r2bininfo.txt"));
        fs::write(&out_path, &stdout).unwrap();
        eprintln!(
            "{arch_dir}/{name}: {} lines -> {}",
            stdout.lines().count(),
            out_path.display()
        );

        // Reference comparison: disabled unless explicitly enabled.
        // R2_DIFF_REFERENCE is the reference install's `bin` directory;
        // the reference binaries carry no rpath, so the sibling `lib`
        // directory is added to the loader path.
        if let Ok(reference) = std::env::var("R2_DIFF_REFERENCE") {
            let refdir = PathBuf::from(&reference);
            let libdir = refdir.join("..").join("lib");
            let ref_out = Command::new(refdir.join("rabin2"))
                .arg("-S")
                .arg(&copy)
                .env("LD_LIBRARY_PATH", &libdir)
                .output()
                .expect("run reference rabin2");
            assert!(
                ref_out.status.success(),
                "reference rabin2 failed on {arch_dir}/{name}"
            );
            let ref_text = String::from_utf8_lossy(&ref_out.stdout);
            let mut ref_names: Vec<&str> = ref_text
                .lines()
                .filter_map(|line| {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.is_empty()
                        || cols[0] == "nth"
                        || !cols[0].chars().all(|c| c.is_ascii_digit())
                    {
                        return None;
                    }
                    if cols.len() == 8 && cols[7] == "NULL" {
                        return Some("");
                    }
                    if cols.len() < 9 {
                        return None;
                    }
                    Some(cols[8])
                })
                .collect();
            ref_names.sort_unstable();
            let mut our_names: Vec<&str> = stdout
                .lines()
                .filter_map(|line| {
                    line.strip_prefix("section: ")?
                        .split(" vaddr=")
                        .next()
                })
                .collect();
            our_names.sort_unstable();
            assert_eq!(
                ref_names, our_names,
                "section names for {arch_dir}/{name} differ from the reference"
            );
        }
    }

    assert!(failures.is_empty(), "harness failures:\n{}", failures.join("\n"));
    // The scratch dir is removed when the test returns.
}

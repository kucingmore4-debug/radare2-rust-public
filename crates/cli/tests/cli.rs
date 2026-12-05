use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin(name: &str) -> PathBuf {
    match name {
        "r2" => env!("CARGO_BIN_EXE_r2").into(),
        "rabin2" => env!("CARGO_BIN_EXE_rabin2").into(),
        "rasm2" => env!("CARGO_BIN_EXE_rasm2").into(),
        "radiff2" => env!("CARGO_BIN_EXE_radiff2").into(),
        "rahash2" => env!("CARGO_BIN_EXE_rahash2").into(),
        "rafind2" => env!("CARGO_BIN_EXE_rafind2").into(),
        "ragg2" => env!("CARGO_BIN_EXE_ragg2").into(),
        "rax2" => env!("CARGO_BIN_EXE_rax2").into(),
        "r2agent" => env!("CARGO_BIN_EXE_r2agent").into(),
        _ => panic!("unknown binary {name}"),
    }
}

/// Minimal ELF64 with a .text section holding `nop; nop; ret`.
fn minimal_elf() -> Vec<u8> {
    let mut d = vec![0u8; 0x200];
    d[0..4].copy_from_slice(b"\x7fELF");
    d[4] = 2;
    d[5] = 1;
    d[6] = 1;
    d[16..18].copy_from_slice(&62u16.to_le_bytes());
    d[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    d[40..48].copy_from_slice(&0x80u64.to_le_bytes());
    d[58..60].copy_from_slice(&64u16.to_le_bytes());
    d[60..62].copy_from_slice(&3u16.to_le_bytes());
    d[62..64].copy_from_slice(&2u16.to_le_bytes());
    d[0x180..0x183].copy_from_slice(&[0x90, 0x90, 0xc3]);
    let shstr: &[u8] = b"\0.text\0.shstrtab\0";
    d[0x190..0x190 + shstr.len()].copy_from_slice(shstr);
    let s1 = 0x80 + 64;
    d[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    d[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
    d[s1 + 16..s1 + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    d[s1 + 24..s1 + 32].copy_from_slice(&0x180u64.to_le_bytes());
    d[s1 + 32..s1 + 40].copy_from_slice(&3u64.to_le_bytes());
    let s2 = 0x80 + 128;
    d[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes());
    d[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes());
    d[s2 + 24..s2 + 32].copy_from_slice(&0x190u64.to_le_bytes());
    d[s2 + 32..s2 + 40].copy_from_slice(&17u64.to_le_bytes());
    d
}

fn temp_file(name: &str, data: &[u8]) -> PathBuf {
    // Scratch files stay in the workspace, never /tmp.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch-parity");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("r2cli-test-{name}"));
    std::fs::write(&path, data).unwrap();
    path
}

fn run(bin_name: &str, args: &[&str]) -> (String, String, bool) {
    let out = Command::new(bin(bin_name)).args(args).output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

fn run_stdin(bin_name: &str, args: &[&str], input: &[u8]) -> (String, bool) {
    let mut child = Command::new(bin(bin_name))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.success(),
    )
}

#[test]
fn all_binaries_help_and_version() {
    for name in [
        "r2", "rabin2", "rasm2", "radiff2", "rahash2", "rafind2", "ragg2", "rax2", "r2agent",
    ] {
        let (out, _, ok) = run(name, &["--help"]);
        assert!(ok, "{name} --help failed");
        assert!(out.contains(name), "{name} --help missing name");
        let (out, _, ok) = run(name, &["--version"]);
        assert!(ok, "{name} --version failed");
        assert!(out.contains("0.1.0"), "{name} --version missing version");
    }
}

#[test]
fn rabin2_info_and_sections() {
    let path = temp_file("elf", &minimal_elf());
    let (out, _, ok) = run("rabin2", &[path.to_str().unwrap(), "-S"]);
    assert!(ok);
    assert!(out.contains(".text"), "sections missing .text: {out}");
    let (out, _, ok) = run("rabin2", &[path.to_str().unwrap(), "-I"]);
    assert!(ok);
    assert!(out.contains("format elf"));
    assert!(out.contains("arch  x86 64"));
    let (out, _, ok) = run("rabin2", &[path.to_str().unwrap(), "-I", "-j"]);
    assert!(ok);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["info"]["format"], "elf");
    assert_eq!(v["info"]["entry"], 0x1000);
}

#[test]
fn r2_batch_commands() {
    let path = temp_file("bin", b"hello world");
    let (out, _, ok) = run(
        "r2",
        &[
            "-q",
            "-c",
            "ps",
            "-c",
            "s 6",
            "-c",
            "ps",
            path.to_str().unwrap(),
        ],
    );
    assert!(ok);
    assert_eq!(out, "hello world\n0x00000006\nworld\n");
}

#[test]
fn rasm2_roundtrip() {
    let (out, _, ok) = run("rasm2", &["nop; ret"]);
    assert!(ok);
    assert_eq!(out.trim(), "90c3");
    let (out, _, ok) = run("rasm2", &["-d", "90c3"]);
    assert!(ok);
    assert!(out.contains("nop"));
    assert!(out.contains("ret"));
}

#[test]
fn rahash2_known_hash() {
    let path = temp_file("hash", b"abc");
    let (out, _, ok) = run("rahash2", &[path.to_str().unwrap()]);
    assert!(ok);
    assert!(out.contains("900150983cd24fb0d6963f7d28e17f72"));
    let (out, _, ok) = run("rahash2", &["-a", "sha256", path.to_str().unwrap()]);
    assert!(ok);
    assert!(out.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

#[test]
fn rax2_conversions() {
    let (out, _, ok) = run("rax2", &["0x10"]);
    assert!(ok);
    assert_eq!(out.trim(), "16");
    let (out, _, ok) = run("rax2", &["42"]);
    assert!(ok);
    assert_eq!(out.trim(), "0x2a");
    let (out, _, ok) = run("rax2", &["1+2*3"]);
    assert!(ok);
    assert_eq!(out.trim(), "0x7");
    let (out, _, ok) = run("rax2", &["-s", "4142"]);
    assert!(ok);
    assert_eq!(out, "AB");
    let (out, ok) = run_stdin("rax2", &["-S"], b"AB");
    assert!(ok);
    assert_eq!(out.trim(), "4142");
}

#[test]
fn radiff2_counts_diffs() {
    let a = temp_file("a", b"hello");
    let b = temp_file("b", b"hallo");
    let (out, _, ok) = run("radiff2", &["-q", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert!(ok);
    assert_eq!(out.trim(), "1");
    let (out, _, ok) = run("radiff2", &["-s", a.to_str().unwrap(), b.to_str().unwrap()]);
    assert!(ok);
    assert_eq!(out.trim(), "0.8000");
}

#[test]
fn rafind2_finds_string() {
    let path = temp_file("find", b"xxhello yyhello");
    let (out, _, ok) = run("rafind2", &["-s", "hello", path.to_str().unwrap()]);
    assert!(ok);
    assert_eq!(out, "0x00000002\n0x0000000a\n");
}

#[test]
fn ragg2_assembles() {
    let (out, _, ok) = run("ragg2", &["xor rax, rax; ret"]);
    assert!(ok);
    assert_eq!(out.trim(), "4831c0c3");
}

#[test]
fn r2agent_pipe_roundtrip() {
    let path = temp_file("agent", b"hello world");
    let (out, ok) = run_stdin("r2agent", &[path.to_str().unwrap()], b"ps\x00s 6\x00ps\x00");
    assert!(ok);
    let parts: Vec<&str> = out.split('\0').collect();
    assert_eq!(parts[0], "hello world");
    assert_eq!(parts[1], "0x00000006");
    assert_eq!(parts[2], "world");
}

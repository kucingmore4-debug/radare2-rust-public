# radare2-rust

> Public code mirror. The proprietary game binary fixtures used for
> differential testing are not included; CI here runs the library
> test suite, clippy, fmt, audit, and cross-platform builds.


A reverse engineering framework in Rust: a command-line toolkit for
inspecting, disassembling, analysing, and debugging binary files.

## Status

Early work. The workspace layout and documentation exist; the crates do
not build yet. See `docs/status.md` for the current state and
`docs/parity.md` for the full feature checklist.

## Layout

- `crates/util` — strings, numbers, buffers, lists, hashing helpers
- `crates/core` — session state, config, command dispatch
- `crates/io` — file, memory, and remote IO backends
- `crates/bin` — binary format parsers (ELF, PE, Mach-O, and more)
- `crates/arch` — disassemblers and assemblers
- `crates/anal` — function discovery, control flow, references
- `crates/esil` — ESIL intermediate language and emulation
- `crates/debug` — debugger backends
- `crates/search` — pattern and byte-sequence search
- `crates/hash` — hashing algorithms
- `crates/crypto` — ciphers and encodings
- `crates/shell` — interactive shell, scripting, help
- `crates/ghidra` — decompiler plugin
- `crates/symbolic` — symbolic execution plugin
- `crates/ffi` — C-compatible interface
- `crates/cli` — command-line tools

## Build

Requires Rust 1.100.1 (pinned in `rust-toolchain.toml`).

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

LGPL-3.0. See `LICENSE` and `NOTICE`.

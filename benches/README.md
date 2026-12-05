# Criterion micro-benches

Each file in this directory is wired into its owning crate as a
`[[bench]]` target. Run one with:

```sh
cargo bench -p r2hash --bench hash
cargo bench -p r2search --bench search
cargo bench -p r2arch --bench disasm
cargo bench -p r2bin --bench parse
```

or run them all with `scripts/bench.sh`.

| bench | crate | functions used |
|---|---|---|
| `hash.rs` | `r2hash` | `hash_hex(HashKind, &[u8])`, `crc32(&[u8])` |
| `search.rs` | `r2search` | `Pattern::exact(&[u8])`, `find_first`, `find_all` |
| `disasm.rs` | `r2arch` | `disassemble(Arch, &[u8], u64)`, `Arch::X86_64`, `Arch::Aarch64` |
| `parse.rs` | `r2bin` | `parse(&[u8])` |

No benchmark results are recorded here; run the benches to get numbers.
See `scripts/bench.sh` for the runner.

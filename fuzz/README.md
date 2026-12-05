# cargo-fuzz targets for the `r2bin` parsers

```sh
cargo install cargo-fuzz
cargo fuzz run elf     # fuzz/fuzz_targets/elf.rs
cargo fuzz run pe
cargo fuzz run macho
```

Each target feeds arbitrary bytes to `r2bin::parse` and fails on a
panic, abort, or timeout. The parser dispatches on magic, so each
target's corpus steers it at one format. Seed corpora live in
`fuzz/corpus/<target>/`, built from the minimal valid headers in the
`r2bin` test suite. `fuzz/` is excluded from the workspace in the
root `Cargo.toml`, as cargo-fuzz expects.

Named seeds are regression inputs for inputs that used to crash the
parser, kept in the corpus on purpose:

- `corpus/elf/self-referencing-fat` — fat container whose slice points
  back at its own container; used to recurse until the stack overflowed.
- `corpus/pe/overflowing-image-base` — image base near `u64::MAX` with
  a nonzero entry RVA; address arithmetic used to overflow.
- `corpus/pe/section-vaddr-overflow` — section file-to-virtual mapping
  whose address arithmetic used to overflow.

//! Fuzz the ELF parser: feed arbitrary bytes to `r2bin::parse` and look
//! for panics / hangs. Run with `cargo fuzz run elf` (cargo-fuzz,
//! nightly). The parser dispatches on magic, so ELF inputs exercise
//! the ELF path. Never run against the reference implementation.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = r2bin::parse(data);
});

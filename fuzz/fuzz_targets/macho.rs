//! Fuzz the Mach-O parser: feed arbitrary bytes to `r2bin::parse` and
//! look for panics / hangs. Run with `cargo fuzz run macho`
//! (cargo-fuzz, nightly). The parser dispatches on magic, so Mach-O
//! inputs exercise the Mach-O path. Never run against the reference
//! implementation.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = r2bin::parse(data);
});

//! Fuzz the PE parser: feed arbitrary bytes to `r2bin::parse` and look
//! for panics / hangs. Run with `cargo fuzz run pe` (cargo-fuzz,
//! nightly). The parser dispatches on magic, so PE inputs exercise
//! the PE path. Never run against the reference implementation.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = r2bin::parse(data);
});

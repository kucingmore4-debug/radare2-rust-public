//! Shared helpers for the r2 command line tools.

use std::io::Read;

use anyhow::{Context, Result};
use r2core::Core;

/// Restore default SIGPIPE handling so piping output to `head` ends the
/// process quietly instead of panicking on a broken pipe.
#[cfg(unix)]
pub fn reset_sigpipe() {
    unsafe {
        unsafe extern "C" {
            fn signal(signum: i32, handler: usize) -> usize;
        }
        // SIGPIPE = 13, SIG_DFL = 0.
        signal(13, 0);
    }
}

#[cfg(not(unix))]
pub fn reset_sigpipe() {}

/// Open a file into a Core, or an empty in-memory session when no path.
/// `-` reads the whole stdin stream.
pub fn open_core(path: Option<&str>, write: bool) -> Result<Core> {
    open_core_with_bin(path, write, true)
}

/// Like `open_core`, but skips the binary-format parse: for tools that
/// only need the raw bytes (search), the parse is pure overhead.
pub fn open_core_raw(path: Option<&str>, write: bool) -> Result<Core> {
    open_core_with_bin(path, write, false)
}

fn open_core_with_bin(path: Option<&str>, write: bool, parse_bin: bool) -> Result<Core> {
    match path {
        Some("-") => {
            let mut data = Vec::new();
            std::io::stdin()
                .read_to_end(&mut data)
                .context("reading stdin")?;
            // Stdin input is already fully in memory; the parse cost
            // there is the pre-existing behaviour.
            Ok(Core::open_bytes(data, "-"))
        }
        Some(p) => {
            if parse_bin {
                Ok(Core::open(p, write)?)
            } else {
                Ok(Core::open_raw(p, write)?)
            }
        }
        None => Ok(Core::new()),
    }
}

/// Read a file, or stdin when path is `-` or absent.
pub fn read_input(path: Option<&str>) -> Result<Vec<u8>> {
    match path {
        Some("-") | None => {
            let mut data = Vec::new();
            std::io::stdin()
                .read_to_end(&mut data)
                .context("reading stdin")?;
            Ok(data)
        }
        Some(p) => std::fs::read(p).with_context(|| format!("reading {p}")),
    }
}

/// Split a one-line CLI assembly argument on `;` so `nop; ret` reads as
/// two instructions. File and stdin input keep `;` as a comment marker.
pub fn split_asm_arg(text: &str) -> String {
    text.replace(';', "\n")
}

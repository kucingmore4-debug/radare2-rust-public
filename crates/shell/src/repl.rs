use std::io::{BufRead, Write};

use r2core::Core;

use crate::commands::dispatch;
use crate::error::Result;
use crate::parser::split_commands;

/// Run batch commands, printing each result. Stops at `q`.
pub fn run_commands(core: &mut Core, commands: &[String]) -> Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in commands {
        for cmd in split_commands(line) {
            let outcome = dispatch(core, &cmd)?;
            if !outcome.output.is_empty() || outcome.always_print {
                writeln!(out, "{}", outcome.output)?;
            }
            if outcome.quit {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Interactive prompt loop. Reads lines from stdin until EOF or `q`.
pub fn run_repl(core: &mut Core) -> Result<()> {
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    loop {
        write!(out, "[0x{:08x}]> ", core.offset)?;
        out.flush()?;
        let Some(line) = lines.next() else {
            break;
        };
        let line = line?;
        for cmd in split_commands(&line) {
            match dispatch(core, &cmd) {
                Ok(outcome) => {
                    if !outcome.output.is_empty() || outcome.always_print {
                        writeln!(out, "{}", outcome.output)?;
                    }
                    if outcome.quit {
                        return Ok(());
                    }
                }
                Err(e) => writeln!(out, "Error: {e}")?,
            }
        }
    }
    Ok(())
}

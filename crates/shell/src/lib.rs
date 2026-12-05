//! Command shell: parser, dispatch, help, REPL.

pub mod commands;
pub mod error;
pub mod help;
pub mod java;
pub mod parser;
pub mod repl;

pub use commands::{Outcome, dispatch};
pub use error::{Error, Result};
pub use parser::{Parsed, parse_line, split_commands};
pub use repl::{run_commands, run_repl};

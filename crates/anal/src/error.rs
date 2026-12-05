use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("disassembly failed: {0}")]
    Disassembly(#[from] r2arch::Error),
    #[error("empty input")]
    EmptyInput,
}

pub type Result<T> = std::result::Result<T, Error>;

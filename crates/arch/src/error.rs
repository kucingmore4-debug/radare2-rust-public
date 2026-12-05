use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported architecture: {0}")]
    UnsupportedArch(String),
    #[error("unsupported instruction: {0}")]
    UnsupportedInstruction(String),
    #[error("truncated instruction at offset {offset}")]
    Truncated { offset: usize },
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("assembly failed: {0}")]
    Assemble(String),
    #[error("disassembler error: {0}")]
    Capstone(#[from] capstone::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

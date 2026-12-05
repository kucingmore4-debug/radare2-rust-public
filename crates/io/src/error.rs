use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("read past end of backend at offset {0:#x}")]
    OutOfBounds(u64),
    #[error("backend is not writable")]
    NotWritable,
    #[error("seek failed: {0}")]
    Seek(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("util error: {0}")]
    Util(#[from] r2util::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

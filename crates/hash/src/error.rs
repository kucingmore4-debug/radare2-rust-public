use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unknown hash algorithm: {0}")]
    UnknownAlgorithm(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

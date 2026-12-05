use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid pattern: {0}")]
    InvalidPattern(String),
    #[error("invalid regex: {0}")]
    InvalidRegex(String),
    #[error("search aborted: step limit reached")]
    StepLimit,
    #[error("util error: {0}")]
    Util(#[from] r2util::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

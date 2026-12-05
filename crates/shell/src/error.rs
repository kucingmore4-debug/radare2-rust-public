use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("core error: {0}")]
    Core(#[from] r2core::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown command: {0}")]
    UnknownCommand(String),
    #[error("bad arguments: {0}")]
    BadArgs(String),
    #[error("command failed: {0}")]
    Failed(String),
}

pub type Result<T> = std::result::Result<T, Error>;

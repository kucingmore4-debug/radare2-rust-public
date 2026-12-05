use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] r2io::Error),
    #[error("util error: {0}")]
    Util(#[from] r2util::Error),
    #[error("binary error: {0}")]
    Bin(#[from] r2bin::Error),
    #[error("arch error: {0}")]
    Arch(#[from] r2arch::Error),
    #[error("hash error: {0}")]
    Hash(#[from] r2hash::Error),
    #[error("search error: {0}")]
    Search(#[from] r2search::Error),
    #[error("bad address: {0}")]
    BadAddress(String),
    #[error("bad argument: {0}")]
    BadArg(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("unknown hash algorithm '{0}'")]
    UnknownHash(String),
    #[error("no file open")]
    NoFile,
}

pub type Result<T> = std::result::Result<T, Error>;

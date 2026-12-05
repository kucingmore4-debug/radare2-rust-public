use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unknown ESIL token: {0}")]
    UnknownToken(String),
    #[error("stack underflow")]
    StackUnderflow,
    #[error("division by zero")]
    DivisionByZero,
    #[error("invalid memory access: {0}")]
    InvalidMemoryAccess(String),
    #[error("invalid operand: {0}")]
    InvalidOperand(String),
    #[error("step limit exceeded")]
    StepLimitExceeded,
}

pub type Result<T> = std::result::Result<T, Error>;

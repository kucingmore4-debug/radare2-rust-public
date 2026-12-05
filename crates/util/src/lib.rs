//! Shared utilities: hex, base64, bit ops, strings, addresses, errors.

pub mod addr;
pub mod base64;
pub mod bits;
pub mod endian;
pub mod error;
pub mod hex;
pub mod string;

pub use addr::{AddrRange, AddrRanges};
pub use endian::Endian;
pub use error::{Error, Result};

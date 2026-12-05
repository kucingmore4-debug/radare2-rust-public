//! IO backends: file, mmap, memory, null, sparse, plus maps and a cursor API.

pub mod backend;
pub mod bits;
pub mod error;
pub mod hex;
pub mod io;
pub mod map;

#[cfg(unix)]
pub use backend::FdBackend;
pub use backend::{
    ArBackend, CyclicBackend, FileBackend, GzipBackend, IoBackend, MemoryBackend, MmapBackend,
    NullBackend, SparseBackend, TreebufBackend,
};
pub use bits::BitsBackend;
pub use error::{Error, Result};
pub use hex::{IhexBackend, SrecBackend};
pub use io::{R2Io, SeekFrom};
pub use map::{IoMap, MapList, Perm};

use std::io::SeekFrom as StdSeek;

use r2util::Endian;

use crate::backend::IoBackend;
use crate::error::{Error, Result};

/// Seek origin, mirroring `std::io::SeekFrom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

impl From<SeekFrom> for StdSeek {
    fn from(s: SeekFrom) -> Self {
        match s {
            SeekFrom::Start(v) => StdSeek::Start(v),
            SeekFrom::End(v) => StdSeek::End(v),
            SeekFrom::Current(v) => StdSeek::Current(v),
        }
    }
}

/// Cursor-based IO over any backend.
pub struct R2Io {
    backend: Box<dyn IoBackend>,
    cursor: u64,
}

impl R2Io {
    pub fn new(backend: Box<dyn IoBackend>) -> Self {
        Self { backend, cursor: 0 }
    }

    pub fn backend(&self) -> &dyn IoBackend {
        &*self.backend
    }

    pub fn backend_mut(&mut self) -> &mut dyn IoBackend {
        &mut *self.backend
    }

    pub fn size(&self) -> u64 {
        self.backend.size()
    }

    /// Whole contents without copying, when the backend holds them.
    pub fn as_slice(&self) -> Option<&[u8]> {
        self.backend.as_slice()
    }

    pub fn tell(&self) -> u64 {
        self.cursor
    }

    pub fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(v) => v as i128,
            SeekFrom::End(v) => self.size() as i128 + v as i128,
            SeekFrom::Current(v) => self.cursor as i128 + v as i128,
        };
        if target < 0 {
            return Err(Error::Seek("seek before start of backend".into()));
        }
        self.cursor = target as u64;
        Ok(self.cursor)
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = self.backend.read_at(self.cursor, buf)?;
        self.cursor += n as u64;
        Ok(n)
    }

    pub fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.backend.read_exact_at(self.cursor, buf)?;
        self.cursor += buf.len() as u64;
        Ok(())
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.backend.read_at(offset, buf)
    }

    pub fn read_vec(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = self.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Read `len` bytes at `offset`, or fewer at EOF.
    pub fn read_vec_at(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let n = self.read_at(offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        let n = self.backend.write_at(self.cursor, data)?;
        self.cursor += n as u64;
        Ok(n)
    }

    pub fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = self.write(data)?;
            if n == 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "wrote zero bytes",
                )));
            }
            data = &data[n..];
        }
        Ok(())
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        self.backend.write_at(offset, data)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        let mut buf = [0u8; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    pub fn read_u16(&mut self, endian: Endian) -> Result<u16> {
        let mut buf = [0u8; 2];
        self.read_exact(&mut buf)?;
        Ok(endian.read_u16(&buf).unwrap_or(0))
    }

    pub fn read_u32(&mut self, endian: Endian) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.read_exact(&mut buf)?;
        Ok(endian.read_u32(&buf).unwrap_or(0))
    }

    pub fn read_u64(&mut self, endian: Endian) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.read_exact(&mut buf)?;
        Ok(endian.read_u64(&buf).unwrap_or(0))
    }

    pub fn flush(&mut self) -> Result<()> {
        self.backend.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemoryBackend;

    #[test]
    fn cursor_io() {
        let mut io = R2Io::new(Box::new(MemoryBackend::from_vec(b"hello world".to_vec())));
        assert_eq!(io.read_vec(5).unwrap(), b"hello");
        assert_eq!(io.tell(), 5);
        io.seek(SeekFrom::Start(6)).unwrap();
        assert_eq!(io.read_vec(5).unwrap(), b"world");
        io.seek(SeekFrom::End(-5)).unwrap();
        assert_eq!(io.tell(), 6);
        io.seek(SeekFrom::Current(2)).unwrap();
        assert_eq!(io.tell(), 8);
        assert!(io.seek(SeekFrom::Current(-100)).is_err());
        assert!(io.seek(SeekFrom::End(-100)).is_err());
    }

    #[test]
    fn typed_reads_and_writes() {
        let mut io = R2Io::new(Box::new(MemoryBackend::new()));
        io.write_all(&[0x78, 0x56, 0x34, 0x12]).unwrap();
        io.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(io.read_u32(Endian::Little).unwrap(), 0x12345678);
        io.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(io.read_u32(Endian::Big).unwrap(), 0x78563412);
        io.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(io.read_u8().unwrap(), 0x78);
        let mut io2 = R2Io::new(Box::new(MemoryBackend::from_vec(vec![1, 2])));
        assert!(io2.read_u32(Endian::Little).is_err());
    }
}

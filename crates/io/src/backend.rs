use std::collections::BTreeMap;
use std::fs::File;
#[cfg(not(any(unix, windows)))]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(unix)]
use std::os::unix::io::FromRawFd;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::path::Path;

use crate::error::{Error, Result};

/// Random-access backend. `read_at` returns the bytes read (short at EOF);
/// `write_at` returns the bytes written.
pub trait IoBackend: Send {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize>;
    fn size(&self) -> u64;
    fn is_writable(&self) -> bool {
        false
    }
    /// Whole contents without copying, when the backend holds them in
    /// memory or in a mapping. Lets callers parse or scan without
    /// another copy of the file.
    fn as_slice(&self) -> Option<&[u8]> {
        None
    }
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.read_at(offset, buf)?;
            if n == 0 {
                return Err(Error::OutOfBounds(offset));
            }
            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// File-backed backend.
pub struct FileBackend {
    file: File,
    size: u64,
    writable: bool,
}

impl FileBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path.as_ref())?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            size,
            writable: false,
        })
    }

    pub fn open_rw(path: impl AsRef<Path>) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            size,
            writable: true,
        })
    }

    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path.as_ref())?;
        Ok(Self {
            file,
            size: 0,
            writable: true,
        })
    }
}

impl IoBackend for FileBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let n = self.size.saturating_sub(offset).min(buf.len() as u64) as usize;
        #[cfg(unix)]
        {
            Ok(self.file.read_at(&mut buf[..n], offset)?)
        }
        #[cfg(windows)]
        {
            Ok(self.file.seek_read(&mut buf[..n], offset)?)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(offset))?;
            Ok(f.read(&mut buf[..n])?)
        }
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        if !self.writable {
            return Err(Error::NotWritable);
        }
        #[cfg(unix)]
        let n = self.file.write_at(data, offset)?;
        #[cfg(windows)]
        let n = self.file.seek_write(data, offset)?;
        #[cfg(not(any(unix, windows)))]
        let n = {
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(offset))?;
            f.write(data)?
        };
        self.size = self.size.max(offset + n as u64);
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

/// Read-only memory-mapped file backend. The mapping backs `as_slice`
/// for parsing; bulk reads go through the file handle instead, so a
/// scan of the whole file does not fault every page into the process.
pub struct MmapBackend {
    file: File,
    map: memmap2::Mmap,
}

impl MmapBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path.as_ref())?;
        // SAFETY: mapping is read-only; the file is not mutated through this handle.
        let map = unsafe { memmap2::Mmap::map(&file)? };
        Ok(Self { file, map })
    }
}

impl IoBackend for MmapBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.map.len() as u64 {
            return Ok(0);
        }
        let n = (self.map.len() as u64 - offset).min(buf.len() as u64) as usize;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            Ok(self.file.read_at(&mut buf[..n], offset)?)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            Ok(self.file.seek_read(&mut buf[..n], offset)?)
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(offset))?;
            Ok(f.read(&mut buf[..n])?)
        }
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<usize> {
        Err(Error::NotWritable)
    }

    fn size(&self) -> u64 {
        self.map.len() as u64
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.map)
    }
}

/// Backend over an already-open file descriptor: the `io_fd` plugin.
/// Takes ownership of `fd`; reads and writes use positional IO on it.
#[cfg(unix)]
pub struct FdBackend {
    file: File,
    size: u64,
}

#[cfg(unix)]
impl FdBackend {
    pub fn from_fd(fd: std::os::unix::io::RawFd) -> Result<Self> {
        // SAFETY: the caller hands over ownership of a valid open fd.
        let file = unsafe { File::from_raw_fd(fd) };
        let size = file.metadata()?.len();
        Ok(Self { file, size })
    }
}

#[cfg(unix)]
impl IoBackend for FdBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        Ok(self.file.read_at(buf, offset)?)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        Ok(self.file.write_at(data, offset)?)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Growable in-memory backend.
#[derive(Debug, Default)]
pub struct MemoryBackend {
    data: Vec<u8>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        Self { data }
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }
}

impl IoBackend for MemoryBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let off = offset as usize;
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let off = offset as usize;
        let end = off.saturating_add(data.len());
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        self.data[off..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.data)
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Reads zeros, discards writes. Size is fixed at construction.
#[derive(Debug, Default)]
pub struct NullBackend {
    size: u64,
}

impl NullBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_size(size: u64) -> Self {
        Self { size }
    }
}

impl IoBackend for NullBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let n = (self.size - offset).min(buf.len() as u64) as usize;
        buf[..n].fill(0);
        Ok(n)
    }

    fn write_at(&mut self, _offset: u64, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Sparse backend: written chunks are stored, gaps read as the fill
/// byte (zero by default). Adjacent or overlapping writes merge into
/// one chunk, later bytes winning, like the reference sparse buffer.
#[derive(Debug, Default)]
pub struct SparseBackend {
    chunks: BTreeMap<u64, Vec<u8>>,
    size: u64,
    fill: u8,
}

impl SparseBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// A sparse backend whose gaps read as `fill` (0xff for ihex/srec).
    pub fn with_fill(fill: u8) -> Self {
        Self {
            fill,
            ..Self::default()
        }
    }

    /// Written chunks in address order.
    pub fn chunks(&self) -> impl Iterator<Item = (&u64, &Vec<u8>)> {
        self.chunks.iter()
    }

    /// Lowest written address, if any.
    pub fn min_addr(&self) -> Option<u64> {
        self.chunks.keys().next().copied()
    }

    /// One past the highest written address, if any.
    pub fn max_addr(&self) -> Option<u64> {
        self.chunks
            .iter()
            .next_back()
            .map(|(&start, chunk)| start + chunk.len() as u64)
    }
}

impl IoBackend for SparseBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.size - offset).min(buf.len() as u64) as usize;
        buf[..n].fill(self.fill);
        let end = offset + n as u64;
        for (&start, chunk) in self.chunks.range(..end) {
            let chunk_end = start + chunk.len() as u64;
            if chunk_end <= offset {
                continue;
            }
            let lo = offset.max(start);
            let hi = end.min(chunk_end);
            let src = &chunk[(lo - start) as usize..(hi - start) as usize];
            buf[(lo - offset) as usize..(hi - offset) as usize].copy_from_slice(src);
        }
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(data.len() as u64);
        // Merge with the chunk before, any chunk starting inside the
        // range, and a chunk starting exactly at its end.
        let mut overlapping: Vec<(u64, Vec<u8>)> = Vec::new();
        if let Some((&start, chunk)) = self.chunks.range(..offset).next_back()
            && start + chunk.len() as u64 >= offset
        {
            overlapping.push((start, chunk.clone()));
        }
        for (&start, chunk) in self.chunks.range(offset..end) {
            overlapping.push((start, chunk.clone()));
        }
        if let Some((&start, chunk)) = self.chunks.range(end..=end).next() {
            overlapping.push((start, chunk.clone()));
        }
        let mut new_start = offset;
        let mut new_end = end;
        for &(start, ref chunk) in &overlapping {
            new_start = new_start.min(start);
            new_end = new_end.max(start + chunk.len() as u64);
        }
        let mut merged = vec![self.fill; (new_end - new_start) as usize];
        for (start, chunk) in &overlapping {
            let lo = (start - new_start) as usize;
            merged[lo..lo + chunk.len()].copy_from_slice(chunk);
        }
        let lo = (offset - new_start) as usize;
        merged[lo..lo + data.len()].copy_from_slice(data);
        for (start, _) in &overlapping {
            self.chunks.remove(start);
        }
        self.chunks.insert(new_start, merged);
        self.size = self.size.max(new_end);
        Ok(data.len())
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Gzip backend (the `gzip` IO plugin): the whole file is
/// decompressed into memory on open, like the reference, which
/// inflates with `r_inflate` and keeps the result in a buffer.
/// Writes update the buffer but are never written back to the file:
/// the reference logs "TODO: Writing changes into gzipped files is
/// not yet supported" on close, and neither do we. Writes are also
/// clamped to the decompressed size, as the reference clamps them.
pub struct GzipBackend {
    data: Vec<u8>,
    changed: bool,
}

impl GzipBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = std::fs::read(path.as_ref())?;
        Self::from_gzipped(&bytes)
    }

    pub fn from_gzipped(bytes: &[u8]) -> Result<Self> {
        use std::io::Read as _;
        let mut decoder = flate2::read::GzDecoder::new(bytes);
        let mut data = Vec::new();
        decoder.read_to_end(&mut data)?;
        Ok(Self {
            data,
            changed: false,
        })
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }

    /// True once a write has changed the in-memory buffer.
    pub fn has_changed(&self) -> bool {
        self.changed
    }
}

impl IoBackend for GzipBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let off = offset as usize;
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let off = offset as usize;
        if off >= self.data.len() {
            if data.is_empty() {
                return Ok(0);
            }
            return Err(Error::OutOfBounds(offset));
        }
        let n = (self.data.len() - off).min(data.len());
        self.data[off..off + n].copy_from_slice(&data[..n]);
        self.changed = true;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.data)
    }
}

/// XALZ backend (the `xalz` IO plugin): a Xamarin LZ4 assembly.
/// The file is a 12-byte header (`"XALZ"`, 4 unused bytes, LE32
/// decompressed size at offset 8) followed by one LZ4 block. The
/// whole file is decompressed into memory on open, like the
/// reference, which inflates with `r_inflate_lz4` and keeps the
/// result in a buffer. Writes update the buffer (clamped to the
/// decompressed size) but are never written back to the file.
pub struct XalzBackend {
    data: Vec<u8>,
    changed: bool,
}

impl XalzBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = std::fs::read(path.as_ref())?;
        Self::from_xalz(&bytes)
    }

    pub fn from_xalz(bytes: &[u8]) -> Result<Self> {
        // The reference requires more than the 12-byte header and
        // at most i32::MAX bytes.
        if bytes.len() <= 0xc || bytes.len() > i32::MAX as usize {
            return Err(Error::InvalidInput(
                "xalz file is too small to hold a header and an LZ4 block".into(),
            ));
        }
        let osz = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let data = lz4_flex::decompress(&bytes[0xc..], osz)
            .map_err(|e| Error::InvalidInput(format!("xalz LZ4 decompression failed: {e}")))?;
        if data.len() != osz {
            eprintln!("WARN: Invalid decompressed size");
        }
        Ok(Self {
            data,
            changed: false,
        })
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }

    /// True once a write has changed the in-memory buffer.
    pub fn has_changed(&self) -> bool {
        self.changed
    }
}

impl IoBackend for XalzBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let off = offset as usize;
        if off >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(buf.len());
        buf[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let off = offset as usize;
        if off >= self.data.len() {
            if data.is_empty() {
                return Ok(0);
            }
            return Err(Error::OutOfBounds(offset));
        }
        let n = (self.data.len() - off).min(data.len());
        self.data[off..off + n].copy_from_slice(&data[..n]);
        self.changed = true;
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn is_writable(&self) -> bool {
        true
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.data)
    }
}

/// ar archive member backend: one member of a Unix `ar` archive,
/// a port of the reference's `libr/io/p/io_ar.c` +
/// `libr/io/p/ar/ar.c`. The URI is `ar://<archive>//<member>` (the
/// `lib://` scheme is the same thing). The archive is `!<arch>\n`
/// followed by 60-byte member headers (name\[16\], timestamp\[12\],
/// uid\[6\], gid\[6\], mode\[8\], size\[10\], "`\n"). Headers start
/// at even offsets (a `\n` pad byte fills an odd gap). `/` is the
/// symbol table (skipped), `//` the long-name table; a member named
/// `/<offset>` takes its name from that table (`name/\n` entries),
/// other members are named `name/`. Reads and writes are clamped
/// to the member, like the reference's `ar_read_at`/`ar_write_at`
/// — except the reference's write path adds the member start
/// twice, which is not reproduced here. The archive is opened
/// read-write when possible, read-only otherwise (the reference
/// opens it read-write unconditionally and fails on read-only
/// archives). `arall://`/`liball://` (open every member) is not
/// supported: this crate has no open-many API.
pub struct ArBackend {
    file: File,
    start: u64,
    size: u64,
    name: String,
    writable: bool,
}

impl ArBackend {
    /// Open `member` inside the archive at `path`.
    pub fn open_member(path: impl AsRef<Path>, member: &str) -> Result<Self> {
        let data = std::fs::read(path.as_ref())?;
        let (start, size, name) = find_ar_member(&data, member)?;
        let (file, writable) = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())
        {
            Ok(f) => (f, true),
            Err(_) => (File::open(path.as_ref())?, false),
        };
        Ok(Self {
            file,
            start,
            size,
            name,
            writable,
        })
    }

    /// Open an `ar://` or `lib://` URI.
    pub fn open(uri: &str) -> Result<Self> {
        let rest = uri
            .strip_prefix("ar://")
            .or_else(|| uri.strip_prefix("lib://"))
            .ok_or_else(|| Error::InvalidInput(format!("not an ar:// or lib:// URI: {uri}")))?;
        // The reference splits at the first "//" after the scheme.
        let (archive, member) = rest.split_once("//").ok_or_else(|| {
            Error::InvalidInput(format!("ar:// URI needs <archive>//<member>: {uri}"))
        })?;
        if member.is_empty() {
            return Err(Error::InvalidInput(format!(
                "ar:// URI needs a member name: {uri}"
            )));
        }
        Self::open_member(archive, member)
    }

    /// The member name inside the archive.
    pub fn member_name(&self) -> &str {
        &self.name
    }
}

impl IoBackend for ArBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let n = self.size.saturating_sub(offset).min(buf.len() as u64) as usize;
        #[cfg(unix)]
        {
            Ok(self.file.read_at(&mut buf[..n], self.start + offset)?)
        }
        #[cfg(windows)]
        {
            Ok(self.file.seek_read(&mut buf[..n], self.start + offset)?)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(self.start + offset))?;
            Ok(f.read(&mut buf[..n])?)
        }
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        if !self.writable {
            return Err(Error::NotWritable);
        }
        if offset > self.size {
            return Err(Error::OutOfBounds(offset));
        }
        let n = self.size.saturating_sub(offset).min(data.len() as u64) as usize;
        #[cfg(unix)]
        let written = self.file.write_at(&data[..n], self.start + offset)?;
        #[cfg(windows)]
        let written = self.file.seek_write(&data[..n], self.start + offset)?;
        #[cfg(not(any(unix, windows)))]
        let written = {
            let mut f = self.file.try_clone()?;
            f.seek(SeekFrom::Start(self.start + offset))?;
            f.write(&data[..n])?
        };
        Ok(written)
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn flush(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

/// Find one member of an ar archive: its data offset, size and
/// resolved name (`libr/io/p/ar/ar.c` `ar_parse_header` + `ar_open_file`).
fn find_ar_member(data: &[u8], member: &str) -> Result<(u64, u64, String)> {
    if data.len() < 8 || &data[..8] != b"!<arch>\n" {
        return Err(Error::InvalidInput(
            "not an ar archive: bad magic".to_string(),
        ));
    }
    let mut off = 8usize;
    let mut long_names: Option<&[u8]> = None;
    loop {
        // Headers start at even offsets; an odd gap holds one '\n'.
        if off % 2 == 1 {
            if data.get(off) != Some(&b'\n') {
                return Err(Error::InvalidInput(format!(
                    "malformed ar: expected newline pad at 0x{off:x}"
                )));
            }
            off += 1;
        }
        if off == data.len() {
            break;
        }
        let hdr = data
            .get(off..off + 60)
            .ok_or_else(|| Error::InvalidInput(format!("truncated ar header at 0x{off:x}")))?;
        if &hdr[58..60] != b"`\n" {
            return Err(Error::InvalidInput(format!(
                "malformed ar: bad header end at 0x{off:x}"
            )));
        }
        // The numeric fields must be empty or decimal (never '-').
        for (field, label) in [
            (&hdr[16..28], "timestamp"),
            (&hdr[28..34], "uid"),
            (&hdr[34..40], "gid"),
            (&hdr[40..48], "mode"),
            (&hdr[48..58], "size"),
        ] {
            let f = trim_ar_field(field);
            if !f.is_empty() && (f.starts_with('-') || !f.bytes().all(|b| b.is_ascii_digit())) {
                return Err(Error::InvalidInput(format!(
                    "malformed ar: bad {label} in header at 0x{off:x}"
                )));
            }
        }
        let size_field = trim_ar_field(&hdr[48..58]);
        if size_field.is_empty() {
            return Err(Error::InvalidInput(format!(
                "malformed ar: bad size in header at 0x{off:x}"
            )));
        }
        let size: u64 = size_field.parse().map_err(|_| {
            Error::InvalidInput(format!("malformed ar: bad size in header at 0x{off:x}"))
        })?;
        let data_start = off + 60;
        let data_end = data_start.saturating_add(size as usize);
        if data_end > data.len() {
            return Err(Error::InvalidInput(format!(
                "malformed ar: member at 0x{off:x} extends past end of file"
            )));
        }
        let name_field = trim_ar_field(&hdr[0..16]);
        if name_field == "/" {
            // Symbol table: skip.
        } else if name_field == "//" {
            if long_names.is_some() {
                return Err(Error::InvalidInput(
                    "malformed ar: two long-name tables".to_string(),
                ));
            }
            long_names = Some(&data[data_start..data_end]);
        } else {
            let name = resolve_ar_name(name_field, long_names).ok_or_else(|| {
                Error::InvalidInput(format!(
                    "malformed ar: invalid file name in header at 0x{off:x}"
                ))
            })?;
            if name == member {
                return Ok((data_start as u64, size, name));
            }
        }
        off = data_end;
    }
    Err(Error::InvalidInput(format!(
        "no member {member:?} in ar archive"
    )))
}

/// An ar header field with trailing spaces removed.
fn trim_ar_field(field: &[u8]) -> &str {
    let mut end = field.len();
    while end > 0 && field[end - 1] == b' ' {
        end -= 1;
    }
    std::str::from_utf8(&field[..end]).unwrap_or("")
}

/// Resolve an ar member name: `name/` is the name itself, `/<offset>`
/// looks it up in the long-name table. Returns `None` for names the
/// reference rejects (no slash, or a slash with a non-empty tail).
fn resolve_ar_name(name_field: &str, long_names: Option<&[u8]>) -> Option<String> {
    let (head, tail) = name_field.split_once('/')?;
    if head.is_empty() {
        if !tail.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let off: u64 = tail.parse().ok()?;
        let tbl = long_names?;
        // Entries are "name/\n": the reference takes the bytes up to
        // the '\n' (or NUL) minus one, dropping the trailing '/'.
        let off = off as usize;
        if off > tbl.len() {
            return None;
        }
        let mut i = off;
        while i < tbl.len() && tbl[i] != b'\n' && tbl[i] != 0 {
            i += 1;
        }
        if i == off {
            return None;
        }
        let len = (i - off).saturating_sub(1);
        Some(String::from_utf8_lossy(&tbl[off..off + len]).into_owned())
    } else if tail.is_empty() {
        Some(head.to_string())
    } else {
        None
    }
}

/// Cyclic backend (the `cyclic` IO plugin): a zero-filled buffer of
/// `cycle` bytes that reads and writes wrap around, so the file is
/// effectively infinite — `cyclic://32` reads zeros forever, and a
/// write at offset 30 of 4 bytes lands at 30, 31, 0, 1. The
/// reference backs this with its malloc plugin over a calloc'd
/// buffer of `cycle` bytes; its seek from the end returns
/// UT64_MAX - 1, while here `size()` reports the cycle length and
/// reads wrap instead of stopping there.
pub struct CyclicBackend {
    data: Vec<u8>,
    cycle: usize,
}

impl CyclicBackend {
    /// A zero-filled cycle of `cycle` bytes; fails for a zero cycle,
    /// as the reference refuses to allocate 0 bytes.
    pub fn new(cycle: usize) -> Result<Self> {
        if cycle == 0 {
            return Err(Error::InvalidInput(
                "cyclic:// cycle must be at least 1".to_string(),
            ));
        }
        Ok(Self {
            data: vec![0; cycle],
            cycle,
        })
    }

    /// The cycle length in bytes.
    pub fn cycle(&self) -> usize {
        self.cycle
    }
}

impl IoBackend for CyclicBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut pos = (offset % self.cycle as u64) as usize;
        let mut done = 0;
        while done < buf.len() {
            let n = (self.cycle - pos).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&self.data[pos..pos + n]);
            done += n;
            pos = 0;
        }
        Ok(done)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut pos = (offset % self.cycle as u64) as usize;
        let mut done = 0;
        while done < data.len() {
            let n = (self.cycle - pos).min(data.len() - done);
            self.data[pos..pos + n].copy_from_slice(&data[done..done + n]);
            done += n;
            pos = 0;
        }
        Ok(done)
    }

    fn size(&self) -> u64 {
        self.cycle as u64
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.data)
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Treebuf backend (the `treebuf` IO plugin): a sparse buffer with
/// no size restriction. Unwritten bytes read as 0xff (the
/// reference's `io->Oxff` fill), reads always return the full
/// count, and seek-to-end lands at `u64::MAX - 1`, so `size` is
/// effectively unbounded. The only URI is exactly `treebuf://`.
#[derive(Debug)]
pub struct TreebufBackend {
    sparse: SparseBackend,
}

impl Default for TreebufBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl TreebufBackend {
    pub fn new() -> Self {
        Self {
            sparse: SparseBackend::with_fill(0xff),
        }
    }

    /// The plugin's `reset` system command: drop every chunk.
    pub fn reset(&mut self) {
        self.sparse = SparseBackend::with_fill(0xff);
    }
}

impl IoBackend for TreebufBackend {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        buf.fill(0xff);
        // Overlay written chunks; SparseBackend clamps to its own
        // size, which is exactly the written extent.
        let _ = self.sparse.read_at(offset, buf)?;
        Ok(buf.len())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        self.sparse.write_at(offset, data)
    }

    fn size(&self) -> u64 {
        u64::MAX - 1
    }

    fn is_writable(&self) -> bool {
        true
    }
}

/// Open a URI: `gzip://`, `xalz://`, `ihex://`, `srec://` or `cyclic://`
/// followed by a path, `ar://` or `lib://` followed by
/// `<archive>//<member>`, or `bits://<bits>[le|be]/<path>`.
/// Anything else is not a URI this crate handles.
pub fn open_uri(uri: &str) -> Result<Box<dyn IoBackend>> {
    if let Some(path) = uri.strip_prefix("gzip://") {
        Ok(Box::new(GzipBackend::open(path)?))
    } else if let Some(path) = uri.strip_prefix("xalz://") {
        Ok(Box::new(XalzBackend::open(path)?))
    } else if let Some(path) = uri.strip_prefix("ihex://") {
        Ok(Box::new(crate::hex::IhexBackend::open(path)?))
    } else if let Some(path) = uri.strip_prefix("srec://") {
        Ok(Box::new(crate::hex::SrecBackend::open(path)?))
    } else if uri.starts_with("ar://") || uri.starts_with("lib://") {
        Ok(Box::new(ArBackend::open(uri)?))
    } else if let Some(size) = uri.strip_prefix("cyclic://") {
        Ok(Box::new(CyclicBackend::new(parse_cyclic_size(size)?)?))
    } else if uri == "treebuf://" {
        Ok(Box::new(TreebufBackend::new()))
    } else if uri.starts_with("bits://") {
        Ok(Box::new(crate::bits::BitsBackend::open(uri)?))
    } else {
        Err(Error::InvalidInput(format!(
            "not a supported IO URI: {uri}"
        )))
    }
}

/// Parse the `cyclic://` size the way the reference's `r_num_math`
/// does for the common forms: decimal, or `0x`-prefixed hex.
fn parse_cyclic_size(s: &str) -> Result<usize> {
    let s = s.trim();
    let n = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16)
    } else {
        s.parse::<usize>()
    };
    match n {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(Error::InvalidInput(format!(
            "cyclic:// size must be a positive number, got {s:?}"
        ))),
    }
}

/// Convenience: open a file, falling back to mmap for large read-only reads.
pub fn open_file(path: impl AsRef<Path>) -> Result<FileBackend> {
    FileBackend::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_backend<B: IoBackend>(mut b: B, writable: bool) {
        if writable {
            assert_eq!(b.write_at(4, b"abcd").unwrap(), 4);
            let mut buf = [0u8; 4];
            assert_eq!(b.read_at(4, &mut buf).unwrap(), 4);
            assert_eq!(&buf, b"abcd");
            let mut gap = [0xffu8; 4];
            assert_eq!(b.read_at(0, &mut gap).unwrap(), 4);
            assert_eq!(&gap, &[0, 0, 0, 0]);
        }
    }

    #[test]
    fn memory_backend() {
        let b = MemoryBackend::new();
        assert_eq!(b.size(), 0);
        assert_eq!(b.read_at(0, &mut [0u8; 4]).unwrap(), 0);
        check_backend(MemoryBackend::new(), true);
    }

    #[test]
    fn null_backend() {
        let b = NullBackend::with_size(8);
        let mut buf = [0xffu8; 4];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 4);
        assert_eq!(buf, [0; 4]);
        assert_eq!(b.read_at(8, &mut buf).unwrap(), 0);
    }

    #[test]
    fn sparse_backend() {
        check_backend(SparseBackend::new(), true);
        let mut b = SparseBackend::new();
        b.write_at(0x1000, b"XYZ").unwrap();
        let mut buf = [0u8; 8];
        b.read_at(0xffe, &mut buf).unwrap();
        assert_eq!(&buf, &[0, 0, b'X', b'Y', b'Z', 0, 0, 0]);
    }

    #[test]
    fn file_backend_roundtrip() {
        let path = scratch_path("r2io_test_file.bin");
        let mut b = FileBackend::create(&path).unwrap();
        b.write_at(0, b"data").unwrap();
        b.flush().unwrap();
        drop(b);
        let mut b = FileBackend::open(&path).unwrap();
        assert_eq!(b.size(), 4);
        let mut buf = [0u8; 4];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"data");
        assert!(b.write_at(0, b"x").is_err());
        std::fs::remove_file(path).unwrap();
    }

    /// Scratch files live under the workspace target dir, never /tmp.
    fn scratch_path(name: &str) -> std::path::PathBuf {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch-parity");
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn sparse_backend_merges_adjacent_writes() {
        let mut b = SparseBackend::new();
        b.write_at(0, b"AAAA").unwrap();
        b.write_at(4, b"BBBB").unwrap();
        assert_eq!(b.chunks().count(), 1);
        assert_eq!(b.min_addr(), Some(0));
        assert_eq!(b.max_addr(), Some(8));
        // Overlapping write wins where it overlaps.
        b.write_at(2, b"XX").unwrap();
        assert_eq!(b.chunks().count(), 1);
        let mut buf = [0u8; 8];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"AAXXBBBB");
        // A gap keeps chunks separate.
        b.write_at(0x100, b"Z").unwrap();
        assert_eq!(b.chunks().count(), 2);
        assert_eq!(b.max_addr(), Some(0x101));
    }

    #[test]
    fn sparse_backend_fill_byte() {
        let mut b = SparseBackend::with_fill(0xff);
        b.write_at(4, b"AB").unwrap();
        let mut buf = [0u8; 6];
        b.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, &[0xff, 0xff, 0xff, 0xff, b'A', b'B']);
    }

    #[test]
    fn gzip_backend_roundtrip() {
        use std::io::Write as _;
        let payload =
            b"hello gzip world, this is a longer payload for testing gzip decompression 0123456789";
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(payload).unwrap();
        let gzipped = encoder.finish().unwrap();
        let path = scratch_path("r2io_test_gzip.gz");
        std::fs::write(&path, &gzipped).unwrap();

        let mut b = GzipBackend::open(&path).unwrap();
        assert_eq!(b.size(), payload.len() as u64);
        assert_eq!(b.as_slice().unwrap(), payload);
        let mut buf = [0u8; 5];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"hello");
        assert_eq!(b.read_at(payload.len() as u64, &mut buf).unwrap(), 0);

        // Writes update the buffer but never the file on disk.
        assert!(!b.has_changed());
        assert_eq!(b.write_at(0, b"HELLO").unwrap(), 5);
        assert!(b.has_changed());
        assert_eq!(&b.as_slice().unwrap()[..5], b"HELLO");
        // Writes past the decompressed size are clamped to it.
        assert_eq!(
            b.write_at(payload.len() as u64 - 2, b"0123456789").unwrap(),
            2
        );
        assert!(b.write_at(payload.len() as u64 + 1, b"x").is_err());
        b.flush().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), gzipped);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn gzip_backend_rejects_bad_data() {
        assert!(GzipBackend::from_gzipped(b"not gzip at all").is_err());
        assert!(GzipBackend::from_gzipped(b"").is_err());
    }

    fn xalz_bytes(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(b"XALZ");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&lz4_flex::compress(payload));
        out
    }

    #[test]
    fn xalz_backend_roundtrip() {
        let payload = b"hello xalz world, an LZ4-compressed Xamarin assembly payload 0123456789";
        let path = scratch_path("r2io_test_xalz.bin");
        std::fs::write(&path, xalz_bytes(payload)).unwrap();

        let mut b = XalzBackend::open(&path).unwrap();
        assert_eq!(b.size(), payload.len() as u64);
        assert_eq!(b.as_slice().unwrap(), payload);
        let mut buf = [0u8; 5];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"hello");
        assert_eq!(b.read_at(payload.len() as u64, &mut buf).unwrap(), 0);

        // Writes update the buffer but never the file on disk.
        assert!(!b.has_changed());
        assert_eq!(b.write_at(0, b"HELLO").unwrap(), 5);
        assert!(b.has_changed());
        assert_eq!(&b.as_slice().unwrap()[..5], b"HELLO");
        // Writes past the decompressed size are clamped to it.
        assert_eq!(
            b.write_at(payload.len() as u64 - 2, b"0123456789").unwrap(),
            2
        );
        assert!(b.write_at(payload.len() as u64 + 1, b"x").is_err());
        b.flush().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), xalz_bytes(payload));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn xalz_backend_rejects_bad_data() {
        assert!(XalzBackend::from_xalz(b"").is_err());
        assert!(XalzBackend::from_xalz(b"XALZ").is_err());
        // Header only: no LZ4 block after the 12-byte header.
        let mut hdr = xalz_bytes(b"hello");
        hdr.truncate(12);
        assert!(XalzBackend::from_xalz(&hdr).is_err());
        // Garbage where the LZ4 block should be.
        let mut bad = xalz_bytes(b"hello world, some payload here");
        bad[12] = 0xff;
        bad[13] = 0xff;
        assert!(XalzBackend::from_xalz(&bad).is_err());
    }

    #[test]
    fn cyclic_backend_wraps() {
        // Reference `r2 -c 'px 32' cyclic://32` reads zeros, and
        // `w hello` at 0 shows the write persisting in the cycle.
        let mut b = CyclicBackend::new(8).unwrap();
        assert_eq!(b.size(), 8);
        assert_eq!(b.cycle(), 8);
        let mut buf = [0xffu8; 20];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 20);
        assert_eq!(&buf, &[0u8; 20]);
        // A read starting mid-cycle wraps to the start: "ABCD" written
        // at 6 lands at 6, 7, 0, 1, so the cycle is [C, D, 0, 0, 0, 0, A, B].
        assert_eq!(b.write_at(6, b"ABCD").unwrap(), 4);
        let mut buf = [0u8; 8];
        assert_eq!(b.read_at(6, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"ABCD\0\0\0\0");
        // A read far past the cycle still wraps (100 % 8 == 4).
        let mut buf = [0u8; 4];
        assert_eq!(b.read_at(100, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"\0\0AB");
        assert!(b.is_writable());
        assert_eq!(b.as_slice().unwrap(), b"CD\0\0\0\0AB");
        assert!(CyclicBackend::new(0).is_err());
    }

    #[test]
    fn open_uri_dispatches() {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"uri-data").unwrap();
        let gzipped = encoder.finish().unwrap();
        let path = scratch_path("r2io_test_uri.gz");
        std::fs::write(&path, &gzipped).unwrap();
        let uri = format!("gzip://{}", path.display());
        let b = open_uri(&uri).unwrap();
        assert_eq!(b.size(), 8);
        assert_eq!(b.as_slice().unwrap(), b"uri-data");
        let b = open_uri("cyclic://32").unwrap();
        assert_eq!(b.size(), 32);
        let b = open_uri("cyclic://0x20").unwrap();
        assert_eq!(b.size(), 32);
        assert!(open_uri("cyclic://0").is_err());
        assert!(open_uri("cyclic://abc").is_err());
        let mut b = open_uri("treebuf://").unwrap();
        assert_eq!(b.size(), u64::MAX - 1);
        let mut buf = [0u8; 4];
        assert_eq!(b.read_at(0x1000, &mut buf).unwrap(), 4);
        assert_eq!(buf, [0xff; 4]);
        assert_eq!(b.write_at(2, b"AB").unwrap(), 2);
        let mut buf = [0u8; 6];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 6);
        assert_eq!(buf, [0xff, 0xff, b'A', b'B', 0xff, 0xff]);
        assert!(open_uri("treebuf://x").is_err());
        assert!(open_uri("plain-file.bin").is_err());
        assert!(open_uri("http://example.com/x").is_err());
        std::fs::remove_file(path).unwrap();

        let xpath = scratch_path("r2io_test_uri.xalz");
        std::fs::write(&xpath, xalz_bytes(b"uri-data")).unwrap();
        let uri = format!("xalz://{}", xpath.display());
        let b = open_uri(&uri).unwrap();
        assert_eq!(b.size(), 8);
        assert_eq!(b.as_slice().unwrap(), b"uri-data");
        assert!(b.is_writable());
        std::fs::remove_file(xpath).unwrap();
    }

    fn ar_header(name: &str, size: usize) -> Vec<u8> {
        let mut h = vec![b' '; 60];
        h[0..name.len()].copy_from_slice(name.as_bytes());
        let s = size.to_string();
        h[48..48 + s.len()].copy_from_slice(s.as_bytes());
        h[58] = b'`';
        h[59] = b'\n';
        h
    }

    fn ar_fixture() -> Vec<u8> {
        // magic, "/" symbol table (skipped), "//" long-name table,
        // "foo.o/" (odd size, so a '\n' pad follows), "/0" (long
        // name "longname.o" from the table).
        let mut b = Vec::new();
        b.extend_from_slice(b"!<arch>\n");
        b.extend_from_slice(&ar_header("/", 4));
        b.extend_from_slice(b"SYM!");
        b.extend_from_slice(&ar_header("//", 12));
        b.extend_from_slice(b"longname.o/\n");
        b.extend_from_slice(&ar_header("foo.o/", 5));
        b.extend_from_slice(b"FOO!!");
        b.push(b'\n'); // odd-size pad
        b.extend_from_slice(&ar_header("/0", 6));
        b.extend_from_slice(b"LONG!!");
        b
    }

    #[test]
    fn ar_backend_opens_members() {
        let path = scratch_path("r2io_test_ar.a");
        std::fs::write(&path, ar_fixture()).unwrap();
        let mut b = ArBackend::open_member(&path, "foo.o").unwrap();
        assert_eq!(b.member_name(), "foo.o");
        assert_eq!(b.size(), 5);
        let mut buf = [0u8; 5];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"FOO!!");
        // Short read at EOF, zero bytes past it.
        assert_eq!(b.read_at(3, &mut buf).unwrap(), 2);
        assert_eq!(b.read_at(5, &mut buf).unwrap(), 0);
        // Writes land in the archive file at the member offset.
        assert_eq!(b.write_at(1, b"XX").unwrap(), 2);
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"FXX!!");
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[204..209], b"FXX!!");
        // Writes are clamped to the member.
        assert_eq!(b.write_at(4, b"0123456789").unwrap(), 1);
        assert!(b.write_at(6, b"x").is_err());
        // Long names come from the "//" table.
        let b2 = ArBackend::open_member(&path, "longname.o").unwrap();
        assert_eq!(b2.member_name(), "longname.o");
        assert_eq!(b2.size(), 6);
        let mut buf = [0u8; 6];
        assert_eq!(b2.read_at(0, &mut buf).unwrap(), 6);
        assert_eq!(&buf, b"LONG!!");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ar_backend_rejects_bad_archives() {
        let path = scratch_path("r2io_test_ar_bad.a");
        std::fs::write(&path, ar_fixture()).unwrap();
        assert!(ArBackend::open_member(&path, "missing.o").is_err());
        // The symbol table is not a member.
        assert!(ArBackend::open_member(&path, "/").is_err());
        std::fs::write(&path, b"not an archive at all").unwrap();
        assert!(ArBackend::open_member(&path, "foo.o").is_err());
        // Truncated header.
        let mut bad = ar_fixture();
        bad.truncate(100);
        std::fs::write(&path, &bad).unwrap();
        assert!(ArBackend::open_member(&path, "foo.o").is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ar_uri_dispatches() {
        let path = scratch_path("r2io_test_ar_uri.a");
        std::fs::write(&path, ar_fixture()).unwrap();
        let uri = format!("ar://{}//foo.o", path.display());
        let b = open_uri(&uri).unwrap();
        assert_eq!(b.size(), 5);
        let uri = format!("lib://{}//longname.o", path.display());
        let b = open_uri(&uri).unwrap();
        assert_eq!(b.size(), 6);
        // No member separator, empty member, and open-many are errors.
        assert!(open_uri(&format!("ar://{}", path.display())).is_err());
        assert!(open_uri(&format!("ar://{}//", path.display())).is_err());
        assert!(open_uri(&format!("arall://{}", path.display())).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn mmap_backend_roundtrip() {
        let path = scratch_path("r2io_test_mmap.bin");
        std::fs::write(&path, b"mmap-data-0123456789").unwrap();
        let mut b = MmapBackend::open(&path).unwrap();
        assert_eq!(b.size(), 20);
        // The mapping itself backs `as_slice`.
        assert_eq!(b.as_slice().unwrap(), b"mmap-data-0123456789");
        let mut buf = [0u8; 4];
        assert_eq!(b.read_at(5, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"data");
        // Short read at EOF, zero bytes past it.
        assert_eq!(b.read_at(18, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"89");
        assert_eq!(b.read_at(20, &mut buf).unwrap(), 0);
        assert!(!b.is_writable());
        assert!(b.write_at(0, b"x").is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn fd_backend_roundtrip() {
        use std::os::unix::io::IntoRawFd;
        let path = scratch_path("r2io_test_fd.bin");
        std::fs::write(&path, b"fd-data").unwrap();
        let file = File::open(&path).unwrap();
        // Ownership of the descriptor moves into the backend.
        let b = FdBackend::from_fd(file.into_raw_fd()).unwrap();
        assert_eq!(b.size(), 7);
        let mut buf = [0u8; 7];
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 7);
        assert_eq!(&buf, b"fd-data");
        assert_eq!(b.read_at(7, &mut buf).unwrap(), 0);
        std::fs::remove_file(path).unwrap();
    }
}

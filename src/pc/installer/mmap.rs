use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

/// Read-only memory-mapped file (or owned buffer fallback on non-Unix platforms).
///
/// Sharing an `Arc<MappedFile>` across threads gives lock-free `&[u8]` access with zero
/// `lseek()`/`read()` syscalls and zero heap duplication for 100–500 MiB installers.
pub(super) struct MappedFile {
    inner: Mapping,
}

enum Mapping {
    #[cfg(unix)]
    Mmap(memmap2::Mmap),
    Owned(Vec<u8>),
}

impl MappedFile {
    pub(super) fn open(path: &Path) -> Result<Arc<Self>> {
        let file = File::open(path).with_context(|| format!("Open {}", path.display()))?;
        Self::from_file(&file).with_context(|| format!("Map {}", path.display()))
    }

    pub(super) fn from_file(file: &File) -> io::Result<Arc<Self>> {
        let len = file.metadata()?.len();
        if len == 0 {
            return Ok(Arc::new(Self {
                inner: Mapping::Owned(Vec::new()),
            }));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file too large to map"))?;

        #[cfg(unix)]
        // SAFETY: As with any file-backed mapping, the input file must remain
        // unchanged while its bytes are being accessed.
        if let Ok(mapping) = unsafe {
            memmap2::MmapOptions::new()
                .len(len_usize)
                .map_copy_read_only(file)
        } {
            return Ok(Arc::new(Self {
                inner: Mapping::Mmap(mapping),
            }));
        }

        let mut buf = Vec::with_capacity(len_usize);
        let mut reader = file.try_clone()?;
        io::Read::read_to_end(&mut reader, &mut buf)?;
        Ok(Arc::new(Self {
            inner: Mapping::Owned(buf),
        }))
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u8] {
        match &self.inner {
            #[cfg(unix)]
            Mapping::Mmap(mapping) => mapping,
            Mapping::Owned(v) => v,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub(super) fn slice(&self, offset: u64, size: u64) -> Result<&[u8]> {
        let start = usize::try_from(offset).context("archive region offset overflow")?;
        let len = usize::try_from(size).context("archive region size overflow")?;
        let end = start
            .checked_add(len)
            .context("archive region end overflow")?;
        let all = self.as_slice();
        ensure!(end <= all.len(), "archive region extends past end of file");
        Ok(&all[start..end])
    }

    #[cfg(unix)]
    pub(super) fn advise_sequential(&self) {
        if let Mapping::Mmap(mapping) = &self.inner {
            let _ = mapping.advise(memmap2::Advice::Sequential);
        }
    }

    #[cfg(not(unix))]
    pub(super) fn advise_sequential(&self) {}
}

/// Owned `Read + Seek` view over a byte slice inside an `Arc<MappedFile>`.
#[derive(Clone)]
pub(super) struct MappedCursor {
    file: Arc<MappedFile>,
    start: usize,
    end: usize,
    pos: usize,
}

impl MappedCursor {
    pub(super) fn new(file: Arc<MappedFile>, offset: u64, size: u64) -> Result<Self> {
        let start = usize::try_from(offset).context("cursor offset overflow")?;
        let len = usize::try_from(size).context("cursor size overflow")?;
        let end = start.checked_add(len).context("cursor end overflow")?;
        ensure!(end <= file.len(), "cursor region extends past end of file");
        Ok(Self {
            file,
            start,
            end,
            pos: 0,
        })
    }

    pub(super) fn full(file: Arc<MappedFile>) -> Self {
        let end = file.len();
        Self {
            file,
            start: 0,
            end,
            pos: 0,
        }
    }
}

impl io::Read for MappedCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let slice = &self.file.as_slice()[self.start..self.end];
        if self.pos >= slice.len() {
            return Ok(0);
        }
        let n = buf.len().min(slice.len() - self.pos);
        buf[..n].copy_from_slice(&slice[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl io::Seek for MappedCursor {
    fn seek(&mut self, from: io::SeekFrom) -> io::Result<u64> {
        let len = (self.end - self.start) as u64;
        let next = match from {
            io::SeekFrom::Start(off) => Some(off),
            io::SeekFrom::Current(delta) => (self.pos as u64).checked_add_signed(delta),
            io::SeekFrom::End(delta) => len.checked_add_signed(delta),
        }
        .filter(|&p| p <= len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside mapped region"))?;
        self.pos = next as usize;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};

    #[test]
    fn mapped_file_handles_empty_and_bounded_views() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        std::fs::write(&empty, []).unwrap();
        assert!(MappedFile::open(&empty).unwrap().as_slice().is_empty());

        let path = dir.path().join("bytes");
        std::fs::write(&path, b"abcdef").unwrap();
        let file = MappedFile::open(&path).unwrap();
        file.advise_sequential();
        assert_eq!(file.slice(1, 3).unwrap(), b"bcd");
        assert!(file.slice(4, 3).is_err());

        let mut cursor = MappedCursor::new(file, 1, 3).unwrap();
        assert_eq!(cursor.seek(SeekFrom::End(-1)).unwrap(), 2);
        assert!(cursor.seek(SeekFrom::Current(2)).is_err());
        let mut remaining = Vec::new();
        cursor.read_to_end(&mut remaining).unwrap();
        assert_eq!(remaining, b"d");
    }
}

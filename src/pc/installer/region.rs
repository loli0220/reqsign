use std::io::{self, Read, Seek, SeekFrom};

pub(super) struct Region<R> {
    reader: R,
    start: u64,
    size: u64,
    position: u64,
}

impl<R: Seek> Region<R> {
    pub(super) fn new(mut reader: R, start: u64, size: u64) -> io::Result<Self> {
        let length = reader.seek(SeekFrom::End(0))?;
        if !start.checked_add(size).is_some_and(|end| end <= length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid archive region",
            ));
        }
        reader.seek(SeekFrom::Start(start))?;
        Ok(Self {
            reader,
            start,
            size,
            position: 0,
        })
    }
}

impl<R: Read> Read for Region<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.size - self.position;
        let len = (buffer.len() as u64).min(remaining) as usize;
        let read = self.reader.read(&mut buffer[..len])?;
        self.position += read as u64;
        Ok(read)
    }
}

impl<R: Seek> Seek for Region<R> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
            SeekFrom::End(offset) => self.size.checked_add_signed(offset),
        }
        .filter(|&position| position <= self.size)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "seek outside archive region")
        })?;
        self.reader.seek(SeekFrom::Start(self.start + position))?;
        self.position = position;
        Ok(position)
    }
}

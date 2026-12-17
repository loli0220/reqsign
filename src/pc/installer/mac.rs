use super::Member;
use super::region::Region;
use anyhow::{Context, Result, ensure};
use dmg::DmgReader;
use hfsplus::{EntryKind, HfsVolume};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR_SIZE: u64 = 512;
// GPT stores the first three components of a GUID in little-endian order.
const APPLE_HFS_GUID: [u8; 16] = [
    0, 0x53, 0x46, 0x48, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
const APP_DIR: &str = "/QQ.app/Contents/Resources/app";
const READ_AHEAD: usize = 1024 * 1024;
const CACHED_CHUNKS: usize = 8;

type Partition = Region<DmgReader<BufReader<File>>>;

pub(super) type MacPackage = HfsVolume<VolumeReader>;

pub(super) struct VolumeReader {
    reader: Partition,
    position: u64,
    size: u64,
    chunks: VecDeque<Chunk>,
}

struct Chunk {
    start: u64,
    bytes: Vec<u8>,
}

impl Read for VolumeReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position == self.size {
            return Ok(0);
        }
        // The DMG reader returns the remainder of the current compressed run.
        // Preserve recent ranges because HFS catalog traversal revisits them.
        if let Some(index) = self.chunks.iter().position(|chunk| {
            self.position >= chunk.start && self.position - chunk.start < chunk.bytes.len() as u64
        }) {
            let chunk = self.chunks.remove(index).unwrap();
            self.chunks.push_front(chunk);
        } else {
            let mut bytes = if self.chunks.len() == CACHED_CHUNKS {
                self.chunks.pop_back().unwrap().bytes
            } else {
                Vec::new()
            };
            bytes.resize(READ_AHEAD, 0);
            self.reader.seek(SeekFrom::Start(self.position))?;
            let count = self.reader.read(&mut bytes)?;
            if count == 0 {
                return Ok(0);
            }
            bytes.truncate(count);
            self.chunks.push_front(Chunk {
                start: self.position,
                bytes,
            });
        }
        let chunk = self.chunks.front().unwrap();
        let offset = (self.position - chunk.start) as usize;
        let count = output.len().min(chunk.bytes.len() - offset);
        output[..count].copy_from_slice(&chunk.bytes[offset..offset + count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for VolumeReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
            SeekFrom::End(offset) => self.size.checked_add_signed(offset),
        }
        .filter(|&position| position <= self.size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside HFS volume"))?;
        self.position = position;
        Ok(position)
    }
}

pub(super) fn open(path: &Path) -> Result<MacPackage> {
    let mut disk =
        DmgReader::open(BufReader::new(File::open(path)?)).context("Open QQ disk image")?;
    let disk_size = disk.virtual_disk_size();
    let (start, size) = hfs_partition(&mut disk, disk_size)?;
    let partition = Region::new(disk, start, size)?;
    HfsVolume::open(VolumeReader {
        reader: partition,
        position: 0,
        size,
        chunks: VecDeque::with_capacity(CACHED_CHUNKS),
    })
    .context("Open QQ HFS+ volume")
}

pub(super) fn copy_members(volume: &mut MacPackage, members: &mut [Member<'_>]) -> Result<()> {
    for member in members {
        let name = member.name;
        let path = format!("{APP_DIR}/{name}");
        volume.set_max_in_memory(Some(member.limit));
        let stat = volume.stat(&path)?;
        ensure!(
            matches!(stat.kind, EntryKind::File),
            "QQ {name} is not a regular file"
        );
        super::check_size(stat.size, member.limit)?;
        let copied = volume.read_file_to(&path, &mut member.output)?;
        ensure!(copied == stat.size, "Incomplete QQ {name}");
        member.copied = true;
    }
    Ok(())
}

fn hfs_partition(reader: &mut (impl Read + Seek), disk_size: u64) -> Result<(u64, u64)> {
    let mut signature = [0; 2];
    reader.seek(SeekFrom::Start(1024))?;
    reader.read_exact(&mut signature)?;
    if matches!(&signature, b"H+" | b"HX") {
        return Ok((0, disk_size));
    }

    let mut header = [0; 92];
    reader.seek(SeekFrom::Start(SECTOR_SIZE))?;
    reader.read_exact(&mut header)?;
    ensure!(
        &header[..8] == b"EFI PART",
        "Expected an HFS+ volume or a GPT disk image"
    );
    let table_lba = u64::from_le_bytes(header[72..80].try_into()?);
    let count = u64::from(u32::from_le_bytes(header[80..84].try_into()?));
    let entry_size = u64::from(u32::from_le_bytes(header[84..88].try_into()?));
    ensure!(
        entry_size >= 128 && count <= 16_384,
        "Invalid GPT partition table size"
    );
    let table = table_lba
        .checked_mul(SECTOR_SIZE)
        .context("Invalid GPT partition table offset")?;
    let length = count * entry_size;
    ensure!(
        table
            .checked_add(length)
            .is_some_and(|end| end <= disk_size),
        "GPT partition table extends past the disk image"
    );

    let mut partition = None;
    let mut entry = [0; 48];
    for index in 0..count {
        reader.seek(SeekFrom::Start(table + index * entry_size))?;
        reader.read_exact(&mut entry)?;
        if entry[..16] != APPLE_HFS_GUID {
            continue;
        }
        ensure!(
            partition.is_none(),
            "Disk image contains multiple HFS+ partitions"
        );
        let first = u64::from_le_bytes(entry[32..40].try_into()?);
        let last = u64::from_le_bytes(entry[40..48].try_into()?);
        let start = first
            .checked_mul(SECTOR_SIZE)
            .context("Invalid HFS+ partition start")?;
        let end = last
            .checked_add(1)
            .and_then(|lba| lba.checked_mul(SECTOR_SIZE))
            .filter(|&end| end > start && end <= disk_size)
            .context("Invalid HFS+ partition end")?;
        partition = Some((start, end - start));
    }
    partition.context("Disk image has no HFS+ partition")
}

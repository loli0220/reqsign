use super::region::Region;
use anyhow::{Context, Result, ensure};
use dmg::DmgReader;
use hfsplus::{EntryKind, HfsVolume};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

const SECTOR_SIZE: u64 = 512;
// GPT stores the first three components of a GUID in little-endian order.
const APPLE_HFS_GUID: [u8; 16] = [
    0, 0x53, 0x46, 0x48, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
const APP_DIR: &str = "/QQ.app/Contents/Resources/app";

pub(super) type MacPackage = HfsVolume<BufReader<Region<DmgReader<BufReader<File>>>>>;

pub(super) fn open(path: &Path) -> Result<MacPackage> {
    let mut disk =
        DmgReader::open(BufReader::new(File::open(path)?)).context("Open QQ disk image")?;
    let disk_size = disk.virtual_disk_size();
    let (start, size) = hfs_partition(&mut disk, disk_size)?;
    let partition = Region::new(disk, start, size)?;
    // Read ahead by a full UDIF chunk so small HFS reads reuse its decompressed data.
    HfsVolume::open(BufReader::with_capacity(1024 * 1024, partition)).context("Open QQ HFS+ volume")
}

pub(super) fn copy_member(
    volume: &mut MacPackage,
    name: &str,
    limit: u64,
    output: &mut impl Write,
) -> Result<()> {
    let path = format!("{APP_DIR}/{name}");
    volume.set_max_in_memory(Some(limit));
    let stat = volume.stat(&path)?;
    ensure!(
        matches!(stat.kind, EntryKind::File),
        "QQ {name} is not a regular file"
    );
    super::check_size(stat.size, limit)?;
    let copied = volume.read_file_to(&path, output)?;
    ensure!(copied == stat.size, "Incomplete QQ {name}");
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

use super::Member;
use super::mmap::{MappedCursor, MappedFile};
use super::region::Region;
use anyhow::{Context, Result, bail, ensure};
use dmg::DmgReader;
use hfsplus::{EntryKind, HfsVolume};
use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

const SECTOR_SIZE: u64 = 512;
// GPT stores the first three components of a GUID in little-endian order.
const APPLE_HFS_GUID: [u8; 16] = [
    0, 0x53, 0x46, 0x48, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
const APP_DIR: &str = "/QQ.app/Contents/Resources/app";
const MAX_SUB_APP_ID_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_RUN_BYTES: usize = 64 * 1024 * 1024;
const CACHED_RUNS: usize = 32;
const PREFETCH_BATCH: usize = 24;
const FALLBACK_READ_AHEAD: usize = 4 * 1024 * 1024;
const FALLBACK_CACHED_CHUNKS: usize = 8;

const KOLY_MAGIC: u32 = 0x6b6f_6c79; // "koly"
const MISH_MAGIC: u32 = 0x6d69_7368; // "mish"
const BLK_ZERO: u32 = 0x0000_0000;
const BLK_RAW: u32 = 0x0000_0001;
const BLK_IGNORE: u32 = 0x0000_0002;
const BLK_ZLIB: u32 = 0x8000_0005;
const BLK_BZIP2: u32 = 0x8000_0006;
const BLK_LZMA: u32 = 0x8000_0008;
const BLK_COMMENT: u32 = 0x7fff_fffe;
const BLK_LAST: u32 = 0xffff_ffff;

pub(super) enum MacPackage {
    Parallel(Box<HfsVolume<ParallelDmgVolume>>),
    Fallback(Box<HfsVolume<FallbackVolumeReader>>),
}

pub(super) fn open(mapped: Arc<MappedFile>) -> Result<MacPackage> {
    if let Ok(Some(dmg)) = FastDmg::parse(Arc::clone(&mapped)) {
        let mut cursor = ParallelDmgReader::new(dmg, 0, 0);
        let disk_size = cursor.dmg.disk_size;
        cursor.end = disk_size;
        let (start, size) = hfs_partition(&mut cursor, disk_size)?;
        let volume = ParallelDmgVolume::new(cursor.dmg, start, size);
        return Ok(MacPackage::Parallel(Box::new(
            HfsVolume::open(volume).context("Open QQ HFS+ volume")?,
        )));
    }

    // Fallback to dmg-core for exotic compression codecs (e.g. ADC / LZFSE).
    let mut disk = DmgReader::open(MappedCursor::full(mapped)).context("Open QQ disk image")?;
    let disk_size = disk.virtual_disk_size();
    let (start, size) = hfs_partition(&mut disk, disk_size)?;
    let partition = Region::new(disk, start, size)?;
    Ok(MacPackage::Fallback(Box::new(
        HfsVolume::open(FallbackVolumeReader {
            reader: partition,
            position: 0,
            size,
            chunks: VecDeque::with_capacity(FALLBACK_CACHED_CHUNKS),
        })
        .context("Open QQ HFS+ volume")?,
    )))
}

pub(super) fn copy_members(volume: &mut MacPackage, members: &mut [Member<'_>]) -> Result<()> {
    match volume {
        MacPackage::Parallel(v) => copy_members_inner(v, members),
        MacPackage::Fallback(v) => copy_members_inner(v, members),
    }
}

/// Scan the leading bytes of `major.node` inside the mounted macOS DMG for `QQAppId/<SubAppId>`.
///
/// macOS QQNT `package.json` omits `appid`, while `major.node` embeds `QQAppId/<9-digit SubAppId>`
/// near offset ~500 KiB, so streaming just the first chunk takes ~10 ms without unpacking `major.node`.
pub(super) fn detect_sub_app_id(volume: &mut MacPackage) -> Option<u32> {
    match volume {
        MacPackage::Parallel(v) => detect_sub_app_id_inner(v),
        MacPackage::Fallback(v) => detect_sub_app_id_inner(v),
    }
}

fn detect_sub_app_id_inner<R: Read + Seek>(volume: &mut HfsVolume<R>) -> Option<u32> {
    let path = format!("{APP_DIR}/major.node");
    let mut reader = volume.open_file(&path).ok()?;
    scan_qq_app_id_reader(&mut reader, MAX_SUB_APP_ID_SCAN_BYTES)
}

/// Stream up to `max_bytes` from `reader` and return the first `QQAppId/<u32>` found.
pub(crate) fn scan_qq_app_id_reader<R: Read>(reader: &mut R, max_bytes: usize) -> Option<u32> {
    const NEEDLE: &[u8] = b"QQAppId/";
    const OVERLAP: usize = 32;
    let mut buf = vec![0u8; 64 * 1024 + OVERLAP];
    let mut carry = 0usize;
    let mut total = 0usize;
    while total < max_bytes {
        let to_read = (buf.len() - carry).min(max_bytes - total);
        let n = match reader.read(&mut buf[carry..carry + to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let valid = carry + n;
        if let Some(id) = scan_qq_app_id(&buf[..valid]) {
            return Some(id);
        }
        total += n;
        carry = valid.min(OVERLAP.max(NEEDLE.len()));
        buf.copy_within(valid - carry..valid, 0);
    }
    None
}

/// Extract a numeric `SubAppId` from a `QQAppId/<digits>` marker inside a byte slice.
pub(crate) fn scan_qq_app_id(bytes: &[u8]) -> Option<u32> {
    const NEEDLE: &[u8] = b"QQAppId/";
    let mut offset = 0usize;
    while offset + NEEDLE.len() < bytes.len() {
        let rel = bytes[offset..]
            .windows(NEEDLE.len())
            .position(|w| w == NEEDLE)?;
        let start = offset + rel + NEEDLE.len();
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if (7..=10).contains(&(end - start))
            && let Ok(s) = std::str::from_utf8(&bytes[start..end])
            && let Ok(id) = s.parse::<u32>()
            && id > 0
        {
            return Some(id);
        }
        offset = start;
    }
    None
}

fn copy_members_inner<R: Read + Seek>(
    volume: &mut HfsVolume<R>,
    members: &mut [Member<'_>],
) -> Result<()> {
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

// ── Fast Parallel UDIF DMG Reader ─────────────────────────────────────────────

#[derive(Clone, Copy)]
struct BlkxRun {
    entry_type: u32,
    /// Absolute byte offset on the virtual disk where this run begins.
    virt_start: u64,
    /// Uncompressed length in bytes.
    virt_len: u64,
    /// Absolute byte offset in the `.dmg` file.
    file_offset: u64,
    /// Compressed byte length in the `.dmg` file.
    file_len: u64,
}

struct FastDmg {
    file: Arc<MappedFile>,
    disk_size: u64,
    /// Sorted, non-overlapping runs across all partitions.
    runs: Vec<BlkxRun>,
}

impl FastDmg {
    /// Parse UDIF `koly` + XML plist `mish` run table.
    /// Returns `Ok(None)` when the DMG contains codecs handled only by `dmg-core` (e.g. LZFSE/ADC).
    fn parse(file: Arc<MappedFile>) -> Result<Option<Self>> {
        let data = file.as_slice();
        if data.len() < 512 {
            return Ok(None);
        }
        let koly = &data[data.len() - 512..];
        if be_u32(koly, 0) != KOLY_MAGIC {
            return Ok(None);
        }
        let xml_offset = be_u64(koly, 216) as usize;
        let xml_length = be_u64(koly, 224) as usize;
        let sector_count = be_u64(koly, 492);
        let disk_size = sector_count
            .checked_mul(SECTOR_SIZE)
            .context("DMG disk size overflow")?;
        if xml_offset
            .checked_add(xml_length)
            .is_none_or(|end| end > data.len())
        {
            return Ok(None);
        }
        let xml = std::str::from_utf8(&data[xml_offset..xml_offset + xml_length])
            .context("DMG XML plist is not UTF-8")?;

        let Some(blkx_pos) = xml.find("<key>blkx</key>") else {
            return Ok(None);
        };
        let rest = &xml[blkx_pos..];
        let Some(arr_start) = rest.find("<array>") else {
            return Ok(None);
        };
        let Some(arr_end) = rest[arr_start..].find("</array>") else {
            return Ok(None);
        };
        let blkx_xml = &rest[arr_start..arr_start + arr_end];

        let mut runs = Vec::new();
        let mut cursor = blkx_xml;
        while let Some(dstart) = cursor.find("<data>") {
            let after = &cursor[dstart + 6..];
            let Some(dend) = after.find("</data>") else {
                break;
            };
            let b64 = &after[..dend];
            cursor = &after[dend + 7..];

            let raw = decode_base64_ws(b64)?;
            if raw.len() < 204 || be_u32(&raw, 0) != MISH_MAGIC {
                return Ok(None);
            }
            let part_sector_base = be_u64(&raw, 8);
            let file_data_offset = be_u64(&raw, 24);
            let count = be_u32(&raw, 200) as usize;
            if 204 + count * 40 > raw.len() {
                return Ok(None);
            }

            for i in 0..count {
                let off = 204 + i * 40;
                let entry_type = be_u32(&raw, off);
                if entry_type == BLK_COMMENT || entry_type == BLK_LAST {
                    continue;
                }
                if !matches!(
                    entry_type,
                    BLK_ZERO | BLK_IGNORE | BLK_RAW | BLK_ZLIB | BLK_BZIP2 | BLK_LZMA
                ) {
                    // Defer exotic codecs (ADC / LZFSE) to dmg-core fallback.
                    return Ok(None);
                }
                let sector_start = be_u64(&raw, off + 8);
                let sector_len = be_u64(&raw, off + 16);
                let data_offset = be_u64(&raw, off + 24);
                let data_length = be_u64(&raw, off + 32);
                if sector_len == 0 {
                    continue;
                }
                let virt_start = part_sector_base
                    .checked_add(sector_start)
                    .and_then(|s| s.checked_mul(SECTOR_SIZE))
                    .context("DMG run virtual start overflow")?;
                let virt_len = sector_len
                    .checked_mul(SECTOR_SIZE)
                    .context("DMG run virtual length overflow")?;
                if matches!(entry_type, BLK_ZLIB | BLK_BZIP2 | BLK_LZMA)
                    && virt_len as usize > MAX_RUN_BYTES
                {
                    return Ok(None);
                }
                let file_offset = file_data_offset
                    .checked_add(data_offset)
                    .context("DMG run file offset overflow")?;
                if matches!(entry_type, BLK_RAW | BLK_ZLIB | BLK_BZIP2 | BLK_LZMA)
                    && file_offset
                        .checked_add(data_length)
                        .is_none_or(|end| end > data.len() as u64)
                {
                    return Ok(None);
                }
                runs.push(BlkxRun {
                    entry_type,
                    virt_start,
                    virt_len,
                    file_offset,
                    file_len: data_length,
                });
            }
        }

        if runs.is_empty() {
            return Ok(None);
        }
        runs.sort_by_key(|r| r.virt_start);
        Ok(Some(Self {
            file,
            disk_size,
            runs,
        }))
    }

    fn find_run(&self, virt_pos: u64) -> Option<usize> {
        let idx = self.runs.partition_point(|r| r.virt_start <= virt_pos);
        if idx == 0 {
            return None;
        }
        let r = self.runs[idx - 1];
        if virt_pos < r.virt_start + r.virt_len {
            Some(idx - 1)
        } else {
            None
        }
    }

    fn decompress_run(&self, run: BlkxRun) -> io::Result<Vec<u8>> {
        let expected = run.virt_len as usize;
        match run.entry_type {
            BLK_ZERO | BLK_IGNORE => Ok(vec![0u8; expected]),
            BLK_RAW => {
                let s = run.file_offset as usize;
                let e = s + run.file_len as usize;
                Ok(self.file.as_slice()[s..e].to_vec())
            }
            BLK_BZIP2 => {
                let s = run.file_offset as usize;
                let e = s + run.file_len as usize;
                let mut dec = bzip2::read::BzDecoder::new(&self.file.as_slice()[s..e]);
                let mut out = Vec::with_capacity(expected);
                dec.read_to_end(&mut out)?;
                Ok(out)
            }
            BLK_ZLIB => {
                let s = run.file_offset as usize;
                let e = s + run.file_len as usize;
                let mut dec = flate2::read::ZlibDecoder::new(&self.file.as_slice()[s..e]);
                let mut out = Vec::with_capacity(expected);
                dec.read_to_end(&mut out)?;
                Ok(out)
            }
            BLK_LZMA => {
                let s = run.file_offset as usize;
                let e = s + run.file_len as usize;
                let mut dec = lzma_rust2::XzReader::new_mem_limit(
                    &self.file.as_slice()[s..e],
                    true,
                    64 * 1024,
                );
                let mut out = Vec::with_capacity(expected);
                dec.read_to_end(&mut out)?;
                Ok(out)
            }
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported DMG run type {other:#010x}"),
            )),
        }
    }
}

/// Lightweight virtual-disk reader used during GPT partition discovery.
struct ParallelDmgReader {
    dmg: FastDmg,
    start: u64,
    end: u64,
    pos: u64,
}

impl ParallelDmgReader {
    fn new(dmg: FastDmg, start: u64, end: u64) -> Self {
        Self {
            dmg,
            start,
            end,
            pos: 0,
        }
    }
}

impl Read for ParallelDmgReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = self.end - self.start;
        if buf.is_empty() || self.pos >= len {
            return Ok(0);
        }
        let virt = self.start + self.pos;
        let idx = self
            .dmg
            .find_run(virt)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no DMG run"))?;
        let run = self.dmg.runs[idx];
        let decompressed = self.dmg.decompress_run(run)?;
        let off = (virt - run.virt_start) as usize;
        if off >= decompressed.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DMG run underrun",
            ));
        }
        let avail = (decompressed.len() - off).min((len - self.pos) as usize);
        let n = buf.len().min(avail);
        buf[..n].copy_from_slice(&decompressed[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for ParallelDmgReader {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let len = self.end - self.start;
        let next = match from {
            SeekFrom::Start(off) => Some(off),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => len.checked_add_signed(d),
        }
        .filter(|&p| p <= len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside DMG"))?;
        self.pos = next;
        Ok(next)
    }
}

struct CachedRun {
    run_idx: usize,
    virt_start: u64,
    bytes: Vec<u8>,
}

/// Partition-scoped HFS+ volume reader backed by `FastDmg` with exact run-boundary LRU caching
/// and 8-core parallel prefetch decompression on sequential file streams (`wrapper.node`).
pub(super) struct ParallelDmgVolume {
    dmg: FastDmg,
    part_start: u64,
    part_size: u64,
    position: u64,
    cache: VecDeque<CachedRun>,
    last_batch_end: Option<usize>,
    seq_streak: usize,
    threads: usize,
}

impl ParallelDmgVolume {
    fn new(dmg: FastDmg, part_start: u64, part_size: u64) -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 8);
        Self {
            dmg,
            part_start,
            part_size,
            position: 0,
            cache: VecDeque::with_capacity(CACHED_RUNS),
            last_batch_end: None,
            seq_streak: 0,
            threads,
        }
    }

    fn fetch_run(&mut self, run_idx: usize) -> io::Result<()> {
        let is_seq = self.last_batch_end == Some(run_idx);
        if is_seq {
            self.seq_streak += 1;
        } else {
            self.seq_streak = 0;
        }

        // Once sequential streaming is detected (e.g. reading `wrapper.node` across ~85 BZIP2 runs),
        // prefetch a batch of up to 24 runs using dynamic work-stealing across all CPU cores so
        // faster cores don't wait on slower big.LITTLE cores.
        let batch_size = if self.seq_streak >= 1 && self.threads > 1 {
            PREFETCH_BATCH
        } else {
            1
        };

        let part_end = self.part_start + self.part_size;
        let mut to_decode = Vec::with_capacity(batch_size);
        for k in 0..batch_size {
            let idx = run_idx + k;
            let Some(&run) = self.dmg.runs.get(idx) else {
                break;
            };
            if run.virt_start >= part_end {
                break;
            }
            if k > 0 {
                let prev = self.dmg.runs[idx - 1];
                if run.virt_start != prev.virt_start + prev.virt_len {
                    break;
                }
                if self.cache.iter().any(|c| c.run_idx == idx) {
                    break;
                }
            }
            to_decode.push((idx, run));
        }
        self.last_batch_end = Some(run_idx + to_decode.len());

        let decoded: Vec<(usize, u64, Vec<u8>)> = if to_decode.len() == 1 {
            let (idx, run) = to_decode[0];
            vec![(idx, run.virt_start, self.dmg.decompress_run(run)?)]
        } else {
            use std::sync::Mutex;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let dmg = &self.dmg;
            let tasks = &to_decode;
            let next = AtomicUsize::new(0);
            let slots: Vec<Mutex<Option<io::Result<Vec<u8>>>>> =
                (0..tasks.len()).map(|_| Mutex::new(None)).collect();
            let workers = self.threads.min(tasks.len());

            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= tasks.len() {
                                break;
                            }
                            let (_, run) = tasks[i];
                            let res = dmg.decompress_run(run);
                            *slots[i].lock().unwrap() = Some(res);
                        }
                    });
                }
            });

            let mut out = Vec::with_capacity(tasks.len());
            for (i, &(idx, run)) in tasks.iter().enumerate() {
                let bytes = slots[i].lock().unwrap().take().unwrap()?;
                out.push((idx, run.virt_start, bytes));
            }
            out
        };

        // Insert in reverse so `run_idx` sits at the front and `run_idx + 1..` stay warm in LRU.
        for (idx, virt_start, bytes) in decoded.into_iter().rev() {
            if self.cache.len() >= CACHED_RUNS {
                self.cache.pop_back();
            }
            self.cache.push_front(CachedRun {
                run_idx: idx,
                virt_start,
                bytes,
            });
        }
        Ok(())
    }
}

impl Read for ParallelDmgVolume {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position >= self.part_size {
            return Ok(0);
        }
        let virt = self.part_start + self.position;
        if let Some(pos) = self
            .cache
            .iter()
            .position(|c| virt >= c.virt_start && (virt - c.virt_start) < c.bytes.len() as u64)
        {
            if pos > 0 {
                let hit = self.cache.remove(pos).unwrap();
                self.cache.push_front(hit);
            }
        } else {
            let run_idx = self
                .dmg
                .find_run(virt)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no DMG run"))?;
            self.fetch_run(run_idx)?;
        }

        let chunk = self.cache.front().unwrap();
        let off = (virt - chunk.virt_start) as usize;
        if off >= chunk.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DMG run underrun",
            ));
        }
        let avail = (chunk.bytes.len() - off).min((self.part_size - self.position) as usize);
        let n = output.len().min(avail);
        output[..n].copy_from_slice(&chunk.bytes[off..off + n]);
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for ParallelDmgVolume {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let next = match from {
            SeekFrom::Start(off) => Some(off),
            SeekFrom::Current(d) => self.position.checked_add_signed(d),
            SeekFrom::End(d) => self.part_size.checked_add_signed(d),
        }
        .filter(|&p| p <= self.part_size)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside HFS volume"))?;
        self.position = next;
        Ok(next)
    }
}

// ── Fallback dmg-core Reader (4 MiB read-ahead eliminates double-decompression) ─

type FallbackPartition = Region<DmgReader<MappedCursor>>;

pub(super) struct FallbackVolumeReader {
    reader: FallbackPartition,
    position: u64,
    size: u64,
    chunks: VecDeque<FallbackChunk>,
}

struct FallbackChunk {
    start: u64,
    bytes: Vec<u8>,
}

impl Read for FallbackVolumeReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.position == self.size {
            return Ok(0);
        }
        if let Some(index) = self.chunks.iter().position(|chunk| {
            self.position >= chunk.start && self.position - chunk.start < chunk.bytes.len() as u64
        }) {
            let chunk = self.chunks.remove(index).unwrap();
            self.chunks.push_front(chunk);
        } else {
            let mut bytes = if self.chunks.len() == FALLBACK_CACHED_CHUNKS {
                self.chunks.pop_back().unwrap().bytes
            } else {
                Vec::new()
            };
            bytes.resize(FALLBACK_READ_AHEAD, 0);
            self.reader.seek(SeekFrom::Start(self.position))?;
            let count = self.reader.read(&mut bytes)?;
            if count == 0 {
                return Ok(0);
            }
            bytes.truncate(count);
            self.chunks.push_front(FallbackChunk {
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

impl Seek for FallbackVolumeReader {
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

#[inline]
fn be_u32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

#[inline]
fn be_u64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

fn decode_base64_ws(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("Invalid base64 byte {b:#x} in DMG plist"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

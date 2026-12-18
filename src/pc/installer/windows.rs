use super::mmap::{MappedCursor, MappedFile};
use super::{Manifest, Member};
use anyhow::{Context, Result, bail, ensure};
use lzma_rust2::LzmaReader;
use lzma_rust2::filter::bcj2::Bcj2Reader;
use object::endian::LittleEndian;
use object::read::FileKind;
use object::read::pe::{PeFile32, PeFile64, ResourceDirectory};
use sevenz_rust2::{Archive, ArchiveReader, BlockDecoder, EncoderMethod, Password};
use std::io::{self, Read};
use std::sync::{Arc, mpsc};

// The QQ payload uses a 512 MiB LZMA dictionary. The decoder also accounts for its working state.
const MAX_DECODER_MEMORY_KIB: usize = 513 * 1024;
const PIPE_CHUNK_BYTES: usize = 256 * 1024;
const PIPE_DEPTH: usize = 8;

pub(super) struct WindowsPackage {
    archive: Archive,
    mapped: Arc<MappedFile>,
    archive_offset: u64,
    archive_size: u64,
    app_dir: String,
    header_version: String,
}

impl WindowsPackage {
    pub(super) fn open(mapped: Arc<MappedFile>) -> Result<Self> {
        let (archive_offset, archive_size) = archive_resource(mapped.as_slice())?;
        let cursor = MappedCursor::new(Arc::clone(&mapped), archive_offset, archive_size)?;
        let reader =
            ArchiveReader::new_with_memory_limit(cursor, Password::empty(), MAX_DECODER_MEMORY_KIB)
                .context("Open the Windows installer 7z resource")?;
        let archive = reader.archive().clone();
        let mut app_dirs = archive.files.iter().filter_map(|entry| {
            if entry.is_directory() {
                return None;
            }
            let dir = entry.name().strip_prefix("Files/versions/")?;
            let (version, suffix) = dir.split_once('/')?;
            if version.is_empty() || suffix != "resources/app/package.json" {
                return None;
            }
            Some((
                entry.name().strip_suffix("/package.json")?,
                version.to_owned(),
            ))
        });
        let (app_dir, header_version) = app_dirs
            .next()
            .context("QQ package.json was not found in the 7z resource")?;
        ensure!(
            app_dirs.next().is_none(),
            "Installer contains multiple QQ package manifests"
        );
        let app_dir = app_dir.to_owned();
        Ok(Self {
            archive,
            mapped,
            archive_offset,
            archive_size,
            app_dir,
            header_version,
        })
    }

    /// Fast metadata inspection from the 7z directory path (`Files/versions/<ver>/...`),
    /// avoiding decompressing ~540 MiB of solid BCJ2+LZMA1 just to read the version string.
    pub(super) fn inspect_manifest(&self) -> Manifest {
        Manifest {
            name: "qq".into(),
            platform: "win32".into(),
            version: self.header_version.clone(),
        }
    }

    pub(super) fn copy_members(&mut self, members: &mut [Member<'_>]) -> Result<()> {
        self.mapped.advise_sequential();
        let mut targets = Vec::with_capacity(members.len());
        for (member_index, member) in members.iter().enumerate() {
            let name = member.name;
            let path = format!("{}/{name}", self.app_dir);
            let mut files = self
                .archive
                .files
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.name() == path);
            let (index, file) = files
                .next()
                .with_context(|| format!("QQ {name} was not found"))?;
            ensure!(
                files.next().is_none(),
                "Installer contains more than one QQ {name}"
            );
            ensure!(!file.is_directory(), "QQ {name} is not a regular file");
            super::check_size(file.size(), member.limit)?;
            let block = self.archive.stream_map.file_block_index[index]
                .context("QQ file has no 7z data block")?;
            targets.push((block, index, member_index));
        }
        targets.sort_by_key(|target| target.0);

        let password = Password::empty();
        for group in targets.chunk_by(|a, b| a.0 == b.0) {
            let block_idx = group[0].0;
            // Fast path: 3-thread parallel LZMA1 + BCJ2 pipeline (official QQ Windows installer
            // uses a single solid BCJ2+3xLZMA1 folder). Skips CRC32 on the ~1,950 unrelated files
            // while still checking exact CRC32 on every extracted member.
            if self.try_copy_bcj2_lzma1_parallel(block_idx, group, members)? {
                continue;
            }

            let mut cursor = MappedCursor::new(
                Arc::clone(&self.mapped),
                self.archive_offset,
                self.archive_size,
            )?;
            let decoder = BlockDecoder::new_with_memory_limit(
                1,
                MAX_DECODER_MEMORY_KIB,
                block_idx,
                &self.archive,
                &password,
                &mut cursor,
            );
            // Solid 7z entries share a decode stream. Visit every requested
            // file in this block before stopping the decoder.
            decoder.for_each_entries(&mut |entry, reader| {
                if let Some(&(_, _, member)) = group
                    .iter()
                    .find(|&&(_, index, _)| self.archive.files[index].name() == entry.name())
                {
                    members[member].copy_from(reader, entry.size())?;
                }
                Ok(group.iter().any(|&(_, _, member)| !members[member].copied))
            })?;
        }
        Ok(())
    }

    fn try_copy_bcj2_lzma1_parallel(
        &self,
        block_idx: usize,
        group: &[(usize, usize, usize)],
        members: &mut [Member<'_>],
    ) -> Result<bool> {
        let Some(block) = self.archive.blocks.get(block_idx) else {
            return Ok(false);
        };
        if block.coders.len() != 4 {
            return Ok(false);
        }
        let archive_bytes = self.mapped.slice(self.archive_offset, self.archive_size)?;
        let Some(wiring) = parse_7z_block_wiring(archive_bytes, block_idx) else {
            return Ok(false);
        };
        if wiring.packed_streams.len() != 4 || wiring.coder_in_streams.len() != 4 {
            return Ok(false);
        }

        // Locate the single top-level BCJ2 coder (`03 03 01 1b`).
        let mut coder_used = [false; 4];
        for &(_, out_idx) in &wiring.bind_pairs {
            let out_idx = out_idx as usize;
            if out_idx >= block.coders.len() {
                return Ok(false);
            }
            coder_used[out_idx] = true;
        }
        let Some(main_coder_idx) = coder_used.iter().position(|&u| !u) else {
            return Ok(false);
        };
        let main_coder = &block.coders[main_coder_idx];
        if main_coder.encoder_method_id() != EncoderMethod::ID_BCJ2
            || wiring.coder_in_streams[main_coder_idx] != 4
        {
            return Ok(false);
        }

        let mut coder_to_in_start = [0usize; 4];
        let mut si = 0usize;
        for (i, &n_in) in wiring.coder_in_streams.iter().enumerate() {
            coder_to_in_start[i] = si;
            si += n_in as usize;
        }

        // Compute byte slices for the 4 packed streams in this block.
        let first_pack_idx = self.archive.stream_map.block_first_pack_stream_index()[block_idx];
        let pack_base = 32u64
            .checked_add(self.archive.pack_pos())
            .and_then(|v| {
                v.checked_add(self.archive.stream_map.pack_stream_offsets()[first_pack_idx])
            })
            .context("7z block pack base overflow")?;

        let mut pack_slices = [&[][..]; 4];
        let mut rel_off = 0u64;
        for (i, slot) in pack_slices.iter_mut().enumerate() {
            let sz = self.archive.pack_sizes()[first_pack_idx + i];
            let s = usize::try_from(pack_base + rel_off)?;
            let e = s
                .checked_add(usize::try_from(sz)?)
                .context("7z pack slice overflow")?;
            if e > archive_bytes.len() {
                return Ok(false);
            }
            *slot = &archive_bytes[s..e];
            rel_off += sz;
        }

        // Map each of the 4 BCJ2 inputs (0=main, 1=call, 2=jump, 3=range) to either raw or LZMA1.
        enum Bcj2Input<'a> {
            Raw(&'a [u8]),
            Lzma1 {
                comp: &'a [u8],
                props_byte: u8,
                dict_size: u32,
                unpacked_size: u64,
            },
        }

        let mut bcj2_inputs: Vec<Bcj2Input<'_>> = Vec::with_capacity(4);
        let mut total_dict_kib = 0usize;
        let bcj2_in_base = coder_to_in_start[main_coder_idx];
        for k in 0..4 {
            let in_stream = (bcj2_in_base + k) as u64;
            if let Some(p) = wiring
                .packed_streams
                .iter()
                .position(|&id| id == in_stream)
            {
                bcj2_inputs.push(Bcj2Input::Raw(pack_slices[p]));
                continue;
            }
            let Some(&(_, out_idx)) = wiring
                .bind_pairs
                .iter()
                .find(|&&(in_idx, _)| in_idx == in_stream)
            else {
                return Ok(false);
            };
            let src_coder_idx = out_idx as usize;
            let src_coder = &block.coders[src_coder_idx];
            if src_coder.encoder_method_id() != EncoderMethod::ID_LZMA
                || src_coder.properties().len() < 5
            {
                return Ok(false);
            }
            let src_in = coder_to_in_start[src_coder_idx] as u64;
            let Some(p) = wiring.packed_streams.iter().position(|&id| id == src_in) else {
                return Ok(false);
            };
            let props = src_coder.properties();
            let props_byte = props[0];
            let dict_size = u32::from_le_bytes(props[1..5].try_into().unwrap());
            let unpacked_size = block.get_unpack_size_at_index(src_coder_idx);
            let effective_dict = (dict_size as u64).min(unpacked_size).max(4096) as u32;
            total_dict_kib = total_dict_kib.saturating_add((effective_dict as usize) / 1024 + 64);
            if total_dict_kib > MAX_DECODER_MEMORY_KIB + 32 * 1024 {
                return Ok(false);
            }
            bcj2_inputs.push(Bcj2Input::Lzma1 {
                comp: pack_slices[p],
                props_byte,
                dict_size: effective_dict,
                unpacked_size,
            });
        }

        // Collect all files belonging to this block in stream order.
        let first_file_idx = self.archive.stream_map.block_first_file_index[block_idx];
        let mut block_files: Vec<(usize, u64, Option<u64>)> = Vec::new();
        for file_idx in first_file_idx..self.archive.files.len() {
            if self.archive.stream_map.file_block_index[file_idx] != Some(block_idx) {
                if self.archive.files[file_idx].has_stream {
                    break;
                }
                continue;
            }
            let f = &self.archive.files[file_idx];
            if f.has_stream {
                let crc = f.has_crc.then_some(f.crc);
                block_files.push((file_idx, f.size(), crc));
            }
        }
        if block_files.is_empty() {
            return Ok(false);
        }

        let block_unpack_size = block.get_unpack_size();

        // Spawn one worker thread per LZMA1 stream so main (291 MB), call (10 MB), jump (10 MB),
        // and BCJ2 merging + file writing all run concurrently across 4 CPU cores.
        std::thread::scope(|scope| -> Result<()> {
            let mut readers: Vec<PipeOrSlice<'_>> = Vec::with_capacity(4);
            for input in bcj2_inputs {
                match input {
                    Bcj2Input::Raw(slice) => readers.push(PipeOrSlice::Slice(slice)),
                    Bcj2Input::Lzma1 {
                        comp,
                        props_byte,
                        dict_size,
                        unpacked_size,
                    } => {
                        let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(PIPE_DEPTH);
                        scope.spawn(move || {
                            let mut lz = match LzmaReader::new_with_props(
                                comp,
                                unpacked_size,
                                props_byte,
                                dict_size,
                                None,
                            ) {
                                Ok(lz) => lz,
                                Err(e) => {
                                    let _ = tx.send(Err(e));
                                    return;
                                }
                            };
                            lz.set_relaxed_end_condition(false);
                            loop {
                                let mut buf = vec![0u8; PIPE_CHUNK_BYTES];
                                match read_full_or_eof(&mut lz, &mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.truncate(n);
                                        if tx.send(Ok(buf)).is_err() {
                                            // Main thread finished extracting all targets early!
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        let _ = tx.send(Err(e));
                                        break;
                                    }
                                }
                            }
                        });
                        readers.push(PipeOrSlice::Pipe(ChannelReader {
                            rx,
                            cur: Vec::new(),
                            pos: 0,
                        }));
                    }
                }
            }

            let mut bcj2 = Bcj2Reader::new(readers, block_unpack_size);
            let mut discard = vec![0u8; PIPE_CHUNK_BYTES];

            for &(file_idx, file_size, expected_crc) in &block_files {
                if let Some(&(_, _, member_idx)) = group.iter().find(|&&(_, idx, _)| idx == file_idx)
                {
                    let mut limited = (&mut bcj2).take(file_size);
                    let mut crc_reader = CrcReader::new(&mut limited);
                    members[member_idx].copy_from(&mut crc_reader, file_size)?;
                    if let Some(expected) = expected_crc {
                        ensure!(
                            u64::from(crc_reader.sum()) == expected,
                            "CRC-32 mismatch for QQ {}",
                            members[member_idx].name
                        );
                    }
                    if group.iter().all(|&(_, _, m)| members[m].copied) {
                        // Drop `bcj2` and its channel receivers so worker threads stop immediately.
                        break;
                    }
                } else {
                    let mut rem = file_size;
                    while rem > 0 {
                        let want = (rem as usize).min(discard.len());
                        let n = bcj2.read(&mut discard[..want])?;
                        if n == 0 {
                            bail!("Unexpected EOF while skipping solid 7z entry");
                        }
                        rem -= n as u64;
                    }
                }
            }
            Ok(())
        })?;

        Ok(true)
    }
}

enum PipeOrSlice<'a> {
    Slice(&'a [u8]),
    Pipe(ChannelReader),
}

impl Read for PipeOrSlice<'_> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Slice(s) => s.read(buf),
            Self::Pipe(p) => p.read(buf),
        }
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(Ok(chunk)) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.cur.len() - self.pos);
        buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

struct CrcReader<R> {
    inner: R,
    crc: flate2::Crc,
}

impl<R> CrcReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            crc: flate2::Crc::new(),
        }
    }

    fn sum(&self) -> u32 {
        self.crc.sum()
    }
}

impl<R: Read> Read for CrcReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.crc.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn read_full_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn archive_resource(data: &[u8]) -> Result<(u64, u64)> {
    let (sections, directories) = match FileKind::parse(data)? {
        FileKind::Pe32 => {
            let pe = PeFile32::parse(data)?;
            (pe.section_table(), pe.data_directories())
        }
        FileKind::Pe64 => {
            let pe = PeFile64::parse(data)?;
            (pe.section_table(), pe.data_directories())
        }
        _ => bail!("Expected a Windows PE installer"),
    };
    let (rva, size) = directories
        .get(object::pe::IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .context("Windows installer has no resource directory")?
        .address_range();
    let (offset, available) = sections
        .pe_file_range_at(rva)
        .context("Invalid PE resource directory")?;
    ensure!(
        size <= available,
        "PE resource directory extends past its section"
    );
    let table_start = offset as usize;
    let table_len = size.min(1024 * 1024) as usize;
    let table = data
        .get(table_start..table_start + table_len)
        .context("PE resource table out of bounds")?;

    // The QQ installer stores the application archive in resource MSI/101.
    let directory = ResourceDirectory::new(table);
    let root = directory.root()?;
    let msi = root
        .entries
        .iter()
        .find(|entry| {
            entry
                .name_or_id()
                .name()
                .and_then(|name| name.to_string_lossy(directory).ok())
                .as_deref()
                == Some("MSI")
        })
        .context("No MSI resources in the Windows installer")?;
    let msi = msi
        .data(directory)?
        .table()
        .context("Invalid MSI resource table")?;
    let app = msi
        .entries
        .iter()
        .find(|entry| entry.name_or_id().id() == Some(101))
        .context("Windows installer QQ archive resource was not found")?;
    let languages = app
        .data(directory)?
        .table()
        .context("Invalid QQ archive resource table")?;
    let resource = languages
        .entries
        .first()
        .context("QQ archive resource is empty")?
        .data(directory)?
        .data()
        .context("Invalid QQ archive resource")?;
    let (offset, available) = sections
        .pe_file_range_at(resource.offset_to_data.get(LittleEndian))
        .context("Invalid QQ archive offset")?;
    let size = resource.size.get(LittleEndian);
    ensure!(size <= available, "QQ archive extends past its PE section");
    Ok((u64::from(offset), u64::from(size)))
}

struct BlockWiring {
    coder_in_streams: Vec<u64>,
    bind_pairs: Vec<(u64, u64)>,
    packed_streams: Vec<u64>,
}

fn read_7z_u64(b: &[u8], o: &mut usize) -> Option<u64> {
    let first = *b.get(*o)?;
    *o += 1;
    let mut mask = 0x80u8;
    let mut val = 0u64;
    for i in 0..8 {
        if (first & mask) == 0 {
            return Some(val | (u64::from(first & (mask - 1)) << (8 * i)));
        }
        val |= u64::from(*b.get(*o)?) << (8 * i);
        *o += 1;
        mask >>= 1;
    }
    Some(val)
}

fn decode_7z_header_bytes(archive: &[u8]) -> Option<Vec<u8>> {
    if archive.len() < 32 || &archive[..6] != b"\x37\x7a\xbc\xaf\x27\x1c" {
        return None;
    }
    let next_off = u64::from_le_bytes(archive[12..20].try_into().ok()?) as usize;
    let next_sz = u64::from_le_bytes(archive[20..28].try_into().ok()?) as usize;
    let nh_start = 32usize.checked_add(next_off)?;
    let nh = archive.get(nh_start..nh_start.checked_add(next_sz)?)?;
    match *nh.first()? {
        0x01 => Some(nh.to_vec()),
        0x17 => {
            // EncodedHeader: single LZMA1 or LZMA2 stream holding the main header.
            let mut o = 1usize;
            if *nh.get(o)? != 0x06 {
                return None;
            }
            o += 1;
            let pack_pos = read_7z_u64(nh, &mut o)? as usize;
            let num_pack = read_7z_u64(nh, &mut o)?;
            if num_pack != 1 || *nh.get(o)? != 0x09 {
                return None;
            }
            o += 1;
            let pack_sz = read_7z_u64(nh, &mut o)? as usize;
            if *nh.get(o)? != 0x00 {
                return None;
            }
            o += 1; // End PackInfo
            if *nh.get(o)? != 0x07 || *nh.get(o + 1)? != 0x0b {
                return None;
            }
            o += 2;
            let nfolders = read_7z_u64(nh, &mut o)?;
            let external = *nh.get(o)?;
            o += 1;
            if nfolders != 1 || external != 0 {
                return None;
            }
            let ncoders = read_7z_u64(nh, &mut o)?;
            if ncoders != 1 {
                return None;
            }
            let flags = *nh.get(o)?;
            o += 1;
            let id_sz = (flags & 0x0f) as usize;
            let cid = nh.get(o..o + id_sz)?;
            o += id_sz;
            if flags & 0x10 != 0 {
                return None;
            }
            let props = if flags & 0x20 != 0 {
                let ps = read_7z_u64(nh, &mut o)? as usize;
                let p = nh.get(o..o + ps)?;
                o += ps;
                p
            } else {
                &[]
            };
            if *nh.get(o)? != 0x0c {
                return None;
            }
            o += 1;
            let unpack_sz = read_7z_u64(nh, &mut o)?;
            if unpack_sz > 64 * 1024 * 1024 {
                return None;
            }
            let comp_start = 32usize.checked_add(pack_pos)?;
            let comp = archive.get(comp_start..comp_start.checked_add(pack_sz)?)?;
            let mut out = Vec::with_capacity(unpack_sz as usize);
            if cid == EncoderMethod::ID_LZMA && props.len() >= 5 {
                let dict = u32::from_le_bytes(props[1..5].try_into().ok()?);
                let mut dec = LzmaReader::new_with_props(comp, unpack_sz, props[0], dict, None).ok()?;
                dec.read_to_end(&mut out).ok()?;
                Some(out)
            } else if cid == EncoderMethod::ID_LZMA2 && props.len() == 1 {
                let p = props[0] as u32;
                let dict = if p >= 40 {
                    u32::MAX
                } else {
                    (2 | (p & 1)) << (p / 2 + 11)
                };
                let dec = lzma_rust2::Lzma2Reader::new(comp, dict, None);
                dec.take(unpack_sz).read_to_end(&mut out).ok()?;
                Some(out)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_7z_block_wiring(archive: &[u8], target_block_idx: usize) -> Option<BlockWiring> {
    let hdr = decode_7z_header_bytes(archive)?;
    let mut o = 0usize;
    if *hdr.get(o)? != 0x01 {
        return None;
    }
    o += 1;
    // Skip optional ArchiveProperties (0x02) or AdditionalStreamsInfo (0x03)
    if *hdr.get(o)? != 0x04 {
        return None;
    }
    o += 1; // MainStreamsInfo
    // Skip PackInfo (0x06) if present
    if *hdr.get(o)? == 0x06 {
        o += 1;
        let _pack_pos = read_7z_u64(&hdr, &mut o)?;
        let num_pack = read_7z_u64(&hdr, &mut o)? as usize;
        loop {
            let nid = *hdr.get(o)?;
            o += 1;
            match nid {
                0x00 => break,
                0x09 => {
                    for _ in 0..num_pack {
                        let _ = read_7z_u64(&hdr, &mut o)?;
                    }
                }
                0x0a => {
                    let all_def = *hdr.get(o)?;
                    o += 1;
                    let count = if all_def != 0 {
                        num_pack
                    } else {
                        let bytes = num_pack.div_ceil(8);
                        let bits = hdr.get(o..o + bytes)?;
                        o += bytes;
                        (0..num_pack)
                            .filter(|&i| bits[i / 8] & (0x80 >> (i % 8)) != 0)
                            .count()
                    };
                    o += count * 4;
                }
                _ => return None,
            }
        }
    }
    // UnpackInfo (0x07) -> Folder (0x0b)
    if *hdr.get(o)? != 0x07 || *hdr.get(o + 1)? != 0x0b {
        return None;
    }
    o += 2;
    let num_folders = read_7z_u64(&hdr, &mut o)? as usize;
    let external = *hdr.get(o)?;
    o += 1;
    if external != 0 || target_block_idx >= num_folders {
        return None;
    }

    for folder_idx in 0..num_folders {
        let num_coders = read_7z_u64(&hdr, &mut o)? as usize;
        let mut coder_in_streams = Vec::with_capacity(num_coders);
        let mut total_in = 0u64;
        let mut total_out = 0u64;
        for _ in 0..num_coders {
            let flags = *hdr.get(o)?;
            o += 1;
            let id_sz = (flags & 0x0f) as usize;
            o += id_sz;
            let (nin, nout) = if flags & 0x10 != 0 {
                (read_7z_u64(&hdr, &mut o)?, read_7z_u64(&hdr, &mut o)?)
            } else {
                (1, 1)
            };
            if flags & 0x20 != 0 {
                let ps = read_7z_u64(&hdr, &mut o)? as usize;
                o += ps;
            }
            coder_in_streams.push(nin);
            total_in += nin;
            total_out += nout;
        }
        let num_bind = total_out.checked_sub(1)? as usize;
        let mut bind_pairs = Vec::with_capacity(num_bind);
        for _ in 0..num_bind {
            let in_idx = read_7z_u64(&hdr, &mut o)?;
            let out_idx = read_7z_u64(&hdr, &mut o)?;
            bind_pairs.push((in_idx, out_idx));
        }
        let num_packed = total_in.checked_sub(num_bind as u64)? as usize;
        let mut packed_streams = Vec::with_capacity(num_packed);
        if num_packed == 1 {
            let idx = (0..total_in)
                .find(|&i| !bind_pairs.iter().any(|&(bi, _)| bi == i))?;
            packed_streams.push(idx);
        } else {
            for _ in 0..num_packed {
                packed_streams.push(read_7z_u64(&hdr, &mut o)?);
            }
        }
        if folder_idx == target_block_idx {
            return Some(BlockWiring {
                coder_in_streams,
                bind_pairs,
                packed_streams,
            });
        }
    }
    None
}

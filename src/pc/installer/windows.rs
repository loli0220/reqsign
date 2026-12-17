use super::Member;
use super::region::Region;
use anyhow::{Context, Result, bail, ensure};
use object::endian::LittleEndian;
use object::read::pe::{PeFile32, PeFile64, ResourceDirectory};
use object::read::{FileKind, ReadCache};
use sevenz_rust2::{Archive, ArchiveReader, BlockDecoder, Password};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

const MAX_RESOURCE_TABLE: u32 = 1024 * 1024;
// The QQ payload uses a 512 MiB LZMA dictionary. The decoder also accounts for its working state.
const MAX_DECODER_MEMORY_KIB: usize = 513 * 1024;

pub(super) struct WindowsPackage {
    archive: Archive,
    source: Region<BufReader<File>>,
    app_dir: String,
}

impl WindowsPackage {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let (offset, size) = archive_resource(&mut file)?;
        let region = Region::new(BufReader::new(file), offset, size)?;
        let reader =
            ArchiveReader::new_with_memory_limit(region, Password::empty(), MAX_DECODER_MEMORY_KIB)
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
            entry.name().strip_suffix("/package.json")
        });
        let app_dir = app_dirs
            .next()
            .context("QQ package.json was not found in the 7z resource")?;
        ensure!(
            app_dirs.next().is_none(),
            "Installer contains multiple QQ package manifests"
        );
        let app_dir = app_dir.to_owned();
        Ok(Self {
            archive,
            source: reader.into_inner(),
            app_dir,
        })
    }

    pub(super) fn copy_members(&mut self, members: &mut [Member<'_>]) -> Result<()> {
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
            let decoder = BlockDecoder::new_with_memory_limit(
                1,
                MAX_DECODER_MEMORY_KIB,
                group[0].0,
                &self.archive,
                &password,
                &mut self.source,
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
}

fn archive_resource(file: &mut File) -> Result<(u64, u64)> {
    let cache = ReadCache::new(file.try_clone()?);
    let (sections, directories) = match FileKind::parse(&cache)? {
        FileKind::Pe32 => {
            let pe = PeFile32::parse(&cache)?;
            (pe.section_table(), pe.data_directories())
        }
        FileKind::Pe64 => {
            let pe = PeFile64::parse(&cache)?;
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
    let mut table = vec![0; size.min(MAX_RESOURCE_TABLE) as usize];
    file.seek(SeekFrom::Start(u64::from(offset)))?;
    file.read_exact(&mut table)?;

    // The QQ installer stores the application archive in resource MSI/101.
    let directory = ResourceDirectory::new(&table);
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

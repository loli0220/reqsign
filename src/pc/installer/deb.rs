use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

pub(super) fn copy_member(
    path: &Path,
    name: &str,
    limit: u64,
    output: &mut impl Write,
) -> Result<()> {
    let mut archive = ar::Archive::new(BufReader::new(File::open(path)?));
    while let Some(member) = archive.next_entry() {
        let member = member?;
        let reader: Box<dyn Read + '_> = match member.header().identifier() {
            b"data.tar" => Box::new(member),
            b"data.tar.gz" => Box::new(flate2::read::MultiGzDecoder::new(member)),
            b"data.tar.bz2" => Box::new(bzip2::read::MultiBzDecoder::new(member)),
            b"data.tar.xz" => Box::new(lzma_rust2::XzReader::new_mem_limit(
                member,
                true,
                128 * 1024,
            )),
            b"data.tar.lzma" => Box::new(lzma_rust2::LzmaReader::new_mem_limit(
                member,
                128 * 1024,
                None,
            )?),
            b"data.tar.zst" => Box::new(zstd::stream::read::Decoder::new(member)?),
            identifier if identifier.starts_with(b"data.tar.") => {
                bail!(
                    "Unsupported Debian data member {:?}",
                    String::from_utf8_lossy(identifier)
                );
            }
            _ => continue,
        };

        let mut tar = tar::Archive::new(reader);
        let mut found = false;
        for entry in tar.entries()? {
            let mut entry = entry?;
            let entry_name = entry.path_bytes();
            let entry_name = entry_name.strip_prefix(b"./").unwrap_or(&entry_name);
            let Some(rest) = entry_name.strip_prefix(b"opt/") else {
                continue;
            };
            let Some(qq_dir) = rest.get(..2) else {
                continue;
            };
            if !qq_dir.eq_ignore_ascii_case(b"QQ")
                || rest[2..].strip_prefix(b"/resources/app/") != Some(name.as_bytes())
            {
                continue;
            }
            ensure!(!found, "More than one QQ {name} in the Debian data archive");
            ensure!(
                entry.header().entry_type().is_file(),
                "QQ {name} is not a regular file"
            );
            let size = entry.size();
            super::check_size(size, limit)?;
            let copied = io::copy(&mut entry, output).with_context(|| format!("Read QQ {name}"))?;
            ensure!(copied == size, "Incomplete QQ {name}");
            found = true;
        }
        ensure!(found, "QQ {name} was not found");
        return Ok(());
    }
    bail!("Debian data archive was not found")
}

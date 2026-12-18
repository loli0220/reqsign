use anyhow::{Context, Result, bail, ensure};
use std::io::{BufReader, Cursor, Read};

use super::mmap::MappedFile;
use super::{Manifest, Member};

const TAR_BUF_CAP: usize = 256 * 1024;

/// Fast `.deb` inspection via `control.tar.*` (~40 KB at the start of the archive),
/// avoiding decompressing the entire 180+ MiB `data.tar.xz` just to read the QQ version.
pub(super) fn inspect_control(mapped: &MappedFile) -> Result<Option<Manifest>> {
    let mut archive = ar::Archive::new(Cursor::new(mapped.as_slice()));
    while let Some(member) = archive.next_entry() {
        let member = member?;
        let id = member.header().identifier();
        if !id.starts_with(b"control.tar") {
            if id.starts_with(b"data.tar") {
                break;
            }
            continue;
        }
        let reader: Box<dyn Read + '_> = match id {
            b"control.tar" => Box::new(member),
            b"control.tar.gz" => Box::new(flate2::read::MultiGzDecoder::new(member)),
            b"control.tar.bz2" => Box::new(bzip2::read::MultiBzDecoder::new(member)),
            b"control.tar.xz" => Box::new(lzma_rust2::XzReader::new_mem_limit(
                member,
                true,
                128 * 1024,
            )),
            b"control.tar.zst" => Box::new(zstd::stream::read::Decoder::new(member)?),
            _ => return Ok(None),
        };
        let mut tar = tar::Archive::new(reader);
        for entry in tar.entries()? {
            let entry = entry?;
            let path = entry.path_bytes();
            let path = path.strip_prefix(b"./").unwrap_or(&path);
            if path != b"control" {
                continue;
            }
            let mut text = String::new();
            entry.take(64 * 1024).read_to_string(&mut text)?;
            return Ok(parse_control_manifest(&text));
        }
        return Ok(None);
    }
    Ok(None)
}

fn parse_control_manifest(control: &str) -> Option<Manifest> {
    let mut package = None;
    let mut version = None;
    for line in control.lines() {
        if let Some(rest) = line.strip_prefix("Package:") {
            package = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Version:") {
            version = Some(rest.trim().to_string());
        }
    }
    let pkg = package?;
    let ver = version?;
    // Official Linux QQ .deb uses `Package: linuxqq` (or `qq` / `qq-chat`).
    if !(pkg.eq_ignore_ascii_case("linuxqq")
        || pkg.eq_ignore_ascii_case("qq")
        || pkg.eq_ignore_ascii_case("qq-chat"))
    {
        return None;
    }
    Some(Manifest {
        name: "qq".into(),
        platform: "linux".into(),
        version: ver,
    })
}

pub(super) fn copy_members(mapped: &MappedFile, members: &mut [Member<'_>]) -> Result<()> {
    mapped.advise_sequential();
    let all = mapped.as_slice();
    let mut archive = ar::Archive::new(Cursor::new(all));
    let mut member_end = 8usize; // "!<arch>\n"

    while let Some(member) = archive.next_entry() {
        let member = member?;
        let header_size = member.header().size() as usize;
        let data_start = member_end + 60;
        let data_end = data_start.saturating_add(header_size).min(all.len());
        member_end = data_end + (header_size % 2);

        let id = member.header().identifier();
        let data_slice = &all[data_start..data_end];
        let reader: Box<dyn Read + '_> = match id {
            b"data.tar" => Box::new(Cursor::new(data_slice)),
            b"data.tar.gz" => Box::new(BufReader::with_capacity(
                TAR_BUF_CAP,
                flate2::read::MultiGzDecoder::new(Cursor::new(data_slice)),
            )),
            b"data.tar.bz2" => Box::new(BufReader::with_capacity(
                TAR_BUF_CAP,
                bzip2::read::MultiBzDecoder::new(Cursor::new(data_slice)),
            )),
            b"data.tar.xz" => {
                let threads = std::thread::available_parallelism()
                    .map(|n| n.get() as u32)
                    .unwrap_or(1)
                    .clamp(1, 8);
                if threads > 1 && xz_has_multiple_blocks(data_slice) {
                    Box::new(BufReader::with_capacity(
                        TAR_BUF_CAP,
                        lzma_rust2::XzReaderMt::new(Cursor::new(data_slice), false, threads)?,
                    ))
                } else {
                    Box::new(BufReader::with_capacity(
                        TAR_BUF_CAP,
                        lzma_rust2::XzReader::new_mem_limit(
                            Cursor::new(data_slice),
                            true,
                            128 * 1024,
                        ),
                    ))
                }
            }
            b"data.tar.lzma" => Box::new(BufReader::with_capacity(
                TAR_BUF_CAP,
                lzma_rust2::LzmaReader::new_mem_limit(Cursor::new(data_slice), 128 * 1024, None)?,
            )),
            b"data.tar.zst" => Box::new(BufReader::with_capacity(
                TAR_BUF_CAP,
                zstd::stream::read::Decoder::new(Cursor::new(data_slice))?,
            )),
            identifier if identifier.starts_with(b"data.tar.") => {
                bail!(
                    "Unsupported Debian data member {:?}",
                    String::from_utf8_lossy(identifier)
                );
            }
            _ => continue,
        };

        let mut tar = tar::Archive::new(reader);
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
            if !qq_dir.eq_ignore_ascii_case(b"QQ") {
                continue;
            }
            let Some(name) = rest[2..].strip_prefix(b"/resources/app/") else {
                continue;
            };
            let Some(target) = members
                .iter_mut()
                .find(|member| member.name.as_bytes() == name)
            else {
                continue;
            };
            ensure!(
                entry.header().entry_type().is_file(),
                "QQ {} is not a regular file",
                target.name
            );
            let size = entry.size();
            target
                .copy_from(&mut entry, size)
                .with_context(|| format!("Read QQ {}", target.name))?;
            if members.iter().all(|m| m.copied) {
                return Ok(());
            }
        }
        return Ok(());
    }
    bail!("Debian data archive was not found")
}

/// Peek the XZ stream footer & index to detect whether the stream has multiple independent
/// blocks (enabling parallel `XzReaderMt` decoding).
fn xz_has_multiple_blocks(data: &[u8]) -> bool {
    if data.len() < 24 || &data[data.len() - 2..] != b"YZ" {
        return false;
    }
    let back_size_m1 = u32::from_le_bytes(data[data.len() - 8..data.len() - 4].try_into().unwrap());
    let idx_size = ((back_size_m1 as usize).saturating_add(1)).saturating_mul(4);
    let Some(idx_start) = data.len().checked_sub(12 + idx_size) else {
        return false;
    };
    let idx = &data[idx_start..data.len() - 12];
    if idx.len() < 2 || idx[0] != 0x00 {
        return false;
    }
    // Decode XZ variable-length integer at idx[1..] for Number of Records
    let mut records = 0u64;
    let mut shift = 0u32;
    for &b in &idx[1..] {
        records |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return records > 1;
        }
        shift += 7;
        if shift >= 63 {
            return false;
        }
    }
    false
}

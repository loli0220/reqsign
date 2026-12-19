use anyhow::{Context, Result, bail, ensure};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

use crate::{apk, ios, pc};
use pc::PcPlatform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Apk,
    Ipa,
    PcInstaller(PcPlatform),
    PcWrapper,
    IosBinary,
    OtherZip,
}

#[derive(Debug)]
pub(crate) enum Source {
    Apk,
    AndroidDir,
    Ios,
    PcInstaller,
    PcWrapper(PathBuf),
}

impl Source {
    pub(crate) fn detect(path: &Path) -> Result<Self> {
        if path.is_dir() {
            let wrapper = path.join("wrapper.node");
            let android = path.join("libfekit.so").is_file();
            let ios = path.join("QQ").is_file();
            return match (android, ios, wrapper.is_file()) {
                (true, false, false) => Ok(Self::AndroidDir),
                (false, true, false) => Ok(Self::Ios),
                (false, false, true) => Ok(Self::PcWrapper(wrapper)),
                (false, false, false) => {
                    bail!("No extracted QQ signing assets in {}", path.display())
                }
                _ => bail!("Multiple types of QQ signing assets in {}", path.display()),
            };
        }
        match detect(path)? {
            Kind::Apk => Ok(Self::Apk),
            Kind::Ipa | Kind::IosBinary => Ok(Self::Ios),
            Kind::PcInstaller(_) => Ok(Self::PcInstaller),
            Kind::PcWrapper => Ok(Self::PcWrapper(path.to_path_buf())),
            Kind::OtherZip => bail!(
                "Package {} has no supported signing backend",
                path.display()
            ),
        }
    }
}

pub(crate) fn detect(path: &Path) -> Result<Kind> {
    let mut file = File::open(path).with_context(|| format!("Open package {}", path.display()))?;
    let mut magic = [0; 8];
    file.read_exact(&mut magic)
        .with_context(|| format!("Read package signature in {}", path.display()))?;

    if magic == *b"!<arch>\n" {
        return Ok(Kind::PcInstaller(PcPlatform::Linux));
    }
    if magic.starts_with(b"\x7fELF") {
        return Ok(Kind::PcWrapper);
    }
    if magic.starts_with(b"\xcf\xfa\xed\xfe") {
        let mut header = [0; 8];
        file.read_exact(&mut header).context("Read Mach-O header")?;
        // MH_EXECUTE identifies the extracted iOS QQ executable.
        return Ok(if header[4..] == 2u32.to_le_bytes() {
            Kind::IosBinary
        } else {
            Kind::PcWrapper
        });
    }
    if magic.starts_with(b"\xca\xfe\xba\xbe") {
        return Ok(if path.file_name().is_some_and(|name| name == "QQ") {
            Kind::IosBinary
        } else {
            Kind::PcWrapper
        });
    }
    if magic.starts_with(b"MZ") {
        file.seek(SeekFrom::Start(0x3c))?;
        let mut offset = [0; 4];
        file.read_exact(&mut offset)
            .context("Read Windows PE header offset")?;
        file.seek(SeekFrom::Start(u32::from_le_bytes(offset).into()))?;
        let mut pe = [0; 24];
        file.read_exact(&mut pe)
            .context("Read Windows PE and COFF headers")?;
        ensure!(
            pe.starts_with(b"PE\0\0"),
            "Invalid Windows PE signature in {}",
            path.display()
        );
        let characteristics = u16::from_le_bytes([pe[22], pe[23]]);
        return Ok(if characteristics & 0x2000 != 0 {
            Kind::PcWrapper // IMAGE_FILE_DLL
        } else {
            Kind::PcInstaller(PcPlatform::Windows)
        });
    }
    if magic.starts_with(b"PK\x03\x04") || magic.starts_with(b"PK\x05\x06") {
        let archive = ZipArchive::new(file)
            .with_context(|| format!("Read ZIP package {}", path.display()))?;
        let apk = archive.index_for_name("AndroidManifest.xml").is_some();
        let mut ipa = false;
        for name in archive.file_names() {
            if ios::is_app_info_entry(&name?) {
                ipa = true;
                break;
            }
        }
        return match (apk, ipa) {
            (true, false) => Ok(Kind::Apk),
            (false, true) => Ok(Kind::Ipa),
            (false, false) => Ok(Kind::OtherZip),
            (true, true) => bail!(
                "Package {} contains both APK and IPA metadata",
                path.display()
            ),
        };
    }
    if file.metadata()?.len() >= 512 {
        file.seek(SeekFrom::End(-512))?;
        let mut trailer = [0; 4];
        file.read_exact(&mut trailer)?;
        if trailer == *b"koly" {
            return Ok(Kind::PcInstaller(PcPlatform::Mac));
        }
    }
    bail!(
        "Unsupported package format in {} (expected APK, IPA, DEB, EXE, or DMG)",
        path.display()
    )
}

pub(crate) fn inspect(path: &Path) -> Result<serde_json::Value> {
    match detect(path)? {
        Kind::Ipa => ios::inspect_ipa(path),
        Kind::PcInstaller(platform) => Ok(serde_json::to_value(pc::installer::inspect(
            path, platform,
        )?)?),
        Kind::Apk | Kind::OtherZip => apk::inspect(path),
        Kind::PcWrapper | Kind::IosBinary => {
            bail!("Inspection requires a package archive or installer")
        }
    }
}

pub(crate) fn dump(
    path: &Path,
    output: &Path,
    profile: Option<&Path>,
    tables: Option<&Path>,
) -> Result<()> {
    let kind = detect(path)?;
    ensure!(
        matches!(kind, Kind::Apk | Kind::Ipa | Kind::PcInstaller(_)),
        "Extraction requires an APK, IPA, or PC installer"
    );
    ensure!(
        kind == Kind::Apk || (profile.is_none() && tables.is_none()),
        "--qq-config and --dtconfig apply only to APK packages"
    );
    ensure!(
        !output.try_exists()?,
        "Output already exists: {}",
        output.display()
    );
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = tempfile::tempdir_in(parent)?;
    match kind {
        Kind::Apk => {
            apk::extract(path, staging.path(), profile, tables)?;
        }
        Kind::Ipa => {
            ios::extract_ipa_to_dir(path, staging.path())?;
        }
        Kind::PcInstaller(_) => {
            let extracted = pc::installer::extract(path, None)?;
            let wrapper = extracted.wrapper_path();
            fs::copy(&wrapper, staging.path().join("wrapper.node"))?;
            fs::copy(
                wrapper.with_file_name("package.json"),
                staging.path().join("package.json"),
            )?;
            let metadata = serde_json::json!({ "qua": extracted.qua, "sub_id": extracted.sub_id });
            fs::write(
                staging.path().join("meta.json"),
                serde_json::to_vec(&metadata)?,
            )?;
        }
        Kind::OtherZip | Kind::PcWrapper | Kind::IosBinary => unreachable!(),
    }
    // Reserve the destination so two dumps cannot replace each other's output.
    fs::create_dir(output)
        .with_context(|| format!("Create output directory {}", output.display()))?;
    if let Err(error) = fs::rename(staging.path(), output) {
        let _ = fs::remove_dir(output);
        return Err(error).with_context(|| format!("Publish dump to {}", output.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_packages_without_using_their_names() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("unknown.bin");
        for (entry, expected) in [
            ("AndroidManifest.xml", Kind::Apk),
            ("Payload/QQ.app/Info.plist", Kind::Ipa),
            ("module.json", Kind::OtherZip),
        ] {
            let mut archive = zip::ZipWriter::new(File::create(&path).unwrap());
            archive
                .start_file(entry, zip::write::SimpleFileOptions::default())
                .unwrap();
            archive.finish().unwrap();
            assert_eq!(detect(&path).unwrap(), expected);
        }

        fs::write(&path, b"!<arch>\n").unwrap();
        assert_eq!(detect(&path).unwrap(), Kind::PcInstaller(PcPlatform::Linux));

        let mut pe = [0u8; 0x98];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        fs::write(&path, pe).unwrap();
        assert_eq!(
            detect(&path).unwrap(),
            Kind::PcInstaller(PcPlatform::Windows)
        );
        pe[0x96..0x98].copy_from_slice(&0x2000u16.to_le_bytes());
        fs::write(&path, pe).unwrap();
        assert_eq!(detect(&path).unwrap(), Kind::PcWrapper);

        let mut dmg = [0u8; 1024];
        dmg[512..516].copy_from_slice(b"koly");
        fs::write(&path, dmg).unwrap();
        assert_eq!(detect(&path).unwrap(), Kind::PcInstaller(PcPlatform::Mac));
    }
}

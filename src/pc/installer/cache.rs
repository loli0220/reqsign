use super::{MAX_MANIFEST_SIZE, MAX_WRAPPER_SIZE, Member, PcPlatform};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MEMBERS: [(&str, u64); 2] = [
    ("package.json", MAX_MANIFEST_SIZE),
    ("wrapper.node", MAX_WRAPPER_SIZE),
];

pub(super) struct Entry {
    path: PathBuf,
    source_digest: [u8; 32],
}

impl Entry {
    pub(super) fn for_source(source: &Path, platform: PcPlatform) -> Result<Option<Self>> {
        let Some(directory) = cache_directory() else {
            return Ok(None);
        };
        fs::create_dir_all(&directory)?;
        let source_digest = digest_file(source)?;
        let key = crate::crypto::hex::encode_lower(&source_digest);
        let path = directory.join(format!("{}-{key}.zip", platform.as_str()));
        Ok(Some(Self {
            path,
            source_digest,
        }))
    }

    pub(super) fn restore(&self, output: &Path) -> Result<bool> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let mut archive = ZipArchive::new(BufReader::new(file))?;
        ensure!(
            archive.len() == MEMBERS.len(),
            "Invalid installer cache entry count"
        );
        for (name, limit) in MEMBERS {
            let mut entry = archive.by_name(name)?;
            ensure!(entry.is_file(), "Cached {name} is not a regular file");
            let size = entry.size();
            super::check_size(size, limit)?;
            let mut output = File::create(output.join(name))?;
            Member::new(name, limit, &mut output).copy_from(&mut entry, size)?;
        }
        Ok(true)
    }

    pub(super) fn store(&self, source: &Path, input: &Path) -> Result<()> {
        // Confirm the installer did not change while its contents were being extracted.
        ensure!(
            digest_file(source)? == self.source_digest,
            "PC installer changed during extraction"
        );
        let mut temporary = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        let mut archive = ZipWriter::new(temporary.as_file_mut());
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, _) in MEMBERS {
            archive.start_file(name, options)?;
            io::copy(&mut File::open(input.join(name))?, &mut archive)?;
        }
        archive.finish()?;
        // Publish the two files as one complete cache entry, including when another process
        // is extracting the same installer.
        temporary.persist(&self.path)?;
        Ok(())
    }
}

fn cache_directory() -> Option<PathBuf> {
    let configured = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let base = configured.or_else(|| {
        if cfg!(target_os = "windows") {
            std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
        } else {
            std::env::var_os("HOME").map(PathBuf::from).map(|home| {
                if cfg!(target_os = "macos") {
                    home.join("Library").join("Caches")
                } else {
                    home.join(".cache")
                }
            })
        }
    })?;
    Some(base.join("reqsign").join("pc-installers-v1"))
}

fn digest_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = BufReader::new(File::open(path)?);
    let mut digest = Sha256::new();
    let mut buffer = [0; 128 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(digest.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_restores_complete_assets_and_recovers_from_corruption() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("installer");
        let input = root.path().join("input");
        let output = root.path().join("output");
        fs::create_dir(&input).unwrap();
        fs::create_dir(&output).unwrap();
        fs::write(&source, b"test installer").unwrap();
        fs::write(input.join("package.json"), b"manifest").unwrap();
        fs::write(input.join("wrapper.node"), b"wrapper").unwrap();
        let entry = Entry {
            path: root.path().join("assets.zip"),
            source_digest: digest_file(&source).unwrap(),
        };
        assert!(!entry.restore(&output).unwrap());
        entry.store(&source, &input).unwrap();
        assert!(entry.restore(&output).unwrap());
        assert_eq!(fs::read(output.join("package.json")).unwrap(), b"manifest");
        assert_eq!(fs::read(output.join("wrapper.node")).unwrap(), b"wrapper");
        fs::write(&entry.path, b"interrupted cache").unwrap();
        assert!(entry.restore(&output).is_err());
        entry.store(&source, &input).unwrap();
        assert!(entry.restore(&output).unwrap());
        fs::write(&source, b"new  installer").unwrap();
        assert_ne!(digest_file(&source).unwrap(), entry.source_digest);
        assert!(entry.store(&source, &input).is_err());
    }
}

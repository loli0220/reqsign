use super::{MAX_MANIFEST_SIZE, MAX_WRAPPER_SIZE, PcPlatform};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tempfile::{NamedTempFile, TempDir};

const PARALLEL_HASH_MIN_BYTES: usize = 8 * 1024 * 1024;
const MERKLE_LEAVES: usize = 8;
const META_FILE: &str = "meta.json";

#[derive(Serialize, Deserialize)]
struct CacheMeta {
    package: AssetMeta,
    wrapper: AssetMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub_id: Option<u32>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct AssetMeta {
    size: u64,
    sha256: [u8; 32],
}

impl AssetMeta {
    fn read(path: &Path, limit: u64) -> Result<Self> {
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        ensure!(metadata.is_file(), "Cached asset is not a regular file");
        let size = metadata.len();
        super::check_size(size, limit)?;
        let mut reader = file.take(size + 1);
        let mut hash = Sha256::new();
        let mut buf = [0; 64 * 1024];
        let mut copied = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            copied += n as u64;
            hash.update(&buf[..n]);
        }
        ensure!(
            copied == size,
            "Asset size changed while reading {}",
            path.display()
        );
        Ok(Self {
            size,
            sha256: hash.finalize().into(),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn read(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

pub(super) struct Entry {
    dir: PathBuf,
    parent: PathBuf,
    source_digest: [u8; 32],
    source_stamp: FileStamp,
}

impl Entry {
    pub(super) fn for_source(
        source: &Path,
        mapped: &[u8],
        platform: PcPlatform,
    ) -> Result<Option<Self>> {
        let Some(directory) = cache_directory() else {
            return Ok(None);
        };
        Self::in_directory(directory, source, mapped, platform).map(Some)
    }

    fn in_directory(
        parent: PathBuf,
        source: &Path,
        mapped: &[u8],
        platform: PcPlatform,
    ) -> Result<Self> {
        fs::create_dir_all(&parent)?;
        let source_stamp = FileStamp::read(source)?;
        let source_digest = digest_bytes(mapped);
        let key = crate::crypto::hex::encode_lower(&source_digest);
        let dir = parent.join(format!("{}-{key}", platform.as_str()));
        Ok(Self {
            dir,
            parent,
            source_digest,
            source_stamp,
        })
    }

    /// Check if a complete, valid cached directory already exists and return its path and optional
    /// cached `sub_id` directly without copying `wrapper.node` out to a fresh `TempDir`.
    pub(super) fn lookup(&self) -> Result<Option<(PathBuf, Option<u32>)>> {
        if !self.dir.exists() {
            return Ok(None);
        }
        let meta_file =
            File::open(self.dir.join(META_FILE)).context("Open installer cache meta")?;
        let meta: CacheMeta =
            serde_json::from_reader(meta_file).context("Parse installer cache meta")?;
        ensure!(
            AssetMeta::read(&self.dir.join("package.json"), MAX_MANIFEST_SIZE)? == meta.package,
            "Cached package.json failed integrity verification"
        );
        ensure!(
            AssetMeta::read(&self.dir.join("wrapper.node"), MAX_WRAPPER_SIZE)? == meta.wrapper,
            "Cached wrapper.node failed integrity verification"
        );
        Ok(Some((self.dir.clone(), meta.sub_id)))
    }

    pub(super) fn update_sub_id(&self, sub_id: u32) -> Result<()> {
        let meta_path = self.dir.join(META_FILE);
        let meta_file = File::open(&meta_path).context("Open installer cache meta")?;
        let mut meta: CacheMeta =
            serde_json::from_reader(meta_file).context("Parse installer cache meta")?;
        meta.sub_id = Some(sub_id);
        let mut temp = NamedTempFile::new_in(&self.dir)?;
        serde_json::to_writer(&mut temp, &meta)?;
        temp.flush()?;
        temp.persist(meta_path)?;
        Ok(())
    }

    /// Create a staging directory on the same filesystem as the cache so `commit` is an
    /// atomic `rename()` with zero extra file copies.
    pub(super) fn staging_dir(&self) -> Result<TempDir> {
        Ok(tempfile::Builder::new()
            .prefix(".reqsign-pc-staging-")
            .tempdir_in(&self.parent)?)
    }

    pub(super) fn check_source(&self, source: &Path) -> Result<()> {
        let now_stamp = FileStamp::read(source)?;
        if now_stamp != self.source_stamp {
            let fresh = super::mmap::MappedFile::open(source)?;
            ensure!(
                digest_bytes(fresh.as_slice()) == self.source_digest,
                "PC installer changed during extraction"
            );
        }
        Ok(())
    }

    /// Publish validated assets atomically, leaving the staging directory usable on failure.
    pub(super) fn commit(&self, staging: &TempDir, sub_id: Option<u32>) -> Result<PathBuf> {
        let meta = CacheMeta {
            package: AssetMeta::read(&staging.path().join("package.json"), MAX_MANIFEST_SIZE)?,
            wrapper: AssetMeta::read(&staging.path().join("wrapper.node"), MAX_WRAPPER_SIZE)?,
            sub_id,
        };
        fs::write(staging.path().join(META_FILE), serde_json::to_vec(&meta)?)?;

        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.parent.join(".publish.lock"))?;
        lock.lock()?;
        match self.lookup() {
            Ok(Some((existing, _))) => return Ok(existing),
            Ok(None) => {}
            Err(_) => {
                if self.dir.is_dir() {
                    fs::remove_dir_all(&self.dir)?;
                } else {
                    fs::remove_file(&self.dir)?;
                }
            }
        }
        fs::rename(staging.path(), &self.dir)?;
        Ok(self.dir.clone())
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
    Some(base.join("reqsign").join("pc-installers-v3"))
}

/// Parallel Merkle-style SHA-256 over the full file bytes.
///
/// Uses up to 8 CPU threads for large installers (>= 8 MiB), giving full-file cryptographic
/// integrity at multi-GB/s throughput.
fn digest_bytes(data: &[u8]) -> [u8; 32] {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, MERKLE_LEAVES);
    digest_with_workers(data, threads)
}

fn digest_with_workers(data: &[u8], workers: usize) -> [u8; 32] {
    if data.len() < PARALLEL_HASH_MIN_BYTES {
        let mut h = Sha256::new();
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        return h.finalize().into();
    }

    let leaf_bytes = data.len().div_ceil(MERKLE_LEAVES);
    let hash_leaves = |group: &[u8]| -> Vec<[u8; 32]> {
        group
            .chunks(leaf_bytes)
            .map(|leaf| Sha256::digest(leaf).into())
            .collect()
    };
    let hashes = if workers == 1 {
        hash_leaves(data)
    } else {
        let group_bytes = leaf_bytes * MERKLE_LEAVES.div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = data
                .chunks(group_bytes)
                .map(|group| scope.spawn(move || hash_leaves(group)))
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect()
        })
    };

    let mut root = Sha256::new();
    root.update((data.len() as u64).to_le_bytes());
    root.update((hashes.len() as u64).to_le_bytes());
    for h in hashes {
        root.update(h);
    }
    root.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_restores_complete_assets_and_recovers_from_corruption() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        let source = root.path().join("installer");
        fs::write(&source, b"test installer").unwrap();
        let mapped = super::super::mmap::MappedFile::open(&source).unwrap();
        let entry = Entry::in_directory(
            cache_root.clone(),
            &source,
            mapped.as_slice(),
            PcPlatform::Linux,
        )
        .unwrap();

        assert!(entry.lookup().unwrap().is_none());

        let staging = entry.staging_dir().unwrap();
        fs::write(staging.path().join("package.json"), b"manifest").unwrap();
        fs::write(staging.path().join("wrapper.node"), b"wrapper").unwrap();
        let cached = entry.commit(&staging, Some(537382843)).unwrap();
        assert_eq!(
            entry.lookup().unwrap(),
            Some((cached.clone(), Some(537382843)))
        );
        assert_eq!(fs::read(cached.join("package.json")).unwrap(), b"manifest");
        assert_eq!(fs::read(cached.join("wrapper.node")).unwrap(), b"wrapper");

        fs::write(cached.join("wrapper.node"), b"corrupt").unwrap();
        assert!(entry.lookup().is_err());

        let staging2 = entry.staging_dir().unwrap();
        fs::write(staging2.path().join("package.json"), b"manifest").unwrap();
        fs::write(staging2.path().join("wrapper.node"), b"wrapper").unwrap();
        let cached2 = entry.commit(&staging2, None).unwrap();
        assert_eq!(entry.lookup().unwrap(), Some((cached2.clone(), None)));
        entry.update_sub_id(537404830).unwrap();
        assert_eq!(entry.lookup().unwrap(), Some((cached2, Some(537404830))));

        // Same-size modified source produces a distinct digest and rejects stale commit.
        fs::write(&source, b"new  installer").unwrap();
        let mapped2 = super::super::mmap::MappedFile::open(&source).unwrap();
        assert_ne!(digest_bytes(mapped2.as_slice()), entry.source_digest);
        let mut stale = entry;
        stale.source_stamp.len = 0;
        assert!(stale.check_source(&source).is_err());
    }

    #[test]
    fn cache_publication_failure_keeps_valid_staging() {
        let root = tempfile::tempdir().unwrap();
        let cache_root = root.path().join("cache");
        let source = root.path().join("installer");
        let contents = b"test installer";
        fs::write(&source, contents).unwrap();
        let entry =
            Entry::in_directory(cache_root.clone(), &source, contents, PcPlatform::Linux).unwrap();
        let staging = entry.staging_dir().unwrap();
        fs::write(staging.path().join("package.json"), b"manifest").unwrap();
        fs::write(staging.path().join("wrapper.node"), b"wrapper").unwrap();
        fs::create_dir(cache_root.join(".publish.lock")).unwrap();

        assert!(entry.commit(&staging, None).is_err());
        assert_eq!(
            fs::read(staging.path().join("wrapper.node")).unwrap(),
            b"wrapper"
        );
        assert_eq!(
            fs::read(staging.path().join("package.json")).unwrap(),
            b"manifest"
        );
    }

    #[test]
    fn installer_merkle_root_is_independent_of_worker_count() {
        let data: Vec<u8> = (0..PARALLEL_HASH_MIN_BYTES + 3)
            .map(|i| (i >> 8) as u8)
            .collect();
        let serial = digest_with_workers(&data, 1);
        assert_eq!(serial, digest_with_workers(&data, 3));
        assert_eq!(serial, digest_with_workers(&data, MERKLE_LEAVES));
    }
}

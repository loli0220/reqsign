use super::{MAX_MANIFEST_SIZE, MAX_WRAPPER_SIZE, PcPlatform};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tempfile::TempDir;

const PARALLEL_HASH_MIN_BYTES: usize = 8 * 1024 * 1024;
const META_FILE: &str = "meta.json";

#[derive(Serialize, Deserialize)]
struct CacheMeta {
    package_size: u64,
    wrapper_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sub_id: Option<u32>,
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
        let meta_file = File::open(self.dir.join(META_FILE)).context("Open installer cache meta")?;
        let meta: CacheMeta =
            serde_json::from_reader(meta_file).context("Parse installer cache meta")?;
        super::check_size(meta.package_size, MAX_MANIFEST_SIZE)?;
        super::check_size(meta.wrapper_size, MAX_WRAPPER_SIZE)?;

        let pkg_meta = fs::metadata(self.dir.join("package.json"))?;
        let wrap_meta = fs::metadata(self.dir.join("wrapper.node"))?;
        ensure!(
            pkg_meta.is_file() && pkg_meta.len() == meta.package_size,
            "Cached package.json size mismatch"
        );
        ensure!(
            wrap_meta.is_file() && wrap_meta.len() == meta.wrapper_size,
            "Cached wrapper.node size mismatch"
        );
        Ok(Some((self.dir.clone(), meta.sub_id)))
    }

    pub(super) fn update_sub_id(&self, sub_id: u32) -> Result<()> {
        let meta_path = self.dir.join(META_FILE);
        let meta_file = File::open(&meta_path).context("Open installer cache meta")?;
        let mut meta: CacheMeta =
            serde_json::from_reader(meta_file).context("Parse installer cache meta")?;
        meta.sub_id = Some(sub_id);
        let tmp_path = self.dir.join(format!(".{META_FILE}.tmp.{}", std::process::id()));
        fs::write(&tmp_path, serde_json::to_vec(&meta)?)?;
        fs::rename(&tmp_path, &meta_path)?;
        Ok(())
    }

    pub(super) fn clear(&self) {
        let _ = fs::remove_dir_all(&self.dir);
    }

    /// Create a staging directory on the same filesystem as the cache so `commit` is an
    /// atomic `rename()` with zero extra file copies.
    pub(super) fn staging_dir(&self) -> Result<TempDir> {
        Ok(tempfile::Builder::new()
            .prefix(".reqsign-pc-staging-")
            .tempdir_in(&self.parent)?)
    }

    /// Atomically publish a validated staging directory into the cache and return the
    /// persistent cache path.
    pub(super) fn commit(
        &self,
        source: &Path,
        staging: TempDir,
        sub_id: Option<u32>,
    ) -> Result<PathBuf> {
        let now_stamp = FileStamp::read(source)?;
        if now_stamp != self.source_stamp {
            let fresh = super::mmap::MappedFile::open(source)?;
            ensure!(
                digest_bytes(fresh.as_slice()) == self.source_digest,
                "PC installer changed during extraction"
            );
        }

        let pkg_size = fs::metadata(staging.path().join("package.json"))?.len();
        let wrap_size = fs::metadata(staging.path().join("wrapper.node"))?.len();
        let meta = CacheMeta {
            package_size: pkg_size,
            wrapper_size: wrap_size,
            sub_id,
        };
        fs::write(staging.path().join(META_FILE), serde_json::to_vec(&meta)?)?;

        let staged_path = staging.keep();
        // Remove any corrupt stale entry before publishing.
        if self.dir.exists() && self.lookup().ok().flatten().is_none() {
            let _ = fs::remove_dir_all(&self.dir);
        }
        match fs::rename(&staged_path, &self.dir) {
            Ok(()) => Ok(self.dir.clone()),
            Err(err) => {
                // Another process may have concurrently populated the exact same cache key.
                let _ = fs::remove_dir_all(&staged_path);
                if let Ok(Some((existing, _))) = self.lookup() {
                    Ok(existing)
                } else {
                    Err(err.into())
                }
            }
        }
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
    Some(base.join("reqsign").join("pc-installers-v2"))
}

/// Parallel Merkle-style SHA-256 over the full file bytes.
///
/// Uses up to 8 CPU threads for large installers (>= 8 MiB), giving full-file cryptographic
/// integrity at multi-GB/s throughput.
pub(super) fn digest_bytes(data: &[u8]) -> [u8; 32] {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);
    if threads == 1 || data.len() < PARALLEL_HASH_MIN_BYTES {
        let mut h = Sha256::new();
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        return h.finalize().into();
    }

    let chunk_len = data.len().div_ceil(threads);
    let chunks: Vec<&[u8]> = data.chunks(chunk_len).collect();
    let hashes: Vec<[u8; 32]> = std::thread::scope(|s| {
        let handles: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                s.spawn(move || {
                    let mut h = Sha256::new();
                    h.update(chunk);
                    let out: [u8; 32] = h.finalize().into();
                    out
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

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
        let cached = entry.commit(&source, staging, Some(537382843)).unwrap();
        assert_eq!(
            entry.lookup().unwrap(),
            Some((cached.clone(), Some(537382843)))
        );
        assert_eq!(fs::read(cached.join("package.json")).unwrap(), b"manifest");
        assert_eq!(fs::read(cached.join("wrapper.node")).unwrap(), b"wrapper");

        // Corrupt the cached wrapper and verify lookup rejects it and rebuild succeeds.
        fs::write(cached.join("wrapper.node"), b"truncated").unwrap();
        assert!(entry.lookup().is_err());
        entry.clear();
        assert!(entry.lookup().unwrap().is_none());

        let staging2 = entry.staging_dir().unwrap();
        fs::write(staging2.path().join("package.json"), b"manifest").unwrap();
        fs::write(staging2.path().join("wrapper.node"), b"wrapper").unwrap();
        let cached2 = entry.commit(&source, staging2, None).unwrap();
        assert_eq!(entry.lookup().unwrap(), Some((cached2.clone(), None)));
        entry.update_sub_id(537404830).unwrap();
        assert_eq!(entry.lookup().unwrap(), Some((cached2, Some(537404830))));

        // Same-size modified source produces a distinct digest and rejects stale commit.
        fs::write(&source, b"new  installer").unwrap();
        let mapped2 = super::super::mmap::MappedFile::open(&source).unwrap();
        assert_ne!(digest_bytes(mapped2.as_slice()), entry.source_digest);
        let staging3 = entry.staging_dir().unwrap();
        fs::write(staging3.path().join("package.json"), b"manifest").unwrap();
        fs::write(staging3.path().join("wrapper.node"), b"wrapper").unwrap();
        // Force a different mtime/size check path or verify digest inequality directly
        let mut stale = entry;
        stale.source_stamp.len = 0;
        assert!(stale.commit(&source, staging3, None).is_err());
    }
}

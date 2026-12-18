mod cache;
mod deb;
mod mac;
mod mmap;
mod region;
mod windows;

pub(crate) use mac::scan_qq_app_id_reader;

use super::PcPlatform;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tempfile::TempDir;

const MAX_MANIFEST_SIZE: u64 = 64 * 1024;
const MAX_WRAPPER_SIZE: u64 = 512 * 1024 * 1024;
const WRITE_BUF_CAP: usize = 512 * 1024;

#[derive(Serialize)]
pub(crate) struct InstallerReport {
    platform: &'static str,
    version: String,
    qua: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_id: Option<u32>,
}

pub(crate) fn inspect(path: &Path) -> Result<Option<InstallerReport>> {
    let Some(mut installer) = Installer::open(path)? else {
        return Ok(None);
    };
    Ok(Some(installer.read_manifest()?))
}

pub(crate) struct ExtractedInstaller {
    storage: ExtractedStorage,
    pub qua: String,
    pub sub_id: Option<u32>,
}

enum ExtractedStorage {
    /// Immutable directory inside the on-disk installer cache (zero-copy on cache hit).
    Cached(PathBuf),
    /// Temporary directory used when the cache is unavailable.
    Temp(TempDir),
}

impl ExtractedInstaller {
    pub fn wrapper_path(&self) -> PathBuf {
        let dir = match &self.storage {
            ExtractedStorage::Cached(path) => path.as_path(),
            ExtractedStorage::Temp(dir) => dir.path(),
        };
        dir.join("wrapper.node")
    }
}

pub(crate) fn extract(path: &Path, configured_qua: Option<&str>) -> Result<ExtractedInstaller> {
    let started = Instant::now();
    let (platform, manifest_platform) = Installer::kind(path).with_context(|| {
        format!(
            "Unsupported PC installer {} (expected .deb, .exe, or .dmg)",
            path.display()
        )
    })?;
    let path = path
        .canonicalize()
        .with_context(|| format!("Open PC installer {}", path.display()))?;
    ensure!(
        path.is_file(),
        "PC installer {} is not a file",
        path.display()
    );

    let mapped = mmap::MappedFile::open(&path)?;
    let cache = match cache::Entry::for_source(&path, mapped.as_slice(), platform) {
        Ok(cache) => cache,
        Err(error) => {
            log::warn!(target: "installer", "Cache unavailable: {error:#}");
            None
        }
    };
    if let Some(cache) = &cache {
        match cache.lookup().and_then(|cached| {
            cached
                .map(|(dir, sub_id)| {
                    validate_assets(&dir, platform, manifest_platform)
                        .map(|qua| (dir, qua, sub_id))
                })
                .transpose()
        }) {
            Ok(Some((dir, qua, mut sub_id))) => {
                check_qua(configured_qua, &qua)?;
                if platform == PcPlatform::Mac
                    && sub_id.is_none()
                    && let Ok(mut volume) = mac::open(Arc::clone(&mapped))
                    && let Some(detected) = mac::detect_sub_app_id(&mut volume)
                {
                    let _ = cache.update_sub_id(detected);
                    sub_id = Some(detected);
                }
                log::info!(
                    target: "installer",
                    "Cached assets: {} elapsed_ms={:.2}",
                    path.display(),
                    started.elapsed().as_secs_f64() * 1000.0
                );
                return Ok(ExtractedInstaller {
                    storage: ExtractedStorage::Cached(dir),
                    qua,
                    sub_id,
                });
            }
            Ok(None) => {}
            Err(error) => {
                log::warn!(target: "installer", "Rebuilding cached assets: {error:#}");
                cache.clear();
            }
        }
    }

    log::info!(target: "installer", "Extracting QQ signing assets from {}", path.display());
    // Extract directly into a staging dir on the cache filesystem so publishing is an atomic
    // `rename()` with zero redundant 150 MiB file copy or zip re-packaging.
    let staging = match &cache {
        Some(cache) => cache.staging_dir().or_else(|_| {
            Ok::<_, anyhow::Error>(tempfile::Builder::new().prefix("reqsign-pc-").tempdir()?)
        })?,
        None => tempfile::Builder::new().prefix("reqsign-pc-").tempdir()?,
    };

    let mut installer =
        Installer::open_mapped(path.clone(), mapped, platform, manifest_platform)?;
    {
        let mut manifest = BufWriter::new(File::create(staging.path().join("package.json"))?);
        let mut wrapper = BufWriter::with_capacity(
            WRITE_BUF_CAP,
            File::create(staging.path().join("wrapper.node"))?,
        );
        installer.copy_members(&mut [
            Member::new("package.json", MAX_MANIFEST_SIZE, &mut manifest),
            Member::new("wrapper.node", MAX_WRAPPER_SIZE, &mut wrapper),
        ])?;
        manifest.flush()?;
        wrapper.flush()?;
    }

    let sub_id = installer.detect_sub_app_id();
    let qua = validate_assets(staging.path(), platform, manifest_platform)?;
    check_qua(configured_qua, &qua)?;

    let storage = if let Some(cache) = &cache {
        match cache.commit(&path, staging, sub_id) {
            Ok(dir) => ExtractedStorage::Cached(dir),
            Err(error) => {
                log::warn!(target: "installer", "Could not cache assets: {error:#}");
                // Fallback: re-extract only if commit failed without returning a path
                return Err(error);
            }
        }
    } else {
        ExtractedStorage::Temp(staging)
    };

    log::info!(
        target: "installer",
        "Extracted QQ signing assets from {} elapsed_ms={:.2}",
        path.display(),
        started.elapsed().as_secs_f64() * 1000.0
    );
    Ok(ExtractedInstaller {
        storage,
        qua,
        sub_id,
    })
}

fn validate_assets(
    directory: &Path,
    platform: PcPlatform,
    manifest_platform: &str,
) -> Result<String> {
    let manifest: Manifest = serde_json::from_reader(File::open(directory.join("package.json"))?)
        .context("Parse extracted QQ package.json")?;
    let qua = manifest.qua(platform, manifest_platform)?;
    ensure!(
        PcPlatform::detect_binary(&directory.join("wrapper.node"))? == platform,
        "PC wrapper format does not match the installer platform"
    );
    Ok(qua)
}

fn check_qua(configured: Option<&str>, actual: &str) -> Result<()> {
    if let Some(configured) = configured {
        ensure!(
            configured == actual,
            "Configured QUA {configured:?} differs from installer QUA {actual:?}"
        );
    }
    Ok(())
}

struct Member<'a> {
    name: &'static str,
    limit: u64,
    output: &'a mut dyn Write,
    copied: bool,
}

impl<'a> Member<'a> {
    fn new(name: &'static str, limit: u64, output: &'a mut dyn Write) -> Self {
        Self {
            name,
            limit,
            output,
            copied: false,
        }
    }

    fn copy_from(&mut self, reader: &mut dyn Read, size: u64) -> io::Result<()> {
        if self.copied {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("More than one QQ {}", self.name),
            ));
        }
        check_size(size, self.limit).map_err(io::Error::other)?;
        let copied = copy_large(&mut reader.take(self.limit + 1), self.output)?;
        if copied != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("Incomplete QQ {}", self.name),
            ));
        }
        self.copied = true;
        Ok(())
    }
}

fn copy_large(reader: &mut dyn Read, writer: &mut dyn Write) -> io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                writer.write_all(&buf[..n])?;
                total += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

struct Installer {
    path: PathBuf,
    platform: PcPlatform,
    manifest_platform: &'static str,
    archive: InstallerArchive,
}

enum InstallerArchive {
    Deb(Arc<mmap::MappedFile>),
    Windows(Box<windows::WindowsPackage>),
    Mac(Box<mac::MacPackage>),
}

impl Installer {
    fn kind(path: &Path) -> Option<(PcPlatform, &'static str)> {
        let extension = path.extension().unwrap_or_default().to_ascii_lowercase();
        match extension.to_str() {
            Some("deb") => Some((PcPlatform::Linux, "linux")),
            Some("exe") => Some((PcPlatform::Windows, "win32")),
            Some("dmg") => Some((PcPlatform::Mac, "darwin")),
            _ => None,
        }
    }

    fn open(path: &Path) -> Result<Option<Self>> {
        let Some((platform, manifest_platform)) = Self::kind(path) else {
            return Ok(None);
        };
        let path = path
            .canonicalize()
            .with_context(|| format!("Open PC installer {}", path.display()))?;
        ensure!(
            path.is_file(),
            "PC installer {} is not a file",
            path.display()
        );
        let mapped = mmap::MappedFile::open(&path)?;
        Self::open_mapped(path, mapped, platform, manifest_platform).map(Some)
    }

    fn open_mapped(
        path: PathBuf,
        mapped: Arc<mmap::MappedFile>,
        platform: PcPlatform,
        manifest_platform: &'static str,
    ) -> Result<Self> {
        let archive = match platform {
            PcPlatform::Linux => InstallerArchive::Deb(mapped),
            PcPlatform::Windows => InstallerArchive::Windows(Box::new(
                windows::WindowsPackage::open(mapped)
                    .with_context(|| format!("Read Windows installer {}", path.display()))?,
            )),
            PcPlatform::Mac => InstallerArchive::Mac(Box::new(
                mac::open(mapped)
                    .with_context(|| format!("Read macOS installer {}", path.display()))?,
            )),
            _ => unreachable!(),
        };
        Ok(Self {
            path,
            platform,
            manifest_platform,
            archive,
        })
    }

    fn read_manifest(&mut self) -> Result<InstallerReport> {
        // Fast metadata paths for .deb (control.tar.*) and .exe (7z header path) avoid
        // decompressing hundreds of MiB of solid LZMA just for `reqsign inspect`.
        let fast = match &self.archive {
            InstallerArchive::Deb(mapped) => deb::inspect_control(mapped).ok().flatten(),
            InstallerArchive::Windows(package) => Some(package.inspect_manifest()),
            InstallerArchive::Mac(_) => None,
        };
        if let Some(manifest) = fast
            && let Ok(qua) = manifest.qua(self.platform, self.manifest_platform)
        {
            return Ok(InstallerReport {
                platform: self.platform.as_str(),
                version: manifest.version,
                qua,
                sub_id: None,
            });
        }

        let mut bytes = Vec::new();
        self.copy_members(&mut [Member::new("package.json", MAX_MANIFEST_SIZE, &mut bytes)])?;
        let manifest: Manifest = serde_json::from_slice(&bytes)
            .with_context(|| format!("Parse QQ package.json from {}", self.path.display()))?;
        let qua = manifest.qua(self.platform, self.manifest_platform)?;
        let sub_id = self.detect_sub_app_id();
        Ok(InstallerReport {
            platform: self.platform.as_str(),
            version: manifest.version,
            qua,
            sub_id,
        })
    }

    fn detect_sub_app_id(&mut self) -> Option<u32> {
        match &mut self.archive {
            InstallerArchive::Mac(volume) => mac::detect_sub_app_id(volume),
            InstallerArchive::Deb(_) | InstallerArchive::Windows(_) => None,
        }
    }

    fn copy_members(&mut self, members: &mut [Member<'_>]) -> Result<()> {
        match &mut self.archive {
            InstallerArchive::Deb(mapped) => deb::copy_members(mapped, members),
            InstallerArchive::Windows(package) => package.copy_members(members),
            InstallerArchive::Mac(volume) => mac::copy_members(volume, members),
        }
        .with_context(|| format!("Extract QQ assets from {}", self.path.display()))?;
        for member in members {
            ensure!(member.copied, "QQ {} was not found", member.name);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(super) struct Manifest {
    pub name: String,
    pub platform: String,
    pub version: String,
}

impl Manifest {
    fn qua(&self, platform: PcPlatform, manifest_platform: &str) -> Result<String> {
        ensure!(
            self.name.eq_ignore_ascii_case("qq") || self.name.eq_ignore_ascii_case("qq-chat"),
            "Expected a QQ package, found {:?}",
            self.name
        );
        ensure!(
            self.platform == manifest_platform,
            "Expected QQ package platform {manifest_platform:?}, found {:?}",
            self.platform
        );
        let (release, build) = self
            .version
            .split_once('-')
            .with_context(|| format!("Missing build number in QQ version {:?}", self.version))?;
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        ensure!(
            release.split('.').all(digits) && digits(build),
            "Invalid QQ package version {:?}",
            self.version
        );
        Ok(format!("{}{release}_{build}_GW_B", platform.qua_prefix()))
    }
}

fn check_size(size: u64, limit: u64) -> Result<()> {
    ensure!(
        size > 0 && size <= limit,
        "QQ archive member has invalid size {size} (limit {limit})"
    );
    Ok(())
}

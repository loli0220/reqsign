mod cache;
mod deb;
mod mac;
mod region;
mod windows;

use super::PcPlatform;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::TempDir;

const MAX_MANIFEST_SIZE: u64 = 64 * 1024;
const MAX_WRAPPER_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Serialize)]
pub(crate) struct InstallerReport {
    platform: &'static str,
    version: String,
    qua: String,
}

pub(crate) fn inspect(path: &Path) -> Result<Option<InstallerReport>> {
    let Some(mut installer) = Installer::open(path)? else {
        return Ok(None);
    };
    Ok(Some(installer.read_manifest()?))
}

pub(crate) struct ExtractedInstaller {
    directory: TempDir,
    pub qua: String,
}

impl ExtractedInstaller {
    pub fn wrapper_path(&self) -> PathBuf {
        self.directory.path().join("wrapper.node")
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
    let directory = tempfile::Builder::new().prefix("reqsign-pc-").tempdir()?;
    let cache = match cache::Entry::for_source(&path, platform) {
        Ok(cache) => cache,
        Err(error) => {
            log::warn!(target: "installer", "Cache unavailable: {error:#}");
            None
        }
    };
    if let Some(cache) = &cache {
        match cache.restore(directory.path()).and_then(|restored| {
            restored
                .then(|| validate_assets(directory.path(), platform, manifest_platform))
                .transpose()
        }) {
            Ok(Some(qua)) => {
                check_qua(configured_qua, &qua)?;
                log::info!(target: "installer", "Cached assets: {} elapsed_ms={:.2}", path.display(), started.elapsed().as_secs_f64()*1000.0);
                return Ok(ExtractedInstaller { directory, qua });
            }
            Ok(None) => {}
            Err(error) => log::warn!(target: "installer", "Rebuilding cached assets: {error:#}"),
        }
    }

    log::info!(target: "installer", "Extracting QQ signing assets from {}", path.display());
    let mut installer = Installer::open_source(path.clone(), platform, manifest_platform)?;
    let mut manifest = File::create(directory.path().join("package.json"))?;
    let mut wrapper = File::create(directory.path().join("wrapper.node"))?;
    installer.copy_members(&mut [
        Member::new("package.json", MAX_MANIFEST_SIZE, &mut manifest),
        Member::new("wrapper.node", MAX_WRAPPER_SIZE, &mut wrapper),
    ])?;
    drop(manifest);
    drop(wrapper);
    let qua = validate_assets(directory.path(), platform, manifest_platform)?;
    check_qua(configured_qua, &qua)?;
    if let Some(cache) = &cache
        && let Err(error) = cache.store(&path, directory.path())
    {
        log::warn!(target: "installer", "Could not cache assets: {error:#}");
    }
    log::info!(target: "installer", "Extracted QQ signing assets from {} elapsed_ms={:.2}", path.display(), started.elapsed().as_secs_f64()*1000.0);
    Ok(ExtractedInstaller { directory, qua })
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
        let copied = io::copy(&mut reader.take(self.limit + 1), self.output)?;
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

struct Installer {
    path: PathBuf,
    platform: PcPlatform,
    manifest_platform: &'static str,
    archive: InstallerArchive,
}

enum InstallerArchive {
    Deb,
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
        Self::open_source(path, platform, manifest_platform).map(Some)
    }

    fn open_source(
        path: PathBuf,
        platform: PcPlatform,
        manifest_platform: &'static str,
    ) -> Result<Self> {
        let archive = match platform {
            PcPlatform::Linux => InstallerArchive::Deb,
            PcPlatform::Windows => InstallerArchive::Windows(Box::new(
                windows::WindowsPackage::open(&path)
                    .with_context(|| format!("Read Windows installer {}", path.display()))?,
            )),
            PcPlatform::Mac => InstallerArchive::Mac(Box::new(
                mac::open(&path)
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
        let mut bytes = Vec::new();
        self.copy_members(&mut [Member::new("package.json", MAX_MANIFEST_SIZE, &mut bytes)])?;
        let manifest: Manifest = serde_json::from_slice(&bytes)
            .with_context(|| format!("Parse QQ package.json from {}", self.path.display()))?;
        let qua = manifest.qua(self.platform, self.manifest_platform)?;
        let report = InstallerReport {
            platform: self.platform.as_str(),
            version: manifest.version,
            qua,
        };
        Ok(report)
    }

    fn copy_members(&mut self, members: &mut [Member<'_>]) -> Result<()> {
        match &mut self.archive {
            InstallerArchive::Deb => deb::copy_members(&self.path, members),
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
struct Manifest {
    name: String,
    platform: String,
    version: String,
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

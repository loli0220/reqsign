mod deb;
mod mac;
mod region;
mod windows;

use super::PcPlatform;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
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
    Ok(Some(installer.read_manifest()?.0))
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
    let mut installer = Installer::open(path)?.with_context(|| {
        format!(
            "Unsupported PC installer {} (expected .deb, .exe, or .dmg)",
            path.display()
        )
    })?;
    let (report, manifest) = installer.read_manifest()?;
    if let Some(configured_qua) = configured_qua {
        ensure!(
            configured_qua == report.qua,
            "Configured QUA {configured_qua:?} differs from installer QUA {:?}",
            report.qua
        );
    }
    let assets = ExtractedInstaller {
        directory: tempfile::Builder::new().prefix("reqsign-pc-").tempdir()?,
        qua: report.qua,
    };
    fs::write(assets.directory.path().join("package.json"), manifest)?;
    let wrapper_path = assets.wrapper_path();
    let mut wrapper = File::create_new(&wrapper_path)?;
    installer.copy_member("wrapper.node", &mut wrapper, MAX_WRAPPER_SIZE)?;
    ensure!(
        PcPlatform::detect_binary(&wrapper_path)? == installer.platform,
        "PC wrapper format does not match the installer platform"
    );
    Ok(assets)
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
    fn open(path: &Path) -> Result<Option<Self>> {
        let extension = path.extension().unwrap_or_default().to_ascii_lowercase();
        let (platform, manifest_platform) = match extension.to_str() {
            Some("deb") => (PcPlatform::Linux, "linux"),
            Some("exe") => (PcPlatform::Windows, "win32"),
            Some("dmg") => (PcPlatform::Mac, "darwin"),
            _ => return Ok(None),
        };
        let path = path
            .canonicalize()
            .with_context(|| format!("Open PC installer {}", path.display()))?;
        ensure!(
            path.is_file(),
            "PC installer {} is not a file",
            path.display()
        );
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
        Ok(Some(Self {
            path,
            platform,
            manifest_platform,
            archive,
        }))
    }

    fn read_manifest(&mut self) -> Result<(InstallerReport, Vec<u8>)> {
        let mut bytes = Vec::new();
        self.copy_member("package.json", &mut bytes, MAX_MANIFEST_SIZE)?;
        let manifest: Manifest = serde_json::from_slice(&bytes)
            .with_context(|| format!("Parse QQ package.json from {}", self.path.display()))?;
        let qua = manifest.qua(self.platform, self.manifest_platform)?;
        let report = InstallerReport {
            platform: self.platform.as_str(),
            version: manifest.version,
            qua,
        };
        Ok((report, bytes))
    }

    fn copy_member(&mut self, member: &str, output: &mut impl Write, limit: u64) -> Result<()> {
        match &mut self.archive {
            InstallerArchive::Deb => deb::copy_member(&self.path, member, limit, output),
            InstallerArchive::Windows(package) => package.copy_member(member, limit, output),
            InstallerArchive::Mac(volume) => mac::copy_member(volume, member, limit, output),
        }
        .with_context(|| format!("Extract {member} from {}", self.path.display()))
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

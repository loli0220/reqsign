pub mod elf_x64;
pub(crate) mod installer;
pub mod macho_arm64;
pub mod pe_x64;
pub mod x86_emu;

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::qsec::jni_impl::SsoPacket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcPlatform {
    Linux,
    Windows,
    Mac,
    IPhone,
    IPad,
}

impl PcPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::Mac => "Mac",
            Self::IPhone => "iPhone",
            Self::IPad => "iPad",
        }
    }

    pub fn qua_prefix(self) -> &'static str {
        match self {
            Self::Linux => "V1_LNX_NQ_",
            Self::Windows => "V1_WIN_NQ_",
            Self::Mac => "V1_MAC_NQ_",
            Self::IPhone => "V1_IPH_SQ_",
            Self::IPad => "V1_IPD_SQ_",
        }
    }

    pub fn parse_qua(qua: &str) -> Option<(Self, &str)> {
        let rest = qua.strip_prefix("V1_")?;
        if let Some((platform, version)) = rest.split_once("_NQ_") {
            let platform = match platform {
                "LNX" => Self::Linux,
                "WIN" => Self::Windows,
                "MAC" => Self::Mac,
                _ => return None,
            };
            let version = version.strip_suffix("_GW_B")?;
            let (release, build) = version.rsplit_once('_')?;
            if release.is_empty() || build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            return Some((platform, version));
        }
        if let Some((platform, version)) = rest.split_once("_SQ_") {
            let platform = match platform {
                "IPH" => Self::IPhone,
                "IPD" => Self::IPad,
                _ => return None,
            };
            let version = version
                .strip_suffix("_APP_A")
                .or_else(|| version.strip_suffix("_APP_B"))
                .unwrap_or(version);
            if version.is_empty() {
                return None;
            }
            return Some((platform, version));
        }
        None
    }

    pub fn detect_binary(path: &Path) -> Result<Self> {
        let mut f =
            File::open(path).with_context(|| format!("Open PC wrapper {}", path.display()))?;
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)
            .with_context(|| format!("Read header of {}", path.display()))?;
        match magic {
            [0x7f, b'E', b'L', b'F'] => Ok(Self::Linux),
            [b'M', b'Z', ..] => Ok(Self::Windows),
            [0xca, 0xfe, 0xba, 0xbe] | [0xcf, 0xfa, 0xed, 0xfe] => Ok(Self::Mac),
            other => bail!(
                "Unsupported PC wrapper binary format {:02x?} at {}",
                other,
                path.display()
            ),
        }
    }
}

/// Try to infer the full PC QUA from sibling `package.json` or `major.node`.
pub fn detect_qua_near_wrapper(wrapper_path: &Path, platform: PcPlatform) -> Option<String> {
    let dir = wrapper_path.parent()?;
    // 1. Fast path: package.json (`"version": "3.2.33-52892"` -> `V1_LNX_NQ_3.2.33_52892_GW_B`)
    let pkg_path = dir.join("package.json");
    if let Ok(text) = std::fs::read_to_string(&pkg_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(ver) = val.get("version").and_then(|v| v.as_str())
    {
        let normalized = ver.replace('-', "_");
        let candidate = format!("{}{}_GW_B", platform.qua_prefix(), normalized);
        if PcPlatform::parse_qua(&candidate).is_some() {
            return Some(candidate);
        }
    }
    // 2. Fallback: scan sibling `major.node` for `V1_{LNX,WIN,MAC}_NQ_..._GW_B`
    let major_path = dir.join("major.node");
    if let Ok(bytes) = std::fs::read(&major_path) {
        let prefix = platform.qua_prefix().as_bytes();
        if let Some(pos) = bytes.windows(prefix.len()).position(|w| w == prefix) {
            let tail = &bytes[pos..(pos + 64).min(bytes.len())];
            if let Some(end) = tail.windows(5).position(|w| w == b"_GW_B")
                && let Ok(s) = std::str::from_utf8(&tail[..end + 5])
                && PcPlatform::parse_qua(s).is_some()
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

pub(crate) fn resolve_wrapper_qua(
    wrapper_path: &Path,
    platform: PcPlatform,
    configured: Option<&str>,
) -> Result<String> {
    let Some(configured) = configured.filter(|qua| !qua.is_empty()) else {
        return detect_qua_near_wrapper(wrapper_path, platform).with_context(|| {
            format!(
                "Could not auto-detect QUA near {}; specify `qua`",
                wrapper_path.display()
            )
        });
    };
    let manifest_platform = match platform {
        PcPlatform::Linux => "linux",
        PcPlatform::Windows => "win32",
        PcPlatform::Mac => "darwin",
        _ => bail!("Expected a desktop QQ wrapper"),
    };
    let manifest_path = wrapper_path.with_file_name("package.json");
    if let Ok(file) = File::open(&manifest_path)
        && let Ok(manifest) = serde_json::from_reader::<_, installer::Manifest>(file)
        && let Ok(detected) = manifest.qua(platform, manifest_platform)
        && configured != detected
    {
        bail!(
            "Configured QUA {configured:?} differs from QQ package QUA {detected:?} in {}",
            manifest_path.display()
        );
    }
    Ok(configured.to_owned())
}

#[derive(Debug, Clone, Copy)]
pub struct PcSignRequest<'a> {
    pub cmd: &'a str,
    pub body: &'a [u8],
    pub seq: i32,
    pub qua: &'a str,
    pub uin: &'a str,
    pub guid: &'a str,
    pub q36: &'a str,
}

#[derive(Debug, Clone)]
pub struct PcSignOutput {
    pub sec_sign: Vec<u8>,
    pub sec_token: Vec<u8>,
    pub sec_extra: Vec<u8>,
}

pub enum LocalPcSigner {
    Linux(elf_x64::LinuxPcSigner),
    Windows(pe_x64::WindowsPcSigner),
    Mac(macho_arm64::MacPcSigner),
}

impl LocalPcSigner {
    pub fn load(wrapper_path: &Path, debug: bool) -> Result<Self> {
        let platform = PcPlatform::detect_binary(wrapper_path)?;
        match platform {
            PcPlatform::Linux => Ok(Self::Linux(elf_x64::LinuxPcSigner::load(
                wrapper_path,
                debug,
            )?)),
            PcPlatform::Windows => Ok(Self::Windows(pe_x64::WindowsPcSigner::load(
                wrapper_path,
                debug,
            )?)),
            PcPlatform::Mac => Ok(Self::Mac(macho_arm64::MacPcSigner::load(
                wrapper_path,
                debug,
            )?)),
            PcPlatform::IPhone | PcPlatform::IPad => {
                bail!("Use IosSigner for iOS IPA/Mach-O binaries")
            }
        }
    }

    #[cfg(test)]
    fn platform(&self) -> PcPlatform {
        match self {
            Self::Linux(_) => PcPlatform::Linux,
            Self::Windows(_) => PcPlatform::Windows,
            Self::Mac(_) => PcPlatform::Mac,
        }
    }

    pub fn sign(&mut self, req: &PcSignRequest<'_>) -> Result<PcSignOutput> {
        match self {
            Self::Linux(s) => s.sign(req),
            Self::Windows(s) => s.sign(req),
            Self::Mac(s) => s.sign(req),
        }
    }

    pub fn drain_packets(&mut self) -> Vec<SsoPacket> {
        match self {
            Self::Linux(s) => s.drain_packets(),
            Self::Windows(s) => s.drain_packets(),
            Self::Mac(s) => s.drain_packets(),
        }
    }

    pub fn submit(&mut self, cmd: &str, data: &[u8], callback_id: i64) -> Result<()> {
        match self {
            Self::Linux(s) => s.submit(cmd, data, callback_id),
            Self::Windows(s) => s.submit(cmd, data, callback_id),
            Self::Mac(s) => s.submit(cmd, data, callback_id),
        }
    }

    pub fn cmd_whitelist(&mut self) -> Vec<String> {
        match self {
            Self::Linux(s) => s.cmd_whitelist(),
            Self::Windows(s) => s.cmd_whitelist(),
            Self::Mac(s) => s.cmd_whitelist(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex;
    use std::path::Path;
    use std::time::Instant;

    #[test]
    fn explicit_wrapper_qua_must_match_qq_manifest_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let wrapper = dir.path().join("wrapper.node");
        let manifest = dir.path().join("package.json");
        let current = "V1_MAC_NQ_7.0.6_55723_GW_B";
        let previous = "V1_MAC_NQ_7.0.5_55173_GW_B";
        assert_eq!(
            resolve_wrapper_qua(&wrapper, PcPlatform::Mac, Some(current)).unwrap(),
            current
        );
        std::fs::write(
            &manifest,
            r#"{"name":"qq-chat","platform":"darwin","version":"7.0.6-55723"}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_wrapper_qua(&wrapper, PcPlatform::Mac, None).unwrap(),
            current
        );
        assert_eq!(
            resolve_wrapper_qua(&wrapper, PcPlatform::Mac, Some(current)).unwrap(),
            current
        );
        let message = resolve_wrapper_qua(&wrapper, PcPlatform::Mac, Some(previous))
            .unwrap_err()
            .to_string();
        assert!(message.contains(current) && message.contains(previous));
    }

    fn run_platform_fixture(label: &str, path: &str, expected_qua: &str) {
        let p = Path::new(path);
        let t0 = Instant::now();
        let mut signer = LocalPcSigner::load(p, true).expect("load wrapper");
        let load_dt = t0.elapsed();

        let detected = detect_qua_near_wrapper(p, signer.platform());
        assert_eq!(
            detected.as_deref(),
            Some(expected_qua),
            "{label}: auto-detected QUA mismatch"
        );

        let t1 = Instant::now();
        let out1 = signer
            .sign(&PcSignRequest {
                cmd: "wtlogin.login",
                body: &[0x02, 0x03, 0x48, 0x01, 0x02, 0x03],
                seq: 1234,
                qua: expected_qua,
                uin: "114514",
                guid: "0123456789abcdef0123456789abcdef",
                q36: "0123456789abcdef0123456789abcdef0123",
            })
            .expect("cold sign should succeed");
        let cold_dt = t1.elapsed();

        let t2 = Instant::now();
        let out2 = signer
            .sign(&PcSignRequest {
                cmd: "MessageSvc.PbSendMsg",
                body: &[0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef],
                seq: 1235,
                qua: expected_qua,
                uin: "114514",
                guid: "0123456789abcdef0123456789abcdef",
                q36: "0123456789abcdef0123456789abcdef0123",
            })
            .expect("warm sign #2 should succeed");
        let warm_dt = t2.elapsed();

        let packets = signer.drain_packets();
        let whitelist = signer.cmd_whitelist();
        eprintln!(
            "[{label}] load={load_dt:?} cold={cold_dt:?} warm={warm_dt:?} | sign1={}B extra1={}B tok1={}B | sign2={}B | packets={} whitelist={}",
            out1.sec_sign.len(),
            out1.sec_extra.len(),
            out1.sec_token.len(),
            out2.sec_sign.len(),
            packets.len(),
            whitelist.len(),
        );
        eprintln!("  sign1: {}", hex::encode_lower(&out1.sec_sign));
        eprintln!("  extra1: {}", hex::encode_lower(&out1.sec_extra));
        eprintln!("  sign2: {}", hex::encode_lower(&out2.sec_sign));

        assert!(out1.sec_sign.len() >= 32, "{label}: sec_sign too short");
        assert!(
            out2.sec_sign.len() >= 32,
            "{label}: warm sec_sign too short"
        );
        assert_ne!(
            out1.sec_sign, out2.sec_sign,
            "{label}: different inputs must produce different signatures"
        );
        assert!(
            out1.sec_extra
                .windows(expected_qua.len())
                .any(|w| w == expected_qua.as_bytes()),
            "{label}: sec_extra must embed QUA {expected_qua}"
        );
        assert!(
            !whitelist.is_empty(),
            "{label}: libsecO3 cmd whitelist should be non-empty"
        );
    }

    #[test]
    #[ignore = "requires local Linux 3.2.33-52892 wrapper.node fixture"]
    fn test_linux_wrapper_local_sign() {
        run_platform_fixture(
            "linux-52892",
            "target/apple-research/desktop-52892/linux/wrapper.node",
            "V1_LNX_NQ_3.2.33_52892_GW_B",
        );
    }

    #[test]
    #[ignore = "requires local Windows 9.9.35-52892 wrapper.node fixture"]
    fn test_windows_wrapper_local_sign() {
        run_platform_fixture(
            "windows-52892",
            "target/apple-research/desktop-52892/windows/wrapper.node",
            "V1_WIN_NQ_9.9.35_52892_GW_B",
        );
    }

    #[test]
    #[ignore = "requires local macOS 7.0.1-52892 wrapper.node fixture"]
    fn test_macos_wrapper_local_sign() {
        run_platform_fixture(
            "macos-52892",
            "target/apple-research/macos-52892-components/wrapper.node",
            "V1_MAC_NQ_7.0.1_52892_GW_B",
        );
    }

    #[test]
    #[ignore = "requires local macOS 7.0.5-55173 wrapper.node fixture"]
    fn test_macos_55173_local_sign() {
        run_platform_fixture(
            "macos-55173",
            "target/apple-research/macos-components/wrapper.node",
            "V1_MAC_NQ_7.0.5_55173_GW_B",
        );
    }
}

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tempfile::TempDir;
use zip::ZipArchive;

use crate::config::{ProtocolConfig, ServiceConfig};
use crate::pc::macho_arm64::{IosBundleInfo, IosDeviceFamily, IosSignOutput, IosSigner};
use crate::qsec::jni_impl::SsoPacket;

/// Extracted or on-disk iOS QQ assets (`Payload/QQ.app/QQ` + `Info.plist`).
pub struct IosAssets {
    pub binary_path: PathBuf,
    pub bundle: IosBundleInfo,
    pub device_families: Vec<u32>,
    _temp_dir: Option<Arc<TempDir>>,
}

impl IosAssets {
    /// Load from an `.ipa` archive, an extracted directory containing `QQ` (and optional `Info.plist`),
    /// or directly from an extracted `QQ` arm64 Mach-O executable.
    pub fn load(path: &Path) -> Result<Self> {
        if path.is_dir() {
            return Self::load_dir(path);
        }
        if is_zip_file(path)? {
            let tmp = Arc::new(
                tempfile::Builder::new()
                    .prefix("reqsign-ipa-")
                    .tempdir()
                    .context("Create temporary directory for IPA extraction")?,
            );
            let (binary_path, bundle, device_families) = extract_ipa_to_dir(path, tmp.path())?;
            return Ok(Self {
                binary_path,
                bundle,
                device_families,
                _temp_dir: Some(tmp),
            });
        }
        // Direct Mach-O executable path
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let plist_path = parent.join("Info.plist");
        let (mut bundle, device_families) = if plist_path.is_file() {
            let text = std::fs::read_to_string(&plist_path).unwrap_or_default();
            parse_info_plist_xml(&text)
        } else {
            (IosBundleInfo::default(), vec![1, 2])
        };
        if let Some(qua) = detect_ios_qua_in_binary(path) {
            bundle.qua = qua;
        }
        Ok(Self {
            binary_path: path.to_path_buf(),
            bundle,
            device_families,
            _temp_dir: None,
        })
    }

    fn load_dir(dir: &Path) -> Result<Self> {
        let plist_path = dir.join("Info.plist");
        let (mut bundle, device_families) = if plist_path.is_file() {
            let text = std::fs::read_to_string(&plist_path).unwrap_or_default();
            parse_info_plist_xml(&text)
        } else {
            (IosBundleInfo::default(), vec![1, 2])
        };
        let bin_name = if dir.join("QQ").is_file() {
            "QQ"
        } else {
            bail!(
                "No iOS QQ Mach-O executable found in {} (expected `QQ`)",
                dir.display()
            );
        };
        let binary_path = dir.join(bin_name);
        if let Some(qua) = detect_ios_qua_in_binary(&binary_path) {
            bundle.qua = qua;
        }
        Ok(Self {
            binary_path,
            bundle,
            device_families,
            _temp_dir: None,
        })
    }

    /// Derive a shared handle to the same extracted assets (avoids unzipping the same IPA twice
    /// when serving both iPhone and iPad from one IPA).
    pub fn share(&self) -> Self {
        Self {
            binary_path: self.binary_path.clone(),
            bundle: self.bundle.clone(),
            device_families: self.device_families.clone(),
            _temp_dir: self._temp_dir.clone(),
        }
    }

    pub fn default_qua(&self, family: IosDeviceFamily) -> String {
        match family {
            IosDeviceFamily::IPhone => self.bundle.qua.clone(),
            IosDeviceFamily::IPad => self.bundle.qua.replacen("V1_IPH_", "V1_IPD_", 1),
        }
    }
}

pub fn is_ipa_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ipa"))
}

fn is_zip_file(path: &Path) -> Result<bool> {
    let mut f = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    Ok(n == 4 && &magic == b"PK\x03\x04")
}

fn extract_ipa_to_dir(
    ipa_path: &Path,
    dest_dir: &Path,
) -> Result<(PathBuf, IosBundleInfo, Vec<u32>)> {
    let file = File::open(ipa_path).with_context(|| format!("Open IPA {}", ipa_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("Open ZIP archive {}", ipa_path.display()))?;

    // Find top-level Payload/<App>.app/Info.plist
    let mut info_entry_name = None;
    for i in 0..archive.len() {
        let Some(Ok(name)) = archive.name_for_index(i) else {
            continue;
        };
        if let Some(rest) = name.strip_prefix("Payload/")
            && let Some((app_dir, tail)) = rest.split_once('/')
            && app_dir.ends_with(".app")
            && tail == "Info.plist"
        {
            info_entry_name = Some(name.to_string());
            break;
        }
    }
    let info_entry_name = info_entry_name.with_context(|| {
        format!(
            "Could not find Payload/*.app/Info.plist in {}",
            ipa_path.display()
        )
    })?;
    let app_prefix = info_entry_name
        .strip_suffix("Info.plist")
        .unwrap()
        .to_string();

    let mut plist_bytes = Vec::new();
    archive
        .by_name(&info_entry_name)?
        .read_to_end(&mut plist_bytes)?;
    let plist_text = String::from_utf8_lossy(&plist_bytes);
    let (mut bundle, device_families) = parse_info_plist_xml(&plist_text);
    let exec_name =
        extract_plist_string(&plist_text, "CFBundleExecutable").unwrap_or_else(|| "QQ".to_string());

    std::fs::create_dir_all(dest_dir)?;
    let plist_out = dest_dir.join("Info.plist");
    std::fs::write(&plist_out, &plist_bytes)?;

    let exec_entry_name = format!("{app_prefix}{exec_name}");
    let exec_out = dest_dir.join(&exec_name);
    {
        let mut entry = archive.by_name(&exec_entry_name).with_context(|| {
            format!(
                "Missing executable {exec_entry_name} in {}",
                ipa_path.display()
            )
        })?;
        let mut out_file = File::create(&exec_out)?;
        std::io::copy(&mut entry, &mut out_file)?;
    }

    // Verify arm64 & unencrypted (cryptid == 0)
    verify_ios_macho_unencrypted(&exec_out)?;

    if let Some(qua) = detect_ios_qua_in_binary(&exec_out) {
        bundle.qua = qua;
    }

    Ok((exec_out, bundle, device_families))
}

pub fn dump_ipa(ipa_path: &Path, output_dir: &Path) -> Result<(PathBuf, IosBundleInfo)> {
    ensure!(
        !output_dir.exists(),
        "Output directory {} already exists",
        output_dir.display()
    );
    let (bin, bundle, _) = extract_ipa_to_dir(ipa_path, output_dir)?;
    Ok((bin, bundle))
}

pub fn inspect_ipa(ipa_path: &Path) -> Result<Value> {
    let file = File::open(ipa_path).with_context(|| format!("Open IPA {}", ipa_path.display()))?;
    let mut archive = ZipArchive::new(file)?;

    let mut info_entry_name = None;
    for i in 0..archive.len() {
        let Some(Ok(name)) = archive.name_for_index(i) else {
            continue;
        };
        if let Some(rest) = name.strip_prefix("Payload/")
            && let Some((app_dir, tail)) = rest.split_once('/')
            && app_dir.ends_with(".app")
            && tail == "Info.plist"
        {
            info_entry_name = Some(name.to_string());
            break;
        }
    }
    let info_entry_name = info_entry_name.context("Missing Payload/*.app/Info.plist in IPA")?;
    let app_prefix = info_entry_name
        .strip_suffix("Info.plist")
        .unwrap()
        .to_string();

    let mut plist_bytes = Vec::new();
    archive
        .by_name(&info_entry_name)?
        .read_to_end(&mut plist_bytes)?;
    let plist_text = String::from_utf8_lossy(&plist_bytes);
    let (bundle, families) = parse_info_plist_xml(&plist_text);
    let exec_name =
        extract_plist_string(&plist_text, "CFBundleExecutable").unwrap_or_else(|| "QQ".to_string());
    let exec_entry_name = format!("{app_prefix}{exec_name}");

    let (exec_size, encrypted, arch) = {
        let mut entry = archive.by_name(&exec_entry_name)?;
        let size = entry.size();
        let mut hdr = vec![0u8; 65536.min(size as usize)];
        entry.read_exact(&mut hdr)?;
        let (enc, arch) = inspect_macho_header(&hdr);
        (size, enc, arch)
    };

    let family_names: Vec<&str> = families
        .iter()
        .filter_map(|&f| match f {
            1 => Some("iPhone"),
            2 => Some("iPad"),
            _ => None,
        })
        .collect();

    Ok(json!({
        "format": "ipa",
        "bundle_id": bundle.bundle_id,
        "version": bundle.short_version,
        "bundle_version": bundle.bundle_version,
        "executable": exec_entry_name,
        "executable_bytes": exec_size,
        "architecture": arch,
        "encrypted": encrypted,
        "device_families": family_names,
    }))
}

fn inspect_macho_header(hdr: &[u8]) -> (bool, &'static str) {
    if hdr.len() < 32 {
        return (false, "unknown");
    }
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if magic != 0xfeed_facf {
        return (false, "unknown");
    }
    let cputype = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let arch = if cputype == 0x0100_000c {
        "arm64"
    } else {
        "other"
    };
    let ncmds = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let mut pos = 32usize;
    let mut encrypted = false;
    for _ in 0..ncmds {
        if pos + 8 > hdr.len() {
            break;
        }
        let cmd = u32::from_le_bytes(hdr[pos..pos + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(hdr[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if cmd == 0x2c && pos + 20 <= hdr.len() {
            // LC_ENCRYPTION_INFO_64: cryptid at offset 16
            let cryptid = u32::from_le_bytes(hdr[pos + 16..pos + 20].try_into().unwrap());
            if cryptid != 0 {
                encrypted = true;
            }
        }
        pos += cmdsize;
    }
    (encrypted, arch)
}

fn verify_ios_macho_unencrypted(path: &Path) -> Result<()> {
    let mut f = File::open(path)?;
    let mut hdr = vec![0u8; 65536];
    let n = f.read(&mut hdr)?;
    hdr.truncate(n);
    let (encrypted, arch) = inspect_macho_header(&hdr);
    ensure!(
        arch == "arm64",
        "Expected an arm64 iOS Mach-O executable at {}",
        path.display()
    );
    ensure!(
        !encrypted,
        "iOS executable {} is FairPlay-encrypted (cryptid != 0); provide a decrypted IPA",
        path.display()
    );
    Ok(())
}

/// Scan the `__RODATA.__cstring` (or file) of an iOS QQ Mach-O for `V1_IPH_SQ_...`.
pub fn detect_ios_qua_in_binary(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hdr = vec![0u8; 65536];
    let n = f.read(&mut hdr).ok()?;
    hdr.truncate(n);
    if hdr.len() < 32 || u32::from_le_bytes(hdr[0..4].try_into().ok()?) != 0xfeed_facf {
        return None;
    }
    let ncmds = u32::from_le_bytes(hdr[16..20].try_into().ok()?) as usize;
    let mut pos = 32usize;
    let mut cstring_range: Option<(u64, usize)> = None;
    for _ in 0..ncmds {
        if pos + 8 > hdr.len() {
            break;
        }
        let cmd = u32::from_le_bytes(hdr[pos..pos + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(hdr[pos + 4..pos + 8].try_into().ok()?) as usize;
        if cmd == 0x19 && pos + 72 <= hdr.len() {
            let nsects = u32::from_le_bytes(hdr[pos + 64..pos + 68].try_into().ok()?) as usize;
            for si in 0..nsects {
                let so = pos + 72 + si * 80;
                if so + 80 > hdr.len() {
                    break;
                }
                let sname = std::str::from_utf8(&hdr[so..so + 16])
                    .unwrap_or("")
                    .trim_end_matches('\0');
                if sname == "__cstring" {
                    let size = u64::from_le_bytes(hdr[so + 40..so + 48].try_into().ok()?) as usize;
                    let off = u32::from_le_bytes(hdr[so + 48..so + 52].try_into().ok()?) as u64;
                    cstring_range = Some((off, size));
                    break;
                }
            }
        }
        pos += cmdsize;
    }
    let (off, size) = cstring_range?;
    let mut buf = vec![0u8; size.min(32 * 1024 * 1024)];
    f.seek(SeekFrom::Start(off)).ok()?;
    f.read_exact(&mut buf).ok()?;
    let needle = b"V1_IPH_SQ_";
    let idx = buf.windows(needle.len()).position(|w| w == needle)?;
    let end = buf[idx..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| idx + p)
        .unwrap_or((idx + 64).min(buf.len()));
    let s = std::str::from_utf8(&buf[idx..end]).ok()?;
    if s.bytes().all(|b| b.is_ascii_graphic()) {
        Some(s.to_string())
    } else {
        None
    }
}

fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let s_start = rest.find("<string>")?;
    let after = &rest[s_start + 8..];
    let s_end = after.find("</string>")?;
    Some(after[..s_end].trim().to_string())
}

fn parse_info_plist_xml(xml: &str) -> (IosBundleInfo, Vec<u32>) {
    let mut info = IosBundleInfo::default();
    if let Some(v) = extract_plist_string(xml, "CFBundleIdentifier") {
        info.bundle_id = v;
    }
    if let Some(v) = extract_plist_string(xml, "CFBundleShortVersionString") {
        info.short_version = v.clone();
        info.qua = format!("V1_IPH_SQ_{v}_1_APP_A");
    }
    if let Some(v) = extract_plist_string(xml, "CFBundleVersion") {
        info.bundle_version = v;
    }
    let mut families = Vec::new();
    if let Some(pos) = xml.find("<key>UIDeviceFamily</key>") {
        let rest = &xml[pos..];
        if let (Some(a_start), Some(a_end)) = (rest.find("<array>"), rest.find("</array>")) {
            let arr = &rest[a_start..a_end];
            for part in arr.split("<integer>").skip(1) {
                if let Some(end) = part.find("</integer>")
                    && let Ok(n) = part[..end].trim().parse::<u32>()
                {
                    families.push(n);
                }
            }
        }
    }
    if families.is_empty() {
        families.extend_from_slice(&[1, 2]);
    }
    (info, families)
}

#[derive(Debug, Clone)]
pub struct IosAccountEnv {
    pub guid: String,
    pub q36: String,
    pub qua: String,
}

/// Thread-safe session manager for an iOS (iPhone or iPad) QQ signing instance.
pub struct IosSessionManager {
    pub service: ServiceConfig,
    pub protocol: ProtocolConfig,
    pub device_family: IosDeviceFamily,
    pub start_time: Instant,
    pub total_requests: AtomicU64,
    _assets: IosAssets,
    blacklist: HashSet<i64>,
    accounts: Mutex<HashMap<i64, IosAccountEnv>>,
    signer: Mutex<IosSigner>,
}

impl IosSessionManager {
    pub fn new(
        service: ServiceConfig,
        assets: IosAssets,
        device_family: IosDeviceFamily,
        qua_override: Option<String>,
    ) -> Result<Arc<Self>> {
        let mut bundle = assets.bundle.clone();
        let qua = qua_override
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| assets.default_qua(device_family));
        bundle.qua = qua.clone();

        let code = bundle
            .bundle_version
            .rsplit('.')
            .next()
            .unwrap_or("616")
            .to_string();
        let protocol = ProtocolConfig {
            qua,
            version: bundle.short_version.clone(),
            code,
            package_name: bundle.bundle_id.clone(),
            fe_version: "ios-fgesdk".to_string(),
            apk_signature_md5: String::new(),
            cmd_whitelist: Vec::new(),
            app_id: 16,
            ..ProtocolConfig::default()
        };

        let signer = IosSigner::load(&assets.binary_path, device_family, bundle, service.debug)?;
        let blacklist = service.blacklist_set();

        Ok(Arc::new(Self {
            service,
            protocol,
            device_family,
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
            _assets: assets,
            blacklist,
            accounts: Mutex::new(HashMap::new()),
            signer: Mutex::new(signer),
        }))
    }

    pub fn engine(&self) -> &'static str {
        match self.device_family {
            IosDeviceFamily::IPhone => "reqsign-rust-ios-iphone-arm64",
            IosDeviceFamily::IPad => "reqsign-rust-ios-ipad-arm64",
        }
    }

    pub fn inc_requests(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn is_registered(&self, uin: i64) -> bool {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&uin)
    }

    pub fn registered_count(&self) -> usize {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn register(
        &self,
        uin: i64,
        guid: String,
        q36: String,
        qua: Option<String>,
    ) -> Result<bool> {
        if self.blacklist.contains(&uin) {
            bail!("Blacklist uin.");
        }
        let effective_qua = qua
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.protocol.qua.clone());
        let existed = self
            .accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                uin,
                IosAccountEnv {
                    guid: guid.clone(),
                    q36: q36.clone(),
                    qua: effective_qua.clone(),
                },
            )
            .is_some();
        let uin_str = uin.to_string();
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.ensure_init(&effective_qua, &uin_str, &guid, &q36)?;
        Ok(existed)
    }

    pub fn close(&self, uin: i64) -> bool {
        self.accounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&uin)
            .is_some()
    }

    fn resolve_env(
        &self,
        uin: i64,
        guid: &str,
        q36: &str,
        qua: Option<&str>,
    ) -> Result<IosAccountEnv> {
        if self.blacklist.contains(&uin) {
            bail!("Blacklist uin.");
        }
        let mut map = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(env) = map.get_mut(&uin) {
            if !guid.is_empty() {
                env.guid = guid.to_string();
            }
            if !q36.is_empty() {
                env.q36 = q36.to_string();
            }
            if let Some(q) = qua.filter(|s| !s.is_empty()) {
                env.qua = q.to_string();
            }
            return Ok(env.clone());
        }
        if !self.service.auto_register {
            bail!("Uin is not registered.");
        }
        let effective_guid = if guid.is_empty() {
            format!("{:032x}", uin as u64)
        } else {
            guid.to_string()
        };
        let env = IosAccountEnv {
            guid: effective_guid,
            q36: q36.to_string(),
            qua: qua
                .filter(|s| !s.is_empty())
                .unwrap_or(&self.protocol.qua)
                .to_string(),
        };
        map.insert(uin, env.clone());
        Ok(env)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        seq: i32,
        guid: &str,
        q36: &str,
        qua: Option<&str>,
    ) -> Result<IosSignOutput> {
        let env = self.resolve_env(uin, guid, q36, qua)?;
        let uin_str = uin.to_string();
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.sign(cmd, body, seq, &env.qua, &uin_str, &env.guid, &env.q36)
    }

    pub fn submit(&self, cmd: &str, body: &[u8], callback_id: i64) -> Result<Vec<SsoPacket>> {
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.submit(cmd, body, callback_id)
    }

    pub fn request_token(&self, uin: i64, guid: &str, q36: &str) -> Result<Vec<SsoPacket>> {
        let env = self.resolve_env(uin, guid, q36, None)?;
        let uin_str = uin.to_string();
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.ensure_init(&env.qua, &uin_str, &env.guid, &env.q36)?;
        signer.request_token()
    }

    pub fn cmd_whitelist(&self) -> Result<Vec<String>> {
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.cmd_whitelist()
    }

    pub fn est(&self, uin: i64, guid: &str, q36: &str) -> Result<Vec<u8>> {
        let env = self.resolve_env(uin, guid, q36, None)?;
        let uin_str = uin.to_string();
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.ensure_init(&env.qua, &uin_str, &env.guid, &env.q36)?;
        signer.est(&uin_str)
    }

    pub fn lite_sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        guid: &str,
        q36: &str,
    ) -> Result<Vec<u8>> {
        let env = self.resolve_env(uin, guid, q36, None)?;
        let uin_str = uin.to_string();
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        signer.ensure_init(&env.qua, &uin_str, &env.guid, &env.q36)?;
        signer.lite_sign(&uin_str, cmd, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pc::PcPlatform;

    #[test]
    fn parse_ios_plist_and_quas() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.tencent.mqq</string>
  <key>CFBundleShortVersionString</key><string>9.3.95</string>
  <key>CFBundleVersion</key><string>9.3.95.616</string>
  <key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
</dict></plist>"#;
        let (info, families) = parse_info_plist_xml(xml);
        assert_eq!(info.bundle_id, "com.tencent.mqq");
        assert_eq!(info.short_version, "9.3.95");
        assert_eq!(info.bundle_version, "9.3.95.616");
        assert_eq!(info.qua, "V1_IPH_SQ_9.3.95_1_APP_A");
        assert_eq!(families, vec![1, 2]);

        assert_eq!(
            IosDeviceFamily::parse("iphone"),
            Some(IosDeviceFamily::IPhone)
        );
        assert_eq!(IosDeviceFamily::parse("iPad"), Some(IosDeviceFamily::IPad));
        assert_eq!(IosDeviceFamily::parse("android"), None);

        assert_eq!(
            PcPlatform::parse_qua("V1_IPH_SQ_9.3.95_1_APP_A"),
            Some((PcPlatform::IPhone, "9.3.95_1"))
        );
        assert_eq!(
            PcPlatform::parse_qua("V1_IPD_SQ_9.3.95_1_APP_A"),
            Some((PcPlatform::IPad, "9.3.95_1"))
        );
    }
}

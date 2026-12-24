use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tempfile::TempDir;
use zip::ZipArchive;

use crate::backend::{AccountRuntimes, BackendError};
use crate::config::{AccountPolicy, DeviceOverride, ProtocolConfig, ServiceConfig};
use crate::pc::macho_arm64::{IosBundleInfo, IosDeviceFamily, IosSignOutput, IosSigner};
use crate::qsec::jni_impl::{CallbackHandles, SsoPacket};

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

pub(crate) fn is_app_info_entry(name: &str) -> bool {
    name.strip_prefix("Payload/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(dir, tail)| dir.ends_with(".app") && tail == "Info.plist")
}

fn is_zip_file(path: &Path) -> Result<bool> {
    let mut f = File::open(path).with_context(|| format!("Open {}", path.display()))?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    Ok(n == 4 && &magic == b"PK\x03\x04")
}

pub(crate) fn extract_ipa_to_dir(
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
        if is_app_info_entry(&name) {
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
    ensure!(
        Path::new(&exec_name).file_name() == Some(std::ffi::OsStr::new(&exec_name)),
        "Invalid CFBundleExecutable in IPA"
    );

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

pub fn inspect_ipa(ipa_path: &Path) -> Result<Value> {
    let file = File::open(ipa_path).with_context(|| format!("Open IPA {}", ipa_path.display()))?;
    let mut archive = ZipArchive::new(file)?;

    let mut info_entry_name = None;
    for i in 0..archive.len() {
        let Some(Ok(name)) = archive.name_for_index(i) else {
            continue;
        };
        if is_app_info_entry(&name) {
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

struct IosAccount {
    guid: String,
    q36: String,
    qua: String,
    signer: IosSigner,
}

#[derive(Default)]
struct IosCallbacks(Mutex<CallbackHandles>);

impl IosCallbacks {
    fn publish(&self, uin: i64, packets: &mut [SsoPacket], replaced: bool) {
        if packets.is_empty() && !replaced {
            return;
        }
        let mut handles = self.0.lock().unwrap();
        if replaced {
            handles.clear_account(uin);
        }
        handles.publish(uin, packets);
    }

    fn owner(&self, id: i64) -> Option<i64> {
        self.0.lock().unwrap().owner(id)
    }

    fn take(&self, uin: i64, id: i64, cmd: &str) -> Result<i64, BackendError> {
        self.0
            .lock()
            .unwrap()
            .take(uin, id, cmd)
            .ok_or_else(unknown_callback)
    }

    fn clear_account(&self, uin: i64) {
        self.0.lock().unwrap().clear_account(uin);
    }
}

fn unknown_callback() -> BackendError {
    BackendError::BadRequest("No pending iOS callback for this account and instance.".into())
}

fn ios_error(error: anyhow::Error) -> BackendError {
    BackendError::Internal(format!("iOS runtime: {error:#}"))
}

/// Thread-safe session manager for an iOS (iPhone or iPad) QQ signing instance.
pub struct IosSessionManager {
    pub service: ServiceConfig,
    pub protocol: ProtocolConfig,
    pub device_family: IosDeviceFamily,
    pub start_time: Instant,
    pub total_requests: AtomicU64,
    assets: IosAssets,
    account_policy: AccountPolicy,
    accounts: AccountRuntimes<IosAccount>,
    preloaded: Mutex<Option<IosSigner>>,
    callbacks: IosCallbacks,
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
        let account_policy = service.account_policy();
        let accounts = AccountRuntimes::new(service.count, Some(service.max_queue));

        Ok(Arc::new(Self {
            service,
            protocol,
            device_family,
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
            assets,
            account_policy,
            accounts,
            preloaded: Mutex::new(Some(signer)),
            callbacks: IosCallbacks::default(),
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
        self.accounts.contains(uin)
    }

    pub fn registered_count(&self) -> usize {
        self.accounts.count()
    }

    pub fn owns_callback(&self, id: i64) -> bool {
        self.callbacks
            .owner(id)
            .is_some_and(|uin| self.accounts.contains(uin))
    }

    pub fn register(
        &self,
        uin: i64,
        guid: &str,
        q36: &str,
        qua: Option<&str>,
        device: Option<&DeviceOverride>,
    ) -> Result<bool, BackendError> {
        self.with_account_ex(uin, guid, q36, qua, device, true, |_, existed| {
            Ok((existed, Vec::new()))
        })
        .map(|(existed, _)| existed)
    }

    pub fn close(&self, uin: i64) -> Result<bool, BackendError> {
        self.account_policy.check(uin)?;
        match self.accounts.with(uin, false, |slot| {
            self.callbacks.clear_account(uin);
            let removed = slot.take().is_some();
            if removed {
                log::info!(target: "session", "Destroyed iOS session uin={uin} qua={}", self.protocol.qua);
            }
            Ok(removed)
        }) {
            Err(BackendError::NotRegistered) => Ok(false),
            result => result,
        }
    }

    fn load_signer(&self) -> Result<IosSigner, BackendError> {
        if let Some(signer) = self.preloaded.lock().unwrap().take() {
            return Ok(signer);
        }
        let mut bundle = self.assets.bundle.clone();
        bundle.qua.clone_from(&self.protocol.qua);
        IosSigner::load(
            &self.assets.binary_path,
            self.device_family,
            bundle,
            self.service.debug,
        )
        .map_err(ios_error)
    }

    fn with_account<R>(
        &self,
        uin: i64,
        guid: &str,
        q36: &str,
        qua: Option<&str>,
        reset: bool,
        operation: impl FnOnce(&mut IosAccount, bool) -> Result<(R, Vec<SsoPacket>), BackendError>,
    ) -> Result<(R, Vec<SsoPacket>), BackendError> {
        self.with_account_ex(uin, guid, q36, qua, None, reset, operation)
    }

    #[allow(clippy::too_many_arguments)]
    fn with_account_ex<R>(
        &self,
        uin: i64,
        guid: &str,
        q36: &str,
        qua: Option<&str>,
        device: Option<&DeviceOverride>,
        reset: bool,
        operation: impl FnOnce(&mut IosAccount, bool) -> Result<(R, Vec<SsoPacket>), BackendError>,
    ) -> Result<(R, Vec<SsoPacket>), BackendError> {
        self.account_policy.check(uin)?;
        self.accounts
            .with(uin, reset || self.service.auto_register, |slot| {
                let previous = slot.as_ref().filter(|_| !reset);
                let qua = qua
                    .filter(|s| !s.is_empty())
                    .or_else(|| previous.map(|account| account.qua.as_str()))
                    .unwrap_or(&self.protocol.qua)
                    .to_owned();
                let guid = if guid.is_empty() {
                    previous
                        .map(|account| account.guid.clone())
                        .unwrap_or_else(|| format!("{:032x}", uin as u64))
                } else {
                    guid.to_ascii_lowercase()
                };
                let q36 = if q36.is_empty() {
                    previous
                        .map(|account| account.q36.clone())
                        .unwrap_or_default()
                } else {
                    q36.to_ascii_lowercase()
                };
                let uin_str = uin.to_string();
                let existed = slot.is_some();
                if !reset
                    && let Some(account) = slot.as_mut()
                    && account.qua == qua
                    && account.guid == guid
                    && (account.q36.is_empty() || account.q36 == q36)
                {
                    // QIMEI may arrive after the first request. Preserve this runtime's callbacks.
                    account
                        .signer
                        .ensure_init(&qua, &uin_str, &guid, &q36)
                        .map_err(ios_error)?;
                    account.q36 = q36;
                    let (output, mut packets) = operation(account, existed)?;
                    self.callbacks.publish(uin, &mut packets, false);
                    return Ok((output, packets));
                }

                let started = Instant::now();
                let mut signer = self.load_signer()?;
                if let Some(dev) = device {
                    signer.apply_device_override(dev);
                }
                signer
                    .ensure_init(&qua, &uin_str, &guid, &q36)
                    .map_err(ios_error)?;
                let mut account = IosAccount {
                    guid,
                    q36,
                    qua,
                    signer,
                };
                let (output, mut packets) = operation(&mut account, existed)?;
                let account = slot.insert(account);
                self.callbacks.publish(uin, &mut packets, true);
                log::info!(target: "session", "iOS runtime ready uin={uin} qua={} replaced={existed} ready_ms={:.2}", account.qua, started.elapsed().as_secs_f64()*1000.0);
                Ok((output, packets))
            })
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
    ) -> Result<IosSignOutput, BackendError> {
        let (mut output, packets) =
            self.with_account(uin, guid, q36, qua, false, |account, _| {
                let mut output = account
                    .signer
                    .sign(
                        cmd,
                        body,
                        seq,
                        &account.qua,
                        &uin.to_string(),
                        &account.guid,
                        &account.q36,
                    )
                    .map_err(ios_error)?;
                let packets = std::mem::take(&mut output.callbacks);
                Ok((output, packets))
            })?;
        output.callbacks = packets;
        Ok(output)
    }

    pub fn submit(
        &self,
        uin: Option<i64>,
        cmd: &str,
        body: &[u8],
        id: i64,
    ) -> Result<Vec<SsoPacket>, BackendError> {
        let owner = self.callbacks.owner(id).ok_or_else(unknown_callback)?;
        self.account_policy.check(owner)?;
        if uin.is_some_and(|uin| uin != owner) {
            return Err(unknown_callback());
        }
        self.accounts.with(owner, false, |slot| {
            let account = slot.as_mut().ok_or(BackendError::NotRegistered)?;
            // Consume inside the account lock. A reset or another submit may have retired the ID.
            let sdk_id = self.callbacks.take(owner, id, cmd)?;
            let mut packets = account
                .signer
                .submit(cmd, body, sdk_id)
                .map_err(ios_error)?;
            self.callbacks.publish(owner, &mut packets, false);
            Ok(packets)
        })
    }

    pub fn request_token(
        &self,
        uin: i64,
        guid: &str,
        q36: &str,
    ) -> Result<Vec<SsoPacket>, BackendError> {
        self.with_account(uin, guid, q36, None, false, |account, _| {
            let packets = account.signer.request_token().map_err(ios_error)?;
            Ok(((), packets))
        })
        .map(|(_, packets)| packets)
    }

    pub fn cmd_whitelist(&self, uin: Option<i64>) -> Result<Vec<String>, BackendError> {
        let Some(uin) = uin.or_else(|| self.accounts.only_account()) else {
            return Ok(self.protocol.cmd_whitelist.clone());
        };
        self.account_policy.check(uin)?;
        self.accounts.with(uin, false, |slot| {
            slot.as_mut()
                .ok_or(BackendError::NotRegistered)?
                .signer
                .cmd_whitelist()
                .map_err(ios_error)
        })
    }

    pub fn lite_sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        guid: &str,
        q36: &str,
    ) -> Result<Vec<u8>, BackendError> {
        self.with_account(uin, guid, q36, None, false, |account, _| {
            account
                .signer
                .lite_sign(&uin.to_string(), cmd, body)
                .map(|value| (value, Vec::new()))
                .map_err(ios_error)
        })
        .map(|(value, _)| value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pc::PcPlatform;

    #[test]
    #[ignore = "requires extracted iOS QQ 9.3.95 Mach-O at target/apple-research/ios-9.3.95/QQ"]
    fn ios_failed_replacement_preserves_runtime_and_callback() {
        let assets = IosAssets::load(Path::new("target/apple-research/ios-9.3.95/QQ")).unwrap();
        let manager = IosSessionManager::new(
            ServiceConfig::default(),
            assets,
            IosDeviceFamily::IPhone,
            None,
        )
        .unwrap();
        let uin = 114514;
        let original_guid = "0123456789abcdef0123456789abcdef";
        let replacement_guid = "fedcba9876543210fedcba9876543210";
        manager
            .register(uin, original_guid, "", None, None)
            .unwrap();
        let mut packet = [SsoPacket {
            cmd: "test.callback".into(),
            body: "00".into(),
            callback_id: 17,
        }];
        manager.callbacks.publish(uin, &mut packet, false);
        let handle = packet[0].callback_id;

        let failed: Result<((), Vec<SsoPacket>), BackendError> = manager.with_account(
            uin,
            replacement_guid,
            "",
            None,
            false,
            |account, existed| {
                assert!(existed);
                assert_eq!(account.guid, replacement_guid);
                Err(BackendError::Internal("test operation failed".into()))
            },
        );
        assert!(
            matches!(failed, Err(BackendError::Internal(message)) if message == "test operation failed")
        );
        assert!(manager.owns_callback(handle));
        manager
            .accounts
            .with(uin, false, |slot| {
                assert_eq!(slot.as_ref().unwrap().guid, original_guid);
                assert_eq!(manager.callbacks.take(uin, handle, "test.callback")?, 17);
                Ok(())
            })
            .unwrap();
    }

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

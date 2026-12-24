use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::backend::{
    AccountRuntimes, BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform,
    SignBackend, SignInput, SignOutput,
};
use crate::config::{AccountPolicy, ProtocolConfig, ServiceConfig};
use crate::pc::{LocalPcSigner, PcPlatform, PcSignOutput, resolve_wrapper_qua};
use crate::qsec::jni_impl::{CallbackHandles, SsoPacket};

fn map_pc_platform(p: PcPlatform) -> Platform {
    match p {
        PcPlatform::Linux => Platform::Linux,
        PcPlatform::Windows => Platform::Windows,
        PcPlatform::Mac => Platform::Mac,
        PcPlatform::IPhone => Platform::IPhone,
        PcPlatform::IPad => Platform::IPad,
    }
}

fn pc_engine(p: Platform) -> &'static str {
    match p {
        Platform::Linux => "reqsign-rust-pc-linux-x64",
        Platform::Windows => "reqsign-rust-pc-windows-x64",
        Platform::Mac => "reqsign-rust-pc-mac-arm64",
        _ => "reqsign-rust-pc",
    }
}

fn pc_package_name(_p: Platform) -> &'static str {
    "com.tencent.qq"
}

fn known_pc_sub_id(platform: Platform, build: u32) -> u32 {
    match (platform, build) {
        (Platform::Linux, 39038) => 537_313_942,
        (Platform::Linux, 46494) => 537_345_891,
        (Platform::Linux, 52892) => 537_382_753,
        (Platform::Linux, 54395) => 537_403_759,
        (Platform::Mac, 52194) => 537_379_435,
        (Platform::Mac, 52892) => 537_382_843,
        (Platform::Mac, 55173) => 537_404_830,
        (Platform::Mac, 55723) => 537_410_832,
        (Platform::Windows, 52230) => 537_379_411,
        (Platform::Windows, 52892) => 537_382_716,
        _ => 0,
    }
}

fn pc_app_id(p: Platform) -> u32 {
    match p {
        Platform::Linux => 1_600_001_615,
        Platform::Windows => 1_600_001_604,
        Platform::Mac => 1_600_001_602,
        _ => 0,
    }
}

/// Detect `sub_id` (`SubAppId`) from sibling `package.json`, installer cache `meta.json`,
/// or the leading bytes of sibling `major.node` (`QQAppId/<id>`).
fn detect_pc_sub_id_near_wrapper(wrapper_path: &Path, platform: Platform) -> u32 {
    let key = match platform {
        Platform::Linux => "linux",
        Platform::Windows => "win32",
        Platform::Mac => "darwin",
        _ => return 0,
    };
    let mut dir = wrapper_path.parent();
    for _ in 0..3 {
        let Some(d) = dir else {
            break;
        };
        let pkg = d.join("package.json");
        if let Ok(raw) = std::fs::read_to_string(&pkg)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(sub) = val.get("appid").and_then(|m| m.get(key))
        {
            if let Some(id) = sub.as_u64() {
                return id as u32;
            }
            if let Some(id) = sub.as_str().and_then(|s| s.parse::<u32>().ok()) {
                return id;
            }
        }
        let meta = d.join("meta.json");
        if let Ok(raw) = std::fs::read_to_string(&meta)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(id) = val.get("sub_id").and_then(|v| v.as_u64())
            && id > 0
        {
            return id as u32;
        }
        let major = d.join("major.node");
        if let Ok(mut file) = std::fs::File::open(&major)
            && let Some(id) =
                crate::pc::installer::scan_qq_app_id_reader(&mut file, 4 * 1024 * 1024)
        {
            return id;
        }
        dir = d.parent();
    }
    0
}

/// Standardized local desktop QQNT signing backend (Linux x86_64 ELF, Windows x86_64 PE, macOS ARM64 Mach-O).
pub struct LocalPcBackend {
    meta: BackendMeta,
    account_policy: AccountPolicy,
    accounts: AccountRuntimes<PcAccount>,
    callbacks: Mutex<CallbackHandles>,
    preloaded: Mutex<Option<LocalPcSigner>>,
    wrapper_path: PathBuf,
    debug: bool,
    start_time: Instant,
    total_requests: AtomicU64,
}

struct PcAccount {
    signer: LocalPcSigner,
    qua: String,
    guid: String,
    qimei36: String,
}

impl PcAccount {
    fn sign(&mut self, req: &SignInput) -> Result<PcSignOutput, BackendError> {
        self.signer
            .sign(&crate::pc::PcSignRequest {
                cmd: &req.cmd,
                body: &req.body,
                seq: req.seq,
                qua: &self.qua,
                uin: &req.uin.to_string(),
                guid: &self.guid,
                q36: &self.qimei36,
            })
            .map_err(|e| BackendError::Internal(format!("local PC sign failed: {e:#}")))
    }
}

impl LocalPcBackend {
    pub fn load(
        name: Option<String>,
        wrapper_path: &Path,
        source_path: &Path,
        qua_override: Option<String>,
        sub_id_override: Option<u32>,
        service: &ServiceConfig,
    ) -> Result<Arc<Self>> {
        let wrapper_path = wrapper_path.canonicalize()?;
        let pc_plat = PcPlatform::detect_binary(&wrapper_path)?;
        let platform = map_pc_platform(pc_plat);

        let qua = resolve_wrapper_qua(&wrapper_path, pc_plat, qua_override.as_deref())?;
        let Some((qua_platform, version_raw)) = Platform::parse_qua(&qua) else {
            bail!(
                "Expected a full PC QUA for wrapper {}, got {qua:?}",
                wrapper_path.display()
            );
        };
        if qua_platform != platform {
            bail!(
                "PC wrapper {} is {:?} but configured QUA {qua:?} is {:?}",
                wrapper_path.display(),
                platform,
                qua_platform
            );
        }
        let (release, build) = version_raw.rsplit_once('_').unwrap_or((version_raw, ""));
        let default_name = if build.is_empty() {
            format!("{}-{release}", platform.slug())
        } else {
            format!("{}-{build}", platform.slug())
        };
        let instance_name = name.filter(|s| !s.is_empty()).unwrap_or(default_name);

        let build_num = build.parse::<u32>().unwrap_or(0);
        let sub_id = sub_id_override.filter(|&id| id > 0).unwrap_or_else(|| {
            let detected = detect_pc_sub_id_near_wrapper(&wrapper_path, platform);
            if detected > 0 {
                detected
            } else {
                known_pc_sub_id(platform, build_num)
            }
        });
        let mut signer = LocalPcSigner::load(&wrapper_path, service.debug)
            .with_context(|| format!("Load local PC wrapper {}", wrapper_path.display()))?;
        let cmd_whitelist = signer.cmd_whitelist();
        let protocol = ProtocolConfig {
            qua: qua.clone(),
            version: release.to_string(),
            code: build.to_string(),
            package_name: pc_package_name(platform).to_string(),
            fe_version: "pc-wrapper".to_string(),
            apk_signature_md5: String::new(),
            cmd_whitelist,
            app_id: pc_app_id(platform),
            sub_id,
            sdk_ver: "nt.wtlogin.0.0.1".to_string(),
            ..ProtocolConfig::default()
        };
        let meta = BackendMeta {
            name: instance_name,
            platform,
            engine: pc_engine(platform),
            source: source_path.display().to_string(),
            protocol,
            capabilities: BackendCapabilities::pc_desktop(),
        };

        Ok(Arc::new(Self {
            meta,
            account_policy: service.account_policy(),
            accounts: AccountRuntimes::new(
                service.count,
                (platform != Platform::Linux).then_some(service.max_queue),
            ),
            callbacks: Mutex::new(CallbackHandles::default()),
            preloaded: Mutex::new(Some(signer)),
            wrapper_path,
            debug: service.debug,
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
        }))
    }

    fn new_signer(&self) -> Result<LocalPcSigner, BackendError> {
        let preloaded = self.preloaded.lock().unwrap().take();
        preloaded.map_or_else(
            || {
                LocalPcSigner::load(&self.wrapper_path, self.debug)
                    .map_err(|e| BackendError::Internal(format!("Load local PC signer: {e:#}")))
            },
            Ok,
        )
    }
}

impl SignBackend for LocalPcBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn stats(&self) -> BackendStats {
        let active_vms = self.accounts.count();
        BackendStats {
            uptime_secs: self.start_time.elapsed().as_secs(),
            registered_uins: active_vms,
            active_vms,
            total_requests: self.total_requests.load(Ordering::Relaxed),
        }
    }

    fn inc_requests(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn is_registered(&self, uin: i64) -> bool {
        self.accounts.contains(uin)
    }

    fn destroy(&self, uin: i64) -> Result<bool, BackendError> {
        self.account_policy.check(uin)?;
        match self.accounts.with(uin, false, |account| {
            self.callbacks.lock().unwrap().clear_account(uin);
            let removed = account.take().is_some();
            if removed {
                log::info!(
                    target: "session",
                    "Destroyed desktop session instance={:?} uin={uin}", self.meta.name
                );
            }
            Ok(removed)
        }) {
            Err(BackendError::NotRegistered) => Ok(false),
            result => result,
        }
    }

    fn owns_callback(&self, callback_id: i64) -> bool {
        let owner = self.callbacks.lock().unwrap().owner(callback_id);
        owner.is_some_and(|uin| self.accounts.contains(uin))
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        self.account_policy.check(req.uin)?;
        if req.cmd.is_empty()
            || [
                &*req.cmd,
                &req.guid,
                &req.qimei36,
                req.qua.as_deref().unwrap_or_default(),
            ]
            .iter()
            .any(|value| value.as_bytes().contains(&0))
        {
            return Err(BackendError::BadRequest(
                "Expected a nonempty command and desktop signing arguments without NUL bytes"
                    .into(),
            ));
        }
        let (out, packets) = self.accounts.with(req.uin, true, |slot| {
            let qua = req
                .qua
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| slot.as_ref().map(|account| account.qua.as_str()))
                .unwrap_or(&self.meta.protocol.qua)
                .to_owned();
            let guid = if req.guid.is_empty() {
                slot.as_ref()
                    .map(|account| account.guid.clone())
                    .unwrap_or_else(|| format!("{:032x}", req.uin as u64))
            } else {
                req.guid.to_ascii_lowercase()
            };
            let qimei36 = if req.qimei36.is_empty() {
                slot.as_ref()
                    .map(|account| account.qimei36.clone())
                    .unwrap_or_default()
            } else {
                req.qimei36.to_ascii_lowercase()
            };
            let (output, account, new_runtime) = if let Some(account) = slot
                && account.qua == qua
                && account.guid == guid
                && account.qimei36 == qimei36
            {
                (account.sign(req)?, account, false)
            } else {
                let started = Instant::now();
                let replaced = slot.is_some();
                let mut account = PcAccount {
                    signer: self.new_signer()?,
                    qua,
                    guid,
                    qimei36,
                };
                let output = account.sign(req)?;
                log::info!(
                    target: "session",
                    "Desktop runtime ready instance={:?} uin={} replaced={replaced} ready_ms={:.2}",
                    self.meta.name,
                    req.uin,
                    started.elapsed().as_secs_f64() * 1000.0
                );
                (output, slot.insert(account), true)
            };
            let mut packets = account.signer.drain_packets();
            let mut callbacks = self.callbacks.lock().unwrap();
            if new_runtime {
                callbacks.clear_account(req.uin);
            }
            callbacks.publish(req.uin, &mut packets);
            Ok((output, packets))
        })?;
        Ok(SignOutput {
            sign: out.sec_sign,
            extra: out.sec_extra,
            token: out.sec_token,
            o3did: String::new(),
            callbacks: packets,
        })
    }

    fn submit(
        &self,
        uin: Option<i64>,
        cmd: &str,
        body: &[u8],
        callback_id: i64,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        let owner = self.callbacks.lock().unwrap().owner(callback_id);
        let uin = match (uin, owner) {
            (Some(u), _) => u,
            (None, Some(u)) => u,
            (None, None) => {
                return Err(BackendError::BadRequest(format!(
                    "Unknown or expired desktop callback_id {callback_id} for cmd {cmd:?}"
                )));
            }
        };
        self.account_policy.check(uin)?;
        self.accounts.with(uin, false, |slot| {
            let account = slot.as_mut().ok_or(BackendError::NotRegistered)?;
            let sdk_id = self
                .callbacks
                .lock()
                .unwrap()
                .take(uin, callback_id, cmd)
                .ok_or_else(|| {
                    BackendError::BadRequest(format!(
                        "Unknown or expired desktop callback_id {callback_id} for uin {uin} cmd {cmd:?}"
                    ))
                })?;
            account
                .signer
                .submit(cmd, body, sdk_id)
                .map_err(|e| BackendError::Internal(format!("local PC submit failed: {e:#}")))?;
            let mut packets = account.signer.drain_packets();
            self.callbacks.lock().unwrap().publish(uin, &mut packets);
            Ok(packets)
        })
    }

    fn cmd_whitelist(&self, uin: Option<i64>) -> Result<Vec<String>, BackendError> {
        self.cmd_whitelist_with_source(uin).map(|(list, _)| list)
    }

    fn cmd_whitelist_with_source(
        &self,
        uin: Option<i64>,
    ) -> Result<(Vec<String>, &'static str), BackendError> {
        if let Some(uin) = uin {
            self.account_policy.check(uin)?;
            if let Ok(list) = self.accounts.with(uin, false, |slot| {
                let account = slot.as_mut().ok_or(BackendError::NotRegistered)?;
                Ok(account.signer.cmd_whitelist())
            }) && !list.is_empty()
            {
                return Ok((list, "native"));
            }
        }
        Ok((self.meta.protocol.cmd_whitelist.clone(), "config"))
    }
}

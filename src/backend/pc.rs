use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::backend::{
    BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, SignBackend, SignInput,
    SignOutput,
};
use crate::config::ProtocolConfig;
use crate::pc::{LocalPcSigner, PcPlatform, detect_qua_near_wrapper};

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

fn pc_package_name(p: Platform) -> &'static str {
    match p {
        Platform::Linux => "com.tencent.qq.linux",
        Platform::Windows => "com.tencent.qq.windows",
        Platform::Mac => "com.tencent.qq",
        _ => "com.tencent.qq",
    }
}

/// Standardized local desktop QQNT signing backend (Linux x86_64 ELF, Windows x86_64 PE, macOS ARM64 Mach-O).
pub struct LocalPcBackend {
    meta: BackendMeta,
    blacklist: HashSet<i64>,
    signer: Mutex<LocalPcSigner>,
    start_time: Instant,
    total_requests: AtomicU64,
}

impl LocalPcBackend {
    pub fn load(
        name: Option<String>,
        wrapper_path: &Path,
        qua_override: Option<String>,
        blacklist: HashSet<i64>,
        debug: bool,
    ) -> Result<Arc<Self>> {
        let signer = LocalPcSigner::load(wrapper_path, debug)
            .with_context(|| format!("Load local PC wrapper {}", wrapper_path.display()))?;
        let pc_plat = signer.platform();
        let platform = map_pc_platform(pc_plat);

        let qua = match qua_override.filter(|s| !s.is_empty()) {
            Some(q) => q,
            None => detect_qua_near_wrapper(wrapper_path, pc_plat).with_context(|| {
                format!(
                    "Could not auto-detect QUA near {}; specify `qua`",
                    wrapper_path.display()
                )
            })?,
        };
        let Some((qua_platform, version_raw)) = Platform::parse_qua(&qua) else {
            bail!("Expected a full PC QUA for wrapper {}, got {qua:?}", wrapper_path.display());
        };
        if qua_platform != platform {
            bail!(
                "PC wrapper {} is {:?} but configured QUA {qua:?} is {:?}",
                wrapper_path.display(),
                platform,
                qua_platform
            );
        }
        let (release, build) = version_raw
            .rsplit_once('_')
            .unwrap_or((version_raw, ""));
        let default_name = if build.is_empty() {
            format!("{}-{release}", platform.slug())
        } else {
            format!("{}-{build}", platform.slug())
        };
        let instance_name = name.filter(|s| !s.is_empty()).unwrap_or(default_name);

        let protocol = ProtocolConfig {
            qua: qua.clone(),
            version: release.to_string(),
            code: build.to_string(),
            package_name: pc_package_name(platform).to_string(),
            fe_version: "pc-wrapper".to_string(),
            apk_signature_md5: String::new(),
            cmd_whitelist: Vec::new(),
        };
        let meta = BackendMeta {
            name: instance_name,
            platform,
            mode: "local",
            engine: pc_engine(platform),
            source: wrapper_path.display().to_string(),
            protocol,
            capabilities: BackendCapabilities::pc_only(),
        };

        Ok(Arc::new(Self {
            meta,
            blacklist,
            signer: Mutex::new(signer),
            start_time: Instant::now(),
            total_requests: AtomicU64::new(0),
        }))
    }
}

impl SignBackend for LocalPcBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn stats(&self) -> BackendStats {
        BackendStats {
            uptime_secs: self.start_time.elapsed().as_secs(),
            registered_uins: 0,
            active_vms: 1,
            total_requests: self.total_requests.load(Ordering::Relaxed),
        }
    }

    fn inc_requests(&self) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        if self.blacklist.contains(&req.uin) {
            return Err(BackendError::Blacklisted);
        }
        let qua = req
            .qua
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.meta.protocol.qua);
        let guid = if req.guid.is_empty() {
            format!("{:032x}", req.uin as u64)
        } else {
            req.guid.clone()
        };
        let uin_str = req.uin.to_string();
        let mut guard = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        let out = guard
            .sign(&req.cmd, &req.body, req.seq, qua, &uin_str, &guid)
            .map_err(|e| BackendError::Internal(format!("local PC sign failed: {e}")))?;
        Ok(SignOutput {
            sign: out.sec_sign,
            extra: out.sec_extra,
            token: out.sec_token,
            o3did: String::new(),
            callbacks: Vec::new(),
        })
    }
}

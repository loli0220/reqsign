use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::backend::{
    BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, RegisterInput,
    SignBackend, SignInput, SignOutput,
};
use crate::ios::IosSessionManager;
use crate::pc::macho_arm64::IosDeviceFamily;
use crate::qsec::jni_impl::SsoPacket;

fn map_ios_err(err: anyhow::Error) -> BackendError {
    let msg = err.to_string();
    if msg.contains("Blacklist") {
        BackendError::Blacklisted
    } else if msg.contains("not registered") {
        BackendError::NotRegistered
    } else {
        BackendError::Internal(msg)
    }
}

/// Standardized iOS signing backend (iPhone & iPad via Unicorn ARM64 Mach-O FGESDK).
pub struct IosBackend {
    meta: BackendMeta,
    manager: Arc<IosSessionManager>,
}

impl IosBackend {
    pub fn new(name: String, manager: Arc<IosSessionManager>, source: String) -> Arc<Self> {
        let platform = match manager.device_family {
            IosDeviceFamily::IPhone => Platform::IPhone,
            IosDeviceFamily::IPad => Platform::IPad,
        };
        let meta = BackendMeta {
            name,
            platform,
            mode: "local",
            engine: manager.engine(),
            source,
            protocol: manager.protocol.clone(),
            capabilities: BackendCapabilities::ios(),
        };
        Arc::new(Self { meta, manager })
    }
}

impl SignBackend for IosBackend {
    fn meta(&self) -> &BackendMeta {
        &self.meta
    }

    fn device_profile(&self) -> serde_json::Value {
        match self.manager.device_family {
            IosDeviceFamily::IPhone => serde_json::json!({
                "brand": "Apple",
                "manufacturer": "Apple",
                "device_family": "iPhone",
                "model": "iPhone15,2",
                "hw_model": "D73AP",
                "os": "iOS",
                "vendor_os": "ios",
                "os_version": "17.6.1",
                "idiom": 0,
            }),
            IosDeviceFamily::IPad => serde_json::json!({
                "brand": "Apple",
                "manufacturer": "Apple",
                "device_family": "iPad",
                "model": "iPad14,3",
                "hw_model": "J617AP",
                "os": "iPadOS",
                "vendor_os": "ipados",
                "os_version": "17.6.1",
                "idiom": 1,
            }),
        }
    }

    fn stats(&self) -> BackendStats {
        BackendStats {
            uptime_secs: self.manager.start_time.elapsed().as_secs(),
            registered_uins: self.manager.registered_count(),
            active_vms: 1,
            total_requests: self.manager.total_requests.load(Ordering::Relaxed),
        }
    }

    fn inc_requests(&self) {
        self.manager.inc_requests();
    }

    fn is_registered(&self, uin: i64) -> bool {
        self.manager.is_registered(uin)
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
        let out = self
            .manager
            .sign(
                req.uin,
                &req.cmd,
                &req.body,
                req.seq,
                &req.guid,
                &req.qimei36,
                req.qua.as_deref(),
            )
            .map_err(map_ios_err)?;
        Ok(SignOutput {
            sign: out.sign,
            extra: out.extra,
            token: out.token,
            o3did: String::new(),
            callbacks: out.callbacks,
        })
    }

    fn register(&self, req: &RegisterInput) -> std::result::Result<bool, BackendError> {
        let guid = if req.guid.is_empty() {
            format!("{:032x}", req.uin as u64)
        } else {
            req.guid.to_lowercase()
        };
        self.manager
            .register(req.uin, guid, req.qimei36.to_lowercase(), req.qua.clone())
            .map_err(map_ios_err)
    }

    fn destroy(&self, uin: i64) -> std::result::Result<bool, BackendError> {
        Ok(self.manager.close(uin))
    }

    fn submit(
        &self,
        _uin: Option<i64>,
        cmd: &str,
        body: &[u8],
        callback_id: i64,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        self.manager
            .submit(cmd, body, callback_id)
            .map_err(map_ios_err)
    }

    fn request_token(
        &self,
        uin: i64,
        _android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        self.manager
            .request_token(uin, guid, qimei36)
            .map_err(map_ios_err)
    }

    fn cmd_whitelist(&self, _uin: Option<i64>) -> std::result::Result<Vec<String>, BackendError> {
        self.manager.cmd_whitelist().map_err(map_ios_err)
    }

    fn est(
        &self,
        uin: i64,
        _android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        self.manager.est(uin, guid, qimei36).map_err(map_ios_err)
    }

    fn lite_sign(
        &self,
        uin: i64,
        cmd: &str,
        body: &[u8],
        _android_id: &str,
        guid: &str,
        qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        self.manager
            .lite_sign(uin, cmd, body, guid, qimei36)
            .map_err(map_ios_err)
    }
}
